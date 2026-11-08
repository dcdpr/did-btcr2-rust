#![allow(dead_code)] // each test crate that includes this module uses part of it

//! Loopback HTTP upstreams for tests: a fake Esplora serving a chain fixture
//! and a fake IPFS gateway serving the CAS fixture objects, each bound to an
//! ephemeral port on `127.0.0.1`. Nothing leaves the host.
//!
//! Included by this crate's tests and, through `#[path]`, by the CLI's and the
//! HTTP binding's.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// An answer a fake upstream sends: a status, a body and extra headers.
pub struct Reply {
    /// The HTTP status code.
    pub status: u16,
    /// The body, sent as is.
    pub body: Vec<u8>,
    /// Extra response headers, name and value.
    pub headers: Vec<(String, String)>,
}

impl Reply {
    /// A 200 answer with `body`.
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            headers: Vec::new(),
        }
    }

    /// An answer with `status` and an empty body.
    pub fn status(status: u16) -> Self {
        Self {
            status,
            body: Vec::new(),
            headers: Vec::new(),
        }
    }

    /// This answer with `body` instead.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// This answer with one more header.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

/// A request a fake upstream received.
#[derive(Clone, Debug)]
pub struct Seen {
    /// The path, without the query.
    pub path: String,
    /// The query, without the `?`, if the request carried one.
    pub query: Option<String>,
    /// The `Accept` header, if the request carried one.
    pub accept: Option<String>,
}

/// A loopback HTTP server answering each request in turn from a callback,
/// recording every request it receives. Dropping it stops the server and
/// joins its thread.
pub struct Upstream {
    server: Arc<tiny_http::Server>,
    thread: Option<JoinHandle<()>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    base_url: String,
}

impl Upstream {
    /// Serve on an ephemeral loopback port, answering each request with
    /// `answer(path, query)`.
    pub fn serve(answer: impl Fn(&str, Option<&str>) -> Reply + Send + 'static) -> Self {
        let server =
            Arc::new(tiny_http::Server::http("127.0.0.1:0").expect("bind an ephemeral port"));
        let addr = server.server_addr().to_ip().expect("a TCP listener");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let thread = {
            let server = Arc::clone(&server);
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                loop {
                    // After `unblock`, `recv` fails; leaving the loop then is
                    // what lets `Drop` join this thread.
                    let request = match server.recv() {
                        Ok(request) => request,
                        Err(_) => break,
                    };
                    let url = request.url().to_string();
                    let (path, query) = match url.split_once('?') {
                        Some((path, query)) => (path.to_string(), Some(query.to_string())),
                        None => (url, None),
                    };
                    let accept = request
                        .headers()
                        .iter()
                        .find(|h| h.field.equiv("Accept"))
                        .map(|h| h.value.as_str().to_string());
                    seen.lock().expect("the record is not poisoned").push(Seen {
                        path: path.clone(),
                        query: query.clone(),
                        accept,
                    });
                    let reply = answer(&path, query.as_deref());
                    let mut response =
                        tiny_http::Response::from_data(reply.body).with_status_code(reply.status);
                    for (name, value) in &reply.headers {
                        let header =
                            tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes())
                                .expect("an ASCII header");
                        response = response.with_header(header);
                    }
                    // A client that stopped reading (a body it did not want)
                    // makes this fail; that is not the server's fault.
                    let _ = request.respond(response);
                }
            })
        };
        Self {
            server,
            thread: Some(thread),
            seen,
            base_url: format!("http://{addr}"),
        }
    }

    /// The server's base URL, `http://127.0.0.1:<port>`.
    pub fn base_url(&self) -> String {
        self.base_url.clone()
    }

    /// Every request received so far, in order.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .expect("the record is not poisoned")
            .clone()
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.server.unblock();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The workspace's `fixtures/` directory. Every crate that includes this
/// module sits at `crates/<name>`.
pub fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// The chain fixture `fixtures/chain/<network>/<kind>/<id>.json`.
pub fn chain_fixture(network: &str, kind: &str, id: &str) -> serde_json::Value {
    let path = fixtures_root()
        .join("chain")
        .join(network)
        .join(kind)
        .join(format!("{id}.json"));
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// The DID a chain fixture was captured for. Read from the fixture, since a
/// re-mint changes it.
pub fn fixture_did(fixture: &serde_json::Value) -> String {
    fixture["did"]
        .as_str()
        .expect("a chain fixture names its DID")
        .to_string()
}

/// A fake Esplora serving a chain fixture: the tip height, each recorded
/// address history and each recorded block. Anything else is 404.
pub fn fake_esplora(fixture: &serde_json::Value) -> Upstream {
    let tip = fixture["tip_height"]
        .as_u64()
        .expect("a chain fixture pins the tip height");
    let addresses = fixture["addresses"].clone();
    let blocks = fixture["blocks"].clone();
    Upstream::serve(move |path, _query| {
        if path == "/blocks/tip/height" {
            return Reply::ok(tip.to_string());
        }
        if let Some(address) = path
            .strip_prefix("/address/")
            .and_then(|rest| rest.strip_suffix("/txs"))
            && let Some(txs) = addresses.get(address)
        {
            return Reply::ok(txs.to_string());
        }
        if let Some(hash) = path.strip_prefix("/block/")
            && let Some(block) = blocks.get(hash)
        {
            return Reply::ok(block.to_string());
        }
        Reply::status(404)
    })
}

/// A fake IPFS gateway serving `fixtures/cas/<network>/`: `/ipfs/<cid>` is the
/// bytes of the file named by that CID, as a raw block; anything else is 404.
pub fn fake_gateway(network: &str) -> Upstream {
    let dir = fixtures_root().join("cas").join(network);
    let held = cids_in(network);
    Upstream::serve(move |path, _query| {
        match path
            .strip_prefix("/ipfs/")
            .filter(|cid| held.contains(*cid))
        {
            Some(cid) => {
                let bytes = std::fs::read(dir.join(cid)).expect("a held object is readable");
                Reply::ok(bytes).with_header("Content-Type", "application/vnd.ipld.raw")
            }
            None => Reply::status(404),
        }
    })
}

/// The CIDs `fixtures/cas/<network>/` holds: its file names, hidden files
/// skipped.
pub fn cids_in(network: &str) -> BTreeSet<String> {
    let dir = fixtures_root().join("cas").join(network);
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| {
            entry
                .expect("a readable entry")
                .file_name()
                .into_string()
                .expect("a UTF-8 name")
        })
        .filter(|name| !name.starts_with('.'))
        .collect()
}
