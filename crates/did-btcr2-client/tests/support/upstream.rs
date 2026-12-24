#![allow(dead_code)] // each test crate that includes this module uses part of it

//! Loopback HTTP upstreams for tests: a fake Esplora serving a chain fixture
//! (plus any extra routes a test supplies) and a fake IPFS gateway serving the
//! CAS fixture objects, each bound to an ephemeral port on `127.0.0.1`. Every
//! request is recorded with its method, path, query, `Accept` header and body.
//!
//! The servers only listen on loopback; whether a client's requests reach them
//! is up to the client. ureq sends every request through a proxy named by
//! `ALL_PROXY`, `HTTPS_PROXY` or `HTTP_PROXY` (or their lowercase forms) unless
//! `NO_PROXY` lists the host, and loopback has no exemption, so with such a
//! variable set a request meant for a fake would go to the proxy, and through
//! a real one off the host. A test in this process therefore builds its
//! transport with `UreqTransport::without_proxy()`, and a test that runs a
//! built binary starts it with [`loopback_command`], which leaves those
//! variables out of the child's environment.
//!
//! Included by this crate's tests and, through `#[path]`, by the CLI's, the
//! HTTP binding's and chain-capture's.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use did_btcr2::CasAnnouncement;
use did_btcr2::SmtProof;
use did_btcr2::cid::Cid;
use did_btcr2::identifier::{Did, IdType, Sha256Hash};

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
    /// The request method, such as `GET` or `POST`.
    pub method: String,
    /// The path, without the query.
    pub path: String,
    /// The query, without the `?`, if the request carried one.
    pub query: Option<String>,
    /// The `Accept` header, if the request carried one.
    pub accept: Option<String>,
    /// The request body, as received.
    pub body: Vec<u8>,
}

/// A loopback HTTP server answering each request in turn from a callback,
/// recording every request it receives. Dropping it stops the server, joins
/// its thread and re-raises a panic of the callback.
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
        Self::serve_requests(move |seen| answer(&seen.path, seen.query.as_deref()))
    }

    /// Serve on an ephemeral loopback port, answering each request with
    /// `answer(request)`, given the request as it is recorded: method, path,
    /// query, `Accept` header and body.
    pub fn serve_requests(answer: impl Fn(&Seen) -> Reply + Send + 'static) -> Self {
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
                    let mut request = match server.recv() {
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
                    let method = request.method().as_str().to_string();
                    // Read before `respond`, which consumes the request.
                    let mut body = Vec::new();
                    request
                        .as_reader()
                        .read_to_end(&mut body)
                        .expect("a loopback request body is readable");
                    let record = Seen {
                        method,
                        path,
                        query,
                        accept,
                        body,
                    };
                    seen.lock()
                        .expect("the record is not poisoned")
                        .push(record.clone());
                    let reply = answer(&record);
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
        // A callback that panicked left its request to tiny_http, which answers
        // it 500, an answer a test of a failing upstream accepts; re-raising the
        // panic here fails that test instead. Not while the test is already
        // panicking, where a second panic would abort.
        if let Some(thread) = self.thread.take()
            && let Err(panic) = thread.join()
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}

/// The variables ureq takes a proxy from, in the order it reads them.
pub const PROXY_VARS: [&str; 6] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

/// A command running `program` with every variable of [`PROXY_VARS`] removed
/// from its environment, so a client in the child connects to the loopback
/// fakes directly instead of through a proxy named in this process's
/// environment.
pub fn loopback_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    for var in PROXY_VARS {
        command.env_remove(var);
    }
    command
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
    fake_esplora_with(fixture, |_| None)
}

/// A fake Esplora serving a chain fixture as [`fake_esplora`] does, asking
/// `extra` first: a route it answers (`Some`) overrides the fixture's. A test
/// that needs routes this module cannot build (a broadcast answer needs a
/// transaction parser) supplies them.
pub fn fake_esplora_with(
    fixture: &serde_json::Value,
    extra: impl Fn(&Seen) -> Option<Reply> + Send + 'static,
) -> Upstream {
    let tip = fixture["tip_height"]
        .as_u64()
        .expect("a chain fixture pins the tip height");
    let addresses = fixture["addresses"].clone();
    let blocks = fixture["blocks"].clone();
    Upstream::serve_requests(move |seen| {
        if let Some(reply) = extra(seen) {
            return reply;
        }
        if seen.method != "GET" {
            return Reply::status(404);
        }
        let path = seen.path.as_str();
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
    fake_gateway_without(network, BTreeSet::new())
}

/// A fake IPFS gateway as [`fake_gateway`], except that a CID in `withheld`
/// answers 404 (not available) although the fixture store holds it.
pub fn fake_gateway_without(network: &str, withheld: BTreeSet<String>) -> Upstream {
    let dir = fixtures_root().join("cas").join(network);
    let held = cids_in(network);
    Upstream::serve(move |path, _query| {
        match path
            .strip_prefix("/ipfs/")
            .filter(|cid| held.contains(*cid) && !withheld.contains(*cid))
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

/// The workspace's `test-suite/` submodule, the vendor test vectors.
pub fn test_suite_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-suite")
}

/// Set (non-empty) to make an absent test-suite submodule a failure rather
/// than a skip. CI sets it; a local non-recursive clone leaves it unset.
pub const REQUIRE_TEST_SUITE_VAR: &str = "BTCR2_REQUIRE_TEST_SUITE";

/// The child directories of `dir` whose names do not start with a dot. An
/// absent or unreadable `dir` has none.
fn visible_child_dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect()
}

/// True iff the test-suite submodule is checked out with real content: some
/// network directory holds at least one `<kind>/<short-id>/` vector
/// directory. A non-recursive clone leaves `test-suite/` empty, and a network
/// directory that ships only documentation does not count.
pub fn test_suite_checked_out() -> bool {
    visible_child_dirs(&test_suite_root())
        .iter()
        .any(|network| {
            visible_child_dirs(network)
                .iter()
                .any(|kind| !visible_child_dirs(kind).is_empty())
        })
}

/// Whether a run without the test-suite submodule may go ahead: always when
/// `var` (the value of [`REQUIRE_TEST_SUITE_VAR`]) is unset or empty,
/// otherwise only when the submodule is `present`.
pub fn test_suite_gate(var: Option<&std::ffi::OsStr>, present: bool) -> Result<(), String> {
    if present || var.is_none_or(|v| v.is_empty()) {
        return Ok(());
    }
    Err(format!(
        "{REQUIRE_TEST_SUITE_VAR} is set but the test-suite submodule is absent: run \
         `git submodule update --init --recursive`, or unset {REQUIRE_TEST_SUITE_VAR} to let \
         the vector tests skip"
    ))
}

/// Read `test-suite/<rel>` at run time. `None`, with a `SKIP:` note, when the
/// submodule is absent and [`REQUIRE_TEST_SUITE_VAR`] is unset. Panics when
/// the submodule is absent and the variable is set, and when the submodule is
/// checked out but this file is missing: a partial checkout or an upstream
/// rename must fail, not skip.
pub fn read_test_suite_or_skip(rel: &str) -> Option<String> {
    let path = test_suite_root().join(rel).display().to_string();
    match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if test_suite_checked_out() => panic!(
            "test-suite submodule is checked out but fixture is missing: {path} ({e}). \
             A partial checkout or an upstream rename must fail the suite, not skip it \
             silently."
        ),
        Err(e) => {
            if let Err(msg) =
                test_suite_gate(std::env::var_os(REQUIRE_TEST_SUITE_VAR).as_deref(), false)
            {
                panic!("{msg}");
            }
            eprintln!(
                "SKIP: test-suite submodule absent ({path}: {e}); \
                 run `git submodule update --init --recursive` to enable"
            );
            None
        }
    }
}

/// [`read_test_suite_or_skip`], parsed as JSON.
pub fn test_suite_json_or_skip(rel: &str) -> Option<serde_json::Value> {
    let text = read_test_suite_or_skip(rel)?;
    Some(serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse test-suite/{rel}: {e}")))
}

/// Regtest DIDs (test-suite sets 09a and 09b) whose updates are announced
/// through one CAS Announcement on one CAS Beacon signal, held only in CAS:
/// genesis document, announcement and update all come from the gateway.
pub const CAS_BEACON_IDS: [&str; 2] = ["qg5kgjm0", "qfmlfxut"];

/// Regtest DIDs (test-suite sets 11a and 11b) announced on one SMT Beacon
/// signal whose sidecar carries only their SMT Proof: the genesis document
/// and the update come from the gateway.
pub const SMT_CAS_DELIVERED_IDS: [&str; 2] = ["qfgm2swr", "qfzppzx5"];

/// Regtest DID (test-suite set 12b) whose sidecar carries its genesis
/// document, its update and its SMT Proof, so it resolves with no gateway.
pub const SMT_SIDECAR_COMPLETE_ID: &str = "qf9ruh87";

/// Regtest DID (test-suite set n29) whose SMT Proof does not verify for it:
/// `INVALID_SIGNAL_DATA`.
pub const SMT_INVALID_PROOF_ID: &str = "qgncuznq";

/// Regtest DID (test-suite set n31) whose sidecar carries its genesis
/// document and update but withholds the SMT Proof for its signal's root:
/// `MISSING_UPDATE_DATA`.
pub const SMT_WITHHELD_PROOF_ID: &str = "qttq27ml";

/// The `resolutionOptions.sidecar` of
/// `test-suite/<network>/x1/<id>/resolve/input.json`, or `None` (skip) as
/// [`test_suite_json_or_skip`] decides. The whole `input.json` is never a
/// sidecar: sidecar data tolerates unknown members, so it would parse as an
/// empty one.
pub fn vector_sidecar_or_skip(network: &str, id: &str) -> Option<serde_json::Value> {
    let rel = format!("{network}/x1/{id}/resolve/input.json");
    let input = test_suite_json_or_skip(&rel)?;
    let sidecar = input["resolutionOptions"]["sidecar"].clone();
    assert!(
        sidecar.is_object(),
        "test-suite/{rel} carries resolutionOptions.sidecar"
    );
    Some(sidecar)
}

/// Assert that a resolution matches a vector's `resolve/output.json`: the
/// `didDocument` exactly, and the metadata's `versionId` (a string) and
/// `deactivated` (a boolean). `row` names the case in a failure.
///
/// `updated` is not compared: the resolver does not emit it yet.
/// `confirmations` is not compared: it counts from the tip the fake Esplora
/// serves, not the vector's.
pub fn assert_matches_resolve_output(
    row: &str,
    document: &serde_json::Value,
    metadata: &serde_json::Value,
    output: &serde_json::Value,
) {
    let expected = &output["didDocumentMetadata"];
    assert!(metadata["versionId"].is_string(), "{row}: {metadata}");
    assert!(expected["versionId"].is_string(), "{row}: {expected}");
    assert!(metadata["deactivated"].is_boolean(), "{row}: {metadata}");
    assert!(expected["deactivated"].is_boolean(), "{row}: {expected}");
    assert_eq!(document, &output["didDocument"], "{row}");
    assert_eq!(metadata["versionId"], expected["versionId"], "{row}");
    assert_eq!(metadata["deactivated"], expected["deactivated"], "{row}");
}

/// The CID of the CAS Announcement a chain fixture's one signal commits to,
/// from the signal's `update_hash` (64 hex digits). A fixture with any other
/// number of signals fails here.
pub fn announcement_cid(fixture: &serde_json::Value) -> String {
    let signals = fixture["signals"]
        .as_array()
        .expect("a chain fixture lists its signals");
    assert_eq!(signals.len(), 1, "one CAS Beacon signal: {signals:?}");
    signal_update_cid(&signals[0])
}

/// The CID of the content a chain-fixture signal commits to, from its
/// `update_hash` (64 hex digits).
fn signal_update_cid(signal: &serde_json::Value) -> String {
    let hex = signal["update_hash"]
        .as_str()
        .expect("a signal carries its update hash");
    assert!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "64 hex digits: {hex}"
    );
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("a hex digit pair");
    }
    Cid::from(Sha256Hash::from(bytes)).to_string()
}

/// The CID of the genesis document of a fixture's x1 DID, from the hash the
/// DID carries.
pub fn genesis_cid(fixture: &serde_json::Value) -> String {
    let did: Did = fixture_did(fixture)
        .parse()
        .expect("the fixture's DID parses");
    let IdType::External(genesis) = did.components().id_type() else {
        panic!("an x1 DID");
    };
    Cid::from(genesis).to_string()
}

/// The three CIDs resolving a fixture's x1 DID through one CAS Beacon signal
/// must fetch, each from its own source: the genesis document's from the
/// DID's hash, the CAS Announcement's from the signal, and the update's from
/// the DID's entry in the announcement object under `fixtures/cas/<network>/`.
pub fn cas_cids_by_role(fixture: &serde_json::Value, network: &str) -> BTreeSet<String> {
    let did: Did = fixture_did(fixture)
        .parse()
        .expect("the fixture's DID parses");
    let announcement = announcement_cid(fixture);
    let path = fixtures_root()
        .join("cas")
        .join(network)
        .join(&announcement);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let value =
        serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    let update = CasAnnouncement::from_json_value(value)
        .unwrap_or_else(|e| panic!("{} is a CAS Announcement: {e}", path.display()))
        .update_hash(&did)
        .expect("the DID's entry is an update hash")
        .expect("the announcement names the DID");
    let cids = BTreeSet::from([
        genesis_cid(fixture),
        announcement,
        Cid::from(update).to_string(),
    ]);
    assert_eq!(cids.len(), 3, "three distinct objects: {cids:?}");
    cids
}

/// The CIDs resolving a fixture's DID through Singleton Beacon signals, with
/// no sidecar, must fetch, each from its own source: an x1 DID's genesis
/// document's from the DID's hash (a k1 DID's initial document is built from
/// the key the DID carries, so nothing is fetched for it), and each signal's
/// update from the signal's `update_hash` (a Singleton Beacon signal commits
/// to the update itself, so no announcement is fetched).
pub fn singleton_cids_by_role(fixture: &serde_json::Value) -> BTreeSet<String> {
    let signals = fixture["signals"]
        .as_array()
        .expect("a chain fixture lists its signals");
    assert!(!signals.is_empty(), "at least one Singleton Beacon signal");
    let did: Did = fixture_did(fixture)
        .parse()
        .expect("the fixture's DID parses");
    let genesis = match did.components().id_type() {
        IdType::External(_) => Some(genesis_cid(fixture)),
        IdType::Key(_) => None,
    };
    let mut cids: BTreeSet<String> = genesis.iter().cloned().collect();
    cids.extend(signals.iter().map(signal_update_cid));
    assert_eq!(
        cids.len(),
        signals.len() + usize::from(genesis.is_some()),
        "distinct objects: {cids:?}"
    );
    cids
}

/// The two CIDs resolving a fixture's x1 DID through one SMT Beacon signal
/// must fetch when the sidecar carries only SMT Proofs: the genesis
/// document's, from the DID, and the update's, from the one sidecar proof
/// that verifies for the DID and names an update.
pub fn smt_cids_by_role(
    fixture: &serde_json::Value,
    sidecar: &serde_json::Value,
) -> BTreeSet<String> {
    let did: Did = fixture_did(fixture)
        .parse()
        .expect("the fixture's DID parses");
    let updates: Vec<Sha256Hash> = sidecar["smtProofs"]
        .as_array()
        .expect("the sidecar carries smtProofs")
        .iter()
        .filter_map(|proof| {
            SmtProof::from_json_value(proof.clone())
                .unwrap_or_else(|e| panic!("an SMT Proof: {e}"))
                .verify(&did)
                .ok()
                .flatten()
        })
        .collect();
    let [update] = <[Sha256Hash; 1]>::try_from(updates).unwrap_or_else(|u| {
        panic!(
            "one sidecar proof verifies for the DID and names an update, not {}",
            u.len()
        )
    });
    let cids = BTreeSet::from([genesis_cid(fixture), Cid::from(update).to_string()]);
    assert_eq!(cids.len(), 2, "two distinct objects: {cids:?}");
    cids
}

/// The CIDs a fake gateway was asked for, after checking that every request
/// asked for a raw block at `/ipfs/<cid>` and that no CID was asked twice.
/// Request order is not checked.
pub fn asked_cids(gateway: &Upstream) -> BTreeSet<String> {
    let mut asked = BTreeSet::new();
    for request in gateway.seen() {
        assert_eq!(request.query.as_deref(), Some("format=raw"), "{request:?}");
        assert_eq!(
            request.accept.as_deref(),
            Some("application/vnd.ipld.raw"),
            "{request:?}"
        );
        let cid = request
            .path
            .strip_prefix("/ipfs/")
            .unwrap_or_else(|| panic!("a CID path: {request:?}"));
        assert!(asked.insert(cid.to_string()), "asked twice: {request:?}");
    }
    asked
}

/// A scratch directory under the system temporary directory, removed when
/// dropped (on a panic too). Its name carries `tag`, the process id and a
/// per-process counter, so two tests of one binary, which run on threads of
/// one process, never share a directory, even with the same tag. `tag` is a
/// label for the caller (the CLI tests pass their own name, the chain-capture
/// tests a short label), so a directory left by a killed run can be traced to
/// the test that made it.
pub struct Scratch(PathBuf);

impl Scratch {
    /// A fresh, empty directory: one left by an earlier process with the same
    /// id is removed first.
    pub fn new(tag: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("did-btcr2-test-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
        Self(dir)
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
