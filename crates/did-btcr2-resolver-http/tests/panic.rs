//! What the process-wide panic hook does, observed from outside the process.
//!
//! `abort_on_unhandled_panic` ends the process on a panic outside the request
//! handler, and an abort cannot be observed from inside the process that
//! aborts. It also replaces the panic hook of the whole process, so it must
//! not be installed in a test process other tests share. Each test therefore
//! runs its own test binary again as a child, filtered to itself and marked
//! by an environment variable; the child installs the hook and does the work,
//! and the parent asserts on the child's exit status and stderr.

use std::num::{NonZeroU64, NonZeroUsize};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use did_btcr2::document::{
    Document, DocumentMetadata, InitialDocument, ResolutionOptions, ResolutionResult,
};
use did_btcr2::identifier::Did;
use did_btcr2_resolver_http::{Resolve, abort_on_unhandled_panic, serve};

/// Set in a child's environment: the test does the child's work instead of
/// spawning one.
const CHILD_ENV: &str = "DID_BTCR2_RESOLVER_HTTP_PANIC_CHILD";

/// The line the hook writes before it aborts.
const ABORT_LINE: &str =
    "panic outside a request handler; aborting so the supervisor restarts the process";

/// A regtest key-based DID; the scripted resolver never touches a network.
const VALID_DID: &str = "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";

/// The end of the panicking request's query, far past what a log line keeps.
const QUERY_TAIL: &str = "noCache=false";

/// The initial document of a key-based DID as a resolution result, with the
/// core's `contentType` and a version-1 metadata triple.
fn ok_result(did: &Did) -> ResolutionResult {
    let document = Document::from(
        InitialDocument::from_did(did, &ResolutionOptions::default())
            .expect("a k1 DID generates its initial document"),
    );
    let document_metadata = DocumentMetadata::new(NonZeroU64::MIN, 0);
    let mut result = ResolutionResult::new(document, document_metadata);
    result.resolution_metadata.content_type = Some("application/did".to_string());
    result
}

/// A resolver that panics on its first call and answers the DID's initial
/// document after.
#[derive(Clone)]
struct PanicsOnce(Arc<AtomicBool>);

impl Resolve for PanicsOnce {
    fn resolve(
        &self,
        did: &Did,
        _: ResolutionOptions,
    ) -> Result<ResolutionResult, did_btcr2_client::Error> {
        if !self.0.swap(true, Ordering::SeqCst) {
            panic!("scripted panic on the first resolution");
        }
        Ok(ok_result(did))
    }
}

/// Whether this process is a child spawned by [`run_child`].
fn is_child() -> bool {
    std::env::var_os(CHILD_ENV).is_some()
}

/// Run this test binary again, filtered to exactly `test_name`, as a child
/// marked by [`CHILD_ENV`], and collect its exit status and output.
fn run_child(test_name: &str) -> Output {
    Command::new(std::env::current_exe().expect("the test binary's path"))
        .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .output()
        .expect("run the test binary as a child")
}

/// A panic on a thread the handler does not run on — the shape of the shell
/// library's connection pool panicking when the OS refuses it a thread —
/// aborts the process by SIGABRT, after the panic's own message reaches
/// stderr. Installing the hook twice installs it once: the abort line is
/// written a single time.
#[cfg(unix)]
#[test]
fn an_unhandled_panic_aborts_the_process() {
    if is_child() {
        abort_on_unhandled_panic();
        abort_on_unhandled_panic();
        let panicking = std::thread::spawn(|| panic!("scripted panic outside the handler"));
        // The abort ends the process before `join` returns. If it ever does
        // return, the child exits 0 and the parent's signal assertion fails
        // with the child's stderr shown.
        let _ = panicking.join();
        return;
    }

    use std::os::unix::process::ExitStatusExt as _;
    let output = run_child("an_unhandled_panic_aborts_the_process");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.signal(),
        Some(6),
        "the child ends by SIGABRT ({:?}); stderr:\n{stderr}",
        output.status
    );
    assert!(
        stderr.contains("scripted panic outside the handler"),
        "the original panic message reaches stderr first; stderr:\n{stderr}"
    );
    assert_eq!(
        stderr.matches(ABORT_LINE).count(),
        1,
        "the hook is installed once and writes its line once; stderr:\n{stderr}"
    );
}

/// With the hook installed, a panic inside the request handler is still
/// caught by the worker: the request is answered 500 `INTERNAL_ERROR`, the
/// same worker serves the next request, and the process does not abort.
#[test]
fn a_handler_panic_is_answered_and_does_not_abort() {
    if is_child() {
        // The hook is installed here, so a failed assertion in the child
        // aborts it rather than unwinding; the parent then reports a failed
        // `status.success()` with the child's stderr.
        abort_on_unhandled_panic();
        let server =
            Arc::new(tiny_http::Server::http("127.0.0.1:0").expect("bind an ephemeral port"));
        let addr = server.server_addr().to_ip().expect("TCP listener");
        let workers = serve(
            Arc::clone(&server),
            NonZeroUsize::MIN,
            PanicsOnce(Arc::new(AtomicBool::new(false))),
        );
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        let url = format!("http://{addr}/1.0/identifiers/{VALID_DID}");

        // Empty pairs are skipped, so this long query is a valid one and the
        // request reaches the resolver.
        let long_query = format!("{url}?{}{QUERY_TAIL}", "&".repeat(5000));
        let mut resp = agent
            .get(&long_query)
            .header("Accept", "application/did-resolution")
            .call()
            .expect("the panicking request is still answered");
        assert_eq!(resp.status().as_u16(), 500);
        let body: serde_json::Value =
            serde_json::from_str(&resp.body_mut().read_to_string().expect("body")).expect("JSON");
        assert_eq!(
            body["didResolutionMetadata"]["error"]["type"],
            "https://www.w3.org/ns/did#INTERNAL_ERROR"
        );

        let mut resp = agent
            .get(&url)
            .header("Accept", "application/did-resolution")
            .call()
            .expect("the worker is still serving");
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value =
            serde_json::from_str(&resp.body_mut().read_to_string().expect("body")).expect("JSON");
        assert_eq!(body["didDocument"]["id"], VALID_DID);

        server.unblock();
        for worker in workers {
            worker
                .join()
                .expect("the worker exits normally, not by the panic");
        }
        return;
    }

    let output = run_child("a_handler_panic_is_answered_and_does_not_abort");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the child serves both requests and exits cleanly ({:?}); stderr:\n{stderr}",
        output.status
    );
    let panic_line = stderr
        .lines()
        .find(|line| line.contains("handler panicked on"))
        .unwrap_or_else(|| panic!("the worker caught the handler's panic; stderr:\n{stderr}"));
    assert!(
        panic_line.contains(VALID_DID) && panic_line.len() < 1200,
        "the panic line names the target, cut; the line:\n{panic_line}"
    );
    assert!(
        !stderr.contains(QUERY_TAIL),
        "no line has the end of the long query; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains(ABORT_LINE),
        "a handler panic does not abort; stderr:\n{stderr}"
    );
}
