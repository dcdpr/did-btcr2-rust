//! The built `did-btcr2` binary resolving a DID whose genesis document and
//! updates are delivered through content-addressed storage, with no
//! `--sidecar`: `--ipfs-gateway` names where to fetch them. Every upstream is a
//! loopback server on `127.0.0.1` (a fake Esplora serving the chain fixture, a
//! fake IPFS gateway serving the CAS fixture objects); no test contacts a real
//! gateway or Esplora.

#[path = "../../did-btcr2-client/tests/support/upstream.rs"]
mod upstream;

use std::process::{Command, Output};

use upstream::{Reply, Upstream, chain_fixture, fake_esplora, fake_gateway, fixture_did};

/// The regtest chain fixture of a DID whose genesis document is in CAS and
/// whose deactivation is announced through a CAS beacon.
fn cas_delivered_fixture() -> serde_json::Value {
    chain_fixture("regtest", "x1", "qtg5vcwk")
}

/// Run the built binary with `args`.
fn did_btcr2(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_did-btcr2"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run did-btcr2 {args:?}: {e}"))
}

/// `resolve <did> --esplora-url <esplora>`, plus `extra`; never a sidecar.
fn resolve(did: &str, esplora: &Upstream, extra: &[&str]) -> Output {
    let esplora_url = esplora.base_url();
    let mut args = vec!["resolve", did, "--esplora-url", &esplora_url];
    args.extend_from_slice(extra);
    did_btcr2(&args)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("the binary writes UTF-8")
}

#[test]
fn resolve_fetches_a_cas_delivered_did_through_the_gateway_without_a_sidecar() {
    let fixture = cas_delivered_fixture();
    let did = fixture_did(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");

    let out = resolve(&did, &esplora, &["--ipfs-gateway", &gateway.base_url()]);

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(
        out.status.success(),
        "exit {:?}; stderr: {stderr}",
        out.status.code()
    );
    let printed: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is JSON");
    assert_eq!(
        printed["didDocumentMetadata"]["deactivated"],
        serde_json::json!(true),
        "{stdout}"
    );
    let seen = gateway.seen();
    assert!(!seen.is_empty(), "the gateway was asked");
    for request in &seen {
        assert!(request.path.starts_with("/ipfs/"), "{request:?}");
        assert_eq!(request.query.as_deref(), Some("format=raw"), "{request:?}");
        assert_eq!(
            request.accept.as_deref(),
            Some("application/vnd.ipld.raw"),
            "{request:?}"
        );
    }
}

#[test]
fn resolve_without_a_gateway_names_the_missing_cas_endpoint() {
    let fixture = cas_delivered_fixture();
    let did = fixture_did(&fixture);
    let esplora = fake_esplora(&fixture);

    let out = resolve(&did, &esplora, &[]);

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "stdout: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.lines().any(|line| line
            == "  Caused by: no CAS endpoint (IPFS gateway) is configured for network `regtest`"),
        "{stderr}"
    );
    assert!(stderr.ends_with("  Code: NOT_FOUND\n"), "{stderr}");
}

/// A gateway that cannot answer is a failed request, not missing content: the
/// CLI prints the failure and no specification code.
#[test]
fn a_failing_gateway_is_not_reported_as_missing_data() {
    let fixture = cas_delivered_fixture();
    let did = fixture_did(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = Upstream::serve(|_, _| Reply::status(500));

    let out = resolve(&did, &esplora, &["--ipfs-gateway", &gateway.base_url()]);

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "stdout: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("a content-addressed storage request failed"),
        "{stderr}"
    );
    assert!(!stderr.contains("Code:"), "{stderr}");
    assert!(!gateway.seen().is_empty(), "the gateway was asked");
}

/// A gateway URL carrying a credential is refused while the arguments are
/// parsed, naming the flag and not the value, before any request.
#[test]
fn a_gateway_with_a_credential_is_refused_without_echo() {
    let fixture = cas_delivered_fixture();
    let did = fixture_did(&fixture);
    let esplora = fake_esplora(&fixture);

    let out = resolve(
        &did,
        &esplora,
        &["--ipfs-gateway", "https://u:p@127.0.0.1:1"],
    );

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "stdout: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("--ipfs-gateway <url>"), "{stderr}");
    assert!(!stderr.contains("u:p"), "{stderr}");
    assert!(esplora.seen().is_empty(), "no Esplora request was made");
}
