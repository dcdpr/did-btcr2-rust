//! The built `did-btcr2` binary resolving a DID whose genesis document and
//! updates are delivered through content-addressed storage, with no
//! `--sidecar`: `--ipfs-gateway` names where to fetch them. Every upstream is a
//! loopback server on `127.0.0.1` (a fake Esplora serving the chain fixture, a
//! fake IPFS gateway serving the CAS fixture objects), and the binary runs with
//! the proxy variables removed from its environment, so no request goes to a
//! real gateway or Esplora, or to a proxy.

#[path = "../../did-btcr2-client/tests/support/upstream.rs"]
mod upstream;

use std::collections::BTreeSet;
use std::process::Output;

use did_btcr2::error::ErrorCode;
use upstream::{
    CAS_BEACON_IDS, PROXY_VARS, Reply, Upstream, announcement_cid, asked_cids,
    assert_matches_resolve_output, cas_cids_by_role, chain_fixture, fake_esplora, fake_gateway,
    fake_gateway_without, fixture_did, loopback_command, test_suite_json_or_skip,
};

/// The regtest chain fixture of a DID whose genesis document and two updates
/// are delivered only through CAS, announced by Singleton beacon signals; the
/// last update deactivates it.
fn cas_delivered_fixture() -> serde_json::Value {
    chain_fixture("regtest", "x1", "qtg5vcwk")
}

/// Run the built binary with `args`, with no proxy variable in its
/// environment.
fn did_btcr2(args: &[&str]) -> Output {
    loopback_command(env!("CARGO_BIN_EXE_did-btcr2"))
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
fn loopback_command_removes_every_proxy_variable() {
    let command = loopback_command(env!("CARGO_BIN_EXE_did-btcr2"));
    let removed: BTreeSet<&str> = command
        .get_envs()
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| name.to_str().expect("a UTF-8 name"))
        .collect();
    assert_eq!(removed, BTreeSet::from(PROXY_VARS));
}

/// Why the binary runs through `loopback_command`: it honors a proxy named in
/// its environment, loopback included, so its requests go to the proxy and
/// never reach the fakes.
#[test]
fn a_proxy_in_the_environment_takes_the_binarys_requests_from_the_fakes() {
    let fixture = cas_delivered_fixture();
    let did = fixture_did(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");
    let proxy = Upstream::serve(|_, _| Reply::status(502));
    let (esplora_url, gateway_url) = (esplora.base_url(), gateway.base_url());

    let out = loopback_command(env!("CARGO_BIN_EXE_did-btcr2"))
        .env("HTTPS_PROXY", proxy.base_url())
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args([
            "resolve",
            &did,
            "--esplora-url",
            &esplora_url,
            "--ipfs-gateway",
            &gateway_url,
        ])
        .output()
        .expect("run did-btcr2");

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "stdout: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        !proxy.seen().is_empty(),
        "the proxy was asked; stderr: {stderr}"
    );
    assert!(esplora.seen().is_empty(), "{:?}", esplora.seen());
    assert!(gateway.seen().is_empty(), "{:?}", gateway.seen());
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

/// Each DID's genesis document, CAS Announcement and update are held only by
/// the gateway, and the binary asks it for exactly those three. The printed
/// result is checked against the vector's `resolve/output.json`, read from
/// the test-suite submodule; `updated` is left out because the resolver does
/// not emit it yet, and `confirmations` because it counts from the fake's tip.
#[test]
fn resolve_fetches_a_cas_beacon_did_through_the_gateway_without_a_sidecar() {
    for id in CAS_BEACON_IDS {
        let Some(output) = test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
        else {
            return;
        };
        let fixture = chain_fixture("regtest", "x1", id);
        let did = fixture_did(&fixture);
        let esplora = fake_esplora(&fixture);
        let gateway = fake_gateway("regtest");

        let out = resolve(&did, &esplora, &["--ipfs-gateway", &gateway.base_url()]);

        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(
            out.status.success(),
            "{id}: exit {:?}; stderr: {stderr}",
            out.status.code()
        );
        let printed: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is JSON");
        assert_matches_resolve_output(
            id,
            &printed["didDocument"],
            &printed["didDocumentMetadata"],
            &output,
        );
        assert_eq!(
            asked_cids(&gateway),
            cas_cids_by_role(&fixture, "regtest"),
            "{id}"
        );
    }
}

#[test]
fn resolve_of_a_cas_beacon_did_whose_announcement_the_gateway_lacks_prints_missing_update_data() {
    let fixture = chain_fixture("regtest", "x1", "qfmlfxut");
    let did = fixture_did(&fixture);
    let announcement = announcement_cid(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway_without("regtest", BTreeSet::from([announcement.clone()]));

    let out = resolve(&did, &esplora, &["--ipfs-gateway", &gateway.base_url()]);

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "stdout: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.ends_with(&format!(
            "  Code: {}\n",
            ErrorCode::MissingUpdateData.name()
        )),
        "{stderr}"
    );
    assert!(asked_cids(&gateway).contains(&announcement));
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
