//! The built `did-btcr2` binary's `update` and `deactivate` on a DID whose
//! content is held only in CAS, with `--ipfs-gateway` and no `--sidecar`: the
//! resolve before the write fetches the genesis document, the CAS Announcement
//! and the update from the gateway. Every upstream is a loopback server on
//! `127.0.0.1` (a fake Esplora serving the chain fixture plus the funding and
//! broadcast routes, a fake IPFS gateway), and the binary runs with the proxy
//! variables removed from its environment, so the one broadcast is answered by
//! the fake rather than carried to a proxy. What `--sidecar-out` holds
//! afterwards is pinned: only the new update, so a later resolve needs the
//! same gateway.

#[path = "../../did-btcr2-client/tests/support/upstream.rs"]
mod upstream;

use std::path::PathBuf;
use std::process::{Output, Stdio};

use did_btcr2::Update;
use did_btcr2::error::ErrorCode;
use esploda::bitcoin::blockdata::opcodes::all::{OP_PUSHBYTES_32, OP_RETURN};
use serde_json::Value;
use upstream::{
    Reply, Seen, asked_cids, cas_cids_by_role, chain_fixture, fake_esplora, fake_esplora_with,
    fake_gateway, fixture_did, loopback_command, test_suite_json_or_skip,
};

/// The cause the binary prints when a resolve needs content from CAS and no
/// gateway is configured for the DID's network.
const MISSING_ENDPOINT: &str =
    "  Caused by: no CAS endpoint (IPFS gateway) is configured for network `regtest`";

/// A scratch directory, removed when dropped (on a panic too).
struct Scratch(PathBuf);

impl Scratch {
    /// A fresh directory under the system temporary directory, named by `tag`
    /// and the process id. The tests of one binary run on threads of one
    /// process and share its id, so each test passes its own function name as
    /// `tag`: only the tag keeps their directories apart.
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "did-btcr2-cli-cas-write-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run the built binary with `args`, with no key and no proxy variable in its
/// environment and no stdin.
fn did_btcr2(args: &[&str]) -> Output {
    loopback_command(env!("CARGO_BIN_EXE_did-btcr2"))
        .args(args)
        .env_remove("DIDBTCR2_KEY")
        .env_remove("DIDBTCR2_BEACON_KEY")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("run did-btcr2 {args:?}: {e}"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("the binary writes UTF-8")
}

/// The routes the write path needs beyond the chain fixture: one confirmed
/// UTXO for any address (at block 500, below the fixture's tip), and a
/// broadcast answered with the txid of the posted transaction.
fn write_routes(seen: &Seen) -> Option<Reply> {
    if seen.method == "POST" && seen.path == "/tx" {
        return Some(Reply::ok(posted_tx(seen).txid().to_string()));
    }
    if seen.method == "GET" && seen.path.starts_with("/address/") && seen.path.ends_with("/utxo") {
        let utxos = serde_json::json!([{
            "txid": "0000000000000000000000000000000000000000000000000000000000000001",
            "vout": 0,
            "value": 100_000u64,
            "status": {"confirmed": true, "block_height": 500},
        }]);
        return Some(Reply::ok(utxos.to_string()));
    }
    None
}

/// The transaction a `POST /tx` carried: ASCII hex of its consensus encoding.
fn posted_tx(seen: &Seen) -> esploda::bitcoin::Transaction {
    let raw = hex::decode(&seen.body).expect("the client posts ASCII hex");
    esploda::bitcoin::consensus::encode::deserialize(&raw)
        .expect("the client posts a consensus-encoded transaction")
}

/// The 32 bytes a beacon signal commits to: its last output is exactly
/// `OP_RETURN <32-byte push>`.
fn signal_payload(tx: &esploda::bitcoin::Transaction) -> [u8; 32] {
    let script = tx
        .output
        .last()
        .expect("a beacon signal has outputs")
        .script_pubkey
        .as_bytes();
    assert_eq!(script.len(), 34, "OP_RETURN and a 32-byte push: {script:?}");
    assert_eq!(script[0], OP_RETURN.to_u8(), "{script:?}");
    assert_eq!(script[1], OP_PUSHBYTES_32.to_u8(), "{script:?}");
    script[2..].try_into().expect("32 bytes")
}

/// Regtest `qfmlfxut` (test-suite set 09b): live at version 2 after one
/// update announced through a CAS Beacon, its genesis document, announcement
/// and update all held only in CAS.
struct Vector {
    /// The chain fixture.
    fixture: Value,
    /// The DID.
    did: String,
    /// The vendor's genesis secret key, 64 hex digits (public test data).
    key_hex: String,
    /// The address of the DID's P2WPKH Singleton beacon.
    p2wpkh: String,
    /// The vector's `resolve/output.json`: the version-2 document.
    output: Value,
}

/// The vector, or `None` when the test-suite submodule is absent and not
/// required.
fn vector() -> Option<Vector> {
    let output = test_suite_json_or_skip("regtest/x1/qfmlfxut/resolve/output.json")?;
    let other = test_suite_json_or_skip("regtest/x1/qfmlfxut/other.json")?;
    let key_hex = other["genesisKeys"]["secret"]
        .as_str()
        .expect("other.json carries the genesis secret")
        .to_string();
    assert!(
        key_hex.len() == 64 && key_hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "64 hex digits: {key_hex}"
    );
    let fixture = chain_fixture("regtest", "x1", "qfmlfxut");
    let did = fixture_did(&fixture);
    let p2wpkh = output["didDocument"]["service"]
        .as_array()
        .expect("the document lists services")
        .iter()
        .find(|s| {
            s["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#initialP2WPKH"))
        })
        .and_then(|s| s["serviceEndpoint"].as_str())
        .and_then(|endpoint| endpoint.strip_prefix("bitcoin:"))
        .expect("a P2WPKH Singleton beacon with a bitcoin: endpoint")
        .to_string();
    assert!(
        fixture["addresses"].get(&p2wpkh).is_some(),
        "the chain fixture records {p2wpkh}"
    );
    Some(Vector {
        fixture,
        did,
        key_hex,
        p2wpkh,
        output,
    })
}

/// Write the vector's secret key to a key file in `scratch`.
fn key_file(scratch: &Scratch, v: &Vector) -> PathBuf {
    let path = scratch.0.join("key.hex");
    std::fs::write(&path, format!("{}\n", v.key_hex))
        .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    path
}

/// Write the update's patch to `scratch`: remove `capabilityDelegation`.
/// Removing the optional property depends on no array index and repeats no
/// entry of a verification relationship, which DID Core makes a set
/// (appending `#initialKey` to one would repeat it). No service is added
/// because its URL would trip this file's no-URL check.
fn patch_file(scratch: &Scratch) -> PathBuf {
    let path = scratch.0.join("patch.json");
    let patch = serde_json::json!([{"op": "remove", "path": "/capabilityDelegation"}]);
    std::fs::write(&path, patch.to_string())
        .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    path
}

/// The funding request for the beacon address.
fn utxo_path(v: &Vector) -> String {
    format!("/address/{}/utxo", v.p2wpkh)
}

/// Assert a dry run's outcome: success, the dry-run lines, the gateway asked
/// for exactly the role-built CIDs, one funding request and no broadcast.
fn assert_dry_run(
    out: &Output,
    v: &Vector,
    esplora: &upstream::Upstream,
    gateway: &upstream::Upstream,
) {
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(
        out.status.success(),
        "exit {:?}; stderr: {stderr}",
        out.status.code()
    );
    assert!(
        stdout.starts_with("dry-run: tx not broadcast\n"),
        "{stdout}"
    );
    assert!(stdout.lines().any(|l| l.starts_with("txid: ")), "{stdout}");
    assert_eq!(asked_cids(gateway), cas_cids_by_role(&v.fixture, "regtest"));
    let seen = esplora.seen();
    assert!(!seen.iter().any(|r| r.method == "POST"), "{seen:?}");
    assert_eq!(
        seen.iter().filter(|r| r.path == utxo_path(v)).count(),
        1,
        "{seen:?}"
    );
}

#[test]
fn update_dry_run_fetches_the_did_from_the_gateway_with_no_sidecar() {
    let Some(v) = vector() else { return };
    let scratch = Scratch::new("update_dry_run_fetches_the_did_from_the_gateway_with_no_sidecar");
    assert!(v.output["didDocument"]["capabilityDelegation"].is_array());
    let (key, patch) = (key_file(&scratch, &v), patch_file(&scratch));
    let esplora = fake_esplora_with(&v.fixture, write_routes);
    let gateway = fake_gateway("regtest");
    let (esplora_url, gateway_url) = (esplora.base_url(), gateway.base_url());

    let out = did_btcr2(&[
        "update",
        &v.did,
        "--patch",
        patch.to_str().expect("a UTF-8 path"),
        "--key-file",
        key.to_str().expect("a UTF-8 path"),
        "--esplora-url",
        &esplora_url,
        "--ipfs-gateway",
        &gateway_url,
        "--dry-run",
    ]);

    assert_dry_run(&out, &v, &esplora, &gateway);
}

#[test]
fn deactivate_dry_run_fetches_the_did_from_the_gateway_with_no_sidecar() {
    let Some(v) = vector() else { return };
    let scratch =
        Scratch::new("deactivate_dry_run_fetches_the_did_from_the_gateway_with_no_sidecar");
    let key = key_file(&scratch, &v);
    let esplora = fake_esplora_with(&v.fixture, write_routes);
    let gateway = fake_gateway("regtest");
    let (esplora_url, gateway_url) = (esplora.base_url(), gateway.base_url());

    let out = did_btcr2(&[
        "deactivate",
        &v.did,
        "--key-file",
        key.to_str().expect("a UTF-8 path"),
        "--esplora-url",
        &esplora_url,
        "--ipfs-gateway",
        &gateway_url,
        "--dry-run",
    ]);

    assert_dry_run(&out, &v, &esplora, &gateway);
}

#[test]
fn update_broadcast_on_loopback_writes_only_the_new_update_to_sidecar_out() {
    let Some(v) = vector() else { return };
    let scratch =
        Scratch::new("update_broadcast_on_loopback_writes_only_the_new_update_to_sidecar_out");
    assert!(v.output["didDocument"]["capabilityDelegation"].is_array());
    let (key, patch) = (key_file(&scratch, &v), patch_file(&scratch));
    let out_path = scratch.0.join("out.json");
    let esplora = fake_esplora_with(&v.fixture, write_routes);
    let gateway = fake_gateway("regtest");
    let (esplora_url, gateway_url) = (esplora.base_url(), gateway.base_url());

    let out = did_btcr2(&[
        "update",
        &v.did,
        "--patch",
        patch.to_str().expect("a UTF-8 path"),
        "--key-file",
        key.to_str().expect("a UTF-8 path"),
        "--esplora-url",
        &esplora_url,
        "--ipfs-gateway",
        &gateway_url,
        "--yes",
        "--sidecar-out",
        out_path.to_str().expect("a UTF-8 path"),
    ]);

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(
        out.status.success(),
        "exit {:?}; stderr: {stderr}",
        out.status.code()
    );
    assert_eq!(
        asked_cids(&gateway),
        cas_cids_by_role(&v.fixture, "regtest")
    );
    let seen = esplora.seen();
    let posts: Vec<&Seen> = seen.iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 1, "one broadcast: {seen:?}");
    assert_eq!(posts[0].path, "/tx", "{seen:?}");
    let tx = posted_tx(posts[0]);
    let broadcast_line = format!("broadcast txid: {}", tx.txid());
    let wrote_line = format!("wrote sidecar: {}", out_path.display());
    assert!(stdout.lines().any(|l| l == broadcast_line), "{stdout}");
    assert!(stdout.lines().any(|l| l == wrote_line), "{stdout}");

    // Today's documented behavior (help text and README): content fetched
    // through the gateway is not written, so the file holds only the new
    // update.
    let written: Value = serde_json::from_slice(
        &std::fs::read(&out_path).unwrap_or_else(|e| panic!("read {}: {e}", out_path.display())),
    )
    .expect("the sidecar is JSON");
    let object = written.as_object().expect("the sidecar is an object");
    assert_eq!(
        object.keys().collect::<Vec<_>>(),
        vec!["updates"],
        "{written}"
    );
    assert!(object.get("genesisDocument").is_none(), "{written}");
    assert!(object.get("casUpdates").is_none(), "{written}");
    let updates = object["updates"].as_array().expect("updates is an array");
    assert_eq!(updates.len(), 1, "{written}");
    let element = &updates[0];
    // Version 3: the write resolved version 2, which needed the CAS-delivered
    // update.
    assert_eq!(
        element["targetVersionId"],
        serde_json::json!(3),
        "{written}"
    );
    // The element is the update the broadcast transaction commits to.
    let update =
        Update::from_json_value(element.clone()).expect("the sidecar holds a signed update");
    assert_eq!(&signal_payload(&tx), update.json_document_hash().as_bytes());

    // The failure comes from the genesis round: the file holds no
    // `genesisDocument`, so the resolver asks for the genesis document first
    // and, with no CAS endpoint, fails with the not-found code before the
    // CAS-delivered update or the announcement is looked up.
    let fresh = fake_esplora(&v.fixture);
    let fresh_url = fresh.base_url();
    let resolved = did_btcr2(&[
        "resolve",
        &v.did,
        "--sidecar",
        out_path.to_str().expect("a UTF-8 path"),
        "--esplora-url",
        &fresh_url,
    ]);
    let (stdout, stderr) = (text(&resolved.stdout), text(&resolved.stderr));
    assert!(!resolved.status.success(), "stdout: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.lines().any(|l| l == MISSING_ENDPOINT), "{stderr}");
    assert!(
        stderr.ends_with(&format!("  Code: {}\n", ErrorCode::NotFound.name())),
        "{stderr}"
    );
}

#[test]
fn update_dry_run_without_a_gateway_names_the_missing_cas_endpoint_before_funding() {
    let Some(v) = vector() else { return };
    let scratch = Scratch::new(
        "update_dry_run_without_a_gateway_names_the_missing_cas_endpoint_before_funding",
    );
    let (key, patch) = (key_file(&scratch, &v), patch_file(&scratch));
    let esplora = fake_esplora_with(&v.fixture, write_routes);
    let esplora_url = esplora.base_url();

    let out = did_btcr2(&[
        "update",
        &v.did,
        "--patch",
        patch.to_str().expect("a UTF-8 path"),
        "--key-file",
        key.to_str().expect("a UTF-8 path"),
        "--esplora-url",
        &esplora_url,
        "--dry-run",
    ]);

    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "stdout: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.lines().any(|l| l == MISSING_ENDPOINT), "{stderr}");
    assert!(
        stderr.ends_with(&format!("  Code: {}\n", ErrorCode::NotFound.name())),
        "{stderr}"
    );
    let seen = esplora.seen();
    assert!(!seen.iter().any(|r| r.path.ends_with("/utxo")), "{seen:?}");
    assert!(!seen.iter().any(|r| r.method == "POST"), "{seen:?}");
}
