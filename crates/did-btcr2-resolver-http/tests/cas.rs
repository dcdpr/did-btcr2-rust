//! The binding's CAS endpoint and its SMT sidecar path, end to end: `handle`
//! runs in-process over a real `ClientResolver`, and only Esplora and the IPFS
//! gateways are loopback fakes on 127.0.0.1 (no test contacts a real one).
//!
//! These rows live apart from `conformance.rs`, which answers through a
//! scripted `Resolve` with no port, thread or network, so a CAS row there
//! would prove nothing; and apart from `post.rs`, whose tests `guard.rs`
//! lists. The POST rows here are those that need a real resolver (a DID
//! delivered through CAS, or an SMT-beacon DID whose SMT Proofs the body's
//! sidecar carries), while `post.rs` keeps the POST rules a scripted resolver
//! can answer. They are binding rules, not rows of the W3C suite, which
//! `guard.rs` scans `conformance.rs` and `schema.rs` for.

#[path = "../../did-btcr2-client/tests/support/upstream.rs"]
mod upstream;

use std::collections::{BTreeSet, HashMap};

use did_btcr2::error::ErrorCode;
use did_btcr2::identifier::{Did, DidComponents, DidVersion, IdType, Network};
use did_btcr2_client::UreqTransport;
use did_btcr2_resolver_http::{ClientResolver, Request, Response, handle};
use serde_json::{Value, json};
use upstream::{
    Reply, Upstream, asked_cids, chain_fixture, fake_esplora, fake_gateway, fixture_did,
    singleton_cids_by_role,
};

const FULL: &str = "application/did-resolution";

/// The detail suffix a resolver with no CAS endpoint for `network` adds.
fn missing_endpoint(network: &str) -> String {
    format!("no CAS endpoint (IPFS gateway) is configured for network `{network}`")
}

/// A GET request. The request-target is split on the first `?` exactly as
/// the `tiny_http` shell splits it.
fn get(path: &str, headers: &[(&str, &str)]) -> Request {
    request("GET", path, headers)
}

fn request(method: &str, path: &str, headers: &[(&str, &str)]) -> Request {
    let (path, query) = path
        .split_once('?')
        .map(|(p, q)| (p.to_string(), Some(q.to_string())))
        .unwrap_or((path.to_string(), None));
    Request {
        method: method.into(),
        path,
        query,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: Vec::new(),
    }
}

fn resolve_path(did: &str) -> String {
    format!("/1.0/identifiers/{did}")
}

/// A GET for `did` asking for the full resolution result.
fn full(did: &str) -> Request {
    get(&resolve_path(did), &[("Accept", FULL)])
}

/// A POST for `did` asking for the full resolution result, with `body` as
/// its JSON options.
fn post_full(did: &str, body: &[u8]) -> Request {
    let mut req = request(
        "POST",
        &resolve_path(did),
        &[("Accept", FULL), ("Content-Type", "application/json")],
    );
    req.body = body.to_vec();
    req
}

/// POST bodies that carry no update data: the empty body and `{}` (default
/// options, no sidecar), and `{"sidecar": {}}` (a sidecar with no genesis
/// document, updates or `casUpdates`, so the genesis document, the CAS
/// Announcement and the update must still come from the gateway).
const BODIES_WITHOUT_UPDATE_DATA: [&[u8]; 3] = [b"", b"{}", br#"{"sidecar": {}}"#];

fn body(resp: &Response) -> Value {
    serde_json::from_slice(&resp.body).expect("body is JSON")
}

fn body_text(resp: &Response) -> &str {
    std::str::from_utf8(&resp.body).expect("body is UTF-8")
}

fn error_type(resp: &Response) -> String {
    body(resp)["didResolutionMetadata"]["error"]["type"]
        .as_str()
        .expect("error.type is a string")
        .to_string()
}

fn error_detail(resp: &Response) -> String {
    body(resp)["didResolutionMetadata"]["error"]["detail"]
        .as_str()
        .expect("error.detail is a string")
        .to_string()
}

/// A production resolver whose Esplora for each listed network is the given
/// fake, and whose IPFS gateway for each listed network is the given fake. Its
/// transport ignores the proxy environment, so the requests reach the fakes.
fn resolver(esplora: &[(&str, &Upstream)], gateways: &[(&str, &Upstream)]) -> ClientResolver {
    let urls = |pairs: &[(&str, &Upstream)]| -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(network, upstream)| (network.to_string(), upstream.base_url()))
            .collect()
    };
    ClientResolver::new_with_transport(urls(esplora), UreqTransport::without_proxy())
        .with_gateways(urls(gateways))
        .expect("loopback gateway URLs pass the rule")
}

/// The regtest DID whose one update is delivered only through CAS (not
/// deactivated).
fn regtest_update_from_cas() -> Value {
    chain_fixture("regtest", "k1", "qgphrh53")
}

/// The DID on `network` whose genesis document and two updates are delivered
/// only through CAS, the last update deactivating it.
fn deactivated_from_cas(network: &str) -> Value {
    let id = match network {
        "regtest" => "qtg5vcwk",
        "signet" => "qxtpqesc",
        "mutinynet" => "q5k5xn0z",
        other => panic!("no CAS-delivered deactivated fixture for {other}"),
    };
    chain_fixture(network, "x1", id)
}

/// A GET with no sidecar resolves a DID whose update is only in CAS, through
/// its network's gateway, which is asked for exactly the updates the
/// fixture's Singleton Beacon signals commit to (a k1 DID's initial document
/// is built from its key, not fetched).
#[test]
fn a_get_with_no_sidecar_resolves_a_cas_delivered_did() {
    let fixture = regtest_update_from_cas();
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    let deactivated = &body(&resp)["didDocumentMetadata"]["deactivated"];
    assert!(
        deactivated.is_null() || deactivated == &Value::Bool(false),
        "{deactivated}"
    );
    assert_eq!(asked_cids(&gateway), singleton_cids_by_role(&fixture));
}

/// A DID deactivated by an update delivered only through CAS answers 410,
/// after asking the gateway for exactly its genesis document and the updates
/// its Singleton Beacon signals commit to.
#[test]
fn a_cas_delivered_deactivated_did_answers_410() {
    let fixture = deactivated_from_cas("regtest");
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(resp.status, 410, "{}", body_text(&resp));
    assert_eq!(
        body(&resp)["didDocumentMetadata"]["deactivated"],
        Value::Bool(true)
    );
    assert_eq!(asked_cids(&gateway), singleton_cids_by_role(&fixture));
}

/// One resolver with a gateway per network: each DID's content is fetched
/// only from its own network's gateway, which is asked for exactly that
/// DID's genesis document and updates.
#[test]
fn each_network_fetches_only_from_its_own_gateway() {
    let regtest = deactivated_from_cas("regtest");
    let signet = deactivated_from_cas("signet");
    let regtest_esplora = fake_esplora(&regtest);
    let signet_esplora = fake_esplora(&signet);
    let gateway_a = fake_gateway("regtest");
    let gateway_b = fake_gateway("signet");
    let resolver = resolver(
        &[("regtest", &regtest_esplora), ("signet", &signet_esplora)],
        &[("regtest", &gateway_a), ("signet", &gateway_b)],
    );

    for fixture in [&regtest, &signet] {
        let resp = handle(&full(&fixture_did(fixture)), &resolver);
        assert_eq!(resp.status, 410, "{}", body_text(&resp));
    }

    let expected_a = singleton_cids_by_role(&regtest);
    let expected_b = singleton_cids_by_role(&signet);
    assert!(
        expected_a.is_disjoint(&expected_b),
        "the two DIDs share no content: {expected_a:?} {expected_b:?}"
    );
    assert_eq!(asked_cids(&gateway_a), expected_a, "the regtest gateway");
    assert_eq!(asked_cids(&gateway_b), expected_b, "the signet gateway");
}

/// A network with an Esplora and no gateway has no CAS endpoint: a DID whose
/// genesis document is only in CAS answers 400 `MISSING_GENESIS_DOCUMENT`
/// naming the missing endpoint and the network, while the other networks'
/// gateways are not asked.
#[test]
fn a_network_with_no_gateway_answers_missing_genesis_document_naming_the_missing_endpoint() {
    let regtest = deactivated_from_cas("regtest");
    let signet = deactivated_from_cas("signet");
    let mutinynet = deactivated_from_cas("mutinynet");
    let regtest_esplora = fake_esplora(&regtest);
    let signet_esplora = fake_esplora(&signet);
    let mutinynet_esplora = fake_esplora(&mutinynet);
    let gateway_a = fake_gateway("regtest");
    let gateway_b = fake_gateway("signet");
    let resolver = resolver(
        &[
            ("regtest", &regtest_esplora),
            ("signet", &signet_esplora),
            ("mutinynet", &mutinynet_esplora),
        ],
        &[("regtest", &gateway_a), ("signet", &gateway_b)],
    );

    let resp = handle(&full(&fixture_did(&mutinynet)), &resolver);

    assert_eq!(resp.status, 400, "{}", body_text(&resp));
    assert_eq!(
        error_type(&resp),
        ErrorCode::MissingGenesisDocument.type_uri()
    );
    let detail = error_detail(&resp);
    assert!(detail.contains(&missing_endpoint("mutinynet")), "{detail}");
    assert!(gateway_a.seen().is_empty(), "{:?}", gateway_a.seen());
    assert!(gateway_b.seen().is_empty(), "{:?}", gateway_b.seen());
}

/// A DID whose update is only in CAS, on a network with no gateway, answers
/// 400 `MISSING_UPDATE_DATA` naming the missing endpoint and the network.
#[test]
fn missing_update_data_without_a_gateway_names_the_missing_endpoint() {
    let fixture = regtest_update_from_cas();
    let esplora = fake_esplora(&fixture);
    let other = fake_gateway("signet");
    let resolver = resolver(&[("regtest", &esplora)], &[("signet", &other)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(resp.status, 400, "{}", body_text(&resp));
    assert_eq!(error_type(&resp), ErrorCode::MissingUpdateData.type_uri());
    let detail = error_detail(&resp);
    assert!(detail.contains(&missing_endpoint("regtest")), "{detail}");
    assert!(other.seen().is_empty(), "{:?}", other.seen());
}

/// A gateway that fails is not missing data (did-btcr2/src/errors.md:16): it
/// answers 500 with the fixed category, and the gateway's address stays in
/// the operator diagnostic, never on the wire.
#[test]
fn a_gateway_failure_answers_internal_error_without_the_gateway_url() {
    let fixture = deactivated_from_cas("regtest");
    let esplora = fake_esplora(&fixture);
    let gateway = Upstream::serve(|_, _| Reply::status(502));
    let port = gateway
        .base_url()
        .rsplit_once(':')
        .map(|(_, port)| port.to_string())
        .expect("the base URL names a port");
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(resp.status, 500, "{}", body_text(&resp));
    assert_eq!(error_type(&resp), ErrorCode::InternalError.type_uri());
    assert_eq!(
        error_detail(&resp),
        "the content store could not be reached"
    );
    let text = body_text(&resp);
    assert!(!text.contains("127.0.0.1"), "{text}");
    assert!(!text.contains(&port), "{text}");
    let diagnostic = resp
        .diagnostic
        .as_deref()
        .expect("a 500 keeps a diagnostic");
    assert!(diagnostic.contains("HTTP 502"), "{diagnostic}");
    assert!(!gateway.seen().is_empty(), "the gateway was asked");
}

/// A gateway answering more than the content source reads for one object
/// answers 503, naming the bound the gateway source applied.
#[test]
fn an_oversized_gateway_answer_answers_503_naming_the_bound() {
    let fixture = deactivated_from_cas("regtest");
    let esplora = fake_esplora(&fixture);
    let gateway = Upstream::serve(|path, _| {
        if path.starts_with("/ipfs/") {
            Reply::ok(vec![b'x'; did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES + 1])
        } else {
            Reply::status(404)
        }
    });
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(resp.status, 503, "{}", body_text(&resp));
    assert_eq!(
        error_type(&resp),
        ErrorCode::ResourceLimitExceeded.type_uri()
    );
    let detail = error_detail(&resp);
    assert!(
        detail.contains(
            "larger than 4194304 bytes, the most the content source reads for one object"
        ),
        "{detail}"
    );
}

/// Genesis Documents a gateway serves that resolve.md:87 refuses as
/// `INVALID_DID_DOCUMENT`, each with the regtest `x1` DID minted over the raw
/// SHA-256 of its bytes (computed once with the core; this crate has no hash
/// function). The bytes hash to the CID, so they are used; a wrong DID would
/// make them not available instead, and the test would catch it.
const BAD_CAS_GENESIS: [(&str, &[u8], &str); 3] = [
    (
        "did:btcr2:x1qf7vlg0m7w2qumcvqd6aslq0jg662pg5u9xtgfaalt6sw7v8kfkv7rwvwc5",
        b"not json",
        "the supplied Genesis Document is not JSON",
    ),
    (
        "did:btcr2:x1qgyq48k59p2eaaszv695cq83znc6z8pldvp2gd0shhq4g4uwf4ljy2g5s4u",
        b"[1]",
        "the Genesis Document is not a JSON object",
    ),
    (
        "did:btcr2:x1qtuascpgcmsdvn3z2xr0j6ktdyecktzewexl0ytzzpl4cjanf5f3qydu8cv",
        br#"{"a": 1}"#,
        "does not match the DID's genesis hash",
    ),
];

/// A Genesis Document from the gateway that is not JSON, not a JSON object,
/// or whose JSON Document Hash is not the DID's genesis bytes (here a JSON
/// object written with a space after the colon) is `INVALID_DID_DOCUMENT`
/// (resolve.md:87), so 500 with its chain, where a sidecar Genesis Document
/// of the wrong hash is 400 `INVALID_OPTIONS`.
#[test]
fn a_bad_genesis_document_from_the_gateway_answers_500_invalid_did_document() {
    for (did, bytes, cause) in BAD_CAS_GENESIS {
        let esplora = Upstream::serve(|path, _| {
            if path == "/blocks/tip/height" {
                Reply::ok("100")
            } else {
                Reply::status(404)
            }
        });
        let served = bytes.to_vec();
        let gateway = Upstream::serve(move |path, _| {
            if path.starts_with("/ipfs/") {
                Reply::ok(served.clone())
            } else {
                Reply::status(404)
            }
        });
        let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

        let resp = handle(&full(did), &resolver);

        assert_eq!(resp.status, 500, "{did}: {}", body_text(&resp));
        assert_eq!(
            error_type(&resp),
            ErrorCode::InvalidDidDocument.type_uri(),
            "{did}"
        );
        let detail = error_detail(&resp);
        assert!(detail.contains(cause), "{did}: {detail}");
        assert!(resp.diagnostic.is_some(), "{did}: a 500 carries its chain");
        assert_eq!(gateway.seen().len(), 1, "{did}: {:?}", gateway.seen());
    }
}

/// A key-based regtest DID with no updates, re-parsed from its string form
/// exactly as a request would carry it.
fn key_based_regtest_did() -> Did {
    let public_key = did_btcr2::KeyPair::generate().public_key;
    let components =
        DidComponents::new(DidVersion::One, Network::Regtest, IdType::from(public_key))
            .expect("the components are valid");
    Did::try_from(components)
        .expect("the DID encodes")
        .encode()
        .parse()
        .expect("the encoded DID parses back")
}

/// An Esplora answer past the client's read bound is a backend fault: 500
/// with the fixed backend category, the bound in the operator diagnostic
/// only, and nothing of the endpoint on the wire.
#[test]
fn an_oversized_esplora_answer_is_internal_error_with_a_fixed_detail() {
    let esplora = Upstream::serve(|path, _| {
        if path == "/blocks/tip/height" {
            Reply::ok("100")
        } else if path.starts_with("/address/") && path.ends_with("/txs") {
            Reply::ok(vec![b' '; did_btcr2_client::MAX_ESPLORA_BODY_BYTES + 1])
        } else {
            Reply::status(404)
        }
    });
    let resolver = resolver(&[("regtest", &esplora)], &[]);
    let did = key_based_regtest_did();

    let resp = handle(&full(did.encode()), &resolver);

    assert_eq!(resp.status, 500, "{}", body_text(&resp));
    assert_eq!(error_type(&resp), ErrorCode::InternalError.type_uri());
    assert_eq!(
        error_detail(&resp),
        "the Bitcoin backend returned a response larger than this resolver reads"
    );
    let text = body_text(&resp);
    assert!(!text.contains("127.0.0.1"), "{text}");
    assert!(!text.contains("67108864"), "{text}");
    let diagnostic = resp
        .diagnostic
        .as_deref()
        .expect("a 500 keeps a diagnostic");
    assert!(diagnostic.contains("67108864"), "{diagnostic}");
}

/// A resolver whose only gateway is another network's still resolves a DID
/// that needs no CAS content, and asks no gateway.
#[test]
fn a_did_on_a_network_without_a_gateway_resolves_when_it_needs_no_cas() {
    let esplora = Upstream::serve(|path, _| {
        if path == "/blocks/tip/height" {
            Reply::ok("100")
        } else if path.starts_with("/address/") && path.ends_with("/txs") {
            Reply::ok("[]")
        } else {
            Reply::status(404)
        }
    });
    let signet_gateway = fake_gateway("signet");
    let resolver = resolver(&[("regtest", &esplora)], &[("signet", &signet_gateway)]);
    let did = key_based_regtest_did();

    let resp = handle(&full(did.encode()), &resolver);

    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert!(
        signet_gateway.seen().is_empty(),
        "{:?}",
        signet_gateway.seen()
    );
    assert!(
        esplora
            .seen()
            .iter()
            .any(|request| request.path == "/blocks/tip/height"),
        "the resolver fetched the tip from the regtest Esplora"
    );
}

/// Each DID's genesis document, CAS Announcement and update are held only by
/// its network's gateway, and the binding asks it for exactly those three.
/// The answer is checked against the vector's `resolve/output.json`, read
/// from the test-suite submodule; `updated` is left out because the resolver
/// does not emit it yet, and `confirmations` because it counts from the
/// fake's tip.
#[test]
fn a_get_with_no_sidecar_resolves_a_cas_beacon_did_through_its_network_gateway() {
    for id in upstream::CAS_BEACON_IDS {
        let Some(output) =
            upstream::test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
        else {
            return;
        };
        let fixture = chain_fixture("regtest", "x1", id);
        let esplora = fake_esplora(&fixture);
        let gateway = fake_gateway("regtest");
        let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

        let resp = handle(&full(&fixture_did(&fixture)), &resolver);

        assert_eq!(resp.status, 200, "{id}: {}", body_text(&resp));
        let b = body(&resp);
        upstream::assert_matches_resolve_output(
            id,
            &b["didDocument"],
            &b["didDocumentMetadata"],
            &output,
        );
        assert_eq!(
            asked_cids(&gateway),
            upstream::cas_cids_by_role(&fixture, "regtest"),
            "{id}"
        );
    }
}

/// The POST twin of the test above, for each body that carries no update
/// data. The body is parsed into resolution options on a path the GET does
/// not take, so each answer is checked against the same vector and the
/// gateway against the same three CIDs.
#[test]
fn a_post_with_no_update_data_resolves_a_cas_beacon_did_through_its_network_gateway() {
    for id in upstream::CAS_BEACON_IDS {
        let Some(output) =
            upstream::test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
        else {
            return;
        };
        let fixture = chain_fixture("regtest", "x1", id);
        for payload in BODIES_WITHOUT_UPDATE_DATA {
            let shown = String::from_utf8_lossy(payload);
            let esplora = fake_esplora(&fixture);
            let gateway = fake_gateway("regtest");
            let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

            let resp = handle(&post_full(&fixture_did(&fixture), payload), &resolver);

            assert_eq!(resp.status, 200, "{id} {shown:?}: {}", body_text(&resp));
            let b = body(&resp);
            upstream::assert_matches_resolve_output(
                &format!("{id} {shown:?}"),
                &b["didDocument"],
                &b["didDocumentMetadata"],
                &output,
            );
            assert_eq!(
                asked_cids(&gateway),
                upstream::cas_cids_by_role(&fixture, "regtest"),
                "{id} {shown:?}"
            );
        }
    }
}

/// A gateway that lacks the CAS Announcement leaves the DID's update
/// unavailable: the binding answers `MISSING_UPDATE_DATA`.
#[test]
fn a_cas_beacon_did_whose_announcement_the_gateway_lacks_answers_missing_update_data() {
    let fixture = chain_fixture("regtest", "x1", "qfmlfxut");
    let announcement = upstream::announcement_cid(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = upstream::fake_gateway_without("regtest", BTreeSet::from([announcement.clone()]));
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(
        resp.status,
        did_btcr2_resolver_http::status_for(ErrorCode::MissingUpdateData),
        "{}",
        body_text(&resp)
    );
    assert_eq!(error_type(&resp), ErrorCode::MissingUpdateData.type_uri());
    assert!(asked_cids(&gateway).contains(&announcement));
}

/// The POST twin of the test above, for each body that carries no update
/// data. With `{"sidecar": {}}` it also shows that a sidecar present but
/// holding no `casUpdates` does not stand in for the missing announcement.
#[test]
fn a_post_whose_gateway_lacks_the_cas_announcement_answers_missing_update_data() {
    let fixture = chain_fixture("regtest", "x1", "qfmlfxut");
    let announcement = upstream::announcement_cid(&fixture);
    for payload in BODIES_WITHOUT_UPDATE_DATA {
        let shown = String::from_utf8_lossy(payload);
        let esplora = fake_esplora(&fixture);
        let gateway =
            upstream::fake_gateway_without("regtest", BTreeSet::from([announcement.clone()]));
        let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

        let resp = handle(&post_full(&fixture_did(&fixture), payload), &resolver);

        assert_eq!(
            resp.status,
            did_btcr2_resolver_http::status_for(ErrorCode::MissingUpdateData),
            "{shown:?}: {}",
            body_text(&resp)
        );
        assert_eq!(
            error_type(&resp),
            ErrorCode::MissingUpdateData.type_uri(),
            "{shown:?}"
        );
        assert!(
            asked_cids(&gateway).contains(&announcement),
            "{shown:?}: the gateway was asked for the announcement"
        );
    }
}

/// The SHA-256 of the three bytes `[1]`, which are JSON but not a JSON
/// object, so not a CAS Announcement.
const NOT_AN_OBJECT_SHA256: &str =
    "080a9ed428559ef602668b4c00f114f1a11c3f6b02a435f0bdc154578e4d7f22";

/// A CAS Announcement from the gateway whose raw SHA-256 is the signal's but
/// which is not a JSON object is an error in the announcement,
/// `INVALID_DID_UPDATE` (did-btcr2/src/errors.md:21, resolve.md:174), so 500
/// with its chain. The fixture's signal is rewritten to commit to the bytes
/// `[1]`, which the gateway serves under their CID.
#[test]
fn a_cas_announcement_from_the_gateway_that_is_not_an_object_answers_500_invalid_did_update() {
    let mut fixture = chain_fixture("regtest", "x1", "qfmlfxut");
    let signalled = fixture["signals"][0]["update_hash"]
        .as_str()
        .expect("a signal carries its update hash")
        .to_string();
    fixture = serde_json::from_str(
        &fixture
            .to_string()
            .replace(&signalled, NOT_AN_OBJECT_SHA256),
    )
    .expect("the rewritten fixture parses");
    let faulty = upstream::announcement_cid(&fixture);
    let esplora = fake_esplora(&fixture);
    let dir = upstream::fixtures_root().join("cas").join("regtest");
    let served = faulty.clone();
    let gateway = Upstream::serve(move |path, _| match path.strip_prefix("/ipfs/") {
        Some(cid) if cid == served => Reply::ok(b"[1]".to_vec()),
        Some(cid) => std::fs::read(dir.join(cid)).map_or(Reply::status(404), Reply::ok),
        None => Reply::status(404),
    });
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(resp.status, 500, "{}", body_text(&resp));
    assert_eq!(
        resp.status,
        did_btcr2_resolver_http::status_for(ErrorCode::InvalidDidUpdate)
    );
    assert_eq!(error_type(&resp), ErrorCode::InvalidDidUpdate.type_uri());
    let detail = error_detail(&resp);
    assert!(
        detail.contains("the supplied content is not a CAS Announcement"),
        "{detail}"
    );
    assert!(resp.diagnostic.is_some(), "a 500 carries its chain");
    assert!(asked_cids(&gateway).contains(&faulty));
}

/// A POST whose sidecar carries the genesis document, the update and the SMT
/// Proof resolves the SMT-beacon DID with no gateway configured.
#[test]
fn a_post_with_a_sidecar_complete_smt_beacon_did_resolves_with_no_gateway() {
    let id = upstream::SMT_SIDECAR_COMPLETE_ID;
    let Some(output) =
        upstream::test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
    else {
        return;
    };
    let Some(sidecar) = upstream::vector_sidecar_or_skip("regtest", id) else {
        return;
    };
    let fixture = chain_fixture("regtest", "x1", id);
    let esplora = fake_esplora(&fixture);
    let resolver = resolver(&[("regtest", &esplora)], &[]);
    let payload = serde_json::to_vec(&json!({"sidecar": sidecar})).expect("the body serializes");

    let resp = handle(&post_full(&fixture_did(&fixture), &payload), &resolver);

    assert_eq!(resp.status, 200, "{id}: {}", body_text(&resp));
    let b = body(&resp);
    upstream::assert_matches_resolve_output(
        id,
        &b["didDocument"],
        &b["didDocumentMetadata"],
        &output,
    );
}

/// A POST whose sidecar carries only the SMT Proof: the genesis document and
/// the update come from the regtest gateway, asked for exactly those two.
#[test]
fn a_post_with_smt_proofs_resolves_an_smt_beacon_did_through_its_network_gateway() {
    let id = upstream::SMT_CAS_DELIVERED_IDS[0];
    let Some(output) =
        upstream::test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
    else {
        return;
    };
    let Some(sidecar) = upstream::vector_sidecar_or_skip("regtest", id) else {
        return;
    };
    let fixture = chain_fixture("regtest", "x1", id);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);
    let payload = serde_json::to_vec(&json!({"sidecar": sidecar})).expect("the body serializes");

    let resp = handle(&post_full(&fixture_did(&fixture), &payload), &resolver);

    assert_eq!(resp.status, 200, "{id}: {}", body_text(&resp));
    let b = body(&resp);
    upstream::assert_matches_resolve_output(
        id,
        &b["didDocument"],
        &b["didDocumentMetadata"],
        &output,
    );
    assert_eq!(
        asked_cids(&gateway),
        upstream::smt_cids_by_role(&fixture, &sidecar),
        "{id}"
    );
}

/// An SMT Proof that does not verify for the DID answers 400 with
/// `INVALID_SIGNAL_DATA`, the status of the `INVALID_OPTIONS` code it refines.
#[test]
fn a_post_whose_smt_proof_does_not_verify_answers_400_invalid_signal_data() {
    let id = upstream::SMT_INVALID_PROOF_ID;
    let Some(output) =
        upstream::test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
    else {
        return;
    };
    let Some(sidecar) = upstream::vector_sidecar_or_skip("regtest", id) else {
        return;
    };
    assert_eq!(
        output["didResolutionMetadata"]["error"],
        ErrorCode::InvalidSignalData.name()
    );
    let fixture = chain_fixture("regtest", "x1", id);
    let esplora = fake_esplora(&fixture);
    let resolver = resolver(&[("regtest", &esplora)], &[]);
    let payload = serde_json::to_vec(&json!({"sidecar": sidecar})).expect("the body serializes");

    let resp = handle(&post_full(&fixture_did(&fixture), &payload), &resolver);

    assert_eq!(resp.status, 400, "{}", body_text(&resp));
    assert_eq!(
        resp.status,
        did_btcr2_resolver_http::status_for(ErrorCode::InvalidSignalData)
    );
    assert_eq!(error_type(&resp), ErrorCode::InvalidSignalData.type_uri());
    assert!(
        error_detail(&resp).contains("the SMT Proof for this root does not verify for"),
        "{}",
        body_text(&resp)
    );
}

/// A GET carries no sidecar, so no SMT Proof: once the gateway has served the
/// genesis document, the SMT Beacon signal fails `MISSING_UPDATE_DATA` (400),
/// and no content is asked for it (did-btcr2/src/operations/resolve.md:179).
#[test]
fn a_get_for_an_smt_beacon_did_answers_400_missing_update_data() {
    let fixture = chain_fixture("regtest", "x1", upstream::SMT_CAS_DELIVERED_IDS[0]);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");
    let resolver = resolver(&[("regtest", &esplora)], &[("regtest", &gateway)]);

    let resp = handle(&full(&fixture_did(&fixture)), &resolver);

    assert_eq!(resp.status, 400, "{}", body_text(&resp));
    assert_eq!(
        resp.status,
        did_btcr2_resolver_http::status_for(ErrorCode::MissingUpdateData)
    );
    assert_eq!(error_type(&resp), ErrorCode::MissingUpdateData.type_uri());
    assert!(
        error_detail(&resp).contains("no SMT Proof in the sidecar has this id"),
        "{}",
        body_text(&resp)
    );
    assert_eq!(
        asked_cids(&gateway),
        BTreeSet::from([upstream::genesis_cid(&fixture)])
    );
}
