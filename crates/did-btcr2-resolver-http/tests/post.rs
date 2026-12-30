//! In-process tests for the POST binding: DID Resolution §12.1's HTTP(S) POST
//! form, where every resolution option except `accept` travels as a JSON
//! object in the request body and the did:btcr2 method option `sidecar`
//! carries out-of-band update data.
//!
//! These rows live apart from `conformance.rs` on purpose. POST is a MAY in
//! §12.1 and the pinned W3C suite issues GET only, so a POST row mirrors no
//! `it()` and `guard.rs` (which scans only `conformance.rs` and `schema.rs`
//! for the suite's Covered rows) must not see one. Keeping them here keeps the
//! `CONFORMANCE.md` ledger honest: the binding's own POST rules are tested,
//! but none of them claims a suite row.
//!
//! Every test calls `handle` directly against a scripted `Resolve`: no port,
//! no thread, no network. A row that must be rejected before resolution uses
//! a resolver that panics if reached (`Untouchable`).

use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use did_btcr2::document::{
    Document, DocumentMetadata, InitialDocument, ResolutionOptions, ResolutionResult,
};
use did_btcr2::error::{Btcr2Error, ErrorCode};
use did_btcr2::identifier::{Did, Sha256Hash};
use did_btcr2::options::{MinConf, VersionId};
use did_btcr2_resolver_http::{Request, Resolve, Response, handle};
use serde_json::{Value, json};

/// A regtest key-based DID; the scripted resolver never touches a network.
const VALID_DID: &str = "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";
const FULL: &str = "application/did-resolution";

const INVALID_OPTIONS: &str = "https://www.w3.org/ns/did#INVALID_OPTIONS";
const INVALID_DID_DOCUMENT: &str = "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT";
const FEATURE_NOT_SUPPORTED: &str = "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED";
const REPRESENTATION_NOT_SUPPORTED: &str = "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED";

/// The minted `clean` scenario: a multi-update chain ending deactivated, with
/// the sidecar its Singleton beacons need. Read at test time — the update
/// count and the expected `versionId` come from the file, never from a
/// literal, so a re-capture on another network keeps these rows honest.
const CLEAN_FIXTURE: &str =
    include_str!("../../../fixtures/chain/minted/clean-rotating-beacons.json");

type ResolveFn = dyn Fn(&Did, ResolutionOptions) -> Result<ResolutionResult, did_btcr2_client::Error>
    + Send
    + Sync;

/// A scripted resolver: the closure IS the script.
#[derive(Clone)]
struct Scripted(Arc<ResolveFn>);

impl Resolve for Scripted {
    fn resolve(
        &self,
        did: &Did,
        opts: ResolutionOptions,
    ) -> Result<ResolutionResult, did_btcr2_client::Error> {
        (self.0)(did, opts)
    }
}

/// A resolver the request must never reach.
struct Untouchable;

impl Resolve for Untouchable {
    fn resolve(
        &self,
        did: &Did,
        _: ResolutionOptions,
    ) -> Result<ResolutionResult, did_btcr2_client::Error> {
        panic!(
            "the resolver must not be reached for this request (did {})",
            did.encode()
        )
    }
}

/// The initial document of a key-based DID as a resolution result, with the
/// core's `contentType` and a version-1 metadata triple.
fn ok_result(did: &Did, deactivated: bool) -> ResolutionResult {
    let document = Document::from(
        InitialDocument::from_did(did, &ResolutionOptions::default())
            .expect("a k1 DID generates its initial document"),
    );
    let mut document_metadata = DocumentMetadata::new(NonZeroU64::MIN, 0);
    document_metadata.deactivated = deactivated;
    let mut result = ResolutionResult::new(document, document_metadata);
    result.resolution_metadata.content_type = Some("application/did".to_string());
    result
}

fn ok() -> Scripted {
    Scripted(Arc::new(|did, _| Ok(ok_result(did, false))))
}

fn deactivated() -> Scripted {
    Scripted(Arc::new(|did, _| Ok(ok_result(did, true))))
}

fn failing(make: impl Fn() -> did_btcr2_client::Error + Send + Sync + 'static) -> Scripted {
    Scripted(Arc::new(move |_, _| Err(make())))
}

/// What a recording resolver saw: `opts.version_id`, `opts.min_conf`, and
/// the sidecar in its wire form (`None` when the body carried none). The sidecar is compared through its serialisation — the
/// core keeps its fields private — so the assertion reads "the resolver
/// received the same `updates` the client sent".
type Seen = (Option<VersionId>, Option<MinConf>, Option<Value>);
type Recorded = Arc<Mutex<Vec<Seen>>>;

/// A resolver that records the options it was handed, then answers `ok`.
fn recording() -> (Scripted, Recorded) {
    let seen: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let resolver = Scripted(Arc::new(move |did, opts| {
        sink.lock().expect("recorder lock").push((
            opts.version_id,
            opts.min_conf,
            opts.sidecar_data
                .as_ref()
                .map(|s| serde_json::to_value(s).expect("sidecar serialises")),
        ));
        Ok(ok_result(did, false))
    }));
    (resolver, seen)
}

/// The request-target is split on the first `?` exactly as the `tiny_http`
/// shell splits it, so a raw `?` is the query string here too.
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

fn get(path: &str, headers: &[(&str, &str)]) -> Request {
    request("GET", path, headers)
}

fn post(path: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
    let mut req = request("POST", path, headers);
    req.body = body.to_vec();
    req
}

/// A POST asking for the full resolution result with a JSON body.
fn post_full(path: &str, body: &[u8]) -> Request {
    post(
        path,
        &[("Accept", FULL), ("Content-Type", "application/json")],
        body,
    )
}

fn resolve_path(did: &str) -> String {
    format!("/1.0/identifiers/{did}")
}

fn clean_fixture() -> Value {
    serde_json::from_str(CLEAN_FIXTURE).expect("the minted fixture is JSON")
}

/// The fixture's `sidecar` member: an object with a non-empty `updates` array.
fn clean_sidecar() -> Value {
    let sidecar = clean_fixture()["sidecar"].clone();
    assert!(sidecar.is_object(), "the fixture's sidecar is an object");
    assert!(
        sidecar["updates"].as_array().is_some_and(|u| !u.is_empty()),
        "the fixture's sidecar carries updates"
    );
    sidecar
}

fn body(resp: &Response) -> Value {
    serde_json::from_slice(&resp.body).expect("body is JSON")
}

fn content_type(resp: &Response) -> &str {
    resp.headers
        .iter()
        .find(|(k, _)| *k == "Content-Type")
        .map(|(_, v)| v.as_str())
        .expect("Content-Type present")
}

fn vary(resp: &Response) -> Option<&str> {
    resp.headers
        .iter()
        .find(|(k, _)| *k == "Vary")
        .map(|(_, v)| v.as_str())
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

/// The shape every 4xx/5xx body must satisfy (the suite's
/// `checkErrorResolutionResult`), plus the binding's `Content-Type` rule.
fn assert_error_result(resp: &Response, expected_type: &str) {
    let b = body(resp);
    assert!(b.is_object());
    assert!(b["didResolutionMetadata"].is_object(), "{b}");
    assert!(b["didResolutionMetadata"]["error"].is_object(), "{b}");
    assert!(
        b["didResolutionMetadata"]["error"]["type"].is_string(),
        "{b}"
    );
    assert_eq!(b["didResolutionMetadata"]["error"]["type"], expected_type);
    assert!(
        b.get("didDocument").is_some() && b["didDocument"].is_null(),
        "didDocument must be present and null: {b}"
    );
    assert!(b["didDocumentMetadata"].is_object(), "{b}");
    assert_eq!(b["didDocumentMetadata"], json!({}));
    assert_eq!(content_type(resp), FULL);
}

/// The success shape (the suite's `checkSuccessfulResolutionResult`).
fn assert_success_result(resp: &Response) {
    let b = body(resp);
    assert!(b.is_object());
    assert!(b["didResolutionMetadata"].is_object(), "{b}");
    assert!(b["didDocument"].is_object(), "{b}");
    assert!(b["didDocumentMetadata"].is_object(), "{b}");
}

// ---------------------------------------------------------------------------
// What reaches the resolver
// ---------------------------------------------------------------------------

/// The body's options reach the resolver typed: `versionId` from its string,
/// `minConf` whether the client sent a JSON number or a string of digits (the
/// shape a client that mirrors the query string sends), and the
/// sidecar as `SidecarData` whose wire form is the `updates` the client sent.
/// A sidecar with no members is still a sidecar: its wire form always writes
/// `updates`.
#[test]
fn sidecar_body_reaches_the_resolver_typed() {
    let (resolver, seen) = recording();
    let sidecar = clean_sidecar();

    let payload = json!({ "sidecar": sidecar, "versionId": "2", "minConf": 3 });
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), payload.to_string().as_bytes()),
        &resolver,
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_success_result(&resp);

    let resp = handle(
        &post_full(&resolve_path(VALID_DID), br#"{"sidecar": {}}"#),
        &resolver,
    );
    assert_eq!(resp.status, 200);

    let resp = handle(
        &post_full(
            &resolve_path(VALID_DID),
            br#"{"versionId": "1", "minConf": "6"}"#,
        ),
        &resolver,
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    let seen = seen.lock().expect("recorder lock");
    assert_eq!(seen.len(), 3, "the resolver was reached three times");

    let (version_id, min_conf, wire) = &seen[0];
    assert_eq!(version_id.map(VersionId::get), Some(2));
    assert_eq!(min_conf.map(MinConf::get), Some(3));
    let wire = wire.as_ref().expect("the sidecar reached the resolver");
    assert_eq!(wire["updates"], sidecar["updates"]);

    let (version_id, min_conf, wire) = &seen[1];
    assert_eq!(*version_id, None);
    assert_eq!(*min_conf, None);
    assert_eq!(*wire, Some(json!({ "updates": [] })));

    let (version_id, min_conf, wire) = &seen[2];
    assert_eq!(version_id.map(VersionId::get), Some(1));
    assert_eq!(min_conf.map(MinConf::get), Some(6));
    assert_eq!(*wire, None);
}

/// Both the raw and the percent-encoded DID path segment are accepted on a
/// POST, as on a GET: the specification's POST example is un-encoded, its
/// GET example encoded.
#[test]
fn post_percent_encoded_did_matches_raw() {
    let payload = json!({ "sidecar": clean_sidecar() }).to_string();
    let raw = handle(
        &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
        &ok(),
    );
    let encoded = handle(
        &post_full(
            &resolve_path(&VALID_DID.replace(':', "%3A")),
            payload.as_bytes(),
        ),
        &ok(),
    );
    assert_eq!(raw.status, 200);
    assert_eq!(encoded.status, 200);
    assert_eq!(body(&raw)["didDocument"]["id"], VALID_DID);
    assert_eq!(body(&encoded)["didDocument"]["id"], VALID_DID);
    assert_eq!(raw, encoded);
}

// ---------------------------------------------------------------------------
// Rejections decided before the resolver
// ---------------------------------------------------------------------------

/// The query string's strictness applies to the body: a body that is not a
/// JSON object, a malformed or zero `versionId`/`minConf`, a `versionId` that is a JSON number,
/// `versionId` with `versionTime`, `accept` in the body, an unknown key, a
/// member given twice, a `sidecar` that is not sidecar data, a `null` member
/// of it included — all 400 `INVALID_OPTIONS`;
/// `noCache: true` and `expandRelativeUrls` — 501 `FEATURE_NOT_SUPPORTED`.
/// Every row carries the problem body and never reaches the resolver. The
/// rejected value is never echoed — not a scalar's, and not the sidecar's,
/// whose serde error would render it; the controls show a digit string,
/// `noCache: false` and an unknown sidecar member are accepted.
#[test]
fn post_rejections_are_400_or_501_before_the_resolver() {
    for (payload, status, type_uri, detail_substring) in [
        ("[]", 400, INVALID_OPTIONS, "JSON object"),
        ("{", 400, INVALID_OPTIONS, "valid JSON"),
        ("{\"versionId\": \"0\"}", 400, INVALID_OPTIONS, "versionId"),
        (
            "{\"versionId\": \"abc\"}",
            400,
            INVALID_OPTIONS,
            "versionId",
        ),
        ("{\"versionId\": \"\"}", 400, INVALID_OPTIONS, "versionId"),
        (
            "{\"versionId\": \"1.5\"}",
            400,
            INVALID_OPTIONS,
            "versionId",
        ),
        ("{\"versionId\": 1}", 400, INVALID_OPTIONS, "versionId"),
        ("{\"versionId\": 0}", 400, INVALID_OPTIONS, "versionId"),
        ("{\"versionId\": -1}", 400, INVALID_OPTIONS, "versionId"),
        ("{\"versionId\": \"-1\"}", 400, INVALID_OPTIONS, "versionId"),
        ("{\"minConf\": \"-1\"}", 400, INVALID_OPTIONS, "minConf"),
        ("{\"minConf\": \"six\"}", 400, INVALID_OPTIONS, "minConf"),
        (
            "{\"versionId\": \"1\", \"versionTime\": \"2026-01-02T03:04:05Z\"}",
            400,
            INVALID_OPTIONS,
            "mutually exclusive",
        ),
        (
            "{\"accept\": \"application/did\"}",
            400,
            INVALID_OPTIONS,
            "accept",
        ),
        ("{\"foo\": 1}", 400, INVALID_OPTIONS, "foo"),
        (
            "{\"versionId\": \"1\", \"versionId\": \"2\"}",
            400,
            INVALID_OPTIONS,
            "more than once",
        ),
        ("{\"sidecar\": 1}", 400, INVALID_OPTIONS, "sidecar"),
        // Sidecar data is a JSON object; an array is not read positionally.
        (
            "{\"sidecar\": []}",
            400,
            INVALID_OPTIONS,
            "sidecar does not parse",
        ),
        (
            "{\"sidecar\": {\"updates\": 5}}",
            400,
            INVALID_OPTIONS,
            "sidecar does not parse",
        ),
        // No member of the sidecar may be `null`, known or not.
        (
            "{\"sidecar\": {\"updates\": null}}",
            400,
            INVALID_OPTIONS,
            "sidecar does not parse as sidecar data",
        ),
        (
            "{\"sidecar\": {\"update\": null}}",
            400,
            INVALID_OPTIONS,
            "sidecar does not parse as sidecar data",
        ),
        (
            "{\"sidecar\": {\"@context\": null}}",
            400,
            INVALID_OPTIONS,
            "sidecar does not parse as sidecar data",
        ),
        (
            "{\"sidecar\": {\"casUpdates\": {}}}",
            400,
            INVALID_OPTIONS,
            "sidecar does not parse as sidecar data",
        ),
        ("{\"noCache\": true}", 501, FEATURE_NOT_SUPPORTED, "noCache"),
        (
            "{\"expandRelativeUrls\": true}",
            501,
            FEATURE_NOT_SUPPORTED,
            "expandRelativeUrls",
        ),
    ] {
        let resp = handle(
            &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
            &Untouchable,
        );
        assert_eq!(resp.status, status, "{payload}");
        assert_error_result(&resp, type_uri);
        let detail = error_detail(&resp);
        assert!(
            detail.contains(detail_substring),
            "{payload}: {detail} lacks {detail_substring}"
        );
        assert!(resp.diagnostic.is_none(), "{payload}");
        if payload.contains("abc") {
            assert!(!detail.contains("abc"), "the value is echoed: {detail}");
        }
    }

    // A rejected sidecar echoes no client text either: serde's type-mismatch
    // error renders the offending value, and that value can be as long as
    // the body limit allows. The detail is fixed and the marker is absent.
    let marker = "MARKER-".repeat(64);
    let payload = format!(r#"{{"sidecar": {{"updates": "{marker}"}}}}"#);
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
        &Untouchable,
    );
    assert_eq!(resp.status, 400);
    assert_error_result(&resp, INVALID_OPTIONS);
    let detail = error_detail(&resp);
    assert_eq!(detail, "sidecar does not parse as sidecar data");
    assert!(!detail.contains(&marker), "the value is echoed: {detail}");
    assert!(
        resp.body.len() < payload.len(),
        "the error body is not as large as the request"
    );
    assert!(resp.diagnostic.is_none());

    // The controls: `noCache: false` is the default and resolves, and so do
    // a `versionId` that is a digit string, a sidecar with a member the
    // specification does not define, and one with an `updates` entry that is
    // not an update, which matters only once a signal announces it.
    for payload in [
        "{\"noCache\": false, \"versionId\": \"1\"}",
        "{\"versionId\": \"2\"}",
        "{\"sidecar\": {\"update\": []}}",
        "{\"sidecar\": {\"updates\": [{}]}}",
        "{\"sidecar\": {\"updates\": [1]}}",
        "{\"sidecar\": {\"@context\": \"https://btcr2.dev/context/v1\"}}",
    ] {
        let resp = handle(
            &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
            &ok(),
        );
        assert_eq!(resp.status, 200, "{payload}");
        assert_success_result(&resp);
    }
}

/// A long value of any of the four options is refused with the option's rule:
/// the response neither contains the value nor grows with it, and no
/// diagnostic is left for the log.
#[test]
fn post_a_long_option_value_is_not_echoed() {
    let value = "MARKER-".repeat(5000 / 7 + 1);
    assert!(value.len() >= 5000);
    for name in ["versionId", "versionTime", "minConf", "noCache"] {
        let payload = format!(r#"{{"{name}": "{value}"}}"#);
        let resp = handle(
            &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
            &Untouchable,
        );
        assert_eq!(resp.status, 400, "{name}");
        assert_error_result(&resp, INVALID_OPTIONS);
        let detail = error_detail(&resp);
        assert!(detail.starts_with(name), "{name}: {detail:.200}");
        assert!(detail.len() < 256, "{name}: {} bytes", detail.len());
        let body_text = String::from_utf8_lossy(&resp.body);
        assert!(!body_text.contains("MARKER-"), "{name}: {body_text:.200}");
        assert!(resp.diagnostic.is_none(), "{name}");
    }
}

/// A member name repeated anywhere in the body is refused before the
/// resolver, by where it sits (RFC 8785 §3.1: a parsed value would keep only
/// the last occurrence, so the text could mean something other than what the
/// resolver verified), 400 `INVALID_OPTIONS` wherever it sits. Under
/// `sidecar.genesisDocument` the hash cannot vouch for the document, which is
/// refused as a hash mismatch is (did-btcr2 resolve.md:86), and the detail
/// names the genesis document; in the sidecar envelope
/// or under an update it makes the sidecar not parse. The detail names the
/// pointer and never the repeated value.
#[test]
fn post_repeated_member_names_are_refused_where_they_sit() {
    for (payload, status, type_uri, detail_substring) in [
        (
            r#"{"sidecar": {"genesisDocument": {"id": "secret-value", "id": "b"}}}"#,
            400,
            INVALID_OPTIONS,
            "the sidecar genesis document is not I-JSON: the member name at \
             `/sidecar/genesisDocument/id`",
        ),
        (
            r#"{"sidecar": {"updates": [{"patch": "secret-value", "patch": []}]}}"#,
            400,
            INVALID_OPTIONS,
            "`/sidecar/updates/0/patch`",
        ),
        (
            r#"{"sidecar": {"updates": [], "updates": "secret-value"}}"#,
            400,
            INVALID_OPTIONS,
            "`/sidecar/updates`",
        ),
    ] {
        let resp = handle(
            &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
            &Untouchable,
        );
        assert_eq!(resp.status, status, "{payload}");
        assert_error_result(&resp, type_uri);
        let detail = error_detail(&resp);
        assert!(
            detail.contains(detail_substring),
            "{payload}: {detail} lacks {detail_substring}"
        );
        assert!(detail.contains("more than once"), "{payload}: {detail}");
        let body_text = String::from_utf8_lossy(&resp.body);
        assert!(
            !body_text.contains("secret-value"),
            "the value is echoed: {body_text}"
        );
        assert!(resp.diagnostic.is_none(), "{payload}");
    }
}

/// A fault of the request wins over a repeat under `sidecar.genesisDocument`,
/// whatever the order of the members (RFC 8259 §4: object members are
/// unordered). A repeat elsewhere, a bad `versionId` or an unknown option
/// beside a genesis repeat is reported, with the members in either order;
/// the genesis repeat alone is reported with its own detail. Each is 400
/// `INVALID_OPTIONS`, so the detail tells them apart.
#[test]
fn post_a_request_fault_wins_over_a_genesis_repeat_in_either_order() {
    const GENESIS_REPEAT: &str = r#""genesisDocument": {"id": "x", "id": "y"}"#;
    for (forward, reverse, status, type_uri, detail_substring) in [
        (
            format!(r#"{{"sidecar": {{"updates": [{{"a": 1, "a": 2}}], {GENESIS_REPEAT}}}}}"#),
            format!(r#"{{"sidecar": {{{GENESIS_REPEAT}, "updates": [{{"a": 1, "a": 2}}]}}}}"#),
            400,
            INVALID_OPTIONS,
            "`/sidecar/updates/0/a`",
        ),
        (
            format!(r#"{{"versionId": "0", "sidecar": {{{GENESIS_REPEAT}}}}}"#),
            format!(r#"{{"sidecar": {{{GENESIS_REPEAT}}}, "versionId": "0"}}"#),
            400,
            INVALID_OPTIONS,
            "versionId must be a string of ASCII digits that does not start with 0",
        ),
        (
            format!(r#"{{"versionld": 2, "sidecar": {{{GENESIS_REPEAT}}}}}"#),
            format!(r#"{{"sidecar": {{{GENESIS_REPEAT}}}, "versionld": 2}}"#),
            400,
            INVALID_OPTIONS,
            "unknown resolution option `versionld`",
        ),
        (
            format!(r#"{{"versionId": "1", "sidecar": {{"updates": [], {GENESIS_REPEAT}}}}}"#),
            format!(r#"{{"sidecar": {{{GENESIS_REPEAT}, "updates": []}}, "versionId": "1"}}"#),
            400,
            INVALID_OPTIONS,
            "the sidecar genesis document is not I-JSON: the member name at \
             `/sidecar/genesisDocument/id`",
        ),
    ] {
        for payload in [forward, reverse] {
            let resp = handle(
                &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
                &Untouchable,
            );
            assert_eq!(resp.status, status, "{payload}");
            assert_error_result(&resp, type_uri);
            let detail = error_detail(&resp);
            assert!(
                detail.contains(detail_substring),
                "{payload}: {detail} lacks {detail_substring}"
            );
        }
    }
}

/// `sidecar` belongs in a POST body; in a GET query string it is an unknown
/// option, 400 `INVALID_OPTIONS`, before the resolver.
#[test]
fn sidecar_in_a_get_query_is_400_invalid_options() {
    let resp = handle(
        &get(
            &format!("{}?sidecar=%7B%7D", resolve_path(VALID_DID)),
            &[("Accept", FULL)],
        ),
        &Untouchable,
    );
    assert_eq!(resp.status, 400);
    assert_error_result(&resp, INVALID_OPTIONS);
    assert!(
        error_detail(&resp).contains("sidecar"),
        "{}",
        error_detail(&resp)
    );
}

/// A POST whose `Content-Type` is neither absent nor JSON is a bodiless 415
/// — a transport-level rejection like the 404/405, with no headers, no body
/// and no diagnostic. No header, `application/json` (with parameters) and a
/// `+json` suffix type are parsed.
#[test]
fn post_content_type_gate_is_bodiless_415() {
    for media_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "text/json",
    ] {
        let resp = handle(
            &post(
                &resolve_path(VALID_DID),
                &[("Accept", FULL), ("Content-Type", media_type)],
                b"{}",
            ),
            &Untouchable,
        );
        assert_eq!(resp.status, 415, "{media_type}");
        assert!(resp.headers.is_empty(), "{media_type}: {:?}", resp.headers);
        assert!(resp.body.is_empty(), "{media_type}");
        assert!(resp.diagnostic.is_none(), "{media_type}");
    }

    let accepted: [&[(&str, &str)]; 4] = [
        &[("Accept", FULL)],
        &[("Accept", FULL), ("Content-Type", "application/json")],
        &[
            ("Accept", FULL),
            ("Content-Type", "application/json; charset=utf-8"),
        ],
        &[
            ("Accept", FULL),
            ("Content-Type", "application/did-resolution+json"),
        ],
    ];
    for headers in accepted {
        let resp = handle(&post(&resolve_path(VALID_DID), headers, b"{}"), &ok());
        assert_eq!(resp.status, 200, "{headers:?}");
        assert_success_result(&resp);
    }
}

/// A POST carries its options in the body and nothing in the query string:
/// any query at all — option names, a bare `?`, or the specification's own
/// second POST example, `?service=files&relativeRef=/resume.pdf`, which is a
/// DID URL dereferencing request this binding does not perform (a GET with
/// that query is already `INVALID_OPTIONS`) — is 400 `INVALID_OPTIONS`
/// before the resolver. The same body without a query resolves.
#[test]
fn post_with_query_string_is_400_invalid_options() {
    for query in [
        "?versionId=1",
        "?",
        "?minConf=1&versionId=2",
        "?service=files&relativeRef=/resume.pdf",
    ] {
        let req = post_full(&format!("{}{query}", resolve_path(VALID_DID)), b"{}");
        assert!(req.query.is_some(), "{query}: the query is present");
        let resp = handle(&req, &Untouchable);
        assert_eq!(resp.status, 400, "{query}");
        assert_error_result(&resp, INVALID_OPTIONS);
        assert!(
            error_detail(&resp).contains("query string"),
            "{query}: {}",
            error_detail(&resp)
        );
        assert!(resp.diagnostic.is_none(), "{query}");
    }

    let resp = handle(&post_full(&resolve_path(VALID_DID), b"{}"), &ok());
    assert_eq!(resp.status, 200);
    assert_success_result(&resp);
}

/// An empty body or `{}` resolves with default options — no `versionId`, no
/// `minConf`, no sidecar — and the response is byte for byte the GET's for
/// the same DID over the same resolver.
#[test]
fn post_empty_body_resolves_like_get() {
    let (resolver, seen) = recording();
    let reference = handle(
        &get(&resolve_path(VALID_DID), &[("Accept", FULL)]),
        &resolver,
    );
    assert_eq!(reference.status, 200);

    let bodies: [&[u8]; 2] = [b"", b"{}"];
    for payload in bodies {
        let resp = handle(
            &post(&resolve_path(VALID_DID), &[("Accept", FULL)], payload),
            &resolver,
        );
        assert_eq!(resp.status, 200, "{payload:?}");
        assert_eq!(resp.body, reference.body, "{payload:?}");
        assert_eq!(resp.headers, reference.headers, "{payload:?}");
    }

    let seen = seen.lock().expect("recorder lock");
    assert_eq!(seen.len(), 3, "the GET and both POSTs reached the resolver");
    for (version_id, min_conf, wire) in seen.iter() {
        assert_eq!(*version_id, None);
        assert_eq!(*min_conf, None);
        assert_eq!(*wire, None);
    }
}

// ---------------------------------------------------------------------------
// The result's shape after a POST
// ---------------------------------------------------------------------------

/// A deactivated result on a POST is the same 410 as on a GET: the full
/// triple with the document as an object, `application/did-resolution` and
/// `Vary: Accept`, under a bare `Accept` too.
#[test]
fn post_deactivated_result_is_410() {
    let payload = json!({ "sidecar": clean_sidecar() }).to_string();
    for accept in [FULL, "application/did"] {
        let resp = handle(
            &post(
                &resolve_path(VALID_DID),
                &[("Accept", accept), ("Content-Type", "application/json")],
                payload.as_bytes(),
            ),
            &deactivated(),
        );
        assert_eq!(resp.status, 410, "{accept}");
        assert_eq!(content_type(&resp), FULL, "{accept}");
        assert_eq!(vary(&resp), Some("Accept"), "{accept}");
        let b = body(&resp);
        assert!(b["didResolutionMetadata"].is_object(), "{accept}: {b}");
        assert!(b["didDocument"].is_object(), "{accept}: {b}");
        assert_eq!(b["didDocument"]["id"], VALID_DID, "{accept}");
        assert_eq!(b["didDocumentMetadata"]["deactivated"], true, "{accept}");
    }
}

/// `Accept` stays in the header on a POST and negotiates as for a GET: a
/// bare representation is the document alone, an unsupported one is 406
/// `REPRESENTATION_NOT_SUPPORTED` before the resolver. Negotiation runs
/// after the body parsed, so the 406 row's body is valid.
#[test]
fn post_accept_negotiation_applies() {
    let resp = handle(
        &post(
            &resolve_path(VALID_DID),
            &[
                ("Accept", "application/did"),
                ("Content-Type", "application/json"),
            ],
            b"{}",
        ),
        &ok(),
    );
    assert_eq!(resp.status, 200);
    assert_eq!(content_type(&resp), "application/did");
    let b = body(&resp);
    assert_eq!(b["id"], VALID_DID);
    assert!(b.get("didResolutionMetadata").is_none(), "{b}");

    let resp = handle(
        &post(
            &resolve_path(VALID_DID),
            &[
                ("Accept", "text/plain"),
                ("Content-Type", "application/json"),
            ],
            b"{}",
        ),
        &Untouchable,
    );
    assert_eq!(resp.status, 406);
    assert_error_result(&resp, REPRESENTATION_NOT_SUPPORTED);
    assert_eq!(vary(&resp), Some("Accept"));
}

// ---------------------------------------------------------------------------
// The minted fixture's sidecar, and the resolver's own errors
// ---------------------------------------------------------------------------

/// The minted fixture's sidecar survives the binding's parse intact: a
/// resolver that counts the updates it received answers a deactivated result
/// at version `updates + 1`, and that is the `versionId` the fixture's own
/// `expected` block records. The count the log reports is the count the
/// resolver sees.
#[test]
fn clean_fixture_sidecar_resolves_through_the_binding() {
    let fixture = clean_fixture();
    let sidecar = clean_sidecar();
    let updates = sidecar["updates"].as_array().expect("updates").len();
    let expected_version = fixture["expected"]["didDocumentMetadata"]["versionId"]
        .as_str()
        .expect("the fixture's expected versionId is a string")
        .to_string();
    assert_eq!(expected_version, (updates + 1).to_string());

    let resolver = Scripted(Arc::new(|did, opts| {
        let n = serde_json::to_value(opts.sidecar_data.as_ref().expect("sidecar"))
            .expect("sidecar serialises")["updates"]
            .as_array()
            .expect("updates")
            .len();
        let mut r = ok_result(did, true);
        r.document_metadata.version_id = NonZeroU64::new(n as u64 + 1).expect("non-zero");
        Ok(r)
    }));
    let payload = json!({ "sidecar": sidecar }).to_string();
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
        &resolver,
    );
    assert_eq!(resp.status, 410);
    let b = body(&resp);
    assert_eq!(b["didDocumentMetadata"]["deactivated"], true);
    assert_eq!(b["didDocumentMetadata"]["versionId"], expected_version);
}

/// A well-formed sidecar that does not verify keeps the GET mapping: an
/// update the resolver could not locate is `MISSING_UPDATE_DATA`, which
/// refines `INVALID_OPTIONS` (did-btcr2#393), so a 400 with the type URI
/// verbatim and the hash in the detail; a sidecar genesis document that does
/// not match the identifier is `INVALID_OPTIONS` (resolve.md:86), 400.
#[test]
fn post_error_from_the_resolver_keeps_the_get_mapping() {
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), br#"{"sidecar": {}}"#),
        &failing(|| {
            did_btcr2_client::Error::Btcr2(Btcr2Error::missing_update_data(Sha256Hash::from(
                [0u8; 32],
            )))
        }),
    );
    assert_eq!(resp.status, 400);
    let kind = error_type(&resp);
    assert!(kind.starts_with("https://btcr2.dev/"), "{kind}");
    assert!(kind.ends_with("#MISSING_UPDATE_DATA"), "{kind}");
    assert_error_result(&resp, &kind);
    assert_eq!(
        error_detail(&resp),
        format!("update_hash={}", "0".repeat(64))
    );
    assert!(resp.diagnostic.is_none(), "a 400 carries no chain");

    let resp = handle(
        &post_full(&resolve_path(VALID_DID), br#"{"sidecar": {}}"#),
        &failing(|| {
            did_btcr2_client::Error::Btcr2(Btcr2Error::invalid_options(
                "genesis document hash does not match the identifier",
            ))
        }),
    );
    assert_eq!(resp.status, 400);
    assert_error_result(&resp, INVALID_OPTIONS);
    assert_eq!(
        error_detail(&resp),
        "genesis document hash does not match the identifier"
    );
}

// ---------------------------------------------------------------------------
// Resource limits on attacker-chosen input
// ---------------------------------------------------------------------------

const RESOURCE_LIMIT_EXCEEDED: &str =
    "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded";

/// An in-memory Esplora that records every request path. The chain tip is
/// height 200; an address history is empty, or, when `endless`, every page is
/// a fresh full page of 25 distinct confirmed transactions that announce
/// nothing, so the walk never reaches its end. With a `signal`, the history of
/// that one address lists that one transaction, as Esplora lists a
/// transaction only under the addresses it touches.
#[derive(Clone, Default)]
struct CountingTransport {
    paths: Arc<Mutex<Vec<String>>>,
    endless: bool,
    signal: Option<(String, Value)>,
}

impl CountingTransport {
    fn endless() -> Self {
        Self {
            endless: true,
            ..Self::default()
        }
    }

    /// The history of `address` lists `tx`; every other history is empty.
    fn signalling(address: String, tx: Value) -> Self {
        Self {
            signal: Some((address, tx)),
            ..Self::default()
        }
    }

    fn paths(&self) -> Vec<String> {
        self.paths.lock().expect("path log lock").clone()
    }
}

/// A confirmed transaction with no inputs paying a foreign script: not a
/// signal, so the client's page filter drops it.
fn filler_tx(seed: usize) -> Value {
    json!({
        "txid": format!("{seed:08x}").repeat(8),
        "version": 2,
        "locktime": 0,
        "vin": [],
        "vout": [{ "scriptpubkey": format!("0014{}", "ab".repeat(20)), "value": 546 }],
        "size": 0,
        "weight": 0,
        "fee": 0,
        "status": {
            "confirmed": true,
            "block_height": 100,
            "block_hash": "00".repeat(32),
            "block_time": 1_700_000_100,
        },
    })
}

impl did_btcr2_client::BtcTransport for CountingTransport {
    fn execute(
        &self,
        req: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Vec<u8>>, did_btcr2_client::TransportError> {
        let path = req.uri().path().to_string();
        let ordinal = {
            let mut paths = self.paths.lock().expect("path log lock");
            paths.push(path.clone());
            paths.len()
        };
        let body = if path.ends_with("/blocks/tip/height") {
            b"200".to_vec()
        } else if path.contains("/address/") && path.contains("/txs") {
            if self.endless {
                // Seeded from the request ordinal, so no txid repeats across
                // pages and the pager's cycle guard never fires.
                let page: Vec<Value> = (0..25).map(|i| filler_tx(ordinal * 100 + i)).collect();
                serde_json::to_vec(&page).expect("a page serialises")
            } else {
                match &self.signal {
                    Some((address, tx)) if path == format!("/address/{address}/txs") => {
                        serde_json::to_vec(&[tx]).expect("a page serialises")
                    }
                    _ => b"[]".to_vec(),
                }
            }
        } else {
            return Ok(http::Response::builder()
                .status(404)
                .body(b"not served by this test".to_vec())
                .expect("static status is valid"));
        };
        Ok(http::Response::builder()
            .status(200)
            .body(body)
            .expect("static status is valid"))
    }
}

/// The first beacon of a generated DID: its address and the hex of that
/// address's scriptPubKey.
struct FirstBeacon {
    address: String,
    script: String,
}

/// A freshly generated `k1` DID on regtest and its first beacon.
fn generated_did_and_beacon() -> (String, FirstBeacon) {
    use did_btcr2::identifier::Network;

    let client =
        did_btcr2_client::Client::new("http://fake".to_string(), CountingTransport::default());
    let document = client
        .create(&did_btcr2::KeyPair::generate().public_key, Network::Regtest)
        .expect("a key-based document is created offline");
    let did = document.as_ref()["id"]
        .as_str()
        .expect("the document names its DID")
        .to_string();
    let beacon = document
        .beacons()
        .next()
        .expect("a key-based document declares beacons");
    let beacon = FirstBeacon {
        address: beacon.address().to_string(),
        script: beacon.address().script_pubkey().to_hex_string(),
    };
    (did, beacon)
}

/// A confirmed transaction that spends from `beacon` and ends in a 32-byte
/// OP_RETURN: a signal carrying the hash `announced` (lowercase hex).
fn signal_tx(beacon: &FirstBeacon, announced: &str) -> Value {
    json!({
        "txid": "22".repeat(32),
        "version": 2,
        "locktime": 0,
        "vin": [{
            "txid": "33".repeat(32),
            "vout": 0,
            "is_coinbase": false,
            "scriptsig": "",
            "sequence": 4_294_967_295u32,
            "prevout": {
                "scriptpubkey": beacon.script,
                "value": 0,
            },
        }],
        "vout": [{ "scriptpubkey": format!("6a20{announced}"), "value": 0 }],
        "size": 0,
        "weight": 0,
        "fee": 0,
        "status": {
            "confirmed": true,
            "block_height": 100,
            "block_hash": "00".repeat(32),
            "block_time": 1_700_000_100,
        },
    })
}

/// A resolver that drives the real client against `transport`, exactly as
/// production does against Esplora, with an optional request budget.
fn client_resolver(transport: CountingTransport, budget: Option<usize>) -> Scripted {
    Scripted(Arc::new(move |did, opts| {
        let client = did_btcr2_client::Client::new("http://fake".to_string(), transport.clone());
        let client = match budget {
            Some(n) => client
                .with_request_budget(std::num::NonZeroUsize::new(n).expect("a non-zero budget")),
            None => client,
        };
        client.resolve(did, opts)
    }))
}

/// The `x1` DID that commits to the 33-beacon genesis built below, as another
/// implementation's tool mints it (the method allows any number of beacons;
/// this implementation's creation API refuses to). The 503 the test expects
/// proves the constant matches that genesis: a genesis with the wrong hash is
/// answered `INVALID_OPTIONS` 400 before its beacons are counted (see
/// `post_genesis_is_judged_by_its_hash_before_its_structure`).
const OVER_CAP_X1_DID: &str =
    "did:btcr2:x1q2klqvuyn9htjtfl2uwwlp6wdqsz89jvq8j2x9yshtp2rph4tpvwcytwjhj";

/// The attack: a genesis document computed offline that declares 33 beacons,
/// sent as the POST sidecar of the `x1` DID it hashes to. Each beacon would
/// cost the resolver an address-history walk upstream; the resolver refuses
/// the document before it asks for any history, and the binding answers 503
/// (a limit of this service, not a fault of the DID) with no `Retry-After`.
#[test]
fn post_beacon_cap_is_503_before_any_history_request() {
    use did_btcr2::document::IntermediateDocument;
    use did_btcr2::identifier::Network;

    let transport = CountingTransport::default();
    let client = did_btcr2_client::Client::new("http://fake".to_string(), transport.clone());

    // 33 distinct regtest beacon addresses: three from each of eleven
    // key-based documents, from fixed keys so the genesis, and so the DID it
    // hashes to, is the same every run.
    let mut endpoints: Vec<Value> = Vec::new();
    for seed in 1..=11u8 {
        let secret = did_btcr2::SecretKey::try_from([seed; 32]).expect("a valid secret key");
        let key = did_btcr2::KeyPair::from_secret_key(secret).public_key;
        let document = client
            .create(&key, Network::Regtest)
            .expect("a key-based document is created offline");
        let services = document.as_ref()["service"]
            .as_array()
            .expect("the document declares services")
            .clone();
        endpoints.extend(services.iter().map(|s| s["serviceEndpoint"].clone()));
    }
    assert_eq!(endpoints.len(), 33);
    let distinct: std::collections::HashSet<String> =
        endpoints.iter().map(|e| e.to_string()).collect();
    assert_eq!(distinct.len(), 33, "every beacon address is distinct");

    let services: Vec<Value> = endpoints
        .into_iter()
        .enumerate()
        .map(|(i, endpoint)| {
            json!({
                "id": format!("did:btcr2:_#service-{i}"),
                "type": "SingletonBeacon",
                "serviceEndpoint": endpoint,
            })
        })
        .collect();
    let genesis = json!({
        "id": "did:btcr2:_",
        "@context": ["https://www.w3.org/ns/did/v1.1", "https://btcr2.dev/context/v1"],
        "verificationMethod": [{
            "id": "did:btcr2:_#key-0",
            "type": "Multikey",
            "controller": "did:btcr2:_",
            "publicKeyMultibase": "zQ3shTHn9hZ1BHtoZayz4VmPAZT97p2v8swmuPEUwBKHCanTL"
        }],
        "authentication": ["did:btcr2:_#key-0"],
        "assertionMethod": ["did:btcr2:_#key-0"],
        "capabilityInvocation": ["did:btcr2:_#key-0"],
        "capabilityDelegation": ["did:btcr2:_#key-0"],
        "service": services,
    });
    let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
        .expect("the 33-beacon genesis is a valid intermediate document");
    // This implementation does not mint a DID its own resolver refuses.
    let refused = client
        .create_external(intermediate, Network::Regtest)
        .map(|(did, _)| did.encode().to_owned())
        .expect_err("creation refuses a genesis past the beacon limit");
    assert_eq!(refused.spec_code(), Some(ErrorCode::ResourceLimitExceeded));
    let details = refused
        .spec_error()
        .expect("the refusal is a spec error")
        .problem_details();
    let message = details["detail"].as_str().expect("detail is a string");
    assert!(
        message.contains("33") && message.contains("32"),
        "the refusal names the count and the limit: {message}"
    );
    assert!(transport.paths().is_empty(), "minting makes no request");
    let did = OVER_CAP_X1_DID;

    let payload = json!({ "sidecar": { "genesisDocument": genesis } }).to_string();
    let resp = handle(
        &post_full(&resolve_path(did), payload.as_bytes()),
        &client_resolver(transport.clone(), None),
    );
    assert_eq!(resp.status, 503);
    assert_error_result(&resp, RESOURCE_LIMIT_EXCEEDED);
    let detail = error_detail(&resp);
    assert!(
        detail.contains("33") && detail.contains("32"),
        "the detail names the count and the limit: {detail}"
    );
    assert!(
        resp.headers
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("Retry-After")),
        "{:?}",
        resp.headers
    );
    assert!(resp.diagnostic.is_some(), "the operator sees the limit hit");
    let paths = transport.paths();
    assert!(
        paths.iter().all(|p| !p.contains("/address/")),
        "no history request was made: {paths:?}"
    );
}

/// A genesis document whose one fault is its `controller`: `alice` is not
/// DID syntax (DID Core 1.1 §5.1.2).
fn non_conformant_genesis() -> Value {
    json!({
        "id": "did:btcr2:_",
        "@context": ["https://www.w3.org/ns/did/v1.1", "https://btcr2.dev/context/v1"],
        "controller": "alice",
        "verificationMethod": [{
            "id": "did:btcr2:_#key-0",
            "type": "Multikey",
            "controller": "did:btcr2:_",
            "publicKeyMultibase": "zQ3shTHn9hZ1BHtoZayz4VmPAZT97p2v8swmuPEUwBKHCanTL"
        }],
        "authentication": ["did:btcr2:_#key-0"],
        "assertionMethod": ["did:btcr2:_#key-0"],
        "capabilityInvocation": ["did:btcr2:_#key-0"],
        "capabilityDelegation": ["did:btcr2:_#key-0"],
        "service": [{
            "id": "did:btcr2:_#service-0",
            "type": "SingletonBeacon",
            "serviceEndpoint": "bitcoin:mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF"
        }],
    })
}

/// `non_conformant_genesis()` with its `controller` removed: a conformant
/// genesis document.
fn conformant_genesis() -> Value {
    let mut genesis = non_conformant_genesis();
    genesis
        .as_object_mut()
        .expect("the genesis document is an object")
        .remove("controller");
    genesis
}

/// The regtest `x1` DID whose genesis bytes are the JCS SHA-256 of
/// `non_conformant_genesis()`, computed once with the core: `create_external`
/// refuses the document, and this crate has no hash function. A wrong value
/// answers 400 `INVALID_OPTIONS`, so the test catches it.
const NON_CONFORMANT_GENESIS_DID: &str =
    "did:btcr2:x1qgpydulny7k00y5d3vtduf2vjqw0a8h8002laapujmy7dqc6qj9kq3792w3";

/// A committed genesis document that is not a conformant DID document:
/// resolve.md:101 makes it `INVALID_DID_DOCUMENT`, which this resolver
/// raises (500) once the document's hash matches the DID.
/// Driven through the real client and resolver; the `controller` is the
/// document's only fault.
#[test]
fn post_non_conformant_genesis_is_500_invalid_did_document() {
    use did_btcr2::document::IntermediateDocument;
    use did_btcr2::identifier::Network;

    IntermediateDocument::from_json_value(conformant_genesis(), Network::Regtest)
        .expect("the controller is the only fault");

    let transport = CountingTransport::default();
    let payload = json!({ "sidecar": { "genesisDocument": non_conformant_genesis() } });
    let resp = handle(
        &post_full(
            &resolve_path(NON_CONFORMANT_GENESIS_DID),
            payload.to_string().as_bytes(),
        ),
        &client_resolver(transport.clone(), None),
    );
    assert_eq!(resp.status, 500, "{}", error_detail(&resp));
    assert_error_result(&resp, INVALID_DID_DOCUMENT);
    let detail = error_detail(&resp);
    assert!(
        detail.contains("controller `alice` does not conform to DID syntax"),
        "the detail names the fault: {detail}"
    );
    assert!(resp.diagnostic.is_some(), "a 500 carries its chain");
    let paths = transport.paths();
    assert!(
        paths.iter().all(|p| !p.contains("/address/")),
        "refused before any history request: {paths:?}"
    );
}

/// A sidecar genesis document whose hash is not the DID's genesis bytes is
/// judged by its hash first (resolve.md:86): `INVALID_OPTIONS`, 400, although
/// this document also fails the DID Core structure checks. Driven through the
/// real client and resolver.
#[test]
fn post_genesis_is_judged_by_its_hash_before_its_structure() {
    use did_btcr2::document::IntermediateDocument;
    use did_btcr2::identifier::Network;

    let transport = CountingTransport::default();
    let (did, _) = did_btcr2_client::Client::new("http://fake".to_string(), transport.clone())
        .create_external(
            IntermediateDocument::from_json_value(conformant_genesis(), Network::Regtest)
                .expect("the intact genesis parses"),
            Network::Regtest,
        )
        .expect("the intact genesis mints");

    let payload = json!({ "sidecar": { "genesisDocument": non_conformant_genesis() } });
    let resp = handle(
        &post_full(&resolve_path(did.encode()), payload.to_string().as_bytes()),
        &client_resolver(transport.clone(), None),
    );
    assert_eq!(resp.status, 400, "{}", error_detail(&resp));
    assert_error_result(&resp, INVALID_OPTIONS);
    let detail = error_detail(&resp);
    assert!(
        detail.contains("does not match the DID's genesis hash"),
        "{detail}"
    );
    assert!(resp.diagnostic.is_none(), "a 400 carries no chain");
    let paths = transport.paths();
    assert!(
        paths.iter().all(|p| !p.contains("/address/")),
        "refused before any history request: {paths:?}"
    );
}

/// The attack: a DID whose beacon address has an endless history (a busy
/// third-party address), so the history walk never finishes on its own. The
/// request budget stops it: exactly the budget's calls reach the upstream,
/// the next is never made, and the binding answers 503.
#[test]
fn post_request_budget_exhaustion_is_503() {
    let transport = CountingTransport::endless();
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), b"{}"),
        &client_resolver(transport.clone(), Some(5)),
    );
    assert_eq!(resp.status, 503);
    assert_error_result(&resp, RESOURCE_LIMIT_EXCEEDED);
    let detail = error_detail(&resp);
    assert!(
        detail.contains("more than 5 upstream requests"),
        "the detail names the budget: {detail}"
    );
    let paths = transport.paths();
    assert_eq!(paths.len(), 5, "exactly the budget's calls: {paths:?}");
    assert!(paths[0].ends_with("/blocks/tip/height"), "{paths:?}");
    assert!(
        paths[1..].iter().all(|p| p.contains("/address/")),
        "the rest is the endless history walk: {paths:?}"
    );

    // The control: the same DID with a quiet history resolves well inside the
    // same budget.
    let quiet = CountingTransport::default();
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), b"{}"),
        &client_resolver(quiet.clone(), Some(5)),
    );
    assert_eq!(resp.status, 200);
    assert_success_result(&resp);
    assert!(quiet.paths().len() <= 5, "{:?}", quiet.paths());
}

/// A sidecar update whose patch carries more operations than an update may
/// (1000) is judged when resolution applies it, as every fault of an update's
/// patch is (did-btcr2 resolve.md:230-242). While no signal announces it, it
/// has no effect: 200. Announced for the next version it is
/// `INVALID_DID_UPDATE`, 500, refused on the count alone, before any operation
/// is applied. Both halves run through the real client and resolver.
#[test]
fn post_sidecar_update_over_the_operation_limit_matters_only_when_applied() {
    let mut sidecar = clean_sidecar();
    let operations: Vec<Value> = (0..1001)
        .map(|i| json!({ "op": "add", "path": format!("/x{i}"), "value": i }))
        .collect();
    sidecar["updates"][0]["patch"] = Value::Array(operations);
    let updates = json!({ "updates": [sidecar["updates"][0]] });
    let (version, hash) = did_btcr2::document::SidecarData::from_json_value(updates.clone())
        .expect("a malformed patch does not refuse the sidecar")
        .highest_announced_update()
        .expect("the sidecar holds one update");
    assert_eq!(version.get(), 2, "the update targets the next version");
    let payload = json!({ "sidecar": updates }).to_string();

    let (did, beacon) = generated_did_and_beacon();
    let quiet = CountingTransport::default();
    let resp = handle(
        &post_full(&resolve_path(&did), payload.as_bytes()),
        &client_resolver(quiet, None),
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_success_result(&resp);
    assert_eq!(body(&resp)["didDocumentMetadata"]["versionId"], "1");

    let announced: String = hash.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let signal = signal_tx(&beacon, &announced);
    let resp = handle(
        &post_full(&resolve_path(&did), payload.as_bytes()),
        &client_resolver(
            CountingTransport::signalling(beacon.address.clone(), signal),
            None,
        ),
    );
    assert_eq!(resp.status, 500, "{}", String::from_utf8_lossy(&resp.body));
    assert_error_result(&resp, "https://btcr2.dev/ns#INVALID_DID_UPDATE");
    let detail = error_detail(&resp);
    assert!(
        detail.contains("1001 operations; the limit is 1000"),
        "{detail}"
    );
    assert!(
        detail.starts_with(&format!("update_hash={announced}: ")),
        "the detail names the update: {detail}"
    );
    assert!(resp.diagnostic.is_some(), "a 500 carries its chain");

    // The control: the same update at exactly the limit parses and reaches
    // the resolver (which then answers; the patch is never applied here).
    let mut sidecar = clean_sidecar();
    let operations: Vec<Value> = (0..1000)
        .map(|i| json!({ "op": "add", "path": format!("/x{i}"), "value": i }))
        .collect();
    sidecar["updates"][0]["patch"] = Value::Array(operations);
    let payload = json!({ "sidecar": sidecar }).to_string();
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), payload.as_bytes()),
        &ok(),
    );
    assert_eq!(resp.status, 200);
}

/// A document `depth` levels deep, as text: an object whose one member (named
/// by a marker no refusal may echo) opens `depth - 1` arrays, the innermost
/// holding the marker again. Built as text, so depths past serde_json's limit
/// can be sent.
fn deep_document(depth: usize) -> String {
    assert!(depth >= 2, "the object and at least one array");
    format!(
        r#"{{"secret-marker":{}"secret-marker"{}}}"#,
        "[".repeat(depth - 1),
        "]".repeat(depth - 1)
    )
}

/// POST `body` for `did` through the real client and resolver, and assert
/// the depth refusal: `status`, `type_uri`, a detail that names the bound and
/// echoes no body text, and no upstream request at all. Returns the detail.
fn assert_depth_refusal(label: &str, did: &str, body: &str, status: u16, type_uri: &str) -> String {
    let transport = CountingTransport::default();
    let resp = handle(
        &post_full(&resolve_path(did), body.as_bytes()),
        &client_resolver(transport.clone(), None),
    );
    assert_eq!(resp.status, status, "{label}: {}", error_detail(&resp));
    assert_error_result(&resp, type_uri);
    let detail = error_detail(&resp);
    assert!(
        detail.contains("nests past the document depth bound"),
        "{label}: {detail}"
    );
    assert!(detail.contains("deeper than 64"), "{label}: {detail}");
    assert!(!detail.contains("secret-marker"), "{label}: {detail}");
    let paths = transport.paths();
    assert!(
        paths.is_empty(),
        "{label}: refused before any upstream request: {paths:?}"
    );
    detail
}

/// The detail of a sidecar genesis document nested past the bound, before
/// the bound's own text.
const GENESIS_TOO_DEEP: &str = "the sidecar genesis document nests past the document depth bound: ";

/// The attack: a sidecar genesis document nested past the document depth
/// bound, past serde_json's own limit at 128. The body is scanned before it
/// is parsed, so the answer is the core's for sidecar text whose genesis
/// document nests that deep, 400 `INVALID_OPTIONS` (a document past the bound
/// has no hash to vouch for it, so it is refused as a hash mismatch is), at
/// every depth, before any request; its hash need not be the DID's genesis
/// bytes, since the scan runs before the hash check. Depth 68, two levels
/// below the body, sits at the body's bound: it passes the scan, and the
/// document bound refuses it with the same code when the DID is resolved, also
/// before its hash. A `genesisDocument` member name
/// spelled with a JSON unicode escape is the same member (RFC 8259 §7) and is
/// answered alike.
#[test]
fn post_genesis_that_nests_past_the_depth_bound_is_400_invalid_options() {
    for depth in [69, 126, 127, 128, 10_000] {
        let body = format!(
            r#"{{"sidecar":{{"genesisDocument":{}}}}}"#,
            deep_document(depth)
        );
        let detail = assert_depth_refusal(
            &format!("genesis at {depth}"),
            NON_CONFORMANT_GENESIS_DID,
            &body,
            400,
            INVALID_OPTIONS,
        );
        assert!(detail.starts_with(GENESIS_TOO_DEEP), "{depth}: {detail}");
    }

    let escaped = format!(
        r#"{{"sidecar":{{"\u0067enesisDocument":{}}}}}"#,
        deep_document(200)
    );
    assert!(
        escaped.contains(char::from(92)),
        "the member name is spelled with an escape"
    );
    let detail = assert_depth_refusal(
        "escaped genesisDocument",
        NON_CONFORMANT_GENESIS_DID,
        &escaped,
        400,
        INVALID_OPTIONS,
    );
    assert!(detail.starts_with(GENESIS_TOO_DEEP), "{detail}");

    let transport = CountingTransport::default();
    let body = format!(
        r#"{{"sidecar":{{"genesisDocument":{}}}}}"#,
        deep_document(68)
    );
    let resp = handle(
        &post_full(&resolve_path(NON_CONFORMANT_GENESIS_DID), body.as_bytes()),
        &client_resolver(transport.clone(), None),
    );
    assert_eq!(resp.status, 400, "{}", error_detail(&resp));
    assert_error_result(&resp, INVALID_OPTIONS);
    let detail = error_detail(&resp);
    assert!(
        detail.starts_with("the genesis document is past a document bound"),
        "{detail}"
    );
    assert!(detail.contains("deeper than 64"), "{detail}");
    let paths = transport.paths();
    assert!(paths.iter().all(|p| !p.contains("/address/")), "{paths:?}");
}

/// The attack: a sidecar update whose patch replaces the root with a document
/// nested past the bound, first at document depth 65 (six levels below the
/// body). The sidecar is refused before any entry is judged, as the core
/// refuses sidecar text that deep: 400 `INVALID_OPTIONS`, with a detail naming
/// the entry, at every depth, before any request. So is an update no signal
/// names (the scan does not know which entries are used) and an update whose
/// deep content sits in an unknown member. An update at exactly the bound
/// reaches the resolver, although it is unsigned: whether an entry is an update
/// is judged only once a signal announces it.
#[test]
fn post_sidecar_update_that_nests_past_the_depth_bound_is_400_invalid_options() {
    for depth in [65, 127, 128, 10_000] {
        let body = format!(
            r#"{{"sidecar":{{"updates":[{{"patch":[{{"op":"replace","path":"","value":{}}}]}}]}}}}"#,
            deep_document(depth)
        );
        let detail = assert_depth_refusal(
            &format!("update at {depth}"),
            VALID_DID,
            &body,
            400,
            INVALID_OPTIONS,
        );
        assert!(
            detail.starts_with("updates entry 0: the update nests past"),
            "{depth}: {detail}"
        );
    }

    // The clean scenario's sidecar with one more entry that no signal names.
    let clean_update =
        serde_json::to_string(&clean_sidecar()["updates"][0]).expect("an update serialises");
    let unreferenced = format!(
        r#"{{"sidecar":{{"updates":[{clean_update},{{"patch":[{{"op":"replace","path":"","value":{}}}]}}]}}}}"#,
        deep_document(200)
    );
    let detail = assert_depth_refusal(
        "unreferenced entry",
        VALID_DID,
        &unreferenced,
        400,
        INVALID_OPTIONS,
    );
    assert!(
        detail.starts_with("updates entry 1: the update nests past"),
        "{detail}"
    );
    let unknown_member = format!(
        r#"{{"sidecar":{{"updates":[{{"patch":[],"x":{}}}]}}}}"#,
        deep_document(200)
    );
    assert_depth_refusal(
        "deep unknown member",
        VALID_DID,
        &unknown_member,
        400,
        INVALID_OPTIONS,
    );

    let at_bound = format!(
        r#"{{"sidecar":{{"updates":[{{"patch":[{{"op":"replace","path":"","value":{}}}]}}]}}}}"#,
        deep_document(64)
    );
    let resp = handle(
        &post_full(&resolve_path(VALID_DID), at_bound.as_bytes()),
        &ok(),
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_success_result(&resp);
}

/// A body nested past the bound anywhere but under the sidecar's genesis
/// document or updates is a malformed request: 400 `INVALID_OPTIONS`, with a
/// fixed detail that echoes no body text, and the resolver is never reached.
#[test]
fn post_body_that_nests_past_the_depth_bound_elsewhere_is_400_invalid_options() {
    for (label, body) in [
        (
            "unknown member",
            format!(r#"{{"foo":{}{}}}"#, "[".repeat(200), "]".repeat(200)),
        ),
        (
            "versionId",
            format!(r#"{{"versionId":{}}}"#, deep_document(200)),
        ),
        (
            "casUpdates",
            format!(r#"{{"sidecar":{{"casUpdates":{}}}}}"#, deep_document(200)),
        ),
    ] {
        let resp = handle(
            &post_full(&resolve_path(VALID_DID), body.as_bytes()),
            &Untouchable,
        );
        assert_eq!(resp.status, 400, "{label}");
        assert_error_result(&resp, INVALID_OPTIONS);
        assert_eq!(
            error_detail(&resp),
            "the request body nests past the document depth bound: \
             the document nests containers deeper than 64 levels",
            "{label}"
        );
        assert!(resp.diagnostic.is_none(), "{label}");
    }
}

/// Two faults: a malformed `versionId` and a genesis document nested past
/// the bound. The depth refusal wins in either member order, so the answer is
/// the genesis document's 400 `INVALID_OPTIONS`, not the `versionId`'s: text
/// past serde_json's limit cannot be parsed to find the other fault, and one
/// rule at every depth leaves no cliff. With the genesis document within the
/// bound, the same `versionId` is reported.
#[test]
fn post_deep_genesis_with_a_bad_version_id_gets_the_depth_refusal() {
    let genesis = format!(r#""sidecar":{{"genesisDocument":{}}}"#, deep_document(80));
    for body in [
        format!(r#"{{"versionId":"x",{genesis}}}"#),
        format!(r#"{{{genesis},"versionId":"x"}}"#),
    ] {
        let detail = assert_depth_refusal(
            &body[..20],
            NON_CONFORMANT_GENESIS_DID,
            &body,
            400,
            INVALID_OPTIONS,
        );
        assert!(detail.starts_with(GENESIS_TOO_DEEP), "{detail}");
    }

    let shallow = format!(r#""sidecar":{{"genesisDocument":{}}}"#, deep_document(3));
    for body in [
        format!(r#"{{"versionId":"x",{shallow}}}"#),
        format!(r#"{{{shallow},"versionId":"x"}}"#),
    ] {
        let resp = handle(
            &post_full(&resolve_path(NON_CONFORMANT_GENESIS_DID), body.as_bytes()),
            &Untouchable,
        );
        assert_eq!(resp.status, 400, "{body}");
        assert_error_result(&resp, INVALID_OPTIONS);
        assert!(
            error_detail(&resp)
                .contains("versionId must be a string of ASCII digits that does not start with 0"),
            "{body}"
        );
    }
}

// ---------------------------------------------------------------------------
// Missing update data, through the real client
// ---------------------------------------------------------------------------

const MISSING_UPDATE_DATA: &str = "https://btcr2.dev/ns#MISSING_UPDATE_DATA";

/// A DID whose beacon carries a signal, resolved with no sidecar, so the
/// update the signal announces is nowhere to be found. `MISSING_UPDATE_DATA`
/// refines `INVALID_OPTIONS` (did-btcr2#393), so a GET and a POST with an
/// empty options object both answer 400 with the type URI verbatim, the
/// announced hash in the detail and no operator diagnostic.
#[test]
fn resolve_without_the_sidecar_is_400_missing_update_data() {
    let (did, beacon) = generated_did_and_beacon();
    let announced = "11".repeat(32);
    let transport =
        CountingTransport::signalling(beacon.address.clone(), signal_tx(&beacon, &announced));

    for (form, request) in [
        ("GET", get(&resolve_path(&did), &[])),
        ("POST", post_full(&resolve_path(&did), b"{}")),
    ] {
        let resp = handle(&request, &client_resolver(transport.clone(), None));
        assert_eq!(
            resp.status,
            400,
            "{form}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_error_result(&resp, MISSING_UPDATE_DATA);
        let detail = error_detail(&resp);
        assert!(detail.contains(&announced), "{form}: {detail}");
        assert!(resp.diagnostic.is_none(), "{form}: a 400 carries no chain");
    }
    let paths = transport.paths();
    assert!(
        paths
            .iter()
            .any(|p| *p == format!("/address/{}/txs", beacon.address)),
        "the beacon's history was read: {paths:?}"
    );
}
