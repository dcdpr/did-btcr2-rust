//! Resolution options and the resolution result: the Esplora URL, the version
//! conflict, the chain tip, the sidecar tables and the metadata.

use super::*;

/// Build a minimal Singleton-beacon resolver over the regtest k1 qgpakaw4
/// resolved DID document with the given `ResolutionOptions`. Pure construction
/// — no FSM stepping, no network. The document is the in-repository copy
/// of that vendor file at `19f8d424`, so this never skips: an absent copy
/// is a failure.
fn resolver_from_options(resolution_options: ResolutionOptions) -> Resolver {
    let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    let did_document = resolve_output["didDocument"].to_string();
    let initial_document = InitialDocument::from_json_string(&did_document)
        .expect("regtest k1 qgpakaw4 resolved didDocument parses");
    Resolver::new(initial_document, resolution_options).expect("the options are valid")
}

/// `ResolutionOptions.esplora_url = Some(url)` overrides the resolver's
/// request host; `Resolver::new` reads the caller-injected URL into
/// `rpc_host`. Pure-construction, fully offline.
#[test]
fn esplora_url_some_overrides_rpc_host() {
    let url = "https://node.example/api".to_string();
    let resolver = resolver_from_options(ResolutionOptions {
        esplora_url: Some(url.clone()),
        ..test_options()
    });
    assert_eq!(resolver.rpc_host, url);
}

/// `esplora_url = None` is `INVALID_OPTIONS`: the resolver has no default
/// endpoint, because a fallback to one chain would resolve a DID of
/// another chain to its genesis document with no error. Pure-construction,
/// fully offline.
#[test]
fn esplora_url_none_is_invalid_options() {
    let (_did, initial) = chain_initial_document();
    let err = Resolver::new(
        initial,
        ResolutionOptions {
            esplora_url: None,
            ..Default::default()
        },
    )
    .expect_err("a missing esplora_url must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    let detail = err.detail();
    assert!(
        detail.contains("esplora_url is required"),
        "the detail names the missing option: {detail}"
    );
}

/// The URL rule on its own: each refusal is its own variant, and http,
/// https, an uppercase scheme and a trailing slash are accepted, the
/// slash dropped.
#[test]
fn esplora_base_url_names_each_refusal() {
    let not_a_uri = |url: &str| {
        matches!(
            esplora_base_url(url),
            Err(EsploraUrlError::NotAUri { url: u, .. }) if u == url
        )
    };
    assert!(not_a_uri("http://bad host/api"));
    let url = "/api";
    let refusal = esplora_base_url(url);
    assert!(
        matches!(&refusal, Err(EsploraUrlError::NotAbsolute { url: u }) if u == url),
        "{refusal:?}"
    );
    for url in ["ftp://h/api", "ws://h/api"] {
        let refusal = esplora_base_url(url);
        assert!(
            matches!(&refusal, Err(EsploraUrlError::Scheme { url: u }) if u == url),
            "{refusal:?}"
        );
    }
    let url = "http://h/api?x=1";
    let refusal = esplora_base_url(url);
    assert!(
        matches!(&refusal, Err(EsploraUrlError::Query { url: u }) if u == url),
        "{refusal:?}"
    );
    let url = "http://h/api#x";
    let refusal = esplora_base_url(url);
    assert!(
        matches!(&refusal, Err(EsploraUrlError::Fragment { url: u }) if u == url),
        "{refusal:?}"
    );
    let url = "http://u:p@h/api";
    let refusal = esplora_base_url(url);
    assert!(
        matches!(&refusal, Err(EsploraUrlError::UserInfo { url: u }) if u == url),
        "{refusal:?}"
    );
    for (url, base) in [
        ("http://h/api", "http://h/api"),
        ("https://h/api", "https://h/api"),
        ("HTTPS://h/api", "HTTPS://h/api"),
        ("http://h/api/", "http://h/api"),
    ] {
        assert_eq!(esplora_base_url(url).ok().as_deref(), Some(base), "{url}");
    }
}

/// An `esplora_url` the request URIs cannot be formed from is
/// `INVALID_OPTIONS` at construction, never a panic on the request path:
/// a space in the host, a bare path with no scheme or host, a query
/// string, a fragment, user information and a scheme other than http or
/// https are each rejected by name. A trailing slash is tolerated and dropped so the request paths
/// carry no `//`, and the scheme is matched case-insensitively.
#[test]
fn esplora_url_is_validated_at_construction() {
    let (_did, initial) = chain_initial_document();
    for (url, names) in [
        ("http://bad host/api", "is not a valid URI"),
        ("/api", "must be an absolute URI"),
        (
            "http://esplora.test/api?x=1",
            "must not carry a query string",
        ),
        ("ftp://esplora.test/api", "http or https"),
        ("ws://esplora.test/api", "http or https"),
        ("http://esplora.test/api#x", "must not carry a fragment"),
        ("http://esplora.test/api/#", "must not carry a fragment"),
        (
            "http://user:pw@esplora.test/api",
            "must not carry user information",
        ),
        (
            "https://user@esplora.test/api",
            "must not carry user information",
        ),
    ] {
        let err = Resolver::new(
            initial.clone(),
            ResolutionOptions {
                esplora_url: Some(url.to_string()),
                ..Default::default()
            },
        )
        .expect_err("an unusable esplora_url must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        let detail = err.rendered_detail();
        assert!(
            detail.contains(url) && detail.contains(names),
            "`{url}`: the wire detail names the URL and the reason: {detail}"
        );
    }

    let resolver = Resolver::new(
        initial,
        ResolutionOptions {
            esplora_url: Some("http://esplora.test/api/".to_string()),
            ..test_options()
        },
    )
    .expect("a trailing slash is tolerated");
    assert_eq!(resolver.rpc_host, "http://esplora.test/api");
    let ResolverState::Requests(_next, beacons) = resolver
        .resolve()
        .expect("Init step yields beacon requests")
    else {
        panic!("expected Requests from Init step");
    };
    for req in beacons.values().flatten() {
        let uri = req.uri().to_string();
        assert!(
            uri.starts_with("http://esplora.test/api/address/") && !uri.contains("//address"),
            "the request URI is the base plus the path, got {uri}"
        );
    }

    let (_did, initial) = chain_initial_document();
    Resolver::new(
        initial,
        ResolutionOptions {
            esplora_url: Some("HTTPS://esplora.test/api".to_string()),
            ..test_options()
        },
    )
    .expect("an upper-case https scheme is accepted");
}

/// A refused `esplora_url` is `INVALID_OPTIONS` naming the option, with
/// the URL rule's refusal as the source: the wire detail is
/// `esplora_url: ` followed by the refusal, `Display` is the option name
/// alone.
#[test]
fn esplora_url_refusal_keeps_its_cause() {
    let (_did, initial) = chain_initial_document();
    let err = Resolver::new(
        initial,
        ResolutionOptions {
            esplora_url: Some("ftp://esplora.test/api".to_string()),
            ..Default::default()
        },
    )
    .expect_err("an ftp esplora_url must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(err.detail(), "esplora_url");
    assert_eq!(err.to_string(), "esplora_url");
    let cause = crate::error::assert_keeps_cause::<EsploraUrlError>(&err);
    assert!(
        matches!(cause, EsploraUrlError::Scheme { url } if url == "ftp://esplora.test/api"),
        "{cause:?}"
    );
    assert_eq!(
        err.rendered_detail(),
        "esplora_url: `ftp://esplora.test/api` must use the http or https scheme"
    );
}

/// A URL the URI parser refuses keeps the parser's failure, as the
/// opaque `UriError`, as the source of `NotAUri`, whose own message
/// names the URL only; through the `esplora_url` option the chain
/// reaches it and the wire detail prints it once.
#[test]
fn an_esplora_url_that_is_not_a_uri_keeps_the_parser_failure_as_its_cause() {
    use std::error::Error as _;
    let url = "http://h/a b";
    let refusal = esplora_base_url(url).expect_err("a space is not a URI");
    assert!(
        matches!(&refusal, EsploraUrlError::NotAUri { url: u, .. } if u == url),
        "{refusal:?}"
    );
    assert_eq!(refusal.to_string(), "`http://h/a b` is not a valid URI");
    let parser = refusal
        .source()
        .and_then(|s| s.downcast_ref::<UriError>())
        .expect("the parser's failure is the source");
    let parser_text = parser.to_string();
    assert!(!parser_text.is_empty());
    let direct = url
        .parse::<esploda::http::Uri>()
        .expect_err("the parser refuses a space");
    assert_eq!(parser_text, direct.to_string());
    assert!(
        !refusal.to_string().contains(&parser_text),
        "{refusal} repeats {parser_text}"
    );
    assert!(parser.source().is_none(), "{parser:?}");

    let (_did, initial) = chain_initial_document();
    let err = Resolver::new(
        initial,
        ResolutionOptions {
            esplora_url: Some(url.to_string()),
            ..Default::default()
        },
    )
    .expect_err("an esplora_url that is not a URI must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    let reached = std::iter::successors(std::error::Error::source(&err), |e| (*e).source())
        .find_map(|e| e.downcast_ref::<UriError>());
    assert!(reached.is_some(), "no UriError behind {err:?}");
    let detail = err.problem_details()["detail"].clone();
    let detail = detail.as_str().expect("the detail is a string");
    assert!(
        detail.contains("is not a valid URI") && detail.contains(&parser_text),
        "{detail}"
    );
    assert_eq!(detail.matches(&parser_text).count(), 1, "{detail}");
}

/// `versionId` and `versionTime` together are `INVALID_OPTIONS`, raised
/// by `Resolver::new` before any beacon request is built; either one on
/// its own is accepted. Pure construction, fully offline.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process" (raise
/// `INVALID_OPTIONS` if both are provided; DID Resolution defines them as
/// mutually exclusive).
#[test]
fn version_id_and_version_time_together_are_invalid_options() {
    let (_did, initial) = chain_initial_document();
    let err = Resolver::new(
        initial.clone(),
        ResolutionOptions {
            version_id: Some(requested_version(2)),
            version_time: Some(version_time_at(1_700_000_000)),
            ..test_options()
        },
    )
    .expect_err("versionId and versionTime together must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    let detail = err.detail();
    assert!(
        detail.contains("versionId") && detail.contains("versionTime"),
        "the detail names both options: {detail}"
    );
    assert_eq!(
        err.problem_details()["type"],
        "https://www.w3.org/ns/did#INVALID_OPTIONS"
    );

    // Each option alone is a valid resolution.
    Resolver::new(
        initial.clone(),
        ResolutionOptions {
            version_id: Some(requested_version(2)),
            ..test_options()
        },
    )
    .expect("versionId alone is valid");
    Resolver::new(
        initial,
        ResolutionOptions {
            version_time: Some(version_time_at(1_700_000_000)),
            ..test_options()
        },
    )
    .expect("versionTime alone is valid");
}

/// `didResolutionMetadata.contentType` is `application/did` whatever the
/// `accept` option holds: absent, a type that is not a DID document
/// representation, a raw multi-range `Accept` header, the two DID Core 1.0
/// types, and `application/did` itself. The caller's text never becomes
/// the reported media type.
///
/// Spec: did-btcr2/src/data-structures.md:376 (a resolver returning a
/// bare DID document MUST use the media type `application/did`;
/// `contentType` records the media type of the DID document itself).
#[test]
fn content_type_is_application_did_whatever_accept_holds() {
    for accept in [
        None,
        Some("image/png"),
        Some("application/did+ld+json, */*;q=0.1"),
        Some("application/did+json"),
        Some("application/did+ld+json"),
        Some("application/did"),
    ] {
        let (_did, initial) = chain_initial_document();
        let resolver = Resolver::new(
            initial,
            ResolutionOptions {
                accept: accept.map(str::to_string),
                ..test_options()
            },
        )
        .expect("options are valid");
        let result = drive_to_resolved(resolver, vec![]);
        assert_eq!(
            result.resolution_metadata.content_type.as_deref(),
            Some("application/did"),
            "accept {accept:?}: data-structures.md:376 makes a bare document application/did"
        );
    }
}

/// The same rejection reaches a `Document::resolve` caller as the
/// document-level error wrapping `INVALID_OPTIONS`.
#[test]
fn document_resolve_surfaces_invalid_options() {
    let (did, _initial) = chain_initial_document();
    let err = Document::resolve(
        &did,
        ResolutionOptions {
            version_id: Some(requested_version(1)),
            version_time: Some(version_time_at(1_700_000_000)),
            ..test_options()
        },
    )
    .expect_err("versionId and versionTime together must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
}

/// A spec-form sidecar JSON deserializes into `SidecarData`;
/// `update_lookup_table` contains one entry per spec-form update, keyed by
/// the JSON Document Hash (`Update::json_document_hash`).
///
/// Spec: did-btcr2/src/operations/resolve.md:76-78 (Process Sidecar Data:
/// build a map from hash to update).
#[test]
fn sidecar_lookup_table_keyed_by_jcs_hash() {
    let raw = include_str!("../../../fixtures/spec-form/sidecar-two-updates.json");
    let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
    let sidecar = SidecarData::from_json_value(value).expect("sidecar deserializes");

    // Two updates → two lookup-table entries.
    assert_eq!(sidecar.updates.len(), 2);
    assert_eq!(sidecar.update_lookup_table.len(), 2);

    // Each table entry is keyed by the JCS hash of the corresponding update.
    for update in &sidecar.updates {
        let key = update.json_document_hash().expect("a signed update hashes");
        assert!(
            sidecar.update_lookup_table.contains_key(&key),
            "lookup table must be keyed by Update::json_document_hash"
        );
    }
}

/// `Resolver::resolve` terminal state returns
/// `ResolverState::Resolved(ResolutionResult { resolution_metadata, document,
/// document_metadata })` — the spec resolution triple.
///
/// Spec: did-btcr2/src/operations/resolve.md:51-60 (return signature).
#[test]
fn resolve_returns_the_resolution_triple() {
    let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let result = resolve_with_no_signals(resolver);

    // Structural: destructuring the triple is a compile-time guarantee;
    // assert the runtime shape — an un-mutated DID document at version 1.
    let ResolutionResult {
        resolution_metadata: _,
        document,
        document_metadata,
    } = result;
    assert_eq!(document.fields.id.encode(), QGPAKAW4_DID);
    assert_eq!(document_metadata.version_id, NonZeroU64::MIN);
    assert!(!document_metadata.deactivated);
    // The tip is required, so confirmations is always present; no update
    // applied → 0.
    assert_eq!(document_metadata.confirmations, 0);
}

/// The regtest k1 qgpakaw4 initial document `resolver_with` builds over,
/// for the tests of what `Resolver::new` refuses.
fn qgpakaw4_initial_document() -> InitialDocument {
    let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    InitialDocument::from_json_string(&resolve_output["didDocument"].to_string())
        .expect("regtest k1 qgpakaw4 resolved didDocument parses")
}

/// A resolution without a chain tip is refused as `INVALID_OPTIONS` before
/// any request: every confirmation count is measured against the tip, and
/// `confirmations` is REQUIRED in `didDocumentMetadata`.
///
/// Spec: did-btcr2/src/operations/resolve.md:57.
#[test]
fn a_resolution_without_a_chain_tip_is_invalid_options() {
    let err = Resolver::new(
        qgpakaw4_initial_document(),
        ResolutionOptions {
            chain_tip_height: None,
            ..test_options()
        },
    )
    .expect_err("a resolution without a chain tip must be refused");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    let detail = err.detail();
    assert!(
        detail.contains("chain_tip_height is required"),
        "the detail names the missing option: {detail}"
    );
}

/// With neither `esplora_url` nor a chain tip, the refusal names
/// `esplora_url`: it is checked first.
#[test]
fn the_esplora_url_is_checked_before_the_chain_tip() {
    let err = Resolver::new(
        qgpakaw4_initial_document(),
        ResolutionOptions {
            esplora_url: None,
            chain_tip_height: None,
            ..test_options()
        },
    )
    .expect_err("a resolution without esplora_url or a chain tip must be refused");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    let detail = err.detail();
    assert!(
        detail.starts_with("esplora_url is required"),
        "the esplora_url refusal comes first: {detail}"
    );
}

/// With `versionId` and `versionTime` both set and no chain tip, the
/// refusal names the version conflict: it is checked before the tip.
///
/// Spec: did-btcr2/src/operations/resolve.md:25.
#[test]
fn the_version_conflict_is_checked_before_the_chain_tip() {
    let version_time = "2025-01-01T00:00:00Z".parse().expect("a versionTime");
    let err = Resolver::new(
        qgpakaw4_initial_document(),
        ResolutionOptions {
            version_id: Some(requested_version(1)),
            version_time: Some(version_time),
            chain_tip_height: None,
            ..test_options()
        },
    )
    .expect_err("a version conflict must be refused");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(
        err.detail(),
        "versionId and versionTime are mutually exclusive; supply at most one"
    );
}

/// A never-updated DID resolved with a chain tip reports `confirmations:
/// 0` on the wire — present, as the spec requires — not an omitted key.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process" (`block_confirmations`
/// starts at `0`; `confirmations` is REQUIRED in `didDocumentMetadata`).
#[test]
fn genesis_resolve_with_a_tip_reports_zero_confirmations() {
    let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let result = resolve_with_no_signals(resolver);
    assert_eq!(result.document_metadata.confirmations, 0);
    let json =
        serde_json::to_string(&result.document_metadata).expect("document metadata serializes");
    assert!(
        json.contains(r#""confirmations":0"#),
        "confirmations is emitted as 0, not omitted: {json}"
    );
}

/// `DocumentMetadata.version_id` round-trips as an ASCII string.
/// The exhaustive serde round-trip (json + jcs + numeric-rejection) is pinned
/// by `document::tests::metadata::document_metadata_version_id_round_trips_as_ascii_string`
/// This resolver-level test asserts the version_id that the
/// FSM actually produces serializes to the string form.
///
/// Spec: did-btcr2/src/data-structures.md:405 (versionId is ASCII string).
#[test]
fn metadata_version_id_is_an_ascii_string() {
    let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let result = resolve_with_no_signals(resolver);
    let json =
        serde_json::to_string(&result.document_metadata).expect("document metadata serializes");
    // version_id == 1 for an un-updated document; must be the ASCII string "1".
    assert!(
        json.contains(r#""versionId":"1""#),
        "resolver-produced versionId must serialize as ASCII string, got: {json}"
    );
}

/// `confirmations(tip, height)` in its three regimes: below the tip,
/// at the tip, above the tip.
///
/// Spec: did-btcr2/src/operations/resolve.md:148.
#[test]
fn confirmations_count_from_the_tip_and_zero_above_it() {
    assert_eq!(confirmations(100, 90), 11);
    assert_eq!(confirmations(100, 100), 1);
    assert_eq!(confirmations(100, 150), 0);
    assert_eq!(
        confirmations(u32::MAX, 0),
        1 << 32,
        "the largest count is one past a u32, and is not cut to it"
    );
}

/// A signal one block above the caller's chain tip has zero
/// confirmations, which is below any `minConf` (at least one), so it is
/// skipped as not yet part of the settled history: the walk resolves the
/// genesis document.
///
/// Spec: did-btcr2/src/operations/resolve.md:148.
#[test]
fn a_block_above_the_chain_tip_is_not_yet_a_signal_at_min_conf_one() {
    let (initial, v2, _v3) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    let height = 200;
    let tx = confirmed_signal_tx(
        v2.json_document_hash(),
        height,
        1_700_000_000,
        0x71,
        &addresses[0],
    );
    let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
        min_conf: MinConf::new(1),
        chain_tip_height: Some(height - 1),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, _rounds) = drive_capture_rounds(resolver, &fixture, "test/above-tip");
    let result = result.expect("a signal above the tip is skipped, not an error");
    assert_eq!(
        result.document_metadata.version_id,
        NonZeroU64::MIN,
        "the signal above the tip is not applied"
    );
    assert_eq!(result.document_metadata.confirmations, 0);
}

/// `confirmations == tip - current_block_height + 1` for a block at or
/// below the tip (tip > h, tip == h), `0` for a block above the tip
/// (not yet visible to the caller), and `0` when nothing applied. This
/// exercises only `terminal_state`'s formatting
/// of `current_block_height`, which is unchanged; the *accounting* of that
/// height (most-recently-applied unique update, not a running min across
/// distinct updates) is driven end-to-end by
/// `confirmations_use_the_most_recently_applied_update` and
/// `later_duplicate_does_not_raise_confirmations`.
///
/// Spec: did-btcr2/src/operations/resolve.md:38,60.
#[test]
fn metadata_confirmations_count_zero_for_a_block_above_the_tip() {
    // terminal_state computes confirmations from chain_tip_height +
    // current_block_height. Drive the field directly to cover the three
    // arithmetic regimes plus the no-update case.
    let mut resolver = resolver_with(SidecarData::default(), 100);

    // tip > h: 100 - 90 + 1 = 11.
    resolver.current_block_height = Some(90);
    assert_eq!(
        resolver.terminal_state().document_metadata.confirmations,
        11
    );

    // tip == h: 100 - 100 + 1 = 1.
    resolver.current_block_height = Some(100);
    assert_eq!(resolver.terminal_state().document_metadata.confirmations, 1);

    // tip < h: the block is above the caller's tip and counts zero.
    resolver.current_block_height = Some(150);
    assert_eq!(resolver.terminal_state().document_metadata.confirmations, 0);

    // No applied update → confirmations 0: the spec's starting value, and
    // REQUIRED in the metadata, so it is emitted rather than omitted.
    resolver.current_block_height = None;
    assert_eq!(resolver.terminal_state().document_metadata.confirmations, 0);
}
