//! A genesis document the sidecar lacks: requested in the first content round, and
//! judged when it is supplied or not available.

use super::*;

/// Genesis bytes a caller supplied, once parsed, go through the checks
/// the same document in the sidecar gets, with the codes resolve.md:86-87
/// give each origin: the same document for a valid genesis; for a number
/// no double holds, a document with the wrong hash and one past a document
/// bound, `INVALID_DID_DOCUMENT` from content but `INVALID_OPTIONS` from the
/// sidecar; for a non-conformant document, the same code and detail from
/// both.
#[test]
fn a_supplied_genesis_gets_the_checks_of_a_sidecar_one_with_its_own_codes() {
    let valid = genesis_with_placeholder_in_an_endpoint();

    let mut committed_number = genesis_with_placeholder_in_an_endpoint();
    committed_number["n"] = json!(9_007_199_254_740_992u64);
    let mut inexact = committed_number.clone();
    inexact["n"] = json!(9_007_199_254_740_993u64);

    let tampered = genesis_with(|g| g["service"][1]["serviceEndpoint"] = json!("x"));
    let non_conformant = genesis_with(|g| {
        g.as_object_mut().expect("an object").remove("@context");
    });
    let (oversized, oversized_intermediate) = oversized_intermediate();

    use ErrorCode::{InvalidDidDocument, InvalidOptions};
    /// The codes from content and from the sidecar, `None` for a document
    /// that resolves.
    type Codes = Option<(ErrorCode, ErrorCode)>;
    let cases: [(&str, Did, Value, Codes); 5] = [
        ("valid", x1_did_over(&valid), valid, None),
        (
            "a number no double holds",
            x1_did_over(&committed_number),
            inexact,
            Some((InvalidDidDocument, InvalidOptions)),
        ),
        (
            "a document with the wrong hash",
            x1_did_over(&genesis_with_placeholder_in_an_endpoint()),
            tampered,
            Some((InvalidDidDocument, InvalidOptions)),
        ),
        (
            "non-conformant",
            x1_did_over(&non_conformant),
            non_conformant,
            Some((InvalidDidDocument, InvalidDidDocument)),
        ),
        (
            "past a document bound",
            x1_did_for(&oversized_intermediate),
            oversized,
            Some((InvalidDidDocument, InvalidOptions)),
        ),
    ];
    for (name, did, genesis, codes) in cases {
        let supplied = InitialDocument::from_supplied_genesis(&did, did.hash_unchecked(), &genesis);
        let sidecar = InitialDocument::from_did(&did, &sidecar_genesis_options(genesis));
        match (supplied, sidecar, codes) {
            (Ok(supplied), Ok(sidecar), None) => assert_eq!(supplied, sidecar, "{name}"),
            (Err(supplied), Err(sidecar), Some((content_code, sidecar_code))) => {
                assert_eq!(supplied.code(), content_code, "{name}: {supplied:?}");
                assert_eq!(sidecar.code(), sidecar_code, "{name}: {sidecar:?}");
                if content_code == sidecar_code {
                    assert_same_error(&supplied, &sidecar);
                }
                if name == "past a document bound" {
                    for err in [&supplied, &sidecar] {
                        crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(err);
                    }
                }
            }
            (supplied, sidecar, _) => {
                panic!("{name}: supplied {supplied:?} differs from sidecar {sidecar:?}")
            }
        }
    }
}

/// resolve.md:87: an x1 DID whose sidecar has no genesis document is
/// not refused when the resolver is built; its first round asks for the
/// content `genesis_bytes` names, alone.
#[test]
fn an_x1_genesis_the_sidecar_lacks_is_the_first_content_round() {
    use crate::resolver::ResolverState;
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    let resolver = Document::resolve(&did, content_round_options())
        .expect("the genesis document is asked for, not refused");
    match resolver.resolve() {
        Ok(ResolverState::ContentRequests(_, hashes)) => {
            assert_eq!(hashes, vec![did.hash_unchecked()]);
        }
        other => panic!("expected a content round for the genesis document, got {other:?}"),
    }
}

/// Genesis bytes the caller supplies resolve to the same document and
/// metadata as the same genesis in the sidecar, and the beacons are
/// scanned once it is established.
#[test]
fn a_supplied_genesis_resolves_like_a_sidecar_one() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&genesis);
    let answer = HashMap::from([(did.hash_unchecked(), genesis_jcs_bytes(&genesis))]);
    let supplied = resolve_answering_genesis(&did, content_round_options(), answer)
        .expect("the supplied genesis resolves");

    let resolver = Document::resolve(&did, sidecar_genesis_options(genesis))
        .expect("the sidecar genesis resolves");
    let sidecar = drive_without_signals(resolver.resolve().expect("the beacon round"))
        .expect("the sidecar genesis resolves");

    assert_eq!(supplied.document.as_ref(), sidecar.document.as_ref());
    assert_eq!(supplied.document.as_ref()["id"], json!(did.encode()));
    assert_eq!(
        serde_json::to_value(&supplied.document_metadata).expect("metadata serializes"),
        serde_json::to_value(&sidecar.document_metadata).expect("metadata serializes"),
    );
    assert_eq!(
        supplied.resolution_metadata.content_type,
        sidecar.resolution_metadata.content_type
    );
}

/// `genesis_with_placeholder_in_an_endpoint()` with two numbers parsed
/// from text RFC 8785 spells differently: `1.0` (written `1`) and `1e2`
/// (written `100`). Parsed from text so that, under serde_json's
/// `arbitrary_precision`, the value keeps that spelling.
fn genesis_with_numbers() -> Value {
    let mut genesis = genesis_with_placeholder_in_an_endpoint();
    genesis["x"] = serde_json::from_str::<Value>("1.0").expect("1.0 is a JSON number");
    genesis["y"] = serde_json::from_str::<Value>("1e2").expect("1e2 is a JSON number");
    genesis
}

/// resolve.md:101 serializes the Genesis Document with JCS before the
/// placeholder is replaced, so these numbers resolve to the values RFC
/// 8785 writes for them: `1.0` is `1` and `1e2` is `100`, in every build
/// of serde_json. The create path builds the initial document
/// the same way.
#[test]
fn a_genesis_number_is_resolved_in_its_rfc_8785_spelling() {
    let genesis = genesis_with_numbers();
    let did = x1_did_over(&genesis);

    let resolver = Document::resolve(&did, sidecar_genesis_options(genesis.clone()))
        .expect("the sidecar genesis resolves");
    let resolved = drive_without_signals(resolver.resolve().expect("the beacon round"))
        .expect("the sidecar genesis resolves");
    assert_eq!(resolved.document.as_ref()["x"], json!(1));
    assert_eq!(resolved.document.as_ref()["y"], json!(100));

    let intermediate = IntermediateDocument::from_json_value(genesis, Network::Regtest)
        .expect("the genesis document is structurally valid");
    let (created_did, created) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("the genesis document mints an x1 DID");
    assert_eq!(created_did, did);
    assert_eq!(created.as_ref()["x"], json!(1));
    assert_eq!(created.as_ref()["y"], json!(100));
}

/// resolve.md:101 serializes the Genesis Document with JCS whether it comes
/// from the sidecar or from CAS, so a genesis document holding numbers
/// that JCS respells resolves to the same document and metadata from the
/// sidecar as from content the caller supplies.
#[test]
fn a_genesis_with_numbers_resolves_alike_from_the_sidecar_and_from_content() {
    let genesis = genesis_with_numbers();
    let did = x1_did_over(&genesis);
    let answer = HashMap::from([(did.hash_unchecked(), genesis_jcs_bytes(&genesis))]);
    let supplied = resolve_answering_genesis(&did, content_round_options(), answer)
        .expect("the supplied genesis resolves");

    let resolver = Document::resolve(&did, sidecar_genesis_options(genesis))
        .expect("the sidecar genesis resolves");
    let sidecar = drive_without_signals(resolver.resolve().expect("the beacon round"))
        .expect("the sidecar genesis resolves");

    assert_eq!(supplied.document.as_ref(), sidecar.document.as_ref());
    assert_eq!(
        serde_json::to_value(&supplied.document_metadata).expect("metadata serializes"),
        serde_json::to_value(&sidecar.document_metadata).expect("metadata serializes"),
    );
    assert_eq!(sidecar.document.as_ref()["x"], json!(1));
}

/// A genesis document the caller does not supply is not available from
/// CAS, `MISSING_GENESIS_DOCUMENT` (resolve.md:87), after the round
/// instead of when the resolver is built.
#[test]
fn a_genesis_answered_not_available_is_missing_genesis_document() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    let err = resolve_answering_genesis(&did, content_round_options(), HashMap::new())
        .expect_err("no genesis document");
    assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
    assert_eq!(err.detail(), genesis_not_available_detail(&did));
}

/// update-data-distribution.md:54: bytes whose SHA-256 is not
/// `genesis_bytes` are not used, even when they are the same JSON in
/// another form: the pretty-printed genesis has the right JSON Document
/// Hash but not the right raw hash, so the Genesis Document is not
/// available from CAS (resolve.md:87).
#[test]
fn a_supplied_genesis_whose_raw_hash_differs_is_missing_genesis_document() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&genesis);
    let pretty = serde_json::to_vec_pretty(&genesis).expect("the genesis serializes");
    assert_ne!(pretty, genesis_jcs_bytes(&genesis));
    let err = supplied_genesis_error(&did, pretty);
    assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
    assert_eq!(err.detail(), genesis_not_available_detail(&did));
}

/// Bytes over the document size bound that are not the content are not
/// used: not available, not refused for their size.
#[test]
fn an_oversized_supplied_genesis_that_is_not_the_content_is_missing_genesis_document() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    let err = supplied_genesis_error(&did, vec![b' '; crate::limits::MAX_DOCUMENT_BYTES + 1]);
    assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
    assert_eq!(err.detail(), genesis_not_available_detail(&did));
}

/// Genesis bytes over the document size bound are refused before the
/// parse as `INVALID_DID_DOCUMENT` with the size breach as the cause: the DID
/// committed to these bytes, so the fault is the document's. The same
/// document in the sidecar is `INVALID_OPTIONS`.
#[test]
fn an_oversized_supplied_genesis_is_invalid_did_document() {
    let bytes = vec![b' '; crate::limits::MAX_DOCUMENT_BYTES + 1];
    let did = x1_did_over_bytes(&bytes);
    let err = supplied_genesis_error(&did, bytes);
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "genesis_bytes={}: the genesis document is past a document bound",
            hex::encode(did.hash_unchecked().as_bytes())
        )
    );
    let breach = crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&err);
    assert!(
        matches!(
            breach,
            crate::limits::LimitBreach::Size { limit } if *limit == crate::limits::MAX_DOCUMENT_BYTES
        ),
        "{breach:?}"
    );
}

/// Genesis bytes from CAS that are not JSON are no JSON object
/// (resolve.md:87): `INVALID_DID_DOCUMENT`.
#[test]
fn a_cas_genesis_document_that_is_not_json_is_invalid_did_document() {
    let bytes = b"not json".to_vec();
    let did = x1_did_over_bytes(&bytes);
    let err = supplied_genesis_error(&did, bytes);
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "genesis_bytes={}: the supplied Genesis Document is not JSON",
            hex::encode(did.hash_unchecked().as_bytes())
        )
    );
}

/// resolve.md:87 checks a Genesis Document from CAS for a JSON object
/// before its hash: JSON that is not an object is refused as such,
/// although its JSON Document Hash is not `genesis_bytes` either (the
/// DIDs are minted over the raw bytes, so the raw hash gate passes).
#[test]
fn a_cas_genesis_document_that_is_not_an_object_is_invalid_did_document() {
    for text in [&b"[1]"[..], b"5", b"\"x\"", b"[ 1 ]"] {
        let did = x1_did_over_bytes(text);
        let err = supplied_genesis_error(&did, text.to_vec());
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert_eq!(
            err.detail(),
            "the Genesis Document is not a JSON object",
            "{}",
            String::from_utf8_lossy(text)
        );
    }
}

/// Genesis bytes from CAS that give a member name twice get no check of
/// their own: the parse keeps the last one, so the JSON Document Hash is
/// not `genesis_bytes` and the hash comparison refuses them as
/// `INVALID_DID_DOCUMENT` (resolve.md:87).
#[test]
fn a_supplied_genesis_repeating_a_member_name_is_invalid_did_document() {
    let bytes = br#"{"a":1,"a":2}"#.to_vec();
    let did = x1_did_over_bytes(&bytes);
    let err = supplied_genesis_error(&did, bytes);
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert!(
        err.detail()
            .starts_with("the genesisDocument does not match the DID's genesis hash"),
        "{err:?}"
    );
}

/// Genesis bytes from CAS that are the raw preimage of `genesis_bytes`
/// but not in JCS form (members out of order, a space after a colon) have
/// a JSON Document Hash other than `genesis_bytes`: `INVALID_DID_DOCUMENT`
/// (resolve.md:87), not the sidecar's `INVALID_OPTIONS`.
#[test]
fn a_cas_genesis_document_whose_jcs_hash_differs_is_invalid_did_document() {
    for text in [&br#"{"b":1,"a":2}"#[..], br#"{"a": 1}"#] {
        let value: Value = serde_json::from_slice(text).expect("the text is JSON");
        assert_ne!(
            crate::jcs::canonicalize(&value).expect("I-JSON").as_bytes(),
            text
        );
        let did = x1_did_over_bytes(text);
        let err = supplied_genesis_error(&did, text.to_vec());
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert!(
            err.detail()
                .starts_with("the genesisDocument does not match the DID's genesis hash"),
            "{err:?}"
        );
    }
}

/// Genesis bytes from CAS holding an integer no double holds fail the
/// number check, before the hash: `INVALID_DID_DOCUMENT`.
#[test]
fn a_cas_genesis_document_that_is_not_i_json_is_invalid_did_document() {
    let bytes = br#"{"a":9007199254740993}"#.to_vec();
    let did = x1_did_over_bytes(&bytes);
    let err = supplied_genesis_error(&did, bytes);
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert_eq!(err.detail(), "the genesis document is not I-JSON");
    crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
}

/// A sidecar `genesisDocument` holding an integer no double holds is
/// `INVALID_OPTIONS`: RFC 8785 writes 2^53 + 1 as 2^53, so the numbers
/// are checked before the hash: the hash of a document holding such a
/// number cannot vouch for it, so it is refused as a hash mismatch is
/// (resolve.md:86). The DID is created from the same document holding
/// 2^53, so the hash alone would match.
#[test]
fn a_sidecar_genesis_document_that_is_not_i_json_is_invalid_options() {
    let did = x1_did_over(&json!({ "a": 9_007_199_254_740_992u64 }));
    let relayed = json!({ "a": 9_007_199_254_740_993u64 });
    assert_eq!(crate::jcs::hash(&relayed).unwrap(), did.hash_unchecked());
    let err = resolve_genesis(&did, relayed).expect_err("2^53 + 1 is not I-JSON");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(err.detail(), "the genesisDocument is not I-JSON");
    crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
}

/// A small genesis document holding `1e400`, which a value holds only under
/// serde_json's `arbitrary_precision` feature, is refused for the number and
/// not for its size: `INVALID_OPTIONS` from the sidecar, `INVALID_DID_DOCUMENT`
/// from content. Without the feature the text does not parse.
#[test]
fn a_genesis_holding_a_number_with_no_finite_double_is_refused_for_the_number() {
    let genesis = genesis_with(|g| g["n"] = json!("@@VALUE@@"));
    let text = genesis.to_string().replace("\"@@VALUE@@\"", "1e400");
    let did = x1_did_over_bytes(text.as_bytes());
    let content = supplied_genesis_error(&did, text.clone().into_bytes());
    assert_eq!(content.code(), ErrorCode::InvalidDidDocument, "{content:?}");

    let value = match serde_json::from_str::<Value>(&text) {
        Ok(value) => value,
        Err(e) => {
            assert!(e.to_string().contains("number out of range"), "{e}");
            assert!(cause_of::<serde_json::Error>(&content).is_some());
            return;
        }
    };
    let sidecar = resolve_genesis(&did, value).expect_err("1e400 is not I-JSON");
    assert_eq!(sidecar.code(), ErrorCode::InvalidOptions, "{sidecar:?}");
    for (err, detail) in [
        (content, "the genesis document is not I-JSON"),
        (sidecar, "the genesisDocument is not I-JSON"),
    ] {
        assert_eq!(err.detail(), detail);
        let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
        assert!(
            matches!(cause, crate::jcs::Error::NotFinite(_)),
            "{cause:?}"
        );
    }
}

/// resolve.md:86: a sidecar `genesisDocument` whose hash is `genesis_bytes`
/// but which is not a JSON object is `INVALID_DID_DOCUMENT`; the hash is
/// judged first, so the same document under another DID is
/// `INVALID_OPTIONS`.
#[test]
fn a_sidecar_genesis_document_of_the_right_hash_that_is_not_an_object_is_invalid_did_document() {
    for genesis in [json!([1]), json!(5), json!("x")] {
        let did = x1_did_over(&genesis);
        let err = resolve_genesis(&did, genesis.clone()).expect_err("not an object");
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDidDocument,
            "{genesis}: {err:?}"
        );
        assert_eq!(
            err.detail(),
            "the Genesis Document is not a JSON object",
            "{genesis}"
        );

        let other = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let err = resolve_genesis(&other, genesis.clone()).expect_err("another hash");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{genesis}: {err:?}");
    }
}

/// One document whose hash is not the DID's genesis bytes, through both
/// origins: in the sidecar it is `INVALID_OPTIONS` (resolve.md:86), as
/// content from CAS `INVALID_DID_DOCUMENT` (resolve.md:87). The DID is
/// minted over the raw bytes `B`, written with a space after a colon, so
/// the CAS raw hash gate passes and the JSON Document Hash of `B`, like
/// that of the parsed value of `B` in the sidecar, is not `genesis_bytes`.
#[test]
fn the_same_mismatched_genesis_is_invalid_options_in_the_sidecar_and_invalid_did_document_from_cas()
{
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let mut bytes = genesis_jcs_bytes(&genesis);
    let colon = bytes
        .iter()
        .position(|b| *b == b':')
        .expect("the document has a member");
    bytes.insert(colon + 1, b' ');
    let did = x1_did_over_bytes(&bytes);
    let value: Value = serde_json::from_slice(&bytes).expect("the text is JSON");
    assert_eq!(value, genesis);

    let cas = supplied_genesis_error(&did, bytes);
    assert_eq!(cas.code(), ErrorCode::InvalidDidDocument, "{cas:?}");

    let sidecar = resolve_genesis(&did, value).expect_err("the hash differs");
    assert_eq!(sidecar.code(), ErrorCode::InvalidOptions, "{sidecar:?}");

    assert_eq!(cas.detail(), sidecar.detail());
    assert!(
        cas.detail()
            .starts_with("the genesisDocument does not match the DID's genesis hash"),
        "{cas:?}"
    );
}

/// A genesis document whose hash is the DID's genesis bytes but that is
/// not a conformant DID document fails the sidecar path's structure check.
#[test]
fn a_supplied_genesis_that_is_not_conformant_is_invalid_did_document() {
    let genesis = genesis_with(|g| {
        g.as_object_mut().expect("an object").remove("@context");
    });
    let did = x1_did_over(&genesis);
    let err = supplied_genesis_error(&did, genesis_jcs_bytes(&genesis));
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert!(
        err.rendered_detail().contains("`@context` does not exist"),
        "{}",
        err.rendered_detail()
    );
}

/// Genesis bytes within the raw size bound whose document is past the
/// depth bound are refused by the scan of their text before the parse,
/// with the cause the sidecar path's bounds check gives the same document,
/// not by the raw size check. The code is `INVALID_DID_DOCUMENT`, where the
/// sidecar's is `INVALID_OPTIONS`.
#[test]
fn a_supplied_genesis_past_a_document_bound_is_invalid_did_document() {
    let mut nested = json!({});
    for _ in 1..65 {
        nested = json!({ "a": nested });
    }
    let genesis = padded_intermediate(nested).0;
    let bytes = genesis_jcs_bytes(&genesis);
    assert!(bytes.len() <= crate::limits::MAX_DOCUMENT_BYTES);
    let did = x1_did_over_bytes(&bytes);
    let err = supplied_genesis_error(&did, bytes);
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    let breach = crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&err);
    assert!(
        matches!(
            breach,
            crate::limits::LimitBreach::Depth { limit } if *limit == crate::limits::MAX_DOCUMENT_DEPTH
        ),
        "{breach:?}"
    );
    assert!(err.rendered_detail().contains("deeper than 64"), "{err:?}");
    assert!(
        err.detail()
            .ends_with(": the genesis document nests past the document depth bound"),
        "{err:?}"
    );
}

/// Content under a hash the genesis round did not request is a driver
/// error, reported before the requested bytes are read.
#[test]
fn content_the_genesis_round_did_not_request_is_a_driver_error() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&genesis);
    let other = Sha256Hash::from([0x11; 32]);
    let answer = HashMap::from([
        (did.hash_unchecked(), genesis_jcs_bytes(&genesis)),
        (other, b"{}".to_vec()),
    ]);
    let err = resolve_answering_genesis(&did, content_round_options(), answer)
        .expect_err("content the round did not request must not be read");
    assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
    match err.driver_error() {
        Some(crate::resolver::DriverError::UnrequestedContent { hash }) => {
            assert_eq!(*hash, other);
        }
        other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
    }
}

/// Options with both `versionId` and `versionTime`.
fn conflicting_version_options() -> ResolutionOptions {
    ResolutionOptions {
        version_id: Some("1".parse().expect("a versionId")),
        version_time: Some("2026-01-01T00:00:00Z".parse().expect("a versionTime")),
        ..content_round_options()
    }
}

/// The spec retrieves the genesis document (resolve.md:87) before it
/// checks `versionId` against `versionTime` (resolve.md:23-25): a genesis
/// document that is not available is `MISSING_GENESIS_DOCUMENT` whatever
/// the options.
#[test]
fn a_pending_genesis_with_both_version_options_is_missing_genesis_document_when_not_available() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    let err = resolve_answering_genesis(&did, conflicting_version_options(), HashMap::new())
        .expect_err("no genesis document");
    assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
}

/// Once the genesis document is established, both `versionId` and
/// `versionTime` are refused before any beacon is scanned.
#[test]
fn a_pending_genesis_with_both_version_options_is_invalid_options_once_supplied() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&genesis);
    let answer = HashMap::from([(did.hash_unchecked(), genesis_jcs_bytes(&genesis))]);
    let err = resolve_answering_genesis(&did, conflicting_version_options(), answer)
        .expect_err("the options conflict");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(
        err.detail(),
        "versionId and versionTime are mutually exclusive; supply at most one"
    );
}

/// The chain tip is a precondition of every resolution: an x1 DID
/// awaiting its genesis document without one is refused when the
/// resolver is built.
#[test]
fn a_pending_genesis_without_a_chain_tip_is_invalid_options() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    let options = ResolutionOptions {
        chain_tip_height: None,
        ..content_round_options()
    };
    let err = Document::resolve(&did, options).expect_err("no chain tip");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert!(
        err.detail().starts_with("chain_tip_height is required"),
        "{err:?}"
    );
}

/// `esplora_url` is a precondition of every resolution: an x1 DID
/// awaiting its genesis document without one is refused when the
/// resolver is built.
#[test]
fn a_pending_genesis_without_an_esplora_url_is_invalid_options() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    let options = ResolutionOptions {
        esplora_url: None,
        ..content_round_options()
    };
    let err = Document::resolve(&did, options).expect_err("no esplora_url");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert!(
        err.detail().starts_with("esplora_url is required"),
        "{err:?}"
    );
}

/// A sidecar genesis document is judged when the resolver is built,
/// before every other option check: one with the wrong hash is
/// `INVALID_OPTIONS` for its hash (resolve.md:86) even without a chain
/// tip.
#[test]
fn a_sidecar_genesis_is_judged_before_the_options() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    let tampered = genesis_with(|g| g["service"][1]["serviceEndpoint"] = json!("x"));
    let options = ResolutionOptions {
        chain_tip_height: None,
        ..sidecar_genesis_options(tampered)
    };
    let err = Document::resolve(&did, options).expect_err("the genesis differs");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert!(
        err.detail()
            .starts_with("the genesisDocument does not match the DID's genesis hash"),
        "{err:?}"
    );
}
