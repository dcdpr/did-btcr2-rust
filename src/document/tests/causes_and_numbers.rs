//! Integers and decimals no double holds, refused at every parse and before signing;
//! and refusals that keep their cause as the source.

use super::*;

/// RFC 8785 §3.1: every document parse refuses an integer no double
/// holds, at any depth, as `INVALID_DID_DOCUMENT` naming the integer;
/// 2^53 itself, and a decimal literal, parse.
#[test]
fn a_document_holding_an_integer_no_double_holds_is_invalid() {
    for (label, n) in [
        ("2^53 + 1", json!(9_007_199_254_740_993u64)),
        ("-(2^53 + 1)", json!(-9_007_199_254_740_993i64)),
        ("u64::MAX", json!(u64::MAX)),
    ] {
        let mut json = valid_resolved_doc_json();
        json["service"][0]["extra"] = json!({ "nested": [n.clone()] });
        match Document::from_json_value(json.clone()) {
            Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
                let detail = e.rendered_detail();
                assert!(detail.contains(&n.to_string()), "{label}: {detail}");
            }
            other => panic!("{label}: expected InvalidDidDocument, got {other:?}"),
        }
        assert!(
            matches!(
                InitialDocument::from_json_value(json),
                Err(e) if e.code() == ErrorCode::InvalidDidDocument
            ),
            "{label}: the initial-document parse refuses it too"
        );
    }

    for n in [json!(9_007_199_254_740_992u64), json!(1.5)] {
        let mut json = valid_resolved_doc_json();
        json["service"][0]["extra"] = json!({ "nested": [n.clone()] });
        Document::from_json_value(json).unwrap_or_else(|e| panic!("{n} is I-JSON: {e}"));
    }
}

/// `1e400` has no finite double: refused by serde_json under default
/// features, and by the document parse when serde_json's
/// `arbitrary_precision` feature lets the text through. An error either
/// way, never a panic.
#[test]
fn a_document_holding_a_number_with_no_finite_double_is_refused() {
    let mut json = valid_resolved_doc_json();
    json["service"][0]["extra"] = json!("@@VALUE@@");
    let text = serde_json::to_string(&json)
        .expect("a document serializes")
        .replace("\"@@VALUE@@\"", "1e400");
    match Document::from_json_string(&text) {
        Err(e) if cause_of::<serde_json::Error>(&e).is_some() => {
            assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
            assert!(e.rendered_detail().contains("number out of range"), "{e:?}");
        }
        Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
            let detail = e.rendered_detail();
            assert!(detail.contains("no finite IEEE 754 double"), "{detail}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The signer refuses an update the resolver would refuse as not I-JSON:
/// a `targetVersionId` of 2^53 + 1 passes every other construction check
/// (the patch applies, the patched document parses), so this is the
/// I-JSON check on the unsigned update, before anything is signed.
#[test]
fn construct_signed_update_refuses_a_target_version_id_no_double_holds() {
    let (_did, vm_id, _initial, document) = source_documents();
    let inexact = NonZeroU64::new(9_007_199_254_740_993).expect("non-zero");
    match document.construct_signed_update(benign_patch(), inexact, &vm_id, source_secret_key()) {
        Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
            let detail = e.rendered_detail();
            assert!(
                detail.contains("not I-JSON") && detail.contains("9007199254740993"),
                "{detail}"
            );
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }

    let exact = NonZeroU64::new(9_007_199_254_740_992).expect("non-zero");
    let update = document
        .construct_signed_update(benign_patch(), exact, &vm_id, source_secret_key())
        .expect("a targetVersionId of 2^53 is I-JSON");
    assert_eq!(u64::from(update.target_version_id), 9_007_199_254_740_992);
}

/// The number check of every document parse keeps its refusal as the
/// source: `INVALID_DID_DOCUMENT` with its own detail, the wire detail
/// ending with the refusal, `Display` without it.
#[test]
fn document_number_check_keeps_its_cause() {
    let mut json = valid_resolved_doc_json();
    json["service"][0]["extra"] = json!(9_007_199_254_740_993u64);
    let err = Document::from_json_value(json).expect_err("2^53 + 1 is not I-JSON");
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert_eq!(err.detail(), "the DID document is not I-JSON");
    let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
    assert!(
        matches!(cause, crate::jcs::Error::InexactInteger(_)),
        "{cause:?}"
    );
    assert!(
        err.rendered_detail().ends_with(&cause.to_string()),
        "{}",
        err.rendered_detail()
    );
}

/// A patch that writes an integer no double holds is refused when the
/// update is built, and the number check's refusal stays reachable down
/// the chain: the update error's cause is the document error, whose
/// cause is the refusal. (A signed update carrying such a patch never
/// parses, so the resolver cannot be handed one.)
#[test]
fn patched_document_number_check_keeps_its_cause() {
    let (_did, vm_id, _initial, document) = source_documents();
    let patch: Patch = serde_json::from_value(json!([
        {"op": "add", "path": "/n", "value": 9_007_199_254_740_993u64}
    ]))
    .expect("an add operation is a valid patch");
    let err = document
        .construct_signed_update(
            patch,
            NonZeroU64::new(2).expect("2 is non-zero"),
            &vm_id,
            source_secret_key(),
        )
        .expect_err("the signer refuses the patched document");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(err.detail(), "patched document is non-conformant");
    let document_error = crate::error::assert_keeps_cause::<Btcr2Error>(&err);
    assert_eq!(document_error.code(), ErrorCode::InvalidDidDocument);
    assert_eq!(document_error.detail(), "the DID document is not I-JSON");
    let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(document_error);
    assert!(
        matches!(cause, crate::jcs::Error::InexactInteger(_)),
        "{cause:?}"
    );
    assert!(
        err.rendered_detail().ends_with(&cause.to_string()),
        "{}",
        err.rendered_detail()
    );
}

/// A patch that writes `1e400`, which a value holds only under serde_json's
/// `arbitrary_precision` feature, is refused for the number and not for the
/// size of the document, also when a later operation removes it again: then
/// the update itself still holds it.
#[test]
fn a_patch_with_a_number_with_no_finite_double_is_refused_for_the_number() {
    let Ok(number) = serde_json::from_str::<Value>("1e400") else {
        return;
    };
    let (_did, vm_id, _initial, document) = source_documents();
    let add = json!({ "op": "add", "path": "/n", "value": number });
    let remove = json!({ "op": "remove", "path": "/n" });
    for (ops, detail) in [
        (json!([add]), "patched document is non-conformant"),
        (json!([add, remove]), "the update is not I-JSON"),
    ] {
        let patch: Patch = serde_json::from_value(ops).expect("a valid RFC 6902 patch");
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("1e400 is not I-JSON");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(err.detail(), detail);
        assert!(
            matches!(
                cause_of::<crate::jcs::Error>(&err),
                Some(crate::jcs::Error::NotFinite(_))
            ),
            "{err:?}"
        );
    }
}

/// The I-JSON check on a constructed unsigned update, the bound check on
/// a patch and the sidecar parse each keep their cause as the source.
#[test]
fn update_and_sidecar_refusals_keep_their_cause() {
    let (_did, vm_id, _initial, document) = source_documents();
    let inexact = NonZeroU64::new(9_007_199_254_740_993).expect("non-zero");
    let err = document
        .construct_signed_update(benign_patch(), inexact, &vm_id, source_secret_key())
        .expect_err("a targetVersionId of 2^53 + 1 is not I-JSON");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(err.detail(), "the update is not I-JSON");
    crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);

    let err = document
        .construct_signed_update(
            root_copy_doubling_patch(),
            NonZeroU64::new(2).expect("2 is non-zero"),
            &vm_id,
            source_secret_key(),
        )
        .expect_err("the doubling patch is past the size bound");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert!(err.detail().starts_with("JSON Patch operation "), "{err:?}");
    let breach = crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&err);
    assert!(
        matches!(breach, crate::limits::LimitBreach::Size { .. }),
        "{breach:?}"
    );

    // Text that is not JSON keeps the walk's syntax error as its cause,
    // and that error keeps serde_json's.
    let err = SidecarData::from_json_str("{").expect_err("not JSON");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(err.detail(), "the sidecar is not JSON");
    crate::error::assert_keeps_cause::<crate::json::JsonSyntaxError>(&err);
    assert!(
        err.rendered_detail()
            .starts_with("the sidecar is not JSON: the JSON parser refused the text: "),
        "{}",
        err.rendered_detail()
    );

    // JSON that is not sidecar data keeps serde_json's error.
    let err = SidecarData::from_json_str("[]").expect_err("not sidecar data");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(err.detail(), "the sidecar does not parse as sidecar data");
    crate::error::assert_keeps_cause::<serde_json::Error>(&err);
}

/// A `publicKeyMultibase` that is not a secp256k1 Multikey is
/// `INVALID_DID_UPDATE` with the key decoder's refusal as the source.
#[test]
fn invoking_multikey_refusal_keeps_its_cause() {
    let err =
        decode_invoking_multikey(Some("not-a-multikey")).expect_err("no `z` multibase prefix");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(
        err.detail(),
        "the invoking verification method's publicKeyMultibase is not a secp256k1 Multikey"
    );
    crate::error::assert_keeps_cause::<crate::key::Error>(&err);
}

/// A `publicKeyMultibase` whose base58 does not decode is
/// `INVALID_DID_UPDATE` with the key decoder's refusal as the source, and
/// the chain and the wire detail reach the character that is not a base58
/// digit.
#[test]
fn an_undecodable_public_key_multibase_keeps_the_base58_failure_in_the_chain() {
    let err = decode_invoking_multikey(Some("z0OIl")).expect_err("`0` is not a base58 digit");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(
        err.detail(),
        "the invoking verification method's publicKeyMultibase is not a secp256k1 Multikey"
    );
    let key_error = crate::error::assert_keeps_cause::<crate::key::Error>(&err);
    assert!(
        matches!(key_error, crate::key::Error::MultikeyBase58(_)),
        "{key_error:?}"
    );
    assert_eq!(
        cause_of::<crate::key::Base58Error>(&err),
        Some(&crate::key::Base58Error::InvalidCharacter {
            character: '0',
            position: 1,
        })
    );
    let detail = err.problem_details()["detail"].clone();
    let detail = detail.as_str().expect("the detail is a string");
    assert!(
        detail.ends_with("failed to decode base58: character '0' at byte 1 is not a base58 digit"),
        "{detail}"
    );
}

/// A `publicKeyMultibase` whose base58 decodes to more than any key
/// encoding is refused as an update error, not a panic, before any
/// signature is checked.
#[test]
fn a_hostile_public_key_multibase_is_refused_without_panicking() {
    let err = decode_invoking_multikey(Some(&format!("z{}", "1".repeat(133))))
        .expect_err("too long for a Multikey");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
}
