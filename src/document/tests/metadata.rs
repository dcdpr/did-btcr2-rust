//! Document metadata and the resolution result: their constructors and their JSON
//! form.

use super::*;

/// DocumentMetadata.version_id round-trips
/// through serde_json::to_string AND the RFC 8785 canonicalizer as the spec ASCII
/// string form (`"5"`), NOT as a JSON number (`5`).
///
/// Spec: did-btcr2/src/data-structures.md:405.
///
/// This test pins the contract that the version_id_serde module emits a
/// JSON string. A regression where the custom serde is replaced with a
/// default `#[derive(Serialize)]` would emit `5` (number) and silently
/// break cross-implementation interop.
#[test]
fn document_metadata_version_id_round_trips_as_ascii_string() {
    use std::num::NonZeroU64;
    let meta = super::DocumentMetadata {
        version_id: NonZeroU64::new(5).expect("5 is non-zero"),
        confirmations: 0,
        deactivated: false,
        updated: None,
    };
    let json = serde_json::to_string(&meta).expect("serde_json serialize");
    assert!(
        json.contains(r#""versionId":"5""#),
        "expected ASCII string `\"5\"`, got: {json}"
    );
    let jcs = crate::jcs::canonicalize(
        &serde_json::to_value(&meta).expect("DocumentMetadata serializes"),
    )
    .expect("DocumentMetadata canonicalizes");
    assert!(
        jcs.contains(r#""versionId":"5""#),
        "expected ASCII string `\"5\"`, got: {jcs}"
    );

    // Round-trip back to NonZeroU64
    let decoded: super::DocumentMetadata = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.version_id.get(), 5);

    // Negative check: a malformed JSON with version_id as number must fail to deserialize.
    let bad = r#"{"versionId":5,"confirmations":0,"deactivated":false}"#;
    let result: Result<super::DocumentMetadata, _> = serde_json::from_str(bad);
    assert!(
        result.is_err(),
        "expected deserialization failure for numeric versionId, got: {result:?}"
    );
}

/// The constructors outside callers use in place of a struct literal:
/// `DocumentMetadata::new` sets the version and the confirmation count it
/// is given, leaves `updated` unset and the DID active;
/// `ResolutionResult::new` keeps the document and metadata it is given
/// and starts from default resolution metadata.
#[test]
fn resolution_constructors_keep_what_they_are_given() {
    use std::num::NonZeroU64;
    let metadata = DocumentMetadata::new(NonZeroU64::MIN, 0);
    assert_eq!(metadata.version_id, NonZeroU64::MIN);
    assert_eq!(metadata.confirmations, 0);
    assert!(!metadata.deactivated);
    assert_eq!(metadata.updated, None);

    let did: Did = "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6"
        .parse()
        .expect("a regtest key-based DID");
    let document = Document::from(
        InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("a k1 DID generates its initial document"),
    );
    let mut metadata = DocumentMetadata::new(NonZeroU64::new(3).expect("3 is non-zero"), 2);
    metadata.deactivated = true;
    let result = ResolutionResult::new(document.clone(), metadata);
    assert_eq!(result.resolution_metadata.content_type, None);
    assert_eq!(result.document, document);
    assert_eq!(result.document_metadata.version_id.get(), 3);
    assert_eq!(result.document_metadata.confirmations, 2);
    assert!(result.document_metadata.deactivated);
}

/// `confirmations` is REQUIRED in `didDocumentMetadata`, so it is on the
/// wire even at `0`, and metadata without it does not deserialize.
///
/// Spec: did-btcr2/src/operations/resolve.md:57.
#[test]
fn document_metadata_always_carries_confirmations() {
    use std::num::NonZeroU64;
    let json = serde_json::to_string(&DocumentMetadata::new(NonZeroU64::MIN, 0))
        .expect("DocumentMetadata serializes");
    assert!(
        json.contains(r#""confirmations":0"#),
        "a zero count is still serialized, got: {json}"
    );

    let missing: Result<DocumentMetadata, _> =
        serde_json::from_str(r#"{"versionId":"1","deactivated":false}"#);
    let err = missing.expect_err("metadata without confirmations is refused");
    assert!(
        err.to_string().contains("confirmations"),
        "the refusal names the missing member, got: {err}"
    );

    let present: DocumentMetadata =
        serde_json::from_str(r#"{"versionId":"1","confirmations":3,"deactivated":false}"#)
            .expect("metadata with confirmations deserializes");
    assert_eq!(present.confirmations, 3);
    assert_eq!(present.version_id, NonZeroU64::MIN);
}

/// A resolution result is an owned value a caller may keep and hand out
/// copies of; the copy carries every field of the original.
#[test]
fn resolution_result_clone_is_field_equal() {
    use crate::key::KeyPair;
    use chrono::TimeZone as _;

    let id_type = IdType::from(KeyPair::generate().public_key);
    let did: Did = DidComponents::new(DidVersion::One, Network::Regtest, id_type)
        .expect("regtest is a valid network")
        .try_into()
        .expect("version 1 + regtest + key id type encode to a valid did");
    let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("key-based DID deterministically generates its initial document");

    let original = ResolutionResult {
        resolution_metadata: ResolutionMetadata {
            content_type: Some("application/did".to_string()),
        },
        document: Document::from(initial),
        document_metadata: DocumentMetadata {
            version_id: NonZeroU64::new(7).expect("7 is non-zero"),
            confirmations: 3,
            deactivated: true,
            updated: Some(Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap()),
        },
    };

    let copy = original.clone();

    assert_eq!(
        copy.resolution_metadata.content_type,
        original.resolution_metadata.content_type
    );
    assert_eq!(copy.document, original.document);
    assert_eq!(
        copy.document_metadata.version_id,
        original.document_metadata.version_id
    );
    assert_eq!(
        copy.document_metadata.confirmations,
        original.document_metadata.confirmations
    );
    assert_eq!(
        copy.document_metadata.deactivated,
        original.document_metadata.deactivated
    );
    assert_eq!(
        copy.document_metadata.updated,
        original.document_metadata.updated
    );
}
