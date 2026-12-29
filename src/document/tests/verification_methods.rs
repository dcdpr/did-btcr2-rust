//! Verification methods: embedded or referenced in a relationship, of the document or
//! of another DID, and which of them can sign an update.

use super::*;

/// A verification method object carrying a freshly generated key, for
/// embedding in a relationship array under `id`.
fn embedded_method_json(did: &Did, id: &str) -> Value {
    let secp = Secp256k1::new();
    let key = SecretKey::generate().as_inner().public_key(&secp);
    serde_json::json!({
        "id": id,
        "type": "Multikey",
        "controller": did.encode(),
        "publicKeyMultibase": key.to_multikey(),
    })
}

/// The signing key's verification method object (the key
/// `source_secret_key` derives), for embedding in `capabilityInvocation`
/// so an update can be verified with no `verificationMethod` entry at all.
fn embedded_source_method_json(did: &Did, id: &str) -> Value {
    let secp = Secp256k1::new();
    let key = source_secret_key().as_inner().public_key(&secp);
    serde_json::json!({
        "id": id,
        "type": "Multikey",
        "controller": did.encode(),
        "publicKeyMultibase": key.to_multikey(),
    })
}

const RELATIONSHIP_FIELDS: [&str; 4] = [
    "authentication",
    "assertionMethod",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// DID Core 1.1 §5.3.1 / data-structures.md: every relationship array
/// accepts a mix of references and embedded verification method objects,
/// and the parsed entries keep their shape and the embedded object's id.
#[test]
fn relationship_arrays_accept_embedded_objects() {
    let (did, vm_id, _initial, _document) = source_documents();
    let embedded_id = format!("{}#embedded", did.encode());
    let mut json = document_json(&did, &vm_id);
    for field in RELATIONSHIP_FIELDS {
        json[field] = serde_json::json!([vm_id, embedded_method_json(&did, &embedded_id)]);
    }

    let parsed = InitialDocument::from_json_value(json)
        .expect("a document with embedded relationship entries parses");
    let arrays: [&[VerificationRelationship]; 4] = [
        &parsed.fields.authentication,
        &parsed.fields.assertion_method,
        &parsed.fields.capability_invocation,
        &parsed.fields.capability_delegation,
    ];
    for (field, entries) in RELATIONSHIP_FIELDS.iter().zip(arrays) {
        assert_eq!(entries.len(), 2, "{field}");
        assert!(
            matches!(entries[0], VerificationRelationship::Reference(_)),
            "{field}[0]"
        );
        match &entries[1] {
            VerificationRelationship::Embedded(method) => {
                assert_eq!(method.id.0, embedded_id, "{field}[1]");
            }
            other => panic!("{field}[1]: expected Embedded, got {other:?}"),
        }
    }
}

/// A relationship entry that is neither a string nor an object is a typed
/// JSON error naming the field (no panic on odd JSON), checked on two of
/// the four relationship arrays.
#[test]
fn relationship_entry_rejects_non_string_non_object() {
    let (did, vm_id, _initial, _document) = source_documents();

    let mut json = document_json(&did, &vm_id);
    json["authentication"] = serde_json::json!([42]);
    let err = InitialDocument::from_json_value(json)
        .expect_err("a numeric relationship entry must be rejected");
    match document_cause(&err) {
        json_tools::JsonError::UnexpectedJsonType(
            field,
            json_tools::ExpectedType::StringOrObject,
        ) => assert_eq!(field, "authentication"),
        other => panic!("expected UnexpectedJsonType(_, StringOrObject), got {other:?}"),
    }

    let mut json = document_json(&did, &vm_id);
    json["capabilityInvocation"] = serde_json::json!([true]);
    let err = InitialDocument::from_json_value(json)
        .expect_err("a boolean relationship entry must be rejected");
    match document_cause(&err) {
        json_tools::JsonError::UnexpectedJsonType(
            field,
            json_tools::ExpectedType::StringOrObject,
        ) => assert_eq!(field, "capabilityInvocation"),
        other => panic!("expected UnexpectedJsonType(_, StringOrObject), got {other:?}"),
    }
}

/// resolve.md "Check update.proof": an embedded capabilityInvocation object
/// whose `id` equals the proof's verificationMethod identifies it, and
/// `publicKeyMultibase` is read from the object — no `verificationMethod`
/// entry is needed. Round-trips through construct so the target hash
/// matches.
#[test]
fn apply_update_accepts_embedded_capability_invocation() {
    let (did, vm_id, _initial, _document) = source_documents();
    let mut json = document_json(&did, &vm_id);
    json["verificationMethod"] = serde_json::json!([]);
    json["capabilityInvocation"] = serde_json::json!([embedded_source_method_json(&did, &vm_id)]);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let document = Document::from_json_value(json.clone()).expect("document is conformant");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("construction against the embedded shape succeeds");

    let mut target =
        InitialDocument::from_json_value(json).expect("the apply target is conformant");
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("an update identified by an embedded capabilityInvocation object applies");
    assert_eq!(target.hash().unwrap(), update.target_hash);
}

/// update.md "Construct BTCR2 Signed Update": an embedded
/// capabilityInvocation object identifies `verificationMethodId` and
/// supplies the key the signer is checked against.
#[test]
fn construct_signed_update_accepts_embedded_capability_invocation() {
    let (did, vm_id, _initial, _document) = source_documents();
    let mut json = document_json(&did, &vm_id);
    json["verificationMethod"] = serde_json::json!([]);
    json["capabilityInvocation"] = serde_json::json!([embedded_source_method_json(&did, &vm_id)]);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let document = Document::from_json_value(json).expect("document is conformant");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("an embedded capabilityInvocation object identifies the signing method");
    assert_eq!(update.proof.inner.verification_method, vm_id);
}

/// resolve.md "Check update.proof": a reference entry whose verification
/// method does not exist is INVALID_DID_UPDATE — not the granular
/// ProofVerification the resolve path used to raise. The second case puts
/// the signing key under another id, so a lookup that fell back to the
/// first method would sign and verify, and only the dangling-reference
/// check can refuse it.
#[test]
fn apply_update_rejects_reference_to_missing_verification_method() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("a valid signed update is produced");

    for (label, methods) in [
        ("empty", serde_json::json!([])),
        ("another method", signing_key_under_another_id(&did)),
    ] {
        let mut json = document_json(&did, &vm_id);
        json["verificationMethod"] = methods;
        json["capabilityInvocation"] = serde_json::json!([vm_id]);
        let mut target =
            InitialDocument::from_json_value(json).expect("the apply target is conformant");
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("a dangling capabilityInvocation reference must be rejected on apply");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("not present in the document"),
                    "{label}: rejection must be the dangling-reference check; got: {msg}"
                )
            }
            other => panic!("{label}: expected InvalidDidUpdate, got {other:?}"),
        }
    }
}

/// update.md "Construct BTCR2 Signed Update": a reference entry whose
/// verification method does not exist is INVALID_DID_UPDATE before signing.
/// The second case puts the signing key under another id, so a lookup that
/// fell back to the first method would sign and verify, and only the
/// dangling-reference check can refuse it.
#[test]
fn construct_signed_update_rejects_reference_to_missing_verification_method() {
    let (did, vm_id, _initial, _document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    for (label, methods) in [
        ("empty", serde_json::json!([])),
        ("another method", signing_key_under_another_id(&did)),
    ] {
        let mut json = document_json(&did, &vm_id);
        json["verificationMethod"] = methods;
        json["capabilityInvocation"] = serde_json::json!([vm_id]);

        let document = Document::from_json_value(json).expect("document is conformant");
        let err = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect_err("a dangling capabilityInvocation reference must be rejected");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("not present in the document"),
                    "{label}: rejection must be the dangling-reference check; got: {msg}"
                )
            }
            other => panic!("{label}: expected InvalidDidUpdate, got {other:?}"),
        }
    }
}

/// data-structures.md: a relative DID URL in capabilityInvocation is
/// resolved against the document id before comparison. The document's
/// entry stays the relative `#initialKey` while the produced proof carries
/// the absolute `<did>#initialKey`, so the resolve-side lookup matches an
/// absolute proof id against a relative document entry, and the referenced
/// verification method (absolute `<did>#initialKey`) supplies the key.
#[test]
fn apply_update_resolves_relative_did_url() {
    let (did, vm_id, _initial, _document) = source_documents();
    let mut json = document_json(&did, &vm_id);
    json["capabilityInvocation"] = serde_json::json!(["#initialKey"]);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let document = Document::from_json_value(json.clone()).expect("document is conformant");
    let update = document
        .construct_signed_update(
            benign_patch(&vm_id),
            version,
            "#initialKey",
            source_secret_key(),
        )
        .expect("construction with a relative verificationMethod id succeeds");
    assert_eq!(
        update.proof.inner.verification_method,
        format!("{}#initialKey", did.encode())
    );

    let mut target =
        InitialDocument::from_json_value(json).expect("the apply target is conformant");
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("an absolute proof verificationMethod matches a relative document entry");
    assert_eq!(target.hash().unwrap(), update.target_hash);
}

/// update.md: the construction side applies the same relative-URL
/// resolution — `#initialKey` on the call site matches the absolute
/// `<did>#initialKey` reference the document carries — and the proof
/// carries the absolutized id, never the caller's relative string, so a
/// literal-comparing verifier identifies the same entry.
#[test]
fn construct_signed_update_resolves_relative_did_url() {
    let (did, vm_id, _initial, _document) = source_documents();
    let json = document_json(&did, &vm_id);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let document = Document::from_json_value(json).expect("document is conformant");
    let update = document
        .construct_signed_update(
            benign_patch(&vm_id),
            version,
            "#initialKey",
            source_secret_key(),
        )
        .expect("a relative verificationMethod id resolves against the document id");
    assert_eq!(
        update.proof.inner.verification_method,
        format!("{}#initialKey", did.encode())
    );
}

/// An embedded object identifies the proof only by its own `id`.
/// An object under a different id does not identify `<did>#initialKey`
/// even though its key material would verify, so the update is rejected
/// by the capabilityInvocation lookup.
#[test]
fn apply_update_rejects_embedded_object_with_foreign_id() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("a valid signed update is produced");

    let other_id = format!("{}#other", did.encode());
    let mut json = document_json(&did, &vm_id);
    json["capabilityInvocation"] =
        serde_json::json!([embedded_source_method_json(&did, &other_id)]);
    let mut target =
        InitialDocument::from_json_value(json).expect("the apply target is conformant");
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("an embedded object under a foreign id must not identify the proof");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("capabilityInvocation"),
                "rejection must be the capabilityInvocation lookup; got: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// An Ed25519 Multikey (prefix `0xed01`, 32-byte key): a valid DID Core
/// verification method that is not a secp256k1 key.
const ED25519_MULTIKEY: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

/// An embedded Ed25519 verification method with a `did:key` controller —
/// the ordinary DIDComm `authentication` shape.
fn ed25519_method_json(did: &Did) -> Value {
    serde_json::json!({
        "id": format!("{}#ed", did.encode()),
        "type": "Ed25519VerificationKey2020",
        "controller": format!("did:key:{ED25519_MULTIKEY}"),
        "publicKeyMultibase": ED25519_MULTIKEY,
    })
}

/// The same Ed25519 key and `did:key` controller as `ed25519_method_json`,
/// declared with the Controlled Identifiers `Multikey` type.
fn multikey_ed25519_method_json(did: &Did) -> Value {
    serde_json::json!({
        "id": format!("{}#ed", did.encode()),
        "type": "Multikey",
        "controller": format!("did:key:{ED25519_MULTIKEY}"),
        "publicKeyMultibase": ED25519_MULTIKEY,
    })
}

/// An embedded JWK verification method with no `publicKeyMultibase` at all
/// and a foreign controller.
fn jwk_method_json(did: &Did) -> Value {
    serde_json::json!({
        "id": format!("{}#jwk", did.encode()),
        "type": "JsonWebKey2020",
        "controller": "did:example:other",
        "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},
    })
}

/// DID Core 1.1 §5.3.1: `authentication`, `assertionMethod` and
/// `capabilityDelegation` may embed any verification method — an Ed25519
/// key with a `did:key` controller, a JWK with no `publicKeyMultibase` —
/// and the document still parses and resolves. The objects are retained
/// with their `type`, `controller` and raw `publicKeyMultibase`; nothing
/// about them is checked or decoded because no proof invokes them.
#[test]
fn relationship_arrays_accept_foreign_embedded_methods() {
    let (did, vm_id, _initial, _document) = source_documents();
    let ed_id = format!("{}#ed", did.encode());
    let jwk_id = format!("{}#jwk", did.encode());
    let mut json = document_json(&did, &vm_id);
    for field in ["authentication", "assertionMethod", "capabilityDelegation"] {
        json[field] = serde_json::json!([vm_id, ed25519_method_json(&did), jwk_method_json(&did)]);
    }

    let parsed = InitialDocument::from_json_value(json.clone())
        .expect("a document with foreign embedded relationship entries parses");
    let arrays: [(&str, &[VerificationRelationship]); 3] = [
        ("authentication", &parsed.fields.authentication),
        ("assertionMethod", &parsed.fields.assertion_method),
        ("capabilityDelegation", &parsed.fields.capability_delegation),
    ];
    for (field, entries) in arrays {
        assert_eq!(entries.len(), 3, "{field}");
        assert!(
            matches!(entries[0], VerificationRelationship::Reference(_)),
            "{field}[0]"
        );
        assert_eq!(
            entries[1],
            VerificationRelationship::Embedded(EmbeddedVerificationMethod {
                id: VerificationMethodId(ed_id.clone()),
                type_: "Ed25519VerificationKey2020".to_string(),
                controller: format!("did:key:{ED25519_MULTIKEY}"),
                public_key_multibase: Some(ED25519_MULTIKEY.to_string()),
            }),
            "{field}[1]"
        );
        assert_eq!(
            entries[2],
            VerificationRelationship::Embedded(EmbeddedVerificationMethod {
                id: VerificationMethodId(jwk_id.clone()),
                type_: "JsonWebKey2020".to_string(),
                controller: "did:example:other".to_string(),
                public_key_multibase: None,
            }),
            "{field}[2]"
        );
    }

    // The resolve path is unaffected: an update invoking the secp256k1
    // entry constructs and applies over the same document.
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let document = Document::from_json_value(json.clone()).expect("document is conformant");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("construction alongside foreign embedded methods succeeds");
    let mut target =
        InitialDocument::from_json_value(json).expect("the apply target is conformant");
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("an update applies over a document carrying foreign embedded methods");
    assert_eq!(target.hash().unwrap(), update.target_hash);
}

/// DID Core 1.1 §5.2: the top-level `verificationMethod` array may carry
/// verification methods that are not secp256k1 keys — an Ed25519
/// Multikey with a `did:key` controller, a JWK with no
/// `publicKeyMultibase` and a foreign controller — referenced from
/// `authentication` (the common DIDComm layout). The document parses
/// with the entries retained verbatim, and
/// an update invoking the secp256k1 entry constructs and applies over it:
/// nothing about the foreign entries is decoded because no proof invokes
/// them.
#[test]
fn verification_method_array_accepts_foreign_methods() {
    let (did, vm_id, _initial, _document) = source_documents();
    let ed_id = format!("{}#ed", did.encode());
    let jwk_id = format!("{}#jwk", did.encode());
    let mut json = document_json(&did, &vm_id);
    let secp256k1_entry = json["verificationMethod"][0].clone();
    json["verificationMethod"] = serde_json::json!([
        secp256k1_entry,
        multikey_ed25519_method_json(&did),
        jwk_method_json(&did)
    ]);
    json["authentication"] = serde_json::json!([vm_id, ed_id, jwk_id]);

    let parsed = InitialDocument::from_json_value(json.clone())
        .expect("a document with foreign top-level verification methods parses");
    let methods = &parsed.fields.verification_method;
    assert_eq!(methods.len(), 3);
    assert_eq!(
        methods[1],
        VerificationMethod {
            id: VerificationMethodId(ed_id.clone()),
            type_: "Multikey".to_string(),
            controller: format!("did:key:{ED25519_MULTIKEY}"),
            public_key_multibase: Some(ED25519_MULTIKEY.to_string()),
        }
    );
    assert_eq!(methods[2].id, VerificationMethodId(jwk_id.clone()));
    assert_eq!(methods[2].controller, "did:example:other");
    assert_eq!(methods[2].public_key_multibase, None);

    // The resolve path is unaffected: an update invoking the secp256k1
    // entry constructs and applies over the same document.
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let document = Document::from_json_value(json.clone()).expect("document is conformant");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("construction alongside foreign top-level methods succeeds");
    let mut target =
        InitialDocument::from_json_value(json).expect("the apply target is conformant");
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("an update applies over a document carrying foreign top-level methods");
    assert_eq!(target.hash().unwrap(), update.target_hash);
}

/// An embedded relationship object with a missing or non-string `id`
/// errors naming the array it sits in (`authentication.id`), so the
/// failure is locatable in a document with several relationship arrays;
/// a bare `id` would be indistinguishable from the document's own.
#[test]
fn relationship_entry_names_the_array_in_id_errors() {
    let (did, vm_id, _initial, _document) = source_documents();

    let mut json = document_json(&did, &vm_id);
    json["authentication"] =
        serde_json::json!([{"id": 42, "publicKeyMultibase": ED25519_MULTIKEY}]);
    let err = InitialDocument::from_json_value(json).expect_err("a numeric id");
    match document_cause(&err) {
        json_tools::JsonError::UnexpectedJsonType(field, expected) => {
            assert_eq!(field, "authentication.id");
            assert!(matches!(expected, json_tools::ExpectedType::String));
        }
        other => panic!("expected UnexpectedJsonType(authentication.id), got {other:?}"),
    }

    let mut json = document_json(&did, &vm_id);
    json["assertionMethod"] = serde_json::json!([{"publicKeyMultibase": ED25519_MULTIKEY}]);
    let err = InitialDocument::from_json_value(json).expect_err("an entry without id");
    match document_cause(&err) {
        json_tools::JsonError::JsonMissingKey(key) => {
            assert_eq!(key, "assertionMethod.id");
        }
        other => panic!("expected JsonMissingKey(assertionMethod.id), got {other:?}"),
    }
}

/// A top-level JWK entry with no `publicKeyMultibase` keeps its own `type`
/// and the document parses.
#[test]
fn top_level_jwk_without_publickeymultibase_is_accepted() {
    let (did, vm_id, _initial, _document) = source_documents();
    let mut json = document_json(&did, &vm_id);
    let secp256k1_entry = json["verificationMethod"][0].clone();
    let mut jwk = jwk_method_json(&did);
    jwk["type"] = serde_json::json!("JsonWebKey");
    json["verificationMethod"] = serde_json::json!([secp256k1_entry, jwk]);

    let parsed = InitialDocument::from_json_value(json)
        .expect("a top-level JWK without publicKeyMultibase parses");
    let methods = &parsed.fields.verification_method;
    assert_eq!(methods.len(), 2);
    assert_eq!(methods[1].type_, "JsonWebKey");
    assert_eq!(methods[1].public_key_multibase, None);
}

/// The source document with its signing method `#initialKey` changed by
/// `change`, in the two shapes the signing method may take: a
/// `verificationMethod` entry that `capabilityInvocation` references, and
/// an object embedded in `capabilityInvocation` (with no
/// `verificationMethod` entry).
fn with_changed_signing_method(
    did: &Did,
    vm_id: &str,
    change: impl Fn(&mut Value),
) -> [(&'static str, Value); 2] {
    let mut referenced = document_json(did, vm_id);
    change(&mut referenced["verificationMethod"][0]);
    let mut embedded = document_json(did, vm_id);
    let mut method = embedded_source_method_json(did, vm_id);
    change(&mut method);
    embedded["verificationMethod"] = json!([]);
    embedded["capabilityInvocation"] = json!([method]);
    [("referenced", referenced), ("embedded", embedded)]
}

/// Apply a valid update signed by `#initialKey` to the source document
/// with its signing method changed by `change`, in both shapes, and
/// require `code` with a detail containing `want`.
fn assert_apply_refuses_the_signing_method(
    change: impl Fn(&mut Value),
    code: ErrorCode,
    want: &str,
) {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("a valid signed update is produced");
    for (shape, json) in with_changed_signing_method(&did, &vm_id, &change) {
        let mut target = InitialDocument::from_json_value(json)
            .unwrap_or_else(|e| panic!("{shape}: the apply target parses: {e:?}"));
        let before = target.hash().unwrap();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err(&format!(
                "{shape}: the signing method must be refused on apply"
            ));
        assert_eq!(err.code(), code, "{shape}: {err:?}");
        assert!(
            err.detail().contains(want),
            "{shape}: the refusal must be {want:?}; got {:?}",
            err.detail()
        );
        assert_eq!(
            target.hash().unwrap(),
            before,
            "{shape}: the document is unchanged"
        );
    }
}

/// Construct an update signed by `#initialKey` over the source document
/// with its signing method changed by `change`, in both shapes, and
/// require `code` with a detail containing `want`.
fn assert_construct_refuses_the_signing_method(
    change: impl Fn(&mut Value),
    code: ErrorCode,
    want: &str,
) {
    let (did, vm_id, _initial, _document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    for (shape, json) in with_changed_signing_method(&did, &vm_id, &change) {
        let document = Document::from_json_value(json)
            .unwrap_or_else(|e| panic!("{shape}: the source document parses: {e:?}"));
        let err = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect_err(&format!(
                "{shape}: the signing method must be refused on build"
            ));
        assert_eq!(err.code(), code, "{shape}: {err:?}");
        assert!(
            err.detail().contains(want),
            "{shape}: the refusal must be {want:?}; got {:?}",
            err.detail()
        );
    }
}

/// The signing method's `type` must be `Multikey`
/// (did-btcr2/src/operations/resolve.md:268): a method typed
/// `JsonWebKey2020` that carries the signing key is refused on apply,
/// referenced and embedded, naming its type.
#[test]
fn apply_update_rejects_a_signing_method_that_is_not_a_multikey() {
    assert_apply_refuses_the_signing_method(
        |method| method["type"] = json!("JsonWebKey2020"),
        ErrorCode::InvalidDidUpdate,
        "the invoking verification method's type is JsonWebKey2020, not Multikey",
    );
}

/// update.md:96: the builder refuses the same method.
#[test]
fn construct_signed_update_rejects_a_signing_method_that_is_not_a_multikey() {
    assert_construct_refuses_the_signing_method(
        |method| method["type"] = json!("JsonWebKey2020"),
        ErrorCode::InvalidDidUpdate,
        "the invoking verification method's type is JsonWebKey2020, not Multikey",
    );
}

/// The signing method's `controller` must be the DID
/// (did-btcr2/src/operations/resolve.md:269): a method carrying the
/// signing key under another controller is refused on apply, referenced
/// and embedded, naming the controller.
#[test]
fn apply_update_rejects_a_signing_method_controlled_by_another_did() {
    let other = other_did();
    assert_apply_refuses_the_signing_method(
        |method| method["controller"] = json!(other),
        ErrorCode::InvalidDidUpdate,
        &format!("the invoking verification method's controller is {other}, not the DID"),
    );
}

/// update.md:97: the builder refuses the same method.
#[test]
fn construct_signed_update_rejects_a_signing_method_controlled_by_another_did() {
    let other = other_did();
    assert_construct_refuses_the_signing_method(
        |method| method["controller"] = json!(other),
        ErrorCode::InvalidDidUpdate,
        &format!("the invoking verification method's controller is {other}, not the DID"),
    );
}

/// The signing method's `publicKeyMultibase` must be a secp256k1 Multikey
/// (did-btcr2/src/operations/resolve.md:270): an Ed25519 Multikey, a value
/// that is not a Multikey, and no `publicKeyMultibase` at all are each
/// refused on apply, referenced and embedded, with the type and
/// controller right.
#[test]
fn apply_update_rejects_a_signing_method_whose_key_is_not_secp256k1() {
    for (key, want) in [
        (
            Some(ED25519_MULTIKEY),
            "publicKeyMultibase is not a secp256k1 Multikey",
        ),
        (
            Some("not-a-multikey"),
            "publicKeyMultibase is not a secp256k1 Multikey",
        ),
        (
            None,
            "the invoking verification method has no publicKeyMultibase",
        ),
    ] {
        assert_apply_refuses_the_signing_method(
            |method| set_key(method, key),
            ErrorCode::InvalidDidUpdate,
            want,
        );
    }
}

/// update.md:98: the builder refuses the same methods.
#[test]
fn construct_signed_update_rejects_a_signing_method_whose_key_is_not_secp256k1() {
    for (key, want) in [
        (
            Some(ED25519_MULTIKEY),
            "publicKeyMultibase is not a secp256k1 Multikey",
        ),
        (
            Some("not-a-multikey"),
            "publicKeyMultibase is not a secp256k1 Multikey",
        ),
        (
            None,
            "the invoking verification method has no publicKeyMultibase",
        ),
    ] {
        assert_construct_refuses_the_signing_method(
            |method| set_key(method, key),
            ErrorCode::InvalidDidUpdate,
            want,
        );
    }
}

/// Set a method's `publicKeyMultibase`, or remove it for `None`.
fn set_key(method: &mut Value, key: Option<&str>) {
    let object = method
        .as_object_mut()
        .expect("a verification method is an object");
    match key {
        Some(key) => {
            object.insert("publicKeyMultibase".into(), json!(key));
        }
        None => {
            object.remove("publicKeyMultibase");
        }
    }
}

/// A verification method that does not sign is not checked against its
/// `type` (did-btcr2/src/data-structures.md:55): methods typed
/// `JsonWebKey2020` and `Ed25519VerificationKey2020` that carry
/// `publicKeyMultibase`, at the top level and embedded in
/// `authentication`, parse. A created DID's update adding them builds and
/// applies, and a second update signed by its Multikey builds and applies
/// over the result. Neither method can sign: invoking one is refused on its
/// type.
#[test]
fn a_non_signing_method_of_another_type_parses_and_resolves() {
    let (did, vm_id, initial, document) = source_documents();
    let secp_key = source_secret_key()
        .as_inner()
        .public_key(&Secp256k1::new())
        .to_multikey();
    let jwk_id = format!("{}#jwk", did.encode());
    let jwk = json!({
        "id": jwk_id,
        "type": "JsonWebKey2020",
        "controller": did.encode(),
        "publicKeyMultibase": secp_key,
    });
    let ed = ed25519_method_json(&did);

    // Parse: at the top level and embedded.
    let mut json = document_json(&did, &vm_id);
    json["verificationMethod"]
        .as_array_mut()
        .expect("an array")
        .extend([jwk.clone(), ed.clone()]);
    json["authentication"] = json!([vm_id, jwk.clone(), ed.clone()]);
    let parsed = InitialDocument::from_json_value(json)
        .expect("methods of other types that do not sign parse");
    assert_eq!(parsed.fields.verification_method[1].type_, "JsonWebKey2020");
    assert_eq!(
        parsed.fields.verification_method[2].type_,
        "Ed25519VerificationKey2020"
    );

    // Create, update, resolve: an update adds both to the created DID.
    let add: Patch = serde_json::from_value(json!([
        {"op": "add", "path": "/verificationMethod/-", "value": jwk},
        {"op": "add", "path": "/verificationMethod/-", "value": ed},
        {"op": "add", "path": "/capabilityInvocation/-", "value": jwk_id},
    ]))
    .expect("the patch is a valid RFC 6902 op array");
    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(add, v2, &vm_id, source_secret_key())
        .expect("an update adding methods of other types builds");
    let mut resolved = initial.clone();
    resolved
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("an update adding methods of other types applies");
    assert_eq!(resolved.hash().unwrap(), update.target_hash);

    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let next = Document::from(resolved.clone())
        .construct_signed_update(benign_patch(&vm_id), v3, &vm_id, source_secret_key())
        .expect("the Multikey still signs");
    resolved
        .apply_update(&next, &AnnouncingBlock::fixed())
        .expect("the Multikey's update applies over the methods of other types");
    assert_eq!(resolved.hash().unwrap(), next.target_hash);

    // The JsonWebKey2020 carries the signing key, but cannot sign.
    let err = Document::from(resolved)
        .construct_signed_update(
            benign_patch(&vm_id),
            NonZeroU64::new(4).expect("4 is non-zero"),
            &jwk_id,
            source_secret_key(),
        )
        .expect_err("a JsonWebKey2020 cannot sign");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert!(err.detail().contains("type is JsonWebKey2020"), "{err:?}");
}

/// An embedded verification method in a genesis or initial document
/// whose `type` or `controller` is missing or not a string is
/// INVALID_DID_DOCUMENT naming `{field}.type` or `{field}.controller`:
/// Controlled Identifiers v1.0 requires both of every verification
/// method, read like a top-level entry's. Checked for an initial document
/// and for a sidecar Genesis Document of an x1 DID.
#[test]
fn an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_document() {
    let (did, vm_id, _initial, _document) = source_documents();
    for (member, value, want) in embedded_member_faults() {
        let label = format!("{member} {value:?}");
        let mut method = embedded_source_method_json(&did, &format!("{}#e", did.encode()));
        set_member(&mut method, member, &value);

        let mut json = document_json(&did, &vm_id);
        json["authentication"] = json!([vm_id, method.clone()]);
        for err in [
            InitialDocument::from_json_value(json.clone()).expect_err(&label),
            Document::from_json_value(json).expect_err(&label),
        ] {
            assert_embedded_member_fault(&err, ErrorCode::InvalidDidDocument, &want, &label);
        }

        let mut genesis = genesis_with_placeholder_in_an_endpoint();
        method["id"] = json!(format!("{DID_PLACEHOLDER}#e"));
        genesis["authentication"] = json!([method]);
        let x1 = x1_did_over_bytes(&genesis_jcs_bytes(&genesis));
        let text =
            serde_json::to_string(&json!({ "genesisDocument": genesis })).expect("serializes");
        let sidecar = SidecarData::from_json_str(&text).expect("the sidecar reads");
        let err = InitialDocument::from_did(
            &x1,
            &ResolutionOptions {
                sidecar_data: Some(sidecar),
                ..content_round_options()
            },
        )
        .expect_err(&label);
        assert_embedded_member_fault(&err, ErrorCode::InvalidDidDocument, &want, &label);
    }
}

/// An update whose patch adds an embedded verification method whose
/// `type` or `controller` is missing or not a string leaves a document
/// that does not parse, so it is INVALID_DID_UPDATE naming
/// `{field}.type` or `{field}.controller`, on apply and on build.
#[test]
fn an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update()
 {
    let (did, vm_id, initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    for (member, value, want) in embedded_member_faults() {
        let label = format!("{member} {value:?}");
        let mut method = embedded_source_method_json(&did, &format!("{}#e", did.encode()));
        set_member(&mut method, member, &value);
        let patch: Patch = serde_json::from_value(json!([
            {"op": "add", "path": "/authentication/-", "value": method}
        ]))
        .expect("the patch is a valid RFC 6902 op array");

        let err = document
            .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
            .expect_err(&label);
        assert_embedded_member_fault(&err, ErrorCode::InvalidDidUpdate, &want, &label);

        let mut target_value = initial.as_ref().clone();
        json_patch::patch(&mut target_value, &patch).expect("the patch applies");
        let target_hash = RawDocument(target_value).hash().unwrap();
        let update = hand_signed_update(&initial, &vm_id, &patch, target_hash, version);
        let mut target = initial.clone();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err(&label);
        assert_embedded_member_fault(&err, ErrorCode::InvalidDidUpdate, &want, &label);
        assert_eq!(target.hash().unwrap(), initial.hash().unwrap(), "{label}");
    }
}

/// The four faults of an embedded method's required string members: each
/// of `type` and `controller` missing (`None`) and a number, with the
/// member error each must raise in `authentication`.
fn embedded_member_faults() -> [(&'static str, Option<Value>, json_tools::JsonError); 4] {
    use json_tools::{ExpectedType, JsonError};
    [
        (
            "type",
            None,
            JsonError::JsonMissingKey("authentication.type".into()),
        ),
        (
            "type",
            Some(json!(123)),
            JsonError::UnexpectedJsonType("authentication.type".into(), ExpectedType::String),
        ),
        (
            "controller",
            None,
            JsonError::JsonMissingKey("authentication.controller".into()),
        ),
        (
            "controller",
            Some(json!(123)),
            JsonError::UnexpectedJsonType("authentication.controller".into(), ExpectedType::String),
        ),
    ]
}

/// Set `member` of a method object, or remove it for `None`.
fn set_member(method: &mut Value, member: &str, value: &Option<Value>) {
    let object = method
        .as_object_mut()
        .expect("a verification method is an object");
    match value {
        Some(value) => {
            object.insert(member.into(), value.clone());
        }
        None => {
            object.remove(member);
        }
    }
}

/// `err` has `code` and the member error `want` in its chain.
fn assert_embedded_member_fault(
    err: &Btcr2Error,
    code: ErrorCode,
    want: &json_tools::JsonError,
    label: &str,
) {
    assert_eq!(err.code(), code, "{label}: {err:?}");
    assert_eq!(
        json_cause(err).to_string(),
        want.to_string(),
        "{label}: {err:?}"
    );
}
