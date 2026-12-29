//! Constructing a signed update and applying it: the checks both sides make, updates
//! of the `id` or the signing method, and deactivation.

use super::*;

/// A key-based DID on a custom network is a valid DID, but this
/// implementation knows no Bitcoin network to derive its beacon addresses
/// on, so generating its initial document is an `INTERNAL_ERROR`, not an
/// invalid DID or document.
#[test]
fn a_key_based_did_without_a_bitcoin_network_is_an_internal_error() {
    let secp = Secp256k1::new();
    let public_key = source_secret_key().as_inner().public_key(&secp);
    let did: Did = DidComponents::new(
        DidVersion::One,
        Network::Custom(12),
        IdType::from(public_key),
    )
    .expect("12 is a custom network")
    .try_into()
    .expect("a key-based DID on a custom network encodes");
    assert_eq!(did.components().network(), Network::Custom(12));

    let result = InitialDocument::from_did(&did, &ResolutionOptions::default());
    let Err(e) = result else {
        panic!("expected a spec error, got {result:?}");
    };
    assert_eq!(e.code(), ErrorCode::InternalError, "{e:?}");
    assert_eq!(
        e.detail(),
        "the DID's network has no Bitcoin network to derive beacon addresses on"
    );
}

/// KEYSTONE: a produced signed update applied to the prior document returns
/// Ok and the applied document's hash equals the constructed targetHash.
/// The produced update carries the pinned `@context` on both the update
/// and its proof, which is what lets `apply_update`'s context check pass.
///
/// Spec: did-btcr2/src/operations/update.md (Construct Signed Update) +
/// the verify path the resolver runs in apply_update.
#[test]
fn construct_signed_update_round_trips() {
    let (_did, vm_id, initial, document) = source_documents();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("a valid (patch, version, vm_id, key) must produce a signed update");
    assert_eq!(
        update.as_ref()["@context"],
        serde_json::json!(UPDATE_CONTEXT)
    );
    assert_eq!(
        update.as_ref()["proof"]["@context"],
        serde_json::json!(UPDATE_CONTEXT)
    );

    let mut applied = initial.clone();
    applied
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the produced update must apply cleanly to the prior document");
    assert_eq!(
        applied.hash().unwrap(),
        update.target_hash,
        "the applied document hash must equal the constructed targetHash"
    );
}

/// `Document::deactivate` produces a signed update
/// whose patch is exactly `[{"op":"add","path":"/deactivated","value":true}]`,
/// whose proof verifies, and which applies to the source document producing a
/// target with `deactivated == true`. Mirrors `construct_signed_update_round_trips`.
///
/// Spec: did-btcr2/src/operations/deactivate.md (the deactivate JSON Patch) +
/// the verify/apply path the resolver runs in apply_update.
#[test]
fn deactivate_update_round_trip() {
    let (_did, vm_id, initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .deactivate(&vm_id, source_secret_key(), version)
        .expect("a valid (vm_id, key, version) must produce a signed deactivate update");

    // The patch is exactly the one-op add /deactivated true.
    let expected_patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "add", "path": "/deactivated", "value": true}
    ]))
    .expect("the expected deactivate patch is valid RFC-6902");
    assert_eq!(
        update.patch, expected_patch,
        "deactivate must carry the one-op add /deactivated true patch"
    );

    // Round-trip: applying the produced update yields a deactivated target
    // whose hash matches the constructed targetHash.
    let mut applied = initial.clone();
    applied
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the produced deactivate update must apply cleanly to the prior document");
    assert!(
        applied.fields.deactivated,
        "applying the deactivate update must set deactivated == true"
    );
    assert_eq!(
        applied.hash().unwrap(),
        update.target_hash,
        "the applied document hash must equal the constructed targetHash"
    );
}

/// Criterion 3a (deactivate-path twin of `construct_rejects_deactivated_document`):
/// calling `Document::deactivate` on an already-deactivated document returns
/// `ErrorCode::InvalidDidUpdate` whose message mentions "deactivated" BEFORE
/// any signing — the construct-time Guard 0 is inherited for free (the
/// typed error originates at construct time, not the resolver).
///
/// Spec: did-btcr2/src/operations/deactivate.md.
#[test]
fn deactivate_then_construct_rejected() {
    let (did, vm_id, _initial, _document) = source_documents();
    let mut json = document_json(&did, &vm_id);
    json.as_object_mut()
        .expect("document_json builds an object")
        .insert("deactivated".to_string(), serde_json::json!(true));
    let document =
        Document::from_json_value(json).expect("a deactivated document is still conformant");

    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let err = document
        .deactivate(&vm_id, source_secret_key(), version)
        .expect_err("a deactivated document must not produce a deactivate update");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("deactivated"),
                "expected a deactivated-document message, got: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// update.md — a vm_id that no capabilityInvocation entry identifies (and
/// that names no verification method at all) is rejected before any
/// signing.
#[test]
fn update_rejects_unknown_vm() {
    let (did, _vm_id, _initial, document) = source_documents();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let unknown = format!("{}#does-not-exist", did.encode());
    let err = document
        .construct_signed_update(patch, version, &unknown, source_secret_key())
        .expect_err("an unknown verificationMethod id must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
}

/// update.md — an `INVALID_DID_UPDATE` error MUST be raised if the JSON
/// Patch fails to apply. RFC 6902 evaluates operations in order and a
/// failed `test` operation fails the whole patch; a `remove` of a missing
/// path fails the same way. Neither produces an update.
#[test]
fn construct_signed_update_rejects_failing_patch() {
    let (_did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let failing_test: Patch = serde_json::from_value(serde_json::json!([
        {"op": "test", "path": "/id", "value": "did:btcr2:not-this-document"},
        {"op": "add", "path": "/service/-", "value": {
            "id": "#extra", "type": "SingletonBeacon",
            "serviceEndpoint": "bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        }}
    ]))
    .expect("a failing `test` op is a well-formed RFC 6902 patch");
    let err = document
        .construct_signed_update(failing_test, version, &vm_id, source_secret_key())
        .expect_err("a patch whose `test` op fails must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("JSON Patch"),
        "got {err:?}"
    );

    let missing_path: Patch = serde_json::from_value(serde_json::json!([
        {"op": "remove", "path": "/service/99"}
    ]))
    .expect("a remove of a missing path is a well-formed RFC 6902 patch");
    let err = document
        .construct_signed_update(missing_path, version, &vm_id, source_secret_key())
        .expect_err("a patch that removes a missing path must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("JSON Patch"),
        "got {err:?}"
    );
}

/// resolve.md:262 — apply_update MUST reject an update whose proof
/// verificationMethod is NOT a member of the document's capabilityInvocation
/// set (an update signed by a key the document never authorized to invoke its
/// root capability). The same membership rule the construction side enforces
/// is enforced on the resolve path via a shared helper, mapped to the
/// spec-literal INVALID_DID_UPDATE (`ErrorCode::InvalidDidUpdate`).
#[test]
fn apply_update_rejects_vm_not_in_capability_invocation() {
    let (did, vm_id, _initial, _document) = source_documents();

    // Build the apply target: same id and same verificationMethod (so the
    // proof's VM resolves to a public key and the signature still verifies),
    // but capabilityInvocation references a DIFFERENT method id — so the
    // proof's VM is NOT an authorized invoker.
    let secp = Secp256k1::new();
    let other_key = SecretKey::generate().as_inner().public_key(&secp);
    let other_vm_id = format!("{}#otherKey", did.encode());
    let mut json = document_json(&did, &vm_id);
    json["verificationMethod"]
        .as_array_mut()
        .expect("verificationMethod is an array")
        .push(serde_json::json!({
            "id": other_vm_id,
            "type": "Multikey",
            "controller": did.encode(),
            "publicKeyMultibase": other_key.to_multikey(),
        }));
    json["capabilityInvocation"] = serde_json::json!([other_vm_id]);
    json["capabilityDelegation"] = serde_json::json!([other_vm_id]);

    let mut target =
        InitialDocument::from_json_value(json).expect("the apply target is a conformant document");
    // The update is signed over the target, so its sourceHash is right.
    let err = apply_by_hand_with(
        &mut target,
        &vm_id,
        &benign_patch(),
        2,
        &source_secret_key(),
    )
    .expect_err("a proof VM absent from capabilityInvocation must be rejected on apply");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("capabilityInvocation"),
                "rejection must be the capabilityInvocation-membership check, not an \
             incidental hash/parse failure; got: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// resolve.md "Apply `update`" step 1: an update whose `sourceHash` is the
/// hash of another document is refused, and the document stays as it was. The
/// proof verifies and `targetHash` is right for this document, so only the
/// `sourceHash` can refuse it. The check comes first: an update that a check
/// of its `@context` or its proof refuses too is refused on its `sourceHash`.
#[test]
fn apply_update_refuses_an_update_made_for_another_document() {
    let (did, vm_id, initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let patch = benign_patch();
    let mut other = initial.as_ref().clone();
    other["alsoKnownAs"] = json!(["https://example.com/other"]);
    let other_hash = RawDocument(other).hash().unwrap();
    let (right, source_hash, target_hash) = document
        .construct_unsigned_update(&patch, version)
        .expect("the update constructs over this document");
    let sign = |unsigned: &UnsecuredUpdate| {
        crate::test_signing::sign_unsigned_update_for_test(
            unsigned,
            &did,
            &vm_id,
            &source_secret_key(),
            None,
            None,
        )
    };
    let right = sign(&right);
    let wrong = sign(&UnsecuredUpdate::construct(
        &patch,
        other_hash,
        target_hash,
        version,
    ));
    let refused = format!(
        "update sourceHash `{}` does not match the contemporary document hash `{}`",
        hex::encode(other_hash.as_bytes()),
        hex::encode(source_hash.as_bytes()),
    );
    let apply = |update: &Update| {
        let mut target = initial.clone();
        let result = target.apply_update(update, &AnnouncingBlock::fixed());
        if result.is_err() {
            assert_eq!(target, initial, "a rejected update changes nothing");
        }
        result
    };

    apply(&right).expect("the update made for this document applies");
    let err = apply(&wrong).expect_err("the update was made for another document");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(err.detail(), refused);

    type Change = fn(&mut Value);
    let changes: [(&str, Change); 3] = [
        ("the update's @context", |json| json["@context"] = json!([])),
        ("a proof member", |json| {
            json["proof"]["capabilityAction"] = json!("Read")
        }),
        ("the signature", |json| json["nonce"] = json!("unsigned")),
    ];
    for (name, change) in changes {
        let changed = |update: &Update| {
            let mut json = update.as_ref().clone();
            change(&mut json);
            Update::from_json_value(json).expect("the changed update parses")
        };
        let err = apply(&changed(&right)).expect_err(name);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{name}: {err:?}");
        assert!(!err.detail().contains("sourceHash"), "{name}: {err:?}");

        let err = apply(&changed(&wrong)).expect_err(name);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{name}: {err:?}");
        assert_eq!(err.detail(), refused, "{name}");
    }
}

/// `apply_update` keeps the hash of the document it produced, for the next
/// update's `sourceHash`. After each update the kept hash is the one computed
/// from the document, and an update refused by the first or by the last check
/// leaves it as it was.
#[test]
fn the_hash_kept_by_apply_update_is_the_hash_of_the_document() {
    let (_did, vm_id, initial, document) = source_documents();
    let block = AnnouncingBlock::fixed();
    let remove = |path: &str| -> Patch {
        serde_json::from_value(json!([{ "op": "remove", "path": path }]))
            .expect("a valid RFC 6902 op array")
    };
    let version = |n| NonZeroU64::new(n).expect("the version is not zero");
    let first = document
        .construct_signed_update(benign_patch(), version(2), &vm_id, source_secret_key())
        .expect("the first update builds");

    let mut target = initial.clone();
    assert_eq!(target.known_hash, None, "no update has been applied");
    target
        .apply_update(&first, &block)
        .expect("the first update applies");
    assert_eq!(target.known_hash, Some(target.hash().unwrap()));

    let kept = target.known_hash;
    let err = target
        .apply_update(&first, &block)
        .expect_err("the first update was made for the initial document");
    assert!(
        invalid_did_update_detail(err).contains("sourceHash"),
        "refused by the first check"
    );
    assert_eq!(target.known_hash, kept);
    let wrong_target = hand_signed_update(
        &target,
        &vm_id,
        &remove("/assertionMethod"),
        Sha256Hash::from([0xAB; 32]),
        version(3),
    );
    let err = target
        .apply_update(&wrong_target, &block)
        .expect_err("the target hash is wrong");
    assert_eq!(
        invalid_did_update_detail(err),
        "hash of updated document does not match target hash",
        "refused by the last check"
    );
    assert_eq!(target.known_hash, kept);
    assert_eq!(kept, Some(target.hash().unwrap()));

    let second = Document::from(target.clone())
        .construct_signed_update(
            remove("/assertionMethod"),
            version(3),
            &vm_id,
            source_secret_key(),
        )
        .expect("the second update builds");
    target
        .apply_update(&second, &block)
        .expect("the second update applies over the first");
    assert_eq!(target.known_hash, Some(target.hash().unwrap()));
    assert_ne!(target.known_hash, kept);
}

/// Two initial documents are equal when their content is, whether or not one
/// of them keeps its hash, and differ when only the JSON or only the read
/// members do.
#[test]
fn a_kept_hash_is_not_part_of_an_initial_documents_equality() {
    let (_did, vm_id, initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("the update builds");
    let mut updated = initial;
    updated
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the update applies");

    let parsed = InitialDocument::from_json_value(updated.as_ref().clone())
        .expect("the updated document parses");
    assert!(updated.known_hash.is_some() && parsed.known_hash.is_none());
    assert_eq!(updated, parsed);

    let mut json = parsed.as_ref().clone();
    json["alsoKnownAs"] = json!(["https://example.com/other"]);
    let other_json = InitialDocument::from_json_value(json).expect("the document parses");
    assert_eq!(other_json.fields, parsed.fields);
    assert_ne!(other_json, parsed);

    let mut other_fields = parsed.clone();
    other_fields.fields.deactivated = true;
    assert_ne!(other_fields, parsed);
}

/// Signs an update over `patch` with the genesis key, bypassing the
/// construction primitive (which refuses an id-changing patch), so the
/// resolve-path checks can be exercised against it. The caller supplies
/// `target_hash` because a re-identified document may not parse.
fn sign_update_by_hand(
    initial: &InitialDocument,
    vm_id: &str,
    patch: &Patch,
    target_hash: Sha256Hash,
) -> Update {
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let unsigned = UnsecuredUpdate::construct(patch, initial.hash().unwrap(), target_hash, version);

    let capability = derive_root_capability(initial.fields.id.clone());
    let inner = ProofInner {
        id: None,
        proof_type: ProofType::DataIntegrityProof,
        proof_purpose: ProofPurpose::CapabilityInvocation,
        verification_method: vm_id.to_string(),
        cryptosuite: CryptoSuiteName::Jcs,
        created: None,
        expires: None,
        domain: None,
        challenge: None,
        previous_proof: None,
        nonce: None,
        context: vec![],
        capability,
        capability_action: "Write".to_string(),
        invocation_target: None,
    };
    let proof = CryptoSuite
        .create_proof(&unsigned, inner, &source_secret_key())
        .expect("the hand-built update signs");
    let mut signed_json = unsigned.as_ref().clone();
    if let Value::Object(map) = &mut signed_json {
        map.insert(
            "proof".to_string(),
            serde_json::to_value(&proof).expect("proof serializes"),
        );
    }
    Update::from_json_value(signed_json).expect("the hand-signed update parses")
}

/// resolve.md:238 — apply_update MUST reject an update whose patch changes the
/// document `id` (a post-patch `id != did`): a patch cannot re-point the
/// document identity. Mapped to the spec-literal INVALID_DID_UPDATE
/// (`ErrorCode::InvalidDidUpdate`).
///
/// The update is signed by hand against the genesis VM; its targetHash is
/// the hash of the re-identified document, so the id check is the gate. A
/// rejected update leaves the document untouched.
#[test]
fn apply_update_rejects_post_patch_id_change() {
    let (did, vm_id, initial, _document) = source_documents();

    // A DIFFERENT, valid key-based DID string to re-point `id` at.
    let secp = Secp256k1::new();
    let other_public_key = SecretKey::try_from([5u8; 32])
        .expect("[5u8; 32] is a valid secp256k1 secret key")
        .as_inner()
        .public_key(&secp);
    let other_did: Did = DidComponents::new(
        DidVersion::One,
        Network::Mutinynet,
        IdType::from(other_public_key),
    )
    .expect("mutinynet is a valid network")
    .try_into()
    .expect("a second key-based did encodes");
    assert_ne!(other_did.encode(), did.encode());

    // An id-changing patch (replaces the document id). The vm/controller ids
    // are left referencing the ORIGINAL did so the document still parses.
    let id_change_patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "/id", "value": other_did.encode()}
    ]))
    .expect("id-change patch is a valid RFC 6902 op array");

    let mut target_value = initial.as_ref().clone();
    json_patch::patch(&mut target_value, &id_change_patch)
        .expect("the id-change patch applies to the genesis json");
    let target_hash = Document::from_json_value(target_value)
        .expect("the re-identified document still parses as conformant")
        .hash()
        .unwrap();
    let update = sign_update_by_hand(&initial, &vm_id, &id_change_patch, target_hash);

    let mut target = initial.clone();
    let before = target.hash().unwrap();
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("a patch that changes the document id must be rejected on apply");
    let detail = invalid_did_update_detail(err);
    assert!(
        detail.contains("may not change the DID document id"),
        "unexpected detail: {detail}"
    );
    assert_eq!(
        target.hash().unwrap(),
        before,
        "a rejected update must not mutate"
    );
}

/// resolve.md:238 — an id rewritten to a DID-Core-valid but non-bech32
/// did:btcr2 string is reported as the id change it is, not as an encoding
/// error from parsing the new id.
#[test]
fn apply_update_reports_an_id_change_to_a_non_btcr2_id_as_an_id_change() {
    let (_did, vm_id, initial, _document) = source_documents();
    let id_change_patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "/id", "value": "did:btcr2:k1qexample"}
    ]))
    .expect("id-change patch is a valid RFC 6902 op array");

    // The re-identified document does not parse, so there is no real target
    // hash; the id check runs before the target-hash check, so any hash will do.
    let update = sign_update_by_hand(&initial, &vm_id, &id_change_patch, initial.hash().unwrap());

    let mut target = initial.clone();
    let before = target.hash().unwrap();
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("a patch that changes the document id must be rejected on apply");
    let detail = invalid_did_update_detail(err);
    assert!(
        detail.contains("may not change the DID document id"),
        "unexpected detail: {detail}"
    );
    assert!(!detail.contains("Bech32"), "unexpected detail: {detail}");
    assert!(
        !detail.contains("non-conformant"),
        "unexpected detail: {detail}"
    );
    assert_eq!(
        target.hash().unwrap(),
        before,
        "a rejected update must not mutate"
    );
}

/// update.md:90 — a vm_id present in verificationMethod but absent from
/// capabilityInvocation is rejected before signing.
#[test]
fn update_rejects_vm_not_in_capability_invocation() {
    let (did, vm_id, _initial, _document) = source_documents();

    // Build a document whose method id is in verificationMethod but NOT in
    // capabilityInvocation (capabilityInvocation references a different,
    // still-present method id so the document stays conformant). The patch
    // and key are valid for `vm_id`; only the capabilityInvocation
    // membership fails.
    let secp = Secp256k1::new();
    let other_key = SecretKey::generate().as_inner().public_key(&secp);
    let other_vm_id = format!("{}#otherKey", did.encode());

    let mut json = document_json(&did, &vm_id);
    json["verificationMethod"]
        .as_array_mut()
        .expect("verificationMethod is an array")
        .push(serde_json::json!({
            "id": other_vm_id,
            "type": "Multikey",
            "controller": did.encode(),
            "publicKeyMultibase": other_key.to_multikey(),
        }));
    // capabilityInvocation references only the OTHER method id.
    json["capabilityInvocation"] = serde_json::json!([other_vm_id]);

    let document = Document::from_json_value(json).expect("document is conformant");
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let err = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect_err("a vm_id absent from capabilityInvocation must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(
        err.detail(),
        "verificationMethod id not present in the capabilityInvocation set"
    );
}

/// A patch that retypes the signing method to `JsonWebKey2020` leaves a
/// conformant document: a method is not checked against its `type`
/// (did-btcr2/src/data-structures.md:55), and the update is signed by the
/// method as the source document declares it, a Multikey. So the update
/// builds and applies. The retyped method then signs no more: a later
/// update it signs is refused on its type, on build and on apply.
#[test]
fn a_patch_that_retypes_the_signing_method_applies_and_it_signs_no_more() {
    let (_did, vm_id, initial, document) = source_documents();
    let retype_patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "/verificationMethod/0/type", "value": "JsonWebKey2020"}
    ]))
    .expect("retype patch is a valid RFC 6902 op array");
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(retype_patch, version, &vm_id, source_secret_key())
        .expect("a patch that retypes the signing method builds");
    let mut target = initial.clone();
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("a patch that retypes the signing method applies");
    assert_eq!(target.hash().unwrap(), update.target_hash);
    assert_eq!(target.fields.verification_method[0].type_, "JsonWebKey2020");

    let refused = "the invoking verification method's type is JsonWebKey2020, not Multikey";
    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let err = Document::from(target.clone())
        .construct_signed_update(benign_patch(), v3, &vm_id, source_secret_key())
        .expect_err("the retyped method cannot sign");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(err.detail(), refused);

    let later_patch = benign_patch();
    let mut later_value = target.as_ref().clone();
    json_patch::patch(&mut later_value, &later_patch).expect("the patch applies");
    let later = hand_signed_update(
        &target,
        &vm_id,
        &later_patch,
        RawDocument(later_value).hash().unwrap(),
        v3,
    );
    let before = target.hash().unwrap();
    let err = target
        .apply_update(&later, &AnnouncingBlock::fixed())
        .expect_err("an update the retyped method signs is refused on apply");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(err.detail(), refused);
    assert_eq!(target.hash().unwrap(), before);
}

/// A patch that empties `capabilityInvocation` leaves a conformant DID
/// document (did-btcr2/src/data-structures.md:64-71 makes the property
/// optional), so construction signs it and apply applies it. The DID then
/// has no key to authorize anything: a later update, signed by the key
/// that was removed, is INVALID_DID_UPDATE because no capabilityInvocation
/// entry identifies its verificationMethod
/// (did-btcr2/src/operations/resolve.md:262).
#[test]
fn an_update_may_empty_capability_invocation_and_no_later_update_applies() {
    let (_did, vm_id, initial, document) = source_documents();
    let empty_patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "/capabilityInvocation", "value": []}
    ]))
    .expect("the emptying patch is a valid RFC 6902 op array");
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(empty_patch, version, &vm_id, source_secret_key())
        .expect("construction signs a patch that empties capabilityInvocation");

    let mut target = initial.clone();
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("a patch that empties capabilityInvocation applies");
    assert!(target.fields.capability_invocation.is_empty());
    assert_eq!(target.hash().unwrap(), update.target_hash);

    // A later update over the patched document, signed by hand by the key
    // the patch removed. Its sourceHash is the patched document's hash and
    // its targetHash is the patched result, so neither hash check is what
    // refuses it.
    let later_patch = benign_patch();
    let mut later_value = target.as_ref().clone();
    json_patch::patch(&mut later_value, &later_patch)
        .expect("the benign patch applies to the patched document");
    let later_target_hash = RawDocument(later_value).hash().unwrap();
    let later = hand_signed_update(
        &target,
        &vm_id,
        &later_patch,
        later_target_hash,
        NonZeroU64::new(3).expect("3 is non-zero"),
    );
    let before = target.hash().unwrap();
    let err = target
        .apply_update(&later, &AnnouncingBlock::fixed())
        .expect_err("no update applies to a document with no capabilityInvocation entry");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert!(
        err.rendered_detail()
            .contains("not present in the capabilityInvocation set"),
        "got: {err:?}"
    );
    assert_eq!(
        target.hash().unwrap(),
        before,
        "a rejected update leaves the document unchanged"
    );
}

/// A patch that removes every beacon service leaves a conformant DID
/// document (did-btcr2/src/data-structures.md:64-71 makes `service`
/// optional): construction signs it, apply applies it, and the result
/// declares no beacon.
#[test]
fn an_update_may_remove_every_beacon_service() {
    let (_did, vm_id, initial, document) = source_documents();
    assert!(document.beacons().count() > 0);
    let patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "/service", "value": []}
    ]))
    .expect("the patch is a valid RFC 6902 op array");
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction signs a patch that removes every beacon");

    let mut target = initial.clone();
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("a patch that removes every beacon applies");
    assert_eq!(target.hash().unwrap(), update.target_hash);
    assert_eq!(Document::from(target).beacons().count(), 0);
}

/// A JSON Patch that cannot apply (removing a member that does not exist)
/// is INVALID_DID_UPDATE on both the construct and the apply path, and
/// the message names the path that failed.
#[test]
fn update_rejects_a_patch_that_cannot_apply_naming_the_path() {
    let (_did, vm_id, initial, document) = source_documents();
    let remove_patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "remove", "path": "/doesNotExist"}
    ]))
    .expect("remove patch is a valid RFC 6902 op array");
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let names_the_path =
        |m: &str| m.contains("unable to apply JSON Patch") && m.contains("/doesNotExist");

    // Construct path.
    let err = document
        .construct_signed_update(remove_patch.clone(), version, &vm_id, source_secret_key())
        .expect_err("construction must refuse a patch that cannot apply");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && names_the_path(err.detail()),
        "got: {err:?}"
    );

    // Apply path: the proof is valid and the patch fails before the
    // target hash is compared, so any target hash will do.
    let update = hand_signed_update(
        &initial,
        &vm_id,
        &remove_patch,
        initial.hash().unwrap(),
        version,
    );
    let mut target = initial.clone();
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("a patch that cannot apply must be rejected on apply");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && names_the_path(err.detail()),
        "got: {err:?}"
    );
    assert_eq!(
        target.hash().unwrap(),
        initial.hash().unwrap(),
        "a rejected update leaves the document unchanged"
    );
}

/// An embedded relationship object whose `publicKeyMultibase` is present
/// but not a string is a typed JSON error, never a panic.
#[test]
fn relationship_entry_rejects_non_string_public_key_multibase() {
    let (did, vm_id, _initial, _document) = source_documents();
    let mut json = document_json(&did, &vm_id);
    json["authentication"] = serde_json::json!([{
        "id": format!("{}#x", did.encode()),
        "type": "Multikey",
        "controller": did.encode(),
        "publicKeyMultibase": 42,
    }]);
    let err = InitialDocument::from_json_value(json)
        .expect_err("a numeric publicKeyMultibase must be rejected");
    match document_cause(&err) {
        json_tools::JsonError::UnexpectedJsonType(field, json_tools::ExpectedType::String) => {
            assert_eq!(field, "authentication.publicKeyMultibase")
        }
        other => panic!("expected UnexpectedJsonType(_, String), got {other:?}"),
    }
}

/// The pre-sign key-match guard: a secret key whose public key does not
/// match the named method is rejected before signing.
#[test]
fn update_rejects_key_mismatch() {
    let (_did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    // A different, valid key than the one matching the method.
    let wrong_key =
        SecretKey::try_from([9u8; 32]).expect("[9u8; 32] is a valid secp256k1 secret key");

    let err = document
        .construct_signed_update(patch, version, &vm_id, wrong_key)
        .expect_err("a key not matching the method public key must be rejected");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("secret key"),
                "expected a key-mismatch message, got: {msg}"
            );
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// a deactivated DID is terminal and MUST NOT mint a new signed
/// update. The deactivated guard fires before any of the membership/key
/// guards, so even an otherwise-valid (patch, version, vm_id, key) is
/// rejected. Spec: did-btcr2/src/operations/deactivate.md.
#[test]
fn construct_rejects_deactivated_document() {
    let (did, vm_id, _initial, _document) = source_documents();
    let mut json = document_json(&did, &vm_id);
    json.as_object_mut()
        .expect("document_json builds an object")
        .insert("deactivated".to_string(), serde_json::json!(true));
    let document =
        Document::from_json_value(json).expect("a deactivated document is still conformant");

    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let err = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect_err("a deactivated document must not produce a signed update");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("deactivated"),
                "expected a deactivated-document message, got: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// applying any update to a deactivated DID document is rejected by
/// the terminal-state guard, before the proof is even verified. This is the
/// application-side counterpart to `construct_rejects_deactivated_document`.
/// Spec: did-btcr2/src/operations/deactivate.md.
#[test]
fn apply_rejects_deactivated_document() {
    // Build a real, valid signed update against the live (non-deactivated)
    // document so the update itself is well-formed; the rejection must come
    // purely from the target document being deactivated.
    let (did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("a valid update is produced against the live document");

    // Now build a deactivated InitialDocument as the apply target.
    let mut json = document_json(&did, &vm_id);
    json.as_object_mut()
        .expect("document_json builds an object")
        .insert("deactivated".to_string(), serde_json::json!(true));
    let mut deactivated =
        InitialDocument::from_json_value(json).expect("a deactivated document is still conformant");

    let err = deactivated
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("an update must not apply to a deactivated document");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("deactivated"),
                "expected a deactivated-document message, got: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// the `deactivated` parse boundary distinguishes three cases on
/// subject-controlled JSON (data-structures.md:403 — `deactivated` is a
/// REQUIRED boolean):
///   - absent  -> defaults to `false` (legitimate for initial documents,
///     which never carry the field),
///   - boolean -> carries its value,
///   - present-but-non-boolean -> rejected with `InvalidDidDocument`, NOT
///     silently coerced to `false` (active). A crafted `deactivated: "true"`
///     can no longer mask a deactivated DID as active.
#[test]
fn deactivated_parse_distinguishes_absent_bool_non_bool() {
    let (did, vm_id, _initial, _document) = source_documents();

    // absent -> false: the base document JSON carries no `deactivated` key.
    let absent = document_json(&did, &vm_id);
    assert!(
        !absent
            .as_object()
            .expect("document_json builds an object")
            .contains_key("deactivated"),
        "the base fixture must not carry a deactivated key"
    );
    let document =
        Document::from_json_value(absent).expect("a document with no deactivated key parses");
    assert!(
        !document.fields.deactivated,
        "an absent deactivated field defaults to false"
    );

    // bool -> value: an explicit `true` is carried through.
    let mut active_true = document_json(&did, &vm_id);
    active_true
        .as_object_mut()
        .expect("document_json builds an object")
        .insert("deactivated".to_string(), serde_json::json!(true));
    let document =
        Document::from_json_value(active_true).expect("a boolean deactivated field parses");
    assert!(
        document.fields.deactivated,
        "a present boolean deactivated field carries its value"
    );

    // non-bool -> Err(InvalidDidDocument): string, number, and null are all
    // rejected rather than coerced to active.
    for non_bool in [
        serde_json::json!("true"),
        serde_json::json!(1),
        serde_json::json!(null),
    ] {
        let mut json = document_json(&did, &vm_id);
        json.as_object_mut()
            .expect("document_json builds an object")
            .insert("deactivated".to_string(), non_bool.clone());

        let err = Document::from_json_value(json)
            .expect_err("a present-but-non-boolean deactivated field must be rejected");
        match err {
            e if e.code() == ErrorCode::InvalidDidDocument => {
                let msg = e.detail();
                assert!(
                    msg.contains("deactivated"),
                    "expected a deactivated type message, got: {msg}"
                )
            }
            other => {
                panic!("expected InvalidDidDocument for deactivated = {non_bool}, got {other:?}")
            }
        }
    }
}

/// update.md:11 — a patch that changes the DID document `id` is rejected
/// (identifier immutability).
#[test]
fn update_rejects_id_change() {
    let (_did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "/id", "value": "did:btcr2:k1qqpuwwde82nennsavvf0lqfnlvx7frrgzs57lchr02q8mz49qzaaxmqphnvcx"}
    ]))
    .expect("id-change patch is a valid RFC 6902 op array");

    let err = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect_err("a patch that changes id must be rejected");
    let detail = invalid_did_update_detail(err);
    assert!(
        detail.contains("may not change the DID document id"),
        "unexpected detail: {detail}"
    );
}

/// update.md:11 — an id rewritten to a non-bech32 did:btcr2 string is
/// rejected on construction with the same id-change detail as on resolve.
#[test]
fn update_rejects_id_change_to_a_non_btcr2_id() {
    let (_did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "/id", "value": "did:btcr2:k1qexample"}
    ]))
    .expect("id-change patch is a valid RFC 6902 op array");

    let err = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect_err("a patch that changes id must be rejected");
    let detail = invalid_did_update_detail(err);
    assert!(
        detail.contains("may not change the DID document id"),
        "unexpected detail: {detail}"
    );
}

/// The constructor does not mutate `self`: the document hash is unchanged
/// after a successful construct_signed_update call.
#[test]
fn update_does_not_mutate_self() {
    let (_did, vm_id, _initial, document) = source_documents();
    let before = document.hash().unwrap();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let _update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction must succeed");
    assert_eq!(
        document.hash().unwrap(),
        before,
        "construct_signed_update must not mutate the source document"
    );
}
