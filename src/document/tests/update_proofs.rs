//! The proof of an update when it is applied: its value, context, purpose, action and
//! capability, and its times against those of the block.

use super::*;

/// `proofValue` on a beacon-signalled update is
/// attacker-influenceable — a tampered signature MUST be rejected by
/// `apply_update`. This reuses the exact golden signed update
/// (`source_documents()` + `construct_signed_update`, the same bytes
/// `golden_signed_update_bytes` pins) and corrupts a single byte of the
/// detached signature rather than minting a fresh update. This asserts
/// REJECTION only — it neither creates nor re-blesses any golden vector.
///
/// NOTE (error-code collapse): the corruption here keeps the proofValue a
/// well-formed 64-byte base58-btc signature (decode → flip one signature byte →
/// re-encode), so `multibase_decode` succeeds and the rejection lands one step
/// deeper at BIP340 verification inside `data_integrity_verify_proof`, which
/// reports it as `PROOF_VERIFICATION_ERROR` (`bip340_verify`);
/// the resolve-path `apply_update` site wraps ANY proof-verification failure
/// into the spec-uniform `INVALID_DID_UPDATE` (resolve.md:282), so this security
/// regression test asserts `InvalidDidUpdate`. The rejection property (a tampered
/// signature is refused) is unchanged — only the wire variant is spec-aligned.
#[test]
fn test_apply_update_rejects_corrupted_proof_value() {
    let (_did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    // The golden signed update (identical bytes to golden_signed_update_bytes).
    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction of the golden signed update must succeed");

    // Corrupt the signature: decode the base58-btc proofValue to its 64-byte
    // detached signature, flip one byte, re-encode. The result stays a valid
    // 64-byte base58-btc multibase string, so it reaches BIP340 verification.
    let (base, mut sig_bytes) = multibase::decode(&update.proof.proof_value.0)
        .expect("golden proofValue is valid multibase");
    assert_eq!(
        sig_bytes.len(),
        64,
        "detached Schnorr signature is 64 bytes"
    );
    sig_bytes[10] ^= 0x01;
    let corrupted_proof_value = multibase::encode(base, &sig_bytes);

    // Rewrite the proofValue in the update JSON and re-parse via the real
    // parse path, so the tampered signature flows through apply_update exactly
    // as an attacker-supplied one would.
    let mut json = update.as_ref().clone();
    json["proof"]["proofValue"] = Value::String(corrupted_proof_value);
    let corrupted = Update::from_json_value(json)
        .expect("a proofValue-only byte flip stays well-formed enough to re-parse");

    // Apply against the same source document the update was built for.
    let mut target = InitialDocument::from_did(&_did, &ResolutionOptions::default())
        .expect("key DID regenerates its initial document");
    let err = target
        .apply_update(&corrupted, &AnnouncingBlock::fixed())
        .expect_err("a corrupted-proofValue update must be rejected");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {}
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// resolve.md:282: a proof-verification failure raised on the resolve
/// path inside `apply_update` MUST surface as `INVALID_DID_UPDATE`, not the
/// cryptosuite's `PROOF_VERIFICATION_ERROR`. This pins the wire-code collapse at the
/// `data_integrity_verify_proof` apply site. A find-refs scope check confirmed
/// `apply_update` has one production caller (the resolver resolve path), so the
/// collapse costs no non-resolve caller its granular variant.
#[test]
fn apply_update_bad_proof_surfaces_invalid_did_update() {
    let (did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    // A structurally valid signed update whose signature is then invalidated.
    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");

    // Replace the detached Schnorr signature with a well-formed 64-byte all-zero
    // signature: valid multibase (reaches BIP340 verification) but never a valid
    // signature over this update, so verification fails at the apply site.
    let (base, _sig) = multibase::decode(&update.proof.proof_value.0)
        .expect("golden proofValue is valid multibase");
    let bad_proof_value = multibase::encode(base, [0u8; 64]);

    let mut json = update.as_ref().clone();
    json["proof"]["proofValue"] = Value::String(bad_proof_value);
    let bad_update = Update::from_json_value(json)
        .expect("a proofValue-only swap stays well-formed enough to re-parse");

    let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("key DID regenerates its initial document");
    let err = target
        .apply_update(&bad_update, &AnnouncingBlock::fixed())
        .expect_err("an update whose proof fails verification must be rejected");
    assert_eq!(
        err.code(),
        ErrorCode::InvalidDidUpdate,
        "resolve-path proof-verify failure must surface INVALID_DID_UPDATE, got: {err:?}"
    );
}

/// The array the emitter carried before the spec pinned the update
/// `@context`; the negative case for the resolve-side check.
fn pre_pin_context() -> Value {
    serde_json::json!([
        "https://w3id.org/security/v2",
        "https://w3id.org/zcap/v1",
        "https://w3id.org/json-ld-patch/v1",
        "https://btcr2.dev/context/v1"
    ])
}

/// Re-parse a mutated signed update and apply it to a fresh copy of the
/// source document, returning the rejection.
fn apply_mutated(did: &Did, json: Value) -> Btcr2Error {
    let update = Update::from_json_value(json).expect("a context swap still re-parses");
    let mut target = InitialDocument::from_did(did, &ResolutionOptions::default())
        .expect("key DID regenerates its initial document");
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("a mutated update must be rejected")
}

/// resolve.md "Check update.proof": an update whose `@context` is the old
/// array, the pinned URLs reordered, or a strict prefix of them is rejected
/// by `apply_update` with `INVALID_DID_UPDATE`. The proof is otherwise
/// intact, so the rejection is the context check, not the signature.
#[test]
fn apply_update_rejects_unpinned_context() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");

    let mut reversed: Vec<&str> = UPDATE_CONTEXT.to_vec();
    reversed.reverse();
    let mutations: [(&str, Value); 3] = [
        ("old array", pre_pin_context()),
        ("reversed", serde_json::json!(reversed)),
        ("three elements", serde_json::json!(&UPDATE_CONTEXT[..3])),
    ];
    for (label, context) in mutations {
        let mut json = update.as_ref().clone();
        json["@context"] = context;
        let err = apply_mutated(&did, json);
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("@context"),
                    "{label}: message must name @context, got: {msg}"
                )
            }
            other => panic!("{label}: expected InvalidDidUpdate, got {other:?}"),
        }
    }
}

/// resolve.md "Check update.proof": a proof whose `@context` differs from
/// the pinned array — the update's own is left correct — is rejected by
/// `apply_update` with `INVALID_DID_UPDATE` naming the proof.
#[test]
fn apply_update_rejects_proof_context_mismatch() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");

    let mut json = update.as_ref().clone();
    json["proof"]["@context"] = pre_pin_context();
    let err = apply_mutated(&did, json);
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("proof @context"),
                "message must name the proof @context, got: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// resolve.md "Check update.proof": a proof without an `@context` does not
/// have the pinned array. The update parses, and `apply_update` refuses it as
/// `INVALID_DID_UPDATE`.
#[test]
fn apply_update_refuses_a_proof_without_context() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");

    let mut json = update.as_ref().clone();
    json["proof"]
        .as_object_mut()
        .expect("a proof is an object")
        .remove("@context")
        .expect("the proof has an @context");
    assert_eq!(
        invalid_did_update_detail(apply_mutated(&did, json)),
        "update proof @context is not the pinned BTCR2 Unsigned Update context array"
    );
}

/// A validly signed update whose proof carries the given `created` /
/// `expires`, applied to a fresh initial document against `block`.
fn apply_with_times(
    created: Option<DateTime<Utc>>,
    expires: Option<DateTime<Utc>>,
    block: &AnnouncingBlock,
) -> Result<(), Btcr2Error> {
    let (did, update) = signed_update_with_times(created, expires);
    let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("key DID regenerates its initial document");
    target.apply_update(&update, block)
}

/// resolve.md "Check update.proof": `proofPurpose` must equal
/// `capabilityInvocation`. The proof is otherwise intact, so the
/// rejection names proofPurpose, not a later check.
#[test]
fn apply_update_rejects_non_capability_invocation_proof_purpose() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");

    let mut json = update.as_ref().clone();
    json["proof"]["proofPurpose"] = Value::String("assertionMethod".into());
    let err = apply_mutated(&did, json);
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("proofPurpose"),
        "expected the proofPurpose rejection, got {err:?}"
    );
}

/// resolve.md "Check update.proof": `capabilityAction` must equal `Write`.
#[test]
fn apply_update_rejects_non_write_capability_action() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");

    let mut json = update.as_ref().clone();
    json["proof"]["capabilityAction"] = Value::String("Read".into());
    let err = apply_mutated(&did, json);
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("capabilityAction"),
        "expected the capabilityAction rejection, got {err:?}"
    );
}

/// resolve.md "Check update.proof": `capability` must equal the root
/// capability URN of the DID being resolved. A well-formed URN for a
/// different DID is rejected before any signature work.
#[test]
fn apply_update_rejects_foreign_root_capability() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");

    let mut json = update.as_ref().clone();
    json["proof"]["capability"] = Value::String(
        "urn:zcap:root:did%3Abtcr2%3Ak1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
            .into(),
    );
    let err = apply_mutated(&did, json);
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("root capability URN"),
        "expected the root-capability rejection, got {err:?}"
    );
}

/// resolve.md "Check update.proof": `created` after the announcing block's
/// header timestamp is rejected.
#[test]
fn apply_update_rejects_created_after_block_header_time() {
    let err = apply_with_times(Some(ts(1_700_000_001)), None, &AnnouncingBlock::fixed())
        .expect_err("a proof created after the block header time must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("created is after"),
        "expected the created rejection, got {err:?}"
    );
}

/// resolve.md "Check update.proof": `expires` before the announcing block's
/// `mediantime` is rejected.
#[test]
fn apply_update_rejects_expires_before_block_mediantime() {
    let err = apply_with_times(None, Some(ts(1_699_996_399)), &AnnouncingBlock::fixed())
        .expect_err("a proof expired before the block mediantime must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err
                .detail()
                .contains("expires is before the announcing block"),
        "expected the expires-before-mediantime rejection, got {err:?}"
    );
}

/// resolve.md "Check update.proof": `expires` before `created` is rejected
/// even when each is individually inside the block's bounds.
#[test]
fn apply_update_rejects_expires_before_created() {
    let err = apply_with_times(
        Some(ts(1_699_999_000)),
        Some(ts(1_699_998_000)),
        &AnnouncingBlock::fixed(),
    )
    .expect_err("a proof that expires before it was created must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err.detail().contains("expires is before proof created"),
        "expected the expires-before-created rejection, got {err:?}"
    );
}

/// The `expires` check is unconditional when the value is present, so a
/// caller that has not obtained the block's mediantime cannot skip it:
/// the proof is rejected (fail-closed), never silently accepted.
#[test]
fn apply_update_rejects_expires_when_mediantime_unavailable() {
    let block = AnnouncingBlock {
        timestamp: ts(1_700_000_000),
        mediantime: None,
    };
    let err = apply_with_times(None, Some(ts(1_700_003_600)), &block)
        .expect_err("a proof carrying expires must be rejected without a mediantime");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err.detail().contains("mediantime is not available"),
        "expected the fail-closed rejection, got {err:?}"
    );
}

/// Happy path: `created` at or before the header timestamp and `expires`
/// at or after the mediantime apply. The comparisons are strict, so equal
/// timestamps pass on both bounds; the two equalities are checked in
/// separate updates because the fixed block's mediantime precedes its
/// header time, and a single proof with both would expire before it was
/// created.
#[test]
fn apply_update_accepts_proof_times_inside_the_block_bounds() {
    let block = AnnouncingBlock::fixed();
    let cases = [
        (
            Some(ts(1_699_999_000)),
            Some(ts(1_700_003_600)),
            "proof times strictly inside the block bounds apply",
        ),
        (
            Some(ts(1_700_000_000)),
            None,
            "created equal to the header timestamp applies",
        ),
        (
            None,
            Some(ts(1_699_996_400)),
            "expires equal to the mediantime applies",
        ),
    ];
    for (created, expires, what) in cases {
        let (did, update) = signed_update_with_times(created, expires);
        let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("key DID regenerates its initial document");
        target.apply_update(&update, &block).expect(what);
        assert_eq!(target.hash().unwrap(), update.target_hash, "{what}");
    }
}

/// A rejected update leaves the document exactly as it was, whether the
/// rejection happens before the patch (proofPurpose) or after it (target
/// hash mismatch, where the signature verifies and the patch applies to
/// the clone before the hash check fails).
#[test]
fn apply_update_failure_after_patch_leaves_document_unchanged() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let unsigned = UnsecuredUpdate::construct(
        &benign_patch(),
        document.hash().unwrap(),
        Sha256Hash::from([0xAB; 32]),
        version,
    );
    let update = crate::test_signing::sign_unsigned_update_for_test(
        &unsigned,
        &did,
        &vm_id,
        &source_secret_key(),
        None,
        None,
    );

    let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("key DID regenerates its initial document");
    let before = target.clone();
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("a validly signed update over the wrong target hash must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("target hash"),
        "expected the target-hash rejection, got {err:?}"
    );
    assert_eq!(target, before);
    assert_eq!(
        serde_json::to_string(target.as_ref()).expect("document serializes"),
        serde_json::to_string(before.as_ref()).expect("document serializes")
    );

    let good = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("construction of the signed update must succeed");
    let mut json = good.as_ref().clone();
    json["proof"]["proofPurpose"] = Value::String("assertionMethod".into());
    let bad_purpose = Update::from_json_value(json).expect("a proofPurpose swap re-parses");
    let err = target
        .apply_update(&bad_purpose, &AnnouncingBlock::fixed())
        .expect_err("a proof whose purpose is not capabilityInvocation must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("proofPurpose"),
        "expected the proofPurpose rejection, got {err:?}"
    );
    assert_eq!(target, before);
    assert_eq!(
        serde_json::to_string(target.as_ref()).expect("document serializes"),
        serde_json::to_string(before.as_ref()).expect("document serializes")
    );
}
