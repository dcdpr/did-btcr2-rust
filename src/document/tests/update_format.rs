//! The form of a constructed update: the Data Integrity Config, the proof value, the
//! target hash, and golden files compared byte for byte.

use super::*;
use crate::zcap::dereference_root_capability;

/// update.md:125 — the produced Data Integrity Config is shaped as a
/// capabilityInvocation Write over this DID's root capability, with the
/// bip340-jcs-2025 cryptosuite and NO `created` field.
#[test]
fn data_integrity_config_shape() {
    let (did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch(&vm_id);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction must succeed");

    let inner = &update.proof.inner;
    assert_eq!(inner.capability, derive_root_capability(did.clone()));
    assert!(inner.capability.starts_with("urn:zcap:root:"));
    // The capability round-trips back to the source DID.
    let dereferenced =
        dereference_root_capability(&inner.capability).expect("capability dereferences");
    assert_eq!(dereferenced.encode(), did.encode());

    assert_eq!(inner.capability_action, "Write");
    assert_eq!(inner.cryptosuite, CryptoSuiteName::Jcs);
    assert_eq!(inner.proof_purpose, ProofPurpose::CapabilityInvocation);

    // The serialized proof must carry no "created" key (determinism).
    let serialized = serde_json::to_value(&update.proof).expect("proof serializes");
    assert!(
        serialized.get("created").is_none(),
        "a deterministic proof must omit the created field"
    );
}

/// data-structures.md, JSON Document Hashing: `targetHash` is SHA-256 over
/// the RFC 8785 canonical form of the patched document. RFC 8785 sorts
/// member names by UTF-16 code units and writes `1e21` as `1e+21`, where
/// `serde_json` sorts by code point and writes `1e21`, so a document
/// holding a non-BMP key (U+1F600, a surrogate pair below U+E000 in UTF-16)
/// beside a U+E000 key and the float `1e21` tells the two apart.
#[test]
fn target_hash_is_the_jcs_hash_of_a_document_with_a_float_and_a_non_bmp_key() {
    use sha2::{Digest as _, Sha256};

    let (_did, vm_id, _initial, document) = source_documents();
    let patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "add", "path": "/hashProbe", "value": {"\u{1f600}": "y", "\u{e000}": "z", "f": 1e21}}
    ]))
    .expect("the probe patch is a valid RFC 6902 op array");
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
        .expect("a document holding a float and a non-BMP key is I-JSON");

    let mut patched = document.as_ref().clone();
    json_patch::patch(&mut patched, &patch).expect("the probe patch applies");
    let canonical = crate::jcs::canonicalize(&patched).expect("the patched document canonicalizes");
    let fragment = format!(
        "{{\"f\":1e+21,\"{}\":\"y\",\"{}\":\"z\"}}",
        char::from_u32(0x1f600).expect("a scalar value"),
        char::from_u32(0xe000).expect("a scalar value"),
    );
    assert!(
        canonical.contains(&fragment),
        "RFC 8785 form of the probe: {canonical}"
    );
    let plain = serde_json::to_string(&patched).expect("serializes");
    assert!(
        !plain.contains(&fragment),
        "serde_json order and number form differ from RFC 8785"
    );
    let expected: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    assert_eq!(update.target_hash, Sha256Hash::from(expected));
}

/// update.md:125 and data-structures.md "Data Integrity Config": the proof
/// configuration of a constructed update is exactly these members. The
/// URLs and the capability are written as literals, not through
/// `UPDATE_CONTEXT` or `derive_root_capability`, so a typo in either cannot
/// agree with itself.
///
/// The comparison is meant to fail when construction starts writing
/// `invocationTarget` (did-btcr2#379): update this literal then, together
/// with the conformance rows that record the member as missing.
#[test]
fn data_integrity_config_is_the_full_literal() {
    let (_did, vm_id, _initial, document) = source_documents();
    assert_eq!(
        vm_id,
        "did:btcr2:k1q5pf38qtwm94vwt3lhymauc7cpkr2c8nyjwka609mq79wcj4jms97mc0qw8ku#initialKey",
        "the fixture key derives this DID; the literal below is written for it"
    );
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
        .expect("construction must succeed");

    let mut proof = serde_json::to_value(&update.proof).expect("proof serializes");
    proof
        .as_object_mut()
        .expect("a proof is an object")
        .remove("proofValue")
        .expect("a signed proof carries proofValue");
    assert_eq!(
        proof,
        serde_json::json!({
            "@context": [
                "https://w3id.org/json-ld-patch/v1",
                "https://w3id.org/zcap/v1",
                "https://w3id.org/security/data-integrity/v2",
                "https://btcr2.dev/context/v1"
            ],
            "type": "DataIntegrityProof",
            "cryptosuite": "bip340-jcs-2025",
            "verificationMethod": "did:btcr2:k1q5pf38qtwm94vwt3lhymauc7cpkr2c8nyjwka609mq79wcj4jms97mc0qw8ku#initialKey",
            "proofPurpose": "capabilityInvocation",
            "capability": "urn:zcap:root:did%3Abtcr2%3Ak1q5pf38qtwm94vwt3lhymauc7cpkr2c8nyjwka609mq79wcj4jms97mc0qw8ku",
            "capabilityAction": "Write"
        })
    );
}

/// data-structures.md:248 — proofValue is a base58-btc multibase string
/// (leading `z`) whose decoded body is exactly the 64-byte Schnorr signature.
#[test]
fn proof_value_is_base58btc_64_bytes() {
    let (_did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch(&vm_id);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction must succeed");

    let proof_value = &update.proof.proof_value.0;
    assert!(
        proof_value.starts_with('z'),
        "proofValue must be base58-btc multibase (prefix 'z'), got: {proof_value}"
    );
    let (_base, decoded) =
        multibase::decode(proof_value).expect("proofValue must be valid multibase");
    assert_eq!(
        decoded.len(),
        64,
        "a BIP340 detached Schnorr signature is exactly 64 bytes"
    );
}

/// data-structures.md:159 — `targetVersionId` must be one more than the
/// current versionId. Construction-time enforcement is intentionally
/// deferred to the resolver round-trip (the round-trip is the guard): an
/// update built with targetVersionId 1 still produces a valid signed
/// update, but fails the resolver's duplicate-check (which requires >= 2).
#[test]
fn wrong_target_version_id_fails_round_trip() {
    let (_did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch(&vm_id);
    let version = NonZeroU64::new(1).expect("1 is non-zero");

    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction succeeds even with a wrong target_version_id");

    // confirm_duplicate requires target_version_id >= 2.
    let err = crate::update::AnnouncedUpdate::from(update)
        .confirm_duplicate(&[])
        .expect_err("targetVersionId 1 must fail the resolver duplicate-check");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
}

/// Deterministic golden vector: the produced signed-update JSON matches a
/// committed fixture byte-for-byte on every run. The fixed inputs are
/// `SOURCE_SECRET_KEY_BYTES`, the source document deterministically
/// generated from that key's DID, `benign_patch`, and
/// targetVersionId 2. Signing is deterministic (sign_schnorr_no_aux_rand),
/// so the bytes are stable.
///
/// The committed fixture uses the four-context unsigned-update set.
/// Assert a produced artifact equals a committed golden, or REWRITE the
/// golden when `BLESS=1` is set. Hashes/bytes always flow through the
/// real code path (`construct_signed_update` → `serde_json`), never
/// hand-edited. Read and write both use runtime `std::fs` on the SAME path —
/// deliberately NOT `include_str!` (compile-time embed), which cannot observe
/// a runtime `fs::write` and would diverge across a stale build.
///
/// NOTE: this helper is intentionally duplicated across the unit/integration
/// boundary — `tests/conformance.rs` defines its own copy because a
/// `#[cfg(test)]` helper in this crate cannot be shared into an external
/// integration test crate.
fn bless_or_assert(produced: &str, golden_path: &str) {
    if std::env::var("BLESS").as_deref() == Ok("1") {
        std::fs::write(golden_path, produced)
            .unwrap_or_else(|e| panic!("BLESS write {golden_path}: {e}"));
        return;
    }
    let golden = std::fs::read_to_string(golden_path)
        .unwrap_or_else(|e| panic!("read golden {golden_path} (run BLESS=1 to create): {e}"));
    assert_eq!(
        produced,
        golden.trim_end_matches('\n'),
        "{golden_path} drift — re-run `BLESS=1 cargo test` if the change is intended"
    );
}

#[test]
fn golden_signed_update_bytes() {
    let (_did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch(&vm_id);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("construction must succeed");

    let produced = serde_json::to_string_pretty(update.as_ref())
        .expect("signed update JSON serializes to pretty string");
    let golden_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/spec-form/golden-signed-update.json"
    );
    bless_or_assert(&produced, golden_path);
}

/// The second deterministic golden: the same benign v2 update over the
/// same source DID as `golden-signed-update.json`, differing only in
/// that the proof carries `expires` (and still no `created`). The client
/// crate resolves this fixture end to end through its block-fetch path,
/// where the announcing block's `mediantime` is checked against
/// `expires`. Byte-exact so a proof-shape change surfaces here first.
#[test]
fn golden_signed_update_with_expires_bytes() {
    let expires = ts(1_700_003_600);
    let (_did, update) = signed_update_with_times(None, Some(expires));

    assert!(
        update.as_ref()["proof"]["expires"].is_string(),
        "proof must carry `expires`"
    );
    assert!(
        update.as_ref()["proof"].get("created").is_none(),
        "proof must not carry `created`"
    );

    let produced = serde_json::to_string_pretty(update.as_ref())
        .expect("signed update JSON serializes to pretty string");
    let golden_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/spec-form/signed-update-with-expires.json"
    );
    bless_or_assert(&produced, golden_path);

    Update::from_json_string(&produced).expect("the blessed wire form parses as an Update");
}

/// The cross-implementation fixture (`fixtures/js-crosscheck/
/// signed-update.json`) is a negative fixture: a signed update whose patch
/// carries non-ASCII keys, keys that share a prefix, and
/// `n: 9007199254740993`, an integer no IEEE 754 double holds. RFC 8785
/// writes that integer as `9007199254740992`, so one signature covers both
/// texts: the file is exactly what the signer produces for
/// `n: 9007199254740992`, with that one integer edited. Until updates that
/// are not I-JSON were refused (RFC 8785 §3.1, §5), both texts verified
/// and resolved to different documents.
///
/// Checked here, with the fixed test key and no aux rand so the bytes are
/// stable: the signer refuses `…993` before signing; for `…992` it
/// produces the committed bytes with the one integer edited back
/// (`BLESS=1` rewrites the file from them); the committed bytes are
/// refused at the update parse boundary, and inside sidecar data when a
/// signal announces them, although their JSON Document Hash is the `…992`
/// update's;
/// the `…992` update verifies against its source document and resolves to
/// a document holding `9007199254740992`, the value the JS implementation
/// holds once it has parsed the committed text; and a one-character change
/// to its proofValue is rejected.
#[test]
fn golden_cross_implementation_signed_update_bytes() {
    const INEXACT: u64 = 9_007_199_254_740_993;
    const NEAREST: u64 = 9_007_199_254_740_992;
    let (_did, vm_id, initial, document) = source_documents();
    let patch_with = |n: u64| -> Patch {
        let mut ops = serde_json::to_value(benign_patch(&vm_id)).expect("a patch serializes");
        ops.as_array_mut()
            .expect("a patch is an array")
            .push(serde_json::json!({
                "op": "add",
                "path": "/crossCheck",
                "value": {
                    "a b": 1,
                    "a": 2,
                    "a\"": 3,
                    "\u{e9}": "x",
                    "\u{1f600}": "y",
                    "\u{e000}": "z",
                    "n": n
                }
            }));
        serde_json::from_value(ops).expect("a valid RFC 6902 op array")
    };
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    match document.construct_signed_update(
        patch_with(INEXACT),
        version,
        &vm_id,
        source_secret_key(),
    ) {
        Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
            let detail = e.rendered_detail();
            assert!(detail.contains("9007199254740993"), "{detail}");
        }
        other => panic!("expected InvalidDidUpdate for 2^53 + 1, got {other:?}"),
    }

    let update = document
        .construct_signed_update(patch_with(NEAREST), version, &vm_id, source_secret_key())
        .expect("the update holding 2^53 constructs");
    let produced = serde_json::to_string_pretty(update.as_ref())
        .expect("signed update JSON serializes to pretty string");
    assert_eq!(
        produced.matches("9007199254740992").count(),
        1,
        "the integer is the only run of those digits in the signed update"
    );
    let golden_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/js-crosscheck/signed-update.json"
    );
    bless_or_assert(
        &produced.replace("9007199254740992", "9007199254740993"),
        golden_path,
    );

    let committed_text = std::fs::read_to_string(golden_path)
        .unwrap_or_else(|e| panic!("read golden {golden_path}: {e}"));
    let refused =
        Update::from_json_string(&committed_text).expect_err("the committed bytes are not I-JSON");
    assert_eq!(refused.code(), ErrorCode::InvalidDidUpdate, "{refused:?}");
    match crate::update::update_cause(&refused) {
        crate::update::Error::NotIJson(e) => {
            assert!(e.to_string().contains("9007199254740993"), "{e}");
        }
        other => panic!("the committed bytes are not I-JSON, got {other:?}"),
    }
    let committed: Value =
        serde_json::from_str(&committed_text).expect("the committed bytes are JSON");
    let sidecar = SidecarData::from_json_value(json!({ "updates": [committed] }))
        .expect("an entry that is not I-JSON does not refuse the sidecar");
    let announced = update.json_document_hash();
    let err = crate::resolver::tests::resolve_with_announced(&initial, sidecar, announced)
        .expect_err("the announced committed update is refused");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    let rendered = err.rendered_detail();
    assert!(
        rendered.starts_with(&format!(
            "update_hash={}: ",
            hex::encode(announced.as_bytes())
        )) && rendered.contains("9007199254740993"),
        "{rendered}"
    );

    let mut applied = initial.clone();
    applied
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the update holding 2^53 verifies against its source document");
    let resolved = &applied.as_ref()["crossCheck"];
    assert_eq!(resolved["n"], json!(NEAREST));
    for key in ["a b", "a", "\u{1f600}"] {
        assert!(
            resolved.get(key).is_some(),
            "the resolved document carries the key {key:?}"
        );
    }

    let mut tampered = update.as_ref().clone();
    let proof_value = tampered["proof"]["proofValue"]
        .as_str()
        .expect("proofValue is a string")
        .to_owned();
    let (head, last) = proof_value.split_at(proof_value.len() - 1);
    let replacement = if last == "2" { "3" } else { "2" };
    tampered["proof"]["proofValue"] = Value::String(format!("{head}{replacement}"));
    let tampered =
        Update::from_json_value(tampered).expect("a one-character proofValue change parses");
    match initial
        .clone()
        .apply_update(&tampered, &AnnouncingBlock::fixed())
    {
        Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
            assert_eq!(e.detail(), "update proof failed verification", "{e:?}");
            crate::error::assert_keeps_cause::<Btcr2Error>(&e);
        }
        other => panic!("expected InvalidDidUpdate for a changed proofValue, got {other:?}"),
    }
}
