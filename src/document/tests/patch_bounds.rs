//! Bounds on what a patch may build: the size and depth of the document, the number
//! of operations and of beacons; and the operation named when a patch fails.

use super::*;

/// Nest `/x` one level deeper with every three operations, up to 300.
fn move_nesting_patch() -> Patch {
    let mut ops = vec![serde_json::json!({"op": "add", "path": "/x", "value": {}})];
    while ops.len() + 3 <= 300 {
        ops.push(serde_json::json!({"op": "add", "path": "/w", "value": {}}));
        ops.push(serde_json::json!({"op": "move", "from": "/x", "path": "/w/x"}));
        ops.push(serde_json::json!({"op": "move", "from": "/w", "path": "/x"}));
    }
    serde_json::from_value(Value::Array(ops)).expect("a valid RFC 6902 patch")
}

/// A key holder's update that copies the document into itself is refused
/// once the document passes the size bound, after at most one doubling
/// past it, and before the target hash is compared.
#[test]
fn apply_update_rejects_a_root_copy_doubling_patch_before_the_target_hash() {
    let (mut target, update) = signed_update_with_wrong_target_hash(&root_copy_doubling_patch());
    let before = target.clone();
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("the doubling patch must be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    let msg = err.rendered_detail();
    assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
    assert!(!msg.contains("target hash"), "{msg}");
    let index: usize = msg
        .strip_prefix("JSON Patch operation ")
        .and_then(|rest| rest.split(':').next())
        .and_then(|i| i.parse().ok())
        .unwrap_or_else(|| panic!("the message names the operation: {msg}"));
    assert!(index < 12, "rejected after a few doublings, not 25: {msg}");
    assert_eq!(target, before);
}

/// Moving a subtree into a fresh container over and over nests it one
/// level per round; the depth bound refuses it without recursing.
#[test]
fn apply_update_rejects_a_move_nesting_patch_before_the_target_hash() {
    let (mut target, update) = signed_update_with_wrong_target_hash(&move_nesting_patch());
    let before = target.clone();
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("the nesting patch must be rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err.rendered_detail().contains("deeper than 64")
            && !err.rendered_detail().contains("target hash"),
        "got {err:?}"
    );
    assert_eq!(target, before);
}

/// An update well inside the bounds (about 100 KB over 201 operations)
/// is constructed and applied as before.
#[test]
fn apply_update_applies_a_large_bounded_patch() {
    let (_did, vm_id, initial, document) = source_documents();
    let mut ops = vec![serde_json::json!({"op": "add", "path": "/alsoKnownAs", "value": []})];
    for i in 0..200 {
        let uri = format!("https://example.com/{i:04}/{}", "a".repeat(480));
        ops.push(serde_json::json!({"op": "add", "path": "/alsoKnownAs/-", "value": uri}));
    }
    let patch: Patch = serde_json::from_value(Value::Array(ops)).expect("a valid patch");
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("a bounded patch is constructed");

    let mut applied = initial.clone();
    applied
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("a bounded patch applies");
    assert_eq!(applied.hash().unwrap(), update.target_hash);
    let size = crate::limits::jcs_len(applied.as_ref());
    assert!(
        size > 100_000 && size < crate::limits::MAX_DOCUMENT_BYTES,
        "{size}"
    );
    assert_eq!(update.target_version_id, version);
}

/// The write side refuses what the resolver would refuse, so an update
/// that can never apply is never signed and announced.
#[test]
fn construct_signed_update_refuses_a_patch_past_the_document_bounds() {
    let (_did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let err = document
        .construct_signed_update(
            root_copy_doubling_patch(),
            version,
            &vm_id,
            source_secret_key(),
        )
        .expect_err("the doubling patch must be refused");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err.rendered_detail().contains("exceeds 262144 bytes"),
        "got {err:?}"
    );
    let err = document
        .construct_signed_update(move_nesting_patch(), version, &vm_id, source_secret_key())
        .expect_err("the nesting patch must be refused");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err.rendered_detail().contains("deeper than 64"),
        "got {err:?}"
    );
}

#[test]
fn construct_signed_update_refuses_a_patch_over_the_operation_limit() {
    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let ops = vec![serde_json::json!({"op": "test", "path": "/id", "value": did.encode()}); 1001];
    let patch: Patch = serde_json::from_value(Value::Array(ops)).expect("a valid patch");
    let err = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect_err("1001 operations must be refused");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err.detail().contains("1001")
            && err.detail().contains("1000"),
        "got {err:?}"
    );
}

/// `count` Singleton beacon services under `did`, each at the P2WPKH
/// address of its own fixed test key on `network`, none of them the
/// address of a key the construction tests use.
fn singleton_beacon_services(
    did: &str,
    count: usize,
    network: esploda::bitcoin::Network,
) -> Vec<Value> {
    let secp = Secp256k1::new();
    (0..count)
        .map(|i| {
            let seed = 100 + u8::try_from(i).expect("a small beacon count");
            let sk = secp256k1::SecretKey::from_slice(&[seed; 32]).expect("a valid key");
            let address = Address::p2wpkh(
                &esploda::bitcoin::PublicKey::new(sk.public_key(&secp)),
                network,
            )
            .expect("a compressed key yields P2WPKH");
            json!({
                "id": format!("{did}#extraBeacon{i}"),
                "type": "SingletonBeacon",
                "serviceEndpoint": format!("bitcoin:{address}"),
            })
        })
        .collect()
}

/// A patch appending `count` Singleton beacons to the source document,
/// which declares three (one per address type its key derives).
fn beacon_adding_patch(did: &Did, count: usize) -> Patch {
    let ops: Vec<Value> =
        singleton_beacon_services(did.encode(), count, esploda::bitcoin::Network::Signet)
            .into_iter()
            .map(|beacon| json!({"op": "add", "path": "/service/-", "value": beacon}))
            .collect();
    serde_json::from_value(Value::Array(ops)).expect("a valid RFC 6902 op array")
}

/// Assert a beacon-limit refusal naming the declared count and the limit.
fn assert_beacon_limit_refusal(err: &Btcr2Error, declared: usize) {
    assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
    let detail = err.detail();
    assert!(
        detail.contains(&declared.to_string())
            && detail.contains(&crate::resolver::MAX_BEACONS.to_string()),
        "the detail names the count and the limit: {detail}"
    );
    let details = err.problem_details();
    assert_eq!(
        details["type"],
        "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded"
    );
}

/// An update whose patched document declares more beacons than this
/// implementation's resolver processes would leave the DID unresolvable
/// here once announced, so it is refused while the unsigned update is
/// built — before any proof exists — and by the signing entry point.
#[test]
fn an_update_past_the_beacon_limit_is_refused_before_signing() {
    let (did, vm_id, _initial, document) = source_documents();
    assert_eq!(document.fields.service.len(), 3);
    let patch = beacon_adding_patch(&did, 30);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let err = document
        .construct_unsigned_update(&patch, version)
        .expect_err("33 beacons must be refused before signing");
    assert_beacon_limit_refusal(&err, 33);

    let err = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect_err("33 beacons must be refused");
    assert_beacon_limit_refusal(&err, 33);
}

/// An update reaching exactly the limit is constructed, signed and
/// applies as any other update.
#[test]
fn an_update_reaching_the_beacon_limit_constructs() {
    let (did, vm_id, initial, document) = source_documents();
    let patch = beacon_adding_patch(&did, 29);
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("an update reaching 32 beacons constructs");
    let mut applied = initial.clone();
    applied
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the update applies to the prior document");
    assert_eq!(applied.fields.service.len(), crate::resolver::MAX_BEACONS);
    assert_eq!(applied.hash().unwrap(), update.target_hash);
}

/// An x1 genesis declaring `count` Singleton beacons on regtest.
fn x1_genesis_with_beacons(count: usize) -> IntermediateDocument {
    let mut genesis = genesis_with_placeholder_in_an_endpoint();
    genesis["service"] = Value::Array(singleton_beacon_services(
        DID_PLACEHOLDER,
        count,
        esploda::bitcoin::Network::Regtest,
    ));
    IntermediateDocument::from_json_value(genesis, Network::Regtest)
        .expect("the genesis parses as an intermediate document")
}

/// The method allows any number of beacons, but a DID whose genesis
/// declares more than this implementation's resolver processes would not
/// resolve here, so creation refuses it and returns no DID.
#[test]
fn an_x1_genesis_past_the_beacon_limit_is_refused() {
    let result = InitialDocument::from_external_intermediate(
        x1_genesis_with_beacons(33),
        None,
        Some(Network::Regtest),
    );
    let Err(err) = result else {
        panic!(
            "expected a beacon-limit refusal and no DID, got {:?}",
            result.map(|(did, _)| did)
        );
    };
    assert_beacon_limit_refusal(&err, 33);
}

#[test]
fn an_x1_genesis_at_the_beacon_limit_creates() {
    let (did, initial) = InitialDocument::from_external_intermediate(
        x1_genesis_with_beacons(32),
        None,
        Some(Network::Regtest),
    )
    .expect("a genesis declaring 32 beacons creates");
    assert!(did.encode().starts_with("did:btcr2:x1"), "{}", did.encode());
    assert_eq!(initial.fields.service.len(), crate::resolver::MAX_BEACONS);
}

#[test]
fn apply_update_reports_the_index_of_the_failing_operation() {
    let patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "add", "path": "/alsoKnownAs", "value": []},
        {"op": "add", "path": "/alsoKnownAs/-", "value": "https://example.com/a"},
        {"op": "remove", "path": "/doesNotExist"}
    ]))
    .expect("a valid patch");
    let (mut target, update) = signed_update_with_wrong_target_hash(&patch);
    let before = target.clone();
    let err = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("the third operation fails");
    assert!(
        err.code() == ErrorCode::InvalidDidUpdate
            && err
                .detail()
                .contains("unable to apply JSON Patch: operation '/2'")
            && err.detail().contains("/doesNotExist"),
        "got {err:?}"
    );
    assert_eq!(target, before);
}

/// The failure kind json-patch reports is the source of the refusal; the
/// operation's index and path stay in the own detail, and the wire detail
/// reads as it did when the kind was formatted into the detail.
#[test]
fn a_failed_patch_operation_keeps_its_failure_kind_as_the_source() {
    let patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "add", "path": "/b", "value": 2},
        {"op": "remove", "path": "/doesNotExist"}
    ]))
    .expect("a valid patch");
    let mut doc = serde_json::json!({"a": 1});
    let err = apply_patch_bounded(&mut doc, &patch.0).expect_err("the remove fails");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate);
    assert_eq!(
        err.detail(),
        "unable to apply JSON Patch: operation '/1' failed at path '/doesNotExist'"
    );
    let kind = crate::error::assert_keeps_cause::<json_patch::PatchErrorKind>(&err);
    assert!(
        matches!(kind, json_patch::PatchErrorKind::InvalidPointer),
        "{kind:?}"
    );
    assert_eq!(
        err.problem_details()["detail"],
        "unable to apply JSON Patch: operation '/1' failed at path '/doesNotExist': path is invalid"
    );
}

/// A signed update that cannot be assembled keeps the reason: the proof's
/// serializer error, or the parser's refusal of the assembled update.
#[test]
fn assembling_a_signed_update_keeps_the_cause_of_each_failure() {
    struct Unserializable;
    impl serde::Serialize for Unserializable {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("refused"))
        }
    }

    let public_key = source_secret_key().as_inner().public_key(&Secp256k1::new());

    let err = assemble_signed_update(
        serde_json::json!({"patch": []}),
        &serde_json::json!({}),
        public_key,
    )
    .expect_err("an update without its members does not parse");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate);
    assert_eq!(err.detail(), "constructed signed update failed to parse");
    let cause = crate::error::assert_keeps_cause::<Btcr2Error>(&err);
    assert_eq!(cause.code(), ErrorCode::InvalidDidUpdate);
    assert!(
        err.problem_details()["detail"]
            .as_str()
            .expect("a string detail")
            .contains("object key `sourceHash` does not exist"),
        "{err:?}"
    );

    let err = assemble_signed_update(serde_json::json!({}), &Unserializable, public_key)
        .expect_err("the proof does not serialize");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate);
    assert_eq!(err.detail(), "failed to serialize proof");
    crate::error::assert_keeps_cause::<serde_json::Error>(&err);
    assert!(
        err.problem_details()["detail"]
            .as_str()
            .expect("a string detail")
            .ends_with("refused"),
        "{err:?}"
    );
}

/// A signed update is assembled only with a proof that verifies: one made by
/// another key, or over another update, is refused with the verifier's error
/// as the source. Construction checks the key first and signs what it
/// assembles, so neither proof can come from the public API.
#[test]
fn assembling_a_signed_update_refuses_a_proof_that_does_not_verify() {
    let (_did, vm_id, initial, _document) = source_documents();
    let public_key = |secret_key: SecretKey| secret_key.as_inner().public_key(&Secp256k1::new());
    let signed = |version: u64, secret_key: SecretKey| {
        let version = NonZeroU64::new(version).expect("the version is not zero");
        let target_hash = initial.hash().expect("the document hashes");
        hand_signed_update_with(
            &initial,
            &vm_id,
            &benign_patch(),
            target_hash,
            version,
            &secret_key,
        )
    };
    let update = signed(2, source_secret_key());
    let mut unsigned = update.as_ref().clone();
    unsigned
        .as_object_mut()
        .expect("an update is an object")
        .remove("proof")
        .expect("a signed update has a proof");

    let assembled = assemble_signed_update(
        unsigned.clone(),
        &update.proof,
        public_key(source_secret_key()),
    )
    .expect("the update's own proof verifies");
    assert_eq!(assembled.as_ref(), update.as_ref());

    for (label, proof) in [
        ("another key", signed(2, other_secret_key()).proof),
        ("another update", signed(3, source_secret_key()).proof),
    ] {
        let err = assemble_signed_update(unsigned.clone(), &proof, public_key(source_secret_key()))
            .expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
        assert_eq!(
            err.detail(),
            "the constructed update's proof does not verify",
            "{label}"
        );
        let cause = crate::error::assert_keeps_cause::<Btcr2Error>(&err);
        assert_eq!(cause.code(), ErrorCode::ProofVerificationError, "{label}");
        assert_eq!(cause.detail(), "verification failed", "{label}");
    }
}
