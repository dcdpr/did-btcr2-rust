//! What announcements after a deactivation do: a duplicate is still confirmed, a
//! later update never judged.

use super::*;

/// After a deactivating update, the resolver drops only the updates past
/// the deactivated version (resolve.md:190) and keeps processing, so a
/// different update also targeting the deactivated version reaches
/// Confirm Duplicate Update and is LATE_PUBLISHING (resolve.md:227).
#[test]
fn a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing() {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let conflicting = Document::from(initial)
        .construct_signed_update(
            chain_benign_patch(&vm_id),
            NonZeroU64::new(2).expect("2 is non-zero"),
            &vm_id,
            chain_secret_key(),
        )
        .expect("a second version-2 update constructs");

    let err = resolve_deactivation_then(Origin::Sidecar, &conflicting.json)
        .expect_err("a conflicting duplicate of the deactivating update");
    assert_eq!(err.code(), ErrorCode::LatePublishing, "{err:?}");
    assert_eq!(
        err.problem_details()["type"],
        "https://btcr2.dev/ns#LATE_PUBLISHING"
    );
}

/// The deactivating update announced a second time is a true duplicate:
/// Confirm Duplicate Update passes and the DID resolves deactivated at
/// version 2.
#[test]
fn a_matching_duplicate_of_the_deactivating_update_resolves_deactivated() {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let same = Document::from(initial)
        .deactivate(
            &vm_id,
            chain_secret_key(),
            NonZeroU64::new(2).expect("2 is non-zero"),
        )
        .expect("the deactivation constructs against the initial document");

    let result = resolve_deactivation_then(Origin::Sidecar, &same.json)
        .expect("a matching duplicate resolves");
    assert!(result.document_metadata.deactivated);
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// An update for a later version, announced on the beacon the deactivating
/// update added, is dropped (resolve.md:190) and never applied
/// (deactivate.md:8) or judged: its proof is tampered, it carries
/// `expires` and it would add a second beacon, yet the DID resolves
/// deactivated at version 2 with no error, the beacon it would add is
/// never scanned, and no block is requested for it (the fixture holds no
/// block body; a request panics).
#[test]
fn an_update_after_deactivation_is_never_applied_or_judged() {
    let (initial, deactivate) = chained_deactivation_adding_a_beacon();
    let did = initial.fields.id.clone();
    let vm_id = format!("{}#initialKey", did.encode());
    let mut after2 = initial.clone();
    after2
        .apply_update(&deactivate, &AnnouncingBlock::fixed())
        .expect("the deactivation applies to the initial document");
    assert!(after2.fields.deactivated);
    after2.fields.deactivated = false;
    let signed = signed_update_with_expires(
        &Document::from(after2),
        &did,
        &vm_id,
        &chain_beacon_addition_patch(&did, "secondBeacon", SECOND_ROTATED_BEACON_ADDRESS),
        NonZeroU64::new(3).expect("3 is non-zero"),
    );
    assert!(
        signed.proof.inner.expires.is_some(),
        "v3's proof carries expires"
    );
    let mut tampered = signed.json.clone();
    let proof_value = tampered["proof"]["proofValue"]
        .as_str()
        .expect("a proofValue string")
        .to_string();
    let last = if proof_value.ends_with('z') { 'y' } else { 'z' };
    tampered["proof"]["proofValue"] =
        serde_json::json!(format!("{}{last}", &proof_value[..proof_value.len() - 1]));
    let v3 = Update::from_json_value(tampered).expect("the tampered update still parses");

    let addresses = chain_beacon_addresses(&initial);
    let announce_v2 = confirmed_signal_tx(
        deactivate.json_document_hash(),
        200,
        1_700_000_000,
        0x64,
        &addresses[0],
    );
    let announce_v3 = confirmed_signal_tx_in_block(
        v3.json_document_hash(),
        210,
        1_700_000_600,
        &"cd".repeat(32),
        0x65,
        ROTATED_BEACON_ADDRESS,
    );
    let fixture = genesis_capture_fixture(
        &initial,
        vec![announce_v2],
        vec![(ROTATED_BEACON_ADDRESS, vec![announce_v3])],
    );
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![deactivate, v3], None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) =
        drive_capture_rounds(resolver, &fixture, "test/update-after-deactivation");
    let result = result.expect("the update past the deactivation is dropped");
    assert!(result.document_metadata.deactivated);
    assert_eq!(result.document_metadata.version_id.get(), 2);
    assert!(
        rounds.iter().flatten().all(|path| !path.contains("block/")),
        "no block is requested for the dropped update: {rounds:?}"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the genesis beacons, then the beacon the deactivation added; never the one v3 adds"
    );
}
