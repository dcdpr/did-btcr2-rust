//! Updates announced in beacon transactions and resolved again, from create through
//! update to deactivation.

use super::*;

/// Criterion 2: a produced beacon transaction round-trips through the
/// resolver. We build a signed update, announce it as a Singleton-beacon tx,
/// bridge that tx to a confirmed `esplora::Transaction`, feed it through the
/// public resolver FSM, and assert the resolver applies the update (resolving
/// to the UPDATED document, not the genesis one).
///
/// SELF-REFERENTIAL INTEROP CAVEAT: both the produced OP_RETURN push and the
/// sidecar `update_lookup_table` key derive from the SAME `Update::json_document_hash`,
/// so this proves INTERNAL consistency of the JSON-Document-Hash plumbing —
/// it does NOT exercise any foreign/external test vector and therefore does
/// NOT prove cross-implementation interop of the "JSON Document Hash"
/// definition.
#[test]
fn announce_round_trip() {
    use crate::resolver::{Resolver, ResolverState};
    use std::collections::HashMap;

    let (did, vm_id, initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");

    // Build a real signed update against the genesis document.
    let patch = benign_patch();
    let update = document
        .construct_signed_update(patch, version, &vm_id, source_secret_key())
        .expect("a valid signed update is produced against the genesis document");

    // Announce it from the P2WPKH default beacon (its key is the DID key).
    let (beacon_address, prevout) =
        beacon_prevout(&initial, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
    let unsigned = update
        .build_unsigned(
            &beacon_address,
            std::slice::from_ref(&prevout),
            1_000,
            &beacon_address,
        )
        .expect("build_unsigned");
    let signed =
        crate::test_signing::sign_and_finalize_for_test(&unsigned, &source_beacon_secret_key())
            .expect("sign produces a signed beacon tx");

    // The OP_RETURN signal bytes equal the update hash (the sidecar key).
    let bridged = bridge_to_esplora(
        &signed,
        &beacon_address,
        std::slice::from_ref(&prevout),
        100,
        1_700_000_000,
    );

    // Sidecar holds the update; its lookup table is keyed by update.json_document_hash().
    let sidecar = SidecarData::new(None, vec![update.clone()], None, None);
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        esplora_url: Some("http://esplora.test/api".into()),
        chain_tip_height: Some(1_000),
        ..Default::default()
    };
    let resolver =
        Resolver::new(initial.clone(), resolution_options).expect("the options are valid");

    // Drive the FSM: Init -> feed the bridged tx as the history of the
    // P2WPKH beacon it spends from -> resolve.
    let ResolverState::Requests(next_state, requests) = resolver
        .resolve()
        .expect("Init step yields beacon requests")
    else {
        panic!("expected Requests from Init step");
    };
    assert!(
        !requests.is_empty(),
        "the Init step requests the genesis beacons"
    );
    let transactions = HashMap::from([(beacon_address.to_string(), vec![bridged])]);
    let fsm = next_state.process_responses(transactions);

    // The resolver may need additional empty-signal steps to terminate.
    let mut state = fsm
        .resolve()
        .expect("processing the beacon signal resolves a step");
    let result = loop {
        match state {
            ResolverState::Resolved(result) => break result,
            ResolverState::Requests(next, _requests) => {
                state = next
                    .process_responses(HashMap::new())
                    .resolve()
                    .expect("empty-signal step resolves");
            }
            ResolverState::ContentRequests(next, _hashes) => {
                state = next
                    .process_content(HashMap::new())
                    .resolve()
                    .expect("the sidecar holds every update this test announces");
            }
            ResolverState::BlockRequests(..) => {
                panic!("unexpected block request: no update in this test carries proof.expires")
            }
        }
    };

    // The update was applied: the resolved document is the UPDATED one
    // (version 2), not the genesis (version 1). (Resolving to the genesis
    // doc is the warning sign.)
    assert_eq!(result.document.fields.id.encode(), did.encode());
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "the produced beacon tx must drive the resolver to the updated document"
    );
}

/// True DUPLICATE beacon signals (already-applied updates announced twice)
/// must NOT raise a false LATE_PUBLISHING — the resolver must still resolve
/// to the latest updated document. Regression for the spurious DOCUMENT-hash
/// push in the duplicate-update branch (resolver step 10.1): pushing the
/// contemporary document hash before `confirm_duplicate` grows the update-hash
/// history out from under `confirm_duplicate`, which indexes it at
/// `[targetVersionId - 2]`. A duplicate of an EARLIER version shifts a later
/// version's index onto the spurious document hash, so the later duplicate's
/// in-range comparison mismatches and raises a false late-publishing.
///
/// Drive: two real updates (v2 then v3), each announced and delivered on the
/// beacon TWICE in a single batch. With the bug, the v2 duplicate's spurious
/// push displaces the v3 entry so the v3 duplicate reads a document hash and
/// errors; without it, both duplicates confirm-as-duplicate and resolution
/// reaches version 3.
#[test]
fn duplicate_signals_do_not_raise_false_late_publishing() {
    use crate::resolver::{Resolver, ResolverState};
    use std::collections::HashMap;

    let (did, vm_id, genesis, genesis_doc) = source_documents();

    // Update #1 (v2) against the genesis document.
    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update1 = genesis_doc
        .construct_signed_update(benign_patch(), v2, &vm_id, source_secret_key())
        .expect("update #1 constructs against the genesis document");

    // Apply #1 to get the contemporary document for update #2.
    let mut after_update1 = genesis.clone();
    after_update1
        .apply_update(&update1, &AnnouncingBlock::fixed())
        .expect("update #1 applies to the genesis document");
    let doc_after_update1 = Document::from(after_update1);

    // Update #2 (v3) against the post-update-1 document. The benign patch
    // removes `capabilityDelegation`, which is gone by now, so this one removes
    // `authentication`.
    let second_patch: Patch = serde_json::from_value(serde_json::json!([
        {"op": "remove", "path": "/authentication"}
    ]))
    .expect("the patch is valid RFC 6902");
    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let update2 = doc_after_update1
        .construct_signed_update(second_patch, v3, &vm_id, source_secret_key())
        .expect("update #2 constructs against the post-update-1 document");

    // Announce both from the P2WPKH default beacon and bridge each twice
    // (the duplicate confirmation carries the identical update / signal hash).
    let (beacon_address, prevout1) =
        beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
    let unsigned1 = update1
        .build_unsigned(
            &beacon_address,
            std::slice::from_ref(&prevout1),
            1_000,
            &beacon_address,
        )
        .expect("build_unsigned update #1");
    let signed1 =
        crate::test_signing::sign_and_finalize_for_test(&unsigned1, &source_beacon_secret_key())
            .expect("announce update #1");
    let (_addr2, prevout2) = beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
    let unsigned2 = update2
        .build_unsigned(
            &beacon_address,
            std::slice::from_ref(&prevout2),
            1_000,
            &beacon_address,
        )
        .expect("build_unsigned update #2");
    let signed2 =
        crate::test_signing::sign_and_finalize_for_test(&unsigned2, &source_beacon_secret_key())
            .expect("announce update #2");
    let b1 = bridge_to_esplora(
        &signed1,
        &beacon_address,
        std::slice::from_ref(&prevout1),
        100,
        1_700_000_000,
    );
    let b1_dup = bridge_to_esplora(
        &signed1,
        &beacon_address,
        std::slice::from_ref(&prevout1),
        100,
        1_700_000_000,
    );
    let b2 = bridge_to_esplora(
        &signed2,
        &beacon_address,
        std::slice::from_ref(&prevout2),
        101,
        1_700_000_100,
    );
    let b2_dup = bridge_to_esplora(
        &signed2,
        &beacon_address,
        std::slice::from_ref(&prevout2),
        101,
        1_700_000_100,
    );

    let sidecar = SidecarData::new(None, vec![update1.clone(), update2.clone()], None, None);
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        esplora_url: Some("http://esplora.test/api".into()),
        chain_tip_height: Some(1_000),
        ..Default::default()
    };
    let resolver =
        Resolver::new(genesis.clone(), resolution_options).expect("the options are valid");

    let ResolverState::Requests(next_state, requests) = resolver
        .resolve()
        .expect("Init step yields beacon requests")
    else {
        panic!("expected Requests from Init step");
    };
    // Each update arrives TWICE on the P2WPKH beacon it spends from: the
    // dups must not trip a false late-publishing.
    assert!(
        !requests.is_empty(),
        "the Init step requests the genesis beacons"
    );
    let transactions = HashMap::from([(beacon_address.to_string(), vec![b1, b1_dup, b2, b2_dup])]);
    let fsm = next_state.process_responses(transactions);

    let mut state = fsm
        .resolve()
        .expect("processing the duplicate beacon signals resolves a step without late-publishing");
    let result = loop {
        match state {
            ResolverState::Resolved(result) => break result,
            ResolverState::Requests(next, _requests) => {
                state = next
                    .process_responses(HashMap::new())
                    .resolve()
                    .expect("empty-signal step resolves without a false late-publishing");
            }
            ResolverState::ContentRequests(next, _hashes) => {
                state = next
                    .process_content(HashMap::new())
                    .resolve()
                    .expect("the sidecar holds every update this test announces");
            }
            ResolverState::BlockRequests(..) => {
                panic!("unexpected block request: no update in this test carries proof.expires")
            }
        }
    };

    // The duplicate signals did not derail resolution: it reached version 3.
    assert_eq!(result.document.fields.id.encode(), did.encode());
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        3,
        "duplicate beacon signals must not derail resolution to a false LATE_PUBLISHING"
    );
}

/// Criterion 4: create a key-based DID, apply one update and then a
/// deactivate update, and re-resolve — the terminal state has
/// `deactivated == true` and `version_id == 3` (genesis 1 -> update 2 ->
/// deactivate 3), with the FSM short-circuiting on deactivation (
/// no signal past the deactivation mutates the document).
#[test]
fn create_update_deactivate_reresolve() {
    use crate::resolver::{Resolver, ResolverState};
    use std::collections::HashMap;

    // Create: key-based DID -> deterministic genesis document.
    let (_did, vm_id, genesis, genesis_doc) = source_documents();

    // Update #1: a benign patch targeting version 2, constructed against the
    // genesis document (so source_hash == genesis.hash()).
    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update1 = genesis_doc
        .construct_signed_update(benign_patch(), v2, &vm_id, source_secret_key())
        .expect("update #1 constructs against the genesis document");

    // Apply update #1 to obtain the contemporary document for update #2.
    let mut after_update1 = genesis.clone();
    after_update1
        .apply_update(&update1, &AnnouncingBlock::fixed())
        .expect("update #1 applies to the genesis document");
    let doc_after_update1 = Document::from(after_update1);

    // Deactivate update: targets version 3, constructed against the
    // post-update-1 document (so source_hash == doc_after_update1.hash()).
    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let deactivate = doc_after_update1
        .deactivate(&vm_id, source_secret_key(), v3)
        .expect("the deactivate update constructs against the post-update-1 document");

    // Announce both updates from the P2WPKH default beacon and bridge each to
    // a confirmed esplora tx.
    let (beacon_address, prevout1) =
        beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
    let unsigned1 = update1
        .build_unsigned(
            &beacon_address,
            std::slice::from_ref(&prevout1),
            1_000,
            &beacon_address,
        )
        .expect("build_unsigned update #1");
    let signed1 =
        crate::test_signing::sign_and_finalize_for_test(&unsigned1, &source_beacon_secret_key())
            .expect("announce update #1");
    let (_addr2, prevout2) = beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
    let unsigned2 = deactivate
        .build_unsigned(
            &beacon_address,
            std::slice::from_ref(&prevout2),
            1_000,
            &beacon_address,
        )
        .expect("build_unsigned the deactivate update");
    let signed2 =
        crate::test_signing::sign_and_finalize_for_test(&unsigned2, &source_beacon_secret_key())
            .expect("announce the deactivate update");
    let bridged1 = bridge_to_esplora(
        &signed1,
        &beacon_address,
        std::slice::from_ref(&prevout1),
        100,
        1_700_000_000,
    );
    let bridged2 = bridge_to_esplora(
        &signed2,
        &beacon_address,
        std::slice::from_ref(&prevout2),
        101,
        1_700_000_100,
    );

    // Sidecar carries both updates (keyed by hash()); re-resolve from genesis.
    let sidecar = SidecarData::new(None, vec![update1.clone(), deactivate.clone()], None, None);
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        esplora_url: Some("http://esplora.test/api".into()),
        chain_tip_height: Some(1_000),
        ..Default::default()
    };
    let resolver =
        Resolver::new(genesis.clone(), resolution_options).expect("the options are valid");

    let ResolverState::Requests(next_state, requests) = resolver
        .resolve()
        .expect("Init step yields beacon requests")
    else {
        panic!("expected Requests from Init step");
    };
    assert!(
        !requests.is_empty(),
        "the Init step requests the genesis beacons"
    );
    let transactions = HashMap::from([(beacon_address.to_string(), vec![bridged1, bridged2])]);
    let fsm = next_state.process_responses(transactions);

    let mut state = fsm
        .resolve()
        .expect("processing the beacon signals resolves a step");
    let result = loop {
        match state {
            ResolverState::Resolved(result) => break result,
            ResolverState::Requests(next, _requests) => {
                state = next
                    .process_responses(HashMap::new())
                    .resolve()
                    .expect("empty-signal step resolves");
            }
            ResolverState::ContentRequests(next, _hashes) => {
                state = next
                    .process_content(HashMap::new())
                    .resolve()
                    .expect("the sidecar holds every update this test announces");
            }
            ResolverState::BlockRequests(..) => {
                panic!("unexpected block request: no update in this test carries proof.expires")
            }
        }
    };

    // Terminal state: deactivated, version 3 (1 -> 2 -> 3), FSM short-circuit
    // (no signal past the deactivation mutates the document).
    assert!(
        result.document_metadata.deactivated,
        "the re-resolved document must be deactivated"
    );
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        3,
        "genesis 1 -> update 2 -> deactivate 3"
    );
    assert!(
        result.document.fields.deactivated,
        "the resolved document itself carries deactivated == true"
    );
}
