//! Beacons an update removed: their signals and version gaps are ignored.

use super::*;

/// A patch that REPLACES the first genesis beacon (A, `/service/0`) with a
/// Singleton beacon at [`ROTATED_BEACON_ADDRESS`] (D): the beacon-set
/// change under which A's later signals must be ignored (Process Next
/// Update step 5) while D's round is still forced.
fn chain_beacon_replacement_patch(did: &crate::identifier::Did) -> json_patch::Patch {
    serde_json::from_value(serde_json::json!([
        {"op": "remove", "path": "/service/0"},
        {"op": "add", "path": "/service/-", "value": {
            "id": format!("{}#rotatedBeacon", did.encode()),
            "type": "SingletonBeacon",
            "serviceEndpoint": format!("bitcoin:{ROTATED_BEACON_ADDRESS}"),
        }}
    ]))
    .expect("the replacement patch is a valid RFC 6902 op array")
}

/// The initial document plus three chained signed updates: v2 REPLACES
/// genesis beacon A with D, v3 and v4 are benign. Built exactly like
/// [`chained_rotation_then_two_more`], differing only in v2's patch.
fn chained_replacement_then_two_more() -> (InitialDocument, Update, Update, Update) {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());

    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update_v2 = Document::from(initial.clone())
        .construct_signed_update(
            chain_beacon_replacement_patch(&did),
            v2,
            &vm_id,
            chain_secret_key(),
        )
        .expect("the replacement update constructs against the initial document");

    let mut after_v2 = initial.clone();
    after_v2
        .apply_update(&update_v2, &AnnouncingBlock::fixed())
        .expect("the replacement update applies to the initial document");

    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let update_v3 = Document::from(after_v2.clone())
        .construct_signed_update(chain_benign_patch(&vm_id), v3, &vm_id, chain_secret_key())
        .expect("update #3 constructs against the post-replacement document");

    let mut after_v3 = after_v2;
    after_v3
        .apply_update(&update_v3, &AnnouncingBlock::fixed())
        .expect("update #3 applies to the post-replacement document");

    let v4 = NonZeroU64::new(4).expect("4 is non-zero");
    let update_v4 = Document::from(after_v3)
        .construct_signed_update(chain_benign_patch(&vm_id), v4, &vm_id, chain_secret_key())
        .expect("update #4 constructs against the post-update-3 document");

    (initial, update_v2, update_v3, update_v4)
}

/// Two announcements for targetVersionId 2 in one block, from two beacons
/// of the same DID: B's removes beacon A, A's is a benign v2. Whichever is
/// taken first decides the result. Removal first: it applies, and A's
/// tuple is then ignored because A is gone. Benign first: it applies, and
/// the removal reaches the duplicate check with a different hash, which is
/// LATE_PUBLISHING. The spec orders by block height and no further, so the
/// resolver breaks the tie by txid in display byte order, then by beacon
/// address; the removal's txid is smaller in display order and larger in
/// `Txid`'s internal order, so a key built on the internal order would
/// pick the benign update and fail.
///
/// The histories are served in every combination of key order and
/// within-history order, each on a fresh map. This has a limit: the pool
/// is collected in the order of the round's requested addresses, so the
/// map's iteration order is not consulted at all, and the two tied tuples
/// come from different histories, so reversing a history cannot reorder
/// them either. What the test discriminates is the sort key, through the
/// choice of txids: under the old two-field key the tie fell to
/// collection order (A before B, so the benign update first).
///
/// Spec: did-btcr2/src/operations/resolve.md:195.
#[test]
fn a_same_block_tie_between_two_beacons_resolves_the_same_in_either_history_order() {
    let (initial, benign_v2, _benign_v3) = chained_two_updates();
    let (removal_initial, removal_v2, _removal_v3) = chained_removal_then_one_more();
    assert_eq!(
        initial.hash().unwrap(),
        removal_initial.hash().unwrap(),
        "both updates are built on the same genesis document"
    );
    assert_eq!(benign_v2.target_version_id, removal_v2.target_version_id);
    let addresses = chain_beacon_addresses(&initial);
    let (a, b) = (&addresses[0], &addresses[1]);

    let removal_txid = format!("{}02", "00".repeat(31));
    let benign_txid = format!("01{}", "00".repeat(31));
    let removal_tx = confirmed_signal_tx_with_txid(
        removal_v2.json_document_hash(),
        200,
        1_700_000_000,
        &removal_txid,
        b,
    );
    let benign_tx = confirmed_signal_tx_with_txid(
        benign_v2.json_document_hash(),
        200,
        1_700_000_000,
        &benign_txid,
        a,
    );
    assert!(
        txid_display_key(&removal_tx.txid) < txid_display_key(&benign_tx.txid),
        "display order puts the removal first"
    );
    assert!(
        benign_tx.txid < removal_tx.txid,
        "internal order puts the benign update first"
    );

    let mut expected = initial.clone();
    expected
        .apply_update(&removal_v2, &AnnouncingBlock::fixed())
        .expect("the removal applies to the genesis document");
    let expected = Document::from(expected);

    // Each history also lists a payment to the beacon from the third
    // genesis beacon, in the same block, so reversing a history changes
    // the order the resolver reads it in. The payments spend from neither
    // A nor B and are not signals.
    let a_history = vec![
        benign_tx,
        payment_to_beacon_tx(a, [0xa0; 32], 200, 1_700_000_000, 0xa0, &addresses[2]),
    ];
    let b_history = vec![
        removal_tx,
        payment_to_beacon_tx(b, [0xb0; 32], 200, 1_700_000_000, 0xb0, &addresses[2]),
    ];
    for repetition in 0..16 {
        for a_first in [true, false] {
            for reversed in [false, true] {
                let mut a_txs = a_history.clone();
                let mut b_txs = b_history.clone();
                if reversed {
                    a_txs.reverse();
                    b_txs.reverse();
                }
                let entries = if a_first {
                    vec![
                        (a.as_str(), a_txs),
                        (b.as_str(), b_txs),
                        (addresses[2].as_str(), Vec::new()),
                    ]
                } else {
                    vec![
                        (b.as_str(), b_txs),
                        (a.as_str(), a_txs),
                        (addresses[2].as_str(), Vec::new()),
                    ]
                };
                let fixture = capture_fixture(entries);

                let sidecar = SidecarData::new(
                    None,
                    vec![removal_v2.clone(), benign_v2.clone()],
                    None,
                    None,
                );
                let options = ResolutionOptions {
                    sidecar_data: Some(sidecar),
                    ..test_options()
                };
                let resolver =
                    Resolver::new(initial.clone(), options).expect("the options are valid");
                let (result, _rounds) =
                    drive_capture_rounds(resolver, &fixture, "test/same-block-tie");
                let context =
                    format!("repetition {repetition}, A first: {a_first}, reversed: {reversed}");
                let result = result.unwrap_or_else(|e| {
                    panic!("{context}: the tie resolves rather than erring: {e:?}")
                });
                assert_eq!(
                    u64::from(result.document_metadata.version_id),
                    2,
                    "{context}: the removal is version 2"
                );
                assert_eq!(
                    result.document, expected,
                    "{context}: the resolved document is the removal's"
                );
            }
        }
    }
}

/// Genesis beacons A, B, C; v2 (announced from B) removes A and adds D;
/// A's history then announces a v3 that chains correctly onto v2. v3 is
/// ignored: by the time its tuple is taken, A is no longer a beacon of
/// the document.
///
/// Parked path: v2's apply adds D, so v3's tuple is parked while D's
/// (empty) round is fetched and re-enters through `pending_signals`; the
/// presence check runs on the merged pool. Without the rule v3 would
/// apply (its sourceHash matches) and the key that controlled A would
/// have advanced a document that rotated away from it.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
/// (resolve.md:196).
#[test]
fn a_signal_from_a_removed_beacon_is_ignored() {
    let (initial, update_v2, update_v3, _update_v4) = chained_replacement_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xe2,
        &addresses[1],
    );
    let tx_v3 = confirmed_signal_tx(
        update_v3.json_document_hash(),
        300,
        1_700_000_100,
        0xe3,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v3]),
        (addresses[1].as_str(), vec![tx_v2]),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, update_v3], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/removed-beacon");

    let result = result.expect("an ignored tuple is not an error");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "v3 was announced from a beacon v2 removed, so it is ignored"
    );
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from v2's block; the ignored tuple set nothing"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the genesis round, then the round for the beacon v2 added"
    );
}

/// Under a `versionTime` bound, an ignored tuple is ignored BEFORE the
/// bound is evaluated (step 5 precedes step 6): v2 removes A in block
/// `aa`; A's history announces v3 in block `bb`; both blocks are within
/// the bound. v3 must NOT apply — not because of the bound (it is within
/// it) but because A is gone — and the walk continues to its end.
///
/// Same-pool path: the removal adds no beacon, so nothing is parked and
/// v3's tuple is taken from the very pool whose earlier apply removed A.
/// The block round asks for both blocks (the mediantime pre-pass does not
/// filter on beacon presence), and no beacon round follows.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
/// (resolve.md:196) before step 6 (resolve.md:197-201).
#[test]
fn an_ignored_tuple_does_not_stop_a_version_time_walk() {
    let (initial, update_v2, update_v3) = chained_removal_then_one_more();
    let addresses = chain_beacon_addresses(&initial);
    let t0: i64 = 1_700_000_000;
    let block_aa = "aa".repeat(32);
    let block_bb = "bb".repeat(32);
    let tx_v2 = confirmed_signal_tx_in_block(
        update_v2.json_document_hash(),
        200,
        t0,
        &block_aa,
        0xe4,
        &addresses[1],
    );
    let tx_v3 = confirmed_signal_tx_in_block(
        update_v3.json_document_hash(),
        300,
        t0 + 100,
        &block_bb,
        0xe5,
        &addresses[0],
    );
    let mut fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v3]),
        (addresses[1].as_str(), vec![tx_v2]),
        (addresses[2].as_str(), Vec::new()),
    ]);
    for (hash, mediantime) in [(&block_aa, t0), (&block_bb, t0 + 100)] {
        fixture.blocks.insert(
            hash.clone(),
            serde_json::json!({ "id": hash, "mediantime": mediantime }),
        );
    }

    let sidecar = SidecarData::new(None, vec![update_v2, update_v3], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(t0 + 200)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) =
        drive_capture_rounds(resolver, &fixture, "test/removed-beacon-version-time");

    let result = result.expect("the walk ends normally after the ignored tuple");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "v3's block is within the bound; it is skipped because A was removed, not \
         because of versionTime"
    );
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from v2's block"
    );
    assert_eq!(rounds.len(), 2, "rounds: {rounds:?}");
    assert_eq!(rounds[0], addresses, "round 1 asks for the genesis beacons");
    let mut blocks = rounds[1].clone();
    blocks.sort();
    assert_eq!(
        blocks,
        vec![format!("block/{block_aa}"), format!("block/{block_bb}")],
        "the pre-pass asks for both tuples' blocks; presence is judged per tuple, later"
    );
}

/// A version gap on a REMOVED beacon is not a gap at all: v2 removes A
/// and adds D; A's history announces v4 and nothing anywhere announces
/// v3. Because A's tuple is ignored before its `targetVersionId` is
/// checked (step 5 precedes step 7), no LATE_PUBLISHING is raised and the
/// document resolves at version 2. Contrast
/// `a_genuine_version_gap_still_raises_late_publishing_after_a_rotation`,
/// where the same gap on a beacon still declared IS late publishing.
///
/// Parked path: v4 is parked behind D's empty round and re-enters through
/// `pending_signals`.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
/// (resolve.md:196) before step 7 (resolve.md:202).
#[test]
fn a_removed_beacons_version_gap_is_ignored_not_late_publishing() {
    let (initial, update_v2, _update_v3, update_v4) = chained_replacement_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xe6,
        &addresses[1],
    );
    let tx_v4 = confirmed_signal_tx(
        update_v4.json_document_hash(),
        400,
        1_700_000_200,
        0xe7,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v4]),
        (addresses[1].as_str(), vec![tx_v2]),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, update_v4], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/removed-beacon-gap");

    let result = result.expect("a gap announced only from a removed beacon is ignored");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "v4 from the removed beacon is ignored before its version is checked"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon was still scanned before the pool drained"
    );
}

/// A conflicting v2 on a REMOVED beacon never reaches Confirm Duplicate
/// Update: v2 (announced from B at height 200) removes A and adds D; A's
/// history announces a DIFFERENT update that also targets version 2, at
/// height 250. Under the ascending (version, height) sort B's v2 is
/// taken first and applies; A's v2' is then ignored — no hash comparison,
/// no LATE_PUBLISHING — and the document resolves at version 2 with no A
/// beacon.
///
/// A LOWER-height conflicting v2 on A is not a reachable "ignored" case:
/// the sort takes it first, while A is still present, so it applies and
/// B's v2 becomes the conflict — which is the ordinary late-publishing
/// outcome, not this rule.
///
/// Parked path: v2' is parked behind D's empty round.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
/// (resolve.md:196) before step 7 and Confirm Duplicate Update
/// (resolve.md:221).
#[test]
fn a_removed_beacons_conflicting_announcement_never_reaches_confirm_duplicate() {
    let (initial, update_v2, _update_v3, _update_v4) = chained_replacement_then_two_more();
    let (_initial, conflicting_v2, _update3) = chained_two_updates();
    assert_eq!(
        conflicting_v2.target_version_id, update_v2.target_version_id,
        "both updates target version 2"
    );
    assert_ne!(
        conflicting_v2.json_document_hash(),
        update_v2.json_document_hash(),
        "the two version-2 updates are different updates"
    );
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xe8,
        &addresses[1],
    );
    let tx_conflict = confirmed_signal_tx(
        conflicting_v2.json_document_hash(),
        250,
        1_700_000_050,
        0xe9,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_conflict]),
        (addresses[1].as_str(), vec![tx_v2]),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, conflicting_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/removed-beacon-conflict");

    let result = result.expect("a conflicting announcement from a removed beacon is ignored");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the applied v2's block"
    );
    assert!(
        !result
            .document
            .fields
            .service
            .iter()
            .any(|beacon| beacon.address().to_string() == addresses[0]),
        "the resolved document no longer declares beacon A"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon was scanned; the conflict was parked and then ignored"
    );
}
