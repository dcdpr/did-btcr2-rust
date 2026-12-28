//! Beacons an update adds mid-walk: which of their signals are found, by the
//! block height at which the beacon appears.

use super::*;

/// Genesis beacons A, B, C; v2 (from A) adds D; v3 from D; v4 from A.
/// resolve.md:43-49 runs Find Beacon Signals before EVERY Process Next
/// Update, so D is scanned right after v2 applies and v3 is found before
/// v4 is judged. A resolver that only re-checks the beacon set at the end
/// of a batch meets v4 with version 2 in force and raises LATE_PUBLISHING.
#[test]
fn interleaved_history_across_a_rotated_in_beacon_resolves() {
    let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xa2,
        &addresses[0],
    );
    let tx_v3 = confirmed_signal_tx(
        update_v3.json_document_hash(),
        300,
        1_700_000_100,
        0xa3,
        ROTATED_BEACON_ADDRESS,
    );
    let tx_v4 = confirmed_signal_tx(
        update_v4.json_document_hash(),
        400,
        1_700_000_200,
        0xa4,
        &addresses[0],
    );
    // A's history is deliberately out of order: the sort, not the
    // indexer's ordering, decides which tuple is taken first.
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v4, tx_v2]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, vec![tx_v3]),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/interleaved");

    let result = result.expect("v3 is announced from the beacon v2 added, so v4 is not a gap");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        4,
        "all three updates apply once the added beacon has been scanned"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "exactly two rounds: the genesis beacons, then the added beacon — scanned \
         before v4 is judged, not after the batch"
    );
}

/// v2 is announced twice: at height 200 on a genesis beacon, and again at
/// height 150 on the beacon v2 itself adds. The genesis round applies the
/// height-200 announcement, which sets `current_block_height` to 200. The
/// added beacon is scanned after that, and its height-150 announcement sits
/// below the current block height, so Find Beacon Signals never finds it:
/// `confirmations` derive from the applied v2's block.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143) and "Apply `update`" (resolve.md:244).
#[test]
fn a_lower_duplicate_on_the_added_beacon_is_not_found() {
    let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2_high = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xb2,
        &addresses[0],
    );
    let tx_v2_low = confirmed_signal_tx(
        update_v2.json_document_hash(),
        150,
        1_699_999_900,
        0xb3,
        ROTATED_BEACON_ADDRESS,
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v2_high]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, vec![tx_v2_low]),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/lower-duplicate");

    let result = result.expect("an announcement below the current block height is not found");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon is scanned after v2 applies"
    );
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the applied v2's block; the lower announcement \
         on the added beacon is never found"
    );
}

/// Resolve a history where v2 (announced on genesis beacon A at height
/// 200) adds beacon D at [`ROTATED_BEACON_ADDRESS`], D's history is
/// `added_beacon_txs`, genesis beacons B and C are empty, and the sidecar
/// holds `sidecar`. Returns the result, the request rounds and the genesis
/// beacon addresses.
fn resolve_with_added_beacon_history(
    initial: InitialDocument,
    update_v2: &Update,
    added_beacon_txs: Vec<Transaction>,
    sidecar: Vec<Update>,
    id: &str,
    a_txid_seed: u8,
) -> (
    Result<ResolutionResult, Btcr2Error>,
    Vec<Vec<String>>,
    Vec<String>,
) {
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        a_txid_seed,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v2]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, added_beacon_txs),
    ]);
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, sidecar, None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, id);
    (result, rounds, addresses)
}

/// v2 (announced at height 200) adds beacon D; D's history announces a
/// DIFFERENT update that also targets version 2, at height 150. D is
/// scanned once v2 has applied, with `current_block_height` at 200, so the
/// conflicting announcement is never found: no tuple, no Confirm Duplicate
/// Update, no LATE_PUBLISHING. A key that controls a beacon from height H
/// cannot rewrite the history before H.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143).
#[test]
fn a_conflicting_announcement_below_the_current_height_is_not_found() {
    let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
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
    let tx_conflict = confirmed_signal_tx(
        conflicting_v2.json_document_hash(),
        150,
        1_699_999_900,
        0x71,
        ROTATED_BEACON_ADDRESS,
    );
    let (result, rounds, addresses) = resolve_with_added_beacon_history(
        initial,
        &update_v2,
        vec![tx_conflict],
        vec![update_v2.clone(), conflicting_v2],
        "test/conflict-below-height",
        0x70,
    );

    let result = result.expect("a conflicting announcement below the height is not found");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the applied v2's block"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon is scanned after v2 applies"
    );
}

/// v2 (announced at height 200) adds beacon D; D's history announces v4 at
/// height 150 while v3 is never announced. The v4 announcement sits below
/// the current block height when D is scanned, so it is never found and
/// the version gap raises no LATE_PUBLISHING.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143).
#[test]
fn a_version_gap_below_the_current_height_is_not_found() {
    let (initial, update_v2, _update_v3, update_v4) = chained_rotation_then_two_more();
    let tx_v4 = confirmed_signal_tx(
        update_v4.json_document_hash(),
        150,
        1_699_999_900,
        0x73,
        ROTATED_BEACON_ADDRESS,
    );
    let (result, rounds, addresses) = resolve_with_added_beacon_history(
        initial,
        &update_v2,
        vec![tx_v4],
        vec![update_v2.clone(), update_v4],
        "test/gap-below-height",
        0x72,
    );

    let result = result.expect("a version gap below the height is not found");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the applied v2's block"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon is scanned after v2 applies"
    );
}

/// v2 (announced at height 200) adds beacon D; D's history announces v3 at
/// height 150 and the sidecar does not hold v3. The announcement is below
/// the current block height when D is scanned, so it is never found and
/// the absent update raises no MISSING_UPDATE_DATA.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143, :164).
#[test]
fn an_unknown_hash_below_the_current_height_is_not_missing_update_data() {
    let (initial, update_v2, update_v3, _update_v4) = chained_rotation_then_two_more();
    let tx_v3 = confirmed_signal_tx(
        update_v3.json_document_hash(),
        150,
        1_699_999_900,
        0x75,
        ROTATED_BEACON_ADDRESS,
    );
    let (result, rounds, addresses) = resolve_with_added_beacon_history(
        initial,
        &update_v2,
        vec![tx_v3],
        vec![update_v2.clone()],
        "test/unknown-below-height",
        0x74,
    );

    let result = result.expect("an announcement below the height is not found");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the applied v2's block"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon is scanned after v2 applies"
    );
}

/// v2 (announced at height 200) adds beacon D; D's history announces v3 in
/// the same block, height 200. "Equal to or more than"
/// `current_block_height` keeps it, so v3 applies.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143).
#[test]
fn a_later_update_at_the_introducing_height_is_found_and_applied() {
    let (initial, update_v2, update_v3, _update_v4) = chained_rotation_then_two_more();
    let tx_v3 = confirmed_signal_tx(
        update_v3.json_document_hash(),
        200,
        1_700_000_000,
        0x77,
        ROTATED_BEACON_ADDRESS,
    );
    let (result, rounds, addresses) = resolve_with_added_beacon_history(
        initial,
        &update_v2,
        vec![tx_v3],
        vec![update_v2.clone(), update_v3],
        "test/later-at-height",
        0x76,
    );

    let result = result.expect("an announcement at the current block height is found");
    assert_eq!(u64::from(result.document_metadata.version_id), 3);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from v3's block"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon is scanned after v2 applies"
    );
}

/// v2 (announced at height 200) adds beacon D; D's history announces a
/// DIFFERENT update that also targets version 2, in the same block. The
/// announcement is at the current block height, so it is found, reaches
/// Confirm Duplicate Update, and raises LATE_PUBLISHING.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143) and Confirm Duplicate Update (resolve.md:227).
#[test]
fn a_conflicting_announcement_at_the_introducing_height_is_late_publishing() {
    let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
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
    let tx_conflict = confirmed_signal_tx(
        conflicting_v2.json_document_hash(),
        200,
        1_700_000_000,
        0x79,
        ROTATED_BEACON_ADDRESS,
    );
    let (result, rounds, addresses) = resolve_with_added_beacon_history(
        initial,
        &update_v2,
        vec![tx_conflict],
        vec![update_v2.clone(), conflicting_v2],
        "test/conflict-at-height",
        0x78,
    );

    let err = result.expect_err("a conflicting announcement at the height is found");
    assert!(
        err.code() == ErrorCode::LatePublishing,
        "expected LATE_PUBLISHING from Confirm Duplicate Update, got {err:?}"
    );
    assert_eq!(
        err.problem_details()["type"],
        "https://btcr2.dev/ns#LATE_PUBLISHING",
        "the conflicting announcement reports the late-publishing problem type"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon is scanned after v2 applies"
    );
}

/// The initial document plus two chained signed updates that each ADD a
/// beacon: v2 appends a Singleton beacon at [`ROTATED_BEACON_ADDRESS`] (it
/// equals the v2 of [`chained_rotation_then_two_more`]), v3 appends one at
/// [`SECOND_ROTATED_BEACON_ADDRESS`].
fn chained_rotation_then_second_rotation() -> (InitialDocument, Update, Update) {
    use crate::document::Document;

    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());

    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update_v2 = Document::from(initial.clone())
        .construct_signed_update(
            chain_beacon_rotation_patch(&did),
            v2,
            &vm_id,
            chain_secret_key(),
        )
        .expect("the rotation update constructs against the initial document");

    let mut after_v2 = initial.clone();
    after_v2
        .apply_update(&update_v2, &AnnouncingBlock::fixed())
        .expect("the rotation update applies to the initial document");

    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let update_v3 = Document::from(after_v2)
        .construct_signed_update(
            chain_beacon_addition_patch(&did, "secondRotatedBeacon", SECOND_ROTATED_BEACON_ADDRESS),
            v3,
            &vm_id,
            chain_secret_key(),
        )
        .expect("the second rotation constructs against the post-rotation document");

    (initial, update_v2, update_v3)
}

/// Chained introduction: v2 at height 200 (on genesis beacon A) adds beacon
/// D; v3 at height 300 (on D) adds beacon E; E's history announces a
/// DIFFERENT version-3 update at height 250. D is scanned with
/// `current_block_height` at 200 and E with it at 300, so the conflicting
/// v3 at 250 — above the first introducing height, below the second — is
/// never found: no LATE_PUBLISHING, and `confirmations` derive from v3's
/// block, not v2's.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143) and "Apply `update`" (resolve.md:244).
#[test]
fn a_signal_below_a_later_introducing_height_is_not_found() {
    let (initial, update_v2, v3_adds_e) = chained_rotation_then_second_rotation();
    let (_initial, rotation_v2, conflicting_v3, _update_v4) = chained_rotation_then_two_more();
    assert_eq!(
        rotation_v2.json_document_hash(),
        update_v2.json_document_hash(),
        "both builders share v2"
    );
    assert_eq!(
        conflicting_v3.target_version_id, v3_adds_e.target_version_id,
        "both updates target version 3"
    );
    assert_eq!(
        conflicting_v3.source_hash, v3_adds_e.source_hash,
        "both version-3 updates are built on the same post-v2 document"
    );
    assert_ne!(
        conflicting_v3.json_document_hash(),
        v3_adds_e.json_document_hash(),
        "the two version-3 updates are different updates"
    );
    let addresses = chain_beacon_addresses(&initial);
    assert!(
        !addresses.contains(&SECOND_ROTATED_BEACON_ADDRESS.to_string()),
        "beacon E is not a genesis beacon"
    );

    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0x7a,
        &addresses[0],
    );
    let tx_v3 = confirmed_signal_tx(
        v3_adds_e.json_document_hash(),
        300,
        1_700_000_100,
        0x7b,
        ROTATED_BEACON_ADDRESS,
    );
    let tx_conflict = confirmed_signal_tx(
        conflicting_v3.json_document_hash(),
        250,
        1_700_000_050,
        0x7c,
        SECOND_ROTATED_BEACON_ADDRESS,
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v2]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, vec![tx_v3]),
        (SECOND_ROTATED_BEACON_ADDRESS, vec![tx_conflict]),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, v3_adds_e, conflicting_v3], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/chained-introduction");

    let result = result.expect("the conflicting v3 on E sits below the height E was scanned at");
    assert_eq!(u64::from(result.document_metadata.version_id), 3);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 300 + 1,
        "confirmations derive from v3's block"
    );
    assert_eq!(
        rounds,
        vec![
            addresses,
            vec![ROTATED_BEACON_ADDRESS.to_string()],
            vec![SECOND_ROTATED_BEACON_ADDRESS.to_string()],
        ],
        "D is scanned after v2 applies and E after v3 applies"
    );
}

/// Genesis beacons A, B, C; v2 at height 200 on A adds D; v3 at height 100
/// on B; v4 at height 150 on D. The first scan (height 0) finds v2 and v3;
/// v2 applies, `current_block_height` becomes 200 and v3 is parked while D
/// is scanned. D is scanned once, at 200, so v4 at 150 is never found. The
/// parked v3 came from the earlier scan and is not re-filtered: it applies
/// and lowers `current_block_height` to 100. D is in `scanned_beacons`, so
/// it is not scanned again at the lower height.
///
/// Spec: did-btcr2/src/operations/resolve.md state (resolve.md:34), "Find
/// Beacon Signals" (resolve.md:138, :143) and "Apply `update`"
/// (resolve.md:244).
#[test]
fn a_parked_update_below_the_introducing_height_still_applies() {
    let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0x7d,
        &addresses[0],
    );
    let tx_v3 = confirmed_signal_tx(
        update_v3.json_document_hash(),
        100,
        1_700_000_100,
        0x7e,
        &addresses[1],
    );
    let tx_v4 = confirmed_signal_tx(
        update_v4.json_document_hash(),
        150,
        1_700_000_200,
        0x7f,
        ROTATED_BEACON_ADDRESS,
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v2]),
        (addresses[1].as_str(), vec![tx_v3]),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, vec![tx_v4]),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/parked-below-height");

    let result = result.expect("the parked v3 applies; v4 on D is never found");
    assert_eq!(u64::from(result.document_metadata.version_id), 3);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 100 + 1,
        "confirmations derive from v3's block"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "D is scanned once, after v2 applies"
    );
}

/// Find Beacon Signals drops a transaction whose block height is below
/// `current_block_height`, keeps one at that height, and reads whatever
/// the height currently is. A transaction that is not found raises
/// nothing.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:143, :148).
#[test]
fn find_next_signals_skips_transactions_below_the_current_block_height() {
    let (_initial, update_v2, update_v3, _update_v4) = chained_rotation_then_two_more();
    let (_did, initial) = chain_initial_document();
    let addresses = chain_beacon_addresses(&initial);
    let mut resolver =
        after_first_round(Resolver::new(initial, test_options()).expect("the options are valid"));
    let histories = || {
        HashMap::from([(
            addresses[0].clone(),
            vec![
                confirmed_signal_tx(
                    update_v2.json_document_hash(),
                    199,
                    1_700_000_000,
                    0x60,
                    &addresses[0],
                ),
                confirmed_signal_tx(
                    update_v3.json_document_hash(),
                    200,
                    1_700_000_100,
                    0x61,
                    &addresses[0],
                ),
            ],
        )])
    };

    resolver.current_block_height = None;
    let signals = resolver
        .find_next_signals(histories())
        .expect("no height: every confirmed transaction is found");
    assert_eq!(signals.len(), 2, "height 0 finds both transactions");

    resolver.current_block_height = Some(200);
    let signals = resolver
        .find_next_signals(histories())
        .expect("height 200: the transaction at 200 is found");
    assert_eq!(signals.len(), 1, "only the transaction at 200 is found");
    assert_eq!(signals[0].block_height, 200);
    assert_eq!(signals[0].signal_bytes, update_v3.json_document_hash());

    resolver.current_block_height = Some(300);
    let signals = resolver
        .find_next_signals(histories())
        .expect("height 300: nothing is found, nothing is raised");
    assert!(signals.is_empty(), "both transactions are below 300");
}

/// The sidecar lookup table is keyed by each sidecar update's recomputed
/// JSON Document Hash, so an update that does not hash to the signal bytes
/// is never matched to the signal. Here the sidecar holds a version-2
/// update with the same sourceHash and targetVersionId as the announced
/// one — only its hash differs — and the announcement resolves to
/// MISSING_UPDATE_DATA naming the signal bytes, rather than applying the
/// wrong update. The matching update resolves as usual.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (resolve.md:162-166), sidecar arm.
#[test]
fn a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data() {
    let (initial, update1, _update2) = chained_two_updates();
    let (_initial, other_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
    assert_ne!(
        other_v2.json_document_hash(),
        update1.json_document_hash(),
        "different updates"
    );
    assert_eq!(
        other_v2.source_hash, update1.source_hash,
        "both updates are built on the initial document"
    );
    assert_eq!(
        other_v2.target_version_id, update1.target_version_id,
        "both updates target version 2"
    );
    let addresses = chain_beacon_addresses(&initial);
    let options = || ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![update1.clone()], None, None)),
        ..test_options()
    };

    let fixture = capture_fixture(vec![
        (
            addresses[0].as_str(),
            vec![confirmed_signal_tx(
                other_v2.json_document_hash(),
                200,
                1_700_000_000,
                0x64,
                &addresses[0],
            )],
        ),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);
    let resolver = Resolver::new(initial.clone(), options()).expect("the options are valid");
    let (result, _rounds) = drive_capture_rounds(resolver, &fixture, "test/foreign-hash");
    match result.expect_err("no sidecar update hashes to the signal bytes") {
        e if e.code() == ErrorCode::MissingUpdateData => {
            assert_eq!(
                e.detail(),
                format!(
                    "update_hash={}",
                    hex::encode(other_v2.json_document_hash().as_bytes())
                ),
                "the error names the signal bytes"
            );
        }
        other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
    }

    let fixture = capture_fixture(vec![
        (
            addresses[0].as_str(),
            vec![confirmed_signal_tx(
                update1.json_document_hash(),
                200,
                1_700_000_000,
                0x65,
                &addresses[0],
            )],
        ),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
    ]);
    let resolver = Resolver::new(initial, options()).expect("the options are valid");
    let (result, _rounds) = drive_capture_rounds(resolver, &fixture, "test/matching-hash");
    let result = result.expect("the matching update is found and applied");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
}

/// The beacon v2 adds has no history. Its round is empty, but the tuples
/// parked while it was fetched (v3, v4) are still waiting and must still
/// apply: an empty round ends the walk only when nothing is parked.
#[test]
fn parked_signals_still_apply_when_the_rotated_in_beacon_has_no_history() {
    let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xb2,
        &addresses[0],
    );
    let tx_v3 = confirmed_signal_tx(
        update_v3.json_document_hash(),
        300,
        1_700_000_100,
        0xb3,
        &addresses[1],
    );
    let tx_v4 = confirmed_signal_tx(
        update_v4.json_document_hash(),
        400,
        1_700_000_200,
        0xb4,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v2, tx_v4]),
        (addresses[1].as_str(), vec![tx_v3]),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/parked");

    let result = result.expect("the parked tuples apply after the empty round");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        4,
        "v3 and v4 were parked behind the added beacon's round and must still apply"
    );
    assert_eq!(
        rounds.len(),
        2,
        "the genesis round, then the added beacon's (empty) round: {rounds:?}"
    );
    assert_eq!(
        rounds[1],
        vec![ROTATED_BEACON_ADDRESS.to_string()],
        "round 2 asks only for the beacon v2 introduced"
    );
}

/// The interleaved history under a `versionTime` bound. The parked v4 is
/// judged against the bound on the merged pool, through the block-
/// mediantime request path: the merged batch asks for the one block it
/// does not hold yet (v3's), v3's mediantime is within the bound and v4's
/// is not, so the walk resolves version 3.
#[test]
fn interleaved_history_under_a_version_time_bound_requests_the_parked_tuples_blocks() {
    let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let t0: i64 = 1_700_000_000;
    let block_aa = "aa".repeat(32);
    let block_bb = "bb".repeat(32);
    let block_cc = "cc".repeat(32);
    let tx_v2 = confirmed_signal_tx_in_block(
        update_v2.json_document_hash(),
        200,
        t0,
        &block_aa,
        0xc2,
        &addresses[0],
    );
    let tx_v3 = confirmed_signal_tx_in_block(
        update_v3.json_document_hash(),
        300,
        t0 + 100,
        &block_bb,
        0xc3,
        ROTATED_BEACON_ADDRESS,
    );
    let tx_v4 = confirmed_signal_tx_in_block(
        update_v4.json_document_hash(),
        400,
        t0 + 200,
        &block_cc,
        0xc4,
        &addresses[0],
    );
    let mut fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v4, tx_v2]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, vec![tx_v3]),
    ]);
    for (hash, mediantime) in [
        (&block_aa, t0),
        (&block_bb, t0 + 100),
        (&block_cc, t0 + 200),
    ] {
        fixture.blocks.insert(
            hash.clone(),
            serde_json::json!({ "id": hash, "mediantime": mediantime }),
        );
    }

    let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(t0 + 150)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) =
        drive_capture_rounds(resolver, &fixture, "test/interleaved-version-time");

    let result = result.expect("the bound resolves the document in effect at versionTime");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        3,
        "v4's block mediantime is after the bound; v3's is within it"
    );
    assert_eq!(rounds.len(), 4, "rounds: {rounds:?}");
    assert_eq!(rounds[0], addresses, "round 1 asks for the genesis beacons");
    let mut first_blocks = rounds[1].clone();
    first_blocks.sort();
    assert_eq!(
        first_blocks,
        vec![format!("block/{block_aa}"), format!("block/{block_cc}")],
        "the genesis batch asks for the blocks of both tuples above the current version"
    );
    assert_eq!(
        rounds[2],
        vec![ROTATED_BEACON_ADDRESS.to_string()],
        "the added beacon is scanned after v2 applies, with v4 parked"
    );
    assert_eq!(
        rounds[3],
        vec![format!("block/{block_bb}")],
        "the merged pool asks only for the block it does not hold yet (v3's)"
    );
}

/// v3 exists nowhere: not on the genesis beacons and not on the beacon v2
/// added. The added beacon is scanned BEFORE the gap is judged, and the
/// gap is then real, so LATE_PUBLISHING is still raised.
#[test]
fn a_genuine_version_gap_still_raises_late_publishing_after_a_rotation() {
    let (initial, update_v2, _update_v3, update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xd5,
        &addresses[0],
    );
    let tx_v4 = confirmed_signal_tx(
        update_v4.json_document_hash(),
        400,
        1_700_000_200,
        0xd6,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v2, tx_v4]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2, update_v4], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/version-gap");

    let err = result.expect_err("version 3 was never announced anywhere");
    let e = &err;
    assert_eq!(e.code(), ErrorCode::LatePublishing, "{e:?}");
    assert_eq!(
        e.code().type_uri(),
        "https://btcr2.dev/ns#LATE_PUBLISHING",
        "the version gap reports the late-publishing problem type at the resolution boundary"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the added beacon was scanned before the gap was judged"
    );
}
