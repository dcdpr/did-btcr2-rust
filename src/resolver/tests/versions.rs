//! The version a resolution ends at: `versionId`, `versionTime`, late publishing,
//! and histories that lack the version or an update.

use super::*;

/// A resolution whose `versionTime` falls mid-batch returns the version
/// in EFFECT at that time, not the batch's final version. Two chained
/// updates arrive (v2 in block `aa`, v3 in block `bb`) with `mediantime(aa)
/// < versionTime < mediantime(bb)`; the resolved document is v2, NOT v3.
/// The per-tuple versionTime check on every tuple above the current
/// version aborts before applying v3.
///
/// The header timestamps are set the OTHER way round — `aa` after
/// versionTime, `bb` before it — so a comparison against the header time
/// would return v3 (or v1). Only the mediantime rule yields v2.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
/// and footnote 5 (the tuple's block `mediantime` is after `versionTime`).
#[test]
fn version_time_mid_batch_returns_the_version_in_effect() {
    let (initial, update1, update2) = chained_two_updates();
    let version_time = 1_700_000_100i64;

    let tx_v2 = confirmed_signal_tx_in_block(
        update1.json_document_hash(),
        100,
        version_time + 500,
        &"aa".repeat(32),
        0xa1,
        &chain_first_beacon(&initial),
    );
    let tx_v3 = confirmed_signal_tx_in_block(
        update2.json_document_hash(),
        200,
        version_time - 500,
        &"bb".repeat(32),
        0xa2,
        &chain_first_beacon(&initial),
    );
    let mediantimes = HashMap::from([
        (block_hash_of(0xaa), ts(version_time - 100)),
        (block_hash_of(0xbb), ts(version_time + 100)),
    ]);

    let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(version_time)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, requested) = try_drive_serving_blocks(resolver, vec![tx_v2, tx_v3], &mediantimes);
    let result = result.expect("the walk resolves");

    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "mid-batch versionTime must resolve to the in-effect version (v2) by mediantime, not v3"
    );
    let mut requested = requested;
    requested.sort();
    assert_eq!(
        requested,
        vec![block_hash_of(0xaa), block_hash_of(0xbb)],
        "a versionTime bound asks for every applicable signal's block, once"
    );
}

/// An update whose block `mediantime` EQUALS `versionTime` applies: the
/// comparison has no tolerance and equal is not "after".
#[test]
fn version_time_equal_to_the_mediantime_applies_the_update() {
    let (initial, update1, _update2) = chained_two_updates();
    let version_time = 1_700_000_100i64;
    let tx = confirmed_signal_tx_in_block(
        update1.json_document_hash(),
        100,
        version_time + 3600,
        &"aa".repeat(32),
        0xa3,
        &chain_first_beacon(&initial),
    );
    let mediantimes = HashMap::from([(block_hash_of(0xaa), ts(version_time))]);

    let sidecar = SidecarData::new(None, vec![update1], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(version_time)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, _) = try_drive_serving_blocks(resolver, vec![tx], &mediantimes);
    assert_eq!(
        u64::from(
            result
                .expect("the walk resolves")
                .document_metadata
                .version_id
        ),
        2,
        "a mediantime equal to versionTime is not after it: the update applies"
    );
}

/// "More recent" is judged on the second and on a fraction the caller
/// supplies: the second of `versionTime` itself is not later, the next
/// second is, and so is any later moment of the same second.
///
/// Spec: did-btcr2/src/operations/resolve.md:197-201, "Process Next Update"
/// step 6, and did-btcr2/src/data-structures.md:345.
#[test]
fn version_time_compares_with_the_second_and_its_fraction() {
    let (initial, update1, _update2) = chained_two_updates();
    let bound = 1_700_000_100i64;
    for (secs, nanos, expected_version) in [
        (bound - 1, 0, 2),
        (bound - 1, 999_999_999, 2),
        (bound, 0, 2),
        (bound, 1, 1),
        (bound, 500_000_000, 1),
        (bound + 1, 0, 1),
    ] {
        let tx = confirmed_signal_tx_in_block(
            update1.json_document_hash(),
            100,
            bound,
            &"aa".repeat(32),
            0xa4,
            &chain_first_beacon(&initial),
        );
        let mediantime = DateTime::from_timestamp(secs, nanos).expect("in range");
        let mediantimes = HashMap::from([(block_hash_of(0xaa), mediantime)]);
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update1.clone()], None, None)),
            version_time: Some(version_time_at(bound)),
            ..test_options()
        };
        let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        let (result, _) = try_drive_serving_blocks(resolver, vec![tx], &mediantimes);
        assert_eq!(
            u64::from(
                result
                    .expect("the walk resolves")
                    .document_metadata
                    .version_id
            ),
            expected_version,
            "mediantime {secs}.{nanos:09} against versionTime {bound}"
        );
    }
}

/// Under a `versionTime` bound the block is required even when no proof
/// carries `expires`: withholding it is the typed driver error, not an
/// apply that skipped the bound and not a silent stop.
#[test]
fn version_time_bound_requires_the_block_mediantime() {
    let (initial, update1, _update2) = chained_two_updates();
    let tx = confirmed_signal_tx_in_block(
        update1.json_document_hash(),
        100,
        1_700_000_000,
        &"aa".repeat(32),
        0xa4,
        &chain_first_beacon(&initial),
    );
    let sidecar = SidecarData::new(None, vec![update1], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(1_700_000_100)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    let transactions = history_under_first_request(&requests, vec![tx]);
    let ResolverState::BlockRequests(next, requests) = next
        .process_responses(transactions)
        .resolve()
        .expect("a versionTime bound asks for the block")
    else {
        panic!("expected BlockRequests under a versionTime bound");
    };
    assert_eq!(requests.len(), 1);

    let err = next
        .process_block_times(HashMap::new())
        .resolve()
        .expect_err("a withheld mediantime must not apply the update");
    assert!(
        matches!(err.driver_error(), Some(DriverError::MissingBlockMediantime { block_hash }) if *block_hash == block_hash_of(0xaa)),
        "got {err:?}"
    );
}

/// Ordering fold-in: a DUPLICATE announcement of v2 in a block whose
/// mediantime is AFTER versionTime, processed under the ascending
/// (target_version_id, block_height, txid in display byte order, beacon
/// address) sort BEFORE the UNIQUE v3 in a block whose mediantime is
/// BEFORE versionTime, must NOT abort the loop. v3 IS
/// still applied. This pins that the versionTime cutoff never fires on a
/// duplicate tuple (`targetVersionId <= current_version_id`), only on a
/// tuple above the current version — a naive per-every-tuple check would
/// abort at the late duplicate and wrongly return v2.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6,
/// footnote 4.
#[test]
fn version_time_cutoff_ignores_duplicate_tuples() {
    let (initial, update1, update2) = chained_two_updates();
    let version_time = 1_700_000_100i64;

    // v2 unique @ height 100, block aa (mediantime < T) -> applied first.
    let tx_v2 = confirmed_signal_tx_in_block(
        update1.json_document_hash(),
        100,
        1_700_000_000,
        &"aa".repeat(32),
        0xb1,
        &chain_first_beacon(&initial),
    );
    // v2 DUPLICATE @ height 200, block bb (mediantime > T) -> processed
    // before v3 under the (tvid, height) sort, must NOT abort the loop.
    let tx_v2_dup = confirmed_signal_tx_in_block(
        update1.json_document_hash(),
        200,
        1_700_000_999,
        &"bb".repeat(32),
        0xb2,
        &chain_first_beacon(&initial),
    );
    // v3 unique @ height 300, block cc (mediantime < T) -> must still apply.
    let tx_v3 = confirmed_signal_tx_in_block(
        update2.json_document_hash(),
        300,
        1_700_000_050,
        &"cc".repeat(32),
        0xb3,
        &chain_first_beacon(&initial),
    );
    let mediantimes = HashMap::from([
        (block_hash_of(0xaa), ts(version_time - 100)),
        (block_hash_of(0xbb), ts(version_time + 900)),
        (block_hash_of(0xcc), ts(version_time - 50)),
    ]);

    let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(version_time)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, _) =
        try_drive_serving_blocks(resolver, vec![tx_v2, tx_v2_dup, tx_v3], &mediantimes);

    assert_eq!(
        u64::from(
            result
                .expect("the walk resolves")
                .document_metadata
                .version_id
        ),
        3,
        "a late-mediantime duplicate must not suppress the later within-versionTime unique v3"
    );
}

/// The versionTime bound gates ANY tuple whose targetVersionId is more
/// than current_version_id, not only the next version. Genesis (v1) plus
/// a lone v3 announcement — no v2 anywhere — with `versionTime` before
/// v3's block mediantime resolves v1: the walk stops at the bound before
/// the version-gap check, so the missing v2 is never a LATE_PUBLISHING.
/// A gate confined to the `== current + 1` apply branch would fall
/// through to the gap check and raise LATE_PUBLISHING instead.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
/// (the bullet `targetVersionId` more than `current_version_id`),
/// evaluated before step 7.
/// Since did-btcr2#391, step 6 copies the state into `requested_state`
/// and step 7 still runs, so the spec raises LATE_PUBLISHING for this
/// history; the test pins the stop the resolver still takes.
#[test]
fn version_time_bound_gates_a_tuple_beyond_the_next_version() {
    let (initial, _update1, update2) = chained_two_updates();
    let mediantime_cc = 1_700_000_100i64;

    // v3 @ height 300, block cc (mediantime > T); v2 is announced nowhere.
    let tx_v3 = confirmed_signal_tx_in_block(
        update2.json_document_hash(),
        300,
        1_700_000_050,
        &"cc".repeat(32),
        0xc3,
        &chain_first_beacon(&initial),
    );
    let mediantimes = HashMap::from([(block_hash_of(0xcc), ts(mediantime_cc))]);

    let sidecar = SidecarData::new(None, vec![update2.clone()], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(mediantime_cc - 50)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, requested) = try_drive_serving_blocks(resolver, vec![tx_v3], &mediantimes);

    let result = result.expect("a skipped version announced after versionTime resolves v1");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        1,
        "the document in effect at versionTime is the genesis document"
    );
    assert!(
        requested.contains(&block_hash_of(0xcc)),
        "the bound is evaluated against the tuple's own block mediantime, got {requested:?}"
    );
}

/// Control for the test above: the same lone v3 announcement with
/// `versionTime` AFTER its block mediantime passes the step-6 gate and
/// reaches the version-gap check, which raises LATE_PUBLISHING because
/// v2 was never announced.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
/// (no condition holds) then step 7, "Check update.targetVersionId".
#[test]
fn version_time_after_a_skipped_version_is_late_publishing() {
    let (initial, _update1, update2) = chained_two_updates();
    let mediantime_cc = 1_700_000_100i64;

    let tx_v3 = confirmed_signal_tx_in_block(
        update2.json_document_hash(),
        300,
        1_700_000_050,
        &"cc".repeat(32),
        0xc3,
        &chain_first_beacon(&initial),
    );
    let mediantimes = HashMap::from([(block_hash_of(0xcc), ts(mediantime_cc))]);

    let sidecar = SidecarData::new(None, vec![update2.clone()], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_time: Some(version_time_at(mediantime_cc + 50)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, _) = try_drive_serving_blocks(resolver, vec![tx_v3], &mediantimes);

    let err = result.expect_err("a version gap within versionTime is late publishing");
    let e = &err;
    assert_eq!(e.code(), ErrorCode::LatePublishing, "{e:?}");
    assert_eq!(
        e.code().type_uri(),
        "https://btcr2.dev/ns#LATE_PUBLISHING",
        "the version gap reports the late-publishing problem type at the resolution boundary"
    );
}

/// A `targetVersionId` of 10^19 is a JSON integer above 2^63 - 1 that a double
/// holds exactly, so the update reads and its version is a gap like any other:
/// LATE_PUBLISHING. 2^64 is no version this crate can hold, so an update
/// announced with it is still INVALID_DID_UPDATE.
///
/// Spec: did-btcr2/src/operations/resolve.md "Check update.targetVersionId".
#[test]
fn a_target_version_id_above_the_signed_range_is_a_version_gap() {
    let resolve_announcing = |target_version_id: &str| {
        let (initial, update1, _update2) = chained_two_updates();
        let mut json = update1.as_ref().clone();
        json["targetVersionId"] = serde_json::from_str(target_version_id).expect("a JSON number");
        let tx = confirmed_signal_tx_in_block(
            crate::jcs::hash(&json).expect("the update hashes"),
            300,
            1_700_000_050,
            &"cc".repeat(32),
            0xc3,
            &chain_first_beacon(&initial),
        );
        let mediantimes = HashMap::from([(block_hash_of(0xcc), ts(1_700_000_100))]);
        let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": [json] }))
            .expect("an entry does not refuse the sidecar");
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, _) = try_drive_serving_blocks(resolver, vec![tx], &mediantimes);
        result.expect_err(target_version_id)
    };

    let gap = resolve_announcing("10000000000000000000");
    assert_eq!(gap.code(), ErrorCode::LatePublishing, "{gap:?}");
    assert_eq!(
        gap.detail(),
        "found targetVersionId 10000000000000000000 while the current versionId is 1"
    );
    assert_eq!(
        gap.problem_details()["type"],
        "https://btcr2.dev/ns#LATE_PUBLISHING"
    );

    let unreadable = resolve_announcing("18446744073709551616");
    assert_eq!(
        unreadable.code(),
        ErrorCode::InvalidDidUpdate,
        "{unreadable:?}"
    );
    assert!(
        unreadable
            .rendered_detail()
            .ends_with("object key `targetVersionId` was expected to be type `unsigned integer`"),
        "{}",
        unreadable.rendered_detail()
    );
}

/// A skipped version and a conflicting duplicate are the same spec
/// failure: both arms report `LATE_PUBLISHING`, so a caller matching the
/// code cannot miss either. The skipped-version detail names the
/// `targetVersionId` found and the current `versionId`.
#[test]
fn a_skipped_version_and_a_conflicting_duplicate_share_the_late_publishing_code() {
    let (initial, update1, update2) = chained_two_updates();
    let mediantime_cc = 1_700_000_100i64;

    // v3 announced alone: v2 is announced nowhere.
    let tx_v3 = confirmed_signal_tx_in_block(
        update2.json_document_hash(),
        300,
        1_700_000_050,
        &"cc".repeat(32),
        0xc3,
        &chain_first_beacon(&initial),
    );
    let mediantimes = HashMap::from([(block_hash_of(0xcc), ts(mediantime_cc))]);
    let sidecar = SidecarData::new(None, vec![update2.clone()], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, _) = try_drive_serving_blocks(resolver, vec![tx_v3], &mediantimes);
    let err = result.expect_err("a skipped version is late publishing");
    let gap = &err;
    assert_eq!(gap.code(), ErrorCode::LatePublishing, "{gap:?}");
    assert_eq!(
        gap.detail(),
        "found targetVersionId 3 while the current versionId is 1"
    );

    // The duplicate arm: v2 again, against a history whose v2 hash
    // differs from this update's.
    assert_eq!(u64::from(update1.target_version_id), 2);
    let duplicate = AnnouncedUpdate::from(update1)
        .confirm_duplicate(&[Sha256Hash::from([0xab; 32])])
        .expect_err("a conflicting duplicate is late publishing");
    assert_eq!(duplicate.code(), gap.code(), "{duplicate:?} vs {gap:?}");
    assert_eq!(
        duplicate.problem_details()["type"],
        gap.problem_details()["type"]
    );
    assert_eq!(
        gap.problem_details()["type"],
        "https://btcr2.dev/ns#LATE_PUBLISHING"
    );
}

/// With neither `versionId` nor `versionTime` requested there is no time
/// cutoff at all: an update confirmed in a block whose header timestamp is
/// ahead of this resolver's clock (Bitcoin consensus allows up to two
/// hours) is still applied. A resolver that silently bounded the walk at
/// "now" would return version 1 here and a different answer minutes later.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
/// (the cutoff applies only "if `resolutionOptions.versionTime` is
/// provided").
#[test]
fn no_version_bound_applies_a_block_timestamped_in_the_future() {
    let (initial, update1, _update2) = chained_two_updates();
    let ninety_minutes_ahead = (Utc::now() + chrono::Duration::minutes(90)).timestamp();
    let tx = confirmed_signal_tx(
        update1.json_document_hash(),
        100,
        ninety_minutes_ahead,
        0xb4,
        &chain_first_beacon(&initial),
    );

    let sidecar = SidecarData::new(None, vec![update1], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        version_id: None,
        version_time: None,
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    assert!(
        matches!(resolver.target_condition, TargetCondition::Latest),
        "no versionId and no versionTime is the unbounded walk"
    );
    let result = drive_to_resolved(resolver, vec![tx]);

    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "an update in a block timestamped ahead of the resolver's clock must still apply"
    );
}

/// A `versionId` the history never reaches is `NOT_FOUND`, not a silently
/// earlier document: on a three-version chain, `versionId: 5` fails once
/// every beacon has been scanned, while `versionId: 3` (the last version)
/// and `versionId: 2` (mid-walk) resolve.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" steps
/// 1 and 3 (raise `NOT_FOUND` if `updates` is empty and `versionId` is
/// provided).
#[test]
fn version_id_beyond_the_history_is_not_found() {
    let (initial, update1, update2) = chained_two_updates();
    let make = |version_id: u64| {
        let tx_v2 = confirmed_signal_tx(
            update1.json_document_hash(),
            100,
            1_700_000_000,
            0xe5,
            &chain_first_beacon(&initial),
        );
        let tx_v3 = confirmed_signal_tx(
            update2.json_document_hash(),
            200,
            1_700_000_100,
            0xe6,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![update1.clone(), update2.clone()], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_id: Some(requested_version(version_id)),
            ..test_options()
        };
        let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        try_drive_to_resolved(resolver, vec![tx_v2, tx_v3])
    };

    for reachable in [2u64, 3] {
        let result = make(reachable).expect("a version the history reaches resolves");
        assert_eq!(result.document_metadata.version_id.get(), reachable);
    }

    let err = make(5).expect_err("a version the history never reaches is NOT_FOUND");
    let spec = &err;
    assert_eq!(spec.code(), ErrorCode::NotFound, "{spec:?}");
    let detail = spec.detail();
    assert!(
        detail.contains("versionId 5") && detail.contains("version 3"),
        "the detail names the requested and the reached version: {detail}"
    );
    assert_eq!(
        spec.problem_details()["type"],
        "https://www.w3.org/ns/did#NOT_FOUND"
    );
}

/// On a DID deactivated at version 2, `versionId: 2` resolves the
/// deactivated document (step 1 runs before step 2) and `versionId: 3` is
/// `NOT_FOUND` — the deactivation is terminal, so that version never
/// exists and the walk says so instead of returning version 2.
#[test]
fn version_id_past_a_deactivation_is_not_found() {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let deactivate = Document::from(initial.clone())
        .deactivate(
            &vm_id,
            chain_secret_key(),
            NonZeroU64::new(2).expect("2 is non-zero"),
        )
        .expect("the deactivation constructs against the initial document");

    let make = |version_id: u64| {
        let tx = confirmed_signal_tx(
            deactivate.json_document_hash(),
            100,
            1_700_000_000,
            0xe7,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![deactivate.clone()], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_id: Some(requested_version(version_id)),
            ..test_options()
        };
        let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        try_drive_to_resolved(resolver, vec![tx])
    };

    let at_two = make(2).expect("the version the deactivation produced resolves");
    assert_eq!(at_two.document_metadata.version_id.get(), 2);
    assert!(
        at_two.document_metadata.deactivated,
        "versionId 2 is the deactivated document itself"
    );

    let err = make(3).expect_err("no version follows a deactivation");
    match &err {
        e if e.code() == ErrorCode::NotFound => {
            let detail = e.detail();
            assert!(
                detail.contains("versionId 3") && detail.contains("deactivated"),
                "the detail says the history ended deactivated: {detail}"
            )
        }
        other => panic!("expected NotFound, got {other:?}"),
    }

    // And with no versionId the deactivated document resolves as before.
    let latest = {
        let tx = confirmed_signal_tx(
            deactivate.json_document_hash(),
            100,
            1_700_000_000,
            0xe8,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![deactivate.clone()], None, None);
        let resolver = Resolver::new(
            initial,
            ResolutionOptions {
                sidecar_data: Some(sidecar),
                ..test_options()
            },
        )
        .expect("the options are valid");
        drive_to_resolved(resolver, vec![tx])
    };
    assert!(latest.document_metadata.deactivated);
    assert_eq!(latest.document_metadata.version_id.get(), 2);
}

/// A sourceHash that does not match the contemporary document is
/// INVALID_DID_UPDATE (resolve.md "Apply update" step 1), not
/// LATE_PUBLISHING. The update's proof verifies and its targetHash is
/// correct for the initial document, so the sourceHash check is the ONLY
/// thing that can reject it: with the check removed, this update applies
/// and the resolver reaches version 2.
#[test]
fn source_hash_mismatch_raises_invalid_did_update() {
    let (did, initial) = chain_initial_document();
    let document = Document::from(initial.clone());
    let vm_id = format!("{}#initialKey", did.encode());
    let patch = chain_benign_patch(2);
    let v2 = NonZeroU64::new(2).expect("2 is non-zero");

    // Real targetHash for this patch over the initial document; the
    // sourceHash is deliberately not the initial document's hash.
    let (_, _, target_hash) = document
        .construct_unsigned_update(&patch, v2)
        .expect("v2 update constructs against the initial document");
    let wrong_source_hash = Sha256Hash::from([0xab; 32]);
    assert_ne!(
        wrong_source_hash,
        initial.hash().unwrap(),
        "the deliberately wrong sourceHash must differ from the initial document hash"
    );
    let unsigned = UnsecuredUpdate::construct(&patch, wrong_source_hash, target_hash, v2);
    let update = crate::test_signing::sign_unsigned_update_for_test(
        &unsigned,
        &did,
        &vm_id,
        &chain_secret_key(),
        None,
        None,
    );

    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        100,
        1_700_000_000,
        0xd1,
        &chain_first_beacon(&initial),
    );
    let sidecar = SidecarData::new(None, vec![update], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        chain_tip_height: Some(300),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let err = try_drive_to_resolved(resolver, vec![tx])
        .expect_err("a sourceHash mismatch must reject the update");
    match err {
        e if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("sourceHash"),
                "unexpected rejection message: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// `DocumentMetadata.deactivated` is sourced from
/// `contemporary_doc.fields.deactivated`. An initial document carries
/// `false`; flipping the field surfaces `true` in the metadata.
///
/// Spec: did-btcr2/src/operations/resolve.md:58 (deactivated REQUIRED in metadata).
#[test]
fn metadata_deactivated_follows_the_document() {
    // Un-deactivated initial document → metadata.deactivated == false.
    let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let result = resolve_with_no_signals(resolver);
    assert!(!result.document_metadata.deactivated);

    // A deactivated contemporary document → metadata.deactivated == true.
    let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    resolver.doc_mut().fields.deactivated = true;
    assert!(resolver.terminal_state().document_metadata.deactivated);
}

/// The Init round requests each singleton beacon's history at
/// `/address/{a}/txs` and records the same `a` as a round address, in
/// document order. The driver keys each answer by the address segment of
/// the request it answered, and a key outside the round's addresses is
/// `UnrequestedBeaconHistory`, so the two must be one string: answering
/// every request under the key its own path names is accepted.
#[test]
fn singleton_history_request_and_round_address_are_one_string() {
    let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let declared: Vec<String> = resolver
        .doc()
        .fields
        .service
        .iter()
        .map(|beacon| beacon.address().to_string())
        .collect();
    assert_eq!(declared.len(), 3, "the fixture declares three beacons");

    let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    let requested: Vec<String> = requests[&BeaconType::Singleton]
        .iter()
        .map(|req| address_from_txs_uri(req.uri()).to_string())
        .collect();
    assert_eq!(
        requested, declared,
        "one request per beacon, in document order"
    );
    assert_eq!(
        next.round_addresses, requested,
        "the round's addresses are the requested ones"
    );

    let histories: HashMap<String, Vec<Transaction>> = requested
        .into_iter()
        .map(|address| (address, Vec::new()))
        .collect();
    match next.process_responses(histories).resolve() {
        Ok(ResolverState::Resolved(result)) => {
            assert_eq!(result.document_metadata.version_id, NonZeroU64::MIN);
        }
        other => panic!("histories keyed by the request paths must be accepted: {other:?}"),
    }
}

/// once the contemporary document is deactivated, no further beacon
/// signal mutates the document. The terminal state reflects
/// `deactivated: true`.
///
/// Spec: did-btcr2/src/operations/resolve.md §"Process Next Update" steps 2
/// and 3 (resolve.md:190-194: drop the updates past the deactivated
/// version, then resolve `current_document` once `updates` is empty) and
/// did-btcr2/src/operations/deactivate.md:8.
#[test]
fn deactivated_document_short_circuits_the_walk() {
    // A resolver whose document is already deactivated still scans its
    // beacons first (Find Beacon Signals precedes Process Next Update).
    // Driven with one scan round of empty histories, it resolves after
    // that round and preserves version_id == 1 (no further update is
    // applied past the short-circuit point).
    let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    resolver.doc_mut().fields.deactivated = true;
    let version_before = resolver.current_version_id;

    let result = resolve_with_no_signals(resolver);
    assert!(result.document_metadata.deactivated);
    assert_eq!(
        result.document_metadata.version_id, version_before,
        "no update may be applied once deactivated (short-circuit)"
    );
}

/// a beacon signal whose `signal_bytes` is NOT present in
/// `update_lookup_table` raises `ErrorCode::MissingUpdateData`
/// directly — not a sidecar-not-found sentinel and not a panic.
///
/// Spec: did-btcr2/src/errors.md:51-53 (MISSING_UPDATE_DATA: data needed to
/// find what a Beacon Signal announces is in neither the Sidecar Data nor CAS).
#[test]
fn unknown_signal_hash_raises_missing_update_data() {
    // Empty sidecar (the missing-update fixture has zero updates) → empty
    // lookup table.
    let raw = include_str!("../../../fixtures/spec-form/sidecar-missing-update.json");
    let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
    let sidecar = SidecarData::from_json_value(value).expect("sidecar deserializes");
    assert!(sidecar.update_lookup_table.is_empty());

    let mut resolver = resolver_with(sidecar, TEST_CHAIN_TIP);

    // Synthesize a beacon signal whose hash is absent from the (empty) table.
    let missing_hash = Sha256Hash::from([7u8; 32]);
    let signal = NextSignal {
        beacon_type: BeaconType::Singleton,
        beacon_address: first_beacon_address(&resolver),
        signal_bytes: missing_hash,
        block_time: Utc::now(),
        block_height: 42,
        block_hash: zero_block_hash(),
        txid: Txid::all_zeros(),
    };

    let pass = Pass {
        signals: vec![signal],
        answers: HashMap::new(),
        asked: HashSet::new(),
    };
    let err = resolver
        .process_beacon_signals(&pass, true)
        .expect_err("missing update must error");

    match err {
        e if e.code() == ErrorCode::MissingUpdateData => {
            assert_eq!(
                e.detail(),
                format!("update_hash={}", hex::encode(missing_hash.as_bytes())),
                "error carries the missed hash"
            );
        }
        other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
    }
}
