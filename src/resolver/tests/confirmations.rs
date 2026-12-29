//! `minConf` and the `confirmations` the metadata reports.

use super::*;

/// The `minConf` boundary, with the default of six: a signal at height
/// 100 has five confirmations against tip 104 and is skipped (the walk
/// resolves to version 1, and skipping a NEEDED signal is not an error),
/// and six against tip 105, at which it applies.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals" (at
/// least `resolutionOptions.minConf` confirmations, 6 when not provided).
#[test]
fn signal_below_min_conf_is_skipped_and_at_min_conf_applies() {
    let (initial, update1, _update2) = chained_two_updates();
    let announced_at = 100;

    for (tip, expected_version) in [(104, 1), (105, 2)] {
        let tx = confirmed_signal_tx(
            update1.json_document_hash(),
            announced_at,
            1_700_000_000,
            0xc5,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![update1.clone()], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(tip),
            min_conf: None,
            ..test_options()
        };
        let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        assert_eq!(
            resolver.min_conf,
            ResolutionOptions::DEFAULT_MIN_CONF,
            "no minConf supplied is the default of six"
        );
        let result = try_drive_to_resolved(resolver, vec![tx])
            .expect("a signal short of minConf is skipped, never an error");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            expected_version,
            "tip {tip}: {} confirmations against minConf 6",
            tip - announced_at + 1
        );
    }
}

/// The document version and `confirmations` a one-update history resolves
/// to with its signal at height 0 under a chain tip of `u32::MAX`, the
/// most confirmations a signal can have (2^32).
fn resolve_under_the_deepest_chain(min_conf: u64) -> (u64, u32) {
    let (initial, update1, _update2) = chained_two_updates();
    let tx = confirmed_signal_tx(
        update1.json_document_hash(),
        0,
        1_700_000_000,
        0xc8,
        &chain_first_beacon(&initial),
    );
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![update1], None, None)),
        chain_tip_height: Some(u32::MAX),
        min_conf: Some(MinConf::try_from(min_conf).expect("a minConf")),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let metadata = drive_to_resolved(resolver, vec![tx]).document_metadata;
    (metadata.version_id.get(), metadata.confirmations)
}

/// A `minConf` above `u32::MAX` is valid (data-structures.md:346) and is
/// compared with the true count: 2^32 confirmations meet a `minConf` of
/// 2^32 and not one of 2^32 + 1. The metadata's `confirmations` is a u32
/// and reports the largest one.
///
/// Spec: did-btcr2/src/operations/resolve.md:148.
#[test]
fn a_min_conf_above_u32_max_is_compared_with_the_true_count() {
    assert_eq!(resolve_under_the_deepest_chain(1 << 32), (2, u32::MAX));
    assert_eq!(resolve_under_the_deepest_chain((1 << 32) + 1), (1, 0));
}

/// The largest `minConf`, 2^53 - 1, is one no chain can reach: every
/// signal is skipped and the DID resolves to version 1.
#[test]
fn a_min_conf_no_chain_can_reach_resolves_version_1() {
    assert_eq!(resolve_under_the_deepest_chain((1 << 53) - 1), (1, 0));
}

/// `minConf: 1` applies a signal in the tip block itself (one
/// confirmation), which the default would skip. The same chain, the same
/// tip; only the option differs.
#[test]
fn min_conf_one_applies_a_one_confirmation_signal() {
    let (initial, update1, _update2) = chained_two_updates();
    let tip = 100;

    for (min_conf, expected_version) in [(None, 1), (MinConf::new(1), 2)] {
        let tx = confirmed_signal_tx(
            update1.json_document_hash(),
            tip,
            1_700_000_000,
            0xc6,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![update1.clone()], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(tip),
            min_conf,
            ..test_options()
        };
        let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        let result = drive_to_resolved(resolver, vec![tx]);
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            expected_version,
            "minConf {min_conf:?}: a one-confirmation signal"
        );
        if expected_version == 2 {
            assert_eq!(
                result.document_metadata.confirmations, 1,
                "the applied signal sits in the tip block"
            );
        }
    }
}

/// resolve.md: a Beacon Signal is processed once it has at least
/// `minConf` confirmations. A transaction still in the mempool has none,
/// so at `minConf` 1 it is skipped and the walk ends at version 1, while
/// the same signal confirmed at the tip is applied. An unconfirmed signal
/// is skipped before its confirmations are counted.
#[test]
fn an_unconfirmed_signal_at_the_tip_is_not_processed_at_min_conf_one() {
    let (initial, update1, _update2) = chained_two_updates();
    let tip = 100;
    let beacon = chain_first_beacon(&initial);
    let cases = [
        (
            "confirmed at the tip",
            confirmed_signal_tx(
                update1.json_document_hash(),
                tip,
                1_700_000_000,
                0xca,
                &beacon,
            ),
            2,
        ),
        (
            "in the mempool",
            unconfirmed_signal_tx(update1.json_document_hash(), 0xc9, &beacon),
            1,
        ),
    ];
    for (label, tx, expected_version) in cases {
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update1.clone()], None, None)),
            chain_tip_height: Some(tip),
            min_conf: MinConf::new(1),
            ..test_options()
        };
        let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        let result = drive_to_resolved(resolver, vec![tx]);
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            expected_version,
            "{label}"
        );
    }
}

/// `confirmations` derives from the MOST-RECENTLY-APPLIED unique
/// update's block height, not the running min across distinct updates. Two
/// distinct updates apply at heights 100 (v2) then 200 (v3); with chain tip
/// 300, confirmations = 300 - 200 + 1 = 101 (from v3's height), NOT
/// 300 - 100 + 1 = 201 (the old running-min bug).
///
/// Spec: did-btcr2/src/operations/resolve.md:38,60.
#[test]
fn confirmations_use_the_most_recently_applied_update() {
    let (initial, update1, update2) = chained_two_updates();

    let tx_v2 = confirmed_signal_tx(
        update1.json_document_hash(),
        100,
        1_700_000_000,
        0xc1,
        &chain_first_beacon(&initial),
    );
    let tx_v3 = confirmed_signal_tx(
        update2.json_document_hash(),
        200,
        1_700_000_100,
        0xc2,
        &chain_first_beacon(&initial),
    );

    let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        chain_tip_height: Some(300),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let result = drive_to_resolved(resolver, vec![tx_v2, tx_v3]);

    assert_eq!(
        u64::from(result.document_metadata.version_id),
        3,
        "both updates apply -> version 3"
    );
    assert_eq!(
        result.document_metadata.confirmations, 101,
        "confirmations must derive from the most-recently-applied update's height (200), \
         not the running min (100)"
    );
}

/// Sort-guaranteed dedup: the SAME update (v2) announced twice at
/// heights 100 then 200 (h_low < h_high). Under the ascending
/// (target_version_id, block_height, txid in display byte order, beacon
/// address) sort the h_low announcement is applied FIRST and becomes the
/// confirmations height; a duplicate never
/// overwrites the height, so the later h_high one does NOT raise it. With
/// chain tip 300,
/// confirmations = 300 - 100 + 1 = 201 (from h_low), never
/// 300 - 200 + 1 = 101.
///
/// This asserts the SORT-guaranteed lowest-height-first outcome, not a
/// synthetic lower-than-applied duplicate (which cannot arise under the sort).
///
/// Spec: did-btcr2/src/operations/resolve.md:60 footnote 2.
#[test]
fn later_duplicate_does_not_raise_confirmations() {
    let (initial, update1, _update2) = chained_two_updates();

    // Same v2 update announced twice: h_low = 100 (applied first), h_high =
    // 200 (later duplicate). The higher-height duplicate must not raise the
    // applied confirmations height.
    let tx_low = confirmed_signal_tx(
        update1.json_document_hash(),
        100,
        1_700_000_000,
        0xd1,
        &chain_first_beacon(&initial),
    );
    let tx_high = confirmed_signal_tx(
        update1.json_document_hash(),
        200,
        1_700_000_100,
        0xd2,
        &chain_first_beacon(&initial),
    );

    let sidecar = SidecarData::new(None, vec![update1], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        chain_tip_height: Some(300),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let result = drive_to_resolved(resolver, vec![tx_low, tx_high]);

    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "the single update applies -> version 2"
    );
    assert_eq!(
        result.document_metadata.confirmations, 201,
        "confirmations must derive from the lowest-height (first-applied) announcement (100), \
         not raised by the later higher-height duplicate (200)"
    );
}
