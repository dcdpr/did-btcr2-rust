//! The reconciliation of the vector ledger with the drivers.

use super::*;

/// The vector ledger's cross-cutting invariant: every discovered
/// (vector x assertion) row is either driven by one of the drivers or
/// carries a stated skip reason, every hand-written skip still matches a row
/// that exists, and no row's two classifications contradict each other.
///
/// The five drivers each reconcile their own kind's coverage. This test owns
/// the half none of them can see: that discovery ran and found something, that
/// coverage has not silently shrunk, that no row fell through the
/// classification rules, that no skip entry outlived the row it described,
/// that no hand-written skip duplicates a derived rule, and that a green run
/// says out loud what it actually checked.
#[test]
fn op_vectors_every_row_is_driven_or_skipped_with_reason() {
    // The minted section is emitted from this test's tail, OUTSIDE the
    // absent-submodule skip: the minted scenarios are driven from fixtures
    // in this repository, so their coverage is exactly what still holds when
    // the submodule is gone — which is when a reader most needs to be told
    // what a green run still checked.
    if let Some(vectors) = discovered_vectors_or_skip() {
        for network_dir in network_dirs_with_vectors() {
            assert!(
                vectors.iter().any(|v| v.network_dir == network_dir),
                "network directory `{network_dir}` was probed as holding vectors but \
                 contributed none"
            );
        }

        check_driven_floor(&vectors);
        check_ledger_invariants(&vectors, SKIP_OVERRIDES);

        eprintln!("{}", render_summary_with(&vectors, SKIP_OVERRIDES));
    }

    eprintln!("{}", render_minted_summary());
}

/// The coverage ratchet: each assertion kind still drives at least
/// `DRIVEN_FLOOR` rows.
///
/// `reconcile_driven_with` passes trivially when both sets are empty, so
/// upstream churn that made every row of a kind skipped-with-a-reason would
/// zero that kind's coverage while every driver stayed green — only the
/// stderr summary would change. Resolve is the live exposure: its four rows
/// all turn on fixture properties outside this repo, and dropping the
/// external vectors' sidecar genesis document upstream would take it to
/// zero.
///
/// Takes only the vector set and evaluates against an EMPTY override table
/// by construction. Reading the live table here would let a legitimate
/// hand-written skip trip the ratchet, which is exactly the "the escape
/// hatch turns the suite red when it is used" failure the rest of this
/// module is built to avoid.
fn check_driven_floor(vectors: &[Vector]) {
    for (kind, floor) in DRIVEN_FLOOR {
        let driven = expected_driven_with(*kind, vectors, &[]).len();
        assert!(
            driven >= *floor,
            "{kind} coverage fell to {driven} driven row(s), below the floor of {floor}. \
             Upstream churn or a new derived skip rule has silently shrunk what this suite \
             checks. Restore the coverage, or lower the floor deliberately and say why."
        );
    }
}

/// The cross-cutting ledger checks, over an explicit override table: no
/// hand-written skip duplicates a derived rule, no row fell through
/// classification, and no skip entry outlived the row it described.
pub(super) fn check_ledger_invariants(vectors: &[Vector], overrides: &[SkipOverride]) {
    let redundant = redundant_overrides(vectors, overrides);
    assert!(
        redundant.is_empty(),
        "{} hand-written skip(s) duplicate a derived rule:\n{}",
        redundant.len(),
        redundant.join("\n"),
    );

    let unclassified = unclassified_rows_with(vectors, overrides);
    assert!(
        unclassified.is_empty(),
        "{} vector row(s) are neither driven nor skipped with a reason:\n{}",
        unclassified.len(),
        unclassified.join("\n"),
    );

    let stale = stale_overrides(overrides, vectors);
    assert!(
        stale.is_empty(),
        "{} SKIP override(s) match no discovered row:\n{}",
        stale.len(),
        stale.join("\n"),
    );
}

/// A hand-written skip must keep the suite green when it is used, not turn it
/// red. The live table is empty by design, so this replays every driver body
/// and the cross-cutting checks against a table that names one otherwise-driven
/// row per assertion kind — the shape a real set of entries would take.
///
/// Every kind is covered on purpose. An earlier revision exercised only the
/// derivation driver, and passed while a populated table still turned other
/// suite members red; a partial replay is what let that ship.
///
/// The named rows must still exist: `stale_overrides` reporting nothing is the
/// guard that keeps this test from passing vacuously after an upstream rename.
///
/// The coverage ratchet is replayed here too. A floor evaluated against the
/// live override table would fire on a legitimate hand-written skip, so this
/// asserts the opposite: a populated table must NOT trip it.
#[test]
fn a_live_skip_override_keeps_every_driver_green() {
    const REASON: &str = "stands in for a hand-written skip; the live table is empty";
    const LIVE_OVERRIDE: &[SkipOverride] = &[
        SkipOverride {
            vector: "regtest/k1/qgp45a3y",
            kind: AssertionKind::Derivation,
            case: None,
            reason: REASON,
        },
        SkipOverride {
            vector: "regtest/k1/qgp45a3y",
            kind: AssertionKind::GenesisKey,
            case: None,
            reason: REASON,
        },
        SkipOverride {
            vector: "regtest/k1/qgp45a3y",
            kind: AssertionKind::Resolve,
            case: None,
            reason: REASON,
        },
        SkipOverride {
            vector: "regtest/k1/qgph7nre",
            kind: AssertionKind::UpdateCrypto,
            case: None,
            reason: REASON,
        },
        SkipOverride {
            vector: "regtest/k1/qgph7nre",
            kind: AssertionKind::EndState,
            case: None,
            reason: REASON,
        },
    ];

    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };

    // Every entry names a real row, and every one of those rows is driven
    // without it — so each override genuinely changes the expectation.
    assert!(
        stale_overrides(LIVE_OVERRIDE, &vectors).is_empty(),
        "an override names a row that no longer exists — repoint it at a discovered vector"
    );
    for entry in LIVE_OVERRIDE {
        assert!(
            expected_driven_with(entry.kind, &vectors, &[]).contains(&RowKey::set(entry.vector)),
            "{}: without the override the row is driven for {}, so the override changes \
             something",
            entry.vector,
            entry.kind,
        );
        assert!(
            !expected_driven_with(entry.kind, &vectors, LIVE_OVERRIDE)
                .contains(&RowKey::set(entry.vector)),
            "{}: a live override must remove the row from the {} expectation",
            entry.vector,
            entry.kind,
        );
    }

    // With the overrides live: every driver reconciles against its reduced
    // set and the ledger stays valid.
    drive_derivation(&vectors, LIVE_OVERRIDE);
    drive_genesis_key(&vectors, LIVE_OVERRIDE);
    drive_resolve_with(&vectors, LIVE_OVERRIDE, &DIVERGENCES);
    drive_resolve_options_with(&vectors, LIVE_OVERRIDE, &DIVERGENCES);
    drive_update_crypto(&vectors, LIVE_OVERRIDE);
    drive_end_state(&vectors, LIVE_OVERRIDE);
    check_ledger_invariants(&vectors, LIVE_OVERRIDE);

    // And the ratchet does not fire: it reads the derived rules alone, so a
    // hand-written skip cannot lower it.
    check_driven_floor(&vectors);
}
