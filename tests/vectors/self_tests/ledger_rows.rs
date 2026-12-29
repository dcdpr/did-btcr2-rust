//! The row ledger: which rows a set has, which are driven or skipped, the
//! reconciliation and the summaries.

use super::*;
use std::collections::BTreeSet;

/// Every listed scenario's fixture is on disk and says what it is for. An entry
/// whose `covers` was left empty would render a scenario that claims nothing.
#[test]
fn minted_scenarios_name_a_present_fixture_and_its_coverage() {
    assert!(
        !MINTED_SCENARIOS.is_empty(),
        "the minted section must describe at least one scenario"
    );
    for scenario in MINTED_SCENARIOS {
        let path = chain_fixture_path(scenario.fixture);
        assert!(
            path.is_file(),
            "{}: the minted scenario's fixture must be present at {}",
            scenario.fixture,
            path.display()
        );
        assert!(
            !scenario.covers.is_empty(),
            "{}: a minted scenario must say what it covers that no upstream vector can",
            scenario.fixture
        );
        assert!(
            ALL_CHAIN_FIXTURES.contains(&scenario.fixture),
            "{}: a minted scenario's fixture must also be listed in ALL_CHAIN_FIXTURES, or a \
             deletion would only fail in one of the two places",
            scenario.fixture
        );
    }
}

/// The rendered section names every scenario, the test that drives it, and each
/// coverage claim — a section that summarized them away would leave the reader
/// no better off than the count it replaced.
#[test]
fn minted_summary_names_every_scenario_its_test_and_its_coverage() {
    let summary = render_minted_summary();
    for scenario in MINTED_SCENARIOS {
        assert!(
            summary.contains(scenario.fixture),
            "{} must appear in the minted section:\n{summary}",
            scenario.fixture
        );
        assert!(
            summary.contains(scenario.test),
            "{} must appear in the minted section:\n{summary}",
            scenario.test
        );
        for covers in scenario.covers {
            assert!(
                summary.contains(covers),
                "`{covers}` must appear in the minted section:\n{summary}"
            );
        }
        // The chain the fixture records, read from the fixture.
        let fixture = read_chain_fixture(scenario.fixture);
        assert!(
            summary.contains(&fixture.network),
            "{}: the minted section must name the chain the fixture was minted on:\n{summary}",
            scenario.fixture
        );
    }
    assert!(
        summary.contains("no live-network test ships"),
        "the minted section must say where a real chain IS contacted:\n{summary}"
    );
}

/// The upstream ledger and the minted section cannot blur. A fixture this
/// project authored must never appear in the count that answers "how much of the
/// VENDOR suite do we exercise".
#[test]
fn ledger_summary_never_mentions_a_minted_scenario() {
    let summary = render_summary_with(&synthetic_ledger(), &[]);
    assert!(
        !summary.contains("minted"),
        "the upstream ledger summary must not mention minted coverage:\n{summary}"
    );
    for scenario in MINTED_SCENARIOS {
        assert!(
            !summary.contains(scenario.fixture),
            "{} must not appear in the upstream ledger summary:\n{summary}",
            scenario.fixture
        );
    }
}

/// The escape hatch has to actually suppress driving. Drivability stays
/// structural, but the gate the drivers and the ledger share reads the override
/// table, so a hand-written skip yields a stated skip rather than a
/// "driven but not expected" reconciliation failure.
#[test]
fn an_override_stops_a_structurally_drivable_row_from_being_driven() {
    const OVERRIDES: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/x1/q2fz9mz6",
        kind: AssertionKind::Derivation,
        case: None,
        reason: "upstream vector encodes its genesis bytes at the wrong length",
    }];

    let v = synthetic_vector("regtest/x1/q2fz9mz6", "x1");

    assert!(
        v.is_drivable(AssertionKind::Derivation),
        "drivability is structural and an override must not change it"
    );
    assert!(
        v.skip_reasons_with(AssertionKind::Derivation, OVERRIDES)
            .contains(&SkipReason::Override(
                "upstream vector encodes its genesis bytes at the wrong length"
            )),
        "the override reason is carried verbatim"
    );
    assert!(
        !(v.is_drivable(AssertionKind::Derivation)
            && v.skip_reasons_with(AssertionKind::Derivation, OVERRIDES)
                .is_empty()),
        "the drive gate must be false once an override matches the row"
    );
    // An override on one kind leaves the others alone.
    assert!(
        v.skip_reasons_with(AssertionKind::GenesisKey, OVERRIDES)
            .is_empty(),
        "an override names one kind and suppresses only that kind"
    );
    // Suppression comes from the table and nowhere else: with no entries, the
    // same row drives. Read against an explicit empty table rather than the live
    // one, so adding a real hand-written skip for this row cannot turn this
    // unrelated unit test red — the escape hatch has to stay usable.
    assert!(
        v.should_drive_with(AssertionKind::Derivation, &[]),
        "with no entries in play the gate suppresses nothing"
    );
}

/// Three synthetic vectors spanning the shapes the ledger has to tell apart: a
/// fully drivable genesis-era vector, a multi-update CAS-delivered vector, and a
/// genesis-era vector whose genesis document is CAS-delivered (driven from the
/// CAS store). With no override every row is driven; [`LEDGER_OVERRIDE`] skips
/// the multi-update vector's resolve row, so the ledger tests have a skipped
/// row to tell apart from the driven ones.
fn synthetic_ledger() -> Vec<Vector> {
    let genesis_era = synthetic_vector("regtest/k1/qgpakaw4", "k1");

    let mut multi_update = synthetic_vector("mutinynet/x1/q5m2fh36", "x1");
    multi_update.update_layout = UpdateLayout::Numbered(vec!["01".into(), "02".into()]);
    multi_update.delivery.genesis = GenesisDelivery::Cas;
    multi_update.outcome = positive_outcome(3);

    let mut cas_genesis = synthetic_vector("mutinynet/x1/qh66uy2s", "x1");
    cas_genesis.has_sidecar_genesis_document = false;
    cas_genesis.delivery.genesis = GenesisDelivery::Cas;
    cas_genesis.outcome = positive_outcome(1);

    vec![genesis_era, multi_update, cas_genesis]
}

/// The stated skip of the synthetic ledger: the multi-update vector's resolve
/// row.
const LEDGER_OVERRIDE: &[SkipOverride] = &[SkipOverride {
    vector: "mutinynet/x1/q5m2fh36",
    kind: AssertionKind::Resolve,
    case: None,
    reason: "stands in for a hand-written skip of a resolve row",
}];

/// The panic message of a `reconcile_driven` call that is expected to fail.
fn reconcile_panic_message(
    kind: AssertionKind,
    vectors: &[Vector],
    observed: &BTreeSet<RowKey>,
    overrides: &[SkipOverride],
) -> String {
    let payload =
        std::panic::catch_unwind(|| reconcile_driven_with(kind, vectors, observed, overrides))
            .expect_err("reconcile_driven must panic when the sets diverge");
    panic_message(payload)
}

/// The ledger's expectation and the drivers' gate are one predicate — a skip
/// entry cannot suppress driving without also suppressing the expectation.
#[test]
fn expected_driven_tracks_should_drive() {
    let vectors = synthetic_ledger();
    for kind in AssertionKind::ALL {
        let want: BTreeSet<RowKey> = vectors
            .iter()
            .flat_map(|v| {
                v.rows(kind).into_iter().filter(|row| {
                    v.should_drive_row_with(kind, row.case.as_deref(), LEDGER_OVERRIDE)
                })
            })
            .collect();
        assert_eq!(
            expected_driven_with(kind, &vectors, LEDGER_OVERRIDE),
            want,
            "{kind}: expected_driven must filter on the same predicate the drivers gate on"
        );
    }
    // Vacuity guard: the fixture actually exercises both columns. The
    // CAS-genesis set is driven; the overridden resolve row is not, while the
    // same set's update row, which no override names, is.
    assert_eq!(
        expected_driven_with(AssertionKind::Resolve, &vectors, LEDGER_OVERRIDE),
        BTreeSet::from([
            RowKey::set("regtest/k1/qgpakaw4"),
            RowKey::set("mutinynet/x1/qh66uy2s"),
        ])
    );
    assert_eq!(
        expected_driven_with(AssertionKind::UpdateCrypto, &vectors, LEDGER_OVERRIDE),
        BTreeSet::from([RowKey::set("mutinynet/x1/q5m2fh36")])
    );
}

/// A driver that asserted against exactly the expected rows reconciles.
#[test]
fn reconcile_passes_on_an_exact_observed_set() {
    let vectors = synthetic_ledger();
    for kind in AssertionKind::ALL {
        let observed = expected_driven_with(kind, &vectors, &[]);
        reconcile_driven_with(kind, &vectors, &observed, &[]);
    }
}

/// The failure this reconciliation exists for: a driver that quietly walked
/// past a row the ledger expects it to drive.
#[test]
fn reconcile_fails_when_a_drivable_row_was_skipped() {
    let vectors = synthetic_ledger();
    let mut observed = expected_driven_with(AssertionKind::Derivation, &vectors, &[]);
    let dropped = RowKey::set("mutinynet/x1/qh66uy2s");
    assert!(
        observed.remove(&dropped),
        "the dropped row must have been expected in the first place"
    );

    let message = reconcile_panic_message(AssertionKind::Derivation, &vectors, &observed, &[]);
    assert!(
        message.contains(&dropped.to_string()) && message.contains("expected but not driven"),
        "the message must name the missing row: {message}"
    );
}

/// The symmetric failure: a driver asserted against a row the ledger classified
/// as skipped, so one of the two is stale.
#[test]
fn reconcile_fails_on_an_unexpected_driven_row() {
    let vectors = synthetic_ledger();
    let mut observed = expected_driven_with(AssertionKind::Resolve, &vectors, LEDGER_OVERRIDE);
    let extra = RowKey::set("mutinynet/x1/q5m2fh36");
    assert!(
        !observed.contains(&extra),
        "the overridden resolve row must be skipped in the first place"
    );
    observed.insert(extra.clone());

    let message =
        reconcile_panic_message(AssertionKind::Resolve, &vectors, &observed, LEDGER_OVERRIDE);
    assert!(
        message.contains(&extra.to_string()) && message.contains("driven but not expected"),
        "the message must name the unexpected row: {message}"
    );
}

/// A row the harness cannot drive and that no rule explains is reported with an
/// actionable message: a positive set whose delivery says sidecar but whose
/// sidecar carries no genesis document. Discovery derives a CAS delivery for
/// that file shape, which makes the row drivable from the store — the
/// derivation that keeps the live suite green — and a stated reason classifies
/// it too.
#[test]
fn unclassified_row_is_reported_with_a_classify_message() {
    let mut orphan = synthetic_vector("mutinynet/x1/__unclassified__", "x1");
    orphan.has_sidecar_genesis_document = false;
    assert_eq!(orphan.delivery.genesis, GenesisDelivery::Sidecar);

    let rows = unclassified_rows_with(std::slice::from_ref(&orphan), &[]);
    assert_eq!(rows.len(), 1, "exactly one unclassified row: {rows:?}");
    assert!(
        rows[0].contains("mutinynet/x1/__unclassified__") && rows[0].contains("classify it"),
        "the message names the row and says what to do: {}",
        rows[0]
    );

    // A stated reason classifies the row without making it drivable.
    const STATED: &[SkipOverride] = &[SkipOverride {
        vector: "mutinynet/x1/__unclassified__",
        kind: AssertionKind::Resolve,
        case: None,
        reason: "stands in for a hand-written skip",
    }];
    assert!(
        unclassified_rows_with(std::slice::from_ref(&orphan), STATED).is_empty(),
        "a stated reason classifies the row"
    );

    orphan.delivery.genesis = GenesisDelivery::Cas;
    assert!(
        unclassified_rows_with(std::slice::from_ref(&orphan), &[]).is_empty(),
        "the delivery discovery derives for this file shape makes the row drivable"
    );
    assert!(orphan.should_drive_with(AssertionKind::Resolve, &[]));
}

/// Drivable rows and reason-carrying rows are both classified and contribute
/// nothing to the report.
#[test]
fn classified_rows_are_not_reported() {
    assert!(unclassified_rows_with(&synthetic_ledger(), &[]).is_empty());
}

/// An override that matches nothing is reported, whether the vector is
/// gone or the assertion no longer applies to it. One that matches a discovered
/// row is not.
#[test]
fn stale_override_is_reported() {
    let vectors = synthetic_ledger();

    const GONE: &[SkipOverride] = &[SkipOverride {
        vector: "mutinynet/x1/__gone__",
        kind: AssertionKind::Resolve,
        case: None,
        reason: "the vector was removed upstream",
    }];
    let rows = stale_overrides(GONE, &vectors);
    assert_eq!(rows.len(), 1, "a vanished vector is reported: {rows:?}");
    assert!(
        rows[0].contains("stale SKIP override") && rows[0].contains("__gone__"),
        "the message names the entry: {}",
        rows[0]
    );

    // The vector exists, but it ships no `update/` directory, so the named
    // assertion is not one of its rows.
    const WRONG_KIND: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/k1/qgpakaw4",
        kind: AssertionKind::UpdateCrypto,
        case: None,
        reason: "the update walk cannot be driven for this vector",
    }];
    let rows = stale_overrides(WRONG_KIND, &vectors);
    assert_eq!(
        rows.len(),
        1,
        "an inapplicable assertion is reported: {rows:?}"
    );
    assert!(rows[0].contains("stale SKIP override"), "{}", rows[0]);

    // A live entry reports nothing.
    const LIVE: &[SkipOverride] = &[SkipOverride {
        vector: "mutinynet/x1/q5m2fh36",
        kind: AssertionKind::UpdateCrypto,
        case: None,
        reason: "the update walk cannot be driven for this vector",
    }];
    assert!(stale_overrides(LIVE, &vectors).is_empty());
}

/// The summary answers "what does this suite check?" — every kind on its own
/// line, and the skips broken out by reason.
#[test]
fn summary_names_every_assertion_kind() {
    let summary = render_summary_with(&synthetic_ledger(), LEDGER_OVERRIDE);
    for kind in AssertionKind::ALL {
        assert!(
            summary.contains(&kind.to_string()),
            "{kind} must appear in the summary:\n{summary}"
        );
    }
    assert!(summary.contains("skipped rows by reason"), "{summary}");
    let reason = SkipReason::Override("stands in for a hand-written skip of a resolve row");
    assert!(
        summary.contains(&reason.to_string()),
        "{reason} applies to the synthetic ledger and must be broken out:\n{summary}"
    );
}

/// A hand-written skip on a row a derived rule already covers is reported: the
/// entry is redundant the day it is written and stale the day the rule changes.
#[test]
fn redundant_override_on_a_derived_skip_row_is_reported() {
    const OVERRIDES: &[SkipOverride] = &[SkipOverride {
        vector: "mutinynet/x1/qh66uy2s",
        kind: AssertionKind::EndState,
        case: None,
        reason: "the update walk ends in an error",
    }];

    let negative = negative_vector("mutinynet/x1/qh66uy2s", "x1");
    // Precondition: a derived rule already skips this row.
    assert_eq!(
        negative.skip_reasons_with(AssertionKind::EndState, &[]),
        BTreeSet::from([SkipReason::ExpectedError])
    );

    let rows = redundant_overrides(std::slice::from_ref(&negative), OVERRIDES);
    assert_eq!(rows.len(), 1, "exactly one redundant override: {rows:?}");
    assert!(
        rows[0].contains("mutinynet/x1/qh66uy2s") && rows[0].contains("redundant"),
        "the message names the row and says what to do: {}",
        rows[0]
    );
}

/// The escape hatch's whole purpose: a hand-written skip on a row no derived
/// rule covers is legitimate, suppresses driving, and is reported by nothing.
#[test]
fn override_on_a_row_no_rule_covers_is_not_redundant() {
    const OVERRIDES: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/x1/q2fz9mz6",
        kind: AssertionKind::Derivation,
        case: None,
        reason: "upstream vector encodes its genesis bytes at the wrong length",
    }];

    let v = synthetic_vector("regtest/x1/q2fz9mz6", "x1");
    let ledger = std::slice::from_ref(&v);

    assert!(v.is_drivable(AssertionKind::Derivation));
    assert!(
        redundant_overrides(ledger, OVERRIDES).is_empty(),
        "an override on a row no derived rule skips is the intended use"
    );
    assert!(
        !v.should_drive_with(AssertionKind::Derivation, OVERRIDES),
        "the override suppresses driving"
    );
    assert!(
        !expected_driven_with(AssertionKind::Derivation, ledger, OVERRIDES)
            .contains(&RowKey::set("regtest/x1/q2fz9mz6")),
        "and suppresses the ledger's expectation in the same step"
    );
    assert!(
        unclassified_rows_with(ledger, OVERRIDES).is_empty(),
        "a row with a stated reason is classified, not unclassified"
    );
}

/// The rows the resolve driver is expected to drive, pinned BY SCENARIO on
/// every network: every set, 59 per network. The CAS-delivered, CAS-beacon and
/// SMT-beacon sets are among them, their content rounds answered from the CAS
/// store.
///
/// [`DRIVEN_FLOOR`] alone would say only that the number moved. This says WHICH
/// row moved. An upstream vector arriving with a shape the rules classify
/// differently fails here naming the difference, instead of being absorbed by
/// a `>=` ratchet.
#[test]
fn resolve_driven_set_is_every_set() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(!vectors.is_empty());

    let observed = expected_driven_with(AssertionKind::Resolve, &vectors, &[]);

    let expected: BTreeSet<RowKey> = vectors.iter().map(|v| RowKey::set(v.id.clone())).collect();

    // Vacuity guards: every CAS-driven scenario and every SMT-beacon scenario
    // is in the driven set on every network.
    let driven_among = |scenarios: &[&str]| -> BTreeSet<(String, String)> {
        vectors
            .iter()
            .filter(|v| observed.contains(&RowKey::set(v.id.clone())))
            .filter(|v| scenarios.contains(&scenario_number(v)))
            .map(|v| (v.network_dir.clone(), scenario_number(v).to_string()))
            .collect()
    };
    assert_eq!(
        driven_among(&CAS_DRIVEN_SCENARIOS),
        on_every_network(&CAS_DRIVEN_SCENARIOS)
    );
    let smt_driven = driven_among(&SMT_BEACON_SCENARIOS);
    assert_eq!(smt_driven, on_every_network(&SMT_BEACON_SCENARIOS));
    assert_eq!(
        smt_driven.len(),
        40,
        "10 SMT-beacon scenarios on each of four networks"
    );

    let missing: Vec<&RowKey> = expected.difference(&observed).collect();
    let extra: Vec<&RowKey> = observed.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "the resolve driven set moved.\n  \
         expected but not driven ({}): {missing:?}\n  \
         driven but not expected ({}): {extra:?}\n  \
         Update the scenario lists together with DRIVEN_FLOOR, or restore the row.",
        missing.len(),
        extra.len(),
    );
    for network in LIVE_NETWORKS {
        assert_eq!(
            observed
                .iter()
                .filter(|row| row.vector.starts_with(&format!("{network}/")))
                .count(),
            59,
            "{network} drives 59 resolve rows"
        );
    }
    assert_eq!(observed.len(), 236, "the floor and this set must agree");
}

/// `Override` sorts after `ExpectedError`: `PartialOrd`/`Ord` are derived and
/// the summary keys a `BTreeMap` on this enum, so variant order is report order
/// and a hand-written skip belongs at the bottom of the table.
#[test]
fn override_sorts_after_expected_error() {
    let ordered: Vec<SkipReason> =
        BTreeSet::from([SkipReason::Override("a one-off"), SkipReason::ExpectedError])
            .into_iter()
            .collect();

    assert_eq!(
        ordered,
        vec![SkipReason::ExpectedError, SkipReason::Override("a one-off")]
    );
}

// --- Rows, resolve cases and expected errors ----------------------------------

/// A `ResolveCase` named `name` expecting a version-1 document.
fn positive_case(name: &str) -> ResolveCase {
    ResolveCase {
        name: name.to_string(),
        outcome: positive_outcome(1),
    }
}

/// A set-level row prints as the set id, a case row as `{id} resolve/{NN}`,
/// and set rows sort before the case rows of the same set.
#[test]
fn row_key_displays_a_set_and_a_case() {
    assert_eq!(RowKey::set("a/k1/x").to_string(), "a/k1/x");
    assert_eq!(
        RowKey::case("a/k1/x", "03").to_string(),
        "a/k1/x resolve/03"
    );
    assert!(RowKey::set("a/k1/x") < RowKey::case("a/k1/x", "01"));
    assert!(RowKey::case("a/k1/x", "01") < RowKey::case("a/k1/x", "02"));
    assert_ne!(RowKey::set("a/k1/x"), RowKey::case("a/k1/x", "01"));
}

/// One resolve-option row per `resolve/NN` case, in case order; none when the
/// set ships only the main pair. Every other kind keeps its one set-level row.
#[test]
fn resolve_option_has_one_row_per_case() {
    let mut v = synthetic_vector("mutinynet/k1/q5puld7y", "k1");
    assert!(v.rows(AssertionKind::ResolveOption).is_empty());
    assert!(!v.applicable_kinds().contains(&AssertionKind::ResolveOption));

    v.resolve_cases = vec![positive_case("01"), positive_case("02")];
    assert_eq!(
        v.rows(AssertionKind::ResolveOption),
        vec![
            RowKey::case("mutinynet/k1/q5puld7y", "01"),
            RowKey::case("mutinynet/k1/q5puld7y", "02"),
        ]
    );
    assert_eq!(
        v.rows(AssertionKind::Resolve),
        vec![RowKey::set("mutinynet/k1/q5puld7y")]
    );
    // Not applicable: no update steps, so no rows.
    assert!(v.rows(AssertionKind::UpdateCrypto).is_empty());

    // Both cases are driven; the ledger counts each.
    assert_eq!(
        expected_driven_with(AssertionKind::ResolveOption, std::slice::from_ref(&v), &[]),
        BTreeSet::from([
            RowKey::case("mutinynet/k1/q5puld7y", "01"),
            RowKey::case("mutinynet/k1/q5puld7y", "02"),
        ])
    );
}

/// A resolve case is driven like its set's main pair, whatever the set's
/// beacon type or delivery: no derived reason skips a resolve row. An override
/// names exactly one row, so one on the main pair leaves the cases driven and
/// one on a case skips only that case.
#[test]
fn resolve_cases_are_driven_like_the_main_pair() {
    let mut v = synthetic_vector("mutinynet/x1/q4lqu6gr", "x1");
    v.resolve_cases = vec![positive_case("01"), positive_case("02")];
    for (beacons, genesis) in [
        (vec!["SMTBeacon".to_string()], GenesisDelivery::Sidecar),
        (vec!["SMTBeacon".to_string()], GenesisDelivery::Cas),
        (vec!["CASBeacon".to_string()], GenesisDelivery::Cas),
    ] {
        v.genesis_service_types = beacons;
        v.delivery.genesis = genesis;
        let shape = format!(
            "{:?} over {:?}",
            v.genesis_service_types, v.delivery.genesis
        );
        assert!(v.should_drive_with(AssertionKind::Resolve, &[]), "{shape}");
        for case in ["01", "02"] {
            assert!(
                v.row_skip_reasons(AssertionKind::ResolveOption, Some(case), &[])
                    .is_empty(),
                "{case}: {shape}"
            );
        }
    }

    const MAIN_PAIR: &[SkipOverride] = &[SkipOverride {
        vector: "mutinynet/x1/q4lqu6gr",
        kind: AssertionKind::Resolve,
        case: None,
        reason: "stands in for a hand-written skip",
    }];
    assert!(!v.should_drive_with(AssertionKind::Resolve, MAIN_PAIR));
    for case in ["01", "02"] {
        assert!(v.should_drive_row_with(AssertionKind::ResolveOption, Some(case), MAIN_PAIR));
    }

    const ONE_CASE: &[SkipOverride] = &[SkipOverride {
        vector: "mutinynet/x1/q4lqu6gr",
        kind: AssertionKind::ResolveOption,
        case: Some("02"),
        reason: "stands in for a hand-written skip",
    }];
    assert!(v.should_drive_with(AssertionKind::Resolve, ONE_CASE));
    assert!(v.should_drive_row_with(AssertionKind::ResolveOption, Some("01"), ONE_CASE));
    assert_eq!(
        v.row_skip_reasons(AssertionKind::ResolveOption, Some("02"), ONE_CASE),
        BTreeSet::from([SkipReason::Override("stands in for a hand-written skip")])
    );

    // Summary: one driven and one skipped resolve-option row.
    let summary = render_summary_with(std::slice::from_ref(&v), ONE_CASE);
    assert!(
        summary
            .lines()
            .any(|line| line.split_whitespace().collect::<Vec<_>>() == ["resolve-option", "1", "1"]),
        "{summary}"
    );
}

/// A resolve case needs the same inputs as the main pair: a sidecar-delivered
/// set whose sidecar carries no genesis document cannot drive either, and with
/// no derived reason both rows are reported unclassified, the case row by its
/// case key.
#[test]
fn resolve_option_drivability_follows_resolve() {
    let mut v = synthetic_vector("mutinynet/x1/__orphan__", "x1");
    v.resolve_cases = vec![positive_case("01")];
    assert!(v.is_drivable(AssertionKind::ResolveOption));

    v.has_sidecar_genesis_document = false;
    assert!(!v.is_drivable(AssertionKind::Resolve));
    assert!(!v.is_drivable(AssertionKind::ResolveOption));

    let rows = unclassified_rows_with(std::slice::from_ref(&v), &[]);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter()
            .any(|r| r.contains("mutinynet/x1/__orphan__ resolve/01 :: resolve-option")),
        "{rows:?}"
    );
}

/// A driver that walked past one resolve case fails reconciliation naming the
/// case, not just the set.
#[test]
fn resolve_option_reconcile_names_the_missing_case() {
    let mut v = synthetic_vector("regtest/k1/qgpakaw4", "k1");
    v.resolve_cases = vec![positive_case("01"), positive_case("02")];
    let vectors = vec![v];

    let observed = BTreeSet::from([RowKey::case("regtest/k1/qgpakaw4", "01")]);
    let message = reconcile_panic_message(AssertionKind::ResolveOption, &vectors, &observed, &[]);
    assert!(
        message.contains("regtest/k1/qgpakaw4 resolve/02")
            && message.contains("expected but not driven"),
        "{message}"
    );
    // A set-level key is not a resolve-option row.
    let mut observed = expected_driven_with(AssertionKind::ResolveOption, &vectors, &[]);
    observed.insert(RowKey::set("regtest/k1/qgpakaw4"));
    let message = reconcile_panic_message(AssertionKind::ResolveOption, &vectors, &observed, &[]);
    assert!(message.contains("driven but not expected"), "{message}");
}

/// An override naming one resolve case skips that case alone. One naming a
/// case the set does not ship, a resolve-option entry without a case, and a
/// set-level entry with a case all match nothing and are reported stale.
#[test]
fn resolve_option_override_names_one_case() {
    const REASON: &str = "the case's options exercise an unimplemented feature";
    const ONE_CASE: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/k1/qgpakaw4",
        kind: AssertionKind::ResolveOption,
        case: Some("02"),
        reason: REASON,
    }];
    let mut v = synthetic_vector("regtest/k1/qgpakaw4", "k1");
    v.resolve_cases = vec![positive_case("01"), positive_case("02")];
    let vectors = vec![v.clone()];

    assert!(v.should_drive_row_with(AssertionKind::ResolveOption, Some("01"), ONE_CASE));
    assert!(!v.should_drive_row_with(AssertionKind::ResolveOption, Some("02"), ONE_CASE));
    assert_eq!(
        v.row_skip_reasons(AssertionKind::ResolveOption, Some("02"), ONE_CASE),
        BTreeSet::from([SkipReason::Override(REASON)])
    );
    assert!(
        v.should_drive_with(AssertionKind::Resolve, ONE_CASE),
        "the main pair is untouched"
    );
    assert_eq!(
        expected_driven_with(AssertionKind::ResolveOption, &vectors, ONE_CASE),
        BTreeSet::from([RowKey::case("regtest/k1/qgpakaw4", "01")])
    );
    assert!(stale_overrides(ONE_CASE, &vectors).is_empty());
    assert!(unclassified_rows_with(&vectors, ONE_CASE).is_empty());
    assert!(redundant_overrides(&vectors, ONE_CASE).is_empty());

    const MISSING_CASE: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/k1/qgpakaw4",
        kind: AssertionKind::ResolveOption,
        case: Some("99"),
        reason: REASON,
    }];
    let rows = stale_overrides(MISSING_CASE, &vectors);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("regtest/k1/qgpakaw4 resolve/99") && rows[0].contains("stale SKIP"),
        "{}",
        rows[0]
    );

    const NO_CASE: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/k1/qgpakaw4",
        kind: AssertionKind::ResolveOption,
        case: None,
        reason: REASON,
    }];
    assert_eq!(stale_overrides(NO_CASE, &vectors).len(), 1);

    const CASE_ON_SET_KIND: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/k1/qgpakaw4",
        kind: AssertionKind::Resolve,
        case: Some("01"),
        reason: REASON,
    }];
    assert_eq!(stale_overrides(CASE_ON_SET_KIND, &vectors).len(), 1);
    assert!(
        v.should_drive_with(AssertionKind::Resolve, CASE_ON_SET_KIND),
        "a case-bearing entry never matches the set-level row"
    );
}

/// On a negative set, only the end-state row skips with `ExpectedError`: there
/// is no end state to reproduce. The update-crypto row is driven against the
/// negative-set expectation table, the Resolve row carries the error code, and
/// derivation and genesis-key stay driven because `create/` still holds a
/// valid DID.
#[test]
fn expected_error_skips_only_the_end_state_row_of_a_negative_set() {
    let v = negative_vector("regtest/k1/qgppexmy", "k1");
    assert!(v.is_negative());

    assert_eq!(
        v.skip_reasons_with(AssertionKind::EndState, &[]),
        BTreeSet::from([SkipReason::ExpectedError]),
    );
    assert!(!v.should_drive_with(AssertionKind::EndState, &[]));
    for kind in [
        AssertionKind::UpdateCrypto,
        AssertionKind::Derivation,
        AssertionKind::GenesisKey,
        AssertionKind::Resolve,
    ] {
        assert!(
            v.skip_reasons_with(kind, &[]).is_empty(),
            "{kind}: {:?}",
            v.skip_reasons_with(kind, &[])
        );
        assert!(v.should_drive_with(kind, &[]), "{kind}");
    }

    // A derived reason, so the summary counts it and a hand-written skip on
    // the same row is redundant.
    let summary = render_summary_with(std::slice::from_ref(&v), &[]);
    assert!(
        summary.contains(&SkipReason::ExpectedError.to_string()),
        "{summary}"
    );
    const OVERRIDES: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/k1/qgppexmy",
        kind: AssertionKind::EndState,
        case: None,
        reason: "the set fails resolution",
    }];
    let rows = redundant_overrides(std::slice::from_ref(&v), OVERRIDES);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].contains("end-state") && rows[0].contains("redundant"));
}

/// A positive set never carries `ExpectedError`, on any kind, whatever else
/// applies to it.
#[test]
fn expected_error_never_applies_to_a_positive_set() {
    let mut v = synthetic_vector("mutinynet/x1/q5m2fh36", "x1");
    v.update_layout = UpdateLayout::Numbered(vec!["01".into(), "02".into()]);
    v.resolve_cases = vec![positive_case("01")];
    v.delivery.genesis = GenesisDelivery::Cas;
    v.genesis_service_types = vec!["CASBeacon".into()];
    // A negative resolve CASE does not make the set negative: only the main
    // pair decides.
    v.resolve_cases.push(ResolveCase {
        name: "02".into(),
        outcome: Outcome::Error {
            code: "INVALID_DID".into(),
        },
    });
    assert!(!v.is_negative());

    for kind in AssertionKind::ALL {
        for row in v.rows(kind) {
            assert!(
                !v.row_skip_reasons(kind, row.case.as_deref(), &[])
                    .contains(&SkipReason::ExpectedError),
                "{row} :: {kind}"
            );
        }
    }
}

/// The resolve-option kind is the last line of the kind table, after end-state.
#[test]
fn resolve_option_is_listed_after_end_state_in_the_summary() {
    let summary = render_summary_with(&synthetic_ledger(), &[]);
    let end_state = summary.find("  end-state ").expect("end-state line");
    let resolve_option = summary
        .find("  resolve-option ")
        .expect("resolve-option line");
    assert!(end_state < resolve_option, "{summary}");
    assert!(
        summary.contains("  resolve-option       0        0\n"),
        "no case in the synthetic ledger:\n{summary}"
    );
}
