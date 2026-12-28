//! The negative-set table and the error-code and outcome divergences.

use super::*;
use crate::identifier::Sha256Hash;
use std::collections::BTreeSet;

/// The negative-set expectation table names exactly every negative scenario
/// of the checked-out suite, each once, and every negative set on every
/// network has an entry whose cause and update-crypto columns agree with the
/// set. An upstream negative scenario appearing, gaining or losing its update
/// steps or disappearing fails here by name.
#[test]
fn negative_set_table_matches_the_corpus() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(!vectors.is_empty());

    let derived: BTreeSet<(String, String)> = vectors
        .iter()
        .filter(|v| v.is_negative())
        .map(|v| (v.network_dir.clone(), scenario_number(v).to_string()))
        .collect();
    let scenarios: Vec<&str> = NEGATIVE_SET_EXPECTATIONS
        .iter()
        .map(|e| e.scenario)
        .collect();
    let declared = on_every_network(&scenarios);

    let only_derived: Vec<&(String, String)> = derived.difference(&declared).collect();
    let only_declared: Vec<&(String, String)> = declared.difference(&derived).collect();
    assert!(
        only_derived.is_empty() && only_declared.is_empty(),
        "negative sets without a table entry: {only_derived:?}\n \
         table entries with no negative set: {only_declared:?}"
    );
    assert_eq!(derived.len(), 108, "27 scenarios on each of four networks");
    assert_eq!(
        scenarios.iter().collect::<BTreeSet<_>>().len(),
        scenarios.len(),
        "each scenario has one entry: {scenarios:?}"
    );

    let problems = cause_column_problems(
        NEGATIVE_SET_EXPECTATIONS,
        &vectors,
        SKIP_OVERRIDES,
        DIVERGENCES.outcomes,
    );
    assert!(
        problems.is_empty(),
        "the cause column disagrees with the corpus:\n{}",
        problems.join("\n")
    );
    let problems = update_crypto_column_problems(NEGATIVE_SET_EXPECTATIONS, &vectors);
    assert!(
        problems.is_empty(),
        "the update-crypto column disagrees with the corpus:\n{}",
        problems.join("\n")
    );
}

/// The cause-column check refuses an empty list on a driven Resolve row, a
/// list on an undriven one, a vacuous substring and a bare code, and accepts
/// a fault-describing list on a driven row and an empty one on an undriven
/// row. A set with no update steps is checked like any other; a set outside
/// the table is left to the scenario-level guard.
#[test]
fn cause_column_problems_names_each_fault() {
    const SET: &str = "regtest/k1/qgppexmy";
    const RESOLVE_SKIPPED: &[SkipOverride] = &[SkipOverride {
        vector: SET,
        kind: AssertionKind::Resolve,
        case: None,
        reason: "a hand-written skip for this test",
    }];
    fn table(cause: &'static [&'static str]) -> [NegativeSetExpectation; 1] {
        [NegativeSetExpectation {
            scenario: "n24",
            update_crypto: UpdateCryptoExpectation::Passes,
            cause,
            note: "",
        }]
    }
    let mut v = negative_vector(SET, "k1");
    v.scenario_id = Some("n24-x".into());
    assert!(v.should_drive_with(AssertionKind::Resolve, &[]));
    assert!(!v.should_drive_with(AssertionKind::Resolve, RESOLVE_SKIPPED));
    let vectors = [v];

    assert_eq!(
        cause_column_problems(&table(&["not Multikey"]), &vectors, &[], &[]),
        Vec::<String>::new()
    );
    assert_eq!(
        cause_column_problems(&table(&[]), &vectors, RESOLVE_SKIPPED, &[]),
        Vec::<String>::new()
    );

    let empty_on_driven = cause_column_problems(&table(&[]), &vectors, &[], &[]);
    assert_eq!(empty_on_driven.len(), 1, "{empty_on_driven:?}");
    assert!(
        empty_on_driven[0].contains(SET)
            && empty_on_driven[0].contains("(n24)")
            && empty_on_driven[0]
                .contains("cause list must be empty exactly when the Resolve row is not driven"),
        "{empty_on_driven:?}"
    );

    let listed_on_undriven =
        cause_column_problems(&table(&["not Multikey"]), &vectors, RESOLVE_SKIPPED, &[]);
    assert_eq!(listed_on_undriven, empty_on_driven);

    let bad_lists: [&'static [&'static str]; 6] = [
        &[""],
        &["INVALID_DID_UPDATE"],
        &[" "],
        &[":"],
        &["hash"],
        &[" not Multikey"],
    ];
    for causes in bad_lists {
        let bad = causes[0];
        let problems = cause_column_problems(&table(causes), &vectors, &[], &[]);
        assert_eq!(problems.len(), 1, "{bad:?}: {problems:?}");
        assert!(
            problems[0].contains(&format!("cause {bad:?} must name the fault")),
            "{problems:?}"
        );
    }

    let mut no_steps = vectors[0].clone();
    no_steps.update_layout = UpdateLayout::None;
    assert!(no_steps.should_drive_with(AssertionKind::Resolve, &[]));
    let empty_without_steps = cause_column_problems(&table(&[]), &[no_steps], &[], &[]);
    assert_eq!(empty_without_steps, empty_on_driven);

    let mut outside = vectors[0].clone();
    outside.scenario_id = Some("n99-x".into());
    assert!(cause_column_problems(&table(&[]), &[outside], &[], &[]).is_empty());
}

/// The update-crypto column check ties `NoUpdateSteps` to a set without
/// update steps: it accepts `NoUpdateSteps` on such a set and `Passes` or
/// `FailsAt` on a set with steps, and refuses every other pairing, naming the
/// set and its scenario. It also refuses a `FailsAt` entry with no substring
/// or a vacuous one (blank, padded or too short), which would match almost any
/// failure, with no set needed.
#[test]
fn update_crypto_column_problems_names_each_fault() {
    const SET: &str = "regtest/k1/qgppexmy";
    fn table(update_crypto: UpdateCryptoExpectation) -> [NegativeSetExpectation; 1] {
        [NegativeSetExpectation {
            scenario: "n24",
            update_crypto,
            cause: &["x"],
            note: "",
        }]
    }
    let mut stepped = negative_vector(SET, "k1");
    stepped.scenario_id = Some("n24-x".into());
    let mut no_steps = stepped.clone();
    no_steps.update_layout = UpdateLayout::None;
    assert!(!stepped.update_layout.step_prefixes().is_empty());
    assert!(no_steps.update_layout.step_prefixes().is_empty());

    let fine = [
        (UpdateCryptoExpectation::NoUpdateSteps, &no_steps),
        (UpdateCryptoExpectation::Passes, &stepped),
        (
            UpdateCryptoExpectation::FailsAt(&["not Multikey"]),
            &stepped,
        ),
    ];
    for (expectation, v) in fine {
        assert_eq!(
            update_crypto_column_problems(&table(expectation), std::slice::from_ref(v)),
            Vec::<String>::new(),
            "{expectation:?}"
        );
    }

    let wrong = [
        (UpdateCryptoExpectation::NoUpdateSteps, &stepped),
        (UpdateCryptoExpectation::Passes, &no_steps),
        (
            UpdateCryptoExpectation::FailsAt(&["not Multikey"]),
            &no_steps,
        ),
    ];
    for (expectation, v) in wrong {
        let problems = update_crypto_column_problems(&table(expectation), std::slice::from_ref(v));
        assert_eq!(problems.len(), 1, "{expectation:?}: {problems:?}");
        assert!(
            problems[0].contains(SET)
                && problems[0].contains("(n24)")
                && problems[0].contains("NoUpdateSteps exactly when the set ships no update steps"),
            "{expectation:?}: {problems:?}"
        );
    }

    let vacuous: [(&'static [&'static str], &str); 8] = [
        (
            &[],
            "update-crypto FailsAt needs at least one substring; an empty list matches any failure",
        ),
        (
            &[""],
            "update-crypto FailsAt substring \"\" matches any failure",
        ),
        (
            &["not Multikey", ""],
            "update-crypto FailsAt substring \"\" matches any failure",
        ),
        (
            &[" "],
            "update-crypto FailsAt substring \" \" matches any failure",
        ),
        (
            &[":"],
            "update-crypto FailsAt substring \":\" matches any failure",
        ),
        (
            &["hash"],
            "update-crypto FailsAt substring \"hash\" matches any failure",
        ),
        (
            &[" update sourceHash"],
            "update-crypto FailsAt substring \" update sourceHash\" matches any failure",
        ),
        (
            &["update sourceHash", ":"],
            "update-crypto FailsAt substring \":\" matches any failure",
        ),
    ];
    for (subs, want) in vacuous {
        let problems =
            update_crypto_column_problems(&table(UpdateCryptoExpectation::FailsAt(subs)), &[]);
        assert_eq!(problems.len(), 1, "{subs:?}: {problems:?}");
        assert!(
            problems[0].contains("n24") && problems[0].contains(want),
            "{subs:?}: {problems:?}"
        );
    }
}

/// The lookup finds an entry by the scenario prefix of the set's scenario id,
/// and gives `None` for a scenario the table does not name and for a set with
/// no scenario id: the lookup never invents an expectation.
#[test]
fn negative_set_expectation_is_none_outside_the_table() {
    const TABLE: &[NegativeSetExpectation] = &[
        NegativeSetExpectation {
            scenario: "n10",
            update_crypto: UpdateCryptoExpectation::FailsAt(&["x"]),
            cause: &["x"],
            note: "",
        },
        NegativeSetExpectation {
            scenario: "n24",
            update_crypto: UpdateCryptoExpectation::Passes,
            cause: &["y"],
            note: "",
        },
    ];
    let mut v = negative_vector("regtest/k1/qgppexmy", "k1");

    v.scenario_id = Some("n99-x".into());
    assert!(negative_set_expectation(TABLE, &v).is_none());

    v.scenario_id = Some("n24-x".into());
    let entry = negative_set_expectation(TABLE, &v).expect("n24 has an entry");
    assert_eq!(entry.scenario, "n24");
    assert_eq!(entry.update_crypto, UpdateCryptoExpectation::Passes);

    v.scenario_id = None;
    assert!(negative_set_expectation(TABLE, &v).is_none());
}

/// A substring is vacuous when it is blank, padded, or carries fewer than
/// eight letters and digits, however long it is in characters; a real excerpt
/// of a failure message at or above the floor is not.
#[test]
fn vacuous_substring_rejects_blank_padded_and_short() {
    for s in [
        "",
        " ",
        ":",
        "::::::::",
        "hash",
        "failed",
        " not Multikey",
        "not Multikey ",
    ] {
        assert!(vacuous_substring(s), "{s:?} must be vacuous");
    }
    for s in [
        ", expected",
        "'/service/9'",
        "not Multikey",
        "update sourceHash",
    ] {
        assert!(!vacuous_substring(s), "{s:?} must not be vacuous");
    }
}

/// Every cause and update-crypto substring of the live expectation table is
/// strong enough to pin its failure. Needs no test-suite checkout: it reads
/// only the table.
#[test]
fn negative_set_substrings_are_not_vacuous() {
    let mut checked = 0;
    for entry in NEGATIVE_SET_EXPECTATIONS {
        for s in entry.cause {
            assert!(
                !vacuous_substring(s),
                "{}: cause {s:?} is vacuous",
                entry.scenario
            );
            checked += 1;
        }
        if let UpdateCryptoExpectation::FailsAt(subs) = entry.update_crypto {
            for s in subs {
                assert!(
                    !vacuous_substring(s),
                    "{}: update-crypto FailsAt substring {s:?} is vacuous",
                    entry.scenario
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "the table carries substrings to check");
}

// --- Error-code divergences ---------------------------------------------------

/// A one-entry divergence table for the guard tests.
const LATE: &[CodeDivergence] = &[CodeDivergence {
    vector_code: "LATE_PUBLISHING_ERROR",
    spec_code: "LATE_PUBLISHING",
    scenario: None,
    issue: "x",
}];

/// A driven set whose main resolve pair expects `code`.
fn negative_main(id: &str, kind: &str, code: &str) -> Vector {
    let mut v = synthetic_vector(id, kind);
    v.outcome = Outcome::Error {
        code: code.to_string(),
    };
    v.delivery.negative = true;
    v
}

/// A listed vector code maps to the specification's code.
#[test]
fn divergence_maps_a_listed_code_to_the_spec_code() {
    assert_eq!(
        expected_emitted_code("LATE_PUBLISHING_ERROR", None, LATE),
        "LATE_PUBLISHING"
    );
}

/// An unlisted code is expected verbatim, and an empty table changes nothing.
#[test]
fn divergence_leaves_an_unlisted_code_alone() {
    assert_eq!(expected_emitted_code("NOT_FOUND", None, LATE), "NOT_FOUND");
    assert_eq!(
        expected_emitted_code("LATE_PUBLISHING_ERROR", None, &[]),
        "LATE_PUBLISHING_ERROR"
    );
}

/// An entry no vector records is reported by name and told to go.
#[test]
fn divergence_unused_by_any_negative_case_is_reported() {
    let vectors = vec![synthetic_vector("regtest/k1/qgpakaw4", "k1")];
    let rows = unused_divergences(&vectors, &[], LATE);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("LATE_PUBLISHING_ERROR")
            && rows[0].contains("LATE_PUBLISHING (x)")
            && rows[0].contains("delete the entry"),
        "{}",
        rows[0]
    );

    // A negative set with a different code does not use it either.
    let other = vec![negative_main("regtest/k1/qgpakaw4", "k1", "NOT_FOUND")];
    assert_eq!(unused_divergences(&other, &[], LATE).len(), 1);
}

/// A driven main pair recording the vector code is a use.
#[test]
fn divergence_used_by_a_driven_main_pair_is_not_reported() {
    let vectors = vec![negative_main(
        "regtest/k1/qgpakaw4",
        "k1",
        "LATE_PUBLISHING_ERROR",
    )];
    assert!(vectors[0].should_drive_with(AssertionKind::Resolve, &[]));
    assert!(unused_divergences(&vectors, &[], LATE).is_empty());
}

/// A driven `resolve/NN` case recording the vector code is a use, even when
/// the set's main pair is positive.
#[test]
fn divergence_used_by_a_driven_resolve_case_is_not_reported() {
    let mut v = synthetic_vector("regtest/k1/qgpakaw4", "k1");
    v.resolve_cases = vec![
        ResolveCase {
            name: "01".into(),
            outcome: positive_outcome(1),
        },
        ResolveCase {
            name: "02".into(),
            outcome: Outcome::Error {
                code: "LATE_PUBLISHING_ERROR".into(),
            },
        },
    ];
    let vectors = vec![v];
    assert!(unused_divergences(&vectors, &[], LATE).is_empty());

    // Skipping that case by hand removes the only use.
    const SKIP_CASE: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/k1/qgpakaw4",
        kind: AssertionKind::ResolveOption,
        case: Some("02"),
        reason: "stands in for a hand-written skip",
    }];
    assert_eq!(unused_divergences(&vectors, SKIP_CASE, LATE).len(), 1);
}

/// A matching outcome on a skipped row asserts nothing, so it does not keep
/// the entry alive: a set's main pair and its case, both skipped by hand.
#[test]
fn divergence_on_a_skipped_row_does_not_count_as_a_use() {
    const SKIP_BOTH: &[SkipOverride] = &[
        SkipOverride {
            vector: "mutinynet/x1/q4lqu6gr",
            kind: AssertionKind::Resolve,
            case: None,
            reason: "stands in for a hand-written skip",
        },
        SkipOverride {
            vector: "mutinynet/x1/q4lqu6gr",
            kind: AssertionKind::ResolveOption,
            case: Some("01"),
            reason: "stands in for a hand-written skip",
        },
    ];
    let mut v = negative_main("mutinynet/x1/q4lqu6gr", "x1", "LATE_PUBLISHING_ERROR");
    v.resolve_cases = vec![ResolveCase {
        name: "01".into(),
        outcome: Outcome::Error {
            code: "LATE_PUBLISHING_ERROR".into(),
        },
    }];
    assert!(!v.should_drive_with(AssertionKind::Resolve, SKIP_BOTH));
    assert!(!v.should_drive_row_with(AssertionKind::ResolveOption, Some("01"), SKIP_BOTH));
    let rows = unused_divergences(std::slice::from_ref(&v), SKIP_BOTH, LATE);
    assert_eq!(rows.len(), 1, "{rows:?}");

    // Either row driven uses it.
    for overrides in [&SKIP_BOTH[..1], &SKIP_BOTH[1..], &[]] {
        assert!(
            unused_divergences(std::slice::from_ref(&v), overrides, LATE).is_empty(),
            "{} of the two rows skipped",
            overrides.len()
        );
    }
}

/// An entry whose two codes are equal is not a divergence, and two entries for
/// one vector code give two answers; both are reported. A well-formed table
/// reports nothing.
#[test]
fn divergence_table_malformations_are_reported() {
    assert!(malformed_divergences(LATE).is_empty());
    assert!(malformed_divergences(&[]).is_empty());

    const EQUAL: &[CodeDivergence] = &[CodeDivergence {
        vector_code: "NOT_FOUND",
        spec_code: "NOT_FOUND",
        scenario: None,
        issue: "y",
    }];
    let rows = malformed_divergences(EQUAL);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("NOT_FOUND") && rows[0].contains("equal"),
        "{}",
        rows[0]
    );

    const DUPLICATE: &[CodeDivergence] = &[
        CodeDivergence {
            vector_code: "LATE_PUBLISHING_ERROR",
            spec_code: "LATE_PUBLISHING",
            scenario: None,
            issue: "x",
        },
        CodeDivergence {
            vector_code: "LATE_PUBLISHING_ERROR",
            spec_code: "INVALID_DID_UPDATE",
            scenario: None,
            issue: "z",
        },
    ];
    let rows = malformed_divergences(DUPLICATE);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("LATE_PUBLISHING_ERROR is listed 2 times"),
        "{}",
        rows[0]
    );
}

/// A one-entry table scoped to one scenario, for the scoped-entry tests.
const SCOPED: &[CodeDivergence] = &[CodeDivergence {
    vector_code: "INVALID_DID",
    spec_code: "INVALID_OPTIONS",
    scenario: Some("n99-synthetic"),
    issue: "synthetic",
}];

/// A driven set of `scenario` whose main resolve pair expects `code`.
fn negative_main_in(id: &str, kind: &str, code: &str, scenario: Option<&str>) -> Vector {
    let mut v = negative_main(id, kind, code);
    v.scenario_id = scenario.map(str::to_string);
    v
}

/// A scoped entry maps its code for its own scenario only: another scenario,
/// a vector with no scenario, and the same scenario with another code keep the
/// vector's code. An unscoped entry for another code still maps globally.
#[test]
fn a_scoped_divergence_maps_only_its_scenario() {
    assert_eq!(
        expected_emitted_code("INVALID_DID", Some("n99-synthetic"), SCOPED),
        "INVALID_OPTIONS"
    );
    assert_eq!(
        expected_emitted_code("INVALID_DID", Some("n98-synthetic"), SCOPED),
        "INVALID_DID"
    );
    assert_eq!(
        expected_emitted_code("INVALID_DID", None, SCOPED),
        "INVALID_DID"
    );
    assert_eq!(
        expected_emitted_code("NOT_FOUND", Some("n99-synthetic"), SCOPED),
        "NOT_FOUND"
    );

    const BOTH: &[CodeDivergence] = &[
        CodeDivergence {
            vector_code: "LATE_PUBLISHING_ERROR",
            spec_code: "LATE_PUBLISHING",
            scenario: None,
            issue: "x",
        },
        CodeDivergence {
            vector_code: "INVALID_DID",
            spec_code: "INVALID_OPTIONS",
            scenario: Some("n99-synthetic"),
            issue: "synthetic",
        },
    ];
    for scenario in [None, Some("n99-synthetic"), Some("n98-synthetic")] {
        assert_eq!(
            expected_emitted_code("LATE_PUBLISHING_ERROR", scenario, BOTH),
            "LATE_PUBLISHING",
            "{scenario:?}"
        );
    }
    assert_eq!(
        expected_emitted_code("INVALID_DID", Some("n99-synthetic"), BOTH),
        "INVALID_OPTIONS"
    );
    assert_eq!(
        expected_emitted_code("INVALID_DID", Some("n98-synthetic"), BOTH),
        "INVALID_DID"
    );
}

/// A scoped entry is used only by a driven row of its own scenario that
/// records its code: a row of another scenario or of none does not use it, a
/// skipped row of its scenario does not either, and a driven `resolve/NN` case
/// of its scenario does.
#[test]
fn a_scoped_divergence_used_by_another_scenario_is_unused() {
    let other = vec![
        negative_main_in(
            "regtest/x1/qgpakaw4",
            "x1",
            "INVALID_DID",
            Some("n98-synthetic"),
        ),
        negative_main_in("signet/x1/qgpakaw4", "x1", "INVALID_DID", None),
    ];
    let rows = unused_divergences(&other, &[], SCOPED);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("INVALID_DID -> INVALID_OPTIONS (synthetic)")
            && rows[0].contains("in scenario n99-synthetic")
            && rows[0].contains("delete the entry"),
        "{}",
        rows[0]
    );

    let own = negative_main_in(
        "regtest/x1/qgpakaw4",
        "x1",
        "INVALID_DID",
        Some("n99-synthetic"),
    );
    assert!(unused_divergences(std::slice::from_ref(&own), &[], SCOPED).is_empty());

    // Its own scenario recording another code does not use it.
    let wrong_code = negative_main_in(
        "regtest/x1/qgpakaw4",
        "x1",
        "NOT_FOUND",
        Some("n99-synthetic"),
    );
    assert_eq!(
        unused_divergences(std::slice::from_ref(&wrong_code), &[], SCOPED).len(),
        1
    );

    const SKIP_MAIN: &[SkipOverride] = &[SkipOverride {
        vector: "regtest/x1/qgpakaw4",
        kind: AssertionKind::Resolve,
        case: None,
        reason: "stands in for a hand-written skip",
    }];
    assert!(!own.should_drive_with(AssertionKind::Resolve, SKIP_MAIN));
    assert_eq!(
        unused_divergences(std::slice::from_ref(&own), SKIP_MAIN, SCOPED).len(),
        1
    );

    // A driven case of its scenario uses it, the set's main pair positive.
    let mut case = synthetic_vector("regtest/x1/qgpakaw4", "x1");
    case.scenario_id = Some("n99-synthetic".into());
    case.resolve_cases = vec![ResolveCase {
        name: "01".into(),
        outcome: Outcome::Error {
            code: "INVALID_DID".into(),
        },
    }];
    assert!(unused_divergences(std::slice::from_ref(&case), &[], SCOPED).is_empty());
    case.scenario_id = Some("n98-synthetic".into());
    assert_eq!(
        unused_divergences(std::slice::from_ref(&case), &[], SCOPED).len(),
        1
    );
}

/// Two entries for one code and one scenario give two answers, and a scoped
/// entry for a code that also has an unscoped entry overlaps it; both are
/// reported. Entries for one code in two different scenarios are well formed.
#[test]
fn malformed_divergences_reports_a_duplicate_scope_and_an_overlap() {
    assert!(malformed_divergences(SCOPED).is_empty());

    const TWO_SCENARIOS: &[CodeDivergence] = &[
        CodeDivergence {
            vector_code: "INVALID_DID",
            spec_code: "INVALID_OPTIONS",
            scenario: Some("n99-synthetic"),
            issue: "synthetic",
        },
        CodeDivergence {
            vector_code: "INVALID_DID",
            spec_code: "INVALID_DID_DOCUMENT",
            scenario: Some("n98-synthetic"),
            issue: "synthetic",
        },
    ];
    assert!(malformed_divergences(TWO_SCENARIOS).is_empty());

    const DUPLICATE_SCOPE: &[CodeDivergence] = &[
        CodeDivergence {
            vector_code: "INVALID_DID",
            spec_code: "INVALID_OPTIONS",
            scenario: Some("n99-synthetic"),
            issue: "synthetic",
        },
        CodeDivergence {
            vector_code: "INVALID_DID",
            spec_code: "INVALID_DID_DOCUMENT",
            scenario: Some("n99-synthetic"),
            issue: "synthetic",
        },
    ];
    let rows = malformed_divergences(DUPLICATE_SCOPE);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("INVALID_DID is listed 2 times for scenario n99-synthetic"),
        "{}",
        rows[0]
    );

    const OVERLAP: &[CodeDivergence] = &[
        CodeDivergence {
            vector_code: "INVALID_DID",
            spec_code: "INVALID_OPTIONS",
            scenario: None,
            issue: "global",
        },
        CodeDivergence {
            vector_code: "INVALID_DID",
            spec_code: "INVALID_DID_DOCUMENT",
            scenario: Some("n99-synthetic"),
            issue: "synthetic",
        },
    ];
    let rows = malformed_divergences(OVERLAP);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("for scenario n99-synthetic overlaps the unscoped entry for INVALID_DID"),
        "{}",
        rows[0]
    );
}

/// The live table is well formed and every entry in it is used by a driven
/// negative case of the checked-out suite.
#[test]
fn live_error_code_divergences_are_used_and_well_formed() {
    let malformed = malformed_divergences(ERROR_CODE_DIVERGENCES);
    assert!(
        malformed.is_empty(),
        "malformed ERROR_CODE_DIVERGENCES entries:\n{}",
        malformed.join("\n")
    );

    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(!vectors.is_empty());
    let unused = unused_divergences(&vectors, SKIP_OVERRIDES, ERROR_CODE_DIVERGENCES);
    assert!(
        unused.is_empty(),
        "unused ERROR_CODE_DIVERGENCES entries:\n{}",
        unused.join("\n")
    );
}

/// A one-entry outcome table for the synthetic scenario of these tests.
const SYNTHETIC_OUTCOME: &[OutcomeDivergence] = &[OutcomeDivergence {
    scenario: "n99-synthetic",
    vector_code: "INVALID_DID_UPDATE",
    version_id: 2,
    issue: "synthetic",
}];

/// An outcome divergence is used only by a driven Resolve row of its own
/// scenario recording its code: a row of another scenario, a row of its
/// scenario recording another code and a skipped row do not use it, and a
/// driven `resolve/NN` case of its scenario does. The unused entry is reported
/// naming its scenario, code and issue.
#[test]
fn an_unused_outcome_divergence_is_reported() {
    const SET: &str = "regtest/k1/qgpq3zd0";
    let own = negative_main_in(SET, "k1", "INVALID_DID_UPDATE", Some("n99-synthetic"));
    assert!(
        unused_outcome_divergences(std::slice::from_ref(&own), &[], SYNTHETIC_OUTCOME).is_empty()
    );
    assert_eq!(
        outcome_divergence_rows(std::slice::from_ref(&own), &[], &SYNTHETIC_OUTCOME[0]),
        [RowKey::set(SET)]
    );

    let other = negative_main_in(SET, "k1", "INVALID_DID_UPDATE", Some("n98-synthetic"));
    let rows = unused_outcome_divergences(std::slice::from_ref(&other), &[], SYNTHETIC_OUTCOME);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains(
            "n99-synthetic records INVALID_DID_UPDATE where synthetic resolves at \
                          versionId 2"
        ) && rows[0].contains("delete the entry"),
        "{}",
        rows[0]
    );

    let wrong_code = negative_main_in(SET, "k1", "NOT_FOUND", Some("n99-synthetic"));
    assert_eq!(
        unused_outcome_divergences(std::slice::from_ref(&wrong_code), &[], SYNTHETIC_OUTCOME).len(),
        1
    );

    const SKIP_MAIN: &[SkipOverride] = &[SkipOverride {
        vector: SET,
        kind: AssertionKind::Resolve,
        case: None,
        reason: "stands in for a hand-written skip",
    }];
    assert!(!own.should_drive_with(AssertionKind::Resolve, SKIP_MAIN));
    assert_eq!(
        unused_outcome_divergences(std::slice::from_ref(&own), SKIP_MAIN, SYNTHETIC_OUTCOME).len(),
        1
    );

    let mut case = synthetic_vector(SET, "k1");
    case.scenario_id = Some("n99-synthetic".into());
    case.resolve_cases = vec![ResolveCase {
        name: "01".into(),
        outcome: Outcome::Error {
            code: "INVALID_DID_UPDATE".into(),
        },
    }];
    assert_eq!(
        outcome_divergence_rows(std::slice::from_ref(&case), &[], &SYNTHETIC_OUTCOME[0]),
        [RowKey::case(SET, "01")]
    );
    assert!(
        unused_outcome_divergences(std::slice::from_ref(&case), &[], SYNTHETIC_OUTCOME).is_empty()
    );
}

/// A scenario listed twice, and a scenario that also has a scoped code
/// divergence, are reported; one entry beside the live code divergences, and
/// two scenarios with one entry each beside a code divergence scoped to a
/// third, are well formed.
#[test]
fn malformed_outcome_divergences_are_reported() {
    assert!(malformed_outcome_divergences(SYNTHETIC_OUTCOME, ERROR_CODE_DIVERGENCES).is_empty());
    const TWO_SCENARIOS: &[OutcomeDivergence] = &[
        OutcomeDivergence {
            scenario: "n97-synthetic",
            vector_code: "INVALID_DID_UPDATE",
            version_id: 2,
            issue: "synthetic",
        },
        OutcomeDivergence {
            scenario: "n98-synthetic",
            vector_code: "INVALID_DID_UPDATE",
            version_id: 3,
            issue: "synthetic",
        },
    ];
    assert!(malformed_outcome_divergences(TWO_SCENARIOS, SCOPED).is_empty());

    const DUPLICATE: &[OutcomeDivergence] = &[
        OutcomeDivergence {
            scenario: "n98-synthetic",
            vector_code: "INVALID_DID_UPDATE",
            version_id: 2,
            issue: "synthetic",
        },
        OutcomeDivergence {
            scenario: "n98-synthetic",
            vector_code: "NOT_FOUND",
            version_id: 2,
            issue: "synthetic",
        },
    ];
    let rows = malformed_outcome_divergences(DUPLICATE, &[]);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("n98-synthetic is listed 2 times"),
        "{}",
        rows[0]
    );

    let rows = malformed_outcome_divergences(SYNTHETIC_OUTCOME, SCOPED_SAME);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].contains("n99-synthetic (synthetic) also has a scoped code divergence"),
        "{}",
        rows[0]
    );
}

/// A code divergence scoped to the scenario of [`SYNTHETIC_OUTCOME`].
const SCOPED_SAME: &[CodeDivergence] = &[CodeDivergence {
    vector_code: "INVALID_DID_UPDATE",
    spec_code: "INVALID_DID_DOCUMENT",
    scenario: Some("n99-synthetic"),
    issue: "synthetic",
}];

/// A set an outcome divergence holds to the specification's resolve has a
/// driven Resolve row with no rejection to describe: its cause list must be
/// empty, and a non-empty one is reported. Without the divergence, or with one
/// for another code, the same empty list on the same driven row is reported
/// by the ordinary rule.
#[test]
fn an_outcome_divergent_scenario_must_have_no_cause() {
    const SET: &str = "regtest/k1/qgpq3zd0";
    fn table(cause: &'static [&'static str]) -> [NegativeSetExpectation; 1] {
        [NegativeSetExpectation {
            scenario: "n99",
            update_crypto: UpdateCryptoExpectation::Passes,
            cause,
            note: "",
        }]
    }
    let v = negative_main_in(SET, "k1", "INVALID_DID_UPDATE", Some("n99-synthetic"));
    assert!(v.should_drive_with(AssertionKind::Resolve, &[]));
    let vectors = [v];

    assert!(cause_column_problems(&table(&[]), &vectors, &[], SYNTHETIC_OUTCOME).is_empty());

    let listed = cause_column_problems(&table(&["not Multikey"]), &vectors, &[], SYNTHETIC_OUTCOME);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(
        listed[0].contains(SET)
            && listed[0].contains("(n99)")
            && listed[0].contains(
                "cause list must be empty for a set an outcome divergence holds to the \
                 specification's resolve"
            ),
        "{listed:?}"
    );

    const OTHER_CODE: &[OutcomeDivergence] = &[OutcomeDivergence {
        scenario: "n99-synthetic",
        vector_code: "NOT_FOUND",
        version_id: 2,
        issue: "synthetic",
    }];
    for outcomes in [&[][..], OTHER_CODE] {
        let problems = cause_column_problems(&table(&[]), &vectors, &[], outcomes);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0]
                .contains("cause list must be empty exactly when the Resolve row is not driven"),
            "{problems:?}"
        );
    }
}

/// The target of an outcome divergence is the last update's
/// `signedUpdate.targetHash`, decoded: the last numbered step's for a
/// numbered layout. A set with no update step, a missing output file and a
/// missing or malformed member are refused naming the set and the file.
#[test]
fn outcome_target_hash_reads_the_last_update() {
    let options = discover_in(&Corpus::synthetic("options"));
    let mut v = options[0].clone();
    assert_eq!(
        v.update_layout,
        UpdateLayout::Numbered(vec!["01".into(), "02".into(), "03".into()])
    );
    let hash = |encoded: &str| {
        use base64::Engine as _;
        Sha256Hash::try_from(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .expect("base64url"),
        )
        .expect("32 bytes")
    };
    assert_eq!(
        outcome_target_hash(&v),
        Ok(hash("lk-yabSFZlzOm8aE6SSrlkaA9GVdsdvnUhlve0-ZB78"))
    );
    v.update_layout = UpdateLayout::Numbered(vec!["01".into()]);
    assert_eq!(
        outcome_target_hash(&v),
        Ok(hash("onPyFbTp17LEn8bT-4YJjBAbFzYzCXn7bk2WLMqbApU"))
    );

    v.update_layout = UpdateLayout::None;
    let err = outcome_target_hash(&v).expect_err("no update step");
    assert!(
        err.contains(&v.id) && err.contains("ships no update step"),
        "{err}"
    );

    v.update_layout = UpdateLayout::Flat;
    let err = outcome_target_hash(&v).expect_err("no flat update file");
    assert!(
        err.contains(&format!("{}/update/output.json", v.id)) && err.contains("missing"),
        "{err}"
    );

    v.update_layout = UpdateLayout::Numbered(vec!["99".into()]);
    let err = outcome_target_hash(&v).expect_err("no such step");
    assert!(
        err.contains(&format!("{}/update/99/output.json", v.id)),
        "{err}"
    );

    let root = TempRoot::new("outcome-target-hash");
    std::fs::create_dir_all(root.0.join("update")).unwrap();
    v.dir = root.0.clone();
    v.update_layout = UpdateLayout::Flat;
    for (output, want) in [
        ("{", "not valid JSON"),
        (
            r#"{"signedUpdate": {}}"#,
            "signedUpdate.targetHash is missing or not a string",
        ),
        (
            r#"{"signedUpdate": {"targetHash": 1}}"#,
            "signedUpdate.targetHash is missing or not a string",
        ),
        (
            r#"{"signedUpdate": {"targetHash": "k-7q7Y+zerO9"}}"#,
            "signedUpdate.targetHash is not base64url",
        ),
        (
            r#"{"signedUpdate": {"targetHash": "AAAA"}}"#,
            "signedUpdate.targetHash is not a SHA-256 hash",
        ),
    ] {
        std::fs::write(root.0.join("update/output.json"), output).unwrap();
        let err = outcome_target_hash(&v).expect_err(output);
        assert!(
            err.contains(&format!("{}/update/output.json", v.id)) && err.contains(want),
            "{output}: {err}"
        );
    }
}

/// The live outcome table is well formed and every entry in it is used by a
/// driven Resolve row of the checked-out suite; the rows each entry holds are
/// printed.
#[test]
fn the_live_outcome_divergences_are_used_and_well_formed() {
    let malformed = malformed_outcome_divergences(OUTCOME_DIVERGENCES, ERROR_CODE_DIVERGENCES);
    assert!(
        malformed.is_empty(),
        "malformed OUTCOME_DIVERGENCES entries:\n{}",
        malformed.join("\n")
    );

    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(!vectors.is_empty());
    let unused = unused_outcome_divergences(&vectors, SKIP_OVERRIDES, OUTCOME_DIVERGENCES);
    assert!(
        unused.is_empty(),
        "unused OUTCOME_DIVERGENCES entries:\n{}",
        unused.join("\n")
    );
    for d in OUTCOME_DIVERGENCES {
        let rows = outcome_divergence_rows(&vectors, SKIP_OVERRIDES, d);
        eprintln!(
            "outcome divergence {} ({}): {} driven Resolve rows",
            d.scenario,
            d.issue,
            rows.len()
        );
    }
}
