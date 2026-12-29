//! The resolve drivers over the synthetic corpora of `fixtures/layout/`:
//! options, late codes, forks, and withheld updates and genesis documents.

use super::*;

/// The set of the `options` synthetic corpus: the minted four-version
/// mutinynet chain reshaped into the regenerated layout, with eleven
/// `resolve/NN/` cases (see `fixtures/layout/README.md`).
const OPTIONS_SET: &str = "mutinynet/k1/q5pew2jc";

/// The `options` corpus, discovered. It lives in this repository, so it
/// never skips: an absent or empty corpus is a failure.
fn options_vectors() -> Vec<Vector> {
    let vectors = discover_in(&Corpus::synthetic("options"));
    assert_eq!(
        vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
        [OPTIONS_SET],
        "the options corpus holds exactly its one set"
    );
    vectors
}

/// The outcome of case `name` of the options set, for mutation.
fn case_outcome<'a>(vectors: &'a mut [Vector], name: &str) -> &'a mut Outcome {
    &mut vectors[0]
        .resolve_cases
        .iter_mut()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("the options set has a resolve/{name} case"))
        .outcome
}

/// The recorded `confirmations` of a positive outcome, for mutation.
fn recorded_confirmations(outcome: &mut Outcome) -> &mut Option<u64> {
    match outcome {
        Outcome::Positive { confirmations, .. } => confirmations,
        Outcome::Error { code } => panic!("expected a positive outcome, found error {code}"),
    }
}

/// The options corpus end to end: derivation, the main resolve pair and all
/// eleven option cases driven off the replayed minted chain, and the ledger
/// invariants over the corpus.
///
/// The genesis-key, update-crypto and end-state drivers are not called: the
/// reshaped set carries no minting secret. That those rows are CLASSIFIED
/// as driven is asserted here; the drivers themselves run on the checked-out
/// suite.
#[test]
fn synthetic_options_corpus_drives_every_case() {
    let vectors = options_vectors();
    drive_derivation(&vectors, &[]);
    drive_resolve_with(&vectors, &[], &DIVERGENCES);
    drive_resolve_options_with(&vectors, &[], &DIVERGENCES);
    check_ledger_invariants(&vectors, &[]);

    let cases = expected_driven_with(AssertionKind::ResolveOption, &vectors, &[]);
    assert_eq!(
        cases.len(),
        11,
        "one resolve-option row per case: {cases:?}"
    );
    for kind in [
        AssertionKind::Derivation,
        AssertionKind::GenesisKey,
        AssertionKind::Resolve,
        AssertionKind::UpdateCrypto,
        AssertionKind::EndState,
    ] {
        assert!(
            expected_driven_with(kind, &vectors, &[]).contains(&RowKey::set(OPTIONS_SET)),
            "{OPTIONS_SET}: the {kind} row is classified as driven"
        );
    }
}

/// Drive the main pair and every positive case of each set and require the
/// resolved `confirmations` to EQUAL the recorded value. Returns the
/// `(case, recorded)` pairs checked.
fn check_exact_confirmations(vectors: &[Vector]) -> Vec<(String, Option<u64>)> {
    let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
    let mut checked = Vec::new();
    for vector in vectors {
        let fixture = replay_fixture(vector);
        let store = read_cas_store(&vector.corpus, &vector.network_dir);
        let pairs = std::iter::once(("resolve".to_string(), &vector.outcome)).chain(
            vector
                .resolve_cases
                .iter()
                .map(|case| (format!("resolve/{}", case.name), &case.outcome)),
        );
        for (case_dir, outcome) in pairs {
            let Outcome::Positive { confirmations, .. } = outcome else {
                continue;
            };
            let resolved = drive_case(
                vector,
                &case_dir,
                outcome,
                fixture.as_ref(),
                &store,
                &DIVERGENCES,
                &mut causes,
            )
            .unwrap_or_else(|| {
                panic!(
                    "{} {case_dir}: a positive outcome reports its confirmations",
                    vector.id
                )
            });
            confirmations_exact(resolved, *confirmations)
                .unwrap_or_else(|e| panic!("{} {case_dir}: {e}", vector.id));
            checked.push((case_dir, *confirmations));
        }
    }
    causes.finish();
    checked
}

/// On the pinned options set the resolver's `confirmations` EQUAL the
/// recorded ones, for the main pair and every positive case.
///
/// The corpus rule stays "at least the recorded value", because an upstream
/// set's recorded tip may lag the tip its capture is replayed at. Here the
/// replay tip is the recorded tip by construction, and the recorded values
/// were computed by hand as `tip - height + 1`, so equality is the stronger
/// and correct check: it also catches a resolver that over-reports, which
/// `>=` cannot.
#[test]
fn synthetic_options_confirmations_are_exact_at_the_pinned_tip() {
    let checked = check_exact_confirmations(&options_vectors());
    let expected: Vec<(String, Option<u64>)> = [
        ("resolve", 6),
        ("resolve/01", 0),
        ("resolve/02", 8),
        ("resolve/03", 7),
        ("resolve/05", 0),
        ("resolve/06", 8),
        ("resolve/07", 7),
        ("resolve/09", 0),
        ("resolve/10", 7),
    ]
    .into_iter()
    .map(|(case, conf)| (case.to_string(), Some(conf)))
    .collect();
    assert_eq!(
        checked, expected,
        "the main pair and every positive case, with the hand-computed confirmations"
    );
}

/// The set of the `below-min-conf` synthetic corpus: the options set's
/// chain copied at an earlier tip, where every signal sits below the
/// default `minConf` (see `fixtures/layout/README.md`).
const BELOW_MIN_CONF_SET: &str = "mutinynet/k1/q5pew2jc";

/// A positive set with `signals.json` whose main pair expects version 1
/// replays its capture, and its Resolve row passes: the walk probes, which
/// need a version past genesis, do not run on it.
#[test]
fn synthetic_signals_below_min_conf_resolve_at_genesis() {
    let vectors = discover_in(&Corpus::synthetic("below-min-conf"));
    assert_eq!(
        vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
        [BELOW_MIN_CONF_SET],
        "the below-min-conf corpus holds exactly its one set"
    );
    let vector = &vectors[0];
    assert!(!vector.is_negative() && vector.signals.is_some());
    assert_eq!(vector.expected_version_id(), Some(1));
    assert!(
        replay_fixture(vector).is_some(),
        "a set with signals.json replays its capture even at genesis"
    );
    drive_resolve_with(&vectors, &[], &DIVERGENCES);
    check_ledger_invariants(&vectors, &[]);
}

/// The walk probes run on a set expecting a version past genesis and on no
/// other: not at genesis, and not on an expected error.
#[test]
fn walk_probes_apply_only_past_genesis() {
    assert!(walk_probes_apply(&options_vectors()[0], &[]));
    assert!(!walk_probes_apply(
        &discover_in(&Corpus::synthetic("below-min-conf"))[0],
        &[]
    ));
    assert!(!walk_probes_apply(&fork_vectors("withheld")[0], &[]));
}

/// An expected error held to the specification's resolve by an outcome
/// divergence gets the walk probes when the divergence's version is past
/// genesis: not at version 1, not for a divergence of another code, and
/// not without the table.
#[test]
fn walk_probes_apply_to_an_outcome_divergent_vector_past_genesis() {
    const fn table(vector_code: &'static str, version_id: u64) -> [OutcomeDivergence; 1] {
        [OutcomeDivergence {
            scenario: "reshaped-withheld-update",
            vector_code,
            version_id,
            issue: "synthetic",
        }]
    }
    let withheld = &fork_vectors("withheld")[0];
    assert_eq!(
        withheld.outcome,
        Outcome::Error {
            code: "MISSING_UPDATE_DATA".into()
        }
    );
    assert!(walk_probes_apply(
        withheld,
        &table("MISSING_UPDATE_DATA", 2)
    ));
    assert!(!walk_probes_apply(
        withheld,
        &table("MISSING_UPDATE_DATA", 1)
    ));
    assert!(!walk_probes_apply(withheld, &table("NOT_FOUND", 2)));
    assert!(!walk_probes_apply(withheld, &[]));
}

/// A code divergence table with no outcome divergence.
const fn codes_only(codes: &'static [CodeDivergence]) -> Divergences {
    Divergences {
        codes,
        outcomes: &[],
    }
}

/// The scenario id of the options set.
const OPTIONS_SCENARIO: &str = "reshaped-clean-rotating-beacons";

/// One outcome divergence for the options set's scenario, recording
/// `INVALID_DID_UPDATE`, resolving at `version_id`.
const fn options_outcome(version_id: u64) -> [OutcomeDivergence; 1] {
    [OutcomeDivergence {
        scenario: OPTIONS_SCENARIO,
        vector_code: "INVALID_DID_UPDATE",
        version_id,
        issue: "synthetic",
    }]
}

/// Drive row `case_dir` of `vector` as if it recorded
/// `INVALID_DID_UPDATE`, under `outcomes` and no code divergence.
fn drive_as_invalid_update(
    vector: &Vector,
    case_dir: &str,
    outcomes: &'static [OutcomeDivergence],
) {
    let divergences = Divergences {
        codes: &[],
        outcomes,
    };
    let fixture = replay_fixture(vector);
    let store = read_cas_store(&vector.corpus, &vector.network_dir);
    let mut causes = CauseCheck::new(&[]);
    let outcome = Outcome::Error {
        code: "INVALID_DID_UPDATE".into(),
    };
    let confirmations = drive_case(
        vector,
        case_dir,
        &outcome,
        fixture.as_ref(),
        &store,
        &divergences,
        &mut causes,
    );
    assert_eq!(
        confirmations, None,
        "an expected error reports no confirmations"
    );
    causes.finish();
}

/// An outcome divergence holds a row that records an error to the resolve
/// the specification requires: the version it names, not deactivated, and
/// the document the vector's last update commits to.
///
/// The options set is cut to its first update (version 2) and its
/// `resolve/02` case (`versionId` 2) is driven as if it recorded
/// `INVALID_DID_UPDATE`: it passes at version 2. Each departure fails the
/// row naming the divergence: another version, a last update committing
/// to another document (the layout cut at version 3), a deactivated
/// resolve (the main pair at version 4) and an error (`resolve/04`,
/// `versionId` 9). Without a matching entry the same row is held to its
/// recorded code and fails because the resolve succeeded.
#[test]
fn an_outcome_divergence_requires_the_specified_resolve() {
    const AT_2: [OutcomeDivergence; 1] = options_outcome(2);
    const AT_3: [OutcomeDivergence; 1] = options_outcome(3);
    const AT_4: [OutcomeDivergence; 1] = options_outcome(4);
    const AT_9: [OutcomeDivergence; 1] = options_outcome(9);
    const OTHER_CODE: &[OutcomeDivergence] = &[OutcomeDivergence {
        scenario: OPTIONS_SCENARIO,
        vector_code: "NOT_FOUND",
        version_id: 2,
        issue: "synthetic",
    }];

    let full = options_vectors().remove(0);
    assert_eq!(full.scenario_id.as_deref(), Some(OPTIONS_SCENARIO));
    let mut at_2 = full.clone();
    at_2.update_layout = UpdateLayout::Numbered(vec!["01".into()]);
    let mut at_3 = full.clone();
    at_3.update_layout = UpdateLayout::Numbered(vec!["01".into(), "02".into()]);

    drive_as_invalid_update(&at_2, "resolve/02", &AT_2);
    drive_as_invalid_update(&at_3, "resolve/03", &AT_3);

    let named = "synthetic (outcome divergence reshaped-clean-rotating-beacons) requires \
                 the resolve at versionId";
    for (vector, case_dir, outcomes, want) in [
        (
            &at_2,
            "resolve/02",
            &AT_3,
            "the resolve ended at versionId 2",
        ),
        (
            &at_3,
            "resolve/02",
            &AT_2,
            "to the document the last update commits to",
        ),
        (
            &full,
            "resolve",
            &AT_4,
            "the resolved document is deactivated",
        ),
        (&full, "resolve/04", &AT_9, "got error NOT_FOUND"),
    ] {
        let message = panic_text(|| drive_as_invalid_update(vector, case_dir, outcomes));
        assert!(
            message.contains(case_dir) && message.contains(named) && message.contains(want),
            "{case_dir}: {message}"
        );
    }

    let message = panic_text(|| drive_as_invalid_update(&at_2, "resolve/02", OTHER_CODE));
    assert!(
        message.contains("expected error INVALID_DID_UPDATE")
            && message.contains("but the resolve succeeded at versionId 2"),
        "{message}"
    );
}

/// A replayed main input with no `resolutionOptions.sidecar`, as 20 sets of
/// the regenerated suite ship it.
fn replayed_input_without_sidecar() -> (serde_json::Value, ChainFixture) {
    let vectors = options_vectors();
    let mut input = vectors[0].fixture("resolve/input.json");
    input["resolutionOptions"]
        .as_object_mut()
        .expect("the main input carries resolutionOptions")
        .remove("sidecar");
    let fixture = read_chain_fixture_in(&vectors[0].corpus.chain, OPTIONS_SET);
    (input, fixture)
}

/// A replayed set may omit the sidecar: it reads as `{}`, as the capture
/// tool reads it, because the set's signals record is the gate.
#[test]
fn case_options_reads_an_absent_sidecar_as_empty_when_signals_are_recorded() {
    let (input, fixture) = replayed_input_without_sidecar();
    let options = case_options(&input, Some(&fixture), OPTIONS_SET);
    let sidecar = options
        .sidecar_data
        .expect("the sidecar is always supplied");
    assert!(
        sidecar.updates.is_empty() && sidecar.genesis_document.is_none(),
        "an absent sidecar is the empty one"
    );
    assert_eq!(options.chain_tip_height, Some(fixture.tip_height));
}

/// A resolver reporting fewer confirmations than recorded fails the row.
#[test]
fn synthetic_options_fewer_confirmations_than_recorded_fail() {
    let mut vectors = options_vectors();
    *recorded_confirmations(&mut vectors[0].outcome) = Some(7);
    let message = panic_text(|| drive_resolve_with(&vectors, &[], &codes_only(&[])));
    assert!(
        message.contains("confirmations") && message.contains('6') && message.contains('7'),
        "the failure names confirmations and both values: {message}"
    );
}

/// More confirmations than recorded pass the corpus rule but fail the
/// exact check on the pinned set: the two rules are genuinely different.
#[test]
fn synthetic_options_more_confirmations_than_recorded_fail_only_the_exact_check() {
    let mut vectors = options_vectors();
    *recorded_confirmations(&mut vectors[0].outcome) = Some(5);
    drive_resolve_with(&vectors, &[], &DIVERGENCES);
    let message = panic_text(|| {
        check_exact_confirmations(&vectors);
    });
    assert!(
        message.contains("confirmations") && message.contains('5') && message.contains('6'),
        "the exact check names confirmations and both values: {message}"
    );
}

/// The resolver's count must be the one `signals.json` gives, not merely
/// at least the recorded one: with the record's tip moved one block on,
/// the resolver's unchanged count still clears the recorded lower bound
/// but no longer equals the derived count, and the drive fails naming it.
#[test]
fn synthetic_options_confirmations_must_equal_the_count_signals_json_gives() {
    let mut vectors = options_vectors();
    vectors[0]
        .signals
        .as_mut()
        .expect("the options set carries signals.json")
        .recorded_tip += 1;
    let message = panic_text(|| drive_resolve_with(&vectors, &[], &DIVERGENCES));
    assert!(
        message.contains(OPTIONS_SET)
            && message.contains("must equal")
            && message.contains("derived from signals.json"),
        "got: {message}"
    );
}

/// A positive `resolve/NN` case that records no `confirmations` fails by
/// name: provenance from the latest signal fits only the main pair, and
/// case `02` stops at v2, two updates before it.
#[test]
fn synthetic_options_case_without_confirmations_fails_by_name() {
    let mut vectors = options_vectors();
    *recorded_confirmations(case_outcome(&mut vectors, "02")) = None;
    let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
    assert!(
        message.contains("resolve/02")
            && message.contains("must record didDocumentMetadata.confirmations"),
        "the failure names the case and the missing member, rather than a \
         provenance mismatch against the wrong block: {message}"
    );
}

/// A replayed main pair that records no `confirmations` fails by name, as a
/// case does: every replayed positive resolve records the number.
#[test]
fn synthetic_options_main_pair_without_confirmations_fails_by_name() {
    let mut vectors = options_vectors();
    *recorded_confirmations(&mut vectors[0].outcome) = None;
    let message = panic_text(|| drive_resolve_with(&vectors, &[], &codes_only(&[])));
    assert!(
        message.contains(OPTIONS_SET)
            && message.contains("must record didDocumentMetadata.confirmations"),
        "the failure names the set and the missing member: {message}"
    );
}

/// A capture missing the `/block/{hash}` body of one of its announcements
/// fails the versionTime probe naming the set and the block, rather than
/// skipping it.
#[test]
fn version_time_probe_bound_panics_naming_a_missing_block() {
    let vectors = options_vectors();
    let mut fixture = read_chain_fixture_in(&vectors[0].corpus.chain, OPTIONS_SET);
    version_time_probe_bound(&fixture, OPTIONS_SET);
    let dropped: Vec<String> = std::mem::take(&mut fixture.blocks).into_keys().collect();
    assert!(
        !dropped.is_empty(),
        "the options capture records its announcements' blocks"
    );
    let message = panic_text(|| {
        version_time_probe_bound(&fixture, OPTIONS_SET);
    });
    assert!(
        message.contains(OPTIONS_SET)
            && dropped
                .iter()
                .any(|hash| message.contains(&format!("/block/{hash}"))),
        "the failure names the set and the missing block: {message}"
    );
}

/// A negative case asserts the code: a recorded code the resolver does not
/// emit fails, naming both.
#[test]
fn synthetic_options_wrong_error_code_fails() {
    let mut vectors = options_vectors();
    *case_outcome(&mut vectors, "04") = Outcome::Error {
        code: "INVALID_DID".to_string(),
    };
    let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
    assert!(
        message.contains("NOT_FOUND") && message.contains("INVALID_DID"),
        "the failure names the emitted and the expected code: {message}"
    );
}

/// A recorded code that diverges from the specification passes only
/// through the divergence table passed in, which then asserts the
/// specification's code is emitted — and the entry counts as used.
#[test]
fn synthetic_options_error_code_maps_through_the_divergence_table() {
    const LOCAL: &[CodeDivergence] = &[CodeDivergence {
        vector_code: "NOT_FOUND_IN_VECTOR",
        spec_code: "NOT_FOUND",
        scenario: None,
        issue: "stands in for an upstream thread",
    }];
    let untouched = options_vectors();
    assert_eq!(
        unused_divergences(&untouched, &[], LOCAL).len(),
        1,
        "no case records the vector code yet, so the entry is unused"
    );

    let mut vectors = options_vectors();
    *case_outcome(&mut vectors, "04") = Outcome::Error {
        code: "NOT_FOUND_IN_VECTOR".to_string(),
    };
    drive_resolve_options_with(&vectors, &[], &codes_only(LOCAL));
    assert!(unused_divergences(&vectors, &[], LOCAL).is_empty());

    let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
    assert!(
        message.contains("NOT_FOUND_IN_VECTOR") && message.contains("got NOT_FOUND"),
        "without the entry the divergent code fails: {message}"
    );
}

/// A divergence scoped to a scenario maps a `resolve/NN/` case of a set of
/// that scenario, which inherits the set's `scenarioId`, and leaves the
/// same case of a set of another scenario to fail on the vector's code.
#[test]
fn synthetic_options_error_code_maps_through_a_scoped_divergence() {
    const SCOPED: &[CodeDivergence] = &[CodeDivergence {
        vector_code: "NOT_FOUND_IN_VECTOR",
        spec_code: "NOT_FOUND",
        scenario: Some("n99-synthetic"),
        issue: "stands in for an upstream thread",
    }];
    let mut vectors = options_vectors();
    *case_outcome(&mut vectors, "04") = Outcome::Error {
        code: "NOT_FOUND_IN_VECTOR".to_string(),
    };

    vectors[0].scenario_id = Some("n99-synthetic".to_string());
    drive_resolve_options_with(&vectors, &[], &codes_only(SCOPED));
    assert!(unused_divergences(&vectors, &[], SCOPED).is_empty());

    vectors[0].scenario_id = Some("n98-synthetic".to_string());
    let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &codes_only(SCOPED)));
    assert!(
        message.contains("NOT_FOUND_IN_VECTOR (emit NOT_FOUND_IN_VECTOR)")
            && message.contains("got NOT_FOUND"),
        "another scenario's case keeps the vector's code: {message}"
    );
    assert_eq!(unused_divergences(&vectors, &[], SCOPED).len(), 1);
}

/// A case expecting an error whose resolve succeeds fails, naming the
/// version it resolved to.
#[test]
fn synthetic_options_unexpected_success_fails() {
    let mut vectors = options_vectors();
    *case_outcome(&mut vectors, "02") = Outcome::Error {
        code: "NOT_FOUND".to_string(),
    };
    let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
    assert!(
        message.contains("resolve/02") && message.contains("versionId 2"),
        "{message}"
    );
}

/// `versionId` is compared as a string for string-encoded outputs: a
/// recorded `"02"` does not match a resolved 2.
#[test]
fn synthetic_options_version_id_is_compared_as_a_string() {
    let mut vectors = options_vectors();
    match case_outcome(&mut vectors, "02") {
        Outcome::Positive {
            version_id_string, ..
        } => *version_id_string = "02".to_string(),
        Outcome::Error { .. } => panic!("resolve/02 is positive"),
    }
    let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
    assert!(message.contains("\"02\""), "{message}");
}

/// Every replay first checks the capture against `signals.json`: a file
/// missing one of the chain's announcements fails both drivers by name.
#[test]
fn synthetic_options_signals_json_mismatch_fails_the_drive() {
    let mut vectors = options_vectors();
    vectors[0]
        .signals
        .as_mut()
        .expect("the options set carries signals.json")
        .entries
        .pop();
    for message in [
        panic_text(|| drive_resolve_with(&vectors, &[], &DIVERGENCES)),
        panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES)),
    ] {
        assert!(message.contains("signals.json"), "{message}");
    }
}

/// A hand-written skip of one option case keeps the options drivers green
/// and removes exactly that row.
#[test]
fn synthetic_options_skip_override_names_one_case() {
    const OVERRIDE: &[SkipOverride] = &[SkipOverride {
        vector: OPTIONS_SET,
        kind: AssertionKind::ResolveOption,
        case: Some("07"),
        reason: "stands in for a hand-written skip",
    }];
    let vectors = options_vectors();
    let driven = expected_driven_with(AssertionKind::ResolveOption, &vectors, OVERRIDE);
    assert_eq!(driven.len(), 10);
    assert!(!driven.contains(&RowKey::case(OPTIONS_SET, "07")));
    drive_resolve_options_with(&vectors, OVERRIDE, &DIVERGENCES);
    check_ledger_invariants(&vectors, OVERRIDE);
}

/// The set of the `late-code` and `withheld` synthetic corpora: the minted
/// regtest late-publishing fork reshaped into the regenerated layout (see
/// `fixtures/layout/README.md`).
const FORK_SET: &str = "regtest/k1/qgph42l3";

/// A negative synthetic corpus, discovered fresh: exactly the fork set.
fn fork_vectors(corpus: &str) -> Vec<Vector> {
    let vectors = discover_in(&Corpus::synthetic(corpus));
    assert_eq!(
        vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
        [FORK_SET],
        "the {corpus} corpus holds exactly its one set"
    );
    vectors
}

/// The late-code set records `LATE_PUBLISHING_ERROR`. Through the
/// divergence entry its Resolve row is driven off the replayed fork and
/// asserts the resolver emits `LATE_PUBLISHING`, and the entry counts as
/// used.
///
/// The genesis-key, update-crypto and end-state drivers are not called on
/// synthetic corpora: the reshaped sets carry no signing key, and those
/// rows are driven on the checked-out suite.
#[test]
fn synthetic_late_code_asserts_the_specification_code() {
    let vectors = fork_vectors("late-code");
    assert!(vectors[0].is_negative());
    drive_derivation(&vectors, &[]);
    drive_resolve_with(&vectors, &[], &DIVERGENCES);
    check_ledger_invariants(&vectors, &[]);
    let unused = unused_divergences(&vectors, &[], DIVERGENCES.codes);
    assert!(
        !unused
            .iter()
            .any(|row| row.contains("LATE_PUBLISHING_ERROR")),
        "the late-code Resolve row uses the late-publishing entry: {unused:?}"
    );
}

/// Without the divergence entry the late-code row fails, naming the
/// recorded code and the one the resolver emitted: the mapping is
/// load-bearing, not decorative.
#[test]
fn synthetic_late_code_fails_without_its_divergence() {
    let vectors = fork_vectors("late-code");
    let message = panic_text(|| drive_resolve_with(&vectors, &[], &codes_only(&[])));
    assert!(
        message.contains("expected error LATE_PUBLISHING_ERROR")
            && message.contains("got LATE_PUBLISHING"),
        "the failure names both codes: {message}"
    );
}

/// On both negative sets the end-state row skips as expected-error, and
/// nothing else; derivation, genesis-key, update-crypto and resolve stay
/// classified as driven. The genesis-key and update-crypto rows are
/// classification only: the set carries no signing key, and those drivers
/// are not called on synthetic corpora.
#[test]
fn synthetic_negative_sets_skip_update_rows_as_expected_error() {
    for corpus in ["late-code", "withheld"] {
        let vectors = fork_vectors(corpus);
        assert_eq!(
            vectors[0].skip_reasons_with(AssertionKind::EndState, &[]),
            BTreeSet::from([SkipReason::ExpectedError]),
            "{corpus}: the end-state row skips as an expected error"
        );
        assert!(
            expected_driven_with(AssertionKind::EndState, &vectors, &[]).is_empty(),
            "{corpus}: no end-state row is driven"
        );
        for kind in [
            AssertionKind::Derivation,
            AssertionKind::GenesisKey,
            AssertionKind::UpdateCrypto,
            AssertionKind::Resolve,
        ] {
            assert!(
                expected_driven_with(kind, &vectors, &[]).contains(&RowKey::set(FORK_SET)),
                "{corpus}: the {kind} row is classified as driven"
            );
        }
        assert!(
            expected_driven_with(AssertionKind::ResolveOption, &vectors, &[]).is_empty(),
            "{corpus}: the set has no resolve cases"
        );
    }
}

/// The withheld set has the files of a CAS-announced update set — update
/// steps and a sidecar without `updates` — but its expected error makes it
/// negative, so it is not read as CAS. Its Resolve row is driven and the
/// resolver emits `MISSING_UPDATE_DATA` off the replayed fork, with the
/// production divergence table.
#[test]
fn synthetic_withheld_update_is_negative_not_cas() {
    let vectors = fork_vectors("withheld");
    let delivery = vectors[0].delivery;
    assert!(
        delivery.negative,
        "an expected error makes the set negative"
    );
    assert_ne!(
        delivery.announcement,
        Some(AnnouncementDelivery::Cas),
        "a negative set is never read as CAS-announced"
    );
    assert!(
        vectors[0]
            .skip_reasons_with(AssertionKind::Resolve, &[])
            .is_empty(),
        "the withheld Resolve row carries no skip reason"
    );
    drive_derivation(&vectors, &[]);
    drive_resolve_with(&vectors, &[], &DIVERGENCES);
    check_ledger_invariants(&vectors, &[]);

    // The same drive fails if the resolver's code is not the recorded one.
    let mut wrong = fork_vectors("withheld");
    wrong[0].outcome = Outcome::Error {
        code: "LATE_PUBLISHING".to_string(),
    };
    let message = panic_text(|| drive_resolve_with(&wrong, &[], &DIVERGENCES));
    assert!(
        message.contains("got MISSING_UPDATE_DATA"),
        "the failure names the emitted code: {message}"
    );
}

/// The set of the `withheld-genesis` synthetic corpus: an external set with
/// no sidecar `genesisDocument`, expecting `MISSING_GENESIS_DOCUMENT`.
const WITHHELD_GENESIS_SET: &str = "mutinynet/x1/qh66uy2s";

/// An external set that withholds its genesis document on purpose has the
/// files of a CAS-genesis set; only its expected error tells them apart.
/// Its Resolve row is classified negative, driven with no genesis source,
/// and asserts the resolver's `MISSING_GENESIS_DOCUMENT` — it is not left
/// unclassified.
#[test]
fn synthetic_withheld_genesis_is_driven_not_unclassified() {
    let vectors = discover_in(&Corpus::synthetic("withheld-genesis"));
    assert_eq!(
        vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
        [WITHHELD_GENESIS_SET],
        "the withheld-genesis corpus holds exactly its one set"
    );
    let vector = &vectors[0];
    assert!(vector.is_negative() && !vector.has_sidecar_genesis_document);
    assert_eq!(vector.delivery.genesis, GenesisDelivery::Sidecar);
    assert!(
        vector.is_drivable(AssertionKind::Resolve)
            && vector
                .skip_reasons_with(AssertionKind::Resolve, &[])
                .is_empty(),
        "the Resolve row is drivable and carries no skip reason"
    );
    drive_derivation(&vectors, &[]);
    drive_resolve_with(&vectors, &[], &DIVERGENCES);
    check_ledger_invariants(&vectors, &[]);

    // The drive asserts the code: a different recorded code fails.
    let mut wrong = vectors.clone();
    wrong[0].outcome = Outcome::Error {
        code: "INVALID_DID".to_string(),
    };
    let message = panic_text(|| drive_resolve_with(&wrong, &[], &DIVERGENCES));
    assert!(
        message.contains("got MISSING_GENESIS_DOCUMENT"),
        "the failure names the emitted code: {message}"
    );
}

/// A positive external set with no sidecar `genesisDocument` is driven: its
/// genesis is CAS-delivered, and the driver answers the resolver's request
/// for it from the network's CAS store. The shapes corpus ships no store,
/// so driving it fails naming the missing object rather than skipping.
#[test]
fn a_positive_external_set_without_a_sidecar_genesis_is_drivable_from_the_cas_store() {
    let shapes = discover_in(&Corpus::synthetic("shapes"));
    let cas_genesis = shapes
        .iter()
        .find(|v| v.id == WITHHELD_GENESIS_SET)
        .expect("the shapes corpus holds the CAS-genesis set");
    assert!(!cas_genesis.is_negative() && !cas_genesis.has_sidecar_genesis_document);
    assert_eq!(cas_genesis.delivery.genesis, GenesisDelivery::Cas);
    assert!(cas_genesis.is_drivable(AssertionKind::Resolve));
    assert!(cas_genesis.is_drivable(AssertionKind::ResolveOption));
    assert!(cas_genesis.should_drive_with(AssertionKind::Resolve, &[]));

    // A missing object is a named failure, never a skip.
    let only = std::slice::from_ref(cas_genesis);
    let message = panic_text(|| drive_resolve_with(only, &[], &DIVERGENCES));
    assert!(
        message.contains(WITHHELD_GENESIS_SET) && message.contains("MISSING_GENESIS_DOCUMENT"),
        "the failure names the set and the resolver's error: {message}"
    );
}

/// A divergence entry that no driven negative case records is reported by
/// the guard: the options corpus records no `LATE_PUBLISHING_ERROR` and
/// has no set of the n04 scenario, so every live entry is reported.
#[test]
fn synthetic_unused_divergence_is_reported() {
    let unused = unused_divergences(&options_vectors(), &[], DIVERGENCES.codes);
    assert_eq!(unused.len(), DIVERGENCES.codes.len(), "{unused:?}");
    for d in DIVERGENCES.codes {
        assert!(
            unused
                .iter()
                .any(|row| row.contains(d.vector_code) && row.contains(d.issue)),
            "{} ({}) is reported: {unused:?}",
            d.vector_code,
            d.issue
        );
    }
}

/// A hand-written skip of one negative resolve case removes exactly that
/// row: the drivers and the ledger checks stay green, ten cases stay
/// driven, and the coverage summary counts the skipped row and prints its
/// reason.
#[test]
fn a_skip_override_on_one_resolve_case_keeps_the_drivers_green() {
    const REASON: &str = "stands in for a hand-written skip of one resolve case";
    const OVERRIDE: &[SkipOverride] = &[SkipOverride {
        vector: OPTIONS_SET,
        kind: AssertionKind::ResolveOption,
        case: Some("04"),
        reason: REASON,
    }];
    let vectors = options_vectors();

    let driven = expected_driven_with(AssertionKind::ResolveOption, &vectors, OVERRIDE);
    assert_eq!(driven.len(), 10, "{driven:?}");
    assert!(!driven.contains(&RowKey::case(OPTIONS_SET, "04")));
    drive_resolve_with(&vectors, OVERRIDE, &DIVERGENCES);
    drive_resolve_options_with(&vectors, OVERRIDE, &DIVERGENCES);
    check_ledger_invariants(&vectors, OVERRIDE);

    let summary = render_summary_with(&vectors, OVERRIDE);
    let row: Vec<&str> = summary
        .lines()
        .find(|line| line.trim_start().starts_with("resolve-option "))
        .unwrap_or_else(|| panic!("the summary has a resolve-option row:\n{summary}"))
        .split_whitespace()
        .collect();
    assert_eq!(row, ["resolve-option", "10", "1"], "{summary}");
    assert!(summary.contains(REASON), "{summary}");
}
