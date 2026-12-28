//! The resolve and resolve-option drivers.

use super::*;

/// RESOLVE driver: for EVERY vector discovered under `test-suite/` at
/// runtime, validate the `resolve/output.json` metadata whitelist, and for
/// the rows the ledger expects driven, drive the FSM to its terminal state
/// and assert the resolved `didDocument` equals
/// `resolve/output.json.didDocument`.
///
/// A genesis-era row is driven with empty beacon responses. A PAST-GENESIS
/// row is driven from this repository's captured chain snapshot for that
/// vector (`fixtures/chain/`), served round by round through
/// [`drive_to_resolved_from_capture`]. Both are the same assertion kind and
/// the same claim — "this vector resolves to its expected output"; where the
/// beacon transactions came from is a driver detail, not a second kind of
/// coverage.
///
/// TWO SCOPES, deliberately different. WELL-FORMEDNESS checks run for every
/// discovered vector, driven or not — a schema drift anywhere in the suite
/// is worth catching, and no maintainer decision could make a malformed
/// fixture acceptable. POLICY checks — the ones a maintainer might
/// legitimately want to record as a classified skip — sit BELOW the drive
/// gate, so a `SKIP_OVERRIDES` entry can reach them. The `versionId`
/// encoding pin is the concrete case: placed above the gate, an upstream
/// vector on a new network carrying the known encoding defect would turn the
/// suite red with no way to record it as a skipped row, leaving only two
/// remedies (edit driver code, or edit the upstream fixture) for exactly the
/// situation the escape hatch exists for.
///
/// Only the full FSM drive is reconciled as this vector's `resolve` row:
/// `observed` is filled after the drive, and `reconcile_driven` compares it
/// with the ledger's expectation for `AssertionKind::Resolve`. The rows that
/// are NOT driven are enumerated by the vector ledger as
/// skipped-with-reason (only a hand-written `SKIP_OVERRIDES` entry skips a
/// resolve row); its summary table is the place to read the coverage story,
/// not a narrative in this comment.
///
/// Observation-dependent metadata is whitelisted: `deactivated` is asserted
/// BY VALUE against the vector's stated flag on a driven row; `updated` and
/// `created` are environment-derived and drift, so they are asserted only by
/// presence/type when present, NEVER by literal value. `confirmations` stays
/// type-only in the whitelist that runs for EVERY discovered vector, and is
/// additionally asserted on a driven ON-CHAIN row: as AT LEAST the vector's
/// stated number, which every replayed positive pair must state. It is a
/// fixed input rather than a
/// drifting observation because the captured tip is pinned into the
/// resolution options. `versionId` is READ by discovery through the strict
/// string reader `metadata_version_id`, which refuses a JSON number by
/// path, and on a driven row the resolved value is COMPARED against the
/// vector's recorded string. The crate's own emit-a-string /
/// reject-a-number contract is pinned by the fixture-independent
/// `document::tests::metadata::document_metadata_version_id_round_trips_as_ascii_string`.
///
/// A main pair that records an error asserts its CODE, mapped through
/// `ERROR_CODE_DIVERGENCES`, or, for a scenario in `OUTCOME_DIVERGENCES`,
/// the resolve the specification requires. Resolution options are assembled in one place,
/// [`case_options`], for the main pair and every `resolve/NN/` case alike.
#[test]
fn op_vectors_resolve_matches_output() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    drive_resolve_with(&vectors, SKIP_OVERRIDES, &DIVERGENCES);
    assert_divergences_used(&vectors);
}

/// RESOLVE-OPTION driver over the checked-out suite: every `resolve/NN/`
/// case the ledger expects driven, one row per case
/// ([`drive_resolve_options_with`]).
#[test]
fn op_vectors_resolve_cases_match_output() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    drive_resolve_options_with(&vectors, SKIP_OVERRIDES, &DIVERGENCES);
    assert_divergences_used(&vectors);
}

/// Every `ERROR_CODE_DIVERGENCES` and `OUTCOME_DIVERGENCES` entry is used
/// by a driven negative row of the checked-out suite, so an entry cannot
/// outlive the vector it excused.
fn assert_divergences_used(vectors: &[Vector]) {
    let unused = unused_divergences(vectors, SKIP_OVERRIDES, DIVERGENCES.codes);
    assert!(
        unused.is_empty(),
        "unused ERROR_CODE_DIVERGENCES entries:\n{}",
        unused.join("\n")
    );
    let unused = unused_outcome_divergences(vectors, SKIP_OVERRIDES, DIVERGENCES.outcomes);
    assert!(
        unused.is_empty(),
        "unused OUTCOME_DIVERGENCES entries:\n{}",
        unused.join("\n")
    );
}

/// The code and detail an error carries: the code's wire name, e.g.
/// `NOT_FOUND`, and the problem-details `detail`.
///
/// An `INTERNAL_ERROR` is a failure of the harness or the driver (a driver
/// precondition), not an answer the specification defines for the DID, so
/// it panics rather than being compared against an expected code. No
/// vector expects `INTERNAL_ERROR`; one that does needs this harness to
/// compare the code instead.
///
/// Beside the code, the problem-details `detail`: the cause, in this
/// crate's words. `Display` is not the cause: it is the error's own detail
/// only, without the cause chain the wire `detail` carries.
fn emitted_code_and_detail(err: &Btcr2Error, ctx: &str) -> (String, String) {
    if err.code() == ErrorCode::InternalError {
        let err = err.rendered_detail();
        panic!(
            "{ctx}: `{err}` is a driver error, not a spec error code (INTERNAL_ERROR); \
             a vector that expects INTERNAL_ERROR needs this harness to compare the \
             code instead of panicking"
        );
    }
    let details = err.problem_details();
    let detail = details["detail"].as_str().unwrap_or_else(|| {
        panic!("{ctx}: the problem details of `{err}` carry no string `detail`: {details}")
    });
    (err.code().name().to_string(), detail.to_string())
}

/// The rejection-cause check of a negative set's main Resolve pair.
///
/// A set with an entry in `table` must be rejected with a detail that
/// contains every one of the entry's cause substrings. Every live negative
/// set has an entry, enforced by `negative_set_table_matches_the_corpus`;
/// an entry whose cause list is empty is one whose Resolve row is not
/// driven. Only synthetic corpora and keyed suites have no entry, and they
/// are held to their code alone. The mismatches are collected and reported together by [`CauseCheck::finish`],
/// so a wrong entry names every set it touches, on every network.
pub(super) struct CauseCheck<'t> {
    table: &'t [NegativeSetExpectation],
    mismatches: Vec<String>,
}

impl<'t> CauseCheck<'t> {
    pub(super) fn new(table: &'t [NegativeSetExpectation]) -> Self {
        Self {
            table,
            mismatches: Vec::new(),
        }
    }

    pub(super) fn check(&mut self, vector: &Vector, ctx: &str, detail: &str) {
        let Some(entry) = negative_set_expectation(self.table, vector) else {
            return;
        };
        for want in entry.cause {
            if !detail.contains(want) {
                self.mismatches.push(format!(
                    "{ctx} ({}): the rejection cause must contain {want:?}, got detail \
                     {detail:?}",
                    entry.scenario
                ));
            }
        }
    }

    pub(super) fn finish(self) {
        assert!(
            self.mismatches.is_empty(),
            "{} rejection(s) differ from their scenario's cause:\n{}",
            self.mismatches.len(),
            self.mismatches.join("\n")
        );
    }
}

/// The chain snapshot a set's resolves replay, or `None` for a set resolved
/// with no signals fed.
///
/// A set replays a capture exactly when it carries `signals.json`, even for
/// a genesis-state case: `confirmations: 0` needs the recorded tip. Before
/// anything is driven, the announcements that capture serves must equal
/// `signals.json` exactly ([`signals_match`]), so a replay can never pass on
/// a chain other than the one the set records. A set without `signals.json`
/// records no chain and is resolved with no signals fed.
pub(super) fn replay_fixture(vector: &Vector) -> Option<ChainFixture> {
    let id = &vector.id;
    let signals = vector.signals.as_ref()?;
    let fixture = read_chain_fixture_in(&vector.corpus.chain, id);
    signals_match(&signals.entries, &fixture_announcements(&fixture)).unwrap_or_else(|e| {
        panic!(
            "{id}: signals.json and the replayed chain disagree — {e}. Re-capture \
                 the set rather than editing either file"
        )
    });
    Some(fixture)
}

/// The resolution options a resolve input asks for: its
/// `resolutionOptions.sidecar` verbatim, its target condition (`versionId`,
/// `versionTime`) and `minConf`, and the replay tip.
///
/// ONE assembly for every vector shape and every case. For the main pair
/// it builds the same options `chain_capture::capture::resolution_options_for`
/// builds: the capture tool refuses a main input that carries `versionId`,
/// `versionTime` or `minConf`, so on every main pair it captures those three
/// are absent here too, and only the sidecar and the tip remain. The
/// `resolve/NN/` cases carry them; those are replayed, never captured.
/// `SidecarData::from_json_value` always builds `update_lookup_table` and
/// sets `genesis_document` from the wire `genesisDocument` field;
/// `external_genesis` bridges that into the initial document itself
/// (`document::tests::genesis::resolve_external_bridges_genesis_document_from_serde_path`
/// proves it, and `SidecarData::initial_document` is documented as the
/// legacy in-memory shortcut). The capture tool assembles options exactly
/// this way, and capture and replay MUST match — otherwise the
/// refuse-to-write gate can bless a fixture this suite then fails on.
///
/// Do NOT reintroduce an `IntermediateDocument` branch for `x1` vectors.
/// `other.json.genesisDocument` exists for every external vector and is
/// byte-identical where both are present, but reading it would hand the
/// resolver a genesis document the vector intends to be fetched from
/// content-addressed storage — asserting resolve logic while silently
/// bypassing the delivery mechanism and leaving no row to mark the gap.
///
/// Some vectors omit `resolutionOptions.sidecar` entirely: a resolve with
/// nothing supplied out of band. Indexing yields `Value::Null`, which does
/// not deserialize, so an absent sidecar is normalized to `{}` — the same
/// empty `SidecarData`. That is a normalization of the INPUT VALUE, not a
/// second assembly, and the capture tool reads an absent sidecar as `{}`
/// too. A replayed set always records its signals ([`replay_fixture`]), so
/// the gate is the signals record, not the sidecar: an empty sidecar is not
/// vacuous, and a set whose update is withheld on purpose ships none.
///
/// Pinning the replay tip is what makes `confirmations` a fixed input
/// rather than a moving observation. With no capture the tip is
/// [`TEST_CHAIN_TIP`]; that path compares no `confirmations`.
pub(super) fn case_options(
    input: &serde_json::Value,
    fixture: Option<&ChainFixture>,
    ctx: &str,
) -> ResolutionOptions {
    let requested = &input["resolutionOptions"];
    let sidecar_json = requested["sidecar"].clone();
    let sidecar_json = if sidecar_json.is_null() {
        serde_json::json!({})
    } else {
        sidecar_json
    };
    let sidecar = SidecarData::from_json_value(sidecar_json)
        .unwrap_or_else(|e| panic!("{ctx}: resolutionOptions.sidecar must parse: {e}"));

    let version_id = (!requested["versionId"].is_null()).then(|| {
        let raw = field_str(input, "resolutionOptions.versionId", ctx);
        raw.parse::<VersionId>().unwrap_or_else(|e| {
            panic!("{ctx}: resolutionOptions.versionId {raw:?} is not a versionId: {e}")
        })
    });
    let version_time = (!requested["versionTime"].is_null()).then(|| {
        let raw = field_str(input, "resolutionOptions.versionTime", ctx);
        raw.parse::<VersionTime>().unwrap_or_else(|e| {
            panic!("{ctx}: resolutionOptions.versionTime {raw:?} is not a versionTime: {e}")
        })
    });
    let min_conf = (!requested["minConf"].is_null()).then(|| {
        let raw = field_u64(input, "resolutionOptions.minConf", ctx);
        MinConf::try_from(raw).unwrap_or_else(|e| {
            panic!("{ctx}: resolutionOptions.minConf {raw} is not a minConf: {e}")
        })
    });

    ResolutionOptions {
        sidecar_data: Some(sidecar),
        chain_tip_height: Some(fixture.map_or(TEST_CHAIN_TIP, |f| f.tip_height)),
        version_id,
        version_time,
        min_conf,
        ..test_options()
    }
}

/// Hold a row whose vector records `code` to the resolve outcome
/// divergence `d` requires: the resolve succeeds at `d.version_id`, not
/// deactivated, and the resolved document's JSON Document Hash equals the
/// vector's last update's `signedUpdate.targetHash`
/// ([`outcome_target_hash`]). Anything else fails the row naming the
/// divergence.
fn check_outcome_divergence(
    vector: &Vector,
    ctx: &str,
    code: &str,
    d: &OutcomeDivergence,
    result: Result<ResolutionResult, (String, String)>,
) {
    let what = format!(
        "{ctx}: the vector records {code}, but {} (outcome divergence {}) requires the \
         resolve at versionId {}",
        d.issue, d.scenario, d.version_id
    );
    let resolved =
        result.unwrap_or_else(|(emitted, detail)| panic!("{what}; got error {emitted}: {detail}"));
    let version = resolved.document_metadata.version_id.get();
    assert!(
        version == d.version_id,
        "{what}; the resolve ended at versionId {version}"
    );
    assert!(
        !resolved.document_metadata.deactivated,
        "{what}, not deactivated; the resolved document is deactivated"
    );
    let target = outcome_target_hash(vector).unwrap_or_else(|e| panic!("{what}; {e}"));
    let resolved_hash = crate::jcs::hash(&resolved_document_json(&resolved.document, ctx))
        .unwrap_or_else(|e| panic!("{ctx}: the resolved document hashes: {e}"));
    assert!(
        resolved_hash == target,
        "{what}, to the document the last update commits to; the resolved document's \
         JSON Document Hash is {}, the last update's targetHash is {}",
        hash_b64(&resolved_hash),
        hash_b64(&target)
    );
}

/// Drive one resolve pair — the main `resolve/` pair or one `resolve/NN/`
/// case — and assert its expected outcome. Returns the resolved
/// `confirmations` (`None` for an expected error), so a caller can assert
/// more strictly than the corpus rule does.
///
/// Content the resolver asks for by hash (a genesis document, an update, a
/// CAS Announcement) is answered from `store`, the set's network's fixture
/// store ([`read_cas_store`]), one requested hash at a time; a hash the
/// store lacks is not available.
///
/// AN EXPECTED ERROR asserts the CODE: the error code's wire name must
/// equal the recorded code mapped through `divergences.codes`
/// ([`expected_emitted_code`]). An expected error that an entry of
/// `divergences.outcomes` covers asserts the resolve the specification
/// requires instead ([`check_outcome_divergence`]). On the main pair of a negative set it also
/// asserts the CAUSE through `causes` ([`CauseCheck`]): the detail must
/// carry the scenario's cause substrings, in this crate's own wording. The
/// recorded `errorMessage` is another implementation's text and is never
/// compared. A DID that does
/// not parse is an outcome too (`INVALID_DID` / `METHOD_NOT_SUPPORTED`), as
/// is an error `Document::resolve` raises before any request
/// (`INVALID_OPTIONS`).
///
/// A RESOLVED DOCUMENT compares four things. `didDocument` in full, on every
/// content field and with no masking. `versionId` through
/// [`version_id_matches`]: as a string when the output encodes it as one.
/// `deactivated` by value. `confirmations` through
/// [`replayed_confirmations`]: AT LEAST the recorded number — a recorded
/// value was taken at the set's recorded tip, and a later tip only adds
/// confirmations — and EQUAL to the derived count, which pins the block
/// the resolver counts from: `0` at genesis, where no update was applied,
/// and past genesis, on a set with `signals.json`, the count the record
/// gives. A replayed positive pair, main or `resolve/NN/`, must record the
/// number: one that records none fails by name.
///
/// Observation-dependent `updated` and `created` are never compared by
/// value.
pub(super) fn drive_case(
    vector: &Vector,
    case_dir: &str,
    outcome: &Outcome,
    fixture: Option<&ChainFixture>,
    store: &CasStore,
    divergences: &Divergences,
    causes: &mut CauseCheck,
) -> Option<u32> {
    use crate::identifier::Did;

    let id = &vector.id;
    let ctx = format!("{id} {case_dir}");
    let input = vector.fixture(&format!("{case_dir}/input.json"));
    let output = vector.fixture(&format!("{case_dir}/output.json"));

    let result: Result<ResolutionResult, (String, String)> = match field_str(&input, "did", &ctx)
        .parse::<Did>()
    {
        Err(e) => Err(emitted_code_and_detail(&e, &ctx)),
        Ok(did) => match Document::resolve(&did, case_options(&input, fixture, &ctx)) {
            Err(e) => Err(emitted_code_and_detail(&e, &ctx)),
            Ok(resolver) => match fixture {
                Some(f) => drive_capture_with_store(resolver, f, store, id, CAPTURE_ROUND_BOUND).0,
                None => try_resolve_with_no_signals_from(resolver, store),
            }
            .map_err(|e| emitted_code_and_detail(&e, &ctx)),
        },
    };

    match outcome {
        Outcome::Error { code } => {
            if let Some(d) = outcome_divergence(divergences.outcomes, vector, code) {
                check_outcome_divergence(vector, &ctx, code, d, result);
                return None;
            }
            let spec =
                expected_emitted_code(code, vector.scenario_id.as_deref(), divergences.codes);
            match result {
                Err((emitted, detail)) => {
                    assert!(
                        emitted == spec,
                        "{ctx}: expected error {code} (emit {spec}), got {emitted}: {detail}"
                    );
                    if case_dir == "resolve" && vector.is_negative() {
                        causes.check(vector, &ctx, &detail);
                    }
                }
                Ok(resolved) => panic!(
                    "{ctx}: expected error {code} (emit {spec}), but the resolve succeeded \
                     at versionId {}",
                    resolved.document_metadata.version_id
                ),
            }
            None
        }
        Outcome::Positive {
            deactivated,
            confirmations,
            ..
        } => {
            // The expected didDocument must parse as a conformant Document.
            // A document with no beacon service and no capabilityInvocation
            // key parses (scenario 05's sets carry `service: []`), so this
            // refuses only a malformed expectation, not a minimal one.
            Document::from_json_string(&output["didDocument"].to_string()).unwrap_or_else(|e| {
                panic!("{ctx}/output.json didDocument must parse as a Document: {e}")
            });
            let result = result.unwrap_or_else(|(code, detail)| {
                panic!("{ctx}: expected a resolved document, got error {code}: {detail}")
            });

            // Every content field — id, `@context`, verificationMethod,
            // beacon services and endpoints, the four relationship sets.
            assert_eq!(
                resolved_document_json(&result.document, &ctx),
                output["didDocument"],
                "{ctx}: resolved didDocument content (incl. @context) must equal \
                 output.json didDocument"
            );
            version_id_matches(result.document_metadata.version_id.get(), outcome)
                .unwrap_or_else(|e| panic!("{ctx}: {e}"));
            assert_eq!(
                result.document_metadata.deactivated, *deactivated,
                "{ctx}: resolved deactivated must equal output.json \
                 didDocumentMetadata.deactivated"
            );

            if let Some(f) = fixture {
                assert!(
                    confirmations.is_some(),
                    "{ctx}: a replayed positive resolve must record \
                     didDocumentMetadata.confirmations"
                );
                // At least the recorded value is all the corpus promises,
                // but it would accept a resolver that anchors its count on
                // an earlier block than the one announcing the resolved
                // version, which only ever reports more — and at genesis,
                // where every set states 0, any count. So the resolver's
                // own count must also be the derived one.
                replayed_confirmations(
                    result.document_metadata.confirmations,
                    *confirmations,
                    vector.signals.as_ref(),
                    result.document_metadata.version_id.get(),
                )
                .unwrap_or_else(|e| panic!("{ctx}: {e} (replayed at tip {})", f.tip_height));
            }
            Some(result.document_metadata.confirmations)
        }
    }
}

/// The RESOLVE driver body (the main `resolve/` pair of every set), over
/// explicit override and error-code divergence tables so the same code path
/// can be exercised with a hand-written skip or a local divergence in place.
///
/// WHAT THE PROBES ON AN ON-CHAIN ROW BUY. The terminal assertion says the
/// resolver ended up at the vector's expected document; on its own it cannot
/// distinguish a resolver that WALKED the chain from one that landed on the
/// answer without reading it. Two probes close that, on a replayed main
/// pair that expects a version past genesis ([`walk_probes_apply`]):
///
/// 1. The genesis reference — the same DID, the same options, resolved with
///    no signals fed — must DIFFER from the terminal document. A replay in
///    which nothing was applied fails here.
/// 2. A `versionTime` one second before the earliest announcing block's
///    `mediantime` must return version 1 and that same genesis document,
///    having issued at least one request against the same capture. It needs
///    the capture's `/block/{hash}` bodies, and a capture missing one fails
///    naming the block.
///
/// Both probes answer content from the same fixture store as the main
/// pair, so a set whose genesis document is fetched by hash is probed on
/// the same bytes.
///
/// THERE IS DELIBERATELY NO `versionId = 1` PROBE here. `VersionId(1)`
/// scans the genesis beacons and then stops before taking any tuple
/// (Process Next Update step 1), so it shows the beacons were read but
/// cannot show that the walk applies anything or stops where asked
/// mid-history. Mid-walk target conditions are covered
/// where a set records them, as `resolve/NN/` cases
/// ([`drive_resolve_options_with`]).
///
/// A negative set's rejection is held to its cause in
/// [`NEGATIVE_SET_EXPECTATIONS`] as well as to its code
/// ([`drive_resolve_with_expectations`]).
pub(super) fn drive_resolve_with(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    divergences: &Divergences,
) {
    drive_resolve_with_expectations(vectors, overrides, divergences, NEGATIVE_SET_EXPECTATIONS);
}

/// [`drive_resolve_with`] over an explicit negative-set table, so a wrong
/// expected cause can be exercised in place.
pub(super) fn drive_resolve_with_expectations(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    divergences: &Divergences,
    table: &[NegativeSetExpectation],
) {
    drive_resolve_rows_from(vectors, overrides, divergences, table, None);
}

/// [`drive_resolve_with_expectations`] over the CAS stores in `stores`,
/// keyed by network directory, instead of each vector's store read afresh,
/// so one store per network accumulates every hash the driven rows
/// request (the main pass and both walk probes). `None` reads each
/// vector's network store on its own.
pub(super) fn drive_resolve_rows_from(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    divergences: &Divergences,
    table: &[NegativeSetExpectation],
    stores: Option<&BTreeMap<String, CasStore>>,
) {
    use crate::identifier::Did;

    let mut causes = CauseCheck::new(table);
    let mut observed = BTreeSet::new();
    for vector in vectors {
        let id = &vector.id;

        let input = vector.fixture("resolve/input.json");
        let output = vector.fixture("resolve/output.json");

        // Well-formedness (asserted for every discovered vector, driven or
        // not: no maintainer decision makes a malformed fixture acceptable,
        // so none of these belongs below the drive gate). An expected
        // error has no document and no metadata to whitelist.
        let metadata = &output["didDocumentMetadata"];
        if vector.is_negative() {
            assert!(
                output["didDocument"].is_null(),
                "{id}: an expected-error resolve/output.json carries a null didDocument"
            );
        } else {
            assert!(
                metadata["versionId"].is_string(),
                "{id}: versionId must be an ASCII string (the specification's encoding)"
            );
            assert!(
                metadata["deactivated"].is_boolean(),
                "{id}: deactivated must be a bool"
            );
            if !metadata["confirmations"].is_null() {
                assert!(
                    metadata["confirmations"].is_number(),
                    "{id}: confirmations must be a number"
                );
            }
            if !metadata["updated"].is_null() {
                assert!(
                    metadata["updated"].is_string(),
                    "{id}: updated is observation-dependent — assert TYPE only"
                );
            }
            if !metadata["created"].is_null() {
                assert!(
                    metadata["created"].is_string(),
                    "{id}: created is observation-dependent — assert TYPE only"
                );
            }
        }

        if !vector.should_drive_with(AssertionKind::Resolve, overrides) {
            continue;
        }

        let fixture = replay_fixture(vector);
        let read;
        let store: &CasStore = match stores {
            Some(stores) => stores.get(&vector.network_dir).unwrap_or_else(|| {
                panic!("{id}: no CAS store was loaded for {}", vector.network_dir)
            }),
            None => {
                read = read_cas_store(&vector.corpus, &vector.network_dir);
                &read
            }
        };
        drive_case(
            vector,
            "resolve",
            &vector.outcome,
            fixture.as_ref(),
            store,
            divergences,
            &mut causes,
        );

        if let (Some(f), true) = (&fixture, walk_probes_apply(vector, divergences.outcomes)) {
            let did: Did = field_str(&input, "did", id).parse().unwrap_or_else(|e| {
                panic!("{id}: resolve/input.json.did must parse as a DID: {e}")
            });

            // The walk changed the document. The genesis reference is an
            // independent producer of the pre-walk state: same DID, same
            // options, no signals fed, so the resolver applies nothing.
            let genesis = resolve_with_no_signals_from(
                Document::resolve(&did, case_options(&input, Some(f), id))
                    .unwrap_or_else(|e| panic!("{id}: the resolver must accept the vector: {e}")),
                store,
            );
            let genesis_json = resolved_document_json(&genesis.document, id);
            assert_eq!(
                genesis.document_metadata.version_id.get(),
                1,
                "{id}: a resolve with no signals fed is the genesis state"
            );
            // An outcome-divergent set records an error, not a document:
            // its terminal state is the document its last update commits
            // to, compared by JSON Document Hash.
            if vector.is_negative() {
                let target = outcome_target_hash(vector).unwrap_or_else(|e| panic!("{e}"));
                let genesis_hash = crate::jcs::hash(&genesis_json)
                    .unwrap_or_else(|e| panic!("{id}: the genesis reference hashes: {e}"));
                assert_ne!(
                    genesis_hash, target,
                    "{id}: the chain-driven walk must change the document; if genesis \
                     equals the outcome divergence's target the replay proved nothing"
                );
            } else {
                assert_ne!(
                    genesis_json, output["didDocument"],
                    "{id}: the chain-driven walk must change the document; if genesis \
                     equals the terminal state the replay proved nothing"
                );
            }

            // And it stops where asked. One second before the earliest
            // announcing block's mediantime is inside the walk's reach but
            // before its first update, so the bound — which the FSM cannot
            // short-circuit — must hold the answer at genesis.
            let bound = version_time_probe_bound(f, id);
            let options = ResolutionOptions {
                version_time: Some(bound),
                ..case_options(&input, Some(f), id)
            };
            let probe_resolver = Document::resolve(&did, options)
                .unwrap_or_else(|e| panic!("{id}: the resolver must accept the vector: {e}"));
            let (probe, rounds) =
                drive_capture_with_store(probe_resolver, f, store, id, CAPTURE_ROUND_BOUND);
            let probe = probe.unwrap_or_else(|e| {
                panic!("{id}: the versionTime probe must resolve off the capture: {e}")
            });
            assert!(
                !rounds.is_empty(),
                "{id}: the versionTime probe must READ the chain — a bound that resolved \
                 without issuing a request proves nothing about stopping"
            );
            assert_eq!(
                probe.document_metadata.version_id.get(),
                1,
                "{id}: a versionTime one second before the earliest announcing block's \
                 mediantime ({bound}) must resolve to version 1"
            );
            assert_eq!(
                resolved_document_json(&probe.document, id),
                genesis_json,
                "{id}: a versionTime before the first update must resolve the genesis \
                 document"
            );
        }

        observed.insert(RowKey::set(id.clone()));
    }
    causes.finish();
    reconcile_driven_with(AssertionKind::Resolve, vectors, &observed, overrides);
}

/// Whether the two walk probes of [`drive_resolve_with`] apply to a set's
/// replayed main pair: only when it expects a version past genesis.
///
/// A set with `signals.json` replays its capture even when its main pair
/// expects version 1 — its signals may sit below the default `minConf` at
/// the recorded tip, or on a beacon a later update removed. The genesis
/// reference would then rightly equal the terminal document, and there is
/// no first update for a `versionTime` probe to stop before. A negative
/// set expects no version at all, unless an entry of `outcomes` holds it
/// to the specification's resolve: then the entry's version decides, and
/// the genesis reference is compared with the entry's target
/// ([`outcome_target_hash`]).
pub(super) fn walk_probes_apply(vector: &Vector, outcomes: &[OutcomeDivergence]) -> bool {
    let version = match &vector.outcome {
        Outcome::Positive { version_id, .. } => Some(*version_id),
        Outcome::Error { code } => outcome_divergence(outcomes, vector, code).map(|d| d.version_id),
    };
    version.is_some_and(|version| version > 1)
}

/// RESOLVE-OPTION driver: every `resolve/NN/` case of every set, over
/// explicit override and error-code divergence tables.
///
/// One row per case, keyed `{id} resolve/{NN}`. A case is driven exactly
/// like the main pair ([`drive_case`]): the main input's options plus the
/// case's own `versionId`, `versionTime` or `minConf`, replayed off the
/// set's capture, with the same comparison rules. A case inherits its
/// set's skip reasons, so a case of a set the resolver cannot replay is
/// skipped with the set's reason, not driven.
pub(super) fn drive_resolve_options_with(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    divergences: &Divergences,
) {
    let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
    let mut observed = BTreeSet::new();
    for vector in vectors {
        let cases: Vec<_> = vector
            .resolve_cases
            .iter()
            .filter(|case| {
                vector.should_drive_row_with(
                    AssertionKind::ResolveOption,
                    Some(&case.name),
                    overrides,
                )
            })
            .collect();
        if cases.is_empty() {
            continue;
        }
        let fixture = replay_fixture(vector);
        let store = read_cas_store(&vector.corpus, &vector.network_dir);
        for case in cases {
            drive_case(
                vector,
                &format!("resolve/{}", case.name),
                &case.outcome,
                fixture.as_ref(),
                &store,
                divergences,
                &mut causes,
            );
            observed.insert(RowKey::case(vector.id.clone(), case.name.clone()));
        }
    }
    causes.finish();
    reconcile_driven_with(AssertionKind::ResolveOption, vectors, &observed, overrides);
}
