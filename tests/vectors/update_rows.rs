//! The update-crypto and end-state drivers.

use super::*;

/// UPDATE driver: for EVERY vector discovered under `test-suite/` that ships
/// update steps, walk those steps IN ORDER as a chain — flat `update/` and
/// numbered `update/NN/` alike — driving `Document::construct_signed_update`
/// at each step and asserting the produced [`Update`]'s content-bound triple
/// (`sourceHash`, `targetHash`, `targetVersionId`) against that step's
/// `update/**/output.json.signedUpdate`.
///
/// A CHAIN, NOT N INDEPENDENT SIGNATURE CHECKS. Three linkage assertions
/// hold the sequence together:
///   1. step ordering — step NN's `sourceVersionId` is NN (1-based), so a
///      renumbered or reordered walk fails;
///   2. hash continuity — step NN's `signedUpdate.sourceHash` equals step
///      NN-1's `targetHash`;
///   3. document continuity — the document carried forward from step NN-1's
///      `apply_update` equals step NN's stated `sourceDocument`.
///
/// What that adds over `apply_update` alone: `apply_update` ends with
/// `if self.hash() != update.target_hash { return Err(...) }`, so a
/// successful application already proves the patched document is
/// equal-by-JCS-hash to that step's stated `targetHash`. It says nothing
/// about ORDER or CONTINUITY across steps — that is exactly what (1) and (2)
/// add. Coverage is observed, not declared: `observed.insert` runs once per
/// vector AFTER its last step, so a chain that aborts part-way can never be
/// counted as covered, and `reconcile_driven` compares the accumulated set
/// with the ledger's expectation for `AssertionKind::UpdateCrypto`.
///
/// The chain starts from step 01's `input.sourceDocument`, which already
/// carries the real DID — not `other.json.genesisDocument`, whose id is the
/// `did:btcr2:_` placeholder and would need `into_initial` first.
///
/// A STEP OVER A DEACTIVATED SOURCE is not re-derived: this crate refuses
/// to construct it, and a deactivated DID is terminal, so no resolver
/// applies it. The refusal is asserted, and the vendor's `signedUpdate` is
/// checked on its own terms — hashes against `sourceDocument`, proof
/// verified under the key `sourceDocument` names — by
/// [`check_update_over_deactivated_source`]. The ordering, hash and
/// document linkage still hold it to the step before it; nothing carries
/// past it.
///
/// The raw `proofValue` is NOT byte-compared: BIP340 Schnorr signing here is
/// deterministic (no-aux-rand), but the suite's vector was produced by a
/// different signer that may pin `k` differently, so the bytes need not
/// match. Instead the produced proof is VERIFIED by applying the update back
/// to the source document (`InitialDocument::apply_update` runs full BIP340
/// proof verification), and the proof's cryptosuite is asserted structurally.
#[test]
fn op_vectors_update_signs_to_expected_hashes() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    drive_update_crypto(&vectors, SKIP_OVERRIDES);
}

/// The driver compares each negative set with its table entry: flipping
/// one entry's expected outcome makes the driver fail on that scenario's
/// set, naming the set and the scenario. Both directions are exercised, a
/// passing scenario expected to fail and a failing one expected to pass.
#[test]
fn a_flipped_negative_set_expectation_fails_naming_the_set() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    let find = |pred: fn(&UpdateCryptoExpectation) -> bool| {
        NEGATIVE_SET_EXPECTATIONS
            .iter()
            .position(|e| pred(&e.update_crypto))
            .expect("the table holds both outcomes")
    };
    let passing = find(|u| matches!(u, UpdateCryptoExpectation::Passes));
    let failing = find(|u| matches!(u, UpdateCryptoExpectation::FailsAt(_)));

    for (index, flipped_to) in [
        (passing, UpdateCryptoExpectation::FailsAt(&["x"])),
        (failing, UpdateCryptoExpectation::Passes),
    ] {
        let mut flipped = NEGATIVE_SET_EXPECTATIONS.to_vec();
        flipped[index].update_crypto = flipped_to;
        let scenario = flipped[index].scenario;

        let subset: Vec<Vector> = vectors
            .iter()
            .filter(|v| {
                v.network_dir == "regtest"
                    && v.is_negative()
                    && negative_set_expectation(&flipped, v).map(|e| e.scenario) == Some(scenario)
            })
            .cloned()
            .collect();
        assert_eq!(subset.len(), 1, "{scenario} has one regtest set");

        let message = panic_text(|| drive_update_crypto_with(&subset, &[], &flipped));
        assert!(
            message.contains(&subset[0].id) && message.contains(scenario),
            "{scenario}: the failure names the set and the scenario: {message}"
        );
    }
}

/// The Resolve driver compares a negative set's rejection detail with its
/// scenario's cause, on a set with update steps (n23) and on one without
/// (n04, the genesis-hash comparison): with the scenario's cause replaced
/// by text no rejection carries, the driver fails on the regtest set,
/// naming the set, the scenario and the cause check, although the code
/// still matches.
#[test]
fn a_wrong_expected_cause_fails_naming_the_set() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    for scenario in ["n23", "n04"] {
        let mut wrong = NEGATIVE_SET_EXPECTATIONS.to_vec();
        let at = wrong
            .iter()
            .position(|e| e.scenario == scenario)
            .unwrap_or_else(|| panic!("the table has an {scenario} entry"));
        wrong[at].cause = &["this text is not in any rejection"];

        let subset: Vec<Vector> = vectors
            .iter()
            .filter(|v| {
                v.network_dir == "regtest"
                    && v.is_negative()
                    && negative_set_expectation(&wrong, v).map(|e| e.scenario) == Some(scenario)
            })
            .cloned()
            .collect();
        assert_eq!(subset.len(), 1, "{scenario} has one regtest set");

        drive_resolve_with_expectations(&subset, &[], &DIVERGENCES, NEGATIVE_SET_EXPECTATIONS);
        let message =
            panic_text(|| drive_resolve_with_expectations(&subset, &[], &DIVERGENCES, &wrong));
        assert!(
            message.contains(&subset[0].id)
                && message.contains(scenario)
                && message.contains("rejection cause"),
            "the failure names the set, the scenario and the cause check: {message}"
        );
    }
}

/// A negative set with no table entry is refused by name, never passed
/// silently: here a keyed negative set, which carries no scenario id.
#[test]
fn update_crypto_refuses_a_negative_set_without_a_table_entry() {
    let suite = keyed_suite("uc-no-entry");
    let set = keyed_k1_unknown_method_set(keyed_invalid_update_output());
    suite.write(&set);
    let vectors = suite.vectors();
    assert!(vectors[0].is_negative());
    let message = panic_text(|| drive_update_crypto(&vectors, &[]));
    assert!(
        message.contains(&set.id()) && message.contains("needs a negative-set expectation entry"),
        "got: {message}"
    );
}

/// One update step's fixtures plus the update the crate produced from them.
struct StepFixtures {
    input: serde_json::Value,
    output: serde_json::Value,
    update: Update,
}

/// Read one update step's fixtures and drive `construct_signed_update` over
/// them.
///
/// The update-crypto and end-state drivers both need exactly this sequence —
/// the two fixture reads, patch deserialization, `targetVersionId` coercion,
/// verification-method id, secret decoding and the signing call — and the
/// two copies of it were byte-for-byte identical, so a divergence between
/// them would have been silent.
///
/// The source document is built straight from the vector's `sourceDocument`
/// (spec `@context`, no top-level controller), so its JCS hash equals the
/// vector's `sourceHash` without touching the create-path residuals.
fn signed_update_for_step(vector: &Vector, step: &str) -> StepFixtures {
    use crate::key::SecretKey;
    use json_patch::Patch;

    let input = vector.fixture(&format!("{step}/input.json"));
    let output = vector.fixture(&format!("{step}/output.json"));

    let ctx = format!("{} {step}", vector.id);
    let source_doc = Document::from_json_string(&input["sourceDocument"].to_string())
        .unwrap_or_else(|e| {
            panic!("{ctx}: input.json.sourceDocument must parse as a Document: {e}")
        });
    let patch: Patch = serde_json::from_value(input["patches"].clone())
        .unwrap_or_else(|e| panic!("{ctx}: input.json.patches must be a JSON Patch: {e}"));
    let target_version_id = field_nonzero_version_id(&output, "signedUpdate.targetVersionId", &ctx);
    let vm_id = field_str(&input, "verificationMethodId", &ctx);
    let secret = SecretKey::try_from(field_hex(&input, "signingMaterial", &ctx))
        .unwrap_or_else(|e| panic!("{ctx}: input.json.signingMaterial is not a secret key: {e}"));

    let update = source_doc
        .construct_signed_update(patch, target_version_id, vm_id, secret)
        .unwrap_or_else(|e| {
            panic!(
                "{ctx}: construct_signed_update must succeed for the vector inputs: {}",
                e.rendered_detail()
            )
        });

    StepFixtures {
        input,
        output,
        update,
    }
}

/// Pin an update step's version numbers to its place in the walk: step
/// `step_index` (zero-based) is update number `step_index + 1`, so its
/// `sourceVersionId` is `step_index + 1` and its
/// `signedUpdate.targetVersionId` is one above that.
///
/// Both update drivers run this before anything branches on a version
/// number. The update the drivers build takes its target version FROM
/// `signedUpdate.targetVersionId`, so comparing the two afterwards is a
/// tautology; only the source version ties the target to the chain. With
/// both pinned, the targets rise by one per step, so any cutoff on them
/// trims only the end of the walk.
fn check_step_versions(
    input: &serde_json::Value,
    output: &serde_json::Value,
    step_index: usize,
    ctx: &str,
) {
    let source_version = field_version_id(input, "sourceVersionId", ctx);
    assert_eq!(
        source_version,
        step_index as u64 + 1,
        "{ctx}: must be update number {} in the chain",
        step_index + 1
    );
    assert_eq!(
        field_version_id(output, "signedUpdate.targetVersionId", ctx),
        source_version + 1,
        "{ctx}: signedUpdate.targetVersionId must be sourceVersionId + 1"
    );
}

/// Check an update step whose `sourceDocument` is deactivated, and return
/// its `output.json`.
///
/// Such a step cannot be re-derived: `construct_signed_update` refuses a
/// deactivated source, which is this crate's policy (the specification only
/// requires resolution to stop at a deactivated document). So the refusal
/// is asserted, and the vendor's `signedUpdate` is checked on its own
/// terms instead: its `sourceHash` and `targetHash` must be the JSON
/// Document Hashes of `sourceDocument` before and after the patch, its
/// patch must be the step's, its proof must name the step's
/// `verificationMethodId`, and the proof must verify under the key that
/// method has in `sourceDocument`. The update is never applied.
fn check_update_over_deactivated_source(vector: &Vector, step: &str) -> serde_json::Value {
    use crate::cryptosuite::CryptoSuite;
    use crate::document::absolutize_did_url;
    use crate::key::SecretKey;
    use crate::zcap::proof::ProofPurpose;
    use json_patch::Patch;

    let input = vector.fixture(&format!("{step}/input.json"));
    let output = vector.fixture(&format!("{step}/output.json"));
    let ctx = format!("{} {step}", vector.id);

    let source_doc = Document::from_json_string(&input["sourceDocument"].to_string())
        .unwrap_or_else(|e| {
            panic!("{ctx}: input.json.sourceDocument must parse as a Document: {e}")
        });
    let patch: Patch = serde_json::from_value(input["patches"].clone())
        .unwrap_or_else(|e| panic!("{ctx}: input.json.patches must be a JSON Patch: {e}"));
    let target_version_id = field_nonzero_version_id(&output, "signedUpdate.targetVersionId", &ctx);
    let vm_id = field_str(&input, "verificationMethodId", &ctx);
    let secret = SecretKey::try_from(field_hex(&input, "signingMaterial", &ctx))
        .unwrap_or_else(|e| panic!("{ctx}: input.json.signingMaterial is not a secret key: {e}"));

    match source_doc.construct_signed_update(patch.clone(), target_version_id, vm_id, secret) {
        Err(e) if e.code() == ErrorCode::InvalidDidUpdate && e.detail().contains("deactivated") => {
        }
        other => panic!(
            "{ctx}: construct_signed_update must refuse an update over a deactivated \
             sourceDocument, got {other:?}"
        ),
    }

    let (_, source_hash, target_hash) = source_doc
        .construct_unsigned_update(&patch, target_version_id)
        .unwrap_or_else(|e| panic!("{ctx}: the patch must apply to sourceDocument: {e}"));
    assert_eq!(
        hash_b64(&source_hash),
        field_str(&output, "signedUpdate.sourceHash", &ctx),
        "{ctx}: signedUpdate.sourceHash must be the JSON Document Hash of sourceDocument"
    );
    assert_eq!(
        hash_b64(&target_hash),
        field_str(&output, "signedUpdate.targetHash", &ctx),
        "{ctx}: signedUpdate.targetHash must be the JSON Document Hash of sourceDocument \
         with the patch applied"
    );
    assert_eq!(
        output["signedUpdate"]["patch"], input["patches"],
        "{ctx}: signedUpdate.patch must be the step's patches"
    );

    let vendor = Update::from_json_value(output["signedUpdate"].clone())
        .unwrap_or_else(|e| panic!("{ctx}: signedUpdate must parse as an update: {e}"));
    assert_eq!(
        vendor.proof.inner.verification_method,
        absolutize_did_url(vm_id, &source_doc.fields.id),
        "{ctx}: the proof must name the step's verificationMethodId"
    );
    let key = source_doc
        .fields
        .invoking_public_key(&vendor.proof.inner.verification_method)
        .unwrap_or_else(|e| {
            panic!("{ctx}: the proof's verificationMethod must be an invoking method of sourceDocument: {e}")
        });
    CryptoSuite
        .data_integrity_verify_proof(key, &vendor, &ProofPurpose::CapabilityInvocation)
        .unwrap_or_else(|e| {
            panic!(
                "{ctx}: the signedUpdate proof must verify under the key sourceDocument names: {e}"
            )
        });

    output
}

/// The UPDATE-crypto driver body, over an explicit override table so the same
/// code path can be exercised with a hand-written skip in place. Negative
/// sets are held to their entry in [`NEGATIVE_SET_EXPECTATIONS`].
pub(super) fn drive_update_crypto(vectors: &[Vector], overrides: &[SkipOverride]) {
    drive_update_crypto_with(vectors, overrides, NEGATIVE_SET_EXPECTATIONS);
}

/// The update-crypto driver over an explicit negative-set expectation
/// table.
///
/// A positive set must pass every check of [`update_crypto_set`]. A
/// negative set must have an entry in `table`, and its outcome must be the
/// entry's: a `Passes` set must pass, and a `FailsAt` set must fail with a
/// message carrying every recorded substring. A `NoUpdateSteps` set ships
/// no update steps, so update-crypto never applies to it; driving one is a
/// mismatch. Every mismatching set is
/// collected, and the driver then fails naming each set and its scenario.
fn drive_update_crypto_with(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    table: &[NegativeSetExpectation],
) {
    let mut observed = BTreeSet::new();
    let mut mismatches: Vec<String> = Vec::new();
    for vector in vectors {
        if !vector.should_drive_with(AssertionKind::UpdateCrypto, overrides) {
            continue;
        }
        let id = &vector.id;
        if vector.is_negative() {
            let Some(entry) = negative_set_expectation(table, vector) else {
                panic!(
                    "{id}: a negative set driven by update-crypto \
                     needs a negative-set expectation entry (scenario {:?})",
                    vector.scenario_id
                )
            };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                update_crypto_set(vector)
            }))
            .map_err(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            });
            mismatches.extend(update_crypto_mismatch(id, entry, outcome));
        } else {
            update_crypto_set(vector);
        }
        observed.insert(RowKey::set(id.clone()));
    }
    assert!(
        mismatches.is_empty(),
        "{} negative set(s) differ from their expectation entry:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    reconcile_driven_with(AssertionKind::UpdateCrypto, vectors, &observed, overrides);
}

/// Whether a negative set's update-crypto outcome differs from its
/// entry, as the line to report; `None` when it agrees. `outcome` is the
/// panic text of a failing run, or `Err(None)` when the panic payload is
/// not text.
///
/// A `NoUpdateSteps` entry never agrees: update-crypto does not apply to
/// such a set. A `FailsAt` entry with no substrings or a vacuous one (see
/// [`vacuous_substring`]) never agrees either: it would match almost any
/// failure, the harness's own included. A payload that is not text cannot be matched against any
/// entry.
fn update_crypto_mismatch(
    id: &str,
    entry: &NegativeSetExpectation,
    outcome: Result<(), Option<String>>,
) -> Option<String> {
    let scenario = entry.scenario;
    let note = if entry.note.is_empty() {
        String::new()
    } else {
        format!("\n  recorded: {}", entry.note)
    };
    match (entry.update_crypto, outcome) {
        (UpdateCryptoExpectation::NoUpdateSteps, _) => Some(format!(
            "{id} ({scenario}): the entry says the set ships no update steps, but \
             update-crypto drove it{note}"
        )),
        (UpdateCryptoExpectation::FailsAt(subs), _)
            if subs.is_empty() || subs.iter().any(|s| vacuous_substring(s)) =>
        {
            Some(format!(
                "{id} ({scenario}): the entry's FailsAt substrings {subs:?} match any \
                 failure, so they cannot pin this one{note}"
            ))
        }
        (_, Err(None)) => Some(format!(
            "{id} ({scenario}): update-crypto panicked with a payload that is not text, so \
             it cannot be matched against the entry{note}"
        )),
        (UpdateCryptoExpectation::Passes, Ok(())) => None,
        (UpdateCryptoExpectation::Passes, Err(Some(msg))) => Some(format!(
            "{id} ({scenario}): update-crypto must pass for this negative set, but \
             failed: {msg}{note}"
        )),
        (UpdateCryptoExpectation::FailsAt(subs), Ok(())) => Some(format!(
            "{id} ({scenario}): update-crypto must fail with {subs:?} for this \
             negative set, but passed{note}"
        )),
        (UpdateCryptoExpectation::FailsAt(subs), Err(Some(msg))) => {
            (!subs.iter().all(|sub| msg.contains(sub))).then(|| {
                format!(
                    "{id} ({scenario}): update-crypto must fail with {subs:?}, but \
                     failed with: {msg}{note}"
                )
            })
        }
    }
}

/// The comparison of a negative set's update-crypto outcome with its entry
/// refuses what cannot be matched: a `NoUpdateSteps` entry, a `FailsAt`
/// entry with no substrings or a vacuous one, and a panic payload that is
/// not text. A vacuous substring is refused even when the failure carries
/// it: the refusal comes before any matching. It agrees only when a
/// `Passes` set passes and a `FailsAt` set fails carrying every substring.
#[test]
fn update_crypto_mismatch_refuses_what_cannot_be_matched() {
    const ID: &str = "regtest/k1/qgppexmy";
    fn entry(update_crypto: UpdateCryptoExpectation) -> NegativeSetExpectation {
        NegativeSetExpectation {
            scenario: "n24",
            update_crypto,
            cause: &["x"],
            note: "",
        }
    }
    let fail = |msg: &str| Err(Some(msg.to_string()));
    use UpdateCryptoExpectation::{FailsAt, NoUpdateSteps, Passes};

    assert_eq!(update_crypto_mismatch(ID, &entry(Passes), Ok(())), None);
    assert_eq!(
        update_crypto_mismatch(
            ID,
            &entry(FailsAt(&["update sourceHash", "not Multikey"])),
            fail("a update sourceHash b not Multikey c")
        ),
        None
    );

    let carries_them = "the hash of the key: not Multikey";
    type RunOutcome = Result<(), Option<String>>;
    let refused: [(UpdateCryptoExpectation, RunOutcome, &str); 14] = [
        (
            FailsAt(&["not Multikey"]),
            Err(None),
            "a payload that is not text",
        ),
        (Passes, Err(None), "a payload that is not text"),
        (FailsAt(&[]), fail("anything"), "match any failure"),
        (FailsAt(&[]), Err(None), "match any failure"),
        (FailsAt(&[""]), fail("anything"), "match any failure"),
        (FailsAt(&[" "]), fail(carries_them), "match any failure"),
        (FailsAt(&[":"]), fail(carries_them), "match any failure"),
        (FailsAt(&["hash"]), fail(carries_them), "match any failure"),
        (
            FailsAt(&[" not Multikey"]),
            fail(carries_them),
            "match any failure",
        ),
        (FailsAt(&["not Multikey"]), Ok(()), "but passed"),
        (
            FailsAt(&["not Multikey"]),
            fail("unrelated failure"),
            "but failed with: unrelated failure",
        ),
        (Passes, fail("y"), "must pass for this negative set"),
        (NoUpdateSteps, Ok(()), "ships no update steps"),
        (NoUpdateSteps, fail("y"), "ships no update steps"),
    ];
    for (expectation, outcome, want) in refused {
        let line = update_crypto_mismatch(ID, &entry(expectation), outcome.clone())
            .unwrap_or_else(|| panic!("{expectation:?} with {outcome:?} must be refused"));
        assert!(
            line.contains(ID) && line.contains("(n24)") && line.contains(want),
            "{expectation:?} with {outcome:?}: {line}"
        );
    }
    let line = update_crypto_mismatch(ID, &entry(NoUpdateSteps), Err(None))
        .expect("NoUpdateSteps with an unreadable payload is refused");
    assert!(line.contains("ships no update steps"), "{line}");
}

/// Check a step's own `signedUpdate` proof under the key its
/// `sourceDocument` names. `None` for a step over a deactivated source,
/// whose proof [`check_update_over_deactivated_source`] already checks.
fn vendor_proof(vector: &Vector, step: &str) -> Option<Result<(), String>> {
    use crate::cryptosuite::CryptoSuite;
    use crate::zcap::proof::ProofPurpose;

    let input = vector.fixture(&format!("{step}/input.json"));
    if input["sourceDocument"]["deactivated"] == serde_json::Value::Bool(true) {
        return None;
    }
    let output = vector.fixture(&format!("{step}/output.json"));
    let check = || -> Result<(), String> {
        let vendor = Update::from_json_value(output["signedUpdate"].clone())
            .map_err(|e| format!("signedUpdate does not parse as an update: {e}"))?;
        let source_doc = Document::from_json_string(&input["sourceDocument"].to_string())
            .map_err(|e| format!("sourceDocument does not parse: {e}"))?;
        let key = source_doc
            .fields
            .invoking_public_key(&vendor.proof.inner.verification_method)
            .map_err(|e| format!("no invoking key for the proof's verificationMethod: {e}"))?;
        CryptoSuite
            .data_integrity_verify_proof(key, &vendor, &ProofPurpose::CapabilityInvocation)
            .map_err(|e| format!("proof does not verify: {e}"))
    };
    Some(check())
}

/// The update-crypto checks over one set, panicking on the first that
/// fails:
///
/// - every step's own `signedUpdate` proof verifies under the key its
///   `sourceDocument` names ([`vendor_proof`]), before anything else, so a
///   set that fails a later check still has each signature pinned;
/// - (a) version linkage: step NN is update number NN and targets the
///   next version;
/// - (b) hash linkage and (c) document linkage to the previous step;
/// - (f) the proof's cryptosuite;
/// - (d) the re-derived hashes equal the stated ones, and (e) the
///   re-derived proof verifies when the update is applied.
///
/// A step over a deactivated `sourceDocument` is checked by
/// [`check_update_over_deactivated_source`] instead of being re-derived;
/// the step linkage checks apply to it like to any other step.
fn update_crypto_set(vector: &Vector) {
    use crate::document::InitialDocument;

    let to_b64 = hash_b64;
    let id = &vector.id;

    for step in vector.update_layout.step_prefixes() {
        if let Some(Err(e)) = vendor_proof(vector, &step) {
            panic!(
                "{id} {step}: \
                 the vendor signedUpdate proof must verify under the key its sourceDocument names: {e}"
            )
        }
    }

    let mut previous_target_hash: Option<String> = None;
    let mut carried: Option<InitialDocument> = None;

    for (step_index, step) in vector.update_layout.step_prefixes().iter().enumerate() {
        let input = vector.fixture(&format!("{step}/input.json"));

        // (a) Version linkage: step NN is update number NN, and it
        // targets the next version.
        check_step_versions(
            &input,
            &vector.fixture(&format!("{step}/output.json")),
            step_index,
            &format!("{id} {step}"),
        );

        let (output, update) =
            if input["sourceDocument"]["deactivated"] == serde_json::Value::Bool(true) {
                (check_update_over_deactivated_source(vector, step), None)
            } else {
                let StepFixtures { output, update, .. } = signed_update_for_step(vector, step);
                (output, Some(update))
            };

        let stated_source_hash = field_str(&output, "signedUpdate.sourceHash", id);
        let stated_target_hash = field_str(&output, "signedUpdate.targetHash", id);

        // (b) Hash linkage: this step continues the previous one.
        if let Some(prev) = &previous_target_hash {
            assert_eq!(
                stated_source_hash, prev,
                "{id}: {step} sourceHash must equal the previous step's targetHash"
            );
        }

        // (c) Document linkage: the document the previous step produced
        // IS this step's stated source. Compared as `Value`s so the diff
        // is on content, not key ordering.
        if let Some(carried_doc) = &carried {
            let carried_json: serde_json::Value = carried_doc.as_ref().clone();
            assert_eq!(
                carried_json, input["sourceDocument"],
                "{id}: {step} sourceDocument must equal the document produced \
                 by the previous step"
            );
        }

        // (f) Structural proof shape.
        assert_eq!(
            field_str(&output, "signedUpdate.proof.cryptosuite", id),
            "bip340-jcs-2025",
            "{id}: {step} vector proof cryptosuite"
        );

        // A step over a deactivated source was checked on its own terms
        // and is never applied, so nothing carries past it.
        let Some(update) = update else {
            previous_target_hash = Some(stated_target_hash.to_string());
            carried = None;
            continue;
        };

        // (d) Content-bound hashes must equal the vector's
        // signedUpdate. The target version is not compared here: the
        // update was built from it, and (a) ties it to the chain.
        assert_eq!(
            to_b64(&update.source_hash),
            stated_source_hash,
            "{id}: {step} sourceHash"
        );
        assert_eq!(
            to_b64(&update.target_hash),
            stated_target_hash,
            "{id}: {step} targetHash"
        );

        // (e) Proof must VERIFY (not byte-compare proofValue): apply the
        // produced update back to the source initial document.
        // apply_update runs full BIP340 proof verification + target-hash
        // check.
        let mut initial = InitialDocument::from_json_string(&input["sourceDocument"].to_string())
            .unwrap_or_else(|e| {
                panic!(
                    "{id}: {step} sourceDocument must parse as an initial \
                         document: {e}"
                )
            });
        initial
            .apply_update(&update, &AnnouncingBlock::fixed())
            .unwrap_or_else(|e| panic!("{id}: {step} produced proof must verify: {e}"));

        // (g) Carry forward into the next step.
        previous_target_hash = Some(stated_target_hash.to_string());
        carried = Some(initial);
    }
}

/// END-STATE driver: for every update-bearing vector, apply EVERY update
/// step in order starting from step 01's stated `sourceDocument`, and assert
/// the resulting document equals `resolve/output.json.didDocument`.
///
/// This closes the offline document-CONTENT gap for every update-bearing
/// vector. What remains unassertable for these vectors is chain-derived
/// only: beacon-signal discovery, `versionId`/confirmation provenance, and
/// late-publishing detection.
///
/// WHAT THIS ADDS OVER THE UPDATE-CRYPTO DRIVER — this is not duplicate
/// work. `InitialDocument::apply_update` ends by refusing a patched document
/// whose hash is not the update's `target_hash`, so every successful
/// application already proves the patched document is equal-by-JCS-hash to
/// that step's stated `targetHash`; the patch arithmetic is therefore covered
/// already. The genuinely new content here is exactly ONE link: **the final step's target document
/// equals `resolve/output.json.didDocument`** — that the chain of stated
/// hashes actually terminates at the vector's expected resolved document,
/// rather than at some other document that merely hashes to the last
/// `targetHash` the fixture states. If that link holds, exact equality
/// follows structurally; if it does not, the fixture set is internally
/// inconsistent, which is worth failing on.
///
/// The walk starts from `update/01/input.json.sourceDocument`, which already
/// carries the real DID — not `other.json.genesisDocument`, whose id is the
/// `did:btcr2:_` placeholder and would need `into_initial` first.
///
/// THE WALK STOPS AT THE RESOLVED VERSION: a step whose
/// `signedUpdate.targetVersionId` exceeds the main `resolve/output.json`
/// `versionId` is one no resolver applies — an update over a deactivated
/// DID, one announced on a beacon the document has since removed, or one
/// whose signal lies past the resolution height — so it is not applied
/// here either. The cutoff is read from the files, and every step's
/// versions are first pinned to its place in the walk
/// ([`check_step_versions`]), so the targets rise by one per step and the
/// cutoff can only trim the end: every step at or below the resolved
/// version is applied, and a mismatch there still fails. A skipped step's
/// own content is the update-crypto driver's to
/// check. The resolved version is the vendor's claim, and only the resolve
/// driver ties it to what a resolver actually does, so the cutoff is
/// allowed only on a set whose Resolve row is driven: a cutoff anywhere
/// else fails, naming the set.
///
/// The comparison is EXACT and needs no key normalization. `InitialDocument`
/// derives only `Clone, Debug, PartialEq, Eq` — it is neither `Serialize` nor
/// `Deserialize` — so the accessor is
/// `impl AsRef<Value> for InitialDocument`, whose backing `json_data` is
/// already a `serde_json::Value`. Both sides are therefore `Value`, whose
/// `PartialEq` compares objects by key set and value rather than by textual
/// key order. In particular `deactivated` is OMITTED (not `false`) when
/// unset on both sides, so no key is normalized away here.
///
/// Coverage is observed, not declared: `observed.insert` runs once per
/// vector AFTER the end-state comparison, so a chain that aborts part-way
/// can never be counted as covered.
#[test]
fn op_vectors_updates_apply_to_expected_end_state() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    drive_end_state(&vectors, SKIP_OVERRIDES);
}

/// The END-STATE driver body, over an explicit override table so the same
/// code path can be exercised with a hand-written skip in place.
pub(super) fn drive_end_state(vectors: &[Vector], overrides: &[SkipOverride]) {
    use crate::document::InitialDocument;

    let mut observed = BTreeSet::new();
    for vector in vectors {
        if !vector.should_drive_with(AssertionKind::EndState, overrides) {
            continue;
        }
        let id = &vector.id;

        let steps = vector.update_layout.step_prefixes();
        let output = vector.fixture("resolve/output.json");

        // The resolved version, read as metadata (a string `versionId`);
        // each step's target is read as an update-payload integer.
        let resolved_version_id = match parse_outcome(&output, &format!("{id}/resolve/output.json"))
        {
            Outcome::Positive { version_id, .. } => version_id,
            Outcome::Error { code } => {
                panic!("{id}: an end-state row resolves to a document, got error {code}")
            }
        };

        // The walk starts from step 01's stated source document and carries
        // each step's result forward.
        let mut carried: Option<InitialDocument> = None;

        for (step_index, step) in steps.iter().enumerate() {
            let ctx = format!("{id} {step}");
            let step_output = vector.fixture(&format!("{step}/output.json"));

            // Version linkage, mirrored from the update-crypto driver and
            // checked before the cutoff branches on the target: step NN is
            // update number NN and targets the next version. Without it an
            // inflated target would drop its step from the walk unseen,
            // and a mis-ordered walk would surface only as an opaque
            // target-hash mismatch.
            check_step_versions(
                &vector.fixture(&format!("{step}/input.json")),
                &step_output,
                step_index,
                &ctx,
            );

            let target_version_id =
                field_nonzero_version_id(&step_output, "signedUpdate.targetVersionId", &ctx);
            if target_version_id.get() > resolved_version_id {
                // The cutoff trusts the vendor's resolved version; only
                // the resolve driver confirms that a resolver stops
                // there, so the cutoff is allowed only where it runs.
                assert!(
                    vector.should_drive_with(AssertionKind::Resolve, overrides),
                    "{id}: {step} targets version {target_version_id} above the resolved \
                     version {resolved_version_id}, but the set's Resolve row is not \
                     driven, so nothing confirms the resolver stops there"
                );
                continue;
            }

            let StepFixtures { input, update, .. } = signed_update_for_step(vector, step);

            let mut doc = match carried.take() {
                Some(doc) => doc,
                None => InitialDocument::from_json_string(&input["sourceDocument"].to_string())
                    .unwrap_or_else(|e| {
                        panic!(
                            "{id}: {step} sourceDocument must parse as an initial \
                             document: {e}"
                        )
                    }),
            };
            doc.apply_update(&update, &AnnouncingBlock::fixed())
                .unwrap_or_else(|e| panic!("{id}: applying {step} must succeed: {e}"));
            carried = Some(doc);
        }

        let doc = carried
            .unwrap_or_else(|| panic!("{id}: an end-state row applies at least one update step"));

        let got: serde_json::Value = doc.as_ref().clone();
        let want: serde_json::Value = output["didDocument"].clone();
        assert_eq!(
            got, want,
            "{id}: applying every update step up to the resolved version in order \
             must reproduce resolve/output.json.didDocument"
        );

        observed.insert(RowKey::set(id.clone()));
    }
    reconcile_driven_with(AssertionKind::EndState, vectors, &observed, overrides);
}
