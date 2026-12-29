//! What the drivers expect where a set is negative or departs from the
//! specification: the divergence tables, the negative-set table and their checks.

use super::*;
use crate::identifier::Sha256Hash;
use std::collections::{BTreeMap, BTreeSet};

/// An error code a test vector records where the specification names a different one.
pub(crate) struct CodeDivergence {
    /// The code in the vector's `didResolutionMetadata.error`.
    pub(crate) vector_code: &'static str,
    /// The code the specification defines, which the resolver emits.
    pub(crate) spec_code: &'static str,
    /// The full `other.json` `scenarioId` the divergence applies to. `None`
    /// applies it to every vector recording `vector_code`.
    pub(crate) scenario: Option<&'static str>,
    /// The upstream issue or pull request that tracks reconciling the two.
    pub(crate) issue: &'static str,
}

/// The error codes where a vector and the specification disagree, each with
/// the upstream thread tracking the reconciliation.
///
/// Pinned in BOTH directions:
/// - a negative row whose emitted code differs from its vector's code and is
///   not listed here fails as a NEW divergence, instead of being absorbed;
/// - a listed entry that no driven negative case uses fails too
///   ([`unused_divergences`]), telling the reader to delete the entry.
///
/// A listed row stays DRIVEN and asserts that the resolver emits the
/// specification's code ([`expected_emitted_code`]). This is not a skip:
/// `SKIP_OVERRIDES` must never be used for code drift, because a skipped row
/// asserts nothing and a later regression in the emitted code would pass.
///
/// An entry applies to every vector recording its `vector_code`, or, when it
/// names a `scenario`, only to that scenario's vectors: a code the
/// specification changed for one case but not for its siblings (one scenario
/// recording `INVALID_DID` where the specification now names another code,
/// while other scenarios still rightly record `INVALID_DID`).
///
/// The test suite records the late-publishing error under the code
/// `LATE_PUBLISHING_ERROR`, where the specification names it `LATE_PUBLISHING`.
/// Once the suite is regenerated with the specification's code, no driven row
/// records `LATE_PUBLISHING_ERROR` any more and [`unused_divergences`] fails,
/// telling the reader to drop the entry.
///
/// The `n04-x1-genesis-hash-mismatch` vectors predate did-btcr2#398, which
/// makes a sidecar Genesis Document of the wrong hash `INVALID_OPTIONS`; they
/// still record `INVALID_DID`, which the other `INVALID_DID` scenarios (a DID
/// that does not decode) rightly keep, so that entry is scoped to n04.
pub(crate) const ERROR_CODE_DIVERGENCES: &[CodeDivergence] = &[
    CodeDivergence {
        vector_code: "LATE_PUBLISHING_ERROR",
        spec_code: "LATE_PUBLISHING",
        scenario: None,
        issue: "dcdpr/did-btcr2-js#204",
    },
    CodeDivergence {
        vector_code: "INVALID_DID",
        spec_code: "INVALID_OPTIONS",
        scenario: Some("n04-x1-genesis-hash-mismatch"),
        issue: "did-btcr2#398",
    },
];

/// The code the resolver must emit for a row whose vector records
/// `vector_code` and belongs to `scenario` (its `other.json` `scenarioId`):
/// the specification's code of an entry scoped to that scenario, else that of
/// an unscoped entry for the code, else the vector's own code.
pub(crate) fn expected_emitted_code<'a>(
    vector_code: &'a str,
    scenario: Option<&str>,
    divergences: &'a [CodeDivergence],
) -> &'a str {
    let listed = |d: &&CodeDivergence| d.vector_code == vector_code;
    divergences
        .iter()
        .filter(listed)
        .find(|d| d.scenario.is_some() && d.scenario == scenario)
        .or_else(|| {
            divergences
                .iter()
                .filter(listed)
                .find(|d| d.scenario.is_none())
        })
        .map_or(vector_code, |d| d.spec_code)
}

/// Divergence entries no driven negative row uses.
///
/// A use is a row the drive gate admits — a set's main resolve pair or one of
/// its `resolve/NN` cases — whose expected outcome is an error with the
/// entry's `vector_code`, and, for an entry scoped to a scenario, whose set
/// belongs to that scenario. A matching row that is skipped does not count: it
/// asserts nothing, so it cannot justify keeping the entry.
pub(crate) fn unused_divergences(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    divergences: &[CodeDivergence],
) -> Vec<String> {
    let records = |outcome: &Outcome, code: &str| matches!(outcome, Outcome::Error { code: recorded } if recorded == code);
    divergences
        .iter()
        .filter(|d| {
            !vectors.iter().any(|v| {
                if d.scenario.is_some() && v.scenario_id.as_deref() != d.scenario {
                    return false;
                }
                let main = v.should_drive_row_with(AssertionKind::Resolve, None, overrides)
                    && records(&v.outcome, d.vector_code);
                let case = v.resolve_cases.iter().any(|c| {
                    v.should_drive_row_with(AssertionKind::ResolveOption, Some(&c.name), overrides)
                        && records(&c.outcome, d.vector_code)
                });
                main || case
            })
        })
        .map(|d| {
            let scope = d
                .scenario
                .map_or(String::new(), |s| format!(" in scenario {s}"));
            format!(
                "  {} -> {} ({}) — no driven negative case{scope} records this code; delete \
                 the entry",
                d.vector_code, d.spec_code, d.issue
            )
        })
        .collect()
}

/// Divergence entries that cannot be right on their face: a vector code equal
/// to its specification code (no divergence at all), a vector code listed more
/// than once for one scope (two answers for one code), and a scoped entry for
/// a code that also has an unscoped entry (the unscoped one already decides
/// that scenario's code, so the two overlap).
pub(crate) fn malformed_divergences(divergences: &[CodeDivergence]) -> Vec<String> {
    let mut rows = Vec::new();
    for d in divergences {
        if d.vector_code == d.spec_code {
            rows.push(format!(
                "  {} -> {} ({}) — the vector and specification codes are equal; this is not a \
                 divergence, delete the entry",
                d.vector_code, d.spec_code, d.issue
            ));
        }
    }
    let mut counts: BTreeMap<(&str, Option<&str>), usize> = BTreeMap::new();
    for d in divergences {
        *counts.entry((d.vector_code, d.scenario)).or_default() += 1;
    }
    for ((code, scenario), count) in counts {
        if count > 1 {
            let scope = scenario.map_or(String::new(), |s| format!(" for scenario {s}"));
            rows.push(format!(
                "  {code} is listed {count} times{scope} — keep one entry per vector code and \
                 scenario"
            ));
        }
    }
    for d in divergences {
        if let Some(scenario) = d.scenario
            && divergences
                .iter()
                .any(|u| u.scenario.is_none() && u.vector_code == d.vector_code)
        {
            rows.push(format!(
                "  {} -> {} ({}) for scenario {scenario} overlaps the unscoped entry for {}; \
                 keep one",
                d.vector_code, d.spec_code, d.issue, d.vector_code
            ));
        }
    }
    rows
}

/// A scenario whose vectors record an error the current specification no
/// longer raises: the specification resolves the DID instead.
///
/// The scenario's Resolve rows stay DRIVEN. A row recording `vector_code` must
/// resolve at `version_id`, not deactivated, to the document the vector's last
/// update commits to: the resolved document's JSON Document Hash must equal
/// that update's `signedUpdate.targetHash` ([`outcome_target_hash`]). Asserting
/// the version and the document, not only the absence of an error, keeps a
/// wrong document from passing. An error, another version, a deactivated
/// document or another hash fails the row naming the divergence.
pub(crate) struct OutcomeDivergence {
    /// The full `other.json` `scenarioId` the divergence applies to.
    pub(crate) scenario: &'static str,
    /// The code in the vector's `didResolutionMetadata.error`.
    pub(crate) vector_code: &'static str,
    /// The `versionId` the specification resolves the DID at.
    pub(crate) version_id: u64,
    /// The upstream issue or pull request that changed the outcome.
    pub(crate) issue: &'static str,
}

/// The scenarios whose recorded error the specification no longer raises,
/// each with the upstream thread that changed the outcome.
///
/// Pinned in both directions, like [`ERROR_CODE_DIVERGENCES`]: a listed entry
/// that no driven Resolve row of its scenario recording its code uses fails
/// ([`unused_outcome_divergences`]), telling the reader to delete it once the
/// vectors are re-recorded; a scenario listed twice, or also listed as a
/// scoped code divergence, is malformed ([`malformed_outcome_divergences`]).
/// This is not a skip: `SKIP_OVERRIDES` must never be used for it.
///
/// The `n24-k1-invalid-update-patch-invalid-document` vectors predate
/// did-btcr2#396, under which a verification method that does not sign is not
/// checked against its `type`: their update retypes `#initialKey` to
/// `JsonWebKey2020`, signed by `#initialKey` while the source document still
/// declares it a `Multikey`, so the update applies and the DID resolves at
/// version 2. The entry goes once the test suite re-records n24.
pub(crate) const OUTCOME_DIVERGENCES: &[OutcomeDivergence] = &[OutcomeDivergence {
    scenario: "n24-k1-invalid-update-patch-invalid-document",
    vector_code: "INVALID_DID_UPDATE",
    version_id: 2,
    issue: "did-btcr2#396",
}];

/// The two divergence tables the Resolve drivers consult.
pub(crate) struct Divergences {
    /// A vector's recorded code against the code the specification names.
    pub(crate) codes: &'static [CodeDivergence],
    /// A vector's recorded error against the resolve the specification
    /// requires.
    pub(crate) outcomes: &'static [OutcomeDivergence],
}

/// The live divergence tables.
pub(crate) const DIVERGENCES: Divergences = Divergences {
    codes: ERROR_CODE_DIVERGENCES,
    outcomes: OUTCOME_DIVERGENCES,
};

/// The outcome divergence for a row of `vector` that records `vector_code`:
/// the entry naming the vector's scenario and that code, if any.
pub(crate) fn outcome_divergence<'t>(
    table: &'t [OutcomeDivergence],
    vector: &Vector,
    vector_code: &str,
) -> Option<&'t OutcomeDivergence> {
    let scenario = vector.scenario_id.as_deref()?;
    table
        .iter()
        .find(|d| d.scenario == scenario && d.vector_code == vector_code)
}

/// The JSON Document Hash the specification's resolve of an outcome-divergent
/// vector must produce: the `signedUpdate.targetHash` of the update output its
/// layout names last (`update/output.json` for the flat layout, the last
/// numbered step's `output.json` otherwise), decoded from base64url.
///
/// The vector's `resolve/output.json` holds an error, not a document, so the
/// last update's commitment is the only statement of the resolved document it
/// carries. An error names the file and the member at fault.
pub(crate) fn outcome_target_hash(vector: &Vector) -> Result<Sha256Hash, String> {
    use base64::Engine as _;

    let step = vector.update_layout.step_prefixes().pop().ok_or_else(|| {
        format!(
            "{}: the set ships no update step, so no signedUpdate.targetHash names the \
             document the specification resolves",
            vector.id
        )
    })?;
    let rel = format!("{step}/output.json");
    let path = vector.dir.join(&rel);
    let ctx = format!("{}/{rel}", vector.id);
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("{ctx}: {} is missing or unreadable: {e}", path.display()))?;
    let output: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("{ctx}: not valid JSON: {e}"))?;
    let encoded = output["signedUpdate"]["targetHash"]
        .as_str()
        .ok_or_else(|| format!("{ctx}: signedUpdate.targetHash is missing or not a string"))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| format!("{ctx}: signedUpdate.targetHash is not base64url: {e}"))?;
    Sha256Hash::try_from(bytes)
        .map_err(|e| format!("{ctx}: signedUpdate.targetHash is not a SHA-256 hash: {e}"))
}

/// The driven Resolve rows that use outcome divergence `d`: the main pair or a
/// `resolve/NN` case of a set of its scenario, admitted by the drive gate,
/// whose expected outcome is an error with its `vector_code`.
pub(crate) fn outcome_divergence_rows(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    d: &OutcomeDivergence,
) -> Vec<RowKey> {
    let records =
        |outcome: &Outcome| matches!(outcome, Outcome::Error { code } if code == d.vector_code);
    let mut rows = Vec::new();
    for v in vectors
        .iter()
        .filter(|v| v.scenario_id.as_deref() == Some(d.scenario))
    {
        if v.should_drive_row_with(AssertionKind::Resolve, None, overrides) && records(&v.outcome) {
            rows.push(RowKey::set(v.id.clone()));
        }
        for c in &v.resolve_cases {
            if v.should_drive_row_with(AssertionKind::ResolveOption, Some(&c.name), overrides)
                && records(&c.outcome)
            {
                rows.push(RowKey::case(v.id.clone(), c.name.clone()));
            }
        }
    }
    rows
}

/// Outcome divergence entries no driven Resolve row uses
/// ([`outcome_divergence_rows`]). A matching row that is skipped does not
/// count: it asserts nothing, so it cannot justify keeping the entry.
pub(crate) fn unused_outcome_divergences(
    vectors: &[Vector],
    overrides: &[SkipOverride],
    table: &[OutcomeDivergence],
) -> Vec<String> {
    table
        .iter()
        .filter(|d| outcome_divergence_rows(vectors, overrides, d).is_empty())
        .map(|d| {
            format!(
                "  {} records {} where {} resolves at versionId {} — no driven Resolve row of \
                 the scenario records this code; delete the entry",
                d.scenario, d.vector_code, d.issue, d.version_id
            )
        })
        .collect()
}

/// Outcome divergence entries that cannot be right on their face: a scenario
/// listed more than once (two answers for one scenario), and a scenario that
/// also has a scoped code divergence (one says the row resolves, the other
/// which error it raises).
pub(crate) fn malformed_outcome_divergences(
    table: &[OutcomeDivergence],
    code_divergences: &[CodeDivergence],
) -> Vec<String> {
    let mut rows = Vec::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for d in table {
        *counts.entry(d.scenario).or_default() += 1;
    }
    for (scenario, count) in counts {
        if count > 1 {
            rows.push(format!(
                "  {scenario} is listed {count} times — keep one outcome divergence per scenario"
            ));
        }
    }
    for d in table {
        if code_divergences
            .iter()
            .any(|c| c.scenario == Some(d.scenario))
        {
            rows.push(format!(
                "  {} ({}) also has a scoped code divergence; a scenario either resolves or \
                 raises another code, keep one",
                d.scenario, d.issue
            ));
        }
    }
    rows
}

/// The scenario number of a discovered set: the leading segment of its
/// `other.json.scenarioId` (`09a` for `09a-x1-cas-update-announcement`). Every
/// network ships the same scenarios under different ids, so the corpus pins
/// below name scenarios and check them on every network.
pub(crate) fn scenario_number(v: &Vector) -> &str {
    let id = v
        .scenario_id
        .as_deref()
        .unwrap_or_else(|| panic!("{}: other.json must name its scenario", v.id));
    id.split('-').next().unwrap_or(id)
}

/// The networks the checked-out suite ships vectors for.
pub(super) const LIVE_NETWORKS: [&str; 4] = ["mutinynet", "regtest", "signet", "testnet4"];

/// `(network, scenario)` pairs for every live network and each named scenario.
pub(super) fn on_every_network(scenarios: &[&str]) -> BTreeSet<(String, String)> {
    LIVE_NETWORKS
        .iter()
        .flat_map(|n| {
            scenarios
                .iter()
                .map(move |s| (n.to_string(), s.to_string()))
        })
        .collect()
}

/// What the update-crypto driver must observe on a negative set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateCryptoExpectation {
    /// Every step's own proof verifies, and every step re-derives, links and
    /// verifies: the set's rejection comes from somewhere other than its
    /// update's hashes or signature.
    Passes,
    /// The driver fails, and its message contains every one of these: the
    /// check that failed and the reason it gives.
    FailsAt(&'static [&'static str]),
    /// The set ships no update steps, so there is nothing for update-crypto to
    /// check; the driver never runs on it.
    NoUpdateSteps,
}

/// A negative scenario's expectations, the same on every network.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NegativeSetExpectation {
    /// `other.json.scenarioId` prefix, e.g. `n24`.
    pub(crate) scenario: &'static str,
    /// What the update-crypto driver observes; `NoUpdateSteps` exactly when
    /// the set ships no update steps.
    pub(crate) update_crypto: UpdateCryptoExpectation,
    /// Text the rejection's problem-details detail must contain, in this
    /// crate's own wording; empty exactly when the set's Resolve row is not
    /// driven.
    pub(crate) cause: &'static [&'static str],
    /// Why the outcome is what it is when that is not obvious from the
    /// scenario (a vector that differs from what its scenario describes, a
    /// fault caught by an earlier check); empty otherwise.
    pub(crate) note: &'static str,
}

/// Every negative scenario of the checked-out suite. Synthetic corpora have
/// no entry.
///
/// Each entry is what the update-crypto driver observes on that scenario's
/// sets, on every network, and the text the Resolve row's rejection detail
/// must carry. The invalid-DID scenarios n01-n04 ship no update steps and
/// carry `NoUpdateSteps`; their cause names the scenario's fault and differs
/// between the four, so a set rejected on another parse path, or failing to
/// parse where it should reach the genesis-hash comparison, fails. A cause is this crate's own wording, never the vector's
/// `errorMessage`, which is another implementation's text; the same
/// fault-class text may serve two scenarios. An upstream change to a negative scenario is taken
/// in by re-observing the sets and editing the entry, never by editing the
/// vector.
pub(crate) const NEGATIVE_SET_EXPECTATIONS: &[NegativeSetExpectation] = &[
    NegativeSetExpectation {
        scenario: "n01",
        update_crypto: UpdateCryptoExpectation::NoUpdateSteps,
        cause: &["does not decode as Bech32", "invalid checksum"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n02",
        update_crypto: UpdateCryptoExpectation::NoUpdateSteps,
        cause: &["does not decode as Bech32", "failed to convert bits"],
        note: "the bech32 decoder reports bad padding as a failed 5-to-8-bit conversion; \
               that is the only failure of the conversion on decode",
    },
    NegativeSetExpectation {
        scenario: "n03",
        update_crypto: UpdateCryptoExpectation::NoUpdateSteps,
        cause: &["invalid network identifier"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n04",
        update_crypto: UpdateCryptoExpectation::NoUpdateSteps,
        cause: &["genesisDocument does not match the DID's genesis hash"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n05",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["update_hash="],
        note: "the update is sound; the set is rejected because the update data is missing \
               at resolution",
    },
    NegativeSetExpectation {
        scenario: "n10",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "the vendor signedUpdate proof must verify",
            "proof context does not match update context",
        ]),
        cause: &["update @context is not the pinned BTCR2 Unsigned Update context array"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n11",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "the vendor signedUpdate proof must verify",
            "proof context does not match update context",
        ]),
        cause: &["update @context is not the pinned BTCR2 Unsigned Update context array"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n12",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "the vendor signedUpdate proof must verify",
            "proof context does not match update context",
        ]),
        cause: &["update proof @context is not the pinned BTCR2 Unsigned Update context array"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n13",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["proof capabilityAction is not \"Write\""],
        note: "the wrong capabilityAction is signed data under a valid proof; only the \
               resolver checks its value",
    },
    NegativeSetExpectation {
        scenario: "n14",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["proof capability is not the root capability URN of this DID"],
        note: "the wrong capability is signed data under a valid proof; only the resolver \
               checks its value",
    },
    NegativeSetExpectation {
        scenario: "n15",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "the vendor signedUpdate proof must verify",
            "proof purpose was expected to be capabilityInvocation",
        ]),
        cause: &["proof proofPurpose is not capabilityInvocation"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n16",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "the vendor signedUpdate proof must verify",
            "verificationMethod id not present in the capabilityInvocation set",
        ]),
        cause: &["verificationMethod id not present in the capabilityInvocation set"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n17",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "the vendor signedUpdate proof must verify",
            "verificationMethod id not present in the capabilityInvocation set",
        ]),
        cause: &["verificationMethod id not present in the capabilityInvocation set"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n18",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "the vendor signedUpdate proof must verify",
            "verification failed",
        ]),
        cause: &["update proof failed verification", "verification failed"],
        note: "",
    },
    NegativeSetExpectation {
        scenario: "n19",
        update_crypto: UpdateCryptoExpectation::FailsAt(&["update sourceHash"]),
        cause: &[
            "update sourceHash",
            "does not match the contemporary document hash",
        ],
        note: "the re-derived sourceHash differs from the stated one; the check names only \
               the field",
    },
    NegativeSetExpectation {
        scenario: "n20",
        update_crypto: UpdateCryptoExpectation::FailsAt(&["update targetHash"]),
        cause: &["hash of updated document does not match target hash"],
        note: "the re-derived targetHash differs from the stated one; the check names only \
               the field",
    },
    NegativeSetExpectation {
        scenario: "n21",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "signedUpdate.targetVersionId must be sourceVersionId + 1",
        ]),
        cause: &["while the current versionId is"],
        note: "the update skips a version; the version-linkage check refuses it before any \
               hash is derived",
    },
    NegativeSetExpectation {
        scenario: "n22",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "construct_signed_update must succeed",
            "unable to apply JSON Patch",
            "'/service/9'",
        ]),
        cause: &["unable to apply JSON Patch"],
        note: "the patch replaces a service entry that does not exist, so the update cannot \
               be built",
    },
    NegativeSetExpectation {
        scenario: "n23",
        update_crypto: UpdateCryptoExpectation::FailsAt(&[
            "construct_signed_update must succeed",
            "update may not change the DID document id",
        ]),
        cause: &["may not change the DID document id"],
        note: "the patch changes the document id, so the update cannot be built",
    },
    NegativeSetExpectation {
        scenario: "n24",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &[],
        note: "the patch retypes a verification method, which did-btcr2#396 makes a conformant \
               document, so the update builds and the set resolves; its Resolve row is held to \
               that resolve by an outcome divergence",
    },
    NegativeSetExpectation {
        scenario: "n25",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["proof created is after the announcing block's header timestamp"],
        note: "the fault is the proof's created time against the announcing block, which only \
               the resolver sees",
    },
    NegativeSetExpectation {
        scenario: "n26",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["proof expires is before the announcing block's mediantime"],
        note: "the fault is the proof's expires time against the announcing block, which only \
               the resolver sees",
    },
    NegativeSetExpectation {
        scenario: "n27",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["proof expires is before the announcing block's mediantime"],
        note: "expires is before created, but on every network it is also before the \
               announcing block's mediantime, so the vector never isolates the \
               created-versus-expires fault; the fault is only the resolver's to see \
               (raised upstream)",
    },
    NegativeSetExpectation {
        scenario: "n28",
        update_crypto: UpdateCryptoExpectation::FailsAt(&["must be update number 2 in the chain"]),
        cause: &["found hash", ", expected"],
        note: "the second update is a conflicting update for version 2; the version-linkage \
               check refuses it, and both proofs verify",
    },
    NegativeSetExpectation {
        scenario: "n29",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &[
            "the SMT Proof for this root does not verify for",
            "the SMT Proof's computed root is not its id",
        ],
        note: "the fault is in the SMT proof, which the update itself does not carry; the \
               proof's computed root is not the signal's root",
    },
    NegativeSetExpectation {
        scenario: "n30",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["no SMT Proof in the sidecar has this id"],
        note: "the fault is in the SMT proof, which the update itself does not carry; the \
               proof is filed under another root (its `id` differs from the root)",
    },
    NegativeSetExpectation {
        scenario: "n31",
        update_crypto: UpdateCryptoExpectation::Passes,
        cause: &["no SMT Proof in the sidecar has this id"],
        note: "the fault is in the SMT proof, which the update itself does not carry; the \
               sidecar carries no SMT Proof",
    },
];

/// The table entry for a negative set's scenario, or `None` when the set has
/// no scenario id or the table does not name its scenario. Completeness over
/// the live corpus is the guard test's job, not this lookup's.
pub(crate) fn negative_set_expectation<'t>(
    table: &'t [NegativeSetExpectation],
    vector: &Vector,
) -> Option<&'t NegativeSetExpectation> {
    let id = vector.scenario_id.as_deref()?;
    let scenario = id.split('-').next().unwrap_or(id);
    table.iter().find(|entry| entry.scenario == scenario)
}

/// Fewest letters and digits a negative-set substring may carry.
///
/// The shortest live substrings carry exactly eight: `", expected"` in a cause
/// list and `"'/service/9'"` in an update-crypto `FailsAt` list. Eight rejects
/// the short lone words that turn up in almost any harness panic (`hash`,
/// `error`, `failed`, `update`, `invalid`). Every substring is an excerpt of a
/// real failure message, so one that is too short can always be lengthened
/// from that same message.
pub(crate) const MIN_SUBSTRING_ALNUM: usize = 8;

/// Whether `s` is too weak to pin a failure: blank, padded with leading or
/// trailing whitespace, or carrying fewer than [`MIN_SUBSTRING_ALNUM`] letters
/// and digits. Such a substring matches almost any failure, the harness's own
/// panics included, so an expectation built on it proves nothing.
///
/// Letters and digits are counted rather than non-whitespace characters:
/// `"::::::::"` is eight characters long and matches any Rust path in a
/// panic. This does not check which check the substring names.
pub(crate) fn vacuous_substring(s: &str) -> bool {
    s != s.trim() || s.chars().filter(|c| c.is_alphanumeric()).count() < MIN_SUBSTRING_ALNUM
}

/// What is wrong with the cause column of `table` over the live negative
/// sets of `vectors`, one line per fault; empty when the column is sound.
///
/// A cause list is empty exactly when the set's Resolve row is not driven
/// under `overrides`: a driven row with no cause would pass on the code
/// alone, and a cause on an undriven row is never checked. Every cause names
/// the fault: it is not vacuous (see [`vacuous_substring`]) and not
/// code-shaped (only upper-case letters and underscores). A set with no entry is the scenario-level guard's to report,
/// not this one's.
///
/// A set whose main pair is held to the specification's resolve by an entry
/// of `outcomes` ([`OutcomeDivergence`]) is the exception: its Resolve row is
/// driven but resolves, so there is no rejection for a cause to describe, and
/// its cause list must be empty.
pub(crate) fn cause_column_problems(
    table: &[NegativeSetExpectation],
    vectors: &[Vector],
    overrides: &[SkipOverride],
    outcomes: &[OutcomeDivergence],
) -> Vec<String> {
    let mut problems = Vec::new();
    for v in vectors.iter().filter(|v| v.is_negative()) {
        let Some(entry) = negative_set_expectation(table, v) else {
            continue;
        };
        let (id, scenario) = (&v.id, entry.scenario);
        let resolves = match &v.outcome {
            Outcome::Error { code } => outcome_divergence(outcomes, v, code).is_some(),
            Outcome::Positive { .. } => false,
        };
        if resolves {
            if !entry.cause.is_empty() {
                problems.push(format!(
                    "{id} ({scenario}): cause list must be empty for a set an outcome divergence \
                     holds to the specification's resolve"
                ));
            }
        } else if entry.cause.is_empty() == v.should_drive_with(AssertionKind::Resolve, overrides) {
            problems.push(format!(
                "{id} ({scenario}): cause list must be empty exactly when the Resolve row is \
                 not driven"
            ));
        }
        for s in entry.cause {
            if vacuous_substring(s) || s.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
                problems.push(format!(
                    "{id} ({scenario}): cause {s:?} must name the fault, not only the code"
                ));
            }
        }
    }
    problems
}

/// What is wrong with the update-crypto column of `table` over the negative
/// sets of `vectors`, one line per fault; empty when the column is sound.
///
/// An entry is `NoUpdateSteps` exactly when its set ships no update steps:
/// update-crypto never drives such a set, so any other expectation on it is
/// never checked, and `NoUpdateSteps` on a set with steps would hide what the
/// driver observes. A set with no entry is the scenario-level guard's to
/// report, not this one's.
///
/// Every `FailsAt` entry, with or without a set, carries at least one
/// substring and none is vacuous (see [`vacuous_substring`]): an empty list or
/// a vacuous substring matches almost any failure, so it would accept a
/// harness panic as the expected one.
pub(crate) fn update_crypto_column_problems(
    table: &[NegativeSetExpectation],
    vectors: &[Vector],
) -> Vec<String> {
    let mut problems = Vec::new();
    for entry in table {
        let UpdateCryptoExpectation::FailsAt(subs) = entry.update_crypto else {
            continue;
        };
        let scenario = entry.scenario;
        if subs.is_empty() {
            problems.push(format!(
                "{scenario}: update-crypto FailsAt needs at least one substring; \
                 an empty list matches any failure"
            ));
        }
        for s in subs.iter().filter(|s| vacuous_substring(s)) {
            problems.push(format!(
                "{scenario}: update-crypto FailsAt substring {s:?} matches any failure"
            ));
        }
    }
    for v in vectors.iter().filter(|v| v.is_negative()) {
        let Some(entry) = negative_set_expectation(table, v) else {
            continue;
        };
        let (id, scenario) = (&v.id, entry.scenario);
        if (entry.update_crypto == UpdateCryptoExpectation::NoUpdateSteps)
            != v.update_layout.step_prefixes().is_empty()
        {
            problems.push(format!(
                "{id} ({scenario}): update-crypto is NoUpdateSteps exactly when the set ships \
                 no update steps"
            ));
        }
    }
    problems
}

/// The scenarios whose genesis document declares an SMT beacon.
pub(super) const SMT_BEACON_SCENARIOS: [&str; 10] = [
    "11a", "11b", "12a", "12b", "25a", "25b", "25c", "n29", "n30", "n31",
];

/// The scenarios whose genesis document or updates are CAS-delivered, or whose
/// genesis document declares a CAS beacon: each is driven, its content
/// answered from the network's CAS store. 11a and 11b are SMT-beacon sets
/// whose genesis document and update come from the store.
pub(super) const CAS_DRIVEN_SCENARIOS: [&str; 10] = [
    "05", "06", "08", "09a", "09b", "10a", "10b", "11a", "11b", "20",
];
