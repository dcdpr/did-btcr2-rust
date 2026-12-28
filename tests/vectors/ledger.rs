//! The row ledger: assertion kinds, skip reasons, the driven floor, the
//! reconciliation of driven rows, the summaries and the minted scenarios.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The six assertions the harness can make about an operation vector.
///
/// Accounting is per row rather than per vector: a vector whose derivation is
/// asserted but whose resolve cannot be driven offline must show up as one
/// driven row and one skipped row, not as a single "covered" vector. A row is
/// one (vector x kind) pair ([`RowKey::set`]), except for `ResolveOption`,
/// which has one row per numbered resolve case ([`RowKey::case`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum AssertionKind {
    /// `create/input.json` -> the encoded DID equals `create/output.json.did`.
    Derivation,
    /// `other.json.genesisKeys.secret` derives `genesisKeys.public` and the
    /// genesis key, and every update step signs with a declared secret that
    /// derives the key of the method its `verificationMethodId` names.
    GenesisKey,
    /// The resolver FSM resolves the vector to `resolve/output.json`.
    Resolve,
    /// Each update step's content-bound triple and BIP340 proof re-derive from
    /// its own inputs and verify against its source document.
    UpdateCrypto,
    /// Applying every update step in order to the genesis document reproduces
    /// `resolve/output.json.didDocument`.
    EndState,
    /// One resolve case under `resolve/NN/`, driven with that case's own
    /// options; `Resolve` stays the main `resolve/input.json`/`output.json`
    /// pair, so its count stays comparable across corpus revisions.
    ResolveOption,
}

impl AssertionKind {
    /// Every kind, in report order.
    pub(crate) const ALL: [AssertionKind; 6] = [
        Self::Derivation,
        Self::GenesisKey,
        Self::Resolve,
        Self::UpdateCrypto,
        Self::EndState,
        Self::ResolveOption,
    ];
}

impl fmt::Display for AssertionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Derivation => f.write_str("derivation"),
            Self::GenesisKey => f.write_str("genesis-key"),
            Self::Resolve => f.write_str("resolve"),
            Self::UpdateCrypto => f.write_str("update-crypto"),
            Self::EndState => f.write_str("end-state"),
            Self::ResolveOption => f.write_str("resolve-option"),
        }
    }
}

/// The ledger's unit of accounting: one row per (set, kind), except
/// [`AssertionKind::ResolveOption`], which has one row per `resolve/NN` case of
/// the set.
///
/// Drivers insert the key of every row they actually asserted against, and the
/// ledger derives the keys it expects; the two sets are compared per kind.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RowKey {
    /// The set's id, e.g. `"regtest/x1/qfaqdrxu"`.
    pub(crate) vector: String,
    /// The `resolve/NN` case name for a resolve-option row; `None` otherwise.
    pub(crate) case: Option<String>,
}

impl RowKey {
    /// The row of a set-level kind.
    pub(crate) fn set(vector: impl Into<String>) -> Self {
        Self {
            vector: vector.into(),
            case: None,
        }
    }

    /// The row of one `resolve/{case}` case of a set.
    pub(crate) fn case(vector: impl Into<String>, case: impl Into<String>) -> Self {
        Self {
            vector: vector.into(),
            case: Some(case.into()),
        }
    }
}

impl fmt::Display for RowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.case {
            None => f.write_str(&self.vector),
            Some(case) => write!(f, "{} resolve/{case}", self.vector),
        }
    }
}

/// Why a (vector x kind) row is not driven.
///
/// A skipped row carries EVERY applicable reason, not a first-match winner, so
/// each downstream body of work has a mechanically derivable target set. Only
/// two reasons exist: `ExpectedError`, derived for the end state of a negative
/// set, and `Override`, stated by hand. Neither delivery nor beacon type is a
/// reason: the harness replays every set's beacon signals from its chain
/// snapshot under `fixtures/chain/` and answers the resolver's content rounds
/// from the committed CAS fixtures (`fixtures/cas/<network>/`), so a
/// CAS-delivered set, a CAS-beacon set and an SMT-beacon set are driven like
/// any other.
///
/// "Past genesis" is no longer among these. A vector whose expected resolution
/// is version 2 or later is driven from a captured chain snapshot under
/// `fixtures/chain/`, so its beacon signals are replayed offline like any other
/// input.
///
/// There is deliberately no derived reason for "this vector is v2+ but its
/// chain data cannot be captured" any more. If a new v2+ Singleton
/// vector arrives whose beacon transactions are gone — a mutinynet reset, say —
/// it becomes a driven row with no fixture and `read_chain_fixture` panics. The
/// remedy is a `SKIP_OVERRIDES` entry with the reason stated, not resurrecting
/// a derived rule: an override is visible in the summary and
/// redundancy-checked, whereas a derived rule would silently re-skip every
/// future v2 vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum SkipReason {
    /// The set's main `resolve/output.json` carries
    /// `didResolutionMetadata.error`. Applies to EndState only: the set is
    /// built to fail resolution, so there is no end state to reproduce; its
    /// update steps are still driven against the negative-set expectation
    /// table ([`NEGATIVE_SET_EXPECTATIONS`]), and its Resolve row asserts the
    /// error code. Derivation and GenesisKey stay driven, because `create/`
    /// still holds a valid DID.
    ExpectedError,
    /// A one-off no derived rule expresses; the payload is the stated reason.
    Override(&'static str),
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExpectedError => f.write_str(
                "the set's expected result is an error; there is no end state to reproduce",
            ),
            Self::Override(reason) => f.write_str(reason),
        }
    }
}

/// A hand-written skip for a row no derived rule can express — a malformed
/// upstream vector, or a known crate limitation. Each entry states a reason in
/// plain terms; the reason string is printed in the summary table.
///
/// An entry here does two things at once: it stops the matching driver from
/// asserting against the row (drivers gate on `Vector::should_drive`, which
/// consults these), and it stops the ledger from expecting that row to be
/// driven. Both sides must move together or the override would turn the suite
/// red instead of yielding a stated skip.
pub(crate) struct SkipOverride {
    /// The set's id, e.g. `"regtest/x1/qghp0w22"`.
    pub(crate) vector: &'static str,
    /// The assertion this entry suppresses.
    pub(crate) kind: AssertionKind,
    /// The `resolve/NN` case this entry suppresses, for a
    /// [`AssertionKind::ResolveOption`] entry; `None` for every other kind.
    /// An entry matches exactly one row, so a resolve-option entry without a
    /// case, or a set-level entry with one, matches nothing and is reported
    /// stale.
    pub(crate) case: Option<&'static str>,
    /// Why, in plain domain language.
    pub(crate) reason: &'static str,
}

/// Empty by design: every skipped row on disk today is covered by a derived
/// rule. An entry added here must match a discovered row or the
/// suite fails — additions cannot hide, and neither can removals.
pub(crate) const SKIP_OVERRIDES: &[SkipOverride] = &[];

/// The vectors whose `didDocumentMetadata.versionId` is a JSON number rather
/// than the ASCII string the specification requires.
///
/// Empty, and expected to stay so: the corpus encodes every `versionId` as a
/// string. Its guard, `live_vectors_record_their_version_id_encoding`, reads
/// the raw output files and fails if a number-encoded vector reappears, which
/// discovery would already refuse through [`metadata_version_id`].
pub(crate) const NUMBER_ENCODED_VERSION_ID: &[&str] = &[];

/// The number of rows each assertion kind must drive, at minimum.
///
/// A coverage ratchet, not a census: `reconcile_driven_with` passes trivially
/// when both the expected and the observed set are empty, so upstream churn
/// that made every row of a kind skipped-with-a-reason would zero that kind's
/// coverage without failing anything — only the stderr summary would change.
/// Resolve is the live exposure: its rows depend on the delivery each vector's
/// files show (a sidecar genesis document and sidecar updates, or neither, in
/// which case the content comes from the CAS store under `fixtures/cas/`) and
/// on the beacons its genesis document declares, all outside this repository.
/// A skip rule that came back for CAS-delivered, CAS-beacon or SMT-beacon
/// sets, or upstream churn that classified them away, must fail here rather
/// than shrink coverage quietly. A lost input of a row that stays driven — a
/// deleted chain capture or CAS object — fails that row's driver by name.
///
/// The counts are the rows the regenerated corpus drives on its four networks
/// (regtest, mutinynet, signet and testnet4). Resolve is every set: genesis-era
/// sets, which resolve without a chain, and past-genesis sets, which replay
/// their captured snapshot from `fixtures/chain/`, the CAS-delivered,
/// CAS-beacon and SMT-beacon sets among them, whose content rounds the CAS
/// store answers. ResolveOption counts the `resolve/NN` cases.
///
/// Compared with `>=`, so upstream ADDING vectors raises coverage without
/// failing; only silent coverage LOSS fails.
///
/// Evaluated against `expected_driven_with(kind, vectors, &[])` and never
/// against the live override table: a legitimate hand-written skip would
/// otherwise trip the ratchet, which is the very failure mode that makes the
/// escape hatch unusable.
pub(crate) const DRIVEN_FLOOR: &[(AssertionKind, usize)] = &[
    (AssertionKind::Derivation, 236),
    (AssertionKind::GenesisKey, 236),
    (AssertionKind::Resolve, 236),
    (AssertionKind::UpdateCrypto, 200),
    (AssertionKind::EndState, 108),
    (AssertionKind::ResolveOption, 53),
];

impl Vector {
    /// The kinds this vector has files for. `UpdateCrypto` and `EndState` exist
    /// only for update-bearing vectors, `ResolveOption` only for a set with at
    /// least one `resolve/NN` case; the other three exist for every vector.
    pub(crate) fn applicable_kinds(&self) -> Vec<AssertionKind> {
        AssertionKind::ALL
            .into_iter()
            .filter(|kind| match kind {
                AssertionKind::Derivation | AssertionKind::GenesisKey | AssertionKind::Resolve => {
                    true
                }
                AssertionKind::UpdateCrypto | AssertionKind::EndState => {
                    self.update_layout != UpdateLayout::None
                }
                AssertionKind::ResolveOption => !self.resolve_cases.is_empty(),
            })
            .collect()
    }

    /// This vector's rows of `kind`: none when the kind does not apply, one
    /// per `resolve/NN` case (in case order) for `ResolveOption`, and the one
    /// set-level row otherwise.
    pub(crate) fn rows(&self, kind: AssertionKind) -> Vec<RowKey> {
        if !self.applicable_kinds().contains(&kind) {
            return Vec::new();
        }
        match kind {
            AssertionKind::ResolveOption => self
                .resolve_cases
                .iter()
                .map(|case| RowKey::case(self.id.as_str(), case.name.as_str()))
                .collect(),
            _ => vec![RowKey::set(self.id.as_str())],
        }
    }

    /// Whether the harness can actually assert this kind against this vector,
    /// judged from the inputs the driver dereferences.
    ///
    /// Deliberately independent of `skip_reasons`: if drivability were defined
    /// as "no reason applies", a row could never be unclassified and the
    /// invariant would be vacuous. A row that is not drivable and carries no
    /// reason is the failure the suite exists to raise.
    pub(crate) fn is_drivable(&self, kind: AssertionKind) -> bool {
        match kind {
            AssertionKind::Derivation | AssertionKind::GenesisKey => true,
            // The resolve driver needs a genesis source and, past genesis, a
            // captured chain fixture to feed the beacon signals from. A
            // resolve case resolves the same set with other options, so it
            // needs exactly the same inputs.
            //
            // The genesis source follows the set's genesis delivery. A
            // key-based set derives it from the identifier. A sidecar-delivered
            // one reads `resolve/input.json.resolutionOptions.sidecar.genesisDocument`,
            // so it needs that document. A CAS-delivered one (an external
            // positive set without it) is handed to the resolver as is: the
            // resolver asks for the genesis document by hash and the driver
            // answers from the vector's network CAS store. Reading
            // `other.json.genesisDocument` instead would bypass the delivery
            // mechanism the row exists to exercise.
            //
            // A NEGATIVE set needs no genesis source: it asserts an error,
            // and a withheld genesis document is itself one (the resolver
            // answers `MISSING_GENESIS_DOCUMENT` without it). This is the precedence
            // `derive_delivery` applies — an expected error is read before
            // any file-shape CAS inference — so such a set's delivery is
            // sidecar with no document, and it must be driven, not left
            // unclassified.
            //
            // Discovery never yields a positive sidecar-delivered set without
            // its document (`derive_delivery` calls that shape CAS), so on the
            // corpus every resolve row is drivable. The condition stays so a
            // delivery derivation that disagrees with the files surfaces as an
            // unclassified row rather than as a confusing driver failure.
            //
            // Neither the captured chain fixture nor the CAS object is a
            // drivability condition. Every anchored past-genesis vector on
            // disk has a capture, and every CAS-delivered one its objects; an
            // absent one for a row this says is drivable is a bug raised by
            // name — `read_chain_fixture` for a capture, the store's `missing`
            // record and the resolver's `MISSING_GENESIS_DOCUMENT` or
            // `MISSING_UPDATE_DATA` for an object — not a
            // reason to quietly drop the row.
            AssertionKind::Resolve | AssertionKind::ResolveOption => match self.delivery.genesis {
                GenesisDelivery::Deterministic | GenesisDelivery::Cas => true,
                GenesisDelivery::Sidecar => self.is_negative() || self.has_sidecar_genesis_document,
            },
            AssertionKind::UpdateCrypto | AssertionKind::EndState => {
                self.update_layout != UpdateLayout::None
            }
        }
    }

    /// Every reason this set-level row is skipped. Empty means the row is
    /// expected to be driven. The `case: None` form of
    /// [`Vector::row_skip_reasons`].
    ///
    /// The override table is always explicit. There is deliberately no
    /// live-table convenience wrapper: one existed, most call sites used it out
    /// of habit, and a single hand-written skip then broke tests that had
    /// nothing to do with the override — the escape hatch turned the suite red
    /// exactly when it was needed. Callers that mean the live table name
    /// `SKIP_OVERRIDES`; everything reasoning about the derived rules alone
    /// passes `&[]`.
    ///
    /// The slice is borrowed for any lifetime, not `'static`. Only
    /// `SkipReason::Override` needs a `'static` string, and that comes from the
    /// `SkipOverride::reason` FIELD type; requiring it of the slice as well
    /// would force every caller through a `const` and block building a table at
    /// runtime.
    pub(crate) fn skip_reasons_with(
        &self,
        kind: AssertionKind,
        overrides: &[SkipOverride],
    ) -> BTreeSet<SkipReason> {
        self.row_skip_reasons(kind, None, overrides)
    }

    /// Every reason one row is skipped: the set-level row when `case` is
    /// `None`, the `resolve/{case}` row of `ResolveOption` otherwise. Empty
    /// means the row is expected to be driven.
    ///
    /// Derived reasons by kind:
    /// - `EndState`: `ExpectedError` when the set's main resolve pair expects
    ///   an error.
    /// - every other kind: none. Every resolve row is driven, whatever its
    ///   delivery or beacon type, and a negative set's update steps are
    ///   driven and held to its entry in [`NEGATIVE_SET_EXPECTATIONS`].
    ///
    /// An override applies when it names this set, this kind and this case.
    /// A resolve case does not inherit an override of its set's main pair:
    /// each override names exactly one row.
    pub(crate) fn row_skip_reasons(
        &self,
        kind: AssertionKind,
        case: Option<&str>,
        overrides: &[SkipOverride],
    ) -> BTreeSet<SkipReason> {
        let mut reasons = BTreeSet::new();
        match kind {
            AssertionKind::EndState => {
                if self.is_negative() {
                    reasons.insert(SkipReason::ExpectedError);
                }
            }
            AssertionKind::Derivation
            | AssertionKind::GenesisKey
            | AssertionKind::Resolve
            | AssertionKind::ResolveOption
            | AssertionKind::UpdateCrypto => {}
        }

        for entry in overrides {
            if entry.vector == self.id && entry.kind == kind && entry.case == case {
                reasons.insert(SkipReason::Override(entry.reason));
            }
        }

        reasons
    }

    /// Whether a driver for `kind` should assert against this vector's
    /// set-level row. The `case: None` form of [`Vector::should_drive_row_with`].
    pub(crate) fn should_drive_with(
        &self,
        kind: AssertionKind,
        overrides: &[SkipOverride],
    ) -> bool {
        self.should_drive_row_with(kind, None, overrides)
    }

    /// Whether a driver for `kind` should assert against one row of this
    /// vector (`case` names the `resolve/NN` case of a resolve-option row).
    ///
    /// The conjunction of "the harness structurally can" and "nothing says not
    /// to". Every driver loop gates on exactly this, and `expected_driven`
    /// filters on exactly this, so the two sides of the reconciliation cannot
    /// disagree about what a hand-written skip means. Without the second half,
    /// a skip entry on a structurally-drivable kind would leave the driver
    /// still asserting against the row and then fail reconciliation as "driven
    /// but not expected" — the escape hatch would turn the suite red exactly
    /// when it is needed.
    ///
    /// This does NOT weaken the observed-not-declared property. `observed` is
    /// still accumulated from what each loop actually asserted, so a `continue`
    /// or an early return *inside* a loop body — the silent-coverage-loss
    /// failure the reconciliation exists to catch — still fails
    /// `reconcile_driven`. Do not "restore" a gate on `is_drivable` alone.
    ///
    /// Takes the override table explicitly so a driver and the ledger can both
    /// be exercised against a synthetic table while the live one is empty.
    pub(crate) fn should_drive_row_with(
        &self,
        kind: AssertionKind,
        case: Option<&str>,
        overrides: &[SkipOverride],
    ) -> bool {
        self.is_drivable(kind) && self.row_skip_reasons(kind, case, overrides).is_empty()
    }
}

/// The rows the ledger expects a driver for `kind` to have asserted against:
/// every row of `kind` that `should_drive_row_with` admits under the given
/// override table.
pub(crate) fn expected_driven_with(
    kind: AssertionKind,
    vectors: &[Vector],
    overrides: &[SkipOverride],
) -> BTreeSet<RowKey> {
    vectors
        .iter()
        .flat_map(|v| {
            v.rows(kind)
                .into_iter()
                .filter(move |row| v.should_drive_row_with(kind, row.case.as_deref(), overrides))
        })
        .collect()
}

/// Assert that a driver's observed set equals the ledger's expected set for its
/// own kind.
///
/// "Driven" is observed, not declared: the caller passes the rows it actually
/// asserted against. A driver that skipped a row the ledger expects it to drive
/// fails here, as does a driver that asserted against a row the ledger has
/// classified as skipped.
///
/// Sharing `should_drive_row_with` with the driver loop gates does not make
/// this vacuous. The gate runs once per row at the top of the loop; `observed`
/// is filled at the bottom, after the assertions. Any early exit in between — a
/// `continue`, a `?`, a conditional that quietly walks past a step — leaves the
/// row out of `observed` and fails here.
///
/// The override table must match the one the driver gated on, or the two tell
/// different stories about the same run.
pub(crate) fn reconcile_driven_with(
    kind: AssertionKind,
    vectors: &[Vector],
    observed: &BTreeSet<RowKey>,
    overrides: &[SkipOverride],
) {
    let expected = expected_driven_with(kind, vectors, overrides);
    let missing: Vec<String> = expected
        .difference(observed)
        .map(RowKey::to_string)
        .collect();
    let extra: Vec<String> = observed
        .difference(&expected)
        .map(RowKey::to_string)
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{kind} coverage diverged from the vector ledger.\n  \
         expected but not driven ({}): {:?}\n  \
         driven but not expected ({}): {:?}\n  \
         Drive the missing rows, or give them a skip reason.",
        missing.len(),
        missing,
        extra.len(),
        extra,
    );
}

/// Rows that are neither drivable nor skipped-with-a-reason.
///
/// This is the invariant's whole point: a vector directory that appears
/// upstream and that the harness cannot assert anything about must force an
/// explicit decision rather than passing green unexercised.
///
/// Scope, so this is not over-trusted as a six-kind guard: `is_drivable` is
/// unconditionally `true` for `Derivation` and `GenesisKey`, and is exactly
/// "the vector has an `update/` directory" for `UpdateCrypto` and `EndState` —
/// which is also what makes those kinds applicable at all. So only a `Resolve`
/// or `ResolveOption` row can currently reach this report, and only in the
/// narrow shape "positive set whose derived genesis delivery is the sidecar,
/// no sidecar genesis document, and no derived reason" — a shape discovery
/// does not produce today, so on the corpus the report guards the delivery
/// derivation itself. Derived reasons now reach Resolve, ResolveOption, UpdateCrypto and
/// EndState, but only the two resolve kinds have a conditional drivability
/// rule. A new *operation* arriving upstream is caught by
/// `classify_operation_dirs`, not here. Widen this report if a future kind
/// gains a conditional drivability rule.
///
/// Deliberately reads `is_drivable`, not the combined drive gate: a row with a
/// reason is classified, and a row without one that the harness cannot drive is
/// the failure. The combined gate would collapse both cases and make the report
/// vacuous.
pub(crate) fn unclassified_rows_with(
    vectors: &[Vector],
    overrides: &[SkipOverride],
) -> Vec<String> {
    let mut rows = Vec::new();
    for v in vectors {
        for kind in v.applicable_kinds() {
            for row in v.rows(kind) {
                if !v.is_drivable(kind)
                    && v.row_skip_reasons(kind, row.case.as_deref(), overrides)
                        .is_empty()
                {
                    rows.push(format!(
                        "  {row} :: {kind} — classify it: drive it, add a derived skip rule, \
                         or add a SKIP_OVERRIDES entry with a reason"
                    ));
                }
            }
        }
    }
    rows
}

/// Overrides that match no discovered row.
///
/// The symmetric half of the set invariant: additions to the test suite cannot
/// hide behind an unexercised harness, and removals cannot hide behind a skip
/// entry nobody deleted. An entry matches when a discovered set has a row of
/// its kind with its case, so a resolve-option entry naming a case the set
/// does not ship is stale.
pub(crate) fn stale_overrides(overrides: &[SkipOverride], vectors: &[Vector]) -> Vec<String> {
    overrides
        .iter()
        .filter(|o| {
            let key = RowKey {
                vector: o.vector.to_string(),
                case: o.case.map(str::to_string),
            };
            !vectors
                .iter()
                .any(|v| v.id == o.vector && v.rows(o.kind).contains(&key))
        })
        .map(|o| {
            let key = RowKey {
                vector: o.vector.to_string(),
                case: o.case.map(str::to_string),
            };
            format!(
                "  {key} :: {} — stale SKIP override: the vector, the case or the assertion no \
                 longer exists; delete the entry",
                o.kind
            )
        })
        .collect()
}

/// Hand-written skips that a derived rule already covers.
///
/// The genuinely contradictory state, and the only one worth asserting over: a
/// row that a named rule already skips for a stated reason does not also need a
/// hand-written entry, and the entry will outlive the rule that made it
/// redundant. A hand-written skip on a row with no derived reason is not
/// contradictory — it is exactly what the escape hatch is for, and the drive
/// gate is a conjunction precisely so that such a row yields a stated skip
/// rather than a reconciliation failure.
///
/// Scope: derived reasons now reach Resolve, ResolveOption (the delivery,
/// anchoring, beacon and stale-context rules), and EndState (`ExpectedError`
/// on a negative set). `Derivation`, `GenesisKey` and `UpdateCrypto` carry no
/// derived reason, so the loop `continue`s for those rows unconditionally.
pub(crate) fn redundant_overrides(vectors: &[Vector], overrides: &[SkipOverride]) -> Vec<String> {
    let mut rows = Vec::new();
    for v in vectors {
        for kind in v.applicable_kinds() {
            for row in v.rows(kind) {
                let case = row.case.as_deref();
                let derived = v.row_skip_reasons(kind, case, &[]);
                if derived.is_empty() {
                    continue;
                }
                let redundant: Vec<SkipReason> = v
                    .row_skip_reasons(kind, case, overrides)
                    .into_iter()
                    .filter(|reason| matches!(reason, SkipReason::Override(_)))
                    .collect();
                if !redundant.is_empty() {
                    rows.push(format!(
                        "  {row} :: {kind} — hand-written skip {redundant:?} is redundant: a \
                         derived rule already skips this row for {derived:?}; delete the entry"
                    ));
                }
            }
        }
    }
    rows
}

/// A compact coverage table for stderr.
///
/// Answers "what does this suite actually check?" without reading the
/// classification code. A row may carry several reasons, so the reason counts
/// sum past the skipped-row total.
///
/// The driven column counts the rows the drive gate admits and the skipped
/// column the applicable rows it does not — the same split `expected_driven_with`
/// makes, so the table and the reconciliation can never tell different stories.
/// Every count is computed from the discovered set; none is written down.
///
/// The override table is explicit for the same reason it is everywhere else in
/// this module: a helper that silently reads `SKIP_OVERRIDES` makes every caller
/// depend on the live table's contents, which is what made the escape hatch
/// unusable in an earlier revision.
pub(crate) fn render_summary_with(vectors: &[Vector], overrides: &[SkipOverride]) -> String {
    let mut total_rows = 0usize;
    let mut per_kind: Vec<(AssertionKind, usize, usize)> = Vec::new();
    let mut by_reason: BTreeMap<SkipReason, usize> = BTreeMap::new();

    for kind in AssertionKind::ALL {
        let (mut driven, mut skipped) = (0usize, 0usize);
        for v in vectors {
            for row in v.rows(kind) {
                let case = row.case.as_deref();
                total_rows += 1;
                if v.should_drive_row_with(kind, case, overrides) {
                    driven += 1;
                } else {
                    skipped += 1;
                    for reason in v.row_skip_reasons(kind, case, overrides) {
                        *by_reason.entry(reason).or_default() += 1;
                    }
                }
            }
        }
        per_kind.push((kind, driven, skipped));
    }

    let mut out = format!(
        "operation-vector coverage: {} vectors, {total_rows} rows\n",
        vectors.len()
    );
    out.push_str(&format!(
        "  {:<14}{:>8}{:>9}\n",
        "kind", "driven", "skipped"
    ));
    for (kind, driven, skipped) in per_kind {
        out.push_str(&format!(
            "  {:<14}{driven:>8}{skipped:>9}\n",
            kind.to_string()
        ));
    }

    out.push_str("  skipped rows by reason (a row may carry several):\n");
    let width = by_reason
        .keys()
        .map(|reason| reason.to_string().len())
        .max()
        .unwrap_or(0);
    for (reason, count) in by_reason {
        out.push_str(&format!("    {:<width$}{count:>5}\n", reason.to_string()));
    }

    out
}

/// A scenario this project minted onto a chain of its own, driven from an
/// in-repo fixture rather than from the vendor conformance suite.
pub(crate) struct MintedScenario {
    /// Fixture id under `fixtures/chain/`.
    pub(crate) fixture: &'static str,
    /// The test that drives it.
    pub(crate) test: &'static str,
    /// What it covers that no upstream vector can.
    pub(crate) covers: &'static [&'static str],
}

/// The minted scenarios, written down for the same reason
/// [`ALL_CHAIN_FIXTURES`] is: a scenario that stopped being driven would
/// otherwise just stop appearing.
pub(crate) const MINTED_SCENARIOS: &[MintedScenario] = &[
    MintedScenario {
        fixture: "minted/clean-rotating-beacons",
        test: "minted_chain_sequences_updates_across_rotating_beacons",
        covers: &[
            "multi-update sequencing across rotating beacons",
            "an update announced from a beacon an earlier update added, scanned mid-walk",
            "on-chain deactivation short-circuit",
            "mid-walk version bounds on a four-version chain",
        ],
    },
    MintedScenario {
        fixture: "minted/late-publishing-fork",
        test: "minted_fork_raises_late_publishing",
        covers: &["late publishing detected against a real on-chain fork"],
    },
];

/// The minted scenarios' coverage, as a section of its own.
///
/// Deliberately NOT folded into [`render_summary_with`]: the vector ledger
/// answers exactly one question — what of the UPSTREAM conformance suite does
/// this crate exercise — so fixtures we authored must not inflate that number.
/// They are still the most interesting coverage in the suite (the only real
/// multi-update chain, the only on-chain deactivation, the only real
/// late-publishing fork), so they get a section rather than a footnote.
///
/// The recording network is READ from each fixture, so this section says which
/// chain the data currently comes from without anything here naming one.
pub(crate) fn render_minted_summary() -> String {
    let mut out = format!(
        "minted-scenario coverage: {} scenario(s) driven from in-repo fixtures \
         (NOT counted in the upstream ledger above)\n",
        MINTED_SCENARIOS.len()
    );
    for scenario in MINTED_SCENARIOS {
        let fixture = read_chain_fixture(scenario.fixture);
        out.push_str(&format!(
            "  {} (minted on {})\n    driven by {}\n",
            scenario.fixture, fixture.network, scenario.test
        ));
        for covers in scenario.covers {
            out.push_str(&format!("    covers: {covers}\n"));
        }
    }
    out.push_str(
        "  this coverage is fixture-driven: no live-network test ships in this crate. A real \
         chain is contacted by the capture tool's own validation, and the CLI runbook covers \
         live end-to-end resolve interactively.\n",
    );
    out
}
