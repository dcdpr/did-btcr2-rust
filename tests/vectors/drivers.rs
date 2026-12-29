//! The drivers that hold the crate to the vector sets, with their self-tests,
//! and the helpers they share.
//!
//! `src/resolver/tests.rs` includes this file through `#[path]`, so the drivers
//! are unit tests of the core and may use its crate-private items.

mod cas_sets;
mod coverage;
mod derivation;
mod keyed_sets;
mod resolve_options;
mod resolve_rows;
mod update_rows;

use super::*;
use crate::test_vectors::{
    AnnouncementDelivery, AssertionKind, CodeDivergence, Corpus, DIVERGENCES, DRIVEN_FLOOR,
    Divergences, GenesisDelivery, NEGATIVE_SET_EXPECTATIONS, NegativeSetExpectation, Outcome,
    OutcomeDivergence, RowKey, SKIP_OVERRIDES, SkipOverride, SkipReason, UpdateCryptoExpectation,
    UpdateLayout, Vector, VectorIdType, confirmations_exact, discover_in, expected_driven_with,
    expected_emitted_code, field_hex, field_nonzero_version_id, field_str, field_u64,
    field_version_id, fixture_announcements, negative_set_expectation, network_dirs_with_vectors,
    outcome_divergence, outcome_target_hash, parse_outcome, read_cas_store, read_chain_fixture_in,
    reconcile_driven_with, redundant_overrides, render_minted_summary, render_summary_with,
    replayed_confirmations, signals_match, stale_overrides, test_suite_checked_out,
    unclassified_rows_with, unused_divergences, unused_outcome_divergences, vacuous_substring,
    version_id_matches,
};
use coverage::check_ledger_invariants;
use derivation::{drive_derivation, drive_genesis_key};
use keyed_sets::{keyed_invalid_update_output, keyed_k1_unknown_method_set, keyed_suite};
use resolve_rows::{
    CauseCheck, case_options, drive_case, drive_resolve_options_with, drive_resolve_rows_from,
    drive_resolve_with, drive_resolve_with_expectations, replay_fixture, walk_probes_apply,
};
use update_rows::{drive_end_state, drive_update_crypto};

/// The discovered vector set, or `None` when the `test-suite/` submodule is
/// absent — the non-recursive-clone case every op-vector test skips green on.
///
/// The skip probe is the submodule's PRESENCE, not an empty discovery
/// result. Those are different failures: a checked-out submodule that yields
/// no vectors is a partial checkout or an upstream layout change, and gating
/// on `vectors.is_empty()` would report it as "submodule absent" and pass
/// green — the same silent-coverage-loss the ledger exists to catch.
fn discovered_vectors_or_skip() -> Option<Vec<Vector>> {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return None;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(
        !vectors.is_empty(),
        "test-suite is checked out but no operation vectors were discovered — \
         a partial checkout or an upstream layout change"
    );
    Some(vectors)
}

/// Run `f`, which must panic, and return its panic message.
fn panic_text(f: impl FnOnce()) -> String {
    let payload =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).expect_err("the drive must fail");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// A JSON Document Hash in the base64url (no padding) form `sourceHash`
/// and `targetHash` are stored in.
fn hash_b64(hash: &Sha256Hash) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.as_bytes())
}
