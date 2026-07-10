//! Per-member wire costs of the two "no update" strategies, as CSV on
//! stdout — the measurement the side-by-side strategies exist to enable
//! (successor to the research branch's phase-transition simulations, minus
//! the plotting: pipe the CSV wherever you like).
//!
//! Run with:
//!
//! ```text
//! cargo run --release -p btcr2-smt --example strategy_costs
//! ```
//!
//! Columns:
//!
//! - `strategy`, `cohort_size`, `update_pct` — the configuration.
//! - `updaters` — how many members actually inserted an update leaf.
//! - `avg_update_bytes` / `avg_no_update_bytes` — mean serialized
//!   [`SignalProof`] size (JSON wire form) for updating / silent members.
//! - `total_proof_bytes` — all members' proofs together.
//! - `nonces_required` — how many members had to hand the aggregator a
//!   nonce for the round: the interaction cost that proof bytes alone
//!   don't show (every member under NonceAlwaysInsert, only updaters under
//!   BitmapNonInclusion).

use btcr2_smt::{Cohort, Hash, Nonce, Strategy};

const COHORT_SIZES: [usize; 4] = [10, 100, 1_000, 10_000];
const UPDATE_PERCENTS: [usize; 6] = [0, 1, 10, 50, 90, 100];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "strategy,cohort_size,update_pct,updaters,\
         avg_update_bytes,avg_no_update_bytes,total_proof_bytes,nonces_required"
    );

    for strategy in [Strategy::NonceAlwaysInsert, Strategy::BitmapNonInclusion] {
        for cohort_size in COHORT_SIZES {
            for update_pct in UPDATE_PERCENTS {
                measure(strategy, cohort_size, update_pct)?;
            }
        }
    }

    Ok(())
}

/// Deterministic stand-ins for hash(DID), the per-round nonce, and the
/// update hash. Real nonces must be random; determinism here only makes the
/// numbers reproducible (sizes do not depend on the byte values).
fn key(i: usize) -> Hash {
    Hash::digest(format!("did:btcr2:x1q-member-{i}").as_bytes())
}

fn nonce(i: usize) -> Nonce {
    Nonce::from(*Hash::digest(format!("nonce-{i}").as_bytes()).as_bytes())
}

fn update_hash(i: usize) -> Hash {
    Hash::digest(format!("update-{i}").as_bytes())
}

fn measure(
    strategy: Strategy,
    cohort_size: usize,
    update_pct: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let updaters = cohort_size * update_pct / 100;

    let mut cohort = Cohort::new(strategy);
    for i in 0..cohort_size {
        if i < updaters {
            cohort.add_update(&key(i), nonce(i), &update_hash(i))?;
        } else {
            match strategy {
                Strategy::NonceAlwaysInsert => cohort.add_no_update(&key(i), Some(nonce(i)))?,
                Strategy::BitmapNonInclusion => cohort.add_no_update(&key(i), None)?,
            }
        }
    }

    let root = cohort.root();
    let mut update_bytes = 0usize;
    let mut no_update_bytes = 0usize;

    for i in 0..cohort_size {
        let proof = cohort.prove(&key(i))?;

        // Every proof must verify; this run doubles as a large-scale check.
        let verified = proof.verify(&root, &key(i))?;
        assert_eq!(verified.is_some(), i < updaters);

        let bytes = serde_json::to_vec(&proof)?.len();
        if i < updaters {
            update_bytes += bytes;
        } else {
            no_update_bytes += bytes;
        }
    }

    let silent = cohort_size - updaters;
    let nonces_required = match strategy {
        Strategy::NonceAlwaysInsert => cohort_size,
        Strategy::BitmapNonInclusion => updaters,
    };

    println!(
        "{strategy:?},{cohort_size},{update_pct},{updaters},{},{},{},{nonces_required}",
        update_bytes.checked_div(updaters).unwrap_or(0),
        no_update_bytes.checked_div(silent).unwrap_or(0),
        update_bytes + no_update_bytes,
    );

    Ok(())
}
