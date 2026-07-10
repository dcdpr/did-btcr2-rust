//! Sparse Merkle Tree with inclusion and non-inclusion proofs for did:btcr2
//! aggregate beacons.
//!
//! Crate-level construction documentation is completed alongside the full
//! module set; see `hash` and `bits` for the primitives.

pub mod bits;
pub mod hash;
pub mod proof;
pub mod store;
pub mod strategy;
pub mod tree;

pub use bits::Bitmap;
pub use hash::{Hash, HashError, hash_concat};
pub use proof::{Proof, VerifyError};
pub use store::{ProofStore, StoreError};
pub use strategy::{Cohort, CohortError, NoUpdateProof, Nonce, SignalProof, Strategy, UpdateProof};
pub use tree::Smt;
