//! Compact long-term storage for a whole tree of proofs.
//!
//! An aggregator that wants to serve proofs after a round needs the whole
//! tree — but it does not need to *store* the whole tree. The tree's shape is
//! canonical: given the same set of leaves, [`Smt`] always
//! builds the same structure and the same root, regardless of insertion
//! order. Every interior hash is therefore redundant, and the minimal store
//! is the leaf set itself plus the expected root as an integrity check.
//!
//! Scope: a [`ProofStore`] captures the *tree* and re-serves raw
//! [`Proof`](crate::proof::Proof)s. It does not capture the strategy-layer
//! bookkeeping (nonces, update hashes, member statuses), so it cannot
//! re-serve [`SignalProof`](crate::strategy::SignalProof)s — an aggregator
//! that needs those after a restart serializes the
//! [`Cohort`](crate::strategy::Cohort) itself, which snapshots both.
//!
//! [`ProofStore`] is exactly that. Hydrating one rebuilds the tree (recomputing
//! every hash) and fails loudly if the recomputed root does not match, so a
//! corrupted or tampered store cannot silently serve wrong proofs.
//!
//! The research branch reached the same destination differently: it stored
//! the tree as a DAG with interior hashes replaced by varints, at roughly the
//! same size (the leaves dominate both encodings) and with the same
//! rehash-everything hydration cost, but its store could not yet produce
//! proofs. Keying the store on the canonical leaf set gets that for free.

use crate::hash::Hash;
use crate::tree::{Error as TreeError, Smt};
use onlyerror::Error;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Errors hydrating a [`ProofStore`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StoreError {
    /// The rebuilt tree's root does not match the stored root
    RootMismatch,

    /// A stored leaf is invalid
    Tree(#[from] TreeError),
}

/// A compact, serializable snapshot of a full tree: its leaves and its root.
///
/// Build one with [`ProofStore::from_smt`] (or [`From<&Smt>`]); recover a
/// proof-producing [`Smt`] with [`ProofStore::hydrate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStore {
    root: Hash,
    leaves: BTreeMap<Hash, Hash>,
}

impl ProofStore {
    /// Snapshot a tree.
    pub fn from_smt(smt: &Smt) -> Self {
        Self {
            root: smt.root(),
            leaves: smt.leaves().collect(),
        }
    }

    /// The root the stored leaves must rebuild to.
    pub fn root(&self) -> &Hash {
        &self.root
    }

    /// The number of stored leaves.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Whether the store holds no leaves.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Rebuild the tree, recomputing every hash, and verify the result
    /// reaches the stored root.
    ///
    /// Uses the bottom-up bulk build ([`Smt::from_leaves`]), which computes
    /// each node hash exactly once.
    pub fn hydrate(&self) -> Result<Smt, StoreError> {
        let smt = Smt::from_leaves(self.leaves.iter().map(|(key, value)| (*key, *value)))?;

        if smt.root() == self.root {
            Ok(smt)
        } else {
            Err(StoreError::RootMismatch)
        }
    }
}

impl From<&Smt> for ProofStore {
    fn from(smt: &Smt) -> Self {
        Self::from_smt(smt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tree(num_leaves: u32) -> Smt {
        let mut smt = Smt::new();
        for i in 0..num_leaves {
            smt.insert(
                &Hash::digest(&i.to_le_bytes()),
                &Hash::digest(&u64::from(i + 1).to_le_bytes()),
            )
            .unwrap();
        }

        smt
    }

    #[test]
    fn test_round_trip_produces_identical_proofs() {
        let smt = build_tree(200);
        let store = ProofStore::from_smt(&smt);
        let hydrated = store.hydrate().unwrap();

        assert_eq!(hydrated.root(), smt.root());
        assert_eq!(hydrated.len(), smt.len());

        // Proofs from the hydrated tree are byte-identical to proofs from
        // the original, for members and non-members alike.
        for i in (0..250u32).step_by(7) {
            let key = Hash::digest(&i.to_le_bytes());
            assert_eq!(hydrated.prove(&key), smt.prove(&key));
        }
    }

    #[test]
    fn test_json_round_trip() {
        let smt = build_tree(20);
        let store = ProofStore::from_smt(&smt);

        let json = serde_json::to_string(&store).unwrap();
        let round_trip: ProofStore = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, store);
        assert_eq!(round_trip.hydrate().unwrap().root(), smt.root());
    }

    #[test]
    fn test_empty_store() {
        let smt = Smt::new();
        let store = ProofStore::from_smt(&smt);
        assert!(store.is_empty());
        assert_eq!(store.hydrate().unwrap().root(), smt.root());
    }

    #[test]
    fn test_tampered_leaf_fails_hydration() {
        let smt = build_tree(20);
        let mut store = ProofStore::from_smt(&smt);

        let (key, value) = smt.leaves().next().unwrap();
        store.leaves.insert(key, crate::hash_concat(&value, &value));

        assert_eq!(store.hydrate().unwrap_err(), StoreError::RootMismatch);
    }

    #[test]
    fn test_tampered_root_fails_hydration() {
        let smt = build_tree(20);
        let mut store = ProofStore::from_smt(&smt);
        store.root = Hash::digest(b"wrong");

        assert_eq!(store.hydrate().unwrap_err(), StoreError::RootMismatch);
    }

    #[test]
    fn test_zero_value_leaf_fails_hydration() {
        let smt = build_tree(5);
        let mut store = ProofStore::from_smt(&smt);
        store.leaves.insert(Hash::digest(b"evil"), Hash::ZERO);

        assert_eq!(
            store.hydrate().unwrap_err(),
            StoreError::Tree(TreeError::ZeroValue)
        );
    }

    #[test]
    fn test_store_is_smaller_than_proof_list() {
        // The point of the store: for an n-member cohort it beats keeping n
        // serialized proofs. Compare JSON to JSON.
        let smt = build_tree(1_000);
        let store_bytes = serde_json::to_vec(&ProofStore::from_smt(&smt))
            .unwrap()
            .len();

        let proofs = smt
            .leaves()
            .map(|(key, _)| smt.prove(&key))
            .collect::<Vec<_>>();
        let proofs_bytes = serde_json::to_vec(&proofs).unwrap().len();

        assert!(
            store_bytes * 3 < proofs_bytes,
            "store {store_bytes}B not at least 3x smaller than proofs {proofs_bytes}B",
        );
    }
}
