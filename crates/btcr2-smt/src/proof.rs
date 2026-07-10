//! Merkle proofs: one wire shape for both inclusion and non-inclusion.
//!
//! A [`Proof`] carries a 256-bit [`Bitmap`] marking which merge levels have an
//! empty sibling, plus the non-empty sibling values ordered from the leaf
//! toward the root. Verification always replays all 256 merges: the candidate
//! starts at the leaf-slot value (the leaf's 32-byte value for inclusion, the
//! all-zero empty value for non-inclusion) and at each depth `d` from 255 down
//! to 0 is hashed with the sibling — the empty-subtree value for that height
//! when the bitmap says so, the next carried hash otherwise — on the side
//! selected by bit `d` of the key. The result must equal the root.
//!
//! Because the walk consumes exactly one level per merge and takes its
//! direction from the *verifier's* key bits, the proof cannot relocate a
//! subtree to a different depth or a leaf to a different slot. This is what
//! closes the soundness gap in the research branch's proofs, whose prover
//! supplied the directions.

use crate::bits::{Bitmap, bit, diverge_bit};
use crate::hash::{Hash, KEY_BITS, empty_subtree, hash_concat};
use crate::tree::{Node, Smt};
use onlyerror::Error;
use serde::{Deserialize, Serialize};

/// Errors verifying a [`Proof`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    /// The computed root does not match the expected root
    RootMismatch,

    /// The proof carries fewer sibling hashes than the bitmap requires
    TooFewSiblings,

    /// The proof carries more sibling hashes than the bitmap requires
    TooManySiblings,

    /// The all-zero value is reserved (an empty leaf slot at this layer, a
    /// no-update sentinel at the strategy layer) and cannot be proven or
    /// claimed
    ZeroValue,

    /// A sibling carried in `hashes` equals the empty-subtree value for its
    /// level; canonical proofs mark empty levels in the bitmap instead
    NonCanonical,

    /// The no-update proof's form does not match the round's declared
    /// strategy (see [`SignalProof::verify_under`])
    ///
    /// [`SignalProof::verify_under`]: crate::strategy::SignalProof::verify_under
    StrategyMismatch,
}

/// A proof that a key's leaf slot holds a given value (inclusion) or is empty
/// (non-inclusion).
///
/// Produced by [`Smt::prove`]; verified with [`Proof::verify_inclusion`] or
/// [`Proof::verify_non_inclusion`]. The same wire shape serves both cases —
/// which claim it proves depends only on which verification the checker runs.
///
/// Serializes as `{ "collapsed": <base64url bitmap>, "hashes": [<base64url>] }`,
/// matching the spec's SMT Proof `collapsed`/`hashes` fields. The `id`
/// (root), `nonce`, and `updateId` fields of the spec structure are carried
/// at the [`strategy`](crate::strategy) layer, which knows what the leaf
/// value means.
///
/// Proofs have exactly one verifying encoding per claim: verification
/// rejects ([`VerifyError::NonCanonical`]) any proof that carries an empty
/// sibling explicitly in `hashes` instead of marking it in the bitmap, so
/// verified proofs can safely be byte-compared, deduplicated, or
/// content-addressed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    /// Which merge levels have an empty sibling (1 = empty).
    collapsed: Bitmap,

    /// Non-empty sibling values, ordered leaf → root.
    hashes: Vec<Hash>,
}

impl Proof {
    /// Which merge levels have an empty sibling.
    pub fn collapsed(&self) -> &Bitmap {
        &self.collapsed
    }

    /// The non-empty sibling values, ordered leaf → root.
    pub fn hashes(&self) -> &[Hash] {
        &self.hashes
    }

    /// Verify that `key`'s leaf slot holds `value` in the tree committed to
    /// by `root`.
    pub fn verify_inclusion(
        &self,
        root: &Hash,
        key: &Hash,
        value: &Hash,
    ) -> Result<(), VerifyError> {
        if *value == Hash::ZERO {
            return Err(VerifyError::ZeroValue);
        }

        self.check_root(root, key, *value)
    }

    /// Verify that `key`'s leaf slot is empty in the tree committed to by
    /// `root`.
    pub fn verify_non_inclusion(&self, root: &Hash, key: &Hash) -> Result<(), VerifyError> {
        self.check_root(root, key, Hash::ZERO)
    }

    fn check_root(&self, root: &Hash, key: &Hash, leaf_value: Hash) -> Result<(), VerifyError> {
        if self.compute_root(key, leaf_value)? == *root {
            Ok(())
        } else {
            Err(VerifyError::RootMismatch)
        }
    }

    /// Replay all 256 merges from a starting leaf-slot value up to the root.
    fn compute_root(&self, key: &Hash, leaf_value: Hash) -> Result<Hash, VerifyError> {
        // Fail fast before hashing anything: the bitmap dictates exactly how
        // many sibling hashes the walk consumes.
        let expected = usize::from(self.collapsed.present_count());
        if self.hashes.len() < expected {
            return Err(VerifyError::TooFewSiblings);
        }
        if self.hashes.len() > expected {
            return Err(VerifyError::TooManySiblings);
        }

        let mut siblings = self.hashes.iter();
        let mut candidate = leaf_value;

        for depth in (0..KEY_BITS).rev() {
            // The sibling hangs at `depth + 1`: height 256 - (depth + 1).
            let empty = empty_subtree(KEY_BITS - depth - 1);
            let sibling = if self.collapsed.is_empty_at(depth) {
                empty
            } else {
                let carried = *siblings.next().ok_or(VerifyError::TooFewSiblings)?;
                // Enforce canonical form: an empty sibling must travel as a
                // bitmap bit, never as an explicit hash. Without this check,
                // one claim has many distinct verifying encodings (a
                // malleability: third parties can re-encode or pad proofs
                // without invalidating them).
                if carried == empty {
                    return Err(VerifyError::NonCanonical);
                }
                carried
            };

            candidate = if bit(key, depth) {
                hash_concat(&sibling, &candidate)
            } else {
                hash_concat(&candidate, &sibling)
            };
        }

        if siblings.next().is_some() {
            return Err(VerifyError::TooManySiblings);
        }

        Ok(candidate)
    }
}

impl Smt {
    /// Produce the proof for `key`: an inclusion proof if the key is present
    /// (pair it with the leaf value), a non-inclusion proof if not (the same
    /// walk, with the empty slot value). Use [`Smt::get`] to tell which.
    pub fn prove(&self, key: &Hash) -> Proof {
        let mut collapsed = Bitmap::ALL_EMPTY;
        // Collected root → leaf, reversed at the end.
        let mut rootward_hashes = Vec::new();

        let mut node = self.root_node();
        while let Some(id) = node {
            match self.node(id) {
                Node::Leaf {
                    key: leaf_key,
                    value: _,
                } => {
                    let diverge = diverge_bit(key, leaf_key);
                    if diverge < KEY_BITS {
                        // Non-inclusion: the leaf occupying the shared-prefix
                        // region is the sibling where the key departs it.
                        collapsed.set_present(diverge);
                        rootward_hashes.push(self.hoist(id, diverge + 1));
                    }
                    node = None;
                }

                Node::Branch {
                    depth,
                    prefix,
                    left,
                    right,
                    left_hoisted,
                    right_hoisted,
                    ..
                } => {
                    let diverge = diverge_bit(key, prefix);
                    if diverge < *depth {
                        // Non-inclusion: the key departs this subtree's
                        // shared prefix above the branch; the whole subtree
                        // is the sibling at the divergence level.
                        collapsed.set_present(diverge);
                        rootward_hashes.push(self.hoist(id, diverge + 1));
                        node = None;
                    } else {
                        // The sibling's hoisted value is cached on the
                        // branch: descending costs no hashing.
                        let (child, sibling_hoisted) = if bit(key, *depth) {
                            (*right, *left_hoisted)
                        } else {
                            (*left, *right_hoisted)
                        };
                        collapsed.set_present(*depth);
                        rootward_hashes.push(sibling_hoisted);
                        node = Some(child);
                    }
                }
            }
        }

        rootward_hashes.reverse();

        Proof {
            collapsed,
            hashes: rootward_hashes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbtest::arbtest;

    fn build_tree(num_leaves: u32) -> (Smt, Vec<(Hash, Hash)>) {
        let mut smt = Smt::new();
        let pairs = (0..num_leaves)
            .map(|i| {
                (
                    Hash::digest(&i.to_le_bytes()),
                    Hash::digest(&u64::from(i + 1).to_le_bytes()),
                )
            })
            .collect::<Vec<_>>();
        for (key, value) in &pairs {
            smt.insert(key, value).unwrap();
        }

        (smt, pairs)
    }

    #[test]
    fn test_empty_tree_proves_non_inclusion_of_any_key() {
        let smt = Smt::new();
        let root = smt.root();
        let key = Hash::digest(b"absent");
        let proof = smt.prove(&key);

        assert!(proof.hashes().is_empty());
        proof.verify_non_inclusion(&root, &key).unwrap();

        // And it cannot double as an inclusion proof.
        assert_eq!(
            proof.verify_inclusion(&root, &key, &Hash::digest(b"v")),
            Err(VerifyError::RootMismatch)
        );
    }

    #[test]
    fn test_inclusion_round_trip() {
        let (smt, pairs) = build_tree(50);
        let root = smt.root();

        for (key, value) in &pairs {
            let proof = smt.prove(key);
            proof.verify_inclusion(&root, key, value).unwrap();

            // The same proof must NOT verify as non-inclusion.
            assert_eq!(
                proof.verify_non_inclusion(&root, key),
                Err(VerifyError::RootMismatch)
            );
        }
    }

    #[test]
    fn test_non_inclusion_round_trip() {
        let (smt, _) = build_tree(50);
        let root = smt.root();

        for i in 1000u32..1050 {
            let key = Hash::digest(&i.to_le_bytes());
            assert_eq!(smt.get(&key), None);

            let proof = smt.prove(&key);
            proof.verify_non_inclusion(&root, &key).unwrap();

            // The same proof must NOT verify inclusion of any value.
            assert_eq!(
                proof.verify_inclusion(&root, &key, &Hash::digest(b"forged")),
                Err(VerifyError::RootMismatch)
            );
        }
    }

    #[test]
    fn test_included_key_cannot_prove_non_inclusion() {
        // The soundness gap in the research branch: an aggregator holding an
        // update for a key must not be able to convince a verifier the key
        // is absent. The honest proof for the key fails non-inclusion
        // verification; tampering is covered by the tamper tests.
        let (smt, pairs) = build_tree(20);
        let root = smt.root();

        for (key, _) in &pairs {
            let proof = smt.prove(key);
            assert_eq!(
                proof.verify_non_inclusion(&root, key),
                Err(VerifyError::RootMismatch)
            );
        }
    }

    #[test]
    fn test_wrong_value_wrong_key_wrong_root() {
        let (smt, pairs) = build_tree(10);
        let root = smt.root();
        let (key, value) = pairs[3];

        let proof = smt.prove(&key);

        // Wrong value.
        assert_eq!(
            proof.verify_inclusion(&root, &key, &Hash::digest(b"wrong")),
            Err(VerifyError::RootMismatch)
        );

        // Wrong key (a different member's slot).
        let (other_key, _) = pairs[4];
        assert_eq!(
            proof.verify_inclusion(&root, &other_key, &value),
            Err(VerifyError::RootMismatch)
        );

        // Wrong root.
        let other_root = Hash::digest(b"root");
        assert_eq!(
            proof.verify_inclusion(&other_root, &key, &value),
            Err(VerifyError::RootMismatch)
        );

        // Zero value is not a provable inclusion value.
        assert_eq!(
            proof.verify_inclusion(&root, &key, &Hash::ZERO),
            Err(VerifyError::ZeroValue)
        );
    }

    #[test]
    fn test_tampered_sibling_hash_fails() {
        let (smt, pairs) = build_tree(20);
        let root = smt.root();
        let (key, value) = pairs[7];
        let proof = smt.prove(&key);

        for i in 0..proof.hashes().len() {
            let mut hashes = proof.hashes().to_vec();
            let mut bytes = *hashes[i].as_bytes();
            bytes[i % 32] ^= 0x01;
            hashes[i] = Hash::from(bytes);

            let tampered = Proof {
                collapsed: *proof.collapsed(),
                hashes,
            };
            assert_eq!(
                tampered.verify_inclusion(&root, &key, &value),
                Err(VerifyError::RootMismatch),
                "flipping a bit in sibling {i} must fail verification",
            );
        }
    }

    #[test]
    fn test_tampered_bitmap_fails() {
        let (smt, pairs) = build_tree(20);
        let root = smt.root();
        let (key, value) = pairs[7];
        let proof = smt.prove(&key);

        // Flip every bitmap bit, one at a time. Marking a real level empty
        // leaves too many hashes; marking an empty level present leaves too
        // few. Compensating tampers are exercised in the level-shift test.
        for depth in 0..KEY_BITS {
            let mut bytes = *proof.collapsed().as_bytes();
            bytes[usize::from(depth / 8)] ^= 1 << (7 - (depth % 8));

            let tampered = Proof {
                collapsed: Bitmap::from(bytes),
                hashes: proof.hashes().to_vec(),
            };
            let result = tampered.verify_inclusion(&root, &key, &value);
            assert!(
                matches!(
                    result,
                    Err(VerifyError::RootMismatch
                        | VerifyError::TooFewSiblings
                        | VerifyError::TooManySiblings)
                ),
                "flipping bitmap bit {depth} must fail verification, got {result:?}",
            );
        }
    }

    #[test]
    fn test_level_shift_attack_fails() {
        // The core equivocation vector against prover-supplied structure:
        // present the same sibling chain with one merge relocated to a
        // different level. The bitmap changes but the hash list does not.
        // Level-committed verification must reject every such relocation.
        let (smt, pairs) = build_tree(20);
        let root = smt.root();
        let (key, value) = pairs[5];
        let proof = smt.prove(&key);

        let present = (0..KEY_BITS)
            .filter(|&d| !proof.collapsed().is_empty_at(d))
            .collect::<Vec<_>>();

        for &from in &present {
            for to in 0..KEY_BITS {
                if proof.collapsed().is_empty_at(to) {
                    let mut bytes = *proof.collapsed().as_bytes();
                    // Clear `from` back to empty, mark `to` present.
                    bytes[usize::from(from / 8)] |= 1 << (7 - (from % 8));
                    bytes[usize::from(to / 8)] &= !(1 << (7 - (to % 8)));

                    let shifted = Proof {
                        collapsed: Bitmap::from(bytes),
                        hashes: proof.hashes().to_vec(),
                    };
                    assert_eq!(
                        shifted.verify_inclusion(&root, &key, &value),
                        Err(VerifyError::RootMismatch),
                        "moving the merge at depth {from} to depth {to} must fail",
                    );
                }
            }
        }
    }

    #[test]
    fn test_truncated_and_padded_hash_lists() {
        let (smt, pairs) = build_tree(20);
        let root = smt.root();
        let (key, value) = pairs[2];
        let proof = smt.prove(&key);
        assert!(!proof.hashes().is_empty());

        let mut truncated_hashes = proof.hashes().to_vec();
        truncated_hashes.pop();
        let truncated = Proof {
            collapsed: *proof.collapsed(),
            hashes: truncated_hashes,
        };
        assert_eq!(
            truncated.verify_inclusion(&root, &key, &value),
            Err(VerifyError::TooFewSiblings)
        );

        let mut padded_hashes = proof.hashes().to_vec();
        padded_hashes.push(Hash::digest(b"extra"));
        let padded = Proof {
            collapsed: *proof.collapsed(),
            hashes: padded_hashes,
        };
        assert_eq!(
            padded.verify_inclusion(&root, &key, &value),
            Err(VerifyError::TooManySiblings)
        );
    }

    /// Re-encode a proof non-canonically: mark the (currently empty) level
    /// `depth` as present and splice its empty-subtree value into `hashes`
    /// at the position the walk would consume it. Before canonical-form
    /// enforcement, the result verified identically to the original.
    fn splice_empty_sibling(proof: &Proof, depth: u16) -> Proof {
        assert!(proof.collapsed().is_empty_at(depth));

        let mut bytes = *proof.collapsed().as_bytes();
        bytes[usize::from(depth / 8)] &= !(1 << (7 - (depth % 8)));

        // `hashes` is ordered leaf -> root (descending depth), so the new
        // entry lands after every present level deeper than `depth`.
        let insert_at = ((depth + 1)..KEY_BITS)
            .filter(|&d| !proof.collapsed().is_empty_at(d))
            .count();
        let mut hashes = proof.hashes().to_vec();
        hashes.insert(insert_at, empty_subtree(KEY_BITS - depth - 1));

        Proof {
            collapsed: Bitmap::from(bytes),
            hashes,
        }
    }

    #[test]
    fn test_explicit_empty_sibling_rejected() {
        let (smt, pairs) = build_tree(20);
        let root = smt.root();
        let (key, value) = pairs[7];
        let proof = smt.prove(&key);

        // Splice at a spread of empty levels: the deepest, one mid-tree,
        // and the shallowest empty level.
        let empty_depths: Vec<u16> = (0..KEY_BITS)
            .filter(|&d| proof.collapsed().is_empty_at(d))
            .collect();
        for &depth in [
            empty_depths[0],
            empty_depths[empty_depths.len() / 2],
            *empty_depths.last().unwrap(),
        ]
        .iter()
        {
            let spliced = splice_empty_sibling(&proof, depth);
            assert_eq!(
                spliced.verify_inclusion(&root, &key, &value),
                Err(VerifyError::NonCanonical),
                "explicit empty sibling at depth {depth} must be rejected",
            );
        }

        // The same re-encoding attack on a non-inclusion proof.
        let absent = Hash::digest(b"absent key");
        assert_eq!(smt.get(&absent), None);
        let proof = smt.prove(&absent);
        proof.verify_non_inclusion(&root, &absent).unwrap();

        let depth = (0..KEY_BITS)
            .find(|&d| proof.collapsed().is_empty_at(d))
            .unwrap();
        let spliced = splice_empty_sibling(&proof, depth);
        assert_eq!(
            spliced.verify_non_inclusion(&root, &absent),
            Err(VerifyError::NonCanonical)
        );
    }

    #[test]
    fn test_fully_padded_proof_rejected() {
        // Pad every empty level with an explicit hash (the ~11 KB inflation
        // attack): still one claim, must still be rejected.
        let (smt, pairs) = build_tree(20);
        let root = smt.root();
        let (key, value) = pairs[3];

        let mut proof = smt.prove(&key);
        while let Some(depth) = (0..KEY_BITS).find(|&d| proof.collapsed().is_empty_at(d)) {
            proof = splice_empty_sibling(&proof, depth);
        }
        assert_eq!(proof.hashes().len(), usize::from(KEY_BITS));
        assert_eq!(
            proof.verify_inclusion(&root, &key, &value),
            Err(VerifyError::NonCanonical)
        );
    }

    #[test]
    fn test_serde_wire_round_trip() {
        let (smt, pairs) = build_tree(10);
        let root = smt.root();
        let (key, value) = pairs[0];
        let proof = smt.prove(&key);

        let json = serde_json::to_string(&proof).unwrap();
        assert!(json.contains("\"collapsed\""));
        assert!(json.contains("\"hashes\""));

        let round_trip: Proof = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, proof);
        round_trip.verify_inclusion(&root, &key, &value).unwrap();
    }

    #[test]
    fn test_boundary_keys_prove_and_verify() {
        // Keyspace extremes: the all-zero and all-one keys sit at the far
        // left and far right of the tree, where every merge side is the
        // same — a magnet for bit-indexing edge bugs.
        let (mut smt, pairs) = build_tree(100);
        let lo = Hash::from([0x00; 32]);
        let hi = Hash::from([0xff; 32]);
        let value = Hash::digest(b"boundary");
        smt.insert(&lo, &value).unwrap();
        smt.insert(&hi, &value).unwrap();
        let root = smt.root();

        smt.prove(&lo).verify_inclusion(&root, &lo, &value).unwrap();
        smt.prove(&hi).verify_inclusion(&root, &hi, &value).unwrap();
        assert!(smt.prove(&lo).verify_non_inclusion(&root, &lo).is_err());
        assert!(smt.prove(&hi).verify_non_inclusion(&root, &hi).is_err());

        // Their immediate neighbors are absent and provably so.
        let mut near_lo = [0x00; 32];
        near_lo[31] = 0x01;
        let mut near_hi = [0xff; 32];
        near_hi[31] = 0xfe;
        for key in [Hash::from(near_lo), Hash::from(near_hi)] {
            assert_eq!(smt.get(&key), None);
            smt.prove(&key).verify_non_inclusion(&root, &key).unwrap();
        }

        // The boundary inserts did not disturb anyone else's proof.
        for (key, value) in &pairs {
            smt.prove(key).verify_inclusion(&root, key, value).unwrap();
        }
    }

    /// `count` distinct keys sharing the first `prefix_bits` bits of `base`,
    /// with digest-derived (uniformly distributed) suffixes.
    fn clustered_keys(base: &[u8; 32], seed: u64, count: usize, prefix_bits: u16) -> Vec<Hash> {
        let full_bytes = usize::from(prefix_bits / 8);
        let rem = prefix_bits % 8;

        let keys = (0..count)
            .map(|i| {
                let suffix = *Hash::digest(&(seed ^ i as u64).to_le_bytes()).as_bytes();
                let mut key = suffix;
                key[..full_bytes].copy_from_slice(&base[..full_bytes]);
                if rem > 0 {
                    let mask = 0xffu8 << (8 - rem);
                    key[full_bytes] = (base[full_bytes] & mask) | (suffix[full_bytes] & !mask);
                }

                Hash::from(key)
            })
            .collect::<std::collections::BTreeSet<_>>();

        keys.into_iter().collect()
    }

    #[test]
    fn arbtest_clustered_prefix_proofs() {
        // Adversarially correlated keys: whole cohorts sharing long common
        // prefixes push every branch deep into the tree, the region uniform
        // random keys never exercise. (Ports the research branch's
        // arb_hashes-based property tests.)
        arbtest(|u| {
            let count = u.int_in_range(10..=500)?;
            let prefix_bits: u16 = u.int_in_range(0..=200)?;
            let base: [u8; 32] = u.arbitrary()?;
            let seed: u64 = u.arbitrary()?;

            let keys = clustered_keys(&base, seed, count, prefix_bits);
            let mut smt = Smt::new();
            for key in &keys {
                smt.insert(key, key).unwrap();
            }
            let root = smt.root();
            let log2n = (keys.len() as u32).ilog2() as usize;

            for key in &keys {
                let proof = smt.prove(key);
                proof.verify_inclusion(&root, key, key).unwrap();
                assert!(
                    proof.hashes().len() <= log2n + 8,
                    "{} siblings for {} clustered leaves (prefix {prefix_bits} bits)",
                    proof.hashes().len(),
                    keys.len(),
                );

                // A neighbor inside the cluster (last bit flipped) is the
                // deepest possible non-inclusion witness.
                let mut neighbor = *key.as_bytes();
                neighbor[31] ^= 0x01;
                let neighbor = Hash::from(neighbor);
                if smt.get(&neighbor).is_none() {
                    smt.prove(&neighbor)
                        .verify_non_inclusion(&root, &neighbor)
                        .unwrap();
                }
            }

            Ok(())
        })
        .budget_ms(3_000);
    }

    #[test]
    fn test_large_cohort_proofs() {
        // An order of magnitude past the arbtest sizes. (The research branch
        // exercised 30k-100k; under the full 256-merge hash domain that is
        // too slow for a unit test — the strategy_costs example covers 10k.)
        let (smt, pairs) = build_tree(5_000);
        let root = smt.root();
        let log2n = 5_000u32.ilog2() as usize;

        for (key, value) in pairs.iter().step_by(97) {
            let proof = smt.prove(key);
            proof.verify_inclusion(&root, key, value).unwrap();
            assert!(proof.hashes().len() <= log2n + 8);
        }

        for i in 100_000u32..100_020 {
            let key = Hash::digest(&i.to_le_bytes());
            if smt.get(&key).is_none() {
                smt.prove(&key).verify_non_inclusion(&root, &key).unwrap();
            }
        }
    }

    #[test]
    fn test_unknown_fields_rejected() {
        // The spec's flat proof object must not silently half-parse as this
        // crate's Proof: its extra fields (id, nonce, updateId) are a shape
        // mismatch to surface, not ignore. In particular an embedded `id`
        // (root) must never ride along, because verifiers take the root
        // from the beacon signal.
        let flat = r#"{
            "id": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "updateId": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "collapsed": "__________________________________________8",
            "hashes": []
        }"#;
        assert!(serde_json::from_str::<Proof>(flat).is_err());

        // A valid proof with one extra field is likewise rejected.
        let (smt, pairs) = build_tree(5);
        let proof = smt.prove(&pairs[0].0);
        let mut wire = serde_json::to_value(&proof).unwrap();
        wire["id"] = serde_json::to_value(smt.root()).unwrap();
        assert!(serde_json::from_value::<Proof>(wire).is_err());
    }

    #[test]
    fn arbtest_proofs_verify_and_stay_compact() {
        arbtest(|u| {
            let num_leaves: u32 = u.int_in_range(1..=2_000)?;
            let salt: u32 = u.arbitrary()?;
            let mut smt = Smt::new();
            let pairs = (0..num_leaves)
                .map(|i| {
                    (
                        Hash::digest(&(u64::from(i) + u64::from(salt)).to_le_bytes()),
                        Hash::digest(&i.to_le_bytes()),
                    )
                })
                .collect::<Vec<_>>();
            for (key, value) in &pairs {
                smt.insert(key, value).unwrap();
            }
            let root = smt.root();
            let log2n = num_leaves.ilog2() as usize;

            // Spot-check a sample of members plus some absent keys.
            for (key, value) in pairs.iter().step_by(37) {
                let proof = smt.prove(key);
                proof.verify_inclusion(&root, key, value).unwrap();

                // Path-compressed proofs stay near log2(n) siblings. The
                // research branch's equivalent tripwire held at log2(n)+5
                // for cohorts up to 30k; +8 adds slack against rare deep
                // prefix collisions while still failing loudly if proof
                // generation starts emitting redundant siblings.
                assert!(
                    proof.hashes().len() <= log2n + 8,
                    "{} siblings for {num_leaves} leaves",
                    proof.hashes().len(),
                );
            }

            for i in 0..10u64 {
                let key =
                    Hash::digest(&(u64::from(num_leaves) + u64::from(salt) + i).to_le_bytes());
                if smt.get(&key).is_none() {
                    smt.prove(&key).verify_non_inclusion(&root, &key).unwrap();
                }
            }

            Ok(())
        })
        .budget_ms(3_000);
    }
}
