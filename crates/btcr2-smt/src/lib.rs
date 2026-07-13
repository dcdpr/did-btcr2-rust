//! Sparse Merkle Tree with sound inclusion *and* non-inclusion proofs, built
//! for did:btcr2 aggregate beacons.
//!
//! An aggregate beacon commits a whole cohort's DID updates to a single
//! 32-byte Merkle root in one Bitcoin transaction. Afterwards, every cohort
//! member must be able to prove — against that root alone — either "this
//! round committed exactly this update for me" or "this round provably
//! committed nothing for me". This crate provides the tree, the proofs, a
//! compact proof store, and **both** strategies for the "nothing for me"
//! case (see [`strategy`]), kept side by side so a later experiment can
//! choose between them on measured costs.
//!
//! The crate is sans-I/O: it never touches the network or the filesystem.
//! Serialization is `serde` (JSON in the examples); persistence is the
//! caller's business via [`ProofStore`].
//!
//! # Example
//!
//! ```
//! use btcr2_smt::{Cohort, Hash, Nonce, Strategy};
//!
//! // The aggregator's side of one round. Keys are hash(DID) — SHA-256 over
//! // the DID string's UTF-8 bytes.
//! let alice = Hash::digest(b"did:btcr2:k1q...alice");
//! let bob = Hash::digest(b"did:btcr2:k1q...bob");
//! let alice_update = Hash::digest(b"...signed update bytes...");
//! let nonce = Nonce::from([7; 32]); // unique per member per round!
//!
//! let strategy = Strategy::BitmapNonInclusion;
//! let mut cohort = Cohort::new(strategy);
//! cohort.add_update(&alice, nonce, &alice_update)?;
//! cohort.add_no_update(&bob, None)?;
//!
//! // The root goes into the beacon signal; each member gets their proof.
//! let root = cohort.root();
//! let alice_proof = cohort.prove(&alice)?;
//! let bob_proof = cohort.prove(&bob)?;
//!
//! // Verifiers hold the root (from the chain), the key (from the DID being
//! // resolved), and the round's strategy (out of band; see `strategy`).
//! assert_eq!(alice_proof.verify_under(strategy, &root, &alice)?, Some(alice_update));
//! assert_eq!(bob_proof.verify_under(strategy, &root, &bob)?, None);
//!
//! // Proofs do not transfer between members, and an updater cannot claim
//! // silence: verification fails rather than lies.
//! assert!(alice_proof.verify_under(strategy, &root, &bob).is_err());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # The construction, pinned down
//!
//! The did:btcr2 spec currently describes its SMT three ways that disagree
//! (see the last section). Interoperability needs exactly one; this crate
//! implements the following and nothing else:
//!
//! - **Hash**: SHA-256 everywhere. An interior node is
//!   `SHA-256(left || right)` over the raw 64 bytes of its children's
//!   values. No domain separation, no length framing.
//! - **Keys**: 256-bit. Bit `i` of a key — bit 0 being the most-significant
//!   bit of byte 0 — selects the child at depth `i` (`0` = left,
//!   `1` = right). Equivalently: reading the key as a big-endian integer
//!   (the spec's `int(hash(did))`), the root branches on the integer's
//!   highest bit. Leaf slots sit at depth 256.
//! - **Leaf values**: opaque 32 bytes. The all-zero value means "empty
//!   slot" and cannot be inserted. The did:btcr2 leaf formulas
//!   (`hash(hash(nonce) || updateHash)`, `hash(hash(nonce))`) live in
//!   [`strategy`], not in the tree.
//! - **Empty subtrees**: an empty subtree of height `h` has value `Z_h`,
//!   where `Z_0` is 32 zero bytes (an empty leaf slot) and
//!   `Z_h = SHA-256(Z_{h-1} || Z_{h-1})`. The empty tree's root is `Z_256`.
//!   This is `algorithms.md`'s `cachedZero`, indexed by height with the
//!   off-by-one at the leaf level fixed: the spec's pseudocode starts its
//!   cache at `hash(0 || 0)` and would use a height-1 value against a
//!   leaf-level sibling.
//! - **Verification**: always exactly 256 merges, leaf slot to root. The
//!   candidate starts at the leaf value (inclusion) or `Z_0` (non-
//!   inclusion); at each depth `d` from 255 down to 0 the sibling is `Z`
//!   (when the proof's `collapsed` bitmap flags depth `d` empty) or the
//!   next carried hash, and sits on the side chosen by *the verifier's own*
//!   key bit `d`.
//! - **Wire encoding**: proofs are `{ collapsed, hashes }` with the bitmap
//!   as 32 bytes and every 32-byte value base64url-encoded without padding
//!   (RFC 4648 §5), per `data-structures.md`. `hashes` is ordered leaf →
//!   root. The root is *not* a proof field: verifiers take it from the
//!   beacon signal.
//! - **Canonical form**: an empty sibling travels only as a bitmap bit;
//!   verification rejects a carried hash equal to its level's empty value.
//!   Each claim therefore has exactly one verifying proof encoding, so
//!   proofs can be byte-compared and content-addressed.
//!
//! Storage is path-compressed (branches only where occupied subtrees
//! diverge), so building and proving stay `O(log n)` per key in tree size —
//! but the hash domain is always the full 256-level tree. Proofs stay small
//! because empty siblings travel as one bitmap bit instead of 32 bytes.
//!
//! # Why every level hashes: soundness
//!
//! The spec's appendix instead describes a **pass-through** model: a node
//! with one empty child *is* its non-empty child, collapsed levels do not
//! hash, and the verifier skips them ("candidate hash is unchanged"). That
//! model is not merely ambiguous — it is unsound, because node values then
//! commit to nothing about *depth*. The `collapsed` bitmap is chosen by the
//! prover, so a malicious prover can reassign the depths of real merges:
//! route a chain through real tree nodes while claiming different levels
//! for them, as long as the verifier's key has the right bit value at each
//! claimed level (a random 256-bit key offers both bit values in
//! abundance). Concretely, under pass-through:
//!
//! - **False non-inclusion**: with a key `K` present in the tree, pick any
//!   other leaf `L'`, and claim levels that route `K` to `L'`; the verifier
//!   accepts "K is absent" while K's update sits in the tree — the exact
//!   late-publishing attack the SMT beacon exists to prevent.
//! - **Equivocation**: an aggregator can commit *two* leaves for one key at
//!   two positions and serve different verifiers different, both-verifying
//!   proofs (one "update", one "no update").
//!
//! Replaying all 256 merges closes both: each merge is pinned to an
//! explicit depth, the direction at that depth comes from the verifier's
//! key, and collision resistance forces the chain to trace the one real
//! path for that key. A subtree value cannot be re-rooted at another depth
//! without finding a SHA-256 collision, an empty level cannot be presented
//! as occupied (or vice versa), and each key reaches exactly one slot. The
//! extra cost is only ~256 hash calls per verification — microseconds —
//! while proof sizes are unchanged.
//!
//! This matches the verification shape of `algorithms.md` (256 iterations
//! against a zero cache) rather than the appendix, and matches where the
//! research branch's own TODOs were headed (a bitmap of empty levels, with
//! every intermediate hash recomputed from the key, "starting from zero").
//!
//! # Where this crate diverges from, or pins down, the spec
//!
//! The spec defines the SMT in three places — `beacons/aggregate-beacons.md`,
//! `appendix/optimized-smt.md`, and `algorithms.md` § SMT Proof Verification —
//! and they are mutually incompatible (leaf-value formulas differ; empty
//! siblings pass through vs. hash against a zero cache; the walk length
//! differs). Every implementation must therefore make choices. This crate's,
//! explicitly, so it can be checked against the spec once the spec picks one:
//!
//! 1. **Empty-sibling model**: `algorithms.md`'s hashed-zero-cache model,
//!    *not* the appendix's pass-through model — soundness requires it (see
//!    above). This is a deliberate divergence from the appendix and from
//!    the external review's lean toward pass-through.
//! 2. **Zero-cache indexing**: `Z_0 = 0` (32 bytes) at *leaf* height;
//!    `algorithms.md`'s pseudocode is off by one (its `cachedZero[0]` is
//!    already `hash(0 || 0)`) and never defines what `0` is; here it is 32
//!    zero bytes.
//! 3. **Bit order**: the spec indexes `index[i]` and `collapsed[i]` without
//!    defining bit numbering. Here: bit 0 = MSB of byte 0; depth `d` uses
//!    bit `d`; the root merge is depth 0. The appendix walks "from the
//!    right" starting at the leaf; that is this crate's depth 255 upward,
//!    consistent with its big-endian `int(hash(did))` indexing.
//! 4. **`hash(did)`**: pinned as SHA-256 over the DID string's UTF-8 bytes
//!    (the spec never says which bytes). The tree itself takes any 32-byte
//!    key.
//! 5. **Leaf-value formulas**: the unified nonce-blinded forms (strategy
//!    layer). The no-nonce cases that appear in `beacons/aggregate-beacons.md`
//!    only (`json_document_hash(update)`, `0`) are **not** implemented: the
//!    appendix makes the nonce mandatory, the `0` case collides with the
//!    empty-slot value, and an unblinded update hash defeats the appendix's
//!    stated privacy goal.
//! 6. **Encoding**: base64url without padding, per `data-structures.md`'s
//!    normative text; the spec's own examples use hex — flagged upstream.
//!    The `collapsed` bitmap's length (32 bytes) and bit order are pinned
//!    here; the spec defines neither.
//! 7. **Proof shape**: the spec's flat `{id, nonce, updateId, collapsed,
//!    hashes}` cannot express the update / nonce-only / absent distinction;
//!    this crate layers it ([`Proof`] + [`strategy`] wrappers) and treats
//!    the root as a verification *argument* sourced from the beacon signal,
//!    never from the proof.
//! 8. **Non-inclusion**: the resolve algorithm has no path for "signal
//!    carries nothing for this DID". Both of this crate's strategies give
//!    that path a verifiable object; which one the spec adopts is exactly
//!    the open cost question the two [`Strategy`] variants exist to answer.

pub mod bits;
pub mod hash;
pub mod proof;
mod render;
pub mod store;
pub mod strategy;
pub mod tree;

pub use bits::Bitmap;
pub use hash::{Hash, HashError, hash_concat};
pub use proof::{Proof, VerifyError};
pub use store::{ProofStore, StoreError};
pub use strategy::{Cohort, CohortError, NoUpdateProof, Nonce, SignalProof, Strategy, UpdateProof};
pub use tree::Smt;

#[cfg(test)]
pub(crate) mod test_util {
    use crate::{Hash, Smt};

    /// The shared cohort-shaped test fixture: `num_leaves` leaves keyed
    /// `digest(i)` with values `digest(i + 1)`. Test modules share one
    /// definition so they keep exercising the same tree shapes if the
    /// keying ever changes (e.g. to match shared conformance vectors).
    pub(crate) fn build_tree(num_leaves: u32) -> (Smt, Vec<(Hash, Hash)>) {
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
}
