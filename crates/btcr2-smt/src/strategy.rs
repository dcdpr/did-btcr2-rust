//! The two non-inclusion strategies, side by side.
//!
//! A did:btcr2 aggregate beacon publishes one Merkle root per round. Every
//! cohort member must afterwards be able to prove, against that root alone,
//! whether the round carried an update for them. There are two sound ways to
//! prove "no update for me", and this crate deliberately implements both so a
//! later experiment can compare their costs:
//!
//! - [`Strategy::NonceAlwaysInsert`] — every member inserts a leaf every
//!   round: `hash(hash(nonce) || updateHash)` with an update,
//!   `hash(hash(nonce))` without. Every proof is an *inclusion* proof. "No
//!   update" is proven by opening the nonce-only leaf. Costs: every member
//!   must hand the aggregator a nonce every round, and updates vs.
//!   non-updates are indistinguishable to outside parties (the privacy
//!   rationale in the spec's appendix).
//!
//! - [`Strategy::BitmapNonInclusion`] — only members with updates insert
//!   leaves. "No update" is proven by a *non-inclusion* proof: the verifier
//!   replays the key's entire slot path against empty-subtree values (the
//!   candidate starts at zero) and confirms the slot is empty. Costs: nothing
//!   for silent members — no nonce, no per-round interaction — but an
//!   observer who can guess a DID's key can distinguish "updated" from "not
//!   updated" rounds if they also learn a proof.
//!
//! Both strategies ride the same tree and the same [`Proof`] machinery; both
//! are sound for the same reason (the level-committed verification walk —
//! see the crate docs). A [`Cohort`] is constructed with its [`Strategy`]
//! and the choice changes only what "no update" means on the wire:
//! [`NoUpdateProof::NonceLeaf`] vs. [`NoUpdateProof::Absent`].
//!
//! # The root does not commit to the strategy
//!
//! A published root is 32 opaque bytes: nothing in it says which strategy
//! the round ran. That has a security consequence for verifiers: in a
//! NonceAlwaysInsert round, an aggregator that silently *omits* a member's
//! leaf could serve that member a valid-looking [`NoUpdateProof::Absent`],
//! and a verifier with no expectation of the round's strategy would accept
//! it — quietly downgrading the always-insert participation guarantee.
//! Verifiers must therefore learn the round's strategy out of band (for
//! did:btcr2, realistically from the beacon's service definition in the DID
//! document — a binding the spec would need to define) and check proofs
//! with [`SignalProof::verify_under`], which additionally rejects a
//! no-update claim in the wrong form. Update proofs are identical under
//! both strategies, so `verify_under` constrains only no-update claims.
//!
//! # Mapping to the spec's SMT Proof structure
//!
//! The spec's `data-structures.md` defines a flat proof object
//! `{ id, nonce, updateId, collapsed, hashes }`. That shape cannot express
//! the strategy distinction, so this crate layers it: `collapsed`/`hashes`
//! live in [`Proof`]; `nonce` and `updateId` (named `updateHash` here) live
//! in [`UpdateProof`]/[`NoUpdateProof`]; `id` is the `root` argument passed
//! to verification, since the root arrives via the beacon signal, not via
//! the (attacker-suppliable) proof itself.

use crate::hash::{Hash, HashError};
use crate::proof::{Proof, VerifyError};
use crate::tree::{Error as TreeError, Smt};
use data_encoding::BASE64URL_NOPAD;
use onlyerror::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Errors building or querying a [`Cohort`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CohortError {
    /// The key is already registered in this cohort
    DuplicateMember,

    /// The key is not registered in this cohort
    UnknownMember,

    /// The NonceAlwaysInsert strategy requires a nonce for every member
    NonceRequired,

    /// The BitmapNonInclusion strategy does not use a nonce for silent
    /// members
    UnexpectedNonce,

    /// The all-zero update hash is reserved and cannot be committed
    ZeroUpdateHash,

    /// The nonce was already used by another member this round; reuse
    /// defeats the blinding
    DuplicateNonce,

    /// Tree mutation failed
    Tree(#[from] TreeError),
}

/// A 256-bit blinding nonce, unique per member and per round.
///
/// [`Cohort`] enforces uniqueness *within* its round
/// ([`CohortError::DuplicateNonce`]); uniqueness *across* rounds is the
/// caller's obligation — a `Cohort` is one round and cannot see the others.
/// Nonces must be freshly random each round: a nonce reused across rounds
/// lets anyone who saw it in one round's proof test this member's leaves in
/// every other round.
///
/// Serializes as base64url without padding, like the spec's `nonce` field.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nonce([u8; 32]);

impl Nonce {
    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Nonce {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<Vec<u8>> for Nonce {
    type Error = HashError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| HashError::InvalidLength)?;

        Ok(Self(bytes))
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce({})", hex::encode(self.0))
    }
}

impl Serialize for Nonce {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64URL_NOPAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let bytes = BASE64URL_NOPAD
            .decode(s.as_bytes())
            .map_err(de::Error::custom)?;

        Self::try_from(bytes).map_err(de::Error::custom)
    }
}

/// Leaf value for a member announcing an update:
/// `hash(hash(nonce) || update_hash)`.
///
/// This is the unified leaf formula from the spec's aggregate-beacons chapter
/// and appendix, with `hash(nonce)` pinned as SHA-256 over the raw 32 nonce
/// bytes and `update_hash` as the 32-byte hash of the signed update (the
/// spec's `updateId`).
pub fn leaf_value_update(nonce: &Nonce, update_hash: &Hash) -> Hash {
    crate::hash_concat(&Hash::digest(nonce.as_bytes()), update_hash)
}

/// Leaf value for a member announcing no update: `hash(hash(nonce))`.
pub fn leaf_value_no_update(nonce: &Nonce) -> Hash {
    Hash::digest(Hash::digest(nonce.as_bytes()).as_bytes())
}

/// How a cohort proves "no update for this member". See the
/// [module docs](self).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Strategy {
    /// Every member inserts a leaf every round; all proofs are inclusion
    /// proofs.
    NonceAlwaysInsert,

    /// Only updates insert leaves; absence is proven by non-inclusion.
    BitmapNonInclusion,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Member {
    Update { nonce: Nonce, update_hash: Hash },
    NoUpdate { nonce: Option<Nonce> },
}

/// An aggregation round under a chosen [`Strategy`]: the aggregator's side
/// of the protocol.
///
/// Register every member with [`Cohort::add_update`] or
/// [`Cohort::add_no_update`], publish [`Cohort::root`] in the beacon signal,
/// and hand each member the [`SignalProof`] from [`Cohort::prove`].
///
/// # Persistence
///
/// `Cohort` serializes as `{ strategy, root, members }` — everything needed
/// to re-serve every member's [`SignalProof`] after a restart, which a bare
/// [`ProofStore`](crate::store::ProofStore) snapshot cannot do (it captures
/// the tree's leaves but not the nonces, update hashes, or member statuses
/// behind them). Deserialization rebuilds the tree by replaying every
/// registration through the normal entry points — so all cohort invariants
/// (strategy rules, nonce uniqueness, reserved values) are re-validated —
/// and then fails unless the rebuilt root matches the stored one, so a
/// corrupted or tampered snapshot cannot silently serve wrong proofs.
#[derive(Clone, Debug)]
pub struct Cohort {
    strategy: Strategy,
    smt: Smt,
    members: BTreeMap<Hash, Member>,
    nonces: BTreeSet<Nonce>,
}

impl Serialize for Cohort {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Snapshot<'a> {
            strategy: Strategy,
            root: Hash,
            members: &'a BTreeMap<Hash, Member>,
        }

        Snapshot {
            strategy: self.strategy,
            root: self.root(),
            members: &self.members,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Cohort {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Snapshot {
            strategy: Strategy,
            root: Hash,
            members: BTreeMap<Hash, Member>,
        }

        let snapshot = Snapshot::deserialize(deserializer)?;
        let mut cohort = Cohort::new(snapshot.strategy);
        for (key, member) in snapshot.members {
            match member {
                Member::Update { nonce, update_hash } => {
                    cohort.add_update(&key, nonce, &update_hash)
                }
                Member::NoUpdate { nonce } => cohort.add_no_update(&key, nonce),
            }
            .map_err(de::Error::custom)?;
        }

        if cohort.root() != snapshot.root {
            return Err(de::Error::custom(
                "rebuilt cohort root does not match the stored root",
            ));
        }

        Ok(cohort)
    }
}

impl Cohort {
    /// Start a round under the given strategy.
    pub fn new(strategy: Strategy) -> Self {
        Self {
            strategy,
            smt: Smt::new(),
            members: BTreeMap::new(),
            nonces: BTreeSet::new(),
        }
    }

    /// The strategy this cohort was built with.
    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// The number of registered members.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether the cohort has no members.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The Merkle root to publish in the beacon signal.
    pub fn root(&self) -> Hash {
        self.smt.root()
    }

    /// The underlying tree, for uses beyond the member API (e.g. proving
    /// non-inclusion of a key that was never registered, or snapshotting via
    /// [`ProofStore`](crate::store::ProofStore)).
    pub fn smt(&self) -> &Smt {
        &self.smt
    }

    /// Register a member whose update is committed in this round.
    ///
    /// `update_hash` is the 32-byte hash of the signed update (the spec's
    /// `updateId`). Both strategies blind it with a per-member, per-round
    /// nonce.
    ///
    /// The all-zero update hash is rejected: the spec's beacons chapter uses
    /// `0` as a no-update sentinel, and committing it as a real update would
    /// reintroduce exactly the update/no-update ambiguity this API's
    /// [`SignalProof`] split exists to eliminate. A nonce already used by
    /// another member this round is rejected ([`CohortError::DuplicateNonce`];
    /// see [`Nonce`] for the cross-round obligation this cannot cover).
    pub fn add_update(
        &mut self,
        key: &Hash,
        nonce: Nonce,
        update_hash: &Hash,
    ) -> Result<(), CohortError> {
        if *update_hash == Hash::ZERO {
            return Err(CohortError::ZeroUpdateHash);
        }
        if self.members.contains_key(key) {
            return Err(CohortError::DuplicateMember);
        }
        if self.nonces.contains(&nonce) {
            return Err(CohortError::DuplicateNonce);
        }

        self.smt
            .insert(key, &leaf_value_update(&nonce, update_hash))?;
        self.nonces.insert(nonce);
        self.members.insert(
            *key,
            Member::Update {
                nonce,
                update_hash: *update_hash,
            },
        );

        Ok(())
    }

    /// Register a member with no update this round.
    ///
    /// Under [`Strategy::NonceAlwaysInsert`] a `nonce` is required and a
    /// nonce-only leaf is inserted. Under [`Strategy::BitmapNonInclusion`]
    /// the nonce must be `None` and no leaf is inserted — absence *is* the
    /// commitment.
    pub fn add_no_update(&mut self, key: &Hash, nonce: Option<Nonce>) -> Result<(), CohortError> {
        if self.members.contains_key(key) {
            return Err(CohortError::DuplicateMember);
        }
        if let Some(nonce) = &nonce
            && self.nonces.contains(nonce)
        {
            return Err(CohortError::DuplicateNonce);
        }

        let member = match (self.strategy, nonce) {
            (Strategy::NonceAlwaysInsert, Some(nonce)) => {
                self.smt.insert(key, &leaf_value_no_update(&nonce))?;
                self.nonces.insert(nonce);

                Member::NoUpdate { nonce: Some(nonce) }
            }
            (Strategy::NonceAlwaysInsert, None) => return Err(CohortError::NonceRequired),
            (Strategy::BitmapNonInclusion, None) => Member::NoUpdate { nonce: None },
            (Strategy::BitmapNonInclusion, Some(_)) => return Err(CohortError::UnexpectedNonce),
        };
        self.members.insert(*key, member);

        Ok(())
    }

    /// Produce the proof a member hands to verifiers alongside the published
    /// root.
    pub fn prove(&self, key: &Hash) -> Result<SignalProof, CohortError> {
        let member = self.members.get(key).ok_or(CohortError::UnknownMember)?;
        let proof = self.smt.prove(key);

        Ok(match member {
            Member::Update { nonce, update_hash } => SignalProof::Update(UpdateProof {
                nonce: *nonce,
                update_hash: *update_hash,
                proof,
            }),

            Member::NoUpdate { nonce: Some(nonce) } => {
                SignalProof::NoUpdate(NoUpdateProof::NonceLeaf {
                    nonce: *nonce,
                    proof,
                })
            }

            Member::NoUpdate { nonce: None } => {
                SignalProof::NoUpdate(NoUpdateProof::Absent { proof })
            }
        })
    }
}

/// Proof that a round committed an update for a member: an inclusion proof
/// of the blinded update leaf, plus its opening (nonce and update hash).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateProof {
    nonce: Nonce,
    update_hash: Hash,
    proof: Proof,
}

impl UpdateProof {
    /// Verify against the published `root` and the member's `key` (in
    /// did:btcr2, the SHA-256 hash of the DID string). Returns the committed
    /// update hash on success — this return value is the only way to obtain
    /// the hash, so an unverified claim cannot leak into use.
    ///
    /// The all-zero update hash is rejected as [`VerifyError::ZeroValue`]
    /// (it is a reserved sentinel, never a real update; see
    /// [`Cohort::add_update`]).
    pub fn verify(&self, root: &Hash, key: &Hash) -> Result<Hash, VerifyError> {
        if self.update_hash == Hash::ZERO {
            return Err(VerifyError::ZeroValue);
        }

        let leaf = leaf_value_update(&self.nonce, &self.update_hash);
        self.proof.verify_inclusion(root, key, &leaf)?;

        Ok(self.update_hash)
    }
}

/// Proof that a round committed *no* update for a member — one variant per
/// [`Strategy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum NoUpdateProof {
    /// [`Strategy::NonceAlwaysInsert`]: open the nonce-only leaf.
    NonceLeaf { nonce: Nonce, proof: Proof },

    /// [`Strategy::BitmapNonInclusion`]: the member's slot is empty.
    Absent { proof: Proof },
}

impl NoUpdateProof {
    /// The strategy whose "no update" form this proof carries.
    pub fn strategy(&self) -> Strategy {
        match self {
            Self::NonceLeaf { .. } => Strategy::NonceAlwaysInsert,
            Self::Absent { .. } => Strategy::BitmapNonInclusion,
        }
    }

    /// Verify against the published `root` and the member's `key`.
    ///
    /// This accepts whichever form the proof carries. When the round's
    /// strategy is known — and for a real beacon it must be, see the
    /// [module docs](self) — prefer [`SignalProof::verify_under`], which
    /// also rejects a no-update claim in the wrong form.
    pub fn verify(&self, root: &Hash, key: &Hash) -> Result<(), VerifyError> {
        match self {
            Self::NonceLeaf { nonce, proof } => {
                proof.verify_inclusion(root, key, &leaf_value_no_update(nonce))
            }

            Self::Absent { proof } => proof.verify_non_inclusion(root, key),
        }
    }
}

/// What a member presents to a verifier for one round: either "this round
/// committed my update" or "this round provably carried nothing for me".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum SignalProof {
    Update(UpdateProof),
    NoUpdate(NoUpdateProof),
}

impl SignalProof {
    /// Verify against the published `root` and the member's `key`. Returns
    /// `Some(update_hash)` when the round committed an update for the key,
    /// `None` when it provably did not.
    ///
    /// This accepts a no-update claim in either strategy's form. When the
    /// round's strategy is known, prefer [`SignalProof::verify_under`].
    pub fn verify(&self, root: &Hash, key: &Hash) -> Result<Option<Hash>, VerifyError> {
        match self {
            Self::Update(update) => update.verify(root, key).map(Some),
            Self::NoUpdate(no_update) => no_update.verify(root, key).map(|()| None),
        }
    }

    /// Verify like [`SignalProof::verify`], additionally requiring that a
    /// no-update claim uses the form `strategy` prescribes
    /// ([`VerifyError::StrategyMismatch`] otherwise).
    ///
    /// Use this whenever the round's strategy is known — see the
    /// [module docs](self) for why the root alone cannot pin it. Update
    /// proofs are identical under both strategies and pass either way.
    pub fn verify_under(
        &self,
        strategy: Strategy,
        root: &Hash,
        key: &Hash,
    ) -> Result<Option<Hash>, VerifyError> {
        if let Self::NoUpdate(no_update) = self
            && no_update.strategy() != strategy
        {
            return Err(VerifyError::StrategyMismatch);
        }

        self.verify(root, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u32) -> Hash {
        Hash::digest(&i.to_le_bytes())
    }

    fn nonce(i: u32) -> Nonce {
        Nonce::from(*Hash::digest(&(u64::from(i) + 0xff00).to_le_bytes()).as_bytes())
    }

    fn update_hash(i: u32) -> Hash {
        Hash::digest(&(u64::from(i) + 0xdead).to_le_bytes())
    }

    /// Build one cohort per strategy over the same membership: even keys
    /// update, odd keys stay silent.
    fn build_cohorts(size: u32) -> (Cohort, Cohort) {
        let mut nonce_cohort = Cohort::new(Strategy::NonceAlwaysInsert);
        let mut bitmap_cohort = Cohort::new(Strategy::BitmapNonInclusion);

        for i in 0..size {
            if i % 2 == 0 {
                nonce_cohort
                    .add_update(&key(i), nonce(i), &update_hash(i))
                    .unwrap();
                bitmap_cohort
                    .add_update(&key(i), nonce(i), &update_hash(i))
                    .unwrap();
            } else {
                nonce_cohort.add_no_update(&key(i), Some(nonce(i))).unwrap();
                bitmap_cohort.add_no_update(&key(i), None).unwrap();
            }
        }

        (nonce_cohort, bitmap_cohort)
    }

    #[test]
    fn test_update_proofs_verify_under_both_strategies() {
        let (nonce_cohort, bitmap_cohort) = build_cohorts(40);

        for cohort in [&nonce_cohort, &bitmap_cohort] {
            let root = cohort.root();
            for i in (0..40).step_by(2) {
                let proof = cohort.prove(&key(i)).unwrap();
                assert_eq!(proof.verify(&root, &key(i)).unwrap(), Some(update_hash(i)));
            }
        }
    }

    #[test]
    fn test_no_update_proofs_verify_under_both_strategies() {
        let (nonce_cohort, bitmap_cohort) = build_cohorts(40);

        for (cohort, expect_nonce_leaf) in [(&nonce_cohort, true), (&bitmap_cohort, false)] {
            let root = cohort.root();
            for i in (1..40).step_by(2) {
                let proof = cohort.prove(&key(i)).unwrap();
                let SignalProof::NoUpdate(no_update) = &proof else {
                    panic!("expected a no-update proof");
                };
                assert_eq!(
                    matches!(no_update, NoUpdateProof::NonceLeaf { .. }),
                    expect_nonce_leaf,
                );
                assert_eq!(proof.verify(&root, &key(i)).unwrap(), None);
            }
        }
    }

    #[test]
    fn test_updater_cannot_claim_no_update() {
        // The heart of the non-inclusion soundness requirement: a member
        // whose update IS committed must not be able to present a verifying
        // "no update" claim for the same root.
        let (nonce_cohort, bitmap_cohort) = build_cohorts(40);
        let updater = key(6);

        // Bitmap strategy: a forged absence claim built from the member's
        // own (inclusion) proof must fail.
        let root = bitmap_cohort.root();
        let SignalProof::Update(update) = bitmap_cohort.prove(&updater).unwrap() else {
            panic!("expected an update proof");
        };
        let forged = NoUpdateProof::Absent {
            proof: update.proof.clone(),
        };
        assert_eq!(
            forged.verify(&root, &updater),
            Err(VerifyError::RootMismatch)
        );

        // A freshly-computed non-inclusion walk over the real tree also
        // fails, because the slot is occupied.
        let honest_walk = bitmap_cohort.smt().prove(&updater);
        assert_eq!(
            honest_walk.verify_non_inclusion(&root, &updater),
            Err(VerifyError::RootMismatch)
        );

        // Nonce strategy: claiming the update leaf is a nonce-only leaf
        // fails, with the real nonce or any other.
        let root = nonce_cohort.root();
        let SignalProof::Update(update) = nonce_cohort.prove(&updater).unwrap() else {
            panic!("expected an update proof");
        };
        let forged = NoUpdateProof::NonceLeaf {
            nonce: update.nonce,
            proof: update.proof.clone(),
        };
        assert_eq!(
            forged.verify(&root, &updater),
            Err(VerifyError::RootMismatch)
        );
    }

    #[test]
    fn test_silent_member_cannot_claim_update() {
        let (nonce_cohort, bitmap_cohort) = build_cohorts(40);
        let silent = key(7);

        for cohort in [&nonce_cohort, &bitmap_cohort] {
            let root = cohort.root();
            let SignalProof::NoUpdate(no_update) = cohort.prove(&silent).unwrap() else {
                panic!("expected a no-update proof");
            };
            let proof = match &no_update {
                NoUpdateProof::NonceLeaf { proof, .. } => proof.clone(),
                NoUpdateProof::Absent { proof } => proof.clone(),
            };

            let forged = UpdateProof {
                nonce: nonce(7),
                update_hash: update_hash(7),
                proof,
            };
            assert_eq!(
                forged.verify(&root, &silent),
                Err(VerifyError::RootMismatch)
            );
        }
    }

    #[test]
    fn test_wrong_nonce_fails() {
        let (nonce_cohort, _) = build_cohorts(10);
        let root = nonce_cohort.root();
        let silent = key(1);

        let SignalProof::NoUpdate(NoUpdateProof::NonceLeaf { proof, .. }) =
            nonce_cohort.prove(&silent).unwrap()
        else {
            panic!("expected a nonce-leaf proof");
        };

        let forged = NoUpdateProof::NonceLeaf {
            nonce: nonce(999),
            proof,
        };
        assert_eq!(
            forged.verify(&root, &silent),
            Err(VerifyError::RootMismatch)
        );
    }

    #[test]
    fn test_proof_bound_to_key_and_root() {
        let (_, bitmap_cohort) = build_cohorts(20);
        let root = bitmap_cohort.root();

        // A member's proof does not verify for another member's key.
        let proof = bitmap_cohort.prove(&key(2)).unwrap();
        assert!(proof.verify(&root, &key(4)).is_err());

        // Nor against a different root.
        let (_, other_cohort) = build_cohorts(21);
        assert!(proof.verify(&other_cohort.root(), &key(2)).is_err());
    }

    #[test]
    fn test_registration_rules() {
        let mut nonce_cohort = Cohort::new(Strategy::NonceAlwaysInsert);
        let mut bitmap_cohort = Cohort::new(Strategy::BitmapNonInclusion);

        // Nonce strategy requires a nonce for silent members.
        assert_eq!(
            nonce_cohort.add_no_update(&key(0), None),
            Err(CohortError::NonceRequired)
        );

        // Bitmap strategy rejects a nonce for silent members.
        assert_eq!(
            bitmap_cohort.add_no_update(&key(0), Some(nonce(0))),
            Err(CohortError::UnexpectedNonce)
        );

        // Duplicate registration is rejected under either kind.
        nonce_cohort.add_no_update(&key(1), Some(nonce(1))).unwrap();
        assert_eq!(
            nonce_cohort.add_update(&key(1), nonce(1), &update_hash(1)),
            Err(CohortError::DuplicateMember)
        );
        bitmap_cohort.add_no_update(&key(1), None).unwrap();
        assert_eq!(
            bitmap_cohort.add_no_update(&key(1), None),
            Err(CohortError::DuplicateMember)
        );

        // Proofs are only served for registered members.
        assert!(matches!(
            bitmap_cohort.prove(&key(42)),
            Err(CohortError::UnknownMember)
        ));
    }

    #[test]
    fn test_verify_under_pins_the_no_update_form() {
        // The attack verify_under exists for: an aggregator in an
        // always-insert round omits a member's leaf and serves an Absent
        // proof. Plain verify accepts it; verify_under rejects it.
        let mut cohort = Cohort::new(Strategy::NonceAlwaysInsert);
        cohort
            .add_update(&key(0), nonce(0), &update_hash(0))
            .unwrap();
        cohort.add_no_update(&key(1), Some(nonce(1))).unwrap();
        // key(2) is a member the aggregator silently omitted.
        let root = cohort.root();

        let omitted = key(2);
        let forged = SignalProof::NoUpdate(NoUpdateProof::Absent {
            proof: cohort.smt().prove(&omitted),
        });
        assert_eq!(forged.verify(&root, &omitted).unwrap(), None);
        assert_eq!(
            forged.verify_under(Strategy::NonceAlwaysInsert, &root, &omitted),
            Err(VerifyError::StrategyMismatch)
        );

        // Honest proofs pass verify_under with the matching strategy and
        // fail with the other, under both strategies.
        let (nonce_cohort, bitmap_cohort) = build_cohorts(10);
        for (cohort, strategy, other) in [
            (
                &nonce_cohort,
                Strategy::NonceAlwaysInsert,
                Strategy::BitmapNonInclusion,
            ),
            (
                &bitmap_cohort,
                Strategy::BitmapNonInclusion,
                Strategy::NonceAlwaysInsert,
            ),
        ] {
            let root = cohort.root();
            let silent = cohort.prove(&key(1)).unwrap();
            assert_eq!(silent.verify_under(strategy, &root, &key(1)).unwrap(), None);
            assert_eq!(
                silent.verify_under(other, &root, &key(1)),
                Err(VerifyError::StrategyMismatch)
            );

            // Update proofs are strategy-agnostic by design.
            let update = cohort.prove(&key(2)).unwrap();
            for s in [strategy, other] {
                assert_eq!(
                    update.verify_under(s, &root, &key(2)).unwrap(),
                    Some(update_hash(2))
                );
            }
        }
    }

    #[test]
    fn test_duplicate_nonce_rejected() {
        // Reusing one nonce across members lets anyone who learns it (every
        // verifier of that member) unblind the others' leaves.
        let shared = nonce(0);

        // Between two updates, under either strategy.
        for strategy in [Strategy::NonceAlwaysInsert, Strategy::BitmapNonInclusion] {
            let mut cohort = Cohort::new(strategy);
            cohort.add_update(&key(0), shared, &update_hash(0)).unwrap();
            assert_eq!(
                cohort.add_update(&key(1), shared, &update_hash(1)),
                Err(CohortError::DuplicateNonce)
            );
            assert_eq!(cohort.len(), 1);
        }

        // Between an update and a silent member, and between two silent
        // members, under the nonce strategy.
        let mut cohort = Cohort::new(Strategy::NonceAlwaysInsert);
        cohort.add_update(&key(0), shared, &update_hash(0)).unwrap();
        assert_eq!(
            cohort.add_no_update(&key(1), Some(shared)),
            Err(CohortError::DuplicateNonce)
        );
        cohort.add_no_update(&key(1), Some(nonce(1))).unwrap();
        assert_eq!(
            cohort.add_no_update(&key(2), Some(nonce(1))),
            Err(CohortError::DuplicateNonce)
        );

        // A rejected registration leaves the cohort fully usable.
        cohort.add_no_update(&key(2), Some(nonce(2))).unwrap();
        let root = cohort.root();
        for i in 0..3 {
            cohort
                .prove(&key(i))
                .unwrap()
                .verify(&root, &key(i))
                .unwrap();
        }
    }

    #[test]
    fn test_zero_update_hash_rejected() {
        // Registration: the reserved zero hash cannot be committed.
        for strategy in [Strategy::NonceAlwaysInsert, Strategy::BitmapNonInclusion] {
            let mut cohort = Cohort::new(strategy);
            assert_eq!(
                cohort.add_update(&key(0), nonce(0), &Hash::ZERO),
                Err(CohortError::ZeroUpdateHash)
            );
            assert!(cohort.is_empty());
        }

        // Verification: a claim of update hash zero is rejected before any
        // walk, even if a matching leaf were somehow committed.
        let (_, bitmap_cohort) = build_cohorts(10);
        let root = bitmap_cohort.root();
        let SignalProof::Update(update) = bitmap_cohort.prove(&key(2)).unwrap() else {
            panic!("expected an update proof");
        };
        let forged = UpdateProof {
            nonce: update.nonce,
            update_hash: Hash::ZERO,
            proof: update.proof,
        };
        assert_eq!(forged.verify(&root, &key(2)), Err(VerifyError::ZeroValue));
    }

    #[test]
    fn test_strategies_commit_to_different_roots() {
        // The strategies are distinct constructions over the same
        // membership; pin that their roots differ (silent members do or do
        // not contribute leaves).
        let (nonce_cohort, bitmap_cohort) = build_cohorts(10);
        assert_ne!(nonce_cohort.root(), bitmap_cohort.root());

        // But with no silent members the trees coincide.
        let mut a = Cohort::new(Strategy::NonceAlwaysInsert);
        let mut b = Cohort::new(Strategy::BitmapNonInclusion);
        for i in 0..5 {
            a.add_update(&key(i), nonce(i), &update_hash(i)).unwrap();
            b.add_update(&key(i), nonce(i), &update_hash(i)).unwrap();
        }
        assert_eq!(a.root(), b.root());
    }

    #[test]
    fn test_signal_proof_serde_round_trip() {
        let (nonce_cohort, bitmap_cohort) = build_cohorts(10);

        for cohort in [&nonce_cohort, &bitmap_cohort] {
            let root = cohort.root();
            for i in [2u32, 3] {
                let proof = cohort.prove(&key(i)).unwrap();
                let json = serde_json::to_string(&proof).unwrap();
                let round_trip: SignalProof = serde_json::from_str(&json).unwrap();
                assert_eq!(round_trip, proof);
                round_trip.verify(&root, &key(i)).unwrap();
            }
        }
    }

    #[test]
    fn test_wire_tags_are_camel_case_and_parsing_is_strict() {
        // Pin the exact strategy tag strings: they appear in persisted
        // Cohort snapshots, so a casing change is a silent format break.
        assert_eq!(
            serde_json::to_string(&Strategy::NonceAlwaysInsert).unwrap(),
            "\"nonceAlwaysInsert\""
        );
        assert_eq!(
            serde_json::to_string(&Strategy::BitmapNonInclusion).unwrap(),
            "\"bitmapNonInclusion\""
        );

        // Unknown fields are rejected everywhere on the wire surface: in a
        // proof wrapper...
        let (_, cohort) = build_cohorts(4);
        let update = cohort.prove(&key(0)).unwrap();
        let mut wire = serde_json::to_value(&update).unwrap();
        wire["update"]["id"] = serde_json::to_value(cohort.root()).unwrap();
        assert!(serde_json::from_value::<SignalProof>(wire).is_err());

        // ...and at the top level of a Cohort snapshot.
        let mut snapshot = serde_json::to_value(&cohort).unwrap();
        snapshot["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<Cohort>(snapshot).is_err());
    }

    #[test]
    fn test_cohort_snapshot_round_trip() {
        // Serializing the Cohort is the sanctioned way to re-serve
        // SignalProofs after a restart (a ProofStore alone cannot).
        let (nonce_cohort, bitmap_cohort) = build_cohorts(20);

        for cohort in [&nonce_cohort, &bitmap_cohort] {
            let json = serde_json::to_string(cohort).unwrap();
            let restored: Cohort = serde_json::from_str(&json).unwrap();

            assert_eq!(restored.strategy(), cohort.strategy());
            assert_eq!(restored.root(), cohort.root());
            assert_eq!(restored.len(), cohort.len());

            // Every member's proof re-serves identically.
            for i in 0..20 {
                assert_eq!(
                    restored.prove(&key(i)).unwrap(),
                    cohort.prove(&key(i)).unwrap()
                );
            }
        }
    }

    #[test]
    fn test_tampered_cohort_snapshot_rejected() {
        let (_, cohort) = build_cohorts(10);
        let mut snapshot: serde_json::Value = serde_json::to_value(&cohort).unwrap();

        // Tamper with one member's committed update hash: the rebuilt root
        // no longer matches the stored one.
        let members = snapshot["members"].as_object_mut().unwrap();
        let member = members
            .values_mut()
            .find(|member| member["update"].is_object())
            .expect("build_cohorts registers updating members");
        member["update"]["updateHash"] = serde_json::to_value(Hash::digest(b"tampered")).unwrap();
        let result: Result<Cohort, _> = serde_json::from_value(snapshot.clone());
        assert!(
            result.unwrap_err().to_string().contains("root"),
            "tampered member must fail the root check",
        );

        // A snapshot violating cohort invariants (duplicate nonce) is
        // rejected during the replay, before the root check.
        let mut cohort = Cohort::new(Strategy::NonceAlwaysInsert);
        cohort
            .add_update(&key(0), nonce(0), &update_hash(0))
            .unwrap();
        cohort
            .add_update(&key(1), nonce(1), &update_hash(1))
            .unwrap();
        let mut snapshot: serde_json::Value = serde_json::to_value(&cohort).unwrap();
        let members = snapshot["members"].as_object_mut().unwrap();
        let shared_nonce = serde_json::to_value(nonce(0)).unwrap();
        for (_, member) in members.iter_mut() {
            member["update"]["nonce"] = shared_nonce.clone();
        }
        let result: Result<Cohort, _> = serde_json::from_value(snapshot);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_cohort() {
        let cohort = Cohort::new(Strategy::BitmapNonInclusion);
        assert!(cohort.is_empty());

        // An empty round still has a well-defined root, and any key is
        // provably absent from it.
        let root = cohort.root();
        let absent = cohort.smt().prove(&key(0));
        absent.verify_non_inclusion(&root, &key(0)).unwrap();
    }
}
