//! A Sparse Merkle Tree over 256-bit leaf indices and the SMT Proofs of its
//! leaves, as did-btcr2/src/algorithms.md:141-240 and
//! did-btcr2/src/data-structures.md:299-336 define them.
//!
//! Roots are computed top down, by splitting the sorted leaves on one bit of
//! their index per level, independently of the verifier's walk from a leaf
//! up, so a proof minted here checks that walk: the order in which it takes
//! the levels, the side each sibling goes on, and the cached zero a collapsed
//! level takes. `Tree::injected_proof` writes the malformed proofs the
//! verifier's per-condition tests use, with an `id` that still matches their
//! members; an injection that changes the root (`Injection::LongSibling`,
//! `Injection::UpdateIdLength`) takes that `id` from the verifier's walk.
//!
//! Only the walk is independent. The leaf value, the leaf index, the bit
//! order, the hashed-zero cache and the node hash come from `crate::smt`, so
//! each has one definition, and a defect in one of them is minted into every
//! proof built here: a test built on this tree cannot notice it. Those
//! primitives are checked instead against values that do not come from them:
//! the specification's example proofs and trees, the known answer of the
//! level-0 cached zero, the bit-order unit test, and the test suite's SMT
//! Proofs (a test that skips when the test-suite submodule is absent, unless
//! `BTCR2_REQUIRE_TEST_SUITE` is set).
//!
//! The module also builds what the tests of an SMT Beacon Signal feed a
//! resolver: the root as Signal Bytes (`Tree::root_hash`), parsed proofs
//! (`Tree::smt_proof`), a tree holding a DID's leaf among a cohort of others
//! (`Tree::cohort`, and `honest_cohort` with the shared nonce), and proofs
//! altered at the sidecar boundary: a replaced `id` (`with_id`), an `id` with
//! non-zero pad bits (`with_pad_bit_id`), any one member replaced or removed
//! (`with_proof_member`), every entry a resolver ignores
//! (`proofs_whose_id_does_not_decode`) or takes as a proof that does not verify
//! (`malformed_proofs`), and the `updateId`-only rewrite of a proof
//! (`update_id_only_rewrite`); the base64url texts this crate's decoder
//! refuses though a lenient one reads them (`with_pad_bit`,
//! `non_canonical_base64url`); and what the resolver's SMT Beacon arm
//! decides for a sidecar, by the resolver's own code
//! (`sidecar_smt_announcement`), for tests that compare a copy of that rule
//! with it.
//!
//! Test code only: it uses `expect` and `assert!` with messages, never
//! `unwrap`.

use crate::document::SidecarData;
use crate::error::ErrorCode;
use crate::identifier::{
    Did, DidComponents, DidVersion, IdType, Network, SHA256_HASH_LEN, Sha256Hash,
};
use crate::resolver::Announced;
use crate::smt::{
    LEVELS, SmtProof, SmtProofError, bit_at, cached_zero, concat_hash, leaf_index, leaf_value,
    put_bit, walk,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The regtest `x1` DID whose genesis bytes are 32 copies of `seed`: a
/// distinct DID per seed, for trees with several leaves.
pub fn external_did(seed: u8) -> Did {
    let id_type = IdType::from_sha256_hash(&[seed; SHA256_HASH_LEN])
        .expect("32 bytes are a genesis document hash");
    let components = DidComponents::new(DidVersion::One, Network::Regtest, id_type)
        .expect("a regtest external identifier is valid");
    Did::try_from(components).expect("a regtest external identifier encodes")
}

/// The leaf index of `did`: the verifier's own `hash(did)`.
pub fn index_of(did: &Did) -> [u8; SHA256_HASH_LEN] {
    leaf_index(did)
}

/// `index` with `bitAt(i)` inverted: the index of a leaf whose path from the
/// root leaves `index`'s at level `255 - i`.
pub fn flipped(mut index: [u8; SHA256_HASH_LEN], i: usize) -> [u8; SHA256_HASH_LEN] {
    let bit = bit_at(&index, i);
    put_bit(&mut index, i, !bit);
    index
}

/// A fault [`Tree::injected_proof`] writes into an honest proof. Each leaves
/// the proof's `id` equal to the root its malformed members walk to, so only
/// the verifier's check for that fault can refuse it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Injection {
    /// The first `hashes` entry gets a trailing `0x00` byte, 33 bytes in all.
    /// Needs a proof with an uncollapsed level. The `id` is recomputed over
    /// the long entry.
    LongSibling,
    /// One more 32-byte entry (`[0x5a; 32]`) after the last `hashes` entry.
    /// The walk never reads it, so the `id` stays the tree's root.
    ExtraHash,
    /// The lowest collapsed level is written out: its `collapsed` bit is
    /// cleared and that level's cached zero is inserted into `hashes` at its
    /// place. The walk takes the same sibling, so the `id` stays the tree's
    /// root.
    UncollapsedCachedZero,
    /// `collapsed` gets a 33rd byte, `0x00`. The walk reads only the first 32
    /// bytes, so the `id` stays the tree's root.
    LongCollapsed,
    /// `updateId` is replaced by that many `0x11` bytes. Needs a leaf with an
    /// `updateId`. The `id` is recomputed over the new leaf value.
    UpdateIdLength(usize),
}

/// A leaf's optional `nonce` and `updateId`, which select its value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Leaf {
    nonce: Option<Vec<u8>>,
    update_id: Option<Vec<u8>>,
}

impl Leaf {
    /// The leaf's value, by the verifier's own rule.
    fn value(&self) -> [u8; SHA256_HASH_LEN] {
        leaf_value(self.nonce.as_deref(), self.update_id.as_deref())
            .try_into()
            .expect("an honest leaf value is 32 bytes")
    }
}

/// A Sparse Merkle Tree: its non-empty leaves by index. Every other index is
/// an empty leaf.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    leaves: BTreeMap<[u8; SHA256_HASH_LEN], Leaf>,
}

impl Tree {
    /// An empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Put `did`'s leaf, with the given `nonce` and `updateId`, at its index.
    /// Neither gives the empty leaf's value.
    pub fn insert(&mut self, did: &Did, nonce: Option<&[u8]>, update_id: Option<&[u8]>) {
        self.insert_at(index_of(did), nonce, update_id);
    }

    /// Put a leaf at a raw index, replacing any leaf there. An `updateId`
    /// must be 32 bytes: [`Tree::injected_proof`] writes the faults.
    pub fn insert_at(
        &mut self,
        index: [u8; SHA256_HASH_LEN],
        nonce: Option<&[u8]>,
        update_id: Option<&[u8]>,
    ) {
        if let Some(update_id) = update_id {
            assert_eq!(
                update_id.len(),
                SHA256_HASH_LEN,
                "an honest leaf's updateId is 32 bytes; use Injection for a fault"
            );
        }
        self.leaves.insert(
            index,
            Leaf {
                nonce: nonce.map(<[u8]>::to_vec),
                update_id: update_id.map(<[u8]>::to_vec),
            },
        );
    }

    /// The tree's root, computed top down over every leaf.
    pub fn root(&self) -> [u8; SHA256_HASH_LEN] {
        node(LEVELS, &self.members())
    }

    /// The SMT Proof of `did`'s leaf, as JSON: `nonce` and `updateId` as the
    /// leaf has them (neither when `did` has no leaf), and every level whose
    /// sibling is an empty subtree collapsed.
    pub fn proof(&self, did: &Did) -> Value {
        self.proof_at(index_of(did))
    }

    /// The SMT Proof of the leaf at a raw index, as [`Tree::proof`].
    pub fn proof_at(&self, index: [u8; SHA256_HASH_LEN]) -> Value {
        let (collapsed, hashes) = self.path(&index);
        let leaf = self.leaves.get(&index).cloned().unwrap_or_default();
        json(
            &self.root(),
            leaf.nonce.as_deref(),
            leaf.update_id.as_deref(),
            &collapsed,
            &hashes,
        )
    }

    /// The proof of `did`'s leaf with `injection` written into it, its `id`
    /// the root its own members walk to.
    pub fn injected_proof(&self, did: &Did, injection: Injection) -> Value {
        let index = index_of(did);
        let (mut collapsed, mut hashes) = self.path(&index);
        let leaf = self.leaves.get(&index).cloned().unwrap_or_default();
        let nonce = leaf.nonce;
        let mut update_id = leaf.update_id;
        let recompute = match injection {
            Injection::LongSibling => {
                hashes
                    .first_mut()
                    .expect("LongSibling needs a proof with an uncollapsed level")
                    .push(0x00);
                true
            }
            Injection::ExtraHash => {
                hashes.push(vec![0x5a; SHA256_HASH_LEN]);
                false
            }
            Injection::UncollapsedCachedZero => {
                let level = (0..LEVELS)
                    .find(|&n| bit_at(&collapsed, LEVELS - 1 - n))
                    .expect("a proof with a collapsed level");
                let position = (0..level)
                    .filter(|&n| !bit_at(&collapsed, LEVELS - 1 - n))
                    .count();
                put_bit(&mut collapsed, LEVELS - 1 - level, false);
                hashes.insert(position, cached_zero(level).to_vec());
                false
            }
            Injection::LongCollapsed => {
                collapsed.push(0x00);
                false
            }
            Injection::UpdateIdLength(len) => {
                assert!(
                    update_id.is_some(),
                    "UpdateIdLength needs a leaf with an updateId"
                );
                update_id = Some(vec![0x11; len]);
                true
            }
        };
        let id = if recompute {
            walk(
                &leaf_value(nonce.as_deref(), update_id.as_deref()),
                &index,
                &collapsed,
                &hashes,
            )
            .expect("the injected proof covers every level")
        } else {
            self.root()
        };
        json(
            &id,
            nonce.as_deref(),
            update_id.as_deref(),
            &collapsed,
            &hashes,
        )
    }

    /// Every leaf as `(index, value)`, sorted by index.
    fn members(&self) -> Vec<([u8; SHA256_HASH_LEN], [u8; SHA256_HASH_LEN])> {
        self.leaves
            .iter()
            .map(|(index, leaf)| (*index, leaf.value()))
            .collect()
    }

    /// The `collapsed` bitmap and the `hashes` of the path from the leaf at
    /// `index` to the root: at each level the sibling subtree holds the leaves
    /// agreeing with `index` on every bit above that level and differing at
    /// it. A sibling equal to that level's cached zero is collapsed
    /// (did-btcr2/src/data-structures.md:308), whatever leaves it holds.
    fn path(&self, index: &[u8; SHA256_HASH_LEN]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let members = self.members();
        let mut collapsed = vec![0u8; SHA256_HASH_LEN];
        let mut hashes = Vec::new();
        for n in 0..LEVELS {
            let i = LEVELS - 1 - n;
            let sibling_members: Vec<_> = members
                .iter()
                .filter(|(member, _)| {
                    (0..i).all(|bit| bit_at(member, bit) == bit_at(index, bit))
                        && bit_at(member, i) != bit_at(index, i)
                })
                .copied()
                .collect();
            let sibling = node(n, &sibling_members);
            if sibling == *cached_zero(n) {
                put_bit(&mut collapsed, i, true);
            } else {
                hashes.push(sibling.to_vec());
            }
        }
        (collapsed, hashes)
    }

    /// A tree holding `did`'s leaf with `nonce` and `update_id`, and a
    /// nonce-only leaf for each member of [`COHORT_SEEDS`], so `did`'s proof
    /// has uncollapsed levels and the other members' proofs share its root:
    /// the several proofs one SMT Beacon Signal commits to
    /// (did-btcr2/src/operations/resolve.md:179).
    pub fn cohort(did: &Did, nonce: Option<&[u8]>, update_id: Option<&[u8]>) -> Self {
        let mut tree = Self::new();
        for seed in COHORT_SEEDS {
            tree.insert(&external_did(seed), Some(&[seed; SHA256_HASH_LEN]), None);
        }
        tree.insert(did, nonce, update_id);
        tree
    }

    /// The tree's root as the Signal Bytes of an SMT Beacon Signal
    /// (did-btcr2/src/operations/resolve.md:179).
    pub fn root_hash(&self) -> Sha256Hash {
        Sha256Hash::from(self.root())
    }

    /// The SMT Proof of `did`'s leaf, parsed: [`Tree::proof`] through
    /// [`SmtProof::from_json_value`], as a resolver's `smtProofs` table holds
    /// it (did-btcr2/src/operations/resolve.md:80).
    pub fn smt_proof(&self, did: &Did) -> SmtProof {
        SmtProof::from_json_value(self.proof(did)).expect("a minted proof parses")
    }
}

/// The seeds of the cohort members [`Tree::cohort`] puts beside a DID's
/// leaf, each as [`external_did`]`(seed)` with a nonce-only leaf whose nonce
/// is `[seed; 32]`.
pub const COHORT_SEEDS: [u8; 3] = [0xc1, 0xc2, 0xc3];

/// The nonce of the DID's own leaf in [`honest_cohort`]: one convention
/// for every test that announces through an honest SMT cohort.
pub const HONEST_NONCE: [u8; SHA256_HASH_LEN] = [0x0a; SHA256_HASH_LEN];

/// The update id a test's honest cohort leaf announces: one convention for
/// every test that passes an update to [`honest_cohort`] and checks the
/// update hash a verified proof names.
pub const HONEST_UPDATE_ID: [u8; SHA256_HASH_LEN] = [0x0b; SHA256_HASH_LEN];

/// [`Tree::cohort`] with `did`'s leaf holding [`HONEST_NONCE`] and
/// `update_id`: the tree an honest aggregator builds for a member that
/// announces `update_id`, or none when it is `None`.
pub fn honest_cohort(did: &Did, update_id: Option<&[u8]>) -> Tree {
    Tree::cohort(did, Some(&HONEST_NONCE), update_id)
}

/// The DID of the test-suite vector `regtest/k1/qgpakaw4`, which the
/// resolver's tests build their resolvers over (`resolver_with`,
/// `resolver_from_options`): the SMT tests prove a leaf for it, so a proof
/// verifies for the DID the resolver resolves, and the SMT error tests
/// name it.
pub const QGPAKAW4_DID: &str =
    "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";

/// `proof` with its `id` replaced by the base64url (no padding) text of
/// `id`, every other member kept: a proof filed under another key of a
/// resolver's `smtProofs` table (did-btcr2/src/operations/resolve.md:80).
pub fn with_id(mut proof: Value, id: &[u8]) -> Value {
    proof
        .as_object_mut()
        .expect("an SMT Proof is a JSON object")
        .insert("id".to_owned(), URL_SAFE_NO_PAD.encode(id).into());
    proof
}

/// `proof` with the last symbol of its `id` text changed so the text's pad
/// bits are not zero (RFC 4648 §3.5): the same bytes under a decoder that
/// ignores pad bits, refused by this crate's decoder, and a proof a resolver
/// must ignore (did-btcr2/src/operations/resolve.md:82).
pub fn with_pad_bit_id(mut proof: Value) -> Value {
    let object = proof
        .as_object_mut()
        .expect("an SMT Proof is a JSON object");
    let text = with_pad_bit(
        object
            .get("id")
            .and_then(Value::as_str)
            .expect("an SMT Proof's id is a string"),
    );
    object.insert("id".to_owned(), text.into());
    proof
}

/// `text` with the lowest pad bit of its last symbol set (RFC 4648 §3.5): the
/// same bytes under a decoder that ignores pad bits. For the canonical
/// base64url text, without padding, of bytes whose text has pad bits: a length
/// that is not a multiple of 4.
pub fn with_pad_bit(text: &str) -> String {
    assert!(
        matches!(text.len() % 4, 2 | 3),
        "a text with pad bits, {} symbols long",
        text.len()
    );
    // The URL-safe alphabet (RFC 4648 §5), by symbol value.
    let alphabet = base64::alphabet::URL_SAFE.as_str().as_bytes();
    let mut text = text.as_bytes().to_vec();
    let last = text.last_mut().expect("a non-empty text");
    let index = alphabet
        .iter()
        .position(|symbol| symbol == last)
        .expect("a text in the URL-safe alphabet");
    assert_eq!(index & 1, 0, "a canonical text has zero pad bits");
    *last = alphabet[index | 1];
    String::from_utf8(text).expect("the URL-safe alphabet is ASCII")
}

/// The three forms of `text`, the canonical base64url text of some bytes, that
/// are not base64url without padding, each named: an `=` appended, a symbol
/// outside the URL-safe alphabet, and non-zero pad bits that change no byte
/// ([`with_pad_bit`], whose condition on the length applies).
pub fn non_canonical_base64url(text: &str) -> [(&'static str, String); 3] {
    [
        ("an = pad", format!("{text}=")),
        (
            "a symbol outside the alphabet",
            format!("+{}", text.get(1..).expect("an ASCII text")),
        ),
        ("pad bits that change no byte", with_pad_bit(text)),
    ]
}

/// `proof` with `member` set to `value`, or removed when `value` is `None`.
pub fn with_proof_member(mut proof: Value, member: &str, value: Option<Value>) -> Value {
    let object = proof
        .as_object_mut()
        .expect("an SMT Proof is a JSON object");
    match value {
        Some(value) => object.insert(member.to_owned(), value),
        None => object.remove(member),
    };
    proof
}

/// The text of the string member `member` of `proof`.
fn member_text<'a>(proof: &'a Value, member: &str) -> &'a str {
    proof
        .get(member)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the proof has a string {member:?}"))
}

/// The `smtProofs` entries, each named, that a resolver ignores because no
/// `id` decodes from them (did-btcr2/src/operations/resolve.md:80-82): values
/// that are not a proof at all, and `proof` with only its `id` changed.
pub fn proofs_whose_id_does_not_decode(proof: &Value) -> Vec<(&'static str, Value)> {
    let with = |value: Option<Value>| with_proof_member(proof.clone(), "id", value);
    let mut entries = vec![
        ("a number", Value::from(1)),
        ("null", Value::Null),
        ("an array", Value::Array(Vec::new())),
        ("an empty object", Value::Object(Map::new())),
        ("no id", with(None)),
        ("an id that is a number", with(Some(Value::from(1)))),
        ("a null id", with(Some(Value::Null))),
    ];
    entries.extend(
        non_canonical_base64url(member_text(proof, "id"))
            .map(|(form, text)| (form, with(Some(text.into())))),
    );
    entries
}

/// `proof` with one fault outside its `id`, once per fault, each named and
/// with the error its parse gives: under a signalled root a resolver takes it
/// as a proof that does not verify (did-btcr2/src/operations/resolve.md:181).
/// `proof` must have a `nonce`, an `updateId` and a `hashes` entry.
pub fn malformed_proofs(proof: &Value) -> Vec<(String, Value, SmtProofError)> {
    let with = |member: &str, value: Option<Value>| with_proof_member(proof.clone(), member, value);
    let mut proofs = Vec::new();
    for member in ["nonce", "updateId", "collapsed"] {
        let name = || member.to_owned();
        for (form, text) in non_canonical_base64url(member_text(proof, member)) {
            proofs.push((
                format!("{member}: {form}"),
                with(member, Some(text.into())),
                SmtProofError::NotBase64url { name: name() },
            ));
        }
        for (kind, value) in [("a number", Value::from(7)), ("null", Value::Null)] {
            proofs.push((
                format!("{member}: {kind}"),
                with(member, Some(value)),
                SmtProofError::NotAString { name: name() },
            ));
        }
    }
    for member in ["collapsed", "hashes"] {
        proofs.push((
            format!("no {member}"),
            with(member, None),
            SmtProofError::MissingMember {
                name: member.to_owned(),
            },
        ));
    }
    proofs.push((
        "hashes: not an array".to_owned(),
        with("hashes", Some("x".into())),
        SmtProofError::HashesNotAnArray,
    ));
    let hashes = proof
        .get("hashes")
        .and_then(Value::as_array)
        .expect("the proof has a hashes array");
    let index = hashes.len().checked_sub(1).expect("a hashes entry");
    let with_last = |entry: Value| {
        let mut hashes = hashes.clone();
        hashes[index] = entry;
        with("hashes", Some(Value::Array(hashes)))
    };
    proofs.push((
        "a hashes entry: a number".to_owned(),
        with_last(Value::from(7)),
        SmtProofError::HashNotAString { index },
    ));
    let last = hashes[index].as_str().expect("a hashes entry is a string");
    for (form, text) in non_canonical_base64url(last) {
        proofs.push((
            format!("a hashes entry: {form}"),
            with_last(text.into()),
            SmtProofError::HashNotBase64url { index },
        ));
    }
    proofs
}

/// The `updateId`-only rewrite of `proof`: no `nonce`, `updateId` set to the
/// honest leaf value, the same `id`, `collapsed` and `hashes`. An
/// `updateId`-only leaf takes the raw `updateId` as its value
/// (did-btcr2/src/algorithms.md:187), so the rewrite walks to the same root
/// and verifies for the same DID while announcing a different update hash.
pub fn update_id_only_rewrite(proof: &SmtProof) -> Value {
    let leaf = leaf_value(proof.nonce(), proof.update_id());
    json(
        proof.id(),
        None,
        Some(&leaf),
        proof.collapsed(),
        proof.hashes(),
    )
}

/// What a resolver's SMT Beacon arm decides for a signal carrying `root`
/// when it resolves `did` with `sidecar` as `resolutionOptions.sidecar`
/// (did-btcr2/src/operations/resolve.md:179-181), by the resolver's own code:
/// the sidecar read through `SidecarData`, its SMT table looked up by the
/// root, and the candidates judged as the resolver judges them.
///
/// `Ok(Some(hash))` is the announced update's hash, `Ok(None)` a verified
/// proof without `updateId`, and `Err` the code the resolver refuses with
/// (`INVALID_OPTIONS` for a sidecar it does not read). For comparing copies
/// of that rule that cannot call it: the core keeps it private.
pub fn sidecar_smt_announcement(
    sidecar: &Value,
    root: Sha256Hash,
    did: &Did,
) -> Result<Option<Sha256Hash>, ErrorCode> {
    let data = SidecarData::from_json_value(sidecar.clone()).map_err(|e| e.code())?;
    match crate::resolver::smt_root_announced(
        &data.smt_lookup_table,
        data.ignored_smt_proof_count(),
        root,
        did,
    ) {
        Ok(Announced::Update(update_hash)) => Ok(Some(update_hash)),
        Ok(Announced::Nothing) => Ok(None),
        Err(e) => Err(e.code()),
    }
}

/// The value of the subtree of height `height` holding `members`, `(index,
/// leaf value)` pairs sorted by index and agreeing on every bit above that
/// height. An empty subtree below the root is that height's cached zero; at
/// the root (`height == LEVELS`) an empty tree still splits, since the cache
/// stops at height 255.
fn node(
    height: usize,
    members: &[([u8; SHA256_HASH_LEN], [u8; SHA256_HASH_LEN])],
) -> [u8; SHA256_HASH_LEN] {
    if members.is_empty() && height < LEVELS {
        return *cached_zero(height);
    }
    if height == 0 {
        assert_eq!(members.len(), 1, "one leaf per index");
        return members[0].1;
    }
    let split = members.partition_point(|(index, _)| !bit_at(index, LEVELS - height));
    let (left, right) = members.split_at(split);
    concat_hash(&node(height - 1, left), &node(height - 1, right))
}

/// An SMT Proof as JSON: each member base64url without padding, `nonce` and
/// `updateId` only when present.
fn json(
    id: &[u8],
    nonce: Option<&[u8]>,
    update_id: Option<&[u8]>,
    collapsed: &[u8],
    hashes: &[Vec<u8>],
) -> Value {
    let mut proof = Map::new();
    proof.insert("id".to_owned(), URL_SAFE_NO_PAD.encode(id).into());
    if let Some(nonce) = nonce {
        proof.insert("nonce".to_owned(), URL_SAFE_NO_PAD.encode(nonce).into());
    }
    if let Some(update_id) = update_id {
        proof.insert(
            "updateId".to_owned(),
            URL_SAFE_NO_PAD.encode(update_id).into(),
        );
    }
    proof.insert(
        "collapsed".to_owned(),
        URL_SAFE_NO_PAD.encode(collapsed).into(),
    );
    proof.insert(
        "hashes".to_owned(),
        Value::Array(
            hashes
                .iter()
                .map(|entry| URL_SAFE_NO_PAD.encode(entry).into())
                .collect(),
        ),
    );
    Value::Object(proof)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::smt::SmtVerifyError;

    /// The root `proof`'s own decoded members walk to, for `did`.
    fn walked_root(proof: &SmtProof, did: &Did) -> [u8; SHA256_HASH_LEN] {
        walk(
            &leaf_value(proof.nonce(), proof.update_id()),
            &index_of(did),
            proof.collapsed(),
            proof.hashes(),
        )
        .unwrap()
    }

    /// A tree with one leaf per arm: each leaf's proof parses, carries
    /// `nonce` and `updateId` exactly as its arm has them, has the tree's
    /// top-down root as its `id`, walks to that root and verifies.
    #[test]
    fn proofs_for_all_four_leaf_arms_verify() {
        /// A DID with its leaf's `nonce` and `updateId`.
        type Arm = (Did, Option<&'static [u8]>, Option<&'static [u8]>);
        let arms: [Arm; 4] = [
            (external_did(1), Some(&[0x01; 32]), Some(&[0x02; 32])),
            (external_did(2), Some(&[0x03; 32]), None),
            (external_did(3), None, Some(&[0x04; 32])),
            (external_did(4), None, None),
        ];
        let mut tree = Tree::new();
        for (did, nonce, update_id) in &arms {
            tree.insert(did, *nonce, *update_id);
        }
        let root = tree.root();
        for (did, nonce, update_id) in &arms {
            let value = tree.proof(did);
            assert_eq!(value.get("nonce").is_some(), nonce.is_some());
            assert_eq!(value.get("updateId").is_some(), update_id.is_some());
            let proof = SmtProof::from_json_value(value).unwrap();
            assert_eq!(proof.nonce(), *nonce);
            assert_eq!(proof.update_id(), *update_id);
            assert_eq!(proof.id(), &root[..]);
            assert_eq!(walked_root(&proof, did), root);
            let announced = update_id.map(|bytes| Sha256Hash::try_from(bytes.to_vec()).unwrap());
            assert_eq!(proof.verify(did), Ok(announced), "{}", did.encode());
        }
    }

    /// A proof in a tree of several leaves has both collapsed and uncollapsed
    /// levels.
    #[test]
    fn a_proof_mixes_collapsed_and_uncollapsed_levels() {
        let mut tree = Tree::new();
        tree.insert(&external_did(1), Some(&[0x01; 32]), Some(&[0x02; 32]));
        tree.insert(&external_did(2), Some(&[0x03; 32]), None);
        tree.insert(&external_did(3), None, Some(&[0x04; 32]));
        let did = external_did(1);
        let proof = SmtProof::from_json_value(tree.proof(&did)).unwrap();
        let ones = (0..LEVELS)
            .filter(|&i| bit_at(proof.collapsed(), i))
            .count();
        assert!(ones > 0 && ones < LEVELS, "{ones} collapsed levels");
        assert_eq!(proof.hashes().len(), LEVELS - ones);
        assert_eq!(proof.verify(&did), Ok(Some(Sha256Hash::from([0x02; 32]))));
    }

    /// A DID with no leaf gets the proof of an empty leaf: no `nonce`, no
    /// `updateId`, and it verifies.
    #[test]
    fn a_proof_for_a_did_not_in_the_tree_verifies_as_an_empty_leaf() {
        let mut tree = Tree::new();
        tree.insert(&external_did(1), Some(&[0x01; 32]), Some(&[0x02; 32]));
        tree.insert(&external_did(2), Some(&[0x03; 32]), None);
        let absent = external_did(9);
        let value = tree.proof(&absent);
        assert!(value.get("nonce").is_none());
        assert!(value.get("updateId").is_none());
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(proof.id(), &tree.root()[..]);
        assert_eq!(proof.verify(&absent), Ok(None));
    }

    /// A lone leaf's proof collapses every level, and the tree's root is the
    /// leaf value hashed up 256 levels with the cached zero of each level on
    /// the side its index bit selects.
    #[test]
    fn a_lone_leaf_root_is_its_value_hashed_up_with_cached_zeros() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[0x01; 32]), Some(&[0x02; 32]));
        let index = index_of(&did);
        let mut expected: [u8; SHA256_HASH_LEN] = leaf_value(Some(&[0x01; 32]), Some(&[0x02; 32]))
            .try_into()
            .unwrap();
        for n in 0..LEVELS {
            expected = if bit_at(&index, LEVELS - 1 - n) {
                concat_hash(cached_zero(n), &expected)
            } else {
                concat_hash(&expected, cached_zero(n))
            };
        }
        assert_eq!(tree.root(), expected);
        let value = tree.proof(&did);
        assert_eq!(value["hashes"], Value::Array(vec![]));
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(proof.collapsed(), &[0xff; 32][..]);
        assert_eq!(proof.id(), &expected[..]);
        assert_eq!(proof.verify(&did), Ok(Some(Sha256Hash::from([0x02; 32]))));
    }

    /// A leaf beside the DID's path at every level gives a proof with 256
    /// `hashes` and nothing collapsed.
    #[test]
    fn a_fully_uncollapsed_proof_carries_256_hashes() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, None, Some(&[0x02; 32]));
        let index = index_of(&did);
        for i in 0..LEVELS {
            let mut update_id = [0x77; 32];
            update_id[31] = u8::try_from(i).unwrap();
            tree.insert_at(flipped(index, i), None, Some(&update_id));
        }
        let proof = SmtProof::from_json_value(tree.proof(&did)).unwrap();
        assert_eq!(proof.hashes().len(), LEVELS);
        assert_eq!(proof.collapsed(), &[0x00; 32][..]);
        assert_eq!(proof.verify(&did), Ok(Some(Sha256Hash::from([0x02; 32]))));
    }

    /// A sibling subtree whose value is an empty subtree's is collapsed, even
    /// when it holds a leaf (one with neither `nonce` nor `updateId`), and the
    /// root is unchanged.
    #[test]
    fn a_subtree_of_empty_leaves_is_collapsed() {
        let did = external_did(1);
        let mut lone = Tree::new();
        lone.insert(&did, Some(&[0x01; 32]), None);
        let mut with_empty = lone.clone();
        with_empty.insert_at(flipped(index_of(&did), 255), None, None);
        assert_eq!(with_empty.root(), lone.root());
        let value = with_empty.proof(&did);
        assert_eq!(value, lone.proof(&did));
        let proof = SmtProof::from_json_value(value).unwrap();
        assert!(bit_at(proof.collapsed(), 255));
        assert_eq!(proof.verify(&did), Ok(None));
    }

    /// Every injected proof parses and its `id` is the root its own decoded
    /// members walk to; the faults the walk does not read keep the tree's
    /// root, the others change it.
    #[test]
    fn every_injected_proof_walks_to_its_id() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[0x01; 32]), Some(&[0x02; 32]));
        tree.insert(&external_did(2), Some(&[0x03; 32]), None);
        let root = tree.root();
        for (injection, keeps_root) in [
            (Injection::LongSibling, false),
            (Injection::ExtraHash, true),
            (Injection::UncollapsedCachedZero, true),
            (Injection::LongCollapsed, true),
            (Injection::UpdateIdLength(31), false),
            (Injection::UpdateIdLength(33), false),
            (Injection::UpdateIdLength(0), false),
        ] {
            let proof = SmtProof::from_json_value(tree.injected_proof(&did, injection)).unwrap();
            assert_eq!(proof.id(), &walked_root(&proof, &did)[..], "{injection:?}");
            assert_eq!(proof.id() == &root[..], keeps_root, "{injection:?}");
        }
    }

    /// The DID whose leaf the sidecar helpers' tests put in a cohort.
    fn member() -> Did {
        external_did(0x01)
    }

    /// The root as Signal Bytes is the tree's root, byte for byte.
    #[test]
    fn the_root_hash_is_the_root_as_signal_bytes() {
        let tree = honest_cohort(&member(), Some(&HONEST_UPDATE_ID));
        assert_eq!(tree.root_hash(), Sha256Hash::from(tree.root()));
        assert_eq!(tree.root_hash().as_bytes(), &tree.root());
    }

    /// A cohort member's proof has collapsed and uncollapsed levels and
    /// verifies for its member; another member's proof shares the root,
    /// verifies for that member and not for the first.
    #[test]
    fn a_cohort_proof_verifies_only_for_its_member() {
        let did = member();
        let tree = honest_cohort(&member(), Some(&HONEST_UPDATE_ID));
        let proof = tree.smt_proof(&did);
        assert_eq!(proof.id(), &tree.root()[..]);
        assert_eq!(
            proof.verify(&did),
            Ok(Some(Sha256Hash::from(HONEST_UPDATE_ID)))
        );
        assert!(!proof.hashes().is_empty(), "an uncollapsed level");
        assert!(
            proof.hashes().len() < LEVELS,
            "a collapsed level: {} hashes",
            proof.hashes().len()
        );
        let other_did = external_did(COHORT_SEEDS[0]);
        let other = tree.smt_proof(&other_did);
        assert_eq!(other.id(), proof.id());
        assert_eq!(other.nonce(), Some(&[COHORT_SEEDS[0]; 32][..]));
        assert_eq!(other.update_id(), None);
        assert_eq!(other.verify(&other_did), Ok(None));
        assert_eq!(other.verify(&did), Err(SmtVerifyError::RootMismatch));
    }

    /// `with_id` writes the new `id` and keeps every other member.
    #[test]
    fn with_id_replaces_only_the_id() {
        let original = honest_cohort(&member(), Some(&HONEST_UPDATE_ID)).proof(&member());
        let replaced = with_id(original.clone(), &[7u8; 31]);
        let proof = SmtProof::from_json_value(replaced.clone()).expect("the proof parses");
        assert_eq!(proof.id(), &[7u8; 31][..]);
        let mut rest = replaced.as_object().expect("an object").clone();
        let mut original_rest = original.as_object().expect("an object").clone();
        assert_ne!(rest.remove("id"), original_rest.remove("id"));
        assert_eq!(rest, original_rest);
    }

    /// An `id` with non-zero pad bits is reported as such, not as a
    /// malformed proof, and its text differs from the honest text in the last
    /// symbol only.
    #[test]
    fn a_pad_bit_id_is_reported_apart_from_a_malformed_proof() {
        let original = honest_cohort(&member(), Some(&HONEST_UPDATE_ID)).proof(&member());
        let altered = with_pad_bit_id(original.clone());
        assert_eq!(
            SmtProof::from_json_value(altered.clone()),
            Err(SmtProofError::IdNonZeroPadBits)
        );
        let honest = original["id"].as_str().expect("an id text");
        let padded = altered["id"].as_str().expect("an id text");
        assert_eq!(padded.len(), honest.len());
        assert_ne!(padded, honest);
        assert_eq!(padded[..padded.len() - 1], honest[..honest.len() - 1]);
        let mut rest = altered.as_object().expect("an object").clone();
        let mut original_rest = original.as_object().expect("an object").clone();
        rest.remove("id");
        original_rest.remove("id");
        assert_eq!(rest, original_rest);
    }

    /// The three non-canonical forms of a hash's text are refused by the
    /// crate's hash decoder, and the pad-bit form has the same bytes under a
    /// decoder that allows trailing bits, for a last byte of zero or not.
    #[test]
    fn the_non_canonical_forms_are_refused_and_the_pad_bit_form_keeps_the_bytes() {
        use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
        let lenient = GeneralPurpose::new(
            &base64::alphabet::URL_SAFE,
            GeneralPurposeConfig::new()
                .with_decode_allow_trailing_bits(true)
                .with_decode_padding_mode(DecodePaddingMode::RequireNone),
        );
        for hash in [[0x00; SHA256_HASH_LEN], [0x5a; SHA256_HASH_LEN]] {
            let text = URL_SAFE_NO_PAD.encode(hash);
            let decoded = crate::identifier::decode_hash_text(&text);
            assert_eq!(
                decoded.expect("the canonical text decodes"),
                Sha256Hash::from(hash)
            );
            for (form, changed) in non_canonical_base64url(&text) {
                assert_ne!(changed, text, "{form}");
                assert!(
                    matches!(
                        crate::identifier::decode_hash_text(&changed),
                        Err(crate::identifier::HashTextError::NotBase64url(_))
                    ),
                    "{form}: {changed}"
                );
            }
            let same_bytes = lenient.decode(with_pad_bit(&text));
            assert_eq!(same_bytes.expect("pad bits are allowed here"), hash);
        }
    }

    /// The `updateId`-only rewrite of a valid proof verifies for the same DID
    /// under the same root and announces the honest leaf value as its update
    /// hash: for a leaf with `nonce` and `updateId` a different update, for a
    /// nonce-only leaf an update where the honest proof announces none, and
    /// for an empty leaf `cachedZero[0]`, the hash of 64 zero bytes.
    #[test]
    fn an_update_id_only_rewrite_verifies_and_announces_the_leaf_value() {
        let did = member();
        let honest = honest_cohort(&member(), Some(&HONEST_UPDATE_ID)).smt_proof(&did);
        let rewrite =
            SmtProof::from_json_value(update_id_only_rewrite(&honest)).expect("the rewrite parses");
        assert_eq!(rewrite.nonce(), None);
        assert_eq!(rewrite.id(), honest.id());
        assert_eq!(rewrite.collapsed(), honest.collapsed());
        assert_eq!(rewrite.hashes(), honest.hashes());
        let leaf = leaf_value(honest.nonce(), honest.update_id());
        let leaf_hash = Sha256Hash::try_from(leaf.clone()).expect("a 32-byte leaf value");
        assert_eq!(rewrite.verify(&did), Ok(Some(leaf_hash)));
        assert_ne!(honest.verify(&did), Ok(Some(leaf_hash)));
        assert_eq!(rewrite.update_id(), Some(&leaf[..]));
        assert_ne!(rewrite.update_id(), honest.update_id());

        let nonce_only = honest_cohort(&did, None).smt_proof(&did);
        assert_eq!(nonce_only.update_id(), None);
        assert_eq!(nonce_only.verify(&did), Ok(None));
        let leaf = leaf_value(nonce_only.nonce(), None);
        let rewrite = SmtProof::from_json_value(update_id_only_rewrite(&nonce_only))
            .expect("the rewrite parses");
        assert_eq!(
            rewrite.verify(&did),
            Ok(Some(
                Sha256Hash::try_from(leaf).expect("a 32-byte leaf value")
            ))
        );

        let empty = Tree::cohort(&did, None, None).smt_proof(&did);
        assert_eq!((empty.nonce(), empty.update_id()), (None, None));
        assert_eq!(empty.verify(&did), Ok(None));
        let rewrite =
            SmtProof::from_json_value(update_id_only_rewrite(&empty)).expect("the rewrite parses");
        assert_eq!(rewrite.update_id(), Some(&cached_zero(0)[..]));
        assert_eq!(
            rewrite.verify(&did),
            Ok(Some(Sha256Hash::from(*cached_zero(0))))
        );
    }
}
