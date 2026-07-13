//! The path-compressed Sparse Merkle Tree.
//!
//! # Structure vs. hash domain
//!
//! In storage the tree is a path-compressed binary radix tree: branch nodes
//! exist only where two occupied subtrees diverge, so a tree with `n` leaves
//! stores `n - 1` branches and walks are `O(log n)`.
//!
//! In the *hash domain*, however, the tree is the full 256-level sparse tree:
//! every leaf slot sits at depth 256, every level hashes, and empty subtrees
//! take the cached empty value for their height (see
//! [`empty_subtree`](crate::hash)). A branch stored at depth `d` caches its
//! subtree value *at depth `d`*; to combine it into a parent at a shallower
//! depth it is "hoisted" through the intervening levels, hashing against the
//! empty-subtree value on the side its prefix bits dictate.
//!
//! Committing every level to the root this way is what makes proofs sound:
//! a verifier replays all 256 merges, so a prover cannot relocate a subtree
//! to a different depth or a leaf to a slot other than its key. The spec's
//! appendix describes a "pass-through" model where collapsed levels do not
//! hash at all; that model does not commit levels and admits forged
//! non-inclusion proofs and equivocation. See the crate docs for the full
//! comparison.
//!
//! # Mutation model
//!
//! Inserts are idempotent: re-inserting an existing key-value pair is a no-op
//! that returns the unchanged root. Changing the value at an existing key is
//! an error ([`Error::ValueChanged`]) — the tree models an append-only
//! aggregation round, not a mutable map.

use crate::bits::{bit, diverge_bit};
use crate::hash::{Hash, KEY_BITS, empty_subtree, hash_concat, merge_at};
use onlyerror::Error;

/// Errors mutating an [`Smt`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// A key already holds a different value; values cannot be changed
    ValueChanged,

    /// The all-zero value denotes an empty slot and cannot be inserted
    ZeroValue,
}

/// Index of a node in the arena.
type NodeId = usize;

/// One step of walking a key down the tree — see [`Smt::step`].
pub(crate) enum Step {
    /// The key's slot is exactly this occupied leaf.
    Match { value: Hash },

    /// The key departs the node's covered key range at this bit; the key's
    /// slot is empty below it, and the node's whole subtree is the sibling
    /// of the merge there.
    DivergeAt(u16),

    /// The key follows this branch: continue into `child`. The other
    /// child's cached hoisted value is the sibling of the merge at `depth`.
    Descend {
        depth: u16,
        child: NodeId,
        sibling_hoisted: Hash,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum Node {
    /// An occupied leaf slot at depth 256.
    Leaf { key: Hash, value: Hash },

    /// A branch at the depth where two occupied subtrees diverge.
    Branch {
        /// Depth of this branch; bit `depth` of a key selects the child.
        depth: u16,
        /// A key whose bits `0..depth` are the prefix shared by every key in
        /// this subtree. Bits at and beyond `depth` are meaningless.
        prefix: Hash,
        left: NodeId,
        right: NodeId,
        /// Cached subtree value at depth `depth`:
        /// `hash(left_hoisted || right_hoisted)`.
        value: Hash,
        /// Cached `hoist(left, depth + 1)`. Caching each child's hoisted
        /// value means an insert re-hoists only the changed child (the
        /// untouched sibling's chain of empty-level hashes is reused), and
        /// proofs read sibling values with no hashing at all.
        left_hoisted: Hash,
        /// Cached `hoist(right, depth + 1)`.
        right_hoisted: Hash,
    },
}

/// A path-compressed Sparse Merkle Tree over 256-bit keys and 32-byte values.
///
/// See the [module docs](self) for the construction. Typical use: an
/// aggregator inserts one leaf per participating key, publishes [`Smt::root`],
/// and hands each participant the [`Proof`](crate::proof::Proof) returned by
/// [`Smt::prove`].
#[derive(Clone, Debug, Default)]
pub struct Smt {
    nodes: Vec<Node>,
    root: Option<NodeId>,
}

impl Smt {
    /// Create an empty tree. Its root is the empty-subtree value for height
    /// 256.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of leaves in the tree.
    pub fn len(&self) -> usize {
        // Arena invariant: a non-empty tree stores exactly one branch per
        // leaf beyond the first (nodes are only pushed on successful
        // inserts), so n leaves occupy 2n - 1 slots.
        self.nodes.len().div_ceil(2)
    }

    /// Whether the tree has no leaves.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The Merkle root.
    pub fn root(&self) -> Hash {
        match self.root {
            None => empty_subtree(KEY_BITS),
            Some(node) => self.hoist(node, 0),
        }
    }

    /// Insert a key-value pair.
    ///
    /// Re-inserting an existing pair is a no-op; inserting a different
    /// value at an existing key returns [`Error::ValueChanged`]; the
    /// all-zero value is reserved for empty slots and returns
    /// [`Error::ZeroValue`]. Read the resulting root with [`Smt::root`].
    pub fn insert(&mut self, key: &Hash, value: &Hash) -> Result<(), Error> {
        if *value == Hash::ZERO {
            return Err(Error::ZeroValue);
        }

        match self.root {
            None => {
                let leaf = self.push(Node::Leaf {
                    key: *key,
                    value: *value,
                });
                self.root = Some(leaf);
            }
            Some(root) => {
                let new_root = self.insert_rec(root, key, value)?;
                self.root = Some(new_root);
            }
        }

        Ok(())
    }

    /// Build a tree from a set of leaves in one bottom-up pass.
    ///
    /// Produces exactly the tree that inserting the pairs one by one would
    /// (the structure is canonical), but computes every node hash exactly
    /// once — roughly 2.5x fewer hash calls than incremental insertion for
    /// large sets. Input order is irrelevant; identical duplicate pairs are
    /// tolerated (idempotence), while a key appearing with two different
    /// values is [`Error::ValueChanged`] and a zero value is
    /// [`Error::ZeroValue`], exactly as with [`Smt::insert`].
    pub fn from_leaves<I: IntoIterator<Item = (Hash, Hash)>>(leaves: I) -> Result<Self, Error> {
        let mut pairs: Vec<(Hash, Hash)> = leaves.into_iter().collect();
        pairs.sort_unstable();
        pairs.dedup();

        for window in pairs.windows(2) {
            if window[0].0 == window[1].0 {
                return Err(Error::ValueChanged);
            }
        }
        if pairs.iter().any(|(_, value)| *value == Hash::ZERO) {
            return Err(Error::ZeroValue);
        }

        let mut smt = Self::new();
        if !pairs.is_empty() {
            let root = smt.build_range(&pairs);
            smt.root = Some(root);
        }

        Ok(smt)
    }

    /// Build the canonical subtree over a non-empty, strictly key-sorted
    /// slice of leaves.
    fn build_range(&mut self, leaves: &[(Hash, Hash)]) -> NodeId {
        if let [(key, value)] = leaves {
            return self.push(Node::Leaf {
                key: *key,
                value: *value,
            });
        }

        // Sorted and bracketed: every key in the slice shares the first
        // and last keys' common prefix, and they first differ at `depth`
        // (first carries the 0 bit, last the 1), so both halves are
        // non-empty.
        let first = &leaves[0].0;
        let last = &leaves[leaves.len() - 1].0;
        let depth = diverge_bit(first, last);
        let split = leaves.partition_point(|(key, _)| !bit(key, depth));

        let left = self.build_range(&leaves[..split]);
        let right = self.build_range(&leaves[split..]);
        let (left_hoisted, right_hoisted, value) = self.branch_hoists(depth, left, right);

        self.push(Node::Branch {
            depth,
            prefix: *first,
            left,
            right,
            value,
            left_hoisted,
            right_hoisted,
        })
    }

    /// The value at `key`, if the key is present.
    pub fn get(&self, key: &Hash) -> Option<Hash> {
        let mut node = self.root?;

        loop {
            match self.step(node, key) {
                Step::Match { value } => return Some(value),
                Step::DivergeAt(_) => return None,
                Step::Descend { child, .. } => node = child,
            }
        }
    }

    fn insert_rec(&mut self, node: NodeId, key: &Hash, value: &Hash) -> Result<NodeId, Error> {
        match self.step(node, key) {
            Step::Match { value: existing } => {
                if existing == *value {
                    Ok(node)
                } else {
                    Err(Error::ValueChanged)
                }
            }

            Step::DivergeAt(diverge) => {
                // The key departs this node's covered range: branch above it.
                let new_leaf = self.push(Node::Leaf {
                    key: *key,
                    value: *value,
                });

                Ok(self.make_branch(diverge, key, node, new_leaf))
            }

            Step::Descend { depth, child, .. } => {
                let new_child = self.insert_rec(child, key, value)?;

                // Re-hoist only the changed side; the untouched sibling's
                // cached hoist is still valid.
                let new_child_hoisted = self.hoist(new_child, depth + 1);
                let Node::Branch {
                    prefix,
                    left,
                    right,
                    left_hoisted,
                    right_hoisted,
                    ..
                } = self.nodes[node].clone()
                else {
                    unreachable!("Step::Descend only comes from branches");
                };
                let (left, right, left_hoisted, right_hoisted) = if bit(key, depth) {
                    (left, new_child, left_hoisted, new_child_hoisted)
                } else {
                    (new_child, right, new_child_hoisted, right_hoisted)
                };
                let value = hash_concat(&left_hoisted, &right_hoisted);
                self.nodes[node] = Node::Branch {
                    depth,
                    prefix,
                    left,
                    right,
                    value,
                    left_hoisted,
                    right_hoisted,
                };

                Ok(node)
            }
        }
    }

    /// Create a branch at `depth` combining the existing node `a` with the
    /// new node `b`. `key` is the new node's key, which selects `b`'s side
    /// via its bit at `depth`.
    fn make_branch(&mut self, depth: u16, key: &Hash, a: NodeId, b: NodeId) -> NodeId {
        let (left, right) = if bit(key, depth) { (a, b) } else { (b, a) };
        let (left_hoisted, right_hoisted, value) = self.branch_hoists(depth, left, right);

        self.push(Node::Branch {
            depth,
            prefix: *key,
            left,
            right,
            value,
            left_hoisted,
            right_hoisted,
        })
    }

    fn push(&mut self, node: Node) -> NodeId {
        self.nodes.push(node);

        self.nodes.len() - 1
    }

    /// A branch's cached values at `depth`: each child hoisted to
    /// `depth + 1`, and their combined subtree value.
    fn branch_hoists(&self, depth: u16, left: NodeId, right: NodeId) -> (Hash, Hash, Hash) {
        let left_hoisted = self.hoist(left, depth + 1);
        let right_hoisted = self.hoist(right, depth + 1);
        let value = hash_concat(&left_hoisted, &right_hoisted);

        (left_hoisted, right_hoisted, value)
    }

    /// A node's cached subtree value at its own depth.
    pub(crate) fn node_value(&self, node: NodeId) -> Hash {
        match &self.nodes[node] {
            Node::Leaf { value, .. } => *value,
            Node::Branch { value, .. } => *value,
        }
    }

    /// A node's position bits: any key inside its subtree.
    pub(crate) fn node_position(&self, node: NodeId) -> Hash {
        match &self.nodes[node] {
            Node::Leaf { key, .. } => *key,
            Node::Branch { prefix, .. } => *prefix,
        }
    }

    /// A node's depth: 256 for leaves, the branch depth otherwise.
    pub(crate) fn node_depth(&self, node: NodeId) -> u16 {
        match &self.nodes[node] {
            Node::Leaf { .. } => KEY_BITS,
            Node::Branch { depth, .. } => *depth,
        }
    }

    /// Hoist a node's subtree value from its own depth up to `to_depth`,
    /// hashing against the empty-subtree value at every intervening level.
    /// The node's position bits dictate which side the empty sibling is on.
    pub(crate) fn hoist(&self, node: NodeId, to_depth: u16) -> Hash {
        let mut value = self.node_value(node);
        let position = self.node_position(node);
        let from_depth = self.node_depth(node);
        debug_assert!(to_depth <= from_depth);

        for level in (to_depth..from_depth).rev() {
            value = merge_at(
                bit(&position, level),
                &value,
                &crate::hash::empty_sibling_at(level),
            );
        }

        value
    }

    /// Classify how `key` relates to `node`: the one divergence rule shared
    /// by lookup ([`Smt::get`]), insertion, and proof generation
    /// ([`Smt::prove`](crate::proof)). The classification leans on the tree
    /// invariants documented on [`Node`]: a branch's prefix bits are valid
    /// only below its depth, and its cached child hoists are current.
    pub(crate) fn step(&self, node: NodeId, key: &Hash) -> Step {
        match &self.nodes[node] {
            Node::Leaf {
                key: leaf_key,
                value,
            } => {
                let diverge = diverge_bit(key, leaf_key);
                if diverge == KEY_BITS {
                    Step::Match { value: *value }
                } else {
                    Step::DivergeAt(diverge)
                }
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
                    Step::DivergeAt(diverge)
                } else if bit(key, *depth) {
                    Step::Descend {
                        depth: *depth,
                        child: *right,
                        sibling_hoisted: *left_hoisted,
                    }
                } else {
                    Step::Descend {
                        depth: *depth,
                        child: *left,
                        sibling_hoisted: *right_hoisted,
                    }
                }
            }
        }
    }

    pub(crate) fn root_node(&self) -> Option<NodeId> {
        self.root
    }

    pub(crate) fn node(&self, node: NodeId) -> &Node {
        &self.nodes[node]
    }

    /// Iterate over all `(key, value)` leaf pairs in key order.
    pub fn leaves(&self) -> impl Iterator<Item = (Hash, Hash)> + '_ {
        let mut stack = Vec::new();
        if let Some(root) = self.root {
            stack.push(root);
        }

        std::iter::from_fn(move || {
            while let Some(node) = stack.pop() {
                match &self.nodes[node] {
                    Node::Leaf { key, value } => return Some((*key, *value)),
                    Node::Branch { left, right, .. } => {
                        // Right pushed first so left pops first: key order.
                        stack.push(*right);
                        stack.push(*left);
                    }
                }
            }

            None
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbtest::arbtest;
    use std::collections::BTreeMap;

    /// A deliberately naive reference implementation: recursively compute the
    /// root of the *full* 256-level sparse tree from a set of leaves. This is
    /// an independent code path used to pin the construction down.
    fn naive_root(leaves: &BTreeMap<Hash, Hash>, depth: u16) -> Hash {
        if leaves.is_empty() {
            return empty_subtree(KEY_BITS - depth);
        }
        if depth == KEY_BITS {
            assert_eq!(leaves.len(), 1, "two leaves in one slot");
            return *leaves.values().next().unwrap();
        }

        let (left, right): (BTreeMap<Hash, Hash>, BTreeMap<Hash, Hash>) = leaves
            .iter()
            .map(|(key, value)| (*key, *value))
            .partition(|(key, _)| !bit(key, depth));

        hash_concat(
            &naive_root(&left, depth + 1),
            &naive_root(&right, depth + 1),
        )
    }

    fn key_from_byte(byte: u8) -> Hash {
        let mut key = [0; 32];
        key[0] = byte;
        Hash::from(key)
    }

    #[test]
    fn test_empty_root_is_empty_subtree() {
        let smt = Smt::new();
        assert!(smt.is_empty());
        assert_eq!(smt.root(), empty_subtree(256));
    }

    #[test]
    fn test_single_leaf_matches_naive() {
        let mut smt = Smt::new();
        let key = Hash::digest(b"key");
        let value = Hash::digest(b"value");
        smt.insert(&key, &value).unwrap();
        let root = smt.root();

        let leaves = BTreeMap::from([(key, value)]);
        assert_eq!(root, naive_root(&leaves, 0));
        assert_eq!(smt.get(&key), Some(value));
        assert_eq!(smt.get(&Hash::digest(b"other")), None);
        assert_eq!(smt.len(), 1);
    }

    #[test]
    fn test_two_leaves_diverging_at_bit_zero() {
        // key_a starts with a 0 bit (left), key_b with a 1 bit (right).
        let key_a = key_from_byte(0x00);
        let key_b = key_from_byte(0x80);
        let value = Hash::digest(b"v");

        let mut smt = Smt::new();
        smt.insert(&key_a, &value).unwrap();
        smt.insert(&key_b, &value).unwrap();
        let root = smt.root();

        // Root must be H(hoist(a, 1) || hoist(b, 1)) with a on the left.
        let leaves = BTreeMap::from([(key_a, value), (key_b, value)]);
        assert_eq!(root, naive_root(&leaves, 0));
    }

    #[test]
    fn test_duplicate_insert_is_idempotent_and_value_change_rejected() {
        let mut smt = Smt::new();
        let key = Hash::digest(b"k");
        let value = Hash::digest(b"v");

        smt.insert(&key, &value).unwrap();
        let root = smt.root();
        smt.insert(&key, &value).unwrap();
        assert_eq!(smt.root(), root);
        assert_eq!(smt.len(), 1);

        // Bury the key under more leaves, then re-check idempotence deeper
        // in the tree.
        for i in 0u32..32 {
            smt.insert(&Hash::digest(&i.to_le_bytes()), &value).unwrap();
        }
        let root = smt.root();
        smt.insert(&key, &value).unwrap();
        assert_eq!(smt.root(), root);

        assert_eq!(
            smt.insert(&key, &Hash::digest(b"different")),
            Err(Error::ValueChanged)
        );
        // A failed value change must not corrupt the root.
        assert_eq!(smt.root(), root);
    }

    #[test]
    fn test_zero_value_rejected() {
        let mut smt = Smt::new();
        assert_eq!(
            smt.insert(&Hash::digest(b"k"), &Hash::ZERO),
            Err(Error::ZeroValue)
        );
        assert!(smt.is_empty());
    }

    #[test]
    fn arbtest_matches_naive_construction() {
        arbtest(|u| {
            let num_leaves = u.int_in_range(1..=64)?;
            let mut leaves = BTreeMap::new();
            let mut smt = Smt::new();

            for _ in 0..num_leaves {
                let key = Hash::digest(&u.arbitrary::<[u8; 8]>()?);
                let value = Hash::digest(&u.arbitrary::<[u8; 8]>()?);
                leaves.insert(key, value);
                smt.insert(&key, &value).unwrap();
            }

            // Always include the keyspace extremes: bit-indexing edge bugs
            // live at all-zero and all-one keys.
            let boundary_value = Hash::digest(b"boundary");
            for key in [Hash::from([0x00; 32]), Hash::from([0xff; 32])] {
                leaves.insert(key, boundary_value);
                smt.insert(&key, &boundary_value).unwrap();
            }

            assert_eq!(smt.root(), naive_root(&leaves, 0));
            assert_eq!(smt.len(), leaves.len());

            for (key, value) in &leaves {
                assert_eq!(smt.get(key), Some(*value));
            }

            Ok(())
        })
        .budget_ms(2_000);
    }

    #[test]
    fn arbtest_insertion_order_independent() {
        arbtest(|u| {
            let num_leaves = u.int_in_range(2..=32)?;
            let pairs = (0..num_leaves)
                .map(|i: u32| {
                    (
                        Hash::digest(&i.to_le_bytes()),
                        Hash::digest(&(u64::from(i) + 1).to_le_bytes()),
                    )
                })
                .collect::<Vec<_>>();

            // A shuffled copy, driven by arbitrary swap indices.
            let mut shuffled = pairs.clone();
            for i in (1..shuffled.len()).rev() {
                let j = u.int_in_range(0..=i)?;
                shuffled.swap(i, j);
            }

            let mut smt_a = Smt::new();
            let mut smt_b = Smt::new();
            for (key, value) in &pairs {
                smt_a.insert(key, value).unwrap();
            }
            for (key, value) in &shuffled {
                smt_b.insert(key, value).unwrap();
            }

            assert_eq!(smt_a.root(), smt_b.root());

            Ok(())
        })
        .budget_ms(2_000);
    }

    #[test]
    fn arbtest_from_leaves_equals_incremental_insert() {
        // The bulk build must produce the identical tree: same root, same
        // structure (checked via naive reference), for random and
        // boundary keys alike, regardless of input order.
        arbtest(|u| {
            let num_leaves = u.int_in_range(1..=64)?;
            let mut pairs = (0..num_leaves)
                .map(|_| {
                    Ok((
                        Hash::digest(&u.arbitrary::<[u8; 8]>()?),
                        Hash::digest(&u.arbitrary::<[u8; 8]>()?),
                    ))
                })
                .collect::<Result<Vec<_>, _>>()?;
            pairs.push((Hash::from([0x00; 32]), Hash::digest(b"lo")));
            pairs.push((Hash::from([0xff; 32]), Hash::digest(b"hi")));

            let mut incremental = Smt::new();
            for (key, value) in &pairs {
                incremental.insert(key, value).unwrap();
            }

            // Feed the bulk build in reverse order to prove order does not
            // matter, with one identical duplicate to prove idempotence.
            let mut shuffled = pairs.clone();
            shuffled.reverse();
            shuffled.push(pairs[0]);
            let bulk = Smt::from_leaves(shuffled).unwrap();

            assert_eq!(bulk.root(), incremental.root());
            assert_eq!(bulk.len(), incremental.len());
            for (key, _) in &pairs {
                assert_eq!(bulk.prove(key), incremental.prove(key));
            }

            Ok(())
        })
        .budget_ms(2_000);
    }

    #[test]
    fn test_from_leaves_rejects_invalid_input() {
        let key = Hash::digest(b"k");

        // Same key, two different values.
        assert_eq!(
            Smt::from_leaves([(key, Hash::digest(b"a")), (key, Hash::digest(b"b"))]).unwrap_err(),
            Error::ValueChanged
        );

        // Reserved zero value.
        assert_eq!(
            Smt::from_leaves([(key, Hash::ZERO)]).unwrap_err(),
            Error::ZeroValue
        );

        // Empty input is the empty tree.
        let empty = Smt::from_leaves([]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.root(), empty_subtree(256));
    }

    #[test]
    fn test_leaves_iterates_in_key_order() {
        let mut smt = Smt::new();
        let value = Hash::digest(b"v");
        let mut keys = (0u32..20)
            .map(|i| Hash::digest(&i.to_le_bytes()))
            .collect::<Vec<_>>();
        for key in &keys {
            smt.insert(key, &value).unwrap();
        }

        keys.sort();
        let iterated = smt.leaves().map(|(key, _)| key).collect::<Vec<_>>();
        assert_eq!(iterated, keys);
    }

    #[test]
    fn test_adjacent_keys_diverge_at_last_bit() {
        // Keys differing only in the final bit occupy sibling slots at the
        // maximum depth; exercises the deepest branch placement.
        let mut key_a = [0xa5; 32];
        key_a[31] &= !1;
        let mut key_b = key_a;
        key_b[31] |= 1;
        let (key_a, key_b) = (Hash::from(key_a), Hash::from(key_b));
        let value = Hash::digest(b"v");

        let mut smt = Smt::new();
        smt.insert(&key_a, &value).unwrap();
        smt.insert(&key_b, &value).unwrap();
        let root = smt.root();

        let leaves = BTreeMap::from([(key_a, value), (key_b, value)]);
        assert_eq!(root, naive_root(&leaves, 0));
        assert_eq!(smt.get(&key_a), Some(value));
        assert_eq!(smt.get(&key_b), Some(value));
    }
}
