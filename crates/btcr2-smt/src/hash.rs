//! Hashing primitives: the [`struct@Hash`] value type, SHA-256 helpers, and the
//! empty-subtree ("hashed zero") cache.
//!
//! All hashing in this crate is SHA-256. Interior nodes are computed as
//! `SHA-256(left || right)` over the raw 64 bytes of the two child values —
//! there is no domain separation, length prefix, or other framing. Soundness
//! against value/level confusion comes from the fixed 256-merge verification
//! walk (see the crate-level documentation), not from input framing.

use onlyerror::Error;
use sha2::{Digest as _, Sha256};
use std::sync::LazyLock;

/// Errors constructing a [`struct@Hash`], [`Bitmap`](crate::bits::Bitmap),
/// or [`Nonce`](crate::strategy::Nonce) from raw bytes.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HashError {
    /// Expected exactly 32 bytes
    InvalidLength,
}

/// Implements the shared surface of the crate's 32-byte newtypes
/// ([`struct@Hash`], [`Bitmap`](crate::bits::Bitmap),
/// [`Nonce`](crate::strategy::Nonce)): raw-byte access, infallible and
/// validating conversions, hex `Debug`, and the base64url-without-padding
/// serde representation. The wire encoding is an open spec ambiguity
/// (normative text says base64url, the spec's examples use hex — crate-docs
/// divergence item 6); defining it once means a future change is a one-line
/// edit that cannot leave one type behind.
macro_rules! bytes32_newtype {
    ($ty:ident) => {
        impl $ty {
            /// The raw bytes.
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl From<[u8; 32]> for $ty {
            fn from(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }

        impl TryFrom<Vec<u8>> for $ty {
            type Error = $crate::hash::HashError;

            fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
                let bytes: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| $crate::hash::HashError::InvalidLength)?;

                Ok(Self(bytes))
            }
        }

        impl ::std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                write!(
                    f,
                    concat!(stringify!($ty), "({})"),
                    ::data_encoding::HEXLOWER.encode(&self.0)
                )
            }
        }

        impl ::serde::Serialize for $ty {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&::data_encoding::BASE64URL_NOPAD.encode(&self.0))
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $ty {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Self, D::Error> {
                let s = <String as ::serde::Deserialize>::deserialize(deserializer)?;
                let bytes = ::data_encoding::BASE64URL_NOPAD
                    .decode(s.as_bytes())
                    .map_err(::serde::de::Error::custom)?;

                Self::try_from(bytes).map_err(::serde::de::Error::custom)
            }
        }
    };
}
pub(crate) use bytes32_newtype;

/// A 32-byte value in the tree: a key, a leaf value, a node value, or a root.
///
/// Keys are leaf indexes (in did:btcr2, the SHA-256 hash of the DID string);
/// values are the 32-byte leaf payloads. Both are opaque to the tree.
///
/// Serializes as a base64url string without padding (RFC 4648 §5), following
/// the encoding `data-structures.md` mandates for SMT proof fields. Note the
/// spec's own examples use hexadecimal instead; this is one of the flagged
/// ambiguities (see crate docs).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash([u8; 32]);

bytes32_newtype!(Hash);

impl Hash {
    /// The all-zero value. This is the value of an empty leaf slot; it is not
    /// a valid leaf value (see [`Smt::insert`](crate::tree::Smt::insert)).
    pub const ZERO: Self = Self([0; 32]);

    /// SHA-256 of arbitrary bytes.
    pub fn digest(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }
}

impl TryFrom<&[u8]> for Hash {
    type Error = HashError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| HashError::InvalidLength)?;

        Ok(Self(bytes))
    }
}

/// `SHA-256(left || right)` over the raw 64 bytes.
pub fn hash_concat(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(left.0);
    hasher.update(right.0);

    Hash(hasher.finalize().into())
}

/// The number of key bits, and therefore the depth of every leaf slot.
pub(crate) const KEY_BITS: u16 = 256;

/// The value of an empty subtree of the given height.
///
/// - `empty_subtree(0)` is an empty leaf slot: [`Hash::ZERO`].
/// - `empty_subtree(h)` is `hash_concat(Z, Z)` where `Z = empty_subtree(h - 1)`.
/// - `empty_subtree(256)` is the root of an empty tree.
///
/// This is the `cachedZero` array from the did:btcr2 `algorithms.md` chapter,
/// with the indexing pinned down: the cache is indexed by subtree *height*,
/// and the empty value at leaf height is plain zero (the spec's pseudocode
/// starts the cache at `hash(0 || 0)`, which is off by one level; see the
/// crate docs).
pub(crate) fn empty_subtree(height: u16) -> Hash {
    static CACHE: LazyLock<[Hash; KEY_BITS as usize + 1]> = LazyLock::new(|| {
        let mut cache = [Hash::ZERO; KEY_BITS as usize + 1];
        for h in 1..cache.len() {
            cache[h] = hash_concat(&cache[h - 1], &cache[h - 1]);
        }

        cache
    });

    CACHE[usize::from(height)]
}

/// The empty-subtree value of the sibling at the merge at `depth`: the
/// sibling hangs at `depth + 1`, so its height is `256 - (depth + 1)`.
pub(crate) fn empty_sibling_at(depth: u16) -> Hash {
    empty_subtree(KEY_BITS - depth - 1)
}

/// One merge of the leaf-to-root walk: the candidate joins its sibling on
/// the side selected by the walked position's bit at this depth (`0` =
/// candidate on the left).
///
/// This is the agreement-critical step of the construction — prover-side
/// hoisting and verifier-side root recomputation both call it, so the
/// left/right convention and its pairing with [`empty_sibling_at`]'s height
/// rule are defined exactly once.
pub(crate) fn merge_at(position_bit: bool, candidate: &Hash, sibling: &Hash) -> Hash {
    if position_bit {
        hash_concat(sibling, candidate)
    } else {
        hash_concat(candidate, sibling)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn test_try_from_lengths() {
        assert_eq!(Hash::try_from(vec![0; 31]), Err(HashError::InvalidLength));
        assert_eq!(Hash::try_from(vec![0; 33]), Err(HashError::InvalidLength));
        assert_eq!(Hash::try_from(vec![0xa5; 32]), Ok(Hash::from([0xa5; 32])));
        assert_eq!(Hash::try_from([1; 32].as_slice()), Ok(Hash::from([1; 32])));
    }

    #[test]
    fn test_digest_known_vector() {
        // SHA-256 of the empty string.
        let expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(HEXLOWER.encode(Hash::digest(b"").as_bytes()), expected);
    }

    #[test]
    fn test_hash_concat_known_vector() {
        // SHA-256 of 64 zero bytes.
        let expected = "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b";
        let actual = hash_concat(&Hash::ZERO, &Hash::ZERO);
        assert_eq!(HEXLOWER.encode(actual.as_bytes()), expected);
    }

    #[test]
    fn test_empty_subtree_chain() {
        assert_eq!(empty_subtree(0), Hash::ZERO);
        assert_eq!(empty_subtree(1), hash_concat(&Hash::ZERO, &Hash::ZERO));
        assert_eq!(
            empty_subtree(256),
            hash_concat(&empty_subtree(255), &empty_subtree(255))
        );

        // All 257 cached values are distinct (a collision would break the
        // empty/non-empty distinction).
        let mut values = (0..=256).map(empty_subtree).collect::<Vec<_>>();
        values.sort();
        values.dedup();
        assert_eq!(values.len(), 257);
    }

    #[test]
    fn test_serde_base64url_round_trip() {
        let hash = Hash::digest(b"btcr2");
        let json = serde_json::to_string(&hash).unwrap();

        // Base64url alphabet, no padding.
        assert!(!json.contains('='));
        assert!(!json.contains('+'));
        assert!(!json.contains('/'));

        let round_trip: Hash = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, hash);

        // 32 bytes must decode to exactly 32 bytes; reject other lengths.
        assert!(serde_json::from_str::<Hash>("\"AAAA\"").is_err());
        // Reject non-base64url input.
        assert!(serde_json::from_str::<Hash>("\"not/base64url=\"").is_err());
    }
}
