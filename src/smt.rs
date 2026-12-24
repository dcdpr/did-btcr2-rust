//! SMT Proofs: a DID's leaf in an SMT Beacon's Sparse Merkle Tree
//! (did-btcr2/src/data-structures.md:299-336), and their verification
//! (did-btcr2/src/algorithms.md:141-240).
//!
//! Parsing checks structure and base64url form only; the lengths of the
//! decoded bytes are checked by verification
//! (did-btcr2/src/algorithms.md:175-181).
#![warn(clippy::unwrap_used)]

use crate::identifier::{
    Did, SHA256_HASH_LEN, Sha256Hash, decode_base64url, is_only_non_zero_pad_bits,
};
use onlyerror::Error;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use std::sync::LazyLock;

/// Why a JSON value is not an SMT Proof. It carries no specification error
/// code of its own, and no malformed proof refuses the sidecar it is in: a
/// resolver checks the sidecar's contents where it uses them
/// (did-btcr2/src/data-structures.md:347).
///
/// A resolver finds a proof by the decoded bytes of its `id`
/// (did-btcr2/src/operations/resolve.md:80). It ignores one whose `id` has
/// non-zero pad bits (resolve.md:82). This crate's resolver also ignores a
/// proof whose `id` does not decode for any other reason, and a value that is
/// not an object, since there is nothing to find it by. A proof whose `id`
/// decodes and that has another fault is a proof under that `id` that does
/// not verify: `INVALID_SIGNAL_DATA`, with this error as the cause, when a
/// signal carries the root and no other proof under it verifies
/// (resolve.md:181), and no effect otherwise (resolve.md:64).
///
/// Non-exhaustive: new refusals may be added as the proof's data structure
/// is specified further, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::SmtProofError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &SmtProofError) -> u8 {
///     match value {
///         SmtProofError::NotAnObject => 0,
///         SmtProofError::MissingMember { .. } => 1,
///         SmtProofError::NotAString { .. } => 2,
///         SmtProofError::NotBase64url { .. } => 3,
///         SmtProofError::IdNonZeroPadBits => 4,
///         SmtProofError::HashesNotAnArray => 5,
///         SmtProofError::HashNotAString { .. } => 6,
///         SmtProofError::HashNotBase64url { .. } => 7,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::SmtProofError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &SmtProofError) -> u8 {
///     match value {
///         SmtProofError::NotAnObject => 0,
///         SmtProofError::MissingMember { .. } => 1,
///         SmtProofError::NotAString { .. } => 2,
///         SmtProofError::NotBase64url { .. } => 3,
///         SmtProofError::IdNonZeroPadBits => 4,
///         SmtProofError::HashesNotAnArray => 5,
///         SmtProofError::HashNotAString { .. } => 6,
///         SmtProofError::HashNotBase64url { .. } => 7,
///         _ => 8,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SmtProofError {
    /// The value is not a JSON object.
    #[error("the SMT Proof is not a JSON object")]
    NotAnObject,

    /// A required member (`id`, `collapsed` or `hashes`) is absent.
    #[error("the SMT Proof has no {name:?} member")]
    MissingMember {
        /// The member's name.
        name: String,
    },

    /// A member (`id`, `nonce`, `updateId` or `collapsed`) is present but its
    /// value is not a JSON string, `null` included.
    #[error("the SMT Proof's value for {name:?} is not a string")]
    NotAString {
        /// The member's name.
        name: String,
    },

    /// A member's value is not base64url without padding
    /// (did-btcr2/src/data-structures.md:14-15): it is padded or holds a
    /// symbol outside the URL-safe alphabet, or, in a member other than
    /// `id`, has non-zero pad bits.
    #[error("the SMT Proof's value for {name:?} is not base64url without padding")]
    NotBase64url {
        /// The member's name.
        name: String,
    },

    /// `id` is otherwise base64url without padding, but its pad bits are not
    /// zero (RFC 4648 §3.5). The specification makes a resolver ignore such
    /// a proof (did-btcr2/src/operations/resolve.md:82).
    #[error("the SMT Proof's id has non-zero pad bits")]
    IdNonZeroPadBits,

    /// The value of `hashes` is not a JSON array.
    #[error("the SMT Proof's value for \"hashes\" is not an array")]
    HashesNotAnArray,

    /// An entry of `hashes` is not a JSON string.
    #[error("the SMT Proof's hashes entry {index} is not a string")]
    HashNotAString {
        /// The entry's position in `hashes`, from 0.
        index: usize,
    },

    /// An entry of `hashes` is not base64url without padding: it is padded,
    /// holds a symbol outside the URL-safe alphabet, or has non-zero pad
    /// bits.
    #[error("the SMT Proof's hashes entry {index} is not base64url without padding")]
    HashNotBase64url {
        /// The entry's position in `hashes`, from 0.
        index: usize,
    },
}

/// Why an SMT Proof does not verify for a DID: one variant per condition of
/// did-btcr2/src/algorithms.md:175-181 that makes the algorithm's result
/// `false`, and one for a computed root that is not the proof's `id`. It
/// carries no specification error code of its own: the specification makes
/// a resolver raise `INVALID_SIGNAL_DATA` for a proof that does not verify
/// (did-btcr2/src/operations/resolve.md:181). This crate's resolver does so,
/// with this error as the cause.
///
/// Non-exhaustive: new conditions may be added as the algorithm is specified
/// further, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::SmtVerifyError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &SmtVerifyError) -> u8 {
///     match value {
///         SmtVerifyError::UpdateIdLength { .. } => 0,
///         SmtVerifyError::CollapsedLength { .. } => 1,
///         SmtVerifyError::HashLength { .. } => 2,
///         SmtVerifyError::Count { .. } => 3,
///         SmtVerifyError::UncollapsedCachedZero { .. } => 4,
///         SmtVerifyError::RootMismatch => 5,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::SmtVerifyError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &SmtVerifyError) -> u8 {
///     match value {
///         SmtVerifyError::UpdateIdLength { .. } => 0,
///         SmtVerifyError::CollapsedLength { .. } => 1,
///         SmtVerifyError::HashLength { .. } => 2,
///         SmtVerifyError::Count { .. } => 3,
///         SmtVerifyError::UncollapsedCachedZero { .. } => 4,
///         SmtVerifyError::RootMismatch => 5,
///         _ => 6,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SmtVerifyError {
    /// The proof has an `updateId`, and it does not decode to 32 bytes
    /// (did-btcr2/src/algorithms.md:177).
    #[error("the SMT Proof's updateId decodes to {len} bytes, not 32")]
    UpdateIdLength {
        /// The decoded length of `updateId`.
        len: usize,
    },

    /// `collapsed` does not decode to 32 bytes
    /// (did-btcr2/src/algorithms.md:178).
    #[error("the SMT Proof's collapsed decodes to {len} bytes, not 32")]
    CollapsedLength {
        /// The decoded length of `collapsed`.
        len: usize,
    },

    /// An entry of `hashes` does not decode to 32 bytes
    /// (did-btcr2/src/algorithms.md:179).
    #[error("the SMT Proof's hashes entry {index} decodes to {len} bytes, not 32")]
    HashLength {
        /// The entry's position in `hashes`, from 0.
        index: usize,
        /// The entry's decoded length.
        len: usize,
    },

    /// The entries of `hashes` and the `1` bits of `collapsed` do not number
    /// 256 together (did-btcr2/src/algorithms.md:180).
    #[error(
        "the SMT Proof has {hashes} hashes entries and {collapsed} collapsed levels, not 256 in total"
    )]
    Count {
        /// The number of entries of `hashes`.
        hashes: usize,
        /// The number of `1` bits of `collapsed`.
        collapsed: usize,
    },

    /// A `0` bit of `collapsed` selects an entry of `hashes` equal to the
    /// cached zero of its level: an empty subtree left uncollapsed
    /// (did-btcr2/src/algorithms.md:181).
    #[error("the SMT Proof's hashes entry {index} is the cached zero of level {level}")]
    UncollapsedCachedZero {
        /// The level, from 0 at the leaf to 255 below the root.
        level: usize,
        /// The entry's position in `hashes`, from 0.
        index: usize,
    },

    /// The root computed from the leaf and its siblings is not the proof's
    /// `id` (did-btcr2/src/algorithms.md:240); an `id` that is not 32 bytes
    /// is never equal to it.
    #[error("the SMT Proof's computed root is not its id")]
    RootMismatch,
}

/// Why an SMT Proof under a signal's root announces nothing for the resolved
/// DID: it is malformed, or it does not verify. The resolver reports either
/// the same way, with the inner error as the cause
/// (did-btcr2/src/operations/resolve.md:181).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SmtCandidateFailure {
    /// The proof's `id` decodes and another member is malformed.
    Malformed(SmtProofError),
    /// The proof parses and does not verify for the DID.
    Unverified(SmtVerifyError),
}

/// An SMT Proof, as did-btcr2/src/data-structures.md:299-336 defines it.
///
/// It keeps the JSON it was parsed from, unknown members included, so it
/// re-serializes verbatim. Each field holds the bytes its base64url text
/// decodes to, of any length: a wrong length is a verification outcome, not
/// a parse refusal (did-btcr2/src/algorithms.md:175-181).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtProof {
    json: Value,
    id: Vec<u8>,
    nonce: Option<Vec<u8>>,
    update_id: Option<Vec<u8>>,
    collapsed: Vec<u8>,
    hashes: Vec<Vec<u8>>,
}

impl SmtProof {
    /// Parse an SMT Proof from a JSON value.
    ///
    /// The value must be an object with string members `id` and `collapsed`,
    /// optional string members `nonce` and `updateId`, and an array of
    /// strings `hashes`; every one of these strings must be base64url
    /// without padding, by the same rules as every hash this crate reads.
    /// Members are checked in this order: not an object first, then `id`,
    /// then `nonce`, `updateId`, `collapsed` and `hashes` in that order, so
    /// of several faults the first in that order is reported; an `id` whose
    /// only fault is non-zero pad bits is reported as
    /// [`SmtProofError::IdNonZeroPadBits`] whatever the other members hold
    /// (did-btcr2/src/operations/resolve.md:82).
    ///
    /// A decoded length is not checked here: that is verification's
    /// (did-btcr2/src/algorithms.md:175-181), and `nonce` may decode to any
    /// length, empty included (did-btcr2/src/algorithms.md:145). Unknown
    /// members are kept. No size bound applies: the caller bounds the
    /// sidecar text the proof came from (`crate::limits`).
    pub fn from_json_value(value: Value) -> Result<Self, SmtProofError> {
        let id = decoded_id(&value)?;
        let object = value.as_object().ok_or(SmtProofError::NotAnObject)?;
        let nonce = match optional_text(object, "nonce")? {
            Some(text) => Some(decode_member("nonce", text)?),
            None => None,
        };
        let update_id = match optional_text(object, "updateId")? {
            Some(text) => Some(decode_member("updateId", text)?),
            None => None,
        };
        let collapsed_text = required_text(object, "collapsed")?;
        let collapsed = decode_member("collapsed", collapsed_text)?;
        let entries = object
            .get("hashes")
            .ok_or_else(|| SmtProofError::MissingMember {
                name: "hashes".to_owned(),
            })?
            .as_array()
            .ok_or(SmtProofError::HashesNotAnArray)?;
        let mut hashes = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let text = entry
                .as_str()
                .ok_or(SmtProofError::HashNotAString { index })?;
            hashes.push(
                decode_base64url(text).map_err(|_| SmtProofError::HashNotBase64url { index })?,
            );
        }
        Ok(Self {
            json: value,
            id,
            nonce,
            update_id,
            collapsed,
            hashes,
        })
    }

    /// The decoded bytes of `id`: the hash of the tree's root.
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    /// The decoded bytes of `nonce`, or `None` when the proof has none.
    pub fn nonce(&self) -> Option<&[u8]> {
        self.nonce.as_deref()
    }

    /// The decoded bytes of `updateId`, or `None` when the proof has none.
    pub fn update_id(&self) -> Option<&[u8]> {
        self.update_id.as_deref()
    }

    /// The decoded bytes of `collapsed`: the bitmap of the levels whose
    /// sibling is an empty subtree.
    pub fn collapsed(&self) -> &[u8] {
        &self.collapsed
    }

    /// The decoded bytes of each entry of `hashes`, in order: the sibling
    /// hashes of the non-empty subtrees on the path from the leaf to the
    /// root.
    pub fn hashes(&self) -> &[Vec<u8>] {
        &self.hashes
    }

    /// Verify that this proof proves `did`'s leaf under the root `id`, by SMT
    /// Proof Verification (did-btcr2/src/algorithms.md:141-240).
    ///
    /// `Ok` is the algorithm's `true`, carrying what the proof announces for
    /// `did`: its decoded `updateId` as the update hash, or `None` for a
    /// proof without one (did-btcr2/src/operations/resolve.md:181). The
    /// length check on `updateId` is the conversion to [`Sha256Hash`], so a
    /// verified proof's update hash needs no second check.
    ///
    /// `Err` is the algorithm's `false`, naming the first failed condition in
    /// this order: the length of `updateId`, of `collapsed`, of each `hashes`
    /// entry, the count of `hashes` entries plus `1` bits of `collapsed`, a
    /// `0` bit selecting an entry equal to that level's cached zero, and last
    /// the computed root against `id`. An `id` that is not 32 bytes fails as
    /// [`SmtVerifyError::RootMismatch`], since the computed root is 32 bytes.
    ///
    /// The leaf index `hash(did)` is SHA-256 over the UTF-8 bytes of
    /// [`Did::encode`]. At most 256 node hashes are computed, plus the leaf
    /// value: the count check runs before the walk, so a proof of any size
    /// costs no more.
    pub fn verify(&self, did: &Did) -> Result<Option<Sha256Hash>, SmtVerifyError> {
        let update_hash = match self.update_id.as_deref() {
            None => None,
            Some(update_id) => match <[u8; SHA256_HASH_LEN]>::try_from(update_id) {
                Ok(bytes) => Some(Sha256Hash::from(bytes)),
                Err(_) => {
                    return Err(SmtVerifyError::UpdateIdLength {
                        len: update_id.len(),
                    });
                }
            },
        };
        if self.collapsed.len() != SHA256_HASH_LEN {
            return Err(SmtVerifyError::CollapsedLength {
                len: self.collapsed.len(),
            });
        }
        for (index, entry) in self.hashes.iter().enumerate() {
            if entry.len() != SHA256_HASH_LEN {
                return Err(SmtVerifyError::HashLength {
                    index,
                    len: entry.len(),
                });
            }
        }
        let collapsed_ones: usize = self
            .collapsed
            .iter()
            .map(|byte| byte.count_ones() as usize)
            .sum();
        if self.hashes.len() + collapsed_ones != LEVELS {
            return Err(SmtVerifyError::Count {
                hashes: self.hashes.len(),
                collapsed: collapsed_ones,
            });
        }
        // The specification checks this inside the walk
        // (did-btcr2/src/algorithms.md:229). The walk has no other exit, so
        // checking the `0`-bit levels first rejects the same proofs and keeps
        // the walk free of checks.
        let mut entries = self.hashes.iter().enumerate();
        for level in 0..LEVELS {
            if bit_at(&self.collapsed, LEVELS - 1 - level) {
                continue;
            }
            let Some((index, entry)) = entries.next() else {
                break;
            };
            if entry.as_slice() == cached_zero(level).as_slice() {
                return Err(SmtVerifyError::UncollapsedCachedZero { level, index });
            }
        }
        let leaf = leaf_value(self.nonce.as_deref(), self.update_id.as_deref());
        let Some(root) = walk(&leaf, &leaf_index(did), &self.collapsed, &self.hashes) else {
            // Unreachable: the count check above leaves an entry for every
            // `0` bit. This restates the count check, so it reports the same
            // variant.
            return Err(SmtVerifyError::Count {
                hashes: self.hashes.len(),
                collapsed: collapsed_ones,
            });
        };
        if root.as_slice() != self.id.as_slice() {
            return Err(SmtVerifyError::RootMismatch);
        }
        Ok(update_hash)
    }
}

/// The JSON the proof was parsed from.
impl AsRef<Value> for SmtProof {
    fn as_ref(&self) -> &Value {
        &self.json
    }
}

/// The decoded bytes of an SMT Proof's `id`, by which a resolver finds the
/// proof (did-btcr2/src/operations/resolve.md:80), whatever its other members
/// hold. An error means the proof cannot be found: `value` is not an object,
/// or its `id` is absent, not a string or not base64url without padding.
pub(crate) fn decoded_id(value: &Value) -> Result<Vec<u8>, SmtProofError> {
    let object = value.as_object().ok_or(SmtProofError::NotAnObject)?;
    let id_text = required_text(object, "id")?;
    let id = decode_base64url(id_text).map_err(|e| {
        if is_only_non_zero_pad_bits(&e) {
            SmtProofError::IdNonZeroPadBits
        } else {
            SmtProofError::NotBase64url {
                name: "id".to_owned(),
            }
        }
    })?;
    Ok(id)
}

/// A required string member: absent is `MissingMember`, present but not a
/// string is `NotAString`.
fn required_text<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a str, SmtProofError> {
    match optional_text(object, name)? {
        Some(text) => Ok(text),
        None => Err(SmtProofError::MissingMember {
            name: name.to_owned(),
        }),
    }
}

/// An optional string member: absent is `None`, present but not a string
/// (`null` included) is `NotAString`.
fn optional_text<'a>(
    object: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, SmtProofError> {
    match object.get(name) {
        None => Ok(None),
        Some(member) => member
            .as_str()
            .map(Some)
            .ok_or_else(|| SmtProofError::NotAString {
                name: name.to_owned(),
            }),
    }
}

/// A member's base64url text decoded; any fault is `NotBase64url`.
fn decode_member(name: &str, text: &str) -> Result<Vec<u8>, SmtProofError> {
    decode_base64url(text).map_err(|_| SmtProofError::NotBase64url {
        name: name.to_owned(),
    })
}

/// The number of levels below the root: one bit of the leaf index per level.
pub(crate) const LEVELS: usize = 256;
/// `0` of did-btcr2/src/algorithms.md:145: 32 zero bytes (a value, not a length).
const ZERO: [u8; SHA256_HASH_LEN] = [0; SHA256_HASH_LEN];

/// `hash()` of did-btcr2/src/algorithms.md:145: SHA-256 over a byte sequence
/// of any length.
pub(crate) fn hash(bytes: &[u8]) -> [u8; SHA256_HASH_LEN] {
    Sha256::digest(bytes).into()
}

/// `hash(left + right)` of did-btcr2/src/algorithms.md:145: SHA-256 over the
/// two values concatenated. The specification concatenates two 32-byte
/// values; slices of any length hash as they are.
pub(crate) fn concat_hash(left: &[u8], right: &[u8]) -> [u8; SHA256_HASH_LEN] {
    Sha256::new()
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// The hashed-zero cache of did-btcr2/src/algorithms.md:149 (pseudocode
/// :155-161): entry `n` is the value of an empty subtree of height `n`,
/// `cachedZero[0] = hash(0 + 0)` and `cachedZero[n] = hash(cachedZero[n-1] +
/// cachedZero[n-1])`. Computed once, on first use.
static CACHED_ZERO: LazyLock<[[u8; SHA256_HASH_LEN]; LEVELS]> = LazyLock::new(|| {
    let mut cache = [ZERO; LEVELS];
    let mut zero = concat_hash(&ZERO, &ZERO);
    for slot in &mut cache {
        *slot = zero;
        zero = concat_hash(&zero, &zero);
    }
    cache
});

/// `cachedZero[level]` of did-btcr2/src/algorithms.md:149: the value of an
/// empty subtree of height `level`, `0` being an empty leaf. Callers pass
/// `level < LEVELS` only (a loop bound); a larger level panics.
pub(crate) fn cached_zero(level: usize) -> &'static [u8; SHA256_HASH_LEN] {
    &CACHED_ZERO[level]
}

/// `bitAt(i)` of did-btcr2/src/algorithms.md:147: bits count from left to
/// right, `bitAt(0)` the most significant bit of the first byte. A bit past
/// the end of `value` reads as `0`, so this never panics.
pub(crate) fn bit_at(value: &[u8], i: usize) -> bool {
    value
        .get(i / 8)
        .is_some_and(|byte| (byte >> (7 - i % 8)) & 1 == 1)
}

/// Sets `bitAt(i)` of `value` to `bit`: the writer for the bit [`bit_at`]
/// reads, used by the test tree to build `collapsed`. A bit past the end of
/// `value` is left alone.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn put_bit(value: &mut [u8], i: usize, bit: bool) {
    if let Some(byte) = value.get_mut(i / 8) {
        let mask = 0x80 >> (i % 8);
        if bit {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

/// The leaf index of `did`, `hash(did)` of did-btcr2/src/algorithms.md:145
/// and :190: SHA-256 over the UTF-8 bytes of the DID string.
pub(crate) fn leaf_index(did: &Did) -> [u8; SHA256_HASH_LEN] {
    hash(did.encode().as_bytes())
}

/// The leaf value the optional `nonce` and `updateId` select
/// (did-btcr2/src/algorithms.md:185-188).
pub(crate) fn leaf_value(nonce: Option<&[u8]>, update_id: Option<&[u8]>) -> Vec<u8> {
    match (nonce, update_id) {
        (Some(nonce), Some(update_id)) => concat_hash(&hash(nonce), update_id).to_vec(),
        (Some(nonce), None) => hash(&hash(nonce)).to_vec(),
        (None, Some(update_id)) => update_id.to_vec(),
        (None, None) => cached_zero(0).to_vec(),
    }
}

/// The root a walk from `leaf` at `index` computes
/// (did-btcr2/src/algorithms.md:190-192, pseudocode :220-238): from the leaf
/// level (`bitAt(255)`) to the root level (`bitAt(0)`), a `1` bit of
/// `collapsed` takes that level's cached zero as the sibling and a `0` bit
/// the next entry of `hashes`; a `0` bit of `index` puts the candidate on the
/// left.
///
/// No length, count or cached-zero check: [`SmtProof::verify`] runs them
/// first. `None` when `hashes` runs out. Slices of any length hash as they
/// are, so a caller can walk malformed parts.
pub(crate) fn walk(
    leaf: &[u8],
    index: &[u8; SHA256_HASH_LEN],
    collapsed: &[u8],
    hashes: &[Vec<u8>],
) -> Option<[u8; SHA256_HASH_LEN]> {
    let mut entries = hashes.iter();
    let mut candidate = [0u8; SHA256_HASH_LEN];
    for n in 0..LEVELS {
        let i = LEVELS - 1 - n;
        let sibling: &[u8] = if bit_at(collapsed, i) {
            cached_zero(n)
        } else {
            entries.next()?
        };
        let current: &[u8] = if n == 0 { leaf } else { &candidate };
        candidate = if bit_at(index, i) {
            concat_hash(sibling, current)
        } else {
            concat_hash(current, sibling)
        };
    }
    Some(candidate)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::aggregate::CasAnnouncement;
    use crate::identifier::{DidComponents, DidVersion, IdType, Network};
    use crate::key::{KeyPair, SecretKey};
    use crate::test_support::smt::{Injection, Tree, external_did};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    // Copies of did-btcr2's example data; provenance in
    // fixtures/spec-examples/README.md.
    const SPEC_EXAMPLE_WITH_UPDATE: &str =
        include_str!("../fixtures/spec-examples/sidecar-smt-proof.json");
    const SPEC_EXAMPLE_EMPTY: &str =
        include_str!("../fixtures/spec-examples/sidecar-smt-proof-empty.json");
    const SPEC_EXAMPLE_CAS_ANNOUNCEMENT: &str =
        include_str!("../fixtures/spec-examples/cas-announcement.json");

    /// The DID both example proofs prove (did-btcr2/bin/gen-examples.ts:185).
    const SPEC_EXAMPLE_DID: &str =
        "did:btcr2:x1qhm2yjspwgyeq7k8980n2twxmezmd0pzyd4qpwm7h7c23wgr6u3rj3gm8cg";

    // The seeds of the generator of the example proofs, copied verbatim from
    // did-btcr2/bin/gen-examples.ts:59-60 (the cohort members' secret keys)
    // and :64-69 (the SMT nonces).
    const COHORT_A_KEY_SEED: &str = "did:btcr2 example corpus / cohort member A";
    const COHORT_B_KEY_SEED: &str = "did:btcr2 example corpus / cohort member B";
    const NONCE_SEED_PRIMARY: &str = "did:btcr2 example corpus / SMT nonce / controller";
    const NONCE_SEED_COHORT_A: &str = "did:btcr2 example corpus / SMT nonce / cohort member A";
    const NONCE_SEED_COHORT_B: &str = "did:btcr2 example corpus / SMT nonce / cohort member B";
    const NONCE_SEED_COHORT_B_SIGNAL_B: &str =
        "did:btcr2 example corpus / SMT nonce / cohort member B / signal B";

    /// A cohort member of did-btcr2/bin/gen-examples.ts: its secret key is
    /// `sha256(seed)` (:86-88), and its DID the `k1` mutinynet identifier of
    /// its public key (:43, :348-353).
    fn example_cohort_did(seed: &str) -> Did {
        let secret_key = SecretKey::try_from(hash(seed.as_bytes()))
            .expect("the hash of a seed is a valid secret key");
        let public_key = KeyPair::from_secret_key(secret_key).public_key;
        Did::try_from(
            DidComponents::new(
                DidVersion::One,
                Network::Mutinynet,
                IdType::from(public_key),
            )
            .expect("a mutinynet key identifier is valid"),
        )
        .expect("a mutinynet key identifier encodes")
    }

    /// The text of `bytes`, base64url without padding.
    fn text(bytes: &[u8]) -> Value {
        URL_SAFE_NO_PAD.encode(bytes).into()
    }

    /// The text of 32 zero bytes: well-formed for every member.
    fn good() -> String {
        URL_SAFE_NO_PAD.encode([0u8; 32])
    }

    fn name(text: &str) -> String {
        text.to_owned()
    }

    /// Every fault of every member is its own variant, naming the member or
    /// the `hashes` index.
    #[test]
    fn every_smt_proof_parse_fault_is_its_own_variant() {
        let good = good();
        let padded = format!("{good}=");
        assert_eq!(padded.len(), 44);
        let pad_bits = format!("{}B", "A".repeat(42));
        assert_eq!(pad_bits.len(), 43);
        let plus = "+".repeat(43);
        let bang = "!".to_owned();
        // Malformed and also with non-zero pad bits: a symbol outside the
        // alphabet, and padding.
        let bad_symbol_and_pad_bits = format!("!{}B", "A".repeat(41));
        assert_eq!(bad_symbol_and_pad_bits.len(), 43);
        let padding_and_pad_bits = format!("{}B=", "A".repeat(42));
        assert_eq!(padding_and_pad_bits.len(), 44);

        let not_base64url = |n: &str| SmtProofError::NotBase64url { name: name(n) };
        let not_a_string = |n: &str| SmtProofError::NotAString { name: name(n) };
        let missing = |n: &str| SmtProofError::MissingMember { name: name(n) };

        let mut cases = vec![
            (json!([]), SmtProofError::NotAnObject),
            (json!("x"), SmtProofError::NotAnObject),
            // id
            (json!({"collapsed": good, "hashes": []}), missing("id")),
            (
                json!({"id": 5, "collapsed": good, "hashes": []}),
                not_a_string("id"),
            ),
            (
                json!({"id": null, "collapsed": good, "hashes": []}),
                not_a_string("id"),
            ),
            (
                json!({"id": pad_bits, "collapsed": good, "hashes": []}),
                SmtProofError::IdNonZeroPadBits,
            ),
            (
                json!({"id": padded, "collapsed": good, "hashes": []}),
                not_base64url("id"),
            ),
            (
                json!({"id": plus, "collapsed": good, "hashes": []}),
                not_base64url("id"),
            ),
            (
                json!({"id": bang, "collapsed": good, "hashes": []}),
                not_base64url("id"),
            ),
            (
                json!({"id": bad_symbol_and_pad_bits, "collapsed": good, "hashes": []}),
                not_base64url("id"),
            ),
            (
                json!({"id": padding_and_pad_bits, "collapsed": good, "hashes": []}),
                not_base64url("id"),
            ),
            // collapsed and hashes: absent or of the wrong type
            (json!({"id": good, "hashes": []}), missing("collapsed")),
            (
                json!({"id": good, "collapsed": 1, "hashes": []}),
                not_a_string("collapsed"),
            ),
            (json!({"id": good, "collapsed": good}), missing("hashes")),
            (
                json!({"id": good, "collapsed": good, "hashes": "x"}),
                SmtProofError::HashesNotAnArray,
            ),
            (
                json!({"id": good, "collapsed": good, "hashes": [good, 7]}),
                SmtProofError::HashNotAString { index: 1 },
            ),
            // nonce and updateId: present but not a string
            (
                json!({"id": good, "nonce": null, "collapsed": good, "hashes": []}),
                not_a_string("nonce"),
            ),
            (
                json!({"id": good, "updateId": null, "collapsed": good, "hashes": []}),
                not_a_string("updateId"),
            ),
            (
                json!({"id": good, "nonce": 1, "collapsed": good, "hashes": []}),
                not_a_string("nonce"),
            ),
        ];
        // The base64url faults in every member other than `id`: non-zero pad
        // bits are malformed there.
        for bad in [&pad_bits, &padded, &plus, &bang] {
            for member in ["nonce", "updateId", "collapsed"] {
                let mut value = json!({"id": good, "collapsed": good, "hashes": []});
                value[member] = json!(bad);
                cases.push((value, not_base64url(member)));
            }
            cases.push((
                json!({"id": good, "collapsed": good, "hashes": [good, bad]}),
                SmtProofError::HashNotBase64url { index: 1 },
            ));
        }
        for (value, expected) in cases {
            assert_eq!(
                SmtProof::from_json_value(value.clone()),
                Err(expected),
                "{value}"
            );
        }
    }

    /// An `id` whose only fault is its pad bits is reported as such whatever
    /// the other members hold (did-btcr2/src/operations/resolve.md:82).
    #[test]
    fn a_pad_bit_id_is_reported_whatever_the_other_members_hold() {
        let good = good();
        let pad_bits = format!("{}B", "A".repeat(42));
        for value in [
            json!({"id": pad_bits, "collapsed": good, "hashes": [1]}),
            json!({"id": pad_bits, "collapsed": good, "hashes": "x"}),
            json!({"id": pad_bits, "hashes": []}),
            json!({"id": pad_bits, "nonce": null, "collapsed": good, "hashes": []}),
        ] {
            assert_eq!(
                SmtProof::from_json_value(value.clone()),
                Err(SmtProofError::IdNonZeroPadBits),
                "{value}"
            );
        }
    }

    /// The proof keeps the JSON it was parsed from, unknown members included,
    /// and serializes back to the same text.
    #[test]
    fn a_proof_keeps_its_json_and_its_unknown_members() {
        let good = good();
        let value = json!({
            "id": good,
            "collapsed": good,
            "hashes": [],
            "extra": {"k": [1]},
        });
        let proof = SmtProof::from_json_value(value.clone()).unwrap();
        assert_eq!(proof.as_ref(), &value);
        assert_eq!(
            serde_json::to_string(proof.as_ref()).unwrap(),
            serde_json::to_string(&value).unwrap()
        );
    }

    /// `nonce` and `updateId` may be absent, and `nonce` may decode to any
    /// length, empty included (did-btcr2/src/algorithms.md:145).
    #[test]
    fn nonce_and_update_id_are_optional_and_nonce_may_be_empty() {
        let good = good();
        let absent =
            SmtProof::from_json_value(json!({"id": good, "collapsed": good, "hashes": []}))
                .unwrap();
        assert_eq!(absent.nonce(), None);
        assert_eq!(absent.update_id(), None);

        let empty = SmtProof::from_json_value(
            json!({"id": good, "nonce": "", "collapsed": good, "hashes": []}),
        )
        .unwrap();
        assert_eq!(empty.nonce(), Some(&[][..]));
        assert_eq!(empty.update_id(), None);

        let long = URL_SAFE_NO_PAD.encode([9u8; 64]);
        let long = SmtProof::from_json_value(
            json!({"id": good, "nonce": long, "updateId": good, "collapsed": good, "hashes": []}),
        )
        .unwrap();
        assert_eq!(long.nonce(), Some(&[9u8; 64][..]));
        assert_eq!(long.update_id(), Some(&[0u8; 32][..]));
    }

    /// A wrong length is a verification outcome
    /// (did-btcr2/src/algorithms.md:175-181), so parse accepts it and keeps
    /// the decoded bytes.
    #[test]
    fn decoded_lengths_are_not_checked_at_parse() {
        let id = URL_SAFE_NO_PAD.encode([1u8; 31]);
        let update_id = URL_SAFE_NO_PAD.encode([2u8; 31]);
        let collapsed = URL_SAFE_NO_PAD.encode([3u8; 33]);
        let entry = URL_SAFE_NO_PAD.encode([4u8; 1]);
        let proof = SmtProof::from_json_value(json!({
            "id": id,
            "updateId": update_id,
            "collapsed": collapsed,
            "hashes": [entry],
        }))
        .unwrap();
        assert_eq!(proof.id(), &[1u8; 31][..]);
        assert_eq!(proof.update_id(), Some(&[2u8; 31][..]));
        assert_eq!(proof.collapsed(), &[3u8; 33][..]);
        assert_eq!(proof.hashes(), &[vec![4u8]][..]);

        let no_hashes = SmtProof::from_json_value(json!({
            "id": id,
            "collapsed": collapsed,
            "hashes": [],
        }))
        .unwrap();
        assert!(no_hashes.hashes().is_empty());
    }

    /// The example CAS Announcement names an update hash for the DID the
    /// example proofs prove.
    #[test]
    fn the_spec_example_cas_announcement_carries_the_example_did() {
        let value: Value = serde_json::from_str(SPEC_EXAMPLE_CAS_ANNOUNCEMENT)
            .expect("a vendored specification vector is valid JSON");
        let announcement = crate::aggregate::CasAnnouncement::from_json_value(value)
            .expect("the example CAS Announcement parses");
        assert_eq!(announcement.as_ref().as_object().unwrap().len(), 3);
        let update_hash = announcement
            .update_hash(&SPEC_EXAMPLE_DID.parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            update_hash.as_bytes().to_vec(),
            URL_SAFE_NO_PAD
                .decode("ixOEbDwnBN2Dsdt_KmKgGZr-eG2kxmoDwNd6lZB0rM8")
                .unwrap()
        );
    }

    /// Both example proofs parse, each member to the bytes its text decodes
    /// to: 32-byte hashes, and a `collapsed` with the two root-most levels
    /// uncollapsed, matching the two `hashes` entries.
    ///
    /// Every base64url member is decoded to its raw bytes before it is hashed
    /// or measured (did-btcr2/src/algorithms.md:147): each accessor returns
    /// exactly the independent decoding of its member's text.
    #[test]
    fn the_spec_example_proofs_parse_to_their_decoded_bytes() {
        let decoded = |value: &Value| URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
        let mut collapsed = vec![0x3f];
        collapsed.extend([0xff; 31]);
        for (text, has_update) in [
            (SPEC_EXAMPLE_WITH_UPDATE, true),
            (SPEC_EXAMPLE_EMPTY, false),
        ] {
            let value: Value =
                serde_json::from_str(text).expect("a vendored specification vector is valid JSON");
            let proof = SmtProof::from_json_value(value.clone()).unwrap();
            if has_update {
                assert_eq!(proof.nonce().map(<[u8]>::len), Some(32));
                assert_eq!(proof.update_id().map(<[u8]>::len), Some(32));
            } else {
                assert_eq!(proof.nonce(), None);
                assert_eq!(proof.update_id(), None);
            }
            assert_eq!(proof.id().len(), 32);
            assert_eq!(proof.collapsed(), &collapsed[..]);
            assert_eq!(proof.hashes().len(), 2);
            for entry in proof.hashes() {
                assert_eq!(entry.len(), 32);
            }
            assert_eq!(
                proof.id(),
                &URL_SAFE_NO_PAD
                    .decode(value["id"].as_str().unwrap())
                    .unwrap()[..]
            );
            if has_update {
                assert_eq!(proof.nonce(), Some(&decoded(&value["nonce"])[..]));
                assert_eq!(proof.update_id(), Some(&decoded(&value["updateId"])[..]));
            } else {
                assert!(value.get("nonce").is_none());
                assert!(value.get("updateId").is_none());
            }
            assert_eq!(proof.collapsed(), &decoded(&value["collapsed"])[..]);
            let texts = value["hashes"].as_array().unwrap();
            assert_eq!(texts.len(), proof.hashes().len());
            for (k, text) in texts.iter().enumerate() {
                assert_eq!(proof.hashes()[k], decoded(text), "hashes[{k}]");
            }
            assert_eq!(proof.as_ref(), &value);
        }
    }

    /// The cached zero of level 0 is `hash(0 + 0)`, SHA-256 of 64 zero bytes,
    /// and each next level hashes two copies of the one below
    /// (did-btcr2/src/algorithms.md:149).
    #[test]
    fn the_cached_zero_of_level_0_is_the_hash_of_64_zero_bytes() {
        assert_eq!(
            hex::encode(cached_zero(0)),
            "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"
        );
        assert_eq!(cached_zero(0), &hash(&[0u8; 64]));
        assert_eq!(cached_zero(1), &concat_hash(cached_zero(0), cached_zero(0)));
        assert_eq!(
            cached_zero(255),
            &concat_hash(cached_zero(254), cached_zero(254))
        );
    }

    /// `bitAt(0)` is the most significant bit of the first byte and
    /// `bitAt(255)` the least significant bit of the last
    /// (did-btcr2/src/algorithms.md:147); `put_bit` writes the bit `bit_at`
    /// reads.
    #[test]
    fn bit_at_counts_from_the_most_significant_bit_of_the_first_byte() {
        let mut first = [0u8; 32];
        first[0] = 0x80;
        assert!(bit_at(&first, 0));
        assert!(!bit_at(&first, 1));
        let mut seventh = [0u8; 32];
        seventh[0] = 0x01;
        assert!(bit_at(&seventh, 7));
        assert!(!bit_at(&seventh, 0));
        let mut last = [0u8; 32];
        last[31] = 0x01;
        assert!(bit_at(&last, 255));
        assert!(!bit_at(&last, 254));
        assert!(!bit_at(&[], 3));

        for i in [0, 7, 8, 254, 255] {
            let mut value = [0u8; 32];
            put_bit(&mut value, i, true);
            let mut expected = [0u8; 32];
            expected[i / 8] = 0x80 >> (i % 8);
            assert_eq!(value, expected, "bit {i}");
            assert!(bit_at(&value, i), "bit {i}");
            put_bit(&mut value, i, false);
            assert_eq!(value, [0u8; 32], "bit {i}");
            assert!(!bit_at(&value, i), "bit {i}");
        }
    }

    /// The example proof with `nonce` and `updateId` verifies for the
    /// example DID.
    #[test]
    fn the_spec_example_proof_with_nonce_and_update_id_verifies() {
        let proof =
            SmtProof::from_json_value(serde_json::from_str(SPEC_EXAMPLE_WITH_UPDATE).unwrap())
                .unwrap();
        assert!(proof.nonce().is_some());
        let example: Value = serde_json::from_str(SPEC_EXAMPLE_WITH_UPDATE).unwrap();
        let update_id: [u8; 32] = URL_SAFE_NO_PAD
            .decode(example["updateId"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            proof.verify(&SPEC_EXAMPLE_DID.parse().unwrap()),
            Ok(Some(Sha256Hash::from(update_id)))
        );
    }

    /// The example proof with neither `nonce` nor `updateId` (an empty leaf)
    /// verifies for the example DID.
    #[test]
    fn the_spec_example_proof_without_nonce_or_update_id_verifies() {
        let proof =
            SmtProof::from_json_value(serde_json::from_str(SPEC_EXAMPLE_EMPTY).unwrap()).unwrap();
        assert_eq!(proof.nonce(), None);
        assert_eq!(proof.update_id(), None);
        assert_eq!(proof.verify(&SPEC_EXAMPLE_DID.parse().unwrap()), Ok(None));
    }

    /// Each verification failure keeps its message as its `Display`.
    #[test]
    fn every_smt_verify_error_keeps_its_message() {
        let cases = [
            (
                SmtVerifyError::UpdateIdLength { len: 31 },
                "the SMT Proof's updateId decodes to 31 bytes, not 32",
            ),
            (
                SmtVerifyError::CollapsedLength { len: 33 },
                "the SMT Proof's collapsed decodes to 33 bytes, not 32",
            ),
            (
                SmtVerifyError::HashLength { index: 1, len: 33 },
                "the SMT Proof's hashes entry 1 decodes to 33 bytes, not 32",
            ),
            (
                SmtVerifyError::Count {
                    hashes: 2,
                    collapsed: 255,
                },
                "the SMT Proof has 2 hashes entries and 255 collapsed levels, not 256 in total",
            ),
            (
                SmtVerifyError::UncollapsedCachedZero { level: 3, index: 0 },
                "the SMT Proof's hashes entry 0 is the cached zero of level 3",
            ),
            (
                SmtVerifyError::RootMismatch,
                "the SMT Proof's computed root is not its id",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }

    /// Each refusal keeps its message as its `Display`.
    #[test]
    fn every_smt_proof_error_keeps_its_message() {
        let cases = [
            (
                SmtProofError::NotAnObject,
                "the SMT Proof is not a JSON object",
            ),
            (
                SmtProofError::MissingMember { name: name("id") },
                "the SMT Proof has no \"id\" member",
            ),
            (
                SmtProofError::NotAString {
                    name: name("nonce"),
                },
                "the SMT Proof's value for \"nonce\" is not a string",
            ),
            (
                SmtProofError::NotBase64url {
                    name: name("updateId"),
                },
                "the SMT Proof's value for \"updateId\" is not base64url without padding",
            ),
            (
                SmtProofError::IdNonZeroPadBits,
                "the SMT Proof's id has non-zero pad bits",
            ),
            (
                SmtProofError::HashesNotAnArray,
                "the SMT Proof's value for \"hashes\" is not an array",
            ),
            (
                SmtProofError::HashNotAString { index: 3 },
                "the SMT Proof's hashes entry 3 is not a string",
            ),
            (
                SmtProofError::HashNotBase64url { index: 4 },
                "the SMT Proof's hashes entry 4 is not base64url without padding",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        // A name holding a control character stays on one line.
        assert_eq!(
            SmtProofError::NotAString {
                name: "a\nb".into()
            }
            .to_string(),
            "the SMT Proof's value for \"a\\nb\" is not a string"
        );
    }

    /// An `updateId` that is not 32 bytes fails verification
    /// (did-btcr2/src/algorithms.md:177), in a leaf with a `nonce`.
    #[test]
    fn an_update_id_that_is_not_32_bytes_fails_verification() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[1; 32]), Some(&[2; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);

        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::UpdateIdLength(31)))
                .unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::UpdateIdLength { len: 31 })
        );
        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::UpdateIdLength(33)))
                .unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::UpdateIdLength { len: 33 })
        );
        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::UpdateIdLength(0)))
                .unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::UpdateIdLength { len: 0 })
        );
    }

    /// An `updateId` that is not 32 bytes fails verification in a leaf
    /// without a `nonce`, whose value is the `updateId` itself
    /// (did-btcr2/src/algorithms.md:177, :187).
    #[test]
    fn an_update_id_only_leaf_whose_update_id_is_not_32_bytes_fails_verification() {
        let did = external_did(3);
        let mut tree = Tree::new();
        tree.insert(&did, None, Some(&[4; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);

        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::UpdateIdLength(31)))
                .unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::UpdateIdLength { len: 31 })
        );
    }

    /// A `collapsed` that is not 32 bytes fails verification
    /// (did-btcr2/src/algorithms.md:178).
    #[test]
    fn a_collapsed_that_is_not_32_bytes_fails_verification() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[1; 32]), Some(&[2; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);

        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::LongCollapsed)).unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::CollapsedLength { len: 33 })
        );
        // Short: `bit_at` reads a missing byte as `0`, so this cannot panic.
        let mut value = tree.proof(&did);
        let collapsed = SmtProof::from_json_value(value.clone())
            .unwrap()
            .collapsed()
            .to_vec();
        value["collapsed"] = text(&collapsed[..31]);
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::CollapsedLength { len: 31 })
        );
    }

    /// A `hashes` entry that is not 32 bytes fails verification
    /// (did-btcr2/src/algorithms.md:179).
    #[test]
    fn a_hashes_entry_that_is_not_32_bytes_fails_verification() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[1; 32]), Some(&[2; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);
        let honest = SmtProof::from_json_value(tree.proof(&did)).unwrap();
        assert_eq!(honest.hashes().len(), 1);

        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::LongSibling)).unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::HashLength { index: 0, len: 33 })
        );
        let mut value = tree.proof(&did);
        value["hashes"][0] = text(&honest.hashes()[0][..31]);
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::HashLength { index: 0, len: 31 })
        );
    }

    /// `hashes` entries and `1` bits of `collapsed` that do not number 256
    /// together fail verification (did-btcr2/src/algorithms.md:180).
    #[test]
    fn hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[1; 32]), Some(&[2; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);
        let honest = SmtProof::from_json_value(tree.proof(&did)).unwrap();
        assert_eq!(honest.hashes().len(), 1);
        assert_eq!(
            (0..LEVELS)
                .filter(|&i| bit_at(honest.collapsed(), i))
                .count(),
            255
        );
        assert!(bit_at(honest.collapsed(), 255), "level 0 is collapsed");

        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::ExtraHash)).unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::Count {
                hashes: 2,
                collapsed: 255
            })
        );
        let mut value = tree.proof(&did);
        value["hashes"] = json!([]);
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::Count {
                hashes: 0,
                collapsed: 255
            })
        );
    }

    /// A `0` bit of `collapsed` selecting an entry equal to that level's
    /// cached zero fails verification (did-btcr2/src/algorithms.md:181).
    #[test]
    fn an_uncollapsed_cached_zero_fails_verification() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[1; 32]), Some(&[2; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);
        let honest = SmtProof::from_json_value(tree.proof(&did)).unwrap();
        assert_eq!(honest.hashes().len(), 1);
        assert!(bit_at(honest.collapsed(), 255), "level 0 is collapsed");

        let proof =
            SmtProof::from_json_value(tree.injected_proof(&did, Injection::UncollapsedCachedZero))
                .unwrap();
        assert_eq!(
            proof.verify(&did),
            Err(SmtVerifyError::UncollapsedCachedZero { level: 0, index: 0 })
        );
    }

    /// A computed root that is not the proof's `id` fails verification
    /// (did-btcr2/src/algorithms.md:240), an `id` that is not 32 bytes
    /// included, and so does a valid proof checked for another DID.
    #[test]
    fn a_computed_root_that_is_not_the_id_fails_verification() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[1; 32]), Some(&[2; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);
        let mut root = tree.root();
        assert_eq!(
            SmtProof::from_json_value(tree.proof(&did))
                .unwrap()
                .verify(&did),
            Ok(Some(Sha256Hash::from([2; 32])))
        );

        root[31] ^= 0x01;
        let mut value = tree.proof(&did);
        value["id"] = text(&root);
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(proof.verify(&did), Err(SmtVerifyError::RootMismatch));
        let mut value = tree.proof(&did);
        value["id"] = text(&tree.root()[..31]);
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(proof.verify(&did), Err(SmtVerifyError::RootMismatch));
        let proof =
            SmtProof::from_json_value(serde_json::from_str(SPEC_EXAMPLE_WITH_UPDATE).unwrap())
                .unwrap();
        assert_eq!(
            proof.verify(&external_did(1)),
            Err(SmtVerifyError::RootMismatch)
        );
    }

    /// The members of an SMT Proof are decoded to their raw bytes before any
    /// hashing (did-btcr2/src/algorithms.md:147,
    /// did-btcr2/src/appendix/optimized-smt.md:132). A leaf built over the
    /// base64url text of its nonce, under a proof whose `nonce` is that text,
    /// does not verify: the verifier hashes the decoded nonce. The nonce's
    /// decoded length is free (did-btcr2/src/algorithms.md:145), so only this
    /// member can show it by a proof that verifies when the text is kept.
    #[test]
    fn a_proof_built_over_the_nonce_text_bytes_fails_verification() {
        let nonce = [0x0a; 32];
        let nonce_text = URL_SAFE_NO_PAD.encode(nonce);
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(nonce_text.as_bytes()), Some(&[2; 32]));
        tree.insert(&external_did(2), Some(&[3; 32]), None);

        let mut value = tree.proof(&did);
        value["nonce"] = json!(nonce_text);
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(proof.verify(&did), Err(SmtVerifyError::RootMismatch));
        assert_eq!(proof.nonce(), Some(&nonce[..]));

        let control = SmtProof::from_json_value(tree.proof(&did)).unwrap();
        assert_eq!(control.nonce(), Some(nonce_text.as_bytes()));
        assert_eq!(
            control.verify(&did),
            Ok(Some(Sha256Hash::from([2; 32]))),
            "the proof whose nonce is the leaf's own nonce bytes verifies"
        );
    }

    /// An empty `nonce` and an empty `hashes` array are well-formed, and a
    /// lone leaf's proof with both verifies.
    #[test]
    fn an_empty_nonce_and_an_empty_hashes_array_verify() {
        let did = external_did(1);
        let mut tree = Tree::new();
        tree.insert(&did, Some(&[]), Some(&[2; 32]));
        let value = tree.proof(&did);
        assert_eq!(value["nonce"], json!(""));
        assert_eq!(value["hashes"], json!([]));
        let proof = SmtProof::from_json_value(value).unwrap();
        assert_eq!(proof.nonce(), Some(&[][..]));
        assert_eq!(proof.verify(&did), Ok(Some(Sha256Hash::from([2; 32]))));
    }

    /// A verified proof announces its decoded `updateId` as the update hash,
    /// and a proof without `updateId` announces none, in a leaf with a
    /// `nonce` and in one without (did-btcr2/src/operations/resolve.md:181,
    /// did-btcr2/src/algorithms.md:185-188).
    #[test]
    fn a_verified_proof_announces_its_decoded_update_id_or_none() {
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
        let announced = [
            Some(Sha256Hash::from([0x02; 32])),
            None,
            Some(Sha256Hash::from([0x04; 32])),
            None,
        ];
        for ((did, _, _), expected) in arms.iter().zip(announced) {
            let proof = SmtProof::from_json_value(tree.proof(did)).unwrap();
            assert_eq!(proof.verify(did), Ok(expected), "{}", did.encode());
        }
    }

    /// The trees of the two example signals of did-btcr2/bin/gen-examples.ts
    /// (:427-446), rebuilt from the generator's seeds, have the example
    /// proofs' `id`s as their roots and the example proofs as the primary
    /// DID's proofs. Their leaves cover all four leaf values
    /// (did-btcr2/src/algorithms.md:185-188), each against the
    /// specification's own proofs.
    #[test]
    fn the_spec_example_trees_rebuild_to_their_proof_ids() {
        let example_a: Value = serde_json::from_str(SPEC_EXAMPLE_WITH_UPDATE).unwrap();
        let example_b: Value = serde_json::from_str(SPEC_EXAMPLE_EMPTY).unwrap();
        let primary: Did = SPEC_EXAMPLE_DID.parse().unwrap();
        let cohort_a = example_cohort_did(COHORT_A_KEY_SEED);
        let cohort_b = example_cohort_did(COHORT_B_KEY_SEED);

        assert_eq!(
            cohort_a.encode(),
            "did:btcr2:k1q5p27vtztzx8sc4aqgkhfpu45wq28kkgh8cz7lsxf4qf3hmfylj2zfgq08ltl"
        );
        assert_eq!(
            cohort_b.encode(),
            "did:btcr2:k1q5p45r553eyay795wdf6h6ymkmal4e6cncuhvmg86u5n2wmxwrhx0tqckly4m"
        );

        let nonce_primary = hash(NONCE_SEED_PRIMARY.as_bytes());
        let nonce_cohort_a = hash(NONCE_SEED_COHORT_A.as_bytes());
        let nonce_cohort_b = hash(NONCE_SEED_COHORT_B.as_bytes());
        let nonce_cohort_b_signal_b = hash(NONCE_SEED_COHORT_B_SIGNAL_B.as_bytes());
        assert_eq!(
            URL_SAFE_NO_PAD.encode(nonce_primary),
            example_a["nonce"].as_str().unwrap()
        );

        let update_4 = URL_SAFE_NO_PAD
            .decode(example_a["updateId"].as_str().unwrap())
            .unwrap();
        let cohort_a_update = *CasAnnouncement::from_json_value(
            serde_json::from_str(SPEC_EXAMPLE_CAS_ANNOUNCEMENT).unwrap(),
        )
        .unwrap()
        .update_hash(&cohort_a)
        .expect("cohort member A's entry is an update hash")
        .expect("cohort member A's DID is a key of the example CAS Announcement")
        .as_bytes();

        let mut signal_a = Tree::new();
        signal_a.insert(
            &primary,
            Some(nonce_primary.as_slice()),
            Some(update_4.as_slice()),
        );
        signal_a.insert(&cohort_a, Some(nonce_cohort_a.as_slice()), None);
        signal_a.insert(&cohort_b, Some(nonce_cohort_b.as_slice()), None);
        // The primary DID is not in signal B's tree: its leaf is empty.
        let mut signal_b = Tree::new();
        signal_b.insert(&cohort_a, None, Some(cohort_a_update.as_slice()));
        signal_b.insert(&cohort_b, Some(nonce_cohort_b_signal_b.as_slice()), None);

        assert_eq!(
            URL_SAFE_NO_PAD.encode(signal_a.root()),
            example_a["id"].as_str().unwrap()
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(signal_b.root()),
            example_b["id"].as_str().unwrap()
        );

        assert_eq!(signal_a.proof(&primary), example_a);
        assert_eq!(signal_b.proof(&primary), example_b);

        for (tree, did) in [
            (&signal_a, &primary),
            (&signal_a, &cohort_a),
            (&signal_a, &cohort_b),
            (&signal_b, &primary),
            (&signal_b, &cohort_a),
            (&signal_b, &cohort_b),
        ] {
            let proof = SmtProof::from_json_value(tree.proof(did)).unwrap();
            let announced = proof
                .update_id()
                .map(|bytes| Sha256Hash::try_from(bytes.to_vec()).unwrap());
            assert_eq!(proof.verify(did), Ok(announced), "{}", did.encode());
        }
    }
}
