//! The IPFS content identifier of content stored by its SHA-256
//! (did-btcr2/src/update-data-distribution.md:80-104): a CIDv1 with the raw
//! codec and a sha2-256 multihash, written as multibase base32.
//!
//! The resolver asks for content by SHA-256 hash; a caller that fetches it
//! from content-addressed storage builds the CID here. Pure computation:
//! nothing here reads or fetches anything.
#![warn(clippy::unwrap_used)]

use std::fmt;

use crate::identifier::Sha256Hash;

/// Length of the binary form of a [`Cid`], in bytes: the four prefix bytes and
/// the 32-byte digest.
pub const CID_LEN: usize = 36;

/// The four bytes in front of the digest
/// (did-btcr2/src/update-data-distribution.md:82-85):
/// - `0x01`, the CID version (CIDv1);
/// - `0x55`, the multicodec of raw binary content;
/// - `0x12`, the multihash code of sha2-256;
/// - `0x20`, the digest length (32 bytes).
const PREFIX: [u8; 4] = [0x01, 0x55, 0x12, 0x20];

/// The CIDv1 of raw content addressed by its SHA-256.
///
/// The inner hash is private: a `Cid` is minted only through
/// [`From<Sha256Hash>`] (infallible: every SHA-256 names exactly one such
/// CID) or [`TryFrom<Vec<u8>>`] (validating the binary form, for runtime byte
/// data). There is no `From<[u8; 36]>`, because the 36 bytes carry the
/// `01 55 12 20` prefix invariant that an arbitrary array may break.
///
/// The string form is [`Display`](fmt::Display); there are deliberately no hex
/// or base32 helpers on the type. Raw bytes leave it only through
/// [`Cid::to_bytes`], at the wire point of use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cid(Sha256Hash);

impl From<Sha256Hash> for Cid {
    fn from(hash: Sha256Hash) -> Self {
        Self(hash)
    }
}

impl Cid {
    /// The SHA-256 of the content this CID names.
    pub fn sha256(&self) -> Sha256Hash {
        self.0
    }

    /// The binary CIDv1: the prefix bytes, then the digest. Extract only at
    /// the wire point of use.
    pub fn to_bytes(&self) -> [u8; CID_LEN] {
        let mut bytes = [0u8; CID_LEN];
        let (prefix, digest) = bytes.split_at_mut(PREFIX.len());
        prefix.copy_from_slice(&PREFIX);
        digest.copy_from_slice(self.0.as_bytes());
        bytes
    }
}

/// The specification's string form: the binary CIDv1 in multibase
/// (did-btcr2/src/update-data-distribution.md:88-89), in the base32 of its
/// example (:103), that is the prefix `b` and RFC 4648 base32 in lowercase with
/// no padding.
impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&multibase::encode(
            multibase::Base::Base32Lower,
            self.to_bytes(),
        ))
    }
}

/// The binary CIDv1: the length is checked first, then each prefix byte in
/// order, so a refusal names the first thing that is wrong.
impl TryFrom<Vec<u8>> for Cid {
    type Error = CidError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        let bytes = <[u8; CID_LEN]>::try_from(bytes)
            .map_err(|bytes| CidError::Length { found: bytes.len() })?;
        let [version, codec, multihash, digest_length, digest @ ..] = bytes;
        let [want_version, want_codec, want_multihash, want_digest_length] = PREFIX;
        if version != want_version {
            return Err(CidError::Version { found: version });
        }
        if codec != want_codec {
            return Err(CidError::Codec { found: codec });
        }
        if multihash != want_multihash {
            return Err(CidError::Multihash { found: multihash });
        }
        if digest_length != want_digest_length {
            return Err(CidError::DigestLength {
                found: digest_length,
            });
        }
        Ok(Self(Sha256Hash::from(digest)))
    }
}

/// A byte string that is not the binary CIDv1 of content addressed by its
/// SHA-256.
///
/// Non-exhaustive: the CID forms this crate reads may grow, so a match outside
/// this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::cid::CidError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &CidError) -> u8 {
///     match value {
///         CidError::Length { .. } => 0,
///         CidError::Version { .. } => 1,
///         CidError::Codec { .. } => 2,
///         CidError::Multihash { .. } => 3,
///         CidError::DigestLength { .. } => 4,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::cid::CidError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &CidError) -> u8 {
///     match value {
///         CidError::Length { .. } => 0,
///         CidError::Version { .. } => 1,
///         CidError::Codec { .. } => 2,
///         CidError::Multihash { .. } => 3,
///         CidError::DigestLength { .. } => 4,
///         _ => 5,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, onlyerror::Error)]
pub enum CidError {
    /// The byte string is not [`CID_LEN`] bytes long.
    #[error("a binary CIDv1 is 36 bytes, found {found}")]
    Length {
        /// The length of the byte string.
        found: usize,
    },

    /// The first byte is not `0x01`, the CIDv1 version.
    #[error("the CID version byte is {found:#04x}, not 0x01 (CIDv1)")]
    Version {
        /// The byte found.
        found: u8,
    },

    /// The second byte is not `0x55`, the multicodec of raw binary content.
    #[error("the CID multicodec is {found:#04x}, not 0x55 (raw)")]
    Codec {
        /// The byte found.
        found: u8,
    },

    /// The third byte is not `0x12`, the multihash code of sha2-256.
    #[error("the CID multihash is {found:#04x}, not 0x12 (sha2-256)")]
    Multihash {
        /// The byte found.
        found: u8,
    },

    /// The fourth byte is not `0x20`, the length of a SHA-256 digest.
    #[error("the CID digest length is {found:#04x}, not 0x20 (32 bytes)")]
    DigestLength {
        /// The byte found.
        found: u8,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use sha2::Digest as _;

    fn sha256_of(bytes: &[u8]) -> Sha256Hash {
        Sha256Hash::from(<[u8; 32]>::from(sha2::Sha256::digest(bytes)))
    }

    /// A valid binary CID with byte `index` set to `value`.
    fn with_byte(index: usize, value: u8) -> Vec<u8> {
        let mut bytes = Cid::from(sha256_of(b"abc")).to_bytes().to_vec();
        bytes[index] = value;
        bytes
    }

    /// The specification's example (update-data-distribution.md:101-103):
    /// the CID of the three bytes `abc`, its hash computed from the input so
    /// the pins are tied to it, in its hash, binary and string forms.
    #[test]
    fn the_cid_of_abc_is_the_spec_example() {
        let hash = sha256_of(b"abc");
        assert_eq!(
            hex::encode(hash.as_bytes()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let cid = Cid::from(hash);
        assert_eq!(
            hex::encode(cid.to_bytes()),
            "01551220ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            cid.to_string(),
            "bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu"
        );
    }

    /// The binary form reads back as the same CID, naming the same hash.
    #[test]
    fn a_cid_round_trips_through_its_binary_form() {
        let hash = sha256_of(b"abc");
        let cid = Cid::from(hash);
        assert_eq!(Cid::try_from(cid.to_bytes().to_vec()), Ok(cid));
        assert_eq!(cid.sha256(), hash);
        let other = Cid::from(Sha256Hash::from([0x42; 32]));
        assert_eq!(Cid::try_from(other.to_bytes().to_vec()), Ok(other));
        assert_ne!(cid, other);
    }

    /// A byte string of any length but 36 is refused with the length it has.
    #[test]
    fn a_binary_cid_of_the_wrong_length_is_refused() {
        for found in [0, 35, 37] {
            let mut bytes = Cid::from(sha256_of(b"abc")).to_bytes().to_vec();
            bytes.resize(found, 0);
            assert_eq!(Cid::try_from(bytes), Err(CidError::Length { found }));
        }
    }

    /// Each prefix byte, wrong while the other three are right, is refused by
    /// the variant that names it, carrying the byte found.
    #[test]
    fn each_wrong_prefix_byte_is_refused_by_name() {
        let cases = [
            (0, 0x00, CidError::Version { found: 0x00 }),
            (1, 0x70, CidError::Codec { found: 0x70 }),
            (2, 0x13, CidError::Multihash { found: 0x13 }),
            (3, 0x40, CidError::DigestLength { found: 0x40 }),
        ];
        for (index, value, expected) in cases {
            assert_eq!(
                Cid::try_from(with_byte(index, value)),
                Err(expected),
                "byte {index}"
            );
        }
    }

    /// With more than one thing wrong, the refusal names the first in check
    /// order: the length before any prefix byte, and an earlier prefix byte
    /// before a later one.
    #[test]
    fn a_refusal_names_the_first_thing_that_is_wrong() {
        let mut two_wrong_bytes = with_byte(1, 0x70);
        two_wrong_bytes[2] = 0x13;
        assert_eq!(
            Cid::try_from(two_wrong_bytes),
            Err(CidError::Codec { found: 0x70 })
        );

        let mut wrong_length_and_version = with_byte(0, 0x00);
        wrong_length_and_version.pop();
        assert_eq!(
            Cid::try_from(wrong_length_and_version),
            Err(CidError::Length { found: 35 })
        );
    }

    /// Each refusal keeps its message as its `Display`.
    #[test]
    fn every_cid_error_keeps_its_message() {
        let cases = [
            (
                CidError::Length { found: 35 },
                "a binary CIDv1 is 36 bytes, found 35",
            ),
            (
                CidError::Version { found: 0 },
                "the CID version byte is 0x00, not 0x01 (CIDv1)",
            ),
            (
                CidError::Codec { found: 0x70 },
                "the CID multicodec is 0x70, not 0x55 (raw)",
            ),
            (
                CidError::Multihash { found: 0x13 },
                "the CID multihash is 0x13, not 0x12 (sha2-256)",
            ),
            (
                CidError::DigestLength { found: 0x40 },
                "the CID digest length is 0x40, not 0x20 (32 bytes)",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
