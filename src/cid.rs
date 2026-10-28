//! The IPFS content identifier of content stored by its SHA-256
//! (did-btcr2/src/update-data-distribution.md:80-104): a CIDv1 with the raw
//! codec and a sha2-256 multihash, written as multibase base32.
//!
//! The resolver asks for content by SHA-256 hash; a caller that fetches it
//! from content-addressed storage builds the CID here. Pure computation:
//! nothing here reads or fetches anything.
#![warn(clippy::unwrap_used)]

use std::fmt;
use std::str::FromStr;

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

/// The specification's string form read back: `b` and lowercase RFC 4648
/// base32 without padding of a binary CIDv1.
///
/// Only the canonical text parses, the one [`Display`](fmt::Display) writes,
/// so one CID has one text and a store keyed by it one file name. The
/// multibase base32 decoder also accepts uppercase, so the decoded bytes are
/// encoded again and compared with the input; any other text for the same
/// bytes is refused as [`CidParseError::Base32`]. That comparison comes before
/// the bytes are read as a binary CIDv1, so a text that is not canonical is
/// [`CidParseError::Base32`] whatever it decodes to, and
/// [`CidParseError::Binary`] is left for canonical text of the wrong bytes.
impl FromStr for Cid {
    type Err = CidParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut chars = text.chars();
        match chars.next() {
            None => return Err(CidParseError::Empty),
            Some('b') => {}
            Some(found) => return Err(CidParseError::Prefix { found }),
        }
        let base = multibase::Base::Base32Lower;
        let bytes = base
            .decode(chars.as_str())
            .map_err(|_| CidParseError::Base32)?;
        // `encode` writes the `b` prefix too, so this is the whole canonical
        // text of the decoded bytes; for a valid CID it is what `Display`
        // writes.
        if multibase::encode(base, &bytes) != text {
            return Err(CidParseError::Base32);
        }
        Self::try_from(bytes).map_err(CidParseError::Binary)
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

/// A text that is not the canonical string form of a [`Cid`]: `b` and
/// lowercase RFC 4648 base32 without padding of a binary CIDv1.
///
/// Non-exhaustive: the CID forms this crate reads may grow, so a match outside
/// this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::cid::CidParseError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &CidParseError) -> u8 {
///     match value {
///         CidParseError::Empty => 0,
///         CidParseError::Prefix { .. } => 1,
///         CidParseError::Base32 => 2,
///         CidParseError::Binary(_) => 3,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::cid::CidParseError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &CidParseError) -> u8 {
///     match value {
///         CidParseError::Empty => 0,
///         CidParseError::Prefix { .. } => 1,
///         CidParseError::Base32 => 2,
///         CidParseError::Binary(_) => 3,
///         _ => 4,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, onlyerror::Error)]
pub enum CidParseError {
    /// The text is empty.
    #[error("a CID text is empty")]
    Empty,

    /// The text does not start with `b`, the multibase prefix of lowercase
    /// base32 without padding.
    #[error("a CID text starts with `{found}`, not `b`, the multibase base32 prefix")]
    Prefix {
        /// The first character of the text.
        found: char,
    },

    /// The text after the prefix is not lowercase RFC 4648 base32 without
    /// padding, or is not the canonical text of the bytes it decodes to
    /// (uppercase letters, a non-zero trailing bit). Checked before the bytes
    /// are read as a binary CIDv1, so it is the refusal of any non-canonical
    /// text, whatever the bytes are.
    #[error("a CID text is not lowercase base32 without padding in its canonical form")]
    Base32,

    /// The text is the canonical base32 of bytes that are not a binary CIDv1
    /// of content addressed by its SHA-256.
    #[error("a CID text decodes to bytes that are not a binary CIDv1")]
    Binary(#[source] CidError),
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

    /// The specification's example text parses to the CID of `abc`.
    #[test]
    fn the_spec_example_text_parses_to_the_cid_of_abc() {
        assert_eq!(
            "bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu".parse::<Cid>(),
            Ok(Cid::from(sha256_of(b"abc")))
        );
    }

    /// The text `Display` writes parses back to the same CID.
    #[test]
    fn a_cid_round_trips_through_its_text() {
        for hash in [
            sha256_of(b"abc"),
            sha256_of(b""),
            Sha256Hash::from([0xff; 32]),
        ] {
            let cid = Cid::from(hash);
            assert_eq!(cid.to_string().parse::<Cid>(), Ok(cid), "{cid}");
        }
    }

    /// An empty text, and a text with any first character but `b`, are
    /// refused before decoding.
    #[test]
    fn a_text_without_the_base32_prefix_is_refused_by_name() {
        let body = "afkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu";
        assert_eq!("".parse::<Cid>(), Err(CidParseError::Empty));
        for found in ['B', 'z', 'f'] {
            assert_eq!(
                format!("{found}{body}").parse::<Cid>(),
                Err(CidParseError::Prefix { found }),
                "{found}"
            );
        }
    }

    /// Text that is not the canonical lowercase base32, though it may decode
    /// to the same bytes, is refused: one CID has one text.
    #[test]
    fn a_non_canonical_base32_text_is_refused() {
        let example = "bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu";
        let body = &example[1..];
        let cases = [
            ("upper-cased body", format!("b{}", body.to_uppercase())),
            ("one upper-cased letter", format!("bA{}", &body[1..])),
            ("padding", format!("{example}====")),
            ("digit 1", format!("{}1", &example[..example.len() - 1])),
            ("digit 8", format!("{}8", &example[..example.len() - 1])),
            ("inner `=`", format!("bafk=eif2{}", &body[8..])),
            // `v` is `u` with the lowest bit set: one of the two bits past
            // the 288 the 36 bytes need.
            (
                "non-zero trailing bit",
                format!("{}v", &example[..example.len() - 1]),
            ),
        ];
        for (name, text) in cases {
            assert_eq!(text.parse::<Cid>(), Err(CidParseError::Base32), "{name}");
        }
    }

    /// Text that is canonical base32 of bytes that are not a binary CIDv1 is
    /// refused with the binary refusal as the cause.
    #[test]
    fn a_text_of_bytes_that_are_not_a_binary_cid_is_refused() {
        let text_of = |bytes: &[u8]| multibase::encode(multibase::Base::Base32Lower, bytes);
        let valid = Cid::from(sha256_of(b"abc")).to_bytes();
        let cases = [
            (
                "b".to_string(),
                CidParseError::Binary(CidError::Length { found: 0 }),
            ),
            (
                text_of(&valid[..35]),
                CidParseError::Binary(CidError::Length { found: 35 }),
            ),
            (
                text_of(&[valid.as_slice(), &[0]].concat()),
                CidParseError::Binary(CidError::Length { found: 37 }),
            ),
            (
                text_of(&with_byte(0, 0x00)),
                CidParseError::Binary(CidError::Version { found: 0x00 }),
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(text.parse::<Cid>(), Err(expected), "{text}");
        }
    }

    /// Text that is not canonical is refused as `Base32` even when the bytes
    /// it decodes to are not a binary CIDv1 either: the canonical form is
    /// checked first, so `Binary` names only canonical text of the wrong
    /// bytes.
    #[test]
    fn a_non_canonical_text_of_bytes_that_are_not_a_binary_cid_is_a_base32_refusal() {
        let text_of = |bytes: &[u8]| multibase::encode(multibase::Base::Base32Lower, bytes);
        let valid = Cid::from(sha256_of(b"abc")).to_bytes();
        let short = text_of(&valid[..35]);
        let long = text_of(&[valid.as_slice(), &[0]].concat());
        let wrong_version = text_of(&with_byte(0, 0x00));
        for (name, canonical) in [
            ("35 bytes", &short),
            ("37 bytes", &long),
            ("version 0", &wrong_version),
        ] {
            assert!(
                matches!(canonical.parse::<Cid>(), Err(CidParseError::Binary(_))),
                "{name}: its canonical text is a binary refusal"
            );
            let upper = format!("b{}", canonical[1..].to_uppercase());
            assert_eq!(
                upper.parse::<Cid>(),
                Err(CidParseError::Base32),
                "{name}, upper-cased"
            );
        }
        // 35 bytes are 280 bits, 56 characters with no spare bit; 37 bytes are
        // 296 bits in 60 characters, four spare. Setting the lowest spare bit
        // keeps the bytes and breaks the canonical form.
        let last = long.chars().last().expect("a non-empty text");
        let spare = char::from(u8::try_from(last).expect("ASCII") + 1);
        let trailing = format!("{}{spare}", &long[..long.len() - 1]);
        assert_eq!(
            trailing.parse::<Cid>(),
            Err(CidParseError::Base32),
            "37 bytes with a non-zero trailing bit"
        );
    }

    /// Each text refusal keeps its message as its `Display`, and the binary
    /// refusal is the `source()` of `Binary`.
    #[test]
    fn every_cid_parse_error_keeps_its_message() {
        let cases = [
            (CidParseError::Empty, "a CID text is empty"),
            (
                CidParseError::Prefix { found: 'z' },
                "a CID text starts with `z`, not `b`, the multibase base32 prefix",
            ),
            (
                CidParseError::Base32,
                "a CID text is not lowercase base32 without padding in its canonical form",
            ),
            (
                CidParseError::Binary(CidError::Version { found: 0 }),
                "a CID text decodes to bytes that are not a binary CIDv1",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }

    /// `Binary` leaves the binary refusal to `source()`; the others have none.
    #[test]
    fn the_binary_refusal_is_the_source_of_a_parse_error() {
        use std::error::Error as _;
        let cause = CidError::Version { found: 0 };
        let error = CidParseError::Binary(cause);
        let source = error.source().unwrap();
        assert_eq!(source.downcast_ref::<CidError>(), Some(&cause));
        assert!(CidParseError::Empty.source().is_none());
        assert!(CidParseError::Prefix { found: 'z' }.source().is_none());
        assert!(CidParseError::Base32.source().is_none());
    }
}
