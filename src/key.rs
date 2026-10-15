//! secp256k1 key types and BIP340 Multikey encoding used by did:btcr2
//! identifiers and Data Integrity proofs.

pub use secp256k1::PublicKey;
use secp256k1::SecretKey as Secp256k1SecretKey;
use secp256k1::{Secp256k1, constants::PUBLIC_KEY_SIZE};

/// Multikey prefix specified by [Data Integrity BIP340 Cryptosuites]
///
/// [Data Integrity BIP340 Cryptosuites]: https://dcdpr.github.io/data-integrity-schnorr-secp256k1/#multikey
const MULTIKEY_PREFIX: [u8; 2] = [0xe7, 0x01];

/// The length of a Multikey payload: the prefix and a compressed key, the
/// only key encoding the cryptosuite allows. The base58 text is decoded
/// into a buffer this long, so a text that decodes to more is refused while
/// it decodes and decoding takes time linear in the text.
const MULTIKEY_PAYLOAD_LEN: usize = MULTIKEY_PREFIX.len() + PUBLIC_KEY_SIZE;

/// Errors arising while constructing keys from bytes or decoding BIP340
/// Multikey strings.
///
/// Non-exhaustive: new refusals are added as key decoding follows the
/// specifications, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::key::Error;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &Error) -> u8 {
///     match value {
///         Error::InvalidBytesForPublicKey(_) => 0,
///         Error::InvalidBytesForSecretKey(_) => 1,
///         Error::MultibasePrefix => 2,
///         Error::MultikeyBase58(_) => 3,
///         Error::MultikeyPrefix => 4,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::key::Error;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &Error) -> u8 {
///     match value {
///         Error::InvalidBytesForPublicKey(_) => 0,
///         Error::InvalidBytesForSecretKey(_) => 1,
///         Error::MultibasePrefix => 2,
///         Error::MultikeyBase58(_) => 3,
///         Error::MultikeyPrefix => 4,
///         _ => 5,
///     }
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The bytes are not a secp256k1 public key. The cause is the
    /// [`source()`](std::error::Error::source).
    InvalidBytesForPublicKey(Box<dyn std::error::Error + Send + Sync>),

    /// The bytes are not a secp256k1 secret key. The cause is the
    /// [`source()`](std::error::Error::source).
    InvalidBytesForSecretKey(Box<dyn std::error::Error + Send + Sync>),

    /// Multikey must start with 'z' (base58-btc)
    MultibasePrefix,

    /// The base58 text did not decode. The reason is the
    /// [`source()`](std::error::Error::source).
    MultikeyBase58(Base58Error),

    /// Invalid Multikey prefix or length for a secp256k1 compressed public key
    MultikeyPrefix,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidBytesForPublicKey(_) => "failed to create a public key from bytes",
            Self::InvalidBytesForSecretKey(_) => "failed to create a secret key from bytes",
            Self::MultibasePrefix => "a Multikey must start with 'z' (base58-btc)",
            Self::MultikeyBase58(_) => "failed to decode base58",
            Self::MultikeyPrefix => {
                "invalid Multikey prefix or length for a secp256k1 compressed public key"
            }
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidBytesForPublicKey(e) | Self::InvalidBytesForSecretKey(e) => Some(&**e),
            Self::MultikeyBase58(e) => Some(e),
            Self::MultibasePrefix | Self::MultikeyPrefix => None,
        }
    }
}

/// Why the base58 text of a Multikey did not decode.
///
/// Non-exhaustive: new refusals may be added if the decoder changes, so a
/// match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::key::Base58Error;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &Base58Error) -> u8 {
///     match value {
///         Base58Error::InvalidCharacter { .. } => 0,
///         Base58Error::Unrecognized => 1,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::key::Base58Error;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &Base58Error) -> u8 {
///     match value {
///         Base58Error::InvalidCharacter { .. } => 0,
///         Base58Error::Unrecognized => 1,
///         _ => 2,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Base58Error {
    /// A character that is not a base58 digit. The message quotes it as a
    /// Rust `char` literal, so a control or bidi character from the
    /// document is printed as its escape (`'\u{1b}'`), never raw.
    InvalidCharacter {
        /// The character as written in the Multikey.
        character: char,
        /// Its offset in the Multikey, counting the `z` prefix. Every
        /// character before it is ASCII, so this is both a byte and a
        /// character offset.
        position: usize,
    },

    /// The decoder refused the text for a reason this crate does not
    /// translate: one that a later release of the decoder adds.
    Unrecognized,
}

impl std::fmt::Display for Base58Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCharacter {
                character,
                position,
            } => write!(
                f,
                "character {character:?} at byte {position} is not a base58 digit"
            ),
            Self::Unrecognized => f.write_str("the base58 decoder refused the text"),
        }
    }
}

impl std::error::Error for Base58Error {}

/// The decoder's refusal of `payload` (the Multikey after its `z`), with
/// offsets counted in the whole Multikey. A text that outgrows the decode
/// buffer is a payload of the wrong length, refused like any other. bs58
/// reports a non-ASCII character by its byte offset only, so the character
/// is read from `payload`: every byte before that offset is ASCII, so it is
/// a character boundary.
fn decode_error(e: bs58::decode::Error, payload: &str) -> Error {
    let base58 = match e {
        bs58::decode::Error::BufferTooSmall => return Error::MultikeyPrefix,
        bs58::decode::Error::InvalidCharacter { character, index } => {
            Base58Error::InvalidCharacter {
                character,
                position: index + 1,
            }
        }
        bs58::decode::Error::NonAsciiCharacter { index } => Base58Error::InvalidCharacter {
            character: payload
                .get(index..)
                .and_then(|rest| rest.chars().next())
                .unwrap_or(char::REPLACEMENT_CHARACTER),
            position: index + 1,
        },
        // bs58's error is non-exhaustive and the dependency accepts any
        // later 0.5 release, so a refusal such a release adds lands here
        // until it is translated. An unchecked decode into a buffer returns
        // none of bs58's current other errors (checksum errors, which only
        // a checked decode returns).
        _ => Base58Error::Unrecognized,
    };
    Error::MultikeyBase58(base58)
}

/// Extension trait adding BIP340 Multikey encode/decode to [`PublicKey`].
pub trait PublicKeyExt {
    /// Create a `PublicKey` from a BIP-340 Multikey.
    fn from_multikey(multikey: &str) -> Result<Self, Error>
    where
        Self: Sized;

    /// Encode a `PublicKey` into a BIP-340 Multikey.
    fn to_multikey(&self) -> String;
}

impl PublicKeyExt for PublicKey {
    fn from_multikey(multikey: &str) -> Result<Self, Error> {
        // Ensure multikey starts with 'z' (base58-btc)
        if !multikey.starts_with('z') {
            return Err(Error::MultibasePrefix);
        }

        // Remove 'z' prefix and decode base58
        let payload = &multikey[1..];
        let mut buffer = [0u8; MULTIKEY_PAYLOAD_LEN];
        let len = bs58::decode(payload)
            .onto(&mut buffer)
            .map_err(|e| decode_error(e, payload))?;
        let data = &buffer[..len];

        // Cryptosuite §2.1.1: bip340-jcs multikeys MUST be the 2-byte prefix +
        // a 33-byte COMPRESSED secp256k1 key. Any other encoding (e.g. a
        // 65-byte uncompressed key) MUST NOT be allowed. A longer payload
        // outgrew the buffer above; a shorter one is refused here, before
        // the bytes reach from_slice.
        if data.len() != MULTIKEY_PAYLOAD_LEN {
            return Err(Error::MultikeyPrefix);
        }

        // Check prefix
        if data[0..2] != MULTIKEY_PREFIX {
            return Err(Error::MultikeyPrefix);
        }

        // Extract key data (after the 2-byte prefix)
        Self::from_slice(&data[2..]).map_err(|e| Error::InvalidBytesForPublicKey(Box::new(e)))
    }

    fn to_multikey(&self) -> String {
        const PREFIX_LEN: usize = MULTIKEY_PREFIX.len();

        // Serialize to bytes
        let key_bytes = self.serialize();

        // Prepend Multikey prefix for secp256k1 compressed public key
        let mut data = [0; MULTIKEY_PAYLOAD_LEN];

        data[..PREFIX_LEN].copy_from_slice(&MULTIKEY_PREFIX);
        data[PREFIX_LEN..].copy_from_slice(&key_bytes);

        // Encode with base58-btc
        let encoded = bs58::encode(data).into_string();

        // Prepend 'z' for base58-btc
        format!("z{encoded}")
    }
}

/// A secp256k1 secret key that scrubs its owned bytes on drop.
///
/// Wraps [`secp256k1::SecretKey`]; the inner key is exposed only at the final
/// point of use (the sign boundary) via the crate-private `as_inner`. The
/// owned scalar is overwritten with `[1u8; 32]` when the value drops, the
/// `Vec<u8>` a key is built from is overwritten after the parse, and the
/// signing keypair derived at the sign boundary is overwritten after use.
///
/// This is a best-effort scrub of the copies this crate owns, not a
/// guarantee that no copy of the scalar remains in process memory: the
/// erase is secp256k1's own `non_secure_erase`, which the compiler may
/// optimise around and which cannot reach copies the compiler made when
/// moving the value (stack spills, registers, the caller's own array).
pub struct SecretKey(Secp256k1SecretKey);

// Do NOT derive `Copy`/`Debug`: `Drop` forbids `Copy`, and a derived `Debug`
// would print the raw secret bytes. `Debug` is redacted manually below.
//
// `Clone` is deliberately NOT implemented: the inner secp `SecretKey` is `Copy`,
// so a clone would duplicate the 32 secret bytes, and an ambient `.clone()`
// (easy to add, easy to hit implicitly through a `#[derive(Clone)]` on a
// containing struct) would silently fan out in-memory copies of the secret and
// widen the window before all are scrubbed. If a duplication is ever genuinely
// required, add an explicit, named method (e.g. `duplicate_secret`) so each
// secret copy is visible at the call site rather than an ambient capability.
impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

#[cfg(test)]
thread_local! {
    /// How many times `SecretKey::scrub` ran on this thread. Test-only
    /// evidence that `Drop` routes through the scrub.
    static SCRUBS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl SecretKey {
    /// Overwrite the secret scalar in place. `Drop` calls this; it is a
    /// separate method so the scrub can be observed on live storage.
    fn scrub(&mut self) {
        // secp256k1 0.27 overwrites the inner 32 bytes with `[1u8; 32]` in place
        // (all-zero is an invalid key, so it scrubs to all-ones).
        self.0.non_secure_erase();
        #[cfg(test)]
        SCRUBS.with(|count| count.set(count.get() + 1));
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.scrub();
    }
}

// The fixed-size-newtype convention (~/.claude/CLAUDE.md) prescribes an
// infallible `From<[u8; 32]>`. `SecretKey` deviates deliberately: a
// length-correct 32 bytes can still be an invalid secp scalar (all-zero or
// >= curve order), a *value* invariant that length cannot express. An
// infallible `From` would have to panic on such bytes, so both constructors are
// fallible `TryFrom` — every path stays panic-free on untrusted input.
impl TryFrom<Vec<u8>> for SecretKey {
    type Error = Error;
    fn try_from(mut v: Vec<u8>) -> Result<Self, Error> {
        let parsed = Secp256k1SecretKey::from_slice(&v)
            .map(SecretKey)
            .map_err(|e| Error::InvalidBytesForSecretKey(Box::new(e)));
        // The caller's buffer holds the scalar too, and `Vec`'s destructor
        // frees it without touching the bytes. Overwrite it here, whether
        // the parse succeeded or not — an invalid scalar is still a secret
        // the caller handed over.
        scrub_bytes(&mut v);
        parsed
    }
}

/// Overwrite every byte of `bytes` with zero. The buffer is then passed
/// through `std::hint::black_box`, the safe-Rust way to keep the compiler
/// from treating a store to memory that is about to be freed as dead
/// (`ptr::write_volatile` is `unsafe`, which this crate forbids).
pub(crate) fn scrub_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

impl TryFrom<[u8; 32]> for SecretKey {
    type Error = Error;
    fn try_from(arr: [u8; 32]) -> Result<Self, Error> {
        Secp256k1SecretKey::from_slice(&arr)
            .map(SecretKey)
            .map_err(|e| Error::InvalidBytesForSecretKey(Box::new(e)))
    }
}

impl SecretKey {
    /// Generate a new random secret key.
    pub fn generate() -> Self {
        SecretKey(Secp256k1SecretKey::new(&mut rand::rngs::OsRng))
    }

    /// Borrow the inner secp256k1 key. Call only at the final point of use
    /// (the sign boundary); do not store the returned reference.
    pub(crate) fn as_inner(&self) -> &Secp256k1SecretKey {
        &self.0
    }
}

/// Represents a key pair (public and secret key)
///
/// Not `Clone`: `secret_key` is a non-`Clone` [`SecretKey`], so cloning a
/// `KeyPair` cannot silently duplicate the secret material it holds.
#[derive(Debug)]
pub struct KeyPair {
    /// The public key
    pub public_key: PublicKey,
    // `secret_key` is private and reached only via `secret_key(&self)`; its
    // `Debug` is redacted by `SecretKey`'s manual `Debug` impl, so
    // `KeyPair: Debug` prints no secret bytes.
    secret_key: SecretKey,
}

impl KeyPair {
    /// Create a new key pair from a secret key
    pub fn from_secret_key(secret_key: SecretKey) -> Self {
        let secp = Secp256k1::new();
        let public_key = secret_key.as_inner().public_key(&secp);
        Self {
            public_key,
            secret_key,
        }
    }

    /// Generate a new random key pair
    pub fn generate() -> Self {
        Self::from_secret_key(SecretKey::generate())
    }

    /// Borrow this pair's secret key.
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_non_secure_erase_zeroizes_inner() {
        // Evidence (a): the scrub primitive that SecretKey::drop calls
        // actually zeroizes. Sound in-place mutation — no freed-memory read.
        let mut inner =
            Secp256k1SecretKey::from_slice(&[7u8; 32]).expect("[7u8;32] is a valid secp scalar");
        inner.non_secure_erase();
        assert_eq!(inner.secret_bytes(), [1u8; 32]); // secp overwrites with all-ones
    }

    #[test]
    fn test_scrub_overwrites_the_secret_in_place() {
        // Evidence (b): the scrub `Drop` routes through overwrites the owned
        // bytes to [1u8;32]. The read is on live storage — the key is still
        // owned here — so no post-drop memory is touched.
        let mut key = SecretKey::try_from([7u8; 32]).expect("[7u8;32] is a valid secp scalar");
        key.scrub();
        assert_eq!(key.as_inner().secret_bytes(), [1u8; 32]);
    }

    #[test]
    fn test_drop_runs_the_scrub() {
        // Evidence (c): `Drop` invokes the scrub. The counter is thread-local,
        // so tests running in parallel on other threads cannot interfere, and a
        // test on this thread cannot interleave with this one.
        let before = SCRUBS.with(|count| count.get());
        drop(SecretKey::try_from([7u8; 32]).expect("[7u8;32] is a valid secp scalar"));
        assert_eq!(SCRUBS.with(|count| count.get()), before + 1);
    }

    /// The scrub primitive the `Vec<u8>` constructor runs on the caller's
    /// buffer zeroes every byte; the constructor reads the scalar before it
    /// scrubs (the key is intact) and scrubs on the failure path too (an
    /// invalid scalar is an error, not a panic on a zeroed buffer). The
    /// buffer itself is moved into the constructor, so its final state is
    /// observed on the primitive.
    #[test]
    fn test_try_from_vec_scrubs_the_callers_buffer() {
        let mut buffer = vec![7u8; 32];
        scrub_bytes(&mut buffer);
        assert_eq!(buffer, [0u8; 32], "the primitive zeroes every byte");

        let key = SecretKey::try_from(vec![7u8; 32]).expect("[7u8;32] is a valid secp scalar");
        assert_eq!(key.as_inner().secret_bytes(), [7u8; 32]);
        let err = SecretKey::try_from(vec![0u8; 32]).expect_err("all-zero is an invalid scalar");
        assert!(matches!(err, Error::InvalidBytesForSecretKey(_)));
    }

    #[test]
    fn test_try_from_vec_rejects_wrong_length() {
        let err = SecretKey::try_from(vec![0u8; 31]).expect_err("31 bytes is not a valid key");
        assert!(matches!(err, Error::InvalidBytesForSecretKey(_)));
    }

    #[test]
    fn test_try_from_vec_rejects_invalid_scalar() {
        // All-zero is a length-correct but invalid secp scalar.
        let err = SecretKey::try_from(vec![0u8; 32]).expect_err("all-zero is an invalid scalar");
        assert!(matches!(err, Error::InvalidBytesForSecretKey(_)));
    }

    #[test]
    fn test_try_from_array_roundtrips() {
        let key = SecretKey::try_from([1u8; 32]).expect("[1u8;32] is a valid secp scalar");
        let expected =
            Secp256k1SecretKey::from_slice(&[1u8; 32]).expect("[1u8;32] is a valid secp scalar");
        assert_eq!(*key.as_inner(), expected);
    }

    #[test]
    fn test_from_secret_key_public_key_consistency() {
        let sk = SecretKey::try_from([7u8; 32]).expect("[7u8;32] is a valid secp scalar");
        let sk_copy = SecretKey::try_from([7u8; 32]).expect("[7u8;32] is a valid secp scalar");
        let kp = KeyPair::from_secret_key(sk);
        let expected = sk_copy.as_inner().public_key(&Secp256k1::new());
        assert_eq!(kp.public_key, expected);
    }

    #[test]
    fn test_generate_distinctness() {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        assert_ne!(a.as_inner(), b.as_inner());
    }

    // `PublicKey::from_multikey` parses attacker-controlled
    // `publicKeyMultibase` out of resolved DID documents. Every validation rule
    // in from_multikey (key.rs:47-64) gets a focused negative test asserting the
    // CONCRETE typed variant the code returns, plus a to/from round-trip. The
    // runtime variant assertions here are the gate — not the greps.

    #[test]
    fn test_from_multikey_rejects_missing_z_prefix() {
        // Rule: `!multikey.starts_with('z')` -> Error::MultibasePrefix (key.rs:49-51).
        let err = PublicKey::from_multikey("xabc").expect_err("non-'z' prefix must be rejected");
        match err {
            Error::MultibasePrefix => {}
            other => panic!("expected MultibasePrefix, got {other:?}"),
        }
    }

    #[test]
    fn test_from_multikey_rejects_non_base58_payload() {
        // Rule: base58 decode failure -> Error::MultikeyBase58 (key.rs:54-55).
        // base58 alphabet excludes 0, O, I, l — a payload of only those chars
        // cannot decode.
        let err =
            PublicKey::from_multikey("z0OIl").expect_err("non-base58 payload must be rejected");
        match err {
            Error::MultikeyBase58(Base58Error::InvalidCharacter {
                character: '0',
                position: 1,
            }) => {}
            other => panic!("expected MultikeyBase58 naming `0` at byte 1, got {other:?}"),
        }
    }

    /// The decoder's refusal is the `source()` of `MultikeyBase58`, not part
    /// of its message, and names the character as written, a non-ASCII one
    /// included, with its offset in the whole Multikey.
    #[test]
    fn a_multikey_that_is_not_base58_keeps_the_decoder_failure_as_its_source() {
        use std::error::Error as _;
        let err = PublicKey::from_multikey("z0OIl").expect_err("`0` is not a base58 digit");
        assert_eq!(err.to_string(), "failed to decode base58");
        let expected = Base58Error::InvalidCharacter {
            character: '0',
            position: 1,
        };
        let source = err
            .source()
            .and_then(|s| s.downcast_ref::<Base58Error>())
            .expect("the decoder's failure is the source");
        assert_eq!(source, &expected);
        assert_eq!(
            source.to_string(),
            "character '0' at byte 1 is not a base58 digit"
        );
        assert!(source.source().is_none(), "{source:?}");

        let err = PublicKey::from_multikey("z1é").expect_err("`é` is not a base58 digit");
        assert!(
            matches!(
                err,
                Error::MultikeyBase58(Base58Error::InvalidCharacter {
                    character: 'é',
                    position: 2,
                })
            ),
            "{err:?}"
        );
    }

    /// The refused character comes from an untrusted document, so its message
    /// prints a control, bidi or quote character as an escape: it cannot
    /// break the line, reorder it, or end the quoting early.
    #[test]
    fn a_refused_character_is_printed_escaped() {
        use std::error::Error as _;
        for (multikey, expected) in [
            (
                "z1\u{1b}[2J",
                r"character '\u{1b}' at byte 2 is not a base58 digit",
            ),
            ("z1\n", r"character '\n' at byte 2 is not a base58 digit"),
            (
                "z1\u{202e}",
                r"character '\u{202e}' at byte 2 is not a base58 digit",
            ),
            ("z1'", r"character '\'' at byte 2 is not a base58 digit"),
            ("z1é", "character 'é' at byte 2 is not a base58 digit"),
        ] {
            let err = PublicKey::from_multikey(multikey).expect_err("not a base58 digit");
            let source = err.source().expect("the decoder's failure is the source");
            assert_eq!(source.to_string(), expected, "{multikey:?}");
        }
    }

    #[test]
    fn test_from_multikey_rejects_short_decoded() {
        // Rule: decoded len < 2 -> Error::MultikeyPrefix (key.rs:58-60).
        // 'z' + base58 of a 1-byte payload decodes to len 1.
        let multikey = format!("z{}", bs58::encode([0x00u8]).into_string());
        let err =
            PublicKey::from_multikey(&multikey).expect_err("decoded length < 2 must be rejected");
        match err {
            Error::MultikeyPrefix => {}
            other => panic!("expected MultikeyPrefix, got {other:?}"),
        }
    }

    #[test]
    fn test_from_multikey_rejects_wrong_prefix() {
        // Rule: first two bytes != MULTIKEY_PREFIX ([0xe7,0x01]) -> Error::MultikeyPrefix
        // (key.rs:58-60). Length is valid (>= 2), only the prefix is wrong.
        let mut bytes = vec![0x00u8, 0x00u8];
        bytes.extend_from_slice(&[0x02u8; 33]);
        let multikey = format!("z{}", bs58::encode(&bytes).into_string());
        let err = PublicKey::from_multikey(&multikey)
            .expect_err("wrong 2-byte multikey prefix must be rejected");
        match err {
            Error::MultikeyPrefix => {}
            other => panic!("expected MultikeyPrefix, got {other:?}"),
        }
    }

    #[test]
    fn test_from_multikey_rejects_non_curve_point() {
        // Rule: valid prefix + 33 bytes that are not a curve point ->
        // Error::InvalidBytesForPublicKey (key.rs:63). 0x02 || [0xff;32] is a
        // compressed-form x-coordinate with no valid y (>= field prime).
        let mut bytes = MULTIKEY_PREFIX.to_vec();
        bytes.push(0x02);
        bytes.extend_from_slice(&[0xffu8; 32]);
        let multikey = format!("z{}", bs58::encode(&bytes).into_string());
        let err = PublicKey::from_multikey(&multikey)
            .expect_err("non-curve-point key bytes must be rejected");
        match err {
            Error::InvalidBytesForPublicKey(_) => {}
            other => panic!("expected InvalidBytesForPublicKey, got {other:?}"),
        }
    }

    #[test]
    fn test_from_multikey_rejects_uncompressed_key() {
        // Cryptosuite §2.1.1: a multikey carrying a 65-byte UNCOMPRESSED
        // secp256k1 key (prefix + 65 bytes = len 67) MUST be rejected. Without
        // the exact-length gate, from_slice would happily accept it.
        let sk = SecretKey::try_from([9u8; 32]).expect("[9u8;32] is a valid secp scalar");
        let pk = sk.as_inner().public_key(&Secp256k1::new());
        let mut bytes = MULTIKEY_PREFIX.to_vec();
        bytes.extend_from_slice(&pk.serialize_uncompressed()); // 65 bytes
        assert_eq!(bytes.len(), 2 + 65);
        let multikey = format!("z{}", bs58::encode(&bytes).into_string());
        let err = PublicKey::from_multikey(&multikey)
            .expect_err("a 65-byte uncompressed key multikey must be rejected");
        match err {
            Error::MultikeyPrefix => {}
            other => panic!("expected MultikeyPrefix (length gate), got {other:?}"),
        }
    }

    #[test]
    fn a_long_run_of_leading_ones_is_refused_without_panicking() {
        // Each leading `1` is a zero byte, so 133 of them outgrow any key
        // encoding; a decoder sized to a fixed buffer must refuse, not panic.
        let multikey = format!("z{}", "1".repeat(133));
        let err = PublicKey::from_multikey(&multikey).expect_err("too long for a Multikey");
        assert!(matches!(err, Error::MultikeyPrefix), "{err:?}");
    }

    #[test]
    fn leading_ones_then_high_digits_are_refused_without_panicking() {
        let multikey = format!("z{}{}", "1".repeat(120), "z".repeat(20));
        let err = PublicKey::from_multikey(&multikey).expect_err("too long for a Multikey");
        assert!(matches!(err, Error::MultikeyPrefix), "{err:?}");
    }

    #[test]
    fn every_payload_length_but_a_compressed_key_is_refused_as_the_wrong_length() {
        // A shorter payload is refused by the length check, a longer one
        // while it decodes; both are the same refusal, whether or not the
        // text is valid base58 and whatever the prefix.
        for len in [0, 1, 2, 34, 36, 67, 68, 1024] {
            let mut bytes = vec![0x02u8; len];
            if len >= 2 {
                bytes[..2].copy_from_slice(&MULTIKEY_PREFIX);
            }
            let multikey = format!("z{}", bs58::encode(&bytes).into_string());
            let err = PublicKey::from_multikey(&multikey)
                .expect_err("only a 35-byte payload is a compressed key Multikey");
            assert!(matches!(err, Error::MultikeyPrefix), "{len} bytes: {err:?}");
        }
    }

    #[test]
    fn a_text_is_refused_at_whichever_fault_the_decoder_reaches_first() {
        // The decoder reads left to right: a character that is not a base58
        // digit within the first 35 bytes' worth of text is reported as
        // such, and one past the point where the payload outgrows a
        // compressed key is not reached.
        let err = PublicKey::from_multikey(&format!("z0{}", "2".repeat(100)))
            .expect_err("'0' is not a base58 digit");
        assert!(
            matches!(
                err,
                Error::MultikeyBase58(Base58Error::InvalidCharacter {
                    character: '0',
                    position: 1,
                })
            ),
            "{err:?}"
        );

        let err = PublicKey::from_multikey(&format!("z{}0", "2".repeat(100)))
            .expect_err("100 digits outgrow a compressed key");
        assert!(matches!(err, Error::MultikeyPrefix), "{err:?}");
    }

    #[test]
    fn test_from_multikey_round_trip() {
        // A real public key survives to_multikey -> from_multikey unchanged.
        let sk = SecretKey::try_from([7u8; 32]).expect("[7u8;32] is a valid secp scalar");
        let pk = sk.as_inner().public_key(&Secp256k1::new());
        let decoded =
            PublicKey::from_multikey(&pk.to_multikey()).expect("round-trip multikey must decode");
        assert_eq!(decoded, pk);
    }

    /// A byte-decoding failure keeps the secp256k1 error, and a base58
    /// failure the decoder's refusal, as its source and does not repeat it in
    /// its own message; the other refusals have no source. Every message is
    /// lowercase with no trailing period.
    #[test]
    fn key_errors_keep_their_cause_as_source() {
        use std::error::Error as _;
        let mut not_a_point = MULTIKEY_PREFIX.to_vec();
        not_a_point.push(0x02);
        not_a_point.extend_from_slice(&[0xffu8; 32]);
        let with_source = [
            (
                SecretKey::try_from(vec![0u8; 32]).expect_err("zero is not a secret key"),
                "failed to create a secret key from bytes",
            ),
            (
                SecretKey::try_from([0u8; 32]).expect_err("zero is not a secret key"),
                "failed to create a secret key from bytes",
            ),
            (
                PublicKey::from_multikey(&format!("z{}", bs58::encode(&not_a_point).into_string()))
                    .expect_err("not a curve point"),
                "failed to create a public key from bytes",
            ),
            (
                Error::MultikeyBase58(Base58Error::Unrecognized),
                "failed to decode base58",
            ),
        ];
        for (err, message) in &with_source {
            let source = err.source().expect("the cause is the source");
            assert_eq!(err.to_string(), *message);
            assert!(
                !err.to_string().contains(&source.to_string()),
                "{err} repeats {source}"
            );
        }
        assert!(matches!(
            with_source[0].0,
            Error::InvalidBytesForSecretKey(_)
        ));
        assert!(matches!(
            with_source[2].0,
            Error::InvalidBytesForPublicKey(_)
        ));

        for (err, message) in [
            (
                Error::MultibasePrefix,
                "a Multikey must start with 'z' (base58-btc)",
            ),
            (
                Error::MultikeyPrefix,
                "invalid Multikey prefix or length for a secp256k1 compressed public key",
            ),
        ] {
            assert!(err.source().is_none(), "{err:?}");
            assert_eq!(err.to_string(), message);
        }
        for (err, message) in [
            (
                Base58Error::InvalidCharacter {
                    character: '0',
                    position: 1,
                },
                "character '0' at byte 1 is not a base58 digit",
            ),
            (
                Base58Error::Unrecognized,
                "the base58 decoder refused the text",
            ),
        ] {
            assert!(err.source().is_none(), "{err:?}");
            assert_eq!(err.to_string(), message);
        }
        for message in with_source.iter().map(|(err, _)| err.to_string()).chain([
            Error::MultibasePrefix.to_string(),
            Error::MultikeyPrefix.to_string(),
            Base58Error::InvalidCharacter {
                character: '0',
                position: 1,
            }
            .to_string(),
            Base58Error::Unrecognized.to_string(),
        ]) {
            assert!(message.starts_with(|c: char| c.is_lowercase()), "{message}");
            assert!(!message.ends_with('.'), "{message}");
        }
    }
}
