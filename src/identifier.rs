#![warn(clippy::unwrap_used)]
//! # DID:BTCR2 Encoding
//!
//! This crate provides encoding and decoding functionality for DID:BTCR2 identifiers
//! as specified in the DID:BTCR2 DID Method Specification.
//!
//! ## DID:BTCR2 Identifier Format
//!
//! A DID:BTCR2 identifier consists of:
//! - `did:btcr2:` prefix
//! - Bech32m-encoded data containing:
//!   - Version (4 bits)
//!   - Network identifier (4 bits)
//!   - Genesis bytes (32 bytes for key-based, variable for external)
//!
//! ## Examples
//!
//! ```rust
//! use did_btcr2::error::Btcr2Error;
//! use did_btcr2::identifier::{Network, IdType, DidVersion, Did};
//! use did_btcr2::key::{PublicKeyExt};
//!
//! // Parse a DID identifier
//! let didstr = "did:btcr2:k1qqpuwwde82nennsavvf0lqfnlvx7frrgzs57lchr02q8mz49qzaaxmqphnvcx";
//!
//! let did: Did = didstr.parse()?;
//!
//! let components = did.components();
//!
//! assert_eq!(components.version(), DidVersion::One);
//! assert_eq!(components.network(), Network::Mainnet);
//! assert!(matches!(components.id_type(), IdType::Key(_)));
//!
//! if let Some(public_key) = did.public_key() {
//!     println!("{}", public_key.to_multikey());
//! }
//!
//! # Ok::<(), Btcr2Error>(())
//! ```

use crate::error::Btcr2Error;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bech32_rust::{Bech32Error, DecodedResult, Encoding, decode, encode};
use onlyerror::Error;
use secp256k1::{PublicKey, constants::PUBLIC_KEY_SIZE};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::str::FromStr;

/// The DID method prefix for BTCR2 identifiers
pub const DID_BTCR2_PREFIX: &str = "did:btcr2:";

/// Human-readable part for key-based DID identifiers
pub const HRP_KEY: &str = "k";

/// Human-readable part for external document-based DID identifiers
pub const HRP_EXTERNAL: &str = "x";

/// Expected length of a SHA-256 hash
pub const SHA256_HASH_LEN: usize = 32;

/// Errors that can occur during DID identifier encoding/decoding. Internal:
/// every public entry point classifies one into a [`Btcr2Error`]
/// (`METHOD_NOT_SUPPORTED`, or `INVALID_DID` with this error as its source).
#[derive(Debug, Error)]
pub(crate) enum Error {
    /// Invalid DID format - missing or incorrect prefix
    #[error("invalid DID format: {0}")]
    InvalidDidFormat(String),

    /// Invalid version number
    #[error("invalid did:btcr2 version {0}: only version 1 is defined")]
    InvalidVersion(u8),

    /// Invalid network identifier
    #[error("invalid network identifier: {0}")]
    InvalidNetwork(u8),

    /// Invalid human-readable part
    #[error("invalid HRP: {0} (must be 'k' or 'x')")]
    InvalidHrp(String),

    /// The genesis bytes have the wrong length for their kind: the length
    /// found, then the one required (33 for a key, 32 for a hash).
    #[error("invalid genesis bytes length: {0} (expected {1})")]
    InvalidGenesisLength(usize, usize),

    /// The method-specific-id does not decode as Bech32; the decoder's
    /// reason is the source.
    #[error("the method-specific-id does not decode as Bech32")]
    Bech32(#[from] Bech32Error),

    /// The method-specific-id carries a valid Bech32 (BIP173, checksum
    /// constant 1) checksum. A did:btcr2 identifier is Bech32m (BIP350) only
    /// (did-btcr2/src/algorithms.md:60), so the string is rejected even though
    /// a Bech32 decoder accepts it: otherwise one payload would have two
    /// strings that both parse as the same DID.
    #[error(
        "the method-specific-id has a Bech32 (BIP173) checksum; did:btcr2 requires Bech32m (BIP350)"
    )]
    NotBech32m,

    /// Invalid secp256k1 public key (length-correct but not a valid curve point)
    #[error("invalid secp256k1 public key point: {0}")]
    InvalidPublicKeyPoint(secp256k1::Error),

    /// The DID is well-formed under DID Core §3.1 but names a method other than
    /// `btcr2`. Carries the method name found, so the caller can report it.
    #[error("DID method `{0}` is not supported; only `btcr2` is")]
    MethodNotSupported(String),

    /// The input is a DID URL (it carries a path, query or fragment after the
    /// method-specific-id), where a bare DID is required. Distinguished from a
    /// malformed DID so a resolver can report the unsupported feature rather
    /// than an invalid identifier.
    #[error("a DID URL was supplied where a DID is required (path, query or fragment present)")]
    DidUrl,
}

/// Extension trait for types that may carry a Bitcoin [`Network`] hint.
pub trait TryNetworkExt {
    /// The Bitcoin network this value designates, if any.
    fn try_network(&self) -> Option<Network> {
        None
    }
}

impl TryNetworkExt for String {}

/// A parsed and validated did:btcr2 identifier: the Bech32m-encoded string
/// together with its decoded [`DidComponents`] (version, network, id type).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Did {
    encoded: String,
    components: DidComponents,
}

/// A string that is not a did:btcr2 DID is `INVALID_DID`, with the parse
/// failure as source; a well-formed DID of another method is
/// `METHOD_NOT_SUPPORTED`, whose detail is
/// ``DID method `<method>` is not supported``.
impl FromStr for Did {
    type Err = Btcr2Error;

    fn from_str(did: &str) -> Result<Self, Self::Err> {
        let components = parse_did_identifier(did)?;

        Ok(Self {
            encoded: did.to_string(),
            components,
        })
    }
}

/// Components that do not encode are `INVALID_DID`.
impl TryFrom<DidComponents> for Did {
    type Error = Btcr2Error;

    fn try_from(components: DidComponents) -> Result<Self, Self::Error> {
        let encoded =
            encode_did_identifier(components.version, components.network, components.id_type)?;

        Ok(Self {
            encoded,
            components,
        })
    }
}

impl Did {
    /// The Bech32m-encoded `did:btcr2:...` string form of this identifier.
    pub fn encode(&self) -> &str {
        &self.encoded
    }

    /// The decoded components (version, network, id type) of this identifier.
    pub fn components(&self) -> &DidComponents {
        &self.components
    }

    /// The genesis public key for a key-based DID, or `None` for an
    /// external (`x`) identifier.
    pub fn public_key(&self) -> Option<PublicKey> {
        match self.components.id_type {
            IdType::Key(key) => Some(key),
            IdType::External(_) => None,
        }
    }
}

impl TryNetworkExt for Did {
    fn try_network(&self) -> Option<Network> {
        Some(self.components.network)
    }
}

/// DID:BTCR2 encoding version
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DidVersion {
    /// Version 1 — the only version defined by the current did:btcr2 spec.
    #[default]
    One = 1,
}

/// A version other than 1 is `INVALID_DID`.
impl TryFrom<u8> for DidVersion {
    type Error = Btcr2Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(version_from_u8(value)?)
    }
}

fn version_from_u8(value: u8) -> Result<DidVersion, Error> {
    match value {
        1 => Ok(DidVersion::One),
        _ => Err(Error::InvalidVersion(value)),
    }
}

impl From<DidVersion> for u8 {
    fn from(value: DidVersion) -> Self {
        value as u8
    }
}

/// Bitcoin networks supported by DID:BTCR2
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Network {
    /// Bitcoin mainnet
    #[default]
    Mainnet = 0,
    /// Bitcoin signet
    Signet = 1,
    /// Bitcoin regtest
    Regtest = 2,
    /// Bitcoin testnet v3
    TestnetV3 = 3,
    /// Bitcoin testnet v4
    TestnetV4 = 4,
    /// Mutinynet
    Mutinynet = 5,
    /// Custom test network (values 12 to 15)
    Custom(u8),
}

/// A reserved or out-of-range network value is `INVALID_DID`.
impl TryFrom<u8> for Network {
    type Error = Btcr2Error;
    fn try_from(nibble: u8) -> Result<Self, Self::Error> {
        Ok(network_from_nibble(nibble)?)
    }
}

fn network_from_nibble(nibble: u8) -> Result<Network, Error> {
    match nibble {
        0 => Ok(Network::Mainnet),
        1 => Ok(Network::Signet),
        2 => Ok(Network::Regtest),
        3 => Ok(Network::TestnetV3),
        4 => Ok(Network::TestnetV4),
        5 => Ok(Network::Mutinynet),
        // Spec algorithms.md Table 1: 6..=11 are reserved and MUST be
        // rejected; 12..=15 are custom networks.
        12..=15 => Ok(Network::Custom(nibble)),
        _ => Err(Error::InvalidNetwork(nibble)),
    }
}

impl From<Network> for u8 {
    fn from(value: Network) -> Self {
        match value {
            Network::Mainnet => 0,
            Network::Signet => 1,
            Network::Regtest => 2,
            Network::TestnetV3 => 3,
            Network::TestnetV4 => 4,
            Network::Mutinynet => 5,
            Network::Custom(n) => n,
        }
    }
}

impl Network {
    /// The Bitcoin network whose addresses this DID network's beacons use,
    /// or `None` for a custom network, which has none this implementation
    /// knows.
    pub fn bitcoin_network(self) -> Option<esploda::bitcoin::Network> {
        use esploda::bitcoin::Network as BitcoinNetwork;
        match self {
            Network::Mainnet => Some(BitcoinNetwork::Bitcoin),
            Network::TestnetV3 => Some(BitcoinNetwork::Testnet),
            // The bitcoin crate this workspace uses has no testnet4 variant.
            // testnet4 shares testnet3's address prefixes (`tb`, `m`/`n`,
            // `2`), so its addresses encode and validate under `Testnet`.
            // The DID keeps network value 4, so a testnet3 DID and a
            // testnet4 DID never share an identifier.
            Network::TestnetV4 => Some(BitcoinNetwork::Testnet),
            Network::Regtest => Some(BitcoinNetwork::Regtest),
            Network::Signet | Network::Mutinynet => Some(BitcoinNetwork::Signet),
            Network::Custom(_) => None,
        }
    }
}

/// The genesis bytes of a DID (the specification's `key_or_hash`), typed by
/// their kind, which decides the identifier's HRP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdType {
    /// Key-based identifier (`k`): a validated secp256k1 public key
    Key(PublicKey),

    /// External document-based identifier (`x`): the SHA-256 hash of the
    /// genesis document
    External(Sha256Hash),
}

/// Represents a SHA-256 hash.
///
/// The inner bytes are private: a `Sha256Hash` is minted only through
/// [`From<[u8; SHA256_HASH_LEN]>`] (infallible, for compile-time-sized data) or
/// [`TryFrom<Vec<u8>>`] (length-validating, for runtime byte data). Any 32-byte
/// array is a valid hash — there is no value invariant beyond length — so the
/// standard fixed-size-newtype split applies (single `TryFrom<Vec<u8>>` + `From`),
/// unlike `SecretKey` which needs two fallible constructors for its scalar
/// invariant. Raw bytes leave the newtype only via [`Sha256Hash::as_bytes`], at
/// the hex/wire point of use; there are deliberately no hex-conversion
/// convenience methods on the newtype (callers do `hex::encode(h.as_bytes())`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Hash([u8; SHA256_HASH_LEN]);

impl From<[u8; SHA256_HASH_LEN]> for Sha256Hash {
    fn from(bytes: [u8; SHA256_HASH_LEN]) -> Self {
        Self(bytes)
    }
}

/// A length other than 32 bytes is the standard slice-to-array failure.
impl TryFrom<Vec<u8>> for Sha256Hash {
    type Error = std::array::TryFromSliceError;

    fn try_from(v: Vec<u8>) -> Result<Self, Self::Error> {
        <[u8; SHA256_HASH_LEN]>::try_from(v.as_slice()).map(Self)
    }
}

impl Sha256Hash {
    /// The raw 32 hash bytes. Extract only at the hex/wire point of use.
    pub fn as_bytes(&self) -> &[u8; SHA256_HASH_LEN] {
        &self.0
    }
}

// data-structures.md §sidecar-data — base64url-no-pad encoding for hashes.
// Manual impls (NOT derive(Serialize, Deserialize)) because the default derive
// on a tuple struct around [u8; 32] would emit a JSON array of 32 numbers, not
// a base64url string.
impl Serialize for Sha256Hash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = URL_SAFE_NO_PAD.encode(self.0);
        // Emit a plain JSON string (NOT an array of bytes). Hashes are
        // computed over the serde_json::Value this produces, so the canonical
        // form is this same string — preserves hash integrity.
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for Sha256Hash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        decode_hash_text(&s).map_err(|e| match e {
            HashTextError::NotBase64url(e) => {
                D::Error::custom(format!("invalid base64url-no-pad hash: {e}"))
            }
            HashTextError::Length(len) => {
                D::Error::custom(format!("expected {} bytes, got {}", SHA256_HASH_LEN, len))
            }
        })
    }
}

/// Why a hash's base64url text was refused.
#[derive(Debug)]
pub(crate) enum HashTextError {
    /// Not base64url without padding (padding, a symbol outside the URL-safe
    /// alphabet, or non-zero trailing bits).
    NotBase64url(base64::DecodeError),
    /// Decodes, but not to 32 bytes: the decoded length.
    Length(usize),
}

/// Decode text written as base64url without padding
/// (did-btcr2/src/data-structures.md:14-15). The one base64url decoder of
/// the crate, so every reader applies the same rules: padding, a symbol
/// outside the URL-safe alphabet and non-zero pad bits (RFC 4648 §3.5) are
/// refused. The decoded bytes are returned whatever their number.
pub(crate) fn decode_base64url(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(text)
}

/// Whether a [`decode_base64url`] refusal means the text is in the URL-safe
/// alphabet without padding and only its pad bits are non-zero. The decoder
/// reports that fault only after every other check passed, so a text that is
/// also padded or holds a symbol outside the alphabet is not counted.
pub(crate) fn is_only_non_zero_pad_bits(error: &base64::DecodeError) -> bool {
    matches!(error, base64::DecodeError::InvalidLastSymbol(..))
}

/// Decode a hash written as base64url without padding
/// (did-btcr2/src/data-structures.md:14-15): [`decode_base64url`], so every
/// reader applies the same rules (padding, a symbol outside the URL-safe
/// alphabet and non-zero pad bits are refused), and then the bytes must
/// number 32.
pub(crate) fn decode_hash_text(text: &str) -> Result<Sha256Hash, HashTextError> {
    let bytes = decode_base64url(text).map_err(HashTextError::NotBase64url)?;
    let arr: [u8; SHA256_HASH_LEN] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| HashTextError::Length(v.len()))?;
    Ok(Sha256Hash(arr))
}

/// The identifier type of a decoded Bech32m payload, validating the HRP,
/// the genesis-bytes length and (for a key) the curve point.
fn id_type_from_decoded(decoded: &DecodedResult) -> Result<IdType, Error> {
    if decoded.dp.is_empty() {
        return Err(Error::InvalidDidFormat(
            "No data in DID identifier".to_string(),
        ));
    }

    // Validate bytes length
    let expected_len = match decoded.hrp.as_str() {
        HRP_KEY => PUBLIC_KEY_SIZE,
        HRP_EXTERNAL => SHA256_HASH_LEN,
        _ => return Err(Error::InvalidHrp(decoded.hrp.clone())),
    };

    let actual_len = decoded.dp[1..].len();
    if actual_len != expected_len {
        return Err(Error::InvalidGenesisLength(actual_len, expected_len));
    }

    // Determine identifier type from HRP
    match decoded.hrp.as_str() {
        HRP_KEY => {
            // Length already checked above (actual_len == PUBLIC_KEY_SIZE).
            let payload: [u8; PUBLIC_KEY_SIZE] = decoded.dp[1..].try_into().expect(
                "decoded.dp[1..] has length PUBLIC_KEY_SIZE per length check immediately above",
            );
            // Parse, don't validate: reject 33-byte payloads that are not a
            // valid secp256k1 curve point, and STORE the parsed key so a
            // non-curve-point key can never enter a `Did`.
            let key = PublicKey::from_slice(&payload).map_err(Error::InvalidPublicKeyPoint)?;
            Ok(IdType::Key(key))
        }
        HRP_EXTERNAL => {
            let payload: [u8; SHA256_HASH_LEN] = decoded.dp[1..].try_into().expect(
                "decoded.dp[1..] has length SHA256_HASH_LEN per length check immediately above",
            );
            Ok(IdType::External(Sha256Hash(payload)))
        }
        _ => unreachable!("HRP filtered to HRP_KEY/HRP_EXTERNAL by expected_len match above"),
    }
}

impl From<PublicKey> for IdType {
    fn from(key: PublicKey) -> Self {
        Self::Key(key)
    }
}

impl IdType {
    /// External genesis bytes from the SHA-256 hash of a genesis document.
    /// The slice must be exactly 32 bytes long; any other length is
    /// `INVALID_DID`, a genesis bytes length error.
    pub fn from_sha256_hash(hash: &[u8]) -> Result<Self, Btcr2Error> {
        Ok(IdType::External(Sha256Hash(hash.try_into().map_err(
            |_| Error::InvalidGenesisLength(hash.len(), SHA256_HASH_LEN),
        )?)))
    }

    /// Get the human-readable part for this identifier type
    pub fn hrp(&self) -> &'static str {
        match self {
            IdType::Key(_) => HRP_KEY,
            IdType::External(_) => HRP_EXTERNAL,
        }
    }
}

/// Components of a parsed DID:BTCR2 identifier
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidComponents {
    /// Specification version (only version 1 is defined)
    version: DidVersion,
    /// Bitcoin network
    network: Network,
    /// Identifier type
    id_type: IdType,
}

impl DidComponents {
    /// Create validated DID components.
    ///
    /// Rejects a [`Network::Custom`] whose nibble is outside the spec's custom
    /// range `12..=15` with `INVALID_DID`, so a hand-built out-of-range Custom
    /// network can never enter a validated identifier. The other inputs are
    /// already type-constrained (`DidVersion` has a single variant; the named
    /// `Network` variants are all valid).
    pub fn new(version: DidVersion, network: Network, id_type: IdType) -> Result<Self, Btcr2Error> {
        Ok(Self::validated(version, network, id_type)?)
    }

    fn validated(version: DidVersion, network: Network, id_type: IdType) -> Result<Self, Error> {
        check_custom_network(network)?;
        Ok(Self {
            version,
            network,
            id_type,
        })
    }

    /// The did:btcr2 encoding version.
    pub fn version(&self) -> DidVersion {
        self.version
    }

    /// The Bitcoin network this identifier is anchored to.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The identifier type (key-based or external).
    pub fn id_type(&self) -> IdType {
        self.id_type
    }
}

/// Outcome of the generic DID Core §3.1 syntax pass, before any method logic.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DidSyntax<'a> {
    /// A bare DID: `did:` method-name `:` method-specific-id, nothing after.
    Did {
        method: &'a str,
        method_specific_id: &'a str,
    },
    /// A DID followed by a path (`/`), query (`?`) or fragment (`#`) — a DID URL.
    DidUrl,
}

/// Check `s` against the DID Core §3.1 ABNF (`specs/did/index.html:1164-1169`,
/// `:1216`), independent of any method:
/// `did = "did:" method-name ":" method-specific-id`,
/// `method-name = 1*(%x61-7A / DIGIT)`,
/// `method-specific-id = *( *idchar ":" ) 1*idchar`,
/// `idchar = ALPHA / DIGIT / "." / "-" / "_" / pct-encoded`, `pct-encoded = "%" HEXDIG HEXDIG`.
/// The first `/`, `?` or `#` after at least one idchar starts a DID URL's
/// path/query/fragment and ends the DID. This is the one DID-syntax parser in
/// the crate; `json_tools::is_did_syntax` (controller validation) and the
/// public [`is_did_url`] (DID URL routing) wrap it.
pub(crate) fn parse_did_syntax(s: &str) -> Result<DidSyntax<'_>, Error> {
    let rest = s
        .strip_prefix("did:")
        .ok_or_else(|| Error::InvalidDidFormat("DID must start with `did:`".to_string()))?;
    let (method, rest) = rest.split_once(':').ok_or_else(|| {
        Error::InvalidDidFormat("DID is missing the method-specific-id".to_string())
    })?;
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(Error::InvalidDidFormat(
            "method-name must be 1*(%x61-7A / DIGIT)".to_string(),
        ));
    }
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':') => i += 1,
            b'%' if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit() =>
            {
                i += 3
            }
            b'/' | b'?' | b'#' => break,
            _ => {
                return Err(Error::InvalidDidFormat(
                    "invalid character in method-specific-id".to_string(),
                ));
            }
        }
    }
    let method_specific_id = &rest[..i];
    if method_specific_id.is_empty() || method_specific_id.ends_with(':') {
        return Err(Error::InvalidDidFormat(
            "method-specific-id must end with an idchar".to_string(),
        ));
    }
    if i < bytes.len() {
        return Ok(DidSyntax::DidUrl);
    }
    Ok(DidSyntax::Did {
        method,
        method_specific_id,
    })
}

/// Whether `s` is a DID URL under DID Core 1.1 §3.2: a syntactically valid DID
/// followed by a path, query or fragment. Built on the same parser as DID
/// parsing, so the two cannot disagree. A DID URL is not a DID: parsing one as
/// a [`Did`] fails with `INVALID_DID`. A binding that serves both resolution
/// and dereferencing can use this to route a DID URL before parsing.
pub fn is_did_url(s: &str) -> bool {
    matches!(parse_did_syntax(s), Ok(DidSyntax::DidUrl))
}

/// Parse a DID:BTCR2 identifier string into its components
///
/// The generic DID Core §3.1 syntax is checked first ([`parse_did_syntax`]),
/// then the method (`btcr2`), then the payload — so a malformed DID
/// is reported as [`Error::InvalidDidFormat`] before a well-formed DID of
/// another method is reported as [`Error::MethodNotSupported`], a DID URL
/// is [`Error::DidUrl`], and a string whose checksum is Bech32 rather than
/// Bech32m is [`Error::NotBech32m`].
///
/// # Arguments
///
/// * `did` - The DID identifier string to parse
///
/// # Returns
///
/// * `Ok(DidComponents)` - The parsed components
/// * `Err(Error)` - If parsing fails
///
/// Private to match its private inverse [`encode_did_identifier`]; external
/// callers reach it through the public [`Did`] `FromStr` impl, which
/// classifies the failure into a [`Btcr2Error`]. The former
/// public doctest is preserved as the `parse_did_identifier_decodes_key_based`
/// unit test.
fn parse_did_identifier(did: &str) -> Result<DidComponents, Error> {
    let bech32_part = match parse_did_syntax(did)? {
        DidSyntax::DidUrl => return Err(Error::DidUrl),
        DidSyntax::Did { method, .. } if method != "btcr2" => {
            return Err(Error::MethodNotSupported(method.to_string()));
        }
        DidSyntax::Did {
            method_specific_id, ..
        } => method_specific_id,
    };

    // The spec requires a lowercase method-specific-id. Bech32 itself accepts
    // an all-uppercase string (BIP-173 case-insensitivity), so check before
    // decoding rather than relying on the decoder.
    if bech32_part.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(Error::InvalidDidFormat(
            "method-specific-id must be lowercase".to_string(),
        ));
    }

    // The decoder accepts both checksum constants and reports which one
    // matched. A did:btcr2 identifier is Bech32m only
    // (did-btcr2/src/algorithms.md:60), so check before anything reads the
    // payload.
    let decoded = decode(bech32_part)?;
    match decoded.encoding {
        Encoding::Bech32m => {}
        // `decode` never returns `Invalid` inside `Ok`; if it ever did, the
        // string is no more a did:btcr2 identifier than a Bech32 one.
        Encoding::Bech32 | Encoding::Invalid => return Err(Error::NotBech32m),
    }

    // Determine identifier type from HRP
    let id_type = id_type_from_decoded(&decoded)?;

    // First byte contains version (high nibble) and network (low nibble)
    let version_network_byte = decoded.dp[0];
    let version = ((version_network_byte >> 4) & 0x0F) + 1; // High nibble + 1
    let network_nibble = version_network_byte & 0x0F; // Low nibble
    let network = network_from_nibble(network_nibble)?;

    // Create and validate components
    DidComponents::validated(version_from_u8(version)?, network, id_type)
}

/// Reject a [`Network::Custom`] whose nibble is outside the spec's custom
/// range `12..=15` with [`Error::InvalidNetwork`]. The named `Network`
/// variants are all valid.
fn check_custom_network(network: Network) -> Result<(), Error> {
    match network {
        Network::Custom(n) if !(12..=15).contains(&n) => Err(Error::InvalidNetwork(n)),
        _ => Ok(()),
    }
}

/// Encode DID components into a DID:BTCR2 identifier string
///
/// An out-of-range [`Network::Custom`] is rejected with
/// [`Error::InvalidNetwork`], as [`DidComponents::new`] rejects it, rather
/// than masked to four bits: `Custom(7)` would otherwise encode a reserved
/// network value and `Custom(16)` would encode as mainnet.
///
/// # Arguments
///
/// * `version` - Specification version (only version 1 is defined)
/// * `network` - Bitcoin network
/// * `id_type` - Identifier type (carries the genesis public key or hash)
///
/// # Returns
///
/// * `Ok(String)` - The encoded DID identifier
/// * `Err(Error)` - If encoding fails
fn encode_did_identifier(
    version: DidVersion,
    network: Network,
    id_type: IdType,
) -> Result<String, Error> {
    check_custom_network(network)?;

    let key_bytes;
    let genesis_bytes = match &id_type {
        IdType::Key(key) => {
            key_bytes = key.serialize();
            &key_bytes[..]
        }
        IdType::External(Sha256Hash(hash)) => &hash[..],
    };

    // Build the data payload
    let mut data = Vec::with_capacity(1 + genesis_bytes.len());

    // First byte: version (high nibble) + network (low nibble)
    let version_nibble = (u8::from(version) - 1) & 0x0F; // Version - 1, mask to 4 bits
    let network_nibble = u8::from(network) & 0x0F; // Mask to 4 bits
    let version_network_byte = (version_nibble << 4) | network_nibble;
    data.push(version_network_byte);

    // Add genesis bytes
    data.extend_from_slice(genesis_bytes);

    // Encode with bech32m
    let bech32_part = encode(id_type.hrp(), &data)?;

    // Construct full DID
    Ok(format!("{DID_BTCR2_PREFIX}{bech32_part}"))
}

/// The identifier failure behind a classified `INVALID_DID`, for in-crate
/// tests that assert which parse rule failed. Panics when `err` has none as
/// its source: a `METHOD_NOT_SUPPORTED` has no source.
#[cfg(test)]
pub(crate) fn identifier_cause(err: &Btcr2Error) -> &Error {
    std::error::Error::source(err)
        .and_then(|source| source.downcast_ref::<Error>())
        .unwrap_or_else(|| panic!("no identifier failure behind {err:?}"))
}

#[cfg(test)]
mod tests {
    use super::identifier_test_support::*;
    use super::pinned_key_based_spec_example_tests::KEY_BASED_DID;
    use super::pinned_mutinynet_vector_tests::MUTINYNET_DID;
    use super::*;

    impl From<&[u8]> for IdType {
        fn from(bytes: &[u8]) -> Self {
            match bytes.len() {
                PUBLIC_KEY_SIZE => IdType::Key(PublicKey::from_slice(bytes).unwrap()),
                SHA256_HASH_LEN => IdType::External(Sha256Hash(bytes.try_into().unwrap())),
                _ => unreachable!(),
            }
        }
    }

    /// Returns a valid 33-byte compressed secp256k1 public key (derived from
    /// secret key = [0x01; 32]). Required because parse-time curve-point
    /// validation rejects the previously-used all-zero placeholder.
    fn valid_secp256k1_pubkey_bytes() -> [u8; PUBLIC_KEY_SIZE] {
        let secp = secp256k1::Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[1u8; 32])
            .expect("0x01..0x01 is a valid secp256k1 secret key");
        sk.public_key(&secp).serialize()
    }

    /// Every row of the spec's network-value table (algorithms.md, Table 1)
    /// maps in both directions, and every value outside the accepted rows is
    /// rejected with the value it was given.
    #[test]
    fn test_network_conversion() {
        let named = [
            (0u8, Network::Mainnet),
            (1, Network::Signet),
            (2, Network::Regtest),
            (3, Network::TestnetV3),
            (4, Network::TestnetV4),
            (5, Network::Mutinynet),
        ];
        for (value, network) in named {
            assert_eq!(
                Network::try_from(value).unwrap(),
                network,
                "network value {value} decodes to {network:?}"
            );
            assert_eq!(
                u8::from(network),
                value,
                "{network:?} encodes to network value {value}"
            );
        }

        // The custom networks, both directions.
        for value in 12..=15u8 {
            assert_eq!(Network::try_from(value).unwrap(), Network::Custom(value));
            assert_eq!(u8::from(Network::Custom(value)), value);
        }

        // Reserved 6..=11, and every value that does not fit the nibble.
        for value in (6..=11u8).chain(16..=u8::MAX) {
            assert!(
                matches!(
                    Network::try_from(value).as_ref().map_err(identifier_cause),
                    Err(Error::InvalidNetwork(v)) if *v == value
                ),
                "network value {value} must be rejected as InvalidNetwork"
            );
        }
    }

    /// Every named network maps to the bitcoin crate's address network
    /// (testnet4 shares testnet3's `Testnet`), and no custom network has one.
    #[test]
    fn bitcoin_network_conversion_covers_every_network() {
        use esploda::bitcoin::Network as BitcoinNetwork;

        let named = [
            (Network::Mainnet, BitcoinNetwork::Bitcoin),
            (Network::Signet, BitcoinNetwork::Signet),
            (Network::Regtest, BitcoinNetwork::Regtest),
            (Network::TestnetV3, BitcoinNetwork::Testnet),
            (Network::TestnetV4, BitcoinNetwork::Testnet),
            (Network::Mutinynet, BitcoinNetwork::Signet),
        ];
        for (network, expected) in named {
            assert_eq!(
                network.bitcoin_network(),
                Some(expected),
                "{network:?} maps to {expected:?}"
            );
        }

        for value in 12..=15u8 {
            assert_eq!(
                Network::Custom(value).bitcoin_network(),
                None,
                "custom network {value} has no Bitcoin network"
            );
        }
    }

    #[test]
    fn test_id_type_hrps() {
        // `IdType::Key` now stores a validated PublicKey, so the helper needs a
        // real curve point rather than the former all-zero placeholder.
        let key = IdType::from(&valid_secp256k1_pubkey_bytes()[..]);
        assert_eq!(key.hrp(), "k");

        let hash = IdType::from(&[0_u8; SHA256_HASH_LEN][..]);
        assert_eq!(hash.hrp(), "x");
    }

    #[test]
    fn test_encode_decode_key_based() {
        // Encode->parse round-trip requires a valid curve point,
        // because parse-time validation now rejects non-curve-point payloads.
        let key = IdType::from(&valid_secp256k1_pubkey_bytes()[..]);

        let did_str = encode_did_identifier(DidVersion::One, Network::Mainnet, key).unwrap();

        assert!(did_str.starts_with("did:btcr2:k1"));

        let components = parse_did_identifier(&did_str).unwrap();
        assert_eq!(u8::from(components.version), 1);
        assert_eq!(components.network, Network::Mainnet);
        assert_eq!(components.id_type, key);
    }

    #[test]
    fn did_with_non_curve_point_payload_is_rejected() {
        // a DID with HRP=`k` and a 33-byte payload that is
        // length-correct but is NOT a valid secp256k1 curve point must be
        // rejected at parse time. Previously, parsing stored the raw bytes and
        // a later key access re-parsed them, risking an attacker-controlled
        // panic on the resolve happy path; `IdType::Key` now holds a validated
        // key, so a non-curve-point payload cannot enter a `Did` at all.

        // Construct a payload of 33 zero bytes. The secp256k1 library
        // rejects the all-zero key (it is not on the curve).
        let bad_payload = [0u8; PUBLIC_KEY_SIZE];

        // A version-1 mainnet first byte, then the 33 payload bytes.
        let did_str = bech32m_did(HRP_KEY, &mainnet_payload(&bad_payload));

        // Must fail to parse — and specifically with InvalidPublicKeyPoint.
        let err = did_str
            .parse::<Did>()
            .expect_err("non-curve-point payload must be rejected at parse time");
        assert_eq!(err.code(), crate::error::ErrorCode::InvalidDid, "{err:?}");
        assert!(
            matches!(identifier_cause(&err), Error::InvalidPublicKeyPoint(_)),
            "expected InvalidPublicKeyPoint, got: {err:?}"
        );
    }

    #[test]
    fn test_encode_decode_external() {
        let hash = IdType::from(&[255_u8; SHA256_HASH_LEN][..]);

        let did = encode_did_identifier(DidVersion::One, Network::Signet, hash).unwrap();

        assert!(did.starts_with("did:btcr2:x1"));

        let components = parse_did_identifier(&did).unwrap();
        assert_eq!(u8::from(components.version), 1);
        assert_eq!(components.network, Network::Signet);
        assert_eq!(components.id_type, hash);
    }

    /// A well-formed DID of another method is `MethodNotSupported`, naming the
    /// method; a string that is not a DID at all is `InvalidDidFormat`. Both
    /// are typed errors, never a panic.
    #[test]
    fn test_invalid_prefix() {
        match parse_did_identifier("did:example:123") {
            Err(Error::MethodNotSupported(m)) if m == "example" => {}
            other => panic!("expected MethodNotSupported(\"example\"), got {other:?}"),
        }

        // the old on-wire prefix `did:btc1:` is hard-rejected with a typed
        // error (no back-compat acceptance path), never a panic.
        let legacy = parse_did_identifier(
            "did:btc1:k1qqpuwwde82nennsavvf0lqfnlvx7frrgzs57lchr02q8mz49qzaaxmqphnvcx",
        );
        match legacy {
            Err(Error::MethodNotSupported(m)) if m == "btc1" => {}
            other => panic!("expected MethodNotSupported(\"btc1\"), got {other:?}"),
        }

        match parse_did_identifier("not-a-did") {
            Err(Error::InvalidDidFormat(_)) => {}
            other => panic!("expected InvalidDidFormat for not-a-did, got {other:?}"),
        }
    }

    /// One row per DID Core §3.1 ABNF rule, through the generic syntax pass:
    /// the `did:` prefix, `method-name = 1*(%x61-7A / DIGIT)`,
    /// `method-specific-id = *( *idchar ":" ) 1*idchar`, `pct-encoded`, and
    /// the `/ ? #` delimiters that turn a DID into a DID URL.
    #[test]
    fn did_syntax_rows_follow_the_did_core_abnf() {
        #[derive(Debug)]
        enum Expected {
            Did(&'static str, &'static str),
            DidUrl,
            Invalid,
        }
        use Expected::*;

        const K1: &str =
            "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";
        let rows = [
            (K1, Did("btcr2", &K1[DID_BTCR2_PREFIX.len()..])),
            ("not-a-did", Invalid),
            ("did:example", Invalid),
            ("did:example:", Invalid),
            ("did::abc", Invalid),
            ("did:Example:x", Invalid),
            ("did:ex ample:x", Invalid),
            ("did:example:a b", Invalid),
            ("did:example:a:b", Did("example", "a:b")),
            ("did:example::b", Did("example", ":b")),
            ("did:example:a:", Invalid),
            ("did:example:%3A", Did("example", "%3A")),
            ("did:example:%3G", Invalid),
            ("did:example:%3", Invalid),
            ("did:example:%", Invalid),
            ("did:example:abc/path", DidUrl),
            ("did:example:abc?service=files", DidUrl),
            ("did:example:abc#key-0", DidUrl),
            ("did:example:/path", Invalid),
        ];
        for (input, expected) in rows {
            let got = parse_did_syntax(input);
            match (&expected, &got) {
                (
                    Did(method, msid),
                    Ok(DidSyntax::Did {
                        method: m,
                        method_specific_id: id,
                    }),
                ) => {
                    assert_eq!(m, method, "{input}: method");
                    assert_eq!(id, msid, "{input}: method-specific-id");
                }
                (DidUrl, Ok(DidSyntax::DidUrl)) => {}
                (Invalid, Err(Error::InvalidDidFormat(_))) => {}
                _ => panic!("{input}: expected {expected:?}, got {got:?}"),
            }
        }
    }

    /// `is_did_url` is true exactly when the syntax parser finds a DID URL: a
    /// valid DID followed by a path, query or fragment. A bare DID, a string
    /// that is not a DID, and a path after an invalid DID are not DID URLs.
    #[test]
    fn is_did_url_matches_the_did_syntax_parser() {
        const K1: &str =
            "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";
        let k1_with_path = format!("{K1}/x");
        let rows: [(&str, bool); 11] = [
            ("did:example:abc/path", true),
            ("did:example:abc?service=files", true),
            ("did:example:abc#key-0", true),
            (&k1_with_path, true),
            ("did:example:abc", false),
            (K1, false),
            ("did:BAD:x/y", false),
            ("did:example:/path", false),
            ("did:example:a:/path", false),
            ("not a did", false),
            ("", false),
        ];
        for (input, expected) in rows {
            assert_eq!(is_did_url(input), expected, "{input}");
            assert_eq!(
                is_did_url(input),
                matches!(parse_did_syntax(input), Ok(DidSyntax::DidUrl)),
                "{input}: agrees with the parser"
            );
        }
        assert!(
            K1.parse::<Did>().is_ok(),
            "the bare DID in the table parses as a DID"
        );
        assert!(
            k1_with_path.parse::<Did>().is_err(),
            "a DID URL never parses as a DID"
        );
    }

    /// A well-formed DID whose method is not `btcr2` fails at the method
    /// check: the parser's failure carries the method name found, and the
    /// `METHOD_NOT_SUPPORTED` the public parse returns names it in its detail
    /// sentence and has no source.
    #[test]
    fn unsupported_method_is_reported_by_name() {
        match parse_did_identifier("did:unsupported:123456789abcdefghi") {
            Err(Error::MethodNotSupported(m)) => assert_eq!(m, "unsupported"),
            other => panic!("expected MethodNotSupported, got {other:?}"),
        }
        let err = "did:unsupported:123456789abcdefghi"
            .parse::<Did>()
            .expect_err("another method");
        assert_eq!(err.code(), crate::error::ErrorCode::MethodNotSupported);
        assert_eq!(err.detail(), "DID method `unsupported` is not supported");
        assert!(std::error::Error::source(&err).is_none(), "{err:?}");
    }

    /// A path, query or fragment after a valid method-specific-id is a DID
    /// URL, reported as `DidUrl`; a pct-encoded triplet passes the generic
    /// syntax and fails the btcr2 bech32 decode instead, so it is neither
    /// `DidUrl` nor `MethodNotSupported`.
    #[test]
    fn did_url_inputs_are_distinguished_from_malformed_dids() {
        const K1: &str =
            "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";
        for suffix in ["/path", "?service=files", "#key-0"] {
            let input = format!("{K1}{suffix}");
            match parse_did_identifier(&input) {
                Err(Error::DidUrl) => {}
                other => panic!("{input}: expected DidUrl, got {other:?}"),
            }
        }

        let input = format!("{K1}%3A");
        match parse_did_identifier(&input) {
            Err(Error::DidUrl) | Err(Error::MethodNotSupported(_)) | Ok(_) => {
                panic!("{input}: a pct-encoded suffix must fail the btcr2 decode")
            }
            Err(_) => {}
        }
    }

    #[test]
    fn test_invalid_genesis_length() {
        let encoded = bech32_rust::encode(HRP_KEY, b"foo").unwrap();
        let dr: DecodedResult = decode(encoded).unwrap();

        let id_type = id_type_from_decoded(&dr);
        assert!(matches!(id_type, Err(Error::InvalidGenesisLength(_, _))));
    }

    #[test]
    fn test_custom_network() {
        // Every custom value 12..=15 decodes as Custom.
        // Encode->parse round-trip requires a valid curve point.
        let key = IdType::from(&valid_secp256k1_pubkey_bytes()[..]);
        for n in 12..=15u8 {
            let did = encode_did_identifier(DidVersion::One, Network::Custom(n), key).unwrap();
            let components = parse_did_identifier(&did).unwrap();
            assert_eq!(components.network, Network::Custom(n));
        }

        // Reserved (6..=11) nibbles are typed-rejected.
        for n in [6u8, 11] {
            assert!(
                matches!(
                    Network::try_from(n).as_ref().map_err(identifier_cause),
                    Err(Error::InvalidNetwork(m)) if *m == n
                ),
                "network nibble {n} must be rejected as InvalidNetwork"
            );
        }
    }

    /// A hand-built out-of-range `Network::Custom` cannot enter a
    /// validated `DidComponents` — `new` rejects it with `InvalidNetwork`.
    /// This is the encode-side gate for the spec's reserved network values
    /// (`6..=11`), which must not be encoded until the spec assigns them.
    #[test]
    fn did_components_new_rejects_out_of_range_custom_network() {
        let key = IdType::from(&valid_secp256k1_pubkey_bytes()[..]);
        assert!(
            matches!(
                DidComponents::new(DidVersion::One, Network::Custom(200), key)
                    .as_ref()
                    .map_err(identifier_cause),
                Err(Error::InvalidNetwork(200))
            ),
            "Custom(200) must be rejected by DidComponents::new"
        );
        for n in 6u8..=11 {
            assert!(
                matches!(
                    DidComponents::new(DidVersion::One, Network::Custom(n), key)
                        .as_ref()
                        .map_err(identifier_cause),
                    Err(Error::InvalidNetwork(m)) if *m == n
                ),
                "reserved network nibble {n} must be rejected on encode"
            );
        }
        assert!(
            matches!(
                DidComponents::new(DidVersion::One, Network::Custom(16), key)
                    .as_ref()
                    .map_err(identifier_cause),
                Err(Error::InvalidNetwork(16))
            ),
            "Custom(16) must be rejected by DidComponents::new"
        );
        // And an in-range Custom is accepted, including both ends of 12..=15.
        for n in [12u8, 13, 15] {
            assert!(DidComponents::new(DidVersion::One, Network::Custom(n), key).is_ok());
        }
    }

    /// The encoder rejects an out-of-range `Network::Custom` itself, with the
    /// error `DidComponents::new` uses, instead of masking it to four bits:
    /// `Custom(7)` would encode the reserved network value 7, and
    /// `Custom(16)` would encode as mainnet (value 0).
    #[test]
    fn encode_did_identifier_rejects_out_of_range_custom_network() {
        let key = IdType::from(&valid_secp256k1_pubkey_bytes()[..]);
        for n in [6u8, 7, 11, 16, 200] {
            let result = encode_did_identifier(DidVersion::One, Network::Custom(n), key);
            assert!(
                matches!(result, Err(Error::InvalidNetwork(m)) if m == n),
                "Custom({n}) must be rejected by the encoder as InvalidNetwork({n}), got {result:?}"
            );
        }

        // An in-range Custom encodes, and decodes back to the same network.
        for n in [12u8, 15] {
            let did = encode_did_identifier(DidVersion::One, Network::Custom(n), key)
                .unwrap_or_else(|e| panic!("Custom({n}) encodes: {e}"));
            let components = parse_did_identifier(&did).expect("an encoded Custom DID parses");
            assert_eq!(components.network(), Network::Custom(n));
        }
    }

    /// Migrated from the former public `parse_did_identifier` doctest
    /// (now private). Pins the same fixed-string decode assertions.
    #[test]
    fn parse_did_identifier_decodes_key_based() {
        let did = "did:btcr2:k1qqpuwwde82nennsavvf0lqfnlvx7frrgzs57lchr02q8mz49qzaaxmqphnvcx";
        let components = parse_did_identifier(did).unwrap();

        assert_eq!(components.version(), DidVersion::One);
        assert_eq!(components.network(), Network::Mainnet);
        assert!(matches!(components.id_type(), IdType::Key(_)));
    }

    // ---- parse-edge negative tests -----------------
    //
    // Bech32m identifiers are attacker-supplied strings; malformed inputs must
    // fail closed with a typed error, never a panic. Variants confirmed against
    // source: version-nibble -> InvalidVersion (`DidVersion::try_from`, reached
    // through `parse_did_identifier`'s `version.try_into()`), malformed bech32
    // -> Bech32 (the `decode` call in `parse_did_identifier`),
    // from_sha256_hash wrong length -> InvalidGenesisLength, as on the
    // bech32-decode length path in `IdType::try_from`: both are genesis bytes
    // of the wrong length.

    /// A first byte with a non-zero high nibble decodes to version >= 2
    /// (`version = (high_nibble) + 1` in `parse_did_identifier`), which
    /// `DidVersion::try_from` rejects as `InvalidVersion`. The payload is a
    /// VALID curve point so parsing reaches the version check AFTER
    /// `IdType::try_from` succeeds.
    #[test]
    fn test_id_type_rejects_invalid_version() {
        let key = valid_secp256k1_pubkey_bytes();
        // High nibble 1 -> version 2; low nibble 0 -> Mainnet.
        let did_str = bech32m_did(HRP_KEY, &did_payload(version_network_byte(1, 0), &key));

        let result = parse_did_identifier(&did_str);
        assert!(
            matches!(result, Err(Error::InvalidVersion(_))),
            "version >= 2 must be rejected, got {result:?}"
        );
    }

    /// A `did:btcr2:` string whose bech32 body has a corrupted checksum
    /// fails at the `decode` call in `parse_did_identifier` -> `Error::Bech32`. Mirrors
    /// `test_invalid_prefix`'s shape but drives the bech32 decode path, not the
    /// prefix path.
    #[test]
    fn test_from_str_rejects_malformed_bech32() {
        // Valid prefix + valid HRP `k1`, but the payload/checksum is corrupt.
        let result = parse_did_identifier("did:btcr2:k1qqqqqqqqqqqqqqqqqqqqqqqqqqq");
        assert!(
            matches!(result, Err(Error::Bech32(_))),
            "malformed bech32 must be rejected as Bech32, got {result:?}"
        );
    }

    /// The spec requires the `method-specific-id` to be lowercase on decode.
    /// Bech32 permits an all-uppercase encoding of the same string (BIP-173
    /// case-insensitivity), but did:btcr2 does not: the uppercased and the
    /// mixed-case forms of a valid identifier are both rejected, and the
    /// lowercase form still parses.
    #[test]
    fn parse_did_identifier_rejects_uppercase_method_specific_id() {
        let did = "did:btcr2:k1qqpuwwde82nennsavvf0lqfnlvx7frrgzs57lchr02q8mz49qzaaxmqphnvcx";
        assert!(parse_did_identifier(did).is_ok());

        let body = &did[DID_BTCR2_PREFIX.len()..];
        let upper = format!("{DID_BTCR2_PREFIX}{}", body.to_uppercase());
        let result = parse_did_identifier(&upper);
        assert!(
            matches!(result, Err(Error::InvalidDidFormat(ref m)) if m.contains("lowercase")),
            "an all-uppercase method-specific-id must be rejected, got {result:?}"
        );

        let mut mixed = body.to_owned();
        mixed.replace_range(3..4, &body[3..4].to_uppercase());
        let mixed = format!("{DID_BTCR2_PREFIX}{mixed}");
        let result = parse_did_identifier(&mixed);
        assert!(
            matches!(result, Err(Error::InvalidDidFormat(ref m)) if m.contains("lowercase")),
            "a mixed-case method-specific-id must be rejected, got {result:?}"
        );
    }

    /// `IdType::from_sha256_hash` with a wrong-length slice is `INVALID_DID`
    /// whose cause is `InvalidGenesisLength` with the slice's length and 32,
    /// as when an `x` identifier decodes to genesis bytes of the wrong length.
    #[test]
    fn test_from_sha256_hash_rejects_wrong_length() {
        for len in [0, 31, 33] {
            let err = IdType::from_sha256_hash(&vec![0u8; len]).expect_err("not 32 bytes");
            assert_eq!(err.code(), crate::error::ErrorCode::InvalidDid, "{err:?}");
            assert!(
                matches!(identifier_cause(&err), Error::InvalidGenesisLength(l, 32) if *l == len),
                "a {len}-byte slice must be rejected as InvalidGenesisLength({len}, 32), got {err:?}"
            );
            assert_eq!(
                identifier_cause(&err).to_string(),
                format!("invalid genesis bytes length: {len} (expected 32)")
            );
        }
        assert!(IdType::from_sha256_hash(&[0u8; SHA256_HASH_LEN]).is_ok());
    }

    /// `Did::public_key` returns `None` for an External (`x1…`) id —
    /// there is no genesis public key for an external identifier. Positive-shape
    /// assertion pinning the discriminated behavior of `Did::public_key`.
    #[test]
    fn test_public_key_none_for_external_id() {
        let hash = IdType::from(&[0xAB_u8; SHA256_HASH_LEN][..]);
        let did_str = encode_did_identifier(DidVersion::One, Network::Signet, hash)
            .expect("external id encodes");
        let did: Did = did_str.parse().expect("external DID parses");
        assert!(
            did.public_key().is_none(),
            "an External id must have no genesis public key"
        );
    }

    // ---- checksum constant and decode rejections -----------------
    //
    // `KEY_BASED_DID` and `MUTINYNET_DID` are the spec's key-based example
    // (the generator point on mainnet) and its external example (on
    // mutinynet), both Bech32m.

    /// The same payload as `KEY_BASED_DID` under the BIP173 checksum
    /// constant 1. It parsed as a mainnet DID before decoding checked which
    /// constant the checksum matched.
    const KEY_BASED_BECH32_PROBE: &str =
        "did:btcr2:k1qqp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqz8x9qc";

    /// The same payload as `MUTINYNET_DID` under the BIP173 checksum
    /// constant 1.
    const EXTERNAL_BECH32: &str =
        "did:btcr2:x1qhjw6jnhwcyu5wau4x0cpwvz74c3g82c3uaehqpaf7lzfgmnwsd7s58t93h";

    /// The test-only checksum arithmetic reproduces the vendored Bech32m
    /// encoder on both spec examples, so a string it builds under another
    /// constant or over an edited data part differs from a real encoding only
    /// where the test edits it.
    #[test]
    fn checksum_arithmetic_reproduces_the_bech32m_encoder() {
        for did in [KEY_BASED_DID, MUTINYNET_DID] {
            assert_eq!(rechecksummed_did(did, BECH32M_CONST, |_| {}), did);
        }
    }

    /// The method-specific-id MUST be Bech32m (did-btcr2/src/algorithms.md:60,
    /// :97). The decoder accepts a Bech32 (constant 1) checksum too, so the
    /// identifier check is what rejects it, with `NotBech32m`; the Bech32m
    /// string for the same payload parses.
    #[test]
    fn bech32_checksum_is_rejected_and_bech32m_is_accepted() {
        let derived = rechecksummed_did(KEY_BASED_DID, BECH32_CONST, |_| {});
        assert_eq!(
            derived, KEY_BASED_BECH32_PROBE,
            "the probe is the key-based spec example re-checksummed with constant 1"
        );

        let probe_part = &KEY_BASED_BECH32_PROBE[DID_BTCR2_PREFIX.len()..];
        let decoded = decode(probe_part).expect("the decoder accepts a Bech32 checksum");
        assert_eq!(decoded.encoding, Encoding::Bech32);

        let result = parse_did_identifier(KEY_BASED_BECH32_PROBE);
        assert!(
            matches!(result, Err(Error::NotBech32m)),
            "a Bech32 checksum must be rejected as NotBech32m, got {result:?}"
        );
        let result = KEY_BASED_BECH32_PROBE.parse::<Did>();
        assert!(
            matches!(
                result.as_ref().map_err(identifier_cause),
                Err(Error::NotBech32m)
            ),
            "a Bech32 checksum must be rejected as NotBech32m through FromStr, got {result:?}"
        );

        let derived = rechecksummed_did(MUTINYNET_DID, BECH32_CONST, |_| {});
        assert_eq!(
            derived, EXTERNAL_BECH32,
            "the external spec example re-checksummed with constant 1"
        );
        let result = parse_did_identifier(EXTERNAL_BECH32);
        assert!(
            matches!(result, Err(Error::NotBech32m)),
            "a Bech32 checksum must be rejected as NotBech32m, got {result:?}"
        );
        let result = EXTERNAL_BECH32.parse::<Did>();
        assert!(
            matches!(
                result.as_ref().map_err(identifier_cause),
                Err(Error::NotBech32m)
            ),
            "a Bech32 checksum must be rejected as NotBech32m through FromStr, got {result:?}"
        );

        let components =
            parse_did_identifier(KEY_BASED_DID).expect("the Bech32m spec example parses");
        assert_eq!(components.version(), DidVersion::One);
        assert_eq!(components.network(), Network::Mainnet);
        assert!(matches!(components.id_type(), IdType::Key(_)));
        parse_did_identifier(MUTINYNET_DID).expect("the Bech32m external spec example parses");
    }

    /// The HRP MUST be `k` or `x` (did-btcr2/src/algorithms.md:104); any other
    /// HRP over a well-formed key payload is `InvalidHrp`, naming it.
    #[test]
    fn hrp_other_than_k_or_x_is_rejected() {
        let data = mainnet_payload(&valid_secp256k1_pubkey_bytes());
        for hrp in ["y", "bc", "kk"] {
            let did = bech32m_did(hrp, &data);
            let result = parse_did_identifier(&did);
            assert!(
                matches!(&result, Err(Error::InvalidHrp(h)) if h == hrp),
                "HRP {hrp:?} must be rejected as InvalidHrp, got {result:?}"
            );
        }

        let did = bech32m_did(HRP_KEY, &data);
        let components = parse_did_identifier(&did).expect("the same payload under HRP k parses");
        assert!(matches!(components.id_type(), IdType::Key(_)));
    }

    /// Decoding errors raise `INVALID_DID` (did-btcr2/src/algorithms.md:91,
    /// :97): a Bech32m string with no data part decodes, but carries no
    /// version/network byte and no genesis bytes.
    #[test]
    fn empty_data_part_is_rejected() {
        for hrp in [HRP_KEY, HRP_EXTERNAL] {
            let did = bech32m_did(hrp, &[]);
            let result = parse_did_identifier(&did);
            assert!(
                matches!(&result, Err(Error::InvalidDidFormat(m)) if m == "No data in DID identifier"),
                "an empty data part under HRP {hrp:?} must be rejected, got {result:?}"
            );
        }
    }

    /// Under HRP `k` the genesis bytes MUST be a 33-byte compressed public key
    /// (did-btcr2/src/algorithms.md:106); one byte short or long is
    /// `InvalidGenesisLength(actual, 33)`.
    #[test]
    fn hrp_k_genesis_bytes_other_than_33_are_rejected() {
        for (genesis, actual) in [(&[0x02u8; 32][..], 32usize), (&[0x02u8; 34][..], 34)] {
            let did = bech32m_did(HRP_KEY, &mainnet_payload(genesis));
            let result = parse_did_identifier(&did);
            assert!(
                matches!(result, Err(Error::InvalidGenesisLength(a, 33)) if a == actual),
                "a {actual}-byte key payload must be rejected as InvalidGenesisLength({actual}, 33), got {result:?}"
            );
        }

        let did = bech32m_did(HRP_KEY, &mainnet_payload(&valid_secp256k1_pubkey_bytes()));
        let components = parse_did_identifier(&did).expect("a 33-byte key payload parses");
        assert!(matches!(components.id_type(), IdType::Key(_)));
    }

    /// Under HRP `x` the genesis bytes MUST be a 32-byte hash
    /// (did-btcr2/src/algorithms.md:108); one byte short or long is
    /// `InvalidGenesisLength(actual, 32)`.
    #[test]
    fn hrp_x_genesis_bytes_other_than_32_are_rejected() {
        for (genesis, actual) in [(&[0xabu8; 31][..], 31usize), (&[0xabu8; 33][..], 33)] {
            let did = bech32m_did(HRP_EXTERNAL, &mainnet_payload(genesis));
            let result = parse_did_identifier(&did);
            assert!(
                matches!(result, Err(Error::InvalidGenesisLength(a, 32)) if a == actual),
                "a {actual}-byte hash payload must be rejected as InvalidGenesisLength({actual}, 32), got {result:?}"
            );
        }

        let did = bech32m_did(HRP_EXTERNAL, &mainnet_payload(&[0xab; 32]));
        let components = parse_did_identifier(&did).expect("a 32-byte hash payload parses");
        assert!(matches!(components.id_type(), IdType::External(_)));
    }

    /// Reserved network values MUST be rejected on decode
    /// (did-btcr2/src/algorithms.md:102). A well-formed key payload behind a
    /// reserved network nibble fails through `parse_did_identifier` and through
    /// `FromStr`, not only through `Network::try_from`.
    #[test]
    fn reserved_network_nibble_is_rejected_through_parse() {
        let key = valid_secp256k1_pubkey_bytes();
        let did_for =
            |nibble: u8| bech32m_did(HRP_KEY, &did_payload(version_network_byte(0, nibble), &key));

        for n in 6u8..=11 {
            let did = did_for(n);
            let result = parse_did_identifier(&did);
            assert!(
                matches!(result, Err(Error::InvalidNetwork(m)) if m == n),
                "reserved network nibble {n} must be rejected as InvalidNetwork({n}), got {result:?}"
            );
            let result = did.parse::<Did>();
            assert!(
                matches!(
                    result.as_ref().map_err(identifier_cause),
                    Err(Error::InvalidNetwork(m)) if *m == n
                ),
                "reserved network nibble {n} must be rejected through FromStr, got {result:?}"
            );
        }

        let components = parse_did_identifier(&did_for(5)).expect("network nibble 5 parses");
        assert_eq!(components.network(), Network::Mutinynet);
        let components = parse_did_identifier(&did_for(12)).expect("network nibble 12 parses");
        assert_eq!(components.network(), Network::Custom(12));
    }

    /// On decode, an incomplete final group MUST be all zeros
    /// (did-btcr2/src/algorithms.md:60, footnote 3). The key-based spec
    /// example has 55 data symbols (275 bits = 34 bytes + 3 pad bits) and the
    /// external one 53 (265 bits = 33 bytes + 1 pad bit); setting any pad bit
    /// and re-checksumming with Bech32m is a `BitConversionError`.
    #[test]
    fn non_zero_padding_bits_are_rejected() {
        for bit in [1u8, 2, 4] {
            let did = rechecksummed_did(KEY_BASED_DID, BECH32M_CONST, |s| {
                assert_eq!(s.len(), 55);
                *s.last_mut().expect("non-empty data part") |= bit;
            });
            let result = parse_did_identifier(&did);
            assert!(
                matches!(result, Err(Error::Bech32(Bech32Error::BitConversionError))),
                "key-based pad bit {bit} set must be rejected, got {result:?}"
            );
        }

        let did = rechecksummed_did(MUTINYNET_DID, BECH32M_CONST, |s| {
            assert_eq!(s.len(), 53);
            *s.last_mut().expect("non-empty data part") |= 1;
        });
        let result = parse_did_identifier(&did);
        assert!(
            matches!(result, Err(Error::Bech32(Bech32Error::BitConversionError))),
            "external pad bit set must be rejected, got {result:?}"
        );

        let unedited = rechecksummed_did(KEY_BASED_DID, BECH32M_CONST, |_| {});
        parse_did_identifier(&unedited).expect("the unedited key-based re-checksum parses");
        let unedited = rechecksummed_did(MUTINYNET_DID, BECH32M_CONST, |_| {});
        parse_did_identifier(&unedited).expect("the unedited external re-checksum parses");
    }

    /// On decode, an incomplete final group MUST be 4 bits or fewer
    /// (did-btcr2/src/algorithms.md:60, footnote 3). Two extra zero symbols on
    /// the key-based spec example give 57 symbols = 285 bits = 35 bytes + 5
    /// bits, a final group of 5 bits, which is a `BitConversionError`. One
    /// extra symbol would not do: 56 symbols = 280 bits decode to 35 whole
    /// bytes and reach `InvalidGenesisLength` instead.
    #[test]
    fn final_group_of_five_bits_is_rejected() {
        let did = rechecksummed_did(KEY_BASED_DID, BECH32M_CONST, |s| s.extend([0, 0]));
        let result = parse_did_identifier(&did);
        assert!(
            matches!(result, Err(Error::Bech32(Bech32Error::BitConversionError))),
            "a final group of 5 bits must be rejected, got {result:?}"
        );
    }
}

/// Builders the identifier tests share: BIP173/BIP350 checksum arithmetic
/// for a string the vendored encoder cannot produce (a Bech32 (constant 1)
/// checksum, or a Bech32m checksum over a data part that is not a whole
/// number of bytes), and the payload bytes and Bech32m strings of
/// hand-built identifiers.
#[cfg(test)]
mod identifier_test_support {
    use super::{DID_BTCR2_PREFIX, encode};

    /// The BIP173 (Bech32) checksum constant.
    pub(super) const BECH32_CONST: u32 = 1;

    /// The BIP350 (Bech32m) checksum constant.
    pub(super) const BECH32M_CONST: u32 = 0x2bc_830a3;

    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];

    fn polymod(values: &[u8]) -> u32 {
        let mut chk: u32 = 1;
        for value in values {
            let b = chk >> 25;
            chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*value);
            for (i, g) in GEN.iter().enumerate() {
                if (b >> i) & 1 == 1 {
                    chk ^= g;
                }
            }
        }
        chk
    }

    fn hrp_expand(hrp: &str) -> Vec<u8> {
        let mut out: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
        out.push(0);
        out.extend(hrp.bytes().map(|c| c & 31));
        out
    }

    /// The HRP and the 5-bit data symbols of a Bech32 string, without its
    /// six checksum symbols. The checksum itself is not verified.
    pub(super) fn data_symbols(bech32_part: &str) -> (String, Vec<u8>) {
        let (hrp, rest) = bech32_part
            .rsplit_once('1')
            .expect("a bech32 string has a '1' separator");
        let symbols = rest
            .bytes()
            .map(|c| {
                let pos = CHARSET
                    .iter()
                    .position(|&x| x == c)
                    .unwrap_or_else(|| panic!("{:?} is not a bech32 character", c as char));
                u8::try_from(pos).expect("a charset index fits in u8")
            })
            .collect::<Vec<u8>>();
        let data_len = symbols
            .len()
            .checked_sub(6)
            .expect("a bech32 string has six checksum symbols");
        (hrp.to_string(), symbols[..data_len].to_vec())
    }

    /// `hrp` and the 5-bit `data` symbols, with a checksum under `constant`.
    pub(super) fn checksummed(hrp: &str, data: &[u8], constant: u32) -> String {
        let mut values = hrp_expand(hrp);
        values.extend_from_slice(data);
        values.extend_from_slice(&[0; 6]);
        let pm = polymod(&values) ^ constant;
        let checksum = (0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8);
        let body: String = data
            .iter()
            .copied()
            .chain(checksum)
            .map(|s| CHARSET[usize::from(s)] as char)
            .collect();
        format!("{hrp}1{body}")
    }

    /// `did` with its data symbols passed through `edit` and re-checksummed
    /// under `constant`.
    pub(super) fn rechecksummed_did(
        did: &str,
        constant: u32,
        edit: impl FnOnce(&mut Vec<u8>),
    ) -> String {
        let bech32_part = did
            .strip_prefix(DID_BTCR2_PREFIX)
            .expect("a did:btcr2 string");
        let (hrp, mut symbols) = data_symbols(bech32_part);
        edit(&mut symbols);
        format!(
            "{DID_BTCR2_PREFIX}{}",
            checksummed(&hrp, &symbols, constant)
        )
    }

    /// A `did:btcr2:` string carrying `bytes` under `hrp`, Bech32m-encoded by
    /// the vendored encoder. Neither the HRP nor the payload is validated.
    pub(super) fn bech32m_did(hrp: &str, bytes: &[u8]) -> String {
        format!(
            "{DID_BTCR2_PREFIX}{}",
            encode(hrp, bytes).expect("hrp and bytes are valid bech32m inputs")
        )
    }

    /// The first payload byte from its two nibbles, as `parse_did_identifier`
    /// reads it. This is the only place the tests write the version/network
    /// nibble layout, so a change to the layout changes this one function.
    pub(super) fn version_network_byte(version_minus_one: u8, network_nibble: u8) -> u8 {
        (version_minus_one << 4) | network_nibble
    }

    /// An identifier payload: `first` (the version/network byte), then
    /// `genesis`.
    pub(super) fn did_payload(first: u8, genesis: &[u8]) -> Vec<u8> {
        let mut data = Vec::with_capacity(1 + genesis.len());
        data.push(first);
        data.extend_from_slice(genesis);
        data
    }

    /// A version-1 mainnet identifier payload: that first byte, then
    /// `genesis`.
    pub(super) fn mainnet_payload(genesis: &[u8]) -> Vec<u8> {
        did_payload(version_network_byte(0, 0), genesis)
    }
}

#[cfg(test)]
mod sha256_hash_serde_tests {
    use super::*;

    #[test]
    fn sha256_hash_round_trips_as_base64url_no_pad() {
        // Spec: did-btcr2/src/data-structures.md:14-15 — base64url-no-pad
        // encoding for all hashes.
        let bytes = [0x42u8; 32];
        let hash = Sha256Hash(bytes);

        // Verified base64url-no-pad of [0x42; 32]: 43 chars, no padding.
        let expected = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";

        let json = serde_json::to_string(&hash).unwrap();
        assert_eq!(json, format!("\"{expected}\""));

        // The canonical form and serde_json's output must be identical bytes
        // for a Sha256Hash.
        let jcs = crate::jcs::canonicalize(&serde_json::to_value(hash).unwrap()).unwrap();
        assert_eq!(jcs, format!("\"{expected}\""));

        let parsed: Sha256Hash = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, hash);
    }

    /// Spec: did-btcr2/src/data-structures.md:14-15, base64url without
    /// padding. These bytes encode to `-` and `_` (standard base64 would give
    /// `+/+/…8=`), so only the URL-safe, unpadded alphabet passes. The literal
    /// is computed outside the crate, not re-encoded here.
    #[test]
    fn sha256_hash_serializes_with_the_url_safe_alphabet() {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = [0xfb, 0xff, 0xbf][i % 3];
        }
        let hash = Sha256Hash(bytes);
        let expected = "-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_8";
        let json = serde_json::to_string(&hash).unwrap();
        assert_eq!(json, format!("\"{expected}\""));
        let parsed: Sha256Hash = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, hash);
    }

    #[test]
    fn sha256_hash_rejects_padded_base64url() {
        let padded = "\"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\"";
        assert!(serde_json::from_str::<Sha256Hash>(padded).is_err());
    }

    #[test]
    fn sha256_hash_rejects_short_input() {
        // 16-byte hash should be rejected (wrong length).
        let short = "\"QkJCQkJCQkJCQkJCQkJCQg\""; // 16 bytes of 0x42
        assert!(serde_json::from_str::<Sha256Hash>(short).is_err());
    }

    /// The refusals keep the messages they had before the decoder was shared.
    #[test]
    fn sha256_hash_refusals_keep_their_messages() {
        let padded = "\"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\"";
        let message = serde_json::from_str::<Sha256Hash>(padded)
            .unwrap_err()
            .to_string();
        assert!(
            message.starts_with("invalid base64url-no-pad hash: "),
            "{message}"
        );
        let short = "\"QkJCQkJCQkJCQkJCQkJCQg\"";
        let message = serde_json::from_str::<Sha256Hash>(short)
            .unwrap_err()
            .to_string();
        assert!(
            message.starts_with("expected 32 bytes, got 16"),
            "{message}"
        );
    }

    /// 43 symbols carry 258 bits; the last two are padding bits and must be
    /// zero. `B` sets one of them, so the text names no 32-byte value.
    #[test]
    fn sha256_hash_rejects_non_zero_pad_bits() {
        let text = format!("\"{}B\"", "A".repeat(42));
        let message = serde_json::from_str::<Sha256Hash>(&text)
            .unwrap_err()
            .to_string();
        assert!(
            message.starts_with("invalid base64url-no-pad hash: "),
            "{message}"
        );
        assert!(serde_json::from_str::<Sha256Hash>(&format!("\"{}A\"", "A".repeat(42))).is_ok());
    }

    #[test]
    fn sha256_hash_deserializes_escaped_string() {
        // A JSON string carrying an escape sequence cannot be zero-copy-borrowed,
        // so a borrowed-`&str` deserialize impl would error on the *borrow* before ever
        // inspecting the hash content. The owned-`String` impl allocates and then
        // decodes the same valid base64url-no-pad hash. The leading 'Q' (U+0051)
        // of the canonical [0x42; 32] encoding is written as the JSON escape
        // `Q`; the decoded content is identical to the unescaped form.
        let expected = Sha256Hash([0x42u8; 32]);
        let escaped = "\"\\u0051kJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI\"";

        let parsed: Sha256Hash = serde_json::from_str(escaped)
            .expect("escaped but valid base64url-no-pad hash must deserialize Ok");
        assert_eq!(parsed, expected);
    }
}

#[cfg(test)]
mod base64url_decoder_tests {
    use super::*;

    /// The shared decoder checks form only: any decoded length is returned.
    #[test]
    fn decode_base64url_returns_any_decoded_length() {
        assert_eq!(decode_base64url("").unwrap(), Vec::<u8>::new());
        let text = URL_SAFE_NO_PAD.encode([7u8; 32]);
        assert_eq!(text.len(), 43);
        assert_eq!(decode_base64url(&text).unwrap(), vec![7u8; 32]);
        assert_eq!(decode_base64url("AA").unwrap(), vec![0]);
    }

    /// Only a text whose sole fault is its pad bits counts as non-zero pad
    /// bits (RFC 4648 §3.5); padding or a symbol outside the alphabet does
    /// not.
    #[test]
    fn only_a_pad_bit_fault_counts_as_non_zero_pad_bits() {
        let pad_bits = format!("{}B", "A".repeat(42));
        assert_eq!(pad_bits.len(), 43);
        assert!(is_only_non_zero_pad_bits(
            &decode_base64url(&pad_bits).unwrap_err()
        ));

        let padded = format!("{}=", URL_SAFE_NO_PAD.encode([0u8; 32]));
        assert_eq!(padded.len(), 44);
        assert!(!is_only_non_zero_pad_bits(
            &decode_base64url(&padded).unwrap_err()
        ));

        let plus = "+".repeat(43);
        assert_eq!(plus.len(), 43);
        assert!(!is_only_non_zero_pad_bits(
            &decode_base64url(&plus).unwrap_err()
        ));

        let bang = "!";
        assert_eq!(bang.len(), 1);
        assert!(!is_only_non_zero_pad_bits(
            &decode_base64url(bang).unwrap_err()
        ));

        // Each of these also has non-zero pad bits. The decoder must report
        // the alphabet or padding fault, not the pad bits, so a malformed
        // `id` is never mistaken for one whose only fault is its pad bits.
        let bad_symbol_and_pad_bits = format!("!{}B", "A".repeat(41));
        assert_eq!(bad_symbol_and_pad_bits.len(), 43);
        assert!(!is_only_non_zero_pad_bits(
            &decode_base64url(&bad_symbol_and_pad_bits).unwrap_err()
        ));
        let padding_and_pad_bits = format!("{}B=", "A".repeat(42));
        assert_eq!(padding_and_pad_bits.len(), 44);
        assert!(!is_only_non_zero_pad_bits(
            &decode_base64url(&padding_and_pad_bits).unwrap_err()
        ));
    }
}

#[cfg(test)]
mod sha256_hash_newtype_tests {
    use super::*;

    // The hardened newtype rejects a wrong-length runtime `Vec<u8>` with the
    // standard `TryFromSliceError` (a length is the only invariant), while
    // `From<[u8; 32]>` is infallible.

    #[test]
    fn try_from_rejects_short_vec() {
        let _: std::array::TryFromSliceError =
            Sha256Hash::try_from(vec![0u8; SHA256_HASH_LEN - 1]).expect_err("31 bytes");
    }

    #[test]
    fn try_from_rejects_long_vec() {
        let _: std::array::TryFromSliceError =
            Sha256Hash::try_from(vec![0u8; SHA256_HASH_LEN + 1]).expect_err("33 bytes");
    }

    #[test]
    fn try_from_accepts_exact_len_vec() {
        let v = vec![0x42u8; SHA256_HASH_LEN];
        let hash = Sha256Hash::try_from(v).expect("32-byte vec is a valid hash");
        assert_eq!(hash.as_bytes(), &[0x42u8; SHA256_HASH_LEN]);
    }

    #[test]
    fn from_array_is_infallible_and_round_trips_bytes() {
        let bytes = [0x7fu8; SHA256_HASH_LEN];
        let hash = Sha256Hash::from(bytes);
        assert_eq!(hash.as_bytes(), &bytes);
    }
}

#[cfg(test)]
mod pinned_mutinynet_vector_tests {
    use super::*;

    // The spec's mutinynet decoding example (did-btcr2/src/algorithms.md:116-124),
    // pinned in BOTH directions with externally-sourced bytes.
    //
    // This is the sole NON-self-inverse identifier vector: the genesis bytes are
    // hard-coded from the spec, not derived from the codec under test. A
    // self-consistent-but-wrong codec (e.g. a flipped version/network nibble
    // layout, GAP-1) passes every existing self-inverse round-trip test but must
    // fail this one, settling GAP-1 at the byte level.
    pub(super) const MUTINYNET_DID: &str =
        "did:btcr2:x1qhjw6jnhwcyu5wau4x0cpwvz74c3g82c3uaehqpaf7lzfgmnwsd7spmmf54";

    // genesis SHA-256 e4ed4a777609ca3bbca99f80b982f571141d588f3b9b803d4fbe24a373741be8,
    // spec algorithms.md decoding example.
    const EXPECTED_GENESIS: [u8; 32] = [
        0xe4, 0xed, 0x4a, 0x77, 0x76, 0x09, 0xca, 0x3b, 0xbc, 0xa9, 0x9f, 0x80, 0xb9, 0x82, 0xf5,
        0x71, 0x14, 0x1d, 0x58, 0x8f, 0x3b, 0x9b, 0x80, 0x3d, 0x4f, 0xbe, 0x24, 0xa3, 0x73, 0x74,
        0x1b, 0xe8,
    ];

    #[test]
    fn decode_matches_spec_version_network_genesis() {
        let components = parse_did_identifier(MUTINYNET_DID).expect("spec mutinynet DID parses");
        assert_eq!(components.version(), DidVersion::One);
        assert_eq!(components.network(), Network::Mutinynet);
        match components.id_type() {
            IdType::External(hash) => assert_eq!(hash.as_bytes(), &EXPECTED_GENESIS),
            IdType::Key(_) => panic!("mutinynet vector must decode to an External id_type"),
        }
    }

    #[test]
    fn encode_reproduces_spec_string() {
        let id_type = IdType::External(Sha256Hash::from(EXPECTED_GENESIS));
        let encoded = encode_did_identifier(DidVersion::One, Network::Mutinynet, id_type)
            .expect("mutinynet components encode");
        assert_eq!(encoded, MUTINYNET_DID);
    }
}

#[cfg(test)]
mod pinned_key_based_spec_example_tests {
    use super::*;

    // The spec's key-based encoding example (did-btcr2/src/algorithms.md:70-77):
    // version 1, mainnet, the secp256k1 generator point. Pinned in both
    // directions. The key bytes and the string are hard-coded from the spec,
    // not derived from the codec under test.
    pub(super) const KEY_BASED_DID: &str =
        "did:btcr2:k1qqp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqhmkf96";

    // 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
    // did-btcr2/src/algorithms.md:73.
    pub(super) const GENERATOR_POINT: [u8; 33] = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];

    #[test]
    fn key_based_spec_example_decodes_to_the_generator_point() {
        let components = parse_did_identifier(KEY_BASED_DID).expect("spec key-based DID parses");
        assert_eq!(components.version(), DidVersion::One);
        assert_eq!(components.network(), Network::Mainnet);
        match components.id_type() {
            IdType::Key(key) => assert_eq!(key.serialize(), GENERATOR_POINT),
            IdType::External(_) => panic!("the key-based example must decode to a Key id_type"),
        }
    }

    #[test]
    fn key_based_spec_example_encodes_from_the_generator_point() {
        let key = PublicKey::from_slice(&GENERATOR_POINT).expect("the generator point is a key");
        let encoded = encode_did_identifier(DidVersion::One, Network::Mainnet, IdType::Key(key))
            .expect("mainnet key components encode");
        assert_eq!(encoded, KEY_BASED_DID);

        let components = DidComponents::new(DidVersion::One, Network::Mainnet, IdType::Key(key))
            .expect("mainnet key components are valid");
        let did = Did::try_from(components).expect("valid components encode");
        assert_eq!(did.encode(), KEY_BASED_DID);
    }
}

/// Decoding inverts encoding exactly (did-btcr2/src/algorithms.md:110): the
/// version, network and genesis bytes a DID decodes to encode back to the
/// identical string.
///
/// The re-encode goes through `encode_did_identifier` and through
/// `Did::try_from(DidComponents)`, never through `Did::encode()` of a parsed
/// `Did`: `FromStr` stores the input string, so that would return the input
/// and prove nothing.
#[cfg(test)]
mod decoding_round_trip_tests {
    use super::pinned_key_based_spec_example_tests::KEY_BASED_DID;
    use super::pinned_mutinynet_vector_tests::MUTINYNET_DID;
    use super::*;
    use crate::error::ErrorCode;
    use std::iter::once;
    use std::path::Path;

    /// Decode `did`, re-encode the components, and require the identical
    /// string, through the private codec and through the public `Did` API.
    fn assert_decoding_inverts_encoding(did: &str, ctx: &str) {
        let components = parse_did_identifier(did)
            .unwrap_or_else(|e| panic!("{ctx}: {did} does not decode: {e}"));
        let encoded = encode_did_identifier(
            components.version(),
            components.network(),
            components.id_type(),
        )
        .unwrap_or_else(|e| panic!("{ctx}: {did} decodes but does not re-encode: {e}"));
        assert_eq!(encoded, did, "{ctx}");

        let parsed: Did = did
            .parse()
            .unwrap_or_else(|e| panic!("{ctx}: {did} does not parse: {e}"));
        let rebuilt = Did::try_from(parsed.components().clone())
            .unwrap_or_else(|e| panic!("{ctx}: {did} parses but does not re-encode: {e}"));
        assert_eq!(rebuilt.encode(), did, "{ctx}");
    }

    /// Every distinct did:btcr2 identifier in the spec, with where it appears.
    const SPEC_EXAMPLE_DIDS: [(&str, &str); 6] = [
        ("did-btcr2/src/algorithms.md:77", KEY_BASED_DID),
        ("did-btcr2/src/algorithms.md:118", MUTINYNET_DID),
        (
            "did-btcr2/src/example-data/initial-did-document.json:6",
            "did:btcr2:k1q5pxw76fzmq5fttej05clqr2wlg97zrj7897783pngqwa4kvunm538sev7lgu",
        ),
        (
            "did-btcr2/src/example-data/sidecar-data.json:166",
            "did:btcr2:k1q5p27vtztzx8sc4aqgkhfpu45wq28kkgh8cz7lsxf4qf3hmfylj2zfgq08ltl",
        ),
        (
            "did-btcr2/src/example-data/sidecar-data.json:167",
            "did:btcr2:k1q5p45r553eyay795wdf6h6ymkmal4e6cncuhvmg86u5n2wmxwrhx0tqckly4m",
        ),
        (
            "did-btcr2/src/example-data/btcr2-unsigned-update.json:13",
            "did:btcr2:x1qhm2yjspwgyeq7k8980n2twxmezmd0pzyd4qpwm7h7c23wgr6u3rj3gm8cg",
        ),
    ];

    #[test]
    fn decoding_inverts_encoding_for_every_spec_example() {
        for (citation, did) in SPEC_EXAMPLE_DIDS {
            assert_decoding_inverts_encoding(did, citation);
        }
    }

    /// The number of DID-bearing fixtures under `root`: every
    /// `create/output.json`, `resolve/input.json` and `resolve/<case>/input.json`
    /// file at any depth, dot entries skipped. Each carries exactly one `did`.
    ///
    /// A plain directory walk that shares nothing with `discover_in`, so a
    /// fixture that discovery or the round-trip loop drops makes the two
    /// counts disagree instead of shrinking both.
    fn count_did_fixtures(root: &Path) -> usize {
        let entries = std::fs::read_dir(root)
            .unwrap_or_else(|e| panic!("{}: unreadable directory: {e}", root.display()));
        let mut count = 0;
        for entry in entries {
            let entry = entry
                .unwrap_or_else(|e| panic!("{}: unreadable directory entry: {e}", root.display()));
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                count += count_did_fixtures(&path);
            } else if is_did_fixture(&path) {
                count += 1;
            }
        }
        count
    }

    /// True for `.../create/output.json`, `.../resolve/input.json` and
    /// `.../resolve/<case>/input.json`.
    fn is_did_fixture(path: &Path) -> bool {
        let tail: Vec<String> = path
            .iter()
            .rev()
            .take(3)
            .map(|c| c.to_string_lossy().into_owned())
            .collect();
        let tail: Vec<&str> = tail.iter().map(String::as_str).collect();
        matches!(
            tail.as_slice(),
            ["output.json", "create", ..]
                | ["input.json", "resolve", ..]
                | ["input.json", _, "resolve"]
        )
    }

    /// Every `create/output.json` DID and every resolve input DID in the
    /// test suite either round-trips, or (for a resolve case that expects
    /// `INVALID_DID` with a DID other than the created one) fails to parse
    /// with an error that maps to `INVALID_DID`.
    ///
    /// The DIDs checked are counted against an independent walk of the
    /// fixture files on disk, so a fixture the loop does not reach fails the
    /// test. The rejection branch must run at least once, so the suite losing
    /// its malformed-DID vectors fails the test instead of passing on
    /// round trips alone.
    #[test]
    fn decoding_inverts_encoding_for_every_test_suite_did() {
        if !crate::test_vectors::test_suite_checked_out() {
            eprintln!(
                "SKIP: test-suite submodule absent; run `git submodule update --init --recursive`"
            );
            return;
        }
        use crate::test_vectors::{Corpus, Outcome, discover_in, field_str};

        let corpus = Corpus::test_suite();
        let vectors = discover_in(&corpus);
        assert!(
            !vectors.is_empty(),
            "the test-suite submodule is checked out but discovery found no vector"
        );
        let on_disk = count_did_fixtures(&corpus.sets);

        let mut round_tripped = 0usize;
        let mut rejected = 0usize;
        for vector in &vectors {
            let create = vector.fixture("create/output.json");
            let create_did = field_str(&create, "did", &vector.id).to_string();
            assert_decoding_inverts_encoding(&create_did, &vector.id);
            round_tripped += 1;

            let cases = once(("resolve/input.json".to_string(), &vector.outcome)).chain(
                vector
                    .resolve_cases
                    .iter()
                    .map(|c| (format!("resolve/{}/input.json", c.name), &c.outcome)),
            );
            for (rel, outcome) in cases {
                let ctx = format!("{}/{rel}", vector.id);
                let input = vector.fixture(&rel);
                let did = field_str(&input, "did", &ctx);
                let expects_invalid_did =
                    matches!(outcome, Outcome::Error { code } if code == "INVALID_DID");
                if expects_invalid_did && did != create_did {
                    let err = did.parse::<Did>().expect_err(&ctx);
                    assert_eq!(
                        err.code(),
                        ErrorCode::InvalidDid,
                        "{ctx}: expected InvalidDid, got {err:?}"
                    );
                    rejected += 1;
                } else {
                    assert_decoding_inverts_encoding(did, &ctx);
                    round_tripped += 1;
                }
            }
        }

        assert_eq!(
            round_tripped + rejected,
            on_disk,
            "every DID fixture on disk is either round-tripped or rejected, exactly once \
             (round_tripped {round_tripped}, rejected {rejected}, on disk {on_disk}, \
             vectors {})",
            vectors.len()
        );
        assert!(
            rejected > 0,
            "no resolve case exercised the INVALID_DID rejection branch \
             (round_tripped {round_tripped}, rejected {rejected}, on disk {on_disk}, \
             vectors {})",
            vectors.len()
        );
    }
}

#[cfg(test)]
mod invalid_did_boundary_tests {
    use super::identifier_test_support::*;
    use super::pinned_key_based_spec_example_tests::{GENERATOR_POINT, KEY_BASED_DID};
    use super::*;
    use crate::error::{Btcr2Error, ErrorCode};
    use std::collections::BTreeSet;

    /// Every `Error` variant, by name, kept by hand: Rust cannot enumerate an
    /// enum's variants without a macro, so nothing checks this list against
    /// `Error`. A new variant goes in here in the same change as its
    /// `variant_name` arm below; the final assertion of the table test then
    /// requires a row for every name here except `MethodNotSupported`.
    const VARIANT_NAMES: [&str; 10] = [
        "InvalidDidFormat",
        "InvalidVersion",
        "InvalidNetwork",
        "InvalidHrp",
        "InvalidGenesisLength",
        "Bech32",
        "NotBech32m",
        "InvalidPublicKeyPoint",
        "MethodNotSupported",
        "DidUrl",
    ];

    /// The variant of `e`, by name. The match has no wildcard arm, so a new
    /// variant does not compile until it is classified here. That alone does
    /// not force a row in the table below: only a name also listed in
    /// `VARIANT_NAMES` does.
    fn variant_name(e: &Error) -> &'static str {
        match e {
            Error::InvalidDidFormat(_) => "InvalidDidFormat",
            Error::InvalidVersion(_) => "InvalidVersion",
            Error::InvalidNetwork(_) => "InvalidNetwork",
            Error::InvalidHrp(_) => "InvalidHrp",
            Error::InvalidGenesisLength(_, _) => "InvalidGenesisLength",
            Error::Bech32(_) => "Bech32",
            Error::NotBech32m => "NotBech32m",
            Error::InvalidPublicKeyPoint(_) => "InvalidPublicKeyPoint",
            Error::MethodNotSupported(_) => "MethodNotSupported",
            Error::DidUrl => "DidUrl",
        }
    }

    /// Any error raised while encoding (did-btcr2/src/algorithms.md:13) or
    /// decoding (did-btcr2/src/algorithms.md:91) a did:btcr2 identifier MUST
    /// raise `INVALID_DID`. Each row is a real failing call through a public
    /// entry point (or the private encoder, classified the same way), and
    /// each error is checked at the `Btcr2Error` / problem-details boundary a
    /// resolver client sees: the own detail, the parser's failure as source
    /// (named by variant), and the wire detail joining the two.
    ///
    /// `MethodNotSupported` has no row: algorithms.md:95 hands method dispatch
    /// to the DID Resolution algorithm, which raises `METHOD_NOT_SUPPORTED`
    /// (`error::tests::identifier_errors_bridge_to_the_resolution_vocabulary`
    /// pins that mapping).
    #[test]
    fn identifier_encode_and_decode_failures_surface_as_invalid_did() {
        let key = PublicKey::from_slice(&GENERATOR_POINT).expect("the generator point is a key");
        let method_specific_id = KEY_BASED_DID
            .strip_prefix(DID_BTCR2_PREFIX)
            .expect("a did:btcr2 string");
        let parse_err = |did: &str, label: &str| did.parse::<Did>().expect_err(label);

        let corrupted_checksum = {
            let mut did = KEY_BASED_DID.to_string();
            assert_eq!(did.pop(), Some('6'), "the spec example ends in '6'");
            did.push('7');
            let err = parse_err(&did, "corrupted checksum");
            assert!(
                matches!(
                    identifier_cause(&err),
                    Error::Bech32(Bech32Error::InvalidChecksum)
                ),
                "corrupted checksum: got {err:?}"
            );
            err
        };
        let non_zero_padding = {
            let did = rechecksummed_did(KEY_BASED_DID, BECH32M_CONST, |s| {
                *s.last_mut().expect("a non-empty data part") |= 1;
            });
            let err = parse_err(&did, "non-zero padding");
            assert!(
                matches!(
                    identifier_cause(&err),
                    Error::Bech32(Bech32Error::BitConversionError)
                ),
                "non-zero padding: got {err:?}"
            );
            err
        };

        let rows: Vec<(&str, &str, Btcr2Error)> = vec![
            (
                "uppercase method-specific-id",
                "InvalidDidFormat",
                parse_err(
                    &format!("{DID_BTCR2_PREFIX}{}", method_specific_id.to_uppercase()),
                    "uppercase method-specific-id",
                ),
            ),
            (
                "missing method-specific-id",
                "InvalidDidFormat",
                parse_err(DID_BTCR2_PREFIX, "missing method-specific-id"),
            ),
            (
                "DID URL",
                "DidUrl",
                parse_err(&format!("{KEY_BASED_DID}#initialKey"), "DID URL"),
            ),
            ("corrupted checksum", "Bech32", corrupted_checksum),
            (
                "Bech32 checksum",
                "NotBech32m",
                parse_err(
                    &rechecksummed_did(KEY_BASED_DID, BECH32_CONST, |_| {}),
                    "Bech32 checksum",
                ),
            ),
            (
                "HRP other than k or x",
                "InvalidHrp",
                parse_err(
                    &bech32m_did("y", &mainnet_payload(&key.serialize())),
                    "HRP other than k or x",
                ),
            ),
            (
                "empty data part",
                "InvalidDidFormat",
                parse_err(&bech32m_did(HRP_KEY, &[]), "empty data part"),
            ),
            (
                "k genesis bytes not 33",
                "InvalidGenesisLength",
                parse_err(
                    &bech32m_did(HRP_KEY, &mainnet_payload(&[0x02; 32])),
                    "k genesis bytes not 33",
                ),
            ),
            (
                "x genesis bytes not 32",
                "InvalidGenesisLength",
                parse_err(
                    &bech32m_did(HRP_EXTERNAL, &mainnet_payload(&[0xab; 31])),
                    "x genesis bytes not 32",
                ),
            ),
            (
                "not a curve point",
                "InvalidPublicKeyPoint",
                parse_err(
                    &bech32m_did(HRP_KEY, &mainnet_payload(&[0x00; 33])),
                    "not a curve point",
                ),
            ),
            (
                "version 2",
                "InvalidVersion",
                parse_err(
                    &bech32m_did(
                        HRP_KEY,
                        &did_payload(version_network_byte(1, 0), &key.serialize()),
                    ),
                    "version 2",
                ),
            ),
            (
                "reserved network",
                "InvalidNetwork",
                parse_err(
                    &bech32m_did(
                        HRP_KEY,
                        &did_payload(version_network_byte(0, 6), &key.serialize()),
                    ),
                    "reserved network",
                ),
            ),
            ("non-zero padding", "Bech32", non_zero_padding),
            (
                "construct components: Custom(7) network",
                "InvalidNetwork",
                DidComponents::new(DidVersion::One, Network::Custom(7), IdType::Key(key))
                    .expect_err("construct components: Custom(7) network"),
            ),
            (
                "encode: Custom(7) network",
                "InvalidNetwork",
                Btcr2Error::from(
                    encode_did_identifier(DidVersion::One, Network::Custom(7), IdType::Key(key))
                        .expect_err("encode: Custom(7) network"),
                ),
            ),
            (
                "encode: 31-byte genesis hash",
                "InvalidGenesisLength",
                IdType::from_sha256_hash(&[0u8; 31]).expect_err("encode: 31-byte genesis hash"),
            ),
        ];

        let mut seen = BTreeSet::new();
        for (label, expected, err) in rows {
            assert_eq!(
                variant_name(identifier_cause(&err)),
                expected,
                "{label}: got {err:?}"
            );
            let message = identifier_cause(&err).to_string();
            assert_eq!(err.code(), ErrorCode::InvalidDid, "{label}: got {err:?}");
            assert_eq!(err.detail(), "the DID is malformed", "{label}");
            assert_eq!(err.to_string(), "the DID is malformed", "{label}");
            let details = err.problem_details();
            assert_eq!(
                details["type"], "https://www.w3.org/ns/did#INVALID_DID",
                "{label}"
            );
            let wire = details["detail"].as_str().expect("a string detail");
            assert!(
                wire.starts_with(&format!("the DID is malformed: {message}")),
                "{label}: the wire detail names the cause after the own detail: {wire}"
            );
            seen.insert(expected);
        }

        let identifier_failures: BTreeSet<&str> = VARIANT_NAMES
            .into_iter()
            .filter(|name| *name != "MethodNotSupported")
            .collect();
        assert_eq!(seen, identifier_failures);
    }

    /// One identifier failure has one code at every entry point whose input
    /// is a DID string or DID components: `Did::from_str`,
    /// `DidComponents::new`, `Did::try_from` and
    /// `Document::from_did_components`. A malformed DID (a DID URL included)
    /// is `INVALID_DID` with the parser's failure as source; another method
    /// is `METHOD_NOT_SUPPORTED`, whose detail, and so its wire detail, is
    /// the sentence ``DID method `<method>` is not supported``.
    ///
    /// The other entry points that receive a DID string, the HTTP binding
    /// (400 / 501) and the CLI, go through `Did::from_str` and are asserted
    /// in their own crates; the client's `resolve` takes a parsed [`Did`]. Beacon parsing reads no identifier
    /// (its network comes from `Network::bitcoin_network`). A DID inside a
    /// document is a document failure, `INVALID_DID_DOCUMENT` (pinned in the
    /// document parser's tests).
    ///
    /// Components that do not encode cannot be built through the public API
    /// (`DidComponents::new` validates them, and a parsed `Did`'s components
    /// encode); the struct literal below reaches the encode failure anyway, so
    /// `Did::try_from` and `Document::from_did_components` are pinned too.
    #[test]
    fn an_identifier_failure_has_one_code_at_every_entry_point() {
        use crate::document::{Document, ResolutionOptions};
        use std::error::Error as _;

        let err = "did:btcr2:notbech32"
            .parse::<Did>()
            .expect_err("not Bech32m");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");
        assert!(
            matches!(identifier_cause(&err), Error::Bech32(_)),
            "{err:?}"
        );

        let err = "did:example:abc/path"
            .parse::<Did>()
            .expect_err("a DID URL is not a DID");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");
        assert!(matches!(identifier_cause(&err), Error::DidUrl), "{err:?}");

        let err = "did:example:abc"
            .parse::<Did>()
            .expect_err("another method");
        assert_eq!(err.code(), ErrorCode::MethodNotSupported, "{err:?}");
        assert_eq!(err.detail(), "DID method `example` is not supported");
        assert!(err.source().is_none(), "{err:?}");
        assert_eq!(
            err.problem_details()["detail"],
            "DID method `example` is not supported"
        );

        let key = PublicKey::from_slice(&GENERATOR_POINT).expect("the generator point is a key");
        let err = DidComponents::new(DidVersion::One, Network::Custom(7), IdType::Key(key))
            .expect_err("a reserved network");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");
        assert!(
            matches!(identifier_cause(&err), Error::InvalidNetwork(7)),
            "{err:?}"
        );

        let unchecked = DidComponents {
            version: DidVersion::One,
            network: Network::Custom(7),
            id_type: IdType::Key(key),
        };
        let err = Did::try_from(unchecked.clone()).expect_err("a reserved network");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");
        assert!(
            matches!(identifier_cause(&err), Error::InvalidNetwork(7)),
            "{err:?}"
        );
        let err = Document::from_did_components(unchecked, ResolutionOptions::default())
            .map(drop)
            .expect_err("a reserved network");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");
        assert!(
            matches!(identifier_cause(&err), Error::InvalidNetwork(7)),
            "{err:?}"
        );

        let did = Did::try_from(
            DidComponents::new(DidVersion::One, Network::Mainnet, IdType::Key(key))
                .expect("valid components"),
        )
        .expect("valid components encode");
        assert_eq!(did.encode(), KEY_BASED_DID);
    }

    /// A method-specific-id that fails the Bech32 decode displays its own
    /// message only; the decoder's reason is its source, so a chain printer
    /// and the wire detail each carry that reason exactly once.
    #[test]
    fn bech32_failure_prints_its_cause_once() {
        use std::error::Error as StdError;

        // One substituted character always breaks a Bech32 checksum.
        let mut did = KEY_BASED_DID.to_string();
        let last = did.pop().expect("a DID is not empty");
        did.push(if last == 'q' { 'p' } else { 'q' });
        let err = did
            .parse::<Did>()
            .expect_err("the checksum no longer matches");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");

        let cause = identifier_cause(&err);
        assert!(
            matches!(cause, Error::Bech32(Bech32Error::InvalidChecksum)),
            "{err:?}"
        );
        let reason = Bech32Error::InvalidChecksum.to_string();
        assert_eq!(
            cause.to_string(),
            "the method-specific-id does not decode as Bech32"
        );
        assert!(
            cause.source().is_some_and(|s| s.is::<Bech32Error>()),
            "the decoder's reason is the source: {cause:?}"
        );

        let chain: Vec<String> =
            std::iter::successors(Some(&err as &(dyn StdError + 'static)), |&e| e.source())
                .map(ToString::to_string)
                .collect();
        assert_eq!(
            chain.iter().filter(|m| m.contains(&reason)).count(),
            1,
            "{chain:?}"
        );
        assert_eq!(chain.last(), Some(&reason), "{chain:?}");

        let detail = err.rendered_detail();
        assert_eq!(detail.matches(reason.as_str()).count(), 1, "{detail}");
        assert!(detail.contains("does not decode as Bech32"), "{detail}");
    }
}
