//! Data an aggregate beacon commits to.
//!
//! A CAS Beacon Signal's bytes are the JSON Document Hash of a CAS
//! Announcement, which maps DIDs to the JSON Document Hashes of their BTCR2
//! Signed Updates (did-btcr2/src/data-structures.md:422-424;
//! did-btcr2/src/operations/resolve.md:166-170).
#![warn(clippy::unwrap_used)]

use crate::identifier::{Did, HashTextError, Sha256Hash, decode_hash_text};
use onlyerror::Error;
use serde_json::Value;
use std::collections::HashMap;

/// Why a JSON value is not a CAS Announcement. It carries no specification
/// error code of its own: the sidecar parse reports it as `INVALID_OPTIONS`,
/// and an announcement the resolver's caller supplies by its hash as the
/// source of `INVALID_SIGNAL_DATA`.
///
/// Non-exhaustive: new refusals may be added as the announcement's data
/// structure is specified further, so a match outside this crate needs a
/// wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::CasAnnouncementError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &CasAnnouncementError) -> u8 {
///     match value {
///         CasAnnouncementError::NotAnObject => 0,
///         CasAnnouncementError::NotAString { .. } => 1,
///         CasAnnouncementError::NotBase64url { .. } => 2,
///         CasAnnouncementError::WrongLength { .. } => 3,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::CasAnnouncementError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &CasAnnouncementError) -> u8 {
///     match value {
///         CasAnnouncementError::NotAnObject => 0,
///         CasAnnouncementError::NotAString { .. } => 1,
///         CasAnnouncementError::NotBase64url { .. } => 2,
///         CasAnnouncementError::WrongLength { .. } => 3,
///         _ => 4,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CasAnnouncementError {
    /// The value is not a JSON object.
    #[error("the CAS Announcement is not a JSON object")]
    NotAnObject,

    /// A member's value is not a JSON string.
    #[error("the CAS Announcement's value for {name:?} is not a string")]
    NotAString {
        /// The member's name.
        name: String,
    },

    /// A member's value is not base64url without padding: it is padded, holds
    /// a symbol outside the URL-safe alphabet, or has non-zero trailing bits
    /// (did-btcr2/src/data-structures.md:14-15).
    #[error("the CAS Announcement's value for {name:?} is not a base64url hash without padding")]
    NotBase64url {
        /// The member's name.
        name: String,
    },

    /// A member's value decodes, but not to the 32 bytes of a SHA-256 hash.
    #[error("the CAS Announcement's value for {name:?} decodes to {len} bytes, not 32")]
    WrongLength {
        /// The member's name.
        name: String,
        /// The decoded length in bytes.
        len: usize,
    },
}

/// A CAS Announcement: a JSON object mapping DIDs to the JSON Document Hashes
/// of their BTCR2 Signed Updates, each written as base64url without padding
/// (did-btcr2/src/data-structures.md:422-424, :14-15).
///
/// It keeps the JSON it was parsed from, so it re-serializes verbatim, and its
/// JSON Document Hash, computed when it was parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasAnnouncement {
    json: Value,
    entries: HashMap<String, Sha256Hash>,
    json_document_hash: Sha256Hash,
}

impl CasAnnouncement {
    /// Parse a CAS Announcement from a JSON value.
    ///
    /// The value must be an object, and every member's value a string that
    /// decodes as base64url without padding to 32 bytes, by the same rules
    /// as every other hash this crate reads. The members are read in the
    /// object's order, so of several faults the first in that order is
    /// reported. A member name is not checked to be a DID: a name that is not
    /// one matches no DID.
    pub fn from_json_value(value: Value) -> Result<Self, CasAnnouncementError> {
        let object = value.as_object().ok_or(CasAnnouncementError::NotAnObject)?;
        let mut entries = HashMap::with_capacity(object.len());
        for (name, member) in object {
            let text = member
                .as_str()
                .ok_or_else(|| CasAnnouncementError::NotAString { name: name.clone() })?;
            let hash = decode_hash_text(text).map_err(|e| match e {
                HashTextError::NotBase64url(_) => {
                    CasAnnouncementError::NotBase64url { name: name.clone() }
                }
                HashTextError::Length(len) => CasAnnouncementError::WrongLength {
                    name: name.clone(),
                    len,
                },
            })?;
            entries.insert(name.clone(), hash);
        }
        // The canonicalizer fails only on a non-finite number or on a member
        // name whose serialization does not parse back as a JSON string. An
        // announcement holds no number, and a member name is valid UTF-8,
        // which serializes to JSON text that parses back
        // (`a_cas_announcement_with_escaped_member_names_parses` pins the
        // escapes).
        let json_document_hash = crate::jcs::hash(&value)
            .expect("an announcement holds only strings, which JCS always encodes");
        Ok(Self {
            json: value,
            entries,
            json_document_hash,
        })
    }

    /// The decoded value of the entry keyed by `did`: the JSON Document Hash
    /// of the BTCR2 Signed Update the announcement names for `did`
    /// (did-btcr2/src/operations/resolve.md:170).
    ///
    /// The key is compared with `did`'s encoding as an exact string. A
    /// method-specific-id is lowercase (did-btcr2/src/algorithms.md:58), so a
    /// DID has one spelling, and a key that is not that spelling of a DID
    /// matches no DID. `None` means the announcement announces no update for
    /// `did`.
    pub fn update_hash(&self, did: &Did) -> Option<Sha256Hash> {
        self.entries.get(did.encode()).copied()
    }

    /// The JSON Document Hash of the announcement (RFC 8785 canonical form,
    /// then SHA-256): the Signal Bytes of the CAS Beacon Signal that commits
    /// to it. Computed when the announcement was parsed.
    pub fn json_document_hash(&self) -> Sha256Hash {
        self.json_document_hash
    }
}

/// The JSON the announcement was parsed from.
impl AsRef<Value> for CasAnnouncement {
    fn as_ref(&self) -> &Value {
        &self.json
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    const GENESIS_DID: &str =
        "did:btcr2:x1qgxluz9hrdy9l46a87pw4nfgp9l5658lp5k3hvgrtnc2y6j67gfaxv6ev4d";
    const DID: &str = "did:btcr2:x1qtxu0aj9a8y5ru2as7zulqcchlxj7ay8su57k9wwxakqj4pmcchk5ftpw24";
    const UPDATE_HASH: &str = "oMNXigHNL25RIPAABLWgYpE00-kPMhtZ3bqHUE5UCHk";

    /// The announcement of the regtest CAS vector `x1qtxu0aj9`.
    fn vector_announcement() -> Value {
        json!({
            GENESIS_DID: "HzTsXsnLOWpjbGn931-dkdi3xCQQMFy8MrXCgak3B-o",
            DID: UPDATE_HASH,
        })
    }

    fn did(text: &str) -> Did {
        text.parse().unwrap()
    }

    fn refusal(value: Value) -> CasAnnouncementError {
        CasAnnouncement::from_json_value(value).unwrap_err()
    }

    /// Each DID maps to its decoded update hash (resolve.md:170), the key
    /// compared as an exact string, and the JSON Document Hash is the Signal
    /// Bytes the vector's CAS Beacon Signal carries.
    #[test]
    fn a_cas_announcement_maps_each_did_to_its_decoded_update_hash() {
        let value = vector_announcement();
        let announcement = CasAnnouncement::from_json_value(value.clone()).unwrap();
        assert_eq!(
            hex::encode(announcement.json_document_hash().as_bytes()),
            "973bc403622cd5a4c28ce82d53d92d1b99cb879223cbf4dcf4c2c137dd0d354d"
        );
        let update_hash = announcement.update_hash(&did(DID)).unwrap();
        assert_eq!(
            hex::encode(update_hash.as_bytes()),
            "a0c3578a01cd2f6e5120f00004b5a0629134d3e90f321b59ddba87504e540879"
        );
        assert_eq!(
            announcement.update_hash(&did(GENESIS_DID)).unwrap(),
            decode_hash_text("HzTsXsnLOWpjbGn931-dkdi3xCQQMFy8MrXCgak3B-o").unwrap()
        );
        assert_eq!(announcement.as_ref(), &value);
    }

    /// A key is compared with the DID's encoding as an exact string: a key
    /// spelling the DID in uppercase, or a key that is not a DID, names no
    /// DID.
    #[test]
    fn a_cas_announcement_key_matches_only_the_did_encoding() {
        let announcement = CasAnnouncement::from_json_value(json!({
            DID.to_uppercase(): UPDATE_HASH,
            "not a did": UPDATE_HASH,
        }))
        .unwrap();
        assert_eq!(announcement.update_hash(&did(DID)), None);
    }

    /// Member names a JSON parser must unescape and the canonicalizer must
    /// escape again: NUL, U+2028, a character outside the Basic
    /// Multilingual Plane (a surrogate pair in JSON text), a quotation mark
    /// and a backslash. The parse canonicalizes the announcement for its
    /// JSON Document Hash and expects that to succeed for any parsed
    /// announcement, so a canonicalizer that stopped round-tripping such a
    /// name fails here instead of panicking a resolution.
    #[test]
    fn a_cas_announcement_with_escaped_member_names_parses() {
        let text = format!(r#"{{"\u0000\u2028\ud83d\ude00\"\\": "{UPDATE_HASH}"}}"#);
        let value: Value = serde_json::from_str(&text).unwrap();
        let key = "\u{0}\u{2028}\u{1F600}\"\\";
        assert_eq!(value.as_object().unwrap().keys().next().unwrap(), key);

        let announcement = CasAnnouncement::from_json_value(value.clone()).unwrap();
        assert_eq!(announcement.as_ref(), &value);
        assert_eq!(
            announcement.json_document_hash(),
            crate::jcs::hash(&value).unwrap()
        );
        assert_eq!(
            announcement.entries.get(key).copied(),
            Some(decode_hash_text(UPDATE_HASH).unwrap())
        );
    }

    /// An empty object is an announcement that names no DID.
    #[test]
    fn an_empty_cas_announcement_names_no_did() {
        let announcement = CasAnnouncement::from_json_value(json!({})).unwrap();
        assert_eq!(announcement.update_hash(&did(DID)), None);
        assert_eq!(announcement.as_ref(), &json!({}));
    }

    /// Every fault is its own variant, naming the member whose value it is.
    #[test]
    fn every_cas_announcement_fault_is_its_own_variant() {
        let k = || "k".to_string();
        let good = URL_SAFE_NO_PAD.encode([0u8; 32]);
        let padded = format!("{good}=");
        assert_eq!(padded.len(), 44);
        let pad_bits = format!("{}B", "A".repeat(42));
        let short = URL_SAFE_NO_PAD.encode([0u8; 31]);
        let long = URL_SAFE_NO_PAD.encode([0u8; 33]);
        let cases = [
            (json!([]), CasAnnouncementError::NotAnObject),
            (json!("x"), CasAnnouncementError::NotAnObject),
            (
                json!({"k": 1}),
                CasAnnouncementError::NotAString { name: k() },
            ),
            (
                json!({"k": null}),
                CasAnnouncementError::NotAString { name: k() },
            ),
            (
                json!({"k": pad_bits}),
                CasAnnouncementError::NotBase64url { name: k() },
            ),
            (
                json!({"k": padded}),
                CasAnnouncementError::NotBase64url { name: k() },
            ),
            (
                json!({"k": "+".repeat(43)}),
                CasAnnouncementError::NotBase64url { name: k() },
            ),
            (
                json!({"k": short}),
                CasAnnouncementError::WrongLength { name: k(), len: 31 },
            ),
            (
                json!({"k": long}),
                CasAnnouncementError::WrongLength { name: k(), len: 33 },
            ),
        ];
        for (value, expected) in cases {
            assert_eq!(refusal(value.clone()), expected, "{value}");
        }
        assert!(CasAnnouncement::from_json_value(json!({ "k": good })).is_ok());
    }

    /// A bad entry refuses the whole announcement, even when it is another
    /// DID's and the entry for the DID being resolved is good.
    #[test]
    fn a_bad_entry_for_another_did_refuses_the_announcement() {
        let other = "did:btcr2:k1q5pa5tq86fzrl0ez32nh8e0ks4tzzkxnnmn8tdvxk04ahzt70u09dag02h0cp";
        assert_eq!(
            refusal(json!({ DID: UPDATE_HASH, other: 42 })),
            CasAnnouncementError::NotAString { name: other.into() }
        );
    }

    /// Each refusal keeps its message as its `Display`.
    #[test]
    fn every_cas_announcement_error_keeps_its_message() {
        let cases = [
            (
                CasAnnouncementError::NotAnObject,
                "the CAS Announcement is not a JSON object",
            ),
            (
                CasAnnouncementError::NotAString { name: "k".into() },
                "the CAS Announcement's value for \"k\" is not a string",
            ),
            (
                CasAnnouncementError::NotBase64url { name: "k".into() },
                "the CAS Announcement's value for \"k\" is not a base64url hash without padding",
            ),
            (
                CasAnnouncementError::WrongLength {
                    name: "k".into(),
                    len: 31,
                },
                "the CAS Announcement's value for \"k\" decodes to 31 bytes, not 32",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        // A name holding a control character stays on one line.
        let name = CasAnnouncementError::NotAString {
            name: "a\nb".into(),
        };
        assert_eq!(
            name.to_string(),
            "the CAS Announcement's value for \"a\\nb\" is not a string"
        );
    }
}
