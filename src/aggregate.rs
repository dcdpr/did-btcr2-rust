//! Data an aggregate beacon commits to.
//!
//! A CAS Beacon Signal's bytes are the JSON Document Hash of a CAS
//! Announcement, which maps DIDs to the JSON Document Hashes of their BTCR2
//! Signed Updates (did-btcr2/src/data-structures.md:425-427;
//! did-btcr2/src/operations/resolve.md:170-174).
#![warn(clippy::unwrap_used)]

use crate::identifier::{Did, HashTextError, Sha256Hash, decode_hash_text};
use onlyerror::Error;
use serde_json::Value;
use std::fmt;

/// Why a JSON value is not a CAS Announcement, or why its entry for a DID is
/// not an update hash. It carries no specification error code of its own: the
/// resolver reports either as the source of `INVALID_DID_UPDATE` when a CAS
/// Beacon Signal names the announcement
/// (did-btcr2/src/operations/resolve.md:174). A `casUpdates` entry no signal
/// names is never reported (resolve.md:64).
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
///         CasAnnouncementError::NotIJson(..) => 4,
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
///         CasAnnouncementError::NotIJson(..) => 4,
///         _ => 5,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CasAnnouncementError {
    /// The value is not a JSON object.
    #[error("the CAS Announcement is not a JSON object")]
    NotAnObject,

    /// The entry read is not a JSON string.
    #[error("the CAS Announcement's value for {name:?} is not a string")]
    NotAString {
        /// The member's name.
        name: String,
    },

    /// The entry read is not base64url without padding: it is padded, holds
    /// a symbol outside the URL-safe alphabet, or has non-zero trailing bits
    /// (did-btcr2/src/data-structures.md:14-15).
    #[error("the CAS Announcement's value for {name:?} is not a base64url hash without padding")]
    NotBase64url {
        /// The member's name.
        name: String,
    },

    /// The entry read decodes, but not to the 32 bytes of a SHA-256 hash.
    #[error("the CAS Announcement's value for {name:?} decodes to {len} bytes, not 32")]
    WrongLength {
        /// The member's name.
        name: String,
        /// The decoded length in bytes.
        len: usize,
    },

    /// The announcement holds a number RFC 8785 cannot canonicalize, so it has
    /// no JSON Document Hash (RFC 8785 §3.1 requires I-JSON).
    #[error("the CAS Announcement is not I-JSON")]
    NotIJson(#[source] NoCanonicalForm),
}

/// Why a CAS Announcement has no RFC 8785 canonical form: it holds a number
/// with no finite double value, such as `1e400`. A `serde_json::Value` holds
/// one only when serde_json's `arbitrary_precision` feature is on, which any
/// crate in a dependency graph can enable.
///
/// Opaque on purpose: it keeps the canonicalizer's message and not its error,
/// so [`CasAnnouncementError`] can be cloned and compared, and the
/// canonicalizer can change without changing this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoCanonicalForm(String);

impl From<crate::jcs::Error> for NoCanonicalForm {
    fn from(error: crate::jcs::Error) -> Self {
        Self(error.to_string())
    }
}

impl fmt::Display for NoCanonicalForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoCanonicalForm {}

/// A CAS Announcement: a JSON object mapping DIDs to the JSON Document Hashes
/// of their BTCR2 Signed Updates, each written as base64url without padding
/// (did-btcr2/src/data-structures.md:425-427, :14-15).
///
/// Any JSON object is one: an entry is judged when it is read for its DID
/// ([`CasAnnouncement::update_hash`]), so another DID's malformed entry has no
/// effect on a resolution (did-btcr2/src/operations/resolve.md:174).
///
/// It keeps the JSON it was parsed from, so it re-serializes verbatim, and its
/// JSON Document Hash, computed when it was parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasAnnouncement {
    json: Value,
    json_document_hash: Sha256Hash,
}

impl CasAnnouncement {
    /// Parse a CAS Announcement from a JSON value.
    ///
    /// The value must be an object that has a JSON Document Hash. No entry is
    /// read here: a malformed one is reported by
    /// [`CasAnnouncement::update_hash`] for the DID it is keyed by, and a
    /// member name that is not a DID matches no DID.
    pub fn from_json_value(value: Value) -> Result<Self, CasAnnouncementError> {
        if !value.is_object() {
            return Err(CasAnnouncementError::NotAnObject);
        }
        let json_document_hash =
            crate::jcs::hash(&value).map_err(|e| CasAnnouncementError::NotIJson(e.into()))?;
        Ok(Self {
            json: value,
            json_document_hash,
        })
    }

    /// The decoded value of the entry keyed by `did`: the JSON Document Hash
    /// of the BTCR2 Signed Update the announcement names for `did`
    /// (did-btcr2/src/operations/resolve.md:174).
    ///
    /// The key is compared with `did`'s encoding as an exact string. A
    /// method-specific-id is lowercase (did-btcr2/src/algorithms.md:58), so a
    /// DID has one spelling, and a key that is not that spelling of a DID
    /// matches no DID. `Ok(None)` means the announcement announces no update
    /// for `did`. An entry that is not a string, is not base64url without
    /// padding, or does not decode to 32 bytes is an error, never "no update".
    /// Only the entry for `did` is read.
    pub fn update_hash(&self, did: &Did) -> Result<Option<Sha256Hash>, CasAnnouncementError> {
        let name = did.encode();
        let Some(entry) = self.json.get(name) else {
            return Ok(None);
        };
        let text = entry
            .as_str()
            .ok_or_else(|| CasAnnouncementError::NotAString {
                name: name.to_string(),
            })?;
        decode_hash_text(text).map(Some).map_err(|e| match e {
            HashTextError::NotBase64url(_) => CasAnnouncementError::NotBase64url {
                name: name.to_string(),
            },
            HashTextError::Length(len) => CasAnnouncementError::WrongLength {
                name: name.to_string(),
                len,
            },
        })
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

/// One entry of a sidecar's `casUpdates`, as read. Reading one never fails:
/// whether it is a CAS Announcement, and what it holds for the resolved DID,
/// is judged when a CAS Beacon Signal names it
/// (did-btcr2/src/operations/resolve.md:172-174).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CasUpdatesEntry {
    /// A CAS Announcement. Its entries are not judged yet.
    Announcement(CasAnnouncement),
    /// A value that is not a JSON object. It has a JSON Document Hash, so a
    /// signal can carry it: INVALID_DID_UPDATE when one does.
    NotAnObject {
        /// The entry, as read.
        json: Value,
        /// The JSON Document Hash of `json`.
        json_document_hash: Sha256Hash,
    },
    /// An entry with no JSON Document Hash ([`NoCanonicalForm`]). A signal
    /// carries a hash, so none can name it.
    Unhashable {
        /// The entry, as read.
        json: Value,
    },
}

impl From<Value> for CasUpdatesEntry {
    fn from(json: Value) -> Self {
        match crate::jcs::hash(&json) {
            Ok(json_document_hash) if json.is_object() => Self::Announcement(CasAnnouncement {
                json,
                json_document_hash,
            }),
            Ok(json_document_hash) => Self::NotAnObject {
                json,
                json_document_hash,
            },
            Err(_) => Self::Unhashable { json },
        }
    }
}

impl From<CasAnnouncement> for CasUpdatesEntry {
    fn from(announcement: CasAnnouncement) -> Self {
        Self::Announcement(announcement)
    }
}

/// The entry's JSON, as read.
impl AsRef<Value> for CasUpdatesEntry {
    fn as_ref(&self) -> &Value {
        match self {
            Self::Announcement(announcement) => announcement.as_ref(),
            Self::NotAnObject { json, .. } | Self::Unhashable { json } => json,
        }
    }
}

impl CasUpdatesEntry {
    /// The JSON Document Hash, by which a signal names the entry.
    pub(crate) fn json_document_hash(&self) -> Option<Sha256Hash> {
        match self {
            Self::Announcement(announcement) => Some(announcement.json_document_hash()),
            Self::NotAnObject {
                json_document_hash, ..
            } => Some(*json_document_hash),
            Self::Unhashable { .. } => None,
        }
    }

    /// What the entry announces for `did`, as [`CasAnnouncement::update_hash`]
    /// says, or the refusal of one that is not a CAS Announcement.
    pub(crate) fn update_hash(
        &self,
        did: &Did,
    ) -> Result<Option<Sha256Hash>, CasAnnouncementError> {
        match self {
            Self::Announcement(announcement) => announcement.update_hash(did),
            Self::NotAnObject { .. } => Err(CasAnnouncementError::NotAnObject),
            Self::Unhashable { json } => {
                CasAnnouncement::from_json_value(json.clone())?.update_hash(did)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::test_support::smt::non_canonical_base64url;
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

    /// Each DID maps to its decoded update hash (resolve.md:174), the key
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
        let update_hash = announcement.update_hash(&did(DID)).unwrap().unwrap();
        assert_eq!(
            hex::encode(update_hash.as_bytes()),
            "a0c3578a01cd2f6e5120f00004b5a0629134d3e90f321b59ddba87504e540879"
        );
        assert_eq!(
            announcement.update_hash(&did(GENESIS_DID)).unwrap(),
            Some(decode_hash_text("HzTsXsnLOWpjbGn931-dkdi3xCQQMFy8MrXCgak3B-o").unwrap())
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
        assert_eq!(announcement.update_hash(&did(DID)), Ok(None));
    }

    /// Member names a JSON parser must unescape and the canonicalizer must
    /// escape again: NUL, U+2028, a character outside the Basic
    /// Multilingual Plane (a surrogate pair in JSON text), a quotation mark
    /// and a backslash. The parse canonicalizes the announcement for its
    /// JSON Document Hash, so a canonicalizer that stopped round-tripping such
    /// a name fails here.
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
    }

    /// An empty object is an announcement that names no DID.
    #[test]
    fn an_empty_cas_announcement_names_no_did() {
        let announcement = CasAnnouncement::from_json_value(json!({})).unwrap();
        assert_eq!(announcement.update_hash(&did(DID)), Ok(None));
        assert_eq!(announcement.as_ref(), &json!({}));
    }

    /// Every fault of the entry read is its own variant, naming the DID it is
    /// keyed by. A value that is not an object is refused by the parse.
    #[test]
    fn every_cas_announcement_fault_is_its_own_variant() {
        let name = || DID.to_string();
        let [padded, outside_the_alphabet, pad_bits] =
            non_canonical_base64url(UPDATE_HASH).map(|(_, text)| text);
        let cases = [
            (json!(1), CasAnnouncementError::NotAString { name: name() }),
            (
                json!(null),
                CasAnnouncementError::NotAString { name: name() },
            ),
            (json!({}), CasAnnouncementError::NotAString { name: name() }),
            (
                json!(padded),
                CasAnnouncementError::NotBase64url { name: name() },
            ),
            (
                json!(outside_the_alphabet),
                CasAnnouncementError::NotBase64url { name: name() },
            ),
            (
                json!(pad_bits),
                CasAnnouncementError::NotBase64url { name: name() },
            ),
            (
                json!(URL_SAFE_NO_PAD.encode([0u8; 31])),
                CasAnnouncementError::WrongLength {
                    name: name(),
                    len: 31,
                },
            ),
            (
                json!(URL_SAFE_NO_PAD.encode([0u8; 33])),
                CasAnnouncementError::WrongLength {
                    name: name(),
                    len: 33,
                },
            ),
        ];
        for (entry, expected) in cases {
            let announcement =
                CasAnnouncement::from_json_value(json!({ DID: entry.clone() })).unwrap();
            assert_eq!(
                announcement.update_hash(&did(DID)),
                Err(expected),
                "{entry}"
            );
        }
        for value in [json!([]), json!("x"), json!(1), json!(null)] {
            assert_eq!(
                CasAnnouncement::from_json_value(value.clone()),
                Err(CasAnnouncementError::NotAnObject),
                "{value}"
            );
        }
    }

    /// Another DID's malformed entry changes nothing for the DID being
    /// resolved (did-btcr2/src/operations/resolve.md:174): the announcement
    /// parses, a good entry is read, and a missing one is no update.
    #[test]
    fn a_bad_entry_for_another_did_has_no_effect() {
        let mut bad = vec![
            json!(1),
            json!(null),
            json!({}),
            json!(URL_SAFE_NO_PAD.encode([0u8; 31])),
        ];
        bad.extend(non_canonical_base64url(UPDATE_HASH).map(|(_, text)| json!(text)));
        let expected = decode_hash_text(UPDATE_HASH).unwrap();
        for entry in bad {
            let with = json!({ DID: UPDATE_HASH, GENESIS_DID: entry });
            let announcement = CasAnnouncement::from_json_value(with.clone()).unwrap();
            assert_eq!(announcement.update_hash(&did(DID)), Ok(Some(expected)));
            assert_eq!(announcement.as_ref(), &with);
            assert_eq!(
                announcement.json_document_hash(),
                crate::jcs::hash(&with).unwrap()
            );

            let without = CasAnnouncement::from_json_value(json!({ GENESIS_DID: entry })).unwrap();
            assert_eq!(without.update_hash(&did(DID)), Ok(None), "{entry}");
        }
    }

    /// `1e400` has no finite double, so an announcement holding it, under
    /// whatever DID, has no JSON Document Hash and is refused with the
    /// canonicalizer's reason as the source. Under default features it is not
    /// JSON to serde_json, and there is no value to refuse.
    #[test]
    fn a_cas_announcement_with_no_json_document_hash_is_refused() {
        let text = format!(r#"{{"{DID}": "{UPDATE_HASH}", "{GENESIS_DID}": 1e400}}"#);
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            return;
        };
        let error = CasAnnouncement::from_json_value(value).unwrap_err();
        assert!(
            matches!(error, CasAnnouncementError::NotIJson(_)),
            "{error:?}"
        );
        let source = std::error::Error::source(&error).unwrap().to_string();
        assert!(source.contains("no RFC 8785 canonical form"), "{source}");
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
            (
                CasAnnouncementError::NotIJson(NoCanonicalForm("a reason".into())),
                "the CAS Announcement is not I-JSON",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        assert_eq!(NoCanonicalForm("a reason".into()).to_string(), "a reason");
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
