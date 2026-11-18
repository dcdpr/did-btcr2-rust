//! SMT Proofs: a DID's leaf in an SMT Beacon's Sparse Merkle Tree
//! (did-btcr2/src/data-structures.md:296-333).
//!
//! Parsing checks structure and base64url form only; the lengths of the
//! decoded bytes are checked by verification
//! (did-btcr2/src/algorithms.md:175-181).
#![warn(clippy::unwrap_used)]

use crate::identifier::{decode_base64url, is_only_non_zero_pad_bits};
use onlyerror::Error;
use serde_json::{Map, Value};

/// Why a JSON value is not an SMT Proof. It carries no specification error
/// code of its own: a resolver reports a malformed proof as `INVALID_OPTIONS`
/// for the sidecar, and ignores a proof refused as
/// [`SmtProofError::IdNonZeroPadBits`]
/// (did-btcr2/src/operations/resolve.md:82).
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
    /// zero (RFC 4648 §3.5). A resolver ignores such a proof
    /// (did-btcr2/src/operations/resolve.md:82).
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

/// An SMT Proof, as did-btcr2/src/data-structures.md:296-333 defines it.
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
}

/// The JSON the proof was parsed from.
impl AsRef<Value> for SmtProof {
    fn as_ref(&self) -> &Value {
        &self.json
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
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
    #[test]
    fn the_spec_example_proofs_parse_to_their_decoded_bytes() {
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
            assert_eq!(proof.as_ref(), &value);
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
}
