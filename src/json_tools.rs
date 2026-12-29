use crate::error::Btcr2Error;
use crate::identifier::{DidSyntax, HashTextError, Sha256Hash, decode_hash_text, parse_did_syntax};
use crate::limits;
use onlyerror::Error;
use serde_json::Value;
use std::fmt::Display;

/// Why a member of a JSON document could not be read. Crate-private: it
/// reaches callers only as the source of the error the document or update
/// parser returns, so its messages are written for that chain.
#[derive(Error, Debug)]
pub(crate) enum JsonError {
    /// A member has the wrong JSON type.
    #[error("object key `{0}` was expected to be type `{1}`")]
    UnexpectedJsonType(String, ExpectedType),

    /// The value a member is read from is not a JSON object. Holds the member's
    /// name.
    #[error("the value that should hold `{0}` is not a JSON object")]
    NotAnObject(String),

    /// A required member is absent.
    #[error("object key `{0}` does not exist")]
    JsonMissingKey(String),

    /// A member that holds a hash decodes, but not to 32 bytes.
    #[error("invalid SHA256 hash: {key} decodes to {len} bytes, not 32")]
    HashLength {
        /// The member's name.
        key: String,
        /// The number of bytes the member decodes to.
        len: usize,
    },

    /// A member that holds a hash is not base64url text.
    #[error("invalid SHA256 hash: {key}")]
    InvalidHashEncoding {
        /// The member's name.
        key: String,
        /// The base64url decoder's refusal.
        #[source]
        source: base64::DecodeError,
    },

    /// A `controller` entry that does not conform to DID syntax (DID Core 1.1
    /// §3.1: `did:` + a method name + `:` + a method-specific id). Holds the
    /// entry as the message shows it, cut when it is long.
    #[error("controller `{0}` does not conform to DID syntax")]
    InvalidControllerDid(String),

    /// A key in the document does not decode.
    #[error("a key in the document is malformed")]
    Key(#[from] crate::key::Error),

    /// A DID-valued member is not a valid DID. Only for a DID-valued member
    /// that fails the identifier parse: built explicitly at that parse, with
    /// no `From` impl, so no other spec error can become a member error.
    #[error("a DID-valued member is not a valid DID")]
    DidMember(#[source] Btcr2Error),

    /// A beacon service is malformed (for example, its endpoint is not a
    /// Bitcoin address on the DID's network).
    #[error("a beacon service is malformed")]
    Beacon(#[from] crate::beacon::Error),

    /// A service `type` is a set of strings, one of which names a beacon
    /// type. A beacon service's `type` must be a single string.
    #[error(
        "service `type` is a set naming beacon type `{0}`; a beacon service's `type` must be a single string"
    )]
    BeaconTypeInSet(String),

    /// A DID document's `@context` does not begin with the DID Core 1.1
    /// context URL (DID Core 1.1 §JSON-LD).
    #[error("`@context` must begin with `https://www.w3.org/ns/did/v1.1`")]
    ContextFirstEntry,

    /// A DID document's `@context` does not include the btcr2 context URL
    /// (did-btcr2/src/data-structures.md:59-61).
    #[error("`@context` must include `https://btcr2.dev/context/v1`")]
    ContextMissingBtcr2,

    /// An entry of a DID document's `@context` after the first, at the given
    /// index, is neither a string nor an object (DID Core 1.1 §JSON-LD).
    #[error("`@context` entry {0} is neither a string nor an object")]
    ContextEntryType(usize),

    /// `verificationMethod` or a verification relationship holds one entry
    /// twice. DID Core 1.1 defines these properties as sets.
    #[error("`{property}` holds `{item}` more than once")]
    RepeatedItem {
        /// The property's name.
        property: &'static str,
        /// The entry as the message shows it, cut when it is long: a reference
        /// as written, or an embedded object's `id` (its canonical text when it
        /// has none).
        item: String,
    },

    /// Two services have one `id` (CID 1.0 §2.1.4).
    #[error("more than one service has the id `{id}`")]
    RepeatedServiceId {
        /// The `id` as the later service declares it, cut when it is long.
        id: String,
    },
}

/// Lets the document parser convert the parse error of a member type whose
/// parse cannot fail (`VerificationMethodId`).
impl From<std::convert::Infallible> for JsonError {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

/// The JSON type a member was expected to have.
#[derive(Debug)]
pub(crate) enum ExpectedType {
    UnsignedInteger,
    String,
    Array,
    /// Either a JSON string or a JSON object — the two shapes a
    /// verification-relationship entry may take.
    StringOrObject,
    /// Either a JSON string or a JSON array of strings — the two shapes
    /// `controller` may take.
    StringOrArray,
}

impl Display for ExpectedType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExpectedType::UnsignedInteger => write!(f, "unsigned integer"),
            ExpectedType::String => write!(f, "String"),
            ExpectedType::Array => write!(f, "Array"),
            ExpectedType::StringOrObject => write!(f, "string or object"),
            ExpectedType::StringOrArray => write!(f, "string or array of strings"),
        }
    }
}

/// The hash the member `key` of `value` holds as base64url text, decoded by
/// [`decode_hash_text`], the decoder every reader of hash text shares.
pub(crate) fn hash_from_object(value: &Value, key: &str) -> Result<Sha256Hash, JsonError> {
    let s = string_from_object(value, key)?;
    decode_hash_text(s).map_err(|e| match e {
        HashTextError::NotBase64url(source) => JsonError::InvalidHashEncoding {
            key: key.into(),
            source,
        },
        HashTextError::Length(len) => JsonError::HashLength {
            key: key.into(),
            len,
        },
    })
}

/// The member `key` of the JSON object `value`; `None` when it is absent or
/// null. A `value` that is not an object is refused as such: indexing it would
/// give null, and the reader would report a missing key. Every reader in this
/// module goes through here.
pub(crate) fn member<'v>(value: &'v Value, key: &str) -> Result<Option<&'v Value>, JsonError> {
    let members = value
        .as_object()
        .ok_or_else(|| JsonError::NotAnObject(key.into()))?;
    Ok(members.get(key).filter(|member| !member.is_null()))
}

/// The member `key` of `value` as a string. An absent or null member is
/// [`JsonError::JsonMissingKey`].
pub(crate) fn string_from_object<'value>(
    value: &'value Value,
    key: &str,
) -> Result<&'value str, JsonError> {
    optional_string_from_object(value, key)?.ok_or_else(|| JsonError::JsonMissingKey(key.into()))
}

/// The member `key` of `value` as a string, or `None` when it is absent or
/// null.
pub(crate) fn optional_string_from_object<'value>(
    value: &'value Value,
    key: &str,
) -> Result<Option<&'value str>, JsonError> {
    member(value, key)?
        .map(|member| {
            member
                .as_str()
                .ok_or_else(|| JsonError::UnexpectedJsonType(key.into(), ExpectedType::String))
        })
        .transpose()
}

/// The member `key` of `value` as an unsigned integer, over the whole range of
/// `u64`. An absent or null member is [`JsonError::JsonMissingKey`].
pub(crate) fn uint_from_object(value: &Value, key: &str) -> Result<u64, JsonError> {
    member(value, key)?
        .ok_or_else(|| JsonError::JsonMissingKey(key.into()))?
        .as_u64()
        .ok_or_else(|| JsonError::UnexpectedJsonType(key.into(), ExpectedType::UnsignedInteger))
}

/// The entries of the array member `key` of `value`, each read by `map_fn`;
/// empty when the member is absent or null.
pub(crate) fn vec_from_object<T, F>(
    value: &Value,
    key: &str,
    map_fn: F,
) -> Result<Vec<T>, JsonError>
where
    F: Fn(&Value) -> Result<T, JsonError>,
{
    match member(value, key)? {
        None => Ok(Vec::new()),
        Some(member) => member
            .as_array()
            .ok_or_else(|| JsonError::UnexpectedJsonType(key.into(), ExpectedType::Array))?
            .iter()
            .map(map_fn)
            .collect(),
    }
}

/// The `controller` member of `value` per DID Core 1.1 §5.1.2: absent, a
/// string, or a set of strings, each of which conforms to DID syntax (§3.1) —
/// any DID method, not only `did:btcr2`. A `did:btcr2:_` placeholder passes
/// (`_` is an `idchar`), so intermediate documents parse with the same rule.
pub(crate) fn controllers_from_object(value: &Value) -> Result<Vec<String>, JsonError> {
    let entry = |item: &Value| -> Result<String, JsonError> {
        let s = item.as_str().ok_or_else(|| {
            JsonError::UnexpectedJsonType("controller".into(), ExpectedType::String)
        })?;
        if is_did_syntax(s) {
            Ok(s.to_owned())
        } else {
            Err(JsonError::InvalidControllerDid(limits::shown(
                s,
                limits::SHOWN_TEXT_CHARS,
            )))
        }
    };
    match member(value, "controller")? {
        None => Ok(Vec::new()),
        Some(item @ Value::String(_)) => Ok(vec![entry(item)?]),
        Some(Value::Array(items)) => items.iter().map(entry).collect(),
        Some(_) => Err(JsonError::UnexpectedJsonType(
            "controller".into(),
            ExpectedType::StringOrArray,
        )),
    }
}

/// DID Core 1.1 §3.1 DID syntax, any method — the `controller` rule. A DID
/// URL (path, query or fragment present) is not a controller DID. Delegates
/// to the crate's one DID-syntax parser, `identifier::parse_did_syntax`.
pub(crate) fn is_did_syntax(s: &str) -> bool {
    matches!(parse_did_syntax(s), Ok(DidSyntax::Did { .. }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    /// A hash member is read by the shared hash-text decoder: 32 bytes of
    /// base64url without padding decode; padding, a symbol outside the
    /// URL-safe alphabet and non-zero trailing bits are not base64url; other
    /// lengths are refused naming the length.
    #[test]
    fn hash_from_object_applies_the_hash_text_rules() {
        let hash = [0x5au8; 32];
        let text = URL_SAFE_NO_PAD.encode(hash);
        let decoded = hash_from_object(&json!({ "targetHash": text }), "targetHash")
            .expect("32 bytes of base64url decode");
        assert_eq!(decoded, Sha256Hash::from(hash));

        // The last symbol of 32 bytes' text carries two unused bits.
        let mut trailing = text.clone();
        trailing.pop();
        trailing.push('B');
        // `trailing` changes the bytes too; this one differs in the pad bits
        // alone.
        let same_bytes = crate::test_support::smt::with_pad_bit(&text);
        assert_eq!(same_bytes[..42], text[..42]);
        assert_ne!(same_bytes, trailing);
        for bad in [
            format!("{text}="),
            format!("{}+", &text[..42]),
            trailing,
            same_bytes,
        ] {
            let err = hash_from_object(&json!({ "sourceHash": bad }), "sourceHash")
                .expect_err("not base64url without padding");
            assert!(
                matches!(&err, JsonError::InvalidHashEncoding { key, .. } if key == "sourceHash"),
                "{bad}: {err:?}"
            );
        }

        let short = URL_SAFE_NO_PAD.encode([0u8; 31]);
        let err = hash_from_object(&json!({ "sourceHash": short }), "sourceHash")
            .expect_err("31 bytes are not a hash");
        assert!(
            matches!(&err, JsonError::HashLength { key, len: 31 } if key == "sourceHash"),
            "{err:?}"
        );
    }

    /// DID Core 1.1 §3.1: the method name is lowercase alphanumeric, the
    /// method-specific id is colon-separated `idchar` runs whose last run is
    /// non-empty, and `%HH` is the only escape.
    #[test]
    fn did_syntax_accepts_any_method_and_rejects_malformed_identifiers() {
        for ok in [
            "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6",
            "did:btcr2:_",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:example:123456789abcdefghi",
            "did:web:example.com:user:alice",
            "did:example:a::b",
            "did:example:%E2%9C%93",
            "did:ex4mple:a-b.c_d",
        ] {
            assert!(is_did_syntax(ok), "{ok} is a DID");
        }
        for bad in [
            "",
            "did:",
            "did:example",
            "did:example:",
            "did:Example:abc",
            "did:ex ample:abc",
            "did:example:abc:",
            "did:example:ab c",
            "did:example:ab#c",
            "did:example:ab/c",
            "did:example:ab?c",
            "did:example:%G1",
            "did:example:%4",
            "https://example.com",
            "btcr2:abc",
        ] {
            assert!(!is_did_syntax(bad), "{bad} is not a DID");
        }
    }

    /// Each member error names its own fault only, in lowercase: a wrapped
    /// cause is its source, never repeated in its message.
    #[test]
    fn member_error_messages_name_only_their_own_fault() {
        use crate::key::PublicKeyExt as _;
        use std::error::Error as _;

        let key = crate::key::PublicKey::from_multikey("x").expect_err("not a Multikey");
        let did = "x"
            .parse::<crate::identifier::Did>()
            .expect_err("not a DID");
        let beacon = "x"
            .parse::<crate::beacon::BeaconType>()
            .expect_err("not a beacon type");
        let decode = URL_SAFE_NO_PAD.decode("!").expect_err("not base64url");
        let rows: [(JsonError, &str, bool); 16] = [
            (
                JsonError::UnexpectedJsonType("service".into(), ExpectedType::Array),
                "object key `service` was expected to be type `Array`",
                false,
            ),
            (
                JsonError::UnexpectedJsonType(
                    "targetVersionId".into(),
                    ExpectedType::UnsignedInteger,
                ),
                "object key `targetVersionId` was expected to be type `unsigned integer`",
                false,
            ),
            (
                JsonError::NotAnObject("id".into()),
                "the value that should hold `id` is not a JSON object",
                false,
            ),
            (
                JsonError::JsonMissingKey("id".into()),
                "object key `id` does not exist",
                false,
            ),
            (
                JsonError::HashLength {
                    key: "sourceHash".into(),
                    len: 31,
                },
                "invalid SHA256 hash: sourceHash decodes to 31 bytes, not 32",
                false,
            ),
            (
                JsonError::InvalidHashEncoding {
                    key: "sourceHash".into(),
                    source: decode,
                },
                "invalid SHA256 hash: sourceHash",
                true,
            ),
            (
                JsonError::InvalidControllerDid("alice".into()),
                "controller `alice` does not conform to DID syntax",
                false,
            ),
            (
                JsonError::from(key),
                "a key in the document is malformed",
                true,
            ),
            (
                JsonError::DidMember(did),
                "a DID-valued member is not a valid DID",
                true,
            ),
            (
                JsonError::from(beacon),
                "a beacon service is malformed",
                true,
            ),
            (
                JsonError::BeaconTypeInSet("SingletonBeacon".into()),
                "service `type` is a set naming beacon type `SingletonBeacon`; a beacon service's `type` must be a single string",
                false,
            ),
            (
                JsonError::ContextFirstEntry,
                "`@context` must begin with `https://www.w3.org/ns/did/v1.1`",
                false,
            ),
            (
                JsonError::ContextMissingBtcr2,
                "`@context` must include `https://btcr2.dev/context/v1`",
                false,
            ),
            (
                JsonError::ContextEntryType(2),
                "`@context` entry 2 is neither a string nor an object",
                false,
            ),
            (
                JsonError::RepeatedItem {
                    property: "authentication",
                    item: "#key-0".into(),
                },
                "`authentication` holds `#key-0` more than once",
                false,
            ),
            (
                JsonError::RepeatedServiceId {
                    id: "#beacon".into(),
                },
                "more than one service has the id `#beacon`",
                false,
            ),
        ];
        for (err, message, has_source) in rows {
            assert_eq!(err.to_string(), message);
            assert_eq!(err.source().is_some(), has_source, "{message}");
        }
    }

    /// A member read of a value that is not an object is refused as such by
    /// every reader, naming the member: no key of a number is missing.
    #[test]
    fn every_reader_refuses_a_value_that_is_not_an_object() {
        type Reader = fn(&Value) -> Result<(), JsonError>;
        let readers: [(&str, &str, Reader); 7] = [
            ("member", "id", |v| member(v, "id").map(drop)),
            ("hash", "sourceHash", |v| {
                hash_from_object(v, "sourceHash").map(drop)
            }),
            ("string", "id", |v| string_from_object(v, "id").map(drop)),
            ("optional string", "id", |v| {
                optional_string_from_object(v, "id").map(drop)
            }),
            ("unsigned integer", "targetVersionId", |v| {
                uint_from_object(v, "targetVersionId").map(drop)
            }),
            ("array", "service", |v| {
                vec_from_object(v, "service", |_| Ok(())).map(drop)
            }),
            ("controller", "controller", |v| {
                controllers_from_object(v).map(drop)
            }),
        ];
        for value in [
            json!(1),
            json!([]),
            json!([{ "id": "x" }]),
            json!("id"),
            json!(true),
            Value::Null,
        ] {
            for (reader, key, read) in readers {
                let result = read(&value);
                assert!(
                    matches!(&result, Err(JsonError::NotAnObject(k)) if k == key),
                    "{reader} of {value}: {result:?}"
                );
            }
        }
    }

    /// In an object, an absent member and a null one are alike: missing to a
    /// reader that requires it, `None` or empty to one that does not.
    #[test]
    fn an_absent_or_null_member_of_an_object_is_missing() {
        for object in [json!({}), json!({ "id": null })] {
            assert!(
                matches!(member(&object, "id"), Ok(None)),
                "member of {object}"
            );
            assert!(
                matches!(optional_string_from_object(&object, "id"), Ok(None)),
                "optional string of {object}"
            );
            assert!(
                matches!(vec_from_object(&object, "id", |_| Ok(())), Ok(entries) if entries.is_empty()),
                "array of {object}"
            );
            for (reader, result) in [
                ("string", string_from_object(&object, "id").map(drop)),
                ("hash", hash_from_object(&object, "id").map(drop)),
                (
                    "unsigned integer",
                    uint_from_object(&object, "id").map(drop),
                ),
            ] {
                assert!(
                    matches!(&result, Err(JsonError::JsonMissingKey(k)) if k == "id"),
                    "{reader} of {object}: {result:?}"
                );
            }
        }
    }

    /// An unsigned member reads over the whole range of `u64`. A negative
    /// number, a fraction, a string and 2^64 are of another type.
    #[test]
    fn uint_from_object_reads_the_whole_unsigned_range() {
        let object = |number: &str| -> Value {
            serde_json::from_str(&format!(r#"{{"n":{number}}}"#)).expect("JSON")
        };
        for (text, expected) in [("0", 0), ("1", 1), ("18446744073709551615", u64::MAX)] {
            let read = uint_from_object(&object(text), "n");
            assert!(matches!(read, Ok(n) if n == expected), "{text}: {read:?}");
        }
        for text in ["-1", "1.5", r#""2""#, "18446744073709551616"] {
            let read = uint_from_object(&object(text), "n");
            assert!(
                matches!(
                    &read,
                    Err(JsonError::UnexpectedJsonType(k, ExpectedType::UnsignedInteger)) if k == "n"
                ),
                "{text}: {read:?}"
            );
        }
    }

    /// `controller` is absent, a string, or an array of strings, each a DID of
    /// any method; anything else is a typed error naming the field.
    #[test]
    fn controllers_accept_a_string_or_an_array_of_dids() {
        assert_eq!(
            controllers_from_object(&json!({})).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            controllers_from_object(&json!({ "controller": null })).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            controllers_from_object(&json!({ "controller": "did:example:one" })).unwrap(),
            vec!["did:example:one"]
        );
        assert_eq!(
            controllers_from_object(&json!({ "controller": ["did:btcr2:_", "did:key:z6Mk"] }))
                .unwrap(),
            vec!["did:btcr2:_", "did:key:z6Mk"]
        );
        assert!(matches!(
            controllers_from_object(&json!({ "controller": "not a did" })),
            Err(JsonError::InvalidControllerDid(s)) if s == "not a did"
        ));
        assert!(matches!(
            controllers_from_object(&json!({ "controller": ["did:example:one", 7] })),
            Err(JsonError::UnexpectedJsonType(field, ExpectedType::String)) if field == "controller"
        ));
        assert!(matches!(
            controllers_from_object(&json!({ "controller": { "id": "did:example:one" } })),
            Err(JsonError::UnexpectedJsonType(field, ExpectedType::StringOrArray)) if field == "controller"
        ));
    }
}
