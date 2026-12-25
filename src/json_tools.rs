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
    Number,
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
            ExpectedType::Number => write!(f, "Number"),
            ExpectedType::String => write!(f, "String"),
            ExpectedType::Array => write!(f, "Array"),
            ExpectedType::StringOrObject => write!(f, "string or object"),
            ExpectedType::StringOrArray => write!(f, "string or array of strings"),
        }
    }
}

/// The hash `value[key]` holds as base64url text, decoded by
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

/// Returns value[key] as a str if it is a JSON string.
pub(crate) fn string_from_object<'value>(
    value: &'value Value,
    key: &str,
) -> Result<&'value str, JsonError> {
    optional_string_from_object(value, key)
        .map(|maybe_int| maybe_int.ok_or_else(|| JsonError::JsonMissingKey(key.into())))?
}

/// Returns value[key] as a str if it is a JSON string, or `None` if the key is missing.
pub(crate) fn optional_string_from_object<'value>(
    value: &'value Value,
    key: &str,
) -> Result<Option<&'value str>, JsonError> {
    let obj = &value[key];

    if obj.is_null() {
        Ok(None)
    } else {
        obj.as_str()
            .map(Option::Some)
            .ok_or_else(|| JsonError::UnexpectedJsonType(key.into(), ExpectedType::String))
    }
}

/// Returns value[key] as an int if it is a JSON number.
pub(crate) fn int_from_object(value: &Value, key: &str) -> Result<i64, JsonError> {
    optional_int_from_object(value, key)
        .map(|maybe_int| maybe_int.ok_or_else(|| JsonError::JsonMissingKey(key.into())))?
}

/// Returns value[key] as an int if it is a JSON number, or `None` if the key is missing.
pub(crate) fn optional_int_from_object(value: &Value, key: &str) -> Result<Option<i64>, JsonError> {
    let obj = &value[key];

    if obj.is_null() {
        Ok(None)
    } else {
        obj.as_i64()
            .map(Option::Some)
            .ok_or_else(|| JsonError::UnexpectedJsonType(key.into(), ExpectedType::Number))
    }
}

/// Create a vector of any type from `value[key]` using a map function.
pub(crate) fn vec_from_object<T, F>(
    value: &Value,
    key: &str,
    map_fn: F,
) -> Result<Vec<T>, JsonError>
where
    F: Fn(&Value) -> Result<T, JsonError>,
{
    let obj = &value[key];

    if obj.is_null() {
        Ok(Vec::new())
    } else {
        obj.as_array()
            .ok_or_else(|| JsonError::UnexpectedJsonType(key.into(), ExpectedType::Array))?
            .iter()
            .map(map_fn)
            .collect::<Result<Vec<_>, JsonError>>()
    }
}

/// `value["controller"]` per DID Core 1.1 §5.1.2: absent, a string, or a set
/// of strings, each of which conforms to DID syntax (§3.1) — any DID method,
/// not only `did:btcr2`. A `did:btcr2:_` placeholder passes (`_` is an
/// `idchar`), so intermediate documents parse with the same rule.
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
    match value.get("controller") {
        None | Some(Value::Null) => Ok(Vec::new()),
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
        let rows: [(JsonError, &str, bool); 12] = [
            (
                JsonError::UnexpectedJsonType("service".into(), ExpectedType::Array),
                "object key `service` was expected to be type `Array`",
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
        ];
        for (err, message, has_source) in rows {
            assert_eq!(err.to_string(), message);
            assert_eq!(err.source().is_some(), has_source, "{message}");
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
