//! RFC 8785 JSON Canonicalization Scheme, and the JSON Document Hashing
//! algorithm built on it (did-btcr2/src/algorithms.md:136-139: encode with
//! JCS, then SHA-256).
//!
//! The only place in the workspace that calls `serde_jcs`. Object members sort
//! by the UTF-16 code units of their unescaped names (RFC 8785 §3.2.3) and
//! every number, integers included, is written in its ECMAScript form
//! (§3.2.2.3), so an integer above 2^53 is written as the nearest double.
//!
//! Input is a parsed `serde_json::Value`, never an arbitrary `Serialize`
//! type: every hash is over parsed JSON, so one JSON text has one hash.
#![warn(clippy::unwrap_used)]

use crate::identifier::Sha256Hash;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

/// The RFC 8785 canonical form of `value`.
pub(crate) fn canonicalize(value: &Value) -> String {
    // serde_jcs fails only on a non-finite number or a non-string object key;
    // a serde_json::Value can hold neither.
    serde_jcs::to_string(value).expect(
        "a serde_json::Value has only finite numbers and string keys, the only inputs serde_jcs rejects",
    )
}

/// SHA-256 over the UTF-8 bytes of [`canonicalize`]`(value)`: the JSON
/// Document Hashing algorithm.
pub(crate) fn hash(value: &Value) -> Sha256Hash {
    let digest: [u8; 32] = Sha256::digest(canonicalize(value).as_bytes()).into();
    Sha256Hash::from(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonicalize_sorts_keys_and_hash_is_sha256_of_it() {
        let value = json!({"b": 1, "a": 2});
        assert_eq!(canonicalize(&value), r#"{"a":2,"b":1}"#);

        let expected: [u8; 32] = Sha256::digest(br#"{"a":2,"b":1}"#).into();
        assert_eq!(hash(&value), Sha256Hash::from(expected));
    }
}
