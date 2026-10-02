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

    /// The input/output pairs of the RFC 8785 reference implementation
    /// (fixtures/rfc8785/README.md records their source and licence).
    #[test]
    fn rfc8785_vectors_canonicalize_byte_exactly() {
        const VECTORS: [(&str, &str, &str); 6] = [
            (
                "arrays",
                include_str!("../fixtures/rfc8785/input/arrays.json"),
                include_str!("../fixtures/rfc8785/output/arrays.json"),
            ),
            (
                "french",
                include_str!("../fixtures/rfc8785/input/french.json"),
                include_str!("../fixtures/rfc8785/output/french.json"),
            ),
            (
                "structures",
                include_str!("../fixtures/rfc8785/input/structures.json"),
                include_str!("../fixtures/rfc8785/output/structures.json"),
            ),
            (
                "unicode",
                include_str!("../fixtures/rfc8785/input/unicode.json"),
                include_str!("../fixtures/rfc8785/output/unicode.json"),
            ),
            (
                "values",
                include_str!("../fixtures/rfc8785/input/values.json"),
                include_str!("../fixtures/rfc8785/output/values.json"),
            ),
            (
                "weird",
                include_str!("../fixtures/rfc8785/input/weird.json"),
                include_str!("../fixtures/rfc8785/output/weird.json"),
            ),
        ];
        for (name, input, output) in VECTORS {
            let value: Value = serde_json::from_str(input).unwrap();
            assert_eq!(canonicalize(&value), output, "{name}");
        }
    }

    /// RFC 8785 Appendix B: IEEE 754 bit patterns and their ECMAScript form.
    #[test]
    fn rfc8785_appendix_b_numbers() {
        const ROWS: [(u64, &str); 24] = [
            (0x0000000000000000, "0"),
            (0x8000000000000000, "0"),
            (0x0000000000000001, "5e-324"),
            (0x8000000000000001, "-5e-324"),
            (0x7fefffffffffffff, "1.7976931348623157e+308"),
            (0xffefffffffffffff, "-1.7976931348623157e+308"),
            (0x4340000000000000, "9007199254740992"),
            (0xc340000000000000, "-9007199254740992"),
            (0x4430000000000000, "295147905179352830000"),
            (0x44b52d02c7e14af5, "9.999999999999997e+22"),
            (0x44b52d02c7e14af6, "1e+23"),
            (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
            (0x444b1ae4d6e2ef4e, "999999999999999700000"),
            (0x444b1ae4d6e2ef4f, "999999999999999900000"),
            (0x444b1ae4d6e2ef50, "1e+21"),
            (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
            (0x3eb0c6f7a0b5ed8d, "0.000001"),
            (0x41b3de4355555553, "333333333.3333332"),
            (0x41b3de4355555554, "333333333.33333325"),
            (0x41b3de4355555555, "333333333.3333333"),
            (0x41b3de4355555556, "333333333.3333334"),
            (0x41b3de4355555557, "333333333.33333343"),
            (0xbecbf647612f3696, "-0.0000033333333333333333"),
            (0x43143ff3c1cb0959, "1424953923781206.2"),
        ];
        for (bits, expected) in ROWS {
            let value = Value::from(f64::from_bits(bits));
            assert_eq!(canonicalize(&value), expected, "bits {bits:#018x}");
        }

        // The NaN and Infinity rows, for which RFC 8785 requires an error,
        // cannot be built: a Value holds no non-finite number, which is why
        // the `expect` in `canonicalize` is unreachable.
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(serde_json::Number::from_f64(x).is_none(), "{x}");
        }
    }

    /// RFC 8785 §3.2.3: members sort by the UTF-16 code units of their
    /// unescaped names.
    #[test]
    fn object_keys_sort_by_utf16_code_units() {
        let section_3_2_3 = concat!(
            r#"{"\r":"Carriage Return","1":"One",""#,
            "\u{80}",
            r#"":"Control",""#,
            "\u{f6}",
            r#"":"Latin Small Letter O With Diaeresis",""#,
            "\u{20ac}",
            r#"":"Euro Sign",""#,
            "\u{1f600}",
            r#"":"Emoji: Grinning Face",""#,
            "\u{fb33}",
            r#"":"Hebrew Letter Dalet With Dagesh"}"#
        );
        let rows: [(&str, &str); 6] = [
            // RFC 8785 §3.2.3 example, written with the RFC's own escapes
            // (U+FB33 must stay one code point). Escaped-UTF-8 ordering puts
            // "1" before "\r" and U+FB33 before the emoji.
            (
                r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#,
                section_3_2_3,
            ),
            // A name that is a prefix of another sorts first. Escaped-UTF-8
            // ordering compares the space with the closing quote and puts
            // "a b" first.
            (r#"{"a b":1,"a":2}"#, r#"{"a":2,"a b":1}"#),
            // The unescaped quote (0x22) sorts before '#' (0x23).
            // Escaped-UTF-8 ordering compares its escape '\' (0x5C) and puts
            // "a#" first.
            (r#"{"a#":1,"a\"b":2}"#, r#"{"a\"b":2,"a#":1}"#),
            // Orders the same under escaped-byte ordering; kept for RFC 8785
            // conformance.
            (r#"{"a]":1,"a\\":2,"a":3}"#, r#"{"a":3,"a\\":2,"a]":1}"#),
            // A newline (0x0A) sorts before 'A'. Escaped-UTF-8 ordering
            // compares its escape '\' (0x5C) and puts "A" first.
            (r#"{"A":1,"\n":2}"#, r#"{"\n":2,"A":1}"#),
            // U+1F600 is the surrogate pair D83D DE00, which sorts before
            // U+E000. UTF-8 ordering (F0 vs EE) puts U+E000 first.
            (
                "{\"\u{e000}\":1,\"\u{1f600}\":2}",
                "{\"\u{1f600}\":2,\"\u{e000}\":1}",
            ),
        ];
        for (input, expected) in rows {
            let value: Value = serde_json::from_str(input).unwrap();
            assert_eq!(canonicalize(&value), expected, "{input}");
        }
    }

    /// RFC 8785 §3.2.2.3: an integer is written as the double nearest to it.
    /// An escaped-byte canonicalizer that writes integers as their decimal
    /// digits leaves every one of these unchanged.
    #[test]
    fn integers_are_written_as_the_nearest_double() {
        let input = "[9007199254740993,-9007199254740993,9999999999999999999,18446744073709551615,-9223372036854775808]";
        let value: Value = serde_json::from_str(input).unwrap();
        assert_eq!(
            canonicalize(&value),
            "[9007199254740992,-9007199254740992,10000000000000000000,18446744073709552000,-9223372036854776000]"
        );
    }

    /// The extremes a Value can hold canonicalize without reaching the
    /// `expect`: the largest and smallest finite doubles and a name using
    /// every escape class.
    #[test]
    fn canonicalize_accepts_every_finite_extreme_and_escape_class() {
        assert_eq!(canonicalize(&json!(f64::MAX)), "1.7976931348623157e+308");
        assert_eq!(canonicalize(&json!(-f64::MAX)), "-1.7976931348623157e+308");
        assert_eq!(canonicalize(&json!(5e-324)), "5e-324");

        let key = "\"\\\u{8}\u{c}\n\r\t\u{1}\u{1f}/\u{7f}";
        let mut object = serde_json::Map::new();
        object.insert(key.to_owned(), json!(1));
        let expected = concat!(r#"{"\"\\\b\f\n\r\t\u0001\u001f/"#, "\u{7f}", r#"":1}"#);
        assert_eq!(canonicalize(&Value::Object(object)), expected);
    }

    use std::path::{Path, PathBuf};

    /// Walk `src/`, `tests/` and `crates/` under the package root and return
    /// the number of `.rs` files visited, the `.rs` and `Cargo.toml` files that
    /// contain `needle` (as paths relative to the package root, minus
    /// `exclude`), and whether chain-capture's validation module was visited.
    /// Any read error panics: a file the walk cannot read is not a file it
    /// checked.
    fn files_naming(needle: &str, exclude: Option<&Path>) -> (usize, Vec<PathBuf>, bool) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let validate = Path::new("crates/chain-capture/src/validate.rs");
        let mut pending: Vec<PathBuf> = ["src", "tests", "crates"]
            .iter()
            .map(|dir| root.join(dir))
            .collect();
        let mut visited = 0;
        let mut found = Vec::new();
        let mut saw_validate = false;
        while let Some(dir) = pending.pop() {
            let entries = std::fs::read_dir(&dir)
                .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
            for entry in entries {
                let entry = entry.unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
                let path = entry.path();
                let file_type = entry
                    .file_type()
                    .unwrap_or_else(|e| panic!("cannot stat {}: {e}", path.display()));
                let name = entry.file_name();
                if file_type.is_dir() {
                    if name != "target" && name != "node_modules" {
                        pending.push(path);
                    }
                    continue;
                }
                let is_rs = path.extension().is_some_and(|ext| ext == "rs");
                if !is_rs && name != "Cargo.toml" {
                    continue;
                }
                let relative = path
                    .strip_prefix(root)
                    .expect("the walk stays under the package root")
                    .to_path_buf();
                if is_rs {
                    visited += 1;
                    saw_validate |= relative == validate;
                }
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
                if text.contains(needle) && exclude != Some(relative.as_path()) {
                    found.push(relative);
                }
            }
        }
        (visited, found, saw_validate)
    }

    /// This module is the only caller of the canonicalizer crate: no other
    /// source file or crate manifest in the workspace names it, so a second
    /// canonicalization path cannot creep back in. The root manifest, outside
    /// the walk, is the one place that declares the dependency.
    #[test]
    fn no_other_workspace_source_names_the_canonicalizer_crate() {
        // Built at runtime so the needle does not appear in this file as one
        // literal.
        let needle = ["serde", "_jcs"].concat();
        let this_module = Path::new("src/jcs.rs");

        let (visited, found, saw_validate) = files_naming(&needle, Some(this_module));
        assert!(
            visited >= 40,
            "the walk visited only {visited} .rs files; a source root was skipped"
        );
        assert!(
            saw_validate,
            "the walk never reached crates/chain-capture/src/validate.rs"
        );
        assert!(
            found.is_empty(),
            "only src/jcs.rs may call the canonicalizer crate: {found:?}"
        );

        // Positive control: without the exclusion the walk finds this module,
        // so a broken needle or file filter cannot pass vacuously.
        let (_, found, _) = files_naming(&needle, None);
        assert_eq!(found, vec![this_module.to_path_buf()]);

        let manifest =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
                .expect("the root manifest is readable");
        assert!(
            manifest.contains(&needle),
            "the root manifest declares the canonicalizer dependency"
        );
    }
}
