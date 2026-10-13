//! RFC 8785 JSON Canonicalization Scheme, and the JSON Document Hashing
//! algorithm built on it (did-btcr2/src/algorithms.md:136-139: encode with
//! JCS, then SHA-256).
//!
//! The only place in the workspace that calls `serde_jcs`. Object members sort
//! by the UTF-16 code units of their unescaped names (RFC 8785 §3.2.3) and
//! every number, integers included, is written in its ECMAScript form
//! (§3.2.2.3), so an integer above 2^53 is written as the nearest double.
//! Two values that differ only in such an integer therefore share a canonical
//! form; [`check_numbers`] refuses them, as RFC 8785 §3.1 requires, and every
//! parse boundary that feeds a hash calls it.
//!
//! Input is a parsed `serde_json::Value`, never an arbitrary `Serialize`
//! type: every hash is over parsed JSON, so one JSON text has one hash.
#![warn(clippy::unwrap_used)]

use crate::identifier::Sha256Hash;
use serde_json::{Number, Value};
use sha2::{Digest as _, Sha256};

/// Why a JSON value cannot be canonicalized faithfully.
//
// Each message is one literal: onlyerror copies an `#[error]` literal as
// written, so a `\` line continuation would print the backslash, the newline
// and the indentation.
#[derive(Debug, onlyerror::Error)]
pub(crate) enum Error {
    /// An integer that no IEEE 754 double holds exactly.
    #[error(
        "the integer {0} is not exactly representable as an IEEE 754 double, as RFC 8785 requires of every number it canonicalizes"
    )]
    InexactInteger(Number),

    /// A number with no finite double value, such as `1e400`. A
    /// `serde_json::Value` holds one only when serde_json's
    /// `arbitrary_precision` feature is on, which any crate in a dependency
    /// graph can enable.
    #[error("the number {0} has no finite IEEE 754 double value")]
    NotFinite(Number),

    /// The canonicalizer refused the value. It refuses only a non-finite
    /// number or a non-string object key; a value that passed
    /// [`check_numbers`] holds neither.
    #[error("the value has no RFC 8785 canonical form: {0}")]
    Canonicalize(serde_json::Error),
}

/// Refuse a value RFC 8785 cannot canonicalize faithfully: one holding, at any
/// depth, an integer that no IEEE 754 double holds exactly, or a number with
/// no finite double value at all.
///
/// RFC 8785 §3.1 requires the data to be serialized to be adapted for I-JSON
/// (RFC 7493): "JSON number data MUST be expressible as IEEE 754
/// double-precision values". §5 requires an application that signs JCS data
/// to verify that received data is I-JSON before acting on it, and to abort
/// otherwise. The canonical form writes such an integer as the double nearest
/// to it, so without this check `9007199254740993` and `9007199254740992`
/// share a canonical form, a hash and a signature while the parsed values
/// differ: whoever relays the JSON could swap one for the other unnoticed.
///
/// A decimal or exponent literal is not refused. serde_json already holds it
/// as the double it rounds to, and RFC 8785's own example input (§3.2.2)
/// carries such literals (`333333333.33333329`, `1E30`). Duplicate member
/// names, the other I-JSON rule §3.1 names, cannot be seen in a `Value`
/// (serde_json keeps the last one); [`crate::json::check_member_names`]
/// refuses them in the text, before it is parsed.
///
/// serde_json's `arbitrary_precision` feature, which this crate does not
/// enable but a dependent can, changes what a `Value` holds: a number keeps
/// its text. A literal with no finite double, such as `1e400`, then parses,
/// and is refused here. A decimal literal stays text too, so under that
/// feature two decimal literals that round to the same double still share a
/// canonical form while their parsed values differ; this check does not catch
/// that case.
///
/// The walk uses an explicit stack, like the size walker in [`crate::limits`],
/// because the nesting depth is chosen by whoever wrote the value.
pub(crate) fn check_numbers(value: &Value) -> Result<(), Error> {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Number(n) => check_number(n)?,
            Value::Array(items) => pending.extend(items),
            Value::Object(members) => pending.extend(members.values()),
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

/// `Ok` unless `n` is an integer the nearest double differs from, or has no
/// finite double value.
fn check_number(n: &Number) -> Result<(), Error> {
    let exact = if let Some(u) = n.as_u64() {
        // u64::MAX rounds up to 2^64, which the cast to u128 keeps, so it
        // compares unequal.
        (u as f64) as u128 == u128::from(u)
    } else if let Some(i) = n.as_i64() {
        (i as f64) as i128 == i128::from(i)
    } else {
        // Not an integer serde_json holds as one. With default features it is
        // a finite double already; with `arbitrary_precision` it is text, and
        // `as_f64` is `None` when that text overflows a double.
        return match n.as_f64() {
            Some(f) if f.is_finite() => Ok(()),
            _ => Err(Error::NotFinite(n.clone())),
        };
    };
    if exact {
        Ok(())
    } else {
        Err(Error::InexactInteger(n.clone()))
    }
}

/// The RFC 8785 canonical form of `value`.
///
/// Fails only on a number with no finite double value, which needs serde_json's
/// `arbitrary_precision` feature to be held in a `Value` at all, and which
/// [`check_numbers`] refuses at every parse boundary first.
pub(crate) fn canonicalize(value: &Value) -> Result<String, Error> {
    serde_jcs::to_string(value).map_err(Error::Canonicalize)
}

/// SHA-256 over the UTF-8 bytes of [`canonicalize`]`(value)`: the JSON
/// Document Hashing algorithm. Fails when [`canonicalize`] does.
pub(crate) fn hash(value: &Value) -> Result<Sha256Hash, Error> {
    let digest: [u8; 32] = Sha256::digest(canonicalize(value)?.as_bytes()).into();
    Ok(Sha256Hash::from(digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonicalize_sorts_keys_and_hash_is_sha256_of_it() {
        let value = json!({"b": 1, "a": 2});
        assert_eq!(canonicalize(&value).unwrap(), r#"{"a":2,"b":1}"#);

        let expected: [u8; 32] = Sha256::digest(br#"{"a":2,"b":1}"#).into();
        assert_eq!(hash(&value).unwrap(), Sha256Hash::from(expected));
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
            assert_eq!(canonicalize(&value).unwrap(), output, "{name}");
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
            assert_eq!(canonicalize(&value).unwrap(), expected, "bits {bits:#018x}");
        }
        // The NaN and Infinity rows, for which RFC 8785 requires an error, are
        // covered by `a_number_with_no_finite_double_is_refused_in_every_build`.
    }

    /// RFC 8785 requires an error for a number with no finite double. JSON
    /// text cannot spell NaN or Infinity, but it can spell `1e400`. Under
    /// default features serde_json refuses that literal itself. With its
    /// `arbitrary_precision` feature, which any crate in a dependency graph
    /// can enable, the literal parses: then [`check_numbers`] refuses it, and
    /// [`canonicalize`] and [`hash`] report an error rather than panic. The
    /// test asserts whichever applies to the build it runs in.
    #[test]
    fn a_number_with_no_finite_double_is_refused_in_every_build() {
        for text in ["1e400", "-1e400", r#"{"a":[1,1e999]}"#] {
            match serde_json::from_str::<Value>(text) {
                Err(e) => assert!(e.to_string().contains("number out of range"), "{text}: {e}"),
                Ok(value) => {
                    assert!(
                        matches!(check_numbers(&value), Err(Error::NotFinite(_))),
                        "{text}"
                    );
                    assert!(
                        matches!(canonicalize(&value), Err(Error::Canonicalize(_))),
                        "{text}"
                    );
                    assert!(hash(&value).is_err(), "{text}");
                }
            }
        }
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(serde_json::Number::from_f64(x).is_none(), "{x}");
        }
    }

    /// Set (non-empty) by the CI job that builds this crate with serde_json's
    /// `arbitrary_precision` feature. Without it, the tests whose assertions
    /// depend on that feature take their default-build arm and pass either way,
    /// so a job that lost the feature would still go green.
    const EXPECT_ARBITRARY_PRECISION_VAR: &str = "DIDBTCR2_EXPECT_ARBITRARY_PRECISION";

    /// Whether the run may go ahead: always when the variable is unset or
    /// empty, otherwise only when the build parses a number no double holds.
    fn expect_arbitrary_precision(
        var: Option<&std::ffi::OsStr>,
        out_of_range_parses: bool,
    ) -> Result<(), String> {
        if out_of_range_parses || var.is_none_or(|v| v.is_empty()) {
            return Ok(());
        }
        Err(format!(
            "{EXPECT_ARBITRARY_PRECISION_VAR} is set but serde_json refuses `1e400`, so this build lacks the \
             `arbitrary_precision` feature: run with `-F serde_json/arbitrary_precision`, or unset \
             {EXPECT_ARBITRARY_PRECISION_VAR}"
        ))
    }

    /// The job that sets the variable fails unless the build parses `1e400`,
    /// which only serde_json's `arbitrary_precision` feature does.
    #[test]
    fn arbitrary_precision_is_on_when_expected() {
        if let Err(message) = expect_arbitrary_precision(
            std::env::var_os(EXPECT_ARBITRARY_PRECISION_VAR).as_deref(),
            serde_json::from_str::<Value>("1e400").is_ok(),
        ) {
            panic!("{message}");
        }
    }

    #[test]
    fn expect_arbitrary_precision_decides_from_the_variable_and_the_build() {
        use std::ffi::OsStr;
        for (var, parses) in [
            (None, false),
            (Some(""), false),
            (Some("1"), true),
            (None, true),
        ] {
            assert_eq!(
                expect_arbitrary_precision(var.map(OsStr::new), parses),
                Ok(()),
                "{var:?}, {parses}"
            );
        }
        let message = expect_arbitrary_precision(Some(OsStr::new("1")), false)
            .expect_err("the variable is set and the feature is missing");
        assert!(
            message.contains("DIDBTCR2_EXPECT_ARBITRARY_PRECISION"),
            "{message}"
        );
        assert!(
            message.contains("-F serde_json/arbitrary_precision"),
            "{message}"
        );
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
            assert_eq!(canonicalize(&value).unwrap(), expected, "{input}");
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
            canonicalize(&value).unwrap(),
            "[9007199254740992,-9007199254740992,10000000000000000000,18446744073709552000,-9223372036854776000]"
        );
    }

    /// RFC 8785 §3.1: an integer no double holds exactly is not I-JSON, at
    /// any depth, whatever its sign. The error names the integer.
    #[test]
    fn check_numbers_refuses_an_integer_no_double_holds() {
        for text in [
            "9007199254740993",
            "-9007199254740993",
            "9999999999999999999",
            "18446744073709551615",
            "9223372036854775807",
            "-9223372036854775807",
            r#"{"a":[1,{"b":[true,9007199254740993]}]}"#,
        ] {
            let value: Value = serde_json::from_str(text).unwrap();
            let err = check_numbers(&value).expect_err(text);
            let Error::InexactInteger(n) = &err else {
                panic!("{text}: expected InexactInteger, got {err:?}");
            };
            let digits = n.to_string();
            assert!(
                text.contains(&digits),
                "{text}: the refused number is {digits}"
            );
            assert!(err.to_string().contains(&digits), "{text}: {err}");
        }
    }

    /// The refusal of an inexact integer is one line naming the integer.
    #[test]
    fn an_inexact_integer_refusal_is_one_line() {
        let value: Value = serde_json::from_str("9007199254740993").unwrap();
        let err = check_numbers(&value).expect_err("2^53 + 1 is not a double");
        assert_eq!(
            err.to_string(),
            "the integer 9007199254740993 is not exactly representable as an IEEE 754 double, as RFC 8785 requires of every number it canonicalizes"
        );
    }

    /// Every integer a double holds exactly passes, up to 2^64 - 2^11, the
    /// largest such u64, and down to i64::MIN; so does every decimal or
    /// exponent literal, which serde_json already holds as a double, the
    /// literals of RFC 8785's own §3.2.2 example included.
    #[test]
    fn check_numbers_accepts_every_number_a_double_holds() {
        for text in [
            "0",
            "-0",
            "9007199254740991",
            "9007199254740992",
            "-9007199254740992",
            "9223372036854775808",
            "-9223372036854775808",
            "18446744073709549568",
            "1.5",
            "9007199254740993.0",
            "333333333.33333329",
            "1E30",
            "123456789012345678901234567890",
            "4.50",
            "2e-3",
            "0.000000000000000000000000001",
            r#"{"a":[1,{"b":[true,null,"9007199254740993"]}],"c":{}}"#,
        ] {
            let value: Value = serde_json::from_str(text).unwrap();
            assert!(check_numbers(&value).is_ok(), "{text}");
        }
    }

    /// The extremes a default-feature Value can hold canonicalize: the largest
    /// and smallest finite doubles and a name using every escape class.
    #[test]
    fn canonicalize_accepts_every_finite_extreme_and_escape_class() {
        assert_eq!(
            canonicalize(&json!(f64::MAX)).unwrap(),
            "1.7976931348623157e+308"
        );
        assert_eq!(
            canonicalize(&json!(-f64::MAX)).unwrap(),
            "-1.7976931348623157e+308"
        );
        assert_eq!(canonicalize(&json!(5e-324)).unwrap(), "5e-324");

        let key = "\"\\\u{8}\u{c}\n\r\t\u{1}\u{1f}/\u{7f}";
        let mut object = serde_json::Map::new();
        object.insert(key.to_owned(), json!(1));
        let expected = concat!(r#"{"\"\\\b\f\n\r\t\u0001\u001f/"#, "\u{7f}", r#"":1}"#);
        assert_eq!(canonicalize(&Value::Object(object)).unwrap(), expected);
    }

    use std::path::{Path, PathBuf};

    /// What [`files_naming`] saw.
    struct Walk {
        /// `.rs` files visited.
        visited: usize,
        /// `.rs` and `Cargo.toml` files containing the needle, relative to
        /// the package root, minus the excluded one.
        found: Vec<PathBuf>,
        /// Whether chain-capture's validation module was visited.
        saw_validate: bool,
        /// The source roots that do not exist under the package root.
        absent: Vec<&'static str>,
    }

    /// Walk the source `roots` under the package root, recording the `.rs`
    /// and `Cargo.toml` files that contain `needle`. A root that does not
    /// exist is recorded in [`Walk::absent`]: the packaged crate ships without
    /// `crates/`. Any other read error panics: a file the walk cannot read is
    /// not a file it checked.
    fn files_naming(roots: &[&'static str], needle: &str, exclude: Option<&Path>) -> Walk {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let validate = Path::new("crates/chain-capture/src/validate.rs");
        let mut walk = Walk {
            visited: 0,
            found: Vec::new(),
            saw_validate: false,
            absent: Vec::new(),
        };
        let mut pending = Vec::new();
        for name in roots {
            let dir = root.join(name);
            match std::fs::metadata(&dir) {
                Ok(meta) if meta.is_dir() => pending.push(dir),
                Ok(_) => panic!("{} is not a directory", dir.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => walk.absent.push(name),
                Err(e) => panic!("cannot stat {}: {e}", dir.display()),
            }
        }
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
                    walk.visited += 1;
                    walk.saw_validate |= relative == validate;
                }
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
                if text.contains(needle) && exclude != Some(relative.as_path()) {
                    walk.found.push(relative);
                }
            }
        }
        walk
    }

    /// The source roots the guard below walks.
    const SOURCE_ROOTS: [&str; 3] = ["src", "tests", "crates"];

    /// This module is the only caller of the canonicalizer crate: no other
    /// source file or crate manifest in the workspace names it, so a second
    /// canonicalization path cannot creep back in. The root manifest, outside
    /// the walk, is the one place that declares the dependency.
    ///
    /// The packaged crate ships `src/` and `tests/` but not the other
    /// workspace members under `crates/`: there the guard checks what is
    /// present and prints a `SKIP:` line for the rest, so "not checked" is
    /// visible in the test output.
    #[test]
    fn no_other_workspace_source_names_the_canonicalizer_crate() {
        // Built at runtime so the needle does not appear in this file as one
        // literal.
        let needle = ["serde", "_jcs"].concat();
        let this_module = Path::new("src/jcs.rs");

        let walk = files_naming(&SOURCE_ROOTS, &needle, Some(this_module));
        assert!(
            walk.absent.iter().all(|root| *root == "crates"),
            "src/ and tests/ ship with the crate, yet {:?} are absent",
            walk.absent
        );
        if walk.absent.is_empty() {
            assert!(
                walk.visited >= 40,
                "the walk visited only {} .rs files; a source root was skipped",
                walk.visited
            );
            assert!(
                walk.saw_validate,
                "the walk never reached crates/chain-capture/src/validate.rs"
            );
        } else {
            eprintln!(
                "SKIP: crates/ not present (packaged crate); the other workspace members were \
                 not checked for the canonicalizer crate"
            );
            assert!(
                walk.visited >= 15,
                "the walk visited only {} .rs files in src/ and tests/",
                walk.visited
            );
        }
        assert!(
            walk.found.is_empty(),
            "only src/jcs.rs may call the canonicalizer crate: {:?}",
            walk.found
        );

        // Positive control: without the exclusion the walk finds this module,
        // so a broken needle or file filter cannot pass vacuously.
        let walk = files_naming(&SOURCE_ROOTS, &needle, None);
        assert_eq!(walk.found, vec![this_module.to_path_buf()]);

        let manifest =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
                .expect("the root manifest is readable");
        assert!(
            manifest.contains(&needle),
            "the root manifest declares the canonicalizer dependency"
        );
    }

    /// The skip branch of the guard above: a source root that does not exist
    /// is reported as absent rather than failing the walk, and the roots that
    /// do exist are still walked.
    #[test]
    fn an_absent_source_root_is_reported_not_fatal() {
        let needle = ["serde", "_jcs"].concat();
        let walk = files_naming(&["src", "does-not-exist"], &needle, None);
        assert_eq!(walk.absent, ["does-not-exist"]);
        assert_eq!(walk.found, [PathBuf::from("src/jcs.rs")]);
        assert!(walk.visited >= 15, "src/ was walked: {}", walk.visited);
        assert!(!walk.saw_validate);
    }
}
