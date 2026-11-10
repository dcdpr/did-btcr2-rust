//! Refusal of JSON text whose objects repeat a member name.
//!
//! RFC 8785 §3.1 requires the data a canonical form is computed over to be
//! I-JSON (RFC 7493), whose objects MUST NOT have duplicate member names, and
//! §5 requires an application that signs or verifies canonicalized data to
//! abort on input that is not I-JSON. serde_json keeps the last of repeated
//! names when it builds a [`serde_json::Value`], so two texts that differ only
//! in an earlier occurrence parse to one value, hash alike and verify alike.
//! The check therefore runs on the text, before it becomes a value.
//!
//! Names are compared after unescaping (RFC 7493 §2.3), so a name written with
//! a Unicode escape repeats the same name written plainly. The walk builds no
//! value: it keeps one set of names per open object and the path to the member
//! being read, so it behaves the same whichever serde_json features a
//! dependent enables (under `arbitrary_precision` a number arrives as a map
//! with one member, which repeats nothing). Its depth is bounded by
//! serde_json's recursion limit, the same limit a later parse of the text
//! meets. The crate's callers scan the text first with
//! [`crate::limits::text_depth_breach`], so that limit is no longer reached
//! from the resolver's text paths: a content-round genesis document, update
//! or CAS Announcement, and sidecar text.
//!
//! [`check_member_names`] reports the first repeat in the text. A caller whose
//! error depends on where a repeat sits uses [`first_repeats`], which reports
//! the first repeat inside one subtree and the first outside it, so the
//! answer does not depend on the order of an object's members (RFC 8259 §4:
//! they are unordered).
#![warn(clippy::unwrap_used)]

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

/// Why JSON text was refused before parsing.
///
/// Non-exhaustive: new refusals are added as more I-JSON rules are checked in
/// the text, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::json::MemberNameError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &MemberNameError) -> u8 {
///     match value {
///         MemberNameError::Duplicate { .. } => 0,
///         MemberNameError::Syntax(_) => 1,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::json::MemberNameError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &MemberNameError) -> u8 {
///     match value {
///         MemberNameError::Duplicate { .. } => 0,
///         MemberNameError::Syntax(_) => 1,
///         _ => 2,
///     }
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum MemberNameError {
    /// An object gives the same member name twice.
    Duplicate {
        /// RFC 6901 JSON Pointer to the second occurrence.
        pointer: String,
    },

    /// The text is not JSON, or nests deeper than serde_json parses. The
    /// parser's error is the [`source()`](std::error::Error::source).
    Syntax(Box<dyn std::error::Error + Send + Sync>),
}

impl fmt::Display for MemberNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate { pointer } => {
                write!(f, "the member name at `{pointer}` is given more than once")
            }
            Self::Syntax(_) => f.write_str("the text is not JSON"),
        }
    }
}

impl std::error::Error for MemberNameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Syntax(e) => Some(&**e),
            Self::Duplicate { .. } => None,
        }
    }
}

/// Refuse JSON `text` in which an object repeats a member name.
///
/// The first repeat in document order is reported as
/// [`MemberNameError::Duplicate`], with the RFC 6901 JSON Pointer of its
/// second occurrence. Names are compared after unescaping (RFC 7493 §2.3).
/// Every element of every array and every member of every object is read.
///
/// Text that is not JSON is [`MemberNameError::Syntax`], also when it repeats
/// a name before the fault: whether a text is JSON is decided before whether
/// it is I-JSON.
///
/// Callers run this on the text they are about to parse with serde_json; a
/// parsed [`serde_json::Value`] has already kept only the last of repeated
/// names, so the check cannot be made on it.
pub fn check_member_names(text: &[u8]) -> Result<(), MemberNameError> {
    match first_repeat(text).map_err(|e| MemberNameError::Syntax(Box::new(e)))? {
        Some(pointer) => Err(MemberNameError::Duplicate { pointer }),
        None => Ok(()),
    }
}

/// The RFC 6901 JSON Pointer of the first repeated member name in `text`, if
/// any, or serde_json's error when the text is not JSON: the same check as
/// [`check_member_names`], for callers in this crate that report a text that
/// is not JSON with serde_json's error as the cause.
pub(crate) fn first_repeat(text: &[u8]) -> Result<Option<String>, serde_json::Error> {
    // Every repeat is inside the subtree at the root, so `inside` is the
    // first repeat in the text.
    Ok(walk(text, &[])?.inside)
}

/// The first repeated member name inside one subtree of a JSON text and the
/// first outside it, as [`first_repeats`] reports them.
///
/// Non-exhaustive: more facts about the text may be reported, so a value is
/// read through its fields, not built or destructured outside this crate.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FirstRepeats {
    /// RFC 6901 JSON Pointer to the second occurrence of the first repeat
    /// in document order inside the subtree, if any.
    pub inside: Option<String>,
    /// The same for the first repeat outside the subtree.
    pub outside: Option<String>,
}

/// Why [`first_repeats`] could not walk a text: it is not JSON, or it nests
/// deeper than serde_json parses. serde_json's error is the
/// [`source`](std::error::Error::source).
///
/// Opaque on purpose: the parser's error type stays out of this crate's
/// API, so the parser can change without changing this type.
#[derive(Debug)]
pub struct JsonSyntaxError(serde_json::Error);

impl fmt::Display for JsonSyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the JSON parser refused the text")
    }
}

impl std::error::Error for JsonSyntaxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Find the first repeated member name inside the subtree at `subtree` and
/// the first outside it.
///
/// `subtree` is the path to a value, one unescaped member name or decimal
/// array index per segment: `&["sidecar", "genesisDocument"]` is the value
/// at the pointer `/sidecar/genesisDocument`. A repeat is inside when the
/// object that repeats the name is that value or lies within it, so the
/// pointer of the repeat extends the subtree's pointer by at least one
/// segment. A repeat of the subtree's own name, in the object that holds it,
/// is outside. `&[]` is the root: every repeat is inside.
///
/// Recording one repeat of each kind makes the result independent of the
/// order of members: a caller that judges a repeat by where it sits sees an
/// outside repeat whether it comes before or after an inside one. Names are
/// compared as in [`check_member_names`].
///
/// Text that is not JSON, or nests deeper than serde_json parses, is a
/// [`JsonSyntaxError`], also when it repeats a name before the fault.
pub fn first_repeats(text: &[u8], subtree: &[&str]) -> Result<FirstRepeats, JsonSyntaxError> {
    walk(text, subtree).map_err(JsonSyntaxError)
}

/// The walk behind [`first_repeats`], with serde_json's error.
fn walk(text: &[u8], subtree: &[&str]) -> Result<FirstRepeats, serde_json::Error> {
    let mut path = Vec::new();
    let mut found = FirstRepeats::default();
    let mut de = serde_json::Deserializer::from_slice(text);
    Walk {
        path: &mut path,
        subtree,
        found: &mut found,
    }
    .deserialize(&mut de)
    .and_then(|()| de.end())?;
    Ok(found)
}

/// One step of the walk: the path from the root to the value being read, the
/// subtree a repeat is judged against, and the slots for the first repeat
/// inside and outside it.
struct Walk<'a> {
    path: &'a mut Vec<String>,
    subtree: &'a [&'a str],
    found: &'a mut FirstRepeats,
}

impl Walk<'_> {
    /// One level down: the same path, subtree and slots.
    fn child(&mut self) -> Walk<'_> {
        Walk {
            path: &mut *self.path,
            subtree: self.subtree,
            found: &mut *self.found,
        }
    }

    /// Record a repeat whose second occurrence is at `self.path`, if it is
    /// the first of its kind. The path ends with the repeated name, so a
    /// repeat inside the subtree has a path longer than the subtree's.
    fn record_repeat(&mut self) {
        let inside = self.path.len() > self.subtree.len()
            && self.path.iter().zip(self.subtree).all(|(a, b)| a == b);
        let slot = if inside {
            &mut self.found.inside
        } else {
            &mut self.found.outside
        };
        if slot.is_none() {
            *slot = Some(pointer(self.path));
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        // Read every element: a repeat can sit in the last one, and serde_json
        // expects the closing bracket once this returns.
        let mut index = 0usize;
        self.path.push(index.to_string());
        while let Some(()) = seq.next_element_seed(self.child())? {
            index += 1;
            if let Some(last) = self.path.last_mut() {
                *last = index.to_string();
            }
        }
        self.path.pop();
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        // The key arrives unescaped, so an escaped spelling of a name is the
        // name. The walk goes on past a repeat, so text that turns out not to
        // be JSON is reported as such, and a later repeat of the other kind
        // is still found.
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let repeated = !seen.insert(key.clone());
            self.path.push(key);
            if repeated {
                self.record_repeat();
            }
            map.next_value_seed(self.child())?;
            self.path.pop();
        }
        Ok(())
    }
}

/// RFC 6901 JSON Pointer for `path`: each segment after a `/`, with `~`
/// written `~0` and then `/` written `~1` (RFC 6901 §3).
fn pointer(path: &[String]) -> String {
    let mut out = String::new();
    for segment in path {
        out.push('/');
        out.push_str(&segment.replace('~', "~0").replace('/', "~1"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pointer of the repeat `text` holds; panics on any other outcome.
    fn duplicate_at(text: &str) -> String {
        match check_member_names(text.as_bytes()) {
            Err(MemberNameError::Duplicate { pointer }) => pointer,
            other => panic!("{text}: expected Duplicate, got {other:?}"),
        }
    }

    /// RFC 8785 §3.1 (I-JSON, RFC 7493 §2.3): a repeated name is refused at
    /// any depth, inside objects and arrays, with the pointer of the second
    /// occurrence; the first repeat in document order is the one reported.
    #[test]
    fn check_member_names_refuses_a_repeated_name() {
        for (text, expected) in [
            (r#"{"a":1,"a":2}"#, "/a"),
            (r#"{"x":{"b":1,"b":2}}"#, "/x/b"),
            (r#"[{"k":1},{"k":1,"k":2}]"#, "/1/k"),
            (r#"{"p":[0,{"v":{"z":1,"z":2}}]}"#, "/p/1/v/z"),
            // The second name is `a` once unescaped (RFC 7493 §2.3: names are
            // compared after unescaping).
            (r#"{"a":1,"\u0061":2}"#, "/a"),
            // The repeat sits in the last element, so every element is read.
            (r#"[{},{},{},{"d":1,"d":2}]"#, "/3/d"),
            // The inner repeat comes first in the text.
            (r#"{"a":{"b":1,"b":2},"a":3}"#, "/a/b"),
            (r#"{"a":1,"b":2,"a":3,"b":4}"#, "/a"),
        ] {
            assert_eq!(duplicate_at(text), expected, "{text}");
            let message = check_member_names(text.as_bytes())
                .expect_err(text)
                .to_string();
            assert!(message.contains(&format!("`{expected}`")), "{message}");
        }
    }

    /// `first_repeats` reports the first repeat inside the subtree and the
    /// first outside it, whichever comes first in the text: the same members
    /// in either order give the same answer. A repeat of the subtree's own
    /// name is outside it; a repeat in an array element under it is inside.
    #[test]
    fn first_repeats_splits_by_subtree_whatever_the_member_order() {
        const GENESIS: &[&str] = &["sidecar", "genesisDocument"];
        let both = |inside: &str, outside: &str| FirstRepeats {
            inside: Some(inside.to_owned()),
            outside: Some(outside.to_owned()),
        };
        for (text, expected) in [
            (
                r#"{"sidecar":{"updates":[{"a":1,"a":2}],"genesisDocument":{"id":"x","id":"y"}}}"#,
                both("/sidecar/genesisDocument/id", "/sidecar/updates/0/a"),
            ),
            (
                r#"{"sidecar":{"genesisDocument":{"id":"x","id":"y"},"updates":[{"a":1,"a":2}]}}"#,
                both("/sidecar/genesisDocument/id", "/sidecar/updates/0/a"),
            ),
            (
                r#"{"sidecar":{"genesisDocument":{"s":[{"k":1,"k":2}]}},"v":{"b":1,"b":2}}"#,
                both("/sidecar/genesisDocument/s/0/k", "/v/b"),
            ),
            (
                r#"{"sidecar":{"genesisDocument":{"id":"x","id":"y"}}}"#,
                FirstRepeats {
                    inside: Some("/sidecar/genesisDocument/id".to_owned()),
                    outside: None,
                },
            ),
            (
                r#"{"sidecar":{"genesisDocument":{},"genesisDocument":{}}}"#,
                FirstRepeats {
                    inside: None,
                    outside: Some("/sidecar/genesisDocument".to_owned()),
                },
            ),
            (
                // A sibling whose name extends the subtree's last segment is
                // not inside it.
                r#"{"sidecar":{"genesisDocumentX":{"id":1,"id":2}}}"#,
                FirstRepeats {
                    inside: None,
                    outside: Some("/sidecar/genesisDocumentX/id".to_owned()),
                },
            ),
            (
                // Two repeats of each kind: the first of each is kept.
                r#"{"sidecar":{"genesisDocument":{"a":1,"a":2,"b":1,"b":2}},"x":1,"x":2,"y":1,"y":2}"#,
                both("/sidecar/genesisDocument/a", "/x"),
            ),
            (
                r#"{"sidecar":{"genesisDocument":{"a":1}}}"#,
                FirstRepeats::default(),
            ),
        ] {
            assert_eq!(
                first_repeats(text.as_bytes(), GENESIS).expect(text),
                expected,
                "{text}"
            );
        }

        // An array index is a segment, and the root holds every repeat.
        assert_eq!(
            first_repeats(br#"[{"a":1},{"a":1,"a":2}]"#, &["1"]).expect("JSON"),
            FirstRepeats {
                inside: Some("/1/a".to_owned()),
                outside: None,
            }
        );
        assert_eq!(
            first_repeats(br#"{"a":1,"b":{"c":1,"c":2},"a":2}"#, &[]).expect("JSON"),
            FirstRepeats {
                inside: Some("/b/c".to_owned()),
                outside: None,
            }
        );
        assert!(first_repeats(br#"{"a":1,"a":2"#, GENESIS).is_err());
    }

    /// RFC 6901 §3: `~` is written `~0` and `/` is written `~1` in a pointer
    /// segment, so the reported pointer names the member unambiguously.
    #[test]
    fn pointer_escapes_tilde_and_slash() {
        assert_eq!(duplicate_at(r#"{"a/b":{"~":1,"~":2}}"#), "/a~1b/~0");
    }

    /// Distinct names pass, as does the same name in sibling or nested
    /// objects, every scalar, an escaped name that repeats nothing and text
    /// nested one level short of serde_json's recursion limit.
    #[test]
    fn check_member_names_accepts_distinct_names() {
        let deep_arrays = format!("{}{}", "[".repeat(127), "]".repeat(127));
        let deep_objects = format!("{}1{}", r#"{"a":"#.repeat(127), "}".repeat(127));
        for text in [
            r#"{"a":1,"b":{"a":1}}"#,
            r#"[{"a":1},{"a":2}]"#,
            "{}",
            "[]",
            "5",
            "-1.5e3",
            r#""s""#,
            "null",
            "true",
            r#"{"\u0061":1,"b":2}"#,
            deep_arrays.as_str(),
            deep_objects.as_str(),
        ] {
            let parsed = serde_json::from_str::<serde_json::Value>(text);
            assert!(parsed.is_ok(), "the fixture parses: {text}");
            assert!(check_member_names(text.as_bytes()).is_ok(), "{text}");
        }
    }

    /// Text that is not JSON is `Syntax`, also when it repeats a name before
    /// the fault, and so is text nested past serde_json's recursion limit,
    /// which serde_json would not parse either.
    #[test]
    fn check_member_names_reports_text_that_is_not_json() {
        let too_deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(serde_json::from_str::<serde_json::Value>(&too_deep).is_err());
        for text in [
            r#"{"a":1"#,
            r#"{"a":1} x"#,
            "",
            r#"{"a":1,"a":2"#,
            r#"[{"a":1,"a":2},"#,
            too_deep.as_str(),
        ] {
            match check_member_names(text.as_bytes()) {
                Err(err @ MemberNameError::Syntax(_)) => {
                    assert_eq!(err.to_string(), "the text is not JSON", "{text}");
                    assert!(std::error::Error::source(&err).is_some(), "{text}");
                }
                other => panic!("{text}: expected Syntax, got {other:?}"),
            }
        }
    }

    /// A syntax refusal keeps serde_json's error as its source, and its own
    /// message does not repeat it; a repeated member has no source. Both
    /// messages are lowercase with no trailing period.
    #[test]
    fn member_name_syntax_keeps_its_cause_as_source() {
        use std::error::Error as _;
        let err = check_member_names(b"{").expect_err("not JSON");
        assert!(matches!(err, MemberNameError::Syntax(_)), "{err:?}");
        let source = err.source().expect("serde_json's error is the source");
        assert!(
            source.downcast_ref::<serde_json::Error>().is_some(),
            "{source:?}"
        );
        assert_eq!(err.to_string(), "the text is not JSON");
        assert!(
            !err.to_string().contains(&source.to_string()),
            "{err} repeats {source}"
        );

        let duplicate = check_member_names(br#"{"a":1,"a":2}"#).expect_err("a repeat");
        assert!(duplicate.source().is_none(), "{duplicate:?}");
        assert_eq!(
            duplicate.to_string(),
            "the member name at `/a` is given more than once"
        );
        for message in [err.to_string(), duplicate.to_string()] {
            assert!(message.starts_with(|c: char| c.is_lowercase()), "{message}");
            assert!(!message.ends_with('.'), "{message}");
        }
    }

    /// A text `first_repeats` cannot walk is refused with its own message
    /// and serde_json's error as the source, also when a name repeats before
    /// the fault; a text that is JSON still reports its repeat. The message
    /// is lowercase with no trailing period and does not repeat the source.
    #[test]
    fn first_repeats_refusal_keeps_the_parser_error_as_source() {
        use std::error::Error as _;
        let err = first_repeats(b"{", &[]).expect_err("not JSON");
        assert_eq!(err.to_string(), "the JSON parser refused the text");
        let source = err.source().expect("serde_json's error is the source");
        assert!(
            source.downcast_ref::<serde_json::Error>().is_some(),
            "{source:?}"
        );
        assert!(
            !err.to_string().contains(&source.to_string()),
            "{err} repeats {source}"
        );
        let message = err.to_string();
        assert!(message.starts_with(|c: char| c.is_lowercase()), "{message}");
        assert!(!message.ends_with('.'), "{message}");

        // The repeat comes before the fault: the text is still refused.
        let repeat_then_fault = first_repeats(br#"{"a":1,"a":"#, &[]);
        assert!(repeat_then_fault.is_err(), "{repeat_then_fault:?}");

        assert_eq!(
            first_repeats(br#"{"a":1,"a":2}"#, &[]).expect("JSON"),
            FirstRepeats {
                inside: Some("/a".to_owned()),
                outside: None,
            }
        );
    }
}
