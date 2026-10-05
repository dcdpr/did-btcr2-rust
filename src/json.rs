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
//! meets.
#![warn(clippy::unwrap_used)]

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

/// Why JSON text was refused before parsing.
///
/// Non-exhaustive: new refusals are added as more I-JSON rules are checked in
/// the text, so a match outside this crate needs a wildcard arm.
#[derive(Debug, onlyerror::Error)]
#[non_exhaustive]
pub enum MemberNameError {
    /// An object gives the same member name twice.
    #[error("the member name at `{pointer}` is given more than once")]
    Duplicate {
        /// RFC 6901 JSON Pointer to the second occurrence.
        pointer: String,
    },

    /// The text is not JSON, or nests deeper than serde_json parses.
    #[error("the text is not JSON: {0}")]
    Syntax(serde_json::Error),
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
    let mut path = Vec::new();
    let mut found = None;
    let mut de = serde_json::Deserializer::from_slice(text);
    Walk {
        path: &mut path,
        found: &mut found,
    }
    .deserialize(&mut de)
    .and_then(|()| de.end())
    .map_err(MemberNameError::Syntax)?;
    match found {
        Some(pointer) => Err(MemberNameError::Duplicate { pointer }),
        None => Ok(()),
    }
}

/// One step of the walk: the path from the root to the value being read, and
/// the slot for the first repeat found anywhere in the text.
struct Walk<'a> {
    path: &'a mut Vec<String>,
    found: &'a mut Option<String>,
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

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        // Read every element: a repeat can sit in the last one, and serde_json
        // expects the closing bracket once this returns.
        let mut index = 0usize;
        self.path.push(index.to_string());
        while let Some(()) = seq.next_element_seed(Walk {
            path: &mut *self.path,
            found: &mut *self.found,
        })? {
            index += 1;
            if let Some(last) = self.path.last_mut() {
                *last = index.to_string();
            }
        }
        self.path.pop();
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        // The key arrives unescaped, so an escaped spelling of a name is the
        // name. The walk goes on past a repeat, so text that turns out not to
        // be JSON is reported as such.
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let repeated = !seen.insert(key.clone());
            self.path.push(key);
            if repeated && self.found.is_none() {
                *self.found = Some(pointer(self.path));
            }
            map.next_value_seed(Walk {
                path: &mut *self.path,
                found: &mut *self.found,
            })?;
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
                Err(MemberNameError::Syntax(e)) => {
                    let message = MemberNameError::Syntax(e).to_string();
                    assert!(message.starts_with("the text is not JSON: "), "{message}");
                }
                other => panic!("{text}: expected Syntax, got {other:?}"),
            }
        }
    }
}
