//! Fixed limits on the DID documents the resolver holds, the updates it
//! applies and the CAS Announcements it fetches.
//!
//! The document and update limits decide whether a document or an update is
//! valid, so they are constants, not configuration: two resolvers built from
//! this crate must never disagree about one DID. [`MAX_ANNOUNCEMENT_BYTES`]
//! bounds the CAS Announcements the resolver reads from fetched content; it
//! is resolver policy, not a validity rule.
//!
//! Document size is measured on the JCS serialization (RFC 8785, as produced by
//! the canonicalizer this crate hashes with): the bytes every implementation
//! hashes, so other implementations can reproduce the bound. The walker that
//! measures it builds no string, allocates nothing per value, and uses an
//! explicit stack instead of recursion, because the nesting depth of a
//! document is chosen by whoever wrote it.
#![warn(clippy::unwrap_used)]

use serde_json::{Number, Value};

/// Largest JCS (RFC 8785) serialization of a DID document, in UTF-8 bytes (256 KiB).
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Deepest container nesting of a DID document. The root object or array is
/// depth 1, each nested object or array adds one, scalars add nothing.
pub const MAX_DOCUMENT_DEPTH: usize = 64;

/// Most JSON Patch operations one update may carry.
pub const MAX_PATCH_OPERATIONS: usize = 1000;

/// Largest CAS Announcement the resolver reads from content a caller
/// retrieved by hash, in bytes (4 MiB).
///
/// A CAS Announcement maps every DID of a CAS Beacon's cohort to an update
/// hash, so it grows with the cohort, not with any DID document: an `x1`
/// DID's entry is about 120 bytes of JCS, so this bound admits a cohort of
/// about 35 000 DIDs. A larger announcement fetched for a resolution fails it
/// with `RESOURCE_LIMIT_EXCEEDED`, before it is parsed. Unlike the bounds
/// above, this one is resolver policy, not validity: past it the DID is not
/// invalid. Announcements in the sidecar's `casUpdates` carry no byte bound,
/// as sidecar updates carry none: the caller supplies sidecar data already
/// parsed.
pub const MAX_ANNOUNCEMENT_BYTES: usize = 4 * 1024 * 1024;

/// A document past one of the bounds.
///
/// Non-exhaustive: new limits are added as more of the specification's size
/// rules are enforced, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::limits::LimitBreach;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &LimitBreach) -> u8 {
///     match value {
///         LimitBreach::Size { .. } => 0,
///         LimitBreach::Depth { .. } => 1,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::limits::LimitBreach;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &LimitBreach) -> u8 {
///     match value {
///         LimitBreach::Size { .. } => 0,
///         LimitBreach::Depth { .. } => 1,
///         _ => 2,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, onlyerror::Error)]
pub enum LimitBreach {
    /// The canonical serialization is longer than [`MAX_DOCUMENT_BYTES`].
    #[error("the document's canonical serialization exceeds {limit} bytes")]
    Size {
        /// The limit that was exceeded, in bytes.
        limit: usize,
    },

    /// Containers nest deeper than [`MAX_DOCUMENT_DEPTH`].
    #[error("the document nests containers deeper than {limit} levels")]
    Depth {
        /// The limit that was exceeded, in levels.
        limit: usize,
    },
}

/// Byte length of the RFC 8785 serialization of `value` (what the crate's
/// canonicalizer writes), computed without building it. Unbounded: walks the
/// whole value.
pub fn jcs_len(value: &Value) -> usize {
    match walk(value, usize::MAX, usize::MAX) {
        Ok((bytes, _)) => bytes,
        // Unreachable with both caps at usize::MAX; saturate rather than panic.
        Err(_) => usize::MAX,
    }
}

/// Container depth of `value`, as defined on [`MAX_DOCUMENT_DEPTH`]: a scalar
/// is depth 0, `{}` and `[]` are depth 1. Unbounded: walks the whole value.
pub fn depth(value: &Value) -> usize {
    match walk(value, usize::MAX, usize::MAX) {
        Ok((_, depth)) => depth,
        Err(_) => usize::MAX,
    }
}

/// `Ok` when `value` is within [`MAX_DOCUMENT_BYTES`] and [`MAX_DOCUMENT_DEPTH`].
/// Stops walking at the first breach, and counts a container's own bytes
/// before it queues the container's elements, so the cost of rejecting a huge
/// value is bounded by the limits, not by the value.
///
/// The walk itself never recurses. A library caller that builds a `Value`
/// nested deeper than serde_json's parse limit (128) in memory can still
/// overflow the stack when that value is dropped, because serde_json's `Drop`
/// is recursive; a value parsed from JSON text cannot be that deep.
pub fn check_document(value: &Value) -> Result<(), LimitBreach> {
    walk(value, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_DEPTH).map(|_| ())
}

/// Add `len` to the running byte total, or the size breach once the total
/// passes `max_bytes`. The total only grows, so a total past the bound at any
/// point is past it at the end too: checking early never changes the verdict.
fn charge(bytes: &mut usize, len: usize, max_bytes: usize) -> Result<(), LimitBreach> {
    *bytes = bytes.saturating_add(len);
    if *bytes > max_bytes {
        Err(LimitBreach::Size { limit: max_bytes })
    } else {
        Ok(())
    }
}

/// Measure `value`'s JCS byte length and container depth with an explicit
/// stack, failing as soon as the running byte total passes `max_bytes` or a
/// container sits deeper than `max_depth`.
///
/// A container's own bytes (brackets and commas, and for an object each key
/// with its colon) are counted, and the bound checked, before the values it
/// holds are queued, so a refused value has queued no more than fits within
/// `max_bytes`.
fn walk(value: &Value, max_bytes: usize, max_depth: usize) -> Result<(usize, usize), LimitBreach> {
    walk_observed(value, max_bytes, max_depth, |_| {})
}

/// [`walk`], calling `pushed` with the stack's length after every push, so a
/// test can see the most entries the walk ever queued. The root seeds the
/// stack and is not a push. [`walk`] passes a closure that does nothing.
fn walk_observed(
    value: &Value,
    max_bytes: usize,
    max_depth: usize,
    mut pushed: impl FnMut(usize),
) -> Result<(usize, usize), LimitBreach> {
    let mut bytes: usize = 0;
    let mut deepest: usize = 0;
    // (value, depth of the container that holds it; 0 for the root)
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];

    while let Some((value, parent_depth)) = stack.pop() {
        match value {
            Value::Null | Value::Bool(true) => charge(&mut bytes, 4, max_bytes)?,
            Value::Bool(false) => charge(&mut bytes, 5, max_bytes)?,
            Value::Number(n) => charge(&mut bytes, number_len(n), max_bytes)?,
            Value::String(s) => charge(&mut bytes, string_len(s), max_bytes)?,
            Value::Array(items) => {
                let depth = enter(parent_depth, max_depth)?;
                deepest = deepest.max(depth);
                // brackets plus one comma between each pair of elements
                let own = 2usize.saturating_add(items.len().saturating_sub(1));
                charge(&mut bytes, own, max_bytes)?;
                stack.extend(items.iter().map(|item| (item, depth)));
                pushed(stack.len());
            }
            Value::Object(members) => {
                let depth = enter(parent_depth, max_depth)?;
                deepest = deepest.max(depth);
                // braces plus one comma between each pair of members
                let own = 2usize.saturating_add(members.len().saturating_sub(1));
                charge(&mut bytes, own, max_bytes)?;
                for (key, member) in members {
                    // key and colon; the member value is measured when popped
                    charge(&mut bytes, string_len(key).saturating_add(1), max_bytes)?;
                    stack.push((member, depth));
                    pushed(stack.len());
                }
            }
        }
    }

    Ok((bytes, deepest))
}

/// Depth of a container held at `parent_depth`, or the depth breach.
fn enter(parent_depth: usize, max_depth: usize) -> Result<usize, LimitBreach> {
    let depth = parent_depth.saturating_add(1);
    if depth > max_depth {
        Err(LimitBreach::Depth { limit: max_depth })
    } else {
        Ok(depth)
    }
}

/// Length of `s` as a JSON string literal: quotes plus each byte, with the
/// escapes the canonicalizer writes (two bytes for the short escapes, six for
/// any other control character; everything else, `/` and non-ASCII included,
/// verbatim).
fn string_len(s: &str) -> usize {
    let extra = s
        .bytes()
        .map(|b| match b {
            b'"' | b'\\' | 0x08 | 0x09 | 0x0A | 0x0C | 0x0D => 1,
            0x00..=0x1F => 5,
            _ => 0,
        })
        .fold(0usize, usize::saturating_add);
    2usize.saturating_add(s.len()).saturating_add(extra)
}

/// Length of `n` as the crate's RFC 8785 canonicalizer writes it: the
/// ECMAScript form of its f64 value, integers included (RFC 8785 §3.2.2.3),
/// computed on the stack. If hashing moves to another canonicalizer, this
/// function must follow it; `jcs_len_matches_the_canonicalizer_for_edge_values`
/// fails when they differ.
fn number_len(n: &Number) -> usize {
    match n.as_f64() {
        // -0.0 is written "0", like 0.0 (ryu_js formats both as "0")
        Some(f) if f.is_finite() => ryu_js::Buffer::new().format_finite(f).len(),
        // No finite double: possible only with serde_json's arbitrary_precision
        // feature (`1e400`), and refused by every parse boundary's I-JSON check
        // (`jcs::check_numbers`) before a document gets here. Fail closed.
        _ => usize::MAX,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jcs(value: &Value) -> usize {
        crate::jcs::canonicalize(value).unwrap().len()
    }

    fn edge_values() -> Vec<Value> {
        vec![
            json!({}),
            json!([]),
            json!([[]]),
            json!({"a": []}),
            json!(null),
            json!(true),
            json!(false),
            json!(0),
            json!(7),
            json!(10),
            json!(99),
            json!(100),
            json!(-1),
            json!(-10),
            json!(0.0),
            json!(-0.0),
            json!(1.0),
            json!(1.5),
            json!(-1.5),
            json!(0.1),
            json!(1e21),
            json!(1e-7),
            json!(1e300),
            json!(5e-324),
            json!(123456789012345680000.0),
            json!(u64::MAX),
            json!(i64::MIN),
            json!(i64::MAX),
            json!(9999999999999999999u64),
            // parsed from text so the input is an integer, not an already-rounded f64
            serde_json::from_str::<Value>("9007199254740993").unwrap(),
            serde_json::from_str::<Value>("-9007199254740993").unwrap(),
            json!(""),
            json!("\"\\\u{8}\t\n\u{c}\r"),
            json!("\u{1}\u{1f}\u{b}"),
            json!("\u{7f}/é😀"),
            json!({"k\"ey\n": 1, "\u{1}": "\u{7f}", "é": [null, -0.0]}),
            json!([{"a": [1, 2.5, {"b": "\t"}]}, [[], {}], "x", -7, 1e-7]),
        ]
    }

    #[test]
    fn jcs_len_matches_the_canonicalizer_for_edge_values() {
        let values = edge_values();
        for value in &values {
            assert_eq!(jcs_len(value), jcs(value), "length of {value}");
        }

        let array = Value::Array(values.clone());
        assert_eq!(jcs_len(&array), jcs(&array), "all edge values in one array");

        let object: serde_json::Map<String, Value> = values
            .into_iter()
            .enumerate()
            .map(|(i, v)| (format!("k{i}"), v))
            .collect();
        let object = Value::Object(object);
        assert_eq!(
            jcs_len(&object),
            jcs(&object),
            "all edge values in one object"
        );
    }

    #[test]
    fn number_lengths_follow_the_ecmascript_form_of_the_double() {
        for (value, written) in [
            (
                serde_json::from_str::<Value>("9999999999999999999").unwrap(),
                "10000000000000000000",
            ),
            (
                serde_json::from_str::<Value>("9007199254740993").unwrap(),
                "9007199254740992",
            ),
            (
                serde_json::from_str::<Value>("-9007199254740993").unwrap(),
                "-9007199254740992",
            ),
            (json!(-0.0), "0"),
            (json!(i64::MIN), "-9223372036854776000"),
            (json!(u64::MAX), "18446744073709552000"),
        ] {
            assert_eq!(
                crate::jcs::canonicalize(&value).unwrap(),
                written,
                "form of {value}"
            );
            assert_eq!(jcs_len(&value), written.len(), "length of {value}");
        }
    }

    #[test]
    fn empty_containers_measure_two_bytes() {
        assert_eq!(jcs_len(&json!({})), 2);
        assert_eq!(jcs_len(&json!([])), 2);
        assert_eq!(check_document(&json!({})), Ok(()));
        assert_eq!(check_document(&json!([])), Ok(()));
    }

    #[test]
    fn jcs_len_matches_the_canonicalizer_for_a_did_document() {
        let doc: Value = serde_json::from_str(include_str!(
            "../fixtures/initialDidDoc-missing-verificationMethod-id.json"
        ))
        .unwrap();
        assert_eq!(jcs_len(&doc), jcs(&doc));
        assert!(jcs_len(&doc) > 100, "the fixture is a real document");
    }

    #[test]
    fn jcs_len_matches_the_canonicalizer_for_a_number_dense_document() {
        // 0 and its comma take two bytes each: about MAX_DOCUMENT_BYTES in all.
        for (element, count) in [
            (json!(0), MAX_DOCUMENT_BYTES / 2),
            (json!(1.5), MAX_DOCUMENT_BYTES / 4),
            (json!(-12345), MAX_DOCUMENT_BYTES / 7),
        ] {
            let doc = Value::Array(vec![element.clone(); count]);
            let expected = jcs(&doc);
            assert_eq!(jcs_len(&doc), expected, "array of {element}");
            assert!(
                expected.abs_diff(MAX_DOCUMENT_BYTES) < 16,
                "array of {element} is about the limit ({expected})"
            );
        }
    }

    #[test]
    fn check_document_accepts_the_byte_limit_and_rejects_one_byte_more() {
        // {"p":"<padding>"} is 8 bytes plus the padding.
        let at_limit = json!({ "p": "x".repeat(MAX_DOCUMENT_BYTES - 8) });
        assert_eq!(jcs(&at_limit), MAX_DOCUMENT_BYTES);
        assert_eq!(jcs_len(&at_limit), MAX_DOCUMENT_BYTES);
        assert_eq!(check_document(&at_limit), Ok(()));

        let over = json!({ "p": "x".repeat(MAX_DOCUMENT_BYTES - 7) });
        assert_eq!(jcs(&over), MAX_DOCUMENT_BYTES + 1);
        assert_eq!(jcs_len(&over), MAX_DOCUMENT_BYTES + 1);
        let breach = check_document(&over);
        assert_eq!(
            breach,
            Err(LimitBreach::Size {
                limit: MAX_DOCUMENT_BYTES
            })
        );
        assert!(
            breach
                .unwrap_err()
                .to_string()
                .contains("exceeds 262144 bytes")
        );
    }

    #[test]
    fn depth_counts_containers_not_scalars() {
        assert_eq!(depth(&json!("scalar")), 0);
        assert_eq!(depth(&json!(1)), 0);
        assert_eq!(depth(&json!({})), 1);
        assert_eq!(depth(&json!({"a": 1})), 1);
        assert_eq!(depth(&json!({"a": {}})), 2);
        assert_eq!(depth(&json!([[[]]])), 3);
        assert_eq!(depth(&json!([1, [2, [3]], {"a": [{}]}])), 4);
    }

    fn nested_arrays(levels: usize) -> Value {
        let mut value = json!([]);
        for _ in 1..levels {
            value = Value::Array(vec![value]);
        }
        value
    }

    #[test]
    fn check_document_accepts_the_depth_limit_and_rejects_one_level_more() {
        let at_limit = nested_arrays(MAX_DOCUMENT_DEPTH);
        assert_eq!(depth(&at_limit), MAX_DOCUMENT_DEPTH);
        assert_eq!(check_document(&at_limit), Ok(()));

        let over = nested_arrays(MAX_DOCUMENT_DEPTH + 1);
        assert_eq!(depth(&over), MAX_DOCUMENT_DEPTH + 1);
        let breach = check_document(&over);
        assert_eq!(
            breach,
            Err(LimitBreach::Depth {
                limit: MAX_DOCUMENT_DEPTH
            })
        );
        assert!(breach.unwrap_err().to_string().contains("deeper than 64"));
    }

    #[test]
    fn a_very_deep_value_is_measured_without_recursion() {
        let deep = nested_arrays(100_000);
        assert_eq!(
            check_document(&deep),
            Err(LimitBreach::Depth {
                limit: MAX_DOCUMENT_DEPTH
            })
        );
        assert_eq!(jcs_len(&deep), 200_000);
        assert_eq!(depth(&deep), 100_000);
        // serde_json's Drop for Value is recursive and would overflow the
        // test thread's stack on 100000 levels; leak the value instead.
        std::mem::forget(deep);
    }

    /// `walk` under the document bounds, and the most entries its stack held
    /// after any push (0 when nothing was pushed).
    fn walk_high_water(value: &Value) -> (Result<(usize, usize), LimitBreach>, usize) {
        let mut high_water = 0;
        let result = walk_observed(value, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_DEPTH, |len| {
            high_water = high_water.max(len);
        });
        (result, high_water)
    }

    /// A root array of 2 x MAX_DOCUMENT_BYTES (524,288) nulls is refused
    /// before one element is queued, so the high-water mark is exactly 0.
    ///
    /// The mark is sampled only after a push. The root enters the stack through
    /// its seed, which is not a push; it is popped, leaving the stack empty, and
    /// its own bytes, 2 brackets plus 524,287 commas = 524,289, are past
    /// 262,144 before `stack.extend` runs. No push happens, and the mark keeps
    /// its initial 0. Were the elements queued before the check, it would read
    /// 524,288.
    #[test]
    fn a_huge_array_is_refused_before_its_elements_are_pushed() {
        let huge = Value::Array(vec![Value::Null; 2 * MAX_DOCUMENT_BYTES]);
        let size = Err(LimitBreach::Size {
            limit: MAX_DOCUMENT_BYTES,
        });

        let (result, high_water) = walk_high_water(&huge);
        assert_eq!(result, size);
        assert_eq!(high_water, 0);
        assert_eq!(check_document(&huge), size.map(|_| ()));
    }

    /// An object of MAX_DOCUMENT_BYTES / 4 (65,536) members, keys `"k00000"` to
    /// `"k65535"` and every value `null`, is refused after exactly 21,845 of its
    /// members are queued.
    ///
    /// The object's own bytes come first: 2 braces plus 65,535 commas = 65,537,
    /// within 262,144. Each member then adds its key (8 bytes with the quotes;
    /// every key has the same width, so the count does not depend on the order
    /// the map yields them) plus the colon, 9 bytes, and is pushed only if the
    /// total is still within 262,144. The `null` values are measured only when
    /// popped, after the object's arm returns. 65,537 + 9n <= 262,144 holds for
    /// n <= 21,845, so 21,845 members are pushed and the 21,846th key (total
    /// 262,151) is refused before its push. The root was popped, so the stack
    /// holds exactly the pushed members. Were every member queued before the
    /// check, the mark would read 65,536.
    #[test]
    fn a_wide_object_is_refused_before_all_its_members_are_pushed() {
        let members: serde_json::Map<String, Value> = (0..MAX_DOCUMENT_BYTES / 4)
            .map(|i| (format!("k{i:05}"), Value::Null))
            .collect();
        let wide = Value::Object(members);
        let size = Err(LimitBreach::Size {
            limit: MAX_DOCUMENT_BYTES,
        });

        let (result, high_water) = walk_high_water(&wide);
        assert_eq!(result, size);
        assert_eq!(high_water, 21_845);
        assert_eq!(check_document(&wide), size.map(|_| ()));
    }
}
