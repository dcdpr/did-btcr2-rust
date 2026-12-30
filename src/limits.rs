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
//!
//! Text the crate parses from a caller is first scanned for nesting with
//! [`text_depth_breach`], before serde_json reads it: serde_json refuses
//! nesting past its own limit while parsing, so without the scan the error a
//! deep text gets would depend on how deep it is.
//!
//! The scan bounds a text as a whole, not only the document it carries:
//! whatever member holds the nesting, an update's text may nest at most
//! [`MAX_DOCUMENT_DEPTH`] + [`UPDATE_TEXT_EXTRA_DEPTH`] (67) levels and
//! sidecar text [`MAX_DOCUMENT_DEPTH`] + [`SIDECAR_TEXT_EXTRA_DEPTH`] (69),
//! and a caller that wraps sidecar text in one more object (the HTTP
//! binding's `POST` body) scans at one level more. So a signed update whose
//! proof, or a member this crate does not read, nests past 67 levels is
//! invalid (`INVALID_DID_UPDATE`) even when the document its patch builds is
//! within the bound. The did:btcr2 specification sets no depth limit on
//! documents or updates; this bound is the crate's, and an implementation
//! that bounds only the patched document would accept such an update.
//!
//! [`shown`] and [`shown_pointer`] cut text an error or a log line quotes. An
//! error names the text it refuses so that whoever sent it can find it, and
//! that text can be as long as the document, update or request it came in;
//! without the cut the error would grow with the input. Each caller has its
//! own limit.

use serde_json::{Number, Value};
use std::ops::Range;

/// Largest JCS (RFC 8785) serialization of a DID document, in UTF-8 bytes (256 KiB).
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Deepest container nesting of a DID document. The root object or array is
/// depth 1, each nested object or array adds one, scalars add nothing.
///
/// The same bound, plus a fixed allowance per kind of text, limits the text
/// the crate parses around a document ([`text_depth_breach`]): an update's
/// text as a whole may nest at most `MAX_DOCUMENT_DEPTH +
/// UPDATE_TEXT_EXTRA_DEPTH` levels, whatever member holds the nesting.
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

/// The most characters of one piece of document or update text an error's
/// detail quotes. An `x1` DID is about 75 characters, so a well-formed
/// `did:btcr2` controller is never cut.
pub(crate) const SHOWN_TEXT_CHARS: usize = 128;

/// The most characters of one cause in a problem-details `detail`. A cause can
/// be another crate's text (serde_json quotes the input it refuses), which is
/// cut here because it cannot be cut where it is written.
pub(crate) const SHOWN_CAUSE_CHARS: usize = 512;

/// `text` as an error or a log line quotes it: at most `max_chars` characters,
/// with `…` appended when it was cut. Characters are counted, not bytes, so none
/// is split.
///
/// ```
/// use did_btcr2::limits::shown;
/// assert_eq!(shown("versionId", 9), "versionId");
/// assert_eq!(shown("versionId", 7), "version…");
/// ```
pub fn shown(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

/// A JSON Pointer as an error quotes it: at most its last `max_chars`
/// characters, with `…` in front when it was cut, so the last segment, the
/// member the error is about, survives. [`shown`] keeps the front instead.
///
/// ```
/// use did_btcr2::limits::shown_pointer;
/// assert_eq!(shown_pointer("/service/0/id", 13), "/service/0/id");
/// assert_eq!(shown_pointer("/service/0/id", 5), "…/0/id");
/// ```
pub fn shown_pointer(pointer: &str, max_chars: usize) -> String {
    match pointer.char_indices().nth_back(max_chars) {
        Some((at, last_cut)) => format!("…{}", &pointer[at + last_cut.len_utf8()..]),
        None => pointer.to_string(),
    }
}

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
///
/// RFC 8785 has no serialization for a number with no finite double, which a
/// `Value` holds only under serde_json's `arbitrary_precision` feature (`1e400`,
/// say). Such a number counts as the length of its literal.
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
///
/// Text the crate parses from a caller is scanned with [`text_depth_breach`]
/// before it is parsed, so a document from such text that reaches this check
/// nests no deeper than the scan's bound for that text.
///
/// `Ok` does not mean that `value` can be canonicalized: a number with no
/// finite double, measured as on [`jcs_len`], is not refused here. The crate
/// refuses it in the I-JSON check that every document it bounds also gets.
pub fn check_document(value: &Value) -> Result<(), LimitBreach> {
    walk(value, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_DEPTH).map(|_| ())
}

/// Extra container nesting a JSON Patch's text may carry around a document one
/// of its operations holds: the patch array and one operation object (an
/// `add`, `replace` or `test` at path `""` holds a whole document).
pub const PATCH_TEXT_EXTRA_DEPTH: usize = 2;

/// Extra container nesting an update's text may carry around the document its
/// patch builds: the update object around its `patch`.
///
/// The allowance bounds the update's text as a whole, whatever member holds
/// the nesting: an update nested past [`MAX_DOCUMENT_DEPTH`] +
/// `UPDATE_TEXT_EXTRA_DEPTH` (67) levels anywhere, its proof or a member the
/// crate does not read included, is refused as `INVALID_DID_UPDATE`, though
/// the document its patch builds may be within the bound.
pub const UPDATE_TEXT_EXTRA_DEPTH: usize = PATCH_TEXT_EXTRA_DEPTH + 1;

/// Extra container nesting sidecar text may carry: the sidecar object and its
/// `updates` array around an update's text.
///
/// Likewise the allowance bounds sidecar text as a whole (69 levels,
/// whatever member holds the nesting); a breach is reported with the code of
/// the member it sits under
/// ([`SidecarData::from_json_str`](crate::document::SidecarData::from_json_str)).
pub const SIDECAR_TEXT_EXTRA_DEPTH: usize = UPDATE_TEXT_EXTRA_DEPTH + 2;

/// Where JSON text first nests past a depth bound, found by
/// [`text_depth_breach`] before the text is parsed.
///
/// Non-exhaustive: more facts about the breach may be reported, so a value is
/// read through its methods, not built outside this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TextDepthBreach {
    members: Vec<String>,
    element: Option<usize>,
}

impl TextDepthBreach {
    /// The member names, unescaped, of the objects above the breaching
    /// container, from the root down, ending at the first array on that path
    /// (or at the breach). Empty when the root is an array.
    pub fn members(&self) -> &[String] {
        &self.members
    }

    /// The 0-based position, in the first array on the path, of the element
    /// holding the breaching container: the array is the value of the last of
    /// [`TextDepthBreach::members`], or the root when they are empty. `None`
    /// when no array is open above the breaching container (the breach is
    /// the first array itself, or every container above it is an object), or
    /// when a member name above it could not be read, so the members do not
    /// reach the array.
    ///
    /// For sidecar text whose breach sits under `updates`, this is the index
    /// of the update entry that nests too deep.
    pub fn element(&self) -> Option<usize> {
        self.element
    }

    /// Whether the breach sits under the member path `path`, e.g.
    /// `&["genesisDocument"]`: [`TextDepthBreach::members`] starts with it.
    pub fn is_under(&self, path: &[&str]) -> bool {
        self.members.len() >= path.len()
            && self
                .members
                .iter()
                .zip(path)
                .all(|(member, segment)| member == segment)
    }
}

/// One object on the path from the root to the byte being scanned, recorded
/// while every container above it is an object.
struct ScannedObject {
    /// Whether the next string at this object's own depth is a member name.
    expects_key: bool,
    /// The byte range of the member name being read, quotes included.
    key: Option<Range<usize>>,
}

/// Where JSON `text` first nests containers deeper than
/// [`MAX_DOCUMENT_DEPTH`]` + extra`, or `None` when it never does.
///
/// Depth counts as on [`MAX_DOCUMENT_DEPTH`]: the root object or array is
/// depth 1, each nested object or array adds one, scalars add nothing. The
/// scan counts `{` and `[` against `}` and `]` outside JSON strings (a string
/// opens and closes at an unescaped `"`; a backslash escapes the byte after
/// it), stops at the first container past the bound, and keeps no more state
/// than the bound allows: it never recurses, whatever the depth. A member name
/// an object repeats can only make the text deeper than the value serde_json
/// parses from it (the value keeps the last occurrence), so at the same bound
/// the scan never accepts text whose parsed value [`check_document`] refuses
/// for its depth.
///
/// Only strings and brackets are checked: malformed text is not detected here
/// and is left to the parse. Closers past the root are ignored; an
/// unterminated string hides every bracket after it.
///
/// serde_json refuses nesting past 127 containers while parsing, so without
/// this scan text nested past that limit would fail as text that is not JSON,
/// and the code a deep text gets would change with its depth. The crate runs
/// the scan on a genesis document, an update or a CAS Announcement answered in
/// a content round, and on sidecar text
/// ([`SidecarData::from_json_str`](crate::document::SidecarData::from_json_str),
/// and [`SidecarData::from_json_slice`](crate::document::SidecarData::from_json_slice),
/// which scans the bytes before checking them as UTF-8), before their parse.
/// In this workspace the HTTP binding also runs it on a `POST` body (envelope
/// [`SIDECAR_TEXT_EXTRA_DEPTH`]` + 1`, the body object around a sidecar), and
/// the CLI on an `--intermediate-document` file (envelope `0`) and a
/// `--patch` file ([`PATCH_TEXT_EXTRA_DEPTH`]), whose bytes it scans before
/// its UTF-8 check; it reads a `--sidecar` file through
/// `SidecarData::from_json_slice`. Callers
/// report a breach as [`LimitBreach::Depth`]` { limit: MAX_DOCUMENT_DEPTH }`,
/// whatever `extra`.
///
/// `extra` is the nesting a text may carry around the document it holds:
/// `0` for a document's own text, [`PATCH_TEXT_EXTRA_DEPTH`] for a JSON
/// Patch, [`UPDATE_TEXT_EXTRA_DEPTH`] for an update,
/// [`SIDECAR_TEXT_EXTRA_DEPTH`] for sidecar text.
///
/// Outside the scan: the `from_json_string` constructors of
/// [`Document`](crate::document::Document),
/// [`InitialDocument`](crate::document::InitialDocument) and
/// [`IntermediateDocument`](crate::document::IntermediateDocument) apply no
/// document bound when parsing (the bound is applied where the document is
/// used: x1 creation, resolution, update application), and text past
/// serde_json's limit fails them as `INVALID_DID_DOCUMENT`, the code every
/// parse failure of theirs gets. [`Update::from_json_string`](crate::update::Update::from_json_string)
/// applies no depth check, so it accepts an update nested 65 to 127 deep (the
/// bound applies when its patch is applied); text past serde_json's limit
/// fails it as `INVALID_DID_UPDATE`, refused by the repeated member name check
/// that walks the text before the parse, with serde_json's recursion limit
/// error as the cause.
pub fn text_depth_breach(text: &[u8], extra: usize) -> Option<TextDepthBreach> {
    let bound = MAX_DOCUMENT_DEPTH.saturating_add(extra);
    // 0 outside the root container.
    let mut depth: usize = 0;
    // `recorded[i]` is the object at depth `i + 1`, present only while every
    // container from the root down to it is an object.
    let mut recorded: Vec<ScannedObject> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut key_start: Option<usize> = None;
    // The position of the element being scanned in the first array on the
    // path, while that array (at depth `recorded.len() + 1`) is open.
    let mut element: Option<usize> = None;

    for (offset, &byte) in text.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
                if let (Some(start), Some(object)) = (key_start.take(), recorded.last_mut()) {
                    object.key = Some(start..offset + 1);
                }
            }
            continue;
        }
        // Gating rule: a member name, `:` and `,` count only directly inside
        // the innermost recorded object (`depth == recorded.len()`). Inside an
        // array, or any container below it that is not recorded, they belong
        // to something else and are ignored, except a `,` directly inside the
        // first array on the path (`depth == recorded.len() + 1`), which
        // counts that array's elements.
        let in_recorded_object = depth == recorded.len();
        match byte {
            b'"' => {
                in_string = true;
                if in_recorded_object && recorded.last().is_some_and(|o| o.expects_key) {
                    key_start = Some(offset);
                }
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > bound {
                    let members = member_path(text, &recorded);
                    let element = element.filter(|_| members.len() == recorded.len());
                    return Some(TextDepthBreach { members, element });
                }
                // An object directly inside the innermost recorded object (or
                // the root object) is recorded; an array, or anything opened
                // below one, is not, so recording stops at the first array.
                if depth == recorded.len() + 1 {
                    if byte == b'{' {
                        recorded.push(ScannedObject {
                            expects_key: true,
                            key: None,
                        });
                    } else {
                        // The first array on the path: its first element.
                        element = Some(0);
                    }
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                // The closed levels go, so a closed sibling object never
                // leaves a stale member name on the path.
                recorded.truncate(depth);
                // Back in a recorded object (or outside the root): the first
                // array on the path, if one was open, is closed.
                if depth <= recorded.len() {
                    element = None;
                }
            }
            b':' if in_recorded_object => {
                if let Some(object) = recorded.last_mut() {
                    object.expects_key = false;
                }
            }
            b',' if in_recorded_object => {
                if let Some(object) = recorded.last_mut() {
                    object.expects_key = true;
                    object.key = None;
                }
            }
            // Directly inside the first array on the path: the next element.
            b',' if depth == recorded.len() + 1 => {
                if let Some(index) = element.as_mut() {
                    *index = index.saturating_add(1);
                }
            }
            _ => {}
        }
    }
    None
}

/// The unescaped member names of `recorded`, from the root down, stopping at
/// the first object with no member name or one that does not unescape.
fn member_path(text: &[u8], recorded: &[ScannedObject]) -> Vec<String> {
    let mut members = Vec::with_capacity(recorded.len());
    for object in recorded {
        let Some(name) = object
            .key
            .clone()
            .and_then(|range| text.get(range))
            .and_then(|literal| serde_json::from_slice::<String>(literal).ok())
        else {
            break;
        };
        members.push(name);
    }
    members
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
/// ECMAScript form of its f64 value, integers included (RFC 8785 §3.2.2.3).
/// If hashing moves to another canonicalizer, this
/// function must follow it; `jcs_len_matches_the_canonicalizer_for_edge_values`
/// fails when they differ.
fn number_len(n: &Number) -> usize {
    match n.as_f64() {
        // -0.0 is written "0", like 0.0 (ryu_js formats both as "0")
        Some(f) if f.is_finite() => ryu_js::Buffer::new().format_finite(f).len(),
        // No finite double: possible only with serde_json's arbitrary_precision
        // feature (`1e400`). It has no canonical form, so its literal is
        // measured. The document may be small, so refusing the number is left
        // to `jcs::check_numbers`, which every caller of `check_document` in
        // this crate also applies to the document.
        _ => n.to_string().len(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Text of exactly the limit is unchanged and one character more is cut,
    /// counted in characters: a multi-byte one counts once and is not split.
    #[test]
    fn shown_keeps_the_front_and_marks_the_cut() {
        assert_eq!(shown("", 0), "");
        assert_eq!(shown("a", 0), "…");
        for c in ["a", "é", "😀"] {
            let exact = c.repeat(128);
            assert_eq!(shown(&exact, 128), exact, "{c}");
            assert_eq!(shown(&c.repeat(129), 128), format!("{exact}…"), "{c}");
        }
        assert_eq!(shown("aéb", 2), "aé…");
    }

    /// The same limit for a pointer, which keeps its end.
    #[test]
    fn shown_pointer_keeps_the_end_and_marks_the_cut() {
        assert_eq!(shown_pointer("", 0), "");
        assert_eq!(shown_pointer("/a", 0), "…");
        for c in ["a", "é", "😀"] {
            let exact = c.repeat(128);
            assert_eq!(shown_pointer(&exact, 128), exact, "{c}");
            assert_eq!(
                shown_pointer(&c.repeat(129), 128),
                format!("…{exact}"),
                "{c}"
            );
        }
        assert_eq!(shown_pointer("/aéb", 2), "…éb");
    }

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

    /// Without serde_json's `arbitrary_precision` feature `1e400` does not
    /// parse. With it, the number is measured by its literal, so it puts a
    /// document past the size bound only when the literal is that long.
    #[test]
    fn a_number_with_no_finite_double_is_measured_by_its_literal() {
        let long = "9".repeat(MAX_DOCUMENT_BYTES + 1);
        for (text, expected) in [
            ("1e400", Ok(())),
            ("-1e400", Ok(())),
            (
                long.as_str(),
                Err(LimitBreach::Size {
                    limit: MAX_DOCUMENT_BYTES,
                }),
            ),
        ] {
            match serde_json::from_str::<Value>(text) {
                Err(e) => assert!(e.to_string().contains("number out of range"), "{e}"),
                Ok(value) => {
                    assert_eq!(jcs_len(&value), value.to_string().len());
                    assert_eq!(check_document(&value), expected);
                }
            }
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

    /// `levels` nested arrays, as text.
    fn array_text(levels: usize) -> String {
        format!("{}{}", "[".repeat(levels), "]".repeat(levels))
    }

    /// `levels` nested objects, each holding the next under `"a"`, as text.
    fn object_text(levels: usize) -> String {
        let inner = levels.saturating_sub(1);
        format!("{}{{}}{}", r#"{"a":"#.repeat(inner), "}".repeat(inner))
    }

    /// Nested values of every depth from 0 to 70, arrays, objects and the two
    /// alternating, some beside shallow siblings and string-borne brackets.
    fn values_of_every_depth() -> Vec<Value> {
        let mut values = Vec::new();
        for levels in 0..=70usize {
            let mut array = json!(1);
            let mut object = json!("s");
            let mut mixed = json!(null);
            for level in 0..levels {
                array = json!([array]);
                object = json!({ "a": object, "b": "[[{" });
                mixed = if level % 2 == 0 {
                    json!([0, mixed, "]]"])
                } else {
                    json!({ "k": mixed, "x": [] })
                };
            }
            values.push(array);
            values.push(object);
            values.push(mixed);
        }
        values
    }

    /// The scan with no envelope agrees with [`depth`] on whether a value is
    /// past [`MAX_DOCUMENT_DEPTH`], at every depth around the bound, and
    /// draws the line exactly between 64 and 65.
    #[test]
    fn text_depth_breach_agrees_with_depth_at_the_bound() {
        for value in values_of_every_depth() {
            let text = serde_json::to_vec(&value).unwrap();
            assert_eq!(
                text_depth_breach(&text, 0).is_some(),
                depth(&value) > MAX_DOCUMENT_DEPTH,
                "depth {} of {}",
                depth(&value),
                String::from_utf8_lossy(&text)
            );
        }
        for text in [array_text, object_text] {
            assert_eq!(text_depth_breach(text(64).as_bytes(), 0), None);
            assert!(text_depth_breach(text(65).as_bytes(), 0).is_some());
        }
        assert_eq!(text_depth_breach(b"", 0), None);
        assert_eq!(text_depth_breach(b"7", 0), None);
    }

    /// `extra` widens the bound by the envelope a text may carry around a
    /// document: a JSON Patch 2 levels, an update 3, sidecar text 5.
    #[test]
    fn text_depth_breach_honours_the_envelope() {
        assert_eq!(PATCH_TEXT_EXTRA_DEPTH, 2);
        assert_eq!(UPDATE_TEXT_EXTRA_DEPTH, 3);
        assert_eq!(SIDECAR_TEXT_EXTRA_DEPTH, 5);
        for (extra, deepest) in [
            (0, MAX_DOCUMENT_DEPTH),
            (PATCH_TEXT_EXTRA_DEPTH, 66),
            (UPDATE_TEXT_EXTRA_DEPTH, 67),
            (SIDECAR_TEXT_EXTRA_DEPTH, 69),
        ] {
            assert_eq!(
                text_depth_breach(array_text(deepest).as_bytes(), extra),
                None,
                "{deepest} levels with {extra} extra"
            );
            assert!(
                text_depth_breach(array_text(deepest + 1).as_bytes(), extra).is_some(),
                "{} levels with {extra} extra",
                deepest + 1
            );
        }
        // A huge envelope saturates rather than overflowing.
        assert_eq!(
            text_depth_breach(array_text(1000).as_bytes(), usize::MAX),
            None
        );
    }

    /// Brackets and quotes inside a string are not nesting; a run of
    /// backslashes pairs off, so an even run before a quote closes the
    /// string and an odd run escapes it.
    #[test]
    fn brackets_and_escaped_quotes_inside_strings_do_not_nest() {
        let openers = "[".repeat(100);
        let in_a_string = format!(r#"["{openers}"]"#);
        assert_eq!(text_depth_breach(in_a_string.as_bytes(), 0), None);
        let after_an_escaped_quote = format!(r#"["\"{openers}"]"#);
        assert_eq!(
            text_depth_breach(after_an_escaped_quote.as_bytes(), 0),
            None
        );
        let braces_in_a_key = format!(r#"{{"{{{{{openers}": 1}}"#);
        assert_eq!(text_depth_breach(braces_in_a_key.as_bytes(), 0), None);

        // `"a\\"` is a whole string (one escaped backslash), so the openers
        // after it nest: 1 + 65 levels.
        let even_run = format!(r#"["a\\",{}"#, "[".repeat(65));
        assert!(text_depth_breach(even_run.as_bytes(), 0).is_some());
        // `"a\"` leaves the string open, so the openers are inside it.
        let odd_run = format!(r#"["a\",{}"#, "[".repeat(200));
        assert_eq!(text_depth_breach(odd_run.as_bytes(), 0), None);
        // Three backslashes: one escaped backslash, then an escaped quote.
        let triple_run = format!(r#"["a\\\",{}"#, "[".repeat(200));
        assert_eq!(text_depth_breach(triple_run.as_bytes(), 0), None);
    }

    /// Closers before any opener do not lend the text extra depth: depth
    /// never drops below the root.
    #[test]
    fn closers_past_the_root_saturate() {
        let leading_closers = |openers: usize| format!("]]]]}}{}", "[".repeat(openers));
        assert_eq!(text_depth_breach(leading_closers(64).as_bytes(), 0), None);
        assert!(text_depth_breach(leading_closers(65).as_bytes(), 0).is_some());
    }

    /// An unterminated string swallows every bracket after it.
    #[test]
    fn an_unterminated_string_hides_the_rest() {
        let text = format!("\"{}", "[".repeat(200));
        assert_eq!(text_depth_breach(text.as_bytes(), 0), None);
        let after_a_member = format!(r#"{{"a": "{}"#, "{".repeat(200));
        assert_eq!(text_depth_breach(after_a_member.as_bytes(), 0), None);
    }

    /// 100 000 openers with no closers stop the scan at the first container
    /// past the bound, in a plain loop: no recursion, and the recorded path
    /// stops growing at the bound.
    #[test]
    fn a_very_deep_text_is_scanned_without_recursion() {
        let arrays = "[".repeat(100_000);
        let breach = text_depth_breach(arrays.as_bytes(), 0).expect("past the bound");
        assert!(breach.members().is_empty());

        let objects = r#"{"a":"#.repeat(100_000);
        let breach = text_depth_breach(objects.as_bytes(), 0).expect("past the bound");
        assert_eq!(breach.members().len(), MAX_DOCUMENT_DEPTH);
        assert!(breach.members().iter().all(|member| member == "a"));
    }

    /// The breach reports the member names above it, unescaped, from the root
    /// down to the first array; a member name counts only directly inside the
    /// innermost recorded object, and closed objects leave no name behind.
    #[test]
    fn a_breach_reports_its_unescaped_member_path() {
        let deep = array_text(70);
        let breach = |text: &str| {
            text_depth_breach(text.as_bytes(), 0)
                .unwrap_or_else(|| panic!("past the bound: {text}"))
        };

        // A genesis document of 65 objects nested under "a": the root, then
        // 63 more recorded objects above the 65th, which breaches.
        let genesis = format!(r#"{{"genesisDocument":{}}}"#, object_text(65));
        let found = breach(&genesis);
        assert_eq!(found.members()[0], "genesisDocument");
        assert_eq!(found.members().len(), MAX_DOCUMENT_DEPTH);
        assert!(found.members()[1..].iter().all(|member| member == "a"));
        assert!(found.is_under(&["genesisDocument"]));
        assert!(found.is_under(&["genesisDocument", "a"]));
        assert!(!found.is_under(&["updates"]));
        assert!(found.is_under(&[]));

        // A backslash followed by `u00`: a member name spelled with a JSON
        // unicode escape.
        let unicode_escape = format!("{}u00", char::from(92));
        let mut escaped_names = 0;
        // (text before the deep value, text after it, the member path)
        for (before, after, expected) in [
            // Recording stops at the first array.
            (r#"{"updates":"#, "}", vec!["updates"]),
            // A `,` and a string inside the array are not member names of
            // the root object.
            (r#"{"updates":[1,"x","#, "]}", vec!["updates"]),
            (r#"{"updates":[1,"genesisDocument","#, "]}", vec!["updates"]),
            // The closed `a` and `b` objects were dropped from the path.
            (
                r#"{"a":{"b":{}},"genesisDocument":"#,
                "}",
                vec!["genesisDocument"],
            ),
            // A value equal to a member name is not a member name.
            (
                r#"{"x":"genesisDocument","updates":["#,
                "]}",
                vec!["updates"],
            ),
            // An escaped member name is reported unescaped.
            (r#"{"\u0067enesisDocument":"#, "}", vec!["genesisDocument"]),
            (r#"{"\u0075pdates":"#, "}", vec!["updates"]),
            // A member name holding an escaped quote and a brace.
            (r#"{"q\"{":"#, "}", vec!["q\"{"]),
            // Two levels of objects above the first array.
            (
                r#"{"sidecar":{"casUpdates":[],"genesisDocument":"#,
                "}}",
                vec!["sidecar", "genesisDocument"],
            ),
            // Malformed text. After a `,` the previous member name no
            // longer names what follows.
            (r#"{"a":1,"#, "}", vec![]),
            // An object inside an array is not recorded, so a string beside
            // it is not taken for its member name.
            (r#"{"updates":[{} "s" "#, "]}", vec!["updates"]),
        ] {
            if before.contains(&unicode_escape) {
                escaped_names += 1;
            }
            let text = [before, deep.as_str(), after].concat();
            assert_eq!(breach(&text).members(), expected.as_slice(), "{text}");
        }
        assert_eq!(
            escaped_names, 2,
            "two member names are spelled with a unicode escape"
        );

        let root_array = breach(&deep);
        assert!(root_array.members().is_empty());
        assert!(!root_array.is_under(&["x"]));

        let nested = breach(&format!(r#"{{"sidecar":{{"genesisDocument":{deep}}}}}"#));
        assert!(nested.is_under(&["sidecar", "genesisDocument"]));
        assert!(!nested.is_under(&["sidecar", "updates"]));
        assert!(!nested.is_under(&["genesisDocument"]));
    }

    /// The breach reports which element of the first array on its path holds
    /// it, counting only that array's own commas: not one inside a string or
    /// inside an element, nor one of an array closed before it. No array above
    /// the breach, the first array itself breaching, or a member name above
    /// it that cannot be read, reports none.
    #[test]
    fn a_breach_reports_the_element_of_the_first_array_holding_it() {
        let deep = array_text(70);
        let breach = |text: &str| {
            text_depth_breach(text.as_bytes(), 0)
                .unwrap_or_else(|| panic!("past the bound: {text}"))
        };
        // (text before the deep value, text after it, the members, the element)
        for (before, after, members, element) in [
            (r#"{"updates":"#, "}", vec!["updates"], Some(0)),
            (r#"{"updates":[1,"x","#, "]}", vec!["updates"], Some(2)),
            (r#"{"updates":["a,b,c","#, "]}", vec!["updates"], Some(1)),
            (
                r#"{"updates":[[1,2,3],{"a":1,"b":2},"#,
                "]}",
                vec!["updates"],
                Some(2),
            ),
            (r#"{"updates":[{"x":["#, "]}]}", vec!["updates"], Some(0)),
            (
                r#"{"a":[1,2,3],"updates":["#,
                "]}",
                vec!["updates"],
                Some(0),
            ),
            (
                r#"{"sidecar":{"updates":[{},{},"#,
                "]}}",
                vec!["sidecar", "updates"],
                Some(2),
            ),
            ("[1,2,", "]", vec![], Some(2)),
            // Only objects above the breaching array: it is the first array.
            (
                r#"{"genesisDocument":"#,
                "}",
                vec!["genesisDocument"],
                Some(0),
            ),
            // A member name that does not unescape (a lone surrogate) stops
            // the members short of the array, so no element is reported.
            (r#"{"updates":{"\ud800":[1,"#, "]}}", vec!["updates"], None),
        ] {
            let text = [before, deep.as_str(), after].concat();
            let found = breach(&text);
            assert_eq!(found.members(), members.as_slice(), "{text}");
            assert_eq!(found.element(), element, "{text}");
        }

        // Every container above the breach an object: no array is open.
        let objects = format!(r#"{{"updates":{}}}"#, object_text(70));
        assert_eq!(breach(&objects).element(), None);
        // The first array is itself the container past the bound.
        let at_root = text_depth_breach(br#"{"updates":[1]}"#, 0).map(|b| b.element());
        assert_eq!(at_root, None, "within the bound");
        let objects_then_array = format!(r#"{}[1,2]{}"#, r#"{"a":"#.repeat(64), "}".repeat(64));
        let found = breach(&objects_then_array);
        assert_eq!(found.members().len(), MAX_DOCUMENT_DEPTH);
        assert_eq!(
            found.element(),
            None,
            "the breaching container is the array"
        );
    }
}
