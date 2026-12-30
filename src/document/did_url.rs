//! The text of a DID URL: resolving a reference against the DID of its document.

use crate::identifier::Did;

/// Resolve a DID URL reference against the document's DID.
///
/// DID Core 1.1 §3.2.1 applies RFC 3986 §5.2 with the DID as the base URI:
/// scheme `did`, authority `method:method-specific-id`, empty path. A
/// reference with a scheme of its own (`did:…`, `urn:uuid:…`, `https://…`;
/// see `has_scheme`) is absolute and returned unchanged (§5.2.2): it is
/// neither case-normalised nor parsed, so a DID of another method passes
/// through as written. A relative one is re-composed onto the DID: `#f` and
/// `?q` append; a path
/// merges as `/` + path (§5.2.3, base has an authority and an empty path)
/// and is dot-normalised (§5.2.4), so `key-1`, `./key-1` and `../key-1`
/// all resolve to `<did>/key-1` and no reference can climb above the DID.
/// Implementations MUST resolve a relative DID URL against the document
/// id before they compare (did-btcr2/src/data-structures.md).
///
/// The base is always the document's own `id`, never a DID taken from the
/// proof or the capability, so an update cannot choose what a relative
/// reference resolves against.
pub(crate) fn absolutize_did_url(reference: &str, base: &Did) -> String {
    if has_scheme(reference) {
        return reference.to_owned();
    }
    let (before_fragment, fragment) = match reference.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (reference, None),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (before_fragment, None),
    };
    let mut target = base.encode().to_owned();
    if !path.is_empty() {
        let merged = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        target.push_str(&remove_dot_segments(&merged));
    }
    if let Some(query) = query {
        target.push('?');
        target.push_str(query);
    }
    if let Some(fragment) = fragment {
        target.push('#');
        target.push_str(fragment);
    }
    target
}

/// Whether `reference` begins with an RFC 3986 §3.1 scheme followed by `:`
/// (`scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
///
/// Such a reference is absolute. The test is exact for a well-formed
/// reference, since §4.2 forbids a `:` in the first segment of a
/// relative-path reference (`./a:b` is how one is written), and a `/`, `?`
/// or `#` before the first `:` cannot appear in a scheme.
fn has_scheme(reference: &str) -> bool {
    let Some((scheme, _)) = reference.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// RFC 3986 §5.2.4 `remove_dot_segments`, rule for rule (A–E).
///
/// The input is a slice that only shrinks: "replace the prefix with `/`" keeps
/// the `/` that ends the prefix. So the time is linear in a path whose length
/// the document's author chooses.
pub(crate) fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output = String::with_capacity(path.len());
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            // A: a leading "../" or "./" is dropped
            input = rest;
        } else if input.starts_with("/./") {
            // B: "/./" becomes "/"
            input = &input["/.".len()..];
        } else if input == "/." {
            // B: a trailing "/." becomes "/"
            input = "/";
        } else if input.starts_with("/../") {
            // C: "/../" becomes "/" and the last output segment goes
            input = &input["/..".len()..];
            pop_last_segment(&mut output);
        } else if input == "/.." {
            // C: a trailing "/.." becomes "/" and the last output segment goes
            input = "/";
            pop_last_segment(&mut output);
        } else if input == "." || input == ".." {
            // D: a bare "." or ".." is dropped
            input = "";
        } else {
            // E: move the first path segment (with its leading "/", if any,
            // up to but not including the next "/") from input to output
            let start = usize::from(input.starts_with('/'));
            let end = input[start..].find('/').map_or(input.len(), |i| i + start);
            let (segment, rest) = input.split_at(end);
            output.push_str(segment);
            input = rest;
        }
    }
    output
}

/// Drop the last `/segment` of `output` (RFC 3986 §5.2.4 rule C).
fn pop_last_segment(output: &mut String) {
    match output.rfind('/') {
        Some(i) => output.truncate(i),
        None => output.clear(),
    }
}
