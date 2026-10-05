//! `Accept` header negotiation.
//!
//! The header is read as an RFC 9110 §12.5.1 list of media ranges with `q`
//! weights; every other parameter is ignored. Supported: the full resolution
//! result (`application/did-resolution`) and the bare document in
//! `application/did`. `*/*` and `application/*` both select the full result,
//! as does an absent or empty header. The DID Core 1.0 types
//! `application/did+json` and `application/did+ld+json` are not supported:
//! like any other type they are not acceptable, and a header naming nothing
//! else is a 406.
//!
//! Each supported type is weighted by the most specific range that matches
//! it (RFC 9110 §12.5.1: an exact name over `application/*` over `*/*`), so
//! `application/did-resolution;q=0, */*` excludes the full result and still
//! admits the bare document through the wildcard. A type whose weight is 0, or
//! that no range matches, is not acceptable. Among the acceptable types the
//! highest weight wins; at equal weight the one matched by a more specific
//! range wins, and after that the supported preference order (the full
//! result first, then the bare document).
//!
//! The chosen [`Mode`] gives the response `Content-Type`:
//! `application/did-resolution` for a full result, `application/did` for a
//! bare document.

/// What the negotiated response body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The full resolution result (`didResolutionMetadata`, `didDocument`,
    /// `didDocumentMetadata`).
    Full,
    /// The bare DID document, in the named representation.
    Bare(&'static str),
}

/// Media type of the full resolution result.
pub const FULL: &str = "application/did-resolution";

/// The bare-document representation: DID Core 1.1 registers `application/did`
/// only (the 1.0 types `application/did+json` and `application/did+ld+json`
/// were withdrawn), and did-btcr2 data-structures.md:366 requires it.
pub const BARE: [&str; 1] = ["application/did"];

/// How specifically a media range names a supported type: an exact name over
/// `application/*` over `*/*` (RFC 9110 §12.5.1). Higher is more specific.
const SPECIFICITY_STAR_STAR: u8 = 0;
const SPECIFICITY_APPLICATION_STAR: u8 = 1;
const SPECIFICITY_EXACT: u8 = 2;

impl Mode {
    /// The response `Content-Type` for a successful (non-410) response.
    pub fn content_type(self) -> &'static str {
        match self {
            Mode::Full => FULL,
            Mode::Bare(t) => t,
        }
    }
}

/// Pick the response mode from an `Accept` header value (already joined
/// with `,` if the client sent several). Absent or empty -> full result.
/// Each supported type takes the weight of the most specific range that
/// matches it; a type with no match or weight 0 is out. Highest weight wins,
/// then the more specific match, then the preference order
/// `application/did-resolution`, `application/did`. The DID Core 1.0 types
/// `application/did+json` and `application/did+ld+json` are unsupported like
/// any other type. `Err` carries the supported media types for the 406 body.
pub fn negotiate(accept: Option<&str>) -> Result<Mode, Vec<&'static str>> {
    let Some(header) = accept.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Mode::Full);
    };
    let ranges: Vec<(String, f32)> = header.split(',').filter_map(parse_range).collect();
    let supported = std::iter::once((FULL, Mode::Full)).chain(BARE.map(|b| (b, Mode::Bare(b))));
    // (q, specificity of the range that set it, mode) of the best type so far.
    let mut best: Option<(f32, u8, Mode)> = None;
    for (media_type, mode) in supported {
        let Some((specificity, q)) = weight_of(media_type, &ranges) else {
            continue;
        };
        if q <= 0.0 {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(bq, bs, _)| q > *bq || (q == *bq && specificity > *bs))
        {
            best = Some((q, specificity, mode));
        }
    }
    best.map(|(_, _, m)| m)
        .ok_or_else(|| std::iter::once(FULL).chain(BARE).collect())
}

/// One `Accept` list member as (lower-cased media range, weight). An
/// unparsable weight counts as the RFC's default of 1. `nan` does parse as
/// an f32; a member carrying it is dropped outright, since every comparison
/// against NaN is false and it could neither win nor be displaced.
fn parse_range(item: &str) -> Option<(String, f32)> {
    let mut parts = item.split(';');
    let media_range = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let q = parts
        .filter_map(|p| p.trim().strip_prefix("q="))
        .next()
        .and_then(|v| v.parse::<f32>().ok())
        .unwrap_or(1.0);
    (!q.is_nan()).then_some((media_range, q))
}

/// RFC 9110 §12.5.1: the weight of `media_type` is that of the most specific
/// range matching it — its exact name, else `application/*`, else `*/*`.
/// Returns the (specificity, weight) pair, or `None` when no range matches.
/// Among equally specific ranges the first one listed sets the weight.
fn weight_of(media_type: &str, ranges: &[(String, f32)]) -> Option<(u8, f32)> {
    let mut best: Option<(u8, f32)> = None;
    for (range, q) in ranges {
        let specificity = match range.as_str() {
            "*/*" => SPECIFICITY_STAR_STAR,
            "application/*" => SPECIFICITY_APPLICATION_STAR,
            r if r == media_type => SPECIFICITY_EXACT,
            _ => continue,
        };
        if best.is_none_or(|(s, _)| specificity > s) {
            best = Some((specificity, *q));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFERED: [&str; 2] = ["application/did-resolution", "application/did"];

    type Row = (Option<&'static str>, Result<Mode, Vec<&'static str>>);

    /// Each row is one ranking rule. A row that names a DID Core 1.0 type
    /// shows that type matching nothing, in that position of the header; the
    /// row after it, where there is one, applies the same rule to
    /// `application/did`.
    #[test]
    fn negotiate_rows() {
        let rows: &[Row] = &[
            (None, Ok(Mode::Full)),
            (Some(""), Ok(Mode::Full)),
            (Some("   "), Ok(Mode::Full)),
            (Some("*/*"), Ok(Mode::Full)),
            (Some("application/*"), Ok(Mode::Full)),
            (Some("application/did-resolution"), Ok(Mode::Full)),
            (Some("application/did+json"), Err(OFFERED.to_vec())),
            (Some("application/did+ld+json"), Err(OFFERED.to_vec())),
            (Some("application/did"), Ok(Mode::Bare("application/did"))),
            (Some("Application/DID+JSON"), Err(OFFERED.to_vec())),
            (Some("Application/DID"), Ok(Mode::Bare("application/did"))),
            (
                Some("application/x-unsupported-did-representation-99999"),
                Err(OFFERED.to_vec()),
            ),
            (Some("text/html"), Err(OFFERED.to_vec())),
            (
                Some("application/did-resolution;q=0.5, application/did+json"),
                Ok(Mode::Full),
            ),
            (
                Some("application/did-resolution;q=0.5, application/did"),
                Ok(Mode::Bare("application/did")),
            ),
            (Some("application/did+json;q=0"), Err(OFFERED.to_vec())),
            (Some("application/did;q=0"), Err(OFFERED.to_vec())),
            (Some("text/html, */*;q=0.1"), Ok(Mode::Full)),
            (
                Some("application/did+json;q=0.8, application/did+ld+json;q=0.8"),
                Err(OFFERED.to_vec()),
            ),
            (
                Some("application/did;q=0.8, application/did-resolution;q=0.8"),
                Ok(Mode::Full),
            ),
            (
                Some("application/did-resolution, application/did+json"),
                Ok(Mode::Full),
            ),
            (Some("application/*, application/did+json"), Ok(Mode::Full)),
            (
                Some("application/*, application/did"),
                Ok(Mode::Bare("application/did")),
            ),
            (Some("*/*, application/did+ld+json"), Ok(Mode::Full)),
            (
                Some("*/*, application/did"),
                Ok(Mode::Bare("application/did")),
            ),
            (Some("*/*, application/*"), Ok(Mode::Full)),
            (
                Some("application/*;q=1, application/did+json;q=0.5"),
                Ok(Mode::Full),
            ),
            (
                Some("application/did+json;charset=utf-8"),
                Err(OFFERED.to_vec()),
            ),
            (
                Some("application/did;charset=utf-8"),
                Ok(Mode::Bare("application/did")),
            ),
            (
                Some("application/did+json;q=nan, application/did"),
                Ok(Mode::Bare("application/did")),
            ),
            (
                Some("application/did+json;q=garbage"),
                Err(OFFERED.to_vec()),
            ),
            (
                Some("application/did;q=garbage, application/did-resolution;q=0.9"),
                Ok(Mode::Bare("application/did")),
            ),
            (
                Some(" application/did+ld+json ; q=0.9 , */* ; q=0.1 "),
                Ok(Mode::Full),
            ),
            (
                Some(" application/did ; q=0.9 , */* ; q=0.1 "),
                Ok(Mode::Bare("application/did")),
            ),
            // An explicit `q=0` on a named type excludes it even when a
            // wildcard would otherwise cover it: the most specific range wins.
            (
                Some("application/did-resolution;q=0, */*"),
                Ok(Mode::Bare("application/did")),
            ),
            (
                Some("application/did-resolution;q=0, application/*"),
                Ok(Mode::Bare("application/did")),
            ),
            (
                Some("*/*, application/did-resolution;q=0"),
                Ok(Mode::Bare("application/did")),
            ),
            (
                Some("application/*;q=0, application/did+json"),
                Err(OFFERED.to_vec()),
            ),
            (
                Some("application/*;q=0, application/did"),
                Ok(Mode::Bare("application/did")),
            ),
            (Some("application/*;q=0, */*"), Err(OFFERED.to_vec())),
            (
                Some("application/did-resolution;q=-1, */*"),
                Ok(Mode::Bare("application/did")),
            ),
        ];
        for (input, expected) in rows {
            assert_eq!(&negotiate(*input), expected, "{input:?}");
        }
    }

    #[test]
    fn mode_maps_to_content_type() {
        assert_eq!(Mode::Full.content_type(), "application/did-resolution");
        assert_eq!(
            Mode::Bare("application/did").content_type(),
            "application/did"
        );
    }
}
