//! Query string or `POST` body -> resolution options.
//!
//! Three names are accepted, the three scalar options the core models:
//! `versionId`, `versionTime` and `minConf`. The core's types
//! ([`did_btcr2::options`]) are the only readers of their values, in the
//! query and in the body, so both forms accept exactly what the did:btcr2
//! specification does (data-structures.md:344-346): `versionId` is ASCII
//! digits that do not start with `0`, at most 2^53 - 1; `minConf` follows the
//! same rule, or in a body is a JSON number with an integer value;
//! `versionTime` is `YYYY-MM-DDThh:mm:ssZ` and names a time that exists. Two
//! further registered DID Resolution options are recognised but not
//! implemented. `noCache` (DID Resolution §13.2) takes `true` or `false`:
//! `false` is the spec's default — caching allowed — and is accepted as a
//! no-op; `true` asks to bypass the response cache this resolver keeps, which
//! it declines with `FEATURE_NOT_SUPPORTED`, the answer the spec requires of a
//! resolver that denies resolution without caching; any other value is
//! malformed, so `INVALID_OPTIONS`. Declining is not a control — the cache is
//! a latency and upstream-quota optimisation, and an empty-body `POST` reaches
//! the backend every time — it is simply an option the binding does not
//! implement. `expandRelativeUrls` is not implemented for any value and is
//! `FEATURE_NOT_SUPPORTED` outright.
//!
//! Every other name is rejected, not ignored: a silently dropped `versionld`
//! (or an `accept`, which the HTTP binding carries in the header only) would
//! resolve the wrong version and report success. A duplicated name is rejected
//! for the same reason — there is no "last one wins" to get wrong. A detail
//! that names the offending member shows at most 64 characters of it, so an
//! error body never grows with the request; no detail echoes a value.
//!
//! `versionId` and `versionTime` together are rejected here as well as in the
//! core's `Resolver::new`, with the same detail text. The core check comes
//! after the client has fetched the chain tip, so leaving the pair to it
//! would cost a wasted backend round-trip and, with the backend down, turn a
//! deterministic 400 `INVALID_OPTIONS` into a 500.
//!
//! The body form ([`parse_body_options`]) takes the same names as members of
//! one JSON object — `versionId` and `versionTime` as a string, `minConf` as a
//! string or a JSON number, `noCache` as a boolean, and `null` for none of
//! them — plus `sidecar`, the did:btcr2 method option carrying spec-form sidecar
//! data. A body that is not a JSON object, or a `sidecar` that is not sidecar
//! data, is `INVALID_OPTIONS`. The core alone decides what sidecar data is: a
//! JSON object with no `null` member whose `updates`, `casUpdates` and
//! `smtProofs`, when present, are arrays (data-structures.md:347). The
//! unknown-name rule does not reach into `sidecar`: a member the
//! specification does not define, `@context` included, is ignored unless it is
//! `null`, so a mistyped `update` resolves as if the sidecar had no updates.
//! What an entry of `updates` holds is not judged here either: one that is not
//! an update has no effect until a signal announces it, and is then the
//! resolution's `INVALID_DID_UPDATE`. The same holds for an entry of
//! `casUpdates` that is not a CAS Announcement or whose value for the resolved
//! DID is not an update hash. An entry of `smtProofs` whose `id` does not
//! decode is ignored, and one with another fault is a proof that does not
//! verify: `INVALID_SIGNAL_DATA` when a signal carries its root and no other
//! proof under it verifies.
//!
//! A member given more than once is rejected as in the query form. The body
//! is read member by member through a `Deserialize` over serde's `MapAccess`,
//! which streams every key as written, because `serde_json::Value` collapses
//! a repeat to its last occurrence before the binding could see it. A member
//! repeated anywhere deeper in the body is rejected as well, through the
//! core's `did_btcr2::json::first_repeats` over the body text: a parsed
//! value keeps only the last occurrence, so two sidecar texts that differ in
//! an earlier one would hash and verify alike (RFC 8785 §3.1 and §5 require
//! I-JSON, which has no repeated names, wherever JCS backs a signature). A
//! repeat is `INVALID_OPTIONS` wherever it sits. In an option's value, in the
//! sidecar envelope or under one of its `updates` it refuses the request, even
//! though an update is otherwise judged only when a signal announces it. Under
//! `sidecar.genesisDocument` the document is not I-JSON, so its hash cannot
//! vouch for it, and it is refused as a sidecar Genesis Document with the
//! wrong hash is (did-btcr2 resolve.md:86, `INVALID_OPTIONS`).
//! The detail names the JSON Pointer of the repeat, cut from the front to 64
//! characters so the repeated name survives.
//!
//! A body nested past the document depth bound (plus the levels a sidecar
//! adds around a document) is refused before anything else, whatever its
//! other faults and the order of its members, as `INVALID_OPTIONS`, with a
//! detail that names where the breach sits: the entry of `sidecar.updates`,
//! `sidecar.genesisDocument`, or the body. The core refuses such sidecar text
//! the same way, before any entry is judged. Text nested past serde_json's
//! own limit cannot be parsed to find its other faults, so this order holds
//! at every depth: a body with a bad `versionId` and a too-deep sidecar update
//! is answered with the update's detail. Below that rung, a fault
//! of the request wins over a repeat under `sidecar.genesisDocument`,
//! whatever the order of the members (JSON object members are unordered,
//! RFC 8259 §4). A repeat anywhere else is reported before any member is
//! interpreted; a repeat under the genesis document only once every member
//! has passed its checks. So a body that also carries a bad `versionId`, an
//! unknown option, a `null` sidecar member, a declined option or a repeat
//! elsewhere gets that answer, not the genesis document's.

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use did_btcr2::document::{ResolutionOptions, SidecarData};
use did_btcr2::error::Btcr2Error;
use did_btcr2::limits;
use did_btcr2::options::{MinConf, VersionIdError, VersionTimeError};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::path::percent_decode;

/// Why the query string or body was rejected: the caller turns it into a
/// problem body. Every variant carries the coded error the response reports;
/// one the binding builds itself has no source other than the core's fixed
/// [`LimitBreach`](did_btcr2::limits::LimitBreach) for a body nested too
/// deep, so its wire detail is the text written here (and that breach's
/// fixed text) and never grows by a parser's message.
///
/// Non-exhaustive: variants are added as each new class of refused request
/// is reported, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2_resolver_http::OptionsError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &OptionsError) -> u8 {
///     match value {
///         OptionsError::Invalid(_) => 0,
///         OptionsError::Unsupported(_) => 1,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2_resolver_http::OptionsError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &OptionsError) -> u8 {
///     match value {
///         OptionsError::Invalid(_) => 0,
///         OptionsError::Unsupported(_) => 1,
///         _ => 2,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug)]
pub enum OptionsError {
    /// `INVALID_OPTIONS` — a malformed value, an unknown or duplicated name,
    /// `accept` as a query parameter, a body nested past the document depth
    /// bound, or a sidecar genesis document that repeats a member name
    /// (RFC 8785 §3.1): its hash cannot vouch for such a document, so it is
    /// refused as a hash mismatch is.
    Invalid(Btcr2Error),
    /// `FEATURE_NOT_SUPPORTED` — a registered option this resolver does not
    /// implement.
    Unsupported(Btcr2Error),
}

impl OptionsError {
    /// The coded error this failure reports.
    pub fn error(&self) -> &Btcr2Error {
        match self {
            Self::Invalid(e) | Self::Unsupported(e) => e,
        }
    }
}

fn invalid(detail: String) -> OptionsError {
    OptionsError::Invalid(Btcr2Error::invalid_options(detail))
}

/// The refusal of an option value by the core type that holds it. The core's
/// text states the option's rule and never the value, and it is the whole
/// detail.
fn refused(rule: impl fmt::Display) -> OptionsError {
    invalid(rule.to_string())
}

/// An option the body carries as a JSON string, read by the core's parser of
/// its text. `not_a_string` is the refusal of any other JSON type, `null`
/// included.
fn from_json_string<T>(value: &Value, not_a_string: T::Err) -> Result<T, OptionsError>
where
    T: FromStr<Err: fmt::Display>,
{
    match value {
        Value::String(text) => text.parse().map_err(refused),
        _ => Err(refused(not_a_string)),
    }
}

fn unsupported(detail: String) -> OptionsError {
    OptionsError::Unsupported(Btcr2Error::feature_not_supported(detail))
}

/// The most characters of a client-supplied name a rejection detail echoes.
const SHOWN_NAME_CHARS: usize = 64;

/// A client-supplied name as a detail shows it: at most [`SHOWN_NAME_CHARS`]
/// characters, `…` appended when cut. A detail names the offending member so
/// the client can find it, but a body at the limit can carry a member name a
/// mebibyte long and the query form's names are bounded only by the request
/// line; without the cut the error body would grow with the request.
fn shown(name: &str) -> String {
    let mut shown: String = name.chars().take(SHOWN_NAME_CHARS).collect();
    if name.chars().nth(SHOWN_NAME_CHARS).is_some() {
        shown.push('…');
    }
    shown
}

/// A JSON Pointer as a detail shows it: at most [`SHOWN_NAME_CHARS`]
/// characters, cut from the front with `…` before what is kept, so the last
/// segment, the repeated member name, survives. [`shown`] keeps the front of a
/// name instead.
fn shown_pointer(pointer: &str) -> String {
    let count = pointer.chars().count();
    if count <= SHOWN_NAME_CHARS {
        return pointer.to_string();
    }
    let tail: String = pointer.chars().skip(count - SHOWN_NAME_CHARS).collect();
    format!("…{tail}")
}

/// Parse the query string into the core's typed options. Accepted:
/// `versionId`, `versionTime` and `minConf`, each by the core type's text rule
/// (see the module doc) — `versionId` and `versionTime` not together — and
/// `noCache=false`, the default, which sets nothing. `noCache=true` and
/// `expandRelativeUrls` are declined as unsupported features; a `noCache`
/// value other than `true`/`false` is invalid, as is any other name, including
/// `accept` (header-only in the HTTP binding). No refusal quotes the value.
pub fn parse_options(query: Option<&str>) -> Result<ResolutionOptions, OptionsError> {
    let Some(query) = query.filter(|s| !s.is_empty()) else {
        return Ok(ResolutionOptions::default());
    };
    let mut seen = HashSet::new();
    let mut opts = ResolutionOptions::default();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_key).map_err(|_| {
            invalid(format!(
                "parameter `{}` is not valid percent-encoding",
                shown(raw_key)
            ))
        })?;
        let value = percent_decode(raw_value).map_err(|_| {
            invalid(format!(
                "the value of parameter `{}` is not valid percent-encoding",
                shown(&key)
            ))
        })?;
        if !seen.insert(key.clone()) {
            return Err(invalid(format!(
                "parameter `{}` is given more than once",
                shown(&key)
            )));
        }
        match key.as_str() {
            "versionId" => opts.version_id = Some(value.parse().map_err(refused)?),
            "versionTime" => opts.version_time = Some(value.parse().map_err(refused)?),
            "minConf" => opts.min_conf = Some(value.parse().map_err(refused)?),
            "noCache" => match value.as_str() {
                // The spec's default: caching is allowed. Nothing to set.
                "false" => {}
                "true" => {
                    return Err(unsupported(
                        "bypassing the response cache (noCache=true) is not supported by this resolver"
                            .to_string(),
                    ));
                }
                _ => {
                    return Err(invalid("noCache must be `true` or `false`".to_string()));
                }
            },
            "expandRelativeUrls" => {
                return Err(unsupported(format!(
                    "resolution option `{key}` is not supported by this resolver"
                )));
            }
            "accept" => {
                return Err(invalid(
                    "`accept` is supplied in the Accept header, not as a query parameter"
                        .to_string(),
                ));
            }
            _ => {
                return Err(invalid(format!(
                    "unknown resolution option `{}`",
                    shown(&key)
                )));
            }
        }
    }
    if opts.version_id.is_some() && opts.version_time.is_some() {
        // Word for word the core's `Resolver::new` detail, which stays as the
        // backstop for callers that bypass this binding.
        return Err(invalid(
            "versionId and versionTime are mutually exclusive; supply at most one".to_string(),
        ));
    }
    Ok(opts)
}

/// A request body as serde_json read it, before duplicates collapse: the
/// members of an object in document order, every occurrence kept; or not an
/// object at all.
enum Body {
    Object(Vec<(String, Value)>),
    Other,
}

impl<'de> Deserialize<'de> for Body {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BodyVisitor;

        impl<'de> Visitor<'de> for BodyVisitor {
            type Value = Body;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Body, E> {
                Ok(Body::Other)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Body, E> {
                Ok(Body::Other)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Body, E> {
                Ok(Body::Other)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Body, E> {
                Ok(Body::Other)
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Body, E> {
                Ok(Body::Other)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Body, E> {
                Ok(Body::Other)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Body, A::Error> {
                // Drain it: serde_json expects the closing bracket after the
                // visitor returns, and a truncated array must still surface
                // as the syntax error it is.
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Body::Other)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Body, A::Error> {
                let mut members = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    members.push((key, map.next_value::<Value>()?));
                }
                Ok(Body::Object(members))
            }
        }

        deserializer.deserialize_any(BodyVisitor)
    }
}

/// What a `POST` body yielded: the options, and what the log line reports
/// about the sidecar it carried.
#[derive(Debug)]
pub struct BodyOptions {
    /// The typed options, `sidecar_data` set when the body carried `sidecar`.
    pub opts: ResolutionOptions,
    /// `Some(n)` when the body carried a `sidecar` member: the length of its
    /// `updates` array, `0` when that key is absent or empty. `None` when the
    /// body carried no `sidecar`.
    pub sidecar_updates: Option<usize>,
}

/// Parse a `POST` body — the DID Resolution §12.1 form: every option except
/// `accept` as a member of one JSON object — into the core's options. The same
/// names and rejections as [`parse_options`], plus the method option `sidecar`,
/// whose value is spec-form sidecar data. `versionId` and `versionTime` are
/// strings and `minConf` a string or a JSON number, by the core types' rules
/// (see the module doc); `noCache` is a boolean.
///
/// An empty or all-whitespace body is `{}`: every option unset. A body
/// nested past the document depth bound (with the levels a sidecar adds) is
/// refused first, whatever else it carries, with a detail that names where the
/// breach sits (see the module doc). A member
/// given more than once is rejected, as in the query form; the members are
/// read in document order and checked before any is interpreted, so the
/// detail names the duplicate whatever else the body carries. A member
/// repeated deeper in the body is rejected too, as `INVALID_OPTIONS`. Outside
/// `sidecar.genesisDocument` the repeat is reported before any member is
/// interpreted. Under it the repeat is reported only after every member has
/// passed its checks, so any other fault in the body is reported instead
/// (see the module doc).
pub fn parse_body_options(body: &[u8]) -> Result<BodyOptions, OptionsError> {
    let mut opts = ResolutionOptions::default();
    let mut sidecar_updates = None;
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(BodyOptions {
            opts,
            sidecar_updates,
        });
    }
    // The body sits one level above a sidecar, so its envelope is the
    // sidecar's plus one. A breach is decided before the body is parsed:
    // serde_json refuses nesting past 127 levels, and without this scan a
    // deep genesis document or update would be answered "not valid JSON"
    // instead of the core's refusal of it.
    if let Some(breach) = limits::text_depth_breach(body, limits::SIDECAR_TEXT_EXTRA_DEPTH + 1) {
        let depth = limits::LimitBreach::Depth {
            limit: limits::MAX_DOCUMENT_DEPTH,
        };
        return Err(if breach.is_under(&["sidecar", "genesisDocument"]) {
            OptionsError::Invalid(
                Btcr2Error::invalid_options(
                    "the sidecar genesis document nests past the document depth bound",
                )
                .with_source(depth),
            )
        } else if breach.is_under(&["sidecar", "updates"]) {
            // The core's detail for the same sidecar read on its own
            // (`SidecarData::from_json_slice`), entry index included; a test
            // pins the two together.
            let detail = match breach.element().filter(|_| breach.members().len() == 2) {
                Some(index) => {
                    format!("updates entry {index}: the update nests past the document depth bound")
                }
                None => "a sidecar update nests past the document depth bound".to_string(),
            };
            OptionsError::Invalid(Btcr2Error::invalid_options(detail).with_source(depth))
        } else {
            OptionsError::Invalid(
                Btcr2Error::invalid_options("the request body nests past the document depth bound")
                    .with_source(depth),
            )
        });
    }
    let members = match serde_json::from_slice::<Body>(body) {
        Ok(Body::Object(members)) => members,
        Ok(Body::Other) => {
            return Err(invalid(
                "the request body must be a JSON object of resolution options".to_string(),
            ));
        }
        Err(e) => return Err(invalid(format!("the request body is not valid JSON: {e}"))),
    };
    // Before any member is interpreted, so the detail names the duplicate
    // whatever else the body carries. Linear: a body at the limit can hold
    // ~10^5 members, so no pairwise scan.
    let mut seen = HashSet::new();
    if let Some((key, _)) = members.iter().find(|(key, _)| !seen.insert(key.as_str())) {
        return Err(invalid(format!(
            "member `{}` is given more than once",
            shown(key)
        )));
    }
    // Below the top level, `Value` has already collapsed a repeat, so the
    // body text is walked again. The first repeat outside the genesis
    // document and the first inside it are found separately, so the answer
    // does not depend on member order. An outside repeat is a fault of the
    // request and is reported now; an inside one waits until every member
    // has been checked, so a fault of the request wins over it. Only the
    // detail is shortened.
    let repeats = did_btcr2::json::first_repeats(body, &["sidecar", "genesisDocument"])
        // The `Body` parse above accepted the text, so a syntax error cannot
        // occur. The error is not interpolated.
        .map_err(|_| invalid("the request body is not valid JSON".to_string()))?;
    if let Some(pointer) = repeats.outside {
        return Err(invalid(format!(
            "member `{}` is given more than once",
            shown_pointer(&pointer)
        )));
    }
    for (key, value) in members {
        match key.as_str() {
            "versionId" => {
                opts.version_id = Some(from_json_string(&value, VersionIdError::Form)?);
            }
            "versionTime" => {
                opts.version_time = Some(from_json_string(&value, VersionTimeError::Form)?);
            }
            "minConf" => {
                opts.min_conf = Some(MinConf::from_json_value(&value).map_err(refused)?);
            }
            "noCache" => match value {
                // The spec's default: caching is allowed. Nothing to set.
                Value::Bool(false) => {}
                Value::Bool(true) => {
                    return Err(unsupported(
                        "bypassing the response cache (noCache=true) is not supported by this resolver"
                            .to_string(),
                    ));
                }
                _ => {
                    return Err(invalid(
                        "noCache must be the JSON boolean `true` or `false`".to_string(),
                    ));
                }
            },
            "expandRelativeUrls" => {
                return Err(unsupported(format!(
                    "resolution option `{key}` is not supported by this resolver"
                )));
            }
            "accept" => {
                return Err(invalid(
                    "`accept` is supplied in the Accept header, not in the request body"
                        .to_string(),
                ));
            }
            "sidecar" => {
                // The count is taken from the raw JSON: the core's `updates`
                // is not public. The core refuses an `updates` that is not an
                // array and fails the whole parse on any bad element, so on
                // success the raw length is the typed length.
                let n = value
                    .get("updates")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                // The serde error is dropped, not interpolated: for a type
                // mismatch it renders the offending value, which would echo
                // arbitrary client text (up to the body limit) into the
                // detail. The body form names a rejected member but never
                // echoes a rejected value.
                let sidecar = SidecarData::from_json_value(value)
                    .map_err(|_| invalid("sidecar does not parse as sidecar data".to_string()))?;
                opts.sidecar_data = Some(sidecar);
                sidecar_updates = Some(n);
            }
            _ => {
                return Err(invalid(format!(
                    "unknown resolution option `{}`",
                    shown(&key)
                )));
            }
        }
    }
    if opts.version_id.is_some() && opts.version_time.is_some() {
        return Err(invalid(
            "versionId and versionTime are mutually exclusive; supply at most one".to_string(),
        ));
    }
    if let Some(pointer) = repeats.inside {
        return Err(invalid(format!(
            "the sidecar genesis document is not I-JSON: the member name at `{}` is given more than once",
            shown_pointer(&pointer)
        )));
    }
    Ok(BodyOptions {
        opts,
        sidecar_updates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_btcr2::error::ErrorCode;
    use did_btcr2::options::{VersionId, VersionTime};
    use serde_json::json;

    const INVALID_OPTIONS: &str = "https://www.w3.org/ns/did#INVALID_OPTIONS";
    const FEATURE_NOT_SUPPORTED: &str = "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED";

    fn assert_all_unset(opts: &ResolutionOptions) {
        assert!(opts.accept.is_none());
        assert!(opts.version_id.is_none());
        assert!(opts.version_time.is_none());
        assert!(opts.min_conf.is_none());
        assert!(opts.sidecar_data.is_none());
        assert!(opts.chain_tip_height.is_none());
        assert!(opts.esplora_url.is_none());
        assert!(!opts.expand_relative_urls);
    }

    /// The failure's RFC 9457 `type` and the substring its `detail` must name.
    fn assert_rejected(query: &str, type_uri: &str, names: &str) {
        let err = parse_options(Some(query))
            .err()
            .unwrap_or_else(|| panic!("`{query}` must be rejected"));
        let details = err.error().problem_details();
        assert_eq!(details["type"], type_uri, "{query}");
        let detail = details["detail"].as_str().expect("detail is a string");
        assert!(
            detail.contains(names),
            "{query}: detail `{detail}` lacks `{names}`"
        );
        assert!(
            details["title"].as_str().is_some_and(|t| !t.is_empty()),
            "{query}"
        );
    }

    /// The twin of `assert_rejected` over the body form.
    fn assert_body_rejected(body: &str, type_uri: &str, names: &str) {
        let err = parse_body_options(body.as_bytes())
            .err()
            .unwrap_or_else(|| panic!("`{body}` must be rejected"));
        let details = err.error().problem_details();
        assert_eq!(details["type"], type_uri, "{body}");
        let detail = details["detail"].as_str().expect("detail is a string");
        assert!(
            detail.contains(names),
            "{body}: detail `{detail}` lacks `{names}`"
        );
        assert!(
            details["title"].as_str().is_some_and(|t| !t.is_empty()),
            "{body}"
        );
    }

    #[test]
    fn parse_options_rows() {
        assert_all_unset(&parse_options(None).expect("no query"));
        assert_all_unset(&parse_options(Some("")).expect("empty query"));

        let opts = parse_options(Some("versionId=3")).expect("versionId");
        assert_eq!(opts.version_id.map(VersionId::get), Some(3));
        assert!(opts.version_time.is_none());
        assert!(opts.min_conf.is_none());

        let opts = parse_options(Some("minConf=1")).expect("minConf");
        assert_eq!(opts.min_conf.map(MinConf::get), Some(1));
        assert!(opts.version_id.is_none());

        // Past the u32 range.
        let opts = parse_options(Some("minConf=4294967296")).expect("2^32");
        assert_eq!(opts.min_conf.map(MinConf::get), Some(1 << 32));
        let opts = parse_options(Some("versionId=9007199254740991")).expect("2^53 - 1");
        assert_eq!(opts.version_id.map(VersionId::get), Some((1 << 53) - 1));

        let opts = parse_options(Some("versionTime=2026-01-02T03:04:05Z")).expect("versionTime");
        assert_eq!(opts.version_time, "2026-01-02T03:04:05Z".parse().ok());

        // The pair is rejected here, in either order, before the resolver
        // runs — with the detail the core's `Resolver::new` uses, so a caller
        // sees one message whichever check fires.
        for query in [
            "versionId=1&versionTime=2026-01-02T03:04:05Z",
            "versionTime=2026-01-02T03:04:05Z&versionId=1",
            "versionId=1&minConf=1&versionTime=2026-01-02T03:04:05Z",
        ] {
            assert_rejected(query, INVALID_OPTIONS, "versionId");
            assert_rejected(query, INVALID_OPTIONS, "versionTime");
            let err = parse_options(Some(query)).expect_err("rejected");
            assert_eq!(
                err.error().problem_details()["detail"],
                "versionId and versionTime are mutually exclusive; supply at most one",
                "{query}"
            );
        }

        let opts = parse_options(Some("&versionId=2&")).expect("empty pairs are skipped");
        assert_eq!(opts.version_id.map(VersionId::get), Some(2));

        // INVALID_OPTIONS, each naming the offending parameter.
        for (query, names) in [
            ("versionId=abc", "versionId"),
            ("versionId=0", "versionId"),
            ("versionId=-1", "versionId"),
            ("versionId=", "versionId"),
            ("versionId", "versionId"),
            ("minConf=0", "minConf"),
            ("minConf=six", "minConf"),
            // A sign is not a digit: the query form and the body form reject
            // the same strings.
            ("versionId=+1", "versionId"),
            ("versionId=%2B1", "versionId"),
            ("minConf=+1", "minConf"),
            ("minConf=%2B6", "minConf"),
            // Nor may the digits start with 0, and the number form of
            // `minConf` belongs to the body.
            ("versionId=007", "versionId"),
            ("minConf=06", "minConf"),
            ("minConf=6.0", "minConf"),
            ("versionId=18446744073709551616", "versionId"),
            // Past 2^53 - 1, the largest value either option allows.
            ("versionId=9007199254740992", "versionId"),
            ("minConf=9007199254740992", "minConf"),
            ("versionId= 1", "versionId"),
            ("versionTime=yesterday", "versionTime"),
            ("versionTime=2026-01-02", "versionTime"),
            // One form: no offset, `+00:00` included, no fraction, no
            // lowercase letters; and the time must exist.
            ("versionTime=2026-01-02T03:04:05%2B00:00", "versionTime"),
            ("versionTime=2026-01-02T03:04:05-07:00", "versionTime"),
            ("versionTime=2026-01-02T03:04:05.5Z", "versionTime"),
            ("versionTime=2026-01-02t03:04:05z", "versionTime"),
            ("versionTime=2026-01-02T23:59:60Z", "versionTime"),
            ("versionTime=2026-01-02T24:00:00Z", "versionTime"),
            ("versionTime=2026-02-29T00:00:00Z", "versionTime"),
            ("foo=1", "foo"),
            ("accept=application/did", "accept"),
            ("versionId=1&versionId=2", "versionId"),
            ("versionId=%zz", "versionId"),
            ("ver%zz=1", "ver%zz"),
            ("VersionId=1", "VersionId"),
            ("versionId=1&versionTime=2026-01-02T03:04:05Z", "versionId"),
        ] {
            assert_rejected(query, INVALID_OPTIONS, names);
        }

        // FEATURE_NOT_SUPPORTED for the registered-but-unimplemented pair:
        // `noCache` only when it asks for the bypass; `expandRelativeUrls`
        // for any value.
        for (query, names) in [
            ("noCache=true", "noCache"),
            ("expandRelativeUrls=true", "expandRelativeUrls"),
            ("expandRelativeUrls=false", "expandRelativeUrls"),
            ("expandRelativeUrls", "expandRelativeUrls"),
        ] {
            assert_rejected(query, FEATURE_NOT_SUPPORTED, names);
        }

        // A parameter name is echoed, but cut, as in the body form: the
        // unknown arm and the two percent-encoding failures. (The duplicate
        // arm can only name a known parameter here: pairs are interpreted in
        // order, so an unknown name is rejected at its first occurrence.)
        let long = "x".repeat(4096);
        let cut = format!("{}…", "x".repeat(64));
        for (query, expected) in [
            (
                format!("{long}=1"),
                format!("unknown resolution option `{cut}`"),
            ),
            (
                format!("{long}%zz=1"),
                format!("parameter `{cut}` is not valid percent-encoding"),
            ),
            (
                format!("{long}=%zz"),
                format!("the value of parameter `{cut}` is not valid percent-encoding"),
            ),
        ] {
            let err = parse_options(Some(&query)).expect_err("rejected");
            let details = err.error().problem_details();
            assert_eq!(details["detail"], expected, "{query:.80}");
            let body = serde_json::to_vec(&details).expect("serialises");
            assert!(
                body.len() < 256 && body.len() < query.len() / 10,
                "the error body ({} bytes) does not grow with the query ({} bytes)",
                body.len(),
                query.len()
            );
        }
    }

    #[test]
    fn shown_cuts_at_sixty_four_characters() {
        assert_eq!(shown(""), "");
        assert_eq!(shown("versionId"), "versionId");
        let exact = "a".repeat(64);
        assert_eq!(shown(&exact), exact);
        assert_eq!(shown(&"a".repeat(65)), format!("{exact}…"));
        assert_eq!(shown(&"a".repeat(1 << 20)), format!("{exact}…"));
        // Characters, not bytes: a two-byte character counts once and is never
        // split.
        let accented = "é".repeat(64);
        assert_eq!(shown(&accented), accented);
        assert_eq!(shown(&"é".repeat(65)), format!("{accented}…"));
    }

    #[test]
    fn shown_pointer_keeps_the_end() {
        assert_eq!(shown_pointer(""), "");
        assert_eq!(shown_pointer("/a"), "/a");
        let exact = format!("/{}", "a".repeat(63));
        assert_eq!(shown_pointer(&exact), exact);
        // The pointer of the long-pointer body row: 100 characters.
        let long = format!(
            "/sidecar/updates/0/proof/{}/{}/rep",
            "a".repeat(40),
            "b".repeat(30)
        );
        assert_eq!(long.chars().count(), 100);
        let cut = shown_pointer(&long);
        assert_eq!(cut.chars().count(), 65);
        assert!(cut.starts_with('…'), "{cut}");
        assert!(cut.ends_with("/rep"), "{cut}");
        assert_eq!(cut, format!("…{}", &long[36..]));
        // Characters, not bytes: a two-byte character counts once and is never
        // split.
        assert_eq!(
            shown_pointer(&"é".repeat(65)),
            format!("…{}", "é".repeat(64))
        );
        assert_eq!(shown_pointer(&"é".repeat(64)), "é".repeat(64));
    }

    /// `noCache` has three answers: `false` (the spec default) is accepted
    /// and sets nothing, `true` is the unsupported bypass, anything else is a
    /// malformed value — `INVALID_OPTIONS`, as for `versionId=abc`.
    #[test]
    fn no_cache_false_is_accepted_true_is_unsupported_and_anything_else_is_invalid() {
        assert_all_unset(&parse_options(Some("noCache=false")).expect("the default is accepted"));
        let opts = parse_options(Some("versionId=3&noCache=false&minConf=2"))
            .expect("noCache=false beside real options");
        assert_eq!(opts.version_id.map(VersionId::get), Some(3));
        assert_eq!(opts.min_conf.map(MinConf::get), Some(2));

        assert_rejected("noCache=true", FEATURE_NOT_SUPPORTED, "noCache");
        assert_rejected("versionId=3&noCache=true", FEATURE_NOT_SUPPORTED, "noCache");

        for query in [
            "noCache=1",
            "noCache=0",
            "noCache=",
            "noCache",
            "noCache=True",
            "noCache=FALSE",
            "noCache=yes",
            "noCache=false&noCache=false",
        ] {
            assert_rejected(query, INVALID_OPTIONS, "noCache");
        }
        // Duplicates are rejected as duplicates, not on the value.
        assert_rejected(
            "noCache=false&noCache=false",
            INVALID_OPTIONS,
            "more than once",
        );
    }

    /// A long value of any of the four options is refused with a detail that
    /// states the rule: the problem body neither contains the value nor grows
    /// with it, in the query and in the body. Nor does a body that is not JSON
    /// because of a long bare word.
    #[test]
    fn a_long_option_value_is_not_echoed() {
        let value = "MARKER-".repeat(5000 / 7 + 1);
        assert!(value.len() >= 5000);
        let mut refusals = Vec::new();
        for name in ["versionId", "versionTime", "minConf", "noCache"] {
            let query = format!("{name}={value}");
            let err = parse_options(Some(&query)).expect_err(name);
            refusals.push((format!("query {name}"), name, err));
            let body = format!(r#"{{"{name}": "{value}"}}"#);
            let err = parse_body_options(body.as_bytes()).expect_err(name);
            refusals.push((format!("body {name}"), name, err));
        }
        for body in [value.clone(), format!(r#"{{"versionId": {value}}}"#)] {
            let err = parse_body_options(body.as_bytes()).expect_err("not JSON");
            refusals.push(("bare word".to_string(), "not valid JSON", err));
        }
        for (label, names, err) in refusals {
            let details = err.error().problem_details();
            assert_eq!(details["type"], INVALID_OPTIONS, "{label}");
            let text = serde_json::to_string(&details).expect("serialises");
            assert!(text.contains(names), "{label}: {text}");
            assert!(!text.contains("MARKER-"), "{label}: {text:.200}");
            assert!(text.len() < 512, "{label}: {} bytes", text.len());
        }
    }

    #[test]
    fn options_error_variants_carry_their_problem() {
        let invalid = parse_options(Some("foo=1")).expect_err("rejected");
        assert!(matches!(invalid, OptionsError::Invalid(_)), "{invalid:?}");
        let unsupported = parse_options(Some("noCache=true")).expect_err("rejected");
        assert!(
            matches!(unsupported, OptionsError::Unsupported(_)),
            "{unsupported:?}"
        );
        // A malformed `noCache` value is a malformed option, not a feature.
        let malformed = parse_options(Some("noCache=1")).expect_err("rejected");
        assert!(
            matches!(malformed, OptionsError::Invalid(_)),
            "{malformed:?}"
        );
    }

    /// Every options error is the coded error the response reports, and the
    /// binding builds each one without a source: the wire detail is exactly
    /// the detail written here, so a parser's message (which can echo the
    /// client's value) never reaches the body. The two parses whose failure
    /// is dropped on purpose (sidecar data and the repeat walk) are among
    /// the rows. The depth refusal, whose one cause is the core's fixed
    /// `LimitBreach`, is pinned by `depth_refusal`.
    #[test]
    fn options_errors_are_coded_and_carry_no_source() {
        let query_rows = [
            ("foo=1", ErrorCode::InvalidOptions),
            ("versionId=abc", ErrorCode::InvalidOptions),
            ("noCache=true", ErrorCode::FeatureNotSupported),
            ("expandRelativeUrls=true", ErrorCode::FeatureNotSupported),
        ];
        let errors = query_rows.iter().map(|(query, code)| {
            (
                *query,
                *code,
                parse_options(Some(query)).expect_err("rejected"),
            )
        });
        let body_rows = [
            (r#"{"noCache": true}"#, ErrorCode::FeatureNotSupported),
            (
                r#"{"sidecar": {"updates": "secret-value"}}"#,
                ErrorCode::InvalidOptions,
            ),
            (r#"{"sidecar": []}"#, ErrorCode::InvalidOptions),
            (
                r#"{"minConf": {"a": 1, "a": 2}}"#,
                ErrorCode::InvalidOptions,
            ),
            (
                r#"{"sidecar": {"genesisDocument": {"id": "a", "id": "b"}}}"#,
                ErrorCode::InvalidOptions,
            ),
        ];
        let errors = errors.chain(body_rows.iter().map(|(body, code)| {
            (
                *body,
                *code,
                parse_body_options(body.as_bytes()).expect_err("rejected"),
            )
        }));
        for (input, code, err) in errors {
            let coded = err.error();
            assert_eq!(coded.code(), code, "{input}: {err:?}");
            assert!(
                std::error::Error::source(coded).is_none(),
                "{input}: a binding-built error has no source: {err:?}"
            );
            assert_eq!(
                coded.problem_details()["detail"],
                coded.detail(),
                "{input}: the wire detail is the own detail alone"
            );
            assert!(!coded.detail().contains("secret-value"), "{input}: {err:?}");
        }
        let err = parse_body_options(br#"{"sidecar": {"updates": "secret-value"}}"#)
            .expect_err("rejected");
        assert_eq!(
            err.error().detail(),
            "sidecar does not parse as sidecar data"
        );
    }

    fn body(body: &str) -> BodyOptions {
        parse_body_options(body.as_bytes()).unwrap_or_else(|e| panic!("`{body}`: {e:?}"))
    }

    #[test]
    fn parse_body_options_rows() {
        for empty in ["", "   \n", "{}"] {
            let parsed = body(empty);
            assert_all_unset(&parsed.opts);
            assert_eq!(parsed.sidecar_updates, None, "{empty:?}");
        }

        // Accepted: `versionId` as a string, `minConf` as a string or a JSON
        // number with an integer value.
        for (text, version) in [(r#"{"versionId": "1"}"#, 1), (r#"{"versionId": "2"}"#, 2)] {
            let version_id = body(text).opts.version_id;
            assert_eq!(version_id.map(VersionId::get), Some(version), "{text}");
        }
        for (text, confirmations) in [
            (r#"{"minConf": 2}"#, 2),
            (r#"{"minConf": 6}"#, 6),
            (r#"{"minConf": 6.0}"#, 6),
            (r#"{"minConf": "6"}"#, 6),
        ] {
            let min_conf = body(text).opts.min_conf;
            assert_eq!(min_conf.map(MinConf::get), Some(confirmations), "{text}");
        }
        for above_u32 in [r#"{"minConf": 4294967296}"#, r#"{"minConf": "4294967296"}"#] {
            assert_eq!(
                body(above_u32).opts.min_conf.map(MinConf::get),
                Some(1 << 32),
                "{above_u32}"
            );
        }
        assert_eq!(
            body(r#"{"versionTime": "2026-01-02T03:04:05Z"}"#)
                .opts
                .version_time
                .map(VersionTime::unix_seconds),
            Some(1_767_323_045)
        );
        let parsed = body(r#"{"noCache": false, "versionId": "1"}"#);
        assert_eq!(parsed.opts.version_id.map(VersionId::get), Some(1));
        assert_eq!(parsed.sidecar_updates, None);

        // A sidecar with no updates is a sidecar: `Some(0)`, not `None`.
        for empty_sidecar in [r#"{"sidecar": {}}"#, r#"{"sidecar": {"updates": []}}"#] {
            let parsed = body(empty_sidecar);
            assert!(parsed.opts.sidecar_data.is_some(), "{empty_sidecar}");
            assert_eq!(parsed.sidecar_updates, Some(0), "{empty_sidecar}");
        }
        // A member repeated inside `sidecar` is refused, as at the top level:
        // the parsed value would keep only the last occurrence, so the
        // sidecar text would mean something other than what the resolver
        // verified (RFC 8785 §3.1). The detail names the pointer.
        assert_body_rejected(
            r#"{"sidecar": {"updates": [], "updates": []}}"#,
            INVALID_OPTIONS,
            "member `/sidecar/updates` is given more than once",
        );
        // Under an update, too, although a malformed update alone does not
        // refuse the sidecar.
        assert_body_rejected(
            r#"{"sidecar": {"updates": [{"patch": [], "patch": []}]}}"#,
            INVALID_OPTIONS,
            "member `/sidecar/updates/0/patch` is given more than once",
        );
        // Inside an option's value.
        assert_body_rejected(
            r#"{"versionId": {"a": 1, "a": 2}}"#,
            INVALID_OPTIONS,
            "member `/versionId/a` is given more than once",
        );
        // An array is not sidecar data, so it does not parse.
        assert_body_rejected(
            r#"{"sidecar": []}"#,
            INVALID_OPTIONS,
            "sidecar does not parse",
        );
        // Under the genesis document the repeat leaves its hash unable to
        // vouch for it, so it is refused as a hash mismatch is (did-btcr2
        // resolve.md:86), `INVALID_OPTIONS` too, with a detail naming the
        // genesis document.
        let genesis = r#"{"sidecar": {"genesisDocument": {"id": "a", "id": "b"}}}"#;
        let err = parse_body_options(genesis.as_bytes()).expect_err("rejected");
        assert!(
            matches!(
                &err,
                OptionsError::Invalid(e) if e.code() == ErrorCode::InvalidOptions
            ),
            "{err:?}"
        );
        let details = err.error().problem_details();
        assert_eq!(details["type"], ErrorCode::InvalidOptions.type_uri());
        assert_eq!(
            details["detail"],
            "the sidecar genesis document is not I-JSON: the member name at \
             `/sidecar/genesisDocument/id` is given more than once"
        );
        // The detail names where the repeat sits, never its value.
        for payload in [
            r#"{"sidecar": {"genesisDocument": {"id": "secret-value", "id": "b"}}}"#,
            r#"{"sidecar": {"updates": [{"proof": "secret-value", "proof": 1}]}}"#,
            r#"{"minConf": {"a": "secret-value", "a": 2}}"#,
        ] {
            let err = parse_body_options(payload.as_bytes()).expect_err("rejected");
            let text = serde_json::to_string(&err.error().problem_details()).expect("serialises");
            assert!(!text.contains("secret-value"), "{payload}: {text}");
            assert!(text.contains("more than once"), "{payload}: {text}");
        }
        // A long pointer is cut from the front, so the repeated name, its last
        // segment, survives.
        let long_pointer = format!(
            r#"{{"sidecar": {{"updates": [{{"proof": {{"{}": {{"{}": {{"rep": 1, "rep": 2}}}}}}}}]}}}}"#,
            "a".repeat(40),
            "b".repeat(30)
        );
        let err = parse_body_options(long_pointer.as_bytes()).expect_err("rejected");
        let details = err.error().problem_details();
        assert_eq!(details["type"], INVALID_OPTIONS);
        let detail = details["detail"].as_str().expect("detail is a string");
        assert!(detail.contains('…'), "{detail}");
        assert!(detail.contains("/rep` is given more than once"), "{detail}");
        assert!(!detail.contains("/sidecar/updates"), "{detail}");

        // A real sidecar: the update count is read from the fixture, never
        // hardcoded, so a re-capture of the file does not break the test.
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../fixtures/chain/minted/clean-rotating-beacons.json"
        ))
        .expect("the minted fixture is JSON");
        let updates = fixture["sidecar"]["updates"]
            .as_array()
            .expect("the fixture's sidecar has updates")
            .len();
        assert!(updates >= 3, "the clean scenario carries several updates");
        let wrapped =
            serde_json::to_vec(&json!({"sidecar": fixture["sidecar"]})).expect("serialises");
        let parsed = parse_body_options(&wrapped).expect("the fixture's sidecar parses");
        assert!(parsed.opts.sidecar_data.is_some());
        assert_eq!(parsed.sidecar_updates, Some(updates));
        let mut rest = parsed.opts;
        rest.sidecar_data = None;
        assert_all_unset(&rest);

        // INVALID_OPTIONS, each naming the offending member (or the shape).
        for (body, names) in [
            ("[]", "JSON object"),
            ("\"x\"", "JSON object"),
            ("42", "JSON object"),
            ("null", "JSON object"),
            ("{", "valid JSON"),
            ("[1, 2", "valid JSON"),
            // A repeated member is rejected as a duplicate, before the value
            // is looked at.
            ("{\"versionId\": \"1\", \"versionId\": \"2\"}", "versionId"),
            (
                "{\"versionId\": \"1\", \"versionId\": \"2\"}",
                "more than once",
            ),
            (
                "{\"versionId\": \"abc\", \"versionId\": \"1\"}",
                "more than once",
            ),
            ("{\"sidecar\": {}, \"sidecar\": {}}", "sidecar"),
            ("{\"sidecar\": {}, \"sidecar\": {}}", "more than once"),
            ("{\"foo\": 1, \"foo\": 2}", "more than once"),
            // A `versionId` is a string: a number is refused, whatever it is.
            ("{\"versionId\": 0}", "versionId"),
            ("{\"versionId\": 1}", "versionId"),
            ("{\"versionId\": -1}", "versionId"),
            ("{\"versionId\": 1.5}", "versionId"),
            ("{\"versionId\": \"0\"}", "versionId"),
            ("{\"versionId\": \"-1\"}", "versionId"),
            ("{\"versionId\": \"1.5\"}", "versionId"),
            ("{\"versionId\": \"abc\"}", "versionId"),
            ("{\"versionId\": \"\"}", "versionId"),
            ("{\"versionId\": \" 2\"}", "versionId"),
            ("{\"versionId\": \"+2\"}", "versionId"),
            ("{\"versionId\": \"99999999999999999999\"}", "versionId"),
            ("{\"versionId\": true}", "versionId"),
            ("{\"versionId\": null}", "versionId"),
            ("{\"minConf\": 0}", "minConf"),
            ("{\"minConf\": \"0\"}", "minConf"),
            ("{\"minConf\": \"x\"}", "minConf"),
            ("{\"versionId\": \"007\"}", "versionId"),
            ("{\"minConf\": \"06\"}", "minConf"),
            ("{\"minConf\": \"6.0\"}", "minConf"),
            ("{\"minConf\": 6.5}", "minConf"),
            ("{\"minConf\": null}", "minConf"),
            ("{\"minConf\": true}", "minConf"),
            ("{\"versionId\": \"9007199254740992\"}", "versionId"),
            ("{\"minConf\": 9007199254740992}", "minConf"),
            ("{\"minConf\": \"9007199254740992\"}", "minConf"),
            ("{\"versionTime\": \"yesterday\"}", "versionTime"),
            ("{\"versionTime\": 5}", "versionTime"),
            ("{\"versionTime\": null}", "versionTime"),
            (
                "{\"versionTime\": \"2026-01-02T03:04:05+00:00\"}",
                "versionTime",
            ),
            (
                "{\"versionTime\": \"2026-01-02T03:04:05-07:00\"}",
                "versionTime",
            ),
            (
                "{\"versionTime\": \"2026-01-02T03:04:05.5Z\"}",
                "versionTime",
            ),
            ("{\"versionTime\": \"2026-01-02t03:04:05z\"}", "versionTime"),
            ("{\"versionTime\": \"2026-01-02T23:59:60Z\"}", "versionTime"),
            ("{\"versionTime\": \"2026-01-02T24:00:00Z\"}", "versionTime"),
            ("{\"versionTime\": \"2026-02-29T00:00:00Z\"}", "versionTime"),
            ("{\"noCache\": \"true\"}", "noCache"),
            ("{\"noCache\": 1}", "noCache"),
            ("{\"accept\": \"application/did\"}", "accept"),
            ("{\"foo\": 1}", "foo"),
            ("{\"VersionId\": 1}", "VersionId"),
            ("{\"sidecar\": 7}", "sidecar"),
            ("{\"sidecar\": \"x\"}", "sidecar"),
            // Sidecar data is an object; an array is not read positionally.
            ("{\"sidecar\": []}", "sidecar"),
            ("{\"sidecar\": [null, []]}", "sidecar"),
            ("{\"sidecar\": {\"updates\": 3}}", "sidecar"),
            ("{\"sidecar\": null}", "sidecar does not parse"),
            (
                "{\"versionId\": \"1\", \"versionTime\": \"2026-01-02T03:04:05Z\"}",
                "versionId",
            ),
        ] {
            assert_body_rejected(body, INVALID_OPTIONS, names);
        }

        // A member the specification does not define is not read, so a
        // mistyped `update` is a sidecar without updates.
        for text in [
            r#"{"sidecar": {"update": []}}"#,
            r#"{"sidecar": {"Updates": [1]}}"#,
            r#"{"sidecar": {"@context": "https://btcr2.dev/context/v1"}}"#,
            r#"{"sidecar": {"updates": [], "extra": {"a": null}}}"#,
        ] {
            let parsed = body(text);
            assert!(parsed.opts.sidecar_data.is_some(), "{text}");
            assert_eq!(parsed.sidecar_updates, Some(0), "{text}");
        }

        // An entry of `updates` that is not an update does not refuse the
        // sidecar: it matters only once a signal announces it.
        for text in [
            r#"{"sidecar": {"updates": [{"not": "an update"}]}}"#,
            r#"{"sidecar": {"updates": [1]}}"#,
            r#"{"sidecar": {"updates": [null]}}"#,
        ] {
            let parsed = body(text);
            assert!(parsed.opts.sidecar_data.is_some(), "{text}");
            assert_eq!(parsed.sidecar_updates, Some(1), "{text}");
        }

        // A `null` member is refused whatever its name, and the fixed detail
        // does not name it, however long the name is.
        let long_name = "x".repeat(200_000);
        for name in [
            "genesisDocument",
            "updates",
            "casUpdates",
            "smtProofs",
            "update",
            "@context",
            long_name.as_str(),
        ] {
            let payload = format!(r#"{{"sidecar": {{"{name}": null}}}}"#);
            let err = parse_body_options(payload.as_bytes()).expect_err("rejected");
            assert!(matches!(err, OptionsError::Invalid(_)), "{name:.20}");
            let details = err.error().problem_details();
            assert_eq!(details["type"], INVALID_OPTIONS, "{name:.20}");
            assert_eq!(
                details["detail"], "sidecar does not parse as sidecar data",
                "{name:.20}"
            );
        }

        // The pair's detail is the core's, byte for byte.
        let err =
            parse_body_options(br#"{"versionId": "1", "versionTime": "2026-01-02T03:04:05Z"}"#)
                .expect_err("rejected");
        assert_eq!(
            err.error().problem_details()["detail"],
            "versionId and versionTime are mutually exclusive; supply at most one"
        );
        // The value is not echoed: the body form's detail names the member,
        // never the client's value — for a scalar, and for a sidecar whose
        // serde error would render the offending value.
        let err = parse_body_options(br#"{"versionId": "abc"}"#).expect_err("rejected");
        assert_eq!(
            err.error().problem_details()["detail"],
            "versionId must be a string of ASCII digits that does not start with 0"
        );
        let marker = "MARKER-".repeat(64);
        let err =
            parse_body_options(format!(r#"{{"sidecar": {{"updates": "{marker}"}}}}"#).as_bytes())
                .expect_err("rejected");
        assert_eq!(
            err.error().problem_details()["detail"],
            "sidecar does not parse as sidecar data"
        );
        // A member name is echoed, but cut: the detail of a body whose only
        // content is a long name is a fraction of the body, in every arm that
        // names a member — unknown option, duplicate.
        let long = "x".repeat(200_000);
        let cut = format!("{}…", "x".repeat(64));
        for (payload, expected) in [
            (
                format!(r#"{{"{long}": 1}}"#),
                format!("unknown resolution option `{cut}`"),
            ),
            (
                format!(r#"{{"{long}": 1, "{long}": 2}}"#),
                format!("member `{cut}` is given more than once"),
            ),
        ] {
            let err = parse_body_options(payload.as_bytes()).expect_err("rejected");
            let details = err.error().problem_details();
            assert_eq!(details["detail"], expected);
            let body = serde_json::to_vec(&details).expect("serialises");
            assert!(
                body.len() < 256 && body.len() < payload.len() / 100,
                "the error body ({} bytes) does not grow with the request ({} bytes)",
                body.len(),
                payload.len()
            );
        }
        // A name of exactly the cut is shown whole; the cut is in characters.
        let exact = "y".repeat(64);
        let err =
            parse_body_options(format!(r#"{{"{exact}": 1}}"#).as_bytes()).expect_err("rejected");
        assert_eq!(
            err.error().problem_details()["detail"],
            format!("unknown resolution option `{exact}`")
        );
        let accented = "é".repeat(65);
        let err =
            parse_body_options(format!(r#"{{"{accented}": 1}}"#).as_bytes()).expect_err("rejected");
        assert_eq!(
            err.error().problem_details()["detail"],
            format!("unknown resolution option `{}…`", "é".repeat(64))
        );

        // FEATURE_NOT_SUPPORTED for the registered-but-unimplemented pair.
        for (body, names) in [
            ("{\"noCache\": true}", "noCache"),
            ("{\"expandRelativeUrls\": true}", "expandRelativeUrls"),
            ("{\"expandRelativeUrls\": false}", "expandRelativeUrls"),
            ("{\"expandRelativeUrls\": null}", "expandRelativeUrls"),
        ] {
            assert_body_rejected(body, FEATURE_NOT_SUPPORTED, names);
        }

        // The duplicate detail is the bare sentence: the check runs outside
        // serde's error channel, so no ` at line N column M` suffix.
        let err = parse_body_options(br#"{"minConf": 1, "minConf": 1}"#).expect_err("rejected");
        assert_eq!(
            err.error().problem_details()["detail"],
            "member `minConf` is given more than once"
        );

        let invalid = parse_body_options(b"{\"foo\":1}").expect_err("rejected");
        assert!(matches!(invalid, OptionsError::Invalid(_)), "{invalid:?}");
        let unsupported = parse_body_options(b"{\"noCache\": true}").expect_err("rejected");
        assert!(
            matches!(unsupported, OptionsError::Unsupported(_)),
            "{unsupported:?}"
        );
    }

    /// A body carrying a repeat under `sidecar.genesisDocument`, with `top`
    /// beside `sidecar` and `in_sidecar` beside the genesis document, in both
    /// member orders: first as given, then with every member order reversed.
    fn with_genesis_repeat(top: Option<&str>, in_sidecar: Option<&str>) -> [String; 2] {
        const GENESIS_REPEAT: &str = r#""genesisDocument": {"id": "x", "id": "y"}"#;
        let object = |members: Vec<&str>| format!("{{{}}}", members.join(", "));
        let forward = format!(
            r#""sidecar": {}"#,
            object(in_sidecar.into_iter().chain([GENESIS_REPEAT]).collect())
        );
        let reverse = format!(
            r#""sidecar": {}"#,
            object([GENESIS_REPEAT].into_iter().chain(in_sidecar).collect())
        );
        [
            object(top.into_iter().chain([forward.as_str()]).collect()),
            object([reverse.as_str()].into_iter().chain(top).collect()),
        ]
    }

    /// Every fault of the request wins over a repeat under
    /// `sidecar.genesisDocument`, in either member order: a repeat elsewhere,
    /// a malformed option, an unknown option, a `null` sidecar member, a
    /// sidecar that does not parse, the `versionId`/`versionTime` pair and a
    /// declined option. With nothing else wrong the genesis repeat is reported,
    /// as `INVALID_OPTIONS` with its own detail, in either order.
    #[test]
    fn a_request_fault_wins_over_a_genesis_repeat_whatever_the_member_order() {
        for (top, in_sidecar, type_uri, names) in [
            (
                None,
                Some(r#""updates": [{"a": 1, "a": 2}]"#),
                INVALID_OPTIONS,
                "member `/sidecar/updates/0/a` is given more than once",
            ),
            (
                Some(r#""minConf": {"a": 1, "a": 2}"#),
                None,
                INVALID_OPTIONS,
                "member `/minConf/a` is given more than once",
            ),
            (
                Some(r#""versionId": "0""#),
                None,
                INVALID_OPTIONS,
                "versionId must be a string of ASCII digits that does not start with 0",
            ),
            (
                Some(r#""versionld": 2"#),
                None,
                INVALID_OPTIONS,
                "unknown resolution option `versionld`",
            ),
            (
                None,
                Some(r#""update": null"#),
                INVALID_OPTIONS,
                "sidecar does not parse",
            ),
            (
                None,
                Some(r#""updates": 5"#),
                INVALID_OPTIONS,
                "sidecar does not parse",
            ),
            (
                Some(r#""versionId": "1", "versionTime": "2026-01-01T00:00:00Z""#),
                None,
                INVALID_OPTIONS,
                "mutually exclusive",
            ),
            (
                Some(r#""noCache": true"#),
                None,
                FEATURE_NOT_SUPPORTED,
                "noCache=true",
            ),
        ] {
            for body in with_genesis_repeat(top, in_sidecar) {
                assert_body_rejected(&body, type_uri, names);
            }
        }

        for (top, in_sidecar) in [
            (None, None),
            (Some(r#""versionId": "2""#), Some(r#""updates": []"#)),
        ] {
            for body in with_genesis_repeat(top, in_sidecar) {
                let err = parse_body_options(body.as_bytes()).expect_err(&body);
                assert!(
                    matches!(
                        &err,
                        OptionsError::Invalid(e) if e.code() == ErrorCode::InvalidOptions
                    ),
                    "{body}: {err:?}"
                );
                assert_body_rejected(
                    &body,
                    INVALID_OPTIONS,
                    "the sidecar genesis document is not I-JSON: the member name at \
                     `/sidecar/genesisDocument/id`",
                );
            }
        }
    }

    /// A document `depth` levels deep, as text: an object whose one member
    /// (named by a marker no refusal may echo) opens `depth - 1` arrays, the
    /// innermost holding the marker again. Built as text, never as a
    /// `Value`, so depths past serde_json's limit can be written.
    fn deep_document(depth: usize) -> String {
        assert!(depth >= 2, "the object and at least one array");
        format!(
            r#"{{"secret-marker":{}"secret-marker"{}}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        )
    }

    /// The body's refusal, with its code, its depth cause and a detail that
    /// echoes none of the body.
    fn depth_refusal(body: &str) -> OptionsError {
        let err = parse_body_options(body.as_bytes()).expect_err("a body past the bound");
        let coded = err.error();
        let cause = std::error::Error::source(coded)
            .and_then(|s| s.downcast_ref::<did_btcr2::limits::LimitBreach>())
            .unwrap_or_else(|| panic!("the cause is the depth breach: {err:?}"));
        assert_eq!(
            *cause,
            did_btcr2::limits::LimitBreach::Depth {
                limit: did_btcr2::limits::MAX_DOCUMENT_DEPTH
            },
            "{err:?}"
        );
        let wire = coded.problem_details()["detail"]
            .as_str()
            .expect("detail is a string")
            .to_string();
        assert!(wire.contains("deeper than 64"), "{wire}");
        assert!(!wire.contains("secret-marker"), "{wire}");
        err
    }

    /// The refusal of a sidecar genesis document nested past the bound.
    const GENESIS_TOO_DEEP: &str =
        "the sidecar genesis document nests past the document depth bound";

    /// The refusal of a sidecar whose first update nests past the bound.
    const FIRST_UPDATE_TOO_DEEP: &str =
        "updates entry 0: the update nests past the document depth bound";

    /// Past the bound the body is refused as `INVALID_OPTIONS` with the detail
    /// of where the breach sits, at every depth: a genesis document (first
    /// breaching at document depth 69, two levels below the body), an update
    /// (first breaching at 65, six levels below), or the body anywhere else.
    /// Just inside the envelope the scan passes and the parse goes on.
    #[test]
    fn a_body_past_the_depth_bound_is_refused_where_the_breach_sits() {
        for depth in [69, 126, 127, 128, 10_000] {
            let sidecar = format!(r#"{{"genesisDocument":{}}}"#, deep_document(depth));
            let body = format!(r#"{{"sidecar":{sidecar}}}"#);
            let err = depth_refusal(&body);
            assert!(
                matches!(&err, OptionsError::Invalid(e)
                    if e.code() == ErrorCode::InvalidOptions && e.detail() == GENESIS_TOO_DEEP),
                "genesis at {depth}: {err:?}"
            );
            // The code and detail the core gives the same sidecar read on its
            // own.
            let core = did_btcr2::document::SidecarData::from_json_slice(sidecar.as_bytes())
                .expect_err("the core refuses the sidecar");
            assert_eq!(err.error().code(), core.code(), "genesis at {depth}");
            assert_eq!(err.error().detail(), core.detail(), "genesis at {depth}");
        }
        for depth in [65, 127, 128, 10_000] {
            let body = format!(
                r#"{{"sidecar":{{"updates":[{{"patch":[{{"op":"replace","path":"","value":{}}}]}}]}}}}"#,
                deep_document(depth)
            );
            let err = depth_refusal(&body);
            assert!(
                matches!(&err, OptionsError::Invalid(e)
                    if e.code() == ErrorCode::InvalidOptions && e.detail() == FIRST_UPDATE_TOO_DEEP),
                "update at {depth}: {err:?}"
            );
        }
        for (label, body) in [
            (
                "versionId",
                format!(r#"{{"versionId":{}}}"#, deep_document(200)),
            ),
            (
                "casUpdates",
                format!(r#"{{"sidecar":{{"casUpdates":{}}}}}"#, deep_document(200)),
            ),
            (
                "unknown option",
                format!(r#"{{"foo":{}}}"#, deep_document(200)),
            ),
            ("root array", format!("[{}]", deep_document(200))),
        ] {
            let err = depth_refusal(&body);
            assert!(
                matches!(&err, OptionsError::Invalid(e)
                    if e.code() == ErrorCode::InvalidOptions
                        && e.detail() == "the request body nests past the document depth bound"),
                "{label}: {err:?}"
            );
        }
        // Genesis depth 68 sits exactly at the body's bound: the scan passes
        // it, the body parses, and the core judges the document later.
        let body = format!(
            r#"{{"sidecar":{{"genesisDocument":{}}}}}"#,
            deep_document(68)
        );
        let parsed = parse_body_options(body.as_bytes()).expect("inside the envelope");
        assert!(parsed.opts.sidecar_data.is_some());
    }

    /// An update replacing the root with a document at exactly the bound (64)
    /// passes the body scan and parses, although it is not an update.
    #[test]
    fn a_sidecar_update_at_the_document_bound_passes_the_body_scan() {
        let body = format!(
            r#"{{"sidecar":{{"updates":[{{"patch":[{{"op":"replace","path":"","value":{}}}]}}]}}}}"#,
            deep_document(64)
        );
        let parsed = parse_body_options(body.as_bytes()).expect("inside the envelope");
        assert_eq!(parsed.sidecar_updates, Some(1));
    }

    /// The depth breach wins over every other fault of the body, in either
    /// member order: a bad `versionId`, a repeated member, an unknown option.
    /// Text past serde_json's limit cannot be parsed to find the others, so
    /// the rule is the same at every depth.
    #[test]
    fn a_depth_breach_wins_over_a_request_fault_whatever_the_member_order() {
        let genesis = format!(r#""sidecar":{{"genesisDocument":{}}}"#, deep_document(80));
        for body in [
            format!(r#"{{"versionId":"x",{genesis}}}"#),
            format!(r#"{{{genesis},"versionId":"x"}}"#),
            format!(r#"{{"versionId":"0",{genesis}}}"#),
            format!(r#"{{{genesis},"sidecar":{{}}}}"#),
            format!(r#"{{"versionld":2,{genesis}}}"#),
        ] {
            let err = depth_refusal(&body);
            assert!(
                matches!(&err, OptionsError::Invalid(e)
                    if e.code() == ErrorCode::InvalidOptions && e.detail() == GENESIS_TOO_DEEP),
                "{err:?}"
            );
        }
        let update = format!(r#""sidecar":{{"updates":[{}]}}"#, deep_document(100));
        for body in [
            format!(r#"{{"foo":1,{update}}}"#),
            format!(r#"{{{update},"foo":1}}"#),
            format!(r#"{{"minConf":{{"a":1,"a":2}},{update}}}"#),
        ] {
            let err = depth_refusal(&body);
            assert!(
                matches!(&err, OptionsError::Invalid(e)
                    if e.code() == ErrorCode::InvalidOptions && e.detail() == FIRST_UPDATE_TOO_DEEP),
                "{err:?}"
            );
        }
    }

    /// A body whose sidecar nests an update past the bound is refused with
    /// the detail the core gives the same sidecar read on its own, so the
    /// entry that nests too deep is named the same way; and with the core's
    /// detail naming no entry when the scan cannot tell which one it is.
    #[test]
    fn a_body_depth_refusal_names_the_update_entry_as_the_core_does() {
        let deep = deep_document(100);
        for (sidecar, index) in [
            (format!(r#"{{"updates":[{{}},{{}},{deep}]}}"#), Some(2)),
            (format!(r#"{{"updates":["a,b",{deep}]}}"#), Some(1)),
            (format!(r#"{{"updates":{{"\ud800":[{deep}]}}}}"#), None),
        ] {
            let body = format!(r#"{{"sidecar":{sidecar}}}"#);
            let err = depth_refusal(&body);
            let OptionsError::Invalid(e) = &err else {
                panic!("{sidecar}: {err:?}");
            };
            let core = did_btcr2::document::SidecarData::from_json_slice(sidecar.as_bytes())
                .expect_err("the core refuses the sidecar");
            assert_eq!(e.detail(), core.detail(), "{sidecar}");
            assert_eq!(e.code(), core.code(), "{sidecar}");
            let expected = match index {
                Some(index) => {
                    format!("updates entry {index}: the update nests past the document depth bound")
                }
                None => "a sidecar update nests past the document depth bound".to_string(),
            };
            assert_eq!(e.detail(), expected, "{sidecar}");
        }
    }
}
