//! Binding-originated errors, the error-type -> HTTP-status table, and the
//! RFC 9457 resolution-result envelope. The status is a function of the
//! emitted `type` URI only: the binding never inspects a core error variant,
//! so a change to the core's vocabulary needs no change here.

use did_btcr2::error::{ErrorCode, ProblemDetails};
use onlyerror::Error;
use serde_json::{Value, json};

use crate::Response;

/// Errors the binding itself raises (the core raises `INVALID_DID`,
/// `INVALID_OPTIONS`, `METHOD_NOT_SUPPORTED`, `NOT_FOUND` and its own
/// method-specific set). Fixed title per type; the occurrence goes in the detail.
#[derive(Debug, Error)]
pub enum Problem {
    /// `FEATURE_NOT_SUPPORTED`: DID URL dereferencing, an unimplemented
    /// registered option, or a network with no configured endpoint.
    #[error("A requested feature is not supported by this resolver: {0}")]
    FeatureNotSupported(String),
    /// `REPRESENTATION_NOT_SUPPORTED`: no `Accept` entry names a supported media type.
    #[error("The requested DID document representation is not supported: {0}")]
    RepresentationNotSupported(String),
    /// `INTERNAL_ERROR`: a backend or resolver failure; the detail is a
    /// category only — never a URL, a response body or an error chain.
    #[error("An internal error occurred during DID Resolution: {0}")]
    InternalError(String),
}

impl Problem {
    /// Fixed, per-type title (RFC 9457 `title`).
    pub fn title(&self) -> &'static str {
        match self {
            Self::FeatureNotSupported(_) => "A requested feature is not supported by this resolver",
            Self::RepresentationNotSupported(_) => {
                "The requested DID document representation is not supported"
            }
            Self::InternalError(_) => "An internal error occurred during DID Resolution",
        }
    }

    /// The W3C error identifier URI (RFC 9457 `type`).
    pub fn type_uri(&self) -> &'static str {
        match self {
            Self::FeatureNotSupported(_) => "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED",
            Self::RepresentationNotSupported(_) => {
                "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED"
            }
            Self::InternalError(_) => "https://www.w3.org/ns/did#INTERNAL_ERROR",
        }
    }
}

impl ProblemDetails for Problem {
    fn details(&self) -> Option<Value> {
        let detail = match self {
            Self::FeatureNotSupported(d)
            | Self::RepresentationNotSupported(d)
            | Self::InternalError(d) => d.clone(),
        };
        Some(json!({ "type": self.type_uri(), "title": self.title(), "detail": detail }))
    }
}

/// The `Content-Type` of every resolution-result body: full results, every
/// error, and the 410. A bare document is served as `application/did` instead.
pub const RESOLUTION_RESULT: &str = "application/did-resolution";

/// HTTP status for an error `type` URI. A DID Resolution error type gets the
/// status of the table in DID Resolution §HTTP(S) Binding. A did:btcr2 error
/// type gets the status of the DID Resolution error it refines, which a
/// resolver SHOULD send in the HTTP(S) binding (errors.md:12, did-btcr2#381):
/// `MISSING_UPDATE_DATA` refines `NOT_FOUND` (404, errors.md:37) and
/// `INVALID_SIGNAL_DATA` refines `INVALID_OPTIONS` (400, errors.md:25);
/// `INVALID_DID_UPDATE` and `LATE_PUBLISHING` refine `INVALID_DID_DOCUMENT`
/// (errors.md:19, :31), which the table does not list, so they answer 500. A
/// type that neither the table nor a refinement covers gets a status the
/// implementation chooses (w3c/did-resolution#358): this binding answers 503
/// for `https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED` — a limit of
/// this service (the beacon cap or the per-resolution request budget), not a
/// fault of the DID — and 500 for every other one. The URI is kept verbatim
/// in the body either way.
pub fn status_for(type_uri: &str) -> u16 {
    match type_uri {
        "https://www.w3.org/ns/did#INVALID_DID"
        | "https://www.w3.org/ns/did#INVALID_DID_URL"
        | "https://www.w3.org/ns/did#INVALID_OPTIONS" => 400,
        "https://www.w3.org/ns/did#NOT_FOUND" => 404,
        "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED" => 406,
        "https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED"
        | "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED" => 501,
        "https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED" => 503,
        // A did:btcr2 error gets the status of the DID Resolution error it
        // refines (errors.md:12).
        "https://btcr2.dev/context/v1#MISSING_UPDATE_DATA" => 404, // refines NOT_FOUND
        "https://btcr2.dev/context/v1#INVALID_SIGNAL_DATA" => 400, // refines INVALID_OPTIONS
        _ => 500,
    }
}

/// The resolution result for a failed resolution: `didDocument` is JSON
/// `null` and present (the suite asserts the key), `didDocumentMetadata` is `{}`.
pub fn error_body(details: &Value) -> Value {
    json!({
        "didResolutionMetadata": { "error": details },
        "didDocument": Value::Null,
        "didDocumentMetadata": {},
    })
}

/// Build the complete error response from an RFC 9457 object: status from
/// its `type`, `Content-Type: application/did-resolution`, the envelope as
/// the body, and the operator-only diagnostic (stderr, never the wire).
pub fn problem_response(details: Value, diagnostic: Option<String>) -> Response {
    let status = status_for(details["type"].as_str().unwrap_or(""));
    Response {
        status,
        headers: vec![("Content-Type", RESOLUTION_RESULT.to_string())],
        body: serde_json::to_vec(&error_body(&details)).expect("a JSON value serialises"),
        diagnostic,
    }
}

/// The RFC 9457 object for an `INTERNAL_ERROR` whose detail is `category`.
pub(crate) fn internal(category: &str) -> Value {
    Problem::InternalError(category.to_string())
        .details()
        .expect("InternalError carries details")
}

/// Map a facade error to its RFC 9457 object and, for a 500 or a 503, the
/// full operator-facing chain (for a 503 it names the limit that was hit).
/// Spec-shaped core errors already carry problem details and pick their own
/// status through [`status_for`] (a `NotFound` raised at genesis retrieval
/// arrives wrapped in `Core`, one raised while stepping the resolver as the
/// core's `Btcr2Error`, and both delegate to it). A core `INTERNAL_ERROR`,
/// such as a driver precondition the resolver refused, answers with the
/// fixed category instead of its own detail, which names the driver's
/// internals; that detail stays in the diagnostic. Everything else is
/// categorised without leaking what the backend said.
pub fn map_client_error(err: did_btcr2_client::Error) -> (Value, Option<String>) {
    use did_btcr2_client::{Error, TransportError};
    use error_iter::ErrorIter as _;

    let chain = {
        let mut s = err.to_string();
        for source in err.sources().skip(1) {
            s.push_str("\n  Caused by: ");
            s.push_str(&source.to_string());
        }
        s
    };
    // The core's errors (and an invalid DID) map through the client's own
    // problem details; the arms below cover the facade failures it leaves out.
    // An INTERNAL_ERROR from the core keeps its type but not its detail: the
    // body says only that the resolver failed, as for every internal fault.
    let details = err
        .details()
        .map(|details| {
            if details["type"] == ErrorCode::InternalError.type_uri() {
                internal("the resolver failed internally")
            } else {
                details
            }
        })
        .or_else(|| match &err {
            Error::NoDefaultEndpoint(network) => Problem::FeatureNotSupported(format!(
                "no Esplora endpoint is configured for network `{network}`; DIDs on this network cannot be resolved by this server"
            ))
            .details(),
            Error::Transport(TransportError::Http(_) | TransportError::Io(_)) => {
                Some(internal("the Bitcoin backend could not be reached"))
            }
            Error::Transport(TransportError::Status { .. }) => {
                Some(internal("the Bitcoin backend returned an error response"))
            }
            Error::Transport(TransportError::Malformed(_)) | Error::Json(_) => {
                Some(internal("the Bitcoin backend returned a malformed response"))
            }
            // The remaining variants (network selection, funding, signing) are
            // not resolution outcomes; a `_` arm also keeps this compiling as the
            // facade grows.
            _ => None,
        })
        .unwrap_or_else(|| internal("the resolver failed internally"));
    let diagnostic = matches!(
        status_for(details["type"].as_str().unwrap_or("")),
        500 | 503
    )
    .then_some(chain);
    (details, diagnostic)
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_btcr2::error::Btcr2Error;

    #[test]
    fn status_table_rows() {
        let rows: &[(&str, u16)] = &[
            ("https://www.w3.org/ns/did#INVALID_DID", 400),
            ("https://www.w3.org/ns/did#INVALID_DID_URL", 400),
            ("https://www.w3.org/ns/did#INVALID_OPTIONS", 400),
            ("https://www.w3.org/ns/did#NOT_FOUND", 404),
            (
                "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED",
                406,
            ),
            ("https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED", 501),
            ("https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED", 501),
            ("https://www.w3.org/ns/did#INVALID_DID_DOCUMENT", 500),
            ("https://www.w3.org/ns/did#INTERNAL_ERROR", 500),
            ("https://btcr2.dev/context/v1#MISSING_UPDATE_DATA", 404),
            ("https://btcr2.dev/context/v1#INVALID_SIGNAL_DATA", 400),
            ("https://btcr2.dev/context/v1#INVALID_DID_UPDATE", 500),
            ("https://btcr2.dev/context/v1#LATE_PUBLISHING", 500),
            ("https://www.w3.org/ns/did#MISSING_UPDATE_DATA", 500),
            ("https://btcr2.dev/context/v1#INVALID_UPDATE_PROOF", 500),
            ("https://btcr2.dev/context/v1#INVALID_DID", 500),
            ("https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED", 503),
            ("https://www.w3.org/ns/did#RESOURCE_LIMIT_EXCEEDED", 500),
            ("https://www.w3.org/ns/did#invalid_did", 500),
            ("", 500),
            ("not a uri", 500),
        ];
        for (uri, status) in rows {
            assert_eq!(status_for(uri), *status, "{uri}");
        }
    }

    /// A resource limit of this service answers 503 and keeps the operator
    /// diagnostic, so the log shows which limit was hit; a 501 carries none.
    #[test]
    fn resource_limit_errors_are_503_with_a_diagnostic() {
        let err = did_btcr2_client::Error::Btcr2(Btcr2Error::resource_limit_exceeded(
            "the document declares 33 beacons; this resolver scans at most 32",
        ));
        let (details, diagnostic) = map_client_error(err);
        assert_eq!(
            details["type"],
            "https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED"
        );
        assert_eq!(status_for(details["type"].as_str().unwrap()), 503);
        let diagnostic = diagnostic.expect("a 503 keeps the operator diagnostic");
        assert!(diagnostic.contains("33 beacons"), "{diagnostic}");

        let response = problem_response(details, Some(diagnostic));
        assert_eq!(response.status, 503);
        assert!(
            response
                .headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("retry-after")),
            "{:?}",
            response.headers
        );

        let (details, diagnostic) =
            map_client_error(did_btcr2_client::Error::NoDefaultEndpoint("regtest"));
        assert_eq!(status_for(details["type"].as_str().unwrap()), 501);
        assert_eq!(diagnostic, None);
    }

    #[test]
    fn binding_problem_details_shape() {
        let rows: [(Problem, &str, &str); 3] = [
            (
                Problem::FeatureNotSupported("x".into()),
                "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED",
                "A requested feature is not supported by this resolver",
            ),
            (
                Problem::RepresentationNotSupported("x".into()),
                "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED",
                "The requested DID document representation is not supported",
            ),
            (
                Problem::InternalError("x".into()),
                "https://www.w3.org/ns/did#INTERNAL_ERROR",
                "An internal error occurred during DID Resolution",
            ),
        ];
        for (problem, type_uri, title) in rows {
            let details = problem.details().expect("binding problems carry details");
            assert_eq!(
                details,
                json!({ "type": type_uri, "title": title, "detail": "x" }),
                "{problem:?}"
            );
            assert_eq!(problem.title(), title);
            assert_eq!(problem.type_uri(), type_uri);
            assert_eq!(problem.to_string(), format!("{title}: x"));
        }
        assert_eq!(
            Problem::FeatureNotSupported("x".into()).to_string(),
            "A requested feature is not supported by this resolver: x"
        );
    }

    #[test]
    fn error_body_keeps_did_document_null_present() {
        let details = json!({ "type": "t", "title": "T", "detail": "d" });
        let body = error_body(&details);
        assert_eq!(
            body,
            json!({
                "didResolutionMetadata": { "error": details },
                "didDocument": null,
                "didDocumentMetadata": {}
            })
        );
        let text = serde_json::to_string(&body).unwrap();
        assert!(text.contains("\"didDocument\":null"), "{text}");
        assert!(text.contains("\"didDocumentMetadata\":{}"), "{text}");
    }

    #[test]
    fn problem_response_takes_status_from_type() {
        let details = Btcr2Error::not_found("g")
            .details()
            .expect("core errors carry details");
        let response = problem_response(details.clone(), None);
        assert_eq!(
            response,
            Response {
                status: 404,
                headers: vec![("Content-Type", "application/did-resolution".to_string())],
                body: serde_json::to_vec(&error_body(&details)).unwrap(),
                diagnostic: None,
            }
        );

        let details = Problem::InternalError("the Bitcoin backend could not be reached".into())
            .details()
            .unwrap();
        let response = problem_response(details, Some("chain: connect ECONNREFUSED".into()));
        assert_eq!(response.status, 500);
        assert_eq!(
            response.headers,
            vec![("Content-Type", RESOLUTION_RESULT.to_string())]
        );
        assert_eq!(
            response.diagnostic.as_deref(),
            Some("chain: connect ECONNREFUSED")
        );
        let body = String::from_utf8(response.body).unwrap();
        assert!(!body.contains("ECONNREFUSED"), "{body}");
        assert!(
            body.contains("the Bitcoin backend could not be reached"),
            "{body}"
        );

        // A details object with no `type` is still a 500, never a panic.
        assert_eq!(problem_response(json!({}), None).status, 500);
    }

    #[test]
    fn conformance_records_the_request_budget_and_the_resource_limit_status() {
        // Reaches outside this crate to the workspace root; fine for an unpublished binary crate.
        let conformance = include_str!("../../../CONFORMANCE.md");
        let budget = format!("`{}` by default", did_btcr2_client::DEFAULT_REQUEST_BUDGET);
        assert!(
            conformance.contains(&budget),
            "CONFORMANCE.md does not state the default request budget ({budget})"
        );
        assert!(conformance.contains("RESOURCE_LIMIT_EXCEEDED"));
        assert!(conformance.contains("503"));
        assert_eq!(
            status_for("https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED"),
            503
        );
    }
}
