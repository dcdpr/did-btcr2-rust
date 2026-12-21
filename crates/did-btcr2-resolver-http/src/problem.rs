//! The error-code -> HTTP-status table, the mapping of a client failure to
//! the coded error a response reports, and the RFC 9457 resolution-result
//! envelope. The status is a function of the error's code only: the binding
//! never inspects a core error's detail or source, so a change to the core's
//! wording needs no change here. The problem-details JSON is built only when
//! a response is rendered.

use did_btcr2::error::{Btcr2Error, ErrorCode};
use serde_json::{Value, json};

use crate::Response;

/// The `Content-Type` of every resolution-result body: full results, every
/// error, and the 410. A bare document is served as `application/did` instead.
pub const RESOLUTION_RESULT: &str = "application/did-resolution";

/// HTTP status for an error code. A DID Resolution code gets the status of
/// the table in DID Resolution §HTTP(S) Binding. A did:btcr2 code gets the
/// status of the DID Resolution code it refines ([`ErrorCode::refines`]),
/// which a resolver SHOULD send in the HTTP(S) binding (errors.md:12,
/// did-btcr2#381): `MISSING_GENESIS_DOCUMENT` (errors.md:49),
/// `MISSING_UPDATE_DATA` (errors.md:57, did-btcr2#393) and
/// `INVALID_SIGNAL_DATA` (errors.md:33, an SMT Proof that does not verify)
/// refine `INVALID_OPTIONS` (400); `INVALID_DID_UPDATE` (an error in an
/// update or in a CAS Announcement, errors.md:21) and `LATE_PUBLISHING` refine
/// `INVALID_DID_DOCUMENT` (errors.md:25, :41), which the table does not
/// list, so they answer 500. A code that neither the table nor a refinement
/// covers gets a status the implementation chooses (w3c/did-resolution#358):
/// this binding answers 503 for `RESOURCE_LIMIT_EXCEEDED` — a limit of this
/// service (the beacon cap or the per-resolution request budget), not a
/// fault of the DID — and 500 for every other one. The code's `type` URI is
/// kept verbatim in the body either way.
pub fn status_for(code: ErrorCode) -> u16 {
    match code {
        ErrorCode::InvalidDid | ErrorCode::InvalidDidUrl | ErrorCode::InvalidOptions => 400,
        ErrorCode::NotFound => 404,
        ErrorCode::RepresentationNotSupported => 406,
        ErrorCode::MethodNotSupported | ErrorCode::FeatureNotSupported => 501,
        ErrorCode::ResourceLimitExceeded => 503,
        // A did:btcr2 code gets the status of the DID Resolution code it
        // refines (errors.md:12); every other code is 500. This arm is also
        // the wildcard a code added to the core falls into.
        other => other.refines().map_or(500, status_for),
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

/// Build the complete error response for `err`: status from its code,
/// `Content-Type: application/did-resolution`, the envelope around its
/// RFC 9457 object as the body, and the operator-only diagnostic (stderr,
/// never the wire).
pub fn problem_response(err: &Btcr2Error, diagnostic: Option<String>) -> Response {
    Response {
        status: status_for(err.code()),
        headers: vec![("Content-Type", RESOLUTION_RESULT.to_string())],
        body: serde_json::to_vec(&error_body(&err.problem_details()))
            .expect("a JSON value serialises"),
        diagnostic,
    }
}

/// An `INTERNAL_ERROR` whose detail is `category` only — never a URL, a
/// response body or an error chain — and which has no source.
pub(crate) fn internal(category: &str) -> Btcr2Error {
    Btcr2Error::internal_error(category)
}

/// Map a facade error to the coded error the response reports and, for a
/// 500 or a 503, the full operator-facing chain (for a 503 it names the
/// limit that was hit). A core error is reported as itself and picks its own
/// status through [`status_for`] (a `MissingGenesisDocument` raised at
/// genesis retrieval and a `NotFound` raised while stepping the resolver both
/// arrive as the core's error). A core `INTERNAL_ERROR`, such as a driver precondition the
/// resolver refused, answers with the fixed category instead of its own
/// detail, which names the driver's internals; that detail stays in the
/// diagnostic. Everything else is categorised without leaking what the
/// backend said.
pub fn map_client_error(err: did_btcr2_client::Error) -> (Btcr2Error, Option<String>) {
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
    let mapped = match err {
        // An INTERNAL_ERROR from the core keeps its code but not its detail:
        // the body says only that the resolver failed, as for every internal
        // fault.
        Error::Btcr2(core) if core.code() == ErrorCode::InternalError => {
            internal("the resolver failed internally")
        }
        Error::Btcr2(core) => core,
        Error::NoDefaultEndpoint(network) => Btcr2Error::feature_not_supported(format!(
            "no Esplora endpoint is configured for network `{network}`; DIDs on this network cannot be resolved by this server"
        )),
        Error::Transport(TransportError::Http(_) | TransportError::Io(_)) => {
            internal("the Bitcoin backend could not be reached")
        }
        Error::Transport(TransportError::Status { .. }) => {
            internal("the Bitcoin backend returned an error response")
        }
        Error::Transport(TransportError::Malformed(_)) | Error::Json(_) => {
            internal("the Bitcoin backend returned a malformed response")
        }
        // An answer past the client's read bound is a backend fault, like a
        // malformed answer: the bound and what it names stay in the
        // diagnostic.
        Error::Transport(TransportError::BodyTooLarge { .. }) => {
            internal("the Bitcoin backend returned a response larger than this resolver reads")
        }
        // A resolver that could not reach a service it uses must not raise
        // NOT_FOUND, MISSING_GENESIS_DOCUMENT or MISSING_UPDATE_DATA for the
        // data it could not look for (errors.md:16). A store that lacks the content is not this arm: the
        // client answers it not available and the core raises the code for it.
        Error::ContentSource(_) => internal("the content store could not be reached"),
        // The remaining variants (network selection, funding, signing) are
        // not resolution outcomes; a `_` arm also keeps this compiling as the
        // facade grows.
        _ => internal("the resolver failed internally"),
    };
    let diagnostic = matches!(status_for(mapped.code()), 500 | 503).then_some(chain);
    (mapped, diagnostic)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code's status, as a literal: the DID Resolution table, a
    /// did:btcr2 code at the status of the code it refines, 503 for this
    /// service's resource limits and 500 for every other code. Every code in
    /// `ErrorCode::ALL` has exactly one row.
    #[test]
    fn status_table_rows() {
        let rows: &[(ErrorCode, u16)] = &[
            (ErrorCode::InvalidDid, 400),
            (ErrorCode::InvalidDidUrl, 400),
            (ErrorCode::InvalidDidDocument, 500),
            (ErrorCode::InvalidOptions, 400),
            (ErrorCode::NotFound, 404),
            (ErrorCode::MethodNotSupported, 501),
            (ErrorCode::FeatureNotSupported, 501),
            (ErrorCode::RepresentationNotSupported, 406),
            (ErrorCode::InternalError, 500),
            (ErrorCode::LatePublishing, 500),
            (ErrorCode::MissingUpdateData, 400),
            (ErrorCode::MissingGenesisDocument, 400),
            (ErrorCode::InvalidDidUpdate, 500),
            (ErrorCode::ProofVerificationError, 500),
            (ErrorCode::ProofTransformationError, 500),
            (ErrorCode::ProofGenerationError, 500),
            (ErrorCode::UnsupportedBeacon, 500),
            (ErrorCode::ResourceLimitExceeded, 503),
            (ErrorCode::InvalidSignalData, 400),
        ];
        for (code, status) in rows {
            assert_eq!(status_for(*code), *status, "{code:?}");
        }
        for code in ErrorCode::ALL {
            assert_eq!(
                rows.iter().filter(|(c, _)| c == code).count(),
                1,
                "{code:?} has exactly one row"
            );
        }
        assert_eq!(rows.len(), ErrorCode::ALL.len());
    }

    /// A did:btcr2 code that refines a DID Resolution code answers that
    /// code's status, whatever it is.
    #[test]
    fn a_refining_code_answers_the_status_of_the_code_it_refines() {
        let refining: Vec<ErrorCode> = ErrorCode::ALL
            .iter()
            .copied()
            .filter(|code| code.refines().is_some())
            .collect();
        assert_eq!(refining.len(), 5, "{refining:?}");
        for code in refining {
            let parent = code.refines().expect("filtered on a refinement");
            assert_eq!(status_for(code), status_for(parent), "{code:?}");
        }
    }

    /// A resource limit of this service answers 503 and keeps the operator
    /// diagnostic, so the log shows which limit was hit; a 501 carries none.
    #[test]
    fn resource_limit_errors_are_503_with_a_diagnostic() {
        let message = "the document declares 33 beacons; this resolver scans at most 32";
        let err = did_btcr2_client::Error::Btcr2(Btcr2Error::resource_limit_exceeded(message));
        let (mapped, diagnostic) = map_client_error(err);
        assert_eq!(mapped.code(), ErrorCode::ResourceLimitExceeded);
        assert_eq!(
            mapped.detail(),
            message,
            "a 503 keeps the core's own detail"
        );
        assert_eq!(status_for(mapped.code()), 503);
        let diagnostic = diagnostic.expect("a 503 keeps the operator diagnostic");
        assert!(diagnostic.contains("33 beacons"), "{diagnostic}");

        let response = problem_response(&mapped, Some(diagnostic));
        assert_eq!(response.status, 503);
        assert!(
            response
                .headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("retry-after")),
            "{:?}",
            response.headers
        );

        let (mapped, diagnostic) =
            map_client_error(did_btcr2_client::Error::NoDefaultEndpoint("regtest"));
        assert_eq!(mapped.code(), ErrorCode::FeatureNotSupported);
        assert_eq!(status_for(mapped.code()), 501);
        assert_eq!(diagnostic, None);
    }

    /// A core `INTERNAL_ERROR` (here a driver precondition the resolver
    /// refused) answers only the fixed category: its own detail and its
    /// cause, which name the driver's internals, go to the operator
    /// diagnostic and never to the body.
    #[test]
    fn a_core_internal_error_answers_only_the_category() {
        let err = did_btcr2_client::Error::Btcr2(Btcr2Error::from(
            did_btcr2::resolver::DriverError::UnrequestedBeaconHistory {
                address: "bc1qsecretaddress".to_string(),
            },
        ));
        let (mapped, diagnostic) = map_client_error(err);
        assert_eq!(mapped.code(), ErrorCode::InternalError);
        assert_eq!(mapped.detail(), "the resolver failed internally");
        assert!(std::error::Error::source(&mapped).is_none(), "{mapped:?}");
        assert_eq!(
            mapped.problem_details()["detail"],
            "the resolver failed internally"
        );
        let diagnostic = diagnostic.expect("a 500 keeps the operator diagnostic");
        assert!(diagnostic.contains("request protocol"), "{diagnostic}");
        assert!(diagnostic.contains("bc1qsecretaddress"), "{diagnostic}");

        let response = problem_response(&mapped, Some(diagnostic));
        assert_eq!(response.status, 500);
        let body = String::from_utf8(response.body).expect("UTF-8");
        assert!(!body.contains("bc1qsecretaddress"), "{body}");
        assert!(!body.contains("request protocol"), "{body}");
    }

    /// A core error that is not internal is reported as itself, cause chain
    /// included in its wire detail; a 4xx carries no diagnostic.
    #[test]
    fn a_core_error_is_reported_as_itself() {
        let parse = "did:btcr2:notbech32"
            .parse::<did_btcr2::identifier::Did>()
            .expect_err("not a DID");
        let expected = parse.problem_details();
        let (mapped, diagnostic) = map_client_error(did_btcr2_client::Error::Btcr2(parse));
        assert_eq!(mapped.code(), ErrorCode::InvalidDid);
        assert_eq!(mapped.problem_details(), expected);
        assert!(
            expected["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("the DID is malformed: ")),
            "{expected}"
        );
        assert_eq!(diagnostic, None);
    }

    /// The backend's failures, and a facade failure that is not a resolution
    /// outcome, answer a fixed category with no source; what the backend
    /// said goes to the diagnostic only.
    #[test]
    fn backend_failures_answer_a_fixed_category() {
        use did_btcr2_client::{Error, TransportError};
        let rows = [
            (
                Error::Transport(TransportError::Io(std::io::Error::other(
                    "connect ECONNREFUSED secret-host",
                ))),
                "the Bitcoin backend could not be reached",
            ),
            (
                Error::Transport(TransportError::Status {
                    status: 502,
                    body: "secret-host upstream".to_string(),
                }),
                "the Bitcoin backend returned an error response",
            ),
            (
                Error::Transport(TransportError::Malformed("secret-host value".to_string())),
                "the Bitcoin backend returned a malformed response",
            ),
            (
                Error::Json(serde_json::from_str::<Value>("secret-host").expect_err("not JSON")),
                "the Bitcoin backend returned a malformed response",
            ),
            (
                Error::Transport(TransportError::BodyTooLarge {
                    limit: did_btcr2_client::MAX_ESPLORA_BODY_BYTES,
                }),
                "the Bitcoin backend returned a response larger than this resolver reads",
            ),
            (
                Error::UnknownNetwork("secret-host".to_string()),
                "the resolver failed internally",
            ),
        ];
        for (err, category) in rows {
            let said = err.to_string();
            let (mapped, diagnostic) = map_client_error(err);
            assert_eq!(mapped.code(), ErrorCode::InternalError, "{category}");
            assert_eq!(mapped.detail(), category);
            assert!(std::error::Error::source(&mapped).is_none(), "{mapped:?}");
            let body = String::from_utf8(problem_response(&mapped, None).body).expect("UTF-8");
            assert!(!body.contains("secret-host"), "{body}");
            assert!(
                diagnostic.is_some_and(|d| d.starts_with(&said)),
                "{category}: the diagnostic is the failure's chain"
            );
        }
    }

    /// A content store that failed answers a fixed category with no source;
    /// what it said goes to the diagnostic only.
    #[test]
    fn a_content_source_failure_answers_a_fixed_category() {
        use did_btcr2_client::{ContentSourceError, Error};
        let err = Error::ContentSource(ContentSourceError::new(
            "connect ECONNREFUSED secret-store.example",
        ));
        let (mapped, diagnostic) = map_client_error(err);
        assert_eq!(mapped.code(), ErrorCode::InternalError);
        assert_eq!(mapped.detail(), "the content store could not be reached");
        assert!(std::error::Error::source(&mapped).is_none(), "{mapped:?}");
        assert_eq!(status_for(mapped.code()), 500);
        let body = String::from_utf8(problem_response(&mapped, None).body).expect("UTF-8");
        assert!(!body.contains("secret-store.example"), "{body}");
        let diagnostic = diagnostic.expect("a 500 keeps the operator diagnostic");
        assert!(diagnostic.contains("secret-store.example"), "{diagnostic}");
    }

    /// Through the real client, a store that failed and a store that lacks
    /// the object answer differently: an outage (500 `INTERNAL_ERROR`) does
    /// not read as missing data, and a store that holds no copy of the genesis
    /// document is `MISSING_GENESIS_DOCUMENT`, 400 (errors.md:16,
    /// resolve.md:87). An x1 DID's resolution asks for the chain tip, then for
    /// its genesis document.
    #[test]
    fn an_unreachable_content_store_is_internal_and_a_missing_genesis_document_is_400() {
        use did_btcr2::cid::Cid;
        use did_btcr2_client::{
            BtcTransport, Client, ContentSource, ContentSourceError, ResolutionOptions,
            TransportError,
        };

        struct TipTransport;
        impl BtcTransport for TipTransport {
            fn execute(
                &self,
                _req: http::Request<Vec<u8>>,
            ) -> Result<http::Response<Vec<u8>>, TransportError> {
                Ok(http::Response::new(b"200".to_vec()))
            }
        }
        struct FailingStore;
        impl ContentSource for FailingStore {
            fn fetch(&self, _cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
                Err(ContentSourceError::new("secret-store.example refused"))
            }
        }
        struct EmptyStore;
        impl ContentSource for EmptyStore {
            fn fetch(&self, _cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
                Ok(None)
            }
        }

        let did = "did:btcr2:x1qp98pkkg4mp3e4k2yj9a5z5uu4x8jxkr0cqcvkt0s58k7fe87uh3v63tlqq"
            .parse::<did_btcr2::identifier::Did>()
            .expect("a valid x1 DID");

        let err = Client::new("http://fake".to_string(), TipTransport)
            .with_content_source(FailingStore)
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the store is down");
        let (mapped, diagnostic) = map_client_error(err);
        assert_eq!(
            mapped.code(),
            ErrorCode::InternalError,
            "an outage is not NOT_FOUND, MISSING_GENESIS_DOCUMENT or MISSING_UPDATE_DATA"
        );
        assert_eq!(status_for(mapped.code()), 500);
        assert_eq!(mapped.detail(), "the content store could not be reached");
        let body = String::from_utf8(problem_response(&mapped, None).body).expect("UTF-8");
        assert!(!body.contains("secret-store.example"), "{body}");
        let diagnostic = diagnostic.expect("a 500 keeps the operator diagnostic");
        assert!(diagnostic.contains("secret-store.example"), "{diagnostic}");

        let err = Client::new("http://fake".to_string(), TipTransport)
            .with_content_source(EmptyStore)
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the store does not hold the genesis document");
        let (mapped, diagnostic) = map_client_error(err);
        assert_eq!(
            mapped.code(),
            ErrorCode::MissingGenesisDocument,
            "{mapped:?}"
        );
        assert_eq!(status_for(mapped.code()), 400);
        assert_eq!(diagnostic, None);
    }

    /// The errors the binding builds itself render the DID Resolution `type`
    /// and `title`, byte for byte, with the detail written here, and carry no
    /// source.
    #[test]
    fn binding_built_errors_render_their_type_and_title() {
        let rows: [(Btcr2Error, &str, &str); 3] = [
            (
                Btcr2Error::feature_not_supported("x"),
                "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED",
                "A requested feature is not supported by this resolver",
            ),
            (
                Btcr2Error::representation_not_supported("x"),
                "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED",
                "The requested DID document representation is not supported",
            ),
            (
                internal("x"),
                "https://www.w3.org/ns/did#INTERNAL_ERROR",
                "An internal error occurred during DID Resolution",
            ),
        ];
        for (err, type_uri, title) in rows {
            assert_eq!(
                err.problem_details(),
                json!({ "type": type_uri, "title": title, "detail": "x" }),
                "{err:?}"
            );
            assert!(std::error::Error::source(&err).is_none(), "{err:?}");
            assert_eq!(err.to_string(), "x");
        }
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
    fn problem_response_takes_status_from_the_code() {
        let err = Btcr2Error::not_found("g");
        let response = problem_response(&err, None);
        assert_eq!(
            response,
            Response {
                status: 404,
                headers: vec![("Content-Type", "application/did-resolution".to_string())],
                body: serde_json::to_vec(&error_body(&err.problem_details())).unwrap(),
                diagnostic: None,
            }
        );

        // A refining code answers through its refinement; its own `type`
        // stays in the body.
        let missing = Btcr2Error::missing_update_data([0u8; 32].into());
        let response = problem_response(&missing, None);
        assert_eq!(response.status, 400);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            body["didResolutionMetadata"]["error"]["type"],
            "https://btcr2.dev/ns#MISSING_UPDATE_DATA"
        );
        assert_eq!(
            problem_response(&Btcr2Error::invalid_did_update("u"), None).status,
            500
        );

        let response = problem_response(
            &internal("the Bitcoin backend could not be reached"),
            Some("chain: connect ECONNREFUSED".into()),
        );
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
    }

    /// The unreachable-service row of the conformance matrix is not applicable
    /// to the core and names tests in this crate and in the client. The core's
    /// guard reads only the core's own tests, so this one keeps those names
    /// real.
    #[test]
    fn conformance_names_the_tests_behind_the_unreachable_service_row() {
        // Reaches outside this crate to the workspace root; fine for an unpublished binary crate.
        let conformance = include_str!("../../../CONFORMANCE.md");
        let binding = include_str!("problem.rs");
        let client = include_str!("../../did-btcr2-client/src/client.rs");
        let row = conformance
            .lines()
            .find(|line| line.contains("`errors.md:unreachable-service-not-reported-as-missing`"))
            .expect("the matrix has the row");
        let names = [
            (
                "a_failing_content_source_fails_the_resolve_without_a_spec_code",
                client,
            ),
            (
                "a_content_source_failing_on_an_update_fails_the_resolve_without_a_spec_code",
                client,
            ),
            ("transport_non_2xx_is_typed_error", client),
            ("a_content_source_failure_answers_a_fixed_category", binding),
            (
                "an_unreachable_content_store_is_internal_and_a_missing_genesis_document_is_400",
                binding,
            ),
            ("backend_failures_answer_a_fixed_category", binding),
        ];
        for (name, source) in names {
            assert!(
                row.contains(&format!("`{name}`")),
                "{name} is not in: {row}"
            );
            assert!(
                source.contains(&format!("fn {name}(")),
                "no test {name} in the source that owns it"
            );
        }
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
        assert_eq!(status_for(ErrorCode::ResourceLimitExceeded), 503);
    }
}
