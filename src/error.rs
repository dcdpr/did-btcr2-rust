//! Error types and W3C DID Resolution Problem Details mapping for did:btcr2
//! operations.

use crate::identifier::Sha256Hash;
use onlyerror::Error;
use serde_json::{Value, json};

/// The namespace of the error codes DID Resolution defines.
const DID_RESOLUTION_NAMESPACE: &str = "https://www.w3.org/ns/did";

/// The namespace of the method's own error codes: the same one the document
/// `@context` uses. The spec's error registry (did-btcr2/src/errors.md) names
/// the codes but defines no `type` URI for them; this is the crate's choice
/// until it does, and is raised with the spec editors. It is the only place
/// the method namespace is written.
const METHOD_ERROR_NAMESPACE: &str = "https://btcr2.dev/context/v1";

/// Maps an error to a W3C DID Resolution Problem Details JSON-LD object, as
/// returned in `didResolutionMetadata` when a resolution operation fails.
pub trait ProblemDetails {
    /// The Problem Details JSON-LD object for this error, or `None` when the
    /// error carries no spec-defined detail body.
    fn details(&self) -> Option<Value> {
        None
    }
}

/// A spec error code: one of the error types DID Resolution defines, or one
/// of the method's own. Each code has a fixed wire name, problem-details
/// `type` URI and `title`, and may refine a DID Resolution code.
///
/// Non-exhaustive: codes are added as the method specification and DID
/// Resolution define them, so a match outside this crate needs a wildcard
/// arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// DID Resolution `INVALID_DID`: the DID is not a conformant DID.
    InvalidDid,
    /// DID Resolution `INVALID_DID_URL`: the DID URL is not a conformant DID
    /// URL.
    InvalidDidUrl,
    /// DID Resolution `INVALID_DID_DOCUMENT`: the DID document is malformed.
    InvalidDidDocument,
    /// DID Resolution `INVALID_OPTIONS`: a resolution option is invalid.
    InvalidOptions,
    /// DID Resolution `NOT_FOUND`: the DID document was not found.
    NotFound,
    /// DID Resolution `METHOD_NOT_SUPPORTED`: the DID's method is not one
    /// this resolver implements.
    MethodNotSupported,
    /// DID Resolution `FEATURE_NOT_SUPPORTED`: the request needs a feature
    /// this resolver does not implement.
    FeatureNotSupported,
    /// DID Resolution `REPRESENTATION_NOT_SUPPORTED`: the requested DID
    /// document representation is not supported.
    RepresentationNotSupported,
    /// DID Resolution `INTERNAL_ERROR`: the resolver failed for a reason
    /// that is not the input's fault.
    InternalError,
    /// `INVALID_SIDECAR_DATA`: the supplied sidecar data is invalid.
    InvalidSidecarData,
    /// `LATE_PUBLISHING`: the DID's update history, as announced by its
    /// beacon signals, is not one unbroken sequence of versions.
    LatePublishing,
    /// `MISSING_UPDATE_DATA`: data needed to find what a beacon signal
    /// announces is neither in the sidecar data nor in CAS.
    MissingUpdateData,
    /// `INVALID_UPDATE_PROOF`: an update's proof is invalid.
    InvalidUpdateProof,
    /// `INVALID_DID_UPDATE`: an error was found when creating or applying an
    /// update.
    InvalidDidUpdate,
    /// `PROOF_VERIFICATION_ERROR`: a Data Integrity proof did not verify.
    ProofVerificationError,
    /// `PROOF_TRANSFORMATION_ERROR`: a Data Integrity proof's input could not
    /// be transformed.
    ProofTransformationError,
    /// `PROOF_GENERATION_ERROR`: a Data Integrity proof could not be created.
    ProofGenerationError,
    /// `UNSUPPORTED_BEACON`: a beacon kind or arm this implementation does
    /// not yet resolve.
    UnsupportedBeacon,
    /// `RESOURCE_LIMIT_EXCEEDED`: a limit of this implementation was reached.
    ResourceLimitExceeded,
    /// `INVALID_SIGNAL_DATA`: the data for a beacon signal does not agree
    /// with its signal bytes, such as an SMT proof that does not verify
    /// against the root in the signal. Raised by the CAS and SMT signal arms,
    /// which this implementation does not resolve yet.
    InvalidSignalData,
}

impl ErrorCode {
    /// Every code, in declaration order.
    pub const ALL: &'static [ErrorCode] = &[
        Self::InvalidDid,
        Self::InvalidDidUrl,
        Self::InvalidDidDocument,
        Self::InvalidOptions,
        Self::NotFound,
        Self::MethodNotSupported,
        Self::FeatureNotSupported,
        Self::RepresentationNotSupported,
        Self::InternalError,
        Self::InvalidSidecarData,
        Self::LatePublishing,
        Self::MissingUpdateData,
        Self::InvalidUpdateProof,
        Self::InvalidDidUpdate,
        Self::ProofVerificationError,
        Self::ProofTransformationError,
        Self::ProofGenerationError,
        Self::UnsupportedBeacon,
        Self::ResourceLimitExceeded,
        Self::InvalidSignalData,
    ];

    /// The wire name: the fragment of [`type_uri`](Self::type_uri), such as
    /// `LATE_PUBLISHING`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidDid => "INVALID_DID",
            Self::InvalidDidUrl => "INVALID_DID_URL",
            Self::InvalidDidDocument => "INVALID_DID_DOCUMENT",
            Self::InvalidOptions => "INVALID_OPTIONS",
            Self::NotFound => "NOT_FOUND",
            Self::MethodNotSupported => "METHOD_NOT_SUPPORTED",
            Self::FeatureNotSupported => "FEATURE_NOT_SUPPORTED",
            Self::RepresentationNotSupported => "REPRESENTATION_NOT_SUPPORTED",
            Self::InternalError => "INTERNAL_ERROR",
            Self::InvalidSidecarData => "INVALID_SIDECAR_DATA",
            Self::LatePublishing => "LATE_PUBLISHING",
            Self::MissingUpdateData => "MISSING_UPDATE_DATA",
            Self::InvalidUpdateProof => "INVALID_UPDATE_PROOF",
            Self::InvalidDidUpdate => "INVALID_DID_UPDATE",
            Self::ProofVerificationError => "PROOF_VERIFICATION_ERROR",
            Self::ProofTransformationError => "PROOF_TRANSFORMATION_ERROR",
            Self::ProofGenerationError => "PROOF_GENERATION_ERROR",
            // Provisional: the method's error registry (errors.md) has no
            // "unsupported" code, so this code may be renamed when the
            // project's error vocabulary is aligned with the registry.
            Self::UnsupportedBeacon => "UNSUPPORTED_BEACON",
            // Implementation policy (beacon cap, request budget), not a code
            // in the specification's error registry.
            Self::ResourceLimitExceeded => "RESOURCE_LIMIT_EXCEEDED",
            Self::InvalidSignalData => "INVALID_SIGNAL_DATA",
        }
    }

    /// The problem-details `type` URI: the code's namespace, `#`, and its
    /// [`name`](Self::name). DID Resolution's codes are in
    /// `https://www.w3.org/ns/did`; the method's own codes are in the
    /// method's namespace.
    pub fn type_uri(self) -> String {
        let namespace = match self {
            Self::InvalidDid
            | Self::InvalidDidUrl
            | Self::InvalidDidDocument
            | Self::InvalidOptions
            | Self::NotFound
            | Self::MethodNotSupported
            | Self::FeatureNotSupported
            | Self::RepresentationNotSupported
            | Self::InternalError => DID_RESOLUTION_NAMESPACE,
            Self::InvalidSidecarData
            | Self::LatePublishing
            | Self::MissingUpdateData
            | Self::InvalidUpdateProof
            | Self::InvalidDidUpdate
            | Self::ProofVerificationError
            | Self::ProofTransformationError
            | Self::ProofGenerationError
            | Self::UnsupportedBeacon
            | Self::ResourceLimitExceeded
            | Self::InvalidSignalData => METHOD_ERROR_NAMESPACE,
        };
        format!("{namespace}#{}", self.name())
    }

    /// The problem-details `title`: a fixed summary, the same for every
    /// occurrence of the code (RFC 9457).
    pub const fn title(self) -> &'static str {
        match self {
            Self::InvalidDid => "An invalid DID was detected during DID Resolution",
            Self::InvalidDidUrl => "An invalid DID URL was detected during DID URL dereferencing",
            Self::InvalidDidDocument => "The DID document was malformed",
            Self::InvalidOptions => "One or more resolution options are invalid",
            Self::NotFound => "The DID document was not found",
            Self::MethodNotSupported => "The DID method is not supported",
            Self::FeatureNotSupported => "A requested feature is not supported by this resolver",
            Self::RepresentationNotSupported => {
                "The requested DID document representation is not supported"
            }
            Self::InternalError => "An internal error occurred during DID Resolution",
            Self::InvalidSidecarData => "Sidecar data was invalid",
            Self::LatePublishing => "Update payload was published late",
            Self::MissingUpdateData => {
                "Update payload could not be located in the sidecar data or CAS"
            }
            Self::InvalidUpdateProof => "Invalid Update Proof",
            Self::InvalidDidUpdate => "Problems when creating or applying a DID Update",
            Self::ProofVerificationError => "Proof verification error",
            Self::ProofTransformationError => "Proof transformation error",
            Self::ProofGenerationError => "Proof generation error",
            Self::UnsupportedBeacon => "Not yet implemented",
            Self::ResourceLimitExceeded => "Resource limit exceeded",
            Self::InvalidSignalData => {
                "The data for a Beacon Signal does not agree with its Signal Bytes"
            }
        }
    }

    /// The DID Resolution code this code refines, as the method's error
    /// registry (did-btcr2/src/errors.md) declares it: `INVALID_DID_UPDATE`
    /// and `LATE_PUBLISHING` refine `INVALID_DID_DOCUMENT`,
    /// `MISSING_UPDATE_DATA` refines `NOT_FOUND`, and `INVALID_SIGNAL_DATA`
    /// refines `INVALID_OPTIONS`. `None` for a DID Resolution code and for a
    /// method code the registry does not list.
    pub const fn refines(self) -> Option<ErrorCode> {
        match self {
            Self::InvalidDidUpdate | Self::LatePublishing => Some(Self::InvalidDidDocument),
            Self::MissingUpdateData => Some(Self::NotFound),
            Self::InvalidSignalData => Some(Self::InvalidOptions),
            Self::InvalidDid
            | Self::InvalidDidUrl
            | Self::InvalidDidDocument
            | Self::InvalidOptions
            | Self::NotFound
            | Self::MethodNotSupported
            | Self::FeatureNotSupported
            | Self::RepresentationNotSupported
            | Self::InternalError
            | Self::InvalidSidecarData
            | Self::InvalidUpdateProof
            | Self::ProofVerificationError
            | Self::ProofTransformationError
            | Self::ProofGenerationError
            | Self::UnsupportedBeacon
            | Self::ResourceLimitExceeded => None,
        }
    }
}

/// Errors defined by the did:btcr2 specification and the related W3C DID
/// Resolution and Data Integrity specifications.
#[derive(Error, Debug)]
pub enum Btcr2Error {
    // Errors from DID Resolution Spec
    //
    /// An invalid DID was detected during DID Resolution.
    #[error("An invalid DID was detected during DID Resolution: {0}")]
    InvalidDid(String),

    /// The DID document was malformed.
    #[error("The DID document was malformed: {0}")]
    InvalidDidDocument(String),

    /// The DID document was not found: the genesis document could not be
    /// retrieved, or the requested `versionId` lies past the end of the DID's
    /// history. The occurrence-specific reason is the payload (problem-details
    /// `detail`).
    #[error("The DID document was not found: {0}")]
    NotFound(String),

    /// One or more resolution options are invalid: `versionId` and
    /// `versionTime` supplied together (DID Resolution defines them as
    /// mutually exclusive), or a caller-supplied option that cannot be used
    /// as given.
    #[error("One or more resolution options are invalid: {0}")]
    InvalidOptions(String),

    /// The DID is well-formed but its method is not one this resolver
    /// implements. DID Resolution §4.4 step 2: syntax is checked first
    /// (`INVALID_DID`), then the method (`METHOD_NOT_SUPPORTED`). The detail is
    /// the method name found.
    #[error("The DID method is not supported: {0}")]
    MethodNotSupported(String),

    // Errors from DID BTCR2 Spec
    //
    /// Sidecar data was invalid
    #[error("Sidecar data was invalid: {0}")]
    InvalidSidecarData(String),

    /// Update payload was published late
    #[error("Update payload was published late: {0}")]
    LatePublishingError(String),

    /// Update payload could not be located in either the supplied sidecar
    /// data nor in CAS (spec MISSING_UPDATE_DATA).
    //
    // Spec reference: did-btcr2/src/errors.md:33-35. Added for exactly this
    // variant; the other non-spec error variants are handled separately.
    #[error(
        "Update payload could not be located in the sidecar data or CAS: update_hash={update_hash:?}"
    )]
    MissingUpdateData {
        /// JSON Document Hash of the update payload that could not be located.
        update_hash: Sha256Hash,
    },

    /// Invalid Update Proof
    #[error("Invalid Update Proof: {0}")]
    InvalidUpdateProof(String),

    /// Problems when creating or applying a DID Update
    #[error("Problems when creating or applying a DID Update: {0}")]
    InvalidDidUpdate(String),

    // Errors from Verifiable Credentials Data Integrity Spec
    //
    /// Proof verification error
    #[error("Proof verification error: {0}")]
    ProofVerification(String),

    /// Proof transformation error
    #[error("Proof transformation error: {0}")]
    ProofTransformation(String),

    /// Proof generation error
    #[error("Proof generation error: {0}")]
    ProofGeneration(String),

    /// A subject-controlled beacon/CAS path (CAS Map / Sparse Merkle Tree)
    /// reached an arm that is not yet implemented.
    //
    // Returned instead of panicking the resolver, so a remote-published DID
    // reaching these arms yields a typed resolution error rather than crashing
    // the process.
    //
    // The problem-details code is provisional and subject to a later
    // error-vocabulary audit, which replaces these arms with real
    // implementations and may keep or rename this variant and its code.
    #[error("Not yet implemented: {0}")]
    Unsupported(String),

    /// A limit of this implementation was reached: a resolution past a
    /// resolver limit (the beacon cap or the per-resolve request budget), or a
    /// create or update this implementation refuses so that it never produces
    /// a DID or an update its own resolver will not resolve (the beacon cap).
    /// Implementation policy, not one of the specification's method errors;
    /// never a statement that the DID is invalid.
    #[error("Resource limit exceeded: {0}")]
    ResourceLimitExceeded(String),
}

impl Btcr2Error {
    /// The spec error code this error reports.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidDid(_) => ErrorCode::InvalidDid,
            Self::InvalidDidDocument(_) => ErrorCode::InvalidDidDocument,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::InvalidOptions(_) => ErrorCode::InvalidOptions,
            Self::MethodNotSupported(_) => ErrorCode::MethodNotSupported,
            Self::InvalidSidecarData(_) => ErrorCode::InvalidSidecarData,
            Self::LatePublishingError(_) => ErrorCode::LatePublishing,
            Self::MissingUpdateData { .. } => ErrorCode::MissingUpdateData,
            Self::InvalidUpdateProof(_) => ErrorCode::InvalidUpdateProof,
            Self::InvalidDidUpdate(_) => ErrorCode::InvalidDidUpdate,
            Self::ProofVerification(_) => ErrorCode::ProofVerificationError,
            Self::ProofTransformation(_) => ErrorCode::ProofTransformationError,
            Self::ProofGeneration(_) => ErrorCode::ProofGenerationError,
            Self::Unsupported(_) => ErrorCode::UnsupportedBeacon,
            Self::ResourceLimitExceeded(_) => ErrorCode::ResourceLimitExceeded,
        }
    }

    /// The occurrence-specific detail, without the title: the problem-details
    /// `detail`. For a missing update it is `update_hash=` followed by the
    /// lowercase hex of the update's hash.
    pub fn detail(&self) -> String {
        match self {
            Self::InvalidDid(detail)
            | Self::InvalidDidDocument(detail)
            | Self::NotFound(detail)
            | Self::InvalidOptions(detail)
            | Self::MethodNotSupported(detail)
            | Self::InvalidSidecarData(detail)
            | Self::LatePublishingError(detail)
            | Self::InvalidUpdateProof(detail)
            | Self::InvalidDidUpdate(detail)
            | Self::ProofVerification(detail)
            | Self::ProofTransformation(detail)
            | Self::ProofGeneration(detail)
            | Self::Unsupported(detail)
            | Self::ResourceLimitExceeded(detail) => detail.clone(),
            Self::MissingUpdateData { update_hash } => {
                format!("update_hash={}", hex::encode(update_hash.as_bytes()))
            }
        }
    }

    /// The fixed summary of this error's code: the problem-details `title`
    /// (RFC 9457 — the same for every occurrence of a type) and the leading
    /// clause of `Display`, which appends the occurrence's detail after a
    /// colon.
    pub fn title(&self) -> &'static str {
        self.code().title()
    }

    /// An `INVALID_DID` error with the given detail.
    pub fn invalid_did(detail: impl Into<String>) -> Self {
        Self::InvalidDid(detail.into())
    }

    /// An `INVALID_DID_DOCUMENT` error with the given detail.
    pub fn invalid_did_document(detail: impl Into<String>) -> Self {
        Self::InvalidDidDocument(detail.into())
    }

    /// A `NOT_FOUND` error with the given detail.
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::NotFound(detail.into())
    }

    /// An `INVALID_OPTIONS` error with the given detail.
    pub fn invalid_options(detail: impl Into<String>) -> Self {
        Self::InvalidOptions(detail.into())
    }

    /// A `METHOD_NOT_SUPPORTED` error; the detail is the method name found.
    pub fn method_not_supported(detail: impl Into<String>) -> Self {
        Self::MethodNotSupported(detail.into())
    }

    /// An `INVALID_SIDECAR_DATA` error with the given detail.
    pub fn invalid_sidecar_data(detail: impl Into<String>) -> Self {
        Self::InvalidSidecarData(detail.into())
    }

    /// A `LATE_PUBLISHING` error with the given detail.
    pub fn late_publishing(detail: impl Into<String>) -> Self {
        Self::LatePublishingError(detail.into())
    }

    /// A `MISSING_UPDATE_DATA` error for the update whose JSON Document Hash
    /// is `update_hash`.
    pub fn missing_update_data(update_hash: Sha256Hash) -> Self {
        Self::MissingUpdateData { update_hash }
    }

    /// An `INVALID_UPDATE_PROOF` error with the given detail.
    pub fn invalid_update_proof(detail: impl Into<String>) -> Self {
        Self::InvalidUpdateProof(detail.into())
    }

    /// An `INVALID_DID_UPDATE` error with the given detail.
    pub fn invalid_did_update(detail: impl Into<String>) -> Self {
        Self::InvalidDidUpdate(detail.into())
    }

    /// A `PROOF_VERIFICATION_ERROR` error with the given detail.
    pub fn proof_verification_error(detail: impl Into<String>) -> Self {
        Self::ProofVerification(detail.into())
    }

    /// A `PROOF_TRANSFORMATION_ERROR` error with the given detail.
    pub fn proof_transformation_error(detail: impl Into<String>) -> Self {
        Self::ProofTransformation(detail.into())
    }

    /// A `PROOF_GENERATION_ERROR` error with the given detail.
    pub fn proof_generation_error(detail: impl Into<String>) -> Self {
        Self::ProofGeneration(detail.into())
    }

    /// An `UNSUPPORTED_BEACON` error with the given detail.
    pub fn unsupported_beacon(detail: impl Into<String>) -> Self {
        Self::Unsupported(detail.into())
    }

    /// A `RESOURCE_LIMIT_EXCEEDED` error with the given detail.
    pub fn resource_limit_exceeded(detail: impl Into<String>) -> Self {
        Self::ResourceLimitExceeded(detail.into())
    }

    /// A `LATE_PUBLISHING` error for a duplicate update whose hash differs
    /// from the one already applied at its version.
    pub(crate) fn late_publishing_mismatch(
        found_hash: Sha256Hash,
        expected_hash: Sha256Hash,
    ) -> Self {
        Self::LatePublishingError(format!(
            "Found hash `{}`, expected `{}`",
            hex::encode(found_hash.as_bytes()),
            hex::encode(expected_hash.as_bytes()),
        ))
    }
}

impl ProblemDetails for Btcr2Error {
    fn details(&self) -> Option<Value> {
        Some(json!({
            "type": self.code().type_uri(),
            "title": self.code().title(),
            "detail": self.detail(),
        }))
    }
}

/// Bridge a DID-identifier parse failure to the resolution vocabulary: an
/// unsupported method is `METHOD_NOT_SUPPORTED`; everything else — a
/// malformed DID, a DID URL where a DID is required, a bad bech32 payload —
/// is `INVALID_DID`, carrying the parser's message as the detail. The parse
/// taxonomy stays granular for callers that want it; this is the
/// spec-facing view.
impl From<crate::identifier::Error> for Btcr2Error {
    fn from(err: crate::identifier::Error) -> Self {
        match err {
            crate::identifier::Error::MethodNotSupported(method) => {
                Self::MethodNotSupported(method)
            }
            other => Self::InvalidDid(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared `Unsupported` variant is fully wired into `problem_details`:
    /// the `type` carries the provisional `UNSUPPORTED_BEACON` code and the
    /// `detail` is the arm-naming message. Proves all three match arms (prefix,
    /// name, detail) are present.
    #[test]
    fn unsupported_problem_details_carries_provisional_code_and_detail() {
        let message = "CAS Map beacon resolution is not yet implemented";
        let err = Btcr2Error::Unsupported(message.into());
        let details = err.details().expect("Unsupported yields problem details");

        assert_eq!(
            details["type"],
            "https://btcr2.dev/context/v1#UNSUPPORTED_BEACON",
        );
        assert_eq!(details["detail"], message);
    }

    /// `ResourceLimitExceeded` is resolver policy in the method namespace:
    /// the `type` carries `RESOURCE_LIMIT_EXCEEDED`, the `title` is the fixed
    /// summary and the `detail` names the limit and its value.
    #[test]
    fn resource_limit_exceeded_problem_details_carries_code_and_detail() {
        let message = "the DID document declares 33 beacons; this resolver processes at most 32";
        let err = Btcr2Error::ResourceLimitExceeded(message.into());
        let details = err
            .details()
            .expect("ResourceLimitExceeded yields problem details");

        assert_eq!(
            details["type"],
            "https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED",
        );
        assert_eq!(details["title"], "Resource limit exceeded");
        assert_eq!(details["detail"], message);
        assert_eq!(
            err.to_string(),
            format!("Resource limit exceeded: {message}")
        );
    }

    /// `NotFound` is the DID Resolution `NOT_FOUND` error: its `type` is the
    /// standard `https://www.w3.org/ns/did#NOT_FOUND` identifier (not a
    /// method-namespaced URI), the `title` is the generic fixed sentence, and
    /// the `detail` is the reason the producer raised it with. Proves all
    /// three match arms (prefix, name, detail) are present, and that the title
    /// is the same whichever producer raised the error: a missing genesis
    /// document and an unreachable `versionId` differ only in `detail`.
    #[test]
    fn not_found_problem_details_shape() {
        let message =
            "no sidecar genesisDocument was supplied and this resolver has no CAS fetcher";
        let err = Btcr2Error::NotFound(message.into());
        let details = err.details().expect("NotFound yields problem details");
        assert_eq!(details["type"], "https://www.w3.org/ns/did#NOT_FOUND");
        assert_eq!(details["detail"], message);
        assert_eq!(details["title"], "The DID document was not found");
        assert_eq!(
            err.to_string(),
            format!("The DID document was not found: {message}"),
            "Display carries the occurrence detail after the fixed title"
        );

        let message = "versionId 5 was requested but the DID's history ends at version 3";
        let err = Btcr2Error::NotFound(message.into());
        let details = err.details().expect("NotFound yields problem details");
        assert_eq!(details["type"], "https://www.w3.org/ns/did#NOT_FOUND");
        assert_eq!(details["detail"], message);
        assert_eq!(
            details["title"], "The DID document was not found",
            "the title does not name the genesis document: it is the same for every producer"
        );
        assert_eq!(err.title(), "The DID document was not found");
        assert_eq!(
            err.to_string(),
            format!("The DID document was not found: {message}")
        );
    }

    /// Every variant's `Display` opens with its fixed `title()` and carries
    /// the occurrence's detail after it: an error chain printed with
    /// `Display` names what went wrong, not only which kind of thing did.
    /// The problem-details `title` stays the fixed summary (RFC 9457), never
    /// the occurrence text.
    #[test]
    fn display_is_title_then_detail_for_every_variant() {
        let detail = "the specific thing that went wrong";
        let variants = [
            Btcr2Error::InvalidDid(detail.into()),
            Btcr2Error::InvalidDidDocument(detail.into()),
            Btcr2Error::NotFound(detail.into()),
            Btcr2Error::InvalidOptions(detail.into()),
            Btcr2Error::MethodNotSupported(detail.into()),
            Btcr2Error::InvalidSidecarData(detail.into()),
            Btcr2Error::LatePublishingError(detail.into()),
            Btcr2Error::InvalidUpdateProof(detail.into()),
            Btcr2Error::InvalidDidUpdate(detail.into()),
            Btcr2Error::ProofVerification(detail.into()),
            Btcr2Error::ProofTransformation(detail.into()),
            Btcr2Error::ProofGeneration(detail.into()),
            Btcr2Error::Unsupported(detail.into()),
            Btcr2Error::ResourceLimitExceeded(detail.into()),
        ];
        for err in &variants {
            assert_eq!(
                err.to_string(),
                format!("{}: {detail}", err.title()),
                "{err:?}"
            );
            let d = err.details().expect("every variant yields problem details");
            assert_eq!(d["title"], err.title(), "{err:?}");
            assert_eq!(d["detail"], detail, "{err:?}");
        }
        let err = Btcr2Error::MissingUpdateData {
            update_hash: Sha256Hash::from([0u8; 32]),
        };
        assert!(
            err.to_string().starts_with(&format!("{}: ", err.title())),
            "{err}"
        );
        assert_eq!(err.details().expect("details")["title"], err.title());
    }

    /// `MethodNotSupported` is the DID Resolution `METHOD_NOT_SUPPORTED`
    /// error: the standard `https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED`
    /// type, a fixed `title`, the method name as `detail`, and a Display that
    /// opens with the title.
    #[test]
    fn method_not_supported_problem_details_shape() {
        let err = Btcr2Error::MethodNotSupported("example".into());
        let d = err
            .details()
            .expect("MethodNotSupported yields problem details");
        assert_eq!(d["type"], "https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED");
        assert_eq!(d["title"], "The DID method is not supported");
        assert_eq!(d["detail"], "example");
        assert_eq!(err.title(), "The DID method is not supported");
        assert_eq!(err.to_string(), "The DID method is not supported: example");
    }

    /// The identifier parser's taxonomy folds into the resolution vocabulary:
    /// an unsupported method keeps its name as `METHOD_NOT_SUPPORTED`; every
    /// other parse failure — malformed syntax, a DID URL where a DID is
    /// required, a payload-level failure — is `INVALID_DID` carrying the
    /// parser's message.
    #[test]
    fn identifier_errors_bridge_to_the_resolution_vocabulary() {
        use crate::identifier::Error as IdError;

        match Btcr2Error::from(IdError::MethodNotSupported("btc1".into())) {
            Btcr2Error::MethodNotSupported(m) => assert_eq!(m, "btc1"),
            other => panic!("expected MethodNotSupported, got {other:?}"),
        }

        match Btcr2Error::from(IdError::InvalidDidFormat("x".into())) {
            Btcr2Error::InvalidDid(d) => assert_eq!(d, "Invalid DID format: x"),
            other => panic!("expected InvalidDid, got {other:?}"),
        }
        let err = Btcr2Error::from(IdError::InvalidDidFormat("x".into()));
        assert_eq!(
            err.details().expect("details")["type"],
            "https://www.w3.org/ns/did#INVALID_DID"
        );

        match Btcr2Error::from(IdError::DidUrl) {
            Btcr2Error::InvalidDid(_) => {}
            other => panic!("expected InvalidDid for a DID URL, got {other:?}"),
        }

        match Btcr2Error::from(IdError::InvalidHashLength) {
            Btcr2Error::InvalidDid(_) => {}
            other => panic!("expected InvalidDid for InvalidHashLength, got {other:?}"),
        }
    }

    /// End to end through `Did::from_str`: a malformed DID is `INVALID_DID`
    /// and a well-formed DID of another method is `METHOD_NOT_SUPPORTED` —
    /// the two inputs the W3C resolution suite sends.
    #[test]
    fn suite_inputs_split_into_invalid_did_and_method_not_supported() {
        use crate::identifier::Did;

        match "did:example".parse::<Did>().map_err(Btcr2Error::from) {
            Err(Btcr2Error::InvalidDid(_)) => {}
            other => panic!("expected InvalidDid for did:example, got {other:?}"),
        }
        match "did:unsupported:123456789abcdefghi"
            .parse::<Did>()
            .map_err(Btcr2Error::from)
        {
            Err(Btcr2Error::MethodNotSupported(m)) => assert_eq!(m, "unsupported"),
            other => panic!("expected MethodNotSupported, got {other:?}"),
        }
    }

    /// `InvalidDid` carries the W3C `did` namespace prefix, the `INVALID_DID`
    /// code, a fixed `title`, and the plain carried detail string.
    #[test]
    fn invalid_did_problem_details_shape() {
        let err = Btcr2Error::InvalidDid("bad did".into());
        let d = err.details().expect("InvalidDid yields problem details");
        assert_eq!(d["type"], "https://www.w3.org/ns/did#INVALID_DID");
        assert_eq!(d["title"], err.title());
        assert_eq!(d["detail"], "bad did");
    }

    /// `InvalidOptions` is the DID Resolution `INVALID_OPTIONS` error: the
    /// standard `https://www.w3.org/ns/did#INVALID_OPTIONS` type, a
    /// Display-wired `title`, and the carried detail.
    #[test]
    fn invalid_options_problem_details_shape() {
        let err = Btcr2Error::InvalidOptions("versionId and versionTime together".into());
        let d = err
            .details()
            .expect("InvalidOptions yields problem details");
        assert_eq!(d["type"], "https://www.w3.org/ns/did#INVALID_OPTIONS");
        assert_eq!(d["title"], err.title());
        assert_eq!(d["detail"], "versionId and versionTime together");
    }

    /// `InvalidDidDocument` is the second variant on the W3C `did` prefix; its
    /// code is `INVALID_DID_DOCUMENT`.
    #[test]
    fn invalid_did_document_problem_details_shape() {
        let err = Btcr2Error::InvalidDidDocument("bad doc".into());
        let d = err
            .details()
            .expect("InvalidDidDocument yields problem details");
        assert_eq!(d["type"], "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT");
        assert_eq!(d["title"], err.title());
        assert_eq!(d["detail"], "bad doc");
    }

    /// `MissingUpdateData` covers the method namespace prefix (btcr2.dev) and
    /// the non-trivial formatted-detail arm (hex of the 32-byte update hash).
    #[test]
    fn missing_update_data_problem_details_shape() {
        let err = Btcr2Error::MissingUpdateData {
            update_hash: Sha256Hash::from([0u8; 32]),
        };
        let d = err
            .details()
            .expect("MissingUpdateData yields problem details");
        // Pins the method namespace: the same host the document `@context`
        // uses, so nothing on the wire still says `btc1`.
        assert_eq!(
            d["type"],
            "https://btcr2.dev/context/v1#MISSING_UPDATE_DATA"
        );
        assert_eq!(d["title"], err.title());
        // detail is the formatted hex of the 32-byte hash (all-zero here).
        assert_eq!(
            d["detail"],
            format!("update_hash={}", hex::encode([0u8; 32]))
        );
    }

    /// Pins the wire `type` (prefix + `#NAME`) emitted by `ProblemDetails::details`
    /// for the three `did:btcr2` method errors in the spec error registry plus
    /// the empty-service-genesis `InvalidDidDocument`. Asserting the FULL string
    /// tripwires both a wrong namespace prefix AND a drifted code name — in
    /// particular this is what fails if `LATE_PUBLISHING` ever regresses to the
    /// old `LATE_PUBLISHING_ERROR` string, or if any method code slips back to
    /// the retired `btc1.dev` host.
    #[test]
    fn error_wire_codes_match_spec_registry() {
        let cases: [(Btcr2Error, &str); 4] = [
            (
                Btcr2Error::InvalidDidUpdate("bad update".into()),
                "https://btcr2.dev/context/v1#INVALID_DID_UPDATE",
            ),
            (
                Btcr2Error::LatePublishingError("late".into()),
                "https://btcr2.dev/context/v1#LATE_PUBLISHING",
            ),
            (
                Btcr2Error::MissingUpdateData {
                    update_hash: Sha256Hash::from([0u8; 32]),
                },
                "https://btcr2.dev/context/v1#MISSING_UPDATE_DATA",
            ),
            (
                Btcr2Error::InvalidDidDocument("bad genesis".into()),
                "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
            ),
        ];

        for (err, expected_type) in cases {
            let d = err
                .details()
                .expect("registry error yields problem details");
            assert_eq!(d["type"], expected_type, "wire type mismatch for {err:?}");
        }
    }

    /// No variant's `type` names the retired `btc1.dev` host: every method
    /// code is on `btcr2.dev`, every DID Resolution code on `www.w3.org`.
    #[test]
    fn no_problem_details_type_names_the_retired_host() {
        let all = [
            Btcr2Error::InvalidDid("x".into()),
            Btcr2Error::InvalidDidDocument("x".into()),
            Btcr2Error::NotFound("x".into()),
            Btcr2Error::InvalidOptions("x".into()),
            Btcr2Error::InvalidSidecarData("x".into()),
            Btcr2Error::LatePublishingError("x".into()),
            Btcr2Error::MissingUpdateData {
                update_hash: Sha256Hash::from([0u8; 32]),
            },
            Btcr2Error::InvalidUpdateProof("x".into()),
            Btcr2Error::InvalidDidUpdate("x".into()),
            Btcr2Error::ProofVerification("x".into()),
            Btcr2Error::ProofTransformation("x".into()),
            Btcr2Error::ProofGeneration("x".into()),
            Btcr2Error::Unsupported("x".into()),
            Btcr2Error::ResourceLimitExceeded("x".into()),
        ];
        for err in all {
            let ty = err.details().expect("every variant has a body")["type"]
                .as_str()
                .expect("type is a string")
                .to_string();
            assert!(
                ty.starts_with("https://btcr2.dev/context/v1#")
                    || ty.starts_with("https://www.w3.org/ns/did#"),
                "{err:?} emits {ty}"
            );
        }
    }

    /// The swept `MissingUpdateData` / `Unsupported` variants render a single
    /// concise user-facing `Display` (the problem-details `title`) with no
    /// internal dev commentary: no spec `file:line` refs, no provisional /
    /// milestone / deferral notes, and no sibling-variant names.
    #[test]
    fn swept_variants_display_is_clean() {
        let missing = Btcr2Error::MissingUpdateData {
            update_hash: Sha256Hash::from([0u8; 32]),
        }
        .to_string();
        for banned in [
            "Spec:",
            "errors.md",
            "deferred",
            "PROVISIONAL",
            "ProofTransformation",
            "ProofGeneration",
        ] {
            assert!(
                !missing.contains(banned),
                "MissingUpdateData Display leaked `{banned}`: {missing:?}",
            );
        }
        assert!(!missing.is_empty(), "MissingUpdateData Display is empty");
        assert!(
            !missing.contains('\n'),
            "MissingUpdateData Display should be a single line: {missing:?}",
        );

        let unsupported = Btcr2Error::Unsupported("x".into()).to_string();
        for banned in ["PROVISIONAL", "M2", "deferred"] {
            assert!(
                !unsupported.contains(banned),
                "Unsupported Display leaked `{banned}`: {unsupported:?}",
            );
        }
        assert!(!unsupported.is_empty(), "Unsupported Display is empty");
        assert!(
            !unsupported.contains('\n'),
            "Unsupported Display should be a single line: {unsupported:?}",
        );
    }

    /// The full wire `type` URI and `title` of every code, as literals: a
    /// drifted name, namespace or title fails here. Each `type` ends with
    /// `#` and the code's wire name.
    #[test]
    fn error_code_wire_strings_are_pinned() {
        const W3C: &str = "https://www.w3.org/ns/did#";
        const METHOD: &str = "https://btcr2.dev/context/v1#";
        let table: [(ErrorCode, &str, &str, &str); 20] = [
            (
                ErrorCode::InvalidDid,
                W3C,
                "INVALID_DID",
                "An invalid DID was detected during DID Resolution",
            ),
            (
                ErrorCode::InvalidDidUrl,
                W3C,
                "INVALID_DID_URL",
                "An invalid DID URL was detected during DID URL dereferencing",
            ),
            (
                ErrorCode::InvalidDidDocument,
                W3C,
                "INVALID_DID_DOCUMENT",
                "The DID document was malformed",
            ),
            (
                ErrorCode::InvalidOptions,
                W3C,
                "INVALID_OPTIONS",
                "One or more resolution options are invalid",
            ),
            (
                ErrorCode::NotFound,
                W3C,
                "NOT_FOUND",
                "The DID document was not found",
            ),
            (
                ErrorCode::MethodNotSupported,
                W3C,
                "METHOD_NOT_SUPPORTED",
                "The DID method is not supported",
            ),
            (
                ErrorCode::FeatureNotSupported,
                W3C,
                "FEATURE_NOT_SUPPORTED",
                "A requested feature is not supported by this resolver",
            ),
            (
                ErrorCode::RepresentationNotSupported,
                W3C,
                "REPRESENTATION_NOT_SUPPORTED",
                "The requested DID document representation is not supported",
            ),
            (
                ErrorCode::InternalError,
                W3C,
                "INTERNAL_ERROR",
                "An internal error occurred during DID Resolution",
            ),
            (
                ErrorCode::InvalidSidecarData,
                METHOD,
                "INVALID_SIDECAR_DATA",
                "Sidecar data was invalid",
            ),
            (
                ErrorCode::LatePublishing,
                METHOD,
                "LATE_PUBLISHING",
                "Update payload was published late",
            ),
            (
                ErrorCode::MissingUpdateData,
                METHOD,
                "MISSING_UPDATE_DATA",
                "Update payload could not be located in the sidecar data or CAS",
            ),
            (
                ErrorCode::InvalidUpdateProof,
                METHOD,
                "INVALID_UPDATE_PROOF",
                "Invalid Update Proof",
            ),
            (
                ErrorCode::InvalidDidUpdate,
                METHOD,
                "INVALID_DID_UPDATE",
                "Problems when creating or applying a DID Update",
            ),
            (
                ErrorCode::ProofVerificationError,
                METHOD,
                "PROOF_VERIFICATION_ERROR",
                "Proof verification error",
            ),
            (
                ErrorCode::ProofTransformationError,
                METHOD,
                "PROOF_TRANSFORMATION_ERROR",
                "Proof transformation error",
            ),
            (
                ErrorCode::ProofGenerationError,
                METHOD,
                "PROOF_GENERATION_ERROR",
                "Proof generation error",
            ),
            (
                ErrorCode::UnsupportedBeacon,
                METHOD,
                "UNSUPPORTED_BEACON",
                "Not yet implemented",
            ),
            (
                ErrorCode::ResourceLimitExceeded,
                METHOD,
                "RESOURCE_LIMIT_EXCEEDED",
                "Resource limit exceeded",
            ),
            (
                ErrorCode::InvalidSignalData,
                METHOD,
                "INVALID_SIGNAL_DATA",
                "The data for a Beacon Signal does not agree with its Signal Bytes",
            ),
        ];
        for (code, namespace, name, title) in table {
            assert_eq!(code.name(), name, "{code:?}");
            assert_eq!(code.type_uri(), format!("{namespace}{name}"), "{code:?}");
            assert_eq!(code.title(), title, "{code:?}");
            assert!(
                code.type_uri().ends_with(&format!("#{}", code.name())),
                "{code:?}"
            );
        }
        let pinned: Vec<ErrorCode> = table.iter().map(|(code, ..)| *code).collect();
        assert_eq!(
            pinned,
            ErrorCode::ALL,
            "the table pins every code once, in order"
        );
        assert_eq!(
            ErrorCode::LatePublishing.type_uri(),
            "https://btcr2.dev/context/v1#LATE_PUBLISHING"
        );
        assert_eq!(
            ErrorCode::InvalidDidUrl.type_uri(),
            "https://www.w3.org/ns/did#INVALID_DID_URL"
        );
    }

    /// The four refinements the method's error registry declares, and none
    /// for any other code.
    #[test]
    fn error_code_refinements_follow_the_method_registry() {
        let refined = [
            (ErrorCode::InvalidDidUpdate, ErrorCode::InvalidDidDocument),
            (ErrorCode::LatePublishing, ErrorCode::InvalidDidDocument),
            (ErrorCode::MissingUpdateData, ErrorCode::NotFound),
            (ErrorCode::InvalidSignalData, ErrorCode::InvalidOptions),
        ];
        for (code, parent) in refined {
            assert_eq!(code.refines(), Some(parent), "{code:?}");
            assert_eq!(
                parent.refines(),
                None,
                "{parent:?} is a DID Resolution code"
            );
        }
        let unrefined: Vec<ErrorCode> = ErrorCode::ALL
            .iter()
            .copied()
            .filter(|c| !refined.iter().any(|(r, _)| r == c))
            .collect();
        assert_eq!(unrefined.len(), 16);
        for code in unrefined {
            assert_eq!(code.refines(), None, "{code:?}");
        }
    }

    /// `ALL` lists every code exactly once, at the index its declaration
    /// order gives it. The match has no wildcard arm, so a new code does not
    /// compile until it is placed here, and then fails until it is in `ALL`.
    #[test]
    fn error_code_all_lists_every_code() {
        fn index(code: ErrorCode) -> usize {
            match code {
                ErrorCode::InvalidDid => 0,
                ErrorCode::InvalidDidUrl => 1,
                ErrorCode::InvalidDidDocument => 2,
                ErrorCode::InvalidOptions => 3,
                ErrorCode::NotFound => 4,
                ErrorCode::MethodNotSupported => 5,
                ErrorCode::FeatureNotSupported => 6,
                ErrorCode::RepresentationNotSupported => 7,
                ErrorCode::InternalError => 8,
                ErrorCode::InvalidSidecarData => 9,
                ErrorCode::LatePublishing => 10,
                ErrorCode::MissingUpdateData => 11,
                ErrorCode::InvalidUpdateProof => 12,
                ErrorCode::InvalidDidUpdate => 13,
                ErrorCode::ProofVerificationError => 14,
                ErrorCode::ProofTransformationError => 15,
                ErrorCode::ProofGenerationError => 16,
                ErrorCode::UnsupportedBeacon => 17,
                ErrorCode::ResourceLimitExceeded => 18,
                ErrorCode::InvalidSignalData => 19,
            }
        }
        assert_eq!(ErrorCode::ALL.len(), 20);
        for (i, code) in ErrorCode::ALL.iter().enumerate() {
            assert_eq!(index(*code), i, "{code:?} is out of place in ALL");
        }
        let names: std::collections::HashSet<&str> =
            ErrorCode::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(names.len(), 20, "wire names are pairwise distinct");
        let codes: std::collections::HashSet<ErrorCode> = ErrorCode::ALL.iter().copied().collect();
        assert_eq!(codes.len(), 20, "codes are pairwise distinct");
    }

    /// Every variant reports its code and its detail; its per-code
    /// constructor builds the same error; and its problem-details JSON is the
    /// pinned `type` literal, the code's title and the detail.
    #[test]
    fn every_variant_reports_its_code_and_detail() {
        let detail = "the specific thing that went wrong";
        type Constructor = fn(String) -> Btcr2Error;
        let cases: [(Btcr2Error, Constructor, ErrorCode, &str); 14] = [
            (
                Btcr2Error::InvalidDid(detail.into()),
                Btcr2Error::invalid_did,
                ErrorCode::InvalidDid,
                "https://www.w3.org/ns/did#INVALID_DID",
            ),
            (
                Btcr2Error::InvalidDidDocument(detail.into()),
                Btcr2Error::invalid_did_document,
                ErrorCode::InvalidDidDocument,
                "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
            ),
            (
                Btcr2Error::NotFound(detail.into()),
                Btcr2Error::not_found,
                ErrorCode::NotFound,
                "https://www.w3.org/ns/did#NOT_FOUND",
            ),
            (
                Btcr2Error::InvalidOptions(detail.into()),
                Btcr2Error::invalid_options,
                ErrorCode::InvalidOptions,
                "https://www.w3.org/ns/did#INVALID_OPTIONS",
            ),
            (
                Btcr2Error::MethodNotSupported(detail.into()),
                Btcr2Error::method_not_supported,
                ErrorCode::MethodNotSupported,
                "https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED",
            ),
            (
                Btcr2Error::InvalidSidecarData(detail.into()),
                Btcr2Error::invalid_sidecar_data,
                ErrorCode::InvalidSidecarData,
                "https://btcr2.dev/context/v1#INVALID_SIDECAR_DATA",
            ),
            (
                Btcr2Error::LatePublishingError(detail.into()),
                Btcr2Error::late_publishing,
                ErrorCode::LatePublishing,
                "https://btcr2.dev/context/v1#LATE_PUBLISHING",
            ),
            (
                Btcr2Error::InvalidUpdateProof(detail.into()),
                Btcr2Error::invalid_update_proof,
                ErrorCode::InvalidUpdateProof,
                "https://btcr2.dev/context/v1#INVALID_UPDATE_PROOF",
            ),
            (
                Btcr2Error::InvalidDidUpdate(detail.into()),
                Btcr2Error::invalid_did_update,
                ErrorCode::InvalidDidUpdate,
                "https://btcr2.dev/context/v1#INVALID_DID_UPDATE",
            ),
            (
                Btcr2Error::ProofVerification(detail.into()),
                Btcr2Error::proof_verification_error,
                ErrorCode::ProofVerificationError,
                "https://btcr2.dev/context/v1#PROOF_VERIFICATION_ERROR",
            ),
            (
                Btcr2Error::ProofTransformation(detail.into()),
                Btcr2Error::proof_transformation_error,
                ErrorCode::ProofTransformationError,
                "https://btcr2.dev/context/v1#PROOF_TRANSFORMATION_ERROR",
            ),
            (
                Btcr2Error::ProofGeneration(detail.into()),
                Btcr2Error::proof_generation_error,
                ErrorCode::ProofGenerationError,
                "https://btcr2.dev/context/v1#PROOF_GENERATION_ERROR",
            ),
            (
                Btcr2Error::Unsupported(detail.into()),
                Btcr2Error::unsupported_beacon,
                ErrorCode::UnsupportedBeacon,
                "https://btcr2.dev/context/v1#UNSUPPORTED_BEACON",
            ),
            (
                Btcr2Error::ResourceLimitExceeded(detail.into()),
                Btcr2Error::resource_limit_exceeded,
                ErrorCode::ResourceLimitExceeded,
                "https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED",
            ),
        ];
        for (variant, construct, code, type_uri) in cases {
            let built = construct(detail.to_string());
            for err in [&variant, &built] {
                assert_eq!(err.code(), code, "{err:?}");
                assert_eq!(err.detail(), detail, "{err:?}");
                assert_eq!(err.title(), code.title(), "{err:?}");
                let d = err.details().expect("every variant yields problem details");
                assert_eq!(
                    d,
                    json!({ "type": type_uri, "title": code.title(), "detail": detail }),
                    "{err:?}"
                );
            }
            assert_eq!(
                std::mem::discriminant(&variant),
                std::mem::discriminant(&built),
                "{code:?}: the constructor builds the same variant"
            );
            assert_eq!(built.to_string(), variant.to_string(), "{code:?}");
        }

        // A constructor takes any `Into<String>`.
        assert_eq!(Btcr2Error::invalid_did("x").detail(), "x");

        let hash = Sha256Hash::from([0xab; 32]);
        let variant = Btcr2Error::MissingUpdateData { update_hash: hash };
        let built = Btcr2Error::missing_update_data(hash);
        let expected_detail = format!("update_hash={}", "ab".repeat(32));
        for err in [&variant, &built] {
            assert_eq!(err.code(), ErrorCode::MissingUpdateData);
            assert_eq!(err.detail(), expected_detail);
            assert_eq!(
                err.details().expect("details"),
                json!({
                    "type": "https://btcr2.dev/context/v1#MISSING_UPDATE_DATA",
                    "title": "Update payload could not be located in the sidecar data or CAS",
                    "detail": expected_detail,
                })
            );
        }
        assert!(
            matches!(built, Btcr2Error::MissingUpdateData { update_hash } if update_hash == hash)
        );

        // The duplicate-mismatch constructor is LATE_PUBLISHING, naming both
        // hashes in its detail.
        let err = Btcr2Error::late_publishing_mismatch(
            Sha256Hash::from([1; 32]),
            Sha256Hash::from([2; 32]),
        );
        assert_eq!(err.code(), ErrorCode::LatePublishing);
        assert_eq!(
            err.detail(),
            format!(
                "Found hash `{}`, expected `{}`",
                "01".repeat(32),
                "02".repeat(32)
            )
        );
    }
}
