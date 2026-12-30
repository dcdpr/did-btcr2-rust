//! Error types and W3C DID Resolution Problem Details mapping for did:btcr2
//! operations.

use crate::identifier::{Did, Sha256Hash};
use crate::limits;
use crate::smt::SmtCandidateFailure;
use serde_json::{Value, json};

/// The namespace of the error codes DID Resolution defines.
const DID_RESOLUTION_NAMESPACE: &str = "https://www.w3.org/ns/did";

/// The namespace of the did:btcr2 errors. The method's error registry gives
/// each error a type URL in it and a title, and requires the type URL as the
/// problem-details `type` (did-btcr2/src/errors.md:14); the vocabulary at
/// `https://btcr2.dev/ns` describes them. It is the only place the method
/// namespace is written.
const METHOD_ERROR_NAMESPACE: &str = "https://btcr2.dev/ns";

/// The namespace of the VC Data Integrity processing errors. VC Data
/// Integrity 1.0 §4.7 Processing Errors requires a problem-details `type` that
/// starts with `https://w3id.org/security#` and ends with the code.
const DATA_INTEGRITY_NAMESPACE: &str = "https://w3id.org/security";

/// The namespace of the codes this crate raises that neither did:btcr2, DID
/// Resolution nor VC Data Integrity defines. Each is documented in this
/// crate's `ERRORS.md`, and its fragment is the lowercase code: the anchor
/// GitHub generates for the code's `##` heading there.
const CRATE_ERROR_NAMESPACE: &str = "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md";

/// An error code, from one of four sources: the error types DID Resolution
/// defines, the did:btcr2 method's own errors, VC Data Integrity's processing
/// errors, and the two codes this crate defines in its `ERRORS.md`
/// (`UNSUPPORTED_BEACON`, `RESOURCE_LIMIT_EXCEEDED`). Each code has a fixed
/// wire name, problem-details `type` URI in its source's namespace (see
/// [`ErrorCode::type_uri`]) and `title`, and may refine a DID Resolution
/// code.
///
/// Non-exhaustive: codes are added as the method specification and DID
/// Resolution define them, so a match outside this crate needs a wildcard
/// arm.
///
/// ```compile_fail
/// use did_btcr2::error::ErrorCode;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &ErrorCode) -> u8 {
///     match value {
///         ErrorCode::InvalidDid => 0,
///         ErrorCode::InvalidDidUrl => 1,
///         ErrorCode::InvalidDidDocument => 2,
///         ErrorCode::InvalidOptions => 3,
///         ErrorCode::NotFound => 4,
///         ErrorCode::MethodNotSupported => 5,
///         ErrorCode::FeatureNotSupported => 6,
///         ErrorCode::RepresentationNotSupported => 7,
///         ErrorCode::InternalError => 8,
///         ErrorCode::LatePublishing => 9,
///         ErrorCode::MissingUpdateData => 10,
///         ErrorCode::MissingGenesisDocument => 11,
///         ErrorCode::InvalidDidUpdate => 12,
///         ErrorCode::ProofVerificationError => 13,
///         ErrorCode::ProofTransformationError => 14,
///         ErrorCode::ProofGenerationError => 15,
///         ErrorCode::UnsupportedBeacon => 16,
///         ErrorCode::ResourceLimitExceeded => 17,
///         ErrorCode::InvalidSignalData => 18,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::error::ErrorCode;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &ErrorCode) -> u8 {
///     match value {
///         ErrorCode::InvalidDid => 0,
///         ErrorCode::InvalidDidUrl => 1,
///         ErrorCode::InvalidDidDocument => 2,
///         ErrorCode::InvalidOptions => 3,
///         ErrorCode::NotFound => 4,
///         ErrorCode::MethodNotSupported => 5,
///         ErrorCode::FeatureNotSupported => 6,
///         ErrorCode::RepresentationNotSupported => 7,
///         ErrorCode::InternalError => 8,
///         ErrorCode::LatePublishing => 9,
///         ErrorCode::MissingUpdateData => 10,
///         ErrorCode::MissingGenesisDocument => 11,
///         ErrorCode::InvalidDidUpdate => 12,
///         ErrorCode::ProofVerificationError => 13,
///         ErrorCode::ProofTransformationError => 14,
///         ErrorCode::ProofGenerationError => 15,
///         ErrorCode::UnsupportedBeacon => 16,
///         ErrorCode::ResourceLimitExceeded => 17,
///         ErrorCode::InvalidSignalData => 18,
///         _ => 19,
///     }
/// }
/// ```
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
    /// `LATE_PUBLISHING`: the DID's update history, as announced by its
    /// beacon signals, is not one unbroken sequence of versions.
    LatePublishing,
    /// `MISSING_UPDATE_DATA`: data needed to find what a beacon signal
    /// announces is neither in the sidecar data nor in CAS.
    MissingUpdateData,
    /// `MISSING_GENESIS_DOCUMENT`: the Genesis Document of an `x1` DID is in
    /// neither the sidecar data nor available from CAS
    /// (did-btcr2/src/errors.md:43-49). Refines `INVALID_OPTIONS`.
    MissingGenesisDocument,
    /// `INVALID_DID_UPDATE`: an error was found in an update or in a CAS
    /// Announcement, or when creating or applying an update.
    InvalidDidUpdate,
    /// `PROOF_VERIFICATION_ERROR`: a Data Integrity proof did not verify.
    ProofVerificationError,
    /// `PROOF_TRANSFORMATION_ERROR`: a Data Integrity proof's input could not
    /// be transformed.
    ProofTransformationError,
    /// `PROOF_GENERATION_ERROR`: a Data Integrity proof could not be created.
    ProofGenerationError,
    /// `UNSUPPORTED_BEACON`: a beacon this implementation does not resolve.
    /// Its only producer is a document declaring
    /// one Beacon Address under two beacon types, because the specification
    /// does not say which type reads that address's signals. This crate's own
    /// code, defined in its `ERRORS.md`.
    UnsupportedBeacon,
    /// `RESOURCE_LIMIT_EXCEEDED`: a limit of this implementation was reached.
    /// This crate's own code, defined in its `ERRORS.md`.
    ResourceLimitExceeded,
    /// `INVALID_SIGNAL_DATA`: the data for a beacon signal does not agree
    /// with its signal bytes. Its producers are SMT Beacon Signals: no SMT
    /// Proof under the root that verifies for the DID, or verifying proofs
    /// that announce different updates. A fault of a CAS Announcement is
    /// `INVALID_DID_UPDATE`.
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
        Self::LatePublishing,
        Self::MissingUpdateData,
        Self::MissingGenesisDocument,
        Self::InvalidDidUpdate,
        Self::ProofVerificationError,
        Self::ProofTransformationError,
        Self::ProofGenerationError,
        Self::UnsupportedBeacon,
        Self::ResourceLimitExceeded,
        Self::InvalidSignalData,
    ];

    /// The wire name, such as `LATE_PUBLISHING`: the fragment of
    /// [`type_uri`](Self::type_uri), except for the codes this crate owns,
    /// whose fragment is the lowercase name.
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
            Self::LatePublishing => "LATE_PUBLISHING",
            Self::MissingUpdateData => "MISSING_UPDATE_DATA",
            Self::MissingGenesisDocument => "MISSING_GENESIS_DOCUMENT",
            Self::InvalidDidUpdate => "INVALID_DID_UPDATE",
            Self::ProofVerificationError => "PROOF_VERIFICATION_ERROR",
            Self::ProofTransformationError => "PROOF_TRANSFORMATION_ERROR",
            Self::ProofGenerationError => "PROOF_GENERATION_ERROR",
            // This crate's own code (ERRORS.md): the method's error registry
            // has no "unsupported" code.
            Self::UnsupportedBeacon => "UNSUPPORTED_BEACON",
            // This crate's own code (ERRORS.md): implementation policy (beacon
            // cap, request budget, content bounds), not a code in the
            // specification's error registry.
            Self::ResourceLimitExceeded => "RESOURCE_LIMIT_EXCEEDED",
            Self::InvalidSignalData => "INVALID_SIGNAL_DATA",
        }
    }

    /// The problem-details `type` URI: the namespace of the specification
    /// that defines the code, `#`, and its [`name`](Self::name), lowercased
    /// for the codes this crate owns. DID Resolution's codes are in
    /// `https://www.w3.org/ns/did`, the did:btcr2 errors in
    /// `https://btcr2.dev/ns`, VC Data Integrity's in
    /// `https://w3id.org/security`, and this crate's own at its `ERRORS.md`.
    pub fn type_uri(self) -> String {
        match self {
            Self::InvalidDid
            | Self::InvalidDidUrl
            | Self::InvalidDidDocument
            | Self::InvalidOptions
            | Self::NotFound
            | Self::MethodNotSupported
            | Self::FeatureNotSupported
            | Self::RepresentationNotSupported
            | Self::InternalError => format!("{DID_RESOLUTION_NAMESPACE}#{}", self.name()),
            Self::LatePublishing
            | Self::MissingUpdateData
            | Self::MissingGenesisDocument
            | Self::InvalidDidUpdate
            | Self::InvalidSignalData => format!("{METHOD_ERROR_NAMESPACE}#{}", self.name()),
            Self::ProofVerificationError
            | Self::ProofTransformationError
            | Self::ProofGenerationError => format!("{DATA_INTEGRITY_NAMESPACE}#{}", self.name()),
            Self::UnsupportedBeacon | Self::ResourceLimitExceeded => format!(
                "{CRATE_ERROR_NAMESPACE}#{}",
                self.name().to_ascii_lowercase()
            ),
        }
    }

    /// The problem-details `title`: a fixed summary, the same for every
    /// occurrence of the code (RFC 9457). For a did:btcr2 error it is the
    /// title the method's error registry gives; DID Resolution and VC Data
    /// Integrity give none, so their codes carry this crate's.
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
            Self::LatePublishing => "Late Publishing",
            Self::MissingUpdateData => "Missing Update Data",
            Self::MissingGenesisDocument => "Missing Genesis Document",
            Self::InvalidDidUpdate => "Invalid BTCR2 Update",
            Self::ProofVerificationError => "Proof verification error",
            Self::ProofTransformationError => "Proof transformation error",
            Self::ProofGenerationError => "Proof generation error",
            Self::UnsupportedBeacon => {
                "The DID document declares a beacon this resolver does not resolve"
            }
            Self::ResourceLimitExceeded => "Resource limit exceeded",
            Self::InvalidSignalData => "Invalid Beacon Signal Data",
        }
    }

    /// The DID Resolution code this code refines, as the method's error
    /// registry (did-btcr2/src/errors.md) declares it: `INVALID_DID_UPDATE`
    /// and `LATE_PUBLISHING` refine `INVALID_DID_DOCUMENT`, and
    /// `MISSING_GENESIS_DOCUMENT`, `MISSING_UPDATE_DATA` and
    /// `INVALID_SIGNAL_DATA` refine `INVALID_OPTIONS`. `None` for every other
    /// code.
    pub const fn refines(self) -> Option<ErrorCode> {
        match self {
            Self::InvalidDidUpdate | Self::LatePublishing => Some(Self::InvalidDidDocument),
            Self::MissingGenesisDocument | Self::MissingUpdateData | Self::InvalidSignalData => {
                Some(Self::InvalidOptions)
            }
            Self::InvalidDid
            | Self::InvalidDidUrl
            | Self::InvalidDidDocument
            | Self::InvalidOptions
            | Self::NotFound
            | Self::MethodNotSupported
            | Self::FeatureNotSupported
            | Self::RepresentationNotSupported
            | Self::InternalError
            | Self::ProofVerificationError
            | Self::ProofTransformationError
            | Self::ProofGenerationError
            | Self::UnsupportedBeacon
            | Self::ResourceLimitExceeded => None,
        }
    }
}

/// A failure that the did:btcr2 specification, DID Resolution or Data
/// Integrity gives an error code to: one value per failure.
///
/// Match on [`code()`](Self::code). The occurrence's own text is
/// [`detail()`](Self::detail), and the error that caused it, when there is
/// one, is [`source()`](std::error::Error::source). `Display` prints the own
/// detail only, never the source's text, so a printer that walks the source
/// chain shows each cause once; [`problem_details`](Self::problem_details)
/// joins the own detail and the cause chain into the wire `detail`.
///
/// The fields are private, so outside this crate a value cannot be built
/// with a struct literal: it is built through the constructor for its code,
/// such as [`invalid_did`](Self::invalid_did), and
/// [`with_source`](Self::with_source) attaches its cause. The example below
/// that does not compile pins the private fields.
///
/// ```compile_fail
/// use did_btcr2::error::{Btcr2Error, ErrorCode};
/// // The fields are private: a struct literal is refused outside this crate.
/// let _ = Btcr2Error {
///     code: ErrorCode::InvalidDid,
///     detail: "x".to_string(),
///     source: None,
/// };
/// ```
///
/// ```
/// use did_btcr2::error::{Btcr2Error, ErrorCode};
/// // Built through the constructor for its code.
/// let err = Btcr2Error::invalid_did("x");
/// assert_eq!(err.code(), ErrorCode::InvalidDid);
/// ```
#[derive(Debug)]
pub struct Btcr2Error {
    code: ErrorCode,
    detail: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Btcr2Error {
    /// An error with the given code and detail, and no source.
    fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            source: None,
        }
    }

    /// The spec error code this error reports.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The occurrence-specific detail, without the title and without the
    /// cause chain. For a missing update it is `update_hash=` followed by the
    /// lowercase hex of the update's hash.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// The same error, with `source` as its cause: returned by
    /// [`source()`](std::error::Error::source) and appended to the wire
    /// `detail`, never to `Display`.
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    /// The typed driver precondition behind an `INTERNAL_ERROR`: the
    /// [`DriverError`](crate::resolver::DriverError) this error's source is,
    /// when it is one, as [`std::io::Error::get_ref`] exposes an I/O error's
    /// inner error. `None` for every other error, including every spec
    /// failure about the DID.
    pub fn driver_error(&self) -> Option<&crate::resolver::DriverError> {
        self.source.as_deref()?.downcast_ref()
    }

    /// The own detail followed by `": "` and each source's `Display` down
    /// the chain: the wire `detail`, and the text an adapter that can only
    /// carry a message reports. Each source's text is cut to
    /// [`limits::SHOWN_CAUSE_CHARS`] characters: it can quote the input. The
    /// source itself is unchanged.
    pub(crate) fn rendered_detail(&self) -> String {
        let mut detail = self.detail.clone();
        let mut next = std::error::Error::source(self);
        while let Some(err) = next {
            detail.push_str(": ");
            detail.push_str(&limits::shown(&err.to_string(), limits::SHOWN_CAUSE_CHARS));
            next = err.source();
        }
        detail
    }

    /// The W3C DID Resolution problem-details object for this error: the
    /// code's `type` URI and `title`, and as `detail` the own detail followed
    /// by the cause chain, each cause after `": "`. A cause longer than 512
    /// characters is cut, marked with `…`;
    /// [`source()`](std::error::Error::source) has all of it.
    pub fn problem_details(&self) -> Value {
        json!({
            "type": self.code.type_uri(),
            "title": self.code.title(),
            "detail": self.rendered_detail(),
        })
    }

    /// An `INVALID_DID` error with the given detail.
    pub fn invalid_did(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidDid, detail)
    }

    /// An `INVALID_DID_URL` error with the given detail.
    pub fn invalid_did_url(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidDidUrl, detail)
    }

    /// An `INVALID_DID_DOCUMENT` error with the given detail.
    pub fn invalid_did_document(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidDidDocument, detail)
    }

    /// An `INVALID_OPTIONS` error with the given detail.
    pub fn invalid_options(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidOptions, detail)
    }

    /// A `NOT_FOUND` error with the given detail: the genesis document could
    /// not be retrieved, or the requested `versionId` lies past the end of
    /// the DID's history.
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, detail)
    }

    /// A `METHOD_NOT_SUPPORTED` error for a DID whose method is `method`;
    /// the detail is ``DID method `<method>` is not supported``, with a name
    /// longer than 128 characters cut and marked with `…`.
    pub fn method_not_supported(method: &str) -> Self {
        Self::new(
            ErrorCode::MethodNotSupported,
            format!(
                "DID method `{}` is not supported",
                limits::shown(method, limits::SHOWN_TEXT_CHARS)
            ),
        )
    }

    /// A `FEATURE_NOT_SUPPORTED` error with the given detail.
    pub fn feature_not_supported(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::FeatureNotSupported, detail)
    }

    /// A `REPRESENTATION_NOT_SUPPORTED` error with the given detail.
    pub fn representation_not_supported(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::RepresentationNotSupported, detail)
    }

    /// An `INTERNAL_ERROR` error with the given detail.
    pub fn internal_error(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, detail)
    }

    /// A `LATE_PUBLISHING` error with the given detail.
    pub fn late_publishing(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::LatePublishing, detail)
    }

    /// A `MISSING_UPDATE_DATA` error for the update whose JSON Document Hash
    /// is `update_hash`; the detail is `update_hash=` followed by the
    /// lowercase hex of the hash.
    pub fn missing_update_data(update_hash: Sha256Hash) -> Self {
        Self::new(
            ErrorCode::MissingUpdateData,
            format!("update_hash={}", hex::encode(update_hash.as_bytes())),
        )
    }

    /// A `MISSING_GENESIS_DOCUMENT` error for the `x1` DID whose
    /// `genesis_bytes` are `genesis_hash`; the detail is `genesis_bytes=`, the
    /// lowercase hex of the hash, and the sentence that the Genesis Document
    /// is in neither the sidecar nor available from CAS.
    pub fn missing_genesis_document(genesis_hash: Sha256Hash) -> Self {
        Self::new(
            ErrorCode::MissingGenesisDocument,
            format!(
                "genesis_bytes={}: the Genesis Document is in neither the sidecar nor available from CAS",
                hex::encode(genesis_hash.as_bytes())
            ),
        )
    }

    /// A `MISSING_UPDATE_DATA` error for the CAS Announcement whose JSON
    /// Document Hash is `map_update_hash`: in neither the sidecar nor the
    /// content the caller supplied (did-btcr2/src/operations/resolve.md:172).
    /// The detail is `map_update_hash=` followed by the lowercase hex of the hash.
    pub(crate) fn missing_cas_announcement(map_update_hash: Sha256Hash) -> Self {
        Self::new(
            ErrorCode::MissingUpdateData,
            format!(
                "map_update_hash={}",
                hex::encode(map_update_hash.as_bytes())
            ),
        )
    }

    /// A `MISSING_UPDATE_DATA` error for an SMT Beacon Signal whose root
    /// `smt_root` has no SMT Proof in the sidecar
    /// (did-btcr2/src/operations/resolve.md:179). The detail is `smt_root=`,
    /// the lowercase hex of the root, and the reason. When the sidecar held
    /// proofs ignored because their `id` does not decode
    /// (resolve.md:80-82) it counts them, since one may have been meant for this
    /// root (resolve.md:64 lets a resolver say which sidecar data went
    /// unused).
    pub(crate) fn missing_smt_proof(smt_root: Sha256Hash, ignored: usize) -> Self {
        let root = hex::encode(smt_root.as_bytes());
        let detail = match ignored {
            0 => format!("smt_root={root}: no SMT Proof in the sidecar has this id"),
            1 => format!(
                "smt_root={root}: no SMT Proof in the sidecar has this id; 1 proof in the sidecar was ignored because its id does not decode"
            ),
            n => format!(
                "smt_root={root}: no SMT Proof in the sidecar has this id; {n} proofs in the sidecar were ignored because their id does not decode"
            ),
        };
        Self::new(ErrorCode::MissingUpdateData, detail)
    }

    /// An `INVALID_SIGNAL_DATA` error for an SMT Beacon Signal none of whose
    /// `candidates` SMT Proofs under `smt_root` verifies for `did`
    /// (did-btcr2/src/operations/resolve.md:181). The cause is the first
    /// candidate's failure itself: the `SmtVerifyError` of a proof that does
    /// not verify, or the `SmtProofError` of a malformed one.
    pub(crate) fn unverified_smt_proof(
        smt_root: Sha256Hash,
        did: &Did,
        candidates: usize,
        first_failure: SmtCandidateFailure,
    ) -> Self {
        let root = hex::encode(smt_root.as_bytes());
        let did = did.encode();
        let detail = if candidates == 1 {
            format!("smt_root={root}: the SMT Proof for this root does not verify for {did}")
        } else {
            format!(
                "smt_root={root}: none of the {candidates} SMT Proofs for this root verifies for {did}; the first fails"
            )
        };
        let error = Self::invalid_signal_data(detail);
        match first_failure {
            SmtCandidateFailure::Malformed(cause) => error.with_source(cause),
            SmtCandidateFailure::Unverified(cause) => error.with_source(cause),
        }
    }

    /// An `INVALID_SIGNAL_DATA` error for an SMT Beacon Signal whose SMT
    /// Proofs under `smt_root` that verify for `did` announce different
    /// updates. did-btcr2/src/operations/resolve.md:80 keys the lookup table by decoded
    /// `id` and :175 retrieves one SMT Proof for the root; neither says which
    /// of two proofs under one `id` to take. Refusing keeps the result
    /// independent of the order of `smtProofs`.
    pub(crate) fn disagreeing_smt_proofs(smt_root: Sha256Hash, did: &Did) -> Self {
        Self::invalid_signal_data(format!(
            "smt_root={}: the SMT Proofs for this root that verify for {} announce different updates",
            hex::encode(smt_root.as_bytes()),
            did.encode()
        ))
    }

    /// An `INVALID_DID_UPDATE` error with the given detail.
    pub fn invalid_did_update(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidDidUpdate, detail)
    }

    /// A `PROOF_VERIFICATION_ERROR` error with the given detail.
    pub fn proof_verification_error(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProofVerificationError, detail)
    }

    /// A `PROOF_TRANSFORMATION_ERROR` error with the given detail.
    pub fn proof_transformation_error(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProofTransformationError, detail)
    }

    /// A `PROOF_GENERATION_ERROR` error with the given detail.
    pub fn proof_generation_error(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProofGenerationError, detail)
    }

    /// An `UNSUPPORTED_BEACON` error with the given detail: a beacon this
    /// resolver does not resolve. Its only producer is a document declaring
    /// one Beacon Address under two beacon types.
    pub fn unsupported_beacon(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnsupportedBeacon, detail)
    }

    /// A `RESOURCE_LIMIT_EXCEEDED` error with the given detail: a resolution
    /// past a resolver limit (the beacon cap or the per-resolve request
    /// budget), or a create or update this implementation refuses so that it
    /// never produces a DID or an update its own resolver will not resolve.
    /// Implementation policy, never a statement that the DID is invalid.
    pub fn resource_limit_exceeded(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::ResourceLimitExceeded, detail)
    }

    /// An `INVALID_SIGNAL_DATA` error with the given detail.
    pub fn invalid_signal_data(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidSignalData, detail)
    }

    /// A `LATE_PUBLISHING` error for a duplicate update whose hash differs
    /// from the one already applied at its version.
    pub(crate) fn late_publishing_mismatch(
        found_hash: Sha256Hash,
        expected_hash: Sha256Hash,
    ) -> Self {
        Self::late_publishing(format!(
            "found hash `{}`, expected `{}`",
            hex::encode(found_hash.as_bytes()),
            hex::encode(expected_hash.as_bytes()),
        ))
    }
}

/// The error's own detail only; the cause is [`source()`](std::error::Error::source).
impl std::fmt::Display for Btcr2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for Btcr2Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

/// A driver precondition is an `INTERNAL_ERROR` whose source is the typed
/// [`DriverError`](crate::resolver::DriverError): the caller driving the
/// resolver did not follow its request protocol, which says nothing about
/// the DID. [`Btcr2Error::driver_error`] gives the typed value back.
impl From<crate::resolver::DriverError> for Btcr2Error {
    fn from(err: crate::resolver::DriverError) -> Self {
        Self::internal_error("the driver did not follow the resolver's request protocol")
            .with_source(err)
    }
}

/// Classify a DID-identifier parse or encode failure: an unsupported method
/// is `METHOD_NOT_SUPPORTED` whose detail is the sentence
/// ``DID method `<name>` is not supported``, with no source (the sentence is
/// the whole cause); everything else (a malformed
/// DID, a DID URL where a DID is required, a bad Bech32m payload, an
/// out-of-range network) is `INVALID_DID`, with the parser's failure as its
/// source, so the wire detail names the cause after the own detail.
impl From<crate::identifier::Error> for Btcr2Error {
    fn from(err: crate::identifier::Error) -> Self {
        match err {
            crate::identifier::Error::MethodNotSupported(method) => {
                Self::method_not_supported(&method)
            }
            other => Self::invalid_did("the DID is malformed").with_source(other),
        }
    }
}

/// Assert that `err` keeps a `C` as its direct cause, and return it: the
/// cause is [`source()`](std::error::Error::source), the wire detail is the
/// own detail followed by `": "` and the cause's chain, and `Display` does
/// not repeat the cause's text.
#[cfg(test)]
pub(crate) fn assert_keeps_cause<C: std::error::Error + 'static>(err: &Btcr2Error) -> &C {
    let cause = std::error::Error::source(err)
        .and_then(|source| source.downcast_ref::<C>())
        .unwrap_or_else(|| {
            panic!(
                "the source is not a {}: {err:?}",
                std::any::type_name::<C>()
            )
        });
    let rendered = err.rendered_detail();
    assert!(
        rendered.starts_with(&format!("{}: {cause}", err.detail())),
        "the wire detail is the own detail, then the cause: {rendered}"
    );
    assert!(
        !err.to_string().contains(&cause.to_string()),
        "Display repeats its source: {err}"
    );
    cause
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smt::{SmtProofError, SmtVerifyError};

    /// The constructor of every code that takes a detail string, with the
    /// code it builds and that code's wire `type` URI and `title`, as
    /// literals. `MISSING_UPDATE_DATA` and `MISSING_GENESIS_DOCUMENT` take a
    /// hash and `METHOD_NOT_SUPPORTED` the method name; all three are checked
    /// on their own.
    type Constructor = fn(String) -> Btcr2Error;
    const CONSTRUCTORS: [(Constructor, ErrorCode, &str, &str); 16] = [
        (
            Btcr2Error::invalid_did,
            ErrorCode::InvalidDid,
            "https://www.w3.org/ns/did#INVALID_DID",
            "An invalid DID was detected during DID Resolution",
        ),
        (
            Btcr2Error::invalid_did_url,
            ErrorCode::InvalidDidUrl,
            "https://www.w3.org/ns/did#INVALID_DID_URL",
            "An invalid DID URL was detected during DID URL dereferencing",
        ),
        (
            Btcr2Error::invalid_did_document,
            ErrorCode::InvalidDidDocument,
            "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
            "The DID document was malformed",
        ),
        (
            Btcr2Error::invalid_options,
            ErrorCode::InvalidOptions,
            "https://www.w3.org/ns/did#INVALID_OPTIONS",
            "One or more resolution options are invalid",
        ),
        (
            Btcr2Error::not_found,
            ErrorCode::NotFound,
            "https://www.w3.org/ns/did#NOT_FOUND",
            "The DID document was not found",
        ),
        (
            Btcr2Error::feature_not_supported,
            ErrorCode::FeatureNotSupported,
            "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED",
            "A requested feature is not supported by this resolver",
        ),
        (
            Btcr2Error::representation_not_supported,
            ErrorCode::RepresentationNotSupported,
            "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED",
            "The requested DID document representation is not supported",
        ),
        (
            Btcr2Error::internal_error,
            ErrorCode::InternalError,
            "https://www.w3.org/ns/did#INTERNAL_ERROR",
            "An internal error occurred during DID Resolution",
        ),
        (
            Btcr2Error::late_publishing,
            ErrorCode::LatePublishing,
            "https://btcr2.dev/ns#LATE_PUBLISHING",
            "Late Publishing",
        ),
        (
            Btcr2Error::invalid_did_update,
            ErrorCode::InvalidDidUpdate,
            "https://btcr2.dev/ns#INVALID_DID_UPDATE",
            "Invalid BTCR2 Update",
        ),
        (
            Btcr2Error::proof_verification_error,
            ErrorCode::ProofVerificationError,
            "https://w3id.org/security#PROOF_VERIFICATION_ERROR",
            "Proof verification error",
        ),
        (
            Btcr2Error::proof_transformation_error,
            ErrorCode::ProofTransformationError,
            "https://w3id.org/security#PROOF_TRANSFORMATION_ERROR",
            "Proof transformation error",
        ),
        (
            Btcr2Error::proof_generation_error,
            ErrorCode::ProofGenerationError,
            "https://w3id.org/security#PROOF_GENERATION_ERROR",
            "Proof generation error",
        ),
        (
            Btcr2Error::unsupported_beacon,
            ErrorCode::UnsupportedBeacon,
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#unsupported_beacon",
            "The DID document declares a beacon this resolver does not resolve",
        ),
        (
            Btcr2Error::resource_limit_exceeded,
            ErrorCode::ResourceLimitExceeded,
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded",
            "Resource limit exceeded",
        ),
        (
            Btcr2Error::invalid_signal_data,
            ErrorCode::InvalidSignalData,
            "https://btcr2.dev/ns#INVALID_SIGNAL_DATA",
            "Invalid Beacon Signal Data",
        ),
    ];

    /// One error of every code, each with the detail `x` (the method `x` for
    /// an unsupported method, the all-zero hash for a missing update or
    /// Genesis Document).
    fn one_of_every_code() -> Vec<Btcr2Error> {
        let mut all: Vec<Btcr2Error> = CONSTRUCTORS
            .iter()
            .map(|(construct, ..)| construct("x".to_string()))
            .collect();
        all.push(Btcr2Error::method_not_supported("x"));
        all.push(Btcr2Error::missing_update_data(Sha256Hash::from([0u8; 32])));
        all.push(Btcr2Error::missing_genesis_document(Sha256Hash::from(
            [0u8; 32],
        )));
        all
    }

    /// Every code has a constructor that builds an error of that code with
    /// the given detail and no source, whose problem-details object is the
    /// code's `type` and `title`, byte for byte, and the detail.
    #[test]
    fn every_code_has_a_constructor_reporting_its_code_and_detail() {
        for (construct, code, type_uri, title) in CONSTRUCTORS {
            let err = construct("d".to_string());
            assert_eq!(err.code(), code, "{err:?}");
            assert_eq!(err.detail(), "d", "{err:?}");
            assert!(std::error::Error::source(&err).is_none(), "{err:?}");
            assert_eq!(
                err.problem_details(),
                json!({ "type": type_uri, "title": title, "detail": "d" }),
                "{err:?}"
            );
        }

        // A constructor takes any `Into<String>`.
        assert_eq!(Btcr2Error::invalid_did("x").detail(), "x");

        let err = Btcr2Error::missing_update_data(Sha256Hash::from([0xab; 32]));
        assert_eq!(err.code(), ErrorCode::MissingUpdateData);
        assert_eq!(err.detail(), format!("update_hash={}", "ab".repeat(32)));
        assert_eq!(
            err.problem_details(),
            json!({
                "type": "https://btcr2.dev/ns#MISSING_UPDATE_DATA",
                "title": "Missing Update Data",
                "detail": format!("update_hash={}", "ab".repeat(32)),
            })
        );

        let err = Btcr2Error::missing_genesis_document(Sha256Hash::from([0xab; 32]));
        let detail = format!(
            "genesis_bytes={}: the Genesis Document is in neither the sidecar nor available from CAS",
            "ab".repeat(32)
        );
        assert_eq!(err.code(), ErrorCode::MissingGenesisDocument);
        assert_eq!(err.detail(), detail);
        assert!(std::error::Error::source(&err).is_none(), "{err:?}");
        assert_eq!(
            err.problem_details(),
            json!({
                "type": "https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT",
                "title": "Missing Genesis Document",
                "detail": detail,
            })
        );

        let err = Btcr2Error::method_not_supported("d");
        assert_eq!(err.code(), ErrorCode::MethodNotSupported);
        assert!(std::error::Error::source(&err).is_none(), "{err:?}");
        assert_eq!(
            err.problem_details(),
            json!({
                "type": "https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED",
                "title": "The DID method is not supported",
                "detail": "DID method `d` is not supported",
            })
        );

        let mut covered: Vec<ErrorCode> = CONSTRUCTORS.iter().map(|(_, code, ..)| *code).collect();
        covered.push(ErrorCode::MethodNotSupported);
        covered.push(ErrorCode::MissingUpdateData);
        covered.push(ErrorCode::MissingGenesisDocument);
        for code in ErrorCode::ALL {
            assert_eq!(
                covered.iter().filter(|c| *c == code).count(),
                1,
                "{code:?} has exactly one constructor here"
            );
        }
        assert_eq!(covered.len(), ErrorCode::ALL.len());
    }

    /// A cause that quotes the input is cut in the wire detail, and the typed
    /// source still has all of it: here serde_json's refusal of a JSON Patch
    /// operation whose `op` is 5000 characters long.
    #[test]
    fn a_long_cause_is_cut_and_keeps_its_typed_source() {
        let long = "o".repeat(5000);
        let refused =
            serde_json::from_value::<json_patch::Patch>(json!([{ "op": long, "path": "/a" }]))
                .expect_err("no such operation");
        let whole = refused.to_string();
        assert!(whole.contains(&long), "serde_json quotes the operation");

        let err = Btcr2Error::invalid_did_update("the update is invalid")
            .with_source(crate::update::Error::Json(refused));
        let first: String = whole.chars().take(limits::SHOWN_CAUSE_CHARS).collect();
        assert_eq!(
            err.problem_details()["detail"],
            format!("the update is invalid: the update's JSON is malformed: {first}…")
        );
        let source = crate::update::update_cause(&err);
        let crate::update::Error::Json(json) = source else {
            panic!("the source is serde_json's refusal: {source:?}");
        };
        assert_eq!(json.to_string(), whole);
    }

    /// A cause of exactly the limit is shown whole.
    #[test]
    fn a_cause_of_exactly_the_limit_is_not_cut() {
        let text = "c".repeat(limits::SHOWN_CAUSE_CHARS);
        let err = Btcr2Error::internal_error("d").with_source(std::io::Error::other(text.clone()));
        assert_eq!(err.rendered_detail(), format!("d: {text}"));
    }

    /// The duplicate-mismatch constructor is `LATE_PUBLISHING`, naming both
    /// hashes in its detail.
    #[test]
    fn late_publishing_mismatch_names_both_hashes() {
        let err = Btcr2Error::late_publishing_mismatch(
            Sha256Hash::from([1; 32]),
            Sha256Hash::from([2; 32]),
        );
        assert_eq!(err.code(), ErrorCode::LatePublishing);
        assert_eq!(
            err.detail(),
            format!(
                "found hash `{}`, expected `{}`",
                "01".repeat(32),
                "02".repeat(32)
            )
        );
    }

    /// A CAS Announcement in neither the sidecar nor the caller's content is
    /// `MISSING_UPDATE_DATA` (did-btcr2/src/operations/resolve.md:172), its
    /// detail naming the announcement's hash.
    #[test]
    fn missing_cas_announcement_names_the_map_update_hash() {
        let err = Btcr2Error::missing_cas_announcement(Sha256Hash::from([0xab; 32]));
        assert_eq!(err.code(), ErrorCode::MissingUpdateData);
        assert_eq!(err.detail(), format!("map_update_hash={}", "ab".repeat(32)));
    }

    /// The DID the SMT error tests name: the shared SMT test DID.
    fn smt_test_did() -> Did {
        crate::test_support::smt::QGPAKAW4_DID
            .parse::<Did>()
            .expect("the regtest k1 qgpakaw4 DID parses")
    }

    /// An SMT root with no proof is `MISSING_UPDATE_DATA`
    /// (did-btcr2/src/operations/resolve.md:179), its detail naming the root
    /// and, when there were any, counting the proofs ignored because their
    /// `id` does not decode (resolve.md:80-82), in the singular for one.
    #[test]
    fn missing_smt_proof_names_the_root_and_counts_ignored_proofs() {
        let root = Sha256Hash::from([0xab; 32]);
        let hex = "ab".repeat(32);
        let none = Btcr2Error::missing_smt_proof(root, 0);
        assert_eq!(none.code(), ErrorCode::MissingUpdateData);
        assert_eq!(
            none.detail(),
            format!("smt_root={hex}: no SMT Proof in the sidecar has this id")
        );
        assert!(std::error::Error::source(&none).is_none());

        let one = Btcr2Error::missing_smt_proof(root, 1);
        assert_eq!(one.code(), ErrorCode::MissingUpdateData);
        assert_eq!(
            one.detail(),
            format!(
                "smt_root={hex}: no SMT Proof in the sidecar has this id; 1 proof in the sidecar was ignored because its id does not decode"
            )
        );

        let two = Btcr2Error::missing_smt_proof(root, 2);
        assert_eq!(two.code(), ErrorCode::MissingUpdateData);
        assert_eq!(
            two.detail(),
            format!(
                "smt_root={hex}: no SMT Proof in the sidecar has this id; 2 proofs in the sidecar were ignored because their id does not decode"
            )
        );
    }

    /// SMT Proofs under a root none of which verifies for the DID are
    /// `INVALID_SIGNAL_DATA` (did-btcr2/src/operations/resolve.md:181): one
    /// candidate is named as such, several are counted, and the first
    /// failure is the cause.
    #[test]
    fn unverified_smt_proof_names_the_root_and_the_did_and_keeps_the_cause() {
        let root = Sha256Hash::from([0xab; 32]);
        let hex = "ab".repeat(32);
        let did = smt_test_did();

        let one = Btcr2Error::unverified_smt_proof(
            root,
            &did,
            1,
            SmtCandidateFailure::Unverified(SmtVerifyError::RootMismatch),
        );
        assert_eq!(one.code(), ErrorCode::InvalidSignalData);
        assert_eq!(
            one.detail(),
            format!(
                "smt_root={hex}: the SMT Proof for this root does not verify for {}",
                did.encode()
            )
        );
        assert_eq!(
            one.rendered_detail(),
            format!(
                "smt_root={hex}: the SMT Proof for this root does not verify for {}: the SMT Proof's computed root is not its id",
                did.encode()
            )
        );
        assert_eq!(
            assert_keeps_cause::<SmtVerifyError>(&one),
            &SmtVerifyError::RootMismatch
        );

        let three = Btcr2Error::unverified_smt_proof(
            root,
            &did,
            3,
            SmtCandidateFailure::Unverified(SmtVerifyError::UpdateIdLength { len: 31 }),
        );
        assert_eq!(three.code(), ErrorCode::InvalidSignalData);
        assert_eq!(
            three.detail(),
            format!(
                "smt_root={hex}: none of the 3 SMT Proofs for this root verifies for {}; the first fails",
                did.encode()
            )
        );
        assert_eq!(
            three.rendered_detail(),
            format!(
                "smt_root={hex}: none of the 3 SMT Proofs for this root verifies for {}; the first fails: the SMT Proof's updateId decodes to 31 bytes, not 32",
                did.encode()
            )
        );
        assert_eq!(
            assert_keeps_cause::<SmtVerifyError>(&three),
            &SmtVerifyError::UpdateIdLength { len: 31 }
        );

        let malformed = Btcr2Error::unverified_smt_proof(
            root,
            &did,
            1,
            SmtCandidateFailure::Malformed(SmtProofError::HashesNotAnArray),
        );
        assert_eq!(malformed.code(), ErrorCode::InvalidSignalData);
        assert_eq!(malformed.detail(), one.detail());
        assert_eq!(
            assert_keeps_cause::<SmtProofError>(&malformed),
            &SmtProofError::HashesNotAnArray
        );
    }

    /// Verifying SMT Proofs under one root that announce different updates
    /// are `INVALID_SIGNAL_DATA`, naming the root and the DID, with no cause.
    #[test]
    fn disagreeing_smt_proofs_names_the_root_and_the_did() {
        let did = smt_test_did();
        let err = Btcr2Error::disagreeing_smt_proofs(Sha256Hash::from([0xab; 32]), &did);
        assert_eq!(err.code(), ErrorCode::InvalidSignalData);
        assert_eq!(
            err.detail(),
            format!(
                "smt_root={}: the SMT Proofs for this root that verify for {} announce different updates",
                "ab".repeat(32),
                did.encode()
            )
        );
        assert!(std::error::Error::source(&err).is_none());
    }

    /// `Display` is the error's own detail, for every code: never the title,
    /// and never its source's text, so a printer that walks the source chain
    /// shows each cause once. The cause is `source()`, and the wire `detail`
    /// carries it after the own detail.
    #[test]
    fn display_is_the_own_detail_and_never_the_source() {
        let err = Btcr2Error::invalid_did_document("outer")
            .with_source(std::io::Error::other("inner cause"));
        assert_eq!(err.to_string(), "outer");
        assert!(!err.to_string().contains("inner cause"), "{err}");
        assert_eq!(
            std::error::Error::source(&err)
                .expect("the cause is the source")
                .to_string(),
            "inner cause"
        );
        assert_eq!(err.problem_details()["detail"], "outer: inner cause");

        // A chain printer: each error's Display, down the source chain.
        let printed: Vec<String> =
            std::iter::successors(Some(&err as &(dyn std::error::Error + 'static)), |e| {
                e.source()
            })
            .map(ToString::to_string)
            .collect();
        assert_eq!(printed, ["outer", "inner cause"]);

        for err in one_of_every_code() {
            assert_eq!(err.to_string(), err.detail(), "{err:?}");
            assert!(
                !err.to_string().contains(err.code().title()),
                "Display does not repeat the title: {err:?}"
            );
        }
    }

    /// The wire `detail` is the own detail followed by `": "` and each
    /// source's `Display` down the chain; the `type` and `title` stay the
    /// code's, whatever the cause. With no source the detail is the own
    /// detail alone.
    #[test]
    fn problem_details_joins_the_cause_chain() {
        let err = Btcr2Error::invalid_did("a")
            .with_source(Btcr2Error::internal_error("b").with_source(std::io::Error::other("c")));
        assert_eq!(err.to_string(), "a");
        assert_eq!(
            err.problem_details(),
            json!({
                "type": "https://www.w3.org/ns/did#INVALID_DID",
                "title": "An invalid DID was detected during DID Resolution",
                "detail": "a: b: c",
            })
        );
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDid,
            "the source's code is not taken"
        );

        let bare = Btcr2Error::invalid_did("a");
        assert_eq!(bare.problem_details()["detail"], "a");
    }

    /// `UNSUPPORTED_BEACON` carries this crate's own code, defined in its
    /// `ERRORS.md`, and the arm-naming message.
    #[test]
    fn unsupported_problem_details_carries_provisional_code_and_detail() {
        let message = "beacon address bcrt1qexample is declared as both SingletonBeacon and SMTBeacon; which type reads its signals is not specified";
        let details = Btcr2Error::unsupported_beacon(message).problem_details();
        assert_eq!(
            details["type"],
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#unsupported_beacon",
        );
        assert_eq!(details["detail"], message);
    }

    /// `RESOURCE_LIMIT_EXCEEDED` is resolver policy, this crate's own code: the
    /// `type` points at its definition in `ERRORS.md`, the `title` is the
    /// fixed summary, and the
    /// `detail` and `Display` name the limit and its value.
    #[test]
    fn resource_limit_exceeded_problem_details_carries_code_and_detail() {
        let message = "the DID document declares 33 beacons; this resolver processes at most 32";
        let err = Btcr2Error::resource_limit_exceeded(message);
        let details = err.problem_details();
        assert_eq!(
            details["type"],
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded",
        );
        assert_eq!(details["title"], "Resource limit exceeded");
        assert_eq!(details["detail"], message);
        assert_eq!(err.to_string(), message);
    }

    /// `NOT_FOUND` is DID Resolution's code, in the `https://www.w3.org/ns/did`
    /// namespace, with a fixed title; the `detail` says what was not found,
    /// such as a `versionId` past the DID's history.
    #[test]
    fn not_found_problem_details_shape() {
        let message = "versionId 5 was requested but the DID's history ends at version 3";
        let err = Btcr2Error::not_found(message);
        let details = err.problem_details();
        assert_eq!(details["type"], "https://www.w3.org/ns/did#NOT_FOUND");
        assert_eq!(details["detail"], message);
        assert_eq!(details["title"], "The DID document was not found");
        assert_eq!(err.to_string(), message);
    }

    /// `METHOD_NOT_SUPPORTED`: the standard type, a fixed `title`, and the
    /// sentence naming the method as `detail` and as `Display`.
    #[test]
    fn method_not_supported_problem_details_shape() {
        let err = Btcr2Error::method_not_supported("example");
        let d = err.problem_details();
        assert_eq!(d["type"], "https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED");
        assert_eq!(d["title"], "The DID method is not supported");
        assert_eq!(d["detail"], "DID method `example` is not supported");
        assert_eq!(err.to_string(), "DID method `example` is not supported");
    }

    /// The identifier parser's failures fold into the resolution vocabulary:
    /// an unsupported method is `METHOD_NOT_SUPPORTED` whose detail is the
    /// sentence naming it, with no source; every other failure (malformed syntax, a DID URL where a DID is
    /// required, a payload-level failure) is `INVALID_DID` with its own
    /// detail and the parser's failure as source, rendered after it on the
    /// wire and never in `Display`.
    #[test]
    fn identifier_errors_bridge_to_the_resolution_vocabulary() {
        use crate::identifier::Error as IdError;
        use std::error::Error as _;

        let err = Btcr2Error::from(IdError::MethodNotSupported("btc1".into()));
        assert_eq!(err.code(), ErrorCode::MethodNotSupported, "{err:?}");
        assert_eq!(err.detail(), "DID method `btc1` is not supported");
        assert!(err.source().is_none(), "the sentence is the whole cause");
        assert_eq!(
            err.problem_details()["detail"],
            "DID method `btc1` is not supported"
        );

        let err = Btcr2Error::from(IdError::InvalidDidFormat("x".into()));
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");
        assert_eq!(err.detail(), "the DID is malformed");
        assert_eq!(err.to_string(), "the DID is malformed");
        assert!(
            matches!(
                err.source().and_then(|s| s.downcast_ref::<IdError>()),
                Some(IdError::InvalidDidFormat(m)) if m == "x"
            ),
            "the parser's failure is the source: {err:?}"
        );
        let details = err.problem_details();
        assert_eq!(details["type"], "https://www.w3.org/ns/did#INVALID_DID");
        assert_eq!(
            details["detail"],
            "the DID is malformed: invalid DID format: x"
        );

        let err = Btcr2Error::from(IdError::DidUrl);
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDid,
            "a DID URL where a DID is required: {err:?}"
        );
        assert!(err.source().is_some(), "{err:?}");

        let err = Btcr2Error::from(IdError::InvalidGenesisLength(31, 32));
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDid,
            "a genesis hash of the wrong length: {err:?}"
        );
    }

    /// End to end through `Did::from_str`: a malformed DID is `INVALID_DID`
    /// and a well-formed DID of another method is `METHOD_NOT_SUPPORTED` —
    /// the two inputs the W3C resolution suite sends.
    #[test]
    fn suite_inputs_split_into_invalid_did_and_method_not_supported() {
        use crate::identifier::Did;

        let err = "did:example"
            .parse::<Did>()
            .expect_err("did:example is not a DID");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "did:example: {err:?}");

        let err = "did:unsupported:123456789abcdefghi"
            .parse::<Did>()
            .expect_err("another method is not resolved here");
        assert_eq!(err.code(), ErrorCode::MethodNotSupported, "{err:?}");
        assert_eq!(err.detail(), "DID method `unsupported` is not supported");
    }

    /// Through `Did::from_str`, the DID syntax is checked first, then the
    /// method, and only then is the method-specific id decoded: an uppercase
    /// method name and a `%` that is not a pct-encoded triplet are not DID
    /// syntax (`INVALID_DID`), and a DID of another method is
    /// `METHOD_NOT_SUPPORTED` although its method-specific id is not bech32.
    #[test]
    fn the_did_syntax_and_method_are_checked_before_decoding() {
        use crate::identifier::Did;

        let cases = [
            (
                "did:BTCR2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6",
                ErrorCode::InvalidDid,
            ),
            ("did:btc1:not-bech32", ErrorCode::MethodNotSupported),
            ("did:btcr2:k1%zz", ErrorCode::InvalidDid),
        ];
        for (input, code) in cases {
            let err = input.parse::<Did>().expect_err(input);
            assert_eq!(err.code(), code, "{input}: {err:?}");
        }
    }

    /// Pins the wire `type` of the did:btcr2 errors the method's error
    /// registry names (did-btcr2/src/errors.md:14) plus the
    /// empty-service-genesis `INVALID_DID_DOCUMENT`. Asserting the full
    /// string tripwires both a wrong namespace and a drifted code name: in
    /// particular this is what fails if `LATE_PUBLISHING` ever regresses to
    /// the old `LATE_PUBLISHING_ERROR` string, or if a method code slips back
    /// to the retired `btc1.dev` host or the `@context` URL.
    #[test]
    fn error_wire_codes_match_spec_registry() {
        let cases: [(Btcr2Error, &str); 6] = [
            (
                Btcr2Error::invalid_did_update("bad update"),
                "https://btcr2.dev/ns#INVALID_DID_UPDATE",
            ),
            (
                Btcr2Error::late_publishing("late"),
                "https://btcr2.dev/ns#LATE_PUBLISHING",
            ),
            (
                Btcr2Error::missing_update_data(Sha256Hash::from([0u8; 32])),
                "https://btcr2.dev/ns#MISSING_UPDATE_DATA",
            ),
            (
                Btcr2Error::missing_genesis_document(Sha256Hash::from([0u8; 32])),
                "https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT",
            ),
            (
                Btcr2Error::invalid_signal_data("bad signal data"),
                "https://btcr2.dev/ns#INVALID_SIGNAL_DATA",
            ),
            (
                Btcr2Error::invalid_did_document("bad genesis"),
                "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
            ),
        ];
        for (err, expected_type) in cases {
            assert_eq!(
                err.problem_details()["type"],
                expected_type,
                "wire type mismatch for {err:?}"
            );
        }
    }

    /// Every code's `type` is in one of the four namespaces: DID
    /// Resolution's, the did:btcr2 errors', VC Data Integrity's or this
    /// crate's `ERRORS.md`. None names the retired `btc1.dev` host or the
    /// document `@context` URL the method errors once used.
    #[test]
    fn no_problem_details_type_names_the_retired_host() {
        const ALLOWED: [&str; 4] = [
            "https://www.w3.org/ns/did#",
            "https://btcr2.dev/ns#",
            "https://w3id.org/security#",
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#",
        ];
        let all = one_of_every_code();
        assert_eq!(all.len(), ErrorCode::ALL.len(), "one error of every code");
        for err in all {
            let ty = err.problem_details()["type"]
                .as_str()
                .expect("type is a string")
                .to_string();
            assert!(
                ALLOWED.iter().any(|prefix| ty.starts_with(prefix)),
                "{err:?} emits {ty}"
            );
            assert!(
                !ty.starts_with("https://btcr2.dev/context/v1#") && !ty.contains("btc1.dev"),
                "{err:?} emits the retired {ty}"
            );
        }
    }

    /// The `Display` of a missing update and of an unsupported beacon arm is
    /// one concise line with no internal commentary: no spec `file:line`
    /// references, no provisional, milestone or deferral notes, and no
    /// sibling code names.
    #[test]
    fn swept_variants_display_is_clean() {
        let missing = Btcr2Error::missing_update_data(Sha256Hash::from([0u8; 32])).to_string();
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
                "MISSING_UPDATE_DATA Display leaked `{banned}`: {missing:?}",
            );
        }
        assert!(!missing.is_empty(), "MISSING_UPDATE_DATA Display is empty");
        assert!(
            !missing.contains('\n'),
            "MISSING_UPDATE_DATA Display should be a single line: {missing:?}",
        );

        let unsupported = Btcr2Error::unsupported_beacon("x").to_string();
        for banned in ["PROVISIONAL", "M2", "deferred"] {
            assert!(
                !unsupported.contains(banned),
                "UNSUPPORTED_BEACON Display leaked `{banned}`: {unsupported:?}",
            );
        }
        assert!(
            !unsupported.is_empty(),
            "UNSUPPORTED_BEACON Display is empty"
        );
        assert!(
            !unsupported.contains('\n'),
            "UNSUPPORTED_BEACON Display should be a single line: {unsupported:?}",
        );
    }

    /// The full wire `type` URI and `title` of every code, as literals: a
    /// drifted name, namespace or title fails here. Each `type` is the
    /// namespace of the specification that defines the code, `#`, and the
    /// code's wire name, lowercased for the codes this crate owns.
    #[test]
    fn error_code_wire_strings_are_pinned() {
        const W3C: &str = "https://www.w3.org/ns/did#";
        const NS: &str = "https://btcr2.dev/ns#";
        const DI: &str = "https://w3id.org/security#";
        const OWN: &str = "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#";
        let table: [(ErrorCode, &str, &str); 19] = [
            (
                ErrorCode::InvalidDid,
                "https://www.w3.org/ns/did#INVALID_DID",
                "An invalid DID was detected during DID Resolution",
            ),
            (
                ErrorCode::InvalidDidUrl,
                "https://www.w3.org/ns/did#INVALID_DID_URL",
                "An invalid DID URL was detected during DID URL dereferencing",
            ),
            (
                ErrorCode::InvalidDidDocument,
                "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
                "The DID document was malformed",
            ),
            (
                ErrorCode::InvalidOptions,
                "https://www.w3.org/ns/did#INVALID_OPTIONS",
                "One or more resolution options are invalid",
            ),
            (
                ErrorCode::NotFound,
                "https://www.w3.org/ns/did#NOT_FOUND",
                "The DID document was not found",
            ),
            (
                ErrorCode::MethodNotSupported,
                "https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED",
                "The DID method is not supported",
            ),
            (
                ErrorCode::FeatureNotSupported,
                "https://www.w3.org/ns/did#FEATURE_NOT_SUPPORTED",
                "A requested feature is not supported by this resolver",
            ),
            (
                ErrorCode::RepresentationNotSupported,
                "https://www.w3.org/ns/did#REPRESENTATION_NOT_SUPPORTED",
                "The requested DID document representation is not supported",
            ),
            (
                ErrorCode::InternalError,
                "https://www.w3.org/ns/did#INTERNAL_ERROR",
                "An internal error occurred during DID Resolution",
            ),
            (
                ErrorCode::LatePublishing,
                "https://btcr2.dev/ns#LATE_PUBLISHING",
                "Late Publishing",
            ),
            (
                ErrorCode::MissingUpdateData,
                "https://btcr2.dev/ns#MISSING_UPDATE_DATA",
                "Missing Update Data",
            ),
            (
                ErrorCode::MissingGenesisDocument,
                "https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT",
                "Missing Genesis Document",
            ),
            (
                ErrorCode::InvalidDidUpdate,
                "https://btcr2.dev/ns#INVALID_DID_UPDATE",
                "Invalid BTCR2 Update",
            ),
            (
                ErrorCode::ProofVerificationError,
                "https://w3id.org/security#PROOF_VERIFICATION_ERROR",
                "Proof verification error",
            ),
            (
                ErrorCode::ProofTransformationError,
                "https://w3id.org/security#PROOF_TRANSFORMATION_ERROR",
                "Proof transformation error",
            ),
            (
                ErrorCode::ProofGenerationError,
                "https://w3id.org/security#PROOF_GENERATION_ERROR",
                "Proof generation error",
            ),
            (
                ErrorCode::UnsupportedBeacon,
                "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#unsupported_beacon",
                "The DID document declares a beacon this resolver does not resolve",
            ),
            (
                ErrorCode::ResourceLimitExceeded,
                "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded",
                "Resource limit exceeded",
            ),
            (
                ErrorCode::InvalidSignalData,
                "https://btcr2.dev/ns#INVALID_SIGNAL_DATA",
                "Invalid Beacon Signal Data",
            ),
        ];
        let mut per_namespace = [0usize; 4];
        for (code, type_uri, title) in table {
            assert_eq!(code.type_uri(), type_uri, "{code:?}");
            assert_eq!(code.title(), title, "{code:?}");
            let (namespace, fragment) = type_uri
                .split_once('#')
                .map(|(ns, fragment)| (format!("{ns}#"), fragment))
                .expect("every type URI has a fragment");
            let slot = [W3C, NS, DI, OWN]
                .iter()
                .position(|known| *known == namespace)
                .unwrap_or_else(|| panic!("{code:?} is in no known namespace: {type_uri}"));
            per_namespace[slot] += 1;
            if namespace == OWN {
                assert_eq!(fragment, code.name().to_ascii_lowercase(), "{code:?}");
            } else {
                assert_eq!(fragment, code.name(), "{code:?}");
            }
        }
        assert_eq!(
            per_namespace,
            [9, 5, 3, 2],
            "codes per namespace: DID Resolution, did:btcr2, VC Data Integrity, this crate"
        );
        let pinned: Vec<ErrorCode> = table.iter().map(|(code, ..)| *code).collect();
        assert_eq!(
            pinned,
            ErrorCode::ALL,
            "the table pins every code once, in order"
        );
        assert_eq!(
            ErrorCode::LatePublishing.type_uri(),
            "https://btcr2.dev/ns#LATE_PUBLISHING"
        );
        assert_eq!(
            ErrorCode::ProofVerificationError.type_uri(),
            "https://w3id.org/security#PROOF_VERIFICATION_ERROR"
        );
        assert_eq!(
            ErrorCode::ResourceLimitExceeded.type_uri(),
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded"
        );
        assert_eq!(
            ErrorCode::InvalidDidUrl.type_uri(),
            "https://www.w3.org/ns/did#INVALID_DID_URL"
        );
    }

    /// The five refinements the method's error registry declares, and none
    /// for any other code.
    #[test]
    fn error_code_refinements_follow_the_method_registry() {
        let refined = [
            (ErrorCode::InvalidDidUpdate, ErrorCode::InvalidDidDocument),
            (ErrorCode::LatePublishing, ErrorCode::InvalidDidDocument),
            (ErrorCode::MissingUpdateData, ErrorCode::InvalidOptions),
            (ErrorCode::MissingGenesisDocument, ErrorCode::InvalidOptions),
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
        assert_eq!(unrefined.len(), ErrorCode::ALL.len() - refined.len());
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
                ErrorCode::LatePublishing => 9,
                ErrorCode::MissingUpdateData => 10,
                ErrorCode::MissingGenesisDocument => 11,
                ErrorCode::InvalidDidUpdate => 12,
                ErrorCode::ProofVerificationError => 13,
                ErrorCode::ProofTransformationError => 14,
                ErrorCode::ProofGenerationError => 15,
                ErrorCode::UnsupportedBeacon => 16,
                ErrorCode::ResourceLimitExceeded => 17,
                ErrorCode::InvalidSignalData => 18,
            }
        }
        assert_eq!(ErrorCode::ALL.len(), 19);
        for (i, code) in ErrorCode::ALL.iter().enumerate() {
            assert_eq!(index(*code), i, "{code:?} is out of place in ALL");
        }
        let names: std::collections::HashSet<&str> =
            ErrorCode::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(names.len(), 19, "wire names are pairwise distinct");
        let codes: std::collections::HashSet<ErrorCode> = ErrorCode::ALL.iter().copied().collect();
        assert_eq!(codes.len(), 19, "codes are pairwise distinct");
    }

    /// The codes this crate owns are defined in its `ERRORS.md`, which their
    /// type URL points at: for each, a `## <NAME>` heading (whose GitHub
    /// anchor is the lowercase name, the type URL's fragment), the full type
    /// URL and the title verbatim. Every `## ` heading there names such a
    /// code, so the file documents no code the crate does not own.
    #[test]
    fn the_crate_owned_codes_are_defined_in_errors_md() {
        const ERRORS_MD: &str = include_str!("../ERRORS.md");
        let prefix = format!("{CRATE_ERROR_NAMESPACE}#");
        let owned: Vec<ErrorCode> = ErrorCode::ALL
            .iter()
            .copied()
            .filter(|code| code.type_uri().starts_with(&prefix))
            .collect();
        assert_eq!(
            owned,
            [
                ErrorCode::UnsupportedBeacon,
                ErrorCode::ResourceLimitExceeded
            ],
            "the codes no specification defines"
        );
        for code in &owned {
            let heading = format!("## {}", code.name());
            assert!(
                ERRORS_MD.lines().any(|line| line == heading),
                "ERRORS.md has no `{heading}` heading"
            );
            let type_uri = code.type_uri();
            assert_eq!(
                type_uri,
                format!("{prefix}{}", code.name().to_ascii_lowercase()),
                "the fragment is the GitHub anchor of `{heading}`"
            );
            assert!(
                ERRORS_MD.contains(&type_uri),
                "ERRORS.md does not give {code:?}'s type URL {type_uri}"
            );
            assert!(
                ERRORS_MD.contains(code.title()),
                "ERRORS.md does not give {code:?}'s title {:?}",
                code.title()
            );
        }
        let headings: Vec<&str> = ERRORS_MD
            .lines()
            .filter_map(|line| line.strip_prefix("## "))
            .collect();
        assert_eq!(
            headings.len(),
            owned.len(),
            "one section per code: {headings:?}"
        );
        for heading in headings {
            assert!(
                owned.iter().any(|code| code.name() == heading),
                "ERRORS.md documents `{heading}`, which is not a code this crate owns"
            );
        }
    }

    /// The Rust convention for an error message: it does not start with a
    /// capitalized word (an acronym such as `DID` or `JSON` keeps its case)
    /// and does not end with a period.
    fn follows_the_message_convention(s: &str) -> bool {
        let mut chars = s.chars();
        let capitalized = matches!(
            (chars.next(), chars.next()),
            (Some(a), Some(b)) if a.is_ascii_uppercase() && b.is_ascii_lowercase()
        );
        !capitalized && !s.ends_with('.')
    }

    #[test]
    fn the_message_convention_refuses_a_capital_and_a_period() {
        for ok in [
            "invalid DID",
            "DID method",
            "JSON Patch",
            "I/O error",
            "`url` is bad",
            "x",
        ] {
            assert!(follows_the_message_convention(ok), "{ok:?}");
        }
        for bad in [
            "Invalid DID",
            "Verification failed",
            "the update is invalid.",
            "An error crossing the HTTP transport seam.",
        ] {
            assert!(!follows_the_message_convention(bad), "{bad:?}");
        }
    }

    /// One value of every variant of the crate's error enums displays a
    /// message that follows the Rust convention. A message derived from a
    /// doc comment would start with a capital and end with a period, so this
    /// also catches a variant that lost its explicit message.
    #[test]
    fn error_messages_follow_the_rust_convention() {
        use crate::aggregate::{CasAnnouncementError, NoCanonicalForm};
        use crate::beacon::AnnounceError;
        use crate::cid::CidError;
        use crate::json::MemberNameError;
        use crate::json_tools::{ExpectedType, JsonError};
        use crate::limits::LimitBreach;
        use crate::options::{MinConfError, VersionIdError, VersionTimeError};
        use crate::resolver::{DriverError, EsploraUrlError, esplora_base_url};
        use crate::update::PatchShapeError;
        use esploda::bitcoin::hashes::Hash as _;
        use esploda::bitcoin::{BlockHash, Txid};

        let json_error = || serde_json::from_str::<Value>("{").expect_err("truncated JSON");
        let number = || serde_json::Number::from(9_007_199_254_740_993_u64);
        let boxed = || -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(secp256k1::Error::InvalidPublicKey)
        };
        let base64_error = || {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode("!")
                .expect_err("not base64url")
        };

        let identifier = [
            crate::identifier::Error::InvalidDidFormat("x".into()),
            crate::identifier::Error::InvalidVersion(2),
            crate::identifier::Error::InvalidNetwork(7),
            crate::identifier::Error::InvalidHrp("q".into()),
            crate::identifier::Error::InvalidGenesisLength(31, 32),
            crate::identifier::Error::Bech32(bech32_rust::Bech32Error::InvalidChecksum),
            crate::identifier::Error::NotBech32m,
            crate::identifier::Error::InvalidPublicKeyPoint(secp256k1::Error::InvalidPublicKey),
            crate::identifier::Error::MethodNotSupported("example".into()),
            crate::identifier::Error::DidUrl,
        ];
        let json = || {
            [
                JsonError::UnexpectedJsonType("id".into(), ExpectedType::UnsignedInteger),
                JsonError::NotAnObject("id".into()),
                JsonError::JsonMissingKey("id".into()),
                JsonError::HashLength {
                    key: "sourceHash".into(),
                    len: 31,
                },
                JsonError::InvalidHashEncoding {
                    key: "sourceHash".into(),
                    source: base64_error(),
                },
                JsonError::InvalidControllerDid("x".into()),
                JsonError::Key(crate::key::Error::MultikeyBase58(
                    crate::key::Base58Error::InvalidCharacter {
                        character: '0',
                        position: 1,
                    },
                )),
                JsonError::DidMember(Btcr2Error::invalid_did("x")),
                JsonError::Beacon(crate::beacon::Error::InvalidBip21),
                JsonError::BeaconTypeInSet("SingletonBeacon".into()),
                JsonError::ContextFirstEntry,
                JsonError::ContextMissingBtcr2,
                JsonError::ContextEntryType(2),
                JsonError::RepeatedItem {
                    property: "authentication",
                    item: "#key-0".into(),
                },
                JsonError::RepeatedServiceId { id: "#s".into() },
            ]
        };
        let document = [
            crate::document::Error::JsonParse(json_error()),
            crate::document::Error::JsonValue(JsonError::ContextFirstEntry),
            crate::document::Error::Spec(Btcr2Error::invalid_did_document("x")),
            crate::document::Error::MissingGenesisKey,
        ];
        let jcs = || {
            [
                crate::jcs::Error::InexactInteger(number()),
                crate::jcs::Error::NotFinite(number()),
                crate::jcs::Error::Canonicalize(json_error()),
            ]
        };
        let key = [
            crate::key::Error::InvalidBytesForPublicKey(boxed()),
            crate::key::Error::InvalidBytesForSecretKey(boxed()),
            crate::key::Error::MultibasePrefix,
            crate::key::Error::MultikeyBase58(crate::key::Base58Error::InvalidCharacter {
                character: '0',
                position: 1,
            }),
            crate::key::Error::MultikeyPrefix,
        ];
        let base58 = [
            crate::key::Base58Error::InvalidCharacter {
                character: '0',
                position: 1,
            },
            crate::key::Base58Error::Unrecognized,
        ];
        let beacon = [
            crate::beacon::Error::InvalidBeaconType,
            crate::beacon::Error::InvalidBip21,
            crate::beacon::Error::AddressParse(boxed()),
            crate::beacon::Error::NoBitcoinNetwork,
        ];
        let announce = [
            AnnounceError::MissingOpReturnSignal,
            AnnounceError::WrongSignalLength { len: 31 },
            AnnounceError::NoPrevouts,
            AnnounceError::NoBeaconInput,
            AnnounceError::InsufficientFunds { inputs: 1, fee: 2 },
            AnnounceError::UnsupportedScriptType,
            AnnounceError::KeyDoesNotOwnPrevout { index: 0 },
            AnnounceError::Signing("expected 2 signatures, got 1".into()),
            AnnounceError::SignatureSchemeMismatch { index: 0 },
            AnnounceError::InvalidSighashLength { len: 31 },
        ];
        let update = [
            crate::update::Error::NotAnObject,
            crate::update::Error::Json(json_error()),
            crate::update::Error::JsonValue(JsonError::JsonMissingKey("patch".into())),
            crate::update::Error::InvalidTargetVersionId(
                std::num::NonZeroU64::try_from(0u64).expect_err("zero"),
            ),
            crate::update::Error::TooManyPatchOperations {
                count: 1001,
                limit: 1000,
            },
            crate::update::Error::NotIJson(crate::jcs::Error::NotFinite(number())),
            crate::update::Error::DuplicateMember {
                pointer: "/patch".into(),
            },
            crate::update::Error::PatchShape(PatchShapeError::OperationNotObject { index: 0 }),
        ];
        let driver = [
            DriverError::MissingBlockMediantime {
                block_hash: BlockHash::all_zeros(),
            },
            DriverError::UnrequestedBeaconHistory {
                address: "bc1qexample".into(),
            },
            DriverError::MissingPrevout {
                txid: Txid::all_zeros(),
                address: "bc1qexample".into(),
            },
            DriverError::UnrequestedContent {
                hash: Sha256Hash::from([0; 32]),
            },
        ];
        let member_name = [
            MemberNameError::Duplicate {
                pointer: "/a".into(),
            },
            MemberNameError::Syntax(Box::new(json_error())),
        ];
        let json_syntax = crate::json::first_repeats(b"{", &[]).expect_err("truncated JSON");
        let cas_announcement = [
            CasAnnouncementError::NotAnObject,
            CasAnnouncementError::NotAString { name: "k".into() },
            CasAnnouncementError::NotBase64url { name: "k".into() },
            CasAnnouncementError::WrongLength {
                name: "k".into(),
                len: 31,
            },
            CasAnnouncementError::NotIJson(NoCanonicalForm::from(crate::jcs::Error::NotFinite(
                number(),
            ))),
        ];
        let limits = [
            LimitBreach::Size { limit: 1 },
            LimitBreach::Depth { limit: 1 },
        ];
        let cid = [
            CidError::Length { found: 35 },
            CidError::Version { found: 0 },
            CidError::Codec { found: 0x70 },
            CidError::Multihash { found: 0x13 },
            CidError::DigestLength { found: 0x40 },
        ];
        let version_id = [VersionIdError::Form, VersionIdError::OutOfRange];
        let min_conf = [MinConfError::Form, MinConfError::OutOfRange];
        let version_time = [
            VersionTimeError::Form,
            VersionTimeError::NoSuchTime,
            VersionTimeError::OutOfRange,
        ];
        let esplora_url: Vec<EsploraUrlError> = [
            "http://h/a b",
            "/api",
            "ftp://h/api",
            "http://h/api?x=1",
            "http://h/api#f",
            "http://u:p@h/api",
        ]
        .into_iter()
        .map(|url| esplora_base_url(url).expect_err("an unusable Esplora base URL"))
        .collect();
        let uri_refusal = esplora_base_url("http://h/a b").expect_err("a space is not a URI");
        let uri_error = std::error::Error::source(&uri_refusal)
            .and_then(|s| s.downcast_ref::<crate::resolver::UriError>())
            .expect("the parser's failure is the source");

        let messages: Vec<String> = identifier
            .iter()
            .map(ToString::to_string)
            .chain(json().iter().map(ToString::to_string))
            .chain(document.iter().map(ToString::to_string))
            .chain(jcs().iter().map(ToString::to_string))
            .chain(key.iter().map(ToString::to_string))
            .chain(base58.iter().map(ToString::to_string))
            .chain(beacon.iter().map(ToString::to_string))
            .chain(announce.iter().map(ToString::to_string))
            .chain(update.iter().map(ToString::to_string))
            .chain(std::iter::once(
                PatchShapeError::OperationNotObject { index: 0 }.to_string(),
            ))
            .chain(driver.iter().map(ToString::to_string))
            .chain(member_name.iter().map(ToString::to_string))
            .chain(std::iter::once(json_syntax.to_string()))
            .chain(limits.iter().map(ToString::to_string))
            .chain(cid.iter().map(ToString::to_string))
            .chain(version_id.iter().map(ToString::to_string))
            .chain(min_conf.iter().map(ToString::to_string))
            .chain(version_time.iter().map(ToString::to_string))
            .chain(cas_announcement.iter().map(ToString::to_string))
            .chain(esplora_url.iter().map(ToString::to_string))
            .chain(std::iter::once(uri_error.to_string()))
            .collect();
        let breaking: Vec<&String> = messages
            .iter()
            .filter(|m| !follows_the_message_convention(m))
            .collect();
        assert!(breaking.is_empty(), "{breaking:#?}");
        assert!(
            messages.iter().all(|m| !m.is_empty()),
            "every variant has a message: {messages:#?}"
        );
    }
}
