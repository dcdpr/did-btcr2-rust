//! Error types for the `did-btcr2-client` facade.
//!
//! Two layers, mirroring the CLI's `CliRunError` shape. The seams have their
//! own errors: [`TransportError`] for the HTTP seam (a genuine network
//! failure, an I/O read error, a typed non-2xx status, a well-formed
//! response whose body has the wrong shape, or a body over a read's bound) and [`ContentSourceError`] for the content-source seam;
//! [`DirectoryStoreError`] refuses a directory that cannot serve as a content
//! store; [`GatewayUrlError`] refuses an IPFS gateway URL without echoing it,
//! as [`EsploraUrlRefusal`] does an Esplora base URL, and
//! [`GatewayFetchError`] is an IPFS gateway answer that is neither the
//! content nor its absence. [`NoCasEndpoint`] is the cause attached to a
//! resolution outcome when the client had nowhere to look for content.
//! [`Error`] is the facade as a whole (transport, a content source that
//! failed, JSON parsing, the sans-I/O core's document and resolution errors,
//! and the endpoint-selection rejections: an unknown network name, a network
//! with no hosted endpoint, an Esplora base URL or an IPFS gateway URL request
//! URIs cannot be formed from, or a `--network` that contradicts the DID).

use did_btcr2::cid::Cid;
use did_btcr2::error::{Btcr2Error, ErrorCode};
use onlyerror::Error;

/// An error crossing the HTTP transport seam.
///
/// A non-2xx HTTP response is NOT a [`TransportError::Http`]: the production
/// agent is configured with `http_status_as_error(false)`, so a non-2xx
/// response arrives as a `Response` the facade inspects and maps to
/// [`TransportError::Status`]. A [`TransportError::Http`] is reserved for a
/// genuine ureq failure (DNS, connect, timeout, TLS).
/// [`TransportError::BodyTooLarge`] is raised by
/// [`UreqTransport`](crate::UreqTransport)'s `execute` past
/// [`MAX_ESPLORA_BODY_BYTES`](crate::MAX_ESPLORA_BODY_BYTES) and by
/// [`BtcTransport::execute_bounded`](crate::BtcTransport::execute_bounded)
/// past its caller's bound.
#[derive(Debug, Error)]
pub enum TransportError {
    /// A genuine ureq transport failure (DNS, connect, timeout, TLS).
    #[error("the HTTP request did not complete")]
    Http(#[from] ureq::Error),

    /// An I/O error reading the response body.
    #[error("I/O error reading the response body")]
    Io(#[from] std::io::Error),

    /// A well-formed HTTP response whose body does not have the shape the
    /// client requires: JSON that parsed but carries a field that is not what
    /// it claims to be (a block `id` that is not a hex block hash, a
    /// `mediantime` outside the representable range), or a body that
    /// contradicts the request it answers. Nothing I/O-related happened, which
    /// is why this is not [`TransportError::Io`]; a body that is not JSON at
    /// all is the facade's `Error::Json`.
    #[error("malformed response body: {0}")]
    Malformed(String),

    /// A non-2xx HTTP response, carrying the status code and body for
    /// deterministic inspection by the caller.
    #[error("HTTP {status}: {body}")]
    Status {
        /// The HTTP status code.
        status: u16,
        /// The response body, as a lossy UTF-8 string.
        body: String,
    },

    /// A response whose body is longer than the bound the read applied; at
    /// most bound + 1 bytes were read.
    #[error("the response body is larger than {limit} bytes")]
    BodyTooLarge {
        /// The bound, in bytes.
        limit: usize,
    },
}

/// A content source error, of one of two kinds.
///
/// - A failed source: it could not say whether it holds the content it was
///   asked for (unreachable, timed out, or an answer that is neither the
///   content nor its absence). The client reports it as
///   [`Error::ContentSource`].
/// - Content over the source's bound ([`ContentSourceError::too_large`]): the
///   source holds the content, but it is longer than the most the source
///   reads. The store answered, so the client reports a
///   `RESOURCE_LIMIT_EXCEEDED` resolution failure rather than a failed source.
///
/// Content the source does not hold is not an error;
/// [`ContentSource::fetch`](crate::ContentSource::fetch) answers it
/// `Ok(None)`.
///
/// Opaque, because sources are heterogeneous (an IPFS gateway, a local store,
/// a test fake), so the cause of a failed source can be any error. A failed
/// source displays the cause's own message and reports the cause's source as
/// its own, so a chain printer shows the cause once, below
/// [`Error::ContentSource`]'s message; [`ContentSourceError::get_ref`] reaches
/// the cause itself, for a caller that downcasts it.
#[derive(Debug)]
pub struct ContentSourceError(Repr);

/// The two kinds of [`ContentSourceError`].
#[derive(Debug)]
enum Repr {
    /// A failed source, with its cause.
    Failed(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// Content longer than the source's bound.
    TooLarge { limit: usize },
}

impl ContentSourceError {
    /// A content source failure caused by `cause`. A `&str` or a `String`
    /// gives a cause with that message and no source of its own.
    pub fn new(cause: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>) -> Self {
        Self(Repr::Failed(cause.into()))
    }

    /// The source holds the content but it is longer than `limit` bytes, the
    /// most the source reads. The client fails the resolve as
    /// `RESOURCE_LIMIT_EXCEEDED`, not as a failed source.
    pub fn too_large(limit: usize) -> Self {
        Self(Repr::TooLarge { limit })
    }

    /// The bound, in bytes, for content over the source's bound
    /// ([`ContentSourceError::too_large`]); `None` for a failed source.
    pub fn too_large_limit(&self) -> Option<usize> {
        match &self.0 {
            Repr::TooLarge { limit } => Some(*limit),
            Repr::Failed(_) => None,
        }
    }

    /// The cause a failed source was built from; `None` for content over the
    /// source's bound, which has no cause.
    pub fn get_ref(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match &self.0 {
            Repr::Failed(cause) => Some(&**cause),
            Repr::TooLarge { .. } => None,
        }
    }
}

impl std::fmt::Display for ContentSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Repr::Failed(cause) => std::fmt::Display::fmt(cause, f),
            Repr::TooLarge { limit } => write!(f, "the content is larger than {limit} bytes"),
        }
    }
}

impl std::error::Error for ContentSourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0 {
            Repr::Failed(cause) => cause.source(),
            Repr::TooLarge { .. } => None,
        }
    }
}

/// An IPFS gateway URL that requests cannot be formed from. No variant names
/// or echoes the URL, which may carry a credential.
#[derive(Debug, Error)]
pub enum GatewayUrlError {
    /// The URL is empty, not absolute, has no host, or its scheme is neither
    /// http nor https.
    #[error("the IPFS gateway URL must be an absolute http or https URL")]
    NotHttp,

    /// The URL carries user information, which would be copied into every
    /// request URI.
    #[error("the IPFS gateway URL carries a userinfo component; pass the gateway's base URL alone")]
    UserInfo,

    /// The URL carries a query string, which would land in the middle of
    /// every object path.
    #[error("the IPFS gateway URL carries a query string; pass the gateway's base URL alone")]
    Query,

    /// The URL carries a fragment: an object's path and query would land in
    /// it, and every request would go to the gateway's root.
    #[error("the IPFS gateway URL carries a fragment; pass the gateway's base URL alone")]
    Fragment,

    /// The URL does not parse, or does not form a valid request URI once an
    /// object's path is appended (for example because it holds a space). The
    /// parser's reason is not kept: it adds nothing an operator acts on.
    #[error("the IPFS gateway URL does not form a valid request URI")]
    NotAUri,

    /// The URL's path already ends in the `/ipfs` segment every object path
    /// adds, so each request would go to `/ipfs/ipfs/<cid>`, which a gateway
    /// answers 404 (every object read as not available) or 400.
    #[error(
        "the IPFS gateway URL ends in /ipfs; pass the gateway's base URL, without the /ipfs path"
    )]
    IpfsPath,
}

/// An Esplora base URL that requests cannot be formed from, refused by
/// [`esplora_base_url_without_echo`](crate::esplora_base_url_without_echo).
/// The core's [`EsploraUrlError`](did_btcr2::resolver::EsploraUrlError)
/// quotes the URL; no variant of this one names or echoes it, since it may
/// carry a credential.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EsploraUrlRefusal {
    /// The URL is not absolute, has no host, or its scheme is neither http
    /// nor https.
    #[error("the Esplora URL must be an absolute http or https URL")]
    NotHttp,

    /// The URL carries user information, which would be copied into every
    /// request URI.
    #[error("the Esplora URL carries a userinfo component; pass the Esplora base URL alone")]
    UserInfo,

    /// The URL carries a query string, which would land in the middle of
    /// every request path.
    #[error("the Esplora URL carries a query string; pass the Esplora base URL alone")]
    Query,

    /// The URL carries a fragment, which would swallow every request path.
    #[error("the Esplora URL carries a fragment; pass the Esplora base URL alone")]
    Fragment,

    /// The URL is empty or does not parse as a URI. The parser's reason is
    /// not kept: it adds nothing an operator acts on.
    #[error("the Esplora URL does not parse as a URI")]
    NotAUri,
}

/// An IPFS gateway answer that is neither the content nor its absence, or
/// content over the bound.
#[derive(Debug, Error)]
pub enum GatewayFetchError {
    /// The gateway answered a status that is neither success nor "not
    /// available" (404, 410, 504).
    #[error("{cid}: the IPFS gateway answered HTTP {status}")]
    Status {
        /// The requested object's CID.
        cid: Cid,
        /// The HTTP status code.
        status: u16,
    },

    /// The request did not complete: no connection, a timeout before the
    /// gateway took the request (resolving, connecting, sending) or over the
    /// whole request, or a read that failed. A timeout waiting for the
    /// response or its body is not this: the content is not available.
    #[error("{cid}: the IPFS gateway request did not complete")]
    Transport {
        /// The requested object's CID.
        cid: Cid,
        /// The transport's reason.
        #[source]
        source: TransportError,
    },

    /// The gateway answered success with a body longer than the bound; the
    /// rest of the body was not read.
    #[error("{cid}: the IPFS gateway answered more than {limit} bytes")]
    TooLarge {
        /// The requested object's CID.
        cid: Cid,
        /// The bound, in bytes.
        limit: usize,
    },
}

/// The cause a client with no content source attaches to a
/// `MISSING_GENESIS_DOCUMENT` or `MISSING_UPDATE_DATA` raised after it skipped
/// a content round: the content
/// may exist, but this client has nowhere to look. The code is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoCasEndpoint {
    network: &'static str,
}

impl NoCasEndpoint {
    /// The cause for a DID anchored to `network`, named as the `--network`
    /// flag names it.
    pub(crate) fn new(network: &'static str) -> Self {
        Self { network }
    }

    /// The network of the DID being resolved.
    pub fn network(&self) -> &'static str {
        self.network
    }
}

impl std::fmt::Display for NoCasEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no CAS endpoint (IPFS gateway) is configured for network `{}`",
            self.network
        )
    }
}

impl std::error::Error for NoCasEndpoint {}

/// A directory of CID-named content that cannot serve as a content store:
/// unreadable, or holding an entry that is not a file named by the CID of its
/// bytes. Raised by [`DirectoryContentSource::open`](crate::DirectoryContentSource::open)
/// before anything is served, naming the path at fault.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DirectoryStoreError {
    /// The directory, one of its entries, or a file in it could not be read;
    /// a directory that does not exist included.
    #[error("cannot read the content store at {path}")]
    Unreadable {
        /// The path that could not be read.
        path: String,
        /// The I/O error reading it.
        #[source]
        source: std::io::Error,
    },

    /// A file name that is not a CID in its canonical text, `b` and lowercase
    /// base32 without padding.
    #[error("{path}: the file name is not a CID in its base32 text")]
    FileName {
        /// The file.
        path: String,
        /// Why the name is not a CID.
        #[source]
        source: did_btcr2::cid::CidParseError,
    },

    /// An entry that is not a regular file, such as a subdirectory or a
    /// symbolic link.
    #[error("{path}: a content store holds only files named by CID")]
    NotAFile {
        /// The entry.
        path: String,
    },

    /// A file larger than any content the resolver reads, refused unread.
    #[error("{path}: the file is {size} bytes, over the {limit}-byte bound on stored content")]
    TooLarge {
        /// The file.
        path: String,
        /// Its size in bytes.
        size: u64,
        /// The bound, [`MAX_ANNOUNCEMENT_BYTES`](did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES).
        limit: usize,
    },

    /// A file whose bytes do not hash to the SHA-256 its CID name carries.
    #[error("{path}: the file's SHA-256 is not the digest its name carries")]
    HashMismatch {
        /// The file.
        path: String,
    },
}

/// An error from any facade operation.
#[derive(Debug, Error)]
pub enum Error {
    /// An error crossing the HTTP transport seam.
    #[error("an Esplora request failed")]
    Transport(#[from] TransportError),

    /// A content source failed while fetching content the resolver requested
    /// (see [`ContentSource`](crate::ContentSource)). The source could not say
    /// whether it holds the content, so this is not a resolution outcome and
    /// carries no specification code; content a source does not hold is
    /// answered not available instead. The layer that conveys the failure
    /// reports it as `INTERNAL_ERROR`: a resolver that could not reach a
    /// service must not raise `NOT_FOUND`, `MISSING_GENESIS_DOCUMENT` or
    /// `MISSING_UPDATE_DATA` for the data it could not look for (errors.md:16).
    #[error("a content-addressed storage request failed")]
    ContentSource(#[from] ContentSourceError),

    /// A JSON (de)serialization error (response body parsing).
    #[error("JSON (de)serialization failed")]
    Json(#[from] serde_json::Error),

    /// An error from the core, which always carries an error code: a
    /// spec-level (`did:btcr2`) failure, a DID or a document that does not
    /// parse, or any failure starting or stepping the resolver. A driver
    /// precondition
    /// the resolver refused is an `INTERNAL_ERROR` whose typed cause is
    /// [`Btcr2Error::driver_error`].
    #[error("a spec-level (`did:btcr2`) error from the core")]
    Btcr2(#[from] did_btcr2::error::Btcr2Error),

    /// An unrecognized `--network` value.
    #[error(
        "unknown network '{0}'; expected testnet, testnet4, signet, mainnet, mutinynet, or regtest"
    )]
    UnknownNetwork(String),

    /// A recognized network that has no hosted Esplora endpoint (regtest), used
    /// without an `--esplora-url` override. Regtest is a known network, so this is
    /// deliberately distinct from `UnknownNetwork`. Also raised for a DID
    /// anchored to regtest or a custom network when the endpoint is derived
    /// from the DID and no URL was given.
    #[error("{0} has no default Esplora endpoint; pass --esplora-url")]
    NoDefaultEndpoint(&'static str),

    /// An Esplora base URL (`--esplora-url`, or the URL given to
    /// [`Client::new`](crate::Client::new)) that request URIs cannot be formed
    /// from: not an absolute http or https URI, or carrying a query string, a
    /// fragment or user information. An operator configuration fault, not a
    /// resolution outcome, so it carries no specification code.
    #[error("invalid Esplora base URL")]
    InvalidEsploraUrl(#[from] did_btcr2::resolver::EsploraUrlError),

    /// An IPFS gateway URL that requests cannot be formed from (see
    /// [`GatewayUrlError`]). An operator configuration fault, not a resolution
    /// outcome; no specification code.
    #[error("invalid IPFS gateway URL")]
    InvalidGatewayUrl(#[from] GatewayUrlError),

    /// `--network` named a chain other than the one the DID is anchored to.
    /// The DID's network is authoritative; the flag may only confirm it.
    #[error(
        "--network {flag} contradicts the DID, which is anchored to {did_network}; drop the flag or name the DID's network"
    )]
    NetworkMismatch {
        /// The chain the flag named.
        flag: String,
        /// The chain encoded in the DID.
        did_network: String,
    },

    /// The requested beacon is not a Singleton beacon. This
    /// client announces an update only as a Singleton beacon signal
    /// (did-btcr2/src/operations/update.md:138-140); a CAS or SMT beacon
    /// announces through an Aggregation Service
    /// (did-btcr2/src/terminology.md:26-30), and a Singleton-style signal on
    /// its address is not an update any resolver reads. Refused before any
    /// request.
    #[error(
        "beacon {id} is a {beacon_type}; only SingletonBeacon announcements are supported, since announcing on a CAS or SMT beacon needs an Aggregation Service"
    )]
    UnsupportedBeacon {
        /// The beacon's service id.
        id: String,
        /// The beacon's type.
        beacon_type: did_btcr2::beacon::BeaconType,
    },

    /// The next `version_id` would overflow `u64` (the DID has been updated
    /// `u64::MAX` times — not reachable in practice).
    #[error("version_id overflow: the DID is already at the maximum version")]
    VersionIdOverflow,

    /// No confirmed beacon UTXO covers the required fee.
    #[error(
        "no confirmed UTXO at beacon address {address} covers the required fee of {required_fee_sats} sats (found {found_confirmed_sats} confirmed)"
    )]
    NoSpendableUtxo {
        /// The beacon address queried for spendable UTXOs (rendered form).
        address: String,
        /// The fee (sats) the funding needed to cover.
        required_fee_sats: u64,
        /// The confirmed sats that were weighed against the fee and fell short
        /// (sats): the full confirmed balance at `address` on the absolute-fee
        /// path, or the single funding input the single-input rate-fee path is
        /// bounded to. Reporting the address total on the rate path would be
        /// self-contradictory (it can exceed the fee the one usable input can't).
        found_confirmed_sats: u64,
    },

    /// The document declares no beacon service with the requested id, for
    /// example an id taken from another DID's document or another version of
    /// this one. Refused before any request.
    #[error("the document declares no beacon service `{id}`")]
    NoBeacon {
        /// The requested service id, resolved against the DID of the
        /// document it came from.
        id: String,
    },

    /// The document declares the requested service id more than once, so the
    /// client does not choose which of them announces. Refused before any
    /// request.
    #[error("the document declares more than one beacon service `{id}`")]
    DuplicateBeacon {
        /// The requested service id, resolved against the document's DID.
        id: String,
    },

    /// The core issued a beacon-signal request whose path is not
    /// `/address/{address}/txs`, so the client cannot tell which beacon
    /// address the history it fetches belongs to — and the core requires each
    /// history fed back under that address. A mismatch between the two crates,
    /// not a network fault.
    #[error(
        "the resolver requested `{0}`, which is not an /address/<address>/txs endpoint; the client keys each history by the address in that path"
    )]
    UnroutableRequest(String),

    /// Building or signing the beacon announcement transaction failed.
    #[error("building or signing the beacon announcement transaction failed")]
    Announce(#[from] did_btcr2::beacon::AnnounceError),

    /// The `/fee-estimates` endpoint did not return a rate for the requested
    /// conf-target (A3 — error, do NOT silently low-ball with a default rate).
    #[error("no fee estimate for conf-target {target} blocks")]
    FeeEstimateUnavailable {
        /// The conf-target (in blocks) that had no estimate.
        target: u16,
    },

    /// A rate fee was requested but funding would need more than one input, which
    /// is unsupported. Multi-input under a rate fee is deferred to a later phase;
    /// the single-input bound keeps the measured-vsize fee exact.
    #[error(
        "a rate fee was requested but funding would need more than one input, which is unsupported"
    )]
    MultiInputRateFeeUnsupported,

    /// A fee rate was not a usable sat/vB value: it was negative, zero, `NaN`,
    /// or infinite; OR it exceeded the accepted maximum (see the client's
    /// `MAX_FEE_RATE_SAT_PER_VB` ceiling); OR its absolute fee (`ceil(rate *
    /// vsize)`) would overflow the `u64` fee range. Such rates arrive from a
    /// malformed/hostile `/fee-estimates` response or a bad CLI value and are
    /// rejected up front rather than coerced, clamped, or saturated by `as u64`
    /// into a zero-sat or non-relayable fee.
    #[error(
        "invalid fee rate {rate} sat/vB: expected a positive, finite value within the accepted maximum whose absolute fee fits in u64"
    )]
    InvalidFeeRate {
        /// The offending rate.
        rate: f64,
    },

    /// `POST /tx` was rejected (non-2xx) by the broadcast endpoint.
    #[error("broadcast rejected: {body}")]
    BroadcastRejected {
        /// The endpoint's response body.
        body: String,
    },

    /// A `/utxo` entry carried a txid that did not parse as a Bitcoin txid.
    #[error("invalid UTXO txid '{txid}'")]
    InvalidUtxoTxid {
        /// The unparseable txid string from the response.
        txid: String,
    },
}

impl Error {
    /// The core error this wraps, or `None` for a facade failure that is not
    /// a resolution outcome (transport, JSON, endpoint selection, funding).
    pub fn spec_error(&self) -> Option<&Btcr2Error> {
        match self {
            Error::Btcr2(e) => Some(e),
            _ => None,
        }
    }

    /// The specification error code this error carries, or `None` when it is
    /// not a resolution outcome.
    pub fn spec_code(&self) -> Option<ErrorCode> {
        self.spec_error().map(Btcr2Error::code)
    }
}

/// The specification error code of the first error in `err`'s source chain
/// (starting with `err` itself) whose type this function recognizes, or
/// `None` when that error carries no code or no error is recognized. A
/// recognized error without a code ends the walk: its source is not
/// consulted, so a code further down the chain of a facade failure that is
/// not a resolution outcome is never reported.
///
/// Recognizes this crate's [`enum@Error`] and the core's [`Btcr2Error`]. A
/// DID, a document or an update the core refuses to parse is a
/// `Btcr2Error`.
pub fn spec_code_in_chain(err: &(dyn std::error::Error + 'static)) -> Option<ErrorCode> {
    for e in std::iter::successors(Some(err), |e| e.source()) {
        if let Some(e) = e.downcast_ref::<Error>() {
            return e.spec_code();
        }
        if let Some(e) = e.downcast_ref::<Btcr2Error>() {
            return Some(e.code());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_btcr2::beacon::BeaconType;
    use did_btcr2::identifier::{Did, Sha256Hash};
    use std::str::FromStr;

    fn parse_error(did: &str) -> Btcr2Error {
        Did::from_str(did).expect_err("not a did:btcr2 identifier")
    }

    /// A core error is the client error's spec error, with its own code and
    /// its own problem details; a facade failure has neither a spec error
    /// nor a code.
    #[test]
    fn a_core_error_is_the_spec_error_with_its_code() {
        let err = Error::Btcr2(Btcr2Error::not_found("x"));
        assert_eq!(err.spec_code(), Some(ErrorCode::NotFound));
        let spec = err.spec_error().expect("a core error is a spec error");
        assert_eq!(spec.code(), ErrorCode::NotFound);
        assert_eq!(spec.detail(), "x");
        assert_eq!(
            spec.problem_details(),
            serde_json::json!({
                "type": "https://www.w3.org/ns/did#NOT_FOUND",
                "title": "The DID document was not found",
                "detail": "x",
            })
        );

        let transport = Error::Transport(TransportError::Malformed("x".to_string()));
        assert!(transport.spec_error().is_none(), "{transport:?}");
        assert_eq!(transport.spec_code(), None);
    }

    #[test]
    fn missing_update_data_has_its_code() {
        let err = Error::Btcr2(Btcr2Error::missing_update_data(Sha256Hash::from([0u8; 32])));
        assert_eq!(err.spec_code(), Some(ErrorCode::MissingUpdateData));
    }

    /// A resolve failure reaches the caller as the core's own error, with
    /// its code: a spec failure keeps its code, and a driver precondition is
    /// `INTERNAL_ERROR` with its typed cause still reachable.
    #[test]
    fn a_resolve_failure_has_its_code() {
        let late = Error::from(Btcr2Error::late_publishing(
            "found targetVersionId 3 while the current versionId is 1",
        ));
        assert_eq!(late.spec_code(), Some(ErrorCode::LatePublishing));

        let driver = Error::from(Btcr2Error::from(
            did_btcr2::resolver::DriverError::UnrequestedBeaconHistory {
                address: "bc1qexample".to_string(),
            },
        ));
        assert_eq!(driver.spec_code(), Some(ErrorCode::InternalError));
        let Error::Btcr2(e) = &driver else {
            panic!("a resolve failure is the core's error: {driver:?}")
        };
        assert!(
            matches!(
                e.driver_error(),
                Some(did_btcr2::resolver::DriverError::UnrequestedBeaconHistory { address })
                    if address == "bc1qexample"
            ),
            "{e:?}"
        );
    }

    /// A DID that does not parse reaches the caller as the core's error
    /// with its code: malformed is `INVALID_DID`, another method is
    /// `METHOD_NOT_SUPPORTED`.
    #[test]
    fn identifier_errors_are_invalid_did_or_method_not_supported() {
        for (did, code) in [
            ("did:btcr2:notbech32", ErrorCode::InvalidDid),
            ("not-a-did", ErrorCode::InvalidDid),
            ("did:example:123", ErrorCode::MethodNotSupported),
        ] {
            let err = Error::from(parse_error(did));
            assert!(matches!(err, Error::Btcr2(_)), "{did}: {err:?}");
            assert_eq!(err.spec_code(), Some(code), "{did}");
        }
    }

    #[test]
    fn facade_failures_have_no_code() {
        let transport = Error::Transport(TransportError::Malformed("x".to_string()));
        assert_eq!(transport.spec_code(), None);
        let content = Error::ContentSource(ContentSourceError::new("x"));
        assert!(content.spec_error().is_none(), "{content:?}");
        assert_eq!(content.spec_code(), None);
        assert_eq!(Error::UnknownNetwork("x".to_string()).spec_code(), None);
        let mismatch = Error::NetworkMismatch {
            flag: "signet".to_string(),
            did_network: "mutinynet".to_string(),
        };
        assert_eq!(mismatch.spec_code(), None);
        let url = Error::from(
            did_btcr2::resolver::esplora_base_url("ftp://h/api").expect_err("not http"),
        );
        assert!(matches!(url, Error::InvalidEsploraUrl(_)), "{url:?}");
        assert_eq!(url.spec_code(), None);
        let unsupported = Error::UnsupportedBeacon {
            id: "did:btcr2:k1x#initialCAS".to_string(),
            beacon_type: BeaconType::Cas,
        };
        assert_eq!(unsupported.spec_code(), None);
        assert_eq!(
            Error::NoBeacon {
                id: "x".to_string()
            }
            .spec_code(),
            None
        );
        assert_eq!(
            Error::DuplicateBeacon {
                id: "x".to_string()
            }
            .spec_code(),
            None
        );
    }

    /// A beacon lookup refusal names the id the caller asked for, in the
    /// resolved form a user can paste back.
    #[test]
    fn beacon_lookup_refusals_name_the_requested_id() {
        assert_eq!(
            Error::NoBeacon {
                id: "did:btcr2:k1x#initialP2WPKH".to_string()
            }
            .to_string(),
            "the document declares no beacon service `did:btcr2:k1x#initialP2WPKH`"
        );
        assert_eq!(
            Error::DuplicateBeacon {
                id: "did:btcr2:k1x#dup".to_string()
            }
            .to_string(),
            "the document declares more than one beacon service `did:btcr2:k1x#dup`"
        );
    }

    /// An unusable Esplora base URL displays its own message only; the
    /// reason the core refused the URL is the source, so a chain printer
    /// shows it once.
    #[test]
    fn cause_is_printed_once() {
        use std::error::Error as _;

        let reason = did_btcr2::resolver::esplora_base_url("ftp://h/api").expect_err("not http");
        let reason_text = reason.to_string();
        let err = Error::from(reason);
        assert_eq!(err.to_string(), "invalid Esplora base URL");
        assert!(
            err.source()
                .is_some_and(|s| s.is::<did_btcr2::resolver::EsploraUrlError>()),
            "{err:?}"
        );
        let chain: Vec<String> =
            std::iter::successors(Some(&err as &(dyn std::error::Error + 'static)), |&e| {
                e.source()
            })
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            chain,
            ["invalid Esplora base URL".to_string(), reason_text],
            "the reason is printed once, as the source"
        );
    }

    /// A content source's own failure, with a cause of its own.
    #[derive(Debug)]
    struct GatewayDown(std::io::Error);

    impl std::fmt::Display for GatewayDown {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("the gateway did not answer")
        }
    }

    impl std::error::Error for GatewayDown {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    /// Every message in `err`'s chain, starting with `err`.
    fn chain(err: &(dyn std::error::Error + 'static)) -> Vec<String> {
        std::iter::successors(Some(err), |&e| e.source())
            .map(ToString::to_string)
            .collect()
    }

    /// A failed content source displays its own message only; the source's
    /// failure follows it, then that failure's own causes, each printed once
    /// by a chain printer with no HTTP wording the source did not write. The
    /// failure carries no specification code, and the cause itself stays
    /// reachable for a caller that downcasts it.
    #[test]
    fn content_source_failure_keeps_its_cause() {
        use std::error::Error as _;

        let err = Error::from(ContentSourceError::new(GatewayDown(std::io::Error::other(
            "connection refused",
        ))));
        let Error::ContentSource(source) = &err else {
            panic!("a content source failure is Error::ContentSource: {err:?}")
        };
        assert!(
            source.get_ref().is_some_and(|c| c.is::<GatewayDown>()),
            "{source:?}"
        );
        assert_eq!(source.too_large_limit(), None);
        assert_eq!(
            err.to_string(),
            "a content-addressed storage request failed"
        );
        assert!(
            err.source().is_some_and(|s| s.is::<ContentSourceError>()),
            "{err:?}"
        );
        assert_eq!(err.spec_code(), None);
        assert_eq!(
            chain(&err),
            [
                "a content-addressed storage request failed",
                "the gateway did not answer",
                "connection refused",
            ],
            "each cause is printed once"
        );
    }

    /// A failure built from a message is that message, with nothing below it.
    #[test]
    fn a_content_source_failure_from_a_message_ends_the_chain() {
        let err = Error::from(ContentSourceError::new("the content store is unreachable"));
        assert_eq!(
            chain(&err),
            [
                "a content-addressed storage request failed",
                "the content store is unreachable",
            ]
        );
    }

    /// The variants of the top-level `enum {name}` in `src`, each paired with
    /// whether an `#[error` attribute precedes it.
    ///
    /// Reads rustfmt's layout, which CI enforces: a variant and its attributes
    /// are indented by exactly four spaces (fields, message continuations and
    /// doc comments are not variant lines), and the enum ends at a line that is
    /// only `}`.
    fn error_variants(src: &str, name: &str) -> Vec<(String, bool)> {
        let header = format!("enum {name} {{\n");
        let start = src
            .find(&header)
            .unwrap_or_else(|| panic!("no `enum {name}` in the scanned source"))
            + header.len();
        let mut variants = Vec::new();
        let mut has_message = false;
        for line in src[start..].lines().take_while(|line| *line != "}") {
            let Some(item) = line.strip_prefix("    ").filter(|i| !i.starts_with(' ')) else {
                continue;
            };
            if item.starts_with("#[error") {
                has_message = true;
            } else if item.starts_with(|c: char| c.is_ascii_uppercase()) {
                let variant = item
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or(item);
                variants.push((variant.to_string(), has_message));
                has_message = false;
            }
        }
        assert!(!variants.is_empty(), "`enum {name}` has no variants");
        variants
    }

    /// A variant with no `#[error]` prints its doc comment, so a maintainer
    /// note edited there would become user-facing output. The convention test
    /// below checks only the values it holds; this scan of the source checks
    /// every variant, and the counts make a new variant fail here until it has
    /// a message and a sample.
    #[test]
    fn every_error_variant_has_an_explicit_message() {
        for (name, count) in [
            ("Error", 21),
            ("TransportError", 5),
            ("DirectoryStoreError", 5),
            ("GatewayUrlError", 6),
            ("EsploraUrlRefusal", 5),
            ("GatewayFetchError", 3),
        ] {
            let variants = error_variants(include_str!("error.rs"), name);
            let missing: Vec<&str> = variants
                .iter()
                .filter(|(_, has_message)| !has_message)
                .map(|(variant, _)| variant.as_str())
                .collect();
            assert!(
                missing.is_empty(),
                "{name} variants with no #[error]: {missing:?}"
            );
            assert_eq!(variants.len(), count, "{name}: {variants:?}");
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

    /// One value of every variant of the client's error types displays a
    /// message that follows the Rust convention. A message derived from a
    /// doc comment would start with a capital and end with a period, so this
    /// also catches a variant that lost its explicit message.
    #[test]
    fn client_error_messages_follow_the_rust_convention() {
        assert!(!follows_the_message_convention("A spec-level error."));
        assert!(!follows_the_message_convention("Unknown network"));
        assert!(follows_the_message_convention(
            "JSON (de)serialization failed"
        ));

        let transport = || {
            [
                TransportError::Http(ureq::Error::HostNotFound),
                TransportError::Io(std::io::Error::other("x")),
                TransportError::Malformed("x".to_string()),
                TransportError::Status {
                    status: 500,
                    body: "x".to_string(),
                },
                TransportError::BodyTooLarge { limit: 1 },
            ]
        };
        let gateway_url = || {
            [
                GatewayUrlError::NotHttp,
                GatewayUrlError::UserInfo,
                GatewayUrlError::Query,
                GatewayUrlError::Fragment,
                GatewayUrlError::NotAUri,
                GatewayUrlError::IpfsPath,
            ]
        };
        let esplora_url = || {
            [
                EsploraUrlRefusal::NotHttp,
                EsploraUrlRefusal::UserInfo,
                EsploraUrlRefusal::Query,
                EsploraUrlRefusal::Fragment,
                EsploraUrlRefusal::NotAUri,
            ]
        };
        let gateway_fetch = || {
            let cid = Cid::from(Sha256Hash::from([0; 32]));
            [
                GatewayFetchError::Status { cid, status: 500 },
                GatewayFetchError::Transport {
                    cid,
                    source: TransportError::Io(std::io::Error::other("x")),
                },
                GatewayFetchError::TooLarge { cid, limit: 1 },
            ]
        };
        let directory_store = || {
            [
                DirectoryStoreError::Unreadable {
                    path: "x".to_string(),
                    source: std::io::Error::other("x"),
                },
                DirectoryStoreError::FileName {
                    path: "x".to_string(),
                    source: did_btcr2::cid::CidParseError::Empty,
                },
                DirectoryStoreError::NotAFile {
                    path: "x".to_string(),
                },
                DirectoryStoreError::TooLarge {
                    path: "x".to_string(),
                    size: 2,
                    limit: 1,
                },
                DirectoryStoreError::HashMismatch {
                    path: "x".to_string(),
                },
            ]
        };
        let errors = [
            Error::Transport(TransportError::Malformed("x".to_string())),
            Error::ContentSource(ContentSourceError::new("x")),
            Error::Json(serde_json::from_str::<serde_json::Value>("{").expect_err("truncated")),
            Error::Btcr2(Btcr2Error::not_found("x")),
            Error::UnknownNetwork("x".to_string()),
            Error::NoDefaultEndpoint("regtest"),
            Error::from(
                did_btcr2::resolver::esplora_base_url("ftp://h/api").expect_err("not http"),
            ),
            Error::InvalidGatewayUrl(GatewayUrlError::Query),
            Error::NetworkMismatch {
                flag: "signet".to_string(),
                did_network: "mainnet".to_string(),
            },
            Error::UnsupportedBeacon {
                id: "did:btcr2:k1x#initialCAS".to_string(),
                beacon_type: BeaconType::Cas,
            },
            Error::VersionIdOverflow,
            Error::NoSpendableUtxo {
                address: "bc1qexample".to_string(),
                required_fee_sats: 2,
                found_confirmed_sats: 1,
            },
            Error::NoBeacon {
                id: "x".to_string(),
            },
            Error::DuplicateBeacon {
                id: "x".to_string(),
            },
            Error::UnroutableRequest("/blocks/tip/height".to_string()),
            Error::Announce(did_btcr2::beacon::AnnounceError::NoPrevouts),
            Error::FeeEstimateUnavailable { target: 6 },
            Error::MultiInputRateFeeUnsupported,
            Error::InvalidFeeRate { rate: -1.0 },
            Error::BroadcastRejected {
                body: "x".to_string(),
            },
            Error::InvalidUtxoTxid {
                txid: "x".to_string(),
            },
        ];
        assert_eq!(
            transport().len(),
            error_variants(include_str!("error.rs"), "TransportError").len(),
            "one sample per TransportError variant"
        );
        assert_eq!(
            errors.len(),
            error_variants(include_str!("error.rs"), "Error").len(),
            "one sample per Error variant"
        );
        assert_eq!(
            directory_store().len(),
            error_variants(include_str!("error.rs"), "DirectoryStoreError").len(),
            "one sample per DirectoryStoreError variant"
        );
        assert_eq!(
            gateway_url().len(),
            error_variants(include_str!("error.rs"), "GatewayUrlError").len(),
            "one sample per GatewayUrlError variant"
        );
        assert_eq!(
            esplora_url().len(),
            error_variants(include_str!("error.rs"), "EsploraUrlRefusal").len(),
            "one sample per EsploraUrlRefusal variant"
        );
        assert_eq!(
            gateway_fetch().len(),
            error_variants(include_str!("error.rs"), "GatewayFetchError").len(),
            "one sample per GatewayFetchError variant"
        );
        let messages: Vec<String> = transport()
            .iter()
            .map(ToString::to_string)
            .chain(directory_store().iter().map(ToString::to_string))
            .chain(gateway_url().iter().map(ToString::to_string))
            .chain(esplora_url().iter().map(ToString::to_string))
            .chain(gateway_fetch().iter().map(ToString::to_string))
            .chain(errors.iter().map(ToString::to_string))
            .chain([
                ContentSourceError::too_large(1).to_string(),
                NoCasEndpoint::new("regtest").to_string(),
            ])
            .collect();
        let breaking: Vec<&String> = messages
            .iter()
            .filter(|m| !follows_the_message_convention(m))
            .collect();
        assert!(breaking.is_empty(), "{breaking:#?}");
    }

    /// Each directory store refusal keeps its message, naming the path, and
    /// leaves its cause to `source()`.
    #[test]
    fn every_directory_store_error_keeps_its_message() {
        use std::error::Error as _;
        let path = || "/store/bafkx".to_string();
        let cases = [
            (
                DirectoryStoreError::Unreadable {
                    path: path(),
                    source: std::io::Error::from(std::io::ErrorKind::NotFound),
                },
                "cannot read the content store at /store/bafkx",
                true,
            ),
            (
                DirectoryStoreError::FileName {
                    path: path(),
                    source: did_btcr2::cid::CidParseError::Base32,
                },
                "/store/bafkx: the file name is not a CID in its base32 text",
                true,
            ),
            (
                DirectoryStoreError::NotAFile { path: path() },
                "/store/bafkx: a content store holds only files named by CID",
                false,
            ),
            (
                DirectoryStoreError::TooLarge {
                    path: path(),
                    size: 4_194_305,
                    limit: 4_194_304,
                },
                "/store/bafkx: the file is 4194305 bytes, over the 4194304-byte bound on stored \
                 content",
                false,
            ),
            (
                DirectoryStoreError::HashMismatch { path: path() },
                "/store/bafkx: the file's SHA-256 is not the digest its name carries",
                false,
            ),
        ];
        for (error, expected, has_source) in cases {
            assert_eq!(error.to_string(), expected);
            assert_eq!(error.source().is_some(), has_source, "{expected}");
        }
    }

    /// Each IPFS gateway error keeps its message. A URL refusal names the
    /// fault and never the URL; a fetch failure names the CID and leaves a
    /// transport cause to `source()`.
    #[test]
    fn every_gateway_error_keeps_its_message() {
        use std::error::Error as _;
        let cid = Cid::from(Sha256Hash::from([0; 32]));
        let cases: [(Box<dyn std::error::Error>, String, bool); 10] = [
            (
                Box::new(GatewayUrlError::NotHttp),
                "the IPFS gateway URL must be an absolute http or https URL".to_string(),
                false,
            ),
            (
                Box::new(GatewayUrlError::UserInfo),
                "the IPFS gateway URL carries a userinfo component; pass the gateway's base URL \
                 alone"
                    .to_string(),
                false,
            ),
            (
                Box::new(GatewayUrlError::Query),
                "the IPFS gateway URL carries a query string; pass the gateway's base URL alone"
                    .to_string(),
                false,
            ),
            (
                Box::new(GatewayUrlError::Fragment),
                "the IPFS gateway URL carries a fragment; pass the gateway's base URL alone"
                    .to_string(),
                false,
            ),
            (
                Box::new(GatewayUrlError::NotAUri),
                "the IPFS gateway URL does not form a valid request URI".to_string(),
                false,
            ),
            (
                Box::new(GatewayUrlError::IpfsPath),
                "the IPFS gateway URL ends in /ipfs; pass the gateway's base URL, without the \
                 /ipfs path"
                    .to_string(),
                false,
            ),
            (
                Box::new(GatewayFetchError::Status { cid, status: 502 }),
                format!("{cid}: the IPFS gateway answered HTTP 502"),
                false,
            ),
            (
                Box::new(GatewayFetchError::Transport {
                    cid,
                    source: TransportError::Io(std::io::Error::other("connection reset")),
                }),
                format!("{cid}: the IPFS gateway request did not complete"),
                true,
            ),
            (
                Box::new(GatewayFetchError::TooLarge {
                    cid,
                    limit: 4_194_304,
                }),
                format!("{cid}: the IPFS gateway answered more than 4194304 bytes"),
                false,
            ),
            (
                Box::new(TransportError::BodyTooLarge { limit: 7 }),
                "the response body is larger than 7 bytes".to_string(),
                false,
            ),
        ];
        for (error, expected, has_source) in cases {
            assert_eq!(error.to_string(), expected);
            assert_eq!(error.source().is_some(), has_source, "{expected}");
        }

        let transport = GatewayFetchError::Transport {
            cid,
            source: TransportError::Io(std::io::Error::other("connection reset")),
        };
        assert!(
            transport.source().is_some_and(|s| s.is::<TransportError>()),
            "{transport:?}"
        );
    }

    /// Each Esplora URL refusal keeps its message, which names the fault and
    /// never the URL, and has no cause.
    #[test]
    fn every_esplora_url_refusal_keeps_its_message() {
        use std::error::Error as _;
        let cases = [
            (
                EsploraUrlRefusal::NotHttp,
                "the Esplora URL must be an absolute http or https URL",
            ),
            (
                EsploraUrlRefusal::UserInfo,
                "the Esplora URL carries a userinfo component; pass the Esplora base URL alone",
            ),
            (
                EsploraUrlRefusal::Query,
                "the Esplora URL carries a query string; pass the Esplora base URL alone",
            ),
            (
                EsploraUrlRefusal::Fragment,
                "the Esplora URL carries a fragment; pass the Esplora base URL alone",
            ),
            (
                EsploraUrlRefusal::NotAUri,
                "the Esplora URL does not parse as a URI",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
            assert!(error.source().is_none(), "{expected}");
        }
    }

    /// Content over a source's bound is its own kind: it names the bound,
    /// has no cause, and is told apart from a failed source by
    /// `too_large_limit`. A failed source keeps its cause and has no bound.
    #[test]
    fn a_too_large_content_source_error_is_its_own_kind() {
        use std::error::Error as _;

        let too_large = ContentSourceError::too_large(5);
        assert_eq!(too_large.to_string(), "the content is larger than 5 bytes");
        assert!(too_large.source().is_none(), "{too_large:?}");
        assert!(too_large.get_ref().is_none(), "{too_large:?}");
        assert_eq!(too_large.too_large_limit(), Some(5));

        let failed = ContentSourceError::new("x");
        assert_eq!(failed.too_large_limit(), None);
        assert!(failed.get_ref().is_some(), "{failed:?}");
        assert_eq!(failed.to_string(), "x");
        assert!(failed.source().is_none(), "{failed:?}");

        let err = Error::from(ContentSourceError::too_large(5));
        assert_eq!(
            err.to_string(),
            "a content-addressed storage request failed"
        );
        assert_eq!(err.spec_code(), None);
    }

    /// The missing-endpoint cause names the DID's network and has no cause
    /// of its own.
    #[test]
    fn no_cas_endpoint_names_the_network() {
        use std::error::Error as _;

        let cause = NoCasEndpoint::new("regtest");
        assert_eq!(
            cause.to_string(),
            "no CAS endpoint (IPFS gateway) is configured for network `regtest`"
        );
        assert!(cause.source().is_none(), "{cause:?}");
        assert_eq!(cause.network(), "regtest");
    }

    /// An unusable IPFS gateway URL is an operator fault with no
    /// specification code; the reason is its source, printed once, and
    /// neither message carries the URL.
    #[test]
    fn an_invalid_gateway_url_has_no_code_and_keeps_its_reason() {
        let err = Error::from(GatewayUrlError::Query);
        assert!(matches!(err, Error::InvalidGatewayUrl(_)), "{err:?}");
        assert_eq!(err.spec_code(), None);
        assert_eq!(spec_code_in_chain(&err), None);
        assert_eq!(
            chain(&err),
            [
                "invalid IPFS gateway URL",
                "the IPFS gateway URL carries a query string; pass the gateway's base URL alone",
            ]
        );
    }

    /// The unroutable-request message is one line: no backslash, newline or
    /// indentation from a wrapped literal reaches the text.
    #[test]
    fn unroutable_request_is_one_line() {
        assert_eq!(
            Error::UnroutableRequest("/blocks/tip/height".to_string()).to_string(),
            "the resolver requested `/blocks/tip/height`, which is not an \
             /address/<address>/txs endpoint; the client keys each history by the \
             address in that path"
        );
    }

    #[test]
    fn unsupported_beacon_names_the_service_and_its_type() {
        let id =
            "did:btcr2:k1qqp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqhmkf96#initialCAS";
        for (beacon_type, name) in [
            (BeaconType::Cas, "CASBeacon"),
            (BeaconType::SparseMerkleTree, "SMTBeacon"),
        ] {
            let err = Error::UnsupportedBeacon {
                id: id.to_string(),
                beacon_type,
            };
            assert_eq!(
                err.to_string(),
                format!(
                    "beacon {id} is a {name}; only SingletonBeacon announcements are supported, since announcing on a CAS or SMT beacon needs an Aggregation Service"
                )
            );
        }
    }

    /// A caller's error that wraps a client error as its source.
    #[derive(Debug)]
    struct Wrapper(Error);

    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("the command failed")
        }
    }

    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn chain_lookup_finds_a_wrapped_client_code() {
        let wrapped = Wrapper(Error::Btcr2(Btcr2Error::missing_update_data(
            Sha256Hash::from([0u8; 32]),
        )));
        assert_eq!(
            spec_code_in_chain(&wrapped),
            Some(ErrorCode::MissingUpdateData)
        );
    }

    #[test]
    fn chain_lookup_skips_a_wrapper_whose_source_has_no_code() {
        let wrapped = Wrapper(Error::UnknownNetwork("x".to_string()));
        assert_eq!(spec_code_in_chain(&wrapped), None);
    }

    #[test]
    fn chain_lookup_returns_none_for_an_io_error() {
        assert_eq!(spec_code_in_chain(&std::io::Error::other("x")), None);
    }

    #[test]
    fn chain_lookup_reads_a_bare_identifier_error() {
        assert_eq!(
            spec_code_in_chain(&parse_error("did:btcr2:notbech32")),
            Some(ErrorCode::InvalidDid)
        );
        assert_eq!(
            spec_code_in_chain(&parse_error("did:example:123")),
            Some(ErrorCode::MethodNotSupported)
        );
    }

    /// A bare core error is read for its own code. A driver precondition is
    /// `INTERNAL_ERROR`: the lookup stops at the core error and does not walk
    /// on into the driver error behind it.
    #[test]
    fn chain_lookup_reads_bare_core_errors() {
        let driver = Btcr2Error::from(did_btcr2::resolver::DriverError::UnrequestedBeaconHistory {
            address: "bc1qexample".to_string(),
        });
        assert_eq!(spec_code_in_chain(&driver), Some(ErrorCode::InternalError));
        let btcr2 = Btcr2Error::invalid_did_update("x".to_string());
        assert_eq!(
            spec_code_in_chain(&btcr2),
            Some(ErrorCode::InvalidDidUpdate)
        );
    }

    /// A facade error that is not a resolution outcome has no code of its
    /// own, and the HTTP binding, which reads only the top-level
    /// `spec_error()`, answers 500 for it. The lookup must stop there rather than report a
    /// code from further down the chain: here a transport read error whose
    /// cause chain reaches a coded core error.
    #[test]
    fn chain_lookup_stops_at_a_recognized_error_without_a_code() {
        let transport = || {
            Error::Transport(TransportError::Io(std::io::Error::other(UpdateWrapper(
                Btcr2Error::invalid_did("x"),
            ))))
        };
        let wrapped = Wrapper(transport());
        assert!(
            std::iter::successors(Some(&wrapped as &(dyn std::error::Error + 'static)), |e| {
                e.source()
            })
            .any(|e| e.is::<Btcr2Error>()),
            "the chain reaches a coded error below the facade error"
        );
        assert_eq!(transport().spec_code(), None);
        assert_eq!(spec_code_in_chain(&wrapped), None);
        assert_eq!(Error::NoDefaultEndpoint("regtest").spec_code(), None);
    }

    /// A document the core refuses to parse reaches the caller as the
    /// core's error with its code, also when the failure is a DID inside the
    /// document: that is the document's fault, `INVALID_DID_DOCUMENT`, not
    /// the `INVALID_DID` of a DID the caller supplied.
    #[test]
    fn a_document_failure_is_the_core_error_with_its_code() {
        let document = serde_json::json!({
            "id": "did:btcr2:notbech32",
            "@context": ["https://www.w3.org/ns/did/v1.1", "https://btcr2.dev/context/v1"],
        });
        let err = Error::from(
            did_btcr2::Document::from_json_value(document).expect_err("the id is not a DID"),
        );
        assert!(matches!(err, Error::Btcr2(_)), "{err:?}");
        assert_eq!(err.spec_code(), Some(ErrorCode::InvalidDidDocument));
        assert_eq!(
            spec_code_in_chain(&Wrapper(err)),
            Some(ErrorCode::InvalidDidDocument)
        );
    }

    /// A caller's error that wraps an update parse error as its source.
    #[derive(Debug)]
    struct UpdateWrapper(Btcr2Error);

    impl std::fmt::Display for UpdateWrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("the update was refused")
        }
    }

    impl std::error::Error for UpdateWrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    /// A caller's error whose source is another caller's error.
    #[derive(Debug)]
    struct Outer(UpdateWrapper);

    impl std::fmt::Display for Outer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("the operation failed")
        }
    }

    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    /// Errors the lookup does not recognize are walked past, however many
    /// there are, until it reaches a core error.
    #[test]
    fn chain_lookup_walks_past_unrecognized_errors() {
        let wrapped = Outer(UpdateWrapper(Btcr2Error::not_found("x")));
        assert_eq!(spec_code_in_chain(&wrapped), Some(ErrorCode::NotFound));
        assert_eq!(
            spec_code_in_chain(&Outer(UpdateWrapper(Btcr2Error::internal_error("y")))),
            Some(ErrorCode::InternalError)
        );
    }

    /// An update the core refuses to parse is `INVALID_DID_UPDATE` behind a
    /// caller's wrapper: over the operation limit, not I-JSON, or not JSON at
    /// all.
    #[test]
    fn chain_lookup_reads_a_wrapped_update_error() {
        // Both hashes decode (43 base64url `A`s are 32 zero bytes) and the
        // version is non-zero, so the parser reaches the operation limit.
        let over_cap = did_btcr2::Update::from_json_value(serde_json::json!({
            "sourceHash": "A".repeat(43),
            "targetHash": "A".repeat(43),
            "targetVersionId": 2,
            "patch": vec![serde_json::json!({}); 1001],
        }))
        .expect_err("over the operation limit");
        assert_eq!(
            spec_code_in_chain(&UpdateWrapper(over_cap)),
            Some(ErrorCode::InvalidDidUpdate)
        );

        // The patch is empty, so the parser reaches the I-JSON check, which
        // refuses 2^53 + 1 before it reads the proof.
        let not_i_json = did_btcr2::Update::from_json_value(serde_json::json!({
            "sourceHash": "A".repeat(43),
            "targetHash": "A".repeat(43),
            "targetVersionId": 2,
            "patch": [],
            "x": 9_007_199_254_740_993_u64,
        }))
        .expect_err("not I-JSON");
        assert!(
            not_i_json.problem_details()["detail"]
                .as_str()
                .is_some_and(|d| d.contains("not I-JSON")),
            "{not_i_json:?}"
        );
        assert_eq!(
            spec_code_in_chain(&UpdateWrapper(not_i_json)),
            Some(ErrorCode::InvalidDidUpdate)
        );

        let syntax = did_btcr2::Update::from_json_string("{").expect_err("not JSON");
        assert_eq!(
            spec_code_in_chain(&UpdateWrapper(syntax)),
            Some(ErrorCode::InvalidDidUpdate)
        );
    }
}
