//! The rule for an Esplora base URL, and why one is refused.

use crate::error::Btcr2Error;

/// Check the caller's Esplora base URL once, up front, so every request URI
/// the resolver later formats from it is well-formed.
///
/// The URL is required: the resolver has no default endpoint, because the
/// right one depends on the DID's network and a silent fallback to one chain
/// would resolve a DID on another chain to its genesis document with no error.
/// The URL itself is checked by [`esplora_base_url`]; a refusal is
/// `INVALID_OPTIONS`.
pub(super) fn esplora_base(esplora_url: Option<&str>) -> Result<String, Btcr2Error> {
    let Some(url) = esplora_url else {
        return Err(Btcr2Error::invalid_options(
            "esplora_url is required: the resolver builds every beacon request from it and \
             has no default endpoint",
        ));
    };
    esplora_base_url(url).map_err(|e| Btcr2Error::invalid_options("esplora_url").with_source(e))
}

/// Why an Esplora base URL was refused by [`esplora_base_url`].
///
/// Non-exhaustive: new refusals are added as the accepted URL forms are
/// tightened, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::resolver::EsploraUrlError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &EsploraUrlError) -> u8 {
///     match value {
///         EsploraUrlError::NotAUri { .. } => 0,
///         EsploraUrlError::NotAbsolute { .. } => 1,
///         EsploraUrlError::Scheme { .. } => 2,
///         EsploraUrlError::Query { .. } => 3,
///         EsploraUrlError::Fragment { .. } => 4,
///         EsploraUrlError::UserInfo { .. } => 5,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::resolver::EsploraUrlError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &EsploraUrlError) -> u8 {
///     match value {
///         EsploraUrlError::NotAUri { .. } => 0,
///         EsploraUrlError::NotAbsolute { .. } => 1,
///         EsploraUrlError::Scheme { .. } => 2,
///         EsploraUrlError::Query { .. } => 3,
///         EsploraUrlError::Fragment { .. } => 4,
///         EsploraUrlError::UserInfo { .. } => 5,
///         _ => 6,
///     }
/// }
/// ```
#[derive(Debug, onlyerror::Error)]
#[non_exhaustive]
pub enum EsploraUrlError {
    /// The URL does not parse as a URI. The parser's reason is the source.
    #[error("`{url}` is not a valid URI")]
    NotAUri {
        /// The URL as given.
        url: String,
        /// The parser's refusal.
        #[source]
        source: UriError,
    },

    /// The URL has no scheme or no host.
    #[error("`{url}` must be an absolute URI with a scheme and a host")]
    NotAbsolute {
        /// The URL as given.
        url: String,
    },

    /// The scheme is neither http nor https.
    #[error("`{url}` must use the http or https scheme")]
    Scheme {
        /// The URL as given.
        url: String,
    },

    /// The URL carries a query string.
    #[error("`{url}` must not carry a query string")]
    Query {
        /// The URL as given.
        url: String,
    },

    /// The URL carries a fragment.
    #[error("`{url}` must not carry a fragment")]
    Fragment {
        /// The URL as given.
        url: String,
    },

    /// The URL carries user information.
    #[error("`{url}` must not carry user information")]
    UserInfo {
        /// The URL as given.
        url: String,
    },
}

/// Why the URI parser refused an Esplora URL: the parser's own message.
///
/// Opaque on purpose. The parser exposes nothing about its error beyond
/// that message, and keeping its type out of this crate's API lets this
/// crate change parsers without changing its own types.
#[derive(Debug)]
pub struct UriError(esploda::http::uri::InvalidUri);

impl std::fmt::Display for UriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

// No `source()`: the parser's type is not reachable through this error.
impl std::error::Error for UriError {}

/// Check an Esplora base URL and return it normalized, the one rule every
/// consumer of such a URL in this workspace applies.
///
/// The URL must be an absolute URI with a host and the http or https scheme
/// (matched case-insensitively), and carry no query string (a query would end
/// up in the middle of every request path), no fragment (everything after it
/// would be cut from every request path) and no user information (a
/// credential would be copied into every request URI a driver logs or
/// records). Trailing slashes are dropped so `{base}/address/...` never
/// contains `//`.
pub fn esplora_base_url(url: &str) -> Result<String, EsploraUrlError> {
    use esploda::http::uri::Scheme;

    let base = url.trim_end_matches('/');
    let uri: esploda::http::Uri = base.parse().map_err(|e| EsploraUrlError::NotAUri {
        url: url.to_owned(),
        source: UriError(e),
    })?;
    if uri.scheme().is_none() || uri.authority().is_none() {
        return Err(EsploraUrlError::NotAbsolute {
            url: url.to_owned(),
        });
    }
    if uri.scheme() != Some(&Scheme::HTTP) && uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(EsploraUrlError::Scheme {
            url: url.to_owned(),
        });
    }
    if uri.query().is_some() {
        return Err(EsploraUrlError::Query {
            url: url.to_owned(),
        });
    }
    // `Uri` drops a fragment without a trace, so it is looked for in the
    // string: `{base}/address/...` would parse back to the bare base and
    // every request would go to the same URL.
    if url.contains('#') {
        return Err(EsploraUrlError::Fragment {
            url: url.to_owned(),
        });
    }
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(EsploraUrlError::UserInfo {
            url: url.to_owned(),
        });
    }
    Ok(base.to_owned())
}
