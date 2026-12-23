//! An IPFS path gateway as a [`ContentSource`].
//!
//! [`IpfsGateway`] fetches each object as a raw block, the bytes stored under
//! the CID, as the trustless gateway spec defines it
//! (specs.ipfs.tech/http-gateways/trustless-gateway). It reads the answer by
//! its status, with the meanings of the path gateway spec
//! (specs.ipfs.tech/http-gateways/path-gateway, Response Status Codes), and a
//! request that did not complete by the phase it stopped in.
//!
//! A resolver must not report data as missing when the service it would look
//! in could not be reached, and a CAS service that took the request is
//! reachable even if it holds no copy or the request times out, unless it
//! reports that it is unavailable (did-btcr2/src/errors.md:16). So:
//! - a success is the content;
//! - 404 and 410 (the gateway does not hold or will not serve the content),
//!   504 (the gateway's own retrieval timed out) and a timeout waiting for the
//!   response or its body (the gateway took the request) are not available;
//! - 500, 502 and 503 (what a proxy in front of a gateway that is down
//!   answers), every other status, a connection failure, and a timeout
//!   resolving the host, connecting or sending the request (the gateway never
//!   took it) are a failed source.

use did_btcr2::cid::Cid;
use did_btcr2::identifier::Sha256Hash;
use did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES;
use did_btcr2::resolver::{EsploraUrlError, esplora_base_url};

use crate::content::ContentSource;
use crate::error::{ContentSourceError, GatewayFetchError, GatewayUrlError, TransportError};
use crate::transport::BtcTransport;

/// The media type of a raw block (specs.ipfs.tech/http-gateways/trustless-gateway).
const RAW_BLOCK: &str = "application/vnd.ipld.raw";

/// Check an IPFS gateway URL and return its base, normalized: the one rule
/// every consumer of a gateway URL in this workspace applies.
///
/// The URL must be an absolute http or https URL with a host; trailing
/// slashes are dropped so `{base}/ipfs/...` never contains `//`, and a path
/// prefix is kept. Refused, as a [`GatewayUrlError`] that never echoes the
/// URL:
/// - an empty URL, or one that does not parse
///   ([`NotAUri`](GatewayUrlError::NotAUri));
/// - a URL with no scheme or no host, or a scheme other than http or https
///   ([`NotHttp`](GatewayUrlError::NotHttp));
/// - a query string, which would land in the middle of every object path
///   ([`Query`](GatewayUrlError::Query));
/// - a fragment, which would swallow every object's path and query
///   ([`Fragment`](GatewayUrlError::Fragment));
/// - user information, a credential that would be copied into every request
///   URI ([`UserInfo`](GatewayUrlError::UserInfo));
/// - a path whose last segment is `ipfs`, as in a URL copied with its
///   `/ipfs/` path: every request would go to `/ipfs/ipfs/<cid>`, which a
///   gateway answers 404, so every object would read as not available
///   rather than the gateway as misconfigured
///   ([`IpfsPath`](GatewayUrlError::IpfsPath));
/// - a base that does not form a valid request URI once an object's path is
///   appended, for example because it holds a space
///   ([`NotAUri`](GatewayUrlError::NotAUri)).
///
/// The checks but the `/ipfs` one are the core's rule for an Esplora base
/// URL ([`esplora_base_url`]), whose refusals name the URL; this function
/// maps them to refusals that do not.
pub fn ipfs_gateway_base_url(url: &str) -> Result<String, GatewayUrlError> {
    let base = esplora_base_url(url).map_err(|error| match error {
        EsploraUrlError::NotAUri { .. } => GatewayUrlError::NotAUri,
        EsploraUrlError::NotAbsolute { .. } | EsploraUrlError::Scheme { .. } => {
            GatewayUrlError::NotHttp
        }
        EsploraUrlError::Query { .. } => GatewayUrlError::Query,
        EsploraUrlError::Fragment { .. } => GatewayUrlError::Fragment,
        EsploraUrlError::UserInfo { .. } => GatewayUrlError::UserInfo,
        _ => GatewayUrlError::NotAUri,
    })?;
    // The path, not the string: a host named `ipfs` is a base like any other.
    // The base has no trailing slash, so its last segment is the path's.
    let path_ends_in_ipfs = http::Uri::try_from(base.as_str())
        .map_err(|_| GatewayUrlError::NotAUri)?
        .path()
        .rsplit('/')
        .next()
        == Some("ipfs");
    if path_ends_in_ipfs {
        return Err(GatewayUrlError::IpfsPath);
    }
    // Object URIs differ only in the CID, whose text is lowercase base32, so
    // one probe judges them all.
    let probe = Cid::from(Sha256Hash::from([0; 32]));
    http::Uri::try_from(format!("{base}/ipfs/{probe}?format=raw"))
        .map_err(|_| GatewayUrlError::NotAUri)?;
    Ok(base)
}

/// Content held by an IPFS gateway, fetched by CID over a [`BtcTransport`].
///
/// Each fetch is one `GET {base}/ipfs/{cid}?format=raw` carrying
/// `Accept: application/vnd.ipld.raw`: a client should send both, and a
/// gateway in strict trustless mode may refuse a request without the header
/// (specs.ipfs.tech/http-gateways/trustless-gateway). The answer is read by
/// its status, and a request that did not complete by its phase:
/// - 2xx: the body, handed back unjudged; the core checks that it hashes to
///   the CID and applies each role's own bound;
/// - 404, 410 and 504: the gateway does not hold the content, will not serve
///   it, or timed out retrieving it, so it is not available (`Ok(None)`);
/// - a timeout waiting for the response headers or the body
///   (`ureq::Timeout::RecvResponse`, `RecvBody`): the gateway took the
///   request, so the content is not available (`Ok(None)`);
/// - any other status (500, 502 and 503 included), a connection failure, and
///   any other timeout (resolving the host, connecting, sending the request,
///   and the whole-request backstop): the gateway could not be reached or
///   could not answer, a failed source ([`GatewayFetchError`]).
///
/// Only the phase timeouts of a transport built by
/// [`UreqTransport::for_content`](crate::UreqTransport::for_content) tell a
/// response or body timeout apart; the Esplora agent reports every timeout as
/// `ureq::Timeout::Global`, a failed source.
///
/// The body of a success is read up to [`MAX_ANNOUNCEMENT_BYTES`] (4 MiB),
/// the largest content any role allows; a longer one is
/// [`GatewayFetchError::TooLarge`], and the rest of it is not read. The body
/// of any other answer is never read.
///
/// The transport follows redirects (up to ten for
/// [`UreqTransport`](crate::UreqTransport)). Bytes count only if they hash to
/// the requested CID, and refusing redirects would break subdomain gateways
/// such as dweb.link.
///
/// Cloning clones the transport; a cloned `UreqTransport` shares its
/// connection pool.
#[derive(Clone, Debug)]
pub struct IpfsGateway<T: BtcTransport> {
    base: String,
    transport: T,
}

impl<T: BtcTransport> IpfsGateway<T> {
    /// A gateway at `url`, reached over `transport`. The URL is checked by
    /// [`ipfs_gateway_base_url`] before any request.
    pub fn new(url: &str, transport: T) -> Result<Self, GatewayUrlError> {
        Ok(Self {
            base: ipfs_gateway_base_url(url)?,
            transport,
        })
    }

    /// Fetch the raw block stored under `cid`: `Ok(Some(bytes))` for a
    /// success, `Ok(None)` for content the gateway does not hold, will not
    /// serve, or did not deliver in time after taking the request, and a
    /// [`GatewayFetchError`] for every other answer, a request the gateway
    /// never took, or a body over [`MAX_ANNOUNCEMENT_BYTES`].
    pub fn fetch_raw(&self, cid: &Cid) -> Result<Option<Vec<u8>>, GatewayFetchError> {
        let request = http::Request::get(format!("{}/ipfs/{cid}?format=raw", self.base))
            .header(http::header::ACCEPT, RAW_BLOCK)
            .body(Vec::new())
            .expect(
                "the base was checked with an object path appended at construction, and a \
                 CID's text is lowercase base32",
            );
        let response = match self
            .transport
            .execute_bounded(request, MAX_ANNOUNCEMENT_BYTES)
        {
            Ok(response) => response,
            // The request was sent, so the gateway took it: errors.md:16
            // counts it reachable, and the content not available. Every other
            // timeout kind, those ureq may add included, stays a failure.
            Err(TransportError::Http(ureq::Error::Timeout(
                ureq::Timeout::RecvResponse | ureq::Timeout::RecvBody,
            ))) => return Ok(None),
            Err(TransportError::BodyTooLarge { limit }) => {
                return Err(GatewayFetchError::TooLarge { cid: *cid, limit });
            }
            Err(source) => return Err(GatewayFetchError::Transport { cid: *cid, source }),
        };
        let status = response.status().as_u16();
        match answer(status) {
            Answer::Bytes => Ok(Some(response.into_body())),
            Answer::NotHeld => Ok(None),
            Answer::Failed => Err(GatewayFetchError::Status { cid: *cid, status }),
        }
    }
}

impl<T: BtcTransport> ContentSource for IpfsGateway<T> {
    fn fetch(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
        self.fetch_raw(cid).map_err(|error| match error {
            GatewayFetchError::TooLarge { limit, .. } => ContentSourceError::too_large(limit),
            other => ContentSourceError::new(other),
        })
    }
}

/// What a gateway's status says about the requested content.
enum Answer {
    /// The body is the content.
    Bytes,
    /// The gateway does not hold the content, or will not serve it.
    NotHeld,
    /// The gateway could not answer.
    Failed,
}

/// The one place a gateway status is read. 404 says the content is not
/// retrievable from this gateway, 410 that the gateway refuses to serve it,
/// and 504 that the gateway's own retrieval of it timed out
/// (specs.ipfs.tech/http-gateways/path-gateway, Response Status Codes): the
/// gateway took the request and answered, so the content is not available
/// (did-btcr2/src/errors.md:16 counts a service that took the request
/// reachable even if the request times out). 500, 502 and 503 are what a
/// proxy in front of a gateway that is down answers, so they, and every other
/// status, are a failure: a service that could not be reached is never
/// reported as missing data.
fn answer(status: u16) -> Answer {
    match status {
        200..=299 => Answer::Bytes,
        404 | 410 | 504 => Answer::NotHeld,
        _ => Answer::Failed,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::*;

    /// What the fake gateway does with a request.
    #[derive(Clone, Debug)]
    enum Scripted {
        /// Answer with this status and body.
        Answer(u16, Vec<u8>),
        /// Fail as a connection reset (an I/O error).
        Reset,
        /// Fail as a ureq timeout of this kind.
        Timeout(ureq::Timeout),
    }

    /// A transport keyed by request URI, recording each request's URI and
    /// `Accept` header. It implements `execute` only, so a gateway over it
    /// goes through the default bounded execute.
    #[derive(Clone, Debug, Default)]
    struct FakeGateway {
        answers: Rc<RefCell<BTreeMap<String, Scripted>>>,
        seen: Rc<RefCell<Vec<Seen>>>,
    }

    /// A request's URI and its `Accept` header, if any.
    type Seen = (String, Option<String>);

    impl FakeGateway {
        fn script(&self, uri: impl Into<String>, scripted: Scripted) {
            self.answers.borrow_mut().insert(uri.into(), scripted);
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.borrow().clone()
        }
    }

    impl BtcTransport for FakeGateway {
        fn execute(
            &self,
            req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            let uri = req.uri().to_string();
            let accept = req
                .headers()
                .get(http::header::ACCEPT)
                .map(|v| v.to_str().expect("an ASCII header").to_string());
            self.seen.borrow_mut().push((uri.clone(), accept));
            let scripted = self
                .answers
                .borrow()
                .get(&uri)
                .cloned()
                .unwrap_or_else(|| panic!("no answer for `{uri}`"));
            match scripted {
                Scripted::Answer(status, body) => Ok(http::Response::builder()
                    .status(status)
                    .body(body)
                    .expect("a valid status and body")),
                Scripted::Reset => Err(TransportError::Io(std::io::Error::other(
                    "connection reset",
                ))),
                Scripted::Timeout(kind) => Err(TransportError::Http(ureq::Error::Timeout(kind))),
            }
        }
    }

    fn cid(n: u8) -> Cid {
        Cid::from(Sha256Hash::from([n; 32]))
    }

    fn object_uri(cid: &Cid) -> String {
        format!("https://gw.example/ipfs/{cid}?format=raw")
    }

    /// A gateway at `https://gw.example` that answers `cid(1)` as scripted.
    fn gateway_answering(scripted: Scripted) -> (IpfsGateway<FakeGateway>, FakeGateway) {
        let fake = FakeGateway::default();
        fake.script(object_uri(&cid(1)), scripted);
        let gateway = IpfsGateway::new("https://gw.example", fake.clone()).expect("a valid URL");
        (gateway, fake)
    }

    /// A success is the bytes, unjudged; 404, 410 and 504 are not available;
    /// every other status, 500, 502 and 503 included, is a failed source
    /// carrying the status, so an outage or a refusal is never read as missing
    /// data (did-btcr2/src/errors.md:16).
    #[test]
    fn gateway_answers_map_by_status() {
        for status in [200, 204, 299] {
            let (gateway, _) = gateway_answering(Scripted::Answer(status, b"bytes".to_vec()));
            assert_eq!(
                gateway.fetch_raw(&cid(1)).expect("a success"),
                Some(b"bytes".to_vec()),
                "{status}"
            );
        }
        for status in [404, 410, 504] {
            let (gateway, _) = gateway_answering(Scripted::Answer(status, b"no".to_vec()));
            assert_eq!(
                gateway.fetch_raw(&cid(1)).expect("not held"),
                None,
                "{status}"
            );
        }
        for status in [400, 429, 451, 500, 502, 503, 301] {
            let (gateway, _) = gateway_answering(Scripted::Answer(status, b"page".to_vec()));
            let error = gateway.fetch_raw(&cid(1)).expect_err("a failed source");
            assert!(
                matches!(
                    error,
                    GatewayFetchError::Status { cid: c, status: s } if c == cid(1) && s == status
                ),
                "{status}: {error:?}"
            );
        }
    }

    /// A request that does not complete, a connection failure or a timeout
    /// before the gateway took the request, is a failed source.
    #[test]
    fn a_gateway_transport_failure_is_a_failed_source() {
        for scripted in [Scripted::Reset, Scripted::Timeout(ureq::Timeout::Global)] {
            let (gateway, _) = gateway_answering(scripted);
            let error = gateway.fetch_raw(&cid(1)).expect_err("a failed source");
            match &error {
                GatewayFetchError::Transport { cid: c, source } => {
                    assert_eq!(*c, cid(1));
                    assert!(
                        matches!(
                            source,
                            TransportError::Io(_)
                                | TransportError::Http(ureq::Error::Timeout(ureq::Timeout::Global))
                        ),
                        "{source:?}"
                    );
                }
                other => panic!("a transport failure: {other:?}"),
            }
        }
    }

    /// A timeout waiting for the response headers or the body comes after the
    /// gateway took the request: not available (did-btcr2/src/errors.md:16).
    #[test]
    fn a_response_or_body_timeout_is_not_available() {
        for kind in [ureq::Timeout::RecvResponse, ureq::Timeout::RecvBody] {
            let (gateway, _) = gateway_answering(Scripted::Timeout(kind));
            assert_eq!(
                gateway.fetch_raw(&cid(1)).expect("not available"),
                None,
                "{kind:?}"
            );
        }
    }

    /// A timeout resolving the host, connecting or sending the request means
    /// the gateway never took it; the per-call and whole-request bounds say
    /// nothing of the phase. Each is a failed source carrying the timeout.
    #[test]
    fn a_connect_phase_or_unclassified_timeout_is_a_failed_source() {
        for kind in [
            ureq::Timeout::Resolve,
            ureq::Timeout::Connect,
            ureq::Timeout::SendRequest,
            ureq::Timeout::Global,
            ureq::Timeout::PerCall,
        ] {
            let (gateway, _) = gateway_answering(Scripted::Timeout(kind));
            let error = gateway.fetch_raw(&cid(1)).expect_err("a failed source");
            assert!(
                matches!(
                    &error,
                    GatewayFetchError::Transport {
                        cid: c,
                        source: TransportError::Http(ureq::Error::Timeout(k)),
                    } if *c == cid(1) && *k == kind
                ),
                "{kind:?}: {error:?}"
            );
        }
    }

    /// A success over the bound is too large and names the bound; a body of
    /// exactly the bound is the content.
    #[test]
    fn a_gateway_body_over_the_bound_is_too_large() {
        let (gateway, _) =
            gateway_answering(Scripted::Answer(200, vec![0; MAX_ANNOUNCEMENT_BYTES + 1]));
        let error = gateway.fetch_raw(&cid(1)).expect_err("too large");
        assert!(
            matches!(
                error,
                GatewayFetchError::TooLarge { cid: c, limit } if c == cid(1)
                    && limit == MAX_ANNOUNCEMENT_BYTES
            ),
            "{error:?}"
        );

        let (gateway, _) =
            gateway_answering(Scripted::Answer(200, vec![0; MAX_ANNOUNCEMENT_BYTES]));
        let bytes = gateway
            .fetch_raw(&cid(1))
            .expect("at the bound")
            .expect("held");
        assert_eq!(bytes.len(), MAX_ANNOUNCEMENT_BYTES);
    }

    /// Every request asks for the object's raw block, by the query parameter
    /// and by the `Accept` header a strict trustless gateway requires.
    #[test]
    fn a_gateway_request_asks_for_a_raw_block() {
        let fake = FakeGateway::default();
        for n in [1, 2] {
            fake.script(object_uri(&cid(n)), Scripted::Answer(404, Vec::new()));
        }
        let gateway = IpfsGateway::new("https://gw.example", fake.clone()).expect("a valid URL");
        for n in [1, 2] {
            assert_eq!(gateway.fetch_raw(&cid(n)).expect("not held"), None);
        }
        assert_eq!(
            fake.seen(),
            [1, 2]
                .map(|n| (
                    object_uri(&cid(n)),
                    Some("application/vnd.ipld.raw".to_string())
                ))
                .to_vec()
        );
    }

    /// A URL requests cannot be formed from is refused at construction,
    /// before any request, and the refusal names the fault without any part
    /// of the URL.
    #[test]
    fn a_gateway_url_is_refused_before_any_request_without_echo() {
        let fragments = [
            "user:pass",
            "k=v",
            "#frag",
            "gw.example",
            "gw example",
            "/a b",
            "ftp:",
        ];
        for (url, expected) in [
            ("https://user:pass@gw.example", GatewayUrlError::UserInfo),
            ("https://gw.example/?k=v", GatewayUrlError::Query),
            ("https://user:pass@gw.example/?k=v", GatewayUrlError::Query),
            ("https://gw.example#frag", GatewayUrlError::Fragment),
            ("", GatewayUrlError::NotAUri),
            ("ftp://gw.example", GatewayUrlError::NotHttp),
            ("https://", GatewayUrlError::NotHttp),
            ("gw.example", GatewayUrlError::NotHttp),
            ("https://gw example", GatewayUrlError::NotAUri),
            ("https://gw.example/a b", GatewayUrlError::NotAUri),
            ("https://gw.example/ipfs", GatewayUrlError::IpfsPath),
            ("https://gw.example/ipfs/", GatewayUrlError::IpfsPath),
            (
                "https://gw.example/prefix/ipfs//",
                GatewayUrlError::IpfsPath,
            ),
            (
                "https://user:pass@gw.example/ipfs",
                GatewayUrlError::UserInfo,
            ),
        ] {
            let fake = FakeGateway::default();
            let error = IpfsGateway::new(url, fake.clone()).expect_err("refused");
            assert_eq!(
                std::mem::discriminant(&error),
                std::mem::discriminant(&expected),
                "{url:?}: {error:?}"
            );
            assert!(fake.seen().is_empty(), "{url:?}: no request is made");
            let message = error.to_string();
            for fragment in fragments {
                assert!(!message.contains(fragment), "{url:?}: {message}");
            }
            assert_eq!(
                ipfs_gateway_base_url(url).map_err(|e| std::mem::discriminant(&e)),
                Err(std::mem::discriminant(&expected)),
                "{url:?}"
            );
        }
    }

    /// Trailing slashes are dropped, so an object path never holds `//`; a
    /// path prefix is kept, unless its last segment is `ipfs`. A host named
    /// `ipfs`, or a segment that only contains the word, is a base like any
    /// other.
    #[test]
    fn a_gateway_base_url_is_normalized() {
        for (url, base) in [
            ("https://gw.example//", "https://gw.example"),
            ("https://gw.example/", "https://gw.example"),
            ("https://gw.example", "https://gw.example"),
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            ("https://gw.example/prefix", "https://gw.example/prefix"),
            ("https://gw.example/prefix/", "https://gw.example/prefix"),
            ("http://ipfs", "http://ipfs"),
            ("http://ipfs:8080/", "http://ipfs:8080"),
            (
                "https://gw.example/ipfs/prefix",
                "https://gw.example/ipfs/prefix",
            ),
            ("https://gw.example/my-ipfs", "https://gw.example/my-ipfs"),
        ] {
            assert_eq!(ipfs_gateway_base_url(url).expect("valid"), base, "{url}");
        }

        let fake = FakeGateway::default();
        fake.script(
            format!("https://gw.example/prefix/ipfs/{}?format=raw", cid(1)),
            Scripted::Answer(200, b"x".to_vec()),
        );
        let gateway =
            IpfsGateway::new("https://gw.example/prefix/", fake.clone()).expect("a valid URL");
        assert_eq!(
            gateway.fetch_raw(&cid(1)).expect("held"),
            Some(b"x".to_vec())
        );
    }

    /// As a content source, content over the bound is the too-large kind,
    /// naming the bound, and every other failure is a failed source whose
    /// cause is the gateway's typed error.
    #[test]
    fn the_content_source_keeps_too_large_apart_from_a_failure() {
        let (gateway, _) =
            gateway_answering(Scripted::Answer(200, vec![0; MAX_ANNOUNCEMENT_BYTES + 1]));
        let error = gateway.fetch(&cid(1)).expect_err("too large");
        assert_eq!(error.too_large_limit(), Some(4_194_304));
        assert!(error.get_ref().is_none(), "{error:?}");

        for scripted in [Scripted::Answer(502, Vec::new()), Scripted::Reset] {
            let (gateway, _) = gateway_answering(scripted);
            let error = gateway.fetch(&cid(1)).expect_err("a failed source");
            assert_eq!(error.too_large_limit(), None, "{error:?}");
            assert!(
                error.get_ref().is_some_and(|c| c.is::<GatewayFetchError>()),
                "{error:?}"
            );
        }

        let (gateway, _) = gateway_answering(Scripted::Answer(200, b"x".to_vec()));
        assert_eq!(gateway.fetch(&cid(1)).expect("held"), Some(b"x".to_vec()));
        let (gateway, _) = gateway_answering(Scripted::Answer(410, Vec::new()));
        assert_eq!(gateway.fetch(&cid(1)).expect("not held"), None);
    }

    /// The default bounded execute hands back a non-2xx answer with an empty
    /// body whatever its length, and refuses a 2xx body over the bound.
    #[test]
    fn the_default_bounded_execute_drops_a_non_2xx_body() {
        let fake = FakeGateway::default();
        fake.script("https://gw.example/a", Scripted::Answer(404, vec![0; 10]));
        fake.script("https://gw.example/b", Scripted::Answer(502, vec![0; 10]));
        fake.script("https://gw.example/c", Scripted::Answer(200, vec![0; 3]));
        fake.script("https://gw.example/d", Scripted::Answer(200, vec![0; 4]));
        let request = |path: &str| {
            http::Request::get(format!("https://gw.example/{path}"))
                .body(Vec::new())
                .expect("a valid request")
        };
        for (path, status) in [("a", 404), ("b", 502)] {
            let response = fake.execute_bounded(request(path), 3).expect("an answer");
            assert_eq!(response.status().as_u16(), status);
            assert!(response.body().is_empty(), "{path}");
        }
        let response = fake.execute_bounded(request("c"), 3).expect("at the bound");
        assert_eq!(response.body().len(), 3);
        let error = fake
            .execute_bounded(request("d"), 3)
            .expect_err("over the bound");
        assert!(
            matches!(error, TransportError::BodyTooLarge { limit: 3 }),
            "{error:?}"
        );
    }

    /// The HTTP binding builds each gateway once and clones it per request
    /// from a resolver shared across threads.
    #[test]
    fn an_ipfs_gateway_over_ureq_is_clone_send_and_sync() {
        fn assert_traits<T: Clone + Send + Sync>() {}
        assert_traits::<IpfsGateway<crate::UreqTransport>>();
    }
}
