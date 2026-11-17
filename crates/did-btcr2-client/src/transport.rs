//! The transport seam.
//!
//! [`BtcTransport`] abstracts the single HTTP operation the facade needs:
//! execute a request and return the response. The production [`UreqTransport`]
//! wraps a configured `ureq::Agent`; an in-process fake implementing the same
//! trait is injected for offline tests. No HTTP code lives in the sans-I/O core
//! — it all lives behind this trait.

use std::io::Read as _;
use std::time::Duration;

use crate::error::TransportError;

/// Largest Esplora answer the client reads, in decoded bytes: 64 MiB.
///
/// The bound counts bytes after gzip or brotli is undone, for every
/// endpoint the client calls. ureq's own limit (10 MiB) counts bytes on the
/// wire, and compressed JSON decodes to several times that, so this bound
/// refuses no honest answer that read before. It still refuses a
/// compression bomb, whose ratio is near 1000 to 1, and one read holds at
/// most this many bytes in memory.
///
/// The cost that remains: a page of `/address/{address}/txs` holds up to
/// 25 confirmed transactions, so enough large transactions paying to a
/// beacon address make that DID unresolvable through this client, and the
/// fees for that rise with this bound. Resolver policy, not a validity rule.
pub const MAX_ESPLORA_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Abstracts the facade's one HTTP operation: execute a request, get a response.
///
/// The request and response carry `Vec<u8>` bodies. `esploda::Req` is
/// `http::Request<()>`; normalize it via `req.map(|()| Vec::new())` before
/// calling [`BtcTransport::execute`].
pub trait BtcTransport {
    /// Execute an HTTP request and return the response.
    ///
    /// A non-2xx status is returned as a normal [`http::Response`] (not an
    /// error) so the caller can type it deterministically; a genuine network
    /// failure (DNS, connect, timeout) is a [`TransportError`].
    ///
    /// The production transport, [`UreqTransport`], reads at most
    /// [`MAX_ESPLORA_BODY_BYTES`] decoded bytes of any response, whatever its
    /// status, and returns [`TransportError::BodyTooLarge`] past it.
    fn execute(
        &self,
        req: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Vec<u8>>, TransportError>;

    /// As [`BtcTransport::execute`], reading the body of a 2xx response only
    /// and holding at most `max_body` bytes of it. A longer 2xx body is
    /// [`TransportError::BodyTooLarge`]. A response that is not 2xx comes back
    /// with an empty body, unread: its status is all a caller of this method
    /// acts on, so an oversized error page can never become a size failure.
    ///
    /// The default reads the body through `execute` and then checks it, so it
    /// reads as much as `execute` does: at most [`MAX_ESPLORA_BODY_BYTES`]
    /// when `execute` is [`UreqTransport`]'s, whatever `max_body` is.
    /// [`UreqTransport`] overrides it to stop reading at `max_body + 1`
    /// decoded bytes. A wrapping transport (a pacing or recording one in a
    /// developer tool) must override it too and forward to its inner
    /// transport's `execute_bounded`; one that only delegates `execute`
    /// inherits this default and reads up to its inner `execute`'s bound
    /// before checking `max_body`.
    fn execute_bounded(
        &self,
        req: http::Request<Vec<u8>>,
        max_body: usize,
    ) -> Result<http::Response<Vec<u8>>, TransportError> {
        let response = self.execute(req)?;
        if !response.status().is_success() {
            return Ok(response.map(|_| Vec::new()));
        }
        if response.body().len() > max_body {
            return Err(TransportError::BodyTooLarge { limit: max_body });
        }
        Ok(response)
    }
}

/// Build a configured HTTP agent.
///
/// The User-Agent is REQUIRED — the mutinynet endpoint returns 403 to UA-less
/// requests — and a 30s global timeout bounds a slow or hostile server.
/// `http_status_as_error(false)` makes a non-2xx response surface as a
/// [`http::Response`] (status + body preserved) rather than a `ureq::Error`,
/// so the facade can type non-2xx deterministically.
///
/// With [`ProxyChoice::FromEnvironment`] the agent keeps ureq's default: a proxy
/// named by `ALL_PROXY`, `HTTPS_PROXY` or `HTTP_PROXY` (or their lowercase
/// forms) carries every request to a host `NO_PROXY` does not list, loopback
/// included. With [`ProxyChoice::Direct`] it connects directly.
fn build_agent(proxy: ProxyChoice) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .user_agent(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        ))
        .http_status_as_error(false);
    match proxy {
        ProxyChoice::FromEnvironment => config.build().into(),
        ProxyChoice::Direct => config.proxy(None).build().into(),
    }
}

/// Whether an agent takes its proxy from the environment.
#[derive(Clone, Copy)]
enum ProxyChoice {
    /// ureq's default: the proxy the environment names, if any.
    FromEnvironment,
    /// No proxy, whatever the environment names.
    Direct,
}

/// The production transport: a `ureq::Agent` configured per `build_agent`.
/// Cloning shares the agent (its connection pool), so a caller that needs a
/// second handle — one moved into a client, one kept — does not build a
/// second agent.
#[derive(Clone, Debug)]
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    /// Create a production transport with the configured agent. A proxy named
    /// in the environment (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, or their
    /// lowercase forms) carries every request to a host `NO_PROXY` does not
    /// list.
    pub fn new() -> Self {
        Self {
            agent: build_agent(ProxyChoice::FromEnvironment),
        }
    }

    /// As [`UreqTransport::new`], except that every request goes directly to
    /// its host: the proxy environment variables are ignored. For a server on
    /// this host, such as a test's loopback fake, which a proxy from the
    /// environment would otherwise intercept.
    pub fn without_proxy() -> Self {
        Self {
            agent: build_agent(ProxyChoice::Direct),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl BtcTransport for UreqTransport {
    fn execute(
        &self,
        req: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Vec<u8>>, TransportError> {
        // The agent is configured `http_status_as_error(false)`, so a non-2xx
        // response is returned here as a `Response` rather than an `Err`; only a
        // genuine network failure becomes `TransportError::Http`.
        let mut resp = self.agent.run(req)?;
        let status = resp.status();
        // Every status: a caller types an error answer by its body, so that
        // body is read too, under the same bound.
        let body = read_decoded(&mut resp, MAX_ESPLORA_BODY_BYTES)?;

        // The facade only inspects status + body; response headers are not
        // forwarded. A `Response::builder().status(<valid status>).body(_)` is
        // infallible, so this `expect` is statically justified.
        http::Response::builder()
            .status(status)
            .body(body)
            .map_err(|e| TransportError::Io(std::io::Error::other(e.to_string())))
    }

    fn execute_bounded(
        &self,
        req: http::Request<Vec<u8>>,
        max_body: usize,
    ) -> Result<http::Response<Vec<u8>>, TransportError> {
        let mut resp = self.agent.run(req)?;
        let status = resp.status();
        let body = if status.is_success() {
            read_decoded(&mut resp, max_body)?
        } else {
            Vec::new()
        };
        http::Response::builder()
            .status(status)
            .body(body)
            .map_err(|e| TransportError::Io(std::io::Error::other(e.to_string())))
    }
}

/// Read `resp`'s body, decoded, keeping at most `max_body` bytes: past that
/// it is [`TransportError::BodyTooLarge`] after reading `max_body + 1`.
///
/// `take` bounds the decoded stream. ureq's own body limit counts the bytes
/// on the wire, before gzip or brotli is undone, so it does not bound memory;
/// `as_reader` applies no limit of its own.
fn read_decoded(
    resp: &mut http::Response<ureq::Body>,
    max_body: usize,
) -> Result<Vec<u8>, TransportError> {
    let cap = u64::try_from(max_body)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut body = Vec::new();
    // `ureq::Error::from` unwraps a ureq error carried inside the I/O error,
    // such as a timeout while reading the body.
    resp.body_mut()
        .as_reader()
        .take(cap)
        .read_to_end(&mut body)
        .map_err(|e| TransportError::Http(ureq::Error::from(e)))?;
    if body.len() > max_body {
        return Err(TransportError::BodyTooLarge { limit: max_body });
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each test reads the environment as the process got it, so each holds
    /// whether or not a proxy variable is set.
    #[test]
    fn new_takes_its_proxy_from_the_environment() {
        let transport = UreqTransport::new();
        assert_eq!(
            transport.agent.config().proxy(),
            ureq::Proxy::try_from_env().as_ref()
        );
    }

    #[test]
    fn without_proxy_ignores_the_proxy_environment() {
        let transport = UreqTransport::without_proxy();
        assert_eq!(transport.agent.config().proxy(), None);
    }

    #[test]
    fn without_proxy_keeps_the_rest_of_the_configuration() {
        let (with, without) = (UreqTransport::new(), UreqTransport::without_proxy());
        let (with, without) = (with.agent.config(), without.agent.config());
        assert_eq!(with.timeouts().global, Some(Duration::from_secs(30)));
        assert_eq!(without.timeouts().global, with.timeouts().global);
        assert!(!with.http_status_as_error());
        assert!(!without.http_status_as_error());
        assert_eq!(
            format!("{:?}", without.user_agent()),
            format!("{:?}", with.user_agent())
        );
        assert!(
            format!("{:?}", with.user_agent()).contains(env!("CARGO_PKG_NAME")),
            "{:?}",
            with.user_agent()
        );
    }
}
