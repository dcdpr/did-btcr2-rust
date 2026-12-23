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

/// The whole-request bound of an Esplora request: 30 s from the DNS lookup to
/// the last byte of the body, redirects included.
const ESPLORA_TIMEOUT: Duration = Duration::from_secs(30);

/// The deadlines of one content request (an IPFS gateway fetch), by phase.
///
/// Each phase budget starts when the phase before it completes and ends the
/// request with that phase's `ureq::Timeout` kind; `global` runs from the
/// start of the request, across redirects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ContentTimeouts {
    /// The DNS lookup (`ureq::Timeout::Resolve`).
    resolve: Duration,
    /// Opening the connection, the proxy's CONNECT and the TLS handshake
    /// included (`ureq::Timeout::Connect`).
    connect: Duration,
    /// Sending the request headers (`ureq::Timeout::SendRequest`).
    send_request: Duration,
    /// Sending a request body; a gateway GET sends none
    /// (`ureq::Timeout::SendBody`).
    send_body: Duration,
    /// Waiting for the response headers once the request was sent
    /// (`ureq::Timeout::RecvResponse`).
    recv_response: Duration,
    /// Reading the whole response body, a total and not a per-read bound
    /// (`ureq::Timeout::RecvBody`).
    recv_body: Duration,
    /// The backstop over the whole request, redirects included
    /// (`ureq::Timeout::Global`).
    global: Duration,
}

impl ContentTimeouts {
    /// The sum of the phase budgets: the longest one hop can take before a
    /// phase deadline fires.
    #[cfg(test)]
    fn phase_sum(&self) -> Duration {
        self.resolve
            + self.connect
            + self.send_request
            + self.send_body
            + self.recv_response
            + self.recv_body
    }
}

/// The content agent's budgets. Before the request is sent (resolve, connect,
/// send the request or a body) a phase has 5 s: a gateway that takes longer
/// to accept a connection is treated as down. Once it was sent, the response
/// headers and then the body each have 30 s, the whole-request bound content
/// requests had before, so a gateway that answered then still answers. Kubo's
/// default `Gateway.RetrievalTimeout` is 30 s, after which it answers 504, so
/// a slow retrieval ends as not available whichever deadline fires first.
/// `global` (90 s) is strictly above the 80 s sum of the phases, so on a
/// single hop a phase deadline always fires before it and names its phase.
const CONTENT_TIMEOUTS: ContentTimeouts = ContentTimeouts {
    resolve: Duration::from_secs(5),
    connect: Duration::from_secs(5),
    send_request: Duration::from_secs(5),
    send_body: Duration::from_secs(5),
    recv_response: Duration::from_secs(30),
    recv_body: Duration::from_secs(30),
    global: Duration::from_secs(90),
};

/// Which deadlines an agent applies.
#[derive(Clone, Copy, Debug)]
enum Deadlines {
    /// Esplora: [`ESPLORA_TIMEOUT`] end to end, no phase deadline.
    Esplora,
    /// Content: a deadline per phase and a backstop.
    Content(ContentTimeouts),
}

/// Build a configured HTTP agent.
///
/// The User-Agent is REQUIRED — the mutinynet endpoint returns 403 to UA-less
/// requests. `http_status_as_error(false)` makes a non-2xx response surface as
/// a [`http::Response`] (status + body preserved) rather than a `ureq::Error`,
/// so the facade can type non-2xx deterministically.
///
/// Two configurations bound a slow or hostile server:
/// - [`Deadlines::Esplora`]: [`ESPLORA_TIMEOUT`] (30 s) end to end, reported
///   as `ureq::Timeout::Global` whatever the phase. A per-phase split would
///   either raise the worst case of an Esplora request above 30 s or cut the
///   wait for a slow but working answer, and nothing reads the phase of an
///   Esplora timeout.
/// - [`Deadlines::Content`]: a deadline per phase ([`ContentTimeouts`]), so a
///   timeout says whether the service took the request. A resolve, connect
///   or send timeout means it did not; a response or body timeout means it
///   did, and did-btcr2/src/errors.md:16 counts a CAS service that took the
///   request as reachable even if the request times out. ureq reports
///   whichever configured deadline expires first among the current phase's,
///   Global and PerCall (ureq-3.4.2 `src/timings.rs:151-176`), and starts a
///   phase's budget when the phase before it completes (`:158-166`).
///   `global` is the backstop, above the sum of the phases.
///
/// Redirects: for each redirect hop ureq calls `CallTimings::new_call`
/// (`src/run.rs:94`), which keeps only the Global start and restarts PerCall
/// (`src/timings.rs:107-116`), so every hop gets fresh phase budgets while
/// Global counts from the first request. Across redirects Global may fire
/// first; a Global timeout is a failed source, so that case fails closed.
///
/// Proxies: with a proxy, the connect phase covers only the connection to the
/// proxy and its CONNECT; a response timeout may then be a proxy waiting on a
/// gateway that is down. errors.md still counts the service reachable: the
/// request was taken.
///
/// With [`ProxyChoice::FromEnvironment`] the agent keeps ureq's default: a proxy
/// named by `ALL_PROXY`, `HTTPS_PROXY` or `HTTP_PROXY` (or their lowercase
/// forms) carries every request to a host `NO_PROXY` does not list, loopback
/// included. With [`ProxyChoice::Direct`] it connects directly.
fn build_agent(proxy: ProxyChoice, deadlines: Deadlines) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .user_agent(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        ))
        .http_status_as_error(false);
    let config = match deadlines {
        Deadlines::Esplora => config.timeout_global(Some(ESPLORA_TIMEOUT)),
        Deadlines::Content(t) => config
            .timeout_resolve(Some(t.resolve))
            .timeout_connect(Some(t.connect))
            .timeout_send_request(Some(t.send_request))
            .timeout_send_body(Some(t.send_body))
            .timeout_recv_response(Some(t.recv_response))
            .timeout_recv_body(Some(t.recv_body))
            .timeout_global(Some(t.global)),
    };
    match proxy {
        ProxyChoice::FromEnvironment => config.build().into(),
        ProxyChoice::Direct => config.proxy(None).build().into(),
    }
}

/// Whether an agent takes its proxy from the environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    proxy: ProxyChoice,
}

impl UreqTransport {
    /// Create a production transport for Esplora requests: each request is
    /// bounded to 30 s end to end. A proxy named in the environment
    /// (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, or their lowercase forms)
    /// carries every request to a host `NO_PROXY` does not list.
    pub fn new() -> Self {
        Self::with(ProxyChoice::FromEnvironment, Deadlines::Esplora)
    }

    /// As [`UreqTransport::new`], except that every request goes directly to
    /// its host: the proxy environment variables are ignored. For a server on
    /// this host, such as a test's loopback fake, which a proxy from the
    /// environment would otherwise intercept.
    pub fn without_proxy() -> Self {
        Self::with(ProxyChoice::Direct, Deadlines::Esplora)
    }

    /// The transport for CAS content sources, such as an
    /// [`IpfsGateway`](crate::IpfsGateway): a new agent, with its own
    /// connection pool, that takes its proxy as this transport does and keeps
    /// its User-Agent and status handling, but bounds each request by phase.
    ///
    /// A gateway that took the request and then did not answer in time is
    /// reachable under did-btcr2/src/errors.md:16, and one that could not be
    /// reached is not, so the gateway must learn in which phase a request
    /// timed out. The budgets: 5 s each to resolve the host, connect (a
    /// proxy's CONNECT and the TLS handshake included), send the request
    /// headers and send a body; 30 s for the response headers once the request
    /// was sent; 30 s for the whole body; and a 90 s backstop over the whole
    /// request, redirects included. On one hop a phase deadline fires first
    /// and names its phase; across redirects the backstop may fire first,
    /// which the gateway counts as a failure.
    pub fn for_content(&self) -> UreqTransport {
        Self::with(self.proxy, Deadlines::Content(CONTENT_TIMEOUTS))
    }

    /// A direct content transport with the given budgets, for tests that
    /// make a phase deadline fire against a loopback server.
    #[cfg(test)]
    fn content_with(timeouts: ContentTimeouts) -> Self {
        Self::with(ProxyChoice::Direct, Deadlines::Content(timeouts))
    }

    fn with(proxy: ProxyChoice, deadlines: Deadlines) -> Self {
        Self {
            agent: build_agent(proxy, deadlines),
            proxy,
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

    /// Holds whether or not a proxy variable is set: the environment is read as
    /// the process got it.
    #[test]
    fn without_proxy_ignores_the_proxy_environment() {
        let transport = UreqTransport::without_proxy();
        assert_eq!(transport.agent.config().proxy(), None);
    }

    /// The phase timeouts an agent configures, in phase order.
    fn phases(timeouts: ureq::config::Timeouts) -> [Option<Duration>; 7] {
        [
            timeouts.per_call,
            timeouts.resolve,
            timeouts.connect,
            timeouts.send_request,
            timeouts.send_body,
            timeouts.recv_response,
            timeouts.recv_body,
        ]
    }

    /// The Esplora agent, with or without a proxy, bounds a request to 30 s
    /// end to end and sets no phase deadline.
    #[test]
    fn the_esplora_agent_keeps_one_30_second_bound_and_no_phase_deadline() {
        let (with, without) = (UreqTransport::new(), UreqTransport::without_proxy());
        let (with, without) = (with.agent.config(), without.agent.config());
        for config in [with, without] {
            assert_eq!(config.timeouts().global, Some(Duration::from_secs(30)));
            assert_eq!(config.timeouts().recv_response, None);
            assert_eq!(phases(config.timeouts()), [None; 7]);
            assert!(!config.http_status_as_error());
        }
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

    /// The content agent sets every phase deadline and a backstop above
    /// their sum, takes its proxy choice from the transport it came from, and
    /// keeps the User-Agent and status handling.
    #[test]
    fn the_content_agent_bounds_each_phase_under_a_larger_backstop() {
        let secs = |s| Some(Duration::from_secs(s));
        for source in [UreqTransport::new(), UreqTransport::without_proxy()] {
            let content = source.for_content();
            assert_eq!(content.proxy, source.proxy);
            let config = content.agent.config();
            let timeouts = config.timeouts();
            assert_eq!(
                phases(timeouts),
                [None, secs(5), secs(5), secs(5), secs(5), secs(30), secs(30)]
            );
            assert_eq!(timeouts.global, secs(90));
            assert!(!config.http_status_as_error());
            assert_eq!(
                format!("{:?}", config.user_agent()),
                format!("{:?}", source.agent.config().user_agent())
            );
        }
        assert!(CONTENT_TIMEOUTS.global > CONTENT_TIMEOUTS.phase_sum());
        assert_eq!(CONTENT_TIMEOUTS.phase_sum(), Duration::from_secs(80));
        assert_eq!(
            UreqTransport::without_proxy()
                .for_content()
                .agent
                .config()
                .proxy(),
            None
        );
        assert_eq!(UreqTransport::new().proxy, ProxyChoice::FromEnvironment);
    }

    /// Budgets for a loopback test: `phase` gets 50 ms through `set`, every
    /// other phase 5 s, and the backstop 20 s, so only `phase` can fire.
    fn budgets_with(set: impl FnOnce(&mut ContentTimeouts, Duration)) -> ContentTimeouts {
        let mut timeouts = ContentTimeouts {
            resolve: Duration::from_secs(5),
            connect: Duration::from_secs(5),
            send_request: Duration::from_secs(5),
            send_body: Duration::from_secs(5),
            recv_response: Duration::from_secs(5),
            recv_body: Duration::from_secs(5),
            global: Duration::from_secs(20),
        };
        set(&mut timeouts, Duration::from_millis(50));
        timeouts
    }

    /// A loopback server that reads one request, writes `reply`, and then
    /// holds the connection open, silent, until the test is done with it.
    struct Stalling {
        url: String,
        done: std::sync::mpsc::Sender<()>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Stalling {
        fn serve(reply: Vec<u8>) -> Self {
            use std::io::{BufRead as _, Write as _};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
            let url = format!(
                "http://{}/ipfs/x",
                listener.local_addr().expect("a local address")
            );
            let (done, until_done) = std::sync::mpsc::channel::<()>();
            let thread = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("a connection");
                let mut reader = std::io::BufReader::new(stream.try_clone().expect("a clone"));
                let mut line = String::new();
                while reader.read_line(&mut line).expect("the request") > 2 {
                    line.clear();
                }
                let mut stream = stream;
                stream.write_all(&reply).expect("the reply");
                stream.flush().expect("the reply");
                let _ = until_done.recv_timeout(Duration::from_secs(30));
            });
            Self {
                url,
                done,
                thread: Some(thread),
            }
        }

        fn get(
            &self,
            transport: &UreqTransport,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            let request = http::Request::get(&self.url)
                .body(Vec::new())
                .expect("a valid request");
            transport.execute_bounded(request, 1024)
        }
    }

    impl Drop for Stalling {
        fn drop(&mut self) {
            let _ = self.done.send(());
            if let Some(thread) = self.thread.take() {
                let outcome = thread.join();
                if !std::thread::panicking() {
                    outcome.expect("the server thread");
                }
            }
        }
    }

    fn assert_timeout(
        outcome: Result<http::Response<Vec<u8>>, TransportError>,
        expected: ureq::Timeout,
    ) {
        match outcome {
            Err(TransportError::Http(ureq::Error::Timeout(kind))) => assert_eq!(kind, expected),
            other => panic!("a {expected:?} timeout: {other:?}"),
        }
    }

    /// A server that takes the request and sends nothing fires the response
    /// deadline, not the backstop.
    #[test]
    fn a_server_silent_after_the_request_is_a_response_timeout() {
        let server = Stalling::serve(Vec::new());
        let transport = UreqTransport::content_with(budgets_with(|t, d| t.recv_response = d));
        assert_timeout(server.get(&transport), ureq::Timeout::RecvResponse);
    }

    /// A server that sends the headers and part of the body, then stalls,
    /// fires the body deadline, surfaced through the bounded body read.
    #[test]
    fn a_body_stalling_midway_is_a_body_timeout() {
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec();
        reply.extend_from_slice(&[b'x'; 10]);
        let server = Stalling::serve(reply);
        let transport = UreqTransport::content_with(budgets_with(|t, d| t.recv_body = d));
        assert_timeout(server.get(&transport), ureq::Timeout::RecvBody);
    }

    /// As above through the gzip decoder: a truncated gzip stream that stalls
    /// is still the body deadline.
    #[test]
    fn a_gzip_body_stalling_midway_is_a_body_timeout() {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&[b'x'; 4096]).expect("compress");
        let gzip = encoder.finish().expect("compress");
        let sent = &gzip[..gzip.len() / 2];
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gzip.len()
        )
        .into_bytes();
        reply.extend_from_slice(sent);
        let server = Stalling::serve(reply);
        let transport = UreqTransport::content_with(budgets_with(|t, d| t.recv_body = d));
        assert_timeout(server.get(&transport), ureq::Timeout::RecvBody);
    }
}
