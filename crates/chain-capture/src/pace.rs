//! Request pacing and rate-limit retry for captures against a hosted indexer.
//!
//! The public Esplora indexers (mempool.space and its peers) rate-limit their
//! callers, and a capture session issues a burst of address, continuation-page
//! and block requests. Starting one request every 500 ms, and retrying an HTTP
//! 429 with a bounded exponential backoff, is what the generator of the test
//! vectors itself does against the same service, so a capture behaves no worse
//! than the tool that minted the data. A 429 whose `Retry-After` asks for a
//! longer wait than the backoff gets it, up to [`PacePolicy::max_retry_after`].
//!
//! [`PacedTransport`] sits *below* the recorder: the recorder refuses any
//! non-2xx answer to a transaction-list request, so a 429 has to be absorbed
//! here, and only the eventual successful body is ever passed up to be
//! recorded. Any other non-2xx status is passed up unchanged, where the
//! recorder still refuses it.
//!
//! Every wait goes through a [`Clock`], so the tests drive pacing and backoff
//! with a fake clock and never sleep for real.

use did_btcr2_client::{BtcTransport, TransportError};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// The HTTP status a rate-limiting indexer answers with.
const TOO_MANY_REQUESTS: u16 = 429;

/// A source of the current time and a way to wait.
pub trait Clock {
    /// The current instant.
    fn now(&self) -> Instant;
    /// Block for `duration`.
    fn sleep(&self, duration: Duration);
}

/// The real clock: [`Instant::now`] and a thread sleep.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// How requests are spaced and how a 429 is retried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacePolicy {
    /// The minimum gap between the starts of two requests in one session.
    pub spacing: Duration,
    /// How many times one request is sent before a run of 429s is a failure.
    /// At least one send always happens.
    pub max_attempts: u32,
    /// The wait after the first 429; each further 429 doubles it.
    pub first_backoff: Duration,
    /// The ceiling on any single backoff wait.
    pub max_backoff: Duration,
    /// The longest wait a 429's `Retry-After` can ask for; a longer value
    /// waits this long.
    pub max_retry_after: Duration,
}

impl PacePolicy {
    /// One request every 500 ms; a 429 retried up to 5 attempts, backoff 1 s
    /// doubling to 16 s, or the 429's `Retry-After` seconds when longer, up to
    /// 60 s.
    pub const fn public_indexer() -> Self {
        Self {
            spacing: Duration::from_millis(500),
            max_attempts: 5,
            first_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(16),
            max_retry_after: Duration::from_secs(60),
        }
    }

    /// No spacing and no retry, for a local regtest indexer.
    pub const fn unpaced() -> Self {
        Self {
            spacing: Duration::ZERO,
            max_attempts: 1,
            first_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            max_retry_after: Duration::ZERO,
        }
    }

    /// The wait after the `attempt`-th consecutive 429 (1-based):
    /// `first_backoff * 2^(attempt-1)`, capped at `max_backoff`.
    fn backoff(&self, attempt: u32) -> Duration {
        1u32.checked_shl(attempt.saturating_sub(1))
            .and_then(|factor| self.first_backoff.checked_mul(factor))
            .map_or(self.max_backoff, |wait| wait.min(self.max_backoff))
    }
}

/// When the last request of a session started. Shared by every
/// [`PacedTransport`] handle of one session so they are spaced as one stream.
#[derive(Debug, Default)]
pub struct PaceState {
    last_start: Option<Instant>,
}

/// A transport that spaces request starts and retries a rate-limited answer.
pub struct PacedTransport<T: BtcTransport, C: Clock> {
    inner: T,
    clock: C,
    policy: PacePolicy,
    state: Rc<RefCell<PaceState>>,
}

impl<T: BtcTransport, C: Clock> PacedTransport<T, C> {
    /// Wrap `inner`, spacing its requests against the session-wide `state`.
    pub fn sharing(inner: T, clock: C, policy: PacePolicy, state: Rc<RefCell<PaceState>>) -> Self {
        Self {
            inner,
            clock,
            policy,
            state,
        }
    }

    /// Wait until the session's spacing allows another request to start, then
    /// mark it started.
    fn wait_turn(&self) {
        let last_start = self.state.borrow().last_start;
        if let Some(last) = last_start {
            let ready_at = last + self.policy.spacing;
            let now = self.clock.now();
            if ready_at > now {
                self.clock.sleep(ready_at - now);
            }
        }
        self.state.borrow_mut().last_start = Some(self.clock.now());
    }

    /// Send `req` through `send`, spaced against the session and with a 429
    /// retried, as both reads of [`BtcTransport`] do here.
    fn with_retries(
        &self,
        req: http::Request<Vec<u8>>,
        send: impl Fn(http::Request<Vec<u8>>) -> Result<http::Response<Vec<u8>>, TransportError>,
    ) -> Result<http::Response<Vec<u8>>, TransportError> {
        // `http::Request` is not `Clone`; a retry rebuilds it from its parts.
        let (parts, body) = req.into_parts();
        let rebuild = || {
            let mut again = http::Request::new(body.clone());
            *again.method_mut() = parts.method.clone();
            *again.uri_mut() = parts.uri.clone();
            *again.version_mut() = parts.version;
            *again.headers_mut() = parts.headers.clone();
            again
        };

        let attempts = self.policy.max_attempts.max(1);
        for attempt in 1..=attempts {
            self.wait_turn();
            // A network failure is not a rate limit: it is returned at once,
            // and so is a body over a bounded read's limit.
            let resp = send(rebuild())?;
            if resp.status().as_u16() != TOO_MANY_REQUESTS {
                return Ok(resp);
            }
            if attempt < attempts {
                // A 429 may say how long to wait in `Retry-After` (RFC 6585 §4).
                // The wait is the longer of that and the backoff, but the header
                // can raise it only up to `max_retry_after`, so a hostile or
                // broken value holds a request for at most that long per attempt.
                // Only delay-seconds is read (see `retry_after`); a date, or a
                // header that is absent or not all digits, leaves the backoff.
                let backoff = self.policy.backoff(attempt);
                let wait = retry_after(&resp).map_or(backoff, |asked| {
                    asked.min(self.policy.max_retry_after).max(backoff)
                });
                self.clock.sleep(wait);
            }
        }
        Err(TransportError::Io(std::io::Error::other(format!(
            "HTTP 429 from {} after {attempts} attempts: the indexer is rate-limiting \
             this capture; wait and re-run the capture",
            parts.uri
        ))))
    }
}

impl<T: BtcTransport, C: Clock> BtcTransport for PacedTransport<T, C> {
    fn execute(
        &self,
        req: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Vec<u8>>, TransportError> {
        self.with_retries(req, |r| self.inner.execute(r))
    }

    /// Paced and retried as [`PacedTransport::execute`], reading through the
    /// inner transport's bounded read, so wrapping a transport never loosens
    /// its bound. A 429 comes back from the bounded read with its status and
    /// no body; the retry reads only the status and whatever `Retry-After`
    /// header the inner transport keeps.
    fn execute_bounded(
        &self,
        req: http::Request<Vec<u8>>,
        max_body: usize,
    ) -> Result<http::Response<Vec<u8>>, TransportError> {
        self.with_retries(req, |r| self.inner.execute_bounded(r, max_body))
    }
}

/// The wait a response's `Retry-After` header asks for, when it holds
/// delay-seconds.
///
/// RFC 9110 §10.2.3 allows an HTTP-date or delay-seconds (`1*DIGIT`). Only
/// delay-seconds is read: the pacing [`Clock`] is monotonic, so turning a date
/// into a wait would need a wall clock as well. The first value, trimmed of the
/// whitespace around it (in a header value that can only be spaces and tabs),
/// must be all ASCII digits, so `+5`, `5.0`, a blank value and a date read as
/// no header (`str::parse` alone would take `+5`).
/// A digit string too large for a `u64` saturates to `u64::MAX` seconds, as
/// RFC 9111 §1.2.2 has a cache treat an oversized delta-seconds, so the
/// caller's cap applies to it instead of the value being dropped.
fn retry_after(resp: &http::Response<Vec<u8>>) -> Option<Duration> {
    let value = resp
        .headers()
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim_ascii();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Every byte is a digit, so overflow is the only way the parse can fail.
    let secs = value.parse::<u64>().unwrap_or(u64::MAX);
    Some(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::RecordingTransport;
    use crate::upstream::{Reply, Upstream};
    use did_btcr2::cid::Cid;
    use did_btcr2::identifier::Sha256Hash;
    use did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES;
    use did_btcr2_client::{GatewayFetchError, IpfsGateway, MAX_ESPLORA_BODY_BYTES, UreqTransport};
    use std::collections::{BTreeMap, VecDeque};

    const BASE: &str = "https://indexer.example/api";
    const ADDR: &str = "tb1qpacedaddress";

    /// A clock that never waits: `sleep` records the duration and advances
    /// `now` by it, and a test can advance `now` by hand.
    #[derive(Clone)]
    struct FakeClock(Rc<RefCell<FakeClockState>>);

    struct FakeClockState {
        base: Instant,
        offset: Duration,
        sleeps: Vec<Duration>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self(Rc::new(RefCell::new(FakeClockState {
                base: Instant::now(),
                offset: Duration::ZERO,
                sleeps: Vec::new(),
            })))
        }

        fn advance(&self, by: Duration) {
            self.0.borrow_mut().offset += by;
        }

        fn sleeps(&self) -> Vec<Duration> {
            self.0.borrow().sleeps.clone()
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            let state = self.0.borrow();
            state.base + state.offset
        }

        fn sleep(&self, duration: Duration) {
            let mut state = self.0.borrow_mut();
            state.sleeps.push(duration);
            state.offset += duration;
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Seen {
        method: String,
        uri: String,
        body: Vec<u8>,
    }

    /// One canned reply: a status, a body and an optional `Retry-After` value.
    type CannedReply = (u16, String, Option<String>);

    /// Queued replies per request path, shared by every clone.
    type CannedReplies = Rc<RefCell<BTreeMap<String, VecDeque<CannedReply>>>>;

    /// Queued replies per request path; the last one repeats.
    #[derive(Clone, Default)]
    struct ScriptedTransport {
        canned: CannedReplies,
        seen: Rc<RefCell<Vec<Seen>>>,
    }

    impl ScriptedTransport {
        fn reply(&self, path: &str, status: u16, body: &str) -> &Self {
            self.queue(path, (status, body.to_string(), None))
        }

        /// Queue a reply that carries `Retry-After: <value>`.
        fn reply_with_retry_after(
            &self,
            path: &str,
            status: u16,
            body: &str,
            value: &str,
        ) -> &Self {
            self.queue(path, (status, body.to_string(), Some(value.to_string())))
        }

        fn queue(&self, path: &str, reply: CannedReply) -> &Self {
            self.canned
                .borrow_mut()
                .entry(path.to_string())
                .or_default()
                .push_back(reply);
            self
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.borrow().clone()
        }
    }

    impl BtcTransport for ScriptedTransport {
        fn execute(
            &self,
            req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            let path = req.uri().path().to_string();
            self.seen.borrow_mut().push(Seen {
                method: req.method().to_string(),
                uri: req.uri().to_string(),
                body: req.body().clone(),
            });
            let (status, body, retry_after) = {
                let mut canned = self.canned.borrow_mut();
                let queue = canned
                    .get_mut(&path)
                    .unwrap_or_else(|| panic!("no canned reply for `{path}`"));
                if queue.len() > 1 {
                    queue.pop_front().expect("a non-empty queue")
                } else {
                    queue.front().cloned().expect("a non-empty queue")
                }
            };
            let mut builder = http::Response::builder().status(status);
            if let Some(value) = retry_after {
                builder = builder.header(http::header::RETRY_AFTER, value);
            }
            Ok(builder
                .body(body.into_bytes())
                .expect("a valid status, header and body build a response"))
        }
    }

    fn get(path: &str) -> http::Request<Vec<u8>> {
        http::Request::get(format!("{BASE}{path}"))
            .body(Vec::new())
            .expect("a valid request")
    }

    fn paced(
        inner: ScriptedTransport,
        clock: &FakeClock,
        policy: PacePolicy,
    ) -> PacedTransport<ScriptedTransport, FakeClock> {
        PacedTransport::sharing(
            inner,
            clock.clone(),
            policy,
            Rc::new(RefCell::new(PaceState::default())),
        )
    }

    /// The operator-facing message: `TransportError::Io` displays a fixed
    /// sentence, and the detail lives on its source, which `main` prints as
    /// `Caused by:`.
    fn chain(error: &TransportError) -> String {
        let mut out = error.to_string();
        let mut source = std::error::Error::source(error);
        while let Some(e) = source {
            out.push_str(" | ");
            out.push_str(&e.to_string());
            source = e.source();
        }
        out
    }

    fn secs(s: &[u64]) -> Vec<Duration> {
        s.iter().copied().map(Duration::from_secs).collect()
    }

    #[test]
    fn paced_requests_through_one_handle_start_500_ms_apart() {
        let inner = ScriptedTransport::default();
        inner.reply("/api/blocks/tip/height", 200, "100");
        let clock = FakeClock::new();
        let transport = paced(inner, &clock, PacePolicy::public_indexer());

        transport.execute(get("/blocks/tip/height")).unwrap();
        assert!(
            clock.sleeps().is_empty(),
            "the first request waits for nothing"
        );
        transport.execute(get("/blocks/tip/height")).unwrap();
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(500)]);
    }

    #[test]
    fn paced_handles_sharing_one_state_are_spaced_as_one_stream() {
        let inner = ScriptedTransport::default();
        inner.reply("/api/blocks/tip/height", 200, "100");
        let clock = FakeClock::new();
        let state = Rc::new(RefCell::new(PaceState::default()));
        let policy = PacePolicy::public_indexer();
        let first =
            PacedTransport::sharing(inner.clone(), clock.clone(), policy, Rc::clone(&state));
        let second = PacedTransport::sharing(inner, clock.clone(), policy, Rc::clone(&state));

        first.execute(get("/blocks/tip/height")).unwrap();
        second.execute(get("/blocks/tip/height")).unwrap();
        assert_eq!(clock.sleeps(), vec![Duration::from_millis(500)]);
    }

    #[test]
    fn paced_request_after_the_spacing_has_elapsed_does_not_wait() {
        let inner = ScriptedTransport::default();
        inner.reply("/api/blocks/tip/height", 200, "100");
        let clock = FakeClock::new();
        let transport = paced(inner, &clock, PacePolicy::public_indexer());

        transport.execute(get("/blocks/tip/height")).unwrap();
        clock.advance(Duration::from_millis(600));
        transport.execute(get("/blocks/tip/height")).unwrap();
        assert!(clock.sleeps().is_empty());
    }

    #[test]
    fn rate_limited_request_is_retried_until_it_succeeds() {
        let inner = ScriptedTransport::default();
        let path = format!("/api/address/{ADDR}/txs");
        inner
            .reply(&path, 429, "slow down")
            .reply(&path, 429, "slow down")
            .reply(&path, 200, "[]");
        let clock = FakeClock::new();
        let transport = paced(inner.clone(), &clock, PacePolicy::public_indexer());

        let request = http::Request::post(format!("{BASE}/address/{ADDR}/txs"))
            .body(b"payload".to_vec())
            .unwrap();
        let resp = transport.execute(request).unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.body(), b"[]");

        let seen = inner.seen();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].uri, format!("{BASE}/address/{ADDR}/txs"));
        assert_eq!(seen[0].body, b"payload");
        assert_eq!(clock.sleeps(), secs(&[1, 2]));
    }

    #[test]
    fn rate_limited_five_times_fails_naming_the_uri_and_attempts() {
        let inner = ScriptedTransport::default();
        inner.reply("/api/blocks/tip/height", 429, "slow down");
        let clock = FakeClock::new();
        let transport = paced(inner.clone(), &clock, PacePolicy::public_indexer());

        let err = transport
            .execute(get("/blocks/tip/height"))
            .expect_err("five 429s are a failure");
        let message = chain(&err);
        assert!(
            message.contains(&format!("{BASE}/blocks/tip/height")),
            "{message}"
        );
        assert!(message.contains("5 attempts"), "{message}");
        assert!(!message.contains("slow down"), "{message}");
        assert_eq!(inner.seen().len(), 5);
        assert_eq!(clock.sleeps(), secs(&[1, 2, 4, 8]));
    }

    #[test]
    fn rate_limited_backoff_doubles_and_caps_at_16_seconds() {
        let inner = ScriptedTransport::default();
        inner.reply("/api/blocks/tip/height", 429, "");
        let clock = FakeClock::new();
        let policy = PacePolicy {
            max_attempts: 7,
            ..PacePolicy::public_indexer()
        };
        let transport = paced(inner.clone(), &clock, policy);

        let err = transport.execute(get("/blocks/tip/height")).unwrap_err();
        assert!(chain(&err).contains("7 attempts"), "{err}");
        assert_eq!(inner.seen().len(), 7);
        assert_eq!(clock.sleeps(), secs(&[1, 2, 4, 8, 16, 16]));
    }

    #[test]
    fn rate_limited_backoff_survives_an_overflowing_attempt_count() {
        let policy = PacePolicy::public_indexer();
        assert_eq!(policy.backoff(40), Duration::from_secs(16));
        assert_eq!(policy.backoff(u32::MAX), Duration::from_secs(16));
    }

    /// One GET, answered by a 429 carrying `Retry-After: <value>` for each of
    /// `values` and then a 200, under the public-indexer policy. Returns every
    /// wait the clock recorded: the retry waits, plus any spacing wait (none
    /// when each retry wait is at least the 500 ms spacing).
    fn waits_for_retry_after(values: &[&str]) -> Vec<Duration> {
        let inner = ScriptedTransport::default();
        let path = "/api/blocks/tip/height";
        for value in values {
            inner.reply_with_retry_after(path, 429, "slow down", value);
        }
        inner.reply(path, 200, "100");
        let clock = FakeClock::new();
        let transport = paced(inner.clone(), &clock, PacePolicy::public_indexer());

        let resp = transport.execute(get("/blocks/tip/height")).unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(inner.seen().len(), values.len() + 1);
        clock.sleeps()
    }

    #[test]
    fn retry_after_extends_the_wait_up_to_the_cap() {
        assert_eq!(waits_for_retry_after(&["7"]), secs(&[7]));
        // Each 429 asks for 3 s, longer than the backoff both times (1 s, then 2 s).
        assert_eq!(waits_for_retry_after(&["3", "3"]), secs(&[3, 3]));
        // Leading zeros are digits; surrounding spaces and tabs are not part of
        // the value.
        assert_eq!(waits_for_retry_after(&["0007"]), secs(&[7]));
        let tab = char::from(9u8);
        assert_eq!(waits_for_retry_after(&[&format!(" 7{tab}")]), secs(&[7]));
    }

    #[test]
    fn retry_after_below_the_backoff_keeps_the_backoff() {
        assert_eq!(waits_for_retry_after(&["0"]), secs(&[1]));
        // The second 429 asks for 1 s, but its backoff is 2 s.
        assert_eq!(waits_for_retry_after(&["1", "1"]), secs(&[1, 2]));
    }

    #[test]
    fn malformed_retry_after_keeps_the_schedule() {
        let fullwidth_five = char::from_u32(0xFF15).unwrap().to_string();
        for value in [
            "+5",
            "-5",
            "5.0",
            "",
            " ",
            "Wed, 21 Oct 2015 07:28:00 GMT",
            &fullwidth_five,
        ] {
            assert_eq!(waits_for_retry_after(&[value]), secs(&[1]), "{value:?}");
        }
    }

    #[test]
    fn oversized_retry_after_is_capped() {
        assert_eq!(waits_for_retry_after(&["600"]), secs(&[60]));
        assert_eq!(
            waits_for_retry_after(&["18446744073709551615"]),
            secs(&[60])
        );
        // Past u64::MAX the digit string saturates; it is capped, not ignored.
        assert_eq!(
            waits_for_retry_after(&["99999999999999999999999"]),
            secs(&[60])
        );

        // A server that keeps asking for more than the cap holds one request for
        // at most four capped waits before it fails.
        let inner = ScriptedTransport::default();
        inner.reply_with_retry_after("/api/blocks/tip/height", 429, "", "600");
        let clock = FakeClock::new();
        let transport = paced(inner.clone(), &clock, PacePolicy::public_indexer());
        let err = transport.execute(get("/blocks/tip/height")).unwrap_err();
        assert!(chain(&err).contains("5 attempts"), "{err}");
        assert_eq!(inner.seen().len(), 5);
        assert_eq!(clock.sleeps(), secs(&[60, 60, 60, 60]));

        // The cap is the policy's, not a constant.
        let inner = ScriptedTransport::default();
        inner
            .reply_with_retry_after("/api/blocks/tip/height", 429, "", "600")
            .reply("/api/blocks/tip/height", 200, "100");
        let clock = FakeClock::new();
        let policy = PacePolicy {
            max_retry_after: Duration::from_secs(30),
            ..PacePolicy::public_indexer()
        };
        paced(inner, &clock, policy)
            .execute(get("/blocks/tip/height"))
            .unwrap();
        assert_eq!(clock.sleeps(), secs(&[30]));
    }

    #[test]
    fn unpaced_policy_never_waits_and_does_not_retry() {
        let inner = ScriptedTransport::default();
        inner
            .reply("/api/blocks/tip/height", 200, "100")
            .reply("/api/tx/abc", 429, "");
        let clock = FakeClock::new();
        let transport = paced(inner.clone(), &clock, PacePolicy::unpaced());

        transport.execute(get("/blocks/tip/height")).unwrap();
        transport.execute(get("/blocks/tip/height")).unwrap();
        let err = transport.execute(get("/tx/abc")).unwrap_err();
        assert!(chain(&err).contains("1 attempts"), "{err}");
        assert!(clock.sleeps().is_empty());
        assert_eq!(inner.seen().len(), 3);
    }

    #[test]
    fn paced_transport_passes_other_failures_up_unretried() {
        for status in [404u16, 500] {
            let inner = ScriptedTransport::default();
            inner.reply("/api/tx/abc", status, "nope");
            let clock = FakeClock::new();
            let transport = paced(inner.clone(), &clock, PacePolicy::public_indexer());

            let resp = transport.execute(get("/tx/abc")).unwrap();
            assert_eq!(resp.status().as_u16(), status);
            assert_eq!(resp.body(), b"nope");
            assert_eq!(inner.seen().len(), 1);
            assert!(clock.sleeps().is_empty());
        }
    }

    #[test]
    fn paced_transport_propagates_a_network_failure_without_retrying() {
        struct Unreachable(Rc<RefCell<u32>>);
        impl BtcTransport for Unreachable {
            fn execute(
                &self,
                _req: http::Request<Vec<u8>>,
            ) -> Result<http::Response<Vec<u8>>, TransportError> {
                *self.0.borrow_mut() += 1;
                Err(TransportError::Io(std::io::Error::other(
                    "connection refused",
                )))
            }
        }
        let calls = Rc::new(RefCell::new(0));
        let clock = FakeClock::new();
        let transport = PacedTransport::sharing(
            Unreachable(Rc::clone(&calls)),
            clock.clone(),
            PacePolicy::public_indexer(),
            Rc::new(RefCell::new(PaceState::default())),
        );
        let err = transport.execute(get("/tx/abc")).unwrap_err();
        assert!(chain(&err).contains("connection refused"), "{err}");
        assert_eq!(*calls.borrow(), 1);
        assert!(clock.sleeps().is_empty());
    }

    #[test]
    fn rate_limited_answer_never_reaches_the_recorder() {
        let inner = ScriptedTransport::default();
        let path = format!("/api/address/{ADDR}/txs");
        let tx = r#"[{"txid":"aa"}]"#;
        inner.reply(&path, 429, "slow down").reply(&path, 200, tx);
        let clock = FakeClock::new();
        let recorder =
            RecordingTransport::new(paced(inner.clone(), &clock, PacePolicy::public_indexer()));
        let recording = recorder.recording();

        recorder
            .execute(get(&format!("/address/{ADDR}/txs")))
            .unwrap();
        let recorded = recording.borrow();
        assert_eq!(recorded.addresses.len(), 1);
        assert_eq!(
            recorded.addresses[ADDR],
            serde_json::from_str::<Vec<serde_json::Value>>(tx).unwrap()
        );
        assert_eq!(inner.seen().len(), 2);
    }

    /// One queued answer of [`BoundedOnly`]: a status and a body.
    type BoundedAnswer = (u16, Vec<u8>);

    /// An inner transport that answers only through its bounded read: `execute`
    /// panics, and `execute_bounded` replays queued `(status, body)` answers
    /// (the last one repeats) and records each `max_body` it was given.
    #[derive(Clone, Default)]
    struct BoundedOnly {
        answers: Rc<RefCell<VecDeque<BoundedAnswer>>>,
        bounds: Rc<RefCell<Vec<usize>>>,
    }

    impl BoundedOnly {
        fn answering(answers: &[(u16, &str)]) -> Self {
            let fake = Self::default();
            fake.answers.borrow_mut().extend(
                answers
                    .iter()
                    .map(|(status, body)| (*status, body.as_bytes().to_vec())),
            );
            fake
        }

        fn bounds(&self) -> Vec<usize> {
            self.bounds.borrow().clone()
        }
    }

    impl BtcTransport for BoundedOnly {
        fn execute(
            &self,
            _req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            panic!("the bounded read fell back to execute");
        }

        fn execute_bounded(
            &self,
            _req: http::Request<Vec<u8>>,
            max_body: usize,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            self.bounds.borrow_mut().push(max_body);
            let (status, body) = {
                let mut answers = self.answers.borrow_mut();
                if answers.len() > 1 {
                    answers.pop_front().expect("a non-empty queue")
                } else {
                    answers.front().cloned().expect("a queued answer")
                }
            };
            Ok(http::Response::builder()
                .status(status)
                .body(body)
                .expect("a valid status and body"))
        }
    }

    fn paced_bounded(
        inner: BoundedOnly,
        clock: &FakeClock,
    ) -> PacedTransport<BoundedOnly, FakeClock> {
        PacedTransport::sharing(
            inner,
            clock.clone(),
            PacePolicy::public_indexer(),
            Rc::new(RefCell::new(PaceState::default())),
        )
    }

    #[test]
    fn a_paced_bounded_read_reaches_the_inner_bounded_read() {
        let inner = BoundedOnly::answering(&[(200, "100")]);
        let clock = FakeClock::new();
        let transport = paced_bounded(inner.clone(), &clock);

        let resp = transport
            .execute_bounded(get("/blocks/tip/height"), 1234)
            .expect("answered");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.body(), b"100");
        assert_eq!(inner.bounds(), vec![1234], "the bound is passed through");
        assert!(clock.sleeps().is_empty());
    }

    #[test]
    fn a_paced_bounded_read_retries_a_rate_limit_like_execute() {
        let inner = BoundedOnly::answering(&[(429, ""), (200, "100")]);
        let clock = FakeClock::new();
        let transport = paced_bounded(inner.clone(), &clock);

        let resp = transport
            .execute_bounded(get("/blocks/tip/height"), 77)
            .expect("retried");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            inner.bounds(),
            vec![77, 77],
            "two inner calls, each bounded"
        );
        assert_eq!(clock.sleeps(), secs(&[1]), "one backoff wait");

        // `execute` over the same script waits the same.
        let scripted = ScriptedTransport::default();
        scripted.reply("/api/blocks/tip/height", 429, "").reply(
            "/api/blocks/tip/height",
            200,
            "100",
        );
        let execute_clock = FakeClock::new();
        paced(scripted, &execute_clock, PacePolicy::public_indexer())
            .execute(get("/blocks/tip/height"))
            .expect("retried");
        assert_eq!(execute_clock.sleeps(), clock.sleeps());
    }

    #[test]
    fn a_paced_bounded_read_gives_up_after_the_attempts_like_execute() {
        let inner = BoundedOnly::answering(&[(429, "")]);
        let clock = FakeClock::new();
        let err = paced_bounded(inner.clone(), &clock)
            .execute_bounded(get("/blocks/tip/height"), 77)
            .expect_err("five 429s are a failure");
        assert_eq!(inner.bounds().len(), 5);
        assert_eq!(clock.sleeps(), secs(&[1, 2, 4, 8]));

        let scripted = ScriptedTransport::default();
        scripted.reply("/api/blocks/tip/height", 429, "");
        let execute_err = paced(scripted, &FakeClock::new(), PacePolicy::public_indexer())
            .execute(get("/blocks/tip/height"))
            .expect_err("five 429s are a failure");
        assert_eq!(chain(&err), chain(&execute_err));
        assert!(
            chain(&err).contains(&format!(
                "HTTP 429 from {BASE}/blocks/tip/height after 5 attempts"
            )),
            "{}",
            chain(&err)
        );
    }

    const MIB: usize = 1024 * 1024;

    /// A small gzip body that decodes to 65 MiB of zeros: past the bound of
    /// `UreqTransport::execute` too, so a wrapper that fell back to the
    /// default bounded read would report that bound, not the bounded read's.
    fn gzip_bomb() -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let zeros = vec![0; MIB];
        for _ in 0..65 {
            encoder.write_all(&zeros).expect("compress");
        }
        let gzip = encoder.finish().expect("compress");
        assert!(gzip.len() < MAX_ANNOUNCEMENT_BYTES, "{}", gzip.len());
        const { assert!(65 * MIB > MAX_ESPLORA_BODY_BYTES) };
        gzip
    }

    /// A loopback upstream that gives every request the same answer.
    fn answering(reply: impl Fn() -> Reply + Send + 'static) -> Upstream {
        Upstream::serve(move |_, _| reply())
    }

    /// `UreqTransport` paced as `cas-fetch` paces it, with no waits.
    fn paced_ureq() -> PacedTransport<UreqTransport, SystemClock> {
        PacedTransport::sharing(
            UreqTransport::without_proxy(),
            SystemClock,
            PacePolicy::unpaced(),
            Rc::new(RefCell::new(PaceState::default())),
        )
    }

    /// The bounded read of `GET <server>/ipfs/x` through a recording over a
    /// pacing over `UreqTransport`, stacked as a capture stacks them.
    fn read_through_the_wrapped_stack(server: &Upstream) -> TransportError {
        let request = http::Request::get(format!("{}/ipfs/x", server.base_url()))
            .body(Vec::new())
            .expect("a valid request");
        RecordingTransport::new(paced_ureq())
            .execute_bounded(request, MAX_ANNOUNCEMENT_BYTES)
            .expect_err("over the bound")
    }

    #[test]
    fn a_wrapped_ureq_transport_stops_a_gzip_body_at_the_bound() {
        let gzip = gzip_bomb();
        let server =
            answering(move || Reply::ok(gzip.clone()).with_header("Content-Encoding", "gzip"));
        let error = read_through_the_wrapped_stack(&server);
        assert!(
            matches!(error, TransportError::BodyTooLarge { limit } if limit == MAX_ANNOUNCEMENT_BYTES),
            "{error:?}"
        );
    }

    /// `UreqTransport::execute` refuses this body at its own bound,
    /// `MAX_ESPLORA_BODY_BYTES`, so the refusal names the bounded read's
    /// bound only when both wrappers read through the inner transport's
    /// bounded read.
    #[test]
    fn a_wrapped_ureq_transport_stops_a_body_past_executes_bound_at_the_bound() {
        let server = answering(|| Reply::ok(vec![b' '; MAX_ESPLORA_BODY_BYTES + 1]));
        let error = read_through_the_wrapped_stack(&server);
        assert!(
            matches!(error, TransportError::BodyTooLarge { limit } if limit == MAX_ANNOUNCEMENT_BYTES),
            "{error:?}"
        );
    }

    #[test]
    fn cas_fetch_through_the_paced_transport_stops_a_gzip_body_at_the_bound() {
        let gzip = gzip_bomb();
        let server =
            answering(move || Reply::ok(gzip.clone()).with_header("Content-Encoding", "gzip"));
        let gateway = IpfsGateway::new(&server.base_url(), paced_ureq()).expect("a usable URL");
        let cid = Cid::from(Sha256Hash::from([7; 32]));
        let error = gateway.fetch_raw(&cid).expect_err("over the bound");
        assert!(
            matches!(
                error,
                GatewayFetchError::TooLarge { cid: c, limit } if c == cid && limit == MAX_ANNOUNCEMENT_BYTES
            ),
            "{error:?}"
        );
        assert_eq!(server.seen().len(), 1, "one request, not retried");
    }
}
