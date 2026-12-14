//! Esplora endpoint helpers used by the facade's resolve.
//!
//! Each helper builds a typed `http::Request<Vec<u8>>`, runs it through the
//! injected [`BtcTransport`], inspects the status, and parses the body: the
//! chain-tip height, a beacon address's paged history, and a block's
//! `mediantime`. [`RequestBudget`] counts the upstream calls one resolve
//! makes (transport calls and content fetches).

use std::collections::HashSet;
use std::num::NonZeroUsize;

use chrono::{DateTime, Utc};
use did_btcr2::beacon::BeaconSpend;
use did_btcr2::error::Btcr2Error;
use esploda::bitcoin::{Address, BlockHash, Txid};
use esploda::esplora::{Status, Transaction};

use crate::error::{Error, TransportError};
use crate::transport::BtcTransport;

/// Confirmed transactions per page of an Esplora address history. Esplora's
/// own number: `GET /address/{a}/txs` returns up to 50 mempool transactions
/// plus the first 25 confirmed ones, newest first, and each
/// `GET /address/{a}/txs/chain/{last_seen_txid}` returns the next 25
/// confirmed ones.
pub const ESPLORA_PAGE_SIZE: usize = 25;

/// Upstream requests one resolve may still make. Spent before each transport
/// call and each content fetch; the call that would exceed the limit is not
/// made. One counted call is one `BtcTransport::execute` or one
/// `ContentSource::fetch`; the production transport follows HTTP redirects
/// inside it (up to ten), so one counted call can be several HTTP requests to
/// the configured endpoint.
pub struct RequestBudget {
    limit: usize,
    used: usize,
}

impl RequestBudget {
    /// A budget of `limit` requests, none spent.
    pub fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit: limit.get(),
            used: 0,
        }
    }

    /// Account for one request about to be made. Fails with
    /// `RESOURCE_LIMIT_EXCEEDED`, naming the budget, once every request has
    /// been spent; the caller must then not make the request.
    pub fn spend(&mut self) -> Result<(), Error> {
        if self.used >= self.limit {
            return Err(Error::Btcr2(Btcr2Error::resource_limit_exceeded(format!(
                "the resolve needed more than {} upstream requests (the request budget)",
                self.limit
            ))));
        }
        self.used += 1;
        Ok(())
    }
}

/// Execute a `GET` for a JSON transaction list, mapping a non-2xx status to
/// [`TransportError::Status`].
fn fetch_txs<T: BtcTransport>(
    transport: &T,
    req: http::Request<Vec<u8>>,
) -> Result<Vec<Transaction>, Error> {
    let resp = transport.execute(req)?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Error::Transport(TransportError::Status {
            status,
            body: String::from_utf8_lossy(resp.body()).into_owned(),
        }));
    }
    Ok(serde_json::from_slice(resp.body())?)
}

/// Whether a history entry can matter to the resolver: it has the shape of a
/// signal ([`did_btcr2::beacon::signal_bytes`]) and it spends from the beacon
/// or cannot be judged (an input without its prevout), so the resolver can
/// still refuse it as a missing prevout. The resolver skips every transaction
/// that is not signal-shaped before it judges spends, and skips those that do
/// not spend from the beacon after, so dropping them here changes no
/// resolution. They are dropped as the page arrives: payments to the beacon
/// and ordinary spends from a busy address cost no retained memory. The
/// resolver applies its own filter too.
fn keep(tx: &Transaction, beacon: &Address) -> bool {
    // The shape test reads only the last output, so it runs first and spares
    // most traffic the scan over the inputs.
    did_btcr2::beacon::signal_bytes(tx).is_some()
        && !matches!(
            did_btcr2::beacon::classify_spend(tx, beacon),
            BeaconSpend::DoesNotSpend
        )
}

/// Fetch the signal-bearing part of the COMPLETE confirmed history behind a
/// core `GET {base}/address/{a}/txs` request for `beacon`, following
/// Esplora's pagination.
///
/// The sans-I/O core asks for an address once and treats the answer as the
/// whole history; Esplora answers the first page only. A beacon address that
/// is also the funding and change address gathers two transactions per
/// update, so after a dozen updates — or any unrelated traffic — the oldest
/// announcements fall off that page, and a resolver that stopped there would
/// see only the newest signals and raise `LATE_PUBLISHING` for a valid
/// history, or resolve to the genesis document. So: page on
/// `/txs/chain/{last_seen_txid}` from the oldest confirmed transaction of each
/// page until a page carries fewer than [`ESPLORA_PAGE_SIZE`] confirmed
/// transactions. Each page is filtered as it arrives: only transactions that
/// are signal-shaped and spend from `beacon`, or cannot be judged, are
/// returned (see `keep`); mempool entries (first page only) pass the same
/// filter, and the core skips them itself. Paging is decided on the page the
/// indexer served, before filtering, so a page that filters to empty still
/// continues. A continuation whose oldest
/// confirmed txid was ALREADY used as a continuation key — its own page, or
/// any earlier page: a cycle of any length — is a malformed history, reported
/// as [`TransportError::Malformed`]. A history that never ends is bounded by
/// `budget`: every page fetched spends one request from it, and the page that
/// would exceed it is not fetched.
pub fn address_history<T: BtcTransport>(
    transport: &T,
    first: http::Request<Vec<u8>>,
    beacon: &Address,
    budget: &mut RequestBudget,
) -> Result<Vec<Transaction>, Error> {
    let txs_uri = first.uri().to_string();
    budget.spend()?;
    let mut page = fetch_txs(transport, first)?;
    let mut history = Vec::new();
    // Every continuation key used so far; one per fetched full page.
    let mut seen: HashSet<Txid> = HashSet::new();
    loop {
        let confirmed = page
            .iter()
            .filter(|tx| matches!(tx.status, Status::Confirmed { .. }))
            .count();
        let last_seen = page
            .iter()
            .rev()
            .find(|tx| matches!(tx.status, Status::Confirmed { .. }))
            .map(|tx| tx.txid);
        if let Some(txid) = last_seen
            && !seen.insert(txid)
        {
            return Err(Error::Transport(TransportError::Malformed(format!(
                "address history continuation from {txid} was already served"
            ))));
        }
        history.extend(page.into_iter().filter(|tx| keep(tx, beacon)));
        let (Some(last_seen), true) = (last_seen, confirmed >= ESPLORA_PAGE_SIZE) else {
            return Ok(history);
        };
        let next = http::Request::get(format!("{txs_uri}/chain/{last_seen}"))
            .body(Vec::new())
            .map_err(|e| TransportError::Io(std::io::Error::other(e.to_string())))?;
        budget.spend()?;
        page = fetch_txs(transport, next)?;
    }
}

/// Fetch the current chain-tip height via `GET {base}/blocks/tip/height`.
///
/// The Esplora response body is a bare ASCII integer. A non-2xx status is mapped
/// to [`TransportError::Status`]; the body is parsed as a `u32`. The request
/// spends one from `budget`.
pub fn chain_tip_height<T: BtcTransport>(
    transport: &T,
    base_url: &str,
    budget: &mut RequestBudget,
) -> Result<u32, Error> {
    let req = http::Request::get(format!("{base_url}/blocks/tip/height"))
        .body(Vec::new())
        .map_err(|e| TransportError::Io(std::io::Error::other(e.to_string())))?;

    budget.spend()?;
    let resp = transport.execute(req)?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Error::Transport(TransportError::Status {
            status,
            body: String::from_utf8_lossy(resp.body()).into_owned(),
        }));
    }

    // The body is a bare integer like `12345`. Trim to tolerate a trailing
    // newline some endpoints emit.
    let text = std::str::from_utf8(resp.body())
        .map_err(|e| TransportError::Io(std::io::Error::other(e.to_string())))?;
    let height: u32 = text.trim().parse().map_err(|e: std::num::ParseIntError| {
        TransportError::Io(std::io::Error::other(e.to_string()))
    })?;
    Ok(height)
}

/// The two fields of an Esplora `GET /block/{hash}` body the resolver needs.
#[derive(serde::Deserialize)]
struct EsploraBlock {
    id: String,
    mediantime: i64,
}

/// Parse the block hash and `mediantime` out of an Esplora `GET /block/{hash}`
/// body. Only those two fields are read; the rest of the block header is
/// ignored. A body that is not JSON, lacks either field, or carries a
/// non-hex `id` or an out-of-range `mediantime` is a typed error: a non-JSON
/// body or a missing field is [`Error::Json`], a present-but-wrong field is
/// [`TransportError::Malformed`].
pub fn block_mediantime_from_body(body: &[u8]) -> Result<(BlockHash, DateTime<Utc>), Error> {
    let block: EsploraBlock = serde_json::from_slice(body)?;
    let hash = block.id.parse::<BlockHash>().map_err(|e| {
        TransportError::Malformed(format!("block body `id` is not a block hash: {e}"))
    })?;
    let mediantime = DateTime::from_timestamp(block.mediantime, 0).ok_or_else(|| {
        TransportError::Malformed(format!(
            "block body `mediantime` {} is out of range",
            block.mediantime
        ))
    })?;
    Ok((hash, mediantime))
}

/// A `GET /block/{hash}` body with every field blockstream's Esplora emits:
/// the all-zero block hash, header time 1_700_000_000, mediantime
/// 1_699_996_400. Shared with the client's fake transport.
#[cfg(test)]
pub(crate) const BLOCK_BODY: &str = r#"{"id":"0000000000000000000000000000000000000000000000000000000000000000","height":100,"version":536870912,"timestamp":1700000000,"tx_count":1,"size":285,"weight":1140,"merkle_root":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","previousblockhash":"000000000000000000000000000000000000000000000000000000000000ffff","mediantime":1699996400,"nonce":0,"bits":486604799,"difficulty":1.0}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_mediantime_parses_an_esplora_block_body() {
        let (hash, mediantime) =
            block_mediantime_from_body(BLOCK_BODY.as_bytes()).expect("a full block body parses");
        assert_eq!(
            hash.to_string(),
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(mediantime.timestamp(), 1_699_996_400);
    }

    #[test]
    fn block_mediantime_rejects_a_body_without_mediantime() {
        let body = br#"{"id":"0000000000000000000000000000000000000000000000000000000000000000","height":100,"timestamp":1700000000}"#;
        let err =
            block_mediantime_from_body(body).expect_err("a body without mediantime is rejected");
        assert!(
            matches!(err, Error::Json(_)),
            "expected Error::Json, got {err:?}"
        );
    }

    #[test]
    fn block_mediantime_rejects_a_non_hex_id() {
        let body = br#"{"id":"not-a-block-hash","mediantime":1699996400}"#;
        let err = block_mediantime_from_body(body).expect_err("a non-hex id is rejected");
        assert!(
            matches!(&err, Error::Transport(TransportError::Malformed(msg)) if msg.contains("not a block hash")),
            "expected Transport(Malformed), got {err:?}"
        );
    }

    #[test]
    fn block_mediantime_rejects_an_out_of_range_mediantime() {
        let body = br#"{"id":"0000000000000000000000000000000000000000000000000000000000000000","mediantime":9223372036854775807}"#;
        let err =
            block_mediantime_from_body(body).expect_err("an out-of-range mediantime is rejected");
        assert!(
            matches!(&err, Error::Transport(TransportError::Malformed(msg)) if msg.contains("out of range")),
            "expected Transport(Malformed), got {err:?}"
        );
    }

    #[test]
    fn a_malformed_transport_error_displays_its_message() {
        assert_eq!(
            TransportError::Malformed("x".to_string()).to_string(),
            "malformed response body: x"
        );
    }

    #[test]
    fn block_mediantime_rejects_a_non_json_body() {
        let err = block_mediantime_from_body(b"not json").expect_err("a non-JSON body is rejected");
        assert!(
            matches!(err, Error::Json(_)),
            "expected Error::Json, got {err:?}"
        );
    }
}
