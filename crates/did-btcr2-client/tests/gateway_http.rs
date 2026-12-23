//! The IPFS gateway source over the production transport, against loopback
//! servers: the bound holds while the body is read (gzip-encoded bodies
//! included), the body of an answer that is not a success is never read, and
//! every request asks for a raw block, and a 504 is not available while a 503
//! is a failed source. Also checks that the shared loopback fakes serve their
//! fixtures. A gateway's transport is `without_proxy().for_content()`, the
//! production gateway configuration except that a proxy named in the
//! environment cannot take the requests.

#[path = "support/upstream.rs"]
mod upstream;

use std::io::Write as _;

use did_btcr2::cid::Cid;
use did_btcr2::identifier::Sha256Hash;
use did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES;
use did_btcr2_client::{
    BtcTransport, GatewayFetchError, IpfsGateway, TransportError, UreqTransport,
};
use sha2::{Digest as _, Sha256};
use upstream::{Reply, Upstream, chain_fixture, cids_in, fake_esplora, fake_gateway, fixture_did};

const MIB: usize = 1024 * 1024;

fn some_cid() -> Cid {
    Cid::from(Sha256Hash::from([7; 32]))
}

/// A loopback gateway answering every request with `reply()`.
fn answering(reply: impl Fn() -> Reply + Send + 'static) -> Upstream {
    Upstream::serve(move |_path, _query| reply())
}

/// The production gateway transport, direct to loopback.
fn content_transport() -> UreqTransport {
    UreqTransport::without_proxy().for_content()
}

fn gateway_at(server: &Upstream) -> IpfsGateway<UreqTransport> {
    IpfsGateway::new(&server.base_url(), content_transport()).expect("a loopback URL")
}

fn assert_too_large(error: &GatewayFetchError) {
    assert!(
        matches!(
            error,
            GatewayFetchError::TooLarge { cid, limit }
                if *cid == some_cid() && *limit == MAX_ANNOUNCEMENT_BYTES
        ),
        "{error:?}"
    );
}

#[test]
fn a_body_of_exactly_the_bound_is_accepted() {
    let server = answering(|| Reply::ok(vec![1; MAX_ANNOUNCEMENT_BYTES]));
    let bytes = gateway_at(&server)
        .fetch_raw(&some_cid())
        .expect("at the bound")
        .expect("held");
    assert_eq!(bytes.len(), MAX_ANNOUNCEMENT_BYTES);
}

#[test]
fn a_body_one_byte_over_the_bound_is_refused() {
    let server = answering(|| Reply::ok(vec![1; MAX_ANNOUNCEMENT_BYTES + 1]));
    let error = gateway_at(&server)
        .fetch_raw(&some_cid())
        .expect_err("over the bound");
    assert_too_large(&error);
}

/// The bound counts decoded bytes: a small gzip body that decodes to 50 MiB
/// is refused, both through the gateway and through the transport directly.
#[test]
fn a_gzip_body_that_decodes_past_the_bound_is_refused() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let zeros = vec![0; MIB];
    for _ in 0..50 {
        encoder.write_all(&zeros).expect("compress");
    }
    let gzip = encoder.finish().expect("compress");
    assert!(gzip.len() < MAX_ANNOUNCEMENT_BYTES, "{}", gzip.len());

    let server = answering(move || Reply::ok(gzip.clone()).with_header("Content-Encoding", "gzip"));
    let error = gateway_at(&server)
        .fetch_raw(&some_cid())
        .expect_err("decodes past the bound");
    assert_too_large(&error);

    let request = http::Request::get(format!("{}/ipfs/x", server.base_url()))
        .body(Vec::new())
        .expect("a valid request");
    let error = content_transport()
        .execute_bounded(request, MAX_ANNOUNCEMENT_BYTES)
        .expect_err("decodes past the bound");
    assert!(
        matches!(error, TransportError::BodyTooLarge { limit } if limit == MAX_ANNOUNCEMENT_BYTES),
        "{error:?}"
    );
}

/// A body past the 10 MiB at which ureq's own whole-body reads give up is
/// refused as too large, not as a failed read: the bounded read applies no
/// ureq limit and stops at the bound.
#[test]
fn a_body_past_ureqs_read_limit_is_refused_at_the_bound() {
    let server = answering(|| Reply::ok(vec![1; 11 * MIB]));
    let error = gateway_at(&server)
        .fetch_raw(&some_cid())
        .expect_err("over the bound");
    assert_too_large(&error);
}

/// A 404 says the gateway does not hold the content, whatever its body; the
/// body is not read, so its size cannot turn the answer into a size failure.
#[test]
fn an_oversized_404_is_not_available_and_unread() {
    let server = answering(|| Reply::status(404).with_body(vec![1; 5 * MIB]));
    assert_eq!(
        gateway_at(&server)
            .fetch_raw(&some_cid())
            .expect("not held"),
        None
    );
}

/// A 504 is the gateway's own retrieval timing out: it took the request, so
/// the content is not available, and the body is not read.
#[test]
fn a_504_is_not_available_and_unread() {
    let server = answering(|| Reply::status(504).with_body(vec![1; 5 * MIB]));
    assert_eq!(
        gateway_at(&server)
            .fetch_raw(&some_cid())
            .expect("not available"),
        None
    );
}

/// A 503 is what a proxy in front of a gateway that is down answers: a
/// failed source, never missing content.
#[test]
fn a_503_is_a_failed_source() {
    let server = answering(|| Reply::status(503));
    let error = gateway_at(&server)
        .fetch_raw(&some_cid())
        .expect_err("a failed source");
    assert!(
        matches!(error, GatewayFetchError::Status { cid, status: 503 } if cid == some_cid()),
        "{error:?}"
    );
}

#[test]
fn an_oversized_502_is_a_failed_source_and_unread() {
    let server = answering(|| Reply::status(502).with_body(vec![1; 5 * MIB]));
    let error = gateway_at(&server)
        .fetch_raw(&some_cid())
        .expect_err("a failed source");
    assert!(
        matches!(error, GatewayFetchError::Status { cid, status: 502 } if cid == some_cid()),
        "{error:?}"
    );
}

/// Nothing listens on port 1 (privileged), so the connection is refused.
#[test]
fn a_gateway_with_no_listener_is_a_failed_source() {
    let gateway =
        IpfsGateway::new("http://127.0.0.1:1", content_transport()).expect("a loopback URL");
    let error = gateway.fetch_raw(&some_cid()).expect_err("no listener");
    assert!(
        matches!(error, GatewayFetchError::Transport { cid, .. } if cid == some_cid()),
        "{error:?}"
    );
}

#[test]
fn the_gateway_request_carries_the_raw_block_accept_header() {
    let server = answering(|| Reply::status(404));
    let gateway = gateway_at(&server);
    let cids = [some_cid(), Cid::from(Sha256Hash::from([8; 32]))];
    for cid in &cids {
        assert_eq!(gateway.fetch_raw(cid).expect("not held"), None);
    }
    let seen = server.seen();
    assert_eq!(seen.len(), cids.len(), "{seen:?}");
    for (request, cid) in seen.iter().zip(&cids) {
        assert_eq!(request.path, format!("/ipfs/{cid}"));
        assert_eq!(request.query.as_deref(), Some("format=raw"));
        assert_eq!(request.accept.as_deref(), Some("application/vnd.ipld.raw"));
    }
}

/// A fake whose callback panics answers 500, which reads as a failed source,
/// so a test expecting one would pass on a broken fake; dropping the fake
/// re-raises the callback's panic instead.
#[test]
fn a_fake_whose_callback_panics_fails_when_dropped() {
    let server = answering(|| panic!("the callback panicked"));
    let error = gateway_at(&server)
        .fetch_raw(&some_cid())
        .expect_err("a failed source");
    assert!(
        matches!(error, GatewayFetchError::Status { status: 500, .. }),
        "{error:?}"
    );
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(server)))
        .expect_err("dropping the fake re-raises the callback's panic");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the callback panicked"));
}

/// The fixture gateway serves a CAS object by its CID, bytes that hash to
/// it, and answers a CID it does not hold not available.
#[test]
fn the_fixture_gateway_serves_a_cas_object_by_cid() {
    let held = cids_in("regtest");
    let text = held.iter().next().expect("the regtest store holds objects");
    let cid: Cid = text.parse().expect("a CID file name");
    let server = fake_gateway("regtest");
    let gateway = gateway_at(&server);

    let bytes = gateway.fetch_raw(&cid).expect("held").expect("held");
    assert_eq!(
        Sha256::digest(&bytes).as_slice(),
        cid.sha256().as_bytes(),
        "the bytes hash to the CID"
    );

    let absent = Cid::from(Sha256Hash::from([9; 32]));
    assert!(!held.contains(&absent.to_string()));
    assert_eq!(gateway.fetch_raw(&absent).expect("not held"), None);
}

/// The fixture Esplora serves what a chain fixture recorded, the tip height,
/// an address history and a block, and answers anything else 404.
#[test]
fn the_fixture_esplora_serves_a_chain_fixture() {
    let fixture = chain_fixture("regtest", "x1", "qtg5vcwk");
    assert!(fixture_did(&fixture).starts_with("did:btcr2:"));
    let server = fake_esplora(&fixture);
    let transport = UreqTransport::without_proxy();
    let get = |path: &str| {
        let request = http::Request::get(format!("{}{path}", server.base_url()))
            .body(Vec::new())
            .expect("a valid request");
        let response = transport.execute(request).expect("an answer");
        (response.status().as_u16(), response.into_body())
    };
    let json = |body: &[u8]| serde_json::from_slice::<serde_json::Value>(body).expect("JSON");

    let tip = fixture["tip_height"].as_u64().expect("a tip").to_string();
    assert_eq!(get("/blocks/tip/height"), (200, tip.into_bytes()));

    let (address, history) = fixture["addresses"]
        .as_object()
        .and_then(|a| a.iter().next())
        .expect("the fixture records an address");
    let (status, body) = get(&format!("/address/{address}/txs"));
    assert_eq!((status, json(&body)), (200, history.clone()));

    let (hash, block) = fixture["blocks"]
        .as_object()
        .and_then(|b| b.iter().next())
        .expect("the fixture records a block");
    let (status, body) = get(&format!("/block/{hash}"));
    assert_eq!((status, json(&body)), (200, block.clone()));

    assert_eq!(get("/block/00").0, 404);
    assert_eq!(get("/address/nowhere/txs").0, 404);
}
