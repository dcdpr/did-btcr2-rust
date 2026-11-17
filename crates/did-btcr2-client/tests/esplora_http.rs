//! The Esplora body bound over the production transport, against loopback
//! servers: `UreqTransport::execute` reads at most `MAX_ESPLORA_BODY_BYTES`
//! decoded bytes of any answer (gzip-encoded bodies included, error answers
//! included), keeps an error answer's body within the bound for its caller,
//! and a resolve whose address history is over the bound fails on it. The
//! transport is built `without_proxy`, the production configuration except
//! that a proxy named in the environment cannot take the requests.

#[path = "support/upstream.rs"]
mod upstream;

use std::io::Write as _;

use did_btcr2::identifier::{Did, DidComponents, DidVersion, IdType, Network};
use did_btcr2_client::{
    BtcTransport, Client, Error, MAX_ESPLORA_BODY_BYTES, ResolutionOptions, TransportError,
    UreqTransport,
};
use upstream::{Reply, Upstream};

const MIB: usize = 1024 * 1024;

/// A loopback Esplora answering every request with `reply()`.
fn answering(reply: impl Fn() -> Reply + Send + 'static) -> Upstream {
    Upstream::serve(move |_path, _query| reply())
}

/// `GET <server>/x` through a fresh transport, proxy ignored.
fn get(server: &Upstream) -> Result<http::Response<Vec<u8>>, TransportError> {
    let request = http::Request::get(format!("{}/x", server.base_url()))
        .body(Vec::new())
        .expect("a valid request");
    UreqTransport::without_proxy().execute(request)
}

fn assert_too_large(result: Result<http::Response<Vec<u8>>, TransportError>) {
    let error = result.map(|r| r.status()).expect_err("over the bound");
    assert!(
        matches!(error, TransportError::BodyTooLarge { limit } if limit == MAX_ESPLORA_BODY_BYTES),
        "{error:?}"
    );
}

#[test]
fn the_esplora_body_bound_is_64_mib() {
    assert_eq!(MAX_ESPLORA_BODY_BYTES, 64 * 1024 * 1024);
}

/// The bound counts decoded bytes: a gzip body of tens of KB that decodes to
/// 65 MiB is refused, though it is far under ureq's 10 MiB wire limit.
#[test]
fn a_gzip_esplora_body_that_decodes_past_the_bound_is_refused() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let zeros = vec![0u8; MIB];
    for _ in 0..65 {
        encoder.write_all(&zeros).expect("compress");
    }
    let gzip = encoder.finish().expect("compress");
    assert!(gzip.len() < MIB, "{}", gzip.len());
    const { assert!(65 * MIB > MAX_ESPLORA_BODY_BYTES) };

    let server = answering(move || Reply::ok(gzip.clone()).with_header("Content-Encoding", "gzip"));
    assert_too_large(get(&server));
}

#[test]
fn an_esplora_body_of_exactly_the_bound_is_read() {
    let server = answering(|| Reply::ok(vec![b' '; MAX_ESPLORA_BODY_BYTES]));
    let response = get(&server).expect("at the bound");
    assert_eq!(response.status(), 200);
    assert_eq!(response.body().len(), MAX_ESPLORA_BODY_BYTES);
}

#[test]
fn an_esplora_body_one_byte_over_the_bound_is_refused() {
    let server = answering(|| Reply::ok(vec![b' '; MAX_ESPLORA_BODY_BYTES + 1]));
    assert_too_large(get(&server));
}

/// An error answer comes back as a response with its body: the callers that
/// type a refused broadcast or a failed history page report what the backend
/// said.
#[test]
fn a_non_success_esplora_body_within_the_bound_is_kept() {
    let server = answering(|| Reply::status(400).with_body("bad request detail"));
    let response = get(&server).expect("an error answer is a response");
    assert_eq!(response.status(), 400);
    assert_eq!(response.body().as_slice(), b"bad request detail");
}

/// The bound holds whatever the status: an error page is read under it too.
#[test]
fn a_non_success_esplora_body_over_the_bound_is_refused() {
    let server = answering(|| Reply::status(500).with_body(vec![b' '; MAX_ESPLORA_BODY_BYTES + 1]));
    assert_too_large(get(&server));
}

/// A key-based regtest DID asks for its beacons' address histories; one
/// answered past the bound fails the resolve with the transport's refusal.
#[test]
fn resolve_fails_on_an_address_history_page_over_the_bound() {
    let esplora = Upstream::serve(|path, _| {
        if path == "/blocks/tip/height" {
            Reply::ok("100")
        } else if path.starts_with("/address/") && path.ends_with("/txs") {
            Reply::ok(vec![b' '; MAX_ESPLORA_BODY_BYTES + 1])
        } else {
            Reply::status(404)
        }
    });
    let public_key = did_btcr2::KeyPair::generate().public_key;
    let components =
        DidComponents::new(DidVersion::One, Network::Regtest, IdType::from(public_key))
            .expect("the components are valid");
    let did = Did::try_from(components).expect("the DID encodes");
    let client = Client::for_did(
        &did,
        None,
        Some(esplora.base_url()),
        UreqTransport::without_proxy(),
    )
    .expect("a loopback Esplora");

    let error = client
        .resolve(&did, ResolutionOptions::default())
        .expect_err("the history page is over the bound");

    assert!(
        matches!(
            error,
            Error::Transport(TransportError::BodyTooLarge { limit }) if limit == MAX_ESPLORA_BODY_BYTES
        ),
        "{error:?}"
    );
    assert!(
        esplora
            .seen()
            .iter()
            .any(|request| request.path.starts_with("/address/")),
        "the client asked for an address history"
    );
}
