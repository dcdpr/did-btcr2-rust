//! The client resolving a DID whose genesis document and updates are delivered
//! through content-addressed storage, with no sidecar, over the production
//! transport: a loopback Esplora serves the chain fixture and a loopback IPFS
//! gateway serves the CAS fixture objects. Without a gateway, the same DID
//! fails with the specification's error and a cause naming the missing CAS
//! endpoint.

#[path = "support/upstream.rs"]
mod upstream;

use std::collections::BTreeSet;

use did_btcr2::error::ErrorCode;
use did_btcr2::identifier::Did;
use did_btcr2_client::{
    Client, Error, IpfsGateway, NoCasEndpoint, ResolutionOptions, UreqTransport,
};
use upstream::{chain_fixture, cids_in, fake_esplora, fake_gateway, fixture_did};

/// The regtest chain fixture of a DID whose genesis document is in CAS and
/// whose deactivation is announced through a CAS beacon.
fn cas_delivered_fixture() -> serde_json::Value {
    chain_fixture("regtest", "x1", "qtg5vcwk")
}

/// The fixture's DID, read from the fixture.
fn did_of(fixture: &serde_json::Value) -> Did {
    fixture_did(fixture)
        .parse()
        .expect("the fixture's DID parses")
}

#[test]
fn a_cas_delivered_did_resolves_through_a_gateway_with_no_sidecar() {
    let fixture = cas_delivered_fixture();
    let did = did_of(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");
    let client = Client::for_did(&did, None, Some(esplora.base_url()), UreqTransport::new())
        .expect("a loopback Esplora URL")
        .with_content_source(
            IpfsGateway::new(&gateway.base_url(), UreqTransport::new())
                .expect("a loopback gateway URL"),
        );

    let result = client
        .resolve(&did, ResolutionOptions::default())
        .expect("the genesis document and the updates come from the gateway");

    assert!(result.document_metadata.deactivated);
    let seen = gateway.seen();
    assert!(!seen.is_empty(), "the gateway was asked");
    let held = cids_in("regtest");
    let mut asked = BTreeSet::new();
    for request in &seen {
        assert_eq!(request.query.as_deref(), Some("format=raw"), "{request:?}");
        assert_eq!(
            request.accept.as_deref(),
            Some("application/vnd.ipld.raw"),
            "{request:?}"
        );
        let cid = request
            .path
            .strip_prefix("/ipfs/")
            .unwrap_or_else(|| panic!("a CID path: {request:?}"));
        assert!(held.contains(cid), "{request:?}");
        assert!(asked.insert(cid.to_string()), "asked twice: {request:?}");
    }
    assert!(
        esplora
            .seen()
            .iter()
            .any(|request| request.path == "/blocks/tip/height"),
        "the client fetched the tip from the Esplora"
    );
}

#[test]
fn without_a_gateway_the_same_did_names_the_missing_cas_endpoint() {
    let fixture = cas_delivered_fixture();
    let did = did_of(&fixture);
    let esplora = fake_esplora(&fixture);
    let client = Client::for_did(&did, None, Some(esplora.base_url()), UreqTransport::new())
        .expect("a loopback Esplora URL")
        .with_optional_content_source::<IpfsGateway<UreqTransport>>(None);

    let err = client
        .resolve(&did, ResolutionOptions::default())
        .expect_err("nothing holds the genesis document");

    let Error::Btcr2(e) = &err else {
        panic!("expected Error::Btcr2(_), got {err:?}");
    };
    assert_eq!(e.code(), ErrorCode::NotFound, "{err:?}");
    let cause = std::error::Error::source(e)
        .and_then(|cause| cause.downcast_ref::<NoCasEndpoint>())
        .expect("the cause is the missing endpoint");
    assert_eq!(cause.network(), "regtest");
    let detail = e.problem_details()["detail"]
        .as_str()
        .expect("a detail")
        .to_string();
    assert!(
        detail.ends_with(": no CAS endpoint (IPFS gateway) is configured for network `regtest`"),
        "{detail}"
    );
}
