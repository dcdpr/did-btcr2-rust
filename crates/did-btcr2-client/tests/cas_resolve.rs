//! The client resolving x1 DIDs whose data reaches it through
//! content-addressed storage or the sidecar, over the production transport: a
//! loopback Esplora serves the chain fixture and a loopback IPFS gateway serves
//! the CAS fixture objects. A DID delivered through CAS, or announced on a CAS
//! beacon, resolves with no sidecar; a DID announced on an SMT beacon resolves
//! from a sidecar carrying only its SMT Proof, the genesis document and the
//! update coming from the gateway, or from a sidecar carrying all three with
//! no gateway. Without a gateway, a CAS-delivered DID fails with the
//! specification's error and a cause naming the missing CAS endpoint.

#[path = "support/upstream.rs"]
mod upstream;

use std::collections::BTreeSet;

use did_btcr2::document::SidecarData;
use did_btcr2::error::ErrorCode;
use did_btcr2::identifier::Did;
use did_btcr2_client::{
    Client, Error, IpfsGateway, NoCasEndpoint, ResolutionOptions, UreqTransport,
};
use upstream::{
    CAS_BEACON_IDS, REQUIRE_TEST_SUITE_VAR, SMT_CAS_DELIVERED_IDS, SMT_INVALID_PROOF_ID,
    SMT_SIDECAR_COMPLETE_ID, SMT_WITHHELD_PROOF_ID, announcement_cid, asked_cids,
    assert_matches_resolve_output, cas_cids_by_role, chain_fixture, fake_esplora, fake_gateway,
    fake_gateway_without, fixture_did, singleton_cids_by_role, smt_cids_by_role, test_suite_gate,
    test_suite_json_or_skip, vector_sidecar_or_skip,
};

/// The regtest chain fixture of a DID whose genesis document and two updates
/// are delivered only through CAS, announced by Singleton beacon signals; the
/// last update deactivates it.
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
    let client = Client::for_did(
        &did,
        None,
        Some(esplora.base_url()),
        UreqTransport::without_proxy(),
    )
    .expect("a loopback Esplora URL")
    .with_content_source(
        IpfsGateway::new(
            &gateway.base_url(),
            UreqTransport::without_proxy().for_content(),
        )
        .expect("a loopback gateway URL"),
    );

    let result = client
        .resolve(&did, ResolutionOptions::default())
        .expect("the genesis document and the updates come from the gateway");

    assert!(result.document_metadata.deactivated);
    assert_eq!(
        asked_cids(&gateway),
        singleton_cids_by_role(&fixture),
        "{did:?}"
    );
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
    let client = Client::for_did(
        &did,
        None,
        Some(esplora.base_url()),
        UreqTransport::without_proxy(),
    )
    .expect("a loopback Esplora URL")
    .with_optional_content_source::<IpfsGateway<UreqTransport>>(None);

    let err = client
        .resolve(&did, ResolutionOptions::default())
        .expect_err("nothing holds the genesis document");

    let Error::Btcr2(e) = &err else {
        panic!("expected Error::Btcr2(_), got {err:?}");
    };
    assert_eq!(e.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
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

/// A client over `gateway`, reaching the chain through `esplora`.
fn client_over(
    did: &Did,
    esplora: &upstream::Upstream,
    gateway: &upstream::Upstream,
) -> Client<UreqTransport, IpfsGateway<UreqTransport>> {
    Client::for_did(
        did,
        None,
        Some(esplora.base_url()),
        UreqTransport::without_proxy(),
    )
    .expect("a loopback Esplora URL")
    .with_content_source(
        IpfsGateway::new(
            &gateway.base_url(),
            UreqTransport::without_proxy().for_content(),
        )
        .expect("a loopback gateway URL"),
    )
}

/// Resolution options whose sidecar is a vector's `resolutionOptions.sidecar`.
fn sidecar_options(id: &str, sidecar: &serde_json::Value) -> ResolutionOptions {
    let mut opts = ResolutionOptions::default();
    opts.sidecar_data = Some(
        SidecarData::from_json_value(sidecar.clone())
            .unwrap_or_else(|e| panic!("{id}: the vector's sidecar parses: {e:?}")),
    );
    opts
}

#[test]
fn the_test_suite_gate_fails_only_when_required_and_absent() {
    use std::ffi::OsStr;
    assert_eq!(test_suite_gate(None, false), Ok(()));
    assert_eq!(test_suite_gate(Some(OsStr::new("")), false), Ok(()));
    assert_eq!(test_suite_gate(Some(OsStr::new("1")), true), Ok(()));
    let err = test_suite_gate(Some(OsStr::new("1")), false).expect_err("required and absent");
    assert!(err.contains(REQUIRE_TEST_SUITE_VAR), "{err}");
    assert!(err.starts_with("BTCR2_REQUIRE_TEST_SUITE is set"), "{err}");
}

/// Each DID's genesis document, CAS Announcement and update are held only by
/// the gateway, and the client asks it for exactly those three. The result
/// is checked against the vector's `resolve/output.json`, read from the
/// test-suite submodule; `updated` is left out because the resolver does not
/// emit it yet, and `confirmations` because it counts from the fake's tip.
#[test]
fn a_cas_beacon_did_resolves_through_a_gateway_with_no_sidecar() {
    for id in CAS_BEACON_IDS {
        let Some(output) = test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
        else {
            return;
        };
        let fixture = chain_fixture("regtest", "x1", id);
        let did = did_of(&fixture);
        let esplora = fake_esplora(&fixture);
        let gateway = fake_gateway("regtest");

        let result = client_over(&did, &esplora, &gateway)
            .resolve(&did, ResolutionOptions::default())
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));

        let metadata =
            serde_json::to_value(&result.document_metadata).expect("the metadata serializes");
        assert_matches_resolve_output(id, result.document.as_ref(), &metadata, &output);
        assert_eq!(
            asked_cids(&gateway),
            cas_cids_by_role(&fixture, "regtest"),
            "{id}"
        );
    }
}

#[test]
fn a_cas_beacon_did_whose_announcement_the_gateway_lacks_is_missing_update_data() {
    let fixture = chain_fixture("regtest", "x1", "qfmlfxut");
    let did = did_of(&fixture);
    let announcement = announcement_cid(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway_without("regtest", BTreeSet::from([announcement.clone()]));

    let err = client_over(&did, &esplora, &gateway)
        .resolve(&did, ResolutionOptions::default())
        .expect_err("the announcement is not available");

    let Error::Btcr2(e) = &err else {
        panic!("expected Error::Btcr2(_), got {err:?}");
    };
    assert_eq!(e.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert!(asked_cids(&gateway).contains(&announcement));
}

/// Each DID's sidecar carries only its SMT Proof; the genesis document and the
/// update the proof names are held only by the gateway, which is asked for
/// exactly those two. The result is checked against the vector's
/// `resolve/output.json`; `updated` and `confirmations` are left out as in the
/// CAS rows.
#[test]
fn an_smt_beacon_did_resolves_from_a_sidecar_of_smt_proofs_through_a_gateway() {
    for id in SMT_CAS_DELIVERED_IDS {
        let Some(output) = test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
        else {
            return;
        };
        let Some(sidecar) = vector_sidecar_or_skip("regtest", id) else {
            return;
        };
        let fixture = chain_fixture("regtest", "x1", id);
        let did = did_of(&fixture);
        let esplora = fake_esplora(&fixture);
        let gateway = fake_gateway("regtest");

        let result = client_over(&did, &esplora, &gateway)
            .resolve(&did, sidecar_options(id, &sidecar))
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));

        let metadata =
            serde_json::to_value(&result.document_metadata).expect("the metadata serializes");
        assert_matches_resolve_output(id, result.document.as_ref(), &metadata, &output);
        assert_eq!(
            asked_cids(&gateway),
            smt_cids_by_role(&fixture, &sidecar),
            "{id}"
        );
    }
}

/// The sidecar carries the genesis document, the update and the SMT Proof, so
/// the client resolves the DID with no content source. The result is checked
/// against the vector's `resolve/output.json` as in the rows above.
#[test]
fn a_sidecar_complete_smt_beacon_did_resolves_with_no_gateway() {
    let id = SMT_SIDECAR_COMPLETE_ID;
    let Some(output) = test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
    else {
        return;
    };
    let Some(sidecar) = vector_sidecar_or_skip("regtest", id) else {
        return;
    };
    let fixture = chain_fixture("regtest", "x1", id);
    let did = did_of(&fixture);
    let esplora = fake_esplora(&fixture);
    let client = Client::for_did(
        &did,
        None,
        Some(esplora.base_url()),
        UreqTransport::without_proxy(),
    )
    .expect("a loopback Esplora URL")
    .with_optional_content_source::<IpfsGateway<UreqTransport>>(None);

    let result = client
        .resolve(&did, sidecar_options(id, &sidecar))
        .unwrap_or_else(|e| panic!("{id}: {e:?}"));

    let metadata =
        serde_json::to_value(&result.document_metadata).expect("the metadata serializes");
    assert_matches_resolve_output(id, result.document.as_ref(), &metadata, &output);
}

/// The sidecar carries the genesis document, the update and an SMT Proof that
/// does not verify for the DID; with no gateway the client fails
/// `INVALID_SIGNAL_DATA`, the vector's expected error.
#[test]
fn an_smt_beacon_did_whose_proof_does_not_verify_is_invalid_signal_data() {
    let id = SMT_INVALID_PROOF_ID;
    let Some(output) = test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
    else {
        return;
    };
    let Some(sidecar) = vector_sidecar_or_skip("regtest", id) else {
        return;
    };
    assert_eq!(
        output["didResolutionMetadata"]["error"],
        ErrorCode::InvalidSignalData.name()
    );
    let fixture = chain_fixture("regtest", "x1", id);
    let did = did_of(&fixture);
    let esplora = fake_esplora(&fixture);
    let client = Client::for_did(
        &did,
        None,
        Some(esplora.base_url()),
        UreqTransport::without_proxy(),
    )
    .expect("a loopback Esplora URL")
    .with_optional_content_source::<IpfsGateway<UreqTransport>>(None);

    let err = client
        .resolve(&did, sidecar_options(id, &sidecar))
        .expect_err("the SMT Proof does not verify");

    let Error::Btcr2(e) = &err else {
        panic!("expected Error::Btcr2(_), got {err:?}");
    };
    assert_eq!(e.code(), ErrorCode::InvalidSignalData, "{err:?}");
    assert!(
        e.to_string()
            .contains("the SMT Proof for this root does not verify for"),
        "{e}"
    );
}

/// The sidecar carries the genesis document and the update but withholds the
/// SMT Proof for the signal's root: the client fails `MISSING_UPDATE_DATA`,
/// the vector's expected error. Only a proof could name the update, and SMT
/// Proofs never come from CAS (did-btcr2/src/operations/resolve.md:179), so
/// the gateway is asked for nothing.
#[test]
fn an_smt_beacon_did_whose_proof_is_withheld_is_missing_update_data() {
    let id = SMT_WITHHELD_PROOF_ID;
    let Some(output) = test_suite_json_or_skip(&format!("regtest/x1/{id}/resolve/output.json"))
    else {
        return;
    };
    let Some(sidecar) = vector_sidecar_or_skip("regtest", id) else {
        return;
    };
    assert_eq!(
        output["didResolutionMetadata"]["error"],
        ErrorCode::MissingUpdateData.name()
    );
    let fixture = chain_fixture("regtest", "x1", id);
    let did = did_of(&fixture);
    let esplora = fake_esplora(&fixture);
    let gateway = fake_gateway("regtest");

    let err = client_over(&did, &esplora, &gateway)
        .resolve(&did, sidecar_options(id, &sidecar))
        .expect_err("the SMT Proof is withheld");

    let Error::Btcr2(e) = &err else {
        panic!("expected Error::Btcr2(_), got {err:?}");
    };
    assert_eq!(e.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert!(
        e.to_string()
            .contains("no SMT Proof in the sidecar has this id"),
        "{e}"
    );
    assert_eq!(asked_cids(&gateway), BTreeSet::new());
}

/// Each vector-set id constant names the test-suite set whose own record
/// (`other.json` `scenarioId`, the field the core's vector harness reads)
/// begins with the scenario the constant's doc names. A re-recorded suite
/// that moves a scenario to a new DID fails here, by constant name, rather
/// than as a confusing resolve mismatch elsewhere.
#[test]
fn each_named_vector_set_is_the_scenario_its_constant_documents() {
    let constants = [
        ("CAS_BEACON_IDS[0]", CAS_BEACON_IDS[0], "09a"),
        ("CAS_BEACON_IDS[1]", CAS_BEACON_IDS[1], "09b"),
        ("SMT_CAS_DELIVERED_IDS[0]", SMT_CAS_DELIVERED_IDS[0], "11a"),
        ("SMT_CAS_DELIVERED_IDS[1]", SMT_CAS_DELIVERED_IDS[1], "11b"),
        ("SMT_SIDECAR_COMPLETE_ID", SMT_SIDECAR_COMPLETE_ID, "12b"),
        ("SMT_INVALID_PROOF_ID", SMT_INVALID_PROOF_ID, "n29"),
        ("SMT_WITHHELD_PROOF_ID", SMT_WITHHELD_PROOF_ID, "n31"),
    ];
    for (name, id, scenario) in constants {
        let Some(other) = test_suite_json_or_skip(&format!("regtest/x1/{id}/other.json")) else {
            return;
        };
        let scenario_id = other["scenarioId"]
            .as_str()
            .unwrap_or_else(|| panic!("{name} ({id}): other.json has no scenarioId string"));
        let prefix = scenario_id.split('-').next().unwrap_or(scenario_id);
        assert_eq!(
            prefix, scenario,
            "{name} ({id}) is scenario {scenario_id}, not {scenario}"
        );
    }
}
