//! The replay of captured chains: routing a request to the recorded history of
//! its address, and failing loudly where the capture has none.

use super::*;

/// The routing key is the address in the path.
#[test]
fn routing_by_address_from_txs_uri_reads_the_address() {
    let uri =
        test_uri("http://localhost:3000/address/bcrt1ql8r8ql90we9d4k70z5wsufurnu3c5pxyk3ku8n/txs");
    assert_eq!(
        address_from_txs_uri(&uri),
        "bcrt1ql8r8ql90we9d4k70z5wsufurnu3c5pxyk3ku8n"
    );
}

/// The host is irrelevant: a capture is taken against a local endpoint and
/// replayed against whatever `rpc_host` the resolver was built with, so a
/// full-URI match would miss on every fixture.
#[test]
fn routing_by_address_from_txs_uri_ignores_the_host() {
    let uri = test_uri(&format!(
        "https://blockstream.info/testnet/api/address/{ROTATED_BEACON_ADDRESS}/txs"
    ));
    assert_eq!(address_from_txs_uri(&uri), ROTATED_BEACON_ADDRESS);
}

/// A query string is not part of the key, exactly as in the recorder.
#[test]
fn routing_by_address_from_txs_uri_ignores_a_query_string() {
    let uri = test_uri(&format!(
        "http://localhost:3000/address/{ROTATED_BEACON_ADDRESS}/txs?after_txid=deadbeef"
    ));
    assert_eq!(address_from_txs_uri(&uri), ROTATED_BEACON_ADDRESS);
}

/// A request shape the harness cannot route names the shape it received, so
/// a future FSM change says what it produced rather than only that it was
/// wrong.
#[test]
#[should_panic(expected = "/address/tb1qexample/utxo")]
fn routing_by_address_from_txs_uri_panics_on_another_endpoint_shape() {
    let uri = test_uri("http://localhost:3000/address/tb1qexample/utxo");
    let _ = address_from_txs_uri(&uri);
}

/// The first round asks for every beacon the genesis document declares, and
/// an address captured with no transactions is served as zero transactions
/// rather than treated as a routing failure.
#[test]
fn capture_pump_logs_every_address_the_first_round_requested() {
    let (_did, initial) = chain_initial_document();
    let addresses = chain_beacon_addresses(&initial);
    let fixture = capture_fixture(
        addresses
            .iter()
            .map(|address| (address.as_str(), Vec::new()))
            .collect(),
    );

    let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/all-empty");

    let result = result.expect("a capture with no signals resolves to the genesis document");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        1,
        "no signals were announced, so the document stays at version 1"
    );
    assert_eq!(
        rounds,
        vec![addresses],
        "one round, asking for every declared beacon address"
    );
}

/// Several addresses' transactions merge into ONE `BeaconType::Singleton`
/// entry, exactly as the production loop merges them — two updates
/// announced from two different beacons both apply.
#[test]
fn capture_pump_merges_several_addresses_into_one_singleton_entry() {
    let (initial, update1, update2) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    let tx_v2 = confirmed_signal_tx(
        update1.json_document_hash(),
        100,
        1_700_000_000,
        0xf1,
        &addresses[0],
    );
    let tx_v3 = confirmed_signal_tx(
        update2.json_document_hash(),
        200,
        1_700_000_100,
        0xf2,
        &addresses[2],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx_v2]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), vec![tx_v3]),
    ]);

    let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let result = drive_to_resolved_from_capture(resolver, &fixture, "test/two-beacons")
        .expect("both announcements apply");

    assert_eq!(
        u64::from(result.document_metadata.version_id),
        3,
        "an update announced from a second beacon address must still apply"
    );
}

/// An applied update that adds a beacon forces a SECOND round, and the pump
/// serves that round from the capture too. A harness that fed one batch and
/// then empty responses would resolve identically while never asking.
#[test]
fn capture_pump_serves_a_second_round_when_an_update_rotates_the_beacon_set() {
    let (initial, update) = chained_beacon_rotation();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        700,
        1_700_000_000,
        0xd1,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/rotation");

    let result = result.expect("the rotation resolves");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        rounds.len(),
        2,
        "the added beacon is a second round: {rounds:?}"
    );
    assert_eq!(rounds[0], addresses, "round 1 asks for the genesis beacons");
    assert_eq!(
        rounds[1],
        vec![ROTATED_BEACON_ADDRESS.to_string()],
        "round 2 asks only for the beacon the update introduced"
    );
}

/// A request the capture has no key for is a bug in the fixture or in the
/// addresses the resolver derived. Serving an empty array instead — the
/// permissive default the client crate's fake transport uses — would let a
/// resolver that derived the WRONG addresses pass.
#[test]
#[should_panic(expected = "no captured response for")]
fn capture_pump_panics_on_an_address_the_fixture_never_captured() {
    let (initial, update) = chained_beacon_rotation();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        700,
        1_700_000_000,
        0xd2,
        &addresses[0],
    );
    // The rotated beacon is deliberately absent.
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let _ = drive_capture_rounds(resolver, &fixture, "minted/late-publishing-fork");
}

/// The FSM's own error is RETURNED, not raised as a panic, so a scenario
/// minted to fail can assert the error it must produce.
#[test]
fn capture_pump_returns_an_fsm_error_instead_of_panicking() {
    let (initial, update1, _update2) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        update1.json_document_hash(),
        700,
        1_700_000_000,
        0xe1,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
    ]);

    // No sidecar: the announced update hash resolves to no update data.
    let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/missing-update");

    let err = result.expect_err("an announcement with no update data must error");
    assert!(
        err.code() == ErrorCode::MissingUpdateData,
        "expected MISSING_UPDATE_DATA, got {err:?}"
    );
    assert_eq!(
        rounds.len(),
        1,
        "the round that produced the error is still logged"
    );
}

/// A resolve that keeps asking for beacon signals fails visibly rather than
/// hanging CI. Driven through the bounded form with a bound of one, because
/// provoking the real bound would take eight chained beacon rotations to
/// say the same thing.
#[test]
#[should_panic(expected = "still requesting beacon signals after 1 round")]
fn capture_pump_panics_when_the_resolve_does_not_converge() {
    let (initial, update) = chained_beacon_rotation();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        700,
        1_700_000_000,
        0xd3,
        &addresses[0],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![tx]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
        (ROTATED_BEACON_ADDRESS, Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let _ = drive_capture_within(resolver, &fixture, "test/rotation", 1);
}

/// The discarding wrapper is the same pump: same result, log dropped.
#[test]
fn capture_pump_wrapper_drops_the_round_log() {
    let (_did, initial) = chain_initial_document();
    let addresses = chain_beacon_addresses(&initial);
    let fixture = capture_fixture(
        addresses
            .iter()
            .map(|address| (address.as_str(), Vec::new()))
            .collect(),
    );

    let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
    let result = drive_to_resolved_from_capture(resolver, &fixture, "test/all-empty")
        .expect("a capture with no signals resolves");
    assert_eq!(u64::from(result.document_metadata.version_id), 1);
}
