//! Errors of the caller, not of the DID: answers the resolver did not request,
//! and its preconditions.

use super::*;

/// A history keyed by an address the round did not request is a driver
/// precondition naming that address — not a history the resolver reads.
/// It is an `INTERNAL_ERROR`, never a statement about the DID, and its
/// source is the typed [`DriverError`], reachable through
/// `driver_error()` and through `source()` alike; the wire detail carries
/// the driver error's message after the category.
#[test]
fn a_driver_precondition_is_an_internal_error_with_a_typed_cause() {
    let (initial, _update1, _update2) = chained_two_updates();
    let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
    let ResolverState::Requests(next, _beacons) = resolver
        .resolve()
        .expect("the first step requests beacon histories")
    else {
        panic!("expected Requests from the Init step");
    };

    let err = next
        .process_responses(HashMap::from([("tb1qunrequested".to_string(), Vec::new())]))
        .resolve()
        .expect_err("a history the round did not request must not be read");
    assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
    let driver = match err.driver_error() {
        Some(driver @ DriverError::UnrequestedBeaconHistory { address }) => {
            assert_eq!(address, "tb1qunrequested");
            driver
        }
        other => panic!("expected UnrequestedBeaconHistory, got {other:?} from {err:?}"),
    };
    let source = std::error::Error::source(&err).expect("a driver precondition has a source");
    assert!(
        matches!(
            source.downcast_ref::<DriverError>(),
            Some(DriverError::UnrequestedBeaconHistory { .. })
        ),
        "the source is the typed driver error: {source:?}"
    );
    assert_eq!(
        err.problem_details()["detail"],
        format!("the driver did not follow the resolver's request protocol: {driver}"),
        "the wire detail is the category followed by the driver error's message"
    );
    assert!(
        !err.to_string().contains("tb1qunrequested"),
        "Display is the own detail only; the address is in the source: {err}"
    );
}

/// Each driver precondition keeps its message as its `Display`, and
/// converts into an `INTERNAL_ERROR` that gives the same value back.
#[test]
fn every_driver_precondition_keeps_its_message() {
    let txid: Txid = "11".repeat(32).parse().expect("a 32-byte hex txid");
    let cases = [
        (
            DriverError::MissingBlockMediantime {
                block_hash: block_hash_of(0xaa),
            },
            format!(
                "mediantime of block {} was requested but not supplied",
                block_hash_of(0xaa)
            ),
        ),
        (
            DriverError::UnrequestedBeaconHistory {
                address: "bc1qexample".to_string(),
            },
            "a history for address bc1qexample was supplied, but the resolver did not \
             request that address in this round"
                .to_string(),
        ),
        (
            DriverError::MissingPrevout {
                txid,
                address: "bc1qexample".to_string(),
            },
            format!(
                "transaction {txid} in the history of beacon bc1qexample has the shape of \
                 a beacon signal, but an input came without its prevout, so whether it \
                 spends from the beacon cannot be decided"
            ),
        ),
        (
            DriverError::UnrequestedContent {
                hash: Sha256Hash::from([0x11; 32]),
            },
            format!(
                "content for hash {} was supplied, but the resolver did not request that \
                 hash in this round",
                "11".repeat(32)
            ),
        ),
    ];
    for (driver, message) in cases {
        assert_eq!(driver.to_string(), message);
        let err = Btcr2Error::from(driver);
        assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
        assert_eq!(
            err.driver_error().map(ToString::to_string),
            Some(message),
            "{err:?}"
        );
    }
}

/// A history keyed by an address the document declares no beacon at was
/// never requested: the driver has mislabelled its answer, and the
/// resolver refuses it as a driver error rather than attributing its
/// signals to some beacon. The error is a precondition, not a resolution
/// outcome, so it carries no problem-details body.
#[test]
fn a_history_for_an_undeclared_address_is_a_driver_error() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let tx_v2 = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xea,
        ROTATED_BEACON_ADDRESS,
    );
    let sidecar = SidecarData::new(None, vec![update_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    assert!(
        !requests
            .values()
            .flatten()
            .any(|req| address_from_txs_uri(req.uri()) == ROTATED_BEACON_ADDRESS),
        "the genesis document declares no beacon at the rotated address"
    );

    let mislabelled = HashMap::from([(ROTATED_BEACON_ADDRESS.to_string(), vec![tx_v2])]);
    let err = next
        .process_responses(mislabelled)
        .resolve()
        .expect_err("a history for an undeclared address is refused");
    assert!(
        matches!(err.driver_error(), Some(DriverError::UnrequestedBeaconHistory { address }) if address == ROTATED_BEACON_ADDRESS),
        "expected UnrequestedBeaconHistory naming the address, got {err:?}"
    );
    assert_eq!(
        err.code(),
        ErrorCode::InternalError,
        "a driver precondition is an internal error, not a spec outcome"
    );
}

/// Each beacon's history is read once, in the round that requested it. In
/// the round that scans only the rotated beacon, a history re-supplied for
/// a genesis beacon was not requested: the driver is answering a request
/// the resolver did not make, and the resolver refuses it as a driver
/// error rather than reading the history a second time.
///
/// Spec: did-btcr2/src/operations/resolve.md:43-49.
#[test]
fn a_resupplied_genesis_history_in_a_later_round_is_a_driver_error() {
    let (initial, update) = chained_beacon_rotation();
    let addresses = chain_beacon_addresses(&initial);
    let rotation_tx = confirmed_signal_tx(
        update.json_document_hash(),
        200,
        1_700_000_000,
        0xe1,
        addresses[0].as_str(),
    );
    let sidecar = SidecarData::new(None, vec![update], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let ResolverState::Requests(next, _) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    let mut genesis: HashMap<String, Vec<Transaction>> = addresses
        .iter()
        .map(|address| (address.clone(), Vec::new()))
        .collect();
    genesis.insert(addresses[0].clone(), vec![rotation_tx.clone()]);

    let ResolverState::Requests(next, requests) = next
        .process_responses(genesis)
        .resolve()
        .expect("the rotation applies and the rotated beacon is requested")
    else {
        panic!("expected Requests for the rotated beacon");
    };
    let requested: Vec<&str> = requests
        .values()
        .flatten()
        .map(|req| address_from_txs_uri(req.uri()))
        .collect();
    assert_eq!(
        requested,
        vec![ROTATED_BEACON_ADDRESS],
        "the second round requests only the rotated beacon"
    );

    let resupplied = HashMap::from([(addresses[0].clone(), vec![rotation_tx])]);
    let err = next
        .process_responses(resupplied)
        .resolve()
        .expect_err("a genesis history re-supplied in a later round is refused");
    assert!(
        matches!(err.driver_error(), Some(DriverError::UnrequestedBeaconHistory { address }) if *address == addresses[0]),
        "expected UnrequestedBeaconHistory naming {}, got {err:?}",
        addresses[0]
    );
    assert_eq!(
        err.code(),
        ErrorCode::InternalError,
        "a driver precondition is an internal error, not a spec outcome"
    );
}

/// With several unrequested keys the error names the smallest, so which
/// one is reported does not depend on the map's iteration order. Each
/// repetition builds a fresh map, whose iteration order is randomized.
///
/// Spec: did-btcr2/src/operations/resolve.md:43-49.
#[test]
fn unrequested_history_errors_name_the_smallest_address() {
    assert!(
        ROTATED_BEACON_ADDRESS < SECOND_ROTATED_BEACON_ADDRESS,
        "the test expects the rotated address to sort first"
    );
    for _ in 0..16 {
        let (initial, _update_v2, _update_v3) = chained_two_updates();
        let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
        let ResolverState::Requests(next, _) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        let bogus = HashMap::from([
            (SECOND_ROTATED_BEACON_ADDRESS.to_string(), Vec::new()),
            (ROTATED_BEACON_ADDRESS.to_string(), Vec::new()),
        ]);
        let err = next
            .process_responses(bogus)
            .resolve()
            .expect_err("histories for undeclared addresses are refused");
        assert!(
            matches!(err.driver_error(), Some(DriverError::UnrequestedBeaconHistory { address }) if address == ROTATED_BEACON_ADDRESS),
            "expected UnrequestedBeaconHistory naming {ROTATED_BEACON_ADDRESS}, got {err:?}"
        );
    }
}

/// The driver may answer a block request with more mediantimes than were
/// asked for. Only the requested blocks are read, so an extra entry for an
/// unrelated block changes nothing: the result equals the one answered
/// with the requested block alone.
#[test]
fn unrequested_block_times_are_ignored() {
    let answer = |extra: bool| {
        let (next, requests) = drive_to_block_requests();
        assert_eq!(requests.len(), 1, "one confirming block, one request");
        let mut mediantimes = HashMap::new();
        mediantimes.insert(zero_block_hash(), ts(HEADER_TIME - 3600));
        if extra {
            let unrelated: BlockHash = "ab"
                .repeat(32)
                .parse()
                .expect("64 hex digits parse as a block hash");
            mediantimes.insert(unrelated, ts(EXPIRES + 1));
        }
        drive_after_block_times(next.process_block_times(mediantimes))
            .expect("the update applies once its block time is known")
    };

    let plain = answer(false);
    let with_extra = answer(true);
    assert_eq!(u64::from(plain.document_metadata.version_id), 2);
    assert_eq!(with_extra.document, plain.document);
    assert_eq!(
        serde_json::to_value(&with_extra.document_metadata).expect("document metadata serializes"),
        serde_json::to_value(&plain.document_metadata).expect("document metadata serializes"),
    );
}

/// A request is built by appending a path to the Esplora base. Should the
/// two not form a URI, the step that builds the request reports
/// `InvalidOptions` naming the base and the path, rather than panicking.
/// `esplora_url` is checked when the resolver is built, so the base is
/// replaced afterwards to reach this branch.
#[test]
fn a_request_path_that_does_not_form_a_uri_is_invalid_options() {
    let (_did, initial) = chain_initial_document();
    let mut resolver = Resolver::new(initial, test_options()).expect("the options are valid");
    resolver.rpc_host = "http://bad host".to_string();

    match resolver.resolve() {
        Err(e) if e.code() == ErrorCode::InvalidOptions => {
            let detail = e.detail();
            assert!(
                detail.contains("does not form a request URI"),
                "unexpected detail: {detail}"
            );
            assert!(
                detail.contains("http://bad host"),
                "names the base: {detail}"
            );
            assert!(detail.contains("/address/"), "names the path: {detail}");
        }
        other => panic!("expected InvalidOptions, got {other:?}"),
    }
}
