//! Scanning at the end of the walk: a version stop or a deactivation still scans
//! the beacons the document declares, up to the cap on their number.

use super::*;

/// `versionId=1` still runs Find Beacon Signals over the genesis beacons
/// before Process Next Update step 1 returns the genesis document, so an
/// announcement on a genesis beacon whose update is in no sidecar raises
/// MISSING_UPDATE_DATA (beacons.md:12: an unprocessable signal invalidates
/// the DID at every version).
///
/// Spec: did-btcr2/src/operations/resolve.md:46.
#[test]
fn version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data() {
    let (_did, initial) = chain_initial_document();
    let addresses = chain_beacon_addresses(&initial);
    let unknown = Sha256Hash::from([0x5a; 32]);
    let tx = confirmed_signal_tx(unknown, 100, 1_700_000_000, 0x51, &addresses[0]);
    let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
    let options = ResolutionOptions {
        version_id: Some(requested_version(1)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v1-unknown");
    match result {
        Err(e) if e.code() == ErrorCode::MissingUpdateData => {
            assert_eq!(
                e.detail(),
                format!("update_hash={}", hex::encode(unknown.as_bytes())),
                "the error carries the announced hash"
            );
        }
        other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
    }
    assert_eq!(
        rounds,
        vec![addresses],
        "only the genesis beacons are scanned"
    );
}

/// `versionId=1` over an empty history resolves the genesis document after
/// exactly one round, the genesis beacon set.
///
/// Spec: did-btcr2/src/operations/resolve.md:186-189.
/// The resolver still resolves at this step, while since did-btcr2#391
/// the spec copies the state into `requested_state` and processes the
/// rest of the history.
#[test]
fn version_id_one_resolves_after_scanning_the_genesis_beacons() {
    let (_did, initial) = chain_initial_document();
    let addresses = chain_beacon_addresses(&initial);
    let fixture = genesis_capture_fixture(&initial, Vec::new(), Vec::new());
    let options = ResolutionOptions {
        version_id: Some(requested_version(1)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v1-empty");
    let result = result.expect("an empty history resolves version 1");
    assert_eq!(result.document_metadata.version_id, NonZeroU64::MIN);
    assert!(!result.document_metadata.deactivated);
    assert_eq!(rounds, vec![addresses], "one round: the genesis beacon set");
}

/// `versionId=1` over a pool holding a known v2 whose proof carries
/// `expires`: the versionId stop is taken before the mediantime prefetch,
/// so no block is requested (the fixture holds none; a request panics).
///
/// Spec: did-btcr2/src/operations/resolve.md:186-189.
/// The resolver still resolves at this step, while since did-btcr2#391
/// the spec copies the state into `requested_state` and processes the
/// rest of the history.
#[test]
fn a_version_id_stop_issues_no_block_request_for_a_later_update() {
    let (initial, update, tx) = update_with_expires();
    let addresses = chain_beacon_addresses(&initial);
    let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
        version_id: Some(requested_version(1)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v1-expires");
    let result = result.expect("versionId 1 resolves");
    assert_eq!(result.document_metadata.version_id, NonZeroU64::MIN);
    assert_eq!(rounds, vec![addresses], "one round, and no block request");
}

/// A deactivating update that adds a beacon: the added beacon is scanned
/// (Find Beacon Signals) before Process Next Update drops the updates past
/// the deactivated version and resolves the deactivated document (steps
/// 2 and 3).
///
/// Spec: did-btcr2/src/operations/resolve.md:190-194.
#[test]
fn a_deactivating_update_that_adds_a_beacon_scans_it_before_resolving() {
    let (initial, deactivate) = chained_deactivation_adding_a_beacon();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        deactivate.json_document_hash(),
        200,
        1_700_000_000,
        0x52,
        &addresses[0],
    );
    let fixture = genesis_capture_fixture(
        &initial,
        vec![tx],
        vec![(ROTATED_BEACON_ADDRESS, Vec::new())],
    );
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![deactivate], None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/deactivate-add");
    let result = result.expect("the deactivated document resolves");
    assert_eq!(result.document_metadata.version_id.get(), 2);
    assert!(result.document_metadata.deactivated);
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the beacon the deactivating update added is scanned before resolving"
    );
}

/// The beacon a deactivating update added carries an announcement whose
/// update is in no sidecar: scanning it raises MISSING_UPDATE_DATA while
/// the tuples are built, before Process Next Update drops the updates
/// past the deactivated version.
///
/// Spec: did-btcr2/src/operations/resolve.md:46.
#[test]
fn an_unknown_signal_on_a_beacon_added_by_a_deactivating_update_is_missing_update_data() {
    let (initial, deactivate) = chained_deactivation_adding_a_beacon();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        deactivate.json_document_hash(),
        200,
        1_700_000_000,
        0x53,
        &addresses[0],
    );
    let unknown = Sha256Hash::from([0x5b; 32]);
    let late = confirmed_signal_tx(unknown, 210, 1_700_000_600, 0x54, ROTATED_BEACON_ADDRESS);
    let fixture = genesis_capture_fixture(
        &initial,
        vec![tx],
        vec![(ROTATED_BEACON_ADDRESS, vec![late])],
    );
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![deactivate], None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/deactivate-add-unknown");
    match result {
        Err(e) if e.code() == ErrorCode::MissingUpdateData => {
            assert_eq!(
                e.detail(),
                format!("update_hash={}", hex::encode(unknown.as_bytes())),
                "the error carries the announced hash"
            );
        }
        other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
    }
    assert_eq!(rounds.len(), 2, "the added beacon was scanned: {rounds:?}");
}

/// `versionId=2` where v2 adds a beacon: the added beacon is scanned before
/// Process Next Update step 1 returns version 2.
///
/// Spec: did-btcr2/src/operations/resolve.md:186-189.
/// The resolver still resolves at this step, while since did-btcr2#391
/// the spec copies the state into `requested_state` and processes the
/// rest of the history.
#[test]
fn a_version_id_stop_scans_the_beacon_the_requested_update_added() {
    let (initial, rotation) = chained_beacon_rotation();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        rotation.json_document_hash(),
        200,
        1_700_000_000,
        0x55,
        &addresses[0],
    );
    let fixture = genesis_capture_fixture(
        &initial,
        vec![tx],
        vec![(ROTATED_BEACON_ADDRESS, Vec::new())],
    );
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![rotation], None, None)),
        version_id: Some(requested_version(2)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v2-adds");
    let result = result.expect("versionId 2 resolves");
    assert_eq!(result.document_metadata.version_id.get(), 2);
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the beacon v2 added is scanned before version 2 is returned"
    );
}

/// The initial document plus a signed v2 update that appends `count`
/// Singleton beacons, each at its own address (P2WPKH of a distinct test
/// key, none of them a genesis beacon), and also sets `deactivated` when
/// `deactivate` is set. Every declared beacon service counts toward the
/// resolver's beacon limit.
///
/// The update is built and signed without `construct_signed_update`,
/// which refuses an update past the beacon limit: it stands in for
/// another implementation's tool, which the method allows to announce one.
fn chained_update_adding_beacons(count: usize, deactivate: bool) -> (InitialDocument, Update) {
    use esploda::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use esploda::bitcoin::{Address, Network as BtcNetwork, PublicKey};

    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let secp = Secp256k1::new();
    let mut ops: Vec<serde_json::Value> = (0..count)
        .map(|i| {
            let seed = u8::try_from(i + 1).expect("a small beacon count");
            let sk = SecretKey::from_slice(&[seed; 32]).expect("a valid secret key");
            let address =
                Address::p2wpkh(&PublicKey::new(sk.public_key(&secp)), BtcNetwork::Signet)
                    .expect("a compressed key yields P2WPKH");
            serde_json::json!({"op": "add", "path": "/service/-", "value": {
                "id": format!("{}#extraBeacon{i}", did.encode()),
                "type": "SingletonBeacon",
                "serviceEndpoint": format!("bitcoin:{address}"),
            }})
        })
        .collect();
    if deactivate {
        ops.push(serde_json::json!({"op": "add", "path": "/deactivated", "value": true}));
    }
    let patch: json_patch::Patch = serde_json::from_value(serde_json::Value::Array(ops))
        .expect("the beacon-adding patch is a valid RFC 6902 op array");
    let mut target_json = initial.as_ref().clone();
    json_patch::patch(&mut target_json, &patch).expect("the beacon-adding patch applies");
    let target = Document::from_json_value(target_json).expect("the patched document parses");
    let source_hash = Document::from(initial.clone())
        .hash()
        .expect("the initial document hashes");
    let target_hash = target.hash().expect("the patched document hashes");
    let unsigned = crate::update::UnsecuredUpdate::construct(
        &patch,
        source_hash,
        target_hash,
        NonZeroU64::new(2).expect("2 is non-zero"),
    );
    let update = crate::test_signing::sign_unsigned_update_for_test(
        &unsigned,
        &did,
        &vm_id,
        &chain_secret_key(),
        None,
        None,
    );
    (initial, update)
}

/// Unwrap the resource-limit error a beacon-cap test expects, checking its
/// problem type and that the detail names the declared count and the limit.
fn assert_beacon_limit_exceeded<T: std::fmt::Debug>(
    result: Result<T, Btcr2Error>,
    declared: usize,
) {
    match result {
        Err(err) if err.code() == ErrorCode::ResourceLimitExceeded => {
            let details = err.problem_details();
            assert_eq!(
                details["type"],
                "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded"
            );
            let detail = details["detail"].as_str().expect("detail is a string");
            assert!(
                detail.contains(&declared.to_string()) && detail.contains(&MAX_BEACONS.to_string()),
                "the detail names the count and the limit: {detail}"
            );
        }
        other => panic!("expected ResourceLimitExceeded, got {other:?}"),
    }
}

/// The specification allows any number of beacons
/// (did-btcr2/src/beacons.md:12); this resolver scans at most
/// [`MAX_BEACONS`], and a document past it fails before any request is
/// built.
#[test]
fn a_document_with_more_beacons_than_the_cap_fails_before_any_request() {
    let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let first = resolver.doc().fields.service[0].clone();
    while resolver.doc().fields.service.len() < MAX_BEACONS + 1 {
        resolver.doc_mut().fields.service.push(first.clone());
    }

    let result = resolver.resolve().map(|_| ());
    assert_beacon_limit_exceeded(result, MAX_BEACONS + 1);
}

/// A document declaring exactly [`MAX_BEACONS`] beacons is scanned.
#[test]
fn a_document_at_the_beacon_cap_is_scanned() {
    let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let first = resolver.doc().fields.service[0].clone();
    while resolver.doc().fields.service.len() < MAX_BEACONS {
        resolver.doc_mut().fields.service.push(first.clone());
    }

    match resolver.resolve() {
        Ok(ResolverState::Requests(_, requests)) => {
            assert!(!requests.is_empty(), "the beacons are requested");
        }
        Ok(_) => panic!("expected a Requests round"),
        Err(err) => panic!("expected a Requests round, got {err:?}"),
    }
}

/// The limit applies to the contemporary document every round: an update
/// that raises the beacon count past it fails at the next round, and no
/// request is issued for any beacon it added.
#[test]
fn an_update_that_raises_the_beacon_count_past_the_cap_fails_at_the_next_round() {
    let (initial, update) = chained_update_adding_beacons(30, false);
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        200,
        1_700_000_000,
        0x71,
        &addresses[0],
    );
    let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/beacon-cap-update");
    assert_beacon_limit_exceeded(result, addresses.len() + 30);
    assert_eq!(
        rounds,
        vec![addresses],
        "only the genesis beacons are scanned"
    );
}

/// The beacon limit is checked in the Find Beacon Signals round that
/// precedes the versionId stop (did-btcr2/src/operations/resolve.md:43-49),
/// so the requested version fails when it raises the beacon count past the
/// limit instead of being returned with its added beacons unscanned.
#[test]
fn the_requested_version_that_raises_the_beacon_count_past_the_cap_fails() {
    let (initial, update) = chained_update_adding_beacons(30, false);
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        200,
        1_700_000_000,
        0x72,
        &addresses[0],
    );
    let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
        version_id: Some(requested_version(2)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/beacon-cap-v2");
    assert_beacon_limit_exceeded(result, addresses.len() + 30);
    assert_eq!(
        rounds,
        vec![addresses],
        "only the genesis beacons are scanned"
    );
}

/// The beacon limit is checked in the Find Beacon Signals round that
/// precedes Process Next Update (did-btcr2/src/operations/resolve.md:43-49),
/// so a deactivating update that raises the beacon count past the limit
/// fails instead of resolving the deactivated document with its added
/// beacons unscanned.
#[test]
fn a_deactivating_update_that_raises_the_beacon_count_past_the_cap_fails() {
    let (initial, update) = chained_update_adding_beacons(30, true);
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        200,
        1_700_000_000,
        0x73,
        &addresses[0],
    );
    let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/beacon-cap-deactivate");
    assert_beacon_limit_exceeded(result, addresses.len() + 30);
    assert_eq!(
        rounds,
        vec![addresses],
        "only the genesis beacons are scanned"
    );
}

/// A genesis document that is itself deactivated: the genesis beacons are
/// scanned, then Process Next Update step 2 runs before the first tuple is
/// taken, so the known v2 waiting in the pool is never applied.
///
/// Spec: did-btcr2/src/operations/resolve.md:190.
#[test]
fn a_deactivated_genesis_document_stops_before_applying_any_update() {
    let (initial, v2, _v3) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    let tx = confirmed_signal_tx(
        v2.json_document_hash(),
        200,
        1_700_000_000,
        0x61,
        &addresses[0],
    );
    let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
        ..test_options()
    };
    let mut resolver = Resolver::new(initial, options).expect("the options are valid");
    resolver.doc_mut().fields.deactivated = true;

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/deactivated-genesis");
    let result = result.expect("a deactivated genesis document resolves");
    assert!(result.document_metadata.deactivated);
    assert_eq!(
        result.document_metadata.version_id,
        NonZeroU64::MIN,
        "no update is applied to a deactivated document"
    );
    assert_eq!(
        rounds,
        vec![addresses],
        "the genesis beacons are scanned once"
    );
}

/// `versionId=2` where v2 adds a beacon whose history holds a known v3
/// with `expires` in its proof: the pool resumed after that rescan meets
/// the versionId stop at its entry, before the mediantime prefetch, so no
/// block is requested (the fixture holds no block body; a request panics).
///
/// Spec: did-btcr2/src/operations/resolve.md:186-189.
/// The resolver still resolves at this step, while since did-btcr2#391
/// the spec copies the state into `requested_state` and processes the
/// rest of the history.
#[test]
fn after_the_version_stop_a_known_expiring_update_on_an_added_beacon_needs_no_block_request() {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let (_, v2) = chained_beacon_rotation();
    let mut after2 = initial.clone();
    after2
        .apply_update(&v2, &AnnouncingBlock::fixed())
        .expect("v2 applies to the initial document");
    let v3 = signed_update_with_expires(
        &Document::from(after2),
        &did,
        &vm_id,
        &chain_benign_patch(&vm_id),
        NonZeroU64::new(3).expect("3 is non-zero"),
    );
    assert!(
        v3.proof.inner.expires.is_some(),
        "v3's proof carries expires"
    );

    let addresses = chain_beacon_addresses(&initial);
    let announce_v2 = confirmed_signal_tx(
        v2.json_document_hash(),
        200,
        1_700_000_000,
        0x62,
        &addresses[0],
    );
    let announce_v3 = confirmed_signal_tx_in_block(
        v3.json_document_hash(),
        210,
        1_700_000_600,
        &"ab".repeat(32),
        0x63,
        ROTATED_BEACON_ADDRESS,
    );
    let fixture = genesis_capture_fixture(
        &initial,
        vec![announce_v2],
        vec![(ROTATED_BEACON_ADDRESS, vec![announce_v3])],
    );
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![v2, v3], None, None)),
        version_id: Some(requested_version(2)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v2-stop-resumed");
    let result = result.expect("versionId 2 resolves");
    assert_eq!(result.document_metadata.version_id.get(), 2);
    assert!(
        rounds.iter().flatten().all(|path| !path.contains("block/")),
        "no block is requested after the version stop: {rounds:?}"
    );
    assert_eq!(
        rounds,
        vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
        "the genesis beacons, then the beacon v2 added"
    );
}
