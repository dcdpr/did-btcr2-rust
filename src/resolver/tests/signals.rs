//! What counts as a Beacon Signal: confirmed, spending from the beacon, and with
//! a last output of the announced form.

use super::*;

/// The in-crate transactions fixture, shared by the two unconfirmed-tx tests.
///
/// A beacon-tx UNIT fixture, not a capture of any DID's history: a generic
/// singleton-beacon transaction carrying a valid OP_RETURN signal output,
/// confirmed by default and overridden to `confirmed: false` per test. It
/// bears no relationship to any test-suite vector. Its first transaction
/// spends from the regtest P2PKH beacon `n4AuZpr8eHxRv6yCvJLRQ8mGU9Zv2cpxy2`,
/// the first beacon of the document `resolver_with` builds, so these tests
/// serve it under that beacon as an Esplora address history would. Distinct from
/// `fixtures/chain/`, which holds real captured per-vector chain snapshots.
const UNCONFIRMED_FIXTURE: &str =
    include_str!("../../../fixtures/singleton-beacon-signal-txs.json");

/// The `SingletonBeacon` list of [`UNCONFIRMED_FIXTURE`] (or of a JSON
/// value shaped like it), keyed as the history of `resolver`'s first
/// declared beacon — the shape `find_next_signals` takes.
fn fixture_txs_under_first_beacon(
    resolver: &Resolver,
    json: serde_json::Value,
) -> HashMap<String, Vec<Transaction>> {
    let txs: Vec<Transaction> = serde_json::from_value(json["SingletonBeacon"].clone())
        .expect("the fixture's SingletonBeacon list deserializes");
    HashMap::from([(first_beacon_address(resolver).to_string(), txs)])
}

/// An unconfirmed announcement is skipped even when the sidecar holds the
/// update it announces (a *needed* signal): the spec says mempool
/// transactions are not processed, and a controller resolving with the
/// full sidecar before its own broadcast is mined must get the confirmed
/// history rather than an error.
///
/// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
/// (unconfirmed mempool transactions MUST NOT be processed).
#[test]
fn unconfirmed_needed_signal_is_skipped() {
    // `find_next_signals` takes each history under the declared beacon it
    // is keyed by and inspects each tx's last output + confirmation
    // status. The fixture's transaction spends from the first beacon of
    // the regtest k1 qgpakaw4 document `resolver_with` builds, and is
    // served under that beacon.
    let mut resolver = after_first_round(resolver_with(SidecarData::default(), TEST_CHAIN_TIP));
    let json: serde_json::Value = serde_json::from_str(UNCONFIRMED_FIXTURE).unwrap();
    let first_tx = json["SingletonBeacon"][0].clone();
    let beacon = first_beacon_address(&resolver).to_string();
    assert_spends_from(
        &serde_json::from_value(first_tx.clone()).expect("the fixture's first tx deserializes"),
        &beacon,
    );

    // Confirmed pass: discover the update hash this beacon tx announces, reusing
    // the production extraction path rather than re-parsing the OP_RETURN.
    // Only the transaction the unconfirmed pass reuses is served, so the
    // signal found is that transaction's and nothing else in the fixture
    // stands in for it.
    let confirmed_txs = fixture_txs_under_first_beacon(
        &resolver,
        serde_json::json!({ "SingletonBeacon": [first_tx.clone()] }),
    );
    let confirmed_signals = resolver
        .find_next_signals(confirmed_txs)
        .expect("confirmed fixture yields a beacon signal");
    assert_eq!(
        confirmed_signals.len(),
        1,
        "the confirmed transaction spends from the beacon and is its one signal"
    );
    let announced = confirmed_signals[0].signal_bytes;

    // Make that announced hash a *needed* signal by inserting it into the
    // lookup table. find_next_signals only checks key presence, so the mapped
    // Update value is immaterial — borrow a real one from the spec-form fixture.
    let sidecar = SidecarData::from_json_value(
        serde_json::from_str(include_str!(
            "../../../fixtures/spec-form/sidecar-two-updates.json"
        ))
        .unwrap(),
    )
    .expect("sidecar deserializes");
    resolver
        .update_lookup_table
        .insert(announced, sidecar.updates[0].clone());

    // Unconfirmed pass: the same tx, now in the mempool, on its own. A needed
    // unconfirmed signal is not processed: no signal, no error. It still
    // spends from the beacon, so being unconfirmed is what skips it.
    let mut first_tx = first_tx;
    first_tx["status"] = serde_json::json!({ "confirmed": false });
    let unconfirmed_txs = fixture_txs_under_first_beacon(
        &resolver,
        serde_json::json!({ "SingletonBeacon": [first_tx] }),
    );

    let signals = resolver
        .find_next_signals(unconfirmed_txs)
        .expect("an unconfirmed announcement is skipped, not an error");
    assert!(
        signals.is_empty(),
        "the needed-but-unconfirmed announcement yields no signal"
    );
}

/// The end-to-end shape of the same rule: v2 confirmed and v3 still in the
/// mempool, both in the sidecar, resolve to version 2 — the confirmed
/// history — rather than aborting on the pending announcement.
#[test]
fn pending_announcement_resolves_to_the_confirmed_version() {
    let (initial, update1, update2) = chained_two_updates();
    let from = chain_first_beacon(&initial);
    let tx_v2 = confirmed_signal_tx(
        update1.json_document_hash(),
        100,
        1_700_000_000,
        0xa7,
        &from,
    );
    let tx_v3 = unconfirmed_signal_tx(update2.json_document_hash(), 0xa8, &from);

    let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let result = drive_to_resolved(resolver, vec![tx_v2, tx_v3]);

    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "the confirmed v2 applies; the pending v3 is not processed and is not an error"
    );
}

/// an unconfirmed beacon tx whose announced hash is NOT a needed signal
/// (no matching sidecar update) must be SKIPPED, not abort resolution. A real
/// beacon address routinely carries unrelated mempool txs; one must not hard-
/// fail an otherwise-resolvable DID.
#[test]
fn unconfirmed_unneeded_signal_is_skipped() {
    // Isolate a single beacon tx (the fixture carries several confirmed ones)
    // and mark it unconfirmed, so the only signal in play is the skippable one.
    let json: serde_json::Value = serde_json::from_str(UNCONFIRMED_FIXTURE).unwrap();
    let mut first_tx = json["SingletonBeacon"][0].clone();
    first_tx["status"] = serde_json::json!({ "confirmed": false });
    let json = serde_json::json!({ "SingletonBeacon": [first_tx] });

    // Empty sidecar → the announced hash is not present in the lookup table, so
    // the unconfirmed tx is not a signal we are waiting on.
    let resolver = after_first_round(resolver_with(SidecarData::default(), TEST_CHAIN_TIP));
    let transactions = fixture_txs_under_first_beacon(&resolver, json);

    let signals = resolver
        .find_next_signals(transactions)
        .expect("an unconfirmed tx we hold no sidecar for is skipped, not an error");
    assert!(
        signals.is_empty(),
        "the sole unconfirmed beacon tx was skipped, so no signals are produced"
    );
}

/// Strict wire-signal boundary: a beacon tx whose LAST output is a
/// malformed/over-long OP_RETURN tail — `[OP_RETURN, <32-byte push>,
/// <unparseable trailing push opcode>]` — must NOT be matched as a 32-byte
/// signal. The trailing lone `OP_PUSHBYTES_32` (0x20) with no following data
/// makes the script instruction iterator yield an `Err`, which the old
/// `.flatten()` silently dropped, collapsing the script to a 2-op `[OP_RETURN,
/// PushBytes]` that masqueraded as a valid signal. Rejecting that one output
/// must not fail the rest of the batch: a well-formed signal in the SAME pass
/// is still extracted.
#[test]
fn malformed_op_return_tail_is_rejected_as_signal() {
    let resolver = after_first_round(resolver_with(SidecarData::default(), TEST_CHAIN_TIP));

    // Well-formed signal (6a 20 <32B>) — must still be extracted.
    let good_signal = Sha256Hash::from([0x11u8; 32]);
    let from = first_beacon_address(&resolver).to_string();
    let good_tx = confirmed_signal_tx(good_signal, 100, 1_700_000_000, 0xc1, &from);

    // Malformed tail: OP_RETURN, OP_PUSHBYTES_32 + 32 bytes, then a trailing
    // lone OP_PUSHBYTES_32 (0x20) with NO following data → the instruction
    // iterator yields an Err for that push. The old `.flatten()` dropped it,
    // leaving a 2-op script that loosely matched the exact-2 signal pattern.
    let bad_script = format!("6a20{}20", hex::encode([0x22u8; 32]));
    let bad_txid = "cc".repeat(32);
    let bad_json = serde_json::json!({
        "txid": bad_txid,
        "version": 2,
        "locktime": 0,
        "vin": [beacon_input(&from)],
        "vout": [{ "scriptpubkey": bad_script, "value": 0 }],
        "size": 0,
        "weight": 0,
        "fee": 0,
        "status": {
            "confirmed": true,
            "block_height": 100,
            "block_hash":
                "0000000000000000000000000000000000000000000000000000000000000000",
            "block_time": 1_700_000_000,
        },
    });
    let bad_tx: Transaction =
        serde_json::from_value(bad_json).expect("synthetic malformed-tail tx deserializes");
    assert_spends_from(&bad_tx, &from);

    let transactions = HashMap::from([(
        first_beacon_address(&resolver).to_string(),
        vec![bad_tx, good_tx],
    )]);

    let signals = resolver
        .find_next_signals(transactions)
        .expect("a malformed OP_RETURN tail is skipped, not an error");

    assert_eq!(
        signals.len(),
        1,
        "only the well-formed output yields a signal; the malformed tail is rejected"
    );
    assert_eq!(
        signals[0].signal_bytes, good_signal,
        "the surviving signal is the well-formed one, not the malformed-tail masquerade"
    );
}

/// An address no test document declares (the BIP 173 testnet P2WSH test
/// vector): the payer of the third-party payments below.
const THIRD_PARTY_ADDRESS: &str = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";

/// Anyone can pay a beacon address, and a payment whose last output is
/// `OP_RETURN <32 bytes>` is listed in the beacon's history like a
/// signal. It does not spend from the beacon, so it is not a Beacon
/// Signal: its unknown bytes do not raise MISSING_UPDATE_DATA, and the
/// real announcement beside it still applies.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn a_third_party_payment_with_an_unknown_signal_is_not_a_beacon_signal() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    assert!(
        !chain_beacon_addresses(&initial).contains(&THIRD_PARTY_ADDRESS.to_string()),
        "the payer is not a beacon of the document"
    );
    let real = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xf0,
        &beacon,
    );
    let payment = payment_to_beacon_tx(
        &beacon,
        [0x5a; 32],
        210,
        1_700_000_010,
        0xf1,
        THIRD_PARTY_ADDRESS,
    );

    let sidecar = SidecarData::new(None, vec![update_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let result = try_drive_with_history(resolver, |_| {
        HashMap::from([(beacon.clone(), vec![real, payment])])
    })
    .expect("a third-party payment does not make the DID unresolvable");

    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the real announcement"
    );
}

/// The single-batch driver refuses to serve a transaction under a beacon
/// it does not spend from: the resolver would drop it, and a test
/// expecting a skip would pass for that reason instead of its own.
#[test]
#[should_panic(expected = "does not spend from the first requested beacon")]
fn the_single_batch_driver_refuses_a_transaction_that_does_not_spend_from_its_beacon() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let payment = payment_to_beacon_tx(
        &beacon,
        *update_v2.json_document_hash().as_bytes(),
        200,
        1_700_000_000,
        0xf6,
        THIRD_PARTY_ADDRESS,
    );
    let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
    let ResolverState::Requests(_next, requests) = resolver
        .resolve()
        .expect("Init step yields beacon requests")
    else {
        panic!("expected Requests from Init step");
    };
    let _ = history_under_first_request(&requests, vec![payment]);
}

/// A third party can copy a known announcement's bytes into a payment to
/// the beacon at a lower height than the real one. The copy is not a
/// Beacon Signal, so it is not the announcement the update is applied
/// from, and confirmations count from the real announcement's block.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn a_third_party_copy_of_a_known_announcement_does_not_set_confirmations() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let copy = payment_to_beacon_tx(
        &beacon,
        *update_v2.json_document_hash().as_bytes(),
        150,
        1_699_999_950,
        0xf3,
        THIRD_PARTY_ADDRESS,
    );
    let real = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xf4,
        &beacon,
    );

    let sidecar = SidecarData::new(None, vec![update_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let result = try_drive_with_history(resolver, |_| {
        HashMap::from([(beacon.clone(), vec![copy, real])])
    })
    .expect("the resolver reaches a terminal state without error");

    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the real announcement at 200, not the copy at 150"
    );
}

/// A signal-shaped transaction that spends from another declared beacon
/// and shows up in this beacon's history (it paid change here) is a
/// signal of the beacon it spends from, not of this one. Served only
/// under the first beacon, it announces nothing.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn a_signal_spending_from_another_beacon_is_not_a_signal_of_this_one() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    let foreign = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xf5,
        &addresses[1],
    );
    let fixture = capture_fixture(vec![
        (addresses[0].as_str(), vec![foreign]),
        (addresses[1].as_str(), Vec::new()),
        (addresses[2].as_str(), Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/other-beacon-spend");

    let result = result.expect("the transaction is not a signal of the first beacon");
    assert_eq!(u64::from(result.document_metadata.version_id), 1);
    assert_eq!(
        rounds,
        vec![addresses],
        "one round over the genesis beacons"
    );
}

/// `beacon_input(address)` with its prevout left out, as a driver that
/// strips prevouts serves it.
fn stripped_beacon_input(address: &str) -> serde_json::Value {
    let mut input = beacon_input(address);
    input["prevout"] = serde_json::Value::Null;
    input
}

/// A coinbase input: the null outpoint (all-zero txid, index
/// `0xffff_ffff`) and no prevout.
fn coinbase_input() -> serde_json::Value {
    serde_json::json!({
        "txid": "00".repeat(32),
        "vout": 4294967295u32,
        "scriptsig": "03a0bb0d",
        "sequence": 4294967295u32,
        "is_coinbase": true,
        "prevout": null,
    })
}

/// Resolve the chained document with `update_v2` in the sidecar, serving
/// `txs` as the history of its first beacon and nothing at the others.
/// The map is built by hand, so a transaction that does not spend from
/// the first beacon reaches the resolver as it is.
fn resolve_first_beacon_history(
    initial: InitialDocument,
    update_v2: Update,
    txs: Vec<Transaction>,
) -> Result<ResolutionResult, Btcr2Error> {
    let addresses = chain_beacon_addresses(&initial);
    let mut served: Vec<(&str, Vec<Transaction>)> = vec![(addresses[0].as_str(), txs)];
    served.extend(addresses[1..].iter().map(|a| (a.as_str(), Vec::new())));
    let fixture = capture_fixture(served);
    let sidecar = SidecarData::new(None, vec![update_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    drive_capture_rounds(resolver, &fixture, "test/prevout").0
}

/// A coinbase input has no prevout by nature and spends nothing, so a
/// signal-shaped transaction whose only input is a coinbase input is not
/// a Beacon Signal, and its missing prevout is not a driver error.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn a_coinbase_input_does_not_make_a_beacon_signal() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let tx = synthetic_tx(
        &"f7".repeat(32),
        vec![coinbase_input()],
        &[signal_script(update_v2.json_document_hash())],
        confirmed_status(200, 1_700_000_000),
    );
    let result = resolve_first_beacon_history(initial, update_v2, vec![tx])
        .expect("a coinbase input is not a missing prevout");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        1,
        "the transaction is not a Beacon Signal"
    );
}

/// A real announcement whose beacon input came without its prevout cannot
/// be judged: the missing prevout is the one that spends from the beacon.
/// Skipping it would resolve to the genesis document while the chain
/// holds an update, so the resolver refuses the history and names the
/// transaction.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn a_signal_whose_beacon_prevout_was_left_out_is_a_driver_error() {
    let (initial, _update_v2, _update_v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let other = chain_beacon_addresses(&initial)[1].clone();
    let txid = "f6".repeat(32);
    // Alone, and beside a supplied prevout locked elsewhere: neither
    // settles whether the transaction spends from the beacon.
    for (case, vin) in [
        (
            "stripped beacon input",
            vec![stripped_beacon_input(&beacon)],
        ),
        (
            "stripped input beside a foreign one",
            vec![beacon_input(&other), stripped_beacon_input(&beacon)],
        ),
    ] {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let tx = synthetic_tx(
            &txid,
            vin,
            &[signal_script(update_v2.json_document_hash())],
            confirmed_status(200, 1_700_000_000),
        );
        let err = resolve_first_beacon_history(initial, update_v2, vec![tx])
            .expect_err("a transaction that cannot be judged is refused");
        assert!(
            matches!(
                err.driver_error(),
                Some(DriverError::MissingPrevout { txid: t, address })
                    if t.to_string() == txid && *address == beacon
            ),
            "{case}: expected MissingPrevout naming the transaction and beacon, got {err:?}"
        );
        assert_eq!(
            err.code(),
            ErrorCode::InternalError,
            "{case}: a driver precondition is an internal error, not a spec outcome"
        );
    }
}

/// A missing prevout does not matter once another supplied prevout shows
/// the transaction spends from the beacon: it is a signal and applies.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn a_left_out_prevout_beside_a_beacon_prevout_does_not_hide_the_signal() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let other = chain_beacon_addresses(&initial)[1].clone();
    let mut spend = beacon_input(&beacon);
    spend["vout"] = serde_json::json!(1);
    let tx = synthetic_tx(
        &"f5".repeat(32),
        vec![stripped_beacon_input(&other), spend],
        &[signal_script(update_v2.json_document_hash())],
        confirmed_status(200, 1_700_000_000),
    );
    let result = resolve_first_beacon_history(initial, update_v2, vec![tx])
        .expect("the supplied beacon prevout decides the spend");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
}

/// A signal-shaped transaction whose prevouts are all supplied and none
/// locked to the beacon is a payment to it, not a signal: skipped, not an
/// error.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn a_signal_shaped_payment_with_every_prevout_supplied_is_skipped() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let other = chain_beacon_addresses(&initial)[1].clone();
    let tx = synthetic_tx(
        &"f4".repeat(32),
        vec![beacon_input(&other)],
        &[signal_script(update_v2.json_document_hash())],
        confirmed_status(200, 1_700_000_000),
    );
    let result = resolve_first_beacon_history(initial, update_v2, vec![tx])
        .expect("a payment to the beacon is not a signal");
    assert_eq!(u64::from(result.document_metadata.version_id), 1);
}

/// Only a signal-shaped transaction is judged. A history entry whose last
/// output could never be a signal is skipped whatever its prevouts, so a
/// driver that strips them from such an entry does not fail the
/// resolution, and the real announcement beside it still applies.
///
/// Spec: did-btcr2/src/operations/resolve.md:141-142.
#[test]
fn a_non_signal_history_entry_without_prevouts_is_not_an_error() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let payment = synthetic_tx(
        &"f3".repeat(32),
        vec![stripped_beacon_input(&beacon)],
        &[script_hex(&beacon)],
        confirmed_status(150, 1_699_000_000),
    );
    let signal = confirmed_signal_tx(
        update_v2.json_document_hash(),
        200,
        1_700_000_000,
        0xf2,
        &beacon,
    );
    let result = resolve_first_beacon_history(initial, update_v2, vec![payment, signal])
        .expect("a non-signal entry is skipped whatever its prevouts");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
}

/// A missing prevout is refused only where it could change the result. An
/// unconfirmed transaction, and one with fewer than `minConf`
/// confirmations, is skipped whatever it spends, so a signal-shaped one
/// with its beacon prevout left out is skipped too, and the settled
/// announcement beside it still applies.
///
/// Spec: did-btcr2/src/operations/resolve.md:141 (spends from the beacon)
/// and "Find Beacon Signals" (unconfirmed transactions and those below
/// `minConf` are not processed).
#[test]
fn an_unsettled_signal_without_its_prevout_is_skipped_not_refused() {
    for (case, txid, status) in [
        (
            "unconfirmed",
            "e9",
            serde_json::json!({ "confirmed": false }),
        ),
        (
            "below minConf",
            "e8",
            confirmed_status(TEST_CHAIN_TIP - 1, 1_800_000_000),
        ),
    ] {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let unsettled = synthetic_tx(
            &txid.repeat(32),
            vec![stripped_beacon_input(&beacon)],
            &[signal_script(update_v2.json_document_hash())],
            status,
        );
        let signal = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xe7,
            &beacon,
        );
        let result = resolve_first_beacon_history(initial, update_v2, vec![signal, unsettled])
            .unwrap_or_else(|err| {
                panic!("{case}: an unsettled transaction is not judged, got {err:?}")
            });
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "{case}: the settled announcement still applies"
        );
    }
}

/// One transaction spending from two declared beacons is a Beacon Signal
/// of each, and both histories list it. The resolver builds two tuples
/// that share its txid and height and differ only in beacon address; the
/// first applies, the second reaches the duplicate check with the same
/// hash and passes. One update, confirmations from that transaction.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn one_transaction_spending_from_two_beacons_is_one_update_with_its_confirmations() {
    let (initial, update_v2, _update_v3) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    let (a, b) = (&addresses[0], &addresses[1]);
    let mut second = beacon_input(b);
    second["vout"] = serde_json::json!(1);
    let tx = synthetic_tx(
        &"f8".repeat(32),
        vec![beacon_input(a), second],
        &[signal_script(update_v2.json_document_hash())],
        confirmed_status(200, 1_700_000_000),
    );
    assert_spends_from(&tx, a);
    assert_spends_from(&tx, b);
    let fixture = capture_fixture(vec![
        (a.as_str(), vec![tx.clone()]),
        (b.as_str(), vec![tx]),
        (addresses[2].as_str(), Vec::new()),
    ]);

    let sidecar = SidecarData::new(None, vec![update_v2], None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/two-beacon-spend");

    let result = result.expect("one announcement seen from two beacons is one update");
    assert_eq!(u64::from(result.document_metadata.version_id), 2);
    assert_eq!(
        result.document_metadata.confirmations,
        TEST_CHAIN_TIP - 200 + 1,
        "confirmations derive from the shared transaction's block"
    );
    assert_eq!(rounds.len(), 1, "both beacons are scanned in one round");
    assert!(
        rounds[0].contains(a) && rounds[0].contains(b),
        "the round scanned both beacons: {rounds:?}"
    );
}

/// A resolver over the in-memory chain's initial document with `updates`
/// as its sidecar and the offline test options.
fn chain_resolver(initial: InitialDocument, updates: Vec<Update>) -> Resolver {
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, updates, None, None)),
        ..test_options()
    };
    Resolver::new(initial, options).expect("the options are valid")
}

/// An announced update whose `targetVersionId` is 1 can never be a
/// duplicate of an applied update (the first update targets version 2).
/// At version 1 it takes the `targetVersionId <= current_version_id`
/// branch of Check `update.targetVersionId`, and Confirm Duplicate Update
/// raises INVALID_DID_UPDATE for a `targetVersionId` below 2, before any
/// proof is verified.
///
/// Spec: did-btcr2/src/operations/resolve.md:213-214, 225.
#[test]
fn an_announced_update_targeting_version_one_is_an_invalid_update() {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let update = Document::from(initial.clone())
        .construct_signed_update(
            chain_benign_patch(&vm_id),
            NonZeroU64::MIN,
            &vm_id,
            chain_secret_key(),
        )
        .expect("construction does not check the target version");
    assert_eq!(update.target_version_id, NonZeroU64::MIN);
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        200,
        1_700_000_000,
        0xa5,
        &chain_first_beacon(&initial),
    );

    let resolver = chain_resolver(initial, vec![update]);
    match try_drive_to_resolved(resolver, vec![tx]) {
        Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
            let msg = e.detail();
            assert!(
                msg.contains("targetVersionId must be at least 2"),
                "unexpected rejection message: {msg}"
            )
        }
        other => panic!("expected InvalidDidUpdate, got {other:?}"),
    }
}

/// A transaction that spends from the beacon but has no outputs has no
/// last output to hold Signal Bytes, so it is not a Beacon Signal: it is
/// skipped, never indexed into, and the walk resolves the genesis
/// document.
///
/// Spec: did-btcr2/src/operations/resolve.md:142.
#[test]
fn a_beacon_transaction_with_no_outputs_is_not_a_signal() {
    let (initial, update_v2, _v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let tx = synthetic_tx(
        &"a6".repeat(32),
        vec![beacon_input(&beacon)],
        &[],
        confirmed_status(200, 1_700_000_000),
    );
    assert_spends_from(&tx, &beacon);
    assert!(tx.outputs.is_empty(), "the transaction has no outputs");

    let result = try_drive_to_resolved(chain_resolver(initial, vec![update_v2]), vec![tx])
        .expect("a beacon transaction without outputs is skipped, not an error");
    assert_eq!(u64::from(result.document_metadata.version_id), 1);
}

/// Pins current behavior: a last output `OP_RETURN OP_PUSHDATA1 0x20
/// <32 bytes>` (a non-minimal encoding of a 32-byte push) is accepted as a
/// Beacon Signal. The script is parsed with `instructions()`, which does
/// not enforce minimal pushes. The specification does not decide whether
/// a non-minimal push is Signal Bytes (terminology.md "Signal Bytes",
/// resolve.md:142), so a spec answer may flip this test.
#[test]
fn a_non_minimal_32_byte_push_is_accepted_as_a_signal() {
    let (initial, update_v2, _v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let tx = synthetic_tx(
        &"a7".repeat(32),
        vec![beacon_input(&beacon)],
        &[format!(
            "6a4c20{}",
            hex::encode(update_v2.json_document_hash().as_bytes())
        )],
        confirmed_status(200, 1_700_000_000),
    );
    assert_spends_from(&tx, &beacon);

    let result = try_drive_to_resolved(chain_resolver(initial, vec![update_v2]), vec![tx])
        .expect("the non-minimal push announces a known update");
    assert_eq!(
        u64::from(result.document_metadata.version_id),
        2,
        "the OP_PUSHDATA1 announcement was taken as a signal"
    );
}

/// Signal Bytes are exactly 32 bytes: an `OP_RETURN` push of 31 bytes (the
/// first 31 bytes of a known update's hash) or of 33 bytes (the known hash
/// plus one byte) is not a Beacon Signal, even from a transaction that
/// spends from the beacon. Neither is truncated or prefix-matched to the
/// known update; both are skipped and the walk resolves the genesis
/// document.
///
/// Spec: did-btcr2/src/operations/resolve.md:142.
#[test]
fn op_return_pushes_of_31_or_33_bytes_are_not_signals() {
    let (initial, update_v2, _v3) = chained_two_updates();
    let beacon = chain_first_beacon(&initial);
    let hash = *update_v2.json_document_hash().as_bytes();
    let short = synthetic_tx(
        &"a8".repeat(32),
        vec![beacon_input(&beacon)],
        &[format!("6a1f{}", hex::encode(&hash[..31]))],
        confirmed_status(200, 1_700_000_000),
    );
    let long = synthetic_tx(
        &"a9".repeat(32),
        vec![beacon_input(&beacon)],
        &[format!("6a21{}00", hex::encode(hash))],
        confirmed_status(201, 1_700_000_100),
    );
    assert_spends_from(&short, &beacon);
    assert_spends_from(&long, &beacon);

    let result = try_drive_to_resolved(chain_resolver(initial, vec![update_v2]), vec![short, long])
        .expect("wrong-length pushes are skipped, not an error");
    assert_eq!(u64::from(result.document_metadata.version_id), 1);
    assert_eq!(
        result.document_metadata.confirmations, 0,
        "no announcement was taken"
    );
}
