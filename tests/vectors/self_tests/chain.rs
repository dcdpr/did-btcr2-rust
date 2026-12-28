//! The chain fixtures: their consistency checks, `signals.json`, cohorts,
//! announcements and confirmations.

use super::*;
use esploda::esplora::Status;
use std::collections::BTreeSet;
use std::path::Path;

// --- Captured chain fixtures -------------------------------------------------

/// A regtest P2WPKH address (the BIP 173 test vector) the synthetic
/// envelopes key a captured beacon history by.
const CAPTURED_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// A second regtest address (the BIP 173 P2WSH test vector), for envelopes
/// that hold two beacon histories.
const SECOND_CAPTURED_ADDRESS: &str =
    "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";

/// A third regtest address (P2PKH), keying a captured history that holds no
/// transaction.
const EMPTY_ADDRESS: &str = "n4AuZpr8eHxRv6yCvJLRQ8mGU9Zv2cpxy2";

/// `address` parsed for a test: unchecked, then assumed checked, since only
/// its script matters here.
fn test_address(address: &str) -> esploda::bitcoin::Address {
    address
        .parse::<esploda::bitcoin::Address<esploda::bitcoin::address::NetworkUnchecked>>()
        .expect("a test beacon address parses")
        .assume_checked()
}

/// A `vin` entry spending a 1000-sat output locked to `address`'s script,
/// in the shape an Esplora address history stores it in.
fn chain_beacon_vin(address: &str) -> serde_json::Value {
    serde_json::json!({
        "txid": "11".repeat(32),
        "vout": 0,
        "is_coinbase": false,
        "scriptsig": "",
        "sequence": 4294967295u32,
        "prevout": {
            "scriptpubkey": test_address(address).script_pubkey().to_hex_string(),
            "value": 1000,
        },
    })
}

/// A confirmed esplora transaction whose LAST output is `OP_RETURN <32-byte
/// push>`, spending from the beacon at `address`, in the JSON shape a
/// captured fixture stores it in.
///
/// The synthetic-envelope tests build their bodies here rather than reading a
/// fixture off disk: every consistency failure they assert is one no committed
/// fixture may ever have, so provoking it must not mean editing one.
fn chain_signal_tx_json(
    address: &str,
    update_hash: &str,
    txid: &str,
    block_height: u32,
    block_time: i64,
) -> serde_json::Value {
    let json = serde_json::json!({
        "txid": txid,
        "version": 2,
        "locktime": 0,
        "vin": [chain_beacon_vin(address)],
        "vout": [{ "scriptpubkey": format!("6a20{update_hash}"), "value": 0 }],
        "size": 0,
        "weight": 0,
        "fee": 0,
        "status": {
            "confirmed": true,
            "block_height": block_height,
            "block_hash": "00".repeat(32),
            "block_time": block_time,
        },
    });
    let tx: esploda::esplora::Transaction =
        serde_json::from_value(json.clone()).expect("the synthetic signal deserializes");
    assert!(
        crate::beacon::spends_from(&tx, &test_address(address)),
        "chain_signal_tx_json does not spend from {address}"
    );
    json
}

/// A `ChainFixture` in the captured envelope's shape, deserialized the same way
/// a real one is — so a test perturbing `signals` exercises the very code path
/// `read_chain_fixture` runs on load.
fn chain_fixture_envelope(
    signals: serde_json::Value,
    addresses: serde_json::Value,
) -> ChainFixture {
    serde_json::from_value(serde_json::json!({
        "captured_at": "2026-07-31T00:00:00Z",
        "endpoint": "http://localhost:3000",
        "network": "regtest",
        "vector": "regtest/k1/synthetic",
        "tip_height": 758,
        "signals": signals,
        "addresses": addresses,
    }))
    .expect("the synthetic envelope matches the captured fixture shape")
}

/// A string `targetVersionId` on a fixture's own sidecar fails by fixture and
/// index when picking the applied update, instead of reading as version 0.
#[test]
#[should_panic(
    expected = "regtest/k1/synthetic sidecar.updates[0].targetVersionId: must be a JSON integer, found a string"
)]
fn applied_update_hash_rejects_a_string_target_version_id() {
    let mut fixture = chain_fixture_envelope(serde_json::json!([]), serde_json::json!({}));
    fixture.sidecar = Some(serde_json::json!({"updates": [{"targetVersionId": "2"}]}));
    let _ = fixture.applied_update_hash();
}

/// The same string `targetVersionId` fails the version listing too, instead of
/// dropping the update from it.
#[test]
#[should_panic(
    expected = "regtest/k1/synthetic sidecar.updates[0].targetVersionId: must be a JSON integer, found a string"
)]
fn sidecar_update_versions_rejects_a_string_target_version_id() {
    let mut fixture = chain_fixture_envelope(serde_json::json!([]), serde_json::json!({}));
    fixture.sidecar = Some(serde_json::json!({"updates": [{"targetVersionId": "2"}]}));
    let _ = fixture.sidecar_update_versions();
}

/// A float, a negative number and a missing member each fail both sidecar
/// readers, naming the fixture and the field.
#[test]
fn sidecar_target_version_rejects_every_non_integer_form() {
    type Reader = fn(&ChainFixture);
    let updates = [
        serde_json::json!({"targetVersionId": 2.5}),
        serde_json::json!({"targetVersionId": -1}),
        serde_json::json!({"patch": []}),
    ];
    for update in updates {
        let mut fixture = chain_fixture_envelope(serde_json::json!([]), serde_json::json!({}));
        fixture.sidecar = Some(serde_json::json!({"updates": [update.clone()]}));
        let readers: [(&str, Reader); 2] = [
            ("applied_update_hash", |f| {
                let _ = f.applied_update_hash();
            }),
            ("sidecar_update_versions", |f| {
                let _ = f.sidecar_update_versions();
            }),
        ];
        for (name, read) in readers {
            let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&fixture)))
                .expect_err(&format!("{name} accepted {update}"));
            let message = panic_message(payload);
            assert!(
                message.contains("regtest/k1/synthetic") && message.contains("targetVersionId"),
                "{name} on {update}: {message}"
            );
        }
    }
}

/// A fixture key is the relative path of a `.json` file without its
/// extension; READMEs, extensionless files and anything under or named by a
/// dot entry are not fixtures.
#[test]
fn chain_fixture_key_keeps_json_and_ignores_everything_else() {
    for (rel, key) in [
        ("regtest/k1/qgph7nre.json", Some("regtest/k1/qgph7nre")),
        (
            "minted/clean-rotating-beacons.json",
            Some("minted/clean-rotating-beacons"),
        ),
        ("README.md", None),
        ("regtest/README", None),
        ("regtest/.DS_Store", None),
        (".git/x.json", None),
        ("regtest/k1/.hidden.json", None),
    ] {
        assert_eq!(
            chain_fixture_key(Path::new(rel)).as_deref(),
            key,
            "chain_fixture_key({rel:?})"
        );
    }
}

/// Every fixture on disk is listed, and every listed fixture is on disk. An
/// unlisted capture would never go through the consistency check; a listed
/// one that is gone would fail only where it is read, not as a list drift.
#[test]
fn chain_fixture_tree_matches_the_list() {
    let on_disk = chain_fixture_keys_on_disk(&chain_fixture_root());
    let declared: BTreeSet<String> = ALL_CHAIN_FIXTURES.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        ALL_CHAIN_FIXTURES.len(),
        declared.len(),
        "ALL_CHAIN_FIXTURES lists a fixture more than once"
    );
    let only_on_disk: Vec<&String> = on_disk.difference(&declared).collect();
    let only_declared: Vec<&String> = declared.difference(&on_disk).collect();
    assert!(
        only_on_disk.is_empty() && only_declared.is_empty(),
        "fixtures/chain/ does not match ALL_CHAIN_FIXTURES.\n \
         on disk but not declared: {only_on_disk:?}\n \
         declared but not on disk: {only_declared:?}"
    );
}

/// A vector id resolves under the crate's own `fixtures/chain/` tree, not the
/// `test-suite/` submodule.
#[test]
fn chain_fixture_path_lands_under_the_in_crate_tree() {
    let path = chain_fixture_path("regtest/k1/qgph7nre");
    assert!(
        path.ends_with("fixtures/chain/regtest/k1/qgph7nre.json"),
        "unexpected fixture path: {}",
        path.display()
    );
    assert!(
        path.starts_with(env!("CARGO_MANIFEST_DIR")),
        "the path must be absolute against the crate root: {}",
        path.display()
    );
    assert!(
        !path.starts_with(test_suite_root()),
        "the chain fixtures are ours, not the submodule's: {}",
        path.display()
    );
}

/// A committed vendor capture reads back with its tip, its endpoint and at
/// least one signal.
#[test]
fn chain_fixture_reads_a_captured_vendor_snapshot() {
    let fixture = read_chain_fixture("regtest/k1/qgph7nre");

    assert_eq!(fixture.network, "regtest");
    assert_eq!(fixture.endpoint, "http://localhost:3000");
    assert_ne!(fixture.tip_height, 0, "a capture always pins a real tip");
    assert!(
        !fixture.signals.is_empty(),
        "this vector announced at least one update on chain"
    );
    assert!(
        fixture
            .did
            .as_deref()
            .is_some_and(|did| did.starts_with("did:btcr2:k1")),
        "the capture records the DID it resolved: {:?}",
        fixture.did
    );
}

/// An address captured with no transactions is a captured state, not an error:
/// it must deserialize as an empty vector under a present key.
#[test]
fn chain_fixture_addresses_keep_captured_and_empty_keys() {
    let fixture = read_chain_fixture("regtest/k1/qgph7nre");

    assert!(
        fixture.addresses.len() > 1,
        "this vector queried several beacon addresses"
    );
    assert!(
        fixture.addresses.values().any(|txs| txs.is_empty()),
        "at least one captured address returned no transactions"
    );
    assert!(
        fixture.addresses.values().any(|txs| !txs.is_empty()),
        "and at least one returned some"
    );
}

/// The minted-only fields are absent on a vendor capture and present on a
/// minted one.
#[test]
fn chain_fixture_minted_only_fields_are_absent_on_a_vendor_capture() {
    let vendor = read_chain_fixture("regtest/k1/qgph7nre");
    assert!(
        vendor.sidecar.is_none(),
        "a vendor capture ships no sidecar"
    );
    assert!(
        vendor.expected.is_none(),
        "a vendor capture states no expected resolution of its own"
    );

    let minted = read_chain_fixture("minted/clean-rotating-beacons");
    assert!(
        minted.sidecar.is_some(),
        "a minted scenario ships the sidecar its updates need"
    );
    assert!(
        minted.expected.is_some(),
        "and the resolution it was minted to produce"
    );
}

/// `latest_signal` announces the highest-`targetVersionId` update — the one
/// `confirmations` derives from — and `earliest_block_time` is the minimum across
/// all signals. Both scan every entry rather than trusting the capture's order.
#[test]
fn chain_fixture_latest_signal_and_earliest_block_time_scan_every_signal() {
    let mut fixture = read_chain_fixture("minted/clean-rotating-beacons");
    assert!(
        fixture.signals.len() >= 3,
        "the clean scenario announces three updates"
    );

    // The capture writes signals in address order, which may or may not agree
    // with height order on any given mint. Put them out of height order HERE,
    // so a `latest_signal` that trusted the recorded order would pick the
    // wrong one no matter what the capture happened to produce.
    fixture
        .signals
        .sort_by_key(|s| std::cmp::Reverse(s.block_height));
    let heights: Vec<u32> = fixture.signals.iter().map(|s| s.block_height).collect();
    let mut sorted = heights.clone();
    sorted.sort_unstable();
    assert_ne!(
        heights, sorted,
        "the signals under test are not in height order, which is what makes the scan \
         load-bearing: {heights:?}"
    );

    let applied = fixture
        .applied_update_hash()
        .expect("a minted fixture carries its own sidecar");
    let signal = fixture
        .latest_signal()
        .expect("the clean scenario announces every update it minted");
    assert_eq!(
        signal.update_hash, applied,
        "the signal is chosen by which update it announces — the resolver's rule — \
         not by which block it sits in"
    );

    // On this fixture the two rules agree, which `assert_signals_consistent`
    // requires of every fixture; asserted here too so the agreement is stated
    // where the accessor is tested.
    let highest = heights.iter().copied().max().expect("signals is non-empty");
    assert_eq!(signal.block_height, highest);

    let earliest = fixture
        .signals
        .iter()
        .map(|s| s.block_time)
        .min()
        .expect("signals is non-empty");
    assert_eq!(fixture.earliest_block_time(), Some(earliest));

    // And on an empty signal set both are `None` rather than a panic.
    let empty = chain_fixture_envelope(serde_json::json!([]), serde_json::json!({}));
    assert!(empty.latest_signal().is_none());
    assert!(empty.earliest_block_time().is_none());
}

/// A capture in which a later version confirmed in an EARLIER block fails as a
/// fixture problem, naming the two blocks, rather than surfacing later as a
/// confirmations mismatch that points at the resolver.
#[test]
#[should_panic(expected = "not ordered by version and height alike")]
fn chain_fixture_rejects_signals_whose_version_and_height_order_disagree() {
    let mut fixture = read_chain_fixture("minted/clean-rotating-beacons");
    let applied = fixture
        .applied_update_hash()
        .expect("a minted fixture carries its own sidecar");
    let lowest = fixture
        .signals
        .iter()
        .map(|signal| signal.block_height)
        .min()
        .expect("signals is non-empty");

    // Move the last update's announcement below every earlier one, the way a
    // reorg or a mempool race on a public chain would.
    for signal in &mut fixture.signals {
        if signal.update_hash == applied {
            signal.block_height = lowest - 1;
        }
    }
    assert_version_and_height_agree(&fixture, "minted/clean-rotating-beacons", "<rerun>");
}

/// An intermediate update announced below an earlier one fails, even though the
/// last update still sits in the highest block: the resolver scans a beacon
/// added by the earlier update at that update's block and would never find the
/// intermediate one, so it would stop before the last update.
#[test]
#[should_panic(expected = "may never find the later one")]
fn chain_fixture_rejects_an_intermediate_update_below_an_earlier_one() {
    let mut fixture = read_chain_fixture("minted/clean-rotating-beacons");
    let mut versions = fixture.sidecar_update_versions();
    versions.sort_by_key(|(_, version)| *version);
    let [(first, _), (middle, _), ..] = &versions[..] else {
        panic!("the clean scenario announces three updates: {versions:?}");
    };
    let first_height = fixture
        .signals
        .iter()
        .find(|signal| signal.update_hash == *first)
        .map(|signal| signal.block_height)
        .expect("the first update is announced");
    for signal in &mut fixture.signals {
        if signal.update_hash == *middle {
            signal.block_height = first_height - 1;
        }
    }
    // The last update is untouched and still in the highest block, so only
    // the version-order rule can reject this.
    let applied = fixture.applied_update_hash().expect("a minted sidecar");
    let highest = fixture.signals.iter().map(|s| s.block_height).max();
    assert_eq!(
        fixture.latest_signal().map(|s| s.block_height),
        highest,
        "{applied} still sits in the highest block"
    );
    assert_version_and_height_agree(&fixture, "minted/clean-rotating-beacons", "<rerun>");
}

/// v2 adds a beacon; v3 is announced on an older beacon in the highest block
/// and again on the new beacon below v2's block. The resolver scans the new
/// beacon at v2's block, never finds the lower copy, and measures from the
/// higher one — so the lowest announcement of the last update is not the
/// applied one, and the fixture is refused rather than asserted against it.
#[test]
#[should_panic(expected = "not ordered by version and height alike")]
fn chain_fixture_rejects_a_lower_copy_of_the_last_update() {
    let mut fixture = read_chain_fixture("minted/clean-rotating-beacons");
    let applied = fixture
        .applied_update_hash()
        .expect("a minted fixture carries its own sidecar");
    let lowest = fixture
        .signals
        .iter()
        .map(|signal| signal.block_height)
        .min()
        .expect("signals is non-empty");
    fixture.signals.push(CapturedSignal {
        address: "bcrt1qaddedbeacon".to_string(),
        txid: "d3".repeat(32),
        block_height: lowest - 1,
        block_time: 0,
        update_hash: applied,
    });
    assert_version_and_height_agree(&fixture, "minted/clean-rotating-beacons", "<rerun>");
}

/// An absent fixture stops the suite and the message says how to make it exist.
#[test]
#[should_panic(expected = "no captured chain fixture")]
fn chain_fixture_read_panics_on_an_unknown_vector_id() {
    let _ = read_chain_fixture("regtest/k1/nosuchvector");
}

/// A `signals` entry naming an address the capture never recorded cannot be
/// re-derived, so it fails on read.
#[test]
#[should_panic(expected = "the capture holds no response for")]
fn chain_fixture_signals_consistent_rejects_an_unknown_address() {
    let hash = "7a".repeat(32);
    let fixture = chain_fixture_envelope(
        serde_json::json!([{
            "address": "bcrt1qnever",
            "txid": "a1".repeat(32),
            "block_height": 660,
            "block_time": 1_774_015_945i64,
            "update_hash": hash,
        }]),
        serde_json::json!({ CAPTURED_ADDRESS: [] }),
    );
    assert_signals_consistent(&fixture, "regtest/k1/synthetic");
}

/// A `signals` entry naming a txid that is not under its own address is a
/// desynchronized fixture, not a resolvable one.
#[test]
#[should_panic(expected = "is not among the")]
fn chain_fixture_signals_consistent_rejects_an_absent_txid() {
    let hash = "7a".repeat(32);
    let fixture = chain_fixture_envelope(
        serde_json::json!([{
            "address": CAPTURED_ADDRESS,
            "txid": "b2".repeat(32),
            "block_height": 660,
            "block_time": 1_774_015_945i64,
            "update_hash": hash.clone(),
        }]),
        serde_json::json!({
            CAPTURED_ADDRESS: [
                chain_signal_tx_json(CAPTURED_ADDRESS, &hash, &"a1".repeat(32), 660, 1_774_015_945),
            ],
        }),
    );
    assert_signals_consistent(&fixture, "regtest/k1/synthetic");
}

/// A captured signal whose transaction is listed under its address but spends
/// from another one (the address only received a payment or change) is not a
/// Beacon Signal of that address: the resolver skips it, so the recorded
/// signal is one it never reads.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
#[should_panic(expected = "does not spend from")]
fn chain_fixture_signals_consistent_rejects_a_signal_that_does_not_spend_from_its_address() {
    let hash = "7a".repeat(32);
    let txid = "a1".repeat(32);
    let fixture = chain_fixture_envelope(
        serde_json::json!([{
            "address": CAPTURED_ADDRESS,
            "txid": txid,
            "block_height": 660,
            "block_time": 1_774_015_945i64,
            "update_hash": hash.clone(),
        }]),
        serde_json::json!({
            CAPTURED_ADDRESS: [chain_signal_tx_json(
                SECOND_CAPTURED_ADDRESS,
                &hash,
                &txid,
                660,
                1_774_015_945,
            )],
        }),
    );
    assert_signals_consistent(&fixture, "regtest/k1/synthetic");
}

/// A `signals` height that disagrees with the transaction's own confirmation
/// height would make a confirmations assertion compare against a stale copy.
#[test]
#[should_panic(expected = "block_height")]
fn chain_fixture_signals_consistent_rejects_a_block_height_mismatch() {
    let hash = "7a".repeat(32);
    let txid = "a1".repeat(32);
    let fixture = chain_fixture_envelope(
        serde_json::json!([{
            "address": CAPTURED_ADDRESS,
            "txid": txid,
            "block_height": 661,
            "block_time": 1_774_015_945i64,
            "update_hash": hash.clone(),
        }]),
        serde_json::json!({
            CAPTURED_ADDRESS: [chain_signal_tx_json(
                CAPTURED_ADDRESS,
                &hash,
                &txid,
                660,
                1_774_015_945,
            )],
        }),
    );
    assert_signals_consistent(&fixture, "regtest/k1/synthetic");
}

/// The recorded `update_hash` must be exactly the LAST output's `6a20` push —
/// the same rule the resolver reads a signal by.
#[test]
#[should_panic(expected = "update_hash")]
fn chain_fixture_signals_consistent_rejects_a_wrong_update_hash() {
    let hash = "7a".repeat(32);
    let txid = "a1".repeat(32);
    let fixture = chain_fixture_envelope(
        serde_json::json!([{
            "address": CAPTURED_ADDRESS,
            "txid": txid,
            "block_height": 660,
            "block_time": 1_774_015_945i64,
            "update_hash": "cc".repeat(32),
        }]),
        serde_json::json!({
            CAPTURED_ADDRESS: [chain_signal_tx_json(
                CAPTURED_ADDRESS,
                &hash,
                &txid,
                660,
                1_774_015_945,
            )],
        }),
    );
    assert_signals_consistent(&fixture, "regtest/k1/synthetic");
}

/// The consistency check passes on a well-formed synthetic envelope, so the
/// three rejection tests above are pinning the perturbation and not a check
/// that rejects everything.
#[test]
fn chain_fixture_signals_consistent_accepts_a_matching_envelope() {
    let hash = "7a".repeat(32);
    let txid = "a1".repeat(32);
    let fixture = chain_fixture_envelope(
        serde_json::json!([{
            "address": CAPTURED_ADDRESS,
            "txid": txid,
            "block_height": 660,
            "block_time": 1_774_015_945i64,
            "update_hash": hash.clone(),
        }]),
        serde_json::json!({
            CAPTURED_ADDRESS: [chain_signal_tx_json(
                CAPTURED_ADDRESS,
                &hash,
                &txid,
                660,
                1_774_015_945,
            )],
            EMPTY_ADDRESS: [],
        }),
    );
    assert_signals_consistent(&fixture, "regtest/k1/synthetic");
    assert_eq!(fixture.latest_signal().map(|s| s.block_height), Some(660));
}

/// Every committed chain fixture re-derives its own `signals` from its own
/// `addresses`. A hand edit or a partial re-capture fails here rather than in
/// whichever assertion happened to read the stale field.
#[test]
fn chain_fixture_every_committed_capture_is_self_consistent() {
    for id in ALL_CHAIN_FIXTURES {
        // `read_chain_fixture` runs `assert_signals_consistent` itself; a
        // fixture that no longer re-derives fails here, named.
        let fixture = read_chain_fixture(id);
        assert_ne!(fixture.tip_height, 0, "{id}: every capture pins a real tip");
    }
}

/// Every synthetic chain snapshot is its source capture, field for field, on
/// everything the chain says: the tip, the address histories, the block bodies,
/// the derived signals and the DID. Only the envelope differs — the vector name,
/// and no sidecar or expected result, because the set's own files carry those.
/// A copy that drifted from its source, or a hand-edited transaction, fails here
/// by name, so no chain data in a synthetic corpus can be invented.
#[test]
fn synthetic_chain_copies_equal_their_minted_source() {
    assert!(
        !SYNTHETIC_CHAIN_FIXTURES.is_empty(),
        "the synthetic chain list must name at least the options corpus"
    );
    let raw = |path: &Path| -> serde_json::Value {
        serde_json::from_str(
            &std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("{} must be readable: {e}", path.display())),
        )
        .unwrap_or_else(|e| panic!("{} must be JSON: {e}", path.display()))
    };
    for (corpus, id, source) in SYNTHETIC_CHAIN_FIXTURES {
        assert!(
            ALL_CHAIN_FIXTURES.contains(source),
            "{corpus}/{id}: its source {source} is not a committed capture"
        );
        let chain_root = Corpus::synthetic(corpus).chain;
        // Parsed through the replay's own reader, so the copy also passes the
        // on-read signal checks.
        let copy = read_chain_fixture_in(&chain_root, id);
        assert!(
            copy.sidecar.is_none() && copy.expected.is_none(),
            "{corpus}/{id}: a synthetic chain copy carries no sidecar or expected result; the \
             set's own files carry those"
        );

        let copy_raw = raw(&chain_root.join(format!("{id}.json")));
        let source_raw = raw(&chain_fixture_path(source));
        for field in [
            "tip_height",
            "addresses",
            "blocks",
            "signals",
            "did",
            "network",
        ] {
            assert_eq!(
                copy_raw[field], source_raw[field],
                "{corpus}/{id}: `{field}` must equal the source capture {source}"
            );
        }
        assert_eq!(
            copy_raw["vector"], *id,
            "{corpus}/{id}: the copy is named for its set"
        );
    }
}

/// A chain copy at an earlier tip equals its source on every chain field but
/// `tip_height`, holds no transaction above that tip, and its set's
/// `signals.json` records that tip.
#[test]
fn synthetic_chain_copies_at_an_earlier_tip_equal_their_source_below_it() {
    let raw = |path: &Path| -> serde_json::Value {
        serde_json::from_str(
            &std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("{} must be readable: {e}", path.display())),
        )
        .unwrap_or_else(|e| panic!("{} must be JSON: {e}", path.display()))
    };
    for (corpus, id, source, tip) in SYNTHETIC_CHAIN_FIXTURES_AT_EARLIER_TIP {
        assert!(
            ALL_CHAIN_FIXTURES.contains(source),
            "{corpus}/{id}: its source {source} is not a committed capture"
        );
        let synthetic = Corpus::synthetic(corpus);
        let copy = read_chain_fixture_in(&synthetic.chain, id);
        assert!(copy.sidecar.is_none() && copy.expected.is_none());
        assert_eq!(copy.tip_height, *tip, "{corpus}/{id}: the copy's tip");

        let source_fixture = read_chain_fixture(source);
        assert!(
            *tip < source_fixture.tip_height,
            "{corpus}/{id}: {tip} is not earlier than the source's {}",
            source_fixture.tip_height
        );
        for tx in source_fixture.addresses.values().flatten() {
            let Status::Confirmed { block_height, .. } = &tx.status else {
                panic!(
                    "{corpus}/{id}: source transaction {} is unconfirmed",
                    tx.txid
                );
            };
            assert!(
                block_height <= tip,
                "{corpus}/{id}: source transaction {} confirmed at {block_height}, above the \
                 copy's tip {tip}, so a capture at that tip would not hold it as recorded",
                tx.txid
            );
        }

        let copy_raw = raw(&synthetic.chain.join(format!("{id}.json")));
        let source_raw = raw(&chain_fixture_path(source));
        for field in ["addresses", "blocks", "signals", "did", "network"] {
            assert_eq!(
                copy_raw[field], source_raw[field],
                "{corpus}/{id}: `{field}` must equal the source capture {source}"
            );
        }
        assert_eq!(copy_raw["vector"], *id);

        let vectors = discover_in(&synthetic);
        let vector = vectors
            .iter()
            .find(|v| v.id == *id)
            .unwrap_or_else(|| panic!("{corpus}: the set {id} is discovered"));
        let signals = vector.signals.as_ref().expect("the set ships signals.json");
        assert_eq!(
            signals.recorded_tip, *tip,
            "{corpus}/{id}: signals.json records the copy's tip"
        );
    }
}

/// The options corpus's `signals.json` records the tip its expected outputs
/// were computed against, and that tip is the tip its chain copy was read at.
/// If they differed, every recorded `confirmations` would be measured against
/// a chain the replay does not serve.
#[test]
fn synthetic_signals_record_the_capture_tip() {
    let corpus = Corpus::synthetic("options");
    let vectors = discover_in(&corpus);
    assert_eq!(vectors.len(), 1, "the options corpus holds one set");
    for vector in &vectors {
        let signals = vector
            .signals
            .as_ref()
            .unwrap_or_else(|| panic!("{}: the options set carries signals.json", vector.id));
        let fixture = read_chain_fixture_in(&corpus.chain, &vector.id);
        assert_eq!(
            signals.recorded_tip, fixture.tip_height,
            "{}: signals.json recordedTip must equal the chain copy's tip_height",
            vector.id
        );
    }
}

/// `signal_block_hashes` reads each signal's confirming block off its address
/// body, and `earliest_signal_mediantime` is the minimum over the `/block`
/// bodies for those hashes — or names the first hash the fixture lacks.
#[test]
fn chain_fixture_signal_blocks_and_earliest_mediantime() {
    let hash_a = "aa".repeat(32);
    let hash_b = "bb".repeat(32);
    let mut tx1 = chain_signal_tx_json(
        CAPTURED_ADDRESS,
        &"11".repeat(32),
        &"01".repeat(32),
        100,
        1_700_000_000,
    );
    tx1["status"]["block_hash"] = serde_json::json!(hash_a);
    let mut tx2 = chain_signal_tx_json(
        CAPTURED_ADDRESS,
        &"22".repeat(32),
        &"02".repeat(32),
        101,
        1_700_000_100,
    );
    tx2["status"]["block_hash"] = serde_json::json!(hash_b);
    let signals = serde_json::json!([
        { "address": CAPTURED_ADDRESS, "txid": "01".repeat(32), "block_height": 100,
          "block_time": 1_700_000_000, "update_hash": "11".repeat(32) },
        { "address": CAPTURED_ADDRESS, "txid": "02".repeat(32), "block_height": 101,
          "block_time": 1_700_000_100, "update_hash": "22".repeat(32) },
    ]);
    let addresses = serde_json::json!({ CAPTURED_ADDRESS: [tx1, tx2] });

    let mut fixture = chain_fixture_envelope(signals, addresses);
    assert_eq!(
        fixture.signal_block_hashes(),
        BTreeSet::from([hash_a.clone(), hash_b.clone()])
    );
    assert_eq!(
        fixture.earliest_signal_mediantime(),
        Err(hash_a.clone()),
        "with no block bodies the first missing hash is named"
    );

    fixture.blocks.insert(
        hash_a.clone(),
        serde_json::json!({ "id": hash_a, "mediantime": 1_699_999_000 }),
    );
    assert_eq!(
        fixture.earliest_signal_mediantime(),
        Err(hash_b.clone()),
        "one block is not enough: the other is named"
    );
    fixture.blocks.insert(
        hash_b.clone(),
        serde_json::json!({ "id": hash_b, "mediantime": 1_699_998_000 }),
    );
    assert_eq!(
        fixture.earliest_signal_mediantime(),
        Ok(1_699_998_000),
        "the earliest mediantime, which is not the earliest header time's block"
    );

    let empty = chain_fixture_envelope(serde_json::json!([]), serde_json::json!({}));
    assert!(empty.signal_block_hashes().is_empty());
    assert!(empty.earliest_signal_mediantime().is_err());
}

// --- signals.json -------------------------------------------------------------

/// One well-formed `signals.json` entry. `update` and `cohort` are the members
/// the rules key on; each test perturbs the rest by hand.
fn signal_entry(
    update: Option<u64>,
    block_height: u32,
    cohort: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "beaconId": "did:btcr2:k1qsynthetic#initialP2WPKH",
        "address": "bcrt1qsyntheticbeacon",
        "txid": "a1".repeat(32),
        "blockHeight": block_height,
        "blockHash": "b2".repeat(32),
        "blockTime": 1_789_000_000i64,
        "mediantime": 1_788_999_900i64,
        "signalBytes": "c3".repeat(32),
        "recordedTip": 601,
    });
    if let Some(update) = update {
        entry["update"] = serde_json::json!(update);
    }
    if let Some(cohort) = cohort {
        entry["cohort"] = cohort;
    }
    entry
}

/// A two-member cohort object.
fn cohort_json() -> serde_json::Value {
    serde_json::json!({ "id": "cas-09", "members": ["09a-first", "09b-second"] })
}

/// `parse_signals` over `entries`, with the context the tests look for.
fn signals_from(entries: serde_json::Value, layout: &UpdateLayout) -> Result<Signals, String> {
    parse_signals(
        &entries.to_string(),
        "regtest/k1/synthetic/signals.json",
        layout,
    )
}

/// Two numbered update steps.
fn two_steps() -> UpdateLayout {
    UpdateLayout::Numbered(vec!["01".into(), "02".into()])
}

/// A single well-formed entry parses, every member lands in its field, and the
/// file's tip is the entry's `recordedTip`.
#[test]
fn signals_parse_a_single_entry() {
    let signals = signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None)]),
        &two_steps(),
    )
    .expect("a well-formed entry parses");
    assert_eq!(signals.recorded_tip, 601);
    assert_eq!(signals.entries.len(), 1);
    let entry = &signals.entries[0];
    assert_eq!(entry.update, Some(1));
    assert!(!entry.duplicate);
    assert_eq!(entry.beacon_id, "did:btcr2:k1qsynthetic#initialP2WPKH");
    assert_eq!(entry.address, "bcrt1qsyntheticbeacon");
    assert_eq!(entry.txid, "a1".repeat(32));
    assert_eq!(entry.block_height, 300);
    assert_eq!(entry.block_hash, "b2".repeat(32));
    assert_eq!(entry.block_time, 1_789_000_000);
    assert_eq!(entry.mediantime, 1_788_999_900);
    assert_eq!(entry.signal_bytes, "c3".repeat(32));
    assert_eq!(entry.recorded_tip, 601);
    assert_eq!(entry.cohort, None);
}

/// The file is a bare array; the wrapper object an earlier proposal used is
/// rejected by name.
#[test]
fn signals_reject_an_object() {
    let err = signals_from(serde_json::json!({ "entries": [] }), &two_steps())
        .expect_err("an object is not the file's shape");
    assert!(
        err.contains("bare array") && err.contains("regtest/k1/synthetic/signals.json"),
        "{err}"
    );
}

/// An empty array has no entry to carry `recordedTip`.
#[test]
fn signals_reject_an_empty_array() {
    let err = signals_from(serde_json::json!([]), &two_steps())
        .expect_err("an empty file records nothing");
    assert!(err.contains("recordedTip"), "{err}");
}

/// Every entry of one file is recorded against one tip.
#[test]
fn signals_reject_disagreeing_recorded_tips() {
    let mut second = signal_entry(Some(2), 326, None);
    second["recordedTip"] = serde_json::json!(602);
    let err = signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None), second]),
        &two_steps(),
    )
    .expect_err("two tips in one file must be rejected");
    assert!(err.contains("601") && err.contains("602"), "{err}");
}

/// An entry confirmed above the tip the set was recorded against is refused,
/// naming both heights; one at the tip is accepted.
#[test]
fn signals_reject_an_entry_above_the_recorded_tip() {
    let err = signals_from(
        serde_json::json!([signal_entry(Some(1), 602, None)]),
        &two_steps(),
    )
    .expect_err("an entry above recordedTip must be rejected");
    assert!(err.contains("602") && err.contains("601"), "{err}");
    signals_from(
        serde_json::json!([signal_entry(Some(1), 601, None)]),
        &two_steps(),
    )
    .expect("an entry at recordedTip is accepted");
}

/// A record built past the parser with an entry above its tip fails the
/// derivation rather than counting 1.
#[test]
fn derived_confirmations_refuse_an_entry_above_the_recorded_tip() {
    let signals = Signals {
        recorded_tip: 320,
        entries: vec![parsed_entry(1, false, &"a1".repeat(32), 325)],
    };
    let err = derived_confirmations(Some(&signals), 2).expect_err("325 is above the tip 320");
    assert!(err.contains("325") && err.contains("320"), "{err}");
}

/// `recordedTip` is required on every entry.
#[test]
fn signals_reject_an_entry_without_recorded_tip() {
    let mut entry = signal_entry(Some(1), 300, None);
    entry
        .as_object_mut()
        .expect("an entry is an object")
        .remove("recordedTip");
    let err = signals_from(serde_json::json!([entry]), &two_steps())
        .expect_err("an entry without recordedTip must be rejected");
    assert!(err.contains("recordedTip"), "{err}");
}

/// An `update` number the set ships no step for is named as the missing step.
#[test]
fn signals_reject_an_update_with_no_matching_step() {
    let err = signals_from(
        serde_json::json!([signal_entry(Some(3), 300, None)]),
        &two_steps(),
    )
    .expect_err("update 3 names no step of a two-step set");
    assert!(err.contains("update/03"), "{err}");
}

/// A flat `update/` is update 1.
#[test]
fn signals_accept_update_one_under_a_flat_layout() {
    signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None)]),
        &UpdateLayout::Flat,
    )
    .expect("update 1 is the flat step");
}

/// A flat `update/` has no second step.
#[test]
fn signals_reject_update_two_under_a_flat_layout() {
    let err = signals_from(
        serde_json::json!([signal_entry(Some(2), 300, None)]),
        &UpdateLayout::Flat,
    )
    .expect_err("a flat layout has only update 1");
    assert!(err.contains("update/02"), "{err}");
}

/// The cohort-only shape: a set with no `update/` whose entry names its cohort
/// and no update.
#[test]
fn signals_accept_a_cohort_entry_without_update() {
    let signals = signals_from(
        serde_json::json!([signal_entry(None, 300, Some(cohort_json()))]),
        &UpdateLayout::None,
    )
    .expect("a cohort member with no update of its own parses");
    let cohort = signals.entries[0]
        .cohort
        .as_ref()
        .expect("the cohort is carried");
    assert_eq!(cohort.id, "cas-09");
    assert_eq!(cohort.members, vec!["09a-first", "09b-second"]);
}

/// An entry that announces no update must say which cohort it belongs to.
#[test]
fn signals_reject_an_entry_with_neither_update_nor_cohort() {
    let err = signals_from(
        serde_json::json!([signal_entry(None, 300, None)]),
        &UpdateLayout::None,
    )
    .expect_err("an entry with neither update nor cohort must be rejected");
    assert!(err.contains("update") && err.contains("cohort"), "{err}");
}

/// A set with no `update/` directory has no step for any `update` to name.
#[test]
fn signals_reject_an_update_under_no_update_directory() {
    let err = signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None)]),
        &UpdateLayout::None,
    )
    .expect_err("update 1 names no step of an update-less set");
    assert!(err.contains("update/01"), "{err}");
}

/// Only a repeated announcement of an update can be a duplicate.
#[test]
fn signals_reject_duplicate_without_update() {
    let mut entry = signal_entry(None, 300, Some(cohort_json()));
    entry["duplicate"] = serde_json::json!(true);
    let err = signals_from(serde_json::json!([entry]), &UpdateLayout::None)
        .expect_err("duplicate without update must be rejected");
    assert!(err.contains("duplicate"), "{err}");
}

/// Entries without `update` are never duplicates of one another, even when they
/// push the same bytes.
#[test]
fn signals_never_pair_entries_without_update() {
    let mut second = signal_entry(None, 300, Some(cohort_json()));
    second["txid"] = serde_json::json!("a9".repeat(32));
    let signals = signals_from(
        serde_json::json!([signal_entry(None, 300, Some(cohort_json())), second]),
        &UpdateLayout::None,
    )
    .expect("two update-less cohort entries are independent");
    assert_eq!(signals.entries.len(), 2);
}

/// `txid`, `blockHash` and `signalBytes` are 64 lowercase hex, each named when
/// it is not.
#[test]
fn signals_reject_malformed_hex() {
    for (member, bad) in [
        ("signalBytes", "c3".repeat(31)),
        ("signalBytes", "C3".repeat(32)),
        ("txid", "zz".repeat(32)),
        ("blockHash", "b2".repeat(33)),
    ] {
        let mut entry = signal_entry(Some(1), 300, None);
        entry[member] = serde_json::json!(bad);
        let err = signals_from(serde_json::json!([entry]), &two_steps())
            .expect_err("malformed hex must be rejected");
        assert!(err.contains(member), "{member}: {err}");
    }
}

/// A later announcement of the same update, flagged, with the same bytes, in a
/// higher block, is accepted.
#[test]
fn signals_accept_a_flagged_duplicate() {
    let mut repeat = signal_entry(Some(1), 326, None);
    repeat["duplicate"] = serde_json::json!(true);
    repeat["txid"] = serde_json::json!("a9".repeat(32));
    let signals = signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None), repeat]),
        &two_steps(),
    )
    .expect("a flagged later duplicate parses");
    assert!(signals.entries[1].duplicate);
}

/// The same repeat without the flag is rejected.
/// Two entries recording one transaction are malformed, named by both
/// indices, whatever else they carry — a repeated announcement is a later
/// transaction, so even a flagged duplicate needs its own txid.
#[test]
fn signals_reject_a_repeated_txid() {
    let mut repeat = signal_entry(Some(1), 326, None);
    repeat["duplicate"] = serde_json::json!(true);
    let err = signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None), repeat]),
        &two_steps(),
    )
    .expect_err("two entries cannot record one transaction");
    assert!(
        err.contains("entries 0 and 1") && err.contains(&"a1".repeat(32)),
        "the message names both entries and the transaction: {err}"
    );

    let err = signals_from(
        serde_json::json!([
            signal_entry(None, 300, Some(cohort_json())),
            signal_entry(None, 300, Some(cohort_json())),
        ]),
        &UpdateLayout::None,
    )
    .expect_err("cohort entries cannot share a transaction either");
    assert!(err.contains("entries 0 and 1"), "{err}");
}

#[test]
fn signals_reject_an_unflagged_repeat() {
    let mut repeat = signal_entry(Some(1), 326, None);
    repeat["txid"] = serde_json::json!("a9".repeat(32));
    let err = signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None), repeat]),
        &two_steps(),
    )
    .expect_err("a repeated update needs duplicate: true");
    assert!(err.contains("duplicate"), "{err}");
}

/// `duplicate: true` on the only announcement of an update is rejected.
#[test]
fn signals_reject_duplicate_on_a_first_occurrence() {
    let mut entry = signal_entry(Some(1), 300, None);
    entry["duplicate"] = serde_json::json!(true);
    let err = signals_from(serde_json::json!([entry]), &two_steps())
        .expect_err("a first announcement cannot be a duplicate");
    assert!(
        err.contains("duplicate") && err.contains("first announcement"),
        "{err}"
    );
}

/// A duplicate pushes the same signal bytes as the first announcement.
#[test]
fn signals_reject_a_duplicate_with_different_signal_bytes() {
    let mut repeat = signal_entry(Some(1), 326, None);
    repeat["duplicate"] = serde_json::json!(true);
    repeat["txid"] = serde_json::json!("a9".repeat(32));
    repeat["signalBytes"] = serde_json::json!("d4".repeat(32));
    let err = signals_from(
        serde_json::json!([signal_entry(Some(1), 300, None), repeat]),
        &two_steps(),
    )
    .expect_err("a duplicate with other bytes must be rejected");
    assert!(err.contains("signalBytes"), "{err}");
}

/// A duplicate sits strictly above the first announcement.
#[test]
fn signals_reject_a_duplicate_not_above_the_first() {
    for height in [300, 299] {
        let mut repeat = signal_entry(Some(1), height, None);
        repeat["duplicate"] = serde_json::json!(true);
        repeat["txid"] = serde_json::json!("a9".repeat(32));
        let err = signals_from(
            serde_json::json!([signal_entry(Some(1), 300, None), repeat]),
            &two_steps(),
        )
        .expect_err("a duplicate not above the first must be rejected");
        assert!(err.contains("blockHeight"), "{height}: {err}");
    }
}

/// Upstream extends entries additively; an unknown member is ignored.
#[test]
fn signals_tolerate_unknown_members() {
    let mut entry = signal_entry(Some(1), 300, None);
    entry["futureField"] = serde_json::json!({ "anything": true });
    signals_from(serde_json::json!([entry]), &two_steps())
        .expect("an unknown member is not an error");
}

// --- cohorts -----------------------------------------------------------------

/// A set on `network` named `scenario` whose one signal belongs to `cohort` in
/// `txid`.
fn cohort_member(id: &str, scenario: &str, cohort: &serde_json::Value, txid: &str) -> Vector {
    let mut v = synthetic_vector(id, "x1");
    v.scenario_id = Some(scenario.to_string());
    let mut entry = signal_entry(None, 500, Some(cohort.clone()));
    entry["txid"] = serde_json::json!(txid);
    v.signals = Some(
        signals_from(serde_json::json!([entry]), &UpdateLayout::None)
            .expect("the cohort member's entry parses"),
    );
    v
}

/// The two members of `cohort_json()` on mutinynet, sharing one transaction.
fn cohort_pair() -> Vec<Vector> {
    let txid = "e5".repeat(32);
    vec![
        cohort_member("mutinynet/x1/qfirst00", "09a-first", &cohort_json(), &txid),
        cohort_member("mutinynet/x1/qsecond0", "09b-second", &cohort_json(), &txid),
    ]
}

/// Both members found, each recording the cohort in the shared transaction.
#[test]
fn cohorts_accept_a_matching_pair() {
    check_cohorts(&cohort_pair()).expect("a consistent pair passes");
}

/// A member scenario id no set carries is named.
#[test]
fn cohorts_reject_an_unmatched_member() {
    let pair = cohort_pair();
    let err = check_cohorts(&pair[..1]).expect_err("a missing partner must be rejected");
    assert!(err.contains("09b-second"), "{err}");
}

/// A member scenario id two sets carry is ambiguous.
#[test]
fn cohorts_reject_a_member_matching_two_sets() {
    let mut vectors = cohort_pair();
    let mut twin = vectors[1].clone();
    twin.id = "mutinynet/x1/qtwin000".to_string();
    vectors.push(twin);
    let err = check_cohorts(&vectors).expect_err("an ambiguous member must be rejected");
    assert!(
        err.contains("09b-second") && err.contains("matches 2"),
        "{err}"
    );
}

/// A set on another network is not a sibling, even with the right scenario id.
#[test]
fn cohorts_ignore_a_sibling_on_another_network() {
    let mut vectors = cohort_pair();
    vectors[1].id = "regtest/x1/qsecond0".to_string();
    vectors[1].network_dir = "regtest".to_string();
    let err = check_cohorts(&vectors).expect_err("a cross-network partner does not count");
    assert!(err.contains("09b-second"), "{err}");
}

/// The partner's own `signals.json` must record the cohort: here it has no
/// signals at all.
#[test]
fn cohorts_reject_a_member_without_the_cohort_entry() {
    let mut vectors = cohort_pair();
    vectors[1].signals = None;
    let err = check_cohorts(&vectors).expect_err("the partner must record the cohort");
    assert!(
        err.contains("09b-second") && err.contains("cas-09"),
        "{err}"
    );
}

/// The partner records the cohort, but in another transaction.
#[test]
fn cohorts_reject_a_member_recording_another_txid() {
    let mut vectors = cohort_pair();
    vectors[1] = cohort_member(
        "mutinynet/x1/qsecond0",
        "09b-second",
        &cohort_json(),
        &"f6".repeat(32),
    );
    let err = check_cohorts(&vectors).expect_err("the partner must share the transaction");
    assert!(err.contains(&"e5".repeat(32)), "{err}");
}

// --- resolve comparison rules ---------------------------------------------------

#[test]
fn confirmations_at_least_accepts_equal_and_above() {
    assert_eq!(confirmations_at_least(7, Some(7)), Ok(()));
    assert_eq!(confirmations_at_least(8, Some(7)), Ok(()));
}

#[test]
fn confirmations_at_least_rejects_below_naming_both_values() {
    let err = confirmations_at_least(6, Some(7)).expect_err("6 is below the recorded 7");
    assert!(
        err.contains("confirmations") && err.contains('6') && err.contains('7'),
        "the message names both values: {err}"
    );
}

#[test]
fn confirmations_at_least_asserts_nothing_without_a_recorded_value() {
    assert_eq!(confirmations_at_least(0, None), Ok(()));
    assert_eq!(confirmations_at_least(3, None), Ok(()));
}

/// A version's count starts at the block announcing the update that produced
/// it, the earliest announcement when the update was announced again.
#[test]
fn derived_confirmations_count_from_the_earliest_announcement_of_the_version() {
    let signals = Signals {
        recorded_tip: 320,
        entries: vec![
            parsed_entry(1, false, &"a1".repeat(32), 300),
            parsed_entry(2, false, &"a2".repeat(32), 305),
            parsed_entry(1, true, &"a3".repeat(32), 310),
        ],
    };
    assert_eq!(derived_confirmations(Some(&signals), 2), Ok(Some(21)));
    assert_eq!(derived_confirmations(Some(&signals), 3), Ok(Some(16)));
}

/// Genesis counts 0 with or without a record; past genesis a set without
/// `signals.json` derives nothing, and a version with no announcing entry
/// fails, naming the version and the update.
#[test]
fn derived_confirmations_are_zero_at_genesis_and_refused_without_an_entry() {
    let signals = Signals {
        recorded_tip: 320,
        entries: vec![parsed_entry(1, false, &"a1".repeat(32), 300)],
    };
    assert_eq!(derived_confirmations(Some(&signals), 1), Ok(Some(0)));
    assert_eq!(derived_confirmations(None, 1), Ok(Some(0)));
    assert_eq!(derived_confirmations(None, 2), Ok(None));
    let err = derived_confirmations(Some(&signals), 3).expect_err("no entry announces update 2");
    assert!(
        err.contains("version 3") && err.contains("update 2"),
        "got: {err}"
    );
}

/// A genesis resolve that reports a nonzero count fails, though every set
/// states `0` there and the lower bound alone would accept it; `0` passes.
#[test]
fn replayed_confirmations_refuse_a_nonzero_count_at_genesis() {
    let signals = Signals {
        recorded_tip: 320,
        entries: vec![parsed_entry(1, false, &"a1".repeat(32), 300)],
    };
    for record in [Some(&signals), None] {
        assert_eq!(replayed_confirmations(0, Some(0), record, 1), Ok(()));
        let err = replayed_confirmations(21, Some(0), record, 1)
            .expect_err("a genesis resolve applied no update, so it counts 0");
        assert!(
            err.contains("21") && err.contains("applies no update"),
            "got: {err}"
        );
    }
}

/// Past genesis the count must equal the derived one in both directions, and
/// may not fall below the stated one; a set without `signals.json` is held to
/// the stated lower bound only.
#[test]
fn replayed_confirmations_past_genesis_require_the_derived_count() {
    let signals = Signals {
        recorded_tip: 320,
        entries: vec![parsed_entry(1, false, &"a1".repeat(32), 300)],
    };
    assert_eq!(
        replayed_confirmations(21, Some(20), Some(&signals), 2),
        Ok(())
    );
    let above = replayed_confirmations(25, Some(20), Some(&signals), 2)
        .expect_err("25 is not the derived 21");
    assert!(above.contains("recordedTip 320"), "got: {above}");
    assert!(replayed_confirmations(19, Some(20), Some(&signals), 2).is_err());
    assert_eq!(replayed_confirmations(25, Some(20), None, 2), Ok(()));
    assert!(replayed_confirmations(19, Some(20), None, 2).is_err());
}

/// A set that states more than its record gives is refused as a set defect,
/// before the lower bound, whatever the resolver reported: even a report below
/// the stated count names the set, not the resolver.
#[test]
fn replayed_confirmations_refuse_a_stated_count_above_the_derived_one() {
    let signals = Signals {
        recorded_tip: 320,
        entries: vec![parsed_entry(1, false, &"a1".repeat(32), 300)],
    };
    for resolved in [21, 20, 0] {
        let err = replayed_confirmations(resolved, Some(22), Some(&signals), 2)
            .expect_err("the set states 22 but its record gives 21");
        assert!(
            err.contains("states 22")
                && err.contains("gives 21")
                && err.contains("inconsistent with its own record")
                && !err.contains("below the recorded"),
            "got: {err}"
        );
    }
}

/// A set that states a nonzero count at its genesis version is refused as a
/// set defect, with or without a record, whatever the resolver reported.
#[test]
fn replayed_confirmations_refuse_a_nonzero_stated_count_at_genesis() {
    let signals = Signals {
        recorded_tip: 320,
        entries: vec![parsed_entry(1, false, &"a1".repeat(32), 300)],
    };
    for record in [Some(&signals), None] {
        for resolved in [0, 2] {
            let err = replayed_confirmations(resolved, Some(3), record, 1)
                .expect_err("a genesis set may not state more than 0");
            assert!(
                err.contains("states 3")
                    && err.contains("applies no update counts 0")
                    && err.contains("inconsistent with its own record")
                    && !err.contains("below the recorded"),
                "got: {err}"
            );
        }
    }
}

#[test]
fn exact_confirmations_reject_above_and_below() {
    assert_eq!(confirmations_exact(6, Some(6)), Ok(()));
    let above = confirmations_exact(6, Some(5)).expect_err("6 is not 5");
    assert!(
        above.contains("confirmations") && above.contains('6') && above.contains('5'),
        "{above}"
    );
    assert!(confirmations_exact(4, Some(5)).is_err());
    assert!(confirmations_exact(0, None).is_err());
}

/// A positive outcome with the given numeric and recorded `versionId`.
fn positive(version_id: u64, version_id_string: &str) -> Outcome {
    Outcome::Positive {
        version_id,
        version_id_string: version_id_string.to_string(),
        deactivated: false,
        confirmations: None,
    }
}

#[test]
fn version_id_matches_compares_the_string_encoding() {
    assert_eq!(version_id_matches(3, &positive(3, "3")), Ok(()));
    assert!(version_id_matches(3, &positive(2, "2")).is_err());
}

#[test]
fn version_id_matches_does_not_coerce_a_string() {
    // `version_id` 3 is what a numeric read of "03" yields; the string compare
    // must still refuse it.
    let err = version_id_matches(3, &positive(3, "03")).expect_err("\"3\" is not \"03\"");
    assert!(err.contains("\"03\"") && err.contains("\"3\""), "{err}");
}

#[test]
fn version_id_matches_refuses_an_error_outcome() {
    let err = version_id_matches(
        2,
        &Outcome::Error {
            code: "NOT_FOUND".to_string(),
        },
    )
    .expect_err("an expected error never matches a resolved version");
    assert!(err.contains("NOT_FOUND"), "{err}");
}

/// A parsed `signals.json` entry for `update`, announced in `txid` at
/// `block_height`, pushing `bytes`.
fn parsed_entry(update: u64, duplicate: bool, txid: &str, block_height: u32) -> SignalEntry {
    let mut json = signal_entry(Some(update), block_height, None);
    json["txid"] = serde_json::json!(txid);
    json["duplicate"] = serde_json::json!(duplicate);
    serde_json::from_value(json).expect("the synthetic entry deserializes")
}

/// The announcement an entry claims, as the chain would serve it at the
/// address the entry names.
fn announcement_of(entry: &SignalEntry) -> ChainAnnouncement {
    ChainAnnouncement {
        announcement: Announcement::from(entry),
        addresses: BTreeSet::from([entry.address.clone()]),
    }
}

#[test]
fn signals_match_accepts_equal_sets_in_any_order() {
    let first = parsed_entry(1, false, &"a1".repeat(32), 300);
    let second = parsed_entry(2, false, &"a2".repeat(32), 310);
    let chain = vec![announcement_of(&second), announcement_of(&first)];
    assert_eq!(signals_match(&[first, second], &chain), Ok(()));
}

#[test]
fn signals_match_accepts_a_flagged_duplicate_matched_on_chain() {
    let first = parsed_entry(1, false, &"a1".repeat(32), 300);
    let again = parsed_entry(1, true, &"a9".repeat(32), 326);
    let chain = vec![announcement_of(&first), announcement_of(&again)];
    assert_eq!(signals_match(&[first, again], &chain), Ok(()));
}

#[test]
fn signals_match_rejects_a_chain_announcement_the_file_lacks() {
    let first = parsed_entry(1, false, &"a1".repeat(32), 300);
    let again = parsed_entry(1, true, &"a9".repeat(32), 326);
    let chain = vec![announcement_of(&first), announcement_of(&again)];
    let err = signals_match(&[first], &chain).expect_err("the duplicate is unrecorded");
    assert!(
        err.contains("signals.json") && err.contains(&"a9".repeat(32)) && err.contains("326"),
        "the message names the extra announcement: {err}"
    );
}

#[test]
fn signals_match_rejects_an_entry_the_chain_does_not_serve() {
    let first = parsed_entry(1, false, &"a1".repeat(32), 300);
    let second = parsed_entry(2, false, &"a2".repeat(32), 310);
    let chain = vec![announcement_of(&first)];
    let err = signals_match(&[first, second], &chain).expect_err("entry 2 is not on chain");
    assert!(
        err.contains("signals.json") && err.contains(&"a2".repeat(32)),
        "the message names the missing announcement: {err}"
    );
}

#[test]
fn signals_match_compares_the_block_hash_too() {
    let entry = parsed_entry(1, false, &"a1".repeat(32), 300);
    let mut moved = announcement_of(&entry);
    moved.announcement.block_hash = "ff".repeat(32);
    assert!(signals_match(&[entry], &[moved]).is_err());
}

#[test]
fn fixture_announcements_reads_every_address_and_only_signals() {
    let hash_a = "7a".repeat(32);
    let hash_b = "7b".repeat(32);
    let mut unconfirmed = chain_signal_tx_json(
        SECOND_CAPTURED_ADDRESS,
        &"7c".repeat(32),
        &"c3".repeat(32),
        0,
        0,
    );
    unconfirmed["status"] = serde_json::json!({ "confirmed": false });
    let mut not_a_signal = chain_signal_tx_json(
        SECOND_CAPTURED_ADDRESS,
        &hash_a,
        &"c4".repeat(32),
        661,
        1_774_015_990,
    );
    not_a_signal["vout"] = serde_json::json!([
        { "scriptpubkey": format!("6a20{hash_a}"), "value": 0 },
        { "scriptpubkey": "0014441b9e2ed446093690fb5cb19cb58932c5b1a3ea", "value": 1000 },
    ]);
    let fixture = chain_fixture_envelope(
        serde_json::json!([]),
        serde_json::json!({
            CAPTURED_ADDRESS: [chain_signal_tx_json(
                CAPTURED_ADDRESS,
                &hash_a,
                &"a1".repeat(32),
                660,
                1_774_015_945,
            )],
            SECOND_CAPTURED_ADDRESS: [
                chain_signal_tx_json(
                    SECOND_CAPTURED_ADDRESS,
                    &hash_b,
                    &"b1".repeat(32),
                    662,
                    1_774_016_000,
                ),
                unconfirmed,
                not_a_signal,
            ],
            EMPTY_ADDRESS: [],
        }),
    );
    let got = fixture_announcements(&fixture);
    assert_eq!(
        got,
        vec![
            ChainAnnouncement {
                announcement: Announcement {
                    txid: "a1".repeat(32),
                    block_height: 660,
                    block_hash: "00".repeat(32),
                    signal_bytes: hash_a,
                },
                addresses: BTreeSet::from([CAPTURED_ADDRESS.to_string()]),
            },
            ChainAnnouncement {
                announcement: Announcement {
                    txid: "b1".repeat(32),
                    block_height: 662,
                    block_hash: "00".repeat(32),
                    signal_bytes: hash_b,
                },
                addresses: BTreeSet::from([SECOND_CAPTURED_ADDRESS.to_string()]),
            },
        ],
        "one announcement per confirmed OP_RETURN-last transaction, across addresses"
    );
}

/// The capture tool's written shape for one announcing transaction that sits in
/// two captured address histories — it spends from one beacon and pays change
/// to another: the transaction body under both addresses, and one `signals`
/// record naming the address `signals.json` names. The capture tool is a
/// binary crate, so its writer cannot be called from here; this builds the same
/// envelope and reads it through the replay's own deserializer.
fn fixture_with_one_tx_at_two_addresses(extra: Option<serde_json::Value>) -> ChainFixture {
    let hash = "7d".repeat(32);
    let txid = "d1".repeat(32);
    let tx = chain_signal_tx_json(CAPTURED_ADDRESS, &hash, &txid, 660, 1_774_015_945);
    let mut change_history = vec![tx.clone()];
    change_history.extend(extra);
    chain_fixture_envelope(
        serde_json::json!([{
            "address": CAPTURED_ADDRESS,
            "txid": txid,
            "block_height": 660,
            "block_time": 1_774_015_945,
            "update_hash": hash,
        }]),
        serde_json::json!({
            CAPTURED_ADDRESS: [tx],
            SECOND_CAPTURED_ADDRESS: change_history,
        }),
    )
}

/// The `signals.json` entry recording the announcement of
/// [`fixture_with_one_tx_at_two_addresses`].
fn entry_for_one_tx_at_two_addresses() -> SignalEntry {
    let mut json = signal_entry(Some(1), 660, None);
    json["address"] = serde_json::json!(CAPTURED_ADDRESS);
    json["txid"] = serde_json::json!("d1".repeat(32));
    json["blockHash"] = serde_json::json!("00".repeat(32));
    json["signalBytes"] = serde_json::json!("7d".repeat(32));
    serde_json::from_value(json).expect("the synthetic entry deserializes")
}

/// A transaction listed by two captured histories is one announcement. An
/// address is attached for every history that lists the transaction AND that
/// the transaction spends from, so the change-output listing is not attached:
/// the resolver does not read it as a signal of that address. (One spending
/// from both addresses carries both; see
/// `fixture_announcements_attach_every_address_a_transaction_spends_from`.)
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn fixture_announcements_count_one_transaction_seen_at_two_addresses_once() {
    let fixture = fixture_with_one_tx_at_two_addresses(None);
    assert_signals_consistent(&fixture, "regtest/k1/synthetic");
    let announcements = fixture_announcements(&fixture);
    assert_eq!(
        announcements.len(),
        1,
        "one transaction is one announcement, however many histories list it: \
         {announcements:?}"
    );
    assert_eq!(
        announcements[0].addresses,
        BTreeSet::from([CAPTURED_ADDRESS.to_string()]),
        "the change-output listing at the second address is not attached"
    );
    assert_eq!(
        signals_match(&[entry_for_one_tx_at_two_addresses()], &announcements),
        Ok(()),
        "the one signals.json entry the capture gate accepted must match the replay too"
    );
}

/// A `signals.json` entry naming the address that only received change from
/// the transaction records a signal the resolver never reads there: the
/// transaction does not spend from that address.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn signals_match_rejects_an_entry_naming_the_change_address() {
    let fixture = fixture_with_one_tx_at_two_addresses(None);
    let announcements = fixture_announcements(&fixture);
    let mut entry = entry_for_one_tx_at_two_addresses();
    entry.address = SECOND_CAPTURED_ADDRESS.to_string();
    let err = signals_match(&[entry], &announcements)
        .expect_err("the change address does not announce the transaction");
    for part in [
        SECOND_CAPTURED_ADDRESS,
        CAPTURED_ADDRESS,
        "d1".repeat(32).as_str(),
    ] {
        assert!(err.contains(part), "the message must carry {part}: {err}");
    }
}

/// One transaction that spends from two captured addresses, listed in both
/// histories, is one announcement carrying both addresses: it is a Beacon
/// Signal of each.
///
/// Spec: did-btcr2/src/operations/resolve.md:141.
#[test]
fn fixture_announcements_attach_every_address_a_transaction_spends_from() {
    let hash = "7f".repeat(32);
    let txid = "d3".repeat(32);
    let mut tx = chain_signal_tx_json(CAPTURED_ADDRESS, &hash, &txid, 660, 1_774_015_945);
    let mut second = chain_beacon_vin(SECOND_CAPTURED_ADDRESS);
    second["vout"] = serde_json::json!(1);
    tx["vin"]
        .as_array_mut()
        .expect("chain_signal_tx_json emits a vin array")
        .push(second);
    let fixture = chain_fixture_envelope(
        serde_json::json!([]),
        serde_json::json!({
            CAPTURED_ADDRESS: [tx.clone()],
            SECOND_CAPTURED_ADDRESS: [tx],
        }),
    );
    let announcements = fixture_announcements(&fixture);
    assert_eq!(announcements.len(), 1, "{announcements:?}");
    let mut addresses: Vec<String> = announcements[0].addresses.iter().cloned().collect();
    addresses.sort();
    let mut expected = vec![
        CAPTURED_ADDRESS.to_string(),
        SECOND_CAPTURED_ADDRESS.to_string(),
    ];
    expected.sort();
    assert_eq!(
        addresses, expected,
        "both spent-from addresses are attached"
    );
}

#[test]
fn signals_match_rejects_an_entry_naming_an_address_that_does_not_carry_it() {
    let fixture = fixture_with_one_tx_at_two_addresses(None);
    let announcements = fixture_announcements(&fixture);
    let mut entry = entry_for_one_tx_at_two_addresses();
    entry.address = "bcrt1qelsewhere".to_string();
    let err = signals_match(&[entry], &announcements)
        .expect_err("the named address does not carry the transaction");
    for part in [
        "bcrt1qelsewhere",
        CAPTURED_ADDRESS,
        "d1".repeat(32).as_str(),
    ] {
        assert!(err.contains(part), "the message must carry {part}: {err}");
    }
}

#[test]
fn fixture_announcements_still_count_a_second_transaction_at_a_shared_address() {
    let second = chain_signal_tx_json(
        SECOND_CAPTURED_ADDRESS,
        &"7e".repeat(32),
        &"d2".repeat(32),
        661,
        1_774_016_000,
    );
    let fixture = fixture_with_one_tx_at_two_addresses(Some(second));
    let announcements = fixture_announcements(&fixture);
    assert_eq!(announcements.len(), 2, "{announcements:?}");
    let err = signals_match(&[entry_for_one_tx_at_two_addresses()], &announcements)
        .expect_err("the second transaction is unrecorded");
    assert!(
        err.contains(&"d2".repeat(32)) && err.contains("661"),
        "the message names the unrecorded announcement: {err}"
    );
}

#[test]
fn fixture_announcements_of_the_options_chain_equal_its_signals_json() {
    let corpus = Corpus::synthetic("options");
    let vectors = discover_in(&corpus);
    let vector = &vectors[0];
    let fixture = read_chain_fixture_in(&corpus.chain, &vector.id);
    let announcements = fixture_announcements(&fixture);
    assert_eq!(
        announcements.len(),
        3,
        "the minted chain announces three updates"
    );
    let entries = &vector.signals.as_ref().expect("signals.json").entries;
    assert_eq!(signals_match(entries, &announcements), Ok(()));
}
