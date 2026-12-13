//! The refuse-to-write gate: prove a captured body set is the right one before
//! any of it reaches the fixture tree.
//!
//! A bad capture must fail during capture, where the operator can retry against a
//! chain that is still standing — not later, as a confusing resolver-test failure
//! nobody can attribute. Telling "the capture is wrong" apart from "the resolver
//! is wrong" is the whole purpose of this module.

use crate::fixture::CapturedSignal;
use crate::targets::VectorTarget;
use did_btcr2::Update;
use did_btcr2::beacon::BeaconSpend;
use esploda::bitcoin::{Address, address::NetworkUnchecked};
use esploda::esplora::{Status, Transaction};
use onlyerror::Error;
use serde_json::Value;
use std::collections::BTreeMap;

/// Validation failures. Every message opens with the vector id and ends with the
/// operator's next action, because this gate runs during a capture session and
/// its output is the only thing standing between a bad capture and a fixture
/// nobody can debug later.
#[derive(Debug, Error)]
pub enum ValidateError {
    /// A recorded body is not an Esplora transaction list.
    #[error(
        "{vector}: the captured body for address {address} does not parse as an Esplora transaction list — check that the endpoint the capture ran against is an Esplora API and not a proxy or an error page"
    )]
    UnparseableBody {
        /// The vector being captured.
        vector: String,
        /// The beacon address whose body is unusable.
        address: String,
        /// The underlying parse failure.
        #[source]
        source: serde_json::Error,
    },

    /// A minted scenario's sidecar does not carry the signed updates whose
    /// announcements its fixture is built from.
    #[error(
        "{vector}: the sidecar is unusable: {detail}. A minted scenario announces at least one signed update, and its fixture is built from the announcements of those updates, so an empty or malformed sidecar means the scenario's updates were not recorded in its state"
    )]
    UnusableSidecar {
        /// The vector being captured.
        vector: String,
        /// What is wrong with the sidecar.
        detail: String,
    },

    /// A minted scenario's sidecar holds an entry that does not parse as a
    /// signed update; the parser's refusal is the source.
    #[error("{vector}: updates[{index}] does not parse as a signed update")]
    UnparsableUpdate {
        /// The vector being captured.
        vector: String,
        /// Zero-based index of the entry in `updates`.
        index: usize,
        /// The update parser's refusal.
        #[source]
        source: did_btcr2::error::Btcr2Error,
    },

    /// An announcement at a captured address confirmed above the set's
    /// `recordedTip`.
    #[error(
        "{vector}: transaction {txid} announces a signal in block {height}, above the recordedTip {recorded_tip} the set was recorded against — the chain moved past recordedTip, so capture before further beacon activity or report upstream"
    )]
    AnnouncementAboveRecordedTip {
        /// The set being captured.
        vector: String,
        /// The announcing transaction.
        txid: String,
        /// The block it confirmed in.
        height: u32,
        /// The set's `recordedTip`.
        recorded_tip: u32,
    },

    /// A transaction at a captured address has an announcement's last output,
    /// but whether it spends from that address cannot be decided: an input
    /// other than a coinbase input came without its prevout, and no supplied
    /// prevout is locked to the address. The resolver refuses such a history,
    /// so a fixture built from it could not be replayed.
    #[error(
        "{vector}: transaction {txid} at address {address} announces a signal, but an input came without its prevout and no supplied prevout is locked to the address, so whether it spends from the address cannot be decided — check that the endpoint the capture ran against returns `prevout` on every input"
    )]
    UndecidableAnnouncement {
        /// The vector being captured.
        vector: String,
        /// The address whose body carried the transaction.
        address: String,
        /// The transaction that cannot be judged.
        txid: String,
    },

    /// An announcement at a captured address is still in the mempool.
    #[error(
        "{vector}: transaction {txid} announces a signal but is unconfirmed, and the set's signals.json records only confirmed signals — the chain moved past recordedTip, so capture before further beacon activity or report upstream"
    )]
    UnconfirmedAnnouncement {
        /// The set being captured.
        vector: String,
        /// The unconfirmed transaction.
        txid: String,
    },

    /// A signals.json entry has no confirmed announcement in the capture.
    #[error(
        "{vector}: signals.json records transaction {txid}, but no captured transaction announces it — re-run the capture against the chain the set was recorded on"
    )]
    SignalNotOnChain {
        /// The set being captured.
        vector: String,
        /// The recorded transaction that was not found.
        txid: String,
    },

    /// A confirmed announcement that no signals.json entry records.
    #[error(
        "{vector}: transaction {txid} in block {height} announces a signal that signals.json does not record — re-run the capture against the chain the set was recorded on, or report the missing entry upstream"
    )]
    UnrecordedSignal {
        /// The set being captured.
        vector: String,
        /// The unrecorded announcement.
        txid: String,
        /// The block it confirmed in.
        height: u32,
    },

    /// An announcement and its signals.json entry disagree on one member.
    #[error(
        "{vector}: transaction {txid} disagrees with signals.json on {field}: recorded {recorded}, on chain {on_chain} — re-run the capture against the chain the set was recorded on"
    )]
    SignalMismatch {
        /// The set being captured.
        vector: String,
        /// The transaction whose record disagrees.
        txid: String,
        /// The member that disagrees: `blockHeight`, `blockHash`, `signalBytes`
        /// or `address`. For `address`, the on-chain side lists every captured
        /// address the transaction spends from; an address that only received an
        /// output (a change address) is not one of them.
        field: &'static str,
        /// What signals.json records.
        recorded: String,
        /// What the captured chain carries.
        on_chain: String,
    },
}

/// The JSON Document Hash of each signed update in the sidecar.
///
/// The hash is the core's own
/// [`Update::json_document_hash`](did_btcr2::Update::json_document_hash): the
/// JSON Document Hash of the FULL signed update JSON, proof included — exactly
/// what the announcement transaction pushes and what the resolver's
/// update-lookup table keys on.
///
/// Each update is first parsed through the core crate's own `Update`, so a
/// sidecar entry that does not parse as a signed update is refused (no proof is
/// checked here), and the hash is computed by the core itself. The minted
/// fixture emission calls this to find the announcements a minted session's own
/// updates must be matched by.
pub fn update_hashes(vector: &str, sidecar: &Value) -> Result<Vec<[u8; 32]>, ValidateError> {
    let unusable = |detail: String| ValidateError::UnusableSidecar {
        vector: vector.to_string(),
        detail,
    };

    let updates = sidecar["updates"]
        .as_array()
        .ok_or_else(|| unusable("no `updates` array".to_string()))?;
    if updates.is_empty() {
        return Err(unusable("`updates` is empty".to_string()));
    }

    updates
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            let update = Update::from_json_value(raw.clone()).map_err(|source| {
                ValidateError::UnparsableUpdate {
                    vector: vector.to_string(),
                    index,
                    source,
                }
            })?;
            Ok(*update.json_document_hash().as_bytes())
        })
        .collect()
}

/// An announcement found in a captured body, confirmed or not.
#[derive(Debug, Clone)]
struct ScannedSignal {
    /// The beacon address whose body carried the transaction.
    address: String,
    /// The transaction id.
    txid: String,
    /// The 32 pushed bytes.
    update_hash: [u8; 32],
    /// `Some((height, unix_time))` when the transaction is confirmed.
    confirmed: Option<(u32, i64)>,
}

/// Every CONFIRMED captured transaction whose LAST output announces one of
/// `wanted` and that spends from the address whose history carries it.
///
/// A transaction that only pays a captured address (a payment from someone
/// else, or the change of a spend from another beacon) is not an announcement
/// at that address, because the resolver reads a signal only from a
/// transaction that spends from the beacon.
///
/// LAST output only, and parsed by the resolver's own definition
/// ([`did_btcr2::beacon::signal_bytes`]): as a scriptpubkey the accepted shape
/// is `OP_RETURN` and one push of exactly 32 bytes and nothing else, `6a20` and
/// the 32 bytes, or the non-minimal `6a4c20` form the resolver also accepts. A
/// validator that scanned every output — or
/// that loosely matched a longer script — would bless a capture the resolver then
/// rejects, which is precisely the confusion this gate exists to prevent.
///
/// A body that does not parse as an Esplora transaction list contributes nothing
/// rather than failing, because a caller runs [`assert_bodies_parse`] first,
/// which reports the address; a caller using this function alone gets what
/// could be read. Likewise a transaction whose spend a missing prevout leaves
/// undecided is not counted; [`assert_announcements_decidable`] reports it.
pub fn scan_signals(
    addresses: &BTreeMap<String, Vec<Value>>,
    wanted: &[[u8; 32]],
) -> Vec<CapturedSignal> {
    scan_all(addresses, wanted)
        .into_iter()
        .filter_map(|signal| {
            let (block_height, block_time) = signal.confirmed?;
            Some(CapturedSignal {
                address: signal.address,
                txid: signal.txid,
                block_height,
                block_time,
                update_hash: hex::encode(signal.update_hash),
            })
        })
        .collect()
}

/// Every captured transaction whose last output announces one of `wanted`
/// and that spends from the address whose history carries it, confirmed or
/// not; [`scan_signals`] keeps the confirmed ones.
///
/// An address key that does not parse carries no announcements: the resolver
/// could not have matched a transaction to it either.
fn scan_all(addresses: &BTreeMap<String, Vec<Value>>, wanted: &[[u8; 32]]) -> Vec<ScannedSignal> {
    let mut found = Vec::new();
    for (address, body) in addresses {
        let Some(beacon) = parse_address(address) else {
            continue;
        };
        let Ok(txs) = parse_body(body) else {
            continue;
        };
        for tx in txs {
            let Some(update_hash) = announced_hash(&tx) else {
                continue;
            };
            if !did_btcr2::beacon::spends_from(&tx, &beacon) {
                continue;
            }
            if !wanted.contains(&update_hash) {
                continue;
            }
            let confirmed = match tx.status {
                Status::Confirmed {
                    block_height,
                    block_time,
                    ..
                } => Some((block_height, block_time.timestamp())),
                Status::Unconfirmed => None,
            };
            found.push(ScannedSignal {
                address: address.clone(),
                txid: tx.txid.to_string(),
                update_hash,
                confirmed,
            });
        }
    }
    found
}

/// The 32 bytes a transaction announces, or `None` if its LAST output is not an
/// `OP_RETURN <32 bytes>` push.
///
/// The resolver's own definition, [`did_btcr2::beacon::signal_bytes`]: last
/// output only, the whole script must parse cleanly, and it must be exactly two
/// instructions pushing exactly 32 bytes.
fn announced_hash(tx: &Transaction) -> Option<[u8; 32]> {
    did_btcr2::beacon::signal_bytes(tx).map(|hash| *hash.as_bytes())
}

/// Parse a captured address key, or `None` if it is not a Bitcoin address.
///
/// The network is not checked: a script does not depend on it, and the
/// spend-from comparison is by script.
fn parse_address(address: &str) -> Option<Address> {
    address
        .parse::<Address<NetworkUnchecked>>()
        .ok()
        .map(Address::assume_checked)
}

/// Deserialize one address's recorded body through the same serde path the
/// resolver takes: `Vec<esploda::esplora::Transaction>`, with the same status
/// and script types. A body this rejects is a body the resolver could not have
/// read either.
fn parse_body(body: &[Value]) -> Result<Vec<Transaction>, serde_json::Error> {
    serde_json::from_value(Value::Array(body.to_vec()))
}

/// Require every recorded body to be an Esplora transaction list, naming the
/// address of the first that is not.
///
/// The gate that has to run BEFORE anything scans for announcements. [`scan_all`]
/// skips a body it cannot parse, so without this an endpoint fault — a proxy
/// page, an error document, a shape serde will not take — contributes zero
/// signals and surfaces as "this update was never announced", pointing the
/// operator at the chain instead of at the endpoint.
///
/// Shared rather than restated because there are two paths that build a fixture
/// from captured bodies — the vendor capture and the minted emission — and a gate
/// that exists on only one of them is a gate that will be missing from whichever
/// path is read second.
pub fn assert_bodies_parse(
    vector: &str,
    addresses: &BTreeMap<String, Vec<Value>>,
) -> Result<(), ValidateError> {
    for (address, body) in addresses {
        parse_body(body).map_err(|source| ValidateError::UnparseableBody {
            vector: vector.to_string(),
            address: address.clone(),
            source,
        })?;
    }
    Ok(())
}

/// Require every transaction at a captured address whose last output is an
/// announcement to be decidable: some supplied prevout is locked to the
/// address, or every input other than a coinbase input carries one. Names the
/// address and transaction of the first that is not.
///
/// The resolver refuses a history holding such a transaction
/// ([`did_btcr2::resolver::DriverError::MissingPrevout`]), so it is refused here
/// with the same classifier, [`did_btcr2::beacon::classify_spend`], before
/// anything scans for announcements: [`scan_all`] and [`validate_signals`]
/// count only a transaction that spends, and would otherwise pass over one
/// that might. A body that does not parse, or an address key that does not
/// parse, is skipped; [`assert_bodies_parse`] reports the first.
pub fn assert_announcements_decidable(
    vector: &str,
    addresses: &BTreeMap<String, Vec<Value>>,
) -> Result<(), ValidateError> {
    for (address, body) in addresses {
        let Some(beacon) = parse_address(address) else {
            continue;
        };
        let Ok(txs) = parse_body(body) else {
            continue;
        };
        for tx in txs {
            if announced_hash(&tx).is_some()
                && did_btcr2::beacon::classify_spend(&tx, &beacon) == BeaconSpend::Undecidable
            {
                return Err(ValidateError::UndecidableAnnouncement {
                    vector: vector.to_string(),
                    address: address.clone(),
                    txid: tx.txid.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// A confirmed announcement found in a captured body.
struct OnChainSignal {
    /// Every captured address the transaction spends from.
    addresses: Vec<String>,
    /// The confirming block's height.
    block_height: u32,
    /// The confirming block's hash, as the indexer renders it.
    block_hash: String,
    /// The confirming block's header time.
    block_time: i64,
    /// The 32 pushed bytes.
    bytes: [u8; 32],
}

/// Reject a capture of a set unless the chain matches its `signals.json`
/// (`target.signals`) exactly.
///
/// The upstream record is the oracle. Ordering rules derived from the sidecar
/// would refuse legitimate sets — a duplicate announcement above a later
/// update, an announcement deliberately below the current height — so this
/// gate reads nothing from the sidecar (a set may carry none, or withhold its
/// update on purpose).
///
/// Returns the proved announcements sorted by block height, then txid.
pub fn validate_signals(
    target: &VectorTarget,
    addresses: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<CapturedSignal>, ValidateError> {
    let vector = &target.id;
    let signals = &target.signals;

    // 1. Every recorded body is an Esplora transaction list, and every
    //    announcement-shaped transaction in it can be judged a spend or not.
    assert_bodies_parse(vector, addresses)?;
    assert_announcements_decidable(vector, addresses)?;

    // 2. Every announcement at a captured address is confirmed at or below
    //    recordedTip. An announcement is the resolver's own signal rule
    //    (resolve.md: a transaction that spends from the Beacon Address): its
    //    last output is `OP_RETURN <32 bytes>` AND it spends from the captured
    //    address. Every other transaction is left in the recorded bodies and
    //    not judged, at any height: anyone can pay a beacon address on a
    //    public chain, even with an `OP_RETURN <32 bytes>` last output, and
    //    refusing such a payment would make the set uncapturable for good,
    //    while replay never treats it as a signal. An address key that does not
    //    parse carries no announcements. One transaction spending from two
    //    captured addresses is one announcement.
    let mut on_chain: BTreeMap<String, OnChainSignal> = BTreeMap::new();
    for (address, body) in addresses {
        let txs = parse_body(body).expect("assert_bodies_parse accepted every body");
        let Some(beacon) = parse_address(address) else {
            continue;
        };
        for tx in txs {
            let Some(bytes) = announced_hash(&tx) else {
                continue;
            };
            if !did_btcr2::beacon::spends_from(&tx, &beacon) {
                continue;
            }
            let txid = tx.txid.to_string();
            let Status::Confirmed {
                block_height,
                block_hash,
                block_time,
            } = tx.status
            else {
                return Err(ValidateError::UnconfirmedAnnouncement {
                    vector: vector.clone(),
                    txid,
                });
            };
            if block_height > signals.recorded_tip {
                return Err(ValidateError::AnnouncementAboveRecordedTip {
                    vector: vector.clone(),
                    txid,
                    height: block_height,
                    recorded_tip: signals.recorded_tip,
                });
            }
            on_chain
                .entry(txid)
                .or_insert_with(|| OnChainSignal {
                    addresses: Vec::new(),
                    block_height,
                    block_hash: block_hash.to_string(),
                    block_time: block_time.timestamp(),
                    bytes,
                })
                .addresses
                .push(address.clone());
        }
    }

    // 3. The confirmed announcements and the entries are the same multiset:
    //    each entry consumes the announcement with its txid, which must agree
    //    on height, block hash and bytes, and the entry must name an address
    //    the transaction spends from (a transaction that spends from one
    //    beacon and pays change to another is listed in both histories, but
    //    only the first is its beacon); an announcement no entry consumed is
    //    unrecorded.
    //
    // 4. There is no separate repeat check. Every announcement must match an
    //    entry, and the loader has already enforced the `update`-keyed
    //    duplicate rule on the entries; a byte-keyed repeat rule here would be
    //    a second, divergent key.
    let mut proved = Vec::with_capacity(signals.entries.len());
    for entry in &signals.entries {
        let Some(found) = on_chain.remove(&entry.txid) else {
            return Err(ValidateError::SignalNotOnChain {
                vector: vector.clone(),
                txid: entry.txid.clone(),
            });
        };
        let mismatch = |field: &'static str, recorded: String, on_chain: String| {
            ValidateError::SignalMismatch {
                vector: vector.clone(),
                txid: entry.txid.clone(),
                field,
                recorded,
                on_chain,
            }
        };
        if found.block_height != entry.block_height {
            return Err(mismatch(
                "blockHeight",
                entry.block_height.to_string(),
                found.block_height.to_string(),
            ));
        }
        if found.block_hash != entry.block_hash {
            return Err(mismatch(
                "blockHash",
                entry.block_hash.clone(),
                found.block_hash,
            ));
        }
        if found.bytes != entry.signal_bytes {
            return Err(mismatch(
                "signalBytes",
                hex::encode(entry.signal_bytes),
                hex::encode(found.bytes),
            ));
        }
        if !found.addresses.contains(&entry.address) {
            return Err(mismatch(
                "address",
                entry.address.clone(),
                found.addresses.join(", "),
            ));
        }
        proved.push(CapturedSignal {
            address: entry.address.clone(),
            txid: entry.txid.clone(),
            block_height: found.block_height,
            block_time: found.block_time,
            update_hash: hex::encode(found.bytes),
        });
    }
    if let Some((txid, found)) = on_chain.into_iter().next() {
        return Err(ValidateError::UnrecordedSignal {
            vector: vector.clone(),
            txid,
            height: found.block_height,
        });
    }

    // 5. Chain order.
    proved.sort_by(|a, b| (a.block_height, &a.txid).cmp(&(b.block_height, &b.txid)));
    Ok(proved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::{self, CaptureSignals, ExpectedOutcome, SignalRecord};
    use crate::test_addresses::{
        BEACON, BEACON_REGTEST, CHANGE, CHANGE_REGTEST, OTHER, input_from,
    };
    use did_btcr2::identifier::{Did, Network};
    use esploda::bitcoin::{opcodes::all::OP_RETURN, script::Instruction};
    use serde_json::json;
    use std::str::FromStr as _;

    /// The DID of `regtest/k1/qgph7nre`, so the synthetic targets below carry a real
    /// identifier rather than one this test invented.
    const REGTEST_DID: &str =
        "did:btcr2:k1qgph7nrekhzerkmsktp8l7rdtpxh2mw45xp6e90sjvxszpz6au0grssegjx6z";

    /// A minimal signed update the core crate accepts, targeting `version`.
    ///
    /// The fields are written in no particular order; `json!` builds a sorted
    /// map, so the order here has no effect at all.
    fn update(version: u64, salt: &str) -> Value {
        json!({
            "@context": did_btcr2::UPDATE_CONTEXT,
            "targetVersionId": version,
            "sourceHash": "AHcGbJ3OGSIrjVTIHFbIc2OEA25EDtMOM1uXBlw2qDQ",
            "targetHash": "hduKs2Pj2VpUueLkvWLSR5MeSjTYgKPO02H9zrqjUKw",
            "patch": [{ "op": "replace", "path": "/service/0/serviceEndpoint", "value": salt }],
            "proof": {
                "@context": did_btcr2::UPDATE_CONTEXT,
                "type": "DataIntegrityProof",
                "cryptosuite": "bip340-jcs-2025",
                "verificationMethod": format!("{REGTEST_DID}#initialKey"),
                "proofPurpose": "capabilityInvocation",
                "capability": format!("urn:zcap:root:did%3Abtcr2%3A{REGTEST_DID}"),
                "capabilityAction": "Write",
                "proofValue": "z4uLUfMjfUufPGgeXa9ZgJ1DR7bnH7FAkHVf83ebT1C4iwFtiJPPNgStUrT9cpV2h8PKdN6RH4TFJgrRd7APPBqWA",
            },
        })
    }

    fn sidecar(updates: Vec<Value>) -> Value {
        json!({ "updates": updates })
    }

    /// A target that does not need the test-suite submodule to exist.
    fn target(sidecar: Value, expected_confirmations: Option<u64>) -> VectorTarget {
        VectorTarget {
            id: "regtest/k1/qgph7nre".to_string(),
            network_dir: "regtest".to_string(),
            network: Network::Regtest,
            did: Did::from_str(REGTEST_DID).expect("a vendor DID parses"),
            sidecar,
            expected: ExpectedOutcome::Resolved {
                document: json!({ "id": REGTEST_DID }),
                version_id: 2,
                deactivated: false,
                confirmations: expected_confirmations,
            },
            // The gate takes the record it checks as an argument; this one is
            // never read.
            signals: CaptureSignals {
                recorded_tip: 0,
                entries: Vec::new(),
            },
        }
    }

    /// `OP_RETURN <32 bytes>` as a scriptpubkey hex string.
    fn op_return(hash: [u8; 32]) -> String {
        format!("6a20{}", hex::encode(hash))
    }

    /// An Esplora transaction body in the shape the resolver deserializes, with
    /// `scripts` as its outputs in order, spending one output of `from`.
    fn tx(scripts: &[String], txid_seed: u8, confirmed: Option<(u32, i64)>, from: &str) -> Value {
        let status = match confirmed {
            Some((height, time)) => json!({
                "confirmed": true,
                "block_height": height,
                "block_hash": "00".repeat(32),
                "block_time": time,
            }),
            None => json!({
                "confirmed": false,
                "block_height": null,
                "block_hash": null,
                "block_time": null,
            }),
        };
        json!({
            "txid": format!("{txid_seed:02x}").repeat(32),
            "version": 2,
            "locktime": 0,
            "vin": [input_from(from)],
            "vout": scripts
                .iter()
                .map(|s| json!({ "scriptpubkey": s, "value": 0 }))
                .collect::<Vec<_>>(),
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": status,
        })
    }

    /// An Esplora transaction body with a change output and a last output
    /// `script_hex`, confirmed in the named block, spending one output of
    /// `from`. Unlike [`tx`], the txid and block hash are chosen by the caller,
    /// so a signals record can name them.
    fn tx_in_block(
        txid: &str,
        height: u32,
        block_hash: &str,
        script_hex: &str,
        from: &str,
    ) -> Value {
        json!({
            "txid": txid,
            "version": 2,
            "locktime": 0,
            "vin": [input_from(from)],
            "vout": [
                { "scriptpubkey": "0014abababababababababababababababababababab", "value": 1000 },
                { "scriptpubkey": script_hex, "value": 0 },
            ],
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": height,
                "block_hash": block_hash,
                "block_time": 1_700_000_000i64 + i64::from(height),
            },
        })
    }

    fn bodies(entries: &[(&str, Vec<Value>)]) -> BTreeMap<String, Vec<Value>> {
        entries
            .iter()
            .map(|(a, txs)| ((*a).to_string(), txs.clone()))
            .collect()
    }

    /// The sidecar hash, the core's JSON Document Hash and the OP_RETURN push of
    /// the core's announcement builder are one value for the same update.
    #[test]
    fn update_hashes_are_the_cores_json_document_hash() {
        let one = update(2, "bitcoin:mmBCLTLMZqUFhiG4vhhaM7EbLRN6h7sCfG");
        let hashes = update_hashes("regtest/k1/qgph7nre", &sidecar(vec![one.clone()]))
            .expect("a well-formed sidecar hashes");
        assert_eq!(hashes.len(), 1);

        let parsed = Update::from_json_value(one.clone())
            .expect("the helper builds an update the core parses");
        let core: [u8; 32] = *parsed.json_document_hash().as_bytes();
        assert_eq!(hashes[0], core);

        // The OP_RETURN bytes the core's announcement builder writes.
        let beacon = BEACON_REGTEST
            .parse::<Address<NetworkUnchecked>>()
            .expect("the beacon address parses")
            .assume_checked();
        let change = CHANGE_REGTEST
            .parse::<Address<NetworkUnchecked>>()
            .expect("the change address parses")
            .assume_checked();
        let prevouts = [did_btcr2::Prevout {
            outpoint: esploda::bitcoin::OutPoint::null(),
            value: 100_000,
            script_pubkey: beacon.script_pubkey(),
        }];
        let unsigned = parsed
            .build_unsigned(&beacon, &prevouts, 1_000, &change)
            .expect("the announcement builds");
        let last = unsigned.as_tx().output.last().expect("has outputs");
        let instructions = last
            .script_pubkey
            .instructions()
            .collect::<Result<Vec<_>, _>>()
            .expect("the signal script decodes");
        let push = match instructions.as_slice() {
            [Instruction::Op(op), Instruction::PushBytes(bytes)] if *op == OP_RETURN => {
                bytes.as_bytes()
            }
            other => panic!("expected OP_RETURN <32 bytes>, got {other:?}"),
        };
        assert_eq!(push, core.as_slice());
    }

    /// The sidecar hash is SHA-256 over the RFC 8785 form, written out here by
    /// hand, so the announced value is what any conformant implementation
    /// computes. The patch value carries U+E000 and U+1F600, which UTF-8 (and
    /// so serde_json's map) orders one way and RFC 8785's UTF-16 order the
    /// other: a hash over the map's own order, or over UTF-8 order, fails.
    #[test]
    fn update_hashes_follow_rfc8785_member_order() {
        use sha2::{Digest as _, Sha256};

        let mut keyed = update(2, "unused");
        keyed["patch"][0]["value"] = json!({ "\u{e000}": 1, "\u{1f600}": 2 });
        let context = concat!(
            r#"["https://w3id.org/json-ld-patch/v1","https://w3id.org/zcap/v1","#,
            r#""https://w3id.org/security/data-integrity/v2","https://btcr2.dev/context/v1"]"#
        );
        let canonical = format!(
            concat!(
                r#"{{"@context":{context},"#,
                r#""patch":[{{"op":"replace","path":"/service/0/serviceEndpoint","#,
                r#""value":{{"{grin}":2,"{private}":1}}}}],"#,
                r#""proof":{{"@context":{context},"#,
                r#""capability":"urn:zcap:root:did%3Abtcr2%3A{did}","#,
                r#""capabilityAction":"Write","cryptosuite":"bip340-jcs-2025","#,
                r#""proofPurpose":"capabilityInvocation","#,
                r#""proofValue":"z4uLUfMjfUufPGgeXa9ZgJ1DR7bnH7FAkHVf83ebT1C4iwFtiJPPNgStUrT9cpV2h8PKdN6RH4TFJgrRd7APPBqWA","#,
                r#""type":"DataIntegrityProof","verificationMethod":"{did}#initialKey"}},"#,
                r#""sourceHash":"AHcGbJ3OGSIrjVTIHFbIc2OEA25EDtMOM1uXBlw2qDQ","#,
                r#""targetHash":"hduKs2Pj2VpUueLkvWLSR5MeSjTYgKPO02H9zrqjUKw","#,
                r#""targetVersionId":2}}"#
            ),
            context = context,
            did = REGTEST_DID,
            grin = '\u{1f600}',
            private = '\u{e000}',
        );

        // serde_json's map holds the two keys in UTF-8 order, so writing the
        // map out as it stands does not give the canonical form.
        assert_eq!(
            serde_json::to_string(&keyed["patch"][0]["value"]).expect("a value serializes"),
            "{\"\u{e000}\":1,\"\u{1f600}\":2}"
        );
        let hashes = update_hashes("regtest/k1/qgph7nre", &sidecar(vec![keyed]))
            .expect("a well-formed sidecar hashes");
        let expected: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        assert_eq!(hashes, [expected]);
    }

    #[test]
    fn an_update_that_does_not_parse_is_refused() {
        let error = update_hashes(
            "regtest/k1/qgph7nre",
            &sidecar(vec![json!({ "patch": [] })]),
        )
        .expect_err("an entry that is not a signed update must not hash");
        let ValidateError::UnparsableUpdate {
            index, ref source, ..
        } = error
        else {
            panic!("expected UnparsableUpdate, got {error:?}");
        };
        assert_eq!(index, 0);
        assert_eq!(source.code(), did_btcr2::error::ErrorCode::InvalidDidUpdate);

        // The message names the entry only; the parser's reason is a cause, so
        // a printer walking the chain shows it once.
        let message = error.to_string();
        assert_eq!(
            message,
            "regtest/k1/qgph7nre: updates[0] does not parse as a signed update"
        );
        assert!(!message.contains("sourceHash"), "got: {message}");

        let direct = std::error::Error::source(&error).expect("the parser's refusal is the source");
        assert!(
            direct
                .downcast_ref::<did_btcr2::error::Btcr2Error>()
                .is_some(),
            "the direct source is the spec error, got {direct:?}"
        );
        let mut causes = Vec::new();
        let mut next = Some(direct);
        while let Some(cause) = next {
            causes.push(cause.to_string());
            next = cause.source();
        }
        assert!(
            causes.iter().any(|cause| cause.contains("sourceHash")),
            "the parser's reason is in the cause chain, got {causes:?}"
        );
    }

    #[test]
    fn update_hashes_reads_a_real_vendor_sidecar() {
        if !targets::test_suite_present() {
            return;
        }
        let loaded = targets::load("regtest/k1/qgph7nre").expect("the vector loads");
        let hashes = update_hashes(&loaded.id, &loaded.sidecar).expect("its sidecar hashes");
        assert_eq!(hashes.len(), 1, "this vector announces one update");
    }

    #[test]
    fn a_sidecar_without_updates_is_refused() {
        let error = update_hashes("regtest/k1/qgph7nre", &json!({}))
            .expect_err("a sidecar with no updates must not hash to nothing");
        assert!(matches!(error, ValidateError::UnusableSidecar { .. }));
        assert!(error.to_string().contains("regtest/k1/qgph7nre"));

        let error = update_hashes("regtest/k1/qgph7nre", &sidecar(vec![]))
            .expect_err("an empty updates list must not pass vacuously");
        assert!(error.to_string().contains("empty"), "got: {error}");
    }

    #[test]
    fn scan_signals_finds_an_announcement_in_the_last_output() {
        let one = update(2, "a");
        let hashes = update_hashes("v", &sidecar(vec![one])).expect("hashes");
        let addresses = bodies(&[(
            BEACON_REGTEST,
            vec![tx(
                &[
                    // A change output ahead of the announcement, as a real
                    // announcement transaction carries.
                    "0014abababababababababababababababababababab".to_string(),
                    op_return(hashes[0]),
                ],
                0xa1,
                Some((120, 1_700_000_000)),
                BEACON_REGTEST,
            )],
        )]);

        let signals = scan_signals(&addresses, &hashes);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].address, BEACON_REGTEST);
        assert_eq!(signals[0].txid, "a1".repeat(32));
        assert_eq!(signals[0].block_height, 120);
        assert_eq!(signals[0].block_time, 1_700_000_000);
        assert_eq!(signals[0].update_hash, hex::encode(hashes[0]));
    }

    #[test]
    fn scan_signals_ignores_an_announcement_that_is_not_the_last_output() {
        let hashes = update_hashes("v", &sidecar(vec![update(2, "a")])).expect("hashes");
        let addresses = bodies(&[(
            BEACON_REGTEST,
            vec![tx(
                &[
                    op_return(hashes[0]),
                    "0014abababababababababababababababababababab".to_string(),
                ],
                0xa2,
                Some((120, 1_700_000_000)),
                BEACON_REGTEST,
            )],
        )]);

        assert!(
            scan_signals(&addresses, &hashes).is_empty(),
            "the resolver reads only the last output, so neither may this"
        );
    }

    #[test]
    fn scan_signals_ignores_a_wrong_length_push_and_a_non_op_return_output() {
        let hashes = update_hashes("v", &sidecar(vec![update(2, "a")])).expect("hashes");
        let short_push = format!("6a1f{}", hex::encode(&hashes[0][..31]));
        let trailing_garbage = format!("{}51", op_return(hashes[0]));
        let addresses = bodies(&[
            (
                BEACON,
                vec![tx(&[short_push], 0xb1, Some((120, 1_700_000_000)), BEACON)],
            ),
            (
                CHANGE,
                vec![tx(
                    &["0014abababababababababababababababababababab".to_string()],
                    0xb2,
                    Some((120, 1_700_000_000)),
                    CHANGE,
                )],
            ),
            (
                OTHER,
                vec![tx(
                    &[trailing_garbage],
                    0xb3,
                    Some((120, 1_700_000_000)),
                    OTHER,
                )],
            ),
        ]);

        assert!(
            scan_signals(&addresses, &hashes).is_empty(),
            "only `OP_RETURN` and one 32-byte push, in the last output, is an announcement"
        );
    }

    #[test]
    fn scan_signals_ignores_an_announcement_that_does_not_spend_from_the_address() {
        let hashes = update_hashes("v", &sidecar(vec![update(2, "a")])).expect("hashes");
        let payment = tx(
            &[
                "0014abababababababababababababababababababab".to_string(),
                // The payment's input does not spend from the beacon: someone
                // else paid it.
                op_return(hashes[0]),
            ],
            0xa3,
            Some((120, 1_700_000_000)),
            OTHER,
        );
        let addresses = bodies(&[(BEACON, vec![payment.clone()])]);
        assert!(
            scan_signals(&addresses, &hashes).is_empty(),
            "a payment to the beacon is not its announcement"
        );

        // The same transaction is an announcement at the address it spends from.
        let at_spender = bodies(&[(BEACON, vec![payment.clone()]), (OTHER, vec![payment])]);
        let signals = scan_signals(&at_spender, &hashes);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].address, OTHER);
    }

    #[test]
    fn the_decidability_gate_refuses_an_announcement_whose_beacon_prevout_was_left_out() {
        let hashes = update_hashes("v", &sidecar(vec![update(2, "a")])).expect("hashes");
        let mut stripped = tx(
            &[op_return(hashes[0])],
            0xa4,
            Some((120, 1_700_000_000)),
            BEACON,
        );
        stripped["vin"][0]["prevout"] = Value::Null;
        let addresses = bodies(&[(BEACON, vec![stripped])]);

        let error = assert_announcements_decidable("signet/k1/qyp5h7kz", &addresses)
            .expect_err("a spend that cannot be judged is refused");
        assert!(
            matches!(
                &error,
                ValidateError::UndecidableAnnouncement { txid, address, .. }
                    if *txid == "a4".repeat(32) && address == BEACON
            ),
            "got: {error:?}"
        );
        let message = error.to_string();
        assert!(
            message.contains("signet/k1/qyp5h7kz") && message.contains("prevout"),
            "names the set and the cause: {message}"
        );
        assert!(
            scan_signals(&addresses, &hashes).is_empty(),
            "the scan does not count a transaction it cannot judge"
        );
    }

    #[test]
    fn the_decidability_gate_passes_what_the_resolver_can_judge() {
        let hashes = update_hashes("v", &sidecar(vec![update(2, "a")])).expect("hashes");
        // A payment whose last output is no announcement, prevout left out.
        let mut payment = tx(
            &["0014abababababababababababababababababababab".to_string()],
            0xa5,
            Some((120, 1_700_000_000)),
            BEACON,
        );
        payment["vin"][0]["prevout"] = Value::Null;
        // An announcement whose only input is a coinbase input.
        let mut coinbase = tx(
            &[op_return(hashes[0])],
            0xa6,
            Some((120, 1_700_000_000)),
            BEACON,
        );
        coinbase["vin"] = json!([{
            "txid": "00".repeat(32),
            "vout": 4_294_967_295u32,
            "is_coinbase": true,
            "scriptsig": "03a0bb0d",
            "sequence": 4_294_967_295u32,
            "prevout": null,
        }]);
        // An announcement spending from the beacon beside an input whose
        // prevout was left out.
        let mut spend = tx(
            &[op_return(hashes[0])],
            0xa7,
            Some((120, 1_700_000_000)),
            BEACON,
        );
        let mut extra = spend["vin"][0].clone();
        extra["vout"] = json!(1);
        extra["prevout"] = Value::Null;
        spend["vin"]
            .as_array_mut()
            .expect("vin is a list")
            .insert(0, extra);
        let addresses = bodies(&[(BEACON, vec![payment, coinbase, spend])]);

        assert_announcements_decidable("v", &addresses)
            .expect("every transaction here can be judged");
        let signals = scan_signals(&addresses, &hashes);
        assert_eq!(signals.len(), 1, "only the spend is an announcement");
        assert_eq!(signals[0].txid, "a7".repeat(32));
    }

    /// A 64-hex txid filled with `seed`.
    fn txid(seed: u8) -> String {
        format!("{seed:02x}").repeat(32)
    }

    /// A block hash derived from the height, so every block has its own.
    fn block_hash(height: u32) -> String {
        format!("{height:064x}")
    }

    /// One confirmed announcement of `bytes` in its own transaction, spending
    /// from `from`.
    fn announce(seed: u8, height: u32, bytes: [u8; 32], from: &str) -> Value {
        let body = tx_in_block(
            &txid(seed),
            height,
            &block_hash(height),
            &op_return(bytes),
            from,
        );
        let parsed: Transaction =
            serde_json::from_value(body.clone()).expect("the announcement body deserializes");
        assert!(
            did_btcr2::beacon::spends_from(
                &parsed,
                &parse_address(from).expect("a test address parses")
            ),
            "announcement builder does not spend from {from}"
        );
        body
    }

    /// The signals.json entry that records [`announce`]'s transaction.
    fn record(update: u64, seed: u8, height: u32, bytes: [u8; 32], tip: u32) -> SignalRecord {
        SignalRecord {
            update: Some(update),
            duplicate: false,
            address: BEACON.to_string(),
            txid: txid(seed),
            block_height: height,
            block_hash: block_hash(height),
            signal_bytes: bytes,
            recorded_tip: tip,
            cohort: None,
        }
    }

    fn signals(recorded_tip: u32, entries: Vec<SignalRecord>) -> CaptureSignals {
        CaptureSignals {
            recorded_tip,
            entries,
        }
    }

    /// A set target whose sidecar the gate must not need.
    fn set_target() -> VectorTarget {
        let mut target = target(json!({}), Some(11));
        target.id = "signet/k1/qyp5h7kz".to_string();
        target
    }

    /// [`set_target`] carrying `record` as its `signals.json`.
    fn set_target_with(record: &CaptureSignals) -> VectorTarget {
        let mut target = set_target();
        target.signals = record.clone();
        target
    }

    const U1: [u8; 32] = [0x11; 32];
    const U2: [u8; 32] = [0x22; 32];

    #[test]
    fn signals_gate_accepts_announcements_equal_to_the_record() {
        let record = signals(
            310,
            vec![record(1, 0xa1, 300, U1, 310), record(2, 0xa2, 305, U2, 310)],
        );
        // Listed newest first: the returned signals are in chain order anyway.
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa2, 305, U2, BEACON),
                announce(0xa1, 300, U1, BEACON),
            ],
        )]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("a capture equal to the record passes");
        assert_eq!(proved.len(), 2);
        assert_eq!(proved[0].txid, txid(0xa1));
        assert_eq!(proved[0].block_height, 300);
        assert_eq!(proved[0].block_time, 1_700_000_300);
        assert_eq!(proved[0].update_hash, hex::encode(U1));
        assert_eq!(proved[0].address, BEACON);
        assert_eq!(proved[1].txid, txid(0xa2));
        assert_eq!(proved[1].block_height, 305);
    }

    #[test]
    fn signals_gate_accepts_a_flagged_duplicate_above_a_later_update() {
        let mut repeat = record(1, 0xa3, 326, U1, 330);
        repeat.duplicate = true;
        let record = signals(
            330,
            vec![
                record(1, 0xa1, 300, U1, 330),
                record(2, 0xa2, 305, U2, 330),
                repeat,
            ],
        );
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa1, 300, U1, BEACON),
                announce(0xa2, 305, U2, BEACON),
                announce(0xa3, 326, U1, BEACON),
            ],
        )]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("a repeat the record flags as a duplicate passes");
        assert_eq!(proved.len(), 3);
        assert_eq!(proved[2].block_height, 326);
    }

    #[test]
    fn signals_gate_refuses_a_repeat_the_record_lacks() {
        // The same chain as above, against a record without the flagged entry.
        // (An unflagged repeat inside signals.json never reaches this gate:
        // the loader refuses it.)
        let record = signals(
            330,
            vec![record(1, 0xa1, 300, U1, 330), record(2, 0xa2, 305, U2, 330)],
        );
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa1, 300, U1, BEACON),
                announce(0xa2, 305, U2, BEACON),
                announce(0xa3, 326, U1, BEACON),
            ],
        )]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("an unrecorded repeat is refused");
        assert!(
            matches!(error, ValidateError::UnrecordedSignal { ref txid, height: 326, .. } if *txid == super::tests::txid(0xa3)),
            "got: {error}"
        );
        let message = error.to_string();
        assert!(
            message.contains("signet/k1/qyp5h7kz") && message.contains(&txid(0xa3)),
            "names the set and the transaction: {message}"
        );
        assert!(message.contains("re-run the capture"), "{message}");
    }

    #[test]
    fn signals_gate_accepts_an_announcement_below_the_current_height() {
        // Update 2 is announced in block 299, below update 1's block 300: an
        // ordering rule derived from the sidecar would refuse it, the record
        // does not.
        let record = signals(
            310,
            vec![record(1, 0xa1, 300, U1, 310), record(2, 0xa2, 299, U2, 310)],
        );
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa1, 300, U1, BEACON),
                announce(0xa2, 299, U2, BEACON),
            ],
        )]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("the gate applies no ordering check");
        assert_eq!(proved[0].block_height, 299);
    }

    #[test]
    fn signals_gate_refuses_a_recorded_signal_missing_from_the_chain() {
        let record = signals(
            310,
            vec![record(1, 0xa1, 300, U1, 310), record(2, 0xa2, 305, U2, 310)],
        );
        let addresses = bodies(&[(BEACON, vec![announce(0xa1, 300, U1, BEACON)])]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("a recorded signal the chain lacks is refused");
        assert!(
            matches!(error, ValidateError::SignalNotOnChain { ref txid, .. } if *txid == super::tests::txid(0xa2)),
            "got: {error}"
        );
        assert!(error.to_string().contains(&txid(0xa2)), "{error}");
    }

    #[test]
    fn signals_gate_refuses_a_different_block_hash() {
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[(
            BEACON,
            vec![tx_in_block(
                &txid(0xa1),
                300,
                &block_hash(9_999),
                &op_return(U1),
                BEACON,
            )],
        )]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("a reorganised block is refused");
        assert!(
            matches!(
                error,
                ValidateError::SignalMismatch {
                    field: "blockHash",
                    ..
                }
            ),
            "got: {error}"
        );
        let message = error.to_string();
        assert!(
            message.contains("blockHash")
                && message.contains(&block_hash(300))
                && message.contains(&block_hash(9_999)),
            "names the member and both values: {message}"
        );
    }

    #[test]
    fn signals_gate_refuses_a_different_height_or_different_bytes() {
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let moved = bodies(&[(
            BEACON,
            vec![tx_in_block(
                &txid(0xa1),
                301,
                &block_hash(300),
                &op_return(U1),
                BEACON,
            )],
        )]);
        let error = validate_signals(&set_target_with(&record), &moved)
            .expect_err("a different height is refused");
        assert!(
            matches!(
                error,
                ValidateError::SignalMismatch {
                    field: "blockHeight",
                    ..
                }
            ),
            "got: {error}"
        );

        let other_bytes = bodies(&[(BEACON, vec![announce(0xa1, 300, U2, BEACON)])]);
        let error = validate_signals(&set_target_with(&record), &other_bytes)
            .expect_err("different signal bytes are refused");
        assert!(
            matches!(
                error,
                ValidateError::SignalMismatch {
                    field: "signalBytes",
                    ..
                }
            ),
            "got: {error}"
        );
    }

    #[test]
    fn signals_gate_refuses_an_announcement_above_the_recorded_tip() {
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa1, 300, U1, BEACON),
                announce(0xa2, 315, U2, BEACON),
            ],
        )]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("beacon activity past the recorded tip is refused");
        assert!(
            matches!(
                error,
                ValidateError::AnnouncementAboveRecordedTip { height: 315, recorded_tip: 310, ref txid, .. }
                    if *txid == super::tests::txid(0xa2)
            ),
            "got: {error}"
        );
        let message = error.to_string();
        for part in [
            txid(0xa2).as_str(),
            "315",
            "310",
            "capture before further beacon activity",
        ] {
            assert!(
                message.contains(part),
                "message must carry {part}: {message}"
            );
        }
    }

    /// A transaction paying the beacon whose last output is `OP_RETURN <32
    /// bytes>`, confirmed at `height`: someone else's payment, signal-shaped.
    fn payment_to_the_beacon(seed: u8, height: u32, bytes: [u8; 32]) -> Value {
        tx_in_block(
            &txid(seed),
            height,
            &block_hash(height),
            // The payment's input does not spend from the beacon: someone else paid it.
            &op_return(bytes),
            OTHER,
        )
    }

    #[test]
    fn signals_gate_ignores_a_payment_to_the_beacon_above_the_recorded_tip() {
        // The same chain as the refusal above, except that the transaction at
        // 315 pays the beacon instead of spending from it. The resolver never
        // reads it as a signal, so the capture neither refuses nor records it.
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let payment = payment_to_the_beacon(0xa2, 315, U2);
        let addresses = bodies(&[(
            BEACON,
            vec![announce(0xa1, 300, U1, BEACON), payment.clone()],
        )]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("a payment to the beacon above the recorded tip does not block the capture");
        assert_eq!(proved.len(), 1, "the payment is not a signal");
        assert_eq!(proved[0].txid, txid(0xa1));
        assert_eq!(
            addresses[BEACON][1], payment,
            "the payment stays in the recording untouched"
        );
    }

    #[test]
    fn signals_gate_ignores_an_unrecorded_payment_to_the_beacon() {
        // A signal-shaped payment below the recorded tip that signals.json does
        // not record: it is not an announcement, so it is not unrecorded.
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa1, 300, U1, BEACON),
                payment_to_the_beacon(0xa2, 305, U2),
            ],
        )]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("an unrecorded payment to the beacon is not refused");
        assert_eq!(proved.len(), 1);
        assert_eq!(proved[0].txid, txid(0xa1));
    }

    #[test]
    fn signals_gate_accepts_dust_above_the_recorded_tip() {
        // Anyone can pay a public beacon address. A plain payment above the tip
        // is not an announcement: it stays in the recorded body and is not a
        // signal.
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let dust = json!({
            "txid": txid(0xd1),
            "version": 2,
            "locktime": 0,
            "vin": [],
            "vout": [{ "scriptpubkey": "0014cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "value": 546 }],
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": 315,
                "block_hash": block_hash(315),
                "block_time": 1_700_000_315i64,
            },
        });
        let addresses = bodies(&[(BEACON, vec![dust.clone(), announce(0xa1, 300, U1, BEACON)])]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("dust above the recorded tip does not block the capture");
        assert_eq!(proved.len(), 1, "the dust is not a signal");
        assert_eq!(proved[0].txid, txid(0xa1));
        assert_eq!(
            addresses[BEACON][0], dust,
            "the dust body stays in the recording untouched"
        );
    }

    #[test]
    fn signals_gate_accepts_a_non_announcement_op_return_above_the_tip() {
        // OP_RETURN with a 31-byte push is not an announcement under the
        // resolver's rule, so it is not judged either.
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let short_push = format!("6a1f{}", hex::encode([0x33; 31]));
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa1, 300, U1, BEACON),
                tx_in_block(&txid(0xe1), 320, &block_hash(320), &short_push, BEACON),
            ],
        )]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("a non-announcement above the tip is accepted");
        assert_eq!(proved.len(), 1);
    }

    #[test]
    fn signals_gate_refuses_an_unconfirmed_announcement() {
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[(
            BEACON,
            vec![
                announce(0xa1, 300, U1, BEACON),
                tx(&[op_return(U2)], 0xc9, None, BEACON),
            ],
        )]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("a mempool announcement is refused");
        assert!(
            matches!(error, ValidateError::UnconfirmedAnnouncement { ref txid, .. } if *txid == "c9".repeat(32)),
            "got: {error}"
        );
        assert!(error.to_string().contains("signet/k1/qyp5h7kz"), "{error}");
    }

    #[test]
    fn signals_gate_refuses_an_unparseable_body_first() {
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[(BEACON, vec![json!({ "not": "a transaction" })])]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("an unusable body is refused before anything is compared");
        assert!(
            matches!(error, ValidateError::UnparseableBody { ref address, .. } if address == BEACON),
            "got: {error}"
        );
    }

    #[test]
    fn signals_gate_runs_for_a_negative_set_without_updates() {
        // A withheld-update set: no `updates` in the sidecar, an expected error.
        // Hashing that sidecar is refused as unusable; the gate never reads it.
        let mut target = set_target();
        target.sidecar = json!({ "genesisDocument": { "id": REGTEST_DID } });
        target.expected = ExpectedOutcome::Error {
            code: "MISSING_UPDATE_DATA".to_string(),
        };
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[(BEACON, vec![announce(0xa1, 300, U1, BEACON)])]);

        target.signals = record;
        let proved =
            validate_signals(&target, &addresses).expect("the gate runs on the record alone");
        assert_eq!(proved.len(), 1);
        assert!(matches!(
            update_hashes(&target.id, &target.sidecar),
            Err(ValidateError::UnusableSidecar { .. })
        ));
    }

    #[test]
    fn signals_gate_counts_one_transaction_seen_at_two_addresses_once() {
        // A transaction spending from one beacon and paying change to another
        // appears in both address histories. It is an announcement only at the
        // beacon it spends from, so it is one announcement.
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[
            (BEACON, vec![announce(0xa1, 300, U1, BEACON)]),
            (CHANGE, vec![announce(0xa1, 300, U1, BEACON)]),
        ]);

        let proved = validate_signals(&set_target_with(&record), &addresses)
            .expect("one transaction, one entry");
        assert_eq!(proved.len(), 1);
        assert_eq!(
            proved[0].address, BEACON,
            "the address the record names is kept"
        );

        // The scan the minted emission reads finds it once too, at the beacon
        // it spends from. The gate above keys on the txid, so a CHANGE
        // listing counted as a second carrier would still prove one entry
        // that names BEACON; the scan keeps one row per carrying address, so
        // without the spend-from check it would hold a CHANGE row as well.
        let scanned = scan_all(&addresses, &[U1]);
        assert_eq!(
            scanned
                .iter()
                .map(|signal| signal.address.as_str())
                .collect::<Vec<_>>(),
            vec![BEACON],
            "one announcement, at the address it spends from"
        );
    }

    #[test]
    fn signals_gate_refuses_a_record_that_names_the_change_address() {
        // The same spend-with-change transaction, recorded under the address
        // that received the change. That history lists it, but the transaction
        // does not spend from it, so the resolver would not read it there.
        let mut entry = record(1, 0xa1, 300, U1, 310);
        entry.address = CHANGE.to_string();
        let record = signals(310, vec![entry]);
        let addresses = bodies(&[
            (BEACON, vec![announce(0xa1, 300, U1, BEACON)]),
            (CHANGE, vec![announce(0xa1, 300, U1, BEACON)]),
        ]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("a record naming the change address is refused");
        let ValidateError::SignalMismatch {
            field: "address",
            ref recorded,
            ref on_chain,
            ..
        } = error
        else {
            panic!("got: {error}");
        };
        assert_eq!(recorded, CHANGE);
        assert_eq!(
            on_chain, BEACON,
            "only the address it spends from is listed"
        );
    }

    #[test]
    fn signals_gate_refuses_a_record_naming_an_address_that_does_not_carry_it() {
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let addresses = bodies(&[(OTHER, vec![announce(0xa1, 300, U1, OTHER)])]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("an address that does not carry the transaction is refused");
        assert!(
            matches!(
                error,
                ValidateError::SignalMismatch {
                    field: "address",
                    ..
                }
            ),
            "got: {error}"
        );
        let message = error.to_string();
        for part in ["address", BEACON, OTHER, txid(0xa1).as_str()] {
            assert!(
                message.contains(part),
                "message must carry {part}: {message}"
            );
        }
    }

    #[test]
    fn signals_gate_address_refusal_lists_every_carrying_address() {
        // One transaction spending from two addresses, neither the recorded
        // one. It also pays the recorded address BEACON, so BEACON's history
        // lists it too; it does not spend from BEACON, so BEACON does not
        // carry it, and the refusal lists only the two it spends from.
        let record = signals(310, vec![record(1, 0xa1, 300, U1, 310)]);
        let mut both = announce(0xa1, 300, U1, OTHER);
        both["vin"]
            .as_array_mut()
            .expect("the builder writes a vin array")
            .push(input_from(CHANGE));
        let beacon_script = parse_address(BEACON)
            .expect("a test address parses")
            .script_pubkey()
            .to_hex_string();
        both["vout"]
            .as_array_mut()
            .expect("the builder writes a vout array")
            .insert(0, json!({ "scriptpubkey": beacon_script, "value": 1000 }));
        let addresses = bodies(&[
            (BEACON, vec![both.clone()]),
            (OTHER, vec![both.clone()]),
            (CHANGE, vec![both]),
        ]);

        let error = validate_signals(&set_target_with(&record), &addresses)
            .expect_err("neither carrying address is the recorded one");
        let ValidateError::SignalMismatch {
            field: "address",
            ref recorded,
            ref on_chain,
            ..
        } = error
        else {
            panic!("got: {error}");
        };
        assert_eq!(recorded, BEACON);
        assert_eq!(on_chain, &format!("{OTHER}, {CHANGE}"));
    }

    /// Every validation error prints a one-line message of its own. The `match`
    /// in `variant_name` forces an arm for a new variant, not a sample; the
    /// count below is raised by hand with each new sample, and
    /// `every_error_variant_has_an_explicit_message` (in main.rs) catches a
    /// variant with no `#[error]` whether or not it has a sample here.
    #[test]
    fn every_validate_error_message_is_one_plain_line() {
        fn variant_name(e: &ValidateError) -> &'static str {
            match e {
                ValidateError::UnparseableBody { .. } => "UnparseableBody",
                ValidateError::UnusableSidecar { .. } => "UnusableSidecar",
                ValidateError::UnparsableUpdate { .. } => "UnparsableUpdate",
                ValidateError::AnnouncementAboveRecordedTip { .. } => {
                    "AnnouncementAboveRecordedTip"
                }
                ValidateError::UndecidableAnnouncement { .. } => "UndecidableAnnouncement",
                ValidateError::UnconfirmedAnnouncement { .. } => "UnconfirmedAnnouncement",
                ValidateError::SignalNotOnChain { .. } => "SignalNotOnChain",
                ValidateError::UnrecordedSignal { .. } => "UnrecordedSignal",
                ValidateError::SignalMismatch { .. } => "SignalMismatch",
            }
        }

        let vector = || "regtest/k1/x".to_string();
        let txid = || "ab".to_string();
        let samples: Vec<(ValidateError, &str)> = vec![
            (
                ValidateError::UnparseableBody {
                    vector: vector(),
                    address: "bcrt1qx".to_string(),
                    source: serde_json::from_str::<Value>("{").expect_err("truncated"),
                },
                "regtest/k1/x: the captured body for address bcrt1qx does not parse as an \
                 Esplora transaction list — check that the endpoint the capture ran against is \
                 an Esplora API and not a proxy or an error page",
            ),
            (
                ValidateError::UnusableSidecar {
                    vector: vector(),
                    detail: "`updates` is empty".to_string(),
                },
                "regtest/k1/x: the sidecar is unusable: `updates` is empty. A minted scenario \
                 announces at least one signed update, and its fixture is built from the \
                 announcements of those updates, so an empty or malformed sidecar means the \
                 scenario's updates were not recorded in its state",
            ),
            (
                ValidateError::UnparsableUpdate {
                    vector: vector(),
                    index: 0,
                    source: did_btcr2::error::Btcr2Error::invalid_did_update("x"),
                },
                "regtest/k1/x: updates[0] does not parse as a signed update",
            ),
            (
                ValidateError::AnnouncementAboveRecordedTip {
                    vector: vector(),
                    txid: txid(),
                    height: 214,
                    recorded_tip: 213,
                },
                "regtest/k1/x: transaction ab announces a signal in block 214, above the \
                 recordedTip 213 the set was recorded against — the chain moved past \
                 recordedTip, so capture before further beacon activity or report upstream",
            ),
            (
                ValidateError::UndecidableAnnouncement {
                    vector: vector(),
                    address: "bcrt1qx".to_string(),
                    txid: txid(),
                },
                "regtest/k1/x: transaction ab at address bcrt1qx announces a signal, but an \
                 input came without its prevout and no supplied prevout is locked to the \
                 address, so whether it spends from the address cannot be decided — check that \
                 the endpoint the capture ran against returns `prevout` on every input",
            ),
            (
                ValidateError::UnconfirmedAnnouncement {
                    vector: vector(),
                    txid: txid(),
                },
                "regtest/k1/x: transaction ab announces a signal but is unconfirmed, and the \
                 set's signals.json records only confirmed signals — the chain moved past \
                 recordedTip, so capture before further beacon activity or report upstream",
            ),
            (
                ValidateError::SignalNotOnChain {
                    vector: vector(),
                    txid: txid(),
                },
                "regtest/k1/x: signals.json records transaction ab, but no captured transaction \
                 announces it — re-run the capture against the chain the set was recorded on",
            ),
            (
                ValidateError::UnrecordedSignal {
                    vector: vector(),
                    txid: txid(),
                    height: 213,
                },
                "regtest/k1/x: transaction ab in block 213 announces a signal that signals.json \
                 does not record — re-run the capture against the chain the set was recorded \
                 on, or report the missing entry upstream",
            ),
            (
                ValidateError::SignalMismatch {
                    vector: vector(),
                    txid: txid(),
                    field: "blockHeight",
                    recorded: "213".to_string(),
                    on_chain: "214".to_string(),
                },
                "regtest/k1/x: transaction ab disagrees with signals.json on blockHeight: \
                 recorded 213, on chain 214 — re-run the capture against the chain the set was \
                 recorded on",
            ),
        ];

        let names: std::collections::BTreeSet<&str> =
            samples.iter().map(|(e, _)| variant_name(e)).collect();
        assert_eq!(names.len(), 9, "one sample per variant: {names:?}");
        for (error, expected) in &samples {
            crate::assert_plain_line(&error.to_string(), expected);
        }
    }
}
