//! Find Beacon Signals: the requests of a round and the signals in the histories that answer it.

use super::walk::confirmations;
use super::{DriverError, MAX_BEACONS, NextSignal, Resolver, ResolverState};
use crate::beacon::{BeaconSpend, BeaconType};
use crate::error::Btcr2Error;
use esploda::bitcoin::Txid;
use esploda::bitcoin::hashes::Hash as _;
use esploda::esplora::{Status, Transaction};
use std::collections::HashMap;

impl Resolver {
    // Spec section 7.2.2.2
    //
    // `histories` is keyed by the address in each request's path (see
    // `ResolverState::Requests`). The requests of a round are built from the
    // contemporary document at the round's start and nothing applies before
    // the answer arrives, so every requested address is still a beacon of
    // that document here and the lookup is exact. A key this round did not
    // request is refused, and the round's addresses are read in document
    // order, so the map's iteration order never reaches the tuple pool.
    pub(super) fn find_next_signals(
        &self,
        mut histories: HashMap<String, Vec<Transaction>>,
    ) -> Result<Vec<NextSignal>, Btcr2Error> {
        // `next_signals_requests` builds each request path
        // (`/address/{address}/txs`) and the matching `round_addresses` entry
        // from one string, and the driver keys each history by the address
        // path segment of the request it answered, so this allow-list
        // compares like with like. Several unrequested keys are sorted first,
        // so the one reported does not depend on the map's iteration order.
        let mut unrequested: Vec<&String> = histories
            .keys()
            .filter(|key| !self.round_addresses.contains(*key))
            .collect();
        unrequested.sort();
        if let Some(address) = unrequested.first() {
            return Err(DriverError::UnrequestedBeaconHistory {
                address: (*address).clone(),
            }
            .into());
        }

        let mut signals = Vec::new();
        for address in &self.round_addresses {
            let txs = histories.remove(address).unwrap_or_default();
            // Every requested address was a beacon of the document when the
            // round was built, and nothing applies before the answer arrives.
            let Some(beacon) = self
                .doc()
                .fields
                .service
                .iter()
                .find(|beacon| beacon.address().to_string() == *address)
            else {
                continue;
            };
            let beacon_type = beacon.ty;
            let beacon_address = beacon.address().clone();
            for tx in txs {
                // A transaction whose last output is not exactly
                // `OP_RETURN <32-byte push>` is not signal-shaped and is skipped
                // before every other check, including the spend judgement
                // below; a driver's history pre-filter relies on this order.
                let Some(signal_bytes) = crate::beacon::signal_bytes(&tx) else {
                    continue;
                };

                let (block_time, block_height, block_hash) = match tx.status {
                    // resolve.md "Find Beacon Signals": "Unconfirmed mempool
                    // transactions MUST NOT be processed." Skipped whether or
                    // not the sidecar holds the update it announces — a
                    // controller resolving with the full sidecar before its
                    // own broadcast is mined gets the confirmed history, not
                    // an error; the pending update is simply not yet part
                    // of it.
                    Status::Unconfirmed => continue,
                    Status::Confirmed {
                        block_time,
                        block_height,
                        block_hash,
                    } => (block_time, block_height, block_hash),
                };

                // resolve.md "Find Beacon Signals": only transactions whose block
                // height is equal to or more than `current_block_height` are found.
                // `None` (no update applied yet) is the spec's initial height 0.
                // A transaction that is not found raises nothing, so this runs
                // before the `minConf` check.
                if block_height < self.current_block_height.unwrap_or(0) {
                    continue;
                }

                // resolve.md:141: a Beacon Signal is a transaction that spends from the
                // Beacon Address. Anything else in the address history (a payment to the
                // beacon, a change output from another address) is not a signal, whatever
                // its last output holds, and never reaches the `minConf` check. Only a
                // signal-shaped transaction that survived the status and height filters
                // is judged, so a missing prevout matters only where it could change the
                // result.
                let spend = crate::beacon::classify_spend(&tx, &beacon_address);
                if spend == BeaconSpend::DoesNotSpend {
                    continue;
                }

                // resolve.md "Find Beacon Signals": the transaction must have
                // at least `minConf` confirmations (6 when not provided).
                // Confirmations are `tip - height + 1` against the caller's
                // tip, and zero for a block above it (see [`confirmations`]):
                // `minConf` is at least one, so such a signal is skipped as not
                // yet part of the settled history. Fewer than `minConf` is skipped whether or not the sidecar
                // holds the update — the same rule as an unconfirmed
                // transaction — never an error: the signal is not yet part of
                // the settled history.
                if confirmations(self.chain_tip_height, block_height) < self.min_conf.get() {
                    continue;
                }

                // A settled signal whose spend cannot be judged because the driver left
                // out a prevout is refused rather than skipped: skipping it could drop a
                // real update and return an older document.
                if spend == BeaconSpend::Undecidable {
                    return Err(DriverError::MissingPrevout {
                        txid: tx.txid,
                        address: address.clone(),
                    }
                    .into());
                }

                signals.push(NextSignal {
                    beacon_type,
                    beacon_address: beacon_address.clone(),
                    signal_bytes,
                    block_time,
                    block_height,
                    block_hash,
                    txid: tx.txid,
                });
            }
        }
        Ok(signals)
    }

    /// The first Find Beacon Signals round over the initial document. A
    /// document with no beacon has nothing to scan (Find Beacon Signals,
    /// did-btcr2/src/operations/resolve.md:138), so its empty round is
    /// answered here with no histories instead of being handed to the
    /// caller, as the other two callers of `next_signals_requests` treat an
    /// empty round: nothing to scan. A [`ResolverState::Requests`] round
    /// therefore always names at least one request.
    pub(super) fn first_signals_round(self) -> Result<ResolverState, Btcr2Error> {
        match self.next_signals_requests()? {
            ResolverState::Requests(fsm, requests) if requests.is_empty() => {
                fsm.process_responses(HashMap::new()).resolve()
            }
            state => Ok(state),
        }
    }

    /// Build the round's requests: one per beacon not yet scanned, in
    /// document order. `round_addresses` is replaced on every call (empty when
    /// nothing is new), so no earlier round's set survives. A contemporary
    /// document declaring more than [`MAX_BEACONS`] beacons fails here, before
    /// any request is built, and so does one declaring a Beacon Address under
    /// two beacon types (`UNSUPPORTED_BEACON`).
    pub(super) fn next_signals_requests(mut self) -> Result<ResolverState, Btcr2Error> {
        let declared = self.doc().fields.service.len();
        if declared > MAX_BEACONS {
            return Err(Btcr2Error::resource_limit_exceeded(format!(
                "the DID document declares {declared} beacons; this resolver processes at most {MAX_BEACONS}"
            )));
        }

        // The round's addresses must be exactly the ones its requests name:
        // the driver keys each history by the address segment of the request
        // it answered, and a key missing from `round_addresses` is refused as
        // `UnrequestedBeaconHistory`. One string serves both. Collected
        // before the loop, which updates the request cache.
        let beacons: Vec<(BeaconType, String)> = self
            .doc()
            .fields
            .service
            .iter()
            .map(|beacon| (beacon.ty, beacon.address().to_string()))
            .collect();

        // Find Beacon Signals scans each Beacon Address once
        // (did-btcr2/src/operations/resolve.md:138) but reads a signal's
        // bytes by the Beacon Type (:151-154), and says nothing of an address
        // two beacon types declare. Read as a Singleton signal, the bytes are
        // an update hash; read as a CAS signal, the same bytes must name a
        // CAS Announcement; read as an SMT signal, they must be the root of a
        // proof that verifies for the DID. So one reading can resolve the DID
        // and another invalidate it. Until the specification decides, such a document is
        // refused rather than read under whichever type comes first. Two
        // beacons of one type at one address read every signal the same way
        // and are scanned once.
        let mut declared_types: HashMap<&str, BeaconType> = HashMap::new();
        for (ty, address) in &beacons {
            let first = *declared_types.entry(address.as_str()).or_insert(*ty);
            if first != *ty {
                return Err(Btcr2Error::unsupported_beacon(format!(
                    "beacon address {address} is declared as both {first} and {ty}; which type reads its signals is not specified"
                )));
            }
        }

        let mut map: HashMap<_, Vec<_>> = HashMap::new();
        let mut round_addresses = Vec::new();

        for (ty, address) in beacons {
            match ty {
                // CAS and SMT Beacons' signals are found as a Singleton
                // Beacon's are, as the transactions spending from its address
                // (did-btcr2/src/operations/resolve.md:141); only how their
                // signal bytes are read differs (Process CAS Beacon,
                // resolve.md:170-174; Process SMT Beacon, resolve.md:179-181).
                BeaconType::Singleton | BeaconType::Cas | BeaconType::SparseMerkleTree => {
                    // TODO: Move this to Esploda
                    let req = self.request(&format!("/address/{address}/txs"))?;

                    if !self.request_cache.contains(req.uri()) {
                        self.request_cache.insert(req.uri().clone());
                        map.entry(ty).or_default().push(req);
                        round_addresses.push(address);
                    }
                }
            }
        }
        self.round_addresses = round_addresses;

        Ok(ResolverState::Requests(Resolver::from_init(self), map))
    }
}

/// `txid`'s bytes in display order: the hex form Esplora, Bitcoin Core RPC
/// and every JSON rendering show, so another implementation can reproduce
/// the tuple order from the txid strings it already has without converting.
/// `Txid`'s own ordering compares the internal (reversed) byte array, which
/// orders the same strings differently.
pub(super) fn txid_display_key(txid: &Txid) -> [u8; 32] {
    let mut bytes = txid.to_byte_array();
    bytes.reverse();
    bytes
}
