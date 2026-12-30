//! The resolver's tests, by topic, and the helpers the topics share.

use super::signals::txid_display_key;
use super::*;
use crate::aggregate::{CasAnnouncement, CasAnnouncementError};
use crate::canonical_hash::CanonicalHash as _;
use crate::document::{AnnouncingBlock, Document};
use crate::error::{ErrorCode, assert_keeps_cause};
use crate::limits::{
    LimitBreach, MAX_ANNOUNCEMENT_BYTES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_DEPTH,
    UPDATE_TEXT_EXTRA_DEPTH, text_depth_breach,
};
use crate::smt::{SmtProof, SmtVerifyError};
use crate::test_support::smt::{
    COHORT_SEEDS, HONEST_NONCE, HONEST_UPDATE_ID, QGPAKAW4_DID, Tree, external_did, honest_cohort,
    non_canonical_base64url, update_id_only_rewrite, with_pad_bit_id, with_proof_member,
};
use crate::test_vectors::{CasStore, ChainFixture, read_chain_fixture, read_vendor_copy};
use crate::update::{UnsecuredUpdate, Update};
use esploda::bitcoin::hashes::Hash as _;
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet};

mod beacon_requests;
mod beacon_scan;
mod block_times;
mod capture_pump;
mod cas_announcements;
mod confirmations;
mod deactivation;
mod driver_errors;
mod first_content_round;
mod genesis_content;
mod malformed_updates;
mod minted;
mod options;
mod removed_beacons;
mod rotation;
mod signals;
mod smt_proofs;
mod smt_walk;
mod update_content;
mod versions;

#[path = "../../tests/vectors/drivers.rs"]
mod vectors;

/// Extract the beacon address from a `/address/{a}/txs` request path.
///
/// The ADDRESS is the routing key, not the URI: the full URI embeds
/// `rpc_host`, which differs between the capture endpoint and whatever the
/// resolver was built with, so a URI match would miss on every fixture.
/// Mirrors `chain_capture::record::address_from_txs_path` — including
/// splitting any query string off first — so capture and replay key on the
/// same string. Shared by every in-crate test driver, because the answer to a
/// [`ResolverState::Requests`] is keyed by this very string.
#[cfg(test)]
pub(crate) fn address_from_txs_uri(uri: &esploda::http::Uri) -> &str {
    // `path_and_query` rather than `path`, so the query split below is the
    // live thing the recorder does rather than a re-statement of what
    // `Uri::path` already guarantees.
    let raw = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str());
    let path = raw.split('?').next().unwrap_or(raw);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let n = segments.len();
    if n >= 3 && segments[n - 1] == "txs" && segments[n - 3] == "address" {
        segments[n - 2]
    } else {
        panic!(
            "the resolver requested `{raw}`, which is not an `/address/{{address}}/txs` \
             endpoint. The capture harness routes on the address in that path, so a new \
             request shape needs a new route here — and a new capture to serve it."
        )
    }
}

/// Answer a [`ResolverState::Requests`] with `txs` as the history of the
/// FIRST address it requested (document order: the request list is built in
/// service order) and nothing for the rest.
///
/// Panics unless every transaction in `txs` spends from that address. The
/// resolver drops a transaction that does not spend from the address whose
/// history carries it, so a batch served under the wrong beacon would make a
/// test that expects a skip or a no-op pass for the wrong reason. A test that
/// deliberately serves a transaction that does not spend from the first
/// beacon builds its history map by hand.
#[cfg(test)]
pub(crate) fn history_under_first_request(
    requests: &HashMap<BeaconType, Vec<esploda::Req>>,
    txs: Vec<Transaction>,
) -> HashMap<String, Vec<Transaction>> {
    let first = requests
        .values()
        .flatten()
        .next()
        .expect("the round requested at least one beacon address");
    let address = address_from_txs_uri(first.uri()).to_string();
    let owner = address
        .parse::<Address<esploda::bitcoin::address::NetworkUnchecked>>()
        .expect("a requested beacon address parses")
        .assume_checked();
    for tx in &txs {
        assert!(
            crate::beacon::spends_from(tx, &owner),
            "history_under_first_request: transaction {} does not spend from the first \
             requested beacon {address}; serve it under the beacon it spends from, or build \
             the history map by hand",
            tx.txid
        );
    }
    HashMap::from([(address, txs)])
}

/// The `versionTime` a replay probe resolves at: one second before the
/// earliest `mediantime` among the blocks confirming the capture's
/// announcements, which is inside the walk's reach but before its first
/// update.
///
/// **Panics** naming the set and the block when the capture holds no
/// `/block/{hash}` body for one of its announcements: the capture tool
/// records every announcement's block, so a missing one is a defective
/// capture, not a probe to skip.
fn version_time_probe_bound(f: &ChainFixture, id: &str) -> VersionTime {
    match f.earliest_signal_mediantime() {
        Ok(earliest) => version_time_at(earliest - 1),
        Err(missing) => panic!(
            "{id}: the versionTime probe compares against block mediantimes and the \
             capture holds no `/block/{missing}` body; re-run capture to record the \
             announcements' blocks"
        ),
    }
}

/// A resolved document as comparable JSON.
///
/// One function so the terminal document, the genesis reference and the
/// versionTime probe are all compared on the same footing — two of those
/// comparisons are between documents this suite produced, and a difference
/// in how they were rendered would read as a difference in what was
/// resolved.
fn resolved_document_json(document: &Document, id: &str) -> serde_json::Value {
    serde_json::from_str(
        &serde_json::to_string(document.as_ref())
            .unwrap_or_else(|e| panic!("{id}: the resolved document must serialize: {e}")),
    )
    .unwrap_or_else(|e| panic!("{id}: the resolved document must round-trip: {e}"))
}

/// [`resolve_with_no_signals_from`] surfacing a walk error instead of
/// panicking, for a case that expects one. The content round is answered
/// from `store`: a replayed vector's genesis document may be fetched by
/// hash, and an empty store answers it not available.
fn try_resolve_with_no_signals_from(
    resolver: Resolver,
    store: &CasStore,
) -> Result<ResolutionResult, Btcr2Error> {
    // An x1 DID whose sidecar has no genesis document asks for it first.
    // Only the requested hashes are answered: an unrequested one is a
    // driver error.
    let first = match resolver.resolve()? {
        ResolverState::ContentRequests(waiting, hashes) => {
            waiting.process_content(store.answer(&hashes)).resolve()?
        }
        other => other,
    };
    let next_state = match first {
        ResolverState::Requests(next_state, _beacons) => next_state,
        // A genesis document with no beacon service has no signal to ask
        // for: the resolve ends at version 1 without a request.
        ResolverState::Resolved(result) => return Ok(result),
        _ => panic!("expected Requests from Init step"),
    };
    match next_state.process_responses(HashMap::new()).resolve()? {
        ResolverState::Resolved(result) => Ok(result),
        ResolverState::Requests(..) => panic!("expected Resolved with no signals"),
        ResolverState::BlockRequests(..) => {
            panic!("unexpected block request: no signal was fed, so no update applied")
        }
        ResolverState::ContentRequests(..) => {
            panic!("unexpected content request: no signal was fed, so no update is missing")
        }
    }
}

/// `resolver` after its Init step has issued the first round, so a test
/// that calls `find_next_signals` directly answers a round the resolver
/// actually requested (every beacon of the initial document).
fn after_first_round(resolver: Resolver) -> Resolver {
    let ResolverState::Requests(next, _) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    Resolver::from_waiting_for_responses(next)
}

/// The address of `resolver`'s first declared beacon: the attribution the
/// unit tests give a synthetic signal when which beacon announced it does
/// not matter, only that a declared one did.
fn first_beacon_address(resolver: &Resolver) -> Address {
    resolver.doc().fields.service[0].address().clone()
}

/// Build a minimal Singleton-beacon resolver over the regtest k1 qgpakaw4
/// resolved DID document with a caller-supplied sidecar + chain tip. Shared by
/// the tests of several topics. The document is the in-repository copy
/// of that vendor file at `19f8d424`, so this never skips: an absent copy
/// is a failure.
fn resolver_with(sidecar: SidecarData, chain_tip_height: u32) -> Resolver {
    let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    let did_document = resolve_output["didDocument"].to_string();
    let initial_document = InitialDocument::from_json_string(&did_document)
        .expect("regtest k1 qgpakaw4 resolved didDocument parses");

    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        chain_tip_height: Some(chain_tip_height),
        ..test_options()
    };
    Resolver::new(initial_document, resolution_options).expect("the options are valid")
}

/// The Esplora base every offline resolver test is built against. The
/// resolver only ever formats request URIs from it; nothing is fetched.
const TEST_ESPLORA_URL: &str = "http://esplora.test/api";

/// The chain tip every offline resolver test measures confirmations
/// against unless it pins its own. Far above every synthetic height (100
/// to 700) and above the regtest fixture heights (2.2 million), so under
/// the default `minConf` of six every confirmed signal in these tests is
/// settled; the tests OF the gate pin a tip of their own.
const TEST_CHAIN_TIP: u32 = 3_000_000;

/// `ResolutionOptions` for an offline resolver test: the required Esplora
/// base and a settled chain tip filled in, everything else default. Tests
/// spread their own fields over it.
fn test_options() -> ResolutionOptions {
    ResolutionOptions {
        esplora_url: Some(TEST_ESPLORA_URL.to_string()),
        chain_tip_height: Some(TEST_CHAIN_TIP),
        ..Default::default()
    }
}

/// Drive a resolver to its terminal state with empty beacon-signal
/// responses (no on-chain signals → resolves to the contemporary document).
fn resolve_with_no_signals(resolver: Resolver) -> ResolutionResult {
    resolve_with_no_signals_from(resolver, &CasStore::empty())
}

/// [`resolve_with_no_signals`] answering the content round from `store`.
fn resolve_with_no_signals_from(resolver: Resolver, store: &CasStore) -> ResolutionResult {
    try_resolve_with_no_signals_from(resolver, store).expect("an empty-signal resolve succeeds")
}

// ──────────────────────────────────────────────────────────────────────
// Full-FSM-drive coverage for the versionTime bound and confirmations.
//
// These build a self-consistent chain of two signed updates ENTIRELY IN
// MEMORY from a locally-generated key-based initial document (no on-disk
// fixture, no test-suite submodule dependency — so they never vacuously
// SKIP, Pitfall 2), then drive the public resolver FSM end-to-end
// (Init -> Requests -> process_responses -> resolve -> Resolved) over
// synthetic confirmed beacon transactions whose OP_RETURN push is each
// update's JSON Document Hash.
// ──────────────────────────────────────────────────────────────────────

/// Fixed secret key for the in-memory chain (`[7u8; 32]`, a valid secp256k1
/// key). Its public key derives the source DID, so the DID's own
/// verification method signs the chained updates.
const CHAIN_SECRET_KEY_BYTES: [u8; 32] = [7u8; 32];

fn chain_secret_key() -> crate::key::SecretKey {
    crate::key::SecretKey::try_from(CHAIN_SECRET_KEY_BYTES)
        .expect("[7u8; 32] is a valid secp256k1 secret key")
}

/// A benign RFC-6902 patch that keeps the document conformant and does not
/// touch `id`: set `alsoKnownAs` to a URL that names `version`, the version
/// the update produces. `add` replaces an existing member (RFC 6902 §4.1), so
/// the patch applies at any point of a chain, and each version's document
/// differs from the one before it.
fn chain_benign_patch(version: u64) -> json_patch::Patch {
    serde_json::from_value(serde_json::json!([
        {
            "op": "add",
            "path": "/alsoKnownAs",
            "value": [format!("https://example.com/v{version}")],
        }
    ]))
    .expect("benign patch is a valid RFC 6902 op array")
}

/// The key-based DID derived from `CHAIN_SECRET_KEY_BYTES` and the initial
/// document it deterministically generates — three Singleton beacons
/// (P2PKH, P2WPKH, P2TR) over a mutinynet identifier.
fn chain_initial_document() -> (crate::identifier::Did, InitialDocument) {
    use crate::identifier::{Did, DidComponents, DidVersion, IdType, Network};
    use secp256k1::Secp256k1;

    let secp = Secp256k1::new();
    let public_key = chain_secret_key().as_inner().public_key(&secp);
    let id_type = IdType::from(public_key);
    let did: Did = DidComponents::new(DidVersion::One, Network::Mutinynet, id_type)
        .expect("mutinynet is a valid network")
        .try_into()
        .expect("default version + mutinynet + key id type encode to a valid did");

    let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("key-based DID deterministically generates its initial document");

    (did, initial)
}

/// Build a key-based initial document deterministically from
/// `CHAIN_SECRET_KEY_BYTES`, then two chained signed updates: update1 (v2)
/// against the initial doc and update2 (v3) against the post-update-1 doc.
///
/// The chain is self-consistent BY CONSTRUCTION — `update1.source_hash ==
/// initial.hash()` and `update2.source_hash == (initial + update1).hash()` —
/// because both updates are derived from the locally-built document each run,
/// not from committed bytes that could silently drift if
/// `deterministically_generate`'s output ever changed. This is what makes the
/// apply loop actually APPLY (rather than reject at the sourceHash check),
/// and it needs no on-disk fixture and no test-suite submodule.
fn chained_two_updates() -> (InitialDocument, Update, Update) {
    use crate::document::Document;

    let (did, initial) = chain_initial_document();
    let document = Document::from(initial.clone());
    let vm_id = format!("{}#initialKey", did.encode());

    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update1 = document
        .construct_signed_update(chain_benign_patch(2), v2, &vm_id, chain_secret_key())
        .expect("update #1 constructs against the initial document");

    let mut after1 = initial.clone();
    after1
        .apply_update(&update1, &AnnouncingBlock::fixed())
        .expect("update #1 applies to the initial document");
    let doc_after1 = Document::from(after1);

    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let update2 = doc_after1
        .construct_signed_update(chain_benign_patch(3), v3, &vm_id, chain_secret_key())
        .expect("update #2 constructs against the post-update-1 document");

    (initial, update1, update2)
}

/// The hex scriptPubKey of `address` (parsed unchecked, then assumed
/// checked: only the script matters).
fn script_hex(address: &str) -> String {
    address
        .parse::<Address<esploda::bitcoin::address::NetworkUnchecked>>()
        .expect("a test beacon address parses")
        .assume_checked()
        .script_pubkey()
        .to_hex_string()
}

/// A `vin` entry spending a 1000-sat output locked to `address`'s script.
fn beacon_input(address: &str) -> serde_json::Value {
    serde_json::json!({
        "txid": "11".repeat(32),
        "vout": 0,
        "is_coinbase": false,
        "scriptsig": "",
        "sequence": 4294967295u32,
        "prevout": { "scriptpubkey": script_hex(address), "value": 1000 },
    })
}

/// A synthetic Esplora transaction with the given txid, inputs, output
/// scripts (hex; the last one is what the resolver reads) and status JSON.
fn synthetic_tx(
    txid_hex: &str,
    vin: Vec<serde_json::Value>,
    vout_scripts: &[String],
    status: serde_json::Value,
) -> Transaction {
    let vout: Vec<serde_json::Value> = vout_scripts
        .iter()
        .map(|script| serde_json::json!({ "scriptpubkey": script, "value": 0 }))
        .collect();
    let json = serde_json::json!({
        "txid": txid_hex,
        "version": 2,
        "locktime": 0,
        "vin": vin,
        "vout": vout,
        "size": 0,
        "weight": 0,
        "fee": 0,
        "status": status,
    });
    serde_json::from_value(json).expect("synthetic esplora transaction JSON deserializes")
}

/// Panics unless `tx` spends from `address`. A synthetic signal that does
/// not would let a "skipped because ..." test pass for the wrong reason.
fn assert_spends_from(tx: &Transaction, address: &str) {
    let owner = address
        .parse::<Address<esploda::bitcoin::address::NetworkUnchecked>>()
        .expect("a test beacon address parses")
        .assume_checked();
    assert!(
        crate::beacon::spends_from(tx, &owner),
        "synthetic signal does not spend from {address}"
    );
}

/// `OP_RETURN` (0x6a) + `OP_PUSHBYTES_32` (0x20) + the 32-byte `signal`.
fn signal_script(signal: Sha256Hash) -> String {
    format!("6a20{}", hex::encode(signal.as_bytes()))
}

/// Build a confirmed Singleton-beacon esplora transaction whose LAST output is
/// `OP_RETURN <signal>` (a 32-byte push of an update's JSON Document Hash),
/// spending from the beacon at `from`.
/// `txid_seed` gives each tx a distinct, structurally-valid txid.
fn confirmed_signal_tx(
    signal: Sha256Hash,
    block_height: u32,
    block_time: i64,
    txid_seed: u8,
    from: &str,
) -> Transaction {
    let tx = confirmed_signal_tx_in_block(
        signal,
        block_height,
        block_time,
        &"00".repeat(32),
        txid_seed,
        from,
    );
    assert_spends_from(&tx, from);
    tx
}

/// A Singleton-beacon esplora transaction announcing `signal` from the
/// beacon at `from` that is still in the mempool
/// (`status.confirmed == false`).
fn unconfirmed_signal_tx(signal: Sha256Hash, txid_seed: u8, from: &str) -> Transaction {
    let tx = synthetic_tx(
        &format!("{txid_seed:02x}").repeat(32),
        vec![beacon_input(from)],
        &[signal_script(signal)],
        serde_json::json!({ "confirmed": false }),
    );
    assert_spends_from(&tx, from);
    tx
}

/// `confirmed_signal_tx` with the confirming block's hash chosen by the
/// caller, for tests that need signals in distinct blocks.
fn confirmed_signal_tx_in_block(
    signal: Sha256Hash,
    block_height: u32,
    block_time: i64,
    block_hash_hex: &str,
    txid_seed: u8,
    from: &str,
) -> Transaction {
    let tx = synthetic_tx(
        &format!("{txid_seed:02x}").repeat(32),
        vec![beacon_input(from)],
        &[signal_script(signal)],
        serde_json::json!({
            "confirmed": true,
            "block_height": block_height,
            "block_hash": block_hash_hex,
            "block_time": block_time,
        }),
    );
    assert_spends_from(&tx, from);
    tx
}

/// A confirmed Singleton-beacon transaction announcing `signal` from the
/// beacon at `from`, with the txid given as the display-order hex Esplora
/// reports (the `txid` JSON field is display order), in the all-zero
/// block. For tests whose outcome depends on how two txids compare.
fn confirmed_signal_tx_with_txid(
    signal: Sha256Hash,
    block_height: u32,
    block_time: i64,
    txid_display_hex: &str,
    from: &str,
) -> Transaction {
    let tx = synthetic_tx(
        txid_display_hex,
        vec![beacon_input(from)],
        &[signal_script(signal)],
        confirmed_status(block_height, block_time),
    );
    assert_spends_from(&tx, from);
    tx
}

/// The `versionId` option `n`.
fn requested_version(n: u64) -> VersionId {
    VersionId::try_from(n).expect("a versionId")
}

/// The `versionTime` option at a unix timestamp (seconds).
fn version_time_at(secs: i64) -> VersionTime {
    VersionTime::try_from(secs).expect("a versionTime")
}

/// A `DateTime<Utc>` from a unix timestamp (seconds).
fn ts(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).expect("in-range unix timestamp")
}

/// The all-zero block hash every synthetic confirmed status carries
/// (`confirmed_signal_tx`).
fn zero_block_hash() -> BlockHash {
    "00".repeat(32)
        .parse()
        .expect("64 hex zeros parse as a block hash")
}

/// Header timestamp of the synthetic block that confirms the `expires`
/// signal in the block-mediantime tests.
const HEADER_TIME: i64 = 1_700_000_000;
/// `expires` an hour after the header time.
const EXPIRES: i64 = 1_700_003_600;

/// A v2 update against `chain_initial_document` whose proof carries
/// `expires` (= `EXPIRES`) and no `created`, with the sidecar holding it and
/// the confirmed Singleton signal announcing it at `HEADER_TIME`.
fn update_with_expires() -> (InitialDocument, Update, Transaction) {
    let (did, initial) = chain_initial_document();
    let document = Document::from(initial.clone());
    let vm_id = format!("{}#initialKey", did.encode());
    let update = signed_update_with_expires(
        &document,
        &did,
        &vm_id,
        &chain_benign_patch(2),
        NonZeroU64::new(2).expect("2 is non-zero"),
    );
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        100,
        HEADER_TIME,
        0xd1,
        &chain_first_beacon(&initial),
    );
    (initial, update, tx)
}

/// Sign `patch` against `document` targeting `target`, with the proof
/// carrying `expires` (= `EXPIRES`) and no `created`.
fn signed_update_with_expires(
    document: &Document,
    did: &crate::identifier::Did,
    vm_id: &str,
    patch: &json_patch::Patch,
    target: NonZeroU64,
) -> Update {
    let (unsigned, _, _) = document
        .construct_unsigned_update(patch, target)
        .expect("update constructs against the given document");
    crate::test_signing::sign_unsigned_update_for_test(
        &unsigned,
        did,
        vm_id,
        &chain_secret_key(),
        None,
        Some(ts(EXPIRES)),
    )
}

/// Drive `update_with_expires` from Init through the first signal round and
/// return the `BlockRequests` the resolver must raise for it.
fn drive_to_block_requests() -> (Resolver<WaitingForBlockTimes>, Vec<esploda::Req>) {
    let (initial, update, tx) = update_with_expires();
    drive_first_round_to_block_requests(initial, vec![update], tx)
}

/// Drive `initial` (with `sidecar_updates` as the sidecar) from Init through
/// a first signal round carrying `tx` and return the `BlockRequests` the
/// resolver must raise for it. The sidecar is fixed at `Resolver::new`, so
/// every update a later round will announce must already be in it.
fn drive_first_round_to_block_requests(
    initial: InitialDocument,
    sidecar_updates: Vec<Update>,
    tx: Transaction,
) -> (Resolver<WaitingForBlockTimes>, Vec<esploda::Req>) {
    let sidecar = SidecarData::new(None, sidecar_updates, None, None);
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    assert!(
        resolver.block_mediantimes.is_empty(),
        "a fresh resolver holds no block mediantimes"
    );

    let ResolverState::Requests(next_state, requests) = resolver
        .resolve()
        .expect("Init step yields beacon requests")
    else {
        panic!("expected Requests from Init step");
    };
    let transactions = history_under_first_request(&requests, vec![tx]);
    match next_state
        .process_responses(transactions)
        .resolve()
        .expect("a proof carrying expires asks for the block, not an error")
    {
        ResolverState::BlockRequests(next, requests) => (next, requests),
        other => panic!("expected BlockRequests for a proof carrying expires, got {other:?}"),
    }
}

/// Drive a post-`process_block_times` resolver to its terminal state with
/// empty beacon rounds; a second block request is a test failure.
fn drive_after_block_times(resolver: Resolver) -> Result<ResolutionResult, Btcr2Error> {
    let mut state = resolver.resolve()?;
    loop {
        match state {
            ResolverState::Resolved(result) => break Ok(result),
            ResolverState::Requests(next, _requests) => {
                state = next.process_responses(HashMap::new()).resolve()?;
            }
            ResolverState::ContentRequests(next, _hashes) => {
                state = next.process_content(HashMap::new()).resolve()?;
            }
            ResolverState::BlockRequests(..) => {
                panic!("the resolver asked for a block it was already given")
            }
        }
    }
}

/// Extract the block hash from a `/block/{hash}` request path. The hash is
/// the routing key into [`ChainFixture::blocks`], for the same reason
/// [`address_from_txs_uri`] keys on the address.
fn block_hash_from_block_uri(uri: &esploda::http::Uri) -> &str {
    let path = uri.path();
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let n = segments.len();
    if n >= 2 && segments[n - 2] == "block" {
        segments[n - 1]
    } else {
        panic!(
            "the resolver requested `{path}`, which is not a `/block/{{hash}}` endpoint. \
             The capture harness routes block requests on the hash in that path."
        )
    }
}

/// Parse a captured `/block/{hash}` body the way the client does: the
/// `id` field is the key, `mediantime` the value.
fn block_mediantime_from_fixture_body(body: &serde_json::Value) -> (BlockHash, DateTime<Utc>) {
    let block_hash: BlockHash = body["id"]
        .as_str()
        .expect("a captured block body carries a string `id`")
        .parse()
        .expect("a captured block body's `id` is a hex block hash");
    let mediantime = ts(body["mediantime"]
        .as_i64()
        .expect("a captured block body carries an integer `mediantime`"));
    (block_hash, mediantime)
}

/// How many request rounds a captured replay may take before it is treated
/// as non-terminating. Three is already more than any committed scenario
/// needs (a genesis round plus one per beacon rotation); eight leaves room
/// without letting a resolver that never converges hang the test run.
const CAPTURE_ROUND_BOUND: usize = 8;

/// Drive the FSM to a terminal state, serving every request from `fixture`,
/// and return the address set requested in EACH round, in round order.
///
/// Mirrors `did_btcr2_client::Client::resolve` exactly: read the requests
/// out of `ResolverState::Requests`, serve each one, feed the results back
/// keyed by the address each request named. The ONE difference is where
/// the bytes come from.
///
/// The round log is built here rather than bolted on later because it is how
/// the deactivation short-circuit becomes OBSERVABLE: "process no further
/// beacon signals" is a claim about a request that must NOT be made, and
/// only a record of what WAS requested can check it. Returning it costs
/// nothing for callers that ignore it.
fn drive_capture_rounds(
    resolver: Resolver,
    fixture: &ChainFixture,
    id: &str,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<String>>) {
    drive_capture_within(resolver, fixture, id, CAPTURE_ROUND_BOUND)
}

/// [`drive_capture_rounds`] with the round bound spelled out, so the
/// non-termination guard can be exercised without minting eight chained
/// beacon rotations to reach the real bound. It has no content: every
/// content round is answered not available.
fn drive_capture_within(
    resolver: Resolver,
    fixture: &ChainFixture,
    id: &str,
    max_rounds: usize,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<String>>) {
    drive_capture_with_store(resolver, fixture, &CasStore::empty(), id, max_rounds)
}

/// [`drive_capture_within`] answering the resolver's content rounds from
/// `store`, the way the client answers them from its content source: a
/// replayed vector fetches its genesis document, updates and CAS
/// Announcements by hash from its network's fixture store.
fn drive_capture_with_store(
    resolver: Resolver,
    fixture: &ChainFixture,
    store: &CasStore,
    id: &str,
    max_rounds: usize,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<String>>) {
    let mut rounds: Vec<Vec<String>> = Vec::new();
    let mut state = match resolver.resolve() {
        Ok(state) => state,
        Err(e) => return (Err(e), rounds),
    };

    loop {
        let (next_state, beacons) = match state {
            ResolverState::Resolved(result) => return (Ok(result), rounds),
            ResolverState::Requests(next_state, beacons) => (next_state, beacons),
            ResolverState::BlockRequests(next_state, requests) => {
                // An update proof carries `expires`: serve each
                // `/block/{hash}` body from the fixture's `blocks` map,
                // keyed by the body's own `id` the way the client does.
                let mut requested: Vec<String> = Vec::new();
                let mut mediantimes: HashMap<BlockHash, DateTime<Utc>> = HashMap::new();
                for req in &requests {
                    let hash = block_hash_from_block_uri(req.uri());
                    requested.push(format!("block/{hash}"));
                    let body = fixture.blocks.get(hash).unwrap_or_else(|| {
                        panic!(
                            "{id}: the resolver asked for block {hash} (an update proof \
                             carries `expires`) but the fixture holds no `/block/{hash}` \
                             body; re-run capture — `cargo run -p chain-capture -- capture \
                             --network {} --vector {id}`. Rounds so far: {rounds:?}",
                            fixture.network
                        )
                    });
                    let (block_hash, mediantime) = block_mediantime_from_fixture_body(body);
                    mediantimes.insert(block_hash, mediantime);
                }
                rounds.push(requested);
                state = match next_state.process_block_times(mediantimes).resolve() {
                    Ok(state) => state,
                    Err(e) => return (Err(e), rounds),
                };
                continue;
            }
            ResolverState::ContentRequests(next_state, hashes) => {
                // Only the requested hashes the store holds are answered:
                // an unrequested one is a driver error, and a requested
                // one the store lacks is not available. The round is not
                // a beacon round, so it is not logged.
                state = match next_state.process_content(store.answer(&hashes)).resolve() {
                    Ok(state) => state,
                    Err(e) => return (Err(e), rounds),
                };
                continue;
            }
        };

        if rounds.len() >= max_rounds {
            panic!(
                "{id}: the resolver was still requesting beacon signals after \
                 {max_rounds} round(s) and has not converged. Rounds so far: {rounds:?}"
            );
        }

        // Logged BEFORE anything is served, so the unrouted-address panic
        // below can print what this round asked for.
        let requested: Vec<String> = beacons
            .values()
            .flatten()
            .map(|req| address_from_txs_uri(req.uri()).to_string())
            .collect();
        rounds.push(requested);

        let mut responses: HashMap<String, Vec<Transaction>> = HashMap::new();
        for req in beacons.into_values().flatten() {
            let address = address_from_txs_uri(req.uri());
            let txs = fixture.addresses.get(address).unwrap_or_else(|| {
                panic!(
                    "{id}: no captured response for address {address}; re-run capture \
                     or add the address — `cargo run -p chain-capture -- capture \
                     --network {} --vector {id}`. Rounds so far: {rounds:?}",
                    fixture.network
                )
            });
            // A key present with an empty list IS a captured state and
            // is served as zero transactions; only an ABSENT key is a
            // failure, which is why the lookup above does not default.
            responses
                .entry(address.to_string())
                .or_default()
                .extend(txs.iter().cloned());
        }

        state = match next_state.process_responses(responses).resolve() {
            Ok(state) => state,
            Err(e) => return (Err(e), rounds),
        };
    }
}

/// Drive to a terminal state, discarding the round log.
///
/// Thin wrapper over [`drive_capture_rounds`] for the callers that only need
/// the result.
fn drive_to_resolved_from_capture(
    resolver: Resolver,
    fixture: &ChainFixture,
    id: &str,
) -> Result<ResolutionResult, Btcr2Error> {
    drive_capture_rounds(resolver, fixture, id).0
}

/// Drive a resolver FSM to its terminal state over a single batch of
/// Singleton-beacon transactions, mirroring `resolve_with_no_signals`'s
/// drive-to-terminal shape and surfacing any FSM error to the caller.
fn try_drive_to_resolved(
    resolver: Resolver,
    txs: Vec<Transaction>,
) -> Result<ResolutionResult, Btcr2Error> {
    try_drive_with_history(resolver, |requests| {
        history_under_first_request(requests, txs)
    })
}

/// [`try_drive_to_resolved`] with the first round's answer built by
/// `history` from that round's requests, for a test that serves a
/// transaction under a beacon it does not spend from on purpose.
fn try_drive_with_history(
    resolver: Resolver,
    history: impl FnOnce(&HashMap<BeaconType, Vec<esploda::Req>>) -> HashMap<String, Vec<Transaction>>,
) -> Result<ResolutionResult, Btcr2Error> {
    let ResolverState::Requests(next_state, requests) = resolver.resolve()? else {
        panic!("expected Requests from Init step");
    };
    let transactions = history(&requests);
    let mut state = next_state.process_responses(transactions).resolve()?;
    loop {
        match state {
            ResolverState::Resolved(result) => break Ok(result),
            ResolverState::Requests(next, _requests) => {
                state = next.process_responses(HashMap::new()).resolve()?;
            }
            ResolverState::ContentRequests(next, _hashes) => {
                state = next.process_content(HashMap::new()).resolve()?;
            }
            ResolverState::BlockRequests(..) => {
                panic!("unexpected block request: no update in this test carries proof.expires")
            }
        }
    }
}

/// [`try_drive_to_resolved`] for the callers that expect success.
fn drive_to_resolved(resolver: Resolver, txs: Vec<Transaction>) -> ResolutionResult {
    try_drive_to_resolved(resolver, txs)
        .expect("the resolver reaches a terminal state without error")
}

/// Guard (Task 1 anti-vacuity): the in-memory chain's FIRST update's
/// `source_hash` equals the locally-constructed initial document's `hash()`.
/// This is what makes the apply loop actually APPLY update1 rather than
/// reject it at the sourceHash check (resolve.md "Apply update" step 1) — the
/// precondition for every full-drive test of the topics to be
/// non-vacuous.
#[test]
fn chained_two_updates_chains_to_initial_doc() {
    let (initial, update1, update2) = chained_two_updates();
    assert_eq!(
        update1.source_hash,
        initial.hash().unwrap(),
        "update1.sourceHash must equal the locally-built initial doc hash"
    );
    assert_eq!(
        u64::from(update1.target_version_id),
        2,
        "update1 targets version 2"
    );
    assert_eq!(
        u64::from(update2.target_version_id),
        3,
        "update2 targets version 3"
    );
}

/// A block hash from a repeated byte, for tests that need signals in
/// distinct blocks.
fn block_hash_of(byte: u8) -> BlockHash {
    format!("{byte:02x}")
        .repeat(32)
        .parse()
        .expect("64 hex digits parse as a block hash")
}

/// Drive a resolver to its terminal state over one batch of
/// Singleton-beacon transactions, answering every block request from
/// `mediantimes` (a block the map does not hold is a test failure) and
/// returning the block hashes that were requested alongside the result.
fn try_drive_serving_blocks(
    resolver: Resolver,
    txs: Vec<Transaction>,
    mediantimes: &HashMap<BlockHash, DateTime<Utc>>,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<BlockHash>) {
    let mut requested = Vec::new();
    let mut state = match resolver.resolve() {
        Ok(state) => state,
        Err(e) => return (Err(e), requested),
    };
    let mut first_round = Some(txs);
    loop {
        state = match state {
            ResolverState::Resolved(result) => return (Ok(result), requested),
            ResolverState::Requests(next, requests) => {
                let transactions = match first_round.take() {
                    Some(txs) => history_under_first_request(&requests, txs),
                    None => HashMap::new(),
                };
                match next.process_responses(transactions).resolve() {
                    Ok(state) => state,
                    Err(e) => return (Err(e), requested),
                }
            }
            ResolverState::BlockRequests(next, requests) => {
                let mut answers = HashMap::new();
                for req in &requests {
                    let hash: BlockHash = block_hash_from_block_uri(req.uri())
                        .parse()
                        .expect("the request path carries a block hash");
                    let mediantime = *mediantimes.get(&hash).unwrap_or_else(|| {
                        panic!("the resolver asked for block {hash}, which this test did not stage")
                    });
                    requested.push(hash);
                    answers.insert(hash, mediantime);
                }
                match next.process_block_times(answers).resolve() {
                    Ok(state) => state,
                    Err(e) => return (Err(e), requested),
                }
            }
            ResolverState::ContentRequests(next, _hashes) => {
                match next.process_content(HashMap::new()).resolve() {
                    Ok(state) => state,
                    Err(e) => return (Err(e), requested),
                }
            }
        };
    }
}

/// A deactivating v2 in the sidecar, announced at height 100 and, on the
/// same beacon at height 110, `other` from `origin` (another update
/// targeting version 2, the same one again, or a later version): resolved
/// with no versionId.
fn resolve_deactivation_then(
    origin: Origin,
    other: &serde_json::Value,
) -> Result<ResolutionResult, Btcr2Error> {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let deactivate = Document::from(initial.clone())
        .deactivate(
            &vm_id,
            chain_secret_key(),
            NonZeroU64::new(2).expect("2 is non-zero"),
        )
        .expect("the deactivation constructs against the initial document");
    let signals = [(0, &deactivate.json, 100), (0, other, 110)];
    resolve_with_last_update_from(origin, &initial, test_options(), &signals).0
}

/// The DID `resolver_with` resolves.
fn qgpakaw4_did() -> Did {
    QGPAKAW4_DID
        .parse()
        .expect("the regtest k1 qgpakaw4 DID parses")
}

/// A resolver over the regtest k1 qgpakaw4 document whose sidecar's
/// `smtProofs` is `smt_proofs` (proof JSON, in sidecar order), read
/// through `SidecarData`: a proof whose `id` does not decode is counted as
/// ignored.
fn resolver_with_smt_proofs(smt_proofs: Vec<serde_json::Value>) -> Resolver {
    resolver_with(
        SidecarData::from_json_value(serde_json::json!({ "smtProofs": smt_proofs }))
            .expect("the SMT Proofs form sidecar data"),
        TEST_CHAIN_TIP,
    )
}

/// A Beacon Signal of `beacon_type` carrying `signal_bytes` at
/// `resolver`'s first beacon address (block height 1, the zero block hash
/// and txid), for unit tests that judge signals without a history.
fn beacon_signal(
    resolver: &Resolver,
    beacon_type: BeaconType,
    signal_bytes: Sha256Hash,
) -> NextSignal {
    NextSignal {
        beacon_type,
        beacon_address: first_beacon_address(resolver),
        signal_bytes,
        block_time: Utc::now(),
        block_height: 1,
        block_hash: zero_block_hash(),
        txid: Txid::all_zeros(),
    }
}

/// A pass over `signals` with no answers and nothing asked.
fn unanswered_pass(signals: Vec<NextSignal>) -> Pass {
    Pass {
        signals,
        answers: HashMap::new(),
        asked: HashSet::new(),
    }
}

/// A Beacon Signal and the sidecar JSON that decides it with no content.
struct HeldSignal {
    name: String,
    sidecar: serde_json::Value,
    beacon_type: BeaconType,
    signal_bytes: Sha256Hash,
    /// The code of the signal's error, when it fails.
    code: ErrorCode,
    /// How the detail of the signal's error begins, when it fails.
    detail: String,
}

impl HeldSignal {
    fn sidecar(&self) -> SidecarData {
        SidecarData::from_json_value(self.sidecar.clone())
            .unwrap_or_else(|e| panic!("{}: the sidecar parses: {e:?}", self.name))
    }
}

/// For each Beacon Type, a signal that announces `update` for `did`, with
/// `update` in the sidecar: its hash as Signal Bytes, a CAS Announcement
/// naming it, and an SMT Proof naming it.
fn signals_naming_a_held_update(did: &Did, update: &serde_json::Value) -> Vec<HeldSignal> {
    let hash = crate::jcs::hash(update).expect("the update hashes");
    let did_text = did.encode().to_string();
    let announcement = announcement_naming(&did_text, hash);
    let tree = honest_cohort(did, Some(hash.as_bytes()));
    [
        (
            BeaconType::Singleton,
            hash,
            serde_json::json!({ "updates": [update] }),
        ),
        (
            BeaconType::Cas,
            announcement.json_document_hash(),
            serde_json::json!({ "updates": [update], "casUpdates": [announcement.as_ref()] }),
        ),
        (
            BeaconType::SparseMerkleTree,
            tree.root_hash(),
            serde_json::json!({ "updates": [update], "smtProofs": [tree.proof(did)] }),
        ),
    ]
    .into_iter()
    .map(|(beacon_type, signal_bytes, sidecar)| HeldSignal {
        name: format!("{beacon_type:?}"),
        sidecar,
        beacon_type,
        signal_bytes,
        code: ErrorCode::InvalidDidUpdate,
        detail: format!("update_hash={}: ", hex::encode(hash.as_bytes())),
    })
    .collect()
}

/// Signals whose sidecar data alone makes them INVALID_DID_UPDATE for
/// `did`: of each Beacon Type, one per entry refused at the match
/// ([`entries_refused_at_the_match`] of `update`).
fn signals_the_sidecar_shows_fail(did: &Did, update: &Update) -> Vec<HeldSignal> {
    entries_refused_at_the_match(update)
        .into_iter()
        .flat_map(|(entry, cause)| {
            signals_naming_a_held_update(did, &entry)
                .into_iter()
                .map(move |case| HeldSignal {
                    name: format!("{}: {cause}", case.name),
                    ..case
                })
        })
        .collect()
}

/// A CAS signal announcing `announcement`, which the sidecar holds beside
/// `update`.
fn held_announcement_signal(
    name: &str,
    announcement: &serde_json::Value,
    update: &Update,
) -> HeldSignal {
    let (hash, _) = as_content(announcement);
    HeldSignal {
        name: name.to_owned(),
        sidecar: serde_json::json!({
            "updates": [update.json],
            "casUpdates": [announcement],
        }),
        beacon_type: BeaconType::Cas,
        signal_bytes: hash,
        code: ErrorCode::InvalidDidUpdate,
        detail: format!("map_update_hash={}: ", hex::encode(hash.as_bytes())),
    }
}

// ──────────────────────────────────────────────────────────────────────
// Captured-chain replay: serving the resolver's OWN request URIs from the
// bodies a capture recorded, keyed on the beacon address.
// ──────────────────────────────────────────────────────────────────────

/// A mutinynet address none of the three deterministically generated
/// beacons uses, so a rotation onto it is observable as a NEW request in a
/// SECOND round. Lifted from a committed mutinynet capture, so it is a real
/// address of the right network rather than a hand-assembled string.
const ROTATED_BEACON_ADDRESS: &str = "tb1q7mss0haz2pjzh6kry4ythrat3mpk4rj5hhgy4l";

/// A second testnet-family address, distinct from the genesis beacons and
/// from [`ROTATED_BEACON_ADDRESS`], for a beacon introduced by a later
/// update than the one that introduced the rotated beacon (the BIP 173
/// P2WPKH test vector).
const SECOND_ROTATED_BEACON_ADDRESS: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

fn test_uri(uri: &str) -> esploda::http::Uri {
    uri.parse().expect("a valid test URI")
}

/// The beacon addresses a document declares, in document order — which is
/// the order the FSM emits its requests in.
fn chain_beacon_addresses(initial: &InitialDocument) -> Vec<String> {
    let mut addresses = Vec::new();
    for beacon in &initial.fields.service {
        addresses.push(beacon.address().to_string());
    }
    addresses
}

/// The first beacon `initial` declares: the address the single-batch
/// drivers (`drive_to_resolved`, `try_drive_to_resolved`) serve every
/// transaction under, so the beacon a synthetic signal there spends from.
fn chain_first_beacon(initial: &InitialDocument) -> String {
    chain_beacon_addresses(initial)[0].clone()
}

/// A [`ChainFixture`] holding exactly the given captured address responses.
///
/// Built directly rather than read off disk: its users pin the pump's
/// ROUTING, and their bodies come from `confirmed_signal_tx`, whose
/// `Transaction` values a JSON envelope would have to round-trip through a
/// serializer the type does not provide. `signals` stays empty because the
/// pump never reads it — `read_chain_fixture` is what re-derives it.
fn capture_fixture(addresses: Vec<(&str, Vec<Transaction>)>) -> ChainFixture {
    ChainFixture {
        vector: "mutinynet/k1/synthetic".to_string(),
        endpoint: "http://localhost:3000".to_string(),
        network: "mutinynet".to_string(),
        tip_height: 900,
        signals: Vec::new(),
        addresses: addresses
            .into_iter()
            .map(|(address, txs)| (address.to_string(), txs))
            .collect(),
        did: None,
        sidecar: None,
        expected: None,
        blocks: BTreeMap::new(),
    }
}

/// A patch that APPENDS a Singleton beacon at [`ROTATED_BEACON_ADDRESS`] —
/// the beacon-set change that forces the resolver into a second request
/// round (every address is queried once, so an unchanged beacon set
/// resolves after the first round).
fn chain_beacon_rotation_patch(did: &crate::identifier::Did) -> json_patch::Patch {
    chain_beacon_addition_patch(did, "rotatedBeacon", ROTATED_BEACON_ADDRESS)
}

/// A patch that APPENDS a Singleton beacon with service id
/// `{did}#{fragment}` at `address`.
fn chain_beacon_addition_patch(
    did: &crate::identifier::Did,
    fragment: &str,
    address: &str,
) -> json_patch::Patch {
    chain_typed_beacon_addition_patch(did, "SingletonBeacon", fragment, address)
}

/// A patch that APPENDS a beacon of service type `ty` (its wire name,
/// e.g. `"SMTBeacon"`) with service id `{did}#{fragment}` at `address`.
fn chain_typed_beacon_addition_patch(
    did: &crate::identifier::Did,
    ty: &str,
    fragment: &str,
    address: &str,
) -> json_patch::Patch {
    serde_json::from_value(serde_json::json!([
        {"op": "add", "path": "/service/-", "value": {
            "id": format!("{}#{fragment}", did.encode()),
            "type": ty,
            "serviceEndpoint": format!("bitcoin:{address}"),
        }}
    ]))
    .expect("the beacon addition patch is a valid RFC 6902 op array")
}

/// The initial document plus a signed v2 update that APPENDS a Singleton
/// beacon at [`ROTATED_BEACON_ADDRESS`] — the beacon-set change that forces
/// the resolver into a second request round.
fn chained_beacon_rotation() -> (InitialDocument, Update) {
    use crate::document::Document;

    let (did, initial) = chain_initial_document();
    let document = Document::from(initial.clone());
    let vm_id = format!("{}#initialKey", did.encode());
    let patch = chain_beacon_rotation_patch(&did);

    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update = document
        .construct_signed_update(patch, v2, &vm_id, chain_secret_key())
        .expect("the rotation update constructs against the initial document");

    (initial, update)
}

/// The initial document plus a signed v2 update that both APPENDS a
/// Singleton beacon at [`ROTATED_BEACON_ADDRESS`] and sets `deactivated`.
fn chained_deactivation_adding_a_beacon() -> (InitialDocument, Update) {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let patch: json_patch::Patch = serde_json::from_value(serde_json::json!([
        {"op": "add", "path": "/service/-", "value": {
            "id": format!("{}#rotatedBeacon", did.encode()),
            "type": "SingletonBeacon",
            "serviceEndpoint": format!("bitcoin:{ROTATED_BEACON_ADDRESS}"),
        }},
        {"op": "add", "path": "/deactivated", "value": true}
    ]))
    .expect("the deactivating patch is a valid RFC 6902 op array");
    let update = Document::from(initial.clone())
        .construct_signed_update(
            patch,
            NonZeroU64::new(2).expect("2 is non-zero"),
            &vm_id,
            chain_secret_key(),
        )
        .expect("the deactivating update constructs against the initial document");
    (initial, update)
}

/// A capture fixture serving `genesis_first` under the first genesis
/// beacon, nothing under the other genesis beacons, and `extra` as given.
fn genesis_capture_fixture(
    initial: &InitialDocument,
    genesis_first: Vec<Transaction>,
    extra: Vec<(&str, Vec<Transaction>)>,
) -> ChainFixture {
    let addresses = chain_beacon_addresses(initial);
    let mut served: Vec<(&str, Vec<Transaction>)> = vec![(addresses[0].as_str(), genesis_first)];
    served.extend(addresses[1..].iter().map(|a| (a.as_str(), Vec::new())));
    served.extend(extra);
    capture_fixture(served)
}

/// The initial document plus three chained signed updates: v2 APPENDS a
/// Singleton beacon at [`ROTATED_BEACON_ADDRESS`], v3 and v4 are benign.
/// Announcing v3 from the added beacon and v4 from a genesis beacon is the
/// history that only resolves if the beacon set is re-checked after every
/// applied update rather than after every batch.
fn chained_rotation_then_two_more() -> (InitialDocument, Update, Update, Update) {
    use crate::document::Document;

    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());

    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update_v2 = Document::from(initial.clone())
        .construct_signed_update(
            chain_beacon_rotation_patch(&did),
            v2,
            &vm_id,
            chain_secret_key(),
        )
        .expect("the rotation update constructs against the initial document");

    let mut after_v2 = initial.clone();
    after_v2
        .apply_update(&update_v2, &AnnouncingBlock::fixed())
        .expect("the rotation update applies to the initial document");

    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let update_v3 = Document::from(after_v2.clone())
        .construct_signed_update(chain_benign_patch(3), v3, &vm_id, chain_secret_key())
        .expect("update #3 constructs against the post-rotation document");

    let mut after_v3 = after_v2;
    after_v3
        .apply_update(&update_v3, &AnnouncingBlock::fixed())
        .expect("update #3 applies to the post-rotation document");

    let v4 = NonZeroU64::new(4).expect("4 is non-zero");
    let update_v4 = Document::from(after_v3)
        .construct_signed_update(chain_benign_patch(4), v4, &vm_id, chain_secret_key())
        .expect("update #4 constructs against the post-update-3 document");

    (initial, update_v2, update_v3, update_v4)
}

/// A patch that REMOVES the first genesis beacon (A, `/service/0`) and
/// adds nothing: the beacon set shrinks, so no second round is forced and
/// A's later tuples are judged in the SAME pool that removed A.
fn chain_beacon_removal_patch() -> json_patch::Patch {
    serde_json::from_value(serde_json::json!([
        {"op": "remove", "path": "/service/0"}
    ]))
    .expect("the removal patch is a valid RFC 6902 op array")
}

/// The initial document plus two chained signed updates: v2 REMOVES
/// genesis beacon A (adds nothing), v3 is benign against the two-beacon
/// document.
fn chained_removal_then_one_more() -> (InitialDocument, Update, Update) {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());

    let v2 = NonZeroU64::new(2).expect("2 is non-zero");
    let update_v2 = Document::from(initial.clone())
        .construct_signed_update(chain_beacon_removal_patch(), v2, &vm_id, chain_secret_key())
        .expect("the removal update constructs against the initial document");

    let mut after_v2 = initial.clone();
    after_v2
        .apply_update(&update_v2, &AnnouncingBlock::fixed())
        .expect("the removal update applies to the initial document");

    let v3 = NonZeroU64::new(3).expect("3 is non-zero");
    let update_v3 = Document::from(after_v2)
        .construct_signed_update(chain_benign_patch(3), v3, &vm_id, chain_secret_key())
        .expect("update #3 constructs against the post-removal document");

    (initial, update_v2, update_v3)
}

/// The `status` JSON of a transaction confirmed at `block_height`.
fn confirmed_status(block_height: u32, block_time: i64) -> serde_json::Value {
    serde_json::json!({
        "confirmed": true,
        "block_height": block_height,
        "block_hash": "00".repeat(32),
        "block_time": block_time,
    })
}

/// A confirmed payment from `payer` to `beacon` whose last output is
/// `OP_RETURN <signal_bytes>`: shaped like a Beacon Signal and listed in
/// the beacon's history, but spending from `payer`, not from the beacon.
fn payment_to_beacon_tx(
    beacon: &str,
    signal_bytes: [u8; 32],
    block_height: u32,
    block_time: i64,
    txid_seed: u8,
    payer: &str,
) -> Transaction {
    synthetic_tx(
        &format!("{txid_seed:02x}").repeat(32),
        vec![beacon_input(payer)],
        &[
            script_hex(beacon),
            // The payer's input deliberately does not spend from the beacon: this is someone else's payment.
            format!("6a20{}", hex::encode(signal_bytes)),
        ],
        confirmed_status(block_height, block_time),
    )
}

/// Drive a resolver to its terminal state, serving `txs` as the history
/// of the first beacon the first round requests and every later beacon
/// round empty, and answering every content round from `content` (only
/// the hashes the round requested; a requested hash `content` lacks is
/// left out, i.e. not available). Returns the content rounds seen. A
/// block request is a test failure.
fn drive_answering_content(
    resolver: Resolver,
    txs: Vec<Transaction>,
    content: &HashMap<Sha256Hash, Vec<u8>>,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
    let mut rounds = Vec::new();
    let mut first_round = Some(txs);
    let mut state = match resolver.resolve() {
        Ok(state) => state,
        Err(e) => return (Err(e), rounds),
    };
    loop {
        let next = match state {
            ResolverState::Resolved(result) => return (Ok(result), rounds),
            ResolverState::Requests(next, requests) => {
                let histories = match first_round.take() {
                    Some(txs) => history_under_first_request(&requests, txs),
                    None => HashMap::new(),
                };
                next.process_responses(histories)
            }
            ResolverState::ContentRequests(next, hashes) => {
                let answer = hashes
                    .iter()
                    .filter_map(|hash| content.get(hash).map(|bytes| (*hash, bytes.clone())))
                    .collect();
                rounds.push(hashes);
                next.process_content(answer)
            }
            ResolverState::BlockRequests(..) => {
                panic!("unexpected block request: no update in this test carries proof.expires")
            }
        };
        state = match next.resolve() {
            Ok(state) => state,
            Err(e) => return (Err(e), rounds),
        };
    }
}

/// A resolver over `initial` with no sidecar updates.
fn resolver_without_updates(initial: InitialDocument) -> Resolver {
    Resolver::new(initial, test_options()).expect("the options are valid")
}

/// The chain DID's initial document, U1 adding an SMT beacon at
/// [`ROTATED_BEACON_ADDRESS`] by patch (so the beacon keeps its type once
/// U1 applies, unlike a [`retype_beacon`]), and U2 constructed against
/// the post-U1 document.
fn chained_smt_beacon_addition() -> (crate::identifier::Did, InitialDocument, Update, Update) {
    let (did, initial) = chain_initial_document();
    let vm_id = format!("{}#initialKey", did.encode());
    let u1 = Document::from(initial.clone())
        .construct_signed_update(
            chain_typed_beacon_addition_patch(
                &did,
                "SMTBeacon",
                "smtBeacon",
                ROTATED_BEACON_ADDRESS,
            ),
            NonZeroU64::new(2).expect("2 is non-zero"),
            &vm_id,
            chain_secret_key(),
        )
        .expect("the update adding an SMT beacon constructs");
    let mut after_u1 = initial.clone();
    after_u1
        .apply_update(&u1, &AnnouncingBlock::fixed())
        .expect("the update adding an SMT beacon applies");
    let u2 = Document::from(after_u1)
        .construct_signed_update(
            chain_benign_patch(3),
            NonZeroU64::new(3).expect("3 is non-zero"),
            &vm_id,
            chain_secret_key(),
        )
        .expect("the second update constructs against the post-U1 document");
    (did, initial, u1, u2)
}

/// The JCS bytes of `update`: what a content store holds under its
/// `update_hash`.
fn jcs_bytes(update: &Update) -> Vec<u8> {
    crate::jcs::canonicalize(&update.json)
        .expect("a signed update canonicalizes")
        .into_bytes()
}

/// The SHA-256 of `bytes`: the hash a content store keys them under.
fn sha256_of(bytes: &[u8]) -> Sha256Hash {
    Sha256Hash::from(<[u8; 32]>::from(sha2::Sha256::digest(bytes)))
}

/// Resolve over `chained_two_updates`'s initial document with an empty
/// sidecar and one signal announcing `hash`, answering the content round
/// with `bytes` under `hash`.
fn answer_one_signal(
    hash: Sha256Hash,
    bytes: Vec<u8>,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
    let (initial, _v2, _v3) = chained_two_updates();
    let tx = confirmed_signal_tx(
        hash,
        100,
        1_700_000_000,
        0xe1,
        &chain_first_beacon(&initial),
    );
    drive_answering_content(
        resolver_without_updates(initial),
        vec![tx],
        &HashMap::from([(hash, bytes)]),
    )
}

/// Answer a signal announcing the SHA-256 of `bytes` with `bytes`, so
/// the raw hash check passes and what follows is judged, and return the
/// error.
pub(crate) fn judged_content_error(bytes: &[u8]) -> (Sha256Hash, Btcr2Error) {
    let hash = sha256_of(bytes);
    let (result, rounds) = answer_one_signal(hash, bytes.to_vec());
    assert_eq!(rounds, vec![vec![hash]]);
    (hash, result.expect_err("the supplied content is refused"))
}

/// An `INVALID_DID_UPDATE` whose detail names the requested hash and
/// contains `phrase`, which only one raise site writes.
fn assert_invalid_did_update(hash: Sha256Hash, err: &Btcr2Error, phrase: &str) {
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    let detail = err.detail();
    assert!(
        detail.starts_with(&format!("update_hash={}: ", hex::encode(hash.as_bytes()))),
        "the detail names the requested hash: {detail}"
    );
    assert!(detail.contains(phrase), "expected {phrase:?} in: {detail}");
}

/// Asserts `err` is the refusal at Apply of the announced update `json`:
/// the hash that names it, the full parser's reason as the cause, and the
/// text of both in the rendered detail.
fn assert_refused_when_applied(json: &serde_json::Value, err: &Btcr2Error, label: &str) {
    let hash = crate::jcs::hash(json).expect("the update hashes");
    assert_invalid_did_update(hash, err, "the update is invalid");
    let parser = Update::from_json_value(json.clone()).expect_err(label);
    // The parser gives a patch over the limit in its detail, any other
    // reason as its source.
    let reason = parser.rendered_detail();
    let reason = reason
        .strip_prefix("the update is invalid: ")
        .unwrap_or(&reason);
    assert_eq!(
        err.rendered_detail(),
        format!(
            "update_hash={}: the update is invalid: {reason}",
            hex::encode(hash.as_bytes())
        ),
        "{label}"
    );
    assert!(std::error::Error::source(err).is_some(), "{label}: {err:?}");
}

/// `update` with one member the resolver reads only at Apply malformed, a
/// named row per fault, each label starting with its member. The full parser
/// refuses every row.
fn with_each_apply_member_malformed(update: &Update) -> Vec<(&'static str, serde_json::Value)> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let operation = serde_json::json!({"op": "test", "path": "/id", "value": 1});
    let too_many = vec![operation; crate::limits::MAX_PATCH_OPERATIONS + 1];
    let short_hash = URL_SAFE_NO_PAD.encode([0x5a; 31]);
    let mut unsigned_proof = update.json["proof"].clone();
    unsigned_proof
        .as_object_mut()
        .expect("a proof is an object")
        .remove("proofValue")
        .expect("a signed update's proof has a proofValue");
    [
        ("sourceHash", "sourceHash", serde_json::json!("not a hash=")),
        ("targetHash", "targetHash", serde_json::json!(7)),
        ("proof", "proof", serde_json::json!({})),
        ("patch", "patch", serde_json::json!({"op": "remove"})),
        ("patch over the limit", "patch", serde_json::json!(too_many)),
        (
            "sourceHash not a string",
            "sourceHash",
            serde_json::json!(7),
        ),
        (
            "targetHash of 31 bytes",
            "targetHash",
            serde_json::json!(short_hash),
        ),
        ("proof without proofValue", "proof", unsigned_proof),
        (
            "patch with an array-form operation",
            "patch",
            serde_json::json!([["remove", "/service/0"]]),
        ),
    ]
    .into_iter()
    .map(|(label, member, malformed)| {
        let mut json = update.json.clone();
        json[member] = malformed;
        Update::from_json_value(json.clone())
            .expect_err("the full parser refuses the malformed member");
        (label, json)
    })
    .collect()
}

/// `json`'s JSON Document Hash and the JCS bytes a content store holds
/// under it.
fn as_content(json: &serde_json::Value) -> (Sha256Hash, Vec<u8>) {
    let bytes = crate::jcs::canonicalize(json)
        .expect("the update canonicalizes")
        .into_bytes();
    (sha256_of(&bytes), bytes)
}

/// Where a resolution finds an update: both origins behave alike.
#[derive(Clone, Copy, Debug)]
enum Origin {
    Sidecar,
    Content,
}

/// Resolve `initial` under `options` with one confirmed signal of a
/// Singleton beacon per `(beacon index, update, block height)`, each in
/// its own block. The sidecar holds every update except the last, which
/// comes from `origin`; one from content is asked for alone, in one round.
/// Returns the result and the heights of the blocks requested; a block's
/// mediantime is `1_700_000_000` plus its height.
fn resolve_with_last_update_from(
    origin: Origin,
    initial: &InitialDocument,
    options: ResolutionOptions,
    signals: &[(usize, &serde_json::Value, u32)],
) -> (Result<ResolutionResult, Btcr2Error>, Vec<u32>) {
    let mut updates: Vec<&serde_json::Value> = signals.iter().map(|(_, json, _)| *json).collect();
    let mut content = HashMap::new();
    let mut expected_rounds = Vec::new();
    if let Origin::Content = origin {
        let (hash, bytes) = as_content(updates.pop().expect("a last update"));
        content.insert(hash, bytes);
        expected_rounds.push(vec![hash]);
    }
    let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
        .expect("the sidecar parses");
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..options
    };
    let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");

    let addresses = chain_beacon_addresses(initial);
    let mut histories: HashMap<String, Vec<Transaction>> = HashMap::new();
    let mut heights = HashMap::new();
    for (seed, &(index, json, height)) in (0x40u8..).zip(signals) {
        let tx = confirmed_signal_tx_in_block(
            as_content(json).0,
            height,
            1_700_000_000 + i64::from(height),
            &format!("{seed:02x}").repeat(32),
            seed,
            &addresses[index],
        );
        heights.insert(block_hash_of(seed), height);
        histories
            .entry(addresses[index].clone())
            .or_default()
            .push(tx);
    }
    let mut requested = Vec::new();
    let (result, rounds) = drive_histories_answering(resolver, histories, &content, |block| {
        let height = heights[&block];
        requested.push(height);
        ts(1_700_000_000 + i64::from(height))
    });
    assert_eq!(rounds, expected_rounds, "{origin:?}: the content rounds");
    requested.sort_unstable();
    (result, requested)
}

/// `with` is the same resolution as `without`: document and metadata.
fn assert_same_resolution(with: &ResolutionResult, without: &ResolutionResult, label: &str) {
    assert_eq!(with.document, without.document, "{label}");
    assert_eq!(
        serde_json::to_value(&with.document_metadata).expect("metadata serializes"),
        serde_json::to_value(&without.document_metadata).expect("metadata serializes"),
        "{label}"
    );
}

/// Sidecar `updates` entries that are not updates a signal can announce:
/// not a JSON object, no readable `targetVersionId`, or an integer no
/// double holds. Each comes with the text its refusal's cause contains.
fn entries_refused_at_the_match(update: &Update) -> Vec<(serde_json::Value, &'static str)> {
    let mut inexact = update.json.clone();
    inexact["patch"][0]["value"] = serde_json::json!(9_007_199_254_740_993u64);
    let mut text_version = update.json.clone();
    text_version["targetVersionId"] = serde_json::json!("2");
    vec![
        (serde_json::json!(1), "the update is not a JSON object"),
        (serde_json::json!(null), "the update is not a JSON object"),
        (serde_json::json!("x"), "the update is not a JSON object"),
        (serde_json::json!({}), "a member of the update is missing"),
        (text_version, "a member of the update is missing"),
        (inexact, "the integer 9007199254740993"),
    ]
}

/// Drive a resolver to its terminal state, serving each requested
/// address the history `histories` holds for it (an address it lacks is
/// an empty history) and answering every content round from `content`
/// (only the requested hashes). Returns the content rounds seen. A block
/// request is a test failure.
fn drive_histories_answering_content(
    resolver: Resolver,
    histories: HashMap<String, Vec<Transaction>>,
    content: &HashMap<Sha256Hash, Vec<u8>>,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
    drive_histories_answering(resolver, histories, content, |block| {
        panic!("unexpected request for block {block}: no update in this test carries proof.expires")
    })
}

/// [`drive_histories_answering_content`], answering each requested block
/// with `mediantime` of its hash.
fn drive_histories_answering(
    resolver: Resolver,
    mut histories: HashMap<String, Vec<Transaction>>,
    content: &HashMap<Sha256Hash, Vec<u8>>,
    mut mediantime: impl FnMut(BlockHash) -> DateTime<Utc>,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
    let mut rounds = Vec::new();
    let mut state = match resolver.resolve() {
        Ok(state) => state,
        Err(e) => return (Err(e), rounds),
    };
    loop {
        let next = match state {
            ResolverState::Resolved(result) => return (Ok(result), rounds),
            ResolverState::Requests(next, requests) => {
                let served = requests
                    .values()
                    .flatten()
                    .map(|req| {
                        let address = address_from_txs_uri(req.uri()).to_string();
                        let txs = histories.remove(&address).unwrap_or_default();
                        (address, txs)
                    })
                    .collect();
                next.process_responses(served)
            }
            ResolverState::ContentRequests(next, hashes) => {
                let answer = hashes
                    .iter()
                    .filter_map(|hash| content.get(hash).map(|bytes| (*hash, bytes.clone())))
                    .collect();
                rounds.push(hashes);
                next.process_content(answer)
            }
            ResolverState::BlockRequests(next, requests) => {
                let answers = requests
                    .iter()
                    .map(|req| {
                        let block = block_hash_from_block_uri(req.uri())
                            .parse()
                            .expect("the request path carries a block hash");
                        (block, mediantime(block))
                    })
                    .collect();
                state = match next.process_block_times(answers).resolve() {
                    Ok(state) => state,
                    Err(e) => return (Err(e), rounds),
                };
                continue;
            }
        };
        state = match next.resolve() {
            Ok(state) => state,
            Err(e) => return (Err(e), rounds),
        };
    }
}

/// Retype the beacon at `index` (0 is the first the document declares)
/// as a beacon of type `ty`.
///
/// This changes the typed `fields` only. The document's `json_data`
/// still declares the beacon's original type, and applying an update
/// re-parses `fields` from `json_data`, so the retype holds only within
/// the first Find Beacon Signals pass, before any update applies; a test
/// whose retyped beacon's signal is found in a later pass would run it
/// under the original type. `json_data` is deliberately not retyped: the
/// document is a k1 DID's, whose genesis document the resolver rebuilds
/// from the key, and changing `json_data` breaks update 1's `sourceHash`
/// (see `chained_two_updates`). Every test using it finds all its retyped
/// beacons' signals in the first pass; a beacon that must keep its type
/// past an applied update is added by a patch instead
/// (`chain_typed_beacon_addition_patch`).
fn retype_beacon(resolver: &mut Resolver, index: usize, ty: BeaconType) {
    let service = &mut resolver.doc_mut().fields.service;
    service[index].ty = ty;
}

/// A CAS Announcement naming `update_hash` for `did` alone.
fn announcement_naming(did: &str, update_hash: Sha256Hash) -> CasAnnouncement {
    let value = serde_json::json!({ did: update_hash });
    CasAnnouncement::from_json_value(value).expect("a DID and a hash form an announcement")
}

/// Resolve `initial` with `sidecar`, the beacons at `retyped` given those
/// types (see [`retype_beacon`]), and one confirmed signal per
/// `(beacon index, signal bytes, block height)` in the history of that
/// beacon, answering every content round from `content`. Returns the
/// result and the content rounds seen.
fn drive_beacon_signals(
    initial: InitialDocument,
    sidecar: Option<SidecarData>,
    retyped: &[(usize, BeaconType)],
    signals: &[(usize, Sha256Hash, u32)],
    content: &HashMap<Sha256Hash, Vec<u8>>,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
    let addresses = chain_beacon_addresses(&initial);
    let options = ResolutionOptions {
        sidecar_data: sidecar,
        ..test_options()
    };
    let mut resolver = Resolver::new(initial, options).expect("the options are valid");
    for &(index, ty) in retyped {
        retype_beacon(&mut resolver, index, ty);
    }
    let mut histories: HashMap<String, Vec<Transaction>> = HashMap::new();
    for (seed, &(index, hash, height)) in (0x40u8..).zip(signals) {
        let tx = confirmed_signal_tx(
            hash,
            height,
            1_700_000_000 + i64::from(height),
            seed,
            &addresses[index],
        );
        histories
            .entry(addresses[index].clone())
            .or_default()
            .push(tx);
    }
    drive_histories_answering_content(resolver, histories, content)
}

/// Resolve `initial` with `sidecar` and one confirmed signal of its first
/// beacon announcing `hash`; no content is available.
pub(crate) fn resolve_with_announced(
    initial: &InitialDocument,
    sidecar: SidecarData,
    hash: Sha256Hash,
) -> Result<ResolutionResult, Btcr2Error> {
    let (result, rounds) = drive_beacon_signals(
        initial.clone(),
        Some(sidecar),
        &[],
        &[(0, hash, 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "the sidecar holds the hash: {rounds:?}");
    result
}

/// The DID `chained_two_updates` builds its documents for.
fn chained_did(initial: &InitialDocument) -> String {
    initial.fields.id.encode().to_string()
}

/// Resolve over `chained_two_updates`'s initial document, its first
/// beacon a CAS Beacon, with no sidecar and one CAS signal carrying
/// `map_update_hash`, answering the content round with `bytes` under it.
fn answer_one_cas_signal(
    map_update_hash: Sha256Hash,
    bytes: Vec<u8>,
) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
    let (initial, _v2, _v3) = chained_two_updates();
    drive_beacon_signals(
        initial,
        None,
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::from([(map_update_hash, bytes)]),
    )
}

/// Answer a CAS signal carrying the SHA-256 of `bytes` with `bytes`, so
/// the raw hash check passes and what follows is judged, and return the
/// error.
pub(crate) fn judged_cas_content_error(bytes: &[u8]) -> (Sha256Hash, Btcr2Error) {
    let hash = sha256_of(bytes);
    let (result, rounds) = answer_one_cas_signal(hash, bytes.to_vec());
    assert_eq!(rounds, vec![vec![hash]]);
    (
        hash,
        result.expect_err("the supplied announcement is refused"),
    )
}

/// Values that are not an update hash, each named, with the refusal of an
/// entry of a CAS Announcement keyed by `did` that holds it. The three
/// base64url forms are of `update_hash`, so a lenient decoder would read
/// two of them as that hash.
fn malformed_entries(
    did: &Did,
    update_hash: Sha256Hash,
) -> Vec<(&'static str, serde_json::Value, CasAnnouncementError)> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let name = || did.encode().to_string();
    let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let mut entries = vec![
        (
            "a number",
            serde_json::json!(1),
            CasAnnouncementError::NotAString { name: name() },
        ),
        (
            "31 bytes",
            encode(&update_hash.as_bytes()[..31]).into(),
            CasAnnouncementError::WrongLength {
                name: name(),
                len: 31,
            },
        ),
    ];
    entries.extend(
        non_canonical_base64url(&encode(update_hash.as_bytes())).map(|(form, text)| {
            (
                form,
                text.into(),
                CasAnnouncementError::NotBase64url { name: name() },
            )
        }),
    );
    entries
}

/// The `casUpdates` entries, each named, that are INVALID_DID_UPDATE for
/// `did` when a signal announces them (resolve.md:174), with the refusal:
/// values that are not a JSON object, and the announcements whose entry for
/// `did` is malformed ([`malformed_entries`]).
fn malformed_announcements(
    did: &Did,
    update_hash: Sha256Hash,
) -> Vec<(&'static str, serde_json::Value, CasAnnouncementError)> {
    let not_objects = [
        ("a number for the announcement", serde_json::json!(1)),
        ("null for the announcement", serde_json::json!(null)),
        ("an array for the announcement", serde_json::json!([])),
    ]
    .map(|(name, json)| (name, json, CasAnnouncementError::NotAnObject));
    let bad_entries = malformed_entries(did, update_hash)
        .into_iter()
        .map(|(name, entry, reason)| (name, serde_json::json!({ did.encode(): entry }), reason));
    not_objects.into_iter().chain(bad_entries).collect()
}

/// `hashes` sorted by their bytes: the order of one content round.
fn byte_order(mut hashes: Vec<Sha256Hash>) -> Vec<Sha256Hash> {
    hashes.sort_by_key(|hash| *hash.as_bytes());
    hashes
}

/// The `MISSING_UPDATE_DATA` detail for an SMT root no sidecar proof has
/// as its id, with no proof ignored.
fn no_smt_proof_detail(root: Sha256Hash) -> String {
    format!(
        "smt_root={}: no SMT Proof in the sidecar has this id",
        hex::encode(root.as_bytes())
    )
}
