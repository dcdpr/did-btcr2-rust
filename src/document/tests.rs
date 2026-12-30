//! The document's tests, by topic, and the helpers the topics share.

use super::did_url::remove_dot_segments;
use super::genesis::{genesis_not_supplied, replace_text};
use super::resolution::{SmtProofEntry, build_update_lookup_table};
use super::signed_update::{apply_patch_bounded, assemble_signed_update, decode_invoking_multikey};
use super::*;
use crate::aggregate::{CasAnnouncement, CasUpdatesEntry};
use crate::cryptosuite::CryptoSuite;
use crate::error::ErrorCode;
use crate::identifier::{DidVersion, IdType, Network, Sha256Hash};
use crate::key::{PublicKeyExt as _, SecretKey};
use crate::smt::SmtProof;
use crate::test_vectors::read_vendor_copy;
use crate::update::{AnnouncedUpdate, UPDATE_CONTEXT, UnsecuredUpdate, Update, UpdateEntry};
use crate::verification::{EmbeddedVerificationMethod, VerificationMethodId};
use crate::zcap::derive_root_capability;
use crate::zcap::proof::{CryptoSuiteName, ProofInner, ProofPurpose, ProofType};
use chrono::{DateTime, Utc};
use esploda::bitcoin::Address;
use json_patch::Patch;
use secp256k1::Secp256k1;
use serde_json::json;
use std::collections::HashMap;
use std::num::NonZeroU64;

mod ambiguous_methods;
mod beacons;
mod causes_and_numbers;
mod did_urls;
mod genesis;
mod metadata;
mod parsing;
mod patch_bounds;
mod repeated_items;
mod round_trips;
mod sidecar;
mod signed_updates;
mod supplied_genesis;
mod text_bounds;
mod update_format;
mod update_proofs;
mod verification_methods;

impl Did {
    fn hash_unchecked(&self) -> Sha256Hash {
        match self.components().id_type() {
            IdType::Key(_) => unreachable!(), // todo: parse don't validate
            IdType::External(hash) => hash,
        }
    }
}

impl InitialDocument {
    /// The sidecar path of an x1 DID alone, before the document bounds:
    /// the genesis document the sidecar supplies, judged, or the
    /// `MISSING_GENESIS_DOCUMENT` [`InitialDocument::from_did`] raises
    /// when it holds none.
    fn resolve_external(
        did: &Did,
        hash: Sha256Hash,
        resolution_options: &ResolutionOptions,
    ) -> Result<Self, Btcr2Error> {
        Self::external_genesis(did, hash, resolution_options)?
            .ok_or_else(|| genesis_not_supplied(hash))
    }
}

/// The first error of type `E` in `err`'s source chain, for a test that
/// checks which check refused a document.
fn cause_of<E: std::error::Error + 'static>(err: &Btcr2Error) -> Option<&E> {
    std::iter::successors(std::error::Error::source(err), |e| e.source())
        .find_map(|e| e.downcast_ref::<E>())
}

/// The member error behind a document parser's error. Panics when the
/// chain holds none: the document failed some other way.
fn json_cause(err: &Btcr2Error) -> &json_tools::JsonError {
    cause_of(err).unwrap_or_else(|| panic!("no member error behind {err:?}"))
}

/// The member error behind an `INVALID_DID_DOCUMENT` a document parser
/// returned. Panics on any other code.
fn document_cause(err: &Btcr2Error) -> &json_tools::JsonError {
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    json_cause(err)
}

/// A raw JSON value hashed through the crate's canonical hash, for a
/// target document that cannot parse as a `Document`.
struct RawDocument(Value);

impl AsRef<Value> for RawDocument {
    fn as_ref(&self) -> &Value {
        &self.0
    }
}

impl CanonicalHash for RawDocument {}

/// A self-contained external (placeholder-DID) genesis document with the
/// placeholder in every position the literal replacement must reach: the
/// id, a `#fragment` id, a controller, and INSIDE a non-beacon service's
/// endpoint URL.
pub(crate) fn genesis_with_placeholder_in_an_endpoint() -> Value {
    json!({
        "id": "did:btcr2:_",
        "@context": [
            "https://www.w3.org/ns/did/v1.1",
            "https://btcr2.dev/context/v1"
        ],
        "verificationMethod": [{
            "id": "did:btcr2:_#key-0",
            "type": "Multikey",
            "controller": "did:btcr2:_",
            "publicKeyMultibase": "zQ3shTHn9hZ1BHtoZayz4VmPAZT97p2v8swmuPEUwBKHCanTL"
        }],
        "authentication": ["did:btcr2:_#key-0"],
        "assertionMethod": ["did:btcr2:_#key-0"],
        "capabilityInvocation": ["did:btcr2:_#key-0"],
        "capabilityDelegation": ["did:btcr2:_#key-0"],
        "service": [
            {
                "id": "did:btcr2:_#service-0",
                "serviceEndpoint": "bitcoin:mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF",
                "type": "SingletonBeacon"
            },
            {
                "id": "did:btcr2:_#hub",
                "type": "LinkedDomains",
                "serviceEndpoint": "https://hub.example/did:btcr2:_"
            }
        ]
    })
}

/// The regtest `x1` DID whose genesis bytes are the JCS SHA-256 of
/// `genesis`, whatever its shape. `from_external_intermediate` parses the
/// document first, so it cannot mint over one that fails the structure
/// checks.
fn x1_did_over(genesis: &Value) -> Did {
    DidComponents::new(
        DidVersion::One,
        Network::Regtest,
        IdType::External(crate::jcs::hash(genesis).expect("the genesis document is I-JSON")),
    )
    .expect("regtest is a valid network")
    .try_into()
    .expect("an external id type encodes to a valid DID")
}

/// `genesis_with_placeholder_in_an_endpoint()` with one change.
fn genesis_with(change: fn(&mut Value)) -> Value {
    let mut genesis = genesis_with_placeholder_in_an_endpoint();
    change(&mut genesis);
    genesis
}

/// The endpoint-placeholder genesis with one extra top-level `padding`
/// member, parsed as an intermediate document (so a failure of its
/// caller is isolated to the bound, not to the intermediate document's
/// shape).
fn padded_intermediate(padding: Value) -> (Value, IntermediateDocument) {
    let mut genesis = genesis_with_placeholder_in_an_endpoint();
    genesis["padding"] = padding;
    let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
        .expect("the padded genesis parses as an intermediate document");
    (genesis, intermediate)
}

/// An intermediate whose own JCS serialization is past the size bound.
fn oversized_intermediate() -> (Value, IntermediateDocument) {
    let (genesis, intermediate) = padded_intermediate(json!("p".repeat(270_000)));
    assert!(crate::limits::jcs_len(&genesis) > crate::limits::MAX_DOCUMENT_BYTES);
    (genesis, intermediate)
}

/// `levels` nested objects, each holding the next under `"a"`, as text.
fn nested_objects_text(levels: usize) -> String {
    let inner = levels.saturating_sub(1);
    format!("{}{{}}{}", r#"{"a":"#.repeat(inner), "}".repeat(inner))
}

/// A genesis document nested exactly `depth` containers deep: the document is
/// one, the nested objects of its `padding` member the rest.
fn genesis_at_depth(depth: usize) -> Value {
    let nested = serde_json::from_str(&nested_objects_text(depth - 1))
        .expect("within serde_json's nesting limit");
    let (genesis, _) = padded_intermediate(nested);
    assert_eq!(crate::limits::depth(&genesis), depth);
    genesis
}

/// The x1 DID that commits to `intermediate`, computed the way
/// `from_external_intermediate` does (which now refuses these geneses).
fn x1_did_for(intermediate: &IntermediateDocument) -> Did {
    DidComponents::new(
        DidVersion::default(),
        Network::Regtest,
        IdType::External(intermediate.hash().unwrap()),
    )
    .expect("regtest is a valid network")
    .try_into()
    .expect("an External hash encodes to a valid DID")
}

fn resolve_genesis(did: &Did, genesis: Value) -> Result<InitialDocument, Btcr2Error> {
    let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
        .expect("the sidecar deserializes");
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..Default::default()
    };
    InitialDocument::from_did(did, &resolution_options)
}

/// Two errors with the same code and the same detail, with and without
/// the cause.
fn assert_same_error(left: &Btcr2Error, right: &Btcr2Error) {
    assert_eq!(left.code(), right.code(), "{left:?} / {right:?}");
    assert_eq!(left.detail(), right.detail());
    assert_eq!(left.rendered_detail(), right.rendered_detail());
}

/// Options carrying `genesis` as the sidecar `genesisDocument`.
fn sidecar_genesis_options(genesis: Value) -> ResolutionOptions {
    ResolutionOptions {
        sidecar_data: Some(
            SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
                .expect("the sidecar carries the genesis document unparsed"),
        ),
        ..content_round_options()
    }
}

/// Options a resolution can start with (an Esplora base and a chain tip)
/// and no sidecar.
fn content_round_options() -> ResolutionOptions {
    ResolutionOptions {
        esplora_url: Some("http://esplora.test/api".into()),
        chain_tip_height: Some(3_000_000),
        ..Default::default()
    }
}

/// The regtest x1 DID whose genesis bytes are the raw SHA-256 of `bytes`.
pub(crate) fn x1_did_over_bytes(bytes: &[u8]) -> Did {
    use sha2::Digest as _;
    DidComponents::new(
        DidVersion::One,
        Network::Regtest,
        IdType::External(Sha256Hash::from(<[u8; 32]>::from(sha2::Sha256::digest(
            bytes,
        )))),
    )
    .expect("regtest is a valid network")
    .try_into()
    .expect("an external id type encodes to a valid DID")
}

/// The JCS bytes of `genesis`.
pub(crate) fn genesis_jcs_bytes(genesis: &Value) -> Vec<u8> {
    crate::jcs::canonicalize(genesis)
        .expect("the genesis document is I-JSON")
        .into_bytes()
}

/// Drive a resolver from `state` to its result, answering every beacon
/// round with no history.
fn drive_without_signals(
    mut state: crate::resolver::ResolverState,
) -> Result<ResolutionResult, Btcr2Error> {
    use crate::resolver::ResolverState;
    loop {
        state = match state {
            ResolverState::Resolved(result) => return Ok(result),
            ResolverState::Requests(next, _requests) => {
                next.process_responses(HashMap::new()).resolve()?
            }
            ResolverState::BlockRequests(..) => {
                panic!("no signal was fed, so no block is asked for")
            }
            ResolverState::ContentRequests(..) => {
                panic!("only the genesis document is asked for, once")
            }
        };
    }
}

/// Resolve `did`, answering its first round, which must ask for the
/// genesis document alone, with `answer`, and every beacon round with
/// no history.
fn resolve_answering_genesis(
    did: &Did,
    options: ResolutionOptions,
    answer: HashMap<Sha256Hash, Vec<u8>>,
) -> Result<ResolutionResult, Btcr2Error> {
    use crate::resolver::ResolverState;
    let resolver = Document::resolve(did, options)?;
    let ResolverState::ContentRequests(next, hashes) = resolver.resolve()? else {
        panic!("expected the genesis document to be asked for first");
    };
    assert_eq!(hashes, vec![did.hash_unchecked()]);
    drive_without_signals(next.process_content(answer).resolve()?)
}

/// The error of answering the genesis round of `did` with `bytes` under
/// its genesis hash.
pub(crate) fn supplied_genesis_error(did: &Did, bytes: Vec<u8>) -> Btcr2Error {
    let answer = HashMap::from([(did.hash_unchecked(), bytes)]);
    resolve_answering_genesis(did, content_round_options(), answer)
        .expect_err("the supplied genesis is refused")
}

/// The not-available detail for `did`.
pub(crate) fn genesis_not_available_detail(did: &Did) -> String {
    format!(
        "genesis_bytes={}: the Genesis Document is in neither the sidecar nor available from CAS",
        hex::encode(did.hash_unchecked().as_bytes())
    )
}

/// Minimum valid resolved-DID JSON document. Used as a base by
/// tests that change, empty or remove one field before parsing it.
///
/// Re-homed onto the regtest k1 qgpakaw4 resolved didDocument (one
/// capabilityInvocation entry and 3 SingletonBeacon services), read from
/// the in-repository copy of that vendor file at `19f8d424`, so it never
/// skips.
fn valid_resolved_doc_json() -> Value {
    read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json")["didDocument"].clone()
}

/// Fixed secret key for the construction tests. Any fixed valid secp256k1
/// key works; `[7u8; 32]` is chosen for reproducibility (its public key
/// derives the source DID below, so the key-match guard's happy path and
/// the round-trip both have a key that matches the document's method).
const SOURCE_SECRET_KEY_BYTES: [u8; 32] = [7u8; 32];

fn source_secret_key() -> SecretKey {
    SecretKey::try_from(SOURCE_SECRET_KEY_BYTES).expect("[7u8; 32] is a valid secp256k1 secret key")
}

/// The same key material as [`source_secret_key`] but as the raw
/// `secp256k1::SecretKey` the Bitcoin beacon-signing path
/// (`sign_and_finalize_for_test`) expects — that path signs the on-chain
/// transaction and is deliberately NOT the crate-owned newtype.
fn source_beacon_secret_key() -> secp256k1::SecretKey {
    secp256k1::SecretKey::from_slice(&SOURCE_SECRET_KEY_BYTES)
        .expect("[7u8; 32] is a valid secp256k1 secret key")
}

/// Build a key-based source DID whose single verificationMethod public key
/// is derived from `SOURCE_SECRET_KEY_BYTES`, then deterministically
/// generate its initial DID document. Returns the DID, the verification
/// method id, the `InitialDocument` (the apply_update target), and the
/// equivalent `Document` (the construct_signed_update receiver). Both wrap
/// the same JSON and hash identically.
fn source_documents() -> (Did, String, InitialDocument, Document) {
    let secp = Secp256k1::new();
    let public_key = source_secret_key().as_inner().public_key(&secp);
    let id_type = IdType::from(public_key);
    let did: Did = DidComponents::new(DidVersion::One, Network::Mutinynet, id_type)
        .expect("mutinynet is a valid network")
        .try_into()
        .expect("default version + mutinynet + key id type encode to a valid did");

    let resolution_options = ResolutionOptions::default();
    let initial = InitialDocument::from_did(&did, &resolution_options)
        .expect("key-based DID deterministically generates its initial document");
    let document = Document::from(initial.clone());

    let vm_id = format!("{}#initialKey", did.encode());
    (did, vm_id, initial, document)
}

/// A benign patch that keeps the document conformant and does not touch
/// `id`: it removes `capabilityDelegation`, which a document may omit. It
/// leaves capabilityInvocation and service as they are, so the patched
/// document still parses. The path can be removed once: a second update in a
/// chain needs another patch.
fn benign_patch() -> Patch {
    serde_json::from_value(serde_json::json!([
        {"op": "remove", "path": "/capabilityDelegation"}
    ]))
    .expect("benign patch is a valid RFC 6902 op array")
}

/// Test bridge: turn a [`SignedBeaconTx`] into an
/// `esploda::esplora::Transaction` with a synthetic `Status::Confirmed`.
///
/// The resolver reads the LAST output's `script_pubkey`, the `status`, the
/// `txid`, and each input's prevout script, so only those carry real data.
/// Each input's prevout comes from `prevouts`, the list the transaction was
/// built from; every one of them is a `beacon` output, so the bridged
/// transaction spends from `beacon` as an Esplora history of it would show.
/// The esplora `value`/`fee`
/// fields are BTC `Decimal` in memory but sats-on-the-wire (serde adapters
/// convert at the JSON boundary), so we build the whole struct via JSON and
/// `serde_json::from_value` rather than stuffing sats into a Decimal field
fn bridge_to_esplora(
    signed: &crate::beacon::SignedBeaconTx,
    beacon: &Address,
    prevouts: &[crate::beacon::Prevout],
    block_height: u32,
    block_time: i64,
) -> esploda::esplora::Transaction {
    let tx = signed.as_tx();
    let txid = tx.txid();
    let vin: Vec<serde_json::Value> = tx
        .input
        .iter()
        .map(|input| {
            let prevout = prevouts
                .iter()
                .find(|p| p.outpoint == input.previous_output)
                .expect("every input spends one of the prevouts it was built from");
            serde_json::json!({
                "txid": input.previous_output.txid.to_string(),
                "vout": input.previous_output.vout,
                "is_coinbase": false,
                "scriptsig": "",
                "sequence": input.sequence.0,
                "prevout": {
                    "scriptpubkey": prevout.script_pubkey.to_hex_string(),
                    "value": prevout.value,
                },
            })
        })
        .collect();
    let vout: Vec<serde_json::Value> = tx
        .output
        .iter()
        .map(|o| {
            serde_json::json!({
                "scriptpubkey": o.script_pubkey.to_hex_string(),
                "value": o.value,
            })
        })
        .collect();
    let json = serde_json::json!({
        "txid": txid.to_string(),
        "version": tx.version,
        "locktime": 0,
        "vin": vin,
        "vout": vout,
        "size": 0,
        "weight": 0,
        "fee": 0,
        "status": {
            "confirmed": true,
            "block_height": block_height,
            // A synthetic, structurally-valid block hash (all-zero is a valid
            // 32-byte BlockHash for the resolver, which never inspects it).
            "block_hash": "0000000000000000000000000000000000000000000000000000000000000000",
            "block_time": block_time,
        },
    });
    let bridged: esploda::esplora::Transaction =
        serde_json::from_value(json).expect("the bridged esplora transaction JSON deserializes");
    assert!(
        crate::beacon::spends_from(&bridged, beacon),
        "bridge_to_esplora: the announcement does not spend from {beacon}"
    );
    bridged
}

/// The first default beacon (in `generate_beacons` order) whose descriptor
/// matches `pred`, returned as a `(beacon_address, prevout)` pair. The
/// prevout is funded at `value` sats from a synthetic outpoint and locked to
/// the beacon's own scriptPubKey — for a key-based DID the beacon address
/// derives from the DID key, so the DID secret key spends it.
fn beacon_prevout(
    initial: &InitialDocument,
    pred: impl Fn(&Address) -> bool,
    value: u64,
) -> (Address, crate::beacon::Prevout) {
    use esploda::bitcoin::{OutPoint, Txid, hashes::Hash};
    let beacon = initial
        .fields
        .service
        .iter()
        .find(|b| pred(&b.descriptor))
        .expect("a default beacon of the requested address type exists");
    let address = beacon.descriptor.clone();
    let script_pubkey = address.script_pubkey();
    let prevout = crate::beacon::Prevout {
        // A synthetic funding outpoint; the sans-I/O signer does not check it
        // exists on-chain (UTXO existence is the caller's I/O concern).
        outpoint: OutPoint {
            txid: Txid::all_zeros(),
            vout: 0,
        },
        value,
        script_pubkey,
    };
    (address, prevout)
}

/// The detail of an `INVALID_DID_UPDATE` error, failing on any other code.
fn invalid_did_update_detail(err: Btcr2Error) -> String {
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    err.detail().to_string()
}

/// Another key than [`source_secret_key`].
fn other_secret_key() -> SecretKey {
    SecretKey::try_from([9u8; 32]).expect("[9u8; 32] is a valid secp256k1 secret key")
}

/// Another DID than the document's, for a signing method's `controller`:
/// the key-based DID of another key.
fn other_did() -> String {
    let key = other_secret_key().as_inner().public_key(&Secp256k1::new());
    let did: Did = DidComponents::new(DidVersion::One, Network::Mutinynet, IdType::from(key))
        .expect("mutinynet is a valid network")
        .try_into()
        .expect("a key-based DID encodes");
    did.encode().to_string()
}

/// Sign an update over `patch` by hand with `secret_key`, bypassing
/// construction's checks, so the apply path can be exercised with an
/// update construction would refuse. `target_hash` is taken as given.
pub(crate) fn hand_signed_update_with(
    initial: &InitialDocument,
    vm_id: &str,
    patch: &Patch,
    target_hash: Sha256Hash,
    version: NonZeroU64,
    secret_key: &crate::key::SecretKey,
) -> Update {
    let unsigned = UnsecuredUpdate::construct(patch, initial.hash().unwrap(), target_hash, version);
    let capability = derive_root_capability(initial.fields.id.clone());
    let inner = ProofInner {
        id: None,
        proof_type: ProofType::DataIntegrityProof,
        proof_purpose: ProofPurpose::CapabilityInvocation,
        verification_method: vm_id.to_string(),
        cryptosuite: CryptoSuiteName::Jcs,
        created: None,
        expires: None,
        domain: None,
        challenge: None,
        previous_proof: None,
        nonce: None,
        context: None,
        capability,
        capability_action: "Write".to_string(),
        invocation_target: None,
    };
    let proof = CryptoSuite
        .create_proof(&unsigned, inner, secret_key)
        .expect("the hand-built update signs");
    let mut signed_json = unsigned.as_ref().clone();
    if let Value::Object(map) = &mut signed_json {
        map.insert(
            "proof".to_string(),
            serde_json::to_value(&proof).expect("proof serializes"),
        );
    }
    Update::from_json_value(signed_json).expect("the signed update parses")
}

/// [`hand_signed_update_with`] signed by `source_secret_key()`.
fn hand_signed_update(
    initial: &InitialDocument,
    vm_id: &str,
    patch: &Patch,
    target_hash: Sha256Hash,
    version: NonZeroU64,
) -> Update {
    hand_signed_update_with(
        initial,
        vm_id,
        patch,
        target_hash,
        version,
        &source_secret_key(),
    )
}

/// Apply `patch` to `target` through an update signed by hand over `target`
/// with `secret_key`, whose target hash is that of the patched JSON: only the
/// lookup of `vm_id`, the proof and the parse of the patched document can
/// refuse it.
fn apply_by_hand_with(
    target: &mut InitialDocument,
    vm_id: &str,
    patch: &Patch,
    version: u64,
    secret_key: &SecretKey,
) -> Result<(), Btcr2Error> {
    let mut patched = target.as_ref().clone();
    json_patch::patch(&mut patched, patch).expect("the patch applies");
    let target_hash = RawDocument(patched).hash().unwrap();
    let version = NonZeroU64::new(version).expect("the version is not zero");
    let update = hand_signed_update_with(target, vm_id, patch, target_hash, version, secret_key);
    target.apply_update(&update, &AnnouncingBlock::fixed())
}

/// Build a minimal conformant key-based DID document JSON with a single
/// verification method whose id is `vm_id` and whose public key is derived
/// from `SOURCE_SECRET_KEY_BYTES`. Used by the capabilityInvocation-membership
/// test which needs to manipulate the raw document shape.
fn document_json(did: &Did, vm_id: &str) -> Value {
    let secp = Secp256k1::new();
    let public_key = source_secret_key().as_inner().public_key(&secp);
    let did_str = did.encode();
    serde_json::json!({
        "id": did_str,
        "@context": [DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT],
        "controller": [did_str],
        "verificationMethod": [{
            "id": vm_id,
            "type": "Multikey",
            "controller": did_str,
            "publicKeyMultibase": public_key.to_multikey(),
        }],
        "authentication": [vm_id],
        "assertionMethod": [vm_id],
        "capabilityInvocation": [vm_id],
        "capabilityDelegation": [vm_id],
        "service": did_service_entries(did),
    })
}

/// A `verificationMethod` list holding one method, `#other`, with the key
/// of [`source_secret_key`]: a document holding it in place of the
/// method `capabilityInvocation` names has the signing key under another
/// id, so only the dangling-reference check can refuse an update.
fn signing_key_under_another_id(did: &Did) -> Value {
    let secp = Secp256k1::new();
    let same_key = source_secret_key()
        .as_inner()
        .public_key(&secp)
        .to_multikey();
    serde_json::json!([{
        "id": format!("{}#other", did.encode()),
        "type": "Multikey",
        "controller": did.encode(),
        "publicKeyMultibase": same_key,
    }])
}

/// The three default beacon services for `did`, in JSON form — reused so a
/// hand-built document carries the beacons a generated one would.
fn did_service_entries(did: &Did) -> Value {
    let resolution_options = ResolutionOptions::default();
    let initial = InitialDocument::from_did(did, &resolution_options)
        .expect("key DID generates its initial document");
    initial.as_ref()["service"].clone()
}

/// A `DateTime<Utc>` from a unix timestamp (seconds).
fn ts(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).expect("in-range unix timestamp")
}

/// A validly signed benign update over the source document whose proof
/// carries the given `created` / `expires`; the construct path never sets
/// either, so the proof is assembled through the test signer.
fn signed_update_with_times(
    created: Option<DateTime<Utc>>,
    expires: Option<DateTime<Utc>>,
) -> (Did, Update) {
    let (did, vm_id, _initial, document) = source_documents();
    let patch = benign_patch();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let (unsigned, _source_hash, _target_hash) = document
        .construct_unsigned_update(&patch, version)
        .expect("unsigned update constructs against the source document");
    let update = crate::test_signing::sign_unsigned_update_for_test(
        &unsigned,
        &did,
        &vm_id,
        &source_secret_key(),
        created,
        expires,
    );
    (did, update)
}

/// Sign `patch` over the source document with a wrong targetHash, so the
/// signature verifies and the patch is applied, and only the target hash
/// check (which runs last) could reject it.
fn signed_update_with_wrong_target_hash(patch: &Patch) -> (InitialDocument, Update) {
    let (did, vm_id, initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let unsigned = UnsecuredUpdate::construct(
        patch,
        document.hash().unwrap(),
        Sha256Hash::from([0xAB; 32]),
        version,
    );
    let update = crate::test_signing::sign_unsigned_update_for_test(
        &unsigned,
        &did,
        &vm_id,
        &source_secret_key(),
        None,
        None,
    );
    (initial, update)
}

/// 25 copies of the whole document, each into a new member (`/x0`,
/// `/x1`, ...): each one doubles the document, so unchecked it would grow
/// 2^25-fold. (Copying into the same member every time would replace it
/// and grow the document only linearly.)
fn root_copy_doubling_patch() -> Patch {
    let ops = (0..25)
        .map(|i| serde_json::json!({"op": "copy", "from": "", "path": format!("/x{i}")}))
        .collect();
    serde_json::from_value(Value::Array(ops)).expect("copy operations are a valid RFC 6902 patch")
}
