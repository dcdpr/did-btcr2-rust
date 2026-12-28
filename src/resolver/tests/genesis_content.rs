//! A genesis document from a content round, and documents without a beacon or a
//! `capabilityInvocation`.

use super::*;

/// One pass holds U1, which the sidecar holds and which adds an SMT
/// beacon, and U2, which the sidecar lacks. Find Beacon Signals builds
/// every tuple of the pass, retrieving U2 included, before Process Next
/// Update applies any (did-btcr2/src/operations/resolve.md:43-49 and
/// :156-163). So the pass asks for U2 first; once U1 has added the SMT
/// beacon, the next request build requests its address under
/// `SMTBeacon`, and its empty history leaves U2 to apply. Left
/// unanswered, U2 fails the pass as `MISSING_UPDATE_DATA` before U1
/// applies.
#[test]
fn a_pass_asks_for_its_missing_update_before_scanning_an_smt_beacon_an_earlier_update_adds() {
    let (_did, initial, u1, u2) = chained_smt_beacon_addition();
    let (h_u1, h_u2) = (u1.json_document_hash(), u2.json_document_hash());
    let beacon = chain_first_beacon(&initial);
    let history = vec![
        confirmed_signal_tx(h_u1, 100, 1_700_000_000, 0xd2, &beacon),
        confirmed_signal_tx(h_u2, 110, 1_700_000_100, 0xd3, &beacon),
    ];
    let options = || ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![u1.clone()], None, None)),
        ..test_options()
    };

    let content = HashMap::from([(h_u2, jcs_bytes(&u2))]);

    let next = match Resolver::new(initial.clone(), options())
        .expect("the options are valid")
        .resolve()
    {
        Ok(ResolverState::Requests(next, requests)) => {
            next.process_responses(history_under_first_request(&requests, history.clone()))
        }
        other => panic!("expected the genesis beacons' request round, got {other:?}"),
    };
    let next = match next.resolve() {
        Ok(ResolverState::ContentRequests(next, hashes)) => {
            assert_eq!(hashes, vec![h_u2], "the pass asks for U2 alone");
            next.process_content(content.clone())
        }
        other => panic!("expected a content round for U2, got {other:?}"),
    };
    match next.resolve() {
        Ok(ResolverState::Requests(_, map)) => {
            let uris: Vec<String> = map[&BeaconType::SparseMerkleTree]
                .iter()
                .map(|req| req.uri().to_string())
                .collect();
            assert_eq!(
                uris,
                vec![format!(
                    "{TEST_ESPLORA_URL}/address/{ROTATED_BEACON_ADDRESS}/txs"
                )],
                "the SMT beacon U1 adds is requested: {map:?}"
            );
        }
        other => panic!("expected a request round for the SMT beacon U1 adds, got {other:?}"),
    }

    let resolver = Resolver::new(initial.clone(), options()).expect("the options are valid");
    let (result, rounds) = drive_answering_content(resolver, history.clone(), &content);
    assert_eq!(rounds, vec![vec![h_u2]], "the pass asks for U2 alone");
    let result = result.expect("U1 and U2 apply; the SMT beacon U1 adds is scanned and empty");
    assert_eq!(result.document_metadata.version_id.get(), 3);

    let resolver = Resolver::new(initial, options()).expect("the options are valid");
    let (result, rounds) = drive_answering_content(resolver, history, &HashMap::new());
    assert_eq!(rounds, vec![vec![h_u2]], "the pass asks for U2 alone");
    let err = result.expect_err("U2 is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(h_u2.as_bytes()))
    );
}

/// An x1 genesis document the chain key can update: one Multikey
/// verification method, `did:btcr2:_#key-0`, holding the public key of
/// [`chain_secret_key`], and one Singleton beacon.
fn x1_genesis_signed_by_the_chain_key() -> serde_json::Value {
    use crate::key::PublicKeyExt as _;
    use secp256k1::Secp256k1;

    let public_key = chain_secret_key().as_inner().public_key(&Secp256k1::new());
    serde_json::json!({
        "id": "did:btcr2:_",
        "@context": [
            "https://www.w3.org/ns/did/v1.1",
            "https://btcr2.dev/context/v1"
        ],
        "verificationMethod": [{
            "id": "did:btcr2:_#key-0",
            "type": "Multikey",
            "controller": "did:btcr2:_",
            "publicKeyMultibase": public_key.to_multikey()
        }],
        "authentication": ["did:btcr2:_#key-0"],
        "assertionMethod": ["did:btcr2:_#key-0"],
        "capabilityInvocation": ["did:btcr2:_#key-0"],
        "capabilityDelegation": ["did:btcr2:_#key-0"],
        "service": [{
            "id": "did:btcr2:_#service-0",
            "serviceEndpoint": format!("bitcoin:{X1_GENESIS_BEACON_ADDRESS}"),
            "type": "SingletonBeacon"
        }]
    })
}

/// The beacon address of [`x1_genesis_signed_by_the_chain_key`].
const X1_GENESIS_BEACON_ADDRESS: &str = "mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF";

/// The genesis document of [`x1_genesis_signed_by_the_chain_key`], its
/// DID on regtest, its JCS bytes and their hash (`genesis_bytes`), and a
/// v2 update signed by its `#key-0` together with a history announcing
/// that update from its beacon.
fn x1_genesis_and_one_update() -> (
    crate::identifier::Did,
    Vec<u8>,
    Sha256Hash,
    Update,
    Transaction,
) {
    use crate::document::IntermediateDocument;
    use crate::identifier::Network;

    let genesis = x1_genesis_signed_by_the_chain_key();
    let (did, initial) = InitialDocument::from_external_intermediate(
        IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is an intermediate document"),
        None,
        Some(Network::Regtest),
    )
    .expect("the genesis document becomes an initial document");
    let genesis_jcs = crate::jcs::canonicalize(&genesis)
        .expect("the genesis document canonicalizes")
        .into_bytes();
    let genesis_bytes = crate::jcs::hash(&genesis).expect("the genesis document hashes");
    let vm_id = format!("{}#key-0", did.encode());
    let update = Document::from(initial)
        .construct_signed_update(
            chain_benign_patch(&vm_id),
            NonZeroU64::new(2).expect("2 is non-zero"),
            &vm_id,
            chain_secret_key(),
        )
        .expect("the update constructs against the initial document");
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        100,
        1_700_000_000,
        0xd4,
        X1_GENESIS_BEACON_ADDRESS,
    );
    (did, genesis_jcs, genesis_bytes, update, tx)
}

/// The genesis document and an update the sidecar lacks are each asked
/// for in their own content round, in that order, and the answers of the
/// first round stay in force through the second
/// (did-btcr2/src/operations/resolve.md:87 and :163-164).
#[test]
fn a_genesis_round_then_an_update_round_resolve_in_one_resolution() {
    let (did, genesis_jcs, genesis_bytes, update, tx) = x1_genesis_and_one_update();
    let h_u = update.json_document_hash();
    assert_eq!(
        sha256_of(&genesis_jcs),
        genesis_bytes,
        "the content store keys the genesis JCS bytes by the DID's genesis_bytes"
    );
    let content = HashMap::from([(genesis_bytes, genesis_jcs), (h_u, jcs_bytes(&update))]);

    let resolver = Document::resolve(&did, test_options()).expect("the options are valid");
    let (result, rounds) = drive_answering_content(resolver, vec![tx], &content);
    assert_eq!(
        rounds,
        vec![vec![genesis_bytes], vec![h_u]],
        "the genesis round, then the update round"
    );
    let result = result.expect("the genesis document and the update both apply");
    assert_eq!(result.document_metadata.version_id.get(), 2);
    assert_eq!(result.document.as_ref()["id"], did.encode());
}

/// The genesis hash was requested in the first round only, so answering
/// it again in the update round is a driver error, not a second genesis.
#[test]
fn content_for_the_genesis_hash_in_the_update_round_is_unrequested() {
    let (did, genesis_jcs, genesis_bytes, update, tx) = x1_genesis_and_one_update();
    let h_u = update.json_document_hash();

    let resolver = Document::resolve(&did, test_options()).expect("the options are valid");
    let Ok(ResolverState::ContentRequests(next, hashes)) = resolver.resolve() else {
        panic!("expected the genesis content round");
    };
    assert_eq!(hashes, vec![genesis_bytes]);
    let Ok(ResolverState::Requests(next, requests)) = next
        .process_content(HashMap::from([(genesis_bytes, genesis_jcs.clone())]))
        .resolve()
    else {
        panic!("expected the beacon request round after the genesis document");
    };
    let histories = history_under_first_request(&requests, vec![tx]);
    let Ok(ResolverState::ContentRequests(next, hashes)) =
        next.process_responses(histories).resolve()
    else {
        panic!("expected the update content round");
    };
    assert_eq!(hashes, vec![h_u]);

    let err = next
        .process_content(HashMap::from([(genesis_bytes, genesis_jcs)]))
        .resolve()
        .expect_err("the genesis hash is not requested in the update round");
    assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
    let driver = match err.driver_error() {
        Some(driver @ DriverError::UnrequestedContent { hash }) => {
            assert_eq!(*hash, genesis_bytes, "the genesis hash is reported");
            driver
        }
        other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
    };
    assert_eq!(
        err.problem_details()["detail"],
        format!("the driver did not follow the resolver's request protocol: {driver}"),
    );
}

/// The regtest x1 DID that commits to `genesis`, with its initial
/// document, the JCS bytes of `genesis` and their hash (`genesis_bytes`).
fn x1_over(genesis: &serde_json::Value) -> (crate::identifier::Did, InitialDocument, Vec<u8>) {
    use crate::document::IntermediateDocument;
    use crate::identifier::Network;

    let (did, initial) = InitialDocument::from_external_intermediate(
        IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is an intermediate document"),
        None,
        Some(Network::Regtest),
    )
    .expect("the genesis document becomes an initial document");
    let genesis_jcs = crate::jcs::canonicalize(genesis)
        .expect("the genesis document canonicalizes")
        .into_bytes();
    (did, initial, genesis_jcs)
}

/// The `genesis_bytes` an x1 DID commits to.
fn x1_genesis_bytes(did: &crate::identifier::Did) -> Sha256Hash {
    match did.components().id_type() {
        crate::identifier::IdType::External(hash) => hash,
        crate::identifier::IdType::Key(_) => panic!("{did:?} is not an x1 DID"),
    }
}

/// Resolve `did` with `options`, answering a genesis content round from
/// `content`. Any beacon or block round is a test failure: the document
/// resolved has no beacon, so there is nothing to scan. Returns the
/// content rounds seen.
fn resolve_with_no_beacon_round(
    did: &crate::identifier::Did,
    options: ResolutionOptions,
    content: &HashMap<Sha256Hash, Vec<u8>>,
) -> (ResolutionResult, Vec<Vec<Sha256Hash>>) {
    let mut rounds = Vec::new();
    let mut state = Document::resolve(did, options)
        .expect("the options are valid")
        .resolve()
        .expect("the first step succeeds");
    loop {
        state = match state {
            ResolverState::Resolved(result) => return (result, rounds),
            ResolverState::ContentRequests(next, hashes) => {
                let answer = hashes
                    .iter()
                    .filter_map(|hash| content.get(hash).map(|bytes| (*hash, bytes.clone())))
                    .collect();
                rounds.push(hashes);
                next.process_content(answer)
                    .resolve()
                    .expect("the content round resolves")
            }
            ResolverState::Requests(_, requests) => {
                panic!("a document with no beacon asked for a beacon round: {requests:?}")
            }
            ResolverState::BlockRequests(..) => {
                panic!("a document with no beacon asked for block times")
            }
        };
    }
}

/// A genesis document with no beacon service resolves at version 1,
/// through the sidecar and through content, without a beacon request
/// round: there is nothing to scan (Find Beacon Signals,
/// did-btcr2/src/operations/resolve.md:138), and the spec makes `service`
/// optional (did-btcr2/src/data-structures.md:64-71).
#[test]
fn a_genesis_with_no_beacon_resolves_without_a_beacon_round() {
    let mut genesis = x1_genesis_signed_by_the_chain_key();
    genesis["service"] = serde_json::json!([]);
    let (did, _initial, genesis_jcs) = x1_over(&genesis);
    let genesis_bytes = x1_genesis_bytes(&did);
    assert_eq!(sha256_of(&genesis_jcs), genesis_bytes);

    let sidecar_options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(Some(genesis.clone()), vec![], None, None)),
        ..test_options()
    };
    let (from_sidecar, rounds) =
        resolve_with_no_beacon_round(&did, sidecar_options, &HashMap::new());
    assert!(
        rounds.is_empty(),
        "the sidecar holds the genesis: {rounds:?}"
    );

    let content = HashMap::from([(genesis_bytes, genesis_jcs)]);
    let (from_content, rounds) = resolve_with_no_beacon_round(&did, test_options(), &content);
    assert_eq!(rounds, vec![vec![genesis_bytes]], "only the genesis round");

    for (path, result) in [("sidecar", from_sidecar), ("content", from_content)] {
        assert_eq!(result.document_metadata.version_id.get(), 1, "{path}");
        assert_eq!(result.document_metadata.confirmations, 0, "{path}");
        assert!(!result.document_metadata.deactivated, "{path}");
        assert_eq!(result.document.as_ref()["id"], did.encode(), "{path}");
        assert_eq!(result.document.beacons().count(), 0, "{path}");
        assert_eq!(
            result.document.as_ref()["service"],
            serde_json::json!([]),
            "{path}"
        );
    }
}

/// Test-suite set `05-x1-no-beacon`: an x1 DID whose genesis document
/// declares no beacon (`"service": []`) resolves at versionId 1 to the
/// vector's `didDocument` on every network, from the sidecar
/// `genesisDocument` and from content, with no beacon round between.
#[test]
fn the_no_beacon_vectors_resolve_at_version_one_from_the_sidecar_and_from_content() {
    for vector in [
        "regtest/x1/qghp0w22",
        "mutinynet/x1/q5rlsadq",
        "signet/x1/q83d7crh",
        "testnet4/x1/qnh3j3xa",
    ] {
        let Some(other) = crate::test_vectors::read_fixture_json(&format!("{vector}/other.json"))
        else {
            return;
        };
        let input = crate::test_vectors::read_fixture_json(&format!("{vector}/resolve/input.json"))
            .expect("the test-suite is checked out");
        let output =
            crate::test_vectors::read_fixture_json(&format!("{vector}/resolve/output.json"))
                .expect("the test-suite is checked out");
        assert_eq!(other["scenarioId"], "05-x1-no-beacon", "{vector}");
        let did: crate::identifier::Did = input["did"]
            .as_str()
            .expect("resolve/input.json names the DID")
            .parse()
            .expect("the vector's DID parses");
        let genesis = other["genesisDocument"].clone();
        let genesis_jcs = crate::jcs::canonicalize(&genesis)
            .expect("the genesis document canonicalizes")
            .into_bytes();
        let genesis_bytes = x1_genesis_bytes(&did);
        assert_eq!(sha256_of(&genesis_jcs), genesis_bytes, "{vector}");

        let sidecar_options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(Some(genesis), vec![], None, None)),
            ..test_options()
        };
        let (from_sidecar, rounds) =
            resolve_with_no_beacon_round(&did, sidecar_options, &HashMap::new());
        assert!(rounds.is_empty(), "{vector}: {rounds:?}");

        let content = HashMap::from([(genesis_bytes, genesis_jcs)]);
        let (from_content, rounds) = resolve_with_no_beacon_round(&did, test_options(), &content);
        assert_eq!(rounds, vec![vec![genesis_bytes]], "{vector}");

        for (path, result) in [("sidecar", from_sidecar), ("content", from_content)] {
            assert_eq!(
                result.document.as_ref(),
                &output["didDocument"],
                "{vector} from the {path}"
            );
            let metadata = &result.document_metadata;
            assert_eq!(
                metadata.version_id.to_string(),
                output["didDocumentMetadata"]["versionId"],
                "{vector} from the {path}"
            );
            assert_eq!(
                metadata.confirmations, output["didDocumentMetadata"]["confirmations"],
                "{vector} from the {path}"
            );
            assert_eq!(
                metadata.deactivated, output["didDocumentMetadata"]["deactivated"],
                "{vector} from the {path}"
            );
            assert_eq!(metadata.version_id.get(), 1, "{vector} from the {path}");
        }
    }
}

/// A genesis document with no `capabilityInvocation` entry resolves at
/// version 1, since the spec makes the property optional
/// (did-btcr2/src/data-structures.md:64-71). An update announced from
/// its beacon, signed by the key the document still lists as a
/// verification method, is INVALID_DID_UPDATE: no capabilityInvocation
/// entry identifies the proof's verificationMethod
/// (did-btcr2/src/operations/resolve.md:262).
#[test]
fn a_document_with_no_capability_invocation_resolves_and_refuses_an_announced_update() {
    let mut genesis = x1_genesis_signed_by_the_chain_key();
    genesis
        .as_object_mut()
        .expect("an object")
        .remove("capabilityInvocation")
        .expect("the genesis declares capabilityInvocation");
    let (did, initial, _genesis_jcs) = x1_over(&genesis);
    let vm_id = format!("{}#key-0", did.encode());

    let options_with = |updates: Vec<Update>| ResolutionOptions {
        sidecar_data: Some(SidecarData::new(Some(genesis.clone()), updates, None, None)),
        ..test_options()
    };

    // No history: the beacon is scanned and the DID resolves at version 1.
    let resolver = Document::resolve(&did, options_with(vec![])).expect("the options are valid");
    let (result, rounds) = drive_answering_content(resolver, vec![], &HashMap::new());
    let result = result.expect("a document with no capabilityInvocation entry resolves");
    assert!(rounds.is_empty());
    assert_eq!(result.document_metadata.version_id.get(), 1);
    assert!(
        result
            .document
            .as_ref()
            .get("capabilityInvocation")
            .is_none()
    );

    // An announced update, signed by hand because construction refuses
    // it, against the initial document so that sourceHash matches.
    let patch = chain_benign_patch(&vm_id);
    let mut target = initial.as_ref().clone();
    json_patch::patch(&mut target, &patch).expect("the benign patch applies");
    let target_hash = crate::jcs::hash(&target).expect("the patched document hashes");
    let update = crate::document::tests::hand_signed_update_with(
        &initial,
        &vm_id,
        &patch,
        target_hash,
        NonZeroU64::new(2).expect("2 is non-zero"),
        &chain_secret_key(),
    );
    let tx = confirmed_signal_tx(
        update.json_document_hash(),
        100,
        1_700_000_000,
        0xd5,
        X1_GENESIS_BEACON_ADDRESS,
    );
    let resolver =
        Document::resolve(&did, options_with(vec![update])).expect("the options are valid");
    let (result, _rounds) = drive_answering_content(resolver, vec![tx], &HashMap::new());
    let err = result.expect_err("no update applies without a capabilityInvocation entry");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert!(
        err.rendered_detail()
            .contains("not present in the capabilityInvocation set"),
        "{err:?}"
    );
}
