//! The resolves of vector sets whose content comes from the CAS store.

use super::*;

/// A regtest set whose genesis document is fetched by hash and that
/// records no signals: it resolves at version 1 with nothing but its
/// genesis document fetched.
const CAS_GENESIS_SET: &str = "regtest/x1/qghp0w22";

/// A regtest set announced through a CAS beacon: its genesis document,
/// the cohort's CAS Announcement and its update are all fetched by hash.
const CAS_BEACON_SET: &str = "regtest/x1/qg5kgjm0";

/// The discovered test-suite set `id`, or `None` when the submodule is
/// absent.
fn suite_vector_or_skip(id: &str) -> Option<Vector> {
    let vectors = discovered_vectors_or_skip()?;
    Some(
        vectors
            .into_iter()
            .find(|v| v.id == id)
            .unwrap_or_else(|| panic!("{id}: the set is not discovered in the test-suite")),
    )
}

/// The JSON Document Hash of a vector document, the hash the resolver
/// asks for it by.
fn vector_document_hash(value: &serde_json::Value, ctx: &str) -> Sha256Hash {
    assert!(!value.is_null(), "{ctx}: the vector carries the document");
    crate::jcs::hash(value).unwrap_or_else(|e| panic!("{ctx}: the document hashes: {e}"))
}

/// The hash of a set's genesis document, from its `other.json`.
fn vector_genesis_hash(vector: &Vector) -> Sha256Hash {
    vector_document_hash(
        &vector.fixture("other.json")["genesisDocument"],
        &format!("{} other.json genesisDocument", vector.id),
    )
}

/// A set whose genesis document is fetched by hash resolves to its
/// `resolve/output.json` through the fixture store, which was asked for
/// that document and nothing else.
#[test]
fn a_cas_genesis_set_resolves_from_the_store() {
    let Some(vector) = suite_vector_or_skip(CAS_GENESIS_SET) else {
        return;
    };
    assert!(
        vector.signals.is_none(),
        "{CAS_GENESIS_SET}: the set records no signals and replays no chain"
    );
    let store = read_cas_store(&vector.corpus, &vector.network_dir);
    let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
    drive_case(
        &vector,
        "resolve",
        &vector.outcome,
        None,
        &store,
        &DIVERGENCES,
        &mut causes,
    );
    causes.finish();
    assert_eq!(
        store.requested(),
        HashSet::from([vector_genesis_hash(&vector)])
    );
    assert!(store.missing().is_empty(), "{:?}", store.missing());
}

/// A CAS-beacon set replayed off its chain snapshot resolves to its
/// `resolve/output.json` through the fixture store, which was asked for
/// exactly its genesis document, the CAS Announcement its signal carries
/// the hash of (`test-suite/regtest/x1/qg5kgjm0/signals.json`), and the
/// update that announcement names for the DID.
#[test]
fn a_cas_beacon_set_resolves_from_the_store() {
    let Some(vector) = suite_vector_or_skip(CAS_BEACON_SET) else {
        return;
    };
    let fixture = replay_fixture(&vector).expect("the set replays its chain snapshot");
    let store = read_cas_store(&vector.corpus, &vector.network_dir);
    let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
    drive_case(
        &vector,
        "resolve",
        &vector.outcome,
        Some(&fixture),
        &store,
        &DIVERGENCES,
        &mut causes,
    );
    causes.finish();

    let signals = vector.fixture("signals.json");
    let entries = signals.as_array().expect("signals.json is an array");
    assert_eq!(entries.len(), 1, "{CAS_BEACON_SET}: one signal");
    let signal_bytes = field_str(&entries[0], "signalBytes", CAS_BEACON_SET);
    let announcement = Sha256Hash::try_from(hex::decode(signal_bytes).expect("signalBytes is hex"))
        .expect("signalBytes is a SHA-256");
    let update = vector_document_hash(
        &vector.fixture("update/output.json")["signedUpdate"],
        &format!("{CAS_BEACON_SET} update/output.json signedUpdate"),
    );
    assert_eq!(
        store.requested(),
        HashSet::from([vector_genesis_hash(&vector), announcement, update])
    );
    assert!(store.missing().is_empty(), "{:?}", store.missing());
}

/// The same CAS-beacon set replayed with an empty store stops at its
/// genesis document, not available (did-btcr2/src/operations/resolve.md:87):
/// the store is what answers the content rounds.
#[test]
fn without_the_store_a_cas_genesis_set_is_missing_genesis_document() {
    use crate::identifier::Did;

    let Some(vector) = suite_vector_or_skip(CAS_BEACON_SET) else {
        return;
    };
    let fixture = replay_fixture(&vector).expect("the set replays its chain snapshot");
    let input = vector.fixture("resolve/input.json");
    let did: Did = field_str(&input, "did", CAS_BEACON_SET)
        .parse()
        .expect("the vector's DID parses");
    let resolver = Document::resolve(&did, case_options(&input, Some(&fixture), &vector.id))
        .expect("the resolver accepts the vector");
    let empty = CasStore::empty();
    let err = drive_capture_with_store(
        resolver,
        &fixture,
        &empty,
        CAS_BEACON_SET,
        CAPTURE_ROUND_BOUND,
    )
    .0
    .expect_err("without its genesis document the set does not resolve");
    assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err}");
    let genesis = vector_genesis_hash(&vector);
    assert_eq!(empty.requested(), HashSet::from([genesis]));
    assert_eq!(empty.missing(), HashSet::from([genesis]));
}

/// Where `store` and the hashes requested of it differ, one line per
/// object, named by its CID (the file name under `fixtures/cas/`): a
/// requested hash the store lacks, then a held one nothing requested.
/// Empty when the two sets are equal.
fn cas_store_request_mismatches(network_dir: &str, store: &CasStore) -> Vec<String> {
    let cids = |hashes: HashSet<Sha256Hash>| {
        let mut cids: Vec<String> = hashes
            .into_iter()
            .map(|hash| crate::cid::Cid::from(hash).to_string())
            .collect();
        cids.sort();
        cids
    };
    let requested = store.requested();
    let unrequested: HashSet<Sha256Hash> = store
        .hashes()
        .into_iter()
        .filter(|hash| !requested.contains(hash))
        .collect();
    let mut problems: Vec<String> = cids(store.missing())
        .into_iter()
        .map(|cid| format!("  {cid}: requested but not in fixtures/cas/{network_dir}"))
        .collect();
    problems.extend(cids(unrequested).into_iter().map(|cid| {
        format!("  {cid}: in fixtures/cas/{network_dir} but no driven row requests it")
    }));
    problems
}

/// Per network, the hashes the driven positive Resolve rows request —
/// the main pass and both walk probes, through the same driver the ledger
/// uses — are exactly the objects of that network's CAS store: nothing
/// missing, nothing extra. The store is read off disk and the expectation
/// derived from the resolver's own requests, so no CID is written here; a
/// stale or missing object fails by name.
///
/// Negative rows are left out: a set that withholds content on purpose
/// requests a hash the store must not hold.
#[test]
fn the_cas_store_holds_exactly_what_the_driven_rows_request() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    let driven: Vec<Vector> = vectors
        .iter()
        .filter(|v| !v.is_negative() && v.should_drive_with(AssertionKind::Resolve, SKIP_OVERRIDES))
        .cloned()
        .collect();
    let networks: BTreeSet<&str> = vectors.iter().map(|v| v.network_dir.as_str()).collect();
    let stores: BTreeMap<String, CasStore> = networks
        .into_iter()
        .map(|network| {
            (
                network.to_string(),
                read_cas_store(&Corpus::test_suite(), network),
            )
        })
        .collect();

    // Each row is driven on its own: a row that fails on a missing object
    // panics inside the driver, and catching it per row lets every other
    // row still record its requests, so the comparison below names only
    // the objects that really differ.
    let mut failed_rows = Vec::new();
    for vector in &driven {
        let drive = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drive_resolve_rows_from(
                std::slice::from_ref(vector),
                SKIP_OVERRIDES,
                &DIVERGENCES,
                NEGATIVE_SET_EXPECTATIONS,
                Some(&stores),
            );
        }));
        if let Err(payload) = drive {
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            failed_rows.push(format!("  {}: {message}", vector.id));
        }
    }
    let problems: Vec<String> = stores
        .iter()
        .flat_map(|(network, store)| cas_store_request_mismatches(network, store))
        .collect();
    assert!(
        problems.is_empty(),
        "the CAS fixtures differ from what the driven vectors request:\n{}\nRe-create a \
         network's store with the chain-capture command in crates/chain-capture/RUNBOOK.md, \
         Part 0. Rows that failed:\n{}",
        problems.join("\n"),
        failed_rows.join("\n")
    );
    assert!(
        failed_rows.is_empty(),
        "driven rows failed although the store holds what they request:\n{}",
        failed_rows.join("\n")
    );

    // Vacuity guard: every network's store is non-empty and requested.
    for (network, store) in &stores {
        assert_ne!(store.len(), 0, "{network}: the CAS store holds objects");
        assert_eq!(store.requested().len(), store.len(), "{network}");
    }
}

/// The comparison names each differing object by CID in its direction: a
/// requested hash the store lacks, and every held object nothing
/// requested. Read off the in-repository regtest store, so it never skips.
#[test]
fn cas_store_request_mismatches_name_both_directions() {
    let store = read_cas_store(&Corpus::test_suite(), "regtest");
    let mut held: Vec<Sha256Hash> = store.hashes().into_iter().collect();
    held.sort_by_key(|hash| *hash.as_bytes());
    assert!(held.len() > 1, "the regtest store holds several objects");
    let absent = Sha256Hash::from([0u8; 32]);
    assert!(!held.contains(&absent));

    let _ = store.answer(&[held[0], absent]);
    let problems = cas_store_request_mismatches("regtest", &store);
    let absent_cid = crate::cid::Cid::from(absent).to_string();
    assert_eq!(
        problems[0],
        format!("  {absent_cid}: requested but not in fixtures/cas/regtest")
    );
    assert_eq!(
        problems.len(),
        held.len(),
        "one absent plus every unrequested object"
    );
    for hash in &held[1..] {
        let cid = crate::cid::Cid::from(*hash).to_string();
        assert!(
            problems.contains(&format!(
                "  {cid}: in fixtures/cas/regtest but no driven row requests it"
            )),
            "{cid}: {problems:?}"
        );
    }
    let first = crate::cid::Cid::from(held[0]).to_string();
    assert!(
        !problems.iter().any(|p| p.contains(&first)),
        "a requested, held object is not reported"
    );

    // Every held object requested and nothing else: no difference.
    let exact = read_cas_store(&Corpus::test_suite(), "regtest");
    let _ = exact.answer(&held);
    assert!(cas_store_request_mismatches("regtest", &exact).is_empty());
}
