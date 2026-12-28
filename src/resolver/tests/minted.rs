//! Replays of the minted chains: updates across rotating beacons, and a fork.

use super::*;

/// The minted multi-update chain, replayed from the snapshot taken of the
/// chain it was published on.
///
/// WHAT THIS COVERS THAT NO UPSTREAM VECTOR CAN. Every vendor vector whose
/// resolution is past genesis carries exactly one update announced from one
/// beacon address, so four properties have nowhere else to be observed:
///
/// 1. **Multi-update sequencing across rotating beacons.** Three updates
///    (v2, v3, v4) were announced from three DIFFERENT beacon addresses in
///    three different blocks. Applying them in the wrong order fails at the
///    `sourceHash` chain check, so reaching version 4 is evidence the walk
///    ordered them by version and height rather than by arrival.
/// 2. **The on-chain deactivation short-circuit.** The v4 update sets
///    `deactivated`, and this is the only chain where a resolver could go on
///    to request more signals afterwards — see the round-log assertion below.
/// 3. **`confirmations` provenance with something to choose between.** Three
///    signals at three heights means the assertion "the resolver used the
///    MOST RECENT applied update's block" can fail; on a single-signal vendor
///    row there is only one height it could have used.
/// 4. **Mid-walk version bounds.** On a two-version chain `versionId = 1`
///    stops before the first tuple and `versionId = 2` is the terminal
///    state, so no bound stops the walk in the MIDDLE. This chain has four versions,
///    which makes 2 and 3 real bounds.
///
/// Everything asserted against — the DID, the network, the heights, the
/// block times, the tip, the sidecar and the expected document — is read out
/// of the fixture. Re-minting the scenario onto a different chain therefore
/// regenerates the data without touching this test.
///
/// Unconditional: the fixture lives in this repository, not in the
/// `test-suite/` submodule, so there is nothing to skip on.
///
/// Spec: did-btcr2/src/operations/resolve.md — "Process Next Update"
/// steps 1 to 4 and 6 (resolve.md:186-201).
/// The resolver still resolves at steps 1 and 6, while since
/// did-btcr2#391 the spec copies the state into `requested_state` there
/// and processes the rest of the history.
#[test]
fn minted_chain_sequences_updates_across_rotating_beacons() {
    use crate::identifier::Did;

    let id = "minted/clean-rotating-beacons";
    let f = read_chain_fixture(id);
    let did: Did = f
        .did
        .as_deref()
        .unwrap_or_else(|| panic!("{id}: a minted fixture records the DID it published"))
        .parse()
        .unwrap_or_else(|e| panic!("{id}: the fixture's DID must parse: {e}"));
    let expected = f
        .expected
        .as_ref()
        .unwrap_or_else(|| panic!("{id}: a minted fixture records its expected resolution"));
    let sidecar_json = f
        .sidecar
        .clone()
        .unwrap_or_else(|| panic!("{id}: a minted fixture carries the sidecar it was minted with"));

    // ONE options assembly, exactly as `drive_resolve` does it: the sidecar
    // object verbatim plus the captured tip. Every drive below differs ONLY
    // in its target condition, so a bound cannot silently be testing a
    // different resolution.
    let make_options = |version_id: Option<VersionId>, version_time: Option<VersionTime>| {
        let sidecar = SidecarData::from_json_value(sidecar_json.clone())
            .unwrap_or_else(|e| panic!("{id}: the fixture's sidecar must parse: {e}"));
        ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(f.tip_height),
            version_id,
            version_time,
            ..test_options()
        }
    };
    let resolver_for = |version_id, version_time| {
        Document::resolve(&did, make_options(version_id, version_time))
            .unwrap_or_else(|e| panic!("{id}: the resolver must accept the minted DID: {e}"))
    };

    // --- The chain is still the chain this test was written for ----------
    //
    // Read off the fixture rather than written down, so a re-mint that lost
    // the rotation (or collapsed the three announcements into one block)
    // fails HERE, by name, instead of silently weakening every assertion
    // below into a restatement of a single-signal row.
    let heights: BTreeSet<u32> = f.signals.iter().map(|s| s.block_height).collect();
    let addresses: BTreeSet<&str> = f.signals.iter().map(|s| s.address.as_str()).collect();
    assert_eq!(
        f.signals.len(),
        3,
        "{id}: this scenario is three announced updates; the capture holds {} signal(s)",
        f.signals.len()
    );
    assert_eq!(
        heights.len(),
        3,
        "{id}: the three announcements must sit in three DISTINCT blocks, or sequencing \
         by block height is not being exercised — heights: {heights:?}"
    );
    assert_eq!(
        addresses.len(),
        3,
        "{id}: the three announcements must come from three DISTINCT beacon addresses, or \
         beacon rotation is not being exercised — addresses: {addresses:?}"
    );

    // --- The terminal state ---------------------------------------------
    let (result, rounds) = drive_capture_rounds(resolver_for(None, None), &f, id);
    let result =
        result.unwrap_or_else(|e| panic!("{id}: the minted clean chain must resolve: {e}"));
    let terminal_json = resolved_document_json(&result.document, id);

    assert_eq!(
        terminal_json, expected["didDocument"],
        "{id}: the resolved didDocument must equal the fixture's expected didDocument"
    );
    assert_eq!(
        result.document_metadata.version_id.get(),
        4,
        "{id}: three applied updates walk genesis (1) to version 4"
    );
    assert!(
        result.document_metadata.deactivated,
        "{id}: the terminal update sets `deactivated`, so the resolved metadata must say so"
    );
    // Cross-check the fixture's own expected metadata block. `versionId` is
    // an ASCII STRING per the specification; asserting the ENCODING here
    // keeps a minted fixture from drifting into a number encoding.
    assert_eq!(
        expected["didDocumentMetadata"]["versionId"].as_str(),
        Some("4"),
        "{id}: the fixture's expected versionId must be the ASCII string \"4\", not a \
         JSON number"
    );
    assert_eq!(
        expected["didDocumentMetadata"]["deactivated"].as_bool(),
        Some(true),
        "{id}: the fixture's expected metadata must record the deactivation"
    );

    // --- confirmations, by provenance, with a real choice ----------------
    let latest = f
        .latest_signal()
        .unwrap_or_else(|| panic!("{id}: the capture must carry at least one beacon signal"));
    assert_eq!(
        latest.block_height,
        heights.iter().copied().max().expect("three heights"),
        "{id}: the announcement carrying the last update must also be the one in \
         the highest block — the fixture reader requires the two orders to agree, \
         so a divergence is a fixture problem and not something to assert around \
         here"
    );
    assert_eq!(
        result.document_metadata.confirmations,
        f.tip_height
            .saturating_sub(latest.block_height)
            .saturating_add(1),
        "{id}: confirmations must derive from the MOST-RECENTLY-APPLIED update's block \
         ({} at tip {}), not the first applied update's block and not the tip",
        latest.block_height,
        f.tip_height
    );

    // --- The genesis reference ------------------------------------------
    //
    // An independent producer of the pre-walk state: same DID, same options,
    // no signals fed, so the resolver applies nothing.
    let genesis = resolve_with_no_signals(resolver_for(None, None));
    let genesis_json = resolved_document_json(&genesis.document, id);
    assert_eq!(
        genesis.document_metadata.version_id.get(),
        1,
        "{id}: a resolve with no signals fed is the genesis state"
    );
    let genesis_beacons: BTreeSet<String> = genesis
        .document
        .beacons()
        .map(|beacon| beacon.descriptor.to_string())
        .collect();

    // --- The mid-walk re-scan and the deactivation short-circuit, observed
    // --- by what WAS and was NOT asked -----------------------------------
    //
    // The v2 update adds a FOURTH beacon service and v3 is announced from
    // it, between two announcements from genesis beacons. The beacon set
    // is re-checked after every applied update, so the walk asks for the
    // added beacon's history right after v2 applies (round 2) and takes
    // v3 from that answer before v4. The deactivating v4 then resolves
    // the document after scanning any beacon it added (it adds none), so
    // no round follows it. Everything is read
    // off the capture — the genesis beacons off the no-signal resolve, the
    // added one as the announcing address the genesis document does not
    // carry — so a re-mint does not touch this test. A resolver that did
    // not re-scan would meet v4 with version 2 in force and raise
    // LATE_PUBLISHING above; one that did not stop at `deactivated` would
    // issue a third round and be caught here.
    assert_eq!(
        rounds.len(),
        2,
        "{id}: the beacon v2 adds is scanned after v2 applies, and applying the \
         deactivating update must resolve after scanning any beacon it added (none) and \
         process no further beacon signals — rounds: {rounds:?}"
    );
    let requested: BTreeSet<String> = rounds[0].iter().cloned().collect();
    assert_eq!(
        requested, genesis_beacons,
        "{id}: the first round must request exactly the genesis document's beacon \
         addresses"
    );
    let added: Vec<&str> = addresses
        .iter()
        .copied()
        .filter(|address| !genesis_beacons.contains(*address))
        .collect();
    assert_eq!(
        added.len(),
        1,
        "{id}: exactly one announcement must come from a beacon the genesis document \
         does not carry — the one v2 adds; announcing addresses: {addresses:?}"
    );
    let added = added[0];
    assert_eq!(
        rounds[1],
        vec![added.to_string()],
        "{id}: the second round must request exactly the beacon the v2 update added"
    );
    let added_height = f
        .signals
        .iter()
        .find(|s| s.address == added)
        .map(|s| s.block_height)
        .expect("the added beacon announces exactly one signal");
    let (first, last) = (
        *heights.iter().next().expect("three heights"),
        *heights.iter().next_back().expect("three heights"),
    );
    assert!(
        first < added_height && added_height < last,
        "{id}: the announcement from the added beacon must sit BETWEEN the two \
         announcements from genesis beacons, or the re-scan is not what sequences \
         this history — added at {added_height}, genesis at {first} and {last}"
    );

    // --- versionId = 1: scan the genesis beacons, then stop ---------------
    //
    // Find Beacon Signals precedes Process Next Update, whose step 1 holds
    // the versionId stop, so even the bound equal to the starting version
    // reads the genesis beacons' histories once. The stop is taken before
    // any tuple is applied and before any block is requested, so the walk
    // ends after exactly that one round.
    let (v1, v1_rounds) =
        drive_capture_rounds(resolver_for(Some(requested_version(1)), None), &f, id);
    let v1 = v1.unwrap_or_else(|e| panic!("{id}: the versionId = 1 bound must resolve: {e}"));
    assert_eq!(
        v1_rounds.len(),
        1,
        "{id}: a versionId bound equal to the starting version scans the genesis beacons \
         and stops — rounds: {v1_rounds:?}"
    );
    let v1_requested: BTreeSet<String> = v1_rounds[0].iter().cloned().collect();
    assert_eq!(
        v1_requested, genesis_beacons,
        "{id}: the versionId = 1 round must request exactly the genesis beacon addresses"
    );
    assert_eq!(
        v1.document_metadata.version_id.get(),
        1,
        "{id}: the versionId = 1 bound resolves version 1"
    );
    assert_eq!(
        resolved_document_json(&v1.document, id),
        genesis_json,
        "{id}: the versionId = 1 bound must restate the genesis document"
    );

    // --- versionId = 2 and 3: the walk stops in the MIDDLE ----------------
    let (v2, v2_rounds) =
        drive_capture_rounds(resolver_for(Some(requested_version(2)), None), &f, id);
    let v2 = v2.unwrap_or_else(|e| panic!("{id}: the versionId = 2 bound must resolve: {e}"));
    let v2_json = resolved_document_json(&v2.document, id);
    assert!(
        !v2_rounds.is_empty(),
        "{id}: a mid-walk versionId bound must READ the chain — a bound that resolved \
         without issuing a request proves nothing about stopping"
    );
    assert_eq!(
        v2.document_metadata.version_id.get(),
        2,
        "{id}: the versionId = 2 bound must stop after the first applied update"
    );

    let (v3, _v3_rounds) =
        drive_capture_rounds(resolver_for(Some(requested_version(3)), None), &f, id);
    let v3 = v3.unwrap_or_else(|e| panic!("{id}: the versionId = 3 bound must resolve: {e}"));
    let v3_json = resolved_document_json(&v3.document, id);
    assert_eq!(
        v3.document_metadata.version_id.get(),
        3,
        "{id}: the versionId = 3 bound must stop after the second applied update"
    );

    // Four stages of one chain, pairwise distinct. Two equal stages would
    // mean an update did not apply — and the versionId assertions above
    // cannot see that, because they read a counter rather than the document.
    let stages = [
        ("genesis", &genesis_json),
        ("version 2", &v2_json),
        ("version 3", &v3_json),
        ("the terminal version 4", &terminal_json),
    ];
    for (i, (left_name, left)) in stages.iter().enumerate() {
        for (right_name, right) in &stages[i + 1..] {
            assert_ne!(
                left, right,
                "{id}: the four stages of this chain must be pairwise distinct; {left_name} \
                 equals {right_name}, which means an update did not apply"
            );
        }
    }

    // --- The time bound, against a real captured block mediantime ---------
    let bound = version_time_probe_bound(&f, id);
    let (before, before_rounds) = drive_capture_rounds(resolver_for(None, Some(bound)), &f, id);
    let before = before.unwrap_or_else(|e| panic!("{id}: the versionTime bound must resolve: {e}"));
    assert!(
        !before_rounds.is_empty(),
        "{id}: the versionTime bound must READ the chain"
    );
    assert_eq!(
        before.document_metadata.version_id.get(),
        1,
        "{id}: a versionTime one second before the earliest announcing block's \
         mediantime ({bound}) must resolve to version 1"
    );
    assert_eq!(
        resolved_document_json(&before.document, id),
        genesis_json,
        "{id}: a versionTime before the first update must resolve the genesis document"
    );
}

/// The minted late-publishing fork, replayed from the snapshot taken of the
/// chain it was published on.
///
/// THE FORK IS A HISTORICAL FACT, NOT A REPLAY-TIME ARRANGEMENT. Two
/// conflicting updates, both claiming version 2, were signed and announced
/// from the SAME beacon address in two different blocks. Both transactions
/// are on the chain; the capture holds them; the sidecar holds both payloads.
/// The resolver is therefore rejecting a history that actually exists,
/// rather than a hand-assembled pair of in-memory structs — which is what
/// the unit-level `confirm_duplicate` tests in `update.rs` do, and what no
/// upstream vector demonstrates at all.
///
/// The chain is read from the fixture, so this test covers whichever chain
/// the scenario was last minted on.
///
/// Spec: did-btcr2/src/operations/resolve.md:227 (Confirm Duplicate Update,
/// `LATE_PUBLISHING` when the hashes differ).
#[test]
fn minted_fork_raises_late_publishing() {
    use crate::identifier::Did;

    let id = "minted/late-publishing-fork";
    let f = read_chain_fixture(id);
    let did: Did = f
        .did
        .as_deref()
        .unwrap_or_else(|| panic!("{id}: a minted fixture records the DID it published"))
        .parse()
        .unwrap_or_else(|e| panic!("{id}: the fixture's DID must parse: {e}"));
    let expected = f
        .expected
        .as_ref()
        .unwrap_or_else(|| panic!("{id}: a minted fixture records its expected resolution"));
    let sidecar_json = f
        .sidecar
        .clone()
        .unwrap_or_else(|| panic!("{id}: a minted fixture carries the sidecar it was minted with"));

    // --- The fork is still there ----------------------------------------
    //
    // Asserted BEFORE driving, so a re-mint that lost the anomaly fails here
    // by name instead of surfacing as a confusing resolver failure — or,
    // worse, as a green run of a test that no longer has a fork to reject.
    let addresses: BTreeSet<&str> = f.signals.iter().map(|s| s.address.as_str()).collect();
    let heights: BTreeSet<u32> = f.signals.iter().map(|s| s.block_height).collect();
    assert_eq!(
        f.signals.len(),
        2,
        "{id}: the fork is two announcements; the capture holds {} signal(s)",
        f.signals.len()
    );
    assert_eq!(
        addresses.len(),
        1,
        "{id}: both conflicting announcements must come from ONE beacon address — \
         addresses: {addresses:?}"
    );
    assert_eq!(
        heights.len(),
        2,
        "{id}: the two announcements must sit in two DISTINCT blocks, or the later one is \
         not late — heights: {heights:?}"
    );

    let updates = sidecar_json["updates"]
        .as_array()
        .unwrap_or_else(|| panic!("{id}: the fixture's sidecar must carry an updates array"));
    assert_eq!(
        updates.len(),
        2,
        "{id}: the fork's sidecar must carry BOTH conflicting update payloads; it carries {}",
        updates.len()
    );
    for (i, update) in updates.iter().enumerate() {
        assert_eq!(
            update["targetVersionId"].as_u64(),
            Some(2),
            "{id}: sidecar update {i} must claim version 2 — a fork is two updates at the \
             SAME version"
        );
    }
    assert_ne!(
        updates[0], updates[1],
        "{id}: the two version-2 updates must DIFFER; two identical announcements are a \
         benign duplicate, not a fork"
    );

    // --- The resolver rejects the history --------------------------------
    let sidecar = SidecarData::from_json_value(sidecar_json.clone())
        .unwrap_or_else(|e| panic!("{id}: the fixture's sidecar must parse: {e}"));
    let options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        chain_tip_height: Some(f.tip_height),
        ..test_options()
    };
    let resolver = Document::resolve(&did, options)
        .unwrap_or_else(|e| panic!("{id}: the resolver must accept the minted DID: {e}"));
    let (result, rounds) = drive_capture_rounds(resolver, &f, id);

    assert!(
        !rounds.is_empty(),
        "{id}: the rejection must come from READING the chain, not from refusing the DID"
    );
    let error = match result {
        Err(error) => error,
        Ok(resolved) => panic!(
            "{id}: resolving a forked history must fail, but it resolved to version {} — \
             the resolver walked past a conflicting same-version announcement",
            resolved.document_metadata.version_id.get()
        ),
    };
    // Matched on the error CODE, not on a formatted string: the outer
    // error's Display is a fixed sentence, so a message comparison would
    // pass for any FSM error at all. The lower-height branch applies
    // (signals are sorted ascending by (targetVersionId, block_height)) and
    // the higher-height one reaches `confirm_duplicate`, whose hash
    // mismatch raises this.
    let btcr2_error = &error;
    assert_eq!(
        btcr2_error.code(),
        ErrorCode::LatePublishing,
        "{id}: a forked history must raise a late-publishing error, got {btcr2_error:?}"
    );
    assert_eq!(
        btcr2_error.code().type_uri(),
        "https://btcr2.dev/ns#LATE_PUBLISHING",
        "{id}: the forked history reports the late-publishing problem type"
    );

    // The fixture's recorded expectation IS the crate's code for the
    // error just matched — the two are tied here rather than both being
    // spelled out as a literal in two places.
    assert_eq!(
        expected["error"].as_str(),
        Some(btcr2_error.code().name()),
        "{id}: the fixture's expected error must be the code this error reports"
    );
}
