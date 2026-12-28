use super::*;

// ──────────────────────────────────────────────────────────────────────
// SMT Beacons end to end: requested like the other beacons, their
// signals judged by Process SMT Beacon against the sidecar's proofs.
// ──────────────────────────────────────────────────────────────────────

/// An SMT signal whose proof and update are both in the sidecar resolves
/// from the sidecar alone: the proof is found by the signal's root,
/// verifies for the DID, and its `updateId` names the sidecar's update
/// (did-btcr2/src/operations/resolve.md:80, :179-181).
#[test]
fn an_smt_signal_whose_proof_and_update_are_in_the_sidecar_resolves_without_content() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let h2 = v2.json_document_hash();
    let tree = honest_cohort(&did, Some(h2.as_bytes()));
    let sidecar = SidecarData::new(None, vec![v2], None, Some(vec![tree.smt_proof(&did)]));

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::SparseMerkleTree)],
        &[(0, tree.root_hash(), 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let result = result.expect("the update the SMT Proof names applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// An SMT signal whose proof is in the sidecar but whose update is not
/// has the update asked for by the hash the proof's `updateId` names, in
/// one content round (did-btcr2/src/operations/resolve.md:162-164, :181).
#[test]
fn an_smt_signal_whose_update_is_only_in_content_takes_one_content_round() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let h2 = v2.json_document_hash();
    let tree = honest_cohort(&did, Some(h2.as_bytes()));
    let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::SparseMerkleTree)],
        &[(0, tree.root_hash(), 100)],
        &HashMap::from([(h2, jcs_bytes(&v2))]),
    );
    assert_eq!(rounds, vec![vec![h2]], "one content round, naming v2");
    let result = result.expect("the update the SMT Proof names applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// An update an SMT Proof's `updateId` names is hashed with the JSON
/// Document Hashing algorithm and compared to that hash
/// (did-btcr2/src/operations/resolve.md:162-166, :181). Content whose raw
/// SHA-256 is the named hash but which is not in JCS form has another
/// JSON Document Hash, so it is `INVALID_DID_UPDATE`.
#[test]
fn an_answered_smt_named_update_not_in_jcs_form_is_invalid_did_update() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let pretty = serde_json::to_vec_pretty(&v2.json).expect("the update serializes");
    let raw = sha256_of(&pretty);
    let tree = honest_cohort(&did, Some(raw.as_bytes()));
    let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::SparseMerkleTree)],
        &[(0, tree.root_hash(), 100)],
        &HashMap::from([(raw, pretty)]),
    );
    assert_eq!(
        rounds,
        vec![vec![raw]],
        "one content round, naming the raw hash"
    );
    let err = result.expect_err("the supplied update is refused");
    assert_invalid_did_update(raw, &err, "JSON Document Hash of the supplied content");
}

/// An SMT Proof rewritten as a bare `updateId` equal to its leaf value
/// verifies for the same root and DID and names that leaf value as its
/// update hash (did-btcr2/src/algorithms.md:185-188). No signed update
/// has that hash: its SHA-256 preimage is the proof's own fields,
/// `hash(nonce) + updateId` for a leaf with both and `hash(nonce)` for a
/// nonce-only leaf, or 64 zero bytes for an empty leaf
/// (did-btcr2/src/algorithms.md:149), and is not JSON. With the rewrite
/// alone in the sidecar, a content round that answers nothing fails the
/// resolution with `MISSING_UPDATE_DATA`, and one that serves the
/// preimage fails it with `INVALID_DID_UPDATE`
/// (did-btcr2/src/operations/resolve.md:162-166).
#[test]
fn an_update_id_only_rewrite_alone_names_no_signed_update() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let nonce = HONEST_NONCE;
    let h2 = v2.json_document_hash();
    let hashed_nonce = sha256_of(&nonce);
    let leaves = [
        (
            "a leaf with a nonce and an updateId",
            Some(nonce.as_slice()),
            Some(h2.as_bytes().as_slice()),
            [hashed_nonce.as_bytes().as_slice(), h2.as_bytes().as_slice()].concat(),
        ),
        (
            "a nonce-only leaf",
            Some(nonce.as_slice()),
            None,
            hashed_nonce.as_bytes().to_vec(),
        ),
        ("an empty leaf", None, None, vec![0u8; 64]),
    ];
    for (leaf, nonce, update_id, preimage) in leaves {
        let tree = Tree::cohort(&did, nonce, update_id);
        let rewrite = SmtProof::from_json_value(update_id_only_rewrite(&tree.smt_proof(&did)))
            .expect("the rewrite parses");
        let named = sha256_of(&preimage);
        assert_eq!(
            rewrite.verify(&did),
            Ok(Some(named)),
            "{leaf}: the rewrite names the hash of the proof's own fields"
        );
        let drive = |content: &HashMap<Sha256Hash, Vec<u8>>| {
            drive_beacon_signals(
                initial.clone(),
                Some(SidecarData::new(
                    None,
                    vec![],
                    None,
                    Some(vec![rewrite.clone()]),
                )),
                &[(0, BeaconType::SparseMerkleTree)],
                &[(0, tree.root_hash(), 100)],
                content,
            )
        };

        let (result, rounds) = drive(&HashMap::new());
        assert_eq!(
            rounds,
            vec![vec![named]],
            "{leaf}: one content round, naming the leaf value"
        );
        let err = result.expect_err("no source holds an update with that hash");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{leaf}: {err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(named.as_bytes())),
            "{leaf}"
        );

        let (result, rounds) = drive(&HashMap::from([(named, preimage.clone())]));
        assert_eq!(
            rounds,
            vec![vec![named]],
            "{leaf}: one content round, naming the leaf value"
        );
        let err = result.expect_err("the preimage is not a signed update");
        assert_invalid_did_update(named, &err, "is not JSON");
    }
}

/// An SMT signal whose root no sidecar proof has as its id is
/// `MISSING_UPDATE_DATA` (did-btcr2/src/operations/resolve.md:179), even
/// with the update in the sidecar, and the proof is never asked of the
/// caller: it is not content-addressed by its own hash.
#[test]
fn an_smt_signal_with_no_proof_in_the_sidecar_is_missing_update_data_without_a_content_round() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let h2 = v2.json_document_hash();
    let root = honest_cohort(&did, Some(h2.as_bytes())).root_hash();
    let sidecar = SidecarData::new(None, vec![v2], None, None);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::SparseMerkleTree)],
        &[(0, root, 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let err = result.expect_err("a root with no proof fails the resolution");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(err.detail(), no_smt_proof_detail(root));
}

/// A sidecar whose only proof has non-zero pad bits in its id ignores it
/// (did-btcr2/src/operations/resolve.md:82), so the signal's root has no
/// proof; the detail counts the ignored proof, which resolve.md:64 lets
/// the resolver report.
#[test]
fn an_smt_signal_whose_only_proof_has_a_pad_bit_id_names_the_ignored_proof() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let tree = honest_cohort(&did, Some(v2.json_document_hash().as_bytes()));
    let sidecar = SidecarData::from_json_value(
        serde_json::json!({ "smtProofs": [with_pad_bit_id(tree.proof(&did))] }),
    )
    .expect("a proof with pad bits in its id is ignored, not refused");

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::SparseMerkleTree)],
        &[(0, tree.root_hash(), 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let err = result.expect_err("the only proof is ignored");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "{}; 1 proof in the sidecar was ignored because its id does not decode",
            no_smt_proof_detail(tree.root_hash())
        )
    );
}

/// A proof under the signal's root that does not verify for the DID (here
/// another cohort member's) fails the resolution as `INVALID_SIGNAL_DATA`
/// (did-btcr2/src/operations/resolve.md:181), the verifier's failure kept
/// as the cause, and no content is asked.
#[test]
fn an_smt_proof_that_does_not_verify_fails_the_resolution_as_invalid_signal_data() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let tree = honest_cohort(&did, Some(v2.json_document_hash().as_bytes()));
    let other = tree.smt_proof(&external_did(COHORT_SEEDS[0]));
    let sidecar = SidecarData::new(None, vec![v2], None, Some(vec![other]));

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::SparseMerkleTree)],
        &[(0, tree.root_hash(), 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let err = result.expect_err("a proof that does not verify fails the resolution");
    assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "smt_root={}: the SMT Proof for this root does not verify for {}",
            hex::encode(tree.root_hash().as_bytes()),
            did.encode()
        )
    );
    assert_eq!(
        assert_keeps_cause::<SmtVerifyError>(&err),
        &SmtVerifyError::RootMismatch
    );
}

/// A verified proof without an `updateId` announces no update
/// (did-btcr2/src/operations/resolve.md:181): the DID stays at its
/// genesis version and no content is asked.
#[test]
fn an_smt_proof_without_an_update_id_leaves_the_did_at_version_1() {
    let (initial, _v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let tree = honest_cohort(&did, None);
    let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::SparseMerkleTree)],
        &[(0, tree.root_hash(), 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let result = result.expect("a nonce-only proof announces no update");
    assert_eq!(result.document_metadata.version_id.get(), 1);
}

/// The DID's proof and another cohort member's proof under one root
/// resolve the same in either sidecar order: the member's proof does not
/// verify for the DID, so it has no effect
/// (did-btcr2/src/operations/resolve.md:64).
#[test]
fn smt_proofs_under_one_root_resolve_the_same_in_either_order() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let tree = honest_cohort(&did, Some(v2.json_document_hash().as_bytes()));
    let own = tree.smt_proof(&did);
    let other = tree.smt_proof(&external_did(COHORT_SEEDS[0]));
    for (order, proofs) in [
        ("the DID's proof first", vec![own.clone(), other.clone()]),
        ("the member's proof first", vec![other, own]),
    ] {
        let sidecar = SidecarData::new(None, vec![v2.clone()], None, Some(proofs));
        let (result, rounds) = drive_beacon_signals(
            initial.clone(),
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, tree.root_hash(), 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "{order}: no content round: {rounds:?}");
        let result = result.unwrap_or_else(|e| panic!("{order}: v2 applies: {e:?}"));
        assert_eq!(result.document_metadata.version_id.get(), 2, "{order}");
    }
}

/// An SMT signal the sidecar shows fails stops the first content round:
/// a Singleton signal judged after it, whose update is only in content,
/// has nothing fetched, and the resolution fails on the SMT root, whether
/// the root has no proof, only a malformed one, or only one ignored because
/// its `id` does not decode. An update in front of it, only in content too,
/// is still asked for.
#[test]
fn a_failing_smt_signal_fetches_no_content_for_the_signals_behind_it() {
    let (initial, v2, v3) = chained_two_updates();
    let did = &initial.fields.id;
    let tree = honest_cohort(did, Some(v3.json_document_hash().as_bytes()));
    let honest = tree.proof(did);
    let root = tree.root_hash();
    for (name, smt_proofs, code, detail) in [
        (
            "no proof under the root",
            vec![],
            ErrorCode::MissingUpdateData,
            no_smt_proof_detail(root),
        ),
        (
            "only a malformed proof",
            vec![with_proof_member(honest.clone(), "hashes", None)],
            ErrorCode::InvalidSignalData,
            format!(
                "smt_root={}: the SMT Proof for this root does not verify for {}",
                hex::encode(root.as_bytes()),
                did.encode()
            ),
        ),
        (
            "only a proof whose id does not decode",
            vec![with_proof_member(honest, "id", None)],
            ErrorCode::MissingUpdateData,
            format!(
                "{}; 1 proof in the sidecar was ignored because its id does not decode",
                no_smt_proof_detail(root)
            ),
        ),
    ] {
        let case = HeldSignal {
            name: name.to_owned(),
            sidecar: serde_json::json!({ "smtProofs": smt_proofs }),
            beacon_type: BeaconType::SparseMerkleTree,
            signal_bytes: root,
            code,
            detail,
        };
        assert_fetches_nothing_behind(&case, &initial, &v2, &v3);
    }
}

/// A Singleton signal judged before a failing SMT signal still has its
/// missing update asked in the first content round; the resolution then
/// fails on the SMT root.
#[test]
fn a_singleton_signal_before_a_failing_smt_signal_still_has_its_update_asked() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let root = honest_cohort(&initial.fields.id, Some(h2.as_bytes())).root_hash();

    let (result, rounds) = drive_beacon_signals(
        initial,
        None,
        &[(1, BeaconType::SparseMerkleTree)],
        &[(0, h2, 100), (1, root, 110)],
        &HashMap::from([(h2, jcs_bytes(&v2))]),
    );
    assert_eq!(rounds, vec![vec![h2]], "the Singleton update is asked");
    let err = result.expect_err("the SMT root has no proof");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(err.detail(), no_smt_proof_detail(root));
}

/// A signal of any Beacon Type whose held update is refused at the match
/// decides the resolution before any content behind it is asked for, so a
/// content source that is down cannot hide its INVALID_DID_UPDATE: with
/// nothing in front no content round is asked, and with an update in front
/// that is only in content, that one alone is.
#[test]
fn a_refused_held_update_fetches_no_content_for_the_signals_behind_it() {
    let (initial, v2, v3) = chained_two_updates();
    for case in signals_the_sidecar_shows_fail(&initial.fields.id, &v3) {
        assert_fetches_nothing_behind(&case, &initial, &v2, &v3);
    }
}

/// The same for a CAS signal whose held announcement fails for the
/// resolved DID, one that is not a JSON object included
/// (did-btcr2/src/operations/resolve.md:174).
#[test]
fn a_failing_held_announcement_fetches_no_content_for_the_signals_behind_it() {
    let (initial, v2, v3) = chained_two_updates();
    let did = &initial.fields.id;
    for (name, json, _) in malformed_announcements(did, v3.json_document_hash()) {
        let case = HeldSignal {
            sidecar: serde_json::json!({ "casUpdates": [json] }),
            ..held_announcement_signal(name, &json, &v3)
        };
        assert_fetches_nothing_behind(&case, &initial, &v2, &v3);
    }
}

/// Resolve `initial` with `case`'s signal and a later signal of `v3`,
/// which only content holds, first with nothing in front and then behind
/// a signal of `v2`, also only in content. Both end with `case`'s error; the first asks no content round, the second one
/// round, for `v2` alone.
fn assert_fetches_nothing_behind(
    case: &HeldSignal,
    initial: &InitialDocument,
    v2: &Update,
    v3: &Update,
) {
    let name = &case.name;
    let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
    let content = HashMap::from([(h2, jcs_bytes(v2)), (h3, jcs_bytes(v3))]);
    let failing = (1, case.signal_bytes, 110);
    for (signals, expected_rounds) in [
        (vec![failing, (2, h3, 120)], vec![]),
        (vec![(0, h2, 100), failing, (2, h3, 120)], vec![vec![h2]]),
    ] {
        let (result, rounds) = drive_beacon_signals(
            initial.clone(),
            Some(case.sidecar()),
            &[(1, case.beacon_type)],
            &signals,
            &content,
        );
        assert_eq!(rounds, expected_rounds, "{name}: the content rounds");
        let err = result.expect_err(name);
        assert_eq!(err.code(), case.code, "{name}: {err:?}");
        assert!(err.detail().starts_with(&case.detail), "{name}: {err:?}");
    }
}

/// A Singleton update the sidecar lacks and an update a sidecar SMT Proof
/// names that the sidecar lacks are asked in one content round, sorted by
/// their bytes: what an SMT signal announces is decided from the sidecar
/// alone, so it joins the first round.
#[test]
fn a_missing_singleton_update_and_an_smt_named_update_share_the_first_content_round() {
    let (initial, v2, v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
    let tree = honest_cohort(&did, Some(h3.as_bytes()));
    let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(1, BeaconType::SparseMerkleTree)],
        &[(0, h2, 100), (1, tree.root_hash(), 110)],
        &HashMap::from([(h2, jcs_bytes(&v2)), (h3, jcs_bytes(&v3))]),
    );
    assert_eq!(rounds.len(), 1, "one content round: {rounds:?}");
    assert_eq!(
        rounds[0],
        byte_order(vec![h2, h3]),
        "distinct, ascending by bytes"
    );
    let result = result.expect("v2 and the update the SMT Proof names apply");
    assert_eq!(result.document_metadata.version_id.get(), 3);
}

/// An SMT beacon an applied update adds is requested at the next request
/// build and its signal is processed as an SMT signal: U1, announced on a
/// genesis beacon at height 100, adds the beacon; its history carries, at
/// height 110, a root whose sidecar proof names U2, so the SMT arm decides
/// the outcome, not the height filter
/// (did-btcr2/src/operations/resolve.md:142).
#[test]
fn an_smt_beacon_an_update_adds_is_scanned_and_its_signal_applies() {
    let (did, initial, u1, u2) = chained_smt_beacon_addition();
    let tree = honest_cohort(&did, Some(u2.json_document_hash().as_bytes()));
    let beacon = chain_first_beacon(&initial);
    let histories = HashMap::from([
        (
            beacon.clone(),
            vec![confirmed_signal_tx(
                u1.json_document_hash(),
                100,
                1_700_000_100,
                0xe1,
                &beacon,
            )],
        ),
        (
            ROTATED_BEACON_ADDRESS.to_string(),
            vec![confirmed_signal_tx(
                tree.root_hash(),
                110,
                1_700_000_110,
                0xe2,
                ROTATED_BEACON_ADDRESS,
            )],
        ),
    ]);
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(
            None,
            vec![u1, u2],
            None,
            Some(vec![tree.smt_proof(&did)]),
        )),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_histories_answering_content(resolver, histories, &HashMap::new());
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let result = result.expect("U1 adds the SMT beacon, whose signal applies U2");
    assert_eq!(result.document_metadata.version_id.get(), 3);
}
