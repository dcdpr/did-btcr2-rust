//! The first content round: what it asks for ahead of the walk, and the signal
//! it stops at.

use super::*;

/// The first content round over `case`'s signal, with a Singleton signal
/// of content the sidecar lacks in front of it (`0x07`) and one behind it
/// (`0x08`).
fn first_round_around(case: &HeldSignal) -> Vec<Sha256Hash> {
    let resolver = resolver_with(case.sidecar(), TEST_CHAIN_TIP);
    let signals = [
        (BeaconType::Singleton, Sha256Hash::from([0x07; 32])),
        (case.beacon_type, case.signal_bytes),
        (BeaconType::Singleton, Sha256Hash::from([0x08; 32])),
    ]
    .map(|(beacon_type, bytes)| beacon_signal(&resolver, beacon_type, bytes));
    resolver.first_content_round(&signals)
}

/// The first content round stops at a signal of any Beacon Type whose
/// held update is refused at the match: what stands in front of it is
/// asked for, what stands behind it is not, and the walk raises the
/// signal's own error (did-btcr2/src/operations/resolve.md:152-167).
#[test]
fn the_first_content_round_stops_at_a_signal_whose_held_update_is_refused() {
    let did = qgpakaw4_did();
    let (_initial, v2, _v3) = chained_two_updates();
    for case in signals_the_sidecar_shows_fail(&did, &v2) {
        assert_first_round_stops_at(&case);
    }
}

/// The walk refuses `case`'s signal with its code and detail, and the first content round stops at it: what stands in front of it is
/// asked for, what stands behind it is not.
fn assert_first_round_stops_at(case: &HeldSignal) {
    let name = &case.name;
    let mut resolver = resolver_with(case.sidecar(), TEST_CHAIN_TIP);
    let signal = beacon_signal(&resolver, case.beacon_type, case.signal_bytes);
    let err = resolver
        .process_beacon_signals(&unanswered_pass(vec![signal]), false)
        .expect_err(name);
    assert_eq!(err.code(), case.code, "{name}: {err:?}");
    assert!(err.detail().starts_with(&case.detail), "{name}: {err:?}");

    assert_eq!(
        first_round_around(case),
        vec![Sha256Hash::from([0x07; 32])],
        "{name}"
    );
}

/// The first content round stops at a CAS signal whose held announcement
/// fails for the resolved DID, one that is not a JSON object included
/// (did-btcr2/src/operations/resolve.md:174). A
/// fault under another DID does not stop it.
#[test]
fn the_first_content_round_stops_at_a_held_announcement_that_fails() {
    let did = qgpakaw4_did();
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    for (name, json, _) in malformed_announcements(&did, h2) {
        assert_first_round_stops_at(&held_announcement_signal(name, &json, &v2));
    }
    for (name, entry, _) in malformed_entries(&initial.fields.id, h2) {
        for json in [
            serde_json::json!({ chained_did(&initial): entry }),
            serde_json::json!({ chained_did(&initial): entry, did.encode(): h2 }),
        ] {
            assert_eq!(
                first_round_around(&held_announcement_signal(name, &json, &v2)),
                vec![Sha256Hash::from([0x07; 32]), Sha256Hash::from([0x08; 32])],
                "{json}"
            );
        }
    }
}

/// A held update malformed only in a member read when it is applied does
/// not stop the first content round: whether the update is ever applied is
/// not known yet (resolve.md:184-242).
#[test]
fn the_first_content_round_goes_on_past_an_update_refused_only_when_applied() {
    let did = qgpakaw4_did();
    let (_initial, v2, _v3) = chained_two_updates();
    for (fault, json) in with_each_apply_member_malformed(&v2) {
        for case in signals_naming_a_held_update(&did, &json) {
            let name = format!("{}: {fault}", case.name);
            assert_eq!(
                first_round_around(&case),
                vec![Sha256Hash::from([0x07; 32]), Sha256Hash::from([0x08; 32])],
                "{name}"
            );
        }
    }
}

/// An update a held CAS Announcement names and the sidecar lacks does not
/// stop the first content round and is not in it: the second round asks
/// for it.
#[test]
fn an_update_a_held_announcement_names_waits_for_the_second_content_round() {
    let did = qgpakaw4_did();
    let update_hash = Sha256Hash::from([0x09; 32]);
    let announcement = announcement_naming(did.encode(), update_hash);
    let case = HeldSignal {
        name: "a held announcement".to_owned(),
        sidecar: serde_json::json!({ "casUpdates": [announcement.as_ref()] }),
        beacon_type: BeaconType::Cas,
        signal_bytes: announcement.json_document_hash(),
        code: ErrorCode::InvalidDidUpdate,
        detail: String::new(),
    };
    let mut resolver = resolver_with(case.sidecar(), TEST_CHAIN_TIP);
    let signal = beacon_signal(&resolver, case.beacon_type, case.signal_bytes);
    let second = resolver.process_beacon_signals(&unanswered_pass(vec![signal]), false);
    assert!(
        matches!(&second, Ok(Tuples::NeedUpdates(round)) if *round == [update_hash]),
        "{second:?}"
    );
    assert_eq!(
        first_round_around(&case),
        vec![Sha256Hash::from([0x07; 32]), Sha256Hash::from([0x08; 32])]
    );
}

/// An SMT-named update the first content round asked and the caller left
/// out is not available: the walk finds it in `pass.asked` and raises
/// `MISSING_UPDATE_DATA` for it instead of asking a second round.
#[test]
fn the_walk_does_not_ask_again_for_an_smt_named_update_the_first_round_asked() {
    let did = qgpakaw4_did();
    let update_hash = Sha256Hash::from(HONEST_UPDATE_ID);
    let tree = honest_cohort(&did, Some(update_hash.as_bytes()));
    let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
    let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, tree.root_hash());
    let pass = Pass {
        signals: vec![signal],
        answers: HashMap::new(),
        asked: HashSet::from([update_hash]),
    };
    let err = resolver
        .process_beacon_signals(&pass, false)
        .expect_err("an asked update left out is missing");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(err.detail(), format!("update_hash={}", "0b".repeat(32)));
}
