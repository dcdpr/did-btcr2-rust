//! Updates the sidecar lacks: requested by hash in a content round, checked
//! against the hash and the form, and then applied.

use super::*;

/// A Singleton Beacon Signal whose update the sidecar does not hold is
/// asked for by its `update_hash`: the first Find Beacon Signals step
/// returns a content round naming exactly that hash (resolve.md:162-164).
#[test]
fn an_update_the_sidecar_lacks_is_requested_by_hash() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xc1, &chain_first_beacon(&initial));

    let resolver = resolver_without_updates(initial.clone());
    let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    let histories = history_under_first_request(&requests, vec![tx.clone()]);
    match next.process_responses(histories).resolve() {
        Ok(ResolverState::ContentRequests(_, hashes)) => assert_eq!(hashes, vec![h2]),
        other => panic!("expected a content round for v2, got {other:?}"),
    }

    let (_result, rounds) =
        drive_answering_content(resolver_without_updates(initial), vec![tx], &HashMap::new());
    assert_eq!(rounds, vec![vec![h2]], "one content round, naming v2");
}

/// Sidecar first (resolve.md:163): an update the sidecar holds is never
/// asked for.
#[test]
fn the_sidecar_is_consulted_before_the_caller() {
    let (initial, v2, _v3) = chained_two_updates();
    let tx = confirmed_signal_tx(
        v2.json_document_hash(),
        100,
        1_700_000_000,
        0xc2,
        &chain_first_beacon(&initial),
    );
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_answering_content(resolver, vec![tx], &HashMap::new());
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let result = result.expect("the sidecar's v2 applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// A requested update the caller leaves out of its answer is not
/// available: MISSING_UPDATE_DATA naming its hash (resolve.md:164).
#[test]
fn an_update_answered_not_available_is_missing_update_data() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xc3, &chain_first_beacon(&initial));

    let (result, rounds) =
        drive_answering_content(resolver_without_updates(initial), vec![tx], &HashMap::new());
    assert_eq!(rounds, vec![vec![h2]]);
    let err = result.expect_err("an update not available fails resolution");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData);
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(h2.as_bytes()))
    );
}

/// One pass's missing updates are asked for in ONE round, distinct and
/// sorted by their bytes, whatever order the history lists them in. The
/// error for an update not available still names the first one the
/// history announces: the round's order and the error's order are
/// separate. The history lists the larger hash first, so a resolver that
/// raised in the round's order would name the smaller one.
#[test]
fn missing_updates_are_requested_once_per_pass_in_byte_order() {
    let (initial, v2, v3) = chained_two_updates();
    let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
    let (smaller, larger) = if h2.as_bytes() < h3.as_bytes() {
        (h2, h3)
    } else {
        (h3, h2)
    };
    let beacon = chain_first_beacon(&initial);
    let history = vec![
        confirmed_signal_tx(larger, 100, 1_700_000_000, 0xc4, &beacon),
        confirmed_signal_tx(smaller, 110, 1_700_000_100, 0xc5, &beacon),
        confirmed_signal_tx(larger, 120, 1_700_000_200, 0xc6, &beacon),
    ];

    let (result, rounds) =
        drive_answering_content(resolver_without_updates(initial), history, &HashMap::new());
    assert_eq!(
        rounds.len(),
        1,
        "one content round for the pass: {rounds:?}"
    );
    assert_eq!(
        rounds[0],
        vec![smaller, larger],
        "distinct, ascending by bytes"
    );
    assert!(rounds[0][0].as_bytes() < rounds[0][1].as_bytes());

    let err = result.expect_err("neither update is available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData);
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(larger.as_bytes())),
        "the error names the update the history announces first"
    );
}

/// An update the caller supplies resolves exactly as the same update in
/// the sidecar does.
#[test]
fn an_answered_update_resolves_like_a_sidecar_one() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xe2, &chain_first_beacon(&initial));

    let (answered, rounds) = drive_answering_content(
        resolver_without_updates(initial.clone()),
        vec![tx.clone()],
        &HashMap::from([(h2, jcs_bytes(&v2))]),
    );
    assert_eq!(rounds, vec![vec![h2]]);
    let answered = answered.expect("the answered v2 applies");
    assert_eq!(answered.document_metadata.version_id.get(), 2);

    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");
    let (from_sidecar, _) = drive_answering_content(resolver, vec![tx], &HashMap::new());
    let from_sidecar = from_sidecar.expect("the sidecar's v2 applies");
    assert_eq!(answered.document, from_sidecar.document);
    assert_eq!(
        serde_json::to_value(&answered.document_metadata).expect("metadata serializes"),
        serde_json::to_value(&from_sidecar.document_metadata).expect("metadata serializes"),
    );
}

/// Bytes whose SHA-256 is not the requested hash are not the content and
/// are not used (update-data-distribution.md:54): the update is not
/// available.
#[test]
fn content_whose_raw_hash_differs_is_not_used() {
    let (_initial, v2, v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let (result, _rounds) = answer_one_signal(h2, jcs_bytes(&v3));
    let err = result.expect_err("another update's bytes are not v2");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(h2.as_bytes()))
    );
}

/// The raw hash is checked before the size: an oversized blob that is
/// not the content is not available, not a resource limit.
#[test]
fn an_oversized_answer_that_is_not_the_content_is_not_available() {
    let (_initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let (result, _rounds) = answer_one_signal(h2, vec![b' '; MAX_DOCUMENT_BYTES + 1]);
    let err = result.expect_err("the blob is not v2");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
}

/// The content itself past the document bound is refused before it is
/// parsed, as a limit of this resolver, keeping the breach as its cause.
#[test]
fn an_answered_update_over_the_document_bound_is_resource_limit_exceeded() {
    let bytes = vec![b' '; MAX_DOCUMENT_BYTES + 1];
    let (hash, err) = judged_content_error(&bytes);
    assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "update_hash={}: the supplied content is {} bytes; this resolver accepts at most {MAX_DOCUMENT_BYTES}",
            hex::encode(hash.as_bytes()),
            MAX_DOCUMENT_BYTES + 1
        )
    );
    let breach = crate::error::assert_keeps_cause::<LimitBreach>(&err);
    assert_eq!(
        *breach,
        LimitBreach::Size {
            limit: MAX_DOCUMENT_BYTES
        }
    );
}

/// Supplied content that is not JSON cannot have the signal's JSON
/// Document Hash (resolve.md:166), and the fault is in the update.
#[test]
fn an_answered_update_that_is_not_json_is_invalid_did_update() {
    let (hash, err) = judged_content_error(b"not json");
    assert_invalid_did_update(hash, &err, "is not JSON");
}

/// A repeated member name is named at its pointer before the parse keeps
/// only the last value.
#[test]
fn an_answered_update_repeating_a_member_name_is_invalid_did_update() {
    let (hash, err) = judged_content_error(br#"{"a":1,"a":2}"#);
    assert_invalid_did_update(hash, &err, "more than once");
    assert!(err.detail().contains("`/a`"), "names the pointer: {err:?}");
}

/// A number no IEEE 754 double holds exactly is not I-JSON. The integer
/// fits a `u64`, so it is refused the same way with or without
/// serde_json's `arbitrary_precision`.
#[test]
fn an_answered_update_that_is_not_i_json_is_invalid_did_update() {
    let (hash, err) = judged_content_error(br#"{"a":9007199254740993}"#);
    assert_invalid_did_update(hash, &err, "is not I-JSON");
}

/// Content that is JSON, I-JSON and has the announced JSON Document Hash
/// but is not a JSON object is refused as such (resolve.md:165). Bytes
/// that are also not I-JSON report that first: the numbers and the hash
/// are checked before the update is parsed, and both are
/// `INVALID_DID_UPDATE`.
#[test]
fn an_answered_update_that_is_not_a_json_object_is_invalid_did_update() {
    let (hash, err) = judged_content_error(b"[1]");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert!(
        matches!(
            crate::update::update_cause(&err),
            crate::update::Error::NotAnObject
        ),
        "{err:?}"
    );
    assert_eq!(
        err.rendered_detail(),
        format!(
            "update_hash={}: the update is invalid: the update is not a JSON object",
            hex::encode(hash.as_bytes())
        )
    );

    let (hash, err) = judged_content_error(b"[9007199254740993]");
    assert_invalid_did_update(hash, &err, "is not I-JSON");
}

/// The update's own JSON, pretty-printed: the raw hash matches the bytes,
/// but their JSON Document Hash is v2's, not the announced hash.
#[test]
fn an_answered_update_not_in_jcs_form_is_invalid_did_update() {
    let (_initial, v2, _v3) = chained_two_updates();
    let pretty = serde_json::to_vec_pretty(&v2.json).expect("the update serializes");
    let (hash, err) = judged_content_error(&pretty);
    assert_invalid_did_update(hash, &err, "JSON Document Hash of the supplied content");
    assert!(
        err.detail()
            .ends_with(&hex::encode(v2.json_document_hash().as_bytes())),
        "names the JSON Document Hash: {err:?}"
    );
}

/// Content whose hashes both match but which is not a BTCR2 Signed Update
/// is judged like any update (resolve.md:253).
#[test]
fn an_answered_document_that_is_not_a_signed_update_is_invalid_did_update() {
    let (_hash, err) = judged_content_error(br#"{"a":1}"#);
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
}

/// An answered update joins the lookup table: v2 is announced from a
/// genesis beacon and again from the beacon v2 adds, and only the first
/// pass asks for it.
#[test]
fn answered_content_is_not_requested_twice() {
    let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let h2 = update_v2.json_document_hash();
    let histories = HashMap::from([
        (
            addresses[0].clone(),
            vec![confirmed_signal_tx(
                h2,
                200,
                1_700_000_000,
                0xe3,
                &addresses[0],
            )],
        ),
        (
            ROTATED_BEACON_ADDRESS.to_string(),
            vec![confirmed_signal_tx(
                h2,
                250,
                1_700_000_050,
                0xe4,
                ROTATED_BEACON_ADDRESS,
            )],
        ),
    ]);

    let (result, rounds) = drive_histories_answering_content(
        resolver_without_updates(initial),
        histories,
        &HashMap::from([(h2, jcs_bytes(&update_v2))]),
    );
    let result = result.expect("v2 applies and its repeat is a duplicate");
    assert_eq!(result.document_metadata.version_id.get(), 2);
    assert_eq!(
        rounds,
        vec![vec![h2]],
        "the added beacon's pass finds v2 in the table and asks for nothing"
    );
}

/// v2 (from a genesis beacon) adds a beacon, so v4 (also from a genesis
/// beacon) is parked while the added beacon is scanned. That beacon
/// announces v3, which the sidecar lacks: the content round arrives with
/// v4 parked, and once v3 is answered both apply in order.
#[test]
fn a_content_round_mid_batch_keeps_the_parked_tuples() {
    let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
    let addresses = chain_beacon_addresses(&initial);
    let h3 = update_v3.json_document_hash();
    let histories = HashMap::from([
        (
            addresses[0].clone(),
            vec![
                confirmed_signal_tx(
                    update_v4.json_document_hash(),
                    400,
                    1_700_000_200,
                    0xe5,
                    &addresses[0],
                ),
                confirmed_signal_tx(
                    update_v2.json_document_hash(),
                    200,
                    1_700_000_000,
                    0xe6,
                    &addresses[0],
                ),
            ],
        ),
        (
            ROTATED_BEACON_ADDRESS.to_string(),
            vec![confirmed_signal_tx(
                h3,
                300,
                1_700_000_100,
                0xe7,
                ROTATED_BEACON_ADDRESS,
            )],
        ),
    ]);
    let options = ResolutionOptions {
        sidecar_data: Some(SidecarData::new(
            None,
            vec![update_v2, update_v4],
            None,
            None,
        )),
        ..test_options()
    };
    let resolver = Resolver::new(initial, options).expect("the options are valid");

    let (result, rounds) = drive_histories_answering_content(
        resolver,
        histories,
        &HashMap::from([(h3, jcs_bytes(&update_v3))]),
    );
    assert_eq!(rounds, vec![vec![h3]], "only v3 is asked for");
    let result = result.expect("the parked v4 applies after the answered v3");
    assert_eq!(result.document_metadata.version_id.get(), 4);
}

/// Content keyed by a hash the round did not request is refused as a
/// driver error before any answered byte is read, even next to a valid
/// answer to the requested hash. Of two such keys the smaller by bytes
/// is reported, whatever the map's order.
#[test]
fn content_the_round_did_not_request_is_a_driver_error() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xe8, &chain_first_beacon(&initial));
    let smaller = Sha256Hash::from([0x11; 32]);
    let larger = Sha256Hash::from([0x22; 32]);

    let (result, rounds) = drive_answering_content(
        resolver_without_updates(initial.clone()),
        vec![tx.clone()],
        &HashMap::from([(h2, jcs_bytes(&v2))]),
    );
    assert_eq!(rounds, vec![vec![h2]]);
    assert_eq!(
        result
            .expect("the requested answer alone applies")
            .document_metadata
            .version_id
            .get(),
        2,
        "the same answer without the extra keys resolves"
    );

    let resolver = resolver_without_updates(initial);
    let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    let histories = history_under_first_request(&requests, vec![tx]);
    let Ok(ResolverState::ContentRequests(next, hashes)) =
        next.process_responses(histories).resolve()
    else {
        panic!("expected a content round for v2");
    };
    assert_eq!(hashes, vec![h2]);
    let err = next
        .process_content(HashMap::from([
            (h2, jcs_bytes(&v2)),
            (larger, b"{}".to_vec()),
            (smaller, b"{}".to_vec()),
        ]))
        .resolve()
        .expect_err("content the round did not request must not be read");
    assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
    let driver = match err.driver_error() {
        Some(driver @ DriverError::UnrequestedContent { hash }) => {
            assert_eq!(*hash, smaller, "the smaller unrequested hash is reported");
            driver
        }
        other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
    };
    assert_eq!(
        err.problem_details()["detail"],
        format!("the driver did not follow the resolver's request protocol: {driver}"),
    );
}
