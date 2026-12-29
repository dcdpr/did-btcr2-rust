//! Updates with a malformed member: refused at the step that uses the member,
//! without effect when never applied.

use super::*;

/// An update whose `sourceHash` or `targetHash` is not base64url without
/// padding (an `=`, a symbol outside the alphabet, or pad bits that change
/// no byte: did-btcr2/src/data-structures.md:14-15) is INVALID_DID_UPDATE
/// when it is applied (resolve.md:230-242), from the sidecar and from
/// content, and has no effect in the sidecar when no signal announces it
/// (resolve.md:64).
#[test]
fn non_canonical_hashes_of_an_update_matter_only_when_applied() {
    let (initial, v2, v3) = chained_two_updates();
    let changed = |update: &Update| {
        let mut rows = Vec::new();
        for member in ["sourceHash", "targetHash"] {
            let text = update.json[member].as_str().expect("a hash text");
            for (form, text) in non_canonical_base64url(text) {
                let label = format!("{member} with {form}");
                let mut json = update.json.clone();
                json[member] = text.into();
                Update::from_json_value(json.clone()).expect_err(&label);
                rows.push((label, json));
            }
        }
        assert_eq!(rows.len(), 6);
        rows
    };

    for (label, json) in changed(&v2) {
        for origin in [Origin::Sidecar, Origin::Content] {
            let (result, _) =
                resolve_with_last_update_from(origin, &initial, test_options(), &[(0, &json, 100)]);
            let err = result.expect_err(&label);
            assert_refused_when_applied(&json, &err, &format!("{label}, {origin:?}"));
        }
    }

    let resolve = |updates: serde_json::Value| {
        let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
            .expect("the sidecar parses");
        resolve_with_announced(&initial, sidecar, v2.json_document_hash())
            .expect("the announced v2 applies")
    };
    let without = resolve(serde_json::json!([v2.json]));
    assert_eq!(without.document_metadata.version_id.get(), 2);
    for (label, json) in changed(&v3) {
        let with = resolve(serde_json::json!([json, v2.json]));
        assert_same_resolution(&with, &without, &label);
    }
}

/// A fetched update at the next version whose `sourceHash`, `targetHash`,
/// proof or patch is malformed is INVALID_DID_UPDATE with the update's hash
/// in the detail and the full parser's reason as the cause
/// (did-btcr2/src/operations/resolve.md:230-242).
#[test]
fn a_fetched_update_is_judged_member_by_member_when_applied() {
    let (_initial, v2, _v3) = chained_two_updates();
    for (label, json) in with_each_apply_member_malformed(&v2) {
        let (_hash, err) = judged_content_error(&as_content(&json).1);
        assert_refused_when_applied(&json, &err, label);
    }
}

/// A sidecar update whose `sourceHash`, `targetHash`, proof or patch is
/// malformed has no effect when no signal announces it
/// (did-btcr2/src/operations/resolve.md:64): the DID resolves as without
/// the entry.
#[test]
fn an_unannounced_update_with_a_malformed_member_has_no_effect() {
    let (initial, v2, v3) = chained_two_updates();
    let resolve = |updates: serde_json::Value| {
        let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
            .expect("the sidecar parses");
        let (result, rounds) = drive_beacon_signals(
            initial.clone(),
            Some(sidecar),
            &[],
            &[(0, v2.json_document_hash(), 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "{rounds:?}");
        result.expect("the announced v2 applies")
    };
    let without = resolve(serde_json::json!([v2.json]));
    assert_eq!(without.document_metadata.version_id.get(), 2);
    for (label, json) in with_each_apply_member_malformed(&v3) {
        let with = resolve(serde_json::json!([json, v2.json]));
        assert_same_resolution(&with, &without, label);
    }
}

/// A sidecar `updates` entry that is not an update has no effect when no
/// signal announces it (did-btcr2/src/operations/resolve.md:64): the
/// sidecar parses and the DID resolves as without the entry.
#[test]
fn an_unannounced_malformed_update_has_no_effect() {
    let (initial, v2, v3) = chained_two_updates();
    let resolve = |updates: serde_json::Value| {
        let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
            .expect("the sidecar parses");
        resolve_with_announced(&initial, sidecar, v2.json_document_hash())
            .expect("the announced v2 applies")
    };
    let without = resolve(serde_json::json!([v2.json]));
    assert_eq!(without.document_metadata.version_id.get(), 2);
    for (entry, _) in entries_refused_at_the_match(&v3) {
        let with = resolve(serde_json::json!([entry, v2.json]));
        assert_same_resolution(&with, &without, &entry.to_string());
    }
}

/// The same entry announced by a signal is INVALID_DID_UPDATE at the match
/// (did-btcr2/src/operations/resolve.md:165), with the hash in the detail
/// and the parser's reason as the cause. An object that is not one, and a
/// `targetVersionId` that does not read, give the detail the same content
/// gives when it is fetched.
#[test]
fn an_announced_malformed_update_is_invalid_did_update() {
    let (initial, v2, _v3) = chained_two_updates();
    for (entry, cause) in entries_refused_at_the_match(&v2) {
        let hash = crate::jcs::hash(&entry).expect("the entry hashes");
        let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": [entry] }))
            .expect("the sidecar parses");
        let err = resolve_with_announced(&initial, sidecar, hash)
            .expect_err("the announced entry is not an update");
        assert_invalid_did_update(hash, &err, "the update is invalid");
        let rendered = err.rendered_detail();
        assert!(rendered.contains(cause), "{entry}: {rendered}");
        if !rendered.contains("9007199254740993") {
            let (fetched_hash, fetched) = judged_content_error(&as_content(&entry).1);
            assert_eq!(fetched_hash, hash, "{entry}");
            assert_eq!(rendered, fetched.rendered_detail(), "{entry}");
        }
    }
}

/// `2` and `2.0`, and 2^53 and 2^53 + 1, have one canonical form, so a
/// usable update and a refused entry can share a JSON Document Hash. The
/// usable one is found, whatever their order in the sidecar.
#[test]
fn a_usable_update_wins_a_hash_shared_with_a_refused_one() {
    let (initial, v2, _v3) = chained_two_updates();
    let hash = v2.json_document_hash();
    let mut fraction = v2.json.clone();
    fraction["targetVersionId"] = serde_json::json!(2.0);
    assert_eq!(crate::jcs::hash(&fraction).expect("it hashes"), hash);
    let resolve = |updates: serde_json::Value| {
        let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
            .expect("the sidecar parses");
        resolve_with_announced(&initial, sidecar, hash)
    };
    for updates in [
        serde_json::json!([v2.json, fraction]),
        serde_json::json!([fraction, v2.json]),
    ] {
        let result = resolve(updates).expect("the usable update applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }
    // Alone, each spelling of the shared form is refused the same way.
    let mut marked = v2.json.clone();
    marked["targetVersionId"] = serde_json::json!("@@");
    for spelling in ["2.0", "2e0", "0.2e1"] {
        let entry = marked.to_string().replace(r#""@@""#, spelling);
        let sidecar = SidecarData::from_json_str(&format!(r#"{{"updates":[{entry}]}}"#))
            .expect("the sidecar parses");
        let err = resolve_with_announced(&initial, sidecar, hash).expect_err(spelling);
        assert_invalid_did_update(hash, &err, "the update is invalid");
        let rendered = err.rendered_detail();
        assert!(
            rendered.contains("a member of the update is missing or malformed"),
            "{spelling}: {rendered}"
        );
    }
}

/// The same sidecar update announced at the next version is
/// INVALID_DID_UPDATE when it is applied, with the update's hash in the
/// detail and the full parser's reason as the cause, exactly as the same
/// update fetched by its hash is. An operation that is not an object keeps
/// its [`crate::PatchShapeError`] as the source, and a patch over the limit
/// its operation count in the detail.
#[test]
fn an_announced_update_with_a_malformed_member_is_invalid_did_update_when_applied() {
    let (initial, v2, _v3) = chained_two_updates();
    for (label, json) in with_each_apply_member_malformed(&v2) {
        let (hash, bytes) = as_content(&json);
        let sidecar =
            SidecarData::from_json_value(serde_json::json!({ "updates": [json.clone()] }))
                .expect("the sidecar parses");
        let (result, rounds) = drive_beacon_signals(
            initial.clone(),
            Some(sidecar),
            &[],
            &[(0, hash, 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "{label}: {rounds:?}");
        let err = result.expect_err("the malformed update is the next version");
        assert_refused_when_applied(&json, &err, label);
        if label == "patch over the limit" {
            let rendered = err.rendered_detail();
            assert!(
                rendered.ends_with("has 1001 operations; the limit is 1000"),
                "{rendered}"
            );
        }
        if label == "patch with an array-form operation" {
            assert_eq!(
                std::error::Error::source(&err)
                    .and_then(|source| source.downcast_ref::<crate::PatchShapeError>()),
                Some(&crate::PatchShapeError::OperationNotObject { index: 0 }),
                "{err:?}"
            );
        }
        let (_hash, fetched) = judged_content_error(&bytes);
        assert_eq!(err.rendered_detail(), fetched.rendered_detail(), "{label}");
    }
}

/// Run `check` on every malformed form of `update`
/// ([`with_each_apply_member_malformed`]), once from the sidecar and once
/// from content, with a label naming both.
fn for_each_malformed_form(
    update: &Update,
    mut check: impl FnMut(&str, Origin, &serde_json::Value),
) {
    let mut checked = 0;
    for (fault, json) in with_each_apply_member_malformed(update) {
        for origin in [Origin::Sidecar, Origin::Content] {
            check(&format!("{fault}, {origin:?}"), origin, &json);
            checked += 1;
        }
    }
    assert_eq!(checked, 9 * 2, "nine faults over four members, two origins");
}

/// The next version (resolve.md:230-242): a malformed `sourceHash`,
/// `targetHash`, proof or patch is INVALID_DID_UPDATE. The tests below
/// place the same updates at every other step of the walk, where the fault
/// is never reached.
#[test]
fn a_malformed_update_fails_only_the_step_that_uses_it() {
    let (initial, v2, v3) = chained_two_updates();
    for_each_malformed_form(&v2, |label, origin, json| {
        let signals = [(0, json, 100)];
        let (result, _) = resolve_with_last_update_from(origin, &initial, test_options(), &signals);
        let err = result.expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
    });
    for_each_malformed_form(&v3, |label, origin, json| {
        let signals = [(0, &v2.json, 100), (0, json, 110)];
        let (result, _) = resolve_with_last_update_from(origin, &initial, test_options(), &signals);
        let err = result.expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
    });
}

/// An announced update whose proof lacks `capabilityAction`
/// (did-btcr2/src/data-structures.md:221) is INVALID_DID_UPDATE because the
/// member is missing, not because of a value read in its place.
#[test]
fn an_announced_update_whose_proof_lacks_capability_action_is_invalid_did_update() {
    let (initial, v2, _v3) = chained_two_updates();
    let mut json = v2.json.clone();
    json["proof"]
        .as_object_mut()
        .expect("a proof is an object")
        .remove("capabilityAction")
        .expect("the proof has a capabilityAction");
    for origin in [Origin::Sidecar, Origin::Content] {
        let label = format!("{origin:?}");
        let signals = [(0, &json, 100)];
        let (result, _) = resolve_with_last_update_from(origin, &initial, test_options(), &signals);
        let err = result.expect_err(&label);
        assert_refused_when_applied(&json, &err, &label);
        let cause = std::error::Error::source(&err).expect("the parser's refusal is the source");
        let cause = std::iter::successors(Some(cause), |cause| cause.source())
            .last()
            .expect("the chain holds the source");
        assert_eq!(
            cause.to_string(),
            "missing field `capabilityAction`",
            "{label}"
        );
    }
}

/// Announced by a beacon an earlier update removed (resolve.md:196), the
/// update is ignored: the DID resolves as without it. Announced by a
/// beacon the document still declares, the same update is refused.
#[test]
fn a_malformed_update_of_a_removed_beacon_is_ignored() {
    let (initial, removal, v3) = chained_removal_then_one_more();
    let resolve = |origin, signals: &[(usize, &serde_json::Value, u32)]| {
        resolve_with_last_update_from(origin, &initial, test_options(), signals).0
    };
    let without = resolve(Origin::Sidecar, &[(1, &removal.json, 100)])
        .expect("the removal applies on its own");
    assert_eq!(without.document_metadata.version_id.get(), 2);
    for_each_malformed_form(&v3, |label, origin, json| {
        let ignored = resolve(origin, &[(1, &removal.json, 100), (0, json, 110)])
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_same_resolution(&ignored, &without, label);
        let err = resolve(origin, &[(1, &removal.json, 100), (1, json, 110)]).expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
    });
}

/// Announced for a version past the deactivated one (resolve.md:190), the
/// update is dropped like any other, and the DID resolves deactivated.
#[test]
fn a_malformed_update_past_a_deactivation_is_dropped() {
    let (_initial, _v2, v3) = chained_two_updates();
    for_each_malformed_form(&v3, |label, origin, json| {
        let result =
            resolve_deactivation_then(origin, json).unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert!(result.document_metadata.deactivated, "{label}");
        assert_eq!(result.document_metadata.version_id.get(), 2, "{label}");
    });
}

/// Announced in a block after `versionTime` (resolve.md:197-201), the
/// update is not applied, so the DID resolves at the version before it.
/// Its block's mediantime is asked for: the comparison needs it. The
/// specification goes on with the later history after step 6; this
/// resolver stops there (see the `versionTime` gate in `apply_signals`).
#[test]
fn a_malformed_update_after_version_time_is_not_applied() {
    let (initial, v2, v3) = chained_two_updates();
    let options = || ResolutionOptions {
        version_time: Some(version_time_at(1_700_000_100)),
        ..test_options()
    };
    let (without, _) =
        resolve_with_last_update_from(Origin::Sidecar, &initial, options(), &[(0, &v2.json, 100)]);
    let without = without.expect("v2 is announced at versionTime");
    assert_eq!(without.document_metadata.version_id.get(), 2);
    for_each_malformed_form(&v3, |label, origin, json| {
        let signals = [(0, &v2.json, 100), (0, json, 110)];
        let (result, blocks) = resolve_with_last_update_from(origin, &initial, options(), &signals);
        let result = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_same_resolution(&result, &without, label);
        assert_eq!(blocks, [100, 110], "{label}: the blocks asked for");
    });
}

/// Announced for a version after the requested `versionId`
/// (resolve.md:186-189), the update is not applied and the DID resolves at
/// the requested version. The specification goes on with the later history
/// after step 1; this resolver stops there (see `at_requested_version`).
#[test]
fn a_malformed_update_after_the_requested_version_id_is_not_applied() {
    let (initial, v2, v3) = chained_two_updates();
    let options = || ResolutionOptions {
        version_id: Some(requested_version(2)),
        ..test_options()
    };
    let (without, _) =
        resolve_with_last_update_from(Origin::Sidecar, &initial, options(), &[(0, &v2.json, 100)]);
    let without = without.expect("the history reaches version 2");
    assert_eq!(without.document_metadata.version_id.get(), 2);
    for_each_malformed_form(&v3, |label, origin, json| {
        let signals = [(0, &v2.json, 100), (0, json, 110)];
        let (result, _) = resolve_with_last_update_from(origin, &initial, options(), &signals);
        let result = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_same_resolution(&result, &without, label);
    });
}

/// A copy of an update already applied goes to Confirm Duplicate Update
/// (resolve.md:221-227), which compares the updates without their proofs:
/// a changed `sourceHash`, `targetHash` or patch is LATE_PUBLISHING, and a
/// copy whose only fault is its proof is a true duplicate with no effect.
#[test]
fn a_malformed_copy_of_an_applied_update_is_judged_as_a_duplicate() {
    let (initial, v2, _v3) = chained_two_updates();
    let resolve = |origin, signals: &[(usize, &serde_json::Value, u32)]| {
        resolve_with_last_update_from(origin, &initial, test_options(), signals).0
    };
    let without = resolve(Origin::Sidecar, &[(0, &v2.json, 100)]).expect("v2 applies");
    let mut true_duplicates = 0;
    for_each_malformed_form(&v2, |label, origin, json| {
        let result = resolve(origin, &[(0, &v2.json, 100), (0, json, 110)]);
        if label.starts_with("proof") {
            let result = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_same_resolution(&result, &without, label);
            true_duplicates += 1;
        } else {
            let err = result.expect_err(label);
            assert_eq!(err.code(), ErrorCode::LatePublishing, "{label}: {err:?}");
        }
    });
    assert_eq!(true_duplicates, 2 * 2, "two proof faults, two origins");
}

/// Announced with a version missing before it (resolve.md:217-218), the
/// update is LATE_PUBLISHING.
#[test]
fn a_malformed_update_after_a_version_gap_is_late_publishing() {
    let (initial, _v2, v3) = chained_two_updates();
    for_each_malformed_form(&v3, |label, origin, json| {
        let signals = [(0, json, 100)];
        let (result, _) = resolve_with_last_update_from(origin, &initial, test_options(), &signals);
        let err = result.expect_err(label);
        assert_eq!(err.code(), ErrorCode::LatePublishing, "{label}: {err:?}");
    });
}

/// A `targetVersionId` of 1 is INVALID_DID_UPDATE for being less than 2
/// (resolve.md:225), whichever other member is malformed.
#[test]
fn a_malformed_update_for_version_1_is_refused_for_its_version() {
    let (initial, v2, _v3) = chained_two_updates();
    let mut version_1 = v2.json.clone();
    version_1["targetVersionId"] = serde_json::json!(1);
    let version_1 = Update::from_json_value(version_1).expect("the members read");
    for_each_malformed_form(&version_1, |label, origin, json| {
        let signals = [(0, json, 100)];
        let (result, _) = resolve_with_last_update_from(origin, &initial, test_options(), &signals);
        let err = result.expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
        assert!(
            err.detail().contains("must be at least 2"),
            "{label}: {err:?}"
        );
    });
}

/// A fetched update whose `targetVersionId` does not read cannot be placed
/// among the tuples (resolve.md:195), so it is INVALID_DID_UPDATE at the
/// match, even announced by a beacon the document no longer declares.
#[test]
fn an_unreadable_target_version_id_is_refused_at_the_match() {
    let (initial, removal, v3) = chained_removal_then_one_more();
    let mut rows = Vec::new();
    for value in [
        serde_json::json!("3"),
        serde_json::json!(0),
        serde_json::json!(-3),
        serde_json::Value::Null,
    ] {
        let mut json = v3.json.clone();
        json["targetVersionId"] = value;
        rows.push(json);
    }
    let mut missing = v3.json.clone();
    missing
        .as_object_mut()
        .expect("an object")
        .remove("targetVersionId");
    rows.push(missing);
    for json in rows {
        let (hash, bytes) = as_content(&json);
        let sidecar = SidecarData::new(None, vec![removal.clone()], None, None);
        let (result, _rounds) = drive_beacon_signals(
            initial.clone(),
            Some(sidecar),
            &[],
            &[(1, removal.json_document_hash(), 100), (0, hash, 110)],
            &HashMap::from([(hash, bytes)]),
        );
        let err = result.expect_err("the update has no place in the history");
        assert_invalid_did_update(hash, &err, "the update is invalid");
        assert!(std::error::Error::source(&err).is_some(), "{err:?}");
    }

    // `2.0` has the canonical form `2`, so text holding it never has the
    // announced JSON Document Hash.
    let (_initial, v2, _v3) = chained_two_updates();
    let text = String::from_utf8(jcs_bytes(&v2)).expect("JCS is UTF-8");
    let fraction = text.replace(r#""targetVersionId":2"#, r#""targetVersionId":2.0"#);
    assert_ne!(text, fraction);
    let (hash, err) = judged_content_error(fraction.as_bytes());
    assert_invalid_did_update(hash, &err, "the JSON Document Hash");
}

/// The proof of a malformed update is not compared with its block's
/// mediantime, so its `expires` asks for no block. A `versionTime` still
/// does: the walk compares the block with it before the update would be
/// applied (resolve.md:197-206), and an update announced after it is not
/// judged.
#[test]
fn a_malformed_update_asks_for_no_block_time_unless_version_time_is_set() {
    let (initial, update, _tx) = update_with_expires();
    assert!(update.proof.inner.expires.is_some());
    for (label, json) in with_each_apply_member_malformed(&update) {
        let (hash, bytes) = as_content(&json);
        let content = HashMap::from([(hash, bytes)]);
        // The driver panics on a block request.
        let (result, _rounds) =
            drive_beacon_signals(initial.clone(), None, &[], &[(0, hash, 100)], &content);
        let err = result.expect_err("the malformed update is the next version");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");

        let resolve_with_mediantime = |mediantime: i64| {
            let options = ResolutionOptions {
                version_time: Some(version_time_at(HEADER_TIME)),
                ..test_options()
            };
            let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
            let ResolverState::Requests(next, requests) =
                resolver.resolve().expect("the beacons are scanned")
            else {
                panic!("expected the first beacon round");
            };
            let tx =
                confirmed_signal_tx(hash, 100, HEADER_TIME, 0xd1, &chain_first_beacon(&initial));
            let histories = history_under_first_request(&requests, vec![tx]);
            let Ok(ResolverState::ContentRequests(next, _)) =
                next.process_responses(histories).resolve()
            else {
                panic!("expected a content round for the update");
            };
            let Ok(ResolverState::BlockRequests(next, _)) =
                next.process_content(content.clone()).resolve()
            else {
                panic!("{label}: expected a block request under versionTime");
            };
            let mediantimes = HashMap::from([(block_hash_of(0x00), ts(mediantime))]);
            drive_after_block_times(next.process_block_times(mediantimes))
        };
        let result =
            resolve_with_mediantime(HEADER_TIME + 1).unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(result.document_metadata.version_id.get(), 1, "{label}");
        let err = resolve_with_mediantime(HEADER_TIME)
            .expect_err("announced in time, the update is applied");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
    }
}
