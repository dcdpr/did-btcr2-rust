//! CAS Beacons: the announcement a signal commits to, from the sidecar or a
//! content round, and the update it names for the DID.

use super::*;

/// The JCS bytes of `announcement`: what a content store holds under its
/// JSON Document Hash, which is their SHA-256.
fn announcement_bytes(announcement: &CasAnnouncement) -> Vec<u8> {
    let bytes = crate::jcs::canonicalize(announcement.as_ref())
        .expect("an announcement canonicalizes")
        .into_bytes();
    assert_eq!(sha256_of(&bytes), announcement.json_document_hash());
    bytes
}

/// A CAS signal whose announcement is in `casUpdates` and whose update is
/// in `updates` resolves from the sidecar alone
/// (did-btcr2/src/operations/resolve.md:79, :172-174).
#[test]
fn a_cas_signal_whose_announcement_and_update_are_in_the_sidecar_resolves_without_content() {
    let (initial, v2, _v3) = chained_two_updates();
    let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
    let map_update_hash = announcement.json_document_hash();
    let sidecar = SidecarData::new(None, vec![v2], Some(vec![announcement]), None);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let result = result.expect("the announced v2 applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// An announcement the sidecar lacks is asked for by the signal bytes,
/// its `map_update_hash` (resolve.md:172); the update it names is then
/// taken from the sidecar.
#[test]
fn a_cas_announcement_the_sidecar_lacks_is_asked_for_by_the_signal_bytes() {
    let (initial, v2, _v3) = chained_two_updates();
    let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
    let map_update_hash = announcement.json_document_hash();
    let content = HashMap::from([(map_update_hash, announcement_bytes(&announcement))]);
    let sidecar = SidecarData::new(None, vec![v2], None, None);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &content,
    );
    assert_eq!(rounds, vec![vec![map_update_hash]]);
    let result = result.expect("the answered announcement's v2 applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// An announcement with no entry for the DID announces no update for it:
/// no tuple is built and resolution goes on with the next transaction
/// (resolve.md:158, :174). A later CAS signal whose announcement does
/// name the DID is still processed.
#[test]
fn a_cas_announcement_with_no_entry_for_the_did_announces_no_update() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let others = announcement_naming(QGPAKAW4_DID, h2);
    let others_hash = others.json_document_hash();

    let sidecar = SidecarData::new(None, vec![v2.clone()], Some(vec![others.clone()]), None);
    let (result, rounds) = drive_beacon_signals(
        initial.clone(),
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, others_hash, 100)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let result = result.expect("an announcement for another DID is not an error");
    assert_eq!(result.document_metadata.version_id.get(), 1);

    let ours = announcement_naming(&chained_did(&initial), h2);
    let ours_hash = ours.json_document_hash();
    let sidecar = SidecarData::new(None, vec![v2], Some(vec![others, ours]), None);
    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, others_hash, 100), (0, ours_hash, 200)],
        &HashMap::new(),
    );
    assert!(rounds.is_empty(), "no content round: {rounds:?}");
    let result = result.expect("the later announcement's v2 applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// An announcement in neither the sidecar nor the caller's content is
/// MISSING_UPDATE_DATA naming the signal bytes (resolve.md:172).
#[test]
fn a_cas_announcement_in_neither_the_sidecar_nor_the_content_is_missing_update_data() {
    let (initial, v2, _v3) = chained_two_updates();
    let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
    let map_update_hash = announcement.json_document_hash();

    let (result, rounds) = drive_beacon_signals(
        initial,
        None,
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::new(),
    );
    assert_eq!(rounds, vec![vec![map_update_hash]]);
    let err = result.expect_err("the announcement is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "map_update_hash={}",
            hex::encode(map_update_hash.as_bytes())
        )
    );
}

/// An `INVALID_DID_UPDATE` whose detail names the requested
/// announcement and contains `phrase`.
fn assert_invalid_cas_announcement(hash: Sha256Hash, err: &Btcr2Error, phrase: &str) {
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    let detail = err.detail();
    assert!(
        detail.starts_with(&format!(
            "map_update_hash={}: ",
            hex::encode(hash.as_bytes())
        )),
        "the detail names the requested announcement: {detail}"
    );
    assert!(detail.contains(phrase), "expected {phrase:?} in: {detail}");
}

/// Bytes whose SHA-256 is not the requested `map_update_hash` are not the
/// announcement and are not used (update-data-distribution.md:54): it is
/// not available, MISSING_UPDATE_DATA (resolve.md:172).
#[test]
fn cas_content_under_another_hash_is_missing_update_data() {
    let (initial, v2, v3) = chained_two_updates();
    let did = chained_did(&initial);
    let wanted = announcement_naming(&did, v2.json_document_hash()).json_document_hash();
    let other = announcement_naming(&did, v3.json_document_hash());
    let (result, rounds) = answer_one_cas_signal(wanted, announcement_bytes(&other));
    assert_eq!(rounds, vec![vec![wanted]]);
    let err = result.expect_err("another announcement's bytes are not the one asked for");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("map_update_hash={}", hex::encode(wanted.as_bytes()))
    );
}

/// The raw hash is checked before the size: an oversized blob that is
/// not the announcement is not available, not a resource limit.
#[test]
fn oversized_cas_content_under_another_hash_is_missing_update_data() {
    let wanted = Sha256Hash::from([0x3c; 32]);
    let (result, _rounds) = answer_one_cas_signal(wanted, vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1]);
    let err = result.expect_err("the blob is not the announcement");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("map_update_hash={}", hex::encode(wanted.as_bytes()))
    );
}

/// The announcement itself past [`MAX_ANNOUNCEMENT_BYTES`] is refused
/// before it is parsed, as a limit of this resolver, keeping the breach
/// as its cause.
#[test]
fn cas_content_over_the_announcement_bound_is_resource_limit_exceeded() {
    let bytes = vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1];
    let (hash, err) = judged_cas_content_error(&bytes);
    assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
    let prefix = format!(
        "map_update_hash={}: the supplied content is ",
        hex::encode(hash.as_bytes())
    );
    assert!(err.detail().starts_with(&prefix), "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "{prefix}{} bytes; this resolver accepts at most {MAX_ANNOUNCEMENT_BYTES}",
            MAX_ANNOUNCEMENT_BYTES + 1
        )
    );
    let breach = crate::error::assert_keeps_cause::<LimitBreach>(&err);
    assert_eq!(
        *breach,
        LimitBreach::Size {
            limit: MAX_ANNOUNCEMENT_BYTES
        }
    );
}

/// The depths each content path is pinned at: just past the document
/// bound, the deepest serde_json parses, the first it refuses, and far
/// past it.
const DEPTHS_PAST_THE_BOUND: [usize; 4] = [65, 127, 128, 10_000];

/// `levels` nested objects, each holding the next under `"a"`, as text:
/// JCS form, so a content store keys it under its own SHA-256.
fn nested_object_text(levels: usize) -> String {
    let inner = levels.saturating_sub(1);
    format!("{}{{}}{}", r#"{"a":"#.repeat(inner), "}".repeat(inner))
}

/// The JCS bytes of the endpoint-placeholder genesis document with a
/// `padding` member nested so that the document is `depth` deep, built as
/// text: a value past serde_json's limit cannot be built by parsing.
fn genesis_bytes_at_depth(depth: usize) -> Vec<u8> {
    let mut genesis = crate::document::tests::genesis_with_placeholder_in_an_endpoint();
    genesis["padding"] = serde_json::json!("deep-padding");
    let text = String::from_utf8(crate::document::tests::genesis_jcs_bytes(&genesis))
        .expect("JCS is UTF-8");
    let bytes = text
        .replacen(r#""deep-padding""#, &nested_object_text(depth - 1), 1)
        .into_bytes();
    if depth < 128 {
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).expect("within serde_json's limit");
        assert_eq!(crate::limits::depth(&value), depth);
        assert_eq!(
            crate::jcs::canonicalize(&value).expect("JCS").as_bytes(),
            bytes
        );
    }
    bytes
}

/// An error keeping `LimitBreach::Depth { limit: 64 }` as its cause, whose
/// rendered detail says so.
fn assert_depth_cause(err: &Btcr2Error, label: &str) {
    let breach = crate::error::assert_keeps_cause::<LimitBreach>(err);
    assert_eq!(
        *breach,
        LimitBreach::Depth {
            limit: MAX_DOCUMENT_DEPTH
        },
        "{label}"
    );
    assert!(
        err.rendered_detail().contains("deeper than 64"),
        "{label}: {}",
        err.rendered_detail()
    );
}

/// A genesis document answered in a content round and nested past the
/// document bound is INVALID_DID_DOCUMENT with the depth breach as its
/// cause at every depth: past serde_json's own limit (127) it no longer
/// fails as text that is not JSON.
#[test]
fn a_content_genesis_past_the_depth_bound_is_invalid_did_document_at_any_depth() {
    for depth in DEPTHS_PAST_THE_BOUND {
        let label = format!("genesis at depth {depth}");
        let bytes = genesis_bytes_at_depth(depth);
        let genesis_hex = hex::encode(sha256_of(&bytes).as_bytes());
        let did = crate::document::tests::x1_did_over_bytes(&bytes);
        let err = crate::document::tests::supplied_genesis_error(&did, bytes);
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDidDocument,
            "{label}: {err:?}"
        );
        assert_eq!(
            err.detail(),
            format!(
                "genesis_bytes={genesis_hex}: the genesis document nests past the document depth bound"
            ),
            "{label}"
        );
        assert_depth_cause(&err, &label);
    }
}

/// The scan runs after the raw hash: deep bytes that are not the genesis
/// document are not used, so the genesis document is not available
/// (`MISSING_GENESIS_DOCUMENT`).
#[test]
fn a_deep_content_genesis_that_is_not_the_content_is_missing_genesis_document() {
    let did = crate::document::tests::x1_did_over_bytes(b"some other genesis document");
    for depth in DEPTHS_PAST_THE_BOUND {
        let err =
            crate::document::tests::supplied_genesis_error(&did, genesis_bytes_at_depth(depth));
        assert_eq!(
            err.code(),
            ErrorCode::MissingGenesisDocument,
            "depth {depth}: {err:?}"
        );
        assert_eq!(
            err.detail(),
            crate::document::tests::genesis_not_available_detail(&did),
            "depth {depth}"
        );
    }
}

/// Genesis text that is malformed and too deep: the depth breach wins
/// when the openers pass the bound first, whatever else is wrong; an
/// unterminated string before them hides them, and the text is not JSON,
/// so no JSON object (`INVALID_DID_DOCUMENT` either way, resolve.md:87).
#[test]
fn a_malformed_and_deep_content_genesis_is_pinned() {
    for text in [
        "[".repeat(200),
        format!("{}{}", r#"{"a": nul, "b": "#, "[".repeat(200)),
        format!("]]}}{}x", "{".repeat(65)),
    ] {
        let bytes = text.into_bytes();
        let did = crate::document::tests::x1_did_over_bytes(&bytes);
        let label = String::from_utf8_lossy(&bytes[..12]).into_owned();
        let err = crate::document::tests::supplied_genesis_error(&did, bytes);
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDidDocument,
            "{label}: {err:?}"
        );
        assert_depth_cause(&err, &label);
    }

    let bytes = format!("\"{}", "[".repeat(200)).into_bytes();
    let genesis_hex = hex::encode(sha256_of(&bytes).as_bytes());
    let did = crate::document::tests::x1_did_over_bytes(&bytes);
    let err = crate::document::tests::supplied_genesis_error(&did, bytes);
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("genesis_bytes={genesis_hex}: the supplied Genesis Document is not JSON")
    );
}

/// Text of an update whose one operation replaces the root with a
/// document `depth` deep: 3 levels of envelope (the update, its patch,
/// the operation) around it.
fn update_text_replacing_the_root_at_depth(depth: usize) -> Vec<u8> {
    format!(
        r#"{{"patch":[{{"op":"replace","path":"","value":{}}}]}}"#,
        nested_object_text(depth)
    )
    .into_bytes()
}

/// An update answered in a content round whose patched document would be
/// past the document bound is INVALID_DID_UPDATE with the depth breach as
/// its cause at every depth; deep bytes that are not the content are not
/// available.
#[test]
fn a_content_update_past_the_depth_bound_is_invalid_did_update_at_any_depth() {
    for depth in DEPTHS_PAST_THE_BOUND {
        let label = format!("update replacing the root at depth {depth}");
        let bytes = update_text_replacing_the_root_at_depth(depth);
        let (hash, err) = judged_content_error(&bytes);
        assert_invalid_did_update(hash, &err, "nests past the document depth bound");
        assert_depth_cause(&err, &label);

        let other = Sha256Hash::from([0x5d; 32]);
        let (result, _rounds) = answer_one_signal(other, bytes);
        let err = result.expect_err("the bytes are not the content");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{label}: {err:?}");
    }
}

/// The update's envelope is allowed for: a signed update replacing the
/// root with a document exactly at the depth bound (text depth 67) passes
/// the scan and applies.
#[test]
fn a_content_update_replacing_the_root_with_a_document_at_the_bound_passes_the_scan() {
    use crate::document::Document;

    let (did, initial) = chain_initial_document();
    let document = Document::from(initial.clone());
    let mut replacement: serde_json::Value =
        serde_json::from_str(&document.to_json_string()).expect("the document is JSON");
    let mut deep = serde_json::json!([]);
    for _ in 1..MAX_DOCUMENT_DEPTH - 1 {
        deep = serde_json::json!([deep]);
    }
    replacement["deep"] = deep;
    assert_eq!(crate::limits::depth(&replacement), MAX_DOCUMENT_DEPTH);
    let patch: json_patch::Patch = serde_json::from_value(serde_json::json!([
        {"op": "replace", "path": "", "value": replacement}
    ]))
    .expect("a JSON Patch");
    let vm_id = format!("{}#initialKey", did.encode());
    let update = document
        .construct_signed_update(
            patch,
            NonZeroU64::new(2).expect("non-zero"),
            &vm_id,
            chain_secret_key(),
        )
        .expect("the update constructs");
    let bytes = jcs_bytes(&update);
    assert_eq!(
        text_depth_breach(&bytes, UPDATE_TEXT_EXTRA_DEPTH),
        None,
        "the update's text is within the envelope"
    );
    assert!(
        text_depth_breach(&bytes, UPDATE_TEXT_EXTRA_DEPTH - 1).is_some(),
        "the update's text is exactly at the envelope"
    );

    let (result, rounds) = answer_one_signal(update.json_document_hash(), bytes);
    assert_eq!(rounds, vec![vec![update.json_document_hash()]]);
    let result = result.expect("the update applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
    assert_eq!(
        crate::limits::depth(
            &serde_json::from_str(&result.document.to_json_string()).expect("JSON")
        ),
        MAX_DOCUMENT_DEPTH
    );
}

/// An update whose unknown member nests past the envelope is refused
/// before it is parsed, though its patch would build a shallow document.
#[test]
fn a_content_update_with_a_deep_unknown_member_is_invalid_did_update() {
    let (_initial, v2, _v3) = chained_two_updates();
    let mut value = v2.json.clone();
    let mut deep = serde_json::json!([]);
    for _ in 1..70 {
        deep = serde_json::json!([deep]);
    }
    value["extra"] = deep;
    let bytes = crate::jcs::canonicalize(&value)
        .expect("the update is I-JSON")
        .into_bytes();
    let (hash, err) = judged_content_error(&bytes);
    assert_invalid_did_update(hash, &err, "nests past the document depth bound");
    assert_depth_cause(&err, "deep unknown member");
}

/// A CAS Announcement answered in a content round and nested past the
/// document bound is INVALID_DID_UPDATE with the depth breach as its
/// cause at every depth; deep bytes that are not the content are not
/// available.
#[test]
fn a_content_announcement_past_the_depth_bound_is_invalid_did_update_at_any_depth() {
    for depth in DEPTHS_PAST_THE_BOUND {
        let label = format!("announcement at depth {depth}");
        let bytes = nested_object_text(depth).into_bytes();
        let (hash, err) = judged_cas_content_error(&bytes);
        assert_invalid_cas_announcement(hash, &err, "nests past the document depth bound");
        assert_depth_cause(&err, &label);

        let wanted = Sha256Hash::from([0x6e; 32]);
        let (result, _rounds) = answer_one_cas_signal(wanted, bytes);
        let err = result.expect_err("the bytes are not the announcement");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{label}: {err:?}");
    }
}

/// Brackets and escaped quotes inside strings are not nesting: an update
/// and an announcement carrying hundreds of them apply.
#[test]
fn string_brackets_in_content_do_not_trip_the_depth_scan() {
    use crate::document::Document;

    let brackets = format!("\\\"{}{}", "[".repeat(200), "{".repeat(200));
    let (did, initial) = chain_initial_document();
    let document = Document::from(initial.clone());
    let patch: json_patch::Patch = serde_json::from_value(serde_json::json!([
        {"op": "add", "path": "/brackets", "value": brackets}
    ]))
    .expect("a JSON Patch");
    let vm_id = format!("{}#initialKey", did.encode());
    let update = document
        .construct_signed_update(
            patch,
            NonZeroU64::new(2).expect("non-zero"),
            &vm_id,
            chain_secret_key(),
        )
        .expect("the update constructs");
    let (result, _rounds) = answer_one_signal(update.json_document_hash(), jcs_bytes(&update));
    let result = result.expect("the update with string brackets applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);

    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let announcement = CasAnnouncement::from_json_value(serde_json::json!({
        chained_did(&initial): h2,
        brackets.clone(): h2,
    }))
    .expect("an announcement");
    let map_update_hash = announcement.json_document_hash();
    let sidecar = SidecarData::new(None, vec![v2], None, None);
    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::from([(map_update_hash, announcement_bytes(&announcement))]),
    );
    assert_eq!(rounds, vec![vec![map_update_hash]]);
    let result = result.expect("the announcement with string brackets applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// Announcement content of exactly [`MAX_ANNOUNCEMENT_BYTES`] passes the
/// bound and is parsed: blank bytes are then not JSON, where one byte
/// more is a resource limit.
#[test]
fn cas_content_at_the_announcement_bound_is_parsed() {
    let (hash, err) = judged_cas_content_error(&vec![b' '; MAX_ANNOUNCEMENT_BYTES]);
    assert_invalid_cas_announcement(hash, &err, "is not JSON");

    let (_, err) = judged_cas_content_error(&vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1]);
    assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
}

/// An announcement grows with its cohort, not with a DID document: one
/// longer than the document size bound, fetched by its hash, still names
/// the DID's update, which applies.
#[test]
fn a_fetched_cas_announcement_longer_than_a_document_applies() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let mut entries = serde_json::Map::new();
    entries.insert(chained_did(&initial), serde_json::json!(h2));
    let filler = serde_json::json!(Sha256Hash::from([0x5a; 32]));
    for i in 0..(MAX_DOCUMENT_BYTES / 100) {
        entries.insert(format!("did:btcr2:x1{i:059}"), filler.clone());
    }
    let announcement = CasAnnouncement::from_json_value(serde_json::Value::Object(entries))
        .expect("DIDs and hashes form an announcement");
    let bytes = announcement_bytes(&announcement);
    assert!(bytes.len() > MAX_DOCUMENT_BYTES, "{} bytes", bytes.len());
    assert!(
        bytes.len() <= MAX_ANNOUNCEMENT_BYTES,
        "{} bytes",
        bytes.len()
    );
    let map_update_hash = announcement.json_document_hash();

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(SidecarData::new(None, vec![v2], None, None)),
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::from([(map_update_hash, bytes)]),
    );
    assert_eq!(rounds, vec![vec![map_update_hash]]);
    let result = result.expect("the large announcement's v2 applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// Every fault of fetched CAS Announcement content whose raw SHA-256 is
/// the requested hash is an error in the announcement, INVALID_DID_UPDATE
/// (did-btcr2/src/errors.md:21, resolve.md:174), never
/// INVALID_SIGNAL_DATA; the same bytes answered for another hash are not
/// the content, so not available, MISSING_UPDATE_DATA (resolve.md:172).
#[test]
fn every_fault_of_fetched_cas_announcement_content_is_invalid_did_update() {
    let (initial, v2, _v3) = chained_two_updates();
    let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
    let pretty =
        serde_json::to_vec_pretty(announcement.as_ref()).expect("the announcement serializes");
    let mut cases: Vec<(&str, Vec<u8>, String)> = vec![
        ("not JSON", b"not json".to_vec(), "is not JSON".into()),
        (
            "a repeated member name",
            br#"{"a":"x","a":"y"}"#.to_vec(),
            "more than once".into(),
        ),
        (
            "nested past the depth bound",
            nested_object_text(DEPTHS_PAST_THE_BOUND[0]).into_bytes(),
            "nests past the document depth bound".into(),
        ),
        (
            "not a JSON object",
            b"[1]".to_vec(),
            "is not a CAS Announcement".into(),
        ),
        (
            "a JSON Document Hash that differs",
            pretty,
            format!(
                "the JSON Document Hash of the supplied content is {}",
                hex::encode(announcement.json_document_hash().as_bytes())
            ),
        ),
    ];
    cases.extend(
        malformed_announcements(&initial.fields.id, v2.json_document_hash())
            .into_iter()
            .map(|(name, json, _)| (name, as_content(&json).1, "CAS Announcement".to_string())),
    );
    for (name, bytes, phrase) in cases {
        let (hash, err) = judged_cas_content_error(&bytes);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{name}: {err:?}");
        assert_invalid_cas_announcement(hash, &err, &phrase);

        let other = Sha256Hash::from([0x6e; 32]);
        let (result, _rounds) = answer_one_cas_signal(other, bytes);
        let err = result.expect_err(name);
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{name}: {err:?}");
    }
}

/// A repeated member name is named at its pointer before the parse keeps
/// only the last value.
#[test]
fn cas_content_repeating_a_member_name_is_invalid_did_update() {
    let (hash, err) = judged_cas_content_error(br#"{"a":"x","a":"y"}"#);
    assert_invalid_cas_announcement(hash, &err, "more than once");
    assert!(err.detail().contains("`/a`"), "names the pointer: {err:?}");
}

/// JSON that is not a CAS Announcement (data-structures.md:425-427), so
/// not a JSON object (resolve.md:174), is INVALID_DID_UPDATE, keeping the
/// announcement's own refusal as its cause.
#[test]
fn cas_content_that_is_not_an_announcement_is_invalid_did_update() {
    for value in [
        serde_json::json!([1]),
        serde_json::json!(1),
        serde_json::json!(null),
    ] {
        let (hash, err) = judged_cas_content_error(&as_content(&value).1);
        assert_invalid_cas_announcement(hash, &err, "is not a CAS Announcement");
        let cause = crate::error::assert_keeps_cause::<CasAnnouncementError>(&err);
        assert_eq!(*cause, CasAnnouncementError::NotAnObject, "{value}");
    }
}

/// Announcements whose entry for another DID is malformed
/// ([`malformed_entries`]), each named, with the version `did` resolves to
/// when one is announced alone and `update_hash` is its version 2: one
/// half has no entry for `did`, the other names `update_hash` for it.
fn announcements_with_another_dids_bad_entry(
    did: &Did,
    update_hash: Sha256Hash,
) -> Vec<(String, serde_json::Value, u64)> {
    let other = qgpakaw4_did();
    assert_ne!(did.encode(), other.encode());
    malformed_entries(&other, update_hash)
        .into_iter()
        .flat_map(|(name, entry, _)| {
            [
                (
                    format!("{name}, no own entry"),
                    serde_json::json!({ other.encode(): entry }),
                    1,
                ),
                (
                    format!("{name}, a good own entry"),
                    serde_json::json!({ other.encode(): entry, did.encode(): update_hash }),
                    2,
                ),
            ]
        })
        .collect()
}

/// Resolve `initial`, its first beacon a CAS Beacon, with one signal
/// announcing `announcement`, which comes from `origin`, and `update` in
/// the sidecar.
fn resolve_with_announcement_from(
    origin: Origin,
    initial: &InitialDocument,
    update: &Update,
    announcement: &serde_json::Value,
) -> Result<ResolutionResult, Btcr2Error> {
    let (hash, bytes) = as_content(announcement);
    let (cas_updates, content, expected_rounds) = match origin {
        Origin::Sidecar => (vec![announcement], HashMap::new(), vec![]),
        Origin::Content => (vec![], HashMap::from([(hash, bytes)]), vec![vec![hash]]),
    };
    let sidecar = SidecarData::from_json_value(serde_json::json!({
        "updates": [update.json],
        "casUpdates": cas_updates,
    }))
    .expect("the sidecar parses");
    let (result, rounds) = drive_beacon_signals(
        initial.clone(),
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, hash, 100)],
        &content,
    );
    assert_eq!(rounds, expected_rounds, "{origin:?}: the content rounds");
    result
}

/// A fetched CAS Announcement is judged by the resolved DID's own entry
/// (did-btcr2/src/operations/resolve.md:174): another DID's malformed one
/// has no effect, whether or not the resolved DID has an entry.
#[test]
fn a_fetched_announcement_with_another_dids_bad_entry_resolves() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let cases = announcements_with_another_dids_bad_entry(&did, v2.json_document_hash());
    assert_eq!(cases.len(), 10);
    for (name, json, version) in cases {
        let result = resolve_with_announcement_from(Origin::Content, &initial, &v2, &json)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(result.document_metadata.version_id.get(), version, "{name}");
    }
}

/// A CAS Announcement of the sidecar is judged by the resolved DID's own
/// entry (did-btcr2/src/operations/resolve.md:174): a value that is
/// refused there has no effect under another DID, whether or not the
/// resolved DID has an entry.
#[test]
fn a_sidecar_announcement_is_judged_by_the_resolved_dids_entry() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let cases = announcements_with_another_dids_bad_entry(&did, v2.json_document_hash());
    for (name, json, version) in cases {
        let result = resolve_with_announcement_from(Origin::Sidecar, &initial, &v2, &json)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(result.document_metadata.version_id.get(), version, "{name}");

        let other = qgpakaw4_did();
        let own = serde_json::json!({ did.encode(): json[other.encode()] });
        let err =
            resolve_with_announcement_from(Origin::Sidecar, &initial, &v2, &own).expect_err(&name);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{name}: {err:?}");
    }
}

/// A `casUpdates` entry that is not a JSON object, or whose entry for the
/// resolved DID is malformed, is INVALID_DID_UPDATE when a signal announces
/// it (did-btcr2/src/operations/resolve.md:174), with the reason as the
/// cause, and so is the same content fetched.
#[test]
fn a_signalled_malformed_announcement_is_invalid_did_update() {
    let (initial, v2, _v3) = chained_two_updates();
    let cases = malformed_announcements(&initial.fields.id, v2.json_document_hash());
    assert_eq!(cases.len(), 8);
    for (name, json, reason) in cases {
        for origin in [Origin::Sidecar, Origin::Content] {
            let err = resolve_with_announcement_from(origin, &initial, &v2, &json).expect_err(name);
            assert_invalid_cas_announcement(as_content(&json).0, &err, "CAS Announcement");
            let cause = crate::error::assert_keeps_cause::<CasAnnouncementError>(&err);
            assert_eq!(*cause, reason, "{name}, {origin:?}");
        }
    }
}

/// The same `casUpdates` entries, and those malformed for another DID, have
/// no effect when no signal announces them
/// (did-btcr2/src/operations/resolve.md:64): the DID resolves as without
/// them.
#[test]
fn an_unannounced_malformed_announcement_has_no_effect() {
    let (initial, v2, _v3) = chained_two_updates();
    let did = initial.fields.id.clone();
    let h2 = v2.json_document_hash();
    let resolve = |cas_updates: serde_json::Value| {
        let sidecar = SidecarData::from_json_value(serde_json::json!({
            "updates": [v2.json],
            "casUpdates": cas_updates,
        }))
        .expect("the sidecar parses");
        resolve_with_announced(&initial, sidecar, h2).expect("the announced v2 applies")
    };
    let without = resolve(serde_json::json!([]));
    assert_eq!(without.document_metadata.version_id.get(), 2);
    let malformed = malformed_announcements(&did, h2)
        .into_iter()
        .map(|(name, json, _)| (name.to_owned(), json));
    let others = announcements_with_another_dids_bad_entry(&did, h2)
        .into_iter()
        .map(|(name, json, _)| (name, json));
    for (name, json) in malformed.chain(others) {
        assert_same_resolution(&resolve(serde_json::json!([json])), &without, &name);
    }
}

/// An update hash held nowhere: neither the sidecar nor any content
/// answer holds it.
const HELD_NOWHERE: [u8; 32] = [0x5a; 32];

/// The update a sidecar announcement names, in no store: asked for in
/// the pass's second content round and, left out, MISSING_UPDATE_DATA
/// naming the update (did-btcr2/src/operations/resolve.md:162-164,
/// :170).
#[test]
fn an_update_a_cas_announcement_names_that_is_not_available_is_missing_update_data() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let map_update_hash = announcement.json_document_hash();
    let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::new(),
    );
    assert_eq!(rounds, vec![vec![h2]], "the named update is asked for");
    let err = result.expect_err("the named update is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(h2.as_bytes()))
    );
}

/// An announcement's entry is read as the update's JSON Document Hash
/// (did-btcr2/src/data-structures.md:429). An entry naming the raw
/// SHA-256 of a non-canonical text of v2 fetches that text, whose raw
/// hash matches, but its JSON Document Hash is v2's, not the entry, so
/// the update is refused as INVALID_DID_UPDATE (resolve.md:166). The
/// sidecar's v2, keyed by its JSON Document Hash, is not that entry
/// either.
#[test]
fn an_announcement_entry_is_compared_with_the_update_json_document_hash() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let pretty = serde_json::to_vec_pretty(&v2.json).expect("an update serializes");
    let raw = sha256_of(&pretty);
    assert_ne!(raw, h2, "the pretty text is not the canonical one");
    let announcement = announcement_naming(&chained_did(&initial), raw);
    let map_update_hash = announcement.json_document_hash();
    let sidecar = SidecarData::new(None, vec![v2], Some(vec![announcement]), None);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::from([(raw, pretty)]),
    );
    assert_eq!(rounds, vec![vec![raw]], "the sidecar's v2 is not the entry");
    let err = result.expect_err("the entry is not v2's JSON Document Hash");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "update_hash={}: the JSON Document Hash of the supplied content is {}",
            hex::encode(raw.as_bytes()),
            hex::encode(h2.as_bytes())
        )
    );
}

/// An announcement in the sidecar naming an update only the caller holds:
/// the first round is empty and skipped, so the pass makes one round,
/// for the update (resolve.md:162-164, :174).
#[test]
fn an_update_a_sidecar_announcement_names_is_asked_for_in_one_content_round() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let map_update_hash = announcement.json_document_hash();
    let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &HashMap::from([(h2, jcs_bytes(&v2))]),
    );
    assert_eq!(rounds, vec![vec![h2]]);
    let result = result.expect("the answered v2 applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// An announcement and the update it names both only with the caller: the
/// update is known once the announcement is in hand, so the pass asks two
/// rounds, the announcement first (resolve.md:170-174).
#[test]
fn an_announcement_and_its_update_only_in_content_take_two_content_rounds() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let map_update_hash = announcement.json_document_hash();
    let content = HashMap::from([
        (map_update_hash, announcement_bytes(&announcement)),
        (h2, jcs_bytes(&v2)),
    ]);

    let (result, rounds) = drive_beacon_signals(
        initial,
        None,
        &[(0, BeaconType::Cas)],
        &[(0, map_update_hash, 100)],
        &content,
    );
    assert_eq!(rounds, vec![vec![map_update_hash], vec![h2]]);
    let result = result.expect("the answered v2 applies");
    assert_eq!(result.document_metadata.version_id.get(), 2);
}

/// A Singleton signal earlier in history than a CAS signal, its update
/// left out of the first round: that tuple fails first in history order
/// (resolve.md:152-167), so its MISSING_UPDATE_DATA is the result and the
/// update the later announcement names is never asked for.
#[test]
fn a_missing_update_earlier_in_history_fails_before_the_second_content_round() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let x = Sha256Hash::from(HELD_NOWHERE);
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let m = announcement.json_document_hash();
    let content = HashMap::from([(m, announcement_bytes(&announcement)), (h2, jcs_bytes(&v2))]);

    let (result, rounds) = drive_beacon_signals(
        initial,
        None,
        &[(1, BeaconType::Cas)],
        &[(0, x, 100), (1, m, 110)],
        &content,
    );
    assert_eq!(
        rounds,
        vec![byte_order(vec![x, m])],
        "no second content round"
    );
    let err = result.expect_err("the earlier update is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(x.as_bytes()))
    );
}

/// The same two signals with the CAS signal first in history: its tuple
/// needs the update its announcement names, so the second round is asked;
/// the CAS tuple is then sound and the Singleton one fails.
#[test]
fn a_cas_signal_earlier_in_history_fetches_the_second_content_round() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let x = Sha256Hash::from(HELD_NOWHERE);
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let m = announcement.json_document_hash();
    let content = HashMap::from([(m, announcement_bytes(&announcement)), (h2, jcs_bytes(&v2))]);

    let (result, rounds) = drive_beacon_signals(
        initial,
        None,
        &[(0, BeaconType::Cas)],
        &[(0, m, 100), (1, x, 110)],
        &content,
    );
    assert_eq!(rounds, vec![byte_order(vec![x, m]), vec![h2]]);
    let err = result.expect_err("the Singleton signal's update is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(x.as_bytes()))
    );
}

/// An update the first round answered is not asked again in the second:
/// v2, answered in the first round for a Singleton signal, joins the
/// update table, and the second round asks only for v3, named by a
/// sidecar announcement. Both apply, v2 first by targetVersionId
/// (resolve.md:195). The final walk finds v2 in the update table, so this
/// test passes whether or not the first round's answers are kept;
/// `a_first_round_answer_that_fails_is_judged_again_in_the_final_walk`
/// pins that they are.
#[test]
fn an_update_the_first_round_answered_is_not_asked_in_the_second() {
    let (initial, v2, v3) = chained_two_updates();
    let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
    let announcement = announcement_naming(&chained_did(&initial), h3);
    let m = announcement.json_document_hash();
    let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);
    let content = HashMap::from([(h2, jcs_bytes(&v2)), (h3, jcs_bytes(&v3))]);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, m, 100), (1, h2, 110)],
        &content,
    );
    assert_eq!(rounds, vec![vec![h2], vec![h3]], "v2 is not asked again");
    let result = result.expect("v2 then v3 apply");
    assert_eq!(result.document_metadata.version_id.get(), 3);
}

/// The first round's answers stay with the pass into the final walk. A
/// CAS signal's sidecar announcement names v2, which only the second
/// round asks for; a later Singleton signal's update is answered in the
/// first round with bytes that are not JSON. The first walk collects v2
/// and stops at the Singleton tuple; the final walk judges those bytes
/// again and raises the same INVALID_DID_UPDATE (resolve.md:166). Had
/// the second round's answers replaced the first's, the bytes would be
/// gone and the result MISSING_UPDATE_DATA.
#[test]
fn a_first_round_answer_that_fails_is_judged_again_in_the_final_walk() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let m = announcement.json_document_hash();
    let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);
    let y = sha256_of(b"not json");
    let content = HashMap::from([(y, b"not json".to_vec()), (h2, jcs_bytes(&v2))]);

    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas)],
        &[(0, m, 100), (1, y, 110)],
        &content,
    );
    assert_eq!(rounds, vec![vec![y], vec![h2]]);
    let err = result.expect_err("the Singleton signal's content is not JSON");
    assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    assert_eq!(
        err.detail(),
        format!(
            "update_hash={}: the supplied content is not JSON",
            hex::encode(y.as_bytes())
        )
    );
}

/// A CAS signal whose announcement is in neither store, earlier in
/// history than one whose announcement names an update only the caller
/// holds: the earlier tuple fails first (resolve.md:172), so no second
/// round is asked.
#[test]
fn a_missing_announcement_earlier_in_history_fails_before_the_second_content_round() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let m1 = Sha256Hash::from([0x6b; 32]);
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let m2 = announcement.json_document_hash();
    let content = HashMap::from([
        (m2, announcement_bytes(&announcement)),
        (h2, jcs_bytes(&v2)),
    ]);

    let (result, rounds) = drive_beacon_signals(
        initial,
        None,
        &[(0, BeaconType::Cas), (1, BeaconType::Cas)],
        &[(0, m1, 100), (1, m2, 110)],
        &content,
    );
    assert_eq!(
        rounds,
        vec![byte_order(vec![m1, m2])],
        "no second content round"
    );
    let err = result.expect_err("the earlier announcement is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("map_update_hash={}", hex::encode(m1.as_bytes()))
    );
}

/// Each content round's answer is checked against that round's request
/// alone: a second-round answer carrying the announcement the first
/// round asked for is a driver error, before any answered byte is read.
#[test]
fn a_second_round_answer_holding_a_first_round_hash_is_a_driver_error() {
    let (initial, v2, _v3) = chained_two_updates();
    let h2 = v2.json_document_hash();
    let announcement = announcement_naming(&chained_did(&initial), h2);
    let m = announcement.json_document_hash();
    let head = chain_first_beacon(&initial);
    let tx = confirmed_signal_tx(m, 100, 1_700_000_000, 0x71, &head);

    let mut resolver = resolver_without_updates(initial);
    retype_beacon(&mut resolver, 0, BeaconType::Cas);
    let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
        panic!("expected Requests from Init step");
    };
    let mut tx = Some(tx);
    let histories = requests
        .values()
        .flatten()
        .map(|req| {
            let address = address_from_txs_uri(req.uri()).to_string();
            let txs = if address == head {
                tx.take().into_iter().collect()
            } else {
                Vec::new()
            };
            (address, txs)
        })
        .collect();
    let Ok(ResolverState::ContentRequests(next, hashes)) =
        next.process_responses(histories).resolve()
    else {
        panic!("expected the first content round");
    };
    assert_eq!(hashes, vec![m]);
    let Ok(ResolverState::ContentRequests(next, hashes)) = next
        .process_content(HashMap::from([(m, announcement_bytes(&announcement))]))
        .resolve()
    else {
        panic!("expected the second content round");
    };
    assert_eq!(hashes, vec![h2]);
    let err = next
        .process_content(HashMap::from([
            (h2, jcs_bytes(&v2)),
            (m, announcement_bytes(&announcement)),
        ]))
        .resolve()
        .expect_err("the first round's hash is not requested in the second");
    assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
    match err.driver_error() {
        Some(DriverError::UnrequestedContent { hash }) => assert_eq!(*hash, m),
        other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
    }
}

/// What [`drive_s1_s2_s3`] saw.
struct S1S2S3 {
    /// The update S1's announcement names: v2's hash.
    h1: Sha256Hash,
    /// The update S2 announces, held nowhere.
    x: Sha256Hash,
    result: Result<ResolutionResult, Btcr2Error>,
    rounds: Vec<Vec<Sha256Hash>>,
}

/// The S1/S2/S3 signals, in history order: S1 a CAS signal whose
/// announcement names h1 (v2's hash), S2 a Singleton signal announcing
/// an update held nowhere, S3 a CAS signal whose announcement names h3.
/// Both announcements are in the sidecar; no update is. Answers the
/// content rounds from the map `content_for` builds from v2.
fn drive_s1_s2_s3(content_for: impl FnOnce(&Update) -> HashMap<Sha256Hash, Vec<u8>>) -> S1S2S3 {
    let (initial, v2, _v3) = chained_two_updates();
    let did = chained_did(&initial);
    let h1 = v2.json_document_hash();
    let h3 = Sha256Hash::from([0x01; 32]);
    let x = Sha256Hash::from(HELD_NOWHERE);
    let a1 = announcement_naming(&did, h1);
    let a3 = announcement_naming(&did, h3);
    let (m1, m3) = (a1.json_document_hash(), a3.json_document_hash());
    let sidecar = SidecarData::new(None, vec![], Some(vec![a1, a3]), None);
    let (result, rounds) = drive_beacon_signals(
        initial,
        Some(sidecar),
        &[(0, BeaconType::Cas), (2, BeaconType::Cas)],
        &[(0, m1, 100), (1, x, 110), (2, m3, 120)],
        &content_for(&v2),
    );
    S1S2S3 {
        h1,
        x,
        result,
        rounds,
    }
}

/// The second content round ends at the first tuple known to fail. In
/// history order, S1 (CAS) names h1, S2 (Singleton) announces an update
/// the first round left out, S3 (CAS) names h3. The result is S1's
/// outcome or S2's MISSING_UPDATE_DATA (resolve.md:152-167); h3 can never
/// decide it, so the second round is exactly [h1]. With h1 answered, S1
/// is sound and S2 fails.
#[test]
fn the_second_content_round_ends_at_the_first_tuple_known_to_fail() {
    let S1S2S3 {
        h1,
        x,
        result,
        rounds,
    } = drive_s1_s2_s3(|v2| HashMap::from([(v2.json_document_hash(), jcs_bytes(v2))]));
    assert_eq!(rounds, vec![vec![x], vec![h1]]);
    let err = result.expect_err("S2's update is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(x.as_bytes()))
    );
}

/// The S1/S2/S3 signals with nothing answered: the second round is still
/// exactly [h1], and h1 left out is reported, because S1 precedes S2 in
/// history order.
#[test]
fn a_second_round_update_left_out_is_reported_before_a_later_failure() {
    let S1S2S3 {
        h1,
        x,
        result,
        rounds,
    } = drive_s1_s2_s3(|_| HashMap::new());
    assert_eq!(rounds, vec![vec![x], vec![h1]]);
    let err = result.expect_err("S1's update is not available");
    assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    assert_eq!(
        err.detail(),
        format!("update_hash={}", hex::encode(h1.as_bytes()))
    );
}
