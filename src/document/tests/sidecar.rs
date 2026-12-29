//! Sidecar data: parsing it from text, bytes and values, the tables keyed by hash,
//! malformed entries kept as they are, and writing it back.

use super::*;

/// Smoke: the empty spec-form fixture deserializes into
/// `SidecarData` with zero updates and an empty lookup table.
///
/// Spec: did-btcr2/src/operations/resolve.md:76-80 (Process Sidecar
/// Data). Fixture lives at `fixtures/spec-form/`, re-homed from
/// `test-suite/spec-form/` because that path is a teammate-shared
/// nested submodule.
#[test]
fn sidecar_data_empty_fixture_deserializes() {
    let raw = include_str!("../../../fixtures/spec-form/sidecar-empty.json");
    let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
    let data = super::SidecarData::from_json_value(value)
        .expect("empty fixture deserializes into SidecarData");
    assert!(data.updates.is_empty());
    assert!(data.update_lookup_table.is_empty());
    assert!(data.cas_updates.is_none());
    assert!(data.smt_proofs.is_none());
}

/// the PUBLIC serde path (`serde_json::from_value::<SidecarData>`)
/// must yield a `SidecarData` whose `update_lookup_table` is fully populated
/// and correctly keyed — WITHOUT a follow-up `from_json_value` /
/// `rebuild_lookup_table` call. Before the manual `Deserialize`, the derived
/// impl left the table empty, so a caller deserializing directly got
/// populated `updates` with an empty table and every beacon-signal lookup
/// then raised a spurious `MISSING_UPDATE_DATA`.
///
/// Spec: did-btcr2/src/operations/resolve.md:76-78 (Process Sidecar
/// Data: build a hash → update map).
#[test]
fn sidecar_data_deserialize_populates_lookup_table() {
    let raw = include_str!("../../../fixtures/spec-form/sidecar-two-updates.json");
    let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");

    // The PUBLIC derived/serde path — NOT from_json_value.
    let data: super::SidecarData =
        serde_json::from_value(value).expect("public serde path deserializes");

    assert_eq!(data.updates.len(), 2);
    assert_eq!(
        data.update_lookup_table.len(),
        data.updates.len(),
        "lookup table must have one entry per update on the public serde path"
    );

    // Keys are exactly { update.json_document_hash() } and a known-update lookup hits
    // (would NOT raise MISSING_UPDATE_DATA).
    for update in &data.updates {
        assert!(
            data.update_lookup_table
                .contains_key(&update.json_document_hash().expect("a signed update hashes")),
            "table must be keyed by Update::json_document_hash"
        );
    }
    assert!(
        data.update_lookup_table.contains_key(
            &data.updates[0]
                .json_document_hash()
                .expect("a signed update hashes")
        ),
        "a beacon-signal lookup on a supplied update must hit"
    );
}

/// A sidecar with a populated `casUpdates` and `smtProofs`: the CAS
/// Announcement is typed and keyed in `cas_lookup_table`
/// (did-btcr2/src/operations/resolve.md:79); the specification's example
/// SMT Proof, with a member the specification does not define, is parsed
/// into `smt_lookup_table` under its decoded `id` (resolve.md:80) and
/// re-serialized with the unknown member kept.
///
/// Fixture: `fixtures/spec-form/sidecar-forward-compat.json`.
#[test]
fn sidecar_data_forward_compat_fixture_types_cas_and_smt_proofs() {
    let raw = include_str!("../../../fixtures/spec-form/sidecar-forward-compat.json");
    let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
    let entry = value["smtProofs"][0].clone();
    assert_eq!(entry["futureMember"], "kept for forward compatibility");
    let data =
        super::SidecarData::from_json_value(value).expect("forward-compat fixture deserializes");
    assert_eq!(data.cas_lookup_table.len(), 1);
    assert!(data.update_lookup_table.is_empty());

    let proof = SmtProof::from_json_value(entry.clone()).expect("the example proof parses");
    assert_eq!(proof.id().len(), 32);
    assert_eq!(data.smt_lookup_table.len(), 1);
    assert_eq!(
        data.smt_lookup_table.get(proof.id()),
        Some(&vec![Ok(proof.clone())])
    );
    assert_eq!(data.ignored_smt_proof_count(), 0);

    let emitted = serde_json::to_value(&data).expect("serializes");
    assert_eq!(emitted["smtProofs"], json!([entry]));
}

/// The shape the forward-compat fixture held before `smtProofs` was
/// parsed, `{fakeProof, rootHash}`, has no `id` to find it by
/// (did-btcr2/src/operations/resolve.md:80): it is ignored and written
/// back, through text and value alike.
#[test]
fn the_old_forward_compat_smt_proof_shape_is_ignored() {
    let smt_proofs = json!([{ "fakeProof": "0xdeadbeef", "rootHash": "fakeroot" }]);
    for (entry, result) in read_as_text_and_value(&json!({ "smtProofs": smt_proofs })) {
        let data = result.unwrap_or_else(|e| panic!("{entry}: {e:?}"));
        assert!(data.smt_lookup_table.is_empty(), "{entry}");
        assert_eq!(data.ignored_smt_proof_count(), 1, "{entry}");
        let written = serde_json::to_value(&data).expect("the sidecar serializes");
        assert_eq!(written["smtProofs"], smt_proofs, "{entry}");
    }
}

/// The DID of the regtest CAS vector `x1qtxu0aj9`.
const CAS_VECTOR_DID: &str =
    "did:btcr2:x1qtxu0aj9a8y5ru2as7zulqcchlxj7ay8su57k9wwxakqj4pmcchk5ftpw24";

/// A DID other than [`CAS_VECTOR_DID`], with an entry in the second
/// announcement and in fault cases.
const OTHER_CAS_DID: &str =
    "did:btcr2:k1q5pa5tq86fzrl0ez32nh8e0ks4tzzkxnnmn8tdvxk04ahzt70u09dag02h0cp";

/// The CAS Announcement of the regtest CAS vector `x1qtxu0aj9`, and a
/// second one for [`OTHER_CAS_DID`].
fn two_cas_announcements() -> (Value, Value) {
    let vector = json!({
        "did:btcr2:x1qgxluz9hrdy9l46a87pw4nfgp9l5658lp5k3hvgrtnc2y6j67gfaxv6ev4d":
            "HzTsXsnLOWpjbGn931-dkdi3xCQQMFy8MrXCgak3B-o",
        CAS_VECTOR_DID: "oMNXigHNL25RIPAABLWgYpE00-kPMhtZ3bqHUE5UCHk",
    });
    let other = json!({ OTHER_CAS_DID: Sha256Hash::from([7u8; 32]) });
    (vector, other)
}

/// Each `casUpdates` entry is keyed in `cas_lookup_table` by its JSON
/// Document Hash (did-btcr2/src/operations/resolve.md:79), through the
/// parse and through `SidecarData::new` alike.
#[test]
fn sidecar_cas_updates_are_keyed_by_json_document_hash() {
    let (vector, other) = two_cas_announcements();
    let data = SidecarData::from_json_value(json!({ "casUpdates": [vector, other] }))
        .expect("two announcements parse");
    let announcements = [vector, other].map(|value| {
        CasAnnouncement::from_json_value(value).expect("an object is an announcement")
    });
    assert_eq!(data.cas_lookup_table.len(), 2);
    for announcement in &announcements {
        assert_eq!(
            data.cas_lookup_table
                .get(&announcement.json_document_hash()),
            Some(&CasUpdatesEntry::Announcement(announcement.clone()))
        );
    }
    let vector_hash = Sha256Hash::try_from(
        hex::decode("973bc403622cd5a4c28ce82d53d92d1b99cb879223cbf4dcf4c2c137dd0d354d")
            .expect("hex"),
    )
    .expect("32 bytes");
    assert!(data.cas_lookup_table.contains_key(&vector_hash));

    let built = SidecarData::new(None, vec![], Some(announcements.to_vec()), None);
    assert_eq!(built.cas_lookup_table, data.cas_lookup_table);
}

/// A member name repeated inside a `casUpdates` entry is refused before
/// the parse, which would keep only the last occurrence: outside
/// `genesisDocument`, so `INVALID_OPTIONS`
/// (did-btcr2/src/data-structures.md:277-278; RFC 8785 §3.1).
#[test]
fn a_repeated_member_name_in_cas_updates_is_invalid_options() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let h1 = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let h2 = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let did = CAS_VECTOR_DID;
    let text = format!(r#"{{"casUpdates": [{{"{did}": "{h1}", "{did}": "{h2}"}}]}}"#);
    let (err, _, detail) = sidecar_refusal(&text);
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(
        detail,
        format!(
            "the sidecar is not I-JSON: the member name at `/casUpdates/0/{did}` is given more than once"
        )
    );
}

/// An absent `casUpdates` gives no announcements, an empty table, and no
/// `casUpdates` when serialized (did-btcr2/src/data-structures.md:277: the
/// member is OPTIONAL).
#[test]
fn cas_updates_absent_is_none() {
    let text = "{}";
    for data in [
        SidecarData::from_json_str(text).expect(text),
        SidecarData::from_json_value(serde_json::from_str(text).expect(text)).expect(text),
    ] {
        assert!(data.cas_updates.is_none(), "{text}");
        assert!(data.cas_lookup_table.is_empty(), "{text}");
        let emitted = serde_json::to_value(&data).expect("serializes");
        assert!(
            !emitted
                .as_object()
                .expect("an object")
                .contains_key("casUpdates"),
            "{text}"
        );
    }
}

/// `casUpdates` serializes as the JSON each announcement was parsed from
/// (did-btcr2/src/data-structures.md:277-278), so the sidecar round-trips.
#[test]
fn cas_updates_reserialize_verbatim() {
    let (vector, other) = two_cas_announcements();
    let cas_updates = json!([vector, other]);
    let text = json!({ "casUpdates": cas_updates }).to_string();
    let data = SidecarData::from_json_str(&text).expect("two announcements parse");
    let emitted = serde_json::to_value(&data).expect("serializes");
    assert_eq!(emitted["casUpdates"], cas_updates);
    let again = SidecarData::from_json_value(emitted).expect("the emitted sidecar parses");
    assert_eq!(again.cas_lookup_table, data.cas_lookup_table);
}

/// A sidecar is written back with every `casUpdates` entry as it was read
/// and in the same order: one that is not a JSON object, one with a
/// malformed entry for some DID, and one holding an integer no double
/// holds.
#[test]
fn malformed_announcements_are_written_back_verbatim() {
    let (vector, other) = two_cas_announcements();
    let mut cas_updates = vec![json!(1), vector, json!(null), json!("x"), json!([])];
    cas_updates.push(json!({ CAS_VECTOR_DID: 1 }));
    for (_, text) in crate::test_support::smt::non_canonical_base64url(
        "oMNXigHNL25RIPAABLWgYpE00-kPMhtZ3bqHUE5UCHk",
    ) {
        cas_updates.push(json!({ CAS_VECTOR_DID: text }));
    }
    cas_updates.extend([json!({ OTHER_CAS_DID: 9_007_199_254_740_993u64 }), other]);
    let sidecar = json!({ "updates": [], "casUpdates": cas_updates });
    for (entry, result) in read_as_text_and_value(&sidecar) {
        let data = result.expect("a malformed entry does not refuse the sidecar");
        assert_eq!(data.cas_lookup_table.len(), cas_updates.len(), "{entry}");
        let written = serde_json::to_value(&data).expect("the sidecar serializes");
        assert_eq!(written, sidecar, "{entry}");
    }
}

/// `1e400` has no finite double. Under default features it is not JSON to
/// serde_json and the text is refused. Under `arbitrary_precision` a
/// `casUpdates` entry holding it is kept with no JSON Document Hash, so no
/// signal can name it.
#[test]
fn an_announcement_with_no_hash_is_never_found() {
    let (vector, _) = two_cas_announcements();
    let text = format!(r#"{{"casUpdates":[1e400,{{"{OTHER_CAS_DID}":1e400}},{vector}]}}"#);
    match SidecarData::from_json_str(&text) {
        Err(err) => assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}"),
        Ok(data) => {
            assert_eq!(data.cas_updates.as_ref().map(Vec::len), Some(3));
            assert_eq!(data.cas_lookup_table.len(), 1);
            let written = serde_json::to_string(&data).expect("the sidecar serializes");
            assert_eq!(written.to_lowercase().matches("1e").count(), 2, "{written}");
        }
    }
}

/// The JSON of an honest SMT Proof for the DID of `seed`, in a cohort
/// tree of its own: a different `seed` gives a different root.
fn honest_smt_proof(seed: u8) -> (crate::test_support::smt::Tree, Value) {
    use crate::test_support::smt::{HONEST_UPDATE_ID, external_did, honest_cohort};
    let did = external_did(seed);
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let proof = tree.proof(&did);
    (tree, proof)
}

/// No fault of an `smtProofs` entry refuses the sidecar, through the text
/// and the value entry points alike. An entry whose `id` does not decode
/// is ignored and counted; one with any other fault is in the table under
/// its decoded `id` as that fault, and is not counted
/// (did-btcr2/src/operations/resolve.md:80-82). Each is written back
/// verbatim, in order, beside a well-formed proof.
#[test]
fn every_smt_proofs_fault_is_kept() {
    use crate::test_support::smt::{malformed_proofs, proofs_whose_id_does_not_decode};
    let (tree, honest) = honest_smt_proof(0x01);
    let root = tree.root_hash().as_bytes().to_vec();
    let good = SmtProof::from_json_value(honest.clone()).expect("the honest proof parses");
    let ignored = proofs_whose_id_does_not_decode(&honest)
        .into_iter()
        .map(|(name, json)| (format!("ignored: {name}"), json, None));
    let malformed = malformed_proofs(&honest)
        .into_iter()
        .map(|(name, json, error)| (name, json, Some(error)));
    for (name, json, fault) in ignored.chain(malformed) {
        let sidecar = json!({ "updates": [], "smtProofs": [json, honest] });
        for (entry, result) in read_as_text_and_value(&sidecar) {
            let label = format!("{name} ({entry})");
            let data = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            let (expected, candidates, count) = match &fault {
                None => (
                    SmtProofEntry::Ignored(json.clone()),
                    vec![Ok(good.clone())],
                    1,
                ),
                Some(error) => (
                    SmtProofEntry::Malformed {
                        id: root.clone(),
                        json: json.clone(),
                        error: error.clone(),
                    },
                    vec![Err(error.clone()), Ok(good.clone())],
                    0,
                ),
            };
            assert_eq!(
                data.smt_proofs,
                Some(vec![expected, SmtProofEntry::Parsed(good.clone())]),
                "{label}"
            );
            assert_eq!(
                data.smt_lookup_table,
                HashMap::from([(root.clone(), candidates)]),
                "{label}"
            );
            assert_eq!(data.ignored_smt_proof_count(), count, "{label}");
            let written = serde_json::to_value(&data).expect("the sidecar serializes");
            assert_eq!(written, sidecar, "{label}");
        }
    }
}

/// An absent `smtProofs` gives no proofs, an empty table, and no
/// `smtProofs` when serialized (did-btcr2/src/data-structures.md:279: the
/// member is OPTIONAL).
#[test]
fn smt_proofs_absent_is_none() {
    let text = "{}";
    for data in [
        SidecarData::from_json_str(text).expect(text),
        SidecarData::from_json_value(serde_json::from_str(text).expect(text)).expect(text),
    ] {
        assert!(data.smt_proofs.is_none(), "{text}");
        assert!(data.smt_lookup_table.is_empty(), "{text}");
        assert_eq!(data.ignored_smt_proof_count(), 0, "{text}");
        let emitted = serde_json::to_value(&data).expect("serializes");
        assert!(
            !emitted
                .as_object()
                .expect("an object")
                .contains_key("smtProofs"),
            "{text}"
        );
    }
}

/// Each SMT Proof is keyed in `smt_lookup_table` by its decoded `id`
/// (did-btcr2/src/operations/resolve.md:80); proofs of one tree share a
/// key and keep their sidecar order, through the parse and through
/// `SidecarData::new` alike. A key of any length is kept.
#[test]
fn smt_proofs_are_keyed_by_their_decoded_id_in_sidecar_order() {
    use crate::test_support::smt::{COHORT_SEEDS, external_did, with_id};
    let (tree, a) = honest_smt_proof(0x01);
    let b = tree.proof(&external_did(COHORT_SEEDS[0]));
    let (_, c) = honest_smt_proof(0x02);
    let parsed = |proof: &Value| SmtProof::from_json_value(proof.clone()).expect("parses");
    let (pa, pb, pc) = (parsed(&a), parsed(&b), parsed(&c));
    assert_eq!(pa.id(), pb.id(), "one tree, one root");
    assert_ne!(pa.id(), pc.id(), "another tree, another root");

    let data = SidecarData::from_json_value(json!({ "smtProofs": [a, b, c] }))
        .expect("three proofs parse");
    assert_eq!(data.smt_lookup_table.len(), 2);
    assert_eq!(
        data.smt_lookup_table.get(pa.id()),
        Some(&vec![Ok(pa.clone()), Ok(pb.clone())])
    );
    assert_eq!(
        data.smt_lookup_table.get(pc.id()),
        Some(&vec![Ok(pc.clone())])
    );

    let reversed =
        SidecarData::from_json_value(json!({ "smtProofs": [b, a] })).expect("two proofs parse");
    assert_eq!(
        reversed.smt_lookup_table.get(pa.id()),
        Some(&vec![Ok(pb.clone()), Ok(pa.clone())]),
        "sidecar order, not a sorted one"
    );

    let built = SidecarData::new(None, vec![], None, Some(vec![pa.clone(), pb, pc]));
    assert_eq!(built.smt_lookup_table, data.smt_lookup_table);
    assert_eq!(built.ignored_smt_proof_count(), 0);

    let short = with_id(a, &pa.id()[..31]);
    let data = SidecarData::from_json_value(json!({ "smtProofs": [short] }))
        .expect("a proof with a 31-byte id parses");
    assert_eq!(
        data.smt_lookup_table
            .keys()
            .map(Vec::as_slice)
            .collect::<Vec<_>>(),
        [&pa.id()[..31]],
        "the proof is kept under its 31-byte id"
    );
}

/// A proof whose `id` has non-zero pad bits is ignored
/// (did-btcr2/src/operations/resolve.md:82): left out of
/// `smt_lookup_table`, counted, and kept in sidecar order so the sidecar
/// re-serializes verbatim. It is ignored whatever its other members hold.
#[test]
fn a_proof_whose_id_has_non_zero_pad_bits_is_ignored_and_kept() {
    use crate::test_support::smt::{
        COHORT_SEEDS, external_did, with_pad_bit_id, with_proof_member,
    };
    let (tree, a) = honest_smt_proof(0x01);
    let b = with_pad_bit_id(tree.proof(&external_did(COHORT_SEEDS[0])));
    let (_, c) = honest_smt_proof(0x02);
    let parsed = |proof: &Value| SmtProof::from_json_value(proof.clone()).expect("parses");
    let (pa, pc) = (parsed(&a), parsed(&c));

    let smt_proofs = json!([a, b, c]);
    let text = json!({ "smtProofs": smt_proofs }).to_string();
    let data = SidecarData::from_json_str(&text).expect("an ignored proof does not refuse");
    assert_eq!(data.smt_lookup_table.len(), 2);
    assert_eq!(
        data.smt_lookup_table.get(pa.id()),
        Some(&vec![Ok(pa.clone())])
    );
    assert_eq!(
        data.smt_lookup_table.get(pc.id()),
        Some(&vec![Ok(pc.clone())])
    );
    assert_eq!(data.ignored_smt_proof_count(), 1);
    let emitted = serde_json::to_value(&data).expect("serializes");
    assert_eq!(
        emitted["smtProofs"], smt_proofs,
        "written back verbatim, in order"
    );

    let malformed = with_proof_member(
        with_pad_bit_id(tree.proof(&external_did(0x01))),
        "hashes",
        Some(json!("x")),
    );
    let data = SidecarData::from_json_value(json!({ "smtProofs": [malformed] }))
        .expect("a pad-bit id is ignored before the other members are judged");
    assert!(data.smt_lookup_table.is_empty());
    assert_eq!(data.ignored_smt_proof_count(), 1);
}

/// The error `SidecarData::from_json_str` gives for `text`, with its
/// problem `type` URI and detail.
fn sidecar_refusal(text: &str) -> (Btcr2Error, String, String) {
    let err = SidecarData::from_json_str(text).expect_err(text);
    let details = err.problem_details();
    let uri = details["type"]
        .as_str()
        .expect("type is a string")
        .to_owned();
    let detail = details["detail"]
        .as_str()
        .expect("detail is a string")
        .to_owned();
    (err, uri, detail)
}

/// Sidecar text is checked for repeated member names before it is parsed
/// (RFC 8785 §3.1, §5). A repeat inside `genesisDocument` leaves its hash
/// unable to vouch for it, so it is refused as a hash mismatch is,
/// `INVALID_OPTIONS` (did-btcr2/src/operations/resolve.md:86), with a
/// detail naming the genesis document; a repeat anywhere else (the envelope
/// member itself, an update) is a malformed resolution option,
/// `INVALID_OPTIONS` (did-btcr2/src/operations/resolve.md:76). Each detail
/// names the repeat. Text without a repeat parses, the document's structure
/// being judged later by resolve.
#[test]
fn sidecar_text_is_read_through_the_repeated_member_check() {
    let fixture = include_str!("../../../fixtures/spec-form/sidecar-two-updates.json");
    let data = SidecarData::from_json_str(fixture).expect("the fixture reads");
    assert_eq!(data.updates.len(), 2);
    assert_eq!(data.update_lookup_table.len(), 2);
    let empty = SidecarData::from_json_str("{}").expect("an empty sidecar reads");
    assert!(empty.updates.is_empty());
    let placeholder = SidecarData::from_json_str(r#"{"genesisDocument": {"id": "did:btcr2:_"}}"#)
        .expect("a genesis document of any structure reads");
    assert_eq!(
        placeholder.genesis_document,
        Some(json!({"id": "did:btcr2:_"}))
    );

    for (text, pointer) in [
        (
            r#"{"genesisDocument": {"id": "a", "id": "b"}}"#,
            "/genesisDocument/id",
        ),
        (
            r##"{"genesisDocument": {"service": [{"id": "#a", "id": "#b"}]}}"##,
            "/genesisDocument/service/0/id",
        ),
    ] {
        let (err, uri, detail) = sidecar_refusal(text);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
        assert_eq!(uri, ErrorCode::InvalidOptions.type_uri(), "{text}");
        assert_eq!(
            detail,
            format!(
                "the sidecar genesis document is not I-JSON: the member name at \
                 `{pointer}` is given more than once"
            ),
            "{text}"
        );
    }

    for (text, pointer) in [
        (r#"{"updates": [], "updates": []}"#, "/updates"),
        // The envelope member itself repeats, so the repeat is not inside
        // the document.
        (
            r#"{"genesisDocument": {}, "genesisDocument": {}}"#,
            "/genesisDocument",
        ),
        (
            r#"{"updates": [{"patch": [], "patch": []}]}"#,
            "/updates/0/patch",
        ),
    ] {
        let (err, uri, detail) = sidecar_refusal(text);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
        assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS", "{text}");
        assert!(detail.contains(&format!("`{pointer}`")), "{text}: {detail}");
    }
}

/// A fault of the sidecar itself wins over a repeat inside
/// `genesisDocument`, whatever the order of the members: JSON object
/// members are unordered (RFC 8259 §4), so moving `genesisDocument` first
/// must not change which fault the detail reports. Both are
/// `INVALID_OPTIONS`; the detail tells them apart. Each case is checked
/// with the members in both orders.
#[test]
fn sidecar_text_reports_a_sidecar_fault_before_a_genesis_repeat() {
    const GENESIS_REPEAT: &str = r#""genesisDocument": {"id": "x", "id": "y"}"#;
    for (other_member, start) in [
        (
            r#""updates": [{"a": 1, "a": 2}]"#,
            "the sidecar is not I-JSON: the member name at `/updates/0/a`",
        ),
        (
            r#""updates": 5"#,
            "the sidecar does not parse as sidecar data",
        ),
    ] {
        for text in [
            format!("{{{other_member}, {GENESIS_REPEAT}}}"),
            format!("{{{GENESIS_REPEAT}, {other_member}}}"),
        ] {
            let (err, uri, detail) = sidecar_refusal(&text);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
            assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS", "{text}");
            assert!(detail.starts_with(start), "{text}: {detail}");
        }
    }

    // Text that is not JSON is that, also after a genesis repeat.
    let truncated = format!("{{{GENESIS_REPEAT}, ");
    let (err, _, detail) = sidecar_refusal(&truncated);
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert!(detail.starts_with("the sidecar is not JSON"), "{detail}");

    // With nothing else wrong, the genesis repeat is reported, in either
    // order with a valid member.
    for text in [
        format!(r#"{{"updates": [], {GENESIS_REPEAT}}}"#),
        format!(r#"{{{GENESIS_REPEAT}, "updates": []}}"#),
    ] {
        let (err, uri, detail) = sidecar_refusal(&text);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
        assert_eq!(uri, ErrorCode::InvalidOptions.type_uri(), "{text}");
        assert!(
            detail.starts_with("the sidecar genesis document is not I-JSON"),
            "{text}: {detail}"
        );
        assert!(detail.contains("`/genesisDocument/id`"), "{text}: {detail}");
    }
}

/// One sidecar `genesisDocument` the DID was not created from gets
/// `INVALID_OPTIONS` (did-btcr2/src/operations/resolve.md:86) whether the
/// sidecar is read from text or as a parsed value. From text, a repeated
/// member name or nesting past the sidecar envelope refuses it when the
/// sidecar is read; as a value, the repeat has collapsed to its last
/// occurrence and the deep document parses, so the hash comparison
/// refuses it when the DID is resolved. Through `from_json_str` and
/// `from_json_slice` alike.
#[test]
fn a_sidecar_genesis_the_did_did_not_commit_to_gets_one_code_from_text_or_a_value() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    for (label, genesis_text, text_detail) in [
        (
            "a repeated member name",
            r#"{"a":1,"a":2}"#.to_string(),
            "the sidecar genesis document is not I-JSON: the member name at \
             `/genesisDocument/a` is given more than once",
        ),
        (
            "nesting past the envelope",
            nested_objects_text(80),
            SIDECAR_GENESIS_TOO_DEEP,
        ),
    ] {
        let text = format!(r#"{{"genesisDocument":{genesis_text}}}"#);
        for err in [
            SidecarData::from_json_str(&text).expect_err(label),
            SidecarData::from_json_slice(text.as_bytes()).expect_err(label),
        ] {
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
            assert_eq!(err.detail(), text_detail, "{label}");
        }

        let value: Value = serde_json::from_str(&genesis_text).expect("the text is JSON");
        let err = resolve_genesis(&did, value).expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
        assert!(
            err.detail()
                .starts_with("the genesisDocument does not match the DID's genesis hash"),
            "{label}: {err:?}"
        );
    }
}

/// `levels` nested objects, each holding the next under `"a"`, as text.
fn nested_objects_text(levels: usize) -> String {
    let inner = levels.saturating_sub(1);
    format!("{}{{}}{}", r#"{"a":"#.repeat(inner), "}".repeat(inner))
}

/// `levels` nested arrays, as text.
fn nested_arrays_text(levels: usize) -> String {
    format!("{}{}", "[".repeat(levels), "]".repeat(levels))
}

/// The first update of the spec-form sidecar fixture, a signed update
/// that parses.
fn fixture_update() -> Value {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../fixtures/spec-form/sidecar-two-updates.json"
    ))
    .expect("the fixture is JSON");
    fixture["updates"][0].clone()
}

/// Sidecar text whose one update replaces the root with a document
/// `depth` deep: the sidecar object, `updates`, the update, its patch and
/// the operation around it, 5 levels. Built as text, since a value past
/// serde_json's limit cannot be built by parsing.
fn sidecar_with_update_at_depth(depth: usize) -> String {
    let mut update = fixture_update();
    update["patch"] = json!([{"op": "replace", "path": "", "value": "deep-value"}]);
    serde_json::to_string(&json!({ "updates": [update] }))
        .expect("serializes")
        .replacen(r#""deep-value""#, &nested_objects_text(depth), 1)
}

/// The sidecar's refusal for `text`, asserting its code, its detail and
/// `LimitBreach::Depth { limit: 64 }` as its cause.
fn assert_sidecar_depth_refusal(text: &str, code: ErrorCode, detail: &str, label: &str) {
    let (err, uri, _) = sidecar_refusal(text);
    assert_eq!(err.code(), code, "{label}: {err:?}");
    assert_eq!(uri, code.type_uri(), "{label}");
    assert_eq!(err.detail(), detail, "{label}");
    let breach = crate::error::assert_keeps_cause::<limits::LimitBreach>(&err);
    assert_eq!(
        *breach,
        limits::LimitBreach::Depth {
            limit: limits::MAX_DOCUMENT_DEPTH
        },
        "{label}"
    );
    assert!(
        err.rendered_detail().contains("deeper than 64"),
        "{label}: {}",
        err.rendered_detail()
    );
}

const SIDECAR_GENESIS_TOO_DEEP: &str =
    "the sidecar genesis document nests past the document depth bound";
/// The detail of a sidecar refused for `updates` entry `index` nested
/// past the document depth bound.
fn sidecar_update_too_deep_at(index: usize) -> String {
    format!("updates entry {index}: the update nests past the document depth bound")
}
const SIDECAR_TOO_DEEP: &str = "the sidecar nests past the document depth bound";

/// A sidecar `genesisDocument` nested past the sidecar envelope is
/// INVALID_OPTIONS with the genesis document's own detail and the depth
/// breach as its cause at every depth: it is refused before any hash is
/// computed, as a hash mismatch is
/// (did-btcr2/src/operations/resolve.md:86), and past serde_json's own
/// limit (127) it does not fail as text that is not JSON instead.
#[test]
fn sidecar_genesis_past_the_depth_bound_is_invalid_options_at_any_depth() {
    for depth in [69, 127, 128, 10_000] {
        let text = format!(r#"{{"genesisDocument":{}}}"#, nested_objects_text(depth));
        assert_sidecar_depth_refusal(
            &text,
            ErrorCode::InvalidOptions,
            SIDECAR_GENESIS_TOO_DEEP,
            &format!("genesis at depth {depth}"),
        );
    }
}

/// A sidecar update whose patched document would be past the document
/// bound is INVALID_OPTIONS with the depth breach as its cause at every
/// depth: the sidecar is refused before any entry is judged. One exactly
/// at the bound parses.
#[test]
fn sidecar_update_past_the_depth_bound_is_invalid_options_at_any_depth() {
    for depth in [65, 127, 128, 10_000] {
        assert_sidecar_depth_refusal(
            &sidecar_with_update_at_depth(depth),
            ErrorCode::InvalidOptions,
            &sidecar_update_too_deep_at(0),
            &format!("update replacing the root at depth {depth}"),
        );
    }
    let at_the_bound = SidecarData::from_json_str(&sidecar_with_update_at_depth(64))
        .expect("an update replacing the root at the depth bound parses");
    assert_eq!(at_the_bound.updates.len(), 1);
}

/// Nesting past the envelope anywhere but under `genesisDocument` or
/// `updates`, the root included, is INVALID_OPTIONS with the depth breach
/// as its cause.
#[test]
fn sidecar_text_nested_past_the_bound_elsewhere_is_invalid_options() {
    let deep = nested_arrays_text(70);
    for text in [
        format!(r#"{{"casUpdates":{deep}}}"#),
        format!(r#"{{"smtProofs":{deep}}}"#),
        format!(r#"{{"other":{deep}}}"#),
        format!(r#"{{"updates":[],"other":{deep}}}"#),
        deep.clone(),
    ] {
        assert_sidecar_depth_refusal(&text, ErrorCode::InvalidOptions, SIDECAR_TOO_DEEP, &text);
    }
}

/// `prefix`, `levels` opening brackets, `middle`, `levels` closing
/// brackets and `suffix`, as bytes, so `middle` can hold a byte that is
/// not UTF-8.
fn nested_bytes(prefix: &[u8], levels: usize, middle: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    bytes.extend(std::iter::repeat_n(b'[', levels));
    bytes.extend_from_slice(middle);
    bytes.extend(std::iter::repeat_n(b']', levels));
    bytes.extend_from_slice(suffix);
    bytes
}

/// The depth refusal of `from_json_slice` for `bytes`: its code, its
/// detail and `LimitBreach::Depth { limit: 64 }` as its cause.
fn assert_slice_depth_refusal(bytes: &[u8], code: ErrorCode, detail: &str, label: &str) {
    let err = SidecarData::from_json_slice(bytes).expect_err(label);
    assert_eq!(err.code(), code, "{label}: {err:?}");
    assert_eq!(err.detail(), detail, "{label}");
    let breach = crate::error::assert_keeps_cause::<limits::LimitBreach>(&err);
    assert_eq!(
        *breach,
        limits::LimitBreach::Depth {
            limit: limits::MAX_DOCUMENT_DEPTH
        },
        "{label}"
    );
}

/// Sidecar bytes are scanned for nesting before they are checked as
/// UTF-8: text nested past the bound that is also not UTF-8 gets the depth
/// refusal with the detail of the member it sits under, wherever the
/// invalid byte sits, and text at the bound reads the same through bytes
/// as through `&str`.
#[test]
fn sidecar_bytes_are_scanned_for_depth_before_utf8() {
    let invalid = [0xff_u8];
    let deep_genesis = nested_bytes(br#"{"genesisDocument":"#, 200, &invalid, b"}");
    assert!(std::str::from_utf8(&deep_genesis).is_err());
    assert_slice_depth_refusal(
        &deep_genesis,
        ErrorCode::InvalidOptions,
        SIDECAR_GENESIS_TOO_DEEP,
        "deep genesis with an invalid byte inside",
    );
    let mut led_by_invalid = invalid.to_vec();
    led_by_invalid.extend_from_slice(&deep_genesis);
    assert_slice_depth_refusal(
        &led_by_invalid,
        ErrorCode::InvalidOptions,
        SIDECAR_GENESIS_TOO_DEEP,
        "deep genesis led by an invalid byte",
    );
    let deep_update = nested_bytes(br#"{"updates":["#, 200, &invalid, b"]}");
    assert_slice_depth_refusal(
        &deep_update,
        ErrorCode::InvalidOptions,
        &sidecar_update_too_deep_at(0),
        "deep update with an invalid byte inside",
    );
    let deep_elsewhere = nested_bytes(br#"{"other":"#, 200, &invalid, b"}");
    assert_slice_depth_refusal(
        &deep_elsewhere,
        ErrorCode::InvalidOptions,
        SIDECAR_TOO_DEEP,
        "deep elsewhere with an invalid byte inside",
    );

    let at_the_bound = sidecar_with_update_at_depth(64);
    let from_bytes = SidecarData::from_json_slice(at_the_bound.as_bytes())
        .expect("an update at the depth bound parses from bytes");
    let from_text = SidecarData::from_json_str(&at_the_bound)
        .expect("an update at the depth bound parses from text");
    assert_eq!(from_bytes.updates.len(), 1);
    assert_eq!(from_text.updates.len(), 1);
    assert_eq!(
        from_bytes.updates[0].json_document_hash(),
        from_text.updates[0].json_document_hash()
    );
}

/// Sidecar bytes that are not UTF-8 and not nested past the bound are not
/// JSON text: INVALID_OPTIONS with the UTF-8 decoder's error as the cause,
/// before any other check of the text.
#[test]
fn sidecar_bytes_that_are_not_utf8_are_invalid_options() {
    let shallow = [b'{', 0xff_u8, b'}'];
    let deep_but_within = nested_bytes(br#"{"genesisDocument":"#, 60, &[0xff_u8], b"}");
    let mut repeated_and_invalid = br#"{"updates":[],"updates":[],"x":""#.to_vec();
    repeated_and_invalid.extend_from_slice(&[0xff_u8, b'"', b'}']);
    for (label, bytes) in [
        ("shallow", shallow.to_vec()),
        ("genesis within the bound", deep_but_within),
        ("a repeated member", repeated_and_invalid),
    ] {
        let err = SidecarData::from_json_slice(&bytes).expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
        assert_eq!(
            err.detail(),
            "the sidecar is not JSON: it is not UTF-8 text",
            "{label}"
        );
        crate::error::assert_keeps_cause::<std::str::Utf8Error>(&err);
    }
}

/// The breach is classified by the member name unescaped (RFC 7493
/// §2.3), as serde reads it. The keys are spelled with a JSON unicode
/// escape (code points U+0067 and U+0075), which serde reads as
/// `genesisDocument` and `updates`, so a classifier comparing the raw key
/// bytes would report the sidecar's own depth detail for both.
#[test]
fn sidecar_depth_breach_reads_an_escaped_member_name() {
    let deep = nested_arrays_text(70);
    let escaped_genesis = format!(r#"{{"\u0067enesisDocument":{deep}}}"#);
    assert!(
        escaped_genesis.contains(char::from(92)),
        "the member name is spelled with an escape"
    );
    assert_sidecar_depth_refusal(
        &escaped_genesis,
        ErrorCode::InvalidOptions,
        SIDECAR_GENESIS_TOO_DEEP,
        "escaped genesisDocument",
    );
    let escaped_updates = format!(r#"{{"\u0075pdates":[{deep}]}}"#);
    assert!(
        escaped_updates.contains(char::from(92)),
        "the member name is spelled with an escape"
    );
    assert_sidecar_depth_refusal(
        &escaped_updates,
        ErrorCode::InvalidOptions,
        &sidecar_update_too_deep_at(0),
        "escaped updates",
    );
}

/// The depth breach wins over every other fault of the text, whatever
/// the order of the members: a genesis document 80 deep, within
/// serde_json's limit, beside a sidecar fault, an outside repeat or a
/// second shallow `genesisDocument` is INVALID_OPTIONS with the genesis
/// document's depth detail.
#[test]
fn sidecar_depth_breach_is_reported_first() {
    let genesis = format!(r#""genesisDocument":{}"#, nested_objects_text(80));
    let shallow = r#""genesisDocument":{"id":"did:btcr2:_"}"#;
    let mut texts = Vec::new();
    for other in [
        r#""updates":5"#,
        r#""updates":[1]"#,
        r#""updates":[{"a":1,"a":2}]"#,
        r#""casUpdates":[],"casUpdates":[]"#,
        shallow,
    ] {
        texts.push(format!("{{{other},{genesis}}}"));
        texts.push(format!("{{{genesis},{other}}}"));
    }
    for text in &texts {
        let label = text.replace(&nested_objects_text(80), "<80 deep>");
        assert_sidecar_depth_refusal(
            text,
            ErrorCode::InvalidOptions,
            SIDECAR_GENESIS_TOO_DEEP,
            &label,
        );
    }
}

/// A sidecar update nested past the envelope is refused when the sidecar
/// is read, whether or not any signal names it, and so is an update whose
/// deep part is an unknown member.
#[test]
fn sidecar_updates_past_the_bound_fail_even_when_unreferenced() {
    let unreferenced = sidecar_with_update_at_depth(65).replacen(
        r#""updates":["#,
        &format!(r#""updates":[{},"#, fixture_update()),
        1,
    );
    let mut unknown_member = fixture_update();
    let mut deep = json!([]);
    for _ in 1..70 {
        deep = json!([deep]);
    }
    unknown_member["extra"] = deep;
    let unknown_member =
        serde_json::to_string(&json!({ "updates": [fixture_update(), unknown_member] }))
            .expect("serializes");
    for (text, label) in [
        (unreferenced, "an unreferenced deep update"),
        (unknown_member, "an update with a deep unknown member"),
    ] {
        assert_sidecar_depth_refusal(
            &text,
            ErrorCode::InvalidOptions,
            &sidecar_update_too_deep_at(1),
            label,
        );
    }
}

/// The depth refusal names the `updates` entry that nests too deep, as a
/// malformed entry is named, counting entries the way the array does
/// (commas inside an earlier entry or a string do not count), through
/// both text entry points. When the scan cannot tell which entry it is
/// (`updates` is an object whose member name does not unescape), the
/// refusal names none.
#[test]
fn a_sidecar_update_past_the_bound_is_named_by_its_entry() {
    let clean = serde_json::to_string(&fixture_update()).expect("serializes");
    let deep = nested_objects_text(70);
    for (text, index) in [
        (format!(r#"{{"updates":[{clean},{clean},{deep}]}}"#), 2),
        (format!(r#"{{"updates":["a,b",{deep},{clean}]}}"#), 1),
        (
            format!(r#"{{"casUpdates":[1,2,3],"updates":[{clean},{deep}]}}"#),
            1,
        ),
    ] {
        let expected = sidecar_update_too_deep_at(index);
        assert_sidecar_depth_refusal(&text, ErrorCode::InvalidOptions, &expected, &text);
        assert_slice_depth_refusal(text.as_bytes(), ErrorCode::InvalidOptions, &expected, &text);
    }

    let unnamed = format!(r#"{{"updates":{{"\ud800":[{deep}]}}}}"#);
    assert!(
        unnamed.contains(char::from(92)),
        "the member name is escaped"
    );
    assert_sidecar_depth_refusal(
        &unnamed,
        ErrorCode::InvalidOptions,
        "a sidecar update nests past the document depth bound",
        "an updates object whose member name does not unescape",
    );
}

/// Sidecar text that is malformed and too deep: when the openers pass the
/// bound first, the breach is classified by its member whatever else is
/// wrong; an unterminated string before them hides them, and the text is
/// not JSON.
#[test]
fn a_malformed_and_deep_sidecar_is_pinned() {
    let openers = "[".repeat(100);
    for (text, code, detail) in [
        (
            format!(r#"{{"genesisDocument":{openers}garbage"#),
            ErrorCode::InvalidOptions,
            SIDECAR_GENESIS_TOO_DEEP,
        ),
        (
            format!(r#"{{"updates":[{}"#, "{".repeat(100)),
            ErrorCode::InvalidOptions,
            sidecar_update_too_deep_at(0).as_str(),
        ),
        (
            format!(r#"{{"x":nul,"smtProofs":{openers}"#),
            ErrorCode::InvalidOptions,
            SIDECAR_TOO_DEEP,
        ),
    ] {
        assert_sidecar_depth_refusal(&text, code, detail, &text);
    }

    for text in [
        format!("\"{openers}"),
        format!(r#"{{"genesisDocument":"{openers}"#),
    ] {
        let (err, _, detail) = sidecar_refusal(&text);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
        assert!(
            detail.starts_with("the sidecar is not JSON"),
            "{text}: {detail}"
        );
    }
}

/// Inside the sidecar envelope, a `genesisDocument` 65 to 68 deep passes
/// the scan and is refused when the DID is resolved, by the document
/// bound: INVALID_DID_DOCUMENT with the depth breach as its cause.
#[test]
fn sidecar_text_genesis_inside_the_envelope_past_the_bound_is_invalid_did_document_at_resolution() {
    for depth in [65, 68] {
        let label = format!("genesis at depth {depth}");
        // The genesis document is depth 1, its `padding` member the rest.
        let mut nested = json!({});
        for _ in 2..depth {
            nested = json!({ "a": nested });
        }
        let genesis = padded_intermediate(nested).0;
        assert_eq!(limits::depth(&genesis), depth, "{label}");
        let did = x1_did_over_bytes(&genesis_jcs_bytes(&genesis));
        let text =
            serde_json::to_string(&json!({ "genesisDocument": genesis })).expect("serializes");
        let sidecar = SidecarData::from_json_str(&text)
            .unwrap_or_else(|e| panic!("{label}: the sidecar reads: {e:?}"));
        let err = InitialDocument::from_did(
            &did,
            &ResolutionOptions {
                sidecar_data: Some(sidecar),
                ..content_round_options()
            },
        )
        .expect_err(&label);
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDidDocument,
            "{label}: {err:?}"
        );
        let breach = crate::error::assert_keeps_cause::<limits::LimitBreach>(&err);
        assert_eq!(
            *breach,
            limits::LimitBreach::Depth {
                limit: limits::MAX_DOCUMENT_DEPTH
            },
            "{label}"
        );
        assert!(
            err.rendered_detail().contains("deeper than 64"),
            "{label}: {}",
            err.rendered_detail()
        );
    }
}

/// Text that is not JSON, and JSON that is not sidecar data (a scalar, a
/// mistyped member, an array), is `INVALID_OPTIONS`
/// (did-btcr2/src/operations/resolve.md:76), with a detail saying which.
#[test]
fn sidecar_text_that_is_not_sidecar_data_is_invalid_options() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../fixtures/spec-form/sidecar-two-updates.json"
    ))
    .expect("fixture is valid JSON");
    let positional = json!([null, [fixture["updates"][0].clone()]]).to_string();

    let not_json = r#"{"updates": ["#;
    let (err, uri, detail) = sidecar_refusal(not_json);
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS");
    assert!(detail.starts_with("the sidecar is not JSON"), "{detail}");

    for text in ["5", r#"{"updates": 5}"#, "[]", positional.as_str()] {
        let (err, uri, detail) = sidecar_refusal(text);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
        assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS", "{text}");
        assert!(
            detail.starts_with("the sidecar does not parse as sidecar data"),
            "{text}: {detail}"
        );
    }
}

/// Sidecar data is a JSON object of optional properties
/// (did-btcr2/src/data-structures.md:270, :347). A derived `Deserialize`
/// would also read its members positionally from an array, `[]` as an empty
/// sidecar and `[null, [u]]` as one carrying `u`; every serde path refuses
/// an array, and so a string and `null`.
#[test]
fn sidecar_data_is_an_object_not_an_array() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../fixtures/spec-form/sidecar-two-updates.json"
    ))
    .expect("fixture is valid JSON");
    let positional = json!([null, [fixture["updates"][0].clone()]]);

    assert!(SidecarData::from_json_value(json!([])).is_err());
    assert!(SidecarData::from_json_value(positional.clone()).is_err());
    assert!(serde_json::from_str::<SidecarData>("[]").is_err());
    assert!(serde_json::from_str::<SidecarData>(&positional.to_string()).is_err());
    for value in [json!([]), json!("x"), Value::Null] {
        for (entry, result) in read_as_text_and_value(&value) {
            let label = format!("{value} ({entry})");
            let err = result.expect_err(&label);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}");
            assert_not_sidecar_data(&err, &label);
        }
    }
    SidecarData::from_json_value(json!({})).expect("an empty object is sidecar data");
}

/// `sidecar` read through the text and the value entry points.
fn read_as_text_and_value(sidecar: &Value) -> [(&'static str, Result<SidecarData, Btcr2Error>); 2] {
    [
        ("text", SidecarData::from_json_str(&sidecar.to_string())),
        ("value", SidecarData::from_json_value(sidecar.clone())),
    ]
}

/// `err` carries the sidecar's own detail and serde_json's error as its
/// cause.
fn assert_not_sidecar_data(err: &Btcr2Error, label: &str) {
    assert_eq!(
        err.detail(),
        "the sidecar does not parse as sidecar data",
        "{label}"
    );
    crate::error::assert_keeps_cause::<serde_json::Error>(err);
}

/// No member of the sidecar may be `null`
/// (did-btcr2/src/data-structures.md:347), whether or not the
/// specification defines the member: `INVALID_OPTIONS`, through text and
/// value alike, with a cause that names the member.
#[test]
fn a_null_sidecar_member_is_invalid_options() {
    for name in [
        "genesisDocument",
        "updates",
        "casUpdates",
        "smtProofs",
        "@context",
        "x",
    ] {
        for sidecar in [
            json!({ name: null }),
            json!({ "a": 1, name: null, "z": [] }),
        ] {
            for (entry, result) in read_as_text_and_value(&sidecar) {
                let label = format!("{sidecar} ({entry})");
                let err = result.expect_err(&label);
                assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}");
                assert_not_sidecar_data(&err, &label);
                let rendered = err.rendered_detail();
                assert!(
                    rendered.contains(&format!("the sidecar member {name:?} is null")),
                    "{label}: {rendered}"
                );
            }
        }
    }
}

/// `updates`, `casUpdates` and `smtProofs` are arrays when present
/// (did-btcr2/src/data-structures.md:347): any other type is
/// `INVALID_OPTIONS`, through text and value alike, with a cause that names
/// the member.
#[test]
fn a_sidecar_array_member_must_be_an_array() {
    for name in ["updates", "casUpdates", "smtProofs"] {
        for value in [json!({}), json!("x"), json!(1), json!(true)] {
            let sidecar = json!({ name: value });
            for (entry, result) in read_as_text_and_value(&sidecar) {
                let label = format!("{sidecar} ({entry})");
                let err = result.expect_err(&label);
                assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}");
                assert_not_sidecar_data(&err, &label);
                let rendered = err.rendered_detail();
                assert!(
                    rendered.contains(&format!("the sidecar member {name:?} is not an array")),
                    "{label}: {rendered}"
                );
            }
        }
    }
}

/// The rule on `null` covers the sidecar's own members and nothing below
/// them: a `null` inside the genesis document or inside an unknown member
/// passes, and so does a `null` entry of `updates`, an entry like any other
/// that is not an update.
#[test]
fn a_null_below_a_sidecar_member_is_not_a_null_member() {
    for sidecar in [
        json!({ "genesisDocument": { "a": null } }),
        json!({ "x": { "a": null } }),
        json!({ "x": [null] }),
        json!({ "updates": [null] }),
    ] {
        for (entry, result) in read_as_text_and_value(&sidecar) {
            let data = result.unwrap_or_else(|e| panic!("{sidecar} ({entry}): {e:?}"));
            assert_eq!(
                data.genesis_document.as_ref(),
                sidecar.get("genesisDocument"),
                "{sidecar} ({entry})"
            );
        }
    }
}

/// A member the specification does not define has no effect: a mistyped
/// `update` leaves the sidecar without updates, and neither it nor
/// `@context` is serialized.
#[test]
fn an_unknown_sidecar_member_is_ignored() {
    let (update, _) = two_fixture_updates();
    let sidecar = json!({
        "@context": "https://btcr2.dev/context/v1",
        "update": [update.json],
        "x": 1,
    });
    for (entry, result) in read_as_text_and_value(&sidecar) {
        let data = result.unwrap_or_else(|e| panic!("{entry}: {e:?}"));
        assert!(data.update_lookup_table.is_empty(), "{entry}");
        assert_eq!(
            serde_json::to_value(&data).expect("serializes"),
            json!({ "updates": [] }),
            "{entry}"
        );
    }
}

/// What a sidecar serializes to is read back, with every combination of
/// members present: an absent member is omitted, never written as `null`.
#[test]
fn serialized_sidecar_data_parses_back() {
    let (update, _) = two_fixture_updates();
    let (announcement, _) = two_cas_announcements();
    let (_, proof) = honest_smt_proof(0x01);
    let members = [
        ("genesisDocument", json!({ "id": "did:btcr2:_" })),
        ("updates", json!([update.json])),
        ("casUpdates", json!([announcement])),
        ("smtProofs", json!([proof])),
    ];
    for present in 0..1_usize << members.len() {
        let sidecar: serde_json::Map<String, Value> = members
            .iter()
            .enumerate()
            .filter(|(i, _)| present & (1 << i) != 0)
            .map(|(_, (name, value))| ((*name).to_string(), value.clone()))
            .collect();
        let data = SidecarData::from_json_value(Value::Object(sidecar.clone()))
            .unwrap_or_else(|e| panic!("{sidecar:?}: {e:?}"));
        let emitted = serde_json::to_value(&data).expect("serializes");
        // `updates` is always written.
        let mut expected = sidecar;
        expected.entry("updates").or_insert_with(|| json!([]));
        assert_eq!(emitted, Value::Object(expected));
        let again = SidecarData::from_json_str(&emitted.to_string())
            .unwrap_or_else(|e| panic!("{emitted}: {e:?}"));
        assert_eq!(serde_json::to_value(&again).expect("serializes"), emitted);
    }
}

/// serde alone keeps the last of two equal member names of an object it
/// reads into a value; the sidecar's own members are not read that way, so
/// a repeat among them is refused there too.
#[test]
fn a_repeated_sidecar_member_is_refused_through_serde_alone() {
    for text in [r#"{"updates": [], "updates": []}"#, r#"{"x": 1, "x": 2}"#] {
        let err = serde_json::from_str::<SidecarData>(text).expect_err(text);
        assert!(
            err.to_string().contains("is given more than once"),
            "{text}: {err}"
        );
    }
}

/// The refusal of a repeated sidecar member quotes no more of its name than
/// the other refusals do.
#[test]
fn a_long_repeated_sidecar_member_is_cut_through_serde_alone() {
    let name = "n".repeat(5000);
    let text = format!(r#"{{"{name}": 1, "{name}": 2}}"#);
    let err = serde_json::from_str::<SidecarData>(&text)
        .expect_err("the name is repeated")
        .to_string();
    assert!(err.contains("is given more than once"), "{err}");
    assert!(err.chars().count() < 300, "{err}");
}

/// A parsed value that is not sidecar data is `INVALID_OPTIONS`, the code
/// and detail the text entry point gives
/// (did-btcr2/src/operations/resolve.md:76: the sidecar is a resolution
/// option), with serde_json's error as the source.
#[test]
fn sidecar_value_that_is_not_sidecar_data_is_invalid_options() {
    for (label, value) in [
        ("an array", json!([])),
        ("a member of the wrong type", json!({ "updates": "x" })),
    ] {
        let err = SidecarData::from_json_value(value).expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
        assert_eq!(
            err.detail(),
            "the sidecar does not parse as sidecar data",
            "{label}"
        );
        crate::error::assert_keeps_cause::<serde_json::Error>(&err);
    }

    let text = SidecarData::from_json_str("[]").expect_err("an array");
    assert_eq!(text.code(), ErrorCode::InvalidOptions, "{text:?}");
    assert_eq!(text.detail(), "the sidecar does not parse as sidecar data");
}

/// Load the two distinct valid signed updates from the shared
/// `sidecar-two-updates.json` fixture (real BIP340 proofs, spec-form
/// `targetVersionId` numbers), returning them as `(u1, u2)`. Reused by the
/// emit-side round-trip tests so no proof is hand-fabricated.
fn two_fixture_updates() -> (Update, Update) {
    let raw = include_str!("../../../fixtures/spec-form/sidecar-two-updates.json");
    let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
    let updates = value["updates"].as_array().expect("updates array");
    assert_eq!(updates.len(), 2, "fixture must carry exactly two updates");
    let u1 = Update::from_json_value(updates[0].clone()).expect("update 0 parses");
    let u2 = Update::from_json_value(updates[1].clone()).expect("update 1 parses");
    (u1, u2)
}

/// `highest_announced_update` gives the largest `targetVersionId` and the
/// JSON Document Hash of the update carrying it, whatever the order of
/// `updates`; on a tie it names the last such update; with no update it
/// gives `None`.
#[test]
fn highest_announced_update_names_the_largest_target_and_its_hash() {
    assert!(
        SidecarData::new(None, vec![], None, None)
            .highest_announced_update()
            .is_none(),
        "a sidecar with no update announced nothing"
    );

    let (u1, u2) = two_fixture_updates();
    let three = NonZeroU64::new(3).expect("3 is non-zero");
    assert_eq!(u1.target_version_id.get(), 2, "fixture update 0 targets 2");
    assert_eq!(u2.target_version_id, three, "fixture update 1 targets 3");

    for (label, updates) in [
        ("in order", vec![u1.clone(), u2.clone()]),
        ("reversed", vec![u2.clone(), u1.clone()]),
    ] {
        let got = SidecarData::new(None, updates, None, None)
            .highest_announced_update()
            .unwrap_or_else(|| panic!("{label}: two updates give Some"));
        assert_eq!(got.0, three, "{label}: the largest targetVersionId");
        assert_eq!(
            got.1,
            u2.json_document_hash(),
            "{label}: the hash of the update carrying it"
        );
    }

    // A second update for targetVersionId 3 with another patch, so another
    // hash: the later one in `updates` is named.
    let mut v = u2.json.clone();
    v["patch"] = json!([]);
    let u2b = Update::from_json_value(v).expect("the same update with an empty patch parses");
    assert_ne!(
        u2b.json_document_hash(),
        u2.json_document_hash(),
        "a different patch gives a different hash"
    );
    let got = SidecarData::new(None, vec![u1, u2, u2b.clone()], None, None)
        .highest_announced_update()
        .expect("three updates give Some");
    assert_eq!(got, (three, u2b.json_document_hash()));
}

/// `update`'s JSON with a `sourceHash`, `targetHash`, `proof` or `patch`
/// the update parser refuses, one value per member.
fn malformed_at_apply(update: &Update) -> Vec<Value> {
    [
        ("sourceHash", json!("not a hash=")),
        ("targetHash", json!(7)),
        ("proof", json!({})),
        ("patch", json!([["remove", "/x"]])),
    ]
    .into_iter()
    .map(|(member, malformed)| {
        let mut json = update.json.clone();
        json[member] = malformed;
        Update::from_json_value(json.clone()).expect_err("the parser refuses the member");
        json
    })
    .collect()
}

/// An update with a malformed member may already be announced, so it counts
/// for [`SidecarData::highest_announced_update`] as a well-formed one does,
/// and the last of a tie is still the one named.
#[test]
fn the_highest_announced_update_counts_malformed_entries() {
    let (u1, u2) = two_fixture_updates();
    let three = NonZeroU64::new(3).expect("3 is non-zero");
    for malformed in malformed_at_apply(&u2) {
        let hash = crate::jcs::hash(&malformed).expect("the update hashes");
        for (updates, expected) in [
            (json!([u1.json, malformed]), hash),
            (json!([malformed, u1.json]), hash),
            (json!([u2.json, malformed]), hash),
            (json!([malformed, u2.json]), u2.json_document_hash()),
        ] {
            for (entry, result) in read_as_text_and_value(&json!({ "updates": updates })) {
                let data = result.expect("a malformed member does not refuse the sidecar");
                assert_eq!(
                    data.highest_announced_update(),
                    Some((three, expected)),
                    "{entry}: {malformed}"
                );
            }
        }
    }

    // An entry refused at the match counts too, when its targetVersionId
    // reads: here an integer no double holds sits in the patch. One whose
    // targetVersionId does not read names no version.
    let mut inexact = u2.json.clone();
    inexact["patch"][0]["value"] = json!(9_007_199_254_740_993u64);
    let hash = crate::jcs::hash(&inexact).expect("the entry hashes");
    let unreadable = with_member(&u2, "targetVersionId", json!("9"));
    for updates in [
        json!([u1.json, inexact, unreadable, 1, null, {}]),
        json!([{}, "x", unreadable, inexact, u1.json]),
    ] {
        for (entry, result) in read_as_text_and_value(&json!({ "updates": updates })) {
            let data = result.expect("an entry does not refuse the sidecar");
            assert_eq!(
                data.highest_announced_update(),
                Some((three, hash)),
                "{entry}"
            );
        }
    }
    let none = SidecarData::from_json_value(json!({ "updates": [unreadable, 1] }))
        .expect("an entry does not refuse the sidecar");
    assert_eq!(none.highest_announced_update(), None);

    // `3.0` has the canonical form of `3`, so the entry has the hash of the
    // update announced as `3` and counts for it. It is read as text: under
    // `arbitrary_precision` a value keeps the spelling.
    let spelled = |number: &str| {
        let marked = with_member(&u2, "targetVersionId", json!("@@")).to_string();
        let marked = marked.replace(r#""@@""#, number);
        let text = format!(r#"{{"updates":[{},{marked}]}}"#, u1.json);
        SidecarData::from_json_str(&text).expect("an entry does not refuse the sidecar")
    };
    for number in ["3.0", "3e0", "0.3e1", "30e-1"] {
        let data = spelled(number);
        let hash = u2.json_document_hash();
        assert_eq!(data.updates[1].json_document_hash(), Some(hash), "{number}");
        assert_eq!(
            data.highest_announced_update(),
            Some((three, hash)),
            "{number}"
        );
        // Resolution refuses it all the same.
        let err = data.updates[1].announced(hash).expect_err(number);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{number}: {err:?}");
    }
    // The strict read takes every `u64`, so 2^63, past `i64::MAX`, counts by it.
    let past_i64 = spelled("9223372036854775808");
    assert_eq!(
        past_i64
            .highest_announced_update()
            .map(|(version, _)| version.get()),
        Some(1 << 63)
    );
    // A number that is no version counts for none.
    for number in ["3.5", "-3.0", "0.0", "0.5", "18446744073709551616", "1e300"] {
        assert_eq!(
            spelled(number).highest_announced_update(),
            Some((u1.target_version_id, u1.json_document_hash())),
            "{number}"
        );
    }
}

/// `1e400` has no finite double. Under default features it is not JSON to
/// serde_json and the text is refused. Under `arbitrary_precision` the
/// entry is kept with no JSON Document Hash: no signal can name it, and
/// since no announcement can have committed to it, its `targetVersionId`
/// does not count.
#[test]
fn an_update_with_no_hash_is_never_found_nor_counted() {
    let (u1, u2) = two_fixture_updates();
    let marked = with_member(&u2, "x", json!("@@")).to_string();
    let text = format!(
        r#"{{"updates":[{},{}]}}"#,
        u1.json,
        marked.replace(r#""@@""#, "1e400")
    );
    match SidecarData::from_json_str(&text) {
        Err(err) => assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}"),
        Ok(data) => {
            assert_eq!(data.updates.len(), 2);
            assert_eq!(data.updates[1].json_document_hash(), None);
            assert_eq!(data.update_lookup_table.len(), 1);
            assert_eq!(
                data.highest_announced_update(),
                Some((u1.target_version_id, u1.json_document_hash()))
            );
            let written = serde_json::to_string(&data).expect("the sidecar serializes");
            assert!(written.to_lowercase().contains("1e"), "{written}");
        }
    }
}

/// A sidecar is written back with every update as it was read and in the
/// same order, a malformed one included.
#[test]
fn malformed_updates_are_written_back_verbatim() {
    let (u1, u2) = two_fixture_updates();
    let mut updates = malformed_at_apply(&u2);
    updates.insert(2, u1.json.clone());
    updates.push(u2.json.clone());
    updates.extend([json!(1), json!(null), json!("x"), json!({})]);
    updates.push(with_member(&u2, "targetVersionId", json!(3.0)));
    updates.push(with_member(&u2, "x", json!(9_007_199_254_740_993u64)));
    let sidecar = json!({ "updates": updates });
    for (entry, result) in read_as_text_and_value(&sidecar) {
        let data = result.expect("a malformed member does not refuse the sidecar");
        let written = serde_json::to_value(&data).expect("the sidecar serializes");
        assert_eq!(written, sidecar, "{entry}");
    }
}

fn is_well_formed(entry: &UpdateEntry) -> bool {
    matches!(
        entry,
        UpdateEntry::Announceable(AnnouncedUpdate::WellFormed(_))
    )
}

/// `update`'s JSON with a value of `member` its text is written with.
fn with_member(update: &Update, member: &str, value: Value) -> Value {
    let mut json = update.json.clone();
    json[member] = value;
    json
}

/// A refused entry that shares its hash with a usable one (`2.0` and `2`
/// have one canonical form) is not a copy of it: `push_update` adds the
/// usable update beside it, once.
#[test]
fn adding_an_update_ignores_a_refused_entry_of_its_hash() {
    let (u1, _u2) = two_fixture_updates();
    let refused = with_member(&u1, "targetVersionId", json!(2.0));
    let mut sidecar = SidecarData::from_json_value(json!({ "updates": [refused] }))
        .expect("an entry does not refuse the sidecar");
    let hash = u1.json_document_hash();
    assert_eq!(sidecar.updates[0].json_document_hash(), Some(hash));
    assert!(!is_well_formed(&sidecar.update_lookup_table[&hash]));

    sidecar.push_update(u1.clone());
    assert_eq!(sidecar.updates.len(), 2, "the usable update is added");
    assert!(is_well_formed(&sidecar.update_lookup_table[&hash]));
    sidecar.push_update(u1.clone());
    assert_eq!(sidecar.updates.len(), 2, "and is not added twice");
    let written = serde_json::to_value(&sidecar).expect("the sidecar serializes");
    assert_eq!(written["updates"], json!([refused, u1.json]));
}

/// Of a well-formed and a malformed update under one hash, the lookup
/// table holds the well-formed one in either order, and `push_update` adds
/// a well-formed update next to a malformed one of its hash, once.
#[test]
fn a_well_formed_update_wins_over_a_malformed_one_of_its_hash() {
    let (u1, _u2) = two_fixture_updates();
    let hash = u1.json_document_hash();
    let malformed = || {
        UpdateEntry::from(AnnouncedUpdate::Malformed {
            json: u1.json.clone(),
            json_document_hash: hash,
            target_version_id: u1.target_version_id,
        })
    };
    for updates in [
        vec![u1.clone().into(), malformed()],
        vec![malformed(), u1.clone().into()],
    ] {
        let table = build_update_lookup_table(&updates);
        assert_eq!(table.len(), 1);
        assert!(is_well_formed(&table[&hash]), "{updates:?}");
    }

    let mut sidecar = SidecarData::from_parts(None, vec![malformed()], None, None);
    sidecar.push_update(u1.clone());
    assert_eq!(sidecar.updates.len(), 2, "the usable update is added");
    assert!(is_well_formed(&sidecar.update_lookup_table[&hash]));
    sidecar.push_update(u1.clone());
    assert_eq!(sidecar.updates.len(), 2, "and is not added twice");
}

/// The emit half of the round-trip (roadmap criterion #5, core half): a
/// `SidecarData` built in memory serializes to spec wire JSON and re-parses
/// equal. Updates match by [`Update::json_document_hash`] (they have no `PartialEq`).
/// Also pins that `targetVersionId` stays an unquoted JSON *number* (D-7a) —
/// so a future "clean up to typed serialize" refactor cannot silently quote
/// it — and that no non-wire field ever leaks.
#[test]
fn sidecar_serialize_roundtrip() {
    let (update, _) = two_fixture_updates();
    let sc = SidecarData::new(None, vec![update.clone()], None, None);

    let v = serde_json::to_value(&sc).expect("SidecarData serializes");
    let obj = v
        .as_object()
        .expect("serialized SidecarData is a JSON object");

    // Exactly the `updates` wire field is present; no genesis / CAS / SMT
    // (all None), and NEITHER internal field ever emits.
    assert_eq!(v["updates"].as_array().expect("updates array").len(), 1);
    assert!(!obj.contains_key("genesisDocument"));
    assert!(!obj.contains_key("casUpdates"));
    assert!(!obj.contains_key("smtProofs"));
    assert!(!obj.contains_key("update_lookup_table"));
    assert!(!obj.contains_key("initial_document"));

    // Each emitted update equals the Update's stored wire JSON verbatim.
    assert_eq!(v["updates"][0], update.json);

    // targetVersionId number pin (D-7a).
    let u0 = v["updates"][0]
        .as_object()
        .expect("emitted update is an object");
    let tvid = u0
        .get("targetVersionId")
        .expect("fixture update carries targetVersionId");
    assert!(tvid.is_number(), "targetVersionId must stay a JSON number");
    assert!(
        !tvid.is_string(),
        "targetVersionId must NOT be quoted as a string"
    );

    // serialize -> deserialize identity: the update survives by hash and the
    // lookup table is rebuilt on the parse boundary.
    let back = SidecarData::from_json_value(v).expect("emitted wire re-parses");
    assert_eq!(back.updates.len(), 1);
    assert_eq!(
        back.updates[0].json_document_hash(),
        Some(update.json_document_hash())
    );
    assert!(
        back.update_lookup_table
            .contains_key(&update.json_document_hash())
    );
}

/// `push_update` preserves an existing `genesisDocument` while appending an
/// update (the merge invariant), and the merged `SidecarData` emits the
/// genesis + both updates and re-parses equal. Genesis is a plain `Value`
/// (compared by `==`); updates compare by [`Update::json_document_hash`].
#[test]
fn push_update_preserves_genesis() {
    let (u1, u2) = two_fixture_updates();
    let genesis_value = json!({
        "id": "did:btcr2:_",
        "@context": ["https://www.w3.org/ns/did/v1.1"],
    });

    let mut sc = SidecarData::new(Some(genesis_value.clone()), vec![u1.clone()], None, None);
    sc.push_update(u2.clone());

    // Append kept genesis and produced [u1, u2].
    assert_eq!(sc.updates.len(), 2);
    assert_eq!(sc.genesis_document, Some(genesis_value.clone()));
    assert_eq!(
        sc.updates[0].json_document_hash(),
        Some(u1.json_document_hash())
    );
    assert_eq!(
        sc.updates[1].json_document_hash(),
        Some(u2.json_document_hash())
    );

    // Dedup-on-hash: re-pushing an already-present update is a no-op.
    sc.push_update(u1.clone());
    assert_eq!(
        sc.updates.len(),
        2,
        "push_update must dedup on Update::json_document_hash"
    );

    // Emit carries the genesis and both updates.
    let v = serde_json::to_value(&sc).expect("merged SidecarData serializes");
    assert_eq!(
        v.get("genesisDocument"),
        Some(&genesis_value),
        "genesisDocument must survive the merge and emit unchanged"
    );
    assert_eq!(v["updates"].as_array().expect("updates array").len(), 2);

    // serialize -> deserialize identity through the merged form.
    let back = SidecarData::from_json_value(v).expect("merged wire re-parses");
    assert_eq!(back.updates.len(), 2);
    assert_eq!(back.genesis_document, Some(genesis_value));
    assert!(
        back.update_lookup_table
            .contains_key(&u1.json_document_hash())
    );
    assert!(
        back.update_lookup_table
            .contains_key(&u2.json_document_hash())
    );
}
