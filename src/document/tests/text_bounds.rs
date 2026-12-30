//! Errors that quote text of their input quote a bounded part of it.

use super::*;

/// Every error that quotes text of a DID document, an update, an
/// announcement or a sidecar quotes a bounded part of it, however long
/// that text is, and still gives the reason, or the end of the path or
/// pointer it names.
#[test]
fn echoed_document_and_update_text_is_bounded() {
    use crate::resolver::tests::{judged_cas_content_error, judged_content_error};

    let long = "a".repeat(5000);
    let long_tail = format!("{long}TAIL");
    let repeat = format!(r#"{{"{long_tail}": 1, "{long_tail}": 2}}"#);

    let (did, vm_id, _initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let signed = document
        .construct_signed_update(benign_patch(), version, &vm_id, source_secret_key())
        .expect("a valid signed update is produced");

    let failing: Patch =
        serde_json::from_value(json!([{"op": "remove", "path": format!("/{long_tail}")}]))
            .expect("a valid patch");
    let patch_path = || {
        let (mut target, update) = signed_update_with_wrong_target_hash(&failing);
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("the path does not exist")
    };
    let signing_method = |member: &str| {
        let mut source = document_json(&did, &vm_id);
        source["verificationMethod"][0][member] = json!(long);
        let mut target = InitialDocument::from_json_value(source).expect("the document parses");
        apply_by_hand_with(
            &mut target,
            &vm_id,
            &benign_patch(),
            2,
            &source_secret_key(),
        )
        .expect_err("the signing method is refused")
    };
    // `json` with two different methods under the long id, a relative path.
    let shared_id = |json: &Value| {
        let mut json = json.clone();
        let method = |key: &str| {
            json!({
                "id": long, "type": "Multikey", "controller": json["id"], "publicKeyMultibase": key
            })
        };
        json["verificationMethod"] =
            json!([json["verificationMethod"][0], method("zA"), method("zB")]);
        json
    };
    // `json` with a reference that finds nothing beside an embedded method.
    let dangling_beside_embedded = |json: &Value| {
        let mut json = json.clone();
        let mut method = json["verificationMethod"][0].clone();
        method["id"] = json!(long);
        json["capabilityInvocation"] = json!([json["authentication"][0], long, method]);
        json
    };
    let invoked = || {
        InitialDocument::from_json_value(dangling_beside_embedded(&document_json(&did, &vm_id)))
            .expect("the document parses")
            .fields
            .invoking_public_key(&long)
            .expect_err("the id is ambiguous")
    };
    let constructed = |change: &dyn Fn(&Value) -> Value| {
        let source = document_json(&did, &vm_id);
        let patch = serde_json::from_value(json!([
            { "op": "replace", "path": "", "value": change(&source) }
        ]))
        .expect("a valid patch");
        Document::from_json_value(source)
            .expect("the document parses")
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("the updated document is refused")
    };
    let created = |change: &dyn Fn(&Value) -> Value| {
        let genesis = change(&genesis_with_placeholder_in_an_endpoint());
        let intermediate = IntermediateDocument::from_json_value(genesis, Network::Regtest)
            .expect("the genesis document parses");
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect_err("the genesis document is refused")
    };
    let document_with = |member: &str, value: Value| {
        let mut source = document_json(&did, &vm_id);
        source[member] = value;
        InitialDocument::from_json_value(source).expect_err("the document is refused")
    };
    let update_with = |member: &str, value: Value| {
        let mut json = signed.as_ref().clone();
        json[member] = value;
        let err = Update::from_json_value(json).expect_err("the update is refused");
        assert!(
            matches!(
                crate::update::update_cause(&err),
                crate::update::Error::Json(_)
            ),
            "{member}: {err:?}"
        );
        err
    };
    let sidecar_text =
        |text: String| SidecarData::from_json_str(&text).expect_err("the sidecar is refused");

    let rows: Vec<(&str, Btcr2Error, ErrorCode, &str)> = vec![
        (
            "the path of a failing patch operation",
            patch_path(),
            ErrorCode::InvalidDidUpdate,
            "aTAIL'",
        ),
        (
            "the type of the invoking method",
            signing_method("type"),
            ErrorCode::InvalidDidUpdate,
            ", not Multikey",
        ),
        (
            "the controller of the invoking method",
            signing_method("controller"),
            ErrorCode::InvalidDidUpdate,
            ", not the DID",
        ),
        (
            "an ambiguous id a proof invokes",
            invoked(),
            ErrorCode::InvalidDidUpdate,
            "does not give one verification method for it",
        ),
        (
            "an id an update would give two methods",
            constructed(&shared_id),
            ErrorCode::InvalidDidUpdate,
            "would have more than one verification method with the id",
        ),
        (
            "an id an update would make ambiguous to invoke",
            constructed(&dangling_beside_embedded),
            ErrorCode::InvalidDidUpdate,
            "would be ambiguous to invoke in the updated DID document",
        ),
        (
            "an id a genesis document gives two methods",
            created(&shared_id),
            ErrorCode::InvalidDidDocument,
            "the genesis document has more than one verification method with the id",
        ),
        (
            "an id ambiguous to invoke in a genesis document",
            created(&dangling_beside_embedded),
            ErrorCode::InvalidDidDocument,
            "is ambiguous to invoke in the genesis document",
        ),
        (
            "the controller of a document",
            document_with("controller", json!(long)),
            ErrorCode::InvalidDidDocument,
            "does not conform to DID syntax",
        ),
        (
            "a repeated entry of a document",
            document_with("authentication", json!([long, long])),
            ErrorCode::InvalidDidDocument,
            "` more than once",
        ),
        (
            "a repeated service id of a document",
            document_with(
                "service",
                json!([
                    { "id": long, "type": "LinkedDomains" },
                    { "id": long, "type": "LinkedDomains" },
                ]),
            ),
            ErrorCode::InvalidDidDocument,
            "more than one service has the id",
        ),
        (
            "the method name of a document's id",
            document_with("id", json!(format!("did:{long}:x"))),
            ErrorCode::InvalidDidDocument,
            "is not supported",
        ),
        (
            "an unknown patch operation",
            update_with("patch", json!([{"op": long, "path": "/a"}])),
            ErrorCode::InvalidDidUpdate,
            "unknown variant",
        ),
        (
            "a proof that is a string",
            update_with("proof", json!(long)),
            ErrorCode::InvalidDidUpdate,
            "invalid type",
        ),
        (
            "a null sidecar member",
            sidecar_text(json!({ (long.as_str()): null }).to_string()),
            ErrorCode::InvalidOptions,
            "is null",
        ),
        (
            "a null sidecar member, as a value",
            SidecarData::from_json_value(json!({ (long.as_str()): null }))
                .expect_err("the sidecar is refused"),
            ErrorCode::InvalidOptions,
            "is null",
        ),
        (
            "a repeated name in sidecar text",
            sidecar_text(format!(r#"{{"updates": [{repeat}]}}"#)),
            ErrorCode::InvalidOptions,
            "aTAIL`",
        ),
        (
            "a repeated name in the sidecar's genesis document",
            sidecar_text(format!(r#"{{"genesisDocument": {repeat}}}"#)),
            ErrorCode::InvalidOptions,
            "aTAIL`",
        ),
        (
            "a repeated name in a fetched update",
            judged_content_error(repeat.as_bytes()).1,
            ErrorCode::InvalidDidUpdate,
            "aTAIL`",
        ),
        (
            "a repeated name in a fetched announcement",
            judged_cas_content_error(repeat.as_bytes()).1,
            ErrorCode::InvalidDidUpdate,
            "aTAIL`",
        ),
        (
            "a repeated name in document text",
            document_value(&repeat).expect_err("the name is repeated"),
            ErrorCode::InvalidDidDocument,
            "aTAIL`",
        ),
        (
            "a name repeated by the placeholder substitution",
            replace_text(
                &format!(r#"{{"{long_tail}_": 1, "{long_tail}x": 2}}"#),
                "_",
                "x",
            )
            .expect_err("the names collide"),
            ErrorCode::InvalidDidDocument,
            "aTAILx`",
        ),
        // Without serde_json's `arbitrary_precision` this is not JSON to
        // serde_json; with it, the refusal quotes the number.
        (
            "a number with no finite double",
            Update::from_json_string(&signed.as_ref().to_string().replacen(
                '{',
                &format!(r#"{{"x": 1{},"#, "0".repeat(5000)),
                1,
            ))
            .expect_err("the number is refused"),
            ErrorCode::InvalidDidUpdate,
            "number",
        ),
    ];
    for (name, err, code, kept) in rows {
        assert_eq!(err.code(), code, "{name}: {err:?}");
        let problem = err.problem_details();
        let detail = problem["detail"].as_str().expect("the detail is a string");
        assert!(detail.contains(kept), "{name}: {kept:?} is lost: {detail}");
        assert!(
            detail.chars().count() < 1200,
            "{name}: the detail is {} characters",
            detail.chars().count()
        );
    }
}
