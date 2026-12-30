//! Parsing a document: its context, controller, services and `id`, and the
//! properties it "can optionally include"
//! (did-btcr2/src/data-structures.md:64-71), such as `capabilityInvocation` and
//! `service`.

use super::*;

#[test]
fn test_document_parse() {
    // Re-homed onto the regtest k1 qgpakaw4 resolved DID document
    // (resolve/output.json.didDocument). Its shape — 3 SingletonBeacon
    // services + 1 Multikey verificationMethod — is the regtest-vector
    // re-derivation of the asserted counts (was the now-deleted mutinynet
    // fixture, same 3/1 shape).
    let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    let did_document = resolve_output["didDocument"].to_string();
    let doc = Document::from_json_string(&did_document).unwrap();

    assert_eq!(doc.fields.service.len(), 3);
    assert_eq!(doc.fields.verification_method.len(), 1);
}

/// A document carrying a non-beacon `service`
/// (`LinkedDomains`) alongside its beacons parses successfully — the
/// non-beacon service is retain-and-ignored (excluded from the typed beacon
/// vec / `beacons()`, but retained in `json_data`) rather than failing the
/// whole document.
#[test]
fn non_beacon_service_is_retained_not_fatal() {
    let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    let mut did_document = resolve_output["didDocument"].clone();

    let did_id = did_document["id"].as_str().unwrap().to_string();
    did_document["service"].as_array_mut().unwrap().push(json!({
        "id": format!("{did_id}#linked-domain"),
        "type": "LinkedDomains",
        "serviceEndpoint": "https://example.com"
    }));

    let doc = Document::from_json_value(did_document.clone()).expect("parse must succeed");

    // The LinkedDomains service is excluded from beacon logic ...
    assert_eq!(doc.beacons().count(), 3);
    assert_eq!(doc.fields.service.len(), 3);
    // ... but survives in the retained raw envelope (json_data).
    assert_eq!(doc.as_ref()["service"].as_array().unwrap().len(), 4);
}

/// Boundary of the leniency policy: a service object with NO `type` field is
/// malformed and still fails the whole document (the `?` on
/// `string_from_object(service, "type")` propagates the missing-key error) —
/// retain-and-ignore covers unknown-but-present types, not absent required
/// fields.
#[test]
fn service_missing_type_still_errors() {
    let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    let mut did_document = resolve_output["didDocument"].clone();

    let service = &mut did_document["service"].as_array_mut().unwrap()[0];
    service.as_object_mut().unwrap().remove("type");

    assert!(Document::from_json_value(did_document).is_err());
}

/// A service, a verification method or a whole document that is not a JSON
/// object is INVALID_DID_DOCUMENT, and the reason says so: a number has no key
/// that could be missing.
#[test]
fn a_member_of_a_value_that_is_not_an_object_is_refused_as_such() {
    let (_did, _vm_id, _initial, document) = source_documents();
    let with = |member: &str, value: Value| {
        let mut json = document.as_ref().clone();
        json[member] = value;
        json
    };
    for (json, key) in [
        (with("service", json!([1])), "type"),
        (with("service", json!([null])), "type"),
        (with("verificationMethod", json!(["x"])), "id"),
        (json!([]), "id"),
    ] {
        let err = Document::from_json_value(json).expect_err(key);
        assert!(
            matches!(document_cause(&err), json_tools::JsonError::NotAnObject(k) if k == key),
            "{key}: {err:?}"
        );
        assert_eq!(
            err.rendered_detail(),
            format!(
                "a member of the DID document is missing or malformed: \
                 the value that should hold `{key}` is not a JSON object"
            )
        );
    }
}

/// The regtest k1 qgpakaw4 resolved document (three SingletonBeacon
/// services) with one more service whose `type` is `ty`.
fn document_with_service_type(ty: Value) -> Value {
    let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    let mut did_document = resolve_output["didDocument"].clone();
    let did_id = did_document["id"].as_str().unwrap().to_string();
    did_document["service"].as_array_mut().unwrap().push(json!({
        "id": format!("{did_id}#site"),
        "type": ty,
        "serviceEndpoint": "https://example.com"
    }));
    did_document
}

/// CID 1.0 §2.1.4, which DID Core 1.1 uses for services: a service
/// `type` is a string or a set of strings. A set of strings that names no
/// beacon type (the empty set included) is a non-beacon service: kept in
/// the document, so in its hash, and left out of the beacons.
#[test]
fn a_service_typed_as_a_set_naming_no_beacon_type_is_kept() {
    for ty in [json!(["LinkedDomains", "Website"]), json!([])] {
        let input = document_with_service_type(ty.clone());
        let doc = Document::from_json_value(input.clone())
            .unwrap_or_else(|e| panic!("{ty}: a set-typed service parses: {e:?}"));
        assert_eq!(doc.beacons().count(), 3, "{ty}");
        let services = doc.as_ref()["service"].as_array().unwrap();
        assert_eq!(services.len(), 4, "{ty}");
        assert_eq!(services[3]["type"], ty);
        assert_eq!(
            doc.hash().unwrap(),
            RawDocument(input).hash().unwrap(),
            "{ty}: the hash covers the kept service"
        );
    }
}

/// CID 1.0 §2.1.4 allows a service `type` to be a set of strings;
/// beacons.md Table 1 lists beacon types only as strings. did:btcr2
/// implementers decided on 2026-11-02 that a service `type` set naming a
/// beacon type is refused; the specification text is pending. Such a
/// document is INVALID_DID_DOCUMENT, naming the beacon type, wherever the
/// beacon type sits in the set.
#[test]
fn a_service_typed_as_a_set_naming_a_beacon_type_is_rejected() {
    for (ty, named) in [
        (json!(["SingletonBeacon"]), "SingletonBeacon"),
        (
            json!(["SingletonBeacon", "LinkedDomains"]),
            "SingletonBeacon",
        ),
        (json!(["LinkedDomains", "CASBeacon"]), "CASBeacon"),
        (json!(["SMTBeacon"]), "SMTBeacon"),
    ] {
        let err = Document::from_json_value(document_with_service_type(ty.clone()))
            .expect_err("a set naming a beacon type is refused");
        assert!(
            matches!(document_cause(&err), json_tools::JsonError::BeaconTypeInSet(n) if n == named),
            "{ty}: {err:?}"
        );
    }
}

/// A service `type` that is neither a string nor a set of strings is
/// INVALID_DID_DOCUMENT naming `type`; a missing `type` keeps its
/// missing-key error.
#[test]
fn a_service_type_of_another_json_type_is_rejected() {
    for ty in [
        json!(42),
        json!({}),
        json!(true),
        json!(["LinkedDomains", 1]),
        json!(["SingletonBeacon", null]),
    ] {
        let err = Document::from_json_value(document_with_service_type(ty.clone()))
            .expect_err("a service type of another JSON type is refused");
        assert!(
            matches!(
                document_cause(&err),
                json_tools::JsonError::UnexpectedJsonType(f, json_tools::ExpectedType::StringOrArray)
                    if f == "type"
            ),
            "{ty}: {err:?}"
        );
    }

    let mut missing = document_with_service_type(json!("LinkedDomains"));
    missing["service"][3]
        .as_object_mut()
        .unwrap()
        .remove("type");
    let err = Document::from_json_value(missing).expect_err("a service without type");
    assert!(
        matches!(document_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "type"),
        "{err:?}"
    );
}

/// An update whose patch adds a set-typed non-beacon service constructs
/// and applies: the patched document conforms, keeps the service, and
/// its beacons are unchanged.
#[test]
fn an_update_adding_a_set_typed_service_applies() {
    let (did, vm_id, initial, document) = source_documents();
    let service = json!({
        "id": format!("{}#site", did.encode()),
        "type": ["LinkedDomains", "Website"],
        "serviceEndpoint": "https://example.com"
    });
    let patch: Patch = serde_json::from_value(json!([
        { "op": "add", "path": "/service/-", "value": service }
    ]))
    .expect("a valid patch");
    let update = document
        .construct_signed_update(
            patch,
            NonZeroU64::new(2).expect("2 is non-zero"),
            &vm_id,
            source_secret_key(),
        )
        .expect("the set-typed service patch constructs");
    let mut target = initial.clone();
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the set-typed service patch applies on the resolve path");
    let services = target.as_ref()["service"].as_array().unwrap();
    assert_eq!(services.last(), Some(&service));
    let beacons = |doc: Document| doc.beacons().cloned().collect::<Vec<_>>();
    assert_eq!(
        beacons(Document::from(target)),
        beacons(Document::from(initial))
    );
}

/// An update whose patch adds a service typed `["SMTBeacon"]` leaves a
/// document that is refused, so the update is INVALID_DID_UPDATE, on
/// construction and on apply, with the document's failure as its source.
#[test]
fn an_update_adding_a_set_typed_beacon_service_is_invalid_did_update() {
    let (did, vm_id, initial, document) = source_documents();
    let patch: Patch = serde_json::from_value(json!([{
        "op": "add",
        "path": "/service/-",
        "value": {
            "id": format!("{}#smt", did.encode()),
            "type": ["SMTBeacon"],
            "serviceEndpoint": initial.as_ref()["service"][0]["serviceEndpoint"]
        }
    }]))
    .expect("a valid patch");
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let constructed = document
        .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
        .expect_err("construction refuses the patch");
    let mut target_value = initial.as_ref().clone();
    json_patch::patch(&mut target_value, &patch).expect("the patch applies");
    let update = hand_signed_update(
        &initial,
        &vm_id,
        &patch,
        RawDocument(target_value).hash().unwrap(),
        version,
    );
    let mut target = initial.clone();
    let applied = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("apply refuses the patch");
    for (path, err) in [("construct", constructed), ("apply", applied)] {
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{path}: {err:?}");
        let source = cause_of::<Btcr2Error>(&err).expect("the document's failure");
        assert_eq!(source.code(), ErrorCode::InvalidDidDocument, "{path}");
        assert!(
            matches!(json_cause(&err), json_tools::JsonError::BeaconTypeInSet(n) if n == "SMTBeacon"),
            "{path}: {err:?}"
        );
    }
    assert_eq!(
        target.hash().unwrap(),
        initial.hash().unwrap(),
        "a rejected update leaves the document unchanged"
    );
}

/// `controller` per DID Core 1.1 §5.1.2 on a resolved (`T = Did`)
/// document: a single string, an array, and a foreign-method DID all
/// parse; a string that is not a DID and a non-string entry are typed
/// errors. On the resolve path this is what decides whether an update
/// that sets `controller` applies or is rejected as non-conformant.
#[test]
fn controller_accepts_a_string_or_a_set_of_any_method_dids() {
    let (did, _vm_id, _initial, document) = source_documents();
    let with_controller = |controller: Value| {
        let mut json = document.as_ref().clone();
        json["controller"] = controller;
        Document::from_json_value(json)
    };

    with_controller(json!(did.encode())).expect("a string-form did:btcr2 controller parses");
    with_controller(json!([did.encode()])).expect("an array-form controller parses");
    with_controller(json!([
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    ]))
    .expect("a foreign-method controller parses");
    with_controller(json!("did:web:example.com:alice"))
        .expect("a string-form foreign-method controller parses");

    let err = with_controller(json!("alice")).expect_err("not a DID");
    assert!(
        err.code() == ErrorCode::InvalidDidDocument
            && matches!(json_cause(&err), json_tools::JsonError::InvalidControllerDid(s) if s == "alice"),
        "got {err:?}"
    );
    let err = with_controller(json!([did.encode(), 7])).expect_err("not a string");
    assert!(
        err.code() == ErrorCode::InvalidDidDocument
            && matches!(json_cause(&err), json_tools::JsonError::UnexpectedJsonType(f, _) if f == "controller"),
        "got {err:?}"
    );
}

/// An update that sets a string-form or foreign-method `controller`
/// applies on the resolve path (`apply_update` re-parses the patched
/// document with the same rule), rather than failing as a non-conformant
/// document.
#[test]
fn apply_update_accepts_a_controller_patch() {
    let (_did, vm_id, initial, document) = source_documents();
    for controller in [
        json!("did:web:example.com:alice"),
        json!(["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]),
    ] {
        let patch: Patch = serde_json::from_value(json!([
            { "op": "add", "path": "/controller", "value": controller }
        ]))
        .expect("a valid patch");
        let update = document
            .construct_signed_update(
                patch,
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                source_secret_key(),
            )
            .expect("the controller patch constructs");
        let mut target = initial.clone();
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("the controller patch applies on the resolve path");
        assert_eq!(target.as_ref()["controller"], controller);
    }
}

/// `@context` stays an array: data-structures.md requires the array form
/// for a did:btcr2 document, and the method spec wins over DID Core's
/// allowance of a bare string.
#[test]
fn context_as_a_bare_string_is_still_rejected() {
    let (_did, _vm_id, _initial, document) = source_documents();
    let mut json = document.as_ref().clone();
    json["@context"] = json!("https://www.w3.org/ns/did/v1.1");
    let err = Document::from_json_value(json).expect_err("a string @context is rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidDocument
            && matches!(json_cause(&err), json_tools::JsonError::UnexpectedJsonType(f, _) if f == "@context"),
        "got {err:?}"
    );
}

/// `@context` is required: a document without it, or with it set to
/// null, fails the parse with the typed missing-key error.
#[test]
fn missing_or_null_context_is_rejected() {
    let (_did, _vm_id, _initial, document) = source_documents();

    let mut absent = document.as_ref().clone();
    absent
        .as_object_mut()
        .expect("a DID document is a JSON object")
        .remove("@context")
        .expect("the source document carries @context");
    let err = Document::from_json_value(absent).expect_err("a missing @context is rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidDocument
            && matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
        "got {err:?}"
    );

    let mut null = document.as_ref().clone();
    null["@context"] = Value::Null;
    let err = Document::from_json_value(null).expect_err("a null @context is rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidDocument
            && matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
        "got {err:?}"
    );
}

/// The source document with its `@context` set to `context`, parsed.
fn parse_with_context(context: Value) -> Result<Document, Btcr2Error> {
    let (_did, _vm_id, _initial, document) = source_documents();
    let mut json = document.as_ref().clone();
    json["@context"] = context;
    Document::from_json_value(json)
}

/// DID Core 1.1 §JSON-LD and did-btcr2/src/data-structures.md:59-61: the
/// DID Core context first and the btcr2 context after it parse, with any
/// other string or an embedded context map among the later entries. The
/// `@context` is kept as given, so the hash covers it.
#[test]
fn a_context_with_the_two_urls_and_an_embedded_map_is_accepted() {
    for context in [
        json!([DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT]),
        json!([
            DID_CORE_V1_1_CONTEXT,
            BTCR2_V1_CONTEXT,
            { "website": "https://schema.org/url" }
        ]),
        json!([
            DID_CORE_V1_1_CONTEXT,
            "https://example.com/ctx",
            BTCR2_V1_CONTEXT
        ]),
        json!([
            DID_CORE_V1_1_CONTEXT,
            { "website": "https://schema.org/url" },
            BTCR2_V1_CONTEXT
        ]),
    ] {
        let doc = parse_with_context(context.clone())
            .unwrap_or_else(|e| panic!("{context}: the @context is accepted: {e:?}"));
        assert_eq!(doc.as_ref()["@context"], context);
        assert_eq!(
            doc.hash().unwrap(),
            RawDocument(doc.as_ref().clone()).hash().unwrap()
        );
    }
}

/// DID Core 1.1 §JSON-LD: the first `@context` entry is the string
/// `https://www.w3.org/ns/did/v1.1`. A document whose first entry is
/// anything else, or whose `@context` is empty, is INVALID_DID_DOCUMENT.
#[test]
fn a_context_whose_first_entry_is_not_did_core_is_rejected() {
    for context in [
        json!([BTCR2_V1_CONTEXT, DID_CORE_V1_1_CONTEXT]),
        json!([]),
        json!(["https://www.w3.org/ns/did/v1", BTCR2_V1_CONTEXT]),
        json!([{ "@vocab": DID_CORE_V1_1_CONTEXT }, BTCR2_V1_CONTEXT]),
    ] {
        let err = parse_with_context(context.clone()).expect_err("the @context is refused");
        assert!(
            matches!(
                document_cause(&err),
                json_tools::JsonError::ContextFirstEntry
            ),
            "{context}: {err:?}"
        );
    }
}

/// did-btcr2/src/data-structures.md:59-61: `@context` contains
/// `https://btcr2.dev/context/v1`. A document without it as a string
/// entry after the DID Core context is INVALID_DID_DOCUMENT.
#[test]
fn a_context_without_the_btcr2_url_is_rejected() {
    for context in [
        json!([DID_CORE_V1_1_CONTEXT]),
        json!([DID_CORE_V1_1_CONTEXT, "https://example.com/ctx"]),
        json!([DID_CORE_V1_1_CONTEXT, { "btcr2": BTCR2_V1_CONTEXT }]),
    ] {
        let err = parse_with_context(context.clone()).expect_err("the @context is refused");
        assert!(
            matches!(
                document_cause(&err),
                json_tools::JsonError::ContextMissingBtcr2
            ),
            "{context}: {err:?}"
        );
    }
}

/// DID Core 1.1 §JSON-LD: an `@context` entry after the first is a
/// string or an ordered map. Any other JSON type is INVALID_DID_DOCUMENT
/// naming the entry's index.
#[test]
fn a_context_entry_that_is_neither_a_string_nor_an_object_is_rejected() {
    for (context, index) in [
        (json!([DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT, 1]), 2),
        (json!([DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT, null]), 2),
        (json!([DID_CORE_V1_1_CONTEXT, [BTCR2_V1_CONTEXT]]), 1),
    ] {
        let err = parse_with_context(context.clone()).expect_err("the @context is refused");
        assert!(
            matches!(
                document_cause(&err),
                json_tools::JsonError::ContextEntryType(i) if *i == index
            ),
            "{context}: {err:?}"
        );
    }
}

/// An update whose patch removes `https://btcr2.dev/context/v1` leaves a
/// document that breaks did-btcr2/src/data-structures.md:59-61, which the
/// patched document must meet (data-structures.md:155-158), so it is
/// INVALID_DID_UPDATE on construction and on apply, with the document's
/// failure as its source.
#[test]
fn an_update_removing_the_btcr2_context_is_invalid_did_update() {
    let (_did, vm_id, initial, document) = source_documents();
    assert_eq!(initial.as_ref()["@context"][1], BTCR2_V1_CONTEXT);
    let patch: Patch = serde_json::from_value(json!([{ "op": "remove", "path": "/@context/1" }]))
        .expect("a valid patch");
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let constructed = document
        .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
        .expect_err("construction refuses the patch");
    let mut target_value = initial.as_ref().clone();
    json_patch::patch(&mut target_value, &patch).expect("the patch applies");
    let update = hand_signed_update(
        &initial,
        &vm_id,
        &patch,
        RawDocument(target_value).hash().unwrap(),
        version,
    );
    let mut target = initial.clone();
    let applied = target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("apply refuses the patch");
    for (path, err) in [("construct", constructed), ("apply", applied)] {
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{path}: {err:?}");
        let source = cause_of::<Btcr2Error>(&err).expect("the document's failure");
        assert_eq!(source.code(), ErrorCode::InvalidDidDocument, "{path}");
        assert!(
            matches!(json_cause(&err), json_tools::JsonError::ContextMissingBtcr2),
            "{path}: {err:?}"
        );
    }
    assert_eq!(
        target.hash().unwrap(),
        initial.hash().unwrap(),
        "a rejected update leaves the document unchanged"
    );
}

/// data-structures.md, DID document: `id` is a required property, so a
/// document without it fails the parse with the typed missing-key error.
#[test]
fn missing_top_level_id_is_rejected() {
    let (_did, _vm_id, _initial, document) = source_documents();

    let mut absent = document.as_ref().clone();
    absent
        .as_object_mut()
        .expect("a DID document is a JSON object")
        .remove("id")
        .expect("the source document carries id");
    let err = Document::from_json_value(absent).expect_err("a document without id is rejected");
    assert!(
        err.code() == ErrorCode::InvalidDidDocument
            && matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "id"),
        "got {err:?}"
    );
}

/// A document failure has one code per cause, whichever parser raised it,
/// and keeps its reason as the source. The input is a document, so a DID
/// inside it that does not parse is `INVALID_DID_DOCUMENT` (as resolution
/// of the same document answers), never `INVALID_DID` or
/// `METHOD_NOT_SUPPORTED`; those stay for the DID an operation is given.
#[test]
fn document_failures_have_one_code_per_cause() {
    let (_did, vm_id, initial, document) = source_documents();
    let with_id = |id: &str| {
        let mut json = document.as_ref().clone();
        json["id"] = json!(id);
        json
    };

    // An id that is not a did:btcr2 identifier, at each parser that reads
    // the id as a DID. The source is the classified identifier failure:
    // a malformed DID is an INVALID_DID whose own source is the parser's
    // failure; another method is a METHOD_NOT_SUPPORTED that carries the
    // method name and nothing further.
    type Parser = fn(Value) -> Result<(), Btcr2Error>;
    let parsers: [(&str, Parser); 2] = [
        ("Document", |json| Document::from_json_value(json).map(drop)),
        ("InitialDocument", |json| {
            InitialDocument::from_json_value(json).map(drop)
        }),
    ];
    for (parser, parse) in parsers {
        let err = parse(with_id("did:btcr2:notbech32")).expect_err(parser);
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDidDocument,
            "{parser}: {err:?}"
        );
        assert_eq!(
            err.detail(),
            "a DID-valued member of the document is not a valid DID",
            "{parser}"
        );
        let member = std::error::Error::source(&err)
            .and_then(|s| s.downcast_ref::<Btcr2Error>())
            .unwrap_or_else(|| panic!("{parser}: the classified id failure: {err:?}"));
        assert_eq!(member.code(), ErrorCode::InvalidDid, "{parser}: {err:?}");
        assert!(
            std::error::Error::source(member)
                .and_then(|s| s.downcast_ref::<crate::identifier::Error>())
                .is_some(),
            "{parser}: the identifier failure is the source of the INVALID_DID: {err:?}"
        );

        let err = parse(with_id("did:example:abc")).expect_err(parser);
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDidDocument,
            "{parser}: {err:?}"
        );
        let member = std::error::Error::source(&err)
            .and_then(|s| s.downcast_ref::<Btcr2Error>())
            .unwrap_or_else(|| panic!("{parser}: the classified id failure: {err:?}"));
        assert_eq!(
            (member.code(), member.detail()),
            (
                ErrorCode::MethodNotSupported,
                "DID method `example` is not supported"
            ),
            "{parser}: {err:?}"
        );
        assert!(
            std::error::Error::source(member).is_none(),
            "{parser}: the sentence is the whole cause: {err:?}"
        );
        assert_eq!(
            err.problem_details()["detail"],
            "a DID-valued member of the document is not a valid DID: DID method `example` is not supported",
            "{parser}"
        );
    }

    // A missing member.
    let mut absent = document.as_ref().clone();
    absent
        .as_object_mut()
        .expect("a DID document is a JSON object")
        .remove("id");
    let err = Document::from_json_value(absent).expect_err("a document without id");
    assert!(std::error::Error::source(&err).is_some());
    assert!(
        matches!(document_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "id"),
        "{err:?}"
    );

    // Text that is not JSON.
    let err = Document::from_json_string("{").expect_err("not JSON");
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert!(cause_of::<serde_json::Error>(&err).is_some(), "{err:?}");

    // A committed genesis document that fails a member check on resolve:
    // the cause appears once in the wire detail, under no wrapper summary.
    let genesis = genesis_with(|g| {
        g.as_object_mut().expect("an object").remove("@context");
    });
    let did = x1_did_over(&genesis);
    let err = resolve_genesis(&did, genesis).expect_err("a genesis without @context");
    assert!(
        matches!(document_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
        "{err:?}"
    );
    let detail = err.rendered_detail();
    assert_eq!(
        detail.matches("`@context` does not exist").count(),
        1,
        "{detail}"
    );
    for summary in ["DID:BTCR2 error", "Error parsing JSON value"] {
        assert!(!detail.contains(summary), "{detail}");
    }

    // A patched document that fails the same check: the update is
    // refused as INVALID_DID_UPDATE, on construction and on apply, and
    // the document's failure is its source.
    let patch: Patch = serde_json::from_value(json!([{ "op": "remove", "path": "/@context" }]))
        .expect("a valid patch");
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    let constructed = document
        .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
        .expect_err("construction refuses the patch");
    let mut target_value = initial.as_ref().clone();
    json_patch::patch(&mut target_value, &patch).expect("the patch applies");
    let update = hand_signed_update(
        &initial,
        &vm_id,
        &patch,
        RawDocument(target_value).hash().unwrap(),
        version,
    );
    let applied = initial
        .clone()
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect_err("apply refuses the patch");
    for (path, err) in [("construct", constructed), ("apply", applied)] {
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{path}: {err:?}");
        assert!(err.detail().contains("non-conformant"), "{path}: {err:?}");
        let source = cause_of::<Btcr2Error>(&err).expect("the document's failure");
        assert_eq!(source.code(), ErrorCode::InvalidDidDocument, "{path}");
        assert!(
            matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
            "{path}: {err:?}"
        );
    }

    // The DID an operation is given keeps the identifier's code: a
    // custom network outside the custom range is INVALID_DID on create.
    let intermediate = IntermediateDocument::from_json_value(
        genesis_with_placeholder_in_an_endpoint(),
        Network::Regtest,
    )
    .expect("the genesis document is structurally valid");
    let err =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Custom(3)))
            .map(drop)
            .expect_err("network nibble 3 is not a custom network");
    assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");

    // The classifier's other arms: a spec error passes through as it is,
    // and a missing genesis key is this crate's invariant failing.
    let spec = Btcr2Error::from(Error::Spec(Btcr2Error::not_found("x")));
    assert_eq!((spec.code(), spec.detail()), (ErrorCode::NotFound, "x"));
    assert!(std::error::Error::source(&spec).is_none());
    let missing = Btcr2Error::from(Error::MissingGenesisKey);
    assert_eq!(missing.code(), ErrorCode::InternalError);
}

/// The JSON text of a document parses back to the same document.
#[test]
fn to_json_string_round_trips_through_from_json_string() {
    let (_did, _vm_id, _initial, document) = source_documents();

    let text = document.to_json_string();
    let reparsed = Document::from_json_string(&text).expect("the rendered text parses");
    assert_eq!(reparsed.as_ref(), document.as_ref());
}

#[test]
fn test_document_validation_missing_elements() {
    let path = "./fixtures/initialDidDoc-missing-verificationMethod-id.json";
    let text = std::fs::read_to_string(path).expect("the fixture reads");
    let err = InitialDocument::from_json_string(&text).expect_err("a method without id");
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert!(
        matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(key) if key == "id"),
        "{err:?}"
    );
}

/// A resolved document with an empty `capabilityInvocation` array, or with
/// none, parses with no entry; such a document can be resolved but never
/// updated (did-btcr2/src/operations/resolve.md:262).
#[test]
fn resolved_document_without_capability_invocation_parses() {
    let mut empty = valid_resolved_doc_json();
    empty["capabilityInvocation"] = serde_json::json!([]);
    let mut absent = valid_resolved_doc_json();
    absent
        .as_object_mut()
        .expect("an object")
        .remove("capabilityInvocation")
        .expect("the document declares capabilityInvocation");
    for (name, json) in [("empty", empty), ("absent", absent)] {
        let fields = DocumentFields::<Did>::try_from((&json, None))
            .unwrap_or_else(|e| panic!("{name} capabilityInvocation: {e:?}"));
        assert!(fields.capability_invocation.is_empty(), "{name}");
        assert_eq!(fields.service.len(), 3, "{name}");
    }
}

/// A resolved document with an empty `service` array, or with none,
/// parses with no beacon.
#[test]
fn resolved_document_without_a_beacon_service_parses() {
    let mut empty = valid_resolved_doc_json();
    empty["service"] = serde_json::json!([]);
    let mut absent = valid_resolved_doc_json();
    absent
        .as_object_mut()
        .expect("an object")
        .remove("service")
        .expect("the document declares service");
    for (name, json) in [("empty", empty), ("absent", absent)] {
        let fields = DocumentFields::<Did>::try_from((&json, None))
            .unwrap_or_else(|e| panic!("{name} service: {e:?}"));
        assert!(fields.service.is_empty(), "{name}");
        assert_eq!(fields.capability_invocation.len(), 1, "{name}");
    }
}

#[test]
fn valid_doc_passes() {
    // Happy path: a fully populated resolved-DID document parses
    // into `DocumentFields<Did>` successfully and both fields carry the
    // populated entries.
    let json = valid_resolved_doc_json();
    let fields = DocumentFields::<Did>::try_from((&json, None))
        .expect("fully populated resolved-DID document must parse");
    assert_eq!(fields.capability_invocation.len(), 1);
    assert_eq!(fields.service.len(), 3);
}

#[test]
fn intermediate_doc_allows_empty() {
    // Intermediate `DocumentFields<String>` (placeholder DID): an empty
    // capabilityInvocation / service parses to Ok(_), as it does for a
    // resolved document.
    //
    // Re-homed onto the x1 q26jeds9 vector's `other.json.genesisDocument`
    // (the external intermediate/placeholder-DID shape, id `did:btcr2:_`).
    // The old flat regtest/x1qgcs.../intermediateDidDoc.json was deleted.
    let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");
    let mut json = other["genesisDocument"].clone();
    json["capabilityInvocation"] = serde_json::json!([]);
    json["service"] = serde_json::json!([]);
    let result = DocumentFields::<String>::try_from((&json, Some(Network::Regtest)));
    assert!(
        result.is_ok(),
        "intermediate doc should be unconstrained, got: {:?}",
        result.err()
    );
}

// Drives the x1 q26jeds9 vector. The vector's `other.json.genesisDocument`
// is the external intermediate document; its hash IS the External
// `genesisBytes`, so `from_external_intermediate` re-derives the q26jeds9 DID.
// Because the genesis document is authored with the spec-form `did:btcr2:_`
// placeholder, `into_initial` substitutes it for the real DID, producing the
// bound genesis (version-1) document. The re-derived DID must equal the
// create output, and replacing the DID in the initial document by the
// placeholder and hashing the result must reproduce the External `genesisBytes` — the round-trip the
// External `did:btcr2` identity is built on. (The old flat
// regtest/x1qgcs.../{intermediateDidDoc.json,did.txt,initialDidDoc.json} were
// deleted upstream; this read is homed on the surviving q26jeds9 path.)
#[test]
fn test_from_external_intermediate() {
    let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");
    let create_output = read_vendor_copy("regtest/x1/q26jeds9/create/output.json");

    let intermediate_doc =
        IntermediateDocument::from_json_value(other["genesisDocument"].clone(), Network::Regtest)
            .unwrap();
    let (did, initial_doc) =
        InitialDocument::from_external_intermediate(intermediate_doc, None, Some(Network::Regtest))
            .unwrap();

    // The re-derived DID must equal create/output.json.did.
    assert_eq!(did.encode(), create_output["did"].as_str().unwrap());

    // The bound initial document must carry the real DID (placeholder
    // substituted), not the genesis placeholder.
    assert_eq!(initial_doc.fields.id, did);

    // Reversing the binding and hashing the result must reproduce the
    // External genesisBytes encoded in the DID — the identity round-trip.
    let text = serde_json::to_string(initial_doc.as_ref()).unwrap();
    let rebuilt = replace_text(&text, did.encode(), DID_PLACEHOLDER)
        .expect("the initial document reverses to its genesis document");
    assert_eq!(crate::jcs::hash(&rebuilt).unwrap(), did.hash_unchecked());
}
