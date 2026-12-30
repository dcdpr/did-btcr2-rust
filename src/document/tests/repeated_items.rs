//! Entries a document may not repeat: the entries of the members DID Core 1.1
//! defines as sets (`verificationMethod`, the verification relationships,
//! `service`, `alsoKnownAs` and `controller`), and service ids (CID 1.0
//! §2.1.4). Both directions: what is refused, and what looks like a repeat and
//! still parses.

use super::verification_methods::RELATIONSHIP_FIELDS;
use super::*;
use json_tools::JsonError;

/// The five verification relationships of DID Core 1.1 §5.3.
pub(super) fn relationships() -> impl Iterator<Item = &'static str> {
    RELATIONSHIP_FIELDS.into_iter().chain(["keyAgreement"])
}

/// One member of a document that repeats an entry, and the error it raises.
struct Repeat {
    label: String,
    member: &'static str,
    entries: Value,
    want: JsonError,
}

/// A row for a set whose repeated entry is shown as `item`.
fn repeated_item(property: &'static str, entries: Value, item: &str) -> Repeat {
    Repeat {
        label: format!("{property}: {entries}"),
        member: property,
        entries,
        want: JsonError::RepeatedItem {
            property,
            item: item.into(),
        },
    }
}

/// A row for `service` whose repeated id is shown as `id`.
fn repeated_service_id(entries: Value, id: &str) -> Repeat {
    Repeat {
        label: format!("service: {entries}"),
        member: "service",
        entries,
        want: JsonError::RepeatedServiceId { id: id.into() },
    }
}

/// An embedded verification method of `base`'s DID, named `id`.
fn method(base: &Value, id: &str, key: &str) -> Value {
    json!({
        "id": id, "type": "Multikey", "controller": base["id"], "publicKeyMultibase": key
    })
}

/// A Singleton beacon service named `id`, on the address of `base`'s first.
fn beacon(base: &Value, id: &str) -> Value {
    json!({
        "id": id,
        "type": "SingletonBeacon",
        "serviceEndpoint": base["service"][0]["serviceEndpoint"],
    })
}

/// A non-beacon service named `id`, with a string `type`.
fn linked_domains(id: &str) -> Value {
    json!({ "id": id, "type": "LinkedDomains", "serviceEndpoint": "https://a.example/" })
}

/// A non-beacon service on `host` with no `id`.
fn service_without_id(host: &str) -> Value {
    json!({ "type": "LinkedDomains", "serviceEndpoint": format!("https://{host}/") })
}

/// Entries of `verificationMethod` and the relationships written twice.
fn repeated_entries(base: &Value) -> Vec<Repeat> {
    let embedded = method(base, "#e", "zKey");
    let reordered: Value = serde_json::from_str(&format!(
        r##"{{"publicKeyMultibase":"zKey","controller":{},"type":"Multikey","id":"#e"}}"##,
        base["id"]
    ))
    .expect("the reordered method is JSON");

    let mut rows = vec![repeated_item(
        "verificationMethod",
        json!([base["verificationMethod"][0], embedded, reordered]),
        "#e",
    )];
    for property in relationships() {
        rows.push(repeated_item(
            property,
            json!(["#key-0", "#other", "#key-0"]),
            "#key-0",
        ));
        rows.push(repeated_item(property, json!([embedded, reordered]), "#e"));
    }
    // Only `keyAgreement` may hold an object without an id.
    rows.push(repeated_item(
        "keyAgreement",
        json!([{ "b": 1, "a": 2 }, { "a": 2, "b": 1 }]),
        r#"{"a":2,"b":1}"#,
    ));
    rows
}

/// Services that write one id twice, whatever their types.
fn repeated_service_ids(base: &Value) -> Vec<Repeat> {
    let set_type = json!({
        "id": "#s", "type": ["LinkedDomains", "Hub"], "serviceEndpoint": "https://b.example/"
    });
    [
        json!([beacon(base, "#s"), beacon(base, "#s")]),
        json!([beacon(base, "#s"), linked_domains("#s")]),
        json!([linked_domains("#s"), beacon(base, "#s")]),
        json!([linked_domains("#s"), beacon(base, "#t"), set_type]),
    ]
    .map(|entries| repeated_service_id(entries, "#s"))
    .into()
}

/// Services without a string `id`, `alsoKnownAs` strings and `controller`
/// strings written twice.
fn repeated_services_and_strings(base: &Value) -> Vec<Repeat> {
    let own = &base["service"][0];
    let without_id = service_without_id("a.example");
    let reordered: Value =
        serde_json::from_str(r#"{"serviceEndpoint":"https://a.example/","type":"LinkedDomains"}"#)
            .expect("the reordered service is JSON");
    let with_number =
        json!({ "id": 7, "type": "LinkedDomains", "serviceEndpoint": "https://a.example/" });
    let did = &base["id"];
    vec![
        repeated_item(
            "service",
            json!([own, without_id, service_without_id("b.example"), reordered]),
            r#"{"serviceEndpoint":"https://a.example/","type":"LinkedDomains"}"#,
        ),
        repeated_item(
            "service",
            json!([own, with_number, with_number]),
            r#"{"id":7,"serviceEndpoint":"https://a.example/","type":"LinkedDomains"}"#,
        ),
        repeated_item(
            "alsoKnownAs",
            json!([
                "https://a.example/",
                "https://b.example/",
                "https://a.example/"
            ]),
            "https://a.example/",
        ),
        repeated_item(
            "controller",
            json!([did, "did:example:one", did]),
            did.as_str().expect("an id"),
        ),
        repeated_item(
            "controller",
            json!(["did:example:one", "did:example:one"]),
            "did:example:one",
        ),
    ]
}

/// Entries written differently that are equal once a relative DID URL is
/// resolved against `base`'s id. The relative one is second, so it is the one
/// the error shows, also after the placeholder of a genesis document is
/// replaced.
fn equal_after_resolution(base: &Value) -> Vec<Repeat> {
    let full = |fragment: &str| format!("{}{fragment}", base["id"].as_str().expect("an id"));
    let mut rows: Vec<Repeat> = relationships()
        .map(|property| repeated_item(property, json!([full("#key-0"), "#key-0"]), "#key-0"))
        .collect();
    rows.push(repeated_service_id(
        json!([beacon(base, &full("#s")), beacon(base, "#s")]),
        "#s",
    ));
    rows.push(repeated_service_id(
        json!([linked_domains(&full("#s")), beacon(base, "#s")]),
        "#s",
    ));
    rows.push(repeated_service_id(
        json!([linked_domains(&full("#s")), linked_domains("#s")]),
        "#s",
    ));
    rows
}

/// Every row of the four tables.
fn every_repeat(base: &Value) -> Vec<Repeat> {
    let mut rows = repeated_entries(base);
    rows.extend(repeated_service_ids(base));
    rows.extend(repeated_services_and_strings(base));
    rows.extend(equal_after_resolution(base));
    rows
}

/// `base` with `member` set to `entries`.
pub(super) fn with_member(base: &Value, member: &str, entries: &Value) -> Value {
    let mut json = base.clone();
    json[member] = entries.clone();
    json
}

/// The patch that sets `member` to `entries`.
fn set_patch(member: &str, entries: &Value) -> Patch {
    serde_json::from_value(json!([{ "op": "add", "path": format!("/{member}"), "value": entries }]))
        .expect("the patch is a valid RFC 6902 op array")
}

/// [`apply_by_hand_with`] signed by `source_secret_key()`.
fn apply_by_hand(
    target: &mut InitialDocument,
    vm_id: &str,
    patch: &Patch,
    version: u64,
) -> Result<(), Btcr2Error> {
    apply_by_hand_with(target, vm_id, patch, version, &source_secret_key())
}

/// The error of an update that makes the repeat of `row`, which leaves the
/// document as it was.
fn refused_update(initial: &InitialDocument, vm_id: &str, row: &Repeat) -> Btcr2Error {
    let mut target = initial.clone();
    let err = apply_by_hand(&mut target, vm_id, &set_patch(row.member, &row.entries), 2)
        .expect_err(&row.label);
    assert_eq!(&target, initial, "{}: the document changed", row.label);
    err
}

/// `err` has the member error of `row` in its chain.
fn assert_names_the_repeat(err: &Btcr2Error, row: &Repeat) {
    let cause = json_cause(err);
    assert_eq!(
        std::mem::discriminant(cause),
        std::mem::discriminant(&row.want),
        "{}: {err:?}",
        row.label
    );
    assert_eq!(cause.to_string(), row.want.to_string(), "{}", row.label);
}

/// A document of a key-based DID that repeats an entry or a service id does
/// not parse.
#[test]
fn a_document_that_repeats_an_entry_or_a_service_id_is_invalid_did_document() {
    let (did, vm_id, _initial, _document) = source_documents();
    let base = document_json(&did, &vm_id);
    for row in every_repeat(&base) {
        let json = with_member(&base, row.member, &row.entries);
        for err in [
            Document::from_json_value(json.clone()).expect_err(&row.label),
            Document::from_json_string(&json.to_string()).expect_err(&row.label),
            InitialDocument::from_json_value(json).expect_err(&row.label),
        ] {
            assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{}", row.label);
            assert_names_the_repeat(&err, &row);
        }
    }
}

/// A genesis document that repeats an entry or a service id is refused where
/// an x1 DID is resolved from its sidecar. `#key-0` beside
/// `did:btcr2:_#key-0` differ until the placeholder is replaced: such a
/// document parses as an intermediate document and is refused after that, on
/// creation as on resolution.
#[test]
fn a_genesis_document_that_repeats_an_entry_or_a_service_id_is_invalid_did_document() {
    let base = genesis_with_placeholder_in_an_endpoint();
    let intermediate = |row: &Repeat| {
        IntermediateDocument::from_json_value(
            with_member(&base, row.member, &row.entries),
            Network::Regtest,
        )
    };
    for row in equal_after_resolution(&base) {
        let parsed = intermediate(&row).unwrap_or_else(|e| panic!("{}: {e:?}", row.label));
        let err = InitialDocument::from_external_intermediate(parsed, None, Some(Network::Regtest))
            .expect_err(&row.label);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{}", row.label);
        assert_names_the_repeat(&err, &row);
    }
    for row in repeated_entries(&base)
        .into_iter()
        .chain(repeated_service_ids(&base))
        .chain(repeated_services_and_strings(&base))
    {
        assert_names_the_repeat(&intermediate(&row).expect_err(&row.label), &row);
    }

    for row in every_repeat(&base) {
        let genesis = with_member(&base, row.member, &row.entries);
        let did = x1_did_over(&genesis);
        for err in [
            resolve_genesis(&did, genesis.clone()).expect_err(&row.label),
            Document::resolve(&did, sidecar_genesis_options(genesis)).expect_err(&row.label),
        ] {
            assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{}", row.label);
            assert_names_the_repeat(&err, &row);
        }
    }
}

/// Construct BTCR2 Signed Update refuses a patch whose result repeats an entry
/// or a service id.
#[test]
fn construction_refuses_an_update_that_repeats_an_entry_or_a_service_id() {
    let (_did, vm_id, initial, document) = source_documents();
    let version = NonZeroU64::new(2).expect("2 is non-zero");
    for row in every_repeat(initial.as_ref()) {
        let patch = set_patch(row.member, &row.entries);
        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err(&row.label);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{}", row.label);
        assert_names_the_repeat(&err, &row);
    }
}

/// An update whose result repeats an entry of `verificationMethod` or of a
/// verification relationship is refused and changes nothing.
#[test]
fn an_update_that_repeats_an_entry_is_invalid_did_update() {
    let (_did, vm_id, initial, _document) = source_documents();
    for row in repeated_entries(initial.as_ref()) {
        let err = refused_update(&initial, &vm_id, &row);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{}", row.label);
        assert_names_the_repeat(&err, &row);
    }
}

/// An update whose result has two services with one id is refused and changes
/// nothing, whether the services are beacons or not.
#[test]
fn an_update_that_repeats_a_service_id_is_invalid_did_update() {
    let (_did, vm_id, initial, _document) = source_documents();
    for row in repeated_service_ids(initial.as_ref()) {
        let err = refused_update(&initial, &vm_id, &row);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{}", row.label);
        assert_names_the_repeat(&err, &row);
    }
}

/// An update whose result repeats a service without an `id`, an `alsoKnownAs`
/// string or a `controller` string is refused and changes nothing.
#[test]
fn an_update_that_repeats_a_service_or_a_string_of_a_set_is_invalid_did_update() {
    let (_did, vm_id, initial, _document) = source_documents();
    for row in repeated_services_and_strings(initial.as_ref()) {
        let err = refused_update(&initial, &vm_id, &row);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{}", row.label);
        assert_names_the_repeat(&err, &row);
    }
}

/// Relative DID URLs are resolved before they are compared, so an update that
/// writes a reference or a service id once relative and once in full repeats
/// it.
#[test]
fn an_update_whose_entries_are_equal_only_after_resolution_is_invalid_did_update() {
    let (_did, vm_id, initial, _document) = source_documents();
    for row in equal_after_resolution(initial.as_ref()) {
        let err = refused_update(&initial, &vm_id, &row);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{}", row.label);
        assert_names_the_repeat(&err, &row);
    }
}

/// A long entry is cut where the error shows it.
#[test]
fn a_long_repeated_entry_is_cut_in_the_error() {
    let (did, vm_id, _initial, _document) = source_documents();
    let base = document_json(&did, &vm_id);
    let long = format!("#{}", "k".repeat(5000));
    let cut = crate::limits::shown(&long, crate::limits::SHOWN_TEXT_CHARS);
    assert!(cut.ends_with('…'), "{cut}");
    for row in [
        repeated_item("authentication", json!([long, long]), &cut),
        repeated_item(
            "verificationMethod",
            json!([method(&base, &long, "zKey"), method(&base, &long, "zKey")]),
            &cut,
        ),
        repeated_service_id(json!([linked_domains(&long), linked_domains(&long)]), &cut),
        repeated_item("alsoKnownAs", json!([long, long]), &cut),
    ] {
        let json = with_member(&base, row.member, &row.entries);
        let err = Document::from_json_value(json).expect_err("the entry is repeated");
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{}", row.member);
        assert_names_the_repeat(&err, &row);
    }
}

/// Members that hold no repeat, though two of their entries share an id, a
/// text or a value: `(label, member, entries)`.
fn no_repeats(base: &Value) -> Vec<(&'static str, &'static str, Value)> {
    let full = |fragment: &str| format!("{}{fragment}", base["id"].as_str().expect("an id"));
    let signing = &base["verificationMethod"][0];
    let own = &base["service"][0];
    let without_id = service_without_id;
    vec![
        (
            "an embedded method beside a reference to its id",
            "authentication",
            json!([full("#e"), method(base, "#e", "zKey")]),
        ),
        (
            "two different methods with one id",
            "verificationMethod",
            json!([
                signing,
                method(base, "#e", "zKey"),
                method(base, "#e", "zOther")
            ]),
        ),
        (
            "two embedded methods equal but for the form of the id",
            "authentication",
            json!([
                method(base, "#e", "zKey"),
                method(base, &full("#e"), "zKey")
            ]),
        ),
        (
            "a reference another relationship holds",
            "keyAgreement",
            json!([base["authentication"][0]]),
        ),
        (
            "one service without an id",
            "service",
            json!([own, without_id("a.example")]),
        ),
        (
            "two different services without an id",
            "service",
            json!([own, without_id("a.example"), without_id("b.example")]),
        ),
        (
            "two services equal but for the id",
            "service",
            json!([own, linked_domains("#a"), linked_domains("#b")]),
        ),
        (
            "alsoKnownAs strings that differ as written",
            "alsoKnownAs",
            json!([full("#a"), "#a", "https://a.example", "https://a.example/"]),
        ),
        (
            "a string alsoKnownAs",
            "alsoKnownAs",
            json!("https://a.example/"),
        ),
        ("a string controller", "controller", base["id"].clone()),
        (
            "two controllers",
            "controller",
            json!([base["id"], "did:example:one"]),
        ),
        ("a null keyAgreement", "keyAgreement", Value::Null),
        ("a string keyAgreement", "keyAgreement", json!("#key-0")),
        ("an object keyAgreement", "keyAgreement", json!({ "a": 1 })),
        (
            "a keyAgreement of repeated numbers and nulls",
            "keyAgreement",
            json!([1, 1, null, null]),
        ),
    ]
}

/// What is not a repeat parses, for a key-based DID and from the sidecar of an
/// x1 DID. Two methods with one id are ambiguous only to a proof that invokes
/// it, so refusing them here would refuse a DID the specification allows.
#[test]
fn a_document_with_entries_that_only_look_alike_parses() {
    let (did, vm_id, _initial, _document) = source_documents();
    let base = document_json(&did, &vm_id);
    assert!(base.get("keyAgreement").is_none());
    Document::from_json_value(base.clone()).expect("a document without keyAgreement parses");
    for (label, member, entries) in no_repeats(&base) {
        let document = Document::from_json_value(with_member(&base, member, &entries))
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(document.as_ref()[member], entries, "{label}");
    }

    let base = genesis_with_placeholder_in_an_endpoint();
    for (label, member, entries) in no_repeats(&base) {
        let genesis = with_member(&base, member, &entries);
        let did = x1_did_over(&genesis);
        resolve_genesis(&did, genesis).unwrap_or_else(|e| panic!("{label}: {e:?}"));
    }
}

/// An update can introduce what is not a repeat, and another update can follow
/// it on the document that holds it. Signed by hand, because this is what
/// resolution accepts, whatever construction would build.
#[test]
fn an_update_with_entries_that_only_look_alike_applies() {
    let (_did, vm_id, initial, _document) = source_documents();
    for (label, member, entries) in no_repeats(initial.as_ref()) {
        let mut target = initial.clone();
        apply_by_hand(&mut target, &vm_id, &set_patch(member, &entries), 2)
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(target.as_ref()[member], entries, "{label}");
        apply_by_hand(&mut target, &vm_id, &benign_patch(), 3)
            .unwrap_or_else(|e| panic!("{label}, the update after it: {e:?}"));
        assert_eq!(target.as_ref()[member], entries, "{label}");
    }
}

/// A reference whose text is the canonical form of an embedded object is not
/// that object. Read as an intermediate document, which compares a reference
/// as written: against a DID the text would become a path first.
#[test]
fn a_reference_that_spells_an_embedded_method_is_not_a_repeat_of_it() {
    let base = genesis_with_placeholder_in_an_endpoint();
    let embedded = method(&base, "#e", "zKey");
    let text = crate::jcs::canonicalize(&embedded).expect("the method is I-JSON");
    for entries in [json!([embedded, text]), json!([text, embedded])] {
        IntermediateDocument::from_json_value(
            with_member(&base, "authentication", &entries),
            Network::Regtest,
        )
        .unwrap_or_else(|e| panic!("{entries}: {e:?}"));
    }
}
