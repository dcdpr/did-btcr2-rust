//! Several verification methods under one id: which ids a proof can invoke, and
//! the documents this implementation does not construct or create.
//!
//! Resolution refuses only a proof that invokes an ambiguous id. Construction
//! and creation also refuse to introduce one, which is this implementation's
//! own rule, so each document they refuse is shown to resolve.

use super::repeated_items::{relationships, with_member};
use super::*;

/// Makes a signing key: [`SecretKey`] is not `Clone`.
type MakeKey = fn() -> SecretKey;

/// A Multikey method named `id`, of the DID `controller`, with the public key
/// of `key`.
fn method(controller: &Value, id: &str, key: MakeKey) -> Value {
    json!({
        "id": id,
        "type": "Multikey",
        "controller": controller,
        "publicKeyMultibase": key().as_inner().public_key(&Secp256k1::new()).to_multikey(),
    })
}

/// `object` with `member` set to `value`.
fn with(object: &Value, member: &str, value: Value) -> Value {
    with_member(object, member, &value)
}

/// `object` without `member`.
fn without(object: &Value, member: &str) -> Value {
    let mut object = object.clone();
    object
        .as_object_mut()
        .expect("a method is an object")
        .remove(member)
        .expect("the method has the member");
    object
}

/// A patch from its operations.
fn patch_of(operations: Value) -> Patch {
    serde_json::from_value(operations).expect("the operations are a valid RFC 6902 patch")
}

/// The operation that adds `value` at `path`.
fn add(path: &str, value: &Value) -> Value {
    json!({ "op": "add", "path": path, "value": value })
}

/// The patch [`Document::deactivate`] applies.
fn deactivation() -> Patch {
    patch_of(json!([add("/deactivated", &json!(true))]))
}

fn version(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).expect("the version is not zero")
}

/// The source document, its DID, the absolute form of `#k`, and two methods
/// under `#k`: the relative form with the signing key, and the absolute one
/// with the other key.
struct Source {
    did: String,
    /// The id of the document's own signing method, which is not `#k`.
    own: String,
    json: Value,
    k: String,
    a: Value,
    b: Value,
}

fn source() -> Source {
    let (did, own, _initial, _document) = source_documents();
    let json = document_json(&did, &own);
    let did = did.encode().to_string();
    let k = format!("{did}#k");
    let a = method(&json["id"], "#k", source_secret_key);
    let b = method(&json["id"], &k, other_secret_key);
    Source {
        did,
        own,
        json,
        k,
        a,
        b,
    }
}

impl Source {
    /// The source document whose `verificationMethod` also holds `methods`, and
    /// whose `capabilityInvocation` also holds `entries`.
    fn holding(&self, methods: &[Value], entries: &[Value]) -> Value {
        let mut json = self.json.clone();
        for (member, added) in [
            ("verificationMethod", methods),
            ("capabilityInvocation", entries),
        ] {
            json[member]
                .as_array_mut()
                .expect("an array")
                .extend_from_slice(added);
        }
        json
    }
}

/// `key` signs an ordinary update and a deactivation of `json` as `id`: each is
/// constructed and applies, and so does the same patch signed by hand.
fn assert_signs(label: &str, json: &Value, id: &str, key: MakeKey) {
    let initial = InitialDocument::from_json_value(json.clone())
        .unwrap_or_else(|e| panic!("{label}: the document parses: {e:?}"));
    let document = Document::from(initial.clone());
    for patch in [benign_patch(), deactivation()] {
        let update = document
            .construct_signed_update(patch.clone(), version(2), id, key())
            .unwrap_or_else(|e| panic!("{label}: construct as {id}: {e:?}"));
        let mut target = initial.clone();
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .unwrap_or_else(|e| panic!("{label}: apply as {id}: {e:?}"));
        assert_eq!(target.hash().unwrap(), update.target_hash, "{label}");

        let mut target = initial.clone();
        apply_by_hand_with(&mut target, id, &patch, 2, &key())
            .unwrap_or_else(|e| panic!("{label}: apply by hand as {id}: {e:?}"));
        assert_eq!(target.hash().unwrap(), update.target_hash, "{label}");
    }
}

/// `key` cannot sign an update of `json` as `id`: construction refuses it with
/// `construct_detail`, and resolution refuses the update signed by hand with
/// `apply_detail` and leaves the document as it was.
fn assert_does_not_sign(
    label: &str,
    json: &Value,
    id: &str,
    key: MakeKey,
    construct_detail: &str,
    apply_detail: &str,
) {
    let initial = InitialDocument::from_json_value(json.clone())
        .unwrap_or_else(|e| panic!("{label}: the document parses: {e:?}"));
    let err = Document::from(initial.clone())
        .construct_signed_update(benign_patch(), version(2), id, key())
        .expect_err(label);
    assert_eq!(
        invalid_did_update_detail(err),
        construct_detail,
        "{label}: construct as {id}"
    );

    let mut target = initial.clone();
    let err = apply_by_hand_with(&mut target, id, &benign_patch(), 2, &key()).expect_err(label);
    assert_eq!(
        invalid_did_update_detail(err),
        apply_detail,
        "{label}: apply as {id}"
    );
    assert_eq!(target, initial, "{label}: the document changed");
}

/// The refusal of a proof that invokes the ambiguous `id`.
fn ambiguous(id: &str) -> String {
    format!(
        "the verificationMethod id {id} is ambiguous: the capabilityInvocation set does not give \
         one verification method for it"
    )
}

/// Matches equal in `type`, `controller` and `publicKeyMultibase` are one
/// method, whatever else differs and whatever the order of the entries, so the
/// id signs updates and deactivations.
#[test]
fn an_id_whose_matches_are_one_method_signs() {
    let s = source();
    let copy = with(&s.a, "id", json!(s.k));
    let noted = with(&s.a, "note", json!("x"));
    for (label, methods, entries) in [
        (
            "a reference beside an equal embedded method",
            vec![s.a.clone()],
            vec![json!("#k"), s.a.clone()],
        ),
        (
            "an absolute reference beside a relative embedded copy",
            vec![copy.clone()],
            vec![json!(s.k), s.a.clone()],
        ),
        (
            "an embedded copy with an extra member",
            vec![s.a.clone()],
            vec![json!(s.k), noted],
        ),
        (
            "two embedded methods equal but for the form of the id",
            vec![],
            vec![s.a.clone(), copy.clone()],
        ),
        (
            "a reference to two entries equal but for the form of the id",
            vec![s.a.clone(), copy],
            vec![json!("#k")],
        ),
    ] {
        let reversed: Vec<Value> = entries.iter().rev().cloned().collect();
        for entries in [entries, reversed] {
            let json = s.holding(&methods, &entries);
            for id in ["#k", s.k.as_str()] {
                assert_signs(label, &json, id, source_secret_key);
            }
        }
    }
}

/// An embedded method with no reference beside it is read by itself
/// (did-btcr2/src/operations/resolve.md, Check `update.proof`), so the
/// different `verificationMethod` entry with its id neither signs nor makes the
/// id ambiguous.
#[test]
fn an_embedded_method_is_invoked_by_its_own_key() {
    let s = source();
    for (embedded, shadow, signs, refused) in [
        (
            &s.a,
            &s.b,
            source_secret_key as MakeKey,
            other_secret_key as MakeKey,
        ),
        (&s.b, &s.a, other_secret_key, source_secret_key),
    ] {
        let json = s.holding(std::slice::from_ref(shadow), std::slice::from_ref(embedded));
        for id in ["#k", s.k.as_str()] {
            assert_signs("the embedded key", &json, id, signs);
            assert_does_not_sign(
                "the key of the other entry",
                &json,
                id,
                refused,
                "secret key does not match the verificationMethod public key",
                "update proof failed verification",
            );
        }
    }
}

/// An ambiguous id does not stop another id from signing.
#[test]
fn an_ambiguous_id_the_proof_does_not_invoke_is_no_obstacle() {
    let s = source();
    for (label, methods, entries) in [
        (
            "two methods that nothing references",
            vec![s.a.clone(), s.b.clone()],
            vec![],
        ),
        (
            "two methods and a reference to them",
            vec![s.a.clone(), s.b.clone()],
            vec![json!("#k")],
        ),
        (
            "a dangling reference beside an embedded method",
            vec![],
            vec![json!("#k"), s.b.clone()],
        ),
    ] {
        let json = s.holding(&methods, &entries);
        for id in ["#initialKey", s.own.as_str()] {
            assert_signs(label, &json, id, source_secret_key);
        }
    }
}

/// Matches that differ in any member the proof check reads, and a reference
/// that finds nothing beside an embedded method, are INVALID_DID_UPDATE in
/// either order of the entries, whichever key signs.
#[test]
fn an_id_whose_matches_disagree_does_not_sign() {
    let s = source();
    let other_type = with(&s.a, "type", json!("JsonWebKey2020"));
    let other_controller = with(&s.a, "controller", json!(other_did()));
    let other_key = with(&s.b, "id", json!("#k"));
    let no_key = without(&s.a, "publicKeyMultibase");
    let reference = || json!("#k");
    let a = || s.a.clone();
    for (label, methods, entries) in [
        ("type", vec![a()], vec![reference(), other_type.clone()]),
        ("type, swapped", vec![other_type], vec![reference(), a()]),
        (
            "controller",
            vec![a()],
            vec![reference(), other_controller.clone()],
        ),
        (
            "controller, swapped",
            vec![other_controller],
            vec![reference(), a()],
        ),
        (
            "publicKeyMultibase",
            vec![a()],
            vec![reference(), other_key.clone()],
        ),
        (
            "publicKeyMultibase and the form of the id",
            vec![a()],
            vec![json!(s.k), s.b.clone()],
        ),
        (
            "no publicKeyMultibase in the embedded method",
            vec![a()],
            vec![reference(), no_key.clone()],
        ),
        (
            "no publicKeyMultibase in the referenced method",
            vec![no_key],
            vec![reference(), a()],
        ),
        (
            "a reference to two different methods",
            vec![a(), s.b.clone()],
            vec![reference()],
        ),
        (
            "a reference to two different methods, the first one twice",
            vec![a(), s.b.clone(), with(&s.a, "id", json!(s.k))],
            vec![reference()],
        ),
        (
            "two different embedded methods",
            vec![],
            vec![a(), other_key],
        ),
        (
            "two different embedded methods, one the verificationMethod entry",
            vec![a()],
            vec![a(), s.b.clone()],
        ),
        (
            "a dangling reference beside an embedded method",
            vec![],
            vec![reference(), a()],
        ),
        (
            "an absolute dangling reference beside a relative embedded method",
            vec![],
            vec![json!(s.k), a()],
        ),
    ] {
        let reversed: Vec<Value> = entries.iter().rev().cloned().collect();
        for entries in [entries, reversed] {
            let json = s.holding(&methods, &entries);
            for id in ["#k", s.k.as_str()] {
                for key in [source_secret_key as MakeKey, other_secret_key] {
                    let want = ambiguous(&s.k);
                    assert_does_not_sign(label, &json, id, key, &want, &want);
                }
            }
        }
    }
}

/// An id no entry has, and a reference that finds nothing with nothing
/// embedded, are missing, not ambiguous.
#[test]
fn a_missing_method_is_not_an_ambiguous_one() {
    let s = source();
    let both = [s.a.clone(), s.b.clone()];
    for (label, json, want) in [
        (
            "no capabilityInvocation entry, though two methods have the id",
            s.holding(&both, &[]),
            "verificationMethod id not present in the capabilityInvocation set",
        ),
        (
            "a dangling reference",
            s.holding(&[], &[json!("#k")]),
            "capabilityInvocation references a verificationMethod id that is not present in the \
             document",
        ),
    ] {
        for id in ["#k", s.k.as_str()] {
            assert_does_not_sign(label, &json, id, source_secret_key, want, want);
        }
    }
}

/// The refusal to construct an update after which `id` has two methods.
fn would_differ(id: &str) -> String {
    format!(
        "the updated DID document would have more than one verification method with the id {id}; \
         this implementation does not construct such an update"
    )
}

/// The refusal to construct an update after which `id` cannot be invoked.
fn would_be_ambiguous(id: &str) -> String {
    format!(
        "the verificationMethod id {id} would be ambiguous to invoke in the updated DID document; \
         this implementation does not construct such an update"
    )
}

/// Construction refuses `patch` on `json` with `want`, and resolution applies
/// the same patch signed by hand: the refusal is on construction only.
fn assert_only_construction_refuses(
    label: &str,
    json: &Value,
    own: &str,
    patch: &Patch,
    want: &str,
) {
    let mut target = InitialDocument::from_json_value(json.clone())
        .unwrap_or_else(|e| panic!("{label}: the document parses: {e:?}"));
    let err = Document::from(target.clone())
        .construct_signed_update(patch.clone(), version(2), own, source_secret_key())
        .expect_err(label);
    assert_eq!(invalid_did_update_detail(err), want, "{label}");
    apply_by_hand_with(&mut target, own, patch, 2, &source_secret_key())
        .unwrap_or_else(|e| panic!("{label}: resolution applies the update: {e:?}"));
}

/// An update that gives an id a second, different method is not constructed,
/// whichever lists the two methods are in and however the id is written.
#[test]
fn construction_does_not_introduce_a_second_method_with_an_id() {
    let s = source();
    let holds_a = s.holding(std::slice::from_ref(&s.a), &[]);
    let same_form = with(&s.b, "id", json!("#k"));
    let noted = with(&s.a, "note", json!("x"));
    let mut rows = vec![
        (
            "a second verificationMethod entry".to_string(),
            holds_a.clone(),
            json!([add("/verificationMethod/-", &same_form)]),
        ),
        (
            "a second verificationMethod entry, the id in the other form".to_string(),
            holds_a.clone(),
            json!([add("/verificationMethod/-", &s.b)]),
        ),
        // The id becomes ambiguous to invoke as well; this refusal comes first.
        (
            "a second verificationMethod entry under a referenced id".to_string(),
            s.holding(std::slice::from_ref(&s.a), &[json!("#k")]),
            json!([add("/verificationMethod/-", &same_form)]),
        ),
        (
            "both methods at once".to_string(),
            s.json.clone(),
            json!([
                add("/verificationMethod/-", &s.a),
                add("/authentication/-", &s.b)
            ]),
        ),
        // A proof can invoke the id: the two methods are one to it.
        (
            "an embedded copy with an extra member".to_string(),
            s.holding(std::slice::from_ref(&s.a), &[json!("#k")]),
            json!([add("/capabilityInvocation/-", &noted)]),
        ),
    ];
    for property in relationships() {
        for embedded in [&same_form, &s.b] {
            rows.push((
                format!("embedded in {property} as {}", embedded["id"]),
                holds_a.clone(),
                json!([add(&format!("/{property}"), &json!([s.own, embedded]))]),
            ));
        }
    }
    for (label, json, operations) in rows {
        let patch = patch_of(operations);
        assert_only_construction_refuses(&label, &json, &s.own, &patch, &would_differ(&s.k));
    }
}

/// An update after which an id is ambiguous to invoke, and was not before, is
/// not constructed, also when the document already had two different methods
/// with the id and when it gets none.
#[test]
fn construction_does_not_introduce_an_id_that_is_ambiguous_to_invoke() {
    let s = source();
    let shared = with(
        &s.holding(std::slice::from_ref(&s.a), &[json!("#k")]),
        "authentication",
        json!([s.own, s.b]),
    );
    let third = with(&s.a, "type", json!("JsonWebKey2020"));
    let embedded = s.holding(&[], std::slice::from_ref(&s.a));
    let beside_a_copy = s.holding(
        std::slice::from_ref(&s.a),
        &[json!("#k"), with(&s.a, "id", json!("#k"))],
    );
    for (label, json, operations) in [
        (
            "a third method under a shared id",
            &shared,
            json!([add("/verificationMethod/-", &third)]),
        ),
        (
            "the method another relationship embeds, now referenced too",
            &shared,
            json!([add("/verificationMethod/-", &s.b)]),
        ),
        (
            "a dangling reference after the embedded method",
            &embedded,
            json!([add("/capabilityInvocation/-", &json!("#k"))]),
        ),
        (
            "a dangling reference before the embedded method",
            &embedded,
            json!([add("/capabilityInvocation/0", &json!(s.k))]),
        ),
        (
            "the referenced entry removed beside its embedded copy",
            &beside_a_copy,
            json!([{ "op": "remove", "path": "/verificationMethod/1" }]),
        ),
    ] {
        let patch = patch_of(operations);
        assert_only_construction_refuses(label, json, &s.own, &patch, &would_be_ambiguous(&s.k));
    }
}

/// An update may embed in `capabilityInvocation` the method the set already
/// references, and that method still updates and deactivates the DID.
#[test]
fn construction_embeds_a_copy_of_the_method_a_reference_names() {
    let s = source();
    let copy = &s.json["verificationMethod"][0];
    let mut target = InitialDocument::from_json_value(s.json.clone()).expect("the source parses");
    let update = Document::from(target.clone())
        .construct_signed_update(
            patch_of(json!([add("/capabilityInvocation/-", copy)])),
            version(2),
            &s.own,
            source_secret_key(),
        )
        .expect("an equal copy is no second method");
    target
        .apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the update applies");
    assert_eq!(
        target.as_ref()["capabilityInvocation"],
        json!([s.own, copy])
    );
    assert_signs(
        "after the update",
        target.as_ref(),
        &s.own,
        source_secret_key,
    );
}

/// A document that already has two methods under an id, or an id that is
/// ambiguous to invoke, can be updated and deactivated by another key. Only a
/// further such id is refused.
#[test]
fn a_document_with_an_ambiguous_id_can_be_updated_and_deactivated() {
    let s = source();
    let both = [s.a.clone(), s.b.clone()];
    for (label, json) in [
        ("two methods", s.holding(&both, &[])),
        (
            "two methods and a reference",
            s.holding(&both, &[json!("#k")]),
        ),
        (
            "a dangling reference beside an embedded method",
            s.holding(&[], &[json!("#k"), s.a.clone()]),
        ),
    ] {
        assert_signs(label, &json, &s.own, source_secret_key);

        let mut target = InitialDocument::from_json_value(json.clone()).expect(label);
        let update = Document::from(target.clone())
            .deactivate(&s.own, source_secret_key(), version(2))
            .unwrap_or_else(|e| panic!("{label}: deactivate: {e:?}"));
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .unwrap_or_else(|e| panic!("{label}: the deactivation applies: {e:?}"));
        assert!(target.fields.deactivated, "{label}");

        // Both ids sort around `#k`, so the refusal names the new one, not the
        // first of the target's.
        for name in ["#a", "#z"] {
            let id = format!("{}{name}", s.did);
            let (first, second) = (with(&s.a, "id", json!(name)), with(&s.b, "id", json!(name)));
            let patch = patch_of(json!([
                add("/verificationMethod/-", &first),
                add("/verificationMethod/-", &second),
            ]));
            assert_only_construction_refuses(label, &json, &s.own, &patch, &would_differ(&id));
            let patch = patch_of(json!([
                add("/capabilityInvocation/-", &json!(name)),
                add("/capabilityInvocation/-", &first),
            ]));
            assert_only_construction_refuses(
                label,
                &json,
                &s.own,
                &patch,
                &would_be_ambiguous(&id),
            );
        }
    }
}

/// The genesis document with the signing key as its one method, and `methods`
/// and `entries` added as [`Source::holding`] does.
fn genesis_holding(methods: &[Value], entries: &[Value]) -> Value {
    let mut json = genesis_with_placeholder_in_an_endpoint();
    json["verificationMethod"][0] = method(
        &json!(DID_PLACEHOLDER),
        &format!("{DID_PLACEHOLDER}#key-0"),
        source_secret_key,
    );
    Source { json, ..source() }.holding(methods, entries)
}

/// Create the x1 DID over `genesis`.
fn create(genesis: &Value) -> Result<(Did, InitialDocument), Btcr2Error> {
    let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
        .expect("the genesis document parses as an intermediate document");
    InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
}

/// No x1 DID is created over a genesis document that gives an id two different
/// methods or makes it ambiguous to invoke, though the DID would resolve.
#[test]
fn creation_refuses_a_genesis_document_with_an_ambiguous_id() {
    let controller = json!(DID_PLACEHOLDER);
    let full = format!("{DID_PLACEHOLDER}#k");
    let a = method(&controller, "#k", source_secret_key);
    let b = method(&controller, "#k", other_secret_key);
    let b_in_full = method(&controller, &full, other_secret_key);
    let noted = with(&a, "note", json!("x"));

    let differ: fn(&str) -> String = |id| {
        format!(
            "the genesis document has more than one verification method with the id {id}; this \
             implementation does not create the DID"
        )
    };
    let cannot_be_invoked: fn(&str) -> String = |id| {
        format!(
            "the verificationMethod id {id} is ambiguous to invoke in the genesis document; this \
             implementation does not create the DID"
        )
    };
    for (label, genesis, want) in [
        (
            "two methods",
            genesis_holding(&[a.clone(), b.clone()], &[]),
            differ,
        ),
        (
            "two methods whose ids are equal after substitution",
            genesis_holding(&[a.clone(), b_in_full], &[]),
            differ,
        ),
        (
            "a copy with an extra member",
            genesis_holding(std::slice::from_ref(&a), &[json!("#k"), noted]),
            differ,
        ),
        (
            "a method embedded in keyAgreement",
            with(
                &genesis_holding(std::slice::from_ref(&a), &[]),
                "keyAgreement",
                json!([b]),
            ),
            differ,
        ),
        (
            "a dangling reference before an embedded method",
            genesis_holding(&[], &[json!("#k"), a.clone()]),
            cannot_be_invoked,
        ),
        (
            "a dangling reference after an embedded method",
            genesis_holding(&[], &[a, json!(full)]),
            cannot_be_invoked,
        ),
    ] {
        let did = x1_did_over(&genesis);
        let err = create(&genesis).expect_err(label);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{label}");
        assert_eq!(
            err.detail(),
            want(&format!("{}#k", did.encode())),
            "{label}"
        );
        resolve_genesis(&did, genesis).unwrap_or_else(|e| panic!("{label}: resolve: {e:?}"));
    }
}

/// A reference beside an equal embedded copy is one method: the DID is created,
/// and that method updates and deactivates it. A reference that only dangles
/// names a missing method, not an ambiguous one, so it is no obstacle.
#[test]
fn creation_accepts_a_genesis_document_whose_ids_are_not_ambiguous() {
    let a = method(&json!(DID_PLACEHOLDER), "#k", source_secret_key);
    for (label, genesis, id) in [
        (
            "a reference beside an equal copy",
            genesis_holding(std::slice::from_ref(&a), &[json!("#k"), a.clone()]),
            "#k",
        ),
        (
            "a dangling reference alone",
            genesis_holding(&[], &[json!("#k")]),
            "#key-0",
        ),
    ] {
        let (did, initial) = create(&genesis).unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(did, x1_did_over(&genesis), "{label}");
        assert_signs(label, initial.as_ref(), id, source_secret_key);
    }
}
