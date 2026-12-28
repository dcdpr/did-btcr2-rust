//! Initial documents: generated from a key, or built from the genesis document an
//! x1 DID commits to, with the checks of its hash, shape and size.

use super::*;

// Drives the EXTERNAL x1 q26jeds9 vector. The vector's
// `other.json.genesisDocument` is authored with the spec-form `did:btcr2:_`
// genesis placeholder; `into_initial` substitutes it for the real DID, and
// `sidecar_initial_validation` confirms the rebuilt intermediate hash matches
// the External `genesisBytes`. (The old flat regtest/x1qgcs.../initialDidDoc.json
// was deleted by the upstream restructure; this read is homed on the surviving
// q26jeds9 path.)
#[test]
fn test_sidecar_initial_validation() {
    let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");

    let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
        .parse()
        .unwrap();

    let intermediate =
        IntermediateDocument::from_json_value(other["genesisDocument"].clone(), Network::Regtest)
            .unwrap();
    let initial_doc = intermediate.into_initial(&did).unwrap();

    let resolution_options = ResolutionOptions {
        sidecar_data: Some(SidecarData {
            initial_document: Some(initial_doc),
            ..Default::default()
        }),
        ..Default::default()
    };

    let hash = did.hash_unchecked();
    let initial_doc = InitialDocument::resolve_external(&did, hash, &resolution_options).unwrap();
    assert_eq!(initial_doc.fields.id, did);
}

// Production sidecar path: a `SidecarData` deserialized from the spec wire form
// `{"genesisDocument": <intermediate placeholder doc>}` carries
// `initial_document: None` and `genesis_document: Some(..)`. `resolve_external`
// must bridge the genesis document into the initial document (substituting the
// DID and using the DID's OWN network) and pass `sidecar_initial_validation`.
// This exercises the serde/CLI path — NOT the in-code struct-literal
// `initial_document` shortcut used by `test_sidecar_initial_validation`.
#[test]
fn resolve_external_bridges_genesis_document_from_serde_path() {
    let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");

    let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
        .parse()
        .unwrap();

    // Deserialize the sidecar from the wire form. This is the exact shape a CLI
    // `--sidecar-out` writes and `resolve --sidecar` reads back: the serde path
    // leaves `initial_document` None and only fills `genesis_document`.
    let sidecar = SidecarData::from_json_value(json!({
        "genesisDocument": other["genesisDocument"].clone(),
    }))
    .unwrap();
    assert!(
        sidecar.initial_document.is_none(),
        "serde path must leave initial_document None; the bridge must build it from genesis_document"
    );
    assert!(sidecar.genesis_document.is_some());

    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..Default::default()
    };

    let hash = did.hash_unchecked();
    let initial_doc = InitialDocument::resolve_external(&did, hash, &resolution_options).unwrap();
    assert_eq!(initial_doc.fields.id, did);
}

/// The spec-form path judges `sidecar.genesisDocument` AS SHIPPED — its
/// hash is the DID's genesis bytes — and then builds the initial document
/// by the literal replacement, so a placeholder INSIDE a service endpoint
/// URL is rewritten too. The create path (`from_external_intermediate`)
/// and the resolve path (`resolve_external`) produce the same initial
/// document, which is what anchors the first update's `sourceHash`.
///
/// Spec: did-btcr2/src/operations/resolve.md "Process Sidecar Data" and
/// "Establish current_document" (every occurrence of `did:btcr2:_` in the
/// serialized document is replaced, did-btcr2#387).
#[test]
fn resolve_external_hashes_the_shipped_genesis_and_replaces_every_placeholder() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
        .expect("the genesis document is structurally valid");
    let shipped_hash = intermediate.hash().unwrap();
    let (did, created) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("the genesis document mints an x1 DID");
    assert_eq!(
        did.hash_unchecked(),
        shipped_hash,
        "the DID commits to the hash of the genesis document as shipped"
    );

    let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
        .expect("the sidecar deserializes");
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..Default::default()
    };
    let resolved =
        InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options)
            .expect("the shipped genesis document hashes to the DID's genesis bytes");

    assert_eq!(resolved.fields.id, did);
    assert_eq!(
        resolved.as_ref()["service"][1]["serviceEndpoint"],
        format!("https://hub.example/{}", did.encode()),
        "the placeholder inside the endpoint URL is replaced too"
    );
    assert_eq!(
        resolved.as_ref()["service"][1]["id"],
        format!("{}#hub", did.encode())
    );
    assert_eq!(
        resolved, created,
        "create and resolve build the same initial document from one genesis document"
    );
    assert_ne!(
        resolved.hash().unwrap(),
        shipped_hash,
        "the initial document is not the genesis document: its hash is what the first \
         update's sourceHash names"
    );
}

/// The placeholder `did:btcr2:_` with its `_` written as a JSON escape
/// (backslash, `u005f`), built at run time so this source holds no escape.
fn escaped_placeholder() -> String {
    let backslash = char::from(0x5c_u8);
    format!("did:btcr2:{backslash}u005f")
}

/// did-btcr2#387 replaces the placeholder in the JCS text of the Genesis
/// Document, which writes a decoded `_`, so a placeholder the source text
/// writes with an escape is still replaced. This crate receives the
/// document parsed and replaces in its JCS text, which writes the decoded
/// `_` too, so genesis text whose every placeholder is escaped resolves,
/// through the sidecar path, to the initial document the plain text gives.
///
/// Spec: did-btcr2/src/operations/resolve.md "Establish current_document".
#[test]
fn an_escaped_placeholder_in_the_genesis_text_is_substituted_like_a_plain_one() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let escaped = escaped_placeholder();
    let plain_text = serde_json::to_string(&genesis).unwrap();
    let escaped_text = plain_text.replace(DID_PLACEHOLDER, &escaped);
    assert!(
        !escaped_text.contains(DID_PLACEHOLDER),
        "every placeholder in the text is escaped: {escaped_text}"
    );
    assert!(escaped_text.contains(&escaped), "{escaped_text}");
    let parsed = document_value(&escaped_text).expect("the escaped text is a document");
    assert_eq!(parsed, genesis, "the escape decodes to the placeholder");

    let intermediate = IntermediateDocument::from_json_value(genesis, Network::Regtest)
        .expect("the genesis document is structurally valid");
    let (did, created) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("the genesis document mints an x1 DID");

    let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": parsed }))
        .expect("the sidecar deserializes");
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..Default::default()
    };
    let resolved =
        InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options)
            .expect("the escaped genesis text hashes to the DID's genesis bytes");

    assert_eq!(
        resolved, created,
        "the escaped and the plain text give one document"
    );
    assert_eq!(resolved.fields.id, did);
    assert_eq!(
        resolved.as_ref()["service"][1]["serviceEndpoint"],
        format!("https://hub.example/{}", did.encode())
    );
    let rendered = serde_json::to_string(resolved.as_ref()).unwrap();
    assert!(
        !rendered.contains(DID_PLACEHOLDER),
        "no placeholder is left: {rendered}"
    );
}

/// An escaped placeholder cannot smuggle a repeated member name past the
/// substitution: a member named by the escaped placeholder beside one
/// named by the DID becomes two members of one name once the placeholder
/// is replaced, and the document is refused as `INVALID_DID_DOCUMENT`
/// rather than collapsed to the last member.
#[test]
fn an_escaped_placeholder_key_that_collides_with_the_did_is_refused() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
        .expect("the genesis document is structurally valid");
    let (did, _) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("the genesis document mints an x1 DID");

    let plain_text = serde_json::to_string(&genesis).unwrap();
    let body = plain_text
        .strip_suffix('}')
        .expect("the genesis text is an object");
    let text = format!(
        r#"{body},"{escaped}":"one","{did}":"two"}}"#,
        escaped = escaped_placeholder(),
        did = did.encode()
    );
    let value = document_value(&text).expect("the text repeats no member name before substitution");
    let collided = IntermediateDocument::from_json_value(value, Network::Regtest)
        .expect("extra members leave the document structurally valid");

    let err = collided
        .into_initial(&did)
        .expect_err("the substituted document repeats a member name");
    assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
    assert!(err.detail().contains("repeats the member name"), "{err:?}");
}

/// A `genesisDocument` whose hash is not the DID's genesis bytes is
/// `INVALID_OPTIONS` (resolve.md:86), judged before any substitution: here
/// the endpoint URL differs by one character.
#[test]
fn resolve_external_rejects_a_genesis_document_the_did_did_not_commit_to() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
        .expect("the genesis document is structurally valid");
    let (did, _) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("the genesis document mints an x1 DID");

    let mut tampered = genesis;
    tampered["service"][1]["serviceEndpoint"] = json!("https://hub.example/did:btcr2:_/x");
    let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": tampered }))
        .expect("the sidecar deserializes");
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..Default::default()
    };
    let result = InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options);
    let Err(e) = result else {
        panic!("a genesis document with the wrong hash must be InvalidOptions, got {result:?}");
    };
    assert_eq!(e.code(), ErrorCode::InvalidOptions, "{e:?}");
    let detail = e.detail();
    assert!(
        detail.contains("genesisDocument"),
        "the detail names the sidecar field: {detail}"
    );
}

/// RFC 8785 §3.1 and §5: a genesis document holding an integer no double
/// holds is refused: parsed as a document, `INVALID_DID_DOCUMENT`; as a
/// sidecar `genesisDocument`, `INVALID_OPTIONS`, since its hash cannot
/// vouch for it and it is refused as a hash mismatch is (resolve.md:86).
/// The DID below is created from a genesis holding 2^53; the relayed copy
/// holds 2^53 + 1, which RFC 8785 writes as 2^53, so its hash still equals
/// the DID's genesis bytes and only the I-JSON check stands between it and
/// a resolved document its creator never wrote.
#[test]
fn resolve_external_refuses_a_genesis_holding_an_integer_no_double_holds() {
    let mut genesis = genesis_with_placeholder_in_an_endpoint();
    genesis["n"] = json!(9_007_199_254_740_992u64);
    let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
        .expect("a genesis document holding 2^53 is I-JSON");
    let (did, _) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("the genesis document mints an x1 DID");

    let mut relayed = genesis;
    relayed["n"] = json!(9_007_199_254_740_993u64);
    assert_eq!(
        crate::jcs::hash(&relayed).unwrap(),
        did.hash_unchecked(),
        "2^53 + 1 canonicalizes as 2^53, so the relayed copy matches the genesis bytes"
    );
    match IntermediateDocument::from_json_value(relayed.clone(), Network::Regtest) {
        Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
            let detail = e.rendered_detail();
            assert!(detail.contains("9007199254740993"), "{detail}");
        }
        other => panic!("expected InvalidDidDocument, got {other:?}"),
    }

    let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": relayed }))
        .expect("the sidecar carries the genesis document unparsed");
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..Default::default()
    };
    match InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options) {
        Err(e) if e.code() == ErrorCode::InvalidOptions => {
            let detail = e.rendered_detail();
            assert!(detail.contains("9007199254740993"), "{detail}");
        }
        other => panic!("expected InvalidOptions, got {other:?}"),
    }
}

/// The number check on a shipped sidecar genesis document keeps its
/// refusal as the source: `INVALID_OPTIONS` with its own detail, the wire
/// detail ending with the refusal, `Display` without it.
#[test]
fn shipped_genesis_number_check_keeps_its_cause() {
    let mut genesis = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&genesis);
    genesis["n"] = json!(9_007_199_254_740_993u64);
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(
            SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
                .expect("the sidecar carries the genesis document unparsed"),
        ),
        ..Default::default()
    };
    let err = InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options)
        .expect_err("2^53 + 1 is not I-JSON");
    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    assert_eq!(err.detail(), "the genesisDocument is not I-JSON");
    let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
    assert!(
        matches!(cause, crate::jcs::Error::InexactInteger(_)),
        "{cause:?}"
    );
    assert!(
        err.rendered_detail().ends_with(&cause.to_string()),
        "{}",
        err.rendered_detail()
    );
}

/// Another regtest x1 DID and a regtest k1 DID, each a valid did:btcr2
/// identifier that no genesis document below commits to.
const OTHER_X1_DID: &str =
    "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f";
const OTHER_K1_DID: &str =
    "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";

/// resolve.md:101: the Genesis Document, after the placeholder is
/// replaced, MUST be conformant to DID Core 1.1, else
/// `INVALID_DID_DOCUMENT`; this resolver raises it, and the detail names
/// the fault, not the wrapper's summary. Each DID commits to the broken
/// document itself, so the hash check (resolve.md:86-87)
/// passes and the structure is what fails: before substitution for most
/// rows, after it for the `id` that is not a did:btcr2 identifier and the
/// `id` that is another DID. The last is
/// DID Resolution's rule that the resolved document's `id` is the DID
/// that was resolved: without it the DID would resolve to a document
/// that claims to be another one.
#[test]
fn resolve_external_reports_a_non_conformant_genesis_as_invalid_did_document() {
    let rows: [(&str, Value, &str); 8] = [
        (
            "no @context",
            genesis_with(|g| {
                g.as_object_mut().expect("an object").remove("@context");
            }),
            "`@context` does not exist",
        ),
        (
            "service is an object",
            genesis_with(|g| g["service"] = g["service"][0].clone()),
            "`service` was expected to be type `Array`",
        ),
        (
            "verification method without id",
            genesis_with(|g| {
                g["verificationMethod"][0]
                    .as_object_mut()
                    .expect("an object")
                    .remove("id");
            }),
            "`id` does not exist",
        ),
        (
            "id is not a did:btcr2 identifier",
            genesis_with(|g| g["id"] = json!("https://example.com/x")),
            "DID must start with `did:`",
        ),
        (
            "id is another x1 DID",
            genesis_with(|g| g["id"] = json!(OTHER_X1_DID)),
            "not the DID",
        ),
        (
            "id is another k1 DID",
            genesis_with(|g| g["id"] = json!(OTHER_K1_DID)),
            "not the DID",
        ),
        (
            "controller is not DID syntax",
            genesis_with(|g| g["controller"] = json!("alice")),
            "controller `alice` does not conform to DID syntax",
        ),
        ("not an object", json!(5), "is not a JSON object"),
    ];
    for (name, genesis, word) in rows {
        let did = x1_did_over(&genesis);
        let result = resolve_genesis(&did, genesis);
        let Err(e) = result else {
            panic!("{name}: expected InvalidDidDocument, got {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        let detail = e.rendered_detail();
        for summary in [
            "DID:BTCR2 error",
            "DID Encoding error",
            "Error parsing JSON value",
            "Error parsing JSON document",
        ] {
            assert!(
                !detail.contains(summary),
                "{name}: the detail carries a wrapper's summary: {detail}"
            );
        }
        assert_eq!(
            detail.matches(word).count(),
            1,
            "{name}: the cause appears once: {detail}"
        );
    }
}

/// resolve.md:136 parses each beacon `serviceEndpoint` as a Beacon
/// Address and names no error for one that does not parse. On the
/// genesis path the endpoint is committed document content, as at :95,
/// so it is `INVALID_DID_DOCUMENT`, and the detail carries the address
/// error.
#[test]
fn resolve_external_reports_a_genesis_beacon_endpoint_that_is_not_a_beacon_address_as_invalid_did_document()
 {
    let rows: [(&str, Value, &[&str]); 2] = [
        (
            "not an address",
            genesis_with(|g| g["service"][0]["serviceEndpoint"] = json!("bitcoin:notanaddress")),
            &["invalid Bitcoin address", "checksum"],
        ),
        (
            "a mainnet address on a regtest DID",
            genesis_with(|g| {
                g["service"][0]["serviceEndpoint"] =
                    json!("bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT")
            }),
            &[
                "invalid Bitcoin address",
                "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
                "regtest",
            ],
        ),
    ];
    for (name, genesis, words) in rows {
        let did = x1_did_over(&genesis);
        let result = resolve_genesis(&did, genesis);
        let Err(e) = result else {
            panic!("{name}: expected InvalidDidDocument, got {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        let detail = e.rendered_detail();
        for word in words {
            assert!(detail.contains(word), "{name}: {word} in {detail}");
        }
    }
}

/// resolve.md:86 before :101: a `genesisDocument` whose hash is not the
/// DID's genesis bytes is `INVALID_OPTIONS`, judged by its hash before
/// anything reads its shape or structure, although each document below
/// would also fail them.
#[test]
fn resolve_external_judges_the_genesis_hash_before_its_structure() {
    let intact = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&intact);
    resolve_genesis(&did, intact).expect("the DID commits to the intact genesis document");

    let broken = genesis_with(|g| {
        g.as_object_mut().expect("an object").remove("@context");
    });
    assert!(
        IntermediateDocument::from_json_value(broken.clone(), Network::Regtest).is_err(),
        "the relayed document also fails the structure checks"
    );
    for (name, relayed) in [("not an object", json!(5)), ("no @context", broken)] {
        let result = resolve_genesis(&did, relayed);
        let Err(e) = result else {
            panic!("{name}: expected InvalidOptions, got {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidOptions, "{e:?}");
        let detail = e.detail();
        assert!(detail.contains("genesisDocument"), "{name}: {detail}");
    }
}

/// A genesis document whose `id` names another DID still hashes to an x1
/// DID of its own. Creation refuses to mint it and resolution refuses to
/// return it, both as `INVALID_DID_DOCUMENT` naming the two identifiers;
/// otherwise the minted DID would resolve to a document that claims to be
/// the other DID. The placeholder genesis it is edited from mints and
/// resolves, with the DID as its `id`.
#[test]
fn a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve() {
    let intact = genesis_with_placeholder_in_an_endpoint();
    let intermediate = IntermediateDocument::from_json_value(intact.clone(), Network::Regtest)
        .expect("the genesis document is structurally valid");
    let (did, created) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("the placeholder genesis mints an x1 DID");
    assert_eq!(created.fields.id, did);
    let resolved = resolve_genesis(&did, intact).expect("the placeholder genesis resolves");
    assert_eq!(resolved.fields.id, did);

    for other in [OTHER_X1_DID, OTHER_K1_DID] {
        let mut named = genesis_with_placeholder_in_an_endpoint();
        named["id"] = json!(other);
        let intermediate = IntermediateDocument::from_json_value(named.clone(), Network::Regtest)
            .expect("the edited genesis parses as an intermediate document");
        let result =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest));
        let Err(e) = result else {
            panic!(
                "{other}: creation must refuse and return no DID, got {:?}",
                result.map(|(did, _)| did)
            );
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        let detail = e.detail();
        assert!(detail.contains(other), "{other}: {detail}");
        assert!(detail.contains("not the DID"), "{other}: {detail}");

        let minted = x1_did_over(&named);
        let result = resolve_genesis(&minted, named);
        let Err(e) = result else {
            panic!("{other}: resolution must refuse, got {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        let detail = e.detail();
        assert!(detail.contains(other), "{other}: {detail}");
        assert!(detail.contains(minted.encode()), "{other}: {detail}");
    }
}

/// The in-memory `initial_document` shortcut recovers the genesis
/// document by replacing the initial document's own `id` with the
/// placeholder. An initial document built from a DID's genesis document
/// with another DID substituted therefore hashes to the DID's genesis
/// bytes; it is refused by its `id`, as `INVALID_DID_DOCUMENT`. The same
/// genesis document substituted with the DID itself is accepted.
#[test]
fn sidecar_initial_validation_refuses_an_initial_document_whose_id_is_another_did() {
    let genesis = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&genesis);
    let other: Did = OTHER_X1_DID.parse().expect("a valid did:btcr2 identifier");
    let intermediate = IntermediateDocument::from_json_value(genesis, Network::Regtest)
        .expect("the genesis document is structurally valid");
    let shortcut = |initial: InitialDocument| {
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(SidecarData {
                initial_document: Some(initial),
                ..Default::default()
            }),
            ..Default::default()
        };
        InitialDocument::from_did(&did, &resolution_options)
    };

    let own = intermediate
        .clone()
        .into_initial(&did)
        .expect("the genesis document substituted with its own DID");
    let accepted = shortcut(own).expect("an initial document of this DID is accepted");
    assert_eq!(accepted.fields.id, did);

    let substituted = intermediate
        .into_initial(&other)
        .expect("the genesis document substituted with another DID names that DID");
    assert_eq!(
        IntermediateDocument::from_initial(&substituted)
            .expect("the substitution reverses")
            .hash()
            .expect("I-JSON"),
        did.hash_unchecked(),
        "the reversal recovers the genesis document this DID commits to"
    );
    let result = shortcut(substituted);
    let Err(e) = result else {
        panic!("expected InvalidDidDocument, got {result:?}");
    };
    assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
    let detail = e.detail();
    assert!(detail.contains(OTHER_X1_DID), "{detail}");
    assert!(detail.contains(did.encode()), "{detail}");
}

// `sidecar_initial_validation` recomputes the intermediate-document hash from
// the supplied initial document and rejects it when that hash does not equal
// the External `genesisBytes`. Here the bound initial document is correct; the
// only divergence is a deliberately corrupted hash argument (one byte flipped
// in the External genesisBytes), so the failure is isolated to the hash check
// and the error must be `InvalidOptions` (resolve.md:86).
#[test]
fn test_sidecar_initial_validation_hash_mismatch() {
    let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");

    let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
        .parse()
        .unwrap();

    let intermediate =
        IntermediateDocument::from_json_value(other["genesisDocument"].clone(), Network::Regtest)
            .unwrap();
    let initial_doc = intermediate.into_initial(&did).unwrap();

    // Flip one byte of the genuine External genesisBytes so the only thing
    // wrong is the hash passed to validation.
    let mut wrong_bytes = *did.hash_unchecked().as_bytes();
    wrong_bytes[0] ^= 0xff;
    let wrong = Sha256Hash::from(wrong_bytes);

    let result = initial_doc.sidecar_initial_validation(&did, wrong);
    assert!(
        matches!(&result, Err(e) if e.code() == ErrorCode::InvalidOptions),
        "hash mismatch must error InvalidOptions, got: {result:?}"
    );
}

// The sidecar hash-mismatch detail surfaced into
// `didResolutionMetadata` must be a real, human-readable string — never the
// shipped `TODO` placeholder. This test is fixture-free (it builds the initial
// document deterministically via `source_documents`) so the content assertion
// always runs, and it drives the same `hash_bytes != hash` branch by passing a
// deliberately corrupted hash. It asserts the variant (`InvalidOptions`,
// resolve.md:86) and that the detail is non-empty and contains no `TODO`.
#[test]
fn sidecar_initial_validation_mismatch_detail_is_real_and_todo_free() {
    let (did, _vm_id, initial, _document) = source_documents();

    // The genuine intermediate hash of `initial`; flip one byte so the only
    // divergence is the hash argument and the mismatch branch is exercised.
    let mut wrong_bytes = *IntermediateDocument::from_initial(&initial)
        .expect("the initial document reverses to its genesis document")
        .hash()
        .unwrap()
        .as_bytes();
    wrong_bytes[0] ^= 0xff;
    let wrong = Sha256Hash::from(wrong_bytes);

    let result = initial.sidecar_initial_validation(&did, wrong);
    let Err(e) = result else {
        panic!("hash mismatch must error InvalidOptions, got: {result:?}");
    };
    assert_eq!(e.code(), ErrorCode::InvalidOptions, "{e:?}");
    let detail = e.detail();
    assert!(
        !detail.is_empty(),
        "the sidecar mismatch detail must be non-empty"
    );
    assert!(
        !detail.contains("TODO"),
        "the sidecar mismatch detail must not contain the TODO placeholder, got: {detail:?}"
    );
}

/// An external vector's first-update `sourceHash` is the hash of the
/// initial document after `did:btcr2:_` placeholder substitution, not of
/// the sidecar genesis document as shipped. Both halves are asserted: the
/// as-shipped genesis hashes to the DID's genesis bytes, and the
/// substituted initial document hashes to the vector's `sourceHash`.
/// Iterates the external vectors of the test-suite at `19f8d424` that
/// carry an update, read from their in-repository copies, so it never
/// skips and a copy that breaks the recipe fails here by name.
#[test]
fn external_source_hash_is_the_initial_document_after_placeholder_substitution() {
    const EXTERNAL_WITH_UPDATES: &[&str] = &[
        "mutinynet/x1/q425c5wf",
        "mutinynet/x1/q550pp4e",
        "mutinynet/x1/q5cfewep",
        "mutinynet/x1/q5ugrf3w",
        "mutinynet/x1/qkrrp544",
        "regtest/x1/q26jeds9",
        "regtest/x1/qfl7se8f",
    ];
    for id in EXTERNAL_WITH_UPDATES {
        let input = read_vendor_copy(&format!("{id}/resolve/input.json"));
        let did: Did = input["did"]
            .as_str()
            .unwrap_or_else(|| panic!("{id}: `did` is a string"))
            .parse()
            .unwrap_or_else(|e| panic!("{id}: `did` parses: {e}"));
        let sidecar = &input["resolutionOptions"]["sidecar"];
        let genesis = sidecar["genesisDocument"].clone();
        assert!(
            genesis.is_object(),
            "{id}: sidecar carries a genesisDocument object"
        );
        let first_update = Update::from_json_value(sidecar["updates"][0].clone())
            .unwrap_or_else(|e| panic!("{id}: first sidecar update parses: {e}"));

        let intermediate =
            IntermediateDocument::from_json_value(genesis, did.components().network())
                .unwrap_or_else(|e| panic!("{id}: genesisDocument parses: {e}"));
        assert_eq!(
            intermediate.hash().unwrap(),
            did.hash_unchecked(),
            "{id}: as-shipped genesis hashes to the DID's genesis bytes"
        );
        assert_ne!(
            intermediate.hash().unwrap(),
            first_update.source_hash,
            "{id}: sourceHash is NOT the hash of the as-shipped genesis document"
        );

        let initial = intermediate
            .into_initial(&did)
            .unwrap_or_else(|e| panic!("{id}: into_initial succeeds: {e}"));
        assert_eq!(
            initial.hash().unwrap(),
            first_update.source_hash,
            "{id}: sourceHash is the hash AFTER did:btcr2:_ -> DID substitution"
        );
    }
}

// When `from_did` is given no sidecar genesis source at all, it
// cannot build the Genesis Document and, with no CAS to retrieve it from,
// names that outcome MISSING_GENESIS_DOCUMENT, as resolve.md:87 does for
// a Genesis Document not available from CAS (`Document::resolve` instead
// asks the caller for the content `genesis_bytes` names). It must return
// the typed `ErrorCode::MissingGenesisDocument` rather than panicking — a
// remote-published External DID with no sidecar genesis cannot crash the
// resolver. Its detail names the condition in the spec's terms, not this
// crate's API.
#[test]
fn external_genesis_without_sidecar_is_missing_genesis_document() {
    let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
        .parse()
        .unwrap();

    // No sidecar genesis document supplied → the `.and_then` chain yields
    // None and the not-found branch fires.
    let resolution_options = ResolutionOptions::default();

    let result = InitialDocument::from_did(&did, &resolution_options);
    let err = result.expect_err("an x1 DID with no genesis source is refused");
    assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
    assert_eq!(err.detail(), genesis_not_available_detail(&did));
}

// An x1 sidecar whose genesisDocument carries an empty `service` array
// resolves: the spec lists `service` among the properties a DID document
// "can optionally include" (did-btcr2/src/data-structures.md:64-71). The
// initial document is the genesis with the placeholder replaced, and it
// declares no beacon.
#[test]
fn resolve_external_accepts_a_genesis_with_no_beacon_service() {
    let raw = include_str!("../../../fixtures/spec-form/sidecar-empty-service-genesis.json");
    let value: Value = serde_json::from_str(raw).unwrap();

    // Staging check: the empty-service genesis parses as an intermediate
    // document, and the DID below commits to it.
    let intermediate =
        IntermediateDocument::from_json_value(value["genesisDocument"].clone(), Network::Regtest);
    assert!(
        intermediate.is_ok(),
        "empty-service genesis must parse as an intermediate document, got: {intermediate:?}"
    );
    // The DID that commits to THIS genesis document, so the shipped-hash
    // check `resolve_external` runs first passes.
    let did: Did = DidComponents::new(
        DidVersion::One,
        Network::Regtest,
        IdType::External(intermediate.expect("parsed above").hash().unwrap()),
    )
    .expect("regtest is a valid network")
    .try_into()
    .expect("an external id type encodes to a valid DID");

    // Drive the production serde/CLI sidecar path: a `SidecarData` deserialized
    // from the wire form leaves `initial_document` None and fills
    // `genesis_document`, so `resolve_external` bridges it via `into_initial`.
    let sidecar = SidecarData::from_json_value(value).unwrap();
    assert!(sidecar.genesis_document.is_some());
    let resolution_options = ResolutionOptions {
        sidecar_data: Some(sidecar),
        ..Default::default()
    };

    let hash = did.hash_unchecked();
    let initial = InitialDocument::resolve_external(&did, hash, &resolution_options)
        .expect("a genesis with no beacon service resolves");
    assert_eq!(initial.fields.id, did);
    assert!(initial.fields.service.is_empty());
}

// The `create --external` path shares the same into_initial bridge as the
// resolve/sidecar path above: an externally-authored genesis with an empty
// `service` array creates the DID that commits to it, with no beacon.
#[test]
fn from_external_intermediate_accepts_a_genesis_with_no_beacon_service() {
    let raw = include_str!("../../../fixtures/spec-form/sidecar-empty-service-genesis.json");
    let value: Value = serde_json::from_str(raw).unwrap();

    let intermediate =
        IntermediateDocument::from_json_value(value["genesisDocument"].clone(), Network::Regtest)
            .expect("the empty-service genesis parses as an intermediate document");
    let expected: Did = DidComponents::new(
        DidVersion::One,
        Network::Regtest,
        IdType::External(intermediate.hash().unwrap()),
    )
    .expect("regtest is a valid network")
    .try_into()
    .expect("an external id type encodes to a valid DID");

    let (did, initial) =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
            .expect("a genesis with no beacon service creates a DID");
    assert_eq!(did, expected);
    assert_eq!(initial.fields.id, expected);
    assert_eq!(Document::from(initial).beacons().count(), 0);
}

/// An intermediate under the size bound that placeholder substitution
/// pushes past it: each `did:btcr2:_` (11 bytes) becomes the full x1 DID.
fn substitution_pushed_intermediate() -> (Value, IntermediateDocument) {
    let (genesis, intermediate) = padded_intermediate(json!(DID_PLACEHOLDER.repeat(5000)));
    assert!(crate::limits::jcs_len(&genesis) < crate::limits::MAX_DOCUMENT_BYTES);
    (genesis, intermediate)
}

fn expect_invalid_did_document(result: Result<InitialDocument, Btcr2Error>) -> String {
    let err = result.expect_err("the genesis is past a document bound");
    let details = err.problem_details();
    assert_eq!(
        details["type"], "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
        "{err:?}"
    );
    details["detail"]
        .as_str()
        .expect("detail is a string")
        .to_owned()
}

#[test]
fn from_did_rejects_an_external_genesis_past_the_size_bound_before_substitution() {
    let (genesis, intermediate) = oversized_intermediate();
    let did = x1_did_for(&intermediate);
    let msg = expect_invalid_did_document(resolve_genesis(&did, genesis));
    assert!(msg.contains("before placeholder substitution"), "{msg}");
    assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
}

#[test]
fn from_did_rejects_an_external_genesis_that_substitution_pushes_past_the_size_bound() {
    let (genesis, intermediate) = substitution_pushed_intermediate();
    let did = x1_did_for(&intermediate);
    let msg = expect_invalid_did_document(resolve_genesis(&did, genesis));
    assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
    assert!(!msg.contains("before placeholder substitution"), "{msg}");
}

/// A shipped genesis that is both oversized and has a hash other than the
/// DID's genesis bytes is `INVALID_OPTIONS` (resolve.md:86): the hash is
/// judged first.
#[test]
fn from_did_judges_the_genesis_hash_before_the_size_bound() {
    let small = IntermediateDocument::from_json_value(
        genesis_with_placeholder_in_an_endpoint(),
        Network::Regtest,
    )
    .expect("the genesis document is structurally valid");
    let (did, _) = InitialDocument::from_external_intermediate(small, None, Some(Network::Regtest))
        .expect("the small genesis mints an x1 DID");
    let (oversized, _) = oversized_intermediate();
    let err = resolve_genesis(&did, oversized).expect_err("the genesis does not match");
    let details = err.problem_details();
    let kind = details["type"].as_str().expect("type is a string");
    assert!(kind.ends_with("#INVALID_OPTIONS"), "{kind}");
}

#[test]
fn from_external_intermediate_refuses_a_genesis_past_the_size_bound() {
    let (_, intermediate) = oversized_intermediate();
    let result =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest));
    let Err(e) = result else {
        panic!(
            "expected InvalidDidDocument and no DID, got {:?}",
            result.map(|(did, _)| did)
        );
    };
    assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
    let msg = e.detail();
    assert!(msg.contains("before placeholder substitution"), "{msg}");
}

#[test]
fn from_external_intermediate_refuses_a_genesis_that_substitution_pushes_past_the_size_bound() {
    let (_, intermediate) = substitution_pushed_intermediate();
    let result =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest));
    let Err(e) = result else {
        panic!(
            "expected InvalidDidDocument and no DID, got {:?}",
            result.map(|(did, _)| did)
        );
    };
    assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
    crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&e);
    let msg = e.rendered_detail();
    assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
}

#[test]
fn from_external_intermediate_refuses_a_genesis_past_the_depth_bound() {
    // 65 nested objects inside one member: small in bytes, within
    // serde_json's parse limit, one level past the depth bound.
    let mut nested = json!({});
    for _ in 1..65 {
        nested = json!({ "a": nested });
    }
    let (_, intermediate) = padded_intermediate(nested);
    let result =
        InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest));
    let Err(e) = result else {
        panic!(
            "expected InvalidDidDocument and no DID, got {:?}",
            result.map(|(did, _)| did)
        );
    };
    assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
    crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&e);
    let msg = e.rendered_detail();
    assert!(msg.contains("deeper than 64"), "{msg}");
}

/// The genesis source of an x1 DID whose sidecar has no genesis document
/// is its `genesis_bytes`, for the resolver to ask the caller for.
#[test]
fn genesis_for_resolve_defers_an_x1_genesis_the_sidecar_lacks() {
    let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
    for options in [ResolutionOptions::default(), content_round_options()] {
        match InitialDocument::genesis_for_resolve(&did, &options) {
            Ok(GenesisSource::Pending(hash)) => assert_eq!(hash, did.hash_unchecked()),
            other => panic!("expected the genesis hash, got {other:?}"),
        }
    }
}

/// A k1 genesis document and an x1 one in the sidecar are established
/// now, the same document `from_did` returns; a sidecar genesis that
/// fails is the same error from both.
#[test]
fn genesis_for_resolve_establishes_a_k1_and_a_sidecar_genesis() {
    let k1: Did = OTHER_K1_DID.parse().expect("a well-formed k1 DID parses");
    let options = ResolutionOptions::default();
    match InitialDocument::genesis_for_resolve(&k1, &options) {
        Ok(GenesisSource::Established(doc)) => assert_eq!(
            doc,
            InitialDocument::from_did(&k1, &options).expect("a k1 DID generates its genesis")
        ),
        other => panic!("expected an established k1 genesis, got {other:?}"),
    }

    let genesis = genesis_with_placeholder_in_an_endpoint();
    let did = x1_did_over(&genesis);
    let options = sidecar_genesis_options(genesis);
    match InitialDocument::genesis_for_resolve(&did, &options) {
        Ok(GenesisSource::Established(doc)) => assert_eq!(
            doc,
            InitialDocument::from_did(&did, &options).expect("the sidecar genesis resolves")
        ),
        other => panic!("expected an established x1 genesis, got {other:?}"),
    }

    let tampered = genesis_with(|g| g["service"][1]["serviceEndpoint"] = json!("x"));
    let options = sidecar_genesis_options(tampered);
    let deferred = match InitialDocument::genesis_for_resolve(&did, &options) {
        Err(e) => e,
        Ok(source) => panic!("expected InvalidOptions, got {source:?}"),
    };
    let now = InitialDocument::from_did(&did, &options).expect_err("the genesis differs");
    assert_eq!(deferred.code(), ErrorCode::InvalidOptions, "{deferred:?}");
    assert_same_error(&deferred, &now);
}

/// the deterministically generated genesis document is
/// spec-conformant on `@context`/`controller`, matching the migrated
/// test-suite resolve vectors (the interop oracle) and the
/// `key-based-initial-did-document-template.hbs` template:
///   (a) `@context` is exactly
///       `["https://www.w3.org/ns/did/v1.1","https://btcr2.dev/context/v1"]`,
///   (b) there is NO top-level `controller` key, and
///   (c) the per-verification-method `controller` is still present as a
///       string.
#[test]
fn deterministically_generate() {
    let secp = Secp256k1::new();
    let public_key = source_secret_key().as_inner().public_key(&secp);
    let did: Did = DidComponents::new(
        DidVersion::One,
        Network::Mutinynet,
        IdType::from(public_key),
    )
    .expect("mutinynet is a valid network")
    .try_into()
    .expect("version 1, mutinynet and a key id type encode to a valid DID");

    // Render the key-based template and parse it here rather than through
    // a shared fixture, so a rendered template that does not parse as a
    // conformant DID document fails this test.
    let document = match InitialDocument::from_did(&did, &ResolutionOptions::default()) {
        Ok(initial) => Document::from(initial),
        Err(e) => panic!("the rendered key-based template is not a conformant document: {e}"),
    };
    let json: Value = serde_json::from_str(
        &serde_json::to_string(document.as_ref()).expect("genesis document serializes to JSON"),
    )
    .expect("serialized genesis document parses as JSON value");

    // (a) @context is the exact two-element spec array, in order.
    assert_eq!(
        json["@context"],
        serde_json::json!([
            "https://www.w3.org/ns/did/v1.1",
            "https://btcr2.dev/context/v1"
        ]),
        "genesis @context must match the migrated resolve vectors"
    );

    // (b) no top-level controller (the .hbs template and vectors omit it).
    assert!(
        json.get("controller").is_none(),
        "genesis document must NOT emit a top-level controller"
    );

    // (c) the per-VM controller stays, and is a string (not an array).
    assert!(
        json["verificationMethod"][0]["controller"].is_string(),
        "the per-verification-method controller must remain a string"
    );
}
