//! The beacons a document declares: the three a key-based DID starts with, and the
//! form in which a service id is compared.

use super::*;

/// A deterministically-generated key-based document exposes its three
/// default singleton beacons via the read-only public accessors
/// (`Document::beacons()` + `Beacon::id()`/`beacon_type()`/`address()`)
/// without any caller reaching into `pub(crate)` internals.
#[test]
fn beacons_accessor() {
    use crate::beacon::BeaconType;

    let (did, _vm_id, _initial, document) = source_documents();
    let network = did.components().network();

    // `beacons()` borrows the document — it must not consume or clone it.
    let beacons: Vec<&crate::beacon::Beacon> = document.beacons().collect();
    assert_eq!(
        beacons.len(),
        3,
        "generate_beacons emits exactly the 3 default singletons"
    );

    // The document is still usable after iterating — proving `beacons()`
    // is a borrow, not a move.
    let _still_borrowable = document.beacons().count();

    let suffixes = ["initialP2PKH", "initialP2WPKH", "initialP2TR"];
    for (beacon, suffix) in beacons.iter().zip(suffixes) {
        assert!(
            !beacon.id().as_str().is_empty(),
            "beacon id must be non-empty"
        );
        assert!(
            beacon.id().as_str().ends_with(suffix),
            "beacon id {:?} must end with {suffix}",
            beacon.id()
        );
        // Generated ids are absolute, so both forms are the same text.
        assert_eq!(beacon.id().as_str(), beacon.id().to_string());
        assert_eq!(
            beacon.beacon_type(),
            BeaconType::Singleton,
            "default beacons are Singletons"
        );

        // The address borrowed out re-parses as a valid Bitcoin address
        // for the DID's network (round-trip through its string form).
        let addr_str = beacon.address().to_string();
        assert!(!addr_str.is_empty(), "beacon address renders non-empty");
        let reparsed = addr_str
            .parse::<esploda::bitcoin::Address<_>>()
            .expect("beacon address string is a valid Bitcoin address")
            .require_network(
                network
                    .bitcoin_network()
                    .expect("DID network maps to a bitcoin network"),
            );
        assert!(
            reparsed.is_ok(),
            "beacon address must be valid for the DID's network: {addr_str}"
        );
    }
}

/// The key-based DID of the spec's example Initial DID Document renders
/// that document: each Singleton Beacon carries, as a `bitcoin:` URI, the
/// address its service id names (the P2PKH, P2WPKH and P2TR addresses of
/// the genesis key). The literal is
/// did-btcr2/src/example-data/initial-did-document.json; the template's
/// values are listed at did-btcr2/src/operations/resolve.md:105-111.
#[test]
fn the_spec_example_key_based_did_renders_the_spec_initial_document() {
    let did: Did = "did:btcr2:k1q5pxw76fzmq5fttej05clqr2wlg97zrj7897783pngqwa4kvunm538sev7lgu"
        .parse()
        .expect("the spec example DID parses");
    let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("the key-based DID renders its initial document");

    let id = did.encode();
    let key = format!("{id}#initialKey");
    let expected = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1.1",
            "https://btcr2.dev/context/v1"
        ],
        "id": id,
        "verificationMethod": [{
            "id": key,
            "type": "Multikey",
            "controller": id,
            "publicKeyMultibase": "zQ3shUNjnRCnXfg4YCXNCwuR2e4qHTgKo1VoCGLWgFNmnKSD3"
        }],
        "authentication": [key],
        "assertionMethod": [key],
        "capabilityInvocation": [key],
        "capabilityDelegation": [key],
        "service": [
            {
                "id": format!("{id}#initialP2PKH"),
                "type": "SingletonBeacon",
                "serviceEndpoint": "bitcoin:mjze5oaFanSDCAnYCRQ1hC8BP8vcZKPTnq"
            },
            {
                "id": format!("{id}#initialP2WPKH"),
                "type": "SingletonBeacon",
                "serviceEndpoint": "bitcoin:tb1qxyw09dm6xkdyv7xtuwnn5pmnw9g320vylmzn40"
            },
            {
                "id": format!("{id}#initialP2TR"),
                "type": "SingletonBeacon",
                "serviceEndpoint": "bitcoin:tb1p0akugyyvzkwm4tfmu58txwrmfkhr8ysx94e6q3hv5488g9xg9l3qts9xuu"
            }
        ]
    });
    assert_eq!(initial.as_ref(), &expected);
}

/// The generated key-based Mutinynet document of the key `[byte; 32]`,
/// with a `SingletonBeacon` service appended for each id in `extra` (on
/// the document's own P2WPKH address), parsed again.
fn generated_document_with_services(byte: u8, extra: &[&str]) -> (Did, Document) {
    let secp = Secp256k1::new();
    let secret_key = SecretKey::try_from([byte; 32]).expect("a valid secp256k1 secret key");
    let public_key = secret_key.as_inner().public_key(&secp);
    let did: Did = DidComponents::new(
        DidVersion::One,
        Network::Mutinynet,
        IdType::from(public_key),
    )
    .expect("mutinynet is a valid network")
    .try_into()
    .expect("default version + mutinynet + key id type encode to a valid did");
    let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("key-based DID deterministically generates its initial document");
    let mut json = Document::from(initial).json_data;
    let endpoint = json["service"][1]["serviceEndpoint"].clone();
    let services = json["service"].as_array_mut().expect("service is an array");
    for id in extra {
        services.push(serde_json::json!({
            "id": id, "type": "SingletonBeacon", "serviceEndpoint": endpoint
        }));
    }
    let document = Document::from_json_value(json).expect("the extended document is conformant");
    (did, document)
}

/// The one beacon of `document` whose declared id is `declared`.
fn beacon_declared<'d>(document: &'d Document, declared: &str) -> &'d crate::beacon::Beacon {
    let mut found = document.beacons().filter(|b| b.id().as_str() == declared);
    let beacon = found.next().expect("the document declares the id");
    assert!(
        found.next().is_none(),
        "the document declares {declared} once"
    );
    beacon
}

/// A `ServiceId` is compared, hashed and printed in the form resolved
/// against the DID of the document that declared it, and written back in
/// the form the document declared: `#rel` from one DID's document is not
/// `#rel` from another's, and `#dup` in one document and `<did>#dup` in
/// another of the same DID name the same service.
#[test]
fn service_ids_compare_their_resolved_form() {
    use std::collections::HashSet;

    let (did, document) = generated_document_with_services(7, &["#rel"]);
    let rel = beacon_declared(&document, "#rel");
    assert_eq!(rel.id().as_str(), "#rel");
    assert_eq!(rel.id().to_string(), format!("{}#rel", did.encode()));
    assert_eq!(
        rel.clone().into_json()["id"],
        "#rel",
        "the document is written back with the declared id"
    );

    let (did2, document2) = generated_document_with_services(8, &["#rel"]);
    assert_ne!(did.encode(), did2.encode(), "two keys, two DIDs");
    let rel2 = beacon_declared(&document2, "#rel");
    assert_eq!(rel.id().as_str(), rel2.id().as_str());
    assert_ne!(
        rel.id(),
        rel2.id(),
        "#rel of another DID's document is another service"
    );
    let distinct: HashSet<&crate::beacon::ServiceId> = [rel.id(), rel2.id()].into_iter().collect();
    assert_eq!(distinct.len(), 2);

    let full = format!("{}#dup", did.encode());
    let (_, with_relative) = generated_document_with_services(7, &["#dup"]);
    let (_, with_absolute) = generated_document_with_services(7, &[&full]);
    let relative = beacon_declared(&with_relative, "#dup");
    let absolute = beacon_declared(&with_absolute, &full);
    assert_ne!(relative.id().as_str(), absolute.id().as_str());
    assert_eq!(relative.id(), absolute.id());
    let same: HashSet<&crate::beacon::ServiceId> =
        [relative.id(), absolute.id()].into_iter().collect();
    assert_eq!(same.len(), 1, "equal ids hash alike");

    let urn = "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66";
    let (_, with_urn) = generated_document_with_services(7, &[urn]);
    let (_, with_urn2) = generated_document_with_services(8, &[urn]);
    let urn1 = beacon_declared(&with_urn, urn);
    let urn2 = beacon_declared(&with_urn2, urn);
    assert_eq!(
        urn1.id().to_string(),
        urn,
        "an absolute id resolves to itself"
    );
    assert_eq!(
        urn1.id(),
        urn2.id(),
        "one absolute id names one service in any DID's document"
    );
    let one: HashSet<&crate::beacon::ServiceId> = [urn1.id(), urn2.id()].into_iter().collect();
    assert_eq!(one.len(), 1);
}

/// `Document::beacons_with_id` resolves the requested id against the
/// document's DID before comparing and matches exactly otherwise. An id names
/// at most one service of a document.
#[test]
fn beacons_with_id_resolves_the_request_against_the_document_did() {
    let https = "https://example.com/beacon";
    let (did, document) = generated_document_with_services(7, &["#rel", "#dup", https]);
    let (did2, _) = generated_document_with_services(8, &[]);
    let ids = |requested: &str| -> Vec<String> {
        document
            .beacons_with_id(requested)
            .map(|b| b.id().as_str().to_owned())
            .collect()
    };

    let p2wpkh = format!("{}#initialP2WPKH", did.encode());
    assert_eq!(ids("#initialP2WPKH"), [p2wpkh.as_str()]);
    assert_eq!(ids(&p2wpkh), [p2wpkh.as_str()]);
    assert_eq!(ids("#rel"), ["#rel"]);
    assert_eq!(ids(&format!("{}#rel", did.encode())), ["#rel"]);
    assert_eq!(ids("#dup"), ["#dup"]);
    assert_eq!(ids(https), [https]);

    for nothing in [
        "initialP2WPKH".to_owned(),
        "#initialp2wpkh".to_owned(),
        format!("{}#initialP2WPKH", did2.encode()),
        format!("{}/{https}", did.encode()),
    ] {
        assert!(
            ids(&nothing).is_empty(),
            "{nothing} names no service of the document"
        );
    }
}
