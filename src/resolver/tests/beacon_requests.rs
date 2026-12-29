//! Which beacon addresses a round requests: every beacon type alike, one address
//! once, and one address under two types refused.

use super::*;

/// An SMT Beacon's signals are found as a Singleton Beacon's are, from the
/// transactions spending from its address
/// (did-btcr2/src/operations/resolve.md:141): with or without
/// `versionId=1`, the request build gives it the same
/// `/address/{address}/txs` request, grouped under its own type.
#[test]
fn an_smt_beacon_is_requested_like_a_singleton_beacon() {
    let (initial, _v2, _v3) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    for version_id in [None, Some(requested_version(1))] {
        let options = ResolutionOptions {
            version_id,
            ..test_options()
        };
        let mut resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        retype_beacon(&mut resolver, 0, BeaconType::SparseMerkleTree);

        let state = resolver.resolve();
        let Ok(ResolverState::Requests(_, map)) = state else {
            panic!("versionId {version_id:?}: expected a request round, got {state:?}");
        };
        let uris = |ty: BeaconType| -> Vec<String> {
            map[&ty].iter().map(|req| req.uri().to_string()).collect()
        };
        assert_eq!(map.len(), 2, "versionId {version_id:?}: {map:?}");
        assert_eq!(
            uris(BeaconType::SparseMerkleTree),
            vec![format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[0])],
            "versionId {version_id:?}"
        );
        assert_eq!(
            uris(BeaconType::Singleton),
            vec![
                format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[1]),
                format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[2]),
            ],
            "versionId {version_id:?}"
        );
    }
}

/// A CAS Beacon's signals are found as a Singleton Beacon's are, from the
/// transactions spending from its address
/// (did-btcr2/src/operations/resolve.md:141): with or without
/// `versionId=1`, the request build gives it the same
/// `/address/{address}/txs` request, grouped under its own type.
#[test]
fn a_cas_beacon_is_requested_like_a_singleton_beacon() {
    let (initial, _v2, _v3) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    for version_id in [None, Some(requested_version(1))] {
        let options = ResolutionOptions {
            version_id,
            ..test_options()
        };
        let mut resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
        resolver.doc_mut().fields.service[0].ty = BeaconType::Cas;

        let Ok(ResolverState::Requests(_, map)) = resolver.resolve() else {
            panic!("versionId {version_id:?}: expected a request round");
        };
        let uris = |ty: BeaconType| -> Vec<String> {
            map[&ty].iter().map(|req| req.uri().to_string()).collect()
        };
        assert_eq!(map.len(), 2, "versionId {version_id:?}: {map:?}");
        assert_eq!(
            uris(BeaconType::Cas),
            vec![format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[0])],
            "versionId {version_id:?}"
        );
        assert_eq!(
            uris(BeaconType::Singleton),
            vec![
                format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[1]),
                format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[2]),
            ],
            "versionId {version_id:?}"
        );
    }
}

/// A resolver over `initial` whose second beacon is moved onto the first
/// beacon's address, the first typed `first` and the second `second`.
/// Like [`retype_beacon`], this changes the typed `fields` only, so it
/// holds until the first update applies.
fn resolver_sharing_the_first_address(
    initial: InitialDocument,
    options: ResolutionOptions,
    first: BeaconType,
    second: BeaconType,
) -> Resolver {
    let mut resolver = Resolver::new(initial, options).expect("the options are valid");
    let service = &mut resolver.doc_mut().fields.service;
    service[1].descriptor = service[0].descriptor.clone();
    service[0].ty = first;
    service[1].ty = second;
    resolver
}

/// A Beacon Address declared under two beacon types is refused at the
/// request build as `UNSUPPORTED_BEACON`, for every pair of Singleton,
/// CAS and SMT, in either declaration order and with or without
/// `versionId=1`: the specification scans each address
/// once (did-btcr2/src/operations/resolve.md:138) but reads a signal's
/// bytes by the Beacon Type (:151-154), and does not say which type an
/// address two types declare takes.
#[test]
fn a_beacon_address_declared_under_two_beacon_types_is_unsupported() {
    let (initial, _v2, _v3) = chained_two_updates();
    let shared = chain_beacon_addresses(&initial)[0].clone();
    let pairs = [
        (BeaconType::Singleton, BeaconType::Cas),
        (BeaconType::Cas, BeaconType::Singleton),
        (BeaconType::Singleton, BeaconType::SparseMerkleTree),
        (BeaconType::SparseMerkleTree, BeaconType::Singleton),
        (BeaconType::Cas, BeaconType::SparseMerkleTree),
        (BeaconType::SparseMerkleTree, BeaconType::Cas),
    ];
    for (first, second) in pairs {
        for version_id in [None, Some(requested_version(1))] {
            let options = ResolutionOptions {
                version_id,
                ..test_options()
            };
            let resolver =
                resolver_sharing_the_first_address(initial.clone(), options, first, second);
            let err = resolver
                .resolve()
                .expect_err("an address under two beacon types is refused");
            assert_eq!(
                err.code(),
                ErrorCode::UnsupportedBeacon,
                "{first} then {second}, versionId {version_id:?}: {err:?}"
            );
            assert_eq!(
                err.detail(),
                format!(
                    "beacon address {shared} is declared as both {first} and {second}; which type reads its signals is not specified"
                )
            );
        }
    }
}

/// Two beacons of one type at one address read every signal the same
/// way: the address is requested once, under that type, and a signal
/// found there applies.
#[test]
fn two_beacons_of_one_type_at_one_address_are_requested_once_and_resolve() {
    let (initial, v2, _v3) = chained_two_updates();
    let addresses = chain_beacon_addresses(&initial);
    let did = chained_did(&initial);
    let h2 = v2.json_document_hash();
    for ty in [
        BeaconType::Singleton,
        BeaconType::Cas,
        BeaconType::SparseMerkleTree,
    ] {
        let resolver = resolver_sharing_the_first_address(initial.clone(), test_options(), ty, ty);
        let Ok(ResolverState::Requests(_, map)) = resolver.resolve() else {
            panic!("{ty}: expected a request round");
        };
        let uris: Vec<String> = map[&ty].iter().map(|req| req.uri().to_string()).collect();
        let shared = format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[0]);
        assert_eq!(
            uris.iter().filter(|uri| **uri == shared).count(),
            1,
            "{ty}: the shared address is requested once: {map:?}"
        );
        assert_eq!(
            map.values().flatten().count(),
            2,
            "{ty}: the shared address and the third beacon: {map:?}"
        );

        // A Singleton signal carries v2's hash; a CAS signal carries the
        // hash of a sidecar announcement naming v2 for the DID; an SMT
        // signal carries the root of a tree whose sidecar proof names v2
        // for the DID.
        let (signal_bytes, cas_updates, smt_proofs) = match ty {
            BeaconType::Singleton => (h2, None, None),
            BeaconType::Cas => {
                let announcement = announcement_naming(&did, h2);
                (
                    announcement.json_document_hash(),
                    Some(vec![announcement]),
                    None,
                )
            }
            BeaconType::SparseMerkleTree => {
                let tree = honest_cohort(&initial.fields.id, Some(h2.as_bytes()));
                (
                    tree.root_hash(),
                    None,
                    Some(vec![tree.smt_proof(&initial.fields.id)]),
                )
            }
        };
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(
                None,
                vec![v2.clone()],
                cas_updates,
                smt_proofs,
            )),
            ..test_options()
        };
        let resolver = resolver_sharing_the_first_address(initial.clone(), options, ty, ty);
        let histories = HashMap::from([(
            addresses[0].clone(),
            vec![confirmed_signal_tx(
                signal_bytes,
                100,
                1_700_000_100,
                0x51,
                &addresses[0],
            )],
        )]);
        let (result, rounds) =
            drive_histories_answering_content(resolver, histories, &HashMap::new());
        assert!(rounds.is_empty(), "{ty}: no content round: {rounds:?}");
        let result = result.unwrap_or_else(|e| panic!("{ty}: v2 applies: {e:?}"));
        assert_eq!(result.document_metadata.version_id.get(), 2, "{ty}");
    }
}
