//! Process SMT Beacon: which proof of the sidecar answers a root, whether it
//! verifies, and what it announces.

use super::*;
use crate::smt::SmtProofError;
use crate::test_support::smt::{
    Injection, malformed_proofs, proofs_whose_id_does_not_decode, with_id,
};

/// What the SMT signal carrying `root` announces for the DID of
/// `resolver`, its error reduced to code and detail so outcomes compare.
fn smt_outcome(
    resolver: &mut Resolver,
    root: Sha256Hash,
) -> Result<Announced, (ErrorCode, String)> {
    let signal = beacon_signal(resolver, BeaconType::SparseMerkleTree, root);
    resolver
        .announced_update(&signal, &qgpakaw4_did(), &HashMap::new())
        .map_err(|e| (e.code(), e.detail().to_owned()))
}

/// The root an SMT Proof's JSON names in its `id`, as Signal Bytes.
fn proof_root(proof: &serde_json::Value) -> Sha256Hash {
    let parsed = SmtProof::from_json_value(proof.clone()).expect("a test SMT Proof parses");
    Sha256Hash::try_from(parsed.id().to_vec()).expect("a test SMT Proof's id is 32 bytes")
}

/// An SMT Beacon Signal whose root has no SMT Proof in the sidecar is
/// `MISSING_UPDATE_DATA` naming the root, in both walks
/// (did-btcr2/src/operations/resolve.md:179).
#[test]
fn an_smt_root_with_no_proof_is_missing_update_data() {
    for final_round in [true, false] {
        let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let signal = beacon_signal(
            &resolver,
            BeaconType::SparseMerkleTree,
            Sha256Hash::from([2u8; 32]),
        );
        let err = resolver
            .process_beacon_signals(&unanswered_pass(vec![signal]), final_round)
            .expect_err("an SMT root with no proof fails");
        assert_eq!(
            err.code(),
            ErrorCode::MissingUpdateData,
            "final_round {final_round}: {err:?}"
        );
        assert_eq!(
            err.detail(),
            format!(
                "smt_root={}: no SMT Proof in the sidecar has this id",
                "02".repeat(32)
            ),
            "final_round {final_round}"
        );
    }
}

/// The proof of an SMT Beacon Signal is never asked of the caller: an SMT
/// Proof is not content-addressed by its own hash, and the spec raises
/// for a missing one (did-btcr2/src/operations/resolve.md:179).
#[test]
fn an_smt_signal_asks_no_content_for_its_proof() {
    let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
    let signal = beacon_signal(
        &resolver,
        BeaconType::SparseMerkleTree,
        Sha256Hash::from([2u8; 32]),
    );
    assert_eq!(resolver.first_content_round(&[signal]), Vec::new());
}

/// With only proofs ignored because their `id` does not decode
/// (did-btcr2/src/operations/resolve.md:80-82), the root has no proof and
/// the detail counts the ignored ones, in the singular for one.
#[test]
fn an_smt_root_whose_proofs_were_ignored_counts_them() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let hex = hex::encode(root.as_bytes());

    let mut one = resolver_with_smt_proofs(vec![with_pad_bit_id(tree.proof(&did))]);
    assert_eq!(one.smt_ignored_proofs, 1);
    assert_eq!(
        smt_outcome(&mut one, root),
        Err((
            ErrorCode::MissingUpdateData,
            format!(
                "smt_root={hex}: no SMT Proof in the sidecar has this id; 1 proof in the sidecar was ignored because its id does not decode"
            )
        ))
    );

    let mut two = resolver_with_smt_proofs(vec![
        with_pad_bit_id(tree.proof(&did)),
        with_pad_bit_id(tree.proof(&external_did(COHORT_SEEDS[0]))),
    ]);
    assert_eq!(two.smt_ignored_proofs, 2);
    assert_eq!(
        smt_outcome(&mut two, root),
        Err((
            ErrorCode::MissingUpdateData,
            format!(
                "smt_root={hex}: no SMT Proof in the sidecar has this id; 2 proofs in the sidecar were ignored because their id does not decode"
            )
        ))
    );
}

/// A proof whose `id` decodes to 31 bytes sits under its own key and
/// never matches a 32-byte root: the signal for the tree's root has no
/// proof, `MISSING_UPDATE_DATA`, not a verification failure.
#[test]
fn a_proof_whose_id_is_not_32_bytes_never_matches_a_root() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let short = with_id(tree.proof(&did), &root.as_bytes()[..31]);
    let mut resolver = resolver_with_smt_proofs(vec![short]);
    assert_eq!(
        resolver
            .smt_lookup_table
            .keys()
            .map(Vec::len)
            .collect::<Vec<_>>(),
        [31],
        "the proof is kept under its 31-byte id"
    );
    assert_eq!(
        smt_outcome(&mut resolver, root),
        Err((
            ErrorCode::MissingUpdateData,
            format!(
                "smt_root={}: no SMT Proof in the sidecar has this id",
                hex::encode(root.as_bytes())
            )
        ))
    );
}

/// A verified SMT Proof with an `updateId` announces its decoded
/// `updateId` as the update hash (did-btcr2/src/operations/resolve.md:181);
/// an update the table lacks is collected by the walk.
#[test]
fn an_smt_proof_with_an_update_id_announces_the_decoded_update_id() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
    let update_hash = Sha256Hash::from(HONEST_UPDATE_ID);
    assert_eq!(
        smt_outcome(&mut resolver, root),
        Ok(Announced::Update(update_hash))
    );

    let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
    let tuples = resolver
        .process_beacon_signals(&unanswered_pass(vec![signal]), false)
        .expect("the walk collects the announced update");
    let Tuples::NeedUpdates(round) = &tuples else {
        panic!("expected the announced update collected, got {tuples:?}");
    };
    assert_eq!(round, &vec![update_hash]);
}

/// A verified SMT Proof without an `updateId`, with a nonce or without
/// either, announces no update (did-btcr2/src/operations/resolve.md:181):
/// the walk builds no tuple.
#[test]
fn an_smt_proof_without_an_update_id_announces_no_update() {
    let did = qgpakaw4_did();
    let leaves: [(&str, Option<&[u8]>); 2] =
        [("nonce only", Some(&HONEST_NONCE)), ("empty leaf", None)];
    for (leaf, nonce) in leaves {
        let tree = Tree::cohort(&did, nonce, None);
        let root = tree.root_hash();
        let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
        assert_eq!(
            smt_outcome(&mut resolver, root),
            Ok(Announced::Nothing),
            "{leaf}"
        );

        let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
        let tuples = resolver
            .process_beacon_signals(&unanswered_pass(vec![signal]), true)
            .expect("a signal announcing nothing builds");
        let Tuples::Built(built) = &tuples else {
            panic!("{leaf}: expected built tuples, got {tuples:?}");
        };
        assert!(built.is_empty(), "{leaf}: no tuple");
    }
}

/// The only SMT Proof under a root, failing verification for the DID, is
/// `INVALID_SIGNAL_DATA` (did-btcr2/src/operations/resolve.md:181) with
/// the verifier's failure as the cause: each injected fault under its own
/// root, and another cohort member's proof under the tree's root.
#[test]
fn an_smt_proof_that_does_not_verify_is_invalid_signal_data() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    /// Whether a verification failure is the one a case expects.
    type ExpectedCause = fn(&SmtVerifyError) -> bool;
    let cases: [(&str, serde_json::Value, ExpectedCause); 6] = [
        (
            "a long sibling",
            tree.injected_proof(&did, Injection::LongSibling),
            |e| matches!(e, SmtVerifyError::HashLength { .. }),
        ),
        (
            "an extra hash",
            tree.injected_proof(&did, Injection::ExtraHash),
            |e| matches!(e, SmtVerifyError::Count { .. }),
        ),
        (
            "an uncollapsed cached zero",
            tree.injected_proof(&did, Injection::UncollapsedCachedZero),
            |e| matches!(e, SmtVerifyError::UncollapsedCachedZero { .. }),
        ),
        (
            "a long collapsed",
            tree.injected_proof(&did, Injection::LongCollapsed),
            |e| matches!(e, SmtVerifyError::CollapsedLength { len: 33 }),
        ),
        (
            "a 31-byte updateId",
            tree.injected_proof(&did, Injection::UpdateIdLength(31)),
            |e| matches!(e, SmtVerifyError::UpdateIdLength { len: 31 }),
        ),
        (
            "another member's proof",
            tree.proof(&external_did(COHORT_SEEDS[0])),
            |e| matches!(e, SmtVerifyError::RootMismatch),
        ),
    ];
    for (case, proof, expected) in cases {
        let root = proof_root(&proof);
        let mut resolver = resolver_with_smt_proofs(vec![proof]);
        let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
        let err = resolver
            .announced_update(&signal, &did, &HashMap::new())
            .expect_err("a proof that does not verify fails");
        assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{case}: {err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "smt_root={}: the SMT Proof for this root does not verify for {}",
                hex::encode(root.as_bytes()),
                did.encode()
            ),
            "{case}"
        );
        let cause = assert_keeps_cause::<SmtVerifyError>(&err);
        assert!(expected(cause), "{case}: unexpected cause {cause:?}");
    }
}

/// An `smtProofs` entry whose `id` does not decode cannot be found under
/// any root (did-btcr2/src/operations/resolve.md:80-82), so the resolver
/// ignores it: alone it leaves the signal's root with no proof,
/// `MISSING_UPDATE_DATA` with the entry counted, and beside the DID's
/// proof, in either order, it changes nothing.
#[test]
fn an_smt_proof_whose_id_does_not_decode_is_ignored() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let honest = tree.proof(&did);
    for (name, entry) in proofs_whose_id_does_not_decode(&honest) {
        assert_eq!(
            smt_outcome(&mut resolver_with_smt_proofs(vec![entry.clone()]), root),
            Err((
                ErrorCode::MissingUpdateData,
                format!(
                    "smt_root={}: no SMT Proof in the sidecar has this id; 1 proof in the sidecar was ignored because its id does not decode",
                    hex::encode(root.as_bytes())
                )
            )),
            "{name}: alone"
        );
        for proofs in [
            vec![entry.clone(), honest.clone()],
            vec![honest.clone(), entry],
        ] {
            assert_eq!(
                smt_outcome(&mut resolver_with_smt_proofs(proofs.clone()), root),
                Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
                "{name}: beside the DID's proof: {proofs:?}"
            );
        }
    }
}

/// A proof whose `id` decodes to the signal's root and that has another
/// fault is a proof under that root that does not verify:
/// `INVALID_SIGNAL_DATA` (did-btcr2/src/operations/resolve.md:181) with
/// the fault as the cause. Beside another proof that does not verify, it
/// is counted and the first one's failure is the cause.
#[test]
fn a_malformed_smt_proof_is_invalid_signal_data_when_signalled() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let hex = hex::encode(root.as_bytes());
    let other = tree.proof(&external_did(COHORT_SEEDS[0]));
    let malformed = malformed_proofs(&tree.proof(&did));
    let not_base64url = malformed
        .iter()
        .filter(|(_, _, fault)| {
            matches!(
                fault,
                SmtProofError::NotBase64url { .. } | SmtProofError::HashNotBase64url { .. }
            )
        })
        .count();
    assert_eq!(not_base64url, 4 * 3, "four members, three forms each");
    let refusal = |proofs: Vec<serde_json::Value>| {
        let mut resolver = resolver_with_smt_proofs(proofs);
        let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
        resolver.announced_update(&signal, &did, &HashMap::new())
    };
    for (name, proof, fault) in malformed {
        let Err(err) = refusal(vec![proof.clone()]) else {
            panic!("{name}: the only proof under the root is malformed");
        };
        assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{name}: {err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "smt_root={hex}: the SMT Proof for this root does not verify for {}",
                did.encode()
            ),
            "{name}"
        );
        assert_eq!(assert_keeps_cause::<SmtProofError>(&err), &fault, "{name}");

        let counted = format!(
            "smt_root={hex}: none of the 2 SMT Proofs for this root verifies for {}; the first fails",
            did.encode()
        );
        let Err(err) = refusal(vec![proof.clone(), other.clone()]) else {
            panic!("{name}: neither proof verifies");
        };
        assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{name}: {err:?}");
        assert_eq!(err.detail(), counted, "{name}");
        assert_eq!(assert_keeps_cause::<SmtProofError>(&err), &fault, "{name}");

        let Err(err) = refusal(vec![other.clone(), proof]) else {
            panic!("{name}: neither proof verifies");
        };
        assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{name}: {err:?}");
        assert_eq!(err.detail(), counted, "{name}");
        assert_eq!(
            assert_keeps_cause::<SmtVerifyError>(&err),
            &SmtVerifyError::RootMismatch,
            "{name}"
        );
    }
}

/// A malformed proof under the signal's root does not stop the DID's own
/// proof beside it, in either order
/// (did-btcr2/src/operations/resolve.md:64).
#[test]
fn a_malformed_smt_proof_beside_a_verifying_one_has_no_effect() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let honest = tree.proof(&did);
    for (name, proof, _) in malformed_proofs(&honest) {
        for (order, proofs) in [
            ("before", vec![proof.clone(), honest.clone()]),
            ("after", vec![honest.clone(), proof]),
        ] {
            assert_eq!(
                smt_outcome(&mut resolver_with_smt_proofs(proofs), tree.root_hash()),
                Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
                "{name}: {order} the DID's proof"
            );
        }
    }
}

/// A malformed proof under a root no signal carries has no effect
/// (did-btcr2/src/operations/resolve.md:64): the signalled root's proof
/// announces its update, and a signalled root with no proof is
/// `MISSING_UPDATE_DATA` with nothing counted as ignored.
#[test]
fn a_malformed_smt_proof_under_another_root_has_no_effect() {
    let did = qgpakaw4_did();
    let signalled = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let elsewhere = honest_cohort(&did, Some(&[0x0c; 32]));
    let root = signalled.root_hash();
    assert_ne!(root, elsewhere.root_hash());
    for (name, proof, _) in malformed_proofs(&elsewhere.proof(&did)) {
        let mut resolver = resolver_with_smt_proofs(vec![proof.clone(), signalled.proof(&did)]);
        assert_eq!(
            smt_outcome(&mut resolver, root),
            Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
            "{name}"
        );
        assert_eq!(
            smt_outcome(&mut resolver_with_smt_proofs(vec![proof]), root),
            Err((ErrorCode::MissingUpdateData, no_smt_proof_detail(root))),
            "{name}: no proof under the signalled root"
        );
    }
}

/// Another cohort member's proof under the root does not verify for the
/// DID and has no effect (did-btcr2/src/operations/resolve.md:64): beside
/// the DID's proof, in either order, the DID's update is announced.
#[test]
fn proofs_for_other_cohort_members_under_the_root_do_not_change_the_result() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let honest = tree.proof(&did);
    let other = tree.proof(&external_did(COHORT_SEEDS[0]));
    for (order, proofs) in [
        ("honest first", vec![honest.clone(), other.clone()]),
        ("other first", vec![other, honest]),
    ] {
        let mut resolver = resolver_with_smt_proofs(proofs);
        assert_eq!(
            smt_outcome(&mut resolver, root),
            Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
            "{order}"
        );
    }
}

/// The `updateId`-only rewrite of the DID's proof verifies under the same
/// root (did-btcr2/src/algorithms.md:187) and announces another update:
/// beside the honest proof it is `INVALID_SIGNAL_DATA` in either order,
/// for a leaf with a nonce and an `updateId`, for a nonce-only leaf and
/// for an empty leaf.
#[test]
fn an_update_id_only_rewrite_beside_the_proof_is_invalid_signal_data_in_either_order() {
    let did = qgpakaw4_did();
    let leaves = [
        (
            "nonce and updateId",
            Some(HONEST_NONCE.as_slice()),
            Some(HONEST_UPDATE_ID.as_slice()),
        ),
        ("nonce only", Some(HONEST_NONCE.as_slice()), None),
        ("empty", None, None),
    ];
    for (leaf, nonce, update_id) in leaves {
        let tree = Tree::cohort(&did, nonce, update_id);
        let root = tree.root_hash();
        let honest = tree.proof(&did);
        let rewrite = update_id_only_rewrite(&tree.smt_proof(&did));
        let expected = Err((
            ErrorCode::InvalidSignalData,
            format!(
                "smt_root={}: the SMT Proofs for this root that verify for {} announce different updates",
                hex::encode(root.as_bytes()),
                did.encode()
            ),
        ));
        let outcomes: Vec<_> = [vec![honest.clone(), rewrite.clone()], vec![rewrite, honest]]
            .into_iter()
            .map(|proofs| smt_outcome(&mut resolver_with_smt_proofs(proofs), root))
            .collect();
        assert_eq!(outcomes[0], expected, "{leaf}: honest first");
        assert_eq!(outcomes[1], expected, "{leaf}: rewrite first");
    }
}

/// The same SMT Proof twice under a root agrees with itself: its update
/// is announced.
#[test]
fn the_same_smt_proof_twice_announces_its_update() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did), tree.proof(&did)]);
    assert_eq!(
        smt_outcome(&mut resolver, tree.root_hash()),
        Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID)))
    );
}

/// The test-support helper that judges a sidecar's SMT Proofs for a root
/// decides as the resolver does when it meets an SMT signal for that root
/// (`announced_update`, not only the shared lookup): a verifying proof,
/// no proof, a pad-bit `id` only, only a failing proof, and verifying
/// proofs that disagree.
#[test]
fn the_test_support_smt_shim_decides_as_the_resolver_does() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let proof = tree.proof(&did);
    let announced = Ok(Some(Sha256Hash::from(HONEST_UPDATE_ID)));
    let cases: [(&str, Vec<serde_json::Value>, Result<_, ErrorCode>); 5] = [
        (
            "a verifying proof with updateId",
            vec![proof.clone()],
            announced,
        ),
        ("no proof", vec![], Err(ErrorCode::MissingUpdateData)),
        (
            "a pad-bit id only",
            vec![with_pad_bit_id(proof.clone())],
            Err(ErrorCode::MissingUpdateData),
        ),
        (
            "only a failing proof",
            vec![tree.injected_proof(&did, Injection::ExtraHash)],
            Err(ErrorCode::InvalidSignalData),
        ),
        (
            "verifying proofs that disagree",
            vec![proof, update_id_only_rewrite(&tree.smt_proof(&did))],
            Err(ErrorCode::InvalidSignalData),
        ),
    ];
    for (name, proofs, expected) in cases {
        let shim = crate::test_support::smt::sidecar_smt_announcement(
            &serde_json::json!({ "smtProofs": proofs }),
            root,
            &did,
        );
        let resolver = smt_outcome(&mut resolver_with_smt_proofs(proofs), root)
            .map(|announced| match announced {
                Announced::Update(update_hash) => Some(update_hash),
                Announced::Nothing => None,
            })
            .map_err(|(code, _)| code);
        assert_eq!(resolver, expected, "{name}: the resolver");
        assert_eq!(shim, resolver, "{name}: the shim");
    }
}

/// Several SMT Proofs under a root, none verifying for the DID, are
/// `INVALID_SIGNAL_DATA` counting them, with the first one's failure as
/// the cause, the same in either order.
#[test]
fn when_no_smt_proof_under_a_root_verifies_the_detail_counts_them_and_keeps_the_first_failure() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let first = tree.proof(&external_did(COHORT_SEEDS[0]));
    let second = tree.proof(&external_did(COHORT_SEEDS[1]));
    for (order, proofs) in [
        ("in order", vec![first.clone(), second.clone()]),
        ("reversed", vec![second, first]),
    ] {
        let mut resolver = resolver_with_smt_proofs(proofs);
        let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
        let err = resolver
            .announced_update(&signal, &did, &HashMap::new())
            .expect_err("no proof verifies");
        assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{order}: {err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "smt_root={}: none of the 2 SMT Proofs for this root verifies for {}; the first fails",
                hex::encode(root.as_bytes()),
                did.encode()
            ),
            "{order}"
        );
        assert!(
            err.rendered_detail()
                .ends_with(": the SMT Proof's computed root is not its id"),
            "{order}: {}",
            err.rendered_detail()
        );
        assert_eq!(
            assert_keeps_cause::<SmtVerifyError>(&err),
            &SmtVerifyError::RootMismatch,
            "{order}"
        );
    }
}

/// The first content round stops at an SMT signal the sidecar shows
/// fails: a Singleton signal behind it whose update the sidecar lacks is
/// not asked for, and the walk raises the SMT signal's error, not a
/// second round (did-btcr2/src/operations/resolve.md:152-167, :179-181).
/// For each failing sidecar: no proof under the root, only another
/// cohort member's proof, the proof beside its `updateId`-only rewrite,
/// only a malformed proof, only a proof ignored because its `id` does not
/// decode.
#[test]
fn the_first_content_round_stops_at_an_smt_signal_the_sidecar_shows_fails() {
    let did = qgpakaw4_did();
    let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
    let root = tree.root_hash();
    let honest = tree.proof(&did);
    let rewrite = update_id_only_rewrite(&tree.smt_proof(&did));
    let sidecars = [
        (
            "no proof under the root",
            vec![],
            ErrorCode::MissingUpdateData,
        ),
        (
            "only another cohort member's proof",
            vec![tree.proof(&external_did(COHORT_SEEDS[0]))],
            ErrorCode::InvalidSignalData,
        ),
        (
            "the proof and its updateId-only rewrite",
            vec![honest.clone(), rewrite],
            ErrorCode::InvalidSignalData,
        ),
        (
            "only a malformed proof",
            vec![with_proof_member(honest.clone(), "hashes", None)],
            ErrorCode::InvalidSignalData,
        ),
        (
            "only a proof whose id does not decode",
            vec![with_proof_member(honest, "id", None)],
            ErrorCode::MissingUpdateData,
        ),
    ];
    for (sidecar, proofs, code) in sidecars {
        let mut resolver = resolver_with_smt_proofs(proofs);
        let signals = vec![
            beacon_signal(&resolver, BeaconType::SparseMerkleTree, root),
            beacon_signal(
                &resolver,
                BeaconType::Singleton,
                Sha256Hash::from([0x07; 32]),
            ),
        ];
        assert_eq!(
            resolver.first_content_round(&signals),
            Vec::new(),
            "{sidecar}: nothing is asked behind the failing SMT signal"
        );
        let err = resolver
            .process_beacon_signals(&unanswered_pass(signals), false)
            .expect_err("the walk raises the SMT signal's error");
        assert_eq!(err.code(), code, "{sidecar}: {err:?}");
        assert!(
            err.detail()
                .starts_with(&format!("smt_root={}: ", hex::encode(root.as_bytes()))),
            "{sidecar}: the error names the root: {err:?}"
        );
    }
}

/// A signal in front of a failing SMT signal still has its missing
/// update asked in the first content round.
#[test]
fn the_first_content_round_asks_for_updates_before_a_failing_smt_signal() {
    let resolver = resolver_with_smt_proofs(vec![]);
    let signals = [
        beacon_signal(
            &resolver,
            BeaconType::Singleton,
            Sha256Hash::from([0x07; 32]),
        ),
        beacon_signal(
            &resolver,
            BeaconType::SparseMerkleTree,
            Sha256Hash::from([0x02; 32]),
        ),
    ];
    assert_eq!(
        resolver.first_content_round(&signals),
        vec![Sha256Hash::from([0x07; 32])]
    );
}

/// The update a verified SMT Proof names and the update table lacks is
/// asked in the first content round, once even when a Singleton signal
/// carries the same hash; a proof without an `updateId` asks nothing.
#[test]
fn the_first_content_round_asks_for_an_update_an_smt_proof_names() {
    let did = qgpakaw4_did();
    let update_hash = Sha256Hash::from(HONEST_UPDATE_ID);
    let tree = honest_cohort(&did, Some(update_hash.as_bytes()));
    let resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
    let smt = beacon_signal(&resolver, BeaconType::SparseMerkleTree, tree.root_hash());
    assert_eq!(
        resolver.first_content_round(std::slice::from_ref(&smt)),
        vec![update_hash]
    );
    let singleton = beacon_signal(&resolver, BeaconType::Singleton, update_hash);
    assert_eq!(
        resolver.first_content_round(&[smt, singleton]),
        vec![update_hash],
        "one entry for the hash both signals name"
    );

    let nonce_only = honest_cohort(&did, None);
    let resolver = resolver_with_smt_proofs(vec![nonce_only.proof(&did)]);
    let smt = beacon_signal(
        &resolver,
        BeaconType::SparseMerkleTree,
        nonce_only.root_hash(),
    );
    assert_eq!(resolver.first_content_round(&[smt]), Vec::new());
}
