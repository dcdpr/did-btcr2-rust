//! The SMT Proofs the suite ships, verified against their own roots.

use super::*;
use crate::identifier::Sha256Hash;
use crate::smt::{SmtProof, SmtVerifyError};
use std::collections::{BTreeMap, BTreeSet};

/// Every SMT Proof the suite ships checks out against its own root: each proof of a positive SMT-beacon set verifies
/// for the set's DID, and each proof of the negatives whose proof was altered (n29: the signal's hash changed; n30:
/// the proof's `id` changed) fails as a root mismatch (did-btcr2/src/algorithms.md:141-240). The sets are discovered
/// by the beacon their genesis document declares and pinned by scenario and count, so a re-recorded suite that
/// gains or loses an SMT set or a leaf arm fails here by name.
#[test]
fn every_smt_set_proof_verifies_or_fails_as_its_scenario_says() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(!vectors.is_empty());

    let mut selected: BTreeSet<(String, String)> = BTreeSet::new();
    let mut positives = 0usize;
    let mut negatives = 0usize;
    let mut proofs_checked = 0usize;
    let mut arms: BTreeMap<(bool, bool), usize> = BTreeMap::new();
    for v in &vectors {
        let input = v.fixture("resolve/input.json");
        let sidecar = &input["resolutionOptions"]["sidecar"];
        let sidecar_declares_smt = sidecar["genesisDocument"]["service"]
            .as_array()
            .is_some_and(|services| services.iter().any(|s| s["type"] == "SMTBeacon"));
        if !(v.genesis_service_types.iter().any(|t| t == "SMTBeacon") || sidecar_declares_smt) {
            continue;
        }
        let scenario = scenario_number(v);
        selected.insert((v.network_dir.clone(), scenario.to_string()));
        assert_eq!(
            v.is_negative(),
            scenario.starts_with('n'),
            "{}: negative exactly for the n-scenarios",
            v.id
        );
        let did: crate::identifier::Did = input["did"]
            .as_str()
            .unwrap_or_else(|| panic!("{}: resolve/input.json names its DID", v.id))
            .parse()
            .unwrap_or_else(|e| panic!("{}: the DID parses: {e}", v.id));
        let proofs: Vec<SmtProof> = sidecar["smtProofs"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|p| {
                SmtProof::from_json_value(p.clone()).unwrap_or_else(|e| panic!("{}: {e}", v.id))
            })
            .collect();
        match scenario {
            "n31" => {
                negatives += 1;
                assert!(proofs.is_empty(), "{}: the withheld proof is absent", v.id);
            }
            "n29" | "n30" => {
                negatives += 1;
                assert_eq!(proofs.len(), 1, "{}: one altered proof", v.id);
                for proof in &proofs {
                    proofs_checked += 1;
                    assert_eq!(
                        proof.verify(&did),
                        Err(SmtVerifyError::RootMismatch),
                        "{}",
                        v.id
                    );
                }
            }
            _ => {
                positives += 1;
                assert!(
                    !proofs.is_empty(),
                    "{}: a positive SMT set ships a proof",
                    v.id
                );
                for proof in &proofs {
                    proofs_checked += 1;
                    let announced = proof
                        .update_id()
                        .map(|bytes| Sha256Hash::try_from(bytes.to_vec()).unwrap());
                    assert_eq!(proof.verify(&did), Ok(announced), "{}", v.id);
                    *arms
                        .entry((proof.nonce().is_some(), proof.update_id().is_some()))
                        .or_default() += 1;
                }
            }
        }
    }

    assert_eq!(
        selected,
        on_every_network(&SMT_BEACON_SCENARIOS),
        "the scenarios whose genesis document declares an SMT beacon"
    );
    assert_eq!(selected.len(), 40, "10 scenarios on each of four networks");
    assert_eq!(
        positives, 28,
        "7 positive SMT scenarios on each of four networks"
    );
    assert_eq!(negatives, 12, "n29, n30 and n31 on each of four networks");
    assert_eq!(
        proofs_checked, 36,
        "one proof per positive set and per n29 and n30 set"
    );
    assert_eq!(
        arms,
        BTreeMap::from([
            ((true, true), 16),
            ((true, false), 4),
            ((false, true), 4),
            ((false, false), 4)
        ]),
        "the positives' proofs by (nonce present, updateId present)"
    );
}
