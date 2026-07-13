//! Prints the crate's wire formats with fixed inputs, for eyeballing and
//! cross-implementation comparison (JS / Java): what a did:btcr2 sidecar
//! would carry for an SMT beacon round, in this crate's pinned encoding
//! (base64url without padding, 32-byte collapsed bitmap, sibling hashes
//! ordered leaf to root, root supplied out of band by the beacon signal).
//!
//! Every printed object is also re-parsed and re-verified, so the output is
//! guaranteed to be real, round-trippable data — unlike the placeholder
//! `sidecar-smt-proof.json` in the spec.
//!
//! Run with:
//!
//! ```text
//! cargo run -p btcr2-smt --example sidecar_wire
//! ```

use btcr2_smt::{Cohort, Hash, Nonce, ProofStore, SignalProof, Strategy};
use data_encoding::HEXLOWER;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fixed inputs so the output is stable across runs and machines.
    let alice = Hash::digest(b"did:btcr2:k1q-example-alice");
    let bob = Hash::digest(b"did:btcr2:k1q-example-bob");
    let carol = Hash::digest(b"did:btcr2:x1q-example-carol");
    let alice_update = Hash::digest(b"...alice's signed update bytes...");
    let carol_update = Hash::digest(b"...carol's signed update bytes...");

    for strategy in [Strategy::NonceAlwaysInsert, Strategy::BitmapNonInclusion] {
        println!("============ {strategy:?} ============\n");

        let mut cohort = Cohort::new(strategy);
        cohort.add_update(&alice, Nonce::from([1; 32]), &alice_update)?;
        cohort.add_update(&carol, Nonce::from([3; 32]), &carol_update)?;
        match strategy {
            Strategy::NonceAlwaysInsert => {
                cohort.add_no_update(&bob, Some(Nonce::from([2; 32])))?
            }
            Strategy::BitmapNonInclusion => cohort.add_no_update(&bob, None)?,
        }

        let root = cohort.root();

        // The root travels in the beacon signal, not in any proof. Shown in
        // both encodings because the spec's normative text says base64url
        // while its examples use hex (flagged ambiguity).
        println!("root (hex):       {}", HEXLOWER.encode(root.as_bytes()));
        println!("root (base64url): {}\n", serde_json::to_string(&root)?);

        for (name, key) in [("alice (update)", &alice), ("bob (no update)", &bob)] {
            let proof = cohort.prove(key)?;
            let json = serde_json::to_string_pretty(&proof)?;
            println!("--- SignalProof for {name} ---");
            println!("{json}\n");

            // Round trip: what we print is what a verifier can consume.
            let parsed: SignalProof = serde_json::from_str(&json)?;
            assert_eq!(parsed, proof);
            parsed.verify(&root, key)?;
        }

        // The raw-tree snapshot: re-serves Proofs (with the root as
        // integrity check), but not SignalProofs — it has no nonces or
        // member statuses.
        let store = ProofStore::from_smt(cohort.smt());
        let json = serde_json::to_string_pretty(&store)?;
        println!("--- ProofStore (raw-tree snapshot) ---");
        println!("{json}\n");

        let parsed: ProofStore = serde_json::from_str(&json)?;
        let hydrated = parsed.hydrate()?;
        assert_eq!(hydrated.root(), root);
        assert_eq!(hydrated.prove(&alice), cohort.smt().prove(&alice));

        // The full aggregator snapshot: serializing the Cohort itself keeps
        // the member bookkeeping, so SignalProofs re-serve after a restart.
        let json = serde_json::to_string_pretty(&cohort)?;
        println!("--- Cohort (full aggregator snapshot) ---");
        println!("{json}\n");

        let restored: Cohort = serde_json::from_str(&json)?;
        assert_eq!(restored.root(), root);
        assert_eq!(restored.prove(&alice)?, cohort.prove(&alice)?);
        assert_eq!(restored.prove(&bob)?, cohort.prove(&bob)?);
    }

    println!("All printed objects round-tripped and re-verified.");

    Ok(())
}
