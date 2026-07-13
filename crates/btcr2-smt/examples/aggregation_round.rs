//! One full aggregation round, from both sides of the protocol, under each
//! strategy — plus the failure modes a verifier is protected against.
//!
//! Run with:
//!
//! ```text
//! cargo run -p btcr2-smt --example aggregation_round
//! ```

use btcr2_smt::{Cohort, Hash, NoUpdateProof, Nonce, SignalProof, Strategy};
use data_encoding::HEXLOWER;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for strategy in [Strategy::NonceAlwaysInsert, Strategy::BitmapNonInclusion] {
        run_round(strategy)?;
    }

    failure_modes()?;

    println!("All assertions passed.");

    Ok(())
}

/// Keys are hash(DID): SHA-256 over the DID string's UTF-8 bytes.
fn key(did: &str) -> Hash {
    Hash::digest(did.as_bytes())
}

/// Nonces MUST be random, unique per member and per round, in production.
/// They are fixed here so the example's output is stable.
fn nonce(seed: u8) -> Nonce {
    Nonce::from([seed; 32])
}

fn run_round(strategy: Strategy) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== One round under {strategy:?} ===\n");

    let alice = key("did:btcr2:k1q-example-alice");
    let bob = key("did:btcr2:k1q-example-bob");
    let carol = key("did:btcr2:x1q-example-carol");

    // The hash of Alice's signed update (the spec's `updateId`). In real use
    // this comes from hashing the BTCR2 Signed Update document.
    let alice_update = Hash::digest(b"...alice's signed update bytes...");

    // --- Aggregator side -------------------------------------------------
    //
    // Alice publishes an update this round; Bob and Carol stay silent.
    // Under NonceAlwaysInsert, silent members must still supply a nonce;
    // under BitmapNonInclusion they supply nothing at all.
    let mut cohort = Cohort::new(strategy);
    cohort.add_update(&alice, nonce(1), &alice_update)?;
    match strategy {
        Strategy::NonceAlwaysInsert => {
            cohort.add_no_update(&bob, Some(nonce(2)))?;
            cohort.add_no_update(&carol, Some(nonce(3)))?;
        }
        Strategy::BitmapNonInclusion => {
            cohort.add_no_update(&bob, None)?;
            cohort.add_no_update(&carol, None)?;
        }
    }

    // The only thing that reaches the chain: 32 bytes in the beacon signal.
    let root = cohort.root();
    println!("published root: {}", HEXLOWER.encode(root.as_bytes()));

    // Each member receives their proof from the aggregator.
    let alice_proof = cohort.prove(&alice)?;
    let bob_proof = cohort.prove(&bob)?;

    // --- Verifier side ----------------------------------------------------
    //
    // A verifier holds only the root (from the chain) and the key (from the
    // DID being resolved). `Some(update_hash)` means "this round committed
    // exactly this update"; `None` means "this round provably committed
    // nothing for this DID".
    assert_eq!(alice_proof.verify(&root, &alice)?, Some(alice_update));
    assert_eq!(bob_proof.verify(&root, &bob)?, None);

    for (name, who, proof) in [("alice", &alice, &alice_proof), ("bob", &bob, &bob_proof)] {
        let wire = serde_json::to_vec(proof)?;
        println!(
            "{name}: verified ({}), wire proof {} bytes",
            match proof.verify(&root, who)? {
                Some(_) => "update committed",
                None => "provably no update",
            },
            wire.len(),
        );
    }
    println!();

    Ok(())
}

/// What happens when someone lies. Every claim a verifier accepts is forced
/// by the root; everything else fails with a typed error.
fn failure_modes() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Failure modes ===\n");

    let alice = key("did:btcr2:k1q-example-alice");
    let bob = key("did:btcr2:k1q-example-bob");
    let dave = key("did:btcr2:k1q-example-dave");
    let alice_update = Hash::digest(b"...alice's signed update bytes...");
    let dave_update = Hash::digest(b"...dave's signed update bytes...");

    // Dave's leaf guarantees Alice's proof carries at least one sibling
    // hash, which the wire-tampering demo below needs.
    let mut cohort = Cohort::new(Strategy::BitmapNonInclusion);
    cohort.add_update(&alice, nonce(1), &alice_update)?;
    cohort.add_update(&dave, nonce(4), &dave_update)?;
    cohort.add_no_update(&bob, None)?;
    let root = cohort.root();

    // 1. A proof does not transfer between members.
    let alice_proof = cohort.prove(&alice)?;
    let stolen = alice_proof.verify(&root, &bob);
    println!("alice's proof presented for bob's key:   {stolen:?}");
    assert!(stolen.is_err());

    // 2. An updater cannot claim silence: a forged "absent" wrapper around
    //    the honest walk for Alice's (occupied) slot fails.
    let forged_absence = NoUpdateProof::Absent {
        proof: cohort.smt().prove(&alice),
    };
    let claim = forged_absence.verify(&root, &alice);
    println!("forged 'no update' claim for alice:      {claim:?}");
    assert!(claim.is_err());

    // 3. Tampering with the wire form is caught. Flip one character inside
    //    one of the proof's base64url sibling hashes and re-verify.
    let mut wire: serde_json::Value = serde_json::to_value(&alice_proof)?;
    let hash_string = wire["update"]["proof"]["hashes"][0]
        .as_str()
        .expect("update proofs carry sibling hashes")
        .to_owned();
    let mut tampered_string = hash_string.into_bytes();
    tampered_string[0] = if tampered_string[0] == b'A' {
        b'B'
    } else {
        b'A'
    };
    wire["update"]["proof"]["hashes"][0] = String::from_utf8(tampered_string)?.into();

    let tampered: SignalProof = serde_json::from_value(wire)?;
    let result = tampered.verify(&root, &alice);
    println!("proof with one tampered wire character:  {result:?}");
    assert!(result.is_err());

    // 4. Under NonceAlwaysInsert, a silent member's claim is bound to their
    //    nonce: the right proof with the wrong nonce fails.
    let mut nonce_cohort = Cohort::new(Strategy::NonceAlwaysInsert);
    nonce_cohort.add_update(&alice, nonce(1), &alice_update)?;
    nonce_cohort.add_no_update(&bob, Some(nonce(2)))?;
    let nonce_root = nonce_cohort.root();

    let SignalProof::NoUpdate(NoUpdateProof::NonceLeaf { proof, .. }) = nonce_cohort.prove(&bob)?
    else {
        unreachable!("silent members get nonce-leaf proofs under NonceAlwaysInsert");
    };
    let wrong_nonce = NoUpdateProof::NonceLeaf {
        nonce: nonce(9),
        proof,
    };
    let result = wrong_nonce.verify(&nonce_root, &bob);
    println!("nonce-leaf claim with the wrong nonce:   {result:?}");
    assert!(result.is_err());

    println!();

    Ok(())
}
