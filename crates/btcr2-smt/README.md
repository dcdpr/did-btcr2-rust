# btcr2-smt

Sparse Merkle Tree with sound inclusion **and** non-inclusion proofs, built
for did:btcr2 aggregate beacons.

An aggregate beacon commits a cohort's DID updates to one 32-byte Merkle root
in a single Bitcoin transaction. This crate provides everything after that
commitment: the tree the aggregator builds, the proofs members hand to
verifiers, a compact store for serving proofs later, and **both** strategies
for proving "this round committed nothing for me":

- **`Strategy::NonceAlwaysInsert`** — every member inserts a nonce-blinded
  leaf every round; every proof is an inclusion proof.
- **`Strategy::BitmapNonInclusion`** — only updates insert leaves; absence is
  proven by a non-inclusion proof against the empty slot.

Both are sound, both are fully tested, and both stay in the crate on purpose:
which one did:btcr2 should standardize is an open cost question, and the two
implementations exist so that experiment can be run.

## Example

```rust
use btcr2_smt::{Cohort, Hash, Nonce, Strategy};

let alice = Hash::digest(b"did:btcr2:k1q...alice");
let bob = Hash::digest(b"did:btcr2:k1q...bob");
let alice_update = Hash::digest(b"...signed update bytes...");

let mut cohort = Cohort::new(Strategy::BitmapNonInclusion);
cohort.add_update(&alice, Nonce::from([7; 32]), &alice_update)?;
cohort.add_no_update(&bob, None)?;

let root = cohort.root(); // published in the beacon signal

assert_eq!(cohort.prove(&alice)?.verify(&root, &alice)?, Some(alice_update));
assert_eq!(cohort.prove(&bob)?.verify(&root, &bob)?, None);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Runnable examples

- `cargo run -p btcr2-smt --example aggregation_round` — one full round from
  both sides of the protocol under each strategy, then the failure modes
  (stolen proofs, forged silence, wire tampering, wrong nonce), all asserted.
- `cargo run --release -p btcr2-smt --example strategy_costs` — CSV of
  per-member proof bytes and nonce-interaction counts across cohort size ×
  update ratio: the data for choosing between the two strategies.
- `cargo run -p btcr2-smt --example sidecar_wire` — stable, re-verified JSON
  of every wire object, for encoding discussions with other implementations.

## Design notes

The spec currently describes the SMT three incompatible ways. This crate
implements exactly one construction — `algorithms.md`'s 256-merge
hashed-zero-cache verification walk, with its ambiguities (bit order,
zero-cache indexing, encodings) pinned — and documents every choice and every
deliberate divergence in the crate-level rustdoc. The headline divergence:
the appendix's "pass-through" collapsed-level model is not implemented
because it is unsound (prover-chosen depths admit forged non-inclusion
proofs and equivocation); see the crate docs for the argument.

The crate is sans-I/O and deliberately lean: `sha2`, `serde`, `hex`,
`data-encoding`, `onlyerror`.

## Origin

Continues the SMT research on the `experiment/smt-sim` branch (Jay Oster):
the path-compressed tree, idempotent append-only inserts, proof-size
behavior, and Mermaid rendering carry over; the proof construction was
reworked to close the non-inclusion soundness gap its TODOs described, and
the comparison backends (monotree, SQLite) and plotting harness stay behind
on that branch.
