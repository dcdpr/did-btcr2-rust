# btcr2-smt

Sparse Merkle Tree with sound inclusion **and** non-inclusion proofs, built
for did:btcr2 aggregate beacons.

An aggregate beacon commits a cohort's DID updates to one 32-byte Merkle root
in a single Bitcoin transaction. This crate provides everything after that
commitment: the tree the aggregator builds, the proofs members hand to
verifiers, snapshots for serving proofs later, and **both** strategies for
proving "this round committed nothing for me":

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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let strategy = Strategy::BitmapNonInclusion;
    let alice = Hash::digest(b"did:btcr2:k1q...alice");
    let bob = Hash::digest(b"did:btcr2:k1q...bob");
    let alice_update = Hash::digest(b"...signed update bytes...");

    let mut cohort = Cohort::new(strategy);
    cohort.add_update(&alice, Nonce::from([7; 32]), &alice_update)?;
    cohort.add_no_update(&bob, None)?;

    let root = cohort.root(); // published in the beacon signal

    let alice_proof = cohort.prove(&alice)?;
    let bob_proof = cohort.prove(&bob)?;

    // Verifiers know the beacon's strategy out of band and pin it.
    assert_eq!(alice_proof.verify_under(strategy, &root, &alice)?, Some(alice_update));
    assert_eq!(bob_proof.verify_under(strategy, &root, &bob)?, None);

    Ok(())
}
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

## Design decisions and tradeoffs

The crate-level rustdoc pins every construction detail (hash formulas, bit
order, encodings) and enumerates each divergence from the spec's three
conflicting SMT chapters. The decisions below are the ones with real
tradeoffs, recorded here so future work revisits them deliberately.

### Every level hashes — soundness over the appendix's optimization

The spec's appendix describes a "pass-through" tree where collapsed levels do
not hash at all. That model is unsound: node values never commit to *depth*,
and the proof's collapsed bitmap is prover-chosen, so a prover can relocate
real merges to different levels — enough to forge non-inclusion proofs for
committed keys and to let an aggregator equivocate (two leaves for one DID,
both provable). This crate instead replays all 256 merges at verification
(the `algorithms.md` model), which pins every merge to an explicit depth
driven by the verifier's own key bits. Cost: ~256 SHA-256 calls per
verification — microseconds — with identical proof sizes. Storage and proof
generation remain path-compressed and `O(log n)`.

### Canonical proof form — verification enforces uniqueness

An empty sibling travels only as a bitmap bit; a proof that carries one
explicitly in `hashes` is rejected (`NonCanonical`) even though it would
reach the same root. Without this, one claim has many verifying encodings —
third parties could re-encode or pad proofs without invalidating them,
breaking byte comparison, deduplication, and content addressing. Tradeoff:
implementations that emit the padded form would not interoperate; that is
deliberate, and the exact rule is documented for the spec discussion.

### The all-zero value is reserved, end to end

Zero is the empty-slot value in the hash domain, so the tree refuses it as a
leaf value — and the strategy layer also refuses it as an update hash, both
at registration and at verification, because the spec's beacons chapter uses
`0` as a no-update sentinel. Accepting it would reintroduce the exact
update/no-update ambiguity the typed `SignalProof` API exists to remove.

### The root does not commit to the strategy

Nothing in 32 root bytes says which strategy a round ran, and this crate
cannot change that. Consequence: a verifier with no strategy expectation
would accept an "absent" proof for a member an always-insert aggregator
silently omitted. Verifiers must learn the beacon's strategy out of band
(realistically, the beacon's service definition in the DID document — a
binding the spec still needs to define) and call `verify_under`, which
rejects a no-update claim in the wrong form. Plain `verify` remains for
callers that genuinely have no expectation.

### One `Cohort` is one round

The tree is append-only within a round (idempotent inserts, value changes
rejected) and each round is a fresh `Cohort`; there is no multi-root history.
Persistence is by snapshot instead: serializing the `Cohort` captures
everything needed to re-serve members' `SignalProof`s after a restart (and
re-validates every invariant on load, failing on a root mismatch), while
`ProofStore` is the leaner raw-tree snapshot for when only `Proof`s matter.
Nonce uniqueness is enforced within the round; uniqueness *across* rounds is
necessarily the caller's obligation, and the `Nonce` docs say why it matters.

### Performance model

Branch nodes cache each child's value hoisted through its empty levels, so
inserts re-hash only the changed path (roughly 1.4x fewer hash calls than
recomputing both sides) and proof generation does no hashing at all.
`Smt::from_leaves` builds a tree bottom-up, computing each node hash exactly
once — about 2.5x cheaper than incremental insertion for a known leaf set —
and `ProofStore::hydrate` uses it. The tradeoff is 64 extra bytes per branch
node, bought back many times over on aggregator-side workloads.

The crate is sans-I/O and deliberately lean: `sha2`, `serde`, `hex`,
`data-encoding`, `onlyerror`.

## Origin

Continues the SMT research on the `experiment/smt-sim` branch (Jay Oster):
the path-compressed tree, idempotent append-only inserts, proof-size
behavior, and Mermaid rendering carry over; the proof construction was
reworked to close the non-inclusion soundness gap its TODOs described, and
the comparison backends (monotree, SQLite) and plotting harness stay behind
on that branch.
