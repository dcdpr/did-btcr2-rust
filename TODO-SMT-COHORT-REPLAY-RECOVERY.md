---
created: 2026-07-10T00:00:00.000Z
title: Decide the Cohort crash-recovery story - snapshot-only, or idempotent replay too?
area: btcr2-smt / API design / operations
source: 2026-07-10 independent code review of feat/smt-library (cut from top-10 by severity cap; design question, may close as won't-do)
files:
  - crates/btcr2-smt/src/strategy.rs (Cohort::add_update / add_no_update duplicate checks; serde snapshot)
---

## Problem

The research branch documented a crash-recovery property (NOTES.md): tree
inserts are commutative and idempotent, so state "can be rebuilt trivially
from a transaction log". That survives at the `Smt` layer — but the public
`Cohort` layer breaks it: replaying a registration log through
`add_update`/`add_no_update` fails on the first already-applied entry with
`DuplicateMember` (and now `DuplicateNonce`), so a log-replaying aggregator
must dedupe externally or bypass `Cohort` for the raw tree, losing the
member bookkeeping.

Since then, `Cohort` gained serde snapshots (serialize after every batch;
deserialization re-validates all invariants and the root), which covers the
restart case differently and is the currently sanctioned path. The open
question is whether that is *enough* for real aggregator operations, or
whether an aggregator that journals registrations as they arrive (crash
between snapshot points) still needs idempotent replay.

## Solution

Decide, then either:

- **Won't-do**: bless snapshot-only recovery; document in the Cohort docs
  that registration is not replay-idempotent by design (duplicate detection
  is protecting against real aggregator bugs) and that journaling callers
  must dedupe by key; or
- **Do**: add an explicit idempotent entry point (e.g. re-registration with
  a byte-identical `(key, member)` is `Ok`, anything differing errors —
  mirroring `Smt::insert`'s semantics), with tests for the replay path.

The wrong outcome is the current silent one: a documented-nowhere behavioral
difference from the tree layer the research notes advertised.

## Placement

Decide when the real aggregator service (M2 SMT phase or later) fixes its
persistence design; the choice should follow the service's journaling model,
not precede it.
