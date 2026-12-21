# Synthetic corpora in the regenerated test-suite layout

Each directory here is a small corpus of operation-vector sets laid out the
way the regenerated `did-btcr2-test-suite` lays them out:

```text
<name>/sets/{network}/{k1|x1}/{id}/    one set: create/, resolve/, update/, other.json, signals.json, ...
<name>/chain/{network}/{k1|x1}/{id}.json    optional captured chain snapshot of that set
```

The harness walks a corpus with `discover_in(&Corpus::synthetic("<name>"))`.
The production ledger walks only the `test-suite/` submodule, so nothing here
changes its counts. These files belong to this repository: an absent one is a
bug, and the tests that read them never skip.

Every set was reshaped, none was minted. The `shapes*` and `withheld-genesis`
sets come from sets of `test-suite/` at `19f8d424`, the submodule's pin when
these corpora were written. The checked-out suite no longer ships those sets,
so their ids name nothing under `test-suite/` today. The `options`,
`below-min-conf`, `late-code` and `withheld` sets come from the minted
captures, as their sections say. Reshaping removed:

- `scenario.json`, `funding.json` and `pending.json` (the regenerated layout
  ships none of them);
- every key: `other.json` keeps only `scenarioId` and, on `x1` sets,
  `genesisDocument` (`genesisKeys` and `newBeaconKeys` are gone), and each
  `update/**/input.json` lost its `signingMaterial`.

Every `didDocumentMetadata.versionId` is the ASCII string the specification
requires; the source sets at `19f8d424` encoded some as JSON numbers.

No set here carries a secret of any kind. None of these sets is driven past
classification, so nothing reads the removed members.

## `shapes`

Passes discovery. No `chain/` directory.

| Set | Scenario id | Source | Reshape |
|-----|-------------|--------|---------|
| `mutinynet/x1/qh66uy2s` | `shape-x1-cas-genesis` | `test-suite/mutinynet/x1/qh66uy2s` at `19f8d424` | metadata and keys removed, `scenarioId` added, `versionId` as a string, `confirmations: 0` added (v1). No sidecar `genesisDocument`, so its genesis is CAS-delivered. |
| `regtest/k1/qgppexmy` | `shape-k1-cas-update` | `test-suite/regtest/k1/qgppexmy` at `19f8d424` | `resolve/input.json` `resolutionOptions.sidecar.updates` deleted (the sidecar object kept), so its flat `update/` is CAS-announced. |
| `mutinynet/x1/q5cfewep` | `shape-cohort-a` | `test-suite/mutinynet/x1/q5cfewep` at `19f8d424` | Keeps its flat `update/`. `versionId` as a string. Hand-written `signals.json`: one entry with `update: 1` and the cohort. |
| `mutinynet/x1/q425c5wf` | `shape-cohort-b` | `test-suite/mutinynet/x1/q425c5wf` at `19f8d424` | `versionId` as a string. The cohort-only shape: its `update/` directory and the sidecar `updates` were deleted on purpose (the sidecar object kept). Hand-written `signals.json`: one entry with the cohort and no `update`. |

The two cohort members declare the same `SMTBeacon` address in their genesis
documents. Their `signals.json` entries share cohort `shape-cohort`, whose
members are `shape-cohort-a` and `shape-cohort-b`, and one transaction. The
`txid`, `blockHash`, `blockHeight`, times, `signalBytes` and `recordedTip` in
those files are hand-written shape data: they are never replayed and name no
real transaction. `beaconId` and `address` are read from each set's own DID and
`SMTBeacon` service.

## `shapes-unknown-resolve-child`

Fails discovery. `regtest/k1/qgpakaw4` from `test-suite/` at `19f8d424`,
metadata and keys removed, plus a hand-written `resolve/notes.md`: a `resolve/` child that is
neither the main pair nor a numbered case.

## `shapes-malformed-signals`

Fails discovery. `regtest/k1/qgpakaw4` from `test-suite/` at `19f8d424`,
metadata and keys removed, plus a hand-written `signals.json` holding `{"entries": []}`: an
object, not the bare array the layout specifies.

## `shapes-bad-cohort-member`

Fails discovery. `shape-cohort-a` from `shapes` (the reshaped
`mutinynet/x1/q5cfewep`, `versionId` as a string) alone, without its partner,
so its cohort's member `shape-cohort-b` matches no set.

## `options`

Passes discovery, and its Resolve and ResolveOption rows are driven end to end
off a real chain. One set, `mutinynet/k1/q5pew2jc`, scenario id
`reshaped-clean-rotating-beacons`. Unlike the sets above, it was reshaped from
a minted capture, not from a `test-suite/` set at `19f8d424`:
`fixtures/chain/minted/clean-rotating-beacons.json` (the four-version
mutinynet chain: v2 at block 3443744, v3 at 3443745, v4 at 3443746, which
deactivates; tip 3443751).

Copied verbatim from the capture:

- `chain/mutinynet/k1/q5pew2jc.json` is the capture with `vector` renamed and
  `sidecar` and `expected` removed. `tip_height`, `addresses`, `blocks`,
  `signals`, `did`, `network`, `endpoint` and `captured_at` are unchanged, and
  a test holds the copy equal to its source on every chain field.
- The three sidecar updates, as `update/NN/output.json` `signedUpdate` and as
  `resolutionOptions.sidecar.updates` in every resolve input.
- `signals.json`: each entry's `txid`, `blockHeight`, `blockHash` and
  `blockTime` from the announcing transaction's recorded status, `mediantime`
  from the captured block body, `signalBytes` from its `OP_RETURN` push, and
  `recordedTip` = the capture's `tip_height`, 3443751. `beaconId` is the
  service whose `serviceEndpoint` is `bitcoin:<address>` in the document
  version current when the signal is read.

Derived, never taken from the resolver under test:

- The v1 document is the create path's deterministic genesis document for the
  DID. v2, v3 and v4 are successive `json-patch` applications of the three
  sidecar patches to v1. The v4 so built equals the capture's own
  `expected.didDocument`, which is the proof that the chain of documents is
  the minted one. `update/NN/input.json` carries the source document, the
  patch, `sourceVersionId`, the `initialKey` verification method and the
  announcing `beaconId`, and no signing material.
- `confirmations` = `3443751 - height + 1` of the last applied update's
  block: v2 8, v3 7, v4 6, and 0 at genesis.
- The `versionTime` cases are RFC 3339 renderings of the captured block
  mediantimes: one second before v2's (`2026-09-21T07:06:58Z`, v1), one
  second after it (`2026-09-21T07:07:00Z`, v2), and exactly v3's
  (`2026-09-21T07:07:31Z`, v3).

The main input passes no `minConf`, as the regenerated test suite's main
inputs do. Its v4 signal has exactly 6 confirmations at the recorded tip,
which is exactly the resolver's default `minConf` of 6; a change to that
default changes this set's expected main result.

| Case | Option | Expected |
|------|--------|----------|
| main | none | v4, deactivated, 6 confirmations |
| `01` | `versionId "1"` | v1, 0 confirmations |
| `02` | `versionId "2"` | v2, 8 |
| `03` | `versionId "3"` | v3, 7 |
| `04` | `versionId "9"` | `NOT_FOUND` |
| `05` | `versionTime 2026-09-21T07:06:58Z` | v1, 0 |
| `06` | `versionTime 2026-09-21T07:07:00Z` | v2, 8 |
| `07` | `versionTime 2026-09-21T07:07:31Z` | v3, 7 |
| `08` | `versionId "2"` and `versionTime` | `INVALID_OPTIONS` |
| `09` | `minConf 1000000` | v1, 0 |
| `10` | `minConf 7` | v3, 7 |
| `11` | `versionId "5"` (past the deactivation) | `NOT_FOUND` |

Positive outputs carry `didResolutionMetadata.contentType: application/did`,
as the regenerated suite's do. Negative outputs carry `didDocument: null`, an
empty `didDocumentMetadata`, and the code with an explanatory `errorMessage`.

Nothing about the chain was invented. The only hand-written values are the
option matrix, the scenario id and the error messages.

The set carries no minting secret: the keys of the minted chain were produced
outside this repository and stay there. Its genesis-key, update-crypto and
end-state rows are therefore asserted through classification only.

Recipe, for a re-mint of the source capture: generate v1 through the create
path for the capture's DID, apply the sidecar patches in `targetVersionId`
order with `json-patch`, check the result against `expected.didDocument`, then
write the files above from the capture and those documents.

## `below-min-conf`

Passes discovery, and its Resolve row is driven off a real chain. One set,
`mutinynet/k1/q5pew2jc`, scenario id `reshaped-signals-below-min-conf`: the
`options` set as a capture pinned to `recordedTip` 3443748 would have recorded
it, three blocks below the source capture's tip 3443751.

Copied verbatim from `options` (and so from
`fixtures/chain/minted/clean-rotating-beacons.json`):

- `create/`, `update/` and `resolve/input.json`.
- `chain/mutinynet/k1/q5pew2jc.json`, with `tip_height` 3443748 and every
  other field unchanged. Every transaction in the source's address histories
  confirmed at or below 3443746, so a capture at 3443748 holds exactly the
  same histories; a test holds the copy to that.
- `signals.json`, with `recordedTip` 3443748.
- `resolve/output.json` is the `options` set's `resolve/01/output.json`: the
  v1 document, `versionId "1"`, 0 confirmations.

Derived: at tip 3443748 the three announcements (3443744, 3443745, 3443746)
have 5, 4 and 3 confirmations, all below the resolver's default `minConf` of
6, which the main input does not override. None applies, so the main pair
resolves to v1 while `signals.json` records three signals. The set pins that
a positive set with `signals.json` expecting v1 replays and cross-checks its
capture, and that the walk probes, which need a version past genesis, do not
run on it. No `resolve/NN/` cases.

## `late-code`

Passes discovery, and its Resolve row is driven off a real chain. One set,
`regtest/k1/qgph42l3`, scenario id `reshaped-late-publishing-fork`, reshaped
from the minted capture `fixtures/chain/minted/late-publishing-fork.json`: two
different updates, both `targetVersionId` 2, announced on the `initialP2WPKH`
beacon at blocks 771 and 773; tip 778.

Copied verbatim from the capture:

- `chain/regtest/k1/qgph42l3.json` is the capture with `vector` renamed and
  `sidecar` and `expected` removed; a test holds the copy equal to its source
  on every chain field.
- The two sidecar updates, as `update/01` and `update/02` (`signedUpdate` in
  `output.json`) and as `resolutionOptions.sidecar.updates` in
  `resolve/input.json`. Each update is paired with the signal announcing its
  JSON Document Hash: `update/01` is announced at 771, `update/02`, the
  conflicting one, at 773.
- `signals.json`, built as for `options`, with `recordedTip` 778.

Derived: the v1 document in each `update/NN/input.json` is the create path's
deterministic genesis document for the DID; its JCS hash equals both updates'
`sourceHash`. No `resolve/NN/` cases.

Chosen: `resolve/output.json` records the error as `LATE_PUBLISHING_ERROR`,
the code the regenerated test suite uses, not the specification's
`LATE_PUBLISHING` (which the capture's own `expected` records and the resolver
emits). The set rehearses the error-code divergence table: it passes only with
a `LATE_PUBLISHING_ERROR -> LATE_PUBLISHING` entry in the table the drive is
given, and fails without one.

The main input passes no `minConf`. The conflicting signal at 773 has exactly
6 confirmations at the recorded tip 778 (`778 - 773 + 1`), which is exactly
the resolver's default `minConf` of 6, so the late-publishing conflict is only
reached at that default; a change to the default changes this set's expected
result.

## `withheld`

Passes discovery, and its Resolve row is driven off a real chain. The same set
and chain copy as `late-code` (a separate corpus because the set directory is
named for the DID), scenario id `reshaped-withheld-update`.

Chosen: `resolve/input.json` carries an empty sidecar object — the two
updates were dropped, and it has no `genesisDocument` either — while
`update/` still ships both steps. That is the file shape of a CAS-announced
update set; only the expected error, `MISSING_UPDATE_DATA`, marks it as
withheld data. It pins that an expected error classifies a set as negative
before any file-shape CAS inference. The main input passes no `minConf`, as
in `late-code`.

Neither set carries a minting secret, so as with `options` their genesis-key,
update-crypto and end-state rows are asserted through classification only.

## `withheld-genesis`

Passes discovery, and its Resolve row is driven with no chain. One set,
`mutinynet/x1/qh66uy2s`, scenario id `reshaped-withheld-genesis`: the `shapes`
corpus's CAS-genesis set (itself reshaped from
`test-suite/mutinynet/x1/qh66uy2s` at `19f8d424`) with its `create/`, `resolve/input.json`
and `other.json` copied, `scenarioId` renamed.

Chosen: `resolve/output.json` expects `MISSING_GENESIS_DOCUMENT`, with a null
`didDocument` and an empty `didDocumentMetadata`. The resolve input carries no
sidecar, so there is no `genesisDocument` to resolve from, the driver answers
the genesis content round with nothing, and the specification names a Genesis
Document in neither the sidecar nor available from CAS
`MISSING_GENESIS_DOCUMENT` (did-btcr2 `resolve.md:87`). The files are those of
a CAS-genesis set; only the
expected error marks the genesis as withheld. It pins that such a set is
driven and asserts its code, rather than being left neither driven nor
skipped. No `signals.json`, no `update/`, no `resolve/NN/` cases.

## Vendor copies at `19f8d424`

`vendor-19f8d424/` is not a corpus: it has no `sets/` tree, so no
`discover_in` walk finds it, and no ledger counts it. It holds single files
of the test-suite at `19f8d424`, at their test-suite paths, for the unit tests
in `document.rs` and `resolver.rs` that need stable real documents (a resolved
k1 document, an x1 genesis document, x1 resolve inputs carrying signed
updates). Those tests read them through `read_vendor_copy`, which panics on an
absent file instead of skipping, so they keep running after the submodule
moves to a corpus that no longer has these sets.

Each file was written from the pinned commit with
`git -C test-suite show 19f8d424:<path>`, not from a working tree. The resolve
inputs hold signed updates and public documents only; no file carries a
secret or key material.

| File | Source | Reshape |
|------|--------|---------|
| `regtest/k1/qgpakaw4/resolve/output.json` | `test-suite/regtest/k1/qgpakaw4/resolve/output.json` at `19f8d424` | byte copy |
| `regtest/k1/qgpakaw4/create/output.json` | `test-suite/regtest/k1/qgpakaw4/create/output.json` at `19f8d424` | byte copy |
| `regtest/x1/q26jeds9/create/output.json` | `test-suite/regtest/x1/q26jeds9/create/output.json` at `19f8d424` | byte copy |
| `regtest/x1/q26jeds9/other.json` | `test-suite/regtest/x1/q26jeds9/other.json` at `19f8d424` | `other.json` reduced to `genesisDocument` (`genesisKeys` and `generatedKeys` dropped) |
| `mutinynet/x1/q425c5wf/resolve/input.json` | `test-suite/mutinynet/x1/q425c5wf/resolve/input.json` at `19f8d424` | byte copy |
| `mutinynet/x1/q550pp4e/resolve/input.json` | `test-suite/mutinynet/x1/q550pp4e/resolve/input.json` at `19f8d424` | byte copy |
| `mutinynet/x1/q5cfewep/resolve/input.json` | `test-suite/mutinynet/x1/q5cfewep/resolve/input.json` at `19f8d424` | byte copy |
| `mutinynet/x1/q5ugrf3w/resolve/input.json` | `test-suite/mutinynet/x1/q5ugrf3w/resolve/input.json` at `19f8d424` | byte copy |
| `mutinynet/x1/qkrrp544/resolve/input.json` | `test-suite/mutinynet/x1/qkrrp544/resolve/input.json` at `19f8d424` | byte copy |
| `regtest/x1/q26jeds9/resolve/input.json` | `test-suite/regtest/x1/q26jeds9/resolve/input.json` at `19f8d424` | byte copy |
| `regtest/x1/qfl7se8f/resolve/input.json` | `test-suite/regtest/x1/qfl7se8f/resolve/input.json` at `19f8d424` | byte copy |
