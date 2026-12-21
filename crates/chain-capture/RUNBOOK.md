# chain-capture RUNBOOK — one capture-and-mint session

`chain-capture` is a developer utility. It records the Esplora responses a real
`did:btcr2` resolve asks for — the per-address `/address/{a}/txs` bodies and the
chain tip — into `fixtures/chain/`, and it mints the two scenarios that no
upstream vector covers so there is real chain data to record in the first place.

**None of this is on the test path.** The fixtures it writes are replayed
offline, so `cargo test` never starts a container, never contacts a network and
never needs a key. This document is the only thing that does. It is run by a
human, by hand, when the fixtures need to be produced or reproduced.

Every command below runs from the **`did-btcr2-rust` workspace root** — the
directory holding `Cargo.toml`, `crates/`, `fixtures/` and `test-suite/`. When
this repository is checked out as a submodule of the development superproject,
that is `did-btcr2-rust/`; `cd` into it first.

Build once up front so a compile does not interleave with the first command:

```sh
cargo build -p chain-capture
```

You need: Docker with the `compose` plugin, `unzip`, `curl`, and roughly 150 MB
of free disk for the unpacked regtest chain.

> **Run this on a machine you control, alone.** The Polar export publishes
> bitcoind's JSON-RPC on `18443` and the Esplora API on `3000` with **no host-IP
> prefix** (`'18443:18443'`, `'3000:3000'` in its `docker-compose.yml`), so
> Docker binds them on **all interfaces**, not loopback — the `127.0.0.1` in the
> commands below is where *you* reach them, not the limit of who can. The same
> holds for bitcoind's P2P port (`19444`), its two ZMQ ports (`28334`, `29335`)
> and electrs's `24224`. Only the Kubo (IPFS) node is published on loopback
> (`127.0.0.1:5001`, `127.0.0.1:8080`). The RPC credential is
> `polaruser:polarpass`, published in the export itself. For the duration of a
> session, anyone who can reach this host can spend the node's wallet and mine
> on the chain. That is acceptable on a single-user machine with a throwaway
> regtest chain and worthless coins; it is not acceptable on a shared host, a
> LAN you do not own, or anything reachable from the internet. If you must run
> it on such a host, prefix every published port of `backend1` and `electrs`
> with `127.0.0.1:` in the unpacked compose file before `docker compose up`.

---

## Session order

0. **Part 0** — before any chain capture: the capture gate resolves CAS sets
   from `fixtures/cas/`, so the CAS objects come first. Imports the regtest
   objects from the Polar export (no Docker) and fetches the mutinynet, signet
   and testnet4 objects from the test suite's gateway. Once the store is
   committed it is only re-run when the suite's sets change.
1. **Part 1** — stand the Polar chain up and capture the **52** drivable
   regtest sets. Leave the stack **running**.
2. **Part 2** — capture the **52** drivable sets on each of mutinynet, signet
   and testnet4, mutinynet first. Independent of Polar, so it can run before
   Part 1 or while the stack comes up.
3. **Part 3** — mint the scenarios. As written it is the first rung, on the
   same running Polar chain, and today only `poisoned` (Scenario B) is minted
   there: `clean` has climbed to mutinynet, and the committed
   `fixtures/chain/minted/clean-rotating-beacons.json` is that mutinynet
   capture. Scenario A's regtest command is kept as the recipe for a fresh
   first rung; run as written it writes over the mutinynet capture at the same
   path. To re-mint `clean` after a mutinynet reset, use the command under
   "Climbing to a public chain".
4. **Part 4** — tear the stack down, delete the unpacked chain, check what
   landed.

**Part 5** — how a set that carries `signals.json` is captured, what the
capture checks and what each refusal means — applies to every set in Parts 1
and 2, since every set the tool captures carries that record. It also covers
capturing one set from any checkout of the test suite into any output
directory, and the live smoke recipe, which writes only to a scratch directory.

Every set records its `recordedTip`, the chain tip its outputs were recorded
against, and every capture pins the resolve to it: the regtest sets to **601**,
which is the untouched export's own tip. Every committed capture replays from
its own file — nothing in the test suite reads a live chain. Because the tip is
pinned, blocks mined after the record do not change what a capture checks: a
re-capture works as long as the live tip is at or above `recordedTip` and none
of the set's beacons has an announcement confirmed above it. Part 1 still comes
before Part 3 in one sitting, so that the regtest captures are taken from the
export exactly as shipped.

---

## Pacing and rate limits

Every `capture` session against a hosted indexer (mutinynet, signet,
testnet4) paces itself. Request starts are at least **500 ms** apart
across the whole session: the resolve, the tip check and the block fetches
share one clock, so a session never bursts. A regtest session is unpaced; the
indexer is your own container.

An HTTP 429 (rate limited) answer is retried, up to **5 attempts** in all, after
waiting 1, 2, 4 and 8 seconds. A 429 that carries `Retry-After` in seconds
waits that long instead when it is longer, up to 60 seconds; a date or anything
else in the header is ignored. The retry sits below the recorder, so a 429 body
never lands in a fixture. Any other non-2xx answer and any network error are
not retried; they fail the row as before.

A session that is still rate limited after the last attempt fails the row with
`HTTP 429 from <url> after 5 attempts` in its cause chain and writes nothing for
it. Wait a few minutes and re-run the same command; the capture is idempotent.

---

## Part 0 — CAS objects

Fills `fixtures/cas/<network>/<cid>` with the objects the test-suite sets fetch
by hash: the genesis documents of sets whose DID is an `x1` with no sidecar
document, the updates no sidecar carries, and the CAS Announcements no sidecar
carries. The SMT-beacon sets 11a and 11b read their genesis document and update
from CAS and need no CAS Announcement: an SMT signal's bytes are the tree's root,
and its proof travels in the sidecar. Each file holds the object's exact bytes,
with no extension, under its CIDv1 (raw codec, sha2-256) in multibase base32.
The bytes are never re-serialized, so `.gitattributes` marks the store `-text`.

Which objects are needed is derived from the vector files alone, the same way
for both commands: **18 per network, 72 in all**. A block or a gateway answer
nobody needs is not copied, a needed object that cannot be found fails the
run, and a test keeps the committed store equal to the needed set.

The derivation reads each `signals.json` entry's beacon type from the set's
genesis document (`other.json` or the sidecar), and stops the run before any
object is read on a set it cannot read:

| Refusal | What it means |
|---|---|
| `… signals.json is unusable: entry N …` (another DID's beacon, a cohort on a Singleton Beacon, a CAS or SMT entry without `cohort`, a service type that is no beacon type, an update that does not hash to a Singleton signal, an SMT entry naming another update than its SMT Proof announces) | A malformed set. Report it upstream. |
| `entry N is a cohort signal on beacon …, which no genesis document of the set declares — this tool …` | Not a defect in the set: an update may add a CAS or SMT Beacon, and this tool does not read the beacons updates add (nor a `k1` set's, whose genesis declares only Singleton Beacons). Capturing such a set needs the tool extended to read the beacon's type from the updates; do not report the set upstream. Until then, the network's derivation stops on it. |

Nothing here needs Docker or a key. You need `unzip` and HTTPS access to the
gateway.

### 1. Regtest, from the Polar export

The export carries the regtest Kubo node's repository; its flatfs blockstore
holds each object as one raw block file. Unpack only that directory, flat, into
a fresh scratch directory outside the repository (`unzip`'s `*` matches across
`/`, and `-j` drops the two-letter shard directories), then import it:

```sh
rm -rf /tmp/btcr2-cas-blocks && mkdir -p /tmp/btcr2-cas-blocks
unzip -j -q test-suite/regtest/did-btcr2.polar.zip 'volumes/ipfs/blocks/*' -d /tmp/btcr2-cas-blocks
cargo run -q -p chain-capture -- cas-import --network regtest --blocks /tmp/btcr2-cas-blocks
rm -rf /tmp/btcr2-cas-blocks
```

`cas-import` hashes every regular file and never trusts its name. It prints one
line per needed object and then the files it skipped, all `not needed`: the
4-byte empty directory node and the flatfs bookkeeping files `SHARDING`,
`_README` and `diskUsage.cache`. Expected: **18 written**, 4 files skipped.

### 2. mutinynet, signet and testnet4, from the gateway

The test suite's public objects are served by `https://ipfs.jintek.co`: no
authentication, a single host. The tool has no built-in gateway. `cas-fetch`
fetches through the client's IPFS gateway source, the one the CLI and the HTTP
binding use: the same URL rule, `<gateway>/ipfs/<cid>?format=raw` with
`Accept: application/vnd.ipld.raw` for each needed CID, and a body read to at
most 4 MiB. The CLI's `--ipfs-gateway` and the HTTP binding's
`--ipfs-gateway <network>=<url>` take the same URLs: `https://ipfs.jintek.co`
for these three networks, and `http://127.0.0.1:8080` (the Polar stack's Kubo
gateway, while it runs) for regtest. Run the three one after
another, never in parallel, mutinynet first: requests are paced like a hosted
indexer (see "Pacing and rate limits"), and two sessions at once would double
the rate against the one host.

```sh
cargo run -q -p chain-capture -- cas-fetch --network mutinynet --gateway https://ipfs.jintek.co
cargo run -q -p chain-capture -- cas-fetch --network signet --gateway https://ipfs.jintek.co
cargo run -q -p chain-capture -- cas-fetch --network testnet4 --gateway https://ipfs.jintek.co
```

Expected: **18 written** per network. A gateway URL that is not an absolute
`http` or `https` URL, that carries an `@`, a query string or a fragment, or
whose path ends in `/ipfs`, is refused while the arguments are
parsed, before the session line and any request: an argument error naming
`--gateway` with the reason, without echoing the URL.

### 3. What each object is checked against

Before anything is written, each object is checked in this order, and the first
failure is reported against its CID:

1. its raw SHA-256 is the CID's digest;
2. its size is within the bound the resolver applies to its role (the document
   bound for a genesis document or an update, the announcement bound for a CAS
   Announcement);
3. it is JSON, and the core parses it as the role it is needed in;
4. its raw bytes are its JCS form: an update or an announcement by its JSON
   Document Hash, a genesis document by minting the set's own DID from it;
5. for an announcement, the entry for each DID that uses it is the hash of the
   update that DID's set signals through it.

The write is atomic (`<cid>.tmp`, then a rename) and idempotent. Every refusal
writes nothing for that object; the run goes on with the others and then fails
with `N of 18 needed CAS objects were not captured`.

| Refusal | What it means |
|---|---|
| `the bytes' SHA-256 is not the CID's digest` | The block or the answer is not that object. From the gateway, a broken or substituted answer: re-run later. From the blockstore it cannot happen, since the import keys by the hash. |
| `the object is N bytes, over the M-byte bound of its role` | No resolver would accept it; report the set upstream. |
| `the object is not JSON` / `does not parse as the … it is needed as` | The bytes hash right but are not a genesis document, update or announcement the core accepts; report the set upstream. |
| `the … is not in JCS form: its raw SHA-256 is not the SHA-256 of its canonical JSON` | A conformant resolver refuses this object (`INVALID_DID_UPDATE` for an update or a CAS Announcement, `INVALID_DID_DOCUMENT` for a genesis document), so the sets using it cannot resolve as their outputs say. A question for the vector author; never patch the bytes here. |
| `the genesis document mints …, not …` | Either the bytes are not canonical, or the document belongs to another DID: the resolver refuses it (`INVALID_DID_DOCUMENT`). A question for the vector author. |
| `the CAS Announcement's entry for … is not the update that DID's set signals` | The set's update file and its announcement disagree. A question for the vector author. |
| `needed by …, but no block holds it` | The blockstore lacks the object: check the archive is the suite's current export. |
| `the gateway did not provide it (HTTP 404, 410 or 504, or no answer in time)` | The gateway lacks that object, or timed out fetching it. Check the CID and the network; for a gateway that fetches from the IPFS network, re-run later. |
| `the gateway answered more than 4194304 bytes` | The answer is over the 4 MiB the client reads for one object and was not read past it; no role allows a larger object. A wrong or substituted answer: check the gateway URL. |
| `the gateway answered HTTP N` / `the gateway request did not complete` | A transport failure, not the object's: re-run the same command later. |
| `already holds other bytes for this CID; delete it to capture again` | The store holds other bytes under this name, which cannot hash to it. Delete that file and re-run. |

### 4. Check what landed

```sh
find fixtures/cas -type f | wc -l   # 72
git status --short fixtures/cas/
```

Running §1 and §2 again writes nothing new: every object reports `unchanged`
and `git status` shows no modification.

---

## Part 1 — regtest sets

Captures the 52 drivable regtest sets, each at `recordedTip` 601. The
expected outcome is the set's own `resolve/output.json`; the scenario name is
the one in `test-suite/regtest/README.md`.

| Scenario | Set | Expected outcome |
|---|---|---|
| 02-k1-sidecar-update | `regtest/k1/qgph7nre` | versionId 2, confirmations ≥ 319 |
| 04-x1-sidecar-update | `regtest/x1/q2z78yxz` | versionId 2, confirmations ≥ 319 |
| 06-x1-cas-3-updates | `regtest/x1/qfgeftze` | versionId 4, deactivated, confirmations ≥ 276 |
| 07-k1-sidecar-deactivate | `regtest/k1/qgpx06u2` | versionId 2, deactivated, confirmations ≥ 319 |
| 08-x1-cas-update-deactivate | `regtest/x1/qtg5vcwk` | versionId 3, deactivated, confirmations ≥ 297 |
| 09a-x1-cas-update-announcement | `regtest/x1/qg5kgjm0` | versionId 2, confirmations ≥ 319 |
| 09b-x1-cas-update-announcement-paired | `regtest/x1/qfmlfxut` | versionId 2, confirmations ≥ 319 |
| 10a-x1-sidecar-update-cas-announcement | `regtest/x1/qgxluz9h` | versionId 2, confirmations ≥ 319 |
| 10b-x1-sidecar-update-cas-announcement-paired | `regtest/x1/qtxu0aj9` | versionId 2, confirmations ≥ 319 |
| 11a-x1-cas-update-smt-proof | `regtest/x1/qfgm2swr` | versionId 2, confirmations ≥ 17 |
| 11b-x1-cas-update-smt-proof-paired | `regtest/x1/qfzppzx5` | versionId 2, confirmations ≥ 17 |
| 12a-x1-sidecar-update-smt-proof | `regtest/x1/qfwwah7z` | versionId 2, confirmations ≥ 17 |
| 12b-x1-sidecar-update-smt-proof-paired | `regtest/x1/qf9ruh87` | versionId 2, confirmations ≥ 17 |
| 13-k1-update-p2wpkh | `regtest/k1/qgpseq0v` | versionId 2, confirmations ≥ 319 |
| 14-k1-update-p2tr | `regtest/k1/qgpw4847` | versionId 2, confirmations ≥ 319 |
| 15-x1-beacon-rotation | `regtest/x1/qfaqdrxu` | versionId 3, confirmations ≥ 297 |
| 16-x1-beacon-add-then-use | `regtest/x1/qt04c7dn` | versionId 3, confirmations ≥ 297 |
| 17-x1-vm-add-rotate-authentication | `regtest/x1/qg935lwg` | versionId 3, confirmations ≥ 297 |
| 18-x1-embedded-invocation-key | `regtest/x1/qtrhj3w0` | versionId 2, confirmations ≥ 319 |
| 19-x1-relative-ids | `regtest/x1/qtk24dpv` | versionId 2, confirmations ≥ 319 |
| 20-k1-cas-update | `regtest/k1/qgphrh53` | versionId 2, confirmations ≥ 319 |
| 21-k1-deactivate-then-update | `regtest/k1/qgpgm6kn` | versionId 2, deactivated, confirmations ≥ 319 |
| 22-x1-three-updates-resolution-options | `regtest/x1/qg4zny9h` | versionId 4, confirmations ≥ 276 |
| 23-k1-duplicate-signal | `regtest/k1/qgp0enf0` | versionId 3, confirmations ≥ 297 |
| 24-k1-removed-beacon-signal | `regtest/k1/qgpz0cp4` | versionId 2, confirmations ≥ 319 |
| 25a-x1-smt-update-no-nonce | `regtest/x1/qfqxmcf0` | versionId 2, confirmations ≥ 17 |
| 25b-x1-smt-nonce-no-update | `regtest/x1/qtcszm9j` | versionId 1, confirmations 0 |
| 25c-x1-smt-empty-index | `regtest/x1/q2tyuy6t` | versionId 1, confirmations 0 |
| 26-k1-signal-below-current-height | `regtest/k1/qgpqx326` | versionId 2, confirmations ≥ 15 |
| n05-x1-missing-update-data | `regtest/x1/qfuuz6h4` | error `MISSING_UPDATE_DATA` |
| n10-k1-invalid-update-context-member | `regtest/k1/qgp040ju` | error `INVALID_DID_UPDATE` |
| n11-k1-invalid-update-context-order | `regtest/k1/qgpejq0v` | error `INVALID_DID_UPDATE` |
| n12-k1-invalid-update-proof-context | `regtest/k1/qgpnkuln` | error `INVALID_DID_UPDATE` |
| n13-k1-invalid-update-capability-action | `regtest/k1/qgpf5yjw` | error `INVALID_DID_UPDATE` |
| n14-k1-invalid-update-capability-encoding | `regtest/k1/qgpw65qy` | error `INVALID_DID_UPDATE` |
| n15-k1-invalid-update-proof-purpose | `regtest/k1/qgp6fp4d` | error `INVALID_DID_UPDATE` |
| n16-x1-invalid-update-unauthorized-method | `regtest/x1/qty0lp74` | error `INVALID_DID_UPDATE` |
| n17-k1-invalid-update-unknown-method | `regtest/k1/qgp5wcmx` | error `INVALID_DID_UPDATE` |
| n18-k1-invalid-update-proof-value | `regtest/k1/qgp2ht79` | error `INVALID_DID_UPDATE` |
| n19-k1-invalid-update-source-hash | `regtest/k1/qgpmreat` | error `INVALID_DID_UPDATE` |
| n20-k1-invalid-update-target-hash | `regtest/k1/qgp3e09g` | error `INVALID_DID_UPDATE` |
| n21-k1-invalid-update-version-skip | `regtest/k1/qgpxl5uu` | error `LATE_PUBLISHING_ERROR` |
| n22-k1-invalid-update-patch-missing-path | `regtest/k1/qgp5fh0e` | error `INVALID_DID_UPDATE` |
| n23-k1-invalid-update-patch-changes-id | `regtest/k1/qgpl0zen` | error `INVALID_DID_UPDATE` |
| n24-k1-invalid-update-patch-invalid-document | `regtest/k1/qgpq3zd0` | error `INVALID_DID_UPDATE` |
| n25-k1-invalid-update-created-after-block | `regtest/k1/qgpq4wrg` | error `INVALID_DID_UPDATE` |
| n26-k1-invalid-update-expires-before-mediantime | `regtest/k1/qgp33y4v` | error `INVALID_DID_UPDATE` |
| n27-k1-invalid-update-expires-before-created | `regtest/k1/qgpp9e44` | error `INVALID_DID_UPDATE` |
| n28-k1-late-publishing | `regtest/k1/qgpepnx0` | error `LATE_PUBLISHING_ERROR` |
| n29-x1-smt-proof-hash | `regtest/x1/qgncuznq` | error `INVALID_SIGNAL_DATA` |
| n30-x1-smt-proof-root-id | `regtest/x1/qf0zm452` | error `MISSING_UPDATE_DATA` |
| n31-x1-smt-proof-withheld | `regtest/x1/qttq27ml` | error `MISSING_UPDATE_DATA` |

The 23 sets that expect an error are captured too. For those the gate proves
that the chain makes the resolve fail with a specification error, and the
fixture records exactly what the resolver asked for on the way to that failure;
which code is right is asserted by the conformance harness on the run that
follows. Of the regenerated regtest sets, only the ones with no beacon signal
at all are not captured (see Part 5).

Ten of the sets use a Sparse Merkle Tree beacon: 11a, 11b, 12a, 12b, 25a, 25b,
25c, n29, n30 and n31. An SMT signal's bytes are the tree's root, and the set's
proof travels in its sidecar. 11a and 11b read their genesis document and
update from `fixtures/cas/regtest/`, so Part 0 comes first; the other eight
carry theirs in the sidecar.

### 1. Unpack the Polar export OUTSIDE the repository

~8 MB zipped, ~120 MB unpacked, 179 entries. None of it is ever committed, so
it is unpacked to a scratch path rather than anywhere under the working tree.
Unpack into a **fresh** directory: an older export unpacked at the same path
would leave its chain and index files behind, mixed with the new ones.

```sh
unzip -l test-suite/regtest/did-btcr2.polar.zip | head -8
rm -rf /tmp/btcr2-polar
mkdir -p /tmp/btcr2-polar
unzip -q test-suite/regtest/did-btcr2.polar.zip -d /tmp/btcr2-polar
test -f /tmp/btcr2-polar/docker-compose.yml && echo 'compose file at archive root: OK'
```

The archive unpacks **flat**: `docker-compose.yml` and `export.json` sit at the
archive root, next to `volumes/bitcoind/backend1`, which carries the bitcoind
blocks and the electrs index, and `volumes/ipfs`, the Kubo node's repository.
The listing step exists so that a future
re-packaging that nests everything one level deeper is caught here, instead of
as a confusing `docker compose` failure two steps later. If the listing shows a
single top-level directory, point the later `-f` paths inside it.

### 2. Raise bitcoind's maximum tip age BEFORE starting anything

**Required, not optional, and it gets more required every day.** Add one flag to
bitcoind's command in the unpacked compose file:

```sh
sed -i 's/ -blockfilterindex=1 -peerblockfilters=1/&\n      -maxtipage=999999999/' \
  /tmp/btcr2-polar/docker-compose.yml
grep -q 'maxtipage' /tmp/btcr2-polar/docker-compose.yml && echo 'maxtipage set: OK'
```

Bitcoin Core reports `initialblockdownload: true` for any chain whose tip is
older than `-maxtipage` (default 86400 seconds — one day), *regardless of whether
the chain is fully synced*. This chain's tip carries a fixed date in the past
that recedes further every day, so on any machine it is permanently in
"initial block download" as far as the flag is concerned. electrs's startup loop
gates on exactly that flag: it logs

```
WARN waiting for bitcoind sync to finish: 601/601 blocks, verification progress: 100.000%
```

forever — announcing that sync is complete while refusing to serve — and never
opens its HTTP listener. Port 3000 accepts the TCP connection and immediately
resets it.

`-maxtipage` changes no chain state whatsoever: same tip, same block hash, same
heights, same `confirmations`. It only stops bitcoind from calling a
legitimately-old chain "syncing". Mining would also clear the flag, by giving the
tip a current timestamp, but it moves the tip; use `-maxtipage` so the captures
are taken from the export exactly as shipped. The sed anchors on the last line
of bitcoind's folded `command:` in the export's compose file
(`-blockfilterindex=1 -peerblockfilters=1`); if a future export changes that
line, the `grep` confirmation fails and the anchor needs updating.

### 3. Start the containers

```sh
USERID=$(id -u) GROUPID=$(id -g) \
  docker compose -f /tmp/btcr2-polar/docker-compose.yml up -d
```

Three services come up: `polar-n3-backend1` (bitcoind 30.0, regtest,
`-txindex=1`), `esplora-electrs`, which serves the Esplora HTTP API, and
`polar-n3-ipfs` (Kubo, offline, RPC on `127.0.0.1:5001`, gateway on
`127.0.0.1:8080`), which holds the CAS objects of the sets that use CAS
delivery. The capture reads those objects from `fixtures/cas/regtest/` (Part 0),
so the Kubo node is not used here, but it is part of the export and comes up
with it. The compose file passes
`USERID`/`GROUPID` through to bitcoind, which is what keeps the unpacked volume
readable by the container.

If you started the stack before applying step 2, apply it now and re-run the
`up -d` above — it recreates bitcoind with the new flag — then
`docker restart esplora-electrs`. The chain lives in a bind-mounted volume, so
recreating the container does not touch it.

### 4. Smoke-test BOTH endpoints before capturing

electrs needs a moment to open its index after a cold start, and bitcoind may
need to load its default wallet. Do not proceed until both answer.

```sh
curl -s http://localhost:3000/blocks/tip/height ; echo
curl -s --user polaruser:polarpass -H 'content-type: application/json' \
  --data '{"jsonrpc":"1.0","id":"rb","method":"getblockcount","params":[]}' \
  http://127.0.0.1:18443/ ; echo
```

- `http://localhost:3000` is the Esplora API (electrs), and the endpoint every
  capture and mint command below names.
- `http://127.0.0.1:18443` is bitcoind's JSON-RPC port. `polaruser:polarpass` is
  the export's own published credential on a throwaway chain — it is in the
  compose file and in the electrs `--cookie` argument. Both ports are published
  on all interfaces, not just loopback; see the caution at the top of this
  document.

An untouched export reports 601 on both, which is every regtest set's
`recordedTip`. A higher number means this copy has been mined on (a previous
Part 3, for instance). That is harmless for minting, and the captures pin 601
whatever the live tip, but unpack fresh before capturing anyway, so that the
recorded bodies come from the export as shipped. A number below 601 means the
index is not fully loaded: wait and retry.

### 5. Capture

```sh
cargo run -q -p chain-capture -- \
  capture --network regtest --esplora-url http://localhost:3000
```

`regtest` has no default Esplora endpoint on purpose — there is no hosted one —
so `--esplora-url` is required and the tool says so if you forget it.

For each set the tool resolves the DID **for real** through a recording
transport, with the chain tip pinned to the set's `recordedTip`, and refuses to
write unless the outcome matches the set's `resolve/output.json` and the
announcements on chain match its `signals.json` exactly. Part 5, "What a
capture checks", lists every check and "Refusals, and what to do" every
refusal.

Only then does it write `fixtures/chain/regtest/<k1|x1>/<short-id>.json`, with
`tip_height` set to the `recordedTip`. The fixture also carries the
`/block/{hash}` header of every block an announcement confirmed in, fetched
after the resolve, so a replay under a `versionTime` bound can read the block's
`mediantime` (see `TESTING.md`, "`versionTime` probes need the announcements'
blocks").

### 6. Read the summary

The session table goes to stderr, one row per set: addresses captured, how
many of them came back empty (a captured state, not a failure), signals proved,
the confirmations check, and the fixture path. The resolver's count must equal
the count the set's record derives, and the set's stated count is a lower bound
on it, so the check reads `N == derived D, >= stated M ok`; a set that states
no count reads `N == derived D ok (vector states none)`, and a set that expects
an error reads `n/a`. Below the table: which sets are drivable now, each
failure with its full cause chain, and the `recordedTip` (or range of them)
the `confirmations` of every positive set were measured against.

A row reading `FAILED, nothing written` means exactly that — nothing was written
for that vector, and the other rows are unaffected.

### 7. Check what landed

```sh
git status --short fixtures/chain/
```

52 new files, for a fresh full capture. If any row failed, fix it and re-run
the whole capture: it is idempotent, and re-capturing a set that already
succeeded rewrites an equivalent file.

To add sets to a tree that already holds captures, capture each new set on its
own with `--vector <network>/<k1|x1>/<id>`, for example
`--vector regtest/x1/qg5kgjm0`. A whole-network run rewrites every committed
fixture of the network, and each rewritten file differs in its `captured_at`
even where nothing else changed. `git status --short fixtures/chain/` then shows
the new files (`??`) and no modified one (`M`).

**Adding the SMT sets to a tree that already has captures.** Capture the ten
SMT-beacon sets one `--vector` at a time, for the same reason. Run Part 0 first:
11a and 11b read their genesis document and update from `fixtures/cas/regtest/`,
and a set that needs the store fails before any request when it cannot be
opened.

```sh
for id in qfgm2swr qfzppzx5 qfwwah7z qf9ruh87 qfqxmcf0 qtcszm9j q2tyuy6t qgncuznq qf0zm452 qttq27ml; do
  cargo run -q -p chain-capture -- \
    capture --network regtest --esplora-url http://localhost:3000 --vector "regtest/x1/$id"
done
git status --short fixtures/chain/
```

Expected: ten new files under `fixtures/chain/regtest/x1/` and no `M` line.

### 8. Leave the stack running

Part 3 mints on this same chain. Teardown is Part 4, not now.

---

## Troubleshooting (Part 1)

**`curl: (56) Recv failure: Connection reset by peer` from port 3000.**
Two different faults produce this identical symptom. Read electrs's log before
deciding which one you have:

```sh
docker logs --tail 5 esplora-electrs
```

*If the log shows `waiting for bitcoind sync to finish: 601/601 blocks,
verification progress: 100.000%`* — repeating every five seconds, claiming
completion while refusing to serve — step 2 was skipped or did not take. This is
the stale-tip `initialblockdownload` latch, it is permanent, and no amount of
waiting or re-unpacking clears it. Apply step 2, re-run `up -d`, then
`docker restart esplora-electrs`. Confirm the flag is really in effect:

```sh
curl -s --user polaruser:polarpass -H 'content-type: application/json' \
  --data '{"jsonrpc":"1.0","id":"ibd","method":"getblockchaininfo","params":[]}' \
  http://127.0.0.1:18443/ | grep -o '"initialblockdownload":[a-z]*'
```

It must read `false`. While it reads `true`, electrs will never serve.

*If the log shows index or compaction activity* — that is the genuine cold
start. Wait and retry the smoke test; it can take a minute or two.

Prefer `-maxtipage` over mining to fix either one. The upstream README's advice
to mine six blocks does clear the flag, but mining moves the tip away from the
export as shipped, and the README itself notes that a set's `minConf`
sub-vectors hold only at `recordedTip`.

**Port 3000 or 18443 is already in use.**
Stop the conflicting service and start the stack again. Do not remap the ports:
the fixture records the endpoint it was captured from, and every command in this
document names the documented URL. A remapped session would file fixtures
claiming an endpoint nobody else can reach.

**`up -d` fails on volume permissions, or bitcoind exits immediately.**
The compose file passes `USERID`/`GROUPID` through, so export them exactly as in
step 3 rather than running `docker compose` bare. If the unpacked tree is owned
by another uid:

```sh
sudo chown -R "$(id -u):$(id -g)" /tmp/btcr2-polar
```

then retry step 3.

**A row fails with a confirmations mismatch.**
The capture is pinned to the set's `recordedTip`, so mining on this copy does
not cause it. The count the resolver reports must equal the derived count:
`recordedTip - blockHeight + 1` for the `signals.json` entry announcing the
resolved version, or `0` at genesis. The chain has already been proved against
`signals.json` by then, so the heights are right; a mismatch in either
direction means the resolver anchored its count on a different block — a
later one if it reports fewer, an earlier one if it reports more. A nonzero
count at genesis means it anchored on an announcement it did not apply.
Establish which block the resolver counts from before re-running. Do **not**
pin a fabricated tip to make the arithmetic come out: a back-derived tip would
make the assertion circular and unable to fail. A set whose stated count is
above the derived one, or whose stated version no entry announces, is refused
when it is loaded; see the refusals table under "Refusals, and what to do".

**A row fails with a signal that is not on chain.**
An entry in the set's `signals.json` has no announcement at the captured
addresses. Re-unpack the export into a clean directory and retry the whole of
Part 1 before concluding anything about the resolver — a partially-synced
electrs index produces exactly this symptom.

**A row fails with an announcement above `recordedTip`, or unconfirmed.**
Something announced on one of the set's beacons after the set was recorded.
On a fresh unpack this cannot happen; on a copy that was mined on, unpack fresh.

---

## Part 2 — mutinynet, signet and testnet4 sets (live chains)

Captures the 52 drivable sets on each public network. Each network's sets are
listed in `DRIVABLE_VECTORS` in `src/targets.rs` and described in that
network's `README.md` in the test suite; the scenarios are the same 52 as in
Part 1, minted again on each chain. The CAS sets among them read their content
from `fixtures/cas/<network>/` (Part 0), never from a gateway.

### 1. Capture, mutinynet first

Nothing to stand up. Each network has a default Esplora endpoint
(`https://mutinynet.com/api`, `https://mempool.space/signet/api`,
`https://mempool.space/testnet4/api`), so no `--esplora-url` is needed. Run the
three one after another, never in parallel: each session is paced on its own,
and two at once against mempool.space would double the request rate.

```sh
cargo run -q -p chain-capture -- capture --network mutinynet
cargo run -q -p chain-capture -- capture --network signet
cargo run -q -p chain-capture -- capture --network testnet4
```

A network takes a few minutes: roughly eight paced requests per set, at least
500 ms apart.

To add sets to a tree that already holds this network's captures, capture each
new set with `--vector`, as in Part 1 §7, mutinynet first:

```sh
cargo run -q -p chain-capture -- capture --network mutinynet --vector mutinynet/x1/q5kssq8u
```

The ten SMT-beacon sets of each network (11a, 11b, 12a, 12b, 25a, 25b, 25c,
n29, n30 and n31, as in Part 1) are added to a tree that already has captures
the same way, one network after another. Run Part 0 first: 11a and 11b read
their genesis document and update from `fixtures/cas/<network>/`.

```sh
for id in q4as9ul0 q4zfcvh0 q53st3h5 q5cegwvp q5x8n94l qh2etls9 qhwkcy3u qhyt2nkm qk66z56a qklrxhg4; do
  cargo run -q -p chain-capture -- capture --network mutinynet --vector "mutinynet/x1/$id"
done
for id in q8sxjrau q8wpt5qu q9pspvd9 q9wkxze8 qxqfmajn qxrwycar qxsfdgg9 qxvg5h46 qy0glluz qyuvshka; do
  cargo run -q -p chain-capture -- capture --network signet --vector "signet/x1/$id"
done
for id in q3kwecw9 q3wj7wpq qj0ku5u9 qj7t8rsc qn7jezzt qs3ep4v7 qsjx2r7d qsk6l540 qsp4ahzq qsvhmpzp; do
  cargo run -q -p chain-capture -- capture --network testnet4 --vector "testnet4/x1/$id"
done
git status --short fixtures/chain/
```

Expected: thirty new files, ten under each network's `x1/`, and no `M` line.

### 2. The pinned tips

Every capture is pinned to its set's `recordedTip`. On signet (323394) and
testnet4 (153720) every set shares one. On mutinynet the sets were recorded
one after another while the chain moved, so each carries its own, from 3449794
to 3449805, and the session footer states the range. A mutinynet set's stated
`confirmations` can sit one below what its own `recordedTip` gives, where the
count was read a block before the tip was recorded; the set's contract is "at
least the recorded value", so the capture accepts it.

### 3. Why mutinynet cannot wait

mutinynet is a live test network **that gets reset**. When it is, these sets'
chain data is gone permanently: nobody holds the transactions, and no one can
re-capture them. Capture them first, in the same sitting as everything else.

Note the asymmetry with what Part 3 produces. Our own minted scenarios survive a
reset, because Part 3 exists and can be run again on a fresh chain. The test
suite's sets' chain data cannot.

```sh
git status --short fixtures/chain/
```

208 new files now, for a fresh full capture: 52 under each of `fixtures/chain/regtest/`,
`fixtures/chain/mutinynet/`, `fixtures/chain/signet/` and
`fixtures/chain/testnet4/`.

---

## Part 3 — mint the two scenarios on the Polar chain (first rung)

Everything broadcast in this part goes to the **local, disposable regtest chain
from Part 1**, and blocks are produced on demand by the tool. Nothing is
published publicly, there is no faucet on the critical path, and if a run goes
wrong the whole chain can be thrown away and re-unpacked. That is what makes
this the first rung: the same commands run against a public chain later, and the
differences are spelled out at the end of this part.

Two DIDs are minted, from **two separate keys**. A real on-chain fork aborts
resolution, so one DID cannot carry both a clean multi-update history and the
anomaly; the tool refuses to mint the fork on a DID a clean session already
claims.

### Scenario A — `clean-rotating-beacons`

Three updates, announced from three different beacons — the genesis P2WPKH,
then the P2WPKH beacon that the version 2 update **added**, then the genesis
P2PKH — each confirmed in its own block, ending with the DID deactivated on
chain. Announcing version 3 from a beacon that version 2 introduced, between
two announcements from genesis beacons, is the history a resolver only
sequences correctly if it scans the added beacon before it judges the next
tuple: a replayed resolve issues a second round of requests naming that
address, and the round carries a real announcement.

> **The committed `clean` capture is the mutinynet mint, not a regtest one**
> (see "The minted DIDs" and "Climbing to a public chain" at the end of this
> part). The steps below are the first-rung recipe, kept for a fresh regtest
> mint. The command in step 2 writes
> `fixtures/chain/minted/clean-rotating-beacons.json`; run as written it
> replaces the mutinynet capture at that path with a regtest one, and the
> fixture guard in `crates/did-btcr2-resolver-http/tests/fixtures.rs` fails
> until `crates/did-btcr2-resolver-http/FIXTURES.md` §7.2 and "The minted
> DIDs" below describe the new file. To re-mint `clean` after a mutinynet
> reset, use the mutinynet command under "Climbing to a public chain" instead;
> a new capture there needs the same two records.

#### 1. Generate a throwaway key, outside both repositories

```sh
mkdir -p ~/.btcr2-mint && chmod 700 ~/.btcr2-mint
head -c 32 /dev/urandom | xxd -p -c 32 > ~/.btcr2-mint/clean.hex
chmod 600 ~/.btcr2-mint/clean.hex
```

This key controls one minted DID and is used for nothing else, ever. Keeping it
and the state files outside both working trees is the primary control; the
`*.hex` and `*-state.json` entries in both `.gitignore` files are defence in
depth, for the operator who puts them in the working directory anyway.

Put the node's RPC credential in a file beside it, rather than on the command
line:

```sh
printf 'polaruser:polarpass' > ~/.btcr2-mint/bitcoind.auth
chmod 600 ~/.btcr2-mint/bitcoind.auth
```

`--bitcoind-auth <user:pass>` still works and is fine for a regtest stack whose
credential is a published fixture, but the value sits in `/proc/<pid>/cmdline`
for the life of the process — readable by any user on the machine — lands in
shell history, and shows up in `ps`. On every chain past this one, use
`--bitcoind-auth-file`. Naming both is refused rather than silently resolved.

#### 2. Run the scenario

```sh
cargo run -q -p chain-capture -- \
  mint --scenario clean --network regtest \
  --esplora-url http://localhost:3000 \
  --bitcoind-url http://127.0.0.1:18443 \
  --bitcoind-auth-file ~/.btcr2-mint/bitcoind.auth \
  --key-file ~/.btcr2-mint/clean.hex \
  --state-file ~/.btcr2-mint/clean-state.json --fee 1000
```

The first invocation prints the DID it derived from the key, its three genesis
beacon addresses in document order (P2PKH, P2WPKH, P2TR), and the funding plan
for the three that will announce — beacon 1, then beacon 3 (the P2WPKH address
the version 2 update adds, derived from the same key), then beacon 0. Then it
funds, signs, broadcasts, mines and waits, step by step; the version 3
announcement is signed with the added beacon's own derived key.

The `--bitcoind-*` flags are what let it produce a block: the export ships
`"autoMineMode": 0`, so nothing else on this chain will. They are flags rather
than defaults so the same command shape works on every chain — a defaulted node
URL would be a hardcoded chain hiding in an argument parser, and would let the
tool reach a node the operator never named. Add `--yes` to skip the per-broadcast
confirmation prompt.

#### 3. Funding is automatic here

On regtest the tool sends each announcing beacon its funding from the node's own
wallet and mines the transfer, so there is nothing to do by hand. If the wallet
reports no spendable balance it first mines 101 blocks to mature a coinbase.

#### 4. Cadence

Each step waits for **its own** confirmation before the next update is built and
signed, and on this chain that confirmation is one block mined on demand. The
three announcements therefore land at three heights the tool **chose** rather
than raced for, and the two height gaps are what give the replay something to
sequence. Expect the whole scenario to take seconds, not minutes.

#### 5. Settling

After the last step confirms, the tool brings the tip five blocks past it
(`SETTLEMENT_BLOCKS`), so the last announcement has six confirmations — the
resolver's default `minConf` — by the time the fixture is captured. On this
chain that is five blocks mined on demand; a re-run of a completed session
finds the tip already there and mines nothing. A fixture captured without this
step replays only with `minConf` lowered to one; both committed fixtures were
minted with it and replay under the default.

#### 6. Resuming

Re-running the same command with the same `--state-file` continues where it
stopped. It never mints a second DID: a step already confirmed is skipped, and a
step that was broadcast but not yet confirmed is **waited for** by its recorded
txid rather than re-announced. The state file holds the DID, the beacon
addresses, the txids and the signed updates — all public chain data — and **no
key material**.

If the state file is lost mid-session, the DID is orphaned: its history is on
chain, the updates that produced it are not recoverable from anywhere else, and
the only way forward is a fresh key and a fresh DID.

A resume whose `--scenario`, `--network` or derived DID disagrees with the state
file is refused, naming the field, so a session cannot silently continue against
another chain or another key.

### Scenario B — `late-publishing-fork`

Two conflicting version 2 announcements from one beacon, both signed against the
retained genesis document, confirmed in different blocks.

```sh
mkdir -p ~/.btcr2-mint && chmod 700 ~/.btcr2-mint
head -c 32 /dev/urandom | xxd -p -c 32 > ~/.btcr2-mint/poisoned.hex
chmod 600 ~/.btcr2-mint/poisoned.hex

cargo run -q -p chain-capture -- \
  mint --scenario poisoned --network regtest \
  --esplora-url http://localhost:3000 \
  --bitcoind-url http://127.0.0.1:18443 \
  --bitcoind-auth-file ~/.btcr2-mint/bitcoind.auth \
  --key-file ~/.btcr2-mint/poisoned.hex \
  --state-file ~/.btcr2-mint/poisoned-state.json --fee 1000
```

Use a **different key file** from scenario A. If both scenarios are handed the
same key they derive the same DID, and the tool refuses — publishing a
conflicting announcement on the clean DID would abort its resolution and destroy
that scenario's coverage permanently.

The session settles the chain five blocks past the second branch before it
proves the fork, exactly as scenario A does, and the proof runs under the
resolver's default `minConf`: what is proved is what the fixture's replay sees.

The two announcements must land in **different blocks**: the resolver orders
signals by `targetVersionId`, block height, then txid (display byte order) and
beacon address, so two version 2 announcements in one block get a fixed order
that is not necessarily the order the session published them, and the fork
scenario needs them in published order. On this chain the tool guarantees the
separation by mining between them. If it ever reports `SameBlock` anyway, the
recovery is to **delete the state file, generate a fresh key and restart the
scenario from genesis** — not to re-run branch B, which is already confirmed by
the time the heights are compared and would only add a third version 2
announcement.

### Fixture emission

Each scenario finishes by resolving its own DID through a recording transport,
fetching the `/block/{hash}` header of every block its announcements confirmed
in (a replay under a `versionTime` bound compares against the block's
`mediantime`), and writing a self-contained fixture:

- `fixtures/chain/minted/clean-rotating-beacons.json`
- `fixtures/chain/minted/late-publishing-fork.json`

The clean resolve must report `versionId` 4 with `deactivated: true`; the
poisoned resolve must **fail** with `LATE_PUBLISHING`. A scenario that does not
reach its own expectation writes nothing, and neither does one whose captured
bodies fail to announce every update it minted.

Each fixture carries its own sidecar, its own expectation, the signal provenance
and the chain it was minted on. No height, tip or confirmations number is baked
into the expectation, because every rung regenerates all three.

Re-running a completed scenario with its state file re-emits the fixture without
broadcasting anything, so a deleted or corrupted fixture is recoverable as long
as the state file survives.

### The minted DIDs

Record them here after the session, so anyone who encounters them knows what
they are:

- `clean-rotating-beacons`:
  `did:btcr2:k1q5pew2jcfvr5v9x6vhkz67gfuyfs4ggtqxuq5hlm8wg7ydy26205evgxxrhdk`
  — minted on mutinynet at blocks 3443744 / 3443745 / 3443746, captured at tip
  3443751, resolves to version 4 and is deactivated; the version 3 announcement
  (block 3443745) is on the P2WPKH beacon the version 2 update added. Replaced
  the regtest mint of
  `did:btcr2:k1qgp74wu5cs4lq3vzxsgez4hjl9g23kf88gzl4lu2wpttv4y225zzk5sz2xa24`
  (blocks 760 / 762 / 764, tip 769) on 2026-09-21. The transaction ids, the
  funding transactions and the key disposition are recorded in
  `crates/did-btcr2-resolver-http/FIXTURES.md` §7.2.
- `late-publishing-fork`:
  `did:btcr2:k1qgph42l3n43ktt53mp7tnaty6wkddyy34caxkmgzkrw7zt0ee7pmp8sxx05pd`
  — minted on the disposable Polar regtest chain at blocks 771 / 773, captured
  at tip 778, two conflicting version 2 announcements from one beacon.

Both were minted with the settling step, so each tip sits five blocks past the
last announcement and the replay tests run under the default `minConf`. The
fork is still the regtest mint: its heights follow from where the original
regtest clean session left that chain's tip (769), which is why they start at
771 although the clean fixture no longer carries those heights.

The second one is a **deliberately malformed DID history, published for
testing**. Resolving it raises the spec's late-publishing error, which is the
entire point of it; it is not a defect and it is not to be repaired.

### Climbing to a public chain

Re-running Part 3 on a higher rung is the same command with a different
`--network` and **without** the `--bitcoind-*` flags, because those chains mine
themselves:

```sh
cargo run -q -p chain-capture -- \
  mint --scenario clean --network mutinynet \
  --key-file ~/.btcr2-mint/clean-mutinynet.hex \
  --state-file ~/.btcr2-mint/clean-mutinynet-state.json --fee 1000
```

What changes:

- **Funding.** The tool prints the addresses to fund and the faucet URL where it
  knows one, then polls instead of mining. Fund every listed beacon in one visit;
  the plan is printed before anything is broadcast for exactly that reason.
- **Cadence.** A confirmation takes a block interval instead of a moment, and
  settling five blocks past the last announcement is a wait of five intervals
  (the tool allows about an hour) rather than five blocks mined on demand.
- **Permanence.** The broadcast prompt says so: on any chain but regtest a
  broadcast cannot be recalled.
- **Endpoints.** `mutinynet`, `signet` and `testnet4` have default Esplora
  endpoints (`https://mutinynet.com/api`, `https://mempool.space/signet/api`,
  `https://mempool.space/testnet4/api`); `--esplora-url <url>` still overrides
  them. `regtest` has no default and always needs `--esplora-url`.
- **Pacing.** Requests to a hosted indexer are spaced and a rate-limited
  answer is retried; see "Pacing and rate limits".

What does not change: fresh keys, new DIDs, the fixtures regenerated wholesale,
and **no test edit**. The replay reads the DID, the heights and the block times
out of the fixture, so moving chains is an operator session rather than a code
change.

`clean` has climbed this rung: the command above ran on mutinynet on 2026-09-21
(the entry under "The minted DIDs"), asking 6 000 sats per announcing beacon
(`--fee` plus a 5 000 sat margin) and finishing in about five minutes. It is
the command to re-run after a mutinynet reset, under a fresh key and state
file; the new capture needs a new "The minted DIDs" entry and a new
`FIXTURES.md` §7.2 record, and the fixture guard fails until it has them.
`poisoned` is still the regtest mint.

---

## Part 4 — tear down and check what landed

```sh
docker compose -f /tmp/btcr2-polar/docker-compose.yml down
rm -rf /tmp/btcr2-polar
```

### What lands in the tree

**210** fixture files under `fixtures/chain/` — 208 test-suite captures (52 on
each of regtest, mutinynet, signet and testnet4) and two minted — each
pretty-printed, so a re-capture produces a reviewable line-oriented diff rather
than one enormous line.

Nothing else from a session is committed: not the unpacked Polar directory, not
the key files, not the state files.

```sh
find fixtures/chain -name '*.json' | wc -l   # 210
git status --short                           # only fixtures/chain/ paths
```

If the second command shows a `.hex` or a `-state.json` file, it came from
working inside the tree instead of `~/.btcr2-mint`; both `.gitignore` files
already cover those names, so it should be invisible — if it is not, move the
file out of the tree rather than adding another ignore rule.

### Re-capturing after Part 3

Part 3 moves the regtest tip, but the regtest captures are pinned to
`recordedTip` 601, and Part 3 announces only on its own fresh keys' beacons, so
a re-capture from the mined-on copy still passes the gates. Prefer a fresh
unpack anyway (Part 1 from step 1), so that the recorded bodies come from the
export as shipped.

---

## Part 5 — sets that carry signals.json

The test suite ships a `signals.json` in every set with a beacon signal on
chain: a bare array of the beacon signals the set was recorded against, every
entry carrying the same `recordedTip`. Every set this tool captures carries
one; a set without one has nothing on chain to capture. Parts 1 and 2 capture
such sets from the `test-suite/` submodule. One set can also be captured from
an explicit suite root:

```sh
cargo run -q -p chain-capture -- \
  capture --network <net> --suite-root <dir> --vector <net>/<k1|x1>/<id> [--out <dir>]
```

- `--suite-root <dir>` is a checkout of the test suite. The set is read from
  `<dir>/<net>/<k1|x1>/<id>/` and must carry `signals.json`; a set without one
  is refused.
- `--vector` is required with `--suite-root`, and the id must have the form
  `<network>/<k1|x1>/<id>` with lowercase letters and digits in the last part.
  `--network` must name the directory the set is filed under.
- `--out <dir>` writes the fixture to `<dir>/<net>/<k1|x1>/<id>.json` instead of
  under `fixtures/chain/`. Without it, the fixture lands in the tree.
- The main `resolve/input.json` may omit `resolutionOptions.sidecar`; it is
  read as `{}`, as the conformance harness reads it for a set with
  `signals.json`.
- mutinynet, signet and testnet4 use their default endpoints, and every session
  against them is paced (see "Pacing and rate limits"). regtest needs
  `--esplora-url`.

### The pinned tip

The session first asks the endpoint for its tip. It then resolves the DID with
the chain tip pinned to the set's `recordedTip`, not the live tip, and writes
`tip_height = recordedTip` into the fixture. The replayed `confirmations` are
therefore the ones the set was recorded with, however far the chain has moved
since.

### What a capture checks

- **The outcome.** For a positive set, the resolved `didDocument`, `versionId`
  and `deactivated` flag must match the set's `resolve/output.json`, and any
  stated `confirmations` must be reached: the set's contract is "at least the
  recorded value" at `recordedTip`. The resolver's count at the pinned tip
  must also **equal** the derived count, and the stated count must not exceed
  it. At genesis the derived count is `0`: no update was applied. Past genesis
  it is `recordedTip - blockHeight + 1` for the `signals.json` entry announcing
  the resolved version (the earliest, for a repeated announcement). The
  equality catches a resolver that counts from an earlier block, which the
  lower bound alone accepts, and one that reports a count at genesis, where
  every set states `0`. A negative set (its
  `resolve/output.json` carries `didResolutionMetadata.error`) is captured when the resolve fails with **any**
  specification error code. A resolve that succeeds, or that fails without a
  code, is refused. The capture does not compare the code: run the conformance
  harness on the new fixture afterwards, and it asserts the code.
- **The signals.** The announcements found at the captured beacon addresses
  must equal `signals.json` exactly: the same transactions, each with the
  recorded `blockHeight`, `blockHash` and `signalBytes`, no more and no fewer.
  An announcement at an address is a transaction whose last output is
  `OP_RETURN` plus 32 bytes and that spends from that address, the rule the
  resolver reads signals by. Each entry's `address` must be a captured address
  its transaction spends from; a transaction that spends from one beacon and
  pays change to another is listed in both histories, but an entry naming the
  change address is refused. Every set the tool
  captures carries `signals.json`; the loader refuses one without it. For a
  set that states a resolution, this check runs after the outcome's document,
  versionId and deactivated flag match, before its confirmations are judged:
  the expected `confirmations` come from `signals.json`, so a record the chain
  contradicts is reported as a signal mismatch, not as a resolver mismatch. A
  resolve that fails, or returns a different document, version or flag, is
  reported as that, because it may have stopped before fetching every beacon.
  For a set that expects an error, the check runs once the error is
  reproduced, before the fixture is written.
- **The content.** A set whose genesis document, update or CAS Announcement is
  served from CAS resolves with content read from `fixtures/cas/<network>/`
  through the client's content source: the same bytes the conformance harness
  reads on replay, checked against their CIDs when the store is opened. The
  store is opened once per session, and only when one of its sets needs an
  object; a set that needs one fails before any request when the store cannot
  be opened (`cannot open the CAS fixture store at …`; run Part 0 first).
  Content is never recorded: a chain fixture holds the Esplora answers alone.

### Refusals, and what to do

Every refusal writes nothing for the set.

| Refusal | What to do |
|---|---|
| The live tip is below `recordedTip`. | The indexer is behind the chain the set was recorded on. Wait for it to catch up, or name another endpoint with `--esplora-url`. |
| An announcement (a transaction that spends from a captured beacon address and whose last output is `OP_RETURN` plus 32 bytes) is confirmed above `recordedTip`, or is unconfirmed. | The beacon has seen activity since the set was recorded, so the chain no longer matches the record. Report it upstream; there is nothing to retry. |
| An announcement differs from `signals.json`: an entry with no announcement on chain, an announcement with no entry, a disagreeing height, block hash or signal bytes, or an entry naming an address its transaction does not spend from. | Check that `--network`, the endpoint and the suite checkout are the ones the set was recorded on, then re-run. If they are, report the set upstream. |
| `signals.json` repeats an `update` without `duplicate: true` on the later entry, records one `txid` in two entries, or records an entry whose `blockHeight` is above its `recordedTip`. | A malformed set. Report it upstream. |
| The CAS fixture store of the network cannot be opened, for a set that needs content from CAS. | Capture the network's CAS objects first (Part 0), then re-run. |
| `the set expects an error, but the CAS fixture store lacks …` | The store holds only what sets expecting a resolved document read, so the resolve would fail at the missing content instead of at the set's own error. If the set withholds that content on purpose (as n05 withholds its update), add it to `WITHHELD_CAS_SETS` in `src/targets.rs`. Otherwise the store and its exact-set test have to be extended to hold content only negative sets read; until then, skip the set. |
| `cannot derive the CAS objects the captured sets need`, caused by a set's `signals.json`. | The session derives what each set it captures reads from CAS, so one such set stops the whole session; the cause names it. Read the cause as in Part 0's derivation table: an `is unusable` set is malformed (report it upstream), while a cohort beacon no genesis document declares is a limitation of this tool, not of the set. Capture the other sets with `--vector` meanwhile. |
| The main `resolve/input.json` sets `versionId`, `versionTime` or `minConf` under `resolutionOptions`. | The capture resolves the main pair with only its sidecar and the recorded tip, while the conformance harness honours those options, so the two would check different resolves. This tool does not yet capture a main resolve carrying those options; that is a limitation of the tool, not a defect in the set. Capturing it needs the tool extended to resolve with the input's options; until then, skip the set. |
| The set's `resolve/output.json` states a version past genesis whose update `signals.json` does not announce, or states more `confirmations` than its record gives at `recordedTip` (more than `0`, for a set that resolves to its genesis version). Checked from the set's files when it is loaded, before any request. | A set inconsistent with its own record. Report it upstream. |
| The resolve outcome does not match (see above). | Either the chain no longer carries what the set was recorded against, or the resolver disagrees with the set. Establish which before re-running. |

Any other transaction, at any height, is **recorded and ignored**. That
includes someone else paying a beacon address, even with an `OP_RETURN` plus
32 bytes as its last output: it does not spend from the beacon, so it is not a
signal. Anyone can pay a beacon address on a public chain; the capture records
such a payment and never refuses it, above or below `recordedTip`, and the
replay never counts it as a signal.

### Known limitation: negative sets with post-rotation signals

The capture records only the addresses the resolver requested. A resolve that
errors before a beacon rotation takes effect never requests the beacons that
rotation adds. A negative set whose `signals.json` names a signal on such a
beacon is therefore refused as a signal not on chain, even though the chain is
correct. No code handles this; such a set is out of scope for capture until a
set needs it.

It does not bite the current corpus. Every negative set's signals sit on its
genesis beacons, including the late-publishing set's two. The only signals on
a beacon that an update adds are in positive sets: `beacon-add-then-use`
(`#newBeacon`) and `signal-below-current-height` (`#lateBeacon`), on every
network. A positive resolve requests every beacon it adds.

### Live smoke (scratch only)

One signet set and one testnet4 set, against the default mempool.space
endpoints, from a scratch checkout of the test suite into a scratch output
directory:

```sh
SCRATCH=$(mktemp -d)
git clone --filter=blob:none https://github.com/dcdpr/did-btcr2-test-suite "$SCRATCH/test-suite"
git -C "$SCRATCH/test-suite" checkout f234a6f3
cargo run -p chain-capture -- capture --network signet   --suite-root "$SCRATCH/test-suite" --vector signet/k1/qyp5h7kz   --out "$SCRATCH/out"
cargo run -p chain-capture -- capture --network testnet4 --suite-root "$SCRATCH/test-suite" --vector testnet4/k1/qspz5wep --out "$SCRATCH/out"
```

Nothing under `$SCRATCH` is committed; delete it when done. The smoke confirms
the endpoints and the pacing against the real indexers, not a fixture. If a
resolution disagrees with the set, first check that the network, the endpoint
and the suite checkout match the set.
