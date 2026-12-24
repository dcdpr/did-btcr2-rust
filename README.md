# did-btcr2

A Rust implementation of the **did:btcr2** Bitcoin DID method — a sans-I/O core
for creating and resolving `did:btcr2` identifiers, with strong types over the
DID document, beacons, keys, and update proofs. The resolver is a sans-I/O state
machine: it never makes network calls itself; the caller drives the loop and
supplies blockchain data (see the `did-btcr2-client` crate and the
`did-btcr2-cli` for an I/O-bearing facade).

## Status

**Pre-1.0 — not yet published on crates.io.** This crate tracks the in-progress
[did:btcr2 method specification](https://github.com/dcdpr/did-btcr2), which is
itself not finalized; the on-wire format and API may change without a semver
bump while the spec stabilizes (see [CHANGELOG.md](./CHANGELOG.md) for the
held-version policy).

Conformance is currently shown for the **Singleton beacon**, **CAS beacon**
and **SMT beacon** resolution paths, and for genesis documents and updates
delivered through CAS: the test suite's CAS and SMT vectors are driven
offline, their content answered from the CAS objects committed under
`fixtures/cas/`. A DID with an SMT beacon signal resolves only with that
signal's SMT Proof in the sidecar (`smtProofs`); no endpoint serves proofs.
Announcing on a CAS or SMT beacon needs an Aggregation Service, which is not
yet implemented: `update` and `deactivate` announce on Singleton beacons only.
See [CONFORMANCE.md](./CONFORMANCE.md) for the conformance matrix and the gap
list mapping spec requirements to implementation status.

## Links

- **Specification:** [did:btcr2 method spec](https://github.com/dcdpr/did-btcr2)
- **Conformance matrix + gap list:** [CONFORMANCE.md](./CONFORMANCE.md)
- **Test-suite map:** [TESTING.md](./TESTING.md)
- **Command-line client:** the `did-btcr2` binary ([below](#command-line-client))

## Command-line client

The `did-btcr2-cli` crate builds the `did-btcr2` binary, a thin shell over the
`did-btcr2-client` facade. From a checkout, install it, or run it in place:

```bash
cargo install --path crates/did-btcr2-cli   # installs did-btcr2
cargo run -p did-btcr2-cli -- <command>
```

`did-btcr2 --help` prints every command and flag, and `did-btcr2 --version`
the version.

For `resolve`, `update` and `deactivate`, `--network` defaults to the network
the DID is anchored to, and a `--network` that names another chain is an
error. `create` has no DID to read it from and defaults to `testnet`. The
networks are `testnet`, `testnet4`, `signet`, `mainnet`, `mutinynet` and
`regtest`; `regtest` has no hosted Esplora endpoint, so it needs
`--esplora-url`.

Secret keys are never command-line arguments. The update key comes from
`--key-file`, `--key-stdin` or the `DIDBTCR2_KEY` environment variable; the
beacon key, which funds and signs the announcing transaction, comes from
`--beacon-key-file`, `--beacon-key-stdin` or `DIDBTCR2_BEACON_KEY`, and
defaults to the update key.

For a full walk through creating a DID, funding its beacon, then updating and
deactivating it with this binary, see the CLI's
[RUNBOOK](https://github.com/dcdpr/did-btcr2-rust/blob/main/crates/did-btcr2-cli/RUNBOOK.md);
[chain-capture's RUNBOOK](https://github.com/dcdpr/did-btcr2-rust/blob/main/crates/chain-capture/RUNBOOK.md)
mints the same create-then-update lifecycle as test fixtures.

### create

`create` mints a `did:btcr2` document offline and prints the DID and the
document as JSON; it makes no network calls. It mints a key-based `k1` DID by
default, or an external `x1` DID from an intermediate document.

- `--generate` — mint a fresh secp256k1 key; the generated secret is printed,
  and it controls the DID.
- `--key-file <file>` — derive the public key from the secret key in this file
  (raw 32-byte lowercase hex); no secret is echoed.
- `--key-stdin` — read that secret key from stdin instead (or set
  `DIDBTCR2_KEY`).
- `--intermediate-document <file>` — mint an external `x1` DID from this
  intermediate document; it takes no signing key, so it excludes `--generate`
  and the key sources.
- `--sidecar-out <file>` — with `--intermediate-document`, write a
  `{"genesisDocument": ...}` sidecar for a later `resolve --sidecar <file>`.
- `--network <net>` — the network to mint on; default `testnet`.

### resolve

`resolve <did>` resolves a DID over an Esplora endpoint and prints the DID
resolution result as JSON.

- `--network <net>` — default: the DID's network.
- `--esplora-url <url>` — Esplora base URL override, no trailing slash;
  required for `regtest`.
- `--ipfs-gateway <url>` — an IPFS gateway base URL serving
  `/ipfs/<cid>?format=raw`, for a genesis document or updates held only in
  CAS; without the `/ipfs` path and with no credential, query or fragment.
  None by default: without it a
  CAS-delivered DID fails `MISSING_GENESIS_DOCUMENT` (genesis) or
  `MISSING_UPDATE_DATA` (update) with a detail saying no CAS endpoint is
  configured.
- `--sidecar <file>` — sidecar data JSON file. Required for a DID with an SMT
  beacon signal: its SMT Proofs (`smtProofs`) come only from the sidecar, and a
  signal whose proof is missing fails `MISSING_UPDATE_DATA`.
- `--min-conf <n>` — confirmations a beacon signal needs before it is
  processed; default 6, at least 1. Decimal digits only: a sign or a leading
  zero (`+2`, `06`) is refused.

### update

`update <did>` signs a JSON Patch to the DID document and announces it in a
transaction spent from one of the document's Singleton beacons.

- `--patch <file>` — required; the RFC 6902 JSON Patch to apply.
- `--vm <id>` — the verification method to sign with; default
  `<did>#initialKey`.
- `--key-file <file>` — update secret key file (raw 32-byte lowercase hex).
- `--key-stdin` — read the update secret key from stdin.
- `--beacon-key-file <file>` — beacon secret key file.
- `--beacon-key-stdin` — read the beacon secret key from stdin.
- `--fee <sats>` — absolute fee in satoshis; default 1000 sats when neither
  fee flag is given.
- `--feerate <sat/vB>` — fee rate; the transaction may then spend one funding
  input only.
- `--change <addr>` — change address; default: the beacon's address. It must
  be on the DID's network.
- `--beacon <type|id>` — the beacon to announce on. `P2PKH`, `P2WPKH` or
  `P2TR`, in any case, names the Singleton beacon whose address has that type;
  if the document has none, a CAS or SMT beacon with that address type is
  selected and refused by its beacon type, naming the service (announcing on a
  CAS or SMT beacon needs an Aggregation Service). A service id such as
  `#initialP2WPKH`, or the full DID URL, names that service. An address type
  with two Singleton beacons, a service id declared twice, or a request that
  matches no beacon is refused. Default `P2WPKH`.
- `--dry-run` — build and print the transaction without broadcasting it; it
  still queries the beacon's UTXOs.
- `--yes` — broadcast without the confirmation prompt.
- `--network <net>` — as for `resolve`.
- `--esplora-url <url>` — as for `resolve`.
- `--ipfs-gateway <url>` — as for `resolve`.
- `--sidecar <file>` — as for `resolve`.
- `--sidecar-out <file>` — after a broadcast, write the `--sidecar` input plus
  the new update to this file. Content fetched through `--ipfs-gateway` is not
  written, so a later `resolve --sidecar <file>` of a DID with content held
  only in CAS needs the same gateway.
- `--min-conf <n>` — as for `resolve`.

### deactivate

`deactivate <did>` signs and announces a deactivation as `update` announces a
patch, and takes no patch of its own.

- `--vm <id>` — as for `update`.
- `--key-file <file>` — as for `update`.
- `--key-stdin` — as for `update`.
- `--beacon-key-file <file>` — as for `update`.
- `--beacon-key-stdin` — as for `update`.
- `--fee <sats>` — as for `update`.
- `--feerate <sat/vB>` — as for `update`.
- `--change <addr>` — as for `update`.
- `--beacon <type|id>` — as for `update`.
- `--dry-run` — as for `update`.
- `--yes` — as for `update`.
- `--network <net>` — as for `update`.
- `--esplora-url <url>` — as for `update`.
- `--ipfs-gateway <url>` — as for `update`.
- `--sidecar <file>` — as for `update`.
- `--sidecar-out <file>` — as for `update`.
- `--min-conf <n>` — as for `update`.

## CAS endpoint

A DID whose genesis document or updates are held only in content-addressed
storage resolves without a sidecar when the resolver is given an IPFS gateway
to fetch them from. No gateway is compiled in: the CLI takes one
`--ipfs-gateway <url>` for `resolve`, `update` and `deactivate`, and the HTTP
binding (`did-btcr2-resolver-http`) takes `--ipfs-gateway <network>=<url>`,
repeatable, one per network. Either way the URL is a gateway base URL serving
`/ipfs/<cid>?format=raw`, without the `/ipfs` path (`https://ipfs.jintek.co`,
not `https://ipfs.jintek.co/ipfs/`) and with no credential, query or fragment.
Name an IPFS gateway: other resolvers of the DID cannot read another store.

The test suite's objects are served by `https://ipfs.jintek.co` for
mutinynet, signet and testnet4 (no authentication), and for regtest by the
Polar stack's Kubo gateway at `http://127.0.0.1:8080`. The HTTP binding's
default `--bind 127.0.0.1:8080` is the same address, so a local regtest run of
the binding binds elsewhere, for example `--bind 127.0.0.1:8081`. Against
the Polar stack (its Esplora at `http://localhost:3000`):

```bash
did-btcr2 resolve <regtest did> --esplora-url http://localhost:3000 --ipfs-gateway http://127.0.0.1:8080
did-btcr2-resolver-http --bind 127.0.0.1:8081 --esplora-url regtest=http://localhost:3000 \
  --ipfs-gateway regtest=http://127.0.0.1:8080
```

Without a gateway, such a DID fails `MISSING_GENESIS_DOCUMENT` (its genesis
document) or `MISSING_UPDATE_DATA` (an update), both 400 in the HTTP binding,
with a detail ending in the cause "no CAS endpoint (IPFS gateway) is
configured for network", followed by the DID's network in backticks. A gateway
that took the request but did not provide the object (404, 410, 504, or no
response or body in time) leaves it not available, reported as those same
errors. A gateway that could not be reached (500, 502, 503 or any other
status, a refused connection, or a timeout resolving, connecting or sending
the request) is never reported as missing data. Gateway requests are bounded
per phase: 5 s each to resolve, connect and send, 30 s for the response and
30 s for the body, and 90 s for the whole request. The binding's
[DEPLOY.md](https://github.com/dcdpr/did-btcr2-rust/blob/main/crates/did-btcr2-resolver-http/DEPLOY.md)
states what each gateway answer becomes and the bounds on what is read.

## One-time Setup

You must initialize the git submodules after cloning the repo:

```bash
git submodule init
git submodule update
```

## Design goals

- Strong types over stringly-typed data: don't stringify and reparse repeatedly.
- A pleasant API for Rustaceans.
- Mind unnecessary allocations.
