# did-btcr2-cli

A command-line client for the **did:btcr2** Bitcoin DID method. The binary is
named `did-btcr2` and is a thin shell over the [`did-btcr2-client`](../did-btcr2-client)
facade: it parses subcommands, loads input (DIDs, JSON patches, secret keys),
and dispatches into the facade, which owns all operation composition — the
resolver state-machine loop, beacon funding, fee resolution, and broadcast. The
CLI itself carries no FSM pump, no UTXO/fee math, and no broadcast logic; the
sans-I/O core ([`did-btcr2`](../..)) makes no network calls, and all HTTP lives
behind the facade's transport seam.

This crate is `publish = false` — it is a workspace-local tool, run with
`cargo run`, not installed from crates.io.

## Status

Pre-1.0, tracking the in-progress
[did:btcr2 method specification](https://github.com/dcdpr/did-btcr2).
`update` and `deactivate` announce on **Singleton** beacons only (single-party,
single beacon). `--beacon P2PKH|P2WPKH|P2TR` selects the Singleton beacon with
that address type; only when no Singleton beacon has that address type is a
CAS or SMT beacon of that type selected, and the command is then refused
naming that beacon and its type, before any funding request: announcing on a
CAS or SMT beacon needs an Aggregation Service. `resolve` follows Singleton,
CAS and SMT beacons, and fetches content held only in CAS through
`--ipfs-gateway` (below); a DID with an SMT beacon signal needs `--sidecar`
with that signal's SMT Proof, since no endpoint serves proofs. See the
[workspace CONFORMANCE.md](../../CONFORMANCE.md) for the full matrix.

## Commands

| Command | Effect |
|---|---|
| `create` | Mint a genesis did:btcr2 document + key offline and print them. No broadcast; no network calls. |
| `resolve <did>` | Resolve a DID and print the resolution result as JSON. Read-only; no broadcast. |
| `update <did> --patch <file>` | Apply an RFC-6902 JSON Patch to the document via a beacon-signal transaction. Broadcasts. |
| `deactivate <did>` | Deactivate the document via a beacon-signal transaction. Broadcasts. |

Every flag of every command is described in the
[workspace README](../../README.md#command-line-client) and printed by
`did-btcr2 --help`.

## Networks

For `resolve`, `update`, and `deactivate` the Esplora endpoint is derived from
the network the DID encodes, so `--network` is optional: it may only confirm
the DID's network, and a flag naming a different chain is refused before any
request with
`--network <flag> contradicts the DID, which is anchored to <net>; ...`.
`create` has no DID yet and defaults to `testnet`. `--esplora-url` overrides
the endpoint verbatim (trailing slash trimmed) and is not checked against the
DID:

| `--network` | Esplora base URL |
|---|---|
| `testnet` | `https://blockstream.info/testnet/api` |
| `testnet4` | `https://mempool.space/testnet4/api` |
| `signet` | `https://mempool.space/signet/api` |
| `mainnet` | `https://blockstream.info/api` |
| `mutinynet` | `https://mutinynet.com/api` |
| `regtest` | *(none — requires `--esplora-url`)* |

`regtest` has no hosted Esplora endpoint, so resolving a regtest DID (or
`create --network regtest` followed by a resolve of the result) requires
`--esplora-url http://<your-local-esplora>/api` pointing at your local esplora.
Omitting it errors with
`regtest has no default Esplora endpoint; pass --esplora-url`
rather than falling back to testnet.

The hosted endpoints in the table are third-party services, and the resolver
takes chain data from whichever endpoint it uses without checking it against
the chain. The endpoint can omit beacon signals (an earlier version is then
returned as current, so a rotated-away or deactivated key stays valid), skew
block heights, times and confirmations, and make a valid DID fail to resolve,
but it cannot make the resolver accept an update the controller did not sign.
It also learns which DIDs you resolve, from the beacon addresses queried. Pass
`--esplora-url` naming an endpoint you trust, ideally your own node. An
`--ipfs-gateway` (below) can withhold content but not substitute it, since
every byte is checked against the requested hash; it learns the hashes
requested, which for an `x1` DID resolved without a sidecar genesis document
is the DID's own payload. The [core crate documentation](../../src/lib.rs)
gives the full account.

## CAS endpoint (`--ipfs-gateway`)

A DID whose genesis document or updates are held only in content-addressed
storage needs either a `--sidecar` carrying them or `--ipfs-gateway <url>`, an
IPFS gateway to fetch them from. `resolve`, `update` and `deactivate` take one
gateway URL per run (the last two resolve the DID first); `create` makes no
network calls and refuses the flag. The URL is the gateway's base URL, serving
`/ipfs/<cid>?format=raw`; a URL with a credential, a query or a fragment, one
whose path ends in `/ipfs` (the object path adds it), or one that is not
`http` or `https`, is refused before any request with a message naming the
flag and never the URL. No gateway is compiled in. Name an IPFS
gateway: other resolvers of the DID cannot read another store.

The test suite's objects are served by `https://ipfs.jintek.co` (mutinynet,
signet and testnet4) and, for regtest, by the Polar stack's Kubo gateway:

```bash
did-btcr2 resolve <regtest did> --esplora-url http://localhost:3000 --ipfs-gateway http://127.0.0.1:8080
```

Without `--ipfs-gateway`, a DID that needs CAS content fails with the spec
code, `MISSING_GENESIS_DOCUMENT` for its genesis document or
`MISSING_UPDATE_DATA` for an update, and the cause names the missing endpoint:

```
  Caused by: no CAS endpoint (IPFS gateway) is configured for network `regtest`
  Code: MISSING_GENESIS_DOCUMENT
  Type: https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT
  Title: Missing Genesis Document
```

Every error that carries a specification code ends with these three lines:
the code, its type URL and its title, as the HTTP binding's problem details
carry them. For an update the sidecar lacks:

```
  Code: MISSING_UPDATE_DATA
  Type: https://btcr2.dev/ns#MISSING_UPDATE_DATA
  Title: Missing Update Data
```

`update` and `deactivate` resolve through the gateway, but their
`--sidecar-out` file holds only the `--sidecar` input and the new update:
content fetched through `--ipfs-gateway` (a genesis document or earlier
updates held only in CAS) is not written to it. A later
`resolve --sidecar <file>` of such a DID needs the same `--ipfs-gateway`; the
file alone fails `MISSING_GENESIS_DOCUMENT` or `MISSING_UPDATE_DATA`. The new
update itself exists only in that file, since a Singleton beacon signal
carries only its hash, so keep the file as well.

A gateway that took the request but did not provide the object (404, 410 or
504, or no response or body in time) leaves it not available, the same codes.
A gateway that could not be reached (500, 502, 503 or any other answer but
success, a refused connection, or a timeout resolving, connecting or sending
the request) prints `a content-addressed storage request failed` and no
`Code:` line: a failed store is never reported as missing data. Gateway
requests are bounded per phase: 5 s each to resolve, connect and send, 30 s
for the response, 30 s for the body, and 90 s in all. Content over
4 MiB for one object, or over 64 MiB in one resolution, fails as
`RESOURCE_LIMIT_EXCEEDED`.

## Supplying the secret key (`update` / `deactivate`)

A secret key MUST NOT be passed on the command line — argv is visible in shell
history and `ps`. There is no `--key <hex>` flag. The key is read from one of
three sources, in precedence order:

1. `--key-file <path>` — a file holding raw 32-byte lowercase hex
2. `--key-stdin` — the same hex on stdin
3. the `DIDBTCR2_KEY` environment variable

The **beacon key** (which funds and signs the announcement transaction) mirrors
this trio — `--beacon-key-file`, `--beacon-key-stdin`, `DIDBTCR2_BEACON_KEY` —
and defaults to the update key when no beacon-key source is given (the default
singleton beacons are spendable by the DID key).

`--key-stdin` cannot be combined with the interactive broadcast confirm (both
read stdin). Pass `--yes` to skip the prompt, or use `--key-file`.

The fee, beacon, change and broadcast flags of `update` and `deactivate` are
described in the [workspace README](../../README.md#command-line-client).

## Examples

> For a full end-to-end write lifecycle (create → fund → resolve → update →
> resolve → deactivate → resolve) on `mutinynet`, see **[RUNBOOK.md](./RUNBOOK.md)**.
> This README covers the read-only, copy-paste-reproducible `create`/`resolve`
> paths; `update`/`deactivate` need funded UTXOs and live in the RUNBOOK.

### Reproducible examples

Every `create`/`resolve` example below is anchored to one **fixed demo secret
key** so the commands reproduce byte-for-byte. `create` is deterministic: the
same secret key on the same `--network` always yields the same DID.

The fixed demo key (32-byte lowercase hex) is:

```
0000000000000000000000000000000000000000000000000000000000000001
```

> **⚠ SECURITY — this key is PUBLICLY KNOWN. Never use it for a real DID.**
> It is printed here verbatim, so **anyone** can derive its keys and control any
> DID created from it. It exists ONLY to make this documentation reproducible.
> For any real DID, mint a fresh secret with `create --generate` and store it
> yourself.

Write the demo key to a file (no trailing newline — `create` reads raw 32-byte
lowercase hex), then derive the DID:

```bash
printf '%s' 0000000000000000000000000000000000000000000000000000000000000001 > ./demo.hex
cargo run -p did-btcr2-cli -- create --key-file ./demo.hex --network testnet
```

The first line of stdout is exactly (real captured output):

```
did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4
```

### The DID encodes its network

A `k1...` (key-based) identifier encodes its Bitcoin network in the bech32
payload, so the same key yields a *different* DID per network:

| Network | DID prefix | Fixed-key DID (this demo key) |
|---|---|---|
| `mainnet` | `k1qqp...` | `did:btcr2:k1qqp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqhmkf96` |
| `testnet` | `k1qvp...` | `did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4` |
| `signet` | `k1qyp...` | `did:btcr2:k1qyp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqns4k8l` |
| `mutinynet` | `k1q5p...` | `did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t` |

A key-based DID resolves deterministically to its **genesis document** when no
beacon signals are found on-chain, so `resolve` returns the genesis document even
for a DID that has never been updated. The CLI derives the Esplora endpoint from
the network the DID encodes, so no `--network` flag is needed; one that names a
different chain is refused before any request is made:

```
$ did-btcr2 resolve --network signet \
    did:btcr2:k1qqp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqhmkf96
Error: the operation failed
  Caused by: --network signet contradicts the DID, which is anchored to mainnet; drop the flag or name the DID's network
```

`--esplora-url` is different: a URL does not name a chain, so it is taken as
given and **not** cross-checked against the DID. Which mismatches the endpoint
itself catches is a matter of **address forms**: pointing the mainnet DID above
at a testnet Esplora fails with `HTTP 400: Address on invalid network`, while
the testnet DID against a mutinynet URL is accepted (mutinynet is signet-based
and shares the `tb1...`/`m...` address forms) and resolves against the wrong
chain. Naming a URL that serves the DID's network is the user's responsibility.

### Help and version

```bash
cargo run -p did-btcr2-cli -- --help
cargo run -p did-btcr2-cli -- --version
```

### Create a DID (offline)

`create` mints a `did:btcr2` document and prints the DID identifier plus the
document as JSON. It makes **zero network calls** — no broadcast, and
`--esplora-url` and `--ipfs-gateway` do not apply. Beacon selection is not exposed: the default
singleton beacon set is emitted. `create` has two modes: key-based (default,
mints a `k1` DID) and external (`--intermediate-document`, mints an `x1` DID).

Generate a fresh key (the generated secret is printed once — store it, it
controls the DID):

```bash
cargo run -p did-btcr2-cli -- create --generate
```

This prints the `did:btcr2:...` identifier, the genesis document as
pretty-printed JSON, and the generated secret as raw 32-byte lowercase hex,
preceded by a "store this" warning on stderr.

Derive the DID from a secret key you already hold (no secret is echoed). Using
the fixed demo key from above:

```bash
cargo run -p did-btcr2-cli -- create --key-file ./demo.hex --network testnet
```

prints the DID and its genesis document as JSON. The DID line is:

```
did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4
```

The key source is the same trio used by `update`/`deactivate`: `--key-file`,
`--key-stdin`, or the `DIDBTCR2_KEY` environment variable (file > stdin > env).
`--generate` and a key source are mutually exclusive; supplying neither is an
error.

#### Create an external (`x1`) DID

An external DID is minted from an externally-authored **intermediate document**
(a DID document whose identifier is the `did:btcr2:_` placeholder). This mode
consumes **no signing key** — `--intermediate-document` is mutually exclusive
with `--generate` and every key source. The optional `--sidecar-out` flag writes
a ready-to-use sidecar so the resulting DID can be resolved later:

```bash
cargo run -p did-btcr2-cli -- create \
  --intermediate-document ./intermediate.json \
  --sidecar-out ./sidecar.json \
  --network signet
```

This prints the `did:btcr2:x1...` identifier and the initial document as JSON,
plus a stderr note that the `x1` DID is **not deterministically resolvable** — it
must be resolved with `resolve --sidecar <file>`. With `--sidecar-out`, the
written file is `{"genesisDocument": <intermediate document>}`; feed it straight
into `resolve --sidecar` (see below). The `x1` genesis bytes are the hash of the
intermediate document, so the resolve-side re-derivation binds the two together.

### Resolve a DID (read-only)

Resolve the fixed-key **testnet** DID — the endpoint follows the DID's network
(testnet here, from its `k1qvp...` prefix), so no `--network` is needed, and
this returns its genesis document:

```bash
# The endpoint is derived from the DID (testnet)
cargo run -p did-btcr2-cli -- resolve \
  did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4

# A --network equal to the DID's network is accepted as a confirmation
cargo run -p did-btcr2-cli -- resolve --network testnet \
  did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4

# Point at a self-hosted Esplora instance (must serve the DID's network)
cargo run -p did-btcr2-cli -- resolve \
  --esplora-url https://node.example/api \
  did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4
```

The output is the spec resolution triple as pretty-printed JSON. This is the
**real captured** genesis triple for the testnet DID (`versionId` is the string
`"1"`; note the trailing `didResolutionMetadata` field ordering):

```json
{
  "didDocument": {
    "@context": [
      "https://www.w3.org/ns/did/v1.1",
      "https://btcr2.dev/context/v1"
    ],
    "id": "did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4",
    "verificationMethod": [
      {
        "controller": "did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4",
        "id": "did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4#initialKey",
        "publicKeyMultibase": "zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9",
        "type": "Multikey"
      }
    ],
    "//": "assertionMethod / authentication / capabilityDelegation / capabilityInvocation / service omitted for brevity"
  },
  "didDocumentMetadata": {
    "deactivated": false,
    "versionId": "1"
  },
  "didResolutionMetadata": {
    "contentType": "application/did"
  }
}
```

### Resolve with sidecar data

`resolve --sidecar <file>` supplies out-of-band data the resolver cannot fetch
from the chain. It covers three distinct flows:

1. **Update-payload sidecar** — for a DID whose updates were delivered
   out-of-band rather than as on-chain OP_RETURN signals:

   ```bash
   cargo run -p did-btcr2-cli -- resolve --sidecar ./sidecar.json \
     did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4
   ```

2. **Genesis / external-creation sidecar** — for an `x1` DID minted with
   `create --intermediate-document`, whose genesis (intermediate) document is not
   published on-chain. The sidecar written by `create --sidecar-out` is consumed
   directly:

   ```bash
   # 1. mint the x1 DID and write its genesis sidecar
   cargo run -p did-btcr2-cli -- create \
     --intermediate-document ./intermediate.json \
     --sidecar-out ./sidecar.json --network signet
   # 2. resolve it back using that sidecar
   cargo run -p did-btcr2-cli -- resolve --sidecar ./sidecar.json <the-x1-did>
   ```

3. **SMT Proofs** (`smtProofs`) — for a DID with an SMT beacon signal, which
   needs that signal's SMT Proof. No endpoint serves proofs, so the sidecar is
   their only source: a signal whose proof is missing fails
   `MISSING_UPDATE_DATA`, also one that announces no update for the DID. The
   genesis document and the update the proof names can come from the same
   sidecar or through `--ipfs-gateway`.

`--sidecar` is a *resolve-time* **input**. Note the distinction from create's
`--sidecar-out`, which is an **output**: `create` does not accept `--sidecar` (a
resolve input), but it does accept `--sidecar-out` to produce a genesis sidecar
for a later resolve. `create` still rejects `--esplora-url` and
`--ipfs-gateway`. See
[RUNBOOK-REPRODUCIBLE.md](./RUNBOOK-REPRODUCIBLE.md) for both the
on-chain-vs-sidecar update flow and the `x1` external-creation lifecycle.

### Update a document

> **These `update`/`deactivate` commands are NOT copy-paste runnable here.**
> They require funded UTXOs at the DID's beacon address, and **even `--dry-run`
> performs funding GETs** against that address — with no UTXOs they fail. For a
> runnable, funded, end-to-end write walkthrough (with a faucet), see
> **[RUNBOOK.md](./RUNBOOK.md)**. The snippets below show the command shape only.

The patch is an RFC-6902 JSON Patch. For example, `patch.json` adding a
verification method to `assertionMethod`:

```json
[
  {
    "op": "add",
    "path": "/assertionMethod/-",
    "value": "did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4#initialKey"
  }
]
```

Preview the transaction without broadcasting (still needs a funded beacon — the
funding GETs run regardless):

```bash
cargo run -p did-btcr2-cli -- update \
  did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4 \
  --patch ./patch.json \
  --key-file ./demo.hex \
  --dry-run
```

Broadcast for real (requires funded UTXOs at the beacon address):

```bash
cargo run -p did-btcr2-cli -- update \
  did:btcr2:k1qvp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqmxnpr4 \
  --patch ./patch.json \
  --key-file ./demo.hex \
  --feerate 2.0 \
  --yes
```

Read the key from the environment instead of a file:

```bash
export DIDBTCR2_KEY=$(cat ./key.hex)
cargo run -p did-btcr2-cli -- update <did> --patch ./patch.json --dry-run
```

### Deactivate a document

Same key/fee/broadcast flags as `update`, with no `--patch` (the patch is
implicit):

```bash
# Preview
cargo run -p did-btcr2-cli -- deactivate <did> \
  --key-file ./key.hex --dry-run

# Broadcast
cargo run -p did-btcr2-cli -- deactivate <did> \
  --key-file ./key.hex --yes
```

## Behavior notes

- **Exit status & errors.** All errors print to stderr as `Error: <message>`
  with a `Caused by:` chain, and the process exits non-zero. The CLI does not
  panic on bad input, bad keys, or transport failures.
- **`--dry-run` issues zero `POST /tx`.** It performs the funding GETs and prints
  the txid and raw hex only.
- **Real writes broadcast the previewed transaction.** The summary you confirm
  and the bytes that are broadcast are identical — the transaction is not rebuilt
  after confirmation, so a UTXO change mid-flight cannot swap it out from under
  you.
- **`--vm <id>`** selects the verification method to sign with; it defaults to
  `<did>#initialKey`.
