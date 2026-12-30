# did-btcr2-cli RUNBOOK (reproducible / fixed-key) — full DID lifecycle on mutinynet

> **Which runbook do you want?**
> - **[RUNBOOK.md](./RUNBOOK.md)** — a **live demo** with a *freshly generated*
>   key you control. Use this to actually broadcast on mutinynet and show real,
>   owned txids (e.g. an impromptu demo).
> - **This file** — a **byte-for-byte reproducible** walkthrough pinned to one
>   fixed, PUBLICLY-KNOWN demo key. Its read-only steps reproduce exactly; its
>   write steps are illustrative `SAMPLE`s (nothing here is broadcast). Use this
>   as a stable reference, not for a live demo.

This runbook walks the complete `did:btcr2` lifecycle end-to-end on **mutinynet**
(a signet-based test network with a public faucet and ~30-second blocks):

```
create → fund beacon → resolve (genesis) → update → resolve → deactivate → resolve
```

For the command/flag reference and the read-only `create`/`resolve` examples, see
the **[README.md](./README.md)**.

## Real vs. SAMPLE output

- **READ-ONLY steps** (`create`, genesis `resolve`) show **REAL captured output**
  from running the CLI against the demo key. You can reproduce them verbatim.
- **WRITE / faucet steps** (`fund`, `update`, `deactivate`, and the resolves that
  depend on a broadcast) are **USER-run**. Their output here is **labeled
  `SAMPLE`** — illustrative shapes, not something this document executed. Do not
  treat SAMPLE txids/UTXOs as real. Nothing in this runbook was broadcast, funded,
  or spent on any live network.

## Fixed demo key — PUBLICLY KNOWN, never for a real DID

Every step below uses one fixed demo secret key so the read-only output
reproduces exactly. The key (32-byte lowercase hex) is:

```
0000000000000000000000000000000000000000000000000000000000000001
```

> **⚠ SECURITY — this key is PUBLICLY KNOWN.** It is printed here verbatim, so
> **anyone** can derive its keys and control any DID made from it. Use it ONLY to
> reproduce this documentation. For any real DID, mint a fresh secret with
> `create --generate` and keep it private.

Write it to a file (no trailing newline — `create` reads raw hex):

```bash
printf '%s' 0000000000000000000000000000000000000000000000000000000000000001 > ./demo.hex
```

All commands run from the workspace root (`did-btcr2-rust/`) via `cargo run`.

---

## Step 1 — Create the mutinynet DID (READ-ONLY, real output)

`create` is deterministic and makes zero network calls. The `k1q5p...` prefix is
the mutinynet network marker encoded in the DID.

```bash
cargo run -p did-btcr2-cli -- create --key-file ./demo.hex --network mutinynet
```

REAL captured output — DID line, then the genesis document (trimmed to the key
fields; the four verification-relationship arrays and the P2PKH/P2TR beacons are
elided for brevity):

```
did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t
```

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1.1",
    "https://btcr2.dev/context/v1"
  ],
  "id": "did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t",
  "verificationMethod": [
    {
      "controller": "did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t",
      "id": "did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t#initialKey",
      "publicKeyMultibase": "zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9",
      "type": "Multikey"
    }
  ],
  "service": [
    {
      "id": "did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t#initialP2WPKH",
      "serviceEndpoint": "bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
      "type": "SingletonBeacon"
    }
  ]
}
```

The default funded beacon is **P2WPKH** — its address is the
`#initialP2WPKH` service's `bitcoin:` endpoint above
(`tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx` for this demo key).

### On-chain vs. sidecar (context for step 5)

`resolve --sidecar <file>` is a resolve-time **input**. `create` does not accept
`--sidecar` (a resolve input), but it does accept `--sidecar-out` — an **output**
that writes a genesis sidecar for an external (`x1`) DID (see the `x1`
external-creation lifecycle below). The resolve-time `--sidecar` governs how
resolver inputs that are not on the chain reach the resolver:

- **on-chain commitment:** the beacon transaction carries only a 32-byte OP_RETURN
  commitment, not the update payload. The resolver learns *that* an update exists
  but cannot reconstruct it from the chain alone.
- **update sidecar:** the update payload is delivered out-of-band as a file (the
  one emitted by `update --sidecar-out`), passed to `resolve --sidecar <file>` so
  the resolver can apply it. For a singleton update this is **required** to reach
  the new version — a plain resolve stays at `versionId "1"`.
- **genesis sidecar:** an `x1` DID's genesis (intermediate) document is delivered
  out-of-band; the same `resolve --sidecar <file>` bridges it into the initial
  document and validates it against the `x1` genesis bytes.

Step 5 shows both the sidecar path (which reaches v2) and the plain resolve (which
does not) for the update→resolve leg.

### `x1` external-creation lifecycle (create-external → sidecar-out → resolve)

An external DID is minted from an externally-authored intermediate document
(identifier `did:btcr2:_`) and consumes **no signing key**. Unlike a key-based
`k1` DID, an `x1` DID is **not deterministically resolvable** — resolving it
requires its genesis document as sidecar data.

```bash
# 1. mint the x1 DID from the intermediate document, writing a genesis sidecar
cargo run -p did-btcr2-cli -- create \
  --intermediate-document ./intermediate.json \
  --sidecar-out ./sidecar.json \
  --network signet
#    -> prints the did:btcr2:x1... DID + initial document; writes sidecar.json as
#       {"genesisDocument": <intermediate document>}

# 2. resolve the x1 DID back using that sidecar (offline for genesis: no beacon
#    signals are expected on the freshly minted genesis document)
cargo run -p did-btcr2-cli -- resolve --sidecar ./sidecar.json <the-x1-did>
```

`--intermediate-document` is mutually exclusive with `--generate` and every key
source (`--key-file`/`--key-stdin`/`DIDBTCR2_KEY`); combining them is an error and
no key is read. With no sidecar and no `--ipfs-gateway`, resolving an `x1` DID
errors: the resolver asks the client for the genesis document by hash, the CLI
gives the client no content source, so it answers it not available, and the
resolver raises `MISSING_GENESIS_DOCUMENT` (problem-details type
`https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT`) with the detail
`genesis_bytes=<hex>: the Genesis Document is in neither the sidecar nor
available from CAS`, and the cause `` no CAS endpoint (IPFS gateway) is configured for
network `signet` ``. A genesis document published to IPFS is fetched instead
with `--ipfs-gateway <url>` (see the [README](./README.md)).

#### `x1` on `regtest` — create → resolve round-trip against a local esplora

The did:btcr2 `x1` test vectors are authored on **regtest**, which has no hosted
Esplora endpoint. Mint the `x1` DID with `--network regtest`, then resolve it back
by pointing `--esplora-url` at your local esplora and feeding the genesis sidecar
(omitting `--esplora-url` errors with
`regtest has no default Esplora endpoint; pass --esplora-url`):

```bash
# 1. mint the x1 regtest DID + genesis sidecar (offline, zero network calls)
cargo run -p did-btcr2-cli -- create \
  --intermediate-document ./intermediate.json \
  --sidecar-out ./sidecar.json \
  --network regtest
# 2. resolve it back against a local esplora, using that genesis sidecar
cargo run -p did-btcr2-cli -- resolve --network regtest \
  --esplora-url http://<your-local-esplora>/api \
  --sidecar ./sidecar.json <the-x1-did>
```

---

## Step 2 — Fund the beacon address (USER step, faucet)

Write operations spend a UTXO at the beacon address, so it must be funded first.

The address is the `#initialP2WPKH` beacon endpoint from step 1
(`tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx` for this demo key). Send test coins
to it from the mutinynet faucet (<https://faucet.mutinynet.com/>).

> This is a manual step. The runbook does not fund anything.

SAMPLE resulting UTXO (illustrative — not a real UTXO):

```
SAMPLE  address: tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx
SAMPLE  funding txid: 0000000000000000000000000000000000000000000000000000000000000000:0
SAMPLE  value: 100000 sat
```

Wait for one confirmation (~30s on mutinynet) before the write steps.

---

## Step 3 — Resolve the genesis document (READ-ONLY, real output)

A key-based DID with no on-chain beacon signals resolves to its **genesis
document** at `versionId "1"`. This holds **before funding** — resolution reads
beacon signals, and an unfunded/unused beacon has none. Resolve the mutinynet DID
against the mutinynet endpoint:

```bash
cargo run -p did-btcr2-cli -- resolve --network mutinynet \
  did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t
```

REAL captured output (resolution triple, document trimmed to key fields;
`versionId` is the string `"1"`):

```json
{
  "didDocument": {
    "@context": [
      "https://www.w3.org/ns/did/v1.1",
      "https://btcr2.dev/context/v1"
    ],
    "id": "did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t",
    "//": "verificationMethod / service / relationship arrays omitted for brevity"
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

---

## Step 4 — Update via a beacon signal (USER-run write, SAMPLE output)

Apply an RFC-6902 JSON Patch through a beacon-signal transaction. This spends the
funded UTXO from step 2 and broadcasts — it is user-run, and the output below is
SAMPLE. Even `--dry-run` performs the funding GETs, so it too needs a funded
beacon.

`patch.json` (remove `capabilityDelegation`, a verification relationship this DID
does not use; updates are signed under `capabilityInvocation`):

```json
[
  {
    "op": "remove",
    "path": "/capabilityDelegation"
  }
]
```

Broadcast the update (`--yes` skips the confirm prompt). Pass
`--sidecar-out ./update-v2.sidecar.json` so the write emits the update payload to a
file — you feed that file back to `resolve` in Step 5:

```bash
cargo run -p did-btcr2-cli -- update \
  did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t \
  --patch ./patch.json \
  --key-file ./demo.hex \
  --network mutinynet \
  --sidecar-out ./update-v2.sidecar.json \
  --yes
```

SAMPLE broadcast output (illustrative txid — not real); the sidecar line is
emitted only after a successful broadcast:

```
SAMPLE  broadcast update beacon signal
SAMPLE  txid: 1111111111111111111111111111111111111111111111111111111111111111
SAMPLE  wrote sidecar: ./update-v2.sidecar.json
```

---

## Step 5 — Resolve after update (sidecar required for a singleton update)

### 5a. Sidecar path (default) — USER-run, SAMPLE output

Once the step-4 transaction has **six confirmations** (~3 minutes on mutinynet),
resolve with the sidecar file emitted in Step 4 to reach `versionId "2"`. Six is
the resolver's default `minConf`: a signal with fewer confirmations is not yet
processed and the resolve stays at `versionId "1"` — not an error, just not yet
settled. To see the update sooner pass `--min-conf 1` (one confirmation), at the
cost of reorganisation exposure. The on-chain beacon signal is only a 32-byte
commitment — the update payload itself lives in the sidecar, so `resolve` needs it:

```bash
cargo run -p did-btcr2-cli -- resolve --sidecar ./update-v2.sidecar.json \
  --network mutinynet \
  did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t
```

SAMPLE output (depends on a real broadcast — not captured here):

```json
{
  "didDocument": {
    "id": "did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t",
    "//": "other fields omitted; patch.json removed capabilityDelegation"
  },
  "didDocumentMetadata": {
    "deactivated": false,
    "versionId": "2"
  },
  "didResolutionMetadata": {
    "contentType": "application/did"
  }
}
```

### 5b. Plain resolve (no sidecar) — yields only `versionId "1"`

A plain `resolve` with no `--sidecar` does **not** reach v2 for this singleton
update. The on-chain OP_RETURN is a bare commitment, not the update payload, so the
resolver has nothing to apply — it returns the genesis document at `versionId "1"`
(a plain resolve of an update whose payload is off-chain fails with
`MISSING_UPDATE_DATA` rather than silently advancing):

```bash
cargo run -p did-btcr2-cli -- resolve --network mutinynet \
  did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t
```

To reach v2 the operator MUST pass the emitted sidecar, as in 5a — the difference
is whether the update payload reaches the resolver at all, not merely *how*.

---

## Step 6 — Deactivate, then resolve (USER-run write, SAMPLE output)

`deactivate` takes the same key/fee/broadcast flags as `update`, with no
`--patch`. Both write commands resolve the current document first, under the
same default `minConf` of six: a deactivation built straight after Step 4 would
resolve `versionId "1"` and target version 2 again. Wait for six confirmations
on the update, or pass `--min-conf 1` to build on the one-confirmation state.
It broadcasts a beacon signal marking the DID deactivated — user-run,
SAMPLE output. Pass the Step-4 sidecar as **input**
(`--sidecar ./update-v2.sidecar.json`) and a new **output** file
(`--sidecar-out ./deactivate-v3.sidecar.json`) so the emitted file accumulates the
full chain (update + deactivation):

```bash
cargo run -p did-btcr2-cli -- deactivate \
  did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t \
  --key-file ./demo.hex \
  --network mutinynet \
  --sidecar ./update-v2.sidecar.json \
  --sidecar-out ./deactivate-v3.sidecar.json \
  --yes
```

SAMPLE broadcast output (illustrative txid — not real):

```
SAMPLE  broadcast deactivate beacon signal
SAMPLE  txid: 2222222222222222222222222222222222222222222222222222222222222222
SAMPLE  wrote sidecar: ./deactivate-v3.sidecar.json
```

Resolve once the deactivation has six confirmations (or pass `--min-conf 1`),
passing the accumulated sidecar — `deactivated` flips to `true` and `versionId`
reaches `"3"`:

```bash
cargo run -p did-btcr2-cli -- resolve --sidecar ./deactivate-v3.sidecar.json \
  --network mutinynet \
  did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t
```

SAMPLE output (depends on a real broadcast — not captured here):

```json
{
  "didDocument": {
    "id": "did:btcr2:k1q5p8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqr4e30t"
  },
  "didDocumentMetadata": {
    "deactivated": true,
    "versionId": "3"
  },
  "didResolutionMetadata": {
    "contentType": "application/did"
  }
}
```

A deactivated DID is terminal — no further updates apply.

---

## Cleanup

```bash
rm -f ./demo.hex ./patch.json ./sidecar.json \
  ./update-v2.sidecar.json ./deactivate-v3.sidecar.json
```

See **[README.md](./README.md)** for the full command/flag reference.
