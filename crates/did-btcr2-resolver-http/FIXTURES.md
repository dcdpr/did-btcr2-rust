# did-btcr2-resolver-http FIXTURES — the two mainnet fixtures behind the W3C suite's cases

> See also: `CONFORMANCE.md` (the assertion ledger), `DEPLOY.md` (§9 validate a deployment),
> `w3c/localConfig.cjs` (the suite config, which names the `k1` identifier), and
> `crates/did-btcr2-cli/RUNBOOK.md` (the CLI whose `create` minted them).

This file is the provenance record for two `did:btcr2` identifiers: where each came from, what
it resolves to, and what was destroyed so that nothing about it can change. It is written for a
reader years from now who finds one of these DIDs in a test config or an interop report and
wants to know whether it is safe to rely on. It is not a runbook for minting new fixtures (a new
fixture is a new identifier with a new record, §6), and nothing in it is funded or anchored.

**Neither fixture is funded and neither has an on-chain footprint; the interop report re-runs
weekly against them and nothing can change what they resolve to.**

## 1. At a glance

| name | DID | kind | HTTP | `type` | chain cost |
|------|-----|------|------|--------|------------|
| `valid` | `did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv` | `k1` key-based | `200` | — | chain tip + 3 address lookups, all empty |
| `notFound` | the same `k1`, `resolutionOptions` `{"versionId": "2"}` | `k1` past its history | `404` | `https://www.w3.org/ns/did#NOT_FOUND` | chain tip + 3 address lookups, all empty |
| not in the suite config | `did:btcr2:x1qp98pkkg4mp3e4k2yj9a5z5uu4x8jxkr0cqcvkt0s58k7fe87uh3v63tlqq` | `x1` external | `400` | `https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT` | chain tip only; no beacon scan |

§7 records one **funded** mutinynet demo DID used by `DEPLOY.md` §10; it is not in the suite config.

Both DIDs are mainnet, version 1. The `k1` DID resolves to its deterministic initial document with
zero confirmations because no beacon address derived from its key has ever received a payment, so
its history ends at version 1 and a request for version 2 is `NOT_FOUND` (§4). The `x1` DID fails
before any beacon scan because its Genesis Document was never published anywhere and no longer
exists, which is `MISSING_GENESIS_DOCUMENT`, a 400 (§4.1). It was the suite's `notFound` case
until the resolver raised that code instead of `NOT_FOUND`; it stays recorded here as the
400 example.

## 2. Provenance

- Mint date: **2026-09-19** (UTC).
- Tool: `did-btcr2-cli` at `did-btcr2-rust` commit `054ef24108b44964c41512cc9c261e6c62d8851c`.
- Toolchain: `rustc 1.94.0 (4a4ef493e 2026-03-02)` — the workspace `rust-toolchain.toml` pin.
- Both were minted offline with `create --network mainnet`: no broadcast, no network call of
  any kind. The CLI's `--network` default is **testnet**, so the flag is load-bearing — without
  it the identifiers would carry the testnet nibble and the beacon addresses would be testnet
  addresses.

## 3. valid — `did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv`

The exact command, from the workspace root:
```sh
# laptop
cargo run -q -p did-btcr2-cli -- create --generate --network mainnet
```

- Public key: `zQ3shnFUtkXgLVeA3n4SiGYgUobbyBT7Yi39uwiUD6deZbt5R` (Multikey, secp256k1
  compressed) — the `publicKeyMultibase` of the document's only verification method.
- Derivation: mainnet, version 1, `k1` = bech32m of the key-based components (`k` HRP, the
  version/network byte, the 33-byte compressed key). Version 1 and mainnet both encode as nibble
  `0`, so the identifier's layout byte is `0x00` under either nibble ordering; no
  identifier-layout change can touch this DID.
- The initial document is deterministic from the identifier (`InitialDocument::from_did`): one
  `Multikey` verification method `#initialKey`, and three `SingletonBeacon` services
  (`#initialP2PKH`, `#initialP2WPKH`, `#initialP2TR`) on addresses derived from the key that
  nobody has ever paid.

> **Nobody holds this secret.** The secret key was written to a scratch file, the public lines were split off, and the file was shredded in the same command; it was never displayed or copied. A Singleton beacon signal is a spend from a beacon address derived from this key, so with the secret gone the DID can never be updated or deactivated: "never anchored" is a permanent property, not a promise. Do not look for a key file; there is none. An update demo needs a different DID on a test network.

```sh
# laptop
H='Accept: application/did-resolution'
curl -sS -i -H "$H" "https://rust.resolver.btcr2.dev/1.0/identifiers/did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv"   # 200
```
Expected body fragments:
`"id":"did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv"`,
`"versionId":"1"`, `"confirmations":0`, `"deactivated":false`, and
`"contentType":"application/did"`. That last value is the *document's* media type, carried in
the body's `didResolutionMetadata.contentType` (`src/accept.rs`); the response *header* is
`Content-Type: application/did-resolution`, which is the media type of the full result. The
request costs one chain-tip fetch and three address lookups (one per beacon), all empty.

Verification line: status `200`, `Content-Type: application/did-resolution`, and the five body
fragments above are present verbatim.

## 4. notFound — `did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv` with `versionId: "2"`

The suite's `notFound` case is the §3 DID asked for version 2, as the upstream test suite lists it
(`did-methods/btcr2.json` in `w3c/did-resolution-test-suite`, commit `9ba09fdc`). The DID has
exactly one version: no beacon address derived from its key has ever been paid, and with the
secret shredded (§3) none can ever announce an update. A `versionId` the history never reaches is
`NOT_FOUND` (did-btcr2 resolve.md:193).

```sh
# laptop
H='Accept: application/did-resolution'
curl -sS -i -H "$H" "https://rust.resolver.btcr2.dev/1.0/identifiers/did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv?versionId=2"   # 404
```
Expected body: `"didDocument":null`, `"didDocumentMetadata":{}`, and under
`didResolutionMetadata.error` the exact URI `"type":"https://www.w3.org/ns/did#NOT_FOUND"` —
the string `tests/10-bindings.js` compares — with a `title` and a `detail` saying the DID's
history ends at version 1. The request costs what the §3 request costs.

Verification line: status `404`, `Content-Type: application/did-resolution`, `"didDocument":null`
and the `NOT_FOUND` type URI present verbatim.

### 4.1 The x1 — `did:btcr2:x1qp98pkkg4mp3e4k2yj9a5z5uu4x8jxkr0cqcvkt0s58k7fe87uh3v63tlqq`

Not in the suite config. Recipe. An intermediate ("genesis") document was authored in placeholder form — `did:btcr2:_`
in every `id` and `controller` position — with:

- one `Multikey` verification method `#key-0` holding the public key
  `zQ3shQFA1idsG35nHTrRrssL5Ugd1haZJbBNt7YfqAExoqsMG`, listed under `authentication`,
  `assertionMethod`, `capabilityInvocation` and `capabilityDelegation`;
- one `SingletonBeacon` service `#service-0` whose endpoint is a mainnet P2WPKH address that is
  **deliberately not recorded here**;
- the `@context` `["https://www.w3.org/ns/did/v1.1", "https://btcr2.dev/context/v1"]`.

It was minted, from the workspace root, with:
```sh
# laptop
cargo run -q -p did-btcr2-cli -- create --intermediate-document <file> --network mainnet
```

- Derivation: genesis bytes = SHA-256 of the JCS canonical form of that document; mainnet,
  version 1, `x1` = bech32m of the external components (`x` HRP, the `0x00` layout byte, the
  32-byte hash).
- Cost: one chain-tip fetch (the client reads the tip before the core resolver runs) and no
  beacon scan — resolution stops in Process Sidecar Data.

> **Nobody holds the genesis document.** The intermediate document, the key behind its verification method and the key behind its beacon address were shredded after minting; the beacon address is omitted from this record so the document cannot be rebuilt from this page. Resolution therefore fails in Process Sidecar Data (did-btcr2 resolve.md:87, before any beacon scan) with MISSING_GENESIS_DOCUMENT. This is deliberate: a published genesis document could be pinned to CAS or handed to a sidecar-accepting resolver, and with a CAS gateway configured the fixture could flip from 400 to 200 without anyone here acting. With the preimage gone it cannot.

```sh
# laptop
H='Accept: application/did-resolution'
curl -sS -i -H "$H" "https://rust.resolver.btcr2.dev/1.0/identifiers/did:btcr2:x1qp98pkkg4mp3e4k2yj9a5z5uu4x8jxkr0cqcvkt0s58k7fe87uh3v63tlqq"   # 400
```
Expected body: `"didDocument":null`, `"didDocumentMetadata":{}`, and under
`didResolutionMetadata.error` the exact URI
`"type":"https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT"` with the `title` "Missing Genesis
Document" and a `detail`. The resolver asks the client for the genesis document by hash; with no
gateway configured for mainnet the binding gives the client no content source, so it answers it
not available, and the `detail` reads `genesis_bytes=<hex>: the Genesis Document is in neither
the sidecar nor available from CAS`, followed by the cause naming the missing CAS endpoint. An
endpoint still running an older build answers `404` with the type
`https://www.w3.org/ns/did#NOT_FOUND`; it changes once the endpoint runs this version.

Verification line: status `400`, `Content-Type: application/did-resolution`, `"didDocument":null`
and the `MISSING_GENESIS_DOCUMENT` type URI present verbatim.

## 5. How the suite sees them

`w3c/localConfig.cjs` lists `valid` and `notFound` alike, each as the README's array of
`{did, resolutionOptions}` objects. That is the shape the suite reads at pin `41da570f`:
`tests/10-bindings.js:39` defaults `notFound` to `[]` and `:193` iterates it, destructuring
`{did, resolutionOptions}` and routing each through
`addQueryParametersToUrl`. A bare DID string is truthy but has no `.forEach`, so leaving one
in place would throw and take out the whole binding column rather than one row — which is why
the pin bump and this entry's shape have to move together, with a `CONFORMANCE.md` re-curation.

`tests/fixtures.rs` parses the `k1` out of the config, where it is the only DID and appears
twice (under `valid` and under `notFound`), and the `x1` out of this file above §7, and asserts
mainnet / version 1 / `k1` and mainnet / version 1 / `x1`, that both appear verbatim in this
file, that `notFound` is a one-entry array carrying the `k1` under a `did` key with
`resolutionOptions` `{"versionId": "2"}`, and that the endpoint has the resolver-path shape
(`https://…/1.0/identifiers`, no trailing slash). A typo in either file fails the build, not the
weekly report.

## 6. What must never happen

- **Never fund either beacon address.** A payment to any beacon address of the `valid` DID
  would make `confirmations` non-zero and a spend would be a beacon signal; the secret is gone,
  so the signal could never be a valid update, but the resolver would still scan it.
- **Never re-mint a fixture with the same name.** A new DID is a new fixture with a new record;
  the old identifier stays documented here so an old report can be read.
- **Never commit a `localConfig.cjs` inside the `w3c-resolution-suite` submodule.** The
  vendored tree tracks upstream `main`; the config is copied in for a run and left uncommitted.

## 7. mutinynet demo DIDs (funded; POST-with-sidecar demonstration)

Everything above this heading is unfunded and secret-free. The identifier recorded in §7.2 is the
opposite on purpose: it has a real on-chain update history on **mutinynet**, a public test network
that is periodically reset, so its record names transaction ids (64-hex). It is an input to
`DEPLOY.md` §10 and appears in no suite config. (The updated DID of `DEPLOY.md` §10 is a test-suite
vector, whose record is the test suite's.) `tests/fixtures.rs` scans this section separately: a
64-hex token is allowed here only on a line that labels it `txid`, no other DID may be recorded, and
the §7.2 record must describe `fixtures/chain/minted/clean-rotating-beacons.json` as committed —
the same DID (also under "The minted DIDs" in the `chain-capture` RUNBOOK), network, capture tip,
signal txids and heights, and end state — so a re-mint without a new record fails the build.

Record shape (one subsection per DID): the DID; the exact mint command; public key and derivation;
funding txid; update / deactivate txids in version order; key disposition (kept where, or thrown
away); the `curl` rows of `DEPLOY.md` §10 that use it. After a mutinynet reset the §7.2 DID resolves
to version 1 and must be re-minted with the same command under a fresh key at the same fixture path,
so its record is updated in place and the guard fails the build until it matches the committed
fixture. A new dated record is for a new scenario or a new fixture file only.

### 7.1 retired — `k1q5pdy265auv0wht5ah5ljjk94xjyas34dm4cl9c8x4vq4qpczl46xxqly88yr`

Version 2 of this DID, already on chain, lists `#initialKey` twice in `assertionMethod`, and a set cannot hold one item twice, so it no longer resolves.

It was the updated DID of `DEPLOY.md` §10, which now uses the test-suite vector
`02-k1-sidecar-update`. Its sidecar is no longer in the tree; git history keeps it and the full record.

### 7.2 deactivated — `did:btcr2:k1q5pew2jcfvr5v9x6vhkz67gfuyfs4ggtqxuq5hlm8wg7ydy26205evgxxrhdk`

- Mint date: **2026-09-21** (UTC).
- Tool: `chain-capture` at `did-btcr2-rust` commit `92c421663c874d19833206d5ed1daf966c280ab7`
  (`crates/chain-capture/RUNBOOK.md` Part 3, the `clean` scenario on its mutinynet rung).
- Toolchain: `rustc 1.94.0 (4a4ef493e 2026-03-02)`.

The exact command, from the workspace root; the key and state files live outside both working
trees, as the RUNBOOK requires:
```sh
# laptop
cargo run -q -p chain-capture -- mint --scenario clean --network mutinynet --key-file ~/.btcr2-mint/clean-mutinynet.hex --state-file ~/.btcr2-mint/clean-mutinynet-state.json --fee 1000 --yes
```
The tool printed the DID and the three announcing beacons to fund (6 000 sats each, one faucet
visit), then broadcast each update once the previous one confirmed and waited five settlement
blocks before writing the fixture.

- Public key: `zQ3shppC94ES3CSSdSTNBtNWZhqQkCApN9ikjHdvACU4qqFAG` (Multikey, secp256k1
  compressed) — the `publicKeyMultibase` of `#initialKey`.
- Derivation: mutinynet, version 1, `k1` = bech32m of the key-based components (`k` HRP, the
  version/network byte, the 33-byte compressed key).
- Funding txids, one per announcing beacon in signal order (faucet payments):
  - `#initialP2WPKH` `tb1qgsdeutk5gcyndy8mtjceedvfxtzmrgl2wn3zm4` — funding txid `3095a2ecbca72006db05f681f2eaabbc66f2a7ee1aa49c95d5a5458402706ec1`
  - the P2WPKH beacon the version 2 update added, `tb1qy35te8sk60dnrvxu7u6uerwhnsd37a5mdnjagg` — funding txid `296a61773a3164ecc4d86c0a91c4a47e2b80f5103030da87740ce1a53f11f9a4`
  - `#initialP2PKH` `mmj5L2Lscg8kiWigEfcSg4NtWXDW4EuhmP` — funding txid `02d1341750e8a21443752eb8fcecfc12af756d8557beeadfb66f3d109bae20e2`
- Update txid (version 2): `a365d3c765e545fd81ba04397659ec440a232de485bcdadd5b6481ebc3e1ff5d` — block 3443744, from `#initialP2WPKH`; adds a P2WPKH beacon service.
- Update txid (version 3): `52b7859599a05f52a2ee28ffb27841d0d8c4ff6662bc153611d01ef5cea02419` — block 3443745, from the beacon version 2 added; adds a non-beacon service.
- Deactivate txid (version 4): `54becf8b2e972a91655a0f003f9cbf37811cae992b1a0e4afaa6fa031bd4f4ad` — block 3443746, from `#initialP2PKH`.
- Captured at tip 3443751 (five blocks past the last announcement, so the replay runs under the
  default `minConf`).
- Sidecar: `fixtures/chain/minted/clean-rotating-beacons.json`, its `.sidecar` member (three
  updates). `DEPLOY.md` §10 extracts it with one `jq` line; it is not committed twice.

> **The key is a throwaway.** The DID is deactivated on chain; nothing further can be done with the key and nothing depends on it. The replay tests (`tests/vectors/chain_fixtures.rs` and `src/resolver/tests/minted.rs`) read this DID, its heights and block times from the fixture.

Resolves to (`DEPLOY.md` §10 row 4): `410` with `deactivated: true` and `versionId "4"` via
`POST` with the sidecar. Without a sidecar (`GET`, or the CLI's `resolve` with no `--sidecar`) it
fails at the first signal: `400 MISSING_UPDATE_DATA` over `GET`; the CLI exits 1 and prints
`Code: MISSING_UPDATE_DATA`.

Verification line: `POST` with the sidecar answers `410`, `"deactivated":true` and
`"versionId":"4"`.

This capture is rung 2 of the minting ladder for `clean` (`crates/chain-capture/RUNBOOK.md`,
"Climbing to a public chain") and replaced the regtest capture at the same path — the
`k1qgp74wu…` DID recorded under "The minted DIDs" in that RUNBOOK, announcements at blocks
760 / 762 / 764, tip 769, on a disposable Polar chain that no longer exists.
`late-publishing-fork` stays on regtest.

After a mutinynet reset this DID resolves to `versionId "1"` and `200`, not `410`. The state file
re-emits the fixture without broadcasting, but a reset chain has no signals to re-emit against:
re-mint with the same command under a fresh key and state file, commit the new capture, and update
this record in place — heading DID, mint date, tool commit, public key, funding and signal txids,
block heights, capture tip — to describe the new capture; `tests/fixtures.rs` fails the build until
the record matches the committed fixture. Update the demo page's `clean-rotating-beacons` vector
too: its `did` and `resolutionOptions.sidecar` in `demo/index.html` take the new fixture's `did` and
`sidecar`, and `tests/demo.rs` fails until they match. The superseded capture is gone from the file
at that path, so its record goes with it; git history keeps both. Append a dated new record only
for a new scenario or a new fixture file. The replay tests read the DID and heights from the file
and need no edit.
