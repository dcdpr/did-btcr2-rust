# did-btcr2-resolver-http DEPLOY — what the service needs, and one throwaway droplet

> See also: `CONFORMANCE.md` (the assertion ledger the deployed binary is measured against),
> `FIXTURES.md` (the two mainnet fixtures and their custody), `w3c/localConfig.cjs` (the suite
> config for §9), `src/main.rs` (`--help`), and the runner check at
> <https://github.com/danpape/btcr2-shakedown/blob/main/.github/workflows/shakedown.yml>.

This file is two things. §1 is the handoff note for whoever runs the service on real
infrastructure: what it needs, and nothing more. Everything after §1 is the copy-paste record of a
shakedown on a throwaway DigitalOcean droplet, written after the droplet was up so it records
what was actually done, and kept so the exercise is reproducible.

**The droplet described below is a best-effort development endpoint with no uptime commitment.**
It exists to prove the host boundary (TLS termination, percent-encoded DIDs through a proxy,
cold-start latency, reachability from GitHub-hosted runners); nothing about it is production.

## 1. What the service needs

Exactly this, and nothing more:

- **One static binary**, `did-btcr2-resolver-http`, built on a developer machine
  (`x86_64-unknown-linux-musl`; see §3) and copied to the host. No toolchain, no git, no
  container runtime, no deploy key on the host.
- **One systemd unit** (§5) running it as an unprivileged user with `Restart=on-failure`.
  It is sandboxed — no capabilities, read-only filesystem, seccomp-filtered — and §5 records the
  reasoning, including what the block deliberately leaves out.
- **Loopback only:** `--bind 127.0.0.1:8080`. The binary speaks plain HTTP and is never exposed
  directly. `127.0.0.1:8080` is also where a local Kubo node publishes its gateway (the Polar
  regtest stack does), so on a host that runs one, bind the binary elsewhere, for example
  `--bind 127.0.0.1:8081`, and point the proxy there.
- **A TLS-terminating reverse proxy in front** that forwards the request URI byte-for-byte —
  the path must reach the binary without re-decoding. The binding percent-decodes the DID path
  segment exactly once. The test that matters is the binary's own log: after a request for
  `…/identifiers/did%3Abtcr2%3A…` the journal must show `did%3Abtcr2%3A` (still encoded); a proxy
  that decodes — with or without re-encoding afterwards — shows `did:btcr2:` there instead. The
  double-encoded `did%253A…` → 400 probe in §7 is a secondary check only: it catches a proxy that
  decodes and forwards raw, but not one that decodes and re-encodes. Caddy's default
  `reverse_proxy` passes the URI unchanged (§6).
  > **If you front it with nginx:** `proxy_pass` with a URI part (`proxy_pass http://127.0.0.1:8080/;`)
  > re-normalises the path and re-encodes it. Use `proxy_pass http://127.0.0.1:8080;` with no
  > trailing URI, or `$request_uri`, and re-run the §7 journal check before trusting it.
- **A cap on concurrent upstream connections at the proxy** (Caddy `max_conns_per_host`, §6).
  The binary's shell library starts a thread for every connection, without bound, and the
  unit's `TasksMax` (§5) turns an unbounded burst into an abort and a restart.
- **Outbound HTTPS** to the Esplora endpoint of every network the host serves — for this
  shakedown `https://mutinynet.com/api` (the built-in default for mutinynet); mainnet needs no
  flag: the built-in default is `https://blockstream.info/api` (`crates/did-btcr2-client/src/url.rs`),
  overridable with `--esplora-url mainnet=<url>`. A refused `--esplora-url` entry fails startup
  with a message naming the flag and the reason, never the entry or the URL, which may carry a
  credential. TLS roots are
  compiled in (`webpki-roots`), so the host needs no CA bundle for that.
  > **The hosted mutinynet Esplora rate-limits.** `mutinynet.com/api` (nginx behind Cloudflare)
  > answers HTTP 429 after roughly eight uncached calls in about 1.5 s, with no `Retry-After`.
  > One valid resolution is four Esplora calls, so back-to-back resolutions surface as fast
  > `500 INTERNAL_ERROR` responses, not timeouts. The binary's own response cache (next bullet)
  > absorbs a *sequential* client's repeated requests for one DID — the W3C run in §9 costs one
  > resolution per DID because the suite fetches each URL once. It does not coalesce
  > in-flight misses: N concurrent first requests for one DID (a parallel client, a proxy retry
  > storm) each reach Esplora, N × 4 calls, and the last result to arrive is the one kept. Nor
  > does it help a stream of distinct DIDs. For either, a private Esplora instance is the
  > remaining option. Mainnet `blockstream.info` showed no such limit (200 for 12 back-to-back
  > address calls).

  > **Trust in the endpoints.** The binding forwards every caller's resolution to the Esplora
  > endpoint of the DID's network (the default or the `--esplora-url` entry) and to its IPFS
  > gateway (next bullet), so those endpoints learn which DIDs this service's callers resolve:
  > the beacon addresses queried, and the content hashes requested (for an `x1` DID with no
  > genesis document in a `POST` sidecar, the DID's own payload). The hosted defaults are third
  > parties: blockstream.info, mempool.space and mutinynet.com. Run against endpoints the
  > operator trusts, ideally its own nodes. The resolver checks proofs and hashes, not that the
  > chain data is real. An Esplora endpoint can omit beacon signals (an earlier version is then
  > returned as current, so a rotated-away or deactivated key stays valid), skew block heights,
  > times and confirmations, and make a valid DID fail to resolve (`400 MISSING_UPDATE_DATA`
  > for a fabricated signal whose update no one holds, `500 INTERNAL_ERROR` for a signal-shaped
  > transaction reported without an input's prevout), but it cannot make the resolver accept an
  > update the controller did not sign. A gateway can withhold content but cannot substitute it:
  > the bytes count only if they hash to the requested CID.
- **CAS endpoint (optional): an IPFS gateway per network.** A DID whose genesis document or
  updates are held only in content-addressed storage resolves with no sidecar only if its
  network has a gateway. No gateway is compiled in; each is named with
  `--ipfs-gateway <network>=<url>`, repeatable, keyed by the same network names as
  `--esplora-url`. For the test suite's public networks:
  ```
  --ipfs-gateway mutinynet=https://ipfs.jintek.co --ipfs-gateway signet=https://ipfs.jintek.co --ipfs-gateway testnet4=https://ipfs.jintek.co
  ```
  The URL is a gateway base URL serving `/ipfs/<cid>?format=raw`; the binary sends that with
  `Accept: application/vnd.ipld.raw`. A URL with a credential, a query or a fragment, one whose
  path ends in `/ipfs` (the object path adds it), or one that is not `http` or `https`, is
  refused at startup, before the listener is bound, with a message
  naming the flag and never the URL. Name an IPFS gateway: other resolvers of the DID cannot
  read another store.
  - **A network with no entry has no CAS endpoint.** A DID on it that needs CAS content answers
    `400 MISSING_GENESIS_DOCUMENT` (its genesis document) or `400 MISSING_UPDATE_DATA` (an update), the detail
    ending `` no CAS endpoint (IPFS gateway) is configured for network `<name>` ``. A DID that needs
    no CAS content resolves there as before.
  - **What each gateway answer becomes.** A success is the bytes, which the resolver checks
    against the requested CID before using them. `404`, `410` and `504` (the gateway's own
    retrieval timed out), and a timeout waiting for the response headers or the body, are "not
    available": the gateway took the request. They answer the same `400 MISSING_GENESIS_DOCUMENT`
    or `400 MISSING_UPDATE_DATA` as no gateway, without the endpoint cause.
    `500`, `502` and `503` (what a proxy in front of a gateway that is down answers), every other
    status, a connection failure, and a timeout resolving the host, connecting or sending the
    request fail the resolution as `500 INTERNAL_ERROR` with the fixed detail "the content store
    could not be reached"; the journal line after it carries the error chain, and the wire never
    carries the gateway URL. A gateway that could not be reached is a failure, never missing data:
    did-btcr2 `errors.md` says a resolver "MUST NOT raise `NOT_FOUND`, `MISSING_GENESIS_DOCUMENT`
    or `MISSING_UPDATE_DATA` for data that it could not look for because the service was
    unreachable", and counts a CAS service that took the request as reachable "even if it finds
    no copy of the content or the request times out, unless it reports that it is unavailable".
  - **Bounds.** A gateway body is read to at most 4 MiB (decoded, so a compressed body counts
    after decompression); past it the resolution answers `503 RESOURCE_LIMIT_EXCEEDED`, the
    detail naming the CID and the bound. More than 64 MiB of content in one resolution answers
    the same `503`. Neither is an operator setting. The body of a non-success answer is not read.
  - **Redirects** are followed, up to ten (ureq's default; past that the fetch fails as `500`), so
    a subdomain gateway such as `dweb.link`, which answers a path request with a redirect, works.
    Where the bytes came from does not matter: they count only if they hash to the requested CID.
  - **Timeouts.** Esplora requests have 30 s end to end, as before. Gateway requests go through
    an agent of their own with a deadline per phase (`UreqTransport::for_content` and
    `build_agent` in `crates/did-btcr2-client/src/transport.rs`): 5 s each to resolve the host,
    connect (a proxy's CONNECT and the TLS handshake included) and send the request, 30 s for
    the response headers, 30 s for the whole body, and a 90 s backstop over the whole request.
    One gateway request without redirects can therefore take up to 90 s (it was 30 s); ureq
    restarts the phase deadlines on each redirect but not the backstop, so redirects count
    against the 90 s, and a request the backstop ends is a failure (`500`). There is no
    per-resolution deadline, so a resolution that needs several gateway objects can take a
    multiple of that. A gateway that retrieves content from the IPFS network itself has its own
    limit: Kubo's `Gateway.RetrievalTimeout`, 30 s by default, after which Kubo answers `504` if
    it has not started writing the response
    ([Kubo `docs/config.md`](https://github.com/ipfs/kubo/blob/master/docs/config.md),
    `Gateway.RetrievalTimeout`). Against such a gateway a slow retrieval meets the response
    deadline and Kubo's limit at about the same time, and either way it now ends as not
    available (`400`). With `HTTPS_PROXY` set, the connect deadline covers only the proxy, so a
    response timeout may be a proxy waiting on a gateway that is down; it still counts as not
    available. The body deadline bounds the whole body, not each read, so an object still
    arriving after 30 s is not available rather than read. The test suite's gateway does not
    fetch from the network: it answers an object it does not hold `404` in well under a second.
  - Each gateway fetch spends one request of `--request-budget` (below), before it is made.
  - Outbound connections to each gateway's host and port: TCP 443 for an `https` gateway, the
    URL's port for an `http` one.
- **One small in-memory cache, otherwise no state:** successful resolution results are kept for
  60 s, keyed by DID and `versionId`/`versionTime`/`minConf` (never by `Accept`), at most 1024
  entries — expired entries are evicted first, then the oldest. Errors are never cached, so a
  transient Esplora fault is never pinned. `noCache=false` — the DID Resolution default, caching
  allowed — is accepted and changes nothing; `noCache=true` is answered `501 FEATURE_NOT_SUPPORTED`
  rather than honoured (the binary does not implement the option; nothing more is meant by it);
  any other `noCache` value is a `400 INVALID_OPTIONS`. A `POST` (next bullet) is never served
  from the cache and never stored in it: a result computed from a caller's sidecar must not
  answer a later `GET` that supplied none.
  The cache is a latency and Esplora-quota optimisation for a *sequential* client, not a
  control: an empty-body `POST`, or a `GET` with a `minConf` value not yet seen, reaches
  Esplora every time, so a caller who wants to skip the cache already can. The rate-limit
  note above stands on that footing — the cache lowers the Esplora call count for the
  well-behaved case and bounds nothing.
  No database, no writable filesystem beyond the journal. The cache is process memory only, so
  the process is still safe to restart at any time; the cost of a restart is one resolution per
  DID.
- **`POST` with sidecar data:** `POST /1.0/identifiers/{did}` takes the resolution options as
  one JSON object in the body (DID Resolution §12.1) — `{"sidecar": {…}, "versionId": "2"}`;
  `versionId` is a string of ASCII digits that does not start with `0`, `minConf` the same or a
  JSON number with an integer value (`6`), each from 1 to 2^53 - 1; `versionTime` is a string of
  the form `YYYY-MM-DDThh:mm:ssZ` (no offset, no fraction); `noCache` is a boolean. The query
  string of a `GET` takes the same text forms, and any other value is a `400 INVALID_OPTIONS`
  whose detail does not quote it. `Accept` stays in the header — so
  a caller can hand the resolver the off-chain update payload a Singleton beacon leaves off the
  chain, and the SMT Proofs an SMT beacon signal needs. The `Content-Type` must be absent,
  `application/json` or any `*/*+json`, else a bodiless `415` decided on the headers before any body
  byte is read — a refused media type is `415` whatever its size. The body of a `POST` that passes
  is read to at most 1 MiB (fixed; past it a bodiless `413`); a body on a `GET` is not read. A query
  string on a `POST` is a `400 INVALID_OPTIONS`. Every other method on the resolver path answers
  `405` with `Allow: GET, POST`. The binary's limit bounds honest bodies only: the shell library
  drains a `Content-Length` remainder the client never sent with one allocation sized by the
  declaration and sets no socket read timeout, so the host bounds the declared length (a header
  matcher — Caddy's `request_body max_size` does not check it) and the body read time in Caddy (§6)
  before a request reaches the binary. See §10.
- **Resource limits:** what one request can make the resolver spend is bounded, and every bound
  fails with a typed answer rather than a slow one.
  - `--request-budget <n>` (default 1000; `0` is refused at the flag) is the number of upstream
    requests, Esplora and IPFS gateway together, one resolution may make. Counted: the chain-tip
    fetch, each address-history page, each block request, each gateway fetch. The request that
    would exceed it is not made; the resolution
    answers `503` with type `https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded` and a detail
    naming the budget. A genesis-only resolution is four calls, so the default leaves room for a
    long history and still ends a walk over an address whose history never ends.
  - A DID document declaring more than 32 beacons — a genesis sent in a `POST` sidecar, or a
    document an update grows — answers the same `503` before any address-history request. The
    cap is fixed: the method lets a DID declare any number of beacons, so this is a limit of
    this service, not a fault of the DID.
  - No `Retry-After` is sent with that `503`: retrying the same resolver fails the same way. The
    journal line after it names the limit that was hit.
  - The update and document bounds are fixed and are not operator settings: a document past
    256 KiB (its RFC 8785 serialisation) or 64 levels of nesting, or an update with more than
    1000 patch operations, is invalid. A `POST` body nested past that bound (with the few
    levels a sidecar adds around a document) is refused before it is parsed, whatever the
    depth: `400 INVALID_OPTIONS`, with a detail that says where it nests too deep (the entry of
    `sidecar.updates`, `sidecar.genesisDocument`, or the body). This refusal comes before every
    other fault of the body, so a request that also has a bad `versionId` or an unknown option
    gets the depth detail, not that fault's. A `sidecar.genesisDocument` past the size or the
    nesting bound that the scan lets through is `400 INVALID_OPTIONS` as well, refused before it
    is hashed. A sidecar update over the operation limit is
    refused when the resolution applies it (`500 INVALID_DID_UPDATE`), before any of its
    operations runs; one that is never applied has no effect.
  - What the budget does not do: it bounds one resolution, not the service's total upstream
    traffic. One unauthenticated `POST` can still cost up to the budget in upstream calls, and a
    stream of them costs that each time, so a hosted Esplora's rate limit is protected only by
    rate limiting at the proxy, not by the `503`. And one counted call is one request handed to
    the HTTP client, which follows up to 10 redirects (ureq's default) — so one counted call can
    be more than one upstream request.
  - The history walk keeps, from each page as it arrives, only signal-shaped transactions that
    spend from the beacon (or whose spend cannot be judged because Esplora left out a prevout).
    Payments to the beacon and ordinary spends from it are dropped page by page and cost no
    memory; they count only against the budget. There is no longer a page cap: a busy beacon
    address is bounded by the budget alone.
- **Liveness:** `GET /health` or `HEAD /health` → `200`, body `{"status":"ok"}` (`HEAD` returns the
  headers only), without touching Esplora. Point an uptime poller or `curl -I` at
  `https://<host>/health`; the proxy's own upstream health checks are unnecessary.
- **Demo page:** `GET /demo` or `HEAD /demo` → `200` `text/html`: one static page compiled into
  the binary that lists test-suite vectors and one DID this implementation minted, each with a
  Resolve button. The button `POST`s the
  vector's resolution options to `/1.0/identifiers/{did}` on the same origin and compares the
  answer with the vector's expected result. The page loads nothing else: its
  `Content-Security-Policy` allows only inline script and style and requests to its own origin.
  Other methods → `405` with `Allow: GET, HEAD`; `/demo/` and `/` → `404`. A press is a `POST`,
  so it bypasses the cache and costs a full resolution against the network's Esplora (see the
  rate-limit note above). It lists ten mutinynet vectors. The four whose data comes from CAS
  (`05`, `06`, `09a`, `11a`) resolve only on a host started with
  `--ipfs-gateway mutinynet=https://ipfs.jintek.co`; without it they fail
  `MISSING_GENESIS_DOCUMENT` or `MISSING_UPDATE_DATA`. `n18` and `n31` are negative vectors, expected to fail with
  `INVALID_DID_UPDATE` and `MISSING_UPDATE_DATA`: for them, "Matches the expected result" means
  the resolver rejected them correctly. `clean-rotating-beacons` is the DID `chain-capture` minted
  (`FIXTURES.md` §7.2): its three updates travel in the sidecar, so it needs no gateway, and it
  answers `410` with `deactivated: true`, which matches.
- **Logs:** one JSON object per request on stderr, fields in this order: `method`, `path` (the
  request-target, at most its first 1024 characters), `did` (the decoded DID when the path
  parsed as one, else `null`),
  `accept`, `status`, `latency_ms`, `cache`, `network`, `body_bytes` (bytes of request body the
  shell read; `0` for a bodiless request, for every method but `POST`, and for a `POST` refused
  on its `Content-Type`), `sidecar_updates`
  (the length of the sidecar's `updates` array when a `POST` carried one and reached the
  resolver, else `null`). `/health` and `/demo` requests are logged in the
  same shape (`did` and `network` `null`, `cache` `n/a`); the error chain behind a 500 or a
  503 follows on its own line. Under systemd that is `journalctl -u did-btcr2-resolver-http`; the
  encoded-target pass-through check above reads the `path` field.
  - `method`, `path` and `accept` are client text and are escaped **twice**: first with Rust's
    `char::escape_default` (so a control character or a non-ASCII character cannot reach a
    terminal even through a consumer that unescapes the JSON), then by the JSON encoding. In
    the raw line a `"` in the request-target therefore reads `\\\"` and `é` reads `\\u{e9}`;
    after JSON-decoding the field, the value is still the Rust escape text (`\"`, `\u{e9}`,
    `\u{1b}`). A consumer comparing `path` against what the client sent must unescape it once
    more. For a well-formed request — percent-encoded ASCII — the two forms coincide and the
    field reads as sent.
  - Each of the three keeps at most the first 1024 characters of what the client sent, counted
    before escaping, and a longer one ends in the escaped mark `\u{2026}`. `did` is still read
    from the whole target. The pass-through check's target is far below the limit. The error
    chain's line is cut the same way at 4096 characters.
  - `cache` is `hit`, `miss`, `bypass`, or `n/a`. `bypass` is every `POST` that reached the
    resolver: neither read from nor written to the cache. `n/a` has two readings: the request never reached the
    resolver (a rejected request, `/health`, `/demo`, a handler panic), or the resolver that served it
    has no cache. The shipped binary always wraps the resolver in its cache, so in this
    deployment `n/a` means the former; only a build that serves the bare resolver would give
    the latter, and it would then show `n/a` on every request.

## 2. Where commands run

`# laptop` blocks run from the `did-btcr2-rust` workspace root; `# droplet` blocks run over SSH
as root. Capture the values once:

```sh
# laptop
IP=<the reserved IP, §4>
HOST=<DNS name with an A record for $IP — the shakedown: rust.resolver.btcr2.dev>
# before a record exists: HOST=$(printf '%s' "$IP" | tr . -).sslip.io   # or .nip.io if sslip.io is down
DID=<a never-anchored mutinynet k1 DID — mint one, see §7>
```

## 3. Build the binary (laptop)

Build from the workspace root, where `rust-toolchain.toml` pins the toolchain (1.99.0); the musl
target is added to that toolchain, not to the default one. The musl build linked cleanly on the
first attempt (`ring` and `secp256k1-sys` compiled with `musl-gcc`; `file` reports
`static-pie linked`, `ldd` reports `statically linked`), so the gnu fallback below was never
used and the droplet's glibc version does not matter.

```sh
# laptop, one-time
rustup target add --toolchain 1.99.0 x86_64-unknown-linux-musl
sudo apt install -y musl-tools
```
```sh
# laptop
cargo --version                                   # 1.99.0 — the pin applies from here
cargo build --release -p did-btcr2-resolver-http --target x86_64-unknown-linux-musl
file target/x86_64-unknown-linux-musl/release/did-btcr2-resolver-http   # "static-pie linked"
```
Fallback (only if the musl build fails inside `ring` or `secp256k1-sys`; "target may not be
installed" means the `rustup target add` above went to the wrong toolchain, not a musl failure):
```sh
# laptop
cargo build --release -p did-btcr2-resolver-http
ldd target/release/did-btcr2-resolver-http     # libc, libm, libgcc_s only — no libssl
```
If you ship the gnu binary, the host's glibc must be at least as new as the build machine's
(Ubuntu 24.04 ships 2.39), and every `target/x86_64-unknown-linux-musl/release/` path below
becomes `target/release/`.

## 4. Create the droplet

Provisioned with doctl (`doctl auth init` is the prerequisite; `doctl compute ssh-key list`
gives the key id):

```sh
# laptop
doctl compute droplet create btcr2-shakedown --region sfo3 --size s-1vcpu-1gb --image ubuntu-24-04-x64 --ssh-keys <key id> --tag-name btcr2-shakedown --wait
doctl compute droplet get btcr2-shakedown --format PublicIPv4 --no-header    # the droplet's own address, not $IP
```
`s-1vcpu-1gb` is the smallest slug and is ample: the binary idles in a few MB and one
resolution is four outbound HTTP calls. sshd answered about a minute after `--wait` returned.

Give the droplet a reserved IP:
```sh
# laptop
doctl compute reserved-ip create --droplet-id "$(doctl compute droplet get btcr2-shakedown --format ID --no-header)"
doctl compute reserved-ip list        # the new address is $IP
```
The reserved IP is what `$HOST` points at, so a replacement droplet takes over the name with
`doctl compute reserved-ip-action assign "$IP" <droplet-id>` and no DNS or file edit. Whoever
holds the zone then adds the A record `$HOST. A $IP`. The shakedown's values: reserved IP
`209.38.173.121` (sfo3), assigned 2026-09-22; A record `rust.resolver.btcr2.dev`, live
2026-12-03. The droplet keeps its own address, `143.198.140.182`, and answers on both.

Then the base system:

```sh
# droplet
apt-get update && apt-get install -y ufw curl
ufw allow OpenSSH && ufw allow 80/tcp && ufw allow 443/tcp && ufw --force enable
useradd --system --home /nonexistent --shell /usr/sbin/nologin btcr2
```
> **`ufw allow OpenSSH` must come before `ufw --force enable`** or the session you are in is
> the last one you get (DigitalOcean's console is the recovery path).

DigitalOcean's first-boot `unattended-upgrades` holds the dpkg lock for about 20 s after sshd
comes up; if the first `apt-get install` exits 100, wait and re-run it.

Verification line: `ufw status verbose` shows 22, 80, 443 and `Default: deny (incoming)`.

Verification line: `dig +short "$HOST"` prints `$IP`. This must hold before §6's reload: Caddy
starts ACME at once, validation against a name that does not yet resolve to the droplet fails,
and Let's Encrypt allows five authorization failures per name per account per hour.

## 5. Install the binary and the unit

```sh
# laptop
scp target/x86_64-unknown-linux-musl/release/did-btcr2-resolver-http root@$IP:/usr/local/bin/did-btcr2-resolver-http.new
ssh root@$IP 'install -m 0755 /usr/local/bin/did-btcr2-resolver-http.new /usr/local/bin/did-btcr2-resolver-http && rm /usr/local/bin/did-btcr2-resolver-http.new'
```
Verification line: `sha256sum` on the droplet copy equals `sha256sum` on the laptop copy, and
`/usr/local/bin/did-btcr2-resolver-http --version` prints the crate version.

`/etc/systemd/system/did-btcr2-resolver-http.service`:
```ini
[Unit]
Description=did:btcr2 DID Resolution HTTP GET/POST binding (loopback; TLS via Caddy)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=btcr2
Group=btcr2
ExecStart=/usr/local/bin/did-btcr2-resolver-http --bind 127.0.0.1:8080
# Optional, for DIDs whose content is held only in CAS (§1), in place of the line above:
# ExecStart=/usr/local/bin/did-btcr2-resolver-http --bind 127.0.0.1:8080 --ipfs-gateway mutinynet=https://ipfs.jintek.co
Restart=on-failure
RestartSec=2

NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=

ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectProc=invisible
ProcSubset=pid

ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true

# The musl binary of §3 needs no AF_UNIX. The gnu fallback may: glibc's resolver
# can reach for nscd over a unix socket, and DNS then fails under this sandbox.
RestrictAddressFamilies=AF_INET AF_INET6
SocketBindAllow=tcp:8080
SocketBindDeny=any

SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

MemoryMax=256M
TasksMax=32

[Install]
WantedBy=multi-user.target
```
```sh
# droplet
systemctl daemon-reload && systemctl enable --now did-btcr2-resolver-http
curl -s http://127.0.0.1:8080/health     # {"status":"ok"}
```
Verification line: `ss -ltn` lists `127.0.0.1:8080` and no `0.0.0.0:8080`; the journal shows
`listening on 127.0.0.1:8080`. The unit keeps the flag defaults `--threads 4` and
`--request-budget 1000` (§1).

**Why the sandbox block can be this aggressive.** The binary's complete runtime requirement set
is: listen on TCP `127.0.0.1:8080`; connect outbound on TCP 443 (Esplora, and an `https` IPFS
gateway when `--ipfs-gateway` names one; an `http` gateway needs its own port) and resolve DNS; read
`/etc/resolv.conf`; write stderr; run its threads (one main, `--threads` workers, default 4, and
the shell library's accept and connection threads; §6 counts them); call
`getrandom()` for TLS handshakes. That is the whole set — it reads no files at runtime, because
`webpki-roots` compiles the CA set into the binary and leaves no `/etc/ssl` dependency to
satisfy. A requirement set that small is why nothing in the block is a guess.
`ProtectSystem=strict` makes the filesystem read-only, not inaccessible, so `/etc/resolv.conf`
still reads; the process writes nothing but stderr, an fd systemd already hands it. **No
`ReadWritePaths` entry is needed anywhere.**

Directive by directive, where it is not self-evident:

- `CapabilityBoundingSet=` and `AmbientCapabilities=` are empty because the process needs no
  capability at all: 8080 is above 1024, so binding it takes none.
- `SocketBindDeny=any` with `SocketBindAllow=tcp:8080` constrains `bind()` only. Outbound
  `connect()` to Esplora or an IPFS gateway is untouched by it; this is not an egress control.
  A host that binds the binary to another port (§1, Kubo on 8080) changes `SocketBindAllow` to
  match.
- `RestrictAddressFamilies=AF_INET AF_INET6` omits `AF_UNIX`, which is correct for the musl
  build of §3: musl's resolver reads `/etc/resolv.conf` directly, with no NSS and no nscd. Ship
  the gnu fallback binary instead and DNS may need `AF_UNIX` back — the unit carries that
  warning inline, beside the directive.
- `PrivateUsers` was considered and omitted: a thin gain over a process that already holds no
  capabilities, and the directive most likely to produce a surprise. `systemd-analyze security`
  will report its absence. That finding is expected, not a defect to repair.
- `StartLimitIntervalSec=0` removes the restart limit deliberately. The binary has two known
  abort paths — §6, the drain of a declared `Content-Length` the client never sent, and thread
  exhaustion past `TasksMax` (below, and §6) — and systemd's default of five starts in ten
  seconds would latch the unit `failed` permanently on either. A
  silently dead endpoint is the worst outcome for a host the W3C suite polls (§9); a unit that
  keeps restarting is not.
- `MemoryMax=256M` and `TasksMax=32` are sized against a few MB idle and four workers each
  bounded at 1 MiB of body. The shell library starts a thread per connection with no bound of
  its own; §6 lists what fills the tasks. Reaching the cap used to wedge the process: the
  library's connection pool panicked with its lock held and stopped accepting, while the
  process stayed up, the unit stayed `active (running)` and the proxy answered `502`. It now
  aborts the process instead — the binary aborts on any panic outside a request handler and
  exits nonzero if its workers stop — so `Restart=on-failure` restarts it after `RestartSec=2`,
  dropping the requests in flight. What keeps the count under the cap is the proxy's
  `max_conns_per_host` (§6).

> **`MemoryMax` is not a mitigation for the abort in §6.** That allocation is sized by the
> declared `Content-Length` and fails at `mmap` on address-space grounds whatever the cgroup
> limit says. What keeps the abort unreachable is Caddy's `@declared_oversize` matcher in §6.
> `MemoryMax` bounds aggregate growth across the four workers, nothing more.

**Install the full unit file above** and `systemctl daemon-reload`. Do not add the sandbox as a
`systemctl edit` drop-in: this file is the reproducible record of the host, and a drop-in leaves
half the unit in a place only the host knows about.

Verify it in two stages — the exposure score first, then the three functional checks — because
neither answers the other's question: a score says nothing about whether the service still
works, and a sandbox that breaks DNS looks healthy until a real request arrives.

- `systemd-analyze security did-btcr2-resolver-http`, run once before the change and once after,
  is the exposure evidence: compare the two exposure levels and the per-directive findings, and
  keep the pair. `PrivateUsers` appears among the "after" findings, by the decision above.
- `curl -sS http://127.0.0.1:8080/health` on the droplet → `{"status":"ok"}`: the process starts
  and binds under the sandbox.
- A full resolution through the public host, in §7's form
  (`curl -sS -i -H 'Accept: application/did-resolution' "https://$HOST/1.0/identifiers/$DID"` →
  `200`). This is the check that matters: it is the only one that exercises DNS, outbound TLS
  and the thread pool together, and the sandbox could have broken any of the three.
- `journalctl -u did-btcr2-resolver-http` for that request: the request line is present and
  carries the expected `"status"`, and no `Operation not permitted` or seccomp denial precedes
  it. `SystemCallErrorNumber=EPERM` means a filtered call fails rather than killing the process,
  so a `SystemCallFilter` miss surfaces as a 500 with an `EPERM` in the chain, not as a crash.

Verification line: `systemd-analyze security did-btcr2-resolver-http` reports no finding beyond
the expected `PrivateUsers` one, and the §7 resolution answers `200` with a journal line free of
permission denials.

## 6. Caddy

Use Caddy's own apt repository (the Ubuntu 24.04 package is 2.6.2, from 2022):
```sh
# droplet
apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
apt-get update && apt-get install -y caddy
caddy version     # v2.11.x (the shakedown got v2.11.4)
```
`/etc/caddy/Caddyfile`:
```caddyfile
{
	servers {
		timeouts {
			read_body 30s
		}
	}
}

<HOST> {
	@declared_oversize header_regexp Content-Length ^[0-9]{8,}$
	respond @declared_oversize 413
	request_body {
		max_size 1MiB
	}
	reverse_proxy 127.0.0.1:8080 {
		transport http {
			max_conns_per_host 16
		}
	}
}
```
The three bounds are the proxy's job, not the binary's. The binary reads at most 1 MiB of an
honest `POST` body and answers `413` past it, but the shell library it runs on drains a
`Content-Length` remainder the client never sent with one allocation sized by the declaration —
a request declaring terabytes and sending a few kilobytes makes the process allocate that much
and abort after the response is written, on any method — and it sets no read timeout on the
socket, so a client that dribbles a body holds a handler thread for as long as it likes.

Each line covers one of those, and none covers the others:

- `request_body max_size 1MiB` bounds the bytes Caddy actually reads: an honest body one byte
  past 1 MiB is `413` from Caddy. It does **not** look at the declared `Content-Length` — Caddy
  v2.11.4 wraps the body in Go's `http.MaxBytesReader` and nothing else
  (`modules/caddyhttp/requestbody/requestbody.go`), so a request that declares terabytes and
  sends 2 KiB passes straight through it to the binary, which then aborts. The first
  installation of this file carried only `max_size` and was proven that way: the lying-length
  `POST` got no response, and the journal showed `memory allocation of 99999999997952 bytes
  failed` followed by the unit's restart.
- `@declared_oversize` / `respond … 413` is the guard on the declared length: a `Content-Length`
  of eight or more digits (10 000 000 and up) is answered `413` by the matcher before the
  request reaches `reverse_proxy`, so the binary never sees it. §10's last row shows this `413`.
  The gap between the two lines — a lying length from 1 MiB + 1 up to 9 999 999 — still reaches
  the binary; its drop-drain then allocates under 10 MB — a wasted allocation and a worker
  held until `read_body` closes the upstream side, not an abort. A request with no
  `Content-Length` (chunked) is not matched and is bounded by `max_size` alone.
- `read_body 30s` ends a slow body.

A deployment without Caddy in front, or with a proxy that forwards the declared length, is
exposed to all three.

`max_conns_per_host 16` is a fourth bound, on the binary's threads. The shell library handles
every connection on a thread of its own and starts a new one whenever none is free, without
limit; when the operating system refuses one (the unit's `TasksMax=32`, §5) the library panics
with its pool lock held and stops accepting. Caddy's `max_conns_per_host` counts dialing,
active and idle upstream connections, and it is Go's `Transport.MaxConnsPerHost`: past the cap
a request waits for a connection, it is not refused. With the default `--threads 4` the count
is main 1 + workers 4 + accept thread 1 + connection threads max(4, 16) + one transient DNS
thread per busy worker 4 = 26 of 32. In general it is `2 + 2 × threads + max(4, cap)`: more
workers need a higher `TasksMax` or a lower cap. The lasting fix is a server in the binary that
bounds its own connections and refuses the excess; until then the cap lives in the proxy, and a
host without it restarts under load instead of shedding it.

During a hostname move the site address may list both names,
`rust.resolver.btcr2.dev, 143-198-140-182.sslip.io {`, with nothing else changed. The
shakedown's live file listed both from 2026-12-03 until the W3C suite's `resolvers/dcd.json`
moved to the new host on 2026-12-09, and now lists only `rust.resolver.btcr2.dev`.

```sh
# droplet
caddy validate --config /etc/caddy/Caddyfile
systemctl reload caddy
journalctl -u caddy | grep 'certificate obtained successfully'    # wait for this before testing
```
Both 80 and 443 must be open: Caddy picks HTTP-01 or TLS-ALPN-01 at random. If Let's Encrypt
rate-limits `sslip.io` (it is not on the Public Suffix List, so every user shares one bucket),
switch the hostname to `nip.io`. With no `email` global option in the Caddyfile, Let's Encrypt
is the only issuer Caddy configures — there is no ZeroSSL fallback. `sslip.io` and `nip.io`
are volunteer DNS services — fine for a throwaway, wrong for the real host. The shakedown got
its Let's Encrypt certificate three seconds after the reload.

> **Expect scanners within a minute of issuance.** Certificate Transparency logs publish the
> new name, and the shakedown journal showed about forty probes (`/.env`, `/.git/config`,
> `/graphql`, `/actuator/env`, …) from unrelated hosts shortly after the certificate arrived.
> The binary answers all of them 404 and holds no state or secrets, so this is noise, but each
> probe is one journal line.

## 7. Verify from the laptop

Mint a fresh DID and discard its secret (a fresh key means beacon addresses nobody has ever
paid, so the DID is never anchored and resolves to its genesis document; keep only the first
line — the secret is the last):
```sh
# laptop
DID=$(cargo run -q -p did-btcr2-cli -- create --generate --network mutinynet 2>/dev/null | head -1)
```
The eight requests and what each proves:
```sh
# laptop
H='Accept: application/did-resolution'
ENC=$(printf %s "$DID" | sed 's/:/%3A/g'); DBL=$(printf %s "$DID" | sed 's/:/%253A/g')
curl -sS -i -H "$H" "https://$HOST/1.0/identifiers/$DID"            # 200
curl -sS -i -H "$H" "https://$HOST/1.0/identifiers/$ENC"            # 200, same didDocument
curl -sS -i -H "$H" "https://$HOST/1.0/identifiers/$DBL"            # 400 INVALID_DID (secondary probe)
curl -sS -i -H "$H" "https://$HOST/1.0/identifiers/not-a-did"       # 400 INVALID_DID
curl -sS -i -H "$H" "https://$HOST/1.0/identifiers/did:example:abc" # 501 METHOD_NOT_SUPPORTED
curl -sS -i -H 'Accept: text/plain' "https://$HOST/1.0/identifiers/$DID"  # 406 — Accept survived the proxy
curl -sS -i          "https://$HOST/health"                          # 200 {"status":"ok"}
curl -sS -i -X POST  "https://$HOST/health"                          # 405, Allow: GET, HEAD
```
With the cache, the second request is served from memory (`"cache":"hit"` in the journal);
against a network whose Esplora rate-limits, only the first of the two touches it. Then on the droplet,
`journalctl -u did-btcr2-resolver-http | grep identifiers` is the
pass-through evidence: the second request's `path` field must read `…did%3Abtcr2%3A…` (encoded, as
sent) with `"status":200`, and the third `…did%253Abtcr2%253A…` with `"status":400`. The journal line is primary; the 400 alone
does not tell a decode-and-re-encode proxy from a pass-through one.

Latency, for the record (`curl -w '%{time_total}'` on the valid request; cold = first request
after `systemctl restart did-btcr2-resolver-http`, warm = median of five spaced 3 s apart —
immediate repeats hit the Esplora rate limit): 0.42 s cold, 0.35 s warm against the conformance
suite's 15 s per-test timeout. One valid request is four sequential Esplora calls, each with a
30 s client timeout; the numbers above are almost entirely those round-trips.

## 8. Runner check

The workflow at <https://github.com/danpape/btcr2-shakedown/blob/main/.github/workflows/shakedown.yml>
runs the same rows from a GitHub-hosted runner (with a 3 s pause between the two valid
resolutions, for the Esplora rate limit in §1):
```sh
# laptop
gh workflow run shakedown --repo danpape/btcr2-shakedown -f host="$HOST" -f did="$DID"
gh run watch --repo danpape/btcr2-shakedown && gh run view --repo danpape/btcr2-shakedown --log
```

## 9. Validate a deployment with the W3C suite

The real `w3c/did-resolution-test-suite` (vendored at `w3c-resolution-suite/`, pin `41da570f`) runs
against a host from a `localConfig.cjs` at the suite root. The committed config points at the
shakedown host and names the `k1` mainnet fixture in `FIXTURES.md` twice, as `valid` and, with
`versionId` `"2"`, as `notFound` (§4 there); with it present only that implementation runs. The
suite is a submodule — the copy below is never committed inside it.
The suite needs Node.js 22 or later (`engines.node` in its `package.json`).

```sh
# laptop, from the did-btcr2-rust workspace root
npm --prefix w3c-resolution-suite ci
cp crates/did-btcr2-resolver-http/w3c/localConfig.cjs w3c-resolution-suite/localConfig.cjs
npm --prefix w3c-resolution-suite test -- --reporter spec
```
`-- --reporter spec` is not optional: the suite's `.mocharc.yaml` selects `mocha-w3c-interop-reporter`,
which writes an HTML report and never prints a `N passing` summary; the flag overrides it. The exit
code is the gate (non-zero on any failing row); the spec transcript is the evidence to keep. If you
`tee` the transcript to a file, read mocha's exit code from `${PIPESTATUS[0]}` (bash) or
`${pipestatus[1]}` (zsh), not `$?`.
Expected: `26 passing`, `2 pending`, no `failing` — 15 passing and 1 pending from
`tests/4-did-resolution.js`, 11 passing and 1 pending from `tests/10-bindings.js`. The two pending
rows are the `resolutionOptions` `it.skip` in `tests/4-did-resolution.js` and the
`application/did+json` probe in `tests/10-bindings.js`, which skips itself on this binding's 406. The
`deactivated` rows (two in `tests/4-did-resolution.js`, the 410 row in `tests/10-bindings.js`) are not
generated because the config leaves that entry out (a deactivation needs an on-chain update). Any red
is a defect to fix before the host is registered anywhere.
The suite GETs each URL and `Accept` pair once per run (`cachedFetch`, `tests/helpers.js`), so the
journal shows one `"cache":"miss"` for the valid DID (another if the run straddles the 60 s TTL), a
`"cache":"hit"` for its percent-encoded form (the binding's cache key is the parsed DID), and one
`miss` for the `notFound` request (the same DID with `versionId=2`, its own cache key; an error is
never cached); the `versionTime=not-a-datetime` and `application/did+json` requests
are answered before the resolver.

The same run from a GitHub-hosted runner:
<https://github.com/danpape/btcr2-shakedown/blob/main/.github/workflows/mocha.yml> checks the suite
out at the pin, drops in the same config, and runs `npm test -- --reporter spec`; the job's conclusion
is the gate. Mocha prints no colour on the runner, but `gh run view --log` prefixes every line with
`<job>\t<step>\t<timestamp> ` — strip that before comparing titles with a laptop transcript:
```sh
# laptop
gh workflow run mocha --repo danpape/btcr2-shakedown
gh run watch --repo danpape/btcr2-shakedown && gh run view --repo danpape/btcr2-shakedown --log
```

The demo page (§1) is not a row of the W3C suite: the config names only the resolver endpoint.
Check it on a deployment by hand:
```sh
# laptop
curl -sI "https://$HOST/demo"   # 200, content-type: text/html; charset=utf-8, a content-security-policy header
```
Then open `https://$HOST/demo` in a browser and press Resolve on `01-k1-base`. Expected: `HTTP 200`,
`versionId` `"1"` in `didDocumentMetadata`, and "Matches the expected result". That vector needs only
the built-in mutinynet Esplora default. The page lists ten mutinynet vectors; the CAS ones (`05`,
`06`, `09a`, `11a`) need `--ipfs-gateway mutinynet=https://ipfs.jintek.co` on the host and otherwise
fail `MISSING_GENESIS_DOCUMENT` / `MISSING_UPDATE_DATA`, and `n18` and `n31` match when they fail with their
expected codes (§1). `clean-rotating-beacons` needs only the Esplora default (its updates travel in
the sidecar; no gateway) and matches on its `410`.

## 10. POST with sidecar: show an updated and a deactivated DID

The GET binding resolves with no sidecar, so a DID whose Singleton beacon has announced an
update answers `400 MISSING_UPDATE_DATA` (did-btcr2#393: it refines `INVALID_OPTIONS`): the on-chain
signal is a 32-byte commitment and the update itself is off-chain. `POST` carries that update in the body (§1). Two mutinynet DIDs show
this. The updated one is the test-suite vector `02-k1-sidecar-update`, also on the demo page: one
update, whose version 2 adds a `#didcomm` service, with its sidecar in the vector's
`resolve/input.json` (the `test-suite` submodule must be checked out). The deactivated one was minted
by `chain-capture mint --scenario clean` (record in `FIXTURES.md` §7.2): three updates ending in
deactivation, with its sidecar inside `fixtures/chain/minted/clean-rotating-beacons.json`. The `jq`
lines extract both.

```sh
# laptop, from the did-btcr2-rust workspace root, with the test-suite submodule checked out
H='Accept: application/did-resolution'; J='Content-Type: application/json'
UPDATED_DID=did:btcr2:k1q5pqhkks8486gcw8fv4aj2wmmxzw252ys6csmzmtxr86tr8uljl60ps5yth0w; DEACTIVATED_DID=<FIXTURES.md §7.2>
jq -c '{sidecar: .resolutionOptions.sidecar}' test-suite/mutinynet/k1/q5pqhkks/resolve/input.json > /tmp/updated.body
jq -c '{sidecar: .resolutionOptions.sidecar, versionId: "1"}' test-suite/mutinynet/k1/q5pqhkks/resolve/input.json > /tmp/updated-v1.body
jq -c '{sidecar: .sidecar}' fixtures/chain/minted/clean-rotating-beacons.json > /tmp/deactivated.body
head -c 2048 /dev/zero > /tmp/2k.bin
curl -sS -i -H "$H" "https://$HOST/1.0/identifiers/$UPDATED_DID"                                                        # 400 MISSING_UPDATE_DATA — GET cannot show it
sleep 3
curl -sS -i -H "$H" -H "$J" --data-binary @/tmp/updated.body "https://$HOST/1.0/identifiers/$UPDATED_DID"               # 200, versionId "2", the #didcomm service added
sleep 3
curl -sS -i -H "$H" -H "$J" --data-binary @/tmp/updated-v1.body "https://$HOST/1.0/identifiers/$UPDATED_DID"            # 200, versionId "1" — the genesis document
sleep 3
curl -sS -i -H "$H" -H "$J" --data-binary @/tmp/deactivated.body "https://$HOST/1.0/identifiers/$DEACTIVATED_DID"       # 410, deactivated true, versionId "4"
curl -sS -i -H "$H" -H "$J" --data-binary @/tmp/updated.body "https://$HOST/1.0/identifiers/$UPDATED_DID?versionId=1"   # 400 INVALID_OPTIONS — options go in the body
curl -sS -i -H "$H" -H 'Content-Type: text/plain' --data 'x' "https://$HOST/1.0/identifiers/$UPDATED_DID"               # 415, no body
curl -sS -o /dev/null -w '%{http_code}\n' --max-time 20 --http1.1 -X POST -H "$J" -H 'Content-Length: 100000000000000' --data-binary @/tmp/2k.bin "https://$HOST/1.0/identifiers/$UPDATED_DID"   # 413 from Caddy's declared-length guard (§6); the binary never sees the request
```

`-H "$J"` is on every JSON row because curl's default `Content-Type` for `--data` is
`application/x-www-form-urlencoded`, which the binary answers `415`; `--data-binary` sends `jq`'s
output byte for byte. The last row goes to the host only — never send a declared-but-unsent
`Content-Length` to a bare binary (§6: the shell library aborts on it).

The `sleep 3` between the resolving rows: every `POST` is uncached, and a mutinynet resolution
that applies updates costs more Esplora calls than the four of §7's genesis-only request; the
hosted endpoint rate-limits (§1).

Journal evidence (`journalctl -u did-btcr2-resolver-http | grep identifiers` on the droplet):
each `POST` line carries `"cache":"bypass"`, a non-zero `"body_bytes"` and
`"sidecar_updates":1` (the updated DID) or `3` (the deactivated one); the `GET` line carries
`"cache":"miss"` and `"status":400`; the `415` and query-string `400` lines carry `"cache":"n/a"` and
`"sidecar_updates":null`; the last row leaves no journal line at all — Caddy answered it. One
line in the ten-field order, the DID and the two measured values elided:
```
{"method":"POST","path":"/1.0/identifiers/did:btcr2:k1…","did":"did:btcr2:k1…","accept":"application/did-resolution","status":200,"latency_ms":…,"cache":"bypass","network":"mutinynet","body_bytes":…,"sidecar_updates":1}
```

**Why a query string is refused (the `400` row):** the specification's own second `POST`
example carries a query string (`…/did:example:1234?service=files&relativeRef=/resume.pdf`),
but that request is a DID URL *dereference* — `service` and `relativeRef` are the DID URL's
parameters, not resolution options — and this host does not dereference (a `GET` with that
query is already `400 INVALID_OPTIONS`, unknown option). A `POST` answers exactly as the `GET`
does; the resolution options of a `POST` live in the body only.

**What a sidecar that does not verify answers:** a `genesisDocument` whose hash does not match
an `x1` DID, that repeats a member name, or that is past the document size or depth bound →
`400 INVALID_OPTIONS`; an update that is missing for a signal →
`400 MISSING_UPDATE_DATA`, because did-btcr2#393 declares that it refines `INVALID_OPTIONS`; an update
present but failing proof or hash verification → `500 INVALID_DID_UPDATE`, which refines
`INVALID_DID_DOCUMENT` (also 500); an SMT Proof missing for an SMT Beacon signal →
`400 MISSING_UPDATE_DATA`; an SMT Proof that is malformed or does not verify for the DID, or two for one root that
announce different updates → `400 INVALID_SIGNAL_DATA`, which also refines `INVALID_OPTIONS`; a CAS
Announcement fetched from the gateway that is not JSON, not a JSON object, not an announcement, or
whose JSON Document Hash is not the signal's → `500 INVALID_DID_UPDATE` (did-btcr2#429). The
three did:btcr2 type URIs are kept verbatim under `https://btcr2.dev/`.
DID Resolution's HTTP(S) binding table does not list these types, and since `w3c/did-resolution`
#358 (merged as `a5f3d89f`, 2026-10-01) the status of an unlisted type is the implementation's to
choose; this binding sends the status of the DID Resolution error each type refines
(did-btcr2#381). The one exception is `…RESOURCE_LIMIT_EXCEEDED`, a limit of this service rather
than a fault of the DID (§1): it answers `503` without `Retry-After`, because retrying the same
resolver fails the same way.

**After a mutinynet reset:** mutinynet is periodically reset. The update's signal is then gone
from the chain, the resolver never consults the sidecar's updates, and the `POST` answers `200`
with `versionId "1"` — the genesis document — for the updated DID, and `200` (not `410`) for the
deactivated one. That is not an error and there is nothing to fix on the host. Re-mint the
deactivated DID and update its record (`FIXTURES.md` §7.2 has the command). The updated DID is a
test-suite vector, regenerated with the test suite: take the new vector's DID and path once the
`test-suite` submodule has it.

## Redeploy

```sh
# laptop
cargo build --release -p did-btcr2-resolver-http --target x86_64-unknown-linux-musl
sha256sum target/x86_64-unknown-linux-musl/release/did-btcr2-resolver-http     # record it; compare on the droplet after install
scp target/x86_64-unknown-linux-musl/release/did-btcr2-resolver-http root@$IP:/usr/local/bin/did-btcr2-resolver-http.new
ssh root@$IP 'install -m 0755 /usr/local/bin/did-btcr2-resolver-http.new /usr/local/bin/did-btcr2-resolver-http && rm /usr/local/bin/did-btcr2-resolver-http.new && systemctl restart did-btcr2-resolver-http'
curl -sS "https://$HOST/health"
```
(Copy to `.new` then `install`: writing over a running executable fails with `Text file busy`.)

When the Caddyfile changed (edit `/etc/caddy/Caddyfile` to match §6):
```sh
# droplet
caddy validate --config /etc/caddy/Caddyfile
systemctl reload caddy
```

## Cleanup

The droplet is left running as the development endpoint; `doctl compute droplet delete
btcr2-shakedown` (or the console) removes it. With a reserved IP, destroying the droplet does
not free the address `$HOST` points at: the reserved IP stays on the account and is billed while
unassigned. Either assign it to the replacement droplet
(`doctl compute reserved-ip-action assign "$IP" <droplet-id>`; the name follows, no DNS or file
edit) or delete it (`doctl compute reserved-ip delete "$IP"`, irreversible) and have the A record
removed.

**Two tracked files name the host** — `w3c/localConfig.cjs` (`id` and `endpoint`) and
`FIXTURES.md` (the two `curl` lines), both `rust.resolver.btcr2.dev`. This is deliberate: the
config is what the §9 run copies into the suite, and `tests/fixtures.rs` compiles it in to guard
the fixture identifiers, so the address is in that test binary too. They need an edit only if
that name goes away: point them at the replacement host, or remove the URLs if there is none
(`tests/fixtures.rs` only asserts the endpoint's shape, so it needs no edit for a host move).
The scratch repo `danpape/btcr2-shakedown` holds its own copy of `localConfig.cjs` for the
`mocha.yml` job and needs the same update. `DEPLOY.md` §10 and `FIXTURES.md` §7 use `$HOST`;
only the two files already listed name it.
