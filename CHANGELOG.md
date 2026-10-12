# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versioning

This crate is pre-1.0 and tracks the in-progress did:btcr2 method spec.
During pre-1.0 the version is held; changes accumulate under **Unreleased**.
Semver discipline begins at the 1.0 cut, once the did:btcr2 spec stabilizes.

## [Unreleased]

### Added

- `did-btcr2`: `Update::json_document_hash`, the JSON Document Hash of a
  signed update (the 32 bytes a Singleton Beacon Signal carries).
  `Update::build_unsigned` writes it, and chain-capture now uses it instead of
  computing its own.
- `ResolutionOptions::min_conf` (`resolutionOptions.minConf`, default 6): a
  beacon signal is processed only once its transaction has that many
  confirmations against `chain_tip_height`; the CLI takes `--min-conf <n>`.
- `Btcr2Error::InvalidOptions` (`https://www.w3.org/ns/did#INVALID_OPTIONS`):
  `versionId` and `versionTime` together, or an `esplora_url` that is absent
  or cannot form request URIs.
- `resolver::Error::MissingChainTip`: a confirmed signal met with no
  `chain_tip_height` supplied. A driver precondition, like
  `MissingBlockMediantime`; neither carries a spec problem-details body.
- The `did-btcr2-client` facade pages through Esplora's address history
  (`/txs/chain/{last_seen_txid}`) so the resolver sees a beacon's complete
  confirmed history, and fetches the chain tip only when the caller did not
  pin one.
- `chain-capture` settles the chain five blocks past the last announcement
  before capturing a minted fixture, and records the `/block/{hash}` header
  of every announcement's block.
- `Client::for_did(&did, network_override, esplora_url, transport)`: derives
  the Esplora endpoint from the DID's network; `Error::NetworkMismatch` when
  `--network` names another chain. `network_from_name` / `network_name` expose
  the name table.
- testnet4 has a default Esplora endpoint
  (`https://mempool.space/testnet4/api`) and `--network testnet4` is accepted.
- `chain-capture` paces its requests to a hosted indexer at least 500 ms
  apart across a session and retries HTTP 429 (up to 5 attempts, waiting the
  longer of 1/2/4/8 s and the response's `Retry-After` seconds, at most 60 s);
  regtest is unpaced.
- `chain-capture capture --suite-root <dir> --vector <id> [--out <dir>]`
  captures a set that carries `signals.json` from any test-suite checkout
  into any output root, with the chain tip pinned to the set's `recordedTip`
  and the write gated on an exact match between the announcements on chain
  and the recorded signals. A negative set is captured when its resolve fails
  with a specification error code.
- `beacon::spends_from(tx, address)` and `beacon::classify_spend(tx, address)`
  with `beacon::BeaconSpend` (`Spends`, `DoesNotSpend`, `Undecidable`): whether
  an Esplora transaction spends from a Beacon Address, judged by prevout script
  (resolve.md:136). A coinbase input (the null outpoint) has no prevout by
  nature; any other input without one makes an otherwise unmatched
  transaction `Undecidable`. `spends_from` is true only for `Spends`.
- `AnnounceError::NoBeaconInput`: `Update::build_unsigned` was given no
  prevout locked to the beacon address (update.md:162).
- `resolver::Error::UnrequestedBeaconHistory`: a history keyed by an address
  the resolver did not request in that round.
- `resolver::Error::MissingPrevout`: a transaction whose last output is
  `OP_RETURN <32 bytes>`, and that passed the status, height and `minConf`
  filters, matched no supplied prevout to the beacon while an input other
  than a coinbase input came without its prevout. Both are
  driver preconditions and carry no problem-details body.
- `did-btcr2`: the `limits` module: `MAX_DOCUMENT_BYTES` (262 144),
  `MAX_DOCUMENT_DEPTH` (64), `MAX_PATCH_OPERATIONS` (1 000), `jcs_len`,
  `depth`, `check_document` and `LimitBreach`. Size is the UTF-8 length of the
  JCS serialization the document hash is computed over; depth counts
  containers with the root at 1.
- `Btcr2Error::ResourceLimitExceeded`
  (`https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED`): a resolution past
  a limit of this resolver, or a create or update this implementation refuses
  because its resolver would not resolve the result; never a fault of the DID.
- `resolver::MAX_BEACONS` (32), `beacon::signal_bytes`, and problem details for
  update parse errors (`UpdateError::TooManyPatchOperations` is
  `INVALID_DID_UPDATE`). `ryu-js` becomes a direct dependency; it was already
  in the dependency graph through `serde_jcs`.
- `did-btcr2-client`: `DEFAULT_REQUEST_BUDGET` (1 000),
  `Client::with_request_budget` and `Client::request_budget`.
- `did-btcr2`: `resolver::esplora_base_url` and `resolver::EsploraUrlError`,
  the Esplora base URL rule the resolver applies to `esplora_url`, public so
  every consumer of such a URL applies the same one.
- `did-btcr2-client`: `Error::InvalidEsploraUrl`, which carries no
  specification code (an operator configuration fault).
- `did-btcr2-resolver-http`: `--request-budget <n>` (default 1 000; 0 is
  refused).
- `CONFORMANCE.md` gains an "Implementation limits" section rendered from the
  constants.
- `did-btcr2`: `UpdateError`, a public re-export of the update parser's error
  type, so callers can match it and read its problem details. It is
  non-exhaustive, so a match needs a wildcard arm.
- `did-btcr2`: `json::check_member_names`, which refuses JSON text that
  repeats a member name inside an object and names where (an RFC 6901
  pointer), and its error `json::MemberNameError` (non-exhaustive).
- `did-btcr2`: `Update::check_patch_operations`, which refuses a JSON Patch
  whose operations are not all JSON objects.
- `did-btcr2`: `json::first_repeats` and its result `json::FirstRepeats`
  (non-exhaustive): the first repeated member name inside one subtree of a
  JSON text and the first outside it, so a caller that judges a repeat by
  where it sits gets the same answer whatever the order of the members.
- `did-btcr2`: `SidecarData::from_json_str`, which reads sidecar text and
  refuses a repeated member name (`INVALID_DID_DOCUMENT` inside
  `genesisDocument`, `INVALID_OPTIONS` elsewhere) and text that is not sidecar
  data (`INVALID_OPTIONS`). Any other fault of the sidecar wins over a repeat
  inside `genesisDocument`, whatever the member order. The `Deserialize` impl
  and `from_json_value` take a parsed value, which keeps only the last of
  repeated names.
- `did-btcr2`: `SidecarData::highest_announced_update`, the highest
  `targetVersionId` in a sidecar and the hash of the update that carries it.
- The conformance matrix test refuses a row that declares a rejection unless
  its cited tests name the error the row declares, and a row whose every cited
  test skips when the `test-suite` submodule is absent.

### Changed

- `CONFORMANCE.md`: a Partial status for a MUST the crate implements only in
  part, naming the missing clause; a Rejection column stating whether each
  Covered or Partial MUST prescribes a refusal and which cited tests assert
  its error; a statement that the matrix covers the `did-btcr2` crate; every
  Covered row re-cited to tests that fail when its requirement is broken; and
  the rows that describe a controller obligation or a Root Capability
  structure the crate never builds marked NotApplicable. The sidecar row
  `data-structures.md:sidecar-maps-dids-to-update-hashes` moves from Covered
  to DeferredAggregation.
- `did-btcr2`: hashes are computed over the RFC 8785 canonical form
  (`serde_jcs` 0.2, up from 0.1): object members sort by UTF-16 code units,
  not by escaped UTF-8 bytes, and every number, integers included, is written
  in its ECMAScript form. The document size limit measures the same bytes.
- `did-btcr2`: a signed update or DID document holding an integer that no
  IEEE 754 double holds exactly (such as 2^53 + 1), at any depth, is refused
  as not I-JSON (RFC 8785 §3.1, §5): `UpdateError::NotIJson`
  (`INVALID_DID_UPDATE`) from the update parser, which makes sidecar data
  carrying such an update fail to parse; `INVALID_DID_DOCUMENT` for a
  document, a sidecar genesis document included; and `INVALID_DID_UPDATE`
  from `Document::construct_signed_update`, before signing. The canonical form
  writes such an integer as the nearest double, so without the refusal two
  texts that differ only in it share a hash and a proof yet resolve to
  different documents. Decimal and exponent literals are still accepted and
  hashed as the double they round to.
- `did-btcr2`: text that repeats a member name inside an object is refused as
  not I-JSON (RFC 8785 §3.1, §5), since a parsed value keeps only the last
  occurrence: `UpdateError::DuplicateMember` (`INVALID_DID_UPDATE`) from the
  update parser; `INVALID_DID_DOCUMENT` from the document parsers and after
  placeholder substitution.
- `did-btcr2-resolver-http`: a POST body that repeats a member name anywhere
  is refused: under `sidecar.genesisDocument` as `INVALID_DID_DOCUMENT` (500),
  elsewhere as `INVALID_OPTIONS` (400). A repeat inside `sidecar` used to take
  the last occurrence. Any other fault of the request (a repeat elsewhere, a
  bad or unknown option, an unknown sidecar member, a sidecar that does not
  parse) wins over a repeat under the genesis document, whatever the member
  order. A long pointer in the detail keeps its end, the repeated name.
  `OptionsError` gains the variant `InvalidGenesisDocument` for the first
  case.
- `did-btcr2-cli`: `--sidecar` files are read through
  `SidecarData::from_json_str`: a repeated member name, and a file that is not
  UTF-8, not JSON or not sidecar data, print `Code: INVALID_OPTIONS`
  (`INVALID_DID_DOCUMENT` for a repeat inside `genesisDocument`), where a
  malformed file printed no code and `update --sidecar` kept the last of a
  repeated top-level member. An `--intermediate-document` that repeats a
  member name is `INVALID_DID_DOCUMENT`; a `--patch` that does is an input
  error with no code. Each is refused before anything is signed or broadcast.
- `chain-capture`: a fixture that repeats a member name is a malformed
  fixture.
- `did-btcr2-cli`: `update` and `deactivate` (dry runs included) refuse when
  the `--sidecar` input holds an update announced for a later version than a
  fresh resolution returns: its announcement is not processed yet, and a
  second update would reuse its `targetVersionId` (did-btcr2 update.md,
  #377). The error names that update's `targetVersionId` and hash and says to
  wait until its beacon signal has `--min-conf` confirmations. Without
  `--sidecar` the confirm summary states the resolved `versionId`.
- `chain-capture`: the announcement-block capture recognizes a signal with the
  resolver's own parse (`beacon::signal_bytes`), so the non-minimal
  `OP_PUSHDATA1` form of the 32-byte push is captured as the resolver accepts
  it.
- **Breaking:** `resolver::Error` and `AnnounceError` are `#[non_exhaustive]`;
  a match outside the crate needs a wildcard arm. Both already change shape in
  this release.
- A beacon signal is read only from a transaction that spends from the Beacon
  Address (resolve.md:136). A payment to a beacon address, whatever its last
  output holds, no longer raises `MISSING_UPDATE_DATA`, demands a chain tip or
  moves `confirmations`.
- A driver must pass each history transaction with `prevout` on every input.
  A signal-shaped transaction that no supplied prevout ties to the beacon and
  that has an input other than a coinbase input without one is refused as
  `resolver::Error::MissingPrevout` rather than skipped, so a driver that
  strips prevouts gets an error instead of an older document. Other history
  entries, and signal-shaped ones that are unconfirmed, below the current
  block height or short of `minConf`, are skipped as before and not judged.
- `Update::build_unsigned` refuses a set of prevouts none of which is locked
  to the beacon address (`AnnounceError::NoBeaconInput`); an announcement
  funded entirely from elsewhere would not be a beacon signal.
- A history keyed by an address the resolver did not request in that round is
  `resolver::Error::UnrequestedBeaconHistory`. A driver that re-sends every
  beacon's history each round now fails; answer only the round's requests. The
  round's histories are read in document order, not map order.
- Announcements of the same `targetVersionId` in the same block are processed
  in txid order (the hex display byte order Esplora shows), then by beacon
  address. resolve.md:188 sorts by `targetVersionId` and block height only, so
  the result no longer depends on the order the histories arrive in.
- A block above the caller's chain tip counts zero confirmations (was one), in
  the `minConf` check and in `didDocumentMetadata.confirmations`.
- `esplora_url` must use the http or https scheme (matched
  case-insensitively) and must not carry a fragment or user information, as
  well as no query string; anything else is `INVALID_OPTIONS` at construction.
- `chain-capture` counts an announcement only at an address it spends from,
  with the resolver's classifier, and refuses a capture holding a
  signal-shaped transaction whose spend a missing prevout leaves undecided.
- Resolution scans the beacons before it stops at a requested `versionId` or
  at deactivation (Find Beacon Signals precedes Process Next Update).
  `versionId=1` now requests the genesis beacons' histories instead of
  returning the genesis document at once, so an unknown-hash signal on a
  genesis beacon raises `MISSING_UPDATE_DATA` at every `versionId`, and a
  genesis document with a CAS or SMT beacon returns `Unsupported` for
  `versionId=1` as it already did for later versions. Beacons added by the
  deactivating or requested update are scanned before the document is
  returned.
- On-wire DID prefix flipped from `did:btc1:` to `did:btcr2:` (no back-compat;
  the parser rejects the old `did:btc1:` prefix).
- `ResolutionOptions::esplora_url` is required for resolution; the built-in
  blockstream testnet fallback is gone.
- `versionTime` is compared against the announcing block's `mediantime` (equal
  applies, no tolerance); the resolver requests the block for every applicable
  update under a `versionTime` bound. With neither `versionId` nor
  `versionTime` there is no time cutoff at all.
- A `versionId` the history never reaches — the updates are exhausted, or the
  document is deactivated — is `NOT_FOUND` instead of the latest document.
- An unconfirmed announcement is skipped whether or not the sidecar holds its
  update; it is never an error.
- `didDocumentMetadata.confirmations` is `0` (not omitted) when the tip is
  known and no update was applied.
- Method-specific problem-details `type` URIs use
  `https://btcr2.dev/context/v1#…`, the same host as the document context.
- The external (`x1`) genesis document is hashed as shipped, then the
  `did:btcr2:_` placeholder is replaced by a literal text replacement
  (every occurrence, including inside longer strings).
- A document's `controller` may be a string or a set of strings, each a DID of
  any method.
- `resolver::Error` no longer converts into `Btcr2Error`; it implements
  `ProblemDetails` directly, and driver preconditions yield no body.
- The two minted chain fixtures are re-minted with settled tips (six
  confirmations on the last announcement) and carry their announcements'
  blocks; their replay tests run under the default `minConf` and their
  `versionTime` probes run. The clean scenario's third update is announced
  from the beacon its second update added, so its replay exercises the
  mid-walk beacon re-scan on real transactions.
- `Btcr2Error::NotFound`'s fixed title (problem-details `title`, leading clause
  of `Display`) is now "The DID document was not found"; the genesis-retrieval
  or `versionId` reason stays in `detail`.
- The CLI's `resolve`, `update`, and `deactivate` no longer default to testnet:
  the endpoint follows the DID; a contradicting `--network` is an error before
  any request. `create` still defaults to testnet.
- `Network::TestnetV4` converts to the bitcoin crate's `Testnet` address
  network (the two share address prefixes), so testnet4 DIDs build their
  beacons and parse testnet4 beacon addresses; it was an `InvalidNetwork(4)`
  error.
- The default Esplora endpoint for signet is now
  `https://mempool.space/signet/api` (was blockstream.info) for the CLI, the
  HTTP resolver and chain-capture alike.
- A top-level verification method that carries `publicKeyMultibase` must
  declare type `Multikey`; any other type is rejected as
  `InvalidDidDocument`, and an update that produces one is
  `INVALID_DID_UPDATE`. This is the crate's reading of the resolve
  algorithm's DID Core conformance check; the method spec does not name the
  rule, and the question is open with the spec authors.
- The conformance suite runs against the regenerated test suite: 236 sets on
  regtest, mutinynet, signet and testnet4, including negative sets and
  `resolve/NN` resolution-option cases, replayed off fresh chain captures
  (140 vendor captures, each pinned to its set's `recordedTip`). The suite's
  `LATE_PUBLISHING_ERROR` is recorded as a divergence from the
  specification's `LATE_PUBLISHING` (dcdpr/did-btcr2-js#204), and the
  resolver is asserted to emit the specification's code.
- `chain-capture` loads expected-error sets, recomputes its drivable and
  unsupported-beacon lists from the set files in a test that fails on any
  drift, and reads `versionId` only as a string.
- `chain-capture` and the conformance suite require a resolve to report
  exactly the derived `confirmations`: `0` at genesis, where no update was
  applied, and past genesis the count the set's `signals.json` gives
  (`recordedTip` minus the block announcing the resolved version, plus one);
  the set's stated count stays a lower bound and may not exceed that.
- `chain-capture` refuses a set whose stated `versionId` or `confirmations`
  its own `signals.json` cannot support when it loads the set, before any
  request, and proves the captured chain against `signals.json` before it
  judges the resolve outcome, so a record the chain contradicts is reported
  as a signal mismatch rather than a confirmations mismatch.
- `rust-version` is declared: 1.88 is the minimum supported Rust version,
  checked in CI.
- `bech32-rust` is a vendored path dependency (`vendor/bech32-rust`); building
  needs no access to a private git host.
- Update patches apply one operation at a time, and the document is checked
  against `MAX_DOCUMENT_BYTES` and `MAX_DOCUMENT_DEPTH` after each operation,
  both when resolving and when constructing an update; a breach is
  `INVALID_DID_UPDATE`, raised before `targetHash` is compared. Before
  rejection a document can exceed the size limit by one operation's effect: a
  `copy` at most doubles it, an `add` or `replace` adds the value the update
  carries. Patch error messages name the index of the failing operation.
- A genesis document past either bound is `INVALID_DID_DOCUMENT`; an x1
  genesis is checked before placeholder substitution and again after it. x1
  creation (`InitialDocument::from_external_intermediate`,
  `Client::create_external`) refuses such a genesis with the same error
  instead of minting a DID that cannot resolve.
- A DID document declaring more than 32 beacons fails resolution with
  `RESOURCE_LIMIT_EXCEEDED` (HTTP 503 from the binding) instead of being
  scanned. The cap is checked before every Find Beacon Signals round, so this
  holds also when the update that added the beacons is the requested
  `versionId` or deactivates the DID.
- Update construction (`Document::construct_signed_update`,
  `Client::update`/`deactivate`, CLI `update`/`deactivate`) refuses an update
  whose patched document declares more than `resolver::MAX_BEACONS` (32)
  beacons, and x1 creation (`InitialDocument::from_external_intermediate`,
  `Client::create_external`, CLI `create --intermediate-document`) refuses
  such a genesis, both with `Btcr2Error::ResourceLimitExceeded` before signing
  or minting. A DID another implementation creates past the limit still
  resolves to `RESOURCE_LIMIT_EXCEEDED`.
- `did-btcr2-client` and its front-ends refuse an Esplora base URL that is not
  an absolute http or https URI, or that carries a query string, a fragment or
  user information: at construction (`resolve_base_url`,
  `Client::with_network`, `Client::for_did`, so the CLI's and chain-capture's
  `--esplora-url`; `did-btcr2-resolver-http` at startup), and before any
  request for a client built with `Client::new` (`resolve`, `build_update_tx`,
  `broadcast`). The override used to be taken verbatim, so such a URL reached
  the transport (the chain-tip fetch, the UTXO fetch, the broadcast) before the
  resolver's own check could refuse it.
- `did-btcr2-client` keeps only signal-shaped transactions that spend from the
  beacon (or whose spend it cannot judge) from each address-history page;
  payments to the address and ordinary spends from it are dropped as the page
  arrives. The resolver ignored them already, so no result changes.
- `Client::resolve` makes at most 1 000 upstream requests in total by default
  (the chain tip, every history page and every block count); it used to allow
  up to 1 000 pages per beacon address. A resolve of a heavily used address
  can now fail with `RESOURCE_LIMIT_EXCEEDED` where it used to succeed slowly.
- `did-btcr2-resolver-http` answers `RESOURCE_LIMIT_EXCEEDED` with 503 (no
  `Retry-After`) and logs the diagnostic chain for a 503 as it does for a 500.
- Toolchain pinned to Rust 1.99.0 (`rust-toolchain.toml`); the minimum
  supported version stays 1.88. The three binaries build their version string
  with `concat!` instead of `onlyargs::impl_version!()`, whose trailing
  semicolon Rust 1.99 reports; `--version` output is unchanged.
- `did-btcr2-resolver-http`: `MISSING_UPDATE_DATA` answers 404 and
  `INVALID_SIGNAL_DATA` 400, the statuses of the DID Resolution errors they
  refine (did-btcr2#381); both were 500. A 404 carries no operator diagnostic.
- `did-btcr2-resolver-http`: `Request::method` is a `Method` (`Get`, `Head`,
  `Post`, `Other`), parsed once from the listener's method; routing matches
  on it. `Other` holds an `OtherMethod`, which only `Method::from` builds, so
  a hand-built request cannot carry `GET`, `HEAD` or `POST` as `Other` and be
  routed as another method than the one it logs.
- `did-btcr2`: a sidecar `genesisDocument` is checked against the DID's
  genesis hash before its structure (resolve.md:82 then :95), so any document
  the DID did not commit to is `INVALID_DID`. A committed genesis document
  that is not a conformant DID document, or whose beacon `serviceEndpoint` is
  not a Beacon Address (:130), is `INVALID_DID_DOCUMENT` with the reason in
  the detail; it was an uncoded parse error (HTTP 500 `INTERNAL_ERROR`).
- `did-btcr2`: `didResolutionMetadata.contentType` is always
  `application/did`. It used to echo `ResolutionOptions::accept` verbatim, so
  `image/png` or a raw `Accept` header came back as the document's media type.
  `accept` is no longer read.
- `did-btcr2-resolver-http`: the bare document is served as `application/did`
  only. `Accept: application/did+json` and `application/did+ld+json` (DID Core
  1.0 types, withdrawn in 1.1) answer 406 like any unsupported type.
  `accept::BARE` holds one type.
- `did-btcr2-resolver-http`: the handler no longer overwrites a result's
  `contentType` or passes the negotiated media type to the resolver as
  `accept`; the core reports `application/did` itself and does not read
  `accept`, so no response changes. `Mode::opts_accept` is removed.
- `did-btcr2`: `serde_json`'s `float_roundtrip` feature is declared directly
  (it came only through `serde_jcs`); hashes depend on correctly rounded float
  parsing.
- CI fails when a tracked source, test or fixture file is left out of the
  packaged crate, and when either file list it compares is empty; the check
  has its own test in the scripts job.
- `did-btcr2`: the `detail` of an `INVALID_DID_DOCUMENT` for a genesis
  document that fails the DID Core structure checks, and of an
  `INVALID_DID_UPDATE` for an update whose patched document is non-conformant,
  no longer repeats the inner error's title: the inner error is rendered as
  its own detail (for example
  `patched document is non-conformant: <detail>`, where it was
  `patched document is non-conformant: <Title>: <detail>`). The `type` and
  `title` of every error code are unchanged.

### Deprecated

### Removed

- `identifier::Error::InvalidIdType` and `identifier::Error::Key`. No code
  path constructed either: no identifier operation fails with an unknown
  identifier type, and none converts a `key::Error`. A `match` that names
  either no longer compiles.
- `resolver::Error::UnconfirmedBeaconTx`.
- The `smt-sim` benchmark crate (its history stays at the `archive/smt-sim`
  tag).
- The conformance harness's stale-update-context and unanchored
  (`pending.json`) skip reasons, its `scenario.json` delivery cross-check, and
  its number-tolerant `versionId` read; the corpus they served is gone.
- The `old-spec-fixtures` Cargo feature and the legacy test it gated: the
  test could not run (its asserts did not match the file it read), and the
  operation-vector tests cover what it covered.

### Fixed

- `did-btcr2`: a `did:btcr2` whose method-specific-id carries a Bech32
  (BIP173) checksum no longer parses; it fails with the new
  `identifier::Error::NotBech32m`, which maps to `INVALID_DID`. Only Bech32m
  (BIP350) is accepted (did-btcr2 algorithms.md:60). The decoder accepted both
  checksum constants, so one payload had two strings that parsed as the same
  DID. `NotBech32m` is a new variant, so an exhaustive `match` on
  `identifier::Error` needs an arm for it.
- `did-btcr2-client`: `build_update_tx`, and through it `update` and
  `deactivate`, refuse a beacon that is not a Singleton beacon with the new
  `Error::UnsupportedBeacon`, which names the service id and the beacon type,
  before any request. They built a Singleton beacon signal on whatever beacon
  sat at the index, so a CAS or SMT beacon would have been spent from and
  announced to with a signal no resolver reads as the DID's update
  (did-btcr2 update.md:135). The CLI's `update --beacon` and
  `deactivate --beacon` print the refusal, with no code, before any funding
  request or broadcast (the CLI resolves the DID first, to learn which beacon
  sits at the index). `UnsupportedBeacon` is a new variant, so an exhaustive
  `match` on `did_btcr2_client::Error` needs an arm for it.
- `did-btcr2`: when a dependent enables serde_json's `arbitrary_precision`
  feature, a number with no finite double value (such as `1e400`) in a signed
  update, sidecar data or a DID document is refused as not I-JSON
  (`UpdateError::NotIJson`, `INVALID_DID_UPDATE` or `INVALID_DID_DOCUMENT`)
  instead of panicking when it is hashed.
- `did-btcr2`: an update whose JSON Patch carries an operation that is not a
  JSON object is refused as `UpdateError::PatchOperationNotObject`
  (`INVALID_DID_UPDATE`), naming its index. The JSON Patch parser also read
  `["add", "/x", 1]` as an add, which RFC 6902 §3-§4 do not allow, so this
  resolver applied a signed update that a resolver following the RFC refuses.
- `did-btcr2-cli`: a `--patch` file whose operation is not a JSON object (such
  as `["add", "/x", 1]`, which the JSON Patch parser read as an add and the
  CLI then signed in object form) is refused before anything is signed, with
  no code.
- `did-btcr2`: sidecar data is read from a JSON object only. The deserializer
  also read its members positionally from an array, so `[]` was an empty
  sidecar; an array is now refused on every path (`INVALID_OPTIONS` from
  `from_json_str` and at the HTTP binding).
- `did-btcr2` package: ships every fixture its tests read (the bip340-jcs-2025
  text vectors and a discovery-layout fixture were missing, so the packaged
  tests did not compile) and the licence and provenance notes of the vendored
  RFC 8785 and bip340-jcs-2025 vectors. The test that keeps the canonicalizer
  crate out of other workspace sources prints a `SKIP:` line for the workspace
  members the package does not carry, instead of failing.
- `SecretKey`: the `Vec<u8>` a key is parsed from and the signing keypair are
  scrubbed after use; the type documents a best-effort scrub rather than a
  guarantee.
- Resolver: the `versionTime` bound is evaluated on any tuple whose
  `targetVersionId` exceeds the current version (resolve.md "Process Next
  Update" step 4), not only on the next version. A skipped version announced
  after `versionTime` now resolves the document in effect instead of raising
  `LATE_PUBLISHING`.
- Resolver: the beacon set is re-checked after every applied update
  (resolve.md "Find Beacon Signals" precedes every "Process Next Update"), so
  an update announced from a beacon that an earlier update added is scanned
  before later updates from the original beacons are judged. Previously such a
  history raised `LATE_PUBLISHING`. A round can now arrive mid-batch; the
  driver's contract is unchanged.
- `did-btcr2-client`: the Esplora address-history pager rejects any repeated
  continuation key (a cycle of any length, not only an immediate self-repeat)
  as `TransportError::Malformed`, instead of looping on a server that
  re-serves pages; a history that never ends exhausts the request budget
  (`RESOURCE_LIMIT_EXCEEDED`).
- `did-btcr2-client`: `spec_code_in_chain` stops at the first error it
  recognizes, as the HTTP binding does, so a recognized error without a code
  no longer reports the code of its source; it now also recognizes
  `UpdateError` (`INVALID_DID_UPDATE` for an update over the operation limit
  or not I-JSON).
- `did-btcr2`: `limits::check_document` checks a container's size before
  it queues the container's elements, so refusing a huge in-memory value no
  longer costs memory in proportion to it, as its documentation promised.

### Security

- A signed update can no longer exhaust memory or stack through JSON Patch
  `copy` amplification or `move` nesting.
- A resolution request can no longer make the resolver scan an unbounded
  number of beacons or follow an unbounded history.
- Payments to a beacon address and ordinary spends from it no longer
  accumulate in memory, including when an x1 genesis names a busy third-party
  address as a beacon.
- `did-btcr2-cli`: control characters and Unicode bidi controls in error
  messages (which can carry text from a resolved DID's updates) are printed as
  escapes, so they cannot drive the terminal, reorder the line or forge a
  `Code:` line.
- `did-btcr2-cli`: the JSON `resolve` and `create` print writes DEL, the C1
  controls (U+0080 to U+009F) and the Unicode bidi controls inside a string as
  `\uXXXX` escapes, the same set the error output escapes; serde_json wrote
  them raw, so a resolved DID document could drive the terminal. The output
  parses to the same value, and other non-ASCII text is printed as is.
- `did-btcr2`: an x1 genesis document whose `id` is not the DID after
  placeholder substitution is refused as `INVALID_DID_DOCUMENT`, on resolve
  and by `InitialDocument::from_external_intermediate` (so
  `Client::create_external` mints no DID for it). A genesis document naming
  another DID still hashes to an x1 DID of its own, which resolved to a
  document claiming to be the other DID.
