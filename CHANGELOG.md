# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versioning

This crate is pre-1.0 and tracks the in-progress did:btcr2 method spec.
During pre-1.0 the version is held; changes accumulate under **Unreleased**.
Semver discipline begins at the 1.0 cut, once the did:btcr2 spec stabilizes.

## [Unreleased]

### Added

- `did-btcr2`: `limits::shown` and `limits::shown_pointer`, the cut an error or
  a log line applies to text it quotes: at most a given number of characters,
  with a `…` where text was dropped, the first keeping the front and the second
  the end.
- `did-btcr2`: `VersionId`, `VersionTime` and `MinConf` (module `options`),
  one type per resolution option, each holding only the values the
  specification allows (data-structures.md:344-346, did-btcr2#430).
  `versionId` and the text form of `minConf` are ASCII digits that do not
  start with `0`, at most 2^53 - 1; `minConf` is also a JSON number with an
  integer value, `6.0` included (`MinConf::from_json_value`); `versionTime`
  is `YYYY-MM-DDThh:mm:ssZ` naming a time that exists. Their errors convert
  to `INVALID_OPTIONS` and never repeat the value.
- `did-btcr2`: `ErrorCode::MissingGenesisDocument` (`MISSING_GENESIS_DOCUMENT`,
  `https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT`, title "Missing Genesis
  Document"): the Genesis Document of an `x1` DID is in neither the sidecar
  data nor available from CAS. It refines `INVALID_OPTIONS`, so the HTTP
  binding answers 400. Built with `Btcr2Error::missing_genesis_document`.
- `ERRORS.md`: the definitions of the two codes this crate raises that no
  specification defines, `RESOURCE_LIMIT_EXCEEDED` and `UNSUPPORTED_BEACON`;
  their problem-details `type` points at it.
- `did-btcr2`: `Update::json_document_hash`, the JSON Document Hash of a
  signed update (the 32 bytes a Singleton Beacon Signal carries).
  `Update::build_unsigned` writes it, and chain-capture now uses it instead of
  computing its own.
- `ResolutionOptions::min_conf` (`resolutionOptions.minConf`, default 6): a
  beacon signal is processed only once its transaction has that many
  confirmations against `chain_tip_height`; the CLI takes `--min-conf <n>`.
- `INVALID_OPTIONS` (`https://www.w3.org/ns/did#INVALID_OPTIONS`):
  `versionId` and `versionTime` together, an `esplora_url` that is absent
  or cannot form request URIs, or no `chain_tip_height`.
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
- `chain-capture`: `cas-import` and `cas-fetch` capture the CAS objects the
  test-suite sets need into `fixtures/cas/<network>/<cid>`, from a directory of
  raw blocks or from a gateway the operator names, each object checked against
  its CID and its JCS form before it is written.
- `fixtures/cas/`: the 18 CAS objects of each network's test-suite sets, the
  SMT-beacon sets 11a and 11b among their users (regtest from the Polar
  export's blockstore, mutinynet, signet and testnet4 from the test suite's
  gateway), shipped in the package and marked `-text` so no checkout rewrites
  the hashed bytes. A chain-capture test keeps the store
  equal to the objects the sets need, and a core test equal to the objects the
  driven vectors request.
- The test suite's CAS-delivered and CAS-beacon vectors (scenarios 05, 06, 08,
  09a/b, 10a/b and 20 on regtest, mutinynet, signet and testnet4) are driven:
  the vector harness answers the resolver's content rounds from
  `fixtures/cas/`, checking each object against its CID when it loads the
  store. The SMT-beacon vectors (11a/b, 12a/b, 25a–c and n29–n31 on the four
  networks) are driven too, from their chain snapshots, 11a/b's genesis
  document and update from the CAS store; the negatives assert the crate's
  own cause text. Every test-suite set's resolve row is driven.
- `chain-capture capture` captures the CAS-delivered and CAS-beacon sets: the
  capture gate resolves them with content read from `fixtures/cas/<network>/`
  through the client's content source, and never records that content in a
  chain fixture. What a set would read from CAS on its success path is derived
  for each set the session captures, negatives included, so a negative set
  whose derivation names CAS objects opens the store without its objects
  joining the store's exact-set check, and a malformed set the session does
  not capture no longer stops it. A negative set must find those objects in the
  store, or be listed as withholding them on purpose (scenario n05); otherwise
  the session is refused before any request, rather than record a failure at
  the missing content. The sets that
  announce through an SMT Beacon are captured the same way, the capture's
  resolve reading the SMT Proofs from their sidecar's `smtProofs`.
- `fixtures/chain/`: chain snapshots of the seven CAS sets past genesis and of
  the ten SMT-beacon sets (scenarios 11a/b, 12a/b, 25a/b/c and n29 to n31) on
  each of regtest, mutinynet, signet and testnet4, captured one set at a time.
- `tools/conformance-mutations/`: a mutation kit that re-runs the evidence
  behind `CONFORMANCE.md`. For each Covered or Partial row it breaks the
  requirement in a copy of the crate and records which cited tests go red. It
  is not part of CI.
- `beacon::spends_from(tx, address)` and `beacon::classify_spend(tx, address)`
  with `beacon::BeaconSpend` (`Spends`, `DoesNotSpend`, `Undecidable`): whether
  an Esplora transaction spends from a Beacon Address, judged by prevout script
  (resolve.md:141). A coinbase input (the null outpoint) has no prevout by
  nature; any other input without one makes an otherwise unmatched
  transaction `Undecidable`. `spends_from` is true only for `Spends`.
- `AnnounceError::NoBeaconInput`: `Update::build_unsigned` was given no
  prevout locked to the beacon address (update.md:162).
- `resolver::DriverError::UnrequestedBeaconHistory`: a history keyed by an
  address the resolver did not request in that round.
- `resolver::DriverError::MissingPrevout`: a transaction whose last output is
  `OP_RETURN <32 bytes>`, and that passed the status, height and `minConf`
  filters, matched no supplied prevout to the beacon while an input other
  than a coinbase input came without its prevout. Both are
  driver preconditions, reported as `INTERNAL_ERROR`.
- `did-btcr2`: the `limits` module: `MAX_DOCUMENT_BYTES` (262 144),
  `MAX_DOCUMENT_DEPTH` (64), `MAX_PATCH_OPERATIONS` (1 000), `jcs_len`,
  `depth`, `check_document` and `LimitBreach`. Size is the UTF-8 length of the
  JCS serialization the document hash is computed over; depth counts
  containers with the root at 1.
- `RESOURCE_LIMIT_EXCEEDED`
  (`https://btcr2.dev/context/v1#RESOURCE_LIMIT_EXCEEDED`): a resolution past
  a limit of this resolver, or a create or update this implementation refuses
  because its resolver would not resolve the result; never a fault of the DID.
- `resolver::MAX_BEACONS` (32) and `beacon::signal_bytes`; an update carrying
  more than `MAX_PATCH_OPERATIONS` operations is `INVALID_DID_UPDATE`.
  `ryu-js` becomes a direct dependency; it was already in the dependency graph
  through `serde_jcs`.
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
- `did-btcr2`: `json::check_member_names`, which refuses JSON text that
  repeats a member name inside an object and names where (an RFC 6901
  pointer), and its error `json::MemberNameError` (non-exhaustive).
- `did-btcr2`: `Update::check_patch_operations`, which refuses a JSON Patch
  whose operations are not all JSON objects, and its error `PatchShapeError`
  (re-exported from the crate root, non-exhaustive), which names the index of
  the first operation that is not an object. It carries no specification
  error code; update parsing reports it as the source of an
  `INVALID_DID_UPDATE`.
- `did-btcr2`: `json::first_repeats` and its result `json::FirstRepeats`
  (non-exhaustive): the first repeated member name inside one subtree of a
  JSON text and the first outside it, so a caller that judges a repeat by
  where it sits gets the same answer whatever the order of the members. A
  text that is not JSON is a `json::JsonSyntaxError`, whose source is
  serde_json's error.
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
  test skips when the `test-suite` submodule is absent. A row may declare
  several rejections, each with the tests that assert it.
- `did-btcr2`: `error::ErrorCode`, one value for every error code the crate or
  a binding raises: the DID Resolution codes (`INVALID_DID_URL` included) and
  the method's own (`INVALID_SIGNAL_DATA` included, raised for SMT Proofs).
  Each has `name` (the
  wire name), `type_uri`, `title` and
  `refines` (the DID Resolution code a method code refines, per the method's
  error registry); `ErrorCode::ALL` lists them.
- `did-btcr2`: `Btcr2Error::code`, `detail`, `with_source`, `problem_details`
  and `driver_error`, and one constructor per code (`invalid_did`,
  `invalid_options`, ... `invalid_signal_data`; `missing_update_data` takes
  the update hash and `method_not_supported` the method name).
- `did-btcr2`: `resolver::DriverError`, the driver preconditions
  (`MissingBlockMediantime`, `UnrequestedBeaconHistory`, `MissingPrevout`,
  `UnrequestedContent`). Each is reported as the source of an
  `INTERNAL_ERROR` and read back with `Btcr2Error::driver_error`.
- `did-btcr2`: content requests. `ResolverState::ContentRequests` and
  `Resolver::<resolver::WaitingForContent>::process_content`: the resolver
  asks its caller, by SHA-256 hash, for a signed update or a CAS Announcement
  the sidecar lacks and for the Genesis Document of an `x1` DID whose sidecar
  has none (the first round). A Find Beacon Signals pass asks at most two
  rounds, the hashes of each distinct and sorted: the first for the
  announcements and updates the sidecar lacks, the second for the updates its
  announcements name, collected by walking the pass's signals in history
  order up to the first tuple known to fail. So no content round is fetched
  for a tuple behind one already known to fail. Within one round the hashes
  are fetched in byte order, not history order, so a driver spending a budget
  per fetch can run out on a hash later in history than one that fails. A
  hash left out of the answer is not available: `MISSING_UPDATE_DATA` for an
  update or a CAS Announcement, `NOT_FOUND` for a genesis document.
  Answered bytes are checked first against the requested hash by raw
  SHA-256, and content that does not match is not used; then against the
  document size bound, before they are parsed: an update over it is
  `RESOURCE_LIMIT_EXCEEDED` (a limit on fetched content), a genesis document
  over it `INVALID_DID_DOCUMENT`, the code the same document gets as a sidecar
  `genesisDocument`. An update that is not JSON, repeats a member name, is not
  I-JSON or whose JSON Document Hash is not the signal's `update_hash` is
  `INVALID_SIGNAL_DATA` (the code's first raise sites), and one that is not a
  BTCR2 Signed Update `INVALID_DID_UPDATE`; answered updates join the update
  lookup table and answered announcements the announcement table, so a hash
  is asked for once. Genesis bytes that are not JSON
  are `INVALID_DID`, and parsed ones are judged exactly as a sidecar
  `genesisDocument`. A client without a content source answers every content
  round not available; the CLI and the HTTP binding give it one only when
  `--ipfs-gateway` names an IPFS gateway, and return the results they did
  without it.
- `did-btcr2`: `resolver::DriverError::UnrequestedContent`: an answer to a
  content round that holds a hash the round did not request.
- `did-btcr2`: `identifier::is_did_url`, whether a string is a DID URL (a DID
  followed by a path, query or fragment), decided by the parser `Did` uses.
  The HTTP binding routes a DID URL by it.
- `did-btcr2`: `Network::bitcoin_network`, the Bitcoin network whose addresses
  a DID network's beacons use (`None` for a custom network).
- `did-btcr2`: `DocumentMetadata::new(version_id, confirmations)` and
  `ResolutionResult::new(document, document_metadata)`, to build the two
  outside the crate.
- `did-btcr2`: `beacon::Error::NoBitcoinNetwork` (replaces `IdentifierParse`):
  a BIP21 address checked on a network that has no Bitcoin network.
- `did-btcr2-client`: `Error::spec_error`, the core `Btcr2Error` a client
  error carries.
- `did-btcr2-resolver-http`: `OptionsError::error`, the coded error a refused
  query string or body reports.
- `did-btcr2`: `Document::beacons_with_id` looks a beacon service up by a
  service id as a person would type it, resolving a relative DID URL such as
  `#initialP2WPKH` against the document's DID before comparing, and yields
  every match.
- `did-btcr2`: `cid::Cid`, the CIDv1 (raw codec, sha2-256) of content stored
  by its SHA-256 (update-data-distribution.md:84-108): `From<Sha256Hash>`,
  `Cid::sha256`, `Cid::to_bytes` (36 bytes, `cid::CID_LEN`),
  `TryFrom<Vec<u8>>` refusing a wrong length or prefix byte as
  `cid::CidError`, and `Display` as multibase base32 (`b…`).
- `did-btcr2-client`: `ContentSource` and `NoContentSource`, and
  `Client::with_content_source`: `Client::resolve` answers each content round
  by fetching every requested hash by its CID through the source, in the
  round's order. Content the source does not hold is answered not available,
  and a source that fails fails the resolve as `Error::ContentSource` (no
  specification code: the client keeps the missing-data codes for content the
  source reports it does not hold, `MISSING_GENESIS_DOCUMENT` for a genesis
  document, resolve.md:87, and errors.md:16 forbids them for data a resolver
  could not look for). A source reports its failure as `ContentSourceError`, an opaque
  error wrapping any cause, which converts into `Error::ContentSource`, or,
  for content over the source's bound (`ContentSourceError::too_large`), into
  `RESOURCE_LIMIT_EXCEEDED`.
  Each content fetch spends one request from the request budget before it is
  made. `Client` gains a second type parameter, defaulted, so `Client<T>` is
  a client with no content source.
- `did-btcr2`: the `aggregate` module: `CasAnnouncement`, a CAS Announcement
  (DID to update hash) that keeps its wire JSON and its JSON Document Hash,
  read with `update_hash(&Did)`, which compares each key with the DID's
  encoding as an exact string, and its error
  `CasAnnouncementError` (re-exported from the crate root, non-exhaustive: not
  an object, a value that is not a string, not base64url without padding, not
  32 bytes). It carries no specification code.
- `did-btcr2`: CAS Beacon resolution (Process CAS Beacon). A CAS beacon is
  scanned as a Singleton beacon is; a signal's bytes name a CAS Announcement,
  taken from the sidecar's `casUpdates` (looked up by JSON Document Hash) or
  asked of the caller; the DID's entry is the update hash, which
  takes the Singleton path; no entry announces no update. Answered
  announcement bytes are checked as an update's are: not the requested hash
  is not available (`MISSING_UPDATE_DATA` naming `map_update_hash`), over
  `limits::MAX_ANNOUNCEMENT_BYTES` `RESOURCE_LIMIT_EXCEEDED`, not JSON, a
  repeated name, not an announcement or another JSON Document Hash
  `INVALID_SIGNAL_DATA`. A document
  declaring one Beacon Address under two beacon types (a Singleton and a CAS
  beacon) is refused as `UNSUPPORTED_BEACON` before any request: the
  specification scans an address once but reads its signals by beacon type,
  and does not say which type applies.
- `did-btcr2`: `limits::MAX_ANNOUNCEMENT_BYTES` (4 MiB), the largest CAS
  Announcement the resolver reads from fetched content. An announcement grows
  with its cohort (about 120 bytes per `x1` DID), so the bound admits a cohort
  of about 35 000 DIDs; the document size bound would have admitted about
  2 200. It is resolver policy, not validity, and `CONFORMANCE.md` lists it
  under "Implementation limits". A sidecar `casUpdates` entry carries no byte
  bound, as a sidecar update carries none.
- `did-btcr2-client`: a request round's beacon requests are made in a fixed
  order, Singleton beacons first, then CAS (document order within each), so
  the requests made and where the request budget runs out are reproducible.
- `did-btcr2`: `Cid` parses from its canonical text (`FromStr`): `b` and
  lowercase base32 without padding, the `Display` form only, so one CID has
  one text; `CidParseError` names what is wrong. A text that is not canonical
  is `Base32` whatever it decodes to; `Binary` is canonical text of bytes that
  are not a binary CIDv1.
- `did-btcr2-client`: `DirectoryContentSource`, a `ContentSource` over a
  directory of files named by CID, each checked against its name when opened
  (`DirectoryStoreError`). Symbolic links are not followed, and a file over
  `MAX_ANNOUNCEMENT_BYTES` is refused unread (`DirectoryStoreError::TooLarge`).
- `did-btcr2-client`: `IpfsGateway`, a `ContentSource` that fetches raw blocks
  by CID from an IPFS gateway: `GET <gateway>/ipfs/<cid>?format=raw` with
  `Accept: application/vnd.ipld.raw`. A success is the bytes (the core checks
  them against the CID); 404 and 410 are not available; any other status, a
  connection failure or a timeout is a failed source, so an unreachable
  gateway is never reported as missing data (did-btcr2 errors.md:16). A
  success body is read to at most 4 MiB (`MAX_ANNOUNCEMENT_BYTES`), stopping
  after 4 MiB + 1 decoded bytes, so a compressed body is bounded after
  decompression; the body of any other answer is not read. Redirects are
  followed. `IpfsGateway::new` checks the URL and `fetch_raw` returns the
  typed answer.
- `did-btcr2-client`: `ipfs_gateway_base_url`, the one gateway URL rule the
  client, the CLI, the HTTP binding and chain-capture apply: an absolute
  `http` or `https` URL with no userinfo, query or fragment, trailing slashes
  trimmed, whose path does not end in `/ipfs`: a URL copied with the
  gateway's `/ipfs/` path would send every request to `/ipfs/ipfs/<cid>`,
  which a gateway answers 404, and every CAS-delivered DID would read as
  missing its content. Its error, `GatewayUrlError` (`NotHttp`, `UserInfo`,
  `Query`, `Fragment`, `NotAUri`, `IpfsPath`), never echoes the URL, which may
  carry a credential.
- `did-btcr2-client`: `GatewayFetchError` (`Status`, `Transport`,
  `TooLarge`), the failure of one gateway fetch.
- `did-btcr2-client`: `BtcTransport::execute_bounded`, a provided method that
  refuses a success body over a bound and drops the body of any other answer;
  `UreqTransport` overrides it to stop reading at the bound.
  `TransportError::BodyTooLarge { limit }` reports the refusal.
- `did-btcr2-client`: `ContentSourceError::too_large(limit)` and
  `ContentSourceError::too_large_limit`, a source's report that content is
  over the most it reads for one object.
- `did-btcr2-client`: `Client::with_optional_content_source`, so a caller that
  decides at run time whether it has a source builds one client type.
- `did-btcr2-client`: `MAX_CONTENT_BYTES_PER_RESOLVE` (64 MiB), the most
  content one resolve fetches in total; not configurable.
- `did-btcr2-client`: `NoCasEndpoint`, the cause a client with no content
  source attaches when a resolve that skipped a content round fails
  `NOT_FOUND` or `MISSING_UPDATE_DATA`: "no CAS endpoint (IPFS gateway) is
  configured for network" and the network's name (`NoCasEndpoint::network`).
- `did-btcr2-client`: `Error::InvalidGatewayUrl`, wrapping a
  `GatewayUrlError`; it carries no specification code.
- `did-btcr2-cli`: `--ipfs-gateway <url>` on `resolve`, `update` and
  `deactivate`: the IPFS gateway content held only in CAS is fetched from,
  checked by the client's URL rule while the arguments are parsed. A refusal
  names the flag and never the URL. Without it the CLI has no content source.
  `create` refuses the flag. Content fetched through it is not written to an
  `update` or `deactivate` `--sidecar-out` file, so resolving that file needs
  the same gateway.
- `did-btcr2-resolver-http`: `--ipfs-gateway <network>=<url>`, repeatable, keyed
  and refused as `--esplora-url` is (malformed, unknown network, duplicate,
  empty or refused URL), never quoting the entry or the URL. A network with no
  entry has no CAS endpoint. The gateways are checked before the listener is
  bound, so a refused URL fails startup without taking the port.
- `did-btcr2-resolver-http`: `ClientResolver::with_gateways(HashMap<String,
  String>) -> Result<Self, GatewayConfigError>`, which checks and builds each
  network's `IpfsGateway` once, on clones of the resolver's transport (one
  connection pool), so a resolution never builds a gateway. A refused URL is
  `GatewayConfigError::InvalidUrl`, which names the network and never the
  URL, with the `GatewayUrlError` as its source. `ClientResolver::gateway_for`
  returns the gateway for a DID's network, and each resolution hands it to the
  client as its content source.
- `did-btcr2-resolver-http`: `GatewayConfigError` (re-exported from the crate
  root) and `GatewayConfigError::network`.
- Tests feed a DID with a Bech32 (constant 1) checksum to the CLI and the HTTP
  binding: both refuse it as `INVALID_DID` before any request.
- `did-btcr2-client`: `MAX_ESPLORA_BODY_BYTES` (64 MiB of decoded bytes,
  every Esplora endpoint).
- `limits::text_depth_breach`, `TextDepthBreach`, `PATCH_TEXT_EXTRA_DEPTH`,
  `UPDATE_TEXT_EXTRA_DEPTH` and `SIDECAR_TEXT_EXTRA_DEPTH`: a byte-level
  nesting scan run before parsing caller text. `TextDepthBreach` reports the
  member names above the breach and, through `element`, which element of the
  first array on that path holds it.
- `SidecarData::from_json_slice`: read sidecar data from bytes; the nesting
  scan runs before the UTF-8 check, so text nested past the document bound
  gets the depth code even when it is not UTF-8.
- `did-btcr2-resolver-http`: `OptionsError::InvalidUpdate`.
- Documentation of the trust the resolver places in its Esplora and CAS
  endpoints: what an endpoint can do to a resolution (omit signals, skew
  heights and times, present a signed but unannounced update, make a valid
  DID fail with `MISSING_UPDATE_DATA` or `INTERNAL_ERROR`, withhold content),
  what it cannot (make the resolver accept an update the controller did not
  sign, substitute content), and what it learns (the DIDs resolved); the
  client's hosted defaults are third parties.
- `did-btcr2`: the `smt` module: `SmtProof`, an SMT Proof parsed from its
  JSON (`from_json_value`), which keeps that JSON and the bytes each base64url
  member decodes to (`id`, `nonce`, `update_id`, `collapsed`, `hashes`;
  lengths are left to verification), and its error `SmtProofError`
  (re-exported from the crate root, non-exhaustive: not an object, a missing
  or non-string member, `hashes` not an array or holding a non-string, not
  base64url without padding, and an `id` whose only fault is non-zero pad
  bits, which a resolver ignores rather than refuses). It carries no
  specification code. The base64url decoder is now one function shared by
  every hash reader and the proof.
- `did-btcr2`: `SmtProof::verify(&Did)`, SMT Proof Verification as the
  specification defines it (hashed-zero cache computed once, the leaf index
  `hash(did)`, the walk from the leaf to the root with collapsed levels, the
  four leaf values). A verified proof returns what it announces for the DID:
  its decoded `updateId` as a `Sha256Hash`, or `None` without one. Its error
  is `SmtVerifyError` (re-exported,
  non-exhaustive): an `updateId`, `collapsed` or `hashes` entry that is not 32
  bytes, entries plus collapsed levels not 256, an entry equal to that level's
  empty-subtree hash, or a computed root that is not the proof's `id`.
- `did-btcr2`: a `test-support` cargo feature, off by default, test-only and
  outside semver: it compiles the hidden `test_support` module (shared test
  trees, builders and fixture helpers) for the workspace members' tests, which
  turn it on only from `[dev-dependencies]`; a unit test fails when a normal or
  build dependency, a member feature or a feature of the crate (the default
  included) turns it on.
- `did-btcr2`: the resolver resolves SMT beacons: it requests an SMT beacon's
  address like a Singleton or CAS beacon's, finds each signal's SMT Proofs in
  the sidecar by the root, verifies them for the DID and takes the decoded
  `updateId` as the update hash (from the sidecar or a content round) or no
  update; no proof is `MISSING_UPDATE_DATA`, and no verifying proof, or
  verifying proofs that announce different updates, `INVALID_SIGNAL_DATA`. A
  document declaring one address under two beacon types is still
  `UNSUPPORTED_BEACON`.
- `did-btcr2-client`: `UreqTransport::for_content`, the transport for CAS
  content sources: a new agent with the source transport's proxy choice and a
  deadline per request phase, so a gateway can tell a request it took from
  one that never reached it (see Changed).

### Changed

- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: a
  sidecar `genesisDocument` past the document size or depth bound is
  `INVALID_OPTIONS`, refused before it is hashed and with the `LimitBreach` as
  its source; the HTTP binding answers 400. One whose hash is the DID's genesis
  bytes was `INVALID_DID_DOCUMENT` (500); one with another hash keeps its code
  and now names the bound. The bounds are this implementation's own, and without
  the hash it is not known whether the document is the DID's. A genesis document
  fetched by its hash, one that placeholder substitution pushes past the size
  bound, and creation stay `INVALID_DID_DOCUMENT`. This supersedes "A genesis
  document within the envelope is still judged by its hash first" below.
- `did-btcr2`: `Document::construct_signed_update` and `Document::deactivate`
  verify the update's proof, by the verifier resolution uses, before they return
  the update. A proof that does not verify is `INVALID_DID_UPDATE`, so a faulty
  signature cannot reach a beacon.
- `did-btcr2`: a signed update whose proof lacks `@context` is refused when it is
  applied rather than when it is parsed, with the same code,
  `INVALID_DID_UPDATE`. A proof `@context` that is `null`, or is not an array of
  strings, still does not parse.
- **Breaking:** `did-btcr2`: a proof that invokes an ambiguous verification
  method id is `INVALID_DID_UPDATE`, on resolution and on construction; the
  first match was used. An id is ambiguous when the methods that
  `capabilityInvocation` gives for it differ in `type`, `controller` or
  `publicKeyMultibase`, or when a reference finds no method beside an embedded
  method with the id. A reference beside an embedded copy of its method can
  still be invoked. As this implementation's own rule, constructing an update
  that introduces such an id, or an id with two methods that are different as
  JSON, is `INVALID_DID_UPDATE`, and creating an `x1` DID over a genesis
  document that has one is `INVALID_DID_DOCUMENT`; both still resolve.
- **Breaking:** `did-btcr2`: a DID document that repeats an entry of
  `verificationMethod`, of a verification relationship (`keyAgreement`
  included), of `service`, of `alsoKnownAs` or of its own `controller`, or that
  repeats a service `id`, does not parse. DID Core defines these properties as
  sets, and Controlled Identifiers 1.0 section 2.1.4 forbids two services with
  one `id`. References and service ids are compared after they are resolved
  against the document's `id`, so `#key` beside `<did>#key` is a repeat;
  embedded methods and services are compared as JSON, and `alsoKnownAs` and
  `controller` strings as written. In a genesis document this is
  `INVALID_DID_DOCUMENT`; in the result of an update, applied or constructed, it
  is `INVALID_DID_UPDATE`. Two different methods with one `id`, an embedded
  method beside a reference to its `id`, and a service without an `id` still
  parse.
- `did-btcr2`: an update whose `targetVersionId` is at least 2^63 and below 2^64
  is read when a double holds the integer exactly, so a version gap of that size
  is `LATE_PUBLISHING`; it was `INVALID_DID_UPDATE`. An integer no double holds
  exactly, 2^64 - 1 among them, is still `INVALID_DID_UPDATE`.
- `did-btcr2`: where a DID document needs a JSON object (the document itself, a
  service, a verification method) and has another value, the error's source and
  the problem details `detail` say that the value is not an object. They said
  that a key does not exist. The code is unchanged.
- `did-btcr2-resolver-http`: a log line keeps at most the first 1024 characters
  of the request-target, the method and the `Accept` header, and the error chain
  behind a 500 or a 503 at most its first 4096; a longer text ends in the escaped
  mark `\u{2026}`. The `did` field is still read from the whole target. The
  lines about a handler panic and a failed body read follow the same rule.
- `did-btcr2`, `did-btcr2-resolver-http`: an error quotes at most 128
  characters of a document's, an update's or a sidecar's text: the path of a
  failing JSON Patch operation, a verification method's `type` and
  `controller`, a document's `controller`, a DID's method name, and a `null` or
  repeated member name. A problem details `detail` shows at most 512 characters
  of each cause, whose text can quote the input too; the error's `source()` is
  unchanged. The detail no longer grows with the input, and shorter text reads
  as before.
- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: a
  sidecar member that is `null` is refused as `INVALID_OPTIONS`, whether or not
  the specification defines the member (data-structures.md:347,
  did-btcr2#430), through `from_json_str`, `from_json_slice`,
  `from_json_value` and serde alike; the HTTP binding answers 400. A `null`
  deeper than a member of the sidecar is not covered. This supersedes
  "`"casUpdates": null` still reads as absent" and "`"smtProofs": null` still
  reads as absent" in the entries below.
- `did-btcr2-resolver-http`: a POST body whose `sidecar` has a member the
  specification does not define is accepted, as the core accepts it (it was
  400 `INVALID_OPTIONS`): resolution checks the sidecar's contents only where
  it uses them (data-structures.md:347, did-btcr2#430). A mistyped `update` is
  therefore ignored, and the resolution usually ends in `MISSING_UPDATE_DATA`.
  An unknown resolution option is still refused by name.
- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`:
  sidecar text whose `updates` entry nests past the document depth bound is
  `INVALID_OPTIONS` (was `INVALID_DID_UPDATE`), like nesting too deep anywhere
  else in a sidecar; the HTTP binding answers 400 (was 500) and the CLI prints
  `Code: INVALID_OPTIONS`. The detail still names the entry and the cause is
  still `LimitBreach::Depth`. This supersedes the `INVALID_DID_UPDATE` that
  entries below give such a sidecar. An update or CAS Announcement fetched by
  its hash that nests too deep stays `INVALID_DID_UPDATE`.
- **Breaking:** `did-btcr2`: an update fetched by its hash whose `sourceHash`,
  `targetHash`, `proof` or `patch` is malformed is `INVALID_DID_UPDATE` only
  when it is applied (resolve.md:230-242). Announced by a beacon the document
  no longer declares, or for a version past a deactivation, it has no effect;
  it failed the resolution before. A `targetVersionId` that does not read is
  still refused when the signal is matched. Each of these refusals, and the one
  of an update that is not a JSON object, now starts with `update_hash=<hex>: `.
- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: a
  sidecar `updates` entry whose `sourceHash`, `targetHash`, `proof` or `patch`
  is malformed no longer refuses the sidecar (it was `INVALID_OPTIONS`). It is
  `INVALID_DID_UPDATE` when the update is applied, 500 at the HTTP binding, with
  a detail starting `update_hash=<hex>: ` in place of the entry's index, and
  has no effect when it never is (resolve.md:64, :230-242, did-btcr2#430). A
  patch over the operation limit is one of these faults.
  `SidecarData::highest_announced_update` counts such an update, so the CLI
  still refuses a second announcement for its version, and the sidecar is
  written back with it unchanged.
- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: no
  entry of a sidecar's `updates` refuses the sidecar any more. One that is not
  a JSON object, has a `targetVersionId` that does not read, or holds an
  integer no double holds was `INVALID_OPTIONS`; it is now `INVALID_DID_UPDATE`
  when a signal announces it (did-btcr2#430; resolve.md:165 names the entry
  that is not an object), with a detail starting `update_hash=<hex>: `, 500 at
  the HTTP binding, and has no effect otherwise (resolve.md:64). A usable
  update that shares its JSON Document Hash with such an entry
  (`targetVersionId` `2` and `2.0`) is found whatever their order.
  `SidecarData::highest_announced_update` counts such an entry when its
  `targetVersionId` is a positive integer, one written `2.0` or `2e0`
  included: it has the hash of the update announced as `2`, so the CLI refuses
  a second announcement for that version. This supersedes the entries below
  that say an `updates` entry that is not an object fails the sidecar, that an
  integer no double holds in an update makes the sidecar fail to parse, and
  that a refusal names a malformed `updates` entry.
- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: a CAS
  Announcement, from the sidecar or fetched, is judged by the resolved DID's
  own entry, when a CAS Beacon Signal announces it (resolve.md:174,
  did-btcr2#430). An entry for that DID that is not a string, not base64url
  without padding or not 32 bytes is `INVALID_DID_UPDATE`, with a detail
  starting `map_update_hash=<hex>: `, 500 at the HTTP binding; in a sidecar it
  was `INVALID_OPTIONS`, announced or not. Another DID's malformed entry has no
  effect; it failed the resolution before. The first content round stops at a
  signal whose sidecar announcement fails this way.
- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: no
  entry of a sidecar's `casUpdates` refuses the sidecar any more. One that is
  not a JSON object was `INVALID_OPTIONS`; it is now `INVALID_DID_UPDATE` when
  a signal announces it (resolve.md:174, did-btcr2#430), 500 at the HTTP
  binding, has no effect otherwise (resolve.md:64), and is written back
  unchanged. This supersedes the entries below that say an entry that is not a
  CAS Announcement refuses the whole sidecar and that a refusal names a
  malformed `casUpdates` entry.
- **Breaking:** `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: no
  entry of a sidecar's `smtProofs` refuses the sidecar any more; a malformed
  one was `INVALID_OPTIONS`, used or not. An entry whose `id` does not decode
  for any reason, or that is not an object, is ignored, because proofs are
  found by their decoded `id` (resolve.md:80, did-btcr2#430); before, only one
  with non-zero pad bits in its `id` was. A proof with a malformed `nonce`,
  `updateId`, `collapsed` or `hashes` counts as a proof that does not verify:
  `INVALID_SIGNAL_DATA` when a signal carries its root and no other proof under
  it verifies (resolve.md:181), 400 at the HTTP binding as before, and no effect
  otherwise (resolve.md:64). Every entry is written back unchanged. The
  `MISSING_UPDATE_DATA` detail for a root with no proof counts the ignored
  proofs as those whose `id` does not decode. This supersedes the entries below
  that say a malformed proof refuses the whole sidecar and that a refusal names
  a malformed `smtProofs` entry.
- `chain-capture`: a sidecar SMT Proof that does not parse is skipped when the
  tool works out what a set's SMT entry announces, so a set the resolver
  resolves is not refused for it. A `null` `updates`, `casUpdates` or
  `smtProofs` makes the set unusable, as it makes the resolver refuse the
  sidecar; it read as absent before.
- **Breaking:** `did-btcr2`: `CasAnnouncement::update_hash` returns
  `Result<Option<Sha256Hash>, CasAnnouncementError>` (was
  `Option<Sha256Hash>`): `Ok(None)` is no entry for the DID, and an entry that
  is not an update hash is an error. `CasAnnouncement::from_json_value` reads
  no entry, so it refuses only a value that is not a JSON object or has no JSON
  Document Hash (`1e400`, a value only under serde_json's
  `arbitrary_precision`); the second is the new
  `CasAnnouncementError::NotIJson`, whose source is the new `NoCanonicalForm`.
- **Breaking:** `did-btcr2`: `ResolutionOptions::version_id`, `version_time`
  and `min_conf` take `VersionId`, `VersionTime` and `MinConf`, so an option
  the specification does not allow cannot be set (were `NonZeroU64`,
  `chrono::DateTime<Utc>` and `NonZeroU32`), and
  `ResolutionOptions::DEFAULT_MIN_CONF` is a `MinConf`. A `minConf` above
  2^32 - 1 is accepted and compared with the true confirmation count
  (data-structures.md:346, did-btcr2#430); `did-btcr2-resolver-http` refused
  one, and now refuses a `versionId` above 2^53 - 1.
- **Breaking:** `did-btcr2-resolver-http`: `versionId`, `versionTime` and
  `minConf` follow the specification's lexical rules
  (data-structures.md:344-346, did-btcr2#430) in the query and in a POST body.
  Refused as 400 `INVALID_OPTIONS`, accepted before: a `versionTime` with an
  offset or a fraction (its one form is `YYYY-MM-DDThh:mm:ssZ`), a `versionId`
  or `minConf` with leading zeros, and a `versionId` that is a JSON number
  (send `"2"`, not `2`). `minConf` as a JSON number may be written `6.0`. The
  detail states the rule and no longer quotes the value, also for `noCache`.
- `did-btcr2-cli`: `--min-conf` follows the `minConf` string rule
  (data-structures.md:346, did-btcr2#430): `06` and `+2`, accepted before, are
  refused, and a value from 2^32 to 2^53 - 1 is accepted. A refusal prints
  `--min-conf <n> is refused` with the rule as its cause.
- `did-btcr2`: every error code carries the type URL of the specification
  that defines it. The did:btcr2 errors use the specification's type URLs,
  `https://btcr2.dev/ns#<CODE>` (was `https://btcr2.dev/context/v1#<CODE>`),
  and its titles: "Invalid BTCR2 Update", "Invalid Beacon Signal Data", "Late
  Publishing", "Missing Update Data". VC Data Integrity's
  `PROOF_VERIFICATION_ERROR`, `PROOF_TRANSFORMATION_ERROR` and
  `PROOF_GENERATION_ERROR` use `https://w3id.org/security#<CODE>`.
  `RESOURCE_LIMIT_EXCEEDED` and `UNSUPPORTED_BEACON` use
  `https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#<code>`, the
  lowercase code as fragment. DID Resolution's codes are unchanged.
- `did-btcr2`: an `x1` Genesis Document gets the codes did-btcr2#398 gives it
  (resolve.md:86-87). A sidecar `genesisDocument` whose JSON Document Hash is
  not the DID's genesis bytes, or which holds a number outside I-JSON, is
  `INVALID_OPTIONS` (was `INVALID_DID` and `INVALID_DID_DOCUMENT`); one whose
  hash matches but which is not a JSON object is `INVALID_DID_DOCUMENT`, with
  the detail `the Genesis Document is not a JSON object`. A Genesis Document
  from content the caller supplies (CAS) is checked for a JSON object before
  its hash, and every fault, text that is not JSON and a JSON Document Hash
  other than the genesis bytes included, is `INVALID_DID_DOCUMENT` (was
  `INVALID_DID`). The in-memory `initial_document` sidecar shortcut's hash
  mismatch is `INVALID_OPTIONS`. In the HTTP binding a sidecar mismatch stays
  400 and a bad CAS Genesis Document is 500 (was 400). A Genesis Document found
  nowhere is still `NOT_FOUND`.
- `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: sidecar text whose
  `genesisDocument` repeats a member name, or nests past the sidecar's depth
  envelope, is `INVALID_OPTIONS` (was `INVALID_DID_DOCUMENT`): the hash of a
  document that is not I-JSON cannot vouch for it, and one too deep to parse has
  no hash, so either is refused as a sidecar hash mismatch is (resolve.md:86).
  So the same sidecar read from text (`SidecarData::from_json_str`,
  `from_json_slice`, the CLI's `--sidecar`, a POST body) and as a parsed value
  gets one code. The details are unchanged, and the depth refusal keeps its
  `LimitBreach::Depth` cause. The HTTP binding answers 400 (was 500), also when
  the body has another fault besides a too-deep genesis document, and
  `OptionsError::InvalidGenesisDocument` is removed: both refusals are
  `OptionsError::Invalid`. A genesis document within the envelope is still
  judged by its hash first, so one whose hash is the DID's genesis bytes but
  that is past the depth bound stays `INVALID_DID_DOCUMENT`, as is CAS content.
- `did-btcr2`, `did-btcr2-client`, `did-btcr2-cli`, `did-btcr2-resolver-http`:
  an `x1` Genesis Document in neither the sidecar nor available from CAS is
  `MISSING_GENESIS_DOCUMENT` (resolve.md:87, did-btcr2#398), not `NOT_FOUND`:
  no content answered for the genesis hash, content whose raw SHA-256 is not
  the genesis hash, and `InitialDocument::from_did` with no sidecar Genesis
  Document. The detail reads `genesis_bytes=<hex>: the Genesis Document is in
  neither the sidecar nor available from CAS` (was `… nor the content the
  caller supplied`, and for `from_did` `no sidecar genesisDocument was
  supplied, …`). The client attaches its missing-endpoint cause
  (`NoCasEndpoint`) to `MISSING_GENESIS_DOCUMENT` instead of `NOT_FOUND`; the
  CLI prints `Code: MISSING_GENESIS_DOCUMENT`; the HTTP binding answers 400
  with type `https://btcr2.dev/ns#MISSING_GENESIS_DOCUMENT` (was 404).
  `NOT_FOUND` stays for a `versionId` past the DID's history. The binding's
  W3C suite configuration (`w3c/localConfig.cjs`) takes its `notFound` case
  from that: the `k1` DID with `versionId` `"2"`, as the upstream test suite
  lists it, instead of the `x1` DID, which `FIXTURES.md` keeps as a 400
  example.
- `did-btcr2`: an update that is not a JSON object is refused before any of
  its members is read, with the cause `the update is not a JSON object` (was
  a missing-member cause naming `sourceHash`). As an update fetched from CAS it is `INVALID_DID_UPDATE`
  (resolve.md:165); a sidecar `updates` entry that is not an object still
  fails the whole sidecar as `INVALID_OPTIONS`, now with that cause.
- **Breaking:** `did-btcr2`: only the verification method that signs an
  update is checked, on build and on resolve (data-structures.md:55,
  update.md:94-98, resolve.md:266-270, did-btcr2#389, did-btcr2#396). A
  method that does not sign may carry `publicKeyMultibase` under any `type`
  (a document with a `JsonWebKey2020` or `Ed25519VerificationKey2020` such
  method parses; it was `INVALID_DID_DOCUMENT`, and an update producing one
  `INVALID_DID_UPDATE`). The signing method, referenced or embedded, must be
  a `Multikey` whose `controller` is the DID and whose key is a secp256k1
  Multikey; otherwise `construct_signed_update` and `apply_update` refuse it
  as `INVALID_DID_UPDATE` (an embedded one was not checked for its type, and
  neither for its controller). `EmbeddedVerificationMethod` gains `type_` and
  `controller`, both required strings when a document is parsed: an embedded
  method without either, or with a non-string one, is refused
  (`INVALID_DID_DOCUMENT`, or `INVALID_DID_UPDATE` when an update adds it).
- **Breaking:** `did-btcr2`, `did-btcr2-resolver-http`: every fault of a CAS
  Announcement fetched by its hash is `INVALID_DID_UPDATE` (errors.md:21,
  resolve.md:174, did-btcr2#429), was `INVALID_SIGNAL_DATA`: text that is not
  JSON, repeats a member name or nests past the depth bound, a value that is
  not a JSON object or not a CAS Announcement, and a JSON Document Hash other
  than the signal's. The HTTP binding answers them 500 (was 400). Content
  whose raw SHA-256 is not the signal's is still not available
  (`MISSING_UPDATE_DATA`); `INVALID_SIGNAL_DATA` is raised for SMT Proofs
  only. This supersedes the did-btcr2#393 entry below that kept
  `INVALID_SIGNAL_DATA` for a CAS Announcement.
- `did-btcr2-client`, `did-btcr2-cli`, `did-btcr2-resolver-http`,
  `chain-capture`: an IPFS gateway that took the request is reachable, as
  errors.md:16 now says, even when the request times out. `IpfsGateway`
  reports `504` (the gateway's own retrieval timed out) and a timeout waiting
  for the response headers or the body as not available
  (`MISSING_GENESIS_DOCUMENT` or `MISSING_UPDATE_DATA`, 400 in the binding),
  like `404` and `410`; both were a failed source. `500`, `502`, `503`, every
  other status, a connection failure, and a timeout resolving the host,
  connecting or sending the request stay a failed source (`INTERNAL_ERROR`,
  500 in the binding). Gateway requests now use their own agent,
  `UreqTransport::for_content`, with a deadline per phase: 5 s each to
  resolve, connect and send the request, 30 s for the response headers, 30 s
  for the whole body, and a 90 s backstop over the request, redirects
  included. One gateway request can take up to 90 s (was 30 s). Esplora
  requests keep their 30 s end-to-end bound. chain-capture's `cas-fetch`
  reports the not-available cases as `the gateway did not provide it (HTTP
  404, 410 or 504, or no answer in time)`. This supersedes the status rule of
  the `IpfsGateway` entry under Added.
- `did-btcr2-cli`: an error that carries a specification code prints, after
  `  Code: <NAME>`, the code's type URL (`  Type: <URL>`) and its title
  (`  Title: <title>`), the values the HTTP binding's problem details carry,
  for example `  Type: https://btcr2.dev/ns#MISSING_UPDATE_DATA` and
  `  Title: Missing Update Data`. The `Code:` line is no longer the last line.
- `did-btcr2`: a sidecar refused for a malformed `updates`, `casUpdates` or
  `smtProofs` entry names that entry, counted from 0, before its reason in the
  refusal's cause (`smtProofs entry 2: …`); through `from_json_str` serde_json
  reports only the end of the array. Sidecar text refused because an `updates`
  entry nests past the document depth bound, which the nesting scan decides
  before the parse, names the entry in its detail (`updates entry 2: the update
  nests past the document depth bound`); so does the HTTP binding for a `POST`
  body's sidecar. An SMT Proof ignored for non-zero pad bits in its `id` is
  still not an error.
- `did-btcr2`, `did-btcr2-cli`, `did-btcr2-resolver-http`: the crate and
  `Resolver` documentation, `README.md`, the CLI's README and `resolve` help,
  and the HTTP binding's crate documentation and `DEPLOY.md` say SMT beacons
  resolve, that every SMT Beacon signal needs its SMT Proof in the sidecar (no
  endpoint serves proofs, so a signal without one is `MISSING_UPDATE_DATA`),
  and that announcing on a CAS or SMT beacon needs an Aggregation Service
  (did-btcr2/src/terminology.md:26-30). A GET to the binding carries no
  sidecar, so it answers 400 `MISSING_UPDATE_DATA` at the SMT signal, or 404
  `NOT_FOUND` first when no configured gateway holds the x1 DID's genesis
  document. The trust section says what whoever supplies the sidecar can do
  with SMT Proofs at the current spec text
  (did-btcr2/src/algorithms.md:183-188), and a resolver test pins what an
  `updateId`-only rewrite of a proof resolves to on its own. The client, the
  built CLI and the binding are tested resolving the regtest SMT-beacon
  vectors against loopback fakes, both with a sidecar that carries everything
  and with one that carries only `smtProofs` and a gateway; the CLI's
  `--sidecar-out` is tested to keep the input's `smtProofs`.
- `did-btcr2-client`: `Client::resolve`'s documentation names SMT beacons as
  the third group of a round's beacon requests, after Singleton and CAS
  beacons, as the code already did.
- `did-btcr2`: a DID document with no beacon service or no
  `capabilityInvocation` entry resolves; it was refused as
  `INVALID_DID_DOCUMENT`. The spec lists both among the properties a DID
  document can optionally include (`did-btcr2/src/data-structures.md:64-71`).
  An update to a document with no `capabilityInvocation` entry is
  `INVALID_DID_UPDATE` (`did-btcr2/src/operations/resolve.md:262`), and a
  patch may now empty either list. A document with no beacon resolves without
  a beacon request round, so a `ResolverState::Requests` round always names a
  request. `did-btcr2-client`'s `create_external` accepts such a genesis. The
  `nonempty` dependency is removed.
- `CONFORMANCE.md`: a Partial status for a MUST the crate implements only in
  part, naming the missing clause; a Rejection column stating whether each
  Covered or Partial MUST prescribes a refusal and which cited tests assert
  its error; a statement that the matrix covers the `did-btcr2` crate; every
  Covered row re-cited to tests that fail when its requirement is broken; and
  the rows that describe a controller obligation or a Root Capability
  structure the crate never builds marked NotApplicable. The CAS rows
  `update-data-distribution.md:cas-retrieval-hash-verified` (from
  DeferredAggregation), `resolve.md:update-hash-compared-to-signal` and
  `data-structures.md:sidecar-maps-dids-to-update-hashes` are Covered, each
  citing unit tests and the driven CAS vectors;
  `beacons.md:resolvers-support-beacon-types` is Covered.
- `CONFORMANCE.md`: the resolver-side SMT rows (SMT Proof Verification, the
  optimized-SMT decoding rule, the SMT Proof member rows, one SMT Proof per SMT
  signal, and ignoring a proof whose `id` has non-zero pad bits) are Covered,
  each citing unit tests, the driven SMT vectors and mutations run on the
  current tree. `data-structures.md:cas-announcement-hashes-base64url` is
  renamed `data-structures.md:smt-proof-hashes-base64url` after its section.
  The DeferredAggregation status is renamed DeferredProducerSide: it holds
  the producer side, aggregation participants, the aggregation service and a
  producer of stored content (`update-data-distribution.md:ipfs-chunking`).
- `did-btcr2`: hashes are computed over the RFC 8785 canonical form
  (`serde_jcs` 0.2, up from 0.1): object members sort by UTF-16 code units,
  not by escaped UTF-8 bytes, and every number, integers included, is written
  in its ECMAScript form. The document size limit measures the same bytes.
- `did-btcr2`: a signed update or DID document holding an integer that no
  IEEE 754 double holds exactly (such as 2^53 + 1), at any depth, is refused
  as not I-JSON (RFC 8785 §3.1, §5): `INVALID_DID_UPDATE` from the update
  parser, which makes sidecar data
  carrying such an update fail to parse; `INVALID_DID_DOCUMENT` for a
  document, a sidecar genesis document included; and `INVALID_DID_UPDATE`
  from `Document::construct_signed_update`, before signing. The canonical form
  writes such an integer as the nearest double, so without the refusal two
  texts that differ only in it share a hash and a proof yet resolve to
  different documents. Decimal and exponent literals are still accepted and
  hashed as the double they round to.
- `did-btcr2`: text that repeats a member name inside an object is refused as
  not I-JSON (RFC 8785 §3.1, §5), since a parsed value keeps only the last
  occurrence: `INVALID_DID_UPDATE` from the update parser;
  `INVALID_DID_DOCUMENT` from the document parsers and after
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
- A beacon signal is read only from a transaction that spends from the Beacon
  Address (resolve.md:141). A payment to a beacon address, whatever its last
  output holds, no longer raises `MISSING_UPDATE_DATA` or moves
  `confirmations`.
- A driver must pass each history transaction with `prevout` on every input.
  A signal-shaped transaction that no supplied prevout ties to the beacon and
  that has an input other than a coinbase input without one is refused as
  `resolver::DriverError::MissingPrevout` rather than skipped, so a driver that
  strips prevouts gets an error instead of an older document. Other history
  entries, and signal-shaped ones that are unconfirmed, below the current
  block height or short of `minConf`, are skipped as before and not judged.
- `Update::build_unsigned` refuses a set of prevouts none of which is locked
  to the beacon address (`AnnounceError::NoBeaconInput`); an announcement
  funded entirely from elsewhere would not be a beacon signal.
- A history keyed by an address the resolver did not request in that round is
  `resolver::DriverError::UnrequestedBeaconHistory`. A driver that re-sends every
  beacon's history each round now fails; answer only the round's requests. The
  round's histories are read in document order, not map order.
- Announcements of the same `targetVersionId` in the same block are processed
  in txid order (the hex display byte order Esplora shows), then by beacon
  address. resolve.md:195 sorts by `targetVersionId` and block height only, so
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
  genesis document declaring one Beacon Address under two beacon types returns
  `UNSUPPORTED_BEACON` for `versionId=1` as it already did for later versions. Beacons added by the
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
- Resolution requires `ResolutionOptions::chain_tip_height`: without it,
  `Document::resolve` refuses as `INVALID_OPTIONS` before any request, after
  the `versionId`/`versionTime` and `esplora_url` checks. A missing tip used
  to stop the walk at the first confirmed signal. `None` remains the way to
  ask `did-btcr2-client` to fetch the tip.
- `didDocumentMetadata.confirmations` is REQUIRED (resolve.md:57) and present
  on every resolution: `DocumentMetadata.confirmations` is a `u32` (was
  `Option<u32>`), `0` when no update was applied, always serialized, and
  metadata without it does not deserialize. `DocumentMetadata::new` takes the
  count.
- `Document::resolve` returns a resolver for an `x1` DID whose sidecar has no
  genesis document; the resolver's first round asks the caller for it, and
  `NOT_FOUND` comes after the caller answers it not available
  (`InitialDocument::from_did` still returns `NOT_FOUND` at once, its detail
  now `no sidecar genesisDocument was supplied, so the Genesis Document cannot
  be established without retrieving it by genesis_bytes`). The resolver's
  detail reads `genesis_bytes=<hex>: the Genesis Document is in neither the
  sidecar nor the content the caller supplied`; both said the resolver had no
  CAS fetcher. For such a DID the `versionId`/`versionTime` conflict is reported
  once the genesis document is established, the order of the specification's
  steps, while `esplora_url` and `chain_tip_height` are still checked when
  the resolver is built. One result changes for callers of the library
  itself: such a DID with no `chain_tip_height` or no `esplora_url` is
  `INVALID_OPTIONS`, where it was `NOT_FOUND`. The client always supplies
  both, so the CLI and the HTTP binding are unaffected.
- `did-btcr2`: the detail of an `INVALID_DID` for a genesis document that does
  not match the DID's genesis hash reads `the genesisDocument does not match
  the DID's genesis hash: …` (it began `sidecar genesisDocument`), since the
  document may come from the sidecar or from the caller.
- `did-btcr2`: `resolver::DriverError`'s messages are written by hand rather
  than derived; their text is unchanged.
- Method-specific problem-details `type` URIs use
  `https://btcr2.dev/context/v1#…`, the same host as the document context.
- The external (`x1`) genesis document is hashed as shipped, then the
  `did:btcr2:_` placeholder is replaced by a literal text replacement
  (every occurrence, including inside longer strings).
- `did-btcr2`: the genesis placeholder is substituted on the genesis
  document's JCS (RFC 8785) text (resolve.md:101), on the one path the sidecar
  and content genesis documents share, so a number in an `x1` genesis
  document resolves, and is created, as the value JCS writes for it (`1.0`
  is the integer `1`, `1e2` is `100`). The sidecar path kept serde_json's
  spelling, so the same document resolved differently from the sidecar and
  from content.
- A document's `controller` may be a string or a set of strings, each a DID of
  any method.
- The two minted chain fixtures are re-minted with settled tips (six
  confirmations on the last announcement) and carry their announcements'
  blocks; their replay tests run under the default `minConf` and their
  `versionTime` probes run. The clean scenario's third update is announced
  from the beacon its second update added, so its replay exercises the
  mid-walk beacon re-scan on real transactions.
- The fixed title of `NOT_FOUND` (problem-details `title`) is now "The DID
  document was not found"; the genesis-retrieval or `versionId` reason stays
  in `detail`.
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
- The conformance suite runs against the regenerated test suite: 236 sets on
  regtest, mutinynet, signet and testnet4, including negative sets and
  `resolve/NN` resolution-option cases, replayed off fresh chain captures
  (168 vendor captures, each pinned to its set's `recordedTip`). The suite's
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
  such a genesis, both with `RESOURCE_LIMIT_EXCEEDED` before signing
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
- `did-btcr2`: a sidecar `genesisDocument` is checked against the DID's genesis
  hash before its structure (resolve.md:84 (ac458113) then :95), so any document
  whose hash is not the DID's genesis bytes is `INVALID_DID`. A genesis document
  whose hash matches but that is not a conformant DID document, or whose beacon
  `serviceEndpoint` is not a Beacon Address (:130), is `INVALID_DID_DOCUMENT`
  with the reason in the detail; it was an uncoded parse error (HTTP 500
  `INTERNAL_ERROR`).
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
- **Breaking:** `did-btcr2`: `Btcr2Error` is a struct holding an `ErrorCode`,
  the occurrence's own detail and an optional source, built through the
  per-code constructors; match on `code()`. Its fields are private, so outside
  the crate it is built only through those constructors. Its `Display` is the
  own detail only (it was `<Title>: <detail>`) and never the source's text, so
  a printer that walks `source()` shows each cause once; `problem_details()`
  joins the own detail and the cause chain, each cause after `": "`, into the
  wire `detail`.
- **Breaking:** `did-btcr2`: `Resolver::resolve` returns `Btcr2Error`. A driver
  precondition is an `INTERNAL_ERROR` whose source is a
  `resolver::DriverError`, read back with `Btcr2Error::driver_error`.
- **Breaking:** `did-btcr2`: `FromStr for Did`, `TryFrom<DidComponents> for
  Did`, `DidComponents::new`, `TryFrom<u8>` for `DidVersion` and `Network`,
  and `IdType::from_sha256_hash` return `Btcr2Error`: `INVALID_DID` with the
  parse failure as `source()`, or `METHOD_NOT_SUPPORTED` naming the method.
  The document parsers (`Document`, `InitialDocument`, `IntermediateDocument`)
  and the update parsers (`Update::from_json_string`, `from_json_value`)
  return `Btcr2Error` too. `SidecarData::from_json_value` returns `Btcr2Error`
  too, `INVALID_OPTIONS` with serde_json's error as the source, as
  `from_json_str` does; `json::first_repeats` returns `json::JsonSyntaxError`,
  an opaque error whose source is serde_json's (the HTTP binding still answers
  `INVALID_OPTIONS` without echoing the body's text).
- `did-btcr2`: `IdType::from_sha256_hash` refuses a slice that is not 32 bytes
  with the cause `invalid genesis bytes length: 31 (expected 32)`, as a
  parsed `x` identifier of the wrong length is refused, in place of
  `invalid hash length`, which gave no length. `IdType` is documented as the
  specification's genesis bytes (`key_or_hash`), typed by kind.
- `did-btcr2`: a `sourceHash` or `targetHash` that decodes to other than 32
  bytes is refused with the cause `invalid SHA256 hash: targetHash decodes
  to 31 bytes, not 32`. It printed `invalid SHA256 hash: targetHash`, the
  message of text that is not base64url, with no reason.
- `did-btcr2`: the `METHOD_NOT_SUPPORTED` detail is the sentence
  ``DID method `<method>` is not supported`` (it was the bare method name), so
  it reads on its own in a cause chain and in the problem-details `detail`;
  `Btcr2Error::method_not_supported` takes the method name.
- **Breaking:** `did-btcr2`: `Document::to_json_string` returns `String`;
  serializing a JSON value cannot fail.
- **Breaking:** `did-btcr2`: `Sha256Hash: TryFrom<Vec<u8>>` fails with
  `std::array::TryFromSliceError`.
- **Breaking:** `did-btcr2`: `key::Error`, `beacon::Error` and
  `MemberNameError` hold a dependency's error only as a boxed `source()`,
  never as a typed variant field (`key::Error::InvalidBytesForPublicKey` and
  `InvalidBytesForSecretKey`, `beacon::Error::AddressParse` and
  `MemberNameError::Syntax` carry a `Box<dyn Error + Send + Sync>`), and their
  messages name only their own fault: `MemberNameError::Syntax` prints `the
  text is not JSON`, and the serde_json message is its source.
- **Breaking:** `did-btcr2`: `Update::check_patch_operations` returns
  `PatchShapeError`.
- **Breaking:** `did-btcr2`: `SidecarData::new` takes
  `Option<Vec<CasAnnouncement>>` for `casUpdates`, and every `casUpdates`
  entry is judged when the sidecar is parsed: an entry that is not a CAS
  Announcement refuses the whole sidecar as `INVALID_OPTIONS` (it was carried
  unparsed), through `from_json_str` and `from_json_value` alike.
  `"casUpdates": null` still reads as absent.
- **Breaking:** `#[non_exhaustive]` on `ErrorCode`, `resolver::DriverError`,
  `AnnounceError`, `LimitBreach`, `EsploraUrlError`, `MemberNameError`,
  `PatchShapeError`, `key::Error` and `beacon::Error`, and
  on the HTTP binding's `Method` and `OptionsError`: a match outside the crate
  needs a wildcard arm. `ResolutionOptions`, `ResolutionResult` and
  `DocumentMetadata` are non-exhaustive too, so outside the crate a struct
  literal or `..Default::default()` no longer compiles: build
  `ResolutionOptions` with `Default::default()` and the other two with `new`,
  then assign fields.
- **Breaking:** `did-btcr2-client`: `Error` has one variant for every core
  failure, `Btcr2(Btcr2Error)`; `Error::spec_code` and `spec_code_in_chain`
  return `Option<ErrorCode>` (they returned the code's name as a `String`).
- **Breaking:** `did-btcr2-resolver-http`: `status_for` takes an `ErrorCode`
  (a method code answers the status of the DID Resolution code it refines; no
  status changes), `problem_response` takes a `&Btcr2Error` and an optional
  diagnostic, `map_client_error` returns `(Btcr2Error, Option<String>)`, and
  every `OptionsError` variant holds a `Btcr2Error`.
- Every error code's problem-details `type` and `title` strings are unchanged
  by the move to `ErrorCode`. Some `detail` texts changed: messages start lowercase, and a cause that used
  to be formatted into the detail is the error's `source()`, appended after
  `": "` when the wire detail is rendered. For example, a DID that does not
  parse reads `the DID is malformed: <reason>` (a checksum failure:
  `the DID is malformed: the method-specific-id does not decode as Bech32:
  <reason>`), an `esplora_url` refusal reads `esplora_url: <reason>` (was
  `esplora_url <reason>`), and a genesis document member fault reads
  `a member of the DID document is missing or malformed: <reason>`.
- `did-btcr2`: failures that carried no error code now carry one. A malformed
  DID document, a missing or malformed member, or a DID-valued member that is
  not a valid DID is `INVALID_DID_DOCUMENT` from `Document::from_json_value`
  and the other document parsers, with the identifier failure as `source()`;
  `INVALID_DID` is kept for a DID string or DID components supplied as the
  input. An update that does not parse (malformed JSON, a member of the wrong
  type, a `targetVersionId` that is not a positive integer) is
  `INVALID_DID_UPDATE`. Generating the initial document of a key-based DID on
  a network without a Bitcoin network is `INTERNAL_ERROR`. The HTTP binding's
  answers keep their `type` and
  status: every such failure it can reach was already coded, and only the
  `detail` changes.
- `did-btcr2`: an update the parser refuses as not I-JSON, for a repeated
  member name, or for a JSON Patch operation that is not an object now has the
  detail `the update is invalid: <reason>` (was `<reason>`), and the update
  parse failures that had no code are `INVALID_DID_UPDATE` in the same form
  (`the update is invalid: the update's JSON is malformed: <reason>`). Sidecar
  data holding a refused update fails to deserialize with that whole chain as
  its message.
- The messages of `did-btcr2`'s `AnnounceError` and of `did-btcr2-client`'s
  `Error` and `TransportError` start lowercase and carry no trailing period; a
  client variant that wraps another error no longer appends its text
  (`Error::InvalidEsploraUrl` prints `invalid Esplora base URL`, the reason is
  its source).
- `did-btcr2-cli`: a driver precondition prints `Code: INTERNAL_ERROR` (it
  printed no code); `create --intermediate-document` of a document that is not
  a conformant DID document prints `Code: INVALID_DID_DOCUMENT` (it printed no
  code); `--change` on a DID whose network has no Bitcoin network is refused as
  `--change cannot be checked: ...` with no code (it printed `INVALID_DID`).
- `did-btcr2-cli`: every error prints a one-line message with no trailing
  period on its `Error:` line: a DID that does not parse or names another
  method prints `invalid or unsupported DID`, and the argument, client, key and
  JSON failures print `invalid command-line arguments`, `the operation failed`,
  `the secret key could not be loaded` and `JSON (de)serialization failed`
  (they printed a capitalized description ending in a period). The refusal to
  announce while the `--sidecar` input holds an unprocessed update is one
  sentence and no longer cites the specification file.
  `did-btcr2-resolver-http`: an argument error prints `invalid command-line
  arguments`.
- `chain-capture`: a sidecar entry that does not parse as a signed update is
  refused with the parser's refusal as its cause, printed on the `Caused by:`
  lines (the message held only `the update is invalid`), and the fork mint's
  proof line and its refused re-relay line print the error code and detail, or
  every cause, instead of the client's own message alone.
- `chain-capture`: every error prints a one-line message of its own, minting
  errors included, pinned by a test per error type; the wrapper errors printed
  a capitalized description ending in a period (for example `the capture
  session failed`, which printed `The capture session failed.`), and the two
  fork-ordering refusals keep their recovery advice on one line. A minted
  capture that the fixture gate refuses prints `the minted capture was
  refused`; it printed that the minted sidecar could not be hashed, which
  blamed the sidecar when the fault was an endpoint body that does not parse or
  an announcement a missing prevout leaves undecided.
- `did-btcr2`: Multikey base58-btc is decoded and encoded with `bs58` 0.5 in
  place of `base58` 0.2. The text is decoded into a buffer that holds a
  prefix and a compressed key (35 bytes), so a longer payload is refused while
  it decodes and decoding takes time linear in the text. A payload of any
  length but 35 bytes is `key::Error::MultikeyPrefix`, as a shorter one was
  before.
- `did-btcr2`: `key::Error::MultikeyBase58` carries the new
  `key::Base58Error` (the character that is not a base58 digit and its offset
  in the Multikey, or a refusal the decoder adds in a later release) and
  returns it from `source()`. Its message quotes the character as an escaped Rust
  `char` literal, so a control or bidi character prints as its escape. It was a unit variant, so a pattern `MultikeyBase58`
  becomes `MultikeyBase58(_)`.
- `did-btcr2`: `resolver::EsploraUrlError::NotAUri` carries the URI parser's
  failure as its `source()`, the new opaque `resolver::UriError`, in place of
  the field `reason: String`, and its message names the URL only.
  `EsploraUrlError` no longer implements `Clone`, `PartialEq` or `Eq`.
- `did-btcr2`: `Beacon::id()` returns the new `beacon::ServiceId` instead of
  `&str`. A `ServiceId` holds the id as the document declares it (`as_str()`)
  and resolved against that document's DID (`Display`); two are equal when
  their resolved forms are, so a relative `#rel` from one DID's document does
  not equal `#rel` from another's. An id with a URI scheme of its own, such
  as `urn:uuid:…` or `https://…`, resolves to itself (RFC 3986 §5.2.2); so
  does such a verification method reference, which used to be resolved as a
  path under the DID. It has no public constructor: one
  comes only from a parsed document.
- `did-btcr2-client`: `Client::build_update_tx`, `Client::update` and
  `Client::deactivate` take the announcing beacon as a
  `&did_btcr2::beacon::ServiceId`, taken from a beacon of the document passed,
  instead of its index among the document's beacons. Ids are compared as
  resolved against the DID of the document that declared them, so a relative
  id from another DID's document names no beacon here. `Error::NoBeacon` is
  now `NoBeacon { id }` and names that id, and the new
  `Error::DuplicateBeacon { id }` refuses an id the document declares twice;
  both are raised before any request.
- `did-btcr2-cli`: `--help` and `--version` name the binary, `did-btcr2`,
  where they named the package, `did-btcr2-cli`, and both print to stdout
  (`--version` printed to stderr), ending in one newline with no blank line
  after the text. `--help` lists every flag each command
  accepts: `update --sidecar-out`, each of `deactivate`'s flags, and the
  `regtest` network were missing.
- `did-btcr2`: a DID document declaring a CAS beacon resolves; it was
  `UNSUPPORTED_BEACON`.
- **Breaking:** `did-btcr2`: `ErrorCode::MissingUpdateData` refines
  `InvalidOptions`, not `NotFound`. An update supplied by hash that is not
  JSON, repeats a member name, is not I-JSON or has another JSON Document Hash
  is `INVALID_DID_UPDATE`, not `INVALID_SIGNAL_DATA`; a CAS Announcement keeps
  `INVALID_SIGNAL_DATA` (did-btcr2#393).
- **Breaking:** `did-btcr2-resolver-http`: `MISSING_UPDATE_DATA` answers 400
  (it was 404, superseding the entry for did-btcr2#381 above), those update
  faults answer 500 (they were 400), and a content source that failed answers
  `INTERNAL_ERROR` with the fixed category "the content store could not be
  reached".
- `did-btcr2-client`: content over a bound fails the resolve as
  `RESOURCE_LIMIT_EXCEEDED` (503 in the HTTP binding), not as
  `Error::ContentSource`: bytes over 4 MiB for one object, or more than 64 MiB
  of content in one resolve. The detail names the bound applied: "content
  <cid> is larger than 4194304 bytes, the most this resolver fetches for one
  object" for bytes the client measured, "content <cid> is larger than <limit>
  bytes, the most the content source reads for one object" when the source
  reports `too_large`, and "the resolve fetched more than 67108864 bytes of
  content, the most this resolver fetches for one resolution" for the total.
  A source that fails any other way is still `Error::ContentSource`.
- **Breaking:** `did-btcr2-client`: `ContentSourceError::get_ref` returns
  `Option` (`None` for the too-large kind, which wraps no cause).
- `did-btcr2-client`: a client with no content source that skipped a content
  round attaches `NoCasEndpoint` to a `NOT_FOUND` or `MISSING_UPDATE_DATA`
  that follows, so the wire detail reads `<detail>: no CAS endpoint (IPFS
  gateway) is configured for network <name>`, the name in backticks. The code
  and status are unchanged, and any other failure is untouched.
- `chain-capture`: `cas-fetch` fetches through the client's `IpfsGateway`,
  so it sends `Accept: application/vnd.ipld.raw`, reads at most 4 MiB of an
  answer (through the pacing and recording transports too) and refuses a
  gateway URL with the client's reasons, as `the gateway URL is not usable`
  (fragments and URLs that are not `http` or `https` included). A 404 or 410
  is reported as `the gateway does not hold it (HTTP 404 or 410)`, and an
  answer over the read bound as `the gateway answered more than 4194304
  bytes`.
- `did-btcr2-resolver-http`: `--request-budget` counts IPFS gateway fetches as
  well as Esplora requests, and its help says so. `--bind`'s help notes that
  its default, `127.0.0.1:8080`, is also a local Kubo gateway's port.
- `did-btcr2-cli`: `--beacon P2PKH|P2WPKH|P2TR` (and the `P2WPKH` default) on
  a document whose only beacon of that address type is a CAS or SMT beacon is
  refused naming that beacon and its beacon type, before any funding request;
  it was `NoMatchingBeacon`. A Singleton beacon of the type is still
  preferred; of several CAS or SMT beacons of the type, the first in document
  order is the one named.
- `did-btcr2-resolver-http`: an Esplora answer over the client's bound answers
  500 `INTERNAL_ERROR` "the Bitcoin backend returned a response larger than
  this resolver reads" (was "the resolver failed internally").
- docs.rs builds the crate with default features (no longer `all-features`),
  so test-only items never appear in its documentation.
- **Breaking:** `did-btcr2`: `SidecarData::new` takes
  `smt_proofs: Option<Vec<SmtProof>>` (was `Option<Vec<Value>>`), and
  `sidecar.smtProofs` is parsed when the sidecar is read, through
  `from_json_str` and `from_json_value` alike, into a lookup table keyed by
  each proof's decoded `id`. A malformed proof refuses the whole sidecar as
  `INVALID_OPTIONS`, as a malformed `casUpdates` entry does (it was carried
  unparsed); a proof whose `id` has non-zero pad bits is ignored by the
  resolver and kept, so `update`/`deactivate --sidecar-out` write it back.
  `"smtProofs": null` still reads as absent. `did-btcr2-cli`'s `update` and
  `deactivate` now refuse a `--sidecar` file holding a malformed SMT Proof,
  since they parse it as sidecar data.
- The fixed title of `UNSUPPORTED_BEACON` (problem-details `title`) is now
  "The DID document declares a beacon this resolver does not resolve" (was
  "Not yet implemented"). Its only producer is a document declaring one Beacon
  Address under two beacon types, which the resolver refuses because the
  specification does not say which type reads that address's signals, not
  because support is pending.

### Deprecated

### Removed

- `did-btcr2-client`: `Error::DuplicateBeacon`. It refused a service id the
  document declares twice, and such a document no longer parses.
- `did-btcr2-resolver-http`: `OptionsError::InvalidUpdate`: its one use, a
  sidecar update nested past the document depth bound, is
  `OptionsError::Invalid`.
- `did-btcr2`: `ErrorCode::InvalidUpdateProof` (`INVALID_UPDATE_PROOF`, a code
  of an earlier version of the did:btcr2 specification) and
  `Btcr2Error::invalid_update_proof`. A cryptosuite verification failure is
  `PROOF_VERIFICATION_ERROR`, built with `Btcr2Error::proof_verification_error`;
  a resolve still reports a failed update proof as `INVALID_DID_UPDATE`.
- `did-btcr2`: the variants of `Btcr2Error` (it is a struct; match on
  `code()`), and `Btcr2Error::title()` (use `code().title()`).
- `did-btcr2`: `resolver::Error`, with its `Btcr2Error` pass-through,
  `UnconfirmedBeaconTx` and the two late-publishing sentinels
  `UpdateHashMismatch` and `LatePublishingError`. Its driver preconditions are
  `resolver::DriverError`.
- `did-btcr2`: the `UpdateError` re-export and the public `document::Error`
  and `identifier::Error`, with the JSON-member and canonicalization errors
  their variants carried. They are internal; a `Btcr2Error` reaches them as
  `source()`.
- `did-btcr2`: the `ProblemDetails` trait (use `Btcr2Error::problem_details`).
- `did-btcr2`: `ErrorCode::InvalidSidecarData` (`INVALID_SIDECAR_DATA`) and
  `Btcr2Error::invalid_sidecar_data`: the did:btcr2 specification no longer
  defines the code and nothing raised it; malformed sidecar data is
  `INVALID_OPTIONS` (did-btcr2/src/operations/resolve.md:76).
- `did-btcr2`: `from_file` and `to_file` on `Document`, `InitialDocument`,
  `IntermediateDocument` and `Update`. The core does no file I/O: read the
  file and parse the text.
- `did-btcr2`: `TryFrom<Network> for esploda::bitcoin::Network` (use
  `Network::bitcoin_network`), `TryFrom<&DecodedResult> for IdType`, and
  `beacon::Error::IdentifierParse` (see `NoBitcoinNetwork`).
- `did-btcr2-client`: the `Core`, `Resolver` and `Identifier` variants of
  `Error`; every core failure is `Error::Btcr2`.
- `did-btcr2-client`: `Error::UnknownBeaconType`, which nothing raised once
  the CLI stopped mapping a beacon type to an index.
- `did-btcr2-resolver-http`: `Problem` (the binding builds a `Btcr2Error` for
  each of its own codes) and `OptionsError::details` (use `error()`).
- The `smt-sim` benchmark crate (its history stays at the `archive/smt-sim`
  tag).
- The conformance harness's stale-update-context and unanchored
  (`pending.json`) skip reasons, its `scenario.json` delivery cross-check, and
  its number-tolerant `versionId` read; the corpus they served is gone.
- The `old-spec-fixtures` Cargo feature and the legacy test it gated: the
  test could not run (its asserts did not match the file it read), and the
  operation-vector tests cover what it covered.

### Fixed

- `did-btcr2`: a resolve asks for no content behind a signal whose sidecar data
  already fails it, whatever the beacon type. A Singleton, CAS or SMT signal
  that names a sidecar update refused when it is announced now ends the first
  content round, as an SMT signal without a verifying proof did, so a content
  source that is down does not hide its `INVALID_DID_UPDATE`.
- `did-btcr2`: a conflicting duplicate of the deactivating update is
  `LATE_PUBLISHING` (resolve.md:190, did-btcr2#422). Once the document is
  deactivated the resolver drops the updates for later versions and keeps
  processing the rest, so a different update for the deactivated version
  reaches Confirm Duplicate Update; it used to stop at the deactivated
  document and resolve it. A matching duplicate still resolves deactivated,
  and a later update is still never applied: it is dropped before it is
  judged, adds no beacon to scan and, in a pool entered after the
  deactivation, needs no block.
- `did-btcr2`: a `did:btcr2` whose method-specific-id carries a Bech32
  (BIP173) checksum no longer parses; it fails as `INVALID_DID`. Only Bech32m
  (BIP350) is accepted (did-btcr2 algorithms.md:60). The decoder accepted both
  checksum constants, so one payload had two strings that parsed as the same
  DID.
- `did-btcr2-client`: `build_update_tx`, and through it `update` and
  `deactivate`, refuse a beacon that is not a Singleton beacon with the new
  `Error::UnsupportedBeacon`, which names the service id and the beacon type
  and says announcing on a CAS or SMT beacon needs an Aggregation Service
  (did-btcr2/src/terminology.md:26-30), before any request. They built a
  Singleton beacon signal on whatever beacon sat at the index, so a CAS or SMT
  beacon would have been spent from and announced to with a signal no
  resolver reads as the DID's update (did-btcr2 update.md:135). The CLI's
  `update --beacon` and `deactivate --beacon` print the refusal, with no code,
  before any funding request or broadcast (the CLI resolves the DID first and
  selects the beacon from that document). `UnsupportedBeacon` is a new
  variant, so an exhaustive `match` on `did_btcr2_client::Error` needs an arm
  for it.
- `did-btcr2-cli`: `update --beacon` and `deactivate --beacon` select the
  beacon from the resolved document. An address type (`P2PKH`, `P2WPKH`,
  `P2TR`) names the one Singleton beacon whose address has that type, and a
  service id (`#initialP2WPKH` or the full DID URL) names that service. The
  type used to map to a fixed position in the genesis beacon order, so after
  an update that added, removed or reordered beacon services the CLI could
  announce on another beacon. A request that matches two beacons is refused
  with every matching id listed, once per service, in a form `--beacon`
  accepts; an id the document declares more than once is listed more than
  once and names none of its beacons. One that matches nothing is refused. The refusals quote
  the value and the ids as escaped string literals. Without the flag
  the type is `P2WPKH`, and the refusals say the value was the default.
- `did-btcr2`: when a dependent enables serde_json's `arbitrary_precision`
  feature, a number with no finite double value (such as `1e400`) in a signed
  update, sidecar data or a DID document is refused as not I-JSON
  (`INVALID_DID_UPDATE`, `INVALID_DID_DOCUMENT`, or `INVALID_OPTIONS` for a
  sidecar `genesisDocument`) instead of panicking when it is hashed.
  `limits::jcs_len` and `limits::check_document` measure such a number by its
  literal.
- `did-btcr2`: an update whose JSON Patch carries an operation that is not a
  JSON object is refused as `INVALID_DID_UPDATE`, whose source, a
  `PatchShapeError`, names its index. The JSON Patch parser also read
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
  recognizes (a client `Error` or a `Btcr2Error`), as the HTTP binding does,
  so a recognized error without a code no longer reports the code of its
  source.
- `did-btcr2`: `limits::check_document` checks a container's size before
  it queues the container's elements, so refusing a huge in-memory value no
  longer costs memory in proportion to it, as its documentation promised.
- `did-btcr2`: a skipped version (a gap in `targetVersionId`) is reported as
  `LATE_PUBLISHING`, the same code as a conflicting duplicate, with both
  version ids in the detail (`found targetVersionId 3 while the current
  versionId is 1`, where it was `late publishing detected at update sort
  step`); it was a separate `resolver::Error` value.
- `did-btcr2`: a spec error raised from another error's failure keeps that
  error in its `source()` chain where its text used to be flattened into the
  detail, and where it used to be dropped: applying a JSON Patch operation
  (the failure kind is the source; the operation and the path stay in the own
  detail, and the wire `detail` is unchanged), assembling a signed update,
  decoding a `proofValue`, decoding a base64url hash member of an update,
  reading a `targetVersionId` that is not a positive integer, indexing the
  update hash history past the host's `usize`, decoding the base58 of the
  `publicKeyMultibase` an update proof invokes, and parsing an
  `esplora_url`. Two failures keep no cause: a BIP340 signature that does not
  verify, on purpose, because secp256k1 reports every failure, a valid
  signature under another key included, as a malformed signature; and a hash
  of the wrong length, where the length is the whole failure.
- Eight error messages no longer print their cause twice, once in their own
  text and again as `source()`: the identifier's Bech32 failure, the client's
  `InvalidEsploraUrl`, the CLI's two I/O errors, and chain-capture's three I/O
  errors and its sidecar error. The CLI's note that a broadcast succeeded but
  its `--sidecar-out` file could not be written no longer repeats the error; the
  reason is printed once, as the `Caused by:` line of the error that follows.
- `did-btcr2`: `PublicKeyExt::from_multikey` no longer panics on base58 text
  with a long run of leading `1`s, such as `z` followed by 133 `1`s. The
  `base58` 0.2 decoder it used underflowed a slice bound there, so a DID
  document carrying such a `publicKeyMultibase` panicked resolution as soon as
  an update proof invoked that verification method, before any signature was
  checked. The text is now refused as `key::Error::MultikeyPrefix`: it
  decodes to more bytes than a compressed key Multikey holds.
- `did-btcr2-cli`: `deactivate --patch` is refused as an unknown argument; it
  was accepted and ignored.
- `did-btcr2-cli` and `did-btcr2-resolver-http`: a refused URL flag value, an
  unrecognized argument that looks like a URL, a refused `<network>=<url>`
  entry and an unknown CLI command no longer print as onlyargs'
  ``Missing required argument `…` `` for an argument that was given. Each is a
  typed error of its binary that names the flag, with the URL rule's reason as
  its `Caused by:` line, e.g. `Error: --ipfs-gateway <url> is refused` /
  `Caused by: the IPFS gateway URL carries a query string; pass the gateway's
  base URL alone`. An `--esplora-url` value that is not UTF-8 is refused
  without being quoted, as an `--ipfs-gateway` one already was.
- `chain-capture`: argument refusals are typed errors with their own
  messages; an argument that was given no longer reports as "Missing required
  argument".
- A DID document whose service `type` is a set of strings naming no beacon
  type is accepted, the service kept and ignored like any non-beacon service
  (CID 1.0 §2.1.4); a set naming a beacon type is `INVALID_DID_DOCUMENT`
  (`INVALID_DID_UPDATE` through an update): a beacon service's `type` is a
  single string.
- A DID document's `@context` must begin with `https://www.w3.org/ns/did/v1.1`
  and include `https://btcr2.dev/context/v1` (DID Core 1.1 §JSON-LD,
  data-structures.md:59-61); an embedded context map is accepted. A document
  that breaks this is `INVALID_DID_DOCUMENT` (`INVALID_DID_UPDATE` through an
  update).
- A genesis document, update or CAS Announcement fetched by hash, and sidecar
  text, nested past the 64-level document bound get the bound's code at any
  depth; past serde_json's own limit (127) they used to fail as "not JSON"
  with another code (`INVALID_DID` for a fetched genesis document,
  `INVALID_OPTIONS` for a sidecar). For text with a single fault the code at
  depth 65-127 is unchanged. The depth breach now wins over every other fault
  of the same text: sidecar text with a sidecar fault and a too-deep
  `genesisDocument` is `INVALID_DID_DOCUMENT`, no longer `INVALID_OPTIONS`.
  An unreferenced sidecar `updates` entry nested past the bound, and an update
  with a deep unknown member, now fail the resolution with
  `INVALID_DID_UPDATE`; before, they were never checked.
- `did-btcr2-resolver-http`: a `POST` body nested past the document depth
  bound is answered with the core's code at any depth (`INVALID_DID_DOCUMENT`
  under `sidecar.genesisDocument`, `INVALID_DID_UPDATE` under
  `sidecar.updates`, else `INVALID_OPTIONS`); once the body nested past 127
  levels (a genesis document from depth 126, an update's document from depth
  122) it used to be `INVALID_OPTIONS` "not valid JSON". For a body with a
  single fault nested 65-127 levels deep the code is unchanged, except as
  below. The depth refusal now wins over every
  other fault of the body: a request with a bad `versionId` and a too-deep
  `sidecar.genesisDocument` answers 500 `INVALID_DID_DOCUMENT`, no longer 400
  `INVALID_OPTIONS`. An unreferenced sidecar `updates` entry nested past the
  bound, and an update with a deep unknown member, now fail the resolution
  with 500 `INVALID_DID_UPDATE`.
- `did-btcr2-cli`: a `--patch` or `--intermediate-document` file nested past
  the document depth bound prints `Code: INVALID_DID_UPDATE` or
  `Code: INVALID_DID_DOCUMENT` at any depth; past 127 levels it used to be a
  JSON error with no code. The depth refusal comes first, so a `--patch` both
  that deep and otherwise malformed (a repeated member name, an operation
  written as an array) prints `INVALID_DID_UPDATE`, not that fault's
  codeless refusal.
- `did-btcr2-cli`: a `--sidecar` or `--patch` file nested past the document
  depth bound prints its depth code (`INVALID_DID_DOCUMENT` under
  `genesisDocument`, `INVALID_DID_UPDATE` under `updates` or in a patch) even
  when it is not UTF-8; the UTF-8 check came first and printed
  `INVALID_OPTIONS` for a sidecar and an I/O error with no code for a patch.
  A `--patch` file that is not UTF-8 is now refused as not JSON
  (`--patch is not JSON: it is not UTF-8 text`), no longer as an I/O error.
- `chain-capture`: the arguments after a leading `--` are kept;
  `chain-capture -- capture …` failed as if no command were given.

### Security

- `did-btcr2-cli` and `did-btcr2-resolver-http`: an unrecognized argument that
  looks like a URL (`--ipfs-gateway=<url>`, `--esplora-url=<url>` or a stray
  URL) is refused without echoing it, since it may carry a credential.
- `did-btcr2-cli` and `did-btcr2-resolver-http`: a refused `--esplora-url`
  names the flag and the reason, never the URL, as a refused `--ipfs-gateway`
  does; the core's refusal quoted the URL, credential included. The binding
  no longer quotes an `--esplora-url` entry it refuses as malformed or as
  naming an unknown network. `did-btcr2-client` adds the rule both use,
  `esplora_base_url_without_echo`, and its error, `EsploraUrlRefusal`.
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
- `did-btcr2-client`: `UreqTransport::execute` reads at most
  `MAX_ESPLORA_BODY_BYTES` (64 MiB) of decoded bytes from any Esplora answer
  and fails with `TransportError::BodyTooLarge` past it; before, ureq's 10 MiB
  limit counted compressed bytes, so a gzip answer could decode to far more.
- `chain-capture`: an unrecognized argument is refused naming only its flag
  part, so a joined `--flag=value` (`--gateway=https://user:secret@…`,
  `--bitcoind-auth=u:p`) or a stray URL is never echoed to stderr; a `--fee`
  value that is not a number (`mint --fee --bitcoind-auth=u:p`) is refused
  naming only the flag; a non-UTF-8 value of any flag is refused without echo.
- `chain-capture`: `capture` and `mint` refuse an `--esplora-url` or
  `--bitcoind-url` that carries a userinfo component or a query string while
  parsing, before the session line would print it (the node credential goes in
  `--bitcoind-auth-file`); a value that starts with `-` is refused naming only
  its flag, so a flag given without its value no longer takes the next argument
  (`--network --bitcoind-auth=u:p`, `--key-file --bitcoind-auth=u:p`) and
  prints it, for value and path flags alike (a file whose name starts with `-`
  is given as `./-name`); an unknown single-dash argument longer than `-x`
  (`-pS3cret`) is refused without being named.
- `chain-capture`: an endpoint URL (`--esplora-url`, `--bitcoind-url`,
  `cas-fetch --gateway`) with an `@` or a `?` anywhere is refused while
  parsing, so a password holding `/` or `#`, which ends the authority before
  its `@`, is no longer printed in the session line or recorded in a fixture
  (the refusal says the `@` is after the host rather than calling it a userinfo
  component; a `?` there was already refused as a query string); `--network`
  (in every subcommand), `--vector` and `--scenario` are refused while parsing
  when they carry a userinfo component, a query string or an `@` anywhere,
  since no network, vector id or scenario holds one (`regtest/user:pass@host`
  passed the old check). Only a scheme at the start of a value is stripped
  before it is screened: a value with no scheme and a `://` later in it, in a
  query string or after a credential, passed every screen and was printed
  (`--esplora-url 'u:s3cret@host/api?k=a://b'`,
  `--scenario 'clean?token=s3cret&r=a://b'`, and `cas-fetch --out` likewise).
  The session line and the credential-file refusals report
  `--bitcoind-auth-file` without its value, and the session line and the
  unusable-key refusal no longer name `--key-file` (`--key-file names an
  unusable secret key file: …`), so a credential or the minting key typed
  where its path belongs is never printed; a parsed command's `Debug` shows
  those two paths and `--bitcoind-auth` as `<set>` or `<unset>`. Path values
  (`--suite-root`, `--out` outside `cas-fetch`, `--blocks`, `--key-file`,
  `--state-file`) are still refused only when they start with `-`: a file name
  may hold `@` or `?`, and a secret typed in place of a path has no shape a
  screen could tell from one.
