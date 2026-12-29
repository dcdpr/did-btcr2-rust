//! The four-operation facade `Client`.
//!
//! Composes the sans-I/O core with the injected [`BtcTransport`](crate::transport::BtcTransport)
//! seam and an optional [`ContentSource`](crate::content::ContentSource).
//! `create` (no I/O), `resolve` (drives the resolver FSM through the
//! transport, and fetches the content the sidecar lacks through the content
//! source), and `update`/`deactivate` (construct → fund → announce →
//! broadcast, split into a build half [`Client::build_update_tx`] and a broadcast
//! half so a `--dry-run` / offline path can stop after build).

use std::collections::HashMap;
use std::num::{NonZeroU64, NonZeroUsize};

use did_btcr2::beacon::{BeaconType, ServiceId};
use did_btcr2::cid::Cid;
use did_btcr2::document::{
    Document, InitialDocument, IntermediateDocument, ResolutionOptions, ResolutionResult,
};
use did_btcr2::error::{Btcr2Error, ErrorCode};
use did_btcr2::identifier::{Did, DidComponents, DidVersion, IdType, Network};
use did_btcr2::key::PublicKey;
use did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES;
use did_btcr2::resolver::ResolverState;
use did_btcr2::{SignedBeaconTx, Update};
use esploda::bitcoin::address::NetworkUnchecked;
use esploda::bitcoin::{Address, Txid};
use esploda::esplora::Transaction;
use json_patch::Patch;
use secp256k1::SecretKey;

use crate::content::{ContentSource, NoContentSource};
use crate::error::{Error, NoCasEndpoint, TransportError};
use crate::esplora;
use crate::funding::{self, Fee};
use crate::signing::sign_beacon_tx;
use crate::transport::BtcTransport;
use crate::url::{network_base_url, network_from_name, network_name, resolve_base_url};

/// Upstream requests one [`Client::resolve`] may make by default: the
/// chain-tip fetch, every address-history page, every block request and
/// every content fetch each count one. A typical resolve makes a handful.
pub const DEFAULT_REQUEST_BUDGET: NonZeroUsize = match NonZeroUsize::new(1000) {
    Some(n) => n,
    None => panic!("the default request budget is non-zero"),
};

/// Content bytes one [`Client::resolve`] may fetch in total: 64 MiB. Each
/// answer is held until the resolver takes the round, and only the request
/// budget bounds how many answers there are, so without this cap a resolve
/// could hold the budget times the per-object bound (4 MiB,
/// [`MAX_ANNOUNCEMENT_BYTES`](did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES)).
/// The specification names no number; this is this resolver's own limit.
/// Past it the resolve fails as `RESOURCE_LIMIT_EXCEEDED`.
pub const MAX_CONTENT_BYTES_PER_RESOLVE: usize = 64 * 1024 * 1024;

/// The `did:btcr2` client facade.
///
/// Holds the Esplora base URL, an injected [`BtcTransport`], an optional
/// [`ContentSource`] (none by default) and the per-resolve request budget. The
/// transport is a type parameter so a production
/// [`UreqTransport`](crate::transport::UreqTransport) and an in-process fake
/// share one code path; the content source is one for the same reason.
pub struct Client<T: BtcTransport, C: ContentSource = NoContentSource> {
    base_url: String,
    transport: T,
    content_source: Option<C>,
    request_budget: NonZeroUsize,
    /// The content bytes one resolve may fetch: always
    /// [`MAX_CONTENT_BYTES_PER_RESOLVE`] outside this module's tests.
    content_byte_cap: usize,
}

impl<T: BtcTransport> Client<T> {
    /// Create a client against an explicit Esplora base URL, with the
    /// [`DEFAULT_REQUEST_BUDGET`].
    ///
    /// Infallible, because [`Client::create`] and [`Client::create_external`]
    /// make no request and need no endpoint (regtest has no default one).
    /// The URL is checked by [`did_btcr2::resolver::esplora_base_url`] before
    /// any request is formed from it: [`Client::resolve`],
    /// [`Client::build_update_tx`] and [`Client::broadcast`] fail with
    /// [`Error::InvalidEsploraUrl`] on a URL that rule refuses, before any
    /// transport call. [`Client::build_update_tx`] likewise refuses, before any
    /// transport call, a beacon id the document does not declare
    /// ([`Error::NoBeacon`]), one it declares twice
    /// ([`Error::DuplicateBeacon`]) and a beacon that is not a Singleton beacon
    /// ([`Error::UnsupportedBeacon`]). [`Client::with_network`] and
    /// [`Client::for_did`] check the URL at construction.
    pub fn new(base_url: String, transport: T) -> Self {
        Self {
            base_url,
            transport,
            content_source: None,
            request_budget: DEFAULT_REQUEST_BUDGET,
            content_byte_cap: MAX_CONTENT_BYTES_PER_RESOLVE,
        }
    }

    /// Create a client by selecting the Esplora base URL from a network name,
    /// with an optional `--esplora-url` override (see
    /// [`resolve_base_url`](crate::resolve_base_url)).
    pub fn with_network(
        network: &str,
        esplora_url: Option<String>,
        transport: T,
    ) -> Result<Self, Error> {
        let base_url = resolve_base_url(Some(network), esplora_url)?;
        Ok(Self::new(base_url, transport))
    }

    /// Create a client for operating on `did`.
    ///
    /// The Esplora endpoint follows the network the DID is anchored to
    /// (`did.components().network()`); `network_override` (the CLI's
    /// `--network`) may only confirm that network — a different name is
    /// [`Error::NetworkMismatch`], an unrecognized one [`Error::UnknownNetwork`].
    /// An explicit `esplora_url` is checked by
    /// [`did_btcr2::resolver::esplora_base_url`] ([`Error::InvalidEsploraUrl`]
    /// when refused, trailing slashes trimmed) and is NOT checked against the
    /// DID: a URL does not name a chain. Without
    /// one, a DID on regtest or a custom network is
    /// [`Error::NoDefaultEndpoint`].
    pub fn for_did(
        did: &Did,
        network_override: Option<&str>,
        esplora_url: Option<String>,
        transport: T,
    ) -> Result<Self, Error> {
        let did_network = did.components().network();
        if let Some(flag) = network_override
            && network_from_name(flag)? != did_network
        {
            return Err(Error::NetworkMismatch {
                flag: flag.to_string(),
                did_network: network_name(did_network).to_string(),
            });
        }
        if esplora_url.is_some() {
            // `resolve_base_url` with no network only checks the URL; the
            // network default it would otherwise apply is never reached.
            return Ok(Self::new(resolve_base_url(None, esplora_url)?, transport));
        }
        let name = network_name(did_network);
        match network_base_url(name) {
            Some(url) => Ok(Self::new(url.to_string(), transport)),
            None => Err(Error::NoDefaultEndpoint(name)),
        }
    }
}

impl<T: BtcTransport, C: ContentSource> Client<T, C> {
    /// Set the per-resolve request budget (default [`DEFAULT_REQUEST_BUDGET`]).
    ///
    /// It is operational policy: a resolve that needs more upstream requests
    /// fails with `RESOURCE_LIMIT_EXCEEDED`; it never changes which document a
    /// successful resolve returns. It bounds one resolve, not the total
    /// traffic of many.
    pub fn with_request_budget(mut self, budget: NonZeroUsize) -> Self {
        self.request_budget = budget;
        self
    }

    /// Fetch the content the sidecar lacks (a genesis document, or a signed
    /// update the resolver asks for by hash) from `source`, by its CID. A
    /// fetch `source` answers with nothing is content that is not available;
    /// content over a bound fails the resolve as `RESOURCE_LIMIT_EXCEEDED`
    /// (see [`Client::resolve`]); any other failed fetch fails it as
    /// [`Error::ContentSource`]. Replaces any source set before.
    pub fn with_content_source<D: ContentSource>(self, source: D) -> Client<T, D> {
        self.with_optional_content_source(Some(source))
    }

    /// As [`Client::with_content_source`], for a caller that decides at run
    /// time whether it has a source: `None` is a client with no content
    /// source, which answers every content request not available and, when
    /// that is why a resolve fails, says no CAS endpoint is configured (see
    /// [`Client::resolve`]). Replaces any source set before.
    pub fn with_optional_content_source<D: ContentSource>(self, source: Option<D>) -> Client<T, D> {
        Client {
            base_url: self.base_url,
            transport: self.transport,
            content_source: source,
            request_budget: self.request_budget,
            content_byte_cap: self.content_byte_cap,
        }
    }

    /// Lower the per-resolve content cap, so a test can reach it with small
    /// content. Not public: the cap is not configurable.
    #[cfg(test)]
    pub(crate) fn with_content_byte_cap(mut self, cap: usize) -> Self {
        self.content_byte_cap = cap;
        self
    }

    /// The per-resolve request budget.
    pub fn request_budget(&self) -> NonZeroUsize {
        self.request_budget
    }

    /// The Esplora base URL, checked by the core's rule. Every request the
    /// client forms starts from this, so none is built from an unchecked base.
    fn checked_base_url(&self) -> Result<String, Error> {
        Ok(did_btcr2::resolver::esplora_base_url(&self.base_url)?)
    }

    /// Create a key-based singleton DID document from a public key.
    ///
    /// This is pure composition over the sans-I/O core — it makes ZERO transport
    /// calls. It takes `&self` only to keep the facade's entry surface
    /// uniform; no field is read. The DID is fixed to version 1
    /// ([`DidVersion::One`]) per the spec.
    pub fn create(&self, public_key: &PublicKey, network: Network) -> Result<Document, Error> {
        let id_type = IdType::from(*public_key);
        let components = DidComponents::new(DidVersion::One, network, id_type)?;
        let did = Did::try_from(components)?;
        let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())?;
        Ok(Document::from(initial))
    }

    /// Create an external (`x1`) DID + initial document from an externally-authored
    /// intermediate document.
    ///
    /// Pure composition over the sans-I/O core — it makes ZERO transport calls,
    /// and takes `&self` only to keep the facade's entry surface uniform with
    /// [`Client::create`]; no field is read. The DID is fixed to version 1
    /// ([`DidVersion::One`]) per the spec.
    ///
    /// Returns a typed error (not a panic) when the externally-authored
    /// intermediate document is not conformant as an initial document, or is
    /// past the size or nesting bound in `did_btcr2::limits`, which resolution
    /// would reject as `INVALID_DID_DOCUMENT`. An empty or absent `service` or
    /// `capabilityInvocation` is conformant: the DID is created and resolves,
    /// but it cannot be updated.
    ///
    /// Also refuses, as `RESOURCE_LIMIT_EXCEEDED`, a genesis declaring more
    /// than `did_btcr2::resolver::MAX_BEACONS` beacons: the method allows any
    /// number, but this implementation's resolver would not resolve the DID.
    ///
    /// The resulting `x1` DID is NOT deterministically resolvable: resolving it
    /// requires the genesis (intermediate) document, as sidecar data
    /// (`resolve --sidecar <file>`) or from the client's content source.
    pub fn create_external(
        &self,
        intermediate_document: IntermediateDocument,
        network: Network,
    ) -> Result<(Did, Document), Error> {
        let (did, initial) = InitialDocument::from_external_intermediate(
            intermediate_document,
            Some(DidVersion::One),
            Some(network),
        )?;
        Ok((did, Document::from(initial)))
    }

    /// Resolve a `did:btcr2` identifier to the spec resolution triple.
    ///
    /// Fetches the chain-tip height unless the caller pinned one (a hard,
    /// propagated fetch: the core refuses a resolution without a tip as
    /// `INVALID_OPTIONS`), then drives the
    /// sans-I/O resolver FSM to completion, issuing each beacon request —
    /// and, when an update's proof carries `expires`, each block request —
    /// through the injected transport, and fetching each content request (a
    /// genesis document, a CAS Announcement or an update the sidecar lacks)
    /// through the content source, when the client has one. A round's beacon
    /// requests are made Singleton beacons first, then CAS beacons, then SMT
    /// beacons, each group in document order, so the requests a resolve makes
    /// do not depend on the order a hash map iterates in.
    ///
    /// Every upstream call it makes — the chain-tip fetch, each page of each
    /// beacon address's history, each block request, each content fetch —
    /// spends one request from the
    /// [request budget](Client::with_request_budget). The call that would
    /// exceed it is not made; the resolve fails with
    /// [`ErrorCode::ResourceLimitExceeded`](did_btcr2::error::ErrorCode::ResourceLimitExceeded)
    /// (`RESOURCE_LIMIT_EXCEEDED`), whose detail names the budget.
    ///
    /// Content has two more limits, each `RESOURCE_LIMIT_EXCEEDED` with a
    /// detail naming the CID or the cap: one object longer than
    /// [`MAX_ANNOUNCEMENT_BYTES`](did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES)
    /// (4 MiB), or a smaller bound the source itself reports
    /// ([`ContentSourceError::too_large`](crate::ContentSourceError::too_large)),
    /// and more than [`MAX_CONTENT_BYTES_PER_RESOLVE`] in total. A content
    /// source that fails any other way fails the resolve as
    /// [`Error::ContentSource`], with no specification code.
    ///
    /// A client with no content source answers every content request not
    /// available. When it skipped such a request and the resolve then fails
    /// `MISSING_GENESIS_DOCUMENT` or `MISSING_UPDATE_DATA`, the error carries a
    /// [`NoCasEndpoint`] cause naming the DID's network; its code and detail
    /// are unchanged, and its problem-details `detail` ends with the cause.
    pub fn resolve(
        &self,
        did: &Did,
        mut opts: ResolutionOptions,
    ) -> Result<ResolutionResult, Error> {
        let base_url = self.checked_base_url()?;
        let mut budget = esplora::RequestBudget::new(self.request_budget);
        // Chain-tip GET, only when the caller did not pin one: a pinned tip is
        // what makes a capture's `confirmations` reproducible, and fetching a
        // value that would then be discarded would still fail the whole
        // resolve on an endpoint that cannot answer it.
        if opts.chain_tip_height.is_none() {
            opts.chain_tip_height = Some(esplora::chain_tip_height(
                &self.transport,
                &base_url,
                &mut budget,
            )?);
        }
        if opts.esplora_url.is_none() {
            opts.esplora_url = Some(base_url);
        }

        // Drive the sans-I/O resolver FSM. The core returns the beacon requests
        // to issue; the facade runs them through the transport and feeds the
        // typed responses back.
        let mut fsm = Document::resolve(did, opts)?;
        let mut tally = ContentTally::new(self.content_byte_cap);
        let mut skipped_round = false;
        let result = loop {
            match fsm
                .resolve()
                .map_err(|e| missing_endpoint_cause(e, skipped_round, did))?
            {
                ResolverState::Requests(next_state, beacons) => {
                    // Each request is one beacon address; the core expects the
                    // address's COMPLETE confirmed history back, which Esplora
                    // serves a page at a time. Paging is the facade's job
                    // because the page size is Esplora's, not the spec's.
                    // Each history is fed back under the address the request
                    // path names: the core attributes every signal to the
                    // beacon whose history it was found in, and only the
                    // driver knows which history answered which request.
                    // The groups are taken in a fixed order, not the map's.
                    let mut groups: Vec<_> = beacons.into_iter().collect();
                    groups.sort_by_key(|(beacon_type, _)| request_group_rank(*beacon_type));
                    let mut responses: HashMap<String, Vec<Transaction>> = HashMap::new();
                    for req in groups.into_iter().flat_map(|(_, reqs)| reqs) {
                        let address = address_segment(req.uri().path())?.to_string();
                        // Only the beacon's script is compared, so the
                        // network the address encodes plays no part here.
                        let beacon = address
                            .parse::<Address<NetworkUnchecked>>()
                            .map_err(|_| Error::UnroutableRequest(req.uri().path().to_string()))?
                            .assume_checked();
                        let txs = esplora::address_history(
                            &self.transport,
                            req.map(|()| Vec::new()),
                            &beacon,
                            &mut budget,
                        )?;
                        responses.entry(address).or_default().extend(txs);
                    }
                    fsm = next_state.process_responses(responses);
                }
                ResolverState::ContentRequests(next_state, hashes) => {
                    // Each requested hash is fetched by its CID, in the round's
                    // order (distinct and ascending by bytes), so the fetches
                    // are deterministic. Each fetch spends one request from the
                    // budget first, whatever it returns, and the fetch that
                    // would exceed the budget is not made, so where the budget
                    // runs out is deterministic too. Content the source does
                    // not hold is left out of the answer, which the core reads
                    // as not available, and the core judges every answered
                    // byte. Content over the per-object bound, whether the
                    // source reports it or returns it anyway, and content past
                    // the per-resolve cap fail the resolve as
                    // `RESOURCE_LIMIT_EXCEEDED`: the store answered, so this is
                    // this resolver's own limit, as the request budget is. Any
                    // other source error fails it as `Error::ContentSource`,
                    // never as content that is not available: a resolver must
                    // not raise `NOT_FOUND`, `MISSING_GENESIS_DOCUMENT` or
                    // `MISSING_UPDATE_DATA` for data it could not look for
                    // (did-btcr2/src/errors.md:16). A
                    // client without a source answers every hash not
                    // available, makes no request and spends nothing, and
                    // remembers that it skipped a round, so a failure the
                    // resolver then reports can say why.
                    let mut answers = HashMap::new();
                    match &self.content_source {
                        None => skipped_round |= !hashes.is_empty(),
                        Some(source) => {
                            for hash in hashes {
                                budget.spend()?;
                                let cid = Cid::from(hash);
                                match source.fetch(&cid) {
                                    Ok(Some(bytes)) if bytes.len() > MAX_ANNOUNCEMENT_BYTES => {
                                        return Err(content_over_the_bound(&cid));
                                    }
                                    Ok(Some(bytes)) => {
                                        tally.add(bytes.len())?;
                                        answers.insert(hash, bytes);
                                    }
                                    Ok(None) => {}
                                    Err(e) => match e.too_large_limit() {
                                        Some(limit) => {
                                            return Err(content_over_the_source_bound(&cid, limit));
                                        }
                                        None => return Err(Error::ContentSource(e)),
                                    },
                                }
                            }
                        }
                    }
                    fsm = next_state.process_content(answers);
                }
                ResolverState::BlockRequests(next_state, requests) => {
                    // The body's `id` must be the block that was requested. A
                    // mismatch is the transport misbehaving (an Esplora that
                    // answers `/block/A` with block B) and is reported as a
                    // malformed response here; the core's fail-closed
                    // missing-mediantime path remains the backstop for
                    // anything that slips through.
                    let mut mediantimes = HashMap::new();
                    for req in requests {
                        let requested = block_hash_segment(req.uri().path()).to_string();
                        budget.spend()?;
                        let resp = self.transport.execute(req.map(|()| Vec::new()))?;
                        let status = resp.status().as_u16();
                        if !(200..300).contains(&status) {
                            return Err(Error::Transport(TransportError::Status {
                                status,
                                body: String::from_utf8_lossy(resp.body()).into_owned(),
                            }));
                        }
                        let (hash, mediantime) = esplora::block_mediantime_from_body(resp.body())?;
                        if hash.to_string() != requested {
                            return Err(Error::Transport(TransportError::Malformed(format!(
                                "block body id `{hash}` does not match the requested block `{requested}`"
                            ))));
                        }
                        mediantimes.insert(hash, mediantime);
                    }
                    fsm = next_state.process_block_times(mediantimes);
                }
                ResolverState::Resolved(result) => break result,
            }
        };

        Ok(result)
    }

    /// Build (but do NOT broadcast) the singleton-beacon announcement
    /// transaction for an already-constructed signed [`Update`] (build
    /// half). This is the `--dry-run` / offline-test entry point: it makes the
    /// `/utxo` (and, for a rate fee, `/fee-estimates`) GETs but issues NO
    /// `POST /tx`.
    ///
    /// Finds the announcing beacon by `beacon`, the [`ServiceId`] of a beacon
    /// of the document the caller read, fetches its own
    /// UTXOs, defaults the change address back to the beacon address, resolves the
    /// [`Fee`] and selects funding inputs per the bounded single-input contract,
    /// then runs the construct/sign split: the core
    /// [`build_unsigned`](did_btcr2::Update::build_unsigned) produces the unsigned
    /// tx + per-input sighashes, the wallet [`sign_beacon_tx`](crate::sign_beacon_tx)
    /// signs them, and the core [`finalize`](did_btcr2::UnsignedBeaconTx::finalize)
    /// assembles the broadcastable [`SignedBeaconTx`]. For a rate fee the absolute
    /// fee is resolved from the deterministic
    /// [`predicted_vsize`](did_btcr2::UnsignedBeaconTx::predicted_vsize) of a single
    /// unsigned build — no throwaway signed build.
    ///
    /// Ids are compared as resolved against the DID of the document that
    /// declared them, so a relative id such as `#rel` taken from another DID's
    /// document names no beacon of `doc`. Refuses, before any request, an id
    /// `doc` does not declare ([`Error::NoBeacon`]), an id it declares twice
    /// ([`Error::DuplicateBeacon`]) and a beacon that is not a Singleton beacon
    /// ([`Error::UnsupportedBeacon`]).
    pub fn build_update_tx(
        &self,
        doc: &Document,
        signed: Update,
        beacon: &ServiceId,
        fee: Fee,
        change: Option<Address>,
        beacon_sk: SecretKey,
    ) -> Result<SignedBeaconTx, Error> {
        // Compare ids, not declared strings: a relative id resolves against the
        // document that declared it, so `#rel` from another DID's document does
        // not name this document's `#rel` service.
        let mut found = doc.beacons().filter(|b| b.id() == beacon);
        let selected = found.next().ok_or_else(|| Error::NoBeacon {
            id: beacon.to_string(),
        })?;
        if found.next().is_some() {
            return Err(Error::DuplicateBeacon {
                id: beacon.to_string(),
            });
        }
        // The announcement this client builds is a Singleton beacon signal
        // (did-btcr2/src/operations/update.md:135-140). Refuse any other beacon
        // type here, before the UTXO fetch, so no request is made for an
        // announcement that would not be read as this DID's update.
        if selected.beacon_type() != BeaconType::Singleton {
            return Err(Error::UnsupportedBeacon {
                id: selected.id().to_string(),
                beacon_type: selected.beacon_type(),
            });
        }
        let addr = selected.address().clone();
        let spk = addr.script_pubkey();
        let change_addr = change.unwrap_or_else(|| addr.clone());

        let base_url = self.checked_base_url()?;
        let utxos = funding::fetch_utxos(&self.transport, &base_url, &addr)?;
        // Diagnostic-only rendering of the queried beacon address, threaded into
        // any NoSpendableUtxo raised below. The absolute-fee path reports the
        // address-wide confirmed total (from funding::select); the rate-fee path
        // reports the single selected input instead (see the raise sites below),
        // so no address-wide total is bound here.
        let addr_str = addr.to_string();

        match fee {
            Fee::Absolute(n) => {
                let prevouts = funding::select(&utxos, &spk, n, &addr_str)?;
                let unsigned = signed.build_unsigned(&addr, &prevouts, n, &change_addr)?;
                let sigs = sign_beacon_tx(&unsigned, &beacon_sk)?;
                let signed_tx = unsigned.finalize(&sigs)?;
                Ok(signed_tx)
            }
            Fee::Rate(r) => {
                // Bootstrap with a provisional fee from a pessimistic vsize just to
                // SELECT the funding input (the final fee comes from the measured
                // vsize below, not this bootstrap).
                let provisional = funding::resolve_fee(Fee::Rate(r), funding::provisional_vsize())?;
                let prevouts = funding::select(&utxos, &spk, provisional, &addr_str)?;
                // Bounded single-input contract: a rate fee MUST fund from one
                // input (so the measured vsize is deterministic). Multi-input under
                // a rate fee is deferred.
                if prevouts.len() > 1 {
                    return Err(Error::MultiInputRateFeeUnsupported);
                }
                let inputs_total: u64 = prevouts.iter().map(|p| p.value).sum();
                // Iterate to a fixed point so the fee is sized on the SAME output
                // set the final tx will have. In the single-input regime the exact
                // fee is at or below the provisional fee, and a LOWER fee grows the
                // change (`change = inputs_total - fee`); once change clears the dust
                // threshold, `build_unsigned` ADDS a change output the provisional
                // build folded away. Measuring the vsize on the folded 1-output
                // build and then paying at the 2-output tx would under-pay the
                // requested rate, so we re-measure at each candidate fee until the
                // fee (and thus the output set it produces) stops changing.
                const RATE_FEE_MAX_PASSES: usize = 8;
                let mut fee = provisional;
                for _ in 0..RATE_FEE_MAX_PASSES {
                    if inputs_total < fee {
                        return Err(Error::NoSpendableUtxo {
                            address: addr_str.clone(),
                            required_fee_sats: fee,
                            // Single-input regime: report the one input we can
                            // actually spend, not the address-wide total.
                            found_confirmed_sats: inputs_total,
                        });
                    }
                    let vsize = signed
                        .build_unsigned(&addr, &prevouts, fee, &change_addr)?
                        .predicted_vsize();
                    let next = funding::resolve_fee(Fee::Rate(r), vsize)?;
                    if next == fee {
                        break;
                    }
                    fee = next;
                }
                if inputs_total < fee {
                    return Err(Error::NoSpendableUtxo {
                        address: addr_str.clone(),
                        required_fee_sats: fee,
                        // Single-input regime: report the one input we can
                        // actually spend, not the address-wide total.
                        found_confirmed_sats: inputs_total,
                    });
                }
                // Safety net for the rare value window where the fee alternates
                // between the folded and change-present output sets without meeting
                // inside the pass budget: build at the converged fee and, if that
                // build's vsize would demand more, bump ONCE to the higher fee. The
                // higher fee can only fold change (shrinking the real vsize), so it
                // stays overpay-safe — it never under-pays the rate.
                let unsigned = signed.build_unsigned(&addr, &prevouts, fee, &change_addr)?;
                let needed = funding::resolve_fee(Fee::Rate(r), unsigned.predicted_vsize())?;
                let unsigned = if needed > fee {
                    if inputs_total < needed {
                        return Err(Error::NoSpendableUtxo {
                            address: addr_str.clone(),
                            required_fee_sats: needed,
                            // Single-input regime: report the one input we can
                            // actually spend, not the address-wide total.
                            found_confirmed_sats: inputs_total,
                        });
                    }
                    signed.build_unsigned(&addr, &prevouts, needed, &change_addr)?
                } else {
                    unsigned
                };
                let sigs = sign_beacon_tx(&unsigned, &beacon_sk)?;
                let signed_tx = unsigned.finalize(&sigs)?;
                Ok(signed_tx)
            }
        }
    }

    /// Broadcast an already-built [`SignedBeaconTx`] via `POST {base}/tx` and
    /// return the broadcast txid. A non-2xx response, or a 2xx whose body is not
    /// the locally computed txid, is a typed [`Error::BroadcastRejected`] (the
    /// response is inspected, never panicked).
    ///
    /// Public so a caller that builds the tx with [`Client::build_update_tx`],
    /// shows it for confirmation, and then broadcasts THAT EXACT tx can do so
    /// without a second build/fund pass (the confirmed bytes and the
    /// broadcast bytes are identical).
    pub fn broadcast(&self, tx: &SignedBeaconTx) -> Result<Txid, Error> {
        let raw = esploda::bitcoin::consensus::encode::serialize(tx.as_tx());
        // The txid is computed from the bytes about to go on the wire, not read
        // back off the answer, so the cross-check below has something the
        // endpoint did not supply to compare against.
        let local = tx.as_tx().txid();

        let base_url = self.checked_base_url()?;
        let req = http::Request::post(format!("{base_url}/tx"))
            .body(hex_encode(&raw).into_bytes())
            .map_err(|e| TransportError::Io(std::io::Error::other(e.to_string())))?;

        let resp = self.transport.execute(req)?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::BroadcastRejected {
                body: String::from_utf8_lossy(resp.body()).into_owned(),
            });
        }
        // Esplora's POST /tx returns the broadcast txid as text. Cross-check it
        // against the locally computed txid so a 200 with an empty body, an error
        // page, or a *different* txid cannot masquerade as a successful broadcast
        // (a false success would tell the caller the DID update landed when it did
        // not). A mismatch or unparseable body is a typed BroadcastRejected.
        let body = String::from_utf8_lossy(resp.body());
        let returned: Txid = body.trim().parse().map_err(|_| Error::BroadcastRejected {
            body: body.clone().into_owned(),
        })?;
        if returned != local {
            return Err(Error::BroadcastRejected {
                body: format!("endpoint returned txid {returned}, expected {local}"),
            });
        }
        Ok(local)
    }

    /// Update the DID document: construct a signed update against `doc`, fund and
    /// build the beacon announcement, broadcast it, and return the broadcast
    /// txid.
    ///
    /// `current_version_id` is the version of `doc` (the resolved document the
    /// update is built against); the update targets `current + 1`. It is an
    /// explicit parameter (matching [`Client::deactivate`]) — the facade does not
    /// silently infer it. `update_sk` signs the update proof; `beacon_sk` signs
    /// the announcement inputs (for the default singleton path the same key backs
    /// both, but a rotated beacon key is expressible). `beacon` is the
    /// [`ServiceId`] of a beacon of `doc`, compared as resolved against `doc`'s
    /// DID; it must be a Singleton beacon. As for [`Client::build_update_tx`],
    /// an id `doc` does not declare is [`Error::NoBeacon`], one it declares
    /// twice is [`Error::DuplicateBeacon`] and a beacon of another type is
    /// [`Error::UnsupportedBeacon`], all before any request.
    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &self,
        doc: &Document,
        patch: Patch,
        vm_id: &str,
        update_sk: did_btcr2::key::SecretKey,
        beacon_sk: SecretKey,
        current_version_id: NonZeroU64,
        beacon: &ServiceId,
        fee: Fee,
        change: Option<Address>,
    ) -> Result<Txid, Error> {
        let target = current_version_id
            .checked_add(1)
            .ok_or(Error::VersionIdOverflow)?;
        let signed = doc.construct_signed_update(patch, target, vm_id, update_sk)?;
        let tx = self.build_update_tx(doc, signed, beacon, fee, change, beacon_sk)?;
        self.broadcast(&tx)
    }

    /// Deactivate the DID document: construct the deactivate update against
    /// `doc`, fund and build the beacon announcement, broadcast it, and return
    /// the broadcast txid.
    ///
    /// Same shape as [`Client::update`]; the update is the `/deactivated true`
    /// patch and targets `current_version_id + 1`. The core's Guard 0 rejects a
    /// deactivate on an already-deactivated document before any broadcast. As
    /// for [`Client::update`], `beacon` is the [`ServiceId`] of a Singleton
    /// beacon of `doc`; an id `doc` does not declare ([`Error::NoBeacon`]),
    /// one it declares twice ([`Error::DuplicateBeacon`]) and a beacon of
    /// another type ([`Error::UnsupportedBeacon`]) are refused before any
    /// request.
    #[allow(clippy::too_many_arguments)]
    pub fn deactivate(
        &self,
        doc: &Document,
        vm_id: &str,
        update_sk: did_btcr2::key::SecretKey,
        beacon_sk: SecretKey,
        current_version_id: NonZeroU64,
        beacon: &ServiceId,
        fee: Fee,
        change: Option<Address>,
    ) -> Result<Txid, Error> {
        let target = current_version_id
            .checked_add(1)
            .ok_or(Error::VersionIdOverflow)?;
        let signed = doc.deactivate(vm_id, update_sk, target)?;
        let tx = self.build_update_tx(doc, signed, beacon, fee, change, beacon_sk)?;
        self.broadcast(&tx)
    }
}

/// The block hash a `GET {base}/block/{hash}` request path names: its last
/// segment. The core builds the path from a `BlockHash`'s `Display`, so the
/// segment is the exact lowercase-hex text a served body's `id` must equal.
fn block_hash_segment(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// The order a request round's beacon groups are fetched in: fixed, so
/// the requests a resolve makes, and where a request budget runs out, do
/// not depend on the order a hash map iterates in. Within a group the
/// core's order (document order) is kept. The match has no wildcard arm, so
/// a new beacon type is a compile error here rather than a group dropped or
/// placed by chance.
fn request_group_rank(beacon_type: BeaconType) -> u8 {
    match beacon_type {
        BeaconType::Singleton => 0,
        BeaconType::Cas => 1,
        BeaconType::SparseMerkleTree => 2,
    }
}

/// The beacon address a `GET {base}/address/{address}/txs` request path names:
/// the segment between a trailing `txs` and the `address` before it. The core
/// keys the history the driver feeds back by this exact text, so it is read
/// off the path the core built rather than re-derived from the document. Any
/// other shape is a request the core does not issue today, so it is
/// [`Error::UnroutableRequest`] rather than a guess.
fn address_segment(path: &str) -> Result<&str, Error> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let n = segments.len();
    if n >= 3 && segments[n - 1] == "txs" && segments[n - 3] == "address" {
        Ok(segments[n - 2])
    } else {
        Err(Error::UnroutableRequest(path.to_string()))
    }
}

/// Attach the reason a client with no content source failed: it skipped a
/// content round, so it never looked for the content the resolver then
/// reports missing. The code and detail stay the core's; the wire detail
/// gains the cause through the source chain. Only `MISSING_GENESIS_DOCUMENT`
/// and `MISSING_UPDATE_DATA` are what an unanswered content round raises, and
/// an error that already has a cause keeps it (`with_source` replaces).
fn missing_endpoint_cause(e: Btcr2Error, skipped_round: bool, did: &Did) -> Btcr2Error {
    if skipped_round
        && matches!(
            e.code(),
            ErrorCode::MissingGenesisDocument | ErrorCode::MissingUpdateData
        )
        && std::error::Error::source(&e).is_none()
    {
        e.with_source(NoCasEndpoint::new(network_name(did.components().network())))
    } else {
        e
    }
}

/// The coded failure for bytes the client measured over the per-object bound:
/// the store answered, so this is this resolver's own fetch limit (as the
/// request budget is), not a failed source.
fn content_over_the_bound(cid: &Cid) -> Error {
    Error::Btcr2(Btcr2Error::resource_limit_exceeded(format!(
        "content {cid} is larger than {MAX_ANNOUNCEMENT_BYTES} bytes, the most this resolver fetches for one object"
    )))
}

/// The coded failure for content a source reports over its own bound
/// ([`ContentSourceError::too_large`](crate::ContentSourceError::too_large)).
/// The detail names the source's bound, which a third-party source may set
/// below this resolver's, so it is not attributed to the resolver.
fn content_over_the_source_bound(cid: &Cid, limit: usize) -> Error {
    Error::Btcr2(Btcr2Error::resource_limit_exceeded(format!(
        "content {cid} is larger than {limit} bytes, the most the content source reads for one object"
    )))
}

/// The content bytes one resolve has fetched, against the cap.
struct ContentTally {
    used: usize,
    cap: usize,
}

impl ContentTally {
    fn new(cap: usize) -> Self {
        Self { used: 0, cap }
    }

    /// Count `len` more bytes, or fail as `RESOURCE_LIMIT_EXCEEDED` naming the
    /// cap if the total would pass it. A refused add counts nothing.
    fn add(&mut self, len: usize) -> Result<(), Error> {
        match self.used.checked_add(len) {
            Some(total) if total <= self.cap => {
                self.used = total;
                Ok(())
            }
            _ => Err(Error::Btcr2(Btcr2Error::resource_limit_exceeded(format!(
                "the resolve fetched more than {} bytes of content, the most this resolver fetches for one resolution",
                self.cap
            )))),
        }
    }
}

/// Lowercase-hex encode a byte slice (the `POST /tx` body is raw tx hex). Kept
/// local so the facade carries no extra hex dependency for this single use.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("writing to a String never fails");
    }
    s
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use did_btcr2::document::SidecarData;
    use did_btcr2::error::ErrorCode;
    use did_btcr2::identifier::Network;
    use did_btcr2::key::PublicKey;
    use secp256k1::{Secp256k1, SecretKey};

    use super::*;
    use crate::content::ContentSource;
    use crate::error::ContentSourceError;
    use crate::transport::BtcTransport;
    use did_btcr2::cid::Cid;
    use did_btcr2::identifier::Sha256Hash;
    use did_btcr2::{CasAnnouncement, MinConf, VersionTime};

    /// A transport that panics on any call, for tests that a refusal comes
    /// before any request: if the code under test issues one, the test fails.
    struct Untouchable;

    impl BtcTransport for Untouchable {
        fn execute(
            &self,
            req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            panic!("no request may be issued: {}", req.uri());
        }
    }

    /// An in-process content store keyed by CID: records every CID fetched,
    /// in order, before answering, and answers nothing for a CID it does not
    /// hold.
    struct FakeCas {
        store: HashMap<Cid, Vec<u8>>,
        fetched: RefCell<Vec<Cid>>,
    }

    impl FakeCas {
        fn new(entries: impl IntoIterator<Item = (Cid, Vec<u8>)>) -> Self {
            Self {
                store: entries.into_iter().collect(),
                fetched: RefCell::new(Vec::new()),
            }
        }

        /// Every CID fetched, in order.
        fn fetched(&self) -> Vec<Cid> {
            self.fetched.borrow().clone()
        }
    }

    impl ContentSource for FakeCas {
        fn fetch(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
            self.fetched.borrow_mut().push(*cid);
            Ok(self.store.get(cid).cloned())
        }
    }

    /// A content store that is down: every fetch fails.
    struct FailingCas;

    impl ContentSource for FailingCas {
        fn fetch(&self, _cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
            Err(ContentSourceError::new("the content store is unreachable"))
        }
    }

    /// A content store that stops reading at 1000 bytes and holds content
    /// longer than that under every CID: every fetch reports the content
    /// over its bound. Records every CID fetched.
    #[derive(Default)]
    struct TooLargeCas {
        fetched: RefCell<Vec<Cid>>,
    }

    impl ContentSource for TooLargeCas {
        fn fetch(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
            self.fetched.borrow_mut().push(*cid);
            Err(ContentSourceError::too_large(1000))
        }
    }

    /// A content store with no bound of its own, answering every CID with one
    /// byte more than the most this resolver fetches for one object.
    struct OversizedCas;

    impl ContentSource for OversizedCas {
        fn fetch(&self, _cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
            Ok(Some(vec![b'x'; MAX_ANNOUNCEMENT_BYTES + 1]))
        }
    }

    /// The CIDs a client's content store was asked for, in order.
    fn fetched<T: BtcTransport>(client: &Client<T, FakeCas>) -> Vec<Cid> {
        client
            .content_source
            .as_ref()
            .expect("the client has a content store")
            .fetched()
    }

    /// The raw SHA-256 of `bytes`.
    fn sha256_of(bytes: &[u8]) -> Sha256Hash {
        use esploda::bitcoin::hashes::{Hash as _, sha256};
        Sha256Hash::from(sha256::Hash::hash(bytes).to_byte_array())
    }

    /// The genesis hash an external (`x1`) DID encodes.
    fn genesis_bytes_of(did: &Did) -> Sha256Hash {
        match did.components().id_type() {
            IdType::External(hash) => hash,
            other => panic!("expected an external DID, got {other:?}"),
        }
    }

    /// An x1 regtest DID over `genesis`, the CID its genesis document is
    /// stored under, and the bytes stored there: the genesis document's JCS
    /// bytes, which hash to the DID's genesis hash.
    fn x1_genesis_from_cas(genesis: &serde_json::Value) -> (Did, Cid, Vec<u8>) {
        let client = Client::new("http://unused".to_string(), Untouchable);
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (did, _doc) = client
            .create_external(intermediate, Network::Regtest)
            .expect("create_external succeeds");
        let genesis_bytes = genesis_bytes_of(&did);
        let bytes = serde_json::to_vec(genesis).expect("the genesis document serializes");
        assert_eq!(
            sha256_of(&bytes),
            genesis_bytes,
            "the stored bytes are the genesis document's JCS bytes"
        );
        (did, Cid::from(genesis_bytes), bytes)
    }

    /// An in-process fake transport. Routes by request path + method and records
    /// both the total `execute` count and the `POST /tx` count. Each test owns
    /// its own instance, so `RefCell`/`Cell` are sufficient (no cross-thread
    /// sharing).
    struct FakeTransport {
        calls: RefCell<usize>,
        post_tx_calls: std::cell::Cell<usize>,
        /// Every request path seen by `execute`, in order.
        seen_paths: RefCell<Vec<String>>,
        /// Every full request URI seen by `execute`, in order (scheme and host
        /// included, so a test can check which endpoint was addressed).
        seen_uris: RefCell<Vec<String>>,
        /// Body served for `GET /address/{a}/txs` (a JSON tx array).
        txs_body: Vec<u8>,
        /// Bodies served for `GET /address/{a}/txs/chain/{last_seen_txid}`,
        /// keyed by `last_seen_txid`. Absent keys serve an empty page, unless
        /// `synthesize_full_pages` is set.
        chain_pages: HashMap<String, Vec<u8>>,
        /// If set, a `/txs/chain/{key}` request with no `chain_pages` entry is
        /// answered with a fresh full page of distinct confirmed transactions
        /// (a server whose history never ends), instead of an empty page.
        synthesize_full_pages: bool,
        /// Chain-tip height served as a bare integer. Two hundred: every
        /// served announcement sits at height 100, so under the resolver's
        /// default `minConf` of six it is long settled.
        tip: u32,
        /// A funding UTXO value (sats) served for `GET /address/{a}/utxo` when
        /// `utxo_values` is empty (the single-UTXO default).
        utxo_value: u64,
        /// When non-empty, `GET /address/{a}/utxo` serves one confirmed UTXO per
        /// entry (each at a distinct outpoint) instead of the single
        /// `utxo_value`. Used to exercise the multi-UTXO rate-fee path.
        utxo_values: Vec<u64>,
        /// HTTP status returned for `POST /tx` (200 by default; set non-2xx to
        /// exercise the broadcast-rejection path).
        broadcast_status: u16,
        /// If set, EVERY request returns this HTTP status (for the resolve error
        /// test).
        force_status: Option<u16>,
        /// If set, `POST /tx` returns 200 with a txid that does NOT match the
        /// posted transaction (exercises the broadcast txid cross-check).
        echo_wrong_txid: bool,
        /// Body served for `GET /block/{hash}` (an Esplora block header JSON).
        block_body: Vec<u8>,
        /// If set, `GET /blocks/tip/height` returns this HTTP status instead of
        /// the tip (exercises a pinned tip against an endpoint that cannot
        /// answer for it).
        tip_status: Option<u16>,
    }

    impl FakeTransport {
        fn new(txs_body: &str) -> Self {
            Self {
                calls: RefCell::new(0),
                post_tx_calls: std::cell::Cell::new(0),
                seen_paths: RefCell::new(Vec::new()),
                seen_uris: RefCell::new(Vec::new()),
                txs_body: txs_body.as_bytes().to_vec(),
                chain_pages: HashMap::new(),
                synthesize_full_pages: false,
                tip: 200,
                utxo_value: 100_000,
                utxo_values: Vec::new(),
                broadcast_status: 200,
                force_status: None,
                echo_wrong_txid: false,
                block_body: crate::esplora::BLOCK_BODY.as_bytes().to_vec(),
                tip_status: None,
            }
        }

        fn with_status(status: u16) -> Self {
            Self {
                force_status: Some(status),
                ..Self::new("[]")
            }
        }

        fn with_broadcast_status(status: u16) -> Self {
            Self {
                broadcast_status: status,
                ..Self::new("[]")
            }
        }

        fn with_wrong_txid() -> Self {
            Self {
                echo_wrong_txid: true,
                ..Self::new("[]")
            }
        }

        /// Serve a single confirmed funding UTXO of exactly `value` sats. Used to
        /// drive the rate-fee coverage guard to its boundary.
        fn with_utxo_value(value: u64) -> Self {
            Self {
                utxo_value: value,
                ..Self::new("[]")
            }
        }

        /// Serve several confirmed funding UTXOs (one per `value`), each at a
        /// distinct outpoint. Used to exercise the multi-UTXO rate-fee path,
        /// where the address-wide total exceeds what any single input can fund.
        fn with_utxo_values(values: Vec<u64>) -> Self {
            Self {
                utxo_values: values,
                ..Self::new("[]")
            }
        }

        fn call_count(&self) -> usize {
            *self.calls.borrow()
        }

        fn post_tx_count(&self) -> usize {
            self.post_tx_calls.get()
        }

        fn seen_paths(&self) -> Vec<String> {
            self.seen_paths.borrow().clone()
        }

        fn seen_uris(&self) -> Vec<String> {
            self.seen_uris.borrow().clone()
        }

        /// A synthetic confirmed `/utxo` array funding the announce. Serves the
        /// entries of `utxo_values` (each at a distinct outpoint) when set,
        /// otherwise the single `utxo_value`.
        fn utxo_body(&self) -> Vec<u8> {
            let values: Vec<u64> = if self.utxo_values.is_empty() {
                vec![self.utxo_value]
            } else {
                self.utxo_values.clone()
            };
            let entries: Vec<serde_json::Value> = values
                .iter()
                .enumerate()
                .map(|(i, &value)| {
                    serde_json::json!({
                        "txid": "0000000000000000000000000000000000000000000000000000000000000001",
                        "vout": i,
                        "value": value,
                        "status": { "confirmed": true, "block_height": 90 }
                    })
                })
                .collect();
            serde_json::Value::Array(entries).to_string().into_bytes()
        }
    }

    impl BtcTransport for FakeTransport {
        fn execute(
            &self,
            req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            *self.calls.borrow_mut() += 1;
            self.seen_paths
                .borrow_mut()
                .push(req.uri().path().to_string());
            self.seen_uris.borrow_mut().push(req.uri().to_string());

            if let Some(status) = self.force_status {
                return Ok(http::Response::builder()
                    .status(status)
                    .body(b"server error".to_vec())
                    .expect("static status is valid"));
            }

            let method = req.method().clone();
            let path = req.uri().path();

            if method == http::Method::POST && path.ends_with("/tx") {
                self.post_tx_calls.set(self.post_tx_calls.get() + 1);
                if !(200..300).contains(&self.broadcast_status) {
                    return Ok(http::Response::builder()
                        .status(self.broadcast_status)
                        .body(b"rejected".to_vec())
                        .expect("static status is valid"));
                }
                // Recover the broadcast tx from the posted hex and echo its real
                // txid: the facade cross-checks the response body against the
                // locally computed txid, so a wrong/empty body would (correctly)
                // be rejected. When `echo_wrong_txid` is set, deliberately return a
                // different txid to exercise that rejection path.
                let body = if self.echo_wrong_txid {
                    "00".repeat(32)
                } else {
                    let raw = hex_decode(req.body());
                    let tx: esploda::bitcoin::Transaction =
                        esploda::bitcoin::consensus::encode::deserialize(&raw)
                            .expect("the facade posts a consensus-encoded tx");
                    tx.txid().to_string()
                };
                return Ok(http::Response::builder()
                    .status(200)
                    .body(body.into_bytes())
                    .expect("static status is valid"));
            }

            if let Some(status) = self.tip_status
                && path.ends_with("/blocks/tip/height")
            {
                return Ok(http::Response::builder()
                    .status(status)
                    .body(b"tip unavailable".to_vec())
                    .expect("static status is valid"));
            }

            let body: Vec<u8> = if path.ends_with("/blocks/tip/height") {
                self.tip.to_string().into_bytes()
            } else if path.contains("/address/") && path.ends_with("/txs") {
                listing_for(&self.txs_body, path)
            } else if let Some((_, last_seen)) = path
                .split_once("/txs/chain/")
                .filter(|(head, _)| head.contains("/address/"))
            {
                match self.chain_pages.get(last_seen) {
                    Some(body) => listing_for(body, path),
                    None if self.synthesize_full_pages => {
                        // Seed from the request ordinal so every synthesized
                        // page carries txids distinct from every other page's.
                        let calls = *self.calls.borrow() as u32;
                        let page: Vec<serde_json::Value> = (0..esplora::ESPLORA_PAGE_SIZE as u32)
                            .map(|i| filler_tx_json(0x10_0000 + calls * 0x100 + i, 100))
                            .collect();
                        serde_json::Value::Array(page).to_string().into_bytes()
                    }
                    None => b"[]".to_vec(),
                }
            } else if path.contains("/address/") && path.ends_with("/utxo") {
                self.utxo_body()
            } else if path.ends_with("/fee-estimates") {
                br#"{"6":1.0}"#.to_vec()
            } else if path.contains("/block/") && !path.ends_with("/txs") {
                self.block_body.clone()
            } else {
                // Unknown route: an empty array is a safe default for any other
                // tx-list endpoint the FSM might probe.
                b"[]".to_vec()
            };

            Ok(http::Response::builder()
                .status(200)
                .body(body)
                .expect("static status is valid"))
        }
    }

    /// The address an `/address/{a}/txs` or `/address/{a}/txs/chain/{key}`
    /// request path names: the segment after `address`.
    fn history_address(path: &str) -> Option<&str> {
        let mut segments = path.split('/');
        segments.find(|segment| *segment == "address")?;
        segments.next()
    }

    /// Whether the Esplora JSON transaction `tx` touches `address`, which is
    /// what puts a transaction in an address's history on Esplora: an input
    /// spends a prevout locked to the address's script, or an output pays it.
    /// An address that does not parse touches nothing.
    fn touches(tx: &serde_json::Value, address: &str) -> bool {
        let Ok(address) = address.parse::<Address<NetworkUnchecked>>() else {
            return false;
        };
        let script = address.assume_checked().script_pubkey().to_hex_string();
        let locked_here = |spk: &serde_json::Value| spk.as_str() == Some(script.as_str());
        let spends = tx["vin"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|input| locked_here(&input["prevout"]["scriptpubkey"]));
        let pays = tx["vout"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|output| locked_here(&output["scriptpubkey"]));
        spends || pays
    }

    /// Whether `tx` is a signal-shaped transaction by the resolver's own
    /// definition, [`did_btcr2::beacon::signal_bytes`]. An entry that does
    /// not parse as a transaction is not.
    fn is_signal_shaped(tx: &serde_json::Value) -> bool {
        serde_json::from_value::<Transaction>(tx.clone())
            .ok()
            .and_then(|tx| did_btcr2::beacon::signal_bytes(&tx))
            .is_some()
    }

    /// `body` as the history of the address `path` names. A signal-shaped
    /// entry is listed only under the addresses it touches, as Esplora lists
    /// it, so a resolve cannot pick up a copy of a beacon's signal from
    /// another beacon's history: every signal a test resolves reaches the
    /// resolver through the address it spends from, and the spend-from check
    /// decides it. Entries that are not signal-shaped (the fillers) stay
    /// under every address: the paging tests rely on full pages at each
    /// beacon, and the resolver skips such entries before it looks at their
    /// addresses. A body that is not a JSON array is served unchanged, since
    /// some tests serve malformed bodies on purpose, and so is a body that
    /// loses nothing to the filter.
    fn listing_for(body: &[u8], path: &str) -> Vec<u8> {
        let Ok(entries) = serde_json::from_slice::<Vec<serde_json::Value>>(body) else {
            return body.to_vec();
        };
        let address = history_address(path).unwrap_or_default();
        let listed: Vec<serde_json::Value> = entries
            .iter()
            .filter(|tx| !is_signal_shaped(tx) || touches(tx, address))
            .cloned()
            .collect();
        if listed.len() == entries.len() {
            body.to_vec()
        } else {
            serde_json::Value::Array(listed).to_string().into_bytes()
        }
    }

    /// The fake lists a signal only under the addresses it touches: the
    /// announcement spends from (and pays its change back to) beacon 1, so
    /// beacons 0 and 2 do not list it, while a filler that announces nothing
    /// stays under every address. A body that is not a JSON array is served
    /// as is.
    #[test]
    fn fake_lists_a_signal_only_under_the_addresses_it_touches() {
        let (_did, _update, txs, beacon) = announced_expiring_update_with_beacon();
        let mut entries: Vec<serde_json::Value> =
            serde_json::from_str(&txs).expect("the served body is JSON");
        let signal_txid = entries[0]["txid"].as_str().expect("txid").to_string();
        entries.push(filler_tx_json(0xc000, 150));
        let filler_txid = entries[1]["txid"].as_str().expect("txid").to_string();
        let transport = FakeTransport::new(&serde_json::Value::Array(entries).to_string());

        let (doc, _did, _vm_id) = created_doc(&Client::new(
            "http://fake".to_string(),
            FakeTransport::new("[]"),
        ));
        let beacons: Vec<Address> = doc.beacons().map(|b| b.address().clone()).collect();
        assert_eq!(beacons.len(), 3, "the k1 genesis declares three beacons");
        assert_eq!(beacons[1], beacon, "the announcement spends from beacon 1");

        let listed = |address: &str| -> Vec<String> {
            let resp = transport
                .execute(
                    http::Request::get(format!("http://fake/address/{address}/txs"))
                        .body(Vec::new())
                        .expect("an address URI builds"),
                )
                .expect("the fake answers");
            serde_json::from_slice::<Vec<serde_json::Value>>(resp.body())
                .expect("a JSON array")
                .iter()
                .map(|tx| tx["txid"].as_str().expect("txid").to_string())
                .collect()
        };
        assert_eq!(
            listed(&beacons[1].to_string()),
            vec![signal_txid.clone(), filler_txid.clone()]
        );
        for other in [&beacons[0], &beacons[2]] {
            assert_eq!(
                listed(&other.to_string()),
                vec![filler_txid.clone()],
                "{other} neither spends nor receives the announcement"
            );
        }
        assert_eq!(listed("not-an-address"), vec![filler_txid]);

        let malformed = FakeTransport::new("{\"not\": \"an array\"}");
        let resp = malformed
            .execute(
                http::Request::get(format!("http://fake/address/{beacon}/txs"))
                    .body(Vec::new())
                    .expect("an address URI builds"),
            )
            .expect("the fake answers");
        assert_eq!(resp.body(), b"{\"not\": \"an array\"}");
    }

    fn test_public_key() -> PublicKey {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x11; 32]).expect("valid secret key");
        sk.public_key(&secp)
    }

    /// Decode an ASCII-hex `POST /tx` body back into raw bytes (the fake's
    /// inverse of the facade's `hex_encode`).
    fn hex_decode(hex: &[u8]) -> Vec<u8> {
        let s = std::str::from_utf8(hex).expect("the posted body is ASCII hex");
        assert!(s.len().is_multiple_of(2), "hex body has an even length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex digit pair"))
            .collect()
    }

    #[test]
    fn create_does_no_io() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://unused".to_string(), transport);
        let pk = test_public_key();

        let doc = client
            .create(&pk, Network::Signet)
            .expect("create succeeds");

        // The document derives its beacons from the public key.
        assert_eq!(
            doc.beacons().count(),
            3,
            "key DID has three default beacons"
        );
        // create makes ZERO transport calls.
        assert_eq!(client.transport.call_count(), 0, "create performs no I/O");
    }

    /// A self-contained x1 intermediate (placeholder-DID) document. Mirrors the
    /// spec `did:btcr2:_` genesis-document shape (cf. the x1 q26jeds9 test
    /// vector); inlined so the client-crate test does not depend on the
    /// `did-btcr2` crate's test-suite submodule.
    fn x1_intermediate_document() -> IntermediateDocument {
        IntermediateDocument::from_json_value(x1_intermediate_json(), Network::Regtest)
            .expect("the inline intermediate document is structurally valid")
    }

    fn x1_intermediate_json() -> serde_json::Value {
        serde_json::json!({
            "id": "did:btcr2:_",
            "@context": [
                "https://www.w3.org/ns/did/v1.1",
                "https://btcr2.dev/context/v1"
            ],
            "verificationMethod": [{
                "id": "did:btcr2:_#key-0",
                "type": "Multikey",
                "controller": "did:btcr2:_",
                "publicKeyMultibase": "zQ3shTHn9hZ1BHtoZayz4VmPAZT97p2v8swmuPEUwBKHCanTL"
            }],
            "authentication": ["did:btcr2:_#key-0"],
            "assertionMethod": ["did:btcr2:_#key-0"],
            "capabilityInvocation": ["did:btcr2:_#key-0"],
            "capabilityDelegation": ["did:btcr2:_#key-0"],
            "service": [{
                "id": "did:btcr2:_#service-0",
                "serviceEndpoint": "bitcoin:mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF",
                "type": "SingletonBeacon"
            }]
        })
    }

    /// Creation refuses a genesis that resolution would reject as
    /// INVALID_DID_DOCUMENT, so no unresolvable DID is ever minted.
    #[test]
    fn create_external_refuses_a_genesis_past_the_size_bound() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://unused".to_string(), transport);
        let mut json = x1_intermediate_json();
        json["padding"] = serde_json::json!("p".repeat(270_000));
        let intermediate = IntermediateDocument::from_json_value(json, Network::Regtest)
            .expect("the padded document parses as an intermediate document");

        let err = client
            .create_external(intermediate, Network::Regtest)
            .expect_err("an oversized genesis must not mint a DID");
        assert_eq!(err.spec_code(), Some(ErrorCode::InvalidDidDocument));
        assert_eq!(client.transport.call_count(), 0);
    }

    #[test]
    fn create_external_does_no_io() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://unused".to_string(), transport);

        let (did, doc) = client
            .create_external(x1_intermediate_document(), Network::Regtest)
            .expect("create_external succeeds");

        // The minted DID is an external (x1) identifier.
        assert!(
            did.encode().starts_with("did:btcr2:x1"),
            "external create must mint an x1 DID, got: {}",
            did.encode()
        );
        assert!(
            matches!(did.components().id_type(), IdType::External(_)),
            "id type must be External"
        );
        // The returned document is bound to the minted DID (its `id` is the
        // substituted x1 DID, not the `did:btcr2:_` placeholder).
        assert_eq!(
            doc.as_ref().get("id").and_then(|v| v.as_str()),
            Some(did.encode())
        );
        // create_external makes ZERO transport calls.
        assert_eq!(
            client.transport.call_count(),
            0,
            "create_external performs no I/O"
        );
    }

    /// [`x1_intermediate_json`] with no beacon service (`"service": []`),
    /// which the spec allows (did-btcr2/src/data-structures.md:64-71).
    fn x1_no_beacon_json() -> serde_json::Value {
        let mut json = x1_intermediate_json();
        json["service"] = serde_json::json!([]);
        json
    }

    /// A genesis with no beacon service creates its DID, with no I/O; the
    /// document declares no beacon.
    #[test]
    fn create_external_accepts_a_genesis_with_no_beacon() {
        let client = Client::new("http://unused".to_string(), FakeTransport::new("[]"));
        let intermediate =
            IntermediateDocument::from_json_value(x1_no_beacon_json(), Network::Regtest)
                .expect("the no-beacon document parses as an intermediate document");

        let (did, doc) = client
            .create_external(intermediate, Network::Regtest)
            .expect("a genesis with no beacon creates a DID");
        assert!(matches!(did.components().id_type(), IdType::External(_)));
        assert_eq!(doc.beacons().count(), 0);
        assert_eq!(client.transport.call_count(), 0);
    }

    /// No announcement is built for a document with no beacon: any beacon id
    /// is `NoBeacon`, before any request.
    #[test]
    fn build_update_tx_on_a_document_with_no_beacon_is_no_beacon() {
        let client = Client::new("http://fake".to_string(), Untouchable);
        let intermediate =
            IntermediateDocument::from_json_value(x1_no_beacon_json(), Network::Regtest)
                .expect("the no-beacon document parses as an intermediate document");
        let (_did, no_beacon) = client
            .create_external(intermediate, Network::Regtest)
            .expect("a genesis with no beacon creates a DID");

        // A beacon id and a signed update from another document: the refusal
        // is about the beacon, so the update is never read.
        let (genesis, _other_did, vm_id) = created_doc(&client);
        let foreign = beacon_id(&genesis, 0);
        let signed = genesis
            .construct_signed_update(
                benign_patch(),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("a signed update constructs against the genesis document");
        let err = client
            .build_update_tx(
                &no_beacon,
                signed,
                &foreign,
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect_err("a document with no beacon has no beacon to announce from");
        assert!(
            matches!(err, Error::NoBeacon { ref id } if id == &foreign.to_string()),
            "got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("the document declares no beacon service `{foreign}`")
        );
    }

    /// A DID with no beacon resolves at version 1 from its sidecar genesis
    /// with a supplied chain tip and no request: there is no beacon to scan.
    #[test]
    fn resolve_of_a_did_with_no_beacon_makes_no_request() {
        use did_btcr2::document::SidecarData;

        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let genesis = x1_no_beacon_json();
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the no-beacon document parses as an intermediate document");
        let (did, _doc) = client
            .create_external(intermediate, Network::Regtest)
            .expect("a genesis with no beacon creates a DID");

        let mut opts = ResolutionOptions::default();
        opts.sidecar_data = Some(
            SidecarData::from_json_value(serde_json::json!({ "genesisDocument": genesis }))
                .expect("sidecar with genesisDocument deserializes"),
        );
        opts.chain_tip_height = Some(1_000);
        let result = client
            .resolve(&did, opts)
            .expect("a DID with no beacon resolves");
        assert_eq!(result.document_metadata.version_id.get(), 1);
        assert_eq!(result.document_metadata.confirmations, 0);
        assert!(!result.document_metadata.deactivated);
        assert_eq!(result.document.beacons().count(), 0);
        assert_eq!(client.transport.call_count(), 0, "no request is made");
    }

    #[test]
    fn regtest_x1_create_then_resolve_round_trips_via_fake_transport() {
        use did_btcr2::document::SidecarData;

        // Empty /txs array + bare-integer tip => a freshly created DID resolves to
        // genesis version 1 with zero live I/O. This is the sanctioned substitute for
        // a live regtest node in CI, NOT a product offline-resolve mode.
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);

        // The placeholder-`did:btcr2:_` intermediate document. Built once here and
        // cloned so the SAME JSON is (a) consumed by `create_external` — which hashes
        // it into the External `genesisBytes` — and (b) threaded through the sidecar.
        // Reusing one value guarantees the sidecar hash matches the on-chain
        // commitment regardless of field-ordering or optional fields.
        let intermediate_json = serde_json::json!({
            "id": "did:btcr2:_",
            "@context": [
                "https://www.w3.org/ns/did/v1.1",
                "https://btcr2.dev/context/v1"
            ],
            "verificationMethod": [{
                "id": "did:btcr2:_#key-0",
                "type": "Multikey",
                "controller": "did:btcr2:_",
                "publicKeyMultibase": "zQ3shTHn9hZ1BHtoZayz4VmPAZT97p2v8swmuPEUwBKHCanTL"
            }],
            "authentication": ["did:btcr2:_#key-0"],
            "assertionMethod": ["did:btcr2:_#key-0"],
            "capabilityInvocation": ["did:btcr2:_#key-0"],
            "capabilityDelegation": ["did:btcr2:_#key-0"],
            "service": [{
                "id": "did:btcr2:_#service-0",
                "serviceEndpoint": "bitcoin:mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF",
                "type": "SingletonBeacon"
            }]
        });
        let intermediate =
            IntermediateDocument::from_json_value(intermediate_json.clone(), Network::Regtest)
                .expect("the inline intermediate document is structurally valid");

        let (did, _doc) = client
            .create_external(intermediate, Network::Regtest)
            .expect("create_external succeeds");
        assert!(
            did.encode().starts_with("did:btcr2:x1"),
            "regtest external create must mint an x1 DID, got: {}",
            did.encode()
        );

        // Thread the INTERMEDIATE (placeholder-DID) document through the sidecar —
        // this is exactly what `create_external_and_print` writes and what
        // `run_resolve` feeds to resolve. ResolutionOptions::default() carries no
        // sidecar and CANNOT resolve an x1 DID, whose on-chain commitment is only the
        // hash of this document.
        let sidecar = SidecarData::from_json_value(
            serde_json::json!({ "genesisDocument": intermediate_json }),
        )
        .expect("sidecar with genesisDocument deserializes");
        let mut opts = ResolutionOptions::default();
        opts.sidecar_data = Some(sidecar);

        let result = client
            .resolve(&did, opts)
            .expect("regtest x1 resolve succeeds against the fake transport");
        assert_eq!(
            result.document_metadata.version_id,
            std::num::NonZeroU64::new(1).expect("1 is non-zero"),
            "genesis resolves to version 1",
        );
        assert!(!result.document_metadata.deactivated);
    }

    /// An x1 DID whose sidecar has no genesis document resolves from the
    /// content source: the client asks for the genesis document by the CID of
    /// the DID's genesis hash (resolve.md:87; update-data-distribution.md:47-61),
    /// once, and the beacon it declares is scanned after it.
    #[test]
    fn resolve_fetches_an_x1_genesis_document_from_the_content_source() {
        let (did, cid, bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([(cid, bytes)]));

        let result = client
            .resolve(&did, ResolutionOptions::default())
            .expect("the genesis document comes from the content source");

        assert_eq!(result.document_metadata.version_id.get(), 1);
        assert_eq!(
            result.document.as_ref()["id"].as_str(),
            Some(did.encode()),
            "the resolved document is bound to the DID"
        );
        assert_eq!(fetched(&client), vec![Cid::from(genesis_bytes_of(&did))]);
        assert_eq!(
            client.transport.seen_paths(),
            vec![
                "/blocks/tip/height".to_string(),
                "/address/mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF/txs".to_string(),
            ]
        );
    }

    /// A content source that fails fails the resolve as the client's own
    /// error, with no specification code, and no beacon is scanned after it.
    /// A resolver that could not reach a service must not raise
    /// `MISSING_GENESIS_DOCUMENT` for the data it could not look for
    /// (errors.md:16), so `MISSING_GENESIS_DOCUMENT` (resolve.md:87) stays for
    /// content the source reports it does not hold.
    #[test]
    fn a_failing_content_source_fails_the_resolve_without_a_spec_code() {
        let (did, _cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FailingCas);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the content store is down");

        assert_is_the_failing_content_source(&err);
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// `err` is [`FailingCas`]'s failure: `Error::ContentSource`, with no
    /// specification code, whose chain is the client's message and then the
    /// store's, with nothing between them.
    fn assert_is_the_failing_content_source(err: &Error) {
        assert!(matches!(err, Error::ContentSource(_)), "{err:?}");
        assert_eq!(err.spec_code(), None);
        let chain: Vec<String> =
            std::iter::successors(Some(err as &(dyn std::error::Error + 'static)), |&e| {
                e.source()
            })
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            chain,
            [
                "a content-addressed storage request failed",
                "the content store is unreachable",
            ]
        );
    }

    /// A key-based DID anchored to `network`, built from its components and
    /// re-parsed from its string form, exactly as a CLI user would hand it to
    /// `resolve`. Built from its components rather than through `create`, so
    /// the endpoint tests need no beacon derivation; `create` derives beacons
    /// for every named network, testnet4 included (see
    /// `create_mints_a_testnet4_did_that_resolves_at_genesis`).
    fn did_on(network: Network) -> Did {
        let components =
            DidComponents::new(DidVersion::One, network, IdType::from(test_public_key()))
                .expect("the components are valid");
        Did::try_from(components)
            .expect("the DID encodes")
            .encode()
            .parse()
            .expect("the encoded DID parses back")
    }

    /// With no `--network` and no `--esplora-url`, the endpoint follows the
    /// network encoded in the DID: a mainnet DID is resolved against the
    /// mainnet Esplora, and every request the resolve issues goes there.
    #[test]
    fn for_did_derives_the_endpoint_from_a_mainnet_did() {
        let did = did_on(Network::Mainnet);
        let client = Client::for_did(&did, None, None, FakeTransport::new("[]"))
            .expect("a mainnet DID has a hosted endpoint");
        assert_eq!(client.base_url, "https://blockstream.info/api");

        client
            .resolve(&did, ResolutionOptions::default())
            .expect("a fresh DID resolves to its genesis document");
        let uris = client.transport.seen_uris();
        assert!(!uris.is_empty(), "resolve issued requests");
        assert!(
            uris.iter()
                .all(|u| u.starts_with("https://blockstream.info/api/")),
            "every request goes to the DID's endpoint: {uris:?}"
        );
    }

    /// A `--network` naming a chain other than the DID's is refused before
    /// any request: the DID is authoritative, the flag may only confirm it.
    /// An unrecognized name is still `UnknownNetwork`.
    #[test]
    fn for_did_rejects_an_override_naming_another_chain() {
        let did = did_on(Network::Mainnet);
        let transport = FakeTransport::new("[]");
        let err = Client::for_did(&did, Some("signet"), None, transport)
            .err()
            .expect("signet contradicts a mainnet DID");
        match &err {
            Error::NetworkMismatch { flag, did_network } => {
                assert_eq!(flag, "signet");
                assert_eq!(did_network, "mainnet");
            }
            other => panic!("expected NetworkMismatch, got {other:?}"),
        }
        let msg = err.to_string();
        assert!(
            msg.contains("signet") && msg.contains("mainnet"),
            "the message names both chains: {msg}"
        );

        let err = Client::for_did(&did, Some("bogus"), None, FakeTransport::new("[]"))
            .err()
            .expect("an unrecognized name is refused");
        match err {
            Error::UnknownNetwork(n) => assert_eq!(n, "bogus"),
            other => panic!("expected UnknownNetwork, got {other:?}"),
        }
    }

    /// The fake is consumed by `for_did`, so "zero I/O" is shown structurally
    /// here: a mismatch is decided from the DID and the flag alone, with the
    /// transport never called.
    #[test]
    fn for_did_mismatch_makes_no_request() {
        let did = did_on(Network::Mainnet);
        assert!(matches!(
            Client::for_did(&did, Some("mutinynet"), None, Untouchable),
            Err(Error::NetworkMismatch { .. })
        ));
    }

    /// A `--network` equal to the DID's network is accepted and selects the
    /// same endpoint the DID alone would.
    #[test]
    fn for_did_accepts_an_override_equal_to_the_dids_network() {
        let did = did_on(Network::Signet);
        let client = Client::for_did(&did, Some("signet"), None, FakeTransport::new("[]"))
            .expect("signet confirms a signet DID");
        assert_eq!(client.base_url, "https://mempool.space/signet/api");

        let did = did_on(Network::TestnetV3);
        let client = Client::for_did(&did, Some("testnet"), None, FakeTransport::new("[]"))
            .expect("testnet confirms a testnet DID");
        assert_eq!(client.base_url, "https://blockstream.info/testnet/api");
    }

    /// Without a URL, a signet or testnet4 DID uses its hosted mempool.space
    /// endpoint and a regtest DID has none. An explicit URL is taken
    /// (trailing slash trimmed) and is not checked against the DID, because a
    /// URL does not name a chain.
    #[test]
    fn for_did_without_a_url_uses_the_hosted_endpoint_or_none() {
        let did = did_on(Network::Signet);
        let client = Client::for_did(&did, None, None, FakeTransport::new("[]"))
            .expect("signet has a hosted endpoint");
        assert_eq!(client.base_url, "https://mempool.space/signet/api");

        let did = did_on(Network::TestnetV4);
        let client = Client::for_did(&did, None, None, FakeTransport::new("[]"))
            .expect("testnet4 has a hosted endpoint");
        assert_eq!(client.base_url, "https://mempool.space/testnet4/api");

        let client = Client::for_did(
            &did,
            None,
            Some("http://localhost:3000/api/".to_string()),
            FakeTransport::new("[]"),
        )
        .expect("an explicit URL serves any network");
        assert_eq!(client.base_url, "http://localhost:3000/api");

        let did = did_on(Network::Regtest);
        let err = Client::for_did(&did, None, None, FakeTransport::new("[]"))
            .err()
            .expect("regtest has no hosted endpoint");
        match err {
            Error::NoDefaultEndpoint(net) => assert_eq!(net, "regtest"),
            other => panic!("expected NoDefaultEndpoint, got {other:?}"),
        }
    }

    /// testnet4 has no variant in the bitcoin crate, but shares testnet3's
    /// address prefixes: `create` derives testnet4 beacons as testnet
    /// addresses, the DID keeps network value 4, and the fresh DID resolves
    /// to its genesis document against an empty history.
    #[test]
    fn create_mints_a_testnet4_did_that_resolves_at_genesis() {
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let doc = client
            .create(&test_public_key(), Network::TestnetV4)
            .expect("create derives testnet4 beacons");

        let services = doc.as_ref()["service"]
            .as_array()
            .expect("the created document lists its services");
        let singletons: Vec<&str> = services
            .iter()
            .filter(|s| s["type"] == "SingletonBeacon")
            .map(|s| {
                s["serviceEndpoint"]
                    .as_str()
                    .expect("a singleton beacon's endpoint is a string")
            })
            .collect();
        assert!(!singletons.is_empty(), "create derives singleton beacons");
        for endpoint in &singletons {
            assert!(
                ["bitcoin:tb1", "bitcoin:m", "bitcoin:n"]
                    .iter()
                    .any(|prefix| endpoint.starts_with(prefix)),
                "a testnet4 beacon uses a testnet address: {endpoint}"
            );
        }

        let did: Did = doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");
        assert_eq!(did.components().network(), Network::TestnetV4);

        let result = client
            .resolve(&did, ResolutionOptions::default())
            .expect("a fresh testnet4 DID resolves");
        assert_eq!(
            result.document_metadata.version_id,
            std::num::NonZeroU64::new(1).expect("1 is non-zero"),
            "genesis resolves to version 1",
        );
        assert!(!result.document_metadata.deactivated);
    }

    #[test]
    fn resolve_returns_triple() {
        // A freshly created DID has announced NO updates, so the beacon /txs
        // returns an empty array and the DID resolves to genesis version 1.
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let pk = test_public_key();

        let doc = client
            .create(&pk, Network::Signet)
            .expect("create succeeds");
        let did: Did = doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");

        let result = client
            .resolve(&did, ResolutionOptions::default())
            .expect("resolve succeeds");

        assert_eq!(
            result.document_metadata.version_id,
            std::num::NonZeroU64::new(1).expect("1 is non-zero"),
            "genesis resolves to version 1",
        );
        assert!(
            !result.document_metadata.deactivated,
            "genesis is not deactivated",
        );
    }

    /// Pins the fake's `GET {base}/block/{hash}` route and the
    /// `block_mediantime_from_body` contract that the end-to-end drives below
    /// rely on: the default block body parses to the all-zero hash (the
    /// `status.block_hash` the served announcement tx carries) and to
    /// mediantime 1_699_996_400. See
    /// `resolve_fetches_the_block_and_applies_an_update_whose_proof_expires`,
    /// `resolve_rejects_an_update_that_expired_before_the_fetched_mediantime`,
    /// and `resolve_rejects_a_block_body_for_a_different_block` for the
    /// `BlockRequests` arm driven from `Client::resolve`.
    #[test]
    fn fake_transport_serves_a_block_body_on_the_block_route() {
        let transport = FakeTransport::new("[]");
        let zero_hash: esploda::bitcoin::BlockHash = "00"
            .repeat(32)
            .parse()
            .expect("64 hex zeros parse as a block hash");
        let req = http::Request::get(format!("http://fake/block/{zero_hash}"))
            .body(Vec::new())
            .expect("static URI is valid");

        let resp = transport
            .execute(req)
            .expect("the fake serves block bodies");
        assert_eq!(resp.status().as_u16(), 200);
        let (hash, mediantime) =
            esplora::block_mediantime_from_body(resp.body()).expect("the served block body parses");
        assert_eq!(hash, zero_hash, "the body's id is the requested block");
        assert_eq!(mediantime.timestamp(), 1_699_996_400);
        assert_eq!(transport.call_count(), 1);
    }

    // ── resolve: the block-fetch path, driven end to end ─────────────────────

    /// The core crate's second deterministic golden: a signed v2 update over
    /// the `[0x07; 32]` Mutinynet DID whose proof carries `expires` (and no
    /// `created`). Only a proof with `expires` makes the resolver ask for the
    /// announcing block's header, so this is the fixture that drives the
    /// `BlockRequests` arm.
    const SIGNED_UPDATE_WITH_EXPIRES: &str =
        include_str!("../../../fixtures/spec-form/signed-update-with-expires.json");

    /// Build the served Esplora JSON-API transaction from a recovered
    /// `bitcoin::Transaction`. The resolver reads the LAST output's
    /// scriptPubKey, the status, the txid, and each input's prevout script, so
    /// only those carry real data; `status.confirmed` must be true or the
    /// beacon signal is rejected as unconfirmed. `status.block_hash` is the
    /// all-zero hash the fake's default block body answers to. The
    /// announcement is funded only from `beacon` (`funding::select` spends
    /// beacon UTXOs alone), so every input's prevout is `beacon`'s script.
    fn esplora_tx_json(
        tx: &esploda::bitcoin::Transaction,
        beacon: &Address,
        block_height: u32,
        block_time: i64,
    ) -> serde_json::Value {
        let vin: Vec<serde_json::Value> = tx
            .input
            .iter()
            .map(|input| {
                serde_json::json!({
                    "txid": input.previous_output.txid.to_string(),
                    "vout": input.previous_output.vout,
                    "is_coinbase": false,
                    "scriptsig": "",
                    "sequence": input.sequence.0,
                    "prevout": {
                        "scriptpubkey": beacon.script_pubkey().to_hex_string(),
                        "value": 0,
                    },
                })
            })
            .collect();
        let vout: Vec<serde_json::Value> = tx
            .output
            .iter()
            .map(|o| {
                serde_json::json!({
                    "scriptpubkey": o.script_pubkey.to_hex_string(),
                    "value": o.value,
                })
            })
            .collect();
        let json = serde_json::json!({
            "txid": tx.txid().to_string(),
            "version": tx.version,
            "locktime": 0,
            "vin": vin,
            "vout": vout,
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": block_height,
                "block_hash": "00".repeat(32),
                "block_time": block_time,
            },
        });
        let bridged: esploda::esplora::Transaction =
            serde_json::from_value(json.clone()).expect("the bridged transaction deserializes");
        assert!(
            did_btcr2::beacon::spends_from(&bridged, beacon),
            "esplora_tx_json: the announcement does not spend from {beacon}"
        );
        json
    }

    /// Resolution options whose sidecar carries `updates` and nothing else.
    fn options_with_updates(updates: Vec<Update>) -> ResolutionOptions {
        let mut options = ResolutionOptions::default();
        options.sidecar_data = Some(SidecarData::new(None, updates, None, None));
        options
    }

    /// The fixture update, its DID, and a `/txs` body carrying one confirmed
    /// announcement of it. The client cannot compute the update hash itself
    /// (the hashing trait is crate-private in the core), so the announce
    /// path is the public route to the OP_RETURN signal: `build_update_tx`
    /// yields the beacon tx whose last output commits to the update, and that
    /// tx is served back as the beacon's history.
    fn announced_expiring_update() -> (Did, Update, String) {
        let (did, update, txs, _beacon) = announced_expiring_update_with_beacon();
        (did, update, txs)
    }

    /// [`announced_expiring_update`] plus the beacon address the announcement
    /// spends from.
    fn announced_expiring_update_with_beacon() -> (Did, Update, String, Address) {
        let update = Update::from_json_string(SIGNED_UPDATE_WITH_EXPIRES)
            .expect("the committed fixture parses as an Update");

        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let (doc, did, _vm_id) = created_doc(&client);
        let signer = update.as_ref()["proof"]["verificationMethod"]
            .as_str()
            .expect("the fixture proof names its verification method");
        let (signer_did, _fragment) = signer
            .split_once('#')
            .expect("the verification method id has a fragment");
        assert_eq!(
            signer_did,
            did.encode(),
            "the fixture was minted for a different DID"
        );

        let announcing = doc
            .beacons()
            .nth(1)
            .expect("the genesis document declares the announcing beacon");
        let tx = client
            .build_update_tx(
                &doc,
                update.clone(),
                announcing.id(),
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect("the announce tx builds against the genesis document");
        let beacon = announcing.address().clone();
        let txs = serde_json::Value::Array(vec![esplora_tx_json(
            tx.as_tx(),
            &beacon,
            100,
            1_700_000_000,
        )])
        .to_string();
        (did, update, txs, beacon)
    }

    /// The proof's `expires` as the fixture spells it, parsed rather than
    /// hard-coded so a re-blessed fixture keeps the tests honest.
    fn fixture_expires(update: &Update) -> chrono::DateTime<chrono::Utc> {
        let expires = update.as_ref()["proof"]["expires"]
            .as_str()
            .expect("the fixture proof carries a string `expires`");
        chrono::DateTime::parse_from_rfc3339(expires)
            .expect("`expires` is RFC 3339")
            .with_timezone(&chrono::Utc)
    }

    /// An Esplora block body with the given `id` and `mediantime`; only those
    /// two fields are read by `block_mediantime_from_body`.
    fn block_body(id: &str, mediantime: i64) -> Vec<u8> {
        serde_json::json!({
            "id": id,
            "height": 100,
            "timestamp": 1_700_000_000,
            "mediantime": mediantime,
        })
        .to_string()
        .into_bytes()
    }

    /// The happy path through the `BlockRequests` arm: the sidecar update's
    /// proof carries `expires`, the resolver asks for the announcing block,
    /// the fake serves a body whose mediantime is before `expires`, and the
    /// update is applied.
    #[test]
    fn resolve_fetches_the_block_and_applies_an_update_whose_proof_expires() {
        let (did, update, txs) = announced_expiring_update();
        let client = Client::new("http://fake".to_string(), FakeTransport::new(&txs));
        assert!(
            fixture_expires(&update).timestamp() > 1_699_996_400,
            "the default block body's mediantime must precede the fixture's expires"
        );

        let result = client
            .resolve(&did, options_with_updates(vec![update]))
            .expect("the expiring update applies against a block that precedes expires");

        assert_eq!(
            result.document_metadata.version_id,
            NonZeroU64::new(2).expect("2 is non-zero"),
            "the update advances the document to version 2"
        );
        assert!(!result.document_metadata.deactivated);
        let block_path = format!("/block/{}", "00".repeat(32));
        assert!(
            client
                .transport
                .seen_paths()
                .iter()
                .any(|p| p.ends_with(&block_path)),
            "the resolver fetched the announcing block through the transport: {:?}",
            client.transport.seen_paths()
        );
    }

    /// A confirmed transaction paying `address_spk` that announces nothing:
    /// its last output is not an `OP_RETURN`, so the resolver skips it. Filler
    /// for an address history longer than one Esplora page.
    fn filler_tx_json(seed: u32, block_height: u32) -> serde_json::Value {
        serde_json::json!({
            "txid": format!("{seed:08x}").repeat(8),
            "version": 2,
            "locktime": 0,
            "vin": [],
            "vout": [{ "scriptpubkey": "0014".to_string() + &"ab".repeat(20), "value": 546 }],
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": block_height,
                "block_hash": "00".repeat(32),
                "block_time": 1_700_000_000 + i64::from(block_height),
            },
        })
    }

    /// One input whose prevout is locked to `prevout_spk`, in the shape the
    /// Esplora JSON API serves.
    fn vin_json(seed: u32, prevout_spk: &str) -> serde_json::Value {
        serde_json::json!({
            "txid": format!("{seed:08x}").repeat(8),
            "vout": 0,
            "is_coinbase": false,
            "scriptsig": "",
            "sequence": 0xffff_fffdu32,
            "prevout": { "scriptpubkey": prevout_spk, "value": 10_000 },
        })
    }

    /// A confirmed third-party payment TO the beacon: its one input spends
    /// from a foreign script, its one output pays `beacon_spk`. It does not
    /// spend from the beacon and announces nothing.
    fn incoming_payment_tx_json(
        seed: u32,
        block_height: u32,
        beacon_spk: &str,
    ) -> serde_json::Value {
        let mut tx = filler_tx_json(seed, block_height);
        tx["vin"] = serde_json::json!([vin_json(seed, &("0014".to_string() + &"cd".repeat(20)))]);
        tx["vout"] = serde_json::json!([{ "scriptpubkey": beacon_spk, "value": 546 }]);
        tx
    }

    /// A confirmed ordinary spend FROM the beacon: its one input spends
    /// `beacon_spk`, its one output is a plain payment, so it carries no
    /// signal.
    fn non_signal_spend_tx_json(
        seed: u32,
        block_height: u32,
        beacon_spk: &str,
    ) -> serde_json::Value {
        let mut tx = filler_tx_json(seed, block_height);
        tx["vin"] = serde_json::json!([vin_json(seed, beacon_spk)]);
        tx
    }

    /// The txid each entry of a returned history carries, in order.
    fn txids(history: &[Transaction]) -> Vec<String> {
        history.iter().map(|tx| tx.txid.to_string()).collect()
    }

    /// The oldest txid of a served page, the key of its continuation.
    fn oldest_txid(page: &[serde_json::Value]) -> String {
        page.last()
            .and_then(|tx| tx["txid"].as_str())
            .expect("the page's oldest transaction has a txid")
            .to_string()
    }

    /// Serve `pages` as one beacon's history: the first as `/txs`, each later
    /// one as the continuation keyed on the previous page's oldest txid.
    fn chained_history(pages: Vec<Vec<serde_json::Value>>) -> FakeTransport {
        let mut chain_pages = HashMap::new();
        for pair in pages.windows(2) {
            chain_pages.insert(
                oldest_txid(&pair[0]),
                serde_json::Value::Array(pair[1].clone())
                    .to_string()
                    .into_bytes(),
            );
        }
        FakeTransport {
            chain_pages,
            ..FakeTransport::new(&serde_json::Value::Array(pages[0].clone()).to_string())
        }
    }

    /// The `/txs` request for `beacon`, as the core builds it.
    fn history_request(beacon: &Address) -> http::Request<Vec<u8>> {
        http::Request::get(format!("http://fake/address/{beacon}/txs"))
            .body(Vec::new())
            .expect("an address URI builds")
    }

    /// An unrelated, well-formed testnet address, for the walks whose filter
    /// result does not matter.
    fn some_address() -> Address {
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
            .parse::<Address<NetworkUnchecked>>()
            .expect("the BIP 173 test address parses")
            .assume_checked()
    }

    /// Thirty full pages of `filler(seed, height, beacon_spk)` above the
    /// announcement, then a short page holding only the announcement.
    fn thirty_pages_then_the_announcement(
        filler: fn(u32, u32, &str) -> serde_json::Value,
        beacon: &Address,
        announcement: serde_json::Value,
    ) -> Vec<Vec<serde_json::Value>> {
        let spk = beacon.script_pubkey().to_hex_string();
        let mut pages: Vec<Vec<serde_json::Value>> = (0..30u32)
            .map(|p| {
                (0..esplora::ESPLORA_PAGE_SIZE as u32)
                    .map(|i| {
                        let n = p * esplora::ESPLORA_PAGE_SIZE as u32 + i;
                        filler(0x7000 + n, 1_000 - n, &spk)
                    })
                    .collect()
            })
            .collect();
        pages.push(vec![announcement]);
        pages
    }

    /// The announcement served by [`announced_expiring_update_with_beacon`],
    /// with the beacon it spends from.
    fn announcement_and_beacon() -> (serde_json::Value, Address) {
        let (_did, _update, txs, beacon) = announced_expiring_update_with_beacon();
        let announcement = serde_json::from_str::<serde_json::Value>(&txs)
            .expect("the served body is JSON")[0]
            .clone();
        (announcement, beacon)
    }

    /// `tx` with the prevout removed from every input, as an indexer that
    /// does not serve prevouts would answer.
    fn without_prevouts(mut tx: serde_json::Value) -> serde_json::Value {
        for input in tx["vin"].as_array_mut().expect("vin is an array") {
            input
                .as_object_mut()
                .expect("an input is an object")
                .remove("prevout");
        }
        tx
    }

    /// The facade reads a beacon address's COMPLETE confirmed history, not
    /// Esplora's first page. The announcement of v2 is the OLDEST of 26
    /// confirmed transactions: 25 newer non-announcing transactions fill the
    /// first page exactly, and the announcement sits alone on the
    /// `/txs/chain/{last_seen_txid}` continuation. A resolver that stopped at
    /// the first page would resolve to version 1 with no error.
    #[test]
    fn resolve_pages_through_the_address_history() {
        let (did, update, txs) = announced_expiring_update();
        let announcement: serde_json::Value = serde_json::from_str::<serde_json::Value>(&txs)
            .expect("the served body is JSON")[0]
            .clone();

        // Newest first, as Esplora orders them; all at heights above the
        // announcement's (100), all settled against the fake's tip of 200.
        let first_page: Vec<serde_json::Value> = (0..esplora::ESPLORA_PAGE_SIZE as u32)
            .map(|i| filler_tx_json(0x1000 + i, 150 - i))
            .collect();
        let last_seen = first_page
            .last()
            .and_then(|tx| tx["txid"].as_str())
            .expect("the page's oldest transaction has a txid")
            .to_string();
        // A continuation page of exactly one: the page is short, so paging
        // stops after it rather than asking for a third.
        let second_page = serde_json::Value::Array(vec![announcement]);

        let transport = FakeTransport {
            chain_pages: HashMap::from([(last_seen.clone(), second_page.to_string().into_bytes())]),
            ..FakeTransport::new(&serde_json::Value::Array(first_page).to_string())
        };
        let client = Client::new("http://fake".to_string(), transport);

        let result = client
            .resolve(&did, options_with_updates(vec![update]))
            .expect("the announcement on the second page applies");

        assert_eq!(
            result.document_metadata.version_id.get(),
            2,
            "the oldest announcement, beyond the first Esplora page, is applied"
        );
        // The fake serves the same history for every beacon address, so each
        // of the three is paged the same way: one first page, one
        // continuation keyed on that page's oldest confirmed txid, and — the
        // continuation being short — no third page.
        let paths = client.transport.seen_paths();
        let first_pages = paths.iter().filter(|p| p.ends_with("/txs")).count();
        let continuations: Vec<&String> =
            paths.iter().filter(|p| p.contains("/txs/chain/")).collect();
        assert_eq!(first_pages, 3, "one first page per beacon: {paths:?}");
        assert_eq!(
            continuations.len(),
            first_pages,
            "exactly one continuation per beacon; a short page ends the walk: {paths:?}"
        );
        assert!(
            continuations
                .iter()
                .all(|p| p.ends_with(&format!("/txs/chain/{last_seen}"))),
            "each continuation is keyed on its first page's oldest confirmed txid: {paths:?}"
        );
    }

    /// A continuation page that repeats the page it was keyed on is a
    /// malformed history, not more history. The pager keys each continuation
    /// on the previous page's oldest confirmed txid; a server that re-serves
    /// the same full page for that key would otherwise be asked for it
    /// forever. The walk stops after exactly two requests with a typed
    /// `Malformed` transport error naming the repeated txid.
    #[test]
    fn address_history_rejects_a_repeated_continuation_page() {
        let first_page: Vec<serde_json::Value> = (0..esplora::ESPLORA_PAGE_SIZE as u32)
            .map(|i| filler_tx_json(0x3000 + i, 150 - i))
            .collect();
        let last_seen = first_page
            .last()
            .and_then(|tx| tx["txid"].as_str())
            .expect("the page's oldest transaction has a txid")
            .to_string();
        let body = serde_json::Value::Array(first_page).to_string();

        let transport = FakeTransport {
            chain_pages: HashMap::from([(last_seen.clone(), body.clone().into_bytes())]),
            ..FakeTransport::new(&body)
        };
        let req = http::Request::get("http://fake/address/tb1qtest/txs")
            .body(Vec::new())
            .expect("a static URI builds");

        let err = esplora::address_history(&transport, req, &some_address(), &mut fresh_budget())
            .expect_err("a continuation that repeats its own page is malformed");
        assert!(
            matches!(&err, Error::Transport(TransportError::Malformed(msg)) if msg.contains(&last_seen)),
            "got {err:?}"
        );

        let paths = transport.seen_paths();
        assert_eq!(
            paths.len(),
            2,
            "the walk stops after the repeated page: {paths:?}"
        );
        assert!(paths[0].ends_with("/txs"), "first page: {paths:?}");
        assert!(
            paths[1].ends_with(&format!("/txs/chain/{last_seen}")),
            "one continuation keyed on the first page's oldest confirmed txid: {paths:?}"
        );
    }

    /// A continuation that leads back to an EARLIER page — not the one it was
    /// keyed on — is a cycle of length two: A's oldest txid keys B, B's oldest
    /// txid keys A again. The pager remembers every continuation key it has
    /// used, so the walk stops on the third request with a `Malformed` error
    /// naming the txid that came around again, instead of alternating forever.
    #[test]
    fn address_history_rejects_a_continuation_cycle() {
        let page_a: Vec<serde_json::Value> = (0..esplora::ESPLORA_PAGE_SIZE as u32)
            .map(|i| filler_tx_json(0x4000 + i, 150 - i))
            .collect();
        let page_b: Vec<serde_json::Value> = (0..esplora::ESPLORA_PAGE_SIZE as u32)
            .map(|i| filler_tx_json(0x5000 + i, 120 - i))
            .collect();
        let oldest = |page: &[serde_json::Value]| {
            page.last()
                .and_then(|tx| tx["txid"].as_str())
                .expect("the page's oldest transaction has a txid")
                .to_string()
        };
        let (a, b) = (oldest(&page_a), oldest(&page_b));
        assert_ne!(a, b, "the two pages carry distinct txids");
        let body_a = serde_json::Value::Array(page_a).to_string();
        let body_b = serde_json::Value::Array(page_b).to_string();

        let transport = FakeTransport {
            chain_pages: HashMap::from([
                (a.clone(), body_b.into_bytes()),
                (b.clone(), body_a.clone().into_bytes()),
            ]),
            ..FakeTransport::new(&body_a)
        };
        let req = http::Request::get("http://fake/address/tb1qtest/txs")
            .body(Vec::new())
            .expect("a static URI builds");

        let err = esplora::address_history(&transport, req, &some_address(), &mut fresh_budget())
            .expect_err("a continuation that revisits an earlier page is malformed");
        assert!(
            matches!(&err, Error::Transport(TransportError::Malformed(msg)) if msg.contains(&a)),
            "the error names the continuation key that came around again: {err:?}"
        );

        let paths = transport.seen_paths();
        assert_eq!(
            paths.len(),
            3,
            "the walk stops when page A is served a second time: {paths:?}"
        );
        assert!(paths[0].ends_with("/txs"), "first page: {paths:?}");
        assert!(
            paths[1].ends_with(&format!("/txs/chain/{a}")),
            "second request keyed on A's oldest txid: {paths:?}"
        );
        assert!(
            paths[2].ends_with(&format!("/txs/chain/{b}")),
            "third request keyed on B's oldest txid: {paths:?}"
        );
    }

    /// A budget of the default size, for driving `address_history` directly.
    fn fresh_budget() -> esplora::RequestBudget {
        esplora::RequestBudget::new(DEFAULT_REQUEST_BUDGET)
    }

    /// A k1 signet DID with no announced updates, created through the facade.
    fn fresh_k1_did() -> Did {
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let doc = client
            .create(&test_public_key(), Network::Signet)
            .expect("create succeeds");
        doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did")
    }

    /// A transport whose every address history is endless: a full first page,
    /// then a fresh full page for every continuation.
    fn endless_history_transport() -> FakeTransport {
        let first_page: Vec<serde_json::Value> = (0..esplora::ESPLORA_PAGE_SIZE as u32)
            .map(|i| filler_tx_json(0x6000 + i, 150 - i))
            .collect();
        FakeTransport {
            synthesize_full_pages: true,
            ..FakeTransport::new(&serde_json::Value::Array(first_page).to_string())
        }
    }

    /// Unwrap a resolve error as `RESOURCE_LIMIT_EXCEEDED` and return its
    /// detail.
    fn resource_limit_detail(err: Error) -> String {
        let details = err
            .spec_error()
            .expect("a resource-limit error is a spec error")
            .problem_details();
        assert_eq!(
            details["type"],
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded",
            "{details}"
        );
        match err {
            Error::Btcr2(e) if e.code() == ErrorCode::ResourceLimitExceeded => {
                e.detail().to_string()
            }
            other => panic!("expected ResourceLimitExceeded, got {other:?}"),
        }
    }

    /// A server that answers every continuation with another full page of
    /// never-before-seen transactions defeats the cycle guard. The default
    /// request budget bounds the walk: the tip fetch and 999 pages are made,
    /// the next page is refused, and the resolve fails as
    /// `RESOURCE_LIMIT_EXCEEDED` naming the budget.
    #[test]
    fn resolve_stops_at_the_default_request_budget() {
        let did = fresh_k1_did();
        let client = Client::new("http://fake".to_string(), endless_history_transport());

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("an endless history exhausts the budget");
        let detail = resource_limit_detail(err);
        assert!(
            detail.contains("1000") && detail.contains("request budget"),
            "the detail names the budget and its value: {detail}"
        );
        assert_eq!(
            client.transport.call_count(),
            DEFAULT_REQUEST_BUDGET.get(),
            "exactly the budget's number of calls is made"
        );
    }

    /// A configured budget replaces the default: seven calls are made, the
    /// eighth is refused, and the detail names seven.
    #[test]
    fn resolve_honours_a_configured_request_budget() {
        let did = fresh_k1_did();
        let budget = NonZeroUsize::new(7).expect("7 is non-zero");
        let client = Client::new("http://fake".to_string(), endless_history_transport())
            .with_request_budget(budget);
        assert_eq!(client.request_budget(), budget);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("an endless history exhausts the budget");
        let detail = resource_limit_detail(err);
        assert!(
            detail.contains(" 7 ") && detail.contains("request budget"),
            "{detail}"
        );
        assert_eq!(client.transport.call_count(), 7);
    }

    /// The chain-tip fetch counts: with a budget of one and no pinned tip, the
    /// tip is fetched and the first history page is refused.
    #[test]
    fn request_budget_counts_the_tip_fetch() {
        let did = fresh_k1_did();
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_request_budget(NonZeroUsize::MIN);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("a budget of one covers only the tip");
        resource_limit_detail(err);
        let paths = client.transport.seen_paths();
        assert_eq!(paths.len(), 1, "{paths:?}");
        assert!(paths[0].ends_with("/blocks/tip/height"), "{paths:?}");
    }

    /// A content fetch spends from the request budget before it is made: with
    /// a budget of one and no pinned tip, the tip fetch spends the only
    /// request, so the genesis fetch is refused without being made and the
    /// resolve fails `RESOURCE_LIMIT_EXCEEDED` naming the budget.
    #[test]
    fn a_content_fetch_past_the_request_budget_is_not_made() {
        let (did, cid, bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([(cid, bytes)]))
            .with_request_budget(NonZeroUsize::MIN);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("a budget of one covers only the tip");

        let detail = resource_limit_detail(err);
        assert!(detail.contains("request budget"), "{detail}");
        assert!(fetched(&client).is_empty(), "{:?}", fetched(&client));
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// Content fetches count against the budget like transport calls
    /// (`RESOURCE_LIMIT_EXCEEDED`): a resolve that fetches its genesis
    /// document needs three requests (the tip, the genesis fetch, the beacon's
    /// history page), succeeds with a budget of three, and with two fails
    /// after the genesis fetch, before the history page. Without the fetch
    /// counted, two would have sufficed.
    #[test]
    fn content_fetches_fit_a_budget_equal_to_the_requests_and_fail_one_below() {
        let (did, cid, bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = |budget: usize| {
            Client::new("http://fake".to_string(), FakeTransport::new("[]"))
                .with_content_source(FakeCas::new([(cid, bytes.clone())]))
                .with_request_budget(NonZeroUsize::new(budget).expect("a non-zero budget"))
        };

        let measured = client(DEFAULT_REQUEST_BUDGET.get());
        let result = measured
            .resolve(&did, ResolutionOptions::default())
            .expect("the genesis document comes from the content source");
        assert_eq!(result.document_metadata.version_id.get(), 1);
        let needed = measured.transport.call_count() + fetched(&measured).len();
        assert_eq!(needed, 3, "{:?}", measured.transport.seen_paths());

        let exact = client(needed);
        let result = exact
            .resolve(&did, ResolutionOptions::default())
            .expect("a budget equal to the requests needed suffices");
        assert_eq!(result.document_metadata.version_id.get(), 1);

        let short = client(needed - 1);
        let err = short
            .resolve(&did, ResolutionOptions::default())
            .expect_err("one request short of the need fails");
        let detail = resource_limit_detail(err);
        assert!(
            detail.contains(" 2 ") && detail.contains("request budget"),
            "{detail}"
        );
        assert_eq!(fetched(&short), vec![cid], "the genesis fetch was made");
        assert_eq!(
            short.transport.call_count(),
            1,
            "only the tip was fetched: the genesis fetch spent the second request"
        );
    }

    /// A client without a content source spends nothing on content: with a
    /// budget of one and no pinned tip, the tip fetch spends the only request,
    /// yet the genesis round is answered not available and the resolve is
    /// `MISSING_GENESIS_DOCUMENT`, not `RESOURCE_LIMIT_EXCEEDED`.
    #[test]
    fn a_client_without_a_content_source_spends_no_request_on_content() {
        let (did, _cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_request_budget(NonZeroUsize::MIN);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("no source holds the genesis document");

        assert_eq!(
            err.spec_code(),
            Some(ErrorCode::MissingGenesisDocument),
            "{err:?}"
        );
        assert_eq!(
            no_cas_endpoint(&err),
            Some(NoCasEndpoint::new("regtest")),
            "{err:?}"
        );
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// The [`NoCasEndpoint`] a resolution failure carries as its source, if
    /// it is a specification error with that cause.
    fn no_cas_endpoint(err: &Error) -> Option<NoCasEndpoint> {
        let Error::Btcr2(e) = err else {
            return None;
        };
        std::error::Error::source(e)
            .and_then(|cause| cause.downcast_ref::<NoCasEndpoint>())
            .copied()
    }

    /// The detail a resolution failure carries on the wire: its own detail
    /// and then its cause chain.
    fn wire_detail(err: &Error) -> String {
        let details = err
            .spec_error()
            .expect("a resolution failure is a spec error")
            .problem_details();
        details["detail"]
            .as_str()
            .expect("the problem details carry a detail")
            .to_string()
    }

    /// A client with no content source that skipped the genesis round says
    /// why the resolve failed: the code and the detail are the core's
    /// `MISSING_GENESIS_DOCUMENT`, and the cause names the missing CAS
    /// endpoint and the DID's
    /// network, so the wire detail ends with it. A client that holds nothing
    /// fails with the same detail, so the detail is unchanged.
    #[test]
    fn a_client_without_a_source_names_the_missing_cas_endpoint() {
        let (did, _cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_optional_content_source::<FakeCas>(None);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("no source holds the genesis document");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        let holds_nothing = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([]))
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the source holds nothing");
        let Error::Btcr2(core) = &holds_nothing else {
            panic!("expected Error::Btcr2(_), got {holds_nothing:?}");
        };
        assert_eq!(e.detail(), core.detail(), "the detail is the core's");
        let cause = no_cas_endpoint(&err).expect("the cause is the missing endpoint");
        assert_eq!(cause.network(), "regtest");
        assert_eq!(
            wire_detail(&err),
            format!(
                "{}: no CAS endpoint (IPFS gateway) is configured for network `regtest`",
                e.detail()
            )
        );
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// A client with a source that holds nothing asked it, so its
    /// `MISSING_GENESIS_DOCUMENT` carries no missing-endpoint cause and no such
    /// text.
    #[test]
    fn a_client_with_a_source_that_holds_nothing_adds_no_endpoint_text() {
        let (did, cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_optional_content_source(Some(FakeCas::new([])));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the source holds nothing");

        assert_eq!(
            err.spec_code(),
            Some(ErrorCode::MissingGenesisDocument),
            "{err:?}"
        );
        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert!(std::error::Error::source(e).is_none(), "{err:?}");
        assert!(!wire_detail(&err).contains("CAS endpoint"), "{err:?}");
        assert_eq!(fetched(&client), vec![cid]);
    }

    /// A client with no content source that skipped an update's round
    /// attaches the same cause to `MISSING_UPDATE_DATA`, naming the DID's
    /// network; the code and the detail stay the core's.
    #[test]
    fn missing_update_data_without_a_source_names_the_missing_cas_endpoint() {
        let (did, update, beacon) = k1_with_update();
        let h = update.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x700f, 100, &beacon, h)])),
        );

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("no source holds the update");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            e.detail(),
            format!("update_hash={}", hex::encode(h.as_bytes()))
        );
        assert_eq!(
            no_cas_endpoint(&err),
            Some(NoCasEndpoint::new("mutinynet")),
            "{err:?}"
        );
        assert_eq!(
            wire_detail(&err),
            format!(
                "update_hash={}: no CAS endpoint (IPFS gateway) is configured for network `mutinynet`",
                hex::encode(h.as_bytes())
            )
        );
    }

    /// A `NOT_FOUND` the core raises before any content round (a `versionId`
    /// past the DID's history) carries no missing-endpoint cause: the client
    /// skipped no round, so its missing source is not why the resolve
    /// failed. The same resolve through a client with a source asks it for
    /// nothing and fails the same way, which shows no round happened.
    #[test]
    fn a_failure_before_any_content_round_adds_no_endpoint_text() {
        let did = fresh_k1_did();
        let opts = || {
            let mut opts = ResolutionOptions::default();
            opts.version_id = Some("2".parse().expect("a versionId"));
            opts
        };

        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let err = client
            .resolve(&did, opts())
            .expect_err("the history ends at version 1");
        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::NotFound, "{err:?}");
        assert!(e.detail().contains("history ends at version 1"), "{err:?}");
        assert!(std::error::Error::source(e).is_none(), "{err:?}");
        assert!(!wire_detail(&err).contains("CAS endpoint"), "{err:?}");

        let twin = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([]));
        let twin_err = twin
            .resolve(&did, opts())
            .expect_err("the history ends at version 1");
        assert_eq!(twin_err.spec_code(), Some(ErrorCode::NotFound));
        assert!(fetched(&twin).is_empty(), "{:?}", fetched(&twin));
    }

    /// `with_optional_content_source(None)` is a client with no source: the
    /// same requests, the same failure and the same wire detail as a client
    /// built without one.
    #[test]
    fn an_optional_source_of_none_is_a_client_without_a_source() {
        let (did, _cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let plain = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let none = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_optional_content_source::<FakeCas>(None);

        let plain_err = plain
            .resolve(&did, ResolutionOptions::default())
            .expect_err("no source holds the genesis document");
        let none_err = none
            .resolve(&did, ResolutionOptions::default())
            .expect_err("no source holds the genesis document");

        assert_eq!(none_err.spec_code(), plain_err.spec_code());
        assert_eq!(wire_detail(&none_err), wire_detail(&plain_err));
        assert_eq!(no_cas_endpoint(&none_err), no_cas_endpoint(&plain_err));
        assert_eq!(none.transport.seen_paths(), plain.transport.seen_paths());
        assert!(none.content_source.is_none());
    }

    /// The cause goes only where an unanswered content round explains the
    /// failure: after a skipped round, on `MISSING_GENESIS_DOCUMENT` or
    /// `MISSING_UPDATE_DATA` with no cause of its own. A failure with any
    /// other code (`NOT_FOUND` among them: a `versionId` past the history is
    /// not missing content), one after no skipped round, and one that already
    /// has a cause are returned as they are.
    #[test]
    fn the_missing_endpoint_cause_goes_only_on_an_unanswered_rounds_codes() {
        let did = did_on(Network::TestnetV4);
        let attached = |e: &Btcr2Error| {
            std::error::Error::source(e)
                .and_then(|cause| cause.downcast_ref::<NoCasEndpoint>())
                .copied()
        };

        let unanswered: [fn() -> Btcr2Error; 2] = [
            || Btcr2Error::missing_genesis_document(Sha256Hash::from([0u8; 32])),
            || Btcr2Error::missing_update_data(Sha256Hash::from([0u8; 32])),
        ];
        for make in unanswered {
            let (code, detail) = (make().code(), make().detail().to_string());
            let out = missing_endpoint_cause(make(), true, &did);
            assert_eq!((out.code(), out.detail()), (code, detail.as_str()));
            assert_eq!(attached(&out), Some(NoCasEndpoint::new("testnet4")));

            let out = missing_endpoint_cause(make(), false, &did);
            assert!(std::error::Error::source(&out).is_none(), "{out:?}");
        }

        for e in [
            Btcr2Error::not_found("x"),
            Btcr2Error::resource_limit_exceeded("x"),
            Btcr2Error::invalid_did_update("x"),
            Btcr2Error::internal_error("x"),
        ] {
            let out = missing_endpoint_cause(e, true, &did);
            assert!(std::error::Error::source(&out).is_none(), "{out:?}");
        }

        let with_cause = Btcr2Error::missing_genesis_document(Sha256Hash::from([0u8; 32]))
            .with_source(std::fmt::Error);
        let out = missing_endpoint_cause(with_cause, true, &did);
        assert!(
            std::error::Error::source(&out)
                .is_some_and(|cause| cause.downcast_ref::<std::fmt::Error>().is_some()),
            "an existing cause is kept: {out:?}"
        );
    }

    /// The detail of a `RESOURCE_LIMIT_EXCEEDED` resolution failure, read
    /// through its code.
    fn limit_exceeded_detail(err: &Error) -> &str {
        assert_eq!(
            err.spec_code(),
            Some(ErrorCode::ResourceLimitExceeded),
            "{err:?}"
        );
        match err {
            Error::Btcr2(e) => e.detail(),
            other => panic!("expected Error::Btcr2(_), got {other:?}"),
        }
    }

    /// A source that holds the content but reports it over its own bound
    /// fails the resolve as `RESOURCE_LIMIT_EXCEEDED`, not as a failed source:
    /// the store answered. The detail names the source's bound, which is not
    /// this resolver's, and no beacon is scanned after it.
    #[test]
    fn a_source_reporting_too_large_content_fails_as_a_resource_limit() {
        let (did, cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(TooLargeCas::default());

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the genesis document is over the source's bound");

        assert!(!matches!(err, Error::ContentSource(_)), "{err:?}");
        assert_eq!(
            limit_exceeded_detail(&err),
            format!(
                "content {cid} is larger than 1000 bytes, the most the content source reads for one object"
            )
        );
        let source = client.content_source.as_ref().expect("a source");
        assert_eq!(*source.fetched.borrow(), vec![cid]);
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// Bytes a source returns over the most this resolver fetches for one
    /// object (a source with no bound of its own) fail the resolve as
    /// `RESOURCE_LIMIT_EXCEEDED`, with a detail naming that bound.
    #[test]
    fn oversized_bytes_from_a_source_fail_as_a_resource_limit() {
        let (did, cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(OversizedCas);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the answer is over the bound");

        assert_eq!(
            limit_exceeded_detail(&err),
            format!(
                "content {cid} is larger than {MAX_ANNOUNCEMENT_BYTES} bytes, the most this resolver fetches for one object"
            )
        );
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// Bytes of exactly the per-object bound are not refused by the client:
    /// the core judges them, and since they do not hash to the genesis hash
    /// the genesis document is not available (`MISSING_GENESIS_DOCUMENT`,
    /// resolve.md:87).
    #[test]
    fn content_at_the_bound_is_left_to_the_core() {
        let (did, cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([(cid, vec![b'x'; MAX_ANNOUNCEMENT_BYTES])]));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the bytes are not the genesis document");

        assert_eq!(
            err.spec_code(),
            Some(ErrorCode::MissingGenesisDocument),
            "{err:?}"
        );
        assert_eq!(fetched(&client), vec![cid]);
    }

    /// The tally admits content up to the cap exactly (sixteen objects of the
    /// per-object bound fill the default cap) and refuses one byte more,
    /// naming the cap.
    #[test]
    fn the_content_tally_allows_the_cap_and_refuses_one_byte_more() {
        assert_eq!(
            MAX_CONTENT_BYTES_PER_RESOLVE,
            16 * MAX_ANNOUNCEMENT_BYTES,
            "the cap is sixteen objects of the per-object bound"
        );
        let mut tally = ContentTally::new(MAX_CONTENT_BYTES_PER_RESOLVE);
        for _ in 0..16 {
            tally
                .add(MAX_ANNOUNCEMENT_BYTES)
                .expect("the cap admits sixteen objects of the bound");
        }
        let err = tally.add(1).expect_err("one byte past the cap");
        assert_eq!(
            limit_exceeded_detail(&err),
            "the resolve fetched more than 67108864 bytes of content, the most this resolver fetches for one resolution"
        );

        let mut tally = ContentTally::new(10);
        tally.add(7).expect("under the cap");
        let err = tally.add(usize::MAX).expect_err("an overflowing total");
        limit_exceeded_detail(&err);
        tally
            .add(3)
            .expect("a refused add counts nothing, so the cap still admits three");
    }

    /// The per-resolve cap is wired into the content round: with the cap at
    /// the genesis document's length the resolve succeeds, and one byte lower
    /// it fails `RESOURCE_LIMIT_EXCEEDED` naming the cap. The fetch is made
    /// once in both cases, and the failing one scans no beacon after it.
    #[test]
    fn a_resolve_at_the_content_cap_succeeds_and_one_byte_lower_fails() {
        let (did, cid, bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let len = bytes.len();
        let client = |cap: usize| {
            Client::new("http://fake".to_string(), FakeTransport::new("[]"))
                .with_content_source(FakeCas::new([(cid, bytes.clone())]))
                .with_content_byte_cap(cap)
        };

        let at_cap = client(len);
        let result = at_cap
            .resolve(&did, ResolutionOptions::default())
            .expect("content of exactly the cap is fetched");
        assert_eq!(result.document_metadata.version_id.get(), 1);
        assert_eq!(fetched(&at_cap), vec![cid]);

        let below = client(len - 1);
        let err = below
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the genesis document is over the cap");
        assert_eq!(
            limit_exceeded_detail(&err),
            format!(
                "the resolve fetched more than {} bytes of content, the most this resolver fetches for one resolution",
                len - 1
            )
        );
        assert_eq!(fetched(&below), vec![cid]);
        assert_eq!(
            below.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// The budget is an exact bound, not an approximate one: a resolve that
    /// needs K calls (tip, every history page, the block request) succeeds
    /// with a budget of K and fails after exactly K - 1 calls with K - 1.
    #[test]
    fn resolve_fits_a_budget_equal_to_its_requests_and_fails_one_below() {
        let (did, update, txs) = announced_expiring_update();
        let opts = || options_with_updates(vec![update.clone()]);

        let measured = Client::new("http://fake".to_string(), FakeTransport::new(&txs));
        let result = measured.resolve(&did, opts()).expect("the update applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        let needed = measured.transport.call_count();
        let paths = measured.transport.seen_paths();
        assert!(
            paths.iter().any(|p| p.ends_with("/blocks/tip/height"))
                && paths.iter().any(|p| p.ends_with("/txs"))
                && paths.iter().any(|p| p.contains("/block/")),
            "the measured resolve exercises all three kinds of call: {paths:?}"
        );

        let exact = Client::new("http://fake".to_string(), FakeTransport::new(&txs))
            .with_request_budget(NonZeroUsize::new(needed).expect("a resolve makes calls"));
        let result = exact
            .resolve(&did, opts())
            .expect("a budget equal to the calls needed suffices");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(exact.transport.call_count(), needed);

        let short = Client::new("http://fake".to_string(), FakeTransport::new(&txs))
            .with_request_budget(NonZeroUsize::new(needed - 1).expect("more than one call"));
        let err = short
            .resolve(&did, opts())
            .expect_err("one request short of the need fails");
        let detail = resource_limit_detail(err);
        assert!(detail.contains(&(needed - 1).to_string()), "{detail}");
        assert_eq!(short.transport.call_count(), needed - 1);
    }

    #[test]
    fn client_defaults_to_the_default_request_budget() {
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        assert_eq!(client.request_budget(), DEFAULT_REQUEST_BUDGET);
        assert_eq!(DEFAULT_REQUEST_BUDGET.get(), 1000);
    }

    /// Thirty full pages of third-party payments to the beacon, then the real
    /// announcement: every page is fetched, and only the announcement is
    /// retained.
    #[test]
    fn address_history_keeps_one_signal_among_thirty_pages_of_payments() {
        let (announcement, beacon) = announcement_and_beacon();
        let want = announcement["txid"].as_str().expect("txid").to_string();
        let transport = chained_history(thirty_pages_then_the_announcement(
            incoming_payment_tx_json,
            &beacon,
            announcement,
        ));

        let history = esplora::address_history(
            &transport,
            history_request(&beacon),
            &beacon,
            &mut fresh_budget(),
        )
        .expect("the history walks to its end");
        assert_eq!(txids(&history), vec![want]);
        assert_eq!(transport.seen_paths().len(), 31, "every page is fetched");
    }

    /// Thirty full pages of ordinary spends FROM the beacon (a busy address
    /// named as a beacon), then the real announcement: the spends carry no
    /// signal and are dropped; only the announcement is retained.
    #[test]
    fn address_history_keeps_one_signal_among_thirty_pages_of_non_signal_spends() {
        let (announcement, beacon) = announcement_and_beacon();
        let want = announcement["txid"].as_str().expect("txid").to_string();
        let pages =
            thirty_pages_then_the_announcement(non_signal_spend_tx_json, &beacon, announcement);
        let spend: Transaction =
            serde_json::from_value(pages[0][0].clone()).expect("the spend deserializes");
        assert!(
            did_btcr2::beacon::spends_from(&spend, &beacon),
            "the filler does spend from the beacon"
        );
        let transport = chained_history(pages);

        let history = esplora::address_history(
            &transport,
            history_request(&beacon),
            &beacon,
            &mut fresh_budget(),
        )
        .expect("the history walks to its end");
        assert_eq!(txids(&history), vec![want]);
        assert_eq!(transport.seen_paths().len(), 31, "every page is fetched");
    }

    /// Paging is decided on the page the indexer served: a full first page
    /// that filters to nothing is still followed by its continuation.
    #[test]
    fn address_history_pages_past_a_page_that_filters_to_empty() {
        let (announcement, beacon) = announcement_and_beacon();
        let want = announcement["txid"].as_str().expect("txid").to_string();
        let first: Vec<serde_json::Value> = (0..esplora::ESPLORA_PAGE_SIZE as u32)
            .map(|i| filler_tx_json(0x8000 + i, 150 - i))
            .collect();
        let key = oldest_txid(&first);
        let transport = chained_history(vec![first, vec![announcement]]);

        let history = esplora::address_history(
            &transport,
            history_request(&beacon),
            &beacon,
            &mut fresh_budget(),
        )
        .expect("the history walks to its end");
        assert_eq!(txids(&history), vec![want]);
        let paths = transport.seen_paths();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(
            paths[1].ends_with(&format!("/txs/chain/{key}")),
            "{paths:?}"
        );
    }

    /// A signal-shaped transaction whose inputs carry no prevout cannot be
    /// judged; it is kept, so the resolver can refuse it.
    #[test]
    fn address_history_keeps_an_undecidable_signal_shaped_transaction() {
        let (announcement, beacon) = announcement_and_beacon();
        let undecidable = without_prevouts(announcement);
        let want = undecidable["txid"].as_str().expect("txid").to_string();
        let transport = chained_history(vec![vec![undecidable]]);

        let history = esplora::address_history(
            &transport,
            history_request(&beacon),
            &beacon,
            &mut fresh_budget(),
        )
        .expect("a one-page history");
        assert_eq!(txids(&history), vec![want]);
    }

    /// A transaction without prevouts but also without a signal is dropped:
    /// the resolver skips it on its shape before it would judge its spends.
    #[test]
    fn address_history_drops_an_undecidable_transaction_without_a_signal() {
        let (announcement, beacon) = announcement_and_beacon();
        let want = announcement["txid"].as_str().expect("txid").to_string();
        let spk = beacon.script_pubkey().to_hex_string();
        let undecidable = without_prevouts(incoming_payment_tx_json(0x9000, 150, &spk));
        let tx: Transaction =
            serde_json::from_value(undecidable.clone()).expect("the payment deserializes");
        assert_eq!(
            did_btcr2::beacon::classify_spend(&tx, &beacon),
            did_btcr2::beacon::BeaconSpend::Undecidable
        );
        let transport = chained_history(vec![vec![undecidable, announcement]]);

        let history = esplora::address_history(
            &transport,
            history_request(&beacon),
            &beacon,
            &mut fresh_budget(),
        )
        .expect("a one-page history");
        assert_eq!(txids(&history), vec![want]);
    }

    /// A payment TO the beacon whose last output is a well-formed signal is
    /// still dropped: it does not spend from the beacon.
    #[test]
    fn address_history_drops_a_signal_shaped_payment_to_the_beacon() {
        let (announcement, beacon) = announcement_and_beacon();
        let spk = beacon.script_pubkey().to_hex_string();
        let mut payment = incoming_payment_tx_json(0xa000, 150, &spk);
        let signal_output = announcement["vout"]
            .as_array()
            .and_then(|outs| outs.last())
            .expect("the announcement has outputs")
            .clone();
        payment["vout"]
            .as_array_mut()
            .expect("vout is an array")
            .push(signal_output);
        let tx: Transaction =
            serde_json::from_value(payment.clone()).expect("the payment deserializes");
        assert!(
            did_btcr2::beacon::signal_bytes(&tx).is_some(),
            "signal-shaped"
        );
        assert_eq!(
            did_btcr2::beacon::classify_spend(&tx, &beacon),
            did_btcr2::beacon::BeaconSpend::DoesNotSpend
        );
        let transport = chained_history(vec![vec![payment]]);

        let history = esplora::address_history(
            &transport,
            history_request(&beacon),
            &beacon,
            &mut fresh_budget(),
        )
        .expect("a one-page history");
        assert!(history.is_empty(), "{:?}", txids(&history));
    }

    /// Mempool entries on the first page pass the same filter: an
    /// unconfirmed payment and an unconfirmed ordinary spend are dropped, an
    /// unconfirmed signal-shaped spend from the beacon is kept.
    #[test]
    fn address_history_filters_mempool_entries_by_the_same_rule() {
        let (announcement, beacon) = announcement_and_beacon();
        let spk = beacon.script_pubkey().to_hex_string();
        let unconfirmed = |mut tx: serde_json::Value| {
            tx["status"] = serde_json::json!({ "confirmed": false });
            tx
        };
        let pending_signal = unconfirmed(announcement);
        let want = pending_signal["txid"].as_str().expect("txid").to_string();
        let page = vec![
            unconfirmed(incoming_payment_tx_json(0xb000, 0, &spk)),
            unconfirmed(non_signal_spend_tx_json(0xb001, 0, &spk)),
            pending_signal,
        ];
        let transport = chained_history(vec![page]);

        let history = esplora::address_history(
            &transport,
            history_request(&beacon),
            &beacon,
            &mut fresh_budget(),
        )
        .expect("a one-page history");
        assert_eq!(txids(&history), vec![want]);
        assert_eq!(
            transport.seen_paths().len(),
            1,
            "no confirmed entry, no continuation"
        );
    }

    /// End to end: the announcement served without prevouts survives the
    /// driver's filter, and the core refuses to judge it rather than resolve
    /// to the older document.
    #[test]
    fn resolve_refuses_an_undecidable_signal_that_survives_the_filter() {
        let (did, update, txs) = announced_expiring_update();
        let page: Vec<serde_json::Value> = serde_json::from_str::<Vec<serde_json::Value>>(&txs)
            .expect("the served body is JSON")
            .into_iter()
            .map(without_prevouts)
            .collect();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&serde_json::Value::Array(page).to_string()),
        );

        let err = client
            .resolve(&did, options_with_updates(vec![update]))
            .expect_err("an announcement without prevouts cannot be judged");
        assert!(
            matches!(
                &err,
                Error::Btcr2(e) if matches!(
                    e.driver_error(),
                    Some(did_btcr2::resolver::DriverError::MissingPrevout { .. })
                )
            ),
            "got {err:?}"
        );
    }

    /// A first page short of [`esplora::ESPLORA_PAGE_SIZE`] confirmed
    /// transactions is the whole history: no continuation is requested, and
    /// mempool entries on that page do not count toward the page size.
    #[test]
    fn resolve_does_not_page_past_a_short_first_page() {
        let (did, update, txs) = announced_expiring_update();
        let mut page: Vec<serde_json::Value> =
            serde_json::from_str(&txs).expect("the served body is JSON");
        // Mempool traffic on the same address: carried through, not counted.
        let mut pending = filler_tx_json(0x2000, 0);
        pending["status"] = serde_json::json!({ "confirmed": false });
        page.insert(0, pending);

        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&serde_json::Value::Array(page).to_string()),
        );
        let result = client
            .resolve(&did, options_with_updates(vec![update]))
            .expect("a one-page history resolves");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert!(
            !client
                .transport
                .seen_paths()
                .iter()
                .any(|p| p.contains("/txs/chain/")),
            "a short first page is the whole history: {:?}",
            client.transport.seen_paths()
        );
    }

    /// A `versionTime` bound is evaluated against the announcing block's
    /// `mediantime`, which the facade fetches through the block route: one
    /// second after the served mediantime (1_699_996_400) the update applies,
    /// one second before it the DID resolves to version 1. The header time
    /// the announcement carries (1_700_000_000) is an hour later and plays
    /// no part.
    #[test]
    fn resolve_evaluates_version_time_against_the_fetched_mediantime() {
        let (did, update, txs) = announced_expiring_update();
        for (version_time, expected_version) in [(1_699_996_401i64, 2u64), (1_699_996_399, 1)] {
            let client = Client::new("http://fake".to_string(), FakeTransport::new(&txs));
            let result = client
                .resolve(&did, {
                    let mut options = options_with_updates(vec![update.clone()]);
                    options.version_time = VersionTime::try_from(version_time).ok();
                    options
                })
                .expect("a versionTime bound resolves");
            assert_eq!(
                result.document_metadata.version_id.get(),
                expected_version,
                "versionTime {version_time} against mediantime 1699996400"
            );
            assert!(
                client
                    .transport
                    .seen_paths()
                    .iter()
                    .any(|p| p.contains("/block/")),
                "the block was fetched for the bound: {:?}",
                client.transport.seen_paths()
            );
        }
    }

    /// A caller-pinned `chain_tip_height` is used as given: the facade issues
    /// no `/blocks/tip/height` request, and an endpoint that cannot answer
    /// one does not fail the resolve. The pinned tip is what confirmations
    /// and the `minConf` gate are measured against.
    #[test]
    fn resolve_uses_a_pinned_tip_without_fetching_one() {
        let (did, update, txs) = announced_expiring_update();
        let transport = FakeTransport {
            tip_status: Some(500),
            ..FakeTransport::new(&txs)
        };
        let client = Client::new("http://fake".to_string(), transport);

        let result = client
            .resolve(&did, {
                let mut options = options_with_updates(vec![update]);
                // Announcement at height 100: ten confirmations against
                // this tip.
                options.chain_tip_height = Some(109);
                options
            })
            .expect("a pinned tip resolves without the tip endpoint");

        assert!(
            !client
                .transport
                .seen_paths()
                .iter()
                .any(|p| p.ends_with("/blocks/tip/height")),
            "no tip request was issued: {:?}",
            client.transport.seen_paths()
        );
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(
            result.document_metadata.confirmations, 10,
            "confirmations are measured against the pinned tip"
        );

        // Without a pin the same endpoint fault fails the resolve: the tip is
        // required, not optional.
        let transport = FakeTransport {
            tip_status: Some(500),
            ..FakeTransport::new(&txs)
        };
        let client = Client::new("http://fake".to_string(), transport);
        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("an unpinned tip must be fetched, and the fetch failed");
        assert!(
            matches!(
                err,
                Error::Transport(TransportError::Status { status: 500, .. })
            ),
            "got {err:?}"
        );
    }

    /// `ResolutionOptions::min_conf` reaches the core unchanged: with the tip
    /// in the announcement's own block (one confirmation) the default of six
    /// skips the update and the DID resolves to version 1, and `minConf: 1`
    /// applies it. The tip the facade fetched is what the count is measured
    /// against.
    #[test]
    fn resolve_honours_min_conf_against_the_fetched_tip() {
        let (did, update, txs) = announced_expiring_update();
        for (min_conf, expected_version) in [(None, 1u64), (MinConf::new(1), 2u64)] {
            let transport = FakeTransport {
                tip: 100,
                ..FakeTransport::new(&txs)
            };
            let client = Client::new("http://fake".to_string(), transport);
            let result = client
                .resolve(&did, {
                    let mut options = options_with_updates(vec![update.clone()]);
                    options.min_conf = min_conf;
                    options
                })
                .expect("a signal short of minConf is skipped, not an error");
            assert_eq!(
                result.document_metadata.version_id.get(),
                expected_version,
                "minConf {min_conf:?} against a one-confirmation announcement"
            );
        }
    }

    /// The served block's mediantime is one second after the proof's
    /// `expires`: the core rejects the update as `INVALID_DID_UPDATE` and the
    /// client surfaces it unchanged inside the resolver error.
    #[test]
    fn resolve_rejects_an_update_that_expired_before_the_fetched_mediantime() {
        let (did, update, txs) = announced_expiring_update();
        let transport = FakeTransport {
            block_body: block_body(&"00".repeat(32), fixture_expires(&update).timestamp() + 1),
            ..FakeTransport::new(&txs)
        };
        let client = Client::new("http://fake".to_string(), transport);

        let err = client
            .resolve(&did, options_with_updates(vec![update]))
            .expect_err("an update that expired before its announcing block is rejected");

        match err {
            Error::Btcr2(e) if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("expires is before the announcing block"),
                    "message must name the expires check, got: {msg}"
                )
            }
            other => panic!("expected Btcr2 with INVALID_DID_UPDATE, got {other:?}"),
        }
    }

    /// The fake answers `GET /block/{zeros}` with a body whose `id` is a
    /// different block. That is the transport misbehaving, not the DID's
    /// update being invalid: the client reports a malformed response naming
    /// both hashes and applies nothing.
    #[test]
    fn resolve_rejects_a_block_body_for_a_different_block() {
        let (did, update, txs) = announced_expiring_update();
        let transport = FakeTransport {
            block_body: block_body(&"11".repeat(32), 1_699_996_400),
            ..FakeTransport::new(&txs)
        };
        let client = Client::new("http://fake".to_string(), transport);

        let err = client
            .resolve(&did, options_with_updates(vec![update]))
            .expect_err("a block body for the wrong block is rejected");

        match err {
            Error::Transport(TransportError::Malformed(msg)) => assert!(
                msg.contains(&"11".repeat(32)) && msg.contains(&"00".repeat(32)),
                "message must name both the served and the requested block, got: {msg}"
            ),
            other => panic!("expected Transport(Malformed), got {other:?}"),
        }
    }

    /// The history the client feeds back is keyed by the address segment of
    /// the request path, read off the path itself — host and base prefix
    /// ignored, the address text untouched.
    #[test]
    fn address_segment_reads_the_address_from_a_txs_path() {
        assert_eq!(
            address_segment("/api/address/tb1q7mss0haz2pjzh6kry4ythrat3mpk4rj5hhgy4l/txs")
                .expect("a /txs path is routable"),
            "tb1q7mss0haz2pjzh6kry4ythrat3mpk4rj5hhgy4l"
        );
        assert_eq!(
            address_segment("/address/mtA1SshFsJtD2Di1KBSTmyuD23eBqUekQ3/txs")
                .expect("a base-less /txs path is routable"),
            "mtA1SshFsJtD2Di1KBSTmyuD23eBqUekQ3"
        );
    }

    /// A request shape the client cannot key by address is a typed error that
    /// names the path, not a guessed key and not a panic.
    #[test]
    fn address_segment_rejects_another_endpoint_shape() {
        for path in [
            "/address/tb1qexample/utxo",
            "/block/0000000000000000000000000000000000000000000000000000000000000000",
            "/txs",
            "",
        ] {
            match address_segment(path) {
                Err(Error::UnroutableRequest(reported)) => assert_eq!(reported, path),
                other => panic!("expected UnroutableRequest for `{path}`, got {other:?}"),
            }
        }
    }

    /// An externally-created (`x1`) DID whose sidecar has no genesis document
    /// cannot be resolved by this client: the core asks for the genesis
    /// document by its hash, the client has no content source and answers not
    /// available, and the core raises `MISSING_GENESIS_DOCUMENT` (resolve.md:87),
    /// which the client surfaces unchanged inside `Error::Btcr2`. The genesis
    /// document is asked for before any beacon is scanned, so no beacon
    /// request is issued and the history body is never consulted.
    #[test]
    fn resolve_external_without_genesis_is_missing_genesis_document() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
            .parse()
            .expect("a well-formed external DID parses");

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("no genesis source");

        let Error::Btcr2(inner) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(inner.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        let details = inner.problem_details();
        assert_eq!(
            details["type"],
            ErrorCode::MissingGenesisDocument.type_uri()
        );
        assert_eq!(inner.detail(), genesis_not_available_detail(&did));
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()],
            "no beacon request is issued"
        );
    }

    #[test]
    fn transport_non_2xx_is_typed_error() {
        let transport = FakeTransport::with_status(500);
        let client = Client::new("http://fake".to_string(), transport);
        let pk = test_public_key();

        let doc = client
            .create(&pk, Network::Signet)
            .expect("create succeeds");
        let did: Did = doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("a 500 response is an error, not a panic");

        match err {
            Error::Transport(TransportError::Status { status, .. }) => {
                assert_eq!(status, 500);
            }
            other => panic!("expected a typed Status transport error, got {other:?}"),
        }
    }

    // ── Task 2: update / deactivate + build/broadcast split ──────────────────

    const TEST_SK_BYTES: [u8; 32] = [0x07; 32];

    fn test_secret_key() -> SecretKey {
        SecretKey::from_slice(&TEST_SK_BYTES).expect("[7u8; 32] is a valid secret key")
    }

    /// The same key material as [`test_secret_key`] but as the crate-owned
    /// newtype the DID-update signing path (`update_sk`) now takes.
    fn test_update_sk() -> did_btcr2::key::SecretKey {
        did_btcr2::key::SecretKey::try_from(TEST_SK_BYTES).expect("[7u8; 32] is a valid secret key")
    }

    fn test_keyed_sk_pk() -> (SecretKey, PublicKey) {
        let secp = Secp256k1::new();
        let sk = test_secret_key();
        let pk = sk.public_key(&secp);
        (sk, pk)
    }

    /// A benign update patch that removes `capabilityDelegation` (keeps
    /// the document conformant; matches the core's `benign_patch`).
    fn benign_patch() -> Patch {
        serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/capabilityDelegation"}
        ]))
        .expect("benign patch is valid RFC-6902")
    }

    /// Build a created genesis document + its DID + the `#initialKey` vm id.
    fn created_doc<T: BtcTransport>(client: &Client<T>) -> (Document, Did, String) {
        let (_sk, pk) = test_keyed_sk_pk();
        let doc = client
            .create(&pk, Network::Mutinynet)
            .expect("create succeeds");
        let did: Did = doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");
        let vm_id = format!("{}#initialKey", did.encode());
        (doc, did, vm_id)
    }

    #[test]
    fn update_broadcasts_returns_txid() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v1 = NonZeroU64::new(1).expect("1 is non-zero");

        let txid = client
            .update(
                &doc,
                benign_patch(),
                &vm_id,
                test_update_sk(),
                sk,
                v1,
                &beacon_id(&doc, 1), // the P2WPKH default beacon (spendable by the DID key)
                Fee::Absolute(1_000),
                None,
            )
            .expect("update broadcasts and returns a txid");

        // A txid is returned and exactly one POST /tx was issued.
        assert_eq!(
            client.transport.post_tx_count(),
            1,
            "update broadcasts once"
        );
        assert!(!txid.to_string().is_empty(), "a txid is returned");
    }

    /// The signed update the client announces carries the spec's pinned
    /// `@context` on both the update and its proof — the array a conforming
    /// resolver requires (did-btcr2/src/operations/resolve.md, "Check
    /// update.proof"). Observed here, at the layer callers use, so the
    /// core's emitter cannot drift without a client-visible failure.
    #[test]
    fn update_emits_pinned_context() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let update = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");

        let pinned = serde_json::json!(did_btcr2::UPDATE_CONTEXT);
        assert_eq!(
            update.as_ref()["@context"],
            pinned,
            "the emitted update @context is the pinned array"
        );
        assert_eq!(
            update.as_ref()["proof"]["@context"],
            pinned,
            "the emitted proof @context is the pinned array"
        );
    }

    /// A `current_version_id` of `NonZeroU64::MAX` makes `checked_add(1)`
    /// overflow. That check is the FIRST statement in `update` (before any
    /// signing/build/broadcast), so it must short-circuit with a typed
    /// `Error::VersionIdOverflow` and issue ZERO transport calls — never panic.
    #[test]
    fn update_rejects_version_id_overflow() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://unused".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let max = NonZeroU64::new(u64::MAX).expect("u64::MAX is non-zero");

        let err = client
            .update(
                &doc,
                benign_patch(),
                &vm_id,
                test_update_sk(),
                sk,
                max,
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
            )
            .expect_err("a MAX version id must not increment");

        match err {
            Error::VersionIdOverflow => {}
            other => panic!("expected VersionIdOverflow, got {other:?}"),
        }
        assert_eq!(
            client.transport.call_count(),
            0,
            "the overflow check precedes all I/O"
        );
    }

    /// Same as `update_rejects_version_id_overflow`, for `deactivate` — its
    /// `checked_add(1)` is likewise the first statement, so a `NonZeroU64::MAX`
    /// version id yields `Error::VersionIdOverflow` with zero transport calls.
    #[test]
    fn deactivate_rejects_version_id_overflow() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://unused".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let max = NonZeroU64::new(u64::MAX).expect("u64::MAX is non-zero");

        let err = client
            .deactivate(
                &doc,
                &vm_id,
                test_update_sk(),
                sk,
                max,
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
            )
            .expect_err("a MAX version id must not increment");

        match err {
            Error::VersionIdOverflow => {}
            other => panic!("expected VersionIdOverflow, got {other:?}"),
        }
        assert_eq!(
            client.transport.call_count(),
            0,
            "the overflow check precedes all I/O"
        );
    }

    #[test]
    fn broadcast_rejects_txid_mismatch() {
        // a 200 response whose body is a DIFFERENT txid must NOT be
        // reported as success. Without the cross-check the facade would return
        // the locally computed txid and treat the broadcast as landed; the fake
        // echoes an all-zero txid, so a correct facade rejects it.
        let transport = FakeTransport::with_wrong_txid();
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v1 = NonZeroU64::new(1).expect("1 is non-zero");

        let err = client
            .update(
                &doc,
                benign_patch(),
                &vm_id,
                test_update_sk(),
                sk,
                v1,
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
            )
            .expect_err("a 200 with a mismatched txid is not a successful broadcast");

        match err {
            Error::BroadcastRejected { .. } => {}
            other => panic!("expected BroadcastRejected on txid mismatch, got {other:?}"),
        }
        // The POST was issued (we reached broadcast), but it was rejected.
        assert_eq!(
            client.transport.post_tx_count(),
            1,
            "the broadcast was attempted before rejection"
        );
    }

    /// `Client::new` takes its base URL unchecked (creation needs none), so
    /// every operation that forms a request checks it first: a URL the core's
    /// rule refuses fails each one with `InvalidEsploraUrl` and no transport
    /// call, and carries no specification code.
    #[test]
    fn an_unusable_base_url_is_refused_before_any_request() {
        let good = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let (doc, did, vm_id) = created_doc(&good);
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let tx = good
            .build_update_tx(
                &doc,
                doc.construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
                    .expect("a signed update constructs"),
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect("the announcement builds against a usable URL");

        for url in [
            "ftp://h/api",
            "ws://h/api",
            "http://h/api?x=1",
            "http://h/api#x",
            "http://u:p@h/api",
            "/api",
        ] {
            let bad = Client::new(url.to_string(), FakeTransport::new("[]"));
            let resolved = bad.resolve(&did, ResolutionOptions::default());
            assert!(
                matches!(resolved, Err(Error::InvalidEsploraUrl(_))),
                "{url}: resolve: {:?}",
                resolved.map(|_| ())
            );
            let built = bad.build_update_tx(
                &doc,
                doc.construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
                    .expect("a signed update constructs"),
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            );
            assert!(
                matches!(built, Err(Error::InvalidEsploraUrl(_))),
                "{url}: build_update_tx: {:?}",
                built.map(|_| ())
            );
            let sent = bad.broadcast(&tx);
            let Err(err) = sent else {
                panic!("{url}: broadcast succeeded");
            };
            assert!(matches!(err, Error::InvalidEsploraUrl(_)), "{url}: {err:?}");
            assert_eq!(err.spec_code(), None);
            assert_eq!(bad.transport.call_count(), 0, "{url}: no request is made");
        }
    }

    /// The constructors that take an `--esplora-url` refuse an unusable one
    /// at construction; http and https are accepted.
    #[test]
    fn constructors_refuse_an_unusable_esplora_url() {
        let did = did_on(Network::Regtest);
        for url in [
            "ftp://h/api",
            "ws://h/api",
            "http://h/api?x=1",
            "http://h/api#x",
            "http://u:p@h/api",
        ] {
            let by_network =
                Client::with_network("regtest", Some(url.to_string()), FakeTransport::new("[]"));
            assert!(
                matches!(by_network, Err(Error::InvalidEsploraUrl(_))),
                "{url}: with_network"
            );
            let by_did =
                Client::for_did(&did, None, Some(url.to_string()), FakeTransport::new("[]"));
            assert!(
                matches!(by_did, Err(Error::InvalidEsploraUrl(_))),
                "{url}: for_did"
            );
        }
        for url in ["http://h/api", "https://h/api"] {
            let client =
                Client::for_did(&did, None, Some(url.to_string()), FakeTransport::new("[]"))
                    .expect("http and https are accepted");
            assert_eq!(client.base_url, url);
            Client::with_network("regtest", Some(url.to_string()), FakeTransport::new("[]"))
                .expect("http and https are accepted");
        }
    }

    #[test]
    fn a_reconstituted_announcement_relays_under_its_own_txid() {
        // A caller that must survive a crash between "the transaction reached
        // the network" and "the caller was told so" persists the announcement
        // BEFORE it relays it, and then holds only the bytes. Reading those bytes
        // back through `SignedBeaconTx` yields the SAME transaction — same txid —
        // so re-relaying it is not a second announcement.
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let signed = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");
        let tx = client
            .build_update_tx(
                &doc,
                signed,
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect("the announcement builds");
        let expected = tx.as_tx().txid();
        let raw = esploda::bitcoin::consensus::encode::serialize(tx.as_tx());

        let first = client.broadcast(&tx).expect("the first relay is accepted");

        let read_back: esploda::bitcoin::Transaction =
            esploda::bitcoin::consensus::encode::deserialize(&raw)
                .expect("the retained bytes decode to a transaction");
        let reconstituted =
            SignedBeaconTx::try_from(read_back).expect("and back to a beacon announcement");
        let again = client
            .broadcast(&reconstituted)
            .expect("re-relaying the same bytes is accepted");

        assert_eq!(first, expected);
        assert_eq!(
            again, expected,
            "a re-relay announces the SAME transaction, so a resume cannot fork the \
             DID it is completing"
        );
        assert_eq!(
            client.transport.post_tx_count(),
            2,
            "both relays went out; the node decides what to do with the second"
        );
    }

    #[test]
    fn build_update_tx_is_dry() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let signed = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");
        let tx = client
            .build_update_tx(
                &doc,
                signed,
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
                sk,
            )
            .expect("build_update_tx produces a signed beacon tx");

        // The build half issues ZERO POST /tx calls (the --dry-run entry point).
        assert_eq!(
            client.transport.post_tx_count(),
            0,
            "build_update_tx broadcasts nothing"
        );
        // The built tx's last output is OP_RETURN <32 bytes> (the beacon signal).
        let last = tx
            .as_tx()
            .output
            .last()
            .expect("the announce tx has at least one output");
        assert!(
            last.script_pubkey.is_op_return(),
            "last output is OP_RETURN"
        );
    }

    /// The id of the beacon at `index` of `doc`, as the document declares it.
    /// Tests name a beacon the way callers do: by an id read from the
    /// document the announcement is built on.
    fn beacon_id(doc: &Document, index: usize) -> ServiceId {
        doc.beacons()
            .nth(index)
            .expect("the document declares a beacon at this position")
            .id()
            .clone()
    }

    /// `doc` with the service at `index` retyped to `beacon_type` (a CAS or
    /// SMT beacon type), reparsed, and the reparsed service's id. The service
    /// keeps its `bitcoin:` endpoint, so the reparsed beacon has a valid
    /// address and only its type differs.
    fn with_beacon_type(doc: &Document, index: usize, beacon_type: &str) -> (Document, ServiceId) {
        let mut json = doc.as_ref().clone();
        json["service"][index]["type"] = serde_json::json!(beacon_type);
        let reparsed = Document::from_json_value(json)
            .expect("a document with a CAS or SMT beacon is still conformant");
        let retyped = reparsed
            .beacons()
            .nth(index)
            .expect("retyping a beacon keeps it in the beacon list");
        assert_ne!(
            retyped.beacon_type(),
            BeaconType::Singleton,
            "{beacon_type}"
        );
        assert_eq!(retyped.beacon_type().to_string(), beacon_type);
        let id = retyped.id().clone();
        (reparsed, id)
    }

    /// The announcement this client builds is a Singleton beacon signal, so a
    /// CAS or SMT beacon is refused, by name and type, before any request:
    /// the transport panics on any call.
    #[test]
    fn build_update_tx_refuses_a_non_singleton_beacon_before_any_request() {
        let client = Client::new("http://fake".to_string(), Untouchable);
        let (genesis, _did, vm_id) = created_doc(&client);
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        for (type_str, expected_type) in [
            ("CASBeacon", BeaconType::Cas),
            ("SMTBeacon", BeaconType::SparseMerkleTree),
        ] {
            for index in [1, 2] {
                let (edited, service_id) = with_beacon_type(&genesis, index, type_str);
                let signed = edited
                    .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
                    .expect("a signed update constructs against the edited document");
                let err = client
                    .build_update_tx(
                        &edited,
                        signed,
                        &service_id,
                        Fee::Absolute(1_000),
                        None,
                        test_secret_key(),
                    )
                    .expect_err("a non-Singleton beacon is refused");
                let message = err.to_string();
                match err {
                    Error::UnsupportedBeacon { id, beacon_type } => {
                        assert_eq!(id, service_id.to_string(), "{type_str} at {index}");
                        assert_eq!(beacon_type, expected_type, "{type_str} at {index}");
                    }
                    other => panic!("expected UnsupportedBeacon, got {other:?}"),
                }
                assert!(message.contains(&service_id.to_string()), "{message}");
                assert!(message.contains(type_str), "{message}");
            }
        }
    }

    /// `update` and `deactivate` both announce through `build_update_tx`, so
    /// both refuse a CAS beacon with no request made. The counts are read
    /// right after the two refusals: the positive control that follows makes
    /// a `/utxo` request of its own.
    #[test]
    fn update_and_deactivate_refuse_a_non_singleton_beacon_without_a_request() {
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let (genesis, _did, vm_id) = created_doc(&client);
        let (edited, service_id) = with_beacon_type(&genesis, 1, "CASBeacon");
        let v1 = NonZeroU64::new(1).expect("1 is non-zero");

        let updated = client.update(
            &edited,
            benign_patch(),
            &vm_id,
            test_update_sk(),
            test_secret_key(),
            v1,
            &service_id,
            Fee::Absolute(1_000),
            None,
        );
        match updated {
            Err(Error::UnsupportedBeacon { id, beacon_type }) => {
                assert_eq!(id, service_id.to_string());
                assert_eq!(beacon_type, BeaconType::Cas);
            }
            other => panic!("expected UnsupportedBeacon from update, got {other:?}"),
        }
        let deactivated = client.deactivate(
            &edited,
            &vm_id,
            test_update_sk(),
            test_secret_key(),
            v1,
            &service_id,
            Fee::Absolute(1_000),
            None,
        );
        match deactivated {
            Err(Error::UnsupportedBeacon { id, beacon_type }) => {
                assert_eq!(id, service_id.to_string());
                assert_eq!(beacon_type, BeaconType::Cas);
            }
            other => panic!("expected UnsupportedBeacon from deactivate, got {other:?}"),
        }
        assert_eq!(
            client.transport.call_count(),
            0,
            "a refused announcement makes no request"
        );
        assert_eq!(
            client.transport.post_tx_count(),
            0,
            "a refused announcement broadcasts nothing"
        );

        // The guard refuses by beacon type, not by document: the Singleton
        // beacon at index 0 of the same document still builds.
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let signed = edited
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the edited document");
        client
            .build_update_tx(
                &edited,
                signed,
                &beacon_id(&edited, 0),
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect("the Singleton beacon at index 0 still builds");
    }

    /// A beacon id the document does not declare is `NoBeacon`, naming the
    /// id, before any request: here the P2WPKH beacon of a DID created from
    /// another key, whose id differs from this document's only in the DID.
    #[test]
    fn build_update_tx_refuses_a_beacon_the_document_does_not_declare() {
        let client = Client::new("http://fake".to_string(), Untouchable);
        let (genesis, _did, vm_id) = created_doc(&client);
        let other_pk = SecretKey::from_slice(&[0x09; 32])
            .expect("[9u8; 32] is a valid secret key")
            .public_key(&Secp256k1::new());
        let other = client
            .create(&other_pk, Network::Mutinynet)
            .expect("create succeeds");
        let foreign = beacon_id(&other, 1);
        assert!(foreign.as_str().ends_with("#initialP2WPKH"), "{foreign}");
        assert_ne!(foreign, beacon_id(&genesis, 1), "the DIDs differ");
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let signed = genesis
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");
        let err = client
            .build_update_tx(
                &genesis,
                signed,
                &foreign,
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect_err("another DID's beacon is not this document's");
        assert!(
            matches!(err, Error::NoBeacon { ref id } if id == &foreign.to_string()),
            "got {err:?}"
        );
    }

    /// `doc` with a Singleton service `#rel` (a relative id) appended, sharing
    /// the P2WPKH beacon's endpoint, reparsed.
    fn with_relative_beacon(doc: &Document) -> Document {
        let mut json = doc.as_ref().clone();
        let endpoint = json["service"][1]["serviceEndpoint"].clone();
        json["service"]
            .as_array_mut()
            .expect("the document has a service array")
            .push(serde_json::json!({
                "id": "#rel",
                "type": "SingletonBeacon",
                "serviceEndpoint": endpoint,
            }));
        Document::from_json_value(json).expect("a relative service id is conformant")
    }

    /// A relative id names a service of the DID whose document declared it.
    /// `#rel` taken from DID A's document names no beacon of DID B's
    /// document, though B declares `#rel` too: the client refuses it rather
    /// than announce on B's beacon, before any request.
    #[test]
    fn build_update_tx_refuses_a_relative_id_from_another_dids_document() {
        let client = Client::new("http://fake".to_string(), Untouchable);
        let (genesis_b, _did_b, vm_id) = created_doc(&client);
        let other_pk = SecretKey::from_slice(&[0x09; 32])
            .expect("[9u8; 32] is a valid secret key")
            .public_key(&Secp256k1::new());
        let genesis_a = client
            .create(&other_pk, Network::Mutinynet)
            .expect("create succeeds");
        let did_a = genesis_a.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .to_string();
        let doc_a = with_relative_beacon(&genesis_a);
        let doc_b = with_relative_beacon(&genesis_b);
        let rel_a = beacon_id(&doc_a, 3);
        let rel_b = beacon_id(&doc_b, 3);
        assert_eq!(rel_a.as_str(), "#rel");
        assert_eq!(
            rel_a.as_str(),
            rel_b.as_str(),
            "both documents declare the same text"
        );
        assert_ne!(rel_a, rel_b, "but they name services of different DIDs");

        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let signed = doc_b
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against B's document");
        let err = client
            .build_update_tx(
                &doc_b,
                signed,
                &rel_a,
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect_err("A's `#rel` is not B's beacon");
        assert!(
            matches!(err, Error::NoBeacon { ref id } if *id == format!("{did_a}#rel")),
            "got {err:?}"
        );
    }

    /// A service id the document declares twice is refused as
    /// `DuplicateBeacon` before any request: the client does not announce on
    /// the first of the two.
    #[test]
    fn build_update_tx_refuses_a_service_id_the_document_declares_twice() {
        let client = Client::new("http://fake".to_string(), Untouchable);
        let (genesis, _did, vm_id) = created_doc(&client);
        let mut json = genesis.as_ref().clone();
        let copy = json["service"][1].clone();
        json["service"]
            .as_array_mut()
            .expect("the document has a service array")
            .push(copy);
        let doubled = Document::from_json_value(json)
            .expect("the parser does not refuse a repeated service id");
        assert_eq!(doubled.beacons().count(), 4);
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let signed = doubled
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the doubled document");
        let p2wpkh = beacon_id(&doubled, 1);
        let err = client
            .build_update_tx(
                &doubled,
                signed,
                &p2wpkh,
                Fee::Absolute(1_000),
                None,
                test_secret_key(),
            )
            .expect_err("an id declared twice is ambiguous");
        assert!(
            matches!(err, Error::DuplicateBeacon { ref id } if id == &p2wpkh.to_string()),
            "got {err:?}"
        );
    }

    #[test]
    fn rate_fee_measured_vsize_within_provisional_ceiling() {
        // the rate-fee path reuses the provisional single-input selection
        // for the exact `ceil(rate * measured_vsize)` fee. That reuse is only
        // sound while the measured vsize stays at or below the provisional
        // ceiling. Pin that invariant for the default P2WPKH beacon so a future
        // output/script change that breaks it is caught here.
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let signed = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");
        // A rate fee drives the two-build measure-then-rebuild path.
        let tx = client
            .build_update_tx(&doc, signed, &beacon_id(&doc, 1), Fee::Rate(1.0), None, sk)
            .expect("a rate-fee build succeeds within the provisional ceiling");

        let measured = tx.as_tx().vsize() as u64;
        assert!(
            measured <= funding::provisional_vsize(),
            "measured vsize {measured} exceeds the provisional ceiling {} — the \
             rate-fee single-input reuse is no longer sound",
            funding::provisional_vsize(),
        );
    }

    #[test]
    fn rate_fee_rejects_when_measured_fee_exceeds_inputs() {
        // Failure mode (the converse of the invariant test above): the rate
        // path selects a single input covering only the PROVISIONAL fee
        // (rate * PROVISIONAL_VSIZE), then rebuilds at the EXACT fee derived from
        // the MEASURED vsize. The legacy-P2PKH beacon (idx 0) has a ~148 vB input,
        // so its 1-in/2-out announce tx measures well past the 200 vB provisional
        // ceiling — making the exact fee larger than the provisionally-selected
        // input can cover. The coverage guard MUST reject this with
        // NoSpendableUtxo rather than silently rebuild an under-funded tx.
        //
        // rate = 100 sat/vB → provisional fee = 100 * 200 = 20_000. A 21_000-sat
        // input covers it (leaving a 1_000-sat, above-dust change output, so the
        // measured tx keeps both outputs and measures ~235 vB). The exact fee is
        // then 100 * ~235 ≈ 23_500 > 21_000, so the guard fires. The 100 sat/vB
        // rate amplifies the (measured − provisional) vsize gap into a multi-
        // thousand-sat fee gap, keeping the assertion robust to the ±1 vB jitter
        // of ECDSA signature lengths.
        let transport = FakeTransport::with_utxo_value(21_000);
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let signed = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");

        let err = client
            .build_update_tx(
                &doc,
                signed,
                &beacon_id(&doc, 0), // the legacy-P2PKH beacon: its larger input inflates the vsize past 200
                Fee::Rate(100.0),
                None,
                sk,
            )
            .expect_err("the exact rate fee exceeds the provisionally-selected input");

        assert!(
            matches!(err, Error::NoSpendableUtxo { .. }),
            "expected NoSpendableUtxo from the coverage guard, got {err:?}",
        );
    }

    #[test]
    fn rate_fee_rejection_reports_selected_input_not_address_total() {
        // Regression: the rate-fee coverage guard funds from a SINGLE
        // input (multi-input under a rate fee is rejected upstream), so the
        // `found_confirmed_sats` it reports must be that one selected input —
        // NOT the address-wide confirmed balance. Reporting the address total
        // would be self-contradictory here: with two confirmed 12_000-sat UTXOs
        // the address holds 24_000, which EXCEEDS the ~14_100-sat fee the single
        // 12_000 input cannot cover, so "found 24_000 / required 14_100" would
        // read as a surplus rather than the real single-input shortfall.
        //
        // rate = 60 sat/vB → provisional fee = 60 * PROVISIONAL_VSIZE(200) =
        // 12_000. `select` prefers the largest single UTXO that alone covers the
        // provisional fee: one 12_000 input covers 12_000 exactly, so exactly one
        // input is selected (inputs_total = 12_000), never triggering the
        // multi-input rejection. The measured 1-in/2-out P2PKH vsize (~235 vB)
        // then makes the exact fee ~14_100 > 12_000, firing the coverage guard.
        let transport = FakeTransport::with_utxo_values(vec![12_000, 12_000]);
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let signed = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");

        let err = client
            .build_update_tx(
                &doc,
                signed,
                &beacon_id(&doc, 0), // legacy-P2PKH beacon: its larger input inflates the vsize past 200
                Fee::Rate(60.0),
                None,
                sk,
            )
            .expect_err("the exact rate fee exceeds the single 12_000-sat input");

        match err {
            Error::NoSpendableUtxo {
                required_fee_sats,
                found_confirmed_sats,
                ..
            } => {
                // The reported "found" is the single selected input (12_000),
                // NOT the 24_000-sat address-wide total.
                assert_eq!(
                    found_confirmed_sats, 12_000,
                    "rate path must report the single selected input, not the address total",
                );
                // And the message stays internally coherent: found < required.
                assert!(
                    found_confirmed_sats < required_fee_sats,
                    "reported found ({found_confirmed_sats}) must be below the required fee \
                     ({required_fee_sats}) — a rate-fee rejection is a shortfall, never a surplus",
                );
            }
            other => panic!("expected NoSpendableUtxo from the coverage guard, got {other:?}"),
        }
    }

    #[test]
    fn rate_predicted_vsize_exact() {
        // The Fee::Rate rewire resolves the real on-chain fee from the
        // deterministic `predicted_vsize` of a SINGLE keyless unsigned build (no
        // build-twice signed measurement). For the single-input P2TR key-path
        // default-sighash case the prediction is EXACT, so it must equal the
        // finalized tx's real vsize AND the fee it sets must be the rate resolved
        // against that predicted vsize.
        use did_btcr2::Prevout;
        use esploda::bitcoin::{OutPoint, ScriptBuf};

        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let signed = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");

        // The P2TR beacon (idx 2) is derived from the DID key, so the test key
        // owns it — a single-input P2TR key-path prevout.
        let addr = doc
            .beacons()
            .nth(2)
            .expect("the key DID has a P2TR beacon at idx 2")
            .address()
            .clone();
        let spk: ScriptBuf = addr.script_pubkey();
        let value = 100_000u64;
        let prevout = Prevout {
            outpoint: OutPoint {
                txid: "0000000000000000000000000000000000000000000000000000000000000001"
                    .parse()
                    .expect("valid txid"),
                vout: 0,
            },
            value,
            script_pubkey: spk,
        };

        let rate = 5.0_f64;
        let unsigned = signed
            .build_unsigned(&addr, std::slice::from_ref(&prevout), 1_000, &addr)
            .expect("build_unsigned over the owned P2TR prevout");
        let v = unsigned.predicted_vsize();
        let abs_fee = funding::resolve_fee(Fee::Rate(rate), v).expect("a positive rate resolves");

        // Rebuild at the exact fee (matching build_update_tx), then sign+finalize.
        let unsigned_final = signed
            .build_unsigned(&addr, &[prevout], abs_fee, &addr)
            .expect("build_unsigned at the exact rate fee");
        let sigs = sign_beacon_tx(&unsigned_final, &sk).expect("sign the P2TR input");
        let signed_tx = unsigned_final.finalize(&sigs).expect("finalize");

        // (a) predicted vsize == the finalized tx's REAL vsize (exact, P2TR).
        assert_eq!(
            v,
            signed_tx.as_tx().vsize() as u64,
            "predicted_vsize must equal the finalized single-input P2TR tx vsize",
        );

        // (b) the finalized tx's actual on-chain fee equals the rate resolved
        // against the predicted vsize.
        let outputs_total: u64 = signed_tx.as_tx().output.iter().map(|o| o.value).sum();
        let actual_fee = value - outputs_total;
        assert_eq!(
            actual_fee, abs_fee,
            "the finalized fee must equal ceil(rate * predicted_vsize)",
        );
        assert_eq!(
            abs_fee,
            funding::resolve_fee(Fee::Rate(rate), v).expect("a positive rate resolves"),
            "the fee is set from predicted_vsize, not a build-twice measurement",
        );
    }

    #[test]
    fn rate_fee_covers_final_vsize_across_dust_crossing() {
        // Regression: a single-input rate fee must be sized on the FINAL output
        // set. When the funding value sits just above the provisional fee, the
        // provisional-fee build folds change to dust (1 output) while the lower
        // exact fee clears dust (2 outputs). Sizing the fee on the folded
        // 1-output build would under-pay the requested rate against the
        // 2-output tx that actually gets broadcast.
        use did_btcr2::Prevout;
        use esploda::bitcoin::{OutPoint, ScriptBuf};

        let rate = 5.0_f64;
        // Funding value inside the [provisional, provisional + change-dust]
        // window: provisional fee = rate * PROVISIONAL_VSIZE = 5 * 200 = 1_000;
        // the P2TR change output's dust threshold is ~330 sat, so a 1_200-sat
        // input folds change at the provisional fee and clears it at the lower
        // exact fee. The window is asserted below against the real dust value.
        let value = 1_200u64;

        let transport = FakeTransport::with_utxo_value(value);
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        let signed = doc
            .construct_signed_update(benign_patch(), v2, &vm_id, test_update_sk())
            .expect("a signed update constructs against the genesis document");

        // The P2TR beacon (idx 2) is derived from the DID key, so the test key
        // owns it — a single-input P2TR key-path prevout.
        let addr = doc
            .beacons()
            .nth(2)
            .expect("the key DID has a P2TR beacon at idx 2")
            .address()
            .clone();
        let spk: ScriptBuf = addr.script_pubkey();

        // Confirm we exercise the crossing window using the REAL dust value.
        let dust = spk.dust_value().to_sat();
        let provisional = funding::resolve_fee(Fee::Rate(rate), funding::provisional_vsize())
            .expect("a positive rate resolves");
        assert!(
            value >= provisional && value - provisional <= dust,
            "funding value {value} must sit in the [provisional {provisional}, \
             provisional + dust {}] window",
            provisional + dust,
        );

        // At the provisional fee the change folds to dust (1 output): a naive
        // prediction on this build understates the final vsize.
        let prevout = Prevout {
            outpoint: OutPoint {
                txid: "0000000000000000000000000000000000000000000000000000000000000001"
                    .parse()
                    .expect("valid txid"),
                vout: 0,
            },
            value,
            script_pubkey: spk,
        };
        let folded = signed
            .build_unsigned(&addr, std::slice::from_ref(&prevout), provisional, &addr)
            .expect("provisional build folds change to dust");
        assert_eq!(
            folded.as_tx().output.len(),
            1,
            "the provisional fee folds change to dust (single OP_RETURN output)",
        );

        // The real build sizes the fee on the final (change-present) output set.
        let tx = client
            .build_update_tx(&doc, signed, &beacon_id(&doc, 2), Fee::Rate(rate), None, sk)
            .expect("a rate-fee build succeeds across the dust crossing");
        assert_eq!(
            tx.as_tx().output.len(),
            2,
            "the exact fee clears dust, adding a change output the provisional build folded",
        );

        let outputs_total: u64 = tx.as_tx().output.iter().map(|o| o.value).sum();
        let actual_fee = value - outputs_total;
        let final_vsize = tx.as_tx().vsize() as u64;
        let required =
            funding::resolve_fee(Fee::Rate(rate), final_vsize).expect("a positive rate resolves");
        assert!(
            actual_fee >= required,
            "finalized fee {actual_fee} must cover rate * final vsize {required} \
             (final vsize {final_vsize})",
        );
    }

    #[test]
    fn update_on_deactivated_rejected() {
        let transport = FakeTransport::new("[]");
        let client = Client::new("http://fake".to_string(), transport);
        let (genesis, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();

        // Build a deactivated document by applying the deactivate patch in JSON.
        let mut json = genesis.as_ref().clone();
        json.as_object_mut()
            .expect("document is an object")
            .insert("deactivated".to_string(), serde_json::json!(true));
        let deactivated =
            Document::from_json_value(json).expect("a deactivated document is still conformant");

        let v1 = NonZeroU64::new(1).expect("1 is non-zero");
        let err = client
            .update(
                &deactivated,
                benign_patch(),
                &vm_id,
                test_update_sk(),
                sk,
                v1,
                &beacon_id(&deactivated, 1),
                Fee::Absolute(1_000),
                None,
            )
            .expect_err("update on a deactivated document is rejected before broadcast");

        // The core Guard 0 surfaces as Error::Btcr2; no broadcast occurred.
        assert!(matches!(err, Error::Btcr2(_)), "got {err:?}");
        assert_eq!(
            client.transport.post_tx_count(),
            0,
            "a rejected update broadcasts nothing"
        );
    }

    #[test]
    fn broadcast_rejection_is_typed() {
        let transport = FakeTransport::with_broadcast_status(400);
        let client = Client::new("http://fake".to_string(), transport);
        let (doc, _did, vm_id) = created_doc(&client);
        let sk = test_secret_key();
        let v1 = NonZeroU64::new(1).expect("1 is non-zero");

        let err = client
            .update(
                &doc,
                benign_patch(),
                &vm_id,
                test_update_sk(),
                sk,
                v1,
                &beacon_id(&doc, 1),
                Fee::Absolute(1_000),
                None,
            )
            .expect_err("a non-2xx POST /tx is an error, not a panic");

        match err {
            Error::BroadcastRejected { .. } => {}
            other => panic!("expected BroadcastRejected, got {other:?}"),
        }
    }

    // ── Updates from an in-process content store ─────────────────────────────

    /// A confirmed Singleton Beacon signal: one input spending from `beacon`
    /// and one output, an `OP_RETURN` pushing the 32 bytes of `hash`.
    fn signal_tx_json(
        seed: u32,
        block_height: u32,
        beacon: &Address,
        hash: Sha256Hash,
    ) -> serde_json::Value {
        let mut tx =
            non_signal_spend_tx_json(seed, block_height, &beacon.script_pubkey().to_hex_string());
        tx["vout"] = serde_json::json!([{
            "scriptpubkey": format!("6a20{}", hex::encode(hash.as_bytes())),
            "value": 0,
        }]);
        tx
    }

    /// `txs` as the body of an Esplora `/address/{a}/txs` answer.
    fn txs_body(txs: Vec<serde_json::Value>) -> String {
        serde_json::Value::Array(txs).to_string()
    }

    /// The bytes a content store holds for `update`: its JSON text, which
    /// hashes to the update's JSON Document Hash (asserted, so a
    /// non-canonical serialization fails here rather than turning a test
    /// that expects the update to apply into one where it is not available).
    fn update_bytes(update: &Update) -> Vec<u8> {
        let bytes = serde_json::to_vec(update.as_ref()).expect("the update serializes");
        assert_eq!(
            sha256_of(&bytes),
            update.json_document_hash(),
            "the stored bytes are the update's JCS bytes"
        );
        bytes
    }

    /// A k1 DID, an update of its genesis document to version 2, signed by
    /// its key, and the beacon the tests announce the update from (the
    /// document's first).
    fn k1_with_update() -> (Did, Update, Address) {
        let client = Client::new("http://unused".to_string(), Untouchable);
        let (doc, did, vm_id) = created_doc(&client);
        let update = doc
            .construct_signed_update(
                benign_patch(),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the update signs against the genesis document");
        let beacon = doc
            .beacons()
            .next()
            .expect("the genesis document declares a beacon")
            .address()
            .clone();
        (did, update, beacon)
    }

    /// An x1 regtest DID whose genesis document carries the test key, that
    /// genesis document (the placeholder form a content store holds), an
    /// update of it to version 2 signed with `#key-0`, and its one beacon.
    fn x1_with_update() -> (Did, serde_json::Value, Update, Address) {
        use did_btcr2::key::PublicKeyExt as _;

        let mut genesis = x1_intermediate_json();
        genesis["verificationMethod"][0]["publicKeyMultibase"] =
            serde_json::json!(test_keyed_sk_pk().1.to_multikey());
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let client = Client::new("http://unused".to_string(), Untouchable);
        let (did, doc) = client
            .create_external(intermediate, Network::Regtest)
            .expect("create_external succeeds");
        let vm_id = format!("{}#key-0", did.encode());
        let update = doc
            .construct_signed_update(
                benign_patch(),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the update signs against the genesis document");
        let beacon = doc
            .beacons()
            .next()
            .expect("the genesis document declares a beacon")
            .address()
            .clone();
        (did, genesis, update, beacon)
    }

    /// [`x1_with_update`] plus a second update, to version 3, signed against
    /// the version-2 document. The version-2 document is reached by
    /// resolving the first update from the sidecar, since applying an update
    /// is not public API.
    fn x1_with_two_updates() -> (Did, serde_json::Value, Update, Update, Address) {
        let (did, genesis, u2, beacon) = x1_with_update();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7100,
                100,
                &beacon,
                u2.json_document_hash(),
            )])),
        );
        let mut options = ResolutionOptions::default();
        options.sidecar_data = Some(SidecarData::new(
            Some(genesis.clone()),
            vec![u2.clone()],
            None,
            None,
        ));
        let result = client
            .resolve(&did, options)
            .expect("the first update applies from the sidecar");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        let vm_id = format!("{}#key-0", did.encode());
        let second_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/authentication"}
        ]))
        .expect("the patch is valid RFC 6902");
        let u3 = result
            .document
            .construct_signed_update(
                second_patch,
                NonZeroU64::new(3).expect("3 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the second update signs against the version-2 document");
        (did, genesis, u2, u3, beacon)
    }

    /// An update the sidecar lacks is retrieved from the content store by the
    /// CID of the signal's `update_hash` and applied (resolve.md:163).
    #[test]
    fn resolve_fetches_an_update_the_sidecar_lacks_from_the_content_source() {
        let (did, update, beacon) = k1_with_update();
        let h = update.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x7001, 100, &beacon, h)])),
        )
        .with_content_source(FakeCas::new([(Cid::from(h), update_bytes(&update))]));

        let result = client
            .resolve(&did, ResolutionOptions::default())
            .expect("the update comes from the content store");

        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(fetched(&client), vec![Cid::from(h)]);
    }

    /// An x1 DID with no sidecar resolves its genesis document and an update
    /// both from the content store in one resolution: the genesis document
    /// first (resolve.md:87), then the update its beacon announces
    /// (resolve.md:163).
    #[test]
    fn resolve_fetches_the_genesis_document_and_an_update_from_the_content_source() {
        let (did, genesis, update, beacon) = x1_with_update();
        let (genesis_did, genesis_cid, genesis_bytes) = x1_genesis_from_cas(&genesis);
        assert_eq!(genesis_did, did);
        let h = update.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x7002, 100, &beacon, h)])),
        )
        .with_content_source(FakeCas::new([
            (genesis_cid, genesis_bytes),
            (Cid::from(h), update_bytes(&update)),
        ]));

        let result = client
            .resolve(&did, ResolutionOptions::default())
            .expect("the genesis document and the update come from the content store");

        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(result.document.as_ref()["id"].as_str(), Some(did.encode()));
        assert_eq!(fetched(&client), vec![genesis_cid, Cid::from(h)]);
    }

    /// An update the sidecar holds is taken from `update_lookup_table` and
    /// not retrieved (resolve.md:162-163), though the store holds it too.
    #[test]
    fn an_update_the_sidecar_holds_is_not_fetched() {
        let (did, update, beacon) = k1_with_update();
        let h = update.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x7003, 100, &beacon, h)])),
        )
        .with_content_source(FakeCas::new([(Cid::from(h), update_bytes(&update))]));

        let result = client
            .resolve(&did, options_with_updates(vec![update]))
            .expect("the update comes from the sidecar");

        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert!(fetched(&client).is_empty(), "{:?}", fetched(&client));
    }

    /// An update announced twice in one pass is retrieved once
    /// (resolve.md:163): the pass's content round asks for each hash once,
    /// and the second announcement, at or below the current version once the
    /// first applies, is only confirmed to be the same update.
    #[test]
    fn an_update_announced_twice_in_one_pass_is_fetched_once() {
        let (did, update, beacon) = k1_with_update();
        let h = update.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![
                signal_tx_json(0x7004, 101, &beacon, h),
                signal_tx_json(0x7005, 100, &beacon, h),
            ])),
        )
        .with_content_source(FakeCas::new([(Cid::from(h), update_bytes(&update))]));

        let result = client
            .resolve(&did, ResolutionOptions::default())
            .expect("the update comes from the content store");

        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(fetched(&client), vec![Cid::from(h)]);
    }

    /// A Singleton beacon address no test DID declares (a valid testnet,
    /// signet and mutinynet P2WPKH address).
    const ADDED_BEACON_ADDRESS: &str = "tb1q7mss0haz2pjzh6kry4ythrat3mpk4rj5hhgy4l";

    /// [`k1_with_update`]'s DID and announcing beacon, an update U1 to version
    /// 2 that adds a Singleton beacon at [`ADDED_BEACON_ADDRESS`], and an
    /// update U2 to version 3 signed against the version-2 document. The
    /// version-2 document is reached by resolving U1 from the sidecar, since
    /// applying an update is not public API.
    fn k1_beacon_addition_then_update() -> (Did, Update, Update, Address) {
        let (doc, did, vm_id) = created_doc(&Client::new("http://unused".to_string(), Untouchable));
        let addition: Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/service/-", "value": {
                "id": format!("{}#addedBeacon", did.encode()),
                "type": "SingletonBeacon",
                "serviceEndpoint": format!("bitcoin:{ADDED_BEACON_ADDRESS}"),
            }}
        ]))
        .expect("the patch is valid RFC 6902");
        let u1 = doc
            .construct_signed_update(
                addition,
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the beacon addition signs against the genesis document");
        let beacon = doc
            .beacons()
            .next()
            .expect("the genesis document declares a beacon")
            .address()
            .clone();

        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x700b,
                100,
                &beacon,
                u1.json_document_hash(),
            )])),
        );
        let after_u1 = client
            .resolve(&did, options_with_updates(vec![u1.clone()]))
            .expect("the beacon addition applies from the sidecar");
        assert_eq!(after_u1.document_metadata.version_id.get(), 2);
        let u2 = after_u1
            .document
            .construct_signed_update(
                benign_patch(),
                NonZeroU64::new(3).expect("3 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the second update signs against the version-2 document");
        (did, u1, u2, beacon)
    }

    /// Content fetched in one pass is not fetched again in a later pass
    /// (resolve.md:163). U1, from the sidecar, adds a beacon, so U2, fetched in
    /// the same pass's content round, is parked while the added beacon is
    /// scanned. The added beacon announces U2 again, and the later pass builds
    /// that tuple from the lookup table the fetched U2 joined. (A parked
    /// tuple keeps the update it was built with, so the repeat is what makes
    /// the later pass consult the table.)
    #[test]
    fn an_update_fetched_before_a_beacon_addition_is_not_fetched_again() {
        let (did, u1, u2, beacon) = k1_beacon_addition_then_update();
        let h2 = u2.json_document_hash();
        let added_beacon = ADDED_BEACON_ADDRESS
            .parse::<Address<NetworkUnchecked>>()
            .expect("the address parses")
            .assume_checked();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![
                signal_tx_json(0x700c, 100, &beacon, u1.json_document_hash()),
                signal_tx_json(0x700d, 101, &beacon, h2),
                signal_tx_json(0x700e, 102, &added_beacon, h2),
            ])),
        )
        .with_content_source(FakeCas::new([(Cid::from(h2), update_bytes(&u2))]));

        let result = client
            .resolve(&did, options_with_updates(vec![u1]))
            .expect("U1 applies from the sidecar and U2 from the content store");

        assert_eq!(result.document_metadata.version_id.get(), 3);
        let added = format!("/address/{ADDED_BEACON_ADDRESS}/txs");
        let seen = client.transport.seen_paths();
        assert!(
            seen.contains(&added),
            "a later pass scans the added beacon: {seen:?}"
        );
        assert_eq!(fetched(&client), vec![Cid::from(h2)]);
    }

    /// A content source that fails while fetching an update, not only a
    /// genesis document, fails the resolve as the client's own error with no
    /// specification code. The DID is key-based, so its genesis document is
    /// never fetched: the one content round is the update's, after the beacon
    /// history that announced it.
    #[test]
    fn a_content_source_failing_on_an_update_fails_the_resolve_without_a_spec_code() {
        let (did, update, beacon) = k1_with_update();
        let h = update.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x700a, 100, &beacon, h)])),
        )
        .with_content_source(FailingCas);

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the content store is down");

        assert_is_the_failing_content_source(&err);
        let announcing = format!("/address/{beacon}/txs");
        assert!(
            client.transport.seen_paths().contains(&announcing),
            "{:?}",
            client.transport.seen_paths()
        );
    }

    /// An update in neither the sidecar nor the content store is
    /// `MISSING_UPDATE_DATA` (resolve.md:164), after the store was asked.
    #[test]
    fn an_update_the_content_source_lacks_is_missing_update_data() {
        let (did, update, beacon) = k1_with_update();
        let h = update.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x7006, 100, &beacon, h)])),
        )
        .with_content_source(FakeCas::new([]));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the update is not available");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            e.detail(),
            format!("update_hash={}", hex::encode(h.as_bytes()))
        );
        assert_eq!(fetched(&client), vec![Cid::from(h)]);
    }

    /// Bytes stored under an update's CID that do not hash to it are not used
    /// (update-data-distribution.md:54), so the update is not available:
    /// `MISSING_UPDATE_DATA` (resolve.md:164). The bytes are a valid update of
    /// the same document, signed by the same key, with another patch.
    #[test]
    fn an_update_whose_bytes_do_not_hash_to_its_cid_is_missing_update_data() {
        let (did, update, beacon) = k1_with_update();
        let h = update.json_document_hash();
        let (doc, _did, vm_id) =
            created_doc(&Client::new("http://unused".to_string(), Untouchable));
        let other_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/authentication"}
        ]))
        .expect("the patch is valid RFC 6902");
        let other = doc
            .construct_signed_update(
                other_patch,
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the other update signs against the same genesis document");
        assert_ne!(other.json_document_hash(), h);
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x7007, 100, &beacon, h)])),
        )
        .with_content_source(FakeCas::new([(Cid::from(h), update_bytes(&other))]));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the stored bytes are not the announced update");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            e.detail(),
            format!("update_hash={}", hex::encode(h.as_bytes()))
        );
        assert_eq!(fetched(&client), vec![Cid::from(h)]);
    }

    /// An update whose stored bytes are not its JCS text: the signal
    /// announces the raw SHA-256 of the bytes, so the store's answer is used,
    /// but the update's JSON Document Hash is not the announced hash, which
    /// is `INVALID_DID_UPDATE` naming both hashes (resolve.md:166).
    #[test]
    fn an_update_whose_bytes_are_not_canonical_is_invalid_did_update() {
        let (did, update, beacon) = k1_with_update();
        let pretty = serde_json::to_vec_pretty(update.as_ref()).expect("the update serializes");
        let h_raw = sha256_of(&pretty);
        assert_ne!(h_raw, update.json_document_hash());
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(0x7008, 100, &beacon, h_raw)])),
        )
        .with_content_source(FakeCas::new([(Cid::from(h_raw), pretty)]));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the update's JSON Document Hash is not the announced hash");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            e.detail(),
            format!(
                "update_hash={}: the JSON Document Hash of the supplied content is {}",
                hex::encode(h_raw.as_bytes()),
                hex::encode(update.json_document_hash().as_bytes())
            )
        );
        assert_eq!(fetched(&client), vec![Cid::from(h_raw)]);
    }

    /// Content fetches count against the request budget
    /// (`RESOURCE_LIMIT_EXCEEDED`): an x1 resolve that fetches its genesis
    /// document and an update needs four requests (the tip, the genesis
    /// fetch, the beacon's history page, the update fetch), succeeds with a
    /// budget of four, and with three fails before the update fetch is made.
    #[test]
    fn content_fetches_fit_a_budget_equal_to_the_requests_and_fail_one_below_with_an_update() {
        let (did, genesis, update, beacon) = x1_with_update();
        let (_did, genesis_cid, genesis_bytes) = x1_genesis_from_cas(&genesis);
        let h = update.json_document_hash();
        let txs = txs_body(vec![signal_tx_json(0x7009, 100, &beacon, h)]);
        let client = |budget: usize| {
            Client::new("http://fake".to_string(), FakeTransport::new(&txs))
                .with_content_source(FakeCas::new([
                    (genesis_cid, genesis_bytes.clone()),
                    (Cid::from(h), update_bytes(&update)),
                ]))
                .with_request_budget(NonZeroUsize::new(budget).expect("a non-zero budget"))
        };

        let measured = client(DEFAULT_REQUEST_BUDGET.get());
        let result = measured
            .resolve(&did, ResolutionOptions::default())
            .expect("the genesis document and the update come from the content store");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        let needed = measured.transport.call_count() + fetched(&measured).len();
        assert_eq!(
            needed,
            4,
            "{:?} {:?}",
            measured.transport.seen_paths(),
            fetched(&measured)
        );

        let exact = client(needed);
        let result = exact
            .resolve(&did, ResolutionOptions::default())
            .expect("a budget equal to the requests needed suffices");
        assert_eq!(result.document_metadata.version_id.get(), 2);

        let short = client(needed - 1);
        let err = short
            .resolve(&did, ResolutionOptions::default())
            .expect_err("one request short of the need fails");
        let detail = resource_limit_detail(err);
        assert!(
            detail.contains(" 3 ") && detail.contains("request budget"),
            "{detail}"
        );
        assert_eq!(
            fetched(&short),
            vec![genesis_cid],
            "the update fetch was refused, not made"
        );
        assert_eq!(
            short.transport.call_count(),
            2,
            "the tip and the history page"
        );
    }

    /// One pass announcing two updates the sidecar lacks makes one content
    /// round of both hashes, fetched in ascending byte order though the
    /// history lists the larger first, one budget spend per fetch
    /// (resolve.md:159-166). With a budget that runs out after the round's
    /// first fetch, only the smaller hash's CID is fetched and the resolve
    /// fails `RESOURCE_LIMIT_EXCEEDED`.
    #[test]
    fn two_updates_in_one_content_round_are_fetched_in_byte_order_until_the_budget_runs_out() {
        let (did, genesis, u2, u3, beacon) = x1_with_two_updates();
        let (h2, h3) = (u2.json_document_hash(), u3.json_document_hash());
        let (smaller, larger) = if h2.as_bytes() < h3.as_bytes() {
            (h2, h3)
        } else {
            (h3, h2)
        };
        let tx2 = signal_tx_json(0x7201, 100, &beacon, h2);
        let tx3 = signal_tx_json(0x7202, 101, &beacon, h3);
        let history = if larger == h2 {
            vec![tx2, tx3]
        } else {
            vec![tx3, tx2]
        };
        let txs = txs_body(history);
        let client = |budget: usize| {
            let mut options = ResolutionOptions::default();
            options.sidecar_data = Some(SidecarData::new(
                Some(genesis.clone()),
                Vec::new(),
                None,
                None,
            ));
            let client = Client::new("http://fake".to_string(), FakeTransport::new(&txs))
                .with_content_source(FakeCas::new([
                    (Cid::from(h2), update_bytes(&u2)),
                    (Cid::from(h3), update_bytes(&u3)),
                ]))
                .with_request_budget(NonZeroUsize::new(budget).expect("a non-zero budget"));
            (client, options)
        };

        let (measured, options) = client(DEFAULT_REQUEST_BUDGET.get());
        let result = measured
            .resolve(&did, options)
            .expect("both updates come from the content store");
        assert_eq!(result.document_metadata.version_id.get(), 3);
        assert_eq!(
            fetched(&measured),
            vec![Cid::from(smaller), Cid::from(larger)],
            "one round, ascending by hash bytes"
        );
        assert_eq!(
            measured.transport.call_count(),
            2,
            "the tip and the one history page"
        );
        let needed = measured.transport.call_count() + fetched(&measured).len();
        assert_eq!(
            needed,
            4,
            "{:?} {:?}",
            measured.transport.seen_paths(),
            fetched(&measured)
        );

        let (short, options) = client(3);
        let err = short
            .resolve(&did, options)
            .expect_err("the budget refuses the round's second fetch");
        let detail = resource_limit_detail(err);
        assert!(
            detail.contains(" 3 ") && detail.contains("request budget"),
            "{detail}"
        );
        assert_eq!(fetched(&short), vec![Cid::from(smaller)]);
        assert_eq!(short.transport.call_count(), 2);
    }

    // ── CAS Beacon announcements through the client ─────────────────────────

    /// The beacon of [`x1_intermediate_json`], a regtest P2PKH address.
    const X1_BEACON: &str = "mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF";

    /// A regtest address, the CAS beacon of a test-suite CAS cohort, distinct
    /// from [`X1_BEACON`].
    const SECOND_REGTEST_BEACON: &str = "bcrt1qnazmwtruwr7h4ag2yea3spa2nc3aal23vyw3pl";

    /// A regtest address of another test-suite vector, distinct from
    /// [`X1_BEACON`] and [`SECOND_REGTEST_BEACON`]: the third beacon of a
    /// document declaring three.
    const THIRD_REGTEST_BEACON: &str = "bcrt1qfw95sv44pyh404rkjsnzp8txvav5eytacekcad";

    /// A DID other than any the tests resolve, as the key of an announcement
    /// entry.
    const OTHER_DID: &str =
        "did:btcr2:x1qgxluz9hrdy9l46a87pw4nfgp9l5658lp5k3hvgrtnc2y6j67gfaxv6ev4d";

    /// `address` as the signal helpers take it, parsed without a network
    /// check: only its script is compared.
    fn beacon_address(address: &str) -> Address {
        address
            .parse::<Address<NetworkUnchecked>>()
            .expect("the address parses")
            .assume_checked()
    }

    /// An x1 regtest DID whose genesis document carries the test key and one
    /// beacon service per `(type, address)`, in order (`#service-<n>`), that
    /// genesis document (the placeholder form a content store holds), and its
    /// initial document. The beacons are declared in the genesis document:
    /// a k1 DID's genesis document is rebuilt from its key with three
    /// Singleton beacons, so it cannot declare a CAS beacon.
    fn x1_with_beacons(beacons: &[(&str, &str)]) -> (Did, serde_json::Value, Document) {
        use did_btcr2::key::PublicKeyExt as _;

        let mut genesis = x1_intermediate_json();
        genesis["verificationMethod"][0]["publicKeyMultibase"] =
            serde_json::json!(test_keyed_sk_pk().1.to_multikey());
        genesis["service"] = beacons
            .iter()
            .enumerate()
            .map(|(n, (beacon_type, address))| {
                serde_json::json!({
                    "id": format!("did:btcr2:_#service-{n}"),
                    "type": beacon_type,
                    "serviceEndpoint": format!("bitcoin:{address}"),
                })
            })
            .collect();
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (did, doc) = Client::new("http://unused".to_string(), Untouchable)
            .create_external(intermediate, Network::Regtest)
            .expect("create_external succeeds");
        (did, genesis, doc)
    }

    /// [`x1_with_beacons`]'s DID and genesis document, and an update of the
    /// genesis document to version 2 signed with `#key-0`. Signing does not
    /// look at the beacons, so the update can be announced through any of
    /// them.
    fn x1_cas_with_update(beacons: &[(&str, &str)]) -> (Did, serde_json::Value, Update) {
        let (did, genesis, doc) = x1_with_beacons(beacons);
        let vm_id = format!("{}#key-0", did.encode());
        let update = doc
            .construct_signed_update(
                benign_patch(),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the update signs against the genesis document");
        (did, genesis, update)
    }

    /// A CAS Announcement with one entry per `(did, update hash)`.
    fn cas_announcement(entries: &[(&str, Sha256Hash)]) -> CasAnnouncement {
        let object: serde_json::Map<String, serde_json::Value> = entries
            .iter()
            .map(|(did, hash)| ((*did).to_string(), serde_json::json!(hash)))
            .collect();
        CasAnnouncement::from_json_value(serde_json::Value::Object(object))
            .expect("the announcement parses")
    }

    /// The bytes a content store holds for `announcement`: its JSON text,
    /// which hashes to the announcement's JSON Document Hash (asserted, as
    /// [`update_bytes`] does for an update).
    fn announcement_bytes(announcement: &CasAnnouncement) -> Vec<u8> {
        let bytes = serde_json::to_vec(announcement.as_ref()).expect("the announcement serializes");
        assert_eq!(
            sha256_of(&bytes),
            announcement.json_document_hash(),
            "the stored bytes are the announcement's JCS bytes"
        );
        bytes
    }

    /// Resolution options carrying a sidecar with `genesis`, `updates` and
    /// `announcements` as its `casUpdates` (none when empty).
    fn cas_sidecar_options(
        genesis: &serde_json::Value,
        updates: Vec<Update>,
        announcements: Vec<CasAnnouncement>,
    ) -> ResolutionOptions {
        let mut options = ResolutionOptions::default();
        options.sidecar_data = Some(SidecarData::new(
            Some(genesis.clone()),
            updates,
            (!announcements.is_empty()).then_some(announcements),
            None,
        ));
        options
    }

    /// The history paths one resolve of `did` requests, with its genesis
    /// document in the sidecar, empty histories and a pinned tip.
    fn history_paths(did: &Did, genesis: &serde_json::Value) -> Vec<String> {
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let mut options = cas_sidecar_options(genesis, Vec::new(), Vec::new());
        options.chain_tip_height = Some(200);
        let result = client
            .resolve(did, options)
            .expect("a DID with no signals resolves its genesis document");
        assert_eq!(result.document_metadata.version_id.get(), 1);
        client.transport.seen_paths()
    }

    /// A round's beacon requests are made in a fixed order, Singleton beacons
    /// first, then CAS beacons, then SMT beacons, each group in document
    /// order, whatever order the document declares the groups in and whatever
    /// order the core's request map iterates in. The requests a resolve makes, and
    /// where a request budget runs out, are then the same on every run.
    #[test]
    fn request_groups_are_fetched_singleton_first_whatever_the_map_order() {
        let path = |address: &str| format!("/address/{address}/txs");
        for beacons in [
            [
                ("SingletonBeacon", X1_BEACON),
                ("CASBeacon", SECOND_REGTEST_BEACON),
            ],
            [
                ("CASBeacon", SECOND_REGTEST_BEACON),
                ("SingletonBeacon", X1_BEACON),
            ],
        ] {
            let (did, genesis, _doc) = x1_with_beacons(&beacons);
            // A return to map-order fetching is caught only by chance, by the
            // repeats: each `HashMap`'s `RandomState` is seeded per map, and
            // declaration order does not move a map's iteration order, so a
            // reverted sort can pass some runs whatever the service order.
            // What the second service order, the CAS beacon declared first,
            // catches deterministically is a return to document order across
            // the groups.
            for _ in 0..20 {
                assert_eq!(
                    history_paths(&did, &genesis),
                    vec![path(X1_BEACON), path(SECOND_REGTEST_BEACON)],
                    "{beacons:?}"
                );
            }
        }

        // Two CAS beacons around a Singleton one: the Singleton group comes
        // first, and the CAS group keeps the document's order.
        let (did, genesis, _doc) = x1_with_beacons(&[
            ("CASBeacon", THIRD_REGTEST_BEACON),
            ("SingletonBeacon", X1_BEACON),
            ("CASBeacon", SECOND_REGTEST_BEACON),
        ]);
        assert_eq!(
            history_paths(&did, &genesis),
            vec![
                path(X1_BEACON),
                path(THIRD_REGTEST_BEACON),
                path(SECOND_REGTEST_BEACON)
            ]
        );

        // An SMT beacon declared first: its group comes after the Singleton
        // and CAS groups.
        let (did, genesis, _doc) = x1_with_beacons(&[
            ("SMTBeacon", THIRD_REGTEST_BEACON),
            ("CASBeacon", SECOND_REGTEST_BEACON),
            ("SingletonBeacon", X1_BEACON),
        ]);
        assert_eq!(
            history_paths(&did, &genesis),
            vec![
                path(X1_BEACON),
                path(SECOND_REGTEST_BEACON),
                path(THIRD_REGTEST_BEACON)
            ]
        );
    }

    /// A CAS beacon's signal names an announcement the sidecar holds in
    /// `casUpdates`, built into `cas_lookup_table` (resolve.md:79), and the
    /// announcement's entry for the DID names an update the sidecar holds
    /// (resolve.md:170-174): the update applies, and nothing is fetched.
    #[test]
    fn a_cas_beacon_did_resolves_with_its_announcement_in_the_sidecar() {
        let (did, genesis, update) = x1_cas_with_update(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        let m = cas_announcement(&[(did.encode(), update.json_document_hash())]);
        let sidecar = SidecarData::from_json_value(serde_json::json!({
            "genesisDocument": genesis,
            "updates": [update.as_ref()],
            "casUpdates": [m.as_ref()],
        }))
        .expect("the sidecar parses");
        let mut options = ResolutionOptions::default();
        options.sidecar_data = Some(sidecar);
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7301,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                m.json_document_hash(),
            )])),
        )
        .with_content_source(FakeCas::new([]));

        let result = client
            .resolve(&did, options)
            .expect("the announcement and the update come from the sidecar");

        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert!(fetched(&client).is_empty(), "{:?}", fetched(&client));
    }

    /// With no sidecar, the genesis document, the announcement a CAS signal
    /// names and the update its entry names all come from the content store
    /// (resolve.md:87, :170-174, :163), each fetched by its CID in that
    /// order.
    #[test]
    fn a_cas_beacon_did_resolves_with_its_announcement_only_in_cas() {
        let (did, genesis, update) = x1_cas_with_update(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        let (genesis_did, genesis_cid, genesis_bytes) = x1_genesis_from_cas(&genesis);
        assert_eq!(genesis_did, did);
        let h = update.json_document_hash();
        let m = cas_announcement(&[(did.encode(), h)]);
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7302,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                m.json_document_hash(),
            )])),
        )
        .with_content_source(FakeCas::new([
            (genesis_cid, genesis_bytes),
            (Cid::from(m.json_document_hash()), announcement_bytes(&m)),
            (Cid::from(h), update_bytes(&update)),
        ]));

        let result = client
            .resolve(&did, ResolutionOptions::default())
            .expect("the genesis document, the announcement and the update come from CAS");

        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(
            fetched(&client),
            vec![genesis_cid, Cid::from(m.json_document_hash()), Cid::from(h)]
        );
    }

    /// An announcement fetched from the content store joins the announcement
    /// table (resolve.md:172), so a later pass that meets the same signal
    /// bytes reads it from there and does not fetch it again. The
    /// announcement names v2, which adds a second CAS beacon; that beacon's
    /// history carries the same announcement, scanned in the pass after v2
    /// applies, and its tuple is v2 again, a duplicate.
    #[test]
    fn a_cas_announcement_fetched_before_a_beacon_addition_is_not_fetched_again() {
        let (did, genesis, doc) = x1_with_beacons(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        let vm_id = format!("{}#key-0", did.encode());
        let addition: Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/service/-", "value": {
                "id": format!("{}#addedCasBeacon", did.encode()),
                "type": "CASBeacon",
                "serviceEndpoint": format!("bitcoin:{THIRD_REGTEST_BEACON}"),
            }}
        ]))
        .expect("the patch is valid RFC 6902");
        let v2 = doc
            .construct_signed_update(
                addition,
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                test_update_sk(),
            )
            .expect("the beacon addition signs against the genesis document");
        let m = cas_announcement(&[(did.encode(), v2.json_document_hash())]);
        let m_hash = m.json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![
                signal_tx_json(0x7310, 100, &beacon_address(SECOND_REGTEST_BEACON), m_hash),
                signal_tx_json(0x7311, 101, &beacon_address(THIRD_REGTEST_BEACON), m_hash),
            ])),
        )
        .with_content_source(FakeCas::new([(Cid::from(m_hash), announcement_bytes(&m))]));

        let result = client
            .resolve(&did, cas_sidecar_options(&genesis, vec![v2], Vec::new()))
            .expect("v2 applies through the fetched announcement");

        assert_eq!(result.document_metadata.version_id.get(), 2);
        let added = format!("/address/{THIRD_REGTEST_BEACON}/txs");
        let seen = client.transport.seen_paths();
        assert!(
            seen.contains(&added),
            "a later pass scans the added beacon: {seen:?}"
        );
        assert_eq!(fetched(&client), vec![Cid::from(m_hash)]);
    }

    /// An announcement with no entry for the DID announces no update for it,
    /// so no tuple is built and resolution continues (resolve.md:174, :158):
    /// the DID stays at version 1, after the announcement was fetched.
    #[test]
    fn a_cas_announcement_with_no_entry_for_the_did_announces_no_update() {
        let (did, genesis, update) = x1_cas_with_update(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        assert_ne!(did.encode(), OTHER_DID);
        let m = cas_announcement(&[(OTHER_DID, update.json_document_hash())]);
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7303,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                m.json_document_hash(),
            )])),
        )
        .with_content_source(FakeCas::new([(
            Cid::from(m.json_document_hash()),
            announcement_bytes(&m),
        )]));

        let result = client
            .resolve(&did, cas_sidecar_options(&genesis, Vec::new(), Vec::new()))
            .expect("an announcement for another DID announces nothing for this one");

        assert_eq!(result.document_metadata.version_id.get(), 1);
        assert_eq!(fetched(&client), vec![Cid::from(m.json_document_hash())]);
    }

    /// Unwrap a resolve error as a spec error with `code` and return its
    /// detail.
    fn spec_error_detail(err: &Error, code: ErrorCode) -> String {
        let Error::Btcr2(e) = err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), code, "{err:?}");
        e.detail().to_string()
    }

    /// The `MISSING_UPDATE_DATA` detail for an update that is not available.
    fn update_hash_detail(update_hash: Sha256Hash) -> String {
        format!("update_hash={}", hex::encode(update_hash.as_bytes()))
    }

    /// A CAS signal names an announcement that the sidecar lacks and the
    /// content store does not hold: `MISSING_UPDATE_DATA` naming the
    /// announcement's hash (resolve.md:172), after the store was asked.
    #[test]
    fn a_cas_announcement_in_neither_the_sidecar_nor_cas_is_missing_update_data() {
        let (did, genesis, update) = x1_cas_with_update(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        let m =
            cas_announcement(&[(did.encode(), update.json_document_hash())]).json_document_hash();
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7311,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                m,
            )])),
        )
        .with_content_source(FakeCas::new([]));

        let err = client
            .resolve(&did, cas_sidecar_options(&genesis, Vec::new(), Vec::new()))
            .expect_err("the announcement is not available");

        assert_eq!(
            spec_error_detail(&err, ErrorCode::MissingUpdateData),
            format!("map_update_hash={}", hex::encode(m.as_bytes()))
        );
        assert_eq!(fetched(&client), vec![Cid::from(m)]);
    }

    /// Bytes stored under an announcement's CID that do not hash to it are
    /// not used (update-data-distribution.md:54), so the announcement is not
    /// available: `MISSING_UPDATE_DATA` (resolve.md:172). The bytes are a
    /// valid announcement that also names the DID's update.
    #[test]
    fn cas_announcement_bytes_under_another_hash_are_missing_update_data() {
        let (did, genesis, update) = x1_cas_with_update(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        let h = update.json_document_hash();
        let m = cas_announcement(&[(did.encode(), h)]).json_document_hash();
        let other = cas_announcement(&[(did.encode(), h), (OTHER_DID, h)]);
        assert_ne!(other.json_document_hash(), m);
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7312,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                m,
            )])),
        )
        .with_content_source(FakeCas::new([
            (Cid::from(m), announcement_bytes(&other)),
            (Cid::from(h), update_bytes(&update)),
        ]));

        let err = client
            .resolve(&did, cas_sidecar_options(&genesis, Vec::new(), Vec::new()))
            .expect_err("the stored bytes are not the announced announcement");

        assert_eq!(
            spec_error_detail(&err, ErrorCode::MissingUpdateData),
            format!("map_update_hash={}", hex::encode(m.as_bytes()))
        );
        assert_eq!(fetched(&client), vec![Cid::from(m)]);
    }

    /// An announcement whose stored bytes are not its JCS text: the signal
    /// names the raw SHA-256 of the bytes, so the store's answer is used, but
    /// the announcement's JSON Document Hash is not the signal's, an error in
    /// the CAS Announcement: `INVALID_DID_UPDATE` naming both hashes
    /// (did-btcr2/src/errors.md:21).
    #[test]
    fn a_non_canonical_cas_announcement_is_invalid_did_update() {
        let (did, genesis, update) = x1_cas_with_update(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        let announcement = cas_announcement(&[(did.encode(), update.json_document_hash())]);
        let pretty =
            serde_json::to_vec_pretty(announcement.as_ref()).expect("the announcement serializes");
        let h_raw = sha256_of(&pretty);
        assert_ne!(h_raw, announcement.json_document_hash());
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7313,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                h_raw,
            )])),
        )
        .with_content_source(FakeCas::new([(Cid::from(h_raw), pretty)]));

        let err = client
            .resolve(&did, cas_sidecar_options(&genesis, Vec::new(), Vec::new()))
            .expect_err("the announcement's JSON Document Hash is not the signal's");

        assert_eq!(
            spec_error_detail(&err, ErrorCode::InvalidDidUpdate),
            format!(
                "map_update_hash={}: the JSON Document Hash of the supplied content is {}",
                hex::encode(h_raw.as_bytes()),
                hex::encode(announcement.json_document_hash().as_bytes())
            )
        );
        assert_eq!(fetched(&client), vec![Cid::from(h_raw)]);
    }

    /// The announcement, from the sidecar, names an update in neither the
    /// sidecar nor the content store: the update takes the Singleton path, so
    /// it is asked for by its CID and is `MISSING_UPDATE_DATA` naming the
    /// update (resolve.md:174, :163-164).
    #[test]
    fn an_update_a_cas_announcement_names_that_is_in_neither_store_is_missing_update_data() {
        let (did, genesis, update) = x1_cas_with_update(&[("CASBeacon", SECOND_REGTEST_BEACON)]);
        let h = update.json_document_hash();
        let announcement = cas_announcement(&[(did.encode(), h)]);
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(&txs_body(vec![signal_tx_json(
                0x7314,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                announcement.json_document_hash(),
            )])),
        )
        .with_content_source(FakeCas::new([]));

        let err = client
            .resolve(
                &did,
                cas_sidecar_options(&genesis, Vec::new(), vec![announcement]),
            )
            .expect_err("the named update is not available");

        assert_eq!(
            spec_error_detail(&err, ErrorCode::MissingUpdateData),
            update_hash_detail(h)
        );
        assert_eq!(fetched(&client), vec![Cid::from(h)]);
    }

    /// One resolve of the history-order cases: what it returned, the CIDs it
    /// fetched in order, the transport calls it made, and the hashes the
    /// assertions name.
    struct HistoryOrderRun {
        result: Result<ResolutionResult, Error>,
        fetched: Vec<Cid>,
        calls: usize,
        /// The update hash the Singleton signal announces; no store holds it.
        x: Sha256Hash,
        /// The JSON Document Hash of the announcement the CAS signal names.
        m: Sha256Hash,
        /// The hash of the version-2 update, the announcement's entry for the
        /// DID.
        h1: Sha256Hash,
    }

    impl HistoryOrderRun {
        /// The upstream requests the resolve made: transport calls and
        /// content fetches.
        fn needed(&self) -> usize {
            self.calls + self.fetched.len()
        }
    }

    /// An update hash no store holds, the value a Singleton signal of the
    /// history-order cases announces.
    fn unheld_update_hash() -> Sha256Hash {
        Sha256Hash::from([0x5a; 32])
    }

    /// `hashes` as CIDs in the order one content round fetches them:
    /// ascending by hash bytes, whatever their order in history.
    fn round_order(mut hashes: Vec<Sha256Hash>) -> Vec<Cid> {
        hashes.sort_by_key(|hash| *hash.as_bytes());
        hashes.into_iter().map(Cid::from).collect()
    }

    /// Resolve an x1 DID declaring a Singleton beacon whose signal announces
    /// an update no store holds (`x`), and a CAS beacon whose signal names an
    /// announcement (`m`) whose entry for the DID is the version-2 update
    /// (`h1`). The genesis document is in the sidecar; the content store holds
    /// the announcement and the update. History order is the document's
    /// beacon order, so `cas_first` declares the CAS beacon first to put its
    /// signal earlier in history. The first content round is `[x, m]`; the
    /// update the announcement names can only be asked in a second.
    fn history_order_case(cas_first: bool, budget: Option<NonZeroUsize>) -> HistoryOrderRun {
        let singleton = ("SingletonBeacon", X1_BEACON);
        let cas = ("CASBeacon", SECOND_REGTEST_BEACON);
        let beacons = if cas_first {
            [cas, singleton]
        } else {
            [singleton, cas]
        };
        let (did, genesis, v2) = x1_cas_with_update(&beacons);
        let x = unheld_update_hash();
        let h1 = v2.json_document_hash();
        let announcement = cas_announcement(&[(did.encode(), h1)]);
        let m = announcement.json_document_hash();
        let txs = txs_body(vec![
            signal_tx_json(0x7401, 100, &beacon_address(X1_BEACON), x),
            signal_tx_json(0x7402, 101, &beacon_address(SECOND_REGTEST_BEACON), m),
        ]);
        let mut client = Client::new("http://fake".to_string(), FakeTransport::new(&txs))
            .with_content_source(FakeCas::new([
                (Cid::from(m), announcement_bytes(&announcement)),
                (Cid::from(h1), update_bytes(&v2)),
            ]));
        if let Some(budget) = budget {
            client = client.with_request_budget(budget);
        }

        let result = client.resolve(&did, cas_sidecar_options(&genesis, Vec::new(), Vec::new()));

        HistoryOrderRun {
            result,
            fetched: fetched(&client),
            calls: client.transport.call_count(),
            x,
            m,
            h1,
        }
    }

    /// The requests the Singleton-first case makes up to the end of its first
    /// content round, measured with no budget pressure: its transport calls
    /// (the tip and two history pages) and the first round's two fetches.
    /// The case needs no more, so a second-round fetch would exceed it. It is
    /// counted from the first round rather than from everything the run
    /// fetched, so a resolver that fetched a second round anyway could not
    /// raise the budget to fit it.
    fn first_round_budget() -> NonZeroUsize {
        let run = history_order_case(false, None);
        let first_round = round_order(vec![run.x, run.m]);
        assert!(run.fetched.starts_with(&first_round), "{:?}", run.fetched);
        NonZeroUsize::new(run.calls + first_round.len()).expect("a non-zero budget")
    }

    /// A Singleton signal earlier in history than a CAS signal fails on its
    /// missing update (resolve.md:164) before the update the CAS signal's
    /// announcement names is fetched: no content round is fetched for a tuple
    /// behind one already known to fail. Within one round fetches go in byte
    /// order, not history order, so a budget can run out on a
    /// later-in-history hash. The requests are the tip, two history pages
    /// and the first round's two fetches.
    #[test]
    fn a_missing_update_earlier_in_history_fails_before_the_second_content_round_is_fetched() {
        let run = history_order_case(false, None);

        let err = run
            .result
            .as_ref()
            .expect_err("the Singleton update is missing");
        assert_eq!(
            spec_error_detail(err, ErrorCode::MissingUpdateData),
            update_hash_detail(run.x)
        );
        assert_eq!(
            run.fetched,
            round_order(vec![run.x, run.m]),
            "the first round only"
        );
        assert!(
            !run.fetched.contains(&Cid::from(run.h1)),
            "{:?}",
            run.fetched
        );
        assert_eq!(run.needed(), 5, "{:?}", run.fetched);
    }

    /// The Singleton-first case on a budget equal to the requests it needs
    /// through its first content round, which a second-round fetch would
    /// exceed, still fails on the
    /// missing update, not on the budget: no content round is fetched for a
    /// tuple behind one already known to fail. Within one round fetches go in
    /// byte order, not history order, so a budget can run out on a
    /// later-in-history hash.
    #[test]
    fn a_missing_update_earlier_in_history_fails_the_same_on_a_budget_the_second_round_would_exceed()
     {
        let run = history_order_case(false, Some(first_round_budget()));

        let err = run
            .result
            .as_ref()
            .expect_err("the Singleton update is missing");
        assert_eq!(
            spec_error_detail(err, ErrorCode::MissingUpdateData),
            update_hash_detail(run.x)
        );
        assert_eq!(run.fetched, round_order(vec![run.x, run.m]));
    }

    /// A CAS signal earlier in history than the Singleton signal: the update
    /// its announcement names is fetched in a second content round, after the
    /// first, and the resolve then fails on the Singleton signal's missing
    /// update (resolve.md:170-174, :164). No content round is fetched for a
    /// tuple behind one already known to fail; within one round fetches go in
    /// byte order, not history order, so a budget can run out on a
    /// later-in-history hash.
    #[test]
    fn a_cas_signal_earlier_in_history_fetches_the_second_content_round() {
        let run = history_order_case(true, None);

        let err = run
            .result
            .as_ref()
            .expect_err("the Singleton update is missing");
        assert_eq!(
            spec_error_detail(err, ErrorCode::MissingUpdateData),
            update_hash_detail(run.x)
        );
        let mut expected = round_order(vec![run.x, run.m]);
        expected.push(Cid::from(run.h1));
        assert_eq!(run.fetched, expected);
    }

    /// The CAS-first case on the budget the Singleton-first case needs (its
    /// requests through the first content round): the
    /// second content round's fetch is refused and the resolve fails
    /// `RESOURCE_LIMIT_EXCEEDED`. No content round is fetched for a tuple
    /// behind one already known to fail, but here no tuple ahead of the CAS
    /// signal fails, so the second round is asked; within one round fetches
    /// go in byte order, not history order, so a budget can run out on a
    /// later-in-history hash.
    #[test]
    fn a_cas_signal_earlier_in_history_runs_out_of_budget_in_the_second_content_round() {
        let budget = first_round_budget();
        let HistoryOrderRun {
            result,
            fetched,
            x,
            m,
            ..
        } = history_order_case(true, Some(budget));

        let detail = resource_limit_detail(result.expect_err("the budget refuses the fetch"));
        assert!(
            detail.contains(&format!(" {budget} ")) && detail.contains("request budget"),
            "{detail}"
        );
        assert_eq!(
            fetched,
            round_order(vec![x, m]),
            "the second-round fetch was refused, not made"
        );
    }

    /// In history order, S1 (a CAS signal naming h1, held in CAS), S2 (a
    /// Singleton signal whose update x no store holds) and S3 (a CAS signal
    /// naming h3, which sorts before h1). The second content round is
    /// collected in history order up to S2, the first tuple known to fail, so
    /// it holds h1 and not h3: no content round is fetched for a tuple behind
    /// one already known to fail. Within one round fetches go in byte order,
    /// not history order, so a budget can run out on a later-in-history hash;
    /// a round holding h3 too would fetch it first and, on a budget of exactly
    /// these fetches, run out before h1. The requests are the tip, three
    /// history pages, x and h1 (resolve.md:152-167, :170-174).
    #[test]
    fn the_second_content_round_skips_updates_behind_a_tuple_known_to_fail() {
        let (did, genesis, v2) = x1_cas_with_update(&[
            ("CASBeacon", SECOND_REGTEST_BEACON),
            ("SingletonBeacon", X1_BEACON),
            ("CASBeacon", THIRD_REGTEST_BEACON),
        ]);
        let x = unheld_update_hash();
        let h1 = v2.json_document_hash();
        let h3 = Sha256Hash::from([0x00; 32]);
        assert!(h3.as_bytes() < h1.as_bytes(), "h3 sorts before h1");
        let a1 = cas_announcement(&[(did.encode(), h1)]);
        let a3 = cas_announcement(&[(did.encode(), h3)]);
        let txs = txs_body(vec![
            signal_tx_json(
                0x7501,
                100,
                &beacon_address(SECOND_REGTEST_BEACON),
                a1.json_document_hash(),
            ),
            signal_tx_json(0x7502, 101, &beacon_address(X1_BEACON), x),
            signal_tx_json(
                0x7503,
                102,
                &beacon_address(THIRD_REGTEST_BEACON),
                a3.json_document_hash(),
            ),
        ]);
        let client = |budget: usize| {
            Client::new("http://fake".to_string(), FakeTransport::new(&txs))
                .with_content_source(FakeCas::new([(Cid::from(h1), update_bytes(&v2))]))
                .with_request_budget(NonZeroUsize::new(budget).expect("a non-zero budget"))
        };
        let options = || cas_sidecar_options(&genesis, Vec::new(), vec![a1.clone(), a3.clone()]);

        let measured = client(DEFAULT_REQUEST_BUDGET.get());
        let err = measured
            .resolve(&did, options())
            .expect_err("S2's update is missing");
        assert_eq!(
            spec_error_detail(&err, ErrorCode::MissingUpdateData),
            update_hash_detail(x)
        );
        assert_eq!(fetched(&measured), vec![Cid::from(x), Cid::from(h1)]);
        let needed = measured.transport.call_count() + fetched(&measured).len();
        assert_eq!(
            needed,
            6,
            "{:?} {:?}",
            measured.transport.seen_paths(),
            fetched(&measured)
        );

        let exact = client(needed);
        let err = exact
            .resolve(&did, options())
            .expect_err("S2's update is missing");
        assert_eq!(
            spec_error_detail(&err, ErrorCode::MissingUpdateData),
            update_hash_detail(x)
        );
        assert_eq!(fetched(&exact), vec![Cid::from(x), Cid::from(h1)]);
    }

    // ── Genesis documents from an in-process content store ──────────────────

    /// The `MISSING_GENESIS_DOCUMENT` detail for an x1 DID whose genesis
    /// document is available from neither the sidecar nor the content the
    /// client supplied.
    fn genesis_not_available_detail(did: &Did) -> String {
        format!(
            "genesis_bytes={}: the Genesis Document is in neither the sidecar nor available from CAS",
            hex::encode(genesis_bytes_of(did).as_bytes())
        )
    }

    /// A genesis document in neither the sidecar nor the content store is
    /// `MISSING_GENESIS_DOCUMENT` (resolve.md:87), after the store was asked
    /// for it and before any beacon is scanned.
    #[test]
    fn a_genesis_document_the_content_source_lacks_is_missing_genesis_document() {
        let (did, cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([]));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the genesis document is not available");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        assert_eq!(e.detail(), genesis_not_available_detail(&did));
        assert_eq!(fetched(&client), vec![cid]);
        assert_eq!(
            client.transport.seen_paths(),
            vec!["/blocks/tip/height".to_string()]
        );
    }

    /// Bytes stored under the DID's genesis CID that do not hash to it are
    /// not used (update-data-distribution.md:54), so the genesis document is
    /// not available: `MISSING_GENESIS_DOCUMENT` (resolve.md:87). The bytes are
    /// the JCS text of another valid genesis document.
    #[test]
    fn a_genesis_document_whose_bytes_do_not_hash_to_its_cid_is_missing_genesis_document() {
        let (did, cid, _bytes) = x1_genesis_from_cas(&x1_intermediate_json());
        let mut other = x1_intermediate_json();
        other["service"][0]["id"] = serde_json::json!("did:btcr2:_#service-1");
        let (_other_did, other_cid, other_bytes) = x1_genesis_from_cas(&other);
        assert_ne!(other_cid, cid);
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([(cid, other_bytes)]));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the stored bytes are not the DID's genesis document");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        assert_eq!(e.detail(), genesis_not_available_detail(&did));
        assert_eq!(fetched(&client), vec![cid]);
    }

    /// A DID minted over the raw SHA-256 of a genesis document's
    /// non-canonical text: the store's bytes hash to the CID, so they are
    /// used, but the document's JSON Document Hash is not the DID's genesis
    /// hash, which is `INVALID_DID_DOCUMENT` for a Genesis Document from CAS
    /// (resolve.md:87). The hash is of the JCS text (resolve.md:101), never of
    /// the bytes as stored.
    #[test]
    fn a_genesis_document_whose_bytes_are_not_canonical_is_invalid_did_document() {
        let pretty =
            serde_json::to_vec_pretty(&x1_intermediate_json()).expect("the genesis serializes");
        let raw = sha256_of(&pretty);
        let components =
            DidComponents::new(DidVersion::One, Network::Regtest, IdType::External(raw))
                .expect("the components are valid");
        let did = Did::try_from(components).expect("the DID encodes");
        let client = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([(Cid::from(raw), pretty)]));

        let err = client
            .resolve(&did, ResolutionOptions::default())
            .expect_err("the genesis document's JSON Document Hash is not the DID's");

        let Error::Btcr2(e) = &err else {
            panic!("expected Error::Btcr2(_), got {err:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert!(
            e.detail()
                .starts_with("the genesisDocument does not match the DID's genesis hash"),
            "{}",
            e.detail()
        );
        assert_eq!(fetched(&client), vec![Cid::from(raw)]);
    }

    /// The same genesis document resolves to the identical document and
    /// metadata whether it comes from the sidecar or from the content store
    /// (resolve.md:86-87, :101). The sidecar holds it with a float, `1.0`; the
    /// store holds its JCS text, where the float is written `1`. Both paths
    /// substitute the placeholder on the JCS text, so both give `1`; before
    /// that substitution, the sidecar path kept `1.0` and the content path
    /// gave `1`.
    #[test]
    fn a_genesis_document_resolves_alike_from_the_sidecar_and_from_the_content_source() {
        let mut genesis = x1_intermediate_json();
        genesis["x"] = serde_json::json!(1.0);
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (did, _doc) = Client::new("http://unused".to_string(), Untouchable)
            .create_external(intermediate, Network::Regtest)
            .expect("create_external succeeds");
        let mut canonical = genesis.clone();
        canonical["x"] = serde_json::json!(1);
        let stored = serde_json::to_vec(&canonical).expect("the genesis serializes");
        assert_eq!(
            sha256_of(&stored),
            genesis_bytes_of(&did),
            "the stored bytes are the JCS text of the float document"
        );

        let from_sidecar = Client::new("http://fake".to_string(), FakeTransport::new("[]"));
        let mut options = ResolutionOptions::default();
        options.sidecar_data = Some(
            SidecarData::from_json_value(serde_json::json!({ "genesisDocument": genesis }))
                .expect("the sidecar parses"),
        );
        let sidecar_result = from_sidecar
            .resolve(&did, options)
            .expect("the genesis document comes from the sidecar");

        let cid = Cid::from(genesis_bytes_of(&did));
        let from_store = Client::new("http://fake".to_string(), FakeTransport::new("[]"))
            .with_content_source(FakeCas::new([(cid, stored)]));
        let store_result = from_store
            .resolve(&did, ResolutionOptions::default())
            .expect("the genesis document comes from the content store");
        assert_eq!(fetched(&from_store), vec![cid]);

        assert_eq!(
            sidecar_result.document.as_ref(),
            store_result.document.as_ref()
        );
        assert_eq!(sidecar_result.document.as_ref()["x"], serde_json::json!(1));
        assert_eq!(store_result.document.as_ref()["x"], serde_json::json!(1));
        assert_eq!(
            serde_json::to_value(&sidecar_result.document_metadata).expect("metadata serializes"),
            serde_json::to_value(&store_result.document_metadata).expect("metadata serializes")
        );
    }
}
