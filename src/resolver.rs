//! Panic-sweep policy: test code is exempted via clippy.toml.

use crate::aggregate::CasUpdatesEntry;
use crate::beacon::BeaconType;
use crate::document::{InitialDocument, ResolutionOptions, ResolutionResult, SidecarData};
use crate::error::Btcr2Error;
use crate::identifier::Did;
use crate::identifier::Sha256Hash;
use crate::options::{MinConf, VersionId, VersionTime};
use crate::smt::{SmtProof, SmtProofError};
use crate::update::{AnnouncedUpdate, UpdateEntry};
use chrono::{DateTime, Utc};
use esploda::bitcoin::address::Address;
use esploda::bitcoin::{BlockHash, Txid};
use esploda::esplora::Transaction;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroU64;

use content::genesis_from_content;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use content::smt_root_announced;
use esplora_url::esplora_base;
pub use esplora_url::{EsploraUrlError, UriError, esplora_base_url};
use walk::confirmations;

mod content;
mod esplora_url;
mod signals;
mod walk;

/// Most beacons this resolver scans for one DID document. The specification
/// lets a DID declare any number of beacons (did-btcr2/src/beacons.md:12),
/// so this is a resource limit of this resolver, not a validity rule: a
/// document past it fails resolution with RESOURCE_LIMIT_EXCEEDED, and the
/// DID is not reported invalid. Every declared beacon service counts,
/// including two that name the same address. The limit is checked before
/// every Find Beacon Signals round, and that round precedes the versionId
/// stop and the drop of updates past a deactivation
/// (did-btcr2/src/operations/resolve.md:43-49), so an
/// update that raises the count past the limit fails resolution even when it
/// is the requested version or deactivates the DID.
pub const MAX_BEACONS: usize = 32;

/// The media type of the DID document a resolution returns: did:btcr2
/// resolvers return a bare document as `application/did`
/// (did-btcr2/src/data-structures.md:376; DID Core 1.1 registers only this
/// type). It is the one representation, so `resolutionOptions.accept`, a
/// preference the resolver SHOULD honor only "if such a representation is
/// supported", does not change it.
const DOCUMENT_MEDIA_TYPE: &str = "application/did";

/// The refusal of a resolution that sets both `versionId` and `versionTime`.
const VERSION_CONFLICT: &str =
    "versionId and versionTime are mutually exclusive; supply at most one";

/// A precondition the driver of the sans-I/O loop did not meet: it did not
/// supply what a request asked for, or supplied something no request asked
/// for. A bug in the driver, not a statement about the DID. Reported as an
/// `INTERNAL_ERROR` [`Btcr2Error`] whose source is this value
/// ([`Btcr2Error::driver_error`]).
///
/// Non-exhaustive: driver preconditions are added as the driver contract is
/// tightened, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::resolver::DriverError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &DriverError) -> u8 {
///     match value {
///         DriverError::MissingBlockMediantime { .. } => 0,
///         DriverError::UnrequestedBeaconHistory { .. } => 1,
///         DriverError::MissingPrevout { .. } => 2,
///         DriverError::UnrequestedContent { .. } => 3,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::resolver::DriverError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &DriverError) -> u8 {
///     match value {
///         DriverError::MissingBlockMediantime { .. } => 0,
///         DriverError::UnrequestedBeaconHistory { .. } => 1,
///         DriverError::MissingPrevout { .. } => 2,
///         DriverError::UnrequestedContent { .. } => 3,
///         _ => 4,
///     }
/// }
/// ```
// `Display` is written by hand: a content hash has no `Display` of its own,
// and its message carries the hash as lowercase hex.
#[derive(Debug)]
#[non_exhaustive]
pub enum DriverError {
    /// The resolver asked for the `mediantime` of the block that confirmed a
    /// beacon signal (the update's proof carries `expires`, or a
    /// `versionTime` bound is in force) and the caller's answer did not
    /// include it. The check cannot run, so resolution stops rather than
    /// applying an update it could not check. A driver precondition, not a
    /// spec error: the update has not been judged.
    MissingBlockMediantime {
        /// Hash of the block whose mediantime is missing.
        block_hash: BlockHash,
    },

    /// The caller answered a [`ResolverState::Requests`] with a history keyed
    /// by an address the resolver did not request in that round: an address
    /// the document declares no beacon at, or a beacon an earlier round
    /// already scanned. Every tuple must carry the Beacon Address whose
    /// history announced it (resolve.md:161), and each beacon's history is
    /// read once, in the round that requested it. A driver precondition, not
    /// a spec error: the history is not judged, it is refused.
    UnrequestedBeaconHistory {
        /// The address the supplied history was keyed by.
        address: String,
    },

    /// A transaction in a beacon's history has the shape of a beacon signal
    /// (its last output is `OP_RETURN <32 bytes>`), is confirmed at or above
    /// the current block height with at least `minConf` confirmations, none of its supplied
    /// prevouts is locked to the beacon address, and at least one input that
    /// is not a coinbase input came without its prevout. Whether it spends
    /// from the beacon (resolve.md:141) cannot be decided, and treating it as
    /// no signal could silently resolve to an older document. A driver
    /// precondition, not a spec error: every history transaction must carry
    /// each input's `prevout`.
    MissingPrevout {
        /// Transaction id of the transaction that cannot be judged.
        txid: Txid,
        /// The beacon address whose history carried it.
        address: String,
    },

    /// The caller answered a [`ResolverState::ContentRequests`] with content
    /// keyed by a hash that round did not request. Content is read only
    /// under a requested hash, and an answer to a question the resolver did
    /// not ask is refused rather than kept. A driver precondition, not a spec
    /// error: the content is not judged.
    UnrequestedContent {
        /// The hash the supplied content was keyed by.
        hash: Sha256Hash,
    },
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingBlockMediantime { block_hash } => {
                write!(
                    f,
                    "mediantime of block {block_hash} was requested but not supplied"
                )
            }
            Self::UnrequestedBeaconHistory { address } => write!(
                f,
                "a history for address {address} was supplied, but the resolver did not request that address in this round"
            ),
            Self::MissingPrevout { txid, address } => write!(
                f,
                "transaction {txid} in the history of beacon {address} has the shape of a beacon signal, but an input came without its prevout, so whether it spends from the beacon cannot be decided"
            ),
            Self::UnrequestedContent { hash } => write!(
                f,
                "content for hash {} was supplied, but the resolver did not request that hash in this round",
                hex::encode(hash.as_bytes())
            ),
        }
    }
}

impl std::error::Error for DriverError {}

/// The resolution state machine: [`Document::resolve`](crate::Document::resolve)
/// builds it, and the caller drives it with [`Resolver::resolve`], fetching
/// the chain data and content each state asks for. It follows Singleton, CAS
/// and SMT beacons; an SMT Beacon signal is read only through the SMT Proof
/// the sidecar carries for its root.
///
/// # Trust
///
/// The resolver checks proofs and hashes, not that the chain data is real.
/// An Esplora endpoint can omit beacon signals (an earlier version is then
/// returned as current, so a rotated-away or deactivated key stays valid) and
/// skew block heights and times, but cannot make the resolver accept an
/// update the controller did not sign. A signal transaction is not checked
/// against the chain, so an endpoint that knows of an update the controller
/// signed and never announced can present it as announced. An endpoint can
/// also make a valid DID fail to resolve: a fabricated signal whose update no
/// one holds fails with `MISSING_UPDATE_DATA`, and a signal-shaped
/// transaction reported with an input's prevout left out fails with
/// `INTERNAL_ERROR` ([`DriverError::MissingPrevout`]). A CAS endpoint can
/// withhold content but cannot substitute it: every byte is checked against
/// the requested SHA-256. Both learn which DIDs are resolved, from the beacon
/// addresses and content hashes requested, an `x1` DID's genesis hash among
/// them. Whoever supplies the sidecar can withhold an SMT Proof, which fails
/// the resolution with `MISSING_UPDATE_DATA`, but cannot make the resolver
/// return another document. See [the crate documentation](crate#trust-in-the-chain-data-and-content-sources).
#[derive(Debug)]
pub struct Resolver<T = ()> {
    /// The genesis document as the walk's applied updates change it; read
    /// through [`Self::doc`] and [`Self::doc_mut`]. `None` only while the
    /// genesis document is being asked for (`ResolverFsm::RequestGenesis` /
    /// `CheckGenesis`); neither state calls [`Self::doc`].
    contemporary_doc: Option<InitialDocument>,
    current_version_id: NonZeroU64,
    target_condition: TargetCondition,
    update_hash_history: Vec<Sha256Hash>,
    /// Spec-form sidecar lookup, keyed by JSON Document Hash.
    /// Replaces the old txid-keyed `signals_metadata` HashMap. The hot path is
    /// `update_lookup_table.get(&signal_bytes)`. It also holds every update the
    /// caller supplied that can be announced, one with a malformed member
    /// included, so none is asked for twice. A sidecar entry that is refused
    /// when a signal announces it is held too: that the table has a hash means
    /// the content is known, not that the update is usable. Read an entry
    /// through `held_update`, which decides.
    update_lookup_table: HashMap<Sha256Hash, UpdateEntry>,
    /// CAS Announcements by JSON Document Hash: the sidecar's `casUpdates`
    /// (did-btcr2/src/operations/resolve.md:79) and every announcement the
    /// caller supplied that passed the checks on its content. A sidecar entry
    /// that is not a JSON object, and an announcement whose entry for the
    /// resolved DID is malformed, are held too: a hash in the table can be a
    /// refused announcement. Read an entry through `held_announcement`, which
    /// decides.
    cas_lookup_table: HashMap<Sha256Hash, CasUpdatesEntry>,
    /// SMT Proofs by their decoded `id`, each list in sidecar order: the
    /// sidecar's `smtProofs` (did-btcr2/src/operations/resolve.md:80), a
    /// malformed proof as its fault. A key of any length; only a 32-byte one
    /// can equal a root.
    smt_lookup_table: HashMap<Vec<u8>, Vec<Result<SmtProof, SmtProofError>>>,
    /// How many sidecar SMT Proofs were ignored because their `id` does not
    /// decode (resolve.md:80-82), for the detail of a root with no proof.
    smt_ignored_proofs: usize,
    /// Caller-supplied chain tip height, required ([`Resolver::new`] refuses a
    /// resolution without one): the basis for every confirmation count, the
    /// `minConf` gate in `find_next_signals` and the terminal
    /// `confirmations`.
    chain_tip_height: u32,
    /// `resolutionOptions.minConf` (default 6): a signal with fewer
    /// confirmations than this is skipped by `find_next_signals`.
    min_conf: MinConf,
    /// The spec's `current_block_height` (resolve.md:40): the block height of
    /// the most recently applied update, set in "Apply `update`"
    /// (resolve.md:244). It is the basis for both `confirmations` and the
    /// Find Beacon Signals height condition (resolve.md:143). `None` until an
    /// update applies, which the filter reads as the spec's initial `0` and
    /// `terminal_state` reports as `confirmations = 0` — height 0 is a real
    /// block height, hence the `Option`.
    current_block_height: Option<u32>,
    rpc_host: String,
    request_cache: HashSet<esploda::http::Uri>,
    /// The beacon addresses requested in the current round, in document
    /// order: the only history keys `process_responses` accepts, and the
    /// order the round's tuples are collected in.
    round_addresses: Vec<String>,
    /// `mediantime` of confirming blocks, fetched for updates whose proof
    /// carries `expires` and for every applicable update under a
    /// `versionTime` bound.
    block_mediantimes: HashMap<BlockHash, DateTime<Utc>>,
    /// Signals already matched to sidecar updates but not yet processed,
    /// parked when an applied update introduced a beacon: Find Beacon Signals
    /// precedes every Process Next Update (resolve.md:43-49), so the new
    /// beacon is scanned first. The next round's tuples are merged into these
    /// and the merged pool re-sorted before processing resumes.
    pending_signals: Vec<AppliedSignal>,
    /// The hashes the current content round asked for
    /// ([`ResolverState::ContentRequests`]); empty between rounds.
    content_requested: Vec<Sha256Hash>,
    /// The caller's answer to the current content round, judged by the next
    /// [`Resolver::resolve`].
    content_answers: HashMap<Sha256Hash, Vec<u8>>,

    // Finite State Machine
    fsm: ResolverFsm,
    _type_state: T,
}

impl Resolver {
    // TODO: Why do you have `InitialDocument` here and in `resolution_options.sidecar_data`?
    /// Build a resolver over `initial_doc` with the caller's options.
    ///
    /// `INVALID_OPTIONS` when `versionId` and `versionTime` are both set
    /// (DID Resolution defines them as mutually exclusive and resolve.md
    /// raises the error before any beacon is read), or when `esplora_url` is
    /// absent or not an absolute HTTP(S) base the request URIs can be formed
    /// from — see [`esplora_base`] — or when `chain_tip_height` is absent: the
    /// tip is the basis of every confirmation count, so `confirmations` is
    /// present on every resolution (resolve.md:57). The checks run in that
    /// order, each before any request.
    pub(crate) fn new(
        initial_doc: InitialDocument,
        resolution_options: ResolutionOptions,
    ) -> Result<Self, Btcr2Error> {
        if resolution_options.version_id.is_some() && resolution_options.version_time.is_some() {
            return Err(Btcr2Error::invalid_options(VERSION_CONFLICT));
        }
        Self::with_options(Some(initial_doc), ResolverFsm::Init, resolution_options)
    }

    /// Build a resolver for an `x1` DID whose genesis document the caller
    /// must be asked for: its first step is a
    /// [`ResolverState::ContentRequests`] naming `genesis_hash`
    /// (`genesis_bytes`).
    ///
    /// `esplora_url` and the chain tip are preconditions of the resolution,
    /// so they are checked here, as in [`Resolver::new`], and their refusal
    /// is `INVALID_OPTIONS` before any round. The `versionId`/`versionTime`
    /// conflict is checked once the genesis document is established, because
    /// the spec retrieves the genesis document (resolve.md:87) before it
    /// checks those options (resolve.md:23-25): a genesis document that is
    /// not available is `MISSING_GENESIS_DOCUMENT` whatever the options.
    pub(crate) fn awaiting_genesis(
        did: Did,
        genesis_hash: Sha256Hash,
        resolution_options: ResolutionOptions,
    ) -> Result<Self, Btcr2Error> {
        let version_conflict =
            resolution_options.version_id.is_some() && resolution_options.version_time.is_some();
        Self::with_options(
            None,
            ResolverFsm::RequestGenesis(PendingGenesis {
                did,
                hash: genesis_hash,
                version_conflict,
            }),
            resolution_options,
        )
    }

    /// The options checks other than the version conflict (`esplora_url`,
    /// then the chain tip), and the resolver built from them, starting at
    /// `fsm` over `initial_doc`.
    fn with_options(
        initial_doc: Option<InitialDocument>,
        fsm: ResolverFsm,
        resolution_options: ResolutionOptions,
    ) -> Result<Self, Btcr2Error> {
        let target_condition = TargetCondition::from(&resolution_options);
        let min_conf = resolution_options
            .min_conf
            .unwrap_or(ResolutionOptions::DEFAULT_MIN_CONF);
        let rpc_host = esplora_base(resolution_options.esplora_url.as_deref())?;
        let Some(chain_tip_height) = resolution_options.chain_tip_height else {
            return Err(Btcr2Error::invalid_options(
                "chain_tip_height is required: the resolver counts the confirmations of every beacon signal, and of the resolution, against it",
            ));
        };
        let (update_lookup_table, cas_lookup_table, smt_lookup_table, smt_ignored_proofs) =
            match resolution_options.sidecar_data {
                Some(sidecar) => {
                    let smt_ignored_proofs = sidecar.ignored_smt_proof_count();
                    let SidecarData {
                        update_lookup_table,
                        cas_lookup_table,
                        smt_lookup_table,
                        ..
                    } = sidecar;
                    (
                        update_lookup_table,
                        cas_lookup_table,
                        smt_lookup_table,
                        smt_ignored_proofs,
                    )
                }
                None => (HashMap::new(), HashMap::new(), HashMap::new(), 0),
            };

        Ok(Self {
            contemporary_doc: initial_doc,
            current_version_id: NonZeroU64::MIN,
            target_condition,
            update_hash_history: vec![],
            update_lookup_table,
            cas_lookup_table,
            smt_lookup_table,
            smt_ignored_proofs,
            chain_tip_height,
            min_conf,
            current_block_height: None,
            rpc_host,
            request_cache: HashSet::new(),
            round_addresses: Vec::new(),
            block_mediantimes: HashMap::new(),
            pending_signals: Vec::new(),
            content_requested: Vec::new(),
            content_answers: HashMap::new(),
            fsm,
            _type_state: (),
        })
    }

    fn from_waiting_for_responses(resolver: Resolver<WaitingForResponses>) -> Self {
        resolver.with_state(())
    }

    fn from_waiting_for_block_times(resolver: Resolver<WaitingForBlockTimes>) -> Self {
        resolver.with_state(())
    }

    /// Advance the resolution FSM one step, returning either a
    /// [`ResolverState::Requests`] (blockchain data the caller must fetch and
    /// feed back), a [`ResolverState::BlockRequests`], a
    /// [`ResolverState::ContentRequests`] (content the sidecar lacks, by
    /// hash), or a [`ResolverState::Resolved`] result (did:btcr2 spec section
    /// 7.2.2.1).
    ///
    /// The loop is the spec's (resolve.md:43-49): scan every beacon not yet
    /// scanned, then take ONE tuple, apply it, and scan again. Each round's
    /// tuples are merged with any parked from an earlier round, sorted, and
    /// applied in order; after every applied update the beacon set is
    /// re-checked, and if the update introduced a beacon the tuples not yet
    /// processed are parked while that beacon's history is fetched. A tuple
    /// from a beacon the document no longer declares by the time it is taken
    /// is ignored (Process Next Update step 5).
    // TODO: Better name for this?
    pub fn resolve(mut self) -> Result<ResolverState, Btcr2Error> {
        // Take the FSM state, leaving the default in its place.
        let mut fsm = ResolverFsm::Init;
        std::mem::swap(&mut self.fsm, &mut fsm);

        match fsm {
            ResolverFsm::RequestGenesis(pending) => {
                // resolve.md:87: the sidecar has no genesis document, so the
                // caller is asked for the content `genesis_bytes` names,
                // alone, before any beacon is scanned.
                let hash = pending.hash;
                self.content_requested = vec![hash];
                self.fsm = ResolverFsm::CheckGenesis(pending);
                Ok(ResolverState::ContentRequests(
                    self.with_state(WaitingForContent),
                    vec![hash],
                ))
            }

            ResolverFsm::CheckGenesis(pending) => {
                let mut answers = self.take_content_answers()?;
                let initial = genesis_from_content(&pending, answers.remove(&pending.hash))?;
                // The option check the constructor deferred: the genesis
                // document is established, so the options are judged now
                // (resolve.md:23-25), before any beacon is read.
                if pending.version_conflict {
                    return Err(Btcr2Error::invalid_options(VERSION_CONFLICT));
                }
                self.contemporary_doc = Some(initial);
                self.first_signals_round()
            }

            ResolverFsm::Init => {
                // Find Beacon Signals runs before the first Process Next
                // Update (resolve.md:46-49), whose step 1 is the versionId
                // stop and step 2 the drop of updates past a deactivated
                // version (resolve.md:186-190). So even `versionId=1`, or a
                // genesis document that is itself deactivated, scans the
                // genesis beacons first: an announcement there whose update
                // cannot be found invalidates the DID at every version
                // (beacons.md:12).
                //
                // Since did-btcr2#391, step 1 no longer stops: it copies the
                // state into `requested_state`, and step 3 restores that
                // state and resolves it once the history is processed. This
                // resolver still stops at step 1, so a `versionId` request
                // does not process the later history.
                self.first_signals_round()
            }

            ResolverFsm::FindNextSignals(responses) => {
                // Step 4. (Assignment)
                let next_signals = self.find_next_signals(responses)?;

                // Process Next Update step 3 on the MERGED pool: an empty
                // round ends the walk only when nothing is parked behind it
                // (tuples parked when an applied update introduced the beacon
                // this round scanned; they and the new round form ONE pool).
                if next_signals.is_empty() && self.pending_signals.is_empty() {
                    return self.history_exhausted();
                }

                // Find Beacon Signals builds the tuples, retrieving each
                // CAS Announcement and each update from the sidecar's lookup
                // tables or, failing that, from the caller
                // (resolve.md:162-164, :172). Every announcement and update
                // the pass's signals name and the sidecar lacks is asked for
                // in one round before any tuple is built, so
                // MISSING_UPDATE_DATA is still raised while the tuples are
                // built, before the versionTime bound. An update an SMT Proof
                // names is known from the sidecar, so it is asked in this
                // round too. An update an announcement names is known only
                // once the announcement is in hand, so it can need a second
                // round. The round stops at the first signal, of any Beacon
                // Type, that the sidecar shows fails: the walk raises its
                // error and processes nothing behind it (resolve.md:152-167),
                // so asking for more would spend requests and let a failing
                // content source hide the error. The parked tuples stay in
                // `pending_signals` while the caller answers.
                let round = self.first_content_round(&next_signals);
                let pass = Pass {
                    signals: next_signals,
                    answers: HashMap::new(),
                    asked: HashSet::new(),
                };
                if !round.is_empty() {
                    self.content_requested = round.clone();
                    self.fsm = ResolverFsm::BuildTuples(pass);
                    return Ok(ResolverState::ContentRequests(
                        self.with_state(WaitingForContent),
                        round,
                    ));
                }
                self.judge_pass(pass, false)
            }

            ResolverFsm::BuildTuples(mut pass) => {
                pass.asked.extend(self.content_requested.iter().copied());
                pass.answers.extend(self.take_content_answers()?);
                self.judge_pass(pass, false)
            }

            ResolverFsm::FinishTuples(mut pass) => {
                pass.asked.extend(self.content_requested.iter().copied());
                pass.answers.extend(self.take_content_answers()?);
                self.judge_pass(pass, true)
            }

            ResolverFsm::ApplySignals(signals) => self.apply_signals(signals, false),
        }
    }
}

impl<T> Resolver<T> {
    /// A `GET {esplora_url}{path}` request. `path` is built from
    /// document-derived values (a beacon address, a block hash), and the base
    /// was checked by [`esplora_base`], so a failure here means the two do not
    /// compose into a URI after all; it is reported, not assumed away.
    fn request(&self, path: &str) -> Result<esploda::Req, Btcr2Error> {
        esploda::Req::builder()
            .uri(format!("{}{path}", self.rpc_host))
            .body(())
            .map_err(|e| {
                Btcr2Error::invalid_options(format!(
                    "esplora_url `{}` does not form a request URI for `{path}`",
                    self.rpc_host
                ))
                .with_source(e)
            })
    }

    /// The current document. Present from the moment the genesis document is
    /// established, before anything reads it.
    fn doc(&self) -> &InitialDocument {
        self.contemporary_doc
            .as_ref()
            .expect("the genesis document is established before the walk reads it")
    }

    /// The current document, for an applied update to change.
    fn doc_mut(&mut self) -> &mut InitialDocument {
        self.contemporary_doc
            .as_mut()
            .expect("the genesis document is established before the walk reads it")
    }

    /// Move every field into a resolver in type state `state`. The type-state
    /// marker is the only thing that changes between FSM steps.
    fn with_state<U>(self, state: U) -> Resolver<U> {
        Resolver {
            contemporary_doc: self.contemporary_doc,
            current_version_id: self.current_version_id,
            target_condition: self.target_condition,
            update_hash_history: self.update_hash_history,
            update_lookup_table: self.update_lookup_table,
            cas_lookup_table: self.cas_lookup_table,
            smt_lookup_table: self.smt_lookup_table,
            smt_ignored_proofs: self.smt_ignored_proofs,
            chain_tip_height: self.chain_tip_height,
            min_conf: self.min_conf,
            current_block_height: self.current_block_height,
            rpc_host: self.rpc_host,
            request_cache: self.request_cache,
            round_addresses: self.round_addresses,
            block_mediantimes: self.block_mediantimes,
            pending_signals: self.pending_signals,
            content_requested: self.content_requested,
            content_answers: self.content_answers,
            fsm: self.fsm,
            _type_state: state,
        }
    }

    /// Construct the terminal [`ResolutionResult`] from the resolver's current
    /// state. Centralizes the metadata-assembly logic so
    /// every terminal arm of [`Resolver::resolve`] returns the spec triple
    /// identically (PATTERNS.md §"ResolverState::Resolved" guidance).
    ///
    /// `confirmations` is [`confirmations`]`(tip, current_block_height)` for
    /// the most recently applied unique update (zero for a block above the
    /// tip, which the minConf check never lets apply), and `0` when no update
    /// was applied — the spec starts `block_confirmations` at `0` and lists
    /// `confirmations` as REQUIRED (resolve.md:57). It is present on every
    /// resolution because [`Resolver::new`] refuses to start without a chain
    /// tip.
    fn terminal_state(&self) -> ResolutionResult {
        let confirmations = self
            .current_block_height
            .map_or(0, |height| confirmations(self.chain_tip_height, height));
        // The metadata keeps its u32. The one count that does not fit is a
        // block at height 0 under a tip of u32::MAX.
        let confirmations = u32::try_from(confirmations).unwrap_or(u32::MAX);
        let document_metadata = crate::document::DocumentMetadata {
            version_id: self.current_version_id,
            confirmations,
            deactivated: self.doc().fields.deactivated,
            // spec-OPTIONAL; populated by future operations.
            updated: None,
        };
        ResolutionResult {
            resolution_metadata: crate::document::ResolutionMetadata {
                content_type: Some(DOCUMENT_MEDIA_TYPE.to_string()),
            },
            document: self.doc().clone().into(),
            document_metadata,
        }
    }
}

/// The spec's `updates` tuple (resolve.md:33,159-167): a beacon signal paired
/// with the [`AnnouncedUpdate`] it names, the confirming block's
/// metadata (height for the confirmations computation, time and hash for the
/// mediantime checks), and the Beacon Address whose history announced it
/// (resolve.md:161). Produced by [`Resolver::process_beacon_signals`].
#[derive(Debug)]
struct AppliedSignal {
    update: AnnouncedUpdate,
    block_height: u32,
    block_time: DateTime<Utc>,
    /// Hash of the confirming block: the key under which its `mediantime` is
    /// requested and held when the update's proof carries `expires`.
    block_hash: BlockHash,
    /// The Beacon Address whose history this signal was found in — the
    /// address the round's request named, not anything read off the
    /// transaction. Process Next Update step 5 (resolve.md:196) checks it
    /// against the document's beacons when the tuple is taken.
    beacon_address: Address,
    /// The announcing transaction: the tiebreak, after block height, between
    /// tuples for the same targetVersionId.
    txid: Txid,
}

impl Resolver<WaitingForResponses> {
    fn from_init(resolver: Resolver) -> Self {
        resolver.with_state(WaitingForResponses)
    }

    /// Feed the blockchain transactions requested by a
    /// [`ResolverState::Requests`] back into the FSM, returning a [`Resolver`]
    /// ready to be driven another step.
    ///
    /// `histories` is keyed by the beacon address exactly as it appears in
    /// each request's path (`/address/{address}/txs` → `address`), and each
    /// value is that address's complete confirmed history as Esplora returns
    /// it, with `prevout` on every input (see [`ResolverState::Requests`]);
    /// the resolver cannot tell a truncated page from a short history. The
    /// history may be passed unfiltered: the resolver keeps only the
    /// transactions that spend from the beacon, and refuses a signal-shaped
    /// transaction it would otherwise process (confirmed, in range, at least
    /// `minConf` confirmations) whose spend a missing `prevout` leaves undecided
    /// ([`DriverError::MissingPrevout`]). A requested address absent from
    /// the map is an empty history. Any other key — an address the document
    /// declares no beacon at, or a beacon an earlier round already scanned —
    /// was not requested in this round, and the next [`Resolver::resolve`]
    /// reports it as [`DriverError::UnrequestedBeaconHistory`] rather than
    /// attributing its signals to any beacon.
    pub fn process_responses(mut self, histories: HashMap<String, Vec<Transaction>>) -> Resolver {
        self.fsm = ResolverFsm::FindNextSignals(histories);

        Resolver::from_waiting_for_responses(self)
    }
}

impl Resolver<WaitingForContent> {
    /// Feed back the content a [`ResolverState::ContentRequests`] asked for,
    /// keyed by the requested hash; the next [`Resolver::resolve`] judges it.
    /// A requested hash left out of the map is not available. Any other key
    /// was not requested in this round, and the next [`Resolver::resolve`]
    /// reports it as [`DriverError::UnrequestedContent`] before any answered
    /// byte is read.
    pub fn process_content(mut self, content: HashMap<Sha256Hash, Vec<u8>>) -> Resolver {
        self.content_answers = content;
        self.with_state(())
    }
}

impl Resolver<WaitingForBlockTimes> {
    /// Feed back the mediantimes a [`ResolverState::BlockRequests`] asked for,
    /// keyed by block hash.
    pub fn process_block_times(
        mut self,
        mediantimes: HashMap<BlockHash, DateTime<Utc>>,
    ) -> Resolver {
        self.block_mediantimes.extend(mediantimes);

        Resolver::from_waiting_for_block_times(self)
    }
}

/// Marker type for FSM.
#[derive(Debug)]
pub struct WaitingForResponses;

/// Marker: the FSM has asked for the mediantime of one or more blocks.
#[derive(Debug)]
pub struct WaitingForBlockTimes;

/// Marker: the FSM has asked for content by SHA-256 hash.
#[derive(Debug)]
pub struct WaitingForContent;

/// An `x1` DID whose genesis document the caller is asked for, and the
/// option check that waits for it.
#[derive(Debug)]
struct PendingGenesis {
    /// The DID being resolved.
    did: Did,
    /// Its `genesis_bytes`: the SHA-256 the genesis document must have.
    hash: Sha256Hash,
    /// Both `versionId` and `versionTime` were supplied: `INVALID_OPTIONS`
    /// once the genesis document is established.
    version_conflict: bool,
}

#[derive(Debug)]
enum ResolverFsm {
    /// FSM just initialized.
    Init,

    /// The sidecar has no genesis document: the next step asks the caller
    /// for it by `genesis_bytes`.
    RequestGenesis(PendingGenesis),

    /// The caller was asked for the genesis document: the next step judges
    /// its answer and, if the document is established, scans the beacons.
    CheckGenesis(PendingGenesis),

    /// FSM is ready to find the next beacon signals, holding each requested
    /// address's history under the address as the request path names it.
    FindNextSignals(HashMap<String, Vec<Transaction>>),

    /// Signals already matched to sidecar updates, held while the caller
    /// fetches the block mediantimes the proof checks need.
    ApplySignals(Vec<AppliedSignal>),

    /// The signals of this Find Beacon Signals pass, held while the caller
    /// looks up the announcements and updates the sidecar lacks.
    BuildTuples(Pass),

    /// The pass, held while the caller looks up the updates its CAS
    /// Announcements name that the sidecar does not hold and the pass's
    /// first content round did not ask for. A hash the first round asked for
    /// and the caller left out is not available and is not asked again.
    FinishTuples(Pass),
}

/// One Find Beacon Signals pass, carried across its content rounds.
#[derive(Debug)]
struct Pass {
    /// The pass's signals, in history order.
    signals: Vec<NextSignal>,
    /// The caller's answers to every content round of the pass, by requested
    /// hash. Read and never consumed: one hash can be named by several
    /// signals, and a round asks for it once.
    answers: HashMap<Sha256Hash, Vec<u8>>,
    /// Every hash a content round of this pass requested. A hash asked once
    /// is not asked again in the pass, because content not available in one
    /// round is not available.
    asked: HashSet<Sha256Hash>,
}

/// What one walk of a pass's signals yields.
#[derive(Debug)]
enum Tuples {
    /// Every tuple of the pass, in history order.
    Built(Vec<AppliedSignal>),
    /// The pass's second content round: updates its CAS Announcements name
    /// that no round asked for, distinct and sorted by their bytes.
    NeedUpdates(Vec<Sha256Hash>),
}

/// What a Beacon Signal announces for the DID being resolved
/// (did-btcr2/src/operations/resolve.md:154-158).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Announced {
    /// The JSON Document Hash of the update the signal announces.
    Update(Sha256Hash),
    /// No update for the DID: a CAS Announcement with no entry for it
    /// (resolve.md:174), or a verified SMT Proof without an `updateId`
    /// (resolve.md:181).
    Nothing,
}

/// The result of advancing the resolver FSM one step: either outstanding
/// requests the caller must satisfy (blockchain data or content), or the
/// fully resolved DID.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ResolverState {
    /// Requests need to be sent to the blockchain: one
    /// `GET {esplora_url}/address/{address}/txs` per
    /// Singleton, CAS or SMT beacon address not yet scanned, grouped by
    /// beacon type. A round can arrive in the middle of a batch: when an
    /// applied update adds a beacon, that beacon is scanned before the next
    /// tuple is processed, and the remaining tuples wait for the answer. The
    /// driver's contract is the same for every round. A round always names at
    /// least one request: a document with no beacon resolves without one.
    ///
    /// The contract for the answer fed back through
    /// [`Resolver::<WaitingForResponses>::process_responses`]: a map keyed
    /// by the address exactly as it appears in each request's path
    /// (`/address/{address}/txs` → `address`) — every tuple the resolver
    /// builds carries the Beacon Address whose history announced it
    /// (resolve.md:161), and the driver is the only party that knows which
    /// history came from which request. A requested address left out of the
    /// map is an empty history; an address no request of this round named
    /// is a driver error ([`DriverError::UnrequestedBeaconHistory`]). Under each key, the
    /// COMPLETE confirmed transaction history of that address as Esplora
    /// returns it, oldest included, with `prevout` on every input — not only
    /// the first page an indexer serves. The driver need not filter it: the
    /// resolver keeps only the transactions that spend from the beacon
    /// (resolve.md:141), so a payment to the beacon or a change output from
    /// another address is ignored. Telling the two apart needs each input's
    /// `prevout`: a transaction whose last output has the shape of a signal,
    /// none of whose supplied prevouts is locked to the beacon, and which has
    /// an input other than a coinbase input without a `prevout`, is refused as
    /// soon as it passes the status, height and `minConf` filters, as
    /// [`DriverError::MissingPrevout`] rather than skipped, because the missing
    /// prevout could be the spend from the beacon. Esplora answers `/txs` with the first 25
    /// confirmed transactions and pages the rest on
    /// `/txs/chain/{last_seen_txid}`; a driver that fed back a single page
    /// would hide the oldest announcements from the resolver, which would
    /// then see only the newest signals and raise `LATE_PUBLISHING` for a
    /// valid history, or resolve to the genesis document. Paging is the
    /// driver's job because the page size is the indexer's, not the spec's
    /// (`did-btcr2-client` does it). Mempool entries may be included; the
    /// resolver skips them.
    ///
    /// A driver may pre-filter a history page by keeping only the
    /// transactions for which [`crate::beacon::signal_bytes`] is `Some` and
    /// [`crate::beacon::classify_spend`] is not
    /// [`BeaconSpend::DoesNotSpend`](crate::beacon::BeaconSpend::DoesNotSpend): the resolver skips every other
    /// transaction before it judges one, and filters again itself. A
    /// contemporary document declaring more than [`MAX_BEACONS`] beacons
    /// yields an error instead of a round.
    Requests(
        Resolver<WaitingForResponses>,
        HashMap<BeaconType, Vec<esploda::Req>>,
    ),

    /// The resolver needs the `mediantime` of the block that confirmed a
    /// beacon signal: an update's proof carries `expires`
    /// (did-btcr2/src/operations/resolve.md, "Check update.proof"), or a
    /// `versionTime` bound is in force and is compared against the block's
    /// mediantime ("Process Next Update" step 6). One
    /// `GET {rpc_host}/block/{hash}` per block; parse `id` and `mediantime`
    /// from each body and feed them back with
    /// [`Resolver::<WaitingForBlockTimes>::process_block_times`]. A walk with
    /// neither never asks.
    BlockRequests(Resolver<WaitingForBlockTimes>, Vec<esploda::Req>),

    /// Content the resolver needs and the sidecar lacks, by SHA-256 hash: a
    /// CAS Announcement a CAS Beacon Signal names (resolve.md:172), or a
    /// signed update a Beacon Signal announces whose `update_hash` is not
    /// among the sidecar's updates (resolve.md:162-164).
    ///
    /// A Find Beacon Signals pass asks at most two rounds. The first carries
    /// every CAS Announcement and every update the pass's signals name that
    /// the sidecar lacks. The second carries the updates CAS Announcements
    /// name for the DID that the sidecar does not hold and the first round
    /// did not ask for, collected by walking the pass's signals in history
    /// order up to the first tuple known to fail, and is asked only if that
    /// walk collected one. So no content round is fetched for a tuple behind
    /// one already known to fail, and a hash the first round asked for and
    /// the caller left out is not available and is not asked again. Within one round the hashes are distinct and sorted by
    /// their bytes, not by history order, so a driver that spends a budget
    /// per fetch can run out on a hash later in history than one that fails.
    /// Each round's answer is checked against that round's request. A round
    /// can arrive in the middle of a batch, like [`ResolverState::Requests`];
    /// the tuples waiting behind it are kept.
    ///
    /// Or the Genesis Document of an `x1` DID whose sidecar has no
    /// `genesisDocument` (resolve.md:87), always alone in the first round;
    /// not available raises `MISSING_GENESIS_DOCUMENT`; genesis bytes over
    /// [`crate::limits::MAX_DOCUMENT_BYTES`] raise `INVALID_DID_DOCUMENT`, and
    /// so do genesis bytes nested past [`crate::limits::MAX_DOCUMENT_DEPTH`],
    /// at any depth, checked on the text before it is parsed
    /// ([`crate::limits::text_depth_breach`]). The DID committed to those
    /// bytes; a sidecar `genesisDocument` past either bound is refused before
    /// it is hashed, as `INVALID_OPTIONS`.
    /// Genesis bytes that are not JSON, not a JSON object, or whose JSON
    /// Document Hash is not `genesis_bytes` raise `INVALID_DID_DOCUMENT`
    /// (resolve.md:87), the last including bytes that repeat a member name,
    /// and parsed ones get the other checks of a sidecar `genesisDocument`.
    ///
    /// Answer with [`Resolver::<WaitingForContent>::process_content`]: a map
    /// from a requested hash to the raw bytes retrieved for it, for instance
    /// from a content-addressed store (update-data-distribution.md:47-60). A
    /// requested hash left out of the map is not available, and the resolver
    /// raises the spec error for missing data: `MISSING_UPDATE_DATA` for an
    /// update, `MISSING_GENESIS_DOCUMENT` for the genesis document. A driver
    /// with no content
    /// source answers with an empty map.
    ///
    /// Every answered byte is checked before use: content whose SHA-256 is
    /// not the requested hash is not used, the same as not available
    /// (update-data-distribution.md:54); an update over
    /// [`crate::limits::MAX_DOCUMENT_BYTES`] is `RESOURCE_LIMIT_EXCEEDED`; an
    /// update whose text nests past the document depth bound plus its own
    /// envelope ([`crate::limits::UPDATE_TEXT_EXTRA_DEPTH`]), at any depth, is
    /// `INVALID_DID_UPDATE`, checked before it is parsed; an
    /// update that is not JSON, gives a member name twice, is not I-JSON, has
    /// a JSON Document Hash that is not the requested hash (resolve.md:166),
    /// is not a JSON object, or has a `targetVersionId` that does not read is
    /// `INVALID_DID_UPDATE`. An update that passes joins the updates the
    /// sidecar supplied, so it is not asked for again; a malformed
    /// `sourceHash`, `targetHash`, proof or patch in it is
    /// `INVALID_DID_UPDATE` when the update is applied, and has no effect if it
    /// never is. A CAS
    /// Announcement is checked the same way, against its own bound: not
    /// available is `MISSING_UPDATE_DATA`; over
    /// [`crate::limits::MAX_ANNOUNCEMENT_BYTES`] is `RESOURCE_LIMIT_EXCEEDED`;
    /// one whose text nests past the document depth bound, at any depth, or
    /// that is not JSON, gives a member name twice, is not a CAS
    /// Announcement, or whose JSON Document Hash is not the requested hash is
    /// `INVALID_DID_UPDATE` (did-btcr2/src/errors.md:21); one that passes
    /// joins the announcements the sidecar supplied. A hash no
    /// request of this round named is a driver error
    /// ([`DriverError::UnrequestedContent`]), reported by the next
    /// [`Resolver::resolve`] before any answered byte is read.
    ContentRequests(Resolver<WaitingForContent>, Vec<Sha256Hash>),

    /// Document is fully resolved. Carries the spec resolution triple
    /// (`didResolutionMetadata`, `didDocument`, `didDocumentMetadata`) as a
    /// [`ResolutionResult`].
    Resolved(ResolutionResult),
}

#[derive(Debug)]
struct NextSignal {
    beacon_type: BeaconType,
    /// The Beacon Address whose history this signal was found in, carried
    /// into [`AppliedSignal`] (resolve.md:161).
    beacon_address: Address,
    signal_bytes: Sha256Hash,
    block_time: DateTime<Utc>,
    /// Confirming block height, carried into [`AppliedSignal`] for the
    /// confirmations computation.
    block_height: u32,
    /// Confirming block hash, carried into [`AppliedSignal`] for the
    /// mediantime lookup.
    block_hash: BlockHash,
    /// The announcing transaction, carried into [`AppliedSignal`] for the
    /// tuple sort.
    txid: Txid,
}

/// Where the walk stops, from `resolutionOptions` (resolve.md "Process Next
/// Update" steps 1 and 5).
#[derive(Debug)]
enum TargetCondition {
    /// `versionId`: stop once `current_version_id` reaches it.
    VersionId(VersionId),

    /// `versionTime`: stop before the first unique update whose block
    /// `mediantime` is after it.
    Time(VersionTime),

    /// Neither option: apply every confirmed update. There is no implicit
    /// "now" bound — a block whose timestamp is ahead of this resolver's
    /// clock (consensus allows up to two hours) still counts.
    Latest,
}

impl From<&ResolutionOptions> for TargetCondition {
    fn from(resolution_options: &ResolutionOptions) -> Self {
        match (
            resolution_options.version_id,
            resolution_options.version_time,
        ) {
            (Some(version), _) => Self::VersionId(version),
            (None, Some(time)) => Self::Time(time),
            (None, None) => Self::Latest,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
