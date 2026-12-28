//! Panic-sweep policy: test code is exempted via clippy.toml.

use crate::aggregate::{CasAnnouncement, CasAnnouncementError, CasUpdatesEntry};
use crate::beacon::{BeaconSpend, BeaconType};
use crate::canonical_hash::CanonicalHash as _;
use crate::document::{
    AnnouncingBlock, InitialDocument, ResolutionOptions, ResolutionResult, SidecarData,
};
use crate::error::Btcr2Error;
use crate::identifier::Did;
use crate::identifier::Sha256Hash;
use crate::limits::{
    self, LimitBreach, MAX_ANNOUNCEMENT_BYTES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_DEPTH,
    UPDATE_TEXT_EXTRA_DEPTH, text_depth_breach,
};
use crate::options::{MinConf, VersionId, VersionTime};
use crate::smt::{SmtCandidateFailure, SmtProof, SmtProofError};
use crate::update::{AnnouncedUpdate, UnsecuredUpdate, UpdateEntry, refused_when_announced};
use chrono::{DateTime, Utc};
use esploda::bitcoin::address::Address;
use esploda::bitcoin::hashes::Hash as _;
use esploda::bitcoin::{BlockHash, Txid};
use esploda::esplora::{Status, Transaction};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::num::NonZeroU64;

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

    /// Judge this pass's signals against the lookup tables and the caller's
    /// answers to the pass's content rounds. If every tuple is built, merge
    /// them with the parked tuples, sort the pool and apply it; if the walk
    /// collected updates its CAS Announcements name that no round asked for,
    /// ask the caller for them in the pass's second content round.
    /// `final_round` is true once that round is answered.
    fn judge_pass(mut self, pass: Pass, final_round: bool) -> Result<ResolverState, Btcr2Error> {
        // Find Beacon Signals (resolve.md:134-167): build the tuples
        // (raises MISSING_UPDATE_DATA here, before the version_time bound —
        // resolve.md:162-164).
        let built = match self.process_beacon_signals(&pass, final_round)? {
            Tuples::Built(built) => built,
            Tuples::NeedUpdates(round) => {
                // The final walk never collects, so this is reached only
                // before the second round.
                debug_assert!(!final_round, "the final walk collects no round");
                self.content_requested = round.clone();
                self.fsm = ResolverFsm::FinishTuples(pass);
                return Ok(ResolverState::ContentRequests(
                    self.with_state(WaitingForContent),
                    round,
                ));
            }
        };
        let mut signals = std::mem::take(&mut self.pending_signals);
        signals.extend(built);

        // Process Next Update step 4 (resolve.md:195): sort the union
        // of parked and new tuples by targetVersionId (ascending), then
        // block height; the spec removes the FIRST tuple, and that is
        // what the version_time bound is evaluated against. The spec
        // says nothing past block height, and two announcements for one
        // targetVersionId in one block can lead to different results
        // depending on which is taken first. Ties are broken by txid
        // in display byte order, then by beacon address (one
        // transaction spending from two declared beacons yields two
        // tuples with the same txid). The sort is stable and the key
        // is complete, so the order does not depend on the order the
        // histories arrived in. The tiebreak is an open question to the
        // spec authors.
        signals.sort_by_cached_key(|s| {
            (
                s.update.target_version_id(),
                s.block_height,
                txid_display_key(&s.txid),
                s.beacon_address.to_string(),
            )
        });

        // `may_request` is true: a parked tuple may need its block's
        // mediantime, and this is the first pass over the merged pool.
        self.apply_signals(signals, true)
    }

    /// The caller's answer to the current content round, refused as
    /// [`DriverError::UnrequestedContent`] if it holds a hash the round did
    /// not request, before any answered byte is read. Of several such
    /// hashes, the smallest by bytes is reported, so the report does not
    /// depend on the map's iteration order. Ends the round either way.
    fn take_content_answers(&mut self) -> Result<HashMap<Sha256Hash, Vec<u8>>, Btcr2Error> {
        let answers = std::mem::take(&mut self.content_answers);
        let requested = std::mem::take(&mut self.content_requested);
        let mut unrequested: Vec<Sha256Hash> = answers
            .keys()
            .filter(|hash| !requested.contains(hash))
            .copied()
            .collect();
        unrequested.sort_by_key(|hash| *hash.as_bytes());
        if let Some(hash) = unrequested.first() {
            return Err(DriverError::UnrequestedContent { hash: *hash }.into());
        }
        Ok(answers)
    }

    /// The first of a pass's two content rounds: the update hashes the
    /// Singleton signals of `signals` carry that the update table lacks, the
    /// CAS Announcement hashes the CAS signals carry that the announcement
    /// table lacks (did-btcr2/src/operations/resolve.md:162-164, :172), and
    /// the update hashes the SMT Proofs of the SMT signals name that the
    /// update table lacks, decided from the sidecar alone (resolve.md:179-181).
    /// `signals` are taken in the order the walk judges them (beacon by beacon
    /// in document order, each beacon's transactions in history order), and
    /// the round stops at the first signal the sidecar shows fails: one of any
    /// Beacon Type naming an update the table holds but refuses at the match
    /// (`held_update`), a CAS signal whose announcement the table holds but is
    /// not a JSON object or has a malformed entry for the DID
    /// (`held_announcement`), or an SMT signal with no proof under its root, no
    /// proof that verifies for the DID, or verifying proofs that announce
    /// different updates. The walk raises that signal's error and processes
    /// nothing behind it (resolve.md:152-167), so asking for what stands
    /// behind it would spend requests and let a failing content source hide
    /// the error. A held update whose fault is judged when it is applied does
    /// not stop the round. Distinct and sorted by their bytes, so the round
    /// does not depend on the order the histories arrived in.
    ///
    /// A beacon an applied update adds is requested at the next request
    /// build, after this pass's content rounds, which the spec builds with
    /// every other tuple of the pass before any is processed
    /// (did-btcr2/src/operations/resolve.md:159-167).
    fn first_content_round(&self, signals: &[NextSignal]) -> Vec<Sha256Hash> {
        let did = &self.doc().fields.id;
        let mut round: Vec<Sha256Hash> = Vec::new();
        for signal in signals {
            let wanted = match self.held_announcement(signal, did) {
                None => signal.signal_bytes,
                Some(Ok(Announced::Nothing)) => continue,
                Some(Err(_)) => break,
                Some(Ok(Announced::Update(update_hash))) => match self.held_update(&update_hash) {
                    // One with a fault that is judged when it is applied
                    // included: whether it is ever applied is not known yet.
                    Some(Ok(_)) => continue,
                    Some(Err(_)) => break,
                    // The second round asks for an update that a CAS
                    // Announcement names.
                    None if signal.beacon_type == BeaconType::Cas => continue,
                    None => update_hash,
                },
            };
            round.push(wanted);
        }
        round.sort_by_key(|hash| *hash.as_bytes());
        round.dedup();
        round
    }

    /// Process a sorted pool of matched signals one tuple at a time
    /// (resolve.md "Process Next Update"), re-checking the beacon set after
    /// every applied update. A tuple whose Beacon Address the document no
    /// longer declares when it is taken — removed by an update applied
    /// earlier in the pool — is skipped without being judged at all (step 5,
    /// resolve.md:196). An update that introduced a beacon yields a
    /// [`ResolverState::Requests`] for it, with the tuples not yet processed
    /// parked in `pending_signals` for the next
    /// [`ResolverFsm::FindNextSignals`] to merge. Once the pool is drained
    /// with the beacon set unchanged by the last apply, the walk asks for any
    /// beacon still unscanned or resolves.
    ///
    /// `may_request` is `true` on the first pass over a pool: if any signal
    /// that can still apply needs its confirming block's mediantime — its
    /// proof carries `expires`, or a `versionTime` bound is in force — and
    /// that mediantime is not yet held, the batch is parked in
    /// [`ResolverFsm::ApplySignals`] and a [`ResolverState::BlockRequests`] is
    /// returned. The second pass (after
    /// [`Resolver::<WaitingForBlockTimes>::process_block_times`]) runs with
    /// `false`: a still-missing mediantime is then the caller's error.
    fn apply_signals(
        mut self,
        signals: Vec<AppliedSignal>,
        may_request: bool,
    ) -> Result<ResolverState, Btcr2Error> {
        // Process Next Update steps 1 and 2 come before the first tuple is
        // taken, so they run here, ahead of the mediantime prefetch: a pool
        // reached after the requested version must not trigger a block
        // request for an update that will never be taken, and after a
        // deactivation the updates past the deactivated version are dropped
        // first, so none of them is judged or needs its block. This covers
        // the first pool after Init and a pool resumed after a rescan.
        if self.at_requested_version() {
            return Ok(ResolverState::Resolved(self.terminal_state()));
        }
        let signals = self.drop_updates_past_deactivation(signals);

        // Two checks read the confirming block's mediantime, which the
        // transaction status does not carry: resolve.md "Check update.proof"
        // compares `expires` against it, and "Process Next Update" step 6
        // compares it against `versionTime`. Ask for every block still
        // missing, once; a second pass without it is the caller's error.
        //
        // The mediantime is read in the loop below for any tuple above the
        // current version: the step-6 gate and, on apply, the `expires`
        // check. A signal whose targetVersionId is already at or below the
        // current version at loop entry goes through `confirm_duplicate` only
        // and never reaches either, so its block is not requested. Every
        // higher-version signal is kept: under the ascending version sort it
        // may still apply later in this same batch once the lower versions
        // have. Version is the only exclusion; no time-based cutoff, because a
        // wrongly excluded block becomes a hard `MissingBlockMediantime` on
        // the second pass. Defense in depth: `Document::apply_update`
        // independently rejects an `expires` proof whose mediantime is
        // unavailable, so a mis-filtered block would surface as
        // INVALID_DID_UPDATE, never as a silently skipped check.
        //
        // Beacon presence (Process Next Update step 5, checked per tuple in
        // the loop below) is deliberately NOT a filter here either. Presence
        // is judged when the tuple is taken, and an apply earlier in this
        // same pool can remove a beacon — or re-add one this walk already
        // scanned, which `request_cache` serves without parking the pool —
        // so a tuple filtered out at pool entry could still be the one taken,
        // and its missing mediantime would again be a hard error on the
        // second pass. The cost is one possibly needless block request for a
        // tuple that is then ignored.
        let time_bound = matches!(self.target_condition, TargetCondition::Time(_));
        let missing: BTreeSet<BlockHash> = signals
            .iter()
            .filter(|s| s.update.target_version_id() > self.current_version_id)
            .filter(|s| time_bound || s.update.expires().is_some())
            .map(|s| s.block_hash)
            .filter(|hash| !self.block_mediantimes.contains_key(hash))
            .collect();
        if let Some(first) = missing.iter().next().copied() {
            if !may_request {
                return Err(DriverError::MissingBlockMediantime { block_hash: first }.into());
            }
            let requests = missing
                .iter()
                .map(|hash| self.request(&format!("/block/{hash}")))
                .collect::<Result<Vec<_>, Btcr2Error>>()?;
            self.fsm = ResolverFsm::ApplySignals(signals);
            return Ok(ResolverState::BlockRequests(
                self.with_state(WaitingForBlockTimes),
                requests,
            ));
        }

        // Step 10.
        let mut contemporary_hash = contemporary_document_hash(self.doc())?;

        // Taken one at a time so the unprocessed remainder can be parked when
        // an applied update introduces a beacon.
        let mut signals = signals.into_iter();
        while let Some(AppliedSignal {
            update,
            block_height,
            block_time,
            block_hash,
            beacon_address,
            txid: _,
        }) = signals.next()
        {
            // Process Next Update step 5 (resolve.md:196): the tuple's Beacon
            // Address must still be a beacon of the document AT THIS MOMENT —
            // an update applied earlier in this pool may have removed it.
            // Ignored outright: no versionTime gate (step 6), no
            // targetVersionId check (step 7), so neither a duplicate nor a
            // LATE_PUBLISHING outcome can come from it. A key that once
            // controlled a removed beacon cannot advance the document past the
            // version that removed it.
            if !self
                .doc()
                .fields
                .service
                .iter()
                .any(|beacon| *beacon.address() == beacon_address)
            {
                continue;
            }

            // Applying the update consumes it, and the gap check below still
            // needs its version.
            let target_version_id = update.target_version_id();

            // Step 10.1.
            if target_version_id <= self.current_version_id {
                // confirm_duplicate indexes update_hash_history at
                // [targetVersionId - 2], where each entry is an UPDATE
                // hash appended by the apply branch (step 10.2.7 below).
                // Do NOT push the contemporary DOCUMENT hash here: it
                // would grow the history out from under confirm_duplicate
                // and displace a later version's entry, turning a benign
                // duplicate signal into a false LATE_PUBLISHING.
                // A duplicate of the applied update can never lower
                // `current_block_height`: within a pool the ascending
                // (targetVersionId, block height, txid, beacon address) sort
                // applies the lowest announcement first, and one from a
                // beacon scanned later is at or above that height by the
                // Find Beacon Signals height condition.
                update.confirm_duplicate(&self.update_hash_history)?;
            }

            // Process Next Update step 6 (resolve.md:197-206): the
            // versionTime bound applies to ANY tuple whose targetVersionId is
            // more than current_version_id (the targetVersionId bullet), evaluated against
            // THIS tuple's block. The duplicate branch above (`<= current`)
            // runs first and never reaches this, which is footnote 4: under
            // the ascending (targetVersionId, block height, ...) sort a duplicate
            // announcement is processed before a later-version unique update,
            // so a DUPLICATE whose block is after versionTime must never abort
            // the loop and suppress a later unique update announced within
            // versionTime. The gate deliberately runs BEFORE the version-gap
            // check (step 10.3): step 6 precedes step 7 in the spec, so a
            // skipped version announced after versionTime resolves the
            // document in effect so far rather than raising LATE_PUBLISHING.
            // A tuple within versionTime falls through to the apply branch
            // or, with a gap, to the gap check.
            //
            // "More recent" is the block's `mediantime` (footnote 5): an
            // equal mediantime applies, there is no tolerance, and every
            // resolver reads the same value off the chain, so every
            // resolver selects the same version — the header timestamp,
            // which a single miner sets, is not used for this. The
            // mediantime was requested above; a hole here is the
            // caller's, never an apply that skipped the bound.
            //
            // Since did-btcr2#391, step 6 copies the state into
            // `requested_state` and processing continues with the rest of
            // the history. This gate still returns the document at once, so
            // a conflicting update announced later is not seen for a
            // `versionTime` request.
            if target_version_id > self.current_version_id
                && let TargetCondition::Time(time) = &self.target_condition
            {
                let mediantime = self
                    .block_mediantimes
                    .get(&block_hash)
                    .copied()
                    .ok_or(DriverError::MissingBlockMediantime { block_hash })?;
                if is_more_recent(mediantime, *time) {
                    return Ok(ResolverState::Resolved(self.terminal_state()));
                }
            }

            // Step 10.2.
            let next_update_version_id = self
                .current_version_id
                .checked_add(1)
                .expect("version_id overflow requires 2^64 updates to a single DID");
            if target_version_id == next_update_version_id {
                // The update is used from here on, so its other members are
                // judged now: a malformed `sourceHash`, `targetHash`, proof or
                // patch is INVALID_DID_UPDATE (resolve.md "Apply `update`").
                let update = update.into_update()?;

                // resolve.md "Apply update" step 1: a sourceHash that does not
                // match the contemporary document is INVALID_DID_UPDATE, not
                // LATE_PUBLISHING (which is reserved for the two
                // version-ordering cases in "Check update.targetVersionId").
                if update.source_hash != contemporary_hash {
                    return Err(Btcr2Error::invalid_did_update(format!(
                        "update sourceHash `{}` does not match the contemporary document hash `{}`",
                        hex::encode(update.source_hash.as_bytes()),
                        hex::encode(contemporary_hash.as_bytes()),
                    )));
                }

                // Step 10.2.2 - 10.2.3.
                let announcing_block = AnnouncingBlock {
                    timestamp: block_time,
                    mediantime: self.block_mediantimes.get(&block_hash).copied(),
                };
                self.doc_mut().apply_update(&update, &announcing_block)?;

                // Step 10.2.4.
                self.current_version_id = next_update_version_id;

                // resolve.md "Apply `update`": set `current_block_height` to
                // the tuple's block height. It is both the basis for
                // `confirmations` and the height below which the next Find
                // Beacon Signals finds nothing.
                self.current_block_height = Some(block_height);

                // Step 10.2.5 - 10.2.6.
                let unsecured_update = UnsecuredUpdate::from(&update);

                // Step 10.2.7 - 10.2.8.
                self.update_hash_history
                    .push(unsecured_update.hash().map_err(|e| {
                        Btcr2Error::invalid_did_update("the unsigned update is not I-JSON")
                            .with_source(e)
                    })?);

                // Step 10.2.9.
                contemporary_hash = contemporary_document_hash(self.doc())?;

                // Find Beacon Signals runs before every Process Next Update
                // (resolve.md:43-49): a beacon this update introduced is
                // scanned now, and its tuples are merged with the ones still
                // waiting, before the next tuple is taken. `request_cache`
                // makes this a no-op unless the beacon set actually grew.
                // This comes BEFORE the versionId stop and the drop of
                // updates past a deactivation: a beacon added by the
                // requested or the deactivating update is scanned too, since
                // a duplicate of the deactivating update may sit on it, and
                // both steps run again when the pool resumes (at the entry of
                // this function). The beacon limit is checked here too, so it
                // applies before them.
                let ResolverState::Requests(fsm, requests) = self.next_signals_requests()? else {
                    unreachable!("next_signals_requests only builds Requests")
                };
                self = Resolver::from_waiting_for_responses(fsm);
                if !requests.is_empty() {
                    self.pending_signals = self.drop_updates_past_deactivation(signals.collect());
                    return Ok(ResolverState::Requests(
                        self.with_state(WaitingForResponses),
                        requests,
                    ));
                }

                // Nothing new to scan: Process Next Update steps 1 and 2 for
                // the next iteration.
                if self.at_requested_version() {
                    return Ok(ResolverState::Resolved(self.terminal_state()));
                }
                signals = self
                    .drop_updates_past_deactivation(signals.collect())
                    .into_iter();
            }

            // Step 10.3.
            if target_version_id
                > self
                    .current_version_id
                    .checked_add(1)
                    .expect("version_id overflow requires 2^64 updates to a single DID")
            {
                return Err(Btcr2Error::late_publishing(format!(
                    "found targetVersionId {target_version_id} while the current versionId is {}",
                    self.current_version_id
                )));
            }
        }

        // Step 11: unnecessary

        // Step 12. Every apply above already re-checked the beacon set and
        // parked the remainder when it grew, so by the time the pool drains
        // every beacon has been scanned and the history is exhausted (Process
        // Next Update step 3). The `Requests` arm is a defensive guard, not a
        // walk step: it cannot be reached under the per-apply re-check, and
        // if it ever were, issuing the round is the safe answer — a release
        // build must never resolve early on an unscanned beacon.
        let ResolverState::Requests(fsm, signals) = self.next_signals_requests()? else {
            unreachable!()
        };
        if signals.is_empty() {
            Resolver::from_waiting_for_responses(fsm).history_exhausted()
        } else {
            Ok(ResolverState::Requests(fsm, signals))
        }
    }

    /// resolve.md "Process Next Update" step 1 (resolve.md:186-189), evaluated
    /// before the next tuple is taken and only once every beacon declared so
    /// far has been scanned: the requested `versionId` is the current
    /// version. It precedes step 2, so a versionId equal to the version a
    /// deactivating update produced resolves that (deactivated) document.
    ///
    /// Since did-btcr2#391, step 1 no longer stops: it copies the state into
    /// `requested_state`, and step 3 restores that state and resolves it once
    /// the history is processed. This resolver still stops at step 1, so a
    /// `versionId` request does not process the later history.
    fn at_requested_version(&self) -> bool {
        matches!(self.target_condition, TargetCondition::VersionId(version_id)
            if version_id.get() == self.current_version_id.get())
    }

    /// resolve.md "Process Next Update" step 2 (resolve.md:190): once the
    /// current document is deactivated, remove each tuple whose
    /// `targetVersionId` is more than `current_version_id`, and keep the
    /// rest. A resolver MUST NOT apply an update to a deactivated document
    /// (did-btcr2/src/operations/deactivate.md:8), so a later update is
    /// dropped unjudged: it neither raises nor adds a beacon to scan. A tuple
    /// at or below the deactivated version stays, so a conflicting duplicate
    /// of the deactivating update still reaches Confirm Duplicate Update and
    /// raises `LATE_PUBLISHING`; the walk ends when the pool is empty.
    /// `Document::apply_update` still refuses a deactivated document, as
    /// defense in depth.
    fn drop_updates_past_deactivation(
        &self,
        mut signals: Vec<AppliedSignal>,
    ) -> Vec<AppliedSignal> {
        if self.doc().fields.deactivated {
            signals.retain(|s| s.update.target_version_id() <= self.current_version_id);
        }
        signals
    }

    /// The walk has nothing left to apply: the pool is empty and every
    /// beacon is scanned (resolve.md "Process Next Update" step 3,
    /// resolve.md:191-194). The document resolves as it stands, unless a
    /// `versionId` was requested:
    /// step 1 already resolved an equal one, so a `versionId` still in force
    /// here names a version the history never reached, which is `NOT_FOUND`
    /// rather than a silently earlier document.
    fn history_exhausted(self) -> Result<ResolverState, Btcr2Error> {
        if let TargetCondition::VersionId(version_id) = self.target_condition
            && version_id.get() != self.current_version_id.get()
        {
            return Err(Btcr2Error::not_found(format!(
                "versionId {version_id} was requested but the DID's history ends at version {}{}",
                self.current_version_id,
                if self.doc().fields.deactivated {
                    ", where it is deactivated"
                } else {
                    ""
                }
            )));
        }
        Ok(ResolverState::Resolved(self.terminal_state()))
    }

    // Spec section 7.2.2.2
    //
    // `histories` is keyed by the address in each request's path (see
    // `ResolverState::Requests`). The requests of a round are built from the
    // contemporary document at the round's start and nothing applies before
    // the answer arrives, so every requested address is still a beacon of
    // that document here and the lookup is exact. A key this round did not
    // request is refused, and the round's addresses are read in document
    // order, so the map's iteration order never reaches the tuple pool.
    fn find_next_signals(
        &self,
        mut histories: HashMap<String, Vec<Transaction>>,
    ) -> Result<Vec<NextSignal>, Btcr2Error> {
        // `next_signals_requests` builds each request path
        // (`/address/{address}/txs`) and the matching `round_addresses` entry
        // from one string, and the driver keys each history by the address
        // path segment of the request it answered, so this allow-list
        // compares like with like. Several unrequested keys are sorted first,
        // so the one reported does not depend on the map's iteration order.
        let mut unrequested: Vec<&String> = histories
            .keys()
            .filter(|key| !self.round_addresses.contains(*key))
            .collect();
        unrequested.sort();
        if let Some(address) = unrequested.first() {
            return Err(DriverError::UnrequestedBeaconHistory {
                address: (*address).clone(),
            }
            .into());
        }

        let mut signals = Vec::new();
        for address in &self.round_addresses {
            let txs = histories.remove(address).unwrap_or_default();
            // Every requested address was a beacon of the document when the
            // round was built, and nothing applies before the answer arrives.
            let Some(beacon) = self
                .doc()
                .fields
                .service
                .iter()
                .find(|beacon| beacon.address().to_string() == *address)
            else {
                continue;
            };
            let beacon_type = beacon.ty;
            let beacon_address = beacon.address().clone();
            for tx in txs {
                // A transaction whose last output is not exactly
                // `OP_RETURN <32-byte push>` is not signal-shaped and is skipped
                // before every other check, including the spend judgement
                // below; a driver's history pre-filter relies on this order.
                let Some(signal_bytes) = crate::beacon::signal_bytes(&tx) else {
                    continue;
                };

                let (block_time, block_height, block_hash) = match tx.status {
                    // resolve.md "Find Beacon Signals": "Unconfirmed mempool
                    // transactions MUST NOT be processed." Skipped whether or
                    // not the sidecar holds the update it announces — a
                    // controller resolving with the full sidecar before its
                    // own broadcast is mined gets the confirmed history, not
                    // an error; the pending update is simply not yet part
                    // of it.
                    Status::Unconfirmed => continue,
                    Status::Confirmed {
                        block_time,
                        block_height,
                        block_hash,
                    } => (block_time, block_height, block_hash),
                };

                // resolve.md "Find Beacon Signals": only transactions whose block
                // height is equal to or more than `current_block_height` are found.
                // `None` (no update applied yet) is the spec's initial height 0.
                // A transaction that is not found raises nothing, so this runs
                // before the `minConf` check.
                if block_height < self.current_block_height.unwrap_or(0) {
                    continue;
                }

                // resolve.md:141: a Beacon Signal is a transaction that spends from the
                // Beacon Address. Anything else in the address history (a payment to the
                // beacon, a change output from another address) is not a signal, whatever
                // its last output holds, and never reaches the `minConf` check. Only a
                // signal-shaped transaction that survived the status and height filters
                // is judged, so a missing prevout matters only where it could change the
                // result.
                let spend = crate::beacon::classify_spend(&tx, &beacon_address);
                if spend == BeaconSpend::DoesNotSpend {
                    continue;
                }

                // resolve.md "Find Beacon Signals": the transaction must have
                // at least `minConf` confirmations (6 when not provided).
                // Confirmations are `tip - height + 1` against the caller's
                // tip, and zero for a block above it (see [`confirmations`]):
                // `minConf` is at least one, so such a signal is skipped as not
                // yet part of the settled history. Fewer than `minConf` is skipped whether or not the sidecar
                // holds the update — the same rule as an unconfirmed
                // transaction — never an error: the signal is not yet part of
                // the settled history.
                if confirmations(self.chain_tip_height, block_height) < self.min_conf.get() {
                    continue;
                }

                // A settled signal whose spend cannot be judged because the driver left
                // out a prevout is refused rather than skipped: skipping it could drop a
                // real update and return an older document.
                if spend == BeaconSpend::Undecidable {
                    return Err(DriverError::MissingPrevout {
                        txid: tx.txid,
                        address: address.clone(),
                    }
                    .into());
                }

                signals.push(NextSignal {
                    beacon_type,
                    beacon_address: beacon_address.clone(),
                    signal_bytes,
                    block_time,
                    block_height,
                    block_hash,
                    txid: tx.txid,
                });
            }
        }
        Ok(signals)
    }

    /// The first Find Beacon Signals round over the initial document. A
    /// document with no beacon has nothing to scan (Find Beacon Signals,
    /// did-btcr2/src/operations/resolve.md:138), so its empty round is
    /// answered here with no histories instead of being handed to the
    /// caller, as the other two callers of `next_signals_requests` treat an
    /// empty round: nothing to scan. A [`ResolverState::Requests`] round
    /// therefore always names at least one request.
    fn first_signals_round(self) -> Result<ResolverState, Btcr2Error> {
        match self.next_signals_requests()? {
            ResolverState::Requests(fsm, requests) if requests.is_empty() => {
                fsm.process_responses(HashMap::new()).resolve()
            }
            state => Ok(state),
        }
    }

    /// Build the round's requests: one per beacon not yet scanned, in
    /// document order. `round_addresses` is replaced on every call (empty when
    /// nothing is new), so no earlier round's set survives. A contemporary
    /// document declaring more than [`MAX_BEACONS`] beacons fails here, before
    /// any request is built, and so does one declaring a Beacon Address under
    /// two beacon types (`UNSUPPORTED_BEACON`).
    fn next_signals_requests(mut self) -> Result<ResolverState, Btcr2Error> {
        let declared = self.doc().fields.service.len();
        if declared > MAX_BEACONS {
            return Err(Btcr2Error::resource_limit_exceeded(format!(
                "the DID document declares {declared} beacons; this resolver processes at most {MAX_BEACONS}"
            )));
        }

        // The round's addresses must be exactly the ones its requests name:
        // the driver keys each history by the address segment of the request
        // it answered, and a key missing from `round_addresses` is refused as
        // `UnrequestedBeaconHistory`. One string serves both. Collected
        // before the loop, which updates the request cache.
        let beacons: Vec<(BeaconType, String)> = self
            .doc()
            .fields
            .service
            .iter()
            .map(|beacon| (beacon.ty, beacon.address().to_string()))
            .collect();

        // Find Beacon Signals scans each Beacon Address once
        // (did-btcr2/src/operations/resolve.md:138) but reads a signal's
        // bytes by the Beacon Type (:151-154), and says nothing of an address
        // two beacon types declare. Read as a Singleton signal, the bytes are
        // an update hash; read as a CAS signal, the same bytes must name a
        // CAS Announcement; read as an SMT signal, they must be the root of a
        // proof that verifies for the DID. So one reading can resolve the DID
        // and another invalidate it. Until the specification decides, such a document is
        // refused rather than read under whichever type comes first. Two
        // beacons of one type at one address read every signal the same way
        // and are scanned once.
        let mut declared_types: HashMap<&str, BeaconType> = HashMap::new();
        for (ty, address) in &beacons {
            let first = *declared_types.entry(address.as_str()).or_insert(*ty);
            if first != *ty {
                return Err(Btcr2Error::unsupported_beacon(format!(
                    "beacon address {address} is declared as both {first} and {ty}; which type reads its signals is not specified"
                )));
            }
        }

        let mut map: HashMap<_, Vec<_>> = HashMap::new();
        let mut round_addresses = Vec::new();

        for (ty, address) in beacons {
            match ty {
                // CAS and SMT Beacons' signals are found as a Singleton
                // Beacon's are, as the transactions spending from its address
                // (did-btcr2/src/operations/resolve.md:141); only how their
                // signal bytes are read differs (Process CAS Beacon,
                // resolve.md:170-174; Process SMT Beacon, resolve.md:179-181).
                BeaconType::Singleton | BeaconType::Cas | BeaconType::SparseMerkleTree => {
                    // TODO: Move this to Esploda
                    let req = self.request(&format!("/address/{address}/txs"))?;

                    if !self.request_cache.contains(req.uri()) {
                        self.request_cache.insert(req.uri().clone());
                        map.entry(ty).or_default().push(req);
                        round_addresses.push(address);
                    }
                }
            }
        }
        self.round_addresses = round_addresses;

        Ok(ResolverState::Requests(Resolver::from_init(self), map))
    }

    /// Find Beacon Signals' tuple building (resolve.md:152-167): the pass's
    /// signals are walked in history order (beacon by beacon in document
    /// order, each beacon's transactions in history order), each yielding
    /// the update it announces for the DID, if any, and that update.
    ///
    /// Before the second content round (`final_round` false), the walk adds
    /// each update hash a CAS Announcement names that the update table lacks
    /// and no content round of this pass asked for to the second round, and
    /// goes on. An update an SMT Proof names was asked in the first round,
    /// so the walk finds it in `pass.asked` and does not collect it again.
    /// The first error ends the walk: if the second round is still empty the
    /// error is the pass's result, otherwise the second round is asked as
    /// collected. A walk that reaches the end with nothing collected returns
    /// every tuple. The final walk (`final_round` true) collects nothing and
    /// builds every tuple, or raises the first error.
    ///
    /// The result is the spec's per-transaction result: the first tuple that
    /// fails is reached in history order in both walks, because a hash
    /// answered or found missing in one round stays so (each round's answer
    /// is checked against that round's request on its own, and a hash is
    /// never asked twice). And no content round is fetched for a tuple
    /// behind one already known to fail: the first round stops at the first
    /// signal the sidecar shows fails (`first_content_round`), and the walk
    /// stops at the first failing tuple before it asks the second round. A
    /// tuple behind it is never processed, so fetching for one would only spend
    /// requests and let a failing content source hide the error.
    fn process_beacon_signals(
        &mut self,
        pass: &Pass,
        final_round: bool,
    ) -> Result<Tuples, Btcr2Error> {
        // The document's id is the DID being resolved, and no update can
        // change it; an announcement's keys are compared with its encoding as
        // an exact string.
        let did = self.doc().fields.id.clone();
        let mut built = Vec::with_capacity(pass.signals.len());
        let mut second_round: Vec<Sha256Hash> = Vec::new();
        for signal in &pass.signals {
            let judged = match self.announced_update(signal, &did, &pass.answers) {
                // No update for this DID: on to the next transaction
                // (resolve.md:158).
                Ok(Announced::Nothing) => continue,
                // An update an announcement names that no round of this pass
                // asked for is collected for the second round, and the walk
                // goes on.
                Ok(Announced::Update(update_hash))
                    if !final_round
                        && !self.update_lookup_table.contains_key(&update_hash)
                        && !pass.asked.contains(&update_hash) =>
                {
                    second_round.push(update_hash);
                    continue;
                }
                Ok(Announced::Update(update_hash)) => self.update_for(update_hash, &pass.answers),
                Err(e) => Err(e),
            };
            // The first tuple known to fail ends the walk: with nothing
            // collected its error is the pass's result; otherwise the second
            // round is asked as collected, and no tuple behind this one is
            // looked at.
            match judged {
                Ok(update) => built.push(AppliedSignal {
                    update,
                    block_height: signal.block_height,
                    block_time: signal.block_time,
                    block_hash: signal.block_hash,
                    beacon_address: signal.beacon_address.clone(),
                    txid: signal.txid,
                }),
                Err(e) if second_round.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        if second_round.is_empty() {
            return Ok(Tuples::Built(built));
        }
        // `built` is dropped deliberately: the final walk rebuilds every
        // tuple from the lookup tables, which hold everything this walk
        // judged, so nothing judged here is lost or judged differently.
        second_round.sort_by_key(|hash| *hash.as_bytes());
        second_round.dedup();
        Ok(Tuples::NeedUpdates(second_round))
    }

    /// What `signal` announces for `did` (resolve.md:154-158). A Singleton
    /// signal's bytes are the update hash (resolve.md:156). A CAS signal's
    /// bytes are the JSON Document Hash of a CAS Announcement, taken from the
    /// announcement table or from `answers`, and the announcement's entry for
    /// `did` is the update hash (resolve.md:170-174). An SMT signal's bytes
    /// are a root, and what it announces is decided from the sidecar alone by
    /// `smt_signal_announced` (resolve.md:179-181).
    fn announced_update(
        &mut self,
        signal: &NextSignal,
        did: &Did,
        answers: &HashMap<Sha256Hash, Vec<u8>>,
    ) -> Result<Announced, Btcr2Error> {
        // Only a CAS signal can lack its announcement. An answered one that
        // passes the checks on the content joins the announcement table, so it
        // is not asked for again in this resolution, and its entry for `did`
        // is then judged as a held one's is.
        let map_update_hash = signal.signal_bytes;
        if let Some(held) = self.held_announcement(signal, did) {
            return held;
        }
        if let Some(bytes) = answers.get(&map_update_hash)
            && let Some(announcement) = announcement_from_content(map_update_hash, bytes)?
        {
            self.cas_lookup_table
                .insert(map_update_hash, announcement.into());
        }
        // The spec error is raised here, where `map_update_hash` is in scope;
        // a sentinel mapped later would lose the hash.
        self.held_announcement(signal, did)
            .unwrap_or_else(|| Err(Btcr2Error::missing_cas_announcement(map_update_hash)))
    }

    /// What `signal` announces for `did` as far as the lookup tables say, by
    /// the rules of [`Self::announced_update`]. `None`: a CAS signal whose
    /// announcement they lack. The first content round and the walk both judge
    /// a signal here, so they cannot disagree about one.
    fn held_announcement(
        &self,
        signal: &NextSignal,
        did: &Did,
    ) -> Option<Result<Announced, Btcr2Error>> {
        match signal.beacon_type {
            BeaconType::Singleton => Some(Ok(Announced::Update(signal.signal_bytes))),
            BeaconType::Cas => {
                let announcement = self.cas_lookup_table.get(&signal.signal_bytes)?;
                Some(match announcement.update_hash(did) {
                    Ok(update_hash) => {
                        Ok(update_hash.map_or(Announced::Nothing, Announced::Update))
                    }
                    Err(reason) => Err(refused_announcement(signal.signal_bytes, reason)),
                })
            }
            BeaconType::SparseMerkleTree => {
                Some(self.smt_signal_announced(signal.signal_bytes, did))
            }
        }
    }

    /// What an SMT Beacon Signal carrying `smt_root` announces for `did`:
    /// Process SMT Beacon (did-btcr2/src/operations/resolve.md:179-181) over
    /// the sidecar's SMT Proofs under that root. It reads only the sidecar's
    /// SMT table, so every caller judges a signal the same way.
    fn smt_signal_announced(
        &self,
        smt_root: Sha256Hash,
        did: &Did,
    ) -> Result<Announced, Btcr2Error> {
        smt_root_announced(
            &self.smt_lookup_table,
            self.smt_ignored_proofs,
            smt_root,
            did,
        )
    }

    /// What the update table gives for `hash`: `None` when it lacks the hash,
    /// otherwise the update, or the refusal of one that is held but cannot be
    /// announced. The one place an entry is taken out of the table.
    fn held_update(&self, hash: &Sha256Hash) -> Option<Result<&AnnouncedUpdate, Btcr2Error>> {
        self.update_lookup_table
            .get(hash)
            .map(|entry| entry.announced(*hash))
    }

    /// The update whose JSON Document Hash is `update_hash`, from the update
    /// table or from `answers` (resolve.md:162-166).
    fn update_for(
        &mut self,
        update_hash: Sha256Hash,
        answers: &HashMap<Sha256Hash, Vec<u8>>,
    ) -> Result<AnnouncedUpdate, Btcr2Error> {
        // The spec-form sidecar is keyed by JSON Document Hash; the update
        // hash a signal announces IS that hash, so the sidecar is consulted
        // first (resolve.md:163) and the caller's answer only for what it
        // lacks.
        //
        // The spec error is raised here, where the missed update hash is in
        // scope; a sentinel mapped later would lose the hash.
        if let Some(held) = self.held_update(&update_hash) {
            return held.cloned();
        }
        // An answered update that passes the checks of the match joins the
        // lookup table, one with another member malformed included, so a
        // repeat of `update_hash` later in this pass, or in a later pass, is
        // not asked for again.
        let found = match answers.get(&update_hash) {
            Some(bytes) => update_from_content(update_hash, bytes)?,
            None => None,
        };
        match found {
            Some(update) => {
                self.update_lookup_table
                    .insert(update_hash, update.clone().into());
                Ok(update)
            }
            None => Err(Btcr2Error::missing_update_data(update_hash)),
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

/// Confirmations of a block at `height` against the caller's chain tip:
/// `tip - height + 1`, and zero for a block above the tip. Such a block is not
/// yet visible to the caller. The tip is fixed once per resolve while the
/// histories arrive over several rounds, so a block can land above it
/// mid-walk.
///
/// The count is a `u64` because it can be 2^32, and `minConf` is compared
/// with the true count.
fn confirmations(tip: u32, height: u32) -> u64 {
    tip.checked_sub(height).map_or(0, |d| u64::from(d) + 1)
}

/// Whether a block's `mediantime` is more recent than `versionTime`
/// (did-btcr2/src/operations/resolve.md:197-201, "Process Next Update" step 6).
/// An equal time is not. A block's `mediantime` is whole seconds; a fraction a
/// caller supplies counts, so a later moment of the same second is.
fn is_more_recent(mediantime: DateTime<Utc>, version_time: VersionTime) -> bool {
    let seconds = mediantime.timestamp();
    let bound = version_time.unix_seconds();
    seconds > bound || (seconds == bound && mediantime.timestamp_subsec_nanos() > 0)
}

/// The JSON Document Hash of the contemporary document, a failure to
/// canonicalize it reported as `INVALID_DID_DOCUMENT`. Every document the
/// resolver holds was parsed through the I-JSON check, so the failure is not
/// expected; it is reported, not assumed away.
fn contemporary_document_hash(document: &InitialDocument) -> Result<Sha256Hash, Btcr2Error> {
    document.hash().map_err(|e| {
        Btcr2Error::invalid_did_document("the DID document is not I-JSON").with_source(e)
    })
}

/// Check the caller's Esplora base URL once, up front, so every request URI
/// the resolver later formats from it is well-formed.
///
/// The URL is required: the resolver has no default endpoint, because the
/// right one depends on the DID's network and a silent fallback to one chain
/// would resolve a DID on another chain to its genesis document with no error.
/// The URL itself is checked by [`esplora_base_url`]; a refusal is
/// `INVALID_OPTIONS`.
fn esplora_base(esplora_url: Option<&str>) -> Result<String, Btcr2Error> {
    let Some(url) = esplora_url else {
        return Err(Btcr2Error::invalid_options(
            "esplora_url is required: the resolver builds every beacon request from it and \
             has no default endpoint",
        ));
    };
    esplora_base_url(url).map_err(|e| Btcr2Error::invalid_options("esplora_url").with_source(e))
}

/// Why an Esplora base URL was refused by [`esplora_base_url`].
///
/// Non-exhaustive: new refusals are added as the accepted URL forms are
/// tightened, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::resolver::EsploraUrlError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &EsploraUrlError) -> u8 {
///     match value {
///         EsploraUrlError::NotAUri { .. } => 0,
///         EsploraUrlError::NotAbsolute { .. } => 1,
///         EsploraUrlError::Scheme { .. } => 2,
///         EsploraUrlError::Query { .. } => 3,
///         EsploraUrlError::Fragment { .. } => 4,
///         EsploraUrlError::UserInfo { .. } => 5,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::resolver::EsploraUrlError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &EsploraUrlError) -> u8 {
///     match value {
///         EsploraUrlError::NotAUri { .. } => 0,
///         EsploraUrlError::NotAbsolute { .. } => 1,
///         EsploraUrlError::Scheme { .. } => 2,
///         EsploraUrlError::Query { .. } => 3,
///         EsploraUrlError::Fragment { .. } => 4,
///         EsploraUrlError::UserInfo { .. } => 5,
///         _ => 6,
///     }
/// }
/// ```
#[derive(Debug, onlyerror::Error)]
#[non_exhaustive]
pub enum EsploraUrlError {
    /// The URL does not parse as a URI. The parser's reason is the source.
    #[error("`{url}` is not a valid URI")]
    NotAUri {
        /// The URL as given.
        url: String,
        /// The parser's refusal.
        #[source]
        source: UriError,
    },

    /// The URL has no scheme or no host.
    #[error("`{url}` must be an absolute URI with a scheme and a host")]
    NotAbsolute {
        /// The URL as given.
        url: String,
    },

    /// The scheme is neither http nor https.
    #[error("`{url}` must use the http or https scheme")]
    Scheme {
        /// The URL as given.
        url: String,
    },

    /// The URL carries a query string.
    #[error("`{url}` must not carry a query string")]
    Query {
        /// The URL as given.
        url: String,
    },

    /// The URL carries a fragment.
    #[error("`{url}` must not carry a fragment")]
    Fragment {
        /// The URL as given.
        url: String,
    },

    /// The URL carries user information.
    #[error("`{url}` must not carry user information")]
    UserInfo {
        /// The URL as given.
        url: String,
    },
}

/// Why the URI parser refused an Esplora URL: the parser's own message.
///
/// Opaque on purpose. The parser exposes nothing about its error beyond
/// that message, and keeping its type out of this crate's API lets this
/// crate change parsers without changing its own types.
#[derive(Debug)]
pub struct UriError(esploda::http::uri::InvalidUri);

impl std::fmt::Display for UriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

// No `source()`: the parser's type is not reachable through this error.
impl std::error::Error for UriError {}

/// Check an Esplora base URL and return it normalized, the one rule every
/// consumer of such a URL in this workspace applies.
///
/// The URL must be an absolute URI with a host and the http or https scheme
/// (matched case-insensitively), and carry no query string (a query would end
/// up in the middle of every request path), no fragment (everything after it
/// would be cut from every request path) and no user information (a
/// credential would be copied into every request URI a driver logs or
/// records). Trailing slashes are dropped so `{base}/address/...` never
/// contains `//`.
pub fn esplora_base_url(url: &str) -> Result<String, EsploraUrlError> {
    use esploda::http::uri::Scheme;

    let base = url.trim_end_matches('/');
    let uri: esploda::http::Uri = base.parse().map_err(|e| EsploraUrlError::NotAUri {
        url: url.to_owned(),
        source: UriError(e),
    })?;
    if uri.scheme().is_none() || uri.authority().is_none() {
        return Err(EsploraUrlError::NotAbsolute {
            url: url.to_owned(),
        });
    }
    if uri.scheme() != Some(&Scheme::HTTP) && uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(EsploraUrlError::Scheme {
            url: url.to_owned(),
        });
    }
    if uri.query().is_some() {
        return Err(EsploraUrlError::Query {
            url: url.to_owned(),
        });
    }
    // `Uri` drops a fragment without a trace, so it is looked for in the
    // string: `{base}/address/...` would parse back to the bare base and
    // every request would go to the same URL.
    if url.contains('#') {
        return Err(EsploraUrlError::Fragment {
            url: url.to_owned(),
        });
    }
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(EsploraUrlError::UserInfo {
            url: url.to_owned(),
        });
    }
    Ok(base.to_owned())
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
    /// [`BeaconSpend::DoesNotSpend`]: the resolver skips every other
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
    /// [`crate::limits::MAX_DOCUMENT_BYTES`] raise `INVALID_DID_DOCUMENT`, as
    /// the same document in the sidecar does, and so do genesis bytes nested
    /// past [`crate::limits::MAX_DOCUMENT_DEPTH`], at any depth, checked on
    /// the text before it is parsed ([`crate::limits::text_depth_breach`]);
    /// genesis bytes that are not JSON, not a JSON object, or whose JSON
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

/// `txid`'s bytes in display order: the hex form Esplora, Bitcoin Core RPC
/// and every JSON rendering show, so another implementation can reproduce
/// the tuple order from the txid strings it already has without converting.
/// `Txid`'s own ordering compares the internal (reversed) byte array, which
/// orders the same strings differently.
fn txid_display_key(txid: &Txid) -> [u8; 32] {
    let mut bytes = txid.to_byte_array();
    bytes.reverse();
    bytes
}

/// What bytes a caller supplied under a hash are, judged before they are
/// parsed.
#[derive(Debug, PartialEq, Eq)]
enum RawContent {
    /// Their SHA-256 is not the hash: not the content, so not used
    /// (update-data-distribution.md:54).
    Other,
    /// The content, longer than the size bound for its kind.
    OverBound {
        /// The length of the supplied bytes.
        len: usize,
    },
    /// The content, within the size bound.
    Within,
}

/// The SHA-256 of the raw bytes first, then the size bound `limit`: the
/// document size bound for a genesis document or an update,
/// [`MAX_ANNOUNCEMENT_BYTES`] for a CAS Announcement. Content that passes
/// both hash checks is JCS, so its raw length is its canonical length and the
/// bound is exact. Builds no error: each kind of content maps an over-bound
/// outcome to its own code.
fn raw_content(hash: Sha256Hash, bytes: &[u8], limit: usize) -> RawContent {
    let digest = Sha256Hash::from(<[u8; 32]>::from(Sha256::digest(bytes)));
    if digest != hash {
        RawContent::Other
    } else if bytes.len() > limit {
        RawContent::OverBound { len: bytes.len() }
    } else {
        RawContent::Within
    }
}

/// The genesis document the caller supplied for `pending` (resolve.md:87),
/// judged in the spec's order: no bytes, or bytes whose SHA-256 is not
/// `genesis_bytes` (not used, update-data-distribution.md:54), mean the
/// Genesis Document is not available from CAS, `MISSING_GENESIS_DOCUMENT`
/// (resolve.md:87); then the document size bound; then the nesting of the
/// text ([`text_depth_breach`], with no envelope); then the parse, text that
/// is not JSON being no JSON object (`INVALID_DID_DOCUMENT`); then the checks
/// resolve.md:87 gives a Genesis Document from CAS: a JSON object, then its
/// JSON Document Hash, both `INVALID_DID_DOCUMENT`.
fn genesis_from_content(
    pending: &PendingGenesis,
    bytes: Option<Vec<u8>>,
) -> Result<InitialDocument, Btcr2Error> {
    let hex = hex::encode(pending.hash.as_bytes());
    let not_available = || Btcr2Error::missing_genesis_document(pending.hash);
    let Some(bytes) = bytes else {
        return Err(not_available());
    };
    match raw_content(pending.hash, &bytes, MAX_DOCUMENT_BYTES) {
        RawContent::Other => return Err(not_available()),
        // The document bounds are validity rules (the `limits` module), so a
        // committed genesis document past one gets the code a sidecar one
        // whose hash matches gets, INVALID_DID_DOCUMENT. That holds for the
        // bounds only: a wrong hash, or a number outside I-JSON, has a code
        // per origin (resolve.md:86-87). An update past the bound is instead
        // a limit on fetched content (RESOURCE_LIMIT_EXCEEDED).
        RawContent::OverBound { .. } => {
            return Err(Btcr2Error::invalid_did_document(format!(
                "genesis_bytes={hex}: the genesis document is past a document bound"
            ))
            .with_source(LimitBreach::Size {
                limit: MAX_DOCUMENT_BYTES,
            }));
        }
        RawContent::Within => {}
    }
    // Past serde_json's own nesting limit (127) the parse below would fail
    // as text that is not JSON, so the cause would change with depth. The
    // scan decides first and gives the text the cause the document bound
    // gives it at depth 65 to 127.
    if text_depth_breach(&bytes, 0).is_some() {
        return Err(Btcr2Error::invalid_did_document(format!(
            "genesis_bytes={hex}: the genesis document nests past the document depth bound"
        ))
        .with_source(LimitBreach::Depth {
            limit: MAX_DOCUMENT_DEPTH,
        }));
    }
    // No repeated-name check: bytes whose raw SHA-256 matched are the exact
    // preimage of `genesis_bytes`, so a repeated member name is reachable
    // only for a DID minted over non-canonical text. Parsing keeps the last
    // of two equal names, so the JSON Document Hash comparison refuses it as
    // INVALID_DID_DOCUMENT (resolve.md:87). In a sidecar `genesisDocument`
    // the same text is checked for repeats before it is parsed and refused
    // as INVALID_OPTIONS, since its hash cannot vouch for it, as for a sidecar
    // hash mismatch (resolve.md:86).
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
        Btcr2Error::invalid_did_document(format!(
            "genesis_bytes={hex}: the supplied Genesis Document is not JSON"
        ))
        .with_source(e)
    })?;
    InitialDocument::from_supplied_genesis(&pending.did, pending.hash, &value)
}

/// An update the caller supplied for `hash`, judged in the spec's order
/// (resolve.md:162-166). `Ok(None)`: the bytes are not the content, so the
/// update is not available. After the raw hash and the size bound, the
/// nesting of the text is checked ([`text_depth_breach`] with
/// [`UPDATE_TEXT_EXTRA_DEPTH`]), before any parse. Of the update's members
/// only `targetVersionId` is judged here; a fault in another one is raised when
/// the update is applied.
fn update_from_content(
    hash: Sha256Hash,
    bytes: &[u8],
) -> Result<Option<AnnouncedUpdate>, Btcr2Error> {
    let hex = hex::encode(hash.as_bytes());
    match raw_content(hash, bytes, MAX_DOCUMENT_BYTES) {
        RawContent::Other => return Ok(None),
        // A limit on fetched content: the core bounds no sidecar update's
        // size, but bytes a caller retrieved are read only within the
        // document bound.
        RawContent::OverBound { len } => {
            return Err(Btcr2Error::resource_limit_exceeded(format!(
                "update_hash={hex}: the supplied content is {len} bytes; this resolver accepts at most {MAX_DOCUMENT_BYTES}"
            ))
            .with_source(LimitBreach::Size {
                limit: MAX_DOCUMENT_BYTES,
            }));
        }
        RawContent::Within => {}
    }
    // Past serde_json's own nesting limit (127) the walk and parse below
    // would fail as content that is not JSON, so the detail and cause would
    // change with depth. The scan decides first, allowing the update's own
    // envelope around the document its patch builds, and gives the text the
    // code and cause an applied update that deep gets.
    if text_depth_breach(bytes, UPDATE_TEXT_EXTRA_DEPTH).is_some() {
        return Err(Btcr2Error::invalid_did_update(format!(
            "update_hash={hex}: the supplied content nests past the document depth bound"
        ))
        .with_source(LimitBreach::Depth {
            limit: MAX_DOCUMENT_DEPTH,
        }));
    }

    // The raw SHA-256 matched, so these are the bytes the controller
    // committed to; what remains is whether their JSON Document Hash is the
    // signal's `update_hash` (resolve.md:166). The repeated-name and number
    // checks only name the fault earlier: parsing keeps the last of two
    // equal names and JCS rewrites an inexact number, so either would
    // otherwise end in a JSON Document Hash mismatch, the same code.
    // resolve.md:166 names `INVALID_DID_UPDATE` for the mismatch only; the
    // specification names no code for content that cannot be hashed at all,
    // which remains an open question to the spec authors. These bytes take
    // the same code because their fault is in the update, not a disagreement
    // with the Signal Bytes.
    let not_json = || {
        Btcr2Error::invalid_did_update(format!(
            "update_hash={hex}: the supplied content is not JSON"
        ))
    };
    match crate::json::first_repeat(bytes) {
        Err(e) => return Err(not_json().with_source(e)),
        Ok(Some(pointer)) => {
            let pointer = limits::shown_pointer(&pointer, limits::SHOWN_TEXT_CHARS);
            return Err(Btcr2Error::invalid_did_update(format!(
                "update_hash={hex}: the supplied content gives the member name at `{pointer}` more than once"
            )));
        }
        Ok(None) => {}
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| not_json().with_source(e))?;
    let not_i_json = |e| {
        Btcr2Error::invalid_did_update(format!(
            "update_hash={hex}: the supplied content is not I-JSON"
        ))
        .with_source(e)
    };
    crate::jcs::check_numbers(&value).map_err(not_i_json)?;
    let json_document_hash = crate::jcs::hash(&value).map_err(not_i_json)?;
    if json_document_hash != hash {
        return Err(Btcr2Error::invalid_did_update(format!(
            "update_hash={hex}: the JSON Document Hash of the supplied content is {}",
            hex::encode(json_document_hash.as_bytes())
        )));
    }
    // At the match resolve.md:165-166 raises INVALID_DID_UPDATE only for an
    // update that is not a JSON object and for a wrong hash. Refusing an
    // unreadable `targetVersionId` here too is this crate's choice: the walk
    // sorts the tuples by it (resolve.md:195), so without it the tuple has no
    // place. So such an update fails the resolution even when the document no
    // longer declares the beacon that announced it.
    AnnouncedUpdate::from_json_value(value)
        .map(Some)
        .map_err(|reason| refused_when_announced(hash, reason))
}

/// What an SMT Beacon Signal carrying `smt_root` announces for `did`, given
/// the sidecar's SMT table (`smt_lookup_table`, keyed by decoded `id`) and the
/// count of proofs it left out because their `id` does not decode (`ignored`).
///
/// This is the one place the SMT Beacon arm decides: the resolver calls it
/// for every SMT signal, and the hidden test-support comparison calls it too,
/// so a copy of the rule outside the core is checked against this code rather
/// than against a restatement.
pub(crate) fn smt_root_announced(
    smt_lookup_table: &HashMap<Vec<u8>, Vec<Result<SmtProof, SmtProofError>>>,
    ignored: usize,
    smt_root: Sha256Hash,
    did: &Did,
) -> Result<Announced, Btcr2Error> {
    // `smt_lookup_table` is keyed by each proof's decoded `id`
    // (did-btcr2/src/operations/resolve.md:80), so every proof found under
    // the root has a decoded `id` equal to it: the raise for a decoded `id`
    // that is not `smt_root` (resolve.md:179) cannot occur. A proof whose
    // `id` does not decode to 32 bytes sits under its own key and never
    // matches a root, so its signal has no proof.
    let candidates = smt_lookup_table
        .get(smt_root.as_bytes().as_slice())
        .map_or(&[][..], Vec::as_slice);
    smt_announced(smt_root, did, candidates, ignored)
}

/// Process SMT Beacon (did-btcr2/src/operations/resolve.md:179-181) over the
/// SMT Proofs the sidecar holds under `smt_root`, in sidecar order.
///
/// No candidate is `MISSING_UPDATE_DATA`, naming the root and the `ignored`
/// count of proofs left out because their `id` does not decode. Every
/// candidate is verified for `did`, and a malformed one is a candidate that
/// does not verify; none verifying is `INVALID_SIGNAL_DATA`, with the first
/// failure as the cause. The verifying candidates must announce the
/// same thing: the decoded `updateId` as the update hash or, without one, no
/// update; verifying candidates that disagree are `INVALID_SIGNAL_DATA`.
///
/// A proof for another member of the root's cohort does not verify for `did`
/// and has no effect (resolve.md:64). A second verifying proof can announce
/// another update, because an `updateId`-only leaf takes the raw `updateId`
/// as its value (did-btcr2/src/algorithms.md:187), and it is refused in
/// either order, so the result does not depend on the order of `smtProofs`.
/// Nothing is cached: a root signalled twice is verified twice, at most 256
/// node hashes per candidate.
fn smt_announced(
    smt_root: Sha256Hash,
    did: &Did,
    candidates: &[Result<SmtProof, SmtProofError>],
    ignored: usize,
) -> Result<Announced, Btcr2Error> {
    // What the first verifying candidate announces: its update hash, or
    // `None` for a proof without `updateId`.
    let mut verified: Option<Option<Sha256Hash>> = None;
    let mut first_failure: Option<SmtCandidateFailure> = None;
    for candidate in candidates {
        let outcome = match candidate {
            Ok(proof) => proof.verify(did).map_err(SmtCandidateFailure::Unverified),
            Err(malformed) => Err(SmtCandidateFailure::Malformed(malformed.clone())),
        };
        match outcome {
            Ok(announced) => match verified {
                None => verified = Some(announced),
                Some(earlier) if earlier != announced => {
                    return Err(Btcr2Error::disagreeing_smt_proofs(smt_root, did));
                }
                Some(_) => {}
            },
            Err(failure) => {
                first_failure.get_or_insert(failure);
            }
        }
    }
    let update_hash = match (verified, first_failure) {
        (Some(update_hash), _) => update_hash,
        (None, Some(failure)) => {
            return Err(Btcr2Error::unverified_smt_proof(
                smt_root,
                did,
                candidates.len(),
                failure,
            ));
        }
        (None, None) => return Err(Btcr2Error::missing_smt_proof(smt_root, ignored)),
    };
    let Some(update_hash) = update_hash else {
        return Ok(Announced::Nothing);
    };
    Ok(Announced::Update(update_hash))
}

/// The refusal of the CAS Announcement a signal names by `map_update_hash`,
/// held in the sidecar or fetched, for `reason`
/// (did-btcr2/src/operations/resolve.md:174).
fn refused_announcement(map_update_hash: Sha256Hash, reason: CasAnnouncementError) -> Btcr2Error {
    Btcr2Error::invalid_did_update(format!(
        "map_update_hash={}: the CAS Announcement is invalid",
        hex::encode(map_update_hash.as_bytes())
    ))
    .with_source(reason)
}

/// A CAS Announcement the caller supplied for `map_update_hash`, judged in
/// this order (did-btcr2/src/operations/resolve.md:172): bytes whose SHA-256
/// is not `map_update_hash` are not the content, so `Ok(None)`, not available
/// (update-data-distribution.md:54); over [`MAX_ANNOUNCEMENT_BYTES`] is
/// `RESOURCE_LIMIT_EXCEEDED`; text nested past [`MAX_DOCUMENT_DEPTH`]
/// ([`text_depth_breach`], with no envelope), text that is not JSON, gives a
/// member name twice, is not a CAS Announcement (not a JSON object included,
/// resolve.md:174), or whose JSON Document Hash is not `map_update_hash` is
/// `INVALID_DID_UPDATE`: errors.md:21 defines that code for an error in a CAS
/// Announcement, and keeps `INVALID_SIGNAL_DATA` for data that does not agree
/// with its Signal Bytes, such as an SMT Proof (errors.md:29). Its entries are
/// not read here: `Resolver::held_announcement` judges the resolved DID's.
fn announcement_from_content(
    map_update_hash: Sha256Hash,
    bytes: &[u8],
) -> Result<Option<CasAnnouncement>, Btcr2Error> {
    let hex = hex::encode(map_update_hash.as_bytes());
    match raw_content(map_update_hash, bytes, MAX_ANNOUNCEMENT_BYTES) {
        RawContent::Other => return Ok(None),
        // A limit on fetched content, as for an update, but an
        // announcement's own: it grows with the CAS Beacon's cohort, not with
        // a DID document. A sidecar announcement carries no byte bound.
        RawContent::OverBound { len } => {
            return Err(Btcr2Error::resource_limit_exceeded(format!(
                "map_update_hash={hex}: the supplied content is {len} bytes; this resolver accepts at most {MAX_ANNOUNCEMENT_BYTES}"
            ))
            .with_source(LimitBreach::Size {
                limit: MAX_ANNOUNCEMENT_BYTES,
            }));
        }
        RawContent::Within => {}
    }
    // Past serde_json's own nesting limit (127) the walk and parse below
    // would fail as content that is not JSON, so the detail and cause would
    // change with depth. The scan decides first and gives the text one code
    // and cause at any depth past the document bound.
    if text_depth_breach(bytes, 0).is_some() {
        return Err(Btcr2Error::invalid_did_update(format!(
            "map_update_hash={hex}: the supplied content nests past the document depth bound"
        ))
        .with_source(LimitBreach::Depth {
            limit: MAX_DOCUMENT_DEPTH,
        }));
    }

    // The raw SHA-256 matched, so these are the bytes committed to; every
    // fault left is an error in the CAS Announcement, `INVALID_DID_UPDATE`
    // (errors.md:21; resolve.md:174 names it for an announcement that is not
    // a JSON object), as for an update's content (resolve.md:165-166). No
    // number check is needed. The SHA-256 of the bytes and the JSON Document
    // Hash must both be `map_update_hash`, so only the canonical text passes,
    // and it writes every number as the double it is read as; and the only
    // entry read is the resolved DID's, a string.
    let not_json = || {
        Btcr2Error::invalid_did_update(format!(
            "map_update_hash={hex}: the supplied content is not JSON"
        ))
    };
    match crate::json::first_repeat(bytes) {
        Err(e) => return Err(not_json().with_source(e)),
        Ok(Some(pointer)) => {
            let pointer = limits::shown_pointer(&pointer, limits::SHOWN_TEXT_CHARS);
            return Err(Btcr2Error::invalid_did_update(format!(
                "map_update_hash={hex}: the supplied content gives the member name at `{pointer}` more than once"
            )));
        }
        Ok(None) => {}
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| not_json().with_source(e))?;
    let announcement = CasAnnouncement::from_json_value(value).map_err(|e| {
        Btcr2Error::invalid_did_update(format!(
            "map_update_hash={hex}: the supplied content is not a CAS Announcement"
        ))
        .with_source(e)
    })?;
    if announcement.json_document_hash() != map_update_hash {
        return Err(Btcr2Error::invalid_did_update(format!(
            "map_update_hash={hex}: the JSON Document Hash of the supplied content is {}",
            hex::encode(announcement.json_document_hash().as_bytes())
        )));
    }
    Ok(Some(announcement))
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
