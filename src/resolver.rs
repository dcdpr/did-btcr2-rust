#![warn(clippy::unwrap_used)]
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

/// Extract the beacon address from a `/address/{a}/txs` request path.
///
/// The ADDRESS is the routing key, not the URI: the full URI embeds
/// `rpc_host`, which differs between the capture endpoint and whatever the
/// resolver was built with, so a URI match would miss on every fixture.
/// Mirrors `chain_capture::record::address_from_txs_path` — including
/// splitting any query string off first — so capture and replay key on the
/// same string. Shared by every in-crate test driver, because the answer to a
/// [`ResolverState::Requests`] is keyed by this very string.
#[cfg(test)]
pub(crate) fn address_from_txs_uri(uri: &esploda::http::Uri) -> &str {
    // `path_and_query` rather than `path`, so the query split below is the
    // live thing the recorder does rather than a re-statement of what
    // `Uri::path` already guarantees.
    let raw = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str());
    let path = raw.split('?').next().unwrap_or(raw);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let n = segments.len();
    if n >= 3 && segments[n - 1] == "txs" && segments[n - 3] == "address" {
        segments[n - 2]
    } else {
        panic!(
            "the resolver requested `{raw}`, which is not an `/address/{{address}}/txs` \
             endpoint. The capture harness routes on the address in that path, so a new \
             request shape needs a new route here — and a new capture to serve it."
        )
    }
}

/// Answer a [`ResolverState::Requests`] with `txs` as the history of the
/// FIRST address it requested (document order: the request list is built in
/// service order) and nothing for the rest.
///
/// Panics unless every transaction in `txs` spends from that address. The
/// resolver drops a transaction that does not spend from the address whose
/// history carries it, so a batch served under the wrong beacon would make a
/// test that expects a skip or a no-op pass for the wrong reason. A test that
/// deliberately serves a transaction that does not spend from the first
/// beacon builds its history map by hand.
#[cfg(test)]
pub(crate) fn history_under_first_request(
    requests: &HashMap<BeaconType, Vec<esploda::Req>>,
    txs: Vec<Transaction>,
) -> HashMap<String, Vec<Transaction>> {
    let first = requests
        .values()
        .flatten()
        .next()
        .expect("the round requested at least one beacon address");
    let address = address_from_txs_uri(first.uri()).to_string();
    let owner = address
        .parse::<Address<esploda::bitcoin::address::NetworkUnchecked>>()
        .expect("a requested beacon address parses")
        .assume_checked();
    for tx in &txs {
        assert!(
            crate::beacon::spends_from(tx, &owner),
            "history_under_first_request: transaction {} does not spend from the first \
             requested beacon {address}; serve it under the beacon it spends from, or build \
             the history map by hand",
            tx.txid
        );
    }
    HashMap::from([(address, txs)])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::document::Document;
    use crate::error::{ErrorCode, assert_keeps_cause};
    use crate::smt::{SmtProof, SmtProofError, SmtVerifyError};
    use crate::test_support::smt::{
        COHORT_SEEDS, HONEST_NONCE, HONEST_UPDATE_ID, Injection, QGPAKAW4_DID, Tree, external_did,
        honest_cohort, malformed_proofs, non_canonical_base64url, proofs_whose_id_does_not_decode,
        update_id_only_rewrite, with_id, with_pad_bit_id, with_proof_member,
    };
    use crate::test_vectors::{
        AnnouncementDelivery, AssertionKind, CasStore, ChainFixture, CodeDivergence, Corpus,
        DIVERGENCES, DRIVEN_FLOOR, Divergences, GenesisDelivery, NEGATIVE_SET_EXPECTATIONS,
        NegativeSetExpectation, Outcome, OutcomeDivergence, RowKey, SKIP_OVERRIDES, SkipOverride,
        SkipReason, UpdateCryptoExpectation, UpdateLayout, Vector, VectorIdType,
        confirmations_exact, discover_in, expected_driven_with, expected_emitted_code, field_hex,
        field_nonzero_version_id, field_str, field_u64, field_version_id, fixture_announcements,
        negative_set_expectation, network_dirs_with_vectors, outcome_divergence,
        outcome_target_hash, parse_outcome, read_cas_store, read_chain_fixture,
        read_chain_fixture_in, read_vendor_copy, reconcile_driven_with, redundant_overrides,
        render_minted_summary, render_summary_with, replayed_confirmations, signals_match,
        stale_overrides, test_suite_checked_out, unclassified_rows_with, unused_divergences,
        unused_outcome_divergences, vacuous_substring, version_id_matches,
    };
    use crate::update::Update;
    use std::collections::BTreeMap;

    /// The discovered vector set, or `None` when the `test-suite/` submodule is
    /// absent — the non-recursive-clone case every op-vector test skips green on.
    ///
    /// The skip probe is the submodule's PRESENCE, not an empty discovery
    /// result. Those are different failures: a checked-out submodule that yields
    /// no vectors is a partial checkout or an upstream layout change, and gating
    /// on `vectors.is_empty()` would report it as "submodule absent" and pass
    /// green — the same silent-coverage-loss the ledger exists to catch.
    fn discovered_vectors_or_skip() -> Option<Vec<Vector>> {
        if !test_suite_checked_out() {
            eprintln!(
                "SKIP: test-suite submodule absent; \
                 run `git submodule update --init --recursive` to enable"
            );
            return None;
        }
        let vectors = discover_in(&Corpus::test_suite());
        assert!(
            !vectors.is_empty(),
            "test-suite is checked out but no operation vectors were discovered — \
             a partial checkout or an upstream layout change"
        );
        Some(vectors)
    }

    /// CREATE driver: for EVERY vector discovered under `test-suite/` at
    /// runtime, drive the crate's create path from `create/input.json` and
    /// assert the encoded DID equals the vector's `create/output.json.did` —
    /// re-derived through the real code path, not a trust-the-blob compare.
    ///
    /// KEY (k1): the 33-byte compressed pubkey `genesisBytes` → `IdType::Key` →
    /// `DidComponents` → `Did`. EXTERNAL (x1): the 32-byte `genesisBytes` IS the
    /// intermediate-document hash → `IdType::External` → `Did`. The network
    /// comes from the discovered vector, not a hardcoded constant, so a vector
    /// on any network the crate models derives with the right network nibble.
    ///
    /// Coverage is observed, not declared: the loop accumulates the ids it
    /// actually asserted against and `reconcile_driven` compares that set with
    /// the vector ledger's expectation for `AssertionKind::Derivation`. Dropping
    /// a vector — by deleting it from the walk or by slipping a `continue` into
    /// the loop body — fails the test instead of silently shrinking coverage.
    #[test]
    fn op_vectors_create_derives_expected_did() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        drive_derivation(&vectors, SKIP_OVERRIDES);
    }

    /// The CREATE/derivation driver body, over an explicit override table so the
    /// same code path can be exercised with a hand-written skip in place.
    fn drive_derivation(vectors: &[Vector], overrides: &[SkipOverride]) {
        use crate::identifier::{Did, DidComponents, DidVersion, IdType};
        use crate::key::PublicKey;

        let mut observed = BTreeSet::new();
        for vector in vectors {
            if !vector.should_drive_with(AssertionKind::Derivation, overrides) {
                continue;
            }
            let id = &vector.id;

            let input = vector.fixture("create/input.json");
            let output = vector.fixture("create/output.json");

            assert_eq!(field_u64(&input, "version", id), 1, "{id}: version is 1");
            let genesis_bytes = field_hex(&input, "genesisBytes", id);
            let expected_did = field_str(&output, "did", id);

            // `vector.id_type` is the `<kind>/` directory segment mapped through
            // `id_type_from_kind` and cross-checked against this fixture's own
            // `create/input.json.idType` at discovery time, so branching on it
            // here is branching on both.
            let id_type = match vector.id_type {
                VectorIdType::Key => {
                    assert_eq!(
                        genesis_bytes.len(),
                        33,
                        "{id}: KEY genesisBytes is a 33-byte pubkey"
                    );
                    IdType::from(PublicKey::from_slice(&genesis_bytes).unwrap_or_else(|e| {
                        panic!("{id}: create/input.json.genesisBytes is not a public key: {e}")
                    }))
                }
                VectorIdType::External => {
                    assert_eq!(
                        genesis_bytes.len(),
                        32,
                        "{id}: EXTERNAL genesisBytes is a 32-byte hash"
                    );
                    IdType::from_sha256_hash(&genesis_bytes).unwrap_or_else(|e| {
                        panic!("{id}: create/input.json.genesisBytes is not a sha256 hash: {e}")
                    })
                }
            };

            let components = DidComponents::new(DidVersion::One, vector.network, id_type)
                .unwrap_or_else(|e| panic!("{id}: create/input.json does not form a DID: {e}"));
            let did = Did::try_from(components)
                .unwrap_or_else(|e| panic!("{id}: create/input.json does not form a DID: {e}"));
            assert_eq!(
                did.encode(),
                expected_did,
                "{id}: create-derived DID must equal create/output.json.did"
            );

            observed.insert(RowKey::set(id.clone()));
        }
        reconcile_driven_with(AssertionKind::Derivation, vectors, &observed, overrides);
    }

    /// CREATE BLESS check, over EVERY vector discovered under `test-suite/` at
    /// runtime: load `other.json.genesisKeys.secret` and derive its public key,
    /// then tie that key to the vector's own artifacts.
    ///
    /// HOW THE KEY IS TIED depends on the id type, because the two have
    /// different genesis sources. For KEY (k1) vectors the descriptor IS the
    /// genesis key, so the derived key must equal
    /// `create/input.json.genesisBytes` — not a hand-edited blob. For EXTERNAL
    /// (x1) vectors the descriptor is a hash of a document supplied out of band,
    /// so the derived key is compared against the key that document publishes:
    /// `other.json.genesisDocument.verificationMethod[0].publicKeyMultibase`,
    /// or, when `verificationMethod` is empty, the `publicKeyMultibase` of the
    /// first method embedded in `capabilityInvocation` (a genesis document may
    /// carry its invocation key only there). Without that second branch an
    /// update-less external vector executed exactly one assertion — that
    /// `secp256k1` derives its own public key from its own secret key — which
    /// touches neither the vector's DID nor its documents while being reported
    /// as full coverage.
    ///
    /// Then walk EVERY update step the vector ships — flat `update/` or numbered
    /// `update/NN/` alike. A step's `signingMaterial` must be one of the secrets
    /// the vector declares: `other.json.genesisKeys.secret` or an
    /// `other.json.extraKeys.*.secret` (a key a DID adds by update and then
    /// signs with). Membership alone would accept a step signed by the wrong
    /// declared key, so the step's key is also tied to its own documents: the
    /// public key the secret derives must equal the key of the method the
    /// step's `verificationMethodId` names in its `sourceDocument`, found
    /// through the same capabilityInvocation lookup a resolver uses to verify
    /// the proof.
    ///
    /// The method is looked up wherever `sourceDocument` defines it — in
    /// `verificationMethod` or embedded in a verification relationship — not
    /// only among the invoking methods: a negative set may sign with a key the
    /// document holds but does not authorize for capabilityInvocation, and the
    /// key must still be the one that method publishes. A step naming a method
    /// the document does not define at all is accepted only in a negative set.
    ///
    /// Coverage is observed, not declared: the loop accumulates the ids it
    /// actually asserted against and `reconcile_driven` compares that set with
    /// the vector ledger's expectation for `AssertionKind::GenesisKey`.
    #[test]
    fn op_vectors_create_genesis_key_corroborated() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        drive_genesis_key(&vectors, SKIP_OVERRIDES);
    }

    /// The `publicKeyMultibase` of the method `vm_id` names in `source_json`,
    /// looked up in `verificationMethod` and among the methods embedded in
    /// every verification relationship, ids compared after resolving them
    /// against the document id. `None` when the document defines no such
    /// method.
    fn named_method_multikey(
        source_json: &serde_json::Value,
        source: &Document,
        vm_id: &str,
        ctx: &str,
    ) -> Option<String> {
        use crate::document::absolutize_did_url;

        let target = absolutize_did_url(vm_id, &source.fields.id);
        [
            "verificationMethod",
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ]
        .iter()
        .filter_map(|field| source_json[*field].as_array())
        .flatten()
        .filter(|entry| entry.is_object())
        .find(|method| {
            method["id"]
                .as_str()
                .is_some_and(|id| absolutize_did_url(id, &source.fields.id) == target)
        })
        .map(|method| {
            field_str(
                method,
                "publicKeyMultibase",
                &format!("{ctx} sourceDocument {vm_id}"),
            )
            .to_string()
        })
    }

    /// The genesis-key driver body, over an explicit override table so the same
    /// code path can be exercised with a hand-written skip in place.
    fn drive_genesis_key(vectors: &[Vector], overrides: &[SkipOverride]) {
        use crate::key::{PublicKey, PublicKeyExt as _};
        use secp256k1::{Secp256k1, SecretKey};

        let secp = Secp256k1::new();
        let mut observed = BTreeSet::new();
        for vector in vectors {
            if !vector.should_drive_with(AssertionKind::GenesisKey, overrides) {
                continue;
            }
            let id = &vector.id;

            let input = vector.fixture("create/input.json");
            let other = vector.fixture("other.json");

            let secret_hex = field_str(&other, "genesisKeys.secret", id);
            let secret = SecretKey::from_slice(&field_hex(&other, "genesisKeys.secret", id))
                .unwrap_or_else(|e| {
                    panic!("{id}: other.json.genesisKeys.secret is not a secret key: {e}")
                });
            let derived: PublicKey = secret.public_key(&secp);

            // other.json.genesisKeys.public corroborates the derived key.
            assert_eq!(
                hex::encode(derived.serialize()),
                field_str(&other, "genesisKeys.public", id),
                "{id}: derived public key must equal other.json.genesisKeys.public"
            );

            match vector.id_type {
                // For KEY vectors the genesis key IS the descriptor.
                VectorIdType::Key => assert_eq!(
                    hex::encode(derived.serialize()),
                    field_str(&input, "genesisBytes", id),
                    "{id}: KEY genesisBytes must be the genesis public key"
                ),
                // For EXTERNAL vectors the descriptor is a hash of a document
                // supplied out of band, so the key has to be tied to the vector
                // through that document instead. Without this the only assertion
                // an update-less external vector executes is that secp256k1
                // derives its own public key from its own secret key — a test of
                // the dependency, touching neither the vector's DID nor its
                // documents, reported as full genesis-key coverage.
                VectorIdType::External => {
                    let genesis = &other["genesisDocument"];
                    let first_method = genesis["verificationMethod"]
                        .as_array()
                        .and_then(|methods| methods.first());
                    let (published, published_as) = match first_method {
                        Some(method) => (method, "its first verification method"),
                        None => (
                            genesis["capabilityInvocation"]
                                .as_array()
                                .and_then(|entries| entries.iter().find(|e| e.is_object()))
                                .unwrap_or_else(|| {
                                    panic!(
                                        "{id}: other.json.genesisDocument has neither a \
                                         verificationMethod entry nor a method embedded in \
                                         capabilityInvocation to tie the genesis key to"
                                    )
                                }),
                            "the first method embedded in its capabilityInvocation",
                        ),
                    };
                    assert_eq!(
                        derived.to_multikey(),
                        field_str(published, "publicKeyMultibase", id),
                        "{id}: the genesis secret must derive the key the genesis document \
                         publishes as {published_as}"
                    );
                }
            }

            // Every secret the vector declares: the genesis key and any key a
            // later update adds.
            let mut declared_secrets = vec![secret_hex.to_string()];
            match &other["extraKeys"] {
                serde_json::Value::Null => {}
                serde_json::Value::Object(keys) => {
                    for (name, key) in keys {
                        declared_secrets.push(
                            field_str(key, "secret", &format!("{id} other.json.extraKeys.{name}"))
                                .to_string(),
                        );
                    }
                }
                other => panic!("{id}: other.json.extraKeys must be an object, got {other}"),
            }

            for step in vector.update_layout.step_prefixes() {
                let ctx = format!("{id} {step}");
                let update_input = vector.fixture(&format!("{step}/input.json"));

                let signing = field_str(&update_input, "signingMaterial", &ctx);
                assert!(
                    declared_secrets.iter().any(|s| s == signing),
                    "{id}: {step}/input.json signingMaterial is neither \
                     other.json.genesisKeys.secret nor any other.json.extraKeys secret"
                );
                let step_key: PublicKey =
                    SecretKey::from_slice(&field_hex(&update_input, "signingMaterial", &ctx))
                        .unwrap_or_else(|e| {
                            panic!(
                                "{id}: {step}/input.json signingMaterial is not a secret key: {e}"
                            )
                        })
                        .public_key(&secp);

                let vm_id = field_str(&update_input, "verificationMethodId", &ctx);
                let source_json = &update_input["sourceDocument"];
                let source =
                    Document::from_json_string(&source_json.to_string()).unwrap_or_else(|e| {
                        panic!(
                            "{id}: {step}/input.json sourceDocument must parse as a Document: {e}"
                        )
                    });
                match named_method_multikey(source_json, &source, vm_id, &ctx) {
                    Some(published) => assert_eq!(
                        step_key.to_multikey(),
                        published,
                        "{id}: {step}/input.json signingMaterial must derive the key of {vm_id}, \
                         the method verificationMethodId names in sourceDocument"
                    ),
                    // A step naming a method its source document lacks is a
                    // deliberately invalid update, which only a set expecting
                    // INVALID_DID_UPDATE can carry: the code resolve.md gives
                    // for an update whose invoking method cannot be resolved.
                    None => assert!(
                        matches!(
                            vector.outcome,
                            Outcome::Error { ref code } if code == "INVALID_DID_UPDATE"
                        ),
                        "{id}: {step}/input.json verificationMethodId {vm_id} names no method \
                         of sourceDocument, yet the set expects {:?} rather than \
                         INVALID_DID_UPDATE",
                        vector.outcome
                    ),
                }
            }

            observed.insert(RowKey::set(id.clone()));
        }
        reconcile_driven_with(AssertionKind::GenesisKey, vectors, &observed, overrides);
    }

    // --- Keyed test sets ---------------------------------------------------
    //
    // Sets in the vendor layout, written to a temp directory at test time and
    // discovered through `discover_in`, for the driver rules the committed
    // corpus does not exercise. They carry secrets, as vendor sets do, so they
    // are never committed: the keys below are fixed test keys that exist only
    // in this source and, for one test's lifetime, in the temp directory.

    /// The genesis secret of every keyed test set.
    const KEYED_GENESIS_SECRET: [u8; 32] = [7u8; 32];
    /// The `other.json.extraKeys["key-1"]` secret of a keyed test set.
    const KEYED_EXTRA_SECRET: [u8; 32] = [8u8; 32];

    /// A corpus under a fresh temp directory, removed when dropped (also when
    /// the test panics).
    struct KeyedSuite {
        root: std::path::PathBuf,
    }

    impl Drop for KeyedSuite {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl KeyedSuite {
        fn corpus(&self) -> Corpus {
            Corpus {
                sets: self.root.join("sets"),
                chain: self.root.join("chain"),
                cas: self.root.join("cas"),
            }
        }

        /// The directory of set `regtest/{kind}/{short_id}`.
        fn set_dir(&self, set: &KeyedSet) -> std::path::PathBuf {
            self.root
                .join("sets/regtest")
                .join(set.kind)
                .join(set.short_id)
        }

        /// Write every file of `set`.
        fn write(&self, set: &KeyedSet) {
            let dir = self.set_dir(set);
            let write = |rel: &str, value: &serde_json::Value| {
                let path = dir.join(rel);
                std::fs::create_dir_all(path.parent().expect("a set file has a parent"))
                    .expect("the keyed set directory is creatable");
                std::fs::write(
                    &path,
                    serde_json::to_string_pretty(value).expect("JSON serializes"),
                )
                .expect("the keyed set file is writable");
            };
            write("create/input.json", &set.create_input);
            write("other.json", &set.other);
            write("resolve/input.json", &set.resolve_input);
            write("resolve/output.json", &set.resolve_output);
            for (index, (input, output)) in set.steps.iter().enumerate() {
                write(&format!("update/{:02}/input.json", index + 1), input);
                write(&format!("update/{:02}/output.json", index + 1), output);
            }
        }

        /// Rewrite one file of `set` in place.
        fn edit(&self, set: &KeyedSet, rel: &str, f: impl FnOnce(&mut serde_json::Value)) {
            let path = self.set_dir(set).join(rel);
            let mut value: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(&path).expect("the keyed set file was written"),
            )
            .expect("the keyed set file is JSON");
            f(&mut value);
            std::fs::write(
                &path,
                serde_json::to_string_pretty(&value).expect("JSON serializes"),
            )
            .expect("the keyed set file is writable");
        }

        fn vectors(&self) -> Vec<Vector> {
            discover_in(&self.corpus())
        }
    }

    /// A fresh keyed corpus root; `tag` names the test in the directory name.
    fn keyed_suite(tag: &str) -> KeyedSuite {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("did-btcr2-keyed-{}-{tag}-{n}", std::process::id()));
        std::fs::create_dir_all(root.join("sets")).expect("the keyed corpus root is creatable");
        KeyedSuite { root }
    }

    /// One keyed set's files, in the vendor layout.
    struct KeyedSet {
        kind: &'static str,
        short_id: &'static str,
        create_input: serde_json::Value,
        other: serde_json::Value,
        resolve_input: serde_json::Value,
        resolve_output: serde_json::Value,
        /// `update/NN/input.json` and `output.json`, in order.
        steps: Vec<(serde_json::Value, serde_json::Value)>,
    }

    impl KeyedSet {
        /// The discovered vector id.
        fn id(&self) -> String {
            format!("regtest/{}/{}", self.kind, self.short_id)
        }
    }

    fn keyed_public(secret: [u8; 32]) -> crate::key::PublicKey {
        secp256k1::SecretKey::from_slice(&secret)
            .expect("a fixed test secret is a valid secret key")
            .public_key(&secp256k1::Secp256k1::new())
    }

    fn keyed_secret(secret: [u8; 32]) -> crate::key::SecretKey {
        crate::key::SecretKey::try_from(secret).expect("a fixed test secret is a valid secret key")
    }

    /// An `other.json` key entry: `{secret, public}` in hex.
    fn keyed_entry(secret: [u8; 32]) -> serde_json::Value {
        serde_json::json!({
            "secret": hex::encode(secret),
            "public": hex::encode(keyed_public(secret).serialize()),
        })
    }

    /// The key-based regtest DID of the genesis key and its initial document.
    fn keyed_k1_genesis() -> (crate::identifier::Did, InitialDocument) {
        use crate::identifier::{Did, DidComponents, DidVersion, IdType, Network};
        let did: Did = DidComponents::new(
            DidVersion::One,
            Network::Regtest,
            IdType::from(keyed_public(KEYED_GENESIS_SECRET)),
        )
        .expect("regtest is a valid network")
        .try_into()
        .expect("a key id type encodes to a DID");
        let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("a key-based DID generates its initial document");
        (did, initial)
    }

    /// A patch that appends a non-beacon service, the vendor's usual update.
    fn didcomm_patch() -> serde_json::Value {
        serde_json::json!([{
            "op": "add",
            "path": "/service/-",
            "value": {
                "id": "#didcomm",
                "type": "DIDCommMessaging",
                "serviceEndpoint": "http://example.com/didcomm",
            },
        }])
    }

    /// An `update/NN/input.json` in the vendor shape.
    fn keyed_step_input(
        source: &InitialDocument,
        patch: &serde_json::Value,
        target_version_id: u64,
        vm_id: &str,
        secret: [u8; 32],
    ) -> serde_json::Value {
        serde_json::json!({
            "sourceDocument": source.as_ref(),
            "patches": patch,
            "sourceVersionId": target_version_id - 1,
            "verificationMethodId": vm_id,
            "signingMaterial": hex::encode(secret),
        })
    }

    /// Sign `patch` over `source` through the crate's update path, and return
    /// the step's input and output files and the document it produces.
    fn keyed_step(
        source: &InitialDocument,
        patch: serde_json::Value,
        target_version_id: u64,
        vm_id: &str,
        secret: [u8; 32],
    ) -> (serde_json::Value, serde_json::Value, InitialDocument) {
        let update = Document::from(source.clone())
            .construct_signed_update(
                serde_json::from_value(patch.clone()).expect("the test patch is a JSON Patch"),
                NonZeroU64::new(target_version_id).expect("a target version is non-zero"),
                vm_id,
                keyed_secret(secret),
            )
            .expect("the keyed step signs");
        let mut next = source.clone();
        next.apply_update(&update, &AnnouncingBlock::fixed())
            .expect("the keyed step applies");
        (
            keyed_step_input(source, &patch, target_version_id, vm_id, secret),
            serde_json::json!({ "signedUpdate": update.json }),
            next,
        )
    }

    /// A positive `resolve/output.json` for `doc` at `version_id`.
    fn keyed_resolved(
        doc: &InitialDocument,
        version_id: u64,
        deactivated: bool,
    ) -> serde_json::Value {
        serde_json::json!({
            "didResolutionMetadata": { "contentType": "application/did" },
            "didDocument": doc.as_ref(),
            "didDocumentMetadata": {
                "versionId": version_id.to_string(),
                "deactivated": deactivated,
                "confirmations": 1,
            },
        })
    }

    /// A k1 set over the genesis key with the given steps and end state. The
    /// steps' signed updates ride in the sidecar, as in a vendor set whose
    /// resolve is driven.
    fn keyed_k1_set(
        short_id: &'static str,
        did: &crate::identifier::Did,
        with_extra_key: bool,
        steps: Vec<(serde_json::Value, serde_json::Value)>,
        resolve_output: serde_json::Value,
    ) -> KeyedSet {
        let mut other = serde_json::json!({ "genesisKeys": keyed_entry(KEYED_GENESIS_SECRET) });
        if with_extra_key {
            other["extraKeys"] = serde_json::json!({ "key-1": keyed_entry(KEYED_EXTRA_SECRET) });
        }
        let updates: Vec<serde_json::Value> = steps
            .iter()
            .map(|(_, output)| output["signedUpdate"].clone())
            .collect();
        KeyedSet {
            kind: "k1",
            short_id,
            create_input: serde_json::json!({
                "idType": "KEY",
                "version": 1,
                "network": "regtest",
                "genesisBytes": hex::encode(keyed_public(KEYED_GENESIS_SECRET).serialize()),
            }),
            other,
            resolve_input: serde_json::json!({
                "did": did.encode(),
                "resolutionOptions": { "sidecar": { "updates": updates } },
            }),
            resolve_output,
            steps,
        }
    }

    /// A k1 set that adds `#key-1` (the extra key) as an invoking method in
    /// update/01, signed by the genesis key, and signs update/02 with `#key-1`.
    fn keyed_k1_rotation_set() -> KeyedSet {
        use crate::key::PublicKeyExt as _;
        let (did, genesis) = keyed_k1_genesis();
        let d = did.encode();
        let initial_key = format!("{d}#initialKey");
        let key_1 = format!("{d}#key-1");
        let add_key = serde_json::json!([
            {
                "op": "add",
                "path": "/verificationMethod/-",
                "value": {
                    "id": key_1,
                    "type": "Multikey",
                    "controller": d,
                    "publicKeyMultibase": keyed_public(KEYED_EXTRA_SECRET).to_multikey(),
                },
            },
            { "op": "add", "path": "/capabilityInvocation/-", "value": key_1 },
        ]);
        let (in1, out1, v2) = keyed_step(&genesis, add_key, 2, &initial_key, KEYED_GENESIS_SECRET);
        let (in2, out2, v3) = keyed_step(&v2, didcomm_patch(), 3, &key_1, KEYED_EXTRA_SECRET);
        keyed_k1_set(
            "qrotate",
            &did,
            true,
            vec![(in1, out1), (in2, out2)],
            keyed_resolved(&v3, 3, false),
        )
    }

    /// An x1 set whose genesis document has an empty `verificationMethod` and
    /// carries the genesis key embedded in `capabilityInvocation`, with one
    /// update signed by that embedded key.
    fn keyed_x1_embedded_invocation_set() -> KeyedSet {
        use crate::canonical_hash::CanonicalHash as _;
        use crate::document::IntermediateDocument;
        use crate::identifier::{DidVersion, Network};
        use crate::key::PublicKeyExt as _;

        const PLACEHOLDER: &str = "did:btcr2:_";
        // The beacon services of the same key's k1 document, re-homed on the
        // placeholder: regtest addresses the crate derived itself.
        let (k1_did, k1_genesis) = keyed_k1_genesis();
        let services: serde_json::Value = serde_json::from_str(
            &k1_genesis.as_ref()["service"]
                .to_string()
                .replace(k1_did.encode(), PLACEHOLDER),
        )
        .expect("the re-homed services are JSON");
        let genesis_document = serde_json::json!({
            "id": PLACEHOLDER,
            "@context": k1_genesis.as_ref()["@context"],
            "verificationMethod": [],
            "capabilityInvocation": [{
                "id": format!("{PLACEHOLDER}#initialKey"),
                "type": "Multikey",
                "controller": PLACEHOLDER,
                "publicKeyMultibase": keyed_public(KEYED_GENESIS_SECRET).to_multikey(),
            }],
            "service": services,
        });
        let intermediate =
            IntermediateDocument::from_json_value(genesis_document.clone(), Network::Regtest)
                .expect("the embedded-key genesis document is an intermediate document");
        let genesis_bytes = intermediate.hash().unwrap();
        let (did, initial) = InitialDocument::from_external_intermediate(
            intermediate,
            Some(DidVersion::One),
            Some(Network::Regtest),
        )
        .expect("the embedded-key genesis document becomes an initial document");

        let (in1, out1, v2) = keyed_step(
            &initial,
            didcomm_patch(),
            2,
            &format!("{}#initialKey", did.encode()),
            KEYED_GENESIS_SECRET,
        );
        KeyedSet {
            kind: "x1",
            short_id: "qembedded",
            create_input: serde_json::json!({
                "idType": "EXTERNAL",
                "version": 1,
                "network": "regtest",
                "genesisBytes": hex::encode(genesis_bytes.as_bytes()),
            }),
            other: serde_json::json!({
                "genesisKeys": keyed_entry(KEYED_GENESIS_SECRET),
                "genesisDocument": genesis_document,
            }),
            resolve_input: serde_json::json!({
                "did": did.encode(),
                "resolutionOptions": { "sidecar": { "genesisDocument": genesis_document } },
            }),
            resolve_output: keyed_resolved(&v2, 2, false),
            steps: vec![(in1, out1)],
        }
    }

    /// A step signed by a key `other.json.extraKeys` declares, whose method an
    /// earlier update added, is accepted.
    #[test]
    fn genesis_key_driver_accepts_a_step_signed_by_an_extra_key() {
        let suite = keyed_suite("gk-extra");
        let set = keyed_k1_rotation_set();
        suite.write(&set);
        let vectors = suite.vectors();
        assert_eq!(vectors.len(), 1, "the keyed corpus holds its one set");
        assert_eq!(vectors[0].id, set.id());
        drive_genesis_key(&vectors, &[]);
    }

    /// An x1 genesis document with no `verificationMethod` ties the genesis key
    /// to the method embedded in `capabilityInvocation`.
    #[test]
    fn genesis_key_driver_ties_an_x1_key_to_an_embedded_invocation_method() {
        let suite = keyed_suite("gk-embedded");
        let set = keyed_x1_embedded_invocation_set();
        suite.write(&set);
        let vectors = suite.vectors();
        assert_eq!(vectors.len(), 1, "the keyed corpus holds its one set");
        assert_eq!(
            vectors[0].fixture("other.json")["genesisDocument"]["verificationMethod"],
            serde_json::json!([]),
            "the set exercises the embedded-key branch"
        );
        drive_genesis_key(&vectors, &[]);
    }

    /// A step signed by a secret the vector does not declare fails, naming the
    /// set, the step and `signingMaterial`.
    #[test]
    fn genesis_key_driver_rejects_an_undeclared_signing_secret() {
        let suite = keyed_suite("gk-undeclared");
        let set = keyed_k1_rotation_set();
        suite.write(&set);
        suite.edit(&set, "update/02/input.json", |input| {
            input["signingMaterial"] = serde_json::json!(hex::encode([9u8; 32]));
        });
        let vectors = suite.vectors();
        let message = panic_text(|| drive_genesis_key(&vectors, &[]));
        assert!(
            message.contains(&set.id())
                && message.contains("update/02")
                && message.contains("signingMaterial"),
            "got: {message}"
        );
    }

    /// A declared extra secret used for a method whose key it does not derive
    /// fails, naming the step and the method id.
    #[test]
    fn genesis_key_driver_rejects_a_declared_secret_for_another_method() {
        let suite = keyed_suite("gk-wrong-method");
        let set = keyed_k1_rotation_set();
        suite.write(&set);
        let initial_key = format!(
            "{}#initialKey",
            set.resolve_input["did"]
                .as_str()
                .expect("the set names its DID")
        );
        suite.edit(&set, "update/02/input.json", |input| {
            input["verificationMethodId"] = serde_json::json!(initial_key);
        });
        let vectors = suite.vectors();
        let message = panic_text(|| drive_genesis_key(&vectors, &[]));
        assert!(
            message.contains("update/02") && message.contains(&initial_key),
            "got: {message}"
        );
    }

    /// Sign `patch` over `source` WITHOUT the deactivated-document guard of
    /// `construct_signed_update`, the way another implementation could: the
    /// unsigned update the crate builds, signed with the same proof
    /// configuration.
    fn keyed_hand_signed_update(
        source: &InitialDocument,
        patch: &serde_json::Value,
        target_version_id: u64,
        vm_id: &str,
        secret: [u8; 32],
    ) -> serde_json::Value {
        use crate::cryptosuite::CryptoSuite;
        use crate::zcap::derive_root_capability;
        use crate::zcap::proof::{CryptoSuiteName, ProofInner, ProofPurpose, ProofType};

        let source = Document::from(source.clone());
        let (unsigned, _, _) = source
            .construct_unsigned_update(
                &serde_json::from_value(patch.clone()).expect("the test patch is a JSON Patch"),
                NonZeroU64::new(target_version_id).expect("a target version is non-zero"),
            )
            .expect("the patch applies to the source document");
        let inner = ProofInner {
            id: None,
            proof_type: ProofType::DataIntegrityProof,
            proof_purpose: ProofPurpose::CapabilityInvocation,
            verification_method: vm_id.to_string(),
            cryptosuite: CryptoSuiteName::Jcs,
            created: None,
            expires: None,
            domain: None,
            challenge: None,
            previous_proof: None,
            nonce: None,
            context: vec![],
            capability: derive_root_capability(source.fields.id.clone()),
            capability_action: "Write".to_string(),
            invocation_target: None,
        };
        let proof = CryptoSuite
            .create_proof(&unsigned, inner, &keyed_secret(secret))
            .expect("the hand-built update signs");
        let mut signed = unsigned.as_ref().clone();
        signed["proof"] = serde_json::to_value(&proof).expect("the proof serializes");
        signed
    }

    /// A k1 set whose update/01 deactivates the DID and whose update/02, over
    /// the deactivated document, is hand-signed: the main resolve output is the
    /// deactivated document at version 2.
    fn keyed_k1_deactivated_then_updated_set() -> KeyedSet {
        let (did, genesis) = keyed_k1_genesis();
        let initial_key = format!("{}#initialKey", did.encode());
        let deactivate =
            serde_json::json!([{ "op": "add", "path": "/deactivated", "value": true }]);
        let (in1, out1, v2) =
            keyed_step(&genesis, deactivate, 2, &initial_key, KEYED_GENESIS_SECRET);
        let patch = didcomm_patch();
        let signed = keyed_hand_signed_update(&v2, &patch, 3, &initial_key, KEYED_GENESIS_SECRET);
        let in2 = keyed_step_input(&v2, &patch, 3, &initial_key, KEYED_GENESIS_SECRET);
        keyed_k1_set(
            "qdeactivated",
            &did,
            false,
            vec![
                (in1, out1),
                (in2, serde_json::json!({ "signedUpdate": signed })),
            ],
            keyed_resolved(&v2, 2, true),
        )
    }

    /// An update over a deactivated source: the end-state walk stops at the
    /// resolved version, and the update-crypto driver checks both steps.
    #[test]
    fn update_drivers_handle_an_update_over_a_deactivated_source() {
        let suite = keyed_suite("deactivated");
        let set = keyed_k1_deactivated_then_updated_set();
        suite.write(&set);
        let vectors = suite.vectors();
        assert_eq!(vectors.len(), 1, "the keyed corpus holds its one set");
        assert_eq!(
            vectors[0].fixture("update/02/input.json")["sourceDocument"]["deactivated"],
            serde_json::json!(true),
            "update/02 is over a deactivated source"
        );
        drive_end_state(&vectors, &[]);
        drive_update_crypto(&vectors, &[]);
        drive_genesis_key(&vectors, &[]);
    }

    /// A flipped proofValue on the update over a deactivated source fails the
    /// update-crypto driver, naming the step.
    #[test]
    fn update_crypto_rejects_a_tampered_proof_over_a_deactivated_source() {
        let suite = keyed_suite("deactivated-proof");
        let set = keyed_k1_deactivated_then_updated_set();
        suite.write(&set);
        suite.edit(&set, "update/02/output.json", |output| {
            let proof_value = output["signedUpdate"]["proof"]["proofValue"]
                .as_str()
                .expect("the proof carries a proofValue")
                .to_string();
            // Swap the last base58 character for another one, so the value
            // still decodes but to a different signature.
            let last = proof_value
                .chars()
                .last()
                .expect("a proofValue is non-empty");
            let swapped = if last == '2' { '3' } else { '2' };
            output["signedUpdate"]["proof"]["proofValue"] = serde_json::json!(format!(
                "{}{swapped}",
                &proof_value[..proof_value.len() - 1]
            ));
        });
        let vectors = suite.vectors();
        let message = panic_text(|| drive_update_crypto(&vectors, &[]));
        assert!(
            message.contains(&set.id())
                && message.contains("update/02")
                && message.contains("proof"),
            "got: {message}"
        );
    }

    /// An altered sourceHash on the update over a deactivated source fails the
    /// update-crypto driver, naming the step and sourceHash.
    #[test]
    fn update_crypto_rejects_a_tampered_source_hash_over_a_deactivated_source() {
        let suite = keyed_suite("deactivated-source-hash");
        let set = keyed_k1_deactivated_then_updated_set();
        suite.write(&set);
        suite.edit(&set, "update/02/output.json", |output| {
            output["signedUpdate"]["sourceHash"] =
                serde_json::json!(hash_b64(&Sha256Hash::from([0u8; 32])));
        });
        let vectors = suite.vectors();
        let message = panic_text(|| drive_update_crypto(&vectors, &[]));
        assert!(
            message.contains(&set.id())
                && message.contains("update/02")
                && message.contains("sourceHash must be the JSON Document Hash of sourceDocument"),
            "got: {message}"
        );
    }

    /// The version cutoff hides nothing at or below the resolved version: a
    /// set resolved at version 2 whose expected document is not what update/01
    /// produces still fails the end-state driver.
    #[test]
    fn end_state_still_fails_below_the_resolved_version() {
        let suite = keyed_suite("end-state-mismatch");
        let set = keyed_k1_rotation_set();
        suite.write(&set);
        // Resolved at version 2, but expecting the version-3 document.
        suite.edit(&set, "resolve/output.json", |output| {
            output["didDocumentMetadata"]["versionId"] = serde_json::json!("2");
        });
        let vectors = suite.vectors();
        let message = panic_text(|| drive_end_state(&vectors, &[]));
        assert!(
            message.contains(&set.id()) && message.contains("resolve/output.json.didDocument"),
            "got: {message}"
        );
    }

    /// The version cutoff only trims the end of the walk: an inflated target
    /// on a step before the last fails both update drivers, naming the step,
    /// before the cutoff can skip it. The step is re-signed at the inflated
    /// target, so its own proof verifies and the version check is what fails.
    #[test]
    fn update_drivers_reject_an_inflated_target_version_before_the_last_step() {
        let suite = keyed_suite("inflated-target-early");
        let set = keyed_k1_rotation_set();
        suite.write(&set);
        let resigned = keyed_resigned_at_target(&set.steps[0].0, 5, KEYED_GENESIS_SECRET);
        suite.edit(&set, "update/01/output.json", |output| {
            output["signedUpdate"] = resigned;
        });
        let vectors = suite.vectors();
        for message in [
            panic_text(|| drive_end_state(&vectors, &[])),
            panic_text(|| drive_update_crypto(&vectors, &[])),
        ] {
            assert!(
                message.contains(&set.id())
                    && message.contains("update/01")
                    && message.contains("targetVersionId must be sourceVersionId + 1"),
                "got: {message}"
            );
        }
    }

    /// An inflated target on the final step would otherwise drop that step
    /// from the end-state walk unseen: a set resolved at version 3 whose
    /// expected document is the version-2 one, with update/02 re-signed to
    /// target version 4, fails both update drivers, naming the step.
    #[test]
    fn update_drivers_reject_an_inflated_target_version_on_the_last_step() {
        let suite = keyed_suite("inflated-target-last");
        let set = keyed_k1_rotation_set();
        suite.write(&set);
        let v2 = set.steps[1].0["sourceDocument"].clone();
        suite.edit(&set, "resolve/output.json", |output| {
            output["didDocument"] = v2;
        });
        let resigned = keyed_resigned_at_target(&set.steps[1].0, 4, KEYED_EXTRA_SECRET);
        suite.edit(&set, "update/02/output.json", |output| {
            output["signedUpdate"] = resigned;
        });
        let vectors = suite.vectors();
        for message in [
            panic_text(|| drive_end_state(&vectors, &[])),
            panic_text(|| drive_update_crypto(&vectors, &[])),
        ] {
            assert!(
                message.contains(&set.id())
                    && message.contains("update/02")
                    && message.contains("targetVersionId must be sourceVersionId + 1"),
                "got: {message}"
            );
        }
    }

    /// A step's `signedUpdate` re-signed over the same source, patch and
    /// method at `target_version_id`, so its proof still verifies.
    fn keyed_resigned_at_target(
        input: &serde_json::Value,
        target_version_id: u64,
        secret: [u8; 32],
    ) -> serde_json::Value {
        let source = InitialDocument::from_json_string(&input["sourceDocument"].to_string())
            .expect("the keyed step's sourceDocument is an initial document");
        let vm_id = input["verificationMethodId"]
            .as_str()
            .expect("the keyed step names its method");
        keyed_hand_signed_update(&source, &input["patches"], target_version_id, vm_id, secret)
    }

    /// Each step's own proof is checked before any other update-crypto check:
    /// an edited `targetVersionId` left unsigned fails on the proof, naming
    /// the step, not on the version linkage the edit also breaks.
    #[test]
    fn update_crypto_checks_each_step_proof_before_its_versions() {
        let suite = keyed_suite("unsigned-target-edit");
        let set = keyed_k1_rotation_set();
        suite.write(&set);
        suite.edit(&set, "update/02/output.json", |output| {
            output["signedUpdate"]["targetVersionId"] = serde_json::json!(4);
        });
        let vectors = suite.vectors();
        let message = panic_text(|| drive_update_crypto(&vectors, &[]));
        assert!(
            message.contains(&set.id())
                && message.contains("update/02")
                && message.contains("the vendor signedUpdate proof must verify under the key")
                && !message.contains("targetVersionId must be sourceVersionId + 1"),
            "got: {message}"
        );
    }

    /// The version cutoff trusts the vendor's resolved version, so it is
    /// allowed only where the resolve driver confirms it: the same set with
    /// its Resolve row skipped by a stated reason fails the end-state driver,
    /// naming the set. (CAS-delivered updates no longer skip the row: the
    /// drivers answer them from the CAS store.)
    #[test]
    fn end_state_cutoff_requires_a_driven_resolve_row() {
        let suite = keyed_suite("end-state-cutoff-unconfirmed");
        let set = keyed_k1_deactivated_then_updated_set();
        suite.write(&set);
        let vectors = suite.vectors();
        assert!(vectors[0].should_drive_with(AssertionKind::Resolve, &[]));
        // `SkipOverride::vector` is `&'static str`, and the keyed set's id is
        // built at run time; leaking one short string in a test is the price.
        let id: &'static str = Box::leak(set.id().into_boxed_str());
        let overrides = [SkipOverride {
            vector: id,
            kind: AssertionKind::Resolve,
            case: None,
            reason: "stands in for a hand-written skip of the Resolve row",
        }];
        assert!(
            !vectors[0].should_drive_with(AssertionKind::Resolve, &overrides),
            "with the stated skip the set's Resolve row is not driven"
        );
        assert!(vectors[0].should_drive_with(AssertionKind::EndState, &overrides));
        let message = panic_text(|| drive_end_state(&vectors, &overrides));
        assert!(
            message.contains(&set.id())
                && message.contains("update/02")
                && message.contains("Resolve row is not driven"),
            "got: {message}"
        );
    }

    /// A negative-set resolve output expecting `INVALID_DID_UPDATE`.
    fn keyed_invalid_update_output() -> serde_json::Value {
        serde_json::json!({
            "didDocument": null,
            "didDocumentMetadata": {},
            "didResolutionMetadata": { "error": "INVALID_DID_UPDATE" },
        })
    }

    /// A negative k1 set whose update/01 adds `#key-1` to `verificationMethod`
    /// only, and whose update/02 is hand-signed with the extra key under
    /// `#key-1`, a method the document holds but does not authorize for
    /// capabilityInvocation.
    fn keyed_k1_unauthorized_method_set() -> KeyedSet {
        use crate::key::PublicKeyExt as _;
        let (did, genesis) = keyed_k1_genesis();
        let d = did.encode();
        let initial_key = format!("{d}#initialKey");
        let key_1 = format!("{d}#key-1");
        let add_key = serde_json::json!([{
            "op": "add",
            "path": "/verificationMethod/-",
            "value": {
                "id": key_1,
                "type": "Multikey",
                "controller": d,
                "publicKeyMultibase": keyed_public(KEYED_EXTRA_SECRET).to_multikey(),
            },
        }]);
        let (in1, out1, v2) = keyed_step(&genesis, add_key, 2, &initial_key, KEYED_GENESIS_SECRET);
        let patch = didcomm_patch();
        let signed = keyed_hand_signed_update(&v2, &patch, 3, &key_1, KEYED_EXTRA_SECRET);
        let in2 = keyed_step_input(&v2, &patch, 3, &key_1, KEYED_EXTRA_SECRET);
        keyed_k1_set(
            "qunauthorized",
            &did,
            true,
            vec![
                (in1, out1),
                (in2, serde_json::json!({ "signedUpdate": signed })),
            ],
            keyed_invalid_update_output(),
        )
    }

    /// A k1 set whose one update names `#unknown`, a method the document does
    /// not define, hand-signed with the genesis key.
    fn keyed_k1_unknown_method_set(resolve_output: serde_json::Value) -> KeyedSet {
        let (did, genesis) = keyed_k1_genesis();
        let unknown = format!("{}#unknown", did.encode());
        let patch = didcomm_patch();
        let signed = keyed_hand_signed_update(&genesis, &patch, 2, &unknown, KEYED_GENESIS_SECRET);
        let input = keyed_step_input(&genesis, &patch, 2, &unknown, KEYED_GENESIS_SECRET);
        keyed_k1_set(
            "qunknown",
            &did,
            false,
            vec![(input, serde_json::json!({ "signedUpdate": signed }))],
            resolve_output,
        )
    }

    /// A step signed by a declared key under a method the document holds but
    /// does not authorize is accepted: the key is still the method's.
    #[test]
    fn genesis_key_driver_ties_a_key_to_a_non_invoking_method() {
        let suite = keyed_suite("gk-unauthorized");
        let set = keyed_k1_unauthorized_method_set();
        suite.write(&set);
        let vectors = suite.vectors();
        assert!(
            vectors[0].is_negative(),
            "the set expects the resolve to fail"
        );
        drive_genesis_key(&vectors, &[]);
    }

    /// A step naming a method the document does not define is accepted in a
    /// set expecting INVALID_DID_UPDATE and fails, naming the step and the
    /// method, in a positive one and in a negative set expecting another code.
    #[test]
    fn genesis_key_driver_accepts_an_undefined_method_only_in_a_negative_set() {
        let suite = keyed_suite("gk-unknown-negative");
        let set = keyed_k1_unknown_method_set(keyed_invalid_update_output());
        suite.write(&set);
        drive_genesis_key(&suite.vectors(), &[]);

        let (_, genesis) = keyed_k1_genesis();
        let suite = keyed_suite("gk-unknown-positive");
        let set = keyed_k1_unknown_method_set(keyed_resolved(&genesis, 1, false));
        suite.write(&set);
        let vectors = suite.vectors();
        let message = panic_text(|| drive_genesis_key(&vectors, &[]));
        assert!(
            message.contains(&set.id())
                && message.contains("update/01")
                && message.contains("#unknown")
                && message.contains("names no method"),
            "got: {message}"
        );

        let suite = keyed_suite("gk-unknown-other-code");
        let set = keyed_k1_unknown_method_set(serde_json::json!({
            "didDocument": null,
            "didDocumentMetadata": {},
            "didResolutionMetadata": { "error": "INVALID_DID" },
        }));
        suite.write(&set);
        let vectors = suite.vectors();
        let message = panic_text(|| drive_genesis_key(&vectors, &[]));
        assert!(
            message.contains(&set.id())
                && message.contains("update/01")
                && message.contains("names no method")
                && message.contains("INVALID_DID_UPDATE"),
            "got: {message}"
        );
    }

    /// RESOLVE driver: for EVERY vector discovered under `test-suite/` at
    /// runtime, validate the `resolve/output.json` metadata whitelist, and for
    /// the rows the ledger expects driven, drive the FSM to its terminal state
    /// and assert the resolved `didDocument` equals
    /// `resolve/output.json.didDocument`.
    ///
    /// A genesis-era row is driven with empty beacon responses. A PAST-GENESIS
    /// row is driven from this repository's captured chain snapshot for that
    /// vector (`fixtures/chain/`), served round by round through
    /// [`drive_to_resolved_from_capture`]. Both are the same assertion kind and
    /// the same claim — "this vector resolves to its expected output"; where the
    /// beacon transactions came from is a driver detail, not a second kind of
    /// coverage.
    ///
    /// TWO SCOPES, deliberately different. WELL-FORMEDNESS checks run for every
    /// discovered vector, driven or not — a schema drift anywhere in the suite
    /// is worth catching, and no maintainer decision could make a malformed
    /// fixture acceptable. POLICY checks — the ones a maintainer might
    /// legitimately want to record as a classified skip — sit BELOW the drive
    /// gate, so a `SKIP_OVERRIDES` entry can reach them. The `versionId`
    /// encoding pin is the concrete case: placed above the gate, an upstream
    /// vector on a new network carrying the known encoding defect would turn the
    /// suite red with no way to record it as a skipped row, leaving only two
    /// remedies (edit driver code, or edit the upstream fixture) for exactly the
    /// situation the escape hatch exists for.
    ///
    /// Only the full FSM drive is reconciled as this vector's `resolve` row:
    /// `observed` is filled after the drive, and `reconcile_driven` compares it
    /// with the ledger's expectation for `AssertionKind::Resolve`. The rows that
    /// are NOT driven are enumerated by the vector ledger as
    /// skipped-with-reason (only a hand-written `SKIP_OVERRIDES` entry skips a
    /// resolve row); its summary table is the place to read the coverage story,
    /// not a narrative in this comment.
    ///
    /// Observation-dependent metadata is whitelisted: `deactivated` is asserted
    /// BY VALUE against the vector's stated flag on a driven row; `updated` and
    /// `created` are environment-derived and drift, so they are asserted only by
    /// presence/type when present, NEVER by literal value. `confirmations` stays
    /// type-only in the whitelist that runs for EVERY discovered vector, and is
    /// additionally asserted on a driven ON-CHAIN row: as AT LEAST the vector's
    /// stated number, which every replayed positive pair must state. It is a
    /// fixed input rather than a
    /// drifting observation because the captured tip is pinned into the
    /// resolution options. `versionId` is READ by discovery through the strict
    /// string reader `metadata_version_id`, which refuses a JSON number by
    /// path, and on a driven row the resolved value is COMPARED against the
    /// vector's recorded string. The crate's own emit-a-string /
    /// reject-a-number contract is pinned by the fixture-independent
    /// `DocumentMetadata` round-trip test in `document.rs`.
    ///
    /// A main pair that records an error asserts its CODE, mapped through
    /// `ERROR_CODE_DIVERGENCES`, or, for a scenario in `OUTCOME_DIVERGENCES`,
    /// the resolve the specification requires. Resolution options are assembled in one place,
    /// [`case_options`], for the main pair and every `resolve/NN/` case alike.
    #[test]
    fn op_vectors_resolve_matches_output() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        drive_resolve_with(&vectors, SKIP_OVERRIDES, &DIVERGENCES);
        assert_divergences_used(&vectors);
    }

    /// RESOLVE-OPTION driver over the checked-out suite: every `resolve/NN/`
    /// case the ledger expects driven, one row per case
    /// ([`drive_resolve_options_with`]).
    #[test]
    fn op_vectors_resolve_cases_match_output() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        drive_resolve_options_with(&vectors, SKIP_OVERRIDES, &DIVERGENCES);
        assert_divergences_used(&vectors);
    }

    /// Every `ERROR_CODE_DIVERGENCES` and `OUTCOME_DIVERGENCES` entry is used
    /// by a driven negative row of the checked-out suite, so an entry cannot
    /// outlive the vector it excused.
    fn assert_divergences_used(vectors: &[Vector]) {
        let unused = unused_divergences(vectors, SKIP_OVERRIDES, DIVERGENCES.codes);
        assert!(
            unused.is_empty(),
            "unused ERROR_CODE_DIVERGENCES entries:\n{}",
            unused.join("\n")
        );
        let unused = unused_outcome_divergences(vectors, SKIP_OVERRIDES, DIVERGENCES.outcomes);
        assert!(
            unused.is_empty(),
            "unused OUTCOME_DIVERGENCES entries:\n{}",
            unused.join("\n")
        );
    }

    /// The `versionTime` a replay probe resolves at: one second before the
    /// earliest `mediantime` among the blocks confirming the capture's
    /// announcements, which is inside the walk's reach but before its first
    /// update.
    ///
    /// **Panics** naming the set and the block when the capture holds no
    /// `/block/{hash}` body for one of its announcements: the capture tool
    /// records every announcement's block, so a missing one is a defective
    /// capture, not a probe to skip.
    fn version_time_probe_bound(f: &ChainFixture, id: &str) -> VersionTime {
        match f.earliest_signal_mediantime() {
            Ok(earliest) => version_time_at(earliest - 1),
            Err(missing) => panic!(
                "{id}: the versionTime probe compares against block mediantimes and the \
                 capture holds no `/block/{missing}` body; re-run capture to record the \
                 announcements' blocks"
            ),
        }
    }

    /// A resolved document as comparable JSON.
    ///
    /// One function so the terminal document, the genesis reference and the
    /// versionTime probe are all compared on the same footing — two of those
    /// comparisons are between documents this suite produced, and a difference
    /// in how they were rendered would read as a difference in what was
    /// resolved.
    fn resolved_document_json(document: &Document, id: &str) -> serde_json::Value {
        serde_json::from_str(
            &serde_json::to_string(document.as_ref())
                .unwrap_or_else(|e| panic!("{id}: the resolved document must serialize: {e}")),
        )
        .unwrap_or_else(|e| panic!("{id}: the resolved document must round-trip: {e}"))
    }

    /// The code and detail an error carries: the code's wire name, e.g.
    /// `NOT_FOUND`, and the problem-details `detail`.
    ///
    /// An `INTERNAL_ERROR` is a failure of the harness or the driver (a driver
    /// precondition), not an answer the specification defines for the DID, so
    /// it panics rather than being compared against an expected code. No
    /// vector expects `INTERNAL_ERROR`; one that does needs this harness to
    /// compare the code instead.
    ///
    /// Beside the code, the problem-details `detail`: the cause, in this
    /// crate's words. `Display` is not the cause: it is the error's own detail
    /// only, without the cause chain the wire `detail` carries.
    fn emitted_code_and_detail(err: &Btcr2Error, ctx: &str) -> (String, String) {
        if err.code() == ErrorCode::InternalError {
            let err = err.rendered_detail();
            panic!(
                "{ctx}: `{err}` is a driver error, not a spec error code (INTERNAL_ERROR); \
                 a vector that expects INTERNAL_ERROR needs this harness to compare the \
                 code instead of panicking"
            );
        }
        let details = err.problem_details();
        let detail = details["detail"].as_str().unwrap_or_else(|| {
            panic!("{ctx}: the problem details of `{err}` carry no string `detail`: {details}")
        });
        (err.code().name().to_string(), detail.to_string())
    }

    /// The rejection-cause check of a negative set's main Resolve pair.
    ///
    /// A set with an entry in `table` must be rejected with a detail that
    /// contains every one of the entry's cause substrings. Every live negative
    /// set has an entry, enforced by `negative_set_table_matches_the_corpus`;
    /// an entry whose cause list is empty is one whose Resolve row is not
    /// driven. Only synthetic corpora and keyed suites have no entry, and they
    /// are held to their code alone. The mismatches are collected and reported together by [`CauseCheck::finish`],
    /// so a wrong entry names every set it touches, on every network.
    struct CauseCheck<'t> {
        table: &'t [NegativeSetExpectation],
        mismatches: Vec<String>,
    }

    impl<'t> CauseCheck<'t> {
        fn new(table: &'t [NegativeSetExpectation]) -> Self {
            Self {
                table,
                mismatches: Vec::new(),
            }
        }

        fn check(&mut self, vector: &Vector, ctx: &str, detail: &str) {
            let Some(entry) = negative_set_expectation(self.table, vector) else {
                return;
            };
            for want in entry.cause {
                if !detail.contains(want) {
                    self.mismatches.push(format!(
                        "{ctx} ({}): the rejection cause must contain {want:?}, got detail \
                         {detail:?}",
                        entry.scenario
                    ));
                }
            }
        }

        fn finish(self) {
            assert!(
                self.mismatches.is_empty(),
                "{} rejection(s) differ from their scenario's cause:\n{}",
                self.mismatches.len(),
                self.mismatches.join("\n")
            );
        }
    }

    /// The chain snapshot a set's resolves replay, or `None` for a set resolved
    /// with no signals fed.
    ///
    /// A set replays a capture exactly when it carries `signals.json`, even for
    /// a genesis-state case: `confirmations: 0` needs the recorded tip. Before
    /// anything is driven, the announcements that capture serves must equal
    /// `signals.json` exactly ([`signals_match`]), so a replay can never pass on
    /// a chain other than the one the set records. A set without `signals.json`
    /// records no chain and is resolved with no signals fed.
    fn replay_fixture(vector: &Vector) -> Option<ChainFixture> {
        let id = &vector.id;
        let signals = vector.signals.as_ref()?;
        let fixture = read_chain_fixture_in(&vector.corpus.chain, id);
        signals_match(&signals.entries, &fixture_announcements(&fixture)).unwrap_or_else(|e| {
            panic!(
                "{id}: signals.json and the replayed chain disagree — {e}. Re-capture \
                     the set rather than editing either file"
            )
        });
        Some(fixture)
    }

    /// The resolution options a resolve input asks for: its
    /// `resolutionOptions.sidecar` verbatim, its target condition (`versionId`,
    /// `versionTime`) and `minConf`, and the replay tip.
    ///
    /// ONE assembly for every vector shape and every case. For the main pair
    /// it builds the same options `chain_capture::capture::resolution_options_for`
    /// builds: the capture tool refuses a main input that carries `versionId`,
    /// `versionTime` or `minConf`, so on every main pair it captures those three
    /// are absent here too, and only the sidecar and the tip remain. The
    /// `resolve/NN/` cases carry them; those are replayed, never captured.
    /// `SidecarData::from_json_value` always builds `update_lookup_table` and
    /// sets `genesis_document` from the wire `genesisDocument` field;
    /// `external_genesis` bridges that into the initial document itself
    /// (`document.rs`'s `resolve_external_bridges_genesis_document_from_serde_path`
    /// proves it, and `SidecarData::initial_document` is documented there as
    /// the legacy in-memory shortcut). The capture tool assembles options
    /// exactly this way, and capture and replay MUST match — otherwise the
    /// refuse-to-write gate can bless a fixture this suite then fails on.
    ///
    /// Do NOT reintroduce an `IntermediateDocument` branch for `x1` vectors.
    /// `other.json.genesisDocument` exists for every external vector and is
    /// byte-identical where both are present, but reading it would hand the
    /// resolver a genesis document the vector intends to be fetched from
    /// content-addressed storage — asserting resolve logic while silently
    /// bypassing the delivery mechanism and leaving no row to mark the gap.
    ///
    /// Some vectors omit `resolutionOptions.sidecar` entirely: a resolve with
    /// nothing supplied out of band. Indexing yields `Value::Null`, which does
    /// not deserialize, so an absent sidecar is normalized to `{}` — the same
    /// empty `SidecarData`. That is a normalization of the INPUT VALUE, not a
    /// second assembly, and the capture tool reads an absent sidecar as `{}`
    /// too. A replayed set always records its signals ([`replay_fixture`]), so
    /// the gate is the signals record, not the sidecar: an empty sidecar is not
    /// vacuous, and a set whose update is withheld on purpose ships none.
    ///
    /// Pinning the replay tip is what makes `confirmations` a fixed input
    /// rather than a moving observation. With no capture the tip is
    /// [`TEST_CHAIN_TIP`]; that path compares no `confirmations`.
    fn case_options(
        input: &serde_json::Value,
        fixture: Option<&ChainFixture>,
        ctx: &str,
    ) -> ResolutionOptions {
        let requested = &input["resolutionOptions"];
        let sidecar_json = requested["sidecar"].clone();
        let sidecar_json = if sidecar_json.is_null() {
            serde_json::json!({})
        } else {
            sidecar_json
        };
        let sidecar = SidecarData::from_json_value(sidecar_json)
            .unwrap_or_else(|e| panic!("{ctx}: resolutionOptions.sidecar must parse: {e}"));

        let version_id = (!requested["versionId"].is_null()).then(|| {
            let raw = field_str(input, "resolutionOptions.versionId", ctx);
            raw.parse::<VersionId>().unwrap_or_else(|e| {
                panic!("{ctx}: resolutionOptions.versionId {raw:?} is not a versionId: {e}")
            })
        });
        let version_time = (!requested["versionTime"].is_null()).then(|| {
            let raw = field_str(input, "resolutionOptions.versionTime", ctx);
            raw.parse::<VersionTime>().unwrap_or_else(|e| {
                panic!("{ctx}: resolutionOptions.versionTime {raw:?} is not a versionTime: {e}")
            })
        });
        let min_conf = (!requested["minConf"].is_null()).then(|| {
            let raw = field_u64(input, "resolutionOptions.minConf", ctx);
            MinConf::try_from(raw).unwrap_or_else(|e| {
                panic!("{ctx}: resolutionOptions.minConf {raw} is not a minConf: {e}")
            })
        });

        ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(fixture.map_or(TEST_CHAIN_TIP, |f| f.tip_height)),
            version_id,
            version_time,
            min_conf,
            ..test_options()
        }
    }

    /// [`resolve_with_no_signals_from`] surfacing a walk error instead of
    /// panicking, for a case that expects one. The content round is answered
    /// from `store`: a replayed vector's genesis document may be fetched by
    /// hash, and an empty store answers it not available.
    fn try_resolve_with_no_signals_from(
        resolver: Resolver,
        store: &CasStore,
    ) -> Result<ResolutionResult, Btcr2Error> {
        // An x1 DID whose sidecar has no genesis document asks for it first.
        // Only the requested hashes are answered: an unrequested one is a
        // driver error.
        let first = match resolver.resolve()? {
            ResolverState::ContentRequests(waiting, hashes) => {
                waiting.process_content(store.answer(&hashes)).resolve()?
            }
            other => other,
        };
        let next_state = match first {
            ResolverState::Requests(next_state, _beacons) => next_state,
            // A genesis document with no beacon service has no signal to ask
            // for: the resolve ends at version 1 without a request.
            ResolverState::Resolved(result) => return Ok(result),
            _ => panic!("expected Requests from Init step"),
        };
        match next_state.process_responses(HashMap::new()).resolve()? {
            ResolverState::Resolved(result) => Ok(result),
            ResolverState::Requests(..) => panic!("expected Resolved with no signals"),
            ResolverState::BlockRequests(..) => {
                panic!("unexpected block request: no signal was fed, so no update applied")
            }
            ResolverState::ContentRequests(..) => {
                panic!("unexpected content request: no signal was fed, so no update is missing")
            }
        }
    }

    /// Hold a row whose vector records `code` to the resolve outcome
    /// divergence `d` requires: the resolve succeeds at `d.version_id`, not
    /// deactivated, and the resolved document's JSON Document Hash equals the
    /// vector's last update's `signedUpdate.targetHash`
    /// ([`outcome_target_hash`]). Anything else fails the row naming the
    /// divergence.
    fn check_outcome_divergence(
        vector: &Vector,
        ctx: &str,
        code: &str,
        d: &OutcomeDivergence,
        result: Result<ResolutionResult, (String, String)>,
    ) {
        let what = format!(
            "{ctx}: the vector records {code}, but {} (outcome divergence {}) requires the \
             resolve at versionId {}",
            d.issue, d.scenario, d.version_id
        );
        let resolved = result
            .unwrap_or_else(|(emitted, detail)| panic!("{what}; got error {emitted}: {detail}"));
        let version = resolved.document_metadata.version_id.get();
        assert!(
            version == d.version_id,
            "{what}; the resolve ended at versionId {version}"
        );
        assert!(
            !resolved.document_metadata.deactivated,
            "{what}, not deactivated; the resolved document is deactivated"
        );
        let target = outcome_target_hash(vector).unwrap_or_else(|e| panic!("{what}; {e}"));
        let resolved_hash = crate::jcs::hash(&resolved_document_json(&resolved.document, ctx))
            .unwrap_or_else(|e| panic!("{ctx}: the resolved document hashes: {e}"));
        assert!(
            resolved_hash == target,
            "{what}, to the document the last update commits to; the resolved document's \
             JSON Document Hash is {}, the last update's targetHash is {}",
            hash_b64(&resolved_hash),
            hash_b64(&target)
        );
    }

    /// Drive one resolve pair — the main `resolve/` pair or one `resolve/NN/`
    /// case — and assert its expected outcome. Returns the resolved
    /// `confirmations` (`None` for an expected error), so a caller can assert
    /// more strictly than the corpus rule does.
    ///
    /// Content the resolver asks for by hash (a genesis document, an update, a
    /// CAS Announcement) is answered from `store`, the set's network's fixture
    /// store ([`read_cas_store`]), one requested hash at a time; a hash the
    /// store lacks is not available.
    ///
    /// AN EXPECTED ERROR asserts the CODE: the error code's wire name must
    /// equal the recorded code mapped through `divergences.codes`
    /// ([`expected_emitted_code`]). An expected error that an entry of
    /// `divergences.outcomes` covers asserts the resolve the specification
    /// requires instead ([`check_outcome_divergence`]). On the main pair of a negative set it also
    /// asserts the CAUSE through `causes` ([`CauseCheck`]): the detail must
    /// carry the scenario's cause substrings, in this crate's own wording. The
    /// recorded `errorMessage` is another implementation's text and is never
    /// compared. A DID that does
    /// not parse is an outcome too (`INVALID_DID` / `METHOD_NOT_SUPPORTED`), as
    /// is an error `Document::resolve` raises before any request
    /// (`INVALID_OPTIONS`).
    ///
    /// A RESOLVED DOCUMENT compares four things. `didDocument` in full, on every
    /// content field and with no masking. `versionId` through
    /// [`version_id_matches`]: as a string when the output encodes it as one.
    /// `deactivated` by value. `confirmations` through
    /// [`replayed_confirmations`]: AT LEAST the recorded number — a recorded
    /// value was taken at the set's recorded tip, and a later tip only adds
    /// confirmations — and EQUAL to the derived count, which pins the block
    /// the resolver counts from: `0` at genesis, where no update was applied,
    /// and past genesis, on a set with `signals.json`, the count the record
    /// gives. A replayed positive pair, main or `resolve/NN/`, must record the
    /// number: one that records none fails by name.
    ///
    /// Observation-dependent `updated` and `created` are never compared by
    /// value.
    fn drive_case(
        vector: &Vector,
        case_dir: &str,
        outcome: &Outcome,
        fixture: Option<&ChainFixture>,
        store: &CasStore,
        divergences: &Divergences,
        causes: &mut CauseCheck,
    ) -> Option<u32> {
        use crate::identifier::Did;

        let id = &vector.id;
        let ctx = format!("{id} {case_dir}");
        let input = vector.fixture(&format!("{case_dir}/input.json"));
        let output = vector.fixture(&format!("{case_dir}/output.json"));

        let result: Result<ResolutionResult, (String, String)> =
            match field_str(&input, "did", &ctx).parse::<Did>() {
                Err(e) => Err(emitted_code_and_detail(&e, &ctx)),
                Ok(did) => match Document::resolve(&did, case_options(&input, fixture, &ctx)) {
                    Err(e) => Err(emitted_code_and_detail(&e, &ctx)),
                    Ok(resolver) => match fixture {
                        Some(f) => {
                            drive_capture_with_store(resolver, f, store, id, CAPTURE_ROUND_BOUND).0
                        }
                        None => try_resolve_with_no_signals_from(resolver, store),
                    }
                    .map_err(|e| emitted_code_and_detail(&e, &ctx)),
                },
            };

        match outcome {
            Outcome::Error { code } => {
                if let Some(d) = outcome_divergence(divergences.outcomes, vector, code) {
                    check_outcome_divergence(vector, &ctx, code, d, result);
                    return None;
                }
                let spec =
                    expected_emitted_code(code, vector.scenario_id.as_deref(), divergences.codes);
                match result {
                    Err((emitted, detail)) => {
                        assert!(
                            emitted == spec,
                            "{ctx}: expected error {code} (emit {spec}), got {emitted}: {detail}"
                        );
                        if case_dir == "resolve" && vector.is_negative() {
                            causes.check(vector, &ctx, &detail);
                        }
                    }
                    Ok(resolved) => panic!(
                        "{ctx}: expected error {code} (emit {spec}), but the resolve succeeded \
                         at versionId {}",
                        resolved.document_metadata.version_id
                    ),
                }
                None
            }
            Outcome::Positive {
                deactivated,
                confirmations,
                ..
            } => {
                // The expected didDocument must parse as a conformant Document.
                // A document with no beacon service and no capabilityInvocation
                // key parses (scenario 05's sets carry `service: []`), so this
                // refuses only a malformed expectation, not a minimal one.
                Document::from_json_string(&output["didDocument"].to_string()).unwrap_or_else(
                    |e| panic!("{ctx}/output.json didDocument must parse as a Document: {e}"),
                );
                let result = result.unwrap_or_else(|(code, detail)| {
                    panic!("{ctx}: expected a resolved document, got error {code}: {detail}")
                });

                // Every content field — id, `@context`, verificationMethod,
                // beacon services and endpoints, the four relationship sets.
                assert_eq!(
                    resolved_document_json(&result.document, &ctx),
                    output["didDocument"],
                    "{ctx}: resolved didDocument content (incl. @context) must equal \
                     output.json didDocument"
                );
                version_id_matches(result.document_metadata.version_id.get(), outcome)
                    .unwrap_or_else(|e| panic!("{ctx}: {e}"));
                assert_eq!(
                    result.document_metadata.deactivated, *deactivated,
                    "{ctx}: resolved deactivated must equal output.json \
                     didDocumentMetadata.deactivated"
                );

                if let Some(f) = fixture {
                    assert!(
                        confirmations.is_some(),
                        "{ctx}: a replayed positive resolve must record \
                         didDocumentMetadata.confirmations"
                    );
                    // At least the recorded value is all the corpus promises,
                    // but it would accept a resolver that anchors its count on
                    // an earlier block than the one announcing the resolved
                    // version, which only ever reports more — and at genesis,
                    // where every set states 0, any count. So the resolver's
                    // own count must also be the derived one.
                    replayed_confirmations(
                        result.document_metadata.confirmations,
                        *confirmations,
                        vector.signals.as_ref(),
                        result.document_metadata.version_id.get(),
                    )
                    .unwrap_or_else(|e| panic!("{ctx}: {e} (replayed at tip {})", f.tip_height));
                }
                Some(result.document_metadata.confirmations)
            }
        }
    }

    /// The RESOLVE driver body (the main `resolve/` pair of every set), over
    /// explicit override and error-code divergence tables so the same code path
    /// can be exercised with a hand-written skip or a local divergence in place.
    ///
    /// WHAT THE PROBES ON AN ON-CHAIN ROW BUY. The terminal assertion says the
    /// resolver ended up at the vector's expected document; on its own it cannot
    /// distinguish a resolver that WALKED the chain from one that landed on the
    /// answer without reading it. Two probes close that, on a replayed main
    /// pair that expects a version past genesis ([`walk_probes_apply`]):
    ///
    /// 1. The genesis reference — the same DID, the same options, resolved with
    ///    no signals fed — must DIFFER from the terminal document. A replay in
    ///    which nothing was applied fails here.
    /// 2. A `versionTime` one second before the earliest announcing block's
    ///    `mediantime` must return version 1 and that same genesis document,
    ///    having issued at least one request against the same capture. It needs
    ///    the capture's `/block/{hash}` bodies, and a capture missing one fails
    ///    naming the block.
    ///
    /// Both probes answer content from the same fixture store as the main
    /// pair, so a set whose genesis document is fetched by hash is probed on
    /// the same bytes.
    ///
    /// THERE IS DELIBERATELY NO `versionId = 1` PROBE here. `VersionId(1)`
    /// scans the genesis beacons and then stops before taking any tuple
    /// (Process Next Update step 1), so it shows the beacons were read but
    /// cannot show that the walk applies anything or stops where asked
    /// mid-history. Mid-walk target conditions are covered
    /// where a set records them, as `resolve/NN/` cases
    /// ([`drive_resolve_options_with`]).
    ///
    /// A negative set's rejection is held to its cause in
    /// [`NEGATIVE_SET_EXPECTATIONS`] as well as to its code
    /// ([`drive_resolve_with_expectations`]).
    fn drive_resolve_with(
        vectors: &[Vector],
        overrides: &[SkipOverride],
        divergences: &Divergences,
    ) {
        drive_resolve_with_expectations(vectors, overrides, divergences, NEGATIVE_SET_EXPECTATIONS);
    }

    /// [`drive_resolve_with`] over an explicit negative-set table, so a wrong
    /// expected cause can be exercised in place.
    fn drive_resolve_with_expectations(
        vectors: &[Vector],
        overrides: &[SkipOverride],
        divergences: &Divergences,
        table: &[NegativeSetExpectation],
    ) {
        drive_resolve_rows_from(vectors, overrides, divergences, table, None);
    }

    /// [`drive_resolve_with_expectations`] over the CAS stores in `stores`,
    /// keyed by network directory, instead of each vector's store read afresh,
    /// so one store per network accumulates every hash the driven rows
    /// request (the main pass and both walk probes). `None` reads each
    /// vector's network store on its own.
    fn drive_resolve_rows_from(
        vectors: &[Vector],
        overrides: &[SkipOverride],
        divergences: &Divergences,
        table: &[NegativeSetExpectation],
        stores: Option<&BTreeMap<String, CasStore>>,
    ) {
        use crate::identifier::Did;

        let mut causes = CauseCheck::new(table);
        let mut observed = BTreeSet::new();
        for vector in vectors {
            let id = &vector.id;

            let input = vector.fixture("resolve/input.json");
            let output = vector.fixture("resolve/output.json");

            // Well-formedness (asserted for every discovered vector, driven or
            // not: no maintainer decision makes a malformed fixture acceptable,
            // so none of these belongs below the drive gate). An expected
            // error has no document and no metadata to whitelist.
            let metadata = &output["didDocumentMetadata"];
            if vector.is_negative() {
                assert!(
                    output["didDocument"].is_null(),
                    "{id}: an expected-error resolve/output.json carries a null didDocument"
                );
            } else {
                assert!(
                    metadata["versionId"].is_string(),
                    "{id}: versionId must be an ASCII string (the specification's encoding)"
                );
                assert!(
                    metadata["deactivated"].is_boolean(),
                    "{id}: deactivated must be a bool"
                );
                if !metadata["confirmations"].is_null() {
                    assert!(
                        metadata["confirmations"].is_number(),
                        "{id}: confirmations must be a number"
                    );
                }
                if !metadata["updated"].is_null() {
                    assert!(
                        metadata["updated"].is_string(),
                        "{id}: updated is observation-dependent — assert TYPE only"
                    );
                }
                if !metadata["created"].is_null() {
                    assert!(
                        metadata["created"].is_string(),
                        "{id}: created is observation-dependent — assert TYPE only"
                    );
                }
            }

            if !vector.should_drive_with(AssertionKind::Resolve, overrides) {
                continue;
            }

            let fixture = replay_fixture(vector);
            let read;
            let store: &CasStore = match stores {
                Some(stores) => stores.get(&vector.network_dir).unwrap_or_else(|| {
                    panic!("{id}: no CAS store was loaded for {}", vector.network_dir)
                }),
                None => {
                    read = read_cas_store(&vector.corpus, &vector.network_dir);
                    &read
                }
            };
            drive_case(
                vector,
                "resolve",
                &vector.outcome,
                fixture.as_ref(),
                store,
                divergences,
                &mut causes,
            );

            if let (Some(f), true) = (&fixture, walk_probes_apply(vector, divergences.outcomes)) {
                let did: Did = field_str(&input, "did", id).parse().unwrap_or_else(|e| {
                    panic!("{id}: resolve/input.json.did must parse as a DID: {e}")
                });

                // The walk changed the document. The genesis reference is an
                // independent producer of the pre-walk state: same DID, same
                // options, no signals fed, so the resolver applies nothing.
                let genesis = resolve_with_no_signals_from(
                    Document::resolve(&did, case_options(&input, Some(f), id)).unwrap_or_else(
                        |e| panic!("{id}: the resolver must accept the vector: {e}"),
                    ),
                    store,
                );
                let genesis_json = resolved_document_json(&genesis.document, id);
                assert_eq!(
                    genesis.document_metadata.version_id.get(),
                    1,
                    "{id}: a resolve with no signals fed is the genesis state"
                );
                // An outcome-divergent set records an error, not a document:
                // its terminal state is the document its last update commits
                // to, compared by JSON Document Hash.
                if vector.is_negative() {
                    let target = outcome_target_hash(vector).unwrap_or_else(|e| panic!("{e}"));
                    let genesis_hash = crate::jcs::hash(&genesis_json)
                        .unwrap_or_else(|e| panic!("{id}: the genesis reference hashes: {e}"));
                    assert_ne!(
                        genesis_hash, target,
                        "{id}: the chain-driven walk must change the document; if genesis \
                         equals the outcome divergence's target the replay proved nothing"
                    );
                } else {
                    assert_ne!(
                        genesis_json, output["didDocument"],
                        "{id}: the chain-driven walk must change the document; if genesis \
                         equals the terminal state the replay proved nothing"
                    );
                }

                // And it stops where asked. One second before the earliest
                // announcing block's mediantime is inside the walk's reach but
                // before its first update, so the bound — which the FSM cannot
                // short-circuit — must hold the answer at genesis.
                let bound = version_time_probe_bound(f, id);
                let options = ResolutionOptions {
                    version_time: Some(bound),
                    ..case_options(&input, Some(f), id)
                };
                let probe_resolver = Document::resolve(&did, options)
                    .unwrap_or_else(|e| panic!("{id}: the resolver must accept the vector: {e}"));
                let (probe, rounds) =
                    drive_capture_with_store(probe_resolver, f, store, id, CAPTURE_ROUND_BOUND);
                let probe = probe.unwrap_or_else(|e| {
                    panic!("{id}: the versionTime probe must resolve off the capture: {e}")
                });
                assert!(
                    !rounds.is_empty(),
                    "{id}: the versionTime probe must READ the chain — a bound that resolved \
                     without issuing a request proves nothing about stopping"
                );
                assert_eq!(
                    probe.document_metadata.version_id.get(),
                    1,
                    "{id}: a versionTime one second before the earliest announcing block's \
                     mediantime ({bound}) must resolve to version 1"
                );
                assert_eq!(
                    resolved_document_json(&probe.document, id),
                    genesis_json,
                    "{id}: a versionTime before the first update must resolve the genesis \
                     document"
                );
            }

            observed.insert(RowKey::set(id.clone()));
        }
        causes.finish();
        reconcile_driven_with(AssertionKind::Resolve, vectors, &observed, overrides);
    }

    /// Whether the two walk probes of [`drive_resolve_with`] apply to a set's
    /// replayed main pair: only when it expects a version past genesis.
    ///
    /// A set with `signals.json` replays its capture even when its main pair
    /// expects version 1 — its signals may sit below the default `minConf` at
    /// the recorded tip, or on a beacon a later update removed. The genesis
    /// reference would then rightly equal the terminal document, and there is
    /// no first update for a `versionTime` probe to stop before. A negative
    /// set expects no version at all, unless an entry of `outcomes` holds it
    /// to the specification's resolve: then the entry's version decides, and
    /// the genesis reference is compared with the entry's target
    /// ([`outcome_target_hash`]).
    fn walk_probes_apply(vector: &Vector, outcomes: &[OutcomeDivergence]) -> bool {
        let version = match &vector.outcome {
            Outcome::Positive { version_id, .. } => Some(*version_id),
            Outcome::Error { code } => {
                outcome_divergence(outcomes, vector, code).map(|d| d.version_id)
            }
        };
        version.is_some_and(|version| version > 1)
    }

    /// RESOLVE-OPTION driver: every `resolve/NN/` case of every set, over
    /// explicit override and error-code divergence tables.
    ///
    /// One row per case, keyed `{id} resolve/{NN}`. A case is driven exactly
    /// like the main pair ([`drive_case`]): the main input's options plus the
    /// case's own `versionId`, `versionTime` or `minConf`, replayed off the
    /// set's capture, with the same comparison rules. A case inherits its
    /// set's skip reasons, so a case of a set the resolver cannot replay is
    /// skipped with the set's reason, not driven.
    fn drive_resolve_options_with(
        vectors: &[Vector],
        overrides: &[SkipOverride],
        divergences: &Divergences,
    ) {
        let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
        let mut observed = BTreeSet::new();
        for vector in vectors {
            let cases: Vec<_> = vector
                .resolve_cases
                .iter()
                .filter(|case| {
                    vector.should_drive_row_with(
                        AssertionKind::ResolveOption,
                        Some(&case.name),
                        overrides,
                    )
                })
                .collect();
            if cases.is_empty() {
                continue;
            }
            let fixture = replay_fixture(vector);
            let store = read_cas_store(&vector.corpus, &vector.network_dir);
            for case in cases {
                drive_case(
                    vector,
                    &format!("resolve/{}", case.name),
                    &case.outcome,
                    fixture.as_ref(),
                    &store,
                    divergences,
                    &mut causes,
                );
                observed.insert(RowKey::case(vector.id.clone(), case.name.clone()));
            }
        }
        causes.finish();
        reconcile_driven_with(AssertionKind::ResolveOption, vectors, &observed, overrides);
    }

    /// The set of the `options` synthetic corpus: the minted four-version
    /// mutinynet chain reshaped into the regenerated layout, with eleven
    /// `resolve/NN/` cases (see `fixtures/layout/README.md`).
    const OPTIONS_SET: &str = "mutinynet/k1/q5pew2jc";

    /// The `options` corpus, discovered. It lives in this repository, so it
    /// never skips: an absent or empty corpus is a failure.
    fn options_vectors() -> Vec<Vector> {
        let vectors = discover_in(&Corpus::synthetic("options"));
        assert_eq!(
            vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
            [OPTIONS_SET],
            "the options corpus holds exactly its one set"
        );
        vectors
    }

    /// Run `f`, which must panic, and return its panic message.
    fn panic_text(f: impl FnOnce()) -> String {
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
            .expect_err("the drive must fail");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    /// The outcome of case `name` of the options set, for mutation.
    fn case_outcome<'a>(vectors: &'a mut [Vector], name: &str) -> &'a mut Outcome {
        &mut vectors[0]
            .resolve_cases
            .iter_mut()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("the options set has a resolve/{name} case"))
            .outcome
    }

    /// The recorded `confirmations` of a positive outcome, for mutation.
    fn recorded_confirmations(outcome: &mut Outcome) -> &mut Option<u64> {
        match outcome {
            Outcome::Positive { confirmations, .. } => confirmations,
            Outcome::Error { code } => panic!("expected a positive outcome, found error {code}"),
        }
    }

    /// The options corpus end to end: derivation, the main resolve pair and all
    /// eleven option cases driven off the replayed minted chain, and the ledger
    /// invariants over the corpus.
    ///
    /// The genesis-key, update-crypto and end-state drivers are not called: the
    /// reshaped set carries no minting secret. That those rows are CLASSIFIED
    /// as driven is asserted here; the drivers themselves run on the checked-out
    /// suite.
    #[test]
    fn synthetic_options_corpus_drives_every_case() {
        let vectors = options_vectors();
        drive_derivation(&vectors, &[]);
        drive_resolve_with(&vectors, &[], &DIVERGENCES);
        drive_resolve_options_with(&vectors, &[], &DIVERGENCES);
        check_ledger_invariants(&vectors, &[]);

        let cases = expected_driven_with(AssertionKind::ResolveOption, &vectors, &[]);
        assert_eq!(
            cases.len(),
            11,
            "one resolve-option row per case: {cases:?}"
        );
        for kind in [
            AssertionKind::Derivation,
            AssertionKind::GenesisKey,
            AssertionKind::Resolve,
            AssertionKind::UpdateCrypto,
            AssertionKind::EndState,
        ] {
            assert!(
                expected_driven_with(kind, &vectors, &[]).contains(&RowKey::set(OPTIONS_SET)),
                "{OPTIONS_SET}: the {kind} row is classified as driven"
            );
        }
    }

    /// Drive the main pair and every positive case of each set and require the
    /// resolved `confirmations` to EQUAL the recorded value. Returns the
    /// `(case, recorded)` pairs checked.
    fn check_exact_confirmations(vectors: &[Vector]) -> Vec<(String, Option<u64>)> {
        let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
        let mut checked = Vec::new();
        for vector in vectors {
            let fixture = replay_fixture(vector);
            let store = read_cas_store(&vector.corpus, &vector.network_dir);
            let pairs = std::iter::once(("resolve".to_string(), &vector.outcome)).chain(
                vector
                    .resolve_cases
                    .iter()
                    .map(|case| (format!("resolve/{}", case.name), &case.outcome)),
            );
            for (case_dir, outcome) in pairs {
                let Outcome::Positive { confirmations, .. } = outcome else {
                    continue;
                };
                let resolved = drive_case(
                    vector,
                    &case_dir,
                    outcome,
                    fixture.as_ref(),
                    &store,
                    &DIVERGENCES,
                    &mut causes,
                )
                .unwrap_or_else(|| {
                    panic!(
                        "{} {case_dir}: a positive outcome reports its confirmations",
                        vector.id
                    )
                });
                confirmations_exact(resolved, *confirmations)
                    .unwrap_or_else(|e| panic!("{} {case_dir}: {e}", vector.id));
                checked.push((case_dir, *confirmations));
            }
        }
        causes.finish();
        checked
    }

    /// On the pinned options set the resolver's `confirmations` EQUAL the
    /// recorded ones, for the main pair and every positive case.
    ///
    /// The corpus rule stays "at least the recorded value", because an upstream
    /// set's recorded tip may lag the tip its capture is replayed at. Here the
    /// replay tip is the recorded tip by construction, and the recorded values
    /// were computed by hand as `tip - height + 1`, so equality is the stronger
    /// and correct check: it also catches a resolver that over-reports, which
    /// `>=` cannot.
    #[test]
    fn synthetic_options_confirmations_are_exact_at_the_pinned_tip() {
        let checked = check_exact_confirmations(&options_vectors());
        let expected: Vec<(String, Option<u64>)> = [
            ("resolve", 6),
            ("resolve/01", 0),
            ("resolve/02", 8),
            ("resolve/03", 7),
            ("resolve/05", 0),
            ("resolve/06", 8),
            ("resolve/07", 7),
            ("resolve/09", 0),
            ("resolve/10", 7),
        ]
        .into_iter()
        .map(|(case, conf)| (case.to_string(), Some(conf)))
        .collect();
        assert_eq!(
            checked, expected,
            "the main pair and every positive case, with the hand-computed confirmations"
        );
    }

    /// The set of the `below-min-conf` synthetic corpus: the options set's
    /// chain copied at an earlier tip, where every signal sits below the
    /// default `minConf` (see `fixtures/layout/README.md`).
    const BELOW_MIN_CONF_SET: &str = "mutinynet/k1/q5pew2jc";

    /// A positive set with `signals.json` whose main pair expects version 1
    /// replays its capture, and its Resolve row passes: the walk probes, which
    /// need a version past genesis, do not run on it.
    #[test]
    fn synthetic_signals_below_min_conf_resolve_at_genesis() {
        let vectors = discover_in(&Corpus::synthetic("below-min-conf"));
        assert_eq!(
            vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
            [BELOW_MIN_CONF_SET],
            "the below-min-conf corpus holds exactly its one set"
        );
        let vector = &vectors[0];
        assert!(!vector.is_negative() && vector.signals.is_some());
        assert_eq!(vector.expected_version_id(), Some(1));
        assert!(
            replay_fixture(vector).is_some(),
            "a set with signals.json replays its capture even at genesis"
        );
        drive_resolve_with(&vectors, &[], &DIVERGENCES);
        check_ledger_invariants(&vectors, &[]);
    }

    /// The walk probes run on a set expecting a version past genesis and on no
    /// other: not at genesis, and not on an expected error.
    #[test]
    fn walk_probes_apply_only_past_genesis() {
        assert!(walk_probes_apply(&options_vectors()[0], &[]));
        assert!(!walk_probes_apply(
            &discover_in(&Corpus::synthetic("below-min-conf"))[0],
            &[]
        ));
        assert!(!walk_probes_apply(&fork_vectors("withheld")[0], &[]));
    }

    /// An expected error held to the specification's resolve by an outcome
    /// divergence gets the walk probes when the divergence's version is past
    /// genesis: not at version 1, not for a divergence of another code, and
    /// not without the table.
    #[test]
    fn walk_probes_apply_to_an_outcome_divergent_vector_past_genesis() {
        const fn table(vector_code: &'static str, version_id: u64) -> [OutcomeDivergence; 1] {
            [OutcomeDivergence {
                scenario: "reshaped-withheld-update",
                vector_code,
                version_id,
                issue: "synthetic",
            }]
        }
        let withheld = &fork_vectors("withheld")[0];
        assert_eq!(
            withheld.outcome,
            Outcome::Error {
                code: "MISSING_UPDATE_DATA".into()
            }
        );
        assert!(walk_probes_apply(
            withheld,
            &table("MISSING_UPDATE_DATA", 2)
        ));
        assert!(!walk_probes_apply(
            withheld,
            &table("MISSING_UPDATE_DATA", 1)
        ));
        assert!(!walk_probes_apply(withheld, &table("NOT_FOUND", 2)));
        assert!(!walk_probes_apply(withheld, &[]));
    }

    /// A code divergence table with no outcome divergence.
    const fn codes_only(codes: &'static [CodeDivergence]) -> Divergences {
        Divergences {
            codes,
            outcomes: &[],
        }
    }

    /// The scenario id of the options set.
    const OPTIONS_SCENARIO: &str = "reshaped-clean-rotating-beacons";

    /// One outcome divergence for the options set's scenario, recording
    /// `INVALID_DID_UPDATE`, resolving at `version_id`.
    const fn options_outcome(version_id: u64) -> [OutcomeDivergence; 1] {
        [OutcomeDivergence {
            scenario: OPTIONS_SCENARIO,
            vector_code: "INVALID_DID_UPDATE",
            version_id,
            issue: "synthetic",
        }]
    }

    /// Drive row `case_dir` of `vector` as if it recorded
    /// `INVALID_DID_UPDATE`, under `outcomes` and no code divergence.
    fn drive_as_invalid_update(
        vector: &Vector,
        case_dir: &str,
        outcomes: &'static [OutcomeDivergence],
    ) {
        let divergences = Divergences {
            codes: &[],
            outcomes,
        };
        let fixture = replay_fixture(vector);
        let store = read_cas_store(&vector.corpus, &vector.network_dir);
        let mut causes = CauseCheck::new(&[]);
        let outcome = Outcome::Error {
            code: "INVALID_DID_UPDATE".into(),
        };
        let confirmations = drive_case(
            vector,
            case_dir,
            &outcome,
            fixture.as_ref(),
            &store,
            &divergences,
            &mut causes,
        );
        assert_eq!(
            confirmations, None,
            "an expected error reports no confirmations"
        );
        causes.finish();
    }

    /// An outcome divergence holds a row that records an error to the resolve
    /// the specification requires: the version it names, not deactivated, and
    /// the document the vector's last update commits to.
    ///
    /// The options set is cut to its first update (version 2) and its
    /// `resolve/02` case (`versionId` 2) is driven as if it recorded
    /// `INVALID_DID_UPDATE`: it passes at version 2. Each departure fails the
    /// row naming the divergence: another version, a last update committing
    /// to another document (the layout cut at version 3), a deactivated
    /// resolve (the main pair at version 4) and an error (`resolve/04`,
    /// `versionId` 9). Without a matching entry the same row is held to its
    /// recorded code and fails because the resolve succeeded.
    #[test]
    fn an_outcome_divergence_requires_the_specified_resolve() {
        const AT_2: [OutcomeDivergence; 1] = options_outcome(2);
        const AT_3: [OutcomeDivergence; 1] = options_outcome(3);
        const AT_4: [OutcomeDivergence; 1] = options_outcome(4);
        const AT_9: [OutcomeDivergence; 1] = options_outcome(9);
        const OTHER_CODE: &[OutcomeDivergence] = &[OutcomeDivergence {
            scenario: OPTIONS_SCENARIO,
            vector_code: "NOT_FOUND",
            version_id: 2,
            issue: "synthetic",
        }];

        let full = options_vectors().remove(0);
        assert_eq!(full.scenario_id.as_deref(), Some(OPTIONS_SCENARIO));
        let mut at_2 = full.clone();
        at_2.update_layout = UpdateLayout::Numbered(vec!["01".into()]);
        let mut at_3 = full.clone();
        at_3.update_layout = UpdateLayout::Numbered(vec!["01".into(), "02".into()]);

        drive_as_invalid_update(&at_2, "resolve/02", &AT_2);
        drive_as_invalid_update(&at_3, "resolve/03", &AT_3);

        let named = "synthetic (outcome divergence reshaped-clean-rotating-beacons) requires \
                     the resolve at versionId";
        for (vector, case_dir, outcomes, want) in [
            (
                &at_2,
                "resolve/02",
                &AT_3,
                "the resolve ended at versionId 2",
            ),
            (
                &at_3,
                "resolve/02",
                &AT_2,
                "to the document the last update commits to",
            ),
            (
                &full,
                "resolve",
                &AT_4,
                "the resolved document is deactivated",
            ),
            (&full, "resolve/04", &AT_9, "got error NOT_FOUND"),
        ] {
            let message = panic_text(|| drive_as_invalid_update(vector, case_dir, outcomes));
            assert!(
                message.contains(case_dir) && message.contains(named) && message.contains(want),
                "{case_dir}: {message}"
            );
        }

        let message = panic_text(|| drive_as_invalid_update(&at_2, "resolve/02", OTHER_CODE));
        assert!(
            message.contains("expected error INVALID_DID_UPDATE")
                && message.contains("but the resolve succeeded at versionId 2"),
            "{message}"
        );
    }

    /// A replayed main input with no `resolutionOptions.sidecar`, as 20 sets of
    /// the regenerated suite ship it.
    fn replayed_input_without_sidecar() -> (serde_json::Value, ChainFixture) {
        let vectors = options_vectors();
        let mut input = vectors[0].fixture("resolve/input.json");
        input["resolutionOptions"]
            .as_object_mut()
            .expect("the main input carries resolutionOptions")
            .remove("sidecar");
        let fixture = read_chain_fixture_in(&vectors[0].corpus.chain, OPTIONS_SET);
        (input, fixture)
    }

    /// A replayed set may omit the sidecar: it reads as `{}`, as the capture
    /// tool reads it, because the set's signals record is the gate.
    #[test]
    fn case_options_reads_an_absent_sidecar_as_empty_when_signals_are_recorded() {
        let (input, fixture) = replayed_input_without_sidecar();
        let options = case_options(&input, Some(&fixture), OPTIONS_SET);
        let sidecar = options
            .sidecar_data
            .expect("the sidecar is always supplied");
        assert!(
            sidecar.updates.is_empty() && sidecar.genesis_document.is_none(),
            "an absent sidecar is the empty one"
        );
        assert_eq!(options.chain_tip_height, Some(fixture.tip_height));
    }

    /// A resolver reporting fewer confirmations than recorded fails the row.
    #[test]
    fn synthetic_options_fewer_confirmations_than_recorded_fail() {
        let mut vectors = options_vectors();
        *recorded_confirmations(&mut vectors[0].outcome) = Some(7);
        let message = panic_text(|| drive_resolve_with(&vectors, &[], &codes_only(&[])));
        assert!(
            message.contains("confirmations") && message.contains('6') && message.contains('7'),
            "the failure names confirmations and both values: {message}"
        );
    }

    /// More confirmations than recorded pass the corpus rule but fail the
    /// exact check on the pinned set: the two rules are genuinely different.
    #[test]
    fn synthetic_options_more_confirmations_than_recorded_fail_only_the_exact_check() {
        let mut vectors = options_vectors();
        *recorded_confirmations(&mut vectors[0].outcome) = Some(5);
        drive_resolve_with(&vectors, &[], &DIVERGENCES);
        let message = panic_text(|| {
            check_exact_confirmations(&vectors);
        });
        assert!(
            message.contains("confirmations") && message.contains('5') && message.contains('6'),
            "the exact check names confirmations and both values: {message}"
        );
    }

    /// The resolver's count must be the one `signals.json` gives, not merely
    /// at least the recorded one: with the record's tip moved one block on,
    /// the resolver's unchanged count still clears the recorded lower bound
    /// but no longer equals the derived count, and the drive fails naming it.
    #[test]
    fn synthetic_options_confirmations_must_equal_the_count_signals_json_gives() {
        let mut vectors = options_vectors();
        vectors[0]
            .signals
            .as_mut()
            .expect("the options set carries signals.json")
            .recorded_tip += 1;
        let message = panic_text(|| drive_resolve_with(&vectors, &[], &DIVERGENCES));
        assert!(
            message.contains(OPTIONS_SET)
                && message.contains("must equal")
                && message.contains("derived from signals.json"),
            "got: {message}"
        );
    }

    /// A positive `resolve/NN` case that records no `confirmations` fails by
    /// name: provenance from the latest signal fits only the main pair, and
    /// case `02` stops at v2, two updates before it.
    #[test]
    fn synthetic_options_case_without_confirmations_fails_by_name() {
        let mut vectors = options_vectors();
        *recorded_confirmations(case_outcome(&mut vectors, "02")) = None;
        let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
        assert!(
            message.contains("resolve/02")
                && message.contains("must record didDocumentMetadata.confirmations"),
            "the failure names the case and the missing member, rather than a \
             provenance mismatch against the wrong block: {message}"
        );
    }

    /// A replayed main pair that records no `confirmations` fails by name, as a
    /// case does: every replayed positive resolve records the number.
    #[test]
    fn synthetic_options_main_pair_without_confirmations_fails_by_name() {
        let mut vectors = options_vectors();
        *recorded_confirmations(&mut vectors[0].outcome) = None;
        let message = panic_text(|| drive_resolve_with(&vectors, &[], &codes_only(&[])));
        assert!(
            message.contains(OPTIONS_SET)
                && message.contains("must record didDocumentMetadata.confirmations"),
            "the failure names the set and the missing member: {message}"
        );
    }

    /// A capture missing the `/block/{hash}` body of one of its announcements
    /// fails the versionTime probe naming the set and the block, rather than
    /// skipping it.
    #[test]
    fn version_time_probe_bound_panics_naming_a_missing_block() {
        let vectors = options_vectors();
        let mut fixture = read_chain_fixture_in(&vectors[0].corpus.chain, OPTIONS_SET);
        version_time_probe_bound(&fixture, OPTIONS_SET);
        let dropped: Vec<String> = std::mem::take(&mut fixture.blocks).into_keys().collect();
        assert!(
            !dropped.is_empty(),
            "the options capture records its announcements' blocks"
        );
        let message = panic_text(|| {
            version_time_probe_bound(&fixture, OPTIONS_SET);
        });
        assert!(
            message.contains(OPTIONS_SET)
                && dropped
                    .iter()
                    .any(|hash| message.contains(&format!("/block/{hash}"))),
            "the failure names the set and the missing block: {message}"
        );
    }

    /// A negative case asserts the code: a recorded code the resolver does not
    /// emit fails, naming both.
    #[test]
    fn synthetic_options_wrong_error_code_fails() {
        let mut vectors = options_vectors();
        *case_outcome(&mut vectors, "04") = Outcome::Error {
            code: "INVALID_DID".to_string(),
        };
        let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
        assert!(
            message.contains("NOT_FOUND") && message.contains("INVALID_DID"),
            "the failure names the emitted and the expected code: {message}"
        );
    }

    /// A recorded code that diverges from the specification passes only
    /// through the divergence table passed in, which then asserts the
    /// specification's code is emitted — and the entry counts as used.
    #[test]
    fn synthetic_options_error_code_maps_through_the_divergence_table() {
        const LOCAL: &[CodeDivergence] = &[CodeDivergence {
            vector_code: "NOT_FOUND_IN_VECTOR",
            spec_code: "NOT_FOUND",
            scenario: None,
            issue: "stands in for an upstream thread",
        }];
        let untouched = options_vectors();
        assert_eq!(
            unused_divergences(&untouched, &[], LOCAL).len(),
            1,
            "no case records the vector code yet, so the entry is unused"
        );

        let mut vectors = options_vectors();
        *case_outcome(&mut vectors, "04") = Outcome::Error {
            code: "NOT_FOUND_IN_VECTOR".to_string(),
        };
        drive_resolve_options_with(&vectors, &[], &codes_only(LOCAL));
        assert!(unused_divergences(&vectors, &[], LOCAL).is_empty());

        let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
        assert!(
            message.contains("NOT_FOUND_IN_VECTOR") && message.contains("got NOT_FOUND"),
            "without the entry the divergent code fails: {message}"
        );
    }

    /// A divergence scoped to a scenario maps a `resolve/NN/` case of a set of
    /// that scenario, which inherits the set's `scenarioId`, and leaves the
    /// same case of a set of another scenario to fail on the vector's code.
    #[test]
    fn synthetic_options_error_code_maps_through_a_scoped_divergence() {
        const SCOPED: &[CodeDivergence] = &[CodeDivergence {
            vector_code: "NOT_FOUND_IN_VECTOR",
            spec_code: "NOT_FOUND",
            scenario: Some("n99-synthetic"),
            issue: "stands in for an upstream thread",
        }];
        let mut vectors = options_vectors();
        *case_outcome(&mut vectors, "04") = Outcome::Error {
            code: "NOT_FOUND_IN_VECTOR".to_string(),
        };

        vectors[0].scenario_id = Some("n99-synthetic".to_string());
        drive_resolve_options_with(&vectors, &[], &codes_only(SCOPED));
        assert!(unused_divergences(&vectors, &[], SCOPED).is_empty());

        vectors[0].scenario_id = Some("n98-synthetic".to_string());
        let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &codes_only(SCOPED)));
        assert!(
            message.contains("NOT_FOUND_IN_VECTOR (emit NOT_FOUND_IN_VECTOR)")
                && message.contains("got NOT_FOUND"),
            "another scenario's case keeps the vector's code: {message}"
        );
        assert_eq!(unused_divergences(&vectors, &[], SCOPED).len(), 1);
    }

    /// A case expecting an error whose resolve succeeds fails, naming the
    /// version it resolved to.
    #[test]
    fn synthetic_options_unexpected_success_fails() {
        let mut vectors = options_vectors();
        *case_outcome(&mut vectors, "02") = Outcome::Error {
            code: "NOT_FOUND".to_string(),
        };
        let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
        assert!(
            message.contains("resolve/02") && message.contains("versionId 2"),
            "{message}"
        );
    }

    /// `versionId` is compared as a string for string-encoded outputs: a
    /// recorded `"02"` does not match a resolved 2.
    #[test]
    fn synthetic_options_version_id_is_compared_as_a_string() {
        let mut vectors = options_vectors();
        match case_outcome(&mut vectors, "02") {
            Outcome::Positive {
                version_id_string, ..
            } => *version_id_string = "02".to_string(),
            Outcome::Error { .. } => panic!("resolve/02 is positive"),
        }
        let message = panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES));
        assert!(message.contains("\"02\""), "{message}");
    }

    /// Every replay first checks the capture against `signals.json`: a file
    /// missing one of the chain's announcements fails both drivers by name.
    #[test]
    fn synthetic_options_signals_json_mismatch_fails_the_drive() {
        let mut vectors = options_vectors();
        vectors[0]
            .signals
            .as_mut()
            .expect("the options set carries signals.json")
            .entries
            .pop();
        for message in [
            panic_text(|| drive_resolve_with(&vectors, &[], &DIVERGENCES)),
            panic_text(|| drive_resolve_options_with(&vectors, &[], &DIVERGENCES)),
        ] {
            assert!(message.contains("signals.json"), "{message}");
        }
    }

    /// A hand-written skip of one option case keeps the options drivers green
    /// and removes exactly that row.
    #[test]
    fn synthetic_options_skip_override_names_one_case() {
        const OVERRIDE: &[SkipOverride] = &[SkipOverride {
            vector: OPTIONS_SET,
            kind: AssertionKind::ResolveOption,
            case: Some("07"),
            reason: "stands in for a hand-written skip",
        }];
        let vectors = options_vectors();
        let driven = expected_driven_with(AssertionKind::ResolveOption, &vectors, OVERRIDE);
        assert_eq!(driven.len(), 10);
        assert!(!driven.contains(&RowKey::case(OPTIONS_SET, "07")));
        drive_resolve_options_with(&vectors, OVERRIDE, &DIVERGENCES);
        check_ledger_invariants(&vectors, OVERRIDE);
    }

    /// The set of the `late-code` and `withheld` synthetic corpora: the minted
    /// regtest late-publishing fork reshaped into the regenerated layout (see
    /// `fixtures/layout/README.md`).
    const FORK_SET: &str = "regtest/k1/qgph42l3";

    /// A negative synthetic corpus, discovered fresh: exactly the fork set.
    fn fork_vectors(corpus: &str) -> Vec<Vector> {
        let vectors = discover_in(&Corpus::synthetic(corpus));
        assert_eq!(
            vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
            [FORK_SET],
            "the {corpus} corpus holds exactly its one set"
        );
        vectors
    }

    /// The late-code set records `LATE_PUBLISHING_ERROR`. Through the
    /// divergence entry its Resolve row is driven off the replayed fork and
    /// asserts the resolver emits `LATE_PUBLISHING`, and the entry counts as
    /// used.
    ///
    /// The genesis-key, update-crypto and end-state drivers are not called on
    /// synthetic corpora: the reshaped sets carry no signing key, and those
    /// rows are driven on the checked-out suite.
    #[test]
    fn synthetic_late_code_asserts_the_specification_code() {
        let vectors = fork_vectors("late-code");
        assert!(vectors[0].is_negative());
        drive_derivation(&vectors, &[]);
        drive_resolve_with(&vectors, &[], &DIVERGENCES);
        check_ledger_invariants(&vectors, &[]);
        let unused = unused_divergences(&vectors, &[], DIVERGENCES.codes);
        assert!(
            !unused
                .iter()
                .any(|row| row.contains("LATE_PUBLISHING_ERROR")),
            "the late-code Resolve row uses the late-publishing entry: {unused:?}"
        );
    }

    /// Without the divergence entry the late-code row fails, naming the
    /// recorded code and the one the resolver emitted: the mapping is
    /// load-bearing, not decorative.
    #[test]
    fn synthetic_late_code_fails_without_its_divergence() {
        let vectors = fork_vectors("late-code");
        let message = panic_text(|| drive_resolve_with(&vectors, &[], &codes_only(&[])));
        assert!(
            message.contains("expected error LATE_PUBLISHING_ERROR")
                && message.contains("got LATE_PUBLISHING"),
            "the failure names both codes: {message}"
        );
    }

    /// On both negative sets the end-state row skips as expected-error, and
    /// nothing else; derivation, genesis-key, update-crypto and resolve stay
    /// classified as driven. The genesis-key and update-crypto rows are
    /// classification only: the set carries no signing key, and those drivers
    /// are not called on synthetic corpora.
    #[test]
    fn synthetic_negative_sets_skip_update_rows_as_expected_error() {
        for corpus in ["late-code", "withheld"] {
            let vectors = fork_vectors(corpus);
            assert_eq!(
                vectors[0].skip_reasons_with(AssertionKind::EndState, &[]),
                BTreeSet::from([SkipReason::ExpectedError]),
                "{corpus}: the end-state row skips as an expected error"
            );
            assert!(
                expected_driven_with(AssertionKind::EndState, &vectors, &[]).is_empty(),
                "{corpus}: no end-state row is driven"
            );
            for kind in [
                AssertionKind::Derivation,
                AssertionKind::GenesisKey,
                AssertionKind::UpdateCrypto,
                AssertionKind::Resolve,
            ] {
                assert!(
                    expected_driven_with(kind, &vectors, &[]).contains(&RowKey::set(FORK_SET)),
                    "{corpus}: the {kind} row is classified as driven"
                );
            }
            assert!(
                expected_driven_with(AssertionKind::ResolveOption, &vectors, &[]).is_empty(),
                "{corpus}: the set has no resolve cases"
            );
        }
    }

    /// The withheld set has the files of a CAS-announced update set — update
    /// steps and a sidecar without `updates` — but its expected error makes it
    /// negative, so it is not read as CAS. Its Resolve row is driven and the
    /// resolver emits `MISSING_UPDATE_DATA` off the replayed fork, with the
    /// production divergence table.
    #[test]
    fn synthetic_withheld_update_is_negative_not_cas() {
        let vectors = fork_vectors("withheld");
        let delivery = vectors[0].delivery;
        assert!(
            delivery.negative,
            "an expected error makes the set negative"
        );
        assert_ne!(
            delivery.announcement,
            Some(AnnouncementDelivery::Cas),
            "a negative set is never read as CAS-announced"
        );
        assert!(
            vectors[0]
                .skip_reasons_with(AssertionKind::Resolve, &[])
                .is_empty(),
            "the withheld Resolve row carries no skip reason"
        );
        drive_derivation(&vectors, &[]);
        drive_resolve_with(&vectors, &[], &DIVERGENCES);
        check_ledger_invariants(&vectors, &[]);

        // The same drive fails if the resolver's code is not the recorded one.
        let mut wrong = fork_vectors("withheld");
        wrong[0].outcome = Outcome::Error {
            code: "LATE_PUBLISHING".to_string(),
        };
        let message = panic_text(|| drive_resolve_with(&wrong, &[], &DIVERGENCES));
        assert!(
            message.contains("got MISSING_UPDATE_DATA"),
            "the failure names the emitted code: {message}"
        );
    }

    /// The set of the `withheld-genesis` synthetic corpus: an external set with
    /// no sidecar `genesisDocument`, expecting `MISSING_GENESIS_DOCUMENT`.
    const WITHHELD_GENESIS_SET: &str = "mutinynet/x1/qh66uy2s";

    /// An external set that withholds its genesis document on purpose has the
    /// files of a CAS-genesis set; only its expected error tells them apart.
    /// Its Resolve row is classified negative, driven with no genesis source,
    /// and asserts the resolver's `MISSING_GENESIS_DOCUMENT` — it is not left
    /// unclassified.
    #[test]
    fn synthetic_withheld_genesis_is_driven_not_unclassified() {
        let vectors = discover_in(&Corpus::synthetic("withheld-genesis"));
        assert_eq!(
            vectors.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
            [WITHHELD_GENESIS_SET],
            "the withheld-genesis corpus holds exactly its one set"
        );
        let vector = &vectors[0];
        assert!(vector.is_negative() && !vector.has_sidecar_genesis_document);
        assert_eq!(vector.delivery.genesis, GenesisDelivery::Sidecar);
        assert!(
            vector.is_drivable(AssertionKind::Resolve)
                && vector
                    .skip_reasons_with(AssertionKind::Resolve, &[])
                    .is_empty(),
            "the Resolve row is drivable and carries no skip reason"
        );
        drive_derivation(&vectors, &[]);
        drive_resolve_with(&vectors, &[], &DIVERGENCES);
        check_ledger_invariants(&vectors, &[]);

        // The drive asserts the code: a different recorded code fails.
        let mut wrong = vectors.clone();
        wrong[0].outcome = Outcome::Error {
            code: "INVALID_DID".to_string(),
        };
        let message = panic_text(|| drive_resolve_with(&wrong, &[], &DIVERGENCES));
        assert!(
            message.contains("got MISSING_GENESIS_DOCUMENT"),
            "the failure names the emitted code: {message}"
        );
    }

    /// A positive external set with no sidecar `genesisDocument` is driven: its
    /// genesis is CAS-delivered, and the driver answers the resolver's request
    /// for it from the network's CAS store. The shapes corpus ships no store,
    /// so driving it fails naming the missing object rather than skipping.
    #[test]
    fn a_positive_external_set_without_a_sidecar_genesis_is_drivable_from_the_cas_store() {
        let shapes = discover_in(&Corpus::synthetic("shapes"));
        let cas_genesis = shapes
            .iter()
            .find(|v| v.id == WITHHELD_GENESIS_SET)
            .expect("the shapes corpus holds the CAS-genesis set");
        assert!(!cas_genesis.is_negative() && !cas_genesis.has_sidecar_genesis_document);
        assert_eq!(cas_genesis.delivery.genesis, GenesisDelivery::Cas);
        assert!(cas_genesis.is_drivable(AssertionKind::Resolve));
        assert!(cas_genesis.is_drivable(AssertionKind::ResolveOption));
        assert!(cas_genesis.should_drive_with(AssertionKind::Resolve, &[]));

        // A missing object is a named failure, never a skip.
        let only = std::slice::from_ref(cas_genesis);
        let message = panic_text(|| drive_resolve_with(only, &[], &DIVERGENCES));
        assert!(
            message.contains(WITHHELD_GENESIS_SET) && message.contains("MISSING_GENESIS_DOCUMENT"),
            "the failure names the set and the resolver's error: {message}"
        );
    }

    /// A divergence entry that no driven negative case records is reported by
    /// the guard: the options corpus records no `LATE_PUBLISHING_ERROR` and
    /// has no set of the n04 scenario, so every live entry is reported.
    #[test]
    fn synthetic_unused_divergence_is_reported() {
        let unused = unused_divergences(&options_vectors(), &[], DIVERGENCES.codes);
        assert_eq!(unused.len(), DIVERGENCES.codes.len(), "{unused:?}");
        for d in DIVERGENCES.codes {
            assert!(
                unused
                    .iter()
                    .any(|row| row.contains(d.vector_code) && row.contains(d.issue)),
                "{} ({}) is reported: {unused:?}",
                d.vector_code,
                d.issue
            );
        }
    }

    /// A hand-written skip of one negative resolve case removes exactly that
    /// row: the drivers and the ledger checks stay green, ten cases stay
    /// driven, and the coverage summary counts the skipped row and prints its
    /// reason.
    #[test]
    fn a_skip_override_on_one_resolve_case_keeps_the_drivers_green() {
        const REASON: &str = "stands in for a hand-written skip of one resolve case";
        const OVERRIDE: &[SkipOverride] = &[SkipOverride {
            vector: OPTIONS_SET,
            kind: AssertionKind::ResolveOption,
            case: Some("04"),
            reason: REASON,
        }];
        let vectors = options_vectors();

        let driven = expected_driven_with(AssertionKind::ResolveOption, &vectors, OVERRIDE);
        assert_eq!(driven.len(), 10, "{driven:?}");
        assert!(!driven.contains(&RowKey::case(OPTIONS_SET, "04")));
        drive_resolve_with(&vectors, OVERRIDE, &DIVERGENCES);
        drive_resolve_options_with(&vectors, OVERRIDE, &DIVERGENCES);
        check_ledger_invariants(&vectors, OVERRIDE);

        let summary = render_summary_with(&vectors, OVERRIDE);
        let row: Vec<&str> = summary
            .lines()
            .find(|line| line.trim_start().starts_with("resolve-option "))
            .unwrap_or_else(|| panic!("the summary has a resolve-option row:\n{summary}"))
            .split_whitespace()
            .collect();
        assert_eq!(row, ["resolve-option", "10", "1"], "{summary}");
        assert!(summary.contains(REASON), "{summary}");
    }

    /// UPDATE driver: for EVERY vector discovered under `test-suite/` that ships
    /// update steps, walk those steps IN ORDER as a chain — flat `update/` and
    /// numbered `update/NN/` alike — driving `Document::construct_signed_update`
    /// at each step and asserting the produced [`Update`]'s content-bound triple
    /// (`sourceHash`, `targetHash`, `targetVersionId`) against that step's
    /// `update/**/output.json.signedUpdate`.
    ///
    /// A CHAIN, NOT N INDEPENDENT SIGNATURE CHECKS. Three linkage assertions
    /// hold the sequence together:
    ///   1. step ordering — step NN's `sourceVersionId` is NN (1-based), so a
    ///      renumbered or reordered walk fails;
    ///   2. hash continuity — step NN's `signedUpdate.sourceHash` equals step
    ///      NN-1's `targetHash`;
    ///   3. document continuity — the document carried forward from step NN-1's
    ///      `apply_update` equals step NN's stated `sourceDocument`.
    ///
    /// What that adds over `apply_update` alone: `apply_update` ends with
    /// `if self.hash() != update.target_hash { return Err(...) }`, so a
    /// successful application already proves the patched document is
    /// equal-by-JCS-hash to that step's stated `targetHash`. It says nothing
    /// about ORDER or CONTINUITY across steps — that is exactly what (1) and (2)
    /// add. Coverage is observed, not declared: `observed.insert` runs once per
    /// vector AFTER its last step, so a chain that aborts part-way can never be
    /// counted as covered, and `reconcile_driven` compares the accumulated set
    /// with the ledger's expectation for `AssertionKind::UpdateCrypto`.
    ///
    /// The chain starts from step 01's `input.sourceDocument`, which already
    /// carries the real DID — not `other.json.genesisDocument`, whose id is the
    /// `did:btcr2:_` placeholder and would need `into_initial` first.
    ///
    /// A STEP OVER A DEACTIVATED SOURCE is not re-derived: this crate refuses
    /// to construct it, and a deactivated DID is terminal, so no resolver
    /// applies it. The refusal is asserted, and the vendor's `signedUpdate` is
    /// checked on its own terms — hashes against `sourceDocument`, proof
    /// verified under the key `sourceDocument` names — by
    /// [`check_update_over_deactivated_source`]. The ordering, hash and
    /// document linkage still hold it to the step before it; nothing carries
    /// past it.
    ///
    /// The raw `proofValue` is NOT byte-compared: BIP340 Schnorr signing here is
    /// deterministic (no-aux-rand), but the suite's vector was produced by a
    /// different signer that may pin `k` differently, so the bytes need not
    /// match. Instead the produced proof is VERIFIED by applying the update back
    /// to the source document (`InitialDocument::apply_update` runs full BIP340
    /// proof verification), and the proof's cryptosuite is asserted structurally.
    #[test]
    fn op_vectors_update_signs_to_expected_hashes() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        drive_update_crypto(&vectors, SKIP_OVERRIDES);
    }

    /// The driver compares each negative set with its table entry: flipping
    /// one entry's expected outcome makes the driver fail on that scenario's
    /// set, naming the set and the scenario. Both directions are exercised, a
    /// passing scenario expected to fail and a failing one expected to pass.
    #[test]
    fn a_flipped_negative_set_expectation_fails_naming_the_set() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        let find = |pred: fn(&UpdateCryptoExpectation) -> bool| {
            NEGATIVE_SET_EXPECTATIONS
                .iter()
                .position(|e| pred(&e.update_crypto))
                .expect("the table holds both outcomes")
        };
        let passing = find(|u| matches!(u, UpdateCryptoExpectation::Passes));
        let failing = find(|u| matches!(u, UpdateCryptoExpectation::FailsAt(_)));

        for (index, flipped_to) in [
            (passing, UpdateCryptoExpectation::FailsAt(&["x"])),
            (failing, UpdateCryptoExpectation::Passes),
        ] {
            let mut flipped = NEGATIVE_SET_EXPECTATIONS.to_vec();
            flipped[index].update_crypto = flipped_to;
            let scenario = flipped[index].scenario;

            let subset: Vec<Vector> = vectors
                .iter()
                .filter(|v| {
                    v.network_dir == "regtest"
                        && v.is_negative()
                        && negative_set_expectation(&flipped, v).map(|e| e.scenario)
                            == Some(scenario)
                })
                .cloned()
                .collect();
            assert_eq!(subset.len(), 1, "{scenario} has one regtest set");

            let message = panic_text(|| drive_update_crypto_with(&subset, &[], &flipped));
            assert!(
                message.contains(&subset[0].id) && message.contains(scenario),
                "{scenario}: the failure names the set and the scenario: {message}"
            );
        }
    }

    /// The Resolve driver compares a negative set's rejection detail with its
    /// scenario's cause, on a set with update steps (n23) and on one without
    /// (n04, the genesis-hash comparison): with the scenario's cause replaced
    /// by text no rejection carries, the driver fails on the regtest set,
    /// naming the set, the scenario and the cause check, although the code
    /// still matches.
    #[test]
    fn a_wrong_expected_cause_fails_naming_the_set() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        for scenario in ["n23", "n04"] {
            let mut wrong = NEGATIVE_SET_EXPECTATIONS.to_vec();
            let at = wrong
                .iter()
                .position(|e| e.scenario == scenario)
                .unwrap_or_else(|| panic!("the table has an {scenario} entry"));
            wrong[at].cause = &["this text is not in any rejection"];

            let subset: Vec<Vector> = vectors
                .iter()
                .filter(|v| {
                    v.network_dir == "regtest"
                        && v.is_negative()
                        && negative_set_expectation(&wrong, v).map(|e| e.scenario) == Some(scenario)
                })
                .cloned()
                .collect();
            assert_eq!(subset.len(), 1, "{scenario} has one regtest set");

            drive_resolve_with_expectations(&subset, &[], &DIVERGENCES, NEGATIVE_SET_EXPECTATIONS);
            let message =
                panic_text(|| drive_resolve_with_expectations(&subset, &[], &DIVERGENCES, &wrong));
            assert!(
                message.contains(&subset[0].id)
                    && message.contains(scenario)
                    && message.contains("rejection cause"),
                "the failure names the set, the scenario and the cause check: {message}"
            );
        }
    }

    /// A negative set with no table entry is refused by name, never passed
    /// silently: here a keyed negative set, which carries no scenario id.
    #[test]
    fn update_crypto_refuses_a_negative_set_without_a_table_entry() {
        let suite = keyed_suite("uc-no-entry");
        let set = keyed_k1_unknown_method_set(keyed_invalid_update_output());
        suite.write(&set);
        let vectors = suite.vectors();
        assert!(vectors[0].is_negative());
        let message = panic_text(|| drive_update_crypto(&vectors, &[]));
        assert!(
            message.contains(&set.id())
                && message.contains("needs a negative-set expectation entry"),
            "got: {message}"
        );
    }

    /// One update step's fixtures plus the update the crate produced from them.
    struct StepFixtures {
        input: serde_json::Value,
        output: serde_json::Value,
        update: Update,
    }

    /// Read one update step's fixtures and drive `construct_signed_update` over
    /// them.
    ///
    /// The update-crypto and end-state drivers both need exactly this sequence —
    /// the two fixture reads, patch deserialization, `targetVersionId` coercion,
    /// verification-method id, secret decoding and the signing call — and the
    /// two copies of it were byte-for-byte identical, so a divergence between
    /// them would have been silent.
    ///
    /// The source document is built straight from the vector's `sourceDocument`
    /// (spec `@context`, no top-level controller), so its JCS hash equals the
    /// vector's `sourceHash` without touching the create-path residuals.
    fn signed_update_for_step(vector: &Vector, step: &str) -> StepFixtures {
        use crate::key::SecretKey;
        use json_patch::Patch;

        let input = vector.fixture(&format!("{step}/input.json"));
        let output = vector.fixture(&format!("{step}/output.json"));

        let ctx = format!("{} {step}", vector.id);
        let source_doc = Document::from_json_string(&input["sourceDocument"].to_string())
            .unwrap_or_else(|e| {
                panic!("{ctx}: input.json.sourceDocument must parse as a Document: {e}")
            });
        let patch: Patch = serde_json::from_value(input["patches"].clone())
            .unwrap_or_else(|e| panic!("{ctx}: input.json.patches must be a JSON Patch: {e}"));
        let target_version_id =
            field_nonzero_version_id(&output, "signedUpdate.targetVersionId", &ctx);
        let vm_id = field_str(&input, "verificationMethodId", &ctx);
        let secret = SecretKey::try_from(field_hex(&input, "signingMaterial", &ctx))
            .unwrap_or_else(|e| {
                panic!("{ctx}: input.json.signingMaterial is not a secret key: {e}")
            });

        let update = source_doc
            .construct_signed_update(patch, target_version_id, vm_id, secret)
            .unwrap_or_else(|e| {
                panic!(
                    "{ctx}: construct_signed_update must succeed for the vector inputs: {}",
                    e.rendered_detail()
                )
            });

        StepFixtures {
            input,
            output,
            update,
        }
    }

    /// Pin an update step's version numbers to its place in the walk: step
    /// `step_index` (zero-based) is update number `step_index + 1`, so its
    /// `sourceVersionId` is `step_index + 1` and its
    /// `signedUpdate.targetVersionId` is one above that.
    ///
    /// Both update drivers run this before anything branches on a version
    /// number. The update the drivers build takes its target version FROM
    /// `signedUpdate.targetVersionId`, so comparing the two afterwards is a
    /// tautology; only the source version ties the target to the chain. With
    /// both pinned, the targets rise by one per step, so any cutoff on them
    /// trims only the end of the walk.
    fn check_step_versions(
        input: &serde_json::Value,
        output: &serde_json::Value,
        step_index: usize,
        ctx: &str,
    ) {
        let source_version = field_version_id(input, "sourceVersionId", ctx);
        assert_eq!(
            source_version,
            step_index as u64 + 1,
            "{ctx}: must be update number {} in the chain",
            step_index + 1
        );
        assert_eq!(
            field_version_id(output, "signedUpdate.targetVersionId", ctx),
            source_version + 1,
            "{ctx}: signedUpdate.targetVersionId must be sourceVersionId + 1"
        );
    }

    /// A JSON Document Hash in the base64url (no padding) form `sourceHash`
    /// and `targetHash` are stored in.
    fn hash_b64(hash: &Sha256Hash) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.as_bytes())
    }

    /// Check an update step whose `sourceDocument` is deactivated, and return
    /// its `output.json`.
    ///
    /// Such a step cannot be re-derived: `construct_signed_update` refuses a
    /// deactivated source, which is this crate's policy (the specification only
    /// requires resolution to stop at a deactivated document). So the refusal
    /// is asserted, and the vendor's `signedUpdate` is checked on its own
    /// terms instead: its `sourceHash` and `targetHash` must be the JSON
    /// Document Hashes of `sourceDocument` before and after the patch, its
    /// patch must be the step's, its proof must name the step's
    /// `verificationMethodId`, and the proof must verify under the key that
    /// method has in `sourceDocument`. The update is never applied.
    fn check_update_over_deactivated_source(vector: &Vector, step: &str) -> serde_json::Value {
        use crate::cryptosuite::CryptoSuite;
        use crate::document::absolutize_did_url;
        use crate::key::SecretKey;
        use crate::zcap::proof::ProofPurpose;
        use json_patch::Patch;

        let input = vector.fixture(&format!("{step}/input.json"));
        let output = vector.fixture(&format!("{step}/output.json"));
        let ctx = format!("{} {step}", vector.id);

        let source_doc = Document::from_json_string(&input["sourceDocument"].to_string())
            .unwrap_or_else(|e| {
                panic!("{ctx}: input.json.sourceDocument must parse as a Document: {e}")
            });
        let patch: Patch = serde_json::from_value(input["patches"].clone())
            .unwrap_or_else(|e| panic!("{ctx}: input.json.patches must be a JSON Patch: {e}"));
        let target_version_id =
            field_nonzero_version_id(&output, "signedUpdate.targetVersionId", &ctx);
        let vm_id = field_str(&input, "verificationMethodId", &ctx);
        let secret = SecretKey::try_from(field_hex(&input, "signingMaterial", &ctx))
            .unwrap_or_else(|e| {
                panic!("{ctx}: input.json.signingMaterial is not a secret key: {e}")
            });

        match source_doc.construct_signed_update(patch.clone(), target_version_id, vm_id, secret) {
            Err(e)
                if e.code() == ErrorCode::InvalidDidUpdate
                    && e.detail().contains("deactivated") => {}
            other => panic!(
                "{ctx}: construct_signed_update must refuse an update over a deactivated \
                 sourceDocument, got {other:?}"
            ),
        }

        let (_, source_hash, target_hash) = source_doc
            .construct_unsigned_update(&patch, target_version_id)
            .unwrap_or_else(|e| panic!("{ctx}: the patch must apply to sourceDocument: {e}"));
        assert_eq!(
            hash_b64(&source_hash),
            field_str(&output, "signedUpdate.sourceHash", &ctx),
            "{ctx}: signedUpdate.sourceHash must be the JSON Document Hash of sourceDocument"
        );
        assert_eq!(
            hash_b64(&target_hash),
            field_str(&output, "signedUpdate.targetHash", &ctx),
            "{ctx}: signedUpdate.targetHash must be the JSON Document Hash of sourceDocument \
             with the patch applied"
        );
        assert_eq!(
            output["signedUpdate"]["patch"], input["patches"],
            "{ctx}: signedUpdate.patch must be the step's patches"
        );

        let vendor = Update::from_json_value(output["signedUpdate"].clone())
            .unwrap_or_else(|e| panic!("{ctx}: signedUpdate must parse as an update: {e}"));
        assert_eq!(
            vendor.proof.inner.verification_method,
            absolutize_did_url(vm_id, &source_doc.fields.id),
            "{ctx}: the proof must name the step's verificationMethodId"
        );
        let key = source_doc
            .fields
            .invoking_public_key(&vendor.proof.inner.verification_method)
            .unwrap_or_else(|e| {
                panic!("{ctx}: the proof's verificationMethod must be an invoking method of sourceDocument: {e}")
            });
        CryptoSuite
            .data_integrity_verify_proof(key, &vendor, &ProofPurpose::CapabilityInvocation)
            .unwrap_or_else(|e| {
                panic!("{ctx}: the signedUpdate proof must verify under the key sourceDocument names: {e}")
            });

        output
    }

    /// The UPDATE-crypto driver body, over an explicit override table so the same
    /// code path can be exercised with a hand-written skip in place. Negative
    /// sets are held to their entry in [`NEGATIVE_SET_EXPECTATIONS`].
    fn drive_update_crypto(vectors: &[Vector], overrides: &[SkipOverride]) {
        drive_update_crypto_with(vectors, overrides, NEGATIVE_SET_EXPECTATIONS);
    }

    /// The update-crypto driver over an explicit negative-set expectation
    /// table.
    ///
    /// A positive set must pass every check of [`update_crypto_set`]. A
    /// negative set must have an entry in `table`, and its outcome must be the
    /// entry's: a `Passes` set must pass, and a `FailsAt` set must fail with a
    /// message carrying every recorded substring. A `NoUpdateSteps` set ships
    /// no update steps, so update-crypto never applies to it; driving one is a
    /// mismatch. Every mismatching set is
    /// collected, and the driver then fails naming each set and its scenario.
    fn drive_update_crypto_with(
        vectors: &[Vector],
        overrides: &[SkipOverride],
        table: &[NegativeSetExpectation],
    ) {
        let mut observed = BTreeSet::new();
        let mut mismatches: Vec<String> = Vec::new();
        for vector in vectors {
            if !vector.should_drive_with(AssertionKind::UpdateCrypto, overrides) {
                continue;
            }
            let id = &vector.id;
            if vector.is_negative() {
                let Some(entry) = negative_set_expectation(table, vector) else {
                    panic!(
                        "{id}: a negative set driven by update-crypto \
                         needs a negative-set expectation entry (scenario {:?})",
                        vector.scenario_id
                    )
                };
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    update_crypto_set(vector)
                }))
                .map_err(|payload| {
                    payload
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                });
                mismatches.extend(update_crypto_mismatch(id, entry, outcome));
            } else {
                update_crypto_set(vector);
            }
            observed.insert(RowKey::set(id.clone()));
        }
        assert!(
            mismatches.is_empty(),
            "{} negative set(s) differ from their expectation entry:\n{}",
            mismatches.len(),
            mismatches.join("\n")
        );
        reconcile_driven_with(AssertionKind::UpdateCrypto, vectors, &observed, overrides);
    }

    /// Whether a negative set's update-crypto outcome differs from its
    /// entry, as the line to report; `None` when it agrees. `outcome` is the
    /// panic text of a failing run, or `Err(None)` when the panic payload is
    /// not text.
    ///
    /// A `NoUpdateSteps` entry never agrees: update-crypto does not apply to
    /// such a set. A `FailsAt` entry with no substrings or a vacuous one (see
    /// [`vacuous_substring`]) never agrees either: it would match almost any
    /// failure, the harness's own included. A payload that is not text cannot be matched against any
    /// entry.
    fn update_crypto_mismatch(
        id: &str,
        entry: &NegativeSetExpectation,
        outcome: Result<(), Option<String>>,
    ) -> Option<String> {
        let scenario = entry.scenario;
        let note = if entry.note.is_empty() {
            String::new()
        } else {
            format!("\n  recorded: {}", entry.note)
        };
        match (entry.update_crypto, outcome) {
            (UpdateCryptoExpectation::NoUpdateSteps, _) => Some(format!(
                "{id} ({scenario}): the entry says the set ships no update steps, but \
                 update-crypto drove it{note}"
            )),
            (UpdateCryptoExpectation::FailsAt(subs), _)
                if subs.is_empty() || subs.iter().any(|s| vacuous_substring(s)) =>
            {
                Some(format!(
                    "{id} ({scenario}): the entry's FailsAt substrings {subs:?} match any \
                     failure, so they cannot pin this one{note}"
                ))
            }
            (_, Err(None)) => Some(format!(
                "{id} ({scenario}): update-crypto panicked with a payload that is not text, so \
                 it cannot be matched against the entry{note}"
            )),
            (UpdateCryptoExpectation::Passes, Ok(())) => None,
            (UpdateCryptoExpectation::Passes, Err(Some(msg))) => Some(format!(
                "{id} ({scenario}): update-crypto must pass for this negative set, but \
                 failed: {msg}{note}"
            )),
            (UpdateCryptoExpectation::FailsAt(subs), Ok(())) => Some(format!(
                "{id} ({scenario}): update-crypto must fail with {subs:?} for this \
                 negative set, but passed{note}"
            )),
            (UpdateCryptoExpectation::FailsAt(subs), Err(Some(msg))) => {
                (!subs.iter().all(|sub| msg.contains(sub))).then(|| {
                    format!(
                        "{id} ({scenario}): update-crypto must fail with {subs:?}, but \
                         failed with: {msg}{note}"
                    )
                })
            }
        }
    }

    /// The comparison of a negative set's update-crypto outcome with its entry
    /// refuses what cannot be matched: a `NoUpdateSteps` entry, a `FailsAt`
    /// entry with no substrings or a vacuous one, and a panic payload that is
    /// not text. A vacuous substring is refused even when the failure carries
    /// it: the refusal comes before any matching. It agrees only when a
    /// `Passes` set passes and a `FailsAt` set fails carrying every substring.
    #[test]
    fn update_crypto_mismatch_refuses_what_cannot_be_matched() {
        const ID: &str = "regtest/k1/qgppexmy";
        fn entry(update_crypto: UpdateCryptoExpectation) -> NegativeSetExpectation {
            NegativeSetExpectation {
                scenario: "n24",
                update_crypto,
                cause: &["x"],
                note: "",
            }
        }
        let fail = |msg: &str| Err(Some(msg.to_string()));
        use UpdateCryptoExpectation::{FailsAt, NoUpdateSteps, Passes};

        assert_eq!(update_crypto_mismatch(ID, &entry(Passes), Ok(())), None);
        assert_eq!(
            update_crypto_mismatch(
                ID,
                &entry(FailsAt(&["update sourceHash", "not Multikey"])),
                fail("a update sourceHash b not Multikey c")
            ),
            None
        );

        let carries_them = "the hash of the key: not Multikey";
        type RunOutcome = Result<(), Option<String>>;
        let refused: [(UpdateCryptoExpectation, RunOutcome, &str); 14] = [
            (
                FailsAt(&["not Multikey"]),
                Err(None),
                "a payload that is not text",
            ),
            (Passes, Err(None), "a payload that is not text"),
            (FailsAt(&[]), fail("anything"), "match any failure"),
            (FailsAt(&[]), Err(None), "match any failure"),
            (FailsAt(&[""]), fail("anything"), "match any failure"),
            (FailsAt(&[" "]), fail(carries_them), "match any failure"),
            (FailsAt(&[":"]), fail(carries_them), "match any failure"),
            (FailsAt(&["hash"]), fail(carries_them), "match any failure"),
            (
                FailsAt(&[" not Multikey"]),
                fail(carries_them),
                "match any failure",
            ),
            (FailsAt(&["not Multikey"]), Ok(()), "but passed"),
            (
                FailsAt(&["not Multikey"]),
                fail("unrelated failure"),
                "but failed with: unrelated failure",
            ),
            (Passes, fail("y"), "must pass for this negative set"),
            (NoUpdateSteps, Ok(()), "ships no update steps"),
            (NoUpdateSteps, fail("y"), "ships no update steps"),
        ];
        for (expectation, outcome, want) in refused {
            let line = update_crypto_mismatch(ID, &entry(expectation), outcome.clone())
                .unwrap_or_else(|| panic!("{expectation:?} with {outcome:?} must be refused"));
            assert!(
                line.contains(ID) && line.contains("(n24)") && line.contains(want),
                "{expectation:?} with {outcome:?}: {line}"
            );
        }
        let line = update_crypto_mismatch(ID, &entry(NoUpdateSteps), Err(None))
            .expect("NoUpdateSteps with an unreadable payload is refused");
        assert!(line.contains("ships no update steps"), "{line}");
    }

    /// Check a step's own `signedUpdate` proof under the key its
    /// `sourceDocument` names. `None` for a step over a deactivated source,
    /// whose proof [`check_update_over_deactivated_source`] already checks.
    fn vendor_proof(vector: &Vector, step: &str) -> Option<Result<(), String>> {
        use crate::cryptosuite::CryptoSuite;
        use crate::zcap::proof::ProofPurpose;

        let input = vector.fixture(&format!("{step}/input.json"));
        if input["sourceDocument"]["deactivated"] == serde_json::Value::Bool(true) {
            return None;
        }
        let output = vector.fixture(&format!("{step}/output.json"));
        let check = || -> Result<(), String> {
            let vendor = Update::from_json_value(output["signedUpdate"].clone())
                .map_err(|e| format!("signedUpdate does not parse as an update: {e}"))?;
            let source_doc = Document::from_json_string(&input["sourceDocument"].to_string())
                .map_err(|e| format!("sourceDocument does not parse: {e}"))?;
            let key = source_doc
                .fields
                .invoking_public_key(&vendor.proof.inner.verification_method)
                .map_err(|e| format!("no invoking key for the proof's verificationMethod: {e}"))?;
            CryptoSuite
                .data_integrity_verify_proof(key, &vendor, &ProofPurpose::CapabilityInvocation)
                .map_err(|e| format!("proof does not verify: {e}"))
        };
        Some(check())
    }

    /// The update-crypto checks over one set, panicking on the first that
    /// fails:
    ///
    /// - every step's own `signedUpdate` proof verifies under the key its
    ///   `sourceDocument` names ([`vendor_proof`]), before anything else, so a
    ///   set that fails a later check still has each signature pinned;
    /// - (a) version linkage: step NN is update number NN and targets the
    ///   next version;
    /// - (b) hash linkage and (c) document linkage to the previous step;
    /// - (f) the proof's cryptosuite;
    /// - (d) the re-derived hashes equal the stated ones, and (e) the
    ///   re-derived proof verifies when the update is applied.
    ///
    /// A step over a deactivated `sourceDocument` is checked by
    /// [`check_update_over_deactivated_source`] instead of being re-derived;
    /// the step linkage checks apply to it like to any other step.
    fn update_crypto_set(vector: &Vector) {
        use crate::document::InitialDocument;

        let to_b64 = hash_b64;
        let id = &vector.id;

        for step in vector.update_layout.step_prefixes() {
            if let Some(Err(e)) = vendor_proof(vector, &step) {
                panic!(
                    "{id} {step}: \
                     the vendor signedUpdate proof must verify under the key its sourceDocument names: {e}"
                )
            }
        }

        let mut previous_target_hash: Option<String> = None;
        let mut carried: Option<InitialDocument> = None;

        for (step_index, step) in vector.update_layout.step_prefixes().iter().enumerate() {
            let input = vector.fixture(&format!("{step}/input.json"));

            // (a) Version linkage: step NN is update number NN, and it
            // targets the next version.
            check_step_versions(
                &input,
                &vector.fixture(&format!("{step}/output.json")),
                step_index,
                &format!("{id} {step}"),
            );

            let (output, update) =
                if input["sourceDocument"]["deactivated"] == serde_json::Value::Bool(true) {
                    (check_update_over_deactivated_source(vector, step), None)
                } else {
                    let StepFixtures { output, update, .. } = signed_update_for_step(vector, step);
                    (output, Some(update))
                };

            let stated_source_hash = field_str(&output, "signedUpdate.sourceHash", id);
            let stated_target_hash = field_str(&output, "signedUpdate.targetHash", id);

            // (b) Hash linkage: this step continues the previous one.
            if let Some(prev) = &previous_target_hash {
                assert_eq!(
                    stated_source_hash, prev,
                    "{id}: {step} sourceHash must equal the previous step's targetHash"
                );
            }

            // (c) Document linkage: the document the previous step produced
            // IS this step's stated source. Compared as `Value`s so the diff
            // is on content, not key ordering.
            if let Some(carried_doc) = &carried {
                let carried_json: serde_json::Value = carried_doc.as_ref().clone();
                assert_eq!(
                    carried_json, input["sourceDocument"],
                    "{id}: {step} sourceDocument must equal the document produced \
                     by the previous step"
                );
            }

            // (f) Structural proof shape.
            assert_eq!(
                field_str(&output, "signedUpdate.proof.cryptosuite", id),
                "bip340-jcs-2025",
                "{id}: {step} vector proof cryptosuite"
            );

            // A step over a deactivated source was checked on its own terms
            // and is never applied, so nothing carries past it.
            let Some(update) = update else {
                previous_target_hash = Some(stated_target_hash.to_string());
                carried = None;
                continue;
            };

            // (d) Content-bound hashes must equal the vector's
            // signedUpdate. The target version is not compared here: the
            // update was built from it, and (a) ties it to the chain.
            assert_eq!(
                to_b64(&update.source_hash),
                stated_source_hash,
                "{id}: {step} sourceHash"
            );
            assert_eq!(
                to_b64(&update.target_hash),
                stated_target_hash,
                "{id}: {step} targetHash"
            );

            // (e) Proof must VERIFY (not byte-compare proofValue): apply the
            // produced update back to the source initial document.
            // apply_update runs full BIP340 proof verification + target-hash
            // check.
            let mut initial =
                InitialDocument::from_json_string(&input["sourceDocument"].to_string())
                    .unwrap_or_else(|e| {
                        panic!(
                            "{id}: {step} sourceDocument must parse as an initial \
                             document: {e}"
                        )
                    });
            initial
                .apply_update(&update, &AnnouncingBlock::fixed())
                .unwrap_or_else(|e| panic!("{id}: {step} produced proof must verify: {e}"));

            // (g) Carry forward into the next step.
            previous_target_hash = Some(stated_target_hash.to_string());
            carried = Some(initial);
        }
    }

    /// END-STATE driver: for every update-bearing vector, apply EVERY update
    /// step in order starting from step 01's stated `sourceDocument`, and assert
    /// the resulting document equals `resolve/output.json.didDocument`.
    ///
    /// This closes the offline document-CONTENT gap for every update-bearing
    /// vector. What remains unassertable for these vectors is chain-derived
    /// only: beacon-signal discovery, `versionId`/confirmation provenance, and
    /// late-publishing detection.
    ///
    /// WHAT THIS ADDS OVER THE UPDATE-CRYPTO DRIVER — this is not duplicate
    /// work. `apply_update` ends with
    /// `if self.hash() != update.target_hash { return Err(...) }`
    /// (`document.rs:1226`), so every successful application already proves the
    /// patched document is equal-by-JCS-hash to that step's stated `targetHash`;
    /// the patch arithmetic is therefore covered already. The genuinely new
    /// content here is exactly ONE link: **the final step's target document
    /// equals `resolve/output.json.didDocument`** — that the chain of stated
    /// hashes actually terminates at the vector's expected resolved document,
    /// rather than at some other document that merely hashes to the last
    /// `targetHash` the fixture states. If that link holds, exact equality
    /// follows structurally; if it does not, the fixture set is internally
    /// inconsistent, which is worth failing on.
    ///
    /// The walk starts from `update/01/input.json.sourceDocument`, which already
    /// carries the real DID — not `other.json.genesisDocument`, whose id is the
    /// `did:btcr2:_` placeholder and would need `into_initial` first.
    ///
    /// THE WALK STOPS AT THE RESOLVED VERSION: a step whose
    /// `signedUpdate.targetVersionId` exceeds the main `resolve/output.json`
    /// `versionId` is one no resolver applies — an update over a deactivated
    /// DID, one announced on a beacon the document has since removed, or one
    /// whose signal lies past the resolution height — so it is not applied
    /// here either. The cutoff is read from the files, and every step's
    /// versions are first pinned to its place in the walk
    /// ([`check_step_versions`]), so the targets rise by one per step and the
    /// cutoff can only trim the end: every step at or below the resolved
    /// version is applied, and a mismatch there still fails. A skipped step's
    /// own content is the update-crypto driver's to
    /// check. The resolved version is the vendor's claim, and only the resolve
    /// driver ties it to what a resolver actually does, so the cutoff is
    /// allowed only on a set whose Resolve row is driven: a cutoff anywhere
    /// else fails, naming the set.
    ///
    /// The comparison is EXACT and needs no key normalization. `InitialDocument`
    /// derives only `Clone, Debug, PartialEq, Eq` (`document.rs:977`) — it is
    /// neither `Serialize` nor `Deserialize` — so the accessor is
    /// `impl AsRef<Value>` (`document.rs:1236`), whose backing `json_data` is
    /// already a `serde_json::Value`. Both sides are therefore `Value`, whose
    /// `PartialEq` compares objects by key set and value rather than by textual
    /// key order. In particular `deactivated` is OMITTED (not `false`) when
    /// unset on both sides, so no key is normalized away here.
    ///
    /// Coverage is observed, not declared: `observed.insert` runs once per
    /// vector AFTER the end-state comparison, so a chain that aborts part-way
    /// can never be counted as covered.
    #[test]
    fn op_vectors_updates_apply_to_expected_end_state() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        drive_end_state(&vectors, SKIP_OVERRIDES);
    }

    /// The END-STATE driver body, over an explicit override table so the same
    /// code path can be exercised with a hand-written skip in place.
    fn drive_end_state(vectors: &[Vector], overrides: &[SkipOverride]) {
        use crate::document::InitialDocument;

        let mut observed = BTreeSet::new();
        for vector in vectors {
            if !vector.should_drive_with(AssertionKind::EndState, overrides) {
                continue;
            }
            let id = &vector.id;

            let steps = vector.update_layout.step_prefixes();
            let output = vector.fixture("resolve/output.json");

            // The resolved version, read as metadata (a string `versionId`);
            // each step's target is read as an update-payload integer.
            let resolved_version_id =
                match parse_outcome(&output, &format!("{id}/resolve/output.json")) {
                    Outcome::Positive { version_id, .. } => version_id,
                    Outcome::Error { code } => {
                        panic!("{id}: an end-state row resolves to a document, got error {code}")
                    }
                };

            // The walk starts from step 01's stated source document and carries
            // each step's result forward.
            let mut carried: Option<InitialDocument> = None;

            for (step_index, step) in steps.iter().enumerate() {
                let ctx = format!("{id} {step}");
                let step_output = vector.fixture(&format!("{step}/output.json"));

                // Version linkage, mirrored from the update-crypto driver and
                // checked before the cutoff branches on the target: step NN is
                // update number NN and targets the next version. Without it an
                // inflated target would drop its step from the walk unseen,
                // and a mis-ordered walk would surface only as an opaque
                // target-hash mismatch.
                check_step_versions(
                    &vector.fixture(&format!("{step}/input.json")),
                    &step_output,
                    step_index,
                    &ctx,
                );

                let target_version_id =
                    field_nonzero_version_id(&step_output, "signedUpdate.targetVersionId", &ctx);
                if target_version_id.get() > resolved_version_id {
                    // The cutoff trusts the vendor's resolved version; only
                    // the resolve driver confirms that a resolver stops
                    // there, so the cutoff is allowed only where it runs.
                    assert!(
                        vector.should_drive_with(AssertionKind::Resolve, overrides),
                        "{id}: {step} targets version {target_version_id} above the resolved \
                         version {resolved_version_id}, but the set's Resolve row is not \
                         driven, so nothing confirms the resolver stops there"
                    );
                    continue;
                }

                let StepFixtures { input, update, .. } = signed_update_for_step(vector, step);

                let mut doc = match carried.take() {
                    Some(doc) => doc,
                    None => InitialDocument::from_json_string(&input["sourceDocument"].to_string())
                        .unwrap_or_else(|e| {
                            panic!(
                                "{id}: {step} sourceDocument must parse as an initial \
                                 document: {e}"
                            )
                        }),
                };
                doc.apply_update(&update, &AnnouncingBlock::fixed())
                    .unwrap_or_else(|e| panic!("{id}: applying {step} must succeed: {e}"));
                carried = Some(doc);
            }

            let doc = carried.unwrap_or_else(|| {
                panic!("{id}: an end-state row applies at least one update step")
            });

            let got: serde_json::Value = doc.as_ref().clone();
            let want: serde_json::Value = output["didDocument"].clone();
            assert_eq!(
                got, want,
                "{id}: applying every update step up to the resolved version in order \
                 must reproduce resolve/output.json.didDocument"
            );

            observed.insert(RowKey::set(id.clone()));
        }
        reconcile_driven_with(AssertionKind::EndState, vectors, &observed, overrides);
    }

    /// The vector ledger's cross-cutting invariant: every discovered
    /// (vector x assertion) row is either driven by one of the drivers above or
    /// carries a stated skip reason, every hand-written skip still matches a row
    /// that exists, and no row's two classifications contradict each other.
    ///
    /// The five drivers each reconcile their own kind's coverage. This test owns
    /// the half none of them can see: that discovery ran and found something, that
    /// coverage has not silently shrunk, that no row fell through the
    /// classification rules, that no skip entry outlived the row it described,
    /// that no hand-written skip duplicates a derived rule, and that a green run
    /// says out loud what it actually checked.
    #[test]
    fn op_vectors_every_row_is_driven_or_skipped_with_reason() {
        // The minted section is emitted from this test's tail, OUTSIDE the
        // absent-submodule skip: the minted scenarios are driven from fixtures
        // in this repository, so their coverage is exactly what still holds when
        // the submodule is gone — which is when a reader most needs to be told
        // what a green run still checked.
        if let Some(vectors) = discovered_vectors_or_skip() {
            for network_dir in network_dirs_with_vectors() {
                assert!(
                    vectors.iter().any(|v| v.network_dir == network_dir),
                    "network directory `{network_dir}` was probed as holding vectors but \
                     contributed none"
                );
            }

            check_driven_floor(&vectors);
            check_ledger_invariants(&vectors, SKIP_OVERRIDES);

            eprintln!("{}", render_summary_with(&vectors, SKIP_OVERRIDES));
        }

        eprintln!("{}", render_minted_summary());
    }

    /// The coverage ratchet: each assertion kind still drives at least
    /// `DRIVEN_FLOOR` rows.
    ///
    /// `reconcile_driven_with` passes trivially when both sets are empty, so
    /// upstream churn that made every row of a kind skipped-with-a-reason would
    /// zero that kind's coverage while every driver stayed green — only the
    /// stderr summary would change. Resolve is the live exposure: its four rows
    /// all turn on fixture properties outside this repo, and dropping the
    /// external vectors' sidecar genesis document upstream would take it to
    /// zero.
    ///
    /// Takes only the vector set and evaluates against an EMPTY override table
    /// by construction. Reading the live table here would let a legitimate
    /// hand-written skip trip the ratchet, which is exactly the "the escape
    /// hatch turns the suite red when it is used" failure the rest of this
    /// module is built to avoid.
    fn check_driven_floor(vectors: &[Vector]) {
        for (kind, floor) in DRIVEN_FLOOR {
            let driven = expected_driven_with(*kind, vectors, &[]).len();
            assert!(
                driven >= *floor,
                "{kind} coverage fell to {driven} driven row(s), below the floor of {floor}. \
                 Upstream churn or a new derived skip rule has silently shrunk what this suite \
                 checks. Restore the coverage, or lower the floor deliberately and say why."
            );
        }
    }

    /// The cross-cutting ledger checks, over an explicit override table: no
    /// hand-written skip duplicates a derived rule, no row fell through
    /// classification, and no skip entry outlived the row it described.
    fn check_ledger_invariants(vectors: &[Vector], overrides: &[SkipOverride]) {
        let redundant = redundant_overrides(vectors, overrides);
        assert!(
            redundant.is_empty(),
            "{} hand-written skip(s) duplicate a derived rule:\n{}",
            redundant.len(),
            redundant.join("\n"),
        );

        let unclassified = unclassified_rows_with(vectors, overrides);
        assert!(
            unclassified.is_empty(),
            "{} vector row(s) are neither driven nor skipped with a reason:\n{}",
            unclassified.len(),
            unclassified.join("\n"),
        );

        let stale = stale_overrides(overrides, vectors);
        assert!(
            stale.is_empty(),
            "{} SKIP override(s) match no discovered row:\n{}",
            stale.len(),
            stale.join("\n"),
        );
    }

    /// A hand-written skip must keep the suite green when it is used, not turn it
    /// red. The live table is empty by design, so this replays every driver body
    /// and the cross-cutting checks against a table that names one otherwise-driven
    /// row per assertion kind — the shape a real set of entries would take.
    ///
    /// Every kind is covered on purpose. An earlier revision exercised only the
    /// derivation driver, and passed while a populated table still turned other
    /// suite members red; a partial replay is what let that ship.
    ///
    /// The named rows must still exist: `stale_overrides` reporting nothing is the
    /// guard that keeps this test from passing vacuously after an upstream rename.
    ///
    /// The coverage ratchet is replayed here too. A floor evaluated against the
    /// live override table would fire on a legitimate hand-written skip, so this
    /// asserts the opposite: a populated table must NOT trip it.
    #[test]
    fn a_live_skip_override_keeps_every_driver_green() {
        const REASON: &str = "stands in for a hand-written skip; the live table is empty";
        const LIVE_OVERRIDE: &[SkipOverride] = &[
            SkipOverride {
                vector: "regtest/k1/qgp45a3y",
                kind: AssertionKind::Derivation,
                case: None,
                reason: REASON,
            },
            SkipOverride {
                vector: "regtest/k1/qgp45a3y",
                kind: AssertionKind::GenesisKey,
                case: None,
                reason: REASON,
            },
            SkipOverride {
                vector: "regtest/k1/qgp45a3y",
                kind: AssertionKind::Resolve,
                case: None,
                reason: REASON,
            },
            SkipOverride {
                vector: "regtest/k1/qgph7nre",
                kind: AssertionKind::UpdateCrypto,
                case: None,
                reason: REASON,
            },
            SkipOverride {
                vector: "regtest/k1/qgph7nre",
                kind: AssertionKind::EndState,
                case: None,
                reason: REASON,
            },
        ];

        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };

        // Every entry names a real row, and every one of those rows is driven
        // without it — so each override genuinely changes the expectation.
        assert!(
            stale_overrides(LIVE_OVERRIDE, &vectors).is_empty(),
            "an override names a row that no longer exists — repoint it at a discovered vector"
        );
        for entry in LIVE_OVERRIDE {
            assert!(
                expected_driven_with(entry.kind, &vectors, &[])
                    .contains(&RowKey::set(entry.vector)),
                "{}: without the override the row is driven for {}, so the override changes \
                 something",
                entry.vector,
                entry.kind,
            );
            assert!(
                !expected_driven_with(entry.kind, &vectors, LIVE_OVERRIDE)
                    .contains(&RowKey::set(entry.vector)),
                "{}: a live override must remove the row from the {} expectation",
                entry.vector,
                entry.kind,
            );
        }

        // With the overrides live: every driver reconciles against its reduced
        // set and the ledger stays valid.
        drive_derivation(&vectors, LIVE_OVERRIDE);
        drive_genesis_key(&vectors, LIVE_OVERRIDE);
        drive_resolve_with(&vectors, LIVE_OVERRIDE, &DIVERGENCES);
        drive_resolve_options_with(&vectors, LIVE_OVERRIDE, &DIVERGENCES);
        drive_update_crypto(&vectors, LIVE_OVERRIDE);
        drive_end_state(&vectors, LIVE_OVERRIDE);
        check_ledger_invariants(&vectors, LIVE_OVERRIDE);

        // And the ratchet does not fire: it reads the derived rules alone, so a
        // hand-written skip cannot lower it.
        check_driven_floor(&vectors);
    }

    /// The in-crate transactions fixture, shared by the two unconfirmed-tx tests.
    ///
    /// A beacon-tx UNIT fixture, not a capture of any DID's history: a generic
    /// singleton-beacon transaction carrying a valid OP_RETURN signal output,
    /// confirmed by default and overridden to `confirmed: false` per test. It
    /// bears no relationship to any test-suite vector. Its first transaction
    /// spends from the regtest P2PKH beacon `n4AuZpr8eHxRv6yCvJLRQ8mGU9Zv2cpxy2`,
    /// the first beacon of the document `resolver_with` builds, so these tests
    /// serve it under that beacon as an Esplora address history would. Distinct from
    /// `fixtures/chain/`, which holds real captured per-vector chain snapshots.
    const UNCONFIRMED_FIXTURE: &str = include_str!("../fixtures/singleton-beacon-signal-txs.json");

    /// The `SingletonBeacon` list of [`UNCONFIRMED_FIXTURE`] (or of a JSON
    /// value shaped like it), keyed as the history of `resolver`'s first
    /// declared beacon — the shape `find_next_signals` takes.
    fn fixture_txs_under_first_beacon(
        resolver: &Resolver,
        json: serde_json::Value,
    ) -> HashMap<String, Vec<Transaction>> {
        let txs: Vec<Transaction> = serde_json::from_value(json["SingletonBeacon"].clone())
            .expect("the fixture's SingletonBeacon list deserializes");
        HashMap::from([(first_beacon_address(resolver).to_string(), txs)])
    }

    /// `resolver` after its Init step has issued the first round, so a test
    /// that calls `find_next_signals` directly answers a round the resolver
    /// actually requested (every beacon of the initial document).
    fn after_first_round(resolver: Resolver) -> Resolver {
        let ResolverState::Requests(next, _) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        Resolver::from_waiting_for_responses(next)
    }

    /// The address of `resolver`'s first declared beacon: the attribution the
    /// unit tests give a synthetic signal when which beacon announced it does
    /// not matter, only that a declared one did.
    fn first_beacon_address(resolver: &Resolver) -> Address {
        resolver.doc().fields.service[0].address().clone()
    }

    /// An unconfirmed announcement is skipped even when the sidecar holds the
    /// update it announces (a *needed* signal): the spec says mempool
    /// transactions are not processed, and a controller resolving with the
    /// full sidecar before its own broadcast is mined must get the confirmed
    /// history rather than an error.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (unconfirmed mempool transactions MUST NOT be processed).
    #[test]
    fn unconfirmed_needed_signal_is_skipped() {
        // `find_next_signals` takes each history under the declared beacon it
        // is keyed by and inspects each tx's last output + confirmation
        // status. The fixture's transaction spends from the first beacon of
        // the regtest k1 qgpakaw4 document `resolver_with` builds, and is
        // served under that beacon.
        let mut resolver = after_first_round(resolver_with(SidecarData::default(), TEST_CHAIN_TIP));
        let json: serde_json::Value = serde_json::from_str(UNCONFIRMED_FIXTURE).unwrap();
        let first_tx = json["SingletonBeacon"][0].clone();
        let beacon = first_beacon_address(&resolver).to_string();
        assert_spends_from(
            &serde_json::from_value(first_tx.clone()).expect("the fixture's first tx deserializes"),
            &beacon,
        );

        // Confirmed pass: discover the update hash this beacon tx announces, reusing
        // the production extraction path rather than re-parsing the OP_RETURN.
        // Only the transaction the unconfirmed pass reuses is served, so the
        // signal found is that transaction's and nothing else in the fixture
        // stands in for it.
        let confirmed_txs = fixture_txs_under_first_beacon(
            &resolver,
            serde_json::json!({ "SingletonBeacon": [first_tx.clone()] }),
        );
        let confirmed_signals = resolver
            .find_next_signals(confirmed_txs)
            .expect("confirmed fixture yields a beacon signal");
        assert_eq!(
            confirmed_signals.len(),
            1,
            "the confirmed transaction spends from the beacon and is its one signal"
        );
        let announced = confirmed_signals[0].signal_bytes;

        // Make that announced hash a *needed* signal by inserting it into the
        // lookup table. find_next_signals only checks key presence, so the mapped
        // Update value is immaterial — borrow a real one from the spec-form fixture.
        let sidecar = SidecarData::from_json_value(
            serde_json::from_str(include_str!(
                "../fixtures/spec-form/sidecar-two-updates.json"
            ))
            .unwrap(),
        )
        .expect("sidecar deserializes");
        resolver
            .update_lookup_table
            .insert(announced, sidecar.updates[0].clone());

        // Unconfirmed pass: the same tx, now in the mempool, on its own. A needed
        // unconfirmed signal is not processed: no signal, no error. It still
        // spends from the beacon, so being unconfirmed is what skips it.
        let mut first_tx = first_tx;
        first_tx["status"] = serde_json::json!({ "confirmed": false });
        let unconfirmed_txs = fixture_txs_under_first_beacon(
            &resolver,
            serde_json::json!({ "SingletonBeacon": [first_tx] }),
        );

        let signals = resolver
            .find_next_signals(unconfirmed_txs)
            .expect("an unconfirmed announcement is skipped, not an error");
        assert!(
            signals.is_empty(),
            "the needed-but-unconfirmed announcement yields no signal"
        );
    }

    /// The end-to-end shape of the same rule: v2 confirmed and v3 still in the
    /// mempool, both in the sidecar, resolve to version 2 — the confirmed
    /// history — rather than aborting on the pending announcement.
    #[test]
    fn pending_announcement_resolves_to_the_confirmed_version() {
        let (initial, update1, update2) = chained_two_updates();
        let from = chain_first_beacon(&initial);
        let tx_v2 = confirmed_signal_tx(
            update1.json_document_hash(),
            100,
            1_700_000_000,
            0xa7,
            &from,
        );
        let tx_v3 = unconfirmed_signal_tx(update2.json_document_hash(), 0xa8, &from);

        let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let result = drive_to_resolved(resolver, vec![tx_v2, tx_v3]);

        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "the confirmed v2 applies; the pending v3 is not processed and is not an error"
        );
    }

    /// an unconfirmed beacon tx whose announced hash is NOT a needed signal
    /// (no matching sidecar update) must be SKIPPED, not abort resolution. A real
    /// beacon address routinely carries unrelated mempool txs; one must not hard-
    /// fail an otherwise-resolvable DID.
    #[test]
    fn unconfirmed_unneeded_signal_is_skipped() {
        // Isolate a single beacon tx (the fixture carries several confirmed ones)
        // and mark it unconfirmed, so the only signal in play is the skippable one.
        let json: serde_json::Value = serde_json::from_str(UNCONFIRMED_FIXTURE).unwrap();
        let mut first_tx = json["SingletonBeacon"][0].clone();
        first_tx["status"] = serde_json::json!({ "confirmed": false });
        let json = serde_json::json!({ "SingletonBeacon": [first_tx] });

        // Empty sidecar → the announced hash is not present in the lookup table, so
        // the unconfirmed tx is not a signal we are waiting on.
        let resolver = after_first_round(resolver_with(SidecarData::default(), TEST_CHAIN_TIP));
        let transactions = fixture_txs_under_first_beacon(&resolver, json);

        let signals = resolver
            .find_next_signals(transactions)
            .expect("an unconfirmed tx we hold no sidecar for is skipped, not an error");
        assert!(
            signals.is_empty(),
            "the sole unconfirmed beacon tx was skipped, so no signals are produced"
        );
    }

    /// Strict wire-signal boundary: a beacon tx whose LAST output is a
    /// malformed/over-long OP_RETURN tail — `[OP_RETURN, <32-byte push>,
    /// <unparseable trailing push opcode>]` — must NOT be matched as a 32-byte
    /// signal. The trailing lone `OP_PUSHBYTES_32` (0x20) with no following data
    /// makes the script instruction iterator yield an `Err`, which the old
    /// `.flatten()` silently dropped, collapsing the script to a 2-op `[OP_RETURN,
    /// PushBytes]` that masqueraded as a valid signal. Rejecting that one output
    /// must not fail the rest of the batch: a well-formed signal in the SAME pass
    /// is still extracted.
    #[test]
    fn malformed_op_return_tail_is_rejected_as_signal() {
        let resolver = after_first_round(resolver_with(SidecarData::default(), TEST_CHAIN_TIP));

        // Well-formed signal (6a 20 <32B>) — must still be extracted.
        let good_signal = Sha256Hash::from([0x11u8; 32]);
        let from = first_beacon_address(&resolver).to_string();
        let good_tx = confirmed_signal_tx(good_signal, 100, 1_700_000_000, 0xc1, &from);

        // Malformed tail: OP_RETURN, OP_PUSHBYTES_32 + 32 bytes, then a trailing
        // lone OP_PUSHBYTES_32 (0x20) with NO following data → the instruction
        // iterator yields an Err for that push. The old `.flatten()` dropped it,
        // leaving a 2-op script that loosely matched the exact-2 signal pattern.
        let bad_script = format!("6a20{}20", hex::encode([0x22u8; 32]));
        let bad_txid = "cc".repeat(32);
        let bad_json = serde_json::json!({
            "txid": bad_txid,
            "version": 2,
            "locktime": 0,
            "vin": [beacon_input(&from)],
            "vout": [{ "scriptpubkey": bad_script, "value": 0 }],
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": 100,
                "block_hash":
                    "0000000000000000000000000000000000000000000000000000000000000000",
                "block_time": 1_700_000_000,
            },
        });
        let bad_tx: Transaction =
            serde_json::from_value(bad_json).expect("synthetic malformed-tail tx deserializes");
        assert_spends_from(&bad_tx, &from);

        let transactions = HashMap::from([(
            first_beacon_address(&resolver).to_string(),
            vec![bad_tx, good_tx],
        )]);

        let signals = resolver
            .find_next_signals(transactions)
            .expect("a malformed OP_RETURN tail is skipped, not an error");

        assert_eq!(
            signals.len(),
            1,
            "only the well-formed output yields a signal; the malformed tail is rejected"
        );
        assert_eq!(
            signals[0].signal_bytes, good_signal,
            "the surviving signal is the well-formed one, not the malformed-tail masquerade"
        );
    }

    /// Build a minimal Singleton-beacon resolver over the regtest k1 qgpakaw4
    /// resolved DID document with a caller-supplied sidecar + chain tip. Shared by
    /// the RESOLVE-NN FSM tests below. The document is the in-repository copy
    /// of that vendor file at `19f8d424`, so this never skips: an absent copy
    /// is a failure.
    fn resolver_with(sidecar: SidecarData, chain_tip_height: u32) -> Resolver {
        let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
        let did_document = resolve_output["didDocument"].to_string();
        let initial_document = InitialDocument::from_json_string(&did_document)
            .expect("regtest k1 qgpakaw4 resolved didDocument parses");

        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(chain_tip_height),
            ..test_options()
        };
        Resolver::new(initial_document, resolution_options).expect("the options are valid")
    }

    /// The Esplora base every offline resolver test is built against. The
    /// resolver only ever formats request URIs from it; nothing is fetched.
    const TEST_ESPLORA_URL: &str = "http://esplora.test/api";

    /// The chain tip every offline resolver test measures confirmations
    /// against unless it pins its own. Far above every synthetic height (100
    /// to 700) and above the regtest fixture heights (2.2 million), so under
    /// the default `minConf` of six every confirmed signal in these tests is
    /// settled; the tests OF the gate pin a tip of their own.
    const TEST_CHAIN_TIP: u32 = 3_000_000;

    /// `ResolutionOptions` for an offline resolver test: the required Esplora
    /// base and a settled chain tip filled in, everything else default. Tests
    /// spread their own fields over it.
    fn test_options() -> ResolutionOptions {
        ResolutionOptions {
            esplora_url: Some(TEST_ESPLORA_URL.to_string()),
            chain_tip_height: Some(TEST_CHAIN_TIP),
            ..Default::default()
        }
    }

    /// Drive a resolver to its terminal state with empty beacon-signal
    /// responses (no on-chain signals → resolves to the contemporary document).
    fn resolve_with_no_signals(resolver: Resolver) -> ResolutionResult {
        resolve_with_no_signals_from(resolver, &CasStore::empty())
    }

    /// [`resolve_with_no_signals`] answering the content round from `store`.
    fn resolve_with_no_signals_from(resolver: Resolver, store: &CasStore) -> ResolutionResult {
        try_resolve_with_no_signals_from(resolver, store).expect("an empty-signal resolve succeeds")
    }

    /// Build a minimal Singleton-beacon resolver over the regtest k1 qgpakaw4
    /// resolved DID document with the given `ResolutionOptions`. Pure construction
    /// — no FSM stepping, no network. The document is the in-repository copy
    /// of that vendor file at `19f8d424`, so this never skips: an absent copy
    /// is a failure.
    fn resolver_from_options(resolution_options: ResolutionOptions) -> Resolver {
        let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
        let did_document = resolve_output["didDocument"].to_string();
        let initial_document = InitialDocument::from_json_string(&did_document)
            .expect("regtest k1 qgpakaw4 resolved didDocument parses");
        Resolver::new(initial_document, resolution_options).expect("the options are valid")
    }

    /// `ResolutionOptions.esplora_url = Some(url)` overrides the resolver's
    /// request host; `Resolver::new` reads the caller-injected URL into
    /// `rpc_host`. Pure-construction, fully offline.
    #[test]
    fn esplora_url_some_overrides_rpc_host() {
        let url = "https://node.example/api".to_string();
        let resolver = resolver_from_options(ResolutionOptions {
            esplora_url: Some(url.clone()),
            ..test_options()
        });
        assert_eq!(resolver.rpc_host, url);
    }

    /// `esplora_url = None` is `INVALID_OPTIONS`: the resolver has no default
    /// endpoint, because a fallback to one chain would resolve a DID of
    /// another chain to its genesis document with no error. Pure-construction,
    /// fully offline.
    #[test]
    fn esplora_url_none_is_invalid_options() {
        let (_did, initial) = chain_initial_document();
        let err = Resolver::new(
            initial,
            ResolutionOptions {
                esplora_url: None,
                ..Default::default()
            },
        )
        .expect_err("a missing esplora_url must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        let detail = err.detail();
        assert!(
            detail.contains("esplora_url is required"),
            "the detail names the missing option: {detail}"
        );
    }

    /// The URL rule on its own: each refusal is its own variant, and http,
    /// https, an uppercase scheme and a trailing slash are accepted, the
    /// slash dropped.
    #[test]
    fn esplora_base_url_names_each_refusal() {
        let not_a_uri = |url: &str| {
            matches!(
                esplora_base_url(url),
                Err(EsploraUrlError::NotAUri { url: u, .. }) if u == url
            )
        };
        assert!(not_a_uri("http://bad host/api"));
        let url = "/api";
        let refusal = esplora_base_url(url);
        assert!(
            matches!(&refusal, Err(EsploraUrlError::NotAbsolute { url: u }) if u == url),
            "{refusal:?}"
        );
        for url in ["ftp://h/api", "ws://h/api"] {
            let refusal = esplora_base_url(url);
            assert!(
                matches!(&refusal, Err(EsploraUrlError::Scheme { url: u }) if u == url),
                "{refusal:?}"
            );
        }
        let url = "http://h/api?x=1";
        let refusal = esplora_base_url(url);
        assert!(
            matches!(&refusal, Err(EsploraUrlError::Query { url: u }) if u == url),
            "{refusal:?}"
        );
        let url = "http://h/api#x";
        let refusal = esplora_base_url(url);
        assert!(
            matches!(&refusal, Err(EsploraUrlError::Fragment { url: u }) if u == url),
            "{refusal:?}"
        );
        let url = "http://u:p@h/api";
        let refusal = esplora_base_url(url);
        assert!(
            matches!(&refusal, Err(EsploraUrlError::UserInfo { url: u }) if u == url),
            "{refusal:?}"
        );
        for (url, base) in [
            ("http://h/api", "http://h/api"),
            ("https://h/api", "https://h/api"),
            ("HTTPS://h/api", "HTTPS://h/api"),
            ("http://h/api/", "http://h/api"),
        ] {
            assert_eq!(esplora_base_url(url).ok().as_deref(), Some(base), "{url}");
        }
    }

    /// An `esplora_url` the request URIs cannot be formed from is
    /// `INVALID_OPTIONS` at construction, never a panic on the request path:
    /// a space in the host, a bare path with no scheme or host, a query
    /// string, a fragment, user information and a scheme other than http or
    /// https are each rejected by name. A trailing slash is tolerated and dropped so the request paths
    /// carry no `//`, and the scheme is matched case-insensitively.
    #[test]
    fn esplora_url_is_validated_at_construction() {
        let (_did, initial) = chain_initial_document();
        for (url, names) in [
            ("http://bad host/api", "is not a valid URI"),
            ("/api", "must be an absolute URI"),
            (
                "http://esplora.test/api?x=1",
                "must not carry a query string",
            ),
            ("ftp://esplora.test/api", "http or https"),
            ("ws://esplora.test/api", "http or https"),
            ("http://esplora.test/api#x", "must not carry a fragment"),
            ("http://esplora.test/api/#", "must not carry a fragment"),
            (
                "http://user:pw@esplora.test/api",
                "must not carry user information",
            ),
            (
                "https://user@esplora.test/api",
                "must not carry user information",
            ),
        ] {
            let err = Resolver::new(
                initial.clone(),
                ResolutionOptions {
                    esplora_url: Some(url.to_string()),
                    ..Default::default()
                },
            )
            .expect_err("an unusable esplora_url must be rejected");
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
            let detail = err.rendered_detail();
            assert!(
                detail.contains(url) && detail.contains(names),
                "`{url}`: the wire detail names the URL and the reason: {detail}"
            );
        }

        let resolver = Resolver::new(
            initial,
            ResolutionOptions {
                esplora_url: Some("http://esplora.test/api/".to_string()),
                ..test_options()
            },
        )
        .expect("a trailing slash is tolerated");
        assert_eq!(resolver.rpc_host, "http://esplora.test/api");
        let ResolverState::Requests(_next, beacons) = resolver
            .resolve()
            .expect("Init step yields beacon requests")
        else {
            panic!("expected Requests from Init step");
        };
        for req in beacons.values().flatten() {
            let uri = req.uri().to_string();
            assert!(
                uri.starts_with("http://esplora.test/api/address/") && !uri.contains("//address"),
                "the request URI is the base plus the path, got {uri}"
            );
        }

        let (_did, initial) = chain_initial_document();
        Resolver::new(
            initial,
            ResolutionOptions {
                esplora_url: Some("HTTPS://esplora.test/api".to_string()),
                ..test_options()
            },
        )
        .expect("an upper-case https scheme is accepted");
    }

    /// A refused `esplora_url` is `INVALID_OPTIONS` naming the option, with
    /// the URL rule's refusal as the source: the wire detail is
    /// `esplora_url: ` followed by the refusal, `Display` is the option name
    /// alone.
    #[test]
    fn esplora_url_refusal_keeps_its_cause() {
        let (_did, initial) = chain_initial_document();
        let err = Resolver::new(
            initial,
            ResolutionOptions {
                esplora_url: Some("ftp://esplora.test/api".to_string()),
                ..Default::default()
            },
        )
        .expect_err("an ftp esplora_url must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(err.detail(), "esplora_url");
        assert_eq!(err.to_string(), "esplora_url");
        let cause = crate::error::assert_keeps_cause::<EsploraUrlError>(&err);
        assert!(
            matches!(cause, EsploraUrlError::Scheme { url } if url == "ftp://esplora.test/api"),
            "{cause:?}"
        );
        assert_eq!(
            err.rendered_detail(),
            "esplora_url: `ftp://esplora.test/api` must use the http or https scheme"
        );
    }

    /// A URL the URI parser refuses keeps the parser's failure, as the
    /// opaque `UriError`, as the source of `NotAUri`, whose own message
    /// names the URL only; through the `esplora_url` option the chain
    /// reaches it and the wire detail prints it once.
    #[test]
    fn an_esplora_url_that_is_not_a_uri_keeps_the_parser_failure_as_its_cause() {
        use std::error::Error as _;
        let url = "http://h/a b";
        let refusal = esplora_base_url(url).expect_err("a space is not a URI");
        assert!(
            matches!(&refusal, EsploraUrlError::NotAUri { url: u, .. } if u == url),
            "{refusal:?}"
        );
        assert_eq!(refusal.to_string(), "`http://h/a b` is not a valid URI");
        let parser = refusal
            .source()
            .and_then(|s| s.downcast_ref::<UriError>())
            .expect("the parser's failure is the source");
        let parser_text = parser.to_string();
        assert!(!parser_text.is_empty());
        let direct = url
            .parse::<esploda::http::Uri>()
            .expect_err("the parser refuses a space");
        assert_eq!(parser_text, direct.to_string());
        assert!(
            !refusal.to_string().contains(&parser_text),
            "{refusal} repeats {parser_text}"
        );
        assert!(parser.source().is_none(), "{parser:?}");

        let (_did, initial) = chain_initial_document();
        let err = Resolver::new(
            initial,
            ResolutionOptions {
                esplora_url: Some(url.to_string()),
                ..Default::default()
            },
        )
        .expect_err("an esplora_url that is not a URI must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        let reached = std::iter::successors(std::error::Error::source(&err), |e| (*e).source())
            .find_map(|e| e.downcast_ref::<UriError>());
        assert!(reached.is_some(), "no UriError behind {err:?}");
        let detail = err.problem_details()["detail"].clone();
        let detail = detail.as_str().expect("the detail is a string");
        assert!(
            detail.contains("is not a valid URI") && detail.contains(&parser_text),
            "{detail}"
        );
        assert_eq!(detail.matches(&parser_text).count(), 1, "{detail}");
    }

    /// `versionId` and `versionTime` together are `INVALID_OPTIONS`, raised
    /// by `Resolver::new` before any beacon request is built; either one on
    /// its own is accepted. Pure construction, fully offline.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process" (raise
    /// `INVALID_OPTIONS` if both are provided; DID Resolution defines them as
    /// mutually exclusive).
    #[test]
    fn version_id_and_version_time_together_are_invalid_options() {
        let (_did, initial) = chain_initial_document();
        let err = Resolver::new(
            initial.clone(),
            ResolutionOptions {
                version_id: Some(requested_version(2)),
                version_time: Some(version_time_at(1_700_000_000)),
                ..test_options()
            },
        )
        .expect_err("versionId and versionTime together must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        let detail = err.detail();
        assert!(
            detail.contains("versionId") && detail.contains("versionTime"),
            "the detail names both options: {detail}"
        );
        assert_eq!(
            err.problem_details()["type"],
            "https://www.w3.org/ns/did#INVALID_OPTIONS"
        );

        // Each option alone is a valid resolution.
        Resolver::new(
            initial.clone(),
            ResolutionOptions {
                version_id: Some(requested_version(2)),
                ..test_options()
            },
        )
        .expect("versionId alone is valid");
        Resolver::new(
            initial,
            ResolutionOptions {
                version_time: Some(version_time_at(1_700_000_000)),
                ..test_options()
            },
        )
        .expect("versionTime alone is valid");
    }

    /// `didResolutionMetadata.contentType` is `application/did` whatever the
    /// `accept` option holds: absent, a type that is not a DID document
    /// representation, a raw multi-range `Accept` header, the two DID Core 1.0
    /// types, and `application/did` itself. The caller's text never becomes
    /// the reported media type.
    ///
    /// Spec: did-btcr2/src/data-structures.md:376 (a resolver returning a
    /// bare DID document MUST use the media type `application/did`;
    /// `contentType` records the media type of the DID document itself).
    #[test]
    fn content_type_is_application_did_whatever_accept_holds() {
        for accept in [
            None,
            Some("image/png"),
            Some("application/did+ld+json, */*;q=0.1"),
            Some("application/did+json"),
            Some("application/did+ld+json"),
            Some("application/did"),
        ] {
            let (_did, initial) = chain_initial_document();
            let resolver = Resolver::new(
                initial,
                ResolutionOptions {
                    accept: accept.map(str::to_string),
                    ..test_options()
                },
            )
            .expect("options are valid");
            let result = drive_to_resolved(resolver, vec![]);
            assert_eq!(
                result.resolution_metadata.content_type.as_deref(),
                Some("application/did"),
                "accept {accept:?}: data-structures.md:376 makes a bare document application/did"
            );
        }
    }

    /// The same rejection reaches a `Document::resolve` caller as the
    /// document-level error wrapping `INVALID_OPTIONS`.
    #[test]
    fn document_resolve_surfaces_invalid_options() {
        let (did, _initial) = chain_initial_document();
        let err = Document::resolve(
            &did,
            ResolutionOptions {
                version_id: Some(requested_version(1)),
                version_time: Some(version_time_at(1_700_000_000)),
                ..test_options()
            },
        )
        .expect_err("versionId and versionTime together must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
    }

    /// A spec-form sidecar JSON deserializes into `SidecarData`;
    /// `update_lookup_table` contains one entry per spec-form update, keyed by
    /// the JSON Document Hash (`Update::json_document_hash`).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:76-78 (Process Sidecar Data:
    /// build a map from hash to update).
    #[test]
    fn sidecar_lookup_table_keyed_by_jcs_hash() {
        let raw = include_str!("../fixtures/spec-form/sidecar-two-updates.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let sidecar = SidecarData::from_json_value(value).expect("sidecar deserializes");

        // Two updates → two lookup-table entries.
        assert_eq!(sidecar.updates.len(), 2);
        assert_eq!(sidecar.update_lookup_table.len(), 2);

        // Each table entry is keyed by the JCS hash of the corresponding update.
        for update in &sidecar.updates {
            let key = update.json_document_hash().expect("a signed update hashes");
            assert!(
                sidecar.update_lookup_table.contains_key(&key),
                "lookup table must be keyed by Update::json_document_hash"
            );
        }
    }

    /// `Resolver::resolve` terminal state returns
    /// `ResolverState::Resolved(ResolutionResult { resolution_metadata, document,
    /// document_metadata })` — the spec resolution triple.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:51-60 (return signature).
    #[test]
    fn resolve_returns_the_resolution_triple() {
        let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let result = resolve_with_no_signals(resolver);

        // Structural: destructuring the triple is a compile-time guarantee;
        // assert the runtime shape — an un-mutated DID document at version 1.
        let ResolutionResult {
            resolution_metadata: _,
            document,
            document_metadata,
        } = result;
        assert_eq!(document.fields.id.encode(), QGPAKAW4_DID);
        assert_eq!(document_metadata.version_id, NonZeroU64::MIN);
        assert!(!document_metadata.deactivated);
        // The tip is required, so confirmations is always present; no update
        // applied → 0.
        assert_eq!(document_metadata.confirmations, 0);
    }

    /// The regtest k1 qgpakaw4 initial document `resolver_with` builds over,
    /// for the tests of what `Resolver::new` refuses.
    fn qgpakaw4_initial_document() -> InitialDocument {
        let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
        InitialDocument::from_json_string(&resolve_output["didDocument"].to_string())
            .expect("regtest k1 qgpakaw4 resolved didDocument parses")
    }

    /// A resolution without a chain tip is refused as `INVALID_OPTIONS` before
    /// any request: every confirmation count is measured against the tip, and
    /// `confirmations` is REQUIRED in `didDocumentMetadata`.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:57.
    #[test]
    fn a_resolution_without_a_chain_tip_is_invalid_options() {
        let err = Resolver::new(
            qgpakaw4_initial_document(),
            ResolutionOptions {
                chain_tip_height: None,
                ..test_options()
            },
        )
        .expect_err("a resolution without a chain tip must be refused");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        let detail = err.detail();
        assert!(
            detail.contains("chain_tip_height is required"),
            "the detail names the missing option: {detail}"
        );
    }

    /// With neither `esplora_url` nor a chain tip, the refusal names
    /// `esplora_url`: it is checked first.
    #[test]
    fn the_esplora_url_is_checked_before_the_chain_tip() {
        let err = Resolver::new(
            qgpakaw4_initial_document(),
            ResolutionOptions {
                esplora_url: None,
                chain_tip_height: None,
                ..test_options()
            },
        )
        .expect_err("a resolution without esplora_url or a chain tip must be refused");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        let detail = err.detail();
        assert!(
            detail.starts_with("esplora_url is required"),
            "the esplora_url refusal comes first: {detail}"
        );
    }

    /// With `versionId` and `versionTime` both set and no chain tip, the
    /// refusal names the version conflict: it is checked before the tip.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:25.
    #[test]
    fn the_version_conflict_is_checked_before_the_chain_tip() {
        let version_time = "2025-01-01T00:00:00Z".parse().expect("a versionTime");
        let err = Resolver::new(
            qgpakaw4_initial_document(),
            ResolutionOptions {
                version_id: Some(requested_version(1)),
                version_time: Some(version_time),
                chain_tip_height: None,
                ..test_options()
            },
        )
        .expect_err("a version conflict must be refused");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(
            err.detail(),
            "versionId and versionTime are mutually exclusive; supply at most one"
        );
    }

    /// A never-updated DID resolved with a chain tip reports `confirmations:
    /// 0` on the wire — present, as the spec requires — not an omitted key.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process" (`block_confirmations`
    /// starts at `0`; `confirmations` is REQUIRED in `didDocumentMetadata`).
    #[test]
    fn genesis_resolve_with_a_tip_reports_zero_confirmations() {
        let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let result = resolve_with_no_signals(resolver);
        assert_eq!(result.document_metadata.confirmations, 0);
        let json =
            serde_json::to_string(&result.document_metadata).expect("document metadata serializes");
        assert!(
            json.contains(r#""confirmations":0"#),
            "confirmations is emitted as 0, not omitted: {json}"
        );
    }

    /// `DocumentMetadata.version_id` round-trips as an ASCII string.
    /// The exhaustive serde round-trip (json + jcs + numeric-rejection) is pinned
    /// by `document::tests::document_metadata_version_id_round_trips_as_ascii_string`
    /// This resolver-level test asserts the version_id that the
    /// FSM actually produces serializes to the string form.
    ///
    /// Spec: did-btcr2/src/data-structures.md:405 (versionId is ASCII string).
    #[test]
    fn metadata_version_id_is_an_ascii_string() {
        let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let result = resolve_with_no_signals(resolver);
        let json =
            serde_json::to_string(&result.document_metadata).expect("document metadata serializes");
        // version_id == 1 for an un-updated document; must be the ASCII string "1".
        assert!(
            json.contains(r#""versionId":"1""#),
            "resolver-produced versionId must serialize as ASCII string, got: {json}"
        );
    }

    /// `confirmations(tip, height)` in its three regimes: below the tip,
    /// at the tip, above the tip.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:148.
    #[test]
    fn confirmations_count_from_the_tip_and_zero_above_it() {
        assert_eq!(confirmations(100, 90), 11);
        assert_eq!(confirmations(100, 100), 1);
        assert_eq!(confirmations(100, 150), 0);
        assert_eq!(
            confirmations(u32::MAX, 0),
            1 << 32,
            "the largest count is one past a u32, and is not cut to it"
        );
    }

    /// A signal one block above the caller's chain tip has zero
    /// confirmations, which is below any `minConf` (at least one), so it is
    /// skipped as not yet part of the settled history: the walk resolves the
    /// genesis document.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:148.
    #[test]
    fn a_block_above_the_chain_tip_is_not_yet_a_signal_at_min_conf_one() {
        let (initial, v2, _v3) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        let height = 200;
        let tx = confirmed_signal_tx(
            v2.json_document_hash(),
            height,
            1_700_000_000,
            0x71,
            &addresses[0],
        );
        let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
            min_conf: MinConf::new(1),
            chain_tip_height: Some(height - 1),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, _rounds) = drive_capture_rounds(resolver, &fixture, "test/above-tip");
        let result = result.expect("a signal above the tip is skipped, not an error");
        assert_eq!(
            result.document_metadata.version_id,
            NonZeroU64::MIN,
            "the signal above the tip is not applied"
        );
        assert_eq!(result.document_metadata.confirmations, 0);
    }

    /// `confirmations == tip - current_block_height + 1` for a block at or
    /// below the tip (tip > h, tip == h), `0` for a block above the tip
    /// (not yet visible to the caller), and `0` when nothing applied. This
    /// exercises only `terminal_state`'s formatting
    /// of `current_block_height`, which is unchanged; the *accounting* of that
    /// height (most-recently-applied unique update, not a running min across
    /// distinct updates) is driven end-to-end by
    /// `confirmations_use_the_most_recently_applied_update` and
    /// `later_duplicate_does_not_raise_confirmations`.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:38,60.
    #[test]
    fn metadata_confirmations_count_zero_for_a_block_above_the_tip() {
        // terminal_state computes confirmations from chain_tip_height +
        // current_block_height. Drive the field directly to cover the three
        // arithmetic regimes plus the no-update case.
        let mut resolver = resolver_with(SidecarData::default(), 100);

        // tip > h: 100 - 90 + 1 = 11.
        resolver.current_block_height = Some(90);
        assert_eq!(
            resolver.terminal_state().document_metadata.confirmations,
            11
        );

        // tip == h: 100 - 100 + 1 = 1.
        resolver.current_block_height = Some(100);
        assert_eq!(resolver.terminal_state().document_metadata.confirmations, 1);

        // tip < h: the block is above the caller's tip and counts zero.
        resolver.current_block_height = Some(150);
        assert_eq!(resolver.terminal_state().document_metadata.confirmations, 0);

        // No applied update → confirmations 0: the spec's starting value, and
        // REQUIRED in the metadata, so it is emitted rather than omitted.
        resolver.current_block_height = None;
        assert_eq!(resolver.terminal_state().document_metadata.confirmations, 0);
    }

    // ──────────────────────────────────────────────────────────────────────
    // Full-FSM-drive coverage for the versionTime bound and confirmations.
    //
    // These build a self-consistent chain of two signed updates ENTIRELY IN
    // MEMORY from a locally-generated key-based initial document (no on-disk
    // fixture, no test-suite submodule dependency — so they never vacuously
    // SKIP, Pitfall 2), then drive the public resolver FSM end-to-end
    // (Init -> Requests -> process_responses -> resolve -> Resolved) over
    // synthetic confirmed beacon transactions whose OP_RETURN push is each
    // update's JSON Document Hash.
    // ──────────────────────────────────────────────────────────────────────

    /// Fixed secret key for the in-memory chain (`[7u8; 32]`, a valid secp256k1
    /// key). Its public key derives the source DID, so the DID's own
    /// verification method signs the chained updates.
    const CHAIN_SECRET_KEY_BYTES: [u8; 32] = [7u8; 32];

    fn chain_secret_key() -> crate::key::SecretKey {
        crate::key::SecretKey::try_from(CHAIN_SECRET_KEY_BYTES)
            .expect("[7u8; 32] is a valid secp256k1 secret key")
    }

    /// A benign RFC-6902 patch that keeps the document conformant and does not
    /// touch `id`: append the given verification-method id to `assertionMethod`.
    fn chain_benign_patch(vm_id: &str) -> json_patch::Patch {
        serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/assertionMethod/-", "value": vm_id}
        ]))
        .expect("benign patch is a valid RFC 6902 op array")
    }

    /// The key-based DID derived from `CHAIN_SECRET_KEY_BYTES` and the initial
    /// document it deterministically generates — three Singleton beacons
    /// (P2PKH, P2WPKH, P2TR) over a mutinynet identifier.
    fn chain_initial_document() -> (crate::identifier::Did, InitialDocument) {
        use crate::identifier::{Did, DidComponents, DidVersion, IdType, Network};
        use secp256k1::Secp256k1;

        let secp = Secp256k1::new();
        let public_key = chain_secret_key().as_inner().public_key(&secp);
        let id_type = IdType::from(public_key);
        let did: Did = DidComponents::new(DidVersion::One, Network::Mutinynet, id_type)
            .expect("mutinynet is a valid network")
            .try_into()
            .expect("default version + mutinynet + key id type encode to a valid did");

        let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("key-based DID deterministically generates its initial document");

        (did, initial)
    }

    /// Build a key-based initial document deterministically from
    /// `CHAIN_SECRET_KEY_BYTES`, then two chained signed updates: update1 (v2)
    /// against the initial doc and update2 (v3) against the post-update-1 doc.
    ///
    /// The chain is self-consistent BY CONSTRUCTION — `update1.source_hash ==
    /// initial.hash()` and `update2.source_hash == (initial + update1).hash()` —
    /// because both updates are derived from the locally-built document each run,
    /// not from committed bytes that could silently drift if
    /// `deterministically_generate`'s output ever changed. This is what makes the
    /// apply loop actually APPLY (rather than reject at the sourceHash check),
    /// and it needs no on-disk fixture and no test-suite submodule.
    fn chained_two_updates() -> (InitialDocument, Update, Update) {
        use crate::document::Document;

        let (did, initial) = chain_initial_document();
        let document = Document::from(initial.clone());
        let vm_id = format!("{}#initialKey", did.encode());

        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update1 = document
            .construct_signed_update(chain_benign_patch(&vm_id), v2, &vm_id, chain_secret_key())
            .expect("update #1 constructs against the initial document");

        let mut after1 = initial.clone();
        after1
            .apply_update(&update1, &AnnouncingBlock::fixed())
            .expect("update #1 applies to the initial document");
        let doc_after1 = Document::from(after1);

        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let update2 = doc_after1
            .construct_signed_update(chain_benign_patch(&vm_id), v3, &vm_id, chain_secret_key())
            .expect("update #2 constructs against the post-update-1 document");

        (initial, update1, update2)
    }

    /// The hex scriptPubKey of `address` (parsed unchecked, then assumed
    /// checked: only the script matters).
    fn script_hex(address: &str) -> String {
        address
            .parse::<Address<esploda::bitcoin::address::NetworkUnchecked>>()
            .expect("a test beacon address parses")
            .assume_checked()
            .script_pubkey()
            .to_hex_string()
    }

    /// A `vin` entry spending a 1000-sat output locked to `address`'s script.
    fn beacon_input(address: &str) -> serde_json::Value {
        serde_json::json!({
            "txid": "11".repeat(32),
            "vout": 0,
            "is_coinbase": false,
            "scriptsig": "",
            "sequence": 4294967295u32,
            "prevout": { "scriptpubkey": script_hex(address), "value": 1000 },
        })
    }

    /// A synthetic Esplora transaction with the given txid, inputs, output
    /// scripts (hex; the last one is what the resolver reads) and status JSON.
    fn synthetic_tx(
        txid_hex: &str,
        vin: Vec<serde_json::Value>,
        vout_scripts: &[String],
        status: serde_json::Value,
    ) -> Transaction {
        let vout: Vec<serde_json::Value> = vout_scripts
            .iter()
            .map(|script| serde_json::json!({ "scriptpubkey": script, "value": 0 }))
            .collect();
        let json = serde_json::json!({
            "txid": txid_hex,
            "version": 2,
            "locktime": 0,
            "vin": vin,
            "vout": vout,
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": status,
        });
        serde_json::from_value(json).expect("synthetic esplora transaction JSON deserializes")
    }

    /// Panics unless `tx` spends from `address`. A synthetic signal that does
    /// not would let a "skipped because ..." test pass for the wrong reason.
    fn assert_spends_from(tx: &Transaction, address: &str) {
        let owner = address
            .parse::<Address<esploda::bitcoin::address::NetworkUnchecked>>()
            .expect("a test beacon address parses")
            .assume_checked();
        assert!(
            crate::beacon::spends_from(tx, &owner),
            "synthetic signal does not spend from {address}"
        );
    }

    /// `OP_RETURN` (0x6a) + `OP_PUSHBYTES_32` (0x20) + the 32-byte `signal`.
    fn signal_script(signal: Sha256Hash) -> String {
        format!("6a20{}", hex::encode(signal.as_bytes()))
    }

    /// Build a confirmed Singleton-beacon esplora transaction whose LAST output is
    /// `OP_RETURN <signal>` (a 32-byte push of an update's JSON Document Hash),
    /// spending from the beacon at `from`.
    /// `txid_seed` gives each tx a distinct, structurally-valid txid.
    fn confirmed_signal_tx(
        signal: Sha256Hash,
        block_height: u32,
        block_time: i64,
        txid_seed: u8,
        from: &str,
    ) -> Transaction {
        let tx = confirmed_signal_tx_in_block(
            signal,
            block_height,
            block_time,
            &"00".repeat(32),
            txid_seed,
            from,
        );
        assert_spends_from(&tx, from);
        tx
    }

    /// A Singleton-beacon esplora transaction announcing `signal` from the
    /// beacon at `from` that is still in the mempool
    /// (`status.confirmed == false`).
    fn unconfirmed_signal_tx(signal: Sha256Hash, txid_seed: u8, from: &str) -> Transaction {
        let tx = synthetic_tx(
            &format!("{txid_seed:02x}").repeat(32),
            vec![beacon_input(from)],
            &[signal_script(signal)],
            serde_json::json!({ "confirmed": false }),
        );
        assert_spends_from(&tx, from);
        tx
    }

    /// `confirmed_signal_tx` with the confirming block's hash chosen by the
    /// caller, for tests that need signals in distinct blocks.
    fn confirmed_signal_tx_in_block(
        signal: Sha256Hash,
        block_height: u32,
        block_time: i64,
        block_hash_hex: &str,
        txid_seed: u8,
        from: &str,
    ) -> Transaction {
        let tx = synthetic_tx(
            &format!("{txid_seed:02x}").repeat(32),
            vec![beacon_input(from)],
            &[signal_script(signal)],
            serde_json::json!({
                "confirmed": true,
                "block_height": block_height,
                "block_hash": block_hash_hex,
                "block_time": block_time,
            }),
        );
        assert_spends_from(&tx, from);
        tx
    }

    /// A confirmed Singleton-beacon transaction announcing `signal` from the
    /// beacon at `from`, with the txid given as the display-order hex Esplora
    /// reports (the `txid` JSON field is display order), in the all-zero
    /// block. For tests whose outcome depends on how two txids compare.
    fn confirmed_signal_tx_with_txid(
        signal: Sha256Hash,
        block_height: u32,
        block_time: i64,
        txid_display_hex: &str,
        from: &str,
    ) -> Transaction {
        let tx = synthetic_tx(
            txid_display_hex,
            vec![beacon_input(from)],
            &[signal_script(signal)],
            confirmed_status(block_height, block_time),
        );
        assert_spends_from(&tx, from);
        tx
    }

    /// The `versionId` option `n`.
    fn requested_version(n: u64) -> VersionId {
        VersionId::try_from(n).expect("a versionId")
    }

    /// The `versionTime` option at a unix timestamp (seconds).
    fn version_time_at(secs: i64) -> VersionTime {
        VersionTime::try_from(secs).expect("a versionTime")
    }

    /// A `DateTime<Utc>` from a unix timestamp (seconds).
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("in-range unix timestamp")
    }

    /// The all-zero block hash every synthetic confirmed status carries
    /// (`confirmed_signal_tx`).
    fn zero_block_hash() -> BlockHash {
        "00".repeat(32)
            .parse()
            .expect("64 hex zeros parse as a block hash")
    }

    /// Header timestamp of the synthetic block that confirms the `expires`
    /// signal in the block-mediantime tests.
    const HEADER_TIME: i64 = 1_700_000_000;
    /// `expires` an hour after the header time.
    const EXPIRES: i64 = 1_700_003_600;

    /// A v2 update against `chain_initial_document` whose proof carries
    /// `expires` (= `EXPIRES`) and no `created`, with the sidecar holding it and
    /// the confirmed Singleton signal announcing it at `HEADER_TIME`.
    fn update_with_expires() -> (InitialDocument, Update, Transaction) {
        let (did, initial) = chain_initial_document();
        let document = Document::from(initial.clone());
        let vm_id = format!("{}#initialKey", did.encode());
        let update = signed_update_with_expires(
            &document,
            &did,
            &vm_id,
            &chain_benign_patch(&vm_id),
            NonZeroU64::new(2).expect("2 is non-zero"),
        );
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            100,
            HEADER_TIME,
            0xd1,
            &chain_first_beacon(&initial),
        );
        (initial, update, tx)
    }

    /// Sign `patch` against `document` targeting `target`, with the proof
    /// carrying `expires` (= `EXPIRES`) and no `created`.
    fn signed_update_with_expires(
        document: &Document,
        did: &crate::identifier::Did,
        vm_id: &str,
        patch: &json_patch::Patch,
        target: NonZeroU64,
    ) -> Update {
        let (unsigned, _, _) = document
            .construct_unsigned_update(patch, target)
            .expect("update constructs against the given document");
        crate::test_signing::sign_unsigned_update_for_test(
            &unsigned,
            did,
            vm_id,
            &chain_secret_key(),
            None,
            Some(ts(EXPIRES)),
        )
    }

    /// Drive `update_with_expires` from Init through the first signal round and
    /// return the `BlockRequests` the resolver must raise for it.
    fn drive_to_block_requests() -> (Resolver<WaitingForBlockTimes>, Vec<esploda::Req>) {
        let (initial, update, tx) = update_with_expires();
        drive_first_round_to_block_requests(initial, vec![update], tx)
    }

    /// Drive `initial` (with `sidecar_updates` as the sidecar) from Init through
    /// a first signal round carrying `tx` and return the `BlockRequests` the
    /// resolver must raise for it. The sidecar is fixed at `Resolver::new`, so
    /// every update a later round will announce must already be in it.
    fn drive_first_round_to_block_requests(
        initial: InitialDocument,
        sidecar_updates: Vec<Update>,
        tx: Transaction,
    ) -> (Resolver<WaitingForBlockTimes>, Vec<esploda::Req>) {
        let sidecar = SidecarData::new(None, sidecar_updates, None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        assert!(
            resolver.block_mediantimes.is_empty(),
            "a fresh resolver holds no block mediantimes"
        );

        let ResolverState::Requests(next_state, requests) = resolver
            .resolve()
            .expect("Init step yields beacon requests")
        else {
            panic!("expected Requests from Init step");
        };
        let transactions = history_under_first_request(&requests, vec![tx]);
        match next_state
            .process_responses(transactions)
            .resolve()
            .expect("a proof carrying expires asks for the block, not an error")
        {
            ResolverState::BlockRequests(next, requests) => (next, requests),
            other => panic!("expected BlockRequests for a proof carrying expires, got {other:?}"),
        }
    }

    /// Drive a post-`process_block_times` resolver to its terminal state with
    /// empty beacon rounds; a second block request is a test failure.
    fn drive_after_block_times(resolver: Resolver) -> Result<ResolutionResult, Btcr2Error> {
        let mut state = resolver.resolve()?;
        loop {
            match state {
                ResolverState::Resolved(result) => break Ok(result),
                ResolverState::Requests(next, _requests) => {
                    state = next.process_responses(HashMap::new()).resolve()?;
                }
                ResolverState::ContentRequests(next, _hashes) => {
                    state = next.process_content(HashMap::new()).resolve()?;
                }
                ResolverState::BlockRequests(..) => {
                    panic!("the resolver asked for a block it was already given")
                }
            }
        }
    }

    /// Answer the first-round block request for the all-zero block with a
    /// mediantime `expires` is not before, and step the resolver once: the v2
    /// apply happens and the FSM asks for the next beacon round, whose
    /// requests are returned so the answer can be keyed by their address.
    fn answer_first_block_and_expect_next_round(
        next: Resolver<WaitingForBlockTimes>,
    ) -> (
        Resolver<WaitingForResponses>,
        HashMap<BeaconType, Vec<esploda::Req>>,
    ) {
        let mut mediantimes = HashMap::new();
        mediantimes.insert(zero_block_hash(), ts(HEADER_TIME - 3600));
        match next
            .process_block_times(mediantimes)
            .resolve()
            .expect("the first-round update applies once its block time is known")
        {
            ResolverState::Requests(next, requests) => (next, requests),
            other => panic!("expected the next beacon round after the first apply, got {other:?}"),
        }
    }

    /// A v2 update whose proof carries `expires` AND appends the rotated
    /// beacon, with its confirmed Singleton signal at `HEADER_TIME` in the
    /// all-zero block. The beacon-set change is what gives the resolver a
    /// second beacon round to announce more signals in; a benign v2 would
    /// resolve straight after round 1 (every address is queried once).
    fn rotating_update_with_expires()
    -> (crate::identifier::Did, InitialDocument, Update, Transaction) {
        let (did, initial) = chain_initial_document();
        let document = Document::from(initial.clone());
        let vm_id = format!("{}#initialKey", did.encode());
        let update = signed_update_with_expires(
            &document,
            &did,
            &vm_id,
            &chain_beacon_rotation_patch(&did),
            NonZeroU64::new(2).expect("2 is non-zero"),
        );
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            100,
            HEADER_TIME,
            0xd1,
            &chain_first_beacon(&initial),
        );
        (did, initial, update, tx)
    }

    /// A duplicate announcement of an already-applied update never costs a
    /// block request, even when its proof carries `expires`: a signal with
    /// `targetVersionId <= current_version_id` only runs the duplicate check
    /// and never reads the block time, so there is nothing to fetch.
    ///
    /// The duplicate sits in a DIFFERENT block from the first announcement: a
    /// same-block duplicate would pass vacuously because the resolver already
    /// holds that block's mediantime from round 1.
    #[test]
    fn resolver_never_requests_blocks_for_duplicate_announcements() {
        let (_did, initial, update, tx) = rotating_update_with_expires();
        let (next, requests) =
            drive_first_round_to_block_requests(initial, vec![update.clone()], tx);
        assert_eq!(
            requests.len(),
            1,
            "round 1: one confirming block, one request"
        );
        let (next, requests) = answer_first_block_and_expect_next_round(next);

        let duplicate = confirmed_signal_tx_in_block(
            update.json_document_hash(),
            105,
            HEADER_TIME + 600,
            &"11".repeat(32),
            0xd2,
            ROTATED_BEACON_ADDRESS,
        );
        let transactions = history_under_first_request(&requests, vec![duplicate]);
        let result = match next
            .process_responses(transactions)
            .resolve()
            .expect("a duplicate announcement is not an error")
        {
            ResolverState::Resolved(result) => result,
            ResolverState::Requests(next, _requests) => {
                drive_after_block_times(next.process_responses(HashMap::new()))
                    .expect("empty rounds resolve")
            }
            other @ ResolverState::BlockRequests(..) => {
                panic!("a duplicate announcement must not ask for its block, got {other:?}")
            }
            ResolverState::ContentRequests(..) => {
                panic!("the duplicate announces an update the sidecar holds, so nothing is missing")
            }
        };
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// A round mixing a duplicate announcement (already applied v2, block
    /// `11..11`) with an applicable v3 update whose proof carries `expires`
    /// (block `22..22`) asks for exactly ONE block — the applicable signal's —
    /// and, once answered, applies v3.
    #[test]
    fn resolver_requests_only_the_applicable_block_in_a_mixed_round() {
        let (did, initial, update1, tx1) = rotating_update_with_expires();
        let vm_id = format!("{}#initialKey", did.encode());

        let mut after1 = initial.clone();
        after1
            .apply_update(&update1, &AnnouncingBlock::fixed())
            .expect("update #1 applies to the initial document");
        let update2 = signed_update_with_expires(
            &Document::from(after1),
            &did,
            &vm_id,
            &chain_benign_patch(&vm_id),
            NonZeroU64::new(3).expect("3 is non-zero"),
        );

        let (next, requests) = drive_first_round_to_block_requests(
            initial,
            vec![update1.clone(), update2.clone()],
            tx1,
        );
        assert_eq!(
            requests.len(),
            1,
            "round 1: one confirming block, one request"
        );
        let (next, requests) = answer_first_block_and_expect_next_round(next);

        let duplicate = confirmed_signal_tx_in_block(
            update1.json_document_hash(),
            105,
            HEADER_TIME + 600,
            &"11".repeat(32),
            0xd3,
            ROTATED_BEACON_ADDRESS,
        );
        let applicable = confirmed_signal_tx_in_block(
            update2.json_document_hash(),
            106,
            HEADER_TIME + 1200,
            &"22".repeat(32),
            0xd4,
            ROTATED_BEACON_ADDRESS,
        );
        let transactions = history_under_first_request(&requests, vec![duplicate, applicable]);
        let (next, requests) = match next
            .process_responses(transactions)
            .resolve()
            .expect("an applicable proof carrying expires asks for its block")
        {
            ResolverState::BlockRequests(next, requests) => (next, requests),
            other => panic!("expected BlockRequests for the applicable signal, got {other:?}"),
        };
        assert_eq!(
            requests.len(),
            1,
            "only the applicable signal's block is requested, got {:?}",
            requests
                .iter()
                .map(|r| r.uri().path().to_string())
                .collect::<Vec<_>>()
        );
        let path = requests[0].uri().path().to_string();
        assert!(
            path.ends_with(&format!("/block/{}", "22".repeat(32))),
            "the request is for the applicable signal's block, got {path}"
        );

        let block_22: BlockHash = "22"
            .repeat(32)
            .parse()
            .expect("64 hex digits parse as a block hash");
        let mut mediantimes = HashMap::new();
        mediantimes.insert(block_22, ts(HEADER_TIME - 3600));
        let result = drive_after_block_times(next.process_block_times(mediantimes))
            .expect("expires after the mediantime applies");
        assert_eq!(result.document_metadata.version_id.get(), 3);
    }

    /// A sidecar update whose proof carries `expires` makes the resolver ask
    /// for the confirming block's mediantime — one `GET /block/{hash}` — and,
    /// once given a mediantime `expires` is not before, applies the update.
    #[test]
    fn resolver_requests_block_mediantime_when_a_proof_carries_expires() {
        let (next, requests) = drive_to_block_requests();
        assert_eq!(requests.len(), 1, "one confirming block, one request");
        let path = requests[0].uri().path().to_string();
        assert!(
            path.ends_with(
                "/block/0000000000000000000000000000000000000000000000000000000000000000"
            ),
            "the request is GET /block/{{hash}} for the confirming block, got {path}"
        );

        let mut mediantimes = HashMap::new();
        mediantimes.insert(zero_block_hash(), ts(HEADER_TIME - 3600));
        let result = drive_after_block_times(next.process_block_times(mediantimes))
            .expect("expires after the mediantime applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// The fetched mediantime is what `expires` is checked against: a
    /// mediantime after `expires` rejects the update as INVALID_DID_UPDATE.
    #[test]
    fn resolver_rejects_expires_before_the_fetched_mediantime() {
        let (next, _requests) = drive_to_block_requests();
        let mut mediantimes = HashMap::new();
        mediantimes.insert(zero_block_hash(), ts(EXPIRES + 1));
        let err = drive_after_block_times(next.process_block_times(mediantimes))
            .expect_err("expires before the mediantime must be rejected");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("expires is before the announcing block"),
                    "unexpected rejection message: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// Answering the block round without the requested block is a typed
    /// error naming the block, not an apply and not a second request.
    #[test]
    fn resolver_errors_when_the_requested_mediantime_is_not_supplied() {
        let (next, _requests) = drive_to_block_requests();
        let err = next
            .process_block_times(HashMap::new())
            .resolve()
            .expect_err("a withheld mediantime must not apply the update");
        match err.driver_error() {
            Some(DriverError::MissingBlockMediantime { block_hash }) => {
                assert_eq!(*block_hash, zero_block_hash());
            }
            other => panic!("expected MissingBlockMediantime, got {other:?} from {err:?}"),
        }
        // A driver precondition, not a judgement of the update: it is an
        // INTERNAL_ERROR, so it can never be reported as INVALID_DID_UPDATE.
        assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
        let detail = err.problem_details()["detail"].to_string();
        assert!(
            detail.contains(&zero_block_hash().to_string()),
            "the detail names the block that was not supplied: {detail}"
        );
    }

    /// A spec outcome of a walk is a statement about the DID, not a driver
    /// precondition: it keeps its own code and has no driver error behind
    /// it, whether it is raised bare or carries a cause.
    #[test]
    fn a_spec_error_has_no_driver_error() {
        let late =
            Btcr2Error::late_publishing("found targetVersionId 3 while the current versionId is 1");
        assert_eq!(late.code(), ErrorCode::LatePublishing, "{late:?}");
        assert!(late.driver_error().is_none(), "{late:?}");

        let missing = Btcr2Error::missing_update_data(Sha256Hash::from([0u8; 32]));
        assert_eq!(missing.code(), ErrorCode::MissingUpdateData, "{missing:?}");
        assert!(missing.driver_error().is_none(), "{missing:?}");

        let caused = Btcr2Error::invalid_did_update("the patch does not apply")
            .with_source(std::io::Error::other("a cause that is not a driver error"));
        assert!(caused.driver_error().is_none(), "{caused:?}");

        // An INTERNAL_ERROR raised for another reason is not a driver
        // precondition either: only a DriverError source makes one.
        let internal = Btcr2Error::internal_error("something else failed");
        assert!(internal.driver_error().is_none(), "{internal:?}");
    }

    /// Updates whose proofs carry no `expires` never trigger a block request:
    /// the chained two-update drive still reaches version 3 through
    /// `Requests` rounds only (the `BlockRequests` arm in `drive_to_resolved`
    /// panics).
    #[test]
    fn resolver_never_requests_blocks_without_expires() {
        let (initial, update1, update2) = chained_two_updates();
        let tx1 = confirmed_signal_tx(
            update1.json_document_hash(),
            100,
            HEADER_TIME,
            0xe1,
            &chain_first_beacon(&initial),
        );
        let tx2 = confirmed_signal_tx(
            update2.json_document_hash(),
            101,
            HEADER_TIME + 600,
            0xe2,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        assert!(resolver.block_mediantimes.is_empty());

        let result = drive_to_resolved(resolver, vec![tx1, tx2]);
        assert_eq!(result.document_metadata.version_id.get(), 3);
    }

    /// Extract the block hash from a `/block/{hash}` request path. The hash is
    /// the routing key into [`ChainFixture::blocks`], for the same reason
    /// [`address_from_txs_uri`] keys on the address.
    fn block_hash_from_block_uri(uri: &esploda::http::Uri) -> &str {
        let path = uri.path();
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let n = segments.len();
        if n >= 2 && segments[n - 2] == "block" {
            segments[n - 1]
        } else {
            panic!(
                "the resolver requested `{path}`, which is not a `/block/{{hash}}` endpoint. \
                 The capture harness routes block requests on the hash in that path."
            )
        }
    }

    /// Parse a captured `/block/{hash}` body the way the client does: the
    /// `id` field is the key, `mediantime` the value.
    fn block_mediantime_from_fixture_body(body: &serde_json::Value) -> (BlockHash, DateTime<Utc>) {
        let block_hash: BlockHash = body["id"]
            .as_str()
            .expect("a captured block body carries a string `id`")
            .parse()
            .expect("a captured block body's `id` is a hex block hash");
        let mediantime = ts(body["mediantime"]
            .as_i64()
            .expect("a captured block body carries an integer `mediantime`"));
        (block_hash, mediantime)
    }

    /// How many request rounds a captured replay may take before it is treated
    /// as non-terminating. Three is already more than any committed scenario
    /// needs (a genesis round plus one per beacon rotation); eight leaves room
    /// without letting a resolver that never converges hang the test run.
    const CAPTURE_ROUND_BOUND: usize = 8;

    /// Drive the FSM to a terminal state, serving every request from `fixture`,
    /// and return the address set requested in EACH round, in round order.
    ///
    /// Mirrors `did_btcr2_client::Client::resolve` exactly: read the requests
    /// out of `ResolverState::Requests`, serve each one, feed the results back
    /// keyed by the address each request named. The ONE difference is where
    /// the bytes come from.
    ///
    /// The round log is built here rather than bolted on later because it is how
    /// the deactivation short-circuit becomes OBSERVABLE: "process no further
    /// beacon signals" is a claim about a request that must NOT be made, and
    /// only a record of what WAS requested can check it. Returning it costs
    /// nothing for callers that ignore it.
    fn drive_capture_rounds(
        resolver: Resolver,
        fixture: &ChainFixture,
        id: &str,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<String>>) {
        drive_capture_within(resolver, fixture, id, CAPTURE_ROUND_BOUND)
    }

    /// [`drive_capture_rounds`] with the round bound spelled out, so the
    /// non-termination guard can be exercised without minting eight chained
    /// beacon rotations to reach the real bound. It has no content: every
    /// content round is answered not available.
    fn drive_capture_within(
        resolver: Resolver,
        fixture: &ChainFixture,
        id: &str,
        max_rounds: usize,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<String>>) {
        drive_capture_with_store(resolver, fixture, &CasStore::empty(), id, max_rounds)
    }

    /// [`drive_capture_within`] answering the resolver's content rounds from
    /// `store`, the way the client answers them from its content source: a
    /// replayed vector fetches its genesis document, updates and CAS
    /// Announcements by hash from its network's fixture store.
    fn drive_capture_with_store(
        resolver: Resolver,
        fixture: &ChainFixture,
        store: &CasStore,
        id: &str,
        max_rounds: usize,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<String>>) {
        let mut rounds: Vec<Vec<String>> = Vec::new();
        let mut state = match resolver.resolve() {
            Ok(state) => state,
            Err(e) => return (Err(e), rounds),
        };

        loop {
            let (next_state, beacons) = match state {
                ResolverState::Resolved(result) => return (Ok(result), rounds),
                ResolverState::Requests(next_state, beacons) => (next_state, beacons),
                ResolverState::BlockRequests(next_state, requests) => {
                    // An update proof carries `expires`: serve each
                    // `/block/{hash}` body from the fixture's `blocks` map,
                    // keyed by the body's own `id` the way the client does.
                    let mut requested: Vec<String> = Vec::new();
                    let mut mediantimes: HashMap<BlockHash, DateTime<Utc>> = HashMap::new();
                    for req in &requests {
                        let hash = block_hash_from_block_uri(req.uri());
                        requested.push(format!("block/{hash}"));
                        let body = fixture.blocks.get(hash).unwrap_or_else(|| {
                            panic!(
                                "{id}: the resolver asked for block {hash} (an update proof \
                                 carries `expires`) but the fixture holds no `/block/{hash}` \
                                 body; re-run capture — `cargo run -p chain-capture -- capture \
                                 --network {} --vector {id}`. Rounds so far: {rounds:?}",
                                fixture.network
                            )
                        });
                        let (block_hash, mediantime) = block_mediantime_from_fixture_body(body);
                        mediantimes.insert(block_hash, mediantime);
                    }
                    rounds.push(requested);
                    state = match next_state.process_block_times(mediantimes).resolve() {
                        Ok(state) => state,
                        Err(e) => return (Err(e), rounds),
                    };
                    continue;
                }
                ResolverState::ContentRequests(next_state, hashes) => {
                    // Only the requested hashes the store holds are answered:
                    // an unrequested one is a driver error, and a requested
                    // one the store lacks is not available. The round is not
                    // a beacon round, so it is not logged.
                    state = match next_state.process_content(store.answer(&hashes)).resolve() {
                        Ok(state) => state,
                        Err(e) => return (Err(e), rounds),
                    };
                    continue;
                }
            };

            if rounds.len() >= max_rounds {
                panic!(
                    "{id}: the resolver was still requesting beacon signals after \
                     {max_rounds} round(s) and has not converged. Rounds so far: {rounds:?}"
                );
            }

            // Logged BEFORE anything is served, so the unrouted-address panic
            // below can print what this round asked for.
            let requested: Vec<String> = beacons
                .values()
                .flatten()
                .map(|req| address_from_txs_uri(req.uri()).to_string())
                .collect();
            rounds.push(requested);

            let mut responses: HashMap<String, Vec<Transaction>> = HashMap::new();
            for req in beacons.into_values().flatten() {
                let address = address_from_txs_uri(req.uri());
                let txs = fixture.addresses.get(address).unwrap_or_else(|| {
                    panic!(
                        "{id}: no captured response for address {address}; re-run capture \
                         or add the address — `cargo run -p chain-capture -- capture \
                         --network {} --vector {id}`. Rounds so far: {rounds:?}",
                        fixture.network
                    )
                });
                // A key present with an empty list IS a captured state and
                // is served as zero transactions; only an ABSENT key is a
                // failure, which is why the lookup above does not default.
                responses
                    .entry(address.to_string())
                    .or_default()
                    .extend(txs.iter().cloned());
            }

            state = match next_state.process_responses(responses).resolve() {
                Ok(state) => state,
                Err(e) => return (Err(e), rounds),
            };
        }
    }

    /// Drive to a terminal state, discarding the round log.
    ///
    /// Thin wrapper over [`drive_capture_rounds`] for the callers that only need
    /// the result.
    fn drive_to_resolved_from_capture(
        resolver: Resolver,
        fixture: &ChainFixture,
        id: &str,
    ) -> Result<ResolutionResult, Btcr2Error> {
        drive_capture_rounds(resolver, fixture, id).0
    }

    /// A regtest set whose genesis document is fetched by hash and that
    /// records no signals: it resolves at version 1 with nothing but its
    /// genesis document fetched.
    const CAS_GENESIS_SET: &str = "regtest/x1/qghp0w22";

    /// A regtest set announced through a CAS beacon: its genesis document,
    /// the cohort's CAS Announcement and its update are all fetched by hash.
    const CAS_BEACON_SET: &str = "regtest/x1/qg5kgjm0";

    /// The discovered test-suite set `id`, or `None` when the submodule is
    /// absent.
    fn suite_vector_or_skip(id: &str) -> Option<Vector> {
        let vectors = discovered_vectors_or_skip()?;
        Some(
            vectors
                .into_iter()
                .find(|v| v.id == id)
                .unwrap_or_else(|| panic!("{id}: the set is not discovered in the test-suite")),
        )
    }

    /// The JSON Document Hash of a vector document, the hash the resolver
    /// asks for it by.
    fn vector_document_hash(value: &serde_json::Value, ctx: &str) -> Sha256Hash {
        assert!(!value.is_null(), "{ctx}: the vector carries the document");
        crate::jcs::hash(value).unwrap_or_else(|e| panic!("{ctx}: the document hashes: {e}"))
    }

    /// The hash of a set's genesis document, from its `other.json`.
    fn vector_genesis_hash(vector: &Vector) -> Sha256Hash {
        vector_document_hash(
            &vector.fixture("other.json")["genesisDocument"],
            &format!("{} other.json genesisDocument", vector.id),
        )
    }

    /// A set whose genesis document is fetched by hash resolves to its
    /// `resolve/output.json` through the fixture store, which was asked for
    /// that document and nothing else.
    #[test]
    fn a_cas_genesis_set_resolves_from_the_store() {
        let Some(vector) = suite_vector_or_skip(CAS_GENESIS_SET) else {
            return;
        };
        assert!(
            vector.signals.is_none(),
            "{CAS_GENESIS_SET}: the set records no signals and replays no chain"
        );
        let store = read_cas_store(&vector.corpus, &vector.network_dir);
        let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
        drive_case(
            &vector,
            "resolve",
            &vector.outcome,
            None,
            &store,
            &DIVERGENCES,
            &mut causes,
        );
        causes.finish();
        assert_eq!(
            store.requested(),
            HashSet::from([vector_genesis_hash(&vector)])
        );
        assert!(store.missing().is_empty(), "{:?}", store.missing());
    }

    /// A CAS-beacon set replayed off its chain snapshot resolves to its
    /// `resolve/output.json` through the fixture store, which was asked for
    /// exactly its genesis document, the CAS Announcement its signal carries
    /// the hash of (`test-suite/regtest/x1/qg5kgjm0/signals.json`), and the
    /// update that announcement names for the DID.
    #[test]
    fn a_cas_beacon_set_resolves_from_the_store() {
        let Some(vector) = suite_vector_or_skip(CAS_BEACON_SET) else {
            return;
        };
        let fixture = replay_fixture(&vector).expect("the set replays its chain snapshot");
        let store = read_cas_store(&vector.corpus, &vector.network_dir);
        let mut causes = CauseCheck::new(NEGATIVE_SET_EXPECTATIONS);
        drive_case(
            &vector,
            "resolve",
            &vector.outcome,
            Some(&fixture),
            &store,
            &DIVERGENCES,
            &mut causes,
        );
        causes.finish();

        let signals = vector.fixture("signals.json");
        let entries = signals.as_array().expect("signals.json is an array");
        assert_eq!(entries.len(), 1, "{CAS_BEACON_SET}: one signal");
        let signal_bytes = field_str(&entries[0], "signalBytes", CAS_BEACON_SET);
        let announcement =
            Sha256Hash::try_from(hex::decode(signal_bytes).expect("signalBytes is hex"))
                .expect("signalBytes is a SHA-256");
        let update = vector_document_hash(
            &vector.fixture("update/output.json")["signedUpdate"],
            &format!("{CAS_BEACON_SET} update/output.json signedUpdate"),
        );
        assert_eq!(
            store.requested(),
            HashSet::from([vector_genesis_hash(&vector), announcement, update])
        );
        assert!(store.missing().is_empty(), "{:?}", store.missing());
    }

    /// The same CAS-beacon set replayed with an empty store stops at its
    /// genesis document, not available (did-btcr2/src/operations/resolve.md:87):
    /// the store is what answers the content rounds.
    #[test]
    fn without_the_store_a_cas_genesis_set_is_missing_genesis_document() {
        use crate::identifier::Did;

        let Some(vector) = suite_vector_or_skip(CAS_BEACON_SET) else {
            return;
        };
        let fixture = replay_fixture(&vector).expect("the set replays its chain snapshot");
        let input = vector.fixture("resolve/input.json");
        let did: Did = field_str(&input, "did", CAS_BEACON_SET)
            .parse()
            .expect("the vector's DID parses");
        let resolver = Document::resolve(&did, case_options(&input, Some(&fixture), &vector.id))
            .expect("the resolver accepts the vector");
        let empty = CasStore::empty();
        let err = drive_capture_with_store(
            resolver,
            &fixture,
            &empty,
            CAS_BEACON_SET,
            CAPTURE_ROUND_BOUND,
        )
        .0
        .expect_err("without its genesis document the set does not resolve");
        assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err}");
        let genesis = vector_genesis_hash(&vector);
        assert_eq!(empty.requested(), HashSet::from([genesis]));
        assert_eq!(empty.missing(), HashSet::from([genesis]));
    }

    /// Where `store` and the hashes requested of it differ, one line per
    /// object, named by its CID (the file name under `fixtures/cas/`): a
    /// requested hash the store lacks, then a held one nothing requested.
    /// Empty when the two sets are equal.
    fn cas_store_request_mismatches(network_dir: &str, store: &CasStore) -> Vec<String> {
        let cids = |hashes: HashSet<Sha256Hash>| {
            let mut cids: Vec<String> = hashes
                .into_iter()
                .map(|hash| crate::cid::Cid::from(hash).to_string())
                .collect();
            cids.sort();
            cids
        };
        let requested = store.requested();
        let unrequested: HashSet<Sha256Hash> = store
            .hashes()
            .into_iter()
            .filter(|hash| !requested.contains(hash))
            .collect();
        let mut problems: Vec<String> = cids(store.missing())
            .into_iter()
            .map(|cid| format!("  {cid}: requested but not in fixtures/cas/{network_dir}"))
            .collect();
        problems.extend(cids(unrequested).into_iter().map(|cid| {
            format!("  {cid}: in fixtures/cas/{network_dir} but no driven row requests it")
        }));
        problems
    }

    /// Per network, the hashes the driven positive Resolve rows request —
    /// the main pass and both walk probes, through the same driver the ledger
    /// uses — are exactly the objects of that network's CAS store: nothing
    /// missing, nothing extra. The store is read off disk and the expectation
    /// derived from the resolver's own requests, so no CID is written here; a
    /// stale or missing object fails by name.
    ///
    /// Negative rows are left out: a set that withholds content on purpose
    /// requests a hash the store must not hold.
    #[test]
    fn the_cas_store_holds_exactly_what_the_driven_rows_request() {
        let Some(vectors) = discovered_vectors_or_skip() else {
            return;
        };
        let driven: Vec<Vector> = vectors
            .iter()
            .filter(|v| {
                !v.is_negative() && v.should_drive_with(AssertionKind::Resolve, SKIP_OVERRIDES)
            })
            .cloned()
            .collect();
        let networks: BTreeSet<&str> = vectors.iter().map(|v| v.network_dir.as_str()).collect();
        let stores: BTreeMap<String, CasStore> = networks
            .into_iter()
            .map(|network| {
                (
                    network.to_string(),
                    read_cas_store(&Corpus::test_suite(), network),
                )
            })
            .collect();

        // Each row is driven on its own: a row that fails on a missing object
        // panics inside the driver, and catching it per row lets every other
        // row still record its requests, so the comparison below names only
        // the objects that really differ.
        let mut failed_rows = Vec::new();
        for vector in &driven {
            let drive = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drive_resolve_rows_from(
                    std::slice::from_ref(vector),
                    SKIP_OVERRIDES,
                    &DIVERGENCES,
                    NEGATIVE_SET_EXPECTATIONS,
                    Some(&stores),
                );
            }));
            if let Err(payload) = drive {
                let message = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                    .unwrap_or_default();
                failed_rows.push(format!("  {}: {message}", vector.id));
            }
        }
        let problems: Vec<String> = stores
            .iter()
            .flat_map(|(network, store)| cas_store_request_mismatches(network, store))
            .collect();
        assert!(
            problems.is_empty(),
            "the CAS fixtures differ from what the driven vectors request:\n{}\nRe-create a \
             network's store with the chain-capture command in crates/chain-capture/RUNBOOK.md, \
             Part 0. Rows that failed:\n{}",
            problems.join("\n"),
            failed_rows.join("\n")
        );
        assert!(
            failed_rows.is_empty(),
            "driven rows failed although the store holds what they request:\n{}",
            failed_rows.join("\n")
        );

        // Vacuity guard: every network's store is non-empty and requested.
        for (network, store) in &stores {
            assert_ne!(store.len(), 0, "{network}: the CAS store holds objects");
            assert_eq!(store.requested().len(), store.len(), "{network}");
        }
    }

    /// The comparison names each differing object by CID in its direction: a
    /// requested hash the store lacks, and every held object nothing
    /// requested. Read off the in-repository regtest store, so it never skips.
    #[test]
    fn cas_store_request_mismatches_name_both_directions() {
        let store = read_cas_store(&Corpus::test_suite(), "regtest");
        let mut held: Vec<Sha256Hash> = store.hashes().into_iter().collect();
        held.sort_by_key(|hash| *hash.as_bytes());
        assert!(held.len() > 1, "the regtest store holds several objects");
        let absent = Sha256Hash::from([0u8; 32]);
        assert!(!held.contains(&absent));

        let _ = store.answer(&[held[0], absent]);
        let problems = cas_store_request_mismatches("regtest", &store);
        let absent_cid = crate::cid::Cid::from(absent).to_string();
        assert_eq!(
            problems[0],
            format!("  {absent_cid}: requested but not in fixtures/cas/regtest")
        );
        assert_eq!(
            problems.len(),
            held.len(),
            "one absent plus every unrequested object"
        );
        for hash in &held[1..] {
            let cid = crate::cid::Cid::from(*hash).to_string();
            assert!(
                problems.contains(&format!(
                    "  {cid}: in fixtures/cas/regtest but no driven row requests it"
                )),
                "{cid}: {problems:?}"
            );
        }
        let first = crate::cid::Cid::from(held[0]).to_string();
        assert!(
            !problems.iter().any(|p| p.contains(&first)),
            "a requested, held object is not reported"
        );

        // Every held object requested and nothing else: no difference.
        let exact = read_cas_store(&Corpus::test_suite(), "regtest");
        let _ = exact.answer(&held);
        assert!(cas_store_request_mismatches("regtest", &exact).is_empty());
    }

    /// Drive a resolver FSM to its terminal state over a single batch of
    /// Singleton-beacon transactions, mirroring `resolve_with_no_signals`'s
    /// drive-to-terminal shape and surfacing any FSM error to the caller.
    fn try_drive_to_resolved(
        resolver: Resolver,
        txs: Vec<Transaction>,
    ) -> Result<ResolutionResult, Btcr2Error> {
        try_drive_with_history(resolver, |requests| {
            history_under_first_request(requests, txs)
        })
    }

    /// [`try_drive_to_resolved`] with the first round's answer built by
    /// `history` from that round's requests, for a test that serves a
    /// transaction under a beacon it does not spend from on purpose.
    fn try_drive_with_history(
        resolver: Resolver,
        history: impl FnOnce(
            &HashMap<BeaconType, Vec<esploda::Req>>,
        ) -> HashMap<String, Vec<Transaction>>,
    ) -> Result<ResolutionResult, Btcr2Error> {
        let ResolverState::Requests(next_state, requests) = resolver.resolve()? else {
            panic!("expected Requests from Init step");
        };
        let transactions = history(&requests);
        let mut state = next_state.process_responses(transactions).resolve()?;
        loop {
            match state {
                ResolverState::Resolved(result) => break Ok(result),
                ResolverState::Requests(next, _requests) => {
                    state = next.process_responses(HashMap::new()).resolve()?;
                }
                ResolverState::ContentRequests(next, _hashes) => {
                    state = next.process_content(HashMap::new()).resolve()?;
                }
                ResolverState::BlockRequests(..) => {
                    panic!("unexpected block request: no update in this test carries proof.expires")
                }
            }
        }
    }

    /// [`try_drive_to_resolved`] for the callers that expect success.
    fn drive_to_resolved(resolver: Resolver, txs: Vec<Transaction>) -> ResolutionResult {
        try_drive_to_resolved(resolver, txs)
            .expect("the resolver reaches a terminal state without error")
    }

    /// Guard (Task 1 anti-vacuity): the in-memory chain's FIRST update's
    /// `source_hash` equals the locally-constructed initial document's `hash()`.
    /// This is what makes the apply loop actually APPLY update1 rather than
    /// reject it at the sourceHash check (resolve.md "Apply update" step 1) — the
    /// precondition for every full-drive test below to be
    /// non-vacuous.
    #[test]
    fn chained_two_updates_chains_to_initial_doc() {
        let (initial, update1, update2) = chained_two_updates();
        assert_eq!(
            update1.source_hash,
            initial.hash().unwrap(),
            "update1.sourceHash must equal the locally-built initial doc hash"
        );
        assert_eq!(
            u64::from(update1.target_version_id),
            2,
            "update1 targets version 2"
        );
        assert_eq!(
            u64::from(update2.target_version_id),
            3,
            "update2 targets version 3"
        );
    }

    /// A block hash from a repeated byte, for tests that need signals in
    /// distinct blocks.
    fn block_hash_of(byte: u8) -> BlockHash {
        format!("{byte:02x}")
            .repeat(32)
            .parse()
            .expect("64 hex digits parse as a block hash")
    }

    /// Drive a resolver to its terminal state over one batch of
    /// Singleton-beacon transactions, answering every block request from
    /// `mediantimes` (a block the map does not hold is a test failure) and
    /// returning the block hashes that were requested alongside the result.
    fn try_drive_serving_blocks(
        resolver: Resolver,
        txs: Vec<Transaction>,
        mediantimes: &HashMap<BlockHash, DateTime<Utc>>,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<BlockHash>) {
        let mut requested = Vec::new();
        let mut state = match resolver.resolve() {
            Ok(state) => state,
            Err(e) => return (Err(e), requested),
        };
        let mut first_round = Some(txs);
        loop {
            state = match state {
                ResolverState::Resolved(result) => return (Ok(result), requested),
                ResolverState::Requests(next, requests) => {
                    let transactions = match first_round.take() {
                        Some(txs) => history_under_first_request(&requests, txs),
                        None => HashMap::new(),
                    };
                    match next.process_responses(transactions).resolve() {
                        Ok(state) => state,
                        Err(e) => return (Err(e), requested),
                    }
                }
                ResolverState::BlockRequests(next, requests) => {
                    let mut answers = HashMap::new();
                    for req in &requests {
                        let hash: BlockHash = block_hash_from_block_uri(req.uri())
                            .parse()
                            .expect("the request path carries a block hash");
                        let mediantime = *mediantimes.get(&hash).unwrap_or_else(|| {
                            panic!(
                                "the resolver asked for block {hash}, which this test did not stage"
                            )
                        });
                        requested.push(hash);
                        answers.insert(hash, mediantime);
                    }
                    match next.process_block_times(answers).resolve() {
                        Ok(state) => state,
                        Err(e) => return (Err(e), requested),
                    }
                }
                ResolverState::ContentRequests(next, _hashes) => {
                    match next.process_content(HashMap::new()).resolve() {
                        Ok(state) => state,
                        Err(e) => return (Err(e), requested),
                    }
                }
            };
        }
    }

    /// A resolution whose `versionTime` falls mid-batch returns the version
    /// in EFFECT at that time, not the batch's final version. Two chained
    /// updates arrive (v2 in block `aa`, v3 in block `bb`) with `mediantime(aa)
    /// < versionTime < mediantime(bb)`; the resolved document is v2, NOT v3.
    /// The per-tuple versionTime check on every tuple above the current
    /// version aborts before applying v3.
    ///
    /// The header timestamps are set the OTHER way round — `aa` after
    /// versionTime, `bb` before it — so a comparison against the header time
    /// would return v3 (or v1). Only the mediantime rule yields v2.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
    /// and footnote 5 (the tuple's block `mediantime` is after `versionTime`).
    #[test]
    fn version_time_mid_batch_returns_the_version_in_effect() {
        let (initial, update1, update2) = chained_two_updates();
        let version_time = 1_700_000_100i64;

        let tx_v2 = confirmed_signal_tx_in_block(
            update1.json_document_hash(),
            100,
            version_time + 500,
            &"aa".repeat(32),
            0xa1,
            &chain_first_beacon(&initial),
        );
        let tx_v3 = confirmed_signal_tx_in_block(
            update2.json_document_hash(),
            200,
            version_time - 500,
            &"bb".repeat(32),
            0xa2,
            &chain_first_beacon(&initial),
        );
        let mediantimes = HashMap::from([
            (block_hash_of(0xaa), ts(version_time - 100)),
            (block_hash_of(0xbb), ts(version_time + 100)),
        ]);

        let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(version_time)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, requested) =
            try_drive_serving_blocks(resolver, vec![tx_v2, tx_v3], &mediantimes);
        let result = result.expect("the walk resolves");

        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "mid-batch versionTime must resolve to the in-effect version (v2) by mediantime, not v3"
        );
        let mut requested = requested;
        requested.sort();
        assert_eq!(
            requested,
            vec![block_hash_of(0xaa), block_hash_of(0xbb)],
            "a versionTime bound asks for every applicable signal's block, once"
        );
    }

    /// An update whose block `mediantime` EQUALS `versionTime` applies: the
    /// comparison has no tolerance and equal is not "after".
    #[test]
    fn version_time_equal_to_the_mediantime_applies_the_update() {
        let (initial, update1, _update2) = chained_two_updates();
        let version_time = 1_700_000_100i64;
        let tx = confirmed_signal_tx_in_block(
            update1.json_document_hash(),
            100,
            version_time + 3600,
            &"aa".repeat(32),
            0xa3,
            &chain_first_beacon(&initial),
        );
        let mediantimes = HashMap::from([(block_hash_of(0xaa), ts(version_time))]);

        let sidecar = SidecarData::new(None, vec![update1], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(version_time)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, _) = try_drive_serving_blocks(resolver, vec![tx], &mediantimes);
        assert_eq!(
            u64::from(
                result
                    .expect("the walk resolves")
                    .document_metadata
                    .version_id
            ),
            2,
            "a mediantime equal to versionTime is not after it: the update applies"
        );
    }

    /// "More recent" is judged on the second and on a fraction the caller
    /// supplies: the second of `versionTime` itself is not later, the next
    /// second is, and so is any later moment of the same second.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:197-201, "Process Next Update"
    /// step 6, and did-btcr2/src/data-structures.md:345.
    #[test]
    fn version_time_compares_with_the_second_and_its_fraction() {
        let (initial, update1, _update2) = chained_two_updates();
        let bound = 1_700_000_100i64;
        for (secs, nanos, expected_version) in [
            (bound - 1, 0, 2),
            (bound - 1, 999_999_999, 2),
            (bound, 0, 2),
            (bound, 1, 1),
            (bound, 500_000_000, 1),
            (bound + 1, 0, 1),
        ] {
            let tx = confirmed_signal_tx_in_block(
                update1.json_document_hash(),
                100,
                bound,
                &"aa".repeat(32),
                0xa4,
                &chain_first_beacon(&initial),
            );
            let mediantime = DateTime::from_timestamp(secs, nanos).expect("in range");
            let mediantimes = HashMap::from([(block_hash_of(0xaa), mediantime)]);
            let options = ResolutionOptions {
                sidecar_data: Some(SidecarData::new(None, vec![update1.clone()], None, None)),
                version_time: Some(version_time_at(bound)),
                ..test_options()
            };
            let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
            let (result, _) = try_drive_serving_blocks(resolver, vec![tx], &mediantimes);
            assert_eq!(
                u64::from(
                    result
                        .expect("the walk resolves")
                        .document_metadata
                        .version_id
                ),
                expected_version,
                "mediantime {secs}.{nanos:09} against versionTime {bound}"
            );
        }
    }

    /// Under a `versionTime` bound the block is required even when no proof
    /// carries `expires`: withholding it is the typed driver error, not an
    /// apply that skipped the bound and not a silent stop.
    #[test]
    fn version_time_bound_requires_the_block_mediantime() {
        let (initial, update1, _update2) = chained_two_updates();
        let tx = confirmed_signal_tx_in_block(
            update1.json_document_hash(),
            100,
            1_700_000_000,
            &"aa".repeat(32),
            0xa4,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![update1], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(1_700_000_100)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        let transactions = history_under_first_request(&requests, vec![tx]);
        let ResolverState::BlockRequests(next, requests) = next
            .process_responses(transactions)
            .resolve()
            .expect("a versionTime bound asks for the block")
        else {
            panic!("expected BlockRequests under a versionTime bound");
        };
        assert_eq!(requests.len(), 1);

        let err = next
            .process_block_times(HashMap::new())
            .resolve()
            .expect_err("a withheld mediantime must not apply the update");
        assert!(
            matches!(err.driver_error(), Some(DriverError::MissingBlockMediantime { block_hash }) if *block_hash == block_hash_of(0xaa)),
            "got {err:?}"
        );
    }

    /// Ordering fold-in: a DUPLICATE announcement of v2 in a block whose
    /// mediantime is AFTER versionTime, processed under the ascending
    /// (target_version_id, block_height, txid in display byte order, beacon
    /// address) sort BEFORE the UNIQUE v3 in a block whose mediantime is
    /// BEFORE versionTime, must NOT abort the loop. v3 IS
    /// still applied. This pins that the versionTime cutoff never fires on a
    /// duplicate tuple (`targetVersionId <= current_version_id`), only on a
    /// tuple above the current version — a naive per-every-tuple check would
    /// abort at the late duplicate and wrongly return v2.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6,
    /// footnote 4.
    #[test]
    fn version_time_cutoff_ignores_duplicate_tuples() {
        let (initial, update1, update2) = chained_two_updates();
        let version_time = 1_700_000_100i64;

        // v2 unique @ height 100, block aa (mediantime < T) -> applied first.
        let tx_v2 = confirmed_signal_tx_in_block(
            update1.json_document_hash(),
            100,
            1_700_000_000,
            &"aa".repeat(32),
            0xb1,
            &chain_first_beacon(&initial),
        );
        // v2 DUPLICATE @ height 200, block bb (mediantime > T) -> processed
        // before v3 under the (tvid, height) sort, must NOT abort the loop.
        let tx_v2_dup = confirmed_signal_tx_in_block(
            update1.json_document_hash(),
            200,
            1_700_000_999,
            &"bb".repeat(32),
            0xb2,
            &chain_first_beacon(&initial),
        );
        // v3 unique @ height 300, block cc (mediantime < T) -> must still apply.
        let tx_v3 = confirmed_signal_tx_in_block(
            update2.json_document_hash(),
            300,
            1_700_000_050,
            &"cc".repeat(32),
            0xb3,
            &chain_first_beacon(&initial),
        );
        let mediantimes = HashMap::from([
            (block_hash_of(0xaa), ts(version_time - 100)),
            (block_hash_of(0xbb), ts(version_time + 900)),
            (block_hash_of(0xcc), ts(version_time - 50)),
        ]);

        let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(version_time)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, _) =
            try_drive_serving_blocks(resolver, vec![tx_v2, tx_v2_dup, tx_v3], &mediantimes);

        assert_eq!(
            u64::from(
                result
                    .expect("the walk resolves")
                    .document_metadata
                    .version_id
            ),
            3,
            "a late-mediantime duplicate must not suppress the later within-versionTime unique v3"
        );
    }

    /// The versionTime bound gates ANY tuple whose targetVersionId is more
    /// than current_version_id, not only the next version. Genesis (v1) plus
    /// a lone v3 announcement — no v2 anywhere — with `versionTime` before
    /// v3's block mediantime resolves v1: the walk stops at the bound before
    /// the version-gap check, so the missing v2 is never a LATE_PUBLISHING.
    /// A gate confined to the `== current + 1` apply branch would fall
    /// through to the gap check and raise LATE_PUBLISHING instead.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
    /// (the bullet `targetVersionId` more than `current_version_id`),
    /// evaluated before step 7.
    /// Since did-btcr2#391, step 6 copies the state into `requested_state`
    /// and step 7 still runs, so the spec raises LATE_PUBLISHING for this
    /// history; the test pins the stop the resolver still takes.
    #[test]
    fn version_time_bound_gates_a_tuple_beyond_the_next_version() {
        let (initial, _update1, update2) = chained_two_updates();
        let mediantime_cc = 1_700_000_100i64;

        // v3 @ height 300, block cc (mediantime > T); v2 is announced nowhere.
        let tx_v3 = confirmed_signal_tx_in_block(
            update2.json_document_hash(),
            300,
            1_700_000_050,
            &"cc".repeat(32),
            0xc3,
            &chain_first_beacon(&initial),
        );
        let mediantimes = HashMap::from([(block_hash_of(0xcc), ts(mediantime_cc))]);

        let sidecar = SidecarData::new(None, vec![update2.clone()], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(mediantime_cc - 50)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, requested) = try_drive_serving_blocks(resolver, vec![tx_v3], &mediantimes);

        let result = result.expect("a skipped version announced after versionTime resolves v1");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            1,
            "the document in effect at versionTime is the genesis document"
        );
        assert!(
            requested.contains(&block_hash_of(0xcc)),
            "the bound is evaluated against the tuple's own block mediantime, got {requested:?}"
        );
    }

    /// Control for the test above: the same lone v3 announcement with
    /// `versionTime` AFTER its block mediantime passes the step-6 gate and
    /// reaches the version-gap check, which raises LATE_PUBLISHING because
    /// v2 was never announced.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
    /// (no condition holds) then step 7, "Check update.targetVersionId".
    #[test]
    fn version_time_after_a_skipped_version_is_late_publishing() {
        let (initial, _update1, update2) = chained_two_updates();
        let mediantime_cc = 1_700_000_100i64;

        let tx_v3 = confirmed_signal_tx_in_block(
            update2.json_document_hash(),
            300,
            1_700_000_050,
            &"cc".repeat(32),
            0xc3,
            &chain_first_beacon(&initial),
        );
        let mediantimes = HashMap::from([(block_hash_of(0xcc), ts(mediantime_cc))]);

        let sidecar = SidecarData::new(None, vec![update2.clone()], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(mediantime_cc + 50)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, _) = try_drive_serving_blocks(resolver, vec![tx_v3], &mediantimes);

        let err = result.expect_err("a version gap within versionTime is late publishing");
        let e = &err;
        assert_eq!(e.code(), ErrorCode::LatePublishing, "{e:?}");
        assert_eq!(
            e.code().type_uri(),
            "https://btcr2.dev/ns#LATE_PUBLISHING",
            "the version gap reports the late-publishing problem type at the resolution boundary"
        );
    }

    /// A skipped version and a conflicting duplicate are the same spec
    /// failure: both arms report `LATE_PUBLISHING`, so a caller matching the
    /// code cannot miss either. The skipped-version detail names the
    /// `targetVersionId` found and the current `versionId`.
    #[test]
    fn a_skipped_version_and_a_conflicting_duplicate_share_the_late_publishing_code() {
        let (initial, update1, update2) = chained_two_updates();
        let mediantime_cc = 1_700_000_100i64;

        // v3 announced alone: v2 is announced nowhere.
        let tx_v3 = confirmed_signal_tx_in_block(
            update2.json_document_hash(),
            300,
            1_700_000_050,
            &"cc".repeat(32),
            0xc3,
            &chain_first_beacon(&initial),
        );
        let mediantimes = HashMap::from([(block_hash_of(0xcc), ts(mediantime_cc))]);
        let sidecar = SidecarData::new(None, vec![update2.clone()], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, _) = try_drive_serving_blocks(resolver, vec![tx_v3], &mediantimes);
        let err = result.expect_err("a skipped version is late publishing");
        let gap = &err;
        assert_eq!(gap.code(), ErrorCode::LatePublishing, "{gap:?}");
        assert_eq!(
            gap.detail(),
            "found targetVersionId 3 while the current versionId is 1"
        );

        // The duplicate arm: v2 again, against a history whose v2 hash
        // differs from this update's.
        assert_eq!(u64::from(update1.target_version_id), 2);
        let duplicate = AnnouncedUpdate::from(update1)
            .confirm_duplicate(&[Sha256Hash::from([0xab; 32])])
            .expect_err("a conflicting duplicate is late publishing");
        assert_eq!(duplicate.code(), gap.code(), "{duplicate:?} vs {gap:?}");
        assert_eq!(
            duplicate.problem_details()["type"],
            gap.problem_details()["type"]
        );
        assert_eq!(
            gap.problem_details()["type"],
            "https://btcr2.dev/ns#LATE_PUBLISHING"
        );
    }

    /// With neither `versionId` nor `versionTime` requested there is no time
    /// cutoff at all: an update confirmed in a block whose header timestamp is
    /// ahead of this resolver's clock (Bitcoin consensus allows up to two
    /// hours) is still applied. A resolver that silently bounded the walk at
    /// "now" would return version 1 here and a different answer minutes later.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 6
    /// (the cutoff applies only "if `resolutionOptions.versionTime` is
    /// provided").
    #[test]
    fn no_version_bound_applies_a_block_timestamped_in_the_future() {
        let (initial, update1, _update2) = chained_two_updates();
        let ninety_minutes_ahead = (Utc::now() + chrono::Duration::minutes(90)).timestamp();
        let tx = confirmed_signal_tx(
            update1.json_document_hash(),
            100,
            ninety_minutes_ahead,
            0xb4,
            &chain_first_beacon(&initial),
        );

        let sidecar = SidecarData::new(None, vec![update1], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_id: None,
            version_time: None,
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        assert!(
            matches!(resolver.target_condition, TargetCondition::Latest),
            "no versionId and no versionTime is the unbounded walk"
        );
        let result = drive_to_resolved(resolver, vec![tx]);

        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "an update in a block timestamped ahead of the resolver's clock must still apply"
        );
    }

    /// A `versionId` the history never reaches is `NOT_FOUND`, not a silently
    /// earlier document: on a three-version chain, `versionId: 5` fails once
    /// every beacon has been scanned, while `versionId: 3` (the last version)
    /// and `versionId: 2` (mid-walk) resolve.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" steps
    /// 1 and 3 (raise `NOT_FOUND` if `updates` is empty and `versionId` is
    /// provided).
    #[test]
    fn version_id_beyond_the_history_is_not_found() {
        let (initial, update1, update2) = chained_two_updates();
        let make = |version_id: u64| {
            let tx_v2 = confirmed_signal_tx(
                update1.json_document_hash(),
                100,
                1_700_000_000,
                0xe5,
                &chain_first_beacon(&initial),
            );
            let tx_v3 = confirmed_signal_tx(
                update2.json_document_hash(),
                200,
                1_700_000_100,
                0xe6,
                &chain_first_beacon(&initial),
            );
            let sidecar =
                SidecarData::new(None, vec![update1.clone(), update2.clone()], None, None);
            let options = ResolutionOptions {
                sidecar_data: Some(sidecar),
                version_id: Some(requested_version(version_id)),
                ..test_options()
            };
            let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
            try_drive_to_resolved(resolver, vec![tx_v2, tx_v3])
        };

        for reachable in [2u64, 3] {
            let result = make(reachable).expect("a version the history reaches resolves");
            assert_eq!(result.document_metadata.version_id.get(), reachable);
        }

        let err = make(5).expect_err("a version the history never reaches is NOT_FOUND");
        let spec = &err;
        assert_eq!(spec.code(), ErrorCode::NotFound, "{spec:?}");
        let detail = spec.detail();
        assert!(
            detail.contains("versionId 5") && detail.contains("version 3"),
            "the detail names the requested and the reached version: {detail}"
        );
        assert_eq!(
            spec.problem_details()["type"],
            "https://www.w3.org/ns/did#NOT_FOUND"
        );
    }

    /// On a DID deactivated at version 2, `versionId: 2` resolves the
    /// deactivated document (step 1 runs before step 2) and `versionId: 3` is
    /// `NOT_FOUND` — the deactivation is terminal, so that version never
    /// exists and the walk says so instead of returning version 2.
    #[test]
    fn version_id_past_a_deactivation_is_not_found() {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let deactivate = Document::from(initial.clone())
            .deactivate(
                &vm_id,
                chain_secret_key(),
                NonZeroU64::new(2).expect("2 is non-zero"),
            )
            .expect("the deactivation constructs against the initial document");

        let make = |version_id: u64| {
            let tx = confirmed_signal_tx(
                deactivate.json_document_hash(),
                100,
                1_700_000_000,
                0xe7,
                &chain_first_beacon(&initial),
            );
            let sidecar = SidecarData::new(None, vec![deactivate.clone()], None, None);
            let options = ResolutionOptions {
                sidecar_data: Some(sidecar),
                version_id: Some(requested_version(version_id)),
                ..test_options()
            };
            let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
            try_drive_to_resolved(resolver, vec![tx])
        };

        let at_two = make(2).expect("the version the deactivation produced resolves");
        assert_eq!(at_two.document_metadata.version_id.get(), 2);
        assert!(
            at_two.document_metadata.deactivated,
            "versionId 2 is the deactivated document itself"
        );

        let err = make(3).expect_err("no version follows a deactivation");
        match &err {
            e if e.code() == ErrorCode::NotFound => {
                let detail = e.detail();
                assert!(
                    detail.contains("versionId 3") && detail.contains("deactivated"),
                    "the detail says the history ended deactivated: {detail}"
                )
            }
            other => panic!("expected NotFound, got {other:?}"),
        }

        // And with no versionId the deactivated document resolves as before.
        let latest = {
            let tx = confirmed_signal_tx(
                deactivate.json_document_hash(),
                100,
                1_700_000_000,
                0xe8,
                &chain_first_beacon(&initial),
            );
            let sidecar = SidecarData::new(None, vec![deactivate.clone()], None, None);
            let resolver = Resolver::new(
                initial,
                ResolutionOptions {
                    sidecar_data: Some(sidecar),
                    ..test_options()
                },
            )
            .expect("the options are valid");
            drive_to_resolved(resolver, vec![tx])
        };
        assert!(latest.document_metadata.deactivated);
        assert_eq!(latest.document_metadata.version_id.get(), 2);
    }

    /// A deactivating v2 in the sidecar, announced at height 100 and, on the
    /// same beacon at height 110, `other` from `origin` (another update
    /// targeting version 2, the same one again, or a later version): resolved
    /// with no versionId.
    fn resolve_deactivation_then(
        origin: Origin,
        other: &serde_json::Value,
    ) -> Result<ResolutionResult, Btcr2Error> {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let deactivate = Document::from(initial.clone())
            .deactivate(
                &vm_id,
                chain_secret_key(),
                NonZeroU64::new(2).expect("2 is non-zero"),
            )
            .expect("the deactivation constructs against the initial document");
        let signals = [(0, &deactivate.json, 100), (0, other, 110)];
        resolve_with_last_update_from(origin, &initial, test_options(), &signals).0
    }

    /// After a deactivating update, the resolver drops only the updates past
    /// the deactivated version (resolve.md:190) and keeps processing, so a
    /// different update also targeting the deactivated version reaches
    /// Confirm Duplicate Update and is LATE_PUBLISHING (resolve.md:227).
    #[test]
    fn a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing() {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let conflicting = Document::from(initial)
            .construct_signed_update(
                chain_benign_patch(&vm_id),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                chain_secret_key(),
            )
            .expect("a second version-2 update constructs");

        let err = resolve_deactivation_then(Origin::Sidecar, &conflicting.json)
            .expect_err("a conflicting duplicate of the deactivating update");
        assert_eq!(err.code(), ErrorCode::LatePublishing, "{err:?}");
        assert_eq!(
            err.problem_details()["type"],
            "https://btcr2.dev/ns#LATE_PUBLISHING"
        );
    }

    /// The deactivating update announced a second time is a true duplicate:
    /// Confirm Duplicate Update passes and the DID resolves deactivated at
    /// version 2.
    #[test]
    fn a_matching_duplicate_of_the_deactivating_update_resolves_deactivated() {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let same = Document::from(initial)
            .deactivate(
                &vm_id,
                chain_secret_key(),
                NonZeroU64::new(2).expect("2 is non-zero"),
            )
            .expect("the deactivation constructs against the initial document");

        let result = resolve_deactivation_then(Origin::Sidecar, &same.json)
            .expect("a matching duplicate resolves");
        assert!(result.document_metadata.deactivated);
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// An update for a later version, announced on the beacon the deactivating
    /// update added, is dropped (resolve.md:190) and never applied
    /// (deactivate.md:8) or judged: its proof is tampered, it carries
    /// `expires` and it would add a second beacon, yet the DID resolves
    /// deactivated at version 2 with no error, the beacon it would add is
    /// never scanned, and no block is requested for it (the fixture holds no
    /// block body; a request panics).
    #[test]
    fn an_update_after_deactivation_is_never_applied_or_judged() {
        let (initial, deactivate) = chained_deactivation_adding_a_beacon();
        let did = initial.fields.id.clone();
        let vm_id = format!("{}#initialKey", did.encode());
        let mut after2 = initial.clone();
        after2
            .apply_update(&deactivate, &AnnouncingBlock::fixed())
            .expect("the deactivation applies to the initial document");
        assert!(after2.fields.deactivated);
        after2.fields.deactivated = false;
        let signed = signed_update_with_expires(
            &Document::from(after2),
            &did,
            &vm_id,
            &chain_beacon_addition_patch(&did, "secondBeacon", SECOND_ROTATED_BEACON_ADDRESS),
            NonZeroU64::new(3).expect("3 is non-zero"),
        );
        assert!(
            signed.proof.inner.expires.is_some(),
            "v3's proof carries expires"
        );
        let mut tampered = signed.json.clone();
        let proof_value = tampered["proof"]["proofValue"]
            .as_str()
            .expect("a proofValue string")
            .to_string();
        let last = if proof_value.ends_with('z') { 'y' } else { 'z' };
        tampered["proof"]["proofValue"] =
            serde_json::json!(format!("{}{last}", &proof_value[..proof_value.len() - 1]));
        let v3 = Update::from_json_value(tampered).expect("the tampered update still parses");

        let addresses = chain_beacon_addresses(&initial);
        let announce_v2 = confirmed_signal_tx(
            deactivate.json_document_hash(),
            200,
            1_700_000_000,
            0x64,
            &addresses[0],
        );
        let announce_v3 = confirmed_signal_tx_in_block(
            v3.json_document_hash(),
            210,
            1_700_000_600,
            &"cd".repeat(32),
            0x65,
            ROTATED_BEACON_ADDRESS,
        );
        let fixture = genesis_capture_fixture(
            &initial,
            vec![announce_v2],
            vec![(ROTATED_BEACON_ADDRESS, vec![announce_v3])],
        );
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![deactivate, v3], None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) =
            drive_capture_rounds(resolver, &fixture, "test/update-after-deactivation");
        let result = result.expect("the update past the deactivation is dropped");
        assert!(result.document_metadata.deactivated);
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert!(
            rounds.iter().flatten().all(|path| !path.contains("block/")),
            "no block is requested for the dropped update: {rounds:?}"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the genesis beacons, then the beacon the deactivation added; never the one v3 adds"
        );
    }

    /// The `minConf` boundary, with the default of six: a signal at height
    /// 100 has five confirmations against tip 104 and is skipped (the walk
    /// resolves to version 1, and skipping a NEEDED signal is not an error),
    /// and six against tip 105, at which it applies.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals" (at
    /// least `resolutionOptions.minConf` confirmations, 6 when not provided).
    #[test]
    fn signal_below_min_conf_is_skipped_and_at_min_conf_applies() {
        let (initial, update1, _update2) = chained_two_updates();
        let announced_at = 100;

        for (tip, expected_version) in [(104, 1), (105, 2)] {
            let tx = confirmed_signal_tx(
                update1.json_document_hash(),
                announced_at,
                1_700_000_000,
                0xc5,
                &chain_first_beacon(&initial),
            );
            let sidecar = SidecarData::new(None, vec![update1.clone()], None, None);
            let options = ResolutionOptions {
                sidecar_data: Some(sidecar),
                chain_tip_height: Some(tip),
                min_conf: None,
                ..test_options()
            };
            let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
            assert_eq!(
                resolver.min_conf,
                ResolutionOptions::DEFAULT_MIN_CONF,
                "no minConf supplied is the default of six"
            );
            let result = try_drive_to_resolved(resolver, vec![tx])
                .expect("a signal short of minConf is skipped, never an error");
            assert_eq!(
                u64::from(result.document_metadata.version_id),
                expected_version,
                "tip {tip}: {} confirmations against minConf 6",
                tip - announced_at + 1
            );
        }
    }

    /// The document version and `confirmations` a one-update history resolves
    /// to with its signal at height 0 under a chain tip of `u32::MAX`, the
    /// most confirmations a signal can have (2^32).
    fn resolve_under_the_deepest_chain(min_conf: u64) -> (u64, u32) {
        let (initial, update1, _update2) = chained_two_updates();
        let tx = confirmed_signal_tx(
            update1.json_document_hash(),
            0,
            1_700_000_000,
            0xc8,
            &chain_first_beacon(&initial),
        );
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update1], None, None)),
            chain_tip_height: Some(u32::MAX),
            min_conf: Some(MinConf::try_from(min_conf).expect("a minConf")),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let metadata = drive_to_resolved(resolver, vec![tx]).document_metadata;
        (metadata.version_id.get(), metadata.confirmations)
    }

    /// A `minConf` above `u32::MAX` is valid (data-structures.md:346) and is
    /// compared with the true count: 2^32 confirmations meet a `minConf` of
    /// 2^32 and not one of 2^32 + 1. The metadata's `confirmations` is a u32
    /// and reports the largest one.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:148.
    #[test]
    fn a_min_conf_above_u32_max_is_compared_with_the_true_count() {
        assert_eq!(resolve_under_the_deepest_chain(1 << 32), (2, u32::MAX));
        assert_eq!(resolve_under_the_deepest_chain((1 << 32) + 1), (1, 0));
    }

    /// The largest `minConf`, 2^53 - 1, is one no chain can reach: every
    /// signal is skipped and the DID resolves to version 1.
    #[test]
    fn a_min_conf_no_chain_can_reach_resolves_version_1() {
        assert_eq!(resolve_under_the_deepest_chain((1 << 53) - 1), (1, 0));
    }

    /// `minConf: 1` applies a signal in the tip block itself (one
    /// confirmation), which the default would skip. The same chain, the same
    /// tip; only the option differs.
    #[test]
    fn min_conf_one_applies_a_one_confirmation_signal() {
        let (initial, update1, _update2) = chained_two_updates();
        let tip = 100;

        for (min_conf, expected_version) in [(None, 1), (MinConf::new(1), 2)] {
            let tx = confirmed_signal_tx(
                update1.json_document_hash(),
                tip,
                1_700_000_000,
                0xc6,
                &chain_first_beacon(&initial),
            );
            let sidecar = SidecarData::new(None, vec![update1.clone()], None, None);
            let options = ResolutionOptions {
                sidecar_data: Some(sidecar),
                chain_tip_height: Some(tip),
                min_conf,
                ..test_options()
            };
            let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
            let result = drive_to_resolved(resolver, vec![tx]);
            assert_eq!(
                u64::from(result.document_metadata.version_id),
                expected_version,
                "minConf {min_conf:?}: a one-confirmation signal"
            );
            if expected_version == 2 {
                assert_eq!(
                    result.document_metadata.confirmations, 1,
                    "the applied signal sits in the tip block"
                );
            }
        }
    }

    /// resolve.md: a Beacon Signal is processed once it has at least
    /// `minConf` confirmations. A transaction still in the mempool has none,
    /// so at `minConf` 1 it is skipped and the walk ends at version 1, while
    /// the same signal confirmed at the tip is applied. An unconfirmed signal
    /// is skipped before its confirmations are counted.
    #[test]
    fn an_unconfirmed_signal_at_the_tip_is_not_processed_at_min_conf_one() {
        let (initial, update1, _update2) = chained_two_updates();
        let tip = 100;
        let beacon = chain_first_beacon(&initial);
        let cases = [
            (
                "confirmed at the tip",
                confirmed_signal_tx(
                    update1.json_document_hash(),
                    tip,
                    1_700_000_000,
                    0xca,
                    &beacon,
                ),
                2,
            ),
            (
                "in the mempool",
                unconfirmed_signal_tx(update1.json_document_hash(), 0xc9, &beacon),
                1,
            ),
        ];
        for (label, tx, expected_version) in cases {
            let options = ResolutionOptions {
                sidecar_data: Some(SidecarData::new(None, vec![update1.clone()], None, None)),
                chain_tip_height: Some(tip),
                min_conf: MinConf::new(1),
                ..test_options()
            };
            let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");
            let result = drive_to_resolved(resolver, vec![tx]);
            assert_eq!(
                u64::from(result.document_metadata.version_id),
                expected_version,
                "{label}"
            );
        }
    }

    /// A history keyed by an address the round did not request is a driver
    /// precondition naming that address — not a history the resolver reads.
    /// It is an `INTERNAL_ERROR`, never a statement about the DID, and its
    /// source is the typed [`DriverError`], reachable through
    /// `driver_error()` and through `source()` alike; the wire detail carries
    /// the driver error's message after the category.
    #[test]
    fn a_driver_precondition_is_an_internal_error_with_a_typed_cause() {
        let (initial, _update1, _update2) = chained_two_updates();
        let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
        let ResolverState::Requests(next, _beacons) = resolver
            .resolve()
            .expect("the first step requests beacon histories")
        else {
            panic!("expected Requests from the Init step");
        };

        let err = next
            .process_responses(HashMap::from([("tb1qunrequested".to_string(), Vec::new())]))
            .resolve()
            .expect_err("a history the round did not request must not be read");
        assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
        let driver = match err.driver_error() {
            Some(driver @ DriverError::UnrequestedBeaconHistory { address }) => {
                assert_eq!(address, "tb1qunrequested");
                driver
            }
            other => panic!("expected UnrequestedBeaconHistory, got {other:?} from {err:?}"),
        };
        let source = std::error::Error::source(&err).expect("a driver precondition has a source");
        assert!(
            matches!(
                source.downcast_ref::<DriverError>(),
                Some(DriverError::UnrequestedBeaconHistory { .. })
            ),
            "the source is the typed driver error: {source:?}"
        );
        assert_eq!(
            err.problem_details()["detail"],
            format!("the driver did not follow the resolver's request protocol: {driver}"),
            "the wire detail is the category followed by the driver error's message"
        );
        assert!(
            !err.to_string().contains("tb1qunrequested"),
            "Display is the own detail only; the address is in the source: {err}"
        );
    }

    /// Each driver precondition keeps its message as its `Display`, and
    /// converts into an `INTERNAL_ERROR` that gives the same value back.
    #[test]
    fn every_driver_precondition_keeps_its_message() {
        let txid: Txid = "11".repeat(32).parse().expect("a 32-byte hex txid");
        let cases = [
            (
                DriverError::MissingBlockMediantime {
                    block_hash: block_hash_of(0xaa),
                },
                format!(
                    "mediantime of block {} was requested but not supplied",
                    block_hash_of(0xaa)
                ),
            ),
            (
                DriverError::UnrequestedBeaconHistory {
                    address: "bc1qexample".to_string(),
                },
                "a history for address bc1qexample was supplied, but the resolver did not \
                 request that address in this round"
                    .to_string(),
            ),
            (
                DriverError::MissingPrevout {
                    txid,
                    address: "bc1qexample".to_string(),
                },
                format!(
                    "transaction {txid} in the history of beacon bc1qexample has the shape of \
                     a beacon signal, but an input came without its prevout, so whether it \
                     spends from the beacon cannot be decided"
                ),
            ),
            (
                DriverError::UnrequestedContent {
                    hash: Sha256Hash::from([0x11; 32]),
                },
                format!(
                    "content for hash {} was supplied, but the resolver did not request that \
                     hash in this round",
                    "11".repeat(32)
                ),
            ),
        ];
        for (driver, message) in cases {
            assert_eq!(driver.to_string(), message);
            let err = Btcr2Error::from(driver);
            assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
            assert_eq!(
                err.driver_error().map(ToString::to_string),
                Some(message),
                "{err:?}"
            );
        }
    }

    /// `confirmations` derives from the MOST-RECENTLY-APPLIED unique
    /// update's block height, not the running min across distinct updates. Two
    /// distinct updates apply at heights 100 (v2) then 200 (v3); with chain tip
    /// 300, confirmations = 300 - 200 + 1 = 101 (from v3's height), NOT
    /// 300 - 100 + 1 = 201 (the old running-min bug).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:38,60.
    #[test]
    fn confirmations_use_the_most_recently_applied_update() {
        let (initial, update1, update2) = chained_two_updates();

        let tx_v2 = confirmed_signal_tx(
            update1.json_document_hash(),
            100,
            1_700_000_000,
            0xc1,
            &chain_first_beacon(&initial),
        );
        let tx_v3 = confirmed_signal_tx(
            update2.json_document_hash(),
            200,
            1_700_000_100,
            0xc2,
            &chain_first_beacon(&initial),
        );

        let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(300),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let result = drive_to_resolved(resolver, vec![tx_v2, tx_v3]);

        assert_eq!(
            u64::from(result.document_metadata.version_id),
            3,
            "both updates apply -> version 3"
        );
        assert_eq!(
            result.document_metadata.confirmations, 101,
            "confirmations must derive from the most-recently-applied update's height (200), \
             not the running min (100)"
        );
    }

    /// Sort-guaranteed dedup: the SAME update (v2) announced twice at
    /// heights 100 then 200 (h_low < h_high). Under the ascending
    /// (target_version_id, block_height, txid in display byte order, beacon
    /// address) sort the h_low announcement is applied FIRST and becomes the
    /// confirmations height; a duplicate never
    /// overwrites the height, so the later h_high one does NOT raise it. With
    /// chain tip 300,
    /// confirmations = 300 - 100 + 1 = 201 (from h_low), never
    /// 300 - 200 + 1 = 101.
    ///
    /// This asserts the SORT-guaranteed lowest-height-first outcome, not a
    /// synthetic lower-than-applied duplicate (which cannot arise under the sort).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:60 footnote 2.
    #[test]
    fn later_duplicate_does_not_raise_confirmations() {
        let (initial, update1, _update2) = chained_two_updates();

        // Same v2 update announced twice: h_low = 100 (applied first), h_high =
        // 200 (later duplicate). The higher-height duplicate must not raise the
        // applied confirmations height.
        let tx_low = confirmed_signal_tx(
            update1.json_document_hash(),
            100,
            1_700_000_000,
            0xd1,
            &chain_first_beacon(&initial),
        );
        let tx_high = confirmed_signal_tx(
            update1.json_document_hash(),
            200,
            1_700_000_100,
            0xd2,
            &chain_first_beacon(&initial),
        );

        let sidecar = SidecarData::new(None, vec![update1], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(300),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let result = drive_to_resolved(resolver, vec![tx_low, tx_high]);

        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "the single update applies -> version 2"
        );
        assert_eq!(
            result.document_metadata.confirmations, 201,
            "confirmations must derive from the lowest-height (first-applied) announcement (100), \
             not raised by the later higher-height duplicate (200)"
        );
    }

    /// A sourceHash that does not match the contemporary document is
    /// INVALID_DID_UPDATE (resolve.md "Apply update" step 1), not
    /// LATE_PUBLISHING. The update's proof verifies and its targetHash is
    /// correct for the initial document, so the sourceHash check is the ONLY
    /// thing that can reject it: with the check removed, this update applies
    /// and the resolver reaches version 2.
    #[test]
    fn source_hash_mismatch_raises_invalid_did_update() {
        let (did, initial) = chain_initial_document();
        let document = Document::from(initial.clone());
        let vm_id = format!("{}#initialKey", did.encode());
        let patch = chain_benign_patch(&vm_id);
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");

        // Real targetHash for this patch over the initial document; the
        // sourceHash is deliberately not the initial document's hash.
        let (_, _, target_hash) = document
            .construct_unsigned_update(&patch, v2)
            .expect("v2 update constructs against the initial document");
        let wrong_source_hash = Sha256Hash::from([0xab; 32]);
        assert_ne!(
            wrong_source_hash,
            initial.hash().unwrap(),
            "the deliberately wrong sourceHash must differ from the initial document hash"
        );
        let unsigned = UnsecuredUpdate::construct(&patch, wrong_source_hash, target_hash, v2);
        let update = crate::test_signing::sign_unsigned_update_for_test(
            &unsigned,
            &did,
            &vm_id,
            &chain_secret_key(),
            None,
            None,
        );

        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            100,
            1_700_000_000,
            0xd1,
            &chain_first_beacon(&initial),
        );
        let sidecar = SidecarData::new(None, vec![update], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(300),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let err = try_drive_to_resolved(resolver, vec![tx])
            .expect_err("a sourceHash mismatch must reject the update");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("sourceHash"),
                    "unexpected rejection message: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// The minted multi-update chain, replayed from the snapshot taken of the
    /// chain it was published on.
    ///
    /// WHAT THIS COVERS THAT NO UPSTREAM VECTOR CAN. Every vendor vector whose
    /// resolution is past genesis carries exactly one update announced from one
    /// beacon address, so four properties have nowhere else to be observed:
    ///
    /// 1. **Multi-update sequencing across rotating beacons.** Three updates
    ///    (v2, v3, v4) were announced from three DIFFERENT beacon addresses in
    ///    three different blocks. Applying them in the wrong order fails at the
    ///    `sourceHash` chain check, so reaching version 4 is evidence the walk
    ///    ordered them by version and height rather than by arrival.
    /// 2. **The on-chain deactivation short-circuit.** The v4 update sets
    ///    `deactivated`, and this is the only chain where a resolver could go on
    ///    to request more signals afterwards — see the round-log assertion below.
    /// 3. **`confirmations` provenance with something to choose between.** Three
    ///    signals at three heights means the assertion "the resolver used the
    ///    MOST RECENT applied update's block" can fail; on a single-signal vendor
    ///    row there is only one height it could have used.
    /// 4. **Mid-walk version bounds.** On a two-version chain `versionId = 1`
    ///    stops before the first tuple and `versionId = 2` is the terminal
    ///    state, so no bound stops the walk in the MIDDLE. This chain has four versions,
    ///    which makes 2 and 3 real bounds.
    ///
    /// Everything asserted against — the DID, the network, the heights, the
    /// block times, the tip, the sidecar and the expected document — is read out
    /// of the fixture. Re-minting the scenario onto a different chain therefore
    /// regenerates the data without touching this test.
    ///
    /// Unconditional: the fixture lives in this repository, not in the
    /// `test-suite/` submodule, so there is nothing to skip on.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md — "Process Next Update"
    /// steps 1 to 4 and 6 (resolve.md:186-201).
    /// The resolver still resolves at steps 1 and 6, while since
    /// did-btcr2#391 the spec copies the state into `requested_state` there
    /// and processes the rest of the history.
    #[test]
    fn minted_chain_sequences_updates_across_rotating_beacons() {
        use crate::identifier::Did;

        let id = "minted/clean-rotating-beacons";
        let f = read_chain_fixture(id);
        let did: Did = f
            .did
            .as_deref()
            .unwrap_or_else(|| panic!("{id}: a minted fixture records the DID it published"))
            .parse()
            .unwrap_or_else(|e| panic!("{id}: the fixture's DID must parse: {e}"));
        let expected = f
            .expected
            .as_ref()
            .unwrap_or_else(|| panic!("{id}: a minted fixture records its expected resolution"));
        let sidecar_json = f.sidecar.clone().unwrap_or_else(|| {
            panic!("{id}: a minted fixture carries the sidecar it was minted with")
        });

        // ONE options assembly, exactly as `drive_resolve` does it: the sidecar
        // object verbatim plus the captured tip. Every drive below differs ONLY
        // in its target condition, so a bound cannot silently be testing a
        // different resolution.
        let make_options = |version_id: Option<VersionId>, version_time: Option<VersionTime>| {
            let sidecar = SidecarData::from_json_value(sidecar_json.clone())
                .unwrap_or_else(|e| panic!("{id}: the fixture's sidecar must parse: {e}"));
            ResolutionOptions {
                sidecar_data: Some(sidecar),
                chain_tip_height: Some(f.tip_height),
                version_id,
                version_time,
                ..test_options()
            }
        };
        let resolver_for = |version_id, version_time| {
            Document::resolve(&did, make_options(version_id, version_time))
                .unwrap_or_else(|e| panic!("{id}: the resolver must accept the minted DID: {e}"))
        };

        // --- The chain is still the chain this test was written for ----------
        //
        // Read off the fixture rather than written down, so a re-mint that lost
        // the rotation (or collapsed the three announcements into one block)
        // fails HERE, by name, instead of silently weakening every assertion
        // below into a restatement of a single-signal row.
        let heights: BTreeSet<u32> = f.signals.iter().map(|s| s.block_height).collect();
        let addresses: BTreeSet<&str> = f.signals.iter().map(|s| s.address.as_str()).collect();
        assert_eq!(
            f.signals.len(),
            3,
            "{id}: this scenario is three announced updates; the capture holds {} signal(s)",
            f.signals.len()
        );
        assert_eq!(
            heights.len(),
            3,
            "{id}: the three announcements must sit in three DISTINCT blocks, or sequencing \
             by block height is not being exercised — heights: {heights:?}"
        );
        assert_eq!(
            addresses.len(),
            3,
            "{id}: the three announcements must come from three DISTINCT beacon addresses, or \
             beacon rotation is not being exercised — addresses: {addresses:?}"
        );

        // --- The terminal state ---------------------------------------------
        let (result, rounds) = drive_capture_rounds(resolver_for(None, None), &f, id);
        let result =
            result.unwrap_or_else(|e| panic!("{id}: the minted clean chain must resolve: {e}"));
        let terminal_json = resolved_document_json(&result.document, id);

        assert_eq!(
            terminal_json, expected["didDocument"],
            "{id}: the resolved didDocument must equal the fixture's expected didDocument"
        );
        assert_eq!(
            result.document_metadata.version_id.get(),
            4,
            "{id}: three applied updates walk genesis (1) to version 4"
        );
        assert!(
            result.document_metadata.deactivated,
            "{id}: the terminal update sets `deactivated`, so the resolved metadata must say so"
        );
        // Cross-check the fixture's own expected metadata block. `versionId` is
        // an ASCII STRING per the specification; asserting the ENCODING here
        // keeps a minted fixture from drifting into a number encoding.
        assert_eq!(
            expected["didDocumentMetadata"]["versionId"].as_str(),
            Some("4"),
            "{id}: the fixture's expected versionId must be the ASCII string \"4\", not a \
             JSON number"
        );
        assert_eq!(
            expected["didDocumentMetadata"]["deactivated"].as_bool(),
            Some(true),
            "{id}: the fixture's expected metadata must record the deactivation"
        );

        // --- confirmations, by provenance, with a real choice ----------------
        let latest = f
            .latest_signal()
            .unwrap_or_else(|| panic!("{id}: the capture must carry at least one beacon signal"));
        assert_eq!(
            latest.block_height,
            heights.iter().copied().max().expect("three heights"),
            "{id}: the announcement carrying the last update must also be the one in \
             the highest block — the fixture reader requires the two orders to agree, \
             so a divergence is a fixture problem and not something to assert around \
             here"
        );
        assert_eq!(
            result.document_metadata.confirmations,
            f.tip_height
                .saturating_sub(latest.block_height)
                .saturating_add(1),
            "{id}: confirmations must derive from the MOST-RECENTLY-APPLIED update's block \
             ({} at tip {}), not the first applied update's block and not the tip",
            latest.block_height,
            f.tip_height
        );

        // --- The genesis reference ------------------------------------------
        //
        // An independent producer of the pre-walk state: same DID, same options,
        // no signals fed, so the resolver applies nothing.
        let genesis = resolve_with_no_signals(resolver_for(None, None));
        let genesis_json = resolved_document_json(&genesis.document, id);
        assert_eq!(
            genesis.document_metadata.version_id.get(),
            1,
            "{id}: a resolve with no signals fed is the genesis state"
        );
        let genesis_beacons: BTreeSet<String> = genesis
            .document
            .beacons()
            .map(|beacon| beacon.descriptor.to_string())
            .collect();

        // --- The mid-walk re-scan and the deactivation short-circuit, observed
        // --- by what WAS and was NOT asked -----------------------------------
        //
        // The v2 update adds a FOURTH beacon service and v3 is announced from
        // it, between two announcements from genesis beacons. The beacon set
        // is re-checked after every applied update, so the walk asks for the
        // added beacon's history right after v2 applies (round 2) and takes
        // v3 from that answer before v4. The deactivating v4 then resolves
        // the document after scanning any beacon it added (it adds none), so
        // no round follows it. Everything is read
        // off the capture — the genesis beacons off the no-signal resolve, the
        // added one as the announcing address the genesis document does not
        // carry — so a re-mint does not touch this test. A resolver that did
        // not re-scan would meet v4 with version 2 in force and raise
        // LATE_PUBLISHING above; one that did not stop at `deactivated` would
        // issue a third round and be caught here.
        assert_eq!(
            rounds.len(),
            2,
            "{id}: the beacon v2 adds is scanned after v2 applies, and applying the \
             deactivating update must resolve after scanning any beacon it added (none) and \
             process no further beacon signals — rounds: {rounds:?}"
        );
        let requested: BTreeSet<String> = rounds[0].iter().cloned().collect();
        assert_eq!(
            requested, genesis_beacons,
            "{id}: the first round must request exactly the genesis document's beacon \
             addresses"
        );
        let added: Vec<&str> = addresses
            .iter()
            .copied()
            .filter(|address| !genesis_beacons.contains(*address))
            .collect();
        assert_eq!(
            added.len(),
            1,
            "{id}: exactly one announcement must come from a beacon the genesis document \
             does not carry — the one v2 adds; announcing addresses: {addresses:?}"
        );
        let added = added[0];
        assert_eq!(
            rounds[1],
            vec![added.to_string()],
            "{id}: the second round must request exactly the beacon the v2 update added"
        );
        let added_height = f
            .signals
            .iter()
            .find(|s| s.address == added)
            .map(|s| s.block_height)
            .expect("the added beacon announces exactly one signal");
        let (first, last) = (
            *heights.iter().next().expect("three heights"),
            *heights.iter().next_back().expect("three heights"),
        );
        assert!(
            first < added_height && added_height < last,
            "{id}: the announcement from the added beacon must sit BETWEEN the two \
             announcements from genesis beacons, or the re-scan is not what sequences \
             this history — added at {added_height}, genesis at {first} and {last}"
        );

        // --- versionId = 1: scan the genesis beacons, then stop ---------------
        //
        // Find Beacon Signals precedes Process Next Update, whose step 1 holds
        // the versionId stop, so even the bound equal to the starting version
        // reads the genesis beacons' histories once. The stop is taken before
        // any tuple is applied and before any block is requested, so the walk
        // ends after exactly that one round.
        let (v1, v1_rounds) =
            drive_capture_rounds(resolver_for(Some(requested_version(1)), None), &f, id);
        let v1 = v1.unwrap_or_else(|e| panic!("{id}: the versionId = 1 bound must resolve: {e}"));
        assert_eq!(
            v1_rounds.len(),
            1,
            "{id}: a versionId bound equal to the starting version scans the genesis beacons \
             and stops — rounds: {v1_rounds:?}"
        );
        let v1_requested: BTreeSet<String> = v1_rounds[0].iter().cloned().collect();
        assert_eq!(
            v1_requested, genesis_beacons,
            "{id}: the versionId = 1 round must request exactly the genesis beacon addresses"
        );
        assert_eq!(
            v1.document_metadata.version_id.get(),
            1,
            "{id}: the versionId = 1 bound resolves version 1"
        );
        assert_eq!(
            resolved_document_json(&v1.document, id),
            genesis_json,
            "{id}: the versionId = 1 bound must restate the genesis document"
        );

        // --- versionId = 2 and 3: the walk stops in the MIDDLE ----------------
        let (v2, v2_rounds) =
            drive_capture_rounds(resolver_for(Some(requested_version(2)), None), &f, id);
        let v2 = v2.unwrap_or_else(|e| panic!("{id}: the versionId = 2 bound must resolve: {e}"));
        let v2_json = resolved_document_json(&v2.document, id);
        assert!(
            !v2_rounds.is_empty(),
            "{id}: a mid-walk versionId bound must READ the chain — a bound that resolved \
             without issuing a request proves nothing about stopping"
        );
        assert_eq!(
            v2.document_metadata.version_id.get(),
            2,
            "{id}: the versionId = 2 bound must stop after the first applied update"
        );

        let (v3, _v3_rounds) =
            drive_capture_rounds(resolver_for(Some(requested_version(3)), None), &f, id);
        let v3 = v3.unwrap_or_else(|e| panic!("{id}: the versionId = 3 bound must resolve: {e}"));
        let v3_json = resolved_document_json(&v3.document, id);
        assert_eq!(
            v3.document_metadata.version_id.get(),
            3,
            "{id}: the versionId = 3 bound must stop after the second applied update"
        );

        // Four stages of one chain, pairwise distinct. Two equal stages would
        // mean an update did not apply — and the versionId assertions above
        // cannot see that, because they read a counter rather than the document.
        let stages = [
            ("genesis", &genesis_json),
            ("version 2", &v2_json),
            ("version 3", &v3_json),
            ("the terminal version 4", &terminal_json),
        ];
        for (i, (left_name, left)) in stages.iter().enumerate() {
            for (right_name, right) in &stages[i + 1..] {
                assert_ne!(
                    left, right,
                    "{id}: the four stages of this chain must be pairwise distinct; {left_name} \
                     equals {right_name}, which means an update did not apply"
                );
            }
        }

        // --- The time bound, against a real captured block mediantime ---------
        let bound = version_time_probe_bound(&f, id);
        let (before, before_rounds) = drive_capture_rounds(resolver_for(None, Some(bound)), &f, id);
        let before =
            before.unwrap_or_else(|e| panic!("{id}: the versionTime bound must resolve: {e}"));
        assert!(
            !before_rounds.is_empty(),
            "{id}: the versionTime bound must READ the chain"
        );
        assert_eq!(
            before.document_metadata.version_id.get(),
            1,
            "{id}: a versionTime one second before the earliest announcing block's \
             mediantime ({bound}) must resolve to version 1"
        );
        assert_eq!(
            resolved_document_json(&before.document, id),
            genesis_json,
            "{id}: a versionTime before the first update must resolve the genesis document"
        );
    }

    /// The minted late-publishing fork, replayed from the snapshot taken of the
    /// chain it was published on.
    ///
    /// THE FORK IS A HISTORICAL FACT, NOT A REPLAY-TIME ARRANGEMENT. Two
    /// conflicting updates, both claiming version 2, were signed and announced
    /// from the SAME beacon address in two different blocks. Both transactions
    /// are on the chain; the capture holds them; the sidecar holds both payloads.
    /// The resolver is therefore rejecting a history that actually exists,
    /// rather than a hand-assembled pair of in-memory structs — which is what
    /// the unit-level `confirm_duplicate` tests in `update.rs` do, and what no
    /// upstream vector demonstrates at all.
    ///
    /// The chain is read from the fixture, so this test covers whichever chain
    /// the scenario was last minted on.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:227 (Confirm Duplicate Update,
    /// `LATE_PUBLISHING` when the hashes differ).
    #[test]
    fn minted_fork_raises_late_publishing() {
        use crate::identifier::Did;

        let id = "minted/late-publishing-fork";
        let f = read_chain_fixture(id);
        let did: Did = f
            .did
            .as_deref()
            .unwrap_or_else(|| panic!("{id}: a minted fixture records the DID it published"))
            .parse()
            .unwrap_or_else(|e| panic!("{id}: the fixture's DID must parse: {e}"));
        let expected = f
            .expected
            .as_ref()
            .unwrap_or_else(|| panic!("{id}: a minted fixture records its expected resolution"));
        let sidecar_json = f.sidecar.clone().unwrap_or_else(|| {
            panic!("{id}: a minted fixture carries the sidecar it was minted with")
        });

        // --- The fork is still there ----------------------------------------
        //
        // Asserted BEFORE driving, so a re-mint that lost the anomaly fails here
        // by name instead of surfacing as a confusing resolver failure — or,
        // worse, as a green run of a test that no longer has a fork to reject.
        let addresses: BTreeSet<&str> = f.signals.iter().map(|s| s.address.as_str()).collect();
        let heights: BTreeSet<u32> = f.signals.iter().map(|s| s.block_height).collect();
        assert_eq!(
            f.signals.len(),
            2,
            "{id}: the fork is two announcements; the capture holds {} signal(s)",
            f.signals.len()
        );
        assert_eq!(
            addresses.len(),
            1,
            "{id}: both conflicting announcements must come from ONE beacon address — \
             addresses: {addresses:?}"
        );
        assert_eq!(
            heights.len(),
            2,
            "{id}: the two announcements must sit in two DISTINCT blocks, or the later one is \
             not late — heights: {heights:?}"
        );

        let updates = sidecar_json["updates"]
            .as_array()
            .unwrap_or_else(|| panic!("{id}: the fixture's sidecar must carry an updates array"));
        assert_eq!(
            updates.len(),
            2,
            "{id}: the fork's sidecar must carry BOTH conflicting update payloads; it carries {}",
            updates.len()
        );
        for (i, update) in updates.iter().enumerate() {
            assert_eq!(
                update["targetVersionId"].as_u64(),
                Some(2),
                "{id}: sidecar update {i} must claim version 2 — a fork is two updates at the \
                 SAME version"
            );
        }
        assert_ne!(
            updates[0], updates[1],
            "{id}: the two version-2 updates must DIFFER; two identical announcements are a \
             benign duplicate, not a fork"
        );

        // --- The resolver rejects the history --------------------------------
        let sidecar = SidecarData::from_json_value(sidecar_json.clone())
            .unwrap_or_else(|e| panic!("{id}: the fixture's sidecar must parse: {e}"));
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            chain_tip_height: Some(f.tip_height),
            ..test_options()
        };
        let resolver = Document::resolve(&did, options)
            .unwrap_or_else(|e| panic!("{id}: the resolver must accept the minted DID: {e}"));
        let (result, rounds) = drive_capture_rounds(resolver, &f, id);

        assert!(
            !rounds.is_empty(),
            "{id}: the rejection must come from READING the chain, not from refusing the DID"
        );
        let error = match result {
            Err(error) => error,
            Ok(resolved) => panic!(
                "{id}: resolving a forked history must fail, but it resolved to version {} — \
                 the resolver walked past a conflicting same-version announcement",
                resolved.document_metadata.version_id.get()
            ),
        };
        // Matched on the error CODE, not on a formatted string: the outer
        // error's Display is a fixed sentence, so a message comparison would
        // pass for any FSM error at all. The lower-height branch applies
        // (signals are sorted ascending by (targetVersionId, block_height)) and
        // the higher-height one reaches `confirm_duplicate`, whose hash
        // mismatch raises this.
        let btcr2_error = &error;
        assert_eq!(
            btcr2_error.code(),
            ErrorCode::LatePublishing,
            "{id}: a forked history must raise a late-publishing error, got {btcr2_error:?}"
        );
        assert_eq!(
            btcr2_error.code().type_uri(),
            "https://btcr2.dev/ns#LATE_PUBLISHING",
            "{id}: the forked history reports the late-publishing problem type"
        );

        // The fixture's recorded expectation IS the crate's code for the
        // error just matched — the two are tied here rather than both being
        // spelled out as a literal in two places.
        assert_eq!(
            expected["error"].as_str(),
            Some(btcr2_error.code().name()),
            "{id}: the fixture's expected error must be the code this error reports"
        );
    }

    /// `DocumentMetadata.deactivated` is sourced from
    /// `contemporary_doc.fields.deactivated`. An initial document carries
    /// `false`; flipping the field surfaces `true` in the metadata.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:58 (deactivated REQUIRED in metadata).
    #[test]
    fn metadata_deactivated_follows_the_document() {
        // Un-deactivated initial document → metadata.deactivated == false.
        let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let result = resolve_with_no_signals(resolver);
        assert!(!result.document_metadata.deactivated);

        // A deactivated contemporary document → metadata.deactivated == true.
        let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        resolver.doc_mut().fields.deactivated = true;
        assert!(resolver.terminal_state().document_metadata.deactivated);
    }

    /// The Init round requests each singleton beacon's history at
    /// `/address/{a}/txs` and records the same `a` as a round address, in
    /// document order. The driver keys each answer by the address segment of
    /// the request it answered, and a key outside the round's addresses is
    /// `UnrequestedBeaconHistory`, so the two must be one string: answering
    /// every request under the key its own path names is accepted.
    #[test]
    fn singleton_history_request_and_round_address_are_one_string() {
        let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let declared: Vec<String> = resolver
            .doc()
            .fields
            .service
            .iter()
            .map(|beacon| beacon.address().to_string())
            .collect();
        assert_eq!(declared.len(), 3, "the fixture declares three beacons");

        let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        let requested: Vec<String> = requests[&BeaconType::Singleton]
            .iter()
            .map(|req| address_from_txs_uri(req.uri()).to_string())
            .collect();
        assert_eq!(
            requested, declared,
            "one request per beacon, in document order"
        );
        assert_eq!(
            next.round_addresses, requested,
            "the round's addresses are the requested ones"
        );

        let histories: HashMap<String, Vec<Transaction>> = requested
            .into_iter()
            .map(|address| (address, Vec::new()))
            .collect();
        match next.process_responses(histories).resolve() {
            Ok(ResolverState::Resolved(result)) => {
                assert_eq!(result.document_metadata.version_id, NonZeroU64::MIN);
            }
            other => panic!("histories keyed by the request paths must be accepted: {other:?}"),
        }
    }

    /// once the contemporary document is deactivated, no further beacon
    /// signal mutates the document. The terminal state reflects
    /// `deactivated: true`.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md §"Process Next Update" steps 2
    /// and 3 (resolve.md:190-194: drop the updates past the deactivated
    /// version, then resolve `current_document` once `updates` is empty) and
    /// did-btcr2/src/operations/deactivate.md:8.
    #[test]
    fn deactivated_document_short_circuits_the_walk() {
        // A resolver whose document is already deactivated still scans its
        // beacons first (Find Beacon Signals precedes Process Next Update).
        // Driven with one scan round of empty histories, it resolves after
        // that round and preserves version_id == 1 (no further update is
        // applied past the short-circuit point).
        let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        resolver.doc_mut().fields.deactivated = true;
        let version_before = resolver.current_version_id;

        let result = resolve_with_no_signals(resolver);
        assert!(result.document_metadata.deactivated);
        assert_eq!(
            result.document_metadata.version_id, version_before,
            "no update may be applied once deactivated (short-circuit)"
        );
    }

    /// a beacon signal whose `signal_bytes` is NOT present in
    /// `update_lookup_table` raises `ErrorCode::MissingUpdateData`
    /// directly — not a sidecar-not-found sentinel and not a panic.
    ///
    /// Spec: did-btcr2/src/errors.md:51-53 (MISSING_UPDATE_DATA: data needed to
    /// find what a Beacon Signal announces is in neither the Sidecar Data nor CAS).
    #[test]
    fn unknown_signal_hash_raises_missing_update_data() {
        // Empty sidecar (the missing-update fixture has zero updates) → empty
        // lookup table.
        let raw = include_str!("../fixtures/spec-form/sidecar-missing-update.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let sidecar = SidecarData::from_json_value(value).expect("sidecar deserializes");
        assert!(sidecar.update_lookup_table.is_empty());

        let mut resolver = resolver_with(sidecar, TEST_CHAIN_TIP);

        // Synthesize a beacon signal whose hash is absent from the (empty) table.
        let missing_hash = Sha256Hash::from([7u8; 32]);
        let signal = NextSignal {
            beacon_type: BeaconType::Singleton,
            beacon_address: first_beacon_address(&resolver),
            signal_bytes: missing_hash,
            block_time: Utc::now(),
            block_height: 42,
            block_hash: zero_block_hash(),
            txid: Txid::all_zeros(),
        };

        let pass = Pass {
            signals: vec![signal],
            answers: HashMap::new(),
            asked: HashSet::new(),
        };
        let err = resolver
            .process_beacon_signals(&pass, true)
            .expect_err("missing update must error");

        match err {
            e if e.code() == ErrorCode::MissingUpdateData => {
                assert_eq!(
                    e.detail(),
                    format!("update_hash={}", hex::encode(missing_hash.as_bytes())),
                    "error carries the missed hash"
                );
            }
            other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
        }
    }

    /// The DID `resolver_with` resolves.
    fn qgpakaw4_did() -> Did {
        QGPAKAW4_DID
            .parse()
            .expect("the regtest k1 qgpakaw4 DID parses")
    }

    /// A resolver over the regtest k1 qgpakaw4 document whose sidecar's
    /// `smtProofs` is `smt_proofs` (proof JSON, in sidecar order), read
    /// through `SidecarData`: a proof whose `id` does not decode is counted as
    /// ignored.
    fn resolver_with_smt_proofs(smt_proofs: Vec<serde_json::Value>) -> Resolver {
        resolver_with(
            SidecarData::from_json_value(serde_json::json!({ "smtProofs": smt_proofs }))
                .expect("the SMT Proofs form sidecar data"),
            TEST_CHAIN_TIP,
        )
    }

    /// A Beacon Signal of `beacon_type` carrying `signal_bytes` at
    /// `resolver`'s first beacon address (block height 1, the zero block hash
    /// and txid), for unit tests that judge signals without a history.
    fn beacon_signal(
        resolver: &Resolver,
        beacon_type: BeaconType,
        signal_bytes: Sha256Hash,
    ) -> NextSignal {
        NextSignal {
            beacon_type,
            beacon_address: first_beacon_address(resolver),
            signal_bytes,
            block_time: Utc::now(),
            block_height: 1,
            block_hash: zero_block_hash(),
            txid: Txid::all_zeros(),
        }
    }

    /// A pass over `signals` with no answers and nothing asked.
    fn unanswered_pass(signals: Vec<NextSignal>) -> Pass {
        Pass {
            signals,
            answers: HashMap::new(),
            asked: HashSet::new(),
        }
    }

    /// What the SMT signal carrying `root` announces for the DID of
    /// `resolver`, its error reduced to code and detail so outcomes compare.
    fn smt_outcome(
        resolver: &mut Resolver,
        root: Sha256Hash,
    ) -> Result<Announced, (ErrorCode, String)> {
        let signal = beacon_signal(resolver, BeaconType::SparseMerkleTree, root);
        resolver
            .announced_update(&signal, &qgpakaw4_did(), &HashMap::new())
            .map_err(|e| (e.code(), e.detail().to_owned()))
    }

    /// The root an SMT Proof's JSON names in its `id`, as Signal Bytes.
    fn proof_root(proof: &serde_json::Value) -> Sha256Hash {
        let parsed = SmtProof::from_json_value(proof.clone()).expect("a test SMT Proof parses");
        Sha256Hash::try_from(parsed.id().to_vec()).expect("a test SMT Proof's id is 32 bytes")
    }

    /// An SMT Beacon Signal whose root has no SMT Proof in the sidecar is
    /// `MISSING_UPDATE_DATA` naming the root, in both walks
    /// (did-btcr2/src/operations/resolve.md:179).
    #[test]
    fn an_smt_root_with_no_proof_is_missing_update_data() {
        for final_round in [true, false] {
            let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
            let signal = beacon_signal(
                &resolver,
                BeaconType::SparseMerkleTree,
                Sha256Hash::from([2u8; 32]),
            );
            let err = resolver
                .process_beacon_signals(&unanswered_pass(vec![signal]), final_round)
                .expect_err("an SMT root with no proof fails");
            assert_eq!(
                err.code(),
                ErrorCode::MissingUpdateData,
                "final_round {final_round}: {err:?}"
            );
            assert_eq!(
                err.detail(),
                format!(
                    "smt_root={}: no SMT Proof in the sidecar has this id",
                    "02".repeat(32)
                ),
                "final_round {final_round}"
            );
        }
    }

    /// The proof of an SMT Beacon Signal is never asked of the caller: an SMT
    /// Proof is not content-addressed by its own hash, and the spec raises
    /// for a missing one (did-btcr2/src/operations/resolve.md:179).
    #[test]
    fn an_smt_signal_asks_no_content_for_its_proof() {
        let resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let signal = beacon_signal(
            &resolver,
            BeaconType::SparseMerkleTree,
            Sha256Hash::from([2u8; 32]),
        );
        assert_eq!(resolver.first_content_round(&[signal]), Vec::new());
    }

    /// With only proofs ignored because their `id` does not decode
    /// (did-btcr2/src/operations/resolve.md:80-82), the root has no proof and
    /// the detail counts the ignored ones, in the singular for one.
    #[test]
    fn an_smt_root_whose_proofs_were_ignored_counts_them() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let hex = hex::encode(root.as_bytes());

        let mut one = resolver_with_smt_proofs(vec![with_pad_bit_id(tree.proof(&did))]);
        assert_eq!(one.smt_ignored_proofs, 1);
        assert_eq!(
            smt_outcome(&mut one, root),
            Err((
                ErrorCode::MissingUpdateData,
                format!(
                    "smt_root={hex}: no SMT Proof in the sidecar has this id; 1 proof in the sidecar was ignored because its id does not decode"
                )
            ))
        );

        let mut two = resolver_with_smt_proofs(vec![
            with_pad_bit_id(tree.proof(&did)),
            with_pad_bit_id(tree.proof(&external_did(COHORT_SEEDS[0]))),
        ]);
        assert_eq!(two.smt_ignored_proofs, 2);
        assert_eq!(
            smt_outcome(&mut two, root),
            Err((
                ErrorCode::MissingUpdateData,
                format!(
                    "smt_root={hex}: no SMT Proof in the sidecar has this id; 2 proofs in the sidecar were ignored because their id does not decode"
                )
            ))
        );
    }

    /// A proof whose `id` decodes to 31 bytes sits under its own key and
    /// never matches a 32-byte root: the signal for the tree's root has no
    /// proof, `MISSING_UPDATE_DATA`, not a verification failure.
    #[test]
    fn a_proof_whose_id_is_not_32_bytes_never_matches_a_root() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let short = with_id(tree.proof(&did), &root.as_bytes()[..31]);
        let mut resolver = resolver_with_smt_proofs(vec![short]);
        assert_eq!(
            resolver
                .smt_lookup_table
                .keys()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            [31],
            "the proof is kept under its 31-byte id"
        );
        assert_eq!(
            smt_outcome(&mut resolver, root),
            Err((
                ErrorCode::MissingUpdateData,
                format!(
                    "smt_root={}: no SMT Proof in the sidecar has this id",
                    hex::encode(root.as_bytes())
                )
            ))
        );
    }

    /// A verified SMT Proof with an `updateId` announces its decoded
    /// `updateId` as the update hash (did-btcr2/src/operations/resolve.md:181);
    /// an update the table lacks is collected by the walk.
    #[test]
    fn an_smt_proof_with_an_update_id_announces_the_decoded_update_id() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
        let update_hash = Sha256Hash::from(HONEST_UPDATE_ID);
        assert_eq!(
            smt_outcome(&mut resolver, root),
            Ok(Announced::Update(update_hash))
        );

        let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
        let tuples = resolver
            .process_beacon_signals(&unanswered_pass(vec![signal]), false)
            .expect("the walk collects the announced update");
        let Tuples::NeedUpdates(round) = &tuples else {
            panic!("expected the announced update collected, got {tuples:?}");
        };
        assert_eq!(round, &vec![update_hash]);
    }

    /// A verified SMT Proof without an `updateId`, with a nonce or without
    /// either, announces no update (did-btcr2/src/operations/resolve.md:181):
    /// the walk builds no tuple.
    #[test]
    fn an_smt_proof_without_an_update_id_announces_no_update() {
        let did = qgpakaw4_did();
        let leaves: [(&str, Option<&[u8]>); 2] =
            [("nonce only", Some(&HONEST_NONCE)), ("empty leaf", None)];
        for (leaf, nonce) in leaves {
            let tree = Tree::cohort(&did, nonce, None);
            let root = tree.root_hash();
            let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
            assert_eq!(
                smt_outcome(&mut resolver, root),
                Ok(Announced::Nothing),
                "{leaf}"
            );

            let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
            let tuples = resolver
                .process_beacon_signals(&unanswered_pass(vec![signal]), true)
                .expect("a signal announcing nothing builds");
            let Tuples::Built(built) = &tuples else {
                panic!("{leaf}: expected built tuples, got {tuples:?}");
            };
            assert!(built.is_empty(), "{leaf}: no tuple");
        }
    }

    /// The only SMT Proof under a root, failing verification for the DID, is
    /// `INVALID_SIGNAL_DATA` (did-btcr2/src/operations/resolve.md:181) with
    /// the verifier's failure as the cause: each injected fault under its own
    /// root, and another cohort member's proof under the tree's root.
    #[test]
    fn an_smt_proof_that_does_not_verify_is_invalid_signal_data() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        /// Whether a verification failure is the one a case expects.
        type ExpectedCause = fn(&SmtVerifyError) -> bool;
        let cases: [(&str, serde_json::Value, ExpectedCause); 6] = [
            (
                "a long sibling",
                tree.injected_proof(&did, Injection::LongSibling),
                |e| matches!(e, SmtVerifyError::HashLength { .. }),
            ),
            (
                "an extra hash",
                tree.injected_proof(&did, Injection::ExtraHash),
                |e| matches!(e, SmtVerifyError::Count { .. }),
            ),
            (
                "an uncollapsed cached zero",
                tree.injected_proof(&did, Injection::UncollapsedCachedZero),
                |e| matches!(e, SmtVerifyError::UncollapsedCachedZero { .. }),
            ),
            (
                "a long collapsed",
                tree.injected_proof(&did, Injection::LongCollapsed),
                |e| matches!(e, SmtVerifyError::CollapsedLength { len: 33 }),
            ),
            (
                "a 31-byte updateId",
                tree.injected_proof(&did, Injection::UpdateIdLength(31)),
                |e| matches!(e, SmtVerifyError::UpdateIdLength { len: 31 }),
            ),
            (
                "another member's proof",
                tree.proof(&external_did(COHORT_SEEDS[0])),
                |e| matches!(e, SmtVerifyError::RootMismatch),
            ),
        ];
        for (case, proof, expected) in cases {
            let root = proof_root(&proof);
            let mut resolver = resolver_with_smt_proofs(vec![proof]);
            let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
            let err = resolver
                .announced_update(&signal, &did, &HashMap::new())
                .expect_err("a proof that does not verify fails");
            assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{case}: {err:?}");
            assert_eq!(
                err.detail(),
                format!(
                    "smt_root={}: the SMT Proof for this root does not verify for {}",
                    hex::encode(root.as_bytes()),
                    did.encode()
                ),
                "{case}"
            );
            let cause = assert_keeps_cause::<SmtVerifyError>(&err);
            assert!(expected(cause), "{case}: unexpected cause {cause:?}");
        }
    }

    /// An `smtProofs` entry whose `id` does not decode cannot be found under
    /// any root (did-btcr2/src/operations/resolve.md:80-82), so the resolver
    /// ignores it: alone it leaves the signal's root with no proof,
    /// `MISSING_UPDATE_DATA` with the entry counted, and beside the DID's
    /// proof, in either order, it changes nothing.
    #[test]
    fn an_smt_proof_whose_id_does_not_decode_is_ignored() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let honest = tree.proof(&did);
        for (name, entry) in proofs_whose_id_does_not_decode(&honest) {
            assert_eq!(
                smt_outcome(&mut resolver_with_smt_proofs(vec![entry.clone()]), root),
                Err((
                    ErrorCode::MissingUpdateData,
                    format!(
                        "smt_root={}: no SMT Proof in the sidecar has this id; 1 proof in the sidecar was ignored because its id does not decode",
                        hex::encode(root.as_bytes())
                    )
                )),
                "{name}: alone"
            );
            for proofs in [
                vec![entry.clone(), honest.clone()],
                vec![honest.clone(), entry],
            ] {
                assert_eq!(
                    smt_outcome(&mut resolver_with_smt_proofs(proofs.clone()), root),
                    Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
                    "{name}: beside the DID's proof: {proofs:?}"
                );
            }
        }
    }

    /// A proof whose `id` decodes to the signal's root and that has another
    /// fault is a proof under that root that does not verify:
    /// `INVALID_SIGNAL_DATA` (did-btcr2/src/operations/resolve.md:181) with
    /// the fault as the cause. Beside another proof that does not verify, it
    /// is counted and the first one's failure is the cause.
    #[test]
    fn a_malformed_smt_proof_is_invalid_signal_data_when_signalled() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let hex = hex::encode(root.as_bytes());
        let other = tree.proof(&external_did(COHORT_SEEDS[0]));
        let malformed = malformed_proofs(&tree.proof(&did));
        let not_base64url = malformed
            .iter()
            .filter(|(_, _, fault)| {
                matches!(
                    fault,
                    SmtProofError::NotBase64url { .. } | SmtProofError::HashNotBase64url { .. }
                )
            })
            .count();
        assert_eq!(not_base64url, 4 * 3, "four members, three forms each");
        let refusal = |proofs: Vec<serde_json::Value>| {
            let mut resolver = resolver_with_smt_proofs(proofs);
            let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
            resolver.announced_update(&signal, &did, &HashMap::new())
        };
        for (name, proof, fault) in malformed {
            let Err(err) = refusal(vec![proof.clone()]) else {
                panic!("{name}: the only proof under the root is malformed");
            };
            assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{name}: {err:?}");
            assert_eq!(
                err.detail(),
                format!(
                    "smt_root={hex}: the SMT Proof for this root does not verify for {}",
                    did.encode()
                ),
                "{name}"
            );
            assert_eq!(assert_keeps_cause::<SmtProofError>(&err), &fault, "{name}");

            let counted = format!(
                "smt_root={hex}: none of the 2 SMT Proofs for this root verifies for {}; the first fails",
                did.encode()
            );
            let Err(err) = refusal(vec![proof.clone(), other.clone()]) else {
                panic!("{name}: neither proof verifies");
            };
            assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{name}: {err:?}");
            assert_eq!(err.detail(), counted, "{name}");
            assert_eq!(assert_keeps_cause::<SmtProofError>(&err), &fault, "{name}");

            let Err(err) = refusal(vec![other.clone(), proof]) else {
                panic!("{name}: neither proof verifies");
            };
            assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{name}: {err:?}");
            assert_eq!(err.detail(), counted, "{name}");
            assert_eq!(
                assert_keeps_cause::<SmtVerifyError>(&err),
                &SmtVerifyError::RootMismatch,
                "{name}"
            );
        }
    }

    /// A malformed proof under the signal's root does not stop the DID's own
    /// proof beside it, in either order
    /// (did-btcr2/src/operations/resolve.md:64).
    #[test]
    fn a_malformed_smt_proof_beside_a_verifying_one_has_no_effect() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let honest = tree.proof(&did);
        for (name, proof, _) in malformed_proofs(&honest) {
            for (order, proofs) in [
                ("before", vec![proof.clone(), honest.clone()]),
                ("after", vec![honest.clone(), proof]),
            ] {
                assert_eq!(
                    smt_outcome(&mut resolver_with_smt_proofs(proofs), tree.root_hash()),
                    Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
                    "{name}: {order} the DID's proof"
                );
            }
        }
    }

    /// A malformed proof under a root no signal carries has no effect
    /// (did-btcr2/src/operations/resolve.md:64): the signalled root's proof
    /// announces its update, and a signalled root with no proof is
    /// `MISSING_UPDATE_DATA` with nothing counted as ignored.
    #[test]
    fn a_malformed_smt_proof_under_another_root_has_no_effect() {
        let did = qgpakaw4_did();
        let signalled = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let elsewhere = honest_cohort(&did, Some(&[0x0c; 32]));
        let root = signalled.root_hash();
        assert_ne!(root, elsewhere.root_hash());
        for (name, proof, _) in malformed_proofs(&elsewhere.proof(&did)) {
            let mut resolver = resolver_with_smt_proofs(vec![proof.clone(), signalled.proof(&did)]);
            assert_eq!(
                smt_outcome(&mut resolver, root),
                Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
                "{name}"
            );
            assert_eq!(
                smt_outcome(&mut resolver_with_smt_proofs(vec![proof]), root),
                Err((ErrorCode::MissingUpdateData, no_smt_proof_detail(root))),
                "{name}: no proof under the signalled root"
            );
        }
    }

    /// Another cohort member's proof under the root does not verify for the
    /// DID and has no effect (did-btcr2/src/operations/resolve.md:64): beside
    /// the DID's proof, in either order, the DID's update is announced.
    #[test]
    fn proofs_for_other_cohort_members_under_the_root_do_not_change_the_result() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let honest = tree.proof(&did);
        let other = tree.proof(&external_did(COHORT_SEEDS[0]));
        for (order, proofs) in [
            ("honest first", vec![honest.clone(), other.clone()]),
            ("other first", vec![other, honest]),
        ] {
            let mut resolver = resolver_with_smt_proofs(proofs);
            assert_eq!(
                smt_outcome(&mut resolver, root),
                Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID))),
                "{order}"
            );
        }
    }

    /// The `updateId`-only rewrite of the DID's proof verifies under the same
    /// root (did-btcr2/src/algorithms.md:187) and announces another update:
    /// beside the honest proof it is `INVALID_SIGNAL_DATA` in either order,
    /// for a leaf with a nonce and an `updateId`, for a nonce-only leaf and
    /// for an empty leaf.
    #[test]
    fn an_update_id_only_rewrite_beside_the_proof_is_invalid_signal_data_in_either_order() {
        let did = qgpakaw4_did();
        let leaves = [
            (
                "nonce and updateId",
                Some(HONEST_NONCE.as_slice()),
                Some(HONEST_UPDATE_ID.as_slice()),
            ),
            ("nonce only", Some(HONEST_NONCE.as_slice()), None),
            ("empty", None, None),
        ];
        for (leaf, nonce, update_id) in leaves {
            let tree = Tree::cohort(&did, nonce, update_id);
            let root = tree.root_hash();
            let honest = tree.proof(&did);
            let rewrite = update_id_only_rewrite(&tree.smt_proof(&did));
            let expected = Err((
                ErrorCode::InvalidSignalData,
                format!(
                    "smt_root={}: the SMT Proofs for this root that verify for {} announce different updates",
                    hex::encode(root.as_bytes()),
                    did.encode()
                ),
            ));
            let outcomes: Vec<_> = [vec![honest.clone(), rewrite.clone()], vec![rewrite, honest]]
                .into_iter()
                .map(|proofs| smt_outcome(&mut resolver_with_smt_proofs(proofs), root))
                .collect();
            assert_eq!(outcomes[0], expected, "{leaf}: honest first");
            assert_eq!(outcomes[1], expected, "{leaf}: rewrite first");
        }
    }

    /// The same SMT Proof twice under a root agrees with itself: its update
    /// is announced.
    #[test]
    fn the_same_smt_proof_twice_announces_its_update() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did), tree.proof(&did)]);
        assert_eq!(
            smt_outcome(&mut resolver, tree.root_hash()),
            Ok(Announced::Update(Sha256Hash::from(HONEST_UPDATE_ID)))
        );
    }

    /// The test-support helper that judges a sidecar's SMT Proofs for a root
    /// decides as the resolver does when it meets an SMT signal for that root
    /// (`announced_update`, not only the shared lookup): a verifying proof,
    /// no proof, a pad-bit `id` only, only a failing proof, and verifying
    /// proofs that disagree.
    #[test]
    fn the_test_support_smt_shim_decides_as_the_resolver_does() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let proof = tree.proof(&did);
        let announced = Ok(Some(Sha256Hash::from(HONEST_UPDATE_ID)));
        let cases: [(&str, Vec<serde_json::Value>, Result<_, ErrorCode>); 5] = [
            (
                "a verifying proof with updateId",
                vec![proof.clone()],
                announced,
            ),
            ("no proof", vec![], Err(ErrorCode::MissingUpdateData)),
            (
                "a pad-bit id only",
                vec![with_pad_bit_id(proof.clone())],
                Err(ErrorCode::MissingUpdateData),
            ),
            (
                "only a failing proof",
                vec![tree.injected_proof(&did, Injection::ExtraHash)],
                Err(ErrorCode::InvalidSignalData),
            ),
            (
                "verifying proofs that disagree",
                vec![proof, update_id_only_rewrite(&tree.smt_proof(&did))],
                Err(ErrorCode::InvalidSignalData),
            ),
        ];
        for (name, proofs, expected) in cases {
            let shim = crate::test_support::smt::sidecar_smt_announcement(
                &serde_json::json!({ "smtProofs": proofs }),
                root,
                &did,
            );
            let resolver = smt_outcome(&mut resolver_with_smt_proofs(proofs), root)
                .map(|announced| match announced {
                    Announced::Update(update_hash) => Some(update_hash),
                    Announced::Nothing => None,
                })
                .map_err(|(code, _)| code);
            assert_eq!(resolver, expected, "{name}: the resolver");
            assert_eq!(shim, resolver, "{name}: the shim");
        }
    }

    /// Several SMT Proofs under a root, none verifying for the DID, are
    /// `INVALID_SIGNAL_DATA` counting them, with the first one's failure as
    /// the cause, the same in either order.
    #[test]
    fn when_no_smt_proof_under_a_root_verifies_the_detail_counts_them_and_keeps_the_first_failure()
    {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let first = tree.proof(&external_did(COHORT_SEEDS[0]));
        let second = tree.proof(&external_did(COHORT_SEEDS[1]));
        for (order, proofs) in [
            ("in order", vec![first.clone(), second.clone()]),
            ("reversed", vec![second, first]),
        ] {
            let mut resolver = resolver_with_smt_proofs(proofs);
            let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, root);
            let err = resolver
                .announced_update(&signal, &did, &HashMap::new())
                .expect_err("no proof verifies");
            assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{order}: {err:?}");
            assert_eq!(
                err.detail(),
                format!(
                    "smt_root={}: none of the 2 SMT Proofs for this root verifies for {}; the first fails",
                    hex::encode(root.as_bytes()),
                    did.encode()
                ),
                "{order}"
            );
            assert!(
                err.rendered_detail()
                    .ends_with(": the SMT Proof's computed root is not its id"),
                "{order}: {}",
                err.rendered_detail()
            );
            assert_eq!(
                assert_keeps_cause::<SmtVerifyError>(&err),
                &SmtVerifyError::RootMismatch,
                "{order}"
            );
        }
    }

    /// The first content round stops at an SMT signal the sidecar shows
    /// fails: a Singleton signal behind it whose update the sidecar lacks is
    /// not asked for, and the walk raises the SMT signal's error, not a
    /// second round (did-btcr2/src/operations/resolve.md:152-167, :179-181).
    /// For each failing sidecar: no proof under the root, only another
    /// cohort member's proof, the proof beside its `updateId`-only rewrite,
    /// only a malformed proof, only a proof ignored because its `id` does not
    /// decode.
    #[test]
    fn the_first_content_round_stops_at_an_smt_signal_the_sidecar_shows_fails() {
        let did = qgpakaw4_did();
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let honest = tree.proof(&did);
        let rewrite = update_id_only_rewrite(&tree.smt_proof(&did));
        let sidecars = [
            (
                "no proof under the root",
                vec![],
                ErrorCode::MissingUpdateData,
            ),
            (
                "only another cohort member's proof",
                vec![tree.proof(&external_did(COHORT_SEEDS[0]))],
                ErrorCode::InvalidSignalData,
            ),
            (
                "the proof and its updateId-only rewrite",
                vec![honest.clone(), rewrite],
                ErrorCode::InvalidSignalData,
            ),
            (
                "only a malformed proof",
                vec![with_proof_member(honest.clone(), "hashes", None)],
                ErrorCode::InvalidSignalData,
            ),
            (
                "only a proof whose id does not decode",
                vec![with_proof_member(honest, "id", None)],
                ErrorCode::MissingUpdateData,
            ),
        ];
        for (sidecar, proofs, code) in sidecars {
            let mut resolver = resolver_with_smt_proofs(proofs);
            let signals = vec![
                beacon_signal(&resolver, BeaconType::SparseMerkleTree, root),
                beacon_signal(
                    &resolver,
                    BeaconType::Singleton,
                    Sha256Hash::from([0x07; 32]),
                ),
            ];
            assert_eq!(
                resolver.first_content_round(&signals),
                Vec::new(),
                "{sidecar}: nothing is asked behind the failing SMT signal"
            );
            let err = resolver
                .process_beacon_signals(&unanswered_pass(signals), false)
                .expect_err("the walk raises the SMT signal's error");
            assert_eq!(err.code(), code, "{sidecar}: {err:?}");
            assert!(
                err.detail()
                    .starts_with(&format!("smt_root={}: ", hex::encode(root.as_bytes()))),
                "{sidecar}: the error names the root: {err:?}"
            );
        }
    }

    /// A signal in front of a failing SMT signal still has its missing
    /// update asked in the first content round.
    #[test]
    fn the_first_content_round_asks_for_updates_before_a_failing_smt_signal() {
        let resolver = resolver_with_smt_proofs(vec![]);
        let signals = [
            beacon_signal(
                &resolver,
                BeaconType::Singleton,
                Sha256Hash::from([0x07; 32]),
            ),
            beacon_signal(
                &resolver,
                BeaconType::SparseMerkleTree,
                Sha256Hash::from([0x02; 32]),
            ),
        ];
        assert_eq!(
            resolver.first_content_round(&signals),
            vec![Sha256Hash::from([0x07; 32])]
        );
    }

    /// The update a verified SMT Proof names and the update table lacks is
    /// asked in the first content round, once even when a Singleton signal
    /// carries the same hash; a proof without an `updateId` asks nothing.
    #[test]
    fn the_first_content_round_asks_for_an_update_an_smt_proof_names() {
        let did = qgpakaw4_did();
        let update_hash = Sha256Hash::from(HONEST_UPDATE_ID);
        let tree = honest_cohort(&did, Some(update_hash.as_bytes()));
        let resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
        let smt = beacon_signal(&resolver, BeaconType::SparseMerkleTree, tree.root_hash());
        assert_eq!(
            resolver.first_content_round(std::slice::from_ref(&smt)),
            vec![update_hash]
        );
        let singleton = beacon_signal(&resolver, BeaconType::Singleton, update_hash);
        assert_eq!(
            resolver.first_content_round(&[smt, singleton]),
            vec![update_hash],
            "one entry for the hash both signals name"
        );

        let nonce_only = honest_cohort(&did, None);
        let resolver = resolver_with_smt_proofs(vec![nonce_only.proof(&did)]);
        let smt = beacon_signal(
            &resolver,
            BeaconType::SparseMerkleTree,
            nonce_only.root_hash(),
        );
        assert_eq!(resolver.first_content_round(&[smt]), Vec::new());
    }

    /// A Beacon Signal and the sidecar JSON that decides it with no content.
    struct HeldSignal {
        name: String,
        sidecar: serde_json::Value,
        beacon_type: BeaconType,
        signal_bytes: Sha256Hash,
        /// The code of the signal's error, when it fails.
        code: ErrorCode,
        /// How the detail of the signal's error begins, when it fails.
        detail: String,
    }

    impl HeldSignal {
        fn sidecar(&self) -> SidecarData {
            SidecarData::from_json_value(self.sidecar.clone())
                .unwrap_or_else(|e| panic!("{}: the sidecar parses: {e:?}", self.name))
        }
    }

    /// For each Beacon Type, a signal that announces `update` for `did`, with
    /// `update` in the sidecar: its hash as Signal Bytes, a CAS Announcement
    /// naming it, and an SMT Proof naming it.
    fn signals_naming_a_held_update(did: &Did, update: &serde_json::Value) -> Vec<HeldSignal> {
        let hash = crate::jcs::hash(update).expect("the update hashes");
        let did_text = did.encode().to_string();
        let announcement = announcement_naming(&did_text, hash);
        let tree = honest_cohort(did, Some(hash.as_bytes()));
        [
            (
                BeaconType::Singleton,
                hash,
                serde_json::json!({ "updates": [update] }),
            ),
            (
                BeaconType::Cas,
                announcement.json_document_hash(),
                serde_json::json!({ "updates": [update], "casUpdates": [announcement.as_ref()] }),
            ),
            (
                BeaconType::SparseMerkleTree,
                tree.root_hash(),
                serde_json::json!({ "updates": [update], "smtProofs": [tree.proof(did)] }),
            ),
        ]
        .into_iter()
        .map(|(beacon_type, signal_bytes, sidecar)| HeldSignal {
            name: format!("{beacon_type:?}"),
            sidecar,
            beacon_type,
            signal_bytes,
            code: ErrorCode::InvalidDidUpdate,
            detail: format!("update_hash={}: ", hex::encode(hash.as_bytes())),
        })
        .collect()
    }

    /// Signals whose sidecar data alone makes them INVALID_DID_UPDATE for
    /// `did`: of each Beacon Type, one per entry refused at the match
    /// ([`entries_refused_at_the_match`] of `update`).
    fn signals_the_sidecar_shows_fail(did: &Did, update: &Update) -> Vec<HeldSignal> {
        entries_refused_at_the_match(update)
            .into_iter()
            .flat_map(|(entry, cause)| {
                signals_naming_a_held_update(did, &entry)
                    .into_iter()
                    .map(move |case| HeldSignal {
                        name: format!("{}: {cause}", case.name),
                        ..case
                    })
            })
            .collect()
    }

    /// The first content round over `case`'s signal, with a Singleton signal
    /// of content the sidecar lacks in front of it (`0x07`) and one behind it
    /// (`0x08`).
    fn first_round_around(case: &HeldSignal) -> Vec<Sha256Hash> {
        let resolver = resolver_with(case.sidecar(), TEST_CHAIN_TIP);
        let signals = [
            (BeaconType::Singleton, Sha256Hash::from([0x07; 32])),
            (case.beacon_type, case.signal_bytes),
            (BeaconType::Singleton, Sha256Hash::from([0x08; 32])),
        ]
        .map(|(beacon_type, bytes)| beacon_signal(&resolver, beacon_type, bytes));
        resolver.first_content_round(&signals)
    }

    /// The first content round stops at a signal of any Beacon Type whose
    /// held update is refused at the match: what stands in front of it is
    /// asked for, what stands behind it is not, and the walk raises the
    /// signal's own error (did-btcr2/src/operations/resolve.md:152-167).
    #[test]
    fn the_first_content_round_stops_at_a_signal_whose_held_update_is_refused() {
        let did = qgpakaw4_did();
        let (_initial, v2, _v3) = chained_two_updates();
        for case in signals_the_sidecar_shows_fail(&did, &v2) {
            assert_first_round_stops_at(&case);
        }
    }

    /// The walk refuses `case`'s signal with its code and detail, and the first content round stops at it: what stands in front of it is
    /// asked for, what stands behind it is not.
    fn assert_first_round_stops_at(case: &HeldSignal) {
        let name = &case.name;
        let mut resolver = resolver_with(case.sidecar(), TEST_CHAIN_TIP);
        let signal = beacon_signal(&resolver, case.beacon_type, case.signal_bytes);
        let err = resolver
            .process_beacon_signals(&unanswered_pass(vec![signal]), false)
            .expect_err(name);
        assert_eq!(err.code(), case.code, "{name}: {err:?}");
        assert!(err.detail().starts_with(&case.detail), "{name}: {err:?}");

        assert_eq!(
            first_round_around(case),
            vec![Sha256Hash::from([0x07; 32])],
            "{name}"
        );
    }

    /// A CAS signal announcing `announcement`, which the sidecar holds beside
    /// `update`.
    fn held_announcement_signal(
        name: &str,
        announcement: &serde_json::Value,
        update: &Update,
    ) -> HeldSignal {
        let (hash, _) = as_content(announcement);
        HeldSignal {
            name: name.to_owned(),
            sidecar: serde_json::json!({
                "updates": [update.json],
                "casUpdates": [announcement],
            }),
            beacon_type: BeaconType::Cas,
            signal_bytes: hash,
            code: ErrorCode::InvalidDidUpdate,
            detail: format!("map_update_hash={}: ", hex::encode(hash.as_bytes())),
        }
    }

    /// The first content round stops at a CAS signal whose held announcement
    /// fails for the resolved DID, one that is not a JSON object included
    /// (did-btcr2/src/operations/resolve.md:174). A
    /// fault under another DID does not stop it.
    #[test]
    fn the_first_content_round_stops_at_a_held_announcement_that_fails() {
        let did = qgpakaw4_did();
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        for (name, json, _) in malformed_announcements(&did, h2) {
            assert_first_round_stops_at(&held_announcement_signal(name, &json, &v2));
        }
        for (name, entry, _) in malformed_entries(&initial.fields.id, h2) {
            for json in [
                serde_json::json!({ chained_did(&initial): entry }),
                serde_json::json!({ chained_did(&initial): entry, did.encode(): h2 }),
            ] {
                assert_eq!(
                    first_round_around(&held_announcement_signal(name, &json, &v2)),
                    vec![Sha256Hash::from([0x07; 32]), Sha256Hash::from([0x08; 32])],
                    "{json}"
                );
            }
        }
    }

    /// A held update malformed only in a member read when it is applied does
    /// not stop the first content round: whether the update is ever applied is
    /// not known yet (resolve.md:184-242).
    #[test]
    fn the_first_content_round_goes_on_past_an_update_refused_only_when_applied() {
        let did = qgpakaw4_did();
        let (_initial, v2, _v3) = chained_two_updates();
        for (fault, json) in with_each_apply_member_malformed(&v2) {
            for case in signals_naming_a_held_update(&did, &json) {
                let name = format!("{}: {fault}", case.name);
                assert_eq!(
                    first_round_around(&case),
                    vec![Sha256Hash::from([0x07; 32]), Sha256Hash::from([0x08; 32])],
                    "{name}"
                );
            }
        }
    }

    /// An update a held CAS Announcement names and the sidecar lacks does not
    /// stop the first content round and is not in it: the second round asks
    /// for it.
    #[test]
    fn an_update_a_held_announcement_names_waits_for_the_second_content_round() {
        let did = qgpakaw4_did();
        let update_hash = Sha256Hash::from([0x09; 32]);
        let announcement = announcement_naming(did.encode(), update_hash);
        let case = HeldSignal {
            name: "a held announcement".to_owned(),
            sidecar: serde_json::json!({ "casUpdates": [announcement.as_ref()] }),
            beacon_type: BeaconType::Cas,
            signal_bytes: announcement.json_document_hash(),
            code: ErrorCode::InvalidDidUpdate,
            detail: String::new(),
        };
        let mut resolver = resolver_with(case.sidecar(), TEST_CHAIN_TIP);
        let signal = beacon_signal(&resolver, case.beacon_type, case.signal_bytes);
        let second = resolver.process_beacon_signals(&unanswered_pass(vec![signal]), false);
        assert!(
            matches!(&second, Ok(Tuples::NeedUpdates(round)) if *round == [update_hash]),
            "{second:?}"
        );
        assert_eq!(
            first_round_around(&case),
            vec![Sha256Hash::from([0x07; 32]), Sha256Hash::from([0x08; 32])]
        );
    }

    /// An SMT-named update the first content round asked and the caller left
    /// out is not available: the walk finds it in `pass.asked` and raises
    /// `MISSING_UPDATE_DATA` for it instead of asking a second round.
    #[test]
    fn the_walk_does_not_ask_again_for_an_smt_named_update_the_first_round_asked() {
        let did = qgpakaw4_did();
        let update_hash = Sha256Hash::from(HONEST_UPDATE_ID);
        let tree = honest_cohort(&did, Some(update_hash.as_bytes()));
        let mut resolver = resolver_with_smt_proofs(vec![tree.proof(&did)]);
        let signal = beacon_signal(&resolver, BeaconType::SparseMerkleTree, tree.root_hash());
        let pass = Pass {
            signals: vec![signal],
            answers: HashMap::new(),
            asked: HashSet::from([update_hash]),
        };
        let err = resolver
            .process_beacon_signals(&pass, false)
            .expect_err("an asked update left out is missing");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(err.detail(), format!("update_hash={}", "0b".repeat(32)));
    }

    /// An SMT Beacon's signals are found as a Singleton Beacon's are, from the
    /// transactions spending from its address
    /// (did-btcr2/src/operations/resolve.md:141): with or without
    /// `versionId=1`, the request build gives it the same
    /// `/address/{address}/txs` request, grouped under its own type.
    #[test]
    fn an_smt_beacon_is_requested_like_a_singleton_beacon() {
        let (initial, _v2, _v3) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        for version_id in [None, Some(requested_version(1))] {
            let options = ResolutionOptions {
                version_id,
                ..test_options()
            };
            let mut resolver =
                Resolver::new(initial.clone(), options).expect("the options are valid");
            retype_beacon(&mut resolver, 0, BeaconType::SparseMerkleTree);

            let state = resolver.resolve();
            let Ok(ResolverState::Requests(_, map)) = state else {
                panic!("versionId {version_id:?}: expected a request round, got {state:?}");
            };
            let uris = |ty: BeaconType| -> Vec<String> {
                map[&ty].iter().map(|req| req.uri().to_string()).collect()
            };
            assert_eq!(map.len(), 2, "versionId {version_id:?}: {map:?}");
            assert_eq!(
                uris(BeaconType::SparseMerkleTree),
                vec![format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[0])],
                "versionId {version_id:?}"
            );
            assert_eq!(
                uris(BeaconType::Singleton),
                vec![
                    format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[1]),
                    format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[2]),
                ],
                "versionId {version_id:?}"
            );
        }
    }

    /// A CAS Beacon's signals are found as a Singleton Beacon's are, from the
    /// transactions spending from its address
    /// (did-btcr2/src/operations/resolve.md:141): with or without
    /// `versionId=1`, the request build gives it the same
    /// `/address/{address}/txs` request, grouped under its own type.
    #[test]
    fn a_cas_beacon_is_requested_like_a_singleton_beacon() {
        let (initial, _v2, _v3) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        for version_id in [None, Some(requested_version(1))] {
            let options = ResolutionOptions {
                version_id,
                ..test_options()
            };
            let mut resolver =
                Resolver::new(initial.clone(), options).expect("the options are valid");
            resolver.doc_mut().fields.service[0].ty = BeaconType::Cas;

            let Ok(ResolverState::Requests(_, map)) = resolver.resolve() else {
                panic!("versionId {version_id:?}: expected a request round");
            };
            let uris = |ty: BeaconType| -> Vec<String> {
                map[&ty].iter().map(|req| req.uri().to_string()).collect()
            };
            assert_eq!(map.len(), 2, "versionId {version_id:?}: {map:?}");
            assert_eq!(
                uris(BeaconType::Cas),
                vec![format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[0])],
                "versionId {version_id:?}"
            );
            assert_eq!(
                uris(BeaconType::Singleton),
                vec![
                    format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[1]),
                    format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[2]),
                ],
                "versionId {version_id:?}"
            );
        }
    }

    /// A resolver over `initial` whose second beacon is moved onto the first
    /// beacon's address, the first typed `first` and the second `second`.
    /// Like [`retype_beacon`], this changes the typed `fields` only, so it
    /// holds until the first update applies.
    fn resolver_sharing_the_first_address(
        initial: InitialDocument,
        options: ResolutionOptions,
        first: BeaconType,
        second: BeaconType,
    ) -> Resolver {
        let mut resolver = Resolver::new(initial, options).expect("the options are valid");
        let service = &mut resolver.doc_mut().fields.service;
        service[1].descriptor = service[0].descriptor.clone();
        service[0].ty = first;
        service[1].ty = second;
        resolver
    }

    /// A Beacon Address declared under two beacon types is refused at the
    /// request build as `UNSUPPORTED_BEACON`, for every pair of Singleton,
    /// CAS and SMT, in either declaration order and with or without
    /// `versionId=1`: the specification scans each address
    /// once (did-btcr2/src/operations/resolve.md:138) but reads a signal's
    /// bytes by the Beacon Type (:151-154), and does not say which type an
    /// address two types declare takes.
    #[test]
    fn a_beacon_address_declared_under_two_beacon_types_is_unsupported() {
        let (initial, _v2, _v3) = chained_two_updates();
        let shared = chain_beacon_addresses(&initial)[0].clone();
        let pairs = [
            (BeaconType::Singleton, BeaconType::Cas),
            (BeaconType::Cas, BeaconType::Singleton),
            (BeaconType::Singleton, BeaconType::SparseMerkleTree),
            (BeaconType::SparseMerkleTree, BeaconType::Singleton),
            (BeaconType::Cas, BeaconType::SparseMerkleTree),
            (BeaconType::SparseMerkleTree, BeaconType::Cas),
        ];
        for (first, second) in pairs {
            for version_id in [None, Some(requested_version(1))] {
                let options = ResolutionOptions {
                    version_id,
                    ..test_options()
                };
                let resolver =
                    resolver_sharing_the_first_address(initial.clone(), options, first, second);
                let err = resolver
                    .resolve()
                    .expect_err("an address under two beacon types is refused");
                assert_eq!(
                    err.code(),
                    ErrorCode::UnsupportedBeacon,
                    "{first} then {second}, versionId {version_id:?}: {err:?}"
                );
                assert_eq!(
                    err.detail(),
                    format!(
                        "beacon address {shared} is declared as both {first} and {second}; which type reads its signals is not specified"
                    )
                );
            }
        }
    }

    /// Two beacons of one type at one address read every signal the same
    /// way: the address is requested once, under that type, and a signal
    /// found there applies.
    #[test]
    fn two_beacons_of_one_type_at_one_address_are_requested_once_and_resolve() {
        let (initial, v2, _v3) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        let did = chained_did(&initial);
        let h2 = v2.json_document_hash();
        for ty in [
            BeaconType::Singleton,
            BeaconType::Cas,
            BeaconType::SparseMerkleTree,
        ] {
            let resolver =
                resolver_sharing_the_first_address(initial.clone(), test_options(), ty, ty);
            let Ok(ResolverState::Requests(_, map)) = resolver.resolve() else {
                panic!("{ty}: expected a request round");
            };
            let uris: Vec<String> = map[&ty].iter().map(|req| req.uri().to_string()).collect();
            let shared = format!("{TEST_ESPLORA_URL}/address/{}/txs", addresses[0]);
            assert_eq!(
                uris.iter().filter(|uri| **uri == shared).count(),
                1,
                "{ty}: the shared address is requested once: {map:?}"
            );
            assert_eq!(
                map.values().flatten().count(),
                2,
                "{ty}: the shared address and the third beacon: {map:?}"
            );

            // A Singleton signal carries v2's hash; a CAS signal carries the
            // hash of a sidecar announcement naming v2 for the DID; an SMT
            // signal carries the root of a tree whose sidecar proof names v2
            // for the DID.
            let (signal_bytes, cas_updates, smt_proofs) = match ty {
                BeaconType::Singleton => (h2, None, None),
                BeaconType::Cas => {
                    let announcement = announcement_naming(&did, h2);
                    (
                        announcement.json_document_hash(),
                        Some(vec![announcement]),
                        None,
                    )
                }
                BeaconType::SparseMerkleTree => {
                    let tree = honest_cohort(&initial.fields.id, Some(h2.as_bytes()));
                    (
                        tree.root_hash(),
                        None,
                        Some(vec![tree.smt_proof(&initial.fields.id)]),
                    )
                }
            };
            let options = ResolutionOptions {
                sidecar_data: Some(SidecarData::new(
                    None,
                    vec![v2.clone()],
                    cas_updates,
                    smt_proofs,
                )),
                ..test_options()
            };
            let resolver = resolver_sharing_the_first_address(initial.clone(), options, ty, ty);
            let histories = HashMap::from([(
                addresses[0].clone(),
                vec![confirmed_signal_tx(
                    signal_bytes,
                    100,
                    1_700_000_100,
                    0x51,
                    &addresses[0],
                )],
            )]);
            let (result, rounds) =
                drive_histories_answering_content(resolver, histories, &HashMap::new());
            assert!(rounds.is_empty(), "{ty}: no content round: {rounds:?}");
            let result = result.unwrap_or_else(|e| panic!("{ty}: v2 applies: {e:?}"));
            assert_eq!(result.document_metadata.version_id.get(), 2, "{ty}");
        }
    }

    // ──────────────────────────────────────────────────────────────────────
    // Captured-chain replay: serving the resolver's OWN request URIs from the
    // bodies a capture recorded, keyed on the beacon address.
    // ──────────────────────────────────────────────────────────────────────

    /// A mutinynet address none of the three deterministically generated
    /// beacons uses, so a rotation onto it is observable as a NEW request in a
    /// SECOND round. Lifted from a committed mutinynet capture, so it is a real
    /// address of the right network rather than a hand-assembled string.
    const ROTATED_BEACON_ADDRESS: &str = "tb1q7mss0haz2pjzh6kry4ythrat3mpk4rj5hhgy4l";

    /// A second testnet-family address, distinct from the genesis beacons and
    /// from [`ROTATED_BEACON_ADDRESS`], for a beacon introduced by a later
    /// update than the one that introduced the rotated beacon (the BIP 173
    /// P2WPKH test vector).
    const SECOND_ROTATED_BEACON_ADDRESS: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

    fn test_uri(uri: &str) -> esploda::http::Uri {
        uri.parse().expect("a valid test URI")
    }

    /// The beacon addresses a document declares, in document order — which is
    /// the order the FSM emits its requests in.
    fn chain_beacon_addresses(initial: &InitialDocument) -> Vec<String> {
        let mut addresses = Vec::new();
        for beacon in &initial.fields.service {
            addresses.push(beacon.address().to_string());
        }
        addresses
    }

    /// The first beacon `initial` declares: the address the single-batch
    /// drivers (`drive_to_resolved`, `try_drive_to_resolved`) serve every
    /// transaction under, so the beacon a synthetic signal there spends from.
    fn chain_first_beacon(initial: &InitialDocument) -> String {
        chain_beacon_addresses(initial)[0].clone()
    }

    /// A [`ChainFixture`] holding exactly the given captured address responses.
    ///
    /// Built directly rather than read off disk: these tests pin the pump's
    /// ROUTING, and their bodies come from `confirmed_signal_tx`, whose
    /// `Transaction` values a JSON envelope would have to round-trip through a
    /// serializer the type does not provide. `signals` stays empty because the
    /// pump never reads it — `read_chain_fixture` is what re-derives it.
    fn capture_fixture(addresses: Vec<(&str, Vec<Transaction>)>) -> ChainFixture {
        ChainFixture {
            vector: "mutinynet/k1/synthetic".to_string(),
            endpoint: "http://localhost:3000".to_string(),
            network: "mutinynet".to_string(),
            tip_height: 900,
            signals: Vec::new(),
            addresses: addresses
                .into_iter()
                .map(|(address, txs)| (address.to_string(), txs))
                .collect(),
            did: None,
            sidecar: None,
            expected: None,
            blocks: BTreeMap::new(),
        }
    }

    /// A patch that APPENDS a Singleton beacon at [`ROTATED_BEACON_ADDRESS`] —
    /// the beacon-set change that forces the resolver into a second request
    /// round (every address is queried once, so an unchanged beacon set
    /// resolves after the first round).
    fn chain_beacon_rotation_patch(did: &crate::identifier::Did) -> json_patch::Patch {
        chain_beacon_addition_patch(did, "rotatedBeacon", ROTATED_BEACON_ADDRESS)
    }

    /// A patch that APPENDS a Singleton beacon with service id
    /// `{did}#{fragment}` at `address`.
    fn chain_beacon_addition_patch(
        did: &crate::identifier::Did,
        fragment: &str,
        address: &str,
    ) -> json_patch::Patch {
        chain_typed_beacon_addition_patch(did, "SingletonBeacon", fragment, address)
    }

    /// A patch that APPENDS a beacon of service type `ty` (its wire name,
    /// e.g. `"SMTBeacon"`) with service id `{did}#{fragment}` at `address`.
    fn chain_typed_beacon_addition_patch(
        did: &crate::identifier::Did,
        ty: &str,
        fragment: &str,
        address: &str,
    ) -> json_patch::Patch {
        serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/service/-", "value": {
                "id": format!("{}#{fragment}", did.encode()),
                "type": ty,
                "serviceEndpoint": format!("bitcoin:{address}"),
            }}
        ]))
        .expect("the beacon addition patch is a valid RFC 6902 op array")
    }

    /// The initial document plus a signed v2 update that APPENDS a Singleton
    /// beacon at [`ROTATED_BEACON_ADDRESS`] — the beacon-set change that forces
    /// the resolver into a second request round.
    fn chained_beacon_rotation() -> (InitialDocument, Update) {
        use crate::document::Document;

        let (did, initial) = chain_initial_document();
        let document = Document::from(initial.clone());
        let vm_id = format!("{}#initialKey", did.encode());
        let patch = chain_beacon_rotation_patch(&did);

        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(patch, v2, &vm_id, chain_secret_key())
            .expect("the rotation update constructs against the initial document");

        (initial, update)
    }

    /// The initial document plus a signed v2 update that both APPENDS a
    /// Singleton beacon at [`ROTATED_BEACON_ADDRESS`] and sets `deactivated`.
    fn chained_deactivation_adding_a_beacon() -> (InitialDocument, Update) {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let patch: json_patch::Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/service/-", "value": {
                "id": format!("{}#rotatedBeacon", did.encode()),
                "type": "SingletonBeacon",
                "serviceEndpoint": format!("bitcoin:{ROTATED_BEACON_ADDRESS}"),
            }},
            {"op": "add", "path": "/deactivated", "value": true}
        ]))
        .expect("the deactivating patch is a valid RFC 6902 op array");
        let update = Document::from(initial.clone())
            .construct_signed_update(
                patch,
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                chain_secret_key(),
            )
            .expect("the deactivating update constructs against the initial document");
        (initial, update)
    }

    /// A capture fixture serving `genesis_first` under the first genesis
    /// beacon, nothing under the other genesis beacons, and `extra` as given.
    fn genesis_capture_fixture(
        initial: &InitialDocument,
        genesis_first: Vec<Transaction>,
        extra: Vec<(&str, Vec<Transaction>)>,
    ) -> ChainFixture {
        let addresses = chain_beacon_addresses(initial);
        let mut served: Vec<(&str, Vec<Transaction>)> =
            vec![(addresses[0].as_str(), genesis_first)];
        served.extend(addresses[1..].iter().map(|a| (a.as_str(), Vec::new())));
        served.extend(extra);
        capture_fixture(served)
    }

    /// `versionId=1` still runs Find Beacon Signals over the genesis beacons
    /// before Process Next Update step 1 returns the genesis document, so an
    /// announcement on a genesis beacon whose update is in no sidecar raises
    /// MISSING_UPDATE_DATA (beacons.md:12: an unprocessable signal invalidates
    /// the DID at every version).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:46.
    #[test]
    fn version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data() {
        let (_did, initial) = chain_initial_document();
        let addresses = chain_beacon_addresses(&initial);
        let unknown = Sha256Hash::from([0x5a; 32]);
        let tx = confirmed_signal_tx(unknown, 100, 1_700_000_000, 0x51, &addresses[0]);
        let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
        let options = ResolutionOptions {
            version_id: Some(requested_version(1)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v1-unknown");
        match result {
            Err(e) if e.code() == ErrorCode::MissingUpdateData => {
                assert_eq!(
                    e.detail(),
                    format!("update_hash={}", hex::encode(unknown.as_bytes())),
                    "the error carries the announced hash"
                );
            }
            other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
        }
        assert_eq!(
            rounds,
            vec![addresses],
            "only the genesis beacons are scanned"
        );
    }

    /// `versionId=1` over an empty history resolves the genesis document after
    /// exactly one round, the genesis beacon set.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:186-189.
    /// The resolver still resolves at this step, while since did-btcr2#391
    /// the spec copies the state into `requested_state` and processes the
    /// rest of the history.
    #[test]
    fn version_id_one_resolves_after_scanning_the_genesis_beacons() {
        let (_did, initial) = chain_initial_document();
        let addresses = chain_beacon_addresses(&initial);
        let fixture = genesis_capture_fixture(&initial, Vec::new(), Vec::new());
        let options = ResolutionOptions {
            version_id: Some(requested_version(1)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v1-empty");
        let result = result.expect("an empty history resolves version 1");
        assert_eq!(result.document_metadata.version_id, NonZeroU64::MIN);
        assert!(!result.document_metadata.deactivated);
        assert_eq!(rounds, vec![addresses], "one round: the genesis beacon set");
    }

    /// `versionId=1` over a pool holding a known v2 whose proof carries
    /// `expires`: the versionId stop is taken before the mediantime prefetch,
    /// so no block is requested (the fixture holds none; a request panics).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:186-189.
    /// The resolver still resolves at this step, while since did-btcr2#391
    /// the spec copies the state into `requested_state` and processes the
    /// rest of the history.
    #[test]
    fn a_version_id_stop_issues_no_block_request_for_a_later_update() {
        let (initial, update, tx) = update_with_expires();
        let addresses = chain_beacon_addresses(&initial);
        let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
            version_id: Some(requested_version(1)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v1-expires");
        let result = result.expect("versionId 1 resolves");
        assert_eq!(result.document_metadata.version_id, NonZeroU64::MIN);
        assert_eq!(rounds, vec![addresses], "one round, and no block request");
    }

    /// A deactivating update that adds a beacon: the added beacon is scanned
    /// (Find Beacon Signals) before Process Next Update drops the updates past
    /// the deactivated version and resolves the deactivated document (steps
    /// 2 and 3).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:190-194.
    #[test]
    fn a_deactivating_update_that_adds_a_beacon_scans_it_before_resolving() {
        let (initial, deactivate) = chained_deactivation_adding_a_beacon();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            deactivate.json_document_hash(),
            200,
            1_700_000_000,
            0x52,
            &addresses[0],
        );
        let fixture = genesis_capture_fixture(
            &initial,
            vec![tx],
            vec![(ROTATED_BEACON_ADDRESS, Vec::new())],
        );
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![deactivate], None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/deactivate-add");
        let result = result.expect("the deactivated document resolves");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert!(result.document_metadata.deactivated);
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the beacon the deactivating update added is scanned before resolving"
        );
    }

    /// The beacon a deactivating update added carries an announcement whose
    /// update is in no sidecar: scanning it raises MISSING_UPDATE_DATA while
    /// the tuples are built, before Process Next Update drops the updates
    /// past the deactivated version.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:46.
    #[test]
    fn an_unknown_signal_on_a_beacon_added_by_a_deactivating_update_is_missing_update_data() {
        let (initial, deactivate) = chained_deactivation_adding_a_beacon();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            deactivate.json_document_hash(),
            200,
            1_700_000_000,
            0x53,
            &addresses[0],
        );
        let unknown = Sha256Hash::from([0x5b; 32]);
        let late = confirmed_signal_tx(unknown, 210, 1_700_000_600, 0x54, ROTATED_BEACON_ADDRESS);
        let fixture = genesis_capture_fixture(
            &initial,
            vec![tx],
            vec![(ROTATED_BEACON_ADDRESS, vec![late])],
        );
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![deactivate], None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) =
            drive_capture_rounds(resolver, &fixture, "test/deactivate-add-unknown");
        match result {
            Err(e) if e.code() == ErrorCode::MissingUpdateData => {
                assert_eq!(
                    e.detail(),
                    format!("update_hash={}", hex::encode(unknown.as_bytes())),
                    "the error carries the announced hash"
                );
            }
            other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
        }
        assert_eq!(rounds.len(), 2, "the added beacon was scanned: {rounds:?}");
    }

    /// `versionId=2` where v2 adds a beacon: the added beacon is scanned before
    /// Process Next Update step 1 returns version 2.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:186-189.
    /// The resolver still resolves at this step, while since did-btcr2#391
    /// the spec copies the state into `requested_state` and processes the
    /// rest of the history.
    #[test]
    fn a_version_id_stop_scans_the_beacon_the_requested_update_added() {
        let (initial, rotation) = chained_beacon_rotation();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            rotation.json_document_hash(),
            200,
            1_700_000_000,
            0x55,
            &addresses[0],
        );
        let fixture = genesis_capture_fixture(
            &initial,
            vec![tx],
            vec![(ROTATED_BEACON_ADDRESS, Vec::new())],
        );
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![rotation], None, None)),
            version_id: Some(requested_version(2)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v2-adds");
        let result = result.expect("versionId 2 resolves");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the beacon v2 added is scanned before version 2 is returned"
        );
    }

    /// The initial document plus a signed v2 update that appends `count`
    /// Singleton beacons, each at its own address (P2WPKH of a distinct test
    /// key, none of them a genesis beacon), and also sets `deactivated` when
    /// `deactivate` is set. Every declared beacon service counts toward the
    /// resolver's beacon limit.
    ///
    /// The update is built and signed without `construct_signed_update`,
    /// which refuses an update past the beacon limit: it stands in for
    /// another implementation's tool, which the method allows to announce one.
    fn chained_update_adding_beacons(count: usize, deactivate: bool) -> (InitialDocument, Update) {
        use esploda::bitcoin::secp256k1::{Secp256k1, SecretKey};
        use esploda::bitcoin::{Address, Network as BtcNetwork, PublicKey};

        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let secp = Secp256k1::new();
        let mut ops: Vec<serde_json::Value> = (0..count)
            .map(|i| {
                let seed = u8::try_from(i + 1).expect("a small beacon count");
                let sk = SecretKey::from_slice(&[seed; 32]).expect("a valid secret key");
                let address =
                    Address::p2wpkh(&PublicKey::new(sk.public_key(&secp)), BtcNetwork::Signet)
                        .expect("a compressed key yields P2WPKH");
                serde_json::json!({"op": "add", "path": "/service/-", "value": {
                    "id": format!("{}#extraBeacon{i}", did.encode()),
                    "type": "SingletonBeacon",
                    "serviceEndpoint": format!("bitcoin:{address}"),
                }})
            })
            .collect();
        if deactivate {
            ops.push(serde_json::json!({"op": "add", "path": "/deactivated", "value": true}));
        }
        let patch: json_patch::Patch = serde_json::from_value(serde_json::Value::Array(ops))
            .expect("the beacon-adding patch is a valid RFC 6902 op array");
        let mut target_json = initial.as_ref().clone();
        json_patch::patch(&mut target_json, &patch).expect("the beacon-adding patch applies");
        let target = Document::from_json_value(target_json).expect("the patched document parses");
        let source_hash = Document::from(initial.clone())
            .hash()
            .expect("the initial document hashes");
        let target_hash = target.hash().expect("the patched document hashes");
        let unsigned = crate::update::UnsecuredUpdate::construct(
            &patch,
            source_hash,
            target_hash,
            NonZeroU64::new(2).expect("2 is non-zero"),
        );
        let update = crate::test_signing::sign_unsigned_update_for_test(
            &unsigned,
            &did,
            &vm_id,
            &chain_secret_key(),
            None,
            None,
        );
        (initial, update)
    }

    /// Unwrap the resource-limit error a beacon-cap test expects, checking its
    /// problem type and that the detail names the declared count and the limit.
    fn assert_beacon_limit_exceeded<T: std::fmt::Debug>(
        result: Result<T, Btcr2Error>,
        declared: usize,
    ) {
        match result {
            Err(err) if err.code() == ErrorCode::ResourceLimitExceeded => {
                let details = err.problem_details();
                assert_eq!(
                    details["type"],
                    "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded"
                );
                let detail = details["detail"].as_str().expect("detail is a string");
                assert!(
                    detail.contains(&declared.to_string())
                        && detail.contains(&MAX_BEACONS.to_string()),
                    "the detail names the count and the limit: {detail}"
                );
            }
            other => panic!("expected ResourceLimitExceeded, got {other:?}"),
        }
    }

    /// The specification allows any number of beacons
    /// (did-btcr2/src/beacons.md:12); this resolver scans at most
    /// [`MAX_BEACONS`], and a document past it fails before any request is
    /// built.
    #[test]
    fn a_document_with_more_beacons_than_the_cap_fails_before_any_request() {
        let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let first = resolver.doc().fields.service[0].clone();
        while resolver.doc().fields.service.len() < MAX_BEACONS + 1 {
            resolver.doc_mut().fields.service.push(first.clone());
        }

        let result = resolver.resolve().map(|_| ());
        assert_beacon_limit_exceeded(result, MAX_BEACONS + 1);
    }

    /// A document declaring exactly [`MAX_BEACONS`] beacons is scanned.
    #[test]
    fn a_document_at_the_beacon_cap_is_scanned() {
        let mut resolver = resolver_with(SidecarData::default(), TEST_CHAIN_TIP);
        let first = resolver.doc().fields.service[0].clone();
        while resolver.doc().fields.service.len() < MAX_BEACONS {
            resolver.doc_mut().fields.service.push(first.clone());
        }

        match resolver.resolve() {
            Ok(ResolverState::Requests(_, requests)) => {
                assert!(!requests.is_empty(), "the beacons are requested");
            }
            Ok(_) => panic!("expected a Requests round"),
            Err(err) => panic!("expected a Requests round, got {err:?}"),
        }
    }

    /// The limit applies to the contemporary document every round: an update
    /// that raises the beacon count past it fails at the next round, and no
    /// request is issued for any beacon it added.
    #[test]
    fn an_update_that_raises_the_beacon_count_past_the_cap_fails_at_the_next_round() {
        let (initial, update) = chained_update_adding_beacons(30, false);
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            200,
            1_700_000_000,
            0x71,
            &addresses[0],
        );
        let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/beacon-cap-update");
        assert_beacon_limit_exceeded(result, addresses.len() + 30);
        assert_eq!(
            rounds,
            vec![addresses],
            "only the genesis beacons are scanned"
        );
    }

    /// The beacon limit is checked in the Find Beacon Signals round that
    /// precedes the versionId stop (did-btcr2/src/operations/resolve.md:43-49),
    /// so the requested version fails when it raises the beacon count past the
    /// limit instead of being returned with its added beacons unscanned.
    #[test]
    fn the_requested_version_that_raises_the_beacon_count_past_the_cap_fails() {
        let (initial, update) = chained_update_adding_beacons(30, false);
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            200,
            1_700_000_000,
            0x72,
            &addresses[0],
        );
        let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
            version_id: Some(requested_version(2)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/beacon-cap-v2");
        assert_beacon_limit_exceeded(result, addresses.len() + 30);
        assert_eq!(
            rounds,
            vec![addresses],
            "only the genesis beacons are scanned"
        );
    }

    /// The beacon limit is checked in the Find Beacon Signals round that
    /// precedes Process Next Update (did-btcr2/src/operations/resolve.md:43-49),
    /// so a deactivating update that raises the beacon count past the limit
    /// fails instead of resolving the deactivated document with its added
    /// beacons unscanned.
    #[test]
    fn a_deactivating_update_that_raises_the_beacon_count_past_the_cap_fails() {
        let (initial, update) = chained_update_adding_beacons(30, true);
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            200,
            1_700_000_000,
            0x73,
            &addresses[0],
        );
        let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update], None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) =
            drive_capture_rounds(resolver, &fixture, "test/beacon-cap-deactivate");
        assert_beacon_limit_exceeded(result, addresses.len() + 30);
        assert_eq!(
            rounds,
            vec![addresses],
            "only the genesis beacons are scanned"
        );
    }

    /// A genesis document that is itself deactivated: the genesis beacons are
    /// scanned, then Process Next Update step 2 runs before the first tuple is
    /// taken, so the known v2 waiting in the pool is never applied.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:190.
    #[test]
    fn a_deactivated_genesis_document_stops_before_applying_any_update() {
        let (initial, v2, _v3) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            v2.json_document_hash(),
            200,
            1_700_000_000,
            0x61,
            &addresses[0],
        );
        let fixture = genesis_capture_fixture(&initial, vec![tx], Vec::new());
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
            ..test_options()
        };
        let mut resolver = Resolver::new(initial, options).expect("the options are valid");
        resolver.doc_mut().fields.deactivated = true;

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/deactivated-genesis");
        let result = result.expect("a deactivated genesis document resolves");
        assert!(result.document_metadata.deactivated);
        assert_eq!(
            result.document_metadata.version_id,
            NonZeroU64::MIN,
            "no update is applied to a deactivated document"
        );
        assert_eq!(
            rounds,
            vec![addresses],
            "the genesis beacons are scanned once"
        );
    }

    /// `versionId=2` where v2 adds a beacon whose history holds a known v3
    /// with `expires` in its proof: the pool resumed after that rescan meets
    /// the versionId stop at its entry, before the mediantime prefetch, so no
    /// block is requested (the fixture holds no block body; a request panics).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:186-189.
    /// The resolver still resolves at this step, while since did-btcr2#391
    /// the spec copies the state into `requested_state` and processes the
    /// rest of the history.
    #[test]
    fn after_the_version_stop_a_known_expiring_update_on_an_added_beacon_needs_no_block_request() {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let (_, v2) = chained_beacon_rotation();
        let mut after2 = initial.clone();
        after2
            .apply_update(&v2, &AnnouncingBlock::fixed())
            .expect("v2 applies to the initial document");
        let v3 = signed_update_with_expires(
            &Document::from(after2),
            &did,
            &vm_id,
            &chain_benign_patch(&vm_id),
            NonZeroU64::new(3).expect("3 is non-zero"),
        );
        assert!(
            v3.proof.inner.expires.is_some(),
            "v3's proof carries expires"
        );

        let addresses = chain_beacon_addresses(&initial);
        let announce_v2 = confirmed_signal_tx(
            v2.json_document_hash(),
            200,
            1_700_000_000,
            0x62,
            &addresses[0],
        );
        let announce_v3 = confirmed_signal_tx_in_block(
            v3.json_document_hash(),
            210,
            1_700_000_600,
            &"ab".repeat(32),
            0x63,
            ROTATED_BEACON_ADDRESS,
        );
        let fixture = genesis_capture_fixture(
            &initial,
            vec![announce_v2],
            vec![(ROTATED_BEACON_ADDRESS, vec![announce_v3])],
        );
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![v2, v3], None, None)),
            version_id: Some(requested_version(2)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/v2-stop-resumed");
        let result = result.expect("versionId 2 resolves");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert!(
            rounds.iter().flatten().all(|path| !path.contains("block/")),
            "no block is requested after the version stop: {rounds:?}"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the genesis beacons, then the beacon v2 added"
        );
    }

    /// The routing key is the address in the path.
    #[test]
    fn routing_by_address_from_txs_uri_reads_the_address() {
        let uri = test_uri(
            "http://localhost:3000/address/bcrt1ql8r8ql90we9d4k70z5wsufurnu3c5pxyk3ku8n/txs",
        );
        assert_eq!(
            address_from_txs_uri(&uri),
            "bcrt1ql8r8ql90we9d4k70z5wsufurnu3c5pxyk3ku8n"
        );
    }

    /// The host is irrelevant: a capture is taken against a local endpoint and
    /// replayed against whatever `rpc_host` the resolver was built with, so a
    /// full-URI match would miss on every fixture.
    #[test]
    fn routing_by_address_from_txs_uri_ignores_the_host() {
        let uri = test_uri(&format!(
            "https://blockstream.info/testnet/api/address/{ROTATED_BEACON_ADDRESS}/txs"
        ));
        assert_eq!(address_from_txs_uri(&uri), ROTATED_BEACON_ADDRESS);
    }

    /// A query string is not part of the key, exactly as in the recorder.
    #[test]
    fn routing_by_address_from_txs_uri_ignores_a_query_string() {
        let uri = test_uri(&format!(
            "http://localhost:3000/address/{ROTATED_BEACON_ADDRESS}/txs?after_txid=deadbeef"
        ));
        assert_eq!(address_from_txs_uri(&uri), ROTATED_BEACON_ADDRESS);
    }

    /// A request shape the harness cannot route names the shape it received, so
    /// a future FSM change says what it produced rather than only that it was
    /// wrong.
    #[test]
    #[should_panic(expected = "/address/tb1qexample/utxo")]
    fn routing_by_address_from_txs_uri_panics_on_another_endpoint_shape() {
        let uri = test_uri("http://localhost:3000/address/tb1qexample/utxo");
        let _ = address_from_txs_uri(&uri);
    }

    /// The first round asks for every beacon the genesis document declares, and
    /// an address captured with no transactions is served as zero transactions
    /// rather than treated as a routing failure.
    #[test]
    fn capture_pump_logs_every_address_the_first_round_requested() {
        let (_did, initial) = chain_initial_document();
        let addresses = chain_beacon_addresses(&initial);
        let fixture = capture_fixture(
            addresses
                .iter()
                .map(|address| (address.as_str(), Vec::new()))
                .collect(),
        );

        let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/all-empty");

        let result = result.expect("a capture with no signals resolves to the genesis document");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            1,
            "no signals were announced, so the document stays at version 1"
        );
        assert_eq!(
            rounds,
            vec![addresses],
            "one round, asking for every declared beacon address"
        );
    }

    /// Several addresses' transactions merge into ONE `BeaconType::Singleton`
    /// entry, exactly as the production loop merges them — two updates
    /// announced from two different beacons both apply.
    #[test]
    fn capture_pump_merges_several_addresses_into_one_singleton_entry() {
        let (initial, update1, update2) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update1.json_document_hash(),
            100,
            1_700_000_000,
            0xf1,
            &addresses[0],
        );
        let tx_v3 = confirmed_signal_tx(
            update2.json_document_hash(),
            200,
            1_700_000_100,
            0xf2,
            &addresses[2],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v2]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), vec![tx_v3]),
        ]);

        let sidecar = SidecarData::new(None, vec![update1, update2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let result = drive_to_resolved_from_capture(resolver, &fixture, "test/two-beacons")
            .expect("both announcements apply");

        assert_eq!(
            u64::from(result.document_metadata.version_id),
            3,
            "an update announced from a second beacon address must still apply"
        );
    }

    /// An applied update that adds a beacon forces a SECOND round, and the pump
    /// serves that round from the capture too. A harness that fed one batch and
    /// then empty responses would resolve identically while never asking.
    #[test]
    fn capture_pump_serves_a_second_round_when_an_update_rotates_the_beacon_set() {
        let (initial, update) = chained_beacon_rotation();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            700,
            1_700_000_000,
            0xd1,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/rotation");

        let result = result.expect("the rotation resolves");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            rounds.len(),
            2,
            "the added beacon is a second round: {rounds:?}"
        );
        assert_eq!(rounds[0], addresses, "round 1 asks for the genesis beacons");
        assert_eq!(
            rounds[1],
            vec![ROTATED_BEACON_ADDRESS.to_string()],
            "round 2 asks only for the beacon the update introduced"
        );
    }

    /// The initial document plus three chained signed updates: v2 APPENDS a
    /// Singleton beacon at [`ROTATED_BEACON_ADDRESS`], v3 and v4 are benign.
    /// Announcing v3 from the added beacon and v4 from a genesis beacon is the
    /// history that only resolves if the beacon set is re-checked after every
    /// applied update rather than after every batch.
    fn chained_rotation_then_two_more() -> (InitialDocument, Update, Update, Update) {
        use crate::document::Document;

        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());

        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update_v2 = Document::from(initial.clone())
            .construct_signed_update(
                chain_beacon_rotation_patch(&did),
                v2,
                &vm_id,
                chain_secret_key(),
            )
            .expect("the rotation update constructs against the initial document");

        let mut after_v2 = initial.clone();
        after_v2
            .apply_update(&update_v2, &AnnouncingBlock::fixed())
            .expect("the rotation update applies to the initial document");

        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let update_v3 = Document::from(after_v2.clone())
            .construct_signed_update(chain_benign_patch(&vm_id), v3, &vm_id, chain_secret_key())
            .expect("update #3 constructs against the post-rotation document");

        let mut after_v3 = after_v2;
        after_v3
            .apply_update(&update_v3, &AnnouncingBlock::fixed())
            .expect("update #3 applies to the post-rotation document");

        let v4 = NonZeroU64::new(4).expect("4 is non-zero");
        let update_v4 = Document::from(after_v3)
            .construct_signed_update(chain_benign_patch(&vm_id), v4, &vm_id, chain_secret_key())
            .expect("update #4 constructs against the post-update-3 document");

        (initial, update_v2, update_v3, update_v4)
    }

    /// Genesis beacons A, B, C; v2 (from A) adds D; v3 from D; v4 from A.
    /// resolve.md:43-49 runs Find Beacon Signals before EVERY Process Next
    /// Update, so D is scanned right after v2 applies and v3 is found before
    /// v4 is judged. A resolver that only re-checks the beacon set at the end
    /// of a batch meets v4 with version 2 in force and raises LATE_PUBLISHING.
    #[test]
    fn interleaved_history_across_a_rotated_in_beacon_resolves() {
        let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xa2,
            &addresses[0],
        );
        let tx_v3 = confirmed_signal_tx(
            update_v3.json_document_hash(),
            300,
            1_700_000_100,
            0xa3,
            ROTATED_BEACON_ADDRESS,
        );
        let tx_v4 = confirmed_signal_tx(
            update_v4.json_document_hash(),
            400,
            1_700_000_200,
            0xa4,
            &addresses[0],
        );
        // A's history is deliberately out of order: the sort, not the
        // indexer's ordering, decides which tuple is taken first.
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v4, tx_v2]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, vec![tx_v3]),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/interleaved");

        let result = result.expect("v3 is announced from the beacon v2 added, so v4 is not a gap");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            4,
            "all three updates apply once the added beacon has been scanned"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "exactly two rounds: the genesis beacons, then the added beacon — scanned \
             before v4 is judged, not after the batch"
        );
    }

    /// v2 is announced twice: at height 200 on a genesis beacon, and again at
    /// height 150 on the beacon v2 itself adds. The genesis round applies the
    /// height-200 announcement, which sets `current_block_height` to 200. The
    /// added beacon is scanned after that, and its height-150 announcement sits
    /// below the current block height, so Find Beacon Signals never finds it:
    /// `confirmations` derive from the applied v2's block.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143) and "Apply `update`" (resolve.md:244).
    #[test]
    fn a_lower_duplicate_on_the_added_beacon_is_not_found() {
        let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2_high = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xb2,
            &addresses[0],
        );
        let tx_v2_low = confirmed_signal_tx(
            update_v2.json_document_hash(),
            150,
            1_699_999_900,
            0xb3,
            ROTATED_BEACON_ADDRESS,
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v2_high]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, vec![tx_v2_low]),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/lower-duplicate");

        let result = result.expect("an announcement below the current block height is not found");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon is scanned after v2 applies"
        );
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the applied v2's block; the lower announcement \
             on the added beacon is never found"
        );
    }

    /// Resolve a history where v2 (announced on genesis beacon A at height
    /// 200) adds beacon D at [`ROTATED_BEACON_ADDRESS`], D's history is
    /// `added_beacon_txs`, genesis beacons B and C are empty, and the sidecar
    /// holds `sidecar`. Returns the result, the request rounds and the genesis
    /// beacon addresses.
    fn resolve_with_added_beacon_history(
        initial: InitialDocument,
        update_v2: &Update,
        added_beacon_txs: Vec<Transaction>,
        sidecar: Vec<Update>,
        id: &str,
        a_txid_seed: u8,
    ) -> (
        Result<ResolutionResult, Btcr2Error>,
        Vec<Vec<String>>,
        Vec<String>,
    ) {
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            a_txid_seed,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v2]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, added_beacon_txs),
        ]);
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, sidecar, None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, id);
        (result, rounds, addresses)
    }

    /// v2 (announced at height 200) adds beacon D; D's history announces a
    /// DIFFERENT update that also targets version 2, at height 150. D is
    /// scanned once v2 has applied, with `current_block_height` at 200, so the
    /// conflicting announcement is never found: no tuple, no Confirm Duplicate
    /// Update, no LATE_PUBLISHING. A key that controls a beacon from height H
    /// cannot rewrite the history before H.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143).
    #[test]
    fn a_conflicting_announcement_below_the_current_height_is_not_found() {
        let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
        let (_initial, conflicting_v2, _update3) = chained_two_updates();
        assert_eq!(
            conflicting_v2.target_version_id, update_v2.target_version_id,
            "both updates target version 2"
        );
        assert_ne!(
            conflicting_v2.json_document_hash(),
            update_v2.json_document_hash(),
            "the two version-2 updates are different updates"
        );
        let tx_conflict = confirmed_signal_tx(
            conflicting_v2.json_document_hash(),
            150,
            1_699_999_900,
            0x71,
            ROTATED_BEACON_ADDRESS,
        );
        let (result, rounds, addresses) = resolve_with_added_beacon_history(
            initial,
            &update_v2,
            vec![tx_conflict],
            vec![update_v2.clone(), conflicting_v2],
            "test/conflict-below-height",
            0x70,
        );

        let result = result.expect("a conflicting announcement below the height is not found");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the applied v2's block"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon is scanned after v2 applies"
        );
    }

    /// v2 (announced at height 200) adds beacon D; D's history announces v4 at
    /// height 150 while v3 is never announced. The v4 announcement sits below
    /// the current block height when D is scanned, so it is never found and
    /// the version gap raises no LATE_PUBLISHING.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143).
    #[test]
    fn a_version_gap_below_the_current_height_is_not_found() {
        let (initial, update_v2, _update_v3, update_v4) = chained_rotation_then_two_more();
        let tx_v4 = confirmed_signal_tx(
            update_v4.json_document_hash(),
            150,
            1_699_999_900,
            0x73,
            ROTATED_BEACON_ADDRESS,
        );
        let (result, rounds, addresses) = resolve_with_added_beacon_history(
            initial,
            &update_v2,
            vec![tx_v4],
            vec![update_v2.clone(), update_v4],
            "test/gap-below-height",
            0x72,
        );

        let result = result.expect("a version gap below the height is not found");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the applied v2's block"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon is scanned after v2 applies"
        );
    }

    /// v2 (announced at height 200) adds beacon D; D's history announces v3 at
    /// height 150 and the sidecar does not hold v3. The announcement is below
    /// the current block height when D is scanned, so it is never found and
    /// the absent update raises no MISSING_UPDATE_DATA.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143, :164).
    #[test]
    fn an_unknown_hash_below_the_current_height_is_not_missing_update_data() {
        let (initial, update_v2, update_v3, _update_v4) = chained_rotation_then_two_more();
        let tx_v3 = confirmed_signal_tx(
            update_v3.json_document_hash(),
            150,
            1_699_999_900,
            0x75,
            ROTATED_BEACON_ADDRESS,
        );
        let (result, rounds, addresses) = resolve_with_added_beacon_history(
            initial,
            &update_v2,
            vec![tx_v3],
            vec![update_v2.clone()],
            "test/unknown-below-height",
            0x74,
        );

        let result = result.expect("an announcement below the height is not found");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the applied v2's block"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon is scanned after v2 applies"
        );
    }

    /// v2 (announced at height 200) adds beacon D; D's history announces v3 in
    /// the same block, height 200. "Equal to or more than"
    /// `current_block_height` keeps it, so v3 applies.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143).
    #[test]
    fn a_later_update_at_the_introducing_height_is_found_and_applied() {
        let (initial, update_v2, update_v3, _update_v4) = chained_rotation_then_two_more();
        let tx_v3 = confirmed_signal_tx(
            update_v3.json_document_hash(),
            200,
            1_700_000_000,
            0x77,
            ROTATED_BEACON_ADDRESS,
        );
        let (result, rounds, addresses) = resolve_with_added_beacon_history(
            initial,
            &update_v2,
            vec![tx_v3],
            vec![update_v2.clone(), update_v3],
            "test/later-at-height",
            0x76,
        );

        let result = result.expect("an announcement at the current block height is found");
        assert_eq!(u64::from(result.document_metadata.version_id), 3);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from v3's block"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon is scanned after v2 applies"
        );
    }

    /// v2 (announced at height 200) adds beacon D; D's history announces a
    /// DIFFERENT update that also targets version 2, in the same block. The
    /// announcement is at the current block height, so it is found, reaches
    /// Confirm Duplicate Update, and raises LATE_PUBLISHING.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143) and Confirm Duplicate Update (resolve.md:227).
    #[test]
    fn a_conflicting_announcement_at_the_introducing_height_is_late_publishing() {
        let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
        let (_initial, conflicting_v2, _update3) = chained_two_updates();
        assert_eq!(
            conflicting_v2.target_version_id, update_v2.target_version_id,
            "both updates target version 2"
        );
        assert_ne!(
            conflicting_v2.json_document_hash(),
            update_v2.json_document_hash(),
            "the two version-2 updates are different updates"
        );
        let tx_conflict = confirmed_signal_tx(
            conflicting_v2.json_document_hash(),
            200,
            1_700_000_000,
            0x79,
            ROTATED_BEACON_ADDRESS,
        );
        let (result, rounds, addresses) = resolve_with_added_beacon_history(
            initial,
            &update_v2,
            vec![tx_conflict],
            vec![update_v2.clone(), conflicting_v2],
            "test/conflict-at-height",
            0x78,
        );

        let err = result.expect_err("a conflicting announcement at the height is found");
        assert!(
            err.code() == ErrorCode::LatePublishing,
            "expected LATE_PUBLISHING from Confirm Duplicate Update, got {err:?}"
        );
        assert_eq!(
            err.problem_details()["type"],
            "https://btcr2.dev/ns#LATE_PUBLISHING",
            "the conflicting announcement reports the late-publishing problem type"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon is scanned after v2 applies"
        );
    }

    /// The initial document plus two chained signed updates that each ADD a
    /// beacon: v2 appends a Singleton beacon at [`ROTATED_BEACON_ADDRESS`] (it
    /// equals the v2 of [`chained_rotation_then_two_more`]), v3 appends one at
    /// [`SECOND_ROTATED_BEACON_ADDRESS`].
    fn chained_rotation_then_second_rotation() -> (InitialDocument, Update, Update) {
        use crate::document::Document;

        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());

        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update_v2 = Document::from(initial.clone())
            .construct_signed_update(
                chain_beacon_rotation_patch(&did),
                v2,
                &vm_id,
                chain_secret_key(),
            )
            .expect("the rotation update constructs against the initial document");

        let mut after_v2 = initial.clone();
        after_v2
            .apply_update(&update_v2, &AnnouncingBlock::fixed())
            .expect("the rotation update applies to the initial document");

        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let update_v3 = Document::from(after_v2)
            .construct_signed_update(
                chain_beacon_addition_patch(
                    &did,
                    "secondRotatedBeacon",
                    SECOND_ROTATED_BEACON_ADDRESS,
                ),
                v3,
                &vm_id,
                chain_secret_key(),
            )
            .expect("the second rotation constructs against the post-rotation document");

        (initial, update_v2, update_v3)
    }

    /// Chained introduction: v2 at height 200 (on genesis beacon A) adds beacon
    /// D; v3 at height 300 (on D) adds beacon E; E's history announces a
    /// DIFFERENT version-3 update at height 250. D is scanned with
    /// `current_block_height` at 200 and E with it at 300, so the conflicting
    /// v3 at 250 — above the first introducing height, below the second — is
    /// never found: no LATE_PUBLISHING, and `confirmations` derive from v3's
    /// block, not v2's.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143) and "Apply `update`" (resolve.md:244).
    #[test]
    fn a_signal_below_a_later_introducing_height_is_not_found() {
        let (initial, update_v2, v3_adds_e) = chained_rotation_then_second_rotation();
        let (_initial, rotation_v2, conflicting_v3, _update_v4) = chained_rotation_then_two_more();
        assert_eq!(
            rotation_v2.json_document_hash(),
            update_v2.json_document_hash(),
            "both builders share v2"
        );
        assert_eq!(
            conflicting_v3.target_version_id, v3_adds_e.target_version_id,
            "both updates target version 3"
        );
        assert_eq!(
            conflicting_v3.source_hash, v3_adds_e.source_hash,
            "both version-3 updates are built on the same post-v2 document"
        );
        assert_ne!(
            conflicting_v3.json_document_hash(),
            v3_adds_e.json_document_hash(),
            "the two version-3 updates are different updates"
        );
        let addresses = chain_beacon_addresses(&initial);
        assert!(
            !addresses.contains(&SECOND_ROTATED_BEACON_ADDRESS.to_string()),
            "beacon E is not a genesis beacon"
        );

        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0x7a,
            &addresses[0],
        );
        let tx_v3 = confirmed_signal_tx(
            v3_adds_e.json_document_hash(),
            300,
            1_700_000_100,
            0x7b,
            ROTATED_BEACON_ADDRESS,
        );
        let tx_conflict = confirmed_signal_tx(
            conflicting_v3.json_document_hash(),
            250,
            1_700_000_050,
            0x7c,
            SECOND_ROTATED_BEACON_ADDRESS,
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v2]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, vec![tx_v3]),
            (SECOND_ROTATED_BEACON_ADDRESS, vec![tx_conflict]),
        ]);

        let sidecar =
            SidecarData::new(None, vec![update_v2, v3_adds_e, conflicting_v3], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) =
            drive_capture_rounds(resolver, &fixture, "test/chained-introduction");

        let result =
            result.expect("the conflicting v3 on E sits below the height E was scanned at");
        assert_eq!(u64::from(result.document_metadata.version_id), 3);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 300 + 1,
            "confirmations derive from v3's block"
        );
        assert_eq!(
            rounds,
            vec![
                addresses,
                vec![ROTATED_BEACON_ADDRESS.to_string()],
                vec![SECOND_ROTATED_BEACON_ADDRESS.to_string()],
            ],
            "D is scanned after v2 applies and E after v3 applies"
        );
    }

    /// Genesis beacons A, B, C; v2 at height 200 on A adds D; v3 at height 100
    /// on B; v4 at height 150 on D. The first scan (height 0) finds v2 and v3;
    /// v2 applies, `current_block_height` becomes 200 and v3 is parked while D
    /// is scanned. D is scanned once, at 200, so v4 at 150 is never found. The
    /// parked v3 came from the earlier scan and is not re-filtered: it applies
    /// and lowers `current_block_height` to 100. D is in `scanned_beacons`, so
    /// it is not scanned again at the lower height.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md state (resolve.md:34), "Find
    /// Beacon Signals" (resolve.md:138, :143) and "Apply `update`"
    /// (resolve.md:244).
    #[test]
    fn a_parked_update_below_the_introducing_height_still_applies() {
        let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0x7d,
            &addresses[0],
        );
        let tx_v3 = confirmed_signal_tx(
            update_v3.json_document_hash(),
            100,
            1_700_000_100,
            0x7e,
            &addresses[1],
        );
        let tx_v4 = confirmed_signal_tx(
            update_v4.json_document_hash(),
            150,
            1_700_000_200,
            0x7f,
            ROTATED_BEACON_ADDRESS,
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v2]),
            (addresses[1].as_str(), vec![tx_v3]),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, vec![tx_v4]),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/parked-below-height");

        let result = result.expect("the parked v3 applies; v4 on D is never found");
        assert_eq!(u64::from(result.document_metadata.version_id), 3);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 100 + 1,
            "confirmations derive from v3's block"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "D is scanned once, after v2 applies"
        );
    }

    /// Find Beacon Signals drops a transaction whose block height is below
    /// `current_block_height`, keeps one at that height, and reads whatever
    /// the height currently is. A transaction that is not found raises
    /// nothing.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:143, :148).
    #[test]
    fn find_next_signals_skips_transactions_below_the_current_block_height() {
        let (_initial, update_v2, update_v3, _update_v4) = chained_rotation_then_two_more();
        let (_did, initial) = chain_initial_document();
        let addresses = chain_beacon_addresses(&initial);
        let mut resolver = after_first_round(
            Resolver::new(initial, test_options()).expect("the options are valid"),
        );
        let histories = || {
            HashMap::from([(
                addresses[0].clone(),
                vec![
                    confirmed_signal_tx(
                        update_v2.json_document_hash(),
                        199,
                        1_700_000_000,
                        0x60,
                        &addresses[0],
                    ),
                    confirmed_signal_tx(
                        update_v3.json_document_hash(),
                        200,
                        1_700_000_100,
                        0x61,
                        &addresses[0],
                    ),
                ],
            )])
        };

        resolver.current_block_height = None;
        let signals = resolver
            .find_next_signals(histories())
            .expect("no height: every confirmed transaction is found");
        assert_eq!(signals.len(), 2, "height 0 finds both transactions");

        resolver.current_block_height = Some(200);
        let signals = resolver
            .find_next_signals(histories())
            .expect("height 200: the transaction at 200 is found");
        assert_eq!(signals.len(), 1, "only the transaction at 200 is found");
        assert_eq!(signals[0].block_height, 200);
        assert_eq!(signals[0].signal_bytes, update_v3.json_document_hash());

        resolver.current_block_height = Some(300);
        let signals = resolver
            .find_next_signals(histories())
            .expect("height 300: nothing is found, nothing is raised");
        assert!(signals.is_empty(), "both transactions are below 300");
    }

    /// The sidecar lookup table is keyed by each sidecar update's recomputed
    /// JSON Document Hash, so an update that does not hash to the signal bytes
    /// is never matched to the signal. Here the sidecar holds a version-2
    /// update with the same sourceHash and targetVersionId as the announced
    /// one — only its hash differs — and the announcement resolves to
    /// MISSING_UPDATE_DATA naming the signal bytes, rather than applying the
    /// wrong update. The matching update resolves as usual.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals"
    /// (resolve.md:162-166), sidecar arm.
    #[test]
    fn a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data() {
        let (initial, update1, _update2) = chained_two_updates();
        let (_initial, other_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
        assert_ne!(
            other_v2.json_document_hash(),
            update1.json_document_hash(),
            "different updates"
        );
        assert_eq!(
            other_v2.source_hash, update1.source_hash,
            "both updates are built on the initial document"
        );
        assert_eq!(
            other_v2.target_version_id, update1.target_version_id,
            "both updates target version 2"
        );
        let addresses = chain_beacon_addresses(&initial);
        let options = || ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![update1.clone()], None, None)),
            ..test_options()
        };

        let fixture = capture_fixture(vec![
            (
                addresses[0].as_str(),
                vec![confirmed_signal_tx(
                    other_v2.json_document_hash(),
                    200,
                    1_700_000_000,
                    0x64,
                    &addresses[0],
                )],
            ),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);
        let resolver = Resolver::new(initial.clone(), options()).expect("the options are valid");
        let (result, _rounds) = drive_capture_rounds(resolver, &fixture, "test/foreign-hash");
        match result.expect_err("no sidecar update hashes to the signal bytes") {
            e if e.code() == ErrorCode::MissingUpdateData => {
                assert_eq!(
                    e.detail(),
                    format!(
                        "update_hash={}",
                        hex::encode(other_v2.json_document_hash().as_bytes())
                    ),
                    "the error names the signal bytes"
                );
            }
            other => panic!("expected MISSING_UPDATE_DATA, got {other:?}"),
        }

        let fixture = capture_fixture(vec![
            (
                addresses[0].as_str(),
                vec![confirmed_signal_tx(
                    update1.json_document_hash(),
                    200,
                    1_700_000_000,
                    0x65,
                    &addresses[0],
                )],
            ),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
        ]);
        let resolver = Resolver::new(initial, options()).expect("the options are valid");
        let (result, _rounds) = drive_capture_rounds(resolver, &fixture, "test/matching-hash");
        let result = result.expect("the matching update is found and applied");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
    }

    /// The beacon v2 adds has no history. Its round is empty, but the tuples
    /// parked while it was fetched (v3, v4) are still waiting and must still
    /// apply: an empty round ends the walk only when nothing is parked.
    #[test]
    fn parked_signals_still_apply_when_the_rotated_in_beacon_has_no_history() {
        let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xb2,
            &addresses[0],
        );
        let tx_v3 = confirmed_signal_tx(
            update_v3.json_document_hash(),
            300,
            1_700_000_100,
            0xb3,
            &addresses[1],
        );
        let tx_v4 = confirmed_signal_tx(
            update_v4.json_document_hash(),
            400,
            1_700_000_200,
            0xb4,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v2, tx_v4]),
            (addresses[1].as_str(), vec![tx_v3]),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/parked");

        let result = result.expect("the parked tuples apply after the empty round");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            4,
            "v3 and v4 were parked behind the added beacon's round and must still apply"
        );
        assert_eq!(
            rounds.len(),
            2,
            "the genesis round, then the added beacon's (empty) round: {rounds:?}"
        );
        assert_eq!(
            rounds[1],
            vec![ROTATED_BEACON_ADDRESS.to_string()],
            "round 2 asks only for the beacon v2 introduced"
        );
    }

    /// The interleaved history under a `versionTime` bound. The parked v4 is
    /// judged against the bound on the merged pool, through the block-
    /// mediantime request path: the merged batch asks for the one block it
    /// does not hold yet (v3's), v3's mediantime is within the bound and v4's
    /// is not, so the walk resolves version 3.
    #[test]
    fn interleaved_history_under_a_version_time_bound_requests_the_parked_tuples_blocks() {
        let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let t0: i64 = 1_700_000_000;
        let block_aa = "aa".repeat(32);
        let block_bb = "bb".repeat(32);
        let block_cc = "cc".repeat(32);
        let tx_v2 = confirmed_signal_tx_in_block(
            update_v2.json_document_hash(),
            200,
            t0,
            &block_aa,
            0xc2,
            &addresses[0],
        );
        let tx_v3 = confirmed_signal_tx_in_block(
            update_v3.json_document_hash(),
            300,
            t0 + 100,
            &block_bb,
            0xc3,
            ROTATED_BEACON_ADDRESS,
        );
        let tx_v4 = confirmed_signal_tx_in_block(
            update_v4.json_document_hash(),
            400,
            t0 + 200,
            &block_cc,
            0xc4,
            &addresses[0],
        );
        let mut fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v4, tx_v2]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, vec![tx_v3]),
        ]);
        for (hash, mediantime) in [
            (&block_aa, t0),
            (&block_bb, t0 + 100),
            (&block_cc, t0 + 200),
        ] {
            fixture.blocks.insert(
                hash.clone(),
                serde_json::json!({ "id": hash, "mediantime": mediantime }),
            );
        }

        let sidecar = SidecarData::new(None, vec![update_v2, update_v3, update_v4], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(t0 + 150)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) =
            drive_capture_rounds(resolver, &fixture, "test/interleaved-version-time");

        let result = result.expect("the bound resolves the document in effect at versionTime");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            3,
            "v4's block mediantime is after the bound; v3's is within it"
        );
        assert_eq!(rounds.len(), 4, "rounds: {rounds:?}");
        assert_eq!(rounds[0], addresses, "round 1 asks for the genesis beacons");
        let mut first_blocks = rounds[1].clone();
        first_blocks.sort();
        assert_eq!(
            first_blocks,
            vec![format!("block/{block_aa}"), format!("block/{block_cc}")],
            "the genesis batch asks for the blocks of both tuples above the current version"
        );
        assert_eq!(
            rounds[2],
            vec![ROTATED_BEACON_ADDRESS.to_string()],
            "the added beacon is scanned after v2 applies, with v4 parked"
        );
        assert_eq!(
            rounds[3],
            vec![format!("block/{block_bb}")],
            "the merged pool asks only for the block it does not hold yet (v3's)"
        );
    }

    /// v3 exists nowhere: not on the genesis beacons and not on the beacon v2
    /// added. The added beacon is scanned BEFORE the gap is judged, and the
    /// gap is then real, so LATE_PUBLISHING is still raised.
    #[test]
    fn a_genuine_version_gap_still_raises_late_publishing_after_a_rotation() {
        let (initial, update_v2, _update_v3, update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xd5,
            &addresses[0],
        );
        let tx_v4 = confirmed_signal_tx(
            update_v4.json_document_hash(),
            400,
            1_700_000_200,
            0xd6,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v2, tx_v4]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2, update_v4], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/version-gap");

        let err = result.expect_err("version 3 was never announced anywhere");
        let e = &err;
        assert_eq!(e.code(), ErrorCode::LatePublishing, "{e:?}");
        assert_eq!(
            e.code().type_uri(),
            "https://btcr2.dev/ns#LATE_PUBLISHING",
            "the version gap reports the late-publishing problem type at the resolution boundary"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon was scanned before the gap was judged"
        );
    }

    /// A patch that REPLACES the first genesis beacon (A, `/service/0`) with a
    /// Singleton beacon at [`ROTATED_BEACON_ADDRESS`] (D): the beacon-set
    /// change under which A's later signals must be ignored (Process Next
    /// Update step 5) while D's round is still forced.
    fn chain_beacon_replacement_patch(did: &crate::identifier::Did) -> json_patch::Patch {
        serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/service/0"},
            {"op": "add", "path": "/service/-", "value": {
                "id": format!("{}#rotatedBeacon", did.encode()),
                "type": "SingletonBeacon",
                "serviceEndpoint": format!("bitcoin:{ROTATED_BEACON_ADDRESS}"),
            }}
        ]))
        .expect("the replacement patch is a valid RFC 6902 op array")
    }

    /// A patch that REMOVES the first genesis beacon (A, `/service/0`) and
    /// adds nothing: the beacon set shrinks, so no second round is forced and
    /// A's later tuples are judged in the SAME pool that removed A.
    fn chain_beacon_removal_patch() -> json_patch::Patch {
        serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/service/0"}
        ]))
        .expect("the removal patch is a valid RFC 6902 op array")
    }

    /// The initial document plus three chained signed updates: v2 REPLACES
    /// genesis beacon A with D, v3 and v4 are benign. Built exactly like
    /// [`chained_rotation_then_two_more`], differing only in v2's patch.
    fn chained_replacement_then_two_more() -> (InitialDocument, Update, Update, Update) {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());

        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update_v2 = Document::from(initial.clone())
            .construct_signed_update(
                chain_beacon_replacement_patch(&did),
                v2,
                &vm_id,
                chain_secret_key(),
            )
            .expect("the replacement update constructs against the initial document");

        let mut after_v2 = initial.clone();
        after_v2
            .apply_update(&update_v2, &AnnouncingBlock::fixed())
            .expect("the replacement update applies to the initial document");

        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let update_v3 = Document::from(after_v2.clone())
            .construct_signed_update(chain_benign_patch(&vm_id), v3, &vm_id, chain_secret_key())
            .expect("update #3 constructs against the post-replacement document");

        let mut after_v3 = after_v2;
        after_v3
            .apply_update(&update_v3, &AnnouncingBlock::fixed())
            .expect("update #3 applies to the post-replacement document");

        let v4 = NonZeroU64::new(4).expect("4 is non-zero");
        let update_v4 = Document::from(after_v3)
            .construct_signed_update(chain_benign_patch(&vm_id), v4, &vm_id, chain_secret_key())
            .expect("update #4 constructs against the post-update-3 document");

        (initial, update_v2, update_v3, update_v4)
    }

    /// The initial document plus two chained signed updates: v2 REMOVES
    /// genesis beacon A (adds nothing), v3 is benign against the two-beacon
    /// document.
    fn chained_removal_then_one_more() -> (InitialDocument, Update, Update) {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());

        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update_v2 = Document::from(initial.clone())
            .construct_signed_update(chain_beacon_removal_patch(), v2, &vm_id, chain_secret_key())
            .expect("the removal update constructs against the initial document");

        let mut after_v2 = initial.clone();
        after_v2
            .apply_update(&update_v2, &AnnouncingBlock::fixed())
            .expect("the removal update applies to the initial document");

        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let update_v3 = Document::from(after_v2)
            .construct_signed_update(chain_benign_patch(&vm_id), v3, &vm_id, chain_secret_key())
            .expect("update #3 constructs against the post-removal document");

        (initial, update_v2, update_v3)
    }

    /// Two announcements for targetVersionId 2 in one block, from two beacons
    /// of the same DID: B's removes beacon A, A's is a benign v2. Whichever is
    /// taken first decides the result. Removal first: it applies, and A's
    /// tuple is then ignored because A is gone. Benign first: it applies, and
    /// the removal reaches the duplicate check with a different hash, which is
    /// LATE_PUBLISHING. The spec orders by block height and no further, so the
    /// resolver breaks the tie by txid in display byte order, then by beacon
    /// address; the removal's txid is smaller in display order and larger in
    /// `Txid`'s internal order, so a key built on the internal order would
    /// pick the benign update and fail.
    ///
    /// The histories are served in every combination of key order and
    /// within-history order, each on a fresh map. This has a limit: the pool
    /// is collected in the order of the round's requested addresses, so the
    /// map's iteration order is not consulted at all, and the two tied tuples
    /// come from different histories, so reversing a history cannot reorder
    /// them either. What the test discriminates is the sort key, through the
    /// choice of txids: under the old two-field key the tie fell to
    /// collection order (A before B, so the benign update first).
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:195.
    #[test]
    fn a_same_block_tie_between_two_beacons_resolves_the_same_in_either_history_order() {
        let (initial, benign_v2, _benign_v3) = chained_two_updates();
        let (removal_initial, removal_v2, _removal_v3) = chained_removal_then_one_more();
        assert_eq!(
            initial.hash().unwrap(),
            removal_initial.hash().unwrap(),
            "both updates are built on the same genesis document"
        );
        assert_eq!(benign_v2.target_version_id, removal_v2.target_version_id);
        let addresses = chain_beacon_addresses(&initial);
        let (a, b) = (&addresses[0], &addresses[1]);

        let removal_txid = format!("{}02", "00".repeat(31));
        let benign_txid = format!("01{}", "00".repeat(31));
        let removal_tx = confirmed_signal_tx_with_txid(
            removal_v2.json_document_hash(),
            200,
            1_700_000_000,
            &removal_txid,
            b,
        );
        let benign_tx = confirmed_signal_tx_with_txid(
            benign_v2.json_document_hash(),
            200,
            1_700_000_000,
            &benign_txid,
            a,
        );
        assert!(
            txid_display_key(&removal_tx.txid) < txid_display_key(&benign_tx.txid),
            "display order puts the removal first"
        );
        assert!(
            benign_tx.txid < removal_tx.txid,
            "internal order puts the benign update first"
        );

        let mut expected = initial.clone();
        expected
            .apply_update(&removal_v2, &AnnouncingBlock::fixed())
            .expect("the removal applies to the genesis document");
        let expected = Document::from(expected);

        // Each history also lists a payment to the beacon from the third
        // genesis beacon, in the same block, so reversing a history changes
        // the order the resolver reads it in. The payments spend from neither
        // A nor B and are not signals.
        let a_history = vec![
            benign_tx,
            payment_to_beacon_tx(a, [0xa0; 32], 200, 1_700_000_000, 0xa0, &addresses[2]),
        ];
        let b_history = vec![
            removal_tx,
            payment_to_beacon_tx(b, [0xb0; 32], 200, 1_700_000_000, 0xb0, &addresses[2]),
        ];
        for repetition in 0..16 {
            for a_first in [true, false] {
                for reversed in [false, true] {
                    let mut a_txs = a_history.clone();
                    let mut b_txs = b_history.clone();
                    if reversed {
                        a_txs.reverse();
                        b_txs.reverse();
                    }
                    let entries = if a_first {
                        vec![
                            (a.as_str(), a_txs),
                            (b.as_str(), b_txs),
                            (addresses[2].as_str(), Vec::new()),
                        ]
                    } else {
                        vec![
                            (b.as_str(), b_txs),
                            (a.as_str(), a_txs),
                            (addresses[2].as_str(), Vec::new()),
                        ]
                    };
                    let fixture = capture_fixture(entries);

                    let sidecar = SidecarData::new(
                        None,
                        vec![removal_v2.clone(), benign_v2.clone()],
                        None,
                        None,
                    );
                    let options = ResolutionOptions {
                        sidecar_data: Some(sidecar),
                        ..test_options()
                    };
                    let resolver =
                        Resolver::new(initial.clone(), options).expect("the options are valid");
                    let (result, _rounds) =
                        drive_capture_rounds(resolver, &fixture, "test/same-block-tie");
                    let context = format!(
                        "repetition {repetition}, A first: {a_first}, reversed: {reversed}"
                    );
                    let result = result.unwrap_or_else(|e| {
                        panic!("{context}: the tie resolves rather than erring: {e:?}")
                    });
                    assert_eq!(
                        u64::from(result.document_metadata.version_id),
                        2,
                        "{context}: the removal is version 2"
                    );
                    assert_eq!(
                        result.document, expected,
                        "{context}: the resolved document is the removal's"
                    );
                }
            }
        }
    }

    /// Genesis beacons A, B, C; v2 (announced from B) removes A and adds D;
    /// A's history then announces a v3 that chains correctly onto v2. v3 is
    /// ignored: by the time its tuple is taken, A is no longer a beacon of
    /// the document.
    ///
    /// Parked path: v2's apply adds D, so v3's tuple is parked while D's
    /// (empty) round is fetched and re-enters through `pending_signals`; the
    /// presence check runs on the merged pool. Without the rule v3 would
    /// apply (its sourceHash matches) and the key that controlled A would
    /// have advanced a document that rotated away from it.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
    /// (resolve.md:196).
    #[test]
    fn a_signal_from_a_removed_beacon_is_ignored() {
        let (initial, update_v2, update_v3, _update_v4) = chained_replacement_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xe2,
            &addresses[1],
        );
        let tx_v3 = confirmed_signal_tx(
            update_v3.json_document_hash(),
            300,
            1_700_000_100,
            0xe3,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v3]),
            (addresses[1].as_str(), vec![tx_v2]),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2, update_v3], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/removed-beacon");

        let result = result.expect("an ignored tuple is not an error");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "v3 was announced from a beacon v2 removed, so it is ignored"
        );
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from v2's block; the ignored tuple set nothing"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the genesis round, then the round for the beacon v2 added"
        );
    }

    /// Under a `versionTime` bound, an ignored tuple is ignored BEFORE the
    /// bound is evaluated (step 5 precedes step 6): v2 removes A in block
    /// `aa`; A's history announces v3 in block `bb`; both blocks are within
    /// the bound. v3 must NOT apply — not because of the bound (it is within
    /// it) but because A is gone — and the walk continues to its end.
    ///
    /// Same-pool path: the removal adds no beacon, so nothing is parked and
    /// v3's tuple is taken from the very pool whose earlier apply removed A.
    /// The block round asks for both blocks (the mediantime pre-pass does not
    /// filter on beacon presence), and no beacon round follows.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
    /// (resolve.md:196) before step 6 (resolve.md:197-201).
    #[test]
    fn an_ignored_tuple_does_not_stop_a_version_time_walk() {
        let (initial, update_v2, update_v3) = chained_removal_then_one_more();
        let addresses = chain_beacon_addresses(&initial);
        let t0: i64 = 1_700_000_000;
        let block_aa = "aa".repeat(32);
        let block_bb = "bb".repeat(32);
        let tx_v2 = confirmed_signal_tx_in_block(
            update_v2.json_document_hash(),
            200,
            t0,
            &block_aa,
            0xe4,
            &addresses[1],
        );
        let tx_v3 = confirmed_signal_tx_in_block(
            update_v3.json_document_hash(),
            300,
            t0 + 100,
            &block_bb,
            0xe5,
            &addresses[0],
        );
        let mut fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v3]),
            (addresses[1].as_str(), vec![tx_v2]),
            (addresses[2].as_str(), Vec::new()),
        ]);
        for (hash, mediantime) in [(&block_aa, t0), (&block_bb, t0 + 100)] {
            fixture.blocks.insert(
                hash.clone(),
                serde_json::json!({ "id": hash, "mediantime": mediantime }),
            );
        }

        let sidecar = SidecarData::new(None, vec![update_v2, update_v3], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            version_time: Some(version_time_at(t0 + 200)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) =
            drive_capture_rounds(resolver, &fixture, "test/removed-beacon-version-time");

        let result = result.expect("the walk ends normally after the ignored tuple");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "v3's block is within the bound; it is skipped because A was removed, not \
             because of versionTime"
        );
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from v2's block"
        );
        assert_eq!(rounds.len(), 2, "rounds: {rounds:?}");
        assert_eq!(rounds[0], addresses, "round 1 asks for the genesis beacons");
        let mut blocks = rounds[1].clone();
        blocks.sort();
        assert_eq!(
            blocks,
            vec![format!("block/{block_aa}"), format!("block/{block_bb}")],
            "the pre-pass asks for both tuples' blocks; presence is judged per tuple, later"
        );
    }

    /// A version gap on a REMOVED beacon is not a gap at all: v2 removes A
    /// and adds D; A's history announces v4 and nothing anywhere announces
    /// v3. Because A's tuple is ignored before its `targetVersionId` is
    /// checked (step 5 precedes step 7), no LATE_PUBLISHING is raised and the
    /// document resolves at version 2. Contrast
    /// `a_genuine_version_gap_still_raises_late_publishing_after_a_rotation`,
    /// where the same gap on a beacon still declared IS late publishing.
    ///
    /// Parked path: v4 is parked behind D's empty round and re-enters through
    /// `pending_signals`.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
    /// (resolve.md:196) before step 7 (resolve.md:202).
    #[test]
    fn a_removed_beacons_version_gap_is_ignored_not_late_publishing() {
        let (initial, update_v2, _update_v3, update_v4) = chained_replacement_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xe6,
            &addresses[1],
        );
        let tx_v4 = confirmed_signal_tx(
            update_v4.json_document_hash(),
            400,
            1_700_000_200,
            0xe7,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_v4]),
            (addresses[1].as_str(), vec![tx_v2]),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2, update_v4], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/removed-beacon-gap");

        let result = result.expect("a gap announced only from a removed beacon is ignored");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "v4 from the removed beacon is ignored before its version is checked"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon was still scanned before the pool drained"
        );
    }

    /// A conflicting v2 on a REMOVED beacon never reaches Confirm Duplicate
    /// Update: v2 (announced from B at height 200) removes A and adds D; A's
    /// history announces a DIFFERENT update that also targets version 2, at
    /// height 250. Under the ascending (version, height) sort B's v2 is
    /// taken first and applies; A's v2' is then ignored — no hash comparison,
    /// no LATE_PUBLISHING — and the document resolves at version 2 with no A
    /// beacon.
    ///
    /// A LOWER-height conflicting v2 on A is not a reachable "ignored" case:
    /// the sort takes it first, while A is still present, so it applies and
    /// B's v2 becomes the conflict — which is the ordinary late-publishing
    /// outcome, not this rule.
    ///
    /// Parked path: v2' is parked behind D's empty round.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Next Update" step 5
    /// (resolve.md:196) before step 7 and Confirm Duplicate Update
    /// (resolve.md:221).
    #[test]
    fn a_removed_beacons_conflicting_announcement_never_reaches_confirm_duplicate() {
        let (initial, update_v2, _update_v3, _update_v4) = chained_replacement_then_two_more();
        let (_initial, conflicting_v2, _update3) = chained_two_updates();
        assert_eq!(
            conflicting_v2.target_version_id, update_v2.target_version_id,
            "both updates target version 2"
        );
        assert_ne!(
            conflicting_v2.json_document_hash(),
            update_v2.json_document_hash(),
            "the two version-2 updates are different updates"
        );
        let addresses = chain_beacon_addresses(&initial);
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xe8,
            &addresses[1],
        );
        let tx_conflict = confirmed_signal_tx(
            conflicting_v2.json_document_hash(),
            250,
            1_700_000_050,
            0xe9,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx_conflict]),
            (addresses[1].as_str(), vec![tx_v2]),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2, conflicting_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) =
            drive_capture_rounds(resolver, &fixture, "test/removed-beacon-conflict");

        let result = result.expect("a conflicting announcement from a removed beacon is ignored");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the applied v2's block"
        );
        assert!(
            !result
                .document
                .fields
                .service
                .iter()
                .any(|beacon| beacon.address().to_string() == addresses[0]),
            "the resolved document no longer declares beacon A"
        );
        assert_eq!(
            rounds,
            vec![addresses, vec![ROTATED_BEACON_ADDRESS.to_string()]],
            "the added beacon was scanned; the conflict was parked and then ignored"
        );
    }

    /// An address no test document declares (the BIP 173 testnet P2WSH test
    /// vector): the payer of the third-party payments below.
    const THIRD_PARTY_ADDRESS: &str =
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";

    /// The `status` JSON of a transaction confirmed at `block_height`.
    fn confirmed_status(block_height: u32, block_time: i64) -> serde_json::Value {
        serde_json::json!({
            "confirmed": true,
            "block_height": block_height,
            "block_hash": "00".repeat(32),
            "block_time": block_time,
        })
    }

    /// A confirmed payment from `payer` to `beacon` whose last output is
    /// `OP_RETURN <signal_bytes>`: shaped like a Beacon Signal and listed in
    /// the beacon's history, but spending from `payer`, not from the beacon.
    fn payment_to_beacon_tx(
        beacon: &str,
        signal_bytes: [u8; 32],
        block_height: u32,
        block_time: i64,
        txid_seed: u8,
        payer: &str,
    ) -> Transaction {
        synthetic_tx(
            &format!("{txid_seed:02x}").repeat(32),
            vec![beacon_input(payer)],
            &[
                script_hex(beacon),
                // The payer's input deliberately does not spend from the beacon: this is someone else's payment.
                format!("6a20{}", hex::encode(signal_bytes)),
            ],
            confirmed_status(block_height, block_time),
        )
    }

    /// Anyone can pay a beacon address, and a payment whose last output is
    /// `OP_RETURN <32 bytes>` is listed in the beacon's history like a
    /// signal. It does not spend from the beacon, so it is not a Beacon
    /// Signal: its unknown bytes do not raise MISSING_UPDATE_DATA, and the
    /// real announcement beside it still applies.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn a_third_party_payment_with_an_unknown_signal_is_not_a_beacon_signal() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        assert!(
            !chain_beacon_addresses(&initial).contains(&THIRD_PARTY_ADDRESS.to_string()),
            "the payer is not a beacon of the document"
        );
        let real = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xf0,
            &beacon,
        );
        let payment = payment_to_beacon_tx(
            &beacon,
            [0x5a; 32],
            210,
            1_700_000_010,
            0xf1,
            THIRD_PARTY_ADDRESS,
        );

        let sidecar = SidecarData::new(None, vec![update_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let result = try_drive_with_history(resolver, |_| {
            HashMap::from([(beacon.clone(), vec![real, payment])])
        })
        .expect("a third-party payment does not make the DID unresolvable");

        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the real announcement"
        );
    }

    /// The single-batch driver refuses to serve a transaction under a beacon
    /// it does not spend from: the resolver would drop it, and a test
    /// expecting a skip would pass for that reason instead of its own.
    #[test]
    #[should_panic(expected = "does not spend from the first requested beacon")]
    fn the_single_batch_driver_refuses_a_transaction_that_does_not_spend_from_its_beacon() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let payment = payment_to_beacon_tx(
            &beacon,
            *update_v2.json_document_hash().as_bytes(),
            200,
            1_700_000_000,
            0xf6,
            THIRD_PARTY_ADDRESS,
        );
        let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
        let ResolverState::Requests(_next, requests) = resolver
            .resolve()
            .expect("Init step yields beacon requests")
        else {
            panic!("expected Requests from Init step");
        };
        let _ = history_under_first_request(&requests, vec![payment]);
    }

    /// A third party can copy a known announcement's bytes into a payment to
    /// the beacon at a lower height than the real one. The copy is not a
    /// Beacon Signal, so it is not the announcement the update is applied
    /// from, and confirmations count from the real announcement's block.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn a_third_party_copy_of_a_known_announcement_does_not_set_confirmations() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let copy = payment_to_beacon_tx(
            &beacon,
            *update_v2.json_document_hash().as_bytes(),
            150,
            1_699_999_950,
            0xf3,
            THIRD_PARTY_ADDRESS,
        );
        let real = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xf4,
            &beacon,
        );

        let sidecar = SidecarData::new(None, vec![update_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let result = try_drive_with_history(resolver, |_| {
            HashMap::from([(beacon.clone(), vec![copy, real])])
        })
        .expect("the resolver reaches a terminal state without error");

        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the real announcement at 200, not the copy at 150"
        );
    }

    /// A signal-shaped transaction that spends from another declared beacon
    /// and shows up in this beacon's history (it paid change here) is a
    /// signal of the beacon it spends from, not of this one. Served only
    /// under the first beacon, it announces nothing.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn a_signal_spending_from_another_beacon_is_not_a_signal_of_this_one() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        let foreign = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xf5,
            &addresses[1],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![foreign]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/other-beacon-spend");

        let result = result.expect("the transaction is not a signal of the first beacon");
        assert_eq!(u64::from(result.document_metadata.version_id), 1);
        assert_eq!(
            rounds,
            vec![addresses],
            "one round over the genesis beacons"
        );
    }

    /// `beacon_input(address)` with its prevout left out, as a driver that
    /// strips prevouts serves it.
    fn stripped_beacon_input(address: &str) -> serde_json::Value {
        let mut input = beacon_input(address);
        input["prevout"] = serde_json::Value::Null;
        input
    }

    /// A coinbase input: the null outpoint (all-zero txid, index
    /// `0xffff_ffff`) and no prevout.
    fn coinbase_input() -> serde_json::Value {
        serde_json::json!({
            "txid": "00".repeat(32),
            "vout": 4294967295u32,
            "scriptsig": "03a0bb0d",
            "sequence": 4294967295u32,
            "is_coinbase": true,
            "prevout": null,
        })
    }

    /// Resolve the chained document with `update_v2` in the sidecar, serving
    /// `txs` as the history of its first beacon and nothing at the others.
    /// The map is built by hand, so a transaction that does not spend from
    /// the first beacon reaches the resolver as it is.
    fn resolve_first_beacon_history(
        initial: InitialDocument,
        update_v2: Update,
        txs: Vec<Transaction>,
    ) -> Result<ResolutionResult, Btcr2Error> {
        let addresses = chain_beacon_addresses(&initial);
        let mut served: Vec<(&str, Vec<Transaction>)> = vec![(addresses[0].as_str(), txs)];
        served.extend(addresses[1..].iter().map(|a| (a.as_str(), Vec::new())));
        let fixture = capture_fixture(served);
        let sidecar = SidecarData::new(None, vec![update_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        drive_capture_rounds(resolver, &fixture, "test/prevout").0
    }

    /// A coinbase input has no prevout by nature and spends nothing, so a
    /// signal-shaped transaction whose only input is a coinbase input is not
    /// a Beacon Signal, and its missing prevout is not a driver error.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn a_coinbase_input_does_not_make_a_beacon_signal() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let tx = synthetic_tx(
            &"f7".repeat(32),
            vec![coinbase_input()],
            &[signal_script(update_v2.json_document_hash())],
            confirmed_status(200, 1_700_000_000),
        );
        let result = resolve_first_beacon_history(initial, update_v2, vec![tx])
            .expect("a coinbase input is not a missing prevout");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            1,
            "the transaction is not a Beacon Signal"
        );
    }

    /// A real announcement whose beacon input came without its prevout cannot
    /// be judged: the missing prevout is the one that spends from the beacon.
    /// Skipping it would resolve to the genesis document while the chain
    /// holds an update, so the resolver refuses the history and names the
    /// transaction.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn a_signal_whose_beacon_prevout_was_left_out_is_a_driver_error() {
        let (initial, _update_v2, _update_v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let other = chain_beacon_addresses(&initial)[1].clone();
        let txid = "f6".repeat(32);
        // Alone, and beside a supplied prevout locked elsewhere: neither
        // settles whether the transaction spends from the beacon.
        for (case, vin) in [
            (
                "stripped beacon input",
                vec![stripped_beacon_input(&beacon)],
            ),
            (
                "stripped input beside a foreign one",
                vec![beacon_input(&other), stripped_beacon_input(&beacon)],
            ),
        ] {
            let (initial, update_v2, _update_v3) = chained_two_updates();
            let tx = synthetic_tx(
                &txid,
                vin,
                &[signal_script(update_v2.json_document_hash())],
                confirmed_status(200, 1_700_000_000),
            );
            let err = resolve_first_beacon_history(initial, update_v2, vec![tx])
                .expect_err("a transaction that cannot be judged is refused");
            assert!(
                matches!(
                    err.driver_error(),
                    Some(DriverError::MissingPrevout { txid: t, address })
                        if t.to_string() == txid && *address == beacon
                ),
                "{case}: expected MissingPrevout naming the transaction and beacon, got {err:?}"
            );
            assert_eq!(
                err.code(),
                ErrorCode::InternalError,
                "{case}: a driver precondition is an internal error, not a spec outcome"
            );
        }
    }

    /// A missing prevout does not matter once another supplied prevout shows
    /// the transaction spends from the beacon: it is a signal and applies.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn a_left_out_prevout_beside_a_beacon_prevout_does_not_hide_the_signal() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let other = chain_beacon_addresses(&initial)[1].clone();
        let mut spend = beacon_input(&beacon);
        spend["vout"] = serde_json::json!(1);
        let tx = synthetic_tx(
            &"f5".repeat(32),
            vec![stripped_beacon_input(&other), spend],
            &[signal_script(update_v2.json_document_hash())],
            confirmed_status(200, 1_700_000_000),
        );
        let result = resolve_first_beacon_history(initial, update_v2, vec![tx])
            .expect("the supplied beacon prevout decides the spend");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
    }

    /// A signal-shaped transaction whose prevouts are all supplied and none
    /// locked to the beacon is a payment to it, not a signal: skipped, not an
    /// error.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn a_signal_shaped_payment_with_every_prevout_supplied_is_skipped() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let other = chain_beacon_addresses(&initial)[1].clone();
        let tx = synthetic_tx(
            &"f4".repeat(32),
            vec![beacon_input(&other)],
            &[signal_script(update_v2.json_document_hash())],
            confirmed_status(200, 1_700_000_000),
        );
        let result = resolve_first_beacon_history(initial, update_v2, vec![tx])
            .expect("a payment to the beacon is not a signal");
        assert_eq!(u64::from(result.document_metadata.version_id), 1);
    }

    /// Only a signal-shaped transaction is judged. A history entry whose last
    /// output could never be a signal is skipped whatever its prevouts, so a
    /// driver that strips them from such an entry does not fail the
    /// resolution, and the real announcement beside it still applies.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141-142.
    #[test]
    fn a_non_signal_history_entry_without_prevouts_is_not_an_error() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let payment = synthetic_tx(
            &"f3".repeat(32),
            vec![stripped_beacon_input(&beacon)],
            &[script_hex(&beacon)],
            confirmed_status(150, 1_699_000_000),
        );
        let signal = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xf2,
            &beacon,
        );
        let result = resolve_first_beacon_history(initial, update_v2, vec![payment, signal])
            .expect("a non-signal entry is skipped whatever its prevouts");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
    }

    /// A missing prevout is refused only where it could change the result. An
    /// unconfirmed transaction, and one with fewer than `minConf`
    /// confirmations, is skipped whatever it spends, so a signal-shaped one
    /// with its beacon prevout left out is skipped too, and the settled
    /// announcement beside it still applies.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141 (spends from the beacon)
    /// and "Find Beacon Signals" (unconfirmed transactions and those below
    /// `minConf` are not processed).
    #[test]
    fn an_unsettled_signal_without_its_prevout_is_skipped_not_refused() {
        for (case, txid, status) in [
            (
                "unconfirmed",
                "e9",
                serde_json::json!({ "confirmed": false }),
            ),
            (
                "below minConf",
                "e8",
                confirmed_status(TEST_CHAIN_TIP - 1, 1_800_000_000),
            ),
        ] {
            let (initial, update_v2, _update_v3) = chained_two_updates();
            let beacon = chain_first_beacon(&initial);
            let unsettled = synthetic_tx(
                &txid.repeat(32),
                vec![stripped_beacon_input(&beacon)],
                &[signal_script(update_v2.json_document_hash())],
                status,
            );
            let signal = confirmed_signal_tx(
                update_v2.json_document_hash(),
                200,
                1_700_000_000,
                0xe7,
                &beacon,
            );
            let result = resolve_first_beacon_history(initial, update_v2, vec![signal, unsettled])
                .unwrap_or_else(|err| {
                    panic!("{case}: an unsettled transaction is not judged, got {err:?}")
                });
            assert_eq!(
                u64::from(result.document_metadata.version_id),
                2,
                "{case}: the settled announcement still applies"
            );
        }
    }

    /// One transaction spending from two declared beacons is a Beacon Signal
    /// of each, and both histories list it. The resolver builds two tuples
    /// that share its txid and height and differ only in beacon address; the
    /// first applies, the second reaches the duplicate check with the same
    /// hash and passes. One update, confirmations from that transaction.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:141.
    #[test]
    fn one_transaction_spending_from_two_beacons_is_one_update_with_its_confirmations() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        let (a, b) = (&addresses[0], &addresses[1]);
        let mut second = beacon_input(b);
        second["vout"] = serde_json::json!(1);
        let tx = synthetic_tx(
            &"f8".repeat(32),
            vec![beacon_input(a), second],
            &[signal_script(update_v2.json_document_hash())],
            confirmed_status(200, 1_700_000_000),
        );
        assert_spends_from(&tx, a);
        assert_spends_from(&tx, b);
        let fixture = capture_fixture(vec![
            (a.as_str(), vec![tx.clone()]),
            (b.as_str(), vec![tx]),
            (addresses[2].as_str(), Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/two-beacon-spend");

        let result = result.expect("one announcement seen from two beacons is one update");
        assert_eq!(u64::from(result.document_metadata.version_id), 2);
        assert_eq!(
            result.document_metadata.confirmations,
            TEST_CHAIN_TIP - 200 + 1,
            "confirmations derive from the shared transaction's block"
        );
        assert_eq!(rounds.len(), 1, "both beacons are scanned in one round");
        assert!(
            rounds[0].contains(a) && rounds[0].contains(b),
            "the round scanned both beacons: {rounds:?}"
        );
    }

    /// A history keyed by an address the document declares no beacon at was
    /// never requested: the driver has mislabelled its answer, and the
    /// resolver refuses it as a driver error rather than attributing its
    /// signals to some beacon. The error is a precondition, not a resolution
    /// outcome, so it carries no problem-details body.
    #[test]
    fn a_history_for_an_undeclared_address_is_a_driver_error() {
        let (initial, update_v2, _update_v3) = chained_two_updates();
        let tx_v2 = confirmed_signal_tx(
            update_v2.json_document_hash(),
            200,
            1_700_000_000,
            0xea,
            ROTATED_BEACON_ADDRESS,
        );
        let sidecar = SidecarData::new(None, vec![update_v2], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        assert!(
            !requests
                .values()
                .flatten()
                .any(|req| address_from_txs_uri(req.uri()) == ROTATED_BEACON_ADDRESS),
            "the genesis document declares no beacon at the rotated address"
        );

        let mislabelled = HashMap::from([(ROTATED_BEACON_ADDRESS.to_string(), vec![tx_v2])]);
        let err = next
            .process_responses(mislabelled)
            .resolve()
            .expect_err("a history for an undeclared address is refused");
        assert!(
            matches!(err.driver_error(), Some(DriverError::UnrequestedBeaconHistory { address }) if address == ROTATED_BEACON_ADDRESS),
            "expected UnrequestedBeaconHistory naming the address, got {err:?}"
        );
        assert_eq!(
            err.code(),
            ErrorCode::InternalError,
            "a driver precondition is an internal error, not a spec outcome"
        );
    }

    /// Each beacon's history is read once, in the round that requested it. In
    /// the round that scans only the rotated beacon, a history re-supplied for
    /// a genesis beacon was not requested: the driver is answering a request
    /// the resolver did not make, and the resolver refuses it as a driver
    /// error rather than reading the history a second time.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:43-49.
    #[test]
    fn a_resupplied_genesis_history_in_a_later_round_is_a_driver_error() {
        let (initial, update) = chained_beacon_rotation();
        let addresses = chain_beacon_addresses(&initial);
        let rotation_tx = confirmed_signal_tx(
            update.json_document_hash(),
            200,
            1_700_000_000,
            0xe1,
            addresses[0].as_str(),
        );
        let sidecar = SidecarData::new(None, vec![update], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let ResolverState::Requests(next, _) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        let mut genesis: HashMap<String, Vec<Transaction>> = addresses
            .iter()
            .map(|address| (address.clone(), Vec::new()))
            .collect();
        genesis.insert(addresses[0].clone(), vec![rotation_tx.clone()]);

        let ResolverState::Requests(next, requests) = next
            .process_responses(genesis)
            .resolve()
            .expect("the rotation applies and the rotated beacon is requested")
        else {
            panic!("expected Requests for the rotated beacon");
        };
        let requested: Vec<&str> = requests
            .values()
            .flatten()
            .map(|req| address_from_txs_uri(req.uri()))
            .collect();
        assert_eq!(
            requested,
            vec![ROTATED_BEACON_ADDRESS],
            "the second round requests only the rotated beacon"
        );

        let resupplied = HashMap::from([(addresses[0].clone(), vec![rotation_tx])]);
        let err = next
            .process_responses(resupplied)
            .resolve()
            .expect_err("a genesis history re-supplied in a later round is refused");
        assert!(
            matches!(err.driver_error(), Some(DriverError::UnrequestedBeaconHistory { address }) if *address == addresses[0]),
            "expected UnrequestedBeaconHistory naming {}, got {err:?}",
            addresses[0]
        );
        assert_eq!(
            err.code(),
            ErrorCode::InternalError,
            "a driver precondition is an internal error, not a spec outcome"
        );
    }

    /// With several unrequested keys the error names the smallest, so which
    /// one is reported does not depend on the map's iteration order. Each
    /// repetition builds a fresh map, whose iteration order is randomized.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:43-49.
    #[test]
    fn unrequested_history_errors_name_the_smallest_address() {
        assert!(
            ROTATED_BEACON_ADDRESS < SECOND_ROTATED_BEACON_ADDRESS,
            "the test expects the rotated address to sort first"
        );
        for _ in 0..16 {
            let (initial, _update_v2, _update_v3) = chained_two_updates();
            let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
            let ResolverState::Requests(next, _) = resolver.resolve().expect("Init step") else {
                panic!("expected Requests from Init step");
            };
            let bogus = HashMap::from([
                (SECOND_ROTATED_BEACON_ADDRESS.to_string(), Vec::new()),
                (ROTATED_BEACON_ADDRESS.to_string(), Vec::new()),
            ]);
            let err = next
                .process_responses(bogus)
                .resolve()
                .expect_err("histories for undeclared addresses are refused");
            assert!(
                matches!(err.driver_error(), Some(DriverError::UnrequestedBeaconHistory { address }) if address == ROTATED_BEACON_ADDRESS),
                "expected UnrequestedBeaconHistory naming {ROTATED_BEACON_ADDRESS}, got {err:?}"
            );
        }
    }

    /// A request the capture has no key for is a bug in the fixture or in the
    /// addresses the resolver derived. Serving an empty array instead — the
    /// permissive default the client crate's fake transport uses — would let a
    /// resolver that derived the WRONG addresses pass.
    #[test]
    #[should_panic(expected = "no captured response for")]
    fn capture_pump_panics_on_an_address_the_fixture_never_captured() {
        let (initial, update) = chained_beacon_rotation();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            700,
            1_700_000_000,
            0xd2,
            &addresses[0],
        );
        // The rotated beacon is deliberately absent.
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let _ = drive_capture_rounds(resolver, &fixture, "minted/late-publishing-fork");
    }

    /// The FSM's own error is RETURNED, not raised as a panic, so a scenario
    /// minted to fail can assert the error it must produce.
    #[test]
    fn capture_pump_returns_an_fsm_error_instead_of_panicking() {
        let (initial, update1, _update2) = chained_two_updates();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            update1.json_document_hash(),
            700,
            1_700_000_000,
            0xe1,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
        ]);

        // No sidecar: the announced update hash resolves to no update data.
        let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
        let (result, rounds) = drive_capture_rounds(resolver, &fixture, "test/missing-update");

        let err = result.expect_err("an announcement with no update data must error");
        assert!(
            err.code() == ErrorCode::MissingUpdateData,
            "expected MISSING_UPDATE_DATA, got {err:?}"
        );
        assert_eq!(
            rounds.len(),
            1,
            "the round that produced the error is still logged"
        );
    }

    /// A resolve that keeps asking for beacon signals fails visibly rather than
    /// hanging CI. Driven through the bounded form with a bound of one, because
    /// provoking the real bound would take eight chained beacon rotations to
    /// say the same thing.
    #[test]
    #[should_panic(expected = "still requesting beacon signals after 1 round")]
    fn capture_pump_panics_when_the_resolve_does_not_converge() {
        let (initial, update) = chained_beacon_rotation();
        let addresses = chain_beacon_addresses(&initial);
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            700,
            1_700_000_000,
            0xd3,
            &addresses[0],
        );
        let fixture = capture_fixture(vec![
            (addresses[0].as_str(), vec![tx]),
            (addresses[1].as_str(), Vec::new()),
            (addresses[2].as_str(), Vec::new()),
            (ROTATED_BEACON_ADDRESS, Vec::new()),
        ]);

        let sidecar = SidecarData::new(None, vec![update], None, None);
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let _ = drive_capture_within(resolver, &fixture, "test/rotation", 1);
    }

    /// The discarding wrapper is the same pump: same result, log dropped.
    #[test]
    fn capture_pump_wrapper_drops_the_round_log() {
        let (_did, initial) = chain_initial_document();
        let addresses = chain_beacon_addresses(&initial);
        let fixture = capture_fixture(
            addresses
                .iter()
                .map(|address| (address.as_str(), Vec::new()))
                .collect(),
        );

        let resolver = Resolver::new(initial, test_options()).expect("the options are valid");
        let result = drive_to_resolved_from_capture(resolver, &fixture, "test/all-empty")
            .expect("a capture with no signals resolves");
        assert_eq!(u64::from(result.document_metadata.version_id), 1);
    }

    /// A resolver over the in-memory chain's initial document with `updates`
    /// as its sidecar and the offline test options.
    fn chain_resolver(initial: InitialDocument, updates: Vec<Update>) -> Resolver {
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, updates, None, None)),
            ..test_options()
        };
        Resolver::new(initial, options).expect("the options are valid")
    }

    /// An announced update whose `targetVersionId` is 1 can never be a
    /// duplicate of an applied update (the first update targets version 2).
    /// At version 1 it takes the `targetVersionId <= current_version_id`
    /// branch of Check `update.targetVersionId`, and Confirm Duplicate Update
    /// raises INVALID_DID_UPDATE for a `targetVersionId` below 2, before any
    /// proof is verified.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:213-214, 225.
    #[test]
    fn an_announced_update_targeting_version_one_is_an_invalid_update() {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let update = Document::from(initial.clone())
            .construct_signed_update(
                chain_benign_patch(&vm_id),
                NonZeroU64::MIN,
                &vm_id,
                chain_secret_key(),
            )
            .expect("construction does not check the target version");
        assert_eq!(update.target_version_id, NonZeroU64::MIN);
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            200,
            1_700_000_000,
            0xa5,
            &chain_first_beacon(&initial),
        );

        let resolver = chain_resolver(initial, vec![update]);
        match try_drive_to_resolved(resolver, vec![tx]) {
            Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("targetVersionId must be at least 2"),
                    "unexpected rejection message: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// A transaction that spends from the beacon but has no outputs has no
    /// last output to hold Signal Bytes, so it is not a Beacon Signal: it is
    /// skipped, never indexed into, and the walk resolves the genesis
    /// document.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:142.
    #[test]
    fn a_beacon_transaction_with_no_outputs_is_not_a_signal() {
        let (initial, update_v2, _v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let tx = synthetic_tx(
            &"a6".repeat(32),
            vec![beacon_input(&beacon)],
            &[],
            confirmed_status(200, 1_700_000_000),
        );
        assert_spends_from(&tx, &beacon);
        assert!(tx.outputs.is_empty(), "the transaction has no outputs");

        let result = try_drive_to_resolved(chain_resolver(initial, vec![update_v2]), vec![tx])
            .expect("a beacon transaction without outputs is skipped, not an error");
        assert_eq!(u64::from(result.document_metadata.version_id), 1);
    }

    /// Pins current behavior: a last output `OP_RETURN OP_PUSHDATA1 0x20
    /// <32 bytes>` (a non-minimal encoding of a 32-byte push) is accepted as a
    /// Beacon Signal. The script is parsed with `instructions()`, which does
    /// not enforce minimal pushes. The specification does not decide whether
    /// a non-minimal push is Signal Bytes (terminology.md "Signal Bytes",
    /// resolve.md:142), so a spec answer may flip this test.
    #[test]
    fn a_non_minimal_32_byte_push_is_accepted_as_a_signal() {
        let (initial, update_v2, _v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let tx = synthetic_tx(
            &"a7".repeat(32),
            vec![beacon_input(&beacon)],
            &[format!(
                "6a4c20{}",
                hex::encode(update_v2.json_document_hash().as_bytes())
            )],
            confirmed_status(200, 1_700_000_000),
        );
        assert_spends_from(&tx, &beacon);

        let result = try_drive_to_resolved(chain_resolver(initial, vec![update_v2]), vec![tx])
            .expect("the non-minimal push announces a known update");
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "the OP_PUSHDATA1 announcement was taken as a signal"
        );
    }

    /// Signal Bytes are exactly 32 bytes: an `OP_RETURN` push of 31 bytes (the
    /// first 31 bytes of a known update's hash) or of 33 bytes (the known hash
    /// plus one byte) is not a Beacon Signal, even from a transaction that
    /// spends from the beacon. Neither is truncated or prefix-matched to the
    /// known update; both are skipped and the walk resolves the genesis
    /// document.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:142.
    #[test]
    fn op_return_pushes_of_31_or_33_bytes_are_not_signals() {
        let (initial, update_v2, _v3) = chained_two_updates();
        let beacon = chain_first_beacon(&initial);
        let hash = *update_v2.json_document_hash().as_bytes();
        let short = synthetic_tx(
            &"a8".repeat(32),
            vec![beacon_input(&beacon)],
            &[format!("6a1f{}", hex::encode(&hash[..31]))],
            confirmed_status(200, 1_700_000_000),
        );
        let long = synthetic_tx(
            &"a9".repeat(32),
            vec![beacon_input(&beacon)],
            &[format!("6a21{}00", hex::encode(hash))],
            confirmed_status(201, 1_700_000_100),
        );
        assert_spends_from(&short, &beacon);
        assert_spends_from(&long, &beacon);

        let result =
            try_drive_to_resolved(chain_resolver(initial, vec![update_v2]), vec![short, long])
                .expect("wrong-length pushes are skipped, not an error");
        assert_eq!(u64::from(result.document_metadata.version_id), 1);
        assert_eq!(
            result.document_metadata.confirmations, 0,
            "no announcement was taken"
        );
    }

    /// The driver may answer a block request with more mediantimes than were
    /// asked for. Only the requested blocks are read, so an extra entry for an
    /// unrelated block changes nothing: the result equals the one answered
    /// with the requested block alone.
    #[test]
    fn unrequested_block_times_are_ignored() {
        let answer = |extra: bool| {
            let (next, requests) = drive_to_block_requests();
            assert_eq!(requests.len(), 1, "one confirming block, one request");
            let mut mediantimes = HashMap::new();
            mediantimes.insert(zero_block_hash(), ts(HEADER_TIME - 3600));
            if extra {
                let unrelated: BlockHash = "ab"
                    .repeat(32)
                    .parse()
                    .expect("64 hex digits parse as a block hash");
                mediantimes.insert(unrelated, ts(EXPIRES + 1));
            }
            drive_after_block_times(next.process_block_times(mediantimes))
                .expect("the update applies once its block time is known")
        };

        let plain = answer(false);
        let with_extra = answer(true);
        assert_eq!(u64::from(plain.document_metadata.version_id), 2);
        assert_eq!(with_extra.document, plain.document);
        assert_eq!(
            serde_json::to_value(&with_extra.document_metadata)
                .expect("document metadata serializes"),
            serde_json::to_value(&plain.document_metadata).expect("document metadata serializes"),
        );
    }

    /// A request is built by appending a path to the Esplora base. Should the
    /// two not form a URI, the step that builds the request reports
    /// `InvalidOptions` naming the base and the path, rather than panicking.
    /// `esplora_url` is checked when the resolver is built, so the base is
    /// replaced afterwards to reach this branch.
    #[test]
    fn a_request_path_that_does_not_form_a_uri_is_invalid_options() {
        let (_did, initial) = chain_initial_document();
        let mut resolver = Resolver::new(initial, test_options()).expect("the options are valid");
        resolver.rpc_host = "http://bad host".to_string();

        match resolver.resolve() {
            Err(e) if e.code() == ErrorCode::InvalidOptions => {
                let detail = e.detail();
                assert!(
                    detail.contains("does not form a request URI"),
                    "unexpected detail: {detail}"
                );
                assert!(
                    detail.contains("http://bad host"),
                    "names the base: {detail}"
                );
                assert!(detail.contains("/address/"), "names the path: {detail}");
            }
            other => panic!("expected InvalidOptions, got {other:?}"),
        }
    }

    /// Drive a resolver to its terminal state, serving `txs` as the history
    /// of the first beacon the first round requests and every later beacon
    /// round empty, and answering every content round from `content` (only
    /// the hashes the round requested; a requested hash `content` lacks is
    /// left out, i.e. not available). Returns the content rounds seen. A
    /// block request is a test failure.
    fn drive_answering_content(
        resolver: Resolver,
        txs: Vec<Transaction>,
        content: &HashMap<Sha256Hash, Vec<u8>>,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
        let mut rounds = Vec::new();
        let mut first_round = Some(txs);
        let mut state = match resolver.resolve() {
            Ok(state) => state,
            Err(e) => return (Err(e), rounds),
        };
        loop {
            let next = match state {
                ResolverState::Resolved(result) => return (Ok(result), rounds),
                ResolverState::Requests(next, requests) => {
                    let histories = match first_round.take() {
                        Some(txs) => history_under_first_request(&requests, txs),
                        None => HashMap::new(),
                    };
                    next.process_responses(histories)
                }
                ResolverState::ContentRequests(next, hashes) => {
                    let answer = hashes
                        .iter()
                        .filter_map(|hash| content.get(hash).map(|bytes| (*hash, bytes.clone())))
                        .collect();
                    rounds.push(hashes);
                    next.process_content(answer)
                }
                ResolverState::BlockRequests(..) => {
                    panic!("unexpected block request: no update in this test carries proof.expires")
                }
            };
            state = match next.resolve() {
                Ok(state) => state,
                Err(e) => return (Err(e), rounds),
            };
        }
    }

    /// A resolver over `initial` with no sidecar updates.
    fn resolver_without_updates(initial: InitialDocument) -> Resolver {
        Resolver::new(initial, test_options()).expect("the options are valid")
    }

    /// A Singleton Beacon Signal whose update the sidecar does not hold is
    /// asked for by its `update_hash`: the first Find Beacon Signals step
    /// returns a content round naming exactly that hash (resolve.md:162-164).
    #[test]
    fn an_update_the_sidecar_lacks_is_requested_by_hash() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xc1, &chain_first_beacon(&initial));

        let resolver = resolver_without_updates(initial.clone());
        let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        let histories = history_under_first_request(&requests, vec![tx.clone()]);
        match next.process_responses(histories).resolve() {
            Ok(ResolverState::ContentRequests(_, hashes)) => assert_eq!(hashes, vec![h2]),
            other => panic!("expected a content round for v2, got {other:?}"),
        }

        let (_result, rounds) =
            drive_answering_content(resolver_without_updates(initial), vec![tx], &HashMap::new());
        assert_eq!(rounds, vec![vec![h2]], "one content round, naming v2");
    }

    /// Sidecar first (resolve.md:163): an update the sidecar holds is never
    /// asked for.
    #[test]
    fn the_sidecar_is_consulted_before_the_caller() {
        let (initial, v2, _v3) = chained_two_updates();
        let tx = confirmed_signal_tx(
            v2.json_document_hash(),
            100,
            1_700_000_000,
            0xc2,
            &chain_first_beacon(&initial),
        );
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_answering_content(resolver, vec![tx], &HashMap::new());
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let result = result.expect("the sidecar's v2 applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// A requested update the caller leaves out of its answer is not
    /// available: MISSING_UPDATE_DATA naming its hash (resolve.md:164).
    #[test]
    fn an_update_answered_not_available_is_missing_update_data() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xc3, &chain_first_beacon(&initial));

        let (result, rounds) =
            drive_answering_content(resolver_without_updates(initial), vec![tx], &HashMap::new());
        assert_eq!(rounds, vec![vec![h2]]);
        let err = result.expect_err("an update not available fails resolution");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData);
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(h2.as_bytes()))
        );
    }

    /// One pass's missing updates are asked for in ONE round, distinct and
    /// sorted by their bytes, whatever order the history lists them in. The
    /// error for an update not available still names the first one the
    /// history announces: the round's order and the error's order are
    /// separate. The history lists the larger hash first, so a resolver that
    /// raised in the round's order would name the smaller one.
    #[test]
    fn missing_updates_are_requested_once_per_pass_in_byte_order() {
        let (initial, v2, v3) = chained_two_updates();
        let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
        let (smaller, larger) = if h2.as_bytes() < h3.as_bytes() {
            (h2, h3)
        } else {
            (h3, h2)
        };
        let beacon = chain_first_beacon(&initial);
        let history = vec![
            confirmed_signal_tx(larger, 100, 1_700_000_000, 0xc4, &beacon),
            confirmed_signal_tx(smaller, 110, 1_700_000_100, 0xc5, &beacon),
            confirmed_signal_tx(larger, 120, 1_700_000_200, 0xc6, &beacon),
        ];

        let (result, rounds) =
            drive_answering_content(resolver_without_updates(initial), history, &HashMap::new());
        assert_eq!(
            rounds.len(),
            1,
            "one content round for the pass: {rounds:?}"
        );
        assert_eq!(
            rounds[0],
            vec![smaller, larger],
            "distinct, ascending by bytes"
        );
        assert!(rounds[0][0].as_bytes() < rounds[0][1].as_bytes());

        let err = result.expect_err("neither update is available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData);
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(larger.as_bytes())),
            "the error names the update the history announces first"
        );
    }

    /// The chain DID's initial document, U1 adding an SMT beacon at
    /// [`ROTATED_BEACON_ADDRESS`] by patch (so the beacon keeps its type once
    /// U1 applies, unlike a [`retype_beacon`]), and U2 constructed against
    /// the post-U1 document.
    fn chained_smt_beacon_addition() -> (crate::identifier::Did, InitialDocument, Update, Update) {
        let (did, initial) = chain_initial_document();
        let vm_id = format!("{}#initialKey", did.encode());
        let u1 = Document::from(initial.clone())
            .construct_signed_update(
                chain_typed_beacon_addition_patch(
                    &did,
                    "SMTBeacon",
                    "smtBeacon",
                    ROTATED_BEACON_ADDRESS,
                ),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                chain_secret_key(),
            )
            .expect("the update adding an SMT beacon constructs");
        let mut after_u1 = initial.clone();
        after_u1
            .apply_update(&u1, &AnnouncingBlock::fixed())
            .expect("the update adding an SMT beacon applies");
        let u2 = Document::from(after_u1)
            .construct_signed_update(
                chain_benign_patch(&vm_id),
                NonZeroU64::new(3).expect("3 is non-zero"),
                &vm_id,
                chain_secret_key(),
            )
            .expect("the second update constructs against the post-U1 document");
        (did, initial, u1, u2)
    }

    /// One pass holds U1, which the sidecar holds and which adds an SMT
    /// beacon, and U2, which the sidecar lacks. Find Beacon Signals builds
    /// every tuple of the pass, retrieving U2 included, before Process Next
    /// Update applies any (did-btcr2/src/operations/resolve.md:43-49 and
    /// :156-163). So the pass asks for U2 first; once U1 has added the SMT
    /// beacon, the next request build requests its address under
    /// `SMTBeacon`, and its empty history leaves U2 to apply. Left
    /// unanswered, U2 fails the pass as `MISSING_UPDATE_DATA` before U1
    /// applies.
    #[test]
    fn a_pass_asks_for_its_missing_update_before_scanning_an_smt_beacon_an_earlier_update_adds() {
        let (_did, initial, u1, u2) = chained_smt_beacon_addition();
        let (h_u1, h_u2) = (u1.json_document_hash(), u2.json_document_hash());
        let beacon = chain_first_beacon(&initial);
        let history = vec![
            confirmed_signal_tx(h_u1, 100, 1_700_000_000, 0xd2, &beacon),
            confirmed_signal_tx(h_u2, 110, 1_700_000_100, 0xd3, &beacon),
        ];
        let options = || ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![u1.clone()], None, None)),
            ..test_options()
        };

        let content = HashMap::from([(h_u2, jcs_bytes(&u2))]);

        let next = match Resolver::new(initial.clone(), options())
            .expect("the options are valid")
            .resolve()
        {
            Ok(ResolverState::Requests(next, requests)) => {
                next.process_responses(history_under_first_request(&requests, history.clone()))
            }
            other => panic!("expected the genesis beacons' request round, got {other:?}"),
        };
        let next = match next.resolve() {
            Ok(ResolverState::ContentRequests(next, hashes)) => {
                assert_eq!(hashes, vec![h_u2], "the pass asks for U2 alone");
                next.process_content(content.clone())
            }
            other => panic!("expected a content round for U2, got {other:?}"),
        };
        match next.resolve() {
            Ok(ResolverState::Requests(_, map)) => {
                let uris: Vec<String> = map[&BeaconType::SparseMerkleTree]
                    .iter()
                    .map(|req| req.uri().to_string())
                    .collect();
                assert_eq!(
                    uris,
                    vec![format!(
                        "{TEST_ESPLORA_URL}/address/{ROTATED_BEACON_ADDRESS}/txs"
                    )],
                    "the SMT beacon U1 adds is requested: {map:?}"
                );
            }
            other => panic!("expected a request round for the SMT beacon U1 adds, got {other:?}"),
        }

        let resolver = Resolver::new(initial.clone(), options()).expect("the options are valid");
        let (result, rounds) = drive_answering_content(resolver, history.clone(), &content);
        assert_eq!(rounds, vec![vec![h_u2]], "the pass asks for U2 alone");
        let result = result.expect("U1 and U2 apply; the SMT beacon U1 adds is scanned and empty");
        assert_eq!(result.document_metadata.version_id.get(), 3);

        let resolver = Resolver::new(initial, options()).expect("the options are valid");
        let (result, rounds) = drive_answering_content(resolver, history, &HashMap::new());
        assert_eq!(rounds, vec![vec![h_u2]], "the pass asks for U2 alone");
        let err = result.expect_err("U2 is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(h_u2.as_bytes()))
        );
    }

    /// An x1 genesis document the chain key can update: one Multikey
    /// verification method, `did:btcr2:_#key-0`, holding the public key of
    /// [`chain_secret_key`], and one Singleton beacon.
    fn x1_genesis_signed_by_the_chain_key() -> serde_json::Value {
        use crate::key::PublicKeyExt as _;
        use secp256k1::Secp256k1;

        let public_key = chain_secret_key().as_inner().public_key(&Secp256k1::new());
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
                "publicKeyMultibase": public_key.to_multikey()
            }],
            "authentication": ["did:btcr2:_#key-0"],
            "assertionMethod": ["did:btcr2:_#key-0"],
            "capabilityInvocation": ["did:btcr2:_#key-0"],
            "capabilityDelegation": ["did:btcr2:_#key-0"],
            "service": [{
                "id": "did:btcr2:_#service-0",
                "serviceEndpoint": format!("bitcoin:{X1_GENESIS_BEACON_ADDRESS}"),
                "type": "SingletonBeacon"
            }]
        })
    }

    /// The beacon address of [`x1_genesis_signed_by_the_chain_key`].
    const X1_GENESIS_BEACON_ADDRESS: &str = "mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF";

    /// The genesis document of [`x1_genesis_signed_by_the_chain_key`], its
    /// DID on regtest, its JCS bytes and their hash (`genesis_bytes`), and a
    /// v2 update signed by its `#key-0` together with a history announcing
    /// that update from its beacon.
    fn x1_genesis_and_one_update() -> (
        crate::identifier::Did,
        Vec<u8>,
        Sha256Hash,
        Update,
        Transaction,
    ) {
        use crate::document::IntermediateDocument;
        use crate::identifier::Network;

        let genesis = x1_genesis_signed_by_the_chain_key();
        let (did, initial) = InitialDocument::from_external_intermediate(
            IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
                .expect("the genesis document is an intermediate document"),
            None,
            Some(Network::Regtest),
        )
        .expect("the genesis document becomes an initial document");
        let genesis_jcs = crate::jcs::canonicalize(&genesis)
            .expect("the genesis document canonicalizes")
            .into_bytes();
        let genesis_bytes = crate::jcs::hash(&genesis).expect("the genesis document hashes");
        let vm_id = format!("{}#key-0", did.encode());
        let update = Document::from(initial)
            .construct_signed_update(
                chain_benign_patch(&vm_id),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                chain_secret_key(),
            )
            .expect("the update constructs against the initial document");
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            100,
            1_700_000_000,
            0xd4,
            X1_GENESIS_BEACON_ADDRESS,
        );
        (did, genesis_jcs, genesis_bytes, update, tx)
    }

    /// The genesis document and an update the sidecar lacks are each asked
    /// for in their own content round, in that order, and the answers of the
    /// first round stay in force through the second
    /// (did-btcr2/src/operations/resolve.md:87 and :163-164).
    #[test]
    fn a_genesis_round_then_an_update_round_resolve_in_one_resolution() {
        let (did, genesis_jcs, genesis_bytes, update, tx) = x1_genesis_and_one_update();
        let h_u = update.json_document_hash();
        assert_eq!(
            sha256_of(&genesis_jcs),
            genesis_bytes,
            "the content store keys the genesis JCS bytes by the DID's genesis_bytes"
        );
        let content = HashMap::from([(genesis_bytes, genesis_jcs), (h_u, jcs_bytes(&update))]);

        let resolver = Document::resolve(&did, test_options()).expect("the options are valid");
        let (result, rounds) = drive_answering_content(resolver, vec![tx], &content);
        assert_eq!(
            rounds,
            vec![vec![genesis_bytes], vec![h_u]],
            "the genesis round, then the update round"
        );
        let result = result.expect("the genesis document and the update both apply");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(result.document.as_ref()["id"], did.encode());
    }

    /// The genesis hash was requested in the first round only, so answering
    /// it again in the update round is a driver error, not a second genesis.
    #[test]
    fn content_for_the_genesis_hash_in_the_update_round_is_unrequested() {
        let (did, genesis_jcs, genesis_bytes, update, tx) = x1_genesis_and_one_update();
        let h_u = update.json_document_hash();

        let resolver = Document::resolve(&did, test_options()).expect("the options are valid");
        let Ok(ResolverState::ContentRequests(next, hashes)) = resolver.resolve() else {
            panic!("expected the genesis content round");
        };
        assert_eq!(hashes, vec![genesis_bytes]);
        let Ok(ResolverState::Requests(next, requests)) = next
            .process_content(HashMap::from([(genesis_bytes, genesis_jcs.clone())]))
            .resolve()
        else {
            panic!("expected the beacon request round after the genesis document");
        };
        let histories = history_under_first_request(&requests, vec![tx]);
        let Ok(ResolverState::ContentRequests(next, hashes)) =
            next.process_responses(histories).resolve()
        else {
            panic!("expected the update content round");
        };
        assert_eq!(hashes, vec![h_u]);

        let err = next
            .process_content(HashMap::from([(genesis_bytes, genesis_jcs)]))
            .resolve()
            .expect_err("the genesis hash is not requested in the update round");
        assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
        let driver = match err.driver_error() {
            Some(driver @ DriverError::UnrequestedContent { hash }) => {
                assert_eq!(*hash, genesis_bytes, "the genesis hash is reported");
                driver
            }
            other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
        };
        assert_eq!(
            err.problem_details()["detail"],
            format!("the driver did not follow the resolver's request protocol: {driver}"),
        );
    }

    /// The regtest x1 DID that commits to `genesis`, with its initial
    /// document, the JCS bytes of `genesis` and their hash (`genesis_bytes`).
    fn x1_over(genesis: &serde_json::Value) -> (crate::identifier::Did, InitialDocument, Vec<u8>) {
        use crate::document::IntermediateDocument;
        use crate::identifier::Network;

        let (did, initial) = InitialDocument::from_external_intermediate(
            IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
                .expect("the genesis document is an intermediate document"),
            None,
            Some(Network::Regtest),
        )
        .expect("the genesis document becomes an initial document");
        let genesis_jcs = crate::jcs::canonicalize(genesis)
            .expect("the genesis document canonicalizes")
            .into_bytes();
        (did, initial, genesis_jcs)
    }

    /// The `genesis_bytes` an x1 DID commits to.
    fn x1_genesis_bytes(did: &crate::identifier::Did) -> Sha256Hash {
        match did.components().id_type() {
            crate::identifier::IdType::External(hash) => hash,
            crate::identifier::IdType::Key(_) => panic!("{did:?} is not an x1 DID"),
        }
    }

    /// Resolve `did` with `options`, answering a genesis content round from
    /// `content`. Any beacon or block round is a test failure: the document
    /// resolved has no beacon, so there is nothing to scan. Returns the
    /// content rounds seen.
    fn resolve_with_no_beacon_round(
        did: &crate::identifier::Did,
        options: ResolutionOptions,
        content: &HashMap<Sha256Hash, Vec<u8>>,
    ) -> (ResolutionResult, Vec<Vec<Sha256Hash>>) {
        let mut rounds = Vec::new();
        let mut state = Document::resolve(did, options)
            .expect("the options are valid")
            .resolve()
            .expect("the first step succeeds");
        loop {
            state = match state {
                ResolverState::Resolved(result) => return (result, rounds),
                ResolverState::ContentRequests(next, hashes) => {
                    let answer = hashes
                        .iter()
                        .filter_map(|hash| content.get(hash).map(|bytes| (*hash, bytes.clone())))
                        .collect();
                    rounds.push(hashes);
                    next.process_content(answer)
                        .resolve()
                        .expect("the content round resolves")
                }
                ResolverState::Requests(_, requests) => {
                    panic!("a document with no beacon asked for a beacon round: {requests:?}")
                }
                ResolverState::BlockRequests(..) => {
                    panic!("a document with no beacon asked for block times")
                }
            };
        }
    }

    /// A genesis document with no beacon service resolves at version 1,
    /// through the sidecar and through content, without a beacon request
    /// round: there is nothing to scan (Find Beacon Signals,
    /// did-btcr2/src/operations/resolve.md:138), and the spec makes `service`
    /// optional (did-btcr2/src/data-structures.md:64-71).
    #[test]
    fn a_genesis_with_no_beacon_resolves_without_a_beacon_round() {
        let mut genesis = x1_genesis_signed_by_the_chain_key();
        genesis["service"] = serde_json::json!([]);
        let (did, _initial, genesis_jcs) = x1_over(&genesis);
        let genesis_bytes = x1_genesis_bytes(&did);
        assert_eq!(sha256_of(&genesis_jcs), genesis_bytes);

        let sidecar_options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(Some(genesis.clone()), vec![], None, None)),
            ..test_options()
        };
        let (from_sidecar, rounds) =
            resolve_with_no_beacon_round(&did, sidecar_options, &HashMap::new());
        assert!(
            rounds.is_empty(),
            "the sidecar holds the genesis: {rounds:?}"
        );

        let content = HashMap::from([(genesis_bytes, genesis_jcs)]);
        let (from_content, rounds) = resolve_with_no_beacon_round(&did, test_options(), &content);
        assert_eq!(rounds, vec![vec![genesis_bytes]], "only the genesis round");

        for (path, result) in [("sidecar", from_sidecar), ("content", from_content)] {
            assert_eq!(result.document_metadata.version_id.get(), 1, "{path}");
            assert_eq!(result.document_metadata.confirmations, 0, "{path}");
            assert!(!result.document_metadata.deactivated, "{path}");
            assert_eq!(result.document.as_ref()["id"], did.encode(), "{path}");
            assert_eq!(result.document.beacons().count(), 0, "{path}");
            assert_eq!(
                result.document.as_ref()["service"],
                serde_json::json!([]),
                "{path}"
            );
        }
    }

    /// Test-suite set `05-x1-no-beacon`: an x1 DID whose genesis document
    /// declares no beacon (`"service": []`) resolves at versionId 1 to the
    /// vector's `didDocument` on every network, from the sidecar
    /// `genesisDocument` and from content, with no beacon round between.
    #[test]
    fn the_no_beacon_vectors_resolve_at_version_one_from_the_sidecar_and_from_content() {
        for vector in [
            "regtest/x1/qghp0w22",
            "mutinynet/x1/q5rlsadq",
            "signet/x1/q83d7crh",
            "testnet4/x1/qnh3j3xa",
        ] {
            let Some(other) =
                crate::test_vectors::read_fixture_json(&format!("{vector}/other.json"))
            else {
                return;
            };
            let input =
                crate::test_vectors::read_fixture_json(&format!("{vector}/resolve/input.json"))
                    .expect("the test-suite is checked out");
            let output =
                crate::test_vectors::read_fixture_json(&format!("{vector}/resolve/output.json"))
                    .expect("the test-suite is checked out");
            assert_eq!(other["scenarioId"], "05-x1-no-beacon", "{vector}");
            let did: crate::identifier::Did = input["did"]
                .as_str()
                .expect("resolve/input.json names the DID")
                .parse()
                .expect("the vector's DID parses");
            let genesis = other["genesisDocument"].clone();
            let genesis_jcs = crate::jcs::canonicalize(&genesis)
                .expect("the genesis document canonicalizes")
                .into_bytes();
            let genesis_bytes = x1_genesis_bytes(&did);
            assert_eq!(sha256_of(&genesis_jcs), genesis_bytes, "{vector}");

            let sidecar_options = ResolutionOptions {
                sidecar_data: Some(SidecarData::new(Some(genesis), vec![], None, None)),
                ..test_options()
            };
            let (from_sidecar, rounds) =
                resolve_with_no_beacon_round(&did, sidecar_options, &HashMap::new());
            assert!(rounds.is_empty(), "{vector}: {rounds:?}");

            let content = HashMap::from([(genesis_bytes, genesis_jcs)]);
            let (from_content, rounds) =
                resolve_with_no_beacon_round(&did, test_options(), &content);
            assert_eq!(rounds, vec![vec![genesis_bytes]], "{vector}");

            for (path, result) in [("sidecar", from_sidecar), ("content", from_content)] {
                assert_eq!(
                    result.document.as_ref(),
                    &output["didDocument"],
                    "{vector} from the {path}"
                );
                let metadata = &result.document_metadata;
                assert_eq!(
                    metadata.version_id.to_string(),
                    output["didDocumentMetadata"]["versionId"],
                    "{vector} from the {path}"
                );
                assert_eq!(
                    metadata.confirmations, output["didDocumentMetadata"]["confirmations"],
                    "{vector} from the {path}"
                );
                assert_eq!(
                    metadata.deactivated, output["didDocumentMetadata"]["deactivated"],
                    "{vector} from the {path}"
                );
                assert_eq!(metadata.version_id.get(), 1, "{vector} from the {path}");
            }
        }
    }

    /// A genesis document with no `capabilityInvocation` entry resolves at
    /// version 1, since the spec makes the property optional
    /// (did-btcr2/src/data-structures.md:64-71). An update announced from
    /// its beacon, signed by the key the document still lists as a
    /// verification method, is INVALID_DID_UPDATE: no capabilityInvocation
    /// entry identifies the proof's verificationMethod
    /// (did-btcr2/src/operations/resolve.md:262).
    #[test]
    fn a_document_with_no_capability_invocation_resolves_and_refuses_an_announced_update() {
        let mut genesis = x1_genesis_signed_by_the_chain_key();
        genesis
            .as_object_mut()
            .expect("an object")
            .remove("capabilityInvocation")
            .expect("the genesis declares capabilityInvocation");
        let (did, initial, _genesis_jcs) = x1_over(&genesis);
        let vm_id = format!("{}#key-0", did.encode());

        let options_with = |updates: Vec<Update>| ResolutionOptions {
            sidecar_data: Some(SidecarData::new(Some(genesis.clone()), updates, None, None)),
            ..test_options()
        };

        // No history: the beacon is scanned and the DID resolves at version 1.
        let resolver =
            Document::resolve(&did, options_with(vec![])).expect("the options are valid");
        let (result, rounds) = drive_answering_content(resolver, vec![], &HashMap::new());
        let result = result.expect("a document with no capabilityInvocation entry resolves");
        assert!(rounds.is_empty());
        assert_eq!(result.document_metadata.version_id.get(), 1);
        assert!(
            result
                .document
                .as_ref()
                .get("capabilityInvocation")
                .is_none()
        );

        // An announced update, signed by hand because construction refuses
        // it, against the initial document so that sourceHash matches.
        let patch = chain_benign_patch(&vm_id);
        let mut target = initial.as_ref().clone();
        json_patch::patch(&mut target, &patch).expect("the benign patch applies");
        let target_hash = crate::jcs::hash(&target).expect("the patched document hashes");
        let update = crate::document::tests::hand_signed_update_with(
            &initial,
            &vm_id,
            &patch,
            target_hash,
            NonZeroU64::new(2).expect("2 is non-zero"),
            &chain_secret_key(),
        );
        let tx = confirmed_signal_tx(
            update.json_document_hash(),
            100,
            1_700_000_000,
            0xd5,
            X1_GENESIS_BEACON_ADDRESS,
        );
        let resolver =
            Document::resolve(&did, options_with(vec![update])).expect("the options are valid");
        let (result, _rounds) = drive_answering_content(resolver, vec![tx], &HashMap::new());
        let err = result.expect_err("no update applies without a capabilityInvocation entry");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert!(
            err.rendered_detail()
                .contains("not present in the capabilityInvocation set"),
            "{err:?}"
        );
    }

    /// The JCS bytes of `update`: what a content store holds under its
    /// `update_hash`.
    fn jcs_bytes(update: &Update) -> Vec<u8> {
        crate::jcs::canonicalize(&update.json)
            .expect("a signed update canonicalizes")
            .into_bytes()
    }

    /// The SHA-256 of `bytes`: the hash a content store keys them under.
    fn sha256_of(bytes: &[u8]) -> Sha256Hash {
        Sha256Hash::from(<[u8; 32]>::from(sha2::Sha256::digest(bytes)))
    }

    /// Resolve over `chained_two_updates`'s initial document with an empty
    /// sidecar and one signal announcing `hash`, answering the content round
    /// with `bytes` under `hash`.
    fn answer_one_signal(
        hash: Sha256Hash,
        bytes: Vec<u8>,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
        let (initial, _v2, _v3) = chained_two_updates();
        let tx = confirmed_signal_tx(
            hash,
            100,
            1_700_000_000,
            0xe1,
            &chain_first_beacon(&initial),
        );
        drive_answering_content(
            resolver_without_updates(initial),
            vec![tx],
            &HashMap::from([(hash, bytes)]),
        )
    }

    /// Answer a signal announcing the SHA-256 of `bytes` with `bytes`, so
    /// the raw hash check passes and what follows is judged, and return the
    /// error.
    pub(crate) fn judged_content_error(bytes: &[u8]) -> (Sha256Hash, Btcr2Error) {
        let hash = sha256_of(bytes);
        let (result, rounds) = answer_one_signal(hash, bytes.to_vec());
        assert_eq!(rounds, vec![vec![hash]]);
        (hash, result.expect_err("the supplied content is refused"))
    }

    /// An `INVALID_DID_UPDATE` whose detail names the requested hash and
    /// contains `phrase`, which only one raise site writes.
    fn assert_invalid_did_update(hash: Sha256Hash, err: &Btcr2Error, phrase: &str) {
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        let detail = err.detail();
        assert!(
            detail.starts_with(&format!("update_hash={}: ", hex::encode(hash.as_bytes()))),
            "the detail names the requested hash: {detail}"
        );
        assert!(detail.contains(phrase), "expected {phrase:?} in: {detail}");
    }

    /// Asserts `err` is the refusal at Apply of the announced update `json`:
    /// the hash that names it, the full parser's reason as the cause, and the
    /// text of both in the rendered detail.
    fn assert_refused_when_applied(json: &serde_json::Value, err: &Btcr2Error, label: &str) {
        let hash = crate::jcs::hash(json).expect("the update hashes");
        assert_invalid_did_update(hash, err, "the update is invalid");
        let parser = Update::from_json_value(json.clone()).expect_err(label);
        // The parser gives a patch over the limit in its detail, any other
        // reason as its source.
        let reason = parser.rendered_detail();
        let reason = reason
            .strip_prefix("the update is invalid: ")
            .unwrap_or(&reason);
        assert_eq!(
            err.rendered_detail(),
            format!(
                "update_hash={}: the update is invalid: {reason}",
                hex::encode(hash.as_bytes())
            ),
            "{label}"
        );
        assert!(std::error::Error::source(err).is_some(), "{label}: {err:?}");
    }

    /// An update the caller supplies resolves exactly as the same update in
    /// the sidecar does.
    #[test]
    fn an_answered_update_resolves_like_a_sidecar_one() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xe2, &chain_first_beacon(&initial));

        let (answered, rounds) = drive_answering_content(
            resolver_without_updates(initial.clone()),
            vec![tx.clone()],
            &HashMap::from([(h2, jcs_bytes(&v2))]),
        );
        assert_eq!(rounds, vec![vec![h2]]);
        let answered = answered.expect("the answered v2 applies");
        assert_eq!(answered.document_metadata.version_id.get(), 2);

        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(None, vec![v2], None, None)),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");
        let (from_sidecar, _) = drive_answering_content(resolver, vec![tx], &HashMap::new());
        let from_sidecar = from_sidecar.expect("the sidecar's v2 applies");
        assert_eq!(answered.document, from_sidecar.document);
        assert_eq!(
            serde_json::to_value(&answered.document_metadata).expect("metadata serializes"),
            serde_json::to_value(&from_sidecar.document_metadata).expect("metadata serializes"),
        );
    }

    /// Bytes whose SHA-256 is not the requested hash are not the content and
    /// are not used (update-data-distribution.md:54): the update is not
    /// available.
    #[test]
    fn content_whose_raw_hash_differs_is_not_used() {
        let (_initial, v2, v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let (result, _rounds) = answer_one_signal(h2, jcs_bytes(&v3));
        let err = result.expect_err("another update's bytes are not v2");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(h2.as_bytes()))
        );
    }

    /// The raw hash is checked before the size: an oversized blob that is
    /// not the content is not available, not a resource limit.
    #[test]
    fn an_oversized_answer_that_is_not_the_content_is_not_available() {
        let (_initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let (result, _rounds) = answer_one_signal(h2, vec![b' '; MAX_DOCUMENT_BYTES + 1]);
        let err = result.expect_err("the blob is not v2");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
    }

    /// The content itself past the document bound is refused before it is
    /// parsed, as a limit of this resolver, keeping the breach as its cause.
    #[test]
    fn an_answered_update_over_the_document_bound_is_resource_limit_exceeded() {
        let bytes = vec![b' '; MAX_DOCUMENT_BYTES + 1];
        let (hash, err) = judged_content_error(&bytes);
        assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "update_hash={}: the supplied content is {} bytes; this resolver accepts at most {MAX_DOCUMENT_BYTES}",
                hex::encode(hash.as_bytes()),
                MAX_DOCUMENT_BYTES + 1
            )
        );
        let breach = crate::error::assert_keeps_cause::<LimitBreach>(&err);
        assert_eq!(
            *breach,
            LimitBreach::Size {
                limit: MAX_DOCUMENT_BYTES
            }
        );
    }

    /// Supplied content that is not JSON cannot have the signal's JSON
    /// Document Hash (resolve.md:166), and the fault is in the update.
    #[test]
    fn an_answered_update_that_is_not_json_is_invalid_did_update() {
        let (hash, err) = judged_content_error(b"not json");
        assert_invalid_did_update(hash, &err, "is not JSON");
    }

    /// A repeated member name is named at its pointer before the parse keeps
    /// only the last value.
    #[test]
    fn an_answered_update_repeating_a_member_name_is_invalid_did_update() {
        let (hash, err) = judged_content_error(br#"{"a":1,"a":2}"#);
        assert_invalid_did_update(hash, &err, "more than once");
        assert!(err.detail().contains("`/a`"), "names the pointer: {err:?}");
    }

    /// A number no IEEE 754 double holds exactly is not I-JSON. The integer
    /// fits a `u64`, so it is refused the same way with or without
    /// serde_json's `arbitrary_precision`.
    #[test]
    fn an_answered_update_that_is_not_i_json_is_invalid_did_update() {
        let (hash, err) = judged_content_error(br#"{"a":9007199254740993}"#);
        assert_invalid_did_update(hash, &err, "is not I-JSON");
    }

    /// Content that is JSON, I-JSON and has the announced JSON Document Hash
    /// but is not a JSON object is refused as such (resolve.md:165). Bytes
    /// that are also not I-JSON report that first: the numbers and the hash
    /// are checked before the update is parsed, and both are
    /// `INVALID_DID_UPDATE`.
    #[test]
    fn an_answered_update_that_is_not_a_json_object_is_invalid_did_update() {
        let (hash, err) = judged_content_error(b"[1]");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert!(
            matches!(
                crate::update::update_cause(&err),
                crate::update::Error::NotAnObject
            ),
            "{err:?}"
        );
        assert_eq!(
            err.rendered_detail(),
            format!(
                "update_hash={}: the update is invalid: the update is not a JSON object",
                hex::encode(hash.as_bytes())
            )
        );

        let (hash, err) = judged_content_error(b"[9007199254740993]");
        assert_invalid_did_update(hash, &err, "is not I-JSON");
    }

    /// `update` with one member the resolver reads only at Apply malformed, a
    /// named row per fault, each label starting with its member. The full parser
    /// refuses every row.
    fn with_each_apply_member_malformed(update: &Update) -> Vec<(&'static str, serde_json::Value)> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let operation = serde_json::json!({"op": "test", "path": "/id", "value": 1});
        let too_many = vec![operation; crate::limits::MAX_PATCH_OPERATIONS + 1];
        let short_hash = URL_SAFE_NO_PAD.encode([0x5a; 31]);
        let mut unsigned_proof = update.json["proof"].clone();
        unsigned_proof
            .as_object_mut()
            .expect("a proof is an object")
            .remove("proofValue")
            .expect("a signed update's proof has a proofValue");
        [
            ("sourceHash", "sourceHash", serde_json::json!("not a hash=")),
            ("targetHash", "targetHash", serde_json::json!(7)),
            ("proof", "proof", serde_json::json!({})),
            ("patch", "patch", serde_json::json!({"op": "remove"})),
            ("patch over the limit", "patch", serde_json::json!(too_many)),
            (
                "sourceHash not a string",
                "sourceHash",
                serde_json::json!(7),
            ),
            (
                "targetHash of 31 bytes",
                "targetHash",
                serde_json::json!(short_hash),
            ),
            ("proof without proofValue", "proof", unsigned_proof),
            (
                "patch with an array-form operation",
                "patch",
                serde_json::json!([["remove", "/service/0"]]),
            ),
        ]
        .into_iter()
        .map(|(label, member, malformed)| {
            let mut json = update.json.clone();
            json[member] = malformed;
            Update::from_json_value(json.clone())
                .expect_err("the full parser refuses the malformed member");
            (label, json)
        })
        .collect()
    }

    /// `json`'s JSON Document Hash and the JCS bytes a content store holds
    /// under it.
    fn as_content(json: &serde_json::Value) -> (Sha256Hash, Vec<u8>) {
        let bytes = crate::jcs::canonicalize(json)
            .expect("the update canonicalizes")
            .into_bytes();
        (sha256_of(&bytes), bytes)
    }

    /// Where a resolution finds an update: both origins behave alike.
    #[derive(Clone, Copy, Debug)]
    enum Origin {
        Sidecar,
        Content,
    }

    /// Resolve `initial` under `options` with one confirmed signal of a
    /// Singleton beacon per `(beacon index, update, block height)`, each in
    /// its own block. The sidecar holds every update except the last, which
    /// comes from `origin`; one from content is asked for alone, in one round.
    /// Returns the result and the heights of the blocks requested; a block's
    /// mediantime is `1_700_000_000` plus its height.
    fn resolve_with_last_update_from(
        origin: Origin,
        initial: &InitialDocument,
        options: ResolutionOptions,
        signals: &[(usize, &serde_json::Value, u32)],
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<u32>) {
        let mut updates: Vec<&serde_json::Value> =
            signals.iter().map(|(_, json, _)| *json).collect();
        let mut content = HashMap::new();
        let mut expected_rounds = Vec::new();
        if let Origin::Content = origin {
            let (hash, bytes) = as_content(updates.pop().expect("a last update"));
            content.insert(hash, bytes);
            expected_rounds.push(vec![hash]);
        }
        let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
            .expect("the sidecar parses");
        let options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..options
        };
        let resolver = Resolver::new(initial.clone(), options).expect("the options are valid");

        let addresses = chain_beacon_addresses(initial);
        let mut histories: HashMap<String, Vec<Transaction>> = HashMap::new();
        let mut heights = HashMap::new();
        for (seed, &(index, json, height)) in (0x40u8..).zip(signals) {
            let tx = confirmed_signal_tx_in_block(
                as_content(json).0,
                height,
                1_700_000_000 + i64::from(height),
                &format!("{seed:02x}").repeat(32),
                seed,
                &addresses[index],
            );
            heights.insert(block_hash_of(seed), height);
            histories
                .entry(addresses[index].clone())
                .or_default()
                .push(tx);
        }
        let mut requested = Vec::new();
        let (result, rounds) = drive_histories_answering(resolver, histories, &content, |block| {
            let height = heights[&block];
            requested.push(height);
            ts(1_700_000_000 + i64::from(height))
        });
        assert_eq!(rounds, expected_rounds, "{origin:?}: the content rounds");
        requested.sort_unstable();
        (result, requested)
    }

    /// `with` is the same resolution as `without`: document and metadata.
    fn assert_same_resolution(with: &ResolutionResult, without: &ResolutionResult, label: &str) {
        assert_eq!(with.document, without.document, "{label}");
        assert_eq!(
            serde_json::to_value(&with.document_metadata).expect("metadata serializes"),
            serde_json::to_value(&without.document_metadata).expect("metadata serializes"),
            "{label}"
        );
    }

    /// An update whose `sourceHash` or `targetHash` is not base64url without
    /// padding (an `=`, a symbol outside the alphabet, or pad bits that change
    /// no byte: did-btcr2/src/data-structures.md:14-15) is INVALID_DID_UPDATE
    /// when it is applied (resolve.md:230-242), from the sidecar and from
    /// content, and has no effect in the sidecar when no signal announces it
    /// (resolve.md:64).
    #[test]
    fn non_canonical_hashes_of_an_update_matter_only_when_applied() {
        let (initial, v2, v3) = chained_two_updates();
        let changed = |update: &Update| {
            let mut rows = Vec::new();
            for member in ["sourceHash", "targetHash"] {
                let text = update.json[member].as_str().expect("a hash text");
                for (form, text) in non_canonical_base64url(text) {
                    let label = format!("{member} with {form}");
                    let mut json = update.json.clone();
                    json[member] = text.into();
                    Update::from_json_value(json.clone()).expect_err(&label);
                    rows.push((label, json));
                }
            }
            assert_eq!(rows.len(), 6);
            rows
        };

        for (label, json) in changed(&v2) {
            for origin in [Origin::Sidecar, Origin::Content] {
                let (result, _) = resolve_with_last_update_from(
                    origin,
                    &initial,
                    test_options(),
                    &[(0, &json, 100)],
                );
                let err = result.expect_err(&label);
                assert_refused_when_applied(&json, &err, &format!("{label}, {origin:?}"));
            }
        }

        let resolve = |updates: serde_json::Value| {
            let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
                .expect("the sidecar parses");
            resolve_with_announced(&initial, sidecar, v2.json_document_hash())
                .expect("the announced v2 applies")
        };
        let without = resolve(serde_json::json!([v2.json]));
        assert_eq!(without.document_metadata.version_id.get(), 2);
        for (label, json) in changed(&v3) {
            let with = resolve(serde_json::json!([json, v2.json]));
            assert_same_resolution(&with, &without, &label);
        }
    }

    /// A fetched update at the next version whose `sourceHash`, `targetHash`,
    /// proof or patch is malformed is INVALID_DID_UPDATE with the update's hash
    /// in the detail and the full parser's reason as the cause
    /// (did-btcr2/src/operations/resolve.md:230-242).
    #[test]
    fn a_fetched_update_is_judged_member_by_member_when_applied() {
        let (_initial, v2, _v3) = chained_two_updates();
        for (label, json) in with_each_apply_member_malformed(&v2) {
            let (_hash, err) = judged_content_error(&as_content(&json).1);
            assert_refused_when_applied(&json, &err, label);
        }
    }

    /// A sidecar update whose `sourceHash`, `targetHash`, proof or patch is
    /// malformed has no effect when no signal announces it
    /// (did-btcr2/src/operations/resolve.md:64): the DID resolves as without
    /// the entry.
    #[test]
    fn an_unannounced_update_with_a_malformed_member_has_no_effect() {
        let (initial, v2, v3) = chained_two_updates();
        let resolve = |updates: serde_json::Value| {
            let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
                .expect("the sidecar parses");
            let (result, rounds) = drive_beacon_signals(
                initial.clone(),
                Some(sidecar),
                &[],
                &[(0, v2.json_document_hash(), 100)],
                &HashMap::new(),
            );
            assert!(rounds.is_empty(), "{rounds:?}");
            result.expect("the announced v2 applies")
        };
        let without = resolve(serde_json::json!([v2.json]));
        assert_eq!(without.document_metadata.version_id.get(), 2);
        for (label, json) in with_each_apply_member_malformed(&v3) {
            let with = resolve(serde_json::json!([json, v2.json]));
            assert_same_resolution(&with, &without, label);
        }
    }

    /// Sidecar `updates` entries that are not updates a signal can announce:
    /// not a JSON object, no readable `targetVersionId`, or an integer no
    /// double holds. Each comes with the text its refusal's cause contains.
    fn entries_refused_at_the_match(update: &Update) -> Vec<(serde_json::Value, &'static str)> {
        let mut inexact = update.json.clone();
        inexact["patch"][0]["value"] = serde_json::json!(9_007_199_254_740_993u64);
        let mut text_version = update.json.clone();
        text_version["targetVersionId"] = serde_json::json!("2");
        vec![
            (serde_json::json!(1), "the update is not a JSON object"),
            (serde_json::json!(null), "the update is not a JSON object"),
            (serde_json::json!("x"), "the update is not a JSON object"),
            (serde_json::json!({}), "a member of the update is missing"),
            (text_version, "a member of the update is missing"),
            (inexact, "the integer 9007199254740993"),
        ]
    }

    /// A sidecar `updates` entry that is not an update has no effect when no
    /// signal announces it (did-btcr2/src/operations/resolve.md:64): the
    /// sidecar parses and the DID resolves as without the entry.
    #[test]
    fn an_unannounced_malformed_update_has_no_effect() {
        let (initial, v2, v3) = chained_two_updates();
        let resolve = |updates: serde_json::Value| {
            let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
                .expect("the sidecar parses");
            resolve_with_announced(&initial, sidecar, v2.json_document_hash())
                .expect("the announced v2 applies")
        };
        let without = resolve(serde_json::json!([v2.json]));
        assert_eq!(without.document_metadata.version_id.get(), 2);
        for (entry, _) in entries_refused_at_the_match(&v3) {
            let with = resolve(serde_json::json!([entry, v2.json]));
            assert_same_resolution(&with, &without, &entry.to_string());
        }
    }

    /// The same entry announced by a signal is INVALID_DID_UPDATE at the match
    /// (did-btcr2/src/operations/resolve.md:165), with the hash in the detail
    /// and the parser's reason as the cause. An object that is not one, and a
    /// `targetVersionId` that does not read, give the detail the same content
    /// gives when it is fetched.
    #[test]
    fn an_announced_malformed_update_is_invalid_did_update() {
        let (initial, v2, _v3) = chained_two_updates();
        for (entry, cause) in entries_refused_at_the_match(&v2) {
            let hash = crate::jcs::hash(&entry).expect("the entry hashes");
            let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": [entry] }))
                .expect("the sidecar parses");
            let err = resolve_with_announced(&initial, sidecar, hash)
                .expect_err("the announced entry is not an update");
            assert_invalid_did_update(hash, &err, "the update is invalid");
            let rendered = err.rendered_detail();
            assert!(rendered.contains(cause), "{entry}: {rendered}");
            if !rendered.contains("9007199254740993") {
                let (fetched_hash, fetched) = judged_content_error(&as_content(&entry).1);
                assert_eq!(fetched_hash, hash, "{entry}");
                assert_eq!(rendered, fetched.rendered_detail(), "{entry}");
            }
        }
    }

    /// `2` and `2.0`, and 2^53 and 2^53 + 1, have one canonical form, so a
    /// usable update and a refused entry can share a JSON Document Hash. The
    /// usable one is found, whatever their order in the sidecar.
    #[test]
    fn a_usable_update_wins_a_hash_shared_with_a_refused_one() {
        let (initial, v2, _v3) = chained_two_updates();
        let hash = v2.json_document_hash();
        let mut fraction = v2.json.clone();
        fraction["targetVersionId"] = serde_json::json!(2.0);
        assert_eq!(crate::jcs::hash(&fraction).expect("it hashes"), hash);
        let resolve = |updates: serde_json::Value| {
            let sidecar = SidecarData::from_json_value(serde_json::json!({ "updates": updates }))
                .expect("the sidecar parses");
            resolve_with_announced(&initial, sidecar, hash)
        };
        for updates in [
            serde_json::json!([v2.json, fraction]),
            serde_json::json!([fraction, v2.json]),
        ] {
            let result = resolve(updates).expect("the usable update applies");
            assert_eq!(result.document_metadata.version_id.get(), 2);
        }
        // Alone, each spelling of the shared form is refused the same way.
        let mut marked = v2.json.clone();
        marked["targetVersionId"] = serde_json::json!("@@");
        for spelling in ["2.0", "2e0", "0.2e1"] {
            let entry = marked.to_string().replace(r#""@@""#, spelling);
            let sidecar = SidecarData::from_json_str(&format!(r#"{{"updates":[{entry}]}}"#))
                .expect("the sidecar parses");
            let err = resolve_with_announced(&initial, sidecar, hash).expect_err(spelling);
            assert_invalid_did_update(hash, &err, "the update is invalid");
            let rendered = err.rendered_detail();
            assert!(
                rendered.contains("a member of the update is missing or malformed"),
                "{spelling}: {rendered}"
            );
        }
    }

    /// The same sidecar update announced at the next version is
    /// INVALID_DID_UPDATE when it is applied, with the update's hash in the
    /// detail and the full parser's reason as the cause, exactly as the same
    /// update fetched by its hash is. An operation that is not an object keeps
    /// its [`crate::PatchShapeError`] as the source, and a patch over the limit
    /// its operation count in the detail.
    #[test]
    fn an_announced_update_with_a_malformed_member_is_invalid_did_update_when_applied() {
        let (initial, v2, _v3) = chained_two_updates();
        for (label, json) in with_each_apply_member_malformed(&v2) {
            let (hash, bytes) = as_content(&json);
            let sidecar =
                SidecarData::from_json_value(serde_json::json!({ "updates": [json.clone()] }))
                    .expect("the sidecar parses");
            let (result, rounds) = drive_beacon_signals(
                initial.clone(),
                Some(sidecar),
                &[],
                &[(0, hash, 100)],
                &HashMap::new(),
            );
            assert!(rounds.is_empty(), "{label}: {rounds:?}");
            let err = result.expect_err("the malformed update is the next version");
            assert_refused_when_applied(&json, &err, label);
            if label == "patch over the limit" {
                let rendered = err.rendered_detail();
                assert!(
                    rendered.ends_with("has 1001 operations; the limit is 1000"),
                    "{rendered}"
                );
            }
            if label == "patch with an array-form operation" {
                assert_eq!(
                    std::error::Error::source(&err)
                        .and_then(|source| source.downcast_ref::<crate::PatchShapeError>()),
                    Some(&crate::PatchShapeError::OperationNotObject { index: 0 }),
                    "{err:?}"
                );
            }
            let (_hash, fetched) = judged_content_error(&bytes);
            assert_eq!(err.rendered_detail(), fetched.rendered_detail(), "{label}");
        }
    }

    /// Run `check` on every malformed form of `update`
    /// ([`with_each_apply_member_malformed`]), once from the sidecar and once
    /// from content, with a label naming both.
    fn for_each_malformed_form(
        update: &Update,
        mut check: impl FnMut(&str, Origin, &serde_json::Value),
    ) {
        let mut checked = 0;
        for (fault, json) in with_each_apply_member_malformed(update) {
            for origin in [Origin::Sidecar, Origin::Content] {
                check(&format!("{fault}, {origin:?}"), origin, &json);
                checked += 1;
            }
        }
        assert_eq!(checked, 9 * 2, "nine faults over four members, two origins");
    }

    /// The next version (resolve.md:230-242): a malformed `sourceHash`,
    /// `targetHash`, proof or patch is INVALID_DID_UPDATE. The tests below
    /// place the same updates at every other step of the walk, where the fault
    /// is never reached.
    #[test]
    fn a_malformed_update_fails_only_the_step_that_uses_it() {
        let (initial, v2, v3) = chained_two_updates();
        for_each_malformed_form(&v2, |label, origin, json| {
            let signals = [(0, json, 100)];
            let (result, _) =
                resolve_with_last_update_from(origin, &initial, test_options(), &signals);
            let err = result.expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
        });
        for_each_malformed_form(&v3, |label, origin, json| {
            let signals = [(0, &v2.json, 100), (0, json, 110)];
            let (result, _) =
                resolve_with_last_update_from(origin, &initial, test_options(), &signals);
            let err = result.expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
        });
    }

    /// Announced by a beacon an earlier update removed (resolve.md:196), the
    /// update is ignored: the DID resolves as without it. Announced by a
    /// beacon the document still declares, the same update is refused.
    #[test]
    fn a_malformed_update_of_a_removed_beacon_is_ignored() {
        let (initial, removal, v3) = chained_removal_then_one_more();
        let resolve = |origin, signals: &[(usize, &serde_json::Value, u32)]| {
            resolve_with_last_update_from(origin, &initial, test_options(), signals).0
        };
        let without = resolve(Origin::Sidecar, &[(1, &removal.json, 100)])
            .expect("the removal applies on its own");
        assert_eq!(without.document_metadata.version_id.get(), 2);
        for_each_malformed_form(&v3, |label, origin, json| {
            let ignored = resolve(origin, &[(1, &removal.json, 100), (0, json, 110)])
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_same_resolution(&ignored, &without, label);
            let err = resolve(origin, &[(1, &removal.json, 100), (1, json, 110)]).expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
        });
    }

    /// Announced for a version past the deactivated one (resolve.md:190), the
    /// update is dropped like any other, and the DID resolves deactivated.
    #[test]
    fn a_malformed_update_past_a_deactivation_is_dropped() {
        let (_initial, _v2, v3) = chained_two_updates();
        for_each_malformed_form(&v3, |label, origin, json| {
            let result = resolve_deactivation_then(origin, json)
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert!(result.document_metadata.deactivated, "{label}");
            assert_eq!(result.document_metadata.version_id.get(), 2, "{label}");
        });
    }

    /// Announced in a block after `versionTime` (resolve.md:197-201), the
    /// update is not applied, so the DID resolves at the version before it.
    /// Its block's mediantime is asked for: the comparison needs it. The
    /// specification goes on with the later history after step 6; this
    /// resolver stops there (see the `versionTime` gate in `apply_signals`).
    #[test]
    fn a_malformed_update_after_version_time_is_not_applied() {
        let (initial, v2, v3) = chained_two_updates();
        let options = || ResolutionOptions {
            version_time: Some(version_time_at(1_700_000_100)),
            ..test_options()
        };
        let (without, _) = resolve_with_last_update_from(
            Origin::Sidecar,
            &initial,
            options(),
            &[(0, &v2.json, 100)],
        );
        let without = without.expect("v2 is announced at versionTime");
        assert_eq!(without.document_metadata.version_id.get(), 2);
        for_each_malformed_form(&v3, |label, origin, json| {
            let signals = [(0, &v2.json, 100), (0, json, 110)];
            let (result, blocks) =
                resolve_with_last_update_from(origin, &initial, options(), &signals);
            let result = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_same_resolution(&result, &without, label);
            assert_eq!(blocks, [100, 110], "{label}: the blocks asked for");
        });
    }

    /// Announced for a version after the requested `versionId`
    /// (resolve.md:186-189), the update is not applied and the DID resolves at
    /// the requested version. The specification goes on with the later history
    /// after step 1; this resolver stops there (see `at_requested_version`).
    #[test]
    fn a_malformed_update_after_the_requested_version_id_is_not_applied() {
        let (initial, v2, v3) = chained_two_updates();
        let options = || ResolutionOptions {
            version_id: Some(requested_version(2)),
            ..test_options()
        };
        let (without, _) = resolve_with_last_update_from(
            Origin::Sidecar,
            &initial,
            options(),
            &[(0, &v2.json, 100)],
        );
        let without = without.expect("the history reaches version 2");
        assert_eq!(without.document_metadata.version_id.get(), 2);
        for_each_malformed_form(&v3, |label, origin, json| {
            let signals = [(0, &v2.json, 100), (0, json, 110)];
            let (result, _) = resolve_with_last_update_from(origin, &initial, options(), &signals);
            let result = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_same_resolution(&result, &without, label);
        });
    }

    /// A copy of an update already applied goes to Confirm Duplicate Update
    /// (resolve.md:221-227), which compares the updates without their proofs:
    /// a changed `sourceHash`, `targetHash` or patch is LATE_PUBLISHING, and a
    /// copy whose only fault is its proof is a true duplicate with no effect.
    #[test]
    fn a_malformed_copy_of_an_applied_update_is_judged_as_a_duplicate() {
        let (initial, v2, _v3) = chained_two_updates();
        let resolve = |origin, signals: &[(usize, &serde_json::Value, u32)]| {
            resolve_with_last_update_from(origin, &initial, test_options(), signals).0
        };
        let without = resolve(Origin::Sidecar, &[(0, &v2.json, 100)]).expect("v2 applies");
        let mut true_duplicates = 0;
        for_each_malformed_form(&v2, |label, origin, json| {
            let result = resolve(origin, &[(0, &v2.json, 100), (0, json, 110)]);
            if label.starts_with("proof") {
                let result = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
                assert_same_resolution(&result, &without, label);
                true_duplicates += 1;
            } else {
                let err = result.expect_err(label);
                assert_eq!(err.code(), ErrorCode::LatePublishing, "{label}: {err:?}");
            }
        });
        assert_eq!(true_duplicates, 2 * 2, "two proof faults, two origins");
    }

    /// Announced with a version missing before it (resolve.md:217-218), the
    /// update is LATE_PUBLISHING.
    #[test]
    fn a_malformed_update_after_a_version_gap_is_late_publishing() {
        let (initial, _v2, v3) = chained_two_updates();
        for_each_malformed_form(&v3, |label, origin, json| {
            let signals = [(0, json, 100)];
            let (result, _) =
                resolve_with_last_update_from(origin, &initial, test_options(), &signals);
            let err = result.expect_err(label);
            assert_eq!(err.code(), ErrorCode::LatePublishing, "{label}: {err:?}");
        });
    }

    /// A `targetVersionId` of 1 is INVALID_DID_UPDATE for being less than 2
    /// (resolve.md:225), whichever other member is malformed.
    #[test]
    fn a_malformed_update_for_version_1_is_refused_for_its_version() {
        let (initial, v2, _v3) = chained_two_updates();
        let mut version_1 = v2.json.clone();
        version_1["targetVersionId"] = serde_json::json!(1);
        let version_1 = Update::from_json_value(version_1).expect("the members read");
        for_each_malformed_form(&version_1, |label, origin, json| {
            let signals = [(0, json, 100)];
            let (result, _) =
                resolve_with_last_update_from(origin, &initial, test_options(), &signals);
            let err = result.expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
            assert!(
                err.detail().contains("must be at least 2"),
                "{label}: {err:?}"
            );
        });
    }

    /// A fetched update whose `targetVersionId` does not read cannot be placed
    /// among the tuples (resolve.md:195), so it is INVALID_DID_UPDATE at the
    /// match, even announced by a beacon the document no longer declares.
    #[test]
    fn an_unreadable_target_version_id_is_refused_at_the_match() {
        let (initial, removal, v3) = chained_removal_then_one_more();
        let mut rows = Vec::new();
        for value in [
            serde_json::json!("3"),
            serde_json::json!(0),
            serde_json::json!(-3),
            serde_json::Value::Null,
        ] {
            let mut json = v3.json.clone();
            json["targetVersionId"] = value;
            rows.push(json);
        }
        let mut missing = v3.json.clone();
        missing
            .as_object_mut()
            .expect("an object")
            .remove("targetVersionId");
        rows.push(missing);
        for json in rows {
            let (hash, bytes) = as_content(&json);
            let sidecar = SidecarData::new(None, vec![removal.clone()], None, None);
            let (result, _rounds) = drive_beacon_signals(
                initial.clone(),
                Some(sidecar),
                &[],
                &[(1, removal.json_document_hash(), 100), (0, hash, 110)],
                &HashMap::from([(hash, bytes)]),
            );
            let err = result.expect_err("the update has no place in the history");
            assert_invalid_did_update(hash, &err, "the update is invalid");
            assert!(std::error::Error::source(&err).is_some(), "{err:?}");
        }

        // `2.0` has the canonical form `2`, so text holding it never has the
        // announced JSON Document Hash.
        let (_initial, v2, _v3) = chained_two_updates();
        let text = String::from_utf8(jcs_bytes(&v2)).expect("JCS is UTF-8");
        let fraction = text.replace(r#""targetVersionId":2"#, r#""targetVersionId":2.0"#);
        assert_ne!(text, fraction);
        let (hash, err) = judged_content_error(fraction.as_bytes());
        assert_invalid_did_update(hash, &err, "the JSON Document Hash");
    }

    /// The proof of a malformed update is not compared with its block's
    /// mediantime, so its `expires` asks for no block. A `versionTime` still
    /// does: the walk compares the block with it before the update would be
    /// applied (resolve.md:197-206), and an update announced after it is not
    /// judged.
    #[test]
    fn a_malformed_update_asks_for_no_block_time_unless_version_time_is_set() {
        let (initial, update, _tx) = update_with_expires();
        assert!(update.proof.inner.expires.is_some());
        for (label, json) in with_each_apply_member_malformed(&update) {
            let (hash, bytes) = as_content(&json);
            let content = HashMap::from([(hash, bytes)]);
            // The driver panics on a block request.
            let (result, _rounds) =
                drive_beacon_signals(initial.clone(), None, &[], &[(0, hash, 100)], &content);
            let err = result.expect_err("the malformed update is the next version");
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");

            let resolve_with_mediantime = |mediantime: i64| {
                let options = ResolutionOptions {
                    version_time: Some(version_time_at(HEADER_TIME)),
                    ..test_options()
                };
                let resolver =
                    Resolver::new(initial.clone(), options).expect("the options are valid");
                let ResolverState::Requests(next, requests) =
                    resolver.resolve().expect("the beacons are scanned")
                else {
                    panic!("expected the first beacon round");
                };
                let tx = confirmed_signal_tx(
                    hash,
                    100,
                    HEADER_TIME,
                    0xd1,
                    &chain_first_beacon(&initial),
                );
                let histories = history_under_first_request(&requests, vec![tx]);
                let Ok(ResolverState::ContentRequests(next, _)) =
                    next.process_responses(histories).resolve()
                else {
                    panic!("expected a content round for the update");
                };
                let Ok(ResolverState::BlockRequests(next, _)) =
                    next.process_content(content.clone()).resolve()
                else {
                    panic!("{label}: expected a block request under versionTime");
                };
                let mediantimes = HashMap::from([(block_hash_of(0x00), ts(mediantime))]);
                drive_after_block_times(next.process_block_times(mediantimes))
            };
            let result = resolve_with_mediantime(HEADER_TIME + 1)
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_eq!(result.document_metadata.version_id.get(), 1, "{label}");
            let err = resolve_with_mediantime(HEADER_TIME)
                .expect_err("announced in time, the update is applied");
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
        }
    }

    /// The update's own JSON, pretty-printed: the raw hash matches the bytes,
    /// but their JSON Document Hash is v2's, not the announced hash.
    #[test]
    fn an_answered_update_not_in_jcs_form_is_invalid_did_update() {
        let (_initial, v2, _v3) = chained_two_updates();
        let pretty = serde_json::to_vec_pretty(&v2.json).expect("the update serializes");
        let (hash, err) = judged_content_error(&pretty);
        assert_invalid_did_update(hash, &err, "JSON Document Hash of the supplied content");
        assert!(
            err.detail()
                .ends_with(&hex::encode(v2.json_document_hash().as_bytes())),
            "names the JSON Document Hash: {err:?}"
        );
    }

    /// Content whose hashes both match but which is not a BTCR2 Signed Update
    /// is judged like any update (resolve.md:253).
    #[test]
    fn an_answered_document_that_is_not_a_signed_update_is_invalid_did_update() {
        let (_hash, err) = judged_content_error(br#"{"a":1}"#);
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    }

    /// Drive a resolver to its terminal state, serving each requested
    /// address the history `histories` holds for it (an address it lacks is
    /// an empty history) and answering every content round from `content`
    /// (only the requested hashes). Returns the content rounds seen. A block
    /// request is a test failure.
    fn drive_histories_answering_content(
        resolver: Resolver,
        histories: HashMap<String, Vec<Transaction>>,
        content: &HashMap<Sha256Hash, Vec<u8>>,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
        drive_histories_answering(resolver, histories, content, |block| {
            panic!(
                "unexpected request for block {block}: no update in this test carries proof.expires"
            )
        })
    }

    /// [`drive_histories_answering_content`], answering each requested block
    /// with `mediantime` of its hash.
    fn drive_histories_answering(
        resolver: Resolver,
        mut histories: HashMap<String, Vec<Transaction>>,
        content: &HashMap<Sha256Hash, Vec<u8>>,
        mut mediantime: impl FnMut(BlockHash) -> DateTime<Utc>,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
        let mut rounds = Vec::new();
        let mut state = match resolver.resolve() {
            Ok(state) => state,
            Err(e) => return (Err(e), rounds),
        };
        loop {
            let next = match state {
                ResolverState::Resolved(result) => return (Ok(result), rounds),
                ResolverState::Requests(next, requests) => {
                    let served = requests
                        .values()
                        .flatten()
                        .map(|req| {
                            let address = address_from_txs_uri(req.uri()).to_string();
                            let txs = histories.remove(&address).unwrap_or_default();
                            (address, txs)
                        })
                        .collect();
                    next.process_responses(served)
                }
                ResolverState::ContentRequests(next, hashes) => {
                    let answer = hashes
                        .iter()
                        .filter_map(|hash| content.get(hash).map(|bytes| (*hash, bytes.clone())))
                        .collect();
                    rounds.push(hashes);
                    next.process_content(answer)
                }
                ResolverState::BlockRequests(next, requests) => {
                    let answers = requests
                        .iter()
                        .map(|req| {
                            let block = block_hash_from_block_uri(req.uri())
                                .parse()
                                .expect("the request path carries a block hash");
                            (block, mediantime(block))
                        })
                        .collect();
                    state = match next.process_block_times(answers).resolve() {
                        Ok(state) => state,
                        Err(e) => return (Err(e), rounds),
                    };
                    continue;
                }
            };
            state = match next.resolve() {
                Ok(state) => state,
                Err(e) => return (Err(e), rounds),
            };
        }
    }

    /// An answered update joins the lookup table: v2 is announced from a
    /// genesis beacon and again from the beacon v2 adds, and only the first
    /// pass asks for it.
    #[test]
    fn answered_content_is_not_requested_twice() {
        let (initial, update_v2, _update_v3, _update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let h2 = update_v2.json_document_hash();
        let histories = HashMap::from([
            (
                addresses[0].clone(),
                vec![confirmed_signal_tx(
                    h2,
                    200,
                    1_700_000_000,
                    0xe3,
                    &addresses[0],
                )],
            ),
            (
                ROTATED_BEACON_ADDRESS.to_string(),
                vec![confirmed_signal_tx(
                    h2,
                    250,
                    1_700_000_050,
                    0xe4,
                    ROTATED_BEACON_ADDRESS,
                )],
            ),
        ]);

        let (result, rounds) = drive_histories_answering_content(
            resolver_without_updates(initial),
            histories,
            &HashMap::from([(h2, jcs_bytes(&update_v2))]),
        );
        let result = result.expect("v2 applies and its repeat is a duplicate");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(
            rounds,
            vec![vec![h2]],
            "the added beacon's pass finds v2 in the table and asks for nothing"
        );
    }

    /// v2 (from a genesis beacon) adds a beacon, so v4 (also from a genesis
    /// beacon) is parked while the added beacon is scanned. That beacon
    /// announces v3, which the sidecar lacks: the content round arrives with
    /// v4 parked, and once v3 is answered both apply in order.
    #[test]
    fn a_content_round_mid_batch_keeps_the_parked_tuples() {
        let (initial, update_v2, update_v3, update_v4) = chained_rotation_then_two_more();
        let addresses = chain_beacon_addresses(&initial);
        let h3 = update_v3.json_document_hash();
        let histories = HashMap::from([
            (
                addresses[0].clone(),
                vec![
                    confirmed_signal_tx(
                        update_v4.json_document_hash(),
                        400,
                        1_700_000_200,
                        0xe5,
                        &addresses[0],
                    ),
                    confirmed_signal_tx(
                        update_v2.json_document_hash(),
                        200,
                        1_700_000_000,
                        0xe6,
                        &addresses[0],
                    ),
                ],
            ),
            (
                ROTATED_BEACON_ADDRESS.to_string(),
                vec![confirmed_signal_tx(
                    h3,
                    300,
                    1_700_000_100,
                    0xe7,
                    ROTATED_BEACON_ADDRESS,
                )],
            ),
        ]);
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(
                None,
                vec![update_v2, update_v4],
                None,
                None,
            )),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) = drive_histories_answering_content(
            resolver,
            histories,
            &HashMap::from([(h3, jcs_bytes(&update_v3))]),
        );
        assert_eq!(rounds, vec![vec![h3]], "only v3 is asked for");
        let result = result.expect("the parked v4 applies after the answered v3");
        assert_eq!(result.document_metadata.version_id.get(), 4);
    }

    /// Content keyed by a hash the round did not request is refused as a
    /// driver error before any answered byte is read, even next to a valid
    /// answer to the requested hash. Of two such keys the smaller by bytes
    /// is reported, whatever the map's order.
    #[test]
    fn content_the_round_did_not_request_is_a_driver_error() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let tx = confirmed_signal_tx(h2, 100, 1_700_000_000, 0xe8, &chain_first_beacon(&initial));
        let smaller = Sha256Hash::from([0x11; 32]);
        let larger = Sha256Hash::from([0x22; 32]);

        let (result, rounds) = drive_answering_content(
            resolver_without_updates(initial.clone()),
            vec![tx.clone()],
            &HashMap::from([(h2, jcs_bytes(&v2))]),
        );
        assert_eq!(rounds, vec![vec![h2]]);
        assert_eq!(
            result
                .expect("the requested answer alone applies")
                .document_metadata
                .version_id
                .get(),
            2,
            "the same answer without the extra keys resolves"
        );

        let resolver = resolver_without_updates(initial);
        let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        let histories = history_under_first_request(&requests, vec![tx]);
        let Ok(ResolverState::ContentRequests(next, hashes)) =
            next.process_responses(histories).resolve()
        else {
            panic!("expected a content round for v2");
        };
        assert_eq!(hashes, vec![h2]);
        let err = next
            .process_content(HashMap::from([
                (h2, jcs_bytes(&v2)),
                (larger, b"{}".to_vec()),
                (smaller, b"{}".to_vec()),
            ]))
            .resolve()
            .expect_err("content the round did not request must not be read");
        assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
        let driver = match err.driver_error() {
            Some(driver @ DriverError::UnrequestedContent { hash }) => {
                assert_eq!(*hash, smaller, "the smaller unrequested hash is reported");
                driver
            }
            other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
        };
        assert_eq!(
            err.problem_details()["detail"],
            format!("the driver did not follow the resolver's request protocol: {driver}"),
        );
    }

    /// Retype the beacon at `index` (0 is the first the document declares)
    /// as a beacon of type `ty`.
    ///
    /// This changes the typed `fields` only. The document's `json_data`
    /// still declares the beacon's original type, and applying an update
    /// re-parses `fields` from `json_data`, so the retype holds only within
    /// the first Find Beacon Signals pass, before any update applies; a test
    /// whose retyped beacon's signal is found in a later pass would run it
    /// under the original type. `json_data` is deliberately not retyped: the
    /// document is a k1 DID's, whose genesis document the resolver rebuilds
    /// from the key, and changing `json_data` breaks update 1's `sourceHash`
    /// (see `chained_two_updates`). Every test using it finds all its retyped
    /// beacons' signals in the first pass; a beacon that must keep its type
    /// past an applied update is added by a patch instead
    /// (`chain_typed_beacon_addition_patch`).
    fn retype_beacon(resolver: &mut Resolver, index: usize, ty: BeaconType) {
        let service = &mut resolver.doc_mut().fields.service;
        service[index].ty = ty;
    }

    /// A CAS Announcement naming `update_hash` for `did` alone.
    fn announcement_naming(did: &str, update_hash: Sha256Hash) -> CasAnnouncement {
        let value = serde_json::json!({ did: update_hash });
        CasAnnouncement::from_json_value(value).expect("a DID and a hash form an announcement")
    }

    /// The JCS bytes of `announcement`: what a content store holds under its
    /// JSON Document Hash, which is their SHA-256.
    fn announcement_bytes(announcement: &CasAnnouncement) -> Vec<u8> {
        let bytes = crate::jcs::canonicalize(announcement.as_ref())
            .expect("an announcement canonicalizes")
            .into_bytes();
        assert_eq!(sha256_of(&bytes), announcement.json_document_hash());
        bytes
    }

    /// Resolve `initial` with `sidecar`, the beacons at `retyped` given those
    /// types (see [`retype_beacon`]), and one confirmed signal per
    /// `(beacon index, signal bytes, block height)` in the history of that
    /// beacon, answering every content round from `content`. Returns the
    /// result and the content rounds seen.
    fn drive_beacon_signals(
        initial: InitialDocument,
        sidecar: Option<SidecarData>,
        retyped: &[(usize, BeaconType)],
        signals: &[(usize, Sha256Hash, u32)],
        content: &HashMap<Sha256Hash, Vec<u8>>,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
        let addresses = chain_beacon_addresses(&initial);
        let options = ResolutionOptions {
            sidecar_data: sidecar,
            ..test_options()
        };
        let mut resolver = Resolver::new(initial, options).expect("the options are valid");
        for &(index, ty) in retyped {
            retype_beacon(&mut resolver, index, ty);
        }
        let mut histories: HashMap<String, Vec<Transaction>> = HashMap::new();
        for (seed, &(index, hash, height)) in (0x40u8..).zip(signals) {
            let tx = confirmed_signal_tx(
                hash,
                height,
                1_700_000_000 + i64::from(height),
                seed,
                &addresses[index],
            );
            histories
                .entry(addresses[index].clone())
                .or_default()
                .push(tx);
        }
        drive_histories_answering_content(resolver, histories, content)
    }

    /// Resolve `initial` with `sidecar` and one confirmed signal of its first
    /// beacon announcing `hash`; no content is available.
    pub(crate) fn resolve_with_announced(
        initial: &InitialDocument,
        sidecar: SidecarData,
        hash: Sha256Hash,
    ) -> Result<ResolutionResult, Btcr2Error> {
        let (result, rounds) = drive_beacon_signals(
            initial.clone(),
            Some(sidecar),
            &[],
            &[(0, hash, 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "the sidecar holds the hash: {rounds:?}");
        result
    }

    /// The DID `chained_two_updates` builds its documents for.
    fn chained_did(initial: &InitialDocument) -> String {
        initial.fields.id.encode().to_string()
    }

    /// A CAS signal whose announcement is in `casUpdates` and whose update is
    /// in `updates` resolves from the sidecar alone
    /// (did-btcr2/src/operations/resolve.md:79, :172-174).
    #[test]
    fn a_cas_signal_whose_announcement_and_update_are_in_the_sidecar_resolves_without_content() {
        let (initial, v2, _v3) = chained_two_updates();
        let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
        let map_update_hash = announcement.json_document_hash();
        let sidecar = SidecarData::new(None, vec![v2], Some(vec![announcement]), None);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let result = result.expect("the announced v2 applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// An announcement the sidecar lacks is asked for by the signal bytes,
    /// its `map_update_hash` (resolve.md:172); the update it names is then
    /// taken from the sidecar.
    #[test]
    fn a_cas_announcement_the_sidecar_lacks_is_asked_for_by_the_signal_bytes() {
        let (initial, v2, _v3) = chained_two_updates();
        let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
        let map_update_hash = announcement.json_document_hash();
        let content = HashMap::from([(map_update_hash, announcement_bytes(&announcement))]);
        let sidecar = SidecarData::new(None, vec![v2], None, None);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &content,
        );
        assert_eq!(rounds, vec![vec![map_update_hash]]);
        let result = result.expect("the answered announcement's v2 applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// An announcement with no entry for the DID announces no update for it:
    /// no tuple is built and resolution goes on with the next transaction
    /// (resolve.md:158, :174). A later CAS signal whose announcement does
    /// name the DID is still processed.
    #[test]
    fn a_cas_announcement_with_no_entry_for_the_did_announces_no_update() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let others = announcement_naming(QGPAKAW4_DID, h2);
        let others_hash = others.json_document_hash();

        let sidecar = SidecarData::new(None, vec![v2.clone()], Some(vec![others.clone()]), None);
        let (result, rounds) = drive_beacon_signals(
            initial.clone(),
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, others_hash, 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let result = result.expect("an announcement for another DID is not an error");
        assert_eq!(result.document_metadata.version_id.get(), 1);

        let ours = announcement_naming(&chained_did(&initial), h2);
        let ours_hash = ours.json_document_hash();
        let sidecar = SidecarData::new(None, vec![v2], Some(vec![others, ours]), None);
        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, others_hash, 100), (0, ours_hash, 200)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let result = result.expect("the later announcement's v2 applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// An announcement in neither the sidecar nor the caller's content is
    /// MISSING_UPDATE_DATA naming the signal bytes (resolve.md:172).
    #[test]
    fn a_cas_announcement_in_neither_the_sidecar_nor_the_content_is_missing_update_data() {
        let (initial, v2, _v3) = chained_two_updates();
        let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
        let map_update_hash = announcement.json_document_hash();

        let (result, rounds) = drive_beacon_signals(
            initial,
            None,
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::new(),
        );
        assert_eq!(rounds, vec![vec![map_update_hash]]);
        let err = result.expect_err("the announcement is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "map_update_hash={}",
                hex::encode(map_update_hash.as_bytes())
            )
        );
    }

    /// Resolve over `chained_two_updates`'s initial document, its first
    /// beacon a CAS Beacon, with no sidecar and one CAS signal carrying
    /// `map_update_hash`, answering the content round with `bytes` under it.
    fn answer_one_cas_signal(
        map_update_hash: Sha256Hash,
        bytes: Vec<u8>,
    ) -> (Result<ResolutionResult, Btcr2Error>, Vec<Vec<Sha256Hash>>) {
        let (initial, _v2, _v3) = chained_two_updates();
        drive_beacon_signals(
            initial,
            None,
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::from([(map_update_hash, bytes)]),
        )
    }

    /// Answer a CAS signal carrying the SHA-256 of `bytes` with `bytes`, so
    /// the raw hash check passes and what follows is judged, and return the
    /// error.
    pub(crate) fn judged_cas_content_error(bytes: &[u8]) -> (Sha256Hash, Btcr2Error) {
        let hash = sha256_of(bytes);
        let (result, rounds) = answer_one_cas_signal(hash, bytes.to_vec());
        assert_eq!(rounds, vec![vec![hash]]);
        (
            hash,
            result.expect_err("the supplied announcement is refused"),
        )
    }

    /// An `INVALID_DID_UPDATE` whose detail names the requested
    /// announcement and contains `phrase`.
    fn assert_invalid_cas_announcement(hash: Sha256Hash, err: &Btcr2Error, phrase: &str) {
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        let detail = err.detail();
        assert!(
            detail.starts_with(&format!(
                "map_update_hash={}: ",
                hex::encode(hash.as_bytes())
            )),
            "the detail names the requested announcement: {detail}"
        );
        assert!(detail.contains(phrase), "expected {phrase:?} in: {detail}");
    }

    /// Bytes whose SHA-256 is not the requested `map_update_hash` are not the
    /// announcement and are not used (update-data-distribution.md:54): it is
    /// not available, MISSING_UPDATE_DATA (resolve.md:172).
    #[test]
    fn cas_content_under_another_hash_is_missing_update_data() {
        let (initial, v2, v3) = chained_two_updates();
        let did = chained_did(&initial);
        let wanted = announcement_naming(&did, v2.json_document_hash()).json_document_hash();
        let other = announcement_naming(&did, v3.json_document_hash());
        let (result, rounds) = answer_one_cas_signal(wanted, announcement_bytes(&other));
        assert_eq!(rounds, vec![vec![wanted]]);
        let err = result.expect_err("another announcement's bytes are not the one asked for");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("map_update_hash={}", hex::encode(wanted.as_bytes()))
        );
    }

    /// The raw hash is checked before the size: an oversized blob that is
    /// not the announcement is not available, not a resource limit.
    #[test]
    fn oversized_cas_content_under_another_hash_is_missing_update_data() {
        let wanted = Sha256Hash::from([0x3c; 32]);
        let (result, _rounds) =
            answer_one_cas_signal(wanted, vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1]);
        let err = result.expect_err("the blob is not the announcement");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("map_update_hash={}", hex::encode(wanted.as_bytes()))
        );
    }

    /// The announcement itself past [`MAX_ANNOUNCEMENT_BYTES`] is refused
    /// before it is parsed, as a limit of this resolver, keeping the breach
    /// as its cause.
    #[test]
    fn cas_content_over_the_announcement_bound_is_resource_limit_exceeded() {
        let bytes = vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1];
        let (hash, err) = judged_cas_content_error(&bytes);
        assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
        let prefix = format!(
            "map_update_hash={}: the supplied content is ",
            hex::encode(hash.as_bytes())
        );
        assert!(err.detail().starts_with(&prefix), "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "{prefix}{} bytes; this resolver accepts at most {MAX_ANNOUNCEMENT_BYTES}",
                MAX_ANNOUNCEMENT_BYTES + 1
            )
        );
        let breach = crate::error::assert_keeps_cause::<LimitBreach>(&err);
        assert_eq!(
            *breach,
            LimitBreach::Size {
                limit: MAX_ANNOUNCEMENT_BYTES
            }
        );
    }

    /// The depths each content path is pinned at: just past the document
    /// bound, the deepest serde_json parses, the first it refuses, and far
    /// past it.
    const DEPTHS_PAST_THE_BOUND: [usize; 4] = [65, 127, 128, 10_000];

    /// `levels` nested objects, each holding the next under `"a"`, as text:
    /// JCS form, so a content store keys it under its own SHA-256.
    fn nested_object_text(levels: usize) -> String {
        let inner = levels.saturating_sub(1);
        format!("{}{{}}{}", r#"{"a":"#.repeat(inner), "}".repeat(inner))
    }

    /// The JCS bytes of the endpoint-placeholder genesis document with a
    /// `padding` member nested so that the document is `depth` deep, built as
    /// text: a value past serde_json's limit cannot be built by parsing.
    fn genesis_bytes_at_depth(depth: usize) -> Vec<u8> {
        let mut genesis = crate::document::tests::genesis_with_placeholder_in_an_endpoint();
        genesis["padding"] = serde_json::json!("deep-padding");
        let text = String::from_utf8(crate::document::tests::genesis_jcs_bytes(&genesis))
            .expect("JCS is UTF-8");
        let bytes = text
            .replacen(r#""deep-padding""#, &nested_object_text(depth - 1), 1)
            .into_bytes();
        if depth < 128 {
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).expect("within serde_json's limit");
            assert_eq!(crate::limits::depth(&value), depth);
            assert_eq!(
                crate::jcs::canonicalize(&value).expect("JCS").as_bytes(),
                bytes
            );
        }
        bytes
    }

    /// An error keeping `LimitBreach::Depth { limit: 64 }` as its cause, whose
    /// rendered detail says so.
    fn assert_depth_cause(err: &Btcr2Error, label: &str) {
        let breach = crate::error::assert_keeps_cause::<LimitBreach>(err);
        assert_eq!(
            *breach,
            LimitBreach::Depth {
                limit: MAX_DOCUMENT_DEPTH
            },
            "{label}"
        );
        assert!(
            err.rendered_detail().contains("deeper than 64"),
            "{label}: {}",
            err.rendered_detail()
        );
    }

    /// A genesis document answered in a content round and nested past the
    /// document bound is INVALID_DID_DOCUMENT with the depth breach as its
    /// cause at every depth: past serde_json's own limit (127) it no longer
    /// fails as text that is not JSON.
    #[test]
    fn a_content_genesis_past_the_depth_bound_is_invalid_did_document_at_any_depth() {
        for depth in DEPTHS_PAST_THE_BOUND {
            let label = format!("genesis at depth {depth}");
            let bytes = genesis_bytes_at_depth(depth);
            let genesis_hex = hex::encode(sha256_of(&bytes).as_bytes());
            let did = crate::document::tests::x1_did_over_bytes(&bytes);
            let err = crate::document::tests::supplied_genesis_error(&did, bytes);
            assert_eq!(
                err.code(),
                ErrorCode::InvalidDidDocument,
                "{label}: {err:?}"
            );
            assert_eq!(
                err.detail(),
                format!(
                    "genesis_bytes={genesis_hex}: the genesis document nests past the document depth bound"
                ),
                "{label}"
            );
            assert_depth_cause(&err, &label);
        }
    }

    /// The scan runs after the raw hash: deep bytes that are not the genesis
    /// document are not used, so the genesis document is not available
    /// (`MISSING_GENESIS_DOCUMENT`).
    #[test]
    fn a_deep_content_genesis_that_is_not_the_content_is_missing_genesis_document() {
        let did = crate::document::tests::x1_did_over_bytes(b"some other genesis document");
        for depth in DEPTHS_PAST_THE_BOUND {
            let err =
                crate::document::tests::supplied_genesis_error(&did, genesis_bytes_at_depth(depth));
            assert_eq!(
                err.code(),
                ErrorCode::MissingGenesisDocument,
                "depth {depth}: {err:?}"
            );
            assert_eq!(
                err.detail(),
                crate::document::tests::genesis_not_available_detail(&did),
                "depth {depth}"
            );
        }
    }

    /// Genesis text that is malformed and too deep: the depth breach wins
    /// when the openers pass the bound first, whatever else is wrong; an
    /// unterminated string before them hides them, and the text is not JSON,
    /// so no JSON object (`INVALID_DID_DOCUMENT` either way, resolve.md:87).
    #[test]
    fn a_malformed_and_deep_content_genesis_is_pinned() {
        for text in [
            "[".repeat(200),
            format!("{}{}", r#"{"a": nul, "b": "#, "[".repeat(200)),
            format!("]]}}{}x", "{".repeat(65)),
        ] {
            let bytes = text.into_bytes();
            let did = crate::document::tests::x1_did_over_bytes(&bytes);
            let label = String::from_utf8_lossy(&bytes[..12]).into_owned();
            let err = crate::document::tests::supplied_genesis_error(&did, bytes);
            assert_eq!(
                err.code(),
                ErrorCode::InvalidDidDocument,
                "{label}: {err:?}"
            );
            assert_depth_cause(&err, &label);
        }

        let bytes = format!("\"{}", "[".repeat(200)).into_bytes();
        let genesis_hex = hex::encode(sha256_of(&bytes).as_bytes());
        let did = crate::document::tests::x1_did_over_bytes(&bytes);
        let err = crate::document::tests::supplied_genesis_error(&did, bytes);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("genesis_bytes={genesis_hex}: the supplied Genesis Document is not JSON")
        );
    }

    /// Text of an update whose one operation replaces the root with a
    /// document `depth` deep: 3 levels of envelope (the update, its patch,
    /// the operation) around it.
    fn update_text_replacing_the_root_at_depth(depth: usize) -> Vec<u8> {
        format!(
            r#"{{"patch":[{{"op":"replace","path":"","value":{}}}]}}"#,
            nested_object_text(depth)
        )
        .into_bytes()
    }

    /// An update answered in a content round whose patched document would be
    /// past the document bound is INVALID_DID_UPDATE with the depth breach as
    /// its cause at every depth; deep bytes that are not the content are not
    /// available.
    #[test]
    fn a_content_update_past_the_depth_bound_is_invalid_did_update_at_any_depth() {
        for depth in DEPTHS_PAST_THE_BOUND {
            let label = format!("update replacing the root at depth {depth}");
            let bytes = update_text_replacing_the_root_at_depth(depth);
            let (hash, err) = judged_content_error(&bytes);
            assert_invalid_did_update(hash, &err, "nests past the document depth bound");
            assert_depth_cause(&err, &label);

            let other = Sha256Hash::from([0x5d; 32]);
            let (result, _rounds) = answer_one_signal(other, bytes);
            let err = result.expect_err("the bytes are not the content");
            assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{label}: {err:?}");
        }
    }

    /// The update's envelope is allowed for: a signed update replacing the
    /// root with a document exactly at the depth bound (text depth 67) passes
    /// the scan and applies.
    #[test]
    fn a_content_update_replacing_the_root_with_a_document_at_the_bound_passes_the_scan() {
        use crate::document::Document;

        let (did, initial) = chain_initial_document();
        let document = Document::from(initial.clone());
        let mut replacement: serde_json::Value =
            serde_json::from_str(&document.to_json_string()).expect("the document is JSON");
        let mut deep = serde_json::json!([]);
        for _ in 1..MAX_DOCUMENT_DEPTH - 1 {
            deep = serde_json::json!([deep]);
        }
        replacement["deep"] = deep;
        assert_eq!(crate::limits::depth(&replacement), MAX_DOCUMENT_DEPTH);
        let patch: json_patch::Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "", "value": replacement}
        ]))
        .expect("a JSON Patch");
        let vm_id = format!("{}#initialKey", did.encode());
        let update = document
            .construct_signed_update(
                patch,
                NonZeroU64::new(2).expect("non-zero"),
                &vm_id,
                chain_secret_key(),
            )
            .expect("the update constructs");
        let bytes = jcs_bytes(&update);
        assert_eq!(
            text_depth_breach(&bytes, UPDATE_TEXT_EXTRA_DEPTH),
            None,
            "the update's text is within the envelope"
        );
        assert!(
            text_depth_breach(&bytes, UPDATE_TEXT_EXTRA_DEPTH - 1).is_some(),
            "the update's text is exactly at the envelope"
        );

        let (result, rounds) = answer_one_signal(update.json_document_hash(), bytes);
        assert_eq!(rounds, vec![vec![update.json_document_hash()]]);
        let result = result.expect("the update applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
        assert_eq!(
            crate::limits::depth(
                &serde_json::from_str(&result.document.to_json_string()).expect("JSON")
            ),
            MAX_DOCUMENT_DEPTH
        );
    }

    /// An update whose unknown member nests past the envelope is refused
    /// before it is parsed, though its patch would build a shallow document.
    #[test]
    fn a_content_update_with_a_deep_unknown_member_is_invalid_did_update() {
        let (_initial, v2, _v3) = chained_two_updates();
        let mut value = v2.json.clone();
        let mut deep = serde_json::json!([]);
        for _ in 1..70 {
            deep = serde_json::json!([deep]);
        }
        value["extra"] = deep;
        let bytes = crate::jcs::canonicalize(&value)
            .expect("the update is I-JSON")
            .into_bytes();
        let (hash, err) = judged_content_error(&bytes);
        assert_invalid_did_update(hash, &err, "nests past the document depth bound");
        assert_depth_cause(&err, "deep unknown member");
    }

    /// A CAS Announcement answered in a content round and nested past the
    /// document bound is INVALID_DID_UPDATE with the depth breach as its
    /// cause at every depth; deep bytes that are not the content are not
    /// available.
    #[test]
    fn a_content_announcement_past_the_depth_bound_is_invalid_did_update_at_any_depth() {
        for depth in DEPTHS_PAST_THE_BOUND {
            let label = format!("announcement at depth {depth}");
            let bytes = nested_object_text(depth).into_bytes();
            let (hash, err) = judged_cas_content_error(&bytes);
            assert_invalid_cas_announcement(hash, &err, "nests past the document depth bound");
            assert_depth_cause(&err, &label);

            let wanted = Sha256Hash::from([0x6e; 32]);
            let (result, _rounds) = answer_one_cas_signal(wanted, bytes);
            let err = result.expect_err("the bytes are not the announcement");
            assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{label}: {err:?}");
        }
    }

    /// Brackets and escaped quotes inside strings are not nesting: an update
    /// and an announcement carrying hundreds of them apply.
    #[test]
    fn string_brackets_in_content_do_not_trip_the_depth_scan() {
        use crate::document::Document;

        let brackets = format!("\\\"{}{}", "[".repeat(200), "{".repeat(200));
        let (did, initial) = chain_initial_document();
        let document = Document::from(initial.clone());
        let patch: json_patch::Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/brackets", "value": brackets}
        ]))
        .expect("a JSON Patch");
        let vm_id = format!("{}#initialKey", did.encode());
        let update = document
            .construct_signed_update(
                patch,
                NonZeroU64::new(2).expect("non-zero"),
                &vm_id,
                chain_secret_key(),
            )
            .expect("the update constructs");
        let (result, _rounds) = answer_one_signal(update.json_document_hash(), jcs_bytes(&update));
        let result = result.expect("the update with string brackets applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);

        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let announcement = CasAnnouncement::from_json_value(serde_json::json!({
            chained_did(&initial): h2,
            brackets.clone(): h2,
        }))
        .expect("an announcement");
        let map_update_hash = announcement.json_document_hash();
        let sidecar = SidecarData::new(None, vec![v2], None, None);
        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::from([(map_update_hash, announcement_bytes(&announcement))]),
        );
        assert_eq!(rounds, vec![vec![map_update_hash]]);
        let result = result.expect("the announcement with string brackets applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// Announcement content of exactly [`MAX_ANNOUNCEMENT_BYTES`] passes the
    /// bound and is parsed: blank bytes are then not JSON, where one byte
    /// more is a resource limit.
    #[test]
    fn cas_content_at_the_announcement_bound_is_parsed() {
        let (hash, err) = judged_cas_content_error(&vec![b' '; MAX_ANNOUNCEMENT_BYTES]);
        assert_invalid_cas_announcement(hash, &err, "is not JSON");

        let (_, err) = judged_cas_content_error(&vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1]);
        assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
    }

    /// An announcement grows with its cohort, not with a DID document: one
    /// longer than the document size bound, fetched by its hash, still names
    /// the DID's update, which applies.
    #[test]
    fn a_fetched_cas_announcement_longer_than_a_document_applies() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let mut entries = serde_json::Map::new();
        entries.insert(chained_did(&initial), serde_json::json!(h2));
        let filler = serde_json::json!(Sha256Hash::from([0x5a; 32]));
        for i in 0..(MAX_DOCUMENT_BYTES / 100) {
            entries.insert(format!("did:btcr2:x1{i:059}"), filler.clone());
        }
        let announcement = CasAnnouncement::from_json_value(serde_json::Value::Object(entries))
            .expect("DIDs and hashes form an announcement");
        let bytes = announcement_bytes(&announcement);
        assert!(bytes.len() > MAX_DOCUMENT_BYTES, "{} bytes", bytes.len());
        assert!(
            bytes.len() <= MAX_ANNOUNCEMENT_BYTES,
            "{} bytes",
            bytes.len()
        );
        let map_update_hash = announcement.json_document_hash();

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(SidecarData::new(None, vec![v2], None, None)),
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::from([(map_update_hash, bytes)]),
        );
        assert_eq!(rounds, vec![vec![map_update_hash]]);
        let result = result.expect("the large announcement's v2 applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// Every fault of fetched CAS Announcement content whose raw SHA-256 is
    /// the requested hash is an error in the announcement, INVALID_DID_UPDATE
    /// (did-btcr2/src/errors.md:21, resolve.md:174), never
    /// INVALID_SIGNAL_DATA; the same bytes answered for another hash are not
    /// the content, so not available, MISSING_UPDATE_DATA (resolve.md:172).
    #[test]
    fn every_fault_of_fetched_cas_announcement_content_is_invalid_did_update() {
        let (initial, v2, _v3) = chained_two_updates();
        let announcement = announcement_naming(&chained_did(&initial), v2.json_document_hash());
        let pretty =
            serde_json::to_vec_pretty(announcement.as_ref()).expect("the announcement serializes");
        let mut cases: Vec<(&str, Vec<u8>, String)> = vec![
            ("not JSON", b"not json".to_vec(), "is not JSON".into()),
            (
                "a repeated member name",
                br#"{"a":"x","a":"y"}"#.to_vec(),
                "more than once".into(),
            ),
            (
                "nested past the depth bound",
                nested_object_text(DEPTHS_PAST_THE_BOUND[0]).into_bytes(),
                "nests past the document depth bound".into(),
            ),
            (
                "not a JSON object",
                b"[1]".to_vec(),
                "is not a CAS Announcement".into(),
            ),
            (
                "a JSON Document Hash that differs",
                pretty,
                format!(
                    "the JSON Document Hash of the supplied content is {}",
                    hex::encode(announcement.json_document_hash().as_bytes())
                ),
            ),
        ];
        cases.extend(
            malformed_announcements(&initial.fields.id, v2.json_document_hash())
                .into_iter()
                .map(|(name, json, _)| (name, as_content(&json).1, "CAS Announcement".to_string())),
        );
        for (name, bytes, phrase) in cases {
            let (hash, err) = judged_cas_content_error(&bytes);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{name}: {err:?}");
            assert_invalid_cas_announcement(hash, &err, &phrase);

            let other = Sha256Hash::from([0x6e; 32]);
            let (result, _rounds) = answer_one_cas_signal(other, bytes);
            let err = result.expect_err(name);
            assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{name}: {err:?}");
        }
    }

    /// A repeated member name is named at its pointer before the parse keeps
    /// only the last value.
    #[test]
    fn cas_content_repeating_a_member_name_is_invalid_did_update() {
        let (hash, err) = judged_cas_content_error(br#"{"a":"x","a":"y"}"#);
        assert_invalid_cas_announcement(hash, &err, "more than once");
        assert!(err.detail().contains("`/a`"), "names the pointer: {err:?}");
    }

    /// JSON that is not a CAS Announcement (data-structures.md:425-427), so
    /// not a JSON object (resolve.md:174), is INVALID_DID_UPDATE, keeping the
    /// announcement's own refusal as its cause.
    #[test]
    fn cas_content_that_is_not_an_announcement_is_invalid_did_update() {
        for value in [
            serde_json::json!([1]),
            serde_json::json!(1),
            serde_json::json!(null),
        ] {
            let (hash, err) = judged_cas_content_error(&as_content(&value).1);
            assert_invalid_cas_announcement(hash, &err, "is not a CAS Announcement");
            let cause = crate::error::assert_keeps_cause::<CasAnnouncementError>(&err);
            assert_eq!(*cause, CasAnnouncementError::NotAnObject, "{value}");
        }
    }

    /// Values that are not an update hash, each named, with the refusal of an
    /// entry of a CAS Announcement keyed by `did` that holds it. The three
    /// base64url forms are of `update_hash`, so a lenient decoder would read
    /// two of them as that hash.
    fn malformed_entries(
        did: &Did,
        update_hash: Sha256Hash,
    ) -> Vec<(&'static str, serde_json::Value, CasAnnouncementError)> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let name = || did.encode().to_string();
        let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        let mut entries = vec![
            (
                "a number",
                serde_json::json!(1),
                CasAnnouncementError::NotAString { name: name() },
            ),
            (
                "31 bytes",
                encode(&update_hash.as_bytes()[..31]).into(),
                CasAnnouncementError::WrongLength {
                    name: name(),
                    len: 31,
                },
            ),
        ];
        entries.extend(
            non_canonical_base64url(&encode(update_hash.as_bytes())).map(|(form, text)| {
                (
                    form,
                    text.into(),
                    CasAnnouncementError::NotBase64url { name: name() },
                )
            }),
        );
        entries
    }

    /// The `casUpdates` entries, each named, that are INVALID_DID_UPDATE for
    /// `did` when a signal announces them (resolve.md:174), with the refusal:
    /// values that are not a JSON object, and the announcements whose entry for
    /// `did` is malformed ([`malformed_entries`]).
    fn malformed_announcements(
        did: &Did,
        update_hash: Sha256Hash,
    ) -> Vec<(&'static str, serde_json::Value, CasAnnouncementError)> {
        let not_objects = [
            ("a number for the announcement", serde_json::json!(1)),
            ("null for the announcement", serde_json::json!(null)),
            ("an array for the announcement", serde_json::json!([])),
        ]
        .map(|(name, json)| (name, json, CasAnnouncementError::NotAnObject));
        let bad_entries =
            malformed_entries(did, update_hash)
                .into_iter()
                .map(|(name, entry, reason)| {
                    (name, serde_json::json!({ did.encode(): entry }), reason)
                });
        not_objects.into_iter().chain(bad_entries).collect()
    }

    /// Announcements whose entry for another DID is malformed
    /// ([`malformed_entries`]), each named, with the version `did` resolves to
    /// when one is announced alone and `update_hash` is its version 2: one
    /// half has no entry for `did`, the other names `update_hash` for it.
    fn announcements_with_another_dids_bad_entry(
        did: &Did,
        update_hash: Sha256Hash,
    ) -> Vec<(String, serde_json::Value, u64)> {
        let other = qgpakaw4_did();
        assert_ne!(did.encode(), other.encode());
        malformed_entries(&other, update_hash)
            .into_iter()
            .flat_map(|(name, entry, _)| {
                [
                    (
                        format!("{name}, no own entry"),
                        serde_json::json!({ other.encode(): entry }),
                        1,
                    ),
                    (
                        format!("{name}, a good own entry"),
                        serde_json::json!({ other.encode(): entry, did.encode(): update_hash }),
                        2,
                    ),
                ]
            })
            .collect()
    }

    /// Resolve `initial`, its first beacon a CAS Beacon, with one signal
    /// announcing `announcement`, which comes from `origin`, and `update` in
    /// the sidecar.
    fn resolve_with_announcement_from(
        origin: Origin,
        initial: &InitialDocument,
        update: &Update,
        announcement: &serde_json::Value,
    ) -> Result<ResolutionResult, Btcr2Error> {
        let (hash, bytes) = as_content(announcement);
        let (cas_updates, content, expected_rounds) = match origin {
            Origin::Sidecar => (vec![announcement], HashMap::new(), vec![]),
            Origin::Content => (vec![], HashMap::from([(hash, bytes)]), vec![vec![hash]]),
        };
        let sidecar = SidecarData::from_json_value(serde_json::json!({
            "updates": [update.json],
            "casUpdates": cas_updates,
        }))
        .expect("the sidecar parses");
        let (result, rounds) = drive_beacon_signals(
            initial.clone(),
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, hash, 100)],
            &content,
        );
        assert_eq!(rounds, expected_rounds, "{origin:?}: the content rounds");
        result
    }

    /// A fetched CAS Announcement is judged by the resolved DID's own entry
    /// (did-btcr2/src/operations/resolve.md:174): another DID's malformed one
    /// has no effect, whether or not the resolved DID has an entry.
    #[test]
    fn a_fetched_announcement_with_another_dids_bad_entry_resolves() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let cases = announcements_with_another_dids_bad_entry(&did, v2.json_document_hash());
        assert_eq!(cases.len(), 10);
        for (name, json, version) in cases {
            let result = resolve_with_announcement_from(Origin::Content, &initial, &v2, &json)
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(result.document_metadata.version_id.get(), version, "{name}");
        }
    }

    /// A CAS Announcement of the sidecar is judged by the resolved DID's own
    /// entry (did-btcr2/src/operations/resolve.md:174): a value that is
    /// refused there has no effect under another DID, whether or not the
    /// resolved DID has an entry.
    #[test]
    fn a_sidecar_announcement_is_judged_by_the_resolved_dids_entry() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let cases = announcements_with_another_dids_bad_entry(&did, v2.json_document_hash());
        for (name, json, version) in cases {
            let result = resolve_with_announcement_from(Origin::Sidecar, &initial, &v2, &json)
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(result.document_metadata.version_id.get(), version, "{name}");

            let other = qgpakaw4_did();
            let own = serde_json::json!({ did.encode(): json[other.encode()] });
            let err = resolve_with_announcement_from(Origin::Sidecar, &initial, &v2, &own)
                .expect_err(&name);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{name}: {err:?}");
        }
    }

    /// A `casUpdates` entry that is not a JSON object, or whose entry for the
    /// resolved DID is malformed, is INVALID_DID_UPDATE when a signal announces
    /// it (did-btcr2/src/operations/resolve.md:174), with the reason as the
    /// cause, and so is the same content fetched.
    #[test]
    fn a_signalled_malformed_announcement_is_invalid_did_update() {
        let (initial, v2, _v3) = chained_two_updates();
        let cases = malformed_announcements(&initial.fields.id, v2.json_document_hash());
        assert_eq!(cases.len(), 8);
        for (name, json, reason) in cases {
            for origin in [Origin::Sidecar, Origin::Content] {
                let err =
                    resolve_with_announcement_from(origin, &initial, &v2, &json).expect_err(name);
                assert_invalid_cas_announcement(as_content(&json).0, &err, "CAS Announcement");
                let cause = crate::error::assert_keeps_cause::<CasAnnouncementError>(&err);
                assert_eq!(*cause, reason, "{name}, {origin:?}");
            }
        }
    }

    /// The same `casUpdates` entries, and those malformed for another DID, have
    /// no effect when no signal announces them
    /// (did-btcr2/src/operations/resolve.md:64): the DID resolves as without
    /// them.
    #[test]
    fn an_unannounced_malformed_announcement_has_no_effect() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let h2 = v2.json_document_hash();
        let resolve = |cas_updates: serde_json::Value| {
            let sidecar = SidecarData::from_json_value(serde_json::json!({
                "updates": [v2.json],
                "casUpdates": cas_updates,
            }))
            .expect("the sidecar parses");
            resolve_with_announced(&initial, sidecar, h2).expect("the announced v2 applies")
        };
        let without = resolve(serde_json::json!([]));
        assert_eq!(without.document_metadata.version_id.get(), 2);
        let malformed = malformed_announcements(&did, h2)
            .into_iter()
            .map(|(name, json, _)| (name.to_owned(), json));
        let others = announcements_with_another_dids_bad_entry(&did, h2)
            .into_iter()
            .map(|(name, json, _)| (name, json));
        for (name, json) in malformed.chain(others) {
            assert_same_resolution(&resolve(serde_json::json!([json])), &without, &name);
        }
    }

    /// `hashes` sorted by their bytes: the order of one content round.
    fn byte_order(mut hashes: Vec<Sha256Hash>) -> Vec<Sha256Hash> {
        hashes.sort_by_key(|hash| *hash.as_bytes());
        hashes
    }

    /// An update hash held nowhere: neither the sidecar nor any content
    /// answer holds it.
    const HELD_NOWHERE: [u8; 32] = [0x5a; 32];

    /// The update a sidecar announcement names, in no store: asked for in
    /// the pass's second content round and, left out, MISSING_UPDATE_DATA
    /// naming the update (did-btcr2/src/operations/resolve.md:162-164,
    /// :170).
    #[test]
    fn an_update_a_cas_announcement_names_that_is_not_available_is_missing_update_data() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let map_update_hash = announcement.json_document_hash();
        let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::new(),
        );
        assert_eq!(rounds, vec![vec![h2]], "the named update is asked for");
        let err = result.expect_err("the named update is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(h2.as_bytes()))
        );
    }

    /// An announcement's entry is read as the update's JSON Document Hash
    /// (did-btcr2/src/data-structures.md:429). An entry naming the raw
    /// SHA-256 of a non-canonical text of v2 fetches that text, whose raw
    /// hash matches, but its JSON Document Hash is v2's, not the entry, so
    /// the update is refused as INVALID_DID_UPDATE (resolve.md:166). The
    /// sidecar's v2, keyed by its JSON Document Hash, is not that entry
    /// either.
    #[test]
    fn an_announcement_entry_is_compared_with_the_update_json_document_hash() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let pretty = serde_json::to_vec_pretty(&v2.json).expect("an update serializes");
        let raw = sha256_of(&pretty);
        assert_ne!(raw, h2, "the pretty text is not the canonical one");
        let announcement = announcement_naming(&chained_did(&initial), raw);
        let map_update_hash = announcement.json_document_hash();
        let sidecar = SidecarData::new(None, vec![v2], Some(vec![announcement]), None);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::from([(raw, pretty)]),
        );
        assert_eq!(rounds, vec![vec![raw]], "the sidecar's v2 is not the entry");
        let err = result.expect_err("the entry is not v2's JSON Document Hash");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "update_hash={}: the JSON Document Hash of the supplied content is {}",
                hex::encode(raw.as_bytes()),
                hex::encode(h2.as_bytes())
            )
        );
    }

    /// An announcement in the sidecar naming an update only the caller holds:
    /// the first round is empty and skipped, so the pass makes one round,
    /// for the update (resolve.md:162-164, :174).
    #[test]
    fn an_update_a_sidecar_announcement_names_is_asked_for_in_one_content_round() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let map_update_hash = announcement.json_document_hash();
        let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &HashMap::from([(h2, jcs_bytes(&v2))]),
        );
        assert_eq!(rounds, vec![vec![h2]]);
        let result = result.expect("the answered v2 applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// An announcement and the update it names both only with the caller: the
    /// update is known once the announcement is in hand, so the pass asks two
    /// rounds, the announcement first (resolve.md:170-174).
    #[test]
    fn an_announcement_and_its_update_only_in_content_take_two_content_rounds() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let map_update_hash = announcement.json_document_hash();
        let content = HashMap::from([
            (map_update_hash, announcement_bytes(&announcement)),
            (h2, jcs_bytes(&v2)),
        ]);

        let (result, rounds) = drive_beacon_signals(
            initial,
            None,
            &[(0, BeaconType::Cas)],
            &[(0, map_update_hash, 100)],
            &content,
        );
        assert_eq!(rounds, vec![vec![map_update_hash], vec![h2]]);
        let result = result.expect("the answered v2 applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// A Singleton signal earlier in history than a CAS signal, its update
    /// left out of the first round: that tuple fails first in history order
    /// (resolve.md:152-167), so its MISSING_UPDATE_DATA is the result and the
    /// update the later announcement names is never asked for.
    #[test]
    fn a_missing_update_earlier_in_history_fails_before_the_second_content_round() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let x = Sha256Hash::from(HELD_NOWHERE);
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let m = announcement.json_document_hash();
        let content = HashMap::from([(m, announcement_bytes(&announcement)), (h2, jcs_bytes(&v2))]);

        let (result, rounds) = drive_beacon_signals(
            initial,
            None,
            &[(1, BeaconType::Cas)],
            &[(0, x, 100), (1, m, 110)],
            &content,
        );
        assert_eq!(
            rounds,
            vec![byte_order(vec![x, m])],
            "no second content round"
        );
        let err = result.expect_err("the earlier update is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(x.as_bytes()))
        );
    }

    /// The same two signals with the CAS signal first in history: its tuple
    /// needs the update its announcement names, so the second round is asked;
    /// the CAS tuple is then sound and the Singleton one fails.
    #[test]
    fn a_cas_signal_earlier_in_history_fetches_the_second_content_round() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let x = Sha256Hash::from(HELD_NOWHERE);
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let m = announcement.json_document_hash();
        let content = HashMap::from([(m, announcement_bytes(&announcement)), (h2, jcs_bytes(&v2))]);

        let (result, rounds) = drive_beacon_signals(
            initial,
            None,
            &[(0, BeaconType::Cas)],
            &[(0, m, 100), (1, x, 110)],
            &content,
        );
        assert_eq!(rounds, vec![byte_order(vec![x, m]), vec![h2]]);
        let err = result.expect_err("the Singleton signal's update is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(x.as_bytes()))
        );
    }

    /// An update the first round answered is not asked again in the second:
    /// v2, answered in the first round for a Singleton signal, joins the
    /// update table, and the second round asks only for v3, named by a
    /// sidecar announcement. Both apply, v2 first by targetVersionId
    /// (resolve.md:195). The final walk finds v2 in the update table, so this
    /// test passes whether or not the first round's answers are kept;
    /// `a_first_round_answer_that_fails_is_judged_again_in_the_final_walk`
    /// pins that they are.
    #[test]
    fn an_update_the_first_round_answered_is_not_asked_in_the_second() {
        let (initial, v2, v3) = chained_two_updates();
        let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
        let announcement = announcement_naming(&chained_did(&initial), h3);
        let m = announcement.json_document_hash();
        let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);
        let content = HashMap::from([(h2, jcs_bytes(&v2)), (h3, jcs_bytes(&v3))]);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, m, 100), (1, h2, 110)],
            &content,
        );
        assert_eq!(rounds, vec![vec![h2], vec![h3]], "v2 is not asked again");
        let result = result.expect("v2 then v3 apply");
        assert_eq!(result.document_metadata.version_id.get(), 3);
    }

    /// The first round's answers stay with the pass into the final walk. A
    /// CAS signal's sidecar announcement names v2, which only the second
    /// round asks for; a later Singleton signal's update is answered in the
    /// first round with bytes that are not JSON. The first walk collects v2
    /// and stops at the Singleton tuple; the final walk judges those bytes
    /// again and raises the same INVALID_DID_UPDATE (resolve.md:166). Had
    /// the second round's answers replaced the first's, the bytes would be
    /// gone and the result MISSING_UPDATE_DATA.
    #[test]
    fn a_first_round_answer_that_fails_is_judged_again_in_the_final_walk() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let m = announcement.json_document_hash();
        let sidecar = SidecarData::new(None, vec![], Some(vec![announcement]), None);
        let y = sha256_of(b"not json");
        let content = HashMap::from([(y, b"not json".to_vec()), (h2, jcs_bytes(&v2))]);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas)],
            &[(0, m, 100), (1, y, 110)],
            &content,
        );
        assert_eq!(rounds, vec![vec![y], vec![h2]]);
        let err = result.expect_err("the Singleton signal's content is not JSON");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "update_hash={}: the supplied content is not JSON",
                hex::encode(y.as_bytes())
            )
        );
    }

    /// A CAS signal whose announcement is in neither store, earlier in
    /// history than one whose announcement names an update only the caller
    /// holds: the earlier tuple fails first (resolve.md:172), so no second
    /// round is asked.
    #[test]
    fn a_missing_announcement_earlier_in_history_fails_before_the_second_content_round() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let m1 = Sha256Hash::from([0x6b; 32]);
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let m2 = announcement.json_document_hash();
        let content = HashMap::from([
            (m2, announcement_bytes(&announcement)),
            (h2, jcs_bytes(&v2)),
        ]);

        let (result, rounds) = drive_beacon_signals(
            initial,
            None,
            &[(0, BeaconType::Cas), (1, BeaconType::Cas)],
            &[(0, m1, 100), (1, m2, 110)],
            &content,
        );
        assert_eq!(
            rounds,
            vec![byte_order(vec![m1, m2])],
            "no second content round"
        );
        let err = result.expect_err("the earlier announcement is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("map_update_hash={}", hex::encode(m1.as_bytes()))
        );
    }

    /// Each content round's answer is checked against that round's request
    /// alone: a second-round answer carrying the announcement the first
    /// round asked for is a driver error, before any answered byte is read.
    #[test]
    fn a_second_round_answer_holding_a_first_round_hash_is_a_driver_error() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let announcement = announcement_naming(&chained_did(&initial), h2);
        let m = announcement.json_document_hash();
        let head = chain_first_beacon(&initial);
        let tx = confirmed_signal_tx(m, 100, 1_700_000_000, 0x71, &head);

        let mut resolver = resolver_without_updates(initial);
        retype_beacon(&mut resolver, 0, BeaconType::Cas);
        let ResolverState::Requests(next, requests) = resolver.resolve().expect("Init step") else {
            panic!("expected Requests from Init step");
        };
        let mut tx = Some(tx);
        let histories = requests
            .values()
            .flatten()
            .map(|req| {
                let address = address_from_txs_uri(req.uri()).to_string();
                let txs = if address == head {
                    tx.take().into_iter().collect()
                } else {
                    Vec::new()
                };
                (address, txs)
            })
            .collect();
        let Ok(ResolverState::ContentRequests(next, hashes)) =
            next.process_responses(histories).resolve()
        else {
            panic!("expected the first content round");
        };
        assert_eq!(hashes, vec![m]);
        let Ok(ResolverState::ContentRequests(next, hashes)) = next
            .process_content(HashMap::from([(m, announcement_bytes(&announcement))]))
            .resolve()
        else {
            panic!("expected the second content round");
        };
        assert_eq!(hashes, vec![h2]);
        let err = next
            .process_content(HashMap::from([
                (h2, jcs_bytes(&v2)),
                (m, announcement_bytes(&announcement)),
            ]))
            .resolve()
            .expect_err("the first round's hash is not requested in the second");
        assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
        match err.driver_error() {
            Some(DriverError::UnrequestedContent { hash }) => assert_eq!(*hash, m),
            other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
        }
    }

    /// What [`drive_s1_s2_s3`] saw.
    struct S1S2S3 {
        /// The update S1's announcement names: v2's hash.
        h1: Sha256Hash,
        /// The update S2 announces, held nowhere.
        x: Sha256Hash,
        result: Result<ResolutionResult, Btcr2Error>,
        rounds: Vec<Vec<Sha256Hash>>,
    }

    /// The S1/S2/S3 signals, in history order: S1 a CAS signal whose
    /// announcement names h1 (v2's hash), S2 a Singleton signal announcing
    /// an update held nowhere, S3 a CAS signal whose announcement names h3.
    /// Both announcements are in the sidecar; no update is. Answers the
    /// content rounds from the map `content_for` builds from v2.
    fn drive_s1_s2_s3(content_for: impl FnOnce(&Update) -> HashMap<Sha256Hash, Vec<u8>>) -> S1S2S3 {
        let (initial, v2, _v3) = chained_two_updates();
        let did = chained_did(&initial);
        let h1 = v2.json_document_hash();
        let h3 = Sha256Hash::from([0x01; 32]);
        let x = Sha256Hash::from(HELD_NOWHERE);
        let a1 = announcement_naming(&did, h1);
        let a3 = announcement_naming(&did, h3);
        let (m1, m3) = (a1.json_document_hash(), a3.json_document_hash());
        let sidecar = SidecarData::new(None, vec![], Some(vec![a1, a3]), None);
        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::Cas), (2, BeaconType::Cas)],
            &[(0, m1, 100), (1, x, 110), (2, m3, 120)],
            &content_for(&v2),
        );
        S1S2S3 {
            h1,
            x,
            result,
            rounds,
        }
    }

    /// The second content round ends at the first tuple known to fail. In
    /// history order, S1 (CAS) names h1, S2 (Singleton) announces an update
    /// the first round left out, S3 (CAS) names h3. The result is S1's
    /// outcome or S2's MISSING_UPDATE_DATA (resolve.md:152-167); h3 can never
    /// decide it, so the second round is exactly [h1]. With h1 answered, S1
    /// is sound and S2 fails.
    #[test]
    fn the_second_content_round_ends_at_the_first_tuple_known_to_fail() {
        let S1S2S3 {
            h1,
            x,
            result,
            rounds,
        } = drive_s1_s2_s3(|v2| HashMap::from([(v2.json_document_hash(), jcs_bytes(v2))]));
        assert_eq!(rounds, vec![vec![x], vec![h1]]);
        let err = result.expect_err("S2's update is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(x.as_bytes()))
        );
    }

    /// The S1/S2/S3 signals with nothing answered: the second round is still
    /// exactly [h1], and h1 left out is reported, because S1 precedes S2 in
    /// history order.
    #[test]
    fn a_second_round_update_left_out_is_reported_before_a_later_failure() {
        let S1S2S3 {
            h1,
            x,
            result,
            rounds,
        } = drive_s1_s2_s3(|_| HashMap::new());
        assert_eq!(rounds, vec![vec![x], vec![h1]]);
        let err = result.expect_err("S1's update is not available");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!("update_hash={}", hex::encode(h1.as_bytes()))
        );
    }

    // ──────────────────────────────────────────────────────────────────────
    // SMT Beacons end to end: requested like the other beacons, their
    // signals judged by Process SMT Beacon against the sidecar's proofs.
    // ──────────────────────────────────────────────────────────────────────

    /// An SMT signal whose proof and update are both in the sidecar resolves
    /// from the sidecar alone: the proof is found by the signal's root,
    /// verifies for the DID, and its `updateId` names the sidecar's update
    /// (did-btcr2/src/operations/resolve.md:80, :179-181).
    #[test]
    fn an_smt_signal_whose_proof_and_update_are_in_the_sidecar_resolves_without_content() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let h2 = v2.json_document_hash();
        let tree = honest_cohort(&did, Some(h2.as_bytes()));
        let sidecar = SidecarData::new(None, vec![v2], None, Some(vec![tree.smt_proof(&did)]));

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, tree.root_hash(), 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let result = result.expect("the update the SMT Proof names applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// An SMT signal whose proof is in the sidecar but whose update is not
    /// has the update asked for by the hash the proof's `updateId` names, in
    /// one content round (did-btcr2/src/operations/resolve.md:162-164, :181).
    #[test]
    fn an_smt_signal_whose_update_is_only_in_content_takes_one_content_round() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let h2 = v2.json_document_hash();
        let tree = honest_cohort(&did, Some(h2.as_bytes()));
        let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, tree.root_hash(), 100)],
            &HashMap::from([(h2, jcs_bytes(&v2))]),
        );
        assert_eq!(rounds, vec![vec![h2]], "one content round, naming v2");
        let result = result.expect("the update the SMT Proof names applies");
        assert_eq!(result.document_metadata.version_id.get(), 2);
    }

    /// An update an SMT Proof's `updateId` names is hashed with the JSON
    /// Document Hashing algorithm and compared to that hash
    /// (did-btcr2/src/operations/resolve.md:162-166, :181). Content whose raw
    /// SHA-256 is the named hash but which is not in JCS form has another
    /// JSON Document Hash, so it is `INVALID_DID_UPDATE`.
    #[test]
    fn an_answered_smt_named_update_not_in_jcs_form_is_invalid_did_update() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let pretty = serde_json::to_vec_pretty(&v2.json).expect("the update serializes");
        let raw = sha256_of(&pretty);
        let tree = honest_cohort(&did, Some(raw.as_bytes()));
        let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, tree.root_hash(), 100)],
            &HashMap::from([(raw, pretty)]),
        );
        assert_eq!(
            rounds,
            vec![vec![raw]],
            "one content round, naming the raw hash"
        );
        let err = result.expect_err("the supplied update is refused");
        assert_invalid_did_update(raw, &err, "JSON Document Hash of the supplied content");
    }

    /// An SMT Proof rewritten as a bare `updateId` equal to its leaf value
    /// verifies for the same root and DID and names that leaf value as its
    /// update hash (did-btcr2/src/algorithms.md:185-188). No signed update
    /// has that hash: its SHA-256 preimage is the proof's own fields,
    /// `hash(nonce) + updateId` for a leaf with both and `hash(nonce)` for a
    /// nonce-only leaf, or 64 zero bytes for an empty leaf
    /// (did-btcr2/src/algorithms.md:149), and is not JSON. With the rewrite
    /// alone in the sidecar, a content round that answers nothing fails the
    /// resolution with `MISSING_UPDATE_DATA`, and one that serves the
    /// preimage fails it with `INVALID_DID_UPDATE`
    /// (did-btcr2/src/operations/resolve.md:162-166).
    #[test]
    fn an_update_id_only_rewrite_alone_names_no_signed_update() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let nonce = HONEST_NONCE;
        let h2 = v2.json_document_hash();
        let hashed_nonce = sha256_of(&nonce);
        let leaves = [
            (
                "a leaf with a nonce and an updateId",
                Some(nonce.as_slice()),
                Some(h2.as_bytes().as_slice()),
                [hashed_nonce.as_bytes().as_slice(), h2.as_bytes().as_slice()].concat(),
            ),
            (
                "a nonce-only leaf",
                Some(nonce.as_slice()),
                None,
                hashed_nonce.as_bytes().to_vec(),
            ),
            ("an empty leaf", None, None, vec![0u8; 64]),
        ];
        for (leaf, nonce, update_id, preimage) in leaves {
            let tree = Tree::cohort(&did, nonce, update_id);
            let rewrite = SmtProof::from_json_value(update_id_only_rewrite(&tree.smt_proof(&did)))
                .expect("the rewrite parses");
            let named = sha256_of(&preimage);
            assert_eq!(
                rewrite.verify(&did),
                Ok(Some(named)),
                "{leaf}: the rewrite names the hash of the proof's own fields"
            );
            let drive = |content: &HashMap<Sha256Hash, Vec<u8>>| {
                drive_beacon_signals(
                    initial.clone(),
                    Some(SidecarData::new(
                        None,
                        vec![],
                        None,
                        Some(vec![rewrite.clone()]),
                    )),
                    &[(0, BeaconType::SparseMerkleTree)],
                    &[(0, tree.root_hash(), 100)],
                    content,
                )
            };

            let (result, rounds) = drive(&HashMap::new());
            assert_eq!(
                rounds,
                vec![vec![named]],
                "{leaf}: one content round, naming the leaf value"
            );
            let err = result.expect_err("no source holds an update with that hash");
            assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{leaf}: {err:?}");
            assert_eq!(
                err.detail(),
                format!("update_hash={}", hex::encode(named.as_bytes())),
                "{leaf}"
            );

            let (result, rounds) = drive(&HashMap::from([(named, preimage.clone())]));
            assert_eq!(
                rounds,
                vec![vec![named]],
                "{leaf}: one content round, naming the leaf value"
            );
            let err = result.expect_err("the preimage is not a signed update");
            assert_invalid_did_update(named, &err, "is not JSON");
        }
    }

    /// The `MISSING_UPDATE_DATA` detail for an SMT root no sidecar proof has
    /// as its id, with no proof ignored.
    fn no_smt_proof_detail(root: Sha256Hash) -> String {
        format!(
            "smt_root={}: no SMT Proof in the sidecar has this id",
            hex::encode(root.as_bytes())
        )
    }

    /// An SMT signal whose root no sidecar proof has as its id is
    /// `MISSING_UPDATE_DATA` (did-btcr2/src/operations/resolve.md:179), even
    /// with the update in the sidecar, and the proof is never asked of the
    /// caller: it is not content-addressed by its own hash.
    #[test]
    fn an_smt_signal_with_no_proof_in_the_sidecar_is_missing_update_data_without_a_content_round() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let h2 = v2.json_document_hash();
        let root = honest_cohort(&did, Some(h2.as_bytes())).root_hash();
        let sidecar = SidecarData::new(None, vec![v2], None, None);

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, root, 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let err = result.expect_err("a root with no proof fails the resolution");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(err.detail(), no_smt_proof_detail(root));
    }

    /// A sidecar whose only proof has non-zero pad bits in its id ignores it
    /// (did-btcr2/src/operations/resolve.md:82), so the signal's root has no
    /// proof; the detail counts the ignored proof, which resolve.md:64 lets
    /// the resolver report.
    #[test]
    fn an_smt_signal_whose_only_proof_has_a_pad_bit_id_names_the_ignored_proof() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let tree = honest_cohort(&did, Some(v2.json_document_hash().as_bytes()));
        let sidecar = SidecarData::from_json_value(
            serde_json::json!({ "smtProofs": [with_pad_bit_id(tree.proof(&did))] }),
        )
        .expect("a proof with pad bits in its id is ignored, not refused");

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, tree.root_hash(), 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let err = result.expect_err("the only proof is ignored");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "{}; 1 proof in the sidecar was ignored because its id does not decode",
                no_smt_proof_detail(tree.root_hash())
            )
        );
    }

    /// A proof under the signal's root that does not verify for the DID (here
    /// another cohort member's) fails the resolution as `INVALID_SIGNAL_DATA`
    /// (did-btcr2/src/operations/resolve.md:181), the verifier's failure kept
    /// as the cause, and no content is asked.
    #[test]
    fn an_smt_proof_that_does_not_verify_fails_the_resolution_as_invalid_signal_data() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let tree = honest_cohort(&did, Some(v2.json_document_hash().as_bytes()));
        let other = tree.smt_proof(&external_did(COHORT_SEEDS[0]));
        let sidecar = SidecarData::new(None, vec![v2], None, Some(vec![other]));

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, tree.root_hash(), 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let err = result.expect_err("a proof that does not verify fails the resolution");
        assert_eq!(err.code(), ErrorCode::InvalidSignalData, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "smt_root={}: the SMT Proof for this root does not verify for {}",
                hex::encode(tree.root_hash().as_bytes()),
                did.encode()
            )
        );
        assert_eq!(
            assert_keeps_cause::<SmtVerifyError>(&err),
            &SmtVerifyError::RootMismatch
        );
    }

    /// A verified proof without an `updateId` announces no update
    /// (did-btcr2/src/operations/resolve.md:181): the DID stays at its
    /// genesis version and no content is asked.
    #[test]
    fn an_smt_proof_without_an_update_id_leaves_the_did_at_version_1() {
        let (initial, _v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let tree = honest_cohort(&did, None);
        let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(0, BeaconType::SparseMerkleTree)],
            &[(0, tree.root_hash(), 100)],
            &HashMap::new(),
        );
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let result = result.expect("a nonce-only proof announces no update");
        assert_eq!(result.document_metadata.version_id.get(), 1);
    }

    /// The DID's proof and another cohort member's proof under one root
    /// resolve the same in either sidecar order: the member's proof does not
    /// verify for the DID, so it has no effect
    /// (did-btcr2/src/operations/resolve.md:64).
    #[test]
    fn smt_proofs_under_one_root_resolve_the_same_in_either_order() {
        let (initial, v2, _v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let tree = honest_cohort(&did, Some(v2.json_document_hash().as_bytes()));
        let own = tree.smt_proof(&did);
        let other = tree.smt_proof(&external_did(COHORT_SEEDS[0]));
        for (order, proofs) in [
            ("the DID's proof first", vec![own.clone(), other.clone()]),
            ("the member's proof first", vec![other, own]),
        ] {
            let sidecar = SidecarData::new(None, vec![v2.clone()], None, Some(proofs));
            let (result, rounds) = drive_beacon_signals(
                initial.clone(),
                Some(sidecar),
                &[(0, BeaconType::SparseMerkleTree)],
                &[(0, tree.root_hash(), 100)],
                &HashMap::new(),
            );
            assert!(rounds.is_empty(), "{order}: no content round: {rounds:?}");
            let result = result.unwrap_or_else(|e| panic!("{order}: v2 applies: {e:?}"));
            assert_eq!(result.document_metadata.version_id.get(), 2, "{order}");
        }
    }

    /// An SMT signal the sidecar shows fails stops the first content round:
    /// a Singleton signal judged after it, whose update is only in content,
    /// has nothing fetched, and the resolution fails on the SMT root, whether
    /// the root has no proof, only a malformed one, or only one ignored because
    /// its `id` does not decode. An update in front of it, only in content too,
    /// is still asked for.
    #[test]
    fn a_failing_smt_signal_fetches_no_content_for_the_signals_behind_it() {
        let (initial, v2, v3) = chained_two_updates();
        let did = &initial.fields.id;
        let tree = honest_cohort(did, Some(v3.json_document_hash().as_bytes()));
        let honest = tree.proof(did);
        let root = tree.root_hash();
        for (name, smt_proofs, code, detail) in [
            (
                "no proof under the root",
                vec![],
                ErrorCode::MissingUpdateData,
                no_smt_proof_detail(root),
            ),
            (
                "only a malformed proof",
                vec![with_proof_member(honest.clone(), "hashes", None)],
                ErrorCode::InvalidSignalData,
                format!(
                    "smt_root={}: the SMT Proof for this root does not verify for {}",
                    hex::encode(root.as_bytes()),
                    did.encode()
                ),
            ),
            (
                "only a proof whose id does not decode",
                vec![with_proof_member(honest, "id", None)],
                ErrorCode::MissingUpdateData,
                format!(
                    "{}; 1 proof in the sidecar was ignored because its id does not decode",
                    no_smt_proof_detail(root)
                ),
            ),
        ] {
            let case = HeldSignal {
                name: name.to_owned(),
                sidecar: serde_json::json!({ "smtProofs": smt_proofs }),
                beacon_type: BeaconType::SparseMerkleTree,
                signal_bytes: root,
                code,
                detail,
            };
            assert_fetches_nothing_behind(&case, &initial, &v2, &v3);
        }
    }

    /// A Singleton signal judged before a failing SMT signal still has its
    /// missing update asked in the first content round; the resolution then
    /// fails on the SMT root.
    #[test]
    fn a_singleton_signal_before_a_failing_smt_signal_still_has_its_update_asked() {
        let (initial, v2, _v3) = chained_two_updates();
        let h2 = v2.json_document_hash();
        let root = honest_cohort(&initial.fields.id, Some(h2.as_bytes())).root_hash();

        let (result, rounds) = drive_beacon_signals(
            initial,
            None,
            &[(1, BeaconType::SparseMerkleTree)],
            &[(0, h2, 100), (1, root, 110)],
            &HashMap::from([(h2, jcs_bytes(&v2))]),
        );
        assert_eq!(rounds, vec![vec![h2]], "the Singleton update is asked");
        let err = result.expect_err("the SMT root has no proof");
        assert_eq!(err.code(), ErrorCode::MissingUpdateData, "{err:?}");
        assert_eq!(err.detail(), no_smt_proof_detail(root));
    }

    /// A signal of any Beacon Type whose held update is refused at the match
    /// decides the resolution before any content behind it is asked for, so a
    /// content source that is down cannot hide its INVALID_DID_UPDATE: with
    /// nothing in front no content round is asked, and with an update in front
    /// that is only in content, that one alone is.
    #[test]
    fn a_refused_held_update_fetches_no_content_for_the_signals_behind_it() {
        let (initial, v2, v3) = chained_two_updates();
        for case in signals_the_sidecar_shows_fail(&initial.fields.id, &v3) {
            assert_fetches_nothing_behind(&case, &initial, &v2, &v3);
        }
    }

    /// The same for a CAS signal whose held announcement fails for the
    /// resolved DID, one that is not a JSON object included
    /// (did-btcr2/src/operations/resolve.md:174).
    #[test]
    fn a_failing_held_announcement_fetches_no_content_for_the_signals_behind_it() {
        let (initial, v2, v3) = chained_two_updates();
        let did = &initial.fields.id;
        for (name, json, _) in malformed_announcements(did, v3.json_document_hash()) {
            let case = HeldSignal {
                sidecar: serde_json::json!({ "casUpdates": [json] }),
                ..held_announcement_signal(name, &json, &v3)
            };
            assert_fetches_nothing_behind(&case, &initial, &v2, &v3);
        }
    }

    /// Resolve `initial` with `case`'s signal and a later signal of `v3`,
    /// which only content holds, first with nothing in front and then behind
    /// a signal of `v2`, also only in content. Both end with `case`'s error; the first asks no content round, the second one
    /// round, for `v2` alone.
    fn assert_fetches_nothing_behind(
        case: &HeldSignal,
        initial: &InitialDocument,
        v2: &Update,
        v3: &Update,
    ) {
        let name = &case.name;
        let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
        let content = HashMap::from([(h2, jcs_bytes(v2)), (h3, jcs_bytes(v3))]);
        let failing = (1, case.signal_bytes, 110);
        for (signals, expected_rounds) in [
            (vec![failing, (2, h3, 120)], vec![]),
            (vec![(0, h2, 100), failing, (2, h3, 120)], vec![vec![h2]]),
        ] {
            let (result, rounds) = drive_beacon_signals(
                initial.clone(),
                Some(case.sidecar()),
                &[(1, case.beacon_type)],
                &signals,
                &content,
            );
            assert_eq!(rounds, expected_rounds, "{name}: the content rounds");
            let err = result.expect_err(name);
            assert_eq!(err.code(), case.code, "{name}: {err:?}");
            assert!(err.detail().starts_with(&case.detail), "{name}: {err:?}");
        }
    }

    /// A Singleton update the sidecar lacks and an update a sidecar SMT Proof
    /// names that the sidecar lacks are asked in one content round, sorted by
    /// their bytes: what an SMT signal announces is decided from the sidecar
    /// alone, so it joins the first round.
    #[test]
    fn a_missing_singleton_update_and_an_smt_named_update_share_the_first_content_round() {
        let (initial, v2, v3) = chained_two_updates();
        let did = initial.fields.id.clone();
        let (h2, h3) = (v2.json_document_hash(), v3.json_document_hash());
        let tree = honest_cohort(&did, Some(h3.as_bytes()));
        let sidecar = SidecarData::new(None, vec![], None, Some(vec![tree.smt_proof(&did)]));

        let (result, rounds) = drive_beacon_signals(
            initial,
            Some(sidecar),
            &[(1, BeaconType::SparseMerkleTree)],
            &[(0, h2, 100), (1, tree.root_hash(), 110)],
            &HashMap::from([(h2, jcs_bytes(&v2)), (h3, jcs_bytes(&v3))]),
        );
        assert_eq!(rounds.len(), 1, "one content round: {rounds:?}");
        assert_eq!(
            rounds[0],
            byte_order(vec![h2, h3]),
            "distinct, ascending by bytes"
        );
        let result = result.expect("v2 and the update the SMT Proof names apply");
        assert_eq!(result.document_metadata.version_id.get(), 3);
    }

    /// An SMT beacon an applied update adds is requested at the next request
    /// build and its signal is processed as an SMT signal: U1, announced on a
    /// genesis beacon at height 100, adds the beacon; its history carries, at
    /// height 110, a root whose sidecar proof names U2, so the SMT arm decides
    /// the outcome, not the height filter
    /// (did-btcr2/src/operations/resolve.md:142).
    #[test]
    fn an_smt_beacon_an_update_adds_is_scanned_and_its_signal_applies() {
        let (did, initial, u1, u2) = chained_smt_beacon_addition();
        let tree = honest_cohort(&did, Some(u2.json_document_hash().as_bytes()));
        let beacon = chain_first_beacon(&initial);
        let histories = HashMap::from([
            (
                beacon.clone(),
                vec![confirmed_signal_tx(
                    u1.json_document_hash(),
                    100,
                    1_700_000_100,
                    0xe1,
                    &beacon,
                )],
            ),
            (
                ROTATED_BEACON_ADDRESS.to_string(),
                vec![confirmed_signal_tx(
                    tree.root_hash(),
                    110,
                    1_700_000_110,
                    0xe2,
                    ROTATED_BEACON_ADDRESS,
                )],
            ),
        ]);
        let options = ResolutionOptions {
            sidecar_data: Some(SidecarData::new(
                None,
                vec![u1, u2],
                None,
                Some(vec![tree.smt_proof(&did)]),
            )),
            ..test_options()
        };
        let resolver = Resolver::new(initial, options).expect("the options are valid");

        let (result, rounds) =
            drive_histories_answering_content(resolver, histories, &HashMap::new());
        assert!(rounds.is_empty(), "no content round: {rounds:?}");
        let result = result.expect("U1 adds the SMT beacon, whose signal applies U2");
        assert_eq!(result.document_metadata.version_id.get(), 3);
    }
}
