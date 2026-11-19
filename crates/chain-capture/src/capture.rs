//! The capture drive: resolve a vector against a real chain, prove the recording
//! reproduces what the vector states, and only then write its fixture.
//!
//! Capturing a vector is not "download some transactions". It is "resolve this
//! DID for real and keep exactly what the resolver asked for". The resolve runs
//! through the recording transport, so beacon-signal discovery is evidence in the
//! fixture rather than an assumption in a test, and the recording is refused
//! unless it reproduces the vector's own `resolve/output.json`.
//!
//! That is also why no live-network test ships: contacting a real chain happens
//! here, every time an operator runs a capture, and the tool says out loud
//! whether the result is drivable.

use chrono::Utc;
use did_btcr2::document::{ResolutionOptions, ResolutionResult, SidecarData};
use did_btcr2::error::{Btcr2Error, ErrorCode};
use did_btcr2::identifier::Network;
use did_btcr2_client::{
    BtcTransport, Client, DirectoryContentSource, DirectoryStoreError, TransportError,
    UreqTransport,
};
use error_iter::ErrorIter as _;
use onlyerror::Error;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::cas;
use crate::fixture::{self, ChainFixture};
use crate::pace::{Clock, PacePolicy, PaceState, PacedTransport, SystemClock};
use crate::record::{self, Recording, RecordingTransport};
use crate::targets::{self, ExpectedOutcome, VectorTarget};
use crate::validate;

/// Capture-layer failures. Every message names the vector it is about, because a
/// session captures several vectors and a failure that cannot be attributed to a
/// row is a failure the operator has to go looking for.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// The vector, or the endpoint to capture it from, could not be prepared.
    #[error("the vector or its endpoint could not be prepared")]
    Target(#[from] targets::TargetError),

    /// The gate refused the recording, so nothing was written.
    #[error("the recording was refused")]
    Validation(#[from] validate::ValidateError),

    /// The fixture could not be written.
    #[error("the fixture could not be written")]
    Fixture(#[from] fixture::FixtureError),

    /// The vector's sidecar object is not resolution sidecar data: the core's
    /// `INVALID_OPTIONS` refusal is the cause. Built only where the sidecar
    /// is parsed, with no `From` conversion, so another core error passed up
    /// with `?` cannot be reported as a sidecar refusal.
    #[error("the vector's `resolutionOptions.sidecar` is not sidecar data the resolver accepts")]
    Sidecar(#[source] Btcr2Error),

    /// `--vector` names a vector filed under a different chain than `--network`.
    #[error(
        "{vector}: this session captures `{network_dir}`, but that vector is filed under `{filed_under}` — re-run with --network naming its own chain. Every chain produces different txids, block heights and block times, so a vector is only capturable from the chain it was minted on"
    )]
    NetworkMismatch {
        /// The requested vector id.
        vector: String,
        /// The chain the session was pointed at.
        network_dir: String,
        /// The chain the vector is filed under.
        filed_under: String,
    },

    /// A vector's DID names a different chain than the directory it lives in.
    #[error(
        "{vector}: the DID names the {did_network:?} chain but the vector is filed under `{network_dir}` — one of the two is wrong, and capturing would record the wrong chain's transactions under this vector's name"
    )]
    MisfiledVector {
        /// The vector whose DID and directory disagree.
        vector: String,
        /// The directory it lives in.
        network_dir: String,
        /// The chain its DID names.
        did_network: did_btcr2::identifier::Network,
    },

    /// The resolve against the chain failed outright.
    #[error(
        "{vector}: resolving against the chain failed, so nothing was captured for it — check that the endpoint serves this chain and is reachable"
    )]
    ResolveFailed {
        /// The vector being captured.
        vector: String,
        /// The client's own failure.
        #[source]
        source: did_btcr2_client::Error,
    },

    /// The resolve succeeded but did not reproduce what the vector states.
    #[error(
        "{vector}: the resolve does not reproduce the vector's {field} — expected {expected}, got {got}. The capture is refused: either the chain no longer carries what the vector was minted against, or the resolver disagrees with the vector, and writing a fixture would hide which"
    )]
    ResolutionMismatch {
        /// The vector being captured.
        vector: String,
        /// The field that disagrees (`didDocument`, `versionId`, ...).
        field: String,
        /// What the vector states.
        expected: String,
        /// What the resolve produced.
        got: String,
    },

    /// The recording holds no chain tip.
    #[error(
        "{vector}: the capture recorded no chain tip, so the confirmations the fixture pins could not be reproduced — the endpoint answered no `/blocks/tip/height`"
    )]
    NoTip {
        /// The vector being captured.
        vector: String,
    },

    /// The indexer's tip is below the tip the set was recorded against.
    #[error(
        "{vector}: the indexer's tip is {live_tip}, below the recordedTip {recorded_tip} the set was recorded against — the indexer is behind the chain the set was recorded on, so wait for it to catch up or use another endpoint; nothing was written"
    )]
    TipBelowRecorded {
        /// The set being captured.
        vector: String,
        /// The tip the indexer reported.
        live_tip: u32,
        /// The set's `recordedTip`.
        recorded_tip: u32,
    },

    /// The chain has no vector this tool captures.
    #[error(
        "no vector this tool captures is filed under `{network_dir}` — the drivable set is: {drivable}"
    )]
    NoTargets {
        /// The chain the session was pointed at.
        network_dir: String,
        /// The drivable ids, comma-separated.
        drivable: String,
    },

    /// The CAS objects a captured set reads could not be derived from the
    /// suite tree (or the network is no suite network), so whether the session
    /// needs the CAS fixture store is unknown. Sets the session does not
    /// capture are not read.
    #[error("cannot derive the CAS objects the captured sets need")]
    NeededObjects(#[source] cas::CasError),

    /// A set of the session needs content from CAS, and the network's CAS
    /// fixture store could not be opened.
    #[error(
        "cannot open the CAS fixture store at {dir}; capture its objects first (RUNBOOK Part 0)"
    )]
    ContentStore {
        /// The store directory, `<cas root>/<network>`.
        dir: String,
        /// The store's own refusal.
        #[source]
        source: DirectoryStoreError,
    },

    /// A set expecting an error would read CAS objects the store lacks, and
    /// is not listed as withholding them on purpose. The store holds only
    /// what sets expecting a resolved document read, so the resolve would
    /// fail at the missing content, and the gate, which accepts any
    /// specification error for such a set, would record that failure instead
    /// of the set's own.
    #[error(
        "{vector}: the set expects an error, but the CAS fixture store lacks {missing}, which its resolve would read on its success path — the store holds only what sets expecting a resolved document read, so the capture would record a failure at the missing content rather than the set's own error; the set is refused (a set that withholds this content on purpose belongs in WITHHELD_CAS_SETS)"
    )]
    NegativeSetContentMissing {
        /// The set.
        vector: String,
        /// The CIDs the store lacks, comma-separated.
        missing: String,
    },

    /// At least one target in the session failed.
    #[error(
        "{failed} of {total} vector(s) failed to capture; nothing was written for those rows. See the session table above for each failure"
    )]
    SessionIncomplete {
        /// How many rows failed.
        failed: usize,
        /// How many rows were attempted.
        total: usize,
    },
}

/// Build the resolution options for a vector from its `resolutionOptions.sidecar`
/// object, verbatim.
///
/// One assembly, used by capture here; the replay driver in the core crate's
/// resolve tests builds the same options for every main pair this tool
/// captures. Two input rules keep the two in step. The target loader refuses a
/// main input carrying `versionId`, `versionTime` or `minConf`, which replay
/// would honour and this function does not read. And an absent sidecar reads
/// as `{}` on both sides for a set with `signals.json`, and is refused on both
/// sides otherwise. `SidecarData::from_json_value` is
/// necessary AND sufficient for every vector shape: its manual `Deserialize`
/// always builds the update lookup table, and it sets `genesisDocument` from the
/// wire field, which the external-resolve path bridges into the initial document
/// itself (`external_genesis`; the core crate's
/// `resolve_external_bridges_genesis_document_from_serde_path` proves it, and the
/// in-memory `initial_document` field is documented there as the legacy shortcut).
///
/// Do NOT parse `genesisDocument` into an intermediate document and set the
/// in-memory initial document by hand. If capture and replay assembled options
/// differently, capture would validate a path replay never takes, and the
/// refuse-to-write gate could bless a fixture the suite then fails on.
///
/// The tip is required: the core refuses a resolution without one.
pub fn resolution_options_for(
    sidecar: &Value,
    chain_tip_height: u32,
) -> Result<ResolutionOptions, CaptureError> {
    let mut options = ResolutionOptions::default();
    options.sidecar_data =
        Some(SidecarData::from_json_value(sidecar.clone()).map_err(CaptureError::Sidecar)?);
    options.chain_tip_height = Some(chain_tip_height);
    Ok(options)
}

/// How a captured row's `confirmations` came out.
///
/// Three numbers: `expected` is what the set states, `derived` is what the
/// set's record gives, and `observed` is what the resolver reported while
/// resolving against the real chain at the set's `recordedTip`. The observed
/// count must equal the derived one — `0` at genesis, and past it the one the
/// set's `signals.json` gives ([`check_confirmations`]) — and the set states
/// its count as "at least the recorded value" at that tip, so it must not be
/// below the stated one. A written row has passed both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmationsCheck {
    /// The set's stated confirmations, `None` when it states none.
    pub expected: Option<u64>,
    /// The count the set's record gives for the resolved version, `None` for
    /// a set that expects an error.
    pub derived: Option<u64>,
    /// What the resolver reported for this resolve.
    pub observed: Option<u32>,
}

/// Whether a resolver's reported confirmations reproduce a stated count: at
/// or above it, since the stated count is a lower bound.
fn confirmations_reproduce(expected: u64, observed: Option<u32>) -> bool {
    observed.is_some_and(|observed| u64::from(observed) >= expected)
}

/// The two `MISMATCH` forms appear only for a caller of [`emit_to`] that
/// bypasses [`check_outcome`]: on the capture path the outcome check has
/// already refused a reported count other than the derived one, and the loader
/// a stated count above it. A check with no derived count is a set that
/// expects an error, whatever the resolver reported.
impl std::fmt::Display for ConfirmationsCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(derived) = self.derived {
            let Some(observed) = self.observed.filter(|&o| u64::from(o) == derived) else {
                let reported = self.observed.map_or("none".to_string(), |o| o.to_string());
                return write!(f, "{reported} != derived {derived} MISMATCH");
            };
            return match self.expected {
                Some(expected) if confirmations_reproduce(expected, Some(observed)) => {
                    write!(
                        f,
                        "{observed} == derived {derived}, >= stated {expected} ok"
                    )
                }
                Some(expected) => {
                    write!(
                        f,
                        "{observed} == derived {derived}, < stated {expected} MISMATCH"
                    )
                }
                None => write!(f, "{observed} == derived {derived} ok (vector states none)"),
            };
        }
        // No derived count: the set expects an error, so there is no count.
        write!(f, "n/a (vector expects an error)")
    }
}

/// What one captured vector produced, in the terms the operator's summary needs.
#[derive(Debug, Clone)]
pub struct CaptureOutcome {
    /// How many beacon addresses were captured.
    pub addresses: usize,
    /// How many of those returned no transactions. A CAPTURED state, not a
    /// failure: the resolver asked, the chain answered "nothing here", and the
    /// replay must serve that same empty answer.
    pub empty_addresses: usize,
    /// How many beacon signals the capture proved.
    pub signals: usize,
    /// The chain tip the fixture pins: the set's `recordedTip`.
    pub tip_height: u32,
    /// The confirmations check for this row.
    pub confirmations: ConfirmationsCheck,
    /// Where the fixture was written.
    pub path: PathBuf,
}

/// Validate a recording against the set's `signals.json` and, only if it
/// passes, write the fixture under `root`, pinned to the set's `recordedTip`.
///
/// The gate is [`validate::validate_signals`], the exact match with that
/// record. The gate and the write are ONE function so no caller can reorder
/// them. A failure returns before the write, so an existing fixture is left
/// byte-identical — `emit_writes_nothing_when_validation_fails` asserts exactly
/// that.
///
/// `endpoint` records the base URL only and must never carry a credential;
/// neither endpoint this tool contacts uses authentication, and no header, token
/// or query string is recorded.
///
/// The destination is a parameter. Without it, testing the write semantics
/// meant writing into this repository's committed fixture tree and deleting the
/// file afterwards — which a failing assertion in between would skip, leaving a
/// stray file no committed-fixture check would catch, because that ledger is an
/// explicit list rather than a directory scan.
pub fn emit_to(
    root: &Path,
    target: &VectorTarget,
    endpoint: &str,
    addresses: &BTreeMap<String, Vec<Value>>,
    blocks: &BTreeMap<String, Value>,
    observed_confirmations: Option<u32>,
) -> Result<CaptureOutcome, CaptureError> {
    let proved = validate::validate_signals(target, addresses)?;
    let derived = match &target.expected {
        ExpectedOutcome::Resolved {
            version_id,
            confirmations,
            ..
        } => Some(
            target
                .signals
                .derived_confirmations(&target.id, *version_id, *confirmations)?,
        ),
        ExpectedOutcome::Error { .. } => None,
    };
    let tip_height = target.signals.recorded_tip;
    let fixture = ChainFixture {
        captured_at: Utc::now().to_rfc3339(),
        endpoint: endpoint.to_string(),
        network: target.network_dir.clone(),
        vector: target.id.clone(),
        did: target.did.encode().to_string(),
        tip_height,
        signals: proved,
        addresses: addresses.clone(),
        blocks: blocks.clone(),
        // The set's sidecar and expectations stay in the set's own tree.
        sidecar: None,
        expected: None,
    };
    let path = fixture::write_atomic_in(root, &fixture)?;
    // The derived path runs through the crate manifest directory, so it carries
    // `../..` segments; the file exists by now, so report the resolved one. A
    // filesystem that cannot resolve it is not a reason to fail a written
    // capture — fall back to the path as derived.
    let path = std::fs::canonicalize(&path).unwrap_or(path);
    Ok(CaptureOutcome {
        addresses: addresses.len(),
        empty_addresses: addresses.values().filter(|txs| txs.is_empty()).count(),
        signals: fixture.signals.len(),
        tip_height,
        confirmations: ConfirmationsCheck {
            expected: target.expected.confirmations(),
            derived,
            observed: observed_confirmations,
        },
        path,
    })
}

/// Ask the indexer for its current tip, outside the recording.
///
/// Built by hand because the client's own tip request is not reachable from
/// here. The answer decides whether the capture may proceed; it is not fixture
/// data, since a set replays against its `recordedTip`.
fn live_tip<T: BtcTransport>(
    transport: &T,
    base_url: &str,
    vector: &str,
) -> Result<u32, CaptureError> {
    let no_tip = || CaptureError::NoTip {
        vector: vector.to_string(),
    };
    let failed = |source: TransportError| CaptureError::ResolveFailed {
        vector: vector.to_string(),
        source: source.into(),
    };
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("{base_url}/blocks/tip/height"))
        .body(Vec::new())
        .map_err(|e| failed(TransportError::Io(std::io::Error::other(e.to_string()))))?;
    let response = transport.execute(request).map_err(failed)?;
    if !response.status().is_success() {
        return Err(no_tip());
    }
    std::str::from_utf8(response.body())
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or_else(no_tip)
}

/// Capture one vector: resolve it against the chain through the recorder, prove
/// the result, then emit into `out_root`.
///
/// The transport and the clock are parameters so a whole session — pacing,
/// rate-limit retries, the tip check and the write — runs against a scripted
/// indexer in tests exactly as it runs against a hosted one.
///
/// `content` is the CAS fixture store the resolve reads content from
/// ([`content_for_session`]); `None` leaves the client without a content
/// source, which answers every content request not available. Content comes
/// from the store and is never recorded: the recorder wraps only the Esplora
/// transport, so a fixture holds Esplora answers alone.
pub fn capture_one_with<T: BtcTransport + Clone, C: Clock + Clone>(
    target: &VectorTarget,
    base_url: &str,
    transport: T,
    clock: C,
    content: Option<&DirectoryContentSource>,
    out_root: &Path,
) -> Result<CaptureOutcome, CaptureError> {
    // The vector's directory and its DID must name the same chain before a single
    // request goes out: capturing a mutinynet DID's transactions into a regtest
    // row would record the wrong chain under this vector's name.
    let did_network = target.did.components().network();
    if did_network != target.network {
        return Err(CaptureError::MisfiledVector {
            vector: target.id.clone(),
            network_dir: target.network_dir.clone(),
            did_network,
        });
    }

    // One recording, one pace state, and handles over both: the client consumes
    // its transport by value and never gives it back, so the tip check before
    // the resolve and the block fetches after it go through handles of their
    // own. The pace state is shared by every handle so the whole session is
    // spaced as one stream against a hosted indexer. The pacer sits below the
    // recorder because the recorder refuses a non-2xx answer: a rate-limited
    // reply is retried here and never reaches the fixture.
    let recording = Rc::new(RefCell::new(Recording::default()));
    let pace = Rc::new(RefCell::new(PaceState::default()));
    let policy = if target.network == Network::Regtest {
        PacePolicy::unpaced()
    } else {
        PacePolicy::public_indexer()
    };
    let paced =
        || PacedTransport::sharing(transport.clone(), clock.clone(), policy, Rc::clone(&pace));

    // A set states its expected confirmations against its `recordedTip`, so
    // the capture resolves at that tip and the replay reads it back from the
    // fixture. A live tip below it means the indexer is behind the chain the
    // set was recorded on, and nothing it serves can reproduce the set.
    let recorded_tip = target.signals.recorded_tip;
    let live = live_tip(&paced(), base_url, &target.id)?;
    if live < recorded_tip {
        return Err(CaptureError::TipBelowRecorded {
            vector: target.id.clone(),
            live_tip: live,
            recorded_tip,
        });
    }

    let recorder = RecordingTransport::sharing(paced(), Rc::clone(&recording));
    let options = resolution_options_for(&target.sidecar, recorded_tip)?;
    let resolved = match content {
        Some(store) => Client::new(base_url.to_string(), recorder)
            .with_content_source(store.clone())
            .resolve(&target.did, options),
        None => Client::new(base_url.to_string(), recorder).resolve(&target.did, options),
    };

    // The expected-output check. This is where a real chain is contacted on every
    // run, which is why no live-network test ships: a capture is accepted only
    // when it reproduces the vector's own stated resolution, so a substituted or
    // partial body set cannot pass. `None` means the set expects an error and
    // the resolve failed with one; its recording is still the fixture.
    let result = check_outcome(target, resolved, &recording.borrow().addresses)?;
    let observed_confirmations = result.as_ref().map(|r| r.document_metadata.confirmations);

    // The confirming block of every announcement, whether or not the resolve
    // asked for it: a replay under a `versionTime` bound reads its
    // `mediantime`, and a capture without it cannot host that probe.
    let addresses = recording.borrow().addresses.clone();
    let blocks_transport = RecordingTransport::sharing(paced(), Rc::clone(&recording));
    record::capture_announcement_blocks(&blocks_transport, base_url, &addresses).map_err(
        |source| CaptureError::ResolveFailed {
            vector: target.id.clone(),
            source: source.into(),
        },
    )?;

    // The pinned resolve never fetches the tip, so the recorder holds none;
    // the fixture pins the set's own.
    let recorded = recording.borrow();
    emit_to(
        out_root,
        target,
        base_url,
        &recorded.addresses,
        &recorded.blocks,
        observed_confirmations,
    )
}

/// Judge a resolve against what the set says it produces.
///
/// A resolved expectation is compared on `didDocument`, `versionId`,
/// `deactivated` and `confirmations` ([`check_confirmations`]). A resolve that
/// fails is refused with the client's own error. Between the flag and the
/// confirmations, the recorded `addresses` must match the set's `signals.json`
/// ([`validate::validate_signals`]): the confirmations are derived from that
/// record, so a record the chain contradicts is reported as that and not as a
/// resolver mismatch. It runs only once the first three match, because only
/// then has the resolver fetched every beacon the stated version depends on;
/// before that, a partial recording would blame the record for a resolver
/// fault.
///
/// An expected error is satisfied by any failure that carries a specification
/// error code, whatever the code: the capture only proves the chain makes the
/// resolve fail with a specification error. Which code is right is the test
/// harness's judgement, made through its single pinned divergence table on the
/// run that follows the capture — a second table here would have to gain the
/// same entries, and nothing could check that the two agree. A success, a
/// failure with no specification code (a transport or endpoint fault), or a
/// failure coded `INTERNAL_ERROR` (a driver precondition or another internal
/// fault: the recording did not give the resolver what it asked for, which
/// says nothing about the DID) is refused.
///
/// Returns the resolution for a resolved expectation and `None` for a
/// reproduced error.
fn check_outcome(
    target: &VectorTarget,
    resolved: Result<ResolutionResult, did_btcr2_client::Error>,
    addresses: &BTreeMap<String, Vec<Value>>,
) -> Result<Option<ResolutionResult>, CaptureError> {
    let mismatch = |field: &str, expected: String, got: String| CaptureError::ResolutionMismatch {
        vector: target.id.clone(),
        field: field.to_string(),
        expected,
        got,
    };
    let failed = |source| CaptureError::ResolveFailed {
        vector: target.id.clone(),
        source,
    };

    match &target.expected {
        ExpectedOutcome::Error { code } => match resolved {
            Err(e)
                if e.spec_code()
                    .is_some_and(|code| code != ErrorCode::InternalError) =>
            {
                Ok(None)
            }
            Err(e) => Err(failed(e)),
            Ok(result) => Err(mismatch(
                "error",
                format!("an error (the set records {code})"),
                format!("resolved versionId {}", result.document_metadata.version_id),
            )),
        },
        ExpectedOutcome::Resolved {
            document,
            version_id,
            deactivated,
            confirmations,
        } => {
            let result = resolved.map_err(failed)?;
            let resolved_document: &Value = result.document.as_ref();
            if resolved_document != document {
                return Err(mismatch(
                    "didDocument",
                    pretty(document),
                    pretty(resolved_document),
                ));
            }
            let resolved_version_id = result.document_metadata.version_id.get();
            if resolved_version_id != *version_id {
                return Err(mismatch(
                    "versionId",
                    version_id.to_string(),
                    resolved_version_id.to_string(),
                ));
            }
            if result.document_metadata.deactivated != *deactivated {
                return Err(mismatch(
                    "deactivated",
                    deactivated.to_string(),
                    result.document_metadata.deactivated.to_string(),
                ));
            }
            // The chain must match signals.json before the confirmations
            // derived from it are judged; the document, versionId and flag
            // have matched, so the resolver fetched every beacon the stated
            // version depends on.
            validate::validate_signals(target, addresses)?;
            check_confirmations(target, resolved_version_id, *confirmations, &result)?;
            Ok(Some(result))
        }
    }
}

/// Judge the resolver's reported `confirmations` for a resolve that reached
/// `version_id` at the set's `recordedTip`.
///
/// The expected count is derived from the record alone
/// ([`CaptureSignals::derived_confirmations`](targets::CaptureSignals::derived_confirmations)):
/// `0` at genesis, where no update was applied, and past genesis
/// `recordedTip - height + 1`, where `height` is the block of the
/// `signals.json` entry announcing the update that produced the resolved
/// version (the earliest, for a repeated announcement). The resolver's report
/// must EQUAL that count. The equality is what tells a resolver that anchors
/// its count on the right block from one that anchors it on an earlier one:
/// the signals gate pins every announcement's height, but not which of them
/// the resolver counted from, and an earlier anchor only ever reports more. At
/// genesis, where every set states `0`, it refuses any count at all.
///
/// The stated count is a lower bound: the set's contract is that at
/// `recordedTip` each count is at least the recorded value, and some sets
/// state one below what their own record gives. That it does not exceed the
/// derived count is a property of the set's own files, which the loader has
/// already checked; it is checked again here, BEFORE the equality, so a
/// target built some other way still reports a set inconsistent with its
/// record as that and not as a resolver mismatch.
fn check_confirmations(
    target: &VectorTarget,
    version_id: u64,
    stated: Option<u64>,
    result: &ResolutionResult,
) -> Result<(), CaptureError> {
    let derived = target
        .signals
        .derived_confirmations(&target.id, version_id, stated)?;
    let observed = result.document_metadata.confirmations;
    if u64::from(observed) == derived {
        return Ok(());
    }
    let expected = match target.signals.announcing_height(version_id) {
        Some(height) => format!(
            "{derived} (recordedTip {} - announcing block {height} + 1)",
            target.signals.recorded_tip
        ),
        None => format!("{derived} (no update applied)"),
    };
    Err(CaptureError::ResolutionMismatch {
        vector: target.id.clone(),
        field: "confirmations".to_string(),
        expected,
        got: observed.to_string(),
    })
}

/// A JSON value as pretty text, for an error an operator has to read.
fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

/// The CAS fixture store a session's sets read their content from, or `None`
/// when none of them needs any.
///
/// The capture gate resolves each set, so a set whose genesis document, update
/// or CAS Announcement is served from CAS needs that content. It is read from
/// the repository's CAS fixture store, `<cas_root>/<network_dir>/`, through the
/// client's content source: the same bytes the replay in the core crate's tests
/// reads. No gateway is involved, and no content enters a chain fixture.
///
/// What each of `targets` would read from CAS on its success path is derived
/// from the suite tree, one set at a time ([`cas::objects_for`]), negatives
/// included: a set expecting an error whose derivation names objects opens the
/// store, without its objects joining the store's exact set
/// ([`cas::needed_objects`]). A set that is not among `targets` is never read,
/// so a fault in it does not stop the session; a fault in a target does, as
/// [`CaptureError::NeededObjects`].
///
/// The exact set holds only what sets expecting a resolved document read, so
/// the store cannot serve content only a set expecting an error reads. Such a
/// set would fail at the missing content, and the gate, which accepts any
/// specification error for it, would record that failure in place of the
/// set's own. A set expecting an error must therefore find every object it
/// derives in the store, unless [`targets::WITHHELD_CAS_SETS`] lists it as
/// withholding content on purpose; otherwise it is refused, before any
/// request, as [`CaptureError::NegativeSetContentMissing`].
///
/// The store is opened only when a target's derivation names CAS objects, so a
/// `--test-suite-root` or `--out` capture of a set with no CAS content runs on
/// a network that has no `fixtures/cas/<network>/`. [`DirectoryContentSource::open`]
/// itself stays strict: a set whose derivation names content fails here, as
/// [`CaptureError::ContentStore`], when the store cannot be opened, before any
/// request goes out. That includes a set expecting an error whose resolve
/// would fail before it reads any content: the derivation does not model
/// where a failing resolve stops.
pub fn content_for_session(
    suite_root: &Path,
    cas_root: &Path,
    network_dir: &str,
    targets: &[VectorTarget],
) -> Result<Option<DirectoryContentSource>, CaptureError> {
    cas::suite_network(network_dir).map_err(CaptureError::NeededObjects)?;
    let mut used = false;
    // The sets expecting an error that must find their objects in the store.
    let mut held_to_the_store = Vec::new();
    for target in targets {
        let objects = cas::objects_for(suite_root, network_dir, &target.id)
            .map_err(CaptureError::NeededObjects)?;
        used |= !objects.is_empty();
        if matches!(target.expected, ExpectedOutcome::Error { .. })
            && !objects.is_empty()
            && !targets::WITHHELD_CAS_SETS.contains(&target.id.as_str())
        {
            held_to_the_store.push((&target.id, objects));
        }
    }
    if !used {
        return Ok(None);
    }
    let dir = cas_root.join(network_dir);
    let store =
        DirectoryContentSource::open(&dir).map_err(|source| CaptureError::ContentStore {
            dir: dir.display().to_string(),
            source,
        })?;
    for (vector, objects) in held_to_the_store {
        let missing: Vec<String> = objects
            .iter()
            .filter(|object| !store.cids().any(|cid| *cid == object.cid))
            .map(|object| object.cid.to_string())
            .collect();
        if !missing.is_empty() {
            return Err(CaptureError::NegativeSetContentMissing {
                vector: vector.clone(),
                missing: missing.join(", "),
            });
        }
    }
    Ok(Some(store))
}

/// Run a capture session: every drivable vector on `network_dir`, or the single
/// one named by `vector`.
///
/// The endpoint is resolved first, so an operator who forgot `--esplora-url` on a
/// chain with no hosted endpoint is told so before anything else happens.
///
/// With `suite_root`, the one set `vector` names is read from that root rather
/// than from the allow-listed test-suite tree, and it must carry
/// `signals.json`. `out` redirects every fixture of the session; without it they
/// land in the repository's own fixture tree.
///
/// Content served from CAS is read from the repository's CAS fixture store,
/// opened once for the session and only when one of its sets needs it
/// ([`content_for_session`]).
pub fn run(
    network_dir: &str,
    esplora_url: Option<String>,
    vector: Option<String>,
    suite_root: Option<PathBuf>,
    out: Option<PathBuf>,
) -> Result<(), CaptureError> {
    let base_url = targets::endpoint(network_dir, esplora_url)?;

    let selected = match vector {
        Some(id) => {
            let filed_under = id.split('/').next().unwrap_or_default();
            if filed_under != network_dir {
                return Err(CaptureError::NetworkMismatch {
                    vector: id.clone(),
                    network_dir: network_dir.to_string(),
                    filed_under: filed_under.to_string(),
                });
            }
            match &suite_root {
                Some(root) => vec![targets::load_in(root, &id)?],
                None => vec![targets::load(&id)?],
            }
        }
        None => targets::load_all(network_dir)?,
    };
    if selected.is_empty() {
        return Err(CaptureError::NoTargets {
            network_dir: network_dir.to_string(),
            drivable: targets::DRIVABLE_VECTORS.join(", "),
        });
    }

    // The endpoint was resolved without a request, so none has gone out yet.
    let content = content_for_session(
        &suite_root.unwrap_or_else(targets::test_suite_root),
        &cas::cas_root(),
        network_dir,
        &selected,
    )?;

    let out_root = out.unwrap_or_else(fixture::fixture_root);
    let rows: Vec<(String, Result<CaptureOutcome, CaptureError>)> = selected
        .iter()
        .map(|target| {
            (
                target.id.clone(),
                capture_one_with(
                    target,
                    &base_url,
                    UreqTransport::new(),
                    SystemClock,
                    content.as_ref(),
                    &out_root,
                ),
            )
        })
        .collect();

    // The session's own report goes to stderr, so a shell pipeline reading
    // stdout is unaffected by it.
    eprint!("{}", render_summary(network_dir, &base_url, &rows));

    let failed = rows.iter().filter(|(_, row)| row.is_err()).count();
    if failed > 0 {
        return Err(CaptureError::SessionIncomplete {
            failed,
            total: rows.len(),
        });
    }
    Ok(())
}

/// One row of the operator's session table.
///
/// An address captured with no transactions is reported in the `empty` column as
/// a CAPTURED state — the resolver asked and the chain answered "nothing here".
/// Only an address that was never captured is a failure, and only at replay.
fn render_row(id: &str, row: &Result<CaptureOutcome, CaptureError>) -> String {
    match row {
        Ok(outcome) => format!(
            "  {:<24}{:>6}{:>7}{:>9}  {:<52}  {}\n",
            id,
            outcome.addresses,
            outcome.empty_addresses,
            outcome.signals,
            outcome.confirmations.to_string(),
            outcome.path.display(),
        ),
        Err(error) => format!("  {id:<24}FAILED, nothing written: {}\n", error_line(error)),
    }
}

/// An error and its whole cause chain on one line.
///
/// A `#[from]` variant's own message names only the step that failed and the
/// detail lives one level down, so a row that printed only the top line would
/// tell the operator that something failed without saying what.
fn error_line(error: &CaptureError) -> String {
    let mut out = error.to_string();
    for source in error.sources().skip(1) {
        out.push_str(" | caused by: ");
        out.push_str(&source.to_string());
    }
    out
}

/// The operator-facing session summary: which vectors are now drivable, which
/// failed and why, and — on a chain whose vectors state `confirmations` — the
/// tip those counts were measured against.
///
/// Capture-time validation is this tool's operator-facing artifact. A session
/// must end with the operator knowing exactly what is now drivable, without
/// reading any code.
fn render_summary(
    network_dir: &str,
    endpoint: &str,
    rows: &[(String, Result<CaptureOutcome, CaptureError>)],
) -> String {
    let mut out = format!("capture session: {network_dir} via {endpoint}\n");
    out.push_str(&format!(
        "  {:<24}{:>6}{:>7}{:>9}  {:<52}  {}\n",
        "vector", "addrs", "empty", "signals", "confirmations", "fixture"
    ));
    for (id, row) in rows {
        out.push_str(&render_row(id, row));
    }

    let drivable: Vec<&str> = rows
        .iter()
        .filter(|(_, row)| row.is_ok())
        .map(|(id, _)| id.as_str())
        .collect();
    if drivable.is_empty() {
        out.push_str("  drivable now: none — no fixture was written this session\n");
    } else {
        out.push_str(&format!("  drivable now: {}\n", drivable.join(", ")));
    }
    for (id, row) in rows {
        if let Err(error) = row {
            out.push_str(&format!("  failed: {id} — {}\n", error_line(error)));
        }
    }

    // The fixtures written above replay from their files whatever the chain
    // does next; the tip is stated so the operator knows what a later
    // re-capture has to be taken against. A capture pinned to a set's
    // `recordedTip` can be repeated for as long as the live tip is at or above
    // it and the beacon has announced nothing above it, since the tool pins the
    // same tip again and refuses either.
    //
    // Sets need not share one `recordedTip`: sets recorded one after another
    // on a live chain each carry the tip of their own moment. The footer then
    // states the range rather than naming one set's tip as if every row had
    // been measured against it.
    let tip_range = rows
        .iter()
        .filter_map(|(_, row)| row.as_ref().ok())
        .filter(|outcome| {
            outcome.confirmations.derived.is_some() || outcome.confirmations.expected.is_some()
        })
        .map(|outcome| outcome.tip_height)
        .fold(None, |range: Option<(u32, u32)>, tip| {
            Some(range.map_or((tip, tip), |(low, high)| (low.min(tip), high.max(tip))))
        });
    const RECAPTURE_RULE: &str = "The fixtures replay from their files regardless; a \
         re-capture works as long as the live tip is at or above the recordedTip and no \
         announcement has been confirmed above it — the tool refuses either.";
    match tip_range {
        Some((low, high)) if low != high => out.push_str(&format!(
            "  tips {low}..={high}: every confirmations expectation captured above is \
             measured against its own set's recordedTip, which ranges from {low} to \
             {high} across these sets. {RECAPTURE_RULE}\n"
        )),
        Some((tip, _)) => out.push_str(&format!(
            "  tip {tip}: every confirmations expectation captured above is measured \
             against the set's recordedTip, {tip}. {RECAPTURE_RULE}\n"
        )),
        None => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::{CaptureSignals, SignalRecord, TargetError};
    use crate::test_addresses::{BEACON_REGTEST, CHANGE_REGTEST, OTHER, input_from};
    use crate::validate::{ValidateError, update_hashes};
    use did_btcr2::identifier::{Did, Network, Sha256Hash};
    use serde_json::json;
    use std::str::FromStr as _;

    /// The DID of `regtest/k1/qgph7nre`, so the synthetic targets below carry a
    /// real identifier rather than one this test invented.
    const REGTEST_DID: &str =
        "did:btcr2:k1qgph7nrekhzerkmsktp8l7rdtpxh2mw45xp6e90sjvxszpz6au0grssegjx6z";

    /// A vector's `resolutionOptions.sidecar`, read from the tree.
    ///
    /// Read directly rather than through `targets::load`: the shapes are what
    /// matter here, not the rows, so a test names the set whose sidecar has the
    /// shape it exercises.
    fn vendor_sidecar(id: &str) -> Value {
        let path = targets::test_suite_root()
            .join(id)
            .join("resolve/input.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: must be readable ({e})", path.display()));
        let input: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("{}: must be JSON ({e})", path.display()));
        let sidecar = input["resolutionOptions"]["sidecar"].clone();
        assert!(
            sidecar.is_object(),
            "{id}: this test is about a sidecar OBJECT; the tree no longer has one"
        );
        sidecar
    }

    /// The sidecar data inside a set of options, rendered two ways.
    ///
    /// The wire view is `SidecarData`'s own `Serialize` (the four spec fields).
    /// The debug view is the only public window onto the two NON-wire fields —
    /// the update lookup table the resolver's hot path reads, and the legacy
    /// in-memory initial document this assembly must leave alone — both of which
    /// are crate-private in the core with no accessor.
    fn sidecar_views(options: &ResolutionOptions) -> (Value, String) {
        let data = options
            .sidecar_data
            .as_ref()
            .expect("the assembly always sets sidecar data");
        (
            serde_json::to_value(data).expect("sidecar data serializes to its wire form"),
            format!("{data:?}"),
        )
    }

    /// A minimal signed update the core crate accepts, targeting `version`.
    fn update(version: u64, salt: &str) -> Value {
        json!({
            "@context": did_btcr2::UPDATE_CONTEXT,
            "targetVersionId": version,
            "sourceHash": "AHcGbJ3OGSIrjVTIHFbIc2OEA25EDtMOM1uXBlw2qDQ",
            "targetHash": "hduKs2Pj2VpUueLkvWLSR5MeSjTYgKPO02H9zrqjUKw",
            "patch": [{ "op": "replace", "path": "/service/0/serviceEndpoint", "value": salt }],
            "proof": {
                "@context": did_btcr2::UPDATE_CONTEXT,
                "type": "DataIntegrityProof",
                "cryptosuite": "bip340-jcs-2025",
                "verificationMethod": format!("{REGTEST_DID}#initialKey"),
                "proofPurpose": "capabilityInvocation",
                "capability": format!("urn:zcap:root:did%3Abtcr2%3A{REGTEST_DID}"),
                "capabilityAction": "Write",
                "proofValue": "z4uLUfMjfUufPGgeXa9ZgJ1DR7bnH7FAkHVf83ebT1C4iwFtiJPPNgStUrT9cpV2h8PKdN6RH4TFJgrRd7APPBqWA",
            },
        })
    }

    /// A target that does not need the test-suite submodule to exist, filed under
    /// `vector` so a test can write to a throwaway fixture path.
    fn synthetic_target(vector: &str, sidecar: Value, confirmations: Option<u64>) -> VectorTarget {
        VectorTarget {
            id: vector.to_string(),
            network_dir: "regtest".to_string(),
            network: Network::Regtest,
            did: Did::from_str(REGTEST_DID).expect("a vendor DID parses"),
            sidecar,
            expected: ExpectedOutcome::Resolved {
                document: json!({ "id": REGTEST_DID }),
                version_id: 2,
                deactivated: false,
                confirmations,
            },
            // Update 1 announced in block 208 against tip 212: a resolve that
            // reaches version 2 there counts 5 confirmations. A test that runs
            // the gate replaces it with a record its bodies carry.
            signals: announcement_record([0x11; 32], 208, 212),
        }
    }

    /// The `signals.json` record of [`announcement`]'s transaction on
    /// [`BEACON_REGTEST`], against `recorded_tip`.
    fn announcement_record(hash: [u8; 32], height: u32, recorded_tip: u32) -> CaptureSignals {
        CaptureSignals {
            recorded_tip,
            entries: vec![SignalRecord {
                update: Some(1),
                duplicate: false,
                address: BEACON_REGTEST.to_string(),
                txid: "a1".repeat(32),
                block_height: height,
                block_hash: "00".repeat(32),
                signal_bytes: hash,
                recorded_tip,
                cohort: None,
            }],
        }
    }

    /// An Esplora transaction body announcing `hash` in its last output,
    /// spending from `from`.
    fn announcement(hash: [u8; 32], height: u32, from: &str) -> Value {
        let body = json!({
            "txid": "a1".repeat(32),
            "version": 2,
            "locktime": 0,
            "vin": [input_from(from)],
            "vout": [
                { "scriptpubkey": "0014abababababababababababababababababababab", "value": 0 },
                { "scriptpubkey": format!("6a20{}", hex::encode(hash)), "value": 0 },
            ],
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": height,
                "block_hash": "00".repeat(32),
                "block_time": 1_700_000_000i64,
            },
        });
        let parsed: esploda::esplora::Transaction =
            serde_json::from_value(body.clone()).expect("the announcement body deserializes");
        let beacon = from
            .parse::<esploda::bitcoin::Address<esploda::bitcoin::address::NetworkUnchecked>>()
            .expect("a test address parses")
            .assume_checked();
        assert!(
            did_btcr2::beacon::spends_from(&parsed, &beacon),
            "announcement builder does not spend from {from}"
        );
        body
    }

    fn bodies(entries: Vec<(&str, Vec<Value>)>) -> BTreeMap<String, Vec<Value>> {
        entries
            .into_iter()
            .map(|(address, txs)| (address.to_string(), txs))
            .collect()
    }

    /// A scratch fixture root unique to one test, removed by the test itself.
    ///
    /// Every emission test writes HERE. Writing into the repository's own
    /// `fixtures/chain/` and deleting afterwards left a stray file whenever an
    /// assertion in between failed, and `ALL_CHAIN_FIXTURES` is an explicit list
    /// rather than a directory scan, so nothing would have caught it before a
    /// `git add .` did.
    fn scratch_root(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "chain-capture-emit-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch fixture root is creatable");
        dir
    }

    #[test]
    fn an_empty_sidecar_yields_no_updates_and_no_genesis_document() {
        // The loader reads an absent sidecar as `{}`, and no set in the tree
        // ships an empty one, so the shape is built here.
        let options = resolution_options_for(&json!({}), 212)
            .expect("an empty sidecar object is valid sidecar data");
        let (wire, debug) = sidecar_views(&options);

        assert_eq!(
            wire,
            json!({ "updates": [] }),
            "an empty sidecar carries no updates and no genesis document: {wire}"
        );
        assert!(
            debug.contains("update_lookup_table: {}"),
            "the lookup table is empty: {debug}"
        );
        assert_eq!(options.chain_tip_height, Some(212));
    }

    /// A sidecar the core refuses is reported as `CaptureError::Sidecar`,
    /// the core's `INVALID_OPTIONS` refusal kept as its source.
    #[test]
    fn a_sidecar_the_core_refuses_is_a_sidecar_error_with_the_refusal_as_source() {
        let err =
            resolution_options_for(&json!([]), 212).expect_err("an array is not sidecar data");
        let CaptureError::Sidecar(refusal) = &err else {
            panic!("expected CaptureError::Sidecar, got {err:?}");
        };
        assert_eq!(refusal.code(), ErrorCode::InvalidOptions, "{refusal:?}");
        let source = std::error::Error::source(&err).expect("the refusal is the source");
        assert!(
            source.downcast_ref::<Btcr2Error>().is_some(),
            "the source is the core's error: {source:?}"
        );
    }

    /// A session whose sets need no CAS content opens no store, so it runs on
    /// a network whose CAS root has no `<network>/` directory, and the CAS
    /// root is left as it was.
    #[test]
    fn a_set_needing_no_content_captures_without_a_cas_store() {
        if !targets::test_suite_present() {
            return;
        }
        let suite = targets::test_suite_root();
        // test-suite/regtest/k1/qgp040ju: its update travels in the sidecar.
        let id = "regtest/k1/qgp040ju";
        let objects = cas::objects_for(&suite, "regtest", id).expect("the set's needs derive");
        assert!(objects.is_empty(), "{id} needs no CAS object: {objects:?}");
        let target = targets::load(id).expect("a drivable set loads");
        let cas_root = scratch_root("no-content-cas");

        let content = content_for_session(&suite, &cas_root, "regtest", &[target])
            .expect("a session needing no content needs no store");
        assert!(content.is_none(), "no store is opened");
        assert_eq!(
            std::fs::read_dir(&cas_root)
                .expect("the scratch CAS root is readable")
                .count(),
            0,
            "nothing is created under the CAS root"
        );
        std::fs::remove_dir_all(&cas_root).expect("the scratch CAS root is removable");
    }

    /// A set that needs CAS content fails when its network's store cannot be
    /// opened. The check needs no transport, and `run` makes it before the
    /// first capture, so no request goes out. With the committed store, the
    /// store opened serves every object the set needs.
    #[test]
    fn a_cas_set_without_its_store_is_refused_before_any_request() {
        use did_btcr2_client::ContentSource as _;
        if !targets::test_suite_present() {
            return;
        }
        let suite = targets::test_suite_root();
        // test-suite/regtest/x1/qg5kgjm0: a CAS cohort member whose update and
        // CAS Announcement are served from CAS.
        let id = "regtest/x1/qg5kgjm0";
        let target = targets::load(id).expect("a CAS cohort set loads");
        let cas_root = scratch_root("missing-cas");

        let error =
            content_for_session(&suite, &cas_root, "regtest", std::slice::from_ref(&target))
                .expect_err("a CAS set without its store is refused");
        let CaptureError::ContentStore { dir, source } = &error else {
            panic!("expected CaptureError::ContentStore, got {error:?}");
        };
        assert_eq!(*dir, cas_root.join("regtest").display().to_string());
        assert!(
            matches!(source, DirectoryStoreError::Unreadable { .. }),
            "{source:?}"
        );
        assert!(
            !cas_root.join("regtest").exists(),
            "the refusal creates no store"
        );
        std::fs::remove_dir_all(&cas_root).expect("the scratch CAS root is removable");

        let store = content_for_session(&suite, &cas::cas_root(), "regtest", &[target])
            .expect("the committed store opens")
            .expect("a CAS set needs the store");
        let needed = cas::needed_objects(&suite, "regtest").expect("the regtest needs derive");
        let wanted: Vec<&cas::NeededObject> = needed
            .values()
            .filter(|object| object.users.iter().any(|user| user == id))
            .collect();
        assert!(!wanted.is_empty(), "{id} needs CAS objects");
        for object in wanted {
            assert!(
                store
                    .fetch(&object.cid)
                    .expect("an open store never fails")
                    .is_some(),
                "{id}: the store holds {} ({})",
                object.cid,
                object.role
            );
        }
    }

    /// An SMT-beacon set whose genesis document and update come from CAS is
    /// refused without its store before any request, like a CAS-beacon set; the
    /// committed store serves both objects.
    #[test]
    fn an_smt_set_reading_cas_without_its_store_is_refused_before_any_request() {
        use did_btcr2_client::ContentSource as _;
        if !targets::test_suite_present() {
            return;
        }
        let suite = targets::test_suite_root();
        // test-suite/regtest/x1/qfgm2swr (cohort smt-11): the sidecar carries
        // its SMT proof, but neither its genesis document nor its update.
        let id = "regtest/x1/qfgm2swr";
        let target = targets::load(id).expect("an SMT cohort set loads");
        let cas_root = scratch_root("missing-cas-smt");

        let error =
            content_for_session(&suite, &cas_root, "regtest", std::slice::from_ref(&target))
                .expect_err("an SMT set reading CAS without its store is refused");
        let CaptureError::ContentStore { dir, source } = &error else {
            panic!("expected CaptureError::ContentStore, got {error:?}");
        };
        assert_eq!(*dir, cas_root.join("regtest").display().to_string());
        assert!(
            matches!(source, DirectoryStoreError::Unreadable { .. }),
            "{source:?}"
        );
        assert!(
            !cas_root.join("regtest").exists(),
            "the refusal creates no store"
        );
        std::fs::remove_dir_all(&cas_root).expect("the scratch CAS root is removable");

        let store = content_for_session(&suite, &cas::cas_root(), "regtest", &[target])
            .expect("the committed store opens")
            .expect("an SMT set reading CAS needs the store");
        let wanted = cas::objects_for(&suite, "regtest", id).expect("the set derives");
        let roles: Vec<&cas::Role> = wanted.iter().map(|object| &object.role).collect();
        assert!(
            matches!(
                roles.as_slice(),
                [cas::Role::Genesis { .. }, cas::Role::Update]
            ),
            "{id}: {roles:?}"
        );
        for object in &wanted {
            assert!(
                store
                    .fetch(&object.cid)
                    .expect("an open store never fails")
                    .is_some(),
                "{id}: the store holds {} ({})",
                object.cid,
                object.role
            );
        }
    }

    /// A network the needed-object derivation refuses is reported as that,
    /// with the derivation's refusal as the source.
    #[test]
    fn content_for_session_reports_a_needed_set_it_cannot_derive() {
        let root = scratch_root("needed-refused");
        let error = content_for_session(&root, &root, "bogus", &[])
            .expect_err("`bogus` is no suite network");
        assert!(
            matches!(
                error,
                CaptureError::NeededObjects(cas::CasError::UnknownNetwork(ref n)) if n == "bogus"
            ),
            "{error:?}"
        );
        std::fs::remove_dir_all(&root).expect("the scratch root is removable");
    }

    /// A negative set whose derivation names CAS objects opens the store,
    /// and the object it reads stays out of the store's exact set.
    #[test]
    fn a_negative_set_that_reads_cas_opens_the_store() {
        use did_btcr2_client::ContentSource as _;
        if !targets::test_suite_present() {
            return;
        }
        let suite = targets::test_suite_root();
        // test-suite/regtest/x1/qfuuz6h4/resolve/output.json expects
        // MISSING_UPDATE_DATA, "Signed update not found in CAS": its one
        // Singleton signal names an update the sidecar does not carry, and the
        // update is withheld from CAS.
        let id = "regtest/x1/qfuuz6h4";
        let target = targets::load(id).expect("a drivable negative set loads");
        assert!(
            matches!(
                target.expected,
                targets::ExpectedOutcome::Error { ref code } if code == "MISSING_UPDATE_DATA"
            ),
            "{:?}",
            target.expected
        );

        let objects = cas::objects_for(&suite, "regtest", id).expect("the set's needs derive");
        let [update] = objects.as_slice() else {
            panic!("{id} reads one object from CAS: {objects:?}");
        };
        assert_eq!(update.role, cas::Role::Update);
        assert_eq!(update.users, vec![id.to_string()]);
        let needed = cas::needed_objects(&suite, "regtest").expect("the regtest needs derive");
        assert!(
            needed
                .values()
                .all(|object| !object.users.iter().any(|user| user == id)),
            "a negative set joins no exact-set entry"
        );
        assert!(
            !needed.contains_key(&update.cid.to_string()),
            "the withheld update is not in the exact set"
        );

        let store = content_for_session(&suite, &cas::cas_root(), "regtest", &[target])
            .expect("the committed store opens")
            .expect("a negative set reading CAS opens the store");
        assert_eq!(
            store.fetch(&update.cid).expect("an open store never fails"),
            None,
            "the update is withheld from CAS, so the store answers not available"
        );
    }

    /// A negative set that needs CAS content to reach its error is refused
    /// when the store lacks that content, naming the set and the CID, rather
    /// than captured failing at the missing content; with the content in the
    /// store, the session serves it. The exact-set derivation leaves the set
    /// out either way. No vector of the suite is such a set, so a scratch suite
    /// holds one.
    #[test]
    fn a_negative_set_whose_cas_content_the_store_lacks_is_refused() {
        use crate::targets::tests::{error_output, scratch_suite, write_cas_cohort_set};
        use did_btcr2::cid::Cid;
        use did_btcr2_client::ContentSource as _;
        use sha2::{Digest as _, Sha256};
        let suite = scratch_suite("negative-cas");
        let id = "regtest/k1/qcasneg";
        write_cas_cohort_set(&suite, id, error_output("INVALID_DID_UPDATE"));
        // Point the cohort entry at bytes the store can hold: a store file is
        // checked against its CID only, so any bytes do.
        let announcement = br#"{"announcement":"scratch"}"#.to_vec();
        let digest: [u8; 32] = Sha256::digest(&announcement).into();
        let signals_path = suite.join(id).join("signals.json");
        let mut signals: Value =
            serde_json::from_slice(&std::fs::read(&signals_path).expect("signals")).expect("JSON");
        signals[0]["signalBytes"] = json!(hex::encode(digest));
        std::fs::write(&signals_path, serde_json::to_vec(&signals).expect("JSON")).expect("write");
        let cid = Cid::from(Sha256Hash::from(digest));
        let target = targets::load_in(&suite, id).expect("the scratch negative loads");
        assert!(
            matches!(target.expected, targets::ExpectedOutcome::Error { .. }),
            "{:?}",
            target.expected
        );
        assert!(!targets::WITHHELD_CAS_SETS.contains(&id), "not withheld");

        let cas_root = scratch_root("negative-cas-store");
        let error =
            content_for_session(&suite, &cas_root, "regtest", std::slice::from_ref(&target))
                .expect_err("the set needs a store the CAS root lacks");
        assert!(
            matches!(error, CaptureError::ContentStore { .. }),
            "{error:?}"
        );

        let store_dir = cas_root.join("regtest");
        std::fs::create_dir_all(&store_dir).expect("the store dir is creatable");
        let error =
            content_for_session(&suite, &cas_root, "regtest", std::slice::from_ref(&target))
                .expect_err("the empty store lacks the announcement");
        let CaptureError::NegativeSetContentMissing { vector, missing } = &error else {
            panic!("expected CaptureError::NegativeSetContentMissing, got {error:?}");
        };
        assert_eq!(vector, id);
        assert_eq!(*missing, cid.to_string());

        std::fs::write(store_dir.join(cid.to_string()), &announcement).expect("the object");
        let store = content_for_session(&suite, &cas_root, "regtest", &[target])
            .expect("the store holds what the set reads")
            .expect("a negative set reading CAS opens the store");
        assert_eq!(
            store.fetch(&cid).expect("an open store never fails"),
            Some(announcement),
            "the session serves the announcement the set reads"
        );
        let needed = cas::needed_objects(&suite, "regtest").expect("the scratch needs derive");
        assert!(
            needed.is_empty(),
            "the negative set joins no exact set: {needed:?}"
        );

        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
        std::fs::remove_dir_all(&cas_root).expect("the scratch CAS root is removable");
    }

    /// Every set listed as withholding CAS content is a drivable set expecting
    /// an error that derives objects, and the committed store lacks one of
    /// them; and every drivable set expecting an error that the committed
    /// store cannot serve is listed. Without the list the n05 sets are refused.
    #[test]
    fn the_withheld_list_is_the_negative_sets_the_store_cannot_serve() {
        if !targets::test_suite_present() {
            return;
        }
        let suite = targets::test_suite_root();
        let mut unserved = Vec::new();
        for id in targets::DRIVABLE_VECTORS {
            let network = id.split('/').next().expect("a network segment");
            let target = targets::load(id).expect("a drivable set loads");
            if !matches!(target.expected, targets::ExpectedOutcome::Error { .. }) {
                assert!(
                    !targets::WITHHELD_CAS_SETS.contains(id),
                    "{id} expects a resolved document"
                );
                continue;
            }
            let objects = cas::objects_for(&suite, network, id).expect("the set derives");
            let store = DirectoryContentSource::open(&cas::cas_root().join(network))
                .expect("the committed store opens");
            if objects
                .iter()
                .any(|object| !store.cids().any(|cid| *cid == object.cid))
            {
                unserved.push(*id);
            }
        }
        assert_eq!(unserved, targets::WITHHELD_CAS_SETS);

        let target = targets::load(targets::WITHHELD_CAS_SETS[0]).expect("an n05 set loads");
        assert!(
            content_for_session(&suite, &cas::cas_root(), "regtest", &[target]).is_ok(),
            "a listed set opens the store"
        );
    }

    /// A malformed set the session does not capture is never read, so the
    /// session runs; captured, the same set is refused, naming it.
    #[test]
    fn a_malformed_set_outside_the_session_does_not_abort_it() {
        use crate::targets::tests::{
            entry, positive_output, scratch_suite, write_cas_cohort_set, write_set,
        };
        let suite = scratch_suite("malformed-outside");
        let good = "regtest/k1/qgood";
        let bad = "regtest/k1/qbad";
        // At genesis: its cohort's CAS Announcement carries no update for it,
        // but the resolve still reads the announcement.
        let mut at_genesis = positive_output();
        at_genesis["didDocumentMetadata"]["versionId"] = json!("1");
        at_genesis["didDocumentMetadata"]["confirmations"] = json!(0);
        write_cas_cohort_set(&suite, good, at_genesis);
        // Names update 1, and the set holds no update/01/output.json.
        write_set(
            &suite,
            bad,
            Some(json!([entry(Some(1), 0xb2, 300, 0x22, 310)])),
            Some(json!({})),
            positive_output(),
            None,
        );
        let good_target = targets::load_in(&suite, good).expect("the good set loads");
        let bad_target =
            targets::load_in(&suite, bad).expect("the loader does not read update files");
        // The exact-set derivation reads every set of the network, so the
        // malformed one stops it.
        assert!(
            matches!(
                cas::needed_objects(&suite, "regtest"),
                Err(cas::CasError::Vector(TargetError::MalformedFixture { ref vector, .. }))
                    if vector == bad
            ),
            "the exact-set derivation reads the malformed set"
        );

        let cas_root = scratch_root("malformed-outside-store");
        std::fs::create_dir_all(cas_root.join("regtest")).expect("the store dir is creatable");
        let content = content_for_session(&suite, &cas_root, "regtest", &[good_target])
            .expect("a session that does not capture the malformed set runs");
        assert!(content.is_some(), "the good set needs its CAS Announcement");

        let error = content_for_session(&suite, &cas_root, "regtest", &[bad_target])
            .expect_err("a captured malformed set is refused");
        let CaptureError::NeededObjects(cas::CasError::Vector(TargetError::MalformedFixture {
            vector,
            detail,
            ..
        })) = &error
        else {
            panic!("expected NeededObjects over a malformed fixture, got {error:?}");
        };
        assert_eq!(vector, bad);
        assert!(detail.contains("update 1"), "{detail}");
        let chain: Vec<String> = error.sources().map(ToString::to_string).collect();
        assert!(
            chain.iter().any(|message| message.contains(bad)),
            "the message chain names the malformed set: {chain:?}"
        );

        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
        std::fs::remove_dir_all(&cas_root).expect("the scratch CAS root is removable");
    }

    #[test]
    fn a_genesis_document_sidecar_sets_the_wire_field_and_not_the_legacy_one() {
        if !targets::test_suite_present() {
            return;
        }
        let sidecar = vendor_sidecar("regtest/x1/qfuuz6h4");
        assert!(
            sidecar.get("updates").is_none(),
            "this test is about a sidecar carrying only a genesis document"
        );
        let options =
            resolution_options_for(&sidecar, 212).expect("a genesis-document sidecar is valid");
        let (wire, debug) = sidecar_views(&options);

        assert_eq!(
            wire["genesisDocument"], sidecar["genesisDocument"],
            "the genesis document is carried through verbatim"
        );
        assert!(
            debug.contains("genesis_document: Some("),
            "the wire genesis document is set: {debug}"
        );
        assert!(
            debug.contains("initial_document: None"),
            "the legacy in-memory initial document is left untouched — the external \
             resolve path bridges the genesis document itself, and building an \
             intermediate document here would be an assembly the replay never takes: \
             {debug}"
        );
    }

    #[test]
    fn an_updates_sidecar_yields_one_entry_in_the_update_lookup_table() {
        if !targets::test_suite_present() {
            return;
        }
        let id = "regtest/k1/qgph7nre";
        let sidecar = vendor_sidecar(id);
        let options = resolution_options_for(&sidecar, 212).expect("an updates sidecar");
        let (wire, debug) = sidecar_views(&options);

        assert_eq!(
            wire["updates"].as_array().map(Vec::len),
            Some(1),
            "this vector announces exactly one update: {wire}"
        );
        assert_eq!(options.chain_tip_height, Some(212));

        // The table the resolver's hot path reads is keyed by the announcement
        // hash, so the key is derived independently and looked for by name.
        let hashes = update_hashes(id, &sidecar).expect("its sidecar hashes");
        let key = format!("{:?}", Sha256Hash::from(hashes[0]));
        assert!(
            debug.contains(&key),
            "the update lookup table must be keyed by the announced hash {}: {debug}",
            hex::encode(hashes[0])
        );
    }

    #[test]
    fn a_sidecar_carrying_both_keys_yields_both() {
        if !targets::test_suite_present() {
            return;
        }
        let id = "regtest/x1/q2z78yxz";
        let sidecar = vendor_sidecar(id);
        let options = resolution_options_for(&sidecar, 212).expect("a full sidecar is valid");
        let (wire, debug) = sidecar_views(&options);

        assert_eq!(wire["genesisDocument"], sidecar["genesisDocument"]);
        assert_eq!(
            wire["updates"].as_array().map(Vec::len),
            sidecar["updates"].as_array().map(Vec::len),
            "every update survives the assembly"
        );
        let hashes = update_hashes(id, &sidecar).expect("its sidecar hashes");
        for hash in &hashes {
            let key = format!("{:?}", Sha256Hash::from(*hash));
            assert!(
                debug.contains(&key),
                "every update is in the lookup table, missing {}",
                hex::encode(hash)
            );
        }
        assert!(debug.contains("initial_document: None"), "{debug}");
    }

    #[test]
    fn emit_writes_a_fixture_when_validation_passes() {
        let root = scratch_root("pass");
        let vector = "minted/__test_emit_pass";
        let one = update(2, "bitcoin:mmBCLTLMZqUFhiG4vhhaM7EbLRN6h7sCfG");
        let sidecar = json!({ "updates": [one] });
        let hashes = update_hashes(vector, &sidecar).expect("the synthetic sidecar hashes");
        let mut target = synthetic_target(vector, sidecar, Some(93));
        target.signals = announcement_record(hashes[0], 120, 212);
        let addresses = bodies(vec![
            (
                BEACON_REGTEST,
                vec![announcement(hashes[0], 120, BEACON_REGTEST)],
            ),
            (CHANGE_REGTEST, Vec::new()),
        ]);

        let outcome = emit_to(
            &root,
            &target,
            "http://localhost:3000",
            &addresses,
            &BTreeMap::new(),
            Some(93),
        )
        .expect("a validated capture is written");
        assert!(
            outcome
                .path
                .starts_with(std::fs::canonicalize(&root).expect("the scratch root resolves")),
            "the fixture lands under the destination it was given, not the \
             repository's own tree: {}",
            outcome.path.display()
        );

        let body = std::fs::read_to_string(&outcome.path).expect("the fixture was written");
        let written: Value = serde_json::from_str(&body).expect("the fixture is JSON");
        assert_eq!(written["endpoint"], json!("http://localhost:3000"));
        assert_eq!(written["network"], json!("regtest"));
        assert_eq!(written["vector"], json!(vector));
        assert_eq!(written["tip_height"], json!(212));
        assert_eq!(written["did"], json!(REGTEST_DID));
        assert_eq!(
            written["signals"].as_array().map(Vec::len),
            Some(1),
            "the proved announcement travels with the fixture"
        );
        assert!(
            written.get("sidecar").is_none() && written.get("expected").is_none(),
            "a vendor vector reads its sidecar and expectations from the test-suite: {body}"
        );
        assert_eq!(
            written["addresses"][CHANGE_REGTEST],
            json!([]),
            "an address that returned nothing is captured-and-empty, not dropped"
        );

        assert_eq!(outcome.addresses, 2);
        assert_eq!(outcome.empty_addresses, 1);
        assert_eq!(outcome.signals, 1);
        assert_eq!(outcome.tip_height, 212);
        assert_eq!(outcome.confirmations.expected, Some(93));
        assert_eq!(outcome.confirmations.derived, Some(93));
        assert_eq!(outcome.confirmations.observed, Some(93));

        std::fs::remove_dir_all(&root).expect("scratch fixture root is removable");
    }

    #[test]
    fn emit_writes_nothing_when_validation_fails() {
        let root = scratch_root("refuse");
        let vector = "minted/__test_emit_refuse";
        let path = fixture::fixture_path_in(&root, vector).expect("the throwaway id is safe");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("the fixture directory is creatable");
        }
        let sentinel = "{\"previous\": true}";
        std::fs::write(&path, sentinel).expect("the sentinel fixture is written");

        let sidecar = json!({ "updates": [update(2, "salt")] });
        let hashes = update_hashes(vector, &sidecar).expect("the synthetic sidecar hashes");
        let mut target = synthetic_target(vector, sidecar, Some(93));
        target.signals = announcement_record(hashes[0], 120, 212);
        // Bodies that carry no announcement at all: the gate must refuse.
        let addresses = bodies(vec![(BEACON_REGTEST, Vec::new())]);

        let error = emit_to(
            &root,
            &target,
            "http://localhost:3000",
            &addresses,
            &BTreeMap::new(),
            Some(93),
        )
        .expect_err("an unannounced signal must not be written");
        assert!(
            matches!(
                error,
                CaptureError::Validation(ValidateError::SignalNotOnChain { .. })
            ),
            "got: {error}"
        );

        assert_eq!(
            std::fs::read_to_string(&path).expect("the sentinel survives"),
            sentinel,
            "a refused capture must leave an existing fixture byte-identical"
        );
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        assert!(
            !PathBuf::from(tmp).exists(),
            "a refused capture must not leave a temporary file behind"
        );

        std::fs::remove_dir_all(&root).expect("scratch fixture root is removable");
    }

    #[test]
    fn emit_defaults_to_the_repositorys_fixture_tree() {
        // `emit_to` takes the destination so the write is testable, and
        // `emit_writes_a_fixture_when_validation_passes` proves that root is a
        // real parameter. What is left unguarded by that is the DEFAULT: the
        // root a capture session writes into when no output root is given must
        // still be the repository's own tree, and nothing else.
        //
        // Compared against an independently built literal, never against a
        // second call to the same function. Two identical calls agree for ANY
        // definition of `fixture_root` — including one repointed at /tmp — so
        // such an assertion cannot fail and buys nothing.
        let vector = "minted/__test_emit_pass";
        assert_eq!(
            fixture::fixture_path_in(&fixture::fixture_root(), vector)
                .expect("the throwaway id is safe"),
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/chain")
                .join(format!("{vector}.json")),
            "emit's default root is the repository's own fixtures/chain, never a \
             scratch tree"
        );
        assert!(
            fixture::fixture_root().starts_with(env!("CARGO_MANIFEST_DIR")),
            "and it is derived from this crate's location rather than from the \
             working directory a session happens to run in: {}",
            fixture::fixture_root().display()
        );
    }

    #[test]
    fn run_rejects_a_vector_filed_under_another_network_before_any_request() {
        // mutinynet resolves its own endpoint, so this gets past the endpoint rule
        // and is refused on the mismatch — with no socket opened either way.
        let error = run(
            "mutinynet",
            None,
            Some("regtest/k1/qgph7nre".to_string()),
            None,
            None,
        )
        .expect_err("a vector may only be captured from its own chain");
        assert!(
            matches!(
                error,
                CaptureError::NetworkMismatch { ref vector, .. } if vector == "regtest/k1/qgph7nre"
            ),
            "got: {error}"
        );
        let message = error.to_string();
        assert!(
            message.contains("regtest/k1/qgph7nre")
                && message.contains("`regtest`")
                && message.contains("--network"),
            "the message names the vector, the chain it belongs to and the next action: \
             {message}"
        );
    }

    #[test]
    fn run_refuses_a_chain_with_no_endpoint_before_anything_else() {
        let error = run("regtest", None, None, None, None)
            .expect_err("regtest has no hosted Esplora endpoint");
        assert!(matches!(error, CaptureError::Target(_)), "got: {error}");
        let message = error_line(&error);
        assert!(
            message.contains("--esplora-url") && message.contains("regtest"),
            "the failure names the chain and the missing endpoint flag: {message}"
        );
    }

    /// Every capture error prints a one-line message of its own. The `match` in
    /// `variant_name` forces an arm for a new variant, not a sample; the count
    /// below is raised by hand with each new sample, and
    /// `every_error_variant_has_an_explicit_message` (in main.rs) catches a
    /// variant with no `#[error]` whether or not it has a sample here.
    #[test]
    fn every_capture_error_message_is_one_plain_line() {
        fn variant_name(e: &CaptureError) -> &'static str {
            match e {
                CaptureError::Target(_) => "Target",
                CaptureError::Validation(_) => "Validation",
                CaptureError::Fixture(_) => "Fixture",
                CaptureError::Sidecar(_) => "Sidecar",
                CaptureError::NetworkMismatch { .. } => "NetworkMismatch",
                CaptureError::MisfiledVector { .. } => "MisfiledVector",
                CaptureError::ResolveFailed { .. } => "ResolveFailed",
                CaptureError::ResolutionMismatch { .. } => "ResolutionMismatch",
                CaptureError::NoTip { .. } => "NoTip",
                CaptureError::TipBelowRecorded { .. } => "TipBelowRecorded",
                CaptureError::NoTargets { .. } => "NoTargets",
                CaptureError::NeededObjects(_) => "NeededObjects",
                CaptureError::ContentStore { .. } => "ContentStore",
                CaptureError::NegativeSetContentMissing { .. } => "NegativeSetContentMissing",
                CaptureError::SessionIncomplete { .. } => "SessionIncomplete",
            }
        }

        let vector = || "regtest/k1/x".to_string();
        let store_root = scratch_root("render-store");
        let store_refusal = DirectoryContentSource::open(&store_root.join("regtest"))
            .expect_err("a directory that does not exist is no store");
        std::fs::remove_dir_all(&store_root).expect("the scratch root is removable");
        let samples: Vec<(CaptureError, &str)> = vec![
            (
                CaptureError::Target(TargetError::UnknownNetwork("bogus".to_string())),
                "the vector or its endpoint could not be prepared",
            ),
            (
                CaptureError::Validation(ValidateError::SignalNotOnChain {
                    vector: vector(),
                    txid: "ab".to_string(),
                }),
                "the recording was refused",
            ),
            (
                CaptureError::Fixture(fixture::FixtureError::UnsafeVectorId("..".to_string())),
                "the fixture could not be written",
            ),
            (
                CaptureError::Sidecar(
                    SidecarData::from_json_value(serde_json::json!([]))
                        .expect_err("an array is not sidecar data"),
                ),
                "the vector's `resolutionOptions.sidecar` is not sidecar data the resolver \
                 accepts",
            ),
            (
                CaptureError::NetworkMismatch {
                    vector: vector(),
                    network_dir: "signet".to_string(),
                    filed_under: "regtest".to_string(),
                },
                "regtest/k1/x: this session captures `signet`, but that vector is filed under \
                 `regtest` — re-run with --network naming its own chain. Every chain produces \
                 different txids, block heights and block times, so a vector is only capturable \
                 from the chain it was minted on",
            ),
            (
                CaptureError::MisfiledVector {
                    vector: vector(),
                    network_dir: "signet".to_string(),
                    did_network: Network::Regtest,
                },
                "regtest/k1/x: the DID names the Regtest chain but the vector is filed under \
                 `signet` — one of the two is wrong, and capturing would record the wrong \
                 chain's transactions under this vector's name",
            ),
            (
                CaptureError::ResolveFailed {
                    vector: vector(),
                    source: did_btcr2_client::Error::UnknownNetwork("bogus".to_string()),
                },
                "regtest/k1/x: resolving against the chain failed, so nothing was captured for \
                 it — check that the endpoint serves this chain and is reachable",
            ),
            (
                CaptureError::ResolutionMismatch {
                    vector: vector(),
                    field: "versionId".to_string(),
                    expected: "2".to_string(),
                    got: "1".to_string(),
                },
                "regtest/k1/x: the resolve does not reproduce the vector's versionId — expected \
                 2, got 1. The capture is refused: either the chain no longer carries what the \
                 vector was minted against, or the resolver disagrees with the vector, and \
                 writing a fixture would hide which",
            ),
            (
                CaptureError::NoTip { vector: vector() },
                "regtest/k1/x: the capture recorded no chain tip, so the confirmations the \
                 fixture pins could not be reproduced — the endpoint answered no \
                 `/blocks/tip/height`",
            ),
            (
                CaptureError::TipBelowRecorded {
                    vector: vector(),
                    live_tip: 212,
                    recorded_tip: 213,
                },
                "regtest/k1/x: the indexer's tip is 212, below the recordedTip 213 the set was \
                 recorded against — the indexer is behind the chain the set was recorded on, so \
                 wait for it to catch up or use another endpoint; nothing was written",
            ),
            (
                CaptureError::NoTargets {
                    network_dir: "signet".to_string(),
                    drivable: "regtest/k1/x".to_string(),
                },
                "no vector this tool captures is filed under `signet` — the drivable set is: \
                 regtest/k1/x",
            ),
            (
                CaptureError::NeededObjects(cas::CasError::UnknownNetwork("bogus".to_string())),
                "cannot derive the CAS objects the captured sets need",
            ),
            (
                CaptureError::ContentStore {
                    dir: "/tmp/cas/regtest".to_string(),
                    source: store_refusal,
                },
                "cannot open the CAS fixture store at /tmp/cas/regtest; capture its objects \
                 first (RUNBOOK Part 0)",
            ),
            (
                CaptureError::NegativeSetContentMissing {
                    vector: vector(),
                    missing: "bafkreiaaa, bafkreibbb".to_string(),
                },
                "regtest/k1/x: the set expects an error, but the CAS fixture store lacks \
                 bafkreiaaa, bafkreibbb, which its resolve would read on its success path — the \
                 store holds only what sets expecting a resolved document read, so the capture \
                 would record a failure at the missing content rather than the set's own error; \
                 the set is refused (a set that withholds this content on purpose belongs in \
                 WITHHELD_CAS_SETS)",
            ),
            (
                CaptureError::SessionIncomplete {
                    failed: 1,
                    total: 2,
                },
                "1 of 2 vector(s) failed to capture; nothing was written for those rows. See \
                 the session table above for each failure",
            ),
        ];

        let names: std::collections::BTreeSet<&str> =
            samples.iter().map(|(e, _)| variant_name(e)).collect();
        assert_eq!(names.len(), 15, "one sample per variant: {names:?}");
        for (error, expected) in &samples {
            crate::assert_plain_line(&error.to_string(), expected);
        }

        // A wrapper's message names only the step; the row carries the rest.
        let refused = CaptureError::Validation(ValidateError::SignalNotOnChain {
            vector: vector(),
            txid: "ab".to_string(),
        });
        let row = error_line(&refused);
        assert!(
            row.starts_with("the recording was refused | caused by: "),
            "{row}"
        );
        // The update parser's reason reaches the row as the last cause.
        let unparsable = CaptureError::Validation(
            update_hashes("regtest/k1/x", &json!({ "updates": [{ "patch": [] }] }))
                .expect_err("not a signed update"),
        );
        let row = error_line(&unparsable);
        assert!(
            row.starts_with(
                "the recording was refused | caused by: regtest/k1/x: updates[0] does not \
                 parse as a signed update | caused by: "
            ),
            "{row}"
        );
        assert!(row.contains("sourceHash"), "{row}");
    }

    #[test]
    fn run_refuses_a_chain_this_tool_captures_nothing_on() {
        // Every tree network now holds drivable sets, so the chain with none is
        // mainnet. The endpoint is a closed local port: the refusal comes before
        // any request, and a regression that reached the network would fail
        // here instead of capturing from a live chain.
        let error = run(
            "mainnet",
            Some("http://127.0.0.1:9".to_string()),
            None,
            None,
            None,
        )
        .expect_err("no vector is filed under mainnet");
        assert!(
            matches!(error, CaptureError::NoTargets { .. }),
            "got: {error}"
        );
        for id in targets::DRIVABLE_VECTORS {
            assert!(
                error.to_string().contains(id),
                "the message lists what IS drivable, missing {id}: {error}"
            );
        }
    }

    #[test]
    fn run_with_a_suite_root_loads_the_set_from_it() {
        // An empty root: the set is looked for there, not in the test-suite
        // tree, and a set without signals.json is refused before any request.
        let root = scratch_root("run-suite-root");
        let out = scratch_root("run-suite-out");
        let error = run(
            "signet",
            None,
            Some("signet/k1/qabc".to_string()),
            Some(root.clone()),
            Some(out.clone()),
        )
        .expect_err("a set without signals.json is not captured from a suite root");
        assert!(
            matches!(
                error,
                CaptureError::Target(targets::TargetError::NoSignals { ref vector })
                    if vector == "signet/k1/qabc"
            ),
            "got: {error}"
        );
        assert_eq!(
            std::fs::read_dir(&out)
                .expect("the output root exists")
                .count(),
            0,
            "nothing is written"
        );
        std::fs::remove_dir_all(&root).expect("scratch root is removable");
        std::fs::remove_dir_all(&out).expect("scratch root is removable");
    }

    #[test]
    fn run_with_a_suite_root_still_refuses_a_set_filed_under_another_network() {
        let root = scratch_root("run-suite-mismatch");
        let error = run(
            "signet",
            None,
            Some("testnet4/k1/qabc".to_string()),
            Some(root.clone()),
            None,
        )
        .expect_err("a set may only be captured from its own chain");
        assert!(
            matches!(error, CaptureError::NetworkMismatch { ref filed_under, .. } if filed_under == "testnet4"),
            "got: {error}"
        );
        std::fs::remove_dir_all(&root).expect("scratch root is removable");
    }

    #[test]
    fn run_with_a_suite_root_refuses_a_malformed_set_id() {
        let root = scratch_root("run-suite-bad-id");
        let error = run(
            "signet",
            None,
            Some("signet/../../etc".to_string()),
            Some(root.clone()),
            None,
        )
        .expect_err("a set id is shape-checked before any path is built");
        assert!(
            matches!(
                error,
                CaptureError::Target(targets::TargetError::InvalidVectorId { .. })
            ),
            "got: {error}"
        );
        std::fs::remove_dir_all(&root).expect("scratch root is removable");
    }

    /// An outcome as a captured row produces it, filed at the fixture path that
    /// vector id derives.
    fn sample_outcome(id: &str, confirmations: ConfirmationsCheck) -> CaptureOutcome {
        CaptureOutcome {
            addresses: 2,
            empty_addresses: 1,
            signals: 1,
            tip_height: 212,
            confirmations,
            path: PathBuf::from("/fixtures/chain").join(format!("{id}.json")),
        }
    }

    #[test]
    fn a_captured_row_names_the_vector_the_fixture_and_the_confirmations_check() {
        let row = render_row(
            "regtest/k1/qgph7nre",
            &Ok(sample_outcome(
                "regtest/k1/qgph7nre",
                ConfirmationsCheck {
                    expected: Some(93),
                    derived: Some(93),
                    observed: Some(93),
                },
            )),
        );
        assert!(row.contains("regtest/k1/qgph7nre"), "{row}");
        assert!(
            row.contains("/fixtures/chain/regtest/k1/qgph7nre.json"),
            "the row names the file that was written: {row}"
        );
        assert!(
            row.contains("93 == derived 93, >= stated 93 ok"),
            "the row shows the resolver's report against the derived and the stated \
             counts: {row}"
        );

        let mutinynet = render_row(
            "mutinynet/k1/q5pqhkks",
            &Ok(sample_outcome(
                "mutinynet/k1/q5pqhkks",
                ConfirmationsCheck {
                    expected: None,
                    derived: Some(1_045),
                    observed: Some(1_045),
                },
            )),
        );
        assert!(
            mutinynet.contains("1045 == derived 1045 ok (vector states none)"),
            "a set stating no count still shows the derived count it was held to: \
             {mutinynet}"
        );
    }

    #[test]
    fn a_failed_row_names_the_error_and_says_nothing_was_written() {
        let row = render_row(
            "regtest/k1/qgpx06u2",
            &Err(CaptureError::NoTip {
                vector: "regtest/k1/qgpx06u2".to_string(),
            }),
        );
        assert!(row.contains("regtest/k1/qgpx06u2"), "{row}");
        assert!(row.contains("FAILED"), "{row}");
        assert!(
            row.contains("nothing was written") || row.contains("nothing written"),
            "{row}"
        );
        assert!(
            row.contains("no chain tip"),
            "the row carries the reason, not just the fact: {row}"
        );
    }

    #[test]
    fn a_session_summary_names_what_is_drivable_what_failed_and_the_tip() {
        let rows = vec![
            (
                "regtest/k1/qgph7nre".to_string(),
                Ok(sample_outcome(
                    "regtest/k1/qgph7nre",
                    ConfirmationsCheck {
                        expected: Some(93),
                        derived: Some(93),
                        observed: Some(93),
                    },
                )),
            ),
            (
                "regtest/k1/qgpx06u2".to_string(),
                Err(CaptureError::NoTip {
                    vector: "regtest/k1/qgpx06u2".to_string(),
                }),
            ),
        ];
        let summary = render_summary("regtest", "http://localhost:3000", &rows);

        assert!(
            summary.contains("drivable now: regtest/k1/qgph7nre"),
            "the session says what is drivable now: {summary}"
        );
        assert!(
            summary.contains("failed: regtest/k1/qgpx06u2"),
            "the session names each failure: {summary}"
        );
        assert!(
            summary.contains("tip 212"),
            "a session states the tip its confirmations are measured against: {summary}"
        );
        assert!(
            !summary.to_lowercase().contains("do not mine"),
            "mining is not forbidden: the fixtures replay from their files: {summary}"
        );
    }

    #[test]
    fn a_recorded_tip_session_footer_states_the_recorded_tip_rule() {
        let pinned = sample_outcome(
            "signet/k1/qyp5h7kz",
            ConfirmationsCheck {
                expected: Some(4),
                derived: Some(4),
                observed: Some(4),
            },
        );
        let rows = vec![("signet/k1/qyp5h7kz".to_string(), Ok(pinned))];
        let summary = render_summary("signet", "https://mempool.space/signet/api", &rows);

        assert!(summary.contains("tip 212"), "{summary}");
        assert!(
            !summary.contains("ranges from"),
            "one recordedTip is named as one tip: {summary}"
        );
        assert!(
            summary.contains("recordedTip"),
            "a pinned session names the tip it was pinned to: {summary}"
        );
        assert!(
            summary.contains("at or above"),
            "a pinned session states when a re-capture works: {summary}"
        );
        assert!(
            !summary.contains("fresh unpack"),
            "a public chain has no export to unpack: {summary}"
        );
    }

    #[test]
    fn a_session_of_error_sets_omits_the_tip_footer() {
        let rows = vec![(
            "mutinynet/k1/q5pqhkks".to_string(),
            Ok(sample_outcome(
                "mutinynet/k1/q5pqhkks",
                ConfirmationsCheck {
                    expected: None,
                    derived: None,
                    observed: None,
                },
            )),
        )];
        let summary = render_summary("mutinynet", "https://mutinynet.com/api", &rows);

        assert!(summary.contains("drivable now: mutinynet/k1/q5pqhkks"));
        assert!(
            summary.contains("n/a (vector expects an error)"),
            "{summary}"
        );
        assert!(
            !summary.contains("measured against"),
            "a session that checked no count has no tip to report: {summary}"
        );
    }

    /// A set that states no count was still held to the derived one, at its
    /// `recordedTip`, so the footer names that tip.
    #[test]
    fn a_session_whose_sets_state_no_count_still_states_the_tip() {
        let rows = vec![(
            "mutinynet/k1/q5pqhkks".to_string(),
            Ok(sample_outcome(
                "mutinynet/k1/q5pqhkks",
                ConfirmationsCheck {
                    expected: None,
                    derived: Some(1_045),
                    observed: Some(1_045),
                },
            )),
        )];
        let summary = render_summary("mutinynet", "https://mutinynet.com/api", &rows);
        assert!(
            summary.contains("tip 212") && summary.contains("measured against"),
            "{summary}"
        );
    }

    #[test]
    fn the_confirmations_check_reports_a_disagreement_as_a_mismatch() {
        let check = |expected, observed| ConfirmationsCheck {
            expected,
            derived: Some(93),
            observed,
        };
        assert_eq!(
            check(Some(93), Some(91)).to_string(),
            "91 != derived 93 MISMATCH"
        );
        assert_eq!(
            check(Some(90), Some(95)).to_string(),
            "95 != derived 93 MISMATCH"
        );
        assert_eq!(
            check(Some(93), None).to_string(),
            "none != derived 93 MISMATCH"
        );
        assert_eq!(
            check(Some(94), Some(93)).to_string(),
            "93 == derived 93, < stated 94 MISMATCH"
        );
    }

    #[test]
    fn a_session_pinned_to_several_recorded_tips_states_their_range() {
        let pinned = |id: &str, tip: u32, expected: Option<u64>, derived: Option<u64>| {
            let mut outcome = sample_outcome(
                id,
                ConfirmationsCheck {
                    expected,
                    derived,
                    observed: derived.map(|d| u32::try_from(d).expect("a small count")),
                },
            );
            outcome.tip_height = tip;
            (id.to_string(), Ok(outcome))
        };
        let rows = vec![
            pinned(
                "mutinynet/k1/q5pqhkks",
                3_449_796,
                Some(17_540),
                Some(17_540),
            ),
            pinned(
                "mutinynet/k1/q5p9uafd",
                3_449_794,
                Some(17_540),
                Some(17_540),
            ),
            pinned("mutinynet/k1/q5p0w6a9", 3_449_801, None, Some(17_545)),
            pinned(
                "mutinynet/x1/qhfjzym7",
                3_449_799,
                Some(17_534),
                Some(17_534),
            ),
            pinned("mutinynet/k1/q5perror", 3_449_805, None, None),
        ];
        let summary = render_summary("mutinynet", "https://mutinynet.com/api", &rows);

        assert!(
            summary.contains("tips 3449794..=3449801"),
            "the range covers every set whose count was checked, stated or not, and \
             leaves out a set that expects an error: {summary}"
        );
        assert!(
            summary.contains("its own set's recordedTip"),
            "no single set's tip is named as the session's: {summary}"
        );
        assert!(
            !summary.contains("tip 3449796:"),
            "the first row's tip is not presented as shared: {summary}"
        );
        assert!(summary.contains("at or above"), "{summary}");
    }

    #[test]
    fn a_lower_bound_confirmations_check_passes_at_or_above_and_fails_below() {
        let check = |expected| ConfirmationsCheck {
            expected: Some(expected),
            derived: Some(17_541),
            observed: Some(17_541),
        };
        assert_eq!(
            check(17_541).to_string(),
            "17541 == derived 17541, >= stated 17541 ok"
        );
        assert_eq!(
            check(17_540).to_string(),
            "17541 == derived 17541, >= stated 17540 ok"
        );
        let below = check(17_542).to_string();
        assert!(below.contains("MISMATCH"), "{below}");

        for observed in [None, Some(4)] {
            let no_count = ConfirmationsCheck {
                expected: None,
                derived: None,
                observed,
            };
            assert_eq!(no_count.to_string(), "n/a (vector expects an error)");
        }

        assert!(confirmations_reproduce(17_540, Some(17_541)));
        assert!(!confirmations_reproduce(17_540, Some(17_539)));
        assert!(!confirmations_reproduce(17_540, None));
    }

    /// An offline resolution of the vendor DID: its generated
    /// genesis document with the given metadata.
    fn resolution(version: u64, deactivated: bool, confirmations: u32) -> ResolutionResult {
        use did_btcr2::document::{Document, DocumentMetadata, InitialDocument};
        let did = Did::from_str(REGTEST_DID).expect("a vendor DID parses");
        let genesis = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("a key DID's genesis document generates offline");
        let mut document_metadata = DocumentMetadata::new(
            std::num::NonZeroU64::new(version).expect("versions start at 1"),
            confirmations,
        );
        document_metadata.deactivated = deactivated;
        ResolutionResult::new(Document::from(genesis), document_metadata)
    }

    /// A target expecting [`resolution`]'s document.
    fn expecting(expected: ExpectedOutcome) -> VectorTarget {
        let mut target = synthetic_target("signet/k1/qoutcome", json!({}), None);
        target.expected = expected;
        target
    }

    fn resolved_outcome(version_id: u64, confirmations: Option<u64>) -> ExpectedOutcome {
        ExpectedOutcome::Resolved {
            document: resolution(1, false, 0).document.as_ref().clone(),
            version_id,
            deactivated: false,
            confirmations,
        }
    }

    fn expected_error(code: &str) -> ExpectedOutcome {
        ExpectedOutcome::Error {
            code: code.to_string(),
        }
    }

    fn missing_update_data() -> did_btcr2_client::Error {
        did_btcr2_client::Error::Btcr2(did_btcr2::error::Btcr2Error::missing_update_data(
            Sha256Hash::from([0x11; 32]),
        ))
    }

    /// [`check_outcome`] with a recording that carries the announcement
    /// [`synthetic_target`]'s record names, so the signals gate passes.
    fn judge(
        target: &VectorTarget,
        resolved: Result<ResolutionResult, did_btcr2_client::Error>,
    ) -> Result<Option<ResolutionResult>, CaptureError> {
        let recorded = bodies(vec![(
            BEACON_REGTEST,
            vec![announcement([0x11; 32], 208, BEACON_REGTEST)],
        )]);
        check_outcome(target, resolved, &recorded)
    }

    #[test]
    fn outcome_resolved_accepts_a_matching_resolution() {
        let target = expecting(resolved_outcome(2, Some(5)));
        let result = judge(&target, Ok(resolution(2, false, 5)))
            .expect("a matching resolution passes")
            .expect("a resolved expectation returns the resolution");
        assert_eq!(result.document_metadata.confirmations, 5);
    }

    #[test]
    fn outcome_resolved_refuses_a_different_confirmation_count() {
        let target = expecting(resolved_outcome(2, Some(5)));
        let error = judge(&target, Ok(resolution(2, false, 4)))
            .expect_err("a count below the one the record gives is refused");
        assert!(
            matches!(
                error,
                CaptureError::ResolutionMismatch { ref field, ref expected, ref got, .. }
                    if field == "confirmations"
                        && expected == "5 (recordedTip 212 - announcing block 208 + 1)"
                        && got == "4"
            ),
            "got: {error}"
        );
    }

    /// A resolver that anchors its count on a block below the one announcing
    /// the resolved version reports MORE confirmations than the record gives.
    /// A lower-bound check alone accepts that; the derived count refuses it.
    #[test]
    fn outcome_resolved_refuses_a_count_anchored_on_an_earlier_block() {
        let target = expecting(resolved_outcome(2, Some(5)));
        let error = judge(&target, Ok(resolution(2, false, 9)))
            .expect_err("a count above the one the record gives is refused");
        assert!(
            matches!(
                error,
                CaptureError::ResolutionMismatch { ref field, ref got, .. }
                    if field == "confirmations" && got == "9"
            ),
            "got: {error}"
        );
    }

    /// The set may state fewer confirmations than its record gives (some
    /// state one below); the resolver must still report the derived count.
    #[test]
    fn outcome_resolved_accepts_a_stated_count_below_the_derived_one() {
        let target = expecting(resolved_outcome(2, Some(4)));
        judge(&target, Ok(resolution(2, false, 5)))
            .expect("a stated count below the derived one is a lower bound that holds");
    }

    #[test]
    fn outcome_resolved_refuses_a_stated_count_above_the_derived_one() {
        let target = expecting(resolved_outcome(2, Some(6)));
        let error = judge(&target, Ok(resolution(2, false, 5)))
            .expect_err("a set may not state more than its record gives");
        assert!(
            matches!(
                error,
                CaptureError::Target(TargetError::ConfirmationsAboveRecord {
                    stated: 6,
                    derived: 5,
                    recorded_tip: 212,
                    height: 208,
                    ..
                })
            ),
            "got: {error}"
        );
    }

    #[test]
    fn outcome_resolved_without_stated_confirmations_still_requires_the_derived_count() {
        let target = expecting(resolved_outcome(2, None));
        judge(&target, Ok(resolution(2, false, 5))).expect("the derived count is reproduced");
        let error = judge(&target, Ok(resolution(2, false, 1_045)))
            .expect_err("the resolver's count is checked against the record either way");
        assert!(
            matches!(error, CaptureError::ResolutionMismatch { ref field, .. } if field == "confirmations"),
            "got: {error}"
        );
    }

    #[test]
    fn outcome_resolved_refuses_a_version_the_record_does_not_announce() {
        let target = expecting(resolved_outcome(3, Some(5)));
        let error =
            judge(&target, Ok(resolution(3, false, 5))).expect_err("no entry announces update 2");
        assert!(
            matches!(
                error,
                CaptureError::Target(TargetError::UnannouncedVersion {
                    version_id: 3,
                    update: 2,
                    ..
                })
            ),
            "got: {error}"
        );
    }

    #[test]
    fn outcome_resolved_at_genesis_requires_zero_confirmations() {
        let target = expecting(resolved_outcome(1, Some(0)));
        judge(&target, Ok(resolution(1, false, 0))).expect("a genesis resolve counts 0");
        let error = judge(&target, Ok(resolution(1, false, 7)))
            .expect_err("a genesis resolve applied no update, so it counts 0");
        assert!(
            matches!(
                error,
                CaptureError::ResolutionMismatch { ref field, ref expected, .. }
                    if field == "confirmations" && expected == "0 (no update applied)"
            ),
            "got: {error}"
        );
        let unstated = expecting(resolved_outcome(1, None));
        assert!(judge(&unstated, Ok(resolution(1, false, 3))).is_err());
    }

    #[test]
    fn outcome_resolved_at_genesis_refuses_a_nonzero_stated_count() {
        let target = expecting(resolved_outcome(1, Some(3)));
        let error = judge(&target, Ok(resolution(1, false, 0)))
            .expect_err("a genesis set may not state more than 0");
        assert!(
            matches!(
                error,
                CaptureError::Target(TargetError::ConfirmationsAtGenesis { stated: 3, .. })
            ),
            "got: {error}"
        );
    }

    #[test]
    fn outcome_resolved_refuses_a_different_document_version_or_flag() {
        let target = expecting(resolved_outcome(2, None));
        for (result, field) in [
            (resolution(3, false, 5), "versionId"),
            (resolution(2, true, 5), "deactivated"),
        ] {
            let error = judge(&target, Ok(result)).expect_err("a mismatch is refused");
            assert!(
                matches!(error, CaptureError::ResolutionMismatch { field: ref f, .. } if f == field),
                "{field}: got {error}"
            );
        }
        let other_document = expecting(ExpectedOutcome::Resolved {
            document: json!({ "id": "did:btcr2:someone-else" }),
            version_id: 2,
            deactivated: false,
            confirmations: None,
        });
        let error = judge(&other_document, Ok(resolution(2, false, 5)))
            .expect_err("a different document is refused");
        assert!(
            matches!(error, CaptureError::ResolutionMismatch { ref field, .. } if field == "didDocument"),
            "got: {error}"
        );
    }

    #[test]
    fn outcome_resolved_refuses_a_failed_resolve_with_its_error() {
        let target = expecting(resolved_outcome(2, None));
        let error = judge(&target, Err(missing_update_data()))
            .expect_err("a failed resolve is not a resolution");
        assert!(
            matches!(
                &error,
                CaptureError::ResolveFailed {
                    source: did_btcr2_client::Error::Btcr2(e),
                    ..
                } if e.code() == did_btcr2::error::ErrorCode::MissingUpdateData
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn outcome_expected_error_accepts_the_same_code() {
        let target = expecting(expected_error("MISSING_UPDATE_DATA"));
        assert!(
            judge(&target, Err(missing_update_data()))
                .expect("the recorded error is reproduced")
                .is_none()
        );
    }

    #[test]
    fn outcome_expected_error_accepts_a_different_code() {
        // The code is not compared at capture: the harness judges it.
        let target = expecting(expected_error("NOT_FOUND"));
        assert!(
            judge(&target, Err(missing_update_data()))
                .expect("any specification error satisfies an expected error")
                .is_none()
        );
    }

    #[test]
    fn outcome_expected_error_accepts_a_code_the_set_spells_differently() {
        // The set spells LATE_PUBLISHING_ERROR; the specification, and this
        // resolver, say LATE_PUBLISHING.
        let target = expecting(expected_error("LATE_PUBLISHING_ERROR"));
        let late = did_btcr2_client::Error::Btcr2(did_btcr2::error::Btcr2Error::late_publishing(
            "late".to_string(),
        ));
        assert_eq!(late.spec_code(), Some(ErrorCode::LatePublishing));
        assert!(
            judge(&target, Err(late))
                .expect("a coded failure satisfies an expected error")
                .is_none()
        );
    }

    #[test]
    fn outcome_expected_error_refuses_a_success() {
        let target = expecting(expected_error("MISSING_UPDATE_DATA"));
        let error = judge(&target, Ok(resolution(2, false, 5)))
            .expect_err("a resolve that succeeds does not reproduce an expected error");
        assert!(
            matches!(
                error,
                CaptureError::ResolutionMismatch { ref field, ref expected, ref got, .. }
                    if field == "error"
                        && expected.contains("MISSING_UPDATE_DATA")
                        && got == "resolved versionId 2"
            ),
            "got: {error}"
        );
    }

    #[test]
    fn outcome_expected_error_refuses_an_uncoded_error() {
        let target = expecting(expected_error("MISSING_UPDATE_DATA"));
        let transport =
            did_btcr2_client::Error::Transport(did_btcr2_client::TransportError::Status {
                status: 503,
                body: "unavailable".to_string(),
            });
        let error = judge(&target, Err(transport))
            .expect_err("a transport fault is not a reproduced error");
        assert!(
            matches!(
                error,
                CaptureError::ResolveFailed {
                    source: did_btcr2_client::Error::Transport(_),
                    ..
                }
            ),
            "got: {error:?}"
        );

        let no_endpoint = did_btcr2_client::Error::NoDefaultEndpoint("regtest");
        let error = judge(&target, Err(no_endpoint))
            .expect_err("an endpoint fault is not a reproduced error");
        assert!(
            matches!(
                error,
                CaptureError::ResolveFailed {
                    source: did_btcr2_client::Error::NoDefaultEndpoint(_),
                    ..
                }
            ),
            "got: {error:?}"
        );
    }

    /// A driver precondition is coded `INTERNAL_ERROR`, but it says the
    /// recording did not give the resolver what it asked for, not that the
    /// chain makes the DID fail: it is refused like an uncoded failure.
    #[test]
    fn outcome_expected_error_refuses_a_driver_precondition() {
        let target = expecting(expected_error("MISSING_UPDATE_DATA"));
        let driver = did_btcr2_client::Error::Btcr2(did_btcr2::error::Btcr2Error::from(
            did_btcr2::resolver::DriverError::UnrequestedBeaconHistory {
                address: "bc1qexample".to_string(),
            },
        ));
        assert_eq!(driver.spec_code(), Some(ErrorCode::InternalError));
        let error = judge(&target, Err(driver))
            .expect_err("a driver precondition is not a reproduced error");
        assert!(
            matches!(
                &error,
                CaptureError::ResolveFailed {
                    source: did_btcr2_client::Error::Btcr2(e),
                    ..
                } if e.driver_error().is_some()
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn outcome_client_error_code_maps_identifier_and_transport() {
        let identifier = Did::from_str("did:btcr2:notbech32").expect_err("not a DID");
        assert_eq!(
            did_btcr2_client::Error::from(identifier).spec_code(),
            Some(ErrorCode::InvalidDid)
        );
        let transport = did_btcr2_client::Error::Transport(
            did_btcr2_client::TransportError::Malformed("x".to_string()),
        );
        assert_eq!(transport.spec_code(), None);
        assert_eq!(
            did_btcr2_client::Error::UnknownNetwork("x".to_string()).spec_code(),
            None
        );
    }

    /// End-to-end captures of sets carrying `signals.json`, driven through a
    /// scripted indexer and a fake clock: real key, real signed update, real
    /// resolver, and the written fixture replayed offline.
    mod signals_sets {
        use super::*;
        use crate::targets::TargetError;
        use std::collections::VecDeque;
        use std::num::NonZeroU64;
        use std::time::{Duration, Instant};

        const BASE: &str = "https://indexer.test";

        /// A fixed test key, used only to build scratch sets in memory.
        const TEST_KEY_HEX: &str =
            "3a8e5c1f9b20d47e6f13c95a0b7d28e4f16a3c9d05b8e7f21c4d6a9b30e5f718";

        /// Where the one update of every scratch set is announced.
        const ANNOUNCED_AT: u32 = 300;
        /// The tip every scratch set records its expectations against.
        const RECORDED_TIP: u32 = 310;
        /// The tip the scripted indexer reports unless a test says otherwise.
        const LIVE_TIP: u32 = 320;

        /// A clock that never waits: `sleep` advances `now`.
        #[derive(Clone)]
        struct FakeClock(Rc<RefCell<(Instant, Duration)>>);

        impl FakeClock {
            fn new() -> Self {
                Self(Rc::new(RefCell::new((Instant::now(), Duration::ZERO))))
            }
        }

        impl Clock for FakeClock {
            fn now(&self) -> Instant {
                let (base, offset) = *self.0.borrow();
                base + offset
            }

            fn sleep(&self, duration: Duration) {
                self.0.borrow_mut().1 += duration;
            }
        }

        /// Queued `(status, body)` replies per request path.
        type Replies = Rc<RefCell<BTreeMap<String, VecDeque<(u16, String)>>>>;

        /// An in-memory Esplora. Scripted paths answer from their queue (the
        /// last reply repeats); a continuation page answers `[]`; a block
        /// header is generated from its hash unless the indexer is strict.
        /// Every request is logged with the fake clock's time.
        #[derive(Clone)]
        struct FakeIndexer {
            replies: Replies,
            log: Rc<RefCell<Vec<(Instant, String)>>>,
            clock: FakeClock,
            strict: bool,
        }

        impl FakeIndexer {
            fn new(clock: &FakeClock, strict: bool) -> Self {
                Self {
                    replies: Rc::default(),
                    log: Rc::default(),
                    clock: clock.clone(),
                    strict,
                }
            }

            /// Replace `path`'s queue with `replies`.
            fn script(&self, path: &str, replies: Vec<(u16, String)>) {
                self.replies
                    .borrow_mut()
                    .insert(path.to_string(), replies.into_iter().collect());
            }

            fn history(&self, address: &str, txs: Vec<Value>) {
                self.script(
                    &format!("/address/{address}/txs"),
                    vec![(200, Value::Array(txs).to_string())],
                );
            }

            fn tip(&self, height: u32) {
                self.script("/blocks/tip/height", vec![(200, format!("{height}\n"))]);
            }

            fn log(&self) -> Vec<(Instant, String)> {
                self.log.borrow().clone()
            }
        }

        impl BtcTransport for FakeIndexer {
            fn execute(
                &self,
                req: http::Request<Vec<u8>>,
            ) -> Result<http::Response<Vec<u8>>, TransportError> {
                let path = req.uri().path().to_string();
                self.log.borrow_mut().push((self.clock.now(), path.clone()));
                let scripted = self.replies.borrow_mut().get_mut(&path).map(|queue| {
                    if queue.len() > 1 {
                        queue.pop_front().expect("a non-empty queue")
                    } else {
                        queue.front().cloned().expect("a non-empty queue")
                    }
                });
                let (status, body) = match scripted {
                    Some(reply) => reply,
                    None if path.contains("/txs/chain/") => (200, "[]".to_string()),
                    None if !self.strict && path.starts_with("/block/") => {
                        let hash = &path["/block/".len()..];
                        let height = u32::from_str_radix(hash, 16).unwrap_or_default();
                        (200, block_header(hash, height).to_string())
                    }
                    None => (404, format!("nothing at `{path}`")),
                };
                Ok(http::Response::builder()
                    .status(status)
                    .body(body.into_bytes())
                    .expect("a valid status and body build a response"))
            }
        }

        /// The hash of the block at `height` on the scripted chain.
        fn block_hash(height: u32) -> String {
            format!("{height:064x}")
        }

        fn block_header(hash: &str, height: u32) -> Value {
            json!({
                "id": hash,
                "height": height,
                "timestamp": 1_700_000_000i64 + i64::from(height),
                "mediantime": 1_699_996_400i64 + i64::from(height),
            })
        }

        /// An Esplora body for a transaction confirmed at `height` whose last
        /// output is `last_script`, spending one output of the beacon at
        /// `from` (the history it is served in).
        fn tx(txid: &str, last_script: String, height: u32, from: &str) -> Value {
            let beacon = from
                .parse::<esploda::bitcoin::Address<esploda::bitcoin::address::NetworkUnchecked>>()
                .expect("a test beacon address parses")
                .assume_checked();
            let body = json!({
                "txid": txid,
                "version": 2,
                "locktime": 0,
                "vin": [{
                    "txid": "11".repeat(32),
                    "vout": 0,
                    "is_coinbase": false,
                    "scriptsig": "",
                    "sequence": 4_294_967_295u32,
                    "prevout": {
                        "scriptpubkey": beacon.script_pubkey().to_hex_string(),
                        "value": 2_000,
                    },
                }],
                "vout": [
                    { "scriptpubkey": "0014abababababababababababababababababababab", "value": 1_000 },
                    { "scriptpubkey": last_script, "value": 0 },
                ],
                "size": 0,
                "weight": 0,
                "fee": 0,
                "status": {
                    "confirmed": true,
                    "block_height": height,
                    "block_hash": block_hash(height),
                    "block_time": 1_700_000_000i64 + i64::from(height),
                },
            });
            let parsed: esploda::esplora::Transaction =
                serde_json::from_value(body.clone()).expect("the scripted body deserializes");
            assert!(
                did_btcr2::beacon::spends_from(&parsed, &beacon),
                "the scripted transaction does not spend from {from}"
            );
            body
        }

        fn op_return(bytes: [u8; 32]) -> String {
            format!("6a20{}", hex::encode(bytes))
        }

        /// A txid for the `n`th scripted transaction.
        fn txid(n: u8) -> String {
            format!("{n:02x}").repeat(32)
        }

        /// A scratch set in the regenerated layout, with the indexer that
        /// serves its chain.
        struct ScratchSet {
            suite_root: PathBuf,
            out_root: PathBuf,
            id: String,
            did: Did,
            beacon: String,
            update_hash: [u8; 32],
            sidecar: Value,
            expected_document: Value,
            clock: FakeClock,
            indexer: FakeIndexer,
        }

        impl ScratchSet {
            /// A k1 DID on `network` with one signed update announced at
            /// [`ANNOUNCED_AT`] on its P2WPKH genesis beacon, recorded against
            /// [`RECORDED_TIP`]; the indexer reports [`LIVE_TIP`].
            fn new(network: Network, network_dir: &str, tag: &str) -> Self {
                let clock = FakeClock::new();
                let indexer = FakeIndexer::new(&clock, false);

                let mut key = [0u8; 32];
                hex::decode_to_slice(TEST_KEY_HEX, &mut key).expect("the test key is hex");
                let secret = secp256k1::SecretKey::from_slice(&key).expect("a valid scalar");
                let public_key = secret.public_key(&secp256k1::Secp256k1::new());
                let genesis = Client::new(BASE.to_string(), indexer.clone())
                    .create(&public_key, network)
                    .expect("a key DID is created offline");
                let did_str = genesis.as_ref()["id"]
                    .as_str()
                    .expect("the created document names its DID")
                    .to_string();
                let did = Did::from_str(&did_str).expect("the created DID parses");

                let patch_json = json!([{
                    "op": "add",
                    "path": "/service/-",
                    "value": {
                        "id": format!("{did_str}#dwn"),
                        "type": "DecentralizedWebNode",
                        "serviceEndpoint": "http://example.com/dwn",
                    },
                }]);
                let patch: did_btcr2_client::Patch =
                    serde_json::from_value(patch_json).expect("a static RFC-6902 patch");
                let mut expected_document = genesis.as_ref().clone();
                json_patch::patch(&mut expected_document, &patch).expect("the patch applies");
                let update = genesis
                    .construct_signed_update(
                        patch,
                        NonZeroU64::new(2).expect("version 2 is above zero"),
                        &format!("{did_str}#initialKey"),
                        did_btcr2::key::SecretKey::try_from(key).expect("a valid scalar"),
                    )
                    .expect("the update signs offline");
                let update_json = update.as_ref().clone();
                let sidecar = json!({ "updates": [update_json] });
                let update_hash = update_hashes(&did_str, &sidecar).expect("the sidecar hashes")[0];

                let beacons: Vec<(String, String)> = genesis
                    .beacons()
                    .map(|b| (b.id().to_string(), b.address().to_string()))
                    .collect();
                let beacon = beacons
                    .iter()
                    .find(|(id, _)| id.ends_with("#initialP2WPKH"))
                    .map(|(_, address)| address.clone())
                    .expect("a k1 DID has a P2WPKH genesis beacon");
                for (_, address) in &beacons {
                    indexer.history(address, Vec::new());
                }
                indexer.history(
                    &beacon,
                    vec![tx(&txid(1), op_return(update_hash), ANNOUNCED_AT, &beacon)],
                );
                indexer.tip(LIVE_TIP);

                let short: String = did_str
                    .trim_start_matches("did:btcr2:k1")
                    .chars()
                    .take(8)
                    .collect();
                let id = format!("{network_dir}/k1/{short}");
                let suite_root = scratch_root(&format!("{tag}-suite"));
                let set_dir = suite_root.join(&id);
                let write = |relative: &str, value: &Value| {
                    let path = set_dir.join(relative);
                    std::fs::create_dir_all(path.parent().expect("a file has a parent"))
                        .expect("the set tree is creatable");
                    std::fs::write(&path, serde_json::to_string_pretty(value).expect("JSON"))
                        .expect("the set file is writable");
                };
                write(
                    "create/input.json",
                    &json!({ "idType": "KEY", "network": network_dir }),
                );
                write(
                    "create/output.json",
                    &json!({ "did": did_str, "genesisDocument": genesis.as_ref() }),
                );
                write(
                    "update/01/input.json",
                    &json!({ "sourceDocument": genesis.as_ref(), "patch": patch_json_of(&update_json) }),
                );
                write(
                    "update/01/output.json",
                    &json!({ "signedUpdate": update_json }),
                );
                write(
                    "resolve/input.json",
                    &json!({ "did": did_str, "resolutionOptions": { "sidecar": sidecar } }),
                );
                write(
                    "resolve/output.json",
                    &json!({
                        "didDocument": expected_document,
                        "didDocumentMetadata": {
                            "versionId": "2",
                            "deactivated": false,
                            "confirmations": RECORDED_TIP - ANNOUNCED_AT + 1,
                        },
                        "didResolutionMetadata": { "contentType": "application/did" },
                    }),
                );
                write(
                    "other.json",
                    &json!({ "scenarioId": format!("{tag}-scenario") }),
                );

                let set = Self {
                    suite_root,
                    out_root: scratch_root(&format!("{tag}-out")),
                    id,
                    did,
                    beacon,
                    update_hash,
                    sidecar,
                    expected_document,
                    clock,
                    indexer,
                };
                set.write_signals(vec![set.entry(Some(1), false, &txid(1), ANNOUNCED_AT)]);
                set
            }

            /// One `signals.json` entry announcing this set's update.
            fn entry(
                &self,
                update: Option<u64>,
                duplicate: bool,
                txid: &str,
                height: u32,
            ) -> Value {
                let mut entry = json!({
                    "beaconId": format!("{}#initialP2WPKH", self.did.encode()),
                    "address": self.beacon,
                    "txid": txid,
                    "blockHeight": height,
                    "blockHash": block_hash(height),
                    "signalBytes": hex::encode(self.update_hash),
                    "recordedTip": RECORDED_TIP,
                });
                if let Some(update) = update {
                    entry["update"] = json!(update);
                }
                if duplicate {
                    entry["duplicate"] = json!(true);
                }
                entry
            }

            fn write_signals(&self, entries: Vec<Value>) {
                std::fs::write(
                    self.suite_root.join(&self.id).join("signals.json"),
                    Value::Array(entries).to_string(),
                )
                .expect("signals.json is writable");
            }

            /// Rewrite `resolve/` as a negative set: no sidecar updates, and an
            /// expected MISSING_UPDATE_DATA.
            fn make_negative(&self) {
                let resolve = self.suite_root.join(&self.id).join("resolve");
                std::fs::write(
                    resolve.join("input.json"),
                    json!({ "did": self.did.encode().to_string(), "resolutionOptions": { "sidecar": {} } })
                        .to_string(),
                )
                .expect("input.json is writable");
                std::fs::write(
                    resolve.join("output.json"),
                    json!({
                        "didDocument": null,
                        "didResolutionMetadata": {
                            "error": "MISSING_UPDATE_DATA",
                            "errorMessage": "the update was withheld",
                        },
                    })
                    .to_string(),
                )
                .expect("output.json is writable");
            }

            /// Rewrite `resolve/output.json` to state `confirmations`.
            fn state_confirmations(&self, confirmations: u32) {
                std::fs::write(
                    self.suite_root.join(&self.id).join("resolve/output.json"),
                    json!({
                        "didDocument": self.expected_document,
                        "didDocumentMetadata": {
                            "versionId": "2",
                            "deactivated": false,
                            "confirmations": confirmations,
                        },
                        "didResolutionMetadata": { "contentType": "application/did" },
                    })
                    .to_string(),
                )
                .expect("output.json is writable");
            }

            fn target(&self) -> VectorTarget {
                targets::load_in(&self.suite_root, &self.id).expect("the scratch set loads")
            }

            fn capture(&self) -> Result<CaptureOutcome, CaptureError> {
                self.capture_with(None)
            }

            fn capture_with(
                &self,
                content: Option<&DirectoryContentSource>,
            ) -> Result<CaptureOutcome, CaptureError> {
                capture_one_with(
                    &self.target(),
                    BASE,
                    self.indexer.clone(),
                    self.clock.clone(),
                    content,
                    &self.out_root,
                )
            }

            /// The fixture the capture wrote, parsed.
            fn written(&self) -> Value {
                let path = fixture::fixture_path_in(&self.out_root, &self.id)
                    .expect("the set id is a safe fixture path");
                serde_json::from_str(
                    &std::fs::read_to_string(&path)
                        .unwrap_or_else(|e| panic!("{}: not written ({e})", path.display())),
                )
                .expect("the fixture is JSON")
            }

            /// Every file under the output root.
            fn files_written(&self) -> Vec<PathBuf> {
                fn walk(dir: &Path, into: &mut Vec<PathBuf>) {
                    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            walk(&path, into);
                        } else {
                            into.push(path);
                        }
                    }
                }
                let mut files = Vec::new();
                walk(&self.out_root, &mut files);
                files
            }

            /// Resolve the set again from nothing but the written fixture: a
            /// strict indexer serving only its bodies, at its pinned tip.
            fn replay(&self) -> ResolutionResult {
                self.replay_from(self.replay_indexer(), &self.sidecar)
                    .expect("the fixture replays offline")
            }

            /// [`Self::replay`] with `sidecar`, reading content from `store`.
            fn replay_through(
                &self,
                store: &DirectoryContentSource,
                sidecar: &Value,
            ) -> ResolutionResult {
                let tip = self.pinned_tip();
                Client::new(BASE.to_string(), self.replay_indexer())
                    .with_content_source(store.clone())
                    .resolve(
                        &self.did,
                        resolution_options_for(sidecar, tip).expect("the sidecar is valid"),
                    )
                    .expect("the fixture and the store replay offline")
            }

            fn pinned_tip(&self) -> u32 {
                u32::try_from(self.written()["tip_height"].as_u64().expect("a pinned tip"))
                    .expect("a block height")
            }

            fn replay_from(
                &self,
                replay: FakeIndexer,
                sidecar: &Value,
            ) -> Result<ResolutionResult, did_btcr2_client::Error> {
                let tip = self.pinned_tip();
                Client::new(BASE.to_string(), replay).resolve(
                    &self.did,
                    resolution_options_for(sidecar, tip).expect("the sidecar is valid"),
                )
            }

            /// A strict indexer serving only the written fixture's bodies.
            fn replay_indexer(&self) -> FakeIndexer {
                let fixture = self.written();
                let clock = FakeClock::new();
                let replay = FakeIndexer::new(&clock, true);
                for (address, txs) in fixture["addresses"]
                    .as_object()
                    .expect("the fixture records addresses")
                {
                    replay.history(address, txs.as_array().expect("a body is a list").clone());
                }
                for (hash, body) in fixture["blocks"].as_object().expect("blocks") {
                    replay.script(&format!("/block/{hash}"), vec![(200, body.to_string())]);
                }
                replay
            }

            fn cleanup(self) {
                std::fs::remove_dir_all(&self.suite_root).expect("scratch suite is removable");
                std::fs::remove_dir_all(&self.out_root).expect("scratch output is removable");
            }
        }

        /// The patch an update carries, for the set's `update/01/input.json`.
        fn patch_json_of(update: &Value) -> Value {
            update["patch"].clone()
        }

        /// Capture `network` end to end and check what was written.
        fn captures_and_replays(network: Network, network_dir: &str) {
            let set = ScratchSet::new(network, network_dir, network_dir);
            assert_eq!(set.did.components().network(), network);

            let outcome = set.capture().expect("the set captures");
            assert_eq!(outcome.tip_height, RECORDED_TIP);
            assert_eq!(outcome.signals, 1);
            assert_eq!(
                outcome.confirmations,
                ConfirmationsCheck {
                    expected: Some(11),
                    derived: Some(11),
                    observed: Some(11),
                }
            );
            let expected_path = std::fs::canonicalize(&set.out_root)
                .expect("the output root resolves")
                .join(format!("{}.json", set.id));
            assert_eq!(
                outcome.path, expected_path,
                "filed by set id under the output root"
            );
            assert!(
                set.id.starts_with(&format!("{network_dir}/k1/")),
                "{}",
                set.id
            );

            let written = set.written();
            assert_eq!(written["network"], json!(network_dir));
            assert_eq!(written["vector"], json!(set.id));
            assert_eq!(written["did"], json!(set.did.encode().to_string()));
            assert_eq!(
                written["tip_height"],
                json!(RECORDED_TIP),
                "the fixture pins the recorded tip, not the live one"
            );
            assert_eq!(written["signals"].as_array().map(Vec::len), Some(1));
            assert_eq!(written["signals"][0]["txid"], json!(txid(1)));
            assert_eq!(written["signals"][0]["block_height"], json!(ANNOUNCED_AT));
            assert_eq!(
                written["addresses"][&set.beacon].as_array().map(Vec::len),
                Some(1),
                "the beacon's body is recorded"
            );
            assert_eq!(
                written["addresses"].as_object().map(|a| a.len()),
                Some(3),
                "every genesis beacon the resolver asked about is recorded"
            );
            assert!(
                written["blocks"].get(block_hash(ANNOUNCED_AT)).is_some(),
                "the announcement's block is recorded: {}",
                written["blocks"]
            );

            let replayed = set.replay();
            assert_eq!(replayed.document.as_ref(), &set.expected_document);
            assert_eq!(replayed.document_metadata.version_id.get(), 2);
            assert_eq!(replayed.document_metadata.confirmations, 11);
            assert!(!replayed.document_metadata.deactivated);
            set.cleanup();
        }

        #[test]
        fn captures_a_signet_set_against_its_recorded_tip_and_replays_it() {
            captures_and_replays(Network::Signet, "signet");
        }

        #[test]
        fn captures_a_testnet4_set_against_its_recorded_tip_and_replays_it() {
            captures_and_replays(Network::TestnetV4, "testnet4");
        }

        /// A set whose update is served from CAS: the sidecar carries none,
        /// and the update's canonical bytes sit in a CAS store under their CID.
        /// The capture resolves through the store and writes a fixture holding
        /// the Esplora answers alone; without the store the same set fails and
        /// nothing is written.
        #[test]
        fn captures_a_cas_delivered_set_through_the_content_store() {
            use did_btcr2::cid::Cid;
            use sha2::{Digest as _, Sha256};

            let set = ScratchSet::new(Network::Regtest, "regtest", "cas-delivered");
            let update = set.sidecar["updates"][0].clone();
            // Compact JSON of a parsed value: sorted members, no whitespace, and
            // no number or string the canonical form would write differently.
            let bytes = serde_json::to_vec(&update).expect("the update serializes");
            assert_eq!(
                <[u8; 32]>::from(Sha256::digest(&bytes)),
                set.update_hash,
                "the stored bytes are the update's canonical form"
            );
            let store_dir = scratch_root("cas-delivered-store");
            let cid = Cid::from(Sha256Hash::from(set.update_hash));
            std::fs::write(store_dir.join(cid.to_string()), &bytes).expect("the store is writable");
            let store = DirectoryContentSource::open(&store_dir).expect("the scratch store opens");

            std::fs::write(
                set.suite_root.join(&set.id).join("resolve/input.json"),
                json!({ "did": set.did.encode().to_string(), "resolutionOptions": { "sidecar": {} } })
                    .to_string(),
            )
            .expect("input.json is writable");

            let refused = set
                .capture_with(None)
                .expect_err("without the store the update is not available");
            assert!(
                matches!(refused, CaptureError::ResolveFailed { .. }),
                "{refused:?}"
            );
            assert!(set.files_written().is_empty(), "nothing was written");

            let outcome = set
                .capture_with(Some(&store))
                .expect("the set captures through the store");
            assert_eq!(outcome.signals, 1);
            assert_eq!(
                outcome.confirmations,
                ConfirmationsCheck {
                    expected: Some(11),
                    derived: Some(11),
                    observed: Some(11),
                }
            );

            let text = set.written().to_string();
            for content in [
                "http://example.com/dwn",
                update["proof"]["proofValue"]
                    .as_str()
                    .expect("a signed update carries a proof value"),
            ] {
                assert!(
                    !text.contains(content),
                    "the fixture holds no content bytes, found {content}"
                );
            }
            let resolved = set.replay_through(&store, &json!({}));
            assert_eq!(*resolved.document.as_ref(), set.expected_document);
            assert_eq!(resolved.document_metadata.version_id.get(), 2);

            std::fs::remove_dir_all(&store_dir).expect("the scratch store is removable");
            set.cleanup();
        }

        /// The set's README contract: at `recordedTip` each recorded count is
        /// at least the stated one. A set whose stated count sits one below
        /// what its own `recordedTip` gives (a count read a block before the
        /// tip was recorded) is captured, and replays the pinned count.
        #[test]
        fn captures_a_pinned_set_whose_stated_confirmations_are_below_the_recorded_tip_count() {
            let set = ScratchSet::new(Network::Signet, "signet", "conf-below");
            set.state_confirmations(RECORDED_TIP - ANNOUNCED_AT);

            let outcome = set
                .capture()
                .expect("a stated count below the pinned one is a lower bound that holds");
            assert_eq!(
                outcome.confirmations,
                ConfirmationsCheck {
                    expected: Some(10),
                    derived: Some(11),
                    observed: Some(11),
                }
            );
            assert_eq!(set.written()["tip_height"], json!(RECORDED_TIP));
            assert_eq!(set.replay().document_metadata.confirmations, 11);
            set.cleanup();
        }

        /// A set stating more than its own record gives is refused by the
        /// loader, from its files alone, before any request goes out.
        #[test]
        fn refuses_a_pinned_set_whose_stated_confirmations_exceed_the_recorded_tip_count() {
            let set = ScratchSet::new(Network::Signet, "signet", "conf-above");
            set.state_confirmations(RECORDED_TIP - ANNOUNCED_AT + 2);

            let error = targets::load_in(&set.suite_root, &set.id)
                .expect_err("a count the pinned tip cannot reach is refused");
            assert!(
                matches!(
                    error,
                    TargetError::ConfirmationsAboveRecord {
                        stated: 12,
                        derived: 11,
                        recorded_tip: RECORDED_TIP,
                        height: ANNOUNCED_AT,
                        ..
                    }
                ),
                "got: {error}"
            );
            assert!(set.indexer.log().is_empty(), "no request went out");
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        /// A record whose `blockHeight` disagrees with the chain is a capture
        /// against the wrong chain. The confirmations the outcome check
        /// derives from that record disagree with the resolver's too, but the
        /// signals gate runs first, so the refusal names the record.
        #[test]
        fn a_record_height_the_chain_contradicts_is_a_signal_mismatch() {
            let set = ScratchSet::new(Network::Signet, "signet", "height-off");
            set.write_signals(vec![set.entry(Some(1), false, &txid(1), ANNOUNCED_AT + 2)]);
            set.state_confirmations(RECORDED_TIP - ANNOUNCED_AT - 1);

            let error = set
                .capture()
                .expect_err("a record the chain contradicts is refused");
            assert!(
                matches!(
                    error,
                    CaptureError::Validation(ValidateError::SignalMismatch {
                        field: "blockHeight",
                        ref recorded,
                        ref on_chain,
                        ..
                    }) if *recorded == (ANNOUNCED_AT + 2).to_string()
                        && *on_chain == ANNOUNCED_AT.to_string()
                ),
                "got: {error}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        /// Add to the record a later announcement at an address the resolver
        /// never asks about, so a recording of this set's resolve is always
        /// missing it.
        fn record_an_unfetched_announcement(set: &ScratchSet) {
            let mut later = set.entry(Some(2), false, &txid(9), 309);
            later["address"] = json!(OTHER);
            later["signalBytes"] = json!(hex::encode([0x55; 32]));
            set.write_signals(vec![
                set.entry(Some(1), false, &txid(1), ANNOUNCED_AT),
                later,
            ]);
        }

        /// A positive set whose resolve fails with a specification code stopped
        /// before it fetched every beacon, so its recording is partial; the
        /// failure is the resolver's and is reported as such, not as a record
        /// the chain contradicts.
        #[test]
        fn a_coded_failure_on_a_positive_set_is_the_resolve_failure() {
            let set = ScratchSet::new(Network::Signet, "signet", "coded-partial");
            record_an_unfetched_announcement(&set);
            std::fs::write(
                set.suite_root.join(&set.id).join("resolve/input.json"),
                json!({ "did": set.did.encode().to_string(), "resolutionOptions": { "sidecar": {} } })
                    .to_string(),
            )
            .expect("input.json is writable");

            let error = set
                .capture()
                .expect_err("a positive set whose resolve fails is refused");
            assert!(
                matches!(
                    error,
                    CaptureError::ResolveFailed { ref source, .. }
                        if source.spec_code() == Some(ErrorCode::MissingUpdateData)
                ),
                "got: {error:?}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        /// The capture's announcement gate and the live resolve judge a
        /// transaction whose prevouts were left out the same way, through the
        /// same classifier: both refuse an announcement whose spend from the
        /// beacon cannot be decided, and both accept one whose supplied
        /// prevout decides it, whatever the other inputs carry.
        #[test]
        fn the_capture_gate_and_the_resolver_agree_on_a_missing_prevout() {
            // `true`: the beacon input's own prevout is left out, so no
            // supplied prevout decides the spend. `false`: a second input's
            // prevout is left out and the beacon input's still decides it.
            for strip_beacon_input in [true, false] {
                let case = if strip_beacon_input {
                    "the beacon input's prevout left out"
                } else {
                    "another input's prevout left out"
                };
                let decidable = !strip_beacon_input;
                let set = ScratchSet::new(Network::Signet, "signet", "prevout-parity");
                let mut body = tx(
                    &txid(1),
                    op_return(set.update_hash),
                    ANNOUNCED_AT,
                    &set.beacon,
                );
                if strip_beacon_input {
                    body["vin"][0]["prevout"] = Value::Null;
                } else {
                    let mut extra = body["vin"][0].clone();
                    extra["vout"] = json!(1);
                    extra["prevout"] = Value::Null;
                    body["vin"]
                        .as_array_mut()
                        .expect("vin is a list")
                        .push(extra);
                }
                set.indexer.history(&set.beacon, vec![body.clone()]);
                let bodies = BTreeMap::from([(set.beacon.clone(), vec![body])]);

                let gate = validate::validate_signals(&set.target(), &bodies);
                let capture = set.capture();
                if decidable {
                    assert_eq!(
                        gate.unwrap_or_else(|e| panic!("{case}: the gate accepts: {e}"))
                            .len(),
                        1,
                        "{case}"
                    );
                    capture.unwrap_or_else(|e| panic!("{case}: the resolve accepts: {e}"));
                } else {
                    let gate = gate.expect_err("the gate refuses");
                    assert!(
                        matches!(
                            &gate,
                            ValidateError::UndecidableAnnouncement { txid: t, address, .. }
                                if *t == txid(1) && *address == set.beacon
                        ),
                        "{case}: got {gate:?}"
                    );
                    let capture = capture.expect_err("the resolve refuses");
                    assert!(
                        matches!(
                            &capture,
                            CaptureError::ResolveFailed {
                                source: did_btcr2_client::Error::Btcr2(e),
                                ..
                            } if matches!(
                                e.driver_error(),
                                Some(did_btcr2::resolver::DriverError::MissingPrevout { txid: t, .. })
                                    if t.to_string() == txid(1)
                            )
                        ),
                        "{case}: got {capture:?}"
                    );
                    assert!(set.files_written().is_empty(), "{case}: nothing is written");
                }
                set.cleanup();
            }
        }

        /// A set that expects an error is not reproduced by a driver
        /// precondition: a beacon input recorded without its prevout makes
        /// the resolve fail with `INTERNAL_ERROR`, which says the recording
        /// is incomplete, not that the chain makes the DID fail. The capture
        /// refuses it and writes nothing.
        #[test]
        fn an_expected_error_set_refuses_a_driver_precondition() {
            let set = ScratchSet::new(Network::Signet, "signet", "prevout-expected-error");
            let mut body = tx(
                &txid(1),
                op_return(set.update_hash),
                ANNOUNCED_AT,
                &set.beacon,
            );
            body["vin"][0]["prevout"] = Value::Null;
            set.indexer.history(&set.beacon, vec![body]);
            set.make_negative();

            let capture = set
                .capture()
                .expect_err("a driver precondition does not reproduce an expected error");
            assert!(
                matches!(
                    &capture,
                    CaptureError::ResolveFailed {
                        source: did_btcr2_client::Error::Btcr2(e),
                        ..
                    } if matches!(
                        e.driver_error(),
                        Some(did_btcr2::resolver::DriverError::MissingPrevout { txid: t, .. })
                            if t.to_string() == txid(1)
                    )
                ),
                "got {capture:?}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        /// A resolve that returns a document other than the stated one, with a
        /// recording missing a recorded announcement, is an outcome mismatch:
        /// the signals gate does not run before the document is judged.
        #[test]
        fn a_wrong_document_with_a_partial_recording_is_the_outcome_mismatch() {
            let set = ScratchSet::new(Network::Signet, "signet", "wrong-doc");
            record_an_unfetched_announcement(&set);
            std::fs::write(
                set.suite_root.join(&set.id).join("resolve/output.json"),
                json!({
                    "didDocument": { "id": "did:btcr2:someone-else" },
                    "didDocumentMetadata": { "versionId": "2", "deactivated": false },
                    "didResolutionMetadata": { "contentType": "application/did" },
                })
                .to_string(),
            )
            .expect("output.json is writable");

            let error = set.capture().expect_err("a different document is refused");
            assert!(
                matches!(
                    error,
                    CaptureError::ResolutionMismatch { ref field, .. } if field == "didDocument"
                ),
                "got: {error}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        #[test]
        fn paced_capture_spaces_every_request_across_both_handles() {
            let set = ScratchSet::new(Network::Signet, "signet", "paced");
            set.capture().expect("the set captures");

            let log = set.indexer.log();
            assert_eq!(
                log.first().map(|(_, path)| path.as_str()),
                Some("/blocks/tip/height"),
                "the live tip is asked for first: {log:?}"
            );
            assert!(
                log.iter().any(|(_, path)| path.starts_with("/block/")),
                "the block fetch after the resolve is part of the session: {log:?}"
            );
            for pair in log.windows(2) {
                let gap = pair[1].0 - pair[0].0;
                assert!(
                    gap >= Duration::from_millis(500),
                    "{} started {gap:?} after {}",
                    pair[1].1,
                    pair[0].1
                );
            }
            set.cleanup();
        }

        #[test]
        fn paced_capture_retries_a_rate_limited_answer_and_records_the_success() {
            let set = ScratchSet::new(Network::Signet, "signet", "retry");
            let body = vec![tx(
                &txid(1),
                op_return(set.update_hash),
                ANNOUNCED_AT,
                &set.beacon,
            )];
            set.indexer.script(
                &format!("/address/{}/txs", set.beacon),
                vec![
                    (429, "slow down".to_string()),
                    (200, Value::Array(body.clone()).to_string()),
                ],
            );

            set.capture().expect("a 429 is retried, not fatal");
            assert_eq!(
                set.written()["addresses"][&set.beacon],
                Value::Array(body),
                "the fixture holds the 2xx body"
            );
            let asked = set
                .indexer
                .log()
                .iter()
                .filter(|(_, path)| *path == format!("/address/{}/txs", set.beacon))
                .count();
            assert!(
                asked >= 2,
                "the rate-limited request was sent again: {asked}"
            );
            set.cleanup();
        }

        #[test]
        fn refuses_a_live_tip_below_the_recorded_tip() {
            let set = ScratchSet::new(Network::Signet, "signet", "behind");
            set.indexer.tip(305);

            let error = set
                .capture()
                .expect_err("an indexer behind the set cannot capture it");
            assert!(
                matches!(
                    error,
                    CaptureError::TipBelowRecorded {
                        live_tip: 305,
                        recorded_tip: RECORDED_TIP,
                        ..
                    }
                ),
                "got: {error}"
            );
            let message = error.to_string();
            assert!(
                message.contains("305") && message.contains("310"),
                "{message}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            assert_eq!(
                set.indexer.log().len(),
                1,
                "the refusal comes before the resolve: {:?}",
                set.indexer.log()
            );
            set.cleanup();
        }

        #[test]
        fn refuses_an_unreadable_live_tip() {
            let set = ScratchSet::new(Network::Signet, "signet", "no-tip");
            set.indexer.script(
                "/blocks/tip/height",
                vec![(200, "not a height".to_string())],
            );
            let error = set
                .capture()
                .expect_err("an unreadable tip refuses the capture");
            assert!(matches!(error, CaptureError::NoTip { .. }), "got: {error}");

            set.indexer
                .script("/blocks/tip/height", vec![(503, "unavailable".to_string())]);
            let error = set
                .capture()
                .expect_err("a failed tip request refuses the capture");
            assert!(matches!(error, CaptureError::NoTip { .. }), "got: {error}");
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        /// The set's history with the same update announced again at 308.
        fn with_repeat(set: &ScratchSet) {
            set.indexer.history(
                &set.beacon,
                vec![
                    tx(
                        &txid(1),
                        op_return(set.update_hash),
                        ANNOUNCED_AT,
                        &set.beacon,
                    ),
                    tx(&txid(2), op_return(set.update_hash), 308, &set.beacon),
                ],
            );
        }

        #[test]
        fn captures_a_repeated_signal_recorded_as_a_duplicate() {
            let set = ScratchSet::new(Network::Signet, "signet", "dup-ok");
            with_repeat(&set);
            set.write_signals(vec![
                set.entry(Some(1), false, &txid(1), ANNOUNCED_AT),
                set.entry(Some(1), true, &txid(2), 308),
            ]);

            let outcome = set.capture().expect("a recorded duplicate captures");
            assert_eq!(outcome.signals, 2);
            let heights: Vec<Value> = set.written()["signals"]
                .as_array()
                .expect("signals")
                .iter()
                .map(|s| s["block_height"].clone())
                .collect();
            assert_eq!(heights, vec![json!(ANNOUNCED_AT), json!(308)]);
            let replayed = set.replay();
            assert_eq!(replayed.document_metadata.version_id.get(), 2);
            assert_eq!(replayed.document_metadata.confirmations, 11);
            set.cleanup();
        }

        #[test]
        fn refuses_a_repeated_signal_recorded_without_the_duplicate_flag() {
            let set = ScratchSet::new(Network::Signet, "signet", "dup-unflagged");
            with_repeat(&set);
            set.write_signals(vec![
                set.entry(Some(1), false, &txid(1), ANNOUNCED_AT),
                set.entry(Some(1), false, &txid(2), 308),
            ]);

            let error = targets::load_in(&set.suite_root, &set.id)
                .expect_err("a repeat without the flag is a malformed record");
            assert!(
                matches!(error, TargetError::MalformedFixture { ref detail, .. } if detail.contains("duplicate")),
                "got: {error}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        #[test]
        fn refuses_a_repeated_signal_the_record_omits() {
            let set = ScratchSet::new(Network::Signet, "signet", "dup-unrecorded");
            with_repeat(&set);

            let error = set.capture().expect_err("an unrecorded repeat is refused");
            assert!(
                matches!(
                    error,
                    CaptureError::Validation(ValidateError::UnrecordedSignal { txid: ref found, height: 308, .. })
                        if *found == txid(2)
                ),
                "got: {error}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        #[test]
        fn refuses_an_announcement_above_the_recorded_tip() {
            let set = ScratchSet::new(Network::Signet, "signet", "above");
            set.indexer.history(
                &set.beacon,
                vec![
                    tx(
                        &txid(1),
                        op_return(set.update_hash),
                        ANNOUNCED_AT,
                        &set.beacon,
                    ),
                    tx(&txid(3), op_return([0x77; 32]), 315, &set.beacon),
                ],
            );

            let error = set
                .capture()
                .expect_err("an announcement past the recorded tip is refused");
            assert!(
                matches!(
                    error,
                    CaptureError::Validation(ValidateError::AnnouncementAboveRecordedTip {
                        height: 315,
                        recorded_tip: RECORDED_TIP,
                        ..
                    })
                ),
                "got: {error}"
            );
            assert!(set.files_written().is_empty(), "nothing is written");
            set.cleanup();
        }

        #[test]
        fn captures_a_signet_set_with_dust_above_the_recorded_tip() {
            let set = ScratchSet::new(Network::Signet, "signet", "dust");
            let mut dust = tx(
                &txid(4),
                "0014cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd".to_string(),
                315,
                &set.beacon,
            );
            // A payment TO the beacon from elsewhere: it spends nothing of the
            // beacon's, and carries no OP_RETURN.
            dust["vin"] = json!([]);
            dust["vout"] = json!([{
                "scriptpubkey": "0014cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
                "value": 546,
            }]);
            set.indexer.history(
                &set.beacon,
                vec![
                    tx(
                        &txid(1),
                        op_return(set.update_hash),
                        ANNOUNCED_AT,
                        &set.beacon,
                    ),
                    dust.clone(),
                ],
            );

            let outcome = set
                .capture()
                .expect("dust above the tip does not block a capture");
            assert_eq!(outcome.tip_height, RECORDED_TIP);
            assert_eq!(outcome.signals, 1);
            let written = set.written();
            assert_eq!(written["tip_height"], json!(RECORDED_TIP));
            assert!(
                written["addresses"][&set.beacon]
                    .as_array()
                    .expect("the beacon body")
                    .contains(&dust),
                "the dust transaction is recorded as the chain served it"
            );
            let replayed = set.replay();
            assert_eq!(replayed.document_metadata.version_id.get(), 2);
            assert_eq!(replayed.document_metadata.confirmations, 11);
            set.cleanup();
        }

        #[test]
        fn captures_a_negative_set_whose_resolve_fails_with_a_coded_error() {
            let set = ScratchSet::new(Network::Signet, "signet", "negative");
            set.make_negative();
            assert!(matches!(
                set.target().expected,
                ExpectedOutcome::Error { .. }
            ));

            let outcome = set
                .capture()
                .expect("a coded failure captures a negative set");
            assert_eq!(outcome.tip_height, RECORDED_TIP);
            assert_eq!(outcome.signals, 1);
            assert_eq!(outcome.confirmations.observed, None);
            assert_eq!(outcome.confirmations.derived, None);
            let written = set.written();
            assert_eq!(written["tip_height"], json!(RECORDED_TIP));
            assert!(written.get("expected").is_none() && written.get("sidecar").is_none());
            set.cleanup();
        }
    }
}
