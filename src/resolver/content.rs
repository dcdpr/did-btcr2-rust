//! The content rounds: what a pass asks the caller for, and the tuples built from the answers.

use super::{
    Announced, AppliedSignal, DriverError, NextSignal, Pass, PendingGenesis, Resolver, Tuples,
};
use crate::aggregate::{CasAnnouncement, CasAnnouncementError};
use crate::beacon::BeaconType;
use crate::document::InitialDocument;
use crate::error::Btcr2Error;
use crate::identifier::{Did, Sha256Hash};
use crate::limits::{
    self, LimitBreach, MAX_ANNOUNCEMENT_BYTES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_DEPTH,
    UPDATE_TEXT_EXTRA_DEPTH, text_depth_breach,
};
use crate::smt::{SmtCandidateFailure, SmtProof, SmtProofError};
use crate::update::{AnnouncedUpdate, refused_when_announced};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;

impl Resolver {
    /// The caller's answer to the current content round, refused as
    /// [`DriverError::UnrequestedContent`] if it holds a hash the round did
    /// not request, before any answered byte is read. Of several such
    /// hashes, the smallest by bytes is reported, so the report does not
    /// depend on the map's iteration order. Ends the round either way.
    pub(super) fn take_content_answers(
        &mut self,
    ) -> Result<HashMap<Sha256Hash, Vec<u8>>, Btcr2Error> {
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
    pub(super) fn first_content_round(&self, signals: &[NextSignal]) -> Vec<Sha256Hash> {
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
    pub(super) fn process_beacon_signals(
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
    pub(super) fn announced_update(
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
pub(super) fn genesis_from_content(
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
        // The document bounds are validity rules (the `limits` module), and
        // the DID committed to these bytes, so past one the document is at
        // fault: INVALID_DID_DOCUMENT. A sidecar genesis document past a bound
        // is not hashed, so it is not known to be the committed one, and it is
        // the option that is refused, INVALID_OPTIONS. An update past the bound
        // is instead a limit on fetched content (RESOURCE_LIMIT_EXCEEDED).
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
