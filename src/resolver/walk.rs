//! The walk: the tuples of a pass sorted and applied to the document one at a time.

use super::signals::txid_display_key;
use super::{
    AppliedSignal, DriverError, Pass, Resolver, ResolverFsm, ResolverState, TargetCondition,
    Tuples, WaitingForBlockTimes, WaitingForContent, WaitingForResponses,
};
use crate::canonical_hash::CanonicalHash as _;
use crate::document::{AnnouncingBlock, InitialDocument};
use crate::error::Btcr2Error;
use crate::identifier::Sha256Hash;
use crate::options::VersionTime;
use crate::update::UnsecuredUpdate;
use chrono::{DateTime, Utc};
use esploda::bitcoin::BlockHash;
use std::collections::BTreeSet;

impl Resolver {
    /// Judge this pass's signals against the lookup tables and the caller's
    /// answers to the pass's content rounds. If every tuple is built, merge
    /// them with the parked tuples, sort the pool and apply it; if the walk
    /// collected updates its CAS Announcements name that no round asked for,
    /// ask the caller for them in the pass's second content round.
    /// `final_round` is true once that round is answered.
    pub(super) fn judge_pass(
        mut self,
        pass: Pass,
        final_round: bool,
    ) -> Result<ResolverState, Btcr2Error> {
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
    pub(super) fn apply_signals(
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
    pub(super) fn history_exhausted(self) -> Result<ResolverState, Btcr2Error> {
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
}

/// Confirmations of a block at `height` against the caller's chain tip:
/// `tip - height + 1`, and zero for a block above the tip. Such a block is not
/// yet visible to the caller. The tip is fixed once per resolve while the
/// histories arrive over several rounds, so a block can land above it
/// mid-walk.
///
/// The count is a `u64` because it can be 2^32, and `minConf` is compared
/// with the true count.
pub(super) fn confirmations(tip: u32, height: u32) -> u64 {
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
