//! Block times: when the resolver asks for a block's `mediantime`, and an
//! update's `expires` judged against it.

use super::*;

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
fn rotating_update_with_expires() -> (crate::identifier::Did, InitialDocument, Update, Transaction)
{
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
    let (next, requests) = drive_first_round_to_block_requests(initial, vec![update.clone()], tx);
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

    let (next, requests) =
        drive_first_round_to_block_requests(initial, vec![update1.clone(), update2.clone()], tx1);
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
        path.ends_with("/block/0000000000000000000000000000000000000000000000000000000000000000"),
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
