# did:btcr2 Singleton Conformance Matrix

This document is rendered from `tests/conformance.rs` (the curated table is the single
source of truth). Regenerate with `BLESS=1 cargo test --test conformance conformance_md_matches_golden`.

It enumerates every did:btcr2 method-spec **MUST** / **SHALL** requirement (from the
vendored `specs-snapshot/method-spec-index.md`) and tags each with its Singleton-milestone
coverage status:

- **Covered** — exercised by one or more named, currently-asserting `#[test]`s in the crate,
  which fail when the requirement is broken.
- **Partial** — the crate implements some clauses of the MUST and not others; the row cites the
  tests for the implemented clauses and names the missing clause.
- **DeferredProducerSide** — applies only to the producer side, the parties that make what a
  resolver reads (aggregation participants, the aggregation service, a producer of stored
  content); deferred to a future milestone.
- **NotApplicable** — out of scope for this method implementation, with a reason.
- **Gap** — applies to the Singleton scope and is not implemented; the reason names what is
  missing.

The Rejection column says whether a Covered or Partial MUST prescribes a refusal: `rejects`
names the error the MUST names (or the crate's typed error where it names none) and the cited
tests that assert it; `positive only` gives the reason no input reaches the refusal in this
crate; `—` means the MUST constrains what the crate produces or how it processes, including a
MUST NOT process rule whose input the crate skips rather than refuses (an unconfirmed Beacon
Signal, for example). A `rejects` entry names a problem-details `type` URI where the crate
reports one specification error as more than one Rust value; the cited tests compare that
URI.

This matrix covers the `did-btcr2` crate, the library published to crates.io. Its citations
are that crate's own library unit tests, which need no other workspace member. Every Covered
or Partial row cites at least one test that runs without the `test-suite` submodule; a test
that also checks the submodule's vectors skips when it is absent. The HTTP binding
(`crates/did-btcr2-resolver-http`) keeps its own W3C-suite matrix in its `CONFORMANCE.md`.
For `data-structures.md:resolver-media-types` the crate's share is the `contentType` it
reports; the binding's media-type headers are tested there
(`did_representation_accept_returns_only_the_document` for the bare document,
`content_type_header_contains_did_resolution_metadata_content_type` for the full result).

**Totals:** 98 requirements — 74 Covered, 2 Partial, 7 DeferredProducerSide, 14 NotApplicable, 1 Gap.

## Spec pin and known gaps

Triaged against did-btcr2 `62b427ef`. Two requirements added at `7d135124` are not
implemented yet; both wait on the re-recorded test-suite vectors, whose updates predate
them:

- did-btcr2#379: an update proof's Data Integrity Config carries `invocationTarget`, the
  DID (data-structures.md:223, checked at resolve.md:258). Listed as a Gap below; the two Data
  Integrity Config rows are Partial until it lands.
- did-btcr2#380: `didDocumentMetadata.updated` is the mediantime of the block that
  contains the Beacon Signal of the last applied update (resolve.md:62,
  data-structures.md:404). The resolver does not emit `updated` yet; the line carries no
  RFC 2119 keyword, so it has no row.

`53fc640c` and `de584dc9` add two more:

- did-btcr2#389: the method that signs an update, embedded or referenced, has `type`
  `Multikey`, `controller` equal to the DID and a secp256k1 `publicKeyMultibase`
  (update.md:94-98, checked at resolve.md:266-270). The crate checks all three when it builds
  an update and when it applies one (the update.md line is Covered below); the resolve.md
  checks carry no RFC 2119 keyword.
- did-btcr2#391: a `versionId` or `versionTime` request processes the whole history and keeps
  the requested version in `requested_state` (resolve.md:41, :186-194, :197-201), so a
  conflicting update announced later still ends resolution. The resolver still resolves as
  soon as it reaches the requested version. The lines carry no RFC 2119 keyword, so they have
  no row.

`cc96c580` adds two more:

- did-btcr2#387: the Genesis Document is serialized with JCS and every `did:btcr2:_` in that
  text is replaced (resolve.md:101). The crate replaces in that JCS text (Covered below). A
  genesis document the sidecar lacks is asked of the caller by hash; the client fetches it from
  a content source when it has one, and the CLI, the HTTP binding and chain-capture give it
  none, so for them it is `MISSING_GENESIS_DOCUMENT` (resolve.md:87).
- did-btcr2#390: the SMT proof lookup is keyed by the decoded proof `id`, a proof whose `id` has
  non-zero pad bits is ignored, and the CAS and SMT update hashes are decoded values
  (resolve.md:80-82, :174, :179, :181). The resolver keys SMT Proofs by the decoded `id` and
  ignores a proof with non-zero pad bits; the pad-bit MUST is Covered below. The other lines
  carry no RFC 2119 keyword.

`ac458113` (did-btcr2#393) changes three things:

- `MISSING_UPDATE_DATA` refines `INVALID_OPTIONS` (errors.md:57), so the HTTP binding answers
  400.
- An update whose JSON Document Hash is not `update_hash` raises `INVALID_DID_UPDATE`
  (resolve.md:166, errors.md:21). The crate raises it too for content whose raw hash matches but
  which cannot be hashed; the specification names no code for that. A CAS Announcement kept
  `INVALID_SIGNAL_DATA` (errors.md:25 (ac458113)); the specification was silent on it. Superseded
  by did-btcr2#429 below: a CAS Announcement's faults are `INVALID_DID_UPDATE`.
- A resolver that cannot reach a service SHOULD raise `INTERNAL_ERROR` and MUST NOT raise
  `NOT_FOUND` or `MISSING_UPDATE_DATA` for data it could not look for (errors.md:16). The core
  makes no network calls; the client and the binding carry it (NotApplicable below).

`62b427ef` adds seven merges:

- did-btcr2#426: each did:btcr2 error has a type URL in `https://btcr2.dev/ns#` and a title
  (errors.md:14). The crate emits that type URL and title for each did:btcr2 error (Covered
  below). It gives VC Data Integrity's codes `https://w3id.org/security#<CODE>` and its own two
  codes a type URL at its ERRORS.md.
- did-btcr2#398: the Genesis Document outcomes of Process Sidecar Data (resolve.md:86-87): a
  sidecar Genesis Document whose hash is not `genesis_bytes` is `INVALID_OPTIONS`, one found
  nowhere is `MISSING_GENESIS_DOCUMENT`, and CAS content that is not a JSON object or does not
  hash to `genesis_bytes` is `INVALID_DID_DOCUMENT`. The crate raises each of these Genesis
  Document outcomes.
- did-btcr2#429: an update or a CAS Announcement that is not a JSON object is
  `INVALID_DID_UPDATE` (resolve.md:165, :174, errors.md:21). The crate raises
  `INVALID_DID_UPDATE` for a CAS-fetched update or CAS Announcement that is not a JSON object
  and for every other fault of fetched CAS Announcement content, except a malformed entry for
  a DID other than the resolved one, which has no effect (resolve.md:174). It raises the same
  code for a sidecar `updates` or `casUpdates` entry that is not a JSON object when a signal
  announces it; one that no signal announces has no effect (resolve.md:64).
- did-btcr2#396: a DID document's conformance does not include checking a verification
  method against its `type`, and only the signing method's material is checked
  (data-structures.md:55, no RFC 2119 keyword, so no row). The crate checks only the signing
  method. Vector n24, recorded before #396, records `INVALID_DID_UPDATE` for an update that
  retypes a method; its rows are held to the resolve #396 requires.
- did-btcr2#421: `INVALID_DID` for input that is not DID syntax and `METHOD_NOT_SUPPORTED` for
  another method, before decoding (resolve.md:23). The crate does so (Covered below).
- did-btcr2#422: a resolver MUST NOT apply an update to a deactivated document
  (deactivate.md:8) and drops the remaining updates past the deactivated version
  (resolve.md:190), so a conflicting duplicate of the deactivating update is
  `LATE_PUBLISHING`. The crate drops the remaining updates past the deactivated version and
  reports a conflicting duplicate of the deactivating update as `LATE_PUBLISHING`.
- did-btcr2#430: the forms of the resolution options (data-structures.md:344-347, rows
  below), and sidecar contents checked where resolution uses them. The crate judges an
  update, from the sidecar or fetched, when a signal announces it (a JSON object, a
  `targetVersionId` that reads, I-JSON numbers), and its `sourceHash`, `targetHash`, proof
  and patch when it applies it. It judges a CAS Announcement, from the sidecar or fetched,
  when a signal announces it, by the resolved DID's entry alone. It ignores an `smtProofs`
  entry whose `id` does not decode, since proofs are found by their decoded `id`
  (resolve.md:80), and takes one with another fault as a proof that does not verify, so
  `INVALID_SIGNAL_DATA` only when a signal carries its root and no other proof under it
  verifies (resolve.md:181). One exception remains. Sidecar text that repeats a member name,
  that nests past the depth bound (Implementation limits, below), or that the JSON parser
  refuses is refused whole as `INVALID_OPTIONS`, before any entry is judged, even when the
  fault sits in an entry no signal names, although unused sidecar data has no effect on the
  result (resolve.md:64). The exception is deliberate. A parsed value keeps only the last of
  two equal member names, so such an entry has no reliable JSON Document Hash (RFC 8785 §3.1
  requires I-JSON), and the JSON parser stops at 127 levels of nesting. Two of the texts the
  parser refuses follow the grammar of RFC 8259: a number with no finite double, such as
  `1e400`, and an escape for a lone surrogate. Neither is I-JSON, so no update or CAS
  Announcement that holds one has a hash a signal could carry. The number is refused only
  while no crate in the build turns on serde_json's `arbitrary_precision` feature: with it
  the sidecar is read, and no signal can name such an entry. An update or a CAS Announcement
  fetched by its hash is `INVALID_DID_UPDATE` for the same faults.

The specification does not say which method a proof invokes when several methods share its
`verificationMethod` id (resolve.md:262-264 speaks of one entry and one method). What the crate
does then is its own reading, which no requirement states, so no row cites it. The matches are the
`capabilityInvocation` entries with the id: an embedded method for itself, a reference for every
`verificationMethod` entry with the id. When they agree in `type`, `controller` and
`publicKeyMultibase`, the crate uses them as one method. When they differ, or when a reference finds
no method beside an embedded one, it refuses the proof as `INVALID_DID_UPDATE`. As a policy of its
own, it also does not construct an update or create an x1 DID that introduces such an id, or two
different methods with one id; it still resolves a document that has them.

## Requirement Matrix

| ID | Keyword | Status | Test / Reason | Rejection |
|----|---------|--------|---------------|-----------|
| `algorithms.md:encode-invalid-did-on-error` | MUST | Covered | `identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did` | rejects `ErrorCode::InvalidDid`, asserted by `identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did` |
| `algorithms.md:key-or-hash-genesis-bytes-variant` | MUST | Covered | `identifier::pinned_mutinynet_vector_tests::encode_reproduces_spec_string`, `identifier::pinned_key_based_spec_example_tests::key_based_spec_example_encodes_from_the_generator_point` | — |
| `algorithms.md:version-number-must-be-1` | MUST | Covered | `identifier::tests::test_encode_decode_key_based` | — |
| `algorithms.md:reserved-network-values-not-encoded` | MUST NOT | Covered | `identifier::tests::did_components_new_rejects_out_of_range_custom_network`, `identifier::tests::encode_did_identifier_rejects_out_of_range_custom_network` | rejects `InvalidNetwork`, asserted by `identifier::tests::did_components_new_rejects_out_of_range_custom_network`, `identifier::tests::encode_did_identifier_rejects_out_of_range_custom_network` |
| `algorithms.md:encode-method-specific-id-lowercase` | MUST | Covered | `identifier::pinned_mutinynet_vector_tests::encode_reproduces_spec_string` | — |
| `algorithms.md:method-specific-id-bech32m-conformant` | MUST | Covered | `identifier::tests::test_from_str_rejects_malformed_bech32`, `identifier::tests::bech32_checksum_is_rejected_and_bech32m_is_accepted`, `identifier::tests::non_zero_padding_bits_are_rejected`, `identifier::tests::final_group_of_five_bits_is_rejected` | rejects `NotBech32m`, asserted by `identifier::tests::bech32_checksum_is_rejected_and_bech32m_is_accepted` |
| `algorithms.md:decode-invalid-did-on-error` | MUST | Covered | `identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did`, `error::tests::identifier_errors_bridge_to_the_resolution_vocabulary` | rejects `ErrorCode::InvalidDid`, asserted by `identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did`, `error::tests::identifier_errors_bridge_to_the_resolution_vocabulary` |
| `algorithms.md:identifier-processed-per-resolution` | MUST | Covered | `identifier::tests::test_invalid_prefix`, `identifier::tests::did_syntax_rows_follow_the_did_core_abnf`, `error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported` | — |
| `algorithms.md:decode-method-specific-id-lowercase` | MUST | Covered | `identifier::tests::parse_did_identifier_rejects_uppercase_method_specific_id` | rejects `InvalidDidFormat`, asserted by `identifier::tests::parse_did_identifier_rejects_uppercase_method_specific_id` |
| `algorithms.md:btcr2-version-zero-version-number` | MUST | Covered | `identifier::tests::test_encode_decode_key_based`, `identifier::tests::test_id_type_rejects_invalid_version` | rejects `InvalidVersion`, asserted by `identifier::tests::test_id_type_rejects_invalid_version` |
| `algorithms.md:network-name-integer-representable` | MUST | Covered | `identifier::tests::test_network_conversion` | — |
| `algorithms.md:network-value-handled-per-table` | MUST | Covered | `identifier::tests::test_network_conversion`, `identifier::tests::reserved_network_nibble_is_rejected_through_parse` | rejects `InvalidNetwork`, asserted by `identifier::tests::test_network_conversion`, `identifier::tests::reserved_network_nibble_is_rejected_through_parse` |
| `algorithms.md:reserved-network-value-rejected-on-decode` | MUST | Covered | `identifier::tests::test_custom_network`, `identifier::tests::reserved_network_nibble_is_rejected_through_parse` | rejects `InvalidNetwork`, asserted by `identifier::tests::test_custom_network`, `identifier::tests::reserved_network_nibble_is_rejected_through_parse` |
| `algorithms.md:hrp-k-or-x` | MUST | Covered | `identifier::tests::hrp_other_than_k_or_x_is_rejected` | rejects `InvalidHrp`, asserted by `identifier::tests::hrp_other_than_k_or_x_is_rejected` |
| `algorithms.md:hrp-k-genesis-bytes-33-byte` | MUST | Covered | `identifier::tests::test_encode_decode_key_based`, `identifier::tests::hrp_k_genesis_bytes_other_than_33_are_rejected`, `identifier::tests::did_with_non_curve_point_payload_is_rejected`, `identifier::pinned_key_based_spec_example_tests::key_based_spec_example_decodes_to_the_generator_point` | rejects `InvalidGenesisLength`, asserted by `identifier::tests::hrp_k_genesis_bytes_other_than_33_are_rejected` |
| `algorithms.md:hrp-x-genesis-bytes` | MUST | Covered | `identifier::tests::test_encode_decode_external`, `identifier::tests::hrp_x_genesis_bytes_other_than_32_are_rejected`, `identifier::pinned_mutinynet_vector_tests::decode_matches_spec_version_network_genesis` | rejects `InvalidGenesisLength`, asserted by `identifier::tests::hrp_x_genesis_bytes_other_than_32_are_rejected` |
| `algorithms.md:decoding-inverts-encoding` | MUST | Covered | `identifier::decoding_round_trip_tests::decoding_inverts_encoding_for_every_spec_example`, `identifier::decoding_round_trip_tests::decoding_inverts_encoding_for_every_test_suite_did`, `identifier::tests::bech32_checksum_is_rejected_and_bech32m_is_accepted` | — |
| `algorithms.md:smt-proof-fields-decoded-before-hashing` | MUST | Covered | `smt::tests::bit_at_counts_from_the_most_significant_bit_of_the_first_byte`, `smt::tests::the_spec_example_proofs_parse_to_their_decoded_bytes`, `smt::tests::the_spec_example_proof_with_nonce_and_update_id_verifies`, `smt::tests::the_spec_example_proof_without_nonce_or_update_id_verifies`, `smt::tests::a_verified_proof_announces_its_decoded_update_id_or_none`, `smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification`, `resolver::tests::smt_proofs::an_smt_proof_with_an_update_id_announces_the_decoded_update_id`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `RootMismatch`, asserted by `smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification` |
| `algorithms.md:smt-proof-verification-false-conditions` | MUST | Covered | `smt::tests::an_update_id_that_is_not_32_bytes_fails_verification`, `smt::tests::an_update_id_only_leaf_whose_update_id_is_not_32_bytes_fails_verification`, `smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification`, `smt::tests::a_hashes_entry_that_is_not_32_bytes_fails_verification`, `smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification`, `smt::tests::an_uncollapsed_cached_zero_fails_verification`, `resolver::tests::smt_proofs::an_smt_proof_that_does_not_verify_is_invalid_signal_data`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `UpdateIdLength`, asserted by `smt::tests::an_update_id_that_is_not_32_bytes_fails_verification`, `smt::tests::an_update_id_only_leaf_whose_update_id_is_not_32_bytes_fails_verification`; rejects `CollapsedLength`, asserted by `smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification`; rejects `HashLength`, asserted by `smt::tests::a_hashes_entry_that_is_not_32_bytes_fails_verification`; rejects `Count`, asserted by `smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification`; rejects `UncollapsedCachedZero`, asserted by `smt::tests::an_uncollapsed_cached_zero_fails_verification`; rejects `ErrorCode::InvalidSignalData`, asserted by `resolver::tests::smt_proofs::an_smt_proof_that_does_not_verify_is_invalid_signal_data` |
| `optimized-smt.md:smt-proof-fields-decoded-before-hashing` | MUST | Covered | `smt::tests::the_cached_zero_of_level_0_is_the_hash_of_64_zero_bytes`, `smt::tests::the_spec_example_trees_rebuild_to_their_proof_ids`, `smt::tests::the_spec_example_proofs_parse_to_their_decoded_bytes`, `smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `RootMismatch`, asserted by `smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification` |
| `privacy-considerations.md:test-suite-consensus-splits` | MUST | NotApplicable | non-normative test-suite design guidance, not an implementable method behavior | — |
| `privacy-considerations.md:smt-aggregation-service-path` | MUST | DeferredProducerSide | producer side — future milestone | — |
| `security-considerations.md:avoid-late-publishing` | MUST | Covered | `resolver::tests::versions::unknown_signal_hash_raises_missing_update_data`, `resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation`, `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data`, `resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data` | rejects `https://btcr2.dev/ns#LATE_PUBLISHING`, asserted by `resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation`; rejects `ErrorCode::MissingUpdateData`, asserted by `resolver::tests::versions::unknown_signal_hash_raises_missing_update_data`, `resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data`, `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data` |
| `security-considerations.md:invalidation-attacks` | MUST | Covered | `resolver::tests::versions::unknown_signal_hash_raises_missing_update_data`, `resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data`, `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data` | rejects `ErrorCode::MissingUpdateData`, asserted by `resolver::tests::versions::unknown_signal_hash_raises_missing_update_data`, `resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data`, `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data` |
| `security-considerations.md:updates-available-at-resolution` | MUST | NotApplicable | an obligation on DID controllers ("It is the responsibility of DID controllers to persist this data"); the resolver side, that missing data fails resolution, is covered by `terminology.md:must-not-complete-resolution-if-data-missing` and `security-considerations.md:invalidation-attacks` | — |
| `aggregate-beacons.md:participants-persist-nonce` | MUST | DeferredProducerSide | producer side — future milestone | — |
| `aggregate-beacons.md:service-received-responses` | MUST | DeferredProducerSide | producer side — future milestone | — |
| `aggregate-beacons.md:smt-service-constructs-tree` | MUST | DeferredProducerSide | producer side — future milestone | — |
| `aggregate-beacons.md:cas-participant-checks-index` | MUST | DeferredProducerSide | producer side — future milestone | — |
| `aggregate-beacons.md:smt-participant-validates-index` | MUST | DeferredProducerSide | producer side — future milestone | — |
| `beacons.md:process-each-found-signal` | MUST | Covered | `resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied`, `resolver::tests::rotation::a_conflicting_announcement_below_the_current_height_is_not_found`, `resolver::tests::rotation::find_next_signals_skips_transactions_below_the_current_block_height`, `resolver::tests::signals::a_third_party_payment_with_an_unknown_signal_is_not_a_beacon_signal`, `resolver::tests::signals::a_third_party_copy_of_a_known_announcement_does_not_set_confirmations`, `resolver::tests::signals::a_signal_spending_from_another_beacon_is_not_a_signal_of_this_one`, `resolver::tests::signals::a_coinbase_input_does_not_make_a_beacon_signal`, `resolver::tests::signals::a_signal_whose_beacon_prevout_was_left_out_is_a_driver_error`, `resolver::tests::signals::a_left_out_prevout_beside_a_beacon_prevout_does_not_hide_the_signal`, `resolver::tests::removed_beacons::a_same_block_tie_between_two_beacons_resolves_the_same_in_either_history_order`, `resolver::tests::signals::one_transaction_spending_from_two_beacons_is_one_update_with_its_confirmations`, `resolver::tests::rotation::a_parked_update_below_the_introducing_height_still_applies` | — |
| `beacons.md:active-beacons-in-service` | MUST | Covered | `resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied`, `resolver::tests::removed_beacons::a_signal_from_a_removed_beacon_is_ignored`, `resolver::tests::rotation::a_parked_update_below_the_introducing_height_still_applies`, `resolver::tests::removed_beacons::a_same_block_tie_between_two_beacons_resolves_the_same_in_either_history_order` | — |
| `beacons.md:resolvers-support-beacon-types` | MUST | Covered | `resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied`, `resolver::tests::signals::one_transaction_spending_from_two_beacons_is_one_update_with_its_confirmations`, `resolver::tests::signals::pending_announcement_resolves_to_the_confirmed_version`, `resolver::tests::cas_announcements::a_cas_signal_whose_announcement_and_update_are_in_the_sidecar_resolves_without_content`, `resolver::tests::cas_announcements::a_cas_announcement_with_no_entry_for_the_did_announces_no_update`, `resolver::tests::beacon_requests::an_smt_beacon_is_requested_like_a_singleton_beacon`, `resolver::tests::smt_walk::an_smt_signal_whose_proof_and_update_are_in_the_sidecar_resolves_without_content`, `resolver::tests::smt_walk::an_smt_beacon_an_update_adds_is_scanned_and_its_signal_applies`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | — |
| `conformance.md:bcp14-keyword-interpretation` | MUST NOT | NotApplicable | BCP 14 boilerplate: names the RFC 2119 keywords and how to read them; imposes no requirement on an implementation | — |
| `conformance.md:conformant-to-did-core` | MUST | NotApplicable | umbrella conformance statement over DID-Core/Resolution; covered transitively by the specific rows below, not a single testable behavior | — |
| `data-structures.md:json-ld-conformance` | MUST | NotApplicable | JSON-LD 1.1 layer is out of scope (see PROJECT.md Out of Scope); JCS hashing needs are met without a general JSON-LD conformance layer | — |
| `data-structures.md:base64url-no-pad-encoding` | MUST | Covered | `update::tests::unsigned_update_hashes_are_base64url_no_pad`, `identifier::sha256_hash_serde_tests::sha256_hash_round_trips_as_base64url_no_pad`, `identifier::sha256_hash_serde_tests::sha256_hash_serializes_with_the_url_safe_alphabet`, `document::tests::update_format::golden_signed_update_bytes` | — |
| `data-structures.md:did-doc-required-properties` | MUST | Covered | `document::tests::parsing::missing_or_null_context_is_rejected`, `document::tests::parsing::missing_top_level_id_is_rejected`, `document::tests::genesis::a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve`, `document::tests::parsing::a_context_whose_first_entry_is_not_did_core_is_rejected`, `document::tests::parsing::a_context_without_the_btcr2_url_is_rejected`, `document::tests::parsing::a_context_entry_that_is_neither_a_string_nor_an_object_is_rejected`, `document::tests::parsing::an_update_removing_the_btcr2_context_is_invalid_did_update` | rejects `JsonMissingKey`, asserted by `document::tests::parsing::missing_or_null_context_is_rejected`, `document::tests::parsing::missing_top_level_id_is_rejected`; rejects `ContextFirstEntry`, asserted by `document::tests::parsing::a_context_whose_first_entry_is_not_did_core_is_rejected`; rejects `ContextMissingBtcr2`, asserted by `document::tests::parsing::a_context_without_the_btcr2_url_is_rejected`; rejects `ContextEntryType`, asserted by `document::tests::parsing::a_context_entry_that_is_neither_a_string_nor_an_object_is_rejected`; rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::parsing::an_update_removing_the_btcr2_context_is_invalid_did_update` |
| `data-structures.md:relative-did-url-resolved-against-id` | MUST | Covered | `document::tests::verification_methods::apply_update_resolves_relative_did_url`, `document::tests::repeated_items::an_update_whose_entries_are_equal_only_after_resolution_is_invalid_did_update` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::repeated_items::an_update_whose_entries_are_equal_only_after_resolution_is_invalid_did_update` |
| `data-structures.md:source-target-hash-json-document-hashing` | MUST | Covered | `document::tests::update_format::golden_cross_implementation_signed_update_bytes`, `document::tests::update_format::target_hash_is_the_jcs_hash_of_a_document_with_a_float_and_a_non_bmp_key`, `jcs::tests::rfc8785_vectors_canonicalize_byte_exactly` | — |
| `data-structures.md:update-context-pinned-array` | MUST | Covered | `document::tests::update_proofs::apply_update_rejects_unpinned_context`, `update::tests::unsigned_update_has_four_contexts` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::update_proofs::apply_update_rejects_unpinned_context` |
| `data-structures.md:patch-result-conformant-doc` | MUST | Covered | `document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update`, `document::tests::repeated_items::an_update_that_repeats_an_entry_is_invalid_did_update`, `document::tests::repeated_items::an_update_that_repeats_a_service_id_is_invalid_did_update`, `document::tests::repeated_items::an_update_that_repeats_a_service_or_a_string_of_a_set_is_invalid_did_update` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update`, `document::tests::repeated_items::an_update_that_repeats_an_entry_is_invalid_did_update`, `document::tests::repeated_items::an_update_that_repeats_a_service_id_is_invalid_did_update`, `document::tests::repeated_items::an_update_that_repeats_a_service_or_a_string_of_a_set_is_invalid_did_update` |
| `data-structures.md:target-version-id-plus-one` | MUST | Covered | `resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation`, `resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing` | rejects `https://btcr2.dev/ns#LATE_PUBLISHING`, asserted by `resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation`, `resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing` |
| `data-structures.md:source-hash-applied-to` | MUST | Covered | `resolver::tests::versions::source_hash_mismatch_raises_invalid_did_update`, `document::tests::signed_updates::apply_update_refuses_an_update_made_for_another_document` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `resolver::tests::versions::source_hash_mismatch_raises_invalid_did_update`, `document::tests::signed_updates::apply_update_refuses_an_update_made_for_another_document` |
| `data-structures.md:target-hash-result-of-patch` | MUST | Covered | `document::tests::signed_updates::construct_signed_update_round_trips`, `document::tests::update_proofs::apply_update_failure_after_patch_leaves_document_unchanged` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::update_proofs::apply_update_failure_after_patch_leaves_document_unchanged` |
| `data-structures.md:data-integrity-config-properties` | MUST | Partial | `document::tests::update_format::data_integrity_config_shape`, `document::tests::update_format::data_integrity_config_is_the_full_literal`; missing: `invocationTarget`, the DID: `construct_signed_update` writes the other seven members and not this one (did-btcr2#379; the Gap row `data-structures.md:invocation-target-is-the-did`) | — |
| `data-structures.md:proof-context-equals-update-context` | MUST | Covered | `document::tests::update_proofs::apply_update_rejects_proof_context_mismatch` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::update_proofs::apply_update_rejects_proof_context_mismatch` |
| `data-structures.md:capability-action-write` | MUST | Covered | `document::tests::update_format::data_integrity_config_shape`, `document::tests::update_proofs::apply_update_rejects_non_write_capability_action`, `update::tests::an_update_whose_proof_lacks_capability_action_is_invalid_did_update` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::update_proofs::apply_update_rejects_non_write_capability_action`, `update::tests::an_update_whose_proof_lacks_capability_action_is_invalid_did_update` |
| `data-structures.md:proof-purpose-capability-invocation` | MUST | Covered | `document::tests::signed_updates::construct_signed_update_round_trips`, `document::tests::update_proofs::apply_update_rejects_non_capability_invocation_proof_purpose`, `document::tests::update_proofs::apply_update_rejects_foreign_root_capability`, `document::tests::update_proofs::apply_update_bad_proof_surfaces_invalid_did_update` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::update_proofs::apply_update_rejects_non_capability_invocation_proof_purpose`, `document::tests::update_proofs::apply_update_rejects_foreign_root_capability`, `document::tests::update_proofs::apply_update_bad_proof_surfaces_invalid_did_update` |
| `data-structures.md:proof-value-detached-schnorr` | MUST | Covered | `document::tests::update_format::proof_value_is_base58btc_64_bytes`, `cryptosuite::tests::verify_proof_round_trips_locally_signed`, `cryptosuite::tests::test_bip340_sign_verify_round_trip` | — |
| `data-structures.md:smt-proofs-one-per-smt-signal` | MUST | Covered | `resolver::tests::smt_proofs::an_smt_root_with_no_proof_is_missing_update_data`, `resolver::tests::smt_proofs::a_proof_whose_id_is_not_32_bytes_never_matches_a_root`, `resolver::tests::smt_walk::an_smt_signal_with_no_proof_in_the_sidecar_is_missing_update_data_without_a_content_round`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `ErrorCode::MissingUpdateData`, asserted by `resolver::tests::smt_proofs::an_smt_root_with_no_proof_is_missing_update_data`, `resolver::tests::smt_walk::an_smt_signal_with_no_proof_in_the_sidecar_is_missing_update_data_without_a_content_round` |
| `data-structures.md:smt-proof-hashes-base64url` | MUST | Covered | `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`, `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `NotBase64url`, asserted by `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`; rejects `HashNotBase64url`, asserted by `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`; rejects `ErrorCode::InvalidSignalData`, asserted by `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled` |
| `data-structures.md:smt-proof-nonce-base64url` | MUST | Covered | `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`, `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `NotBase64url`, asserted by `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`; rejects `ErrorCode::InvalidSignalData`, asserted by `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled` |
| `data-structures.md:smt-proof-collapsed-bitmap` | MUST | Covered | `smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification`, `smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification`, `smt::tests::an_uncollapsed_cached_zero_fails_verification`, `smt::tests::bit_at_counts_from_the_most_significant_bit_of_the_first_byte`, `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`, `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `CollapsedLength`, asserted by `smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification`; rejects `Count`, asserted by `smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification`; rejects `UncollapsedCachedZero`, asserted by `smt::tests::an_uncollapsed_cached_zero_fails_verification`; rejects `NotBase64url`, asserted by `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`; rejects `ErrorCode::InvalidSignalData`, asserted by `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled` |
| `data-structures.md:smt-proof-hashes-sibling-nodes` | MUST | Covered | `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`, `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled`, `smt::tests::an_uncollapsed_cached_zero_fails_verification`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `HashNotBase64url`, asserted by `smt::tests::every_smt_proof_parse_fault_is_its_own_variant`; rejects `UncollapsedCachedZero`, asserted by `smt::tests::an_uncollapsed_cached_zero_fails_verification`; rejects `ErrorCode::InvalidSignalData`, asserted by `resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled` |
| `data-structures.md:version-id-lexical-form` | MUST | Covered | `options::tests::version_id_follows_its_lexical_rule` | rejects `ErrorCode::InvalidOptions`, asserted by `options::tests::version_id_follows_its_lexical_rule` |
| `data-structures.md:version-time-lexical-form` | MUST | Covered | `options::tests::version_time_has_one_form` | rejects `ErrorCode::InvalidOptions`, asserted by `options::tests::version_time_has_one_form` |
| `data-structures.md:min-conf-lexical-form` | MUST | Covered | `options::tests::min_conf_follows_its_lexical_rule`, `options::tests::min_conf_json_number_needs_an_integer_value` | rejects `ErrorCode::InvalidOptions`, asserted by `options::tests::min_conf_follows_its_lexical_rule`, `options::tests::min_conf_json_number_needs_an_integer_value` |
| `data-structures.md:sidecar-object-shape` | MUST | Covered | `document::tests::sidecar::sidecar_data_is_an_object_not_an_array`, `document::tests::sidecar::a_null_sidecar_member_is_invalid_options`, `document::tests::sidecar::a_sidecar_array_member_must_be_an_array` | rejects `ErrorCode::InvalidOptions`, asserted by `document::tests::sidecar::a_null_sidecar_member_is_invalid_options`, `document::tests::sidecar::a_sidecar_array_member_must_be_an_array` |
| `data-structures.md:resolver-media-types` | MUST | Covered | `resolver::tests::options::content_type_is_application_did_whatever_accept_holds` | — |
| `data-structures.md:sidecar-maps-dids-to-update-hashes` | MUST | Covered | `resolver::tests::cas_announcements::a_cas_signal_whose_announcement_and_update_are_in_the_sidecar_resolves_without_content`, `resolver::tests::cas_announcements::an_announcement_and_its_update_only_in_content_take_two_content_rounds`, `resolver::tests::cas_announcements::an_announcement_entry_is_compared_with_the_update_json_document_hash`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `resolver::tests::cas_announcements::an_announcement_entry_is_compared_with_the_update_json_document_hash` |
| `data-structures.md:root-capability-map-only-properties` | MUST | NotApplicable | the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`) | — |
| `data-structures.md:root-capability-context` | MUST | NotApplicable | the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`) | — |
| `data-structures.md:root-capability-id-urn` | MUST | Covered | `zcap::tests::derive_root_capability_of_a_known_did_is_the_known_urn`, `document::tests::update_format::golden_signed_update_bytes` | — |
| `data-structures.md:invocation-target-is-the-did` | MUST | Gap | did-btcr2#379 requires the Data Integrity Config of an update proof to carry `invocationTarget` equal to the DID: `construct_signed_update` does not write it and `apply_update` does not check it (resolve.md:258). Blocked on the re-recorded test suite, whose update vectors carry no `invocationTarget` | — |
| `data-structures.md:root-capability-invocation-target` | MUST | NotApplicable | the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`); the proof-level `invocationTarget` is the Gap row `data-structures.md:invocation-target-is-the-did` | — |
| `data-structures.md:root-capability-controller` | MUST | NotApplicable | the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`) | — |
| `errors.md:problem-type-is-the-error-type-url` | MUST | Covered | `error::tests::error_code_wire_strings_are_pinned`, `error::tests::no_problem_details_type_names_the_retired_host`, `error::tests::error_wire_codes_match_spec_registry` | — |
| `errors.md:unreachable-service-not-reported-as-missing` | MUST NOT | NotApplicable | the specification forbids `NOT_FOUND`, `MISSING_GENESIS_DOCUMENT` and `MISSING_UPDATE_DATA` for data the resolver could not look for, and counts a CAS service that takes the request as reachable even when it holds no copy or the request times out, unless it reports that it is unavailable. The core makes no network calls, so it cannot tell a service it could not reach from content its caller left out of an answer. `did-btcr2-client` fails the resolve instead of answering: `Error::ContentSource` or `Error::Transport`, with no specification code (`a_failing_content_source_fails_the_resolve_without_a_spec_code`, `a_content_source_failing_on_an_update_fails_the_resolve_without_a_spec_code`, `transport_non_2xx_is_typed_error`). Its IPFS gateway source reports 404, 410 and 504 (`gateway_answers_map_by_status`, `a_504_is_not_available_and_unread`) and a timeout waiting for the response or its body (`a_response_or_body_timeout_is_not_available`, `a_server_silent_after_the_request_is_a_response_timeout`, `a_body_stalling_midway_is_a_body_timeout`) as not available, since the service took the request; it reports every other answer (`a_503_is_a_failed_source`), a connection failure and a resolve, connect or send timeout as a failed source (`a_gateway_transport_failure_is_a_failed_source`, `a_connect_phase_or_unclassified_timeout_is_a_failed_source`, `a_gateway_with_no_listener_is_a_failed_source`). The HTTP binding answers `INTERNAL_ERROR` 500 (`a_content_source_failure_answers_a_fixed_category`, `an_unreachable_content_store_is_internal_and_a_missing_genesis_document_is_400`, `backend_failures_answer_a_fixed_category`), and does for a gateway that fails (`a_gateway_failure_answers_internal_error_without_the_gateway_url`) | — |
| `create.md:secp256k1-pubkey-genesis-bytes` | MUST | Covered | `document::tests::genesis::deterministically_generate`, `identifier::tests::test_encode_decode_key_based`, `identifier::pinned_key_based_spec_example_tests::key_based_spec_example_encodes_from_the_generator_point`, `resolver::tests::vectors::derivation::op_vectors_create_derives_expected_did` | — |
| `create.md:genesis-document-hashed` | MUST | Covered | `document::tests::parsing::test_from_external_intermediate` | — |
| `deactivate.md:add-deactivated-true` | MUST NOT | Covered | `document::tests::signed_updates::deactivate_update_round_trip`, `resolver::tests::beacon_scan::a_deactivated_genesis_document_stops_before_applying_any_update`, `resolver::tests::deactivation::a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing`, `resolver::tests::deactivation::a_matching_duplicate_of_the_deactivating_update_resolves_deactivated`, `resolver::tests::deactivation::an_update_after_deactivation_is_never_applied_or_judged` | — |
| `resolve.md:input-through-decode-and-sidecar` | MUST | Covered | `error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported`, `error::tests::the_did_syntax_and_method_are_checked_before_decoding`, `identifier::tests::test_invalid_prefix`, `identifier::tests::did_syntax_rows_follow_the_did_core_abnf`, `identifier::tests::unsupported_method_is_reported_by_name`, `resolver::tests::options::sidecar_lookup_table_keyed_by_jcs_hash`, `resolver::tests::signals::pending_announcement_resolves_to_the_confirmed_version`, `document::tests::genesis::resolve_external_rejects_a_genesis_document_the_did_did_not_commit_to` | rejects `ErrorCode::InvalidDid`, asserted by `error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported`, `error::tests::the_did_syntax_and_method_are_checked_before_decoding`; rejects `ErrorCode::MethodNotSupported`, asserted by `error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported`, `error::tests::the_did_syntax_and_method_are_checked_before_decoding`, `identifier::tests::unsupported_method_is_reported_by_name` |
| `resolve.md:parse-did-with-decoding-algorithm` | MUST | Covered | `identifier::pinned_mutinynet_vector_tests::decode_matches_spec_version_network_genesis`, `identifier::pinned_key_based_spec_example_tests::key_based_spec_example_decodes_to_the_generator_point` | — |
| `resolve.md:invalid-did-on-decode-error` | MUST | Covered | `error::tests::identifier_errors_bridge_to_the_resolution_vocabulary`, `error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported`, `identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did` | rejects `ErrorCode::InvalidDid`, asserted by `error::tests::identifier_errors_bridge_to_the_resolution_vocabulary`, `error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported`, `identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did` |
| `resolve.md:ignore-smt-proof-with-non-zero-pad-bits` | MUST | Covered | `document::tests::sidecar::a_proof_whose_id_has_non_zero_pad_bits_is_ignored_and_kept`, `smt::tests::a_pad_bit_id_is_reported_whatever_the_other_members_hold`, `resolver::tests::smt_proofs::an_smt_proof_whose_id_does_not_decode_is_ignored`, `resolver::tests::smt_proofs::an_smt_root_whose_proofs_were_ignored_counts_them`, `resolver::tests::smt_walk::an_smt_signal_whose_only_proof_has_a_pad_bit_id_names_the_ignored_proof`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | — |
| `resolve.md:process-genesis-document-placeholder` | MUST | Covered | `document::tests::parsing::test_from_external_intermediate`, `document::tests::genesis::an_escaped_placeholder_in_the_genesis_text_is_substituted_like_a_plain_one`, `document::tests::supplied_genesis::a_genesis_number_is_resolved_in_its_rfc_8785_spelling`, `document::tests::supplied_genesis::a_genesis_with_numbers_resolves_alike_from_the_sidecar_and_from_content`, `document::tests::genesis::a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve`, `document::tests::genesis::resolve_external_reports_a_non_conformant_genesis_as_invalid_did_document`, `document::tests::genesis::an_escaped_placeholder_key_that_collides_with_the_did_is_refused` | rejects `ErrorCode::InvalidDidDocument`, asserted by `document::tests::genesis::a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve`, `document::tests::genesis::resolve_external_reports_a_non_conformant_genesis_as_invalid_did_document`, `document::tests::genesis::an_escaped_placeholder_key_that_collides_with_the_did_is_refused` |
| `resolve.md:render-initial-did-document-bitcoin-uri` | MUST | Covered | `document::tests::beacons::beacons_accessor`, `document::tests::beacons::the_spec_example_key_based_did_renders_the_spec_initial_document` | — |
| `resolve.md:parse-rendered-template-conformant-doc` | MUST | Covered | `document::tests::genesis::deterministically_generate` | — |
| `resolve.md:signal-confirmed-min-conf` | MUST NOT | Covered | `resolver::tests::confirmations::signal_below_min_conf_is_skipped_and_at_min_conf_applies`, `resolver::tests::confirmations::min_conf_one_applies_a_one_confirmation_signal`, `resolver::tests::signals::unconfirmed_needed_signal_is_skipped`, `resolver::tests::signals::pending_announcement_resolves_to_the_confirmed_version`, `resolver::tests::options::a_block_above_the_chain_tip_is_not_yet_a_signal_at_min_conf_one`, `resolver::tests::confirmations::an_unconfirmed_signal_at_the_tip_is_not_processed_at_min_conf_one` | — |
| `resolve.md:update-hash-compared-to-signal` | MUST | Covered | `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data`, `resolver::tests::options::sidecar_lookup_table_keyed_by_jcs_hash`, `resolver::tests::update_content::an_answered_update_not_in_jcs_form_is_invalid_did_update`, `resolver::tests::smt_walk::an_answered_smt_named_update_not_in_jcs_form_is_invalid_did_update`, `resolver::tests::smt_walk::an_smt_signal_whose_update_is_only_in_content_takes_one_content_round`, `resolver::tests::smt_walk::an_smt_signal_whose_proof_and_update_are_in_the_sidecar_resolves_without_content`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | rejects `ErrorCode::MissingUpdateData`, asserted by `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data`; rejects `ErrorCode::InvalidDidUpdate`, asserted by `resolver::tests::update_content::an_answered_update_not_in_jcs_form_is_invalid_did_update`, `resolver::tests::smt_walk::an_answered_smt_named_update_not_in_jcs_form_is_invalid_did_update` |
| `resolve.md:late-publishing-raised` | MUST | Covered | `resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing`, `resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation` | rejects `https://btcr2.dev/ns#LATE_PUBLISHING`, asserted by `resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing`, `resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation` |
| `resolve.md:capability-invocation-entry-identifies-proof-vm` | MUST | Covered | `document::tests::verification_methods::apply_update_accepts_embedded_capability_invocation`, `document::tests::signed_updates::apply_update_rejects_vm_not_in_capability_invocation`, `document::tests::verification_methods::apply_update_rejects_embedded_object_with_foreign_id`, `document::tests::ambiguous_methods::an_embedded_method_is_invoked_by_its_own_key` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::signed_updates::apply_update_rejects_vm_not_in_capability_invocation`, `document::tests::verification_methods::apply_update_rejects_embedded_object_with_foreign_id` |
| `update.md:apply-patch-invalid-did-update-on-failure` | MUST | Covered | `document::tests::signed_updates::construct_signed_update_rejects_failing_patch`, `document::tests::signed_updates::update_rejects_id_change`, `document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::signed_updates::construct_signed_update_rejects_failing_patch`, `document::tests::signed_updates::update_rejects_id_change`, `document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update` |
| `update.md:target-version-id-from-fresh-resolution` | MUST | NotApplicable | a DID-controller operating rule: the library takes the current `versionId` as an explicit argument (`construct_signed_update`, the client's `update`/`deactivate`) and cannot observe whether the caller obtained it from a fresh resolution | — |
| `update.md:source-did-document-from-fresh-resolution` | MUST | NotApplicable | a DID-controller operating rule: the library takes the source document as an explicit argument and cannot observe whether the caller obtained it from a fresh resolution | — |
| `update.md:no-announcement-while-an-earlier-one-is-unresolved` | MUST NOT | NotApplicable | a DID-controller operating rule: the library cannot see what a controller announced earlier; the CLI refuses to announce while its `--sidecar` holds an update for a later version than a fresh resolution returns, naming that update's targetVersionId and hash (did-btcr2-cli) | — |
| `update.md:unsigned-update-conformant` | MUST | Covered | `update::tests::unsigned_update_has_four_contexts`, `update::tests::unsigned_update_field_set`, `update::tests::unsigned_update_hashes_are_base64url_no_pad`, `resolver::tests::vectors::update_rows::op_vectors_update_signs_to_expected_hashes` | — |
| `update.md:invalid-did-update-capability-invocation-lacks-id` | MUST | Covered | `document::tests::signed_updates::update_rejects_vm_not_in_capability_invocation` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::signed_updates::update_rejects_vm_not_in_capability_invocation` |
| `update.md:invalid-did-update-referenced-vm-missing` | MUST | Covered | `document::tests::verification_methods::construct_signed_update_rejects_reference_to_missing_verification_method`, `document::tests::verification_methods::apply_update_rejects_reference_to_missing_verification_method` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::verification_methods::construct_signed_update_rejects_reference_to_missing_verification_method`, `document::tests::verification_methods::apply_update_rejects_reference_to_missing_verification_method` |
| `update.md:invalid-did-update-signing-method-checks` | MUST | Covered | `document::tests::verification_methods::apply_update_rejects_a_signing_method_that_is_not_a_multikey`, `document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_that_is_not_a_multikey`, `document::tests::verification_methods::apply_update_rejects_a_signing_method_controlled_by_another_did`, `document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_controlled_by_another_did`, `document::tests::verification_methods::apply_update_rejects_a_signing_method_whose_key_is_not_secp256k1`, `document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_whose_key_is_not_secp256k1` | rejects `ErrorCode::InvalidDidUpdate`, asserted by `document::tests::verification_methods::apply_update_rejects_a_signing_method_that_is_not_a_multikey`, `document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_that_is_not_a_multikey`, `document::tests::verification_methods::apply_update_rejects_a_signing_method_controlled_by_another_did`, `document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_controlled_by_another_did`, `document::tests::verification_methods::apply_update_rejects_a_signing_method_whose_key_is_not_secp256k1`, `document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_whose_key_is_not_secp256k1` |
| `update.md:data-integrity-config-conformant` | MUST | Partial | `document::tests::update_format::data_integrity_config_shape`, `document::tests::update_format::data_integrity_config_is_the_full_literal`; missing: `invocationTarget`, the DID (did-btcr2#379; the Gap row `data-structures.md:invocation-target-is-the-did`) | — |
| `terminology.md:beacon-is-singleton-smt-or-cas` | MUST | Covered | `beacon::tests::beacon_type_serde_round_trips_spec_strings`, `beacon::tests::old_mapbeacon_string_rejected` | rejects `InvalidBeaconType`, asserted by `beacon::tests::old_mapbeacon_string_rejected` |
| `terminology.md:must-not-complete-resolution-if-data-missing` | MUST NOT | Covered | `resolver::tests::versions::unknown_signal_hash_raises_missing_update_data`, `resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data`, `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data` | rejects `ErrorCode::MissingUpdateData`, asserted by `resolver::tests::versions::unknown_signal_hash_raises_missing_update_data`, `resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data`, `resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data` |
| `terminology.md:history-changes-detected` | MUST | Covered | `update::tests::confirm_duplicate_in_range_mismatch_is_late_publishing`, `resolver::tests::minted::minted_fork_raises_late_publishing`, `resolver::tests::rotation::a_conflicting_announcement_at_the_introducing_height_is_late_publishing`, `resolver::tests::deactivation::a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing` | rejects `https://btcr2.dev/ns#LATE_PUBLISHING`, asserted by `update::tests::confirm_duplicate_in_range_mismatch_is_late_publishing`, `resolver::tests::minted::minted_fork_raises_late_publishing`, `resolver::tests::rotation::a_conflicting_announcement_at_the_introducing_height_is_late_publishing`, `resolver::tests::deactivation::a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing` |
| `terminology.md:carry-did-document-history` | MUST | NotApplicable | an obligation on the DID controller (bring along the DID document history); the resolver side is `resolve.md:input-through-decode-and-sidecar` | — |
| `update-data-distribution.md:cas-retrieval-hash-verified` | MUST NOT | Covered | `resolver::tests::update_content::content_whose_raw_hash_differs_is_not_used`, `resolver::tests::cas_announcements::cas_content_under_another_hash_is_missing_update_data`, `document::tests::supplied_genesis::a_supplied_genesis_whose_raw_hash_differs_is_missing_genesis_document`, `resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output` | — |
| `update-data-distribution.md:ipfs-chunking` | MUST | DeferredProducerSide | producer side — future milestone | — |

## Gap List

1 Singleton-applicable MUST/SHALL row(s) are not implemented and are listed here so
this matrix does not overstate conformance:

- `data-structures.md:invocation-target-is-the-did` (MUST) — Gap: did-btcr2#379 requires the Data Integrity Config of an update proof to carry `invocationTarget` equal to the DID: `construct_signed_update` does not write it and `apply_update` does not check it (resolve.md:258). Blocked on the re-recorded test suite, whose update vectors carry no `invocationTarget`

2 row(s) are Partial: the crate implements the cited clauses of the MUST and not the one named here:

- `data-structures.md:data-integrity-config-properties` (MUST) — Partial: missing `invocationTarget`, the DID: `construct_signed_update` writes the other seven members and not this one (did-btcr2#379; the Gap row `data-structures.md:invocation-target-is-the-did`)
- `update.md:data-integrity-config-conformant` (MUST) — Partial: missing `invocationTarget`, the DID (did-btcr2#379; the Gap row `data-structures.md:invocation-target-is-the-did`)

The justified non-gaps are:

- `privacy-considerations.md:test-suite-consensus-splits` (MUST) — NotApplicable: non-normative test-suite design guidance, not an implementable method behavior
- `privacy-considerations.md:smt-aggregation-service-path` (MUST) — DeferredProducerSide: the producer side, not this crate's resolver.
- `security-considerations.md:updates-available-at-resolution` (MUST) — NotApplicable: an obligation on DID controllers ("It is the responsibility of DID controllers to persist this data"); the resolver side, that missing data fails resolution, is covered by `terminology.md:must-not-complete-resolution-if-data-missing` and `security-considerations.md:invalidation-attacks`
- `aggregate-beacons.md:participants-persist-nonce` (MUST) — DeferredProducerSide: the producer side, not this crate's resolver.
- `aggregate-beacons.md:service-received-responses` (MUST) — DeferredProducerSide: the producer side, not this crate's resolver.
- `aggregate-beacons.md:smt-service-constructs-tree` (MUST) — DeferredProducerSide: the producer side, not this crate's resolver.
- `aggregate-beacons.md:cas-participant-checks-index` (MUST) — DeferredProducerSide: the producer side, not this crate's resolver.
- `aggregate-beacons.md:smt-participant-validates-index` (MUST) — DeferredProducerSide: the producer side, not this crate's resolver.
- `conformance.md:bcp14-keyword-interpretation` (MUST NOT) — NotApplicable: BCP 14 boilerplate: names the RFC 2119 keywords and how to read them; imposes no requirement on an implementation
- `conformance.md:conformant-to-did-core` (MUST) — NotApplicable: umbrella conformance statement over DID-Core/Resolution; covered transitively by the specific rows below, not a single testable behavior
- `data-structures.md:json-ld-conformance` (MUST) — NotApplicable: JSON-LD 1.1 layer is out of scope (see PROJECT.md Out of Scope); JCS hashing needs are met without a general JSON-LD conformance layer
- `data-structures.md:root-capability-map-only-properties` (MUST) — NotApplicable: the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`)
- `data-structures.md:root-capability-context` (MUST) — NotApplicable: the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`)
- `data-structures.md:root-capability-invocation-target` (MUST) — NotApplicable: the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`); the proof-level `invocationTarget` is the Gap row `data-structures.md:invocation-target-is-the-did`
- `data-structures.md:root-capability-controller` (MUST) — NotApplicable: the crate builds no Root Capability object: deriving one is a MAY (resolve.md:260); `proof.capability` is compared by string equality with the derived URN (cited on `data-structures.md:root-capability-id-urn` and `data-structures.md:proof-purpose-capability-invocation`)
- `errors.md:unreachable-service-not-reported-as-missing` (MUST NOT) — NotApplicable: the specification forbids `NOT_FOUND`, `MISSING_GENESIS_DOCUMENT` and `MISSING_UPDATE_DATA` for data the resolver could not look for, and counts a CAS service that takes the request as reachable even when it holds no copy or the request times out, unless it reports that it is unavailable. The core makes no network calls, so it cannot tell a service it could not reach from content its caller left out of an answer. `did-btcr2-client` fails the resolve instead of answering: `Error::ContentSource` or `Error::Transport`, with no specification code (`a_failing_content_source_fails_the_resolve_without_a_spec_code`, `a_content_source_failing_on_an_update_fails_the_resolve_without_a_spec_code`, `transport_non_2xx_is_typed_error`). Its IPFS gateway source reports 404, 410 and 504 (`gateway_answers_map_by_status`, `a_504_is_not_available_and_unread`) and a timeout waiting for the response or its body (`a_response_or_body_timeout_is_not_available`, `a_server_silent_after_the_request_is_a_response_timeout`, `a_body_stalling_midway_is_a_body_timeout`) as not available, since the service took the request; it reports every other answer (`a_503_is_a_failed_source`), a connection failure and a resolve, connect or send timeout as a failed source (`a_gateway_transport_failure_is_a_failed_source`, `a_connect_phase_or_unclassified_timeout_is_a_failed_source`, `a_gateway_with_no_listener_is_a_failed_source`). The HTTP binding answers `INTERNAL_ERROR` 500 (`a_content_source_failure_answers_a_fixed_category`, `an_unreachable_content_store_is_internal_and_a_missing_genesis_document_is_400`, `backend_failures_answer_a_fixed_category`), and does for a gateway that fails (`a_gateway_failure_answers_internal_error_without_the_gateway_url`)
- `update.md:target-version-id-from-fresh-resolution` (MUST) — NotApplicable: a DID-controller operating rule: the library takes the current `versionId` as an explicit argument (`construct_signed_update`, the client's `update`/`deactivate`) and cannot observe whether the caller obtained it from a fresh resolution
- `update.md:source-did-document-from-fresh-resolution` (MUST) — NotApplicable: a DID-controller operating rule: the library takes the source document as an explicit argument and cannot observe whether the caller obtained it from a fresh resolution
- `update.md:no-announcement-while-an-earlier-one-is-unresolved` (MUST NOT) — NotApplicable: a DID-controller operating rule: the library cannot see what a controller announced earlier; the CLI refuses to announce while its `--sidecar` holds an update for a later version than a fresh resolution returns, naming that update's targetVersionId and hash (did-btcr2-cli)
- `terminology.md:carry-did-document-history` (MUST) — NotApplicable: an obligation on the DID controller (bring along the DID document history); the resolver side is `resolve.md:input-through-decode-and-sidecar`
- `update-data-distribution.md:ipfs-chunking` (MUST) — DeferredProducerSide: the producer side, not this crate's resolver.

## Implementation limits

The specification sets none of these bounds: did-btcr2 is silent on document and patch
size, and did-btcr2/src/beacons.md:12 allows any number of beacons. They are this
implementation's choices and have been raised with the spec editors.

| Limit | Value | Checked | Failure |
|-------|-------|---------|---------|
| Document size, in UTF-8 bytes of the RFC 8785 (JCS) serialization the document hash is computed over | `262144` | The genesis document, when resolving and when creating an x1 DID: an x1 genesis before placeholder substitution and again after it (creation refuses it, so no DID is minted that resolution rejects). A sidecar genesis is checked before its numbers and its hash. After each JSON Patch operation, when resolving and when constructing an update. | `INVALID_OPTIONS` (a sidecar genesis, whether or not its hash would match), `INVALID_DID_DOCUMENT` (genesis: fetched, at creation, or pushed past the bound by placeholder substitution), `INVALID_DID_UPDATE` (update, before `targetHash` is compared) |
| Nesting depth, in containers with the root at 1 | `64` | As above, on the parsed document. First on the text, before it is parsed, so the code does not change past the JSON parser's own nesting limit: a genesis document or CAS Announcement fetched by its hash, at the bound itself; an update fetched by its hash, `3` more levels for its envelope; sidecar text, `5` more | `INVALID_DID_DOCUMENT` (genesis: fetched, or at creation), `INVALID_DID_UPDATE` (a fetched update or CAS Announcement), `INVALID_OPTIONS` (sidecar text, wherever it nests too deep, an `updates` entry included, before any hash is computed; a sidecar genesis document, before it is hashed), at any depth past the bound |
| JSON Patch operations per update | `1000` | Update parser and update construction | `INVALID_DID_UPDATE` |
| Beacons per DID document | `32` | Before each Find Beacon Signals round, including the round that follows an update which is the requested `versionId` or deactivates the DID (that round precedes those stops, did-btcr2/src/operations/resolve.md:43-49), so such an update past the limit fails resolution. Also when creating an x1 DID and when constructing an update, which are refused before the DID is returned or the update is signed, so this implementation never produces a DID or update its resolver refuses | `RESOURCE_LIMIT_EXCEEDED` |
| Upstream requests per resolution (`did-btcr2-client`) | `1000` by default, configurable (`Client::with_request_budget`, `--request-budget`) | Before each transport call: chain tip, history page, block | `RESOURCE_LIMIT_EXCEEDED` |
| CAS Announcement size, in bytes of the content fetched by its hash | `4194304` | Each announcement the caller supplies for a CAS Beacon Signal, after its SHA-256 matches and before it is parsed. An announcement grows with the CAS Beacon's cohort (about 120 bytes per `x1` DID), so this admits a cohort of about 35 000 DIDs; a DID in a larger cohort does not resolve through fetched content. Sidecar `casUpdates` entries are not bounded | `RESOURCE_LIMIT_EXCEEDED` |

The size check runs after each operation, so before rejection a document can exceed the
size limit by one operation's effect: a `copy` at most doubles it, and an `add` or
`replace` adds the value the update carries.

Content fetched by its hash is read only within a bound: an update within the document
size, a CAS Announcement within the announcement size; past either the resolution fails
with `RESOURCE_LIMIT_EXCEEDED`. Sidecar entries, updates and announcements alike, carry
no byte bound: the caller supplies them already parsed.

From each address-history page the client keeps only transactions that carry a signal
(`OP_RETURN` with 32 bytes in the last output) and spend from the beacon, or whose spend
it cannot judge. The resolver ignores every other transaction, so the filter changes no
result.

The first three limits decide validity and are fixed, so two resolvers built from this
crate never disagree about a DID. The beacon cap, the request budget and the bounds on
fetched content are resolver policy: past them the DID is not invalid, and the
resolution fails with `RESOURCE_LIMIT_EXCEEDED`, a code of this crate defined in its
ERRORS.md (type
`https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded`),
which the HTTP binding answers with 503 (w3c/did-resolution#358 leaves the status of a type
absent from its table to the implementation). `MISSING_GENESIS_DOCUMENT`,
`MISSING_UPDATE_DATA` and `INVALID_SIGNAL_DATA` answer 400, the status of `INVALID_OPTIONS`,
the DID Resolution error they refine (did-btcr2#381, did-btcr2#393, did-btcr2#398). Every
other code that DID Resolution does not define answers 500.

## Numbers RFC 8785 cannot canonicalize faithfully

Hashes and proofs are computed over the RFC 8785 canonical form, which writes every number
as an IEEE 754 double. RFC 8785 §3.1 requires its input to be I-JSON (RFC 7493), whose
numbers are all expressible as doubles, and §5 requires an application that signs or
verifies to check that before acting on received data. This crate refuses an integer that
no double holds exactly, such as `9007199254740993` (2^53 + 1), at any depth: in a signed
update (`INVALID_DID_UPDATE` from the update parser; a sidecar `updates` entry gets it when
a signal announces it, and has no effect otherwise), in a DID document
(`INVALID_DID_DOCUMENT`; a sidecar genesis document is checked before its hash is
compared, after the size and depth bounds, and refused as `INVALID_OPTIONS`, as a hash
mismatch is, since its hash cannot vouch for it), and when constructing an update (refused
before signing). Without the check `9007199254740993` and `9007199254740992` share a
canonical form, a hash and a signature, yet resolve to different documents.

A decimal or exponent literal is accepted and canonicalized as the double it rounds to, as
in RFC 8785's own examples. Duplicate member names, the other I-JSON rule RFC 8785 §3.1
names, are refused before the text is parsed (a `Value` keeps only the last one): in a
signed update read from text (`INVALID_DID_UPDATE`), in a DID document read from text
and after placeholder substitution (`INVALID_DID_DOCUMENT`), and in sidecar text read
through `SidecarData::from_json_str` or `from_json_slice` (`INVALID_OPTIONS`; inside its
`genesisDocument` because its hash then cannot vouch for it, as for a hash mismatch,
resolve.md:86). The HTTP binding, the CLI and chain-capture run the same check on the
text they read; inside an HTTP sidecar every repeat is `INVALID_OPTIONS`, and the CLI
reads `--sidecar` through `SidecarData::from_json_slice`.

## Self-Check Scope

This matrix detects NEW or drifted spec MUST/SHALL rows: the INDEX cross-check guard
(`index_guard`) fails CI on any unaccounted row, and `curated_len_matches_parsed_must_rows`
fails on a row-count drift. `every_covered_row_names_a_real_test` reads the library source and
fails on any test a Covered or Partial row cites that names no `#[test] fn` at that module
path, or one that is `#[ignore]`d or that a `cfg` may leave out (on the test, a module or a
module file; `cfg(test)` and `cfg(any(test, feature = "test-support"))` are accepted), so a
deleted, renamed, ignored or configured-out test fails the matrix itself; it also fails on a
Partial row that cites no test or names no missing clause. Its limit:
citations must be library unit tests (`<module>::…::<fn>`), in modules that are inline or in
their own files (`#[path]` followed); any other form fails the check rather than passing it.
A Covered or Partial row that declares a rejection must cite tests whose bodies name the error
it declares, directly or through an allowlisted helper; a row whose every cited test skips
when the `test-suite` submodule is absent fails, so each row cites at least one test that
runs without it.