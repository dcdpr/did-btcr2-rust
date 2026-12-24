# did-btcr2-resolver-http conformance to the W3C DID Resolution test suite

This document is rendered from the curated table in `tests/guard.rs` against `w3c/did-resolution-test-suite @ 41da570fefeb2c278adad378ce62ab51ea7e6f51`, vendored as the `w3c-resolution-suite` submodule. Regenerate with `BLESS=1 cargo test -p did-btcr2-resolver-http --test guard`.

Every `it()` in `tests/4-did-resolution.js` and `tests/10-bindings.js`, and each exported helper of `tests/assertions.js`, is a row. The guard fails when a Covered or Deviates row names a test that does not exist, when an upstream `it()` has no row, when the per-file counts drift, when the submodule is not at the pin, or when the submodule is not checked out.

- **Covered** — a named `#[test]` in `tests/conformance.rs` or `tests/schema.rs` asserts the behaviour in-process.
- **Deviates** — the binding answers otherwise on purpose; a named `#[test]` pins its answer and the reason cites the text that governs it.
- **Not applicable** — outside what the binding implements, with the reason.
- **No assertion** — the upstream block asserts nothing about resolver behaviour.

## Binding notes

- A non-ASCII request line is answered 400 by `tiny_http` before the handler runs, so no problem body exists for it.
- A raw `?` in the request-target starts the query string (an unknown name answers 400 `INVALID_OPTIONS`, test `raw_query_on_the_resolver_path_is_options_not_a_did_url`); only the percent-encoded `%3F` form is a DID URL and answers 501 `FEATURE_NOT_SUPPORTED` (test `did_url_segment_is_501_feature_not_supported`).
- `RESOURCE_LIMIT_EXCEEDED` (`https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded`: a document declaring more beacons than the resolver scans, or a resolution needing more upstream requests than `--request-budget`, default 1000) answers 503 with no `Retry-After`; DID Resolution leaves the status of a type absent from its table to the implementation (w3c/did-resolution#358). `MISSING_GENESIS_DOCUMENT`, `MISSING_UPDATE_DATA` and `INVALID_SIGNAL_DATA` (SMT Proofs only) answer 400, the status of `INVALID_OPTIONS`, the DID Resolution error they refine (did-btcr2#381, did-btcr2#393, did-btcr2#398). Every other did:btcr2 error type answers 500, a fault of a fetched CAS Announcement (`INVALID_DID_UPDATE`, did-btcr2#429) included. Test `post_beacon_cap_is_503_before_any_history_request`.
- The suite's bare-document probe (`10-bindings.js:131-135`) asks only for `application/did+json`, a DID Core 1.0 type. DID Core 1.1 replaced it with `application/did`, so this resolver answers 406, the block skips itself and mocha reports it pending; `application/did` is covered by `did_representation_accept_returns_only_the_document`, the 1.0 types by `did_core_1_0_media_types_are_406`.
- `4-did-resolution.js:49` "The resolutionOptions input is REQUIRED, but the structure MAY be empty." is an `it.skip` upstream (the HTTPS binding always supplies resolutionOptions); the extractor ignores `it.skip`, so it has no row and becomes an unrowed `it()` if upstream re-enables it.
- The deactivation rows (`4-did-resolution.js:187`, `:197`; `10-bindings.js:217`) run only for DIDs listed under the config's `deactivated` entry; `w3c/localConfig.cjs` lists none (a mainnet deactivation needs an on-chain update), so the real run does not generate them.
- `POST /1.0/identifiers/{did}` (DID Resolution §12.1, a MAY) adds no suite rows: the pinned suite issues GET only. The binding's own POST rows live in `tests/post.rs` — `sidecar_body_reaches_the_resolver_typed`, `post_percent_encoded_did_matches_raw`, `post_rejections_are_400_or_501_before_the_resolver`, `post_a_long_option_value_is_not_echoed`, `post_repeated_member_names_are_refused_where_they_sit`, `post_a_request_fault_wins_over_a_genesis_repeat_in_either_order`, `sidecar_in_a_get_query_is_400_invalid_options`, `post_content_type_gate_is_bodiless_415`, `post_with_query_string_is_400_invalid_options`, `post_empty_body_resolves_like_get`, `post_deactivated_result_is_410`, `post_accept_negotiation_applies`, `clean_fixture_sidecar_resolves_through_the_binding`, `post_error_from_the_resolver_keeps_the_get_mapping`, `post_non_conformant_genesis_is_500_invalid_did_document`, `post_genesis_is_judged_by_its_hash_before_its_structure`, `post_beacon_cap_is_503_before_any_history_request`, `post_request_budget_exhaustion_is_503`, `post_sidecar_update_over_the_operation_limit_is_400_invalid_options`, `post_genesis_that_nests_past_the_depth_bound_is_400_invalid_options`, `post_sidecar_update_that_nests_past_the_depth_bound_is_500_invalid_did_update`, `post_body_that_nests_past_the_depth_bound_elsewhere_is_400_invalid_options`, `post_deep_genesis_with_a_bad_version_id_gets_the_depth_refusal`, `resolve_without_the_sidecar_is_400_missing_update_data` — beside the 405 row `other_methods_on_resolver_path_are_405_with_allow_get_post` in `tests/conformance.rs` (`Allow: GET, POST`); the cache-bypass invariant is `post_bypasses_the_cache_in_both_directions` in `src/resolve.rs`.

**Totals:** 29 rows — Covered 26 · Deviates 1 · Not applicable 1 · No assertion 1

## Traceability

### `tests/4-did-resolution.js`

| Line (at pin) | it() title | Status | Rust test / reason |
|---|---|---|---|
| 27 | Implementation has at least one valid DID to test | No assertion | manifest-level check (validDids.length > 0); no resolver behaviour |
| 35 | All conformant DID resolvers MUST implement the DID resolution function for at least one DID method | Covered | `get_with_accept_did_resolution_returns_200_and_the_result_triple` |
| 51 | The didResolutionMetadata structure is REQUIRED. | Covered | `result_has_did_resolution_metadata` |
| 60 | If resolution is successful, the didDocument MUST be a conformant DID document | Covered | `successful_result_carries_a_did_document` |
| 70 | The value of id in the resolved DID document MUST match the DID that was resolved | Covered | `did_document_id_equals_the_requested_did_for_raw_and_encoded_forms` |
| 80 | If the resolution is successful, the `didDocumentMetadata` MUST be a metadata structure | Covered | `successful_result_has_did_document_metadata_object` |
| 94 | The did input MUST be a conformant DID; otherwise produces an INVALID_DID error and conformant resolution result | Covered | `bad_dids_produce_invalid_did_error_resolution_result` |
| 105 | The error property in DID Resolution Metadata is REQUIRED when there is an error in the resolution process. | Covered | `error_result_carries_the_error_property` |
| 118 | If the resolution is unsuccessful, the `didDocumentMetadata` output MUST be an empty metadata structure | Covered | `error_result_did_document_metadata_is_an_empty_object` |
| 133 | If the DID method is not supported, produces a METHOD_NOT_SUPPORTED error and conformant resolution result | Covered | `unsupported_method_produces_method_not_supported_501` |
| 150 | If the resolution options are invalid, produces an INVALID_OPTIONS (or FEATURE_NOT_SUPPORTED) error and conformant resolution result | Covered | `invalid_options_rows_are_400` |
| 173 | If the DID does not exist, produces a NOT_FOUND error and conformant resolution result | Covered | `not_found_maps_to_404` |
| 187 | If a DID has been deactivated, DID document metadata MUST include the deactivated property with the boolean value true | Covered | `deactivated_document_maps_to_410` |
| 197 | If the DID has been deactivated, the didDocument is null | Deviates | `deactivated_body_carries_the_document_not_null`. did:btcr2 resolves a deactivated DID to its last document (did-btcr2 `src/operations/resolve.md:190-194`, Process Next Update steps 2 and 3) and this binding answers 410 with that document, where DID Resolution §4.4 returns a null `didDocument`; the upstream block runs only for a DID listed under the config's `deactivated` entry, which `w3c/localConfig.cjs` leaves out. |

### `tests/10-bindings.js`

| Line (at pin) | it() title | Status | Rust test / reason |
|---|---|---|---|
| 45 | All HTTPS bindings MUST use TLS | Not applicable | the block checks only that the configured endpoint's scheme is `https` (`10-bindings.js:48`); TLS is a property of the deployed host, not of the handler. DEPLOY.md §6 terminates TLS at the reverse proxy in front of the loopback-bound binary, and the endpoint in `w3c/localConfig.cjs` is `https` (pinned by `tests/fixtures.rs` `endpoint_is_the_resolver_path_without_a_trailing_slash`). |
| 57 | All conforming DID resolvers MUST implement the GET version of the HTTPS binding | Covered | `explicit_get_returns_200` |
| 68 | If Accept is application/did-resolution, HTTP body MUST contain a DID resolution result | Covered | `accept_did_resolution_body_is_a_resolution_result` |
| 80 | If function is successful and returns a didDocument, HTTP response status code MUST be 200 | Covered | `successful_resolution_status_is_200` |
| 91 | HTTP response MUST contain a Content-Type header whose value MUST equal contentType in didResolutionMetadata | Covered | `content_type_header_contains_did_resolution_metadata_content_type` |
| 112 | HTTP response body MUST contain the didDocument result of the DID resolution function | Covered | `full_result_body_contains_the_did_document` |
| 126 | If Accept is set to a DID representation media type, response body MUST contain only the didDocument (not the full resolution result) | Covered | `did_representation_accept_returns_only_the_document`. The suite's probe (`10-bindings.js:131-135`) asks only for `application/did+json`, which DID Core 1.1 replaced with `application/did`; this resolver answers 406, so the block skips itself and mocha reports it pending. |
| 149 | GET binding: resolver MUST accept URL-encoded DIDs (required because clients MUST URL-encode when resolution options other than accept are provided) | Covered | `percent_encoded_did_resolves_like_the_raw_form` |
| 169 | INVALID_DID error MUST map to HTTP status 400 (input: "${badDid}") | Covered | `invalid_did_maps_to_400` |
| 180 | METHOD_NOT_SUPPORTED error MUST map to HTTP status 501 | Covered | `method_not_supported_maps_to_501` |
| 197 | NOT_FOUND error MUST map to HTTP status 404 | Covered | `not_found_maps_to_404` |
| 217 | If deactivated metadata property is true, HTTP response status MUST be 410 | Covered | `deactivated_document_maps_to_410` |

### `tests/assertions.js`

| Line (at pin) | Exported helper | Status | Rust test / reason |
|---|---|---|---|
| 9 | checkSuccessfulResolutionResult | Covered | `success_result_shape_matches_check_successful_resolution_result` |
| 19 | checkErrorResolutionResult | Covered | `error_result_shape_matches_check_error_resolution_result` |
| 42 | checkConformantDidDocument | Covered | `resolved_document_validates_against_did_schema` |
