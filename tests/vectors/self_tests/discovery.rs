//! Discovery of the vector sets: the submodule probes, the JSON readers, the
//! classification of a set and the synthetic shape corpora.

use super::*;
use crate::identifier::Network;
use std::collections::BTreeSet;
use std::path::Path;

/// `read_fixture_or_skip` must NOT no-op silently when the submodule
/// is present but a specific fixture is missing — that path must panic, so a
/// partial checkout (or an upstream rename of one vector) fails the suite
/// rather than skipping every later vector and passing vacuously.
///
/// This test only asserts the panic when the submodule is actually checked
/// out (the normal CI / dev state); on a non-recursive clone the helper is
/// expected to skip, so the test skips too — matching the skip contract for
/// the surrounding op-vector tests.
#[test]
fn missing_fixture_under_checked_out_submodule_panics() {
    if !test_suite_checked_out() {
        eprintln!("SKIP: test-suite submodule absent; panic path not exercised");
        return;
    }
    // A path that cannot exist under a checked-out submodule.
    let result = std::panic::catch_unwind(|| {
        read_fixture_or_skip("regtest/k1/__nonexistent_vector__/create/input.json")
    });
    assert!(
        result.is_err(),
        "a missing fixture under a checked-out submodule must panic, not return None"
    );
}

/// Every network directory name the test-suite ships (or plausibly will) maps
/// onto the `Network` the crate models.
#[test]
fn network_from_dir_maps_known_directories() {
    let ctx = "the network map test";
    assert_eq!(network_from_dir("mainnet", ctx), Network::Mainnet);
    assert_eq!(network_from_dir("signet", ctx), Network::Signet);
    assert_eq!(network_from_dir("regtest", ctx), Network::Regtest);
    assert_eq!(network_from_dir("mutinynet", ctx), Network::Mutinynet);
    assert_eq!(network_from_dir("testnet3", ctx), Network::TestnetV3);
    assert_eq!(network_from_dir("testnet4", ctx), Network::TestnetV4);
}

/// An unknown network fails loud rather than being silently mapped or skipped —
/// a new upstream network must be a deliberate code change — and the message
/// names WHERE the offending value came from, because the same map reads both a
/// directory segment and a `create/input.json.network` field.
#[test]
fn network_from_dir_rejects_unknown_and_names_its_context() {
    let payload = std::panic::catch_unwind(|| {
        network_from_dir("dogecoin", "regtest/k1/qgpakaw4/create/input.json.network")
    })
    .expect_err("an unknown network must panic, not resolve to a default network");
    let message = panic_message(payload);
    assert!(
        message.contains("dogecoin")
            && message.contains("regtest/k1/qgpakaw4/create/input.json.network"),
        "the message names the value and the source that supplied it: {message}"
    );
}

/// The two id-type vocabularies — the `<kind>/` directory segment and
/// `create/input.json.idType` — both map onto the same enum, and an unknown
/// value on either side is a deliberate code change rather than a silent
/// reclassification as key-based.
#[test]
fn id_type_maps_both_vocabularies_and_rejects_unknown() {
    assert_eq!(id_type_from_kind("k1"), VectorIdType::Key);
    assert_eq!(id_type_from_kind("x1"), VectorIdType::External);
    assert_eq!(id_type_from_create_input("KEY", "ctx"), VectorIdType::Key);
    assert_eq!(
        id_type_from_create_input("EXTERNAL", "ctx"),
        VectorIdType::External
    );

    let payload = std::panic::catch_unwind(|| id_type_from_kind("ext"))
        .expect_err("an unknown id-type directory must panic");
    assert!(
        panic_message(payload).contains("ext"),
        "the message names the offending directory segment"
    );

    let payload = std::panic::catch_unwind(|| id_type_from_create_input("HYBRID", "ctx"))
        .expect_err("an unknown create/input.json.idType must panic");
    assert!(
        panic_message(payload).contains("HYBRID"),
        "the message names the offending wire string"
    );
}

/// The in-repository copy of the k1 resolved document is the document the
/// helper tests expect, read with no dependence on the submodule.
#[test]
fn read_vendor_copy_reads_the_in_repo_k1_document() {
    let output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
    assert_eq!(
        output["didDocument"]["id"],
        crate::test_support::smt::QGPAKAW4_DID
    );
}

/// An absent copy panics naming the full path and why that is a bug, rather
/// than skipping.
#[test]
fn read_vendor_copy_panics_on_a_missing_copy() {
    let rel = "regtest/k1/qnotthere/resolve/output.json";
    let payload = std::panic::catch_unwind(|| read_vendor_copy(rel))
        .expect_err("an absent vendor copy must panic");
    let message = panic_message(payload);
    let full = vendor_copy_root().join(rel);
    assert!(
        message.contains(&full.display().to_string()),
        "the message names the full path: {message}"
    );
    assert!(
        message.contains("in this repository"),
        "the message says the copies are in-repo: {message}"
    );
}

/// A copy that is not JSON panics naming its path.
#[test]
fn read_vendor_copy_panics_on_invalid_json() {
    let dir = std::env::temp_dir().join(format!("vendor-copy-bad-json-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("bad.json"), "{ not json").unwrap();
    let payload = std::panic::catch_unwind(|| read_vendor_copy_in(&dir, "bad.json"))
        .expect_err("a copy that is not JSON must panic");
    let message = panic_message(payload);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        message.contains("bad.json") && message.contains("is not JSON"),
        "the message names the file: {message}"
    );
}

/// The field readers name the vector AND the JSON path, so a malformed fixture
/// says which of twenty-odd vectors is at fault instead of reporting
/// `called Option::unwrap() on a None value` at a line number.
#[test]
fn field_readers_name_the_vector_and_the_path() {
    let value = serde_json::json!({
        "genesisKeys": { "secret": "0a0b", "public": 7 },
        "signedUpdate": {
            "targetVersionId": 2,
            "stringVersionId": "2",
            "zeroVersionId": 0,
        },
        "deactivated": true,
    });

    assert_eq!(field_str(&value, "genesisKeys.secret", "ctx"), "0a0b");
    assert_eq!(field_hex(&value, "genesisKeys.secret", "ctx"), vec![10, 11]);
    assert_eq!(field_u64(&value, "genesisKeys.public", "ctx"), 7);
    assert!(field_bool(&value, "deactivated", "ctx"));
    assert_eq!(
        field_version_id(&value, "signedUpdate.targetVersionId", "ctx"),
        2
    );
    assert_eq!(
        field_nonzero_version_id(&value, "signedUpdate.targetVersionId", "ctx").get(),
        2
    );

    // A wrong type, an absent path, a zero version number and a
    // string-encoded version number each name themselves.
    let cases: [(&str, &dyn Fn()); 5] = [
        ("genesisKeys.public", &|| {
            field_str(&value, "genesisKeys.public", "regtest/k1/qgpakaw4");
        }),
        ("genesisKeys.absent", &|| {
            field_str(&value, "genesisKeys.absent", "regtest/k1/qgpakaw4");
        }),
        ("signedUpdate.zeroVersionId", &|| {
            field_nonzero_version_id(&value, "signedUpdate.zeroVersionId", "regtest/k1/qgpakaw4");
        }),
        ("signedUpdate.stringVersionId", &|| {
            field_version_id(
                &value,
                "signedUpdate.stringVersionId",
                "regtest/k1/qgpakaw4",
            );
        }),
        ("signedUpdate.stringVersionId", &|| {
            field_nonzero_version_id(
                &value,
                "signedUpdate.stringVersionId",
                "regtest/k1/qgpakaw4",
            );
        }),
    ];
    for (path, reader) in cases {
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(reader))
            .expect_err("a malformed field must panic, not be coerced");
        let message = panic_message(payload);
        assert!(
            message.contains("regtest/k1/qgpakaw4") && message.contains(path),
            "{path}: the message must name the vector and the path: {message}"
        );
    }
}

/// `didDocumentMetadata.versionId` is read from an ASCII-decimal string, and a
/// JSON number is refused: the specification makes the field a string.
#[test]
fn metadata_version_id_accepts_ascii_string_and_rejects_number() {
    assert_eq!(metadata_version_id(&serde_json::json!("3"), "ctx"), 3);
    let payload = std::panic::catch_unwind(|| {
        metadata_version_id(&serde_json::json!(3), "regtest/k1/qgpakaw4")
    })
    .expect_err("a number-encoded versionId must be rejected");
    let message = panic_message(payload);
    assert!(
        message.contains("regtest/k1/qgpakaw4") && message.contains("must be a string"),
        "{message}"
    );
}

/// Anything but a non-empty ASCII-decimal string is a corrupt `versionId` and
/// panics naming the context.
#[test]
fn metadata_version_id_rejects_non_decimal_forms() {
    for bad in [
        serde_json::json!(""),
        serde_json::json!("v2"),
        serde_json::json!("-1"),
        serde_json::json!(1.5),
        serde_json::json!(true),
        serde_json::json!(null),
    ] {
        let payload = std::panic::catch_unwind(|| metadata_version_id(&bad, "ctx-marker"))
            .expect_err("a non-decimal versionId must be rejected, not coerced");
        assert!(
            panic_message(payload).contains("ctx-marker"),
            "versionId {bad} must be rejected naming the context"
        );
    }
}

/// An update's version numbers are read from a JSON integer, and a string is
/// refused: the crate parses `targetVersionId` into a `NonZeroU64`.
#[test]
fn update_version_number_accepts_integer_and_rejects_string() {
    assert_eq!(update_version_number(&serde_json::json!(3), "ctx"), 3);
    let payload = std::panic::catch_unwind(|| {
        update_version_number(&serde_json::json!("3"), "regtest/k1/qgpakaw4")
    })
    .expect_err("a string-encoded version number must be rejected");
    let message = panic_message(payload);
    assert!(
        message.contains("regtest/k1/qgpakaw4") && message.contains("integer"),
        "{message}"
    );
}

/// Anything but a non-negative JSON integer is a corrupt version number and
/// panics naming the context.
#[test]
fn update_version_number_rejects_non_integer_forms() {
    for bad in [
        serde_json::json!(1.5),
        serde_json::json!(-1),
        serde_json::json!(true),
        serde_json::json!(null),
    ] {
        let payload = std::panic::catch_unwind(|| update_version_number(&bad, "ctx-marker"))
            .expect_err("a non-integer version number must be rejected, not coerced");
        assert!(
            panic_message(payload).contains("ctx-marker"),
            "version number {bad} must be rejected naming the context"
        );
    }
}

/// The present/absent probe and the discovery walk agree, and discovery is
/// content-based: exactly the four networks the suite ships vectors for are
/// found, and no dot-prefixed entry (notably `.git`) is ever treated as a
/// network.
#[test]
fn test_suite_probe_matches_network_dirs() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let dirs = network_dirs_with_vectors();
    let mut sorted = dirs.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        ["mutinynet", "regtest", "signet", "testnet4"],
        "the suite ships vector directories on exactly these four networks"
    );
    assert!(
        !dirs.iter().any(|d| d.starts_with('.')),
        "a dot-prefixed entry is repository metadata, not a network: {dirs:?}"
    );
}

/// The JSON wrapper reads and parses a real fixture.
#[test]
fn read_fixture_json_parses_a_known_fixture() {
    let Some(value) = read_fixture_json("regtest/k1/qgp45a3y/create/output.json") else {
        return;
    };
    assert!(
        value["did"].is_string(),
        "create/output.json carries the derived DID as a string"
    );
}

/// The three layouts the test-suite ships today are all recognized, and the
/// numbered steps come back sorted regardless of `read_dir` order.
#[test]
fn operation_dirs_accept_the_three_known_layouts() {
    assert_eq!(
        classify_operation_dirs(&["create".into(), "resolve".into()], &[]),
        Ok(UpdateLayout::None)
    );
    assert_eq!(
        classify_operation_dirs(
            &["create".into(), "resolve".into(), "update".into()],
            &["input.json".into(), "output.json".into()]
        ),
        Ok(UpdateLayout::Flat)
    );
    assert_eq!(
        classify_operation_dirs(
            &["create".into(), "update".into()],
            &["02".into(), "01".into()]
        ),
        Ok(UpdateLayout::Numbered(vec!["01".into(), "02".into()]))
    );
}

/// A vector exercising an operation the harness does not model must fail loud,
/// not be silently ignored.
#[test]
fn operation_dirs_reject_unknown_operation() {
    let err = classify_operation_dirs(&["create".into(), "revoke".into()], &[])
        .expect_err("an unmodelled operation sub-directory must be rejected");
    assert!(err.contains("revoke"), "message names the offender: {err}");
}

/// An `update/` child that is neither the flat pair nor a numbered step is a
/// layout we do not understand.
#[test]
fn operation_dirs_reject_unknown_update_child() {
    let err = classify_operation_dirs(&["update".into()], &["notes.md".into()])
        .expect_err("an unrecognized update/ child must be rejected");
    assert!(
        err.contains("notes.md"),
        "message names the offender: {err}"
    );
}

/// A half-flat, half-numbered `update/` directory is ambiguous — reject it
/// rather than guessing which half is authoritative. Both shapes are rejected:
/// a numbered step alongside a partial flat pair, and one alongside a complete
/// flat pair (which presence-based flat detection would otherwise swallow).
#[test]
fn operation_dirs_reject_mixed_update_layout() {
    let err = classify_operation_dirs(&["update".into()], &["01".into(), "input.json".into()])
        .expect_err("a mixed flat/numbered update/ layout must be rejected");
    assert!(
        err.contains("input.json"),
        "message names the offender: {err}"
    );

    let err = classify_operation_dirs(
        &["update".into()],
        &["01".into(), "input.json".into(), "output.json".into()],
    )
    .expect_err("a numbered step alongside a complete flat pair must be rejected");
    assert!(
        err.contains("01") && err.contains("ambiguous"),
        "message names the offending step and says why: {err}"
    );
}

/// A flat `update/` layout is detected by the PRESENCE of the input/output
/// pair, not by an exact child count: an added `update/metadata.json` is
/// generator output, and a count-based rule fell through to the numbered branch
/// and hard-panicked discovery on it.
#[test]
fn operation_dirs_accept_extra_flat_siblings() {
    assert_eq!(
        classify_operation_dirs(
            &["update".into()],
            &[
                "input.json".into(),
                "metadata.json".into(),
                "output.json".into()
            ]
        ),
        Ok(UpdateLayout::Flat)
    );
}

/// Numbered steps are ordered by the NUMBER they name, not by string
/// comparison: `["1", "2", "10"]` must not walk as `1, 10, 2`. Mixed widths
/// order correctly too.
#[test]
fn operation_dirs_order_numbered_steps_numerically() {
    assert_eq!(
        classify_operation_dirs(&["update".into()], &["10".into(), "2".into(), "1".into()]),
        Ok(UpdateLayout::Numbered(vec![
            "1".into(),
            "2".into(),
            "10".into()
        ]))
    );
    assert_eq!(
        classify_operation_dirs(&["update".into()], &["02".into(), "1".into()]),
        Ok(UpdateLayout::Numbered(vec!["1".into(), "02".into()]))
    );
}

/// Two step directories naming the same number are ambiguous about walk order,
/// and are rejected at classification time where the message can say so — not
/// left to surface as an opaque hash mismatch inside a driver.
#[test]
fn operation_dirs_reject_numerically_colliding_steps() {
    let err = classify_operation_dirs(&["update".into()], &["1".into(), "01".into()])
        .expect_err("numerically colliding step directories must be rejected");
    assert!(
        err.contains("01") && err.contains("both name step 1"),
        "message names the collision: {err}"
    );
}

/// Names for the `resolve/` classification tests.
fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// A `resolve/` holding only the main pair has no numbered cases.
#[test]
fn resolve_children_accept_the_main_pair_alone() {
    assert_eq!(
        classify_resolve_children(&names(&["input.json", "output.json"])),
        Ok(Vec::new())
    );
}

/// Numbered cases come back in the order of the number each names, verbatim:
/// `resolve/10` walks after `resolve/9`, not between `01` and `02`.
#[test]
fn resolve_children_order_cases_numerically() {
    assert_eq!(
        classify_resolve_children(&names(&[
            "input.json",
            "output.json",
            "01",
            "02",
            "10",
            "9"
        ])),
        Ok(names(&["01", "02", "9", "10"]))
    );
}

/// A `resolve/` child that is neither the main pair nor a numbered case is a
/// layout the harness does not read, and fails naming the offender.
#[test]
fn resolve_children_reject_an_unknown_child() {
    let err = classify_resolve_children(&names(&["input.json", "notes.md", "output.json"]))
        .expect_err("an unrecognized resolve/ child must be rejected");
    assert!(
        err.contains("notes.md") && err.contains("resolve/"),
        "message names the offender and the directory: {err}"
    );
}

/// `1` and `01` name the same case twice.
#[test]
fn resolve_children_reject_numerically_colliding_cases() {
    let err = classify_resolve_children(&names(&["input.json", "output.json", "1", "01"]))
        .expect_err("numerically colliding case directories must be rejected");
    assert!(
        err.contains("`1`") && err.contains("`01`") && err.contains("resolve/"),
        "message names both directories and the parent: {err}"
    );
}

/// The main pair is required: numbered cases do not replace it.
#[test]
fn resolve_children_require_the_main_pair() {
    let err = classify_resolve_children(&names(&["input.json", "01"]))
        .expect_err("a resolve/ without output.json must be rejected");
    assert!(err.contains("output.json"), "message names the file: {err}");

    let err = classify_resolve_children(&names(&["output.json"]))
        .expect_err("a resolve/ without input.json must be rejected");
    assert!(err.contains("input.json"), "message names the file: {err}");
}

/// An output carrying `didResolutionMetadata.error` is an expected error and
/// yields its code, with no `didDocumentMetadata` required.
#[test]
fn outcome_reads_an_expected_error_code() {
    let output = serde_json::json!({
        "didDocument": null,
        "didResolutionMetadata": { "error": "NOT_FOUND", "errorMessage": "no such version" },
        "didDocumentMetadata": {},
    });
    assert_eq!(
        parse_outcome(&output, "ctx"),
        Outcome::Error {
            code: "NOT_FOUND".into()
        }
    );
}

/// A resolved-document output yields its string `versionId` verbatim alongside
/// the coerced number, `deactivated`, and `confirmations`.
#[test]
fn outcome_reads_a_positive_document() {
    let output = serde_json::json!({
        "didDocument": { "id": "did:btcr2:k1q" },
        "didResolutionMetadata": { "contentType": "application/did" },
        "didDocumentMetadata": { "versionId": "3", "deactivated": false, "confirmations": 7 },
    });
    assert_eq!(
        parse_outcome(&output, "ctx"),
        Outcome::Positive {
            version_id: 3,
            version_id_string: "3".into(),
            deactivated: false,
            confirmations: Some(7),
        }
    );
}

/// A number-encoded `versionId` is refused, naming the file and saying it must
/// be a string; the specification makes it one.
#[test]
fn outcome_rejects_a_number_encoded_version_id() {
    let output = serde_json::json!({
        "didDocumentMetadata": { "versionId": 2, "deactivated": true },
    });
    let payload = std::panic::catch_unwind(|| {
        parse_outcome(&output, "regtest/k1/qgpakaw4/resolve/output.json")
    })
    .expect_err("a number-encoded versionId must panic, not be coerced");
    let message = panic_message(payload);
    assert!(
        message.contains("regtest/k1/qgpakaw4/resolve/output.json")
            && message.contains("didDocumentMetadata.versionId")
            && message.contains("must be a string"),
        "{message}"
    );
}

/// An absent `confirmations` reads as `None`.
#[test]
fn outcome_reads_an_absent_confirmations_as_none() {
    let output = serde_json::json!({
        "didDocumentMetadata": { "versionId": "2", "deactivated": true },
    });
    assert_eq!(
        parse_outcome(&output, "ctx"),
        Outcome::Positive {
            version_id: 2,
            version_id_string: "2".into(),
            deactivated: true,
            confirmations: None,
        }
    );
}

/// Malformed outcome fields panic naming the file and the JSON path: an error
/// code that is not a string, a missing `deactivated`, and a non-integer
/// `confirmations`.
#[test]
fn outcome_rejects_malformed_fields_by_name() {
    let cases = [
        (
            serde_json::json!({ "didResolutionMetadata": { "error": 404 } }),
            "didResolutionMetadata.error",
        ),
        (
            serde_json::json!({ "didDocumentMetadata": { "versionId": "1" } }),
            "didDocumentMetadata.deactivated",
        ),
        (
            serde_json::json!({ "didDocumentMetadata": {
                "versionId": "1", "deactivated": false, "confirmations": "7"
            } }),
            "didDocumentMetadata.confirmations",
        ),
    ];
    for (output, path) in cases {
        let payload = std::panic::catch_unwind(|| {
            parse_outcome(&output, "regtest/k1/qgpakaw4/resolve/output.json")
        })
        .expect_err("a malformed outcome must panic, not be coerced");
        let message = panic_message(payload);
        assert!(
            message.contains("regtest/k1/qgpakaw4/resolve/output.json") && message.contains(path),
            "{path}: the message must name the file and the path: {message}"
        );
    }
}

/// The accessors over the main outcome: a positive set has a version; a
/// negative set has none.
#[test]
fn outcome_accessors_track_the_main_pair() {
    let mut v = synthetic_vector("regtest/k1/qgpakaw4", "k1");
    assert_eq!(v.expected_version_id(), Some(1));
    assert!(!v.is_negative());

    v.outcome = positive_outcome(4);
    assert_eq!(v.expected_version_id(), Some(4));

    v.outcome = Outcome::Error {
        code: "INVALID_DID".into(),
    };
    assert_eq!(v.expected_version_id(), None);
    assert!(v.is_negative());
}

/// The production corpus is the submodule plus this repository's captures, and
/// a synthetic corpus sits under `fixtures/layout/`, apart from both.
#[test]
fn corpus_roots_name_their_sets_and_chain_trees() {
    let live = Corpus::test_suite();
    assert_eq!(live.sets, test_suite_root());
    assert_eq!(live.chain, chain_fixture_root());

    let shapes = Corpus::synthetic("shapes");
    assert!(
        shapes.sets.ends_with("fixtures/layout/shapes/sets")
            && shapes.chain.ends_with("fixtures/layout/shapes/chain"),
        "unexpected synthetic roots: {shapes:?}"
    );
    assert!(!shapes.sets.starts_with(test_suite_root()));
    assert!(!shapes.chain.starts_with(chain_fixture_root()));
}

/// Discovery sees every vector directory on disk, in deterministic order, with
/// every classification input populated from the vector's own files.
#[test]
fn discovery_finds_every_vector_directory() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    // Vacuity guard: never assert over an empty discovered set.
    assert!(
        !vectors.is_empty(),
        "the submodule probe reports PRESENT, so discovery must yield vectors"
    );
    for network_dir in network_dirs_with_vectors() {
        assert!(
            vectors.iter().any(|v| v.network_dir == network_dir),
            "network directory {network_dir} was probed as holding vectors but contributed none"
        );
    }
    // Every network ships the same 59 scenarios, each under its own ids.
    for network_dir in ["regtest", "mutinynet", "signet", "testnet4"] {
        assert_eq!(
            vectors
                .iter()
                .filter(|v| v.network_dir == network_dir)
                .count(),
            59,
            "{network_dir} ships 59 sets"
        );
    }
    for pair in vectors.windows(2) {
        assert!(
            pair[0].id < pair[1].id,
            "discovery order must be strictly ascending: {} then {}",
            pair[0].id,
            pair[1].id
        );
    }
    // Each set owns its directory inside the corpus it was discovered in, and
    // every numbered resolve case it lists is a directory there.
    for v in &vectors {
        assert_eq!(v.corpus, Corpus::test_suite(), "{}", v.id);
        assert_eq!(v.dir, v.corpus.sets.join(&v.id), "{}", v.id);
        for case in &v.resolve_cases {
            assert!(
                v.dir.join("resolve").join(&case.name).is_dir(),
                "{}: resolve/{} is listed as a case",
                v.id,
                case.name
            );
        }
    }

    let by_id = |want: &str| {
        vectors
            .iter()
            .find(|v| v.id == want)
            .unwrap_or_else(|| panic!("{want} must be discovered"))
    };

    // Update layouts.
    assert_eq!(
        by_id("regtest/x1/qfaqdrxu").update_layout,
        UpdateLayout::Numbered(vec!["01".into(), "02".into()])
    );
    assert_eq!(
        by_id("regtest/x1/qg4zny9h").update_layout,
        UpdateLayout::Numbered(vec!["01".into(), "02".into(), "03".into()])
    );
    assert_eq!(
        by_id("regtest/k1/qgp45a3y").update_layout,
        UpdateLayout::None
    );
    assert_eq!(
        by_id("regtest/k1/qgph7nre").update_layout,
        UpdateLayout::Flat
    );

    // Genesis-only CAS-delivered vector: no update, CAS genesis,
    // and no sidecar genesis document to resolve from.
    let qghp0w22 = by_id("regtest/x1/qghp0w22");
    assert_eq!(qghp0w22.expected_version_id(), Some(1));
    assert_eq!(qghp0w22.delivery.genesis, GenesisDelivery::Cas);
    assert_eq!(qghp0w22.delivery.announcement, None);
    assert!(!qghp0w22.has_sidecar_genesis_document);

    // versionId is read from its string encoding.
    assert_eq!(by_id("regtest/k1/qgp45a3y").expected_version_id(), Some(1));
    assert_eq!(by_id("regtest/x1/qg4zny9h").expected_version_id(), Some(4));

    // Beacon service types are collected from other.json.genesisDocument. The
    // beacon type is no skip reason: the SMT-beacon set's resolve row is driven.
    let qfwwah7z = by_id("regtest/x1/qfwwah7z");
    assert!(
        qfwwah7z
            .genesis_service_types
            .iter()
            .any(|t| t == "SMTBeacon"),
        "qfwwah7z declares an SMT beacon in its genesis document"
    );
    assert!(
        qfwwah7z.should_drive_with(AssertionKind::Resolve, &[]),
        "qfwwah7z's resolve row carries no skip reason: {:?}",
        qfwwah7z.skip_reasons_with(AssertionKind::Resolve, &[])
    );
    // Update steps with no sidecar updates are CAS-announced; with them, the
    // sidecar delivers them, and a key-based genesis is deterministic.
    assert_eq!(
        by_id("regtest/x1/qfgeftze").delivery.announcement,
        Some(AnnouncementDelivery::Cas)
    );
    let qgph7nre = by_id("regtest/k1/qgph7nre");
    assert_eq!(qgph7nre.delivery.genesis, GenesisDelivery::Deterministic);
    assert_eq!(
        qgph7nre.delivery.announcement,
        Some(AnnouncementDelivery::Sidecar)
    );
    // Every set names its scenario, and a set that anchors an update ships its
    // signals record while a genesis-only one does not.
    assert!(
        vectors.iter().all(|v| v.scenario_id.is_some()),
        "every set carries other.json.scenarioId"
    );
    assert!(qgph7nre.signals.is_some(), "qgph7nre ships signals.json");
    assert!(
        by_id("regtest/k1/qgp45a3y").signals.is_none(),
        "qgp45a3y is genesis-only and ships no signals.json"
    );
    // The directory name maps to a Network, and the id-type segment is kept.
    assert_eq!(by_id("mutinynet/x1/q4typvtp").network, Network::Mutinynet);
    assert_eq!(by_id("mutinynet/x1/q4typvtp").kind, "x1");
    assert_eq!(by_id("signet/k1/qyp5h7kz").network, Network::Signet);
    assert_eq!(by_id("testnet4/k1/qspz5wep").network, Network::TestnetV4);
    // short_id is the leaf segment of the id.
    assert_eq!(by_id("regtest/k1/qgp45a3y").short_id, "qgp45a3y");
    // step_prefixes() is the shape every update-walking driver iterates.
    assert_eq!(
        by_id("regtest/x1/qfaqdrxu").update_layout.step_prefixes(),
        vec!["update/01".to_string(), "update/02".to_string()]
    );
}

/// `UpdateCrypto` and `EndState` are applicable exactly to the update-bearing
/// vectors; the other three kinds apply to every vector.
#[test]
fn applicable_kinds_track_the_update_layout() {
    let mut v = synthetic_vector("regtest/k1/qgpakaw4", "k1");
    assert_eq!(
        v.applicable_kinds(),
        vec![
            AssertionKind::Derivation,
            AssertionKind::GenesisKey,
            AssertionKind::Resolve,
        ]
    );

    for layout in [
        UpdateLayout::Flat,
        UpdateLayout::Numbered(vec!["01".into(), "02".into()]),
    ] {
        v.update_layout = layout;
        assert_eq!(
            v.applicable_kinds(),
            vec![
                AssertionKind::Derivation,
                AssertionKind::GenesisKey,
                AssertionKind::Resolve,
                AssertionKind::UpdateCrypto,
                AssertionKind::EndState,
            ]
        );
    }

    // A numbered resolve case makes the resolve-option kind apply too.
    v.resolve_cases = vec![ResolveCase {
        name: "01".into(),
        outcome: positive_outcome(1),
    }];
    assert_eq!(v.applicable_kinds(), AssertionKind::ALL.to_vec());
}

/// The resolve driver's genesis source follows the set's genesis delivery: a
/// sidecar-delivered external vector needs
/// `resolve/input.json.resolutionOptions.sidecar.genesisDocument`, a
/// CAS-delivered one is answered from the CAS store, and a key-based vector
/// needs no sidecar at all.
#[test]
fn resolve_drivability_requires_a_genesis_source_for_external_vectors() {
    let mut external = synthetic_vector("mutinynet/x1/qh66uy2s", "x1");
    external.has_sidecar_genesis_document = false;
    assert!(
        !external.is_drivable(AssertionKind::Resolve),
        "a sidecar-delivered vector with no sidecar genesis document has no genesis source"
    );

    external.has_sidecar_genesis_document = true;
    assert!(
        external.is_drivable(AssertionKind::Resolve),
        "the same vector with a sidecar genesis document is drivable"
    );

    // The shape discovery derives for a positive external set without the
    // document: its genesis is CAS-delivered, and the store supplies it.
    let mut cas_genesis = synthetic_vector("mutinynet/x1/qh66uy2s", "x1");
    cas_genesis.has_sidecar_genesis_document = false;
    cas_genesis.delivery.genesis = GenesisDelivery::Cas;
    cas_genesis.resolve_cases = vec![ResolveCase {
        name: "01".into(),
        outcome: positive_outcome(1),
    }];
    assert!(
        cas_genesis.is_drivable(AssertionKind::Resolve)
            && cas_genesis.is_drivable(AssertionKind::ResolveOption),
        "a CAS-delivered genesis document comes from the CAS store"
    );
    assert!(cas_genesis.should_drive_with(AssertionKind::Resolve, &[]));

    let mut key_based = synthetic_vector("mutinynet/k1/q5puld7y", "k1");
    key_based.has_sidecar_genesis_document = false;
    assert!(
        key_based.is_drivable(AssertionKind::Resolve),
        "a key-based vector derives its genesis document from the identifier"
    );

    // Past genesis is no longer a drivability condition on either id type: the
    // beacon signals come from a captured chain snapshot.
    key_based.outcome = positive_outcome(2);
    assert!(key_based.is_drivable(AssertionKind::Resolve));
    external.outcome = positive_outcome(2);
    assert!(external.is_drivable(AssertionKind::Resolve));
}

/// Every discovered row classifies under the derived rules alone, and the two
/// vectors whose classification the rules were written for come out as stated.
#[test]
fn live_vectors_classify_without_overrides() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(
        !vectors.is_empty(),
        "the submodule probe reports PRESENT, so discovery must yield vectors"
    );
    let by_id = |want: &str| {
        vectors
            .iter()
            .find(|v| v.id == want)
            .unwrap_or_else(|| panic!("{want} must be discovered"))
    };

    // Genesis-era, CAS-delivered genesis, no beacon service: no reason applies,
    // and it is driven from the CAS store.
    let qghp0w22 = by_id("regtest/x1/qghp0w22");
    assert_eq!(qghp0w22.delivery.genesis, GenesisDelivery::Cas);
    assert_eq!(
        qghp0w22.skip_reasons_with(AssertionKind::Resolve, &[]),
        BTreeSet::new()
    );
    assert!(qghp0w22.should_drive_with(AssertionKind::Resolve, &[]));

    // A CAS-announced, multi-update vector drives both update assertions and
    // its resolve row.
    let qfgeftze = by_id("regtest/x1/qfgeftze");
    assert_eq!(
        qfgeftze.delivery.announcement,
        Some(AnnouncementDelivery::Cas)
    );
    assert!(qfgeftze.should_drive_with(AssertionKind::UpdateCrypto, &[]));
    assert!(qfgeftze.should_drive_with(AssertionKind::EndState, &[]));
    assert!(qfgeftze.should_drive_with(AssertionKind::Resolve, &[]));
}

/// Every main and `resolve/NN` output under `root` (a sets root in the
/// vendor layout) whose `didDocumentMetadata.versionId` is a JSON number, as
/// `{network}/{kind}/{short-id}/{rel}`.
///
/// Walks the files directly rather than through [`discover_in`], which
/// refuses such a file through [`metadata_version_id`] before it could be
/// counted.
fn number_encoded_version_ids_in(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for network in network_dirs_with_vectors_in(root) {
        for kind in sorted_child_dirs(&root.join(&network)) {
            for short_id in sorted_child_dirs(&root.join(&network).join(&kind)) {
                let id = format!("{network}/{kind}/{short_id}");
                let set_dir = root.join(&network).join(&kind).join(&short_id);
                let rels = std::iter::once("resolve/output.json".to_string()).chain(
                    sorted_child_dirs(&set_dir.join("resolve"))
                        .into_iter()
                        .map(|case| format!("resolve/{case}/output.json")),
                );
                for rel in rels {
                    let path = set_dir.join(&rel);
                    if !path.is_file() {
                        continue;
                    }
                    let output = read_json_at(&path, &format!("{id}/{rel}"));
                    if output["didDocumentMetadata"]["versionId"].is_number() {
                        found.push(format!("{id}/{rel}"));
                    }
                }
            }
        }
    }
    found
}

/// No vector encodes `didDocumentMetadata.versionId` as a number, and
/// [`NUMBER_ENCODED_VERSION_ID`] is empty.
///
/// Reads the raw main and `resolve/NN` output files
/// ([`number_encoded_version_ids_in`]) rather than the discovered vectors, so
/// the guard stands on its own and does not lean on the strict reader it
/// backs up.
#[test]
fn live_vectors_record_their_version_id_encoding() {
    assert!(
        NUMBER_ENCODED_VERSION_ID.is_empty(),
        "no number-encoded versionId is expected: {NUMBER_ENCODED_VERSION_ID:?}"
    );
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let root = Corpus::test_suite().sets;
    assert!(!network_dirs_with_vectors_in(&root).is_empty());
    let number_encoded = number_encoded_version_ids_in(&root);
    assert!(
        number_encoded.is_empty(),
        "these outputs encode didDocumentMetadata.versionId as a JSON number, but the \
         specification requires an ASCII string: {number_encoded:?}"
    );
}

/// A `TempRoot` is removed when the test holding it panics, so a failing
/// assertion leaves no directory behind.
#[test]
fn temp_root_is_removed_when_its_test_panics() {
    let path = TempRoot::new("temp-root-panic").0.clone();
    let inner = path.clone();
    let result = std::panic::catch_unwind(move || {
        let root = TempRoot::new("temp-root-panic");
        assert_eq!(root.0, inner);
        std::fs::create_dir_all(root.0.join("sets")).unwrap();
        std::fs::write(root.0.join("sets/marker"), "x").unwrap();
        panic!("a failing assertion");
    });
    assert!(result.is_err(), "the closure panicked");
    assert!(!path.exists(), "{} was left behind", path.display());
}

/// A positive set whose sidecar carries an empty `updates` array is
/// CAS-delivered, not sidecar-delivered: an empty list delivers nothing.
#[test]
fn an_empty_sidecar_updates_array_is_not_a_sidecar_delivery() {
    let root = TempRoot::new("empty-sidecar-updates");
    let set = "mutinynet/k1/q5pew2jc";
    let set_dir = root.0.join("sets").join(set);
    copy_tree(
        &Corpus::synthetic("below-min-conf").sets.join(set),
        &set_dir,
    );
    let corpus = Corpus {
        sets: root.0.join("sets"),
        chain: root.0.join("chain"),
        cas: root.0.join("cas"),
    };
    let announcement = |corpus: &Corpus| {
        let vectors = discover_in(corpus);
        assert_eq!(vectors.len(), 1, "the temp corpus holds its one set");
        assert!(!vectors[0].is_negative(), "the set expects a document");
        vectors[0].delivery.announcement
    };
    assert_eq!(announcement(&corpus), Some(AnnouncementDelivery::Sidecar));

    let input_path = set_dir.join("resolve/input.json");
    let mut input = read_json_at(&input_path, "the copied input");
    input["resolutionOptions"]["sidecar"]["updates"] = serde_json::json!([]);
    std::fs::write(&input_path, input.to_string()).unwrap();
    assert_eq!(announcement(&corpus), Some(AnnouncementDelivery::Cas));
}

/// The raw walk finds a number-encoded `versionId` in a main output and in a
/// `resolve/NN` case, the shapes discovery would refuse before counting them.
#[test]
fn number_encoded_version_ids_are_found_without_discovery() {
    let root = TempRoot::new("number-version-id-walk");
    let set = "mutinynet/x1/qh66uy2s";
    let set_dir = root.0.join(set);
    copy_tree(&Corpus::synthetic("shapes").sets.join(set), &set_dir);
    assert_eq!(number_encoded_version_ids_in(&root.0), Vec::<String>::new());

    let main = set_dir.join("resolve/output.json");
    let mut output = read_json_at(&main, "the copied output");
    output["didDocumentMetadata"]["versionId"] = serde_json::json!(2);
    std::fs::write(&main, output.to_string()).unwrap();
    std::fs::create_dir_all(set_dir.join("resolve/01")).unwrap();
    std::fs::write(set_dir.join("resolve/01/output.json"), output.to_string()).unwrap();

    assert_eq!(
        number_encoded_version_ids_in(&root.0),
        vec![
            format!("{set}/resolve/output.json"),
            format!("{set}/resolve/01/output.json"),
        ]
    );
}

/// With `BTCR2_REQUIRE_TEST_SUITE` set, an empty submodule fails here by
/// name instead of letting every vector test skip green.
#[test]
fn test_suite_is_checked_out_when_required() {
    require_test_suite(
        std::env::var_os(REQUIRE_TEST_SUITE_VAR).as_deref(),
        test_suite_checked_out(),
    )
    .unwrap_or_else(|message| panic!("{message}"));
}

/// The decision table: only a set, non-empty variable with no checkout fails,
/// and its message names the variable and the command that fixes it.
#[test]
fn require_test_suite_decides_from_the_variable_and_the_checkout() {
    let set = Some(std::ffi::OsStr::new("1"));
    let empty = Some(std::ffi::OsStr::new(""));
    for (var, present) in [(None, false), (empty, false), (set, true), (None, true)] {
        assert_eq!(
            require_test_suite(var, present),
            Ok(()),
            "var {var:?}, present {present}"
        );
    }
    let message = require_test_suite(set, false).expect_err("set and absent must fail");
    assert!(
        message.contains("BTCR2_REQUIRE_TEST_SUITE")
            && message.contains("git submodule update --init --recursive"),
        "{message}"
    );
}

// --- delivery ----------------------------------------------------------------

/// A negative set is read by id type alone: the file-shape CAS inferences that
/// would otherwise fire on an external set with no sidecar genesis document and
/// updates with no sidecar copies do not.
#[test]
fn delivery_negative_skips_the_file_shape_cas_rules() {
    let external = derive_delivery(VectorIdType::External, true, false, true, false);
    assert!(external.negative);
    assert_eq!(external.genesis, GenesisDelivery::Sidecar);
    assert_eq!(external.announcement, Some(AnnouncementDelivery::Sidecar));

    let key = derive_delivery(VectorIdType::Key, true, false, false, false);
    assert_eq!(key.genesis, GenesisDelivery::Deterministic);
    assert_eq!(key.announcement, None);
}

/// A positive external set with no sidecar genesis document has a CAS genesis;
/// with one, the sidecar delivers it.
#[test]
fn delivery_external_genesis_follows_the_sidecar() {
    let cas = derive_delivery(VectorIdType::External, false, false, false, false);
    assert_eq!(cas.genesis, GenesisDelivery::Cas);
    assert!(!cas.negative);

    let sidecar = derive_delivery(VectorIdType::External, false, true, false, false);
    assert_eq!(sidecar.genesis, GenesisDelivery::Sidecar);
}

/// Update steps with no sidecar `updates` are CAS-announced; with them, the
/// sidecar delivers them; with no update steps there is no announcement.
#[test]
fn delivery_announcement_follows_the_sidecar_updates() {
    let cas = derive_delivery(VectorIdType::Key, false, false, true, false);
    assert_eq!(cas.announcement, Some(AnnouncementDelivery::Cas));

    let sidecar = derive_delivery(VectorIdType::Key, false, false, true, true);
    assert_eq!(sidecar.announcement, Some(AnnouncementDelivery::Sidecar));

    let none = derive_delivery(VectorIdType::Key, false, false, false, true);
    assert_eq!(none.announcement, None);
}

/// A key-based genesis is deterministic whatever the sidecar says.
#[test]
fn delivery_key_genesis_is_deterministic() {
    for has_sidecar_genesis in [false, true] {
        let d = derive_delivery(VectorIdType::Key, false, has_sidecar_genesis, false, false);
        assert_eq!(d.genesis, GenesisDelivery::Deterministic);
    }
}

/// The scenarios named in [`CAS_DRIVEN_SCENARIOS`] are the ones whose files
/// show CAS delivery or whose genesis document declares a `CASBeacon`, so the
/// list cannot drift to a scenario that never reads the CAS store.
#[test]
fn cas_driven_scenarios_show_cas_in_their_files() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(!vectors.is_empty());

    let cas_driven: Vec<&Vector> = vectors
        .iter()
        .filter(|v| CAS_DRIVEN_SCENARIOS.contains(&scenario_number(v)))
        .collect();
    assert_eq!(
        cas_driven.len(),
        40,
        "ten scenarios on each of four networks"
    );
    for v in cas_driven {
        let cas_shaped = v.delivery.genesis == GenesisDelivery::Cas
            || v.delivery.announcement == Some(AnnouncementDelivery::Cas)
            || v.genesis_service_types.iter().any(|t| t == "CASBeacon");
        assert!(
            cas_shaped,
            "{}: its files show CAS delivery or a CAS beacon",
            v.id
        );
    }
}

/// The suite ships its negative sets, exactly the named scenarios on every
/// network, and each one's `resolve/output.json` records the error code it
/// expects in `didResolutionMetadata.error`.
///
/// A negative scenario whose output lost its code would parse as positive and
/// drop out of the observed set, failing the scenario comparison by name; the
/// raw read then checks the code and the absent document on the file itself.
#[test]
fn negative_vectors_carry_their_expected_error() {
    if !test_suite_checked_out() {
        eprintln!(
            "SKIP: test-suite submodule absent; \
             run `git submodule update --init --recursive` to enable"
        );
        return;
    }
    let vectors = discover_in(&Corpus::test_suite());
    assert!(!vectors.is_empty());

    let negative: Vec<&Vector> = vectors.iter().filter(|v| v.is_negative()).collect();
    let observed: BTreeSet<(String, String)> = negative
        .iter()
        .map(|v| (v.network_dir.clone(), scenario_number(v).to_string()))
        .collect();
    let scenarios: Vec<String> = (1..=5).chain(10..=31).map(|n| format!("n{n:02}")).collect();
    let scenarios: Vec<&str> = scenarios.iter().map(String::as_str).collect();
    assert_eq!(
        observed,
        on_every_network(&scenarios),
        "the negative scenarios are n01-n05 and n10-n31 on every network"
    );
    assert_eq!(
        negative.len(),
        108,
        "27 negative sets on each of four networks"
    );

    for v in &negative {
        let output = v.fixture("resolve/output.json");
        let code = &output["didResolutionMetadata"]["error"];
        assert!(
            code.as_str().is_some_and(|c| !c.is_empty()),
            "{}: resolve/output.json must carry didResolutionMetadata.error, found {code}",
            v.id
        );
        assert!(
            output["didDocument"].is_null(),
            "{}: a negative output carries no didDocument",
            v.id
        );
    }

    // The recorded codes that diverge from the specification: the
    // late-publishing code, carried by n21 and n28, and the sidecar genesis
    // mismatch of n04 (scoped to that scenario, so n01-n03's INVALID_DID stays),
    // each on every network. Each of those rows is driven, so the divergence
    // entries assert the specification's code on all twelve.
    let late: BTreeSet<(String, String)> = negative
        .iter()
        .filter(|v| {
            matches!(&v.outcome, Outcome::Error { code }
                if expected_emitted_code(code, v.scenario_id.as_deref(), ERROR_CODE_DIVERGENCES)
                    != code)
        })
        .map(|v| (v.network_dir.clone(), scenario_number(v).to_string()))
        .collect();
    assert_eq!(late, on_every_network(&["n04", "n21", "n28"]));
    let driven = expected_driven_with(AssertionKind::Resolve, &vectors, &[]);
    for (network, scenario) in &late {
        let v = negative
            .iter()
            .find(|v| &v.network_dir == network && scenario_number(v) == scenario)
            .expect("the set was just observed");
        assert!(
            driven.contains(&RowKey::set(v.id.clone())),
            "{}: its Resolve row is driven",
            v.id
        );
    }
}

// --- Synthetic shape corpora ---------------------------------------------------
//
// These corpora live in this repository under `fixtures/layout/`, so the tests
// below never skip: an absent corpus is a bug.

/// The panic message of a discovery walk over a synthetic corpus that must fail.
fn discovery_panic(corpus: &str) -> String {
    let payload = std::panic::catch_unwind(|| discover_in(&Corpus::synthetic(corpus)))
        .expect_err("discovery over this corpus must fail");
    panic_message(payload)
}

/// The passing shapes corpus classifies every set from its files alone: a CAS
/// genesis, a CAS-announced update, and an SMT cohort whose second member ships
/// no `update/` and names no update in its signal.
#[test]
fn shapes_corpus_classifies_from_files() {
    let corpus = Corpus::synthetic("shapes");
    let vectors = discover_in(&corpus);
    let ids: Vec<&str> = vectors.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "mutinynet/x1/q425c5wf",
            "mutinynet/x1/q5cfewep",
            "mutinynet/x1/qh66uy2s",
            "regtest/k1/qgppexmy",
        ]
    );
    for v in &vectors {
        assert_eq!(v.corpus, corpus, "{}", v.id);
        assert!(v.dir.starts_with(&corpus.sets), "{}", v.id);
        assert!(!v.is_negative(), "{}", v.id);
    }
    let by_id = |want: &str| {
        vectors
            .iter()
            .find(|v| v.id == want)
            .unwrap_or_else(|| panic!("{want} must be discovered"))
    };

    // No set's files derive a reason: neither CAS delivery nor an SMT cohort
    // skips a resolve row.
    let reasons = |id: &str| by_id(id).skip_reasons_with(AssertionKind::Resolve, &[]);
    for id in &ids {
        assert_eq!(reasons(id), BTreeSet::new(), "{id}");
    }
    assert!(by_id("mutinynet/x1/qh66uy2s").is_drivable(AssertionKind::Resolve));

    // Delivery as the files show it.
    assert_eq!(
        by_id("mutinynet/x1/qh66uy2s").delivery.genesis,
        GenesisDelivery::Cas
    );
    let k1 = by_id("regtest/k1/qgppexmy");
    assert_eq!(k1.delivery.genesis, GenesisDelivery::Deterministic);
    assert_eq!(k1.delivery.announcement, Some(AnnouncementDelivery::Cas));
    assert!(k1.signals.is_none());

    // The cohort pair: one member with a flat update/ announcing update 1, one
    // cohort-only member with no update/ and no `update` in its entry.
    let a = by_id("mutinynet/x1/q5cfewep");
    assert_eq!(a.scenario_id.as_deref(), Some("shape-cohort-a"));
    assert_eq!(a.update_layout, UpdateLayout::Flat);
    let a_signals = a
        .signals
        .as_ref()
        .expect("shape-cohort-a ships signals.json");
    assert_eq!(a_signals.recorded_tip, 1010);
    assert_eq!(a_signals.entries[0].update, Some(1));

    let b = by_id("mutinynet/x1/q425c5wf");
    assert_eq!(b.scenario_id.as_deref(), Some("shape-cohort-b"));
    assert_eq!(b.update_layout, UpdateLayout::None);
    assert_eq!(b.delivery.announcement, None);
    let b_signals = b
        .signals
        .as_ref()
        .expect("shape-cohort-b ships signals.json");
    assert_eq!(b_signals.entries.len(), 1);
    assert_eq!(b_signals.entries[0].update, None);
    assert_eq!(
        b_signals.entries[0].cohort.as_ref().map(|c| c.id.as_str()),
        Some("shape-cohort")
    );
    assert_eq!(a_signals.entries[0].txid, b_signals.entries[0].txid);
    check_cohorts(&vectors).expect("the pair is a consistent cohort");
}

/// A `resolve/` child that is neither the main pair nor a numbered case fails
/// discovery, naming the child.
#[test]
fn shapes_unknown_resolve_child_fails_discovery() {
    let message = discovery_panic("shapes-unknown-resolve-child");
    assert!(
        message.contains("unrecognized `resolve/` child")
            && message.contains("notes.md")
            && message.contains("regtest/k1/qgpakaw4"),
        "{message}"
    );
}

/// A `signals.json` that is an object rather than a bare array fails discovery.
#[test]
fn shapes_malformed_signals_fail_discovery() {
    let message = discovery_panic("shapes-malformed-signals");
    assert!(
        message.contains("bare array") && message.contains("regtest/k1/qgpakaw4/signals.json"),
        "{message}"
    );
}

/// A cohort whose member matches no set fails discovery, naming the member.
#[test]
fn shapes_bad_cohort_member_fails_discovery() {
    let message = discovery_panic("shapes-bad-cohort-member");
    assert!(
        message.contains("shape-cohort-b") && message.contains("shape-cohort"),
        "{message}"
    );
}

/// Discovery refuses a set whose main `resolve/output.json` encodes
/// `didDocumentMetadata.versionId` as a JSON number, naming the file and saying
/// the field must be a string.
#[test]
fn discovery_rejects_a_number_encoded_version_id_by_path() {
    // Removed on drop, so a failing assertion below leaves nothing behind.
    let guard = TempRoot::new("number-version-id");
    let root = &guard.0;
    let set = "mutinynet/x1/qh66uy2s";
    copy_tree(
        &Corpus::synthetic("shapes").sets.join(set),
        &root.join("sets").join(set),
    );
    let output_path = root.join("sets").join(set).join("resolve/output.json");
    let mut output = read_json_at(&output_path, "the copied output");
    output["didDocumentMetadata"]["versionId"] = serde_json::json!(2);
    std::fs::write(&output_path, output.to_string()).unwrap();

    let corpus = Corpus {
        sets: root.join("sets"),
        chain: root.join("chain"),
        cas: root.join("cas"),
    };
    let payload = std::panic::catch_unwind(|| discover_in(&corpus))
        .expect_err("discovery over a number-encoded versionId must fail");
    let message = panic_message(payload);
    assert!(
        message.contains(&format!("{set}/resolve/output.json"))
            && message.contains("didDocumentMetadata.versionId")
            && message.contains("string"),
        "the message names the file, the field and the required encoding: {message}"
    );
}
