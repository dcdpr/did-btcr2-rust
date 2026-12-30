//! Executable, self-checking Singleton conformance matrix.
//!
//! This integration test is the single source of truth for which did:btcr2
//! method-spec MUST/SHALL requirements the Singleton-only milestone covers. It
//! has seven interlocking guards so the matrix cannot silently rot:
//!
//! 1. [`index_guard`] parses the vendored method-spec INDEX snapshot and FAILS
//!    if any MUST/SHALL row is not accounted for in the curated table. A new
//!    spec MUST therefore breaks CI until a human triages it.
//! 2. [`curated_len_matches_parsed_must_rows`] asserts the curated table has
//!    exactly as many rows as the snapshot's MUST/SHALL universe — catching a
//!    typo'd join key that `index_guard` might otherwise accept as a "different"
//!    row (an off-by-one with no obvious miss).
//! 3. [`every_covered_row_names_a_real_test`] resolves every test a `Covered`
//!    or `Partial` row cites against the crate's own source and FAILS, naming
//!    the row and the citation, unless a `#[test] fn` of that name sits at
//!    that module path, is not `#[ignore]`d and is under no `cfg` but those of
//!    [`TEST_CFGS`]. A `Partial` row must also cite at least one test and name
//!    its missing clause. The supported citation form is a library unit test,
//!    `<module>::…::<fn>`, in modules that are inline or in their own files,
//!    `#[path]` followed (see [`check_citation`]); any other form (an
//!    integration test, a doctest, a test in another crate) fails loud rather
//!    than passing.
//! 4. [`conformance_md_matches_golden`] renders the matrix + gap list to a
//!    committed `CONFORMANCE.md` golden and asserts they match (BLESS to refresh).
//! 5. [`parent_index_method_section_matches_snapshot`] cross-checks the vendored
//!    snapshot against the parent repo's `specs/INDEX.md`, probed at runtime.
//!    When the parent is present (a full checkout of the parent repository) the
//!    `## did:btcr2 method spec` section must equal the snapshot byte-for-byte,
//!    so a regenerated parent index cannot leave a stale snapshot passing guard
//!    1 green; `BLESS=1` re-vendors the snapshot from the parent. When the
//!    parent is absent the test prints `SKIP: …` and passes.
//! 6. [`every_rejection_row_is_asserted_by_a_cited_test_naming_its_error`]
//!    FAILS, naming the row and the test, when a `Covered` or `Partial` row
//!    that declares a rejection does not show it: a blank error, no `by` test,
//!    a `by` test the row does not cite, or a `by` test whose body names the
//!    error neither in code (string literals and comments are stripped first,
//!    so a message or a comment does not count; a literal equal to the error,
//!    such as a problem-details type URI, does) nor through a helper on
//!    [`TOKEN_HELPERS`] whose own body names it. A positive-only row must say
//!    why.
//! 7. [`no_row_rests_only_on_tests_that_skip_without_the_test_suite`] computes,
//!    from the same source, every fn that can skip when the `test-suite` submodule is
//!    absent (see [`skip_reaching`]) and FAILS on a `Covered` or `Partial` row
//!    whose every citation is one of them. There is no escape hatch; CI's
//!    `BTCR2_REQUIRE_TEST_SUITE` does not change the result.
//!
//! Hermeticity: the snapshot is VENDORED at
//! `specs-snapshot/method-spec-index.md` inside the crate and embedded with
//! `include_str!`, so guards 1, 2 and 4 need no I/O and no parent repository.
//! Guards 3, 6 and 7 read the crate's own `src/`, and `tests/vectors/` when it
//! exists, at run time; both are present wherever these tests run, a
//! standalone checkout and the packaged crate included. Guard 5
//! is the only reader of the parent's `../specs/INDEX.md`, and it does so with a
//! runtime `std::fs` probe that skips (loudly) when the path does not exist —
//! `cargo package` and a standalone checkout of this crate stay green.

use std::collections::HashSet;
use std::path::Path;

/// The vendored method-spec INDEX section (the `## did:btcr2 method spec` block
/// of the parent `specs/INDEX.md`), embedded at compile time so the test is
/// hermetic and packageable.
const INDEX_SNAPSHOT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/specs-snapshot/method-spec-index.md"
));

// ---------------------------------------------------------------------------
// INDEX cross-check guard
// ---------------------------------------------------------------------------

/// Normalize an INDEX snippet into the stable join key (the first ~80 chars).
///
/// `.build-method-index.py` truncates each snippet to 120 chars after
/// `line.strip()`, so the curated key compares on the first 80 normalized chars
/// to stay inside both the curated text and the truncated INDEX text. The
/// normalization is intentionally identical to the curated table's stored
/// prefixes (computed by the same rules):
///
/// - strip `{{#cite X}}` mdBook citation macros
/// - strip markdown links `[text](url)` -> `text`
/// - lowercase; collapse all whitespace to single spaces
/// - strip a trailing truncation ellipsis
/// - take the first 80 chars
fn normalize_prefix(snippet: &str) -> String {
    // strip {{#cite ...}}
    let mut s = strip_braced_cites(snippet);
    // strip markdown links [text](url) -> text
    s = strip_md_links(&s);
    // lowercase + collapse whitespace
    let lowered = s.to_lowercase();
    let collapsed = lowered.split_whitespace().collect::<Vec<_>>().join(" ");
    // strip trailing ellipsis / truncation marks
    let trimmed = collapsed.trim_end_matches('…').trim_end();
    // take the first 80 chars, then trim again so a slice landing on a space
    // boundary does not leave a fragile trailing space in the join key.
    let prefix: String = trimmed.chars().take(80).collect();
    prefix.trim_end().to_string()
}

/// Remove `{{#cite ...}}` macros from `s`.
fn strip_braced_cites(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if s[i..].starts_with("{{#cite") {
            // skip to the closing "}}"
            if let Some(end) = s[i..].find("}}") {
                i += end + 2;
                continue;
            } else {
                break;
            }
        }
        let Some(ch) = s[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Replace markdown links `[text](url)` with just `text`.
fn strip_md_links(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' {
            // find matching ']'
            if let Some(close) = chars[i + 1..].iter().position(|&c| c == ']') {
                let close = i + 1 + close;
                // require an immediately-following "(...)"
                if close + 1 < chars.len()
                    && chars[close + 1] == '('
                    && let Some(paren) = chars[close + 2..].iter().position(|&c| c == ')')
                {
                    let paren = close + 2 + paren;
                    // emit the link text only
                    out.extend(chars[i + 1..close].iter());
                    i = paren + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Parse one INDEX row `- <file>:<line> **KW** — <snippet>` into
/// `(file, normalized_prefix)`. The `:LINE` is deliberately ignored — it shifts
/// on every `python3 .build-method-index.py` regeneration; the normalized text
/// prefix is the stable key.
fn parse_index_row(line: &str) -> (String, String) {
    // strip leading "- "
    let rest = line.strip_prefix("- ").unwrap_or(line);
    // file is up to the first ':'
    let colon = rest.find(':').expect("INDEX row has file:line");
    let file = rest[..colon].to_string();
    // snippet is after the " — " em-dash separator
    let snippet = rest.split_once(" — ").map(|(_, s)| s).unwrap_or("");
    (file, normalize_prefix(snippet))
}

/// Scan the method-spec section of the INDEX snapshot for every MUST-family row.
///
/// Scope is MUST + MUST NOT + SHALL + SHALL NOT only. SHOULD / MAY /
/// RECOMMENDED / OPTIONAL / REQUIRED are out of scope. `.build-method-index.py`
/// indexes each line under its strongest keyword, so a MUST on a line that
/// opens with OPTIONAL or MAY is in scope, while a line whose strongest keyword
/// is REQUIRED (e.g. the data-structures.md sidecar `updates` / `casUpdates`
/// lines) stays out. Multi-word negatives are emitted as a unit
/// (`**MUST NOT**`), so they are matched distinctly. Only lines at/after the `## did:btcr2 method spec` marker
/// are scanned.
///
/// The third tuple field is the **occurrence index** of `(file, prefix)` within
/// parse order: 0 for the first row carrying a given `(file, prefix)` key, 1 for
/// the second, etc.. It disambiguates rows whose normalized text prefix
/// is byte-identical (e.g. the encode-side and decode-side `INVALID_DID` rows in
/// `algorithms.md`, which both normalize to the same key but are structurally
/// distinct requirements). Without this discriminator the two rows would collapse
/// to a single `HashSet` entry and the INDEX guard could no longer prove both are
/// independently curated. The occurrence index is derived from parse order rather
/// than the `:line` field so it does not churn on every INDEX regeneration.
fn method_spec_must_rows(index_md: &str) -> Vec<(String, String, usize)> {
    let mut seen: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    index_md
        .lines()
        .skip_while(|l| *l != "## did:btcr2 method spec")
        .filter(|l| l.starts_with("- did-btcr2/src/"))
        .filter(|l| {
            l.contains("**MUST**")
                || l.contains("**SHALL**")
                || l.contains("**MUST NOT**")
                || l.contains("**SHALL NOT**")
        })
        .map(parse_index_row)
        .map(|(file, prefix)| {
            let occ = seen.entry((file.clone(), prefix.clone())).or_insert(0);
            let idx = *occ;
            *occ += 1;
            (file, prefix, idx)
        })
        .collect()
}

/// Build the curated join keys as `(file, prefix, occurrence_index)`, mirroring
/// [`method_spec_must_rows`]: the Nth curated row carrying a given `(file, prefix)`
/// pair (in CURATED declaration order) gets occurrence index N. The
/// CURATED array is ordered so that, for the duplicated-text pair, the encode-side
/// row precedes the decode-side row — matching the parse order of the snapshot.
fn curated_join_keys() -> Vec<(String, String, usize)> {
    let mut seen: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    CURATED
        .iter()
        .map(|r| {
            let key = (r.file.to_string(), r.prefix.to_string());
            let occ = seen.entry(key.clone()).or_insert(0);
            let idx = *occ;
            *occ += 1;
            (key.0, key.1, idx)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Parent-INDEX cross-check (snapshot re-vendoring)
// ---------------------------------------------------------------------------

/// The parent repository's `specs/INDEX.md`, one directory above the crate
/// root. Probed at runtime by [`cross_check_parent`]; absent under
/// `cargo package` and in a standalone checkout of this crate.
const PARENT_INDEX_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../specs/INDEX.md");

/// The on-disk vendored snapshot — the same file `INDEX_SNAPSHOT` embeds, but
/// read through `std::fs` so a fresh `BLESS=1` write is observed by the very
/// next run without recompiling.
const SNAPSHOT_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/specs-snapshot/method-spec-index.md"
);

/// The marker line that opens the section `.build-method-index.py` owns.
const METHOD_SECTION_MARKER: &str = "## did:btcr2 method spec";

/// Cut the `## did:btcr2 method spec` section out of the parent `INDEX.md`.
///
/// The section runs from the marker line (inclusive) up to, but not including,
/// the next line that starts with `## ` and is not a deeper `### ` heading, or
/// to end-of-file. This is the same boundary rule `splice()` in
/// `specs/.build-method-index.py` applies when it rewrites the section, so the
/// extracted text is exactly what the generator emitted. `None` when the marker
/// is absent.
fn extract_method_section(parent_index: &str) -> Option<String> {
    let mut lines = parent_index.lines();
    lines.by_ref().find(|l| *l == METHOD_SECTION_MARKER)?;
    let mut out = String::from(METHOD_SECTION_MARKER);
    out.push('\n');
    for line in lines {
        if line.starts_with("## ") && !line.starts_with("### ") {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    Some(out)
}

/// Compare the vendored snapshot to the parent's section.
///
/// Trailing newlines are ignored on both sides (the generator's `rstrip() +
/// "\n"` and an editor's trailing-newline setting must not register as drift).
/// `None` when equal; otherwise the 1-based line number of the first
/// difference with both lines, so the failure message points at the row.
fn snapshot_drift(snapshot: &str, parent_section: &str) -> Option<String> {
    let snapshot = snapshot.trim_end_matches('\n');
    let parent_section = parent_section.trim_end_matches('\n');
    if snapshot == parent_section {
        return None;
    }
    let mut snap_lines = snapshot.lines();
    let mut parent_lines = parent_section.lines();
    let mut line_no = 0usize;
    loop {
        line_no += 1;
        match (snap_lines.next(), parent_lines.next()) {
            (Some(s), Some(p)) if s == p => continue,
            (s, p) => {
                return Some(format!(
                    "line {line_no}:\n  snapshot: {}\n  parent:   {}",
                    s.unwrap_or("<end of snapshot>"),
                    p.unwrap_or("<end of parent section>"),
                ));
            }
        }
    }
}

/// What [`cross_check_parent`] did.
#[derive(Debug, PartialEq, Eq)]
enum ProbeOutcome {
    /// The parent index was not readable at the given path; nothing checked.
    Skipped,
    /// `BLESS=1`: the snapshot was rewritten from the parent section.
    Blessed,
    /// The snapshot equals the parent section.
    Checked,
}

/// Probe `parent_path`; if present, re-vendor (`BLESS=1`) or verify the
/// snapshot at `snapshot_path` against its method-spec section.
///
/// Panics on drift and on a parent index that lacks the marker (that is a
/// broken parent, not an absent one). An absent parent is reported with a
/// `SKIP:` line on stderr so a reader of the test output can tell "not checked"
/// from "checked and equal".
fn cross_check_parent(parent_path: &str, snapshot_path: &str) -> ProbeOutcome {
    let parent = match std::fs::read_to_string(parent_path) {
        Ok(s) => s,
        Err(_) => {
            eprintln!(
                "SKIP: parent specs/INDEX.md not present (standalone checkout or packaged \
                 crate); snapshot not cross-checked"
            );
            return ProbeOutcome::Skipped;
        }
    };
    let section = extract_method_section(&parent).unwrap_or_else(|| {
        panic!(
            "{parent_path} has no `{METHOD_SECTION_MARKER}` section — \
             re-run `python3 specs/.build-method-index.py` in the parent repository"
        )
    });
    if std::env::var("BLESS").as_deref() == Ok("1") {
        std::fs::write(snapshot_path, &section)
            .unwrap_or_else(|e| panic!("BLESS write {snapshot_path}: {e}"));
        return ProbeOutcome::Blessed;
    }
    let snapshot = std::fs::read_to_string(snapshot_path)
        .unwrap_or_else(|e| panic!("read snapshot {snapshot_path}: {e}"));
    if let Some(drift) = snapshot_drift(&snapshot, &section) {
        panic!(
            "specs-snapshot/method-spec-index.md drifted from the parent specs/INDEX.md — \
             re-run `BLESS=1 cargo test -p did-btcr2 --test conformance \
             parent_index_method_section_matches_snapshot` then curate: {drift}"
        );
    }
    ProbeOutcome::Checked
}

// ---------------------------------------------------------------------------
// Curated requirement table (human-judged Singleton applicability)
// ---------------------------------------------------------------------------

/// Whether the MUST a Covered or Partial row indexes prescribes a refusal.
#[derive(Clone, Copy)]
#[expect(
    clippy::enum_variant_names,
    reason = "`NotARejection` reads as the negation of a rejection, which is what it means"
)]
enum Rejection {
    /// The MUST is a refusal. Each pair in `errors` is a token and the tests
    /// that assert it. The token is the error in the form the tests assert at
    /// the resolution boundary: an `ErrorCode::<Code>`, or the
    /// problem-details `type` URI literal when the crate reports the error as
    /// more than one Rust value; or a crate-internal module error when the
    /// MUST names none. Each test is cited by the row and asserts its pair's
    /// token. A MUST enforced by more than one refusal lists each.
    Rejects {
        errors: &'static [(&'static str, &'static [&'static str])],
    },
    /// The MUST reads as a refusal, but no input reaches it in this crate; the
    /// string says why.
    PositiveOnly(&'static str),
    /// The MUST constrains what the crate produces or how it processes. This
    /// includes a "MUST NOT process" rule whose input the crate skips rather
    /// than refuses with an error.
    NotARejection,
}

/// Coverage status of a single method-spec MUST/SHALL row for the Singleton-only
/// milestone.
#[derive(Clone, Copy)]
enum Status {
    /// Exercised by one or more real, currently-asserting `#[test]`s, each
    /// checked against the crate source by
    /// [`every_covered_row_names_a_real_test`].
    Covered {
        tests: &'static [&'static str],
        rejection: Rejection,
    },
    /// The crate implements some clauses of the MUST and not others. `tests`
    /// cover the implemented clauses; `missing` names the missing clause and
    /// who owns it.
    Partial {
        tests: &'static [&'static str],
        missing: &'static str,
        rejection: Rejection,
    },
    /// Applies only to the producer side, the parties that make what a
    /// resolver reads: what aggregation participants, an aggregation service
    /// or a producer of stored content must do. This crate resolves; it does
    /// not aggregate or produce. Deferred to a future milestone.
    DeferredProducerSide,
    /// Out of scope for this method implementation, with a reason.
    NotApplicable(&'static str),
    /// Applies to the Singleton scope and is NOT implemented by the crate.
    /// Listed so the matrix cannot claim conformance it does not have; the
    /// string names concretely what is missing.
    Gap(&'static str),
}

/// One curated conformance row.
struct ConformanceRow {
    /// Stable ID: `<file-stem>:<slug>`. The slug disambiguates rows that share a
    /// normalized text prefix (e.g. the two identical INVALID_DID error rows).
    id: &'static str,
    /// Source method-spec file (matches the INDEX `did-btcr2/src/<file>` field).
    file: &'static str,
    /// Keyword (`MUST` / `MUST NOT`).
    keyword: &'static str,
    /// Normalized statement-text prefix — the join key against the INDEX guard.
    /// MUST equal `normalize_prefix(<the INDEX snippet>)` exactly.
    prefix: &'static str,
    /// Coverage disposition.
    status: Status,
}

/// The curated Singleton conformance table.
///
/// One row per method-spec MUST/SHALL line in the vendored snapshot (98 rows).
/// `prefix` values are the normalized 80-char join keys; they MUST match the
/// INDEX guard's `normalize_prefix` output for the corresponding snippet (the
/// `index_guard` + `curated_len_matches_parsed_must_rows` tests enforce this).
const CURATED: &[ConformanceRow] = &[
    // ---- algorithms.md (identifier encode/decode) --------------------------
    ConformanceRow {
        id: "algorithms.md:encode-invalid-did-on-error",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "any errors encountered during this algorithm must raise an [`invalid_did`] error",
        // The boundary table drives every identifier failure class, encode and
        // decode, through the resolution boundary and asserts each one reports
        // INVALID_DID, not the identifier module's local variant.
        status: Status::Covered {
            tests: &[
                "identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDid",
                    &[
                        "identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:key-or-hash-genesis-bytes-variant",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "`key_or_hash` must be one of the supported [genesis bytes] variants defined in t",
        // One pinned encode per genesis bytes variant: the external (hash) form
        // reproduces the mutinynet vector, and the key form reproduces the spec's
        // generator-point example, so a truncated hash or a key without its
        // parity prefix changes the string.
        status: Status::Covered {
            tests: &[
                "identifier::pinned_mutinynet_vector_tests::encode_reproduces_spec_string",
                "identifier::pinned_key_based_spec_example_tests::key_based_spec_example_encodes_from_the_generator_point",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "algorithms.md:version-number-must-be-1",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "the `version_number` value must be `1`, declaring the encoding follows this spec",
        status: Status::Covered {
            tests: &["identifier::tests::test_encode_decode_key_based"],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "algorithms.md:reserved-network-values-not-encoded",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST NOT",
        prefix: "`reserved` network values must not be encoded until this specification assigns t",
        // Both places a network value enters encoding refuse a reserved one:
        // building the components and the encoder itself.
        status: Status::Covered {
            tests: &[
                "identifier::tests::did_components_new_rejects_out_of_range_custom_network",
                "identifier::tests::encode_did_identifier_rejects_out_of_range_custom_network",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidNetwork",
                    &[
                        "identifier::tests::did_components_new_rejects_out_of_range_custom_network",
                        "identifier::tests::encode_did_identifier_rejects_out_of_range_custom_network",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:encode-method-specific-id-lowercase",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "encode the unencoded data bytes with bech32m [^3] to produce the `method-specifi",
        status: Status::Covered {
            tests: &["identifier::pinned_mutinynet_vector_tests::encode_reproduces_spec_string"],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "algorithms.md:method-specific-id-bech32m-conformant",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "[^3]: the `method-specific-id` must be conformant to bech32m , which extends bec",
        // Malformed strings, a Bech32 (not Bech32m) checksum, non-zero padding
        // bits and a dangling final 5-bit group are each refused; the checksum
        // test asserts the typed Bech32-versus-Bech32m refusal.
        status: Status::Covered {
            tests: &[
                "identifier::tests::test_from_str_rejects_malformed_bech32",
                "identifier::tests::bech32_checksum_is_rejected_and_bech32m_is_accepted",
                "identifier::tests::non_zero_padding_bits_are_rejected",
                "identifier::tests::final_group_of_five_bits_is_rejected",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "NotBech32m",
                    &["identifier::tests::bech32_checksum_is_rejected_and_bech32m_is_accepted"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:decode-invalid-did-on-error",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "any errors encountered during this algorithm must raise an [`invalid_did`] error",
        // The boundary table and the error bridge both assert that a decode
        // failure reaches the caller as INVALID_DID.
        status: Status::Covered {
            tests: &[
                "identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did",
                "error::tests::identifier_errors_bridge_to_the_resolution_vocabulary",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDid",
                    &[
                        "identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did",
                        "error::tests::identifier_errors_bridge_to_the_resolution_vocabulary",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:identifier-processed-per-resolution",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "a **did:btcr2** identifier must be processed according to the did resolution alg",
        // The DID Resolution split between a DID that is not `did:btcr2` and a
        // malformed one: the prefix and DID Core ABNF checks, and the suite
        // inputs that must give `methodNotSupported` versus `invalidDid`.
        status: Status::Covered {
            tests: &[
                "identifier::tests::test_invalid_prefix",
                "identifier::tests::did_syntax_rows_follow_the_did_core_abnf",
                "error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "algorithms.md:decode-method-specific-id-lowercase",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "the `method-specific-id` must be lowercase. decode it as a bech32m encoded strin",
        status: Status::Covered {
            tests: &[
                "identifier::tests::parse_did_identifier_rejects_uppercase_method_specific_id",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidDidFormat",
                    &[
                        "identifier::tests::parse_did_identifier_rejects_uppercase_method_specific_id",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:btcr2-version-zero-version-number",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "* `btcr2_version` must be `0`. introduce `version_number` as `btcr2_version + 1`",
        status: Status::Covered {
            tests: &[
                "identifier::tests::test_encode_decode_key_based",
                "identifier::tests::test_id_type_rejects_invalid_version",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidVersion",
                    &["identifier::tests::test_id_type_rejects_invalid_version"],
                )],
            },
        },
    },
    // The cited test maps every row of Table 1 (bitcoin=0 .. mutinynet=5 and
    // custom 12..=15) in both directions, and rejects reserved 6..=11 and
    // everything above 15.
    ConformanceRow {
        id: "algorithms.md:network-name-integer-representable",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "the `network_name` value declares which bitcoin network anchors the identifier.",
        status: Status::Covered {
            tests: &["identifier::tests::test_network_conversion"],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "algorithms.md:network-value-handled-per-table",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "* `network_value` must be handled according to its row in table 1: network value",
        // Table 1 in both directions, and a reserved network nibble refused
        // when it arrives inside a DID string rather than as a bare value.
        status: Status::Covered {
            tests: &[
                "identifier::tests::test_network_conversion",
                "identifier::tests::reserved_network_nibble_is_rejected_through_parse",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidNetwork",
                    &[
                        "identifier::tests::test_network_conversion",
                        "identifier::tests::reserved_network_nibble_is_rejected_through_parse",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:reserved-network-value-rejected-on-decode",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "* a `reserved` value (`6`..`11`) must be rejected until this specification assig",
        status: Status::Covered {
            tests: &[
                "identifier::tests::test_custom_network",
                "identifier::tests::reserved_network_nibble_is_rejected_through_parse",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidNetwork",
                    &[
                        "identifier::tests::test_custom_network",
                        "identifier::tests::reserved_network_nibble_is_rejected_through_parse",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:hrp-k-or-x",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "* the `hrp` must be either `\"k\"` or `\"x\"`.",
        status: Status::Covered {
            tests: &["identifier::tests::hrp_other_than_k_or_x_is_rejected"],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidHrp",
                    &["identifier::tests::hrp_other_than_k_or_x_is_rejected"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:hrp-k-genesis-bytes-33-byte",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "if the `hrp` is `\"k\"` (key-based **btcr2:did** identifier), `key_or_hash` must b",
        // A `k` payload of any length but 33 bytes is refused, 33 bytes that
        // are not a curve point are refused, and the spec example decodes to
        // the exact compressed generator point.
        status: Status::Covered {
            tests: &[
                "identifier::tests::test_encode_decode_key_based",
                "identifier::tests::hrp_k_genesis_bytes_other_than_33_are_rejected",
                "identifier::tests::did_with_non_curve_point_payload_is_rejected",
                "identifier::pinned_key_based_spec_example_tests::key_based_spec_example_decodes_to_the_generator_point",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidGenesisLength",
                    &["identifier::tests::hrp_k_genesis_bytes_other_than_33_are_rejected"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:hrp-x-genesis-bytes",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "if the `hrp` is `\"x\"` ([genesis document]-based **btcr2:did** identifier), `key_",
        status: Status::Covered {
            tests: &[
                "identifier::tests::test_encode_decode_external",
                "identifier::tests::hrp_x_genesis_bytes_other_than_32_are_rejected",
                "identifier::pinned_mutinynet_vector_tests::decode_matches_spec_version_network_genesis",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidGenesisLength",
                    &["identifier::tests::hrp_x_genesis_bytes_other_than_32_are_rejected"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:decoding-inverts-encoding",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "decoding inverts encoding exactly: passing the `version_number`, `network_name`,",
        // Decode then re-encode returns the input string for every spec example
        // and every test-suite DID; a string that is not the encoder's output
        // (a Bech32 checksum) is refused rather than decoded.
        status: Status::Covered {
            tests: &[
                "identifier::decoding_round_trip_tests::decoding_inverts_encoding_for_every_spec_example",
                "identifier::decoding_round_trip_tests::decoding_inverts_encoding_for_every_test_suite_did",
                "identifier::tests::bech32_checksum_is_rejected_and_bech32m_is_accepted",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "algorithms.md:smt-proof-fields-decoded-before-hashing",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "`bitat(i)` of a 32-byte value counts from left to right. `bitat(0)` is the most",
        // The SMT Proof parse keeps the decoded bytes of every member (`id`,
        // `nonce`, `updateId`, `collapsed` and each `hashes` entry), and
        // verification hashes those, never the base64url text
        // (algorithms.md:147). The unit tests pin `bitAt`'s bit order, parse
        // the specification's two example proofs to their decoded bytes and
        // verify them, and show that a verified proof, and the resolver after
        // it, announces the decoded `updateId`. A proof whose leaf was built
        // over the nonce's text bytes fails as a root mismatch: the nonce is
        // the member whose decoded length is free (algorithms.md:145), while
        // the text of a 32-byte member would fail its length check first. The
        // vector driver resolves the SMT test vectors whose proofs verify
        // (sets 11a, 11b, 12a, 12b, 25a, 25b and 25c), which verify only over
        // decoded bytes.
        status: Status::Covered {
            tests: &[
                "smt::tests::bit_at_counts_from_the_most_significant_bit_of_the_first_byte",
                "smt::tests::the_spec_example_proofs_parse_to_their_decoded_bytes",
                "smt::tests::the_spec_example_proof_with_nonce_and_update_id_verifies",
                "smt::tests::the_spec_example_proof_without_nonce_or_update_id_verifies",
                "smt::tests::a_verified_proof_announces_its_decoded_update_id_or_none",
                "smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification",
                "resolver::tests::smt_proofs::an_smt_proof_with_an_update_id_announces_the_decoded_update_id",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "RootMismatch",
                    &["smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "algorithms.md:smt-proof-verification-false-conditions",
        file: "did-btcr2/src/algorithms.md",
        keyword: "MUST",
        prefix: "the result of the algorithm must be `false` if any of the following conditions a",
        // One unit test per condition of algorithms.md:175-181, each failing
        // verification with its own error: an `updateId` that does not decode
        // to 32 bytes, in a leaf with a `nonce` and in an `updateId`-only
        // leaf; a `collapsed` that does not; a `hashes` entry that does not;
        // `hashes` entries and `1` bits of `collapsed` not numbering 256; and
        // a `0` bit of `collapsed` whose `hashes` entry is that level's cached
        // zero. The resolver raises INVALID_SIGNAL_DATA for a proof that does
        // not verify (resolve.md:181). The vector driver resolves the positive
        // SMT test vectors through these checks, and the n29 sets, whose
        // proof's computed root is not the signal's root, to
        // INVALID_SIGNAL_DATA.
        status: Status::Covered {
            tests: &[
                "smt::tests::an_update_id_that_is_not_32_bytes_fails_verification",
                "smt::tests::an_update_id_only_leaf_whose_update_id_is_not_32_bytes_fails_verification",
                "smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification",
                "smt::tests::a_hashes_entry_that_is_not_32_bytes_fails_verification",
                "smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification",
                "smt::tests::an_uncollapsed_cached_zero_fails_verification",
                "resolver::tests::smt_proofs::an_smt_proof_that_does_not_verify_is_invalid_signal_data",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "UpdateIdLength",
                        &[
                            "smt::tests::an_update_id_that_is_not_32_bytes_fails_verification",
                            "smt::tests::an_update_id_only_leaf_whose_update_id_is_not_32_bytes_fails_verification",
                        ],
                    ),
                    (
                        "CollapsedLength",
                        &["smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification"],
                    ),
                    (
                        "HashLength",
                        &["smt::tests::a_hashes_entry_that_is_not_32_bytes_fails_verification"],
                    ),
                    (
                        "Count",
                        &[
                            "smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification",
                        ],
                    ),
                    (
                        "UncollapsedCachedZero",
                        &["smt::tests::an_uncollapsed_cached_zero_fails_verification"],
                    ),
                    (
                        "ErrorCode::InvalidSignalData",
                        &[
                            "resolver::tests::smt_proofs::an_smt_proof_that_does_not_verify_is_invalid_signal_data",
                        ],
                    ),
                ],
            },
        },
    },
    // ---- appendix/optimized-smt.md (SMT) ------------------------------------
    ConformanceRow {
        id: "optimized-smt.md:smt-proof-fields-decoded-before-hashing",
        file: "did-btcr2/src/appendix/optimized-smt.md",
        keyword: "MUST",
        prefix: "throughout this appendix, `hash()` denotes sha-256 over a byte sequence. the byt",
        // The appendix's restatement of algorithms.md:147
        // (optimized-smt.md:132): the values a proof carries are decoded
        // before any hashing. The cached zero of level 0 is the hash of 64
        // zero bytes; the specification's two example trees, rebuilt from their
        // seeds, have the example proofs' `id`s as roots; the example proofs
        // parse to their decoded bytes; and a proof whose leaf was built over
        // the nonce's text bytes fails as a root mismatch. The vector driver
        // resolves the SMT test vectors whose proofs verify (sets 11a, 11b,
        // 12a, 12b, 25a, 25b and 25c) only over decoded bytes.
        status: Status::Covered {
            tests: &[
                "smt::tests::the_cached_zero_of_level_0_is_the_hash_of_64_zero_bytes",
                "smt::tests::the_spec_example_trees_rebuild_to_their_proof_ids",
                "smt::tests::the_spec_example_proofs_parse_to_their_decoded_bytes",
                "smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "RootMismatch",
                    &["smt::tests::a_proof_built_over_the_nonce_text_bytes_fails_verification"],
                )],
            },
        },
    },
    // ---- appendix/privacy-considerations.md --------------------------------
    ConformanceRow {
        id: "privacy-considerations.md:test-suite-consensus-splits",
        file: "did-btcr2/src/appendix/privacy-considerations.md",
        keyword: "MUST",
        prefix: "in order to prevent consensus splits, **did:btcr2** needs a particularly good te",
        status: Status::NotApplicable(
            "non-normative test-suite design guidance, not an implementable method behavior",
        ),
    },
    ConformanceRow {
        id: "privacy-considerations.md:smt-aggregation-service-path",
        file: "did-btcr2/src/appendix/privacy-considerations.md",
        keyword: "MUST",
        prefix: "within [smt beacons][smt beacon], the did is used as a path to an [smt] leaf nod",
        status: Status::DeferredProducerSide,
    },
    // ---- appendix/security-considerations.md -------------------------------
    ConformanceRow {
        id: "security-considerations.md:avoid-late-publishing",
        file: "did-btcr2/src/appendix/security-considerations.md",
        keyword: "MUST",
        prefix: "**did:btcr2** was designed to avoid [late publishing] such that, independent of",
        // Late publishing is avoided by processing every signal in block order
        // and refusing to skip one: a signal without its update ends
        // resolution (also when the requested version is the genesis one and
        // when the sidecar's update hashes to something else), and a version
        // gap is refused even after a key rotation. The MUST is enforced by
        // two refusals: an out-of-order or skipped version is LATE_PUBLISHING,
        // and a signal without its update is MISSING_UPDATE_DATA.
        status: Status::Covered {
            tests: &[
                "resolver::tests::versions::unknown_signal_hash_raises_missing_update_data",
                "resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation",
                "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
                "resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "https://btcr2.dev/ns#LATE_PUBLISHING",
                        &[
                            "resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation",
                        ],
                    ),
                    (
                        "ErrorCode::MissingUpdateData",
                        &[
                            "resolver::tests::versions::unknown_signal_hash_raises_missing_update_data",
                            "resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data",
                            "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "security-considerations.md:invalidation-attacks",
        file: "did-btcr2/src/appendix/security-considerations.md",
        keyword: "MUST",
        prefix: "invalidation attacks are where adversaries are able to publish [beacon signals][",
        status: Status::Covered {
            tests: &[
                "resolver::tests::versions::unknown_signal_hash_raises_missing_update_data",
                "resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data",
                "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::MissingUpdateData",
                    &[
                        "resolver::tests::versions::unknown_signal_hash_raises_missing_update_data",
                        "resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data",
                        "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "security-considerations.md:updates-available-at-resolution",
        file: "did-btcr2/src/appendix/security-considerations.md",
        keyword: "MUST",
        prefix: "[btcr2 updates][btcr2 update] must be available to resolver at the time of resol",
        status: Status::NotApplicable(
            "an obligation on DID controllers (\"It is the responsibility of DID controllers to \
             persist this data\"); the resolver side, that missing data fails resolution, is \
             covered by `terminology.md:must-not-complete-resolution-if-data-missing` and \
             `security-considerations.md:invalidation-attacks`",
        ),
    },
    // ---- beacons/aggregate-beacons.md (aggregation, deferred) -------------
    ConformanceRow {
        id: "aggregate-beacons.md:participants-persist-nonce",
        file: "did-btcr2/src/beacons/aggregate-beacons.md",
        keyword: "MUST",
        prefix: "* participants must persist their `nonce` values.",
        status: Status::DeferredProducerSide,
    },
    ConformanceRow {
        id: "aggregate-beacons.md:service-received-responses",
        file: "did-btcr2/src/beacons/aggregate-beacons.md",
        keyword: "MUST",
        prefix: "once the [aggregation service] has received responses to an update opportunity f",
        status: Status::DeferredProducerSide,
    },
    ConformanceRow {
        id: "aggregate-beacons.md:smt-service-constructs-tree",
        file: "did-btcr2/src/beacons/aggregate-beacons.md",
        keyword: "MUST",
        prefix: "* for [smt beacons][smt beacon], the [aggregation service] constructs a [sparse",
        status: Status::DeferredProducerSide,
    },
    ConformanceRow {
        id: "aggregate-beacons.md:cas-participant-checks-index",
        file: "did-btcr2/src/beacons/aggregate-beacons.md",
        keyword: "MUST",
        prefix: "* for a [cas beacon], the [aggregation participant] checks that every registered",
        status: Status::DeferredProducerSide,
    },
    ConformanceRow {
        id: "aggregate-beacons.md:smt-participant-validates-index",
        file: "did-btcr2/src/beacons/aggregate-beacons.md",
        keyword: "MUST",
        prefix: "* for an [smt beacon], the [aggregation participant] validates that all the inde",
        status: Status::DeferredProducerSide,
    },
    // ---- beacons.md --------------------------------------------------------
    ConformanceRow {
        id: "beacons.md:process-each-found-signal",
        file: "did-btcr2/src/beacons.md",
        keyword: "MUST",
        prefix: "the resolver must process each [beacon signal] that find beacon signals fin",
        // The first test is the positive half: a signal Find Beacon Signals
        // finds is processed. The next two are the negative half: a
        // transaction below the `current_block_height` in force when its beacon
        // is scanned is not found, so it is not processed. The same line's
        // "the Beacon Type defines how Beacon Signals MUST be processed" is
        // exercised by the Singleton, CAS and SMT paths
        // (`beacons.md:resolvers-support-beacon-types`).
        //
        // What Find Beacon Signals finds is only a transaction that spends
        // from the Beacon Address (resolve.md:141): the four acceptance tests
        // pin that a payment to the beacon, a copy of a known announcement by
        // a third party, a signal spending from another beacon and a coinbase
        // input are not found, while an announcement whose spend a missing
        // prevout leaves undecided is refused and a missing prevout beside a
        // beacon prevout hides nothing. One transaction spending from two
        // beacons is one update. The tie test pins that the processing order
        // does not depend on the order the driver supplies the histories in;
        // resolve.md:195's sort has no MUST row of its own, so it is cited here.
        // The parked-update test pins that every found signal is processed,
        // not only the first: an update found below the height at which its
        // beacon was introduced is still applied once its turn comes.
        status: Status::Covered {
            tests: &[
                "resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied",
                "resolver::tests::rotation::a_conflicting_announcement_below_the_current_height_is_not_found",
                "resolver::tests::rotation::find_next_signals_skips_transactions_below_the_current_block_height",
                "resolver::tests::signals::a_third_party_payment_with_an_unknown_signal_is_not_a_beacon_signal",
                "resolver::tests::signals::a_third_party_copy_of_a_known_announcement_does_not_set_confirmations",
                "resolver::tests::signals::a_signal_spending_from_another_beacon_is_not_a_signal_of_this_one",
                "resolver::tests::signals::a_coinbase_input_does_not_make_a_beacon_signal",
                "resolver::tests::signals::a_signal_whose_beacon_prevout_was_left_out_is_a_driver_error",
                "resolver::tests::signals::a_left_out_prevout_beside_a_beacon_prevout_does_not_hide_the_signal",
                "resolver::tests::removed_beacons::a_same_block_tie_between_two_beacons_resolves_the_same_in_either_history_order",
                "resolver::tests::signals::one_transaction_spending_from_two_beacons_is_one_update_with_its_confirmations",
                "resolver::tests::rotation::a_parked_update_below_the_introducing_height_still_applies",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "beacons.md:active-beacons-in-service",
        file: "did-btcr2/src/beacons.md",
        keyword: "MUST",
        prefix: "the current, active, [btcr2 beacons][btcr2 beacon] of a did document are specifi",
        // The resolver scans the beacons the current document lists, and only
        // those: a beacon an update introduces is scanned from then on, a
        // removed one is not, and with two beacons in service both are scanned.
        status: Status::Covered {
            tests: &[
                "resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied",
                "resolver::tests::removed_beacons::a_signal_from_a_removed_beacon_is_ignored",
                "resolver::tests::rotation::a_parked_update_below_the_introducing_height_still_applies",
                "resolver::tests::removed_beacons::a_same_block_tie_between_two_beacons_resolves_the_same_in_either_history_order",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "beacons.md:resolvers-support-beacon-types",
        file: "did-btcr2/src/beacons.md",
        keyword: "MUST",
        prefix: "all **did:btcr2** did resolvers must support the [beacon types][beacon type] def",
        // The Singleton, CAS and SMT clauses. The first three tests resolve
        // through Singleton Beacons end to end and fail when the Singleton arm
        // stops processing. The next two resolve through a CAS Beacon, its
        // announcement naming the DID's update or naming none, and fail when
        // the CAS arm stops processing. The next three request an SMT Beacon
        // as a Singleton Beacon is requested, resolve an SMT signal whose
        // proof and update are in the sidecar, and scan an SMT Beacon an
        // update adds and apply its signal; they fail when the resolver
        // refuses an SMT Beacon. The vector driver resolves the CAS test
        // vectors (sets 09a, 09b, 10a and 10b announce through CAS Beacons)
        // and the SMT test vectors (sets 11a, 11b, 12a, 12b, 25a, 25b and 25c,
        // and the negatives n29, n30 and n31) from the in-repo CAS objects and
        // chain snapshots, and fails when a CAS signal is read as a Singleton
        // one or an SMT Beacon is refused.
        status: Status::Covered {
            tests: &[
                "resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied",
                "resolver::tests::signals::one_transaction_spending_from_two_beacons_is_one_update_with_its_confirmations",
                "resolver::tests::signals::pending_announcement_resolves_to_the_confirmed_version",
                "resolver::tests::cas_announcements::a_cas_signal_whose_announcement_and_update_are_in_the_sidecar_resolves_without_content",
                "resolver::tests::cas_announcements::a_cas_announcement_with_no_entry_for_the_did_announces_no_update",
                "resolver::tests::beacon_requests::an_smt_beacon_is_requested_like_a_singleton_beacon",
                "resolver::tests::smt_walk::an_smt_signal_whose_proof_and_update_are_in_the_sidecar_resolves_without_content",
                "resolver::tests::smt_walk::an_smt_beacon_an_update_adds_is_scanned_and_its_signal_applies",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    // ---- conformance.md ----------------------------------------------------
    ConformanceRow {
        id: "conformance.md:bcp14-keyword-interpretation",
        file: "did-btcr2/src/conformance.md",
        keyword: "MUST NOT",
        prefix: "the key words may, must, must not, recommended, should, and should not in this d",
        status: Status::NotApplicable(
            "BCP 14 boilerplate: names the RFC 2119 keywords and how to read them; imposes no \
             requirement on an implementation",
        ),
    },
    ConformanceRow {
        id: "conformance.md:conformant-to-did-core",
        file: "did-btcr2/src/conformance.md",
        keyword: "MUST",
        prefix: "implementations must be conformant to all normative statements in decentralized",
        status: Status::NotApplicable(
            "umbrella conformance statement over DID-Core/Resolution; covered transitively by \
             the specific rows below, not a single testable behavior",
        ),
    },
    // ---- data-structures.md ------------------------------------------------
    ConformanceRow {
        id: "data-structures.md:json-ld-conformance",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "concrete representations of these data structures must conform to the json-ld 1.",
        status: Status::NotApplicable(
            "JSON-LD 1.1 layer is out of scope (see PROJECT.md Out of Scope); JCS hashing needs \
             are met without a general JSON-LD conformance layer",
        ),
    },
    ConformanceRow {
        id: "data-structures.md:base64url-no-pad-encoding",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "must be encoded as a string using `\"base64url\"` encoding without padding.",
        // The url-safe alphabet test serializes a hash whose encoding holds `-`
        // and `_`, so the standard alphabet or padding changes the literal; the
        // golden pins the hashes of a whole signed update byte for byte.
        status: Status::Covered {
            tests: &[
                "update::tests::unsigned_update_hashes_are_base64url_no_pad",
                "identifier::sha256_hash_serde_tests::sha256_hash_round_trips_as_base64url_no_pad",
                "identifier::sha256_hash_serde_tests::sha256_hash_serializes_with_the_url_safe_alphabet",
                "document::tests::update_format::golden_signed_update_bytes",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "data-structures.md:did-doc-required-properties",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "the following properties must be included:",
        // `@context` follows DID Core 1.1 §JSON-LD as well: the DID Core
        // context first, later entries strings or embedded context maps.
        status: Status::Covered {
            tests: &[
                "document::tests::parsing::missing_or_null_context_is_rejected",
                "document::tests::parsing::missing_top_level_id_is_rejected",
                "document::tests::genesis::a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve",
                "document::tests::parsing::a_context_whose_first_entry_is_not_did_core_is_rejected",
                "document::tests::parsing::a_context_without_the_btcr2_url_is_rejected",
                "document::tests::parsing::a_context_entry_that_is_neither_a_string_nor_an_object_is_rejected",
                "document::tests::parsing::an_update_removing_the_btcr2_context_is_invalid_did_update",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "JsonMissingKey",
                        &[
                            "document::tests::parsing::missing_or_null_context_is_rejected",
                            "document::tests::parsing::missing_top_level_id_is_rejected",
                        ],
                    ),
                    (
                        "ContextFirstEntry",
                        &[
                            "document::tests::parsing::a_context_whose_first_entry_is_not_did_core_is_rejected",
                        ],
                    ),
                    (
                        "ContextMissingBtcr2",
                        &["document::tests::parsing::a_context_without_the_btcr2_url_is_rejected"],
                    ),
                    (
                        "ContextEntryType",
                        &[
                            "document::tests::parsing::a_context_entry_that_is_neither_a_string_nor_an_object_is_rejected",
                        ],
                    ),
                    (
                        "ErrorCode::InvalidDidUpdate",
                        &[
                            "document::tests::parsing::an_update_removing_the_btcr2_context_is_invalid_did_update",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:relative-did-url-resolved-against-id",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "verification method references in this document may be relative did urls. did co",
        // A relative reference finds its method, and an entry written once
        // relative and once in full is one entry, repeated.
        status: Status::Covered {
            tests: &[
                "document::tests::verification_methods::apply_update_resolves_relative_did_url",
                "document::tests::repeated_items::an_update_whose_entries_are_equal_only_after_resolution_is_invalid_did_update",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::repeated_items::an_update_whose_entries_are_equal_only_after_resolution_is_invalid_did_update",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:source-target-hash-json-document-hashing",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "sha-256 hashes (`targethash` and `sourcehash`) must be produced using the [json",
        // A document holding an exponent float and keys outside the Basic
        // Multilingual Plane, where JCS and plain serialization disagree, pins
        // the hash to the JCS form; the cross-implementation golden and the
        // RFC 8785 vectors pin the canonicalization itself.
        status: Status::Covered {
            tests: &[
                "document::tests::update_format::golden_cross_implementation_signed_update_bytes",
                "document::tests::update_format::target_hash_is_the_jcs_hash_of_a_document_with_a_float_and_a_non_bmp_key",
                "jcs::tests::rfc8785_vectors_canonicalize_byte_exactly",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "data-structures.md:update-context-pinned-array",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `@context`: a context array. it must contain exactly the following context url",
        status: Status::Covered {
            tests: &[
                "document::tests::update_proofs::apply_update_rejects_unpinned_context",
                "update::tests::unsigned_update_has_four_contexts",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &["document::tests::update_proofs::apply_update_rejects_unpinned_context"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:patch-result-conformant-doc",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "result of applying the patch must be a conformant did document according to the",
        // A patch whose result is not a conformant document, signed by hand so
        // resolution sees it: it adds an embedded verification method without a
        // string `type` or `controller`, it repeats an entry of
        // `verificationMethod`, a verification relationship, `service`,
        // `alsoKnownAs` or `controller` (DID Core 1.1 defines each as a set), or
        // it repeats a service id (forbidden by Controlled Identifiers 1.0,
        // section 2.1.4).
        status: Status::Covered {
            tests: &[
                "document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update",
                "document::tests::repeated_items::an_update_that_repeats_an_entry_is_invalid_did_update",
                "document::tests::repeated_items::an_update_that_repeats_a_service_id_is_invalid_did_update",
                "document::tests::repeated_items::an_update_that_repeats_a_service_or_a_string_of_a_set_is_invalid_did_update",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update",
                        "document::tests::repeated_items::an_update_that_repeats_an_entry_is_invalid_did_update",
                        "document::tests::repeated_items::an_update_that_repeats_a_service_id_is_invalid_did_update",
                        "document::tests::repeated_items::an_update_that_repeats_a_service_or_a_string_of_a_set_is_invalid_did_update",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:target-version-id-plus-one",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "document. the `targetversionid` must be one more than the integer form of the `v",
        // An update whose `targetVersionId` skips a version is refused as late
        // publishing. The resolver reports that through its own walk error,
        // which maps to the late-publishing problem-details type the tests
        // compare.
        status: Status::Covered {
            tests: &[
                "resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation",
                "resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "https://btcr2.dev/ns#LATE_PUBLISHING",
                    &[
                        "resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation",
                        "resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:source-hash-applied-to",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `sourcehash`: sha-256 hash of the did document that the patch must be applied",
        status: Status::Covered {
            tests: &[
                "resolver::tests::versions::source_hash_mismatch_raises_invalid_did_update",
                "document::tests::signed_updates::apply_update_refuses_an_update_made_for_another_document",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "resolver::tests::versions::source_hash_mismatch_raises_invalid_did_update",
                        "document::tests::signed_updates::apply_update_refuses_an_update_made_for_another_document",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:target-hash-result-of-patch",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `targethash`: sha-256 hash of the did document that results from applying the",
        // Construction writes the hash of the patched document; application
        // refuses an update whose patched document does not hash to it.
        status: Status::Covered {
            tests: &[
                "document::tests::signed_updates::construct_signed_update_round_trips",
                "document::tests::update_proofs::apply_update_failure_after_patch_leaves_document_unchanged",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::update_proofs::apply_update_failure_after_patch_leaves_document_unchanged",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:data-integrity-config-properties",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "the following properties must be included in the data integrity config:",
        status: Status::Partial {
            tests: &[
                "document::tests::update_format::data_integrity_config_shape",
                "document::tests::update_format::data_integrity_config_is_the_full_literal",
            ],
            missing: "`invocationTarget`, the DID: `construct_signed_update` writes the other seven \
                 members and not this one (did-btcr2#379; the Gap row \
                 `data-structures.md:invocation-target-is-the-did`)",
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "data-structures.md:proof-context-equals-update-context",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `@context`: a context array. it must contain the same context urls, in the sam",
        status: Status::Covered {
            tests: &["document::tests::update_proofs::apply_update_rejects_proof_context_mismatch"],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::update_proofs::apply_update_rejects_proof_context_mismatch",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:capability-action-write",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "string must be set to `\"write\"`.",
        status: Status::Covered {
            tests: &[
                "document::tests::update_format::data_integrity_config_shape",
                "document::tests::update_proofs::apply_update_rejects_non_write_capability_action",
                "update::tests::an_update_whose_proof_lacks_capability_action_is_invalid_did_update",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::update_proofs::apply_update_rejects_non_write_capability_action",
                        "update::tests::an_update_whose_proof_lacks_capability_action_is_invalid_did_update",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:proof-purpose-capability-invocation",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "a [data integrity proof] with the `proofpurpose` set to `\"capabilityinvocation\"`",
        // Construction writes the purpose; application refuses another
        // purpose, a capability other than the DID's root capability, and a
        // proof that does not verify.
        status: Status::Covered {
            tests: &[
                "document::tests::signed_updates::construct_signed_update_round_trips",
                "document::tests::update_proofs::apply_update_rejects_non_capability_invocation_proof_purpose",
                "document::tests::update_proofs::apply_update_rejects_foreign_root_capability",
                "document::tests::update_proofs::apply_update_bad_proof_surfaces_invalid_did_update",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::update_proofs::apply_update_rejects_non_capability_invocation_proof_purpose",
                        "document::tests::update_proofs::apply_update_rejects_foreign_root_capability",
                        "document::tests::update_proofs::apply_update_bad_proof_surfaces_invalid_did_update",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:proof-value-detached-schnorr",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `proofvalue`: must be a detached schnorr signature produced according to schno",
        // The proof value is a base58btc multibase of 64 bytes, and the
        // cryptosuite's BIP340 signature over the hashed data verifies against
        // the signing key, so a signature over other bytes is caught.
        status: Status::Covered {
            tests: &[
                "document::tests::update_format::proof_value_is_base58btc_64_bytes",
                "cryptosuite::tests::verify_proof_round_trips_locally_signed",
                "cryptosuite::tests::test_bip340_sign_verify_round_trip",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "data-structures.md:smt-proofs-one-per-smt-signal",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `smtproofs`: optional array of [smt proofs][smt proof (data structure)]. it mu",
        // "One for each" Beacon Signal of an SMT Beacon (data-structures.md:279)
        // is a completeness rule, and the resolver's half of it is the
        // missing-proof raise: an SMT signal whose root no sidecar proof has
        // as its `id` is MISSING_UPDATE_DATA (resolve.md:179), with no content
        // round, since a proof is not content-addressed by its own hash. A
        // proof whose `id` is not 32 bytes never matches a root. The vector
        // driver resolves the n31 sets (no `smtProofs`) and the n30 sets (the
        // proof filed under another root) to MISSING_UPDATE_DATA. Writing the
        // sidecar is the DID controller's job, which this crate does not do.
        // Extra proofs under one root are judged by use-what-verifies
        // (dcdpr/did-btcr2#410), not refused.
        status: Status::Covered {
            tests: &[
                "resolver::tests::smt_proofs::an_smt_root_with_no_proof_is_missing_update_data",
                "resolver::tests::smt_proofs::a_proof_whose_id_is_not_32_bytes_never_matches_a_root",
                "resolver::tests::smt_walk::an_smt_signal_with_no_proof_in_the_sidecar_is_missing_update_data_without_a_content_round",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::MissingUpdateData",
                    &[
                        "resolver::tests::smt_proofs::an_smt_root_with_no_proof_is_missing_update_data",
                        "resolver::tests::smt_walk::an_smt_signal_with_no_proof_in_the_sidecar_is_missing_update_data_without_a_content_round",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:smt-proof-hashes-base64url",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "sha-256 hashes (`id`, `updateid`, `hashes`) must be `\"base64url\"` encoded withou",
        // The SMT Proof parse refuses an `id`, `updateId` or `hashes` entry
        // that is padded or holds a symbol outside the URL-safe alphabet, and
        // an `updateId` or `hashes` entry with non-zero pad bits, member by
        // member (an `id` with non-zero pad bits is ignored instead,
        // `resolve.md:ignore-smt-proof-with-non-zero-pad-bits`). A malformed
        // `updateId` or `hashes` entry makes a signal for the proof's root
        // INVALID_SIGNAL_DATA when no other proof under it verifies, and a
        // proof whose `id` does not decode is ignored. The vector driver
        // resolves the SMT test vectors, whose proofs carry well-formed
        // members.
        status: Status::Covered {
            tests: &[
                "smt::tests::every_smt_proof_parse_fault_is_its_own_variant",
                "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "NotBase64url",
                        &["smt::tests::every_smt_proof_parse_fault_is_its_own_variant"],
                    ),
                    (
                        "HashNotBase64url",
                        &["smt::tests::every_smt_proof_parse_fault_is_its_own_variant"],
                    ),
                    (
                        "ErrorCode::InvalidSignalData",
                        &[
                            "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:smt-proof-nonce-base64url",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `nonce`: optional 256-bit nonce, one for each index in each [beacon signal]. m",
        // The SMT Proof parse refuses a `nonce` that is padded, holds a symbol
        // outside the URL-safe alphabet or has non-zero pad bits, and a signal
        // for such a proof's root is INVALID_SIGNAL_DATA when no other proof
        // under it verifies. The vector driver resolves the SMT test vectors, whose proofs carry
        // well-formed nonces.
        status: Status::Covered {
            tests: &[
                "smt::tests::every_smt_proof_parse_fault_is_its_own_variant",
                "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "NotBase64url",
                        &["smt::tests::every_smt_proof_parse_fault_is_its_own_variant"],
                    ),
                    (
                        "ErrorCode::InvalidSignalData",
                        &[
                            "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:smt-proof-collapsed-bitmap",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `collapsed`: 256-bit bitmap with one bit for each level of the path from the l",
        // Verification fails for a `collapsed` that does not decode to 32
        // bytes, for `hashes` entries and `1` bits not numbering 256, and for
        // a `0` bit at a level whose sibling is the empty subtree (its
        // `hashes` entry is that level's cached zero), so the bit is `1` at
        // each such level. Bit `i` is `bitAt(i)`, counted from the most
        // significant bit of the first byte. The SMT Proof parse refuses a
        // `collapsed` that is padded, holds a symbol outside the URL-safe
        // alphabet or has non-zero pad bits, and a signal for such a proof's
        // root is INVALID_SIGNAL_DATA when no other proof under it verifies.
        // The vector driver resolves the SMT
        // test vectors, whose proofs carry well-formed bitmaps.
        status: Status::Covered {
            tests: &[
                "smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification",
                "smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification",
                "smt::tests::an_uncollapsed_cached_zero_fails_verification",
                "smt::tests::bit_at_counts_from_the_most_significant_bit_of_the_first_byte",
                "smt::tests::every_smt_proof_parse_fault_is_its_own_variant",
                "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "CollapsedLength",
                        &["smt::tests::a_collapsed_that_is_not_32_bytes_fails_verification"],
                    ),
                    (
                        "Count",
                        &[
                            "smt::tests::hashes_entries_and_collapsed_bits_not_numbering_256_fail_verification",
                        ],
                    ),
                    (
                        "UncollapsedCachedZero",
                        &["smt::tests::an_uncollapsed_cached_zero_fails_verification"],
                    ),
                    (
                        "NotBase64url",
                        &["smt::tests::every_smt_proof_parse_fault_is_its_own_variant"],
                    ),
                    (
                        "ErrorCode::InvalidSignalData",
                        &[
                            "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:smt-proof-hashes-sibling-nodes",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `hashes`: array of the sha-256 hashes of the non-empty sibling nodes on the pa",
        // The SMT Proof parse refuses a `hashes` entry that is padded, holds a
        // symbol outside the URL-safe alphabet or has non-zero pad bits,
        // naming its index, and a signal for such a proof's root is
        // INVALID_SIGNAL_DATA when no other proof under it verifies. `hashes` carries only non-empty siblings:
        // verification fails for an entry that is the cached zero of an
        // uncollapsed level. The vector driver resolves the SMT test vectors,
        // whose proofs carry well-formed entries.
        status: Status::Covered {
            tests: &[
                "smt::tests::every_smt_proof_parse_fault_is_its_own_variant",
                "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                "smt::tests::an_uncollapsed_cached_zero_fails_verification",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "HashNotBase64url",
                        &["smt::tests::every_smt_proof_parse_fault_is_its_own_variant"],
                    ),
                    (
                        "UncollapsedCachedZero",
                        &["smt::tests::an_uncollapsed_cached_zero_fails_verification"],
                    ),
                    (
                        "ErrorCode::InvalidSignalData",
                        &[
                            "resolver::tests::smt_proofs::a_malformed_smt_proof_is_invalid_signal_data_when_signalled",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:version-id-lexical-form",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `versionid`: optional ascii string representation of the specific version of a",
        // The core's `VersionId` is the only reader of the option's text. It
        // takes ASCII digits that do not start with `0`, up to 2^53 - 1, and
        // the test refuses a leading zero, a sign, any other character and a
        // value above the bound as INVALID_OPTIONS.
        status: Status::Covered {
            tests: &["options::tests::version_id_follows_its_lexical_rule"],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidOptions",
                    &["options::tests::version_id_follows_its_lexical_rule"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:version-time-lexical-form",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `versiontime`: optional xml datetime normalized to utc without sub-second deci",
        // The core's `VersionTime` is the only reader of the option's text. The
        // test accepts `YYYY-MM-DDThh:mm:ssZ` and refuses an offset, a
        // fraction, a lowercase or missing `T` or `Z`, hour 24, second 60 and
        // a date that does not exist as INVALID_OPTIONS.
        status: Status::Covered {
            tests: &["options::tests::version_time_has_one_form"],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidOptions",
                    &["options::tests::version_time_has_one_form"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:min-conf-lexical-form",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `minconf`: optional positive integer (minimum `1`). it must be either a string",
        // The core's `MinConf` is the only reader of the option. The first test
        // holds its text form to the rule of `versionId`; the second accepts a
        // JSON number with an integer value (`6`, `6.0`) and refuses one with
        // a fraction, one outside 1 to 2^53 - 1 and any other JSON type. Every
        // refusal is INVALID_OPTIONS.
        status: Status::Covered {
            tests: &[
                "options::tests::min_conf_follows_its_lexical_rule",
                "options::tests::min_conf_json_number_needs_an_integer_value",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidOptions",
                    &[
                        "options::tests::min_conf_follows_its_lexical_rule",
                        "options::tests::min_conf_json_number_needs_an_integer_value",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:sidecar-object-shape",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `sidecar`: [sidecar data (data structure)]. it must be a json object with no `",
        // Sidecar data that is not a JSON object, a `null` member, and an
        // `updates`, `casUpdates` or `smtProofs` member that is not an array,
        // are refused as INVALID_OPTIONS.
        status: Status::Covered {
            tests: &[
                "document::tests::sidecar::sidecar_data_is_an_object_not_an_array",
                "document::tests::sidecar::a_null_sidecar_member_is_invalid_options",
                "document::tests::sidecar::a_sidecar_array_member_must_be_an_array",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidOptions",
                    &[
                        "document::tests::sidecar::a_null_sidecar_member_is_invalid_options",
                        "document::tests::sidecar::a_sidecar_array_member_must_be_an_array",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:resolver-media-types",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "a **did:btcr2** resolver returning a bare did document must use the media type `",
        status: Status::Covered {
            tests: &[
                "resolver::tests::options::content_type_is_application_did_whatever_accept_holds",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "data-structures.md:sidecar-maps-dids-to-update-hashes",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "a data structure that maps dids to [btcr2 signed update] hashes. all [btcr2 sign",
        // The CAS Announcement. The resolver reads each entry as the JSON
        // Document Hash of the update it names: the sidecar's update table
        // is keyed by that hash, and fetched update content is checked
        // against it (`update_for`), so an entry that is another hash of the
        // update is refused. The three unit tests read an announcement from
        // the sidecar and from content the caller supplies; the vector
        // driver resolves the CAS test vectors whose updates are announced
        // through one, retrieved from CAS for sets 09a and 09b and from the
        // sidecar for sets 10a and 10b, and fails when the announcement's
        // entry for the DID is ignored.
        status: Status::Covered {
            tests: &[
                "resolver::tests::cas_announcements::a_cas_signal_whose_announcement_and_update_are_in_the_sidecar_resolves_without_content",
                "resolver::tests::cas_announcements::an_announcement_and_its_update_only_in_content_take_two_content_rounds",
                "resolver::tests::cas_announcements::an_announcement_entry_is_compared_with_the_update_json_document_hash",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "resolver::tests::cas_announcements::an_announcement_entry_is_compared_with_the_update_json_document_hash",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "data-structures.md:root-capability-map-only-properties",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "the root capability must be a map containing only the following properties:",
        status: Status::NotApplicable(
            "the crate builds no Root Capability object: deriving one is a MAY \
             (resolve.md:260); `proof.capability` is compared by string equality with the \
             derived URN (cited on `data-structures.md:root-capability-id-urn` and \
             `data-structures.md:proof-purpose-capability-invocation`)",
        ),
    },
    ConformanceRow {
        id: "data-structures.md:root-capability-context",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `@context`: must be the context string `\"https://w3id.org/zcap/v1\"`",
        status: Status::NotApplicable(
            "the crate builds no Root Capability object: deriving one is a MAY \
             (resolve.md:260); `proof.capability` is compared by string equality with the \
             derived URN (cited on `data-structures.md:root-capability-id-urn` and \
             `data-structures.md:proof-purpose-capability-invocation`)",
        ),
    },
    ConformanceRow {
        id: "data-structures.md:root-capability-id-urn",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `id`: must be a urn of the following format: `urn:zcap:root:${encodeuricompone",
        // The derived URN of two known DIDs equals a literal with the `:`
        // percent-encoded, and the signed-update golden carries the URN in its
        // proof.
        status: Status::Covered {
            tests: &[
                "zcap::tests::derive_root_capability_of_a_known_did_is_the_known_urn",
                "document::tests::update_format::golden_signed_update_bytes",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "data-structures.md:invocation-target-is-the-did",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `invocationtarget`: must be the `did`.",
        status: Status::Gap(
            "did-btcr2#379 requires the Data Integrity Config of an update proof to carry \
             `invocationTarget` equal to the DID: `construct_signed_update` does not write it and \
             `apply_update` does not check it (resolve.md:258). Blocked on the re-recorded test \
             suite, whose update vectors carry no `invocationTarget`",
        ),
    },
    ConformanceRow {
        id: "data-structures.md:root-capability-invocation-target",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `invocationtarget`: must be the `did`.",
        status: Status::NotApplicable(
            "the crate builds no Root Capability object: deriving one is a MAY \
             (resolve.md:260); `proof.capability` is compared by string equality with the \
             derived URN (cited on `data-structures.md:root-capability-id-urn` and \
             `data-structures.md:proof-purpose-capability-invocation`); the proof-level \
             `invocationTarget` is the Gap row \
             `data-structures.md:invocation-target-is-the-did`",
        ),
    },
    ConformanceRow {
        id: "data-structures.md:root-capability-controller",
        file: "did-btcr2/src/data-structures.md",
        keyword: "MUST",
        prefix: "- `controller`: must be the `did`.",
        status: Status::NotApplicable(
            "the crate builds no Root Capability object: deriving one is a MAY \
             (resolve.md:260); `proof.capability` is compared by string equality with the \
             derived URN (cited on `data-structures.md:root-capability-id-urn` and \
             `data-structures.md:proof-purpose-capability-invocation`)",
        ),
    },
    // ---- errors.md ---------------------------------------------------------
    ConformanceRow {
        id: "errors.md:problem-type-is-the-error-type-url",
        file: "did-btcr2/src/errors.md",
        keyword: "MUST",
        prefix: "each error below also has a type url in the namespace `https://btcr2.dev/ns#` an",
        // The type and the title of every did:btcr2 error are pinned as full
        // strings, and every code's type is in the namespace of the
        // specification that defines it; the binding's problem details read
        // them (`problem_response_takes_status_from_the_code`).
        status: Status::Covered {
            tests: &[
                "error::tests::error_code_wire_strings_are_pinned",
                "error::tests::no_problem_details_type_names_the_retired_host",
                "error::tests::error_wire_codes_match_spec_registry",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "errors.md:unreachable-service-not-reported-as-missing",
        file: "did-btcr2/src/errors.md",
        keyword: "MUST NOT",
        prefix: "a resolver that cannot reach a service it uses, such as a bitcoin rpc service or",
        status: Status::NotApplicable(
            "the specification forbids `NOT_FOUND`, `MISSING_GENESIS_DOCUMENT` and `MISSING_UPDATE_DATA` \
             for data the resolver could not look for, and counts a CAS service that takes the request \
             as reachable even when it holds no copy or the request times out, unless it reports that it \
             is unavailable. The core makes no network calls, so it cannot tell a service it could not \
             reach from content its caller left out of an answer. `did-btcr2-client` fails the resolve \
             instead of answering: `Error::ContentSource` or `Error::Transport`, with no specification \
             code (`a_failing_content_source_fails_the_resolve_without_a_spec_code`, \
             `a_content_source_failing_on_an_update_fails_the_resolve_without_a_spec_code`, \
             `transport_non_2xx_is_typed_error`). Its IPFS gateway source reports 404, 410 and 504 \
             (`gateway_answers_map_by_status`, `a_504_is_not_available_and_unread`) and a timeout \
             waiting for the response or its body (`a_response_or_body_timeout_is_not_available`, \
             `a_server_silent_after_the_request_is_a_response_timeout`, \
             `a_body_stalling_midway_is_a_body_timeout`) as not available, since the service took the \
             request; it reports every other answer (`a_503_is_a_failed_source`), a connection failure \
             and a resolve, connect or send timeout as a failed source \
             (`a_gateway_transport_failure_is_a_failed_source`, \
             `a_connect_phase_or_unclassified_timeout_is_a_failed_source`, \
             `a_gateway_with_no_listener_is_a_failed_source`). The HTTP binding answers `INTERNAL_ERROR` 500 \
             (`a_content_source_failure_answers_a_fixed_category`, \
             `an_unreachable_content_store_is_internal_and_a_missing_genesis_document_is_400`, \
             `backend_failures_answer_a_fixed_category`), and does for a gateway that fails \
             (`a_gateway_failure_answers_internal_error_without_the_gateway_url`)",
        ),
    },
    // ---- operations/create.md ----------------------------------------------
    ConformanceRow {
        id: "create.md:secp256k1-pubkey-genesis-bytes",
        file: "did-btcr2/src/operations/create.md",
        keyword: "MUST",
        prefix: "an secp256k1 public key can be used as the [genesis bytes]. the key must be",
        // The genesis bytes are the 33-byte compressed key: the spec's
        // generator-point example encodes to its pinned DID, and the create
        // vectors derive their expected DIDs from their keys.
        status: Status::Covered {
            tests: &[
                "document::tests::genesis::deterministically_generate",
                "identifier::tests::test_encode_decode_key_based",
                "identifier::pinned_key_based_spec_example_tests::key_based_spec_example_encodes_from_the_generator_point",
                "resolver::tests::vectors::derivation::op_vectors_create_derives_expected_did",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "create.md:genesis-document-hashed",
        file: "did-btcr2/src/operations/create.md",
        keyword: "MUST",
        prefix: "a [genesis document] can be used as the [genesis bytes], but must be hashed",
        status: Status::Covered {
            tests: &["document::tests::parsing::test_from_external_intermediate"],
            rejection: Rejection::NotARejection,
        },
    },
    // ---- operations/deactivate.md ------------------------------------------
    ConformanceRow {
        id: "deactivate.md:add-deactivated-true",
        file: "did-btcr2/src/operations/deactivate.md",
        keyword: "MUST NOT",
        prefix: "to deactivate a **did:btcr2** identifier, the did controller must add the proper",
        // The deactivate update adds `deactivated: true` to the document. A
        // resolver MUST NOT apply an update to a deactivated document: this
        // resolver drops the updates past the deactivated version and keeps
        // going, so it applies none of them, even when signals follow it, and
        // still reports a conflicting duplicate of the deactivating update.
        status: Status::Covered {
            tests: &[
                "document::tests::signed_updates::deactivate_update_round_trip",
                "resolver::tests::beacon_scan::a_deactivated_genesis_document_stops_before_applying_any_update",
                "resolver::tests::deactivation::a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing",
                "resolver::tests::deactivation::a_matching_duplicate_of_the_deactivating_update_resolves_deactivated",
                "resolver::tests::deactivation::an_update_after_deactivation_is_never_applied_or_judged",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    // ---- operations/resolve.md ---------------------------------------------
    ConformanceRow {
        id: "resolve.md:input-through-decode-and-sidecar",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "the resolver must first check `did` as the did resolution algorithm does . raise",
        // `Did::from_str` checks the DID syntax, then the method, and only
        // then decodes the method-specific id: input that is not DID syntax
        // is INVALID_DID and a DID of another method METHOD_NOT_SUPPORTED,
        // whatever its method-specific id.
        // Resolution reads its updates from the sidecar lookup table and its
        // genesis document from the sidecar, refusing one whose hash is not
        // the DID's genesis bytes as INVALID_OPTIONS (resolve.md:86).
        // For an `x1` DID whose sidecar lacks the genesis document, the chain
        // tip and `esplora_url` are checked when the resolver is built, before
        // the genesis document is established, so a resolution missing either
        // is INVALID_OPTIONS before Process Sidecar Data runs. They are
        // preconditions of this implementation, not steps of the
        // specification; a sidecar genesis document is still judged first.
        // Ordering tests:
        // `document::tests::supplied_genesis::a_pending_genesis_without_a_chain_tip_is_invalid_options`,
        // `document::tests::supplied_genesis::a_pending_genesis_without_an_esplora_url_is_invalid_options`,
        // `document::tests::supplied_genesis::a_sidecar_genesis_is_judged_before_the_options`.
        status: Status::Covered {
            tests: &[
                "error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported",
                "error::tests::the_did_syntax_and_method_are_checked_before_decoding",
                "identifier::tests::test_invalid_prefix",
                "identifier::tests::did_syntax_rows_follow_the_did_core_abnf",
                "identifier::tests::unsupported_method_is_reported_by_name",
                "resolver::tests::options::sidecar_lookup_table_keyed_by_jcs_hash",
                "resolver::tests::signals::pending_announcement_resolves_to_the_confirmed_version",
                "document::tests::genesis::resolve_external_rejects_a_genesis_document_the_did_did_not_commit_to",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "ErrorCode::InvalidDid",
                        &[
                            "error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported",
                            "error::tests::the_did_syntax_and_method_are_checked_before_decoding",
                        ],
                    ),
                    (
                        "ErrorCode::MethodNotSupported",
                        &[
                            "error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported",
                            "error::tests::the_did_syntax_and_method_are_checked_before_decoding",
                            "identifier::tests::unsupported_method_is_reported_by_name",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "resolve.md:parse-did-with-decoding-algorithm",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "the `did` must be parsed with the [did-btcr2 identifier decoding] algorithm to r",
        status: Status::Covered {
            tests: &[
                "identifier::pinned_mutinynet_vector_tests::decode_matches_spec_version_network_genesis",
                "identifier::pinned_key_based_spec_example_tests::key_based_spec_example_decodes_to_the_generator_point",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "resolve.md:invalid-did-on-decode-error",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "`network`, and `genesis_bytes`. an [`invalid_did`] error must be raised in respo",
        status: Status::Covered {
            tests: &[
                "error::tests::identifier_errors_bridge_to_the_resolution_vocabulary",
                "error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported",
                "identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDid",
                    &[
                        "error::tests::identifier_errors_bridge_to_the_resolution_vocabulary",
                        "error::tests::suite_inputs_split_into_invalid_did_and_method_not_supported",
                        "identifier::invalid_did_boundary_tests::identifier_encode_and_decode_failures_surface_as_invalid_did",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "resolve.md:ignore-smt-proof-with-non-zero-pad-bits",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "whether or not it builds `smt_lookup_table`, the resolver must ignore a proof in",
        // The crate ignores a proof whose `id` does not decode for any reason,
        // non-zero pad bits (RFC 4648 §3.5) among them: it is left out of the
        // lookup table keyed by decoded `id`, counted, and kept so the sidecar
        // re-serializes verbatim, whatever its other members hold
        // (did-btcr2#390). The parse reports
        // such an `id` as its own fault, distinct from a malformed one. The
        // resolver counts the ignored proofs in the MISSING_UPDATE_DATA detail
        // of a root left with no proof. No test-suite set has a proof with a
        // pad-bit `id`, so the vector driver shows the zero-pad path through
        // the SMT test vectors and the unit tests show the ignore.
        status: Status::Covered {
            tests: &[
                "document::tests::sidecar::a_proof_whose_id_has_non_zero_pad_bits_is_ignored_and_kept",
                "smt::tests::a_pad_bit_id_is_reported_whatever_the_other_members_hold",
                "resolver::tests::smt_proofs::an_smt_proof_whose_id_does_not_decode_is_ignored",
                "resolver::tests::smt_proofs::an_smt_root_whose_proofs_were_ignored_counts_them",
                "resolver::tests::smt_walk::an_smt_signal_whose_only_proof_has_a_pad_bit_id_names_the_ignored_proof",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "resolve.md:process-genesis-document-placeholder",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "serialize the [genesis document], from `sidecar.genesisdocument` or from [cas],",
        // Every placeholder is replaced by the DID in the genesis document's
        // JCS text, one written with a JSON escape too; a genesis document
        // that names another DID, or does not conform once rendered, is
        // refused. With no sidecar genesis document the resolver asks its
        // caller for the genesis document by hash and checks the answered
        // bytes. The client fetches the genesis document by its CID from a
        // content source when it has one (tested against an in-process
        // content store); the CLI, the HTTP binding and chain-capture give it
        // none, so they answer not available and the resolution is
        // MISSING_GENESIS_DOCUMENT.
        // A genesis document whose `id` is not the DID once the placeholder is
        // replaced is INVALID_DID_DOCUMENT, on create and on resolve.
        status: Status::Covered {
            tests: &[
                "document::tests::parsing::test_from_external_intermediate",
                "document::tests::genesis::an_escaped_placeholder_in_the_genesis_text_is_substituted_like_a_plain_one",
                "document::tests::supplied_genesis::a_genesis_number_is_resolved_in_its_rfc_8785_spelling",
                "document::tests::supplied_genesis::a_genesis_with_numbers_resolves_alike_from_the_sidecar_and_from_content",
                "document::tests::genesis::a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve",
                "document::tests::genesis::resolve_external_reports_a_non_conformant_genesis_as_invalid_did_document",
                "document::tests::genesis::an_escaped_placeholder_key_that_collides_with_the_did_is_refused",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidDocument",
                    &[
                        "document::tests::genesis::a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve",
                        "document::tests::genesis::resolve_external_reports_a_non_conformant_genesis_as_invalid_did_document",
                        "document::tests::genesis::an_escaped_placeholder_key_that_collides_with_the_did_is_refused",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "resolve.md:render-initial-did-document-bitcoin-uri",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "render the [initial did document] template with these values (bitcoin addresses",
        // The spec's example key-based DID renders the spec's example Initial
        // DID Document, each beacon's `bitcoin:` URI under its own service id;
        // the generated document's beacons are read back through the public
        // accessors.
        status: Status::Covered {
            tests: &[
                "document::tests::beacons::beacons_accessor",
                "document::tests::beacons::the_spec_example_key_based_did_renders_the_spec_initial_document",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "resolve.md:parse-rendered-template-conformant-doc",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "parse the rendered template as json to form `current_document`. the resulting [d",
        status: Status::Covered {
            tests: &["document::tests::genesis::deterministically_generate"],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "resolve.md:signal-confirmed-min-conf",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST NOT",
        prefix: "a transaction must be included in a bitcoin block and have at least `resolutiono",
        // The 5-vs-6 boundary under the default `minConf`, the `minConf: 1`
        // override, and the unconfirmed-mempool half. A block above the
        // caller's chain tip has zero confirmations, so it is not a signal
        // even at `minConf: 1`, and a mempool transaction is not processed at
        // `minConf: 1` while the same transaction confirmed at the tip is.
        status: Status::Covered {
            tests: &[
                "resolver::tests::confirmations::signal_below_min_conf_is_skipped_and_at_min_conf_applies",
                "resolver::tests::confirmations::min_conf_one_applies_a_one_confirmation_signal",
                "resolver::tests::signals::unconfirmed_needed_signal_is_skipped",
                "resolver::tests::signals::pending_announcement_resolves_to_the_confirmed_version",
                "resolver::tests::options::a_block_above_the_chain_tip_is_not_yet_a_signal_at_min_conf_one",
                "resolver::tests::confirmations::an_unconfirmed_signal_at_the_tip_is_not_processed_at_min_conf_one",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "resolve.md:update-hash-compared-to-signal",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "* the resolver must hash the update with the [json document hashing] algorithm.",
        // Sidecar arm, by construction: `build_update_lookup_table`, the one
        // builder of the sidecar's `update_lookup_table`, keys each update by
        // the JSON Document Hash of its wire JSON, so an
        // update that does not hash to the signal bytes is absent from the
        // table and the signal is MISSING_UPDATE_DATA; it is never applied.
        // Test code that inserts under a foreign hash (e.g.
        // `unconfirmed_needed_signal_is_skipped`) is test-only. CAS arm: an
        // update retrieved from CAS (content the caller supplies) whose JSON
        // Document Hash is not the signal is INVALID_DID_UPDATE
        // (`update_from_content`), proven by the pretty-printed update whose
        // raw hash matches; the vector driver applies the updates of the CAS
        // test vectors retrieved from CAS through that comparison. SMT arm: an
        // SMT Proof's decoded `updateId` names the update (resolve.md:181). A
        // sidecar update is found under its JSON Document Hash, and content
        // is held to it: an SMT-named update whose JSON Document Hash differs
        // is INVALID_DID_UPDATE. The unit tests resolve an SMT-named update
        // from the sidecar and from one content round, and refuse one not in
        // JCS form; the vector driver applies the CAS-fetched updates of sets
        // 11a and 11b through that comparison.
        status: Status::Covered {
            tests: &[
                "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
                "resolver::tests::options::sidecar_lookup_table_keyed_by_jcs_hash",
                "resolver::tests::update_content::an_answered_update_not_in_jcs_form_is_invalid_did_update",
                "resolver::tests::smt_walk::an_answered_smt_named_update_not_in_jcs_form_is_invalid_did_update",
                "resolver::tests::smt_walk::an_smt_signal_whose_update_is_only_in_content_takes_one_content_round",
                "resolver::tests::smt_walk::an_smt_signal_whose_proof_and_update_are_in_the_sidecar_resolves_without_content",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::Rejects {
                errors: &[
                    (
                        "ErrorCode::MissingUpdateData",
                        &[
                            "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
                        ],
                    ),
                    (
                        "ErrorCode::InvalidDidUpdate",
                        &[
                            "resolver::tests::update_content::an_answered_update_not_in_jcs_form_is_invalid_did_update",
                            "resolver::tests::smt_walk::an_answered_smt_named_update_not_in_jcs_form_is_invalid_did_update",
                        ],
                    ),
                ],
            },
        },
    },
    ConformanceRow {
        id: "resolve.md:late-publishing-raised",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "* [`late_publishing`] error must be raised.",
        // The line's condition is a `targetVersionId` beyond the next version;
        // both tests reach it and compare the late-publishing problem-details
        // type.
        status: Status::Covered {
            tests: &[
                "resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing",
                "resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "https://btcr2.dev/ns#LATE_PUBLISHING",
                    &[
                        "resolver::tests::versions::version_time_after_a_skipped_version_is_late_publishing",
                        "resolver::tests::rotation::a_genuine_version_gap_still_raises_late_publishing_after_a_rotation",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "resolve.md:capability-invocation-entry-identifies-proof-vm",
        file: "did-btcr2/src/operations/resolve.md",
        keyword: "MUST",
        prefix: "the resolver must find the entry of `current_document.capabilityinvocation` that",
        status: Status::Covered {
            tests: &[
                "document::tests::verification_methods::apply_update_accepts_embedded_capability_invocation",
                "document::tests::signed_updates::apply_update_rejects_vm_not_in_capability_invocation",
                "document::tests::verification_methods::apply_update_rejects_embedded_object_with_foreign_id",
                "document::tests::ambiguous_methods::an_embedded_method_is_invoked_by_its_own_key",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::signed_updates::apply_update_rejects_vm_not_in_capability_invocation",
                        "document::tests::verification_methods::apply_update_rejects_embedded_object_with_foreign_id",
                    ],
                )],
            },
        },
    },
    // ---- operations/update.md ----------------------------------------------
    ConformanceRow {
        id: "update.md:apply-patch-invalid-did-update-on-failure",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "apply `jsonpatch` to `sourcediddocument` to create `targetdiddocument`. an [`inv",
        // The line's three refusals: a patch that fails to apply, a patch
        // that changes the document `id`, and a patch whose result is not a
        // conformant document.
        status: Status::Covered {
            tests: &[
                "document::tests::signed_updates::construct_signed_update_rejects_failing_patch",
                "document::tests::signed_updates::update_rejects_id_change",
                "document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::signed_updates::construct_signed_update_rejects_failing_patch",
                        "document::tests::signed_updates::update_rejects_id_change",
                        "document::tests::verification_methods::an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "update.md:target-version-id-from-fresh-resolution",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "`targetversionid` must be derived from the `versionid` returned in the [did docu",
        status: Status::NotApplicable(
            "a DID-controller operating rule: the library takes the current `versionId` as an \
             explicit argument (`construct_signed_update`, the client's `update`/`deactivate`) and \
             cannot observe whether the caller obtained it from a fresh resolution",
        ),
    },
    ConformanceRow {
        id: "update.md:source-did-document-from-fresh-resolution",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "`sourcediddocument` must be the [did document (data structure)] that the same fr",
        status: Status::NotApplicable(
            "a DID-controller operating rule: the library takes the source document as an \
             explicit argument and cannot observe whether the caller obtained it from a fresh \
             resolution",
        ),
    },
    ConformanceRow {
        id: "update.md:no-announcement-while-an-earlier-one-is-unresolved",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST NOT",
        prefix: "a did controller must not announce a [btcr2 signed update] if it cannot resolve",
        status: Status::NotApplicable(
            "a DID-controller operating rule: the library cannot see what a controller announced \
             earlier; the CLI refuses to announce while its `--sidecar` holds an update for a \
             later version than a fresh resolution returns, naming that update's \
             targetVersionId and hash (did-btcr2-cli)",
        ),
    },
    ConformanceRow {
        id: "update.md:unsigned-update-conformant",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "resulting [btcr2 unsigned update (data structure)] must be conformant to this sp",
        // The whole Unsigned Update equals a literal, so a missing, extra or
        // retyped member is caught; the update vectors pin the hashes.
        status: Status::Covered {
            tests: &[
                "update::tests::unsigned_update_has_four_contexts",
                "update::tests::unsigned_update_field_set",
                "update::tests::unsigned_update_hashes_are_base64url_no_pad",
                "resolver::tests::vectors::update_rows::op_vectors_update_signs_to_expected_hashes",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "update.md:invalid-did-update-capability-invocation-lacks-id",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "an [`invalid_did_update`] error must be raised if no entry of the `sourcediddocu",
        status: Status::Covered {
            tests: &[
                "document::tests::signed_updates::update_rejects_vm_not_in_capability_invocation",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::signed_updates::update_rejects_vm_not_in_capability_invocation",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "update.md:invalid-did-update-referenced-vm-missing",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "if that entry is a reference, find the verification method in the `sourcediddocu",
        // Both construction and application refuse a dangling reference, with
        // no methods and beside another method that carries the same key.
        status: Status::Covered {
            tests: &[
                "document::tests::verification_methods::construct_signed_update_rejects_reference_to_missing_verification_method",
                "document::tests::verification_methods::apply_update_rejects_reference_to_missing_verification_method",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::verification_methods::construct_signed_update_rejects_reference_to_missing_verification_method",
                        "document::tests::verification_methods::apply_update_rejects_reference_to_missing_verification_method",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "update.md:invalid-did-update-signing-method-checks",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "an [`invalid_did_update`] error must be raised if any of the following condition",
        // The signing method, referenced and embedded, on build and on apply
        // (held to the same checks at resolve.md:266-270): its type, its
        // controller and its key.
        status: Status::Covered {
            tests: &[
                "document::tests::verification_methods::apply_update_rejects_a_signing_method_that_is_not_a_multikey",
                "document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_that_is_not_a_multikey",
                "document::tests::verification_methods::apply_update_rejects_a_signing_method_controlled_by_another_did",
                "document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_controlled_by_another_did",
                "document::tests::verification_methods::apply_update_rejects_a_signing_method_whose_key_is_not_secp256k1",
                "document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_whose_key_is_not_secp256k1",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::InvalidDidUpdate",
                    &[
                        "document::tests::verification_methods::apply_update_rejects_a_signing_method_that_is_not_a_multikey",
                        "document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_that_is_not_a_multikey",
                        "document::tests::verification_methods::apply_update_rejects_a_signing_method_controlled_by_another_did",
                        "document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_controlled_by_another_did",
                        "document::tests::verification_methods::apply_update_rejects_a_signing_method_whose_key_is_not_secp256k1",
                        "document::tests::verification_methods::construct_signed_update_rejects_a_signing_method_whose_key_is_not_secp256k1",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "update.md:data-integrity-config-conformant",
        file: "did-btcr2/src/operations/update.md",
        keyword: "MUST",
        prefix: "resulting [data integrity config (data structure)] must be conformant to verifia",
        status: Status::Partial {
            tests: &[
                "document::tests::update_format::data_integrity_config_shape",
                "document::tests::update_format::data_integrity_config_is_the_full_literal",
            ],
            missing: "`invocationTarget`, the DID (did-btcr2#379; the Gap row \
                 `data-structures.md:invocation-target-is-the-did`)",
            rejection: Rejection::NotARejection,
        },
    },
    // ---- terminology.md ----------------------------------------------------
    ConformanceRow {
        id: "terminology.md:beacon-is-singleton-smt-or-cas",
        file: "did-btcr2/src/terminology.md",
        keyword: "MUST",
        prefix: "did. it must be either a [singleton beacon], [smt beacon], or a [cas beacon].",
        status: Status::Covered {
            tests: &[
                "beacon::tests::beacon_type_serde_round_trips_spec_strings",
                "beacon::tests::old_mapbeacon_string_rejected",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "InvalidBeaconType",
                    &["beacon::tests::old_mapbeacon_string_rejected"],
                )],
            },
        },
    },
    ConformanceRow {
        id: "terminology.md:must-not-complete-resolution-if-data-missing",
        file: "did-btcr2/src/terminology.md",
        keyword: "MUST NOT",
        prefix: "if some data is needed but not available, the did method must not allow did reso",
        status: Status::Covered {
            tests: &[
                "resolver::tests::versions::unknown_signal_hash_raises_missing_update_data",
                "resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data",
                "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "ErrorCode::MissingUpdateData",
                    &[
                        "resolver::tests::versions::unknown_signal_hash_raises_missing_update_data",
                        "resolver::tests::beacon_scan::version_id_one_with_an_unknown_signal_on_a_genesis_beacon_is_missing_update_data",
                        "resolver::tests::rotation::a_sidecar_update_not_hashing_to_the_signal_bytes_is_missing_update_data",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "terminology.md:history-changes-detected",
        file: "did-btcr2/src/terminology.md",
        keyword: "MUST",
        prefix: "any changes to the history, such as may occur if a website edits a file, must be",
        // A second, different update for a version already applied is late
        // publishing: on the duplicate check itself, on a minted fork, on a
        // conflicting announcement at the height a beacon is introduced, and
        // on a conflicting duplicate of a deactivating update.
        // The duplicate arm and the version-gap arm report late publishing as
        // different Rust values that map to one problem-details type, which
        // every cited test compares.
        status: Status::Covered {
            tests: &[
                "update::tests::confirm_duplicate_in_range_mismatch_is_late_publishing",
                "resolver::tests::minted::minted_fork_raises_late_publishing",
                "resolver::tests::rotation::a_conflicting_announcement_at_the_introducing_height_is_late_publishing",
                "resolver::tests::deactivation::a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing",
            ],
            rejection: Rejection::Rejects {
                errors: &[(
                    "https://btcr2.dev/ns#LATE_PUBLISHING",
                    &[
                        "update::tests::confirm_duplicate_in_range_mismatch_is_late_publishing",
                        "resolver::tests::minted::minted_fork_raises_late_publishing",
                        "resolver::tests::rotation::a_conflicting_announcement_at_the_introducing_height_is_late_publishing",
                        "resolver::tests::deactivation::a_conflicting_duplicate_of_the_deactivating_update_is_late_publishing",
                    ],
                )],
            },
        },
    },
    ConformanceRow {
        id: "terminology.md:carry-did-document-history",
        file: "did-btcr2/src/terminology.md",
        keyword: "MUST",
        prefix: "vehicle, the same way the did controller must bring along the did document histo",
        status: Status::NotApplicable(
            "an obligation on the DID controller (bring along the DID document history); the \
             resolver side is `resolve.md:input-through-decode-and-sidecar`",
        ),
    },
    // ---- update-data-distribution.md (CAS/IPFS) ---------------------------
    ConformanceRow {
        id: "update-data-distribution.md:cas-retrieval-hash-verified",
        file: "did-btcr2/src/update-data-distribution.md",
        keyword: "MUST NOT",
        prefix: "for each retrieval from [cas], the resolver must compute the sha-256 hash of the",
        // The core checks the raw SHA-256 of every answer to a content
        // request (`raw_content`), for an update, a CAS Announcement and a
        // genesis document alike; content that does not match is not used,
        // the same as not available. The three unit tests prove it for each
        // kind: content whose SHA-256 is not the requested hash is not used.
        // The vector driver retrieves each kind from the in-repo CAS objects
        // of the CAS test vectors, through the same check.
        status: Status::Covered {
            tests: &[
                "resolver::tests::update_content::content_whose_raw_hash_differs_is_not_used",
                "resolver::tests::cas_announcements::cas_content_under_another_hash_is_missing_update_data",
                "document::tests::supplied_genesis::a_supplied_genesis_whose_raw_hash_differs_is_missing_genesis_document",
                "resolver::tests::vectors::resolve_rows::op_vectors_resolve_matches_output",
            ],
            rejection: Rejection::NotARejection,
        },
    },
    ConformanceRow {
        id: "update-data-distribution.md:ipfs-chunking",
        file: "did-btcr2/src/update-data-distribution.md",
        keyword: "MUST",
        prefix: "for **did:btcr2** identifiers, files stored in ipfs must override the default ch",
        status: Status::DeferredProducerSide,
    },
];

// ---------------------------------------------------------------------------
// BLESS golden helper
// ---------------------------------------------------------------------------

/// Assert `produced` equals the committed golden at `golden_path`, or WRITE the
/// golden when `BLESS=1`.
///
/// INTENTIONALLY DUPLICATED from the `bless_or_assert` in
/// `src/document/tests/update_format.rs`: Rust test helpers cannot be shared
/// across the unit-test / integration-test crate boundary. Both copies use
/// runtime `std::fs` on read AND write so the path the writer wrote is the path
/// the asserter reads (never `include_str!` for a blessed file).
fn bless_or_assert(produced: &str, golden_path: &str) {
    if std::env::var("BLESS").as_deref() == Ok("1") {
        std::fs::write(golden_path, produced)
            .unwrap_or_else(|e| panic!("BLESS write {golden_path}: {e}"));
        return;
    }
    let golden = std::fs::read_to_string(golden_path)
        .unwrap_or_else(|e| panic!("read golden {golden_path} (run BLESS=1 to create): {e}"));
    assert_eq!(
        produced,
        golden.trim_end_matches('\n'),
        "{golden_path} drift — re-run `BLESS=1 cargo test --test conformance` if intended"
    );
}

// ---------------------------------------------------------------------------
// Matrix render
// ---------------------------------------------------------------------------

/// The did-btcr2 commit the matrix was triaged against; the parent repository's
/// `did-btcr2` gitlink. A pin bump updates it with the re-triage.
const SPEC_PIN: &str = "62b427ef";

/// `tests` as a comma-separated list of code spans.
fn backticked(tests: &[&str]) -> String {
    tests
        .iter()
        .map(|t| format!("`{t}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The Rejection column of a row: what a Covered or Partial row's MUST refuses
/// and which cited tests assert it, why no input reaches the refusal, or `—`.
fn rejection_cell(status: &Status) -> String {
    let rejection = match status {
        Status::Covered { rejection, .. } | Status::Partial { rejection, .. } => rejection,
        Status::DeferredProducerSide | Status::NotApplicable(_) | Status::Gap(_) => {
            return String::from("—");
        }
    };
    match rejection {
        Rejection::Rejects { errors } => errors
            .iter()
            .map(|(error, by)| format!("rejects `{error}`, asserted by {}", backticked(by)))
            .collect::<Vec<_>>()
            .join("; "),
        Rejection::PositiveOnly(reason) => format!("positive only: {reason}"),
        Rejection::NotARejection => String::from("—"),
    }
}

/// Render the curated table into the `CONFORMANCE.md` markdown document: a
/// status matrix, a gap list, and the self-check scope note.
fn render_matrix() -> String {
    let mut out = String::new();
    out.push_str("# did:btcr2 Singleton Conformance Matrix\n\n");
    out.push_str(
        "This document is rendered from `tests/conformance.rs` (the curated table is the single\n\
         source of truth). Regenerate with `BLESS=1 cargo test --test conformance \
         conformance_md_matches_golden`.\n\n",
    );
    out.push_str(
        "It enumerates every did:btcr2 method-spec **MUST** / **SHALL** requirement (from the\n\
         vendored `specs-snapshot/method-spec-index.md`) and tags each with its Singleton-milestone\n\
         coverage status:\n\n",
    );
    out.push_str(
        "- **Covered** — exercised by one or more named, currently-asserting `#[test]`s in the crate,\n  \
         which fail when the requirement is broken.\n\
         - **Partial** — the crate implements some clauses of the MUST and not others; the row cites the\n  \
         tests for the implemented clauses and names the missing clause.\n\
         - **DeferredProducerSide** — applies only to the producer side, the parties that make what a\n  \
         resolver reads (aggregation participants, the aggregation service, a producer of stored\n  \
         content); deferred to a future milestone.\n\
         - **NotApplicable** — out of scope for this method implementation, with a reason.\n\
         - **Gap** — applies to the Singleton scope and is not implemented; the reason names what is\n  \
         missing.\n\n",
    );
    out.push_str(
        "The Rejection column says whether a Covered or Partial MUST prescribes a refusal: `rejects`\n\
         names the error the MUST names (or the crate's typed error where it names none) and the cited\n\
         tests that assert it; `positive only` gives the reason no input reaches the refusal in this\n\
         crate; `—` means the MUST constrains what the crate produces or how it processes, including a\n\
         MUST NOT process rule whose input the crate skips rather than refuses (an unconfirmed Beacon\n\
         Signal, for example). A `rejects` entry names a problem-details `type` URI where the crate\n\
         reports one specification error as more than one Rust value; the cited tests compare that\n\
         URI.\n\n",
    );
    out.push_str(
        "This matrix covers the `did-btcr2` crate, the library published to crates.io. Its citations\n\
         are that crate's own library unit tests, which need no other workspace member. Every Covered\n\
         or Partial row cites at least one test that runs without the `test-suite` submodule; a test\n\
         that also checks the submodule's vectors skips when it is absent. The HTTP binding\n\
         (`crates/did-btcr2-resolver-http`) keeps its own W3C-suite matrix in its `CONFORMANCE.md`.\n\
         For `data-structures.md:resolver-media-types` the crate's share is the `contentType` it\n\
         reports; the binding's media-type headers are tested there\n\
         (`did_representation_accept_returns_only_the_document` for the bare document,\n\
         `content_type_header_contains_did_resolution_metadata_content_type` for the full result).\n\n",
    );

    // Counts
    let (mut covered, mut partial, mut deferred, mut na, mut gap) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for row in CURATED {
        match row.status {
            Status::Covered { .. } => covered += 1,
            Status::Partial { .. } => partial += 1,
            Status::DeferredProducerSide => deferred += 1,
            Status::NotApplicable(_) => na += 1,
            Status::Gap(_) => gap += 1,
        }
    }
    out.push_str(&format!(
        "**Totals:** {} requirements — {} Covered, {} Partial, {} DeferredProducerSide, {} NotApplicable, {} Gap.\n\n",
        CURATED.len(),
        covered,
        partial,
        deferred,
        na,
        gap,
    ));

    // The spec commit the rows were triaged against, and what it adds that the
    // crate does not implement yet.
    out.push_str("## Spec pin and known gaps\n\n");
    out.push_str(&format!(
        "Triaged against did-btcr2 `{SPEC_PIN}`. Two requirements added at `7d135124` are not\n\
         implemented yet; both wait on the re-recorded test-suite vectors, whose updates predate\n\
         them:\n\n"
    ));
    out.push_str(
        "- did-btcr2#379: an update proof's Data Integrity Config carries `invocationTarget`, the\n  \
         DID (data-structures.md:223, checked at resolve.md:258). Listed as a Gap below; the two Data\n  \
         Integrity Config rows are Partial until it lands.\n\
         - did-btcr2#380: `didDocumentMetadata.updated` is the mediantime of the block that\n  \
         contains the Beacon Signal of the last applied update (resolve.md:62,\n  \
         data-structures.md:404). The resolver does not emit `updated` yet; the line carries no\n  \
         RFC 2119 keyword, so it has no row.\n\n",
    );
    out.push_str(
        "`53fc640c` and `de584dc9` add two more:\n\n\
         - did-btcr2#389: the method that signs an update, embedded or referenced, has `type`\n  \
         `Multikey`, `controller` equal to the DID and a secp256k1 `publicKeyMultibase`\n  \
         (update.md:94-98, checked at resolve.md:266-270). The crate checks all three when it builds\n  \
         an update and when it applies one (the update.md line is Covered below); the resolve.md\n  \
         checks carry no RFC 2119 keyword.\n\
         - did-btcr2#391: a `versionId` or `versionTime` request processes the whole history and keeps\n  \
         the requested version in `requested_state` (resolve.md:41, :186-194, :197-201), so a\n  \
         conflicting update announced later still ends resolution. The resolver still resolves as\n  \
         soon as it reaches the requested version. The lines carry no RFC 2119 keyword, so they have\n  \
         no row.\n\n",
    );
    out.push_str(
        "`cc96c580` adds two more:\n\n\
         - did-btcr2#387: the Genesis Document is serialized with JCS and every `did:btcr2:_` in that\n  \
         text is replaced (resolve.md:101). The crate replaces in that JCS text (Covered below). A\n  \
         genesis document the sidecar lacks is asked of the caller by hash; the client fetches it from\n  \
         a content source when it has one, and the CLI, the HTTP binding and chain-capture give it\n  \
         none, so for them it is `MISSING_GENESIS_DOCUMENT` (resolve.md:87).\n\
         - did-btcr2#390: the SMT proof lookup is keyed by the decoded proof `id`, a proof whose `id` has\n  \
         non-zero pad bits is ignored, and the CAS and SMT update hashes are decoded values\n  \
         (resolve.md:80-82, :174, :179, :181). The resolver keys SMT Proofs by the decoded `id` and\n  \
         ignores a proof with non-zero pad bits; the pad-bit MUST is Covered below. The other lines\n  \
         carry no RFC 2119 keyword.\n\n",
    );

    out.push_str(
        "`ac458113` (did-btcr2#393) changes three things:\n\n\
         - `MISSING_UPDATE_DATA` refines `INVALID_OPTIONS` (errors.md:57), so the HTTP binding answers\n  \
         400.\n\
         - An update whose JSON Document Hash is not `update_hash` raises `INVALID_DID_UPDATE`\n  \
         (resolve.md:166, errors.md:21). The crate raises it too for content whose raw hash matches but\n  \
         which cannot be hashed; the specification names no code for that. A CAS Announcement kept\n  \
         `INVALID_SIGNAL_DATA` (errors.md:25 (ac458113)); the specification was silent on it. Superseded\n  \
         by did-btcr2#429 below: a CAS Announcement's faults are `INVALID_DID_UPDATE`.\n\
         - A resolver that cannot reach a service SHOULD raise `INTERNAL_ERROR` and MUST NOT raise\n  \
         `NOT_FOUND` or `MISSING_UPDATE_DATA` for data it could not look for (errors.md:16). The core\n  \
         makes no network calls; the client and the binding carry it (NotApplicable below).\n\n",
    );
    out.push_str(
        "`62b427ef` adds seven merges:\n\n\
         - did-btcr2#426: each did:btcr2 error has a type URL in `https://btcr2.dev/ns#` and a title\n  \
         (errors.md:14). The crate emits that type URL and title for each did:btcr2 error (Covered\n  \
         below). It gives VC Data Integrity's codes `https://w3id.org/security#<CODE>` and its own two\n  \
         codes a type URL at its ERRORS.md.\n\
         - did-btcr2#398: the Genesis Document outcomes of Process Sidecar Data (resolve.md:86-87): a\n  \
         sidecar Genesis Document whose hash is not `genesis_bytes` is `INVALID_OPTIONS`, one found\n  \
         nowhere is `MISSING_GENESIS_DOCUMENT`, and CAS content that is not a JSON object or does not\n  \
         hash to `genesis_bytes` is `INVALID_DID_DOCUMENT`. The crate raises each of these Genesis\n  \
         Document outcomes.\n\
         - did-btcr2#429: an update or a CAS Announcement that is not a JSON object is\n  \
         `INVALID_DID_UPDATE` (resolve.md:165, :174, errors.md:21). The crate raises\n  \
         `INVALID_DID_UPDATE` for a CAS-fetched update or CAS Announcement that is not a JSON object\n  \
         and for every other fault of fetched CAS Announcement content, except a malformed entry for\n  \
         a DID other than the resolved one, which has no effect (resolve.md:174). It raises the same\n  \
         code for a sidecar `updates` or `casUpdates` entry that is not a JSON object when a signal\n  \
         announces it; one that no signal announces has no effect (resolve.md:64).\n\
         - did-btcr2#396: a DID document's conformance does not include checking a verification\n  \
         method against its `type`, and only the signing method's material is checked\n  \
         (data-structures.md:55, no RFC 2119 keyword, so no row). The crate checks only the signing\n  \
         method. Vector n24, recorded before #396, records `INVALID_DID_UPDATE` for an update that\n  \
         retypes a method; its rows are held to the resolve #396 requires.\n\
         - did-btcr2#421: `INVALID_DID` for input that is not DID syntax and `METHOD_NOT_SUPPORTED` for\n  \
         another method, before decoding (resolve.md:23). The crate does so (Covered below).\n\
         - did-btcr2#422: a resolver MUST NOT apply an update to a deactivated document\n  \
         (deactivate.md:8) and drops the remaining updates past the deactivated version\n  \
         (resolve.md:190), so a conflicting duplicate of the deactivating update is\n  \
         `LATE_PUBLISHING`. The crate drops the remaining updates past the deactivated version and\n  \
         reports a conflicting duplicate of the deactivating update as `LATE_PUBLISHING`.\n\
         - did-btcr2#430: the forms of the resolution options (data-structures.md:344-347, rows\n  \
         below), and sidecar contents checked where resolution uses them. The crate judges an\n  \
         update, from the sidecar or fetched, when a signal announces it (a JSON object, a\n  \
         `targetVersionId` that reads, I-JSON numbers), and its `sourceHash`, `targetHash`, proof\n  \
         and patch when it applies it. It judges a CAS Announcement, from the sidecar or fetched,\n  \
         when a signal announces it, by the resolved DID's entry alone. It ignores an `smtProofs`\n  \
         entry whose `id` does not decode, since proofs are found by their decoded `id`\n  \
         (resolve.md:80), and takes one with another fault as a proof that does not verify, so\n  \
         `INVALID_SIGNAL_DATA` only when a signal carries its root and no other proof under it\n  \
         verifies (resolve.md:181). One exception remains. Sidecar text that repeats a member name,\n  \
         that nests past the depth bound (Implementation limits, below), or that the JSON parser\n  \
         refuses is refused whole as `INVALID_OPTIONS`, before any entry is judged, even when the\n  \
         fault sits in an entry no signal names, although unused sidecar data has no effect on the\n  \
         result (resolve.md:64). The exception is deliberate. A parsed value keeps only the last of\n  \
         two equal member names, so such an entry has no reliable JSON Document Hash (RFC 8785 §3.1\n  \
         requires I-JSON), and the JSON parser stops at 127 levels of nesting. Two of the texts the\n  \
         parser refuses follow the grammar of RFC 8259: a number with no finite double, such as\n  \
         `1e400`, and an escape for a lone surrogate. Neither is I-JSON, so no update or CAS\n  \
         Announcement that holds one has a hash a signal could carry. The number is refused only\n  \
         while no crate in the build turns on serde_json's `arbitrary_precision` feature: with it\n  \
         the sidecar is read, and no signal can name such an entry. An update or a CAS Announcement\n  \
         fetched by its hash is `INVALID_DID_UPDATE` for the same faults.\n\n",
    );

    out.push_str(
        "The specification does not say which method a proof invokes when several methods share its\n\
         `verificationMethod` id (resolve.md:262-264 speaks of one entry and one method). What the crate\n\
         does then is its own reading, which no requirement states, so no row cites it. The matches are the\n\
         `capabilityInvocation` entries with the id: an embedded method for itself, a reference for every\n\
         `verificationMethod` entry with the id. When they agree in `type`, `controller` and\n\
         `publicKeyMultibase`, the crate uses them as one method. When they differ, or when a reference finds\n\
         no method beside an embedded one, it refuses the proof as `INVALID_DID_UPDATE`. As a policy of its\n\
         own, it also does not construct an update or create an x1 DID that introduces such an id, or two\n\
         different methods with one id; it still resolves a document that has them.\n\n",
    );

    // Matrix table
    out.push_str("## Requirement Matrix\n\n");
    out.push_str("| ID | Keyword | Status | Test / Reason | Rejection |\n");
    out.push_str("|----|---------|--------|---------------|-----------|\n");
    for row in CURATED {
        let (status, detail) = match row.status {
            Status::Covered { tests, .. } => ("Covered", backticked(tests)),
            Status::Partial { tests, missing, .. } => (
                "Partial",
                format!("{}; missing: {missing}", backticked(tests)),
            ),
            Status::DeferredProducerSide => (
                "DeferredProducerSide",
                String::from("producer side — future milestone"),
            ),
            Status::NotApplicable(r) => ("NotApplicable", r.to_string()),
            Status::Gap(r) => ("Gap", r.to_string()),
        };
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {} |\n",
            row.id,
            row.keyword,
            status,
            detail,
            rejection_cell(&row.status),
        ));
    }
    out.push('\n');

    // Gap list: Gap rows are the genuine gaps — Singleton-applicable MUSTs the
    // crate does not implement — and are listed first so the matrix cannot
    // overstate conformance. Partial rows, which the crate implements only in
    // part, follow with their missing clause. DeferredProducerSide/NotApplicable
    // rows are explicitly-justified non-gaps and follow under their own
    // sentence.
    out.push_str("## Gap List\n\n");
    if gap == 0 && partial == 0 {
        out.push_str(
            "No Singleton-applicable MUST/SHALL is left uncovered: every requirement above is either\n\
             Covered by a test or explicitly justified as DeferredProducerSide / NotApplicable.\n\n",
        );
    }
    if gap > 0 {
        out.push_str(&format!(
            "{gap} Singleton-applicable MUST/SHALL row(s) are not implemented and are listed here so\n\
             this matrix does not overstate conformance:\n\n",
        ));
        for row in CURATED {
            if let Status::Gap(r) = row.status {
                out.push_str(&format!("- `{}` ({}) — Gap: {}\n", row.id, row.keyword, r));
            }
        }
        out.push('\n');
    }
    if partial > 0 {
        out.push_str(&format!(
            "{partial} row(s) are Partial: the crate implements the cited clauses of the MUST and not \
             the one named here:\n\n",
        ));
        for row in CURATED {
            if let Status::Partial { missing, .. } = row.status {
                out.push_str(&format!(
                    "- `{}` ({}) — Partial: missing {missing}\n",
                    row.id, row.keyword,
                ));
            }
        }
        out.push('\n');
    }
    out.push_str("The justified non-gaps are:\n\n");
    for row in CURATED {
        match row.status {
            Status::DeferredProducerSide => {
                out.push_str(&format!(
                    "- `{}` ({}) — DeferredProducerSide: the producer side, not this crate's resolver.\n",
                    row.id, row.keyword,
                ));
            }
            Status::NotApplicable(r) => {
                out.push_str(&format!(
                    "- `{}` ({}) — NotApplicable: {}\n",
                    row.id, row.keyword, r,
                ));
            }
            Status::Covered { .. } | Status::Partial { .. } | Status::Gap(_) => {}
        }
    }
    out.push('\n');

    // The resource limits, rendered from the constants so this section cannot
    // drift from the code. The request budget lives in `did-btcr2-client`,
    // which this test cannot import; a test in `did-btcr2-resolver-http`
    // guards the value and the status stated here.
    out.push_str("## Implementation limits\n\n");
    out.push_str(
        "The specification sets none of these bounds: did-btcr2 is silent on document and patch\n\
         size, and did-btcr2/src/beacons.md:12 allows any number of beacons. They are this\n\
         implementation's choices and have been raised with the spec editors.\n\n",
    );
    out.push_str("| Limit | Value | Checked | Failure |\n");
    out.push_str("|-------|-------|---------|---------|\n");
    out.push_str(&format!(
        "| Document size, in UTF-8 bytes of the RFC 8785 (JCS) serialization the document hash is \
         computed over | `{bytes}` | The genesis document, when resolving and when creating an x1 DID: an x1 \
         genesis before placeholder substitution and again after it (creation refuses it, so no \
         DID is minted that resolution rejects). A sidecar genesis is checked before its numbers \
         and its hash. After each JSON Patch operation, when resolving \
         and when constructing an update. | `INVALID_OPTIONS` (a sidecar genesis, whether or not \
         its hash would match), `INVALID_DID_DOCUMENT` (genesis: fetched, at creation, or pushed \
         past the bound by placeholder substitution), `INVALID_DID_UPDATE` (update, before \
         `targetHash` is compared) |\n\
         | Nesting depth, in containers with the root at 1 | `{depth}` | As above, on the parsed \
         document. First on the text, before it is parsed, so the code does not change past the \
         JSON parser's own nesting limit: a genesis document or CAS Announcement fetched by its \
         hash, at the bound itself; an update fetched by its hash, `{update_extra}` more levels \
         for its envelope; sidecar text, `{sidecar_extra}` more | `INVALID_DID_DOCUMENT` \
         (genesis: fetched, or at creation), `INVALID_DID_UPDATE` (a fetched \
         update or CAS Announcement), `INVALID_OPTIONS` (sidecar text, wherever it nests too \
         deep, an `updates` entry included, before any hash is computed; a sidecar genesis \
         document, before it is hashed), at any depth past the bound |\n\
         | JSON Patch operations per update | `{ops}` | Update parser and update construction | \
         `INVALID_DID_UPDATE` |\n\
         | Beacons per DID document | `{beacons}` | Before each Find Beacon Signals round, \
         including the round that follows an update which is the requested `versionId` or \
         deactivates the DID (that round precedes those stops, \
         did-btcr2/src/operations/resolve.md:43-49), so such an update past the limit fails \
         resolution. Also when creating an x1 DID and when constructing an update, which are \
         refused before the DID is returned or the update is signed, so this implementation never \
         produces a DID or update its resolver refuses | `RESOURCE_LIMIT_EXCEEDED` |\n\
         | Upstream requests per resolution (`did-btcr2-client`) | `1000` by default, \
         configurable (`Client::with_request_budget`, `--request-budget`) | Before each \
         transport call: chain tip, history page, block | `RESOURCE_LIMIT_EXCEEDED` |\n\
         | CAS Announcement size, in bytes of the content fetched by its hash | `{announcement}` | \
         Each announcement the caller supplies for a CAS Beacon Signal, after its SHA-256 matches \
         and before it is parsed. An announcement grows with the CAS Beacon's cohort (about 120 \
         bytes per `x1` DID), so this admits a cohort of about 35 000 DIDs; a DID in a larger \
         cohort does not resolve through fetched content. Sidecar `casUpdates` entries are not \
         bounded | `RESOURCE_LIMIT_EXCEEDED` |\n\n",
        bytes = did_btcr2::limits::MAX_DOCUMENT_BYTES,
        depth = did_btcr2::limits::MAX_DOCUMENT_DEPTH,
        update_extra = did_btcr2::limits::UPDATE_TEXT_EXTRA_DEPTH,
        sidecar_extra = did_btcr2::limits::SIDECAR_TEXT_EXTRA_DEPTH,
        ops = did_btcr2::limits::MAX_PATCH_OPERATIONS,
        beacons = did_btcr2::resolver::MAX_BEACONS,
        announcement = did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES,
    ));
    out.push_str(
        "The size check runs after each operation, so before rejection a document can exceed the\n\
         size limit by one operation's effect: a `copy` at most doubles it, and an `add` or\n\
         `replace` adds the value the update carries.\n\n",
    );
    out.push_str(
        "Content fetched by its hash is read only within a bound: an update within the document\n\
         size, a CAS Announcement within the announcement size; past either the resolution fails\n\
         with `RESOURCE_LIMIT_EXCEEDED`. Sidecar entries, updates and announcements alike, carry\n\
         no byte bound: the caller supplies them already parsed.\n\n",
    );
    out.push_str(
        "From each address-history page the client keeps only transactions that carry a signal\n\
         (`OP_RETURN` with 32 bytes in the last output) and spend from the beacon, or whose spend\n\
         it cannot judge. The resolver ignores every other transaction, so the filter changes no\n\
         result.\n\n",
    );
    out.push_str(
        "The first three limits decide validity and are fixed, so two resolvers built from this\n\
         crate never disagree about a DID. The beacon cap, the request budget and the bounds on\n\
         fetched content are resolver policy: past them the DID is not invalid, and the\n\
         resolution fails with `RESOURCE_LIMIT_EXCEEDED`, a code of this crate defined in its\n\
         ERRORS.md (type\n\
         `https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded`),\n\
         which the HTTP binding answers with 503 (w3c/did-resolution#358 leaves the status of a type\n\
         absent from its table to the implementation). `MISSING_GENESIS_DOCUMENT`,\n\
         `MISSING_UPDATE_DATA` and `INVALID_SIGNAL_DATA` answer 400, the status of `INVALID_OPTIONS`,\n\
         the DID Resolution error they refine (did-btcr2#381, did-btcr2#393, did-btcr2#398). Every\n\
         other code that DID Resolution does not define answers 500.\n\n",
    );

    // RFC 8785 is normative through the bip340-jcs-2025 cryptosuite; its I-JSON
    // input rule is enforced at the parse boundaries, so the reader of the matrix
    // learns which inputs are refused and why.
    out.push_str("## Numbers RFC 8785 cannot canonicalize faithfully\n\n");
    out.push_str(
        "Hashes and proofs are computed over the RFC 8785 canonical form, which writes every number\n\
         as an IEEE 754 double. RFC 8785 §3.1 requires its input to be I-JSON (RFC 7493), whose\n\
         numbers are all expressible as doubles, and §5 requires an application that signs or\n\
         verifies to check that before acting on received data. This crate refuses an integer that\n\
         no double holds exactly, such as `9007199254740993` (2^53 + 1), at any depth: in a signed\n\
         update (`INVALID_DID_UPDATE` from the update parser; a sidecar `updates` entry gets it when\n\
         a signal announces it, and has no effect otherwise), in a DID document\n\
         (`INVALID_DID_DOCUMENT`; a sidecar genesis document is checked before its hash is\n\
         compared, after the size and depth bounds, and refused as `INVALID_OPTIONS`, as a hash\n\
         mismatch is, since its hash cannot vouch for it), and when constructing an update (refused\n\
         before signing). Without the check `9007199254740993` and `9007199254740992` share a\n\
         canonical form, a hash and a signature, yet resolve to different documents.\n\n",
    );
    out.push_str(
        "A decimal or exponent literal is accepted and canonicalized as the double it rounds to, as\n\
         in RFC 8785's own examples. Duplicate member names, the other I-JSON rule RFC 8785 §3.1\n\
         names, are refused before the text is parsed (a `Value` keeps only the last one): in a\n\
         signed update read from text (`INVALID_DID_UPDATE`), in a DID document read from text\n\
         and after placeholder substitution (`INVALID_DID_DOCUMENT`), and in sidecar text read\n\
         through `SidecarData::from_json_str` or `from_json_slice` (`INVALID_OPTIONS`; inside its\n\
         `genesisDocument` because its hash then cannot vouch for it, as for a hash mismatch,\n\
         resolve.md:86). The HTTP binding, the CLI and chain-capture run the same check on the\n\
         text they read; inside an HTTP sidecar every repeat is `INVALID_OPTIONS`, and the CLI\n\
         reads `--sidecar` through `SidecarData::from_json_slice`.\n\n",
    );

    // What the matrix checks about itself.
    out.push_str("## Self-Check Scope\n\n");
    out.push_str(
        "This matrix detects NEW or drifted spec MUST/SHALL rows: the INDEX cross-check guard\n\
         (`index_guard`) fails CI on any unaccounted row, and `curated_len_matches_parsed_must_rows`\n\
         fails on a row-count drift. `every_covered_row_names_a_real_test` reads the library source and\n\
         fails on any test a Covered or Partial row cites that names no `#[test] fn` at that module\n\
         path, or one that is `#[ignore]`d or that a `cfg` may leave out (on the test, a module or a\n\
         module file; `cfg(test)` and `cfg(any(test, feature = \"test-support\"))` are accepted), so a\n\
         deleted, renamed, ignored or configured-out test fails the matrix itself; it also fails on a\n\
         Partial row that cites no test or names no missing clause. Its limit:\n\
         citations must be library unit tests (`<module>::…::<fn>`), in modules that are inline or in\n\
         their own files (`#[path]` followed); any other form fails the check rather than passing it.\n\
         A Covered or Partial row that declares a rejection must cite tests whose bodies name the error\n\
         it declares, directly or through an allowlisted helper; a row whose every cited test skips\n\
         when the `test-suite` submodule is absent fails, so each row cites at least one test that\n\
         runs without it.\n",
    );

    out.trim_end().to_string()
}

// ---------------------------------------------------------------------------
// Citation check: every Covered test exists in the library source
// ---------------------------------------------------------------------------

/// The crate whose source a citation is resolved against, read at test run
/// time so an edited source is seen without a rebuild.
const CRATE_DIR: &str = env!("CARGO_MANIFEST_DIR");

/// Why a cited test does not resolve to a real, currently-asserting `#[test]`.
#[derive(Debug, PartialEq)]
enum CitationProblem {
    /// Fewer than two `::` segments, or a segment that is not an identifier.
    Malformed,
    /// `src/lib.rs` declares no `mod <top>;`.
    TopModuleNotFound(String),
    /// Neither `mod <m> {` nor `mod <m>;` at the expected indent.
    ModuleNotFound(String),
    /// `mod <module>;` with none of the files it could be in the tree. No
    /// files are named when a lone text was searched, with no tree to look in.
    ModuleFileNotFound {
        module: String,
        looked_for: Vec<String>,
    },
    /// `mod <m>;` under a path attribute this check does not follow: one
    /// inside an inline module, one in a `cfg_attr`, or one that is not a
    /// plain relative path.
    UnsupportedPathAttribute(String),
    /// `item` is under a `cfg` that is not one of [`TEST_CFGS`], or under a
    /// `cfg_attr`, so the test may not be compiled.
    Conditional { item: String, attribute: String },
    /// No `fn` of that name directly in the module.
    NoSuchFunction,
    /// The `fn` exists but carries no `#[test]`.
    NotATest,
    /// `#[test]` together with `#[ignore…]`: the test does not currently assert.
    Ignored,
}

impl std::fmt::Display for CitationProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const FORM: &str = "citations must be library unit tests, `<module>::…::<fn>`, \
                            in modules that are inline or in their own files";
        match self {
            Self::Malformed => write!(f, "not a test path; {FORM}"),
            Self::TopModuleNotFound(top) => {
                write!(f, "no `mod {top};` in src/lib.rs; {FORM}")
            }
            Self::ModuleNotFound(m) => write!(f, "no `mod {m}` on this path"),
            Self::ModuleFileNotFound { module, looked_for } => {
                write!(f, "`mod {module};` has no file in the source read")?;
                if !looked_for.is_empty() {
                    write!(f, " (looked for {})", looked_for.join(", "))?;
                }
                Ok(())
            }
            Self::UnsupportedPathAttribute(m) => write!(
                f,
                "`mod {m};` has a path attribute this check does not follow (only a relative \
                 `#[path = \"…\"]` outside inline modules is)"
            ),
            Self::Conditional { item, attribute } => write!(
                f,
                "{item} is under `{attribute}`, so the test may not be compiled (only `{}` are \
                 accepted)",
                TEST_CFGS.join("` and `")
            ),
            Self::NoSuchFunction => write!(f, "no fn of that name in that module"),
            Self::NotATest => write!(f, "the fn carries no #[test]"),
            Self::Ignored => write!(f, "the test is #[ignore]d, so it does not assert"),
        }
    }
}

/// The conditions a cited test may be compiled under, on the test itself and
/// on every module and module file that leads to it. Each holds in a unit test
/// build whatever the platform and the features. `mutate.py` has the same list.
const TEST_CFGS: &[&str] = &["cfg(test)", r#"cfg(any(test, feature = "test-support"))"#];

/// `line` with exactly `indent` spaces of indentation stripped, or `None` if
/// it is indented differently.
fn at_indent(line: &str, indent: usize) -> Option<&str> {
    let rest = line.get(indent..)?;
    (line[..indent].bytes().all(|b| b == b' ') && !rest.starts_with(' ')).then_some(rest)
}

/// `item` with an optional `pub `, `pub(crate) ` or `pub(super) ` visibility
/// stripped.
fn strip_visibility(item: &str) -> &str {
    item.strip_prefix("pub(crate) ")
        .or_else(|| item.strip_prefix("pub(super) "))
        .or_else(|| item.strip_prefix("pub "))
        .unwrap_or(item)
}

/// Every `.rs` file of a crate's `src/` and `tests/vectors/`, keyed by its
/// path relative to the crate directory with `/` separators and sorted by that
/// path. The citation, rejection and skip checks all read source through it,
/// so their self-tests can run on source text held in memory.
struct SourceTree {
    files: Vec<(String, String)>,
}

impl SourceTree {
    /// Every `.rs` file under `src/` and, when it exists, `tests/vectors/` of
    /// `crate_dir`, read recursively. Panics, naming the path, on an I/O
    /// error: `src/` ships with the packaged crate, so a failure here is loud
    /// rather than a silent pass. Nothing else under `tests/` is read: the
    /// string literals of this file would look like source.
    fn read(crate_dir: &Path) -> SourceTree {
        fn walk(dir: &Path, prefix: &str, files: &mut Vec<(String, String)>) {
            let entries = std::fs::read_dir(dir)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
            for entry in entries {
                let entry = entry.unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if path.is_dir() {
                    walk(&path, &format!("{prefix}{name}/"), files);
                } else if name.ends_with(".rs") {
                    let text = std::fs::read_to_string(&path)
                        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
                    files.push((format!("{prefix}{name}"), text));
                }
            }
        }
        let mut files = Vec::new();
        walk(&crate_dir.join("src"), "src/", &mut files);
        let vectors = crate_dir.join("tests/vectors");
        if vectors.exists() {
            walk(&vectors, "tests/vectors/", &mut files);
        }
        files.sort();
        SourceTree { files }
    }

    /// A tree of the given `(path, text)` files, for self-tests.
    fn from_memory(files: &[(&str, &str)]) -> SourceTree {
        let mut files: Vec<(String, String)> = files
            .iter()
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect();
        files.sort();
        SourceTree { files }
    }

    /// The key and text of the file at `path`.
    fn file(&self, path: &str) -> Option<(&str, &str)> {
        self.files
            .iter()
            .find(|(p, _)| p == path)
            .map(|(p, text)| (p.as_str(), text.as_str()))
    }

    /// The file of the top-level module `top`: the one the `mod {top};` in
    /// `src/lib.rs` leads to, as for rustc. A file under `src/` that no
    /// declaration leads to is not compiled, so it does not count. Only in a
    /// tree without a `src/lib.rs`, which the self-tests use, is the file
    /// looked up by name.
    fn top_module(&self, top: &str) -> Result<ModuleFile<'_>, CitationProblem> {
        let absent = || CitationProblem::TopModuleNotFound(top.to_string());
        let Some((lib, text)) = self.file("src/lib.rs") else {
            return self.module_file(top, None, "src/lib.rs", "src");
        };
        let lines: Vec<&str> = text.lines().collect();
        match find_module(&lines, Scope::whole(&lines), top) {
            Ok(Module::OutOfLine { path }) => self.module_file(top, path.as_deref(), lib, "src"),
            Ok(Module::Inline(_)) | Err(CitationProblem::ModuleNotFound(_)) => Err(absent()),
            Err(problem) => Err(problem),
        }
    }

    /// The file of `mod {m};`, declared in the file `declaring` where child
    /// modules are looked up in `children`. With a `#[path]`, it is that path
    /// from the directory of `declaring`; without one, `{children}/{m}.rs`,
    /// else `{children}/{m}/mod.rs`. A file with an inner attribute that may
    /// configure it out is refused.
    fn module_file(
        &self,
        m: &str,
        path: Option<&str>,
        declaring: &str,
        children: &str,
    ) -> Result<ModuleFile<'_>, CitationProblem> {
        let looked_for = match path {
            Some(path) => vec![normalized(&format!("{}/{path}", parent(declaring)))],
            None => vec![
                format!("{children}/{m}.rs"),
                format!("{children}/{m}/mod.rs"),
            ],
        };
        match looked_for.iter().find_map(|file| self.file(file)) {
            Some((file, text)) => {
                let lines: Vec<&str> = text.lines().collect();
                check_inner_cfgs(&lines, Scope::whole(&lines), file)?;
                Ok(ModuleFile::new(file, text, path.is_some()))
            }
            None => Err(CitationProblem::ModuleFileNotFound {
                module: m.to_string(),
                looked_for,
            }),
        }
    }

    /// The file that holds the module `top::{modules}`, following each
    /// `mod m;` to its file, and how many of `modules` lead to that file: the
    /// rest are inline in it.
    fn module_source(
        &self,
        top: &str,
        modules: &[&str],
    ) -> Result<(ModuleFile<'_>, usize), CitationProblem> {
        let mut file = self.top_module(top)?;
        let mut lines: Vec<&str> = file.text.lines().collect();
        let mut scope = Scope::whole(&lines);
        let mut children = file.children.clone();
        let mut followed = 0;
        for (i, m) in modules.iter().enumerate() {
            match find_module(&lines, scope, m)? {
                Module::Inline(body) => {
                    scope = body;
                    children = format!("{children}/{m}");
                }
                Module::OutOfLine { path } => {
                    file = self.module_file(m, path.as_deref(), file.path, &children)?;
                    lines = file.text.lines().collect();
                    scope = Scope::whole(&lines);
                    children = file.children.clone();
                    followed = i + 1;
                }
            }
        }
        Ok((file, followed))
    }
}

/// A module's file in a [`SourceTree`].
struct ModuleFile<'a> {
    path: &'a str,
    text: &'a str,
    /// The directory the modules it declares are looked up in.
    children: String,
}

impl<'a> ModuleFile<'a> {
    /// The children of `a/m.rs` are in `a/m/`. Those of a `mod.rs`, and of a
    /// file reached through `#[path]`, are in the file's own directory.
    fn new(path: &'a str, text: &'a str, through_path: bool) -> ModuleFile<'a> {
        let children = if through_path || path.ends_with("/mod.rs") {
            parent(path)
        } else {
            path.strip_suffix(".rs").unwrap_or(path)
        };
        ModuleFile {
            path,
            text,
            children: children.to_string(),
        }
    }
}

/// The directory of the file `path`.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// `path` with its `.` segments dropped and each `..` resolved against the
/// segment before it. A `..` that leaves the crate directory stays, and then
/// matches no file of the tree.
fn normalized(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." if segments.last().is_some_and(|last| *last != "..") => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    segments.join("/")
}

/// The 0-based, inclusive line span of a function, from its `fn` line to the
/// line that closes its body.
#[derive(Debug, Clone, Copy, PartialEq)]
struct FnSpan {
    start: usize,
    end: usize,
}

/// The span of the fn whose `fn` line is `lines[start]`, at `indent`, or
/// `None` for a body-less declaration (`fn x();`, a trait method).
///
/// The header ends at the first line, from `start` on, that ends in `{`, `}`
/// or `;`. A `;` means no body; a `}` means the body sits on the header line
/// (`fn x() {}`); otherwise the body closes at the first later line equal to
/// `indent` spaces plus `}`. This relies on rustfmt layout, like
/// [`find_test_in_source`], and needs no Rust lexer: braces inside the body,
/// string literals holding braces included, sit deeper than `indent`. The one
/// way to fool it is a multi-line string literal holding a line that is
/// exactly the fn's indent plus `}`; `cargo fmt --check` in CI keeps the
/// layout, and no such literal occurs in the crate. A body that never closes
/// is `None` too.
fn fn_span(lines: &[&str], start: usize, indent: usize) -> Option<FnSpan> {
    let header_end = (start..lines.len()).find(|&i| {
        let t = lines[i].trim_end();
        t.ends_with('{') || t.ends_with('}') || t.ends_with(';')
    })?;
    let t = lines[header_end].trim_end();
    if t.ends_with(';') {
        return None;
    }
    if t.ends_with('}') {
        return Some(FnSpan {
            start,
            end: header_end,
        });
    }
    let close = format!("{}}}", " ".repeat(indent));
    (header_end + 1..lines.len())
        .find(|&i| lines[i] == close)
        .map(|end| FnSpan { start, end })
}

/// The lines of a module body, `to` excluded, and the indent of its items.
#[derive(Clone, Copy)]
struct Scope {
    from: usize,
    to: usize,
    indent: usize,
}

impl Scope {
    /// A whole file.
    fn whole(lines: &[&str]) -> Scope {
        Scope {
            from: 0,
            to: lines.len(),
            indent: 0,
        }
    }
}

/// How a module is declared.
enum Module {
    /// `mod m {`, with its body.
    Inline(Scope),
    /// `mod m;`, with the value of its `#[path]`.
    OutOfLine { path: Option<String> },
}

/// The first `mod {m} {` or `mod {m};` directly in `scope`. A `#[path]` inside
/// an inline module is refused, because rustc resolves it from another
/// directory than one at the top of a file. So is a module whose attributes,
/// outer or inner, may configure it out.
fn find_module(lines: &[&str], scope: Scope, m: &str) -> Result<Module, CitationProblem> {
    let open = format!("mod {m} {{");
    let decl = format!("mod {m};");
    let absent = || CitationProblem::ModuleNotFound(m.to_string());
    let (line, item) = (scope.from..scope.to)
        .filter_map(|i| Some((i, strip_visibility(at_indent(lines[i], scope.indent)?))))
        .find(|(_, item)| *item == open || *item == decl)
        .ok_or_else(absent)?;
    let attributes = attributes_above(&lines[scope.from..line]);
    let named = format!("`mod {m}`");
    if item == decl {
        let path = match path_attribute(&attributes) {
            Ok(path) if path.is_none() || scope.indent == 0 => path,
            _ => return Err(CitationProblem::UnsupportedPathAttribute(m.to_string())),
        };
        check_cfgs(&attributes, &named)?;
        return Ok(Module::OutOfLine { path });
    }
    check_cfgs(&attributes, &named)?;
    let close = format!("{}}}", " ".repeat(scope.indent));
    let from = line + 1;
    let to = (from..scope.to)
        .find(|&i| lines[i] == close)
        .ok_or_else(absent)?;
    let body = Scope {
        from,
        to,
        indent: scope.indent + 4,
    };
    check_inner_cfgs(lines, body, &named)?;
    Ok(Module::Inline(body))
}

/// `line` trimmed, without a `//` comment. A `//` after an odd number of `"`
/// is inside a string.
fn without_comment(line: &str) -> &str {
    line.match_indices("//")
        .find(|(i, _)| line[..*i].matches('"').count().is_multiple_of(2))
        .map_or(line, |(i, _)| &line[..i])
        .trim()
}

/// The outer attributes of the item just below `above`, each without its `#[`
/// and with its lines joined. They are the lines directly above the item, `//`
/// comments dropped, up to a blank line or a line that ends in `}`, `{` or
/// `;`.
fn attributes_above(above: &[&str]) -> Vec<String> {
    let mut lines: Vec<&str> = above
        .iter()
        .rev()
        .take_while(|line| !line.trim().is_empty())
        .map(|line| without_comment(line))
        .take_while(|line| !line.ends_with(['}', '{', ';']))
        .collect();
    lines.reverse();
    let attributes = lines.concat();
    attributes.split("#[").skip(1).map(str::to_string).collect()
}

/// Refuse `item` when one of `attributes`, each without its `#[` or `#![`, is
/// a `cfg` that is not one of [`TEST_CFGS`], or a `cfg_attr`: that one can add
/// a `cfg` or an `ignore`.
fn check_cfgs(attributes: &[String], item: &str) -> Result<(), CitationProblem> {
    let bare = |s: &str| s.split_whitespace().collect::<String>();
    for attribute in attributes {
        let attribute = attribute.trim();
        let attribute = attribute.strip_suffix(']').unwrap_or(attribute);
        if attribute.starts_with("cfg") && !TEST_CFGS.iter().any(|cfg| bare(cfg) == bare(attribute))
        {
            return Err(CitationProblem::Conditional {
                item: item.to_string(),
                attribute: attribute.to_string(),
            });
        }
    }
    Ok(())
}

/// [`check_cfgs`] on the inner attributes of the module `item` whose body is
/// `scope`. rustfmt puts each on a line of its own at the indent of the items;
/// one that spans lines is not an accepted `cfg`.
fn check_inner_cfgs(lines: &[&str], scope: Scope, item: &str) -> Result<(), CitationProblem> {
    let attributes: Vec<String> = lines[scope.from..scope.to]
        .iter()
        .filter_map(|line| at_indent(line, scope.indent)?.strip_prefix("#!["))
        .map(|attribute| without_comment(attribute).to_string())
        .collect();
    check_cfgs(&attributes, item)
}

/// The value of the `#[path = "…"]` among `attributes`, as
/// [`attributes_above`] gives them, if there is one. `Err` for a path in a
/// `cfg_attr`, and for a value that is absolute, empty or holds an escape.
fn path_attribute(attributes: &[String]) -> Result<Option<String>, ()> {
    for attribute in attributes {
        if attribute.starts_with("cfg_attr") && attribute.contains("path") {
            return Err(());
        }
        let Some(value) = attribute
            .strip_prefix("path")
            .and_then(|rest| rest.trim_start().strip_prefix('='))
        else {
            continue;
        };
        return value
            .trim_start()
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix("\"]"))
            .filter(|path| !path.is_empty() && !path.starts_with('/'))
            .filter(|path| !path.contains(['"', '\\']))
            .map(|path| Some(path.to_string()))
            .ok_or(());
    }
    Ok(None)
}

/// Where a `fn {name}(` sits directly inside the inline module path `modules`
/// of `source`: the `fn` line, the item indent and the fn's attributes. The
/// descent is the one [`find_test_in_source`] documents. A module in its own
/// file is not in this text, so it is reported as missing. A fn whose
/// attributes may configure it out is refused.
fn locate_fn(
    lines: &[&str],
    modules: &[&str],
    name: &str,
) -> Result<(usize, usize, Vec<String>), CitationProblem> {
    let mut scope = Scope::whole(lines);
    for m in modules {
        scope = match find_module(lines, scope, m)? {
            Module::Inline(body) => body,
            Module::OutOfLine { .. } => {
                return Err(CitationProblem::ModuleFileNotFound {
                    module: m.to_string(),
                    looked_for: Vec::new(),
                });
            }
        };
    }
    let Scope { from, to, indent } = scope;

    let head = format!("fn {name}(");
    let Some(fn_line) = (from..to).find(|&i| {
        at_indent(lines[i], indent).is_some_and(|item| strip_visibility(item).starts_with(&head))
    }) else {
        return Err(CitationProblem::NoSuchFunction);
    };
    let attributes = attributes_above(&lines[from..fn_line]);
    check_cfgs(&attributes, "the fn")?;
    Ok((fn_line, indent, attributes))
}

/// The span of `name` if it is a `#[test] fn` directly inside the inline
/// module path `modules` of `source`, which must be in rustfmt layout.
///
/// That layout makes the scan exact without a Rust lexer: a module body ends
/// at the first later line equal to its own indent plus `}`, its items sit at
/// exactly that indent plus four, and a test's attributes sit on the lines
/// directly above its `fn`. A layout the scan does not expect makes the test
/// *not found*; it never makes an absent test pass, because a pass needs a
/// `#[test] fn <name>(` at the exact item indent inside the exact module body.
/// The span is the one [`fn_span`] gives.
fn find_test_in_source(
    source: &str,
    modules: &[&str],
    name: &str,
) -> Result<FnSpan, CitationProblem> {
    let lines: Vec<&str> = source.lines().collect();
    let (fn_line, indent, attributes) = locate_fn(&lines, modules, name)?;
    if !attributes.iter().any(|attribute| attribute == "test]") {
        return Err(CitationProblem::NotATest);
    }
    if attributes.iter().any(|a| a.starts_with("ignore")) {
        return Err(CitationProblem::Ignored);
    }
    fn_span(&lines, fn_line, indent).ok_or(CitationProblem::NoSuchFunction)
}

/// The span of `name` if it is a `fn` with a body directly inside the inline
/// module path `modules` of `source`, test or not: how a test helper is found.
fn find_fn_in_source(
    source: &str,
    modules: &[&str],
    name: &str,
) -> Result<FnSpan, CitationProblem> {
    let lines: Vec<&str> = source.lines().collect();
    let (fn_line, indent, _) = locate_fn(&lines, modules, name)?;
    fn_span(&lines, fn_line, indent).ok_or(CitationProblem::NoSuchFunction)
}

/// The finder [`resolve_path`] applies inside the module: [`find_test_in_source`]
/// or [`find_fn_in_source`].
type FindFn = fn(&str, &[&str], &str) -> Result<FnSpan, CitationProblem>;

/// Resolve `path`, `<top>::<mod>…::<fn>`, in `tree` with `find`, returning the
/// path and the source of the file that holds the fn, and the fn's span.
fn resolve_path<'a>(
    tree: &'a SourceTree,
    path: &str,
    find: FindFn,
) -> Result<(&'a str, &'a str, FnSpan), CitationProblem> {
    let segments: Vec<&str> = path.split("::").collect();
    let identifier =
        |s: &&str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if segments.len() < 2 || !segments.iter().all(identifier) {
        return Err(CitationProblem::Malformed);
    }
    let (name, modules) = segments[1..].split_last().expect("at least two segments");
    let (file, followed) = tree.module_source(segments[0], modules)?;
    find(file.text, &modules[followed..], name).map(|span| (file.path, file.text, span))
}

/// The lines of the fn at `path` in `tree`, found with `find`, or `None` if
/// it does not resolve.
fn fn_body<'a>(tree: &'a SourceTree, path: &str, find: FindFn) -> Option<Vec<&'a str>> {
    let (_, source, span) = resolve_path(tree, path, find).ok()?;
    Some(
        source
            .lines()
            .skip(span.start)
            .take(span.end - span.start + 1)
            .collect(),
    )
}

/// Resolve one citation against the crate source in `tree`, returning the
/// cited test's span.
///
/// Supported form: `<top>::<mod>…::<fn>`, a library unit test whose modules are
/// inline or in their own files; [`SourceTree::module_source`] follows a
/// `mod m;` to its file, through a `#[path]` too. A module file that is not
/// there is a problem, as is a file without the test, and a `cfg` on the way
/// to the test that is not one of [`TEST_CFGS`]. Every other form (an
/// integration test under `tests/`, a doctest, a test in another crate) fails;
/// none is skipped. Supporting another form means a new arm here, with a test.
fn check_citation(tree: &SourceTree, citation: &str) -> Result<FnSpan, CitationProblem> {
    resolve_path(tree, citation, find_test_in_source).map(|(_, _, span)| span)
}

/// One line per citation of a `Covered` or `Partial` row in `rows` that does
/// not resolve in `tree`, naming the row and the citation, plus one per
/// `Covered` or `Partial` row that cites no test at all (such a row claims
/// coverage it does not have) and one per `Partial` row whose missing clause
/// is blank.
fn citation_problems(rows: &[ConformanceRow], tree: &SourceTree) -> Vec<String> {
    let mut problems = Vec::new();
    for row in rows {
        let (Status::Covered { tests, .. } | Status::Partial { tests, .. }) = row.status else {
            continue;
        };
        match row.status {
            Status::Covered { .. } if tests.is_empty() => {
                problems.push(format!("  row `{}`: Covered but cites no test", row.id));
            }
            Status::Partial { missing, .. } => {
                if tests.is_empty() {
                    problems.push(format!("  row `{}`: Partial but cites no test", row.id));
                }
                if missing.trim().is_empty() {
                    problems.push(format!(
                        "  row `{}`: Partial but names no missing clause",
                        row.id
                    ));
                }
            }
            _ => {}
        }
        for citation in tests {
            if let Err(problem) = check_citation(tree, citation) {
                problems.push(format!("  row `{}` -> `{citation}`: {problem}", row.id));
            }
        }
    }
    problems
}

// ---------------------------------------------------------------------------
// Rejection check: every rejection row's tests name the error the row declares
// ---------------------------------------------------------------------------

/// Where [`strip_strings_and_comments`] is at the end of a character.
#[derive(Clone, Copy, PartialEq)]
enum LexState {
    Code,
    Str,
    RawStr(usize),
    Block(usize),
}

/// `body` with its string literals and comments taken out: the code lines,
/// each with every string literal replaced by `""` and every comment removed
/// (a block comment by one space), right-trimmed; and the text of every
/// complete string literal, the characters between its delimiters with
/// escapes left as written and the lines of a multi-line literal joined with
/// `\n`.
///
/// One pass, with the state carried from line to line:
/// - in code, `//` drops the rest of the line (doc comments and a trailing
///   comment after code included); `/*` opens a block comment; `"` opens a
///   string (a `b` or `c` prefix stays in the code); an `r` that does not
///   follow an identifier character, or follows a lone `b` or `c`, and is
///   followed by zero or more `#` and a `"` opens a raw string closed by `"`
///   and as many `#` (`r#ident` has no `"` and stays code); a `'` that does
///   not follow an identifier character, or follows a lone `b`, starts a char
///   or byte literal when the next character is `\` (it ends at the next `'`
///   after the escape) or the one after next is `'`, and is replaced by
///   `' '`; any other `'` is a lifetime or a label and stays code;
/// - in a string, `\` skips the next character (a `\` ending a line
///   continues the literal on the next) and `"` closes it;
/// - block comments nest.
///
/// A token in an assert message, a panic message or a comment is not an
/// assertion of that error, which is why [`names_token`] looks only at what
/// this leaves.
fn strip_strings_and_comments(body: &[&str]) -> (Vec<String>, Vec<String>) {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut state = LexState::Code;
    let mut code_lines = Vec::new();
    let mut literals = Vec::new();
    let mut literal = String::new();
    for line in body {
        let chars: Vec<char> = line.chars().collect();
        let at = |i: usize| chars.get(i).copied();
        let mut code = String::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            match state {
                LexState::Code => {
                    let prev = i.checked_sub(1).and_then(at);
                    let prev2 = i.checked_sub(2).and_then(at);
                    let free = !prev.is_some_and(ident);
                    let lone_prefix = |prefixes: &[char]| {
                        prev.is_some_and(|p| prefixes.contains(&p)) && !prev2.is_some_and(ident)
                    };
                    if c == '/' && at(i + 1) == Some('/') {
                        break;
                    }
                    if c == '/' && at(i + 1) == Some('*') {
                        state = LexState::Block(1);
                        code.push(' ');
                        i += 2;
                        continue;
                    }
                    if c == '"' {
                        state = LexState::Str;
                        code.push_str("\"\"");
                        i += 1;
                        continue;
                    }
                    if c == 'r' && (free || lone_prefix(&['b', 'c'])) {
                        let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
                        if at(i + 1 + hashes) == Some('"') {
                            state = LexState::RawStr(hashes);
                            code.push_str("\"\"");
                            i += hashes + 2;
                            continue;
                        }
                    }
                    if c == '\'' && (free || lone_prefix(&['b'])) {
                        let end = if at(i + 1) == Some('\\') {
                            (i + 3..chars.len()).find(|&j| chars[j] == '\'')
                        } else if at(i + 2) == Some('\'') {
                            Some(i + 2)
                        } else {
                            None
                        };
                        if let Some(end) = end {
                            code.push_str("' '");
                            i = end + 1;
                            continue;
                        }
                    }
                    code.push(c);
                    i += 1;
                }
                LexState::Str => {
                    if c == '\\' {
                        literal.extend(chars[i..].iter().take(2));
                        i += 2;
                    } else if c == '"' {
                        literals.push(std::mem::take(&mut literal));
                        state = LexState::Code;
                        i += 1;
                    } else {
                        literal.push(c);
                        i += 1;
                    }
                }
                LexState::RawStr(hashes) => {
                    if c == '"'
                        && chars[i + 1..].iter().take_while(|&&h| h == '#').count() >= hashes
                    {
                        literals.push(std::mem::take(&mut literal));
                        state = LexState::Code;
                        i += hashes + 1;
                    } else {
                        literal.push(c);
                        i += 1;
                    }
                }
                LexState::Block(depth) => {
                    if c == '/' && at(i + 1) == Some('*') {
                        state = LexState::Block(depth + 1);
                        i += 2;
                    } else if c == '*' && at(i + 1) == Some('/') {
                        state = if depth == 1 {
                            LexState::Code
                        } else {
                            LexState::Block(depth - 1)
                        };
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        if matches!(state, LexState::Str | LexState::RawStr(_)) {
            literal.push('\n');
        }
        code_lines.push(code.trim_end().to_string());
    }
    (code_lines, literals)
}

/// Whether `body` names `token` as code: once [`strip_strings_and_comments`]
/// has taken out string literals and comments, some code line holds `token`
/// with a non-identifier character, or the line edge, on both sides
/// (identifier characters are ASCII alphanumerics and `_`); or some string
/// literal's whole content equals `token`.
///
/// A token that appears only in an assert or panic message, or in a comment,
/// does not count: the message does not assert the error. A sentence-style
/// message never equals a token exactly, so the literal arm admits only a
/// compared value such as a problem-details type URI.
fn names_token(body: &[&str], token: &str) -> bool {
    let (code, literals) = strip_strings_and_comments(body);
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    code.iter().any(|l| {
        l.match_indices(token).any(|(i, _)| {
            !l[..i].chars().next_back().is_some_and(ident)
                && !l[i + token.len()..].chars().next().is_some_and(ident)
        })
    }) || literals.iter().any(|l| l == token)
}

/// Test helpers a `by` test may assert through, as `<top>::<mod>…::<fn>`.
/// Each must resolve to a fn at that path, and a call to one counts only if
/// the helper's own body names the row's error. `expect_invalid_did_document`
/// is not listed because no `by` test asserts through it.
const TOKEN_HELPERS: &[&str] = &[
    "document::tests::invalid_did_update_detail",
    "resolver::tests::assert_invalid_did_update",
];

/// The last `::` segment of a path: the fn name.
fn last_segment(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

/// One line per way a `Covered` or `Partial` row in `rows` declares a
/// rejection it does not show, naming the row and, where there is one, the
/// test or helper:
/// - `Rejects` with no `(error, by)` pair;
/// - a pair with a blank `error`, or with no `by` test;
/// - a `by` test the row does not cite;
/// - a `by` test whose body does not name its pair's `error` (see
///   [`names_token`]) and calls no helper in `helpers` that does;
/// - `PositiveOnly` with a blank justification.
///
/// A `by` citation that does not resolve is left to [`citation_problems`].
fn rejection_problems(rows: &[ConformanceRow], tree: &SourceTree, helpers: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    for row in rows {
        let (Status::Covered { tests, rejection }
        | Status::Partial {
            tests, rejection, ..
        }) = row.status
        else {
            continue;
        };
        let id = row.id;
        match rejection {
            Rejection::NotARejection => {}
            Rejection::PositiveOnly(reason) => {
                if reason.trim().is_empty() {
                    problems.push(format!(
                        "  row `{id}`: positive only, with no justification"
                    ));
                }
            }
            Rejection::Rejects { errors } => {
                if errors.is_empty() {
                    problems.push(format!("  row `{id}`: Rejects declares no error"));
                    continue;
                }
                for &(error, by) in errors {
                    if error.trim().is_empty() {
                        problems.push(format!("  row `{id}`: rejects but names no error"));
                        continue;
                    }
                    if by.is_empty() {
                        problems.push(format!(
                            "  row `{id}`: rejects `{error}` but names neither a `by` test \
                             nor a positive-only justification"
                        ));
                        continue;
                    }
                    for b in by {
                        if !tests.contains(b) {
                            problems.push(format!(
                                "  row `{id}` -> `{b}`: a `by` test the row does not cite"
                            ));
                            continue;
                        }
                        let Some(body) = fn_body(tree, b, find_test_in_source) else {
                            continue;
                        };
                        if names_token(&body, error) {
                            continue;
                        }
                        let called: Vec<&str> = helpers
                            .iter()
                            .copied()
                            .filter(|h| names_token(&body, last_segment(h)))
                            .collect();
                        if called.is_empty() {
                            problems.push(format!(
                                "  row `{id}` -> `{b}`: its body does not name `{error}`"
                            ));
                            continue;
                        }
                        let helper_names = |h: &&str| {
                            fn_body(tree, h, find_fn_in_source)
                                .is_some_and(|helper_body| names_token(&helper_body, error))
                        };
                        if !called.iter().any(helper_names) {
                            for h in called {
                                problems.push(format!(
                                    "  row `{id}` -> `{b}`: asserts through helper `{h}`, \
                                     whose body does not name `{error}`"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    problems
}

/// One line per helper in `helpers` that does not resolve to a fn with a body
/// at its path in `tree`.
fn helper_problems(tree: &SourceTree, helpers: &[&str]) -> Vec<String> {
    helpers
        .iter()
        .filter_map(|h| {
            resolve_path(tree, h, find_fn_in_source)
                .err()
                .map(|problem| format!("  helper `{h}`: {problem}"))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Skip check: no row rests only on tests that skip without the test suite
// ---------------------------------------------------------------------------

/// Every fn with a body in `tree`: its name and its body lines (the lines
/// after the `fn` line, or the `fn` line itself for a one-line fn). A line is
/// a fn when, with its indent, visibility (`pub`, `pub(crate)`, `pub(super)`)
/// and `const ` or `async ` stripped, it starts with `fn `; the name runs to
/// the first `(` or `<`, and the body is the span [`fn_span`] gives at that
/// indent. Body-less declarations are left out. A fn nested in another is
/// collected on its own, and its text is part of the outer body too.
fn all_functions(tree: &SourceTree) -> Vec<(String, Vec<String>)> {
    let mut functions = Vec::new();
    for (_, text) in &tree.files {
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let item = line.trim_start_matches(' ');
            let indent = line.len() - item.len();
            let item = strip_visibility(item);
            let item = item.strip_prefix("const ").unwrap_or(item);
            let item = item.strip_prefix("async ").unwrap_or(item);
            let Some(rest) = item.strip_prefix("fn ") else {
                continue;
            };
            let name: String = rest.chars().take_while(|&c| c != '(' && c != '<').collect();
            let Some(span) = fn_span(&lines, i, indent) else {
                continue;
            };
            let body = if span.start == span.end {
                &lines[span.start..=span.end]
            } else {
                &lines[span.start + 1..=span.end]
            };
            functions.push((
                name.trim().to_string(),
                body.iter().map(|l| l.to_string()).collect(),
            ));
        }
    }
    functions
}

/// The functions that decide, by checking for the `test-suite` submodule,
/// whether a test runs or skips.
const SKIP_ROOTS: &[&str] = &["test_suite_checked_out", "read_fixture_or_skip"];

/// The names of every fn in `tree` that can skip without the `test-suite`
/// submodule: the [`SKIP_ROOTS`], every fn with a non-`//` body line holding
/// `"SKIP:` (the prints put that literal at the start of a line after
/// `eprintln!(`), and, to a fixpoint, every fn whose non-`//` body lines hold
/// an identifier (a maximal run of ASCII alphanumerics and `_`) other than
/// its own name that is already in the set. Matching is by bare name, so a
/// name shared by two fns pulls both in; that over-approximates, which only
/// makes the guard stricter.
///
/// Every fn that prints a `SKIP:` line is a root, including the one in
/// `jcs.rs` that skips when the workspace's `crates/` directory is absent (a
/// packaged crate). That makes this stricter than a reading limited to the
/// `test-suite` submodule, by design: a row resting only on a test that skips
/// for any reason fails.
///
/// `test_suite_root` and `network_dirs_with_vectors` are not roots. Making
/// them roots pulls in every in-memory classifier test that names them
/// without ever skipping, which more than doubles the set, and no cited test
/// is among the added ones.
///
/// The one way to evade the set: a new test that reads the submodule through
/// `network_dirs_with_vectors()` or `Corpus::test_suite()` without the
/// presence check passes vacuously when the submodule is absent and does not
/// join the set. Review such a reader by hand.
fn skip_reaching(tree: &SourceTree) -> std::collections::BTreeSet<String> {
    let functions = all_functions(tree);
    let code = |body: &[String]| -> Vec<String> {
        body.iter()
            .filter(|l| !l.trim_start().starts_with("//"))
            .cloned()
            .collect()
    };
    let functions: Vec<(String, Vec<String>)> = functions
        .into_iter()
        .map(|(name, body)| {
            let body = code(&body);
            (name, body)
        })
        .collect();
    let mut set: std::collections::BTreeSet<String> =
        SKIP_ROOTS.iter().map(|r| r.to_string()).collect();
    for (name, body) in &functions {
        if body.iter().any(|l| l.contains("\"SKIP:")) {
            set.insert(name.clone());
        }
    }
    loop {
        let mut grew = false;
        for (name, body) in &functions {
            if set.contains(name) {
                continue;
            }
            let reaches = body.iter().any(|l| {
                l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .any(|word| !word.is_empty() && word != name && set.contains(word))
            });
            if reaches {
                set.insert(name.clone());
                grew = true;
            }
        }
        if !grew {
            return set;
        }
    }
}

/// One line per `Covered` or `Partial` row in `rows` with at least one
/// citation whose every citation is a test in [`skip_reaching`]: with the
/// `test-suite` submodule absent, nothing the row cites would run.
fn skip_problems(rows: &[ConformanceRow], tree: &SourceTree) -> Vec<String> {
    let skipping = skip_reaching(tree);
    let mut problems = Vec::new();
    for row in rows {
        let (Status::Covered { tests, .. } | Status::Partial { tests, .. }) = row.status else {
            continue;
        };
        if !tests.is_empty() && tests.iter().all(|t| skipping.contains(last_segment(t))) {
            problems.push(format!(
                "  row `{}`: every cited test skips when the test-suite submodule is absent \
                 ({}); cite a test that runs without it",
                row.id,
                backticked(tests)
            ));
        }
    }
    problems
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// every MUST/SHALL row parsed from the vendored INDEX snapshot is
/// accounted for in the curated table, matched by `(file, normalized-prefix)`.
/// FAILS (listing the unaccounted rows) if a new spec MUST slips in.
#[test]
fn index_guard() {
    let curated_keys: HashSet<(String, String, usize)> = curated_join_keys().into_iter().collect();

    let mut unaccounted = Vec::new();
    for (file, prefix, occ) in method_spec_must_rows(INDEX_SNAPSHOT) {
        if !curated_keys.contains(&(file.clone(), prefix.clone(), occ)) {
            let occ_note = if occ > 0 {
                format!(" (occurrence #{occ})")
            } else {
                String::new()
            };
            unaccounted.push(format!("  {file} :: {prefix}{occ_note}"));
        }
    }

    assert!(
        unaccounted.is_empty(),
        "{} method-spec MUST/SHALL row(s) are unaccounted for in CURATED \
         (add each with a Singleton applicability judgment):\n{}",
        unaccounted.len(),
        unaccounted.join("\n"),
    );
}

/// The curated table has EXACTLY as many rows as the
/// snapshot's MUST/SHALL universe. Catches a typo'd join-key prefix that
/// `index_guard` might accept as a "different" row — an off-by-one with no clear
/// miss.
#[test]
fn curated_len_matches_parsed_must_rows() {
    let parsed = method_spec_must_rows(INDEX_SNAPSHOT).len();
    assert_eq!(
        CURATED.len(),
        parsed,
        "curated table has {} rows but the INDEX snapshot parses {} MUST/SHALL rows — \
         a join-key typo or a missing/extra curated row",
        CURATED.len(),
        parsed,
    );
}

/// Every test a `Covered` or `Partial` row cites is a `#[test] fn` of that
/// name at that module path in the library source, is not `#[ignore]`d and is
/// under no `cfg` that may leave it out. FAILS, naming the row and the
/// citation, on a test that was deleted, renamed, is not a `#[test]`, is
/// ignored or may be configured out, on a `Covered` or `Partial` row that
/// cites no test, and on a `Partial` row that names no missing clause.
#[test]
fn every_covered_row_names_a_real_test() {
    let problems = citation_problems(CURATED, &SourceTree::read(Path::new(CRATE_DIR)));
    assert!(
        problems.is_empty(),
        "{} Covered citation(s) name no real, currently-asserting test \
         (fix the citation, or restore the test):\n{}",
        problems.len(),
        problems.join("\n"),
    );

    // Sanity: the check actually looked at something, so an empty problem
    // list is not the degenerate result of checking nothing.
    let cited_rows = CURATED
        .iter()
        .filter(|row| matches!(row.status, Status::Covered { .. } | Status::Partial { .. }))
        .count();
    assert!(cited_rows > 0, "no Covered or Partial rows to check");
}

/// A `#[test] fn` directly inside an inline module is found: plainly, under
/// doc comments, and next to a `#[should_panic(…)]` spread over several lines.
#[test]
fn find_test_in_source_accepts_a_test_in_an_inline_module() {
    let plain = "fn helper() {}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn name() {\n        assert!(true);\n    }\n}\n";
    assert_eq!(
        find_test_in_source(plain, &["tests"], "name"),
        Ok(FnSpan { start: 7, end: 9 })
    );

    let documented = "mod tests {\n    /// What it checks.\n    ///\n    /// More detail.\n    #[test]\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(documented, &["tests"], "name"),
        Ok(FnSpan { start: 5, end: 5 })
    );

    let should_panic = "mod tests {\n    fn other() {}\n\n    #[test]\n    #[should_panic(\n        expected = \"a long expected message\"\n    )]\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(should_panic, &["tests"], "name"),
        Ok(FnSpan { start: 7, end: 7 })
    );

    let nested = "pub(crate) mod outer {\n    mod inner {\n        #[test]\n        fn name() {}\n    }\n}\n";
    assert_eq!(
        find_test_in_source(nested, &["outer", "inner"], "name"),
        Ok(FnSpan { start: 3, end: 3 })
    );
}

/// A name with no `fn` in the module is reported as missing.
#[test]
fn find_test_in_source_reports_a_missing_function() {
    let source = "mod tests {\n    #[test]\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(source, &["tests"], "other"),
        Err(CitationProblem::NoSuchFunction)
    );
    // A longer name sharing the prefix is a different function.
    assert_eq!(
        find_test_in_source(source, &["tests"], "nam"),
        Err(CitationProblem::NoSuchFunction)
    );
}

/// A helper `fn` of the cited name, with no `#[test]`, is not a test, even
/// when another attribute or a doc comment sits above it.
#[test]
fn find_test_in_source_rejects_a_function_without_the_test_attribute() {
    let bare = "mod tests {\n    #[test]\n    fn other() {}\n\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(bare, &["tests"], "name"),
        Err(CitationProblem::NotATest)
    );
    let attributed =
        "mod tests {\n    /// A helper.\n    #[allow(dead_code)]\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(attributed, &["tests"], "name"),
        Err(CitationProblem::NotATest)
    );
    // The previous item's `#[test]` does not leak onto an adjacent helper.
    let adjacent = "mod tests {\n    #[test]\n    fn other() {}\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(adjacent, &["tests"], "name"),
        Err(CitationProblem::NotATest)
    );
}

/// A `#[test]` that is also `#[ignore]`d, with or without a reason, does not
/// currently assert, so it does not count.
#[test]
fn find_test_in_source_rejects_an_ignored_test() {
    for ignore in ["#[ignore]", "#[ignore = \"needs a live node\"]"] {
        for source in [
            format!("mod tests {{\n    #[test]\n    {ignore}\n    fn name() {{}}\n}}\n"),
            format!("mod tests {{\n    {ignore}\n    #[test]\n    fn name() {{}}\n}}\n"),
        ] {
            assert_eq!(
                find_test_in_source(&source, &["tests"], "name"),
                Err(CitationProblem::Ignored),
                "{source}"
            );
        }
    }
}

/// An attribute counts wherever it sits above the fn: over a comment line, and
/// beside a trailing comment that ends in `;`.
#[test]
fn find_test_in_source_reads_attributes_past_comments() {
    for above in [
        "#[ignore]\n    // Why;\n    #[test]",
        "#[ignore] // why;\n    #[test]",
        "#[ignore = \"see https://example.org\"]\n    #[test] // why;",
    ] {
        let source = format!("mod tests {{\n    {above}\n    fn name() {{}}\n}}\n");
        assert_eq!(
            find_test_in_source(&source, &["tests"], "name"),
            Err(CitationProblem::Ignored),
            "{source}"
        );
    }
}

/// A same-named `#[test]` in a module nested inside the cited one, or in a
/// sibling module, does not satisfy the cited path.
#[test]
fn find_test_in_source_does_not_match_a_nested_or_sibling_module() {
    let nested = "mod tests {\n    mod deeper {\n        #[test]\n        fn name() {}\n    }\n}\n";
    assert_eq!(
        find_test_in_source(nested, &["tests"], "name"),
        Err(CitationProblem::NoSuchFunction)
    );
    let sibling = "mod tests {\n    #[test]\n    fn other() {}\n}\n\nmod more_tests {\n    #[test]\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(sibling, &["tests"], "name"),
        Err(CitationProblem::NoSuchFunction)
    );
}

/// A module path whose inline module is absent is reported by module name,
/// and an out-of-line `mod m;`, whose file a lone text cannot give, as a
/// module with no file.
#[test]
fn find_test_in_source_reports_missing_and_out_of_line_modules() {
    let source = "mod tests {\n    #[test]\n    fn name() {}\n}\n";
    assert_eq!(
        find_test_in_source(source, &["other"], "name"),
        Err(CitationProblem::ModuleNotFound("other".into()))
    );
    assert_eq!(
        find_test_in_source(source, &["tests", "deeper"], "name"),
        Err(CitationProblem::ModuleNotFound("deeper".into()))
    );
    let unclosed = "mod tests {\n    #[test]\n    fn name() {}\n";
    assert_eq!(
        find_test_in_source(unclosed, &["tests"], "name"),
        Err(CitationProblem::ModuleNotFound("tests".into()))
    );
    let out_of_line = "#[cfg(test)]\nmod tests;\n";
    assert_eq!(
        find_test_in_source(out_of_line, &["tests"], "name"),
        Err(no_file("tests", &[]))
    );
}

/// The problem of a `mod {module};` with no file at any of `looked_for`.
fn no_file(module: &str, looked_for: &[&str]) -> CitationProblem {
    CitationProblem::ModuleFileNotFound {
        module: module.to_string(),
        looked_for: looked_for.iter().map(|f| f.to_string()).collect(),
    }
}

/// The file `citation` resolves to in a tree of `files`, and its span there.
fn resolved(files: &[(&str, &str)], citation: &str) -> Result<(String, FnSpan), CitationProblem> {
    let tree = SourceTree::from_memory(files);
    let (file, _, span) = resolve_path(&tree, citation, find_test_in_source)?;
    assert_eq!(check_citation(&tree, citation), Ok(span));
    Ok((file.to_string(), span))
}

/// The answer of [`resolved`] for a one-line test on the 0-based `line` of
/// `file`.
fn at(file: &str, line: usize) -> Result<(String, FnSpan), CitationProblem> {
    Ok((
        file.to_string(),
        FnSpan {
            start: line,
            end: line,
        },
    ))
}

/// `mod tests;` is `m/tests.rs` or `m/tests/mod.rs` below the declaring
/// `m.rs`, beside a declaring `mod.rs`, and one directory deeper for each
/// inline module around the declaration.
#[test]
fn a_citation_follows_an_out_of_line_module_to_its_file() {
    const DECL: &str = "#[cfg(test)]\nmod tests;\n";
    const TESTS: &str = "use super::*;\n\n#[test]\nfn name() {}\n";
    for (declaring, file) in [
        ("src/m.rs", "src/m/tests.rs"),
        ("src/m.rs", "src/m/tests/mod.rs"),
        ("src/m/mod.rs", "src/m/tests.rs"),
    ] {
        assert_eq!(
            resolved(&[(declaring, DECL), (file, TESTS)], "m::tests::name"),
            at(file, 3),
            "{declaring}"
        );
    }
    assert_eq!(
        resolved(
            &[
                ("src/m.rs", "mod a {\n    pub(crate) mod b;\n}\n"),
                ("src/m/a/b.rs", TESTS),
                ("src/m/b.rs", "#[test]\nfn name() {}\n"),
            ],
            "m::a::b::name"
        ),
        at("src/m/a/b.rs", 3)
    );
}

/// The descent goes on in the followed file: into the files of its own
/// modules, and into the modules inline in it.
#[test]
fn a_citation_follows_a_module_nested_in_an_out_of_line_module() {
    let files = [
        ("src/m.rs", "mod tests;\n"),
        (
            "src/m/tests.rs",
            "mod topic;\n\nmod inline {\n    #[test]\n    fn name() {}\n}\n",
        ),
        (
            "src/m/tests/topic.rs",
            "#[test]\nfn name() {}\n\nmod inner {\n    #[test]\n    fn name() {}\n}\n",
        ),
    ];
    assert_eq!(
        resolved(&files, "m::tests::topic::name"),
        at("src/m/tests/topic.rs", 1)
    );
    assert_eq!(
        resolved(&files, "m::tests::topic::inner::name"),
        at("src/m/tests/topic.rs", 5)
    );
    assert_eq!(
        resolved(&files, "m::tests::inline::name"),
        at("src/m/tests.rs", 4)
    );
}

/// A `#[path]` counts from the directory of the declaring file, and the
/// modules a file reached that way declares are beside it, not under its stem.
/// Other attributes and comments may sit around the `#[path]`.
#[test]
fn a_citation_follows_a_path_attribute() {
    let files = [
        ("src/m.rs", "mod tests;\n"),
        (
            "src/m/tests.rs",
            "#[cfg(test)]\n#[path = \"../../tests/vectors/d.rs\"]\n// The drivers;\nmod vectors;\n",
        ),
        ("tests/vectors/d.rs", "mod kid;\n\n#[test]\nfn name() {}\n"),
        ("tests/vectors/kid.rs", "#[test]\nfn name() {}\n"),
        ("tests/vectors/d/kid.rs", "fn decoy() {}\n"),
    ];
    assert_eq!(
        resolved(&files, "m::tests::vectors::name"),
        at("tests/vectors/d.rs", 3)
    );
    assert_eq!(
        resolved(&files, "m::tests::vectors::kid::name"),
        at("tests/vectors/kid.rs", 1)
    );
}

/// A top-level module is the file its declaration in `src/lib.rs` leads to,
/// through a `#[path]` or by name.
#[test]
fn a_top_level_module_declared_with_a_path_in_lib_rs_resolves() {
    let files = [
        (
            "src/lib.rs",
            "pub mod m;\n\n#[cfg(test)]\n#[path = \"../tests/vectors/loader.rs\"]\npub(crate) mod loader;\n",
        ),
        ("src/m.rs", "#[test]\nfn name() {}\n"),
        (
            "tests/vectors/loader.rs",
            "mod kid;\n\n#[test]\nfn name() {}\n",
        ),
        ("tests/vectors/kid.rs", "#[test]\nfn name() {}\n"),
    ];
    assert_eq!(
        resolved(&files, "loader::name"),
        at("tests/vectors/loader.rs", 3)
    );
    assert_eq!(
        resolved(&files, "loader::kid::name"),
        at("tests/vectors/kid.rs", 1)
    );
    assert_eq!(resolved(&files, "m::name"), at("src/m.rs", 1));
}

/// A file under `src/` that the declaration in `src/lib.rs` does not lead to
/// is not compiled, so a test in it does not count: beside a `#[path]` that
/// leads elsewhere, with no declaration, and beside an inline module of its
/// name.
#[test]
fn a_top_level_file_that_lib_rs_does_not_lead_to_is_not_read() {
    const NAME: &str = "#[test]\nfn name() {}\n";
    const WITH_PATH: &str = "#[path = \"../tests/vectors/loader.rs\"]\nmod top;\n";
    for stale in ["src/top.rs", "src/top/mod.rs"] {
        assert_eq!(
            resolved(
                &[
                    ("src/lib.rs", WITH_PATH),
                    (stale, NAME),
                    ("tests/vectors/loader.rs", "fn other() {}\n"),
                ],
                "top::name"
            ),
            Err(CitationProblem::NoSuchFunction),
            "{stale}"
        );
        assert_eq!(
            resolved(
                &[
                    ("src/lib.rs", WITH_PATH),
                    (stale, "fn other() {}\n"),
                    ("tests/vectors/loader.rs", NAME),
                ],
                "top::name"
            ),
            at("tests/vectors/loader.rs", 1),
            "{stale}"
        );
        assert_eq!(
            resolved(&[("src/lib.rs", WITH_PATH), (stale, NAME)], "top::name"),
            Err(no_file("top", &["tests/vectors/loader.rs"])),
            "{stale}"
        );
        for lib in ["pub mod m;\n", "mod top {\n    fn other() {}\n}\n"] {
            assert_eq!(
                resolved(&[("src/lib.rs", lib), (stale, NAME)], "top::name"),
                Err(CitationProblem::TopModuleNotFound("top".into())),
                "{stale}, {lib}"
            );
        }
    }
}

/// A `mod m;` whose file is not in the tree is a problem that names the module
/// and the files looked for, even when the declaring file holds a test of the
/// cited name.
#[test]
fn a_citation_into_a_missing_module_file_fails() {
    const NAME: &str = "\n#[test]\nfn name() {}\n";
    let plain = format!("mod tests;\n{NAME}");
    let through_path = format!("#[path = \"../tests/vectors/d.rs\"]\nmod tests;\n{NAME}");
    let outside = format!("#[path = \"../../elsewhere/d.rs\"]\nmod tests;\n{NAME}");
    assert_eq!(
        resolved(&[("src/m.rs", &plain)], "m::tests::name"),
        Err(no_file("tests", &["src/m/tests.rs", "src/m/tests/mod.rs"]))
    );
    assert_eq!(
        resolved(
            &[("src/m.rs", &through_path), ("src/m/tests.rs", NAME)],
            "m::tests::name"
        ),
        Err(no_file("tests", &["tests/vectors/d.rs"]))
    );
    assert_eq!(
        resolved(&[("src/m.rs", &outside)], "m::tests::name"),
        Err(no_file("tests", &["../elsewhere/d.rs"]))
    );
    assert_eq!(
        resolved(&[("src/lib.rs", &through_path)], "tests::name"),
        Err(no_file("tests", &["tests/vectors/d.rs"]))
    );
    assert_eq!(
        resolved(&[("src/lib.rs", &plain)], "undeclared::name"),
        Err(CitationProblem::TopModuleNotFound("undeclared".into()))
    );
    let message = no_file("tests", &["src/m/tests.rs", "src/m/tests/mod.rs"]).to_string();
    assert!(
        message.contains("`mod tests;`") && message.contains("src/m/tests.rs, src/m/tests/mod.rs"),
        "{message}"
    );
}

/// Only the followed file counts: a test of the cited name in the declaring
/// file or beside the followed one does not, nor does a plain or an ignored fn
/// in it.
#[test]
fn a_test_absent_from_the_followed_file_fails() {
    const NAME: &str = "#[test]\nfn name() {}\n";
    let declaring = format!("mod tests;\n\n{NAME}");
    let answer = |followed: &str| {
        resolved(
            &[
                ("src/m.rs", &declaring),
                ("src/m/tests.rs", followed),
                ("src/m/tests/mod.rs", NAME),
                ("src/m/other.rs", NAME),
                ("src/tests.rs", NAME),
            ],
            "m::tests::name",
        )
    };
    assert_eq!(answer(NAME), at("src/m/tests.rs", 1));
    assert_eq!(
        answer("#[test]\nfn other() {}\n"),
        Err(CitationProblem::NoSuchFunction)
    );
    assert_eq!(
        answer("#[test]\nfn other() {}\n\nfn name() {}\n"),
        Err(CitationProblem::NotATest)
    );
    assert_eq!(
        answer("#[test]\n#[ignore]\nfn name() {}\n"),
        Err(CitationProblem::Ignored)
    );
}

/// rustc resolves a `#[path]` inside an inline module from another directory,
/// so the check refuses it, wherever the file is. It also refuses a path in a
/// `cfg_attr` and one that is not plainly relative.
#[test]
fn a_path_attribute_inside_an_inline_module_is_refused() {
    const NAME: &str = "#[test]\nfn name() {}\n";
    let refused = || Err(CitationProblem::UnsupportedPathAttribute("b".into()));
    assert_eq!(
        resolved(
            &[
                (
                    "src/m.rs",
                    "mod a {\n    #[path = \"b.rs\"]\n    mod b;\n}\n"
                ),
                ("src/b.rs", NAME),
                ("src/m/b.rs", NAME),
                ("src/m/a/b.rs", NAME),
            ],
            "m::a::b::name"
        ),
        refused()
    );
    for attribute in [
        "#[cfg_attr(test, path = \"b.rs\")]",
        "#[cfg_attr(\n    test,\n    path = \"b.rs\"\n)]",
        "#[path = \"/b.rs\"]",
        "#[path = r\"b.rs\"]",
    ] {
        let declaring = format!("{attribute}\nmod b;\n");
        let files = [("src/b.rs", NAME), ("src/m/b.rs", NAME)];
        assert_eq!(
            resolved(
                &[&files[..], &[("src/m.rs", &declaring)]].concat(),
                "m::b::name"
            ),
            refused(),
            "{attribute}"
        );
        assert_eq!(
            resolved(&[("src/lib.rs", &declaring)], "b::name"),
            refused(),
            "{attribute}"
        );
    }
}

/// The attributes the `cfg` self-tests put on an item, without the `#[` and
/// the `]`: those that do not stop a citation, and those that do.
const PASSING: &[&str] = &[
    "cfg(test)",
    "cfg(any(test, feature = \"test-support\"))",
    "allow(dead_code)",
];
const REFUSED: &[&str] = &[
    "cfg(any())",
    "cfg(unix)",
    "cfg(not(test))",
    "cfg(all(test, unix))",
    "cfg(feature = \"test-support\")",
    "cfg_attr(unix, cfg(any()))",
    "cfg_attr(unix, ignore)",
];

/// The problem of `item` under `attribute`.
fn conditional(item: &str, attribute: &str) -> CitationProblem {
    CitationProblem::Conditional {
        item: item.to_string(),
        attribute: attribute.to_string(),
    }
}

/// A `cfg` on a `mod` line, of a module in its own file, inline or at the top
/// level, is accepted only when a unit test build always meets it.
#[test]
fn a_cfg_on_a_mod_line_is_judged() {
    const NAME: &str = "#[test]\nfn name() {}\n";
    let answers = |attribute: &str| {
        let out_of_line = format!("#[{attribute}]\nmod b;\n");
        let nested = format!("mod a {{\n    #[{attribute}]\n    mod b;\n}}\n");
        let inline = format!("#[{attribute}]\nmod b {{\n    #[test]\n    fn name() {{}}\n}}\n");
        [
            resolved(
                &[("src/m.rs", &out_of_line), ("src/m/b.rs", NAME)],
                "m::b::name",
            ),
            resolved(
                &[("src/m.rs", &nested), ("src/m/a/b.rs", NAME)],
                "m::a::b::name",
            ),
            resolved(&[("src/m.rs", &inline)], "m::b::name"),
            resolved(
                &[("src/lib.rs", &out_of_line), ("src/b.rs", NAME)],
                "b::name",
            ),
        ]
    };
    for attribute in PASSING {
        for answer in answers(attribute) {
            assert!(answer.is_ok(), "{attribute}: {answer:?}");
        }
    }
    for attribute in REFUSED {
        for answer in answers(attribute) {
            assert_eq!(answer, Err(conditional("`mod b`", attribute)));
        }
    }
    // Of two declarations the first counts, so its `cfg` is the one judged.
    let two = "#[cfg(unix)]\nmod b;\n#[cfg(not(unix))]\n#[path = \"c.rs\"]\nmod b;\n";
    assert_eq!(
        resolved(
            &[("src/m.rs", two), ("src/m/b.rs", NAME), ("src/c.rs", NAME)],
            "m::b::name"
        ),
        Err(conditional("`mod b`", "cfg(unix)"))
    );
}

/// So is an inner attribute of a module: of a file on the way to the test, the
/// last one or not, and of an inline module.
#[test]
fn an_inner_cfg_of_a_module_is_judged() {
    const NAME: &str = "#[test]\nfn name() {}\n";
    let answers = |attribute: &str| {
        let last = format!("//! Docs.\n\n#![{attribute}]\n\n{NAME}");
        let between = format!("//! Docs.\n#![{attribute}] // why;\n\nmod c;\n");
        let inline =
            format!("mod b {{\n    #![{attribute}]\n\n    #[test]\n    fn name() {{}}\n}}\n");
        [
            (
                "src/m/b.rs",
                resolved(
                    &[("src/m.rs", "mod b;\n"), ("src/m/b.rs", &last)],
                    "m::b::name",
                ),
            ),
            (
                "src/m/b.rs",
                resolved(
                    &[
                        ("src/m.rs", "mod b;\n"),
                        ("src/m/b.rs", &between),
                        ("src/m/b/c.rs", NAME),
                    ],
                    "m::b::c::name",
                ),
            ),
            (
                "src/m.rs",
                resolved(
                    &[("src/lib.rs", "mod m;\n"), ("src/m.rs", &last)],
                    "m::name",
                ),
            ),
            ("`mod b`", resolved(&[("src/m.rs", &inline)], "m::b::name")),
        ]
    };
    for attribute in PASSING {
        for (_, answer) in answers(attribute) {
            assert!(answer.is_ok(), "{attribute}: {answer:?}");
        }
    }
    for attribute in REFUSED {
        for (item, answer) in answers(attribute) {
            assert_eq!(answer, Err(conditional(item, attribute)));
        }
    }
}

/// And so is a `cfg` on the test, wherever it sits among its attributes. The
/// `cfg` of the item before it does not count.
#[test]
fn a_cfg_on_the_test_is_judged() {
    let answers = |attribute: &str| {
        [
            format!("#[{attribute}]\n#[test]\nfn name() {{}}\n"),
            format!("#[test]\n#[{attribute}]\nfn name() {{}}\n"),
            format!("#[{attribute}] // why;\n#[test]\nfn name() {{}}\n"),
            format!("#[{attribute}]\n// Why;\n#[test]\nfn name() {{}}\n"),
        ]
        .map(|text| resolved(&[("src/m.rs", &text)], "m::name"))
    };
    for attribute in PASSING {
        for answer in answers(attribute) {
            assert!(answer.is_ok(), "{attribute}: {answer:?}");
        }
    }
    for attribute in REFUSED {
        for answer in answers(attribute) {
            assert_eq!(answer, Err(conditional("the fn", attribute)));
        }
    }
    let spanning = "#[cfg(any(\n    unix,\n    windows\n))]\n#[test]\nfn name() {}\n";
    assert_eq!(
        resolved(&[("src/m.rs", spanning)], "m::name"),
        Err(conditional("the fn", "cfg(any(unix,windows))"))
    );
    let neighbour = "#[cfg(unix)]\nfn other() {}\n#[test]\nfn name() {}\n";
    assert_eq!(
        resolved(&[("src/m.rs", neighbour)], "m::name"),
        at("src/m.rs", 3)
    );

    let message = conditional("`mod b`", "cfg(unix)").to_string();
    assert!(
        message.contains("`mod b` is under `cfg(unix)`") && message.contains("`cfg(test)`"),
        "{message}"
    );
}

/// Against the real crate source: an unknown top-level module is not
/// declared, a path without `::` is malformed, a name absent from a real module is
/// missing, and a real cited test resolves.
#[test]
fn check_citation_resolves_against_the_crate_source() {
    let src = &SourceTree::read(Path::new(CRATE_DIR));
    assert_eq!(
        check_citation(src, "nosuchmodule::tests::x"),
        Err(CitationProblem::TopModuleNotFound("nosuchmodule".into()))
    );
    assert_eq!(
        check_citation(src, "nocolons"),
        Err(CitationProblem::Malformed)
    );
    assert_eq!(
        check_citation(src, "resolver::tests::"),
        Err(CitationProblem::Malformed)
    );
    assert_eq!(
        check_citation(src, "resolver::tests::no_such_test_anywhere"),
        Err(CitationProblem::NoSuchFunction)
    );
    assert!(
        check_citation(
            src,
            "resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied"
        )
        .is_ok()
    );
}

/// The row-level report names the row and the bad citation, says nothing
/// about a good one, and flags a `Covered` row that cites nothing.
#[test]
fn citation_problems_names_the_row_and_the_bad_citation() {
    const GOOD: &str =
        "resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied";
    const BOGUS: &str = "resolver::tests::a_test_that_was_renamed_away";
    let rows = [
        ConformanceRow {
            id: "synthetic.md:good-and-bogus",
            file: "synthetic.md",
            keyword: "MUST",
            prefix: "",
            status: Status::Covered {
                tests: &[GOOD, BOGUS],
                rejection: Rejection::NotARejection,
            },
        },
        ConformanceRow {
            id: "synthetic.md:not-covered",
            file: "synthetic.md",
            keyword: "MUST",
            prefix: "",
            status: Status::Gap("not implemented"),
        },
    ];
    let problems = citation_problems(&rows, &SourceTree::read(Path::new(CRATE_DIR)));
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:good-and-bogus") && problems[0].contains(BOGUS),
        "{problems:?}"
    );
    assert!(!problems[0].contains(GOOD), "{problems:?}");

    let empty = [ConformanceRow {
        id: "synthetic.md:empty",
        file: "synthetic.md",
        keyword: "MUST",
        prefix: "",
        status: Status::Covered {
            tests: &[],
            rejection: Rejection::NotARejection,
        },
    }];
    let problems = citation_problems(&empty, &SourceTree::read(Path::new(CRATE_DIR)));
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:empty") && problems[0].contains("cites no test"),
        "{problems:?}"
    );
}

/// A Partial row must cite a test for the clauses the crate implements and
/// name the clause it does not: one with no test, or with a blank missing
/// clause, is reported by row; a well-formed one is not.
#[test]
fn citation_problems_flags_a_partial_row_without_tests_or_missing_clause() {
    const GOOD: &str =
        "resolver::tests::rotation::a_later_update_at_the_introducing_height_is_found_and_applied";
    let rows = [
        ConformanceRow {
            id: "synthetic.md:partial-without-tests",
            file: "synthetic.md",
            keyword: "MUST",
            prefix: "",
            status: Status::Partial {
                tests: &[],
                missing: "x",
                rejection: Rejection::NotARejection,
            },
        },
        ConformanceRow {
            id: "synthetic.md:partial-without-missing-clause",
            file: "synthetic.md",
            keyword: "MUST",
            prefix: "",
            status: Status::Partial {
                tests: &[GOOD],
                missing: "  ",
                rejection: Rejection::NotARejection,
            },
        },
        ConformanceRow {
            id: "synthetic.md:partial-well-formed",
            file: "synthetic.md",
            keyword: "MUST",
            prefix: "",
            status: Status::Partial {
                tests: &[GOOD],
                missing: "the clause the crate does not implement",
                rejection: Rejection::NotARejection,
            },
        },
    ];
    let problems = citation_problems(&rows, &SourceTree::read(Path::new(CRATE_DIR)));
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:partial-without-tests")
            && problems[0].contains("Partial but cites no test"),
        "{problems:?}"
    );
    assert!(
        problems[1].contains("synthetic.md:partial-without-missing-clause")
            && problems[1].contains("names no missing clause"),
        "{problems:?}"
    );
    assert!(
        problems
            .iter()
            .all(|p| !p.contains("synthetic.md:partial-well-formed")),
        "{problems:?}"
    );
}

/// The Rejection column renders each kind: the error and the asserting tests
/// for a refusal (each pair in turn, joined by `; `, when the MUST is
/// enforced by more than one refusal), the reason for a positive-only row,
/// and a dash for a row that is not a refusal or that has no rejection kind.
#[test]
fn rejection_cell_renders_each_kind() {
    let rejects = Status::Covered {
        tests: &["document::tests::x"],
        rejection: Rejection::Rejects {
            errors: &[("Btcr2Error::InvalidDidUpdate", &["document::tests::x"])],
        },
    };
    assert_eq!(
        rejection_cell(&rejects),
        "rejects `Btcr2Error::InvalidDidUpdate`, asserted by `document::tests::x`"
    );
    let rejects_two = Status::Covered {
        tests: &[
            "document::tests::x",
            "document::tests::y",
            "document::tests::z",
        ],
        rejection: Rejection::Rejects {
            errors: &[
                ("Btcr2Error::InvalidDidUpdate", &["document::tests::x"]),
                (
                    "Btcr2Error::MissingUpdateData",
                    &["document::tests::y", "document::tests::z"],
                ),
            ],
        },
    };
    assert_eq!(
        rejection_cell(&rejects_two),
        "rejects `Btcr2Error::InvalidDidUpdate`, asserted by `document::tests::x`; \
         rejects `Btcr2Error::MissingUpdateData`, asserted by `document::tests::y`, \
         `document::tests::z`"
    );
    let positive_only = Status::Covered {
        tests: &["document::tests::x"],
        rejection: Rejection::PositiveOnly("no input reaches it"),
    };
    assert_eq!(
        rejection_cell(&positive_only),
        "positive only: no input reaches it"
    );
    let not_a_rejection = Status::Covered {
        tests: &["document::tests::x"],
        rejection: Rejection::NotARejection,
    };
    assert_eq!(rejection_cell(&not_a_rejection), "—");
    assert_eq!(rejection_cell(&Status::Gap("g")), "—");
}

/// Every `Covered` or `Partial` row that declares a rejection shows it: each
/// `by` test is cited by the row and names the declared error in code (or as
/// a string literal equal to it), directly or through a helper on
/// [`TOKEN_HELPERS`] whose body names it; a positive-only row says why; and
/// every allowlisted helper resolves.
#[test]
fn every_rejection_row_is_asserted_by_a_cited_test_naming_its_error() {
    let tree = SourceTree::read(Path::new(CRATE_DIR));
    let mut problems = helper_problems(&tree, TOKEN_HELPERS);
    problems.extend(rejection_problems(CURATED, &tree, TOKEN_HELPERS));
    assert!(
        problems.is_empty(),
        "{} rejection row problem(s) (fix the `by` list or the token, or strengthen \
         the test):\n{}",
        problems.len(),
        problems.join("\n"),
    );

    // Sanity: the check looked at real rejection rows.
    let has_rejects = CURATED.iter().any(|row| {
        matches!(
            row.status,
            Status::Covered {
                rejection: Rejection::Rejects { .. },
                ..
            } | Status::Partial {
                rejection: Rejection::Rejects { .. },
                ..
            }
        )
    });
    assert!(has_rejects, "no Rejects rows to check");
}

/// A body closes at the first later line equal to the fn's indent plus `}`,
/// whatever braces sit deeper (a raw string holding braces included); a
/// one-line fn is its own span; a declaration with no body, or a body that
/// never closes, has none.
#[test]
fn fn_span_closes_bodies_at_the_indent_brace() {
    let lines = |s: &'static str| -> Vec<&'static str> { s.lines().collect() };

    assert_eq!(
        fn_span(&lines("fn x() {}"), 0, 0),
        Some(FnSpan { start: 0, end: 0 })
    );
    assert_eq!(
        fn_span(&lines("fn x() {\n    let a = 1;\n}\nfn y() {}\n"), 0, 0),
        Some(FnSpan { start: 0, end: 2 })
    );
    let raw_braces = r##"    fn x() {
        let s = r#"{ }"#;
        if s.is_empty() {
            f(s);
        }
    }
    fn y() {}
"##;
    assert_eq!(
        fn_span(&lines(raw_braces), 0, 4),
        Some(FnSpan { start: 0, end: 5 })
    );
    assert_eq!(
        fn_span(&lines("fn x(\n    a: u8,\n) -> u8 {\n    a\n}\n"), 0, 0),
        Some(FnSpan { start: 0, end: 4 })
    );
    assert_eq!(fn_span(&lines("fn x();\nfn y() {}\n"), 0, 0), None);
    assert_eq!(fn_span(&lines("fn x() {\n    a\n"), 0, 0), None);
}

/// The lexer keeps code and drops comments (trailing, nested blocks over
/// several lines), replaces string literals (raw with `#`, continued across
/// lines, holding escaped quotes) by `""` and char and byte literals by
/// `' '`, leaves lifetimes as code, and collects each literal's text with its
/// escapes as written.
#[test]
fn strip_strings_and_comments_keeps_code_and_collects_literals() {
    let source = r###"let a = f(x); // trailing comment
/* outer /* inner
   still inside */ still outer
*/ let b = 2;
let c = r##"a "# b"##;
let d = "first \
    second";
let q = '"'; let y = b'"'; let z = '\'';
fn g<'a>(s: &'a str) -> &'a str { s }
let e = "a \"q\" b";"###;
    let body: Vec<&str> = source.lines().collect();
    let (code, literals) = strip_strings_and_comments(&body);
    assert_eq!(
        code,
        [
            "let a = f(x);",
            "",
            "",
            " let b = 2;",
            r#"let c = "";"#,
            r#"let d = """#,
            ";",
            "let q = ' '; let y = b' '; let z = ' ';",
            "fn g<'a>(s: &'a str) -> &'a str { s }",
            r#"let e = "";"#,
        ]
    );
    assert_eq!(
        literals,
        [
            r##"a "# b"##.to_string(),
            [r"first \", "    second"].join("\n"),
            r#"a \"q\" b"#.to_string(),
        ]
    );
}

/// The token matches as code at identifier boundaries, or as a string literal
/// equal to it; never inside a longer identifier, a comment of any kind, a
/// message, a raw string, a raw byte string, a string continued across lines,
/// or a string holding an escaped quote. Char and byte literals holding `"`,
/// a string ending in an escaped backslash, and lifetimes do not throw the
/// lexer off.
#[test]
fn names_token_respects_identifier_boundaries_and_skips_comments_and_strings() {
    let names = |source: &str, token: &str| {
        let body: Vec<&str> = source.lines().collect();
        names_token(&body, token)
    };
    const T: &str = "Btcr2Error::InvalidDidUpdate";
    for source in [
        "let _ = Btcr2Error::InvalidDidUpdate(m);",
        r#"let q = '"'; let e = Btcr2Error::InvalidDidUpdate(m);"#,
        r#"let b = b'"'; let e = Btcr2Error::InvalidDidUpdate(m);"#,
        "fn f<'a>(x: &'a str) -> Btcr2Error { Btcr2Error::InvalidDidUpdate(x.into()) }",
    ] {
        assert!(names(source, T), "{source}");
    }
    for source in [
        "let e = Btcr2Error::InvalidDidUpdateX;",
        "// Btcr2Error::InvalidDidUpdate",
        "let x = 1; // Btcr2Error::InvalidDidUpdate",
        "/* Btcr2Error::InvalidDidUpdate */",
        "let a = 1; /* opened\nBtcr2Error::InvalidDidUpdate\nclosed */ let b = 2;",
        "/* a /* b */ Btcr2Error::InvalidDidUpdate */",
        r#"panic!("expected Btcr2Error::InvalidDidUpdate, got {e:?}")"#,
        r#"assert!(ok, "must be Btcr2Error::InvalidDidUpdate")"#,
        r##"let s = r#"see Btcr2Error::InvalidDidUpdate"#;"##,
        concat!(
            r#"let s = "first \"#,
            "\n",
            r#"    Btcr2Error::InvalidDidUpdate";"#
        ),
        r#"let s = "got \" then Btcr2Error::InvalidDidUpdate";"#,
        r##"let s = br#"a " Btcr2Error::InvalidDidUpdate"#;"##,
        // A string ending in an escaped backslash closes at its quote; a lexer that
        // treats any quote after a backslash as escaped would read the next string's
        // text as code. Deleting the escape arm does not make this case fail.
        r#"let s = "a\\"; let t = "Btcr2Error::InvalidDidUpdate x";"#,
    ] {
        assert!(!names(source, T), "{source}");
    }

    const URI: &str = "https://btcr2.dev/ns#LATE_PUBLISHING";
    let compared = r#"assert_eq!(d["type"], "https://btcr2.dev/ns#LATE_PUBLISHING");"#;
    let raw = r##"let t = r#"https://btcr2.dev/ns#LATE_PUBLISHING"#;"##;
    assert!(names(compared, URI));
    assert!(names(raw, URI));
    assert!(!names(
        r#"let s = "see https://btcr2.dev/ns#LATE_PUBLISHING";"#,
        URI
    ));
    assert!(!names(compared, "LATE_PUBLISHING"));
    assert!(!names(raw, "LATE_PUBLISHING"));
    assert!(!names("let c = INVALID_DID_UPDATE;", "INVALID_DID"));
    assert!(names("let c = INVALID_DID;", "INVALID_DID"));
}

/// A synthetic `Covered` row rejecting each `(error, by)` pair in `errors`.
fn rejects_row(
    id: &'static str,
    tests: &'static [&'static str],
    errors: &'static [(&'static str, &'static [&'static str])],
) -> ConformanceRow {
    ConformanceRow {
        id,
        file: "synthetic.md",
        keyword: "MUST",
        prefix: "",
        status: Status::Covered {
            tests,
            rejection: Rejection::Rejects { errors },
        },
    }
}

/// A rejection row with no `by` test, a blank error or a blank positive-only
/// justification is reported by row; a justified positive-only row is not.
#[test]
fn rejection_problems_flag_a_rejection_with_no_by_test_or_justification() {
    const SRC: &str = "mod tests {\n    #[test]\n    fn t() {\n        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdate(_))));\n    }\n}\n";
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    let positive_only = |id, reason| ConformanceRow {
        id,
        file: "synthetic.md",
        keyword: "MUST",
        prefix: "",
        status: Status::Partial {
            tests: &["m::tests::t"],
            missing: "x",
            rejection: Rejection::PositiveOnly(reason),
        },
    };
    let rows = [
        rejects_row(
            "synthetic.md:no-by",
            &["m::tests::t"],
            &[("Btcr2Error::InvalidDidUpdate", &[])],
        ),
        rejects_row(
            "synthetic.md:blank-error",
            &["m::tests::t"],
            &[(" ", &["m::tests::t"])],
        ),
        positive_only("synthetic.md:blank-justification", ""),
        positive_only("synthetic.md:justified", "no input reaches it"),
    ];
    let problems = rejection_problems(&rows, &tree, &[]);
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:no-by")
            && problems[0].contains("neither a `by` test nor a positive-only justification"),
        "{problems:?}"
    );
    assert!(
        problems[1].contains("synthetic.md:blank-error") && problems[1].contains("names no error"),
        "{problems:?}"
    );
    assert!(
        problems[2].contains("synthetic.md:blank-justification")
            && problems[2].contains("no justification"),
        "{problems:?}"
    );
    assert!(
        problems
            .iter()
            .all(|p| !p.contains("synthetic.md:justified")),
        "{problems:?}"
    );
}

/// A `by` test the row does not cite is reported, naming the row and that
/// test; the cited `by` test is not named.
#[test]
fn rejection_problems_flag_a_by_test_the_row_does_not_cite() {
    const SRC: &str = r#"mod tests {
    #[test]
    fn names_it() {
        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdate(_))));
    }

    #[test]
    fn uncited() {
        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdate(_))));
    }
}
"#;
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    let rows = [rejects_row(
        "synthetic.md:uncited-by",
        &["m::tests::names_it"],
        &[(
            "Btcr2Error::InvalidDidUpdate",
            &["m::tests::names_it", "m::tests::uncited"],
        )],
    )];
    let problems = rejection_problems(&rows, &tree, &[]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:uncited-by")
            && problems[0].contains("m::tests::uncited")
            && problems[0].contains("does not cite"),
        "{problems:?}"
    );
    assert!(!problems[0].contains("names_it"), "{problems:?}");
}

/// A cited `by` test whose body does not name the token, names only a longer
/// identifier, or names it only in a `//` line, is reported by row and test;
/// one that names it is not.
#[test]
fn rejection_problems_flag_a_by_test_whose_body_lacks_the_token() {
    const SRC: &str = r#"mod tests {
    #[test]
    fn names_it() {
        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdate(_))));
    }

    #[test]
    fn lacks_it() {
        assert!(run().is_err());
    }

    #[test]
    fn near_miss() {
        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdateX(_))));
    }

    #[test]
    fn comment_only() {
        // Btcr2Error::InvalidDidUpdate
        assert!(run().is_err());
    }
}
"#;
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    const T: &str = "Btcr2Error::InvalidDidUpdate";
    let rows = [
        rejects_row(
            "synthetic.md:names-it",
            &["m::tests::names_it"],
            &[(T, &["m::tests::names_it"])],
        ),
        rejects_row(
            "synthetic.md:lacks-it",
            &["m::tests::lacks_it"],
            &[(T, &["m::tests::lacks_it"])],
        ),
        rejects_row(
            "synthetic.md:near-miss",
            &["m::tests::near_miss"],
            &[(T, &["m::tests::near_miss"])],
        ),
        rejects_row(
            "synthetic.md:comment-only",
            &["m::tests::comment_only"],
            &[(T, &["m::tests::comment_only"])],
        ),
    ];
    let problems = rejection_problems(&rows, &tree, &[]);
    assert_eq!(problems.len(), 3, "{problems:?}");
    for (problem, (row, test)) in problems.iter().zip([
        ("synthetic.md:lacks-it", "m::tests::lacks_it"),
        ("synthetic.md:near-miss", "m::tests::near_miss"),
        ("synthetic.md:comment-only", "m::tests::comment_only"),
    ]) {
        assert!(
            problem.contains(row)
                && problem.contains(test)
                && problem.contains("does not name `Btcr2Error::InvalidDidUpdate`"),
            "{problems:?}"
        );
    }
    assert!(
        problems.iter().all(|p| !p.contains("names_it")),
        "{problems:?}"
    );
}

/// Each pair of a row that declares several rejections is checked on its
/// own: a second pair whose `by` test does not name its token is reported,
/// naming that token and that test, while the first pair, which holds, is
/// not; a row whose pairs all hold yields nothing.
#[test]
fn rejection_problems_flag_a_failing_second_pair() {
    const SRC: &str = r#"mod tests {
    #[test]
    fn first() {
        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdate(_))));
    }

    #[test]
    fn second() {
        assert!(run().is_err());
    }

    #[test]
    fn third() {
        assert!(matches!(run(), Err(Btcr2Error::MissingUpdateData { .. })));
    }
}
"#;
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    let rows = [
        rejects_row(
            "synthetic.md:second-pair-fails",
            &["m::tests::first", "m::tests::second"],
            &[
                ("Btcr2Error::InvalidDidUpdate", &["m::tests::first"]),
                ("Btcr2Error::MissingUpdateData", &["m::tests::second"]),
            ],
        ),
        rejects_row(
            "synthetic.md:both-pairs-hold",
            &["m::tests::first", "m::tests::third"],
            &[
                ("Btcr2Error::InvalidDidUpdate", &["m::tests::first"]),
                ("Btcr2Error::MissingUpdateData", &["m::tests::third"]),
            ],
        ),
    ];
    let problems = rejection_problems(&rows, &tree, &[]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:second-pair-fails")
            && problems[0].contains("m::tests::second")
            && problems[0].contains("does not name `Btcr2Error::MissingUpdateData`"),
        "{problems:?}"
    );
    assert!(!problems[0].contains("m::tests::first"), "{problems:?}");
}

/// A row that declares a rejection with no `(error, by)` pair at all is
/// reported by row; a blank token or an empty `by` list in a later pair is
/// reported even when the first pair holds.
#[test]
fn rejection_problems_flag_an_empty_errors_list() {
    const SRC: &str = "mod tests {\n    #[test]\n    fn t() {\n        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdate(_))));\n    }\n}\n";
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    let rows = [
        rejects_row("synthetic.md:no-pairs", &["m::tests::t"], &[]),
        rejects_row(
            "synthetic.md:blank-second-token",
            &["m::tests::t"],
            &[
                ("Btcr2Error::InvalidDidUpdate", &["m::tests::t"]),
                (" ", &["m::tests::t"]),
            ],
        ),
        rejects_row(
            "synthetic.md:empty-second-by",
            &["m::tests::t"],
            &[
                ("Btcr2Error::InvalidDidUpdate", &["m::tests::t"]),
                ("Btcr2Error::MissingUpdateData", &[]),
            ],
        ),
    ];
    let problems = rejection_problems(&rows, &tree, &[]);
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:no-pairs")
            && problems[0].contains("Rejects declares no error"),
        "{problems:?}"
    );
    assert!(
        problems[1].contains("synthetic.md:blank-second-token")
            && problems[1].contains("names no error"),
        "{problems:?}"
    );
    assert!(
        problems[2].contains("synthetic.md:empty-second-by")
            && problems[2].contains("Btcr2Error::MissingUpdateData")
            && problems[2].contains("neither a `by` test"),
        "{problems:?}"
    );
}

/// A token that appears only in an assert or panic message, after a trailing
/// `//`, or inside a block comment does not show the rejection; the same
/// token in a `matches!` pattern does. A problem-details type URI counts as
/// a string literal equal to it, and not inside a longer message.
#[test]
fn rejection_problems_flag_a_token_only_in_a_message_or_a_comment() {
    const SRC: &str = r##"mod tests {
    #[test]
    fn message_only() {
        let r = run();
        assert!(r.is_err(), "expected Btcr2Error::InvalidDidUpdate, got {r:?}");
    }

    #[test]
    fn panic_only() {
        match run() {
            Err(_) => {}
            other => panic!("expected Btcr2Error::InvalidDidUpdate, got {other:?}"),
        }
    }

    #[test]
    fn trailing_comment() {
        assert!(run().is_err()); // Btcr2Error::InvalidDidUpdate
    }

    #[test]
    fn block_comment() {
        /* the refusal is
           Btcr2Error::InvalidDidUpdate */
        assert!(run().is_err());
    }

    #[test]
    fn in_code() {
        assert!(matches!(run(), Err(Btcr2Error::InvalidDidUpdate(_))), "the refusal is typed");
    }

    #[test]
    fn uri_literal() {
        assert_eq!(d["type"], "https://btcr2.dev/ns#LATE_PUBLISHING");
    }

    #[test]
    fn uri_in_message() {
        assert!(ok, "expected https://btcr2.dev/ns#LATE_PUBLISHING");
    }
}
"##;
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    const T: &str = "Btcr2Error::InvalidDidUpdate";
    let rows = [
        rejects_row(
            "synthetic.md:message-only",
            &["m::tests::message_only"],
            &[(T, &["m::tests::message_only"])],
        ),
        rejects_row(
            "synthetic.md:panic-only",
            &["m::tests::panic_only"],
            &[(T, &["m::tests::panic_only"])],
        ),
        rejects_row(
            "synthetic.md:trailing-comment",
            &["m::tests::trailing_comment"],
            &[(T, &["m::tests::trailing_comment"])],
        ),
        rejects_row(
            "synthetic.md:block-comment",
            &["m::tests::block_comment"],
            &[(T, &["m::tests::block_comment"])],
        ),
        rejects_row(
            "synthetic.md:in-code",
            &["m::tests::in_code"],
            &[(T, &["m::tests::in_code"])],
        ),
    ];
    let problems = rejection_problems(&rows, &tree, &[]);
    assert_eq!(problems.len(), 4, "{problems:?}");
    for (problem, (row, test)) in problems.iter().zip([
        ("synthetic.md:message-only", "m::tests::message_only"),
        ("synthetic.md:panic-only", "m::tests::panic_only"),
        (
            "synthetic.md:trailing-comment",
            "m::tests::trailing_comment",
        ),
        ("synthetic.md:block-comment", "m::tests::block_comment"),
    ]) {
        assert!(
            problem.contains(row) && problem.contains(test),
            "{problems:?}"
        );
    }
    assert!(
        problems.iter().all(|p| !p.contains("in_code")),
        "{problems:?}"
    );

    const URI: &str = "https://btcr2.dev/ns#LATE_PUBLISHING";
    let rows = [
        rejects_row(
            "synthetic.md:uri-literal",
            &["m::tests::uri_literal"],
            &[(URI, &["m::tests::uri_literal"])],
        ),
        rejects_row(
            "synthetic.md:uri-in-message",
            &["m::tests::uri_in_message"],
            &[(URI, &["m::tests::uri_in_message"])],
        ),
    ];
    let problems = rejection_problems(&rows, &tree, &[]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:uri-in-message")
            && problems[0].contains("m::tests::uri_in_message"),
        "{problems:?}"
    );
}

/// A `by` test that asserts through an allowlisted helper passes only when
/// the helper's body names the token; a helper that lacks it is named, and a
/// helper that names the token but is not on the allowlist does not count.
#[test]
fn rejection_problems_flag_an_allowlisted_helper_that_lacks_the_token() {
    const SRC: &str = r#"mod tests {
    fn good_helper(err: Btcr2Error) -> String {
        match err {
            Btcr2Error::InvalidDidUpdate(detail) => detail,
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    fn bad_helper(err: Btcr2Error) -> String {
        format!("{err:?}")
    }

    fn unlisted_helper(err: Btcr2Error) -> bool {
        matches!(err, Btcr2Error::InvalidDidUpdate(_))
    }

    #[test]
    fn calls_good() {
        let detail = good_helper(run().unwrap_err());
        assert!(detail.contains("id"));
    }

    #[test]
    fn calls_bad() {
        let detail = bad_helper(run().unwrap_err());
        assert!(detail.contains("id"));
    }

    #[test]
    fn calls_unlisted() {
        assert!(unlisted_helper(run().unwrap_err()));
    }
}
"#;
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    const T: &str = "Btcr2Error::InvalidDidUpdate";
    let helpers = ["m::tests::good_helper", "m::tests::bad_helper"];
    let rows = [
        rejects_row(
            "synthetic.md:calls-good",
            &["m::tests::calls_good"],
            &[(T, &["m::tests::calls_good"])],
        ),
        rejects_row(
            "synthetic.md:calls-bad",
            &["m::tests::calls_bad"],
            &[(T, &["m::tests::calls_bad"])],
        ),
        rejects_row(
            "synthetic.md:calls-unlisted",
            &["m::tests::calls_unlisted"],
            &[(T, &["m::tests::calls_unlisted"])],
        ),
    ];
    assert!(helper_problems(&tree, &helpers).is_empty());
    let problems = rejection_problems(&rows, &tree, &helpers);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:calls-bad")
            && problems[0].contains("m::tests::calls_bad")
            && problems[0].contains("helper `m::tests::bad_helper`"),
        "{problems:?}"
    );
    assert!(
        problems[1].contains("synthetic.md:calls-unlisted")
            && problems[1].contains("m::tests::calls_unlisted")
            && problems[1].contains("its body does not name"),
        "{problems:?}"
    );
    assert!(
        problems
            .iter()
            .all(|p| !p.contains("calls-good") && !p.contains("good_helper")),
        "{problems:?}"
    );
}

/// An allowlisted helper that names no fn at its path is reported; one that
/// resolves, test or not, is not.
#[test]
fn helper_problems_flag_an_allowlisted_helper_that_does_not_resolve() {
    const SRC: &str = "mod tests {\n    fn present(err: Btcr2Error) -> bool {\n        matches!(err, Btcr2Error::InvalidDidUpdate(_))\n    }\n}\n";
    let tree = SourceTree::from_memory(&[("src/m.rs", SRC)]);
    let problems = helper_problems(
        &tree,
        &[
            "m::tests::present",
            "m::tests::renamed_away",
            "nomodule::tests::present",
        ],
    );
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems[0].contains("m::tests::renamed_away")
            && problems[0].contains("no fn of that name"),
        "{problems:?}"
    );
    assert!(
        problems[1].contains("nomodule::tests::present")
            && problems[1].contains("looked for src/nomodule.rs"),
        "{problems:?}"
    );
}

/// No `Covered` or `Partial` row rests only on tests that skip when the
/// `test-suite` submodule is absent: each cites at least one test that runs
/// without it. `BTCR2_REQUIRE_TEST_SUITE` does not change the result.
#[test]
fn no_row_rests_only_on_tests_that_skip_without_the_test_suite() {
    let problems = skip_problems(CURATED, &SourceTree::read(Path::new(CRATE_DIR)));
    assert!(
        problems.is_empty(),
        "{} row(s) cite only tests that skip without the test-suite submodule \
         (cite a test that runs without it):\n{}",
        problems.len(),
        problems.join("\n"),
    );
}

/// On the crate source, the skip set holds both roots, a test that prints
/// its own `SKIP:` line, tests that reach a root through helpers, and the
/// packaged-crate `SKIP:` printer; it does not hold a submodule-free test,
/// an in-memory resolver test, or the path helpers that are not roots.
#[test]
fn skip_reaching_set_on_the_crate_source() {
    let set = skip_reaching(&SourceTree::read(Path::new(CRATE_DIR)));
    for name in [
        "test_suite_checked_out",
        "read_fixture_or_skip",
        "decoding_inverts_encoding_for_every_test_suite_did",
        "op_vectors_create_derives_expected_did",
        "no_other_workspace_source_names_the_canonicalizer_crate",
    ] {
        assert!(set.contains(name), "{name} missing from {set:?}");
    }
    for name in [
        "decoding_inverts_encoding_for_every_spec_example",
        "a_later_update_at_the_introducing_height_is_found_and_applied",
        "test_suite_root",
        "network_dirs_with_vectors",
    ] {
        assert!(!set.contains(name), "{name} unexpectedly in {set:?}");
    }
}

/// A row whose every citation skips, directly, through a wrapper, or through
/// a `SKIP:` printer, is reported by row; a row with one citation that runs
/// without the submodule is not. A test that calls nothing stays out of the
/// set.
#[test]
fn skip_problems_flag_a_row_whose_citations_all_skip() {
    const TEST_VECTORS: &str = "pub(crate) fn test_suite_checked_out() -> bool {\n    true\n}\n";
    const M: &str = r#"mod tests {
    #[test]
    fn direct() {
        if !test_suite_checked_out() {
            return;
        }
        assert!(true);
    }

    fn wrapper() -> bool {
        test_suite_checked_out()
    }

    #[test]
    fn wrapped() {
        if !wrapper() {
            return;
        }
        assert!(true);
    }

    fn printer() -> Option<String> {
        eprintln!(
            "SKIP: absent"
        );
        None
    }

    #[test]
    fn printed() {
        let Some(_) = printer() else {
            return;
        };
    }

    #[test]
    fn free() {
        assert_eq!(1 + 1, 2);
    }
}
"#;
    let tree = SourceTree::from_memory(&[("src/test_vectors.rs", TEST_VECTORS), ("src/m.rs", M)]);
    let set = skip_reaching(&tree);
    for name in [
        "test_suite_checked_out",
        "direct",
        "wrapper",
        "wrapped",
        "printer",
        "printed",
    ] {
        assert!(set.contains(name), "{name} missing from {set:?}");
    }
    assert!(!set.contains("free"), "{set:?}");

    let row = |id, tests| ConformanceRow {
        id,
        file: "synthetic.md",
        keyword: "MUST",
        prefix: "",
        status: Status::Covered {
            tests,
            rejection: Rejection::NotARejection,
        },
    };
    let rows = [
        row("synthetic.md:direct", &["m::tests::direct"]),
        row("synthetic.md:wrapped", &["m::tests::wrapped"]),
        row("synthetic.md:printed", &["m::tests::printed"]),
        row(
            "synthetic.md:mixed",
            &["m::tests::direct", "m::tests::free"],
        ),
    ];
    let problems = skip_problems(&rows, &tree);
    assert_eq!(problems.len(), 3, "{problems:?}");
    for (problem, id) in problems.iter().zip([
        "synthetic.md:direct",
        "synthetic.md:wrapped",
        "synthetic.md:printed",
    ]) {
        assert!(
            problem.contains(id) && problem.contains("skips when the test-suite submodule"),
            "{problems:?}"
        );
    }
    assert!(
        problems.iter().all(|p| !p.contains("synthetic.md:mixed")),
        "{problems:?}"
    );
}

/// Callers come before their callees here, three levels deep: `deep` calls
/// `outer`, which calls `inner`, which reaches the root. A pass in source
/// order adds only `inner`, the next adds `outer` and the third `deep`, so the
/// set is complete only once the loop runs to its fixpoint.
#[test]
fn skip_reaching_closes_over_callers_listed_before_their_callees() {
    const TEST_VECTORS: &str = "pub(crate) fn test_suite_checked_out() -> bool {\n    true\n}\n";
    const M: &str = r#"mod tests {
    #[test]
    fn deep() {
        if !outer() {
            return;
        }
        assert!(true);
    }

    fn outer() -> bool {
        inner()
    }

    fn inner() -> bool {
        test_suite_checked_out()
    }
}
"#;
    let tree = SourceTree::from_memory(&[("src/test_vectors.rs", TEST_VECTORS), ("src/m.rs", M)]);
    let set = skip_reaching(&tree);
    for name in ["deep", "outer", "inner"] {
        assert!(set.contains(name), "{name} missing from {set:?}");
    }

    let row = |id, tests| ConformanceRow {
        id,
        file: "synthetic.md",
        keyword: "MUST",
        prefix: "",
        status: Status::Covered {
            tests,
            rejection: Rejection::NotARejection,
        },
    };
    let problems = skip_problems(&[row("synthetic.md:deep", &["m::tests::deep"])], &tree);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("synthetic.md:deep")
            && problems[0].contains("skips when the test-suite submodule"),
        "{problems:?}"
    );
}

/// the rendered matrix + gap list match the committed `CONFORMANCE.md`
/// golden. Run `BLESS=1 cargo test --test conformance conformance_md_matches_golden`
/// to regenerate the golden after an intended change.
#[test]
fn conformance_md_matches_golden() {
    let rendered = render_matrix();
    bless_or_assert(
        &rendered,
        concat!(env!("CARGO_MANIFEST_DIR"), "/CONFORMANCE.md"),
    );
}

/// the vendored snapshot equals the `## did:btcr2 method spec` section of the
/// parent repository's `specs/INDEX.md` when that file is present; skips
/// (printing `SKIP: …`) when it is not. Run `BLESS=1 cargo test -p did-btcr2
/// --test conformance parent_index_method_section_matches_snapshot` after
/// regenerating the parent index to re-vendor the snapshot, then curate
/// `CURATED` until `index_guard` is green again.
#[test]
fn parent_index_method_section_matches_snapshot() {
    let outcome = cross_check_parent(PARENT_INDEX_PATH, SNAPSHOT_PATH);
    assert!(
        matches!(
            outcome,
            ProbeOutcome::Skipped | ProbeOutcome::Blessed | ProbeOutcome::Checked
        ),
        "unexpected probe outcome {outcome:?}"
    );
}

/// a snapshot that differs from the parent section by one keyword is
/// reported as drift, naming the line.
#[test]
fn snapshot_drift_detects_a_doctored_snapshot() {
    let parent_section = "## did:btcr2 method spec\n\
        \n\
        ### did-btcr2/src/a.md\n\
        \n\
        - did-btcr2/src/a.md:1 **MUST** — the first row\n\
        - did-btcr2/src/a.md:2 **MUST** — the second row\n";
    assert_eq!(snapshot_drift(parent_section, parent_section), None);
    // Trailing-newline differences are not drift.
    assert_eq!(
        snapshot_drift(parent_section.trim_end_matches('\n'), parent_section),
        None
    );

    let doctored = parent_section.replace(
        "- did-btcr2/src/a.md:2 **MUST** — the second row",
        "- did-btcr2/src/a.md:2 **SHOULD** — the second row",
    );
    let drift = snapshot_drift(&doctored, parent_section)
        .expect("a MUST->SHOULD edit on one row must be reported as drift");
    assert!(drift.starts_with("line 6:"), "drift names the row: {drift}");
    assert!(drift.contains("**SHOULD**") && drift.contains("**MUST**"));

    // A snapshot that is a strict prefix of the parent (a row dropped at the
    // end) is drift too, and the end-of-snapshot side is named.
    let truncated = parent_section
        .lines()
        .take(5)
        .collect::<Vec<_>>()
        .join("\n");
    let drift = snapshot_drift(&truncated, parent_section).expect("a missing row is drift");
    assert!(drift.contains("<end of snapshot>"), "{drift}");
}

/// the section extractor keeps `### ` sub-headings and stops at the next
/// `## ` heading, mirroring `splice()` in `.build-method-index.py`; input
/// without the marker yields `None`.
#[test]
fn extract_method_section_stops_at_the_next_top_level_heading() {
    let parent = "# Spec index\n\
        \n\
        ## W3C DID Core\n\
        \n\
        - did-core:1 **MUST** — not ours\n\
        \n\
        ## did:btcr2 method spec\n\
        \n\
        Generated by the script.\n\
        \n\
        ### did-btcr2/src/a.md\n\
        \n\
        - did-btcr2/src/a.md:1 **MUST** — the first row\n\
        - did-btcr2/src/a.md:2 **MUST NOT** — the second row\n\
        \n\
        ## Next\n\
        \n\
        - trailing content that must not be included\n";
    let section = extract_method_section(parent).expect("marker present");
    assert!(section.starts_with("## did:btcr2 method spec\n"));
    assert!(
        section.contains("### did-btcr2/src/a.md\n"),
        "sub-headings are kept"
    );
    assert!(section.contains("- did-btcr2/src/a.md:2 **MUST NOT** — the second row\n"));
    assert!(
        !section.contains("## Next"),
        "stops before the next `## ` heading"
    );
    assert!(!section.contains("trailing content"));
    assert!(
        !section.contains("did-core:1"),
        "content before the marker is excluded"
    );
    // The extracted text parses to the same MUST-family rows the guard sees.
    assert_eq!(method_spec_must_rows(&section).len(), 2);

    // Marker at end-of-file: the section runs to EOF.
    let tail_only =
        "## Other\n\n## did:btcr2 method spec\n\n- did-btcr2/src/b.md:1 **SHALL** — x\n";
    let section = extract_method_section(tail_only).expect("marker present");
    assert_eq!(
        section,
        "## did:btcr2 method spec\n\n- did-btcr2/src/b.md:1 **SHALL** — x\n"
    );

    assert_eq!(
        extract_method_section("# Spec index\n\n## W3C DID Core\n"),
        None
    );
    assert_eq!(
        extract_method_section("### did:btcr2 method spec\n"),
        None,
        "a deeper heading with the same text is not the marker"
    );
}

/// an absent parent index is a skip, not a failure: the probe returns
/// `Skipped` without touching the snapshot.
#[test]
fn parent_probe_skips_when_the_parent_is_absent() {
    let missing = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../specs/INDEX.does-not-exist.md"
    );
    assert!(!std::path::Path::new(missing).exists());
    let snapshot_before = std::fs::read_to_string(SNAPSHOT_PATH).expect("snapshot on disk");
    assert_eq!(
        cross_check_parent(missing, SNAPSHOT_PATH),
        ProbeOutcome::Skipped
    );
    let snapshot_after = std::fs::read_to_string(SNAPSHOT_PATH).expect("snapshot on disk");
    assert_eq!(
        snapshot_before, snapshot_after,
        "a skipped probe writes nothing"
    );
}

/// with a parent present, a snapshot that has drifted from it fails the
/// probe with a message naming the re-bless command and the first
/// differing line. Under `BLESS=1` the same inputs take the other branch: the
/// snapshot is rewritten to the parent section and the probe reports
/// `Blessed` (the environment cannot be cleared from a test without `unsafe`,
/// so both branches are asserted from one scratch pair).
#[test]
fn parent_probe_fails_on_a_drifted_snapshot() {
    let dir = std::env::temp_dir().join(format!(
        "did-btcr2-conformance-probe-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let parent = dir.join("INDEX.md");
    let snapshot = dir.join("method-spec-index.md");
    let parent_section = "## did:btcr2 method spec\n\n- did-btcr2/src/a.md:1 **MUST** — row\n";
    std::fs::write(&parent, format!("## W3C\n\n{parent_section}\n## After\n"))
        .expect("write parent");
    std::fs::write(
        &snapshot,
        "## did:btcr2 method spec\n\n- did-btcr2/src/a.md:1 **SHOULD** — row\n",
    )
    .expect("write snapshot");
    let parent_str = parent.to_str().expect("utf-8 path").to_owned();
    let snapshot_str = snapshot.to_str().expect("utf-8 path").to_owned();

    let result = std::panic::catch_unwind(|| cross_check_parent(&parent_str, &snapshot_str));
    let snapshot_after = std::fs::read_to_string(&snapshot).expect("snapshot still on disk");
    let _ = std::fs::remove_dir_all(&dir);

    if std::env::var("BLESS").as_deref() == Ok("1") {
        assert_eq!(result.ok(), Some(ProbeOutcome::Blessed));
        // The section is cut up to the next `## ` heading, so it keeps the
        // blank separator line that precedes `## After`.
        assert_eq!(
            snapshot_after,
            format!("{parent_section}\n"),
            "BLESS rewrites the snapshot with the section exactly as cut"
        );
        assert_eq!(snapshot_drift(&snapshot_after, parent_section), None);
        return;
    }
    let payload = result.expect_err("a drifted snapshot must fail the probe");
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .expect("panic payload is a string");
    assert!(
        message.contains("drifted from the parent specs/INDEX.md"),
        "{message}"
    );
    assert!(message.contains("BLESS=1"), "{message}");
    assert!(message.contains("line 3:"), "{message}");
    assert_eq!(
        snapshot_after, "## did:btcr2 method spec\n\n- did-btcr2/src/a.md:1 **SHOULD** — row\n",
        "a failed check writes nothing"
    );
}
