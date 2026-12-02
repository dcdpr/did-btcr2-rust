//! The demo page's own rows: the shape of the page's vectors block, what the
//! page may and may not do, and the agreement of each vector it lists with the
//! test-suite files it names. The page is taken from `handle` on a `GET` of
//! `/demo`, so these rows test the bytes the binding serves. They are binding
//! rows, not rows of the W3C suite, which `guard.rs` scans `conformance.rs`
//! and `schema.rs` for.

#[path = "../../did-btcr2-client/tests/support/upstream.rs"]
mod upstream;

use std::collections::BTreeSet;

use did_btcr2::document::{ResolutionOptions, ResolutionResult};
use did_btcr2::identifier::Did;
use did_btcr2_client::network_name;
use did_btcr2_resolver_http::{DEMO_PATH, Method, Request, Resolve, handle};
use serde_json::{Map, Value};
use upstream::{read_test_suite_or_skip, test_suite_json_or_skip};

/// The tag that opens the page's vectors block.
const VECTORS_OPEN: &str = r#"<script type="application/json" id="vectors">"#;

/// What a script may not do or load: write markup, run strings as code, or
/// reach any resource but its own origin's resolver path.
const FORBIDDEN: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "src=",
    "href=",
    "http://",
    "https://",
];

/// A resolver serving the page must never reach.
struct Untouchable;

impl Resolve for Untouchable {
    fn resolve(
        &self,
        did: &Did,
        _: ResolutionOptions,
    ) -> Result<ResolutionResult, did_btcr2_client::Error> {
        panic!(
            "the resolver must not be reached for the demo page (did {})",
            did.encode()
        )
    }
}

/// The page as the binding serves it.
fn served_page() -> String {
    let req = Request {
        method: Method::Get,
        path: DEMO_PATH.to_string(),
        query: None,
        headers: vec![],
        body: Vec::new(),
    };
    let resp = handle(&req, &Untouchable);
    assert_eq!(resp.status, 200, "GET {DEMO_PATH}");
    String::from_utf8(resp.body).expect("the page is UTF-8")
}

/// Split the page into the vectors block's JSON text and the page without
/// that block (the opening tag through its `</script>` removed). The opening
/// tag must occur exactly once.
fn split_vectors(page: &str) -> (String, String) {
    assert_eq!(
        page.matches(VECTORS_OPEN).count(),
        1,
        "the page holds exactly one vectors block"
    );
    let open = page.find(VECTORS_OPEN).expect("the vectors block");
    let body_start = open + VECTORS_OPEN.len();
    let close = body_start
        + page[body_start..]
            .find("</script>")
            .expect("the vectors block is closed");
    let rest = format!("{}{}", &page[..open], &page[close + "</script>".len()..]);
    (page[body_start..close].to_string(), rest)
}

/// The vectors block, parsed: a non-empty array.
fn vectors() -> Vec<Value> {
    let (json, _) = split_vectors(&served_page());
    let parsed: Value = serde_json::from_str(&json).expect("the vectors block is JSON");
    let entries = parsed
        .as_array()
        .expect("the vectors block is a JSON array")
        .clone();
    assert!(!entries.is_empty(), "the vectors block lists a vector");
    entries
}

/// A member of `entry` that must be a non-empty string.
fn text<'a>(entry: &'a Map<String, Value>, key: &str) -> &'a str {
    let value = entry
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{key} is a string: {entry:?}"));
    assert!(!value.is_empty(), "{key} is not empty: {entry:?}");
    value
}

/// The cells of the scenario table row for `name` in a network README
/// (Scenario, Type, Delivery, Expected, Path), each trimmed. Exactly one row
/// names the scenario, and it has the five cells.
fn scenario_row<'a>(readme: &'a str, network: &str, name: &str) -> Vec<&'a str> {
    let rows: Vec<Vec<&str>> = readme
        .lines()
        .filter_map(|line| line.trim().strip_prefix('|')?.strip_suffix('|'))
        .map(|inner| inner.split('|').map(str::trim).collect::<Vec<_>>())
        .filter(|cells| cells.first() == Some(&name))
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "{name}: exactly one scenario row in {network}/README.md"
    );
    let row = rows.into_iter().next().expect("one row");
    assert_eq!(
        row.len(),
        5,
        "{name}: the {network}/README.md row has five cells: {row:?}"
    );
    row
}

#[test]
fn the_vectors_block_parses_with_the_entry_shape() {
    let keys: BTreeSet<&str> = [
        "name",
        "network",
        "path",
        "delivery",
        "description",
        "did",
        "resolutionOptions",
        "expected",
    ]
    .into();
    let mut names = BTreeSet::new();
    for entry in vectors() {
        let entry = entry.as_object().expect("an entry is an object");
        let got: BTreeSet<&str> = entry.keys().map(String::as_str).collect();
        assert_eq!(got, keys, "the entry's members: {entry:?}");
        let name = text(entry, "name");
        let network = text(entry, "network");
        let path = text(entry, "path");
        let did = text(entry, "did");
        text(entry, "delivery");
        text(entry, "description");
        assert!(names.insert(name.to_string()), "{name}: the name is unique");
        assert!(
            path.starts_with(&format!("{network}/")),
            "{name}: path {path} lies under network {network}"
        );
        let parsed: Did = did
            .parse()
            .unwrap_or_else(|e| panic!("{name}: did {did} parses: {e}"));
        assert_eq!(
            network_name(parsed.components().network()),
            network,
            "{name}: network names the DID's network"
        );
        assert!(
            entry["resolutionOptions"].is_object(),
            "{name}: resolutionOptions is an object"
        );
        let expected = entry["expected"]
            .as_object()
            .unwrap_or_else(|| panic!("{name}: expected is an object"));
        let expected_keys: BTreeSet<&str> = expected.keys().map(String::as_str).collect();
        if expected_keys == BTreeSet::from(["error"]) {
            assert!(
                expected["error"].as_str().is_some_and(|e| !e.is_empty()),
                "{name}: expected.error is a non-empty string"
            );
        } else {
            assert_eq!(
                expected_keys,
                BTreeSet::from(["versionId", "deactivated"]),
                "{name}: expected is {{versionId, deactivated}} or {{error}}"
            );
            assert!(
                expected["versionId"].as_u64().is_some_and(|v| v >= 1),
                "{name}: expected.versionId is a JSON number of at least 1"
            );
            assert!(
                expected["deactivated"].is_boolean(),
                "{name}: expected.deactivated is a boolean"
            );
        }
    }
}

/// An HTML parser ends a script element at `</script` in any letter case,
/// and `<!--` in script text changes how it looks for that end tag, so
/// neither may occur in the vectors block: a sidecar or description holding
/// one would cut the JSON short or swallow the page's script.
#[test]
fn the_vectors_block_cannot_end_the_script_early() {
    let (json, _) = split_vectors(&served_page());
    let lower = json.to_ascii_lowercase();
    for token in ["</script", "<!--"] {
        assert!(
            !lower.contains(token),
            "the vectors block contains {token:?}"
        );
    }
}

#[test]
fn the_page_loads_nothing_and_writes_no_markup() {
    let (_, rest) = split_vectors(&served_page());
    for token in FORBIDDEN {
        assert!(
            !rest.contains(token),
            "the page outside its vectors block contains {token:?}"
        );
    }
}

/// Each vector agrees with the files it names: the DID and options of
/// `resolve/input.json`, the result of `resolve/output.json`, and its row of
/// the network README's scenario table: the Delivery cell and the path link.
/// Skips without the test-suite submodule;
/// fails instead under `BTCR2_REQUIRE_TEST_SUITE`.
#[test]
fn every_vector_agrees_with_its_test_suite_files() {
    for entry in vectors() {
        let entry = entry.as_object().expect("an entry is an object");
        let name = text(entry, "name");
        let network = text(entry, "network");
        let path = text(entry, "path");
        let delivery = text(entry, "delivery");
        let expected = &entry["expected"];

        let Some(input) = test_suite_json_or_skip(&format!("{path}/resolve/input.json")) else {
            return;
        };
        assert_eq!(
            input["did"], entry["did"],
            "{name}: did agrees with {path}/resolve/input.json"
        );
        assert_eq!(
            input["resolutionOptions"], entry["resolutionOptions"],
            "{name}: resolutionOptions agree with {path}/resolve/input.json"
        );

        let Some(output) = test_suite_json_or_skip(&format!("{path}/resolve/output.json")) else {
            return;
        };
        if let Some(error) = expected.get("error") {
            assert_eq!(
                &output["didResolutionMetadata"]["error"], error,
                "{name}: error agrees with {path}/resolve/output.json"
            );
        } else {
            let meta = &output["didDocumentMetadata"];
            let version = expected["versionId"]
                .as_u64()
                .unwrap_or_else(|| panic!("{name}: expected.versionId is a number"));
            assert_eq!(
                meta["versionId"].as_str(),
                Some(version.to_string().as_str()),
                "{name}: versionId agrees with {path}/resolve/output.json (a JSON string there)"
            );
            assert_eq!(
                meta["deactivated"].as_bool().unwrap_or(false),
                expected["deactivated"].as_bool().expect("a boolean"),
                "{name}: deactivated agrees with {path}/resolve/output.json"
            );
        }

        let Some(readme) = read_test_suite_or_skip(&format!("{network}/README.md")) else {
            return;
        };
        let within = path
            .strip_prefix(&format!("{network}/"))
            .unwrap_or_else(|| panic!("{name}: path {path} lies under {network}"));
        let link = format!("(./{within}/)");
        let row = scenario_row(&readme, network, name);
        assert_eq!(
            row[2], delivery,
            "{name}: delivery agrees with the Delivery cell of its {network}/README.md row"
        );
        assert!(
            row[4].contains(&link),
            "{name}: the {network}/README.md row links {link}"
        );
    }
}
