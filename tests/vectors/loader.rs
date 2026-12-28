//! Runtime discovery and classification of the operation-conformance vectors
//! shipped in the nested `test-suite/` submodule.
//!
//! The vectors are discovered from the filesystem rather than listed in code,
//! so adding a vector upstream needs no edit here to be seen. Every discovered
//! (vector x assertion-kind) row must end up either driven by a test or
//! skipped with a stated reason; this module owns the discovery and the
//! bookkeeping, and the drivers in `drivers.rs` reconcile against it.
//!
//! `src/lib.rs` includes this file through `#[path]` as `crate::test_vectors`.
//! It holds the roots, the corpora, the JSON readers, the vector model and the
//! discovery, and re-exports the items of the files beside it.
#![cfg(test)]

mod cas_store;
mod chain_fixtures;
mod expectations;
mod ledger;
mod self_tests;

use crate::identifier::Network;
use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

pub(crate) use cas_store::*;
pub(crate) use chain_fixtures::*;
pub(crate) use expectations::*;
pub(crate) use ledger::*;

/// Absolute path of the nested `test-suite/` submodule. `CARGO_MANIFEST_DIR`
/// resolves to the `did-btcr2` crate root, so this is stable regardless of the
/// caller's working directory.
pub(crate) fn test_suite_root() -> PathBuf {
    PathBuf::from(format!("{}/test-suite", env!("CARGO_MANIFEST_DIR")))
}

/// Absolute path of the in-crate captured-chain fixture tree.
///
/// Sibling of [`test_suite_root`], and deliberately NOT in the submodule: these
/// fixtures are ours, so they are always present and an absence is a bug.
pub(crate) fn chain_fixture_root() -> PathBuf {
    PathBuf::from(format!("{}/fixtures/chain", env!("CARGO_MANIFEST_DIR")))
}

/// Absolute path of the in-crate content-addressed-storage fixture tree, as
/// `{network}/{cid}`: the genesis documents, updates and CAS Announcements the
/// vector sets fetch by hash.
///
/// Sibling of [`chain_fixture_root`] and, like it, ours: always present, so an
/// absence is a bug.
pub(crate) fn cas_fixture_root() -> PathBuf {
    PathBuf::from(format!("{}/fixtures/cas", env!("CARGO_MANIFEST_DIR")))
}

/// `regtest/k1/qgph7nre` -> `<crate>/fixtures/chain/regtest/k1/qgph7nre.json`.
pub(crate) fn chain_fixture_path(vector_id: &str) -> PathBuf {
    chain_fixture_root().join(format!("{vector_id}.json"))
}

/// The `ALL_CHAIN_FIXTURES` key of a file under the chain-fixture root, given
/// its path relative to that root: the path without `.json`. Anything that
/// is not a `.json` file (a README, notes) or that sits under or is a dot
/// entry is not a fixture and yields `None`.
fn chain_fixture_key(rel: &Path) -> Option<String> {
    if rel.extension().is_none_or(|ext| ext != "json") {
        return None;
    }
    let mut parts = Vec::new();
    for component in rel.with_extension("").components() {
        let name = component.as_os_str().to_str()?;
        if is_dot_entry(name) {
            return None;
        }
        parts.push(name.to_string());
    }
    Some(parts.join("/"))
}

/// Every fixture key under `root`, found by walking the tree. An unreadable
/// directory panics naming it: a walk that silently stops short would let the
/// list guard pass on a partial view.
fn chain_fixture_keys_on_disk(root: &Path) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
        for entry in entries {
            let path = entry
                .unwrap_or_else(|e| panic!("cannot read an entry of {}: {e}", dir.display()))
                .path();
            if path.is_dir() {
                pending.push(path);
            } else if let Some(key) = path.strip_prefix(root).ok().and_then(chain_fixture_key) {
                keys.insert(key);
            }
        }
    }
    keys
}

/// One corpus of operation vectors in the test-suite layout, together with the
/// captured chain snapshots that go with it.
///
/// Discovery takes the corpus explicitly, so every caller names the tree it
/// walks. The production ledger walks [`Corpus::test_suite`] and nothing else;
/// the synthetic corpora under `fixtures/layout/` exercise layout shapes the
/// checked-out suite does not ship, and are walked only by their own tests, so
/// none of their rows can reach the production counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Corpus {
    /// The vector sets, as `{network}/{k1|x1}/{id}/`.
    pub(crate) sets: PathBuf,
    /// The captured chain snapshots, as `{network}/{k1|x1}/{id}.json`.
    pub(crate) chain: PathBuf,
    /// The content-addressed objects the sets fetch by hash, as
    /// `{network}/{cid}`: each file holds exactly the bytes whose SHA-256 its
    /// CID name carries ([`read_cas_store`]).
    pub(crate) cas: PathBuf,
}

impl Corpus {
    /// The vendor suite in the `test-suite/` submodule and this repository's
    /// captures of it under `fixtures/chain/` and `fixtures/cas/`.
    pub(crate) fn test_suite() -> Self {
        Self {
            sets: test_suite_root(),
            chain: chain_fixture_root(),
            cas: cas_fixture_root(),
        }
    }

    /// A hand-built corpus under `fixtures/layout/{name}/`: its sets in
    /// `sets/`, its captures, if it has any, in `chain/`, and its
    /// content-addressed objects, if it has any, in `cas/`. These fixtures
    /// live in this repository, so an absent set is a bug; an absent `cas/`
    /// is a corpus that fetches nothing.
    pub(crate) fn synthetic(name: &str) -> Self {
        let root = PathBuf::from(format!(
            "{}/fixtures/layout/{name}",
            env!("CARGO_MANIFEST_DIR")
        ));
        Self {
            sets: root.join("sets"),
            chain: root.join("chain"),
            cas: root.join("cas"),
        }
    }
}

/// Root of the in-repository copies of the vendor documents the unit tests
/// read, taken from the test-suite at `19f8d424`.
fn vendor_copy_root() -> PathBuf {
    PathBuf::from(format!(
        "{}/fixtures/layout/vendor-19f8d424",
        env!("CARGO_MANIFEST_DIR")
    ))
}

/// Read one in-repository copy of a vendor document, by its path relative to
/// the test-suite root (e.g. `regtest/k1/qgp45a3y/resolve/output.json`).
/// **Panics** when the file is absent or is not JSON.
///
/// Unlike [`read_fixture_or_skip`], this never skips: the copies live in this
/// repository, so the unit tests that read them keep running whatever commit
/// the test-suite submodule is at, or whether it is checked out at all.
pub(crate) fn read_vendor_copy(rel: &str) -> serde_json::Value {
    read_vendor_copy_in(&vendor_copy_root(), rel)
}

fn read_vendor_copy_in(root: &Path, rel: &str) -> serde_json::Value {
    let path = root.join(rel);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "no vendor copy at {} ({e}): these copies live in this repository, so an absent \
             one is a bug",
            path.display()
        )
    });
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("vendor copy {} is not JSON ({e})", path.display()))
}

/// Read `dir`, distinguishing "the path is not there" from "the path is there
/// and something went wrong".
///
/// A missing directory is the legitimate absent-submodule case and yields
/// `None`. Every other error — a permission denial, a broken symlink, a
/// transient filesystem failure — panics. Collapsing those into "nothing here"
/// would silently drop vectors from the ledger while the submodule probe still
/// reported PRESENT (a failure on `test-suite/mutinynet/` alone removes 16
/// vectors), and every driver would then reconcile against the shrunken set and
/// pass green.
fn read_dir_or_absent(dir: &Path) -> Option<std::fs::ReadDir> {
    match std::fs::read_dir(dir) {
        Ok(entries) => Some(entries),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!(
            "{}: directory exists but could not be read ({e}) — an I/O failure must fail \
             the suite, not silently shrink the vector ledger",
            dir.display()
        ),
    }
}

/// True for repository metadata that is never a vector, network or step: any
/// dot-prefixed entry. `.git` is the motivating case (in a standalone clone its
/// `objects/pack` child satisfies the "holds vector dirs" shape), but a stray
/// `.DS_Store` or `.gitkeep` under an `update/` directory would be just as
/// fatal — `classify_operation_dirs` would reject it and discovery would panic
/// on a purely local artifact.
fn is_dot_entry(name: &str) -> bool {
    name.starts_with('.')
}

/// Sorted names of the direct child directories of `dir`, dot entries excluded.
/// An absent directory yields an empty list; an unreadable one panics.
fn sorted_child_dirs(dir: &Path) -> Vec<String> {
    let Some(entries) = read_dir_or_absent(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|entry| {
            entry.unwrap_or_else(|e| {
                panic!(
                    "{}: a directory entry could not be read: {e}",
                    dir.display()
                )
            })
        })
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !is_dot_entry(name))
        .collect();
    names.sort();
    names
}

/// True iff `network_dir` holds at least one `<kind>/<short-id>/` pair — i.e.
/// at least one of its child directories has a child directory of its own.
fn holds_vector_dirs(network_dir: &Path) -> bool {
    sorted_child_dirs(network_dir)
        .iter()
        .any(|kind| !sorted_child_dirs(&network_dir.join(kind)).is_empty())
}

/// Direct children of `test-suite/` that actually hold vector directories,
/// sorted. See [`network_dirs_with_vectors_in`].
pub(crate) fn network_dirs_with_vectors() -> Vec<String> {
    network_dirs_with_vectors_in(&test_suite_root())
}

/// Direct children of `root` that actually hold vector directories, sorted.
/// Content-based on purpose: `test-suite/signet/` ships only a `README.md` and
/// a `TODO` today, and must contribute nothing without being named in a
/// hardcoded exclusion list.
///
/// `read_dir` order is OS-dependent, so the result is sorted — discovery must
/// be deterministic. An absent root is the submodule-absent case and yields an
/// empty list; a present-but-unreadable one panics.
pub(crate) fn network_dirs_with_vectors_in(root: &Path) -> Vec<String> {
    let Some(entries) = read_dir_or_absent(root) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| {
            panic!(
                "{}: a directory entry could not be read: {e}",
                root.display()
            )
        });
        let name = entry.file_name().to_string_lossy().into_owned();
        // `.git` is a directory whose `objects/pack` child satisfies the
        // "holds vector dirs" shape, and it would then reach
        // `network_from_dir` and hard-panic as an unknown network.
        if is_dot_entry(&name) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() && holds_vector_dirs(&path) {
            names.push(name);
        }
    }
    names.sort();
    names
}

/// True iff the `test-suite/` submodule is checked out with real content — at
/// least one network directory holding at least one `<kind>/<short-id>/`
/// vector directory. A non-recursive clone leaves `test-suite/` empty, and a
/// network directory that ships only documentation (`signet/`) does not count.
pub(crate) fn test_suite_checked_out() -> bool {
    !network_dirs_with_vectors().is_empty()
}

/// Set (non-empty) to make an absent test-suite submodule a failure rather
/// than a skip. CI sets it; a local non-recursive clone leaves it unset.
pub(crate) const REQUIRE_TEST_SUITE_VAR: &str = "BTCR2_REQUIRE_TEST_SUITE";

/// Whether the run may go ahead: always when the variable is unset or empty,
/// otherwise only when the suite is checked out.
fn require_test_suite(var: Option<&std::ffi::OsStr>, present: bool) -> Result<(), String> {
    if present || var.is_none_or(|v| v.is_empty()) {
        return Ok(());
    }
    Err(format!(
        "{REQUIRE_TEST_SUITE_VAR} is set but the test-suite submodule is absent: run \
         `git submodule update --init --recursive`, or unset {REQUIRE_TEST_SUITE_VAR} to let \
         the vector tests skip"
    ))
}

/// Read a fixture from the nested `test-suite/` submodule at RUNTIME.
///
/// Distinguishes two cases:
/// - the submodule is **entirely absent** (non-recursive clone): return `None`
///   with a SKIP note so the caller can cleanly skip;
/// - the submodule is **present but this specific fixture is missing**
///   (partial checkout, upstream rename of one vector): `panic!`, because a
///   silent `return` here would skip every later vector in the loop and pass
///   the test vacuously — a guard that no-ops without failing.
pub(crate) fn read_fixture_or_skip(rel: &str) -> Option<String> {
    let path = test_suite_root().join(rel).display().to_string();
    match std::fs::read_to_string(&path) {
        Ok(s) => Some(s),
        Err(e) if !test_suite_checked_out() => {
            eprintln!(
                "SKIP: test-suite submodule absent ({path}: {e}); \
                 run `git submodule update --init --recursive` to enable"
            );
            None
        }
        Err(e) => panic!(
            "test-suite submodule is checked out but fixture is missing: {path} ({e}). \
             A partial checkout or an upstream rename must fail the suite, not skip it \
             silently."
        ),
    }
}

/// `read_fixture_or_skip` + `serde_json` parse. Panics with the fixture path on
/// malformed JSON (a corrupt fixture must fail, not skip).
pub(crate) fn read_fixture_json(rel: &str) -> Option<serde_json::Value> {
    let raw = read_fixture_or_skip(rel)?;
    Some(
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("test-suite/{rel} is not valid JSON: {e}")),
    )
}

/// Read and parse a JSON file that must exist. **Panics** naming `ctx` and the
/// path when it is missing, unreadable, or not JSON.
///
/// Used for every file of a set discovery has already walked into: the
/// directory is there, so an absent file is a malformed set, never an absent
/// corpus.
fn read_json_at(path: &Path, ctx: &str) -> serde_json::Value {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{ctx}: {} is missing or unreadable: {e}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("{ctx}: {} is not valid JSON: {e}", path.display()))
}

/// Map a network name onto a `Network`.
///
/// Two call sites read the same vocabulary from different places — the
/// `test-suite/` directory segment and the vector's own
/// `create/input.json.network` — so `ctx` names which one is at fault instead
/// of the message asserting a directory that may not be involved.
///
/// Test-local on purpose: `Network` has no string conversion in the core crate
/// today (only `TryFrom<u8>`), and adding one is a public-API change that does
/// not belong in a test-harness change.
pub(crate) fn network_from_dir(name: &str, ctx: &str) -> Network {
    match name {
        "mainnet" => Network::Mainnet,
        "signet" => Network::Signet,
        "regtest" => Network::Regtest,
        "mutinynet" => Network::Mutinynet,
        "testnet" | "testnet3" => Network::TestnetV3,
        "testnet4" => Network::TestnetV4,
        other => panic!(
            "unknown network `{other}` in {ctx}: add it to `network_from_dir` \
             (and confirm the crate models that network)"
        ),
    }
}

/// The id-type segment of a vector's directory path, and the
/// `create/input.json.idType` it must agree with.
///
/// A raw `"x1"` string comparison is what two drivers used to branch on, so an
/// upstream rename (`x1` -> `ext`) or a third id type would have silently
/// reclassified every affected vector as key-based: `is_drivable(Resolve)`
/// would become `true` with no sidecar requirement, and the resolve driver
/// would stop supplying a genesis document. Both directions are now mapped
/// through this enum and cross-checked against each other at discovery time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VectorIdType {
    /// `k1` / `"KEY"`: `genesisBytes` is a 33-byte compressed public key, and
    /// the genesis document is generated deterministically from it.
    Key,
    /// `x1` / `"EXTERNAL"`: `genesisBytes` is the 32-byte hash of an
    /// intermediate document that must be supplied out of band.
    External,
}

impl fmt::Display for VectorIdType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key => f.write_str("KEY"),
            Self::External => f.write_str("EXTERNAL"),
        }
    }
}

/// Map the `<kind>/` directory segment of a vector path onto its id type.
/// An unknown segment is a deliberate code change, not a silent default.
pub(crate) fn id_type_from_kind(kind: &str) -> VectorIdType {
    match kind {
        "k1" => VectorIdType::Key,
        "x1" => VectorIdType::External,
        other => panic!(
            "unknown test-suite id-type directory `{other}`: add it to `id_type_from_kind` \
             (and teach the drivers what genesis source it implies)"
        ),
    }
}

/// Map a `create/input.json.idType` wire string onto its id type.
pub(crate) fn id_type_from_create_input(declared: &str, ctx: &str) -> VectorIdType {
    match declared {
        "KEY" => VectorIdType::Key,
        "EXTERNAL" => VectorIdType::External,
        other => panic!(
            "{ctx}: unknown create/input.json.idType `{other}`: add it to \
             `id_type_from_create_input` (and teach the drivers what it means)"
        ),
    }
}

/// Walk a dotted JSON path (`"genesisKeys.secret"`, `"verificationMethod.0.id"`)
/// from `value`. A numeric segment indexes an array; anything else indexes an
/// object. A missing segment yields `Value::Null`, which the `field_*` readers
/// turn into a named panic.
fn json_at<'a>(value: &'a serde_json::Value, path: &str) -> &'a serde_json::Value {
    let mut node = value;
    for segment in path.split('.') {
        node = match segment.parse::<usize>() {
            Ok(index) => &node[index],
            Err(_) => &node[segment],
        };
    }
    node
}

/// Read a required string field, naming the vector and the JSON path on
/// failure.
///
/// Every `assert!` in the drivers carries the vector id; the field extraction
/// that runs before those asserts used to be a bare `.unwrap()`, so a malformed
/// fixture reported `called Option::unwrap() on a None value` at a line number
/// with no indication which of twenty-odd vectors was at fault.
pub(crate) fn field_str<'a>(value: &'a serde_json::Value, path: &str, ctx: &str) -> &'a str {
    let node = json_at(value, path);
    node.as_str()
        .unwrap_or_else(|| panic!("{ctx}: {path} must be a string, got {node}"))
}

/// Read a required non-negative integer field, naming the vector and the JSON
/// path on failure.
pub(crate) fn field_u64(value: &serde_json::Value, path: &str, ctx: &str) -> u64 {
    let node = json_at(value, path);
    node.as_u64()
        .unwrap_or_else(|| panic!("{ctx}: {path} must be a non-negative integer, got {node}"))
}

/// Read a required boolean field, naming the vector and the JSON path on
/// failure.
pub(crate) fn field_bool(value: &serde_json::Value, path: &str, ctx: &str) -> bool {
    let node = json_at(value, path);
    node.as_bool()
        .unwrap_or_else(|| panic!("{ctx}: {path} must be a bool, got {node}"))
}

/// Read a required hex-encoded byte string, naming the vector and the JSON path
/// on failure.
pub(crate) fn field_hex(value: &serde_json::Value, path: &str, ctx: &str) -> Vec<u8> {
    let raw = field_str(value, path, ctx);
    hex::decode(raw).unwrap_or_else(|e| panic!("{ctx}: {path} must be hex, got {raw:?}: {e}"))
}

/// Read one of an update payload's integer version numbers
/// (`signedUpdate.targetVersionId`, `input.json` `sourceVersionId`) through
/// [`update_version_number`], naming the vector and the JSON path on failure.
pub(crate) fn field_version_id(value: &serde_json::Value, path: &str, ctx: &str) -> u64 {
    update_version_number(json_at(value, path), &format!("{ctx} {path}"))
}

/// Read an update version number that the crate models as a `NonZeroU64`.
///
/// The integer reader accepts `0`, which the crate's `NonZeroU64` cannot hold,
/// so a fixture stating `targetVersionId: 0` fails here by name rather than on
/// a bare `NonZeroU64::new(..).unwrap()`.
pub(crate) fn field_nonzero_version_id(
    value: &serde_json::Value,
    path: &str,
    ctx: &str,
) -> NonZeroU64 {
    let raw = field_version_id(value, path, ctx);
    NonZeroU64::new(raw)
        .unwrap_or_else(|| panic!("{ctx}: {path} must be greater than zero, got {raw}"))
}

/// Read a resolution output's `didDocumentMetadata.versionId` as a `u64`.
///
/// The specification makes it a string, and the vectors record it as one
/// (`"2"`): only a non-empty ASCII-decimal JSON string that fits `u64` is
/// accepted. A JSON number, or any other type, is a corrupt fixture and panics
/// naming `ctx`, so the file at fault names itself. The crate's own
/// emit-a-string / reject-a-number contract is pinned separately by
/// `document_metadata_version_id_round_trips_as_ascii_string`.
pub(crate) fn metadata_version_id(value: &serde_json::Value, ctx: &str) -> u64 {
    match value {
        serde_json::Value::String(s) => {
            assert!(
                !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()),
                "{ctx}: versionId string must be ASCII decimal, got {s:?}"
            );
            s.parse()
                .unwrap_or_else(|e| panic!("{ctx}: versionId {s:?} does not fit u64: {e}"))
        }
        serde_json::Value::Number(n) => {
            panic!("{ctx}: versionId must be a string, found a number {n}")
        }
        other => panic!("{ctx}: versionId must be a string, got {other}"),
    }
}

/// Read an update payload's version number (`targetVersionId`,
/// `sourceVersionId`) as a `u64`.
///
/// Unlike the metadata `versionId`, these are JSON integers: the specification's
/// example writes `"targetVersionId": 2`, and the crate parses the field into a
/// `NonZeroU64`. Only a JSON number that fits `u64` is accepted; a string, a
/// float, a negative number, a bool or null panics naming `ctx`.
pub(crate) fn update_version_number(value: &serde_json::Value, ctx: &str) -> u64 {
    match value {
        serde_json::Value::Number(n) => n
            .as_u64()
            .unwrap_or_else(|| panic!("{ctx}: must be a non-negative JSON integer, got {n}")),
        serde_json::Value::String(s) => {
            panic!("{ctx}: must be a JSON integer, found a string {s:?}")
        }
        other => panic!("{ctx}: must be a JSON integer, got {other}"),
    }
}

/// One discovered operation-vector directory plus the raw facts later
/// classification rules consume.
#[derive(Clone, Debug)]
pub(crate) struct Vector {
    /// `"regtest/x1/qfaqdrxu"` — the row key and the message prefix.
    pub(crate) id: String,
    /// `"mutinynet"` / `"regtest"`.
    pub(crate) network_dir: String,
    /// `"k1"` / `"x1"` — the directory segment, kept verbatim for messages.
    pub(crate) kind: String,
    /// `"qfaqdrxu"`.
    pub(crate) short_id: String,
    /// `id_type_from_kind(&kind)`, cross-checked against the vector's own
    /// `create/input.json.idType`. Every branch on "is this vector external?"
    /// reads this rather than comparing `kind` to a literal.
    pub(crate) id_type: VectorIdType,
    /// `network_from_dir(&network_dir, ..)`, cross-checked against the vector's
    /// own `create/input.json.network`.
    pub(crate) network: Network,
    /// The corpus this set was discovered in.
    pub(crate) corpus: Corpus,
    /// The set's own directory, `{corpus.sets}/{network}/{k1|x1}/{id}/`. Every
    /// fixture read for this set goes through here ([`Vector::fixture`]), so no
    /// driver rebuilds a path from the id and a root of its own.
    pub(crate) dir: PathBuf,
    /// How this vector ships its update steps.
    pub(crate) update_layout: UpdateLayout,
    /// The expected outcome of the main resolve pair, from
    /// `resolve/output.json`: `didResolutionMetadata.error` when present,
    /// otherwise `didDocumentMetadata`.
    pub(crate) outcome: Outcome,
    /// The numbered resolve cases, `resolve/01/`, `resolve/02/`, …, in the
    /// order of the number each names, each with the outcome its own
    /// `output.json` expects. Empty when `resolve/` holds only the main pair.
    pub(crate) resolve_cases: Vec<ResolveCase>,
    /// How the genesis document and the announcements reach a resolver,
    /// derived from the files present ([`derive_delivery`]).
    pub(crate) delivery: Delivery,
    /// Every `type` string in `other.json.genesisDocument.service[]`.
    pub(crate) genesis_service_types: Vec<String>,
    /// `resolve/input.json.resolutionOptions.sidecar.genesisDocument` is a
    /// non-null JSON value.
    pub(crate) has_sidecar_genesis_document: bool,
    /// `signals.json`, parsed and validated against the update steps; `None`
    /// when the set ships no such file.
    pub(crate) signals: Option<Signals>,
    /// `other.json.scenarioId`: the name a cohort's `members` use for this set.
    pub(crate) scenario_id: Option<String>,
}

/// Where a resolver gets the genesis document from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GenesisDelivery {
    /// Generated from the identifier's key (`k1`).
    Deterministic,
    /// Supplied in `resolve/input.json` as the sidecar `genesisDocument`.
    Sidecar,
    /// Neither: an external set whose genesis document the sidecar does not
    /// carry must be fetched from content-addressed storage.
    Cas,
}

/// Where a resolver gets the announced updates from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnnouncementDelivery {
    /// Supplied in `resolve/input.json` as the sidecar `updates`.
    Sidecar,
    /// Not in the sidecar: fetched from content-addressed storage.
    Cas,
}

/// A set's delivery mechanisms, derived from its files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Delivery {
    /// How the genesis document is delivered.
    pub(crate) genesis: GenesisDelivery,
    /// How the updates are delivered; `None` when the set has no update step.
    pub(crate) announcement: Option<AnnouncementDelivery>,
    /// The main resolve pair expects an error.
    pub(crate) negative: bool,
}

/// Derive a set's delivery mechanisms from the files it ships.
///
/// Precedence: a negative set (the main `resolve/output.json` carries
/// `didResolutionMetadata.error`) is read by id type alone — a key-based
/// genesis is deterministic, an external one comes from the sidecar, and update
/// steps are sidecar-delivered — because a set that withholds data on purpose
/// has the same files as one that delivers it through CAS, and only the
/// expected error tells them apart. For a positive set the file shape decides:
/// an external set without a sidecar `genesisDocument` has a CAS genesis, and
/// update steps without a non-empty sidecar `updates` array are CAS
/// announcements.
pub(crate) fn derive_delivery(
    id_type: VectorIdType,
    negative: bool,
    has_sidecar_genesis_document: bool,
    has_update_steps: bool,
    sidecar_has_updates: bool,
) -> Delivery {
    let genesis = match id_type {
        VectorIdType::Key => GenesisDelivery::Deterministic,
        VectorIdType::External if negative || has_sidecar_genesis_document => {
            GenesisDelivery::Sidecar
        }
        VectorIdType::External => GenesisDelivery::Cas,
    };
    let announcement = has_update_steps.then_some(if negative || sidecar_has_updates {
        AnnouncementDelivery::Sidecar
    } else {
        AnnouncementDelivery::Cas
    });
    Delivery {
        genesis,
        announcement,
        negative,
    }
}

/// The outcome a resolve `output.json` expects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// A resolved document, described by `didDocumentMetadata`.
    Positive {
        /// `didDocumentMetadata.versionId`, as a number.
        version_id: u64,
        /// The same field verbatim, the ASCII string the specification
        /// requires. Compared as a string, so a recorded `"03"` is not 3.
        version_id_string: String,
        /// `didDocumentMetadata.deactivated`.
        deactivated: bool,
        /// `didDocumentMetadata.confirmations`; `None` when absent or null.
        confirmations: Option<u64>,
    },
    /// A failed resolution: `didResolutionMetadata.error`.
    Error {
        /// The error code, e.g. `NOT_FOUND`.
        code: String,
    },
}

/// One numbered resolve case, `resolve/{name}/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolveCase {
    /// The directory name verbatim, e.g. `"01"`.
    pub(crate) name: String,
    /// What `resolve/{name}/output.json` expects.
    pub(crate) outcome: Outcome,
}

/// Read the outcome a resolve `output.json` expects, naming `ctx` on failure.
///
/// An output carrying `didResolutionMetadata.error` is an expected error, and
/// its code must be a string. Anything else is a resolved document, whose
/// `versionId` is read through [`metadata_version_id`] (a string only),
/// `deactivated` must be a bool, and `confirmations`, when present and non-null,
/// must be a non-negative integer.
pub(crate) fn parse_outcome(output: &serde_json::Value, ctx: &str) -> Outcome {
    if !json_at(output, "didResolutionMetadata.error").is_null() {
        return Outcome::Error {
            code: field_str(output, "didResolutionMetadata.error", ctx).to_string(),
        };
    }
    let version_id_node = json_at(output, "didDocumentMetadata.versionId");
    let confirmations = match json_at(output, "didDocumentMetadata.confirmations") {
        serde_json::Value::Null => None,
        node => Some(node.as_u64().unwrap_or_else(|| {
            panic!(
                "{ctx}: didDocumentMetadata.confirmations must be a non-negative integer, \
                 got {node}"
            )
        })),
    };
    let version_id = metadata_version_id(
        version_id_node,
        &format!("{ctx} didDocumentMetadata.versionId"),
    );
    Outcome::Positive {
        version_id,
        version_id_string: version_id_node
            .as_str()
            .expect("metadata_version_id accepted only a string")
            .to_string(),
        deactivated: field_bool(output, "didDocumentMetadata.deactivated", ctx),
        confirmations,
    }
}

impl Vector {
    /// Read `rel` (e.g. `"create/input.json"`) from this set's own directory.
    /// **Panics** naming `{id}/{rel}` when it is missing or not JSON: the set
    /// was discovered, so its files are there.
    pub(crate) fn fixture(&self, rel: &str) -> serde_json::Value {
        read_json_at(&self.dir.join(rel), &format!("{}/{rel}", self.id))
    }

    /// The expected `versionId` of the main resolve pair, when it expects a
    /// resolved document.
    pub(crate) fn expected_version_id(&self) -> Option<u64> {
        match &self.outcome {
            Outcome::Positive { version_id, .. } => Some(*version_id),
            Outcome::Error { .. } => None,
        }
    }

    /// The main resolve pair expects an error rather than a document.
    pub(crate) fn is_negative(&self) -> bool {
        matches!(self.outcome, Outcome::Error { .. })
    }
}

/// How a vector ships its update steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UpdateLayout {
    /// No `update/` directory.
    None,
    /// `update/input.json` + `update/output.json`.
    Flat,
    /// `update/01/`, `update/02/`, … — the step names, ordered by the number
    /// each names rather than by string comparison.
    Numbered(Vec<String>),
}

impl UpdateLayout {
    /// Relative fixture prefixes for each update step, in order:
    /// `Flat` -> `["update"]`; `Numbered(["01","02"])` ->
    /// `["update/01", "update/02"]`; `None` -> `[]`.
    pub(crate) fn step_prefixes(&self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::Flat => vec!["update".to_string()],
            Self::Numbered(steps) => steps.iter().map(|s| format!("update/{s}")).collect(),
        }
    }
}

/// Operation sub-directories the harness models. Anything else is an operation
/// we do not drive, and classification fails loud rather than ignoring it.
const KNOWN_OPERATION_DIRS: &[&str] = &["create", "resolve", "update"];

/// Validate one vector directory's *sub-directory* names and derive its update
/// layout.
///
/// Recognized operation sub-directories are exactly `create/`, `resolve/` and
/// `update/`; anything else (a future `revoke/` or `recover/`) is an operation
/// we do not model and must fail loud rather than be silently ignored.
/// Unknown *flat sibling files* are deliberately NOT policed: they are
/// generator metadata the harness does not read, and an unknown-file rule
/// would go red on pure generator output.
///
/// Pure over entry names on purpose: every rejection path is unit-testable
/// without mutating a checked-in fixture.
pub(crate) fn classify_operation_dirs(
    sub_dirs: &[String],
    update_children: &[String],
) -> Result<UpdateLayout, String> {
    for name in sub_dirs {
        if !KNOWN_OPERATION_DIRS.contains(&name.as_str()) {
            return Err(format!(
                "unrecognized operation sub-directory `{name}`: this vector exercises \
                 an operation the harness does not model — add a driver for it or teach \
                 `classify_operation_dirs` to reject it deliberately"
            ));
        }
    }

    if !sub_dirs.iter().any(|d| d == "update") {
        if let Some(name) = update_children.first() {
            return Err(format!(
                "`update/` child `{name}` found but the vector has no `update/` \
                 sub-directory — the directory listing and the layout disagree"
            ));
        }
        return Ok(UpdateLayout::None);
    }

    let children: BTreeSet<&str> = update_children.iter().map(String::as_str).collect();
    if children.contains("input.json") && children.contains("output.json") {
        // Detected by PRESENCE, not by an exact child count: the same reasoning
        // that leaves unknown flat sibling files unpoliced applies inside
        // `update/`. An added `update/metadata.json` is generator output, and a
        // count-based rule would fall through to the numbered branch, fail the
        // all-digits check and hard-panic discovery on it.
        //
        // The one thing a flat layout may NOT also carry is a numbered step:
        // then the directory holds two layouts and does not say which is
        // authoritative.
        if let Some(step) = update_children.iter().find(|c| is_step_name(c)) {
            return Err(format!(
                "`update/` holds the flat `input.json` + `output.json` pair AND the numbered \
                 step `{step}`: the layout is ambiguous — one of the two is authoritative and \
                 the directory does not say which"
            ));
        }
        return Ok(UpdateLayout::Flat);
    }

    if !update_children.is_empty() && update_children.iter().all(|c| is_step_name(c)) {
        return numbered_names("`update/`", update_children).map(UpdateLayout::Numbered);
    }

    let offender = update_children
        .iter()
        .find(|c| !is_step_name(c))
        .cloned()
        .unwrap_or_default();
    Err(format!(
        "unrecognized `update/` child `{offender}`: expected either \
         `input.json` + `output.json` or numbered step directories"
    ))
}

/// True for a numbered-step directory name: non-empty and all ASCII digits.
fn is_step_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|ch| ch.is_ascii_digit())
}

/// Order numbered step directories by the number they name, and reject a set
/// whose names collide numerically. `label` names the parent directory in the
/// messages (`` `update/` `` or `` `resolve/` ``); the names come back verbatim.
///
/// Lexicographic order is wrong the moment a vector reaches ten steps —
/// `["1", "2", "10"]` sorts to `["1", "10", "2"]` — and the update-crypto
/// driver would then report an opaque `sourceVersionId` mismatch while the
/// end-state driver reported an opaque target-hash mismatch, both naming the
/// symptom rather than the cause. Mixed widths (`["1", "02"]`) order correctly
/// once parsed; genuine numeric duplicates (`["1", "01"]`) name the same step
/// twice and are rejected here, at classification time, where the message can
/// say so.
fn numbered_names(label: &str, names: &[String]) -> Result<Vec<String>, String> {
    let mut steps: Vec<(u64, String)> = Vec::with_capacity(names.len());
    for name in names {
        let number = name
            .parse::<u64>()
            .map_err(|e| format!("{label} step directory `{name}` is not a step number: {e}"))?;
        steps.push((number, name.clone()));
    }
    steps.sort();
    for pair in steps.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(format!(
                "{label} step directories `{}` and `{}` both name step {} — the walk order \
                 would be ambiguous",
                pair[0].1, pair[1].1, pair[0].0
            ));
        }
    }
    Ok(steps.into_iter().map(|(_, name)| name).collect())
}

/// Validate the children of a set's `resolve/` directory and return its
/// numbered case directories in the order of the number each names.
///
/// `resolve/` holds the main pair, `input.json` and `output.json`, both
/// required, plus zero or more numbered case directories (`01`, …, `10`), each
/// a resolution of the same DID under different options. Anything else fails
/// loud, as an unknown `update/` child does: a case the harness never reads
/// would otherwise pass as covered. `resolve/10` exists upstream, so the order
/// is numeric, and `1` beside `01` names the same case twice and is rejected.
///
/// Pure over entry names, so every rejection path is unit-testable.
pub(crate) fn classify_resolve_children(children: &[String]) -> Result<Vec<String>, String> {
    let mut cases = Vec::new();
    for child in children {
        match child.as_str() {
            "input.json" | "output.json" => {}
            name if is_step_name(name) => cases.push(child.clone()),
            offender => {
                return Err(format!(
                    "unrecognized `resolve/` child `{offender}`: expected `input.json` + \
                     `output.json` plus numbered case directories"
                ));
            }
        }
    }
    for required in ["input.json", "output.json"] {
        if !children.iter().any(|c| c == required) {
            return Err(format!(
                "`resolve/` has no `{required}`: every set carries the main resolve pair \
                 `input.json` + `output.json`"
            ));
        }
    }
    numbered_names("`resolve/`", &cases)
}

/// Sorted names of every direct child of `dir`, files and directories alike,
/// dot entries excluded. An absent directory yields an empty list; an
/// unreadable one panics.
fn sorted_children(dir: &Path) -> Vec<String> {
    let Some(entries) = read_dir_or_absent(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|entry| {
            entry.unwrap_or_else(|e| {
                panic!(
                    "{}: a directory entry could not be read: {e}",
                    dir.display()
                )
            })
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !is_dot_entry(name))
        .collect();
    names.sort();
    names
}

/// Discover every operation vector in `corpus`, in deterministic sorted order.
///
/// Returns an empty vector when the corpus root is absent (the test-suite
/// submodule on a non-recursive clone); callers pair this with
/// `test_suite_checked_out()` so an absent submodule skips green while a
/// present-but-empty one cannot pass vacuously. There is deliberately no
/// root-less convenience form: a caller names the corpus it walks, so the
/// production ledger visibly walks [`Corpus::test_suite`] and nothing else.
///
/// Every file is read from the set's own directory, never from a path rebuilt
/// out of the id.
///
/// Deliberately uncached. Each caller walks the tree afresh (roughly a hundred
/// small file reads per call, six callers). Caching it in a process-wide
/// `OnceLock` would introduce exactly the shared mutable state the
/// observed-not-declared coverage design forbids between drivers: each driver
/// must derive its own view of the vector set independently, so that a driver
/// and the ledger cannot agree by construction. Do not "optimize" this.
pub(crate) fn discover_in(corpus: &Corpus) -> Vec<Vector> {
    let root = &corpus.sets;
    let mut vectors = Vec::new();

    for network_dir in network_dirs_with_vectors_in(root) {
        let network_path = root.join(&network_dir);
        let network = network_from_dir(&network_dir, "the test-suite network directory name");

        for kind in sorted_child_dirs(&network_path) {
            let kind_path = network_path.join(&kind);
            let id_type = id_type_from_kind(&kind);

            for short_id in sorted_child_dirs(&kind_path) {
                let id = format!("{network_dir}/{kind}/{short_id}");
                let vector_path = kind_path.join(&short_id);

                let sub_dirs = sorted_child_dirs(&vector_path);
                let update_children = if sub_dirs.iter().any(|d| d == "update") {
                    sorted_children(&vector_path.join("update"))
                } else {
                    Vec::new()
                };
                let update_layout = classify_operation_dirs(&sub_dirs, &update_children)
                    .unwrap_or_else(|msg| panic!("{id}: {msg}"));

                // Discovery walked into this directory, so its fixtures exist.
                // A missing one fails loud naming the file: discarding every
                // vector found so far and returning an empty set would be read
                // by all five drivers as "corpus absent" and pass green — the
                // exact silent-coverage-loss failure this module exists to
                // prevent.
                let create_input = read_json_at(&vector_path.join("create/input.json"), &id);
                let declared_network = field_str(&create_input, "network", &id);
                assert_eq!(
                    network_from_dir(declared_network, &format!("{id}/create/input.json.network")),
                    network,
                    "{id}: create/input.json declares network `{declared_network}` but the \
                     vector is filed under `{network_dir}` — a misfiled vector"
                );
                let declared_id_type = field_str(&create_input, "idType", &id);
                assert_eq!(
                    id_type_from_create_input(declared_id_type, &id),
                    id_type,
                    "{id}: create/input.json declares idType `{declared_id_type}` but the \
                     vector is filed under `{kind}` — a misfiled vector"
                );

                // `resolve/` is policed like `update/`: the main pair plus
                // numbered case directories, nothing else.
                let resolve_path = vector_path.join("resolve");
                let case_names = classify_resolve_children(&sorted_children(&resolve_path))
                    .unwrap_or_else(|msg| panic!("{id}: {msg}"));
                let resolve_output = read_json_at(&resolve_path.join("output.json"), &id);
                let outcome = parse_outcome(&resolve_output, &format!("{id}/resolve/output.json"));
                let resolve_cases = case_names
                    .into_iter()
                    .map(|name| {
                        let case_path = resolve_path.join(&name);
                        assert!(
                            case_path.join("input.json").is_file(),
                            "{id}: resolve/{name}/input.json is missing — every resolve case \
                             pairs an input with its expected output"
                        );
                        let ctx = format!("{id}/resolve/{name}/output.json");
                        let output = read_json_at(&case_path.join("output.json"), &ctx);
                        ResolveCase {
                            outcome: parse_outcome(&output, &ctx),
                            name,
                        }
                    })
                    .collect();

                let resolve_input = read_json_at(&resolve_path.join("input.json"), &id);
                let has_sidecar_genesis_document =
                    !resolve_input["resolutionOptions"]["sidecar"]["genesisDocument"].is_null();

                let other = read_json_at(&vector_path.join("other.json"), &id);
                let genesis_service_types: Vec<String> = other["genesisDocument"]["service"]
                    .as_array()
                    .map(|services| {
                        services
                            .iter()
                            .filter_map(|s| s["type"].as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let scenario_id = (!other["scenarioId"].is_null())
                    .then(|| field_str(&other, "scenarioId", &format!("{id}/other.json")))
                    .map(str::to_string);

                // Delivery comes from the files alone.
                let delivery = derive_delivery(
                    id_type,
                    matches!(outcome, Outcome::Error { .. }),
                    has_sidecar_genesis_document,
                    update_layout != UpdateLayout::None,
                    // An empty `updates` delivers nothing, so it is not a
                    // sidecar delivery; the capture tool's classification
                    // reads it the same way.
                    resolve_input["resolutionOptions"]["sidecar"]["updates"]
                        .as_array()
                        .is_some_and(|updates| !updates.is_empty()),
                );

                let signals_path = vector_path.join("signals.json");
                let signals = signals_path.is_file().then(|| {
                    let raw = std::fs::read_to_string(&signals_path).unwrap_or_else(|e| {
                        panic!("{id}: {} is unreadable: {e}", signals_path.display())
                    });
                    parse_signals(&raw, &format!("{id}/signals.json"), &update_layout)
                        .unwrap_or_else(|msg| panic!("{id}: {msg}"))
                });

                vectors.push(Vector {
                    id,
                    network_dir: network_dir.clone(),
                    kind: kind.clone(),
                    short_id,
                    id_type,
                    network,
                    corpus: corpus.clone(),
                    dir: vector_path,
                    update_layout,
                    outcome,
                    resolve_cases,
                    delivery,
                    genesis_service_types,
                    has_sidecar_genesis_document,
                    signals,
                    scenario_id,
                });
            }
        }
    }

    vectors.sort_by(|a, b| a.id.cmp(&b.id));
    check_cohorts(&vectors).unwrap_or_else(|msg| panic!("{msg}"));
    vectors
}
