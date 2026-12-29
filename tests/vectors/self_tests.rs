//! The loader's own tests, by topic, and the helpers two or more topics share.

mod cas;
mod chain;
mod discovery;
mod expectations;
mod ledger_rows;
mod smt_proofs;

use super::*;
use std::path::{Path, PathBuf};

/// The panic payload of a `catch_unwind`, as a string.
fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}

/// A `Vector` with plausible defaults, for the classification tests: a
/// genesis-era vector that carries a sidecar genesis document, ships no
/// updates, and triggers no derived skip rule. Each test perturbs only the
/// fields its rule reads, so what drives the outcome is visible at the call
/// site.
fn synthetic_vector(id: &str, kind: &str) -> Vector {
    let segments: Vec<&str> = id.split('/').collect();
    let network_dir = segments.first().copied().unwrap_or("mutinynet").to_string();
    let short_id = segments.last().copied().unwrap_or(id).to_string();
    Vector {
        id: id.to_string(),
        network: network_from_dir(&network_dir, "a synthetic vector id"),
        network_dir,
        kind: kind.to_string(),
        short_id,
        id_type: id_type_from_kind(kind),
        corpus: Corpus::test_suite(),
        dir: test_suite_root().join(id),
        update_layout: UpdateLayout::None,
        outcome: positive_outcome(1),
        resolve_cases: Vec::new(),
        delivery: Delivery {
            genesis: match id_type_from_kind(kind) {
                VectorIdType::Key => GenesisDelivery::Deterministic,
                VectorIdType::External => GenesisDelivery::Sidecar,
            },
            announcement: None,
            negative: false,
        },
        signals: None,
        scenario_id: None,
        genesis_service_types: Vec::new(),
        has_sidecar_genesis_document: true,
    }
}

/// A resolved-document outcome at `version`, not deactivated, with no
/// confirmations, recording `versionId` as the specification's ASCII string.
fn positive_outcome(version: u64) -> Outcome {
    Outcome::Positive {
        version_id: version,
        version_id_string: version.to_string(),
        deactivated: false,
        confirmations: None,
    }
}

/// A directory under the system temp directory, removed when dropped (also
/// when the test panics).
struct TempRoot(PathBuf);

impl TempRoot {
    /// A fresh root; `tag` names the test in the directory name.
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("did-btcr2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        Self(root)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A set whose main resolve pair expects `NOT_FOUND`, with one update step, so
/// every kind but the resolve-option one applies.
fn negative_vector(id: &str, kind: &str) -> Vector {
    let mut v = synthetic_vector(id, kind);
    v.outcome = Outcome::Error {
        code: "NOT_FOUND".into(),
    };
    v.delivery.negative = true;
    v.delivery.announcement = Some(AnnouncementDelivery::Sidecar);
    v.update_layout = UpdateLayout::Flat;
    v
}

/// Copy the directory tree at `from` to `to`, creating `to`.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}
