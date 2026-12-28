//! Test support shared by this crate's tests and, through the `test-support`
//! feature, the workspace members' tests.
//!
//! Not public API and outside semver. The module is compiled only under
//! `cfg(test)` or the `test-support` feature, and it is hidden from the docs.
//! A workspace member turns the feature on only from its `[dev-dependencies]`
//! (`did-btcr2 = { workspace = true, features = ["test-support"] }`); the test
//! `no_workspace_member_turns_on_test_support_outside_its_dev_dependencies`
//! below fails when any other manifest path turns it on.
//!
//! Code here is library code when the feature is on, so the clippy exemptions
//! for tests do not apply to it: it uses `expect`, never `unwrap`.
#![warn(clippy::unwrap_used)]

/// The SMT test tree and proof builder.
pub mod smt;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// The package name of this crate in `cargo metadata`.
    const CORE: &str = "did-btcr2";
    /// The feature the guard keeps out of every non-dev manifest path.
    const FEATURE: &str = "test-support";

    /// What [`test_support_leaks`] found in a `cargo metadata` document.
    #[derive(Debug)]
    struct LeakReport {
        /// The did-btcr2 dependency entries whose kind is not `dev`. cargo
        /// metadata lists a dependency once per kind, so a member with the
        /// core under both `[dependencies]` and `[dev-dependencies]` has one
        /// non-dev entry and one dev entry.
        non_dev_entries: usize,
        /// One line per manifest path that turns on `test-support`.
        leaks: Vec<String>,
    }

    /// Every way the packages of `metadata` turn on `test-support` other than
    /// a dev-dependency.
    fn test_support_leaks(metadata: &Value) -> LeakReport {
        let mut report = LeakReport {
            non_dev_entries: 0,
            leaks: Vec::new(),
        };
        let packages = metadata["packages"]
            .as_array()
            .expect("cargo metadata lists packages");
        for package in packages {
            let pkg = package["name"].as_str().expect("a package has a name");
            let features = package["features"]
                .as_object()
                .expect("a package lists its features");

            if pkg == CORE {
                for (feature, values) in features {
                    let values = values.as_array().expect("a feature lists its values");
                    if feature != FEATURE && values.iter().any(|value| value == FEATURE) {
                        report.leaks.push(if feature == "default" {
                            format!("{CORE}: the default feature turns on {FEATURE}")
                        } else {
                            format!("{CORE}: feature {feature} turns on {FEATURE}")
                        });
                    }
                }
            }

            // The names a feature of this package can use for did-btcr2: its
            // package name and any rename, whatever the entry's kind.
            let mut keys = vec![CORE];
            let dependencies = package["dependencies"]
                .as_array()
                .expect("a package lists its dependencies");
            for dependency in dependencies.iter().filter(|dep| dep["name"] == CORE) {
                if let Some(rename) = dependency["rename"].as_str() {
                    keys.push(rename);
                }
                let kind = dependency["kind"].as_str().unwrap_or("normal");
                if kind == "dev" {
                    continue;
                }
                report.non_dev_entries += 1;
                let enables = dependency["features"]
                    .as_array()
                    .expect("a dependency lists its features")
                    .iter()
                    .any(|feature| feature == FEATURE);
                if enables {
                    let target = dependency["target"]
                        .as_str()
                        .map_or_else(String::new, |target| format!(" for {target}"));
                    report.leaks.push(format!(
                        "{pkg}: its {kind} dependency on {CORE}{target} turns on {FEATURE}"
                    ));
                }
            }

            for (feature, values) in features {
                let values = values.as_array().expect("a feature lists its values");
                for value in values.iter().filter_map(Value::as_str) {
                    let named = value.strip_prefix("dep:").unwrap_or(value);
                    let Some((dep, enabled)) = named.split_once('/') else {
                        continue;
                    };
                    let dep = dep.strip_suffix('?').unwrap_or(dep);
                    if enabled == FEATURE && keys.contains(&dep) {
                        report
                            .leaks
                            .push(format!("{pkg}: feature {feature} turns on {value}"));
                    }
                }
            }
        }
        report
    }

    /// The core package as `cargo metadata` lists it, with `features` added
    /// to its own `test-support` feature.
    fn core_package(features: Value) -> Value {
        let mut all = json!({ FEATURE: [] });
        for (name, values) in features.as_object().unwrap() {
            all[name] = values.clone();
        }
        json!({ "name": CORE, "features": all, "dependencies": [] })
    }

    /// A member package named `member` with these dependency entries and
    /// features.
    fn member(dependencies: Value, features: Value) -> Value {
        json!({ "name": "member", "features": features, "dependencies": dependencies })
    }

    /// A did-btcr2 dependency entry of `kind` (`null` for normal) enabling
    /// `features`.
    fn dependency(kind: Value, features: Value) -> Value {
        json!({ "name": CORE, "rename": null, "kind": kind, "target": null, "features": features })
    }

    /// A normal did-btcr2 dependency entry renamed to `core`.
    fn renamed(features: Value) -> Value {
        json!({ "name": CORE, "rename": "core", "kind": null, "target": null, "features": features })
    }

    fn metadata(packages: Vec<Value>) -> Value {
        json!({ "packages": packages })
    }

    /// The checker reports every manifest path that turns the feature on
    /// outside a dev-dependency, and none of the paths that do not, on
    /// synthetic `cargo metadata` documents.
    #[test]
    fn the_leak_check_reports_each_way_a_manifest_can_turn_on_test_support() {
        let plain = || dependency(Value::Null, json!([]));
        let cases: Vec<(&str, Value, Vec<&str>, usize)> = vec![
            (
                "a normal dependency enabling the feature",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([dependency(Value::Null, json!([FEATURE]))]),
                        json!({}),
                    ),
                ]),
                vec!["member: its normal dependency on did-btcr2 turns on test-support"],
                1,
            ),
            (
                "a build dependency enabling the feature",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([dependency(json!("build"), json!([FEATURE]))]),
                        json!({}),
                    ),
                ]),
                vec!["member: its build dependency on did-btcr2 turns on test-support"],
                1,
            ),
            (
                "a renamed dependency enabling the feature",
                metadata(vec![
                    core_package(json!({})),
                    member(json!([renamed(json!([FEATURE]))]), json!({})),
                ]),
                vec!["member: its normal dependency on did-btcr2 turns on test-support"],
                1,
            ),
            (
                "a target-specific dependency enabling the feature",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([{
                            "name": CORE, "rename": null, "kind": null,
                            "target": "cfg(unix)", "features": [FEATURE],
                        }]),
                        json!({}),
                    ),
                ]),
                vec![
                    "member: its normal dependency on did-btcr2 for cfg(unix) turns on test-support",
                ],
                1,
            ),
            (
                "a member feature naming the dependency",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([plain()]),
                        json!({ "extras": ["did-btcr2/test-support"] }),
                    ),
                ]),
                vec!["member: feature extras turns on did-btcr2/test-support"],
                1,
            ),
            (
                "a member feature naming the dependency weakly",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([plain()]),
                        json!({ "extras": ["did-btcr2?/test-support"] }),
                    ),
                ]),
                vec!["member: feature extras turns on did-btcr2?/test-support"],
                1,
            ),
            (
                "a member feature naming the renamed dependency",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([renamed(json!([]))]),
                        json!({ "extras": ["core/test-support"], "more": ["core?/test-support"] }),
                    ),
                ]),
                vec![
                    "member: feature extras turns on core/test-support",
                    "member: feature more turns on core?/test-support",
                ],
                1,
            ),
            (
                "a member feature of another dependency with the same feature name",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([plain()]),
                        json!({ "extras": ["other/test-support", "dep:did-btcr2"] }),
                    ),
                ]),
                vec![],
                1,
            ),
            (
                "the core's default feature",
                metadata(vec![
                    core_package(json!({ "default": [FEATURE] })),
                    member(json!([plain()]), json!({})),
                ]),
                vec!["did-btcr2: the default feature turns on test-support"],
                1,
            ),
            (
                "another feature of the core",
                metadata(vec![
                    core_package(json!({ "extras": [FEATURE] })),
                    member(json!([plain()]), json!({})),
                ]),
                vec!["did-btcr2: feature extras turns on test-support"],
                1,
            ),
            (
                "a dev dependency enabling the feature, alone",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([dependency(json!("dev"), json!([FEATURE]))]),
                        json!({}),
                    ),
                ]),
                vec![],
                0,
            ),
            (
                "a normal dependency without the feature",
                metadata(vec![
                    core_package(json!({})),
                    member(json!([plain()]), json!({})),
                ]),
                vec![],
                1,
            ),
            (
                "a normal dependency plus a dev dependency enabling the feature",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([plain(), dependency(json!("dev"), json!([FEATURE]))]),
                        json!({}),
                    ),
                ]),
                vec![],
                1,
            ),
            (
                "a normal and a dev dependency both enabling the feature",
                metadata(vec![
                    core_package(json!({})),
                    member(
                        json!([
                            dependency(Value::Null, json!([FEATURE])),
                            dependency(json!("dev"), json!([FEATURE])),
                        ]),
                        json!({}),
                    ),
                ]),
                vec!["member: its normal dependency on did-btcr2 turns on test-support"],
                1,
            ),
        ];
        for (case, metadata, leaks, non_dev_entries) in cases {
            let report = test_support_leaks(&metadata);
            assert_eq!(report.leaks, leaks, "{case}");
            assert_eq!(report.non_dev_entries, non_dev_entries, "{case}");
        }
    }

    /// The cargo running the tests, which sets `CARGO` for them; the cargo
    /// that compiled them only when it is unset.
    fn cargo() -> std::ffi::OsString {
        std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into())
    }

    /// The canonical path of a manifest, so the paths `cargo metadata` prints
    /// and the paths found on disk compare equal.
    fn canonical(path: &Path) -> PathBuf {
        std::fs::canonicalize(path)
            .unwrap_or_else(|e| panic!("cannot resolve {}: {e}", path.display()))
    }

    /// No workspace manifest turns `test-support` on outside a member's
    /// `[dev-dependencies]`: not a normal or build dependency entry (renamed
    /// or target-specific included), not a member feature, not a feature of
    /// this crate. It checks the manifests, not what a build unifies: once a
    /// member enables the feature from `[dev-dependencies]`, a build with a
    /// test target compiles the core with it.
    ///
    /// The packaged crate ships without `crates/`: there only this crate's
    /// own features are checked, and a `SKIP:` line says so.
    #[test]
    fn no_workspace_member_turns_on_test_support_outside_its_dev_dependencies() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let out = Command::new(cargo())
            .args([
                "metadata",
                "--no-deps",
                "--format-version",
                "1",
                "--offline",
            ])
            .current_dir(root)
            .output()
            .expect("cargo metadata runs");
        assert!(
            out.status.success(),
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let metadata: Value =
            serde_json::from_slice(&out.stdout).expect("cargo metadata prints JSON");
        let packages = metadata["packages"]
            .as_array()
            .expect("cargo metadata lists packages");
        let core = packages
            .iter()
            .find(|package| package["name"] == CORE)
            .expect("cargo metadata lists did-btcr2");
        assert!(
            core["features"].get(FEATURE).is_some(),
            "did-btcr2 declares the {FEATURE} feature, so the check sees the real feature"
        );

        let report = test_support_leaks(&metadata);
        assert!(
            report.leaks.is_empty(),
            "{FEATURE} is turned on outside a dev-dependency: {:#?}",
            report.leaks
        );

        let crates = root.join("crates");
        if crates.is_dir() {
            let entries = std::fs::read_dir(&crates)
                .unwrap_or_else(|e| panic!("cannot list {}: {e}", crates.display()));
            let mut on_disk = Vec::new();
            for entry in entries {
                let entry =
                    entry.unwrap_or_else(|e| panic!("cannot read {}: {e}", crates.display()));
                let manifest = entry.path().join("Cargo.toml");
                if manifest.is_file() {
                    on_disk.push(canonical(&manifest));
                }
            }
            on_disk.sort();
            assert!(!on_disk.is_empty(), "crates/ holds no member manifest");
            let mut listed: Vec<PathBuf> = packages
                .iter()
                .filter(|package| package["name"] != CORE)
                .map(|package| {
                    canonical(Path::new(
                        package["manifest_path"]
                            .as_str()
                            .expect("a package has a manifest path"),
                    ))
                })
                .collect();
            listed.sort();
            assert_eq!(
                listed, on_disk,
                "cargo metadata lists did-btcr2 plus one package per crates/*/Cargo.toml"
            );
            // A sanity check of the scan, not a rule of the workspace: it
            // shows the scan read each member's dependency on the core. A
            // member that depends on the core only as a dev-dependency, or
            // in two non-dev tables, changes the expected count.
            assert_eq!(
                report.non_dev_entries,
                on_disk.len(),
                "the leak scan expected one non-dev did-btcr2 entry per member, as a check that \
                 it read them; this is not a workspace rule, so if a member's dependency on \
                 did-btcr2 changed shape, update the expected count rather than the manifest"
            );
        } else {
            eprintln!(
                "SKIP: crates/ not present (packaged crate); only the core's own features were \
                 checked for test-support"
            );
            assert_eq!(
                packages.len(),
                1,
                "without crates/ cargo metadata lists only did-btcr2"
            );
        }
    }

    /// The skip branch of the guard above: metadata holding only the core
    /// counts no dependency entry and checks the core's own features.
    #[test]
    fn a_metadata_without_members_checks_only_the_core() {
        let report = test_support_leaks(&metadata(vec![core_package(json!({}))]));
        assert_eq!(report.non_dev_entries, 0);
        assert!(report.leaks.is_empty(), "{:?}", report.leaks);

        let report = test_support_leaks(&metadata(vec![core_package(
            json!({ "default": [FEATURE] }),
        )]));
        assert_eq!(report.non_dev_entries, 0);
        assert_eq!(
            report.leaks,
            ["did-btcr2: the default feature turns on test-support"]
        );
    }
}
