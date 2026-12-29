//! The content-addressed store: its committed objects, what it serves and what
//! it refuses to load.

use super::*;
use crate::cid::{Cid, CidParseError};
use crate::identifier::Sha256Hash;
use crate::limits::MAX_ANNOUNCEMENT_BYTES;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Every `{network}/{name}` file under the content-addressed fixture root,
/// dot entries excluded. Anything else (a subdirectory under a network, a
/// file beside the networks) is kept under its own path, so it reads as an
/// object nobody listed.
fn cas_objects_on_disk(root: &Path) -> BTreeSet<String> {
    let names = |dir: &Path| -> Vec<(String, PathBuf)> {
        std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
            .map(|entry| {
                let entry = entry
                    .unwrap_or_else(|e| panic!("cannot read an entry of {}: {e}", dir.display()));
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.path(),
                )
            })
            .filter(|(name, _)| !is_dot_entry(name))
            .collect()
    };
    let mut objects = BTreeSet::new();
    for (network, network_path) in names(root) {
        if !network_path.is_dir() {
            objects.insert(network);
            continue;
        }
        for (name, _) in names(&network_path) {
            objects.insert(format!("{network}/{name}"));
        }
    }
    objects
}

/// Whether `declared` lists each object of `on_disk` exactly once and
/// nothing else; the error names both differences.
fn cas_list_drift(declared: &[&str], on_disk: &BTreeSet<String>) -> Result<(), String> {
    let listed: BTreeSet<String> = declared.iter().map(|s| s.to_string()).collect();
    if listed.len() != declared.len() {
        return Err("ALL_CAS_OBJECTS lists an object more than once".to_string());
    }
    let only_on_disk: Vec<&String> = on_disk.difference(&listed).collect();
    let only_declared: Vec<&String> = listed.difference(on_disk).collect();
    if only_on_disk.is_empty() && only_declared.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "fixtures/cas/ does not match ALL_CAS_OBJECTS.\n \
             on disk but not declared: {only_on_disk:?}\n \
             declared but not on disk: {only_declared:?}"
        ))
    }
}

/// Every content-addressed object on disk is listed, and every listed one is
/// on disk, without the test-suite submodule. A deleted object would
/// otherwise surface only as content not found in the rows that fetch it.
#[test]
fn cas_fixture_tree_matches_the_list() {
    let on_disk = cas_objects_on_disk(&cas_fixture_root());
    cas_list_drift(ALL_CAS_OBJECTS, &on_disk).unwrap_or_else(|e| panic!("{e}"));

    // The check itself: a duplicate, a deletion and an addition each fail,
    // naming the object.
    let first = ALL_CAS_OBJECTS[0];
    let mut duplicated = ALL_CAS_OBJECTS.to_vec();
    duplicated.push(first);
    let err = cas_list_drift(&duplicated, &on_disk).expect_err("a duplicate entry fails");
    assert!(err.contains("more than once"), "{err}");

    let mut deleted = on_disk.clone();
    deleted.remove(first);
    let err = cas_list_drift(ALL_CAS_OBJECTS, &deleted).expect_err("a deleted object fails");
    assert!(
        err.contains(&format!("declared but not on disk: [\"{first}\"]")),
        "{err}"
    );

    let mut added = on_disk;
    added.insert("regtest/notes".to_string());
    let err = cas_list_drift(ALL_CAS_OBJECTS, &added).expect_err("an unlisted object fails");
    assert!(
        err.contains("on disk but not declared: [\"regtest/notes\"]"),
        "{err}"
    );
}

/// The networks the committed content-addressed objects are kept for.
const CAS_NETWORKS: [&str; 4] = ["mutinynet", "regtest", "signet", "testnet4"];

/// Each network's committed store loads, every object checked against its
/// name, and holds exactly the objects [`ALL_CAS_OBJECTS`] lists for it.
#[test]
fn every_committed_cas_store_loads() {
    let corpus = Corpus::test_suite();
    for network in CAS_NETWORKS {
        let store = read_cas_store(&corpus, network);
        let listed: HashSet<Sha256Hash> = ALL_CAS_OBJECTS
            .iter()
            .filter_map(|object| object.strip_prefix(&format!("{network}/")))
            .map(|cid| {
                Cid::from_str(cid)
                    .unwrap_or_else(|e| panic!("{network}/{cid} is not a CID: {e}"))
                    .sha256()
            })
            .collect();
        assert!(
            !listed.is_empty(),
            "{network}: ALL_CAS_OBJECTS lists objects for it"
        );
        assert_eq!(
            store.len(),
            listed.len(),
            "{network}: the store holds the objects ALL_CAS_OBJECTS lists"
        );
        assert_eq!(store.hashes(), listed, "{network}");
    }
}

/// A directory that does not exist reads as an empty store, which answers
/// nothing and records what it was asked for. A synthetic corpus ships no
/// `cas/` directory, and its store lies under its own root.
#[test]
fn a_missing_cas_directory_reads_as_an_empty_store() {
    let root = TempRoot::new("cas-missing");
    let store = read_cas_store_in(&root.0.join("cas/regtest")).expect("a missing store is empty");
    assert_eq!(store.len(), 0);

    let hash = Sha256Hash::from([0x42; 32]);
    assert!(store.answer(&[hash]).is_empty());
    assert_eq!(store.requested(), HashSet::from([hash]));
    assert_eq!(store.missing(), HashSet::from([hash]));

    let synthetic = Corpus::synthetic("options");
    assert_eq!(
        synthetic.cas,
        synthetic.sets.parent().expect("a corpus root").join("cas")
    );
    assert_eq!(read_cas_store(&synthetic, "mutinynet").len(), 0);

    // An empty store built directly answers nothing either.
    assert!(CasStore::empty().answer(&[hash]).is_empty());
}

/// A copy of the committed regtest store under `root/{tag}`, and its files
/// in name order.
fn regtest_cas_copy(root: &TempRoot, tag: &str) -> (PathBuf, Vec<PathBuf>) {
    let dir = root.0.join(tag);
    copy_tree(&cas_fixture_root().join("regtest"), &dir);
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    assert!(!files.is_empty(), "the regtest store has objects");
    (dir, files)
}

/// One flipped byte in one object fails the load, naming that file. The
/// corruption is made in a temporary copy, never in the tree.
#[test]
fn a_corrupted_cas_object_fails_the_load() {
    let root = TempRoot::new("cas-corrupt");
    let (dir, files) = regtest_cas_copy(&root, "store");
    assert_eq!(
        read_cas_store_in(&dir).expect("the copy loads").len(),
        files.len()
    );

    let victim = &files[files.len() / 2];
    let mut bytes = std::fs::read(victim).unwrap();
    bytes[0] ^= 0x01;
    std::fs::write(victim, &bytes).unwrap();
    match read_cas_store_in(&dir) {
        Err(CasStoreError::HashMismatch { path }) => {
            assert_eq!(path, victim.display().to_string());
        }
        other => panic!("expected HashMismatch, got {other:?}"),
    }
}

/// A file whose name is not a CID in its canonical text fails the load by
/// name: an upper-cased CID, a stray `notes` file. A subdirectory is not an
/// object, and a dot entry is skipped.
#[test]
fn a_misnamed_cas_object_fails_the_load() {
    let root = TempRoot::new("cas-misnamed");

    let (dir, files) = regtest_cas_copy(&root, "upper");
    let victim = &files[0];
    let name = victim.file_name().unwrap().to_str().unwrap();
    let upper = dir.join(name.to_uppercase());
    std::fs::rename(victim, &upper).unwrap();
    match read_cas_store_in(&dir) {
        Err(CasStoreError::FileName { path, source }) => {
            assert_eq!(path, upper.display().to_string());
            assert_eq!(source, CidParseError::Prefix { found: 'B' });
        }
        other => panic!("expected FileName, got {other:?}"),
    }

    let (dir, _) = regtest_cas_copy(&root, "notes");
    let notes = dir.join("notes");
    std::fs::write(&notes, "a stray file").unwrap();
    match read_cas_store_in(&dir) {
        Err(CasStoreError::FileName { path, .. }) => {
            assert_eq!(path, notes.display().to_string());
        }
        other => panic!("expected FileName, got {other:?}"),
    }

    let (dir, _) = regtest_cas_copy(&root, "subdir");
    let subdir = dir.join("bafkreisubdirectory");
    std::fs::create_dir(&subdir).unwrap();
    match read_cas_store_in(&dir) {
        Err(CasStoreError::NotAFile { path }) => {
            assert_eq!(path, subdir.display().to_string());
        }
        other => panic!("expected NotAFile, got {other:?}"),
    }

    let (dir, files) = regtest_cas_copy(&root, "dot");
    std::fs::write(dir.join(".DS_Store"), "local metadata").unwrap();
    std::fs::create_dir(dir.join(".hidden")).unwrap();
    assert_eq!(
        read_cas_store_in(&dir)
            .expect("dot entries are skipped")
            .len(),
        files.len()
    );
}

/// A symbolic link fails the load as not a file, even when it is named by the
/// CID of the file it points to: links are not followed.
#[cfg(unix)]
#[test]
fn a_symbolic_link_in_a_cas_store_fails_the_load() {
    let root = TempRoot::new("cas-symlink");
    let (dir, files) = regtest_cas_copy(&root, "store");
    let victim = &files[0];
    let elsewhere = root.0.join("elsewhere");
    std::fs::rename(victim, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, victim).unwrap();
    match read_cas_store_in(&dir) {
        Err(CasStoreError::NotAFile { path }) => {
            assert_eq!(path, victim.display().to_string());
        }
        other => panic!("expected NotAFile, got {other:?}"),
    }
}

/// A file over the content bound fails the load unread, naming it and its
/// size; a file exactly at the bound loads.
#[test]
fn a_cas_object_over_the_content_bound_fails_the_load() {
    let root = TempRoot::new("cas-bound");
    let (dir, files) = regtest_cas_copy(&root, "store");
    let at_bound = vec![b' '; MAX_ANNOUNCEMENT_BYTES];
    let held = Cid::from(Sha256Hash::from(<[u8; 32]>::from(Sha256::digest(
        &at_bound,
    ))));
    std::fs::write(dir.join(held.to_string()), &at_bound).unwrap();
    let store = read_cas_store_in(&dir).expect("a file at the bound loads");
    assert_eq!(store.len(), files.len() + 1);
    assert!(store.hashes().contains(&held.sha256()));

    // A sparse file: refused on its size, so its bytes are never read and
    // need not hash to its name.
    let over = dir.join(Cid::from(Sha256Hash::from([0x42; 32])).to_string());
    std::fs::File::create(&over)
        .and_then(|file| file.set_len(MAX_ANNOUNCEMENT_BYTES as u64 + 1))
        .unwrap();
    match read_cas_store_in(&dir) {
        Err(CasStoreError::TooLarge { path, size, limit }) => {
            assert_eq!(path, over.display().to_string());
            assert_eq!(size, MAX_ANNOUNCEMENT_BYTES as u64 + 1);
            assert_eq!(limit, MAX_ANNOUNCEMENT_BYTES);
        }
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

/// Every store in the shared table loads or is refused by this reader as the
/// table says; the client runs the same table through its reader.
#[test]
fn the_shared_store_cases_load_or_refuse_as_the_table_says() {
    use crate::cas_store_cases::{self, Refusal};
    let cid = |bytes: &[u8]| {
        Cid::from(Sha256Hash::from(<[u8; 32]>::from(Sha256::digest(bytes)))).to_string()
    };
    assert_eq!(cas_store_cases::BOUND, MAX_ANNOUNCEMENT_BYTES as u64);
    assert_eq!(cid(cas_store_cases::OBJECT), cas_store_cases::OBJECT_CID);
    assert_eq!(cid(cas_store_cases::OTHER), cas_store_cases::OTHER_CID);
    assert_eq!(
        cid(&vec![b' '; MAX_ANNOUNCEMENT_BYTES]),
        cas_store_cases::AT_BOUND_CID
    );
    let cases = cas_store_cases::cases();
    cas_store_cases::assert_only_the_missing_directory_differs(&cases);
    for (i, case) in cases.iter().enumerate() {
        let root = TempRoot::new(&format!("shared-store-case-{i}"));
        std::fs::create_dir_all(&root.0).expect("the scratch root is creatable");
        let store = (case.build)(&root.0);
        let got = read_cas_store_in(&store)
            .map(|store| {
                store
                    .objects
                    .into_iter()
                    .map(|(hash, bytes)| (Cid::from(hash).to_string(), bytes))
                    .collect()
            })
            .map_err(|e| {
                // No wildcard arm: a new variant does not compile until the
                // shared table has a kind for it.
                let kind = match &e {
                    CasStoreError::FileName { .. } => Refusal::FileName,
                    CasStoreError::HashMismatch { .. } => Refusal::HashMismatch,
                    CasStoreError::NotAFile { .. } => Refusal::NotAFile,
                    CasStoreError::TooLarge { .. } => Refusal::TooLarge,
                    CasStoreError::Unreadable { .. } => Refusal::Unreadable,
                };
                (kind, e.to_string())
            });
        cas_store_cases::check(case, case.core, &store, got);
    }
}

/// The panicking reader names the directory, says a failure is a bug, and
/// gives the command that re-creates the store.
#[test]
fn a_cas_store_that_does_not_load_panics_naming_the_rerun() {
    let root = TempRoot::new("cas-panic");
    let corpus = Corpus {
        sets: root.0.join("sets"),
        chain: root.0.join("chain"),
        cas: root.0.join("cas"),
    };
    for (network, command) in [
        (
            "regtest",
            "cargo run -p chain-capture -- cas-import --network regtest --blocks <dir>",
        ),
        (
            "signet",
            "cargo run -p chain-capture -- cas-fetch --network signet --gateway <url>",
        ),
    ] {
        let dir = corpus.cas.join(network);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notes"), "a stray file").unwrap();
        let payload = std::panic::catch_unwind(|| read_cas_store(&corpus, network))
            .expect_err("a store that does not load panics");
        let message = panic_message(payload);
        assert!(
            message.contains(&dir.display().to_string())
                && message.contains("the file name is not a CID in its base32 text")
                && message.contains("a failure is a bug")
                && message.contains(command)
                && message.contains("RUNBOOK.md, Part 0"),
            "{message}"
        );
    }
}

/// A store answers only the requested hashes it holds, records every
/// requested hash, and records the ones it lacks.
#[test]
fn a_cas_store_answers_only_requested_hashes_it_holds() {
    let store = read_cas_store(&Corpus::test_suite(), "regtest");
    let mut held: Vec<Sha256Hash> = store.hashes().into_iter().collect();
    held.sort_by_key(|hash| *hash.as_bytes());
    let (asked, unasked) = (held[0], held[1]);
    let absent = Sha256Hash::from([0x42; 32]);

    let answer = store.answer(&[asked, absent]);
    assert_eq!(answer.len(), 1, "only the held requested hash is answered");
    let bytes = answer.get(&asked).expect("the held hash is answered");
    assert_eq!(Sha256::digest(bytes).as_slice(), asked.as_bytes());
    assert!(
        !answer.contains_key(&unasked),
        "a hash nobody asked for is never answered"
    );
    assert_eq!(store.requested(), HashSet::from([asked, absent]));
    assert_eq!(store.missing(), HashSet::from([absent]));

    // A later round adds to both records.
    assert_eq!(store.answer(&[unasked]).len(), 1);
    assert_eq!(store.requested(), HashSet::from([asked, absent, unasked]));
    assert_eq!(store.missing(), HashSet::from([absent]));
}

/// Each refusal keeps its message as its `Display`: one lowercase line with
/// no trailing period, the cause left to `source()`.
#[test]
fn every_cas_store_error_keeps_its_message() {
    let path = || "fixtures/cas/regtest/x".to_string();
    let cases = [
        (
            CasStoreError::FileName {
                path: path(),
                source: CidParseError::Empty,
            },
            "fixtures/cas/regtest/x: the file name is not a CID in its base32 text",
        ),
        (
            CasStoreError::HashMismatch { path: path() },
            "fixtures/cas/regtest/x: the file's SHA-256 is not the digest its name carries",
        ),
        (
            CasStoreError::NotAFile { path: path() },
            "fixtures/cas/regtest/x: a content store holds only files named by CID",
        ),
        (
            CasStoreError::TooLarge {
                path: path(),
                size: 4_194_305,
                limit: 4_194_304,
            },
            "fixtures/cas/regtest/x: the file is 4194305 bytes, over the 4194304-byte bound on \
             stored content",
        ),
        (
            CasStoreError::Unreadable {
                path: path(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            },
            "cannot read the content store at fixtures/cas/regtest/x",
        ),
    ];
    let mut sampled = BTreeSet::new();
    for (error, expected) in &cases {
        // No wildcard arm: a new variant does not compile until it has a
        // sample here.
        let (variant, has_source) = match error {
            CasStoreError::FileName { .. } => (0, true),
            CasStoreError::HashMismatch { .. } => (1, false),
            CasStoreError::NotAFile { .. } => (2, false),
            CasStoreError::Unreadable { .. } => (3, true),
            CasStoreError::TooLarge { .. } => (4, false),
        };
        sampled.insert(variant);
        let rendered = error.to_string();
        assert_eq!(rendered, *expected);
        assert!(
            !rendered.contains('\n') && !rendered.ends_with('.'),
            "{rendered}"
        );
        assert_eq!(
            std::error::Error::source(error).is_some(),
            has_source,
            "{rendered}"
        );
    }
    assert_eq!(
        sampled,
        BTreeSet::from([0, 1, 2, 3, 4]),
        "one sample per variant"
    );
}
