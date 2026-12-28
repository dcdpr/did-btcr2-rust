//! Good and bad content stores, one table for both readers of a directory
//! of files named by CID: the core harness's `read_cas_store_in`
//! (`tests/vectors/cas_store.rs`) and the client's `DirectoryContentSource::open`
//! (`crates/did-btcr2-client/src/content.rs`, which includes this file by
//! path). Each reader runs every case and must load or refuse it as the
//! table says, with the same refusal kind and message. Standard library
//! only, so the client can include it; the CID names and the size bound
//! are literals that each runner checks against its own crate.
#![cfg(test)]

use std::path::{Path, PathBuf};

/// The bound on stored content, in bytes; each runner checks it equals its
/// crate's `MAX_ANNOUNCEMENT_BYTES`.
pub(crate) const BOUND: u64 = 4_194_304;

/// An object the stores hold.
pub(crate) const OBJECT: &[u8] = b"{\"a\":1}\n";

/// The CID of [`OBJECT`] in its canonical text.
pub(crate) const OBJECT_CID: &str = "bafkreihdizbsainqif4vddmwctzvmdgnoe2uutxbaho4xcj5nfm2tvrqdq";

/// A second object, different from [`OBJECT`].
pub(crate) const OTHER: &[u8] = b"{\"b\":2}\n";

/// The CID of [`OTHER`] in its canonical text.
pub(crate) const OTHER_CID: &str = "bafkreidfdnlwrxrffkpu2iedarwyh6a4ge3jx23t2fcbcsjledvi7up46u";

/// The CID of [`BOUND`] bytes of `b' '`, a file exactly at the bound.
pub(crate) const AT_BOUND_CID: &str = "bafkreifxuzbu2sl22obzn5zr6alcgsloklhpvcaghpfybs4afqucpqy7ri";

/// [`OBJECT_CID`] upper-cased, prefix included: not the canonical text.
const OBJECT_CID_UPPER: &str = "BAFKREIHDIZBSAINQIF4VDDMWCTZVMDGNOE2UUTXBAHO4XCJ5NFM2TVRQDQ";

/// [`OBJECT_CID`] with its prefix kept and its body upper-cased: not the
/// canonical text either.
const OBJECT_CID_BODY_UPPER: &str = "bAFKREIHDIZBSAINQIF4VDDMWCTZVMDGNOE2UUTXBAHO4XCJ5NFM2TVRQDQ";

/// The name of the one case whose outcome differs per reader.
pub(crate) const MISSING_DIRECTORY: &str = "a missing directory";

/// Why a reader refuses a store, one kind per variant of each reader's error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A file name that is not a CID in its canonical text.
    FileName,
    /// A file whose bytes do not hash to the digest its name carries.
    HashMismatch,
    /// An entry that is not a regular file.
    NotAFile,
    /// A file over [`BOUND`].
    TooLarge,
    /// A path that could not be read.
    Unreadable,
}

/// What a reader does with a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The store loads exactly these objects, each holding the bytes
    /// [`content_of`] gives for its CID.
    Loads {
        /// The CIDs loaded, in canonical text.
        objects: &'static [&'static str],
    },
    /// The store is refused.
    Refused {
        /// The kind of refusal.
        kind: Refusal,
        /// The entry at fault, relative to the store directory; `None` is the
        /// store directory itself.
        at: Option<&'static str>,
        /// The reader's message, `{path}` standing for the faulty path as
        /// `Path::display` renders it.
        message: &'static str,
    },
}

/// One store and what each reader does with it.
pub(crate) struct Case {
    /// What the store is.
    pub(crate) name: &'static str,
    /// Builds the store under an existing empty scratch directory and returns
    /// the directory to open.
    pub(crate) build: fn(&Path) -> PathBuf,
    /// The core harness reader's outcome.
    pub(crate) core: Outcome,
    /// The client reader's outcome.
    pub(crate) client: Outcome,
}

/// The message refusing a file name that is not a CID.
const FILE_NAME: &str = "{path}: the file name is not a CID in its base32 text";

/// The message refusing a file whose bytes do not hash to its name.
const HASH_MISMATCH: &str = "{path}: the file's SHA-256 is not the digest its name carries";

/// The message refusing an entry that is not a regular file.
const NOT_A_FILE: &str = "{path}: a content store holds only files named by CID";

/// The message refusing a file one byte over the bound.
const TOO_LARGE: &str =
    "{path}: the file is 4194305 bytes, over the 4194304-byte bound on stored content";

/// The message refusing a path that could not be read.
const UNREADABLE: &str = "cannot read the content store at {path}";

/// `root/store`, created.
fn store_in(root: &Path) -> PathBuf {
    let store = root.join("store");
    std::fs::create_dir(&store).expect("the store directory is creatable");
    store
}

/// Write `bytes` under `name` in `store`.
fn put(store: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(store.join(name), bytes).expect("the store file is writable");
}

/// A refusal outcome.
const fn refused(kind: Refusal, at: Option<&'static str>, message: &'static str) -> Outcome {
    Outcome::Refused { kind, at, message }
}

/// Every case, in the order the readers run them.
pub(crate) fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    cases.push(Case {
        name: "a well-formed store loads",
        build: |root| {
            let store = store_in(root);
            put(&store, OBJECT_CID, OBJECT);
            put(&store, OTHER_CID, OTHER);
            store
        },
        core: Outcome::Loads {
            objects: &[OBJECT_CID, OTHER_CID],
        },
        client: Outcome::Loads {
            objects: &[OBJECT_CID, OTHER_CID],
        },
    });
    cases.push(Case {
        name: "bytes that do not hash to the name's digest",
        build: |root| {
            let store = store_in(root);
            put(&store, OBJECT_CID, OTHER);
            store
        },
        core: refused(Refusal::HashMismatch, Some(OBJECT_CID), HASH_MISMATCH),
        client: refused(Refusal::HashMismatch, Some(OBJECT_CID), HASH_MISMATCH),
    });
    cases.push(Case {
        name: "a name that is not a CID",
        build: |root| {
            let store = store_in(root);
            put(&store, "README", OBJECT);
            store
        },
        core: refused(Refusal::FileName, Some("README"), FILE_NAME),
        client: refused(Refusal::FileName, Some("README"), FILE_NAME),
    });
    cases.push(Case {
        name: "an upper-cased CID name",
        build: |root| {
            let store = store_in(root);
            put(&store, OBJECT_CID_UPPER, OBJECT);
            store
        },
        core: refused(Refusal::FileName, Some(OBJECT_CID_UPPER), FILE_NAME),
        client: refused(Refusal::FileName, Some(OBJECT_CID_UPPER), FILE_NAME),
    });
    cases.push(Case {
        name: "a CID name whose body is upper-cased",
        build: |root| {
            let store = store_in(root);
            put(&store, OBJECT_CID_BODY_UPPER, OBJECT);
            store
        },
        core: refused(Refusal::FileName, Some(OBJECT_CID_BODY_UPPER), FILE_NAME),
        client: refused(Refusal::FileName, Some(OBJECT_CID_BODY_UPPER), FILE_NAME),
    });
    cases.push(Case {
        name: "a file over the size bound",
        build: |root| {
            let store = store_in(root);
            // Sparse: the size is set and nothing is written.
            std::fs::File::create(store.join(OBJECT_CID))
                .and_then(|file| file.set_len(BOUND + 1))
                .expect("the oversized file is creatable");
            store
        },
        core: refused(Refusal::TooLarge, Some(OBJECT_CID), TOO_LARGE),
        client: refused(Refusal::TooLarge, Some(OBJECT_CID), TOO_LARGE),
    });
    cases.push(Case {
        name: "a file at the size bound loads",
        build: |root| {
            let store = store_in(root);
            put(&store, AT_BOUND_CID, &vec![b' '; BOUND as usize]);
            store
        },
        core: Outcome::Loads {
            objects: &[AT_BOUND_CID],
        },
        client: Outcome::Loads {
            objects: &[AT_BOUND_CID],
        },
    });
    cases.push(Case {
        name: "a subdirectory",
        build: |root| {
            let store = store_in(root);
            std::fs::create_dir(store.join("sub")).expect("the subdirectory is creatable");
            store
        },
        core: refused(Refusal::NotAFile, Some("sub"), NOT_A_FILE),
        client: refused(Refusal::NotAFile, Some("sub"), NOT_A_FILE),
    });
    #[cfg(unix)]
    cases.push(Case {
        name: "a symbolic link",
        build: |root| {
            let outside = root.join("target");
            std::fs::create_dir(&outside).expect("the link target's directory is creatable");
            let target = outside.join(OBJECT_CID);
            std::fs::write(&target, OBJECT).expect("the link target is writable");
            let store = store_in(root);
            std::os::unix::fs::symlink(&target, store.join(OBJECT_CID))
                .expect("the symbolic link is creatable");
            store
        },
        core: refused(Refusal::NotAFile, Some(OBJECT_CID), NOT_A_FILE),
        client: refused(Refusal::NotAFile, Some(OBJECT_CID), NOT_A_FILE),
    });
    // Linux only, not every unix: macOS APFS refuses a file name that is not
    // UTF-8. The readers parse the name lossily, and `Path::display` renders
    // the byte as U+FFFD, so the expected path text matches.
    #[cfg(target_os = "linux")]
    cases.push(Case {
        name: "a name that is not UTF-8",
        build: |root| {
            use std::os::unix::ffi::OsStrExt as _;
            let store = store_in(root);
            std::fs::write(store.join(std::ffi::OsStr::from_bytes(b"b\xff")), OBJECT)
                .expect("a file name that is not UTF-8 is creatable on Linux");
            store
        },
        core: refused(Refusal::FileName, Some("b\u{FFFD}"), FILE_NAME),
        client: refused(Refusal::FileName, Some("b\u{FFFD}"), FILE_NAME),
    });
    cases.push(Case {
        name: "a dot entry is skipped",
        build: |root| {
            let store = store_in(root);
            put(&store, OBJECT_CID, OBJECT);
            put(&store, ".DS_Store", b"junk");
            store
        },
        core: Outcome::Loads {
            objects: &[OBJECT_CID],
        },
        client: Outcome::Loads {
            objects: &[OBJECT_CID],
        },
    });
    cases.push(Case {
        name: "the first bad file in name order is refused",
        build: |root| {
            let store = store_in(root);
            for name in ["README", "NOTES", "TODO"] {
                put(&store, name, OBJECT);
            }
            store
        },
        core: refused(Refusal::FileName, Some("NOTES"), FILE_NAME),
        client: refused(Refusal::FileName, Some("NOTES"), FILE_NAME),
    });
    cases.push(Case {
        name: "a store path that is a file",
        build: |root| {
            let store = root.join("store");
            std::fs::write(&store, OBJECT).expect("the store path is writable as a file");
            store
        },
        core: refused(Refusal::Unreadable, None, UNREADABLE),
        client: refused(Refusal::Unreadable, None, UNREADABLE),
    });
    cases.push(Case {
        name: MISSING_DIRECTORY,
        build: |root| root.join("absent"),
        core: Outcome::Loads { objects: &[] },
        client: refused(Refusal::Unreadable, None, UNREADABLE),
    });
    cases
}

/// The bytes the table's stores hold under `cid`.
pub(crate) fn content_of(cid: &str) -> Vec<u8> {
    match cid {
        OBJECT_CID => OBJECT.to_vec(),
        OTHER_CID => OTHER.to_vec(),
        AT_BOUND_CID => vec![b' '; BOUND as usize],
        _ => panic!("no store in the table holds {cid}"),
    }
}

/// What a reader loaded from a store, or why it refused it. A load is each
/// object's CID, in canonical text, with its bytes.
pub(crate) type Got = Result<Vec<(String, Vec<u8>)>, (Refusal, String)>;

/// Assert that a reader's result on `case`'s store, opened at `store`, is
/// `expected`: exactly the objects loaded, by CID, each with its bytes, or
/// the refusal kind and its rendered message.
pub(crate) fn check(case: &Case, expected: Outcome, store: &Path, got: Got) {
    // A load is shown by its CIDs and sizes: the at-bound object is 4 MiB.
    let shown = |got: &Got| match got {
        Ok(loaded) => format!(
            "Ok({:?})",
            loaded
                .iter()
                .map(|(cid, bytes)| (cid.as_str(), bytes.len()))
                .collect::<Vec<_>>()
        ),
        Err(refusal) => format!("Err({refusal:?})"),
    };
    match expected {
        Outcome::Loads { objects } => {
            let Ok(loaded) = &got else {
                panic!("{}: expected {objects:?}, got {}", case.name, shown(&got));
            };
            let mut want = objects.to_vec();
            want.sort_unstable();
            let mut cids: Vec<&str> = loaded.iter().map(|(cid, _)| cid.as_str()).collect();
            cids.sort_unstable();
            assert_eq!(cids, want, "{}: got {}", case.name, shown(&got));
            for (cid, bytes) in loaded {
                assert!(
                    *bytes == content_of(cid),
                    "{}: {cid} holds {} bytes that are not its file's",
                    case.name,
                    bytes.len()
                );
            }
        }
        Outcome::Refused { kind, at, message } => {
            let path = at
                .map_or_else(|| store.to_path_buf(), |name| store.join(name))
                .display()
                .to_string();
            let want = (kind, message.replace("{path}", &path));
            match &got {
                Err(refusal) => {
                    assert_eq!(refusal, &want, "{}: expected Err({want:?})", case.name)
                }
                Ok(_) => panic!("{}: expected Err({want:?}), got {}", case.name, shown(&got)),
            }
        }
    }
}

/// Assert that both readers are expected to do the same with every store but
/// the missing directory, and something different with that one.
pub(crate) fn assert_only_the_missing_directory_differs(cases: &[Case]) {
    let missing = cases
        .iter()
        .filter(|case| case.name == MISSING_DIRECTORY)
        .count();
    assert_eq!(missing, 1, "exactly one case is {MISSING_DIRECTORY:?}");
    for case in cases {
        if case.name == MISSING_DIRECTORY {
            assert_ne!(
                case.core, case.client,
                "{}: the readers differ here",
                case.name
            );
        } else {
            assert_eq!(
                case.core, case.client,
                "{}: the readers agree here",
                case.name
            );
        }
    }
}

/// The upper-cased name literals are the transformations of [`OBJECT_CID`].
#[test]
fn the_upper_cased_names_are_the_object_cid_upper_cased() {
    assert_eq!(OBJECT_CID_UPPER, OBJECT_CID.to_uppercase());
    assert_eq!(
        OBJECT_CID_BODY_UPPER,
        format!("b{}", OBJECT_CID[1..].to_uppercase())
    );
}

/// Every load row fails a load that differs from it: one more object, an
/// object under another CID (the count unchanged), an object with other
/// bytes, or a refusal. So a reader that loads the right number of objects
/// under the wrong names, or keeps the wrong file's bytes, fails the row.
#[test]
fn every_load_row_fails_a_load_that_differs_from_it() {
    let store = Path::new("store");
    let fails = |case: &Case, expected: Outcome, got: Got| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check(case, expected, store, got)
        }))
        .is_err()
    };
    let mut rows = 0;
    for case in cases() {
        for expected in [case.core, case.client] {
            let Outcome::Loads { objects } = expected else {
                continue;
            };
            rows += 1;
            let spare = [OBJECT_CID, OTHER_CID, AT_BOUND_CID]
                .into_iter()
                .find(|cid| !objects.contains(cid))
                .expect("no row loads every known object");
            let exact: Vec<(String, Vec<u8>)> = objects
                .iter()
                .map(|cid| (cid.to_string(), content_of(cid)))
                .collect();
            check(&case, expected, store, Ok(exact.clone()));
            let mut extra = exact.clone();
            extra.push((spare.to_string(), content_of(spare)));
            assert!(fails(&case, expected, Ok(extra)), "{}: extra", case.name);
            for i in 0..exact.len() {
                let mut renamed = exact.clone();
                renamed[i].0 = spare.to_string();
                assert!(
                    fails(&case, expected, Ok(renamed)),
                    "{}: renamed",
                    case.name
                );
                let mut altered = exact.clone();
                altered[i].1.pop();
                assert!(
                    fails(&case, expected, Ok(altered)),
                    "{}: altered",
                    case.name
                );
            }
            let refused = Err((Refusal::Unreadable, String::new()));
            assert!(fails(&case, expected, refused), "{}: refused", case.name);
        }
    }
    // Two readers over the three stores that load, plus the core's missing
    // directory.
    assert_eq!(rows, 7);
}
