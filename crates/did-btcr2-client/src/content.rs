//! The content-source seam.
//!
//! [`ContentSource`] fetches content by its IPFS CID: the genesis documents
//! and signed updates the resolver asks for when the sidecar lacks them
//! (did-btcr2/src/update-data-distribution.md:47-61, :84-108). The client
//! builds each CID from the SHA-256 hash the resolver requested and hands the
//! bytes back unjudged; the core checks every answered byte. An in-process
//! store implementing the trait is injected for offline tests. A client built
//! without a source has [`NoContentSource`] and answers every content request
//! not available. [`IpfsGateway`](crate::IpfsGateway) is the production
//! source: it fetches raw blocks by CID from an IPFS gateway.
//! [`DirectoryContentSource`] serves a fixture tree of files named by CID,
//! each verified against its name when the directory is opened.

use std::collections::HashMap;
use std::path::Path;

use did_btcr2::cid::Cid;
use did_btcr2::limits::MAX_ANNOUNCEMENT_BYTES;
use sha2::{Digest as _, Sha256};

use crate::error::{ContentSourceError, DirectoryStoreError};

/// Fetches content from content-addressed storage by its CID.
///
/// The client asks for each hash of a content round once, in the round's
/// order; the source neither checks nor parses what it returns.
pub trait ContentSource {
    /// Fetch the content stored under `cid`.
    ///
    /// - `Ok(Some(bytes))`: the bytes stored under `cid`, returned as stored.
    /// - `Ok(None)`: the source does not hold them, so the resolver treats the
    ///   content as not available and raises the specification's error for
    ///   it.
    /// - `Err` from [`ContentSourceError::too_large`]: the source holds the
    ///   content but it is longer than the most the source reads. The store
    ///   answered, so the client fails the resolve as
    ///   `RESOURCE_LIMIT_EXCEEDED`, whose detail names that bound. (Bytes
    ///   returned as `Ok(Some)` longer than the client's own per-object bound
    ///   fail the same way.)
    /// - Any other `Err`: the source failed (unreachable, timed out, or
    ///   answered with neither content nor its absence), and the resolve fails as
    ///   [`Error::ContentSource`](crate::Error::ContentSource), with that
    ///   error as its source and no specification code. The specification
    ///   forbids `NOT_FOUND`, `MISSING_GENESIS_DOCUMENT` and
    ///   `MISSING_UPDATE_DATA` for data a resolver
    ///   could not look for because a service was unreachable (errors.md:16,
    ///   did-btcr2#393), so the client keeps those for content the source says
    ///   it does not hold. The HTTP binding conveys this failure as
    ///   `INTERNAL_ERROR`.
    fn fetch(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError>;
}

/// The content source of a client that has none. It has no values, so such a
/// client never fetches content and never spends its request budget on it.
#[derive(Debug)]
pub enum NoContentSource {}

impl ContentSource for NoContentSource {
    fn fetch(&self, _cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
        match *self {}
    }
}

/// Content held in a directory of files, each named by the CID of its bytes
/// (`b` and lowercase base32, the [`Cid`] `Display` form) and holding them
/// exactly, with no extension.
///
/// [`fetch`](ContentSource::fetch) answers the bytes of a held CID as stored,
/// and `Ok(None)` for any other: content the directory lacks is not
/// available. It never fails once the directory is open.
#[derive(Clone, Debug)]
pub struct DirectoryContentSource {
    objects: HashMap<Cid, Vec<u8>>,
}

impl DirectoryContentSource {
    /// Read every file in `dir` and check it against its name.
    ///
    /// Eager on purpose: a corrupted or misnamed object fails here, naming the
    /// file, before any resolve. Entries are read in file-name order, so the
    /// first refusal is reproducible; an entry whose name starts with `.` is
    /// skipped. Symbolic links are not followed. Refused, as a
    /// [`DirectoryStoreError`]:
    /// - a directory, entry or file that cannot be read, a `dir` that does not
    ///   exist included ([`Unreadable`](DirectoryStoreError::Unreadable)): a
    ///   caller that may face a network with no store decides whether to open
    ///   one at all;
    /// - an entry that is not a regular file, such as a subdirectory or a
    ///   symbolic link, whatever it points to
    ///   ([`NotAFile`](DirectoryStoreError::NotAFile));
    /// - a file larger than [`MAX_ANNOUNCEMENT_BYTES`], the largest content
    ///   the resolver reads, refused before it is read
    ///   ([`TooLarge`](DirectoryStoreError::TooLarge));
    /// - a name that is not a CID in its canonical text
    ///   ([`FileName`](DirectoryStoreError::FileName));
    /// - bytes whose SHA-256 is not the digest the name carries
    ///   ([`HashMismatch`](DirectoryStoreError::HashMismatch)).
    ///
    /// The core's test-vector harness reads the same `fixtures/cas/` tree with
    /// a twin of this reader (`read_cas_store_in` in the core's
    /// `tests/vectors/cas_store.rs`), because the core cannot depend on this crate.
    /// The two share these rules and messages; only a missing directory
    /// differs (an empty store there). A rule changed in one belongs in the
    /// other. Two tests keep them in step: both readers run the shared table
    /// of good and bad stores (`src/cas_store_cases.rs` in the core) and must
    /// load or refuse each alike (the same objects by CID with the same bytes,
    /// or the same refusal kind and message; the missing directory is the one
    /// row whose outcome differs), and a test of this crate checks that this
    /// reader loads, for each network, exactly the objects the core lists in
    /// `ALL_CAS_OBJECTS`.
    pub fn open(dir: &Path) -> Result<Self, DirectoryStoreError> {
        let unreadable = |path: &Path| {
            let path = path.display().to_string();
            move |source| DirectoryStoreError::Unreadable { path, source }
        };
        let mut entries = std::fs::read_dir(dir)
            .and_then(|entries| entries.collect::<Result<Vec<_>, _>>())
            .map_err(unreadable(dir))?;
        entries.sort_by_key(std::fs::DirEntry::file_name);

        let mut objects = HashMap::with_capacity(entries.len());
        for entry in entries {
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let path = entry.path();
            let named = || path.display().to_string();
            let metadata = std::fs::symlink_metadata(&path).map_err(unreadable(&path))?;
            if !metadata.is_file() {
                return Err(DirectoryStoreError::NotAFile { path: named() });
            }
            if metadata.len() > MAX_ANNOUNCEMENT_BYTES as u64 {
                return Err(DirectoryStoreError::TooLarge {
                    path: named(),
                    size: metadata.len(),
                    limit: MAX_ANNOUNCEMENT_BYTES,
                });
            }
            // A name that is not UTF-8 is read lossily: the replacement
            // character is not base32, so the parse refuses it.
            let cid = name.to_string_lossy().parse::<Cid>().map_err(|source| {
                DirectoryStoreError::FileName {
                    path: named(),
                    source,
                }
            })?;
            let bytes = std::fs::read(&path).map_err(unreadable(&path))?;
            if Sha256::digest(&bytes).as_slice() != cid.sha256().as_bytes() {
                return Err(DirectoryStoreError::HashMismatch { path: named() });
            }
            objects.insert(cid, bytes);
        }
        Ok(Self { objects })
    }

    /// The number of objects held.
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Whether the directory held no objects.
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// The CIDs of the objects held, in no particular order.
    pub fn cids(&self) -> impl Iterator<Item = &Cid> {
        self.objects.keys()
    }
}

impl ContentSource for DirectoryContentSource {
    fn fetch(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
        Ok(self.objects.get(cid).cloned())
    }
}

/// The table of good and bad content stores both readers of a CID-named
/// directory run: this crate's `DirectoryContentSource::open` and the core's
/// test harness reader.
#[cfg(test)]
#[path = "../../../src/cas_store_cases.rs"]
mod cas_store_cases;

#[cfg(test)]
mod tests {
    use super::*;
    use did_btcr2::cid::CidParseError;
    use did_btcr2::identifier::Sha256Hash;
    use std::error::Error as _;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A scratch directory unique to one test, removed by the test itself.
    fn scratch_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "did-btcr2-client-content-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch directory is creatable");
        dir
    }

    fn cid_of(bytes: &[u8]) -> Cid {
        Cid::from(Sha256Hash::from(<[u8; 32]>::from(Sha256::digest(bytes))))
    }

    /// Bytes that are not text and end with a newline, so a reader that went
    /// through a string or trimmed would change them.
    const OBJECT: &[u8] = b"{\"a\":1}\n\xff\x00\n";

    /// Write `bytes` into `dir` under the canonical text of their CID.
    fn put(dir: &Path, bytes: &[u8]) -> Cid {
        let cid = cid_of(bytes);
        std::fs::write(dir.join(cid.to_string()), bytes).expect("object is writable");
        cid
    }

    fn open_err(dir: &Path) -> DirectoryStoreError {
        DirectoryContentSource::open(dir).expect_err("the store is refused")
    }

    /// A held CID is answered with its bytes exactly as stored; any other CID
    /// is not available.
    #[test]
    fn a_held_object_is_served_as_stored_and_another_is_not_available() {
        let dir = scratch_dir("held");
        let cid = put(&dir, OBJECT);
        let source = DirectoryContentSource::open(&dir).expect("the store opens");
        assert_eq!(source.len(), 1);
        assert!(!source.is_empty());
        assert_eq!(source.cids().collect::<Vec<_>>(), [&cid]);
        assert_eq!(source.fetch(&cid).expect("fetch"), Some(OBJECT.to_vec()));
        assert_eq!(source.fetch(&cid_of(b"other")).expect("fetch"), None);
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// An empty directory is an empty store: every CID is not available.
    #[test]
    fn an_empty_directory_opens_and_holds_nothing() {
        let dir = scratch_dir("empty");
        let source = DirectoryContentSource::open(&dir).expect("the store opens");
        assert!(source.is_empty());
        assert_eq!(source.len(), 0);
        assert_eq!(source.fetch(&cid_of(OBJECT)).expect("fetch"), None);
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// A file named by the upper-cased text of its own CID is refused: it
    /// decodes to the right bytes, but one CID has one file name.
    #[test]
    fn a_file_named_by_an_upper_cased_cid_is_refused_naming_it() {
        let dir = scratch_dir("upper");
        let path = dir.join(cid_of(OBJECT).to_string().to_uppercase());
        std::fs::write(&path, OBJECT).expect("object is writable");
        let err = open_err(&dir);
        let DirectoryStoreError::FileName {
            path: named,
            source,
        } = &err
        else {
            panic!("expected FileName, got {err:?}");
        };
        assert_eq!(named, &path.display().to_string());
        assert_eq!(source, &CidParseError::Prefix { found: 'B' });
        let cause = err.source().expect("the parse refusal is the source");
        assert_eq!(cause.downcast_ref::<CidParseError>(), Some(source));
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// A file named by its CID with the body upper-cased (the prefix kept)
    /// is refused as non-canonical base32.
    #[test]
    fn a_file_named_by_a_non_canonical_cid_body_is_refused() {
        let dir = scratch_dir("body");
        let text = cid_of(OBJECT).to_string();
        let path = dir.join(format!("b{}", text[1..].to_uppercase()));
        std::fs::write(&path, OBJECT).expect("object is writable");
        let err = open_err(&dir);
        assert!(
            matches!(
                &err,
                DirectoryStoreError::FileName { path: named, source: CidParseError::Base32 }
                    if *named == path.display().to_string()
            ),
            "{err:?}"
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// A file whose name is not a CID at all is refused, naming it.
    #[test]
    fn a_file_not_named_by_a_cid_is_refused_naming_it() {
        let dir = scratch_dir("readme");
        put(&dir, OBJECT);
        let path = dir.join("README");
        std::fs::write(&path, "notes").expect("file is writable");
        let err = open_err(&dir);
        assert!(
            matches!(
                &err,
                DirectoryStoreError::FileName { path: named, source: CidParseError::Prefix { found: 'R' } }
                    if *named == path.display().to_string()
            ),
            "{err:?}"
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// A file whose bytes changed after it was named by their CID is refused,
    /// naming it.
    #[test]
    fn a_file_whose_bytes_changed_is_refused_naming_it() {
        let dir = scratch_dir("mismatch");
        let cid = put(&dir, OBJECT);
        let path = dir.join(cid.to_string());
        std::fs::write(&path, b"{\"a\":2}").expect("object is writable");
        let err = open_err(&dir);
        assert!(
            matches!(
                &err,
                DirectoryStoreError::HashMismatch { path: named }
                    if *named == path.display().to_string()
            ),
            "{err:?}"
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// A subdirectory in the store is refused, naming it, even when it is
    /// named by a CID.
    #[test]
    fn a_subdirectory_is_refused_naming_it() {
        let dir = scratch_dir("subdir");
        let path = dir.join(cid_of(OBJECT).to_string());
        std::fs::create_dir(&path).expect("subdirectory is creatable");
        let err = open_err(&dir);
        assert!(
            matches!(
                &err,
                DirectoryStoreError::NotAFile { path: named }
                    if *named == path.display().to_string()
            ),
            "{err:?}"
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// A symbolic link is refused, naming it, even when it is named by the CID
    /// of the bytes of the regular file it points to: links are not followed.
    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_refused_naming_it() {
        let dir = scratch_dir("symlink");
        let elsewhere = scratch_dir("symlink-target");
        let target = elsewhere.join("object");
        std::fs::write(&target, OBJECT).expect("object is writable");
        let link = dir.join(cid_of(OBJECT).to_string());
        std::os::unix::fs::symlink(&target, &link).expect("symlink is creatable");
        let err = open_err(&dir);
        assert!(
            matches!(
                &err,
                DirectoryStoreError::NotAFile { path: named }
                    if *named == link.display().to_string()
            ),
            "{err:?}"
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
        std::fs::remove_dir_all(&elsewhere).expect("scratch directory is removable");
    }

    /// A file over the bound is refused unread, naming it and its size; a file
    /// exactly at the bound is served.
    #[test]
    fn a_file_over_the_content_bound_is_refused_and_one_at_it_is_served() {
        let dir = scratch_dir("bound");
        let at_bound = vec![b' '; MAX_ANNOUNCEMENT_BYTES];
        let held = put(&dir, &at_bound);
        let source = DirectoryContentSource::open(&dir).expect("a file at the bound opens");
        assert_eq!(source.fetch(&held).expect("fetch"), Some(at_bound));

        // A sparse file: refused on its size, so its bytes are never read
        // and need not hash to its name.
        let path = dir.join(cid_of(b"over").to_string());
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(MAX_ANNOUNCEMENT_BYTES as u64 + 1))
            .expect("the oversized file is creatable");
        let err = open_err(&dir);
        assert!(
            matches!(
                &err,
                DirectoryStoreError::TooLarge { path: named, size, limit }
                    if *named == path.display().to_string()
                        && *size == MAX_ANNOUNCEMENT_BYTES as u64 + 1
                        && *limit == MAX_ANNOUNCEMENT_BYTES
            ),
            "{err:?}"
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// Entries whose names start with `.`, files or directories, are skipped.
    #[test]
    fn a_dot_entry_is_skipped() {
        let dir = scratch_dir("dot");
        let cid = put(&dir, OBJECT);
        std::fs::write(dir.join(".gitkeep"), "").expect("file is writable");
        std::fs::create_dir(dir.join(".hidden")).expect("subdirectory is creatable");
        let source = DirectoryContentSource::open(&dir).expect("the store opens");
        assert_eq!(source.cids().collect::<Vec<_>>(), [&cid]);
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// With more than one bad entry, the first in file-name order is named,
    /// whatever order the file system lists them in.
    #[test]
    fn the_first_bad_entry_in_name_order_is_named() {
        let dir = scratch_dir("order");
        for name in ["README", "NOTES", "TODO"] {
            std::fs::write(dir.join(name), "x").expect("file is writable");
        }
        let err = open_err(&dir);
        assert!(
            matches!(
                &err,
                DirectoryStoreError::FileName { path, .. }
                    if *path == dir.join("NOTES").display().to_string()
            ),
            "{err:?}"
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    /// Every store in the shared table loads or is refused by this reader as
    /// the table says; the core runs the same table through its twin reader.
    #[test]
    fn the_shared_store_cases_load_or_refuse_as_the_table_says() {
        use super::cas_store_cases::{self, Refusal};
        let cid = |bytes: &[u8]| cid_of(bytes).to_string();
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
            let root = scratch_dir(&format!("shared-case-{i}"));
            let store = (case.build)(&root);
            let got = DirectoryContentSource::open(&store)
                .map(|source| {
                    source
                        .objects
                        .into_iter()
                        .map(|(cid, bytes)| (cid.to_string(), bytes))
                        .collect()
                })
                .map_err(|e| {
                    // No wildcard arm: a new variant does not compile until
                    // the shared table has a kind for it.
                    let kind = match &e {
                        DirectoryStoreError::FileName { .. } => Refusal::FileName,
                        DirectoryStoreError::HashMismatch { .. } => Refusal::HashMismatch,
                        DirectoryStoreError::NotAFile { .. } => Refusal::NotAFile,
                        DirectoryStoreError::TooLarge { .. } => Refusal::TooLarge,
                        DirectoryStoreError::Unreadable { .. } => Refusal::Unreadable,
                    };
                    (kind, e.to_string())
                });
            cas_store_cases::check(case, case.client, &store, got);
            std::fs::remove_dir_all(&root).expect("scratch directory is removable");
        }
    }

    /// The committed CAS objects, read by this reader, are exactly the ones
    /// the core lists in `ALL_CAS_OBJECTS` for its twin reader. The core's
    /// list is test-only and crate-private, so it is read from the source. A
    /// rule changed in only one reader, or an object one of them refuses,
    /// fails here or in the core's own check of the same tree.
    #[test]
    fn the_committed_cas_stores_hold_exactly_the_objects_the_core_lists() {
        const CORE: &str = include_str!("../../../tests/vectors/cas_store.rs");
        let header = "pub(crate) const ALL_CAS_OBJECTS: &[&str] = &[";
        let start = CORE
            .find(header)
            .expect("the core declares ALL_CAS_OBJECTS")
            + header.len();
        let body = &CORE[start..start + CORE[start..].find("];").expect("the list ends")];
        let mut listed: std::collections::BTreeMap<&str, Vec<Cid>> = Default::default();
        for entry in body.split('"').skip(1).step_by(2) {
            let (network, cid) = entry.split_once('/').expect("network/cid");
            let cid = cid.parse::<Cid>().expect("a listed CID parses");
            listed.entry(network).or_default().push(cid);
        }
        assert_eq!(
            listed.keys().copied().collect::<Vec<_>>(),
            ["mutinynet", "regtest", "signet", "testnet4"],
            "the core lists the four networks"
        );

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/cas");
        let mut on_disk: Vec<String> = std::fs::read_dir(&root)
            .expect("fixtures/cas is readable")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| !name.starts_with('.'))
            .collect();
        on_disk.sort();
        assert_eq!(on_disk, listed.keys().copied().collect::<Vec<_>>());

        for (network, mut expected) in listed {
            let source = DirectoryContentSource::open(&root.join(network))
                .unwrap_or_else(|e| panic!("{network}: the committed store opens: {e}"));
            let mut held: Vec<Cid> = source.cids().copied().collect();
            let by_text = |cid: &Cid| cid.to_string();
            held.sort_by_key(by_text);
            expected.sort_by_key(by_text);
            assert_eq!(held, expected, "{network}");
        }
    }

    /// A directory that does not exist is unreadable, as `read_dir` reports
    /// it, not an empty store: a caller that may have no store decides
    /// whether to open one.
    #[test]
    fn a_missing_store_directory_is_unreadable() {
        let dir = scratch_dir("missing");
        let missing = dir.join("never-created");
        let err = open_err(&missing);
        let DirectoryStoreError::Unreadable { path, source } = &err else {
            panic!("expected Unreadable, got {err:?}");
        };
        assert_eq!(path, &missing.display().to_string());
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        let cause = err.source().expect("the I/O error is the source");
        assert_eq!(
            cause
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::NotFound)
        );
        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }
}
