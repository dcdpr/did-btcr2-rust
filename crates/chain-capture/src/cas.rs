//! The CAS fixture store: `fixtures/cas/<network>/<cid>`.
//!
//! Each file holds one object's exact bytes, with no extension; its name is the
//! object's CIDv1 in multibase base32 (`b…`, [`Cid`]'s `Display`). The bytes are
//! never re-serialized: the resolver compares the SHA-256 of the content it is
//! handed with the hash it asked for (did-btcr2/src/update-data-distribution.md:54),
//! so a fixture holds what a content-addressed store serves, byte for byte.
//!
//! Which objects belong there is derived from the test-suite sets alone
//! ([`needed_objects`]): the CAS genesis documents, the updates no sidecar
//! carries and the CAS Announcements no sidecar carries. Two commands fill the
//! store, sharing that derivation and one writer ([`write_object`]):
//!
//! - `cas-import` ([`import_blocks`]) reads a flat directory of raw blocks, such
//!   as the regtest Kubo blockstore after `unzip -j`, hashes every file and keeps
//!   the needed ones;
//! - `cas-fetch` ([`fetch_objects`]) asks an IPFS gateway the operator names for
//!   each needed CID, through the client's gateway source. No gateway is built
//!   in.
//!
//! Every object is checked by role before it is written ([`check_object`]): its
//! raw SHA-256 must be the CID's digest, its size within the bound the resolver
//! applies, and its raw bytes must be its canonical (JCS) form, judged with the
//! core's own parsers. The resolver judges an update and an announcement by
//! their JSON Document Hash and a genesis document by the DID it mints
//! (did-btcr2/src/operations/resolve.md:87), so an object that passed the raw
//! check but not this one would put a fixture in the tree that no resolve can
//! use, and the capture refuses it naming its CID.

use crate::targets::{self, SUITE_NETWORK_DIRS, TargetError};
use did_btcr2::beacon::BeaconType;
use did_btcr2::cid::Cid;
use did_btcr2::document::{InitialDocument, IntermediateDocument};
use did_btcr2::error::Btcr2Error;
use did_btcr2::identifier::{Did, IdType, Network, Sha256Hash};
use did_btcr2::limits::{MAX_ANNOUNCEMENT_BYTES, MAX_DOCUMENT_BYTES};
use did_btcr2::{CasAnnouncement, CasAnnouncementError, SmtProof, Update};
use did_btcr2_client::{
    BtcTransport, GatewayFetchError, GatewayUrlError, IpfsGateway, TransportError,
};
use error_iter::ErrorIter as _;
use onlyerror::Error;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

/// The repository's CAS fixture store, `did-btcr2-rust/fixtures/cas`.
///
/// Derived from the crate manifest directory, so it does not depend on the
/// directory the tool runs from.
pub fn cas_root() -> PathBuf {
    PathBuf::from(format!("{}/../../fixtures/cas", env!("CARGO_MANIFEST_DIR")))
}

/// What a needed object is to the resolver, which decides how it is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// The genesis document of an external (`x1`) DID that no sidecar carries.
    Genesis {
        /// The DID the document must mint.
        did: String,
    },
    /// A BTCR2 Signed Update.
    Update,
    /// A CAS Announcement.
    Announcement,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Genesis { .. } => "genesis document",
            Self::Update => "update",
            Self::Announcement => "CAS Announcement",
        })
    }
}

impl Role {
    /// The size bound the resolver applies to content in this role: an
    /// announcement may be as large as [`MAX_ANNOUNCEMENT_BYTES`], a document
    /// or an update [`MAX_DOCUMENT_BYTES`].
    fn byte_limit(&self) -> usize {
        match self {
            Self::Announcement => MAX_ANNOUNCEMENT_BYTES,
            Self::Genesis { .. } | Self::Update => MAX_DOCUMENT_BYTES,
        }
    }
}

/// One object the test-suite sets of a network need from CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeededObject {
    /// The object's CID.
    pub cid: Cid,
    /// What the object is to the resolver.
    pub role: Role,
    /// The sets that need it, as vector ids (`<network>/<k1|x1>/<id>`, the form
    /// `--vector` takes), sorted.
    pub users: Vec<String>,
    /// Announcements only: for each DID of a set that uses the announcement,
    /// the JSON Document Hash of the update that set signals through it. The
    /// announcement's entry for that DID must be this hash.
    pub update_for: BTreeMap<String, Sha256Hash>,
}

/// What [`write_object`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The object was not in the store and now is.
    Written,
    /// The store already held these exact bytes under the CID.
    Unchanged,
}

/// Why a file of a block directory was not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// A directory, a symbolic link or another entry that is not a regular file.
    NotAFile,
    /// Larger than any CAS object the resolver accepts; left unread.
    OverBound,
    /// No set needs the content.
    NotNeeded,
    /// An earlier file, in name order, holds the same bytes.
    SameBytesAsAnother,
}

/// One file of a block directory that was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFile {
    /// The file.
    pub path: PathBuf,
    /// Why it was skipped.
    pub reason: SkipReason,
}

/// What became of one needed object.
#[derive(Debug)]
pub struct ObjectReport {
    /// The object's CID.
    pub cid: Cid,
    /// Its role.
    pub role: Role,
    /// The sets that need it.
    pub users: Vec<String>,
    /// Written, already present, or why it was not captured.
    pub outcome: Result<WriteOutcome, CasError>,
}

/// The result of one import or fetch: every needed object in CID order, and
/// for an import the files that were not used.
#[derive(Debug, Default)]
pub struct CasReport {
    /// One entry per needed object.
    pub objects: Vec<ObjectReport>,
    /// The block-directory files that were skipped (empty for a fetch).
    pub skipped: Vec<SkippedFile>,
}

/// CAS capture failures. Every message about one object names its CID.
#[derive(Debug, Error)]
pub enum CasError {
    /// The network is not one of the test suite's network directories.
    #[error("unknown network `{0}`: expected regtest, mutinynet, signet or testnet4")]
    UnknownNetwork(String),

    /// A test-suite set could not be read.
    #[error("a test-suite set could not be read")]
    Vector(#[from] TargetError),

    /// The bytes do not hash to the CID.
    #[error("{cid}: the bytes' SHA-256 is not the CID's digest")]
    RawHashMismatch {
        /// The CID the bytes were offered for.
        cid: Cid,
    },

    /// The object is larger than its role allows.
    #[error("{cid}: the object is {found} bytes, over the {limit}-byte bound of its role")]
    TooLarge {
        /// The object's CID.
        cid: Cid,
        /// Its size.
        found: usize,
        /// The bound of its role.
        limit: usize,
    },

    /// The object is not JSON.
    #[error("{cid}: the object is not JSON")]
    NotJson {
        /// The object's CID.
        cid: Cid,
        /// The parser's reason.
        #[source]
        source: serde_json::Error,
    },

    /// The object is JSON but the core does not accept it as a genesis
    /// document or an update.
    #[error("{cid}: the object does not parse as the {role} it is needed as")]
    Malformed {
        /// The object's CID.
        cid: Cid,
        /// The role it is needed in.
        role: Role,
        /// The core's refusal.
        #[source]
        source: Btcr2Error,
    },

    /// The object is JSON but the core does not accept it as a CAS
    /// Announcement.
    #[error("{cid}: the object does not parse as the CAS Announcement it is needed as")]
    MalformedAnnouncement {
        /// The object's CID.
        cid: Cid,
        /// The core's refusal.
        #[source]
        source: CasAnnouncementError,
    },

    /// The raw bytes are not the object's canonical form.
    #[error(
        "{cid}: the {role} is not in JCS form: its raw SHA-256 is not the SHA-256 of its canonical JSON"
    )]
    NotCanonical {
        /// The object's CID.
        cid: Cid,
        /// Its role.
        role: Role,
    },

    /// The genesis document mints a DID other than the set's.
    ///
    /// Its raw bytes hash to the CID, which is the DID's genesis bytes, so a
    /// genesis document whose raw bytes are not its canonical form shows up
    /// here: the DID it mints is the hash of the canonical form.
    #[error("{cid}: the genesis document mints {found}, not {expected}")]
    MintsAnotherDid {
        /// The object's CID.
        cid: Cid,
        /// The DID of the set that needs it.
        expected: String,
        /// The DID it mints.
        found: String,
    },

    /// A CAS Announcement's entry for a DID is not the update that DID's set
    /// signals through it, or it has no entry for that DID.
    #[error(
        "{cid}: the CAS Announcement's entry for {did} is not the update that DID's set signals"
    )]
    AnnouncementDisagrees {
        /// The announcement's CID.
        cid: Cid,
        /// The DID whose entry disagrees.
        did: String,
    },

    /// The gateway URL was refused by the client's gateway rule; the reason is
    /// the source and never echoes the URL.
    #[error("the gateway URL is not usable")]
    GatewayUrl(#[source] GatewayUrlError),

    /// The block directory or one of its files could not be read.
    #[error("{path}: the block directory could not be read")]
    BlocksUnreadable {
        /// The directory or file that failed.
        path: String,
        /// The I/O failure.
        #[source]
        source: std::io::Error,
    },

    /// No file of the block directory holds a needed object.
    #[error("{cid}: needed by {users}, but no block holds it")]
    Missing {
        /// The object's CID.
        cid: Cid,
        /// The sets that need it, comma-separated.
        users: String,
    },

    /// The gateway took the request but did not provide the object: it
    /// answered that it does not hold it or will not serve it (HTTP 404 or
    /// 410), that its own retrieval timed out (504), or sent no response or
    /// body in time.
    #[error("{cid}: the gateway did not provide it (HTTP 404, 410 or 504, or no answer in time)")]
    NotHeld {
        /// The object's CID.
        cid: Cid,
    },

    /// The gateway's answer was over the most the client reads for one
    /// object; it was not read past that.
    #[error("{cid}: the gateway answered more than {limit} bytes")]
    GatewayTooLarge {
        /// The object's CID.
        cid: Cid,
        /// The most the client reads for one object, in bytes.
        limit: usize,
    },

    /// The gateway answered a status that is neither the object nor its
    /// absence.
    #[error("{cid}: the gateway answered HTTP {status}")]
    Status {
        /// The object's CID.
        cid: Cid,
        /// The status code.
        status: u16,
    },

    /// The gateway request did not complete.
    #[error("{cid}: the gateway request did not complete")]
    Transport {
        /// The object's CID.
        cid: Cid,
        /// The transport's reason.
        #[source]
        source: TransportError,
    },

    /// The store already holds other bytes under the CID.
    #[error("{path}: already holds other bytes for this CID; delete it to capture again")]
    Conflict {
        /// The fixture file.
        path: String,
    },

    /// A fixture file could not be written.
    #[error("{path}: the CAS object could not be written")]
    Write {
        /// The file or directory that failed.
        path: String,
        /// The I/O failure.
        #[source]
        source: std::io::Error,
    },

    /// Some needed objects were not captured. The table printed before this
    /// error says which and why.
    #[error("{failed} of {total} needed CAS objects were not captured")]
    Incomplete {
        /// How many failed.
        failed: usize,
        /// How many were needed.
        total: usize,
    },
}

/// The network a store directory names, refusing anything but the four test
/// suite network directories: the name becomes a path segment.
pub(crate) fn suite_network(network_dir: &str) -> Result<Network, CasError> {
    if !SUITE_NETWORK_DIRS.contains(&network_dir) {
        return Err(CasError::UnknownNetwork(network_dir.to_string()));
    }
    Ok(targets::network_from_dir(network_dir)?)
}

/// The CID of `bytes`.
fn cid_of(bytes: &[u8]) -> Cid {
    Cid::from(Sha256Hash::from(<[u8; 32]>::from(Sha256::digest(bytes))))
}

/// Every CAS object the sets of `network_dir` under `suite_root` need, keyed by
/// the CID's text (the store's file name), so iteration is in file-name order.
///
/// A set contributes only if it expects a resolved document (no
/// `didResolutionMetadata.error`): a set expecting an error leaves its objects
/// out of the store ([`objects_for`] derives them for the capture). Any other
/// set needs:
///
/// - its genesis document, when its DID is external (`x1`) and the sidecar
///   carries none; the CID is the DID's genesis bytes;
/// - for each Singleton signal in `signals.json` whose bytes are no sidecar
///   update's JSON Document Hash, the update; the CID is the signal bytes, which
///   must be the JSON Document Hash of the update file the entry names;
/// - for each cohort signal, the update the entry names unless the sidecar
///   carries it, and, when the entry's beacon is a [`BeaconType::Cas`], the CAS
///   Announcement (CID: the signal bytes) unless a sidecar `casUpdates` entry
///   hashes to them. The announcement records, for the set's DID, the update
///   hash its entry must hold. A [`BeaconType::SparseMerkleTree`] entry needs no
///   announcement: its signal bytes are the tree's root, and its proof travels
///   in the sidecar. The update it names must be the one the sidecar's SMT
///   Proofs under that root announce for the set's DID, and it names none when
///   they announce none (a set expecting an error is not held to this).
///
/// Every entry is classified by its `beaconId`, which must be a DID URL of the
/// set's own DID. Its beacon type is the `type` of the genesis service whose
/// `id` fragment is the entry's `beaconId` fragment, in either genesis copy
/// (`other.json` or the sidecar); the copies name the DID by the placeholder
/// `did:btcr2:_`, so only the fragment is compared there, and the copies that
/// declare it must agree. An entry carries `cohort` exactly when its beacon is
/// a CAS or SMT Beacon. An entry without `cohort` on a beacon no genesis
/// service declares is a Singleton signal: an update may add a Singleton
/// Beacon, or remove the one a signal the resolver then ignores is on. An
/// entry on another DID's beacon, a cohort entry on a Singleton Beacon, a CAS
/// or SMT entry without `cohort`, and an entry on a service whose `type` is no
/// beacon type make a malformed set. A cohort entry on a beacon no genesis
/// service declares is refused as [`TargetError::UnclassifiedBeacon`]: an
/// update may add a CAS or SMT Beacon, and this derivation does not read the
/// updates' services, so the set may be valid.
///
/// One object needed by several sets is one entry with every set as a user.
pub fn needed_objects(
    suite_root: &Path,
    network_dir: &str,
) -> Result<BTreeMap<String, NeededObject>, CasError> {
    let network = suite_network(network_dir)?;
    let mut needed: BTreeMap<String, NeededObject> = BTreeMap::new();
    for kind in ["k1", "x1"] {
        let kind_dir = suite_root.join(network_dir).join(kind);
        for short in set_dirs(&kind_dir, &format!("{network_dir}/{kind}"))? {
            let id = format!("{network_dir}/{kind}/{short}");
            let set_dir = suite_root.join(&id);
            if expects_error(&set_dir, &id)? {
                continue;
            }
            for object in set_needs(&set_dir, &id, network, false)? {
                merge(&mut needed, object, &id, &set_dir)?;
            }
        }
    }
    Ok(needed)
}

/// What the set `id` under `suite_root` would read from CAS on its success
/// path, whatever its expected outcome: the objects [`needed_objects`] would
/// derive for it if it expected a resolved document, each with `id` as its
/// only user. The derivation has no notion of where a failing resolve stops,
/// so for a set expecting an error this is an upper bound on what it reads:
/// a set that fails before a content round reads none of it.
///
/// The capture reads it for each set it captures, so a negative set whose
/// derivation names objects opens the store without its objects joining the
/// store's exact set. Call it for one set at a time, never over a whole
/// network with the negatives: a set whose DID does not parse carries no
/// `signals.json`, is never a capture target, and is refused here.
pub fn objects_for(
    suite_root: &Path,
    network_dir: &str,
    id: &str,
) -> Result<Vec<NeededObject>, CasError> {
    let network = suite_network(network_dir)?;
    let set_dir = suite_root.join(id);
    let negative = expects_error(&set_dir, id)?;
    set_needs(&set_dir, id, network, negative)
}

/// Whether the set expects its resolve to fail: `resolve/output.json` carries a
/// `didResolutionMetadata.error`.
fn expects_error(set_dir: &Path, id: &str) -> Result<bool, CasError> {
    let output = targets::read_json(id, &set_dir.join("resolve/output.json"))?;
    Ok(!output["didResolutionMetadata"]["error"].is_null())
}

/// The set directories under one `k1`/`x1` directory, sorted; none when it does
/// not exist.
fn set_dirs(kind_dir: &Path, label: &str) -> Result<Vec<String>, CasError> {
    let unreadable = |source: std::io::Error| TargetError::MissingFixture {
        vector: label.to_string(),
        path: kind_dir.display().to_string(),
        source,
    };
    let entries = match std::fs::read_dir(kind_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unreadable(e).into()),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unreadable)?;
        if entry.path().is_dir() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Add `object` to `needed`, merging its users into an entry for the same CID.
fn merge(
    needed: &mut BTreeMap<String, NeededObject>,
    object: NeededObject,
    id: &str,
    set_dir: &Path,
) -> Result<(), CasError> {
    let Some(existing) = needed.get_mut(&object.cid.to_string()) else {
        needed.insert(object.cid.to_string(), object);
        return Ok(());
    };
    if existing.role != object.role {
        return Err(targets::malformed(
            id,
            set_dir,
            &format!(
                "needs {} as a {}, but another set needs it as a {}",
                object.cid, object.role, existing.role
            ),
        )
        .into());
    }
    for user in object.users {
        if !existing.users.contains(&user) {
            existing.users.push(user);
        }
    }
    existing.users.sort();
    for (did, hash) in object.update_for {
        if *existing.update_for.entry(did.clone()).or_insert(hash) != hash {
            return Err(targets::malformed(
                id,
                set_dir,
                &format!(
                    "signals two different updates for {did} through the CAS Announcement {}",
                    object.cid
                ),
            )
            .into());
        }
    }
    Ok(())
}

/// What one set needs, unmerged, whatever its expected outcome. `negative`
/// says the set expects an error; its SMT entries are then not held to their
/// SMT Proofs, whose faults may be what the set tests.
fn set_needs(
    set_dir: &Path,
    id: &str,
    network: Network,
    negative: bool,
) -> Result<Vec<NeededObject>, CasError> {
    let input_path = set_dir.join("resolve/input.json");
    let input = targets::read_json(id, &input_path)?;
    let sidecar = &input["resolutionOptions"]["sidecar"];
    let other_path = set_dir.join("other.json");
    let other = if other_path.exists() {
        targets::read_json(id, &other_path)?
    } else {
        Value::Null
    };
    // Every genesis service of both copies, as (id fragment, raw `type`). The
    // copies are compared, never merged, so two that disagree on a beacon are
    // seen.
    let services: Vec<(&str, &Value)> = [&other["genesisDocument"], &sidecar["genesisDocument"]]
        .into_iter()
        .filter_map(|genesis| genesis["service"].as_array())
        .flatten()
        .filter_map(|service| {
            let (_, fragment) = service["id"].as_str()?.rsplit_once('#')?;
            Some((fragment, &service["type"]))
        })
        .collect();

    let did_text = input["did"]
        .as_str()
        .ok_or_else(|| targets::malformed(id, &input_path, "no `did` string at the top level"))?;
    let did = Did::from_str(did_text).map_err(|source| TargetError::Identifier {
        vector: id.to_string(),
        did: did_text.to_string(),
        source,
    })?;
    let did_encoded = did.encode().to_string();
    if did.components().network() != network {
        return Err(targets::malformed(
            id,
            &input_path,
            &format!("`{did_text}` is not a DID of the set's network"),
        )
        .into());
    }

    let sidecar_updates = sidecar_hashes(id, &input_path, sidecar.get("updates"), |v| {
        Update::from_json_value(v)
            .map(|u| u.json_document_hash())
            .map_err(|e| e.to_string())
    })?;
    let sidecar_announcements = sidecar_hashes(id, &input_path, sidecar.get("casUpdates"), |v| {
        CasAnnouncement::from_json_value(v)
            .map(|a| a.json_document_hash())
            .map_err(|e| e.to_string())
    })?;

    let one = |cid: Cid, role: Role| NeededObject {
        cid,
        role,
        users: vec![id.to_string()],
        update_for: BTreeMap::new(),
    };
    let mut needs = Vec::new();
    if let IdType::External(genesis_bytes) = did.components().id_type()
        && sidecar["genesisDocument"].is_null()
    {
        needs.push(one(
            Cid::from(genesis_bytes),
            Role::Genesis {
                did: did_encoded.clone(),
            },
        ));
    }

    let signals_path = set_dir.join("signals.json");
    if !signals_path.is_file() {
        return Ok(needs);
    }
    let signals = targets::read_json(id, &signals_path)?;
    let entries = signals.as_array().ok_or_else(|| {
        targets::malformed(id, &signals_path, "signals.json must be a bare array")
    })?;
    for (index, entry) in entries.iter().enumerate() {
        let bad = |detail: String| targets::malformed(id, &signals_path, &detail);
        let signal_bytes = entry["signalBytes"]
            .as_str()
            .and_then(|text| {
                let mut bytes = [0u8; 32];
                hex::decode_to_slice(text, &mut bytes).ok().map(|()| bytes)
            })
            .map(Sha256Hash::from)
            .ok_or_else(|| bad(format!("entry {index} has no 32-byte hex `signalBytes`")))?;
        let update = match &entry["update"] {
            Value::Null => None,
            value => Some(value.as_u64().ok_or_else(|| {
                bad(format!(
                    "entry {index} `update` is not an update step number"
                ))
            })?),
        };
        let update_hash = update
            .map(|step| update_file_hash(set_dir, id, &signals_path, step))
            .transpose()?;

        let beacon_id = entry["beaconId"]
            .as_str()
            .ok_or_else(|| bad(format!("entry {index} has no `beaconId` string")))?;
        // A genesis copy names its own DID by the placeholder `did:btcr2:_`
        // (did-btcr2/src/data-structures.md, "Genesis Document"), so its
        // services are matched on the fragment alone; the entry's own DID part
        // must be the set's DID, or a cohort-mate's beacon would be read as the
        // set's.
        let fragment = match beacon_id.rsplit_once('#') {
            Some((beacon_did, fragment)) if beacon_did == did_encoded => fragment,
            _ => {
                return Err(bad(format!(
                    "entry {index} names beacon `{beacon_id}`, which is not a service of the set's DID"
                ))
                .into());
            }
        };
        let mut types = services
            .iter()
            .filter(|(service, _)| *service == fragment)
            .map(|(_, ty)| *ty);
        let declared = types.next();
        if let Some(ty) = declared
            && types.any(|other| other != ty)
        {
            return Err(bad(format!(
                "entry {index} names beacon `{beacon_id}`, which the genesis documents declare with different types"
            ))
            .into());
        }
        let cohort = !entry["cohort"].is_null();
        let beacon_type = match declared {
            // No genesis service: an update added the beacon, or removed it
            // and the resolver never reads the signal. A Singleton signal is
            // held to its update by its own bytes below.
            None if !cohort => BeaconType::Singleton,
            // A cohort beacon an update adds is valid, and its type is in the
            // update, not the genesis: refused as unclassified, not malformed.
            // A k1 set carries no genesis copy (its generated genesis declares
            // only Singleton Beacons), so a k1 cohort entry lands here too.
            None => {
                return Err(TargetError::UnclassifiedBeacon {
                    vector: id.to_string(),
                    path: signals_path.display().to_string(),
                    index,
                    beacon_id: beacon_id.to_string(),
                }
                .into());
            }
            Some(Value::Null) => {
                return Err(bad(format!(
                    "entry {index} names beacon `{beacon_id}`, whose genesis service has no `type`"
                ))
                .into());
            }
            Some(Value::String(ty)) => match ty.parse::<BeaconType>() {
                Ok(BeaconType::Singleton) if cohort => {
                    return Err(bad(format!(
                            "entry {index} names beacon `{beacon_id}` of type `{ty}`, which carries no cohort signal"
                        ))
                        .into());
                }
                Ok(BeaconType::Cas | BeaconType::SparseMerkleTree) if !cohort => {
                    return Err(bad(format!(
                            "entry {index} names beacon `{beacon_id}` of type `{ty}`, but carries no `cohort`"
                        ))
                        .into());
                }
                Ok(beacon_type) => beacon_type,
                Err(_) => {
                    return Err(bad(format!(
                            "entry {index} names beacon `{beacon_id}` of type `{ty}`, which is not a beacon type"
                        ))
                        .into());
                }
            },
            // DID Core lets a service `type` be a set of strings, but a beacon
            // type is one string (did-btcr2/src/beacons.md, Table 1), and the
            // core refuses a set naming a beacon type: such a service is never
            // a beacon. The raw JSON is shown.
            Some(ty) => {
                return Err(bad(format!(
                    "entry {index} names beacon `{beacon_id}` of type `{ty}`, which is not a string, so not a beacon type"
                ))
                .into());
            }
        };

        let cas_update = update_hash.filter(|hash| !sidecar_updates.contains(hash));
        match beacon_type {
            BeaconType::Singleton => {
                let update_hash = update_hash.ok_or_else(|| {
                    bad(format!(
                        "entry {index} is a Singleton signal that names no update"
                    ))
                })?;
                if sidecar_updates.contains(&signal_bytes) {
                    continue;
                }
                if update_hash != signal_bytes {
                    return Err(bad(format!(
                        "entry {index} signals {}, but the update it names hashes to {}",
                        hex::encode(signal_bytes.as_bytes()),
                        hex::encode(update_hash.as_bytes())
                    ))
                    .into());
                }
                needs.push(one(Cid::from(signal_bytes), Role::Update));
            }
            // The signal bytes of an SMT Beacon are the tree's root
            // (did-btcr2/src/operations/resolve.md:177-181), and its proof
            // travels only in the sidecar: only the update can come from CAS.
            // The resolver fetches the update the proof's `updateId` names
            // (resolve.md:181), so a positive set's entry must name that
            // update, and name none when the proof announces none.
            BeaconType::SparseMerkleTree => {
                if !negative {
                    let announced = smt_announcement(sidecar, signal_bytes, &did)
                        .map_err(|detail| bad(format!("entry {index} {detail}")))?;
                    if let Some(detail) = smt_disagreement(update_hash, announced) {
                        return Err(bad(format!("entry {index} {detail}")).into());
                    }
                }
                if let Some(update_hash) = cas_update {
                    needs.push(one(Cid::from(update_hash), Role::Update));
                }
            }
            BeaconType::Cas => {
                if let Some(update_hash) = cas_update {
                    needs.push(one(Cid::from(update_hash), Role::Update));
                }
                if !sidecar_announcements.contains(&signal_bytes) {
                    let mut announcement = one(Cid::from(signal_bytes), Role::Announcement);
                    if let Some(update_hash) = update_hash {
                        announcement
                            .update_for
                            .insert(did_encoded.clone(), update_hash);
                    }
                    needs.push(announcement);
                }
            }
        }
    }
    Ok(needs)
}

/// The JSON Document Hashes of a sidecar array (`updates` or `casUpdates`),
/// each entry parsed by `hash`. An absent member (`None`) is an empty array;
/// a `null` one is refused, as the resolver refuses it
/// (did-btcr2/src/data-structures.md:347).
///
/// Stricter than the resolver on purpose: an entry that is not a well-formed
/// update, or in `casUpdates` not a JSON object, is refused whether or not a
/// signal announces it. This tool prepares fixtures from the sets, so it must
/// understand every entry.
fn sidecar_hashes(
    id: &str,
    input_path: &Path,
    member: Option<&Value>,
    hash: impl Fn(Value) -> Result<Sha256Hash, String>,
) -> Result<Vec<Sha256Hash>, CasError> {
    let items = match member {
        None => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(other) => {
            return Err(targets::malformed(
                id,
                input_path,
                &format!("a sidecar member is `{other}`, expected an array"),
            )
            .into());
        }
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            hash(item.clone()).map_err(|reason| {
                targets::malformed(
                    id,
                    input_path,
                    &format!("sidecar entry {index} does not parse: {reason}"),
                )
                .into()
            })
        })
        .collect()
}

/// What the sidecar's SMT Proofs under `root` announce for `did`, by the
/// resolver's rule (did-btcr2/src/operations/resolve.md:179-181): the decoded
/// `updateId` of the proofs whose decoded `id` is `root` and that verify for
/// `did`, or `None` when they carry none.
///
/// The error is the rest of a sentence that begins with the entry, such as
/// "has no sidecar SMT Proof …": `smtProofs` is present and not an array,
/// `null` included, no proof under the root verifies, or verifying proofs
/// announce different things. A proof that does not parse is skipped: it never
/// verifies, so it cannot change what the others announce, and alone it leaves
/// the root without a verifying proof, which the resolver refuses too.
///
/// It reads `smtProofs` only. The resolver refuses the whole sidecar when a
/// member beside it is `null`, or is an `updates` or `casUpdates` that is not
/// an array (did-btcr2/src/data-structures.md:347); this function does not look
/// at them.
fn smt_announcement(
    sidecar: &Value,
    root: Sha256Hash,
    did: &Did,
) -> Result<Option<Sha256Hash>, String> {
    let proofs = match sidecar.get("smtProofs") {
        None => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(other) => {
            return Err(format!(
                "reads a sidecar `smtProofs` that is `{other}`, not an array"
            ));
        }
    };
    let mut announced: Option<Option<Sha256Hash>> = None;
    for item in proofs {
        let proof = match SmtProof::from_json_value(item.clone()) {
            Ok(proof) => proof,
            Err(_) => continue,
        };
        if proof.id() != root.as_bytes().as_slice() {
            continue;
        }
        let Ok(this) = proof.verify(did) else {
            continue;
        };
        match announced {
            None => announced = Some(this),
            Some(earlier) if earlier != this => {
                return Err(
                    "has sidecar SMT Proofs under its root that verify for the set's DID and announce different updates"
                        .to_string(),
                );
            }
            Some(_) => {}
        }
    }
    announced.ok_or_else(|| {
        "has no sidecar SMT Proof under its root that verifies for the set's DID".to_string()
    })
}

/// How an SMT entry's update (`named`, the JSON Document Hash of the update
/// file the entry names) disagrees with what its SMT Proof announces, as the
/// rest of a sentence that begins with the entry; `None` when they agree.
fn smt_disagreement(named: Option<Sha256Hash>, announced: Option<Sha256Hash>) -> Option<String> {
    match (named, announced) {
        (Some(named), Some(announced)) if named != announced => Some(format!(
            "names an update that hashes to {}, but its SMT Proof announces {}",
            hex::encode(named.as_bytes()),
            hex::encode(announced.as_bytes())
        )),
        (Some(_), None) => Some("names an update, but its SMT Proof announces none".to_string()),
        (None, Some(announced)) => Some(format!(
            "names no update, but its SMT Proof announces {}",
            hex::encode(announced.as_bytes())
        )),
        _ => None,
    }
}

/// The JSON Document Hash of the signed update of update step `step`:
/// `update/NN/output.json`, or `update/output.json` for a set with one update.
fn update_file_hash(
    set_dir: &Path,
    id: &str,
    signals_path: &Path,
    step: u64,
) -> Result<Sha256Hash, CasError> {
    let numbered = set_dir.join(format!("update/{step:02}/output.json"));
    let single = set_dir.join("update/output.json");
    let path = if numbered.is_file() {
        numbered
    } else if step == 1 && single.is_file() {
        single
    } else {
        return Err(targets::malformed(
            id,
            signals_path,
            &format!("names update {step}, which has no update/{step:02}/output.json"),
        )
        .into());
    };
    let output = targets::read_json(id, &path)?;
    let signed = output["signedUpdate"].clone();
    if !signed.is_object() {
        return Err(targets::malformed(id, &path, "no `signedUpdate` object").into());
    }
    let update = Update::from_json_value(signed).map_err(|e| {
        targets::malformed(
            id,
            &path,
            &format!("`signedUpdate` is not a signed update: {e}"),
        )
    })?;
    Ok(update.json_document_hash())
}

/// Check `bytes` as the object `needed` describes, before it is written.
///
/// In order: the raw SHA-256 is the CID's digest; the size is within the bound
/// of the role; the bytes are JSON; and by role: an update or a CAS
/// Announcement parses and its JSON Document Hash is the CID's digest (and an
/// announcement's entry for each user DID is that DID's update hash); a genesis
/// document parses and mints the set's own DID. The raw check and the role check
/// together hold the raw bytes to their canonical form.
pub fn check_object(needed: &NeededObject, network: Network, bytes: &[u8]) -> Result<(), CasError> {
    let cid = needed.cid;
    if cid_of(bytes) != cid {
        return Err(CasError::RawHashMismatch { cid });
    }
    let limit = needed.role.byte_limit();
    if bytes.len() > limit {
        return Err(CasError::TooLarge {
            cid,
            found: bytes.len(),
            limit,
        });
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|source| CasError::NotJson { cid, source })?;
    let not_canonical = || CasError::NotCanonical {
        cid,
        role: needed.role.clone(),
    };
    match &needed.role {
        Role::Update => {
            let update = Update::from_json_value(value).map_err(|source| CasError::Malformed {
                cid,
                role: Role::Update,
                source,
            })?;
            if update.json_document_hash() != cid.sha256() {
                return Err(not_canonical());
            }
        }
        Role::Announcement => {
            let announcement = CasAnnouncement::from_json_value(value)
                .map_err(|source| CasError::MalformedAnnouncement { cid, source })?;
            if announcement.json_document_hash() != cid.sha256() {
                return Err(not_canonical());
            }
            for (did_text, update_hash) in &needed.update_for {
                let disagrees = || CasError::AnnouncementDisagrees {
                    cid,
                    did: did_text.clone(),
                };
                let did = Did::from_str(did_text).map_err(|_| disagrees())?;
                match announcement.update_hash(&did) {
                    Ok(Some(hash)) if hash == *update_hash => {}
                    Ok(_) | Err(_) => return Err(disagrees()),
                }
            }
        }
        Role::Genesis { did } => {
            let malformed = |source| CasError::Malformed {
                cid,
                role: needed.role.clone(),
                source,
            };
            let intermediate =
                IntermediateDocument::from_json_value(value, network).map_err(malformed)?;
            let (minted, _) =
                InitialDocument::from_external_intermediate(intermediate, None, Some(network))
                    .map_err(malformed)?;
            if minted.encode() != did {
                return Err(CasError::MintsAnotherDid {
                    cid,
                    expected: did.clone(),
                    found: minted.encode().to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Write `bytes` as `<out_root>/<network_dir>/<cid>`, exactly as given.
///
/// Atomic: the bytes go to `<cid>.tmp` beside the target and are renamed into
/// place, so an interrupted write never leaves a truncated object under a CID
/// name. Idempotent: the same bytes again are [`WriteOutcome::Unchanged`];
/// other bytes under an existing CID are a [`CasError::Conflict`] and the file
/// is left as it was. The file name comes only from the CID, and the network
/// must be a test suite network directory, so no input names a path.
pub fn write_object(
    out_root: &Path,
    network_dir: &str,
    cid: &Cid,
    bytes: &[u8],
) -> Result<WriteOutcome, CasError> {
    suite_network(network_dir)?;
    let dir = out_root.join(network_dir);
    let name = cid.to_string();
    let path = dir.join(&name);
    let failed = |at: &Path| {
        let at = at.display().to_string();
        move |source| CasError::Write { path: at, source }
    };
    match std::fs::read(&path) {
        Ok(existing) if existing == bytes => return Ok(WriteOutcome::Unchanged),
        Ok(_) => {
            return Err(CasError::Conflict {
                path: path.display().to_string(),
            });
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(failed(&path)(e)),
    }
    std::fs::create_dir_all(&dir).map_err(failed(&dir))?;
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, bytes).map_err(failed(&tmp))?;
    if let Err(e) = std::fs::rename(&tmp, &path) {
        // Best effort: a leftover is ignored by git and refused by the reader.
        let _ = std::fs::remove_file(&tmp);
        return Err(failed(&path)(e));
    }
    Ok(WriteOutcome::Written)
}

/// Import the objects the sets of `network_dir` need from a flat directory of
/// raw blocks into `<out_root>/<network_dir>/`.
///
/// Every regular file of `blocks_dir` is hashed; its name is never used. A
/// directory or a symbolic link is skipped, and so is a file larger than
/// [`MAX_ANNOUNCEMENT_BYTES`], unread. Each needed object found is checked
/// ([`check_object`]) and written ([`write_object`]); a failure is recorded and
/// the import goes on. A table of every needed object, and every skipped file,
/// goes to stderr. Any object not captured, missing or failing, makes the
/// result [`CasError::Incomplete`].
pub fn import_blocks(
    suite_root: &Path,
    network_dir: &str,
    blocks_dir: &Path,
    out_root: &Path,
) -> Result<CasReport, CasError> {
    let network = suite_network(network_dir)?;
    let needed = needed_objects(suite_root, network_dir)?;
    finish(import_needed(
        &needed,
        network,
        network_dir,
        blocks_dir,
        out_root,
    )?)
}

/// [`import_blocks`] over a given needed set, before the report is printed and
/// judged.
fn import_needed(
    needed: &BTreeMap<String, NeededObject>,
    network: Network,
    network_dir: &str,
    blocks_dir: &Path,
    out_root: &Path,
) -> Result<CasReport, CasError> {
    let unreadable = |at: &Path| {
        let at = at.display().to_string();
        move |source| CasError::BlocksUnreadable { path: at, source }
    };
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(blocks_dir).map_err(unreadable(blocks_dir))? {
        paths.push(entry.map_err(unreadable(blocks_dir))?.path());
    }
    paths.sort();

    let mut report = CasReport::default();
    let mut found: HashMap<Cid, Vec<u8>> = HashMap::new();
    for path in paths {
        let metadata = std::fs::symlink_metadata(&path).map_err(unreadable(&path))?;
        let reason = if !metadata.is_file() {
            Some(SkipReason::NotAFile)
        } else if metadata.len() > MAX_ANNOUNCEMENT_BYTES as u64 {
            Some(SkipReason::OverBound)
        } else {
            let bytes = std::fs::read(&path).map_err(unreadable(&path))?;
            let cid = cid_of(&bytes);
            if !needed.contains_key(&cid.to_string()) {
                Some(SkipReason::NotNeeded)
            } else {
                match found.entry(cid) {
                    Entry::Occupied(_) => Some(SkipReason::SameBytesAsAnother),
                    Entry::Vacant(slot) => {
                        slot.insert(bytes);
                        None
                    }
                }
            }
        };
        if let Some(reason) = reason {
            report.skipped.push(SkippedFile { path, reason });
        }
    }

    for object in needed.values() {
        let outcome = match found.remove(&object.cid) {
            None => Err(CasError::Missing {
                cid: object.cid,
                users: object.users.join(", "),
            }),
            Some(bytes) => check_object(object, network, &bytes)
                .and_then(|()| write_object(out_root, network_dir, &object.cid, &bytes)),
        };
        report.objects.push(ObjectReport {
            cid: object.cid,
            role: object.role.clone(),
            users: object.users.clone(),
            outcome,
        });
    }
    Ok(report)
}

/// Fetch the objects the sets of `network_dir` need from an IPFS gateway into
/// `<out_root>/<network_dir>/`.
///
/// Requests go through the client's [`IpfsGateway`] over `transport`, which
/// the caller paces, so the fixture tool, the client and the bindings share one
/// gateway rule and one request: `<gateway>/ipfs/<cid>?format=raw` with
/// `Accept: application/vnd.ipld.raw`, trailing slashes trimmed, the body read
/// no further than the most the client reads for one object. A gateway URL the
/// client's rule refuses is refused before any request, with the client's
/// reason as the source and the URL never echoed. Each object's answer is then
/// recorded and the fetch goes on: a 404, 410 or 504, or a response or body
/// that did not arrive in time, as not held, any other non-2xx
/// answer, a request that did not complete, a body over the client's read bound
/// or over the role's bound, or one that fails [`check_object`]. The result is
/// as for [`import_blocks`].
pub fn fetch_objects<T: BtcTransport>(
    suite_root: &Path,
    network_dir: &str,
    gateway: &str,
    transport: T,
    out_root: &Path,
) -> Result<CasReport, CasError> {
    let gateway = IpfsGateway::new(gateway, transport).map_err(CasError::GatewayUrl)?;
    let network = suite_network(network_dir)?;
    let needed = needed_objects(suite_root, network_dir)?;
    finish(fetch_needed(
        &needed,
        network,
        network_dir,
        &gateway,
        out_root,
    ))
}

/// [`fetch_objects`] over a given needed set and a checked gateway, before the
/// report is printed and judged.
fn fetch_needed<T: BtcTransport>(
    needed: &BTreeMap<String, NeededObject>,
    network: Network,
    network_dir: &str,
    gateway: &IpfsGateway<T>,
    out_root: &Path,
) -> CasReport {
    let mut report = CasReport::default();
    for object in needed.values() {
        let outcome = fetch_one(object, gateway).and_then(|bytes| {
            check_object(object, network, &bytes)?;
            write_object(out_root, network_dir, &object.cid, &bytes)
        });
        report.objects.push(ObjectReport {
            cid: object.cid,
            role: object.role.clone(),
            users: object.users.clone(),
            outcome,
        });
    }
    report
}

/// One object through the gateway, mapping its typed answer onto a report row
/// and refusing a body over the role's bound.
fn fetch_one<T: BtcTransport>(
    object: &NeededObject,
    gateway: &IpfsGateway<T>,
) -> Result<Vec<u8>, CasError> {
    let cid = object.cid;
    let body = match gateway.fetch_raw(&cid) {
        Ok(Some(body)) => body,
        Ok(None) => return Err(CasError::NotHeld { cid }),
        Err(GatewayFetchError::Status { status, .. }) => {
            return Err(CasError::Status { cid, status });
        }
        Err(GatewayFetchError::Transport { source, .. }) => {
            return Err(CasError::Transport { cid, source });
        }
        Err(GatewayFetchError::TooLarge { limit, .. }) => {
            return Err(CasError::GatewayTooLarge { cid, limit });
        }
    };
    let limit = object.role.byte_limit();
    if body.len() > limit {
        return Err(CasError::TooLarge {
            cid,
            found: body.len(),
            limit,
        });
    }
    Ok(body)
}

/// Print the report to stderr and turn any failed object into
/// [`CasError::Incomplete`].
fn finish(report: CasReport) -> Result<CasReport, CasError> {
    for object in &report.objects {
        let outcome = match &object.outcome {
            Ok(WriteOutcome::Written) => "written".to_string(),
            Ok(WriteOutcome::Unchanged) => "unchanged".to_string(),
            Err(error) => {
                let chain: Vec<String> = error.sources().map(|e| e.to_string()).collect();
                format!("FAILED: {}", chain.join(": "))
            }
        };
        eprintln!(
            "{}  {}  {}  {outcome}",
            object.cid,
            object.role,
            object.users.join(",")
        );
    }
    for file in &report.skipped {
        let reason = match file.reason {
            SkipReason::NotAFile => "not a regular file",
            SkipReason::OverBound => "over the size bound, not read",
            SkipReason::NotNeeded => "not needed",
            SkipReason::SameBytesAsAnother => "the same bytes as an earlier file",
        };
        eprintln!("skipped {}: {reason}", file.path.display());
    }
    if !report.skipped.is_empty() {
        let count = |reason| {
            report
                .skipped
                .iter()
                .filter(|file| file.reason == reason)
                .count()
        };
        eprintln!(
            "{} file(s) skipped: {} not needed, {} holding the same bytes as another, {} not a \
             regular file, {} over the size bound",
            report.skipped.len(),
            count(SkipReason::NotNeeded),
            count(SkipReason::SameBytesAsAnother),
            count(SkipReason::NotAFile),
            count(SkipReason::OverBound),
        );
    }
    let failed = report.objects.iter().filter(|o| o.outcome.is_err()).count();
    if failed > 0 {
        return Err(CasError::Incomplete {
            failed,
            total: report.objects.len(),
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::{test_suite_present, test_suite_root};
    use crate::upstream::{SMT_CAS_DELIVERED_IDS, Scratch};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use did_btcr2_client::DirectoryContentSource;
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::rc::Rc;

    fn cid(text: &str) -> Cid {
        text.parse().expect("a canonical CID")
    }

    fn suite_json(relative: &str) -> Value {
        let path = test_suite_root().join(relative);
        serde_json::from_slice(&std::fs::read(&path).expect("the vector file is readable"))
            .expect("the vector file is JSON")
    }

    /// The compact form `serde_json` writes for a parsed value: members in
    /// sorted order, no whitespace. For these documents (strings and small
    /// integers) that is the JCS form; each test asserts the CID it expects, so
    /// any difference shows up as a hash mismatch.
    fn compact(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("a JSON value serializes")
    }

    fn entry(cid: Cid, role: Role) -> NeededObject {
        NeededObject {
            cid,
            role,
            users: vec!["regtest/x1/test".to_string()],
            update_for: BTreeMap::new(),
        }
    }

    fn scenario_prefix(user: &str) -> String {
        let other = suite_json(&format!("{user}/other.json"));
        let scenario = other["scenarioId"].as_str().expect("a scenarioId");
        scenario
            .split('-')
            .next()
            .expect("a scenario prefix")
            .to_string()
    }

    /// Per network: the role, the CID and the users of four objects, each
    /// derived by hand from the vector file named beside it.
    #[allow(clippy::type_complexity)]
    const SPOT_CHECKS: [(&str, [(&str, &str, &[&str]); 4]); 4] = [
        (
            "regtest",
            [
                // test-suite/regtest/x1/qg5kgjm0/signals.json (cohort cas-09)
                (
                    "announcement",
                    "bafkreig2x7dosk7xzfmowb2pc5cmutbk3y5qybka6i5poc7xg2g4apoj3m",
                    &["regtest/x1/qfmlfxut", "regtest/x1/qg5kgjm0"],
                ),
                // test-suite/regtest/x1/qghp0w22/other.json
                (
                    "genesis",
                    "bafkreiboc64uu4sitnztmb5i23piigrzktwu6nrk7gck3eecwd2tbnn6cq",
                    &["regtest/x1/qghp0w22"],
                ),
                // test-suite/regtest/x1/qfgeftze/update/03/output.json
                (
                    "update",
                    "bafkreibef4o76p54mzqr5aeqsjnls5ft6bfbyzx57sybi4drintnlikuoq",
                    &["regtest/x1/qfgeftze"],
                ),
                // test-suite/regtest/x1/qfgm2swr/update/output.json (cohort smt-11)
                (
                    "update",
                    "bafkreicgzg33mzkrwwlbrbywvccfyqlsbkz6qhstfla5gktizjhvjlqg64",
                    &["regtest/x1/qfgm2swr"],
                ),
            ],
        ),
        (
            "mutinynet",
            [
                // test-suite/mutinynet/x1/q5kssq8u/signals.json (cohort cas-09)
                (
                    "announcement",
                    "bafkreie6qse7mpydwzxuerllq5pghhcuzzji7tzbsoopeiosy6vthsi4qm",
                    &["mutinynet/x1/q4u560pr", "mutinynet/x1/q5kssq8u"],
                ),
                // test-suite/mutinynet/x1/q5rlsadq/other.json
                (
                    "genesis",
                    "bafkreiah7b22bm32shbwcdv4jjyyc4v54i3fflbzfeoqvkolx42ddh4i7a",
                    &["mutinynet/x1/q5rlsadq"],
                ),
                // test-suite/mutinynet/k1/q5pj0t23/update/output.json
                (
                    "update",
                    "bafkreih6a4iemse3nvixnb6kur4ynzqrt7j7zwu4z3kaednq4gockrrg34",
                    &["mutinynet/k1/q5pj0t23"],
                ),
                // test-suite/mutinynet/x1/q4as9ul0/update/output.json (cohort smt-11)
                (
                    "update",
                    "bafkreidfcqye6xmy6osbprw3xn7iaftc6ymdlncnpqdd4fzuk522jf52c4",
                    &["mutinynet/x1/q4as9ul0"],
                ),
            ],
        ),
        (
            "signet",
            [
                // test-suite/signet/x1/qxs3zu4m/signals.json (cohort cas-09)
                (
                    "announcement",
                    "bafkreiaezskwerpuu3pue46sbhx5nfsyf77mk2fjfi32xtoabuuz5q3wf4",
                    &["signet/x1/qxs3zu4m", "signet/x1/qxunyl82"],
                ),
                // test-suite/signet/x1/qxunyl82/other.json
                (
                    "genesis",
                    "bafkreifzgj6ovd4zbpylwe6z3nbavgzbm2mzoixngfzv5joalbuhfuhz7e",
                    &["signet/x1/qxunyl82"],
                ),
                // test-suite/signet/x1/qxtpqesc/update/02/output.json
                (
                    "update",
                    "bafkreidgcgxqzzlguls6mahucl3lsgqbbv6dbiio7napqfsncl7kqdoofu",
                    &["signet/x1/qxtpqesc"],
                ),
                // test-suite/signet/x1/q9wkxze8/update/output.json (cohort smt-11)
                (
                    "update",
                    "bafkreif6irytitkxbjzxqp4bbixkpk42lb6hvwmu2a5dmprovlou7i5m3y",
                    &["signet/x1/q9wkxze8"],
                ),
            ],
        ),
        (
            "testnet4",
            [
                // test-suite/testnet4/x1/qjg3rvgl/signals.json (cohort cas-09)
                (
                    "announcement",
                    "bafkreibu7p74sipspetzynou3rfg7vawazp74outmrbndnv256xqnwmyqe",
                    &["testnet4/x1/qjg3rvgl", "testnet4/x1/qny5xjfv"],
                ),
                // test-suite/testnet4/x1/qjdupajy/other.json
                (
                    "genesis",
                    "bafkreie3yd3eiwelragwfcxfh2b67uwr5eao6izlizfdvnf46dwt4jqe6e",
                    &["testnet4/x1/qjdupajy"],
                ),
                // test-suite/testnet4/x1/qjdupajy/update/03/output.json
                (
                    "update",
                    "bafkreia2jsvfmycu2mpd3udfaxvk75wrvxt65g33c4k27st42qqfkeo5aa",
                    &["testnet4/x1/qjdupajy"],
                ),
                // test-suite/testnet4/x1/qsvhmpzp/update/output.json (cohort smt-11)
                (
                    "update",
                    "bafkreig6q3r7rxq4bymg6dtsalru5jhabjmwkgk5rx3dmioqg3kz6c2wk4",
                    &["testnet4/x1/qsvhmpzp"],
                ),
            ],
        ),
    ];

    fn role_name(role: &Role) -> &'static str {
        match role {
            Role::Genesis { .. } => "genesis",
            Role::Update => "update",
            Role::Announcement => "announcement",
        }
    }

    #[test]
    fn each_network_needs_eighteen_cas_objects() {
        if !test_suite_present() {
            return;
        }
        let root = test_suite_root();
        for (network, spots) in SPOT_CHECKS {
            let needed = needed_objects(&root, network).expect("the sets derive a needed set");
            assert_eq!(needed.len(), 18, "{network}: {:?}", needed.keys());
            let count = |name: &str| {
                needed
                    .values()
                    .filter(|o| role_name(&o.role) == name)
                    .count()
            };
            assert_eq!(
                (count("genesis"), count("announcement"), count("update")),
                (7, 1, 10),
                "{network}"
            );

            let scenarios: BTreeSet<String> = needed
                .values()
                .flat_map(|o| o.users.iter())
                .map(|user| scenario_prefix(user))
                .collect();
            assert_eq!(
                scenarios,
                ["05", "06", "08", "09a", "09b", "11a", "11b", "20"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                "{network}"
            );

            let announcement = needed
                .values()
                .find(|o| o.role == Role::Announcement)
                .expect("one announcement");
            let prefixes: BTreeSet<String> = announcement
                .users
                .iter()
                .map(|u| scenario_prefix(u))
                .collect();
            assert_eq!(
                prefixes,
                BTreeSet::from(["09a".to_string(), "09b".to_string()]),
                "{network}"
            );
            let user_dids: BTreeSet<String> = announcement
                .users
                .iter()
                .map(|u| {
                    suite_json(&format!("{u}/resolve/input.json"))["did"]
                        .as_str()
                        .expect("a did")
                        .to_string()
                })
                .collect();
            assert_eq!(
                announcement
                    .update_for
                    .keys()
                    .cloned()
                    .collect::<BTreeSet<_>>(),
                user_dids,
                "{network}"
            );

            for (role, text, users) in spots {
                let object = needed
                    .get(text)
                    .unwrap_or_else(|| panic!("{network}: {text} is needed"));
                assert_eq!(role_name(&object.role), role, "{network}: {text}");
                assert_eq!(object.users, users, "{network}: {text}");
                assert_eq!(object.cid.to_string(), text);
            }
        }
    }

    #[test]
    fn a_network_outside_the_suite_is_refused() {
        let scratch = Scratch::new("network");
        for network in ["../x", "mainnet", ""] {
            assert!(
                matches!(
                    needed_objects(scratch.path(), network),
                    Err(CasError::UnknownNetwork(ref n)) if n == network
                ),
                "{network}"
            );
            assert!(
                matches!(
                    objects_for(scratch.path(), network, "regtest/k1/qany"),
                    Err(CasError::UnknownNetwork(ref n)) if n == network
                ),
                "{network}"
            );
            assert!(
                matches!(
                    write_object(scratch.path(), network, &cid_of(b"{}"), b"{}"),
                    Err(CasError::UnknownNetwork(_))
                ),
                "{network}"
            );
        }
        assert_eq!(
            std::fs::read_dir(scratch.path())
                .expect("the scratch directory")
                .count(),
            0,
            "nothing was written"
        );
    }

    /// regtest 06's first update, from test-suite/regtest/x1/qfgeftze/update/01/output.json.
    const REGTEST_06_UPDATE_01: &str =
        "bafkreigmx5cobn5bm2cbqgmrq5kucqu77ula6rrnayv74br4yshxznvux4";

    #[test]
    fn a_canonical_update_passes_and_a_pretty_printed_one_is_not_canonical() {
        if !test_suite_present() {
            return;
        }
        let signed =
            suite_json("regtest/x1/qfgeftze/update/01/output.json")["signedUpdate"].clone();
        let canonical = compact(&signed);
        let expected = cid(REGTEST_06_UPDATE_01);
        assert_eq!(cid_of(&canonical), expected);
        check_object(&entry(expected, Role::Update), Network::Regtest, &canonical)
            .expect("the canonical update passes");

        let pretty = serde_json::to_vec_pretty(&signed).expect("serializes");
        let pretty_cid = cid_of(&pretty);
        let error = check_object(&entry(pretty_cid, Role::Update), Network::Regtest, &pretty)
            .expect_err("pretty-printed bytes are not the canonical form");
        assert!(
            matches!(error, CasError::NotCanonical { cid, role: Role::Update } if cid == pretty_cid),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(
            message.contains(&pretty_cid.to_string()) && message.contains("update"),
            "{message}"
        );
    }

    /// regtest 05's genesis document, from test-suite/regtest/x1/qghp0w22/other.json.
    const REGTEST_05_GENESIS: &str = "bafkreiboc64uu4sitnztmb5i23piigrzktwu6nrk7gck3eecwd2tbnn6cq";

    #[test]
    fn a_genesis_document_passes_for_its_own_did_and_not_for_another() {
        if !test_suite_present() {
            return;
        }
        let genesis = compact(&suite_json("regtest/x1/qghp0w22/other.json")["genesisDocument"]);
        let expected = cid(REGTEST_05_GENESIS);
        assert_eq!(cid_of(&genesis), expected);
        let own_did = suite_json("regtest/x1/qghp0w22/resolve/input.json")["did"]
            .as_str()
            .expect("a did")
            .to_string();
        check_object(
            &entry(
                expected,
                Role::Genesis {
                    did: own_did.clone(),
                },
            ),
            Network::Regtest,
            &genesis,
        )
        .expect("the genesis document mints its own DID");

        let other_did = suite_json("regtest/x1/qfgeftze/resolve/input.json")["did"]
            .as_str()
            .expect("a did")
            .to_string();
        let error = check_object(
            &entry(
                expected,
                Role::Genesis {
                    did: other_did.clone(),
                },
            ),
            Network::Regtest,
            &genesis,
        )
        .expect_err("it mints its own DID, not another set's");
        match error {
            CasError::MintsAnotherDid {
                cid,
                expected: named,
                found,
            } => {
                assert_eq!(cid, expected);
                assert_eq!(named, other_did);
                assert_eq!(found, own_did);
            }
            other => panic!("expected MintsAnotherDid, got {other:?}"),
        }

        let error = check_object(
            &entry(expected, Role::Genesis { did: own_did }),
            Network::Mutinynet,
            &genesis,
        )
        .expect_err("on another network it mints another DID");
        assert!(
            matches!(error, CasError::MintsAnotherDid { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn raw_hash_size_and_json_are_checked_first() {
        let bytes = b"{\"a\":1}".to_vec();
        let error = check_object(
            &entry(cid_of(b"other bytes"), Role::Update),
            Network::Regtest,
            &bytes,
        )
        .expect_err("bytes under another CID");
        assert!(
            matches!(error, CasError::RawHashMismatch { .. }),
            "{error:?}"
        );

        let large = vec![b' '; MAX_DOCUMENT_BYTES + 1];
        let error = check_object(
            &entry(cid_of(&large), Role::Update),
            Network::Regtest,
            &large,
        )
        .expect_err("over the update bound");
        assert!(
            matches!(
                error,
                CasError::TooLarge { found, limit, .. }
                    if found == MAX_DOCUMENT_BYTES + 1 && limit == MAX_DOCUMENT_BYTES
            ),
            "{error:?}"
        );
        check_object(
            &entry(cid_of(&large), Role::Announcement),
            Network::Regtest,
            &large,
        )
        .expect_err("whitespace is no announcement");

        let text = b"not json".to_vec();
        let error = check_object(&entry(cid_of(&text), Role::Update), Network::Regtest, &text)
            .expect_err("not JSON");
        assert!(matches!(error, CasError::NotJson { .. }), "{error:?}");

        let empty = b"{}".to_vec();
        let error = check_object(
            &entry(cid_of(&empty), Role::Update),
            Network::Regtest,
            &empty,
        )
        .expect_err("an empty object is no update");
        assert!(
            matches!(
                error,
                CasError::Malformed {
                    role: Role::Update,
                    ..
                }
            ),
            "{error:?}"
        );
        let array = b"[]".to_vec();
        let error = check_object(
            &entry(cid_of(&array), Role::Announcement),
            Network::Regtest,
            &array,
        )
        .expect_err("an array is no announcement");
        assert!(
            matches!(error, CasError::MalformedAnnouncement { .. }),
            "{error:?}"
        );
    }

    const DID_A: &str = "did:btcr2:x1qg5kgjm0ms2e8uq949lytmjgpe7l7leuqmjq6szq99kgl5yj5wlxxxjsajl";

    fn hash(byte: u8) -> Sha256Hash {
        Sha256Hash::from([byte; 32])
    }

    /// A one-entry CAS Announcement in canonical form, mapping `did` to `update`.
    fn announcement(did: &str, update: Sha256Hash) -> Vec<u8> {
        let mut object = serde_json::Map::new();
        object.insert(
            did.to_string(),
            Value::String(URL_SAFE_NO_PAD.encode(update.as_bytes())),
        );
        compact(&Value::Object(object))
    }

    #[test]
    fn an_announcement_entry_must_be_the_update_its_set_signals() {
        let bytes = announcement(DID_A, hash(7));
        let mut needed = entry(cid_of(&bytes), Role::Announcement);
        needed.update_for.insert(DID_A.to_string(), hash(7));
        check_object(&needed, Network::Regtest, &bytes).expect("the entry agrees");

        needed.update_for.insert(DID_A.to_string(), hash(8));
        let error =
            check_object(&needed, Network::Regtest, &bytes).expect_err("the entry disagrees");
        assert!(
            matches!(error, CasError::AnnouncementDisagrees { ref did, .. } if did == DID_A),
            "{error:?}"
        );
        assert!(error.to_string().contains(DID_A), "{error}");

        let other = "did:btcr2:x1qfmlfxutk2u5qpa8gl5x63r2zf8a4gh4wyevu4gurcksgksgce9f5ywm75v";
        let mut absent = entry(cid_of(&bytes), Role::Announcement);
        absent.update_for.insert(other.to_string(), hash(7));
        let error =
            check_object(&absent, Network::Regtest, &bytes).expect_err("no entry for a user DID");
        assert!(
            matches!(error, CasError::AnnouncementDisagrees { ref did, .. } if did == other),
            "{error:?}"
        );

        // An entry that is no update hash disagrees for its own DID, and for
        // no other.
        let mixed = compact(&serde_json::json!({
            DID_A: URL_SAFE_NO_PAD.encode(hash(7).as_bytes()),
            other: 1,
        }));
        let mut needed = entry(cid_of(&mixed), Role::Announcement);
        needed.update_for.insert(DID_A.to_string(), hash(7));
        check_object(&needed, Network::Regtest, &mixed)
            .expect("another DID's malformed entry has no effect");
        needed.update_for.insert(other.to_string(), hash(7));
        let error =
            check_object(&needed, Network::Regtest, &mixed).expect_err("the entry is a number");
        assert!(
            matches!(error, CasError::AnnouncementDisagrees { ref did, .. } if did == other),
            "{error:?}"
        );

        let pretty =
            serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&bytes).expect("JSON"))
                .expect("serializes");
        let error = check_object(
            &entry(cid_of(&pretty), Role::Announcement),
            Network::Regtest,
            &pretty,
        )
        .expect_err("pretty-printed");
        assert!(
            matches!(
                error,
                CasError::NotCanonical {
                    role: Role::Announcement,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn writes_are_atomic_and_idempotent() {
        let scratch = Scratch::new("write");
        let bytes = announcement(DID_A, hash(1));
        let id = cid_of(&bytes);
        let path = scratch.path().join("signet").join(id.to_string());

        assert_eq!(
            write_object(scratch.path(), "signet", &id, &bytes).expect("first write"),
            WriteOutcome::Written
        );
        assert_eq!(std::fs::read(&path).expect("written"), bytes);
        assert_eq!(
            write_object(scratch.path(), "signet", &id, &bytes).expect("second write"),
            WriteOutcome::Unchanged
        );

        let error = write_object(scratch.path(), "signet", &id, b"other bytes")
            .expect_err("other bytes under the CID");
        assert!(
            matches!(error, CasError::Conflict { path: ref p } if p == &path.display().to_string()),
            "{error:?}"
        );
        assert_eq!(std::fs::read(&path).expect("still there"), bytes);

        let names: Vec<String> = std::fs::read_dir(scratch.path().join("signet"))
            .expect("the network directory")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, vec![id.to_string()], "no temporary file remains");
    }

    /// Write `bytes` into `dir` under `name`.
    fn put(dir: &Path, name: &str, bytes: &[u8]) {
        std::fs::write(dir.join(name), bytes).expect("the block is writable");
    }

    #[test]
    fn an_import_writes_what_is_needed_and_skips_the_rest() {
        let scratch = Scratch::new("import");
        let blocks = scratch.path().join("blocks");
        let out = scratch.path().join("out");
        std::fs::create_dir_all(blocks.join("nested")).expect("block directory");

        let present = announcement(DID_A, hash(1));
        let absent = announcement(DID_A, hash(2));
        let mut needed = BTreeMap::new();
        for bytes in [&present, &absent] {
            let object = entry(cid_of(bytes), Role::Announcement);
            needed.insert(object.cid.to_string(), object);
        }
        put(&blocks, "a.data", &present);
        put(&blocks, "b.data", &present);
        put(&blocks, "c.data", &announcement(DID_A, hash(3)));
        put(&blocks, "d.data", &[0x0a, 0x02, 0x08, 0x01]);
        put(&blocks, "e.data", &vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1]);

        let report = import_needed(&needed, Network::Regtest, "regtest", &blocks, &out)
            .expect("the block directory is read");

        let outcome = |id: Cid| {
            &report
                .objects
                .iter()
                .find(|o| o.cid == id)
                .expect("reported")
                .outcome
        };
        assert!(matches!(
            outcome(cid_of(&present)),
            Ok(WriteOutcome::Written)
        ));
        let missing = outcome(cid_of(&absent)).as_ref().expect_err("missing");
        assert!(
            matches!(missing, CasError::Missing { cid, .. } if *cid == cid_of(&absent)),
            "{missing:?}"
        );
        assert!(missing.to_string().contains(&cid_of(&absent).to_string()));

        let skipped: Vec<(String, SkipReason)> = report
            .skipped
            .iter()
            .map(|s| {
                (
                    s.path
                        .file_name()
                        .expect("a name")
                        .to_string_lossy()
                        .into_owned(),
                    s.reason,
                )
            })
            .collect();
        assert_eq!(
            skipped,
            vec![
                ("b.data".to_string(), SkipReason::SameBytesAsAnother),
                ("c.data".to_string(), SkipReason::NotNeeded),
                ("d.data".to_string(), SkipReason::NotNeeded),
                ("e.data".to_string(), SkipReason::OverBound),
                ("nested".to_string(), SkipReason::NotAFile),
            ]
        );

        let written: Vec<String> = std::fs::read_dir(out.join("regtest"))
            .expect("the output directory")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(written, vec![cid_of(&present).to_string()]);
        assert_eq!(
            std::fs::read(out.join("regtest").join(cid_of(&present).to_string())).expect("written"),
            present
        );
        let error = finish(report).expect_err("one needed object is absent");
        assert!(
            matches!(
                error,
                CasError::Incomplete {
                    failed: 1,
                    total: 2
                }
            ),
            "{error:?}"
        );

        let error = import_needed(
            &needed,
            Network::Regtest,
            "regtest",
            &scratch.path().join("absent"),
            &out,
        )
        .expect_err("no block directory");
        assert!(
            matches!(error, CasError::BlocksUnreadable { .. }),
            "{error:?}"
        );
    }

    /// The bytes of a needed object rebuilt from the vector files: a genesis
    /// document from `other.json`, an update from its `update/…/output.json`,
    /// an announcement from the update hashes its users signal.
    fn rebuilt(object: &NeededObject) -> Vec<u8> {
        let bytes = match &object.role {
            Role::Genesis { .. } => {
                compact(&suite_json(&format!("{}/other.json", object.users[0]))["genesisDocument"])
            }
            Role::Announcement => {
                let entries = object
                    .update_for
                    .iter()
                    .map(|(did, h)| {
                        (
                            did.clone(),
                            Value::String(URL_SAFE_NO_PAD.encode(h.as_bytes())),
                        )
                    })
                    .collect();
                compact(&Value::Object(entries))
            }
            Role::Update => {
                let set = test_suite_root().join(&object.users[0]).join("update");
                let mut files = vec![set.join("output.json")];
                for step in 1..=9 {
                    files.push(set.join(format!("{step:02}/output.json")));
                }
                files
                    .into_iter()
                    .filter(|f| f.is_file())
                    .map(|f| {
                        let output: Value = serde_json::from_slice(
                            &std::fs::read(f).expect("the update file is readable"),
                        )
                        .expect("JSON");
                        compact(&output["signedUpdate"])
                    })
                    .find(|bytes| cid_of(bytes) == object.cid)
                    .expect("one of the set's updates is the object")
            }
        };
        assert_eq!(cid_of(&bytes), object.cid, "{}", object.role);
        bytes
    }

    #[test]
    fn every_needed_object_rebuilt_from_the_sets_imports_and_passes_its_checks() {
        if !test_suite_present() {
            return;
        }
        let root = test_suite_root();
        for network in SUITE_NETWORK_DIRS {
            let scratch = Scratch::new(network);
            let blocks = scratch.path().join("blocks");
            let out = scratch.path().join("out");
            std::fs::create_dir_all(&blocks).expect("block directory");
            let needed = needed_objects(&root, network).expect("the needed set");
            assert!(!needed.is_empty(), "{network}: the sets need objects");
            let total = needed.len();
            let mut objects: Vec<&NeededObject> = needed.values().collect();
            let held_back = objects.pop().expect("a needed object");
            for (index, object) in objects.iter().enumerate() {
                put(&blocks, &format!("{index}.data"), &rebuilt(object));
            }

            let network_of = suite_network(network).expect("a suite network");
            let report = import_needed(&needed, network_of, network, &blocks, &out)
                .expect("the block directory is read");
            for object in &report.objects {
                if object.cid == held_back.cid {
                    assert!(
                        matches!(object.outcome, Err(CasError::Missing { .. })),
                        "{network}"
                    );
                } else {
                    assert!(
                        matches!(object.outcome, Ok(WriteOutcome::Written)),
                        "{network}: {}: {:?}",
                        object.cid,
                        object.outcome
                    );
                }
            }
            let error = finish(report).expect_err("one object is held back");
            assert!(
                matches!(
                    error,
                    CasError::Incomplete { failed: 1, total: t } if t == total
                ),
                "{network}: {error:?}"
            );

            put(&blocks, "held-back.data", &rebuilt(held_back));
            let report = import_blocks(&root, network, &blocks, &out)
                .expect("every needed object is now present");
            let written = report
                .objects
                .iter()
                .filter(|o| matches!(o.outcome, Ok(WriteOutcome::Written)))
                .count();
            assert_eq!((report.objects.len(), written), (total, 1), "{network}");
            assert_eq!(
                std::fs::read_dir(out.join(network))
                    .expect("the store directory")
                    .count(),
                total,
                "{network}"
            );
        }
    }

    /// One scripted answer: a status and a body, or `None` for a connection
    /// that fails.
    type Answer = Option<(u16, Vec<u8>)>;

    /// A gateway that answers from a table keyed by the full request URI and
    /// records every URI it is asked for, with the request's `Accept` header.
    /// It implements `execute` only, so the transport's default bounded read
    /// applies.
    #[derive(Clone, Default)]
    struct FakeGateway {
        answers: Rc<RefCell<BTreeMap<String, Answer>>>,
        seen: Rc<RefCell<Vec<String>>>,
        accepts: Rc<RefCell<Vec<Option<String>>>>,
    }

    impl FakeGateway {
        fn answer(&self, uri: &str, status: u16, body: Vec<u8>) {
            self.answers
                .borrow_mut()
                .insert(uri.to_string(), Some((status, body)));
        }

        fn fail(&self, uri: &str) {
            self.answers.borrow_mut().insert(uri.to_string(), None);
        }

        fn seen(&self) -> Vec<String> {
            self.seen.borrow().clone()
        }

        fn accepts(&self) -> Vec<Option<String>> {
            self.accepts.borrow().clone()
        }
    }

    impl BtcTransport for FakeGateway {
        fn execute(
            &self,
            req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, TransportError> {
            let uri = req.uri().to_string();
            self.seen.borrow_mut().push(uri.clone());
            self.accepts.borrow_mut().push(
                req.headers()
                    .get(http::header::ACCEPT)
                    .map(|v| v.to_str().expect("an ASCII header").to_string()),
            );
            let answer = self
                .answers
                .borrow()
                .get(&uri)
                .cloned()
                .unwrap_or_else(|| panic!("no answer for `{uri}`"));
            let (status, body) = answer
                .ok_or_else(|| TransportError::Io(std::io::Error::other("connection reset")))?;
            Ok(http::Response::builder()
                .status(status)
                .body(body)
                .expect("a valid status and body"))
        }
    }

    fn gateway_uri(id: Cid) -> String {
        format!("https://gw.example/ipfs/{id}?format=raw")
    }

    #[test]
    fn a_fetch_checks_each_answer_before_writing_it() {
        let scratch = Scratch::new("fetch");
        let good = announcement(DID_A, hash(1));
        let not_found = announcement(DID_A, hash(2));
        let wrong = announcement(DID_A, hash(3));
        let oversized = announcement(DID_A, hash(4));
        let dropped = announcement(DID_A, hash(5));
        let gone = announcement(DID_A, hash(6));
        let failed = announcement(DID_A, hash(7));
        let over_role = announcement(DID_A, hash(8));
        let mut needed = BTreeMap::new();
        for bytes in [&good, &not_found, &wrong, &oversized, &gone, &failed] {
            let object = entry(cid_of(bytes), Role::Announcement);
            needed.insert(object.cid.to_string(), object);
        }
        for bytes in [&dropped, &over_role] {
            let update = entry(cid_of(bytes), Role::Update);
            needed.insert(update.cid.to_string(), update);
        }

        let fake = FakeGateway::default();
        fake.answer(&gateway_uri(cid_of(&good)), 200, good.clone());
        fake.answer(&gateway_uri(cid_of(&not_found)), 404, Vec::new());
        fake.answer(&gateway_uri(cid_of(&gone)), 410, Vec::new());
        fake.answer(&gateway_uri(cid_of(&failed)), 500, Vec::new());
        fake.answer(&gateway_uri(cid_of(&wrong)), 200, b"{}".to_vec());
        // Over the most the client reads for one object: refused while reading.
        fake.answer(
            &gateway_uri(cid_of(&oversized)),
            200,
            vec![b' '; MAX_ANNOUNCEMENT_BYTES + 1],
        );
        // Under that, but over an update's bound: refused by the role's check.
        fake.answer(
            &gateway_uri(cid_of(&over_role)),
            200,
            vec![b' '; MAX_DOCUMENT_BYTES + 1],
        );
        fake.fail(&gateway_uri(cid_of(&dropped)));

        let gateway = IpfsGateway::new("https://gw.example", fake.clone()).expect("a usable URL");
        let report = fetch_needed(&needed, Network::Signet, "signet", &gateway, scratch.path());
        assert_eq!(
            fake.seen(),
            needed
                .values()
                .map(|o| gateway_uri(o.cid))
                .collect::<Vec<_>>(),
            "one request per needed CID, in CID order"
        );
        assert!(
            fake.accepts()
                .iter()
                .all(|a| a.as_deref() == Some("application/vnd.ipld.raw")),
            "every request asks for a raw block: {:?}",
            fake.accepts()
        );
        let outcome = |bytes: &[u8]| {
            &report
                .objects
                .iter()
                .find(|o| o.cid == cid_of(bytes))
                .expect("reported")
                .outcome
        };
        assert!(matches!(outcome(&good), Ok(WriteOutcome::Written)));
        for bytes in [&not_found, &gone] {
            assert!(
                matches!(outcome(bytes), Err(CasError::NotHeld { cid }) if *cid == cid_of(bytes)),
                "{:?}",
                outcome(bytes)
            );
        }
        assert!(
            matches!(outcome(&failed), Err(CasError::Status { status: 500, .. })),
            "{:?}",
            outcome(&failed)
        );
        assert!(
            matches!(outcome(&wrong), Err(CasError::RawHashMismatch { .. })),
            "{:?}",
            outcome(&wrong)
        );
        assert!(
            matches!(
                outcome(&oversized),
                Err(CasError::GatewayTooLarge { limit, .. }) if *limit == MAX_ANNOUNCEMENT_BYTES
            ),
            "{:?}",
            outcome(&oversized)
        );
        assert!(
            matches!(
                outcome(&over_role),
                Err(CasError::TooLarge { found, limit, .. })
                    if *found == MAX_DOCUMENT_BYTES + 1 && *limit == MAX_DOCUMENT_BYTES
            ),
            "{:?}",
            outcome(&over_role)
        );
        assert!(
            matches!(outcome(&dropped), Err(CasError::Transport { .. })),
            "{:?}",
            outcome(&dropped)
        );
        let written: Vec<String> = std::fs::read_dir(scratch.path().join("signet"))
            .expect("the output directory")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(written, vec![cid_of(&good).to_string()]);
        let error = finish(report).expect_err("seven of eight fail");
        assert!(
            matches!(
                error,
                CasError::Incomplete {
                    failed: 7,
                    total: 8
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_fetch_trims_trailing_slashes_from_the_gateway() {
        if !test_suite_present() {
            return;
        }
        let root = test_suite_root();
        let needed = needed_objects(&root, "regtest").expect("the needed set");
        assert!(!needed.is_empty(), "the regtest sets need objects");
        for url in ["https://gw.example/", "https://gw.example//"] {
            let scratch = Scratch::new("fetch-slash");
            let gateway = FakeGateway::default();
            for object in needed.values() {
                gateway.answer(&gateway_uri(object.cid), 200, rebuilt(object));
            }
            let report = fetch_objects(&root, "regtest", url, gateway.clone(), scratch.path())
                .expect("every object is served");
            assert_eq!(report.objects.len(), needed.len(), "{url}");
            assert_eq!(gateway.seen().len(), needed.len(), "{url}");
            assert!(
                gateway
                    .seen()
                    .iter()
                    .all(|u| u.starts_with("https://gw.example/ipfs/b")),
                "{url}: {:?}",
                gateway.seen()
            );
            assert_eq!(
                gateway.accepts(),
                vec![Some("application/vnd.ipld.raw".to_string()); needed.len()],
                "{url}"
            );
        }
    }

    /// Asserts that a gateway URL refusal is `expected`, made before any
    /// request, and that no message in its chain holds a part of the URL.
    fn assert_refused_without_echo(url: &str, expected: &GatewayUrlError) {
        let scratch = Scratch::new("fetch-refused");
        let gateway = FakeGateway::default();
        let error = fetch_objects(
            scratch.path(),
            "signet",
            url,
            gateway.clone(),
            scratch.path(),
        )
        .expect_err("refused");
        assert!(
            matches!(
                &error,
                CasError::GatewayUrl(e)
                    if std::mem::discriminant(e) == std::mem::discriminant(expected)
            ),
            "{url:?}: {error:?}"
        );
        let cause = std::error::Error::source(&error).expect("the rule's reason");
        assert!(cause.is::<GatewayUrlError>(), "{url:?}: {cause:?}");
        assert!(gateway.seen().is_empty(), "{url:?}: no request is made");
        for message in error.sources().map(|e| e.to_string()) {
            for part in [
                "user:pass",
                "k=v",
                "#frag",
                "gw.example",
                "gw example",
                "/a b",
            ] {
                assert!(!message.contains(part), "{url:?}: {message}");
            }
        }
    }

    #[test]
    fn a_gateway_carrying_a_credential_or_no_http_scheme_is_refused_before_any_request() {
        for (url, expected) in [
            ("https://user:pass@gw.example", GatewayUrlError::UserInfo),
            ("https://gw.example/?k=v", GatewayUrlError::Query),
            // The query is judged before the userinfo.
            ("https://user:pass@gw.example/?k=v", GatewayUrlError::Query),
            ("", GatewayUrlError::NotAUri),
            ("ftp://gw.example", GatewayUrlError::NotHttp),
            ("https://", GatewayUrlError::NotHttp),
            ("gw.example", GatewayUrlError::NotHttp),
        ] {
            assert_refused_without_echo(url, &expected);
        }
    }

    /// A fragment would swallow the appended object path and query, and the
    /// URI parser drops it, so every request would fetch the gateway's root
    /// and fail as a hash mismatch. A character the parser refuses would fail
    /// every object as a transport error although nothing was sent. Both are
    /// refused once, before any request, naming the URL's fault and not its
    /// value.
    #[test]
    fn a_gateway_with_a_fragment_or_an_invalid_uri_character_is_refused_before_any_request() {
        assert_eq!(
            http::Uri::try_from("https://gw.example#frag/ipfs/x?format=raw")
                .expect("the parser accepts a fragment")
                .to_string(),
            "https://gw.example/",
            "the URI parser drops a fragment and whatever follows it"
        );
        for (url, expected) in [
            ("https://gw.example#frag", GatewayUrlError::Fragment),
            ("https://gw.example/sub#frag/", GatewayUrlError::Fragment),
            ("https://gw example", GatewayUrlError::NotAUri),
            ("https://gw.example/a b", GatewayUrlError::NotAUri),
        ] {
            assert_refused_without_echo(url, &expected);
        }
    }

    /// Every CAS error prints a one-line message of its own. The `match` in
    /// `variant_name` forces an arm for a new variant.
    #[test]
    fn every_cas_error_message_is_one_plain_line() {
        fn variant_name(e: &CasError) -> &'static str {
            match e {
                CasError::UnknownNetwork(_) => "UnknownNetwork",
                CasError::Vector(_) => "Vector",
                CasError::RawHashMismatch { .. } => "RawHashMismatch",
                CasError::TooLarge { .. } => "TooLarge",
                CasError::NotJson { .. } => "NotJson",
                CasError::Malformed { .. } => "Malformed",
                CasError::MalformedAnnouncement { .. } => "MalformedAnnouncement",
                CasError::NotCanonical { .. } => "NotCanonical",
                CasError::MintsAnotherDid { .. } => "MintsAnotherDid",
                CasError::AnnouncementDisagrees { .. } => "AnnouncementDisagrees",
                CasError::GatewayUrl(_) => "GatewayUrl",
                CasError::BlocksUnreadable { .. } => "BlocksUnreadable",
                CasError::Missing { .. } => "Missing",
                CasError::NotHeld { .. } => "NotHeld",
                CasError::GatewayTooLarge { .. } => "GatewayTooLarge",
                CasError::Status { .. } => "Status",
                CasError::Transport { .. } => "Transport",
                CasError::Conflict { .. } => "Conflict",
                CasError::Write { .. } => "Write",
                CasError::Incomplete { .. } => "Incomplete",
            }
        }

        let c = cid(REGTEST_05_GENESIS);
        let core = Update::from_json_value(serde_json::json!({})).expect_err("no update");
        let samples: Vec<(CasError, String)> = vec![
            (
                CasError::UnknownNetwork("../x".to_string()),
                "unknown network `../x`: expected regtest, mutinynet, signet or testnet4".into(),
            ),
            (
                CasError::Vector(TargetError::UnknownNetwork("x".to_string())),
                "a test-suite set could not be read".into(),
            ),
            (
                CasError::RawHashMismatch { cid: c },
                format!("{c}: the bytes' SHA-256 is not the CID's digest"),
            ),
            (
                CasError::TooLarge {
                    cid: c,
                    found: 10,
                    limit: 9,
                },
                format!("{c}: the object is 10 bytes, over the 9-byte bound of its role"),
            ),
            (
                CasError::NotJson {
                    cid: c,
                    source: serde_json::from_str::<Value>("x").expect_err("not JSON"),
                },
                format!("{c}: the object is not JSON"),
            ),
            (
                CasError::Malformed {
                    cid: c,
                    role: Role::Update,
                    source: core,
                },
                format!("{c}: the object does not parse as the update it is needed as"),
            ),
            (
                CasError::MalformedAnnouncement {
                    cid: c,
                    source: CasAnnouncementError::NotAnObject,
                },
                format!("{c}: the object does not parse as the CAS Announcement it is needed as"),
            ),
            (
                CasError::NotCanonical {
                    cid: c,
                    role: Role::Genesis {
                        did: DID_A.to_string(),
                    },
                },
                format!(
                    "{c}: the genesis document is not in JCS form: its raw SHA-256 is not the \
                     SHA-256 of its canonical JSON"
                ),
            ),
            (
                CasError::MintsAnotherDid {
                    cid: c,
                    expected: "did:btcr2:a".to_string(),
                    found: "did:btcr2:b".to_string(),
                },
                format!("{c}: the genesis document mints did:btcr2:b, not did:btcr2:a"),
            ),
            (
                CasError::AnnouncementDisagrees {
                    cid: c,
                    did: "did:btcr2:a".to_string(),
                },
                format!(
                    "{c}: the CAS Announcement's entry for did:btcr2:a is not the update that \
                     DID's set signals"
                ),
            ),
            (
                CasError::GatewayUrl(GatewayUrlError::Query),
                "the gateway URL is not usable".into(),
            ),
            (
                CasError::BlocksUnreadable {
                    path: "/b".to_string(),
                    source: std::io::Error::other("gone"),
                },
                "/b: the block directory could not be read".into(),
            ),
            (
                CasError::Missing {
                    cid: c,
                    users: "regtest/x1/a, regtest/x1/b".to_string(),
                },
                format!("{c}: needed by regtest/x1/a, regtest/x1/b, but no block holds it"),
            ),
            (
                CasError::NotHeld { cid: c },
                format!(
                    "{c}: the gateway did not provide it (HTTP 404, 410 or 504, or no answer in time)"
                ),
            ),
            (
                CasError::GatewayTooLarge {
                    cid: c,
                    limit: MAX_ANNOUNCEMENT_BYTES,
                },
                format!("{c}: the gateway answered more than 4194304 bytes"),
            ),
            (
                CasError::Status {
                    cid: c,
                    status: 404,
                },
                format!("{c}: the gateway answered HTTP 404"),
            ),
            (
                CasError::Transport {
                    cid: c,
                    source: TransportError::Io(std::io::Error::other("reset")),
                },
                format!("{c}: the gateway request did not complete"),
            ),
            (
                CasError::Conflict {
                    path: "/o/regtest/x".to_string(),
                },
                "/o/regtest/x: already holds other bytes for this CID; delete it to capture again"
                    .into(),
            ),
            (
                CasError::Write {
                    path: "/o/regtest/x".to_string(),
                    source: std::io::Error::other("full"),
                },
                "/o/regtest/x: the CAS object could not be written".into(),
            ),
            (
                CasError::Incomplete {
                    failed: 2,
                    total: 14,
                },
                "2 of 14 needed CAS objects were not captured".into(),
            ),
        ];

        let names: BTreeSet<&str> = samples.iter().map(|(e, _)| variant_name(e)).collect();
        assert_eq!(names.len(), 20, "one sample per variant: {names:?}");
        for (error, expected) in &samples {
            crate::assert_plain_line(&error.to_string(), expected);
        }
    }

    #[test]
    fn each_role_names_itself() {
        assert_eq!(
            Role::Genesis {
                did: DID_A.to_string()
            }
            .to_string(),
            "genesis document"
        );
        assert_eq!(Role::Update.to_string(), "update");
        assert_eq!(Role::Announcement.to_string(), "CAS Announcement");
    }

    /// How a store differs from a needed set, naming every CID on either side;
    /// `None` when the store holds exactly the needed objects.
    fn store_difference(
        needed: &BTreeMap<String, NeededObject>,
        store: &DirectoryContentSource,
    ) -> Option<String> {
        let wanted: BTreeSet<String> = needed.keys().cloned().collect();
        let held: BTreeSet<String> = store.cids().map(Cid::to_string).collect();
        if wanted == held {
            return None;
        }
        let list = |cids: Vec<&String>| {
            if cids.is_empty() {
                "none".to_string()
            } else {
                cids.into_iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        Some(format!(
            "missing from the store: {}; in the store but not needed: {}",
            list(wanted.difference(&held).collect()),
            list(held.difference(&wanted).collect()),
        ))
    }

    /// The files of `dir`, by name, with their bytes.
    fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(dir)
            .expect("the directory is readable")
            .map(|entry| {
                let path = entry.expect("an entry").path();
                let name = path
                    .file_name()
                    .expect("a name")
                    .to_string_lossy()
                    .into_owned();
                (name, std::fs::read(&path).expect("the file is readable"))
            })
            .collect()
    }

    #[test]
    fn every_committed_cas_store_opens() {
        for network in SUITE_NETWORK_DIRS {
            let dir = cas_root().join(network);
            let store = DirectoryContentSource::open(&dir)
                .unwrap_or_else(|e| panic!("{network}: the committed store opens: {e}"));
            assert!(!store.is_empty(), "{network}: the store holds objects");
            assert_eq!(
                store.len(),
                tree(&dir).len(),
                "{network}: every file of the store is an object"
            );
        }
    }

    /// A set expecting an error derives what it reads from CAS through
    /// `objects_for`, and contributes nothing to `needed_objects`; the same set
    /// expecting a resolved document contributes the same object.
    #[test]
    fn needed_objects_leaves_out_a_negative_set_objects_for_derives() {
        use crate::targets::tests::{
            error_output, positive_output, scratch_suite, write_cas_cohort_set,
        };
        let suite = scratch_suite("negative-needs");
        let id = "regtest/k1/qcasneg";
        write_cas_cohort_set(&suite, id, error_output("INVALID_DID_UPDATE"));
        let announcement = Cid::from(Sha256Hash::from([0x7c; 32]));

        let objects = objects_for(&suite, "regtest", id).expect("the negative set derives");
        assert_eq!(
            objects,
            vec![NeededObject {
                cid: announcement,
                role: Role::Announcement,
                users: vec![id.to_string()],
                update_for: BTreeMap::new(),
            }]
        );
        let needed = needed_objects(&suite, "regtest").expect("the scratch suite derives");
        assert!(
            needed
                .values()
                .all(|object| !object.users.iter().any(|user| user == id)),
            "the negative set joins no exact-set entry: {needed:?}"
        );

        let positive = "regtest/k1/qcaspos";
        write_cas_cohort_set(&suite, positive, positive_output());
        let needed = needed_objects(&suite, "regtest").expect("the scratch suite derives");
        let users: Vec<&str> = needed
            .get(&announcement.to_string())
            .map(|object| object.users.iter().map(String::as_str).collect())
            .unwrap_or_default();
        assert_eq!(users, vec![positive], "only the positive set is a user");

        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    /// Every drivable set, the negatives included, derives what it reads from
    /// CAS: a whole-network capture derives each target, so one that cannot
    /// would stop it.
    #[test]
    fn every_drivable_set_derives_its_cas_objects() {
        if !test_suite_present() {
            return;
        }
        let root = test_suite_root();
        assert!(
            !targets::DRIVABLE_VECTORS.is_empty(),
            "the allow-list names sets"
        );
        let mut failures = Vec::new();
        let mut negatives = 0;
        for id in targets::DRIVABLE_VECTORS {
            let network = id.split('/').next().expect("an id has a network segment");
            if let Err(error) = objects_for(&root, network, id) {
                let chain: Vec<String> = error.sources().map(|e| e.to_string()).collect();
                failures.push(format!("{id}: {}", chain.join(": ")));
            }
            let target = targets::load(id).expect("a drivable set loads");
            if matches!(target.expected, targets::ExpectedOutcome::Error { .. }) {
                negatives += 1;
            }
        }
        assert!(
            failures.is_empty(),
            "sets whose CAS objects do not derive:\n{}",
            failures.join("\n")
        );
        assert!(negatives > 0, "the drivable sets include negatives");
    }

    /// Write a set under `root/id` whose one cohort entry (cohort `smt-11`) names
    /// the beacon `fragment` of the set's DID and update `update`. `other` and
    /// `sidecar_genesis` are the genesis documents of `other.json` and the
    /// sidecar, each left out when `None`.
    fn write_cohort_member_set(
        root: &Path,
        id: &str,
        fragment: &str,
        update: Option<u64>,
        other: Option<Value>,
        sidecar_genesis: Option<Value>,
    ) {
        use crate::targets::tests::{REGTEST_DID, entry, positive_output, write_set};
        let mut member = entry(update, 0xd1, 300, 0x5e, 310);
        member["cohort"] = serde_json::json!({ "id": "smt-11", "members": ["a", "b"] });
        member["beaconId"] = serde_json::json!(format!("{REGTEST_DID}#{fragment}"));
        let mut sidecar = serde_json::json!({});
        if let Some(genesis) = sidecar_genesis {
            sidecar["genesisDocument"] = genesis;
        }
        write_set(
            root,
            id,
            Some(serde_json::json!([member])),
            Some(sidecar),
            positive_output(),
            other.map(|genesis| serde_json::json!({ "genesisDocument": genesis })),
        );
    }

    /// A signed update in the repository, the core's golden update, so a
    /// scratch set needs no test-suite checkout for one.
    fn golden_update() -> Value {
        serde_json::from_str(include_str!(
            "../../../fixtures/spec-form/golden-signed-update.json"
        ))
        .expect("the golden update is JSON")
    }

    /// Write the golden update into the scratch set `root/id` as its update 1
    /// and return its JSON Document Hash.
    fn write_golden_update(root: &Path, id: &str) -> Sha256Hash {
        let target = root.join(id).join("update");
        std::fs::create_dir_all(&target).expect("the update directory is creatable");
        let output = serde_json::json!({ "signedUpdate": golden_update() });
        std::fs::write(
            target.join("output.json"),
            serde_json::to_vec(&output).expect("JSON"),
        )
        .expect("the update file is writable");
        Update::from_json_value(golden_update())
            .expect("the golden update parses")
            .json_document_hash()
    }

    /// Give the scratch set `root/id` a sidecar SMT Proof of its DID's leaf in
    /// a one-leaf tree, announcing `update` (a leaf with only a nonce when
    /// `None`), and make its first `signals.json` entry carry that tree's root.
    fn prove_smt_entry(root: &Path, id: &str, update: Option<Sha256Hash>) {
        use did_btcr2::test_support::smt::Tree;
        let did = Did::from_str(crate::targets::tests::REGTEST_DID).expect("the scratch DID");
        let mut tree = Tree::new();
        match update {
            Some(hash) => tree.insert(&did, None, Some(hash.as_bytes().as_slice())),
            None => tree.insert(&did, Some([0x6e; 32].as_slice()), None),
        }
        let edit = |file: &str, change: &dyn Fn(&mut Value)| {
            let path = root.join(id).join(file);
            let mut value: Value =
                serde_json::from_slice(&std::fs::read(&path).expect("the set file")).expect("JSON");
            change(&mut value);
            std::fs::write(&path, serde_json::to_vec(&value).expect("JSON")).expect("write");
        };
        edit("resolve/input.json", &|input| {
            input["resolutionOptions"]["sidecar"]["smtProofs"] =
                serde_json::json!([tree.proof(&did)]);
        });
        edit("signals.json", &|signals| {
            signals[0]["signalBytes"] = serde_json::json!(hex::encode(tree.root()));
        });
    }

    /// `smt_announcement` is a copy of the resolver's SMT Beacon rule
    /// (did-btcr2/src/operations/resolve.md:179-181), forced because the
    /// resolver keeps its rule private. Over each named sidecar it must
    /// decide as the resolver's own code does (`sidecar_smt_announcement`):
    /// both announce the same thing, or both refuse.
    ///
    /// The one intended difference is the refusal's form: the copy refuses
    /// with a sentence, where the resolver distinguishes `MISSING_UPDATE_DATA`
    /// (no proof under the root) from `INVALID_SIGNAL_DATA` (none verifies,
    /// or verifying proofs disagree); each row pins the resolver's code. A
    /// failing proof beside a verifying one is skipped by both. So is every
    /// malformed entry: each is tried alone, where both refuse, and before and
    /// after a verifying proof, where both announce its update.
    #[test]
    fn smt_announcement_agrees_with_the_resolver() {
        use did_btcr2::error::ErrorCode;
        use did_btcr2::test_support::smt::{
            COHORT_SEEDS, HONEST_UPDATE_ID, Injection, QGPAKAW4_DID, external_did, honest_cohort,
            malformed_proofs, proofs_whose_id_does_not_decode, sidecar_smt_announcement,
            update_id_only_rewrite, with_id, with_pad_bit_id,
        };
        use serde_json::json;
        let did: Did = QGPAKAW4_DID
            .parse()
            .expect("the regtest k1 qgpakaw4 DID parses");
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let root = tree.root_hash();
        let other = external_did(COHORT_SEEDS[0]);
        let bare = honest_cohort(&did, None);
        let bare_root = bare.root_hash();
        let elsewhere = honest_cohort(&did, Some(&[0x0c; 32]));
        let proof = tree.proof(&did);
        let rewrite = update_id_only_rewrite(&tree.smt_proof(&did));
        let announced: Result<Option<Sha256Hash>, ErrorCode> =
            Ok(Some(Sha256Hash::from(HONEST_UPDATE_ID)));
        let mut rows = vec![
            (
                "a verifying proof with updateId",
                json!({ "smtProofs": [proof.clone()] }),
                root,
                announced,
            ),
            (
                "a verifying proof without updateId",
                json!({ "smtProofs": [bare.proof(&did)] }),
                bare_root,
                Ok(None),
            ),
            (
                "two agreeing verifying proofs",
                json!({ "smtProofs": [proof.clone(), proof.clone()] }),
                root,
                announced,
            ),
            (
                "another cohort member's proof only",
                json!({ "smtProofs": [tree.proof(&other)] }),
                root,
                Err(ErrorCode::InvalidSignalData),
            ),
            (
                "only failing proofs",
                json!({ "smtProofs": [tree.injected_proof(&did, Injection::ExtraHash)] }),
                root,
                Err(ErrorCode::InvalidSignalData),
            ),
            (
                "a failing proof before a verifying one",
                json!({ "smtProofs": [tree.proof(&other), proof.clone()] }),
                root,
                announced,
            ),
            (
                "a failing proof after a verifying one",
                json!({ "smtProofs": [proof.clone(), tree.proof(&other)] }),
                root,
                announced,
            ),
            (
                "verifying proofs that disagree, the honest one first",
                json!({ "smtProofs": [proof.clone(), rewrite.clone()] }),
                root,
                Err(ErrorCode::InvalidSignalData),
            ),
            (
                "verifying proofs that disagree, the rewrite first",
                json!({ "smtProofs": [rewrite, proof.clone()] }),
                root,
                Err(ErrorCode::InvalidSignalData),
            ),
            (
                "a pad-bit id only",
                json!({ "smtProofs": [with_pad_bit_id(proof.clone())] }),
                root,
                Err(ErrorCode::MissingUpdateData),
            ),
            (
                "a pad-bit id beside a verifying proof",
                json!({ "smtProofs": [with_pad_bit_id(tree.proof(&other)), proof.clone()] }),
                root,
                announced,
            ),
            (
                "no smtProofs member",
                json!({}),
                root,
                Err(ErrorCode::MissingUpdateData),
            ),
            (
                "an empty smtProofs",
                json!({ "smtProofs": [] }),
                root,
                Err(ErrorCode::MissingUpdateData),
            ),
            (
                "a proof under another root",
                json!({ "smtProofs": [elsewhere.proof(&did)] }),
                root,
                Err(ErrorCode::MissingUpdateData),
            ),
            (
                "an id that is not 32 bytes",
                json!({ "smtProofs": [with_id(proof.clone(), &root.as_bytes()[..31])] }),
                root,
                Err(ErrorCode::MissingUpdateData),
            ),
            (
                "a proof that does not parse",
                json!({ "smtProofs": ["not a proof"] }),
                root,
                Err(ErrorCode::MissingUpdateData),
            ),
            (
                "a null smtProofs",
                json!({ "smtProofs": null }),
                root,
                Err(ErrorCode::InvalidOptions),
            ),
            (
                "smtProofs not an array",
                json!({ "smtProofs": 5 }),
                root,
                Err(ErrorCode::InvalidOptions),
            ),
        ];
        let undecodable = proofs_whose_id_does_not_decode(&proof)
            .into_iter()
            .map(|(name, entry)| (name.to_owned(), entry, ErrorCode::MissingUpdateData));
        let malformed = malformed_proofs(&proof)
            .into_iter()
            .map(|(name, entry, _)| (name, entry, ErrorCode::InvalidSignalData));
        let entries: Vec<_> = undecodable.chain(malformed).collect();
        for (name, entry, alone) in &entries {
            rows.push((name, json!({ "smtProofs": [entry] }), root, Err(*alone)));
            for smt_proofs in [json!([entry, proof]), json!([proof, entry])] {
                rows.push((name, json!({ "smtProofs": smt_proofs }), root, announced));
            }
        }
        for (name, sidecar, signal_root, expected) in rows {
            let core = sidecar_smt_announcement(&sidecar, signal_root, &did);
            assert_eq!(core, expected, "{name}: the resolver");
            match (smt_announcement(&sidecar, signal_root, &did), core) {
                (Ok(copy), Ok(resolver)) => assert_eq!(copy, resolver, "{name}: the announcement"),
                (Err(_), Err(_)) => {}
                (copy, resolver) => {
                    panic!("{name}: chain-capture decides {copy:?}, the resolver {resolver:?}")
                }
            }
        }
    }

    /// Asserts that `result` is the malformed-set refusal of `id`'s
    /// `signals.json` under `root` with `detail`, in one plain line.
    fn assert_malformed_entry(
        result: Result<Vec<NeededObject>, CasError>,
        root: &Path,
        id: &str,
        detail: &str,
    ) {
        let error = result.expect_err("the set is malformed");
        let CasError::Vector(inner @ TargetError::MalformedFixture { .. }) = &error else {
            panic!("not a malformed set: {error:?}");
        };
        let path = root.join(id).join("signals.json");
        crate::assert_plain_line(
            &inner.to_string(),
            &format!("{id}: {} is unusable: {detail}", path.display()),
        );
    }

    #[test]
    fn an_smt_cohort_entry_needs_its_update_and_no_announcement() {
        use crate::targets::tests::scratch_suite;
        let suite = scratch_suite("smt-update");
        let id = "regtest/k1/qsmtupd";
        write_cohort_member_set(
            &suite,
            id,
            "b",
            Some(1),
            Some(crate::targets::tests::genesis_with_beacon("SMTBeacon")),
            None,
        );
        let hash = write_golden_update(&suite, id);
        prove_smt_entry(&suite, id, Some(hash));
        let update = NeededObject {
            cid: Cid::from(hash),
            role: Role::Update,
            users: vec![id.to_string()],
            update_for: BTreeMap::new(),
        };
        assert_eq!(
            objects_for(&suite, "regtest", id).expect("the set derives"),
            vec![update.clone()]
        );
        let needed = needed_objects(&suite, "regtest").expect("the scratch suite derives");
        assert_eq!(needed.into_values().collect::<Vec<_>>(), vec![update]);

        // The same entry on a CAS Beacon also needs the CAS Announcement its
        // signal bytes name.
        let cas = "regtest/k1/qcasupd";
        write_cohort_member_set(
            &suite,
            cas,
            "b",
            Some(1),
            Some(crate::targets::tests::genesis_with_beacon("CASBeacon")),
            None,
        );
        write_golden_update(&suite, cas);
        let roles: Vec<Role> = objects_for(&suite, "regtest", cas)
            .expect("the set derives")
            .into_iter()
            .map(|object| object.role)
            .collect();
        assert_eq!(roles, vec![Role::Update, Role::Announcement]);

        // An update the sidecar carries is not read from CAS.
        let input_path = suite.join(id).join("resolve/input.json");
        let mut input: Value =
            serde_json::from_slice(&std::fs::read(&input_path).expect("input")).expect("JSON");
        input["resolutionOptions"]["sidecar"]["updates"] = serde_json::json!([golden_update()]);
        std::fs::write(&input_path, serde_json::to_vec(&input).expect("JSON")).expect("write");
        assert_eq!(
            objects_for(&suite, "regtest", id).expect("the set derives"),
            vec![]
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");

        if !test_suite_present() {
            return;
        }
        // The 11a set (cohort smt-11) carries neither its genesis document
        // nor its update in the sidecar.
        let real = format!("regtest/x1/{}", SMT_CAS_DELIVERED_IDS[0]);
        let cids: Vec<(String, &str)> = objects_for(&test_suite_root(), "regtest", &real)
            .expect("the set derives")
            .iter()
            .map(|object| (object.cid.to_string(), role_name(&object.role)))
            .collect();
        assert_eq!(
            cids,
            vec![
                (
                    "bafkreicrwva4hant374hfaoxxk2rab2wbiaxlvrjqi3upq6sruljguezdm".to_string(),
                    "genesis"
                ),
                (
                    "bafkreicgzg33mzkrwwlbrbywvccfyqlsbkz6qhstfla5gktizjhvjlqg64".to_string(),
                    "update"
                ),
            ]
        );
    }

    /// A sidecar whose `updates` or `casUpdates` is `null`, or holds an entry
    /// this tool cannot read, is an unusable set, though no signal names the
    /// entry; a set without the member derives.
    #[test]
    fn a_null_sidecar_array_or_an_unreadable_entry_makes_the_set_unusable() {
        use serde_json::json;
        let suite = crate::targets::tests::scratch_suite("sidecar-arrays");
        let id = "regtest/k1/qsidecar";
        write_cohort_member_set(
            &suite,
            id,
            "b",
            Some(1),
            Some(crate::targets::tests::genesis_with_beacon("SMTBeacon")),
            None,
        );
        let hash = write_golden_update(&suite, id);
        prove_smt_entry(&suite, id, Some(hash));
        assert!(objects_for(&suite, "regtest", id).is_ok(), "neither member");

        let input_path = suite.join(id).join("resolve/input.json");
        let original: Value =
            serde_json::from_slice(&std::fs::read(&input_path).expect("input")).expect("JSON");
        for (member, value, detail) in [
            (
                "updates",
                json!(null),
                "a sidecar member is `null`, expected an array",
            ),
            (
                "casUpdates",
                json!(null),
                "a sidecar member is `null`, expected an array",
            ),
            ("updates", json!([1]), "sidecar entry 0 does not parse: "),
            ("casUpdates", json!([1]), "sidecar entry 0 does not parse: "),
        ] {
            let mut input = original.clone();
            input["resolutionOptions"]["sidecar"][member] = value.clone();
            std::fs::write(&input_path, serde_json::to_vec(&input).expect("JSON")).expect("write");
            let error = objects_for(&suite, "regtest", id).expect_err("the set is unusable");
            let CasError::Vector(inner @ TargetError::MalformedFixture { .. }) = &error else {
                panic!("{member} {value}: not a malformed set: {error:?}");
            };
            let message = inner.to_string();
            assert!(
                message.contains(&format!("{} is unusable: {detail}", input_path.display())),
                "{member} {value}: {message}"
            );
        }
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    #[test]
    fn an_smt_cohort_entry_naming_no_update_needs_nothing() {
        use crate::targets::tests::{genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("smt-none");
        let id = "regtest/k1/qsmtnone";
        write_cohort_member_set(
            &suite,
            id,
            "b",
            None,
            Some(genesis_with_beacon("SMTBeacon")),
            None,
        );
        prove_smt_entry(&suite, id, None);
        assert_eq!(
            objects_for(&suite, "regtest", id).expect("the set derives"),
            vec![]
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");

        if !test_suite_present() {
            return;
        }
        // test-suite/regtest/x1/qtcszm9j and q2tyuy6t resolve to version 1.
        for real in ["regtest/x1/qtcszm9j", "regtest/x1/q2tyuy6t"] {
            assert_eq!(
                objects_for(&test_suite_root(), "regtest", real).expect("the set derives"),
                vec![],
                "{real}"
            );
        }
    }

    /// A positive set's SMT entry is held to what its SMT Proof announces: the
    /// update it names, none when the proof announces none, and a proof under
    /// its root at all. A set expecting an error is not held to it.
    #[test]
    fn an_smt_entry_must_name_the_update_its_proof_announces() {
        use crate::targets::tests::{error_output, genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("smt-announces");
        let smt_set = |id: &str, update: Option<u64>| {
            write_cohort_member_set(
                &suite,
                id,
                "b",
                update,
                Some(genesis_with_beacon("SMTBeacon")),
                None,
            );
        };
        let other = Sha256Hash::from([0x0d; 32]);

        // The entry names the golden update; the proof announces another.
        let wrong = "regtest/k1/qsmtwrong";
        smt_set(wrong, Some(1));
        let named = write_golden_update(&suite, wrong);
        prove_smt_entry(&suite, wrong, Some(other));
        assert_malformed_entry(
            objects_for(&suite, "regtest", wrong),
            &suite,
            wrong,
            &format!(
                "entry 0 names an update that hashes to {}, but its SMT Proof announces {}",
                hex::encode(named.as_bytes()),
                hex::encode(other.as_bytes())
            ),
        );
        assert!(
            needed_objects(&suite, "regtest").is_err(),
            "the exact set refuses it too"
        );
        std::fs::remove_dir_all(suite.join(wrong)).expect("the scratch set is removable");

        // The entry names no update; the proof announces one.
        let unnamed = "regtest/k1/qsmtunnamed";
        smt_set(unnamed, None);
        prove_smt_entry(&suite, unnamed, Some(other));
        assert_malformed_entry(
            objects_for(&suite, "regtest", unnamed),
            &suite,
            unnamed,
            &format!(
                "entry 0 names no update, but its SMT Proof announces {}",
                hex::encode(other.as_bytes())
            ),
        );
        std::fs::remove_dir_all(suite.join(unnamed)).expect("the scratch set is removable");

        // The entry names an update; the proof announces none.
        let extra = "regtest/k1/qsmtextra";
        smt_set(extra, Some(1));
        write_golden_update(&suite, extra);
        prove_smt_entry(&suite, extra, None);
        assert_malformed_entry(
            objects_for(&suite, "regtest", extra),
            &suite,
            extra,
            "entry 0 names an update, but its SMT Proof announces none",
        );
        std::fs::remove_dir_all(suite.join(extra)).expect("the scratch set is removable");

        // No proof under the entry's root: the sidecar carries none.
        let unproven = "regtest/k1/qsmtunproven";
        smt_set(unproven, None);
        assert_malformed_entry(
            objects_for(&suite, "regtest", unproven),
            &suite,
            unproven,
            "entry 0 has no sidecar SMT Proof under its root that verifies for the set's DID",
        );
        // A proof under another root does not count.
        prove_smt_entry(&suite, unproven, None);
        let signals_path = suite.join(unproven).join("signals.json");
        let mut signals: Value =
            serde_json::from_slice(&std::fs::read(&signals_path).expect("signals")).expect("JSON");
        signals[0]["signalBytes"] = serde_json::json!("5e".repeat(32));
        std::fs::write(&signals_path, serde_json::to_vec(&signals).expect("JSON")).expect("write");
        assert_malformed_entry(
            objects_for(&suite, "regtest", unproven),
            &suite,
            unproven,
            "entry 0 has no sidecar SMT Proof under its root that verifies for the set's DID",
        );
        std::fs::remove_dir_all(suite.join(unproven)).expect("the scratch set is removable");

        // Expecting an error, the same disagreement derives: the fault may be
        // what the set tests.
        let negative = "regtest/k1/qsmtnegative";
        write_cohort_member_set(
            &suite,
            negative,
            "b",
            Some(1),
            Some(genesis_with_beacon("SMTBeacon")),
            None,
        );
        let output = suite.join(negative).join("resolve/output.json");
        std::fs::write(
            &output,
            serde_json::to_vec(&error_output("INVALID_SIGNAL_DATA")).expect("JSON"),
        )
        .expect("write");
        let named = write_golden_update(&suite, negative);
        prove_smt_entry(&suite, negative, Some(other));
        assert_eq!(
            objects_for(&suite, "regtest", negative).expect("a negative set is not held to it"),
            vec![NeededObject {
                cid: Cid::from(named),
                role: Role::Update,
                users: vec![negative.to_string()],
                update_for: BTreeMap::new(),
            }]
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    #[test]
    fn a_beacon_declared_in_both_genesis_copies_has_one_type() {
        use crate::targets::tests::{genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("both-copies");
        let smt = "regtest/k1/qsmtboth";
        write_cohort_member_set(
            &suite,
            smt,
            "b",
            None,
            Some(genesis_with_beacon("SMTBeacon")),
            Some(genesis_with_beacon("SMTBeacon")),
        );
        prove_smt_entry(&suite, smt, None);
        assert_eq!(
            objects_for(&suite, "regtest", smt).expect("the copies agree"),
            vec![],
            "an SMT entry needs no announcement"
        );

        let cas = "regtest/k1/qcasboth";
        write_cohort_member_set(
            &suite,
            cas,
            "b",
            None,
            Some(genesis_with_beacon("CASBeacon")),
            Some(genesis_with_beacon("CASBeacon")),
        );
        let roles: Vec<Role> = objects_for(&suite, "regtest", cas)
            .expect("the copies agree")
            .into_iter()
            .map(|object| object.role)
            .collect();
        assert_eq!(roles, vec![Role::Announcement]);
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    #[test]
    fn genesis_copies_that_disagree_on_a_beacon_type_are_malformed() {
        use crate::targets::tests::{REGTEST_DID, genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("disagree");
        let id = "regtest/k1/qdisagree";
        write_cohort_member_set(
            &suite,
            id,
            "b",
            None,
            Some(genesis_with_beacon("SMTBeacon")),
            Some(genesis_with_beacon("CASBeacon")),
        );
        assert_malformed_entry(
            objects_for(&suite, "regtest", id),
            &suite,
            id,
            &format!(
                "entry 0 names beacon `{REGTEST_DID}#b`, which the genesis documents declare with different types"
            ),
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    /// Asserts that `result` refuses entry 0 of `id`'s `signals.json` under
    /// `root`, naming `beacon_id`, as a beacon this tool does not classify, in
    /// one plain line.
    fn assert_unclassified_entry(
        result: Result<Vec<NeededObject>, CasError>,
        root: &Path,
        id: &str,
        beacon_id: &str,
    ) {
        let error = result.expect_err("the beacon is not classified");
        let CasError::Vector(inner @ TargetError::UnclassifiedBeacon { .. }) = &error else {
            panic!("not an unclassified beacon: {error:?}");
        };
        let path = root.join(id).join("signals.json");
        crate::assert_plain_line(
            &inner.to_string(),
            &format!(
                "{id}: {}: entry 0 is a cohort signal on beacon `{beacon_id}`, which no genesis \
                 document of the set declares — this tool reads a cohort beacon's type from the \
                 genesis document only (other.json or the sidecar) and does not classify a \
                 beacon an update adds, so it cannot derive what the set reads from CAS; the set \
                 itself may be valid",
                path.display()
            ),
        );
    }

    /// A cohort entry on a beacon no genesis copy declares, such as one an
    /// update adds, is refused as a beacon this tool does not classify, not as
    /// a malformed set; so is a k1 cohort entry, whose genesis declares only
    /// Singleton Beacons. The whole network's derivation stops on it.
    #[test]
    fn a_cohort_entry_on_a_beacon_no_genesis_declares_is_unclassified() {
        use crate::targets::tests::{REGTEST_DID, genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("no-beacon");
        let unknown = "regtest/k1/qnobeacon";
        write_cohort_member_set(
            &suite,
            unknown,
            "zz",
            None,
            Some(genesis_with_beacon("SMTBeacon")),
            None,
        );
        assert_unclassified_entry(
            objects_for(&suite, "regtest", unknown),
            &suite,
            unknown,
            &format!("{REGTEST_DID}#zz"),
        );
        assert!(
            matches!(
                needed_objects(&suite, "regtest"),
                Err(CasError::Vector(TargetError::UnclassifiedBeacon { .. }))
            ),
            "the exact set stops on it too"
        );
        std::fs::remove_dir_all(suite.join(unknown)).expect("the scratch set is removable");

        // No genesis copy at all, as in a k1 set.
        let bare = "regtest/k1/qnogenesis";
        write_cohort_member_set(&suite, bare, "b", None, None, None);
        assert_unclassified_entry(
            objects_for(&suite, "regtest", bare),
            &suite,
            bare,
            &format!("{REGTEST_DID}#b"),
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    #[test]
    fn a_cohort_entry_with_no_beacon_id_is_malformed() {
        use crate::targets::tests::{genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("no-beacon-id");
        // An entry with no `beaconId`.
        let no_id = "regtest/k1/qnobeaconid";
        write_cohort_member_set(
            &suite,
            no_id,
            "b",
            None,
            Some(genesis_with_beacon("SMTBeacon")),
            None,
        );
        let signals_path = suite.join(no_id).join("signals.json");
        let mut signals: Value =
            serde_json::from_slice(&std::fs::read(&signals_path).expect("signals")).expect("JSON");
        signals[0]
            .as_object_mut()
            .expect("an entry object")
            .remove("beaconId");
        std::fs::write(&signals_path, serde_json::to_vec(&signals).expect("JSON")).expect("write");
        assert_malformed_entry(
            objects_for(&suite, "regtest", no_id),
            &suite,
            no_id,
            "entry 0 has no `beaconId` string",
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    /// A cohort entry naming a beacon of another DID is refused, although the
    /// set's genesis declares a beacon with the same fragment; so is a
    /// `beaconId` with no fragment. The set's own DID URL derives.
    #[test]
    fn a_cohort_entry_on_another_dids_beacon_is_malformed() {
        use crate::targets::tests::{genesis_with_beacon, scratch_suite};
        use did_btcr2::test_support::smt::external_did;
        let suite = scratch_suite("other-did");
        let id = "regtest/k1/qotherdid";
        write_cohort_member_set(
            &suite,
            id,
            "b",
            None,
            Some(genesis_with_beacon("CASBeacon")),
            None,
        );
        assert!(
            objects_for(&suite, "regtest", id).is_ok(),
            "the set's own beacon derives"
        );
        let signals_path = suite.join(id).join("signals.json");
        let name_beacon = |beacon_id: &str| {
            let mut signals: Value =
                serde_json::from_slice(&std::fs::read(&signals_path).expect("signals"))
                    .expect("JSON");
            signals[0]["beaconId"] = serde_json::json!(beacon_id);
            std::fs::write(&signals_path, serde_json::to_vec(&signals).expect("JSON"))
                .expect("write");
        };
        for beacon_id in [
            format!("{}#b", external_did(7).encode()),
            crate::targets::tests::REGTEST_DID.to_string(),
        ] {
            name_beacon(&beacon_id);
            assert_malformed_entry(
                objects_for(&suite, "regtest", id),
                &suite,
                id,
                &format!(
                    "entry 0 names beacon `{beacon_id}`, which is not a service of the set's DID"
                ),
            );
            assert!(
                needed_objects(&suite, "regtest").is_err(),
                "the exact set refuses `{beacon_id}` too"
            );
        }
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    #[test]
    fn a_cohort_entry_on_a_singleton_beacon_is_malformed() {
        use crate::targets::tests::{REGTEST_DID, genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("singleton-cohort");
        let id = "regtest/k1/qsingleton";
        write_cohort_member_set(
            &suite,
            id,
            "a",
            None,
            Some(genesis_with_beacon("SMTBeacon")),
            None,
        );
        assert_malformed_entry(
            objects_for(&suite, "regtest", id),
            &suite,
            id,
            &format!(
                "entry 0 names beacon `{REGTEST_DID}#a` of type `SingletonBeacon`, which carries no cohort signal"
            ),
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    /// Write a set under `root/id` whose one entry, with no `cohort`, names the
    /// beacon `fragment` of the set's DID and the golden update as update 1,
    /// signalling that update's hash; `other` is the genesis document of
    /// `other.json`. Returns the update's hash.
    fn write_singleton_set(
        root: &Path,
        id: &str,
        fragment: &str,
        other: Option<Value>,
    ) -> Sha256Hash {
        use crate::targets::tests::{REGTEST_DID, entry, positive_output, write_set};
        let mut single = entry(Some(1), 0xd2, 300, 0x5e, 310);
        single["beaconId"] = serde_json::json!(format!("{REGTEST_DID}#{fragment}"));
        write_set(
            root,
            id,
            Some(serde_json::json!([single])),
            Some(serde_json::json!({})),
            positive_output(),
            other.map(|genesis| serde_json::json!({ "genesisDocument": genesis })),
        );
        let hash = write_golden_update(root, id);
        let signals_path = root.join(id).join("signals.json");
        let mut signals: Value =
            serde_json::from_slice(&std::fs::read(&signals_path).expect("signals")).expect("JSON");
        signals[0]["signalBytes"] = serde_json::json!(hex::encode(hash.as_bytes()));
        std::fs::write(&signals_path, serde_json::to_vec(&signals).expect("JSON")).expect("write");
        hash
    }

    /// An entry without `cohort` is classified by its beacon like a cohort
    /// entry: on a CAS or SMT Beacon it is refused for the missing cohort, not
    /// for its signal bytes. On a Singleton Beacon, or on a beacon no genesis
    /// service declares (one an update adds), it is a Singleton signal.
    #[test]
    fn an_entry_without_a_cohort_is_classified_by_its_beacon() {
        use crate::targets::tests::{REGTEST_DID, genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("no-cohort");
        for kind in ["SMTBeacon", "CASBeacon"] {
            let id = "regtest/k1/qnocohort";
            write_singleton_set(&suite, id, "b", Some(genesis_with_beacon(kind)));
            assert_malformed_entry(
                objects_for(&suite, "regtest", id),
                &suite,
                id,
                &format!(
                    "entry 0 names beacon `{REGTEST_DID}#b` of type `{kind}`, but carries no `cohort`"
                ),
            );
            std::fs::remove_dir_all(suite.join(id)).expect("the scratch set is removable");
        }

        for (fragment, why) in [
            ("a", "a genesis Singleton Beacon"),
            ("added", "no genesis beacon"),
        ] {
            let id = "regtest/k1/qsingle";
            let hash =
                write_singleton_set(&suite, id, fragment, Some(genesis_with_beacon("SMTBeacon")));
            assert_eq!(
                objects_for(&suite, "regtest", id).expect("a Singleton signal derives"),
                vec![NeededObject {
                    cid: Cid::from(hash),
                    role: Role::Update,
                    users: vec![id.to_string()],
                    update_for: BTreeMap::new(),
                }],
                "{why}"
            );
            std::fs::remove_dir_all(suite.join(id)).expect("the scratch set is removable");
        }

        // Without `beaconId`, an entry without `cohort` cannot be classified.
        let id = "regtest/k1/qnobeaconid";
        write_singleton_set(&suite, id, "a", None);
        let signals_path = suite.join(id).join("signals.json");
        let mut signals: Value =
            serde_json::from_slice(&std::fs::read(&signals_path).expect("signals")).expect("JSON");
        signals[0]
            .as_object_mut()
            .expect("an entry object")
            .remove("beaconId");
        std::fs::write(&signals_path, serde_json::to_vec(&signals).expect("JSON")).expect("write");
        assert_malformed_entry(
            objects_for(&suite, "regtest", id),
            &suite,
            id,
            "entry 0 has no `beaconId` string",
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    #[test]
    fn an_entry_on_an_unknown_beacon_type_is_malformed() {
        use crate::targets::tests::{REGTEST_DID, genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("unknown-type");
        // Without `cohort`, too.
        let single = "regtest/k1/qmadeupsingle";
        write_singleton_set(
            &suite,
            single,
            "b",
            Some(genesis_with_beacon("MadeUpBeacon")),
        );
        assert_malformed_entry(
            objects_for(&suite, "regtest", single),
            &suite,
            single,
            &format!(
                "entry 0 names beacon `{REGTEST_DID}#b` of type `MadeUpBeacon`, which is not a beacon type"
            ),
        );

        let id = "regtest/k1/qmadeup";
        write_cohort_member_set(
            &suite,
            id,
            "b",
            None,
            Some(genesis_with_beacon("MadeUpBeacon")),
            None,
        );
        assert_malformed_entry(
            objects_for(&suite, "regtest", id),
            &suite,
            id,
            &format!(
                "entry 0 names beacon `{REGTEST_DID}#b` of type `MadeUpBeacon`, which is not a beacon type"
            ),
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    /// A genesis service whose `type` is not a string is refused with the
    /// `type` as written: a set of strings (which DID Core allows, and a
    /// beacon type never is), another JSON value, or none at all. The same
    /// entry on a string-typed Singleton Beacon derives its update.
    #[test]
    fn an_entry_on_a_service_whose_type_is_not_a_string_is_malformed() {
        use crate::targets::tests::{REGTEST_DID, genesis_with_beacon, scratch_suite};
        let suite = scratch_suite("non-string-type");
        let with_type = |ty: Value| {
            let mut genesis = genesis_with_beacon("SingletonBeacon");
            genesis["service"][1]["type"] = ty;
            genesis
        };

        let id = "regtest/k1/qstringtype";
        let hash = write_singleton_set(
            &suite,
            id,
            "b",
            Some(with_type(serde_json::json!("SingletonBeacon"))),
        );
        assert_eq!(
            objects_for(&suite, "regtest", id).expect("a Singleton signal derives"),
            vec![NeededObject {
                cid: Cid::from(hash),
                role: Role::Update,
                users: vec![id.to_string()],
                update_for: BTreeMap::new(),
            }]
        );

        // A cohort entry on a set naming a beacon type, and a Singleton signal
        // on a set naming none or on a number.
        let cases = [
            (
                "regtest/k1/qsettypecohort",
                serde_json::json!(["SMTBeacon"]),
                r#"["SMTBeacon"]"#,
                true,
            ),
            (
                "regtest/k1/qsettypesingle",
                serde_json::json!(["LinkedDomains", "Website"]),
                r#"["LinkedDomains","Website"]"#,
                false,
            ),
            ("regtest/k1/qnumbertype", serde_json::json!(7), "7", false),
        ];
        for (id, ty, shown, cohort) in cases {
            let genesis = with_type(ty);
            if cohort {
                write_cohort_member_set(&suite, id, "b", None, Some(genesis), None);
            } else {
                write_singleton_set(&suite, id, "b", Some(genesis));
            }
            assert_malformed_entry(
                objects_for(&suite, "regtest", id),
                &suite,
                id,
                &format!(
                    "entry 0 names beacon `{REGTEST_DID}#b` of type `{shown}`, which is not a string, so not a beacon type"
                ),
            );
        }

        // A service with no `type`.
        let untyped = "regtest/k1/quntyped";
        let mut genesis = genesis_with_beacon("SMTBeacon");
        genesis["service"][1]
            .as_object_mut()
            .expect("a service object")
            .remove("type");
        write_cohort_member_set(&suite, untyped, "b", None, Some(genesis), None);
        assert_malformed_entry(
            objects_for(&suite, "regtest", untyped),
            &suite,
            untyped,
            &format!("entry 0 names beacon `{REGTEST_DID}#b`, whose genesis service has no `type`"),
        );
        std::fs::remove_dir_all(&suite).expect("the scratch suite is removable");
    }

    #[test]
    fn the_cas_store_holds_exactly_the_needed_objects() {
        if !test_suite_present() {
            return;
        }
        let root = test_suite_root();
        for network in SUITE_NETWORK_DIRS {
            let needed = needed_objects(&root, network).expect("the sets derive a needed set");
            let store = DirectoryContentSource::open(&cas_root().join(network))
                .expect("the committed store opens");
            if let Some(difference) = store_difference(&needed, &store) {
                panic!("{network}: {difference}");
            }
        }
    }

    #[test]
    fn the_exact_set_check_names_a_missing_and_an_unneeded_object() {
        if !test_suite_present() {
            return;
        }
        let needed = needed_objects(&test_suite_root(), "regtest").expect("a needed set");
        let scratch = Scratch::new("exact-set");
        let store_dir = scratch.path().join("regtest");
        std::fs::create_dir_all(&store_dir).expect("store directory");
        for (name, bytes) in tree(&cas_root().join("regtest")) {
            put(&store_dir, &name, &bytes);
        }
        let dropped = needed.keys().next().expect("a needed object").clone();
        std::fs::remove_file(store_dir.join(&dropped)).expect("the copy holds it");
        let extra = announcement(DID_A, hash(9));
        let extra_cid = cid_of(&extra).to_string();
        put(&store_dir, &extra_cid, &extra);

        let store = DirectoryContentSource::open(&store_dir).expect("the copy opens");
        assert_eq!(
            store_difference(&needed, &store),
            Some(format!(
                "missing from the store: {dropped}; in the store but not needed: {extra_cid}"
            ))
        );

        std::fs::remove_file(store_dir.join(&extra_cid)).expect("the extra object");
        let store = DirectoryContentSource::open(&store_dir).expect("the copy opens");
        assert_eq!(
            store_difference(&needed, &store),
            Some(format!(
                "missing from the store: {dropped}; in the store but not needed: none"
            ))
        );
    }

    #[test]
    fn importing_the_committed_regtest_objects_recreates_the_store() {
        if !test_suite_present() {
            return;
        }
        let committed = tree(&cas_root().join("regtest"));
        let scratch = Scratch::new("recreate");
        let blocks = scratch.path().join("blocks");
        let out = scratch.path().join("out");
        std::fs::create_dir_all(&blocks).expect("block directory");
        for (n, bytes) in committed.values().enumerate() {
            put(&blocks, &format!("{n}.data"), bytes);
        }
        // The empty directory node a Kubo blockstore holds, and a JSON object
        // no set needs.
        put(&blocks, "dir.data", &[0x0a, 0x02, 0x08, 0x01]);
        put(&blocks, "unneeded.data", &announcement(DID_A, hash(9)));

        let report = import_blocks(&test_suite_root(), "regtest", &blocks, &out)
            .expect("every needed object imports");
        assert_eq!(report.objects.len(), committed.len());
        assert!(
            report
                .objects
                .iter()
                .all(|o| matches!(o.outcome, Ok(WriteOutcome::Written))),
            "{:?}",
            report.objects
        );
        let skipped: Vec<(String, SkipReason)> = report
            .skipped
            .iter()
            .map(|s| {
                (
                    s.path
                        .file_name()
                        .expect("a name")
                        .to_string_lossy()
                        .into_owned(),
                    s.reason,
                )
            })
            .collect();
        assert_eq!(
            skipped,
            vec![
                ("dir.data".to_string(), SkipReason::NotNeeded),
                ("unneeded.data".to_string(), SkipReason::NotNeeded),
            ]
        );
        assert!(
            tree(&out.join("regtest")) == committed,
            "the import re-creates fixtures/cas/regtest byte for byte"
        );
    }
}
