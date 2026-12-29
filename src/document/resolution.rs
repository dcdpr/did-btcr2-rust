//! The resolution types: options, sidecar data, and the result with its metadata.

use super::{Document, InitialDocument};
use crate::aggregate::{CasAnnouncement, CasUpdatesEntry};
use crate::error::Btcr2Error;
use crate::identifier::Sha256Hash;
use crate::limits;
use crate::options::{MinConf, VersionId, VersionTime};
use crate::smt::{SmtProof, SmtProofError, decoded_id};
use crate::update::{AnnouncedUpdate, Update, UpdateEntry};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{collections::HashMap, num::NonZeroU64};

mod version_id_serde {
    //! Custom serde for `NonZeroU64` ↔ ASCII string.
    //!
    //! Spec: did-btcr2/src/data-structures.md:405 — versionId is an
    //! "ASCII string representation of the version".
    //!
    //! Pattern: matches the `Sha256Hash` manual-serde precedent for
    //! `Sha256Hash` at identifier.rs:286-312.
    //!
    //! Paired round-trip test asserts that BOTH
    //! `serde_json::to_string` AND the crate's RFC 8785 canonicalizer produce `"5"`
    //! (JSON string), not `5` (JSON number).

    use serde::{Deserialize, Deserializer, Serializer};
    use std::num::NonZeroU64;

    pub fn serialize<S: Serializer>(v: &NonZeroU64, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<NonZeroU64, D::Error> {
        let s = String::deserialize(de)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// DID document resolution options.
///
/// Non-exhaustive: options are added as resolution grows, such as CAS and
/// SMT endpoints or a request budget, so outside the crate,
/// build it with `Default::default()` and assign fields.
///
/// ```compile_fail
/// use did_btcr2::document::ResolutionOptions;
/// use did_btcr2::options::MinConf;
/// // Every field, but a struct literal: refused outside this crate.
/// let _ = ResolutionOptions {
///     accept: None,
///     expand_relative_urls: false,
///     version_id: None,
///     version_time: None,
///     sidecar_data: None,
///     chain_tip_height: None,
///     min_conf: MinConf::new(1),
///     esplora_url: None,
/// };
/// ```
///
/// ```compile_fail
/// use did_btcr2::document::ResolutionOptions;
/// use did_btcr2::options::MinConf;
/// // Functional record update is a struct literal too: refused outside this crate.
/// let _ = ResolutionOptions {
///     min_conf: MinConf::new(1),
///     ..Default::default()
/// };
/// ```
///
/// ```
/// use did_btcr2::document::ResolutionOptions;
/// use did_btcr2::options::MinConf;
/// // Built from `Default`, then assigned.
/// let mut options = ResolutionOptions::default();
/// options.min_conf = MinConf::new(1);
/// assert!(options.sidecar_data.is_none());
/// ```
#[non_exhaustive]
#[derive(Debug, Default)]
pub struct ResolutionOptions {
    /// The DID Resolution `accept` option: the caller's preferred media type,
    /// as an RFC 9110 `Accept` value. Not read by this resolver: it returns
    /// one representation, `application/did`, so there is nothing to choose.
    pub accept: Option<String>,

    /// Flag which instructs a DID resolver to expand relative DID URLs
    pub expand_relative_urls: bool,

    /// `resolutionOptions.versionId`: the version of the DID document to
    /// resolve (did-btcr2/src/data-structures.md:344).
    ///
    /// Resolution still scans every beacon declared up to that version before
    /// returning it, so a signal that cannot be processed (for example
    /// `MISSING_UPDATE_DATA` or `INVALID_SIGNAL_DATA`) fails the request even
    /// for `versionId=1`.
    pub version_id: Option<VersionId>,

    /// `resolutionOptions.versionTime`: resolve the most recent version that
    /// was valid at or before this time
    /// (did-btcr2/src/data-structures.md:345). Not together with
    /// [`ResolutionOptions::version_id`]: [`Document::resolve`] refuses the
    /// pair as `INVALID_OPTIONS`.
    pub version_time: Option<VersionTime>,

    /// Data necessary for resolving a DID such as DID Update Payloads and SMT proofs
    pub sidecar_data: Option<SidecarData>,

    /// Chain tip height, the basis for every confirmation count: the
    /// `minConf` gate on each beacon signal (`tip - height + 1` against
    /// [`ResolutionOptions::min_conf`]) and `DocumentMetadata.confirmations`.
    /// Required by [`Document::resolve`]: a resolution without it is refused
    /// as `INVALID_OPTIONS` before any request, so `confirmations` is present
    /// on every resolution (did-btcr2/src/operations/resolve.md:57).
    ///
    /// Sans-I/O: the resolver does not fetch the tip. `None` is for a driver
    /// that fetches it first: the did-btcr2-client crate's `Client::resolve`
    /// asks Esplora's `/blocks/tip/height` when it is `None`.
    pub chain_tip_height: Option<u32>,

    /// `resolutionOptions.minConf`: the confirmations a beacon signal's
    /// transaction must have before the resolver processes it; `6` when not
    /// provided ([`ResolutionOptions::DEFAULT_MIN_CONF`]). A signal with fewer
    /// is skipped, whether or not the sidecar holds its update — the same
    /// rule as an unconfirmed transaction. Lowering it trades reorganisation
    /// exposure for latency; the returned `confirmations` lets a consumer
    /// judge the result.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Find Beacon Signals" and
    /// did-btcr2/src/data-structures.md:346.
    pub min_conf: Option<MinConf>,

    /// Esplora base URL the resolver formats every request from
    /// (`{base}/address/{descriptor}/txs`, `{base}/block/{hash}`). REQUIRED
    /// for resolution: `None` is `INVALID_OPTIONS` from [`Document::resolve`],
    /// because the resolver has no default endpoint — the right one depends
    /// on the DID's network, and a silent fallback would resolve a DID of
    /// another chain to its genesis document with no error. Must be an
    /// absolute HTTP(S) URI with no query string; a trailing slash is
    /// dropped. Sans-I/O caller-injected config, same category as
    /// `chain_tip_height`; the `did-btcr2-client` crate fills it from the
    /// network name.
    ///
    /// The endpoint is trusted: the resolver takes each address history it
    /// serves as complete and takes block heights and times from it, with no
    /// check against the chain, and the endpoint learns every beacon address
    /// resolved. See
    /// [the crate documentation](crate#trust-in-the-chain-data-and-content-sources).
    pub esplora_url: Option<String>,
}

impl ResolutionOptions {
    /// The `minConf` in force when the option is not provided: six, the
    /// industry threshold for treating a Bitcoin transaction as settled
    /// (resolve.md "Find Beacon Signals", footnote 3).
    pub const DEFAULT_MIN_CONF: MinConf = match MinConf::new(6) {
        Some(n) => n,
        None => unreachable!(),
    };
}

/// Spec triple per did-btcr2/src/operations/resolve.md:16-17:
/// `(didResolutionMetadata, didDocument, didDocumentMetadata)`.
///
/// Named struct — positional tuples invite swap bugs; most callers
/// want only one or two of the three fields. The clean-break choice
/// accepts that the crate is not yet published.
///
/// Non-exhaustive: members are added as the resolution result grows, so
/// outside the crate, build it with `new` and assign fields.
///
/// ```compile_fail
/// use did_btcr2::document::{
///     Document, DocumentMetadata, ResolutionMetadata, ResolutionResult,
/// };
/// // Every field, but a struct literal: refused outside this crate.
/// fn result(document: Document, document_metadata: DocumentMetadata) -> ResolutionResult {
///     ResolutionResult {
///         resolution_metadata: ResolutionMetadata::default(),
///         document,
///         document_metadata,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::document::{
///     Document, DocumentMetadata, ResolutionMetadata, ResolutionResult,
/// };
/// // Built with `new`, then assigned.
/// fn result(document: Document, document_metadata: DocumentMetadata) -> ResolutionResult {
///     let mut result = ResolutionResult::new(document, document_metadata);
///     result.resolution_metadata = ResolutionMetadata::default();
///     result.resolution_metadata.content_type = Some("application/did".to_string());
///     result
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ResolutionResult {
    /// The `didResolutionMetadata` describing the resolution process.
    pub resolution_metadata: ResolutionMetadata,
    /// The resolved DID document.
    pub document: Document,
    /// The `didDocumentMetadata` describing the resolved document.
    pub document_metadata: DocumentMetadata,
}

impl ResolutionResult {
    /// A result for `document` with `document_metadata` and default
    /// resolution metadata (no `contentType`).
    pub fn new(document: Document, document_metadata: DocumentMetadata) -> Self {
        Self {
            resolution_metadata: ResolutionMetadata::default(),
            document,
            document_metadata,
        }
    }
}

/// `didResolutionMetadata` per resolve.md:53 and data-structures.md
/// "DID Resolution Metadata". `#[non_exhaustive]` lets later work add the
/// error JSON-LD fields without a breaking change; outside the crate, build
/// it with `Default::default()` and assign fields.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct ResolutionMetadata {
    /// Media type of the resolved DID document — `contentType` on the wire
    /// (data-structures.md "DID Resolution Metadata", MUST): always
    /// `application/did`, the one representation this resolver returns.
    /// `None` only for a value built outside the resolver via `Default`.
    pub content_type: Option<String>,
}

/// `didDocumentMetadata` per adrs/0004-did-document-metadata-shape.md
/// UNION resolution:
/// - `version_id`: REQUIRED per resolve.md:55-56 and
///   data-structures.md:405. Always emitted.
/// - `confirmations`: REQUIRED per resolve.md:57 and
///   data-structures.md:402. `0` when no update was applied (the spec's
///   starting value). Present on every resolution: the resolver refuses to
///   start without a chain tip.
/// - `deactivated`: REQUIRED per both sources.
/// - `updated`: OPTIONAL per data-structures.md; ABSENT in resolve.md.
///   Always emitted as a UNION.
///
/// Non-exhaustive: members are added as the document metadata grows, so
/// outside the crate, build it with `new` and assign fields.
///
/// ```compile_fail
/// use did_btcr2::document::DocumentMetadata;
/// use std::num::NonZeroU64;
/// // Every field, but a struct literal: refused outside this crate.
/// let _ = DocumentMetadata {
///     version_id: NonZeroU64::MIN,
///     confirmations: 0,
///     deactivated: false,
///     updated: None,
/// };
/// ```
///
/// ```
/// use did_btcr2::document::DocumentMetadata;
/// use std::num::NonZeroU64;
/// // Built with `new`, which takes the version and the confirmation count.
/// let metadata = DocumentMetadata::new(NonZeroU64::MIN, 6);
/// assert_eq!(metadata.confirmations, 6);
/// assert!(!metadata.deactivated);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DocumentMetadata {
    /// Spec wire shape: ASCII string per data-structures.md:405.
    /// Custom serde — `5` (number) would silently break interop.
    #[serde(rename = "versionId", with = "version_id_serde")]
    pub version_id: std::num::NonZeroU64,

    /// Confirmations of the block holding the most recently applied unique
    /// update; `0` when none was applied. REQUIRED (resolve.md:57), so
    /// always present: the resolver refuses to start without a chain tip,
    /// and metadata without the member does not deserialize.
    pub confirmations: u32,

    /// Sourced from `contemporary_doc.fields.deactivated` after the
    /// resolver's final apply_update.
    // Always emitted (no skip_serializing_if): REQUIRED by both resolve.md:58 and data-structures.md.
    pub deactivated: bool,

    /// ISO-8601 timestamp of the most recent applied update (UNION).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub updated: Option<chrono::DateTime<chrono::Utc>>,
}

impl DocumentMetadata {
    /// Metadata for version `version_id` with `confirmations` confirmations,
    /// not deactivated, no `updated` time.
    ///
    /// The count is a parameter rather than a default: a count the caller
    /// did not compute would read as a statement about the chain.
    pub fn new(version_id: NonZeroU64, confirmations: u32) -> Self {
        Self {
            version_id,
            confirmations,
            deactivated: false,
            updated: None,
        }
    }
}

/// The sidecar's updates by JSON Document Hash
/// (did-btcr2/src/operations/resolve.md:76-78); an entry without one is left
/// out. The canonical form, and so the hash, does not tell `2` from `2.0` or
/// 2^53 from 2^53 + 1, so two entries can share a hash. Whatever their order, a
/// well-formed one then wins over one with a malformed member, and both over
/// one that is refused when a signal announces it.
pub(super) fn build_update_lookup_table(
    entries: &[UpdateEntry],
) -> HashMap<Sha256Hash, UpdateEntry> {
    let mut table: HashMap<Sha256Hash, UpdateEntry> = HashMap::new();
    for entry in entries {
        let Some(hash) = entry.json_document_hash() else {
            continue;
        };
        let keeps_held = table
            .get(&hash)
            .is_some_and(|held| held.precedence() > entry.precedence());
        if !keeps_held {
            table.insert(hash, entry.clone());
        }
    }
    table
}

/// The detail of a sidecar refused for an `updates` entry nested past the
/// document depth bound: `updates entry {index}: …`, counted from 0, when the
/// scan found which entry holds the breach.
fn sidecar_update_too_deep(entry: Option<usize>) -> String {
    match entry {
        Some(index) => {
            format!("updates entry {index}: the update nests past the document depth bound")
        }
        None => "a sidecar update nests past the document depth bound".to_string(),
    }
}

/// One entry of the sidecar's `smtProofs`, as read. Reading one never fails:
/// a malformed proof matters only when a signal carries the root it is under
/// (did-btcr2/src/operations/resolve.md:64, :179-181).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum SmtProofEntry {
    /// A well-formed SMT Proof, in `smt_lookup_table` under its decoded `id`.
    Parsed(SmtProof),
    /// A proof whose `id` decodes and that has another fault. Its `error` is
    /// in `smt_lookup_table` under `id`, as a proof that does not verify.
    Malformed {
        /// The decoded bytes of `id`.
        id: Vec<u8>,
        /// The entry, as read.
        json: Value,
        /// The proof's fault.
        error: SmtProofError,
    },
    /// An entry with no decoded `id` to find it by (resolve.md:80): not an
    /// object, or an `id` that is absent, not a string or not base64url
    /// without padding, non-zero pad bits included (resolve.md:82). The
    /// resolver ignores it.
    Ignored(Value),
}

impl From<Value> for SmtProofEntry {
    fn from(json: Value) -> Self {
        match SmtProof::from_json_value(json.clone()) {
            Ok(proof) => Self::Parsed(proof),
            Err(error) => match decoded_id(&json) {
                Ok(id) => Self::Malformed { id, json, error },
                Err(_) => Self::Ignored(json),
            },
        }
    }
}

/// The JSON of the entry, as read.
impl AsRef<Value> for SmtProofEntry {
    fn as_ref(&self) -> &Value {
        match self {
            SmtProofEntry::Parsed(proof) => proof.as_ref(),
            SmtProofEntry::Malformed { json, .. } | SmtProofEntry::Ignored(json) => json,
        }
    }
}

/// Take the sidecar member `name` out of `members`: `None` when it is absent,
/// its entries when it is an array, a refusal when it is anything else
/// (did-btcr2/src/data-structures.md:347).
fn take_array_member<E: serde::de::Error>(
    members: &mut serde_json::Map<String, Value>,
    name: &str,
) -> Result<Option<Vec<Value>>, E> {
    match members.remove(name) {
        None => Ok(None),
        Some(Value::Array(entries)) => Ok(Some(entries)),
        Some(_) => Err(E::custom(format!(
            "the sidecar member {name:?} is not an array"
        ))),
    }
}

/// Spec-form sidecar data per did-btcr2/src/data-structures.md:268-279
/// (§sidecar-data). Keyed by JSON Document Hash, NOT by Txid.
///
/// The hot-path lookups are `update_lookup_table.get(&signal_bytes)`,
/// `cas_lookup_table.get(&signal_bytes)` and `smt_lookup_table` by the
/// signal's root; all three tables are built eagerly at the parse boundary
/// via [`SidecarData::new`] / [`SidecarData::from_json_value`] (a public
/// constructor). A sidecar produced by another conformant implementation is
/// consumed without translation.
///
/// `Deserialize` is implemented manually so `update_lookup_table`,
/// `cas_lookup_table` and `smt_lookup_table` are built on every serde path and
/// can never be left stale; wire fields are `pub(crate)` as defense-in-depth.
///
/// Every way of reading a sidecar first checks its shape
/// (did-btcr2/src/data-structures.md:347): it is a JSON object, none of its
/// members is `null`, whether or not the specification defines the member, and
/// `updates`, `casUpdates` and `smtProofs`, when present, are arrays. A `null`
/// deeper than a member of the sidecar is not covered by that rule. A member
/// the specification does not define is otherwise ignored, and is not kept
/// when the sidecar is serialized.
///
/// Read text with [`SidecarData::from_json_str`]; the `Deserialize` impl and
/// [`SidecarData::from_json_value`] see a parsed value.
#[derive(Debug, Default)]
pub struct SidecarData {
    /// Spec wire-form `genesisDocument` field: the intermediate (placeholder-DID)
    /// document for an external (`x`-HRP) DID. Consumed by `external_genesis`,
    /// which bridges it into an initial document (substituting the DID and
    /// validating against the External `genesisBytes`) when no in-memory
    /// `initial_document` is supplied.
    pub(crate) genesis_document: Option<Value>,

    /// The sidecar's `updates`, every entry in sidecar order. No entry refuses
    /// the sidecar: whether it is an update is judged when a signal announces
    /// it (did-btcr2/src/operations/resolve.md:162-166), and its `sourceHash`,
    /// `targetHash`, proof and patch when it is applied (resolve.md:230-242).
    /// Kept for re-serialization; the resolver reads `update_lookup_table`.
    pub(crate) updates: Vec<UpdateEntry>,

    /// The sidecar's `casUpdates` (did-btcr2/src/data-structures.md:277-278),
    /// every entry in sidecar order. No entry refuses the sidecar: whether it
    /// is a CAS Announcement, and what it holds for the resolved DID, is judged
    /// when a signal announces it (did-btcr2/src/operations/resolve.md:174).
    /// Kept for re-serialization; the resolver reads `cas_lookup_table`.
    pub(crate) cas_updates: Option<Vec<CasUpdatesEntry>>,

    /// The sidecar's `smtProofs` (did-btcr2/src/data-structures.md:279), every
    /// entry in sidecar order. No entry refuses the sidecar: one whose `id`
    /// does not decode is ignored, and one with another fault counts as a
    /// proof that does not verify when a signal carries its root
    /// (did-btcr2/src/operations/resolve.md:80-82, :179-181). Kept for
    /// re-serialization; the resolver reads `smt_lookup_table`.
    pub(crate) smt_proofs: Option<Vec<SmtProofEntry>>,

    /// Built eagerly at the parse boundary; NOT part of the wire form.
    /// O(1) lookup on the resolver hot path (`update_lookup_table.get(&hash)`);
    /// built once per resolution. Keyed by the JSON Document Hash (JCS +
    /// SHA-256 of the full signed update, computed when the update is parsed);
    /// see [`build_update_lookup_table`]. It holds refused entries too, so a
    /// hash it has does not mean the update is usable.
    pub(crate) update_lookup_table: HashMap<Sha256Hash, UpdateEntry>,

    /// Built with the sidecar; not part of the wire form. Each `casUpdates`
    /// entry under its JSON Document Hash
    /// (did-btcr2/src/operations/resolve.md:79), an entry without one left
    /// out. It holds entries that are not CAS Announcements too, so a hash it
    /// has does not mean the announcement is usable. Entries that share a hash
    /// differ at most in how a number is written, and no number is ever an
    /// update hash, so which one is held does not matter.
    pub(crate) cas_lookup_table: HashMap<Sha256Hash, CasUpdatesEntry>,

    /// Built with the sidecar; not part of the wire form. Each `smtProofs`
    /// entry whose `id` decodes, under those bytes
    /// (did-btcr2/src/operations/resolve.md:80): the proof, or the fault of a
    /// malformed one. Entries sharing an `id` are in sidecar order. A key of
    /// any length; only a 32-byte one can equal a root.
    pub(crate) smt_lookup_table: HashMap<Vec<u8>, Vec<Result<SmtProof, SmtProofError>>>,

    /// Legacy in-memory initial document used by the `x`-HRP
    /// `external_genesis` path. Not populated from the spec wire form (that is
    /// `genesis_document`); set programmatically by callers/tests. To be
    /// removed once `external_genesis` consumes `genesis_document`.
    pub(crate) initial_document: Option<InitialDocument>,
}

/// Reads sidecar data that serde has already parsed. A parsed JSON value keeps
/// only the last of repeated member names, so text read this way
/// (`serde_json::from_str::<SidecarData>`, `from_reader`, `from_slice`) is
/// checked for a repeat among the sidecar's own members and not below them.
/// Read sidecar text with [`SidecarData::from_json_str`].
impl<'de> Deserialize<'de> for SidecarData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // The read side of the wire form, whose emit side is
        // `SidecarDataWireRef`. Only a map is visited, so an array is not read
        // positionally.
        struct SidecarVisitor;
        impl<'de> serde::de::Visitor<'de> for SidecarVisitor {
            type Value = SidecarData;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object of sidecar data members")
            }
            fn visit_map<A>(self, mut map: A) -> Result<SidecarData, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                use serde::de::Error as _;
                // The shape, before any entry is read
                // (did-btcr2/src/data-structures.md:347).
                let mut members = serde_json::Map::new();
                while let Some((name, value)) = map.next_entry::<String, Value>()? {
                    let shown = || limits::shown(&name, limits::SHOWN_TEXT_CHARS);
                    if value.is_null() {
                        return Err(A::Error::custom(format!(
                            "the sidecar member {:?} is null",
                            shown()
                        )));
                    }
                    if members.contains_key(&name) {
                        return Err(A::Error::custom(format!(
                            "the sidecar member {:?} is given more than once",
                            shown()
                        )));
                    }
                    members.insert(name, value);
                }
                let updates = take_array_member(&mut members, "updates")?;
                let cas_updates = take_array_member(&mut members, "casUpdates")?;
                let smt_proofs = take_array_member(&mut members, "smtProofs")?;
                // `from_parts` builds the three lookup tables, so a sidecar
                // read through any serde path has tables consistent with its
                // wire members.
                Ok(SidecarData::from_parts(
                    members.remove("genesisDocument"),
                    updates
                        .unwrap_or_default()
                        .into_iter()
                        .map(UpdateEntry::from)
                        .collect(),
                    cas_updates
                        .map(|entries| entries.into_iter().map(CasUpdatesEntry::from).collect()),
                    smt_proofs
                        .map(|entries| entries.into_iter().map(SmtProofEntry::from).collect()),
                ))
            }
        }
        deserializer.deserialize_map(SidecarVisitor)
    }
}

/// Private borrowing form of the sidecar's wire members, driving the manual
/// `Serialize` for [`SidecarData`]. The visitor in the `Deserialize` impl is
/// the read side: it reads the same four members, `genesisDocument`,
/// `updates`, `casUpdates` and `smtProofs`. The non-wire fields
/// (`update_lookup_table`, `cas_lookup_table`, `smt_lookup_table`,
/// `initial_document`) are simply absent here, so they can never leak onto the
/// wire.
///
/// Borrowing shape note: the Option fields are `Option<&'a T>` (populated via
/// `.as_ref()`) or, for `casUpdates` and `smtProofs`, `Option<Vec<&'a Value>>`
/// (each entry's stored JSON), NOT `&'a Option<T>`. With the latter, serde's
/// `skip_serializing_if = "Option::is_none"` would hand `Option::is_none` a
/// `&&Option<T>` and fail to compile.
#[derive(Serialize)]
struct SidecarDataWireRef<'a> {
    #[serde(rename = "genesisDocument", skip_serializing_if = "Option::is_none")]
    genesis_document: Option<&'a Value>,
    /// Each element is the corresponding update's stored signed wire JSON
    /// surfaced verbatim, an entry that is not an update included — NOT re-encoded from typed fields, so
    /// the spec-fixed shapes (e.g. `targetVersionId` as an unquoted number)
    /// survive unchanged.
    updates: Vec<&'a Value>,
    /// Each element is the corresponding entry's stored JSON, surfaced
    /// verbatim, one that is not a CAS Announcement included.
    #[serde(rename = "casUpdates", skip_serializing_if = "Option::is_none")]
    cas_updates: Option<Vec<&'a Value>>,
    /// Each element is the corresponding entry's stored JSON, surfaced
    /// verbatim, in sidecar order, a malformed or ignored proof included.
    #[serde(rename = "smtProofs", skip_serializing_if = "Option::is_none")]
    smt_proofs: Option<Vec<&'a Value>>,
}

impl Serialize for SidecarData {
    /// Emit exactly the four spec wire fields the manual `Deserialize` reads
    /// back — surfacing each `Update`'s stored wire JSON rather than
    /// re-serializing typed fields. `None` Options are omitted (never `null`);
    /// `update_lookup_table`, `cas_lookup_table`, `smt_lookup_table` and
    /// `initial_document` never appear.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        SidecarDataWireRef {
            genesis_document: self.genesis_document.as_ref(),
            updates: self.updates.iter().map(AsRef::as_ref).collect(),
            cas_updates: self
                .cas_updates
                .as_ref()
                .map(|entries| entries.iter().map(AsRef::as_ref).collect()),
            smt_proofs: self
                .smt_proofs
                .as_ref()
                .map(|entries| entries.iter().map(AsRef::as_ref).collect()),
        }
        .serialize(serializer)
    }
}

impl SidecarData {
    /// Construct from wire-form parts and build all three lookup tables, of
    /// updates, of CAS Announcements and of SMT Proofs. A proof passed here
    /// is already parsed, so none is malformed or ignored.
    pub fn new(
        genesis_document: Option<Value>,
        updates: Vec<Update>,
        cas_updates: Option<Vec<CasAnnouncement>>,
        smt_proofs: Option<Vec<SmtProof>>,
    ) -> Self {
        Self::from_parts(
            genesis_document,
            updates.into_iter().map(UpdateEntry::from).collect(),
            cas_updates.map(|entries| entries.into_iter().map(CasUpdatesEntry::from).collect()),
            smt_proofs.map(|proofs| proofs.into_iter().map(SmtProofEntry::Parsed).collect()),
        )
    }

    /// The builder [`SidecarData::new`] and the `Deserialize` impl share: it
    /// builds all three lookup tables from the wire members. Each SMT Proof
    /// goes under its decoded `id`, in entry order, a malformed one as its
    /// fault; one whose `id` does not decode is left out of the table.
    pub(super) fn from_parts(
        genesis_document: Option<Value>,
        updates: Vec<UpdateEntry>,
        cas_updates: Option<Vec<CasUpdatesEntry>>,
        smt_proofs: Option<Vec<SmtProofEntry>>,
    ) -> Self {
        let update_lookup_table = build_update_lookup_table(&updates);
        let cas_lookup_table = cas_updates
            .iter()
            .flatten()
            .filter_map(|entry| Some((entry.json_document_hash()?, entry.clone())))
            .collect();
        let mut smt_lookup_table: HashMap<Vec<u8>, Vec<Result<SmtProof, SmtProofError>>> =
            HashMap::new();
        for entry in smt_proofs.iter().flatten() {
            let (id, candidate) = match entry {
                SmtProofEntry::Parsed(proof) => (proof.id().to_vec(), Ok(proof.clone())),
                SmtProofEntry::Malformed { id, error, .. } => (id.clone(), Err(error.clone())),
                SmtProofEntry::Ignored(_) => continue,
            };
            smt_lookup_table.entry(id).or_default().push(candidate);
        }
        Self {
            genesis_document,
            updates,
            cas_updates,
            smt_proofs,
            update_lookup_table,
            cas_lookup_table,
            smt_lookup_table,
            initial_document: None,
        }
    }

    /// How many `smtProofs` entries were ignored because their `id` does not
    /// decode ([`SmtProofEntry::Ignored`]).
    pub(crate) fn ignored_smt_proof_count(&self) -> usize {
        self.smt_proofs
            .iter()
            .flatten()
            .filter(|entry| matches!(entry, SmtProofEntry::Ignored(_)))
            .count()
    }

    /// Read sidecar data from a parsed JSON [`Value`].
    ///
    /// A value that is not sidecar data (not an object, a `null` member, an
    /// `updates`, `casUpdates` or `smtProofs` that is not an array:
    /// did-btcr2/src/data-structures.md:347) is
    /// [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions) with serde_json's error as the source, as
    /// for [`SidecarData::from_json_str`]
    /// (did-btcr2/src/operations/resolve.md:76: the sidecar is a resolution
    /// option). All three lookup tables, of updates, of CAS Announcements and
    /// of SMT Proofs, are built by the parse. No entry of `updates` refuses the
    /// sidecar: a malformed one is [`ErrorCode::InvalidDidUpdate`](crate::error::ErrorCode::InvalidDidUpdate) when a signal
    /// announces it, or, for a `sourceHash`, `targetHash`, proof or patch, when
    /// the update is applied, and has no effect otherwise
    /// (did-btcr2/src/operations/resolve.md:64). No entry of `casUpdates`
    /// refuses it: one that is not a JSON object, or whose value for the
    /// resolved DID is not an update hash, is [`ErrorCode::InvalidDidUpdate`](crate::error::ErrorCode::InvalidDidUpdate)
    /// when a signal announces it (resolve.md:174), and has no effect
    /// otherwise. No entry of `smtProofs` refuses it either: a proof whose `id`
    /// does not decode is ignored (resolve.md:80-82), and one with another
    /// fault is
    /// [`ErrorCode::InvalidSignalData`](crate::error::ErrorCode::InvalidSignalData) when a signal carries its root and no
    /// other proof under that root verifies (resolve.md:181). Every entry is
    /// kept, so the sidecar re-serializes with it.
    ///
    /// `value` is already parsed, so a member name its text repeated has been
    /// reduced to its last occurrence and cannot be refused here. Read sidecar
    /// text with [`SidecarData::from_json_str`], or its bytes with
    /// [`SidecarData::from_json_slice`].
    pub fn from_json_value(value: Value) -> Result<Self, Btcr2Error> {
        serde_json::from_value(value).map_err(|e| {
            Btcr2Error::invalid_options("the sidecar does not parse as sidecar data").with_source(e)
        })
    }

    /// Read sidecar data from JSON text.
    ///
    /// A parsed JSON value keeps only the last of repeated member names, so the
    /// text is first checked for them with [`crate::json::first_repeats`]
    /// (RFC 8785 §3.1, §5). A repeat anywhere is [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions),
    /// and the detail says where it sits. Outside `genesisDocument` (the
    /// envelope, an update, `casUpdates`, `smtProofs`) the sidecar is a
    /// malformed resolution option. Inside `genesisDocument` the text is not
    /// I-JSON, so its hash cannot vouch for it, and it is refused as a sidecar
    /// Genesis Document with the wrong hash is,
    /// [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions) (did-btcr2/src/operations/resolve.md:86).
    /// The repeat is refused here, before its hash is computed, because the
    /// parsed value has already lost it. Text that is not JSON, or JSON that
    /// is not sidecar data (an array included), is
    /// [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions) too
    /// (did-btcr2/src/operations/resolve.md:76).
    ///
    /// Before anything else the text's nesting is scanned
    /// ([`crate::limits::text_depth_breach`]). Sidecar text may nest
    /// [`crate::limits::SIDECAR_TEXT_EXTRA_DEPTH`] levels around a document
    /// (the sidecar object, `updates`, an update, its `patch`, an operation),
    /// so a genesis document 65 to 68 deep passes the scan. It is judged when
    /// the DID is resolved, by its hash before its structure:
    /// [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions) when the hash differs, the document
    /// bound's [`ErrorCode::InvalidDidDocument`](crate::error::ErrorCode::InvalidDidDocument) when it matches. Text nested past
    /// that is refused here with [`crate::limits::LimitBreach::Depth`] as the
    /// cause, before any hash, since text past serde_json's own nesting limit
    /// cannot be parsed to be hashed. Under `genesisDocument` that refusal is
    /// [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions), whether or not the document's hash would
    /// be the DID's genesis bytes; a genesis document that deep has no
    /// resolution from either origin, and content retrieved by its hash gets
    /// [`ErrorCode::InvalidDidDocument`](crate::error::ErrorCode::InvalidDidDocument).
    ///
    /// When the text has more than one fault, a nesting depth past the
    /// document bound wins over every other fault, whatever the order of the
    /// members. It is [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions) wherever it sits, and the
    /// detail says where: it names the entry of `updates`
    /// (`updates entry 2: …`) or the genesis document. Text nested past
    /// serde_json's own limit cannot be parsed to find its other faults, so the
    /// same order holds at every depth. Below that, a fault of the sidecar
    /// itself wins over a repeat inside `genesisDocument`: text that is not
    /// JSON, then a repeat outside the genesis document, then JSON that is not
    /// sidecar data, and only then a repeat inside it.
    ///
    /// # Exception to checking contents only where they are used
    ///
    /// The specification checks a sidecar's contents only where resolution uses
    /// them, and unused sidecar data has no effect on the result
    /// (did-btcr2/src/data-structures.md:347,
    /// did-btcr2/src/operations/resolve.md:64). This crate departs from that in
    /// four cases, in which the text is refused whole as
    /// [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions), before any entry is judged, even when the
    /// fault sits in an entry no signal names or in a member the specification
    /// does not define:
    ///
    /// - It repeats a member name. A parsed value keeps only the last of two
    ///   equal names, so an entry that repeats one has no reliable JSON
    ///   Document Hash to be found by (RFC 8785 §3.1 requires I-JSON).
    /// - It nests past the bound. serde_json parses no text nested deeper than
    ///   127 levels.
    /// - It holds a number with no finite double, such as `1e400`. serde_json
    ///   refuses to parse it, unless a crate in the build turns on serde_json's
    ///   `arbitrary_precision` feature: the sidecar is then read, and an update
    ///   or a CAS Announcement that holds one has no JSON Document Hash, so no
    ///   signal can name it.
    /// - It holds a string or a member name with a `\u` escape for a lone
    ///   surrogate. serde_json refuses to parse it.
    ///
    /// The last two follow the grammar of RFC 8259, but neither is I-JSON, so
    /// no update or CAS Announcement that holds one has a hash a signal could
    /// carry. An update or a CAS Announcement fetched by its hash is judged on
    /// its own, and for these faults it is [`ErrorCode::InvalidDidUpdate`](crate::error::ErrorCode::InvalidDidUpdate).
    ///
    /// The detail can quote serde_json's message about the text. A server that
    /// must not echo client text in an error should classify the text itself,
    /// as `did-btcr2-resolver-http` does for a POST body.
    ///
    /// Bytes not yet checked as UTF-8, such as a file's contents, are read
    /// with [`SidecarData::from_json_slice`], which runs the same steps.
    pub fn from_json_str(text: &str) -> Result<Self, Btcr2Error> {
        Self::from_json_slice(text.as_bytes())
    }

    /// Read sidecar data from JSON text given as bytes, such as a file's
    /// contents.
    ///
    /// The steps of [`SidecarData::from_json_str`], with the nesting scan run
    /// on the bytes before they are checked as UTF-8: text nested past the
    /// document bound gets the depth refusal, with the detail of the member it
    /// sits under, whether or not it is UTF-8. Bytes that are not UTF-8 and
    /// not nested past the bound are not JSON text (RFC 8259 §8.1):
    /// [`ErrorCode::InvalidOptions`](crate::error::ErrorCode::InvalidOptions), with the UTF-8 decoder's error as the
    /// source. The faults that refuse the whole sidecar although the entry that
    /// has them is not used, and why they are an exception, are described
    /// there.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, Btcr2Error> {
        if let Some(breach) = limits::text_depth_breach(bytes, limits::SIDECAR_TEXT_EXTRA_DEPTH) {
            let error = if breach.is_under(&["genesisDocument"]) {
                Btcr2Error::invalid_options(
                    "the sidecar genesis document nests past the document depth bound",
                )
            } else if breach.is_under(&["updates"]) {
                Btcr2Error::invalid_options(sidecar_update_too_deep(
                    breach.element().filter(|_| breach.members().len() == 1),
                ))
            } else {
                Btcr2Error::invalid_options("the sidecar nests past the document depth bound")
            };
            return Err(error.with_source(limits::LimitBreach::Depth {
                limit: limits::MAX_DOCUMENT_DEPTH,
            }));
        }
        let text = std::str::from_utf8(bytes).map_err(|e| {
            Btcr2Error::invalid_options("the sidecar is not JSON: it is not UTF-8 text")
                .with_source(e)
        })?;
        let repeats = crate::json::first_repeats(text.as_bytes(), &["genesisDocument"])
            .map_err(|e| Btcr2Error::invalid_options("the sidecar is not JSON").with_source(e))?;
        if let Some(pointer) = repeats.outside {
            let pointer = limits::shown_pointer(&pointer, limits::SHOWN_TEXT_CHARS);
            return Err(Btcr2Error::invalid_options(format!(
                "the sidecar is not I-JSON: the member name at `{pointer}` is given more than once"
            )));
        }
        let data = serde_json::from_str::<Self>(text).map_err(|e| {
            Btcr2Error::invalid_options("the sidecar does not parse as sidecar data").with_source(e)
        })?;
        if let Some(pointer) = repeats.inside {
            let pointer = limits::shown_pointer(&pointer, limits::SHOWN_TEXT_CHARS);
            return Err(Btcr2Error::invalid_options(format!(
                "the sidecar genesis document is not I-JSON: the member name at `{pointer}` is given more than once"
            )));
        }
        Ok(data)
    }

    /// Rebuild the lookup table from `self.updates`, after `updates` changed
    /// ([`SidecarData::push_update`] calls it). Every constructor and serde
    /// path already builds it.
    pub fn rebuild_lookup_table(&mut self) {
        self.update_lookup_table = build_update_lookup_table(&self.updates);
    }

    /// Append a signed update to the sidecar and rebuild the lookup table.
    ///
    /// This method is dedup-on-hash by design: it skips the append if a
    /// well-formed update with the same [`Update::json_document_hash`] is
    /// already present (the resolver collapses dupes, but a clean file is
    /// preferred). A malformed entry of that hash does not count: the resolver
    /// could not apply it. It preserves
    /// `genesis_document` (and the other wire fields) untouched, so the CLI — a
    /// separate crate that cannot reach the `pub(crate)` wire fields — can
    /// accumulate the update chain without dropping an external DID's genesis.
    pub fn push_update(&mut self, update: Update) {
        if self
            .updates
            .iter()
            .filter(|held| {
                matches!(
                    held,
                    UpdateEntry::Announceable(AnnouncedUpdate::WellFormed(_))
                )
            })
            .any(|held| held.json_document_hash() == Some(update.json_document_hash()))
        {
            return;
        }
        self.updates.push(update.into());
        self.rebuild_lookup_table();
    }

    /// The highest `targetVersionId` among this sidecar's updates, paired
    /// with the JSON Document Hash ([`Update::json_document_hash`]) of the
    /// update that carries it, or `None` when the sidecar holds no update.
    /// When several updates share that `targetVersionId`, the last of them in
    /// `updates` order. A DID controller MUST NOT announce while a fresh
    /// resolution returns a `versionId` below this `targetVersionId`
    /// (did-btcr2/src/operations/update.md:63).
    ///
    /// An entry counts as soon as it has a hash and a `targetVersionId` that is
    /// a positive integer, although resolution could not apply it. That
    /// includes an integer written as `2.0` or `2e0`, which resolution refuses:
    /// RFC 8785 writes it `2`, so the entry has the hash of the update that was
    /// announced as `2`. The hash of an entry that counts may already be
    /// announced, and skipping it would let a controller sign a second update
    /// for the same version, which is `LATE_PUBLISHING` for good once both are
    /// confirmed. An entry with no JSON Document Hash (a number with no finite
    /// double) does not count: an announcement commits to a hash, so it cannot
    /// have been announced.
    pub fn highest_announced_update(&self) -> Option<(NonZeroU64, Sha256Hash)> {
        self.updates
            .iter()
            .filter_map(UpdateEntry::announceable_head)
            .max_by_key(|(target_version_id, _)| *target_version_id)
    }
}
