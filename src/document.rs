#![warn(clippy::unwrap_used)]
//! Panic-sweep policy: legitimately fallible sites use Result;
//! type-system-guaranteed sites use `.expect("<invariant>")` with a structural
//! justification. Test code is exempted via clippy.toml's `allow-unwrap-in-tests`.

use crate::aggregate::{CasAnnouncement, CasUpdatesEntry};
use crate::beacon::{AddressExt as _, Beacon, BeaconType};
use crate::canonical_hash::CanonicalHash;
use crate::cryptosuite::CryptoSuite;
use crate::error::{Btcr2Error, ErrorCode};
use crate::identifier::{Did, DidComponents, DidVersion, IdType, Network, Sha256Hash};
use crate::key::{PublicKey, PublicKeyExt as _};
use crate::options::{MinConf, VersionId, VersionTime};
use crate::smt::{SmtProof, SmtProofError, decoded_id};
use crate::verification::{
    EmbeddedVerificationMethod, VerificationMethod, VerificationMethodId, VerificationRelationship,
};
use crate::zcap::proof::{CryptoSuiteName, ProofInner, ProofType};
use crate::zcap::{derive_root_capability, proof::ProofPurpose};
use crate::{
    identifier::TryNetworkExt,
    json_tools, limits,
    resolver::{MAX_BEACONS, Resolver},
    update::{AnnouncedUpdate, UnsecuredUpdate, Update, UpdateEntry},
};
use chrono::{DateTime, Utc};
use esploda::bitcoin::Address;
use json_patch::{Patch, PatchOperation};
use onlyerror::Error;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{collections::HashMap, num::NonZeroU64, str::FromStr};

const DID_CORE_V1_1_CONTEXT: &str = "https://www.w3.org/ns/did/v1.1";
const BTCR2_V1_CONTEXT: &str = "https://btcr2.dev/context/v1";

// The genesis-document placeholder DID. Externally-prepared intermediate
// documents are authored with this placeholder in every `id` position; binding
// to a real DID substitutes it for the encoded `did:btcr2:…` string. Spec:
// did-btcr2/src/data-structures.md:90-91, terminology.md:148-149.
const DID_PLACEHOLDER: &str = "did:btcr2:_";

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

/// Why a DID document failed to parse or to be generated, inside the crate.
/// Callers see a [`Btcr2Error`]: the one `From` below gives each variant its
/// code, and the variant stays reachable as the error's source.
#[derive(Error, Debug)]
pub(crate) enum Error {
    /// The document text is not JSON.
    #[error("the DID document is not JSON")]
    JsonParse(#[from] serde_json::Error),

    /// A member of the document is missing or has the wrong shape.
    #[error("a member of the DID document is missing or malformed")]
    JsonValue(#[from] json_tools::JsonError),

    /// A check inside the parse raised a spec error itself.
    #[error("the DID document is invalid")]
    Spec(#[from] Btcr2Error),

    /// A key-based DID unexpectedly yielded no genesis public key.
    ///
    /// Structurally unreachable — the key-based generation paths are only
    /// entered for `IdType::Key` DIDs via [`InitialDocument::from_did`] — but modeled as a
    /// typed error rather than a panic so hostile input can never trigger an
    /// abort on the generation path.
    #[error("key-based DID has no genesis public key")]
    MissingGenesisKey,
}

/// The one classification of a document failure. The input is a document,
/// so a failure inside it is `INVALID_DID_DOCUMENT`, with the reason kept as
/// the source; a spec error raised inside the parse passes through as it is.
/// A DID inside the document that does not parse makes the document
/// malformed: it is not the DID an operation was asked to resolve, so it is
/// never `INVALID_DID` or `METHOD_NOT_SUPPORTED` itself; the classified
/// identifier failure (that `INVALID_DID` or `METHOD_NOT_SUPPORTED`) is the
/// source. It arrives only as `JsonError::DidMember`, never through the
/// `Spec` pass-through. A key-based DID without a genesis key is this
/// crate's own invariant failing, `INTERNAL_ERROR`.
impl From<Error> for Btcr2Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Spec(e) => e,
            Error::JsonValue(json_tools::JsonError::DidMember(e)) => {
                Btcr2Error::invalid_did_document(
                    "a DID-valued member of the document is not a valid DID",
                )
                .with_source(e)
            }
            Error::JsonValue(e) => Btcr2Error::invalid_did_document(
                "a member of the DID document is missing or malformed",
            )
            .with_source(e),
            Error::JsonParse(e) => {
                Btcr2Error::invalid_did_document("the DID document is not JSON").with_source(e)
            }
            Error::MissingGenesisKey => {
                Btcr2Error::internal_error("a key-based DID has no genesis public key")
            }
        }
    }
}

/// A genesis document that fails the DID Core structure checks, as
/// `INVALID_DID_DOCUMENT` with the reason as its source (resolve.md:101). A
/// parse failure is already `INVALID_DID_DOCUMENT` and is kept as it is.
fn not_conformant(err: Btcr2Error) -> Btcr2Error {
    if err.code() == ErrorCode::InvalidDidDocument {
        err
    } else {
        Btcr2Error::invalid_did_document("the genesis document is not a conformant DID document")
            .with_source(err)
    }
}

/// Refuses an initial document whose `id` is not `did`, as
/// `INVALID_DID_DOCUMENT`.
///
/// DID Resolution requires the `id` of a resolved DID document to be string
/// equal to the DID that was resolved. A k1 initial document is rendered with
/// the DID as its `id`; an x1 one is whatever the genesis document holds after
/// the placeholder is replaced, and a genesis document that names another DID
/// still hashes to an x1 DID of its own. Every x1 genesis path, creation
/// included, runs this check. [`Did`] equality compares the encoded string.
fn check_genesis_id(initial: &InitialDocument, did: &Did) -> Result<(), Btcr2Error> {
    if initial.fields.id != *did {
        return Err(Btcr2Error::invalid_did_document(format!(
            "the genesis document's id is `{}` after placeholder substitution, not the DID `{}`",
            initial.fields.id.encode(),
            did.encode()
        )));
    }
    Ok(())
}

/// Rejects an update whose patch changes the DID document `id`.
///
/// The DID document identifier is immutable across an update (update.md
/// identifier immutability). The comparison is between the document before
/// and after the patch, not against the DID: on resolve, the document a
/// resolution starts from already has the DID as its `id`
/// ([`check_genesis_id`] on the x1 paths, the rendered template for k1), so an
/// unchanged `id` is the DID, and resolve.md:238's "`current_document.id`
/// equals `did`" holds for every version. The comparison is on the raw JSON
/// values, before any typed parse: the typed parse decodes `id` as a
/// did:btcr2 identifier, so an `id` rewritten to a DID-Core-valid but
/// non-bech32 value would otherwise surface as an encoding error instead of
/// the id change it is.
fn check_id_unchanged(before: &Value, after: &Value) -> Result<(), Btcr2Error> {
    if after.get("id") != before.get("id") {
        return Err(Btcr2Error::invalid_did_update(
            "update may not change the DID document id",
        ));
    }
    Ok(())
}

/// Apply `ops` to `doc` one operation at a time, refusing a patch over
/// [`limits::MAX_PATCH_OPERATIONS`] and any operation that leaves `doc` past
/// the document bounds ([`limits::check_document`]). `doc` is always the
/// caller's clone.
///
/// Checking after each operation bounds what a hostile patch can allocate:
/// the document can exceed the size limit by at most one operation's effect
/// (a `copy` at most doubles it; an `add` or `replace` adds the size of the
/// value the update carried). One call with a check afterwards would already
/// have built the 2^n-fold document.
///
/// Every failure is `INVALID_DID_UPDATE` (did-btcr2/src/operations/update.md:
/// the patch must apply; did-btcr2/src/operations/resolve.md applies it the
/// same way).
fn apply_patch_bounded(doc: &mut Value, ops: &[PatchOperation]) -> Result<(), Btcr2Error> {
    if ops.len() > limits::MAX_PATCH_OPERATIONS {
        return Err(Btcr2Error::invalid_did_update(format!(
            "the update's JSON Patch has {} operations; the limit is {}",
            ops.len(),
            limits::MAX_PATCH_OPERATIONS
        )));
    }
    for (i, op) in ops.iter().enumerate() {
        // Each operation is applied alone, so json-patch numbers it 0: the
        // index stays in the own detail and the failure kind is the source.
        json_patch::patch(doc, std::slice::from_ref(op)).map_err(|e| {
            Btcr2Error::invalid_did_update(format!(
                "unable to apply JSON Patch: operation '/{i}' failed at path '{}'",
                limits::shown_pointer(&e.path.to_string(), limits::SHOWN_TEXT_CHARS)
            ))
            .with_source(e.kind)
        })?;
        // remove and test never grow a document, so the walk after them is skipped.
        if !matches!(op, PatchOperation::Remove(_) | PatchOperation::Test(_)) {
            limits::check_document(doc).map_err(|breach| {
                Btcr2Error::invalid_did_update(format!("JSON Patch operation {i}"))
                    .with_source(breach)
            })?;
        }
    }
    Ok(())
}

/// The signed update: `signed_json` with `proof` inserted as its `proof` member, parsed back
/// through [`Update::from_json_value`] so the result is exactly what a verifier reads. A
/// failure here is an inconsistency in the update just built; its cause is kept as the source.
fn assemble_signed_update(
    mut signed_json: Value,
    proof: &impl serde::Serialize,
) -> Result<Update, Btcr2Error> {
    if let Value::Object(map) = &mut signed_json {
        map.insert(
            "proof".to_string(),
            serde_json::to_value(proof).map_err(|e| {
                Btcr2Error::invalid_did_update("failed to serialize proof").with_source(e)
            })?,
        );
    }
    Update::from_json_value(signed_json).map_err(|e| {
        Btcr2Error::invalid_did_update("constructed signed update failed to parse").with_source(e)
    })
}

/// The JSON Document Hash of a genesis document, a failure to canonicalize it
/// reported as `INVALID_DID_DOCUMENT`. The document was parsed through the
/// I-JSON check, so the failure is not expected; it is reported, not assumed
/// away.
fn genesis_hash(doc: &impl CanonicalHash) -> Result<Sha256Hash, Btcr2Error> {
    doc.hash().map_err(|e| {
        Btcr2Error::invalid_did_document("the genesis document is not I-JSON").with_source(e)
    })
}

/// Refuse an initial document past the document bounds
/// ([`limits::check_document`]). Resolution and x1 creation both call this on
/// the same post-substitution document, so creation never returns a DID that
/// resolution rejects.
fn check_genesis_bounds(initial: &InitialDocument) -> Result<(), Btcr2Error> {
    limits::check_document(&initial.json_data).map_err(|breach| {
        Btcr2Error::invalid_did_document("the genesis document is past a document bound")
            .with_source(breach)
    })
}

/// The genesis document of a resolution, or the hash of one the caller must
/// be asked for.
// Unboxed: the value is consumed as soon as genesis_for_resolve returns it.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum GenesisSource {
    /// Generated (k1) or supplied by the sidecar (x1), judged and bounded.
    Established(InitialDocument),
    /// An x1 DID whose sidecar has no genesis document: its `genesis_bytes`.
    Pending(Sha256Hash),
}

/// The refusal of an x1 resolution whose sidecar has no genesis document,
/// where nothing can ask the caller for it ([`Document::resolve`] asks the
/// caller instead): with no CAS to retrieve it from, the Genesis Document is
/// not available from CAS, `MISSING_GENESIS_DOCUMENT` (resolve.md:87,
/// update-data-distribution.md:60).
fn genesis_not_supplied(genesis_hash: Sha256Hash) -> Btcr2Error {
    Btcr2Error::missing_genesis_document(genesis_hash)
}

/// Where an `x1` genesis document came from, which decides the order of its
/// checks and the code of a hash mismatch (resolve.md:86-87).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GenesisOrigin {
    /// The caller's `sidecar.genesisDocument`, a resolution option.
    Sidecar,
    /// Content the caller supplied for `genesis_bytes`, retrieved from CAS.
    Content,
}

/// The refusal of a genesis document that is not a JSON object
/// (resolve.md:86-87, `INVALID_DID_DOCUMENT` from either origin).
fn genesis_not_an_object() -> Btcr2Error {
    Btcr2Error::invalid_did_document("the Genesis Document is not a JSON object")
}

/// The checks an `x1` genesis document gets once it is a JSON value, in the
/// order and with the codes resolve.md:86-87 give its `origin`, then its
/// structure (resolve.md:101, `INVALID_DID_DOCUMENT`) and its bridging into
/// the initial document by substituting the DID for the placeholder.
///
/// - [`GenesisOrigin::Sidecar`] (resolve.md:86): the hash first, a mismatch
///   `INVALID_OPTIONS` (the option is not the document the DID committed
///   to); then the shape, a matching document that is not a JSON object
///   `INVALID_DID_DOCUMENT`.
/// - [`GenesisOrigin::Content`] (resolve.md:87): the shape first, then the
///   hash, both `INVALID_DID_DOCUMENT`.
///
/// For both, the numbers (I-JSON) are checked before the hash.
fn initial_from_genesis_value(
    did: &Did,
    hash: Sha256Hash,
    genesis: &Value,
    origin: GenesisOrigin,
) -> Result<InitialDocument, Btcr2Error> {
    // A sidecar document's fault before the hash matches is the option's
    // (INVALID_OPTIONS); content retrieved by the hash is the committed
    // document's (INVALID_DID_DOCUMENT).
    let refuse = |detail: &str| match origin {
        GenesisOrigin::Sidecar => Btcr2Error::invalid_options(detail.to_string()),
        GenesisOrigin::Content => Btcr2Error::invalid_did_document(detail.to_string()),
    };
    if origin == GenesisOrigin::Content && !genesis.is_object() {
        return Err(genesis_not_an_object());
    }
    // Hash the document AS SHIPPED and compare it to `genesis_bytes` before
    // anything else reads it. The genesis bytes are the hash of the document
    // as created, before any substitution, so a genesis document that
    // spells its own full DID somewhere is not judged on a
    // reverse-substituted copy. Numbers first: RFC 8785 writes 2^53 + 1 as
    // 2^53, so a relay could otherwise match the hash. The hash of a sidecar
    // document holding such a number cannot vouch for it, so it is refused
    // as a sidecar hash mismatch is (INVALID_OPTIONS, resolve.md:86).
    let not_i_json = match origin {
        GenesisOrigin::Sidecar => "the genesisDocument is not I-JSON",
        GenesisOrigin::Content => "the genesis document is not I-JSON",
    };
    crate::jcs::check_numbers(genesis).map_err(|e| refuse(not_i_json).with_source(e))?;
    let shipped = crate::jcs::hash(genesis).map_err(|e| refuse(not_i_json).with_source(e))?;
    if shipped != hash {
        return Err(refuse(
            "the genesisDocument does not match the DID's genesis hash: the document's JCS \
             SHA-256 differs from the hash committed in the identifier",
        ));
    }
    if !genesis.is_object() {
        return Err(genesis_not_an_object());
    }
    // resolve.md:101 and resolve.md:136: the committed document must be a
    // conformant DID document whose beacon endpoints are Beacon
    // Addresses, else INVALID_DID_DOCUMENT. The network is this
    // DID's own.
    let intermediate =
        IntermediateDocument::from_json_value(genesis.clone(), did.components().network())
            .map_err(not_conformant)?;
    // Then "Establish current_document": every placeholder replaced
    // with the DID in the serialized document.
    intermediate.into_initial(did)
}

/// Sealed marker for the two modes a DID document is parsed in: resolved
/// (`T = Did`) or intermediate (`T = String`, placeholder `id`).
mod document_mode {
    pub trait Sealed {}
    impl Sealed for crate::identifier::Did {}
    impl Sealed for String {}
}

/// Selects how a document's `id` is read (a [`Did`], or the placeholder text
/// of an intermediate document) and how a service `id` is resolved against it.
pub(crate) trait DocumentMode: document_mode::Sealed + Sized {
    /// Read the document's `id` member. A resolved document's `id` must
    /// parse as a did:btcr2 DID; a failure is a member error of the document
    /// (`JsonError::DidMember`), never the `INVALID_DID` of the DID itself.
    fn parse_id(s: &str) -> Result<Self, json_tools::JsonError>;

    /// A service `id` as the document declares it, with the form it is
    /// compared in.
    fn service_id(&self, declared: String) -> crate::beacon::ServiceId;
}

impl DocumentMode for crate::identifier::Did {
    fn parse_id(s: &str) -> Result<Self, json_tools::JsonError> {
        s.parse::<Did>().map_err(json_tools::JsonError::DidMember)
    }

    /// did:btcr2 resolves a relative DID URL against the document's `id`
    /// before comparing it, so the compared form is resolved here, once.
    fn service_id(&self, declared: String) -> crate::beacon::ServiceId {
        let resolved = absolutize_did_url(&declared, self);
        crate::beacon::ServiceId::new(declared, resolved)
    }
}

impl DocumentMode for String {
    /// An intermediate document's `id` is a placeholder, kept as text.
    fn parse_id(s: &str) -> Result<Self, json_tools::JsonError> {
        Ok(s.to_owned())
    }

    /// An intermediate document's `id` is a placeholder, not a DID, so there
    /// is nothing to resolve against. Its beacons are never handed out: the
    /// initial document is parsed again after the placeholder is replaced,
    /// and its ids are resolved then.
    fn service_id(&self, declared: String) -> crate::beacon::ServiceId {
        crate::beacon::ServiceId::new(declared.clone(), declared)
    }
}

/// Fully parsed and validated DID document fields.
///
/// The DID identifier can be either [`Did`] or [`String`]. This specifically allows parsing
/// intermediate DID documents with the "xxx" DID placeholders.
///
/// In either mode `capability_invocation` and `service` may be empty or
/// absent: the spec lists both among the properties a DID document "can
/// optionally include" (did-btcr2/src/data-structures.md:64-71). The sentence
/// that follows (did-btcr2/src/data-structures.md:83-85) says when a document
/// can be updated, not when it is valid, and its "must" is not a BCP 14
/// keyword (did-btcr2/src/conformance.md:10). A document with no
/// `capabilityInvocation` entry is resolved, and every update to it is refused
/// as INVALID_DID_UPDATE by `invoking_public_key`
/// (did-btcr2/src/operations/resolve.md:262); a document with no beacon is
/// resolved, and no update to it is ever found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DocumentFields<T: DocumentMode> {
    /// DID identifier
    pub(crate) id: T,

    /// Document controller (DID Core 1.1 §5.1.2): a string or a set of
    /// strings, each a DID of any method — not only `did:btcr2` — kept as
    /// text because nothing in resolution reads it. Parsed by
    /// `json_tools::controllers_from_object`.
    controller: Vec<String>,

    pub(crate) verification_method: Vec<VerificationMethod>,

    // The four verification-relationship arrays. Each entry is either a
    // reference into `verification_method` or an embedded verification method
    // (DID Core 1.1 §5.3.1); only `capability_invocation` is consulted when an
    // update proof is checked, see `DocumentFields<Did>::invoking_public_key`.
    authentication: Vec<VerificationRelationship>,
    assertion_method: Vec<VerificationRelationship>,
    capability_invocation: Vec<VerificationRelationship>,
    capability_delegation: Vec<VerificationRelationship>,

    pub(crate) service: Vec<Beacon>,

    /// Whether the DID has been deactivated.
    ///
    /// Spec: did-btcr2/src/operations/deactivate.md — set by the JSON Patch
    /// `{"op":"add","path":"/deactivated","value":true}` via the normal
    /// `apply_update` path (no special case). Initial documents do not
    /// carry the field; deserialization defaults it to `false` (the manual
    /// `TryFrom` `.unwrap_or(false)` is this codebase's `#[serde(default)]`
    /// equivalent). The same `bool` in both the `T = Did` and the
    /// `T = String` modes.
    pub(crate) deactivated: bool,
}

/// Checks a DID document's `@context`, which the caller has found present and
/// not null.
///
/// DID Core 1.1 §JSON-LD: the value is a JSON array whose first item is the
/// string `https://www.w3.org/ns/did/v1.1` and whose later items are strings
/// or ordered maps (an embedded context). did-btcr2/src/data-structures.md:59-61:
/// the array contains `https://www.w3.org/ns/did/v1.1` and
/// `https://btcr2.dev/context/v1`, so the btcr2 context is one of the later
/// items. A bare string, which DID Core also allows, cannot hold both and is
/// refused.
fn check_context(context: &Value) -> Result<(), json_tools::JsonError> {
    use json_tools::{ExpectedType, JsonError};

    let entries = context
        .as_array()
        .ok_or_else(|| JsonError::UnexpectedJsonType("@context".into(), ExpectedType::Array))?;
    if entries.first().and_then(Value::as_str) != Some(DID_CORE_V1_1_CONTEXT) {
        return Err(JsonError::ContextFirstEntry);
    }
    for (index, entry) in entries.iter().enumerate().skip(1) {
        if !(entry.is_string() || entry.is_object()) {
            return Err(JsonError::ContextEntryType(index));
        }
    }
    let names_btcr2 = |entry: &Value| entry.as_str() == Some(BTCR2_V1_CONTEXT);
    if !entries.iter().skip(1).any(names_btcr2) {
        return Err(JsonError::ContextMissingBtcr2);
    }
    Ok(())
}

// TODO: Can we replace this with serde?
impl<T> TryFrom<(&Value, Option<Network>)> for DocumentFields<T>
where
    T: TryNetworkExt + DocumentMode,
    json_tools::JsonError: From<<VerificationMethodId as FromStr>::Err>,
{
    type Error = Error;

    fn try_from((value, network): (&Value, Option<Network>)) -> Result<Self, Self::Error> {
        use json_tools::*;

        // RFC 8785 §3.1 and §5: a document holding an integer no double holds
        // exactly is not I-JSON. Its hash would cover the nearest double while
        // the document kept the exact integer, so a relayed genesis document
        // could be altered without changing the hash the DID commits to.
        // Every document this crate builds is parsed here first: a genesis
        // document from sidecar data, a generated one, and a patched one.
        crate::jcs::check_numbers(value).map_err(|e| {
            Btcr2Error::invalid_did_document("the DID document is not I-JSON").with_source(e)
        })?;

        let id = T::parse_id(string_from_object(value, "id")?)?;
        let network = id.try_network().or(network).ok_or_else(|| {
            Btcr2Error::invalid_did("no network derivable from id and none provided")
        })?;

        // TODO: Might want to abstract this null-check for required keys.
        if value["@context"].is_null() {
            return Err(JsonError::JsonMissingKey("@context".into()).into());
        }
        check_context(&value["@context"])?;

        let controller = controllers_from_object(value)?;
        let verification_method =
            vec_from_object(value, "verificationMethod", verification_method_from_value)?;
        let authentication = vec_from_object(value, "authentication", |entry| {
            relationship_from_value(entry, "authentication")
        })?;
        let assertion_method = vec_from_object(value, "assertionMethod", |entry| {
            relationship_from_value(entry, "assertionMethod")
        })?;
        let capability_invocation = vec_from_object(value, "capabilityInvocation", |entry| {
            relationship_from_value(entry, "capabilityInvocation")
        })?;
        let capability_delegation = vec_from_object(value, "capabilityDelegation", |entry| {
            relationship_from_value(entry, "capabilityDelegation")
        })?;
        // Two-tier leniency, pulls in upstream fix for
        // https://github.com/dcdpr/did-btcr2/issues/170:
        // a service whose `type` does not name a beacon type (e.g.
        // `LinkedDomains`) is retain-and-ignore — kept in `json_data` (the raw
        // envelope) but excluded from the typed beacon vec, so a single
        // non-beacon service can no longer fail the whole document. This
        // leniency covers unknown-but-PRESENT types only: a service missing
        // `type` entirely is malformed and still errors (the missing-key
        // error below), as does a real beacon with a malformed
        // `serviceEndpoint`.
        //
        // CID 1.0 §2.1.4 allows a service `type` to be a string or a set of
        // strings; beacons.md Table 1 lists beacon types only as strings.
        // did:btcr2 implementers decided on 2026-11-02 that a service `type`
        // set naming a beacon type is refused; the specification text is
        // pending. So a set of strings naming no beacon type is a non-beacon
        // service, kept like an unknown string type; a set naming one is
        // refused, because a JSON-LD reader would see a beacon this resolver
        // ignores; any other JSON type is refused.
        let service_array = &value["service"];
        let mut beacons: Vec<Beacon> = Vec::new();
        if !service_array.is_null() {
            let services = service_array.as_array().ok_or_else(|| {
                JsonError::UnexpectedJsonType("service".into(), ExpectedType::Array)
            })?;
            for service in services {
                let ty = match &service["type"] {
                    Value::String(name) => match name.parse::<BeaconType>() {
                        Ok(ty) => ty,
                        // Non-beacon service: retained in json_data, skipped here.
                        Err(crate::beacon::Error::InvalidBeaconType) => continue,
                        // `BeaconType::from_str` only yields `InvalidBeaconType`;
                        // any other beacon error is a real parse fault — propagate.
                        Err(e) => return Err(JsonError::from(e).into()),
                    },
                    Value::Array(names) => {
                        let names = names
                            .iter()
                            .map(|name| {
                                name.as_str().ok_or_else(|| {
                                    JsonError::UnexpectedJsonType(
                                        "type".into(),
                                        ExpectedType::StringOrArray,
                                    )
                                })
                            })
                            .collect::<Result<Vec<&str>, JsonError>>()?;
                        if let Some(name) =
                            names.iter().find(|name| name.parse::<BeaconType>().is_ok())
                        {
                            return Err(JsonError::BeaconTypeInSet((*name).to_owned()).into());
                        }
                        // Non-beacon service: retained in json_data, skipped here.
                        continue;
                    }
                    // Absent (or null): the missing-key error.
                    Value::Null => return Err(JsonError::JsonMissingKey("type".into()).into()),
                    _ => {
                        return Err(JsonError::UnexpectedJsonType(
                            "type".into(),
                            ExpectedType::StringOrArray,
                        )
                        .into());
                    }
                };
                let declared = string_from_object(service, "id")?.to_string();
                let descriptor =
                    Address::from_bip21(string_from_object(service, "serviceEndpoint")?, network)
                        .map_err(JsonError::from)?;

                beacons.push(Beacon::new(id.service_id(declared), ty, descriptor));
            }
        }

        // an absent field defaults to false for initial documents (which
        // never carry it); the deactivate JSON Patch flips it to true via the
        // normal apply_update re-parse path — no special case here. A present
        // field MUST be a JSON boolean (data-structures.md:403): a
        // present-but-non-boolean value (e.g. `"true"`, `1`, `null`) is rejected
        // rather than silently coerced to false (active), which would let a
        // crafted `deactivated` mask a deactivated DID as active.
        let deactivated = match value.get("deactivated") {
            None => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => {
                return Err(
                    Btcr2Error::invalid_did_document("deactivated must be a boolean").into(),
                );
            }
        };

        Ok(DocumentFields {
            id,
            controller,
            verification_method,
            authentication,
            assertion_method,
            capability_invocation,
            capability_delegation,
            service: beacons,
            deactivated,
        })
    }
}

/// Parse one entry of the top-level `verificationMethod` array (`id`, `type`,
/// `controller`, `publicKeyMultibase`).
///
/// Entries are retained opaque: DID Core 1.1 §5.2 allows verification
/// methods that are not secp256k1 keys there — an Ed25519 Multikey with a
/// `did:key` controller, a JWK with no `publicKeyMultibase` — and
/// did-btcr2/src/operations/resolve.md ("Check `update.proof`") reads
/// `publicKeyMultibase` only from the entry a proof invokes. So `id`, `type`
/// and `controller` must be strings, `publicKeyMultibase` is kept verbatim
/// when present (a present value must be a JSON string), and nothing is
/// decoded until `DocumentFields<Did>::invoking_public_key` reads the invoked
/// entry.
///
/// No entry is checked against the definition of its `type`: a document's
/// conformance to DID Core does not include that check
/// (did-btcr2/src/data-structures.md:55), so an entry of any type
/// may carry `publicKeyMultibase` (a `JsonWebKey2020` or an
/// `Ed25519VerificationKey2020`, say). Only the method that signs an update
/// is checked: its `type`, `controller` and key, when a proof invokes it
/// (`DocumentFields<Did>::invoking_public_key`).
fn verification_method_from_value(
    method: &Value,
) -> Result<VerificationMethod, json_tools::JsonError> {
    use json_tools::string_from_object;

    Ok(VerificationMethod::with_type(
        string_from_object(method, "id")?.parse()?,
        string_from_object(method, "controller")?.to_string(),
        optional_multibase_from_object(method, "verificationMethod")?,
        string_from_object(method, "type")?.to_string(),
    ))
}

/// Read an entry's `publicKeyMultibase` verbatim: absent or `null` is
/// `None`, a string is `Some`, anything else is a typed error naming
/// `{field}.publicKeyMultibase`.
fn optional_multibase_from_object(
    entry: &Value,
    field: &str,
) -> Result<Option<String>, json_tools::JsonError> {
    use json_tools::{ExpectedType, JsonError};

    match entry.get("publicKeyMultibase") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(JsonError::UnexpectedJsonType(
            format!("{field}.publicKeyMultibase"),
            ExpectedType::String,
        )),
    }
}

/// Parse one entry of a verification-relationship array: a JSON string is a
/// reference (possibly a relative DID URL), a JSON object is an embedded
/// verification method (DID Core 1.1 §5.3.1). Any other JSON type is a typed
/// error naming `field`, never a panic.
///
/// An embedded object is a verification method like a top-level entry, read
/// by the same rule: its `id`, `type` and `controller` are required JSON
/// strings (Controlled Identifiers v1.0 requires all three of every
/// verification method) and a present `publicKeyMultibase` must be one too;
/// each error names the array (`{field}.id`, `{field}.type`,
/// `{field}.controller`, `{field}.publicKeyMultibase`). As for a top-level
/// entry, nothing is checked against the definition of its `type`
/// (did-btcr2/src/data-structures.md:55): DID Core allows any verification
/// method there (an Ed25519 key, a `publicKeyJwk` with no multibase form, a
/// foreign controller), and only a method a proof invokes is checked — see
/// `DocumentFields<Did>::invoking_public_key`.
fn relationship_from_value(
    entry: &Value,
    field: &str,
) -> Result<VerificationRelationship, json_tools::JsonError> {
    use json_tools::{ExpectedType, JsonError};

    // A required string member of the embedded object, named `{field}.{key}`.
    let required = |key: &str| match entry.get(key) {
        None | Some(Value::Null) => Err(JsonError::JsonMissingKey(format!("{field}.{key}"))),
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(JsonError::UnexpectedJsonType(
            format!("{field}.{key}"),
            ExpectedType::String,
        )),
    };

    match entry {
        Value::String(reference) => Ok(VerificationRelationship::Reference(reference.parse()?)),
        Value::Object(_) => Ok(VerificationRelationship::Embedded(
            EmbeddedVerificationMethod {
                id: required("id")?.parse()?,
                type_: required("type")?.to_string(),
                controller: required("controller")?.to_string(),
                public_key_multibase: optional_multibase_from_object(entry, field)?,
            },
        )),
        _ => Err(JsonError::UnexpectedJsonType(
            field.into(),
            ExpectedType::StringOrObject,
        )),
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
fn build_update_lookup_table(entries: &[UpdateEntry]) -> HashMap<Sha256Hash, UpdateEntry> {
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
    fn from_parts(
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
    /// [`ErrorCode::InvalidOptions`] with serde_json's error as the source, as
    /// for [`SidecarData::from_json_str`]
    /// (did-btcr2/src/operations/resolve.md:76: the sidecar is a resolution
    /// option). All three lookup tables, of updates, of CAS Announcements and
    /// of SMT Proofs, are built by the parse. No entry of `updates` refuses the
    /// sidecar: a malformed one is [`ErrorCode::InvalidDidUpdate`] when a signal
    /// announces it, or, for a `sourceHash`, `targetHash`, proof or patch, when
    /// the update is applied, and has no effect otherwise
    /// (did-btcr2/src/operations/resolve.md:64). No entry of `casUpdates`
    /// refuses it: one that is not a JSON object, or whose value for the
    /// resolved DID is not an update hash, is [`ErrorCode::InvalidDidUpdate`]
    /// when a signal announces it (resolve.md:174), and has no effect
    /// otherwise. No entry of `smtProofs` refuses it either: a proof whose `id`
    /// does not decode is ignored (resolve.md:80-82), and one with another
    /// fault is
    /// [`ErrorCode::InvalidSignalData`] when a signal carries its root and no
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
    /// (RFC 8785 §3.1, §5). A repeat anywhere is [`ErrorCode::InvalidOptions`],
    /// and the detail says where it sits. Outside `genesisDocument` (the
    /// envelope, an update, `casUpdates`, `smtProofs`) the sidecar is a
    /// malformed resolution option. Inside `genesisDocument` the text is not
    /// I-JSON, so its hash cannot vouch for it, and it is refused as a sidecar
    /// Genesis Document with the wrong hash is,
    /// [`ErrorCode::InvalidOptions`] (did-btcr2/src/operations/resolve.md:86).
    /// The repeat is refused here, before its hash is computed, because the
    /// parsed value has already lost it. Text that is not JSON, or JSON that
    /// is not sidecar data (an array included), is
    /// [`ErrorCode::InvalidOptions`] too
    /// (did-btcr2/src/operations/resolve.md:76).
    ///
    /// Before anything else the text's nesting is scanned
    /// ([`crate::limits::text_depth_breach`]). Sidecar text may nest
    /// [`crate::limits::SIDECAR_TEXT_EXTRA_DEPTH`] levels around a document
    /// (the sidecar object, `updates`, an update, its `patch`, an operation),
    /// so a genesis document 65 to 68 deep passes the scan. It is judged when
    /// the DID is resolved, by its hash before its structure:
    /// [`ErrorCode::InvalidOptions`] when the hash differs, the document
    /// bound's [`ErrorCode::InvalidDidDocument`] when it matches. Text nested past
    /// that is refused here with [`crate::limits::LimitBreach::Depth`] as the
    /// cause, before any hash, since text past serde_json's own nesting limit
    /// cannot be parsed to be hashed. Under `genesisDocument` that refusal is
    /// [`ErrorCode::InvalidOptions`], whether or not the document's hash would
    /// be the DID's genesis bytes; a genesis document that deep has no
    /// resolution from either origin, and content retrieved by its hash gets
    /// [`ErrorCode::InvalidDidDocument`].
    ///
    /// When the text has more than one fault, a nesting depth past the
    /// document bound wins over every other fault, whatever the order of the
    /// members. It is [`ErrorCode::InvalidOptions`] wherever it sits, and the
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
    /// [`ErrorCode::InvalidOptions`], before any entry is judged, even when the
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
    /// its own, and for these faults it is [`ErrorCode::InvalidDidUpdate`].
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
    /// [`ErrorCode::InvalidOptions`], with the UTF-8 decoder's error as the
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

impl DocumentFields<Did> {
    /// The single definition of the capabilityInvocation lookup, shared by both
    /// the construction primitive (`Document::construct_signed_update`) and the
    /// resolve path (`InitialDocument::apply_update`) so the spec rule has one
    /// home and cannot drift between the two sides.
    ///
    /// Finds the entry of this document's `capabilityInvocation` set that
    /// identifies `verification_method` (a proof's `verificationMethod`, or the
    /// id a caller wants to sign with) and returns the public key that entry
    /// carries — only a key the document authorized to invoke its root
    /// capability may sign an update. A reference entry identifies it when the
    /// two DID URLs are equal; an embedded verification method object
    /// identifies it when the object's `id` is equal. Every DID URL is resolved
    /// against the document `id` (`absolutize_did_url`) before comparison, so
    /// a relative reference such as `#key-0` on either side compares equal to
    /// its absolute form. The first entry in `capabilityInvocation` order that
    /// identifies the id wins, and the key is read from that entry only.
    ///
    /// The invoking method is checked here, at the point of use
    /// (`check_invoking_method`): for an embedded object the object itself,
    /// for a reference the `verificationMethod` entry whose (absolutized)
    /// `id` equals the reference. Its `type` must be `Multikey`, its
    /// `controller` this document's DID, and its `publicKeyMultibase` a
    /// secp256k1 Multikey (did-btcr2/src/operations/resolve.md:266-270, Check
    /// `update.proof`; did-btcr2/src/operations/update.md:94-98). So a
    /// method of another type, controller or key anywhere in the document
    /// never blocks parsing and is rejected as `INVALID_DID_UPDATE` only when
    /// a proof invokes it.
    ///
    /// Rejected with the spec-literal INVALID_DID_UPDATE
    /// (`ErrorCode::InvalidDidUpdate`) when no entry identifies the id, when
    /// the referenced verification method does not exist, or when the method
    /// fails a check — matching update.md (construction) and resolve.md
    /// (resolution), the same code on both sides, so build and resolve refuse
    /// the same methods.
    pub(crate) fn invoking_public_key(
        &self,
        verification_method: &str,
    ) -> Result<PublicKey, Btcr2Error> {
        let target = absolutize_did_url(verification_method, &self.id);

        let entry = self
            .capability_invocation
            .iter()
            .find(|entry| {
                let id = match entry {
                    VerificationRelationship::Reference(reference) => &reference.0,
                    VerificationRelationship::Embedded(method) => &method.id.0,
                };
                absolutize_did_url(id, &self.id) == target
            })
            .ok_or_else(|| {
                Btcr2Error::invalid_did_update(
                    "verificationMethod id not present in the capabilityInvocation set",
                )
            })?;

        let did = self.id.encode();
        match entry {
            VerificationRelationship::Embedded(method) => check_invoking_method(
                &method.type_,
                &method.controller,
                method.public_key_multibase.as_deref(),
                did,
            ),
            VerificationRelationship::Reference(_) => self
                .verification_method
                .iter()
                .find(|method| absolutize_did_url(&method.id.0, &self.id) == target)
                .ok_or_else(|| {
                    Btcr2Error::invalid_did_update(
                        "capabilityInvocation references a verificationMethod id that is not \
                         present in the document",
                    )
                })
                .and_then(|method| {
                    check_invoking_method(
                        &method.type_,
                        &method.controller,
                        method.public_key_multibase.as_deref(),
                        did,
                    )
                }),
        }
    }
}

/// Check the verification method a proof invokes and decode its key
/// (did-btcr2/src/operations/resolve.md:266-270, Check `update.proof`;
/// did-btcr2/src/operations/update.md:94-98). In order, its `type` must be
/// `Multikey`, its `controller` the DID `did`, and its `publicKeyMultibase`
/// present and a secp256k1 Multikey ([`decode_invoking_multikey`]); each
/// failure is INVALID_DID_UPDATE. The construction primitive and the resolve
/// path both reach it through `DocumentFields<Did>::invoking_public_key`, so
/// they refuse the same methods.
fn check_invoking_method(
    type_: &str,
    controller: &str,
    public_key_multibase: Option<&str>,
    did: &str,
) -> Result<PublicKey, Btcr2Error> {
    if type_ != "Multikey" {
        return Err(Btcr2Error::invalid_did_update(format!(
            "the invoking verification method's type is {}, not Multikey",
            limits::shown(type_, limits::SHOWN_TEXT_CHARS)
        )));
    }
    if controller != did {
        return Err(Btcr2Error::invalid_did_update(format!(
            "the invoking verification method's controller is {}, not the DID",
            limits::shown(controller, limits::SHOWN_TEXT_CHARS)
        )));
    }
    decode_invoking_multikey(public_key_multibase)
}

/// Decode the `publicKeyMultibase` of the verification method a proof
/// invokes as a secp256k1 Multikey — the one place a document's key material
/// is read (resolve.md "Check `update.proof`": "Read `publicKeyMultibase`
/// from that verification method"). An absent value, or one that is not a
/// secp256k1 Multikey, is INVALID_DID_UPDATE.
fn decode_invoking_multikey(public_key_multibase: Option<&str>) -> Result<PublicKey, Btcr2Error> {
    let multikey = public_key_multibase.ok_or_else(|| {
        Btcr2Error::invalid_did_update("the invoking verification method has no publicKeyMultibase")
    })?;
    PublicKey::from_multikey(multikey).map_err(|e| {
        Btcr2Error::invalid_did_update(
            "the invoking verification method's publicKeyMultibase is not a secp256k1 Multikey",
        )
        .with_source(e)
    })
}

/// Represents a JSON or JSON-LD document
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// All structural Document fields
    pub(crate) fields: DocumentFields<Did>,
    /// The document data as a JSON Value
    json_data: Value,
}

impl Document {
    /// Build the DID from its parsed components and begin resolution, returning
    /// the [`Did`] and a [`Resolver`] primed to drive the sans-I/O resolution
    /// FSM (did:btcr2 spec section 7.1.1).
    pub fn from_did_components(
        did_components: DidComponents,
        resolution_options: ResolutionOptions,
    ) -> Result<(Did, Resolver), Btcr2Error> {
        // The components are the DID this operation is asked to resolve, not
        // a member of a document: their failure keeps the identifier's code.
        let did = Did::try_from(did_components)?;
        let resolver = Self::resolve(&did, resolution_options)?;

        Ok((did, resolver))
    }

    // Spec section 7.2
    //
    // TODO: Sans-I/O: This needs to not bake any I/O into the implementation. Instead, this should
    // return a finite state machine that represents the protocol described in the spec. This allows
    // the caller to do their own I/O and drive the state machine forward to `Document` resolution.
    /// Resolve a `did:btcr2` identifier, returning the sans-I/O [`Resolver`]
    /// FSM the caller drives to completion.
    ///
    /// Named to match the spec verb (`fn resolve(did, resolutionOptions)`,
    /// did-btcr2/src/operations/resolve.md:16-17). The
    /// `Document::<verb>` convention now matches every other operation.
    ///
    /// For an `x1` DID whose sidecar has no genesis document, the first step
    /// of the returned resolver is a
    /// [`crate::resolver::ResolverState::ContentRequests`] naming
    /// `genesis_bytes`: the caller is asked for it (resolve.md:87).
    pub fn resolve(
        did: &Did,
        resolution_options: ResolutionOptions,
    ) -> Result<Resolver, Btcr2Error> {
        match InitialDocument::genesis_for_resolve(did, &resolution_options)? {
            GenesisSource::Established(initial) => Resolver::new(initial, resolution_options),
            GenesisSource::Pending(hash) => {
                Resolver::awaiting_genesis(did.clone(), hash, resolution_options)
            }
        }
    }

    /// Build the unsigned BTCR2 update for `patch` against this document,
    /// returning it together with the source and target document hashes.
    ///
    /// `sourceHash` is the JCS-SHA256 of this document; `targetHash` is the
    /// JCS-SHA256 of the patched document. The patch is applied to a *clone*
    /// of the document JSON — this method never mutates `self`. The patched
    /// document is re-validated for conformance and rejected if it would
    /// change the DID document `id` (the spec requires the identifier to be
    /// immutable across an update).
    ///
    /// An update that is not I-JSON (RFC 8785 §3.1), such as one carrying an
    /// integer above 2^53, is refused as the resolver would refuse it.
    ///
    /// An update whose patched document declares more than [`MAX_BEACONS`]
    /// beacons is refused as `RESOURCE_LIMIT_EXCEEDED`: the method allows it,
    /// but this implementation's resolver would not resolve the DID past it.
    ///
    /// Spec: did-btcr2/src/operations/update.md — "Construct BTCR2 Unsigned
    /// Update" and the identifier-immutability requirement.
    pub(crate) fn construct_unsigned_update(
        &self,
        patch: &Patch,
        target_version_id: NonZeroU64,
    ) -> Result<(UnsecuredUpdate, Sha256Hash, Sha256Hash), Btcr2Error> {
        let source_hash = self.hash().map_err(|e| {
            Btcr2Error::invalid_did_update("the source document is not I-JSON").with_source(e)
        })?;

        // Apply the patch to a clone so `self` is left untouched. The resolver's
        // apply_update applies the identical call (the same bounded helper) to
        // its own json_data, so the two target documents canonicalize to the
        // same JCS bytes and an update the resolver would refuse on a limit is
        // never constructed.
        let mut target_value = self.json_data.clone();
        apply_patch_bounded(&mut target_value, patch)?;

        check_id_unchanged(&self.json_data, &target_value)?;

        // Re-validate conformance (mirrors apply_update's DocumentFields check).
        let target = Document::from_json_value(target_value).map_err(|e| {
            Btcr2Error::invalid_did_update("patched document is non-conformant").with_source(e)
        })?;

        // The method allows any number of beacons, but this implementation's
        // resolver processes at most MAX_BEACONS. Once announced, an update
        // past that would leave the DID unresolvable by this resolver for
        // good, deactivation included, so it is not built. The count is the
        // same field the resolver counts, so the two cannot disagree.
        let declared = target.fields.service.len();
        if declared > MAX_BEACONS {
            return Err(Btcr2Error::resource_limit_exceeded(format!(
                "the updated DID document would declare {declared} beacons; this implementation \
                 resolves at most {MAX_BEACONS}, so it does not construct the update"
            )));
        }

        // Hash the patched document for the targetHash.
        let target_hash = target.hash().map_err(|e| {
            Btcr2Error::invalid_did_update("the patched document is not I-JSON").with_source(e)
        })?;

        let unsigned =
            UnsecuredUpdate::construct(patch, source_hash, target_hash, target_version_id);

        // The resolver refuses an update that is not I-JSON (RFC 8785 §3.1),
        // so none is built, let alone signed. A number the patch writes into
        // the document was already refused when the patched document was
        // parsed above; this catches the rest, such as a targetVersionId above
        // 2^53.
        crate::jcs::check_numbers(unsigned.as_ref()).map_err(|e| {
            Btcr2Error::invalid_did_update("the update is not I-JSON").with_source(e)
        })?;

        Ok((unsigned, source_hash, target_hash))
    }

    /// Construct a signed BTCR2 update from `patch` against this document.
    ///
    /// This is the spec's Update operation up to — but not including —
    /// announcing the update on a beacon. It does not mutate `self`; it
    /// returns the signed [`Update`] for the caller (or a beacon) to announce.
    ///
    /// Before any signing, two guards run:
    ///   1. an entry of this document's capabilityInvocation set must identify
    ///      `verification_method_id` — a reference equal to it, or an embedded
    ///      verification method whose `id` equals it — and, for a reference,
    ///      the referenced verification method must exist (relative DID URLs
    ///      are resolved against the document `id` first), and
    ///   2. the public key derived from `secret_key` must equal the public key
    ///      that entry carries.
    ///
    /// The first is a spec requirement (raising `INVALID_DID_UPDATE` on
    /// failure, via the lookup shared with the resolve path); the second is a
    /// project correctness guard that prevents emitting a signed update nobody
    /// could verify (see adrs/0006).
    ///
    /// The proof's `verificationMethod` is the id resolved against the
    /// document `id` (an absolute DID URL), whatever form the caller passed,
    /// so any verifier — literal-comparing or resolving — identifies the same
    /// entry.
    ///
    /// An update that is not I-JSON (RFC 8785 §3.1) is refused before
    /// signing as `INVALID_DID_UPDATE`, because the resolver would refuse it:
    /// for example one carrying an integer no IEEE 754 double holds exactly,
    /// such as 2^53 + 1, in a patch value or as `target_version_id`.
    ///
    /// An update whose patched document declares more than [`MAX_BEACONS`]
    /// beacons is refused before signing as `RESOURCE_LIMIT_EXCEEDED`. The
    /// method allows any number of beacons, but this implementation's
    /// resolver processes at most that many, so once announced the update
    /// would leave the DID unresolvable here.
    ///
    /// Spec: did-btcr2/src/operations/update.md — the capabilityInvocation
    /// lookup and the Data Integrity Config shape.
    pub fn construct_signed_update(
        &self,
        patch: Patch,
        target_version_id: NonZeroU64,
        verification_method_id: &str,
        secret_key: crate::key::SecretKey,
    ) -> Result<Update, Btcr2Error> {
        // Guard 0: a deactivated DID is terminal and MUST NOT accept further
        // updates (spec: did-btcr2/src/operations/deactivate.md). The resolver
        // FSM short-circuits on deactivation, but the construction primitive must
        // also refuse so it cannot mint a post-deactivation update on its own.
        if self.fields.deactivated {
            return Err(Btcr2Error::invalid_did_update(
                "cannot update a deactivated DID document",
            ));
        }

        // Guard 1: an entry of the capabilityInvocation set must identify the id
        // and yield its public key (shared with apply_update via the single
        // lookup helper).
        let public_key = self.fields.invoking_public_key(verification_method_id)?;

        // Guard 2: the caller key must match that public key, so the produced
        // signature will verify against this document.
        let derived = secret_key
            .as_inner()
            .public_key(&secp256k1::Secp256k1::new());
        if derived != public_key {
            return Err(Btcr2Error::invalid_did_update(
                "secret key does not match the verificationMethod public key",
            ));
        }

        // Build the unsigned update (also enforces id-immutability + conformance).
        let (unsigned, _source_hash, _target_hash) =
            self.construct_unsigned_update(&patch, target_version_id)?;

        // Data Integrity Config: the capability is this DID's root capability,
        // the proof authorizes a capabilityInvocation Write, and `created` is
        // left unset so the produced update is byte-reproducible.
        let capability = derive_root_capability(self.fields.id.clone());
        let inner = ProofInner {
            id: None,
            proof_type: ProofType::DataIntegrityProof,
            proof_purpose: ProofPurpose::CapabilityInvocation,
            verification_method: absolutize_did_url(verification_method_id, &self.fields.id),
            cryptosuite: CryptoSuiteName::Jcs,
            created: None,
            expires: None,
            domain: None,
            challenge: None,
            previous_proof: None,
            nonce: None,
            context: vec![],
            capability,
            capability_action: "Write".to_string(),
            invocation_target: None,
        };

        // Sign over the unsigned update with the caller's key. Pass by shared
        // borrow: this method owns `secret_key` and drops (scrubs) it on return,
        // so the signing chain never needs to consume or duplicate the secret.
        let proof = CryptoSuite.create_proof(&unsigned, inner, &secret_key)?;

        assemble_signed_update(unsigned.as_ref().clone(), &proof)
    }

    /// Construct a signed deactivation update for this DID document.
    ///
    /// Deactivation (spec: did-btcr2/src/operations/deactivate.md) is the
    /// one-op JSON Patch `[{"op":"add","path":"/deactivated","value":true}]`
    /// applied through the ordinary signed-update path: this is a thin wrapper
    /// over [`Document::construct_signed_update`]. The deactivated-document
    /// guard (Guard 0 in `construct_signed_update`) is inherited for free, so
    /// deactivating an already-deactivated document returns a typed
    /// `ErrorCode::InvalidDidUpdate` before any signing.
    ///
    /// `target_version_id` is taken explicitly (mirroring
    /// `construct_signed_update`): a sans-I/O method has no resolver state from
    /// which to derive the current version.
    pub fn deactivate(
        &self,
        verification_method_id: &str,
        secret_key: crate::key::SecretKey,
        target_version_id: NonZeroU64,
    ) -> Result<Update, Btcr2Error> {
        let patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/deactivated", "value": true}
        ]))
        .expect("the static deactivate patch is always valid RFC-6902");
        self.construct_signed_update(patch, target_version_id, verification_method_id, secret_key)
    }
}

impl Document {
    /// Create a document from a JSON string. Text that repeats a member name
    /// inside an object is refused as `INVALID_DID_DOCUMENT` (RFC 8785 §3.1).
    pub fn from_json_string(json: &str) -> Result<Self, Btcr2Error> {
        Self::from_json_value(document_value(json)?)
    }

    /// Create a document from a JSON Value. A document that does not parse
    /// is `INVALID_DID_DOCUMENT`, with the reason as the error's source; that
    /// includes an `id` or another DID-valued member that is not a valid DID.
    pub fn from_json_value(json_data: Value) -> Result<Self, Btcr2Error> {
        let fields = DocumentFields::try_from((&json_data, None))?;

        Ok(Self { fields, json_data })
    }

    /// Convert the document to a pretty-printed JSON string.
    ///
    /// Infallible: the document is held as a `serde_json::Value`, whose map
    /// keys are always strings, so serializing it cannot fail.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string_pretty(&self.json_data)
            .expect("a serde_json::Value always serializes")
    }

    /// Iterate the beacon services declared on this document.
    ///
    /// Read-only borrow over the document's beacon services; an out-of-crate
    /// caller pairs this with [`Beacon::address`](crate::beacon::Beacon::address)
    /// to read each beacon's Bitcoin address. No I/O is performed.
    pub fn beacons(&self) -> impl Iterator<Item = &Beacon> {
        self.fields.service.iter()
    }

    /// The beacon services whose `id` is `id`, a service id as a person would
    /// type it.
    ///
    /// `id` is resolved against this document's DID (RFC 3986 §5.2 with the
    /// DID as the base, as did:btcr2 requires before comparing a relative DID
    /// URL) and compared with each beacon's resolved id, so `#initialP2WPKH`
    /// and `<did>#initialP2WPKH` name the same service; an `id` with a scheme
    /// of its own, such as `urn:uuid:…`, is taken as written. The comparison
    /// is otherwise exact: a bare `initialP2WPKH` is the relative path
    /// `<did>/initialP2WPKH`, and fragments are case-sensitive. A document may
    /// declare one id twice; every match is yielded, so a caller can refuse the
    /// ambiguity instead of taking the first. A caller holding a
    /// [`ServiceId`](crate::beacon::ServiceId) compares it with `==` instead. No
    /// I/O is performed.
    pub fn beacons_with_id<'d>(&'d self, id: &str) -> impl Iterator<Item = &'d Beacon> + use<'d> {
        let wanted = absolutize_did_url(id, &self.fields.id);
        self.fields
            .service
            .iter()
            .filter(move |beacon| beacon.id().resolved() == wanted)
    }
}

impl From<InitialDocument> for Document {
    fn from(doc: InitialDocument) -> Self {
        Self {
            fields: doc.fields,
            json_data: doc.json_data,
        }
    }
}

impl AsRef<Value> for Document {
    fn as_ref(&self) -> &Value {
        &self.json_data
    }
}

impl CanonicalHash for Document {}

/// Representation of initial DID document, according to did::btcr2 specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialDocument {
    pub(crate) fields: DocumentFields<Did>,
    json_data: Value,
}

/// The Bitcoin block that confirmed the beacon signal announcing an update.
/// The resolve path checks a proof's `created` against the header
/// `timestamp` and its `expires` against the block `mediantime`
/// (did-btcr2/src/operations/resolve.md, "Check update.proof").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AnnouncingBlock {
    /// `time` from the block header (Esplora `status.block_time`).
    pub(crate) timestamp: DateTime<Utc>,
    /// The block's `mediantime`; `None` when the caller has not obtained it.
    /// A proof carrying `expires` cannot be checked without it and is rejected.
    pub(crate) mediantime: Option<DateTime<Utc>>,
}

#[cfg(test)]
impl AnnouncingBlock {
    /// A fixed block for tests: header time 1_700_000_000, mediantime one
    /// hour earlier (the mainnet-typical gap the spec footnote describes).
    pub(crate) fn fixed() -> Self {
        Self {
            timestamp: DateTime::from_timestamp(1_700_000_000, 0).expect("in range"),
            mediantime: Some(DateTime::from_timestamp(1_699_996_400, 0).expect("in range")),
        }
    }
}

impl InitialDocument {
    /// Create an initial document from a JSON string. Text that repeats a
    /// member name inside an object is refused as `INVALID_DID_DOCUMENT`
    /// (RFC 8785 §3.1).
    pub fn from_json_string(json: &str) -> Result<Self, Btcr2Error> {
        Self::from_json_value(document_value(json)?)
    }

    /// Create an initial document from a JSON Value, with the same errors as
    /// [`Document::from_json_value`].
    pub fn from_json_value(value: Value) -> Result<Self, Btcr2Error> {
        let doc = Document::from_json_value(value)?;

        Ok(Self {
            fields: doc.fields,
            json_data: doc.json_data,
        })
    }

    // Spec section 7.1.2
    /// Create a document from an external intermediate DID Document that has been prepared
    /// externally.
    ///
    /// Returns a typed error, and no DID, when the genesis is nonconforming as
    /// an initial document or past the size or nesting bound in
    /// [`crate::limits`] (`INVALID_DID_DOCUMENT`, as resolution would report it),
    /// or when it declares more than [`MAX_BEACONS`] beacons
    /// (`RESOURCE_LIMIT_EXCEEDED`). The method allows any number of beacons,
    /// but this implementation's resolver would refuse such a DID, so it is
    /// not created.
    pub fn from_external_intermediate(
        doc: IntermediateDocument,
        version: Option<DidVersion>,
        network: Option<Network>,
    ) -> Result<(Did, Self), Btcr2Error> {
        let hash = genesis_hash(&doc)?;

        let id_type = IdType::External(hash);

        // The DID encode is a genuine structural invariant: default DidVersion,
        // default Network, and a 32-byte External hash payload always encode to a
        // valid did:btcr2 string, so `.expect()` is correct here. The
        // components are the DID being created, so a failure to form them keeps
        // the identifier's code.
        let did: Did = DidComponents::new(
            version.unwrap_or_default(),
            network.unwrap_or_default(),
            id_type,
        )?
        .try_into()
        .expect("default DidVersion + default Network + 32-byte External hash payload always encode to a valid did:btcr2 string");

        // An externally-authored intermediate document can be structurally valid
        // as an intermediate document and still fail as an initial document: past
        // a size or nesting bound, malformed once the placeholder is replaced, or
        // with an `id` that is not the DID. Each surfaces as a typed error here,
        // never a panic.
        let initial_document = doc.into_initial(&did)?;
        // Resolution refuses a genesis past the document bounds as
        // INVALID_DID_DOCUMENT; refuse it here too, before the DID is returned.
        check_genesis_bounds(&initial_document)?;
        // Resolution reports a genesis past the beacon limit as a limit of the
        // resolver, not as an invalid document, so this check stays out of
        // check_genesis_bounds; creation refuses it so that this
        // implementation never returns a DID its own resolver refuses.
        let declared = initial_document.fields.service.len();
        if declared > MAX_BEACONS {
            return Err(Btcr2Error::resource_limit_exceeded(format!(
                "the genesis document declares {declared} beacons; this implementation resolves \
                 at most {MAX_BEACONS}, so it does not create the DID"
            )));
        }

        // Step 9 is unimplemented (this is the caller's responsibility)
        // Optionally store canonicalBytes on a Content Addressable Storage (CAS) system like the
        // InterPlanetary File System (IPFS).

        Ok((did, initial_document))
    }

    // Spec section 7.2.1
    /// Create an initial document from an existing DID.
    ///
    /// The initial document, generated (k1) or supplied by the sidecar (x1),
    /// must be within the bounds in [`crate::limits`]; past either one it is
    /// `INVALID_DID_DOCUMENT`. For x1 the genesis hash is judged first. An x1
    /// DID whose sidecar has no genesis document is `MISSING_GENESIS_DOCUMENT`
    /// here, while [`Document::resolve`] asks the caller for it.
    pub fn from_did(did: &Did, resolution_options: &ResolutionOptions) -> Result<Self, Btcr2Error> {
        match Self::genesis_for_resolve(did, resolution_options)? {
            GenesisSource::Established(initial) => Ok(initial),
            GenesisSource::Pending(hash) => Err(genesis_not_supplied(hash)),
        }
    }

    /// The genesis document of a resolution of `did`: generated (k1), or
    /// supplied by the sidecar (x1), then bounded; or, for an x1 DID whose
    /// sidecar has no genesis document, its `genesis_bytes`, for the resolver
    /// to ask the caller for ([`Self::from_did`] refuses it instead).
    pub(crate) fn genesis_for_resolve(
        did: &Did,
        resolution_options: &ResolutionOptions,
    ) -> Result<GenesisSource, Btcr2Error> {
        let initial = match did.components().id_type() {
            IdType::Key(_) => Self::deterministically_generate(did, resolution_options)?,
            IdType::External(hash) => {
                match Self::external_genesis(did, hash, resolution_options)? {
                    Some(doc) => doc,
                    None => return Ok(GenesisSource::Pending(hash)),
                }
            }
        };
        check_genesis_bounds(&initial)?;
        Ok(GenesisSource::Established(initial))
    }

    /// The genesis document a caller supplied by `hash` (`genesis_bytes`) as
    /// content retrieved from CAS, parsed, judged as resolve.md:87 orders it:
    /// its shape, numbers and hash, every fault `INVALID_DID_DOCUMENT`; then
    /// its structure and the document bounds.
    pub(crate) fn from_supplied_genesis(
        did: &Did,
        hash: Sha256Hash,
        genesis: &Value,
    ) -> Result<Self, Btcr2Error> {
        let initial = initial_from_genesis_value(did, hash, genesis, GenesisOrigin::Content)?;
        check_genesis_bounds(&initial)?;
        Ok(initial)
    }

    // Spec section 7.2.1.1
    fn deterministically_generate(
        did: &Did,
        resolution_options: &ResolutionOptions,
    ) -> Result<Self, Btcr2Error> {
        let verification_method_id = format!("{}#initialKey", did.encode());
        let verification_method_ids = json!([verification_method_id]);
        let beacon = generate_beacons(did, resolution_options)?;
        let public_key = did.public_key().ok_or(Error::MissingGenesisKey)?;

        Self::from_json_value(json!({
            "id": did.encode(),
            "@context": [DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT],
            "verificationMethod": [{
                "id": verification_method_id,
                "type": "Multikey",
                "controller": did.encode(),
                "publicKeyMultibase": public_key.to_multikey(),
            }],
            "authentication": verification_method_ids,
            "assertionMethod": verification_method_ids,
            "capabilityInvocation": verification_method_ids,
            "capabilityDelegation": verification_method_ids,
            "service": beacon.into_iter().map(Beacon::into_json).collect::<Vec<_>>(),
        }))
    }

    // Spec section 7.2.1.2
    /// The genesis document of an x1 DID from the sidecar, judged; `None`
    /// when the sidecar holds none.
    fn external_genesis(
        did: &Did,
        hash: Sha256Hash,
        resolution_options: &ResolutionOptions,
    ) -> Result<Option<Self>, Btcr2Error> {
        let sidecar = resolution_options.sidecar_data.as_ref();

        // Step 1: obtain the initial document. Precedence:
        //   1. an in-memory `initial_document` supplied programmatically (legacy /
        //      test-harness path), OR
        //   2. the spec wire-form `genesisDocument` — the intermediate
        //      (placeholder-DID) document — judged in the spec's order: its
        //      numbers (I-JSON), then its hash as shipped against the External
        //      `genesisBytes` (resolve.md:86, both INVALID_OPTIONS), then its
        //      shape (resolve.md:86, INVALID_DID_DOCUMENT), and only then its
        //      structure (resolve.md:101, and the Beacon Address parse of
        //      resolve.md:136, both INVALID_DID_DOCUMENT), before it is bridged
        //      into an initial document by substituting this DID's own
        //      identifier. This is the production sidecar path a CLI
        //      `resolve --sidecar <file>` deserializes (`initial_document: None`,
        //      `genesis_document: Some(..)`).
        // If neither is present (no sidecar, or both fields None) the genesis
        // document cannot be built from the sidecar: `from_did`, which has no
        // CAS to ask, names that outcome MISSING_GENESIS_DOCUMENT
        // (resolve.md:87), while `Document::resolve` asks the caller for the
        // content `genesis_bytes` names.
        let initial_document =
            if let Some(doc) = sidecar.and_then(|data| data.initial_document.as_ref()) {
                doc.sidecar_initial_validation(did, hash)?
            } else if let Some(genesis) = sidecar.and_then(|data| data.genesis_document.as_ref()) {
                initial_from_genesis_value(did, hash, genesis, GenesisOrigin::Sidecar)?
            } else {
                return Ok(None);
            };

        // Step 3: Validate conformant DID document according to the DID Core 1.1 specification
        // The document bounds are checked twice: `into_initial` refuses an
        // intermediate document already past them before substitution, and
        // `genesis_for_resolve` checks the initial document
        // returned here exactly (`check_genesis_bounds`, also covering the
        // in-memory shortcut).

        // todo: Add a function to validate DID document conformance

        Ok(Some(initial_document))
    }

    /// The in-memory `initial_document` sidecar shortcut's check: recover the
    /// genesis document by reversing the placeholder substitution and require
    /// its hash to be `hash`, the DID's genesis bytes (`INVALID_OPTIONS`, as for
    /// a sidecar `genesisDocument`, resolve.md:86), and then its `id` to be
    /// `did` (`INVALID_DID_DOCUMENT`, resolve.md:101). The reversal replaces
    /// the document's own `id`, so a genesis document substituted with another
    /// DID passes the hash check and is refused by the second. The spec-form
    /// `genesisDocument` path hashes the shipped document itself in
    /// `external_genesis`.
    fn sidecar_initial_validation(&self, did: &Did, hash: Sha256Hash) -> Result<Self, Btcr2Error> {
        let intermediate_doc = IntermediateDocument::from_initial(self)?;

        // Canonicalize the JSON doc to get a hash
        let hash_bytes = genesis_hash(&intermediate_doc)?;

        if hash_bytes != hash {
            return Err(Btcr2Error::invalid_options(
                "sidecar initial DID document does not match the DID's genesis hash: \
                 the intermediate document's JCS SHA-256 differs from the hash committed \
                 in the identifier"
                    .to_string(),
            ));
        }
        check_genesis_id(self, did)?;
        Ok(self.clone())
    }

    /// Apply a signed update to this document on the resolve path
    /// (did-btcr2/src/operations/resolve.md, "Check update.proof" and
    /// "Apply update"). In order: refuse if deactivated; require the update's
    /// and its proof's `@context` to be the pinned array; the proof's
    /// `proofPurpose` must be `capabilityInvocation`, its `capabilityAction`
    /// must be `Write`, and its `capability` must equal this DID's root
    /// capability URN; the proof's `verificationMethod` must be identified by
    /// a `capabilityInvocation` entry; the proof's `created` must not be after
    /// the announcing block's header timestamp, its `expires` must not be
    /// before the block's `mediantime`, and `expires` must not be before
    /// `created`; the entry's key must verify the proof; apply the patch to a
    /// clone; re-parse; the id must be unchanged and the result must hash to
    /// `targetHash`. Every rejection is `INVALID_DID_UPDATE`. The document is
    /// replaced only after every check passes; a rejected update leaves it
    /// unchanged.
    pub(crate) fn apply_update(
        &mut self,
        update: &Update,
        announcing_block: &AnnouncingBlock,
    ) -> Result<(), Btcr2Error> {
        // A deactivated DID is terminal and MUST NOT accept further updates
        // (spec: did-btcr2/src/operations/deactivate.md). The resolver FSM
        // short-circuits on deactivation, but the application primitive must also
        // refuse so a post-deactivation update cannot be applied directly.
        if self.fields.deactivated {
            return Err(Btcr2Error::invalid_did_update(
                "cannot apply an update to a deactivated DID document",
            ));
        }

        // The update's @context, and its proof's, must be the spec's pinned
        // array before any proof work (resolve.md, "Check update.proof").
        // verify_proof's proof-equals-update comparison below is the second
        // line; this one fixes what both must equal.
        update.ensure_pinned_context()?;

        // The three Data Integrity Config equalities (resolve.md, "Check
        // update.proof"), checked before any signature work. The capability
        // is compared by string equality against the URN derived for this
        // DID: the spec says the value equals the URN the config specifies.
        let proof = &update.proof.inner;
        if proof.proof_purpose != ProofPurpose::CapabilityInvocation {
            return Err(Btcr2Error::invalid_did_update(
                "proof proofPurpose is not capabilityInvocation",
            ));
        }
        if proof.capability_action != "Write" {
            return Err(Btcr2Error::invalid_did_update(
                "proof capabilityAction is not \"Write\"",
            ));
        }
        let expected_capability = derive_root_capability(self.fields.id.clone());
        if proof.capability != expected_capability {
            return Err(Btcr2Error::invalid_did_update(
                "proof capability is not the root capability URN of this DID",
            ));
        }

        // The proof's verificationMethod MUST be identified by an entry of this
        // document's capabilityInvocation set, and the key is read from that
        // entry (resolve.md, "Check update.proof"). Shared with
        // construct_signed_update via the single lookup helper; a missing entry
        // or a dangling reference is the spec-literal INVALID_DID_UPDATE.
        let public_key = self
            .fields
            .invoking_public_key(&proof.verification_method)?;

        // Proof time bounds against the block that confirmed the announcing
        // beacon signal (resolve.md, "Check update.proof", footnote 6):
        // `created` against the header timestamp, `expires` against
        // `mediantime`. Strict comparisons: an equal timestamp passes. A proof
        // carrying `expires` is rejected when the mediantime is unavailable —
        // the spec makes the check unconditional, so it cannot be skipped.
        if let Some(created) = proof.created
            && created > announcing_block.timestamp
        {
            return Err(Btcr2Error::invalid_did_update(
                "proof created is after the announcing block's header timestamp",
            ));
        }
        if let Some(expires) = proof.expires {
            match announcing_block.mediantime {
                Some(mediantime) if expires < mediantime => {
                    return Err(Btcr2Error::invalid_did_update(
                        "proof expires is before the announcing block's mediantime",
                    ));
                }
                Some(_) => {}
                None => {
                    return Err(Btcr2Error::invalid_did_update(
                        "proof expires cannot be checked: the announcing block's mediantime is not available",
                    ));
                }
            }
        }
        if let (Some(created), Some(expires)) = (proof.created, proof.expires)
            && expires < created
        {
            return Err(Btcr2Error::invalid_did_update(
                "proof expires is before proof created",
            ));
        }

        // Resolve-path apply site: a proof-verification failure MUST surface as
        // INVALID_DID_UPDATE (resolve.md:282), not the granular ProofVerification
        // code. Every other error apply_update raises is already InvalidDidUpdate,
        // so the whole apply step is spec-uniform. Find-refs confirms apply_update
        // has one production caller — the resolver resolve path — so this collapse
        // is resolve-path-only (no construction caller loses a granular variant).
        CryptoSuite
            .data_integrity_verify_proof(public_key, update, &ProofPurpose::CapabilityInvocation)
            .map_err(|e| {
                Btcr2Error::invalid_did_update("update proof failed verification").with_source(e)
            })?;

        // Apply the patch to a clone and commit only after every check below
        // passes, so a rejected update never leaves a half-mutated document
        // behind for the resolver to keep iterating with.
        // The patch is applied one operation at a time under the document
        // bounds, so a hostile patch is refused before it can grow the clone
        // without bound, and before the targetHash comparison below.
        let mut patched = self.json_data.clone();
        apply_patch_bounded(&mut patched, &update.patch)?;

        // The post-patch document id MUST equal the DID (resolve.md:238). This
        // compares it with the pre-patch id; that one is the DID, because the
        // document a resolution starts from was refused unless its id was the
        // DID (`check_genesis_id`, or the k1 template) and every applied patch
        // left it unchanged. Checked on the raw JSON before the typed parse, so
        // an id change is reported as such even when the new id is not a
        // did:btcr2 identifier.
        check_id_unchanged(&self.json_data, &patched)?;

        // No typed `fields.id != self.fields.id` check follows: `fields.id` is
        // parsed from the same raw `id` string just compared equal to this
        // document's, which itself parsed to `self.fields.id`, so it cannot differ.
        let fields = DocumentFields::try_from((&patched, None)).map_err(|e| {
            Btcr2Error::invalid_did_update("updated DID document is non-conformant")
                .with_source(Btcr2Error::from(e))
        })?;

        let candidate = InitialDocument {
            fields,
            json_data: patched,
        };
        let candidate_hash = candidate.hash().map_err(|e| {
            Btcr2Error::invalid_did_update("the updated document is not I-JSON").with_source(e)
        })?;
        if candidate_hash != update.target_hash {
            return Err(Btcr2Error::invalid_did_update(
                "hash of updated document does not match target hash",
            ));
        }

        *self = candidate;
        Ok(())
    }
}

impl AsRef<Value> for InitialDocument {
    fn as_ref(&self) -> &Value {
        &self.json_data
    }
}

impl CanonicalHash for InitialDocument {}

/// Representation of intermediate DID document, according to did::btcr2 specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntermediateDocument {
    // The beacon services of the intermediate (placeholder-DID) document.
    pub(crate) service: Vec<Beacon>,
    json_data: Value,
}

impl AsRef<Value> for IntermediateDocument {
    fn as_ref(&self) -> &Value {
        &self.json_data
    }
}

impl CanonicalHash for IntermediateDocument {}

impl IntermediateDocument {
    /// Create an intermediate document from a JSON string. Text that repeats
    /// a member name inside an object is refused as `INVALID_DID_DOCUMENT`
    /// (RFC 8785 §3.1).
    pub fn from_json_string(json: &str, network: Network) -> Result<Self, Btcr2Error> {
        Self::from_json_value(document_value(json)?, network)
    }

    /// Create an intermediate document from a JSON Value. A document that
    /// does not parse is `INVALID_DID_DOCUMENT`, with the reason as the
    /// error's source.
    pub fn from_json_value(value: Value, network: Network) -> Result<Self, Btcr2Error> {
        // validate structural integrity
        let fields = DocumentFields::<String>::try_from((&value, Some(network)))?;

        Ok(Self {
            service: fields.service,
            json_data: value,
        })
    }

    /// Build the Initial DID Document from this genesis (intermediate)
    /// document by replacing every `did:btcr2:_` placeholder with `did`
    /// (`did-btcr2/src/operations/resolve.md`, "Establish current_document").
    /// It does what the spec says (did-btcr2/src/operations/resolve.md:101): it
    /// serializes the Genesis Document with JCS (RFC 8785), replaces every
    /// occurrence of `did:btcr2:_` in that text with the DID, and parses the
    /// result, on the one path the sidecar and the content genesis documents
    /// share. A number in the genesis document therefore resolves to the
    /// value RFC 8785 writes for it (`1.0` becomes the integer `1`). The text
    /// is parsed back into a `serde_json::Value`, so without serde_json's
    /// `arbitrary_precision` a number held as an `f64` is printed serde_json's
    /// way, not RFC 8785's (`1e-6` for RFC 8785's `0.000001`, `1e+20` for its
    /// `100000000000000000000`).
    ///
    /// Literal, on the serialized document: every occurrence of the
    /// placeholder text is replaced — as a whole value, as a `#fragment`
    /// prefix, inside a longer string such as a service endpoint URL, and in
    /// an object key alike — because that is what every other implementation
    /// does, and the first update's `sourceHash` is the hash of the result.
    /// A narrower substitution would yield a different initial document, a
    /// different `sourceHash`, and an `INVALID_DID_UPDATE` here for an update
    /// that applies everywhere else.
    ///
    /// This substitution is where an external DID's `sourceHash` is anchored.
    /// The first update's `sourceHash` is the JCS-then-SHA-256 hash of the
    /// document AFTER this substitution — never of the sidecar
    /// `genesisDocument` bytes as shipped. The as-shipped bytes hash to the
    /// DID's genesis bytes (the `x1` identifier payload) instead, so a reader
    /// who hashes the sidecar genesis document directly and compares it to
    /// `sourceHash` will see a mismatch that is not a defect. Pinned over every
    /// external vector with updates by
    /// `external_source_hash_is_the_initial_document_after_placeholder_substitution`.
    ///
    /// A document past the size or nesting bound in [`crate::limits`] is
    /// refused before substitution, as `INVALID_DID_DOCUMENT`. So is one whose
    /// `id` is not `did` after substitution: a genesis document that names
    /// another DID hashes to an x1 DID of its own, and the resolved document's
    /// `id` MUST be the DID that was resolved (DID Resolution, `didDocument`).
    /// Both the create and the resolve path build the initial document here.
    pub(crate) fn into_initial(self, did: &Did) -> Result<InitialDocument, Btcr2Error> {
        // Substitution only lengthens strings and never changes nesting, so an
        // intermediate document past a bound is past it after substitution too.
        // Refuse it before the serialized, substituted copy is built (each
        // placeholder grows about sixfold). The exact check runs on the result.
        limits::check_document(&self.json_data).map_err(|breach| {
            Btcr2Error::invalid_did_document(
                "the genesis document is past a document bound before placeholder substitution",
            )
            .with_source(breach)
        })?;
        // resolve.md:101: serialize with JCS, then replace on that text. The
        // mapped error is never reached: `canonicalize` fails only on a number
        // with no finite double value, which a `Value` holds only under
        // serde_json's `arbitrary_precision`, and both callers hash this same
        // value through JCS first (`initial_from_genesis_value` before
        // resolving, `genesis_hash` in `from_external_intermediate` before
        // creating). Canonicalization is deterministic, so a value that
        // reaches this line canonicalizes.
        let text = crate::jcs::canonicalize(&self.json_data).map_err(|e| {
            Btcr2Error::invalid_did_document("the genesis document has no RFC 8785 serialization")
                .with_source(e)
        })?;
        let json_data = replace_text(&text, DID_PLACEHOLDER, did.encode())?;

        // A genesis that does not parse as an initial document surfaces as a
        // typed error, never a panic on attacker-supplied sidecar data. The
        // detail names the fault, not only the wrapper's summary.
        let initial = InitialDocument::from_json_value(json_data).map_err(not_conformant)?;
        check_genesis_id(&initial, did)?;
        Ok(initial)
    }

    /// The inverse of [`IntermediateDocument::into_initial`]: every occurrence
    /// of the document's DID replaced with the `did:btcr2:_` placeholder, by
    /// the same literal text replacement. Used by the in-memory
    /// `initial_document` sidecar shortcut to recover the genesis document it
    /// was bound from; the spec-form `genesisDocument` path hashes the
    /// shipped document directly and never needs this.
    ///
    /// This reverse replacement is not a specification step, so it serializes
    /// with serde_json; every hash taken of its result re-canonicalizes it.
    pub(crate) fn from_initial(initial_doc: &InitialDocument) -> Result<Self, Btcr2Error> {
        let did = &initial_doc.fields.id;
        let text = serde_json::to_string(&initial_doc.json_data).map_err(|e| {
            Btcr2Error::invalid_did_document("document does not serialize").with_source(e)
        })?;
        let json_data = replace_text(&text, did.encode(), DID_PLACEHOLDER)?;

        let service = initial_doc.fields.service.clone();

        Ok(Self { service, json_data })
    }
}

/// Replace every occurrence of `from` with `to` in the serialized document
/// `text` and parse the result back. A failure to re-parse would mean the
/// replacement produced a document that is not JSON, which is reported
/// rather than assumed away.
///
/// The replacement can make two member names of one object equal (a key
/// holding the placeholder beside one holding the DID), which a parsed value
/// would collapse to the last; the substituted text is therefore checked for
/// repeated names before it is parsed (RFC 8785 §3.1).
fn replace_text(text: &str, from: &str, to: &str) -> Result<Value, Btcr2Error> {
    let replaced = text.replace(from, to);
    let not_json = |e: serde_json::Error| {
        Btcr2Error::invalid_did_document(format!(
            "document is not JSON after replacing `{from}` with `{to}`"
        ))
        .with_source(e)
    };
    if let Some(pointer) = crate::json::first_repeat(replaced.as_bytes()).map_err(not_json)? {
        let pointer = limits::shown_pointer(&pointer, limits::SHOWN_TEXT_CHARS);
        return Err(Btcr2Error::invalid_did_document(format!(
            "the document repeats the member name at `{pointer}` after replacing `{from}` with `{to}`"
        )));
    }
    serde_json::from_str(&replaced).map_err(not_json)
}

/// Parse document text, refusing it as `INVALID_DID_DOCUMENT` when an object
/// in it repeats a member name: a parsed value keeps only the last occurrence,
/// so the document hashed and the document read would differ (RFC 8785 §3.1,
/// §5). Text that is not JSON is `INVALID_DID_DOCUMENT` too, with the parse
/// error as its source.
fn document_value(json: &str) -> Result<Value, Btcr2Error> {
    if let Some(pointer) = crate::json::first_repeat(json.as_bytes()).map_err(Error::JsonParse)? {
        let pointer = limits::shown_pointer(&pointer, limits::SHOWN_TEXT_CHARS);
        return Err(Btcr2Error::invalid_did_document(format!(
            "the document is not I-JSON: the member name at `{pointer}` is given more than once"
        )));
    }
    Ok(serde_json::from_str(json).map_err(Error::JsonParse)?)
}

/// Resolve a DID URL reference against the document's DID.
///
/// DID Core 1.1 §3.2.1 applies RFC 3986 §5.2 with the DID as the base URI:
/// scheme `did`, authority `method:method-specific-id`, empty path. A
/// reference with a scheme of its own (`did:…`, `urn:uuid:…`, `https://…`;
/// see `has_scheme`) is absolute and returned unchanged (§5.2.2): it is
/// neither case-normalised nor parsed, so a DID of another method passes
/// through as written. A relative one is re-composed onto the DID: `#f` and
/// `?q` append; a path
/// merges as `/` + path (§5.2.3, base has an authority and an empty path)
/// and is dot-normalised (§5.2.4), so `key-1`, `./key-1` and `../key-1`
/// all resolve to `<did>/key-1` and no reference can climb above the DID.
/// Implementations MUST resolve a relative DID URL against the document
/// id before they compare (did-btcr2/src/data-structures.md).
///
/// The base is always the document's own `id`, never a DID taken from the
/// proof or the capability, so an update cannot choose what a relative
/// reference resolves against.
pub(crate) fn absolutize_did_url(reference: &str, base: &Did) -> String {
    if has_scheme(reference) {
        return reference.to_owned();
    }
    let (before_fragment, fragment) = match reference.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (reference, None),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (before_fragment, None),
    };
    let mut target = base.encode().to_owned();
    if !path.is_empty() {
        let merged = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        target.push_str(&remove_dot_segments(&merged));
    }
    if let Some(query) = query {
        target.push('?');
        target.push_str(query);
    }
    if let Some(fragment) = fragment {
        target.push('#');
        target.push_str(fragment);
    }
    target
}

/// Whether `reference` begins with an RFC 3986 §3.1 scheme followed by `:`
/// (`scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
///
/// Such a reference is absolute. The test is exact for a well-formed
/// reference, since §4.2 forbids a `:` in the first segment of a
/// relative-path reference (`./a:b` is how one is written), and a `/`, `?`
/// or `#` before the first `:` cannot appear in a scheme.
fn has_scheme(reference: &str) -> bool {
    let Some((scheme, _)) = reference.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// RFC 3986 §5.2.4 `remove_dot_segments`, rule for rule (A–E).
pub(crate) fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_owned();
    let mut output = String::new();
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            // A: a leading "../" or "./" is dropped
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("/./") {
            // B: "/./" becomes "/"
            input = format!("/{rest}");
        } else if input == "/." {
            // B: a trailing "/." becomes "/"
            input = "/".to_owned();
        } else if let Some(rest) = input.strip_prefix("/../") {
            // C: "/../" becomes "/" and the last output segment goes
            input = format!("/{rest}");
            pop_last_segment(&mut output);
        } else if input == "/.." {
            // C: a trailing "/.." becomes "/" and the last output segment goes
            input = "/".to_owned();
            pop_last_segment(&mut output);
        } else if input == "." || input == ".." {
            // D: a bare "." or ".." is dropped
            input.clear();
        } else {
            // E: move the first path segment (with its leading "/", if any,
            // up to but not including the next "/") from input to output
            let start = usize::from(input.starts_with('/'));
            let end = input[start..].find('/').map_or(input.len(), |i| i + start);
            output.push_str(&input[..end]);
            input = input[end..].to_owned();
        }
    }
    output
}

/// Drop the last `/segment` of `output` (RFC 3986 §5.2.4 rule C).
fn pop_last_segment(output: &mut String) {
    match output.rfind('/') {
        Some(i) => output.truncate(i),
        None => output.clear(),
    }
}

// Spec section 7.2.1.1.1
fn generate_beacons(
    did: &Did,
    _resolution_options: &ResolutionOptions,
) -> Result<Vec<Beacon>, Btcr2Error> {
    let secp = secp256k1::Secp256k1::verification_only();
    // A custom network is a valid DID network, but this implementation knows
    // no Bitcoin network to derive its beacon addresses on: neither the
    // document nor the DID is at fault.
    let network = did
        .components()
        .network()
        .bitcoin_network()
        .ok_or_else(|| {
            Btcr2Error::internal_error(
                "the DID's network has no Bitcoin network to derive beacon addresses on",
            )
        })?;
    // TODO: After the `bitcoin` crate is updated, we can remove this extra public key constructor.
    let public_key =
        esploda::bitcoin::PublicKey::new(did.public_key().ok_or(Error::MissingGenesisKey)?);

    let p2pkh_id = format!("{}#initialP2PKH", did.encode());
    let p2wpkh_id = format!("{}#initialP2WPKH", did.encode());
    let p2tr_id = format!("{}#initialP2TR", did.encode());

    let p2pkh_beacon = Address::p2pkh(&public_key, network);
    // A k1 genesis key is a compressed secp256k1 key, which always has a
    // P2WPKH address; a failure here is this crate's invariant breaking.
    let p2wpkh_beacon = Address::p2wpkh(&public_key, network).map_err(|e| {
        Btcr2Error::internal_error("the genesis key has no P2WPKH address").with_source(e)
    })?;
    let p2tr_beacon = Address::p2tr(&secp, public_key.inner.into(), None, network);

    // TODO: Allow overriding the default minimum confirmations required in `ResolutionOptions`?
    Ok(vec![
        Beacon::new(
            did.service_id(p2pkh_id),
            BeaconType::Singleton,
            p2pkh_beacon,
        ),
        Beacon::new(
            did.service_id(p2wpkh_id),
            BeaconType::Singleton,
            p2wpkh_beacon,
        ),
        Beacon::new(did.service_id(p2tr_id), BeaconType::Singleton, p2tr_beacon),
    ])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_vectors::read_vendor_copy;
    use crate::zcap::dereference_root_capability;

    impl Did {
        fn hash_unchecked(&self) -> Sha256Hash {
            match self.components().id_type() {
                IdType::Key(_) => unreachable!(), // todo: parse don't validate
                IdType::External(hash) => hash,
            }
        }
    }

    impl InitialDocument {
        /// The sidecar path of an x1 DID alone, before the document bounds:
        /// the genesis document the sidecar supplies, judged, or the
        /// `MISSING_GENESIS_DOCUMENT` [`InitialDocument::from_did`] raises
        /// when it holds none.
        fn resolve_external(
            did: &Did,
            hash: Sha256Hash,
            resolution_options: &ResolutionOptions,
        ) -> Result<Self, Btcr2Error> {
            Self::external_genesis(did, hash, resolution_options)?
                .ok_or_else(|| genesis_not_supplied(hash))
        }
    }

    /// The first error of type `E` in `err`'s source chain, for a test that
    /// checks which check refused a document.
    fn cause_of<E: std::error::Error + 'static>(err: &Btcr2Error) -> Option<&E> {
        std::iter::successors(std::error::Error::source(err), |e| e.source())
            .find_map(|e| e.downcast_ref::<E>())
    }

    /// The member error behind a document parser's error. Panics when the
    /// chain holds none: the document failed some other way.
    fn json_cause(err: &Btcr2Error) -> &json_tools::JsonError {
        cause_of(err).unwrap_or_else(|| panic!("no member error behind {err:?}"))
    }

    /// The member error behind an `INVALID_DID_DOCUMENT` a document parser
    /// returned. Panics on any other code.
    fn document_cause(err: &Btcr2Error) -> &json_tools::JsonError {
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        json_cause(err)
    }

    /// A raw JSON value hashed through the crate's canonical hash, for a
    /// target document that cannot parse as a `Document`.
    struct RawDocument(Value);

    impl AsRef<Value> for RawDocument {
        fn as_ref(&self) -> &Value {
            &self.0
        }
    }

    impl CanonicalHash for RawDocument {}

    /// Every occurrence of `did:btcr2:_` in the serialized document is
    /// rewritten (did-btcr2#387) — a whole value, a `#fragment` id, a
    /// `/path` or `?query` DID URL, text inside a longer string such as a
    /// service endpoint URL, an array element, and an object key — and the
    /// result is a document again. Nothing is left for a narrower rule to
    /// miss, because the first update's `sourceHash` is the hash of exactly
    /// this document.
    #[test]
    fn replace_text_rewrites_every_occurrence_of_the_placeholder() {
        let v = json!({
            "id": "did:btcr2:_",
            "vm": "did:btcr2:_#key-0",
            "path": "did:btcr2:_/path",
            "query": "did:btcr2:_?service=x",
            "endpoint": "https://hub.example/did:btcr2:_",
            "note": "see did:btcr2:_ in the log",
            "list": ["did:btcr2:_", "did:btcr2:_#svc"],
            "did:btcr2:_": "a key",
            "untouched": "did:btcr2:x1other",
        });
        let out = replace_text(&v.to_string(), "did:btcr2:_", "did:btcr2:x1abc").expect("replaces");
        assert_eq!(out["id"], "did:btcr2:x1abc");
        assert_eq!(out["vm"], "did:btcr2:x1abc#key-0");
        assert_eq!(out["path"], "did:btcr2:x1abc/path");
        assert_eq!(out["query"], "did:btcr2:x1abc?service=x");
        assert_eq!(out["endpoint"], "https://hub.example/did:btcr2:x1abc");
        assert_eq!(out["note"], "see did:btcr2:x1abc in the log");
        assert_eq!(out["list"][0], "did:btcr2:x1abc");
        assert_eq!(out["list"][1], "did:btcr2:x1abc#svc");
        assert_eq!(out["did:btcr2:x1abc"], "a key");
        assert_eq!(out["untouched"], "did:btcr2:x1other");

        // And the reverse replacement is the exact inverse on this document.
        let back =
            replace_text(&out.to_string(), "did:btcr2:x1abc", "did:btcr2:_").expect("replaces");
        assert_eq!(back, v);
    }

    /// A replacement that makes two member names of one object equal would
    /// collapse them in a parsed value, so the substituted text is refused as
    /// `INVALID_DID_DOCUMENT`, naming the repeated member (RFC 8785 §3.1). A
    /// replacement that makes no names equal still succeeds.
    #[test]
    fn placeholder_substitution_that_repeats_a_member_is_invalid_did_document() {
        let v = json!({"a": {"did:btcr2:_": 1, "did:btcr2:k1x": 2}});
        match replace_text(&v.to_string(), "did:btcr2:_", "did:btcr2:k1x") {
            Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
                let detail = e.detail();
                assert!(detail.contains("`/a/did:btcr2:k1x`"), "{detail}");
            }
            other => panic!("expected INVALID_DID_DOCUMENT, got {other:?}"),
        }
        let out =
            replace_text(&v.to_string(), "did:btcr2:_", "did:btcr2:k1y").expect("no names collide");
        assert_eq!(out, json!({"a": {"did:btcr2:k1y": 1, "did:btcr2:k1x": 2}}));
    }

    /// RFC 8785 §3.1 and §5: document text that repeats a member name is
    /// refused by each text parser as `INVALID_DID_DOCUMENT`, naming the
    /// repeated member; the same text without the repeat parses, and text that
    /// is not JSON keeps its parse error.
    #[test]
    fn document_text_with_a_repeated_member_is_invalid_did_document() {
        let resolved = valid_resolved_doc_json().to_string();
        let genesis = genesis_with_placeholder_in_an_endpoint().to_string();
        let repeat_id = |text: &str| {
            let out = text.replacen('{', r#"{"id":"did:btcr2:_","#, 1);
            assert_ne!(out, text, "the repeat was inserted");
            out
        };
        let (resolved_repeat, genesis_repeat) = (repeat_id(&resolved), repeat_id(&genesis));

        type Parse<'a> = &'a dyn Fn(&str) -> Result<(), Btcr2Error>;
        let parsers: [(&str, &str, &str, Parse); 3] = [
            ("Document", &resolved, &resolved_repeat, &|t| {
                Document::from_json_string(t).map(drop)
            }),
            ("InitialDocument", &resolved, &resolved_repeat, &|t| {
                InitialDocument::from_json_string(t).map(drop)
            }),
            ("IntermediateDocument", &genesis, &genesis_repeat, &|t| {
                IntermediateDocument::from_json_string(t, Network::Regtest).map(drop)
            }),
        ];
        for (label, valid, repeated, parse) in parsers {
            parse(valid).unwrap_or_else(|e| panic!("{label}: the control parses: {e}"));
            let err = parse(repeated).expect_err(label);
            let details = err.problem_details();
            assert_eq!(
                details["type"], "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
                "{label}"
            );
            assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{label}");
            assert!(err.detail().contains("`/id`"), "{label}: {err:?}");
            let not_json = parse("{").expect_err(label);
            assert_eq!(not_json.code(), ErrorCode::InvalidDidDocument, "{label}");
            assert!(
                cause_of::<serde_json::Error>(&not_json).is_some(),
                "{label}: the JSON parse error is the source: {not_json:?}"
            );
        }
    }

    /// DID Core 1.1 §3.2.1 / RFC 3986 §5.2 with the DID as the base: fragment
    /// and query references append; path references (with or without a
    /// leading `/`, `./` or `../`) become `<did>/` + the dot-normalised path,
    /// so no reference can climb above the DID; a reference with a scheme of
    /// its own (RFC 3986 §3.1, any case) is returned unchanged (and is never
    /// parsed, so a foreign DID passes through as-is). A `:` after a `/`, `?`
    /// or `#`, or in a `./`-prefixed first segment, starts no scheme.
    #[test]
    fn absolutize_did_url_resolves_relative_references_against_the_document_id() {
        let (base, _vm_id, _initial, _document) = source_documents();
        let did = base.encode().to_owned();
        let foreign = "did:btcr2:x1qother#key-0".to_owned();
        let absolute = [
            "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66",
            "https://example.com/beacon#p2wpkh",
            "DID:btcr2:x1qother#key-0",
            "Urn:x",
            "a+b-c.9:rest",
        ];
        let mut table: Vec<(String, String)> = vec![
            ("#key-0".into(), format!("{did}#key-0")),
            ("?versionId=2".into(), format!("{did}?versionId=2")),
            ("/path".into(), format!("{did}/path")),
            ("key-1".into(), format!("{did}/key-1")),
            ("./key-1".into(), format!("{did}/key-1")),
            ("../key-1".into(), format!("{did}/key-1")),
            ("../../key-1".into(), format!("{did}/key-1")),
            ("a/./b/../c?x=1#f".into(), format!("{did}/a/c?x=1#f")),
            ("".into(), did.clone()),
            (format!("{did}#key-0"), format!("{did}#key-0")),
            (foreign.clone(), foreign),
            ("./a:b".into(), format!("{did}/a:b")),
            ("a/b:c".into(), format!("{did}/a/b:c")),
            ("#x:y".into(), format!("{did}#x:y")),
            ("?q=a:b".into(), format!("{did}?q=a:b")),
        ];
        table.extend(absolute.map(|uri| (uri.to_owned(), uri.to_owned())));
        for (reference, expected) in table {
            assert_eq!(
                absolutize_did_url(&reference, &base),
                expected,
                "{reference:?}"
            );
        }
    }

    /// RFC 3986 §5.4.2's two worked examples for `remove_dot_segments`, plus
    /// the two shapes that matter for a DID base: a leading `/../` cannot pop
    /// below the root, and a trailing `/..` leaves the trailing slash.
    #[test]
    fn remove_dot_segments_matches_rfc_3986_examples() {
        assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
        assert_eq!(remove_dot_segments("mid/content=5/../6"), "mid/6");
        assert_eq!(remove_dot_segments("/../key-1"), "/key-1");
        assert_eq!(remove_dot_segments("/a/b/.."), "/a/");
    }

    #[test]
    fn test_document_parse() {
        // Re-homed onto the regtest k1 qgpakaw4 resolved DID document
        // (resolve/output.json.didDocument). Its shape — 3 SingletonBeacon
        // services + 1 Multikey verificationMethod — is the regtest-vector
        // re-derivation of the asserted counts (was the now-deleted mutinynet
        // fixture, same 3/1 shape).
        let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
        let did_document = resolve_output["didDocument"].to_string();
        let doc = Document::from_json_string(&did_document).unwrap();

        assert_eq!(doc.fields.service.len(), 3);
        assert_eq!(doc.fields.verification_method.len(), 1);
    }

    /// A document carrying a non-beacon `service`
    /// (`LinkedDomains`) alongside its beacons parses successfully — the
    /// non-beacon service is retain-and-ignored (excluded from the typed beacon
    /// vec / `beacons()`, but retained in `json_data`) rather than failing the
    /// whole document.
    #[test]
    fn non_beacon_service_is_retained_not_fatal() {
        let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
        let mut did_document = resolve_output["didDocument"].clone();

        let did_id = did_document["id"].as_str().unwrap().to_string();
        did_document["service"].as_array_mut().unwrap().push(json!({
            "id": format!("{did_id}#linked-domain"),
            "type": "LinkedDomains",
            "serviceEndpoint": "https://example.com"
        }));

        let doc = Document::from_json_value(did_document.clone()).expect("parse must succeed");

        // The LinkedDomains service is excluded from beacon logic ...
        assert_eq!(doc.beacons().count(), 3);
        assert_eq!(doc.fields.service.len(), 3);
        // ... but survives in the retained raw envelope (json_data).
        assert_eq!(doc.as_ref()["service"].as_array().unwrap().len(), 4);
    }

    /// Boundary of the leniency policy: a service object with NO `type` field is
    /// malformed and still fails the whole document (the `?` on
    /// `string_from_object(service, "type")` propagates the missing-key error) —
    /// retain-and-ignore covers unknown-but-present types, not absent required
    /// fields.
    #[test]
    fn service_missing_type_still_errors() {
        let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
        let mut did_document = resolve_output["didDocument"].clone();

        let service = &mut did_document["service"].as_array_mut().unwrap()[0];
        service.as_object_mut().unwrap().remove("type");

        assert!(Document::from_json_value(did_document).is_err());
    }

    /// The regtest k1 qgpakaw4 resolved document (three SingletonBeacon
    /// services) with one more service whose `type` is `ty`.
    fn document_with_service_type(ty: Value) -> Value {
        let resolve_output = read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json");
        let mut did_document = resolve_output["didDocument"].clone();
        let did_id = did_document["id"].as_str().unwrap().to_string();
        did_document["service"].as_array_mut().unwrap().push(json!({
            "id": format!("{did_id}#site"),
            "type": ty,
            "serviceEndpoint": "https://example.com"
        }));
        did_document
    }

    /// CID 1.0 §2.1.4, which DID Core 1.1 uses for services: a service
    /// `type` is a string or a set of strings. A set of strings that names no
    /// beacon type (the empty set included) is a non-beacon service: kept in
    /// the document, so in its hash, and left out of the beacons.
    #[test]
    fn a_service_typed_as_a_set_naming_no_beacon_type_is_kept() {
        for ty in [json!(["LinkedDomains", "Website"]), json!([])] {
            let input = document_with_service_type(ty.clone());
            let doc = Document::from_json_value(input.clone())
                .unwrap_or_else(|e| panic!("{ty}: a set-typed service parses: {e:?}"));
            assert_eq!(doc.beacons().count(), 3, "{ty}");
            let services = doc.as_ref()["service"].as_array().unwrap();
            assert_eq!(services.len(), 4, "{ty}");
            assert_eq!(services[3]["type"], ty);
            assert_eq!(
                doc.hash().unwrap(),
                RawDocument(input).hash().unwrap(),
                "{ty}: the hash covers the kept service"
            );
        }
    }

    /// CID 1.0 §2.1.4 allows a service `type` to be a set of strings;
    /// beacons.md Table 1 lists beacon types only as strings. did:btcr2
    /// implementers decided on 2026-11-02 that a service `type` set naming a
    /// beacon type is refused; the specification text is pending. Such a
    /// document is INVALID_DID_DOCUMENT, naming the beacon type, wherever the
    /// beacon type sits in the set.
    #[test]
    fn a_service_typed_as_a_set_naming_a_beacon_type_is_rejected() {
        for (ty, named) in [
            (json!(["SingletonBeacon"]), "SingletonBeacon"),
            (
                json!(["SingletonBeacon", "LinkedDomains"]),
                "SingletonBeacon",
            ),
            (json!(["LinkedDomains", "CASBeacon"]), "CASBeacon"),
            (json!(["SMTBeacon"]), "SMTBeacon"),
        ] {
            let err = Document::from_json_value(document_with_service_type(ty.clone()))
                .expect_err("a set naming a beacon type is refused");
            assert!(
                matches!(document_cause(&err), json_tools::JsonError::BeaconTypeInSet(n) if n == named),
                "{ty}: {err:?}"
            );
        }
    }

    /// A service `type` that is neither a string nor a set of strings is
    /// INVALID_DID_DOCUMENT naming `type`; a missing `type` keeps its
    /// missing-key error.
    #[test]
    fn a_service_type_of_another_json_type_is_rejected() {
        for ty in [
            json!(42),
            json!({}),
            json!(true),
            json!(["LinkedDomains", 1]),
            json!(["SingletonBeacon", null]),
        ] {
            let err = Document::from_json_value(document_with_service_type(ty.clone()))
                .expect_err("a service type of another JSON type is refused");
            assert!(
                matches!(
                    document_cause(&err),
                    json_tools::JsonError::UnexpectedJsonType(f, json_tools::ExpectedType::StringOrArray)
                        if f == "type"
                ),
                "{ty}: {err:?}"
            );
        }

        let mut missing = document_with_service_type(json!("LinkedDomains"));
        missing["service"][3]
            .as_object_mut()
            .unwrap()
            .remove("type");
        let err = Document::from_json_value(missing).expect_err("a service without type");
        assert!(
            matches!(document_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "type"),
            "{err:?}"
        );
    }

    /// An update whose patch adds a set-typed non-beacon service constructs
    /// and applies: the patched document conforms, keeps the service, and
    /// its beacons are unchanged.
    #[test]
    fn an_update_adding_a_set_typed_service_applies() {
        let (did, vm_id, initial, document) = source_documents();
        let service = json!({
            "id": format!("{}#site", did.encode()),
            "type": ["LinkedDomains", "Website"],
            "serviceEndpoint": "https://example.com"
        });
        let patch: Patch = serde_json::from_value(json!([
            { "op": "add", "path": "/service/-", "value": service }
        ]))
        .expect("a valid patch");
        let update = document
            .construct_signed_update(
                patch,
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                source_secret_key(),
            )
            .expect("the set-typed service patch constructs");
        let mut target = initial.clone();
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("the set-typed service patch applies on the resolve path");
        let services = target.as_ref()["service"].as_array().unwrap();
        assert_eq!(services.last(), Some(&service));
        let beacons = |doc: Document| doc.beacons().cloned().collect::<Vec<_>>();
        assert_eq!(
            beacons(Document::from(target)),
            beacons(Document::from(initial))
        );
    }

    /// An update whose patch adds a service typed `["SMTBeacon"]` leaves a
    /// document that is refused, so the update is INVALID_DID_UPDATE, on
    /// construction and on apply, with the document's failure as its source.
    #[test]
    fn an_update_adding_a_set_typed_beacon_service_is_invalid_did_update() {
        let (did, vm_id, initial, document) = source_documents();
        let patch: Patch = serde_json::from_value(json!([{
            "op": "add",
            "path": "/service/-",
            "value": {
                "id": format!("{}#smt", did.encode()),
                "type": ["SMTBeacon"],
                "serviceEndpoint": initial.as_ref()["service"][0]["serviceEndpoint"]
            }
        }]))
        .expect("a valid patch");
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let constructed = document
            .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
            .expect_err("construction refuses the patch");
        let mut target_value = initial.as_ref().clone();
        json_patch::patch(&mut target_value, &patch).expect("the patch applies");
        let update = hand_signed_update(
            &initial,
            &vm_id,
            &patch,
            RawDocument(target_value).hash().unwrap(),
            version,
        );
        let mut target = initial.clone();
        let applied = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("apply refuses the patch");
        for (path, err) in [("construct", constructed), ("apply", applied)] {
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{path}: {err:?}");
            let source = cause_of::<Btcr2Error>(&err).expect("the document's failure");
            assert_eq!(source.code(), ErrorCode::InvalidDidDocument, "{path}");
            assert!(
                matches!(json_cause(&err), json_tools::JsonError::BeaconTypeInSet(n) if n == "SMTBeacon"),
                "{path}: {err:?}"
            );
        }
        assert_eq!(
            target.hash().unwrap(),
            initial.hash().unwrap(),
            "a rejected update leaves the document unchanged"
        );
    }

    // Drives the EXTERNAL x1 q26jeds9 vector. The vector's
    // `other.json.genesisDocument` is authored with the spec-form `did:btcr2:_`
    // genesis placeholder; `into_initial` substitutes it for the real DID, and
    // `sidecar_initial_validation` confirms the rebuilt intermediate hash matches
    // the External `genesisBytes`. (The old flat regtest/x1qgcs.../initialDidDoc.json
    // was deleted by the upstream restructure; this read is homed on the surviving
    // q26jeds9 path.)
    #[test]
    fn test_sidecar_initial_validation() {
        let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");

        let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
            .parse()
            .unwrap();

        let intermediate = IntermediateDocument::from_json_value(
            other["genesisDocument"].clone(),
            Network::Regtest,
        )
        .unwrap();
        let initial_doc = intermediate.into_initial(&did).unwrap();

        let resolution_options = ResolutionOptions {
            sidecar_data: Some(SidecarData {
                initial_document: Some(initial_doc),
                ..Default::default()
            }),
            ..Default::default()
        };

        let hash = did.hash_unchecked();
        let initial_doc =
            InitialDocument::resolve_external(&did, hash, &resolution_options).unwrap();
        assert_eq!(initial_doc.fields.id, did);
    }

    // Production sidecar path: a `SidecarData` deserialized from the spec wire form
    // `{"genesisDocument": <intermediate placeholder doc>}` carries
    // `initial_document: None` and `genesis_document: Some(..)`. `resolve_external`
    // must bridge the genesis document into the initial document (substituting the
    // DID and using the DID's OWN network) and pass `sidecar_initial_validation`.
    // This exercises the serde/CLI path — NOT the in-code struct-literal
    // `initial_document` shortcut used by `test_sidecar_initial_validation`.
    #[test]
    fn resolve_external_bridges_genesis_document_from_serde_path() {
        let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");

        let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
            .parse()
            .unwrap();

        // Deserialize the sidecar from the wire form. This is the exact shape a CLI
        // `--sidecar-out` writes and `resolve --sidecar` reads back: the serde path
        // leaves `initial_document` None and only fills `genesis_document`.
        let sidecar = SidecarData::from_json_value(json!({
            "genesisDocument": other["genesisDocument"].clone(),
        }))
        .unwrap();
        assert!(
            sidecar.initial_document.is_none(),
            "serde path must leave initial_document None; the bridge must build it from genesis_document"
        );
        assert!(sidecar.genesis_document.is_some());

        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..Default::default()
        };

        let hash = did.hash_unchecked();
        let initial_doc =
            InitialDocument::resolve_external(&did, hash, &resolution_options).unwrap();
        assert_eq!(initial_doc.fields.id, did);
    }

    /// A self-contained external (placeholder-DID) genesis document with the
    /// placeholder in every position the literal replacement must reach: the
    /// id, a `#fragment` id, a controller, and INSIDE a non-beacon service's
    /// endpoint URL.
    pub(crate) fn genesis_with_placeholder_in_an_endpoint() -> Value {
        json!({
            "id": "did:btcr2:_",
            "@context": [
                "https://www.w3.org/ns/did/v1.1",
                "https://btcr2.dev/context/v1"
            ],
            "verificationMethod": [{
                "id": "did:btcr2:_#key-0",
                "type": "Multikey",
                "controller": "did:btcr2:_",
                "publicKeyMultibase": "zQ3shTHn9hZ1BHtoZayz4VmPAZT97p2v8swmuPEUwBKHCanTL"
            }],
            "authentication": ["did:btcr2:_#key-0"],
            "assertionMethod": ["did:btcr2:_#key-0"],
            "capabilityInvocation": ["did:btcr2:_#key-0"],
            "capabilityDelegation": ["did:btcr2:_#key-0"],
            "service": [
                {
                    "id": "did:btcr2:_#service-0",
                    "serviceEndpoint": "bitcoin:mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF",
                    "type": "SingletonBeacon"
                },
                {
                    "id": "did:btcr2:_#hub",
                    "type": "LinkedDomains",
                    "serviceEndpoint": "https://hub.example/did:btcr2:_"
                }
            ]
        })
    }

    /// The spec-form path judges `sidecar.genesisDocument` AS SHIPPED — its
    /// hash is the DID's genesis bytes — and then builds the initial document
    /// by the literal replacement, so a placeholder INSIDE a service endpoint
    /// URL is rewritten too. The create path (`from_external_intermediate`)
    /// and the resolve path (`resolve_external`) produce the same initial
    /// document, which is what anchors the first update's `sourceHash`.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Process Sidecar Data" and
    /// "Establish current_document" (every occurrence of `did:btcr2:_` in the
    /// serialized document is replaced, did-btcr2#387).
    #[test]
    fn resolve_external_hashes_the_shipped_genesis_and_replaces_every_placeholder() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let shipped_hash = intermediate.hash().unwrap();
        let (did, created) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("the genesis document mints an x1 DID");
        assert_eq!(
            did.hash_unchecked(),
            shipped_hash,
            "the DID commits to the hash of the genesis document as shipped"
        );

        let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
            .expect("the sidecar deserializes");
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..Default::default()
        };
        let resolved =
            InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options)
                .expect("the shipped genesis document hashes to the DID's genesis bytes");

        assert_eq!(resolved.fields.id, did);
        assert_eq!(
            resolved.as_ref()["service"][1]["serviceEndpoint"],
            format!("https://hub.example/{}", did.encode()),
            "the placeholder inside the endpoint URL is replaced too"
        );
        assert_eq!(
            resolved.as_ref()["service"][1]["id"],
            format!("{}#hub", did.encode())
        );
        assert_eq!(
            resolved, created,
            "create and resolve build the same initial document from one genesis document"
        );
        assert_ne!(
            resolved.hash().unwrap(),
            shipped_hash,
            "the initial document is not the genesis document: its hash is what the first \
             update's sourceHash names"
        );
    }

    /// The placeholder `did:btcr2:_` with its `_` written as a JSON escape
    /// (backslash, `u005f`), built at run time so this source holds no escape.
    fn escaped_placeholder() -> String {
        let backslash = char::from(0x5c_u8);
        format!("did:btcr2:{backslash}u005f")
    }

    /// did-btcr2#387 replaces the placeholder in the JCS text of the Genesis
    /// Document, which writes a decoded `_`, so a placeholder the source text
    /// writes with an escape is still replaced. This crate receives the
    /// document parsed and replaces in its JCS text, which writes the decoded
    /// `_` too, so genesis text whose every placeholder is escaped resolves,
    /// through the sidecar path, to the initial document the plain text gives.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md "Establish current_document".
    #[test]
    fn an_escaped_placeholder_in_the_genesis_text_is_substituted_like_a_plain_one() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let escaped = escaped_placeholder();
        let plain_text = serde_json::to_string(&genesis).unwrap();
        let escaped_text = plain_text.replace(DID_PLACEHOLDER, &escaped);
        assert!(
            !escaped_text.contains(DID_PLACEHOLDER),
            "every placeholder in the text is escaped: {escaped_text}"
        );
        assert!(escaped_text.contains(&escaped), "{escaped_text}");
        let parsed = document_value(&escaped_text).expect("the escaped text is a document");
        assert_eq!(parsed, genesis, "the escape decodes to the placeholder");

        let intermediate = IntermediateDocument::from_json_value(genesis, Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (did, created) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("the genesis document mints an x1 DID");

        let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": parsed }))
            .expect("the sidecar deserializes");
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..Default::default()
        };
        let resolved =
            InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options)
                .expect("the escaped genesis text hashes to the DID's genesis bytes");

        assert_eq!(
            resolved, created,
            "the escaped and the plain text give one document"
        );
        assert_eq!(resolved.fields.id, did);
        assert_eq!(
            resolved.as_ref()["service"][1]["serviceEndpoint"],
            format!("https://hub.example/{}", did.encode())
        );
        let rendered = serde_json::to_string(resolved.as_ref()).unwrap();
        assert!(
            !rendered.contains(DID_PLACEHOLDER),
            "no placeholder is left: {rendered}"
        );
    }

    /// An escaped placeholder cannot smuggle a repeated member name past the
    /// substitution: a member named by the escaped placeholder beside one
    /// named by the DID becomes two members of one name once the placeholder
    /// is replaced, and the document is refused as `INVALID_DID_DOCUMENT`
    /// rather than collapsed to the last member.
    #[test]
    fn an_escaped_placeholder_key_that_collides_with_the_did_is_refused() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (did, _) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("the genesis document mints an x1 DID");

        let plain_text = serde_json::to_string(&genesis).unwrap();
        let body = plain_text
            .strip_suffix('}')
            .expect("the genesis text is an object");
        let text = format!(
            r#"{body},"{escaped}":"one","{did}":"two"}}"#,
            escaped = escaped_placeholder(),
            did = did.encode()
        );
        let value =
            document_value(&text).expect("the text repeats no member name before substitution");
        let collided = IntermediateDocument::from_json_value(value, Network::Regtest)
            .expect("extra members leave the document structurally valid");

        let err = collided
            .into_initial(&did)
            .expect_err("the substituted document repeats a member name");
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert!(err.detail().contains("repeats the member name"), "{err:?}");
    }

    /// A `genesisDocument` whose hash is not the DID's genesis bytes is
    /// `INVALID_OPTIONS` (resolve.md:86), judged before any substitution: here
    /// the endpoint URL differs by one character.
    #[test]
    fn resolve_external_rejects_a_genesis_document_the_did_did_not_commit_to() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (did, _) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("the genesis document mints an x1 DID");

        let mut tampered = genesis;
        tampered["service"][1]["serviceEndpoint"] = json!("https://hub.example/did:btcr2:_/x");
        let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": tampered }))
            .expect("the sidecar deserializes");
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..Default::default()
        };
        let result =
            InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options);
        let Err(e) = result else {
            panic!("a genesis document with the wrong hash must be InvalidOptions, got {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidOptions, "{e:?}");
        let detail = e.detail();
        assert!(
            detail.contains("genesisDocument"),
            "the detail names the sidecar field: {detail}"
        );
    }

    /// RFC 8785 §3.1 and §5: a genesis document holding an integer no double
    /// holds is refused: parsed as a document, `INVALID_DID_DOCUMENT`; as a
    /// sidecar `genesisDocument`, `INVALID_OPTIONS`, since its hash cannot
    /// vouch for it and it is refused as a hash mismatch is (resolve.md:86).
    /// The DID below is created from a genesis holding 2^53; the relayed copy
    /// holds 2^53 + 1, which RFC 8785 writes as 2^53, so its hash still equals
    /// the DID's genesis bytes and only the I-JSON check stands between it and
    /// a resolved document its creator never wrote.
    #[test]
    fn resolve_external_refuses_a_genesis_holding_an_integer_no_double_holds() {
        let mut genesis = genesis_with_placeholder_in_an_endpoint();
        genesis["n"] = json!(9_007_199_254_740_992u64);
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("a genesis document holding 2^53 is I-JSON");
        let (did, _) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("the genesis document mints an x1 DID");

        let mut relayed = genesis;
        relayed["n"] = json!(9_007_199_254_740_993u64);
        assert_eq!(
            crate::jcs::hash(&relayed).unwrap(),
            did.hash_unchecked(),
            "2^53 + 1 canonicalizes as 2^53, so the relayed copy matches the genesis bytes"
        );
        match IntermediateDocument::from_json_value(relayed.clone(), Network::Regtest) {
            Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
                let detail = e.rendered_detail();
                assert!(detail.contains("9007199254740993"), "{detail}");
            }
            other => panic!("expected InvalidDidDocument, got {other:?}"),
        }

        let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": relayed }))
            .expect("the sidecar carries the genesis document unparsed");
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..Default::default()
        };
        match InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options) {
            Err(e) if e.code() == ErrorCode::InvalidOptions => {
                let detail = e.rendered_detail();
                assert!(detail.contains("9007199254740993"), "{detail}");
            }
            other => panic!("expected InvalidOptions, got {other:?}"),
        }
    }

    /// The number check on a shipped sidecar genesis document keeps its
    /// refusal as the source: `INVALID_OPTIONS` with its own detail, the wire
    /// detail ending with the refusal, `Display` without it.
    #[test]
    fn shipped_genesis_number_check_keeps_its_cause() {
        let mut genesis = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&genesis);
        genesis["n"] = json!(9_007_199_254_740_993u64);
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(
                SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
                    .expect("the sidecar carries the genesis document unparsed"),
            ),
            ..Default::default()
        };
        let err =
            InitialDocument::resolve_external(&did, did.hash_unchecked(), &resolution_options)
                .expect_err("2^53 + 1 is not I-JSON");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(err.detail(), "the genesisDocument is not I-JSON");
        let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
        assert!(
            matches!(cause, crate::jcs::Error::InexactInteger(_)),
            "{cause:?}"
        );
        assert!(
            err.rendered_detail().ends_with(&cause.to_string()),
            "{}",
            err.rendered_detail()
        );
    }

    /// The regtest `x1` DID whose genesis bytes are the JCS SHA-256 of
    /// `genesis`, whatever its shape. `from_external_intermediate` parses the
    /// document first, so it cannot mint over one that fails the structure
    /// checks.
    fn x1_did_over(genesis: &Value) -> Did {
        DidComponents::new(
            DidVersion::One,
            Network::Regtest,
            IdType::External(crate::jcs::hash(genesis).expect("the genesis document is I-JSON")),
        )
        .expect("regtest is a valid network")
        .try_into()
        .expect("an external id type encodes to a valid DID")
    }

    /// `genesis_with_placeholder_in_an_endpoint()` with one change.
    fn genesis_with(change: fn(&mut Value)) -> Value {
        let mut genesis = genesis_with_placeholder_in_an_endpoint();
        change(&mut genesis);
        genesis
    }

    /// Another regtest x1 DID and a regtest k1 DID, each a valid did:btcr2
    /// identifier that no genesis document below commits to.
    const OTHER_X1_DID: &str =
        "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f";
    const OTHER_K1_DID: &str =
        "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";

    /// resolve.md:101: the Genesis Document, after the placeholder is
    /// replaced, MUST be conformant to DID Core 1.1, else
    /// `INVALID_DID_DOCUMENT`; this resolver raises it, and the detail names
    /// the fault, not the wrapper's summary. Each DID commits to the broken
    /// document itself, so the hash check (resolve.md:86-87)
    /// passes and the structure is what fails: before substitution for most
    /// rows, after it for the `id` that is not a did:btcr2 identifier and the
    /// `id` that is another DID. The last is
    /// DID Resolution's rule that the resolved document's `id` is the DID
    /// that was resolved: without it the DID would resolve to a document
    /// that claims to be another one.
    #[test]
    fn resolve_external_reports_a_non_conformant_genesis_as_invalid_did_document() {
        let rows: [(&str, Value, &str); 8] = [
            (
                "no @context",
                genesis_with(|g| {
                    g.as_object_mut().expect("an object").remove("@context");
                }),
                "`@context` does not exist",
            ),
            (
                "service is an object",
                genesis_with(|g| g["service"] = g["service"][0].clone()),
                "`service` was expected to be type `Array`",
            ),
            (
                "verification method without id",
                genesis_with(|g| {
                    g["verificationMethod"][0]
                        .as_object_mut()
                        .expect("an object")
                        .remove("id");
                }),
                "`id` does not exist",
            ),
            (
                "id is not a did:btcr2 identifier",
                genesis_with(|g| g["id"] = json!("https://example.com/x")),
                "DID must start with `did:`",
            ),
            (
                "id is another x1 DID",
                genesis_with(|g| g["id"] = json!(OTHER_X1_DID)),
                "not the DID",
            ),
            (
                "id is another k1 DID",
                genesis_with(|g| g["id"] = json!(OTHER_K1_DID)),
                "not the DID",
            ),
            (
                "controller is not DID syntax",
                genesis_with(|g| g["controller"] = json!("alice")),
                "controller `alice` does not conform to DID syntax",
            ),
            ("not an object", json!(5), "is not a JSON object"),
        ];
        for (name, genesis, word) in rows {
            let did = x1_did_over(&genesis);
            let result = resolve_genesis(&did, genesis);
            let Err(e) = result else {
                panic!("{name}: expected InvalidDidDocument, got {result:?}");
            };
            assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
            let detail = e.rendered_detail();
            for summary in [
                "DID:BTCR2 error",
                "DID Encoding error",
                "Error parsing JSON value",
                "Error parsing JSON document",
            ] {
                assert!(
                    !detail.contains(summary),
                    "{name}: the detail carries a wrapper's summary: {detail}"
                );
            }
            assert_eq!(
                detail.matches(word).count(),
                1,
                "{name}: the cause appears once: {detail}"
            );
        }
    }

    /// resolve.md:136 parses each beacon `serviceEndpoint` as a Beacon
    /// Address and names no error for one that does not parse. On the
    /// genesis path the endpoint is committed document content, as at :95,
    /// so it is `INVALID_DID_DOCUMENT`, and the detail carries the address
    /// error.
    #[test]
    fn resolve_external_reports_a_genesis_beacon_endpoint_that_is_not_a_beacon_address_as_invalid_did_document()
     {
        let rows: [(&str, Value, &[&str]); 2] = [
            (
                "not an address",
                genesis_with(|g| {
                    g["service"][0]["serviceEndpoint"] = json!("bitcoin:notanaddress")
                }),
                &["invalid Bitcoin address", "checksum"],
            ),
            (
                "a mainnet address on a regtest DID",
                genesis_with(|g| {
                    g["service"][0]["serviceEndpoint"] =
                        json!("bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT")
                }),
                &[
                    "invalid Bitcoin address",
                    "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
                    "regtest",
                ],
            ),
        ];
        for (name, genesis, words) in rows {
            let did = x1_did_over(&genesis);
            let result = resolve_genesis(&did, genesis);
            let Err(e) = result else {
                panic!("{name}: expected InvalidDidDocument, got {result:?}");
            };
            assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
            let detail = e.rendered_detail();
            for word in words {
                assert!(detail.contains(word), "{name}: {word} in {detail}");
            }
        }
    }

    /// resolve.md:86 before :101: a `genesisDocument` whose hash is not the
    /// DID's genesis bytes is `INVALID_OPTIONS`, judged by its hash before
    /// anything reads its shape or structure, although each document below
    /// would also fail them.
    #[test]
    fn resolve_external_judges_the_genesis_hash_before_its_structure() {
        let intact = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&intact);
        resolve_genesis(&did, intact).expect("the DID commits to the intact genesis document");

        let broken = genesis_with(|g| {
            g.as_object_mut().expect("an object").remove("@context");
        });
        assert!(
            IntermediateDocument::from_json_value(broken.clone(), Network::Regtest).is_err(),
            "the relayed document also fails the structure checks"
        );
        for (name, relayed) in [("not an object", json!(5)), ("no @context", broken)] {
            let result = resolve_genesis(&did, relayed);
            let Err(e) = result else {
                panic!("{name}: expected InvalidOptions, got {result:?}");
            };
            assert_eq!(e.code(), ErrorCode::InvalidOptions, "{e:?}");
            let detail = e.detail();
            assert!(detail.contains("genesisDocument"), "{name}: {detail}");
        }
    }

    /// A genesis document whose `id` names another DID still hashes to an x1
    /// DID of its own. Creation refuses to mint it and resolution refuses to
    /// return it, both as `INVALID_DID_DOCUMENT` naming the two identifiers;
    /// otherwise the minted DID would resolve to a document that claims to be
    /// the other DID. The placeholder genesis it is edited from mints and
    /// resolves, with the DID as its `id`.
    #[test]
    fn a_genesis_whose_id_is_another_did_is_refused_on_create_and_resolve() {
        let intact = genesis_with_placeholder_in_an_endpoint();
        let intermediate = IntermediateDocument::from_json_value(intact.clone(), Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (did, created) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("the placeholder genesis mints an x1 DID");
        assert_eq!(created.fields.id, did);
        let resolved = resolve_genesis(&did, intact).expect("the placeholder genesis resolves");
        assert_eq!(resolved.fields.id, did);

        for other in [OTHER_X1_DID, OTHER_K1_DID] {
            let mut named = genesis_with_placeholder_in_an_endpoint();
            named["id"] = json!(other);
            let intermediate =
                IntermediateDocument::from_json_value(named.clone(), Network::Regtest)
                    .expect("the edited genesis parses as an intermediate document");
            let result = InitialDocument::from_external_intermediate(
                intermediate,
                None,
                Some(Network::Regtest),
            );
            let Err(e) = result else {
                panic!(
                    "{other}: creation must refuse and return no DID, got {:?}",
                    result.map(|(did, _)| did)
                );
            };
            assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
            let detail = e.detail();
            assert!(detail.contains(other), "{other}: {detail}");
            assert!(detail.contains("not the DID"), "{other}: {detail}");

            let minted = x1_did_over(&named);
            let result = resolve_genesis(&minted, named);
            let Err(e) = result else {
                panic!("{other}: resolution must refuse, got {result:?}");
            };
            assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
            let detail = e.detail();
            assert!(detail.contains(other), "{other}: {detail}");
            assert!(detail.contains(minted.encode()), "{other}: {detail}");
        }
    }

    /// The in-memory `initial_document` shortcut recovers the genesis
    /// document by replacing the initial document's own `id` with the
    /// placeholder. An initial document built from a DID's genesis document
    /// with another DID substituted therefore hashes to the DID's genesis
    /// bytes; it is refused by its `id`, as `INVALID_DID_DOCUMENT`. The same
    /// genesis document substituted with the DID itself is accepted.
    #[test]
    fn sidecar_initial_validation_refuses_an_initial_document_whose_id_is_another_did() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&genesis);
        let other: Did = OTHER_X1_DID.parse().expect("a valid did:btcr2 identifier");
        let intermediate = IntermediateDocument::from_json_value(genesis, Network::Regtest)
            .expect("the genesis document is structurally valid");
        let shortcut = |initial: InitialDocument| {
            let resolution_options = ResolutionOptions {
                sidecar_data: Some(SidecarData {
                    initial_document: Some(initial),
                    ..Default::default()
                }),
                ..Default::default()
            };
            InitialDocument::from_did(&did, &resolution_options)
        };

        let own = intermediate
            .clone()
            .into_initial(&did)
            .expect("the genesis document substituted with its own DID");
        let accepted = shortcut(own).expect("an initial document of this DID is accepted");
        assert_eq!(accepted.fields.id, did);

        let substituted = intermediate
            .into_initial(&other)
            .expect("the genesis document substituted with another DID names that DID");
        assert_eq!(
            IntermediateDocument::from_initial(&substituted)
                .expect("the substitution reverses")
                .hash()
                .expect("I-JSON"),
            did.hash_unchecked(),
            "the reversal recovers the genesis document this DID commits to"
        );
        let result = shortcut(substituted);
        let Err(e) = result else {
            panic!("expected InvalidDidDocument, got {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        let detail = e.detail();
        assert!(detail.contains(OTHER_X1_DID), "{detail}");
        assert!(detail.contains(did.encode()), "{detail}");
    }

    // `sidecar_initial_validation` recomputes the intermediate-document hash from
    // the supplied initial document and rejects it when that hash does not equal
    // the External `genesisBytes`. Here the bound initial document is correct; the
    // only divergence is a deliberately corrupted hash argument (one byte flipped
    // in the External genesisBytes), so the failure is isolated to the hash check
    // and the error must be `InvalidOptions` (resolve.md:86).
    #[test]
    fn test_sidecar_initial_validation_hash_mismatch() {
        let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");

        let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
            .parse()
            .unwrap();

        let intermediate = IntermediateDocument::from_json_value(
            other["genesisDocument"].clone(),
            Network::Regtest,
        )
        .unwrap();
        let initial_doc = intermediate.into_initial(&did).unwrap();

        // Flip one byte of the genuine External genesisBytes so the only thing
        // wrong is the hash passed to validation.
        let mut wrong_bytes = *did.hash_unchecked().as_bytes();
        wrong_bytes[0] ^= 0xff;
        let wrong = Sha256Hash::from(wrong_bytes);

        let result = initial_doc.sidecar_initial_validation(&did, wrong);
        assert!(
            matches!(&result, Err(e) if e.code() == ErrorCode::InvalidOptions),
            "hash mismatch must error InvalidOptions, got: {result:?}"
        );
    }

    // The sidecar hash-mismatch detail surfaced into
    // `didResolutionMetadata` must be a real, human-readable string — never the
    // shipped `TODO` placeholder. This test is fixture-free (it builds the initial
    // document deterministically via `source_documents`) so the content assertion
    // always runs, and it drives the same `hash_bytes != hash` branch by passing a
    // deliberately corrupted hash. It asserts the variant (`InvalidOptions`,
    // resolve.md:86) and that the detail is non-empty and contains no `TODO`.
    #[test]
    fn sidecar_initial_validation_mismatch_detail_is_real_and_todo_free() {
        let (did, _vm_id, initial, _document) = source_documents();

        // The genuine intermediate hash of `initial`; flip one byte so the only
        // divergence is the hash argument and the mismatch branch is exercised.
        let mut wrong_bytes = *IntermediateDocument::from_initial(&initial)
            .expect("the initial document reverses to its genesis document")
            .hash()
            .unwrap()
            .as_bytes();
        wrong_bytes[0] ^= 0xff;
        let wrong = Sha256Hash::from(wrong_bytes);

        let result = initial.sidecar_initial_validation(&did, wrong);
        let Err(e) = result else {
            panic!("hash mismatch must error InvalidOptions, got: {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InvalidOptions, "{e:?}");
        let detail = e.detail();
        assert!(
            !detail.is_empty(),
            "the sidecar mismatch detail must be non-empty"
        );
        assert!(
            !detail.contains("TODO"),
            "the sidecar mismatch detail must not contain the TODO placeholder, got: {detail:?}"
        );
    }

    /// An external vector's first-update `sourceHash` is the hash of the
    /// initial document after `did:btcr2:_` placeholder substitution, not of
    /// the sidecar genesis document as shipped. Both halves are asserted: the
    /// as-shipped genesis hashes to the DID's genesis bytes, and the
    /// substituted initial document hashes to the vector's `sourceHash`.
    /// Iterates the external vectors of the test-suite at `19f8d424` that
    /// carry an update, read from their in-repository copies, so it never
    /// skips and a copy that breaks the recipe fails here by name.
    #[test]
    fn external_source_hash_is_the_initial_document_after_placeholder_substitution() {
        const EXTERNAL_WITH_UPDATES: &[&str] = &[
            "mutinynet/x1/q425c5wf",
            "mutinynet/x1/q550pp4e",
            "mutinynet/x1/q5cfewep",
            "mutinynet/x1/q5ugrf3w",
            "mutinynet/x1/qkrrp544",
            "regtest/x1/q26jeds9",
            "regtest/x1/qfl7se8f",
        ];
        for id in EXTERNAL_WITH_UPDATES {
            let input = read_vendor_copy(&format!("{id}/resolve/input.json"));
            let did: Did = input["did"]
                .as_str()
                .unwrap_or_else(|| panic!("{id}: `did` is a string"))
                .parse()
                .unwrap_or_else(|e| panic!("{id}: `did` parses: {e}"));
            let sidecar = &input["resolutionOptions"]["sidecar"];
            let genesis = sidecar["genesisDocument"].clone();
            assert!(
                genesis.is_object(),
                "{id}: sidecar carries a genesisDocument object"
            );
            let first_update = Update::from_json_value(sidecar["updates"][0].clone())
                .unwrap_or_else(|e| panic!("{id}: first sidecar update parses: {e}"));

            let intermediate =
                IntermediateDocument::from_json_value(genesis, did.components().network())
                    .unwrap_or_else(|e| panic!("{id}: genesisDocument parses: {e}"));
            assert_eq!(
                intermediate.hash().unwrap(),
                did.hash_unchecked(),
                "{id}: as-shipped genesis hashes to the DID's genesis bytes"
            );
            assert_ne!(
                intermediate.hash().unwrap(),
                first_update.source_hash,
                "{id}: sourceHash is NOT the hash of the as-shipped genesis document"
            );

            let initial = intermediate
                .into_initial(&did)
                .unwrap_or_else(|e| panic!("{id}: into_initial succeeds: {e}"));
            assert_eq!(
                initial.hash().unwrap(),
                first_update.source_hash,
                "{id}: sourceHash is the hash AFTER did:btcr2:_ -> DID substitution"
            );
        }
    }

    // When `from_did` is given no sidecar genesis source at all, it
    // cannot build the Genesis Document and, with no CAS to retrieve it from,
    // names that outcome MISSING_GENESIS_DOCUMENT, as resolve.md:87 does for
    // a Genesis Document not available from CAS (`Document::resolve` instead
    // asks the caller for the content `genesis_bytes` names). It must return
    // the typed `ErrorCode::MissingGenesisDocument` rather than panicking — a
    // remote-published External DID with no sidecar genesis cannot crash the
    // resolver. Its detail names the condition in the spec's terms, not this
    // crate's API.
    #[test]
    fn external_genesis_without_sidecar_is_missing_genesis_document() {
        let did: Did = "did:btcr2:x1q26jeds9at48fu5jvpya5s88eqpzne77sp6zlrr9v5dtg7jppa08uhacp3f"
            .parse()
            .unwrap();

        // No sidecar genesis document supplied → the `.and_then` chain yields
        // None and the not-found branch fires.
        let resolution_options = ResolutionOptions::default();

        let result = InitialDocument::from_did(&did, &resolution_options);
        let err = result.expect_err("an x1 DID with no genesis source is refused");
        assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        assert_eq!(err.detail(), genesis_not_available_detail(&did));
    }

    // An x1 sidecar whose genesisDocument carries an empty `service` array
    // resolves: the spec lists `service` among the properties a DID document
    // "can optionally include" (did-btcr2/src/data-structures.md:64-71). The
    // initial document is the genesis with the placeholder replaced, and it
    // declares no beacon.
    #[test]
    fn resolve_external_accepts_a_genesis_with_no_beacon_service() {
        let raw = include_str!("../fixtures/spec-form/sidecar-empty-service-genesis.json");
        let value: Value = serde_json::from_str(raw).unwrap();

        // Staging check: the empty-service genesis parses as an intermediate
        // document, and the DID below commits to it.
        let intermediate = IntermediateDocument::from_json_value(
            value["genesisDocument"].clone(),
            Network::Regtest,
        );
        assert!(
            intermediate.is_ok(),
            "empty-service genesis must parse as an intermediate document, got: {intermediate:?}"
        );
        // The DID that commits to THIS genesis document, so the shipped-hash
        // check `resolve_external` runs first passes.
        let did: Did = DidComponents::new(
            DidVersion::One,
            Network::Regtest,
            IdType::External(intermediate.expect("parsed above").hash().unwrap()),
        )
        .expect("regtest is a valid network")
        .try_into()
        .expect("an external id type encodes to a valid DID");

        // Drive the production serde/CLI sidecar path: a `SidecarData` deserialized
        // from the wire form leaves `initial_document` None and fills
        // `genesis_document`, so `resolve_external` bridges it via `into_initial`.
        let sidecar = SidecarData::from_json_value(value).unwrap();
        assert!(sidecar.genesis_document.is_some());
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..Default::default()
        };

        let hash = did.hash_unchecked();
        let initial = InitialDocument::resolve_external(&did, hash, &resolution_options)
            .expect("a genesis with no beacon service resolves");
        assert_eq!(initial.fields.id, did);
        assert!(initial.fields.service.is_empty());
    }

    // The `create --external` path shares the same into_initial bridge as the
    // resolve/sidecar path above: an externally-authored genesis with an empty
    // `service` array creates the DID that commits to it, with no beacon.
    #[test]
    fn from_external_intermediate_accepts_a_genesis_with_no_beacon_service() {
        let raw = include_str!("../fixtures/spec-form/sidecar-empty-service-genesis.json");
        let value: Value = serde_json::from_str(raw).unwrap();

        let intermediate = IntermediateDocument::from_json_value(
            value["genesisDocument"].clone(),
            Network::Regtest,
        )
        .expect("the empty-service genesis parses as an intermediate document");
        let expected: Did = DidComponents::new(
            DidVersion::One,
            Network::Regtest,
            IdType::External(intermediate.hash().unwrap()),
        )
        .expect("regtest is a valid network")
        .try_into()
        .expect("an external id type encodes to a valid DID");

        let (did, initial) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("a genesis with no beacon service creates a DID");
        assert_eq!(did, expected);
        assert_eq!(initial.fields.id, expected);
        assert_eq!(Document::from(initial).beacons().count(), 0);
    }

    /// The endpoint-placeholder genesis with one extra top-level `padding`
    /// member, parsed as an intermediate document (so a failure below is
    /// isolated to the bound, not to the intermediate document's shape).
    fn padded_intermediate(padding: Value) -> (Value, IntermediateDocument) {
        let mut genesis = genesis_with_placeholder_in_an_endpoint();
        genesis["padding"] = padding;
        let intermediate = IntermediateDocument::from_json_value(genesis.clone(), Network::Regtest)
            .expect("the padded genesis parses as an intermediate document");
        (genesis, intermediate)
    }

    /// An intermediate whose own JCS serialization is past the size bound.
    fn oversized_intermediate() -> (Value, IntermediateDocument) {
        let (genesis, intermediate) = padded_intermediate(json!("p".repeat(270_000)));
        assert!(crate::limits::jcs_len(&genesis) > crate::limits::MAX_DOCUMENT_BYTES);
        (genesis, intermediate)
    }

    /// An intermediate under the size bound that placeholder substitution
    /// pushes past it: each `did:btcr2:_` (11 bytes) becomes the full x1 DID.
    fn substitution_pushed_intermediate() -> (Value, IntermediateDocument) {
        let (genesis, intermediate) = padded_intermediate(json!(DID_PLACEHOLDER.repeat(5000)));
        assert!(crate::limits::jcs_len(&genesis) < crate::limits::MAX_DOCUMENT_BYTES);
        (genesis, intermediate)
    }

    /// The x1 DID that commits to `intermediate`, computed the way
    /// `from_external_intermediate` does (which now refuses these geneses).
    fn x1_did_for(intermediate: &IntermediateDocument) -> Did {
        DidComponents::new(
            DidVersion::default(),
            Network::Regtest,
            IdType::External(intermediate.hash().unwrap()),
        )
        .expect("regtest is a valid network")
        .try_into()
        .expect("an External hash encodes to a valid DID")
    }

    fn resolve_genesis(did: &Did, genesis: Value) -> Result<InitialDocument, Btcr2Error> {
        let sidecar = SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
            .expect("the sidecar deserializes");
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            ..Default::default()
        };
        InitialDocument::from_did(did, &resolution_options)
    }

    fn expect_invalid_did_document(result: Result<InitialDocument, Btcr2Error>) -> String {
        let err = result.expect_err("the genesis is past a document bound");
        let details = err.problem_details();
        assert_eq!(
            details["type"], "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
            "{err:?}"
        );
        details["detail"]
            .as_str()
            .expect("detail is a string")
            .to_owned()
    }

    #[test]
    fn from_did_rejects_an_external_genesis_past_the_size_bound_before_substitution() {
        let (genesis, intermediate) = oversized_intermediate();
        let did = x1_did_for(&intermediate);
        let msg = expect_invalid_did_document(resolve_genesis(&did, genesis));
        assert!(msg.contains("before placeholder substitution"), "{msg}");
        assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
    }

    #[test]
    fn from_did_rejects_an_external_genesis_that_substitution_pushes_past_the_size_bound() {
        let (genesis, intermediate) = substitution_pushed_intermediate();
        let did = x1_did_for(&intermediate);
        let msg = expect_invalid_did_document(resolve_genesis(&did, genesis));
        assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
        assert!(!msg.contains("before placeholder substitution"), "{msg}");
    }

    /// A shipped genesis that is both oversized and has a hash other than the
    /// DID's genesis bytes is `INVALID_OPTIONS` (resolve.md:86): the hash is
    /// judged first.
    #[test]
    fn from_did_judges_the_genesis_hash_before_the_size_bound() {
        let small = IntermediateDocument::from_json_value(
            genesis_with_placeholder_in_an_endpoint(),
            Network::Regtest,
        )
        .expect("the genesis document is structurally valid");
        let (did, _) =
            InitialDocument::from_external_intermediate(small, None, Some(Network::Regtest))
                .expect("the small genesis mints an x1 DID");
        let (oversized, _) = oversized_intermediate();
        let err = resolve_genesis(&did, oversized).expect_err("the genesis does not match");
        let details = err.problem_details();
        let kind = details["type"].as_str().expect("type is a string");
        assert!(kind.ends_with("#INVALID_OPTIONS"), "{kind}");
    }

    #[test]
    fn from_external_intermediate_refuses_a_genesis_past_the_size_bound() {
        let (_, intermediate) = oversized_intermediate();
        let result =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest));
        let Err(e) = result else {
            panic!(
                "expected InvalidDidDocument and no DID, got {:?}",
                result.map(|(did, _)| did)
            );
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        let msg = e.detail();
        assert!(msg.contains("before placeholder substitution"), "{msg}");
    }

    #[test]
    fn from_external_intermediate_refuses_a_genesis_that_substitution_pushes_past_the_size_bound() {
        let (_, intermediate) = substitution_pushed_intermediate();
        let result =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest));
        let Err(e) = result else {
            panic!(
                "expected InvalidDidDocument and no DID, got {:?}",
                result.map(|(did, _)| did)
            );
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&e);
        let msg = e.rendered_detail();
        assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
    }

    #[test]
    fn from_external_intermediate_refuses_a_genesis_past_the_depth_bound() {
        // 65 nested objects inside one member: small in bytes, within
        // serde_json's parse limit, one level past the depth bound.
        let mut nested = json!({});
        for _ in 1..65 {
            nested = json!({ "a": nested });
        }
        let (_, intermediate) = padded_intermediate(nested);
        let result =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest));
        let Err(e) = result else {
            panic!(
                "expected InvalidDidDocument and no DID, got {:?}",
                result.map(|(did, _)| did)
            );
        };
        assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
        crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&e);
        let msg = e.rendered_detail();
        assert!(msg.contains("deeper than 64"), "{msg}");
    }

    /// The genesis source of an x1 DID whose sidecar has no genesis document
    /// is its `genesis_bytes`, for the resolver to ask the caller for.
    #[test]
    fn genesis_for_resolve_defers_an_x1_genesis_the_sidecar_lacks() {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        for options in [ResolutionOptions::default(), content_round_options()] {
            match InitialDocument::genesis_for_resolve(&did, &options) {
                Ok(GenesisSource::Pending(hash)) => assert_eq!(hash, did.hash_unchecked()),
                other => panic!("expected the genesis hash, got {other:?}"),
            }
        }
    }

    /// A k1 genesis document and an x1 one in the sidecar are established
    /// now, the same document `from_did` returns; a sidecar genesis that
    /// fails is the same error from both.
    #[test]
    fn genesis_for_resolve_establishes_a_k1_and_a_sidecar_genesis() {
        let k1: Did = OTHER_K1_DID.parse().expect("a well-formed k1 DID parses");
        let options = ResolutionOptions::default();
        match InitialDocument::genesis_for_resolve(&k1, &options) {
            Ok(GenesisSource::Established(doc)) => assert_eq!(
                doc,
                InitialDocument::from_did(&k1, &options).expect("a k1 DID generates its genesis")
            ),
            other => panic!("expected an established k1 genesis, got {other:?}"),
        }

        let genesis = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&genesis);
        let options = sidecar_genesis_options(genesis);
        match InitialDocument::genesis_for_resolve(&did, &options) {
            Ok(GenesisSource::Established(doc)) => assert_eq!(
                doc,
                InitialDocument::from_did(&did, &options).expect("the sidecar genesis resolves")
            ),
            other => panic!("expected an established x1 genesis, got {other:?}"),
        }

        let tampered = genesis_with(|g| g["service"][1]["serviceEndpoint"] = json!("x"));
        let options = sidecar_genesis_options(tampered);
        let deferred = match InitialDocument::genesis_for_resolve(&did, &options) {
            Err(e) => e,
            Ok(source) => panic!("expected InvalidOptions, got {source:?}"),
        };
        let now = InitialDocument::from_did(&did, &options).expect_err("the genesis differs");
        assert_eq!(deferred.code(), ErrorCode::InvalidOptions, "{deferred:?}");
        assert_same_error(&deferred, &now);
    }

    /// Genesis bytes a caller supplied, once parsed, go through the checks
    /// the same document in the sidecar gets, with the codes resolve.md:86-87
    /// give each origin: the same document for a valid genesis; for a number
    /// no double holds and a document with the wrong hash,
    /// `INVALID_DID_DOCUMENT` from content but `INVALID_OPTIONS` from the
    /// sidecar; for a non-conformant document and one past a document bound,
    /// the same code and detail from both.
    #[test]
    fn a_supplied_genesis_gets_the_checks_of_a_sidecar_one_with_its_own_codes() {
        let valid = genesis_with_placeholder_in_an_endpoint();

        let mut committed_number = genesis_with_placeholder_in_an_endpoint();
        committed_number["n"] = json!(9_007_199_254_740_992u64);
        let mut inexact = committed_number.clone();
        inexact["n"] = json!(9_007_199_254_740_993u64);

        let tampered = genesis_with(|g| g["service"][1]["serviceEndpoint"] = json!("x"));
        let non_conformant = genesis_with(|g| {
            g.as_object_mut().expect("an object").remove("@context");
        });
        let (oversized, oversized_intermediate) = oversized_intermediate();

        use ErrorCode::{InvalidDidDocument, InvalidOptions};
        /// The codes from content and from the sidecar, `None` for a document
        /// that resolves.
        type Codes = Option<(ErrorCode, ErrorCode)>;
        let cases: [(&str, Did, Value, Codes); 5] = [
            ("valid", x1_did_over(&valid), valid, None),
            (
                "a number no double holds",
                x1_did_over(&committed_number),
                inexact,
                Some((InvalidDidDocument, InvalidOptions)),
            ),
            (
                "a document with the wrong hash",
                x1_did_over(&genesis_with_placeholder_in_an_endpoint()),
                tampered,
                Some((InvalidDidDocument, InvalidOptions)),
            ),
            (
                "non-conformant",
                x1_did_over(&non_conformant),
                non_conformant,
                Some((InvalidDidDocument, InvalidDidDocument)),
            ),
            (
                "past a document bound",
                x1_did_for(&oversized_intermediate),
                oversized,
                Some((InvalidDidDocument, InvalidDidDocument)),
            ),
        ];
        for (name, did, genesis, codes) in cases {
            let supplied =
                InitialDocument::from_supplied_genesis(&did, did.hash_unchecked(), &genesis);
            let sidecar = InitialDocument::from_did(&did, &sidecar_genesis_options(genesis));
            match (supplied, sidecar, codes) {
                (Ok(supplied), Ok(sidecar), None) => assert_eq!(supplied, sidecar, "{name}"),
                (Err(supplied), Err(sidecar), Some((content_code, sidecar_code))) => {
                    assert_eq!(supplied.code(), content_code, "{name}: {supplied:?}");
                    assert_eq!(sidecar.code(), sidecar_code, "{name}: {sidecar:?}");
                    if content_code == sidecar_code {
                        assert_same_error(&supplied, &sidecar);
                    }
                }
                (supplied, sidecar, _) => {
                    panic!("{name}: supplied {supplied:?} differs from sidecar {sidecar:?}")
                }
            }
        }
    }

    /// Two errors with the same code and the same detail, with and without
    /// the cause.
    fn assert_same_error(left: &Btcr2Error, right: &Btcr2Error) {
        assert_eq!(left.code(), right.code(), "{left:?} / {right:?}");
        assert_eq!(left.detail(), right.detail());
        assert_eq!(left.rendered_detail(), right.rendered_detail());
    }

    /// Options carrying `genesis` as the sidecar `genesisDocument`.
    fn sidecar_genesis_options(genesis: Value) -> ResolutionOptions {
        ResolutionOptions {
            sidecar_data: Some(
                SidecarData::from_json_value(json!({ "genesisDocument": genesis }))
                    .expect("the sidecar carries the genesis document unparsed"),
            ),
            ..content_round_options()
        }
    }

    /// Options a resolution can start with (an Esplora base and a chain tip)
    /// and no sidecar.
    fn content_round_options() -> ResolutionOptions {
        ResolutionOptions {
            esplora_url: Some("http://esplora.test/api".into()),
            chain_tip_height: Some(3_000_000),
            ..Default::default()
        }
    }

    /// The regtest x1 DID whose genesis bytes are the raw SHA-256 of `bytes`.
    pub(crate) fn x1_did_over_bytes(bytes: &[u8]) -> Did {
        use sha2::Digest as _;
        DidComponents::new(
            DidVersion::One,
            Network::Regtest,
            IdType::External(Sha256Hash::from(<[u8; 32]>::from(sha2::Sha256::digest(
                bytes,
            )))),
        )
        .expect("regtest is a valid network")
        .try_into()
        .expect("an external id type encodes to a valid DID")
    }

    /// The JCS bytes of `genesis`.
    pub(crate) fn genesis_jcs_bytes(genesis: &Value) -> Vec<u8> {
        crate::jcs::canonicalize(genesis)
            .expect("the genesis document is I-JSON")
            .into_bytes()
    }

    /// Drive a resolver from `state` to its result, answering every beacon
    /// round with no history.
    fn drive_without_signals(
        mut state: crate::resolver::ResolverState,
    ) -> Result<ResolutionResult, Btcr2Error> {
        use crate::resolver::ResolverState;
        loop {
            state = match state {
                ResolverState::Resolved(result) => return Ok(result),
                ResolverState::Requests(next, _requests) => {
                    next.process_responses(HashMap::new()).resolve()?
                }
                ResolverState::BlockRequests(..) => {
                    panic!("no signal was fed, so no block is asked for")
                }
                ResolverState::ContentRequests(..) => {
                    panic!("only the genesis document is asked for, once")
                }
            };
        }
    }

    /// Resolve `did`, answering its first round, which must ask for the
    /// genesis document alone, with `answer`, and every beacon round with
    /// no history.
    fn resolve_answering_genesis(
        did: &Did,
        options: ResolutionOptions,
        answer: HashMap<Sha256Hash, Vec<u8>>,
    ) -> Result<ResolutionResult, Btcr2Error> {
        use crate::resolver::ResolverState;
        let resolver = Document::resolve(did, options)?;
        let ResolverState::ContentRequests(next, hashes) = resolver.resolve()? else {
            panic!("expected the genesis document to be asked for first");
        };
        assert_eq!(hashes, vec![did.hash_unchecked()]);
        drive_without_signals(next.process_content(answer).resolve()?)
    }

    /// The error of answering the genesis round of `did` with `bytes` under
    /// its genesis hash.
    pub(crate) fn supplied_genesis_error(did: &Did, bytes: Vec<u8>) -> Btcr2Error {
        let answer = HashMap::from([(did.hash_unchecked(), bytes)]);
        resolve_answering_genesis(did, content_round_options(), answer)
            .expect_err("the supplied genesis is refused")
    }

    /// The not-available detail for `did`.
    pub(crate) fn genesis_not_available_detail(did: &Did) -> String {
        format!(
            "genesis_bytes={}: the Genesis Document is in neither the sidecar nor available from CAS",
            hex::encode(did.hash_unchecked().as_bytes())
        )
    }

    /// resolve.md:87: an x1 DID whose sidecar has no genesis document is
    /// not refused when the resolver is built; its first round asks for the
    /// content `genesis_bytes` names, alone.
    #[test]
    fn an_x1_genesis_the_sidecar_lacks_is_the_first_content_round() {
        use crate::resolver::ResolverState;
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let resolver = Document::resolve(&did, content_round_options())
            .expect("the genesis document is asked for, not refused");
        match resolver.resolve() {
            Ok(ResolverState::ContentRequests(_, hashes)) => {
                assert_eq!(hashes, vec![did.hash_unchecked()]);
            }
            other => panic!("expected a content round for the genesis document, got {other:?}"),
        }
    }

    /// Genesis bytes the caller supplies resolve to the same document and
    /// metadata as the same genesis in the sidecar, and the beacons are
    /// scanned once it is established.
    #[test]
    fn a_supplied_genesis_resolves_like_a_sidecar_one() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&genesis);
        let answer = HashMap::from([(did.hash_unchecked(), genesis_jcs_bytes(&genesis))]);
        let supplied = resolve_answering_genesis(&did, content_round_options(), answer)
            .expect("the supplied genesis resolves");

        let resolver = Document::resolve(&did, sidecar_genesis_options(genesis))
            .expect("the sidecar genesis resolves");
        let sidecar = drive_without_signals(resolver.resolve().expect("the beacon round"))
            .expect("the sidecar genesis resolves");

        assert_eq!(supplied.document.as_ref(), sidecar.document.as_ref());
        assert_eq!(supplied.document.as_ref()["id"], json!(did.encode()));
        assert_eq!(
            serde_json::to_value(&supplied.document_metadata).expect("metadata serializes"),
            serde_json::to_value(&sidecar.document_metadata).expect("metadata serializes"),
        );
        assert_eq!(
            supplied.resolution_metadata.content_type,
            sidecar.resolution_metadata.content_type
        );
    }

    /// `genesis_with_placeholder_in_an_endpoint()` with two numbers parsed
    /// from text RFC 8785 spells differently: `1.0` (written `1`) and `1e2`
    /// (written `100`). Parsed from text so that, under serde_json's
    /// `arbitrary_precision`, the value keeps that spelling.
    fn genesis_with_numbers() -> Value {
        let mut genesis = genesis_with_placeholder_in_an_endpoint();
        genesis["x"] = serde_json::from_str::<Value>("1.0").expect("1.0 is a JSON number");
        genesis["y"] = serde_json::from_str::<Value>("1e2").expect("1e2 is a JSON number");
        genesis
    }

    /// resolve.md:101 serializes the Genesis Document with JCS before the
    /// placeholder is replaced, so these numbers resolve to the values RFC
    /// 8785 writes for them: `1.0` is `1` and `1e2` is `100`, in every build
    /// of serde_json. The create path builds the initial document
    /// the same way.
    #[test]
    fn a_genesis_number_is_resolved_in_its_rfc_8785_spelling() {
        let genesis = genesis_with_numbers();
        let did = x1_did_over(&genesis);

        let resolver = Document::resolve(&did, sidecar_genesis_options(genesis.clone()))
            .expect("the sidecar genesis resolves");
        let resolved = drive_without_signals(resolver.resolve().expect("the beacon round"))
            .expect("the sidecar genesis resolves");
        assert_eq!(resolved.document.as_ref()["x"], json!(1));
        assert_eq!(resolved.document.as_ref()["y"], json!(100));

        let intermediate = IntermediateDocument::from_json_value(genesis, Network::Regtest)
            .expect("the genesis document is structurally valid");
        let (created_did, created) =
            InitialDocument::from_external_intermediate(intermediate, None, Some(Network::Regtest))
                .expect("the genesis document mints an x1 DID");
        assert_eq!(created_did, did);
        assert_eq!(created.as_ref()["x"], json!(1));
        assert_eq!(created.as_ref()["y"], json!(100));
    }

    /// resolve.md:101 serializes the Genesis Document with JCS whether it comes
    /// from the sidecar or from CAS, so a genesis document holding numbers
    /// that JCS respells resolves to the same document and metadata from the
    /// sidecar as from content the caller supplies.
    #[test]
    fn a_genesis_with_numbers_resolves_alike_from_the_sidecar_and_from_content() {
        let genesis = genesis_with_numbers();
        let did = x1_did_over(&genesis);
        let answer = HashMap::from([(did.hash_unchecked(), genesis_jcs_bytes(&genesis))]);
        let supplied = resolve_answering_genesis(&did, content_round_options(), answer)
            .expect("the supplied genesis resolves");

        let resolver = Document::resolve(&did, sidecar_genesis_options(genesis))
            .expect("the sidecar genesis resolves");
        let sidecar = drive_without_signals(resolver.resolve().expect("the beacon round"))
            .expect("the sidecar genesis resolves");

        assert_eq!(supplied.document.as_ref(), sidecar.document.as_ref());
        assert_eq!(
            serde_json::to_value(&supplied.document_metadata).expect("metadata serializes"),
            serde_json::to_value(&sidecar.document_metadata).expect("metadata serializes"),
        );
        assert_eq!(sidecar.document.as_ref()["x"], json!(1));
    }

    /// A genesis document the caller does not supply is not available from
    /// CAS, `MISSING_GENESIS_DOCUMENT` (resolve.md:87), after the round
    /// instead of when the resolver is built.
    #[test]
    fn a_genesis_answered_not_available_is_missing_genesis_document() {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let err = resolve_answering_genesis(&did, content_round_options(), HashMap::new())
            .expect_err("no genesis document");
        assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        assert_eq!(err.detail(), genesis_not_available_detail(&did));
    }

    /// update-data-distribution.md:54: bytes whose SHA-256 is not
    /// `genesis_bytes` are not used, even when they are the same JSON in
    /// another form: the pretty-printed genesis has the right JSON Document
    /// Hash but not the right raw hash, so the Genesis Document is not
    /// available from CAS (resolve.md:87).
    #[test]
    fn a_supplied_genesis_whose_raw_hash_differs_is_missing_genesis_document() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&genesis);
        let pretty = serde_json::to_vec_pretty(&genesis).expect("the genesis serializes");
        assert_ne!(pretty, genesis_jcs_bytes(&genesis));
        let err = supplied_genesis_error(&did, pretty);
        assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        assert_eq!(err.detail(), genesis_not_available_detail(&did));
    }

    /// Bytes over the document size bound that are not the content are not
    /// used: not available, not refused for their size.
    #[test]
    fn an_oversized_supplied_genesis_that_is_not_the_content_is_missing_genesis_document() {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let err = supplied_genesis_error(&did, vec![b' '; crate::limits::MAX_DOCUMENT_BYTES + 1]);
        assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
        assert_eq!(err.detail(), genesis_not_available_detail(&did));
    }

    /// Genesis bytes over the document size bound are refused before the
    /// parse with the code and wording the same document gets in the
    /// sidecar (`INVALID_DID_DOCUMENT`, past a document bound) and the size
    /// breach as the cause.
    #[test]
    fn an_oversized_supplied_genesis_is_invalid_did_document() {
        let bytes = vec![b' '; crate::limits::MAX_DOCUMENT_BYTES + 1];
        let did = x1_did_over_bytes(&bytes);
        let err = supplied_genesis_error(&did, bytes);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "genesis_bytes={}: the genesis document is past a document bound",
                hex::encode(did.hash_unchecked().as_bytes())
            )
        );
        let breach = crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&err);
        assert!(
            matches!(
                breach,
                crate::limits::LimitBreach::Size { limit } if *limit == crate::limits::MAX_DOCUMENT_BYTES
            ),
            "{breach:?}"
        );
    }

    /// Genesis bytes from CAS that are not JSON are no JSON object
    /// (resolve.md:87): `INVALID_DID_DOCUMENT`.
    #[test]
    fn a_cas_genesis_document_that_is_not_json_is_invalid_did_document() {
        let bytes = b"not json".to_vec();
        let did = x1_did_over_bytes(&bytes);
        let err = supplied_genesis_error(&did, bytes);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert_eq!(
            err.detail(),
            format!(
                "genesis_bytes={}: the supplied Genesis Document is not JSON",
                hex::encode(did.hash_unchecked().as_bytes())
            )
        );
    }

    /// resolve.md:87 checks a Genesis Document from CAS for a JSON object
    /// before its hash: JSON that is not an object is refused as such,
    /// although its JSON Document Hash is not `genesis_bytes` either (the
    /// DIDs are minted over the raw bytes, so the raw hash gate passes).
    #[test]
    fn a_cas_genesis_document_that_is_not_an_object_is_invalid_did_document() {
        for text in [&b"[1]"[..], b"5", b"\"x\"", b"[ 1 ]"] {
            let did = x1_did_over_bytes(text);
            let err = supplied_genesis_error(&did, text.to_vec());
            assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
            assert_eq!(
                err.detail(),
                "the Genesis Document is not a JSON object",
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }

    /// Genesis bytes from CAS that give a member name twice get no check of
    /// their own: the parse keeps the last one, so the JSON Document Hash is
    /// not `genesis_bytes` and the hash comparison refuses them as
    /// `INVALID_DID_DOCUMENT` (resolve.md:87).
    #[test]
    fn a_supplied_genesis_repeating_a_member_name_is_invalid_did_document() {
        let bytes = br#"{"a":1,"a":2}"#.to_vec();
        let did = x1_did_over_bytes(&bytes);
        let err = supplied_genesis_error(&did, bytes);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert!(
            err.detail()
                .starts_with("the genesisDocument does not match the DID's genesis hash"),
            "{err:?}"
        );
    }

    /// Genesis bytes from CAS that are the raw preimage of `genesis_bytes`
    /// but not in JCS form (members out of order, a space after a colon) have
    /// a JSON Document Hash other than `genesis_bytes`: `INVALID_DID_DOCUMENT`
    /// (resolve.md:87), not the sidecar's `INVALID_OPTIONS`.
    #[test]
    fn a_cas_genesis_document_whose_jcs_hash_differs_is_invalid_did_document() {
        for text in [&br#"{"b":1,"a":2}"#[..], br#"{"a": 1}"#] {
            let value: Value = serde_json::from_slice(text).expect("the text is JSON");
            assert_ne!(
                crate::jcs::canonicalize(&value).expect("I-JSON").as_bytes(),
                text
            );
            let did = x1_did_over_bytes(text);
            let err = supplied_genesis_error(&did, text.to_vec());
            assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
            assert!(
                err.detail()
                    .starts_with("the genesisDocument does not match the DID's genesis hash"),
                "{err:?}"
            );
        }
    }

    /// Genesis bytes from CAS holding an integer no double holds fail the
    /// number check, before the hash: `INVALID_DID_DOCUMENT`.
    #[test]
    fn a_cas_genesis_document_that_is_not_i_json_is_invalid_did_document() {
        let bytes = br#"{"a":9007199254740993}"#.to_vec();
        let did = x1_did_over_bytes(&bytes);
        let err = supplied_genesis_error(&did, bytes);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert_eq!(err.detail(), "the genesis document is not I-JSON");
        crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
    }

    /// A sidecar `genesisDocument` holding an integer no double holds is
    /// `INVALID_OPTIONS`: RFC 8785 writes 2^53 + 1 as 2^53, so the numbers
    /// are checked before the hash: the hash of a document holding such a
    /// number cannot vouch for it, so it is refused as a hash mismatch is
    /// (resolve.md:86). The DID is created from the same document holding
    /// 2^53, so the hash alone would match.
    #[test]
    fn a_sidecar_genesis_document_that_is_not_i_json_is_invalid_options() {
        let did = x1_did_over(&json!({ "a": 9_007_199_254_740_992u64 }));
        let relayed = json!({ "a": 9_007_199_254_740_993u64 });
        assert_eq!(crate::jcs::hash(&relayed).unwrap(), did.hash_unchecked());
        let err = resolve_genesis(&did, relayed).expect_err("2^53 + 1 is not I-JSON");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(err.detail(), "the genesisDocument is not I-JSON");
        crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
    }

    /// resolve.md:86: a sidecar `genesisDocument` whose hash is `genesis_bytes`
    /// but which is not a JSON object is `INVALID_DID_DOCUMENT`; the hash is
    /// judged first, so the same document under another DID is
    /// `INVALID_OPTIONS`.
    #[test]
    fn a_sidecar_genesis_document_of_the_right_hash_that_is_not_an_object_is_invalid_did_document()
    {
        for genesis in [json!([1]), json!(5), json!("x")] {
            let did = x1_did_over(&genesis);
            let err = resolve_genesis(&did, genesis.clone()).expect_err("not an object");
            assert_eq!(
                err.code(),
                ErrorCode::InvalidDidDocument,
                "{genesis}: {err:?}"
            );
            assert_eq!(
                err.detail(),
                "the Genesis Document is not a JSON object",
                "{genesis}"
            );

            let other = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
            let err = resolve_genesis(&other, genesis.clone()).expect_err("another hash");
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{genesis}: {err:?}");
        }
    }

    /// One document whose hash is not the DID's genesis bytes, through both
    /// origins: in the sidecar it is `INVALID_OPTIONS` (resolve.md:86), as
    /// content from CAS `INVALID_DID_DOCUMENT` (resolve.md:87). The DID is
    /// minted over the raw bytes `B`, written with a space after a colon, so
    /// the CAS raw hash gate passes and the JSON Document Hash of `B`, like
    /// that of the parsed value of `B` in the sidecar, is not `genesis_bytes`.
    #[test]
    fn the_same_mismatched_genesis_is_invalid_options_in_the_sidecar_and_invalid_did_document_from_cas()
     {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let mut bytes = genesis_jcs_bytes(&genesis);
        let colon = bytes
            .iter()
            .position(|b| *b == b':')
            .expect("the document has a member");
        bytes.insert(colon + 1, b' ');
        let did = x1_did_over_bytes(&bytes);
        let value: Value = serde_json::from_slice(&bytes).expect("the text is JSON");
        assert_eq!(value, genesis);

        let cas = supplied_genesis_error(&did, bytes);
        assert_eq!(cas.code(), ErrorCode::InvalidDidDocument, "{cas:?}");

        let sidecar = resolve_genesis(&did, value).expect_err("the hash differs");
        assert_eq!(sidecar.code(), ErrorCode::InvalidOptions, "{sidecar:?}");

        assert_eq!(cas.detail(), sidecar.detail());
        assert!(
            cas.detail()
                .starts_with("the genesisDocument does not match the DID's genesis hash"),
            "{cas:?}"
        );
    }

    /// A genesis document whose hash is the DID's genesis bytes but that is
    /// not a conformant DID document fails the sidecar path's structure check.
    #[test]
    fn a_supplied_genesis_that_is_not_conformant_is_invalid_did_document() {
        let genesis = genesis_with(|g| {
            g.as_object_mut().expect("an object").remove("@context");
        });
        let did = x1_did_over(&genesis);
        let err = supplied_genesis_error(&did, genesis_jcs_bytes(&genesis));
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert!(
            err.rendered_detail().contains("`@context` does not exist"),
            "{}",
            err.rendered_detail()
        );
    }

    /// Genesis bytes within the raw size bound whose document is past the
    /// depth bound are refused by the scan of their text before the parse,
    /// with the code and cause the sidecar path's bounds check gives the
    /// same document, not by the raw size check.
    #[test]
    fn a_supplied_genesis_past_a_document_bound_is_invalid_did_document() {
        let mut nested = json!({});
        for _ in 1..65 {
            nested = json!({ "a": nested });
        }
        let genesis = padded_intermediate(nested).0;
        let bytes = genesis_jcs_bytes(&genesis);
        assert!(bytes.len() <= crate::limits::MAX_DOCUMENT_BYTES);
        let did = x1_did_over_bytes(&bytes);
        let err = supplied_genesis_error(&did, bytes);
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        let breach = crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&err);
        assert!(
            matches!(
                breach,
                crate::limits::LimitBreach::Depth { limit } if *limit == crate::limits::MAX_DOCUMENT_DEPTH
            ),
            "{breach:?}"
        );
        assert!(err.rendered_detail().contains("deeper than 64"), "{err:?}");
        assert!(
            err.detail()
                .ends_with(": the genesis document nests past the document depth bound"),
            "{err:?}"
        );
    }

    /// Content under a hash the genesis round did not request is a driver
    /// error, reported before the requested bytes are read.
    #[test]
    fn content_the_genesis_round_did_not_request_is_a_driver_error() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&genesis);
        let other = Sha256Hash::from([0x11; 32]);
        let answer = HashMap::from([
            (did.hash_unchecked(), genesis_jcs_bytes(&genesis)),
            (other, b"{}".to_vec()),
        ]);
        let err = resolve_answering_genesis(&did, content_round_options(), answer)
            .expect_err("content the round did not request must not be read");
        assert_eq!(err.code(), ErrorCode::InternalError, "{err:?}");
        match err.driver_error() {
            Some(crate::resolver::DriverError::UnrequestedContent { hash }) => {
                assert_eq!(*hash, other);
            }
            other => panic!("expected UnrequestedContent, got {other:?} from {err:?}"),
        }
    }

    /// Options with both `versionId` and `versionTime`.
    fn conflicting_version_options() -> ResolutionOptions {
        ResolutionOptions {
            version_id: Some("1".parse().expect("a versionId")),
            version_time: Some("2026-01-01T00:00:00Z".parse().expect("a versionTime")),
            ..content_round_options()
        }
    }

    /// The spec retrieves the genesis document (resolve.md:87) before it
    /// checks `versionId` against `versionTime` (resolve.md:23-25): a genesis
    /// document that is not available is `MISSING_GENESIS_DOCUMENT` whatever
    /// the options.
    #[test]
    fn a_pending_genesis_with_both_version_options_is_missing_genesis_document_when_not_available()
    {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let err = resolve_answering_genesis(&did, conflicting_version_options(), HashMap::new())
            .expect_err("no genesis document");
        assert_eq!(err.code(), ErrorCode::MissingGenesisDocument, "{err:?}");
    }

    /// Once the genesis document is established, both `versionId` and
    /// `versionTime` are refused before any beacon is scanned.
    #[test]
    fn a_pending_genesis_with_both_version_options_is_invalid_options_once_supplied() {
        let genesis = genesis_with_placeholder_in_an_endpoint();
        let did = x1_did_over(&genesis);
        let answer = HashMap::from([(did.hash_unchecked(), genesis_jcs_bytes(&genesis))]);
        let err = resolve_answering_genesis(&did, conflicting_version_options(), answer)
            .expect_err("the options conflict");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(
            err.detail(),
            "versionId and versionTime are mutually exclusive; supply at most one"
        );
    }

    /// The chain tip is a precondition of every resolution: an x1 DID
    /// awaiting its genesis document without one is refused when the
    /// resolver is built.
    #[test]
    fn a_pending_genesis_without_a_chain_tip_is_invalid_options() {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let options = ResolutionOptions {
            chain_tip_height: None,
            ..content_round_options()
        };
        let err = Document::resolve(&did, options).expect_err("no chain tip");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert!(
            err.detail().starts_with("chain_tip_height is required"),
            "{err:?}"
        );
    }

    /// `esplora_url` is a precondition of every resolution: an x1 DID
    /// awaiting its genesis document without one is refused when the
    /// resolver is built.
    #[test]
    fn a_pending_genesis_without_an_esplora_url_is_invalid_options() {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let options = ResolutionOptions {
            esplora_url: None,
            ..content_round_options()
        };
        let err = Document::resolve(&did, options).expect_err("no esplora_url");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert!(
            err.detail().starts_with("esplora_url is required"),
            "{err:?}"
        );
    }

    /// A sidecar genesis document is judged when the resolver is built,
    /// before every other option check: one with the wrong hash is
    /// `INVALID_OPTIONS` for its hash (resolve.md:86) even without a chain
    /// tip.
    #[test]
    fn a_sidecar_genesis_is_judged_before_the_options() {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        let tampered = genesis_with(|g| g["service"][1]["serviceEndpoint"] = json!("x"));
        let options = ResolutionOptions {
            chain_tip_height: None,
            ..sidecar_genesis_options(tampered)
        };
        let err = Document::resolve(&did, options).expect_err("the genesis differs");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert!(
            err.detail()
                .starts_with("the genesisDocument does not match the DID's genesis hash"),
            "{err:?}"
        );
    }

    /// `controller` per DID Core 1.1 §5.1.2 on a resolved (`T = Did`)
    /// document: a single string, an array, and a foreign-method DID all
    /// parse; a string that is not a DID and a non-string entry are typed
    /// errors. On the resolve path this is what decides whether an update
    /// that sets `controller` applies or is rejected as non-conformant.
    #[test]
    fn controller_accepts_a_string_or_a_set_of_any_method_dids() {
        let (did, _vm_id, _initial, document) = source_documents();
        let with_controller = |controller: Value| {
            let mut json = document.as_ref().clone();
            json["controller"] = controller;
            Document::from_json_value(json)
        };

        with_controller(json!(did.encode())).expect("a string-form did:btcr2 controller parses");
        with_controller(json!([did.encode()])).expect("an array-form controller parses");
        with_controller(json!([
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        ]))
        .expect("a foreign-method controller parses");
        with_controller(json!("did:web:example.com:alice"))
            .expect("a string-form foreign-method controller parses");

        let err = with_controller(json!("alice")).expect_err("not a DID");
        assert!(
            err.code() == ErrorCode::InvalidDidDocument
                && matches!(json_cause(&err), json_tools::JsonError::InvalidControllerDid(s) if s == "alice"),
            "got {err:?}"
        );
        let err = with_controller(json!([did.encode(), 7])).expect_err("not a string");
        assert!(
            err.code() == ErrorCode::InvalidDidDocument
                && matches!(json_cause(&err), json_tools::JsonError::UnexpectedJsonType(f, _) if f == "controller"),
            "got {err:?}"
        );
    }

    /// An update that sets a string-form or foreign-method `controller`
    /// applies on the resolve path (`apply_update` re-parses the patched
    /// document with the same rule), rather than failing as a non-conformant
    /// document.
    #[test]
    fn apply_update_accepts_a_controller_patch() {
        let (_did, vm_id, initial, document) = source_documents();
        for controller in [
            json!("did:web:example.com:alice"),
            json!(["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]),
        ] {
            let patch: Patch = serde_json::from_value(json!([
                { "op": "add", "path": "/controller", "value": controller }
            ]))
            .expect("a valid patch");
            let update = document
                .construct_signed_update(
                    patch,
                    NonZeroU64::new(2).expect("2 is non-zero"),
                    &vm_id,
                    source_secret_key(),
                )
                .expect("the controller patch constructs");
            let mut target = initial.clone();
            target
                .apply_update(&update, &AnnouncingBlock::fixed())
                .expect("the controller patch applies on the resolve path");
            assert_eq!(target.as_ref()["controller"], controller);
        }
    }

    /// `@context` stays an array: data-structures.md requires the array form
    /// for a did:btcr2 document, and the method spec wins over DID Core's
    /// allowance of a bare string.
    #[test]
    fn context_as_a_bare_string_is_still_rejected() {
        let (_did, _vm_id, _initial, document) = source_documents();
        let mut json = document.as_ref().clone();
        json["@context"] = json!("https://www.w3.org/ns/did/v1.1");
        let err = Document::from_json_value(json).expect_err("a string @context is rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidDocument
                && matches!(json_cause(&err), json_tools::JsonError::UnexpectedJsonType(f, _) if f == "@context"),
            "got {err:?}"
        );
    }

    /// `@context` is required: a document without it, or with it set to
    /// null, fails the parse with the typed missing-key error.
    #[test]
    fn missing_or_null_context_is_rejected() {
        let (_did, _vm_id, _initial, document) = source_documents();

        let mut absent = document.as_ref().clone();
        absent
            .as_object_mut()
            .expect("a DID document is a JSON object")
            .remove("@context")
            .expect("the source document carries @context");
        let err = Document::from_json_value(absent).expect_err("a missing @context is rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidDocument
                && matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
            "got {err:?}"
        );

        let mut null = document.as_ref().clone();
        null["@context"] = Value::Null;
        let err = Document::from_json_value(null).expect_err("a null @context is rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidDocument
                && matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
            "got {err:?}"
        );
    }

    /// The source document with its `@context` set to `context`, parsed.
    fn parse_with_context(context: Value) -> Result<Document, Btcr2Error> {
        let (_did, _vm_id, _initial, document) = source_documents();
        let mut json = document.as_ref().clone();
        json["@context"] = context;
        Document::from_json_value(json)
    }

    /// DID Core 1.1 §JSON-LD and did-btcr2/src/data-structures.md:59-61: the
    /// DID Core context first and the btcr2 context after it parse, with any
    /// other string or an embedded context map among the later entries. The
    /// `@context` is kept as given, so the hash covers it.
    #[test]
    fn a_context_with_the_two_urls_and_an_embedded_map_is_accepted() {
        for context in [
            json!([DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT]),
            json!([
                DID_CORE_V1_1_CONTEXT,
                BTCR2_V1_CONTEXT,
                { "website": "https://schema.org/url" }
            ]),
            json!([
                DID_CORE_V1_1_CONTEXT,
                "https://example.com/ctx",
                BTCR2_V1_CONTEXT
            ]),
            json!([
                DID_CORE_V1_1_CONTEXT,
                { "website": "https://schema.org/url" },
                BTCR2_V1_CONTEXT
            ]),
        ] {
            let doc = parse_with_context(context.clone())
                .unwrap_or_else(|e| panic!("{context}: the @context is accepted: {e:?}"));
            assert_eq!(doc.as_ref()["@context"], context);
            assert_eq!(
                doc.hash().unwrap(),
                RawDocument(doc.as_ref().clone()).hash().unwrap()
            );
        }
    }

    /// DID Core 1.1 §JSON-LD: the first `@context` entry is the string
    /// `https://www.w3.org/ns/did/v1.1`. A document whose first entry is
    /// anything else, or whose `@context` is empty, is INVALID_DID_DOCUMENT.
    #[test]
    fn a_context_whose_first_entry_is_not_did_core_is_rejected() {
        for context in [
            json!([BTCR2_V1_CONTEXT, DID_CORE_V1_1_CONTEXT]),
            json!([]),
            json!(["https://www.w3.org/ns/did/v1", BTCR2_V1_CONTEXT]),
            json!([{ "@vocab": DID_CORE_V1_1_CONTEXT }, BTCR2_V1_CONTEXT]),
        ] {
            let err = parse_with_context(context.clone()).expect_err("the @context is refused");
            assert!(
                matches!(
                    document_cause(&err),
                    json_tools::JsonError::ContextFirstEntry
                ),
                "{context}: {err:?}"
            );
        }
    }

    /// did-btcr2/src/data-structures.md:59-61: `@context` contains
    /// `https://btcr2.dev/context/v1`. A document without it as a string
    /// entry after the DID Core context is INVALID_DID_DOCUMENT.
    #[test]
    fn a_context_without_the_btcr2_url_is_rejected() {
        for context in [
            json!([DID_CORE_V1_1_CONTEXT]),
            json!([DID_CORE_V1_1_CONTEXT, "https://example.com/ctx"]),
            json!([DID_CORE_V1_1_CONTEXT, { "btcr2": BTCR2_V1_CONTEXT }]),
        ] {
            let err = parse_with_context(context.clone()).expect_err("the @context is refused");
            assert!(
                matches!(
                    document_cause(&err),
                    json_tools::JsonError::ContextMissingBtcr2
                ),
                "{context}: {err:?}"
            );
        }
    }

    /// DID Core 1.1 §JSON-LD: an `@context` entry after the first is a
    /// string or an ordered map. Any other JSON type is INVALID_DID_DOCUMENT
    /// naming the entry's index.
    #[test]
    fn a_context_entry_that_is_neither_a_string_nor_an_object_is_rejected() {
        for (context, index) in [
            (json!([DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT, 1]), 2),
            (json!([DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT, null]), 2),
            (json!([DID_CORE_V1_1_CONTEXT, [BTCR2_V1_CONTEXT]]), 1),
        ] {
            let err = parse_with_context(context.clone()).expect_err("the @context is refused");
            assert!(
                matches!(
                    document_cause(&err),
                    json_tools::JsonError::ContextEntryType(i) if *i == index
                ),
                "{context}: {err:?}"
            );
        }
    }

    /// An update whose patch removes `https://btcr2.dev/context/v1` leaves a
    /// document that breaks did-btcr2/src/data-structures.md:59-61, which the
    /// patched document must meet (data-structures.md:155-158), so it is
    /// INVALID_DID_UPDATE on construction and on apply, with the document's
    /// failure as its source.
    #[test]
    fn an_update_removing_the_btcr2_context_is_invalid_did_update() {
        let (_did, vm_id, initial, document) = source_documents();
        assert_eq!(initial.as_ref()["@context"][1], BTCR2_V1_CONTEXT);
        let patch: Patch =
            serde_json::from_value(json!([{ "op": "remove", "path": "/@context/1" }]))
                .expect("a valid patch");
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let constructed = document
            .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
            .expect_err("construction refuses the patch");
        let mut target_value = initial.as_ref().clone();
        json_patch::patch(&mut target_value, &patch).expect("the patch applies");
        let update = hand_signed_update(
            &initial,
            &vm_id,
            &patch,
            RawDocument(target_value).hash().unwrap(),
            version,
        );
        let mut target = initial.clone();
        let applied = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("apply refuses the patch");
        for (path, err) in [("construct", constructed), ("apply", applied)] {
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{path}: {err:?}");
            let source = cause_of::<Btcr2Error>(&err).expect("the document's failure");
            assert_eq!(source.code(), ErrorCode::InvalidDidDocument, "{path}");
            assert!(
                matches!(json_cause(&err), json_tools::JsonError::ContextMissingBtcr2),
                "{path}: {err:?}"
            );
        }
        assert_eq!(
            target.hash().unwrap(),
            initial.hash().unwrap(),
            "a rejected update leaves the document unchanged"
        );
    }

    /// data-structures.md, DID document: `id` is a required property, so a
    /// document without it fails the parse with the typed missing-key error.
    #[test]
    fn missing_top_level_id_is_rejected() {
        let (_did, _vm_id, _initial, document) = source_documents();

        let mut absent = document.as_ref().clone();
        absent
            .as_object_mut()
            .expect("a DID document is a JSON object")
            .remove("id")
            .expect("the source document carries id");
        let err = Document::from_json_value(absent).expect_err("a document without id is rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidDocument
                && matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "id"),
            "got {err:?}"
        );
    }

    /// A document failure has one code per cause, whichever parser raised it,
    /// and keeps its reason as the source. The input is a document, so a DID
    /// inside it that does not parse is `INVALID_DID_DOCUMENT` (as resolution
    /// of the same document answers), never `INVALID_DID` or
    /// `METHOD_NOT_SUPPORTED`; those stay for the DID an operation is given.
    #[test]
    fn document_failures_have_one_code_per_cause() {
        let (_did, vm_id, initial, document) = source_documents();
        let with_id = |id: &str| {
            let mut json = document.as_ref().clone();
            json["id"] = json!(id);
            json
        };

        // An id that is not a did:btcr2 identifier, at each parser that reads
        // the id as a DID. The source is the classified identifier failure:
        // a malformed DID is an INVALID_DID whose own source is the parser's
        // failure; another method is a METHOD_NOT_SUPPORTED that carries the
        // method name and nothing further.
        type Parser = fn(Value) -> Result<(), Btcr2Error>;
        let parsers: [(&str, Parser); 2] = [
            ("Document", |json| Document::from_json_value(json).map(drop)),
            ("InitialDocument", |json| {
                InitialDocument::from_json_value(json).map(drop)
            }),
        ];
        for (parser, parse) in parsers {
            let err = parse(with_id("did:btcr2:notbech32")).expect_err(parser);
            assert_eq!(
                err.code(),
                ErrorCode::InvalidDidDocument,
                "{parser}: {err:?}"
            );
            assert_eq!(
                err.detail(),
                "a DID-valued member of the document is not a valid DID",
                "{parser}"
            );
            let member = std::error::Error::source(&err)
                .and_then(|s| s.downcast_ref::<Btcr2Error>())
                .unwrap_or_else(|| panic!("{parser}: the classified id failure: {err:?}"));
            assert_eq!(member.code(), ErrorCode::InvalidDid, "{parser}: {err:?}");
            assert!(
                std::error::Error::source(member)
                    .and_then(|s| s.downcast_ref::<crate::identifier::Error>())
                    .is_some(),
                "{parser}: the identifier failure is the source of the INVALID_DID: {err:?}"
            );

            let err = parse(with_id("did:example:abc")).expect_err(parser);
            assert_eq!(
                err.code(),
                ErrorCode::InvalidDidDocument,
                "{parser}: {err:?}"
            );
            let member = std::error::Error::source(&err)
                .and_then(|s| s.downcast_ref::<Btcr2Error>())
                .unwrap_or_else(|| panic!("{parser}: the classified id failure: {err:?}"));
            assert_eq!(
                (member.code(), member.detail()),
                (
                    ErrorCode::MethodNotSupported,
                    "DID method `example` is not supported"
                ),
                "{parser}: {err:?}"
            );
            assert!(
                std::error::Error::source(member).is_none(),
                "{parser}: the sentence is the whole cause: {err:?}"
            );
            assert_eq!(
                err.problem_details()["detail"],
                "a DID-valued member of the document is not a valid DID: DID method `example` is not supported",
                "{parser}"
            );
        }

        // A missing member.
        let mut absent = document.as_ref().clone();
        absent
            .as_object_mut()
            .expect("a DID document is a JSON object")
            .remove("id");
        let err = Document::from_json_value(absent).expect_err("a document without id");
        assert!(std::error::Error::source(&err).is_some());
        assert!(
            matches!(document_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "id"),
            "{err:?}"
        );

        // Text that is not JSON.
        let err = Document::from_json_string("{").expect_err("not JSON");
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert!(cause_of::<serde_json::Error>(&err).is_some(), "{err:?}");

        // A committed genesis document that fails a member check on resolve:
        // the cause appears once in the wire detail, under no wrapper summary.
        let genesis = genesis_with(|g| {
            g.as_object_mut().expect("an object").remove("@context");
        });
        let did = x1_did_over(&genesis);
        let err = resolve_genesis(&did, genesis).expect_err("a genesis without @context");
        assert!(
            matches!(document_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
            "{err:?}"
        );
        let detail = err.rendered_detail();
        assert_eq!(
            detail.matches("`@context` does not exist").count(),
            1,
            "{detail}"
        );
        for summary in ["DID:BTCR2 error", "Error parsing JSON value"] {
            assert!(!detail.contains(summary), "{detail}");
        }

        // A patched document that fails the same check: the update is
        // refused as INVALID_DID_UPDATE, on construction and on apply, and
        // the document's failure is its source.
        let patch: Patch = serde_json::from_value(json!([{ "op": "remove", "path": "/@context" }]))
            .expect("a valid patch");
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let constructed = document
            .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
            .expect_err("construction refuses the patch");
        let mut target_value = initial.as_ref().clone();
        json_patch::patch(&mut target_value, &patch).expect("the patch applies");
        let update = hand_signed_update(
            &initial,
            &vm_id,
            &patch,
            RawDocument(target_value).hash().unwrap(),
            version,
        );
        let applied = initial
            .clone()
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("apply refuses the patch");
        for (path, err) in [("construct", constructed), ("apply", applied)] {
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{path}: {err:?}");
            assert!(err.detail().contains("non-conformant"), "{path}: {err:?}");
            let source = cause_of::<Btcr2Error>(&err).expect("the document's failure");
            assert_eq!(source.code(), ErrorCode::InvalidDidDocument, "{path}");
            assert!(
                matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(k) if k == "@context"),
                "{path}: {err:?}"
            );
        }

        // The DID an operation is given keeps the identifier's code: a
        // custom network outside the custom range is INVALID_DID on create.
        let intermediate = IntermediateDocument::from_json_value(
            genesis_with_placeholder_in_an_endpoint(),
            Network::Regtest,
        )
        .expect("the genesis document is structurally valid");
        let err = InitialDocument::from_external_intermediate(
            intermediate,
            None,
            Some(Network::Custom(3)),
        )
        .map(drop)
        .expect_err("network nibble 3 is not a custom network");
        assert_eq!(err.code(), ErrorCode::InvalidDid, "{err:?}");

        // The classifier's other arms: a spec error passes through as it is,
        // and a missing genesis key is this crate's invariant failing.
        let spec = Btcr2Error::from(Error::Spec(Btcr2Error::not_found("x")));
        assert_eq!((spec.code(), spec.detail()), (ErrorCode::NotFound, "x"));
        assert!(std::error::Error::source(&spec).is_none());
        let missing = Btcr2Error::from(Error::MissingGenesisKey);
        assert_eq!(missing.code(), ErrorCode::InternalError);
    }

    /// The JSON text of a document parses back to the same document.
    #[test]
    fn to_json_string_round_trips_through_from_json_string() {
        let (_did, _vm_id, _initial, document) = source_documents();

        let text = document.to_json_string();
        let reparsed = Document::from_json_string(&text).expect("the rendered text parses");
        assert_eq!(reparsed.as_ref(), document.as_ref());
    }

    #[test]
    fn test_document_validation_missing_elements() {
        let path = "./fixtures/initialDidDoc-missing-verificationMethod-id.json";
        let text = std::fs::read_to_string(path).expect("the fixture reads");
        let err = InitialDocument::from_json_string(&text).expect_err("a method without id");
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert!(
            matches!(json_cause(&err), json_tools::JsonError::JsonMissingKey(key) if key == "id"),
            "{err:?}"
        );
    }

    // ──────────────────────────────────────────────────────────────────────
    // acceptance tests.
    //
    // A resolved `DocumentFields<Did>` parses with an empty or absent
    // `capabilityInvocation` or `service`, as the intermediate
    // `DocumentFields<String>` does: the spec lists both among the properties a
    // DID document "can optionally include" (did-btcr2/src/data-structures.md:64-71).
    // ──────────────────────────────────────────────────────────────────────

    /// Minimum valid resolved-DID JSON document. Used as a base by the
    /// acceptance tests, which empty or remove one field before running
    /// TryFrom.
    ///
    /// Re-homed onto the regtest k1 qgpakaw4 resolved didDocument (one
    /// capabilityInvocation entry and 3 SingletonBeacon services), read from
    /// the in-repository copy of that vendor file at `19f8d424`, so it never
    /// skips.
    fn valid_resolved_doc_json() -> Value {
        read_vendor_copy("regtest/k1/qgpakaw4/resolve/output.json")["didDocument"].clone()
    }

    /// A resolved document with an empty `capabilityInvocation` array, or with
    /// none, parses with no entry; such a document can be resolved but never
    /// updated (did-btcr2/src/operations/resolve.md:262).
    #[test]
    fn resolved_document_without_capability_invocation_parses() {
        let mut empty = valid_resolved_doc_json();
        empty["capabilityInvocation"] = serde_json::json!([]);
        let mut absent = valid_resolved_doc_json();
        absent
            .as_object_mut()
            .expect("an object")
            .remove("capabilityInvocation")
            .expect("the document declares capabilityInvocation");
        for (name, json) in [("empty", empty), ("absent", absent)] {
            let fields = DocumentFields::<Did>::try_from((&json, None))
                .unwrap_or_else(|e| panic!("{name} capabilityInvocation: {e:?}"));
            assert!(fields.capability_invocation.is_empty(), "{name}");
            assert_eq!(fields.service.len(), 3, "{name}");
        }
    }

    /// A resolved document with an empty `service` array, or with none,
    /// parses with no beacon.
    #[test]
    fn resolved_document_without_a_beacon_service_parses() {
        let mut empty = valid_resolved_doc_json();
        empty["service"] = serde_json::json!([]);
        let mut absent = valid_resolved_doc_json();
        absent
            .as_object_mut()
            .expect("an object")
            .remove("service")
            .expect("the document declares service");
        for (name, json) in [("empty", empty), ("absent", absent)] {
            let fields = DocumentFields::<Did>::try_from((&json, None))
                .unwrap_or_else(|e| panic!("{name} service: {e:?}"));
            assert!(fields.service.is_empty(), "{name}");
            assert_eq!(fields.capability_invocation.len(), 1, "{name}");
        }
    }

    #[test]
    fn valid_doc_passes() {
        // Happy path: a fully populated resolved-DID document parses
        // into `DocumentFields<Did>` successfully and both fields carry the
        // populated entries.
        let json = valid_resolved_doc_json();
        let fields = DocumentFields::<Did>::try_from((&json, None))
            .expect("fully populated resolved-DID document must parse");
        assert_eq!(fields.capability_invocation.len(), 1);
        assert_eq!(fields.service.len(), 3);
    }

    #[test]
    fn intermediate_doc_allows_empty() {
        // Intermediate `DocumentFields<String>` (placeholder DID): an empty
        // capabilityInvocation / service parses to Ok(_), as it does for a
        // resolved document.
        //
        // Re-homed onto the x1 q26jeds9 vector's `other.json.genesisDocument`
        // (the external intermediate/placeholder-DID shape, id `did:btcr2:_`).
        // The old flat regtest/x1qgcs.../intermediateDidDoc.json was deleted.
        let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");
        let mut json = other["genesisDocument"].clone();
        json["capabilityInvocation"] = serde_json::json!([]);
        json["service"] = serde_json::json!([]);
        let result = DocumentFields::<String>::try_from((&json, Some(Network::Regtest)));
        assert!(
            result.is_ok(),
            "intermediate doc should be unconstrained, got: {:?}",
            result.err()
        );
    }

    // Drives the x1 q26jeds9 vector. The vector's `other.json.genesisDocument`
    // is the external intermediate document; its hash IS the External
    // `genesisBytes`, so `from_external_intermediate` re-derives the q26jeds9 DID.
    // Because the genesis document is authored with the spec-form `did:btcr2:_`
    // placeholder, `into_initial` substitutes it for the real DID, producing the
    // bound genesis (version-1) document. The re-derived DID must equal the
    // create output, and reversing the binding (`from_initial`) and re-hashing the
    // intermediate must reproduce the External `genesisBytes` — the round-trip the
    // External `did:btcr2` identity is built on. (The old flat
    // regtest/x1qgcs.../{intermediateDidDoc.json,did.txt,initialDidDoc.json} were
    // deleted upstream; this read is homed on the surviving q26jeds9 path.)
    #[test]
    fn test_from_external_intermediate() {
        let other = read_vendor_copy("regtest/x1/q26jeds9/other.json");
        let create_output = read_vendor_copy("regtest/x1/q26jeds9/create/output.json");

        let intermediate_doc = IntermediateDocument::from_json_value(
            other["genesisDocument"].clone(),
            Network::Regtest,
        )
        .unwrap();
        let (did, initial_doc) = InitialDocument::from_external_intermediate(
            intermediate_doc,
            None,
            Some(Network::Regtest),
        )
        .unwrap();

        // The re-derived DID must equal create/output.json.did.
        assert_eq!(did.encode(), create_output["did"].as_str().unwrap());

        // The bound initial document must carry the real DID (placeholder
        // substituted), not the genesis placeholder.
        assert_eq!(initial_doc.fields.id, did);

        // Reversing the binding and re-hashing the intermediate must reproduce the
        // External genesisBytes encoded in the DID — the identity round-trip.
        let rebuilt = IntermediateDocument::from_initial(&initial_doc)
            .expect("the initial document reverses to its genesis document");
        assert_eq!(rebuilt.hash().unwrap(), did.hash_unchecked());
    }

    /// Smoke: the empty spec-form fixture deserializes into
    /// `SidecarData` with zero updates and an empty lookup table.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:76-80 (Process Sidecar
    /// Data). Fixture lives at `fixtures/spec-form/`, re-homed from
    /// `test-suite/spec-form/` because that path is a teammate-shared
    /// nested submodule.
    #[test]
    fn sidecar_data_empty_fixture_deserializes() {
        let raw = include_str!("../fixtures/spec-form/sidecar-empty.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let data = super::SidecarData::from_json_value(value)
            .expect("empty fixture deserializes into SidecarData");
        assert!(data.updates.is_empty());
        assert!(data.update_lookup_table.is_empty());
        assert!(data.cas_updates.is_none());
        assert!(data.smt_proofs.is_none());
    }

    /// the PUBLIC serde path (`serde_json::from_value::<SidecarData>`)
    /// must yield a `SidecarData` whose `update_lookup_table` is fully populated
    /// and correctly keyed — WITHOUT a follow-up `from_json_value` /
    /// `rebuild_lookup_table` call. Before the manual `Deserialize`, the derived
    /// impl left the table empty, so a caller deserializing directly got
    /// populated `updates` with an empty table and every beacon-signal lookup
    /// then raised a spurious `MISSING_UPDATE_DATA`.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:76-78 (Process Sidecar
    /// Data: build a hash → update map).
    #[test]
    fn sidecar_data_deserialize_populates_lookup_table() {
        let raw = include_str!("../fixtures/spec-form/sidecar-two-updates.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");

        // The PUBLIC derived/serde path — NOT from_json_value.
        let data: super::SidecarData =
            serde_json::from_value(value).expect("public serde path deserializes");

        assert_eq!(data.updates.len(), 2);
        assert_eq!(
            data.update_lookup_table.len(),
            data.updates.len(),
            "lookup table must have one entry per update on the public serde path"
        );

        // Keys are exactly { update.json_document_hash() } and a known-update lookup hits
        // (would NOT raise MISSING_UPDATE_DATA).
        for update in &data.updates {
            assert!(
                data.update_lookup_table
                    .contains_key(&update.json_document_hash().expect("a signed update hashes")),
                "table must be keyed by Update::json_document_hash"
            );
        }
        assert!(
            data.update_lookup_table.contains_key(
                &data.updates[0]
                    .json_document_hash()
                    .expect("a signed update hashes")
            ),
            "a beacon-signal lookup on a supplied update must hit"
        );
    }

    /// A sidecar with a populated `casUpdates` and `smtProofs`: the CAS
    /// Announcement is typed and keyed in `cas_lookup_table`
    /// (did-btcr2/src/operations/resolve.md:79); the specification's example
    /// SMT Proof, with a member the specification does not define, is parsed
    /// into `smt_lookup_table` under its decoded `id` (resolve.md:80) and
    /// re-serialized with the unknown member kept.
    ///
    /// Fixture: `fixtures/spec-form/sidecar-forward-compat.json`.
    #[test]
    fn sidecar_data_forward_compat_fixture_types_cas_and_smt_proofs() {
        let raw = include_str!("../fixtures/spec-form/sidecar-forward-compat.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let entry = value["smtProofs"][0].clone();
        assert_eq!(entry["futureMember"], "kept for forward compatibility");
        let data = super::SidecarData::from_json_value(value)
            .expect("forward-compat fixture deserializes");
        assert_eq!(data.cas_lookup_table.len(), 1);
        assert!(data.update_lookup_table.is_empty());

        let proof = SmtProof::from_json_value(entry.clone()).expect("the example proof parses");
        assert_eq!(proof.id().len(), 32);
        assert_eq!(data.smt_lookup_table.len(), 1);
        assert_eq!(
            data.smt_lookup_table.get(proof.id()),
            Some(&vec![Ok(proof.clone())])
        );
        assert_eq!(data.ignored_smt_proof_count(), 0);

        let emitted = serde_json::to_value(&data).expect("serializes");
        assert_eq!(emitted["smtProofs"], json!([entry]));
    }

    /// The shape the forward-compat fixture held before `smtProofs` was
    /// parsed, `{fakeProof, rootHash}`, has no `id` to find it by
    /// (did-btcr2/src/operations/resolve.md:80): it is ignored and written
    /// back, through text and value alike.
    #[test]
    fn the_old_forward_compat_smt_proof_shape_is_ignored() {
        let smt_proofs = json!([{ "fakeProof": "0xdeadbeef", "rootHash": "fakeroot" }]);
        for (entry, result) in read_as_text_and_value(&json!({ "smtProofs": smt_proofs })) {
            let data = result.unwrap_or_else(|e| panic!("{entry}: {e:?}"));
            assert!(data.smt_lookup_table.is_empty(), "{entry}");
            assert_eq!(data.ignored_smt_proof_count(), 1, "{entry}");
            let written = serde_json::to_value(&data).expect("the sidecar serializes");
            assert_eq!(written["smtProofs"], smt_proofs, "{entry}");
        }
    }

    /// The DID of the regtest CAS vector `x1qtxu0aj9`.
    const CAS_VECTOR_DID: &str =
        "did:btcr2:x1qtxu0aj9a8y5ru2as7zulqcchlxj7ay8su57k9wwxakqj4pmcchk5ftpw24";

    /// A DID other than [`CAS_VECTOR_DID`], with an entry in the second
    /// announcement and in fault cases.
    const OTHER_CAS_DID: &str =
        "did:btcr2:k1q5pa5tq86fzrl0ez32nh8e0ks4tzzkxnnmn8tdvxk04ahzt70u09dag02h0cp";

    /// The CAS Announcement of the regtest CAS vector `x1qtxu0aj9`, and a
    /// second one for [`OTHER_CAS_DID`].
    fn two_cas_announcements() -> (Value, Value) {
        let vector = json!({
            "did:btcr2:x1qgxluz9hrdy9l46a87pw4nfgp9l5658lp5k3hvgrtnc2y6j67gfaxv6ev4d":
                "HzTsXsnLOWpjbGn931-dkdi3xCQQMFy8MrXCgak3B-o",
            CAS_VECTOR_DID: "oMNXigHNL25RIPAABLWgYpE00-kPMhtZ3bqHUE5UCHk",
        });
        let other = json!({ OTHER_CAS_DID: Sha256Hash::from([7u8; 32]) });
        (vector, other)
    }

    /// Each `casUpdates` entry is keyed in `cas_lookup_table` by its JSON
    /// Document Hash (did-btcr2/src/operations/resolve.md:79), through the
    /// parse and through `SidecarData::new` alike.
    #[test]
    fn sidecar_cas_updates_are_keyed_by_json_document_hash() {
        let (vector, other) = two_cas_announcements();
        let data = SidecarData::from_json_value(json!({ "casUpdates": [vector, other] }))
            .expect("two announcements parse");
        let announcements = [vector, other].map(|value| {
            CasAnnouncement::from_json_value(value).expect("an object is an announcement")
        });
        assert_eq!(data.cas_lookup_table.len(), 2);
        for announcement in &announcements {
            assert_eq!(
                data.cas_lookup_table
                    .get(&announcement.json_document_hash()),
                Some(&CasUpdatesEntry::Announcement(announcement.clone()))
            );
        }
        let vector_hash = Sha256Hash::try_from(
            hex::decode("973bc403622cd5a4c28ce82d53d92d1b99cb879223cbf4dcf4c2c137dd0d354d")
                .expect("hex"),
        )
        .expect("32 bytes");
        assert!(data.cas_lookup_table.contains_key(&vector_hash));

        let built = SidecarData::new(None, vec![], Some(announcements.to_vec()), None);
        assert_eq!(built.cas_lookup_table, data.cas_lookup_table);
    }

    /// A member name repeated inside a `casUpdates` entry is refused before
    /// the parse, which would keep only the last occurrence: outside
    /// `genesisDocument`, so `INVALID_OPTIONS`
    /// (did-btcr2/src/data-structures.md:277-278; RFC 8785 §3.1).
    #[test]
    fn a_repeated_member_name_in_cas_updates_is_invalid_options() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let h1 = URL_SAFE_NO_PAD.encode([1u8; 32]);
        let h2 = URL_SAFE_NO_PAD.encode([2u8; 32]);
        let did = CAS_VECTOR_DID;
        let text = format!(r#"{{"casUpdates": [{{"{did}": "{h1}", "{did}": "{h2}"}}]}}"#);
        let (err, _, detail) = sidecar_refusal(&text);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(
            detail,
            format!(
                "the sidecar is not I-JSON: the member name at `/casUpdates/0/{did}` is given more than once"
            )
        );
    }

    /// An absent `casUpdates` gives no announcements, an empty table, and no
    /// `casUpdates` when serialized (did-btcr2/src/data-structures.md:277: the
    /// member is OPTIONAL).
    #[test]
    fn cas_updates_absent_is_none() {
        let text = "{}";
        for data in [
            SidecarData::from_json_str(text).expect(text),
            SidecarData::from_json_value(serde_json::from_str(text).expect(text)).expect(text),
        ] {
            assert!(data.cas_updates.is_none(), "{text}");
            assert!(data.cas_lookup_table.is_empty(), "{text}");
            let emitted = serde_json::to_value(&data).expect("serializes");
            assert!(
                !emitted
                    .as_object()
                    .expect("an object")
                    .contains_key("casUpdates"),
                "{text}"
            );
        }
    }

    /// `casUpdates` serializes as the JSON each announcement was parsed from
    /// (did-btcr2/src/data-structures.md:277-278), so the sidecar round-trips.
    #[test]
    fn cas_updates_reserialize_verbatim() {
        let (vector, other) = two_cas_announcements();
        let cas_updates = json!([vector, other]);
        let text = json!({ "casUpdates": cas_updates }).to_string();
        let data = SidecarData::from_json_str(&text).expect("two announcements parse");
        let emitted = serde_json::to_value(&data).expect("serializes");
        assert_eq!(emitted["casUpdates"], cas_updates);
        let again = SidecarData::from_json_value(emitted).expect("the emitted sidecar parses");
        assert_eq!(again.cas_lookup_table, data.cas_lookup_table);
    }

    /// A sidecar is written back with every `casUpdates` entry as it was read
    /// and in the same order: one that is not a JSON object, one with a
    /// malformed entry for some DID, and one holding an integer no double
    /// holds.
    #[test]
    fn malformed_announcements_are_written_back_verbatim() {
        let (vector, other) = two_cas_announcements();
        let mut cas_updates = vec![json!(1), vector, json!(null), json!("x"), json!([])];
        cas_updates.push(json!({ CAS_VECTOR_DID: 1 }));
        for (_, text) in crate::test_support::smt::non_canonical_base64url(
            "oMNXigHNL25RIPAABLWgYpE00-kPMhtZ3bqHUE5UCHk",
        ) {
            cas_updates.push(json!({ CAS_VECTOR_DID: text }));
        }
        cas_updates.extend([json!({ OTHER_CAS_DID: 9_007_199_254_740_993u64 }), other]);
        let sidecar = json!({ "updates": [], "casUpdates": cas_updates });
        for (entry, result) in read_as_text_and_value(&sidecar) {
            let data = result.expect("a malformed entry does not refuse the sidecar");
            assert_eq!(data.cas_lookup_table.len(), cas_updates.len(), "{entry}");
            let written = serde_json::to_value(&data).expect("the sidecar serializes");
            assert_eq!(written, sidecar, "{entry}");
        }
    }

    /// `1e400` has no finite double. Under default features it is not JSON to
    /// serde_json and the text is refused. Under `arbitrary_precision` a
    /// `casUpdates` entry holding it is kept with no JSON Document Hash, so no
    /// signal can name it.
    #[test]
    fn an_announcement_with_no_hash_is_never_found() {
        let (vector, _) = two_cas_announcements();
        let text = format!(r#"{{"casUpdates":[1e400,{{"{OTHER_CAS_DID}":1e400}},{vector}]}}"#);
        match SidecarData::from_json_str(&text) {
            Err(err) => assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}"),
            Ok(data) => {
                assert_eq!(data.cas_updates.as_ref().map(Vec::len), Some(3));
                assert_eq!(data.cas_lookup_table.len(), 1);
                let written = serde_json::to_string(&data).expect("the sidecar serializes");
                assert_eq!(written.to_lowercase().matches("1e").count(), 2, "{written}");
            }
        }
    }

    /// The JSON of an honest SMT Proof for the DID of `seed`, in a cohort
    /// tree of its own: a different `seed` gives a different root.
    fn honest_smt_proof(seed: u8) -> (crate::test_support::smt::Tree, Value) {
        use crate::test_support::smt::{HONEST_UPDATE_ID, external_did, honest_cohort};
        let did = external_did(seed);
        let tree = honest_cohort(&did, Some(&HONEST_UPDATE_ID));
        let proof = tree.proof(&did);
        (tree, proof)
    }

    /// No fault of an `smtProofs` entry refuses the sidecar, through the text
    /// and the value entry points alike. An entry whose `id` does not decode
    /// is ignored and counted; one with any other fault is in the table under
    /// its decoded `id` as that fault, and is not counted
    /// (did-btcr2/src/operations/resolve.md:80-82). Each is written back
    /// verbatim, in order, beside a well-formed proof.
    #[test]
    fn every_smt_proofs_fault_is_kept() {
        use crate::test_support::smt::{malformed_proofs, proofs_whose_id_does_not_decode};
        let (tree, honest) = honest_smt_proof(0x01);
        let root = tree.root_hash().as_bytes().to_vec();
        let good = SmtProof::from_json_value(honest.clone()).expect("the honest proof parses");
        let ignored = proofs_whose_id_does_not_decode(&honest)
            .into_iter()
            .map(|(name, json)| (format!("ignored: {name}"), json, None));
        let malformed = malformed_proofs(&honest)
            .into_iter()
            .map(|(name, json, error)| (name, json, Some(error)));
        for (name, json, fault) in ignored.chain(malformed) {
            let sidecar = json!({ "updates": [], "smtProofs": [json, honest] });
            for (entry, result) in read_as_text_and_value(&sidecar) {
                let label = format!("{name} ({entry})");
                let data = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
                let (expected, candidates, count) = match &fault {
                    None => (
                        SmtProofEntry::Ignored(json.clone()),
                        vec![Ok(good.clone())],
                        1,
                    ),
                    Some(error) => (
                        SmtProofEntry::Malformed {
                            id: root.clone(),
                            json: json.clone(),
                            error: error.clone(),
                        },
                        vec![Err(error.clone()), Ok(good.clone())],
                        0,
                    ),
                };
                assert_eq!(
                    data.smt_proofs,
                    Some(vec![expected, SmtProofEntry::Parsed(good.clone())]),
                    "{label}"
                );
                assert_eq!(
                    data.smt_lookup_table,
                    HashMap::from([(root.clone(), candidates)]),
                    "{label}"
                );
                assert_eq!(data.ignored_smt_proof_count(), count, "{label}");
                let written = serde_json::to_value(&data).expect("the sidecar serializes");
                assert_eq!(written, sidecar, "{label}");
            }
        }
    }

    /// An absent `smtProofs` gives no proofs, an empty table, and no
    /// `smtProofs` when serialized (did-btcr2/src/data-structures.md:279: the
    /// member is OPTIONAL).
    #[test]
    fn smt_proofs_absent_is_none() {
        let text = "{}";
        for data in [
            SidecarData::from_json_str(text).expect(text),
            SidecarData::from_json_value(serde_json::from_str(text).expect(text)).expect(text),
        ] {
            assert!(data.smt_proofs.is_none(), "{text}");
            assert!(data.smt_lookup_table.is_empty(), "{text}");
            assert_eq!(data.ignored_smt_proof_count(), 0, "{text}");
            let emitted = serde_json::to_value(&data).expect("serializes");
            assert!(
                !emitted
                    .as_object()
                    .expect("an object")
                    .contains_key("smtProofs"),
                "{text}"
            );
        }
    }

    /// Each SMT Proof is keyed in `smt_lookup_table` by its decoded `id`
    /// (did-btcr2/src/operations/resolve.md:80); proofs of one tree share a
    /// key and keep their sidecar order, through the parse and through
    /// `SidecarData::new` alike. A key of any length is kept.
    #[test]
    fn smt_proofs_are_keyed_by_their_decoded_id_in_sidecar_order() {
        use crate::test_support::smt::{COHORT_SEEDS, external_did, with_id};
        let (tree, a) = honest_smt_proof(0x01);
        let b = tree.proof(&external_did(COHORT_SEEDS[0]));
        let (_, c) = honest_smt_proof(0x02);
        let parsed = |proof: &Value| SmtProof::from_json_value(proof.clone()).expect("parses");
        let (pa, pb, pc) = (parsed(&a), parsed(&b), parsed(&c));
        assert_eq!(pa.id(), pb.id(), "one tree, one root");
        assert_ne!(pa.id(), pc.id(), "another tree, another root");

        let data = SidecarData::from_json_value(json!({ "smtProofs": [a, b, c] }))
            .expect("three proofs parse");
        assert_eq!(data.smt_lookup_table.len(), 2);
        assert_eq!(
            data.smt_lookup_table.get(pa.id()),
            Some(&vec![Ok(pa.clone()), Ok(pb.clone())])
        );
        assert_eq!(
            data.smt_lookup_table.get(pc.id()),
            Some(&vec![Ok(pc.clone())])
        );

        let reversed =
            SidecarData::from_json_value(json!({ "smtProofs": [b, a] })).expect("two proofs parse");
        assert_eq!(
            reversed.smt_lookup_table.get(pa.id()),
            Some(&vec![Ok(pb.clone()), Ok(pa.clone())]),
            "sidecar order, not a sorted one"
        );

        let built = SidecarData::new(None, vec![], None, Some(vec![pa.clone(), pb, pc]));
        assert_eq!(built.smt_lookup_table, data.smt_lookup_table);
        assert_eq!(built.ignored_smt_proof_count(), 0);

        let short = with_id(a, &pa.id()[..31]);
        let data = SidecarData::from_json_value(json!({ "smtProofs": [short] }))
            .expect("a proof with a 31-byte id parses");
        assert_eq!(
            data.smt_lookup_table
                .keys()
                .map(Vec::as_slice)
                .collect::<Vec<_>>(),
            [&pa.id()[..31]],
            "the proof is kept under its 31-byte id"
        );
    }

    /// A proof whose `id` has non-zero pad bits is ignored
    /// (did-btcr2/src/operations/resolve.md:82): left out of
    /// `smt_lookup_table`, counted, and kept in sidecar order so the sidecar
    /// re-serializes verbatim. It is ignored whatever its other members hold.
    #[test]
    fn a_proof_whose_id_has_non_zero_pad_bits_is_ignored_and_kept() {
        use crate::test_support::smt::{
            COHORT_SEEDS, external_did, with_pad_bit_id, with_proof_member,
        };
        let (tree, a) = honest_smt_proof(0x01);
        let b = with_pad_bit_id(tree.proof(&external_did(COHORT_SEEDS[0])));
        let (_, c) = honest_smt_proof(0x02);
        let parsed = |proof: &Value| SmtProof::from_json_value(proof.clone()).expect("parses");
        let (pa, pc) = (parsed(&a), parsed(&c));

        let smt_proofs = json!([a, b, c]);
        let text = json!({ "smtProofs": smt_proofs }).to_string();
        let data = SidecarData::from_json_str(&text).expect("an ignored proof does not refuse");
        assert_eq!(data.smt_lookup_table.len(), 2);
        assert_eq!(
            data.smt_lookup_table.get(pa.id()),
            Some(&vec![Ok(pa.clone())])
        );
        assert_eq!(
            data.smt_lookup_table.get(pc.id()),
            Some(&vec![Ok(pc.clone())])
        );
        assert_eq!(data.ignored_smt_proof_count(), 1);
        let emitted = serde_json::to_value(&data).expect("serializes");
        assert_eq!(
            emitted["smtProofs"], smt_proofs,
            "written back verbatim, in order"
        );

        let malformed = with_proof_member(
            with_pad_bit_id(tree.proof(&external_did(0x01))),
            "hashes",
            Some(json!("x")),
        );
        let data = SidecarData::from_json_value(json!({ "smtProofs": [malformed] }))
            .expect("a pad-bit id is ignored before the other members are judged");
        assert!(data.smt_lookup_table.is_empty());
        assert_eq!(data.ignored_smt_proof_count(), 1);
    }

    /// The error `SidecarData::from_json_str` gives for `text`, with its
    /// problem `type` URI and detail.
    fn sidecar_refusal(text: &str) -> (Btcr2Error, String, String) {
        let err = SidecarData::from_json_str(text).expect_err(text);
        let details = err.problem_details();
        let uri = details["type"]
            .as_str()
            .expect("type is a string")
            .to_owned();
        let detail = details["detail"]
            .as_str()
            .expect("detail is a string")
            .to_owned();
        (err, uri, detail)
    }

    /// Sidecar text is checked for repeated member names before it is parsed
    /// (RFC 8785 §3.1, §5). A repeat inside `genesisDocument` leaves its hash
    /// unable to vouch for it, so it is refused as a hash mismatch is,
    /// `INVALID_OPTIONS` (did-btcr2/src/operations/resolve.md:86), with a
    /// detail naming the genesis document; a repeat anywhere else (the envelope
    /// member itself, an update) is a malformed resolution option,
    /// `INVALID_OPTIONS` (did-btcr2/src/operations/resolve.md:76). Each detail
    /// names the repeat. Text without a repeat parses, the document's structure
    /// being judged later by resolve.
    #[test]
    fn sidecar_text_is_read_through_the_repeated_member_check() {
        let fixture = include_str!("../fixtures/spec-form/sidecar-two-updates.json");
        let data = SidecarData::from_json_str(fixture).expect("the fixture reads");
        assert_eq!(data.updates.len(), 2);
        assert_eq!(data.update_lookup_table.len(), 2);
        let empty = SidecarData::from_json_str("{}").expect("an empty sidecar reads");
        assert!(empty.updates.is_empty());
        let placeholder =
            SidecarData::from_json_str(r#"{"genesisDocument": {"id": "did:btcr2:_"}}"#)
                .expect("a genesis document of any structure reads");
        assert_eq!(
            placeholder.genesis_document,
            Some(json!({"id": "did:btcr2:_"}))
        );

        for (text, pointer) in [
            (
                r#"{"genesisDocument": {"id": "a", "id": "b"}}"#,
                "/genesisDocument/id",
            ),
            (
                r##"{"genesisDocument": {"service": [{"id": "#a", "id": "#b"}]}}"##,
                "/genesisDocument/service/0/id",
            ),
        ] {
            let (err, uri, detail) = sidecar_refusal(text);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
            assert_eq!(uri, ErrorCode::InvalidOptions.type_uri(), "{text}");
            assert_eq!(
                detail,
                format!(
                    "the sidecar genesis document is not I-JSON: the member name at \
                     `{pointer}` is given more than once"
                ),
                "{text}"
            );
        }

        for (text, pointer) in [
            (r#"{"updates": [], "updates": []}"#, "/updates"),
            // The envelope member itself repeats, so the repeat is not inside
            // the document.
            (
                r#"{"genesisDocument": {}, "genesisDocument": {}}"#,
                "/genesisDocument",
            ),
            (
                r#"{"updates": [{"patch": [], "patch": []}]}"#,
                "/updates/0/patch",
            ),
        ] {
            let (err, uri, detail) = sidecar_refusal(text);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
            assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS", "{text}");
            assert!(detail.contains(&format!("`{pointer}`")), "{text}: {detail}");
        }
    }

    /// A fault of the sidecar itself wins over a repeat inside
    /// `genesisDocument`, whatever the order of the members: JSON object
    /// members are unordered (RFC 8259 §4), so moving `genesisDocument` first
    /// must not change which fault the detail reports. Both are
    /// `INVALID_OPTIONS`; the detail tells them apart. Each case is checked
    /// with the members in both orders.
    #[test]
    fn sidecar_text_reports_a_sidecar_fault_before_a_genesis_repeat() {
        const GENESIS_REPEAT: &str = r#""genesisDocument": {"id": "x", "id": "y"}"#;
        for (other_member, start) in [
            (
                r#""updates": [{"a": 1, "a": 2}]"#,
                "the sidecar is not I-JSON: the member name at `/updates/0/a`",
            ),
            (
                r#""updates": 5"#,
                "the sidecar does not parse as sidecar data",
            ),
        ] {
            for text in [
                format!("{{{other_member}, {GENESIS_REPEAT}}}"),
                format!("{{{GENESIS_REPEAT}, {other_member}}}"),
            ] {
                let (err, uri, detail) = sidecar_refusal(&text);
                assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
                assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS", "{text}");
                assert!(detail.starts_with(start), "{text}: {detail}");
            }
        }

        // Text that is not JSON is that, also after a genesis repeat.
        let truncated = format!("{{{GENESIS_REPEAT}, ");
        let (err, _, detail) = sidecar_refusal(&truncated);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert!(detail.starts_with("the sidecar is not JSON"), "{detail}");

        // With nothing else wrong, the genesis repeat is reported, in either
        // order with a valid member.
        for text in [
            format!(r#"{{"updates": [], {GENESIS_REPEAT}}}"#),
            format!(r#"{{{GENESIS_REPEAT}, "updates": []}}"#),
        ] {
            let (err, uri, detail) = sidecar_refusal(&text);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
            assert_eq!(uri, ErrorCode::InvalidOptions.type_uri(), "{text}");
            assert!(
                detail.starts_with("the sidecar genesis document is not I-JSON"),
                "{text}: {detail}"
            );
            assert!(detail.contains("`/genesisDocument/id`"), "{text}: {detail}");
        }
    }

    /// One sidecar `genesisDocument` the DID was not created from gets
    /// `INVALID_OPTIONS` (did-btcr2/src/operations/resolve.md:86) whether the
    /// sidecar is read from text or as a parsed value. From text, a repeated
    /// member name or nesting past the sidecar envelope refuses it when the
    /// sidecar is read; as a value, the repeat has collapsed to its last
    /// occurrence and the deep document parses, so the hash comparison
    /// refuses it when the DID is resolved. Through `from_json_str` and
    /// `from_json_slice` alike.
    #[test]
    fn a_sidecar_genesis_the_did_did_not_commit_to_gets_one_code_from_text_or_a_value() {
        let did = x1_did_over(&genesis_with_placeholder_in_an_endpoint());
        for (label, genesis_text, text_detail) in [
            (
                "a repeated member name",
                r#"{"a":1,"a":2}"#.to_string(),
                "the sidecar genesis document is not I-JSON: the member name at \
                 `/genesisDocument/a` is given more than once",
            ),
            (
                "nesting past the envelope",
                nested_objects_text(80),
                SIDECAR_GENESIS_TOO_DEEP,
            ),
        ] {
            let text = format!(r#"{{"genesisDocument":{genesis_text}}}"#);
            for err in [
                SidecarData::from_json_str(&text).expect_err(label),
                SidecarData::from_json_slice(text.as_bytes()).expect_err(label),
            ] {
                assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
                assert_eq!(err.detail(), text_detail, "{label}");
            }

            let value: Value = serde_json::from_str(&genesis_text).expect("the text is JSON");
            let err = resolve_genesis(&did, value).expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
            assert!(
                err.detail()
                    .starts_with("the genesisDocument does not match the DID's genesis hash"),
                "{label}: {err:?}"
            );
        }
    }

    /// `levels` nested objects, each holding the next under `"a"`, as text.
    fn nested_objects_text(levels: usize) -> String {
        let inner = levels.saturating_sub(1);
        format!("{}{{}}{}", r#"{"a":"#.repeat(inner), "}".repeat(inner))
    }

    /// `levels` nested arrays, as text.
    fn nested_arrays_text(levels: usize) -> String {
        format!("{}{}", "[".repeat(levels), "]".repeat(levels))
    }

    /// The first update of the spec-form sidecar fixture, a signed update
    /// that parses.
    fn fixture_update() -> Value {
        let fixture: Value = serde_json::from_str(include_str!(
            "../fixtures/spec-form/sidecar-two-updates.json"
        ))
        .expect("the fixture is JSON");
        fixture["updates"][0].clone()
    }

    /// Sidecar text whose one update replaces the root with a document
    /// `depth` deep: the sidecar object, `updates`, the update, its patch and
    /// the operation around it, 5 levels. Built as text, since a value past
    /// serde_json's limit cannot be built by parsing.
    fn sidecar_with_update_at_depth(depth: usize) -> String {
        let mut update = fixture_update();
        update["patch"] = json!([{"op": "replace", "path": "", "value": "deep-value"}]);
        serde_json::to_string(&json!({ "updates": [update] }))
            .expect("serializes")
            .replacen(r#""deep-value""#, &nested_objects_text(depth), 1)
    }

    /// The sidecar's refusal for `text`, asserting its code, its detail and
    /// `LimitBreach::Depth { limit: 64 }` as its cause.
    fn assert_sidecar_depth_refusal(text: &str, code: ErrorCode, detail: &str, label: &str) {
        let (err, uri, _) = sidecar_refusal(text);
        assert_eq!(err.code(), code, "{label}: {err:?}");
        assert_eq!(uri, code.type_uri(), "{label}");
        assert_eq!(err.detail(), detail, "{label}");
        let breach = crate::error::assert_keeps_cause::<limits::LimitBreach>(&err);
        assert_eq!(
            *breach,
            limits::LimitBreach::Depth {
                limit: limits::MAX_DOCUMENT_DEPTH
            },
            "{label}"
        );
        assert!(
            err.rendered_detail().contains("deeper than 64"),
            "{label}: {}",
            err.rendered_detail()
        );
    }

    const SIDECAR_GENESIS_TOO_DEEP: &str =
        "the sidecar genesis document nests past the document depth bound";
    /// The detail of a sidecar refused for `updates` entry `index` nested
    /// past the document depth bound.
    fn sidecar_update_too_deep_at(index: usize) -> String {
        format!("updates entry {index}: the update nests past the document depth bound")
    }
    const SIDECAR_TOO_DEEP: &str = "the sidecar nests past the document depth bound";

    /// A sidecar `genesisDocument` nested past the sidecar envelope is
    /// INVALID_OPTIONS with the genesis document's own detail and the depth
    /// breach as its cause at every depth: it is refused before any hash is
    /// computed, as a hash mismatch is
    /// (did-btcr2/src/operations/resolve.md:86), and past serde_json's own
    /// limit (127) it does not fail as text that is not JSON instead.
    #[test]
    fn sidecar_genesis_past_the_depth_bound_is_invalid_options_at_any_depth() {
        for depth in [69, 127, 128, 10_000] {
            let text = format!(r#"{{"genesisDocument":{}}}"#, nested_objects_text(depth));
            assert_sidecar_depth_refusal(
                &text,
                ErrorCode::InvalidOptions,
                SIDECAR_GENESIS_TOO_DEEP,
                &format!("genesis at depth {depth}"),
            );
        }
    }

    /// A sidecar update whose patched document would be past the document
    /// bound is INVALID_OPTIONS with the depth breach as its cause at every
    /// depth: the sidecar is refused before any entry is judged. One exactly
    /// at the bound parses.
    #[test]
    fn sidecar_update_past_the_depth_bound_is_invalid_options_at_any_depth() {
        for depth in [65, 127, 128, 10_000] {
            assert_sidecar_depth_refusal(
                &sidecar_with_update_at_depth(depth),
                ErrorCode::InvalidOptions,
                &sidecar_update_too_deep_at(0),
                &format!("update replacing the root at depth {depth}"),
            );
        }
        let at_the_bound = SidecarData::from_json_str(&sidecar_with_update_at_depth(64))
            .expect("an update replacing the root at the depth bound parses");
        assert_eq!(at_the_bound.updates.len(), 1);
    }

    /// Nesting past the envelope anywhere but under `genesisDocument` or
    /// `updates`, the root included, is INVALID_OPTIONS with the depth breach
    /// as its cause.
    #[test]
    fn sidecar_text_nested_past_the_bound_elsewhere_is_invalid_options() {
        let deep = nested_arrays_text(70);
        for text in [
            format!(r#"{{"casUpdates":{deep}}}"#),
            format!(r#"{{"smtProofs":{deep}}}"#),
            format!(r#"{{"other":{deep}}}"#),
            format!(r#"{{"updates":[],"other":{deep}}}"#),
            deep.clone(),
        ] {
            assert_sidecar_depth_refusal(&text, ErrorCode::InvalidOptions, SIDECAR_TOO_DEEP, &text);
        }
    }

    /// `prefix`, `levels` opening brackets, `middle`, `levels` closing
    /// brackets and `suffix`, as bytes, so `middle` can hold a byte that is
    /// not UTF-8.
    fn nested_bytes(prefix: &[u8], levels: usize, middle: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut bytes = prefix.to_vec();
        bytes.extend(std::iter::repeat_n(b'[', levels));
        bytes.extend_from_slice(middle);
        bytes.extend(std::iter::repeat_n(b']', levels));
        bytes.extend_from_slice(suffix);
        bytes
    }

    /// The depth refusal of `from_json_slice` for `bytes`: its code, its
    /// detail and `LimitBreach::Depth { limit: 64 }` as its cause.
    fn assert_slice_depth_refusal(bytes: &[u8], code: ErrorCode, detail: &str, label: &str) {
        let err = SidecarData::from_json_slice(bytes).expect_err(label);
        assert_eq!(err.code(), code, "{label}: {err:?}");
        assert_eq!(err.detail(), detail, "{label}");
        let breach = crate::error::assert_keeps_cause::<limits::LimitBreach>(&err);
        assert_eq!(
            *breach,
            limits::LimitBreach::Depth {
                limit: limits::MAX_DOCUMENT_DEPTH
            },
            "{label}"
        );
    }

    /// Sidecar bytes are scanned for nesting before they are checked as
    /// UTF-8: text nested past the bound that is also not UTF-8 gets the depth
    /// refusal with the detail of the member it sits under, wherever the
    /// invalid byte sits, and text at the bound reads the same through bytes
    /// as through `&str`.
    #[test]
    fn sidecar_bytes_are_scanned_for_depth_before_utf8() {
        let invalid = [0xff_u8];
        let deep_genesis = nested_bytes(br#"{"genesisDocument":"#, 200, &invalid, b"}");
        assert!(std::str::from_utf8(&deep_genesis).is_err());
        assert_slice_depth_refusal(
            &deep_genesis,
            ErrorCode::InvalidOptions,
            SIDECAR_GENESIS_TOO_DEEP,
            "deep genesis with an invalid byte inside",
        );
        let mut led_by_invalid = invalid.to_vec();
        led_by_invalid.extend_from_slice(&deep_genesis);
        assert_slice_depth_refusal(
            &led_by_invalid,
            ErrorCode::InvalidOptions,
            SIDECAR_GENESIS_TOO_DEEP,
            "deep genesis led by an invalid byte",
        );
        let deep_update = nested_bytes(br#"{"updates":["#, 200, &invalid, b"]}");
        assert_slice_depth_refusal(
            &deep_update,
            ErrorCode::InvalidOptions,
            &sidecar_update_too_deep_at(0),
            "deep update with an invalid byte inside",
        );
        let deep_elsewhere = nested_bytes(br#"{"other":"#, 200, &invalid, b"}");
        assert_slice_depth_refusal(
            &deep_elsewhere,
            ErrorCode::InvalidOptions,
            SIDECAR_TOO_DEEP,
            "deep elsewhere with an invalid byte inside",
        );

        let at_the_bound = sidecar_with_update_at_depth(64);
        let from_bytes = SidecarData::from_json_slice(at_the_bound.as_bytes())
            .expect("an update at the depth bound parses from bytes");
        let from_text = SidecarData::from_json_str(&at_the_bound)
            .expect("an update at the depth bound parses from text");
        assert_eq!(from_bytes.updates.len(), 1);
        assert_eq!(from_text.updates.len(), 1);
        assert_eq!(
            from_bytes.updates[0].json_document_hash(),
            from_text.updates[0].json_document_hash()
        );
    }

    /// Sidecar bytes that are not UTF-8 and not nested past the bound are not
    /// JSON text: INVALID_OPTIONS with the UTF-8 decoder's error as the cause,
    /// before any other check of the text.
    #[test]
    fn sidecar_bytes_that_are_not_utf8_are_invalid_options() {
        let shallow = [b'{', 0xff_u8, b'}'];
        let deep_but_within = nested_bytes(br#"{"genesisDocument":"#, 60, &[0xff_u8], b"}");
        let mut repeated_and_invalid = br#"{"updates":[],"updates":[],"x":""#.to_vec();
        repeated_and_invalid.extend_from_slice(&[0xff_u8, b'"', b'}']);
        for (label, bytes) in [
            ("shallow", shallow.to_vec()),
            ("genesis within the bound", deep_but_within),
            ("a repeated member", repeated_and_invalid),
        ] {
            let err = SidecarData::from_json_slice(&bytes).expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
            assert_eq!(
                err.detail(),
                "the sidecar is not JSON: it is not UTF-8 text",
                "{label}"
            );
            crate::error::assert_keeps_cause::<std::str::Utf8Error>(&err);
        }
    }

    /// The breach is classified by the member name unescaped (RFC 7493
    /// §2.3), as serde reads it. The keys are spelled with a JSON unicode
    /// escape (code points U+0067 and U+0075), which serde reads as
    /// `genesisDocument` and `updates`, so a classifier comparing the raw key
    /// bytes would report the sidecar's own depth detail for both.
    #[test]
    fn sidecar_depth_breach_reads_an_escaped_member_name() {
        let deep = nested_arrays_text(70);
        let escaped_genesis = format!(r#"{{"\u0067enesisDocument":{deep}}}"#);
        assert!(
            escaped_genesis.contains(char::from(92)),
            "the member name is spelled with an escape"
        );
        assert_sidecar_depth_refusal(
            &escaped_genesis,
            ErrorCode::InvalidOptions,
            SIDECAR_GENESIS_TOO_DEEP,
            "escaped genesisDocument",
        );
        let escaped_updates = format!(r#"{{"\u0075pdates":[{deep}]}}"#);
        assert!(
            escaped_updates.contains(char::from(92)),
            "the member name is spelled with an escape"
        );
        assert_sidecar_depth_refusal(
            &escaped_updates,
            ErrorCode::InvalidOptions,
            &sidecar_update_too_deep_at(0),
            "escaped updates",
        );
    }

    /// The depth breach wins over every other fault of the text, whatever
    /// the order of the members: a genesis document 80 deep, within
    /// serde_json's limit, beside a sidecar fault, an outside repeat or a
    /// second shallow `genesisDocument` is INVALID_OPTIONS with the genesis
    /// document's depth detail.
    #[test]
    fn sidecar_depth_breach_is_reported_first() {
        let genesis = format!(r#""genesisDocument":{}"#, nested_objects_text(80));
        let shallow = r#""genesisDocument":{"id":"did:btcr2:_"}"#;
        let mut texts = Vec::new();
        for other in [
            r#""updates":5"#,
            r#""updates":[1]"#,
            r#""updates":[{"a":1,"a":2}]"#,
            r#""casUpdates":[],"casUpdates":[]"#,
            shallow,
        ] {
            texts.push(format!("{{{other},{genesis}}}"));
            texts.push(format!("{{{genesis},{other}}}"));
        }
        for text in &texts {
            let label = text.replace(&nested_objects_text(80), "<80 deep>");
            assert_sidecar_depth_refusal(
                text,
                ErrorCode::InvalidOptions,
                SIDECAR_GENESIS_TOO_DEEP,
                &label,
            );
        }
    }

    /// A sidecar update nested past the envelope is refused when the sidecar
    /// is read, whether or not any signal names it, and so is an update whose
    /// deep part is an unknown member.
    #[test]
    fn sidecar_updates_past_the_bound_fail_even_when_unreferenced() {
        let unreferenced = sidecar_with_update_at_depth(65).replacen(
            r#""updates":["#,
            &format!(r#""updates":[{},"#, fixture_update()),
            1,
        );
        let mut unknown_member = fixture_update();
        let mut deep = json!([]);
        for _ in 1..70 {
            deep = json!([deep]);
        }
        unknown_member["extra"] = deep;
        let unknown_member =
            serde_json::to_string(&json!({ "updates": [fixture_update(), unknown_member] }))
                .expect("serializes");
        for (text, label) in [
            (unreferenced, "an unreferenced deep update"),
            (unknown_member, "an update with a deep unknown member"),
        ] {
            assert_sidecar_depth_refusal(
                &text,
                ErrorCode::InvalidOptions,
                &sidecar_update_too_deep_at(1),
                label,
            );
        }
    }

    /// The depth refusal names the `updates` entry that nests too deep, as a
    /// malformed entry is named, counting entries the way the array does
    /// (commas inside an earlier entry or a string do not count), through
    /// both text entry points. When the scan cannot tell which entry it is
    /// (`updates` is an object whose member name does not unescape), the
    /// refusal names none.
    #[test]
    fn a_sidecar_update_past_the_bound_is_named_by_its_entry() {
        let clean = serde_json::to_string(&fixture_update()).expect("serializes");
        let deep = nested_objects_text(70);
        for (text, index) in [
            (format!(r#"{{"updates":[{clean},{clean},{deep}]}}"#), 2),
            (format!(r#"{{"updates":["a,b",{deep},{clean}]}}"#), 1),
            (
                format!(r#"{{"casUpdates":[1,2,3],"updates":[{clean},{deep}]}}"#),
                1,
            ),
        ] {
            let expected = sidecar_update_too_deep_at(index);
            assert_sidecar_depth_refusal(&text, ErrorCode::InvalidOptions, &expected, &text);
            assert_slice_depth_refusal(
                text.as_bytes(),
                ErrorCode::InvalidOptions,
                &expected,
                &text,
            );
        }

        let unnamed = format!(r#"{{"updates":{{"\ud800":[{deep}]}}}}"#);
        assert!(
            unnamed.contains(char::from(92)),
            "the member name is escaped"
        );
        assert_sidecar_depth_refusal(
            &unnamed,
            ErrorCode::InvalidOptions,
            "a sidecar update nests past the document depth bound",
            "an updates object whose member name does not unescape",
        );
    }

    /// Sidecar text that is malformed and too deep: when the openers pass the
    /// bound first, the breach is classified by its member whatever else is
    /// wrong; an unterminated string before them hides them, and the text is
    /// not JSON.
    #[test]
    fn a_malformed_and_deep_sidecar_is_pinned() {
        let openers = "[".repeat(100);
        for (text, code, detail) in [
            (
                format!(r#"{{"genesisDocument":{openers}garbage"#),
                ErrorCode::InvalidOptions,
                SIDECAR_GENESIS_TOO_DEEP,
            ),
            (
                format!(r#"{{"updates":[{}"#, "{".repeat(100)),
                ErrorCode::InvalidOptions,
                sidecar_update_too_deep_at(0).as_str(),
            ),
            (
                format!(r#"{{"x":nul,"smtProofs":{openers}"#),
                ErrorCode::InvalidOptions,
                SIDECAR_TOO_DEEP,
            ),
        ] {
            assert_sidecar_depth_refusal(&text, code, detail, &text);
        }

        for text in [
            format!("\"{openers}"),
            format!(r#"{{"genesisDocument":"{openers}"#),
        ] {
            let (err, _, detail) = sidecar_refusal(&text);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
            assert!(
                detail.starts_with("the sidecar is not JSON"),
                "{text}: {detail}"
            );
        }
    }

    /// Inside the sidecar envelope, a `genesisDocument` 65 to 68 deep passes
    /// the scan and is refused when the DID is resolved, by the document
    /// bound: INVALID_DID_DOCUMENT with the depth breach as its cause.
    #[test]
    fn sidecar_text_genesis_inside_the_envelope_past_the_bound_is_invalid_did_document_at_resolution()
     {
        for depth in [65, 68] {
            let label = format!("genesis at depth {depth}");
            // The genesis document is depth 1, its `padding` member the rest.
            let mut nested = json!({});
            for _ in 2..depth {
                nested = json!({ "a": nested });
            }
            let genesis = padded_intermediate(nested).0;
            assert_eq!(limits::depth(&genesis), depth, "{label}");
            let did = x1_did_over_bytes(&genesis_jcs_bytes(&genesis));
            let text =
                serde_json::to_string(&json!({ "genesisDocument": genesis })).expect("serializes");
            let sidecar = SidecarData::from_json_str(&text)
                .unwrap_or_else(|e| panic!("{label}: the sidecar reads: {e:?}"));
            let err = InitialDocument::from_did(
                &did,
                &ResolutionOptions {
                    sidecar_data: Some(sidecar),
                    ..content_round_options()
                },
            )
            .expect_err(&label);
            assert_eq!(
                err.code(),
                ErrorCode::InvalidDidDocument,
                "{label}: {err:?}"
            );
            let breach = crate::error::assert_keeps_cause::<limits::LimitBreach>(&err);
            assert_eq!(
                *breach,
                limits::LimitBreach::Depth {
                    limit: limits::MAX_DOCUMENT_DEPTH
                },
                "{label}"
            );
            assert!(
                err.rendered_detail().contains("deeper than 64"),
                "{label}: {}",
                err.rendered_detail()
            );
        }
    }

    /// Text that is not JSON, and JSON that is not sidecar data (a scalar, a
    /// mistyped member, an array), is `INVALID_OPTIONS`
    /// (did-btcr2/src/operations/resolve.md:76), with a detail saying which.
    #[test]
    fn sidecar_text_that_is_not_sidecar_data_is_invalid_options() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../fixtures/spec-form/sidecar-two-updates.json"
        ))
        .expect("fixture is valid JSON");
        let positional = json!([null, [fixture["updates"][0].clone()]]).to_string();

        let not_json = r#"{"updates": ["#;
        let (err, uri, detail) = sidecar_refusal(not_json);
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS");
        assert!(detail.starts_with("the sidecar is not JSON"), "{detail}");

        for text in ["5", r#"{"updates": 5}"#, "[]", positional.as_str()] {
            let (err, uri, detail) = sidecar_refusal(text);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{text}: {err:?}");
            assert_eq!(uri, "https://www.w3.org/ns/did#INVALID_OPTIONS", "{text}");
            assert!(
                detail.starts_with("the sidecar does not parse as sidecar data"),
                "{text}: {detail}"
            );
        }
    }

    /// Sidecar data is a JSON object of optional properties
    /// (did-btcr2/src/data-structures.md:270, :347). A derived `Deserialize`
    /// would also read its members positionally from an array, `[]` as an empty
    /// sidecar and `[null, [u]]` as one carrying `u`; every serde path refuses
    /// an array, and so a string and `null`.
    #[test]
    fn sidecar_data_is_an_object_not_an_array() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../fixtures/spec-form/sidecar-two-updates.json"
        ))
        .expect("fixture is valid JSON");
        let positional = json!([null, [fixture["updates"][0].clone()]]);

        assert!(SidecarData::from_json_value(json!([])).is_err());
        assert!(SidecarData::from_json_value(positional.clone()).is_err());
        assert!(serde_json::from_str::<SidecarData>("[]").is_err());
        assert!(serde_json::from_str::<SidecarData>(&positional.to_string()).is_err());
        for value in [json!([]), json!("x"), Value::Null] {
            for (entry, result) in read_as_text_and_value(&value) {
                let label = format!("{value} ({entry})");
                let err = result.expect_err(&label);
                assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}");
                assert_not_sidecar_data(&err, &label);
            }
        }
        SidecarData::from_json_value(json!({})).expect("an empty object is sidecar data");
    }

    /// `sidecar` read through the text and the value entry points.
    fn read_as_text_and_value(
        sidecar: &Value,
    ) -> [(&'static str, Result<SidecarData, Btcr2Error>); 2] {
        [
            ("text", SidecarData::from_json_str(&sidecar.to_string())),
            ("value", SidecarData::from_json_value(sidecar.clone())),
        ]
    }

    /// `err` carries the sidecar's own detail and serde_json's error as its
    /// cause.
    fn assert_not_sidecar_data(err: &Btcr2Error, label: &str) {
        assert_eq!(
            err.detail(),
            "the sidecar does not parse as sidecar data",
            "{label}"
        );
        crate::error::assert_keeps_cause::<serde_json::Error>(err);
    }

    /// No member of the sidecar may be `null`
    /// (did-btcr2/src/data-structures.md:347), whether or not the
    /// specification defines the member: `INVALID_OPTIONS`, through text and
    /// value alike, with a cause that names the member.
    #[test]
    fn a_null_sidecar_member_is_invalid_options() {
        for name in [
            "genesisDocument",
            "updates",
            "casUpdates",
            "smtProofs",
            "@context",
            "x",
        ] {
            for sidecar in [
                json!({ name: null }),
                json!({ "a": 1, name: null, "z": [] }),
            ] {
                for (entry, result) in read_as_text_and_value(&sidecar) {
                    let label = format!("{sidecar} ({entry})");
                    let err = result.expect_err(&label);
                    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}");
                    assert_not_sidecar_data(&err, &label);
                    let rendered = err.rendered_detail();
                    assert!(
                        rendered.contains(&format!("the sidecar member {name:?} is null")),
                        "{label}: {rendered}"
                    );
                }
            }
        }
    }

    /// `updates`, `casUpdates` and `smtProofs` are arrays when present
    /// (did-btcr2/src/data-structures.md:347): any other type is
    /// `INVALID_OPTIONS`, through text and value alike, with a cause that names
    /// the member.
    #[test]
    fn a_sidecar_array_member_must_be_an_array() {
        for name in ["updates", "casUpdates", "smtProofs"] {
            for value in [json!({}), json!("x"), json!(1), json!(true)] {
                let sidecar = json!({ name: value });
                for (entry, result) in read_as_text_and_value(&sidecar) {
                    let label = format!("{sidecar} ({entry})");
                    let err = result.expect_err(&label);
                    assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}");
                    assert_not_sidecar_data(&err, &label);
                    let rendered = err.rendered_detail();
                    assert!(
                        rendered.contains(&format!("the sidecar member {name:?} is not an array")),
                        "{label}: {rendered}"
                    );
                }
            }
        }
    }

    /// The rule on `null` covers the sidecar's own members and nothing below
    /// them: a `null` inside the genesis document or inside an unknown member
    /// passes, and so does a `null` entry of `updates`, an entry like any other
    /// that is not an update.
    #[test]
    fn a_null_below_a_sidecar_member_is_not_a_null_member() {
        for sidecar in [
            json!({ "genesisDocument": { "a": null } }),
            json!({ "x": { "a": null } }),
            json!({ "x": [null] }),
            json!({ "updates": [null] }),
        ] {
            for (entry, result) in read_as_text_and_value(&sidecar) {
                let data = result.unwrap_or_else(|e| panic!("{sidecar} ({entry}): {e:?}"));
                assert_eq!(
                    data.genesis_document.as_ref(),
                    sidecar.get("genesisDocument"),
                    "{sidecar} ({entry})"
                );
            }
        }
    }

    /// A member the specification does not define has no effect: a mistyped
    /// `update` leaves the sidecar without updates, and neither it nor
    /// `@context` is serialized.
    #[test]
    fn an_unknown_sidecar_member_is_ignored() {
        let (update, _) = two_fixture_updates();
        let sidecar = json!({
            "@context": "https://btcr2.dev/context/v1",
            "update": [update.json],
            "x": 1,
        });
        for (entry, result) in read_as_text_and_value(&sidecar) {
            let data = result.unwrap_or_else(|e| panic!("{entry}: {e:?}"));
            assert!(data.update_lookup_table.is_empty(), "{entry}");
            assert_eq!(
                serde_json::to_value(&data).expect("serializes"),
                json!({ "updates": [] }),
                "{entry}"
            );
        }
    }

    /// What a sidecar serializes to is read back, with every combination of
    /// members present: an absent member is omitted, never written as `null`.
    #[test]
    fn serialized_sidecar_data_parses_back() {
        let (update, _) = two_fixture_updates();
        let (announcement, _) = two_cas_announcements();
        let (_, proof) = honest_smt_proof(0x01);
        let members = [
            ("genesisDocument", json!({ "id": "did:btcr2:_" })),
            ("updates", json!([update.json])),
            ("casUpdates", json!([announcement])),
            ("smtProofs", json!([proof])),
        ];
        for present in 0..1_usize << members.len() {
            let sidecar: serde_json::Map<String, Value> = members
                .iter()
                .enumerate()
                .filter(|(i, _)| present & (1 << i) != 0)
                .map(|(_, (name, value))| ((*name).to_string(), value.clone()))
                .collect();
            let data = SidecarData::from_json_value(Value::Object(sidecar.clone()))
                .unwrap_or_else(|e| panic!("{sidecar:?}: {e:?}"));
            let emitted = serde_json::to_value(&data).expect("serializes");
            // `updates` is always written.
            let mut expected = sidecar;
            expected.entry("updates").or_insert_with(|| json!([]));
            assert_eq!(emitted, Value::Object(expected));
            let again = SidecarData::from_json_str(&emitted.to_string())
                .unwrap_or_else(|e| panic!("{emitted}: {e:?}"));
            assert_eq!(serde_json::to_value(&again).expect("serializes"), emitted);
        }
    }

    /// serde alone keeps the last of two equal member names of an object it
    /// reads into a value; the sidecar's own members are not read that way, so
    /// a repeat among them is refused there too.
    #[test]
    fn a_repeated_sidecar_member_is_refused_through_serde_alone() {
        for text in [r#"{"updates": [], "updates": []}"#, r#"{"x": 1, "x": 2}"#] {
            let err = serde_json::from_str::<SidecarData>(text).expect_err(text);
            assert!(
                err.to_string().contains("is given more than once"),
                "{text}: {err}"
            );
        }
    }

    /// The refusal of a repeated sidecar member quotes no more of its name than
    /// the other refusals do.
    #[test]
    fn a_long_repeated_sidecar_member_is_cut_through_serde_alone() {
        let name = "n".repeat(5000);
        let text = format!(r#"{{"{name}": 1, "{name}": 2}}"#);
        let err = serde_json::from_str::<SidecarData>(&text)
            .expect_err("the name is repeated")
            .to_string();
        assert!(err.contains("is given more than once"), "{err}");
        assert!(err.chars().count() < 300, "{err}");
    }

    /// Every error that quotes text of a DID document, an update, an
    /// announcement or a sidecar quotes a bounded part of it, however long
    /// that text is, and still gives the reason, or the end of the path or
    /// pointer it names.
    #[test]
    fn echoed_document_and_update_text_is_bounded() {
        use crate::resolver::tests::{judged_cas_content_error, judged_content_error};

        let long = "a".repeat(5000);
        let long_tail = format!("{long}TAIL");
        let repeat = format!(r#"{{"{long_tail}": 1, "{long_tail}": 2}}"#);

        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let signed = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("a valid signed update is produced");

        let failing: Patch =
            serde_json::from_value(json!([{"op": "remove", "path": format!("/{long_tail}")}]))
                .expect("a valid patch");
        let patch_path = || {
            let (mut target, update) = signed_update_with_wrong_target_hash(&failing);
            target
                .apply_update(&update, &AnnouncingBlock::fixed())
                .expect_err("the path does not exist")
        };
        let signing_method = |member: &str| {
            let mut source = document_json(&did, &vm_id);
            source["verificationMethod"][0][member] = json!(long);
            InitialDocument::from_json_value(source)
                .expect("the document parses")
                .apply_update(&signed, &AnnouncingBlock::fixed())
                .expect_err("the signing method is refused")
        };
        let document_with = |member: &str, value: Value| {
            let mut source = document_json(&did, &vm_id);
            source[member] = value;
            InitialDocument::from_json_value(source).expect_err("the document is refused")
        };
        let update_with = |member: &str, value: Value| {
            let mut json = signed.as_ref().clone();
            json[member] = value;
            let err = Update::from_json_value(json).expect_err("the update is refused");
            assert!(
                matches!(
                    crate::update::update_cause(&err),
                    crate::update::Error::Json(_)
                ),
                "{member}: {err:?}"
            );
            err
        };
        let sidecar_text =
            |text: String| SidecarData::from_json_str(&text).expect_err("the sidecar is refused");

        let rows: Vec<(&str, Btcr2Error, ErrorCode, &str)> = vec![
            (
                "the path of a failing patch operation",
                patch_path(),
                ErrorCode::InvalidDidUpdate,
                "aTAIL'",
            ),
            (
                "the type of the invoking method",
                signing_method("type"),
                ErrorCode::InvalidDidUpdate,
                ", not Multikey",
            ),
            (
                "the controller of the invoking method",
                signing_method("controller"),
                ErrorCode::InvalidDidUpdate,
                ", not the DID",
            ),
            (
                "the controller of a document",
                document_with("controller", json!(long)),
                ErrorCode::InvalidDidDocument,
                "does not conform to DID syntax",
            ),
            (
                "the method name of a document's id",
                document_with("id", json!(format!("did:{long}:x"))),
                ErrorCode::InvalidDidDocument,
                "is not supported",
            ),
            (
                "an unknown patch operation",
                update_with("patch", json!([{"op": long, "path": "/a"}])),
                ErrorCode::InvalidDidUpdate,
                "unknown variant",
            ),
            (
                "a proof that is a string",
                update_with("proof", json!(long)),
                ErrorCode::InvalidDidUpdate,
                "invalid type",
            ),
            (
                "a null sidecar member",
                sidecar_text(json!({ (long.as_str()): null }).to_string()),
                ErrorCode::InvalidOptions,
                "is null",
            ),
            (
                "a null sidecar member, as a value",
                SidecarData::from_json_value(json!({ (long.as_str()): null }))
                    .expect_err("the sidecar is refused"),
                ErrorCode::InvalidOptions,
                "is null",
            ),
            (
                "a repeated name in sidecar text",
                sidecar_text(format!(r#"{{"updates": [{repeat}]}}"#)),
                ErrorCode::InvalidOptions,
                "aTAIL`",
            ),
            (
                "a repeated name in the sidecar's genesis document",
                sidecar_text(format!(r#"{{"genesisDocument": {repeat}}}"#)),
                ErrorCode::InvalidOptions,
                "aTAIL`",
            ),
            (
                "a repeated name in a fetched update",
                judged_content_error(repeat.as_bytes()).1,
                ErrorCode::InvalidDidUpdate,
                "aTAIL`",
            ),
            (
                "a repeated name in a fetched announcement",
                judged_cas_content_error(repeat.as_bytes()).1,
                ErrorCode::InvalidDidUpdate,
                "aTAIL`",
            ),
            (
                "a repeated name in document text",
                document_value(&repeat).expect_err("the name is repeated"),
                ErrorCode::InvalidDidDocument,
                "aTAIL`",
            ),
            (
                "a name repeated by the placeholder substitution",
                replace_text(
                    &format!(r#"{{"{long_tail}_": 1, "{long_tail}x": 2}}"#),
                    "_",
                    "x",
                )
                .expect_err("the names collide"),
                ErrorCode::InvalidDidDocument,
                "aTAILx`",
            ),
            // Without serde_json's `arbitrary_precision` this is not JSON to
            // serde_json; with it, the refusal quotes the number.
            (
                "a number with no finite double",
                Update::from_json_string(&signed.as_ref().to_string().replacen(
                    '{',
                    &format!(r#"{{"x": 1{},"#, "0".repeat(5000)),
                    1,
                ))
                .expect_err("the number is refused"),
                ErrorCode::InvalidDidUpdate,
                "number",
            ),
        ];
        for (name, err, code, kept) in rows {
            assert_eq!(err.code(), code, "{name}: {err:?}");
            let problem = err.problem_details();
            let detail = problem["detail"].as_str().expect("the detail is a string");
            assert!(detail.contains(kept), "{name}: {kept:?} is lost: {detail}");
            assert!(
                detail.chars().count() < 1200,
                "{name}: the detail is {} characters",
                detail.chars().count()
            );
        }
    }

    /// A parsed value that is not sidecar data is `INVALID_OPTIONS`, the code
    /// and detail the text entry point gives
    /// (did-btcr2/src/operations/resolve.md:76: the sidecar is a resolution
    /// option), with serde_json's error as the source.
    #[test]
    fn sidecar_value_that_is_not_sidecar_data_is_invalid_options() {
        for (label, value) in [
            ("an array", json!([])),
            ("a member of the wrong type", json!({ "updates": "x" })),
        ] {
            let err = SidecarData::from_json_value(value).expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidOptions, "{label}: {err:?}");
            assert_eq!(
                err.detail(),
                "the sidecar does not parse as sidecar data",
                "{label}"
            );
            crate::error::assert_keeps_cause::<serde_json::Error>(&err);
        }

        let text = SidecarData::from_json_str("[]").expect_err("an array");
        assert_eq!(text.code(), ErrorCode::InvalidOptions, "{text:?}");
        assert_eq!(text.detail(), "the sidecar does not parse as sidecar data");
    }

    /// Load the two distinct valid signed updates from the shared
    /// `sidecar-two-updates.json` fixture (real BIP340 proofs, spec-form
    /// `targetVersionId` numbers), returning them as `(u1, u2)`. Reused by the
    /// emit-side round-trip tests so no proof is hand-fabricated.
    fn two_fixture_updates() -> (Update, Update) {
        let raw = include_str!("../fixtures/spec-form/sidecar-two-updates.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let updates = value["updates"].as_array().expect("updates array");
        assert_eq!(updates.len(), 2, "fixture must carry exactly two updates");
        let u1 = Update::from_json_value(updates[0].clone()).expect("update 0 parses");
        let u2 = Update::from_json_value(updates[1].clone()).expect("update 1 parses");
        (u1, u2)
    }

    /// `highest_announced_update` gives the largest `targetVersionId` and the
    /// JSON Document Hash of the update carrying it, whatever the order of
    /// `updates`; on a tie it names the last such update; with no update it
    /// gives `None`.
    #[test]
    fn highest_announced_update_names_the_largest_target_and_its_hash() {
        assert!(
            SidecarData::new(None, vec![], None, None)
                .highest_announced_update()
                .is_none(),
            "a sidecar with no update announced nothing"
        );

        let (u1, u2) = two_fixture_updates();
        let three = NonZeroU64::new(3).expect("3 is non-zero");
        assert_eq!(u1.target_version_id.get(), 2, "fixture update 0 targets 2");
        assert_eq!(u2.target_version_id, three, "fixture update 1 targets 3");

        for (label, updates) in [
            ("in order", vec![u1.clone(), u2.clone()]),
            ("reversed", vec![u2.clone(), u1.clone()]),
        ] {
            let got = SidecarData::new(None, updates, None, None)
                .highest_announced_update()
                .unwrap_or_else(|| panic!("{label}: two updates give Some"));
            assert_eq!(got.0, three, "{label}: the largest targetVersionId");
            assert_eq!(
                got.1,
                u2.json_document_hash(),
                "{label}: the hash of the update carrying it"
            );
        }

        // A second update for targetVersionId 3 with another patch, so another
        // hash: the later one in `updates` is named.
        let mut v = u2.json.clone();
        v["patch"] = json!([]);
        let u2b = Update::from_json_value(v).expect("the same update with an empty patch parses");
        assert_ne!(
            u2b.json_document_hash(),
            u2.json_document_hash(),
            "a different patch gives a different hash"
        );
        let got = SidecarData::new(None, vec![u1, u2, u2b.clone()], None, None)
            .highest_announced_update()
            .expect("three updates give Some");
        assert_eq!(got, (three, u2b.json_document_hash()));
    }

    /// `update`'s JSON with a `sourceHash`, `targetHash`, `proof` or `patch`
    /// the update parser refuses, one value per member.
    fn malformed_at_apply(update: &Update) -> Vec<Value> {
        [
            ("sourceHash", json!("not a hash=")),
            ("targetHash", json!(7)),
            ("proof", json!({})),
            ("patch", json!([["remove", "/x"]])),
        ]
        .into_iter()
        .map(|(member, malformed)| {
            let mut json = update.json.clone();
            json[member] = malformed;
            Update::from_json_value(json.clone()).expect_err("the parser refuses the member");
            json
        })
        .collect()
    }

    /// An update with a malformed member may already be announced, so it counts
    /// for [`SidecarData::highest_announced_update`] as a well-formed one does,
    /// and the last of a tie is still the one named.
    #[test]
    fn the_highest_announced_update_counts_malformed_entries() {
        let (u1, u2) = two_fixture_updates();
        let three = NonZeroU64::new(3).expect("3 is non-zero");
        for malformed in malformed_at_apply(&u2) {
            let hash = crate::jcs::hash(&malformed).expect("the update hashes");
            for (updates, expected) in [
                (json!([u1.json, malformed]), hash),
                (json!([malformed, u1.json]), hash),
                (json!([u2.json, malformed]), hash),
                (json!([malformed, u2.json]), u2.json_document_hash()),
            ] {
                for (entry, result) in read_as_text_and_value(&json!({ "updates": updates })) {
                    let data = result.expect("a malformed member does not refuse the sidecar");
                    assert_eq!(
                        data.highest_announced_update(),
                        Some((three, expected)),
                        "{entry}: {malformed}"
                    );
                }
            }
        }

        // An entry refused at the match counts too, when its targetVersionId
        // reads: here an integer no double holds sits in the patch. One whose
        // targetVersionId does not read names no version.
        let mut inexact = u2.json.clone();
        inexact["patch"][0]["value"] = json!(9_007_199_254_740_993u64);
        let hash = crate::jcs::hash(&inexact).expect("the entry hashes");
        let unreadable = with_member(&u2, "targetVersionId", json!("9"));
        for updates in [
            json!([u1.json, inexact, unreadable, 1, null, {}]),
            json!([{}, "x", unreadable, inexact, u1.json]),
        ] {
            for (entry, result) in read_as_text_and_value(&json!({ "updates": updates })) {
                let data = result.expect("an entry does not refuse the sidecar");
                assert_eq!(
                    data.highest_announced_update(),
                    Some((three, hash)),
                    "{entry}"
                );
            }
        }
        let none = SidecarData::from_json_value(json!({ "updates": [unreadable, 1] }))
            .expect("an entry does not refuse the sidecar");
        assert_eq!(none.highest_announced_update(), None);

        // `3.0` has the canonical form of `3`, so the entry has the hash of the
        // update announced as `3` and counts for it. It is read as text: under
        // `arbitrary_precision` a value keeps the spelling.
        let spelled = |number: &str| {
            let marked = with_member(&u2, "targetVersionId", json!("@@")).to_string();
            let marked = marked.replace(r#""@@""#, number);
            let text = format!(r#"{{"updates":[{},{marked}]}}"#, u1.json);
            SidecarData::from_json_str(&text).expect("an entry does not refuse the sidecar")
        };
        for number in ["3.0", "3e0", "0.3e1", "30e-1"] {
            let data = spelled(number);
            let hash = u2.json_document_hash();
            assert_eq!(data.updates[1].json_document_hash(), Some(hash), "{number}");
            assert_eq!(
                data.highest_announced_update(),
                Some((three, hash)),
                "{number}"
            );
            // Resolution refuses it all the same.
            let err = data.updates[1].announced(hash).expect_err(number);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{number}: {err:?}");
        }
        // An integer past the range of the strict read counts too.
        let past_i64 = spelled("9223372036854775808");
        assert_eq!(
            past_i64
                .highest_announced_update()
                .map(|(version, _)| version.get()),
            Some(1 << 63)
        );
        // A number that is no version counts for none.
        for number in ["3.5", "-3.0", "0.0", "0.5", "18446744073709551616", "1e300"] {
            assert_eq!(
                spelled(number).highest_announced_update(),
                Some((u1.target_version_id, u1.json_document_hash())),
                "{number}"
            );
        }
    }

    /// `1e400` has no finite double. Under default features it is not JSON to
    /// serde_json and the text is refused. Under `arbitrary_precision` the
    /// entry is kept with no JSON Document Hash: no signal can name it, and
    /// since no announcement can have committed to it, its `targetVersionId`
    /// does not count.
    #[test]
    fn an_update_with_no_hash_is_never_found_nor_counted() {
        let (u1, u2) = two_fixture_updates();
        let marked = with_member(&u2, "x", json!("@@")).to_string();
        let text = format!(
            r#"{{"updates":[{},{}]}}"#,
            u1.json,
            marked.replace(r#""@@""#, "1e400")
        );
        match SidecarData::from_json_str(&text) {
            Err(err) => assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}"),
            Ok(data) => {
                assert_eq!(data.updates.len(), 2);
                assert_eq!(data.updates[1].json_document_hash(), None);
                assert_eq!(data.update_lookup_table.len(), 1);
                assert_eq!(
                    data.highest_announced_update(),
                    Some((u1.target_version_id, u1.json_document_hash()))
                );
                let written = serde_json::to_string(&data).expect("the sidecar serializes");
                assert!(written.to_lowercase().contains("1e"), "{written}");
            }
        }
    }

    /// A sidecar is written back with every update as it was read and in the
    /// same order, a malformed one included.
    #[test]
    fn malformed_updates_are_written_back_verbatim() {
        let (u1, u2) = two_fixture_updates();
        let mut updates = malformed_at_apply(&u2);
        updates.insert(2, u1.json.clone());
        updates.push(u2.json.clone());
        updates.extend([json!(1), json!(null), json!("x"), json!({})]);
        updates.push(with_member(&u2, "targetVersionId", json!(3.0)));
        updates.push(with_member(&u2, "x", json!(9_007_199_254_740_993u64)));
        let sidecar = json!({ "updates": updates });
        for (entry, result) in read_as_text_and_value(&sidecar) {
            let data = result.expect("a malformed member does not refuse the sidecar");
            let written = serde_json::to_value(&data).expect("the sidecar serializes");
            assert_eq!(written, sidecar, "{entry}");
        }
    }

    fn is_well_formed(entry: &UpdateEntry) -> bool {
        matches!(
            entry,
            UpdateEntry::Announceable(AnnouncedUpdate::WellFormed(_))
        )
    }

    /// `update`'s JSON with a value of `member` its text is written with.
    fn with_member(update: &Update, member: &str, value: Value) -> Value {
        let mut json = update.json.clone();
        json[member] = value;
        json
    }

    /// A refused entry that shares its hash with a usable one (`2.0` and `2`
    /// have one canonical form) is not a copy of it: `push_update` adds the
    /// usable update beside it, once.
    #[test]
    fn adding_an_update_ignores_a_refused_entry_of_its_hash() {
        let (u1, _u2) = two_fixture_updates();
        let refused = with_member(&u1, "targetVersionId", json!(2.0));
        let mut sidecar = SidecarData::from_json_value(json!({ "updates": [refused] }))
            .expect("an entry does not refuse the sidecar");
        let hash = u1.json_document_hash();
        assert_eq!(sidecar.updates[0].json_document_hash(), Some(hash));
        assert!(!is_well_formed(&sidecar.update_lookup_table[&hash]));

        sidecar.push_update(u1.clone());
        assert_eq!(sidecar.updates.len(), 2, "the usable update is added");
        assert!(is_well_formed(&sidecar.update_lookup_table[&hash]));
        sidecar.push_update(u1.clone());
        assert_eq!(sidecar.updates.len(), 2, "and is not added twice");
        let written = serde_json::to_value(&sidecar).expect("the sidecar serializes");
        assert_eq!(written["updates"], json!([refused, u1.json]));
    }

    /// Of a well-formed and a malformed update under one hash, the lookup
    /// table holds the well-formed one in either order, and `push_update` adds
    /// a well-formed update next to a malformed one of its hash, once.
    #[test]
    fn a_well_formed_update_wins_over_a_malformed_one_of_its_hash() {
        let (u1, _u2) = two_fixture_updates();
        let hash = u1.json_document_hash();
        let malformed = || {
            UpdateEntry::from(AnnouncedUpdate::Malformed {
                json: u1.json.clone(),
                json_document_hash: hash,
                target_version_id: u1.target_version_id,
            })
        };
        for updates in [
            vec![u1.clone().into(), malformed()],
            vec![malformed(), u1.clone().into()],
        ] {
            let table = build_update_lookup_table(&updates);
            assert_eq!(table.len(), 1);
            assert!(is_well_formed(&table[&hash]), "{updates:?}");
        }

        let mut sidecar = SidecarData::from_parts(None, vec![malformed()], None, None);
        sidecar.push_update(u1.clone());
        assert_eq!(sidecar.updates.len(), 2, "the usable update is added");
        assert!(is_well_formed(&sidecar.update_lookup_table[&hash]));
        sidecar.push_update(u1.clone());
        assert_eq!(sidecar.updates.len(), 2, "and is not added twice");
    }

    /// The emit half of the round-trip (roadmap criterion #5, core half): a
    /// `SidecarData` built in memory serializes to spec wire JSON and re-parses
    /// equal. Updates match by [`Update::json_document_hash`] (they have no `PartialEq`).
    /// Also pins that `targetVersionId` stays an unquoted JSON *number* (D-7a) —
    /// so a future "clean up to typed serialize" refactor cannot silently quote
    /// it — and that no non-wire field ever leaks.
    #[test]
    fn sidecar_serialize_roundtrip() {
        let (update, _) = two_fixture_updates();
        let sc = SidecarData::new(None, vec![update.clone()], None, None);

        let v = serde_json::to_value(&sc).expect("SidecarData serializes");
        let obj = v
            .as_object()
            .expect("serialized SidecarData is a JSON object");

        // Exactly the `updates` wire field is present; no genesis / CAS / SMT
        // (all None), and NEITHER internal field ever emits.
        assert_eq!(v["updates"].as_array().expect("updates array").len(), 1);
        assert!(!obj.contains_key("genesisDocument"));
        assert!(!obj.contains_key("casUpdates"));
        assert!(!obj.contains_key("smtProofs"));
        assert!(!obj.contains_key("update_lookup_table"));
        assert!(!obj.contains_key("initial_document"));

        // Each emitted update equals the Update's stored wire JSON verbatim.
        assert_eq!(v["updates"][0], update.json);

        // targetVersionId number pin (D-7a).
        let u0 = v["updates"][0]
            .as_object()
            .expect("emitted update is an object");
        let tvid = u0
            .get("targetVersionId")
            .expect("fixture update carries targetVersionId");
        assert!(tvid.is_number(), "targetVersionId must stay a JSON number");
        assert!(
            !tvid.is_string(),
            "targetVersionId must NOT be quoted as a string"
        );

        // serialize -> deserialize identity: the update survives by hash and the
        // lookup table is rebuilt on the parse boundary.
        let back = SidecarData::from_json_value(v).expect("emitted wire re-parses");
        assert_eq!(back.updates.len(), 1);
        assert_eq!(
            back.updates[0].json_document_hash(),
            Some(update.json_document_hash())
        );
        assert!(
            back.update_lookup_table
                .contains_key(&update.json_document_hash())
        );
    }

    /// `push_update` preserves an existing `genesisDocument` while appending an
    /// update (the merge invariant), and the merged `SidecarData` emits the
    /// genesis + both updates and re-parses equal. Genesis is a plain `Value`
    /// (compared by `==`); updates compare by [`Update::json_document_hash`].
    #[test]
    fn push_update_preserves_genesis() {
        let (u1, u2) = two_fixture_updates();
        let genesis_value = json!({
            "id": "did:btcr2:_",
            "@context": ["https://www.w3.org/ns/did/v1.1"],
        });

        let mut sc = SidecarData::new(Some(genesis_value.clone()), vec![u1.clone()], None, None);
        sc.push_update(u2.clone());

        // Append kept genesis and produced [u1, u2].
        assert_eq!(sc.updates.len(), 2);
        assert_eq!(sc.genesis_document, Some(genesis_value.clone()));
        assert_eq!(
            sc.updates[0].json_document_hash(),
            Some(u1.json_document_hash())
        );
        assert_eq!(
            sc.updates[1].json_document_hash(),
            Some(u2.json_document_hash())
        );

        // Dedup-on-hash: re-pushing an already-present update is a no-op.
        sc.push_update(u1.clone());
        assert_eq!(
            sc.updates.len(),
            2,
            "push_update must dedup on Update::json_document_hash"
        );

        // Emit carries the genesis and both updates.
        let v = serde_json::to_value(&sc).expect("merged SidecarData serializes");
        assert_eq!(
            v.get("genesisDocument"),
            Some(&genesis_value),
            "genesisDocument must survive the merge and emit unchanged"
        );
        assert_eq!(v["updates"].as_array().expect("updates array").len(), 2);

        // serialize -> deserialize identity through the merged form.
        let back = SidecarData::from_json_value(v).expect("merged wire re-parses");
        assert_eq!(back.updates.len(), 2);
        assert_eq!(back.genesis_document, Some(genesis_value));
        assert!(
            back.update_lookup_table
                .contains_key(&u1.json_document_hash())
        );
        assert!(
            back.update_lookup_table
                .contains_key(&u2.json_document_hash())
        );
    }

    /// DocumentMetadata.version_id round-trips
    /// through serde_json::to_string AND the RFC 8785 canonicalizer as the spec ASCII
    /// string form (`"5"`), NOT as a JSON number (`5`).
    ///
    /// Spec: did-btcr2/src/data-structures.md:405.
    ///
    /// This test pins the contract that the version_id_serde module emits a
    /// JSON string. A regression where the custom serde is replaced with a
    /// default `#[derive(Serialize)]` would emit `5` (number) and silently
    /// break cross-implementation interop.
    #[test]
    fn document_metadata_version_id_round_trips_as_ascii_string() {
        use std::num::NonZeroU64;
        let meta = super::DocumentMetadata {
            version_id: NonZeroU64::new(5).expect("5 is non-zero"),
            confirmations: 0,
            deactivated: false,
            updated: None,
        };
        let json = serde_json::to_string(&meta).expect("serde_json serialize");
        assert!(
            json.contains(r#""versionId":"5""#),
            "expected ASCII string `\"5\"`, got: {json}"
        );
        let jcs = crate::jcs::canonicalize(
            &serde_json::to_value(&meta).expect("DocumentMetadata serializes"),
        )
        .expect("DocumentMetadata canonicalizes");
        assert!(
            jcs.contains(r#""versionId":"5""#),
            "expected ASCII string `\"5\"`, got: {jcs}"
        );

        // Round-trip back to NonZeroU64
        let decoded: super::DocumentMetadata = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.version_id.get(), 5);

        // Negative check: a malformed JSON with version_id as number must fail to deserialize.
        let bad = r#"{"versionId":5,"confirmations":0,"deactivated":false}"#;
        let result: Result<super::DocumentMetadata, _> = serde_json::from_str(bad);
        assert!(
            result.is_err(),
            "expected deserialization failure for numeric versionId, got: {result:?}"
        );
    }

    /// The constructors outside callers use in place of a struct literal:
    /// `DocumentMetadata::new` sets the version and the confirmation count it
    /// is given, leaves `updated` unset and the DID active;
    /// `ResolutionResult::new` keeps the document and metadata it is given
    /// and starts from default resolution metadata.
    #[test]
    fn resolution_constructors_keep_what_they_are_given() {
        use std::num::NonZeroU64;
        let metadata = DocumentMetadata::new(NonZeroU64::MIN, 0);
        assert_eq!(metadata.version_id, NonZeroU64::MIN);
        assert_eq!(metadata.confirmations, 0);
        assert!(!metadata.deactivated);
        assert_eq!(metadata.updated, None);

        let did: Did = "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6"
            .parse()
            .expect("a regtest key-based DID");
        let document = Document::from(
            InitialDocument::from_did(&did, &ResolutionOptions::default())
                .expect("a k1 DID generates its initial document"),
        );
        let mut metadata = DocumentMetadata::new(NonZeroU64::new(3).expect("3 is non-zero"), 2);
        metadata.deactivated = true;
        let result = ResolutionResult::new(document.clone(), metadata);
        assert_eq!(result.resolution_metadata.content_type, None);
        assert_eq!(result.document, document);
        assert_eq!(result.document_metadata.version_id.get(), 3);
        assert_eq!(result.document_metadata.confirmations, 2);
        assert!(result.document_metadata.deactivated);
    }

    /// `confirmations` is REQUIRED in `didDocumentMetadata`, so it is on the
    /// wire even at `0`, and metadata without it does not deserialize.
    ///
    /// Spec: did-btcr2/src/operations/resolve.md:57.
    #[test]
    fn document_metadata_always_carries_confirmations() {
        use std::num::NonZeroU64;
        let json = serde_json::to_string(&DocumentMetadata::new(NonZeroU64::MIN, 0))
            .expect("DocumentMetadata serializes");
        assert!(
            json.contains(r#""confirmations":0"#),
            "a zero count is still serialized, got: {json}"
        );

        let missing: Result<DocumentMetadata, _> =
            serde_json::from_str(r#"{"versionId":"1","deactivated":false}"#);
        let err = missing.expect_err("metadata without confirmations is refused");
        assert!(
            err.to_string().contains("confirmations"),
            "the refusal names the missing member, got: {err}"
        );

        let present: DocumentMetadata =
            serde_json::from_str(r#"{"versionId":"1","confirmations":3,"deactivated":false}"#)
                .expect("metadata with confirmations deserializes");
        assert_eq!(present.confirmations, 3);
        assert_eq!(present.version_id, NonZeroU64::MIN);
    }

    /// A deterministically-generated key-based document exposes its three
    /// default singleton beacons via the read-only public accessors
    /// (`Document::beacons()` + `Beacon::id()`/`beacon_type()`/`address()`)
    /// without any caller reaching into `pub(crate)` internals.
    #[test]
    fn beacons_accessor() {
        use crate::beacon::BeaconType;

        let (did, _vm_id, _initial, document) = source_documents();
        let network = did.components().network();

        // `beacons()` borrows the document — it must not consume or clone it.
        let beacons: Vec<&crate::beacon::Beacon> = document.beacons().collect();
        assert_eq!(
            beacons.len(),
            3,
            "generate_beacons emits exactly the 3 default singletons"
        );

        // The document is still usable after iterating — proving `beacons()`
        // is a borrow, not a move.
        let _still_borrowable = document.beacons().count();

        let suffixes = ["initialP2PKH", "initialP2WPKH", "initialP2TR"];
        for (beacon, suffix) in beacons.iter().zip(suffixes) {
            assert!(
                !beacon.id().as_str().is_empty(),
                "beacon id must be non-empty"
            );
            assert!(
                beacon.id().as_str().ends_with(suffix),
                "beacon id {:?} must end with {suffix}",
                beacon.id()
            );
            // Generated ids are absolute, so both forms are the same text.
            assert_eq!(beacon.id().as_str(), beacon.id().to_string());
            assert_eq!(
                beacon.beacon_type(),
                BeaconType::Singleton,
                "default beacons are Singletons"
            );

            // The address borrowed out re-parses as a valid Bitcoin address
            // for the DID's network (round-trip through its string form).
            let addr_str = beacon.address().to_string();
            assert!(!addr_str.is_empty(), "beacon address renders non-empty");
            let reparsed = addr_str
                .parse::<esploda::bitcoin::Address<_>>()
                .expect("beacon address string is a valid Bitcoin address")
                .require_network(
                    network
                        .bitcoin_network()
                        .expect("DID network maps to a bitcoin network"),
                );
            assert!(
                reparsed.is_ok(),
                "beacon address must be valid for the DID's network: {addr_str}"
            );
        }
    }

    /// The key-based DID of the spec's example Initial DID Document renders
    /// that document: each Singleton Beacon carries, as a `bitcoin:` URI, the
    /// address its service id names (the P2PKH, P2WPKH and P2TR addresses of
    /// the genesis key). The literal is
    /// did-btcr2/src/example-data/initial-did-document.json; the template's
    /// values are listed at did-btcr2/src/operations/resolve.md:105-111.
    #[test]
    fn the_spec_example_key_based_did_renders_the_spec_initial_document() {
        let did: Did = "did:btcr2:k1q5pxw76fzmq5fttej05clqr2wlg97zrj7897783pngqwa4kvunm538sev7lgu"
            .parse()
            .expect("the spec example DID parses");
        let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("the key-based DID renders its initial document");

        let id = did.encode();
        let key = format!("{id}#initialKey");
        let expected = json!({
            "@context": [
                "https://www.w3.org/ns/did/v1.1",
                "https://btcr2.dev/context/v1"
            ],
            "id": id,
            "verificationMethod": [{
                "id": key,
                "type": "Multikey",
                "controller": id,
                "publicKeyMultibase": "zQ3shUNjnRCnXfg4YCXNCwuR2e4qHTgKo1VoCGLWgFNmnKSD3"
            }],
            "authentication": [key],
            "assertionMethod": [key],
            "capabilityInvocation": [key],
            "capabilityDelegation": [key],
            "service": [
                {
                    "id": format!("{id}#initialP2PKH"),
                    "type": "SingletonBeacon",
                    "serviceEndpoint": "bitcoin:mjze5oaFanSDCAnYCRQ1hC8BP8vcZKPTnq"
                },
                {
                    "id": format!("{id}#initialP2WPKH"),
                    "type": "SingletonBeacon",
                    "serviceEndpoint": "bitcoin:tb1qxyw09dm6xkdyv7xtuwnn5pmnw9g320vylmzn40"
                },
                {
                    "id": format!("{id}#initialP2TR"),
                    "type": "SingletonBeacon",
                    "serviceEndpoint": "bitcoin:tb1p0akugyyvzkwm4tfmu58txwrmfkhr8ysx94e6q3hv5488g9xg9l3qts9xuu"
                }
            ]
        });
        assert_eq!(initial.as_ref(), &expected);
    }

    /// The generated key-based Mutinynet document of the key `[byte; 32]`,
    /// with a `SingletonBeacon` service appended for each id in `extra` (on
    /// the document's own P2WPKH address), parsed again.
    fn generated_document_with_services(byte: u8, extra: &[&str]) -> (Did, Document) {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::try_from([byte; 32]).expect("a valid secp256k1 secret key");
        let public_key = secret_key.as_inner().public_key(&secp);
        let did: Did = DidComponents::new(
            DidVersion::One,
            Network::Mutinynet,
            IdType::from(public_key),
        )
        .expect("mutinynet is a valid network")
        .try_into()
        .expect("default version + mutinynet + key id type encode to a valid did");
        let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("key-based DID deterministically generates its initial document");
        let mut json = Document::from(initial).json_data;
        let endpoint = json["service"][1]["serviceEndpoint"].clone();
        let services = json["service"].as_array_mut().expect("service is an array");
        for id in extra {
            services.push(serde_json::json!({
                "id": id, "type": "SingletonBeacon", "serviceEndpoint": endpoint
            }));
        }
        let document =
            Document::from_json_value(json).expect("the extended document is conformant");
        (did, document)
    }

    /// The one beacon of `document` whose declared id is `declared`.
    fn beacon_declared<'d>(document: &'d Document, declared: &str) -> &'d crate::beacon::Beacon {
        let mut found = document.beacons().filter(|b| b.id().as_str() == declared);
        let beacon = found.next().expect("the document declares the id");
        assert!(
            found.next().is_none(),
            "the document declares {declared} once"
        );
        beacon
    }

    /// A `ServiceId` is compared, hashed and printed in the form resolved
    /// against the DID of the document that declared it, and written back in
    /// the form the document declared: `#rel` from one DID's document is not
    /// `#rel` from another's, and `#dup` and `<did>#dup` in one document name
    /// the same service.
    #[test]
    fn service_ids_compare_their_resolved_form() {
        use std::collections::HashSet;

        let (did, document) = generated_document_with_services(7, &["#rel"]);
        let rel = beacon_declared(&document, "#rel");
        assert_eq!(rel.id().as_str(), "#rel");
        assert_eq!(rel.id().to_string(), format!("{}#rel", did.encode()));
        assert_eq!(
            rel.clone().into_json()["id"],
            "#rel",
            "the document is written back with the declared id"
        );

        let (did2, document2) = generated_document_with_services(8, &["#rel"]);
        assert_ne!(did.encode(), did2.encode(), "two keys, two DIDs");
        let rel2 = beacon_declared(&document2, "#rel");
        assert_eq!(rel.id().as_str(), rel2.id().as_str());
        assert_ne!(
            rel.id(),
            rel2.id(),
            "#rel of another DID's document is another service"
        );
        let distinct: HashSet<&crate::beacon::ServiceId> =
            [rel.id(), rel2.id()].into_iter().collect();
        assert_eq!(distinct.len(), 2);

        let full = format!("{}#dup", did.encode());
        let (_, with_both) = generated_document_with_services(7, &["#dup", &full]);
        let relative = beacon_declared(&with_both, "#dup");
        let absolute = beacon_declared(&with_both, &full);
        assert_ne!(relative.id().as_str(), absolute.id().as_str());
        assert_eq!(relative.id(), absolute.id());
        let same: HashSet<&crate::beacon::ServiceId> =
            [relative.id(), absolute.id()].into_iter().collect();
        assert_eq!(same.len(), 1, "equal ids hash alike");

        let urn = "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66";
        let (_, with_urn) = generated_document_with_services(7, &[urn]);
        let (_, with_urn2) = generated_document_with_services(8, &[urn]);
        let urn1 = beacon_declared(&with_urn, urn);
        let urn2 = beacon_declared(&with_urn2, urn);
        assert_eq!(
            urn1.id().to_string(),
            urn,
            "an absolute id resolves to itself"
        );
        assert_eq!(
            urn1.id(),
            urn2.id(),
            "one absolute id names one service in any DID's document"
        );
        let one: HashSet<&crate::beacon::ServiceId> = [urn1.id(), urn2.id()].into_iter().collect();
        assert_eq!(one.len(), 1);
    }

    /// `Document::beacons_with_id` resolves the requested id against the
    /// document's DID before comparing, matches exactly otherwise, and yields
    /// every service declaring the id.
    #[test]
    fn beacons_with_id_resolves_the_request_against_the_document_did() {
        let https = "https://example.com/beacon";
        let (did, document) = generated_document_with_services(7, &["#rel", "#dup", "#dup", https]);
        let (did2, _) = generated_document_with_services(8, &[]);
        let ids = |requested: &str| -> Vec<String> {
            document
                .beacons_with_id(requested)
                .map(|b| b.id().as_str().to_owned())
                .collect()
        };

        let p2wpkh = format!("{}#initialP2WPKH", did.encode());
        assert_eq!(ids("#initialP2WPKH"), [p2wpkh.as_str()]);
        assert_eq!(ids(&p2wpkh), [p2wpkh.as_str()]);
        assert_eq!(ids("#rel"), ["#rel"]);
        assert_eq!(ids(&format!("{}#rel", did.encode())), ["#rel"]);
        assert_eq!(ids(https), [https]);

        for nothing in [
            "initialP2WPKH".to_owned(),
            "#initialp2wpkh".to_owned(),
            format!("{}#initialP2WPKH", did2.encode()),
            format!("{}/{https}", did.encode()),
        ] {
            assert!(
                ids(&nothing).is_empty(),
                "{nothing} names no service of the document"
            );
        }

        assert_eq!(document.beacons_with_id("#dup").count(), 2);
    }

    // ──────────────────────────────────────────────────────────────────────
    // Signed-update construction (Document::construct_signed_update).
    //
    // These cover: the round-trip through apply_update (the keystone), the
    // three pre-sign guards + id-immutability rejection, the Data Integrity
    // Config shape, the proofValue encoding, no-self-mutation, a wrong version
    // failing the resolver dedup, and a pinned deterministic golden vector.
    //
    // Source spec lines are cited inline (e.g. update.md:90) rather than the
    // project's internal requirement ids.
    // ──────────────────────────────────────────────────────────────────────

    use crate::key::SecretKey;
    use crate::update::UPDATE_CONTEXT;
    use secp256k1::Secp256k1;

    /// Fixed secret key for the construction tests. Any fixed valid secp256k1
    /// key works; `[7u8; 32]` is chosen for reproducibility (its public key
    /// derives the source DID below, so the key-match guard's happy path and
    /// the round-trip both have a key that matches the document's method).
    const SOURCE_SECRET_KEY_BYTES: [u8; 32] = [7u8; 32];

    fn source_secret_key() -> SecretKey {
        SecretKey::try_from(SOURCE_SECRET_KEY_BYTES)
            .expect("[7u8; 32] is a valid secp256k1 secret key")
    }

    /// The same key material as [`source_secret_key`] but as the raw
    /// `secp256k1::SecretKey` the Bitcoin beacon-signing path
    /// (`sign_and_finalize_for_test`) expects — that path signs the on-chain
    /// transaction and is deliberately NOT the crate-owned newtype.
    fn source_beacon_secret_key() -> secp256k1::SecretKey {
        secp256k1::SecretKey::from_slice(&SOURCE_SECRET_KEY_BYTES)
            .expect("[7u8; 32] is a valid secp256k1 secret key")
    }

    /// Build a key-based source DID whose single verificationMethod public key
    /// is derived from `SOURCE_SECRET_KEY_BYTES`, then deterministically
    /// generate its initial DID document. Returns the DID, the verification
    /// method id, the `InitialDocument` (the apply_update target), and the
    /// equivalent `Document` (the construct_signed_update receiver). Both wrap
    /// the same JSON and hash identically.
    fn source_documents() -> (Did, String, InitialDocument, Document) {
        let secp = Secp256k1::new();
        let public_key = source_secret_key().as_inner().public_key(&secp);
        let id_type = IdType::from(public_key);
        let did: Did = DidComponents::new(DidVersion::One, Network::Mutinynet, id_type)
            .expect("mutinynet is a valid network")
            .try_into()
            .expect("default version + mutinynet + key id type encode to a valid did");

        let resolution_options = ResolutionOptions::default();
        let initial = InitialDocument::from_did(&did, &resolution_options)
            .expect("key-based DID deterministically generates its initial document");
        let document = Document::from(initial.clone());

        let vm_id = format!("{}#initialKey", did.encode());
        (did, vm_id, initial, document)
    }

    /// A key-based DID on a custom network is a valid DID, but this
    /// implementation knows no Bitcoin network to derive its beacon addresses
    /// on, so generating its initial document is an `INTERNAL_ERROR`, not an
    /// invalid DID or document.
    #[test]
    fn a_key_based_did_without_a_bitcoin_network_is_an_internal_error() {
        let secp = Secp256k1::new();
        let public_key = source_secret_key().as_inner().public_key(&secp);
        let did: Did = DidComponents::new(
            DidVersion::One,
            Network::Custom(12),
            IdType::from(public_key),
        )
        .expect("12 is a custom network")
        .try_into()
        .expect("a key-based DID on a custom network encodes");
        assert_eq!(did.components().network(), Network::Custom(12));

        let result = InitialDocument::from_did(&did, &ResolutionOptions::default());
        let Err(e) = result else {
            panic!("expected a spec error, got {result:?}");
        };
        assert_eq!(e.code(), ErrorCode::InternalError, "{e:?}");
        assert_eq!(
            e.detail(),
            "the DID's network has no Bitcoin network to derive beacon addresses on"
        );
    }

    /// A benign patch that keeps the document conformant and does not touch
    /// `id`: it appends the existing verification-method id to `assertionMethod`
    /// (a list of verification-method ids). It leaves capabilityInvocation and
    /// service as they are, so the patched document still parses.
    fn benign_patch(vm_id: &str) -> Patch {
        serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/assertionMethod/-", "value": vm_id}
        ]))
        .expect("benign patch is a valid RFC 6902 op array")
    }

    /// KEYSTONE: a produced signed update applied to the prior document returns
    /// Ok and the applied document's hash equals the constructed targetHash.
    /// The produced update carries the pinned `@context` on both the update
    /// and its proof, which is what lets `apply_update`'s context check pass.
    ///
    /// Spec: did-btcr2/src/operations/update.md (Construct Signed Update) +
    /// the verify path the resolver runs in apply_update.
    #[test]
    fn construct_signed_update_round_trips() {
        let (_did, vm_id, initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("a valid (patch, version, vm_id, key) must produce a signed update");
        assert_eq!(
            update.as_ref()["@context"],
            serde_json::json!(UPDATE_CONTEXT)
        );
        assert_eq!(
            update.as_ref()["proof"]["@context"],
            serde_json::json!(UPDATE_CONTEXT)
        );

        let mut applied = initial.clone();
        applied
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("the produced update must apply cleanly to the prior document");
        assert_eq!(
            applied.hash().unwrap(),
            update.target_hash,
            "the applied document hash must equal the constructed targetHash"
        );
    }

    /// `Document::deactivate` produces a signed update
    /// whose patch is exactly `[{"op":"add","path":"/deactivated","value":true}]`,
    /// whose proof verifies, and which applies to the source document producing a
    /// target with `deactivated == true`. Mirrors `construct_signed_update_round_trips`.
    ///
    /// Spec: did-btcr2/src/operations/deactivate.md (the deactivate JSON Patch) +
    /// the verify/apply path the resolver runs in apply_update.
    #[test]
    fn deactivate_update_round_trip() {
        let (_did, vm_id, initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .deactivate(&vm_id, source_secret_key(), version)
            .expect("a valid (vm_id, key, version) must produce a signed deactivate update");

        // The patch is exactly the one-op add /deactivated true.
        let expected_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/deactivated", "value": true}
        ]))
        .expect("the expected deactivate patch is valid RFC-6902");
        assert_eq!(
            update.patch, expected_patch,
            "deactivate must carry the one-op add /deactivated true patch"
        );

        // Round-trip: applying the produced update yields a deactivated target
        // whose hash matches the constructed targetHash.
        let mut applied = initial.clone();
        applied
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("the produced deactivate update must apply cleanly to the prior document");
        assert!(
            applied.fields.deactivated,
            "applying the deactivate update must set deactivated == true"
        );
        assert_eq!(
            applied.hash().unwrap(),
            update.target_hash,
            "the applied document hash must equal the constructed targetHash"
        );
    }

    /// Criterion 3a (deactivate-path twin of `construct_rejects_deactivated_document`):
    /// calling `Document::deactivate` on an already-deactivated document returns
    /// `ErrorCode::InvalidDidUpdate` whose message mentions "deactivated" BEFORE
    /// any signing — the construct-time Guard 0 is inherited for free (the
    /// typed error originates at construct time, not the resolver).
    ///
    /// Spec: did-btcr2/src/operations/deactivate.md.
    #[test]
    fn deactivate_then_construct_rejected() {
        let (did, vm_id, _initial, _document) = source_documents();
        let mut json = document_json(&did, &vm_id);
        json.as_object_mut()
            .expect("document_json builds an object")
            .insert("deactivated".to_string(), serde_json::json!(true));
        let document =
            Document::from_json_value(json).expect("a deactivated document is still conformant");

        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let err = document
            .deactivate(&vm_id, source_secret_key(), version)
            .expect_err("a deactivated document must not produce a deactivate update");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("deactivated"),
                    "expected a deactivated-document message, got: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    // ──────────────────────────────────────────────────────────────────────
    // Round-trip + integration tests.
    //
    // These prove the announce primitive feeds the resolver's signal
    // extraction end-to-end, and that a create -> update -> deactivate ->
    // re-resolve flow terminates with deactivated == true.
    // ──────────────────────────────────────────────────────────────────────

    /// Test bridge: turn a [`SignedBeaconTx`] into an
    /// `esploda::esplora::Transaction` with a synthetic `Status::Confirmed`.
    ///
    /// The resolver reads the LAST output's `script_pubkey`, the `status`, the
    /// `txid`, and each input's prevout script, so only those carry real data.
    /// Each input's prevout comes from `prevouts`, the list the transaction was
    /// built from; every one of them is a `beacon` output, so the bridged
    /// transaction spends from `beacon` as an Esplora history of it would show.
    /// The esplora `value`/`fee`
    /// fields are BTC `Decimal` in memory but sats-on-the-wire (serde adapters
    /// convert at the JSON boundary), so we build the whole struct via JSON and
    /// `serde_json::from_value` rather than stuffing sats into a Decimal field
    fn bridge_to_esplora(
        signed: &crate::beacon::SignedBeaconTx,
        beacon: &Address,
        prevouts: &[crate::beacon::Prevout],
        block_height: u32,
        block_time: i64,
    ) -> esploda::esplora::Transaction {
        let tx = signed.as_tx();
        let txid = tx.txid();
        let vin: Vec<serde_json::Value> = tx
            .input
            .iter()
            .map(|input| {
                let prevout = prevouts
                    .iter()
                    .find(|p| p.outpoint == input.previous_output)
                    .expect("every input spends one of the prevouts it was built from");
                serde_json::json!({
                    "txid": input.previous_output.txid.to_string(),
                    "vout": input.previous_output.vout,
                    "is_coinbase": false,
                    "scriptsig": "",
                    "sequence": input.sequence.0,
                    "prevout": {
                        "scriptpubkey": prevout.script_pubkey.to_hex_string(),
                        "value": prevout.value,
                    },
                })
            })
            .collect();
        let vout: Vec<serde_json::Value> = tx
            .output
            .iter()
            .map(|o| {
                serde_json::json!({
                    "scriptpubkey": o.script_pubkey.to_hex_string(),
                    "value": o.value,
                })
            })
            .collect();
        let json = serde_json::json!({
            "txid": txid.to_string(),
            "version": tx.version,
            "locktime": 0,
            "vin": vin,
            "vout": vout,
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": block_height,
                // A synthetic, structurally-valid block hash (all-zero is a valid
                // 32-byte BlockHash for the resolver, which never inspects it).
                "block_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "block_time": block_time,
            },
        });
        let bridged: esploda::esplora::Transaction = serde_json::from_value(json)
            .expect("the bridged esplora transaction JSON deserializes");
        assert!(
            crate::beacon::spends_from(&bridged, beacon),
            "bridge_to_esplora: the announcement does not spend from {beacon}"
        );
        bridged
    }

    /// The first default beacon (in `generate_beacons` order) whose descriptor
    /// matches `pred`, returned as a `(beacon_address, prevout)` pair. The
    /// prevout is funded at `value` sats from a synthetic outpoint and locked to
    /// the beacon's own scriptPubKey — for a key-based DID the beacon address
    /// derives from the DID key, so the DID secret key spends it.
    fn beacon_prevout(
        initial: &InitialDocument,
        pred: impl Fn(&Address) -> bool,
        value: u64,
    ) -> (Address, crate::beacon::Prevout) {
        use esploda::bitcoin::{OutPoint, Txid, hashes::Hash};
        let beacon = initial
            .fields
            .service
            .iter()
            .find(|b| pred(&b.descriptor))
            .expect("a default beacon of the requested address type exists");
        let address = beacon.descriptor.clone();
        let script_pubkey = address.script_pubkey();
        let prevout = crate::beacon::Prevout {
            // A synthetic funding outpoint; the sans-I/O signer does not check it
            // exists on-chain (UTXO existence is the caller's I/O concern).
            outpoint: OutPoint {
                txid: Txid::all_zeros(),
                vout: 0,
            },
            value,
            script_pubkey,
        };
        (address, prevout)
    }

    /// Criterion 2: a produced beacon transaction round-trips through the
    /// resolver. We build a signed update, announce it as a Singleton-beacon tx,
    /// bridge that tx to a confirmed `esplora::Transaction`, feed it through the
    /// public resolver FSM, and assert the resolver applies the update (resolving
    /// to the UPDATED document, not the genesis one).
    ///
    /// SELF-REFERENTIAL INTEROP CAVEAT: both the produced OP_RETURN push and the
    /// sidecar `update_lookup_table` key derive from the SAME `Update::json_document_hash`,
    /// so this proves INTERNAL consistency of the JSON-Document-Hash plumbing —
    /// it does NOT exercise any foreign/external test vector and therefore does
    /// NOT prove cross-implementation interop of the "JSON Document Hash"
    /// definition.
    #[test]
    fn announce_round_trip() {
        use crate::resolver::{Resolver, ResolverState};
        use std::collections::HashMap;

        let (did, vm_id, initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        // Build a real signed update against the genesis document.
        let patch = benign_patch(&vm_id);
        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("a valid signed update is produced against the genesis document");

        // Announce it from the P2WPKH default beacon (its key is the DID key).
        let (beacon_address, prevout) =
            beacon_prevout(&initial, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
        let unsigned = update
            .build_unsigned(
                &beacon_address,
                std::slice::from_ref(&prevout),
                1_000,
                &beacon_address,
            )
            .expect("build_unsigned");
        let signed =
            crate::test_signing::sign_and_finalize_for_test(&unsigned, &source_beacon_secret_key())
                .expect("sign produces a signed beacon tx");

        // The OP_RETURN signal bytes equal the update hash (the sidecar key).
        let bridged = bridge_to_esplora(
            &signed,
            &beacon_address,
            std::slice::from_ref(&prevout),
            100,
            1_700_000_000,
        );

        // Sidecar holds the update; its lookup table is keyed by update.json_document_hash().
        let sidecar = SidecarData::new(None, vec![update.clone()], None, None);
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            esplora_url: Some("http://esplora.test/api".into()),
            chain_tip_height: Some(1_000),
            ..Default::default()
        };
        let resolver =
            Resolver::new(initial.clone(), resolution_options).expect("the options are valid");

        // Drive the FSM: Init -> feed the bridged tx as the history of the
        // P2WPKH beacon it spends from -> resolve.
        let ResolverState::Requests(next_state, requests) = resolver
            .resolve()
            .expect("Init step yields beacon requests")
        else {
            panic!("expected Requests from Init step");
        };
        assert!(
            !requests.is_empty(),
            "the Init step requests the genesis beacons"
        );
        let transactions = HashMap::from([(beacon_address.to_string(), vec![bridged])]);
        let fsm = next_state.process_responses(transactions);

        // The resolver may need additional empty-signal steps to terminate.
        let mut state = fsm
            .resolve()
            .expect("processing the beacon signal resolves a step");
        let result = loop {
            match state {
                ResolverState::Resolved(result) => break result,
                ResolverState::Requests(next, _requests) => {
                    state = next
                        .process_responses(HashMap::new())
                        .resolve()
                        .expect("empty-signal step resolves");
                }
                ResolverState::ContentRequests(next, _hashes) => {
                    state = next
                        .process_content(HashMap::new())
                        .resolve()
                        .expect("the sidecar holds every update this test announces");
                }
                ResolverState::BlockRequests(..) => {
                    panic!("unexpected block request: no update in this test carries proof.expires")
                }
            }
        };

        // The update was applied: the resolved document is the UPDATED one
        // (version 2), not the genesis (version 1). (Resolving to the genesis
        // doc is the warning sign.)
        assert_eq!(result.document.fields.id.encode(), did.encode());
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            2,
            "the produced beacon tx must drive the resolver to the updated document"
        );
    }

    /// True DUPLICATE beacon signals (already-applied updates announced twice)
    /// must NOT raise a false LATE_PUBLISHING — the resolver must still resolve
    /// to the latest updated document. Regression for the spurious DOCUMENT-hash
    /// push in the duplicate-update branch (resolver step 10.1): pushing the
    /// contemporary document hash before `confirm_duplicate` grows the update-hash
    /// history out from under `confirm_duplicate`, which indexes it at
    /// `[targetVersionId - 2]`. A duplicate of an EARLIER version shifts a later
    /// version's index onto the spurious document hash, so the later duplicate's
    /// in-range comparison mismatches and raises a false late-publishing.
    ///
    /// Drive: two real updates (v2 then v3), each announced and delivered on the
    /// beacon TWICE in a single batch. With the bug, the v2 duplicate's spurious
    /// push displaces the v3 entry so the v3 duplicate reads a document hash and
    /// errors; without it, both duplicates confirm-as-duplicate and resolution
    /// reaches version 3.
    #[test]
    fn duplicate_signals_do_not_raise_false_late_publishing() {
        use crate::resolver::{Resolver, ResolverState};
        use std::collections::HashMap;

        let (did, vm_id, genesis, genesis_doc) = source_documents();

        // Update #1 (v2) against the genesis document.
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update1 = genesis_doc
            .construct_signed_update(benign_patch(&vm_id), v2, &vm_id, source_secret_key())
            .expect("update #1 constructs against the genesis document");

        // Apply #1 to get the contemporary document for update #2.
        let mut after_update1 = genesis.clone();
        after_update1
            .apply_update(&update1, &AnnouncingBlock::fixed())
            .expect("update #1 applies to the genesis document");
        let doc_after_update1 = Document::from(after_update1);

        // Update #2 (v3) against the post-update-1 document (another benign patch).
        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let update2 = doc_after_update1
            .construct_signed_update(benign_patch(&vm_id), v3, &vm_id, source_secret_key())
            .expect("update #2 constructs against the post-update-1 document");

        // Announce both from the P2WPKH default beacon and bridge each twice
        // (the duplicate confirmation carries the identical update / signal hash).
        let (beacon_address, prevout1) =
            beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
        let unsigned1 = update1
            .build_unsigned(
                &beacon_address,
                std::slice::from_ref(&prevout1),
                1_000,
                &beacon_address,
            )
            .expect("build_unsigned update #1");
        let signed1 = crate::test_signing::sign_and_finalize_for_test(
            &unsigned1,
            &source_beacon_secret_key(),
        )
        .expect("announce update #1");
        let (_addr2, prevout2) =
            beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
        let unsigned2 = update2
            .build_unsigned(
                &beacon_address,
                std::slice::from_ref(&prevout2),
                1_000,
                &beacon_address,
            )
            .expect("build_unsigned update #2");
        let signed2 = crate::test_signing::sign_and_finalize_for_test(
            &unsigned2,
            &source_beacon_secret_key(),
        )
        .expect("announce update #2");
        let b1 = bridge_to_esplora(
            &signed1,
            &beacon_address,
            std::slice::from_ref(&prevout1),
            100,
            1_700_000_000,
        );
        let b1_dup = bridge_to_esplora(
            &signed1,
            &beacon_address,
            std::slice::from_ref(&prevout1),
            100,
            1_700_000_000,
        );
        let b2 = bridge_to_esplora(
            &signed2,
            &beacon_address,
            std::slice::from_ref(&prevout2),
            101,
            1_700_000_100,
        );
        let b2_dup = bridge_to_esplora(
            &signed2,
            &beacon_address,
            std::slice::from_ref(&prevout2),
            101,
            1_700_000_100,
        );

        let sidecar = SidecarData::new(None, vec![update1.clone(), update2.clone()], None, None);
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            esplora_url: Some("http://esplora.test/api".into()),
            chain_tip_height: Some(1_000),
            ..Default::default()
        };
        let resolver =
            Resolver::new(genesis.clone(), resolution_options).expect("the options are valid");

        let ResolverState::Requests(next_state, requests) = resolver
            .resolve()
            .expect("Init step yields beacon requests")
        else {
            panic!("expected Requests from Init step");
        };
        // Each update arrives TWICE on the P2WPKH beacon it spends from: the
        // dups must not trip a false late-publishing.
        assert!(
            !requests.is_empty(),
            "the Init step requests the genesis beacons"
        );
        let transactions =
            HashMap::from([(beacon_address.to_string(), vec![b1, b1_dup, b2, b2_dup])]);
        let fsm = next_state.process_responses(transactions);

        let mut state = fsm.resolve().expect(
            "processing the duplicate beacon signals resolves a step without late-publishing",
        );
        let result = loop {
            match state {
                ResolverState::Resolved(result) => break result,
                ResolverState::Requests(next, _requests) => {
                    state = next
                        .process_responses(HashMap::new())
                        .resolve()
                        .expect("empty-signal step resolves without a false late-publishing");
                }
                ResolverState::ContentRequests(next, _hashes) => {
                    state = next
                        .process_content(HashMap::new())
                        .resolve()
                        .expect("the sidecar holds every update this test announces");
                }
                ResolverState::BlockRequests(..) => {
                    panic!("unexpected block request: no update in this test carries proof.expires")
                }
            }
        };

        // The duplicate signals did not derail resolution: it reached version 3.
        assert_eq!(result.document.fields.id.encode(), did.encode());
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            3,
            "duplicate beacon signals must not derail resolution to a false LATE_PUBLISHING"
        );
    }

    /// Criterion 4: create a key-based DID, apply one update and then a
    /// deactivate update, and re-resolve — the terminal state has
    /// `deactivated == true` and `version_id == 3` (genesis 1 -> update 2 ->
    /// deactivate 3), with the FSM short-circuiting on deactivation (
    /// no signal past the deactivation mutates the document).
    #[test]
    fn create_update_deactivate_reresolve() {
        use crate::resolver::{Resolver, ResolverState};
        use std::collections::HashMap;

        // Create: key-based DID -> deterministic genesis document.
        let (_did, vm_id, genesis, genesis_doc) = source_documents();

        // Update #1: a benign patch targeting version 2, constructed against the
        // genesis document (so source_hash == genesis.hash()).
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update1 = genesis_doc
            .construct_signed_update(benign_patch(&vm_id), v2, &vm_id, source_secret_key())
            .expect("update #1 constructs against the genesis document");

        // Apply update #1 to obtain the contemporary document for update #2.
        let mut after_update1 = genesis.clone();
        after_update1
            .apply_update(&update1, &AnnouncingBlock::fixed())
            .expect("update #1 applies to the genesis document");
        let doc_after_update1 = Document::from(after_update1);

        // Deactivate update: targets version 3, constructed against the
        // post-update-1 document (so source_hash == doc_after_update1.hash()).
        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let deactivate = doc_after_update1
            .deactivate(&vm_id, source_secret_key(), v3)
            .expect("the deactivate update constructs against the post-update-1 document");

        // Announce both updates from the P2WPKH default beacon and bridge each to
        // a confirmed esplora tx.
        let (beacon_address, prevout1) =
            beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
        let unsigned1 = update1
            .build_unsigned(
                &beacon_address,
                std::slice::from_ref(&prevout1),
                1_000,
                &beacon_address,
            )
            .expect("build_unsigned update #1");
        let signed1 = crate::test_signing::sign_and_finalize_for_test(
            &unsigned1,
            &source_beacon_secret_key(),
        )
        .expect("announce update #1");
        let (_addr2, prevout2) =
            beacon_prevout(&genesis, |a| a.script_pubkey().is_v0_p2wpkh(), 10_000);
        let unsigned2 = deactivate
            .build_unsigned(
                &beacon_address,
                std::slice::from_ref(&prevout2),
                1_000,
                &beacon_address,
            )
            .expect("build_unsigned the deactivate update");
        let signed2 = crate::test_signing::sign_and_finalize_for_test(
            &unsigned2,
            &source_beacon_secret_key(),
        )
        .expect("announce the deactivate update");
        let bridged1 = bridge_to_esplora(
            &signed1,
            &beacon_address,
            std::slice::from_ref(&prevout1),
            100,
            1_700_000_000,
        );
        let bridged2 = bridge_to_esplora(
            &signed2,
            &beacon_address,
            std::slice::from_ref(&prevout2),
            101,
            1_700_000_100,
        );

        // Sidecar carries both updates (keyed by hash()); re-resolve from genesis.
        let sidecar = SidecarData::new(None, vec![update1.clone(), deactivate.clone()], None, None);
        let resolution_options = ResolutionOptions {
            sidecar_data: Some(sidecar),
            esplora_url: Some("http://esplora.test/api".into()),
            chain_tip_height: Some(1_000),
            ..Default::default()
        };
        let resolver =
            Resolver::new(genesis.clone(), resolution_options).expect("the options are valid");

        let ResolverState::Requests(next_state, requests) = resolver
            .resolve()
            .expect("Init step yields beacon requests")
        else {
            panic!("expected Requests from Init step");
        };
        assert!(
            !requests.is_empty(),
            "the Init step requests the genesis beacons"
        );
        let transactions = HashMap::from([(beacon_address.to_string(), vec![bridged1, bridged2])]);
        let fsm = next_state.process_responses(transactions);

        let mut state = fsm
            .resolve()
            .expect("processing the beacon signals resolves a step");
        let result = loop {
            match state {
                ResolverState::Resolved(result) => break result,
                ResolverState::Requests(next, _requests) => {
                    state = next
                        .process_responses(HashMap::new())
                        .resolve()
                        .expect("empty-signal step resolves");
                }
                ResolverState::ContentRequests(next, _hashes) => {
                    state = next
                        .process_content(HashMap::new())
                        .resolve()
                        .expect("the sidecar holds every update this test announces");
                }
                ResolverState::BlockRequests(..) => {
                    panic!("unexpected block request: no update in this test carries proof.expires")
                }
            }
        };

        // Terminal state: deactivated, version 3 (1 -> 2 -> 3), FSM short-circuit
        // (no signal past the deactivation mutates the document).
        assert!(
            result.document_metadata.deactivated,
            "the re-resolved document must be deactivated"
        );
        assert_eq!(
            u64::from(result.document_metadata.version_id),
            3,
            "genesis 1 -> update 2 -> deactivate 3"
        );
        assert!(
            result.document.fields.deactivated,
            "the resolved document itself carries deactivated == true"
        );
    }

    /// update.md — a vm_id that no capabilityInvocation entry identifies (and
    /// that names no verification method at all) is rejected before any
    /// signing.
    #[test]
    fn update_rejects_unknown_vm() {
        let (did, _vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&format!("{}#initialKey", did.encode()));
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let unknown = format!("{}#does-not-exist", did.encode());
        let err = document
            .construct_signed_update(patch, version, &unknown, source_secret_key())
            .expect_err("an unknown verificationMethod id must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    }

    /// update.md — an `INVALID_DID_UPDATE` error MUST be raised if the JSON
    /// Patch fails to apply. RFC 6902 evaluates operations in order and a
    /// failed `test` operation fails the whole patch; a `remove` of a missing
    /// path fails the same way. Neither produces an update.
    #[test]
    fn construct_signed_update_rejects_failing_patch() {
        let (_did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let failing_test: Patch = serde_json::from_value(serde_json::json!([
            {"op": "test", "path": "/id", "value": "did:btcr2:not-this-document"},
            {"op": "add", "path": "/service/-", "value": {
                "id": "#extra", "type": "SingletonBeacon",
                "serviceEndpoint": "bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
            }}
        ]))
        .expect("a failing `test` op is a well-formed RFC 6902 patch");
        let err = document
            .construct_signed_update(failing_test, version, &vm_id, source_secret_key())
            .expect_err("a patch whose `test` op fails must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("JSON Patch"),
            "got {err:?}"
        );

        let missing_path: Patch = serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/service/99"}
        ]))
        .expect("a remove of a missing path is a well-formed RFC 6902 patch");
        let err = document
            .construct_signed_update(missing_path, version, &vm_id, source_secret_key())
            .expect_err("a patch that removes a missing path must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("JSON Patch"),
            "got {err:?}"
        );
    }

    /// resolve.md:262 — apply_update MUST reject an update whose proof
    /// verificationMethod is NOT a member of the document's capabilityInvocation
    /// set (an update signed by a key the document never authorized to invoke its
    /// root capability). The same membership rule the construction side enforces
    /// is enforced on the resolve path via a shared helper, mapped to the
    /// spec-literal INVALID_DID_UPDATE (`ErrorCode::InvalidDidUpdate`).
    #[test]
    fn apply_update_rejects_vm_not_in_capability_invocation() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        // A valid signed update against the conformant genesis document (its
        // capabilityInvocation DOES contain vm_id, so construction succeeds).
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("a valid signed update is produced");

        // Build the apply target: same id and same verificationMethod (so the
        // proof's VM resolves to a public key and the signature still verifies),
        // but capabilityInvocation references a DIFFERENT method id — so the
        // proof's VM is NOT an authorized invoker.
        let secp = Secp256k1::new();
        let other_key = SecretKey::generate().as_inner().public_key(&secp);
        let other_vm_id = format!("{}#otherKey", did.encode());
        let mut json = document_json(&did, &vm_id);
        json["verificationMethod"]
            .as_array_mut()
            .expect("verificationMethod is an array")
            .push(serde_json::json!({
                "id": other_vm_id,
                "type": "Multikey",
                "controller": did.encode(),
                "publicKeyMultibase": other_key.to_multikey(),
            }));
        json["capabilityInvocation"] = serde_json::json!([other_vm_id]);
        json["capabilityDelegation"] = serde_json::json!([other_vm_id]);

        let mut target = InitialDocument::from_json_value(json)
            .expect("the apply target is a conformant document");
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("a proof VM absent from capabilityInvocation must be rejected on apply");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("capabilityInvocation"),
                    "rejection must be the capabilityInvocation-membership check, not an \
                 incidental hash/parse failure; got: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// Signs an update over `patch` with the genesis key, bypassing the
    /// construction primitive (which refuses an id-changing patch), so the
    /// resolve-path checks can be exercised against it. The caller supplies
    /// `target_hash` because a re-identified document may not parse.
    fn sign_update_by_hand(
        initial: &InitialDocument,
        vm_id: &str,
        patch: &Patch,
        target_hash: Sha256Hash,
    ) -> Update {
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let unsigned =
            UnsecuredUpdate::construct(patch, initial.hash().unwrap(), target_hash, version);

        let capability = derive_root_capability(initial.fields.id.clone());
        let inner = ProofInner {
            id: None,
            proof_type: ProofType::DataIntegrityProof,
            proof_purpose: ProofPurpose::CapabilityInvocation,
            verification_method: vm_id.to_string(),
            cryptosuite: CryptoSuiteName::Jcs,
            created: None,
            expires: None,
            domain: None,
            challenge: None,
            previous_proof: None,
            nonce: None,
            context: vec![],
            capability,
            capability_action: "Write".to_string(),
            invocation_target: None,
        };
        let proof = CryptoSuite
            .create_proof(&unsigned, inner, &source_secret_key())
            .expect("the hand-built update signs");
        let mut signed_json = unsigned.as_ref().clone();
        if let Value::Object(map) = &mut signed_json {
            map.insert(
                "proof".to_string(),
                serde_json::to_value(&proof).expect("proof serializes"),
            );
        }
        Update::from_json_value(signed_json).expect("the hand-signed update parses")
    }

    /// The detail of an `INVALID_DID_UPDATE` error, failing on any other code.
    fn invalid_did_update_detail(err: Btcr2Error) -> String {
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        err.detail().to_string()
    }

    /// resolve.md:238 — apply_update MUST reject an update whose patch changes the
    /// document `id` (a post-patch `id != did`): a patch cannot re-point the
    /// document identity. Mapped to the spec-literal INVALID_DID_UPDATE
    /// (`ErrorCode::InvalidDidUpdate`).
    ///
    /// The update is signed by hand against the genesis VM; its targetHash is
    /// the hash of the re-identified document, so the id check is the gate. A
    /// rejected update leaves the document untouched.
    #[test]
    fn apply_update_rejects_post_patch_id_change() {
        let (did, vm_id, initial, _document) = source_documents();

        // A DIFFERENT, valid key-based DID string to re-point `id` at.
        let secp = Secp256k1::new();
        let other_public_key = SecretKey::try_from([5u8; 32])
            .expect("[5u8; 32] is a valid secp256k1 secret key")
            .as_inner()
            .public_key(&secp);
        let other_did: Did = DidComponents::new(
            DidVersion::One,
            Network::Mutinynet,
            IdType::from(other_public_key),
        )
        .expect("mutinynet is a valid network")
        .try_into()
        .expect("a second key-based did encodes");
        assert_ne!(other_did.encode(), did.encode());

        // An id-changing patch (replaces the document id). The vm/controller ids
        // are left referencing the ORIGINAL did so the document still parses.
        let id_change_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "/id", "value": other_did.encode()}
        ]))
        .expect("id-change patch is a valid RFC 6902 op array");

        let mut target_value = initial.as_ref().clone();
        json_patch::patch(&mut target_value, &id_change_patch)
            .expect("the id-change patch applies to the genesis json");
        let target_hash = Document::from_json_value(target_value)
            .expect("the re-identified document still parses as conformant")
            .hash()
            .unwrap();
        let update = sign_update_by_hand(&initial, &vm_id, &id_change_patch, target_hash);

        let mut target = initial.clone();
        let before = target.hash().unwrap();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("a patch that changes the document id must be rejected on apply");
        let detail = invalid_did_update_detail(err);
        assert!(
            detail.contains("may not change the DID document id"),
            "unexpected detail: {detail}"
        );
        assert_eq!(
            target.hash().unwrap(),
            before,
            "a rejected update must not mutate"
        );
    }

    /// resolve.md:238 — an id rewritten to a DID-Core-valid but non-bech32
    /// did:btcr2 string is reported as the id change it is, not as an encoding
    /// error from parsing the new id.
    #[test]
    fn apply_update_reports_an_id_change_to_a_non_btcr2_id_as_an_id_change() {
        let (_did, vm_id, initial, _document) = source_documents();
        let id_change_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "/id", "value": "did:btcr2:k1qexample"}
        ]))
        .expect("id-change patch is a valid RFC 6902 op array");

        // The re-identified document does not parse, so there is no real target
        // hash; the id check runs before the target-hash check, so any hash will do.
        let update =
            sign_update_by_hand(&initial, &vm_id, &id_change_patch, initial.hash().unwrap());

        let mut target = initial.clone();
        let before = target.hash().unwrap();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("a patch that changes the document id must be rejected on apply");
        let detail = invalid_did_update_detail(err);
        assert!(
            detail.contains("may not change the DID document id"),
            "unexpected detail: {detail}"
        );
        assert!(!detail.contains("Bech32"), "unexpected detail: {detail}");
        assert!(
            !detail.contains("non-conformant"),
            "unexpected detail: {detail}"
        );
        assert_eq!(
            target.hash().unwrap(),
            before,
            "a rejected update must not mutate"
        );
    }

    /// update.md:90 — a vm_id present in verificationMethod but absent from
    /// capabilityInvocation is rejected before signing.
    #[test]
    fn update_rejects_vm_not_in_capability_invocation() {
        let (did, vm_id, _initial, _document) = source_documents();

        // Build a document whose method id is in verificationMethod but NOT in
        // capabilityInvocation (capabilityInvocation references a different,
        // still-present method id so the document stays conformant). The patch
        // and key are valid for `vm_id`; only the capabilityInvocation
        // membership fails.
        let secp = Secp256k1::new();
        let other_key = SecretKey::generate().as_inner().public_key(&secp);
        let other_vm_id = format!("{}#otherKey", did.encode());

        let mut json = document_json(&did, &vm_id);
        json["verificationMethod"]
            .as_array_mut()
            .expect("verificationMethod is an array")
            .push(serde_json::json!({
                "id": other_vm_id,
                "type": "Multikey",
                "controller": did.encode(),
                "publicKeyMultibase": other_key.to_multikey(),
            }));
        // capabilityInvocation references only the OTHER method id.
        json["capabilityInvocation"] = serde_json::json!([other_vm_id]);

        let document = Document::from_json_value(json).expect("document is conformant");
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("a vm_id absent from capabilityInvocation must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    }

    /// A verification method object carrying a freshly generated key, for
    /// embedding in a relationship array under `id`.
    fn embedded_method_json(did: &Did, id: &str) -> Value {
        let secp = Secp256k1::new();
        let key = SecretKey::generate().as_inner().public_key(&secp);
        serde_json::json!({
            "id": id,
            "type": "Multikey",
            "controller": did.encode(),
            "publicKeyMultibase": key.to_multikey(),
        })
    }

    /// The signing key's verification method object (the key
    /// `source_secret_key` derives), for embedding in `capabilityInvocation`
    /// so an update can be verified with no `verificationMethod` entry at all.
    fn embedded_source_method_json(did: &Did, id: &str) -> Value {
        let secp = Secp256k1::new();
        let key = source_secret_key().as_inner().public_key(&secp);
        serde_json::json!({
            "id": id,
            "type": "Multikey",
            "controller": did.encode(),
            "publicKeyMultibase": key.to_multikey(),
        })
    }

    const RELATIONSHIP_FIELDS: [&str; 4] = [
        "authentication",
        "assertionMethod",
        "capabilityInvocation",
        "capabilityDelegation",
    ];

    /// DID Core 1.1 §5.3.1 / data-structures.md: every relationship array
    /// accepts a mix of references and embedded verification method objects,
    /// and the parsed entries keep their shape and the embedded object's id.
    #[test]
    fn relationship_arrays_accept_embedded_objects() {
        let (did, vm_id, _initial, _document) = source_documents();
        let embedded_id = format!("{}#embedded", did.encode());
        let mut json = document_json(&did, &vm_id);
        for field in RELATIONSHIP_FIELDS {
            json[field] = serde_json::json!([vm_id, embedded_method_json(&did, &embedded_id)]);
        }

        let parsed = InitialDocument::from_json_value(json)
            .expect("a document with embedded relationship entries parses");
        let arrays: [&[VerificationRelationship]; 4] = [
            &parsed.fields.authentication,
            &parsed.fields.assertion_method,
            &parsed.fields.capability_invocation,
            &parsed.fields.capability_delegation,
        ];
        for (field, entries) in RELATIONSHIP_FIELDS.iter().zip(arrays) {
            assert_eq!(entries.len(), 2, "{field}");
            assert!(
                matches!(entries[0], VerificationRelationship::Reference(_)),
                "{field}[0]"
            );
            match &entries[1] {
                VerificationRelationship::Embedded(method) => {
                    assert_eq!(method.id.0, embedded_id, "{field}[1]");
                }
                other => panic!("{field}[1]: expected Embedded, got {other:?}"),
            }
        }
    }

    /// A relationship entry that is neither a string nor an object is a typed
    /// JSON error naming the field (no panic on odd JSON), checked on two of
    /// the four relationship arrays.
    #[test]
    fn relationship_entry_rejects_non_string_non_object() {
        let (did, vm_id, _initial, _document) = source_documents();

        let mut json = document_json(&did, &vm_id);
        json["authentication"] = serde_json::json!([42]);
        let err = InitialDocument::from_json_value(json)
            .expect_err("a numeric relationship entry must be rejected");
        match document_cause(&err) {
            json_tools::JsonError::UnexpectedJsonType(
                field,
                json_tools::ExpectedType::StringOrObject,
            ) => assert_eq!(field, "authentication"),
            other => panic!("expected UnexpectedJsonType(_, StringOrObject), got {other:?}"),
        }

        let mut json = document_json(&did, &vm_id);
        json["capabilityInvocation"] = serde_json::json!([true]);
        let err = InitialDocument::from_json_value(json)
            .expect_err("a boolean relationship entry must be rejected");
        match document_cause(&err) {
            json_tools::JsonError::UnexpectedJsonType(
                field,
                json_tools::ExpectedType::StringOrObject,
            ) => assert_eq!(field, "capabilityInvocation"),
            other => panic!("expected UnexpectedJsonType(_, StringOrObject), got {other:?}"),
        }
    }

    /// resolve.md "Check update.proof": an embedded capabilityInvocation object
    /// whose `id` equals the proof's verificationMethod identifies it, and
    /// `publicKeyMultibase` is read from the object — no `verificationMethod`
    /// entry is needed. Round-trips through construct so the target hash
    /// matches.
    #[test]
    fn apply_update_accepts_embedded_capability_invocation() {
        let (did, vm_id, _initial, _document) = source_documents();
        let mut json = document_json(&did, &vm_id);
        json["verificationMethod"] = serde_json::json!([]);
        json["capabilityInvocation"] =
            serde_json::json!([embedded_source_method_json(&did, &vm_id)]);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let document = Document::from_json_value(json.clone()).expect("document is conformant");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction against the embedded shape succeeds");

        let mut target =
            InitialDocument::from_json_value(json).expect("the apply target is conformant");
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("an update identified by an embedded capabilityInvocation object applies");
        assert_eq!(target.hash().unwrap(), update.target_hash);
    }

    /// update.md "Construct BTCR2 Signed Update": an embedded
    /// capabilityInvocation object identifies `verificationMethodId` and
    /// supplies the key the signer is checked against.
    #[test]
    fn construct_signed_update_accepts_embedded_capability_invocation() {
        let (did, vm_id, _initial, _document) = source_documents();
        let mut json = document_json(&did, &vm_id);
        json["verificationMethod"] = serde_json::json!([]);
        json["capabilityInvocation"] =
            serde_json::json!([embedded_source_method_json(&did, &vm_id)]);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let document = Document::from_json_value(json).expect("document is conformant");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("an embedded capabilityInvocation object identifies the signing method");
        assert_eq!(update.proof.inner.verification_method, vm_id);
    }

    /// resolve.md "Check update.proof": a reference entry whose verification
    /// method does not exist is INVALID_DID_UPDATE — not the granular
    /// ProofVerification the resolve path used to raise. The second case puts
    /// the signing key under another id, so a lookup that fell back to the
    /// first method would sign and verify, and only the dangling-reference
    /// check can refuse it.
    #[test]
    fn apply_update_rejects_reference_to_missing_verification_method() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("a valid signed update is produced");

        for (label, methods) in [
            ("empty", serde_json::json!([])),
            ("another method", signing_key_under_another_id(&did)),
        ] {
            let mut json = document_json(&did, &vm_id);
            json["verificationMethod"] = methods;
            json["capabilityInvocation"] = serde_json::json!([vm_id]);
            let mut target =
                InitialDocument::from_json_value(json).expect("the apply target is conformant");
            let err = target
                .apply_update(&update, &AnnouncingBlock::fixed())
                .expect_err("a dangling capabilityInvocation reference must be rejected on apply");
            match err {
                e if e.code() == ErrorCode::InvalidDidUpdate => {
                    let msg = e.detail();
                    assert!(
                        msg.contains("not present in the document"),
                        "{label}: rejection must be the dangling-reference check; got: {msg}"
                    )
                }
                other => panic!("{label}: expected InvalidDidUpdate, got {other:?}"),
            }
        }
    }

    /// update.md "Construct BTCR2 Signed Update": a reference entry whose
    /// verification method does not exist is INVALID_DID_UPDATE before signing.
    /// The second case puts the signing key under another id, so a lookup that
    /// fell back to the first method would sign and verify, and only the
    /// dangling-reference check can refuse it.
    #[test]
    fn construct_signed_update_rejects_reference_to_missing_verification_method() {
        let (did, vm_id, _initial, _document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        for (label, methods) in [
            ("empty", serde_json::json!([])),
            ("another method", signing_key_under_another_id(&did)),
        ] {
            let mut json = document_json(&did, &vm_id);
            json["verificationMethod"] = methods;
            json["capabilityInvocation"] = serde_json::json!([vm_id]);

            let document = Document::from_json_value(json).expect("document is conformant");
            let err = document
                .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
                .expect_err("a dangling capabilityInvocation reference must be rejected");
            match err {
                e if e.code() == ErrorCode::InvalidDidUpdate => {
                    let msg = e.detail();
                    assert!(
                        msg.contains("not present in the document"),
                        "{label}: rejection must be the dangling-reference check; got: {msg}"
                    )
                }
                other => panic!("{label}: expected InvalidDidUpdate, got {other:?}"),
            }
        }
    }

    /// data-structures.md: a relative DID URL in capabilityInvocation is
    /// resolved against the document id before comparison. The document's
    /// entry stays the relative `#initialKey` while the produced proof carries
    /// the absolute `<did>#initialKey`, so the resolve-side lookup matches an
    /// absolute proof id against a relative document entry, and the referenced
    /// verification method (absolute `<did>#initialKey`) supplies the key.
    #[test]
    fn apply_update_resolves_relative_did_url() {
        let (did, vm_id, _initial, _document) = source_documents();
        let mut json = document_json(&did, &vm_id);
        json["capabilityInvocation"] = serde_json::json!(["#initialKey"]);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let document = Document::from_json_value(json.clone()).expect("document is conformant");
        let update = document
            .construct_signed_update(
                benign_patch(&vm_id),
                version,
                "#initialKey",
                source_secret_key(),
            )
            .expect("construction with a relative verificationMethod id succeeds");
        assert_eq!(
            update.proof.inner.verification_method,
            format!("{}#initialKey", did.encode())
        );

        let mut target =
            InitialDocument::from_json_value(json).expect("the apply target is conformant");
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("an absolute proof verificationMethod matches a relative document entry");
        assert_eq!(target.hash().unwrap(), update.target_hash);
    }

    /// update.md: the construction side applies the same relative-URL
    /// resolution — `#initialKey` on the call site matches the absolute
    /// `<did>#initialKey` reference the document carries — and the proof
    /// carries the absolutized id, never the caller's relative string, so a
    /// literal-comparing verifier identifies the same entry.
    #[test]
    fn construct_signed_update_resolves_relative_did_url() {
        let (did, vm_id, _initial, _document) = source_documents();
        let json = document_json(&did, &vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let document = Document::from_json_value(json).expect("document is conformant");
        let update = document
            .construct_signed_update(
                benign_patch(&vm_id),
                version,
                "#initialKey",
                source_secret_key(),
            )
            .expect("a relative verificationMethod id resolves against the document id");
        assert_eq!(
            update.proof.inner.verification_method,
            format!("{}#initialKey", did.encode())
        );
    }

    /// An embedded object identifies the proof only by its own `id`.
    /// An object under a different id does not identify `<did>#initialKey`
    /// even though its key material would verify, so the update is rejected
    /// by the capabilityInvocation lookup.
    #[test]
    fn apply_update_rejects_embedded_object_with_foreign_id() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("a valid signed update is produced");

        let other_id = format!("{}#other", did.encode());
        let mut json = document_json(&did, &vm_id);
        json["capabilityInvocation"] =
            serde_json::json!([embedded_source_method_json(&did, &other_id)]);
        let mut target =
            InitialDocument::from_json_value(json).expect("the apply target is conformant");
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("an embedded object under a foreign id must not identify the proof");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("capabilityInvocation"),
                    "rejection must be the capabilityInvocation lookup; got: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// An Ed25519 Multikey (prefix `0xed01`, 32-byte key): a valid DID Core
    /// verification method that is not a secp256k1 key.
    const ED25519_MULTIKEY: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    /// An embedded Ed25519 verification method with a `did:key` controller —
    /// the ordinary DIDComm `authentication` shape.
    fn ed25519_method_json(did: &Did) -> Value {
        serde_json::json!({
            "id": format!("{}#ed", did.encode()),
            "type": "Ed25519VerificationKey2020",
            "controller": format!("did:key:{ED25519_MULTIKEY}"),
            "publicKeyMultibase": ED25519_MULTIKEY,
        })
    }

    /// The same Ed25519 key and `did:key` controller as `ed25519_method_json`,
    /// declared with the Controlled Identifiers `Multikey` type.
    fn multikey_ed25519_method_json(did: &Did) -> Value {
        serde_json::json!({
            "id": format!("{}#ed", did.encode()),
            "type": "Multikey",
            "controller": format!("did:key:{ED25519_MULTIKEY}"),
            "publicKeyMultibase": ED25519_MULTIKEY,
        })
    }

    /// An embedded JWK verification method with no `publicKeyMultibase` at all
    /// and a foreign controller.
    fn jwk_method_json(did: &Did) -> Value {
        serde_json::json!({
            "id": format!("{}#jwk", did.encode()),
            "type": "JsonWebKey2020",
            "controller": "did:example:other",
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},
        })
    }

    /// DID Core 1.1 §5.3.1: `authentication`, `assertionMethod` and
    /// `capabilityDelegation` may embed any verification method — an Ed25519
    /// key with a `did:key` controller, a JWK with no `publicKeyMultibase` —
    /// and the document still parses and resolves. The objects are retained
    /// with their `type`, `controller` and raw `publicKeyMultibase`; nothing
    /// about them is checked or decoded because no proof invokes them.
    #[test]
    fn relationship_arrays_accept_foreign_embedded_methods() {
        let (did, vm_id, _initial, _document) = source_documents();
        let ed_id = format!("{}#ed", did.encode());
        let jwk_id = format!("{}#jwk", did.encode());
        let mut json = document_json(&did, &vm_id);
        for field in ["authentication", "assertionMethod", "capabilityDelegation"] {
            json[field] =
                serde_json::json!([vm_id, ed25519_method_json(&did), jwk_method_json(&did)]);
        }

        let parsed = InitialDocument::from_json_value(json.clone())
            .expect("a document with foreign embedded relationship entries parses");
        let arrays: [(&str, &[VerificationRelationship]); 3] = [
            ("authentication", &parsed.fields.authentication),
            ("assertionMethod", &parsed.fields.assertion_method),
            ("capabilityDelegation", &parsed.fields.capability_delegation),
        ];
        for (field, entries) in arrays {
            assert_eq!(entries.len(), 3, "{field}");
            assert!(
                matches!(entries[0], VerificationRelationship::Reference(_)),
                "{field}[0]"
            );
            assert_eq!(
                entries[1],
                VerificationRelationship::Embedded(EmbeddedVerificationMethod {
                    id: VerificationMethodId(ed_id.clone()),
                    type_: "Ed25519VerificationKey2020".to_string(),
                    controller: format!("did:key:{ED25519_MULTIKEY}"),
                    public_key_multibase: Some(ED25519_MULTIKEY.to_string()),
                }),
                "{field}[1]"
            );
            assert_eq!(
                entries[2],
                VerificationRelationship::Embedded(EmbeddedVerificationMethod {
                    id: VerificationMethodId(jwk_id.clone()),
                    type_: "JsonWebKey2020".to_string(),
                    controller: "did:example:other".to_string(),
                    public_key_multibase: None,
                }),
                "{field}[2]"
            );
        }

        // The resolve path is unaffected: an update invoking the secp256k1
        // entry constructs and applies over the same document.
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let document = Document::from_json_value(json.clone()).expect("document is conformant");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction alongside foreign embedded methods succeeds");
        let mut target =
            InitialDocument::from_json_value(json).expect("the apply target is conformant");
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("an update applies over a document carrying foreign embedded methods");
        assert_eq!(target.hash().unwrap(), update.target_hash);
    }

    /// DID Core 1.1 §5.2: the top-level `verificationMethod` array may carry
    /// verification methods that are not secp256k1 keys — an Ed25519
    /// Multikey with a `did:key` controller, a JWK with no
    /// `publicKeyMultibase` and a foreign controller — referenced from
    /// `authentication` (the common DIDComm layout). The document parses
    /// with the entries retained verbatim, and
    /// an update invoking the secp256k1 entry constructs and applies over it:
    /// nothing about the foreign entries is decoded because no proof invokes
    /// them.
    #[test]
    fn verification_method_array_accepts_foreign_methods() {
        let (did, vm_id, _initial, _document) = source_documents();
        let ed_id = format!("{}#ed", did.encode());
        let jwk_id = format!("{}#jwk", did.encode());
        let mut json = document_json(&did, &vm_id);
        let secp256k1_entry = json["verificationMethod"][0].clone();
        json["verificationMethod"] = serde_json::json!([
            secp256k1_entry,
            multikey_ed25519_method_json(&did),
            jwk_method_json(&did)
        ]);
        json["authentication"] = serde_json::json!([vm_id, ed_id, jwk_id]);

        let parsed = InitialDocument::from_json_value(json.clone())
            .expect("a document with foreign top-level verification methods parses");
        let methods = &parsed.fields.verification_method;
        assert_eq!(methods.len(), 3);
        assert_eq!(
            methods[1],
            VerificationMethod {
                id: VerificationMethodId(ed_id.clone()),
                type_: "Multikey".to_string(),
                controller: format!("did:key:{ED25519_MULTIKEY}"),
                public_key_multibase: Some(ED25519_MULTIKEY.to_string()),
            }
        );
        assert_eq!(methods[2].id, VerificationMethodId(jwk_id.clone()));
        assert_eq!(methods[2].controller, "did:example:other");
        assert_eq!(methods[2].public_key_multibase, None);

        // The resolve path is unaffected: an update invoking the secp256k1
        // entry constructs and applies over the same document.
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let document = Document::from_json_value(json.clone()).expect("document is conformant");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction alongside foreign top-level methods succeeds");
        let mut target =
            InitialDocument::from_json_value(json).expect("the apply target is conformant");
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("an update applies over a document carrying foreign top-level methods");
        assert_eq!(target.hash().unwrap(), update.target_hash);
    }

    /// An embedded relationship object with a missing or non-string `id`
    /// errors naming the array it sits in (`authentication.id`), so the
    /// failure is locatable in a document with several relationship arrays;
    /// a bare `id` would be indistinguishable from the document's own.
    #[test]
    fn relationship_entry_names_the_array_in_id_errors() {
        let (did, vm_id, _initial, _document) = source_documents();

        let mut json = document_json(&did, &vm_id);
        json["authentication"] =
            serde_json::json!([{"id": 42, "publicKeyMultibase": ED25519_MULTIKEY}]);
        let err = InitialDocument::from_json_value(json).expect_err("a numeric id");
        match document_cause(&err) {
            json_tools::JsonError::UnexpectedJsonType(field, expected) => {
                assert_eq!(field, "authentication.id");
                assert!(matches!(expected, json_tools::ExpectedType::String));
            }
            other => panic!("expected UnexpectedJsonType(authentication.id), got {other:?}"),
        }

        let mut json = document_json(&did, &vm_id);
        json["assertionMethod"] = serde_json::json!([{"publicKeyMultibase": ED25519_MULTIKEY}]);
        let err = InitialDocument::from_json_value(json).expect_err("an entry without id");
        match document_cause(&err) {
            json_tools::JsonError::JsonMissingKey(key) => {
                assert_eq!(key, "assertionMethod.id");
            }
            other => panic!("expected JsonMissingKey(assertionMethod.id), got {other:?}"),
        }
    }

    /// A top-level JWK entry with no `publicKeyMultibase` keeps its own `type`
    /// and the document parses.
    #[test]
    fn top_level_jwk_without_publickeymultibase_is_accepted() {
        let (did, vm_id, _initial, _document) = source_documents();
        let mut json = document_json(&did, &vm_id);
        let secp256k1_entry = json["verificationMethod"][0].clone();
        let mut jwk = jwk_method_json(&did);
        jwk["type"] = serde_json::json!("JsonWebKey");
        json["verificationMethod"] = serde_json::json!([secp256k1_entry, jwk]);

        let parsed = InitialDocument::from_json_value(json)
            .expect("a top-level JWK without publicKeyMultibase parses");
        let methods = &parsed.fields.verification_method;
        assert_eq!(methods.len(), 2);
        assert_eq!(methods[1].type_, "JsonWebKey");
        assert_eq!(methods[1].public_key_multibase, None);
    }

    /// The source document with its signing method `#initialKey` changed by
    /// `change`, in the two shapes the signing method may take: a
    /// `verificationMethod` entry that `capabilityInvocation` references, and
    /// an object embedded in `capabilityInvocation` (with no
    /// `verificationMethod` entry).
    fn with_changed_signing_method(
        did: &Did,
        vm_id: &str,
        change: impl Fn(&mut Value),
    ) -> [(&'static str, Value); 2] {
        let mut referenced = document_json(did, vm_id);
        change(&mut referenced["verificationMethod"][0]);
        let mut embedded = document_json(did, vm_id);
        let mut method = embedded_source_method_json(did, vm_id);
        change(&mut method);
        embedded["verificationMethod"] = json!([]);
        embedded["capabilityInvocation"] = json!([method]);
        [("referenced", referenced), ("embedded", embedded)]
    }

    /// Apply a valid update signed by `#initialKey` to the source document
    /// with its signing method changed by `change`, in both shapes, and
    /// require `code` with a detail containing `want`.
    fn assert_apply_refuses_the_signing_method(
        change: impl Fn(&mut Value),
        code: ErrorCode,
        want: &str,
    ) {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("a valid signed update is produced");
        for (shape, json) in with_changed_signing_method(&did, &vm_id, &change) {
            let mut target = InitialDocument::from_json_value(json)
                .unwrap_or_else(|e| panic!("{shape}: the apply target parses: {e:?}"));
            let before = target.hash().unwrap();
            let err = target
                .apply_update(&update, &AnnouncingBlock::fixed())
                .expect_err(&format!(
                    "{shape}: the signing method must be refused on apply"
                ));
            assert_eq!(err.code(), code, "{shape}: {err:?}");
            assert!(
                err.detail().contains(want),
                "{shape}: the refusal must be {want:?}; got {:?}",
                err.detail()
            );
            assert_eq!(
                target.hash().unwrap(),
                before,
                "{shape}: the document is unchanged"
            );
        }
    }

    /// Construct an update signed by `#initialKey` over the source document
    /// with its signing method changed by `change`, in both shapes, and
    /// require `code` with a detail containing `want`.
    fn assert_construct_refuses_the_signing_method(
        change: impl Fn(&mut Value),
        code: ErrorCode,
        want: &str,
    ) {
        let (did, vm_id, _initial, _document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        for (shape, json) in with_changed_signing_method(&did, &vm_id, &change) {
            let document = Document::from_json_value(json)
                .unwrap_or_else(|e| panic!("{shape}: the source document parses: {e:?}"));
            let err = document
                .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
                .expect_err(&format!(
                    "{shape}: the signing method must be refused on build"
                ));
            assert_eq!(err.code(), code, "{shape}: {err:?}");
            assert!(
                err.detail().contains(want),
                "{shape}: the refusal must be {want:?}; got {:?}",
                err.detail()
            );
        }
    }

    /// The signing method's `type` must be `Multikey`
    /// (did-btcr2/src/operations/resolve.md:268): a method typed
    /// `JsonWebKey2020` that carries the signing key is refused on apply,
    /// referenced and embedded, naming its type.
    #[test]
    fn apply_update_rejects_a_signing_method_that_is_not_a_multikey() {
        assert_apply_refuses_the_signing_method(
            |method| method["type"] = json!("JsonWebKey2020"),
            ErrorCode::InvalidDidUpdate,
            "the invoking verification method's type is JsonWebKey2020, not Multikey",
        );
    }

    /// update.md:96: the builder refuses the same method.
    #[test]
    fn construct_signed_update_rejects_a_signing_method_that_is_not_a_multikey() {
        assert_construct_refuses_the_signing_method(
            |method| method["type"] = json!("JsonWebKey2020"),
            ErrorCode::InvalidDidUpdate,
            "the invoking verification method's type is JsonWebKey2020, not Multikey",
        );
    }

    /// Another DID than the document's, for a signing method's `controller`:
    /// the key-based DID of another key.
    fn other_did() -> String {
        let key = SecretKey::try_from([9u8; 32])
            .expect("[9u8; 32] is a valid secp256k1 secret key")
            .as_inner()
            .public_key(&Secp256k1::new());
        let did: Did = DidComponents::new(DidVersion::One, Network::Mutinynet, IdType::from(key))
            .expect("mutinynet is a valid network")
            .try_into()
            .expect("a key-based DID encodes");
        did.encode().to_string()
    }

    /// The signing method's `controller` must be the DID
    /// (did-btcr2/src/operations/resolve.md:269): a method carrying the
    /// signing key under another controller is refused on apply, referenced
    /// and embedded, naming the controller.
    #[test]
    fn apply_update_rejects_a_signing_method_controlled_by_another_did() {
        let other = other_did();
        assert_apply_refuses_the_signing_method(
            |method| method["controller"] = json!(other),
            ErrorCode::InvalidDidUpdate,
            &format!("the invoking verification method's controller is {other}, not the DID"),
        );
    }

    /// update.md:97: the builder refuses the same method.
    #[test]
    fn construct_signed_update_rejects_a_signing_method_controlled_by_another_did() {
        let other = other_did();
        assert_construct_refuses_the_signing_method(
            |method| method["controller"] = json!(other),
            ErrorCode::InvalidDidUpdate,
            &format!("the invoking verification method's controller is {other}, not the DID"),
        );
    }

    /// The signing method's `publicKeyMultibase` must be a secp256k1 Multikey
    /// (did-btcr2/src/operations/resolve.md:270): an Ed25519 Multikey, a value
    /// that is not a Multikey, and no `publicKeyMultibase` at all are each
    /// refused on apply, referenced and embedded, with the type and
    /// controller right.
    #[test]
    fn apply_update_rejects_a_signing_method_whose_key_is_not_secp256k1() {
        for (key, want) in [
            (
                Some(ED25519_MULTIKEY),
                "publicKeyMultibase is not a secp256k1 Multikey",
            ),
            (
                Some("not-a-multikey"),
                "publicKeyMultibase is not a secp256k1 Multikey",
            ),
            (
                None,
                "the invoking verification method has no publicKeyMultibase",
            ),
        ] {
            assert_apply_refuses_the_signing_method(
                |method| set_key(method, key),
                ErrorCode::InvalidDidUpdate,
                want,
            );
        }
    }

    /// update.md:98: the builder refuses the same methods.
    #[test]
    fn construct_signed_update_rejects_a_signing_method_whose_key_is_not_secp256k1() {
        for (key, want) in [
            (
                Some(ED25519_MULTIKEY),
                "publicKeyMultibase is not a secp256k1 Multikey",
            ),
            (
                Some("not-a-multikey"),
                "publicKeyMultibase is not a secp256k1 Multikey",
            ),
            (
                None,
                "the invoking verification method has no publicKeyMultibase",
            ),
        ] {
            assert_construct_refuses_the_signing_method(
                |method| set_key(method, key),
                ErrorCode::InvalidDidUpdate,
                want,
            );
        }
    }

    /// Set a method's `publicKeyMultibase`, or remove it for `None`.
    fn set_key(method: &mut Value, key: Option<&str>) {
        let object = method
            .as_object_mut()
            .expect("a verification method is an object");
        match key {
            Some(key) => {
                object.insert("publicKeyMultibase".into(), json!(key));
            }
            None => {
                object.remove("publicKeyMultibase");
            }
        }
    }

    /// A verification method that does not sign is not checked against its
    /// `type` (did-btcr2/src/data-structures.md:55): methods typed
    /// `JsonWebKey2020` and `Ed25519VerificationKey2020` that carry
    /// `publicKeyMultibase`, at the top level and embedded in
    /// `authentication`, parse. A created DID's update adding them builds and
    /// applies, and a second update signed by its Multikey builds and applies
    /// over the result. Neither method can sign: invoking one is refused on its
    /// type.
    #[test]
    fn a_non_signing_method_of_another_type_parses_and_resolves() {
        let (did, vm_id, initial, document) = source_documents();
        let secp_key = source_secret_key()
            .as_inner()
            .public_key(&Secp256k1::new())
            .to_multikey();
        let jwk_id = format!("{}#jwk", did.encode());
        let jwk = json!({
            "id": jwk_id,
            "type": "JsonWebKey2020",
            "controller": did.encode(),
            "publicKeyMultibase": secp_key,
        });
        let ed = ed25519_method_json(&did);

        // Parse: at the top level and embedded.
        let mut json = document_json(&did, &vm_id);
        json["verificationMethod"]
            .as_array_mut()
            .expect("an array")
            .extend([jwk.clone(), ed.clone()]);
        json["authentication"] = json!([vm_id, jwk.clone(), ed.clone()]);
        let parsed = InitialDocument::from_json_value(json)
            .expect("methods of other types that do not sign parse");
        assert_eq!(parsed.fields.verification_method[1].type_, "JsonWebKey2020");
        assert_eq!(
            parsed.fields.verification_method[2].type_,
            "Ed25519VerificationKey2020"
        );

        // Create, update, resolve: an update adds both to the created DID.
        let add: Patch = serde_json::from_value(json!([
            {"op": "add", "path": "/verificationMethod/-", "value": jwk},
            {"op": "add", "path": "/verificationMethod/-", "value": ed},
            {"op": "add", "path": "/capabilityInvocation/-", "value": jwk_id},
        ]))
        .expect("the patch is a valid RFC 6902 op array");
        let v2 = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(add, v2, &vm_id, source_secret_key())
            .expect("an update adding methods of other types builds");
        let mut resolved = initial.clone();
        resolved
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("an update adding methods of other types applies");
        assert_eq!(resolved.hash().unwrap(), update.target_hash);

        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let next = Document::from(resolved.clone())
            .construct_signed_update(benign_patch(&vm_id), v3, &vm_id, source_secret_key())
            .expect("the Multikey still signs");
        resolved
            .apply_update(&next, &AnnouncingBlock::fixed())
            .expect("the Multikey's update applies over the methods of other types");
        assert_eq!(resolved.hash().unwrap(), next.target_hash);

        // The JsonWebKey2020 carries the signing key, but cannot sign.
        let err = Document::from(resolved)
            .construct_signed_update(
                benign_patch(&vm_id),
                NonZeroU64::new(4).expect("4 is non-zero"),
                &jwk_id,
                source_secret_key(),
            )
            .expect_err("a JsonWebKey2020 cannot sign");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert!(err.detail().contains("type is JsonWebKey2020"), "{err:?}");
    }

    /// An embedded verification method in a genesis or initial document
    /// whose `type` or `controller` is missing or not a string is
    /// INVALID_DID_DOCUMENT naming `{field}.type` or `{field}.controller`:
    /// Controlled Identifiers v1.0 requires both of every verification
    /// method, read like a top-level entry's. Checked for an initial document
    /// and for a sidecar Genesis Document of an x1 DID.
    #[test]
    fn an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_document() {
        let (did, vm_id, _initial, _document) = source_documents();
        for (member, value, want) in embedded_member_faults() {
            let label = format!("{member} {value:?}");
            let mut method = embedded_source_method_json(&did, &format!("{}#e", did.encode()));
            set_member(&mut method, member, &value);

            let mut json = document_json(&did, &vm_id);
            json["authentication"] = json!([vm_id, method.clone()]);
            for err in [
                InitialDocument::from_json_value(json.clone()).expect_err(&label),
                Document::from_json_value(json).expect_err(&label),
            ] {
                assert_embedded_member_fault(&err, ErrorCode::InvalidDidDocument, &want, &label);
            }

            let mut genesis = genesis_with_placeholder_in_an_endpoint();
            method["id"] = json!(format!("{DID_PLACEHOLDER}#e"));
            genesis["authentication"] = json!([method]);
            let x1 = x1_did_over_bytes(&genesis_jcs_bytes(&genesis));
            let text =
                serde_json::to_string(&json!({ "genesisDocument": genesis })).expect("serializes");
            let sidecar = SidecarData::from_json_str(&text).expect("the sidecar reads");
            let err = InitialDocument::from_did(
                &x1,
                &ResolutionOptions {
                    sidecar_data: Some(sidecar),
                    ..content_round_options()
                },
            )
            .expect_err(&label);
            assert_embedded_member_fault(&err, ErrorCode::InvalidDidDocument, &want, &label);
        }
    }

    /// An update whose patch adds an embedded verification method whose
    /// `type` or `controller` is missing or not a string leaves a document
    /// that does not parse, so it is INVALID_DID_UPDATE naming
    /// `{field}.type` or `{field}.controller`, on apply and on build.
    #[test]
    fn an_update_adding_an_embedded_method_without_a_string_type_or_controller_is_an_invalid_did_update()
     {
        let (did, vm_id, initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        for (member, value, want) in embedded_member_faults() {
            let label = format!("{member} {value:?}");
            let mut method = embedded_source_method_json(&did, &format!("{}#e", did.encode()));
            set_member(&mut method, member, &value);
            let patch: Patch = serde_json::from_value(json!([
                {"op": "add", "path": "/authentication/-", "value": method}
            ]))
            .expect("the patch is a valid RFC 6902 op array");

            let err = document
                .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
                .expect_err(&label);
            assert_embedded_member_fault(&err, ErrorCode::InvalidDidUpdate, &want, &label);

            let mut target_value = initial.as_ref().clone();
            json_patch::patch(&mut target_value, &patch).expect("the patch applies");
            let target_hash = RawDocument(target_value).hash().unwrap();
            let update = hand_signed_update(&initial, &vm_id, &patch, target_hash, version);
            let mut target = initial.clone();
            let err = target
                .apply_update(&update, &AnnouncingBlock::fixed())
                .expect_err(&label);
            assert_embedded_member_fault(&err, ErrorCode::InvalidDidUpdate, &want, &label);
            assert_eq!(target.hash().unwrap(), initial.hash().unwrap(), "{label}");
        }
    }

    /// The four faults of an embedded method's required string members: each
    /// of `type` and `controller` missing (`None`) and a number, with the
    /// member error each must raise in `authentication`.
    fn embedded_member_faults() -> [(&'static str, Option<Value>, json_tools::JsonError); 4] {
        use json_tools::{ExpectedType, JsonError};
        [
            (
                "type",
                None,
                JsonError::JsonMissingKey("authentication.type".into()),
            ),
            (
                "type",
                Some(json!(123)),
                JsonError::UnexpectedJsonType("authentication.type".into(), ExpectedType::String),
            ),
            (
                "controller",
                None,
                JsonError::JsonMissingKey("authentication.controller".into()),
            ),
            (
                "controller",
                Some(json!(123)),
                JsonError::UnexpectedJsonType(
                    "authentication.controller".into(),
                    ExpectedType::String,
                ),
            ),
        ]
    }

    /// Set `member` of a method object, or remove it for `None`.
    fn set_member(method: &mut Value, member: &str, value: &Option<Value>) {
        let object = method
            .as_object_mut()
            .expect("a verification method is an object");
        match value {
            Some(value) => {
                object.insert(member.into(), value.clone());
            }
            None => {
                object.remove(member);
            }
        }
    }

    /// `err` has `code` and the member error `want` in its chain.
    fn assert_embedded_member_fault(
        err: &Btcr2Error,
        code: ErrorCode,
        want: &json_tools::JsonError,
        label: &str,
    ) {
        assert_eq!(err.code(), code, "{label}: {err:?}");
        assert_eq!(
            json_cause(err).to_string(),
            want.to_string(),
            "{label}: {err:?}"
        );
    }

    /// Sign an update over `patch` by hand with `secret_key`, bypassing
    /// construction's checks, so the apply path can be exercised with an
    /// update construction would refuse. `target_hash` is taken as given.
    pub(crate) fn hand_signed_update_with(
        initial: &InitialDocument,
        vm_id: &str,
        patch: &Patch,
        target_hash: Sha256Hash,
        version: NonZeroU64,
        secret_key: &crate::key::SecretKey,
    ) -> Update {
        let unsigned =
            UnsecuredUpdate::construct(patch, initial.hash().unwrap(), target_hash, version);
        let capability = derive_root_capability(initial.fields.id.clone());
        let inner = ProofInner {
            id: None,
            proof_type: ProofType::DataIntegrityProof,
            proof_purpose: ProofPurpose::CapabilityInvocation,
            verification_method: vm_id.to_string(),
            cryptosuite: CryptoSuiteName::Jcs,
            created: None,
            expires: None,
            domain: None,
            challenge: None,
            previous_proof: None,
            nonce: None,
            context: vec![],
            capability,
            capability_action: "Write".to_string(),
            invocation_target: None,
        };
        let proof = CryptoSuite
            .create_proof(&unsigned, inner, secret_key)
            .expect("the hand-built update signs");
        let mut signed_json = unsigned.as_ref().clone();
        if let Value::Object(map) = &mut signed_json {
            map.insert(
                "proof".to_string(),
                serde_json::to_value(&proof).expect("proof serializes"),
            );
        }
        Update::from_json_value(signed_json).expect("the signed update parses")
    }

    /// [`hand_signed_update_with`] signed by `source_secret_key()`.
    fn hand_signed_update(
        initial: &InitialDocument,
        vm_id: &str,
        patch: &Patch,
        target_hash: Sha256Hash,
        version: NonZeroU64,
    ) -> Update {
        hand_signed_update_with(
            initial,
            vm_id,
            patch,
            target_hash,
            version,
            &source_secret_key(),
        )
    }

    /// A patch that retypes the signing method to `JsonWebKey2020` leaves a
    /// conformant document: a method is not checked against its `type`
    /// (did-btcr2/src/data-structures.md:55), and the update is signed by the
    /// method as the source document declares it, a Multikey. So the update
    /// builds and applies. The retyped method then signs no more: a later
    /// update it signs is refused on its type, on build and on apply.
    #[test]
    fn a_patch_that_retypes_the_signing_method_applies_and_it_signs_no_more() {
        let (_did, vm_id, initial, document) = source_documents();
        let retype_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "/verificationMethod/0/type", "value": "JsonWebKey2020"}
        ]))
        .expect("retype patch is a valid RFC 6902 op array");
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(retype_patch, version, &vm_id, source_secret_key())
            .expect("a patch that retypes the signing method builds");
        let mut target = initial.clone();
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("a patch that retypes the signing method applies");
        assert_eq!(target.hash().unwrap(), update.target_hash);
        assert_eq!(target.fields.verification_method[0].type_, "JsonWebKey2020");

        let refused = "the invoking verification method's type is JsonWebKey2020, not Multikey";
        let v3 = NonZeroU64::new(3).expect("3 is non-zero");
        let err = Document::from(target.clone())
            .construct_signed_update(benign_patch(&vm_id), v3, &vm_id, source_secret_key())
            .expect_err("the retyped method cannot sign");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(err.detail(), refused);

        let later_patch = benign_patch(&vm_id);
        let mut later_value = target.as_ref().clone();
        json_patch::patch(&mut later_value, &later_patch).expect("the patch applies");
        let later = hand_signed_update(
            &target,
            &vm_id,
            &later_patch,
            RawDocument(later_value).hash().unwrap(),
            v3,
        );
        let before = target.hash().unwrap();
        let err = target
            .apply_update(&later, &AnnouncingBlock::fixed())
            .expect_err("an update the retyped method signs is refused on apply");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(err.detail(), refused);
        assert_eq!(target.hash().unwrap(), before);
    }

    /// A patch that empties `capabilityInvocation` leaves a conformant DID
    /// document (did-btcr2/src/data-structures.md:64-71 makes the property
    /// optional), so construction signs it and apply applies it. The DID then
    /// has no key to authorize anything: a later update, signed by the key
    /// that was removed, is INVALID_DID_UPDATE because no capabilityInvocation
    /// entry identifies its verificationMethod
    /// (did-btcr2/src/operations/resolve.md:262).
    #[test]
    fn an_update_may_empty_capability_invocation_and_no_later_update_applies() {
        let (_did, vm_id, initial, document) = source_documents();
        let empty_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "/capabilityInvocation", "value": []}
        ]))
        .expect("the emptying patch is a valid RFC 6902 op array");
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(empty_patch, version, &vm_id, source_secret_key())
            .expect("construction signs a patch that empties capabilityInvocation");

        let mut target = initial.clone();
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("a patch that empties capabilityInvocation applies");
        assert!(target.fields.capability_invocation.is_empty());
        assert_eq!(target.hash().unwrap(), update.target_hash);

        // A later update over the patched document, signed by hand by the key
        // the patch removed. Its sourceHash is the patched document's hash and
        // its targetHash is the patched result, so neither hash check is what
        // refuses it.
        let later_patch = benign_patch(&vm_id);
        let mut later_value = target.as_ref().clone();
        json_patch::patch(&mut later_value, &later_patch)
            .expect("the benign patch applies to the patched document");
        let later_target_hash = RawDocument(later_value).hash().unwrap();
        let later = hand_signed_update(
            &target,
            &vm_id,
            &later_patch,
            later_target_hash,
            NonZeroU64::new(3).expect("3 is non-zero"),
        );
        let before = target.hash().unwrap();
        let err = target
            .apply_update(&later, &AnnouncingBlock::fixed())
            .expect_err("no update applies to a document with no capabilityInvocation entry");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert!(
            err.rendered_detail()
                .contains("not present in the capabilityInvocation set"),
            "got: {err:?}"
        );
        assert_eq!(
            target.hash().unwrap(),
            before,
            "a rejected update leaves the document unchanged"
        );
    }

    /// A patch that removes every beacon service leaves a conformant DID
    /// document (did-btcr2/src/data-structures.md:64-71 makes `service`
    /// optional): construction signs it, apply applies it, and the result
    /// declares no beacon.
    #[test]
    fn an_update_may_remove_every_beacon_service() {
        let (_did, vm_id, initial, document) = source_documents();
        assert!(document.beacons().count() > 0);
        let patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "/service", "value": []}
        ]))
        .expect("the patch is a valid RFC 6902 op array");
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction signs a patch that removes every beacon");

        let mut target = initial.clone();
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("a patch that removes every beacon applies");
        assert_eq!(target.hash().unwrap(), update.target_hash);
        assert_eq!(Document::from(target).beacons().count(), 0);
    }

    /// A JSON Patch that cannot apply (removing a member that does not exist)
    /// is INVALID_DID_UPDATE on both the construct and the apply path, and
    /// the message names the path that failed.
    #[test]
    fn update_rejects_a_patch_that_cannot_apply_naming_the_path() {
        let (_did, vm_id, initial, document) = source_documents();
        let remove_patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/doesNotExist"}
        ]))
        .expect("remove patch is a valid RFC 6902 op array");
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let names_the_path =
            |m: &str| m.contains("unable to apply JSON Patch") && m.contains("/doesNotExist");

        // Construct path.
        let err = document
            .construct_signed_update(remove_patch.clone(), version, &vm_id, source_secret_key())
            .expect_err("construction must refuse a patch that cannot apply");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && names_the_path(err.detail()),
            "got: {err:?}"
        );

        // Apply path: the proof is valid and the patch fails before the
        // target hash is compared, so any target hash will do.
        let update = hand_signed_update(
            &initial,
            &vm_id,
            &remove_patch,
            initial.hash().unwrap(),
            version,
        );
        let mut target = initial.clone();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("a patch that cannot apply must be rejected on apply");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && names_the_path(err.detail()),
            "got: {err:?}"
        );
        assert_eq!(
            target.hash().unwrap(),
            initial.hash().unwrap(),
            "a rejected update leaves the document unchanged"
        );
    }

    /// An embedded relationship object whose `publicKeyMultibase` is present
    /// but not a string is a typed JSON error, never a panic.
    #[test]
    fn relationship_entry_rejects_non_string_public_key_multibase() {
        let (did, vm_id, _initial, _document) = source_documents();
        let mut json = document_json(&did, &vm_id);
        json["authentication"] = serde_json::json!([{
            "id": format!("{}#x", did.encode()),
            "type": "Multikey",
            "controller": did.encode(),
            "publicKeyMultibase": 42,
        }]);
        let err = InitialDocument::from_json_value(json)
            .expect_err("a numeric publicKeyMultibase must be rejected");
        match document_cause(&err) {
            json_tools::JsonError::UnexpectedJsonType(field, json_tools::ExpectedType::String) => {
                assert_eq!(field, "authentication.publicKeyMultibase")
            }
            other => panic!("expected UnexpectedJsonType(_, String), got {other:?}"),
        }
    }

    /// The pre-sign key-match guard: a secret key whose public key does not
    /// match the named method is rejected before signing.
    #[test]
    fn update_rejects_key_mismatch() {
        let (_did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        // A different, valid key than the one matching the method.
        let wrong_key =
            SecretKey::try_from([9u8; 32]).expect("[9u8; 32] is a valid secp256k1 secret key");

        let err = document
            .construct_signed_update(patch, version, &vm_id, wrong_key)
            .expect_err("a key not matching the method public key must be rejected");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("secret key"),
                    "expected a key-mismatch message, got: {msg}"
                );
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// a deactivated DID is terminal and MUST NOT mint a new signed
    /// update. The deactivated guard fires before any of the membership/key
    /// guards, so even an otherwise-valid (patch, version, vm_id, key) is
    /// rejected. Spec: did-btcr2/src/operations/deactivate.md.
    #[test]
    fn construct_rejects_deactivated_document() {
        let (did, vm_id, _initial, _document) = source_documents();
        let mut json = document_json(&did, &vm_id);
        json.as_object_mut()
            .expect("document_json builds an object")
            .insert("deactivated".to_string(), serde_json::json!(true));
        let document =
            Document::from_json_value(json).expect("a deactivated document is still conformant");

        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("a deactivated document must not produce a signed update");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("deactivated"),
                    "expected a deactivated-document message, got: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// applying any update to a deactivated DID document is rejected by
    /// the terminal-state guard, before the proof is even verified. This is the
    /// application-side counterpart to `construct_rejects_deactivated_document`.
    /// Spec: did-btcr2/src/operations/deactivate.md.
    #[test]
    fn apply_rejects_deactivated_document() {
        // Build a real, valid signed update against the live (non-deactivated)
        // document so the update itself is well-formed; the rejection must come
        // purely from the target document being deactivated.
        let (did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("a valid update is produced against the live document");

        // Now build a deactivated InitialDocument as the apply target.
        let mut json = document_json(&did, &vm_id);
        json.as_object_mut()
            .expect("document_json builds an object")
            .insert("deactivated".to_string(), serde_json::json!(true));
        let mut deactivated = InitialDocument::from_json_value(json)
            .expect("a deactivated document is still conformant");

        let err = deactivated
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("an update must not apply to a deactivated document");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("deactivated"),
                    "expected a deactivated-document message, got: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// the `deactivated` parse boundary distinguishes three cases on
    /// subject-controlled JSON (data-structures.md:403 — `deactivated` is a
    /// REQUIRED boolean):
    ///   - absent  -> defaults to `false` (legitimate for initial documents,
    ///     which never carry the field),
    ///   - boolean -> carries its value,
    ///   - present-but-non-boolean -> rejected with `InvalidDidDocument`, NOT
    ///     silently coerced to `false` (active). A crafted `deactivated: "true"`
    ///     can no longer mask a deactivated DID as active.
    #[test]
    fn deactivated_parse_distinguishes_absent_bool_non_bool() {
        let (did, vm_id, _initial, _document) = source_documents();

        // absent -> false: the base document JSON carries no `deactivated` key.
        let absent = document_json(&did, &vm_id);
        assert!(
            !absent
                .as_object()
                .expect("document_json builds an object")
                .contains_key("deactivated"),
            "the base fixture must not carry a deactivated key"
        );
        let document =
            Document::from_json_value(absent).expect("a document with no deactivated key parses");
        assert!(
            !document.fields.deactivated,
            "an absent deactivated field defaults to false"
        );

        // bool -> value: an explicit `true` is carried through.
        let mut active_true = document_json(&did, &vm_id);
        active_true
            .as_object_mut()
            .expect("document_json builds an object")
            .insert("deactivated".to_string(), serde_json::json!(true));
        let document =
            Document::from_json_value(active_true).expect("a boolean deactivated field parses");
        assert!(
            document.fields.deactivated,
            "a present boolean deactivated field carries its value"
        );

        // non-bool -> Err(InvalidDidDocument): string, number, and null are all
        // rejected rather than coerced to active.
        for non_bool in [
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!(null),
        ] {
            let mut json = document_json(&did, &vm_id);
            json.as_object_mut()
                .expect("document_json builds an object")
                .insert("deactivated".to_string(), non_bool.clone());

            let err = Document::from_json_value(json)
                .expect_err("a present-but-non-boolean deactivated field must be rejected");
            match err {
                e if e.code() == ErrorCode::InvalidDidDocument => {
                    let msg = e.detail();
                    assert!(
                        msg.contains("deactivated"),
                        "expected a deactivated type message, got: {msg}"
                    )
                }
                other => panic!(
                    "expected InvalidDidDocument for deactivated = {non_bool}, got {other:?}"
                ),
            }
        }
    }

    /// update.md:11 — a patch that changes the DID document `id` is rejected
    /// (identifier immutability).
    #[test]
    fn update_rejects_id_change() {
        let (_did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "/id", "value": "did:btcr2:k1qqpuwwde82nennsavvf0lqfnlvx7frrgzs57lchr02q8mz49qzaaxmqphnvcx"}
        ]))
        .expect("id-change patch is a valid RFC 6902 op array");

        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("a patch that changes id must be rejected");
        let detail = invalid_did_update_detail(err);
        assert!(
            detail.contains("may not change the DID document id"),
            "unexpected detail: {detail}"
        );
    }

    /// update.md:11 — an id rewritten to a non-bech32 did:btcr2 string is
    /// rejected on construction with the same id-change detail as on resolve.
    #[test]
    fn update_rejects_id_change_to_a_non_btcr2_id() {
        let (_did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "replace", "path": "/id", "value": "did:btcr2:k1qexample"}
        ]))
        .expect("id-change patch is a valid RFC 6902 op array");

        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("a patch that changes id must be rejected");
        let detail = invalid_did_update_detail(err);
        assert!(
            detail.contains("may not change the DID document id"),
            "unexpected detail: {detail}"
        );
    }

    /// The constructor does not mutate `self`: the document hash is unchanged
    /// after a successful construct_signed_update call.
    #[test]
    fn update_does_not_mutate_self() {
        let (_did, vm_id, _initial, document) = source_documents();
        let before = document.hash().unwrap();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let _update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction must succeed");
        assert_eq!(
            document.hash().unwrap(),
            before,
            "construct_signed_update must not mutate the source document"
        );
    }

    /// update.md:125 — the produced Data Integrity Config is shaped as a
    /// capabilityInvocation Write over this DID's root capability, with the
    /// bip340-jcs-2025 cryptosuite and NO `created` field.
    #[test]
    fn data_integrity_config_shape() {
        let (did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction must succeed");

        let inner = &update.proof.inner;
        assert_eq!(inner.capability, derive_root_capability(did.clone()));
        assert!(inner.capability.starts_with("urn:zcap:root:"));
        // The capability round-trips back to the source DID.
        let dereferenced =
            dereference_root_capability(&inner.capability).expect("capability dereferences");
        assert_eq!(dereferenced.encode(), did.encode());

        assert_eq!(inner.capability_action, "Write");
        assert_eq!(inner.cryptosuite, CryptoSuiteName::Jcs);
        assert_eq!(inner.proof_purpose, ProofPurpose::CapabilityInvocation);

        // The serialized proof must carry no "created" key (determinism).
        let serialized = serde_json::to_value(&update.proof).expect("proof serializes");
        assert!(
            serialized.get("created").is_none(),
            "a deterministic proof must omit the created field"
        );
    }

    /// data-structures.md, JSON Document Hashing: `targetHash` is SHA-256 over
    /// the RFC 8785 canonical form of the patched document. RFC 8785 sorts
    /// member names by UTF-16 code units and writes `1e21` as `1e+21`, where
    /// `serde_json` sorts by code point and writes `1e21`, so a document
    /// holding a non-BMP key (U+1F600, a surrogate pair below U+E000 in UTF-16)
    /// beside a U+E000 key and the float `1e21` tells the two apart.
    #[test]
    fn target_hash_is_the_jcs_hash_of_a_document_with_a_float_and_a_non_bmp_key() {
        use sha2::{Digest as _, Sha256};

        let (_did, vm_id, _initial, document) = source_documents();
        let patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/hashProbe", "value": {"\u{1f600}": "y", "\u{e000}": "z", "f": 1e21}}
        ]))
        .expect("the probe patch is a valid RFC 6902 op array");
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(patch.clone(), version, &vm_id, source_secret_key())
            .expect("a document holding a float and a non-BMP key is I-JSON");

        let mut patched = document.as_ref().clone();
        json_patch::patch(&mut patched, &patch).expect("the probe patch applies");
        let canonical =
            crate::jcs::canonicalize(&patched).expect("the patched document canonicalizes");
        let fragment = format!(
            "{{\"f\":1e+21,\"{}\":\"y\",\"{}\":\"z\"}}",
            char::from_u32(0x1f600).expect("a scalar value"),
            char::from_u32(0xe000).expect("a scalar value"),
        );
        assert!(
            canonical.contains(&fragment),
            "RFC 8785 form of the probe: {canonical}"
        );
        let plain = serde_json::to_string(&patched).expect("serializes");
        assert!(
            !plain.contains(&fragment),
            "serde_json order and number form differ from RFC 8785"
        );
        let expected: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        assert_eq!(update.target_hash, Sha256Hash::from(expected));
    }

    /// update.md:125 and data-structures.md "Data Integrity Config": the proof
    /// configuration of a constructed update is exactly these members. The
    /// URLs and the capability are written as literals, not through
    /// `UPDATE_CONTEXT` or `derive_root_capability`, so a typo in either cannot
    /// agree with itself.
    ///
    /// The comparison is meant to fail when construction starts writing
    /// `invocationTarget` (did-btcr2#379): update this literal then, together
    /// with the conformance rows that record the member as missing.
    #[test]
    fn data_integrity_config_is_the_full_literal() {
        let (_did, vm_id, _initial, document) = source_documents();
        assert_eq!(
            vm_id,
            "did:btcr2:k1q5pf38qtwm94vwt3lhymauc7cpkr2c8nyjwka609mq79wcj4jms97mc0qw8ku#initialKey",
            "the fixture key derives this DID; the literal below is written for it"
        );
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction must succeed");

        let mut proof = serde_json::to_value(&update.proof).expect("proof serializes");
        proof
            .as_object_mut()
            .expect("a proof is an object")
            .remove("proofValue")
            .expect("a signed proof carries proofValue");
        assert_eq!(
            proof,
            serde_json::json!({
                "@context": [
                    "https://w3id.org/json-ld-patch/v1",
                    "https://w3id.org/zcap/v1",
                    "https://w3id.org/security/data-integrity/v2",
                    "https://btcr2.dev/context/v1"
                ],
                "type": "DataIntegrityProof",
                "cryptosuite": "bip340-jcs-2025",
                "verificationMethod": "did:btcr2:k1q5pf38qtwm94vwt3lhymauc7cpkr2c8nyjwka609mq79wcj4jms97mc0qw8ku#initialKey",
                "proofPurpose": "capabilityInvocation",
                "capability": "urn:zcap:root:did%3Abtcr2%3Ak1q5pf38qtwm94vwt3lhymauc7cpkr2c8nyjwka609mq79wcj4jms97mc0qw8ku",
                "capabilityAction": "Write"
            })
        );
    }

    /// data-structures.md:248 — proofValue is a base58-btc multibase string
    /// (leading `z`) whose decoded body is exactly the 64-byte Schnorr signature.
    #[test]
    fn proof_value_is_base58btc_64_bytes() {
        let (_did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction must succeed");

        let proof_value = &update.proof.proof_value.0;
        assert!(
            proof_value.starts_with('z'),
            "proofValue must be base58-btc multibase (prefix 'z'), got: {proof_value}"
        );
        let (_base, decoded) =
            multibase::decode(proof_value).expect("proofValue must be valid multibase");
        assert_eq!(
            decoded.len(),
            64,
            "a BIP340 detached Schnorr signature is exactly 64 bytes"
        );
    }

    /// data-structures.md:159 — `targetVersionId` must be one more than the
    /// current versionId. Construction-time enforcement is intentionally
    /// deferred to the resolver round-trip (the round-trip is the guard): an
    /// update built with targetVersionId 1 still produces a valid signed
    /// update, but fails the resolver's duplicate-check (which requires >= 2).
    #[test]
    fn wrong_target_version_id_fails_round_trip() {
        let (_did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(1).expect("1 is non-zero");

        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction succeeds even with a wrong target_version_id");

        // confirm_duplicate requires target_version_id >= 2.
        let err = crate::update::AnnouncedUpdate::from(update)
            .confirm_duplicate(&[])
            .expect_err("targetVersionId 1 must fail the resolver duplicate-check");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    }

    /// Deterministic golden vector: the produced signed-update JSON matches a
    /// committed fixture byte-for-byte on every run. The fixed inputs are
    /// `SOURCE_SECRET_KEY_BYTES`, the source document deterministically
    /// generated from that key's DID, the `benign_patch` above, and
    /// targetVersionId 2. Signing is deterministic (sign_schnorr_no_aux_rand),
    /// so the bytes are stable.
    ///
    /// The committed fixture uses the four-context unsigned-update set.
    /// Assert a produced artifact equals a committed golden, or REWRITE the
    /// golden when `BLESS=1` is set. Hashes/bytes always flow through the
    /// real code path (`construct_signed_update` → `serde_json`), never
    /// hand-edited. Read and write both use runtime `std::fs` on the SAME path —
    /// deliberately NOT `include_str!` (compile-time embed), which cannot observe
    /// a runtime `fs::write` and would diverge across a stale build.
    ///
    /// NOTE: this helper is intentionally duplicated across the unit/integration
    /// boundary — `tests/conformance.rs` defines its own copy because a
    /// `#[cfg(test)]` helper in this crate cannot be shared into an external
    /// integration test crate.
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
            "{golden_path} drift — re-run `BLESS=1 cargo test` if the change is intended"
        );
    }

    #[test]
    fn golden_signed_update_bytes() {
        let (_did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction must succeed");

        let produced = serde_json::to_string_pretty(update.as_ref())
            .expect("signed update JSON serializes to pretty string");
        let golden_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/spec-form/golden-signed-update.json"
        );
        bless_or_assert(&produced, golden_path);
    }

    /// The second deterministic golden: the same benign v2 update over the
    /// same source DID as `golden-signed-update.json`, differing only in
    /// that the proof carries `expires` (and still no `created`). The client
    /// crate resolves this fixture end to end through its block-fetch path,
    /// where the announcing block's `mediantime` is checked against
    /// `expires`. Byte-exact so a proof-shape change surfaces here first.
    #[test]
    fn golden_signed_update_with_expires_bytes() {
        let expires = ts(1_700_003_600);
        let (_did, update) = signed_update_with_times(None, Some(expires));

        assert!(
            update.as_ref()["proof"]["expires"].is_string(),
            "proof must carry `expires`"
        );
        assert!(
            update.as_ref()["proof"].get("created").is_none(),
            "proof must not carry `created`"
        );

        let produced = serde_json::to_string_pretty(update.as_ref())
            .expect("signed update JSON serializes to pretty string");
        let golden_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/spec-form/signed-update-with-expires.json"
        );
        bless_or_assert(&produced, golden_path);

        Update::from_json_string(&produced).expect("the blessed wire form parses as an Update");
    }

    /// The cross-implementation fixture (`fixtures/js-crosscheck/
    /// signed-update.json`) is a negative fixture: a signed update whose patch
    /// carries non-ASCII keys, keys that share a prefix, and
    /// `n: 9007199254740993`, an integer no IEEE 754 double holds. RFC 8785
    /// writes that integer as `9007199254740992`, so one signature covers both
    /// texts: the file is exactly what the signer produces for
    /// `n: 9007199254740992`, with that one integer edited. Until updates that
    /// are not I-JSON were refused (RFC 8785 §3.1, §5), both texts verified
    /// and resolved to different documents.
    ///
    /// Checked here, with the fixed test key and no aux rand so the bytes are
    /// stable: the signer refuses `…993` before signing; for `…992` it
    /// produces the committed bytes with the one integer edited back
    /// (`BLESS=1` rewrites the file from them); the committed bytes are
    /// refused at the update parse boundary, and inside sidecar data when a
    /// signal announces them, although their JSON Document Hash is the `…992`
    /// update's;
    /// the `…992` update verifies against its source document and resolves to
    /// a document holding `9007199254740992`, the value the JS implementation
    /// holds once it has parsed the committed text; and a one-character change
    /// to its proofValue is rejected.
    #[test]
    fn golden_cross_implementation_signed_update_bytes() {
        const INEXACT: u64 = 9_007_199_254_740_993;
        const NEAREST: u64 = 9_007_199_254_740_992;
        let (_did, vm_id, initial, document) = source_documents();
        let patch_with = |n: u64| -> Patch {
            let mut ops = serde_json::to_value(benign_patch(&vm_id)).expect("a patch serializes");
            ops.as_array_mut()
                .expect("a patch is an array")
                .push(serde_json::json!({
                    "op": "add",
                    "path": "/crossCheck",
                    "value": {
                        "a b": 1,
                        "a": 2,
                        "a\"": 3,
                        "\u{e9}": "x",
                        "\u{1f600}": "y",
                        "\u{e000}": "z",
                        "n": n
                    }
                }));
            serde_json::from_value(ops).expect("a valid RFC 6902 op array")
        };
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        match document.construct_signed_update(
            patch_with(INEXACT),
            version,
            &vm_id,
            source_secret_key(),
        ) {
            Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
                let detail = e.rendered_detail();
                assert!(detail.contains("9007199254740993"), "{detail}");
            }
            other => panic!("expected InvalidDidUpdate for 2^53 + 1, got {other:?}"),
        }

        let update = document
            .construct_signed_update(patch_with(NEAREST), version, &vm_id, source_secret_key())
            .expect("the update holding 2^53 constructs");
        let produced = serde_json::to_string_pretty(update.as_ref())
            .expect("signed update JSON serializes to pretty string");
        assert_eq!(
            produced.matches("9007199254740992").count(),
            1,
            "the integer is the only run of those digits in the signed update"
        );
        let golden_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/js-crosscheck/signed-update.json"
        );
        bless_or_assert(
            &produced.replace("9007199254740992", "9007199254740993"),
            golden_path,
        );

        let committed_text = std::fs::read_to_string(golden_path)
            .unwrap_or_else(|e| panic!("read golden {golden_path}: {e}"));
        let refused = Update::from_json_string(&committed_text)
            .expect_err("the committed bytes are not I-JSON");
        assert_eq!(refused.code(), ErrorCode::InvalidDidUpdate, "{refused:?}");
        match crate::update::update_cause(&refused) {
            crate::update::Error::NotIJson(e) => {
                assert!(e.to_string().contains("9007199254740993"), "{e}");
            }
            other => panic!("the committed bytes are not I-JSON, got {other:?}"),
        }
        let committed: Value =
            serde_json::from_str(&committed_text).expect("the committed bytes are JSON");
        let sidecar = SidecarData::from_json_value(json!({ "updates": [committed] }))
            .expect("an entry that is not I-JSON does not refuse the sidecar");
        let announced = update.json_document_hash();
        let err = crate::resolver::tests::resolve_with_announced(&initial, sidecar, announced)
            .expect_err("the announced committed update is refused");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        let rendered = err.rendered_detail();
        assert!(
            rendered.starts_with(&format!(
                "update_hash={}: ",
                hex::encode(announced.as_bytes())
            )) && rendered.contains("9007199254740993"),
            "{rendered}"
        );

        let mut applied = initial.clone();
        applied
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("the update holding 2^53 verifies against its source document");
        let resolved = &applied.as_ref()["crossCheck"];
        assert_eq!(resolved["n"], json!(NEAREST));
        for key in ["a b", "a", "\u{1f600}"] {
            assert!(
                resolved.get(key).is_some(),
                "the resolved document carries the key {key:?}"
            );
        }

        let mut tampered = update.as_ref().clone();
        let proof_value = tampered["proof"]["proofValue"]
            .as_str()
            .expect("proofValue is a string")
            .to_owned();
        let (head, last) = proof_value.split_at(proof_value.len() - 1);
        let replacement = if last == "2" { "3" } else { "2" };
        tampered["proof"]["proofValue"] = Value::String(format!("{head}{replacement}"));
        let tampered =
            Update::from_json_value(tampered).expect("a one-character proofValue change parses");
        match initial
            .clone()
            .apply_update(&tampered, &AnnouncingBlock::fixed())
        {
            Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
                assert_eq!(e.detail(), "update proof failed verification", "{e:?}");
                crate::error::assert_keeps_cause::<Btcr2Error>(&e);
            }
            other => panic!("expected InvalidDidUpdate for a changed proofValue, got {other:?}"),
        }
    }

    /// RFC 8785 §3.1: every document parse refuses an integer no double
    /// holds, at any depth, as `INVALID_DID_DOCUMENT` naming the integer;
    /// 2^53 itself, and a decimal literal, parse.
    #[test]
    fn a_document_holding_an_integer_no_double_holds_is_invalid() {
        for (label, n) in [
            ("2^53 + 1", json!(9_007_199_254_740_993u64)),
            ("-(2^53 + 1)", json!(-9_007_199_254_740_993i64)),
            ("u64::MAX", json!(u64::MAX)),
        ] {
            let mut json = valid_resolved_doc_json();
            json["service"][0]["extra"] = json!({ "nested": [n.clone()] });
            match Document::from_json_value(json.clone()) {
                Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
                    let detail = e.rendered_detail();
                    assert!(detail.contains(&n.to_string()), "{label}: {detail}");
                }
                other => panic!("{label}: expected InvalidDidDocument, got {other:?}"),
            }
            assert!(
                matches!(
                    InitialDocument::from_json_value(json),
                    Err(e) if e.code() == ErrorCode::InvalidDidDocument
                ),
                "{label}: the initial-document parse refuses it too"
            );
        }

        for n in [json!(9_007_199_254_740_992u64), json!(1.5)] {
            let mut json = valid_resolved_doc_json();
            json["service"][0]["extra"] = json!({ "nested": [n.clone()] });
            Document::from_json_value(json).unwrap_or_else(|e| panic!("{n} is I-JSON: {e}"));
        }
    }

    /// `1e400` has no finite double: refused by serde_json under default
    /// features, and by the document parse when serde_json's
    /// `arbitrary_precision` feature lets the text through. An error either
    /// way, never a panic.
    #[test]
    fn a_document_holding_a_number_with_no_finite_double_is_refused() {
        let mut json = valid_resolved_doc_json();
        json["service"][0]["extra"] = json!("@@VALUE@@");
        let text = serde_json::to_string(&json)
            .expect("a document serializes")
            .replace("\"@@VALUE@@\"", "1e400");
        match Document::from_json_string(&text) {
            Err(e) if cause_of::<serde_json::Error>(&e).is_some() => {
                assert_eq!(e.code(), ErrorCode::InvalidDidDocument, "{e:?}");
                assert!(e.rendered_detail().contains("number out of range"), "{e:?}");
            }
            Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
                let detail = e.rendered_detail();
                assert!(detail.contains("no finite IEEE 754 double"), "{detail}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// The signer refuses an update the resolver would refuse as not I-JSON:
    /// a `targetVersionId` of 2^53 + 1 passes every other construction check
    /// (the patch applies, the patched document parses), so this is the
    /// I-JSON check on the unsigned update, before anything is signed.
    #[test]
    fn construct_signed_update_refuses_a_target_version_id_no_double_holds() {
        let (_did, vm_id, _initial, document) = source_documents();
        let inexact = NonZeroU64::new(9_007_199_254_740_993).expect("non-zero");
        match document.construct_signed_update(
            benign_patch(&vm_id),
            inexact,
            &vm_id,
            source_secret_key(),
        ) {
            Err(e) if e.code() == ErrorCode::InvalidDidUpdate => {
                let detail = e.rendered_detail();
                assert!(
                    detail.contains("not I-JSON") && detail.contains("9007199254740993"),
                    "{detail}"
                );
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }

        let exact = NonZeroU64::new(9_007_199_254_740_992).expect("non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), exact, &vm_id, source_secret_key())
            .expect("a targetVersionId of 2^53 is I-JSON");
        assert_eq!(u64::from(update.target_version_id), 9_007_199_254_740_992);
    }

    /// The number check of every document parse keeps its refusal as the
    /// source: `INVALID_DID_DOCUMENT` with its own detail, the wire detail
    /// ending with the refusal, `Display` without it.
    #[test]
    fn document_number_check_keeps_its_cause() {
        let mut json = valid_resolved_doc_json();
        json["service"][0]["extra"] = json!(9_007_199_254_740_993u64);
        let err = Document::from_json_value(json).expect_err("2^53 + 1 is not I-JSON");
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{err:?}");
        assert_eq!(err.detail(), "the DID document is not I-JSON");
        let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
        assert!(
            matches!(cause, crate::jcs::Error::InexactInteger(_)),
            "{cause:?}"
        );
        assert!(
            err.rendered_detail().ends_with(&cause.to_string()),
            "{}",
            err.rendered_detail()
        );
    }

    /// A patch that writes an integer no double holds is refused when the
    /// update is built, and the number check's refusal stays reachable down
    /// the chain: the update error's cause is the document error, whose
    /// cause is the refusal. (A signed update carrying such a patch never
    /// parses, so the resolver cannot be handed one.)
    #[test]
    fn patched_document_number_check_keeps_its_cause() {
        let (_did, vm_id, _initial, document) = source_documents();
        let patch: Patch = serde_json::from_value(json!([
            {"op": "add", "path": "/n", "value": 9_007_199_254_740_993u64}
        ]))
        .expect("an add operation is a valid patch");
        let err = document
            .construct_signed_update(
                patch,
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                source_secret_key(),
            )
            .expect_err("the signer refuses the patched document");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(err.detail(), "patched document is non-conformant");
        let document_error = crate::error::assert_keeps_cause::<Btcr2Error>(&err);
        assert_eq!(document_error.code(), ErrorCode::InvalidDidDocument);
        assert_eq!(document_error.detail(), "the DID document is not I-JSON");
        let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(document_error);
        assert!(
            matches!(cause, crate::jcs::Error::InexactInteger(_)),
            "{cause:?}"
        );
        assert!(
            err.rendered_detail().ends_with(&cause.to_string()),
            "{}",
            err.rendered_detail()
        );
    }

    /// The I-JSON check on a constructed unsigned update, the bound check on
    /// a patch and the sidecar parse each keep their cause as the source.
    #[test]
    fn update_and_sidecar_refusals_keep_their_cause() {
        let (_did, vm_id, _initial, document) = source_documents();
        let inexact = NonZeroU64::new(9_007_199_254_740_993).expect("non-zero");
        let err = document
            .construct_signed_update(benign_patch(&vm_id), inexact, &vm_id, source_secret_key())
            .expect_err("a targetVersionId of 2^53 + 1 is not I-JSON");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(err.detail(), "the update is not I-JSON");
        crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);

        let err = document
            .construct_signed_update(
                root_copy_doubling_patch(),
                NonZeroU64::new(2).expect("2 is non-zero"),
                &vm_id,
                source_secret_key(),
            )
            .expect_err("the doubling patch is past the size bound");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert!(err.detail().starts_with("JSON Patch operation "), "{err:?}");
        let breach = crate::error::assert_keeps_cause::<crate::limits::LimitBreach>(&err);
        assert!(
            matches!(breach, crate::limits::LimitBreach::Size { .. }),
            "{breach:?}"
        );

        // Text that is not JSON keeps the walk's syntax error as its cause,
        // and that error keeps serde_json's.
        let err = SidecarData::from_json_str("{").expect_err("not JSON");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(err.detail(), "the sidecar is not JSON");
        crate::error::assert_keeps_cause::<crate::json::JsonSyntaxError>(&err);
        assert!(
            err.rendered_detail()
                .starts_with("the sidecar is not JSON: the JSON parser refused the text: "),
            "{}",
            err.rendered_detail()
        );

        // JSON that is not sidecar data keeps serde_json's error.
        let err = SidecarData::from_json_str("[]").expect_err("not sidecar data");
        assert_eq!(err.code(), ErrorCode::InvalidOptions, "{err:?}");
        assert_eq!(err.detail(), "the sidecar does not parse as sidecar data");
        crate::error::assert_keeps_cause::<serde_json::Error>(&err);
    }

    /// A `publicKeyMultibase` that is not a secp256k1 Multikey is
    /// `INVALID_DID_UPDATE` with the key decoder's refusal as the source.
    #[test]
    fn invoking_multikey_refusal_keeps_its_cause() {
        let err =
            decode_invoking_multikey(Some("not-a-multikey")).expect_err("no `z` multibase prefix");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            err.detail(),
            "the invoking verification method's publicKeyMultibase is not a secp256k1 Multikey"
        );
        crate::error::assert_keeps_cause::<crate::key::Error>(&err);
    }

    /// A `publicKeyMultibase` whose base58 does not decode is
    /// `INVALID_DID_UPDATE` with the key decoder's refusal as the source, and
    /// the chain and the wire detail reach the character that is not a base58
    /// digit.
    #[test]
    fn an_undecodable_public_key_multibase_keeps_the_base58_failure_in_the_chain() {
        let err = decode_invoking_multikey(Some("z0OIl")).expect_err("`0` is not a base58 digit");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            err.detail(),
            "the invoking verification method's publicKeyMultibase is not a secp256k1 Multikey"
        );
        let key_error = crate::error::assert_keeps_cause::<crate::key::Error>(&err);
        assert!(
            matches!(key_error, crate::key::Error::MultikeyBase58(_)),
            "{key_error:?}"
        );
        assert_eq!(
            cause_of::<crate::key::Base58Error>(&err),
            Some(&crate::key::Base58Error::InvalidCharacter {
                character: '0',
                position: 1,
            })
        );
        let detail = err.problem_details()["detail"].clone();
        let detail = detail.as_str().expect("the detail is a string");
        assert!(
            detail.ends_with(
                "failed to decode base58: character '0' at byte 1 is not a base58 digit"
            ),
            "{detail}"
        );
    }

    /// A `publicKeyMultibase` whose base58 decodes to more than any key
    /// encoding is refused as an update error, not a panic, before any
    /// signature is checked.
    #[test]
    fn a_hostile_public_key_multibase_is_refused_without_panicking() {
        let err = decode_invoking_multikey(Some(&format!("z{}", "1".repeat(133))))
            .expect_err("too long for a Multikey");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
    }

    /// the deterministically generated genesis document is
    /// spec-conformant on `@context`/`controller`, matching the migrated
    /// test-suite resolve vectors (the interop oracle) and the
    /// `key-based-initial-did-document-template.hbs` template:
    ///   (a) `@context` is exactly
    ///       `["https://www.w3.org/ns/did/v1.1","https://btcr2.dev/context/v1"]`,
    ///   (b) there is NO top-level `controller` key, and
    ///   (c) the per-verification-method `controller` is still present as a
    ///       string.
    #[test]
    fn deterministically_generate() {
        let secp = Secp256k1::new();
        let public_key = source_secret_key().as_inner().public_key(&secp);
        let did: Did = DidComponents::new(
            DidVersion::One,
            Network::Mutinynet,
            IdType::from(public_key),
        )
        .expect("mutinynet is a valid network")
        .try_into()
        .expect("version 1, mutinynet and a key id type encode to a valid DID");

        // Render the key-based template and parse it here rather than through
        // a shared fixture, so a rendered template that does not parse as a
        // conformant DID document fails this test.
        let document = match InitialDocument::from_did(&did, &ResolutionOptions::default()) {
            Ok(initial) => Document::from(initial),
            Err(e) => panic!("the rendered key-based template is not a conformant document: {e}"),
        };
        let json: Value = serde_json::from_str(
            &serde_json::to_string(document.as_ref()).expect("genesis document serializes to JSON"),
        )
        .expect("serialized genesis document parses as JSON value");

        // (a) @context is the exact two-element spec array, in order.
        assert_eq!(
            json["@context"],
            serde_json::json!([
                "https://www.w3.org/ns/did/v1.1",
                "https://btcr2.dev/context/v1"
            ]),
            "genesis @context must match the migrated resolve vectors"
        );

        // (b) no top-level controller (the .hbs template and vectors omit it).
        assert!(
            json.get("controller").is_none(),
            "genesis document must NOT emit a top-level controller"
        );

        // (c) the per-VM controller stays, and is a string (not an array).
        assert!(
            json["verificationMethod"][0]["controller"].is_string(),
            "the per-verification-method controller must remain a string"
        );
    }

    /// Build a minimal conformant key-based DID document JSON with a single
    /// verification method whose id is `vm_id` and whose public key is derived
    /// from `SOURCE_SECRET_KEY_BYTES`. Used by the capabilityInvocation-membership
    /// test which needs to manipulate the raw document shape.
    fn document_json(did: &Did, vm_id: &str) -> Value {
        let secp = Secp256k1::new();
        let public_key = source_secret_key().as_inner().public_key(&secp);
        let did_str = did.encode();
        serde_json::json!({
            "id": did_str,
            "@context": [DID_CORE_V1_1_CONTEXT, BTCR2_V1_CONTEXT],
            "controller": [did_str],
            "verificationMethod": [{
                "id": vm_id,
                "type": "Multikey",
                "controller": did_str,
                "publicKeyMultibase": public_key.to_multikey(),
            }],
            "authentication": [vm_id],
            "assertionMethod": [vm_id],
            "capabilityInvocation": [vm_id],
            "capabilityDelegation": [vm_id],
            "service": did_service_entries(did),
        })
    }

    /// A `verificationMethod` list holding one method, `#other`, with the key
    /// of [`source_secret_key`]: a document holding it in place of the
    /// method `capabilityInvocation` names has the signing key under another
    /// id, so only the dangling-reference check can refuse an update.
    fn signing_key_under_another_id(did: &Did) -> Value {
        let secp = Secp256k1::new();
        let same_key = source_secret_key()
            .as_inner()
            .public_key(&secp)
            .to_multikey();
        serde_json::json!([{
            "id": format!("{}#other", did.encode()),
            "type": "Multikey",
            "controller": did.encode(),
            "publicKeyMultibase": same_key,
        }])
    }

    /// The three default beacon services for `did`, in JSON form — reused so a
    /// hand-built document carries the beacons a generated one would.
    fn did_service_entries(did: &Did) -> Value {
        let resolution_options = ResolutionOptions::default();
        let initial = InitialDocument::from_did(did, &resolution_options)
            .expect("key DID generates its initial document");
        initial.as_ref()["service"].clone()
    }

    /// `proofValue` on a beacon-signalled update is
    /// attacker-influenceable — a tampered signature MUST be rejected by
    /// `apply_update`. This reuses the exact golden signed update
    /// (`source_documents()` + `construct_signed_update`, the same bytes
    /// `golden_signed_update_bytes` pins) and corrupts a single byte of the
    /// detached signature rather than minting a fresh update. This asserts
    /// REJECTION only — it neither creates nor re-blesses any golden vector.
    ///
    /// NOTE (error-code collapse): the corruption here keeps the proofValue a
    /// well-formed 64-byte base58-btc signature (decode → flip one signature byte →
    /// re-encode), so `multibase_decode` succeeds and the rejection lands one step
    /// deeper at BIP340 verification inside `data_integrity_verify_proof`, which
    /// reports it as `PROOF_VERIFICATION_ERROR` (`bip340_verify`);
    /// the resolve-path `apply_update` site wraps ANY proof-verification failure
    /// into the spec-uniform `INVALID_DID_UPDATE` (resolve.md:282), so this security
    /// regression test asserts `InvalidDidUpdate`. The rejection property (a tampered
    /// signature is refused) is unchanged — only the wire variant is spec-aligned.
    #[test]
    fn test_apply_update_rejects_corrupted_proof_value() {
        let (_did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        // The golden signed update (identical bytes to golden_signed_update_bytes).
        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction of the golden signed update must succeed");

        // Corrupt the signature: decode the base58-btc proofValue to its 64-byte
        // detached signature, flip one byte, re-encode. The result stays a valid
        // 64-byte base58-btc multibase string, so it reaches BIP340 verification.
        let (base, mut sig_bytes) = multibase::decode(&update.proof.proof_value.0)
            .expect("golden proofValue is valid multibase");
        assert_eq!(
            sig_bytes.len(),
            64,
            "detached Schnorr signature is 64 bytes"
        );
        sig_bytes[10] ^= 0x01;
        let corrupted_proof_value = multibase::encode(base, &sig_bytes);

        // Rewrite the proofValue in the update JSON and re-parse via the real
        // parse path, so the tampered signature flows through apply_update exactly
        // as an attacker-supplied one would.
        let mut json = update.as_ref().clone();
        json["proof"]["proofValue"] = Value::String(corrupted_proof_value);
        let corrupted = Update::from_json_value(json)
            .expect("a proofValue-only byte flip stays well-formed enough to re-parse");

        // Apply against the same source document the update was built for.
        let mut target = InitialDocument::from_did(&_did, &ResolutionOptions::default())
            .expect("key DID regenerates its initial document");
        let err = target
            .apply_update(&corrupted, &AnnouncingBlock::fixed())
            .expect_err("a corrupted-proofValue update must be rejected");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {}
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// resolve.md:282: a proof-verification failure raised on the resolve
    /// path inside `apply_update` MUST surface as `INVALID_DID_UPDATE`, not the
    /// cryptosuite's `PROOF_VERIFICATION_ERROR`. This pins the wire-code collapse at the
    /// `data_integrity_verify_proof` apply site. A find-refs scope check confirmed
    /// `apply_update` has one production caller (the resolver resolve path), so the
    /// collapse costs no non-resolve caller its granular variant.
    #[test]
    fn apply_update_bad_proof_surfaces_invalid_did_update() {
        let (did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        // A structurally valid signed update whose signature is then invalidated.
        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("construction of the signed update must succeed");

        // Replace the detached Schnorr signature with a well-formed 64-byte all-zero
        // signature: valid multibase (reaches BIP340 verification) but never a valid
        // signature over this update, so verification fails at the apply site.
        let (base, _sig) = multibase::decode(&update.proof.proof_value.0)
            .expect("golden proofValue is valid multibase");
        let bad_proof_value = multibase::encode(base, [0u8; 64]);

        let mut json = update.as_ref().clone();
        json["proof"]["proofValue"] = Value::String(bad_proof_value);
        let bad_update = Update::from_json_value(json)
            .expect("a proofValue-only swap stays well-formed enough to re-parse");

        let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("key DID regenerates its initial document");
        let err = target
            .apply_update(&bad_update, &AnnouncingBlock::fixed())
            .expect_err("an update whose proof fails verification must be rejected");
        assert_eq!(
            err.code(),
            ErrorCode::InvalidDidUpdate,
            "resolve-path proof-verify failure must surface INVALID_DID_UPDATE, got: {err:?}"
        );
    }

    /// The array the emitter carried before the spec pinned the update
    /// `@context`; the negative case for the resolve-side check.
    fn pre_pin_context() -> Value {
        serde_json::json!([
            "https://w3id.org/security/v2",
            "https://w3id.org/zcap/v1",
            "https://w3id.org/json-ld-patch/v1",
            "https://btcr2.dev/context/v1"
        ])
    }

    /// Re-parse a mutated signed update and apply it to a fresh copy of the
    /// source document, returning the rejection.
    fn apply_mutated(did: &Did, json: Value) -> Btcr2Error {
        let update = Update::from_json_value(json).expect("a context swap still re-parses");
        let mut target = InitialDocument::from_did(did, &ResolutionOptions::default())
            .expect("key DID regenerates its initial document");
        target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("a mutated update must be rejected")
    }

    /// resolve.md "Check update.proof": an update whose `@context` is the old
    /// array, the pinned URLs reordered, or a strict prefix of them is rejected
    /// by `apply_update` with `INVALID_DID_UPDATE`. The proof is otherwise
    /// intact, so the rejection is the context check, not the signature.
    #[test]
    fn apply_update_rejects_unpinned_context() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction of the signed update must succeed");

        let mut reversed: Vec<&str> = UPDATE_CONTEXT.to_vec();
        reversed.reverse();
        let mutations: [(&str, Value); 3] = [
            ("old array", pre_pin_context()),
            ("reversed", serde_json::json!(reversed)),
            ("three elements", serde_json::json!(&UPDATE_CONTEXT[..3])),
        ];
        for (label, context) in mutations {
            let mut json = update.as_ref().clone();
            json["@context"] = context;
            let err = apply_mutated(&did, json);
            match err {
                e if e.code() == ErrorCode::InvalidDidUpdate => {
                    let msg = e.detail();
                    assert!(
                        msg.contains("@context"),
                        "{label}: message must name @context, got: {msg}"
                    )
                }
                other => panic!("{label}: expected InvalidDidUpdate, got {other:?}"),
            }
        }
    }

    /// resolve.md "Check update.proof": a proof whose `@context` differs from
    /// the pinned array — the update's own is left correct — is rejected by
    /// `apply_update` with `INVALID_DID_UPDATE` naming the proof.
    #[test]
    fn apply_update_rejects_proof_context_mismatch() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction of the signed update must succeed");

        let mut json = update.as_ref().clone();
        json["proof"]["@context"] = pre_pin_context();
        let err = apply_mutated(&did, json);
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("proof @context"),
                    "message must name the proof @context, got: {msg}"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// A `DateTime<Utc>` from a unix timestamp (seconds).
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("in-range unix timestamp")
    }

    /// A validly signed benign update over the source document whose proof
    /// carries the given `created` / `expires`; the construct path never sets
    /// either, so the proof is assembled through the test signer.
    fn signed_update_with_times(
        created: Option<DateTime<Utc>>,
        expires: Option<DateTime<Utc>>,
    ) -> (Did, Update) {
        let (did, vm_id, _initial, document) = source_documents();
        let patch = benign_patch(&vm_id);
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let (unsigned, _source_hash, _target_hash) = document
            .construct_unsigned_update(&patch, version)
            .expect("unsigned update constructs against the source document");
        let update = crate::test_signing::sign_unsigned_update_for_test(
            &unsigned,
            &did,
            &vm_id,
            &source_secret_key(),
            created,
            expires,
        );
        (did, update)
    }

    /// A validly signed update whose proof carries the given `created` /
    /// `expires`, applied to a fresh initial document against `block`.
    fn apply_with_times(
        created: Option<DateTime<Utc>>,
        expires: Option<DateTime<Utc>>,
        block: &AnnouncingBlock,
    ) -> Result<(), Btcr2Error> {
        let (did, update) = signed_update_with_times(created, expires);
        let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("key DID regenerates its initial document");
        target.apply_update(&update, block)
    }

    /// resolve.md "Check update.proof": `proofPurpose` must equal
    /// `capabilityInvocation`. The proof is otherwise intact, so the
    /// rejection names proofPurpose, not a later check.
    #[test]
    fn apply_update_rejects_non_capability_invocation_proof_purpose() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction of the signed update must succeed");

        let mut json = update.as_ref().clone();
        json["proof"]["proofPurpose"] = Value::String("assertionMethod".into());
        let err = apply_mutated(&did, json);
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("proofPurpose"),
            "expected the proofPurpose rejection, got {err:?}"
        );
    }

    /// resolve.md "Check update.proof": `capabilityAction` must equal `Write`.
    #[test]
    fn apply_update_rejects_non_write_capability_action() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction of the signed update must succeed");

        let mut json = update.as_ref().clone();
        json["proof"]["capabilityAction"] = Value::String("Read".into());
        let err = apply_mutated(&did, json);
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("capabilityAction"),
            "expected the capabilityAction rejection, got {err:?}"
        );
    }

    /// resolve.md "Check update.proof": `capability` must equal the root
    /// capability URN of the DID being resolved. A well-formed URN for a
    /// different DID is rejected before any signature work.
    #[test]
    fn apply_update_rejects_foreign_root_capability() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction of the signed update must succeed");

        let mut json = update.as_ref().clone();
        json["proof"]["capability"] = Value::String(
            "urn:zcap:root:did%3Abtcr2%3Ak1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
                .into(),
        );
        let err = apply_mutated(&did, json);
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err.detail().contains("root capability URN"),
            "expected the root-capability rejection, got {err:?}"
        );
    }

    /// resolve.md "Check update.proof": `created` after the announcing block's
    /// header timestamp is rejected.
    #[test]
    fn apply_update_rejects_created_after_block_header_time() {
        let err = apply_with_times(Some(ts(1_700_000_001)), None, &AnnouncingBlock::fixed())
            .expect_err("a proof created after the block header time must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("created is after"),
            "expected the created rejection, got {err:?}"
        );
    }

    /// resolve.md "Check update.proof": `expires` before the announcing block's
    /// `mediantime` is rejected.
    #[test]
    fn apply_update_rejects_expires_before_block_mediantime() {
        let err = apply_with_times(None, Some(ts(1_699_996_399)), &AnnouncingBlock::fixed())
            .expect_err("a proof expired before the block mediantime must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err
                    .detail()
                    .contains("expires is before the announcing block"),
            "expected the expires-before-mediantime rejection, got {err:?}"
        );
    }

    /// resolve.md "Check update.proof": `expires` before `created` is rejected
    /// even when each is individually inside the block's bounds.
    #[test]
    fn apply_update_rejects_expires_before_created() {
        let err = apply_with_times(
            Some(ts(1_699_999_000)),
            Some(ts(1_699_998_000)),
            &AnnouncingBlock::fixed(),
        )
        .expect_err("a proof that expires before it was created must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err.detail().contains("expires is before proof created"),
            "expected the expires-before-created rejection, got {err:?}"
        );
    }

    /// The `expires` check is unconditional when the value is present, so a
    /// caller that has not obtained the block's mediantime cannot skip it:
    /// the proof is rejected (fail-closed), never silently accepted.
    #[test]
    fn apply_update_rejects_expires_when_mediantime_unavailable() {
        let block = AnnouncingBlock {
            timestamp: ts(1_700_000_000),
            mediantime: None,
        };
        let err = apply_with_times(None, Some(ts(1_700_003_600)), &block)
            .expect_err("a proof carrying expires must be rejected without a mediantime");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err.detail().contains("mediantime is not available"),
            "expected the fail-closed rejection, got {err:?}"
        );
    }

    /// Happy path: `created` at or before the header timestamp and `expires`
    /// at or after the mediantime apply. The comparisons are strict, so equal
    /// timestamps pass on both bounds; the two equalities are checked in
    /// separate updates because the fixed block's mediantime precedes its
    /// header time, and a single proof with both would expire before it was
    /// created.
    #[test]
    fn apply_update_accepts_proof_times_inside_the_block_bounds() {
        let block = AnnouncingBlock::fixed();
        let cases = [
            (
                Some(ts(1_699_999_000)),
                Some(ts(1_700_003_600)),
                "proof times strictly inside the block bounds apply",
            ),
            (
                Some(ts(1_700_000_000)),
                None,
                "created equal to the header timestamp applies",
            ),
            (
                None,
                Some(ts(1_699_996_400)),
                "expires equal to the mediantime applies",
            ),
        ];
        for (created, expires, what) in cases {
            let (did, update) = signed_update_with_times(created, expires);
            let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
                .expect("key DID regenerates its initial document");
            target.apply_update(&update, &block).expect(what);
            assert_eq!(target.hash().unwrap(), update.target_hash, "{what}");
        }
    }

    /// A rejected update leaves the document exactly as it was, whether the
    /// rejection happens before the patch (proofPurpose) or after it (target
    /// hash mismatch, where the signature verifies and the patch applies to
    /// the clone before the hash check fails).
    #[test]
    fn apply_update_failure_after_patch_leaves_document_unchanged() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let unsigned = UnsecuredUpdate::construct(
            &benign_patch(&vm_id),
            document.hash().unwrap(),
            Sha256Hash::from([0xAB; 32]),
            version,
        );
        let update = crate::test_signing::sign_unsigned_update_for_test(
            &unsigned,
            &did,
            &vm_id,
            &source_secret_key(),
            None,
            None,
        );

        let mut target = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("key DID regenerates its initial document");
        let before = target.clone();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("a validly signed update over the wrong target hash must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("target hash"),
            "expected the target-hash rejection, got {err:?}"
        );
        assert_eq!(target, before);
        assert_eq!(
            serde_json::to_string(target.as_ref()).expect("document serializes"),
            serde_json::to_string(before.as_ref()).expect("document serializes")
        );

        let good = document
            .construct_signed_update(benign_patch(&vm_id), version, &vm_id, source_secret_key())
            .expect("construction of the signed update must succeed");
        let mut json = good.as_ref().clone();
        json["proof"]["proofPurpose"] = Value::String("assertionMethod".into());
        let bad_purpose = Update::from_json_value(json).expect("a proofPurpose swap re-parses");
        let err = target
            .apply_update(&bad_purpose, &AnnouncingBlock::fixed())
            .expect_err("a proof whose purpose is not capabilityInvocation must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate && err.detail().contains("proofPurpose"),
            "expected the proofPurpose rejection, got {err:?}"
        );
        assert_eq!(target, before);
        assert_eq!(
            serde_json::to_string(target.as_ref()).expect("document serializes"),
            serde_json::to_string(before.as_ref()).expect("document serializes")
        );
    }

    /// Sign `patch` over the source document with a wrong targetHash, so the
    /// signature verifies and the patch is applied, and only the target hash
    /// check (which runs last) could reject it.
    fn signed_update_with_wrong_target_hash(patch: &Patch) -> (InitialDocument, Update) {
        let (did, vm_id, initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let unsigned = UnsecuredUpdate::construct(
            patch,
            document.hash().unwrap(),
            Sha256Hash::from([0xAB; 32]),
            version,
        );
        let update = crate::test_signing::sign_unsigned_update_for_test(
            &unsigned,
            &did,
            &vm_id,
            &source_secret_key(),
            None,
            None,
        );
        (initial, update)
    }

    /// 25 copies of the whole document, each into a new member (`/x0`,
    /// `/x1`, ...): each one doubles the document, so unchecked it would grow
    /// 2^25-fold. (Copying into the same member every time would replace it
    /// and grow the document only linearly.)
    fn root_copy_doubling_patch() -> Patch {
        let ops = (0..25)
            .map(|i| serde_json::json!({"op": "copy", "from": "", "path": format!("/x{i}")}))
            .collect();
        serde_json::from_value(Value::Array(ops))
            .expect("copy operations are a valid RFC 6902 patch")
    }

    /// Nest `/x` one level deeper with every three operations, up to 300.
    fn move_nesting_patch() -> Patch {
        let mut ops = vec![serde_json::json!({"op": "add", "path": "/x", "value": {}})];
        while ops.len() + 3 <= 300 {
            ops.push(serde_json::json!({"op": "add", "path": "/w", "value": {}}));
            ops.push(serde_json::json!({"op": "move", "from": "/x", "path": "/w/x"}));
            ops.push(serde_json::json!({"op": "move", "from": "/w", "path": "/x"}));
        }
        serde_json::from_value(Value::Array(ops)).expect("a valid RFC 6902 patch")
    }

    /// A key holder's update that copies the document into itself is refused
    /// once the document passes the size bound, after at most one doubling
    /// past it, and before the target hash is compared.
    #[test]
    fn apply_update_rejects_a_root_copy_doubling_patch_before_the_target_hash() {
        let (mut target, update) =
            signed_update_with_wrong_target_hash(&root_copy_doubling_patch());
        let before = target.clone();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("the doubling patch must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        let msg = err.rendered_detail();
        assert!(msg.contains("exceeds 262144 bytes"), "{msg}");
        assert!(!msg.contains("target hash"), "{msg}");
        let index: usize = msg
            .strip_prefix("JSON Patch operation ")
            .and_then(|rest| rest.split(':').next())
            .and_then(|i| i.parse().ok())
            .unwrap_or_else(|| panic!("the message names the operation: {msg}"));
        assert!(index < 12, "rejected after a few doublings, not 25: {msg}");
        assert_eq!(target, before);
    }

    /// Moving a subtree into a fresh container over and over nests it one
    /// level per round; the depth bound refuses it without recursing.
    #[test]
    fn apply_update_rejects_a_move_nesting_patch_before_the_target_hash() {
        let (mut target, update) = signed_update_with_wrong_target_hash(&move_nesting_patch());
        let before = target.clone();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("the nesting patch must be rejected");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err.rendered_detail().contains("deeper than 64")
                && !err.rendered_detail().contains("target hash"),
            "got {err:?}"
        );
        assert_eq!(target, before);
    }

    /// An update well inside the bounds (about 100 KB over 201 operations)
    /// is constructed and applied as before.
    #[test]
    fn apply_update_applies_a_large_bounded_patch() {
        let (_did, vm_id, initial, document) = source_documents();
        let mut ops = vec![serde_json::json!({"op": "add", "path": "/alsoKnownAs", "value": []})];
        for i in 0..200 {
            let uri = format!("https://example.com/{i:04}/{}", "a".repeat(480));
            ops.push(serde_json::json!({"op": "add", "path": "/alsoKnownAs/-", "value": uri}));
        }
        let patch: Patch = serde_json::from_value(Value::Array(ops)).expect("a valid patch");
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("a bounded patch is constructed");

        let mut applied = initial.clone();
        applied
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("a bounded patch applies");
        assert_eq!(applied.hash().unwrap(), update.target_hash);
        let size = crate::limits::jcs_len(applied.as_ref());
        assert!(
            size > 100_000 && size < crate::limits::MAX_DOCUMENT_BYTES,
            "{size}"
        );
        assert_eq!(update.target_version_id, version);
    }

    /// The write side refuses what the resolver would refuse, so an update
    /// that can never apply is never signed and announced.
    #[test]
    fn construct_signed_update_refuses_a_patch_past_the_document_bounds() {
        let (_did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let err = document
            .construct_signed_update(
                root_copy_doubling_patch(),
                version,
                &vm_id,
                source_secret_key(),
            )
            .expect_err("the doubling patch must be refused");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err.rendered_detail().contains("exceeds 262144 bytes"),
            "got {err:?}"
        );
        let err = document
            .construct_signed_update(move_nesting_patch(), version, &vm_id, source_secret_key())
            .expect_err("the nesting patch must be refused");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err.rendered_detail().contains("deeper than 64"),
            "got {err:?}"
        );
    }

    #[test]
    fn construct_signed_update_refuses_a_patch_over_the_operation_limit() {
        let (did, vm_id, _initial, document) = source_documents();
        let version = NonZeroU64::new(2).expect("2 is non-zero");
        let ops =
            vec![serde_json::json!({"op": "test", "path": "/id", "value": did.encode()}); 1001];
        let patch: Patch = serde_json::from_value(Value::Array(ops)).expect("a valid patch");
        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("1001 operations must be refused");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err.detail().contains("1001")
                && err.detail().contains("1000"),
            "got {err:?}"
        );
    }

    /// `count` Singleton beacon services under `did`, each at the P2WPKH
    /// address of its own fixed test key on `network`, none of them the
    /// address of a key the construction tests use.
    fn singleton_beacon_services(
        did: &str,
        count: usize,
        network: esploda::bitcoin::Network,
    ) -> Vec<Value> {
        let secp = Secp256k1::new();
        (0..count)
            .map(|i| {
                let seed = 100 + u8::try_from(i).expect("a small beacon count");
                let sk = secp256k1::SecretKey::from_slice(&[seed; 32]).expect("a valid key");
                let address = Address::p2wpkh(
                    &esploda::bitcoin::PublicKey::new(sk.public_key(&secp)),
                    network,
                )
                .expect("a compressed key yields P2WPKH");
                json!({
                    "id": format!("{did}#extraBeacon{i}"),
                    "type": "SingletonBeacon",
                    "serviceEndpoint": format!("bitcoin:{address}"),
                })
            })
            .collect()
    }

    /// A patch appending `count` Singleton beacons to the source document,
    /// which declares three (one per address type its key derives).
    fn beacon_adding_patch(did: &Did, count: usize) -> Patch {
        let ops: Vec<Value> =
            singleton_beacon_services(did.encode(), count, esploda::bitcoin::Network::Signet)
                .into_iter()
                .map(|beacon| json!({"op": "add", "path": "/service/-", "value": beacon}))
                .collect();
        serde_json::from_value(Value::Array(ops)).expect("a valid RFC 6902 op array")
    }

    /// Assert a beacon-limit refusal naming the declared count and the limit.
    fn assert_beacon_limit_refusal(err: &Btcr2Error, declared: usize) {
        assert_eq!(err.code(), ErrorCode::ResourceLimitExceeded, "{err:?}");
        let detail = err.detail();
        assert!(
            detail.contains(&declared.to_string())
                && detail.contains(&crate::resolver::MAX_BEACONS.to_string()),
            "the detail names the count and the limit: {detail}"
        );
        let details = err.problem_details();
        assert_eq!(
            details["type"],
            "https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded"
        );
    }

    /// An update whose patched document declares more beacons than this
    /// implementation's resolver processes would leave the DID unresolvable
    /// here once announced, so it is refused while the unsigned update is
    /// built — before any proof exists — and by the signing entry point.
    #[test]
    fn an_update_past_the_beacon_limit_is_refused_before_signing() {
        let (did, vm_id, _initial, document) = source_documents();
        assert_eq!(document.fields.service.len(), 3);
        let patch = beacon_adding_patch(&did, 30);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let err = document
            .construct_unsigned_update(&patch, version)
            .expect_err("33 beacons must be refused before signing");
        assert_beacon_limit_refusal(&err, 33);

        let err = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect_err("33 beacons must be refused");
        assert_beacon_limit_refusal(&err, 33);
    }

    /// An update reaching exactly the limit is constructed, signed and
    /// applies as any other update.
    #[test]
    fn an_update_reaching_the_beacon_limit_constructs() {
        let (did, vm_id, initial, document) = source_documents();
        let patch = beacon_adding_patch(&did, 29);
        let version = NonZeroU64::new(2).expect("2 is non-zero");

        let update = document
            .construct_signed_update(patch, version, &vm_id, source_secret_key())
            .expect("an update reaching 32 beacons constructs");
        let mut applied = initial.clone();
        applied
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect("the update applies to the prior document");
        assert_eq!(applied.fields.service.len(), crate::resolver::MAX_BEACONS);
        assert_eq!(applied.hash().unwrap(), update.target_hash);
    }

    /// An x1 genesis declaring `count` Singleton beacons on regtest.
    fn x1_genesis_with_beacons(count: usize) -> IntermediateDocument {
        let mut genesis = genesis_with_placeholder_in_an_endpoint();
        genesis["service"] = Value::Array(singleton_beacon_services(
            DID_PLACEHOLDER,
            count,
            esploda::bitcoin::Network::Regtest,
        ));
        IntermediateDocument::from_json_value(genesis, Network::Regtest)
            .expect("the genesis parses as an intermediate document")
    }

    /// The method allows any number of beacons, but a DID whose genesis
    /// declares more than this implementation's resolver processes would not
    /// resolve here, so creation refuses it and returns no DID.
    #[test]
    fn an_x1_genesis_past_the_beacon_limit_is_refused() {
        let result = InitialDocument::from_external_intermediate(
            x1_genesis_with_beacons(33),
            None,
            Some(Network::Regtest),
        );
        let Err(err) = result else {
            panic!(
                "expected a beacon-limit refusal and no DID, got {:?}",
                result.map(|(did, _)| did)
            );
        };
        assert_beacon_limit_refusal(&err, 33);
    }

    #[test]
    fn an_x1_genesis_at_the_beacon_limit_creates() {
        let (did, initial) = InitialDocument::from_external_intermediate(
            x1_genesis_with_beacons(32),
            None,
            Some(Network::Regtest),
        )
        .expect("a genesis declaring 32 beacons creates");
        assert!(did.encode().starts_with("did:btcr2:x1"), "{}", did.encode());
        assert_eq!(initial.fields.service.len(), crate::resolver::MAX_BEACONS);
    }

    #[test]
    fn apply_update_reports_the_index_of_the_failing_operation() {
        let patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/alsoKnownAs", "value": []},
            {"op": "add", "path": "/alsoKnownAs/-", "value": "https://example.com/a"},
            {"op": "remove", "path": "/doesNotExist"}
        ]))
        .expect("a valid patch");
        let (mut target, update) = signed_update_with_wrong_target_hash(&patch);
        let before = target.clone();
        let err = target
            .apply_update(&update, &AnnouncingBlock::fixed())
            .expect_err("the third operation fails");
        assert!(
            err.code() == ErrorCode::InvalidDidUpdate
                && err
                    .detail()
                    .contains("unable to apply JSON Patch: operation '/2'")
                && err.detail().contains("/doesNotExist"),
            "got {err:?}"
        );
        assert_eq!(target, before);
    }

    /// The failure kind json-patch reports is the source of the refusal; the
    /// operation's index and path stay in the own detail, and the wire detail
    /// reads as it did when the kind was formatted into the detail.
    #[test]
    fn a_failed_patch_operation_keeps_its_failure_kind_as_the_source() {
        let patch: Patch = serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/b", "value": 2},
            {"op": "remove", "path": "/doesNotExist"}
        ]))
        .expect("a valid patch");
        let mut doc = serde_json::json!({"a": 1});
        let err = apply_patch_bounded(&mut doc, &patch.0).expect_err("the remove fails");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate);
        assert_eq!(
            err.detail(),
            "unable to apply JSON Patch: operation '/1' failed at path '/doesNotExist'"
        );
        let kind = crate::error::assert_keeps_cause::<json_patch::PatchErrorKind>(&err);
        assert!(
            matches!(kind, json_patch::PatchErrorKind::InvalidPointer),
            "{kind:?}"
        );
        assert_eq!(
            err.problem_details()["detail"],
            "unable to apply JSON Patch: operation '/1' failed at path '/doesNotExist': path is invalid"
        );
    }

    /// A signed update that cannot be assembled keeps the reason: the proof's
    /// serializer error, or the parser's refusal of the assembled update.
    #[test]
    fn assembling_a_signed_update_keeps_the_cause_of_each_failure() {
        struct Unserializable;
        impl serde::Serialize for Unserializable {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("refused"))
            }
        }

        let err = assemble_signed_update(serde_json::json!({"patch": []}), &serde_json::json!({}))
            .expect_err("an update without its members does not parse");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate);
        assert_eq!(err.detail(), "constructed signed update failed to parse");
        let cause = crate::error::assert_keeps_cause::<Btcr2Error>(&err);
        assert_eq!(cause.code(), ErrorCode::InvalidDidUpdate);
        assert!(
            err.problem_details()["detail"]
                .as_str()
                .expect("a string detail")
                .contains("object key `sourceHash` does not exist"),
            "{err:?}"
        );

        let err = assemble_signed_update(serde_json::json!({}), &Unserializable)
            .expect_err("the proof does not serialize");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate);
        assert_eq!(err.detail(), "failed to serialize proof");
        crate::error::assert_keeps_cause::<serde_json::Error>(&err);
        assert!(
            err.problem_details()["detail"]
                .as_str()
                .expect("a string detail")
                .ends_with("refused"),
            "{err:?}"
        );
    }

    /// A resolution result is an owned value a caller may keep and hand out
    /// copies of; the copy carries every field of the original.
    #[test]
    fn resolution_result_clone_is_field_equal() {
        use crate::key::KeyPair;
        use chrono::TimeZone as _;

        let id_type = IdType::from(KeyPair::generate().public_key);
        let did: Did = DidComponents::new(DidVersion::One, Network::Regtest, id_type)
            .expect("regtest is a valid network")
            .try_into()
            .expect("version 1 + regtest + key id type encode to a valid did");
        let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("key-based DID deterministically generates its initial document");

        let original = ResolutionResult {
            resolution_metadata: ResolutionMetadata {
                content_type: Some("application/did".to_string()),
            },
            document: Document::from(initial),
            document_metadata: DocumentMetadata {
                version_id: NonZeroU64::new(7).expect("7 is non-zero"),
                confirmations: 3,
                deactivated: true,
                updated: Some(Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap()),
            },
        };

        let copy = original.clone();

        assert_eq!(
            copy.resolution_metadata.content_type,
            original.resolution_metadata.content_type
        );
        assert_eq!(copy.document, original.document);
        assert_eq!(
            copy.document_metadata.version_id,
            original.document_metadata.version_id
        );
        assert_eq!(
            copy.document_metadata.confirmations,
            original.document_metadata.confirmations
        );
        assert_eq!(
            copy.document_metadata.deactivated,
            original.document_metadata.deactivated
        );
        assert_eq!(
            copy.document_metadata.updated,
            original.document_metadata.updated
        );
    }
}
