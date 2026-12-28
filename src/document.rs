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
pub(crate) mod tests;
