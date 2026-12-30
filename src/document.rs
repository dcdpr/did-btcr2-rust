//! Panic-sweep policy: legitimately fallible sites use Result;
//! type-system-guaranteed sites use `.expect("<invariant>")` with a structural
//! justification. Test code is exempted via clippy.toml's `allow-unwrap-in-tests`.

use crate::beacon::Beacon;
use crate::canonical_hash::CanonicalHash;
use crate::error::Btcr2Error;
use crate::identifier::{Did, DidComponents, Sha256Hash};
use crate::verification::{VerificationMethod, VerificationRelationship};
use crate::{json_tools, limits, resolver::Resolver};
use onlyerror::Error;
use serde_json::Value;

pub(crate) use did_url::absolutize_did_url;
use fields::DocumentMode;
use genesis::GenesisSource;
pub use resolution::{
    DocumentMetadata, ResolutionMetadata, ResolutionOptions, ResolutionResult, SidecarData,
};
pub(crate) use signed_update::AnnouncingBlock;

mod did_url;
mod fields;
mod genesis;
mod resolution;
mod signed_update;

const DID_CORE_V1_1_CONTEXT: &str = "https://www.w3.org/ns/did/v1.1";
const BTCR2_V1_CONTEXT: &str = "https://btcr2.dev/context/v1";

// The genesis-document placeholder DID. Externally-prepared intermediate
// documents are authored with this placeholder in every `id` position; binding
// to a real DID substitutes it for the encoded `did:btcr2:…` string. Spec:
// did-btcr2/src/data-structures.md:90-91, terminology.md:148-149.
const DID_PLACEHOLDER: &str = "did:btcr2:_";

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
    ///
    /// A document that repeats an entry is refused too. DID Core 1.1 defines
    /// `verificationMethod`, the verification relationships (`keyAgreement`
    /// included), `service`, `alsoKnownAs` and a `controller` array as sets, and
    /// Controlled Identifiers 1.0 §2.1.4 forbids two services with one `id`:
    ///
    /// - verification method references and service ids are compared after they
    ///   are resolved against the document's `id`, so `#key` beside `<did>#key`
    ///   is a repeat;
    /// - verification method and service objects are compared as JSON;
    /// - `alsoKnownAs` and `controller` strings are compared as written.
    ///
    /// Two different verification methods with one `id`, an embedded method
    /// beside a reference to its `id`, and a non-beacon service without an `id`
    /// that no other service equals are accepted.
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
    /// `<did>/initialP2WPKH`, and fragments are case-sensitive. A document that
    /// declares one id twice does not parse, so at most one beacon is yielded.
    /// A caller holding a [`ServiceId`](crate::beacon::ServiceId) compares it
    /// with `==` instead. No I/O is performed.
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
///
/// Two documents are equal when their content is. A document that updates were
/// applied to also keeps its hash; the hash follows from the content, so
/// whether it is known is not part of the document's value.
#[derive(Clone, Debug)]
pub struct InitialDocument {
    pub(crate) fields: DocumentFields<Did>,
    json_data: Value,
    /// The hash of `json_data`, when `apply_update` has computed it; read it
    /// through `known_or_computed_hash`. Code that changes `json_data` must set
    /// this to the new hash, or to `None`.
    known_hash: Option<Sha256Hash>,
}

impl PartialEq for InitialDocument {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields && self.json_data == other.json_data
    }
}

impl Eq for InitialDocument {}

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

#[cfg(test)]
pub(crate) mod tests;
