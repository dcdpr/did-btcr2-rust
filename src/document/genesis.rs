//! Initial documents: generated from a key DID, or taken from a genesis document that matches the DID's hash.

use super::signed_update::ids_with_different_methods;
use super::{
    BTCR2_V1_CONTEXT, DID_CORE_V1_1_CONTEXT, DID_PLACEHOLDER, Document, DocumentFields,
    DocumentMode, Error, InitialDocument, IntermediateDocument, ResolutionOptions, document_value,
};
use crate::beacon::{Beacon, BeaconType};
use crate::canonical_hash::CanonicalHash;
use crate::error::{Btcr2Error, ErrorCode};
use crate::identifier::{Did, DidComponents, DidVersion, IdType, Network, Sha256Hash};
use crate::key::PublicKeyExt as _;
use crate::limits;
use crate::resolver::MAX_BEACONS;
use esploda::bitcoin::Address;
use serde_json::{Value, json};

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
pub(super) fn check_genesis_id(initial: &InitialDocument, did: &Did) -> Result<(), Btcr2Error> {
    if initial.fields.id != *did {
        return Err(Btcr2Error::invalid_did_document(format!(
            "the genesis document's id is `{}` after placeholder substitution, not the DID `{}`",
            initial.fields.id.encode(),
            did.encode()
        )));
    }
    Ok(())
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
pub(super) fn genesis_not_supplied(genesis_hash: Sha256Hash) -> Btcr2Error {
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
            known_hash: None,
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
    ///
    /// A genesis document in which an id names two verification methods that
    /// are different as JSON, or is ambiguous to invoke, is refused as
    /// `INVALID_DID_DOCUMENT`. This is this implementation's own rule: the
    /// method allows the document, and the resolver accepts the DID.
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

        // The DID commits to the genesis document for good, so none is created
        // over one with two different methods under one id, or with an id no
        // proof can invoke. Judged on the substituted document, where every id
        // has its final form.
        let different = ids_with_different_methods(&initial_document.json_data, &did)?;
        if let Some(id) = different.first() {
            return Err(Btcr2Error::invalid_did_document(format!(
                "the genesis document has more than one verification method with the id {}; this \
                 implementation does not create the DID",
                limits::shown(id, limits::SHOWN_TEXT_CHARS)
            )));
        }
        if let Some(id) = initial_document.fields.ids_ambiguous_to_invoke().first() {
            return Err(Btcr2Error::invalid_did_document(format!(
                "the verificationMethod id {} is ambiguous to invoke in the genesis document; \
                 this implementation does not create the DID",
                limits::shown(id, limits::SHOWN_TEXT_CHARS)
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
    pub(super) fn external_genesis(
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
    pub(super) fn sidecar_initial_validation(
        &self,
        did: &Did,
        hash: Sha256Hash,
    ) -> Result<Self, Btcr2Error> {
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
}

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
pub(super) fn replace_text(text: &str, from: &str, to: &str) -> Result<Value, Btcr2Error> {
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
