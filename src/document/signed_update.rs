//! Updates of a document: building, signing and deactivating, and applying an announced one.

use super::fields::{METHOD_SETS, array_entries, object_text};
use super::{Document, DocumentFields, InitialDocument, absolutize_did_url};
use crate::canonical_hash::CanonicalHash as _;
use crate::cryptosuite::CryptoSuite;
use crate::error::Btcr2Error;
use crate::identifier::{Did, Sha256Hash};
use crate::key::{PublicKey, PublicKeyExt as _};
use crate::limits;
use crate::resolver::MAX_BEACONS;
use crate::update::{UnsecuredUpdate, Update};
use crate::verification::{
    EmbeddedVerificationMethod, VerificationMethod, VerificationMethodId, VerificationRelationship,
};
use crate::zcap::derive_root_capability;
use crate::zcap::proof::{CryptoSuiteName, ProofInner, ProofPurpose, ProofType};
use chrono::{DateTime, Utc};
use json_patch::{Patch, PatchOperation};
use serde_json::Value;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

/// Rejects an update whose patch changes the DID document `id`.
///
/// The DID document identifier is immutable across an update (update.md
/// identifier immutability). The comparison is between the document before
/// and after the patch, not against the DID: on resolve, the document a
/// resolution starts from already has the DID as its `id`
/// ([`check_genesis_id`](super::genesis::check_genesis_id) on the x1 paths, the rendered template for k1), so an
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
pub(super) fn apply_patch_bounded(
    doc: &mut Value,
    ops: &[PatchOperation],
) -> Result<(), Btcr2Error> {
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
/// through [`Update::from_json_value`] so the result is exactly what a verifier reads, and
/// returned only once its proof verifies with `public_key`, by the verifier
/// [`InitialDocument::apply_update`] uses. An announced update cannot be withdrawn, so a proof
/// that does not verify has to be found before the caller gets the update. A failure here is an
/// inconsistency in the update just built; its cause is kept as the source.
pub(super) fn assemble_signed_update(
    mut signed_json: Value,
    proof: &impl serde::Serialize,
    public_key: PublicKey,
) -> Result<Update, Btcr2Error> {
    if let Value::Object(map) = &mut signed_json {
        map.insert(
            "proof".to_string(),
            serde_json::to_value(proof).map_err(|e| {
                Btcr2Error::invalid_did_update("failed to serialize proof").with_source(e)
            })?,
        );
    }
    let update = Update::from_json_value(signed_json).map_err(|e| {
        Btcr2Error::invalid_did_update("constructed signed update failed to parse").with_source(e)
    })?;
    let purpose = ProofPurpose::CapabilityInvocation;
    match CryptoSuite.data_integrity_verify_proof(public_key, &update, &purpose) {
        Ok(()) => Ok(update),
        Err(e) => Err(Btcr2Error::invalid_did_update(
            "the constructed update's proof does not verify",
        )
        .with_source(e)),
    }
}

/// What the proof check reads of a verification method ([`check_invoking_method`]),
/// as the document writes it. Two methods equal in these three members are one
/// method to a proof, whatever else their objects hold.
#[derive(Clone, Copy, PartialEq, Eq)]
struct InvokedMethod<'a> {
    type_: &'a str,
    controller: &'a str,
    public_key_multibase: Option<&'a str>,
}

impl<'a> From<&'a VerificationMethod> for InvokedMethod<'a> {
    fn from(method: &'a VerificationMethod) -> Self {
        Self {
            type_: &method.type_,
            controller: &method.controller,
            public_key_multibase: method.public_key_multibase.as_deref(),
        }
    }
}

impl<'a> From<&'a EmbeddedVerificationMethod> for InvokedMethod<'a> {
    fn from(method: &'a EmbeddedVerificationMethod) -> Self {
        Self {
            type_: &method.type_,
            controller: &method.controller,
            public_key_multibase: method.public_key_multibase.as_deref(),
        }
    }
}

/// What the `capabilityInvocation` entries that identify one id find.
#[derive(Clone, Copy)]
enum Invocation<'a> {
    /// One method: every match is equal to it.
    Method(InvokedMethod<'a>),
    /// Nothing: a reference no `verificationMethod` entry has the id of.
    Dangling,
    /// Matches that differ, or a method beside a reference that finds none.
    Ambiguous,
}

impl Invocation<'_> {
    /// Adds what one more match of `id` finds. The order of the matches does
    /// not change the outcome.
    fn add<'a>(found: &mut BTreeMap<String, Invocation<'a>>, id: String, next: Invocation<'a>) {
        found
            .entry(id)
            .and_modify(|known| {
                *known = match (*known, next) {
                    (Invocation::Method(a), Invocation::Method(b)) if a == b => next,
                    (Invocation::Dangling, Invocation::Dangling) => next,
                    _ => Invocation::Ambiguous,
                }
            })
            .or_insert(next);
    }
}

impl DocumentFields<Did> {
    /// For each id a `capabilityInvocation` entry has, resolved against the
    /// document `id`, what the id finds. An embedded method stands for itself;
    /// a reference stands for every `verificationMethod` entry with its id.
    ///
    /// The one matching of an id to the methods it invokes:
    /// [`Self::invoking_public_key`] and [`Self::ids_ambiguous_to_invoke`] both
    /// read it. `verificationMethod` is indexed once, not scanned per entry,
    /// because the document's author chooses the length of both lists.
    fn invocations(&self) -> BTreeMap<String, Invocation<'_>> {
        let resolve = |id: &VerificationMethodId| absolutize_did_url(&id.0, &self.id);

        let mut methods = BTreeMap::new();
        for method in &self.verification_method {
            let found = Invocation::Method(method.into());
            Invocation::add(&mut methods, resolve(&method.id), found);
        }

        let mut invoked = BTreeMap::new();
        for entry in &self.capability_invocation {
            let (id, found) = match entry {
                VerificationRelationship::Embedded(method) => {
                    (resolve(&method.id), Invocation::Method(method.into()))
                }
                VerificationRelationship::Reference(reference) => {
                    let id = resolve(reference);
                    let found = methods.get(&id).copied().unwrap_or(Invocation::Dangling);
                    (id, found)
                }
            };
            Invocation::add(&mut invoked, id, found);
        }
        invoked
    }

    /// The ids, resolved against the document `id`, that
    /// [`Self::invoking_public_key`] refuses as ambiguous.
    pub(super) fn ids_ambiguous_to_invoke(&self) -> BTreeSet<String> {
        self.invocations()
            .into_iter()
            .filter(|(_, found)| matches!(found, Invocation::Ambiguous))
            .map(|(id, _)| id)
            .collect()
    }

    /// The single definition of the capabilityInvocation lookup, shared by both
    /// the construction primitive (`Document::construct_signed_update`) and the
    /// resolve path (`InitialDocument::apply_update`) so the spec rule has one
    /// home and cannot drift between the two sides.
    ///
    /// Returns the public key of the method that this document's
    /// `capabilityInvocation` set gives for `verification_method` (a proof's
    /// `verificationMethod`, or the id a caller wants to sign with): only a key
    /// the document authorized to invoke its root capability may sign an
    /// update. A reference entry identifies the id when the two DID URLs are
    /// equal; an embedded verification method object identifies it when the
    /// object's `id` is equal. Every DID URL is resolved against the document
    /// `id` (`absolutize_did_url`) before comparison, so a relative reference
    /// such as `#key-0` on either side compares equal to its absolute form.
    ///
    /// Every entry that identifies the id counts: an embedded object as itself,
    /// a reference as each `verificationMethod` entry with its id.
    ///
    /// - Matches equal in `type`, `controller` and `publicKeyMultibase` are one
    ///   method, because every reading of the specification then gives one key.
    ///   So a reference beside an embedded copy of its method can be invoked.
    /// - Matches that differ are refused: the specification does not say which
    ///   method is meant, and two resolvers could verify with different keys.
    /// - A reference that finds no method beside an embedded method with the id
    ///   is refused in either order, because one reading finds no method.
    /// - An embedded object with no reference beside it is read by itself
    ///   (did-btcr2/src/operations/resolve.md, Check `update.proof`), so a
    ///   `verificationMethod` entry with its id does not make it ambiguous.
    ///
    /// The invoking method is checked here, at the point of use
    /// (`check_invoking_method`). Its `type` must be `Multikey`, its
    /// `controller` this document's DID, and its `publicKeyMultibase` a
    /// secp256k1 Multikey (did-btcr2/src/operations/resolve.md:266-270, Check
    /// `update.proof`; did-btcr2/src/operations/update.md:94-98). So a
    /// method of another type, controller or key anywhere in the document
    /// never blocks parsing and is rejected as `INVALID_DID_UPDATE` only when
    /// a proof invokes it.
    ///
    /// Rejected with the spec-literal INVALID_DID_UPDATE
    /// (`ErrorCode::InvalidDidUpdate`) when no entry identifies the id, when
    /// the referenced verification method does not exist, when the id is
    /// ambiguous, or when the method fails a check — matching update.md
    /// (construction) and resolve.md (resolution), the same code on both
    /// sides, so build and resolve refuse the same methods.
    pub(crate) fn invoking_public_key(
        &self,
        verification_method: &str,
    ) -> Result<PublicKey, Btcr2Error> {
        let target = absolutize_did_url(verification_method, &self.id);
        let found = self.invocations().remove(&target);

        match found {
            None => Err(Btcr2Error::invalid_did_update(
                "verificationMethod id not present in the capabilityInvocation set",
            )),
            Some(Invocation::Dangling) => Err(Btcr2Error::invalid_did_update(
                "capabilityInvocation references a verificationMethod id that is not present in \
                 the document",
            )),
            Some(Invocation::Ambiguous) => Err(Btcr2Error::invalid_did_update(format!(
                "the verificationMethod id {} is ambiguous: the capabilityInvocation set does \
                 not give one verification method for it",
                limits::shown(&target, limits::SHOWN_TEXT_CHARS)
            ))),
            Some(Invocation::Method(method)) => check_invoking_method(
                method.type_,
                method.controller,
                method.public_key_multibase,
                self.id.encode(),
            ),
        }
    }
}

/// The ids, resolved against `did`, that name two verification methods of
/// `document` that are different as JSON: `verificationMethod` entries, and
/// objects embedded in any verification relationship. The comparison is the one
/// that decides whether an entry is repeated ([`object_text`]), so copies that
/// differ in an extra member, or in the form of the `id`, are different.
///
/// Not the same ids as [`DocumentFields::ids_ambiguous_to_invoke`]: a proof may
/// invoke none of these methods, or may read them as one.
pub(super) fn ids_with_different_methods(
    document: &Value,
    did: &Did,
) -> Result<BTreeSet<String>, Btcr2Error> {
    let mut texts = BTreeMap::new();
    let mut different = BTreeSet::new();
    for entry in METHOD_SETS
        .into_iter()
        .flat_map(|property| array_entries(document, property))
    {
        // A reference has no members, and only `keyAgreement` may hold an
        // object without a string `id`.
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let text = object_text(entry)?;
        match texts.entry(absolutize_did_url(id, did)) {
            Entry::Vacant(first) => {
                first.insert(text);
            }
            Entry::Occupied(first) if *first.get() != text => {
                different.insert(first.key().clone());
            }
            Entry::Occupied(_) => {}
        }
    }
    Ok(different)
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
pub(super) fn decode_invoking_multikey(
    public_key_multibase: Option<&str>,
) -> Result<PublicKey, Btcr2Error> {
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

impl Document {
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
    /// An update that introduces an id with two verification methods that are
    /// different as JSON, or an id that is ambiguous to invoke
    /// ([`DocumentFields::invoking_public_key`]), is refused as
    /// `INVALID_DID_UPDATE`. This is this implementation's own rule: the
    /// method allows the document, and the resolver accepts it. An id that was
    /// already so in this document is not refused, so that the DID can still
    /// be updated and deactivated.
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

        // Two different methods under one id, or an id no proof can invoke,
        // cannot be withdrawn once announced, so an update that introduces
        // either is not built. What this document already has is left alone:
        // refusing it would lock the controller out of the DID.
        let different = |document: &Document| {
            ids_with_different_methods(&document.json_data, &document.fields.id).map_err(|e| {
                Btcr2Error::invalid_did_update("a DID document is not I-JSON").with_source(e)
            })
        };
        if let Some(id) = different(&target)?.difference(&different(self)?).next() {
            return Err(Btcr2Error::invalid_did_update(format!(
                "the updated DID document would have more than one verification method with the \
                 id {}; this implementation does not construct such an update",
                limits::shown(id, limits::SHOWN_TEXT_CHARS)
            )));
        }
        let ambiguous = target.fields.ids_ambiguous_to_invoke();
        if let Some(id) = ambiguous
            .difference(&self.fields.ids_ambiguous_to_invoke())
            .next()
        {
            return Err(Btcr2Error::invalid_did_update(format!(
                "the verificationMethod id {} would be ambiguous to invoke in the updated DID \
                 document; this implementation does not construct such an update",
                limits::shown(id, limits::SHOWN_TEXT_CHARS)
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
    ///      are resolved against the document `id` first). When several methods
    ///      match, they must have the same `type`, `controller` and
    ///      `publicKeyMultibase`; and
    ///   2. the public key derived from `secret_key` must equal the public key
    ///      of that method.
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
    /// The proof is verified, by the verifier resolution uses, before the
    /// update is returned; one that does not verify is `INVALID_DID_UPDATE`.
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
    /// An update after which an id names two verification methods that are
    /// different as JSON, or is ambiguous to invoke, is refused before signing
    /// as `INVALID_DID_UPDATE`, unless the id was already so in this document.
    /// The method allows such a document and the resolver accepts it; that this
    /// implementation does not construct the update is its own rule.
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

        assemble_signed_update(unsigned.as_ref().clone(), &proof, public_key)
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
    /// The document's hash: the one kept from the update that produced the
    /// document, or computed when none is kept.
    fn known_or_computed_hash(&self) -> Result<Sha256Hash, crate::jcs::Error> {
        self.known_hash.map_or_else(|| self.hash(), Ok)
    }

    /// Apply a signed update to this document on the resolve path
    /// (did-btcr2/src/operations/resolve.md, "Check update.proof" and
    /// "Apply update"). In order: refuse if deactivated; the update's
    /// `sourceHash` must be the hash of this document; require the update's
    /// and its proof's `@context` to be the pinned array; the proof's
    /// `proofPurpose` must be `capabilityInvocation`, its `capabilityAction`
    /// must be `Write`, and its `capability` must equal this DID's root
    /// capability URN; the proof's `verificationMethod` must be identified by
    /// a `capabilityInvocation` entry and not be ambiguous; the proof's
    /// `created` must not be after the announcing block's header timestamp, its
    /// `expires` must not be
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

        // resolve.md "Apply update" step 1: a sourceHash that does not
        // match the contemporary document is INVALID_DID_UPDATE, not
        // LATE_PUBLISHING (which is reserved for the two
        // version-ordering cases in "Check update.targetVersionId").
        //
        // Hashing is not expected to fail: every document held here passed
        // the I-JSON number check when it was parsed.
        let document_hash = self.known_or_computed_hash().map_err(|e| {
            Btcr2Error::invalid_did_update("the document the update applies to is not I-JSON")
                .with_source(e)
        })?;
        if update.source_hash != document_hash {
            return Err(Btcr2Error::invalid_did_update(format!(
                "update sourceHash `{}` does not match the contemporary document hash `{}`",
                hex::encode(update.source_hash.as_bytes()),
                hex::encode(document_hash.as_bytes()),
            )));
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
        // construct_signed_update via the single lookup helper; a missing entry,
        // a dangling reference or an ambiguous id is INVALID_DID_UPDATE.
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

        let mut candidate = InitialDocument {
            fields,
            json_data: patched,
            known_hash: None,
        };
        let candidate_hash = candidate.hash().map_err(|e| {
            Btcr2Error::invalid_did_update("the updated document is not I-JSON").with_source(e)
        })?;
        if candidate_hash != update.target_hash {
            return Err(Btcr2Error::invalid_did_update(
                "hash of updated document does not match target hash",
            ));
        }

        // The next update's sourceHash is compared with this hash.
        candidate.known_hash = Some(candidate_hash);
        *self = candidate;
        Ok(())
    }
}
