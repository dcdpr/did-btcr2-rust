//! Reading a document's members: the context, verification methods, relationships and beacons.

use super::{BTCR2_V1_CONTEXT, DID_CORE_V1_1_CONTEXT, DocumentFields, Error, absolutize_did_url};
use crate::beacon::{AddressExt as _, Beacon, BeaconType};
use crate::error::Btcr2Error;
use crate::identifier::{Did, Network, TryNetworkExt};
use crate::json_tools;
use crate::limits;
use crate::verification::{
    EmbeddedVerificationMethod, VerificationMethod, VerificationMethodId, VerificationRelationship,
};
use esploda::bitcoin::Address;
use serde_json::Value;
use std::collections::HashSet;
use std::str::FromStr;

/// Sealed marker for the two modes a DID document is parsed in: resolved
/// (`T = Did`) or intermediate (`T = String`, placeholder `id`).
mod document_mode {
    pub trait Sealed {}
    impl Sealed for crate::identifier::Did {}
    impl Sealed for String {}
}

/// Selects how a document's `id` is read (a [`Did`], or the placeholder text
/// of an intermediate document) and how a DID URL reference in the document is
/// resolved against it.
pub(crate) trait DocumentMode: document_mode::Sealed + Sized {
    /// Read the document's `id` member. A resolved document's `id` must
    /// parse as a did:btcr2 DID; a failure is a member error of the document
    /// (`JsonError::DidMember`), never the `INVALID_DID` of the DID itself.
    fn parse_id(s: &str) -> Result<Self, json_tools::JsonError>;

    /// The form in which a service `id` or a verification method reference of
    /// the document is compared.
    fn resolve_reference(&self, reference: &str) -> String;

    /// A service `id` as the document declares it, with the form it is
    /// compared in.
    fn service_id(&self, declared: String) -> crate::beacon::ServiceId {
        let resolved = self.resolve_reference(&declared);
        crate::beacon::ServiceId::new(declared, resolved)
    }
}

impl DocumentMode for crate::identifier::Did {
    fn parse_id(s: &str) -> Result<Self, json_tools::JsonError> {
        s.parse::<Did>().map_err(json_tools::JsonError::DidMember)
    }

    /// did:btcr2 resolves a relative DID URL against the document's `id`
    /// before comparing it.
    fn resolve_reference(&self, reference: &str) -> String {
        absolutize_did_url(reference, self)
    }
}

impl DocumentMode for String {
    /// An intermediate document's `id` is a placeholder, kept as text.
    fn parse_id(s: &str) -> Result<Self, json_tools::JsonError> {
        Ok(s.to_owned())
    }

    /// An intermediate document's `id` is a placeholder, not a DID, so there
    /// is nothing to resolve against: a reference is compared as written. Its
    /// beacons are never handed out: the initial document is parsed again
    /// after the placeholder is replaced, and its references are resolved
    /// then.
    fn resolve_reference(&self, reference: &str) -> String {
        reference.to_owned()
    }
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

/// The members of a DID document that DID Core 1.1 defines as sets of
/// verification methods, or of verification methods and references to them.
pub(super) const METHOD_SETS: [&str; 6] = [
    "verificationMethod",
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// The entries of the array `member` of a document's JSON; none when the member
/// is absent or not an array.
pub(super) fn array_entries<'a>(
    document: &'a Value,
    member: &str,
) -> impl Iterator<Item = &'a Value> + use<'a> {
    document
        .get(member)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The form in which two embedded objects of a document are compared: the RFC
/// 8785 text, equal exactly when the objects are equal as JSON.
///
/// Every number in a parsed document has a double value (checked first of all),
/// so the refusal, `INVALID_DID_DOCUMENT`, is not expected.
pub(super) fn object_text(object: &Value) -> Result<String, Btcr2Error> {
    crate::jcs::canonicalize(object).map_err(|e| {
        Btcr2Error::invalid_did_document("the DID document is not I-JSON").with_source(e)
    })
}

/// The members of a DID document that DID Core 1.1 defines as sets of strings.
/// `controller` may also be one string, which repeats nothing.
const STRING_SETS: [&str; 2] = ["alsoKnownAs", "controller"];

/// An entry of a set in the form it is compared in. Separate variants, so that
/// a string never equals an object.
#[derive(PartialEq, Eq, Hash)]
enum SetItem {
    /// A verification method reference, resolved against the document's `id`.
    Reference(String),
    /// The [`object_text`] of an object.
    Object(String),
    /// A string that is not a verification method reference, as written.
    Text(String),
}

/// Refuses `value` when two entries of its array `property` are the same item.
/// `item_of` gives the form an entry is compared in, or `None` for an entry
/// that is not compared.
fn check_set(
    value: &Value,
    property: &'static str,
    item_of: impl Fn(&Value) -> Result<Option<SetItem>, Btcr2Error>,
) -> Result<(), Error> {
    let mut seen = HashSet::new();
    for entry in array_entries(value, property) {
        let Some(item) = item_of(entry)? else {
            continue;
        };
        if let Some(repeated) = seen.replace(item) {
            let (SetItem::Reference(text) | SetItem::Object(text) | SetItem::Text(text)) =
                &repeated;
            let written = entry.as_str().or_else(|| entry.get("id")?.as_str());
            let item = limits::shown(written.unwrap_or(text), limits::SHOWN_TEXT_CHARS);
            return Err(json_tools::JsonError::RepeatedItem { property, item }.into());
        }
    }
    Ok(())
}

/// Refuses a document that repeats an entry of a member DID Core 1.1 defines
/// as a set, or a service `id`.
///
/// The sets are `verificationMethod`, the verification relationships,
/// `service`, `alsoKnownAs` and the document's own `controller`; a set does not
/// contain the same item twice. CID 1.0 §2.1.4: a conforming document does not
/// include multiple service entries with the same `id`. Service ids and
/// verification method references are resolved before they are compared
/// (did-btcr2/src/data-structures.md:75); `alsoKnownAs` and `controller`
/// strings are compared as written.
///
/// Two objects are the same item when they are equal as JSON, which is when
/// their RFC 8785 texts are equal. That text is what the document hash covers,
/// and a hash set of it keeps the check linear in an array whose length the
/// document's author chooses. Nothing else is a repeat: an embedded method
/// beside a reference to its id parses, and so do two different methods with
/// one id.
///
/// `value` is read raw, because the typed fields hold neither the non-beacon
/// services nor `keyAgreement` and `alsoKnownAs`. A value of another type is
/// skipped: the typed readers have already judged the members they read, and
/// this check makes nothing else about the other two stricter. DID Core does
/// not require a service `id`, so services without a string `id` are compared
/// as objects only; a beacon service without one was refused before.
fn check_repeated_items<T: DocumentMode>(value: &Value, id: &T) -> Result<(), Error> {
    for property in METHOD_SETS {
        check_set(value, property, |entry| {
            Ok(match entry {
                Value::String(reference) => {
                    Some(SetItem::Reference(id.resolve_reference(reference)))
                }
                Value::Object(_) => Some(SetItem::Object(object_text(entry)?)),
                _ => None,
            })
        })?;
    }

    // Services with an id: equal objects have equal ids, so this finds them too.
    let mut seen = HashSet::new();
    for service in array_entries(value, "service") {
        let Some(declared) = service.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !seen.insert(id.resolve_reference(declared)) {
            return Err(json_tools::JsonError::RepeatedServiceId {
                id: limits::shown(declared, limits::SHOWN_TEXT_CHARS),
            }
            .into());
        }
    }
    check_set(value, "service", |service| {
        let has_id = service.get("id").is_some_and(Value::is_string);
        Ok(if has_id {
            None
        } else {
            Some(SetItem::Object(object_text(service)?))
        })
    })?;

    for property in STRING_SETS {
        check_set(value, property, |entry| {
            Ok(entry.as_str().map(|text| SetItem::Text(text.to_owned())))
        })?;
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

        let context = member(value, "@context")?
            .ok_or_else(|| JsonError::JsonMissingKey("@context".into()))?;
        check_context(context)?;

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
        let mut beacons: Vec<Beacon> = Vec::new();
        if let Some(service_array) = member(value, "service")? {
            let services = service_array.as_array().ok_or_else(|| {
                JsonError::UnexpectedJsonType("service".into(), ExpectedType::Array)
            })?;
            for service in services {
                let ty = match member(service, "type")? {
                    Some(Value::String(name)) => match name.parse::<BeaconType>() {
                        Ok(ty) => ty,
                        // Non-beacon service: retained in json_data, skipped here.
                        Err(crate::beacon::Error::InvalidBeaconType) => continue,
                        // `BeaconType::from_str` only yields `InvalidBeaconType`;
                        // any other beacon error is a real parse fault — propagate.
                        Err(e) => return Err(JsonError::from(e).into()),
                    },
                    Some(Value::Array(names)) => {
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
                    None => return Err(JsonError::JsonMissingKey("type".into()).into()),
                    Some(_) => {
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

        check_repeated_items(value, &id)?;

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
