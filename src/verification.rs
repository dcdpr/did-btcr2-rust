//! Verification methods: the public keys a DID document authorizes for
//! signing updates.

use crate::key::{PublicKey, PublicKeyExt as _};
use std::{cmp::PartialEq, str::FromStr};

/// Verification method ID
///
/// These look like DIDs with a `#fragment`. Used to identify [`VerificationMethod`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationMethodId(pub(crate) String);

impl FromStr for VerificationMethodId {
    type Err = std::convert::Infallible;

    fn from_str(method_id: &str) -> Result<Self, Self::Err> {
        Ok(Self(method_id.to_string()))
    }
}

/// One entry of the top-level `verificationMethod` array.
///
/// Entries are retained as opaque DID Core 1.1 §5.2 objects: any `type`, any
/// controller DID, any key encoding. A document may carry an Ed25519 Multikey
/// with a `did:key` controller, a `JsonWebKey2020` or a JWK with no
/// `publicKeyMultibase` next to its secp256k1 key, and it still parses: a
/// method is not checked against the definition of its `type`
/// (did-btcr2/src/data-structures.md:55). Nothing is decoded here. Only the
/// method a proof invokes is checked, when it is invoked
/// (`DocumentFields<Did>::invoking_public_key`): its `type` must be
/// `Multikey`, its `controller` the DID and its key a secp256k1 Multikey
/// (did-btcr2/src/operations/resolve.md, "Check `update.proof`").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationMethod {
    /// Identifier for the verification method
    pub id: VerificationMethodId,

    /// Type of verification method, carried as the raw parsed `type` string
    /// (e.g. `"Multikey"`). Parsing accepts any type; a method that signs an
    /// update must be a `Multikey`.
    pub type_: String,

    /// The controller DID, verbatim; not parsed as a did:btcr2 identifier (a
    /// foreign method may name a `did:key`).
    pub controller: String,

    /// The object's `publicKeyMultibase`, verbatim, when it has one.
    pub public_key_multibase: Option<String>,
}

/// A verification method object carried inside a relationship array
/// (DID Core 1.1 §5.3.1).
///
/// It is a verification method like a top-level [`VerificationMethod`], read
/// by the same rule: `id`, `type` and `controller` are required strings, as
/// Controlled Identifiers v1.0 requires of every verification method, and
/// `publicKeyMultibase` is kept verbatim when present. Any `type`, any
/// `controller` and any key encoding parse; only the method a proof invokes is
/// checked and its key decoded, at that point
/// (did-btcr2/src/operations/resolve.md, "Check `update.proof`").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedVerificationMethod {
    /// The object's `id`; may be a relative DID URL.
    pub id: VerificationMethodId,
    /// Type of verification method, carried as the raw parsed `type` string
    /// (e.g. `"Multikey"`). Parsing accepts any type; a method that signs an
    /// update must be a `Multikey`.
    pub type_: String,
    /// The controller DID, verbatim; not parsed as a did:btcr2 identifier (a
    /// foreign method may name a `did:key`).
    pub controller: String,
    /// The object's `publicKeyMultibase`, verbatim, when it has one.
    pub public_key_multibase: Option<String>,
}

/// One entry of a verification-relationship array (`authentication`,
/// `assertionMethod`, `capabilityInvocation`, `capabilityDelegation`):
/// either a reference to an entry of `verificationMethod`, or a
/// verification method embedded in place (DID Core 1.1 §5.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationRelationship {
    /// A DID URL naming an entry of `verificationMethod`; may be relative to
    /// the document `id`.
    Reference(VerificationMethodId),
    /// A verification method carried in the relationship array itself.
    Embedded(EmbeddedVerificationMethod),
}

impl VerificationMethod {
    /// Create a new Multikey verification method for a secp256k1 key.
    ///
    /// Sets `type_` to `"Multikey"` — the only type this crate signs with —
    /// and `public_key_multibase` to the key's Multikey encoding. To carry
    /// an entry parsed from a document (which may be of any type and key
    /// encoding), use [`Self::with_type`].
    pub fn new(id: VerificationMethodId, controller: String, public_key: PublicKey) -> Self {
        Self::with_type(
            id,
            controller,
            Some(public_key.to_multikey()),
            "Multikey".to_string(),
        )
    }

    /// Create a verification method from its parsed fields, verbatim.
    ///
    /// Used by the document parser to retain an entry's declared type,
    /// controller and `publicKeyMultibase` as they appear. Only a method that
    /// signs an update is checked against them.
    pub fn with_type(
        id: VerificationMethodId,
        controller: String,
        public_key_multibase: Option<String>,
        type_: String,
    ) -> Self {
        Self {
            id,
            type_,
            controller,
            public_key_multibase,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::KeyPair;

    /// `with_type` carries the declared type, controller and
    /// `publicKeyMultibase` verbatim — a foreign method with a `did:key`
    /// controller is retained as-is — and `new` defaults the type to
    /// `"Multikey"` with the secp256k1 key's Multikey encoding.
    #[test]
    fn with_type_keeps_the_declared_type_string() {
        let id = VerificationMethodId("did:btcr2:x1abc#key-0".to_string());
        let ed25519 = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

        let vm = VerificationMethod::with_type(
            id.clone(),
            format!("did:key:{ed25519}"),
            Some(ed25519.to_string()),
            "Ed25519VerificationKey2020".to_string(),
        );
        assert_eq!(vm.type_, "Ed25519VerificationKey2020");
        assert_eq!(vm.controller, format!("did:key:{ed25519}"));
        assert_eq!(vm.public_key_multibase.as_deref(), Some(ed25519));

        let keyless = VerificationMethod::with_type(
            id.clone(),
            "did:example:other".to_string(),
            None,
            "JsonWebKey2020".to_string(),
        );
        assert_eq!(keyless.public_key_multibase, None);

        let public_key = KeyPair::generate().public_key;
        let via_new = VerificationMethod::new(id, "did:btcr2:x1abc".to_string(), public_key);
        assert_eq!(via_new.type_, "Multikey");
        assert_eq!(via_new.controller, "did:btcr2:x1abc");
        assert_eq!(via_new.public_key_multibase, Some(public_key.to_multikey()));
    }
}
