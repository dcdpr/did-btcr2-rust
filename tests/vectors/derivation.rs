//! The create and genesis-key drivers.

use super::*;

/// CREATE driver: for EVERY vector discovered under `test-suite/` at
/// runtime, drive the crate's create path from `create/input.json` and
/// assert the encoded DID equals the vector's `create/output.json.did` —
/// re-derived through the real code path, not a trust-the-blob compare.
///
/// KEY (k1): the 33-byte compressed pubkey `genesisBytes` → `IdType::Key` →
/// `DidComponents` → `Did`. EXTERNAL (x1): the 32-byte `genesisBytes` IS the
/// intermediate-document hash → `IdType::External` → `Did`. The network
/// comes from the discovered vector, not a hardcoded constant, so a vector
/// on any network the crate models derives with the right network nibble.
///
/// Coverage is observed, not declared: the loop accumulates the ids it
/// actually asserted against and `reconcile_driven` compares that set with
/// the vector ledger's expectation for `AssertionKind::Derivation`. Dropping
/// a vector — by deleting it from the walk or by slipping a `continue` into
/// the loop body — fails the test instead of silently shrinking coverage.
#[test]
fn op_vectors_create_derives_expected_did() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    drive_derivation(&vectors, SKIP_OVERRIDES);
}

/// The CREATE/derivation driver body, over an explicit override table so the
/// same code path can be exercised with a hand-written skip in place.
pub(super) fn drive_derivation(vectors: &[Vector], overrides: &[SkipOverride]) {
    use crate::identifier::{Did, DidComponents, DidVersion, IdType};
    use crate::key::PublicKey;

    let mut observed = BTreeSet::new();
    for vector in vectors {
        if !vector.should_drive_with(AssertionKind::Derivation, overrides) {
            continue;
        }
        let id = &vector.id;

        let input = vector.fixture("create/input.json");
        let output = vector.fixture("create/output.json");

        assert_eq!(field_u64(&input, "version", id), 1, "{id}: version is 1");
        let genesis_bytes = field_hex(&input, "genesisBytes", id);
        let expected_did = field_str(&output, "did", id);

        // `vector.id_type` is the `<kind>/` directory segment mapped through
        // `id_type_from_kind` and cross-checked against this fixture's own
        // `create/input.json.idType` at discovery time, so branching on it
        // here is branching on both.
        let id_type = match vector.id_type {
            VectorIdType::Key => {
                assert_eq!(
                    genesis_bytes.len(),
                    33,
                    "{id}: KEY genesisBytes is a 33-byte pubkey"
                );
                IdType::from(PublicKey::from_slice(&genesis_bytes).unwrap_or_else(|e| {
                    panic!("{id}: create/input.json.genesisBytes is not a public key: {e}")
                }))
            }
            VectorIdType::External => {
                assert_eq!(
                    genesis_bytes.len(),
                    32,
                    "{id}: EXTERNAL genesisBytes is a 32-byte hash"
                );
                IdType::from_sha256_hash(&genesis_bytes).unwrap_or_else(|e| {
                    panic!("{id}: create/input.json.genesisBytes is not a sha256 hash: {e}")
                })
            }
        };

        let components = DidComponents::new(DidVersion::One, vector.network, id_type)
            .unwrap_or_else(|e| panic!("{id}: create/input.json does not form a DID: {e}"));
        let did = Did::try_from(components)
            .unwrap_or_else(|e| panic!("{id}: create/input.json does not form a DID: {e}"));
        assert_eq!(
            did.encode(),
            expected_did,
            "{id}: create-derived DID must equal create/output.json.did"
        );

        observed.insert(RowKey::set(id.clone()));
    }
    reconcile_driven_with(AssertionKind::Derivation, vectors, &observed, overrides);
}

/// CREATE BLESS check, over EVERY vector discovered under `test-suite/` at
/// runtime: load `other.json.genesisKeys.secret` and derive its public key,
/// then tie that key to the vector's own artifacts.
///
/// HOW THE KEY IS TIED depends on the id type, because the two have
/// different genesis sources. For KEY (k1) vectors the descriptor IS the
/// genesis key, so the derived key must equal
/// `create/input.json.genesisBytes` — not a hand-edited blob. For EXTERNAL
/// (x1) vectors the descriptor is a hash of a document supplied out of band,
/// so the derived key is compared against the key that document publishes:
/// `other.json.genesisDocument.verificationMethod[0].publicKeyMultibase`,
/// or, when `verificationMethod` is empty, the `publicKeyMultibase` of the
/// first method embedded in `capabilityInvocation` (a genesis document may
/// carry its invocation key only there). Without that second branch an
/// update-less external vector executed exactly one assertion — that
/// `secp256k1` derives its own public key from its own secret key — which
/// touches neither the vector's DID nor its documents while being reported
/// as full coverage.
///
/// Then walk EVERY update step the vector ships — flat `update/` or numbered
/// `update/NN/` alike. A step's `signingMaterial` must be one of the secrets
/// the vector declares: `other.json.genesisKeys.secret` or an
/// `other.json.extraKeys.*.secret` (a key a DID adds by update and then
/// signs with). Membership alone would accept a step signed by the wrong
/// declared key, so the step's key is also tied to its own documents: the
/// public key the secret derives must equal the key of the method the
/// step's `verificationMethodId` names in its `sourceDocument`, found
/// through the same capabilityInvocation lookup a resolver uses to verify
/// the proof.
///
/// The method is looked up wherever `sourceDocument` defines it — in
/// `verificationMethod` or embedded in a verification relationship — not
/// only among the invoking methods: a negative set may sign with a key the
/// document holds but does not authorize for capabilityInvocation, and the
/// key must still be the one that method publishes. A step naming a method
/// the document does not define at all is accepted only in a negative set.
///
/// Coverage is observed, not declared: the loop accumulates the ids it
/// actually asserted against and `reconcile_driven` compares that set with
/// the vector ledger's expectation for `AssertionKind::GenesisKey`.
#[test]
fn op_vectors_create_genesis_key_corroborated() {
    let Some(vectors) = discovered_vectors_or_skip() else {
        return;
    };
    drive_genesis_key(&vectors, SKIP_OVERRIDES);
}

/// The `publicKeyMultibase` of the method `vm_id` names in `source_json`,
/// looked up in `verificationMethod` and among the methods embedded in
/// every verification relationship, ids compared after resolving them
/// against the document id. `None` when the document defines no such
/// method.
fn named_method_multikey(
    source_json: &serde_json::Value,
    source: &Document,
    vm_id: &str,
    ctx: &str,
) -> Option<String> {
    use crate::document::absolutize_did_url;

    let target = absolutize_did_url(vm_id, &source.fields.id);
    [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ]
    .iter()
    .filter_map(|field| source_json[*field].as_array())
    .flatten()
    .filter(|entry| entry.is_object())
    .find(|method| {
        method["id"]
            .as_str()
            .is_some_and(|id| absolutize_did_url(id, &source.fields.id) == target)
    })
    .map(|method| {
        field_str(
            method,
            "publicKeyMultibase",
            &format!("{ctx} sourceDocument {vm_id}"),
        )
        .to_string()
    })
}

/// The genesis-key driver body, over an explicit override table so the same
/// code path can be exercised with a hand-written skip in place.
pub(super) fn drive_genesis_key(vectors: &[Vector], overrides: &[SkipOverride]) {
    use crate::key::{PublicKey, PublicKeyExt as _};
    use secp256k1::{Secp256k1, SecretKey};

    let secp = Secp256k1::new();
    let mut observed = BTreeSet::new();
    for vector in vectors {
        if !vector.should_drive_with(AssertionKind::GenesisKey, overrides) {
            continue;
        }
        let id = &vector.id;

        let input = vector.fixture("create/input.json");
        let other = vector.fixture("other.json");

        let secret_hex = field_str(&other, "genesisKeys.secret", id);
        let secret = SecretKey::from_slice(&field_hex(&other, "genesisKeys.secret", id))
            .unwrap_or_else(|e| {
                panic!("{id}: other.json.genesisKeys.secret is not a secret key: {e}")
            });
        let derived: PublicKey = secret.public_key(&secp);

        // other.json.genesisKeys.public corroborates the derived key.
        assert_eq!(
            hex::encode(derived.serialize()),
            field_str(&other, "genesisKeys.public", id),
            "{id}: derived public key must equal other.json.genesisKeys.public"
        );

        match vector.id_type {
            // For KEY vectors the genesis key IS the descriptor.
            VectorIdType::Key => assert_eq!(
                hex::encode(derived.serialize()),
                field_str(&input, "genesisBytes", id),
                "{id}: KEY genesisBytes must be the genesis public key"
            ),
            // For EXTERNAL vectors the descriptor is a hash of a document
            // supplied out of band, so the key has to be tied to the vector
            // through that document instead. Without this the only assertion
            // an update-less external vector executes is that secp256k1
            // derives its own public key from its own secret key — a test of
            // the dependency, touching neither the vector's DID nor its
            // documents, reported as full genesis-key coverage.
            VectorIdType::External => {
                let genesis = &other["genesisDocument"];
                let first_method = genesis["verificationMethod"]
                    .as_array()
                    .and_then(|methods| methods.first());
                let (published, published_as) = match first_method {
                    Some(method) => (method, "its first verification method"),
                    None => (
                        genesis["capabilityInvocation"]
                            .as_array()
                            .and_then(|entries| entries.iter().find(|e| e.is_object()))
                            .unwrap_or_else(|| {
                                panic!(
                                    "{id}: other.json.genesisDocument has neither a \
                                     verificationMethod entry nor a method embedded in \
                                     capabilityInvocation to tie the genesis key to"
                                )
                            }),
                        "the first method embedded in its capabilityInvocation",
                    ),
                };
                assert_eq!(
                    derived.to_multikey(),
                    field_str(published, "publicKeyMultibase", id),
                    "{id}: the genesis secret must derive the key the genesis document \
                     publishes as {published_as}"
                );
            }
        }

        // Every secret the vector declares: the genesis key and any key a
        // later update adds.
        let mut declared_secrets = vec![secret_hex.to_string()];
        match &other["extraKeys"] {
            serde_json::Value::Null => {}
            serde_json::Value::Object(keys) => {
                for (name, key) in keys {
                    declared_secrets.push(
                        field_str(key, "secret", &format!("{id} other.json.extraKeys.{name}"))
                            .to_string(),
                    );
                }
            }
            other => panic!("{id}: other.json.extraKeys must be an object, got {other}"),
        }

        for step in vector.update_layout.step_prefixes() {
            let ctx = format!("{id} {step}");
            let update_input = vector.fixture(&format!("{step}/input.json"));

            let signing = field_str(&update_input, "signingMaterial", &ctx);
            assert!(
                declared_secrets.iter().any(|s| s == signing),
                "{id}: {step}/input.json signingMaterial is neither \
                 other.json.genesisKeys.secret nor any other.json.extraKeys secret"
            );
            let step_key: PublicKey =
                SecretKey::from_slice(&field_hex(&update_input, "signingMaterial", &ctx))
                    .unwrap_or_else(|e| {
                        panic!("{id}: {step}/input.json signingMaterial is not a secret key: {e}")
                    })
                    .public_key(&secp);

            let vm_id = field_str(&update_input, "verificationMethodId", &ctx);
            let source_json = &update_input["sourceDocument"];
            let source = Document::from_json_string(&source_json.to_string()).unwrap_or_else(|e| {
                panic!("{id}: {step}/input.json sourceDocument must parse as a Document: {e}")
            });
            match named_method_multikey(source_json, &source, vm_id, &ctx) {
                Some(published) => assert_eq!(
                    step_key.to_multikey(),
                    published,
                    "{id}: {step}/input.json signingMaterial must derive the key of {vm_id}, \
                     the method verificationMethodId names in sourceDocument"
                ),
                // A step naming a method its source document lacks is a
                // deliberately invalid update, which only a set expecting
                // INVALID_DID_UPDATE can carry: the code resolve.md gives
                // for an update whose invoking method cannot be resolved.
                None => assert!(
                    matches!(
                        vector.outcome,
                        Outcome::Error { ref code } if code == "INVALID_DID_UPDATE"
                    ),
                    "{id}: {step}/input.json verificationMethodId {vm_id} names no method \
                     of sourceDocument, yet the set expects {:?} rather than \
                     INVALID_DID_UPDATE",
                    vector.outcome
                ),
            }
        }

        observed.insert(RowKey::set(id.clone()));
    }
    reconcile_driven_with(AssertionKind::GenesisKey, vectors, &observed, overrides);
}
