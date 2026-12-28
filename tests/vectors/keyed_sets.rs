//! Test sets with secrets, written at test time, and the driver rules they
//! exercise.

use super::*;

// --- Keyed test sets ---------------------------------------------------
//
// Sets in the vendor layout, written to a temp directory at test time and
// discovered through `discover_in`, for the driver rules the committed
// corpus does not exercise. They carry secrets, as vendor sets do, so they
// are never committed: the keys below are fixed test keys that exist only
// in this source and, for one test's lifetime, in the temp directory.

/// The genesis secret of every keyed test set.
const KEYED_GENESIS_SECRET: [u8; 32] = [7u8; 32];
/// The `other.json.extraKeys["key-1"]` secret of a keyed test set.
const KEYED_EXTRA_SECRET: [u8; 32] = [8u8; 32];

/// A corpus under a fresh temp directory, removed when dropped (also when
/// the test panics).
pub(super) struct KeyedSuite {
    root: std::path::PathBuf,
}

impl Drop for KeyedSuite {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl KeyedSuite {
    fn corpus(&self) -> Corpus {
        Corpus {
            sets: self.root.join("sets"),
            chain: self.root.join("chain"),
            cas: self.root.join("cas"),
        }
    }

    /// The directory of set `regtest/{kind}/{short_id}`.
    fn set_dir(&self, set: &KeyedSet) -> std::path::PathBuf {
        self.root
            .join("sets/regtest")
            .join(set.kind)
            .join(set.short_id)
    }

    /// Write every file of `set`.
    pub(super) fn write(&self, set: &KeyedSet) {
        let dir = self.set_dir(set);
        let write = |rel: &str, value: &serde_json::Value| {
            let path = dir.join(rel);
            std::fs::create_dir_all(path.parent().expect("a set file has a parent"))
                .expect("the keyed set directory is creatable");
            std::fs::write(
                &path,
                serde_json::to_string_pretty(value).expect("JSON serializes"),
            )
            .expect("the keyed set file is writable");
        };
        write("create/input.json", &set.create_input);
        write("other.json", &set.other);
        write("resolve/input.json", &set.resolve_input);
        write("resolve/output.json", &set.resolve_output);
        for (index, (input, output)) in set.steps.iter().enumerate() {
            write(&format!("update/{:02}/input.json", index + 1), input);
            write(&format!("update/{:02}/output.json", index + 1), output);
        }
    }

    /// Rewrite one file of `set` in place.
    fn edit(&self, set: &KeyedSet, rel: &str, f: impl FnOnce(&mut serde_json::Value)) {
        let path = self.set_dir(set).join(rel);
        let mut value: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&path).expect("the keyed set file was written"),
        )
        .expect("the keyed set file is JSON");
        f(&mut value);
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&value).expect("JSON serializes"),
        )
        .expect("the keyed set file is writable");
    }

    pub(super) fn vectors(&self) -> Vec<Vector> {
        discover_in(&self.corpus())
    }
}

/// A fresh keyed corpus root; `tag` names the test in the directory name.
pub(super) fn keyed_suite(tag: &str) -> KeyedSuite {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("did-btcr2-keyed-{}-{tag}-{n}", std::process::id()));
    std::fs::create_dir_all(root.join("sets")).expect("the keyed corpus root is creatable");
    KeyedSuite { root }
}

/// One keyed set's files, in the vendor layout.
pub(super) struct KeyedSet {
    kind: &'static str,
    short_id: &'static str,
    create_input: serde_json::Value,
    other: serde_json::Value,
    resolve_input: serde_json::Value,
    resolve_output: serde_json::Value,
    /// `update/NN/input.json` and `output.json`, in order.
    steps: Vec<(serde_json::Value, serde_json::Value)>,
}

impl KeyedSet {
    /// The discovered vector id.
    pub(super) fn id(&self) -> String {
        format!("regtest/{}/{}", self.kind, self.short_id)
    }
}

fn keyed_public(secret: [u8; 32]) -> crate::key::PublicKey {
    secp256k1::SecretKey::from_slice(&secret)
        .expect("a fixed test secret is a valid secret key")
        .public_key(&secp256k1::Secp256k1::new())
}

fn keyed_secret(secret: [u8; 32]) -> crate::key::SecretKey {
    crate::key::SecretKey::try_from(secret).expect("a fixed test secret is a valid secret key")
}

/// An `other.json` key entry: `{secret, public}` in hex.
fn keyed_entry(secret: [u8; 32]) -> serde_json::Value {
    serde_json::json!({
        "secret": hex::encode(secret),
        "public": hex::encode(keyed_public(secret).serialize()),
    })
}

/// The key-based regtest DID of the genesis key and its initial document.
fn keyed_k1_genesis() -> (crate::identifier::Did, InitialDocument) {
    use crate::identifier::{Did, DidComponents, DidVersion, IdType, Network};
    let did: Did = DidComponents::new(
        DidVersion::One,
        Network::Regtest,
        IdType::from(keyed_public(KEYED_GENESIS_SECRET)),
    )
    .expect("regtest is a valid network")
    .try_into()
    .expect("a key id type encodes to a DID");
    let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
        .expect("a key-based DID generates its initial document");
    (did, initial)
}

/// A patch that appends a non-beacon service, the vendor's usual update.
fn didcomm_patch() -> serde_json::Value {
    serde_json::json!([{
        "op": "add",
        "path": "/service/-",
        "value": {
            "id": "#didcomm",
            "type": "DIDCommMessaging",
            "serviceEndpoint": "http://example.com/didcomm",
        },
    }])
}

/// An `update/NN/input.json` in the vendor shape.
fn keyed_step_input(
    source: &InitialDocument,
    patch: &serde_json::Value,
    target_version_id: u64,
    vm_id: &str,
    secret: [u8; 32],
) -> serde_json::Value {
    serde_json::json!({
        "sourceDocument": source.as_ref(),
        "patches": patch,
        "sourceVersionId": target_version_id - 1,
        "verificationMethodId": vm_id,
        "signingMaterial": hex::encode(secret),
    })
}

/// Sign `patch` over `source` through the crate's update path, and return
/// the step's input and output files and the document it produces.
fn keyed_step(
    source: &InitialDocument,
    patch: serde_json::Value,
    target_version_id: u64,
    vm_id: &str,
    secret: [u8; 32],
) -> (serde_json::Value, serde_json::Value, InitialDocument) {
    let update = Document::from(source.clone())
        .construct_signed_update(
            serde_json::from_value(patch.clone()).expect("the test patch is a JSON Patch"),
            NonZeroU64::new(target_version_id).expect("a target version is non-zero"),
            vm_id,
            keyed_secret(secret),
        )
        .expect("the keyed step signs");
    let mut next = source.clone();
    next.apply_update(&update, &AnnouncingBlock::fixed())
        .expect("the keyed step applies");
    (
        keyed_step_input(source, &patch, target_version_id, vm_id, secret),
        serde_json::json!({ "signedUpdate": update.json }),
        next,
    )
}

/// A positive `resolve/output.json` for `doc` at `version_id`.
fn keyed_resolved(doc: &InitialDocument, version_id: u64, deactivated: bool) -> serde_json::Value {
    serde_json::json!({
        "didResolutionMetadata": { "contentType": "application/did" },
        "didDocument": doc.as_ref(),
        "didDocumentMetadata": {
            "versionId": version_id.to_string(),
            "deactivated": deactivated,
            "confirmations": 1,
        },
    })
}

/// A k1 set over the genesis key with the given steps and end state. The
/// steps' signed updates ride in the sidecar, as in a vendor set whose
/// resolve is driven.
fn keyed_k1_set(
    short_id: &'static str,
    did: &crate::identifier::Did,
    with_extra_key: bool,
    steps: Vec<(serde_json::Value, serde_json::Value)>,
    resolve_output: serde_json::Value,
) -> KeyedSet {
    let mut other = serde_json::json!({ "genesisKeys": keyed_entry(KEYED_GENESIS_SECRET) });
    if with_extra_key {
        other["extraKeys"] = serde_json::json!({ "key-1": keyed_entry(KEYED_EXTRA_SECRET) });
    }
    let updates: Vec<serde_json::Value> = steps
        .iter()
        .map(|(_, output)| output["signedUpdate"].clone())
        .collect();
    KeyedSet {
        kind: "k1",
        short_id,
        create_input: serde_json::json!({
            "idType": "KEY",
            "version": 1,
            "network": "regtest",
            "genesisBytes": hex::encode(keyed_public(KEYED_GENESIS_SECRET).serialize()),
        }),
        other,
        resolve_input: serde_json::json!({
            "did": did.encode(),
            "resolutionOptions": { "sidecar": { "updates": updates } },
        }),
        resolve_output,
        steps,
    }
}

/// A k1 set that adds `#key-1` (the extra key) as an invoking method in
/// update/01, signed by the genesis key, and signs update/02 with `#key-1`.
fn keyed_k1_rotation_set() -> KeyedSet {
    use crate::key::PublicKeyExt as _;
    let (did, genesis) = keyed_k1_genesis();
    let d = did.encode();
    let initial_key = format!("{d}#initialKey");
    let key_1 = format!("{d}#key-1");
    let add_key = serde_json::json!([
        {
            "op": "add",
            "path": "/verificationMethod/-",
            "value": {
                "id": key_1,
                "type": "Multikey",
                "controller": d,
                "publicKeyMultibase": keyed_public(KEYED_EXTRA_SECRET).to_multikey(),
            },
        },
        { "op": "add", "path": "/capabilityInvocation/-", "value": key_1 },
    ]);
    let (in1, out1, v2) = keyed_step(&genesis, add_key, 2, &initial_key, KEYED_GENESIS_SECRET);
    let (in2, out2, v3) = keyed_step(&v2, didcomm_patch(), 3, &key_1, KEYED_EXTRA_SECRET);
    keyed_k1_set(
        "qrotate",
        &did,
        true,
        vec![(in1, out1), (in2, out2)],
        keyed_resolved(&v3, 3, false),
    )
}

/// An x1 set whose genesis document has an empty `verificationMethod` and
/// carries the genesis key embedded in `capabilityInvocation`, with one
/// update signed by that embedded key.
fn keyed_x1_embedded_invocation_set() -> KeyedSet {
    use crate::canonical_hash::CanonicalHash as _;
    use crate::document::IntermediateDocument;
    use crate::identifier::{DidVersion, Network};
    use crate::key::PublicKeyExt as _;

    const PLACEHOLDER: &str = "did:btcr2:_";
    // The beacon services of the same key's k1 document, re-homed on the
    // placeholder: regtest addresses the crate derived itself.
    let (k1_did, k1_genesis) = keyed_k1_genesis();
    let services: serde_json::Value = serde_json::from_str(
        &k1_genesis.as_ref()["service"]
            .to_string()
            .replace(k1_did.encode(), PLACEHOLDER),
    )
    .expect("the re-homed services are JSON");
    let genesis_document = serde_json::json!({
        "id": PLACEHOLDER,
        "@context": k1_genesis.as_ref()["@context"],
        "verificationMethod": [],
        "capabilityInvocation": [{
            "id": format!("{PLACEHOLDER}#initialKey"),
            "type": "Multikey",
            "controller": PLACEHOLDER,
            "publicKeyMultibase": keyed_public(KEYED_GENESIS_SECRET).to_multikey(),
        }],
        "service": services,
    });
    let intermediate =
        IntermediateDocument::from_json_value(genesis_document.clone(), Network::Regtest)
            .expect("the embedded-key genesis document is an intermediate document");
    let genesis_bytes = intermediate.hash().unwrap();
    let (did, initial) = InitialDocument::from_external_intermediate(
        intermediate,
        Some(DidVersion::One),
        Some(Network::Regtest),
    )
    .expect("the embedded-key genesis document becomes an initial document");

    let (in1, out1, v2) = keyed_step(
        &initial,
        didcomm_patch(),
        2,
        &format!("{}#initialKey", did.encode()),
        KEYED_GENESIS_SECRET,
    );
    KeyedSet {
        kind: "x1",
        short_id: "qembedded",
        create_input: serde_json::json!({
            "idType": "EXTERNAL",
            "version": 1,
            "network": "regtest",
            "genesisBytes": hex::encode(genesis_bytes.as_bytes()),
        }),
        other: serde_json::json!({
            "genesisKeys": keyed_entry(KEYED_GENESIS_SECRET),
            "genesisDocument": genesis_document,
        }),
        resolve_input: serde_json::json!({
            "did": did.encode(),
            "resolutionOptions": { "sidecar": { "genesisDocument": genesis_document } },
        }),
        resolve_output: keyed_resolved(&v2, 2, false),
        steps: vec![(in1, out1)],
    }
}

/// A step signed by a key `other.json.extraKeys` declares, whose method an
/// earlier update added, is accepted.
#[test]
fn genesis_key_driver_accepts_a_step_signed_by_an_extra_key() {
    let suite = keyed_suite("gk-extra");
    let set = keyed_k1_rotation_set();
    suite.write(&set);
    let vectors = suite.vectors();
    assert_eq!(vectors.len(), 1, "the keyed corpus holds its one set");
    assert_eq!(vectors[0].id, set.id());
    drive_genesis_key(&vectors, &[]);
}

/// An x1 genesis document with no `verificationMethod` ties the genesis key
/// to the method embedded in `capabilityInvocation`.
#[test]
fn genesis_key_driver_ties_an_x1_key_to_an_embedded_invocation_method() {
    let suite = keyed_suite("gk-embedded");
    let set = keyed_x1_embedded_invocation_set();
    suite.write(&set);
    let vectors = suite.vectors();
    assert_eq!(vectors.len(), 1, "the keyed corpus holds its one set");
    assert_eq!(
        vectors[0].fixture("other.json")["genesisDocument"]["verificationMethod"],
        serde_json::json!([]),
        "the set exercises the embedded-key branch"
    );
    drive_genesis_key(&vectors, &[]);
}

/// A step signed by a secret the vector does not declare fails, naming the
/// set, the step and `signingMaterial`.
#[test]
fn genesis_key_driver_rejects_an_undeclared_signing_secret() {
    let suite = keyed_suite("gk-undeclared");
    let set = keyed_k1_rotation_set();
    suite.write(&set);
    suite.edit(&set, "update/02/input.json", |input| {
        input["signingMaterial"] = serde_json::json!(hex::encode([9u8; 32]));
    });
    let vectors = suite.vectors();
    let message = panic_text(|| drive_genesis_key(&vectors, &[]));
    assert!(
        message.contains(&set.id())
            && message.contains("update/02")
            && message.contains("signingMaterial"),
        "got: {message}"
    );
}

/// A declared extra secret used for a method whose key it does not derive
/// fails, naming the step and the method id.
#[test]
fn genesis_key_driver_rejects_a_declared_secret_for_another_method() {
    let suite = keyed_suite("gk-wrong-method");
    let set = keyed_k1_rotation_set();
    suite.write(&set);
    let initial_key = format!(
        "{}#initialKey",
        set.resolve_input["did"]
            .as_str()
            .expect("the set names its DID")
    );
    suite.edit(&set, "update/02/input.json", |input| {
        input["verificationMethodId"] = serde_json::json!(initial_key);
    });
    let vectors = suite.vectors();
    let message = panic_text(|| drive_genesis_key(&vectors, &[]));
    assert!(
        message.contains("update/02") && message.contains(&initial_key),
        "got: {message}"
    );
}

/// Sign `patch` over `source` WITHOUT the deactivated-document guard of
/// `construct_signed_update`, the way another implementation could: the
/// unsigned update the crate builds, signed with the same proof
/// configuration.
fn keyed_hand_signed_update(
    source: &InitialDocument,
    patch: &serde_json::Value,
    target_version_id: u64,
    vm_id: &str,
    secret: [u8; 32],
) -> serde_json::Value {
    use crate::cryptosuite::CryptoSuite;
    use crate::zcap::derive_root_capability;
    use crate::zcap::proof::{CryptoSuiteName, ProofInner, ProofPurpose, ProofType};

    let source = Document::from(source.clone());
    let (unsigned, _, _) = source
        .construct_unsigned_update(
            &serde_json::from_value(patch.clone()).expect("the test patch is a JSON Patch"),
            NonZeroU64::new(target_version_id).expect("a target version is non-zero"),
        )
        .expect("the patch applies to the source document");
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
        capability: derive_root_capability(source.fields.id.clone()),
        capability_action: "Write".to_string(),
        invocation_target: None,
    };
    let proof = CryptoSuite
        .create_proof(&unsigned, inner, &keyed_secret(secret))
        .expect("the hand-built update signs");
    let mut signed = unsigned.as_ref().clone();
    signed["proof"] = serde_json::to_value(&proof).expect("the proof serializes");
    signed
}

/// A k1 set whose update/01 deactivates the DID and whose update/02, over
/// the deactivated document, is hand-signed: the main resolve output is the
/// deactivated document at version 2.
fn keyed_k1_deactivated_then_updated_set() -> KeyedSet {
    let (did, genesis) = keyed_k1_genesis();
    let initial_key = format!("{}#initialKey", did.encode());
    let deactivate = serde_json::json!([{ "op": "add", "path": "/deactivated", "value": true }]);
    let (in1, out1, v2) = keyed_step(&genesis, deactivate, 2, &initial_key, KEYED_GENESIS_SECRET);
    let patch = didcomm_patch();
    let signed = keyed_hand_signed_update(&v2, &patch, 3, &initial_key, KEYED_GENESIS_SECRET);
    let in2 = keyed_step_input(&v2, &patch, 3, &initial_key, KEYED_GENESIS_SECRET);
    keyed_k1_set(
        "qdeactivated",
        &did,
        false,
        vec![
            (in1, out1),
            (in2, serde_json::json!({ "signedUpdate": signed })),
        ],
        keyed_resolved(&v2, 2, true),
    )
}

/// An update over a deactivated source: the end-state walk stops at the
/// resolved version, and the update-crypto driver checks both steps.
#[test]
fn update_drivers_handle_an_update_over_a_deactivated_source() {
    let suite = keyed_suite("deactivated");
    let set = keyed_k1_deactivated_then_updated_set();
    suite.write(&set);
    let vectors = suite.vectors();
    assert_eq!(vectors.len(), 1, "the keyed corpus holds its one set");
    assert_eq!(
        vectors[0].fixture("update/02/input.json")["sourceDocument"]["deactivated"],
        serde_json::json!(true),
        "update/02 is over a deactivated source"
    );
    drive_end_state(&vectors, &[]);
    drive_update_crypto(&vectors, &[]);
    drive_genesis_key(&vectors, &[]);
}

/// A flipped proofValue on the update over a deactivated source fails the
/// update-crypto driver, naming the step.
#[test]
fn update_crypto_rejects_a_tampered_proof_over_a_deactivated_source() {
    let suite = keyed_suite("deactivated-proof");
    let set = keyed_k1_deactivated_then_updated_set();
    suite.write(&set);
    suite.edit(&set, "update/02/output.json", |output| {
        let proof_value = output["signedUpdate"]["proof"]["proofValue"]
            .as_str()
            .expect("the proof carries a proofValue")
            .to_string();
        // Swap the last base58 character for another one, so the value
        // still decodes but to a different signature.
        let last = proof_value
            .chars()
            .last()
            .expect("a proofValue is non-empty");
        let swapped = if last == '2' { '3' } else { '2' };
        output["signedUpdate"]["proof"]["proofValue"] = serde_json::json!(format!(
            "{}{swapped}",
            &proof_value[..proof_value.len() - 1]
        ));
    });
    let vectors = suite.vectors();
    let message = panic_text(|| drive_update_crypto(&vectors, &[]));
    assert!(
        message.contains(&set.id()) && message.contains("update/02") && message.contains("proof"),
        "got: {message}"
    );
}

/// An altered sourceHash on the update over a deactivated source fails the
/// update-crypto driver, naming the step and sourceHash.
#[test]
fn update_crypto_rejects_a_tampered_source_hash_over_a_deactivated_source() {
    let suite = keyed_suite("deactivated-source-hash");
    let set = keyed_k1_deactivated_then_updated_set();
    suite.write(&set);
    suite.edit(&set, "update/02/output.json", |output| {
        output["signedUpdate"]["sourceHash"] =
            serde_json::json!(hash_b64(&Sha256Hash::from([0u8; 32])));
    });
    let vectors = suite.vectors();
    let message = panic_text(|| drive_update_crypto(&vectors, &[]));
    assert!(
        message.contains(&set.id())
            && message.contains("update/02")
            && message.contains("sourceHash must be the JSON Document Hash of sourceDocument"),
        "got: {message}"
    );
}

/// The version cutoff hides nothing at or below the resolved version: a
/// set resolved at version 2 whose expected document is not what update/01
/// produces still fails the end-state driver.
#[test]
fn end_state_still_fails_below_the_resolved_version() {
    let suite = keyed_suite("end-state-mismatch");
    let set = keyed_k1_rotation_set();
    suite.write(&set);
    // Resolved at version 2, but expecting the version-3 document.
    suite.edit(&set, "resolve/output.json", |output| {
        output["didDocumentMetadata"]["versionId"] = serde_json::json!("2");
    });
    let vectors = suite.vectors();
    let message = panic_text(|| drive_end_state(&vectors, &[]));
    assert!(
        message.contains(&set.id()) && message.contains("resolve/output.json.didDocument"),
        "got: {message}"
    );
}

/// The version cutoff only trims the end of the walk: an inflated target
/// on a step before the last fails both update drivers, naming the step,
/// before the cutoff can skip it. The step is re-signed at the inflated
/// target, so its own proof verifies and the version check is what fails.
#[test]
fn update_drivers_reject_an_inflated_target_version_before_the_last_step() {
    let suite = keyed_suite("inflated-target-early");
    let set = keyed_k1_rotation_set();
    suite.write(&set);
    let resigned = keyed_resigned_at_target(&set.steps[0].0, 5, KEYED_GENESIS_SECRET);
    suite.edit(&set, "update/01/output.json", |output| {
        output["signedUpdate"] = resigned;
    });
    let vectors = suite.vectors();
    for message in [
        panic_text(|| drive_end_state(&vectors, &[])),
        panic_text(|| drive_update_crypto(&vectors, &[])),
    ] {
        assert!(
            message.contains(&set.id())
                && message.contains("update/01")
                && message.contains("targetVersionId must be sourceVersionId + 1"),
            "got: {message}"
        );
    }
}

/// An inflated target on the final step would otherwise drop that step
/// from the end-state walk unseen: a set resolved at version 3 whose
/// expected document is the version-2 one, with update/02 re-signed to
/// target version 4, fails both update drivers, naming the step.
#[test]
fn update_drivers_reject_an_inflated_target_version_on_the_last_step() {
    let suite = keyed_suite("inflated-target-last");
    let set = keyed_k1_rotation_set();
    suite.write(&set);
    let v2 = set.steps[1].0["sourceDocument"].clone();
    suite.edit(&set, "resolve/output.json", |output| {
        output["didDocument"] = v2;
    });
    let resigned = keyed_resigned_at_target(&set.steps[1].0, 4, KEYED_EXTRA_SECRET);
    suite.edit(&set, "update/02/output.json", |output| {
        output["signedUpdate"] = resigned;
    });
    let vectors = suite.vectors();
    for message in [
        panic_text(|| drive_end_state(&vectors, &[])),
        panic_text(|| drive_update_crypto(&vectors, &[])),
    ] {
        assert!(
            message.contains(&set.id())
                && message.contains("update/02")
                && message.contains("targetVersionId must be sourceVersionId + 1"),
            "got: {message}"
        );
    }
}

/// A step's `signedUpdate` re-signed over the same source, patch and
/// method at `target_version_id`, so its proof still verifies.
fn keyed_resigned_at_target(
    input: &serde_json::Value,
    target_version_id: u64,
    secret: [u8; 32],
) -> serde_json::Value {
    let source = InitialDocument::from_json_string(&input["sourceDocument"].to_string())
        .expect("the keyed step's sourceDocument is an initial document");
    let vm_id = input["verificationMethodId"]
        .as_str()
        .expect("the keyed step names its method");
    keyed_hand_signed_update(&source, &input["patches"], target_version_id, vm_id, secret)
}

/// Each step's own proof is checked before any other update-crypto check:
/// an edited `targetVersionId` left unsigned fails on the proof, naming
/// the step, not on the version linkage the edit also breaks.
#[test]
fn update_crypto_checks_each_step_proof_before_its_versions() {
    let suite = keyed_suite("unsigned-target-edit");
    let set = keyed_k1_rotation_set();
    suite.write(&set);
    suite.edit(&set, "update/02/output.json", |output| {
        output["signedUpdate"]["targetVersionId"] = serde_json::json!(4);
    });
    let vectors = suite.vectors();
    let message = panic_text(|| drive_update_crypto(&vectors, &[]));
    assert!(
        message.contains(&set.id())
            && message.contains("update/02")
            && message.contains("the vendor signedUpdate proof must verify under the key")
            && !message.contains("targetVersionId must be sourceVersionId + 1"),
        "got: {message}"
    );
}

/// The version cutoff trusts the vendor's resolved version, so it is
/// allowed only where the resolve driver confirms it: the same set with
/// its Resolve row skipped by a stated reason fails the end-state driver,
/// naming the set. (CAS-delivered updates no longer skip the row: the
/// drivers answer them from the CAS store.)
#[test]
fn end_state_cutoff_requires_a_driven_resolve_row() {
    let suite = keyed_suite("end-state-cutoff-unconfirmed");
    let set = keyed_k1_deactivated_then_updated_set();
    suite.write(&set);
    let vectors = suite.vectors();
    assert!(vectors[0].should_drive_with(AssertionKind::Resolve, &[]));
    // `SkipOverride::vector` is `&'static str`, and the keyed set's id is
    // built at run time; leaking one short string in a test is the price.
    let id: &'static str = Box::leak(set.id().into_boxed_str());
    let overrides = [SkipOverride {
        vector: id,
        kind: AssertionKind::Resolve,
        case: None,
        reason: "stands in for a hand-written skip of the Resolve row",
    }];
    assert!(
        !vectors[0].should_drive_with(AssertionKind::Resolve, &overrides),
        "with the stated skip the set's Resolve row is not driven"
    );
    assert!(vectors[0].should_drive_with(AssertionKind::EndState, &overrides));
    let message = panic_text(|| drive_end_state(&vectors, &overrides));
    assert!(
        message.contains(&set.id())
            && message.contains("update/02")
            && message.contains("Resolve row is not driven"),
        "got: {message}"
    );
}

/// A negative-set resolve output expecting `INVALID_DID_UPDATE`.
pub(super) fn keyed_invalid_update_output() -> serde_json::Value {
    serde_json::json!({
        "didDocument": null,
        "didDocumentMetadata": {},
        "didResolutionMetadata": { "error": "INVALID_DID_UPDATE" },
    })
}

/// A negative k1 set whose update/01 adds `#key-1` to `verificationMethod`
/// only, and whose update/02 is hand-signed with the extra key under
/// `#key-1`, a method the document holds but does not authorize for
/// capabilityInvocation.
fn keyed_k1_unauthorized_method_set() -> KeyedSet {
    use crate::key::PublicKeyExt as _;
    let (did, genesis) = keyed_k1_genesis();
    let d = did.encode();
    let initial_key = format!("{d}#initialKey");
    let key_1 = format!("{d}#key-1");
    let add_key = serde_json::json!([{
        "op": "add",
        "path": "/verificationMethod/-",
        "value": {
            "id": key_1,
            "type": "Multikey",
            "controller": d,
            "publicKeyMultibase": keyed_public(KEYED_EXTRA_SECRET).to_multikey(),
        },
    }]);
    let (in1, out1, v2) = keyed_step(&genesis, add_key, 2, &initial_key, KEYED_GENESIS_SECRET);
    let patch = didcomm_patch();
    let signed = keyed_hand_signed_update(&v2, &patch, 3, &key_1, KEYED_EXTRA_SECRET);
    let in2 = keyed_step_input(&v2, &patch, 3, &key_1, KEYED_EXTRA_SECRET);
    keyed_k1_set(
        "qunauthorized",
        &did,
        true,
        vec![
            (in1, out1),
            (in2, serde_json::json!({ "signedUpdate": signed })),
        ],
        keyed_invalid_update_output(),
    )
}

/// A k1 set whose one update names `#unknown`, a method the document does
/// not define, hand-signed with the genesis key.
pub(super) fn keyed_k1_unknown_method_set(resolve_output: serde_json::Value) -> KeyedSet {
    let (did, genesis) = keyed_k1_genesis();
    let unknown = format!("{}#unknown", did.encode());
    let patch = didcomm_patch();
    let signed = keyed_hand_signed_update(&genesis, &patch, 2, &unknown, KEYED_GENESIS_SECRET);
    let input = keyed_step_input(&genesis, &patch, 2, &unknown, KEYED_GENESIS_SECRET);
    keyed_k1_set(
        "qunknown",
        &did,
        false,
        vec![(input, serde_json::json!({ "signedUpdate": signed }))],
        resolve_output,
    )
}

/// A step signed by a declared key under a method the document holds but
/// does not authorize is accepted: the key is still the method's.
#[test]
fn genesis_key_driver_ties_a_key_to_a_non_invoking_method() {
    let suite = keyed_suite("gk-unauthorized");
    let set = keyed_k1_unauthorized_method_set();
    suite.write(&set);
    let vectors = suite.vectors();
    assert!(
        vectors[0].is_negative(),
        "the set expects the resolve to fail"
    );
    drive_genesis_key(&vectors, &[]);
}

/// A step naming a method the document does not define is accepted in a
/// set expecting INVALID_DID_UPDATE and fails, naming the step and the
/// method, in a positive one and in a negative set expecting another code.
#[test]
fn genesis_key_driver_accepts_an_undefined_method_only_in_a_negative_set() {
    let suite = keyed_suite("gk-unknown-negative");
    let set = keyed_k1_unknown_method_set(keyed_invalid_update_output());
    suite.write(&set);
    drive_genesis_key(&suite.vectors(), &[]);

    let (_, genesis) = keyed_k1_genesis();
    let suite = keyed_suite("gk-unknown-positive");
    let set = keyed_k1_unknown_method_set(keyed_resolved(&genesis, 1, false));
    suite.write(&set);
    let vectors = suite.vectors();
    let message = panic_text(|| drive_genesis_key(&vectors, &[]));
    assert!(
        message.contains(&set.id())
            && message.contains("update/01")
            && message.contains("#unknown")
            && message.contains("names no method"),
        "got: {message}"
    );

    let suite = keyed_suite("gk-unknown-other-code");
    let set = keyed_k1_unknown_method_set(serde_json::json!({
        "didDocument": null,
        "didDocumentMetadata": {},
        "didResolutionMetadata": { "error": "INVALID_DID" },
    }));
    suite.write(&set);
    let vectors = suite.vectors();
    let message = panic_text(|| drive_genesis_key(&vectors, &[]));
    assert!(
        message.contains(&set.id())
            && message.contains("update/01")
            && message.contains("names no method")
            && message.contains("INVALID_DID_UPDATE"),
        "got: {message}"
    );
}
