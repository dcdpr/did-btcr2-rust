//! BIP340 cryptosuite implementation.
//!
//! Panic-sweep policy: test code is exempted via clippy.toml.

use crate::update::{UnsecuredUpdate, Update};
use crate::zcap::proof::{Proof, ProofInner, ProofPurpose, ProofValue};
use crate::{
    error::Btcr2Error,
    identifier::Sha256Hash,
    key::{PublicKey, SecretKey},
};
use multibase::{Base, decode, encode};
use secp256k1::schnorr::Signature;
use secp256k1::{KeyPair, Message, Secp256k1, XOnlyPublicKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) struct CryptoSuite;

impl CryptoSuite {
    // bip340 cryptosuite spec Section 3.3.1
    pub(crate) fn create_proof(
        &self,
        unsecured_update: &UnsecuredUpdate,
        mut inner: ProofInner,
        secret_key: &SecretKey,
    ) -> Result<Proof, Btcr2Error> {
        // The proof takes the document's `@context`, and has none when the
        // document has none, whatever the caller put there: `verify_proof`
        // requires the two to be equal. The entries of an update's `@context`
        // are string URLs (data-structures.md, BTCR2 Unsigned Update), so any
        // other entry, or an `@context` that is not an array, is a malformed
        // update and is refused rather than dropped from the signed proof
        // config.
        inner.context = match unsecured_update.as_ref().get("@context") {
            None => None,
            Some(Value::Array(entries)) => Some(
                entries
                    .iter()
                    .map(|e| {
                        e.as_str().map(str::to_string).ok_or_else(|| {
                            Btcr2Error::invalid_did_update("@context entries must be strings")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            Some(_) => {
                return Err(Btcr2Error::invalid_did_update(
                    "update @context is not an array",
                ));
            }
        };

        // Create proof config
        let proof_config =
            self.configure_proof(&serde_json::to_value(&inner).expect("JSON is always valid JCS"))?;

        // Transform document
        let transformed_data = self.transform(unsecured_update.as_ref())?;

        // Hash the data
        let hash_data = self.hash(&transformed_data, &proof_config);

        // Generate proof value
        let proof_bytes = self.serialize_proof(hash_data, secret_key)?;

        // Encode proof value with Multibase
        let proof_value = multibase_encode(proof_bytes);

        // Create final proof
        let proof = Proof::from_inner(inner, proof_value);

        Ok(proof)
    }

    // This is defined by https://www.w3.org/TR/vc-data-integrity/#verify-proof
    // And it calls Self::verify_proof()
    pub(crate) fn data_integrity_verify_proof(
        &self,
        public_key: PublicKey,
        update: &Update,
        expected_proof_purpose: &ProofPurpose,
    ) -> Result<(), Btcr2Error> {
        // Step 5
        if &update.proof.inner.proof_purpose != expected_proof_purpose {
            return Err(Btcr2Error::proof_verification_error(format!(
                "proof purpose was expected to be {expected_proof_purpose}"
            )));
        }

        // Step 8
        self.verify_proof(public_key, update)
    }

    // bip340 cryptosuite spec Section 3.3.2
    fn verify_proof(&self, public_key: PublicKey, update: &Update) -> Result<(), Btcr2Error> {
        // Compare @context FIRST, before any expensive crypto. The proof's
        // @context must equal the secured document's: the same length and
        // entries, or absent from both. One that only one side has is refused,
        // an empty array included, because absent and empty are different
        // documents. The cryptosuite draft copies the document's @context into a
        // proof that lacks it; did:btcr2 requires the two to be equal
        // (resolve.md, "Check update.proof"), so that is refused too.
        let proof_context = update.proof.inner.context.as_deref();
        match (update.as_ref().get("@context"), proof_context) {
            (None, None) => {}
            (None, Some([])) => {
                return Err(Btcr2Error::proof_verification_error(
                    "update has no @context but proof carries an empty @context",
                ));
            }
            (None, Some(_)) => {
                return Err(Btcr2Error::proof_verification_error(
                    "update has no @context but proof carries a non-empty @context",
                ));
            }
            (Some(Value::Array(_)), None) => {
                return Err(Btcr2Error::proof_verification_error(
                    "update has an @context but proof has none",
                ));
            }
            (Some(Value::Array(context)), Some(proof_context)) => {
                if context.len() != proof_context.len() {
                    return Err(Btcr2Error::proof_verification_error(
                        "proof context length does not match update context length",
                    ));
                }
                let contexts_are_equal = context
                    .iter()
                    .zip(proof_context)
                    .all(|(entry, proof_entry)| entry.as_str() == Some(proof_entry.as_str()));

                if !contexts_are_equal {
                    return Err(Btcr2Error::proof_verification_error(
                        "proof context does not match update context",
                    ));
                }
            }
            (Some(_), _) => {
                return Err(Btcr2Error::proof_verification_error(
                    "update @context is not an array",
                ));
            }
        }

        // Remove proof from update document
        let unsecured_update = UnsecuredUpdate::from(update);

        // Decode proof value
        let proof_bytes = multibase_decode(&update.proof.proof_value)?;

        // Transform document
        let transformed_data = self.transform(unsecured_update.as_ref())?;

        // Configure proof.
        //
        // proofOptions = securedDocument.proof minus proofValue, taken from the
        // ORIGINAL proof JSON (Cryptosuite §3.3.2 step 2), NOT a re-serialisation
        // of the typed `ProofInner`. The typed path normalises `.000Z` created
        // datetimes (chrono re-emits `...Z`) and drops unknown extension
        // properties (ProofInner has no `#[serde(flatten)]` catch-all); either
        // divergence changes the JCS bytes and falsely rejects a conformant
        // foreign signature. Reading the original JSON here mirrors the @context
        // handling above (`update.as_ref()["@context"]`).
        let mut proof_options = update.as_ref()["proof"].clone();
        // Fail loud if `proof` is absent/not an object: indexing a missing key
        // yields Value::Null, and silently hashing `null` would swap a clean
        // typed rejection for an opaque signature mismatch and drop the invariant
        // announcement the old `.expect("JSON is always valid JCS")` gave. A
        // malformed update must be reported, not smuggled through.
        // VC Data Integrity names PARSING_ERROR here, which this crate does not
        // carry; PROOF_VERIFICATION_ERROR is the nearest code it does.
        let serde_json::Value::Object(map) = &mut proof_options else {
            return Err(Btcr2Error::proof_verification_error(
                "update proof is absent or not a JSON object",
            ));
        };
        map.remove("proofValue");
        // Extension-property authentication boundary: a property INSIDE this
        // `proof` object IS JCS-canonicalised into the signed proofOptions hash
        // below, so it IS covered by the BIP340 signature (authenticated). Only
        // properties OUTSIDE `proof` (elsewhere in the update) ride along
        // unauthenticated; the crate never reads those.
        let proof_config = self.configure_proof(&proof_options)?;

        // Hash data
        let hash_data = self.hash(&transformed_data, &proof_config);

        // Verify proof
        self.proof_verify(hash_data, proof_bytes, public_key)
    }

    // bip340 cryptosuite spec Section 3.3.3. A document with no RFC 8785
    // canonical form is a failed transformation (Data Integrity's
    // PROOF_TRANSFORMATION_ERROR); the resolve path reports every proof failure
    // as INVALID_DID_UPDATE, and update construction refuses such an update
    // before it gets here.
    fn transform(&self, document: &Value) -> Result<String, Btcr2Error> {
        canonical_form(document)
    }

    // bip340 cryptosuite spec Section 3.3.4
    fn hash(&self, transformed_data: &str, proof_config: &str) -> Sha256Hash {
        let mut hasher = Sha256::new();

        // Hash and concatenate proof config and transformed data
        hasher.update(Sha256::digest(proof_config));
        hasher.update(Sha256::digest(transformed_data));

        let digest: [u8; 32] = hasher.finalize().into();
        Sha256Hash::from(digest)
    }

    // bip340 cryptosuite spec Section 3.3.5
    fn configure_proof(&self, options: &Value) -> Result<String, Btcr2Error> {
        canonical_form(options)
    }

    // bip340 cryptosuite spec Section 3.3.6
    //
    // The proof config is already folded into `hash_data` by `hash()`, so the
    // proof options do not separately influence the signed bytes; this function
    // signs exactly the precomputed `hash_data`. (The verify side is not
    // symmetric — `proof_verify` takes a real `proof_bytes` input.)
    fn serialize_proof(
        &self,
        hash_data: Sha256Hash,
        secret_key: &SecretKey,
    ) -> Result<Signature, Btcr2Error> {
        bip340_sign(hash_data, secret_key)
    }

    // bip340 cryptosuite spec Section 3.3.7
    fn proof_verify(
        &self,
        hash_data: Sha256Hash,
        proof_bytes: Signature,
        public_key: PublicKey,
    ) -> Result<(), Btcr2Error> {
        // Verify signature
        bip340_verify(hash_data, proof_bytes, &public_key.x_only_public_key().0)
    }
}

/// The RFC 8785 canonical form `transform` and `configure_proof` produce, its
/// failure reported as a proof transformation error.
fn canonical_form(value: &Value) -> Result<String, Btcr2Error> {
    crate::jcs::canonicalize(value).map_err(not_canonicalized)
}

/// A canonicalization failure as a proof transformation error, the
/// canonicalizer's refusal kept as its source.
fn not_canonicalized(err: crate::jcs::Error) -> Btcr2Error {
    Btcr2Error::proof_transformation_error("the document could not be canonicalized")
        .with_source(err)
}

/// Sign data using BIP340 Schnorr signatures
fn bip340_sign(message_hash: Sha256Hash, secret_key: &SecretKey) -> Result<Signature, Btcr2Error> {
    let secp = Secp256k1::new();

    // Create message object from hash
    let message = Message::from_slice(message_hash.as_bytes())
        .expect("Sha256Hash is exactly 32 bytes; Message::from_slice requires 32");

    // Sign with BIP340 Schnorr. This is the ONLY place the inner secp key is
    // unwrapped (the final point of use). `KeyPair` here is secp256k1's own
    // type, unrelated to crate::key::KeyPair. It holds a second copy of the
    // scalar (plus the expanded key), so it is erased after the signature is
    // taken rather than left to a destructor that does not scrub.
    let mut keypair = KeyPair::from_secret_key(&secp, secret_key.as_inner());

    // Deterministic signing (no fresh auxiliary randomness): the signature is a
    // pure function of (secret key, message), so a given signed update is
    // byte-reproducible. This is chosen deliberately to enable pinned,
    // reproducible reference vectors for signed updates. The accepted trade-off
    // is weaker side-channel hardening than fresh-aux-rand signing; that is an
    // acceptable risk for a sans-I/O reference library.
    let signature = secp.sign_schnorr_no_aux_rand(&message, &keypair);
    keypair.non_secure_erase();
    Ok(signature)
}

/// Verify a BIP340 Schnorr signature
fn bip340_verify(
    message_hash: Sha256Hash,
    signature: Signature,
    public_key: &XOnlyPublicKey,
) -> Result<(), Btcr2Error> {
    let secp = Secp256k1::new();

    // Create message object from hash
    let message = Message::from_slice(message_hash.as_bytes())
        .expect("Sha256Hash is exactly 32 bytes; Message::from_slice requires 32");

    // Verify signature
    // verify_schnorr reports every failure as InvalidSignature ("malformed signature"), including a
    // valid signature under another key, so its error is dropped rather than shown.
    secp.verify_schnorr(&signature, &message, public_key)
        .map_err(|_| Btcr2Error::proof_verification_error("verification failed"))
}

/// Encode binary data using Multibase (base58-btc)
fn multibase_encode(signature: Signature) -> ProofValue {
    ProofValue(encode(Base::Base58Btc, signature.as_ref()))
}

/// Decode multibase encoded string
fn multibase_decode(proof_value: &ProofValue) -> Result<Signature, Btcr2Error> {
    // The producer pins `proofValue` to base58-btc (`multibase_encode`), and the
    // cryptosuite (data-structures.md) requires base58-btc. `multibase::decode`
    // accepts *any* multibase prefix, so we must reject a signature re-encoded in
    // a different base (e.g. base64url `u…`, base16 `f…`); accepting those would
    // weaken canonicalization of the signed artifact.
    let (base, decoded) = decode(&proof_value.0).map_err(|e| {
        Btcr2Error::proof_verification_error("invalid proofValue encoding").with_source(e)
    })?;

    if base != Base::Base58Btc {
        return Err(Btcr2Error::proof_verification_error(
            "proofValue must be base58-btc multibase",
        ));
    }

    Signature::from_slice(&decoded).map_err(|e| {
        Btcr2Error::proof_verification_error("invalid proofValue encoding").with_source(e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    /// A `proofValue` whose text is not multibase keeps the decoder's
    /// refusal as the source.
    #[test]
    fn multibase_decode_keeps_the_decoder_failure_as_its_source() {
        let err = multibase_decode(&ProofValue("z0OIl".to_string()))
            .expect_err("0, O, I and l are not base58");
        assert_eq!(err.code(), ErrorCode::ProofVerificationError);
        assert_eq!(err.detail(), "invalid proofValue encoding");
        crate::error::assert_keeps_cause::<multibase::Error>(&err);
    }

    /// A base58-btc `proofValue` that is not 64 bytes keeps the signature
    /// parser's refusal as the source.
    #[test]
    fn multibase_decode_keeps_the_signature_length_failure_as_its_source() {
        let err = multibase_decode(&ProofValue(encode(Base::Base58Btc, [0x42u8; 10])))
            .expect_err("ten bytes are not a signature");
        assert_eq!(err.code(), ErrorCode::ProofVerificationError);
        assert_eq!(err.detail(), "invalid proofValue encoding");
        crate::error::assert_keeps_cause::<secp256k1::Error>(&err);
    }

    /// A canonicalization failure is `PROOF_TRANSFORMATION_ERROR` with the
    /// canonicalizer's refusal as its source. No `Value` this crate builds
    /// makes the canonicalizer fail (it refuses only what the parse
    /// boundaries refuse first), so the refusal is built here.
    #[test]
    fn canonicalization_failure_keeps_its_cause() {
        let json_error =
            serde_json::from_str::<serde_json::Value>("{").expect_err("truncated JSON");
        let err = not_canonicalized(crate::jcs::Error::Canonicalize(json_error));
        assert_eq!(err.code(), ErrorCode::ProofTransformationError, "{err:?}");
        assert_eq!(err.detail(), "the document could not be canonicalized");
        let cause = crate::error::assert_keeps_cause::<crate::jcs::Error>(&err);
        assert!(
            matches!(cause, crate::jcs::Error::Canonicalize(_)),
            "{cause:?}"
        );
        assert!(
            err.rendered_detail().ends_with(&cause.to_string()),
            "{}",
            err.rendered_detail()
        );
    }

    // Construct a deterministic PublicKey for tests where the signature path
    // is never reached (the context-binding check fires first, before
    // multibase_decode). `PublicKey` is re-exported from secp256k1 (see
    // crate::key: `pub use secp256k1::PublicKey`), so sk.public_key(&secp)
    // returns exactly the type verify_proof expects.
    fn dummy_public_key() -> secp256k1::PublicKey {
        let secp = secp256k1::Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[1u8; 32])
            .expect("[1u8; 32] is a valid secp256k1 secret key");
        sk.public_key(&secp)
    }

    // Build an Update from inline JSON. The signature inside
    // `proof.proofValue` is bogus; we never reach multibase_decode because
    // verify_proof now runs the context-binding check first.
    fn make_update(json: serde_json::Value) -> Update {
        Update::from_json_value(json).expect("test fixture is valid Update JSON")
    }

    // Common base: a minimal Update JSON with valid sourceHash/targetHash
    // (base64url-no-pad of 32 bytes), targetVersionId, empty patch, and a
    // proof object. Caller mutates `@context` and `proof.@context`.
    fn base_update_json() -> serde_json::Value {
        // 32 zero-bytes base64url-no-pad-encoded is 43 'A's.
        let zero_hash = "A".repeat(43);
        serde_json::json!({
            "@context": [],
            "sourceHash": zero_hash,
            "targetHash": zero_hash,
            "targetVersionId": 2,
            "patch": [],
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "bip340-jcs-2025",
                "verificationMethod": "did:example:test#key",
                "proofPurpose": "capabilityInvocation",
                "capability": "urn:zcap:root:did%3Aexample%3Atest",
                "capabilityAction": "Write",
                "@context": [],
                "proofValue": "z11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111"
            }
        })
    }

    use crate::update::UnsecuredUpdate;
    use crate::zcap::proof::{CryptoSuiteName, ProofInner, ProofPurpose, ProofType};

    // A SecretKey derived from a non-constant, valid byte array. NOT a zero key.
    fn test_secret_key() -> SecretKey {
        SecretKey::try_from([1u8; 32]).expect("[1u8; 32] is a valid secp256k1 secret key")
    }

    // A minimal unsigned update (four contexts) to sign over.
    fn unsigned_update() -> UnsecuredUpdate {
        UnsecuredUpdate {
            json: serde_json::json!({
                "@context": [],
                "patch": [],
                "targetVersionId": 2,
            }),
        }
    }

    // A valid ProofInner for capabilityInvocation.
    fn proof_inner() -> ProofInner {
        ProofInner {
            id: None,
            proof_type: ProofType::DataIntegrityProof,
            proof_purpose: ProofPurpose::CapabilityInvocation,
            verification_method: "did:example:test#key".to_string(),
            cryptosuite: CryptoSuiteName::Jcs,
            created: None,
            expires: None,
            domain: None,
            challenge: None,
            previous_proof: None,
            nonce: None,
            context: None,
            capability: "urn:zcap:root:did%3Aexample%3Atest".to_string(),
            capability_action: "Write".to_string(),
            invocation_target: None,
        }
    }

    #[test]
    fn sign_produces_base58btc_64byte() {
        // a produced proofValue is a base58-btc multibase string
        // ('z' prefix) whose decoded body is exactly the 64-byte detached
        // Schnorr signature.
        let suite = CryptoSuite;
        let proof = suite
            .create_proof(&unsigned_update(), proof_inner(), &test_secret_key())
            .expect("signing with a valid key must succeed");

        assert!(
            proof.proof_value.0.starts_with('z'),
            "proofValue must be base58-btc multibase (prefix 'z'), got: {}",
            proof.proof_value.0
        );

        let (_base, decoded) =
            multibase::decode(&proof.proof_value.0).expect("proofValue must be valid multibase");
        assert_eq!(
            decoded.len(),
            64,
            "a BIP340 detached Schnorr signature is exactly 64 bytes"
        );
    }

    #[test]
    fn sign_is_deterministic() {
        // Determinism prerequisite for a pinned golden signed-update vector:
        // sign_schnorr_no_aux_rand is a pure function of (key, message), so
        // signing the same update twice yields byte-identical proofValues.
        let suite = CryptoSuite;
        let first = suite
            .create_proof(&unsigned_update(), proof_inner(), &test_secret_key())
            .expect("first signing must succeed");
        let second = suite
            .create_proof(&unsigned_update(), proof_inner(), &test_secret_key())
            .expect("second signing must succeed");

        assert_eq!(
            first.proof_value.0, second.proof_value.0,
            "deterministic signing must produce byte-identical proofValues"
        );
    }

    #[test]
    fn no_zero_key_stub_in_tree() {
        // Pins the removal of the hardcoded zero-key signing stub: a future
        // reintroduction of the constant zero secret-key byte array in this
        // source file fails at unit-test time.
        let src = include_str!("cryptosuite.rs");
        // Assemble the needle at runtime from two separate literals so this
        // guard does not match its own source text (include_str! pulls in this
        // very file).
        let needle = ["0u8; SECRET", "_KEY_SIZE"].concat();
        assert!(
            !src.contains(&needle),
            "zero-key signing stub must not be reintroduced into cryptosuite.rs"
        );
    }

    #[test]
    fn create_proof_rejects_non_string_context_entry() {
        // A non-string `@context` entry (here a number) is a malformed
        // update payload and must produce a typed `ErrorCode::InvalidDidUpdate`
        // at proof construction — NOT be silently dropped (the old
        // `flat_map(as_str)` vanished it, so the signed proof config could diverge
        // from the update's declared context).
        let update = UnsecuredUpdate {
            json: serde_json::json!({
                "@context": ["https://w3id.org/security/v2", 42],
                "patch": [],
                "targetVersionId": 2,
            }),
        };
        let suite = CryptoSuite;
        let err = suite
            .create_proof(&update, proof_inner(), &test_secret_key())
            .expect_err("a non-string @context entry must be rejected");
        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let msg = e.detail();
                assert!(
                    msg.contains("@context"),
                    "message should name @context, got: {msg}"
                );
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    #[test]
    fn create_proof_accepts_all_string_context() {
        // Happy path: an all-string `@context` still signs and the proof carries
        // the contexts verbatim (the fallible map is order- and
        // content-preserving for well-formed input).
        let update = UnsecuredUpdate {
            json: serde_json::json!({
                "@context": ["https://w3id.org/security/v2", "https://w3id.org/zcap/v1"],
                "patch": [],
                "targetVersionId": 2,
            }),
        };
        let suite = CryptoSuite;
        let proof = suite
            .create_proof(&update, proof_inner(), &test_secret_key())
            .expect("an all-string @context must sign successfully");
        assert_eq!(
            proof.inner.context,
            Some(vec![
                "https://w3id.org/security/v2".to_string(),
                "https://w3id.org/zcap/v1".to_string(),
            ]),
            "the proof config carries the update's string contexts verbatim"
        );
    }

    #[test]
    fn verify_proof_rejects_prefix_context_forgery() {
        // a proof whose @context is a strict prefix of the
        // update's @context must NOT pass verification. The previous
        // `.zip().all(...)` truncated at length 2 and accepted this.
        let mut json = base_update_json();
        json["@context"] = serde_json::json!(["A", "B", "C"]);
        json["proof"]["@context"] = serde_json::json!(["A", "B"]);
        let update = make_update(json);

        let suite = CryptoSuite;
        let err = suite
            .verify_proof(dummy_public_key(), &update)
            .expect_err("prefix-context forgery must be rejected");
        match err {
            e if e.code() == ErrorCode::ProofVerificationError => {
                let msg = e.detail();
                assert!(
                    msg.contains("length"),
                    "expected length-mismatch message, got: {msg}"
                );
            }
            other => panic!("expected ProofVerificationError, got {other:?}"),
        }
    }

    #[test]
    fn multibase_decode_rejects_non_base58btc() {
        // the producer pins proofValue to base58-btc and the spec
        // requires it. A 64-byte signature re-encoded in any other multibase
        // (here base64url, prefix 'u') must be rejected even though
        // multibase::decode would happily decode it.
        let sig_bytes = [0x42u8; 64];
        let base58 = multibase::encode(Base::Base58Btc, sig_bytes);
        assert!(
            base58.starts_with('z'),
            "sanity: base58-btc multibase prefix is 'z'"
        );
        let base64url = multibase::encode(Base::Base64Url, sig_bytes);
        assert!(
            base64url.starts_with('u'),
            "sanity: base64url multibase prefix is 'u'"
        );

        // base58-btc form of a 64-byte body decodes to a Signature object
        // (from_slice only checks length, not curve validity), so the base check
        // passes and we get Ok back.
        multibase_decode(&ProofValue(base58))
            .expect("a 64-byte base58-btc body must decode to a Signature");

        // base64url form must be rejected at the base check.
        let err_base64 = multibase_decode(&ProofValue(base64url))
            .expect_err("non-base58-btc multibase must be rejected");
        match err_base64 {
            e if e.code() == ErrorCode::ProofVerificationError => {
                let msg = e.detail();
                assert!(
                    msg.contains("base58-btc"),
                    "expected base58-btc requirement message, got: {msg}"
                )
            }
            other => panic!("expected ProofVerification, got {other:?}"),
        }
    }

    #[test]
    fn verify_proof_rejects_non_base58btc_proof_value() {
        // End-to-end through verify_proof: a proof whose @context matches
        // the update's (both empty) reaches multibase_decode; a proofValue in a
        // non-base58-btc multibase must be rejected rather than verified.
        let sig_bytes = [0x42u8; 64];
        let base64url = multibase::encode(Base::Base64Url, sig_bytes);

        let mut json = base_update_json();
        json["proof"]["proofValue"] = serde_json::json!(base64url);
        let update = make_update(json);

        let suite = CryptoSuite;
        let err = suite
            .verify_proof(dummy_public_key(), &update)
            .expect_err("non-base58-btc proofValue must be rejected");
        match err {
            e if e.code() == ErrorCode::ProofVerificationError => {
                let msg = e.detail();
                assert!(
                    msg.contains("base58-btc"),
                    "expected base58-btc requirement message, got: {msg}"
                )
            }
            other => panic!("expected ProofVerification, got {other:?}"),
        }
    }

    #[test]
    fn verify_proof_rejects_proof_context_when_update_has_none() {
        // an update with no @context but a proof with a
        // non-empty @context must NOT pass. The previous else-branch was a
        // no-op.
        let mut json = base_update_json();
        // Remove @context entirely from the update (the None-branch path).
        json.as_object_mut()
            .expect("base_update_json builds an object at the top level")
            .remove("@context");
        json["proof"]["@context"] = serde_json::json!(["A"]);
        let update = make_update(json);

        let suite = CryptoSuite;
        let err = suite
            .verify_proof(dummy_public_key(), &update)
            .expect_err("proof with @context but update without must be rejected");
        assert_eq!(err.code(), ErrorCode::ProofVerificationError, "{err:?}");
        assert_eq!(
            err.detail(),
            "update has no @context but proof carries a non-empty @context"
        );
    }

    /// [`base_update_json`] with each `@context` given, or absent.
    fn update_json_with_contexts(document: Option<Value>, proof: Option<Value>) -> Value {
        fn set(object: &mut Value, context: Option<Value>) {
            let members = object.as_object_mut().expect("a JSON object");
            match context {
                Some(context) => members.insert("@context".to_string(), context),
                None => members.remove("@context"),
            };
        }
        let mut json = base_update_json();
        set(&mut json, document);
        set(&mut json["proof"], proof);
        json
    }

    /// `create_proof` gives the proof the document's `@context`, or none when
    /// the document has none, whatever the caller's proof options held. Both
    /// proofs verify.
    #[test]
    fn a_created_proof_has_the_documents_context_or_none() {
        for context in [None, Some(serde_json::json!([]))] {
            let mut json = update_json_with_contexts(context.clone(), None);
            json.as_object_mut().expect("a JSON object").remove("proof");
            let unsigned = UnsecuredUpdate { json };
            let inner = ProofInner {
                context: Some(vec!["https://example.com/other".to_string()]),
                ..proof_inner()
            };
            let proof = CryptoSuite
                .create_proof(&unsigned, inner, &test_secret_key())
                .expect("the update signs");
            let proof = serde_json::to_value(&proof).expect("a proof serializes");
            assert_eq!(proof.get("@context"), context.as_ref());

            let mut signed = unsigned.json;
            signed["proof"] = proof;
            CryptoSuite
                .verify_proof(test_public_key(), &make_update(signed))
                .unwrap_or_else(|e| panic!("{context:?}: {e:?}"));
        }
    }

    /// The document's and the proof's `@context` are equal or the proof is
    /// refused. Every proof here is validly signed, so only the comparison can
    /// refuse it.
    #[test]
    fn verify_proof_refuses_contexts_that_are_not_equal() {
        use serde_json::json;
        let not_an_array = "update @context is not an array";
        for (document, proof, detail) in [
            (
                Some(json!(["A"])),
                None,
                "update has an @context but proof has none",
            ),
            (
                Some(json!([])),
                None,
                "update has an @context but proof has none",
            ),
            (
                None,
                Some(json!(["A"])),
                "update has no @context but proof carries a non-empty @context",
            ),
            (
                None,
                Some(json!([])),
                "update has no @context but proof carries an empty @context",
            ),
            (
                Some(json!(["A", "B"])),
                Some(json!(["A"])),
                "proof context length does not match update context length",
            ),
            (
                Some(json!(["A", "B"])),
                Some(json!(["A", "C"])),
                "proof context does not match update context",
            ),
            (
                Some(json!(["A", 1])),
                Some(json!(["A", "1"])),
                "proof context does not match update context",
            ),
            (Some(json!("A")), None, not_an_array),
            (Some(json!("A")), Some(json!(["A"])), not_an_array),
            (Some(Value::Null), None, not_an_array),
            (Some(Value::Null), Some(json!([])), not_an_array),
            (Some(json!({})), None, not_an_array),
            (Some(json!({})), Some(json!([])), not_an_array),
        ] {
            let label = format!("{document:?} and {proof:?}");
            let update = forge_signed_update(update_json_with_contexts(document, proof));
            let err = CryptoSuite
                .verify_proof(test_public_key(), &update)
                .expect_err(&label);
            assert_eq!(err.code(), ErrorCode::ProofVerificationError, "{label}");
            assert_eq!(err.detail(), detail, "{label}");
        }
    }

    /// `create_proof` signs no update whose `@context` is present and not an
    /// array: it is malformed, not absent.
    #[test]
    fn create_proof_refuses_a_context_that_is_not_an_array() {
        for context in [
            serde_json::json!("A"),
            Value::Null,
            serde_json::json!({"a": "b"}),
        ] {
            let mut unsigned = unsigned_update();
            unsigned.json["@context"] = context.clone();
            let err = CryptoSuite
                .create_proof(&unsigned, proof_inner(), &test_secret_key())
                .expect_err("the @context is not an array");
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{context}");
            assert_eq!(err.detail(), "update @context is not an array", "{context}");
        }
    }

    // The BIP340 sign/verify core. `bip340_sign`/`bip340_verify` are
    // private, so these test them directly via `super::`. proofValue is
    // attacker-influenceable, so a mutated signature must not verify.

    #[test]
    fn test_bip340_sign_verify_round_trip() {
        // A signature produced by bip340_sign over a message verifies against the
        // signer's x-only public key.
        let sk = test_secret_key();
        let secp = Secp256k1::new();
        let xonly = sk.as_inner().public_key(&secp).x_only_public_key().0;
        let msg = Sha256Hash::from([0x11u8; 32]);

        let sig = bip340_sign(msg, &sk).expect("signing with a valid key must succeed");
        bip340_verify(msg, sig, &xonly).expect("a fresh signature must verify");
    }

    #[test]
    fn test_bip340_verify_rejects_flipped_signature_byte() {
        // Flipping one byte of the 64-byte signature must fail verification. Byte
        // index 32 is in the `s` scalar half; the mutation still parses through
        // Signature::from_slice (length is unchanged) but fails the Schnorr check
        // — so this is a VERIFY rejection, not a parse rejection: the detail is
        // the signature check's, not a decoding one's.
        let sk = test_secret_key();
        let secp = Secp256k1::new();
        let xonly = sk.as_inner().public_key(&secp).x_only_public_key().0;
        let msg = Sha256Hash::from([0x11u8; 32]);

        let sig = bip340_sign(msg, &sk).expect("signing with a valid key must succeed");
        let mut bytes: [u8; 64] = *sig.as_ref();
        bytes[32] ^= 0x01;
        let bad = Signature::from_slice(&bytes)
            .expect("a length-preserving byte flip still parses as a Signature");

        let err = bip340_verify(msg, bad, &xonly)
            .expect_err("a flipped signature byte must fail verification");
        match err {
            e if e.code() == ErrorCode::ProofVerificationError => {
                assert_eq!(e.detail(), "verification failed", "{e:?}");
            }
            other => panic!("expected ProofVerificationError, got {other:?}"),
        }
    }

    // The length half: a valid base58-btc encoding
    // of a NON-64-byte buffer passes the base check but must fail closed at
    // Signature::from_slice's length check with ProofVerification — never yield a
    // bogus Signature. The base-mismatch half is covered by
    // multibase_decode_rejects_non_base58btc; the from_bip21 network-mismatch
    // half of this rule lives in beacon.rs.
    #[test]
    fn test_multibase_decode_rejects_wrong_length() {
        // 32 bytes, correctly base58-btc-encoded: right base, wrong length.
        let short = [0x42u8; 32];
        let base58 = multibase::encode(Base::Base58Btc, short);
        assert!(
            base58.starts_with('z'),
            "sanity: base58-btc multibase prefix is 'z'"
        );

        let err = multibase_decode(&ProofValue(base58))
            .expect_err("a non-64-byte base58-btc body must be rejected");
        match err {
            e if e.code() == ErrorCode::ProofVerificationError => {}
            other => panic!("expected ProofVerification, got {other:?}"),
        }
    }

    // The highest-value interop fix: verify_proof must build the
    // proofOptions bytes from the ORIGINAL proof JSON (`update.json["proof"]`
    // minus proofValue), not a re-serialisation of the lossy typed ProofInner.
    // The helper below hand-forges a foreign proof over the SAME original-JSON
    // proofOptions the fixed verify path uses, so the two lossy-field positives
    // exercise exactly the divergence a typed re-emission would introduce.

    // The secp256k1 public key matching `test_secret_key()`. `verify_proof`
    // takes `crate::key::PublicKey` (== `secp256k1::PublicKey`) and derives its
    // own x-only key, matching what `bip340_sign` signs under.
    fn test_public_key() -> secp256k1::PublicKey {
        let secp = Secp256k1::new();
        test_secret_key().as_inner().public_key(&secp)
    }

    // Hand-forge a valid `proofValue` over `update_json` (which carries a `proof`
    // object; any existing proofValue is ignored) using the ORIGINAL-JSON
    // proofOptions path the fixed `verify_proof` uses:
    //   proofOptions = proof minus proofValue
    //   transformed  = update minus proof
    //   hash         = Sha256(Sha256(proofOptions) || Sha256(transformed))   [hash(), 151-159]
    // then BIP340-signs that hash with `test_secret_key()` and inserts the
    // base58-btc proofValue. Because it drives the SAME private
    // configure_proof/transform/hash chain, a NO-lossy-field control forged this
    // way verifies on any tree — proving the composition is faithful — while a
    // lossy-field variant only verifies once Task 1 stops discarding those bytes.
    fn forge_signed_update(mut update_json: serde_json::Value) -> Update {
        let suite = CryptoSuite;

        // proofOptions = proof minus proofValue (from the ORIGINAL JSON).
        let mut proof_options = update_json["proof"].clone();
        proof_options
            .as_object_mut()
            .expect("proof is a JSON object")
            .remove("proofValue");
        let proof_config = suite.configure_proof(&proof_options).unwrap();

        // transformed = update minus proof.
        let mut unsecured_json = update_json.clone();
        unsecured_json
            .as_object_mut()
            .expect("update json is a JSON object")
            .remove("proof");
        let transformed = suite.transform(&unsecured_json).unwrap();

        // hash = Sha256(Sha256(proof_config) || Sha256(transformed)).
        let hash = suite.hash(&transformed, &proof_config);
        let sig =
            bip340_sign(hash, &test_secret_key()).expect("signing with a valid key must succeed");
        let proof_value = multibase_encode(sig);

        update_json["proof"]["proofValue"] = serde_json::json!(proof_value.0);
        make_update(update_json)
    }

    #[test]
    fn verify_accepts_foreign_created_with_millis() {
        let suite = CryptoSuite;

        // CONTROL (composition gate, asserted FIRST): a proof whose `created` is a
        // plain `"...Z"` (no lossy field). The typed round-trip re-emits this
        // byte-identically, so it verifies on ANY tree — proving our hand-rolled
        // Sha256(proof_config) || Sha256(transformed) + BIP340 path faithfully
        // reproduces hash(). Only after this passes do we trust the lossy positive.
        let mut control = base_update_json();
        control["proof"]["created"] = serde_json::json!("2024-01-01T00:00:00Z");
        let control_update = forge_signed_update(control);
        suite.verify_proof(test_public_key(), &control_update).expect(
            "control: plain '...Z' created (no lossy field) must verify — composition is faithful",
        );

        // LOSSY POSITIVE: same proof but `created` carries JS-style millis
        // `"...00.000Z"`. The typed ProofInner round-trip normalises this to
        // `"...00Z"` (different JCS bytes); building proofOptions from the ORIGINAL
        // proof JSON (Task 1) preserves the millis, so the foreign signature
        // verifies. Reverting Task 1 makes THIS assertion fail (typed path drops
        // the `.000`) while the control above would still pass — so the test is
        // non-vacuous and exercises exactly the created-millis divergence.
        let mut lossy = base_update_json();
        lossy["proof"]["created"] = serde_json::json!("2024-01-01T00:00:00.000Z");
        let lossy_update = forge_signed_update(lossy);
        suite.verify_proof(test_public_key(), &lossy_update).expect(
            "foreign proof with '.000Z' created must verify (millis preserved by original-JSON proofOptions)",
        );
    }

    #[test]
    fn verify_accepts_unknown_extension_property() {
        let suite = CryptoSuite;

        // CONTROL (composition gate, asserted FIRST): no extension property. Same
        // faithful-composition guarantee as above — verifies on any tree.
        let control = base_update_json();
        let control_update = forge_signed_update(control);
        suite
            .verify_proof(test_public_key(), &control_update)
            .expect("control: no extension property must verify — composition is faithful");

        // LOSSY POSITIVE: an unknown extension property INSIDE `proof`. ProofInner
        // has no `#[serde(flatten)]` catch-all, so the typed round-trip DROPS this
        // key (different JCS bytes). Original-JSON proofOptions (Task 1) retains
        // it, so the foreign proof verifies — and the property, being inside the
        // signed proofOptions, is authenticated. Reverting Task 1 makes THIS
        // assertion fail (typed path drops the key) while the control still
        // passes — non-vacuous, exercising the extension-property divergence.
        let mut lossy = base_update_json();
        lossy["proof"]["foreignExtension"] = serde_json::json!("interop");
        let lossy_update = forge_signed_update(lossy);
        suite
            .verify_proof(test_public_key(), &lossy_update)
            .expect("foreign proof carrying an unknown extension property must verify");
    }

    #[test]
    fn verify_proof_round_trips_locally_signed() {
        // A3 lock: a LOCALLY self-signed update (create_proof -> assemble Update
        // JSON exactly as construct_signed_update does) must still verify through
        // the fixed original-JSON proofOptions path. For a locally-built proof
        // (`created: None`, no extension props) the original JSON minus proofValue
        // is byte-identical to the old typed serialisation, so this positive holds
        // — the fix does not regress the sign->verify round-trip.
        let suite = CryptoSuite;

        // Unsigned document with valid sourceHash/targetHash (base_update_json
        // with the proof removed) so the assembled Update parses.
        let mut unsigned_json = base_update_json();
        unsigned_json
            .as_object_mut()
            .expect("base_update_json is a JSON object")
            .remove("proof");
        let unsigned = UnsecuredUpdate {
            json: unsigned_json,
        };

        let proof = suite
            .create_proof(&unsigned, proof_inner(), &test_secret_key())
            .expect("signing with a valid key must succeed");

        // Assemble the signed Update JSON exactly as
        // `assemble_signed_update` does: the unsigned JSON with "proof" inserted.
        let mut signed_json = unsigned.json;
        signed_json
            .as_object_mut()
            .expect("unsigned update is a JSON object")
            .insert(
                "proof".to_string(),
                serde_json::to_value(&proof).expect("proof serializes to JSON"),
            );

        let update =
            Update::from_json_value(signed_json).expect("locally signed update must parse");

        suite.verify_proof(test_public_key(), &update).expect(
            "a locally self-signed update must still verify through the original-JSON proofOptions path",
        );
    }

    /// Verify every update-step proof of every positive, update-bearing vendor
    /// vector, exactly as shipped in `output.json`.
    ///
    /// This is where a proof produced by another implementation reaches this
    /// crate's BIP340 verification path directly, whether or not the vector's
    /// Resolve row is driven: the genesis-key and update-crypto drivers re-sign
    /// the update with the vector's own secret and so only ever verify their
    /// own signature. The pinned-context check lives in `apply_update`, not
    /// here, so what is under test is the JCS / proof-options composition, and
    /// this fails loudly if it ever diverges from the vendor's.
    ///
    /// The vectors are selected by rule, not by a list of ids: every vector that
    /// is not negative and ships at least one update step. Negative vectors are
    /// left out because some of them carry a deliberately bad proof.
    ///
    /// The signing key is the one the vector's own `sourceDocument` names for
    /// the proof's `verificationMethod`, so a proof that verifies under some
    /// other key does not pass. A flipped signature byte proves the assertion
    /// bites.
    #[test]
    fn vendor_update_proofs_verify_under_this_cryptosuite() {
        use crate::document::Document;
        use crate::test_vectors::{Corpus, UpdateLayout, discover_in};
        use crate::update::Update;
        use crate::zcap::proof::ProofPurpose;

        if !crate::test_vectors::test_suite_checked_out() {
            eprintln!(
                "SKIP: test-suite submodule absent; run `git submodule update --init --recursive`"
            );
            return;
        }

        // Re-derive the signing key from the step's own sourceDocument.
        fn invoking_key_for(
            source_document: &serde_json::Value,
            update: &Update,
            ctx: &str,
        ) -> PublicKey {
            let source = Document::from_json_string(&source_document.to_string())
                .unwrap_or_else(|e| panic!("{ctx}: sourceDocument must parse: {e}"));
            source
                .fields
                .invoking_public_key(&update.proof.inner.verification_method)
                .unwrap_or_else(|e| {
                    panic!(
                        "{ctx}: the proof's verificationMethod must be an invoking entry of \
                         sourceDocument: {e}"
                    )
                })
        }

        let mut verified = 0usize;
        let mut first_proof: Option<(String, serde_json::Value, serde_json::Value)> = None;
        for vector in discover_in(&Corpus::test_suite())
            .into_iter()
            .filter(|v| !v.is_negative() && v.update_layout != UpdateLayout::None)
        {
            for step in vector.update_layout.step_prefixes() {
                let ctx = format!("{} {step}", vector.id);
                let input = vector.fixture(&format!("{step}/input.json"));
                let output = vector.fixture(&format!("{step}/output.json"));
                let update = Update::from_json_value(output["signedUpdate"].clone())
                    .unwrap_or_else(|e| panic!("{ctx}: signedUpdate must parse: {e}"));
                let key = invoking_key_for(&input["sourceDocument"], &update, &ctx);
                CryptoSuite
                    .data_integrity_verify_proof(key, &update, &ProofPurpose::CapabilityInvocation)
                    .unwrap_or_else(|e| {
                        panic!(
                            "{ctx}: the vendor's proofValue must verify under this cryptosuite: {e}"
                        )
                    });
                verified += 1;
                first_proof.get_or_insert_with(|| {
                    (
                        ctx.clone(),
                        input["sourceDocument"].clone(),
                        output["signedUpdate"].clone(),
                    )
                });
            }
        }
        assert!(
            verified >= 156,
            "expected at least 156 vendor update proofs (every update step of the 27 positive \
             update-bearing sets on each of four networks), verified {verified}"
        );

        // Anti-vacuity: one flipped signature byte must fail.
        let (ctx, source_document, mut signed) =
            first_proof.expect("the floor assertion above implies at least one proof was seen");
        let proof_value = signed["proof"]["proofValue"]
            .as_str()
            .unwrap_or_else(|| panic!("{ctx}: proofValue must be a string"))
            .to_string();
        let (base, mut sig) = decode(&proof_value)
            .unwrap_or_else(|e| panic!("{ctx}: proofValue must be multibase: {e}"));
        *sig.last_mut().expect("a BIP340 signature is 64 bytes") ^= 0x01;
        signed["proof"]["proofValue"] = Value::String(encode(base, sig));
        let tampered = Update::from_json_value(signed)
            .unwrap_or_else(|e| panic!("{ctx}: a proofValue-only swap must still parse: {e}"));
        let key = invoking_key_for(&source_document, &tampered, &ctx);
        let err = CryptoSuite
            .data_integrity_verify_proof(key, &tampered, &ProofPurpose::CapabilityInvocation)
            .expect_err("a proofValue with one flipped byte must not verify");
        assert_eq!(
            err.code(),
            ErrorCode::ProofVerificationError,
            "{ctx}: {err:?}"
        );
        assert_eq!(
            err.detail(),
            "verification failed",
            "{ctx}: a flipped signature byte must fail the BIP340 check itself, not an earlier \
             structural check, got {err:?}"
        );
    }

    // The bip340-jcs-2025 test vectors of the cryptosuite specification
    // (dcdpr/data-integrity-schnorr-secp256k1, TestVectors/), vendored under
    // fixtures/bip340-jcs-2025 with their provenance in its README. The `.txt`
    // files carry no trailing newline, so they are compared byte for byte.
    use crate::key::PublicKeyExt;

    const SPEC_UNSIGNED: &str = include_str!("../fixtures/bip340-jcs-2025/unsigned.json");
    const SPEC_CANON_DOC: &str = include_str!("../fixtures/bip340-jcs-2025/canonDocJCS.txt");
    const SPEC_DOC_HASH: &str = include_str!("../fixtures/bip340-jcs-2025/docHashJCS.txt");
    const SPEC_PROOF_CONFIG: &str = include_str!("../fixtures/bip340-jcs-2025/proofConfigJCS.json");
    const SPEC_PROOF_CANON: &str = include_str!("../fixtures/bip340-jcs-2025/proofCanonJCS.txt");
    const SPEC_PROOF_HASH: &str = include_str!("../fixtures/bip340-jcs-2025/proofHashJCS.txt");
    const SPEC_HASH_DATA: &str = include_str!("../fixtures/bip340-jcs-2025/hashDataJCS.txt");
    const SPEC_FINAL_HASH: &str = include_str!("../fixtures/bip340-jcs-2025/finalHashJCS.txt");
    const SPEC_SIGNED: &str = include_str!("../fixtures/bip340-jcs-2025/signedJCS.json");
    const SPEC_SIG_HEX: &str = include_str!("../fixtures/bip340-jcs-2025/sigHexJCS.txt");
    const SPEC_SIG_BASE58: &str = include_str!("../fixtures/bip340-jcs-2025/sigBTC58JCS.txt");
    const SPEC_PUBLIC_KEY_MULTIBASE: &str =
        include_str!("../fixtures/bip340-jcs-2025/publicKeyMultibase.txt");

    fn spec_json(text: &str) -> Value {
        serde_json::from_str(text).expect("a vendored specification vector is valid JSON")
    }

    /// The specification's signed credential split as `verify_proof` splits a secured
    /// document: the document without `proof`, the proof options (`proof` without
    /// `proofValue`), and the `proofValue` string.
    fn spec_signed_parts() -> (Value, Value, String) {
        let mut document = spec_json(SPEC_SIGNED);
        let mut proof_options = document
            .as_object_mut()
            .expect("signedJCS.json is a JSON object")
            .remove("proof")
            .expect("signedJCS.json carries a proof");
        let proof_value = proof_options
            .as_object_mut()
            .expect("the proof is a JSON object")
            .remove("proofValue")
            .expect("the proof carries a proofValue");
        let proof_value = proof_value
            .as_str()
            .expect("proofValue is a string")
            .to_string();
        (document, proof_options, proof_value)
    }

    fn sha256_hex(text: &str) -> String {
        hex::encode(Sha256::digest(text.as_bytes()))
    }

    #[test]
    fn bip340_jcs_2025_vectors_canonicalize_and_hash() {
        let suite = CryptoSuite;
        let (document, proof_options, _) = spec_signed_parts();

        // Transformation: the unsigned credential, and the signed one with its proof
        // removed, both canonicalize to the specification's canonical document.
        let canon_doc = suite.transform(&spec_json(SPEC_UNSIGNED)).unwrap();
        assert_eq!(canon_doc, SPEC_CANON_DOC);
        assert_eq!(suite.transform(&document).unwrap(), SPEC_CANON_DOC);

        // Proof configuration: the published options, and the signed proof without
        // its proofValue, both canonicalize to the specification's canonical config.
        let proof_canon = suite
            .configure_proof(&spec_json(SPEC_PROOF_CONFIG))
            .unwrap();
        assert_eq!(proof_canon, SPEC_PROOF_CANON);
        assert_eq!(
            suite.configure_proof(&proof_options).unwrap(),
            SPEC_PROOF_CANON
        );

        // Hashing: each part, their concatenation (proof config first), and the
        // final hash that is signed.
        assert_eq!(sha256_hex(&canon_doc), SPEC_DOC_HASH);
        assert_eq!(sha256_hex(&proof_canon), SPEC_PROOF_HASH);
        assert_eq!(
            format!("{SPEC_PROOF_HASH}{SPEC_DOC_HASH}"),
            SPEC_HASH_DATA,
            "hashData is the proof config hash followed by the document hash"
        );
        let final_hash = suite.hash(&canon_doc, &proof_canon);
        assert_eq!(hex::encode(final_hash.as_bytes()), SPEC_FINAL_HASH);
    }

    #[test]
    fn bip340_jcs_2025_vector_signature_verifies() {
        let suite = CryptoSuite;
        let (document, proof_options, proof_value) = spec_signed_parts();

        // The proofValue is the published base58-btc signature, and it decodes to
        // the published signature bytes.
        assert_eq!(proof_value, SPEC_SIG_BASE58);
        let sig = multibase_decode(&ProofValue(proof_value))
            .expect("the specification's proofValue is a base58-btc 64-byte signature");
        assert_eq!(hex::encode(sig.as_ref()), SPEC_SIG_HEX);

        // The specification's public key round-trips through the Multikey encoding.
        let key = PublicKey::from_multikey(SPEC_PUBLIC_KEY_MULTIBASE)
            .expect("the specification's publicKeyMultibase is a secp256k1 Multikey");
        assert_eq!(key.to_multikey(), SPEC_PUBLIC_KEY_MULTIBASE);

        // Every verification step on the specification's credential accepts its
        // signature.
        let hash = suite.hash(
            &suite.transform(&document).unwrap(),
            &suite.configure_proof(&proof_options).unwrap(),
        );
        suite
            .proof_verify(hash, sig, key)
            .expect("the specification's signature verifies under its public key");
    }

    #[test]
    fn bip340_jcs_2025_vector_rejects_a_flipped_byte_and_a_changed_document() {
        let suite = CryptoSuite;
        let (document, proof_options, proof_value) = spec_signed_parts();
        let sig = multibase_decode(&ProofValue(proof_value))
            .expect("the specification's proofValue is a base58-btc 64-byte signature");
        let key = PublicKey::from_multikey(SPEC_PUBLIC_KEY_MULTIBASE)
            .expect("the specification's publicKeyMultibase is a secp256k1 Multikey");
        let proof_config = suite.configure_proof(&proof_options).unwrap();

        // One flipped byte in the `s` half of the signature.
        let mut bytes: [u8; 64] = *sig.as_ref();
        bytes[32] ^= 0x01;
        let flipped = Signature::from_slice(&bytes)
            .expect("a length-preserving byte flip still parses as a Signature");
        let hash = suite.hash(&suite.transform(&document).unwrap(), &proof_config);
        let err = suite
            .proof_verify(hash, flipped, key)
            .expect_err("a flipped signature byte must fail verification");
        match err {
            e if e.code() == ErrorCode::ProofVerificationError => {
                assert_eq!(e.detail(), "verification failed", "{e:?}");
            }
            other => panic!("expected ProofVerificationError, got {other:?}"),
        }

        // One character added to the credential's name.
        let mut changed = document;
        assert_eq!(changed["name"], "Alumni Credential");
        changed["name"] = Value::String("Alumni Credential!".into());
        let hash = suite.hash(&suite.transform(&changed).unwrap(), &proof_config);
        let err = suite
            .proof_verify(hash, sig, key)
            .expect_err("a changed document must fail verification");
        match err {
            e if e.code() == ErrorCode::ProofVerificationError => {
                assert_eq!(e.detail(), "verification failed", "{e:?}");
            }
            other => panic!("expected ProofVerificationError, got {other:?}"),
        }
    }
}
