//! Signed updates: parsing, hashing, and what of an update is judged when.
//!
//! [`Update`] holds an update whose every member reads. Resolution needs less
//! until it applies one: [`AnnouncedUpdate`] is an update a beacon signal can
//! announce, whose other members are judged at Apply. [`UpdateEntry`] is an
//! entry of the sidecar's `updates`, whatever it holds: a fault in it matters
//! only once a signal announces it (did-btcr2/src/operations/resolve.md:64).

use crate::zcap::proof::Proof;
use crate::{canonical_hash::CanonicalHash, error::Btcr2Error, identifier::Sha256Hash, json_tools};
use json_patch::Patch;
use onlyerror::Error;
use serde_json::Value;
use std::num::NonZeroU64;

/// Why the update parser refused a signed update. Callers outside this crate
/// see it only as the source of the `INVALID_DID_UPDATE` error the parser
/// returns.
#[derive(Debug, Error)]
pub(crate) enum Error {
    /// The update is not a JSON object: an array, a string, a number, a
    /// boolean or null. Checked before any member is read.
    #[error("the update is not a JSON object")]
    NotAnObject,

    /// The update text, or its proof or patch, does not parse.
    #[error("the update's JSON is malformed")]
    Json(#[from] serde_json::Error),

    /// A member the update needs is missing or has the wrong type or form.
    #[error("a member of the update is missing or malformed")]
    JsonValue(#[from] json_tools::JsonError),

    /// `targetVersionId` is zero; versions count from 1. A value that is not
    /// an unsigned integer is a [`Self::JsonValue`]. The integer conversion's
    /// refusal is the source.
    #[error("the update's targetVersionId is zero")]
    InvalidTargetVersionId(#[source] std::num::TryFromIntError),

    /// The update's JSON Patch has more operations than the limit.
    #[error("the update's JSON Patch has {count} operations; the limit is {limit}")]
    TooManyPatchOperations {
        /// Operations in the patch.
        count: usize,
        /// The limit, [`crate::limits::MAX_PATCH_OPERATIONS`].
        limit: usize,
    },

    /// The update is not I-JSON, so RFC 8785 cannot canonicalize it
    /// faithfully (RFC 8785 §3.1 and §5).
    #[error("the update is not I-JSON: {0}")]
    NotIJson(crate::jcs::Error),

    /// The update repeats a member name inside one object, so it is not
    /// I-JSON and RFC 8785 cannot canonicalize what was signed (RFC 8785 §3.1, §5).
    #[error("the update is not I-JSON: the member name at `{pointer}` is given more than once")]
    DuplicateMember {
        /// RFC 6901 JSON Pointer to the repeated member.
        pointer: String,
    },

    /// The update's JSON Patch does not have the shape RFC 6902 §3 gives one.
    #[error("the update's JSON Patch is not an RFC 6902 JSON Patch")]
    PatchShape(#[from] PatchShapeError),
}

/// Every update the parser refuses is an `INVALID_DID_UPDATE`. An update over
/// the patch-operation limit says so in its own detail; every other refusal
/// keeps its reason as the error's source, and a JSON Patch of the wrong
/// shape keeps the [`PatchShapeError`] itself as the source, so a caller can
/// read the operation's index through a downcast.
impl From<Error> for Btcr2Error {
    fn from(err: Error) -> Self {
        match err {
            Error::TooManyPatchOperations { count, limit } => Btcr2Error::invalid_did_update(
                format!("the update's JSON Patch has {count} operations; the limit is {limit}"),
            ),
            Error::PatchShape(shape) => {
                Btcr2Error::invalid_did_update("the update is invalid").with_source(shape)
            }
            other => Btcr2Error::invalid_did_update("the update is invalid").with_source(other),
        }
    }
}

/// The refusal of an update a signal announces: `hash` is the hash the signal
/// carries or names, `reason` what [`UpdateHead::read`] refused at the match,
/// or the full parse at Apply. The one wording for both steps, and for an
/// update from the sidecar and one the caller fetched. The reason is the
/// source; as in the conversion above, a JSON Patch of the wrong shape gives
/// the [`PatchShapeError`] itself.
pub(crate) fn refused_when_announced(hash: Sha256Hash, reason: Error) -> Btcr2Error {
    let refusal = Btcr2Error::invalid_did_update(format!(
        "update_hash={}: the update is invalid",
        hex::encode(hash.as_bytes())
    ));
    match reason {
        Error::PatchShape(shape) => refusal.with_source(shape),
        reason => refusal.with_source(reason),
    }
}

/// The update parser's own refusal behind an `INVALID_DID_UPDATE`, for tests
/// that check which refusal it was. Panics if `err` has no such source.
#[cfg(test)]
pub(crate) fn update_cause(err: &Btcr2Error) -> &Error {
    std::error::Error::source(err)
        .and_then(|source| source.downcast_ref::<Error>())
        .unwrap_or_else(|| panic!("the update parser's refusal is the source of {err:?}"))
}

/// Why a JSON Patch was refused before it was parsed: its shape is not the
/// one RFC 6902 §3 gives a JSON Patch. Returned by
/// [`Update::check_patch_operations`]; update parsing reports it as the
/// source of an `INVALID_DID_UPDATE` error. It carries no specification error
/// code of its own.
///
/// Non-exhaustive: new refusals are added as the patch checks follow
/// RFC 6902, so a match outside this crate needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::PatchShapeError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &PatchShapeError) -> u8 {
///     match value {
///         PatchShapeError::OperationNotObject { .. } => 0,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::PatchShapeError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &PatchShapeError) -> u8 {
///     match value {
///         PatchShapeError::OperationNotObject { .. } => 0,
///         _ => 1,
///     }
/// }
/// ```
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatchShapeError {
    /// An operation in the JSON Patch is not a JSON object.
    #[error("the update's JSON Patch operation at index {index} is not a JSON object")]
    OperationNotObject {
        /// Zero-based index of the first operation that is not an object.
        index: usize,
    },
}

/// The `@context` every BTCR2 Unsigned Update carries, in this exact order
/// (did-btcr2/src/data-structures.md, "BTCR2 Unsigned Update"). A resolver
/// rejects an update, or a proof, whose `@context` differs in membership or
/// order. The array sits inside the JCS-canonicalized bytes, so changing it
/// changes every update hash and every proof.
pub const UPDATE_CONTEXT: [&str; 4] = [
    "https://w3id.org/json-ld-patch/v1",
    "https://w3id.org/zcap/v1",
    "https://w3id.org/security/data-integrity/v2",
    "https://btcr2.dev/context/v1",
];

/// A signed DID update: the source/target JSON Document Hashes, the target
/// version, the BIP340 Data Integrity proof, and the JSON Patch to apply.
#[derive(Clone, Debug)]
pub struct Update {
    /// JSON Document Hash of the document this update applies to. For an
    /// external DID's first update this is the hash of the initial document
    /// after `did:btcr2:_` placeholder substitution — see
    /// `IntermediateDocument::into_initial`.
    pub(crate) source_hash: Sha256Hash,
    pub(crate) target_hash: Sha256Hash,
    pub(crate) target_version_id: NonZeroU64,
    pub(crate) proof: Proof,
    pub(crate) patch: Patch,

    pub(crate) json: Value,

    /// The JSON Document Hash of `json`, computed once when the update is
    /// parsed so that hashing cannot fail afterwards; `json` is never changed
    /// after that.
    json_document_hash: Sha256Hash,
}

impl Update {
    /// Parse a signed update from a JSON string.
    ///
    /// Every refusal is an `INVALID_DID_UPDATE` error whose source gives the
    /// reason. The text is refused if any object in it repeats a member name:
    /// a parsed value keeps only the last occurrence, so two texts differing
    /// in an earlier one would hash and verify alike (RFC 8785 §3.1, §5).
    pub fn from_json_string(json: &str) -> Result<Self, Btcr2Error> {
        Ok(Self::parse_json_string(json)?)
    }

    /// Parse a signed update from an already-deserialized JSON [`Value`].
    ///
    /// Every refusal is an `INVALID_DID_UPDATE` error. An update over the
    /// patch-operation limit says so in its detail; any other refusal gives
    /// its reason as the error's source, a [`PatchShapeError`] for a JSON
    /// Patch of the wrong shape.
    pub fn from_json_value(json: Value) -> Result<Self, Btcr2Error> {
        Ok(Self::parse_json_value(json)?)
    }

    fn parse_json_string(json: &str) -> Result<Self, Error> {
        if let Some(pointer) = crate::json::first_repeat(json.as_bytes())? {
            return Err(Error::DuplicateMember { pointer });
        }
        let json = serde_json::from_str(json)?;

        Self::parse_json_value(json)
    }

    fn parse_json_value(json: Value) -> Result<Self, Error> {
        let members = UpdateMembers::read(&json)?;
        Ok(Self::from_members(json, members))
    }

    /// The update whose members `members` were read from `json`.
    fn from_members(json: Value, members: UpdateMembers) -> Self {
        let UpdateMembers {
            source_hash,
            target_hash,
            head:
                UpdateHead {
                    target_version_id,
                    json_document_hash,
                },
            proof,
            patch,
        } = members;
        Self {
            source_hash,
            target_hash,
            target_version_id,
            proof,
            patch,
            json,
            json_document_hash,
        }
    }

    /// Refuse a JSON Patch whose operations are not all JSON objects.
    ///
    /// RFC 6902 §3 makes a JSON Patch an array of objects, one per operation.
    /// The JSON Patch deserializer also reads an operation written as an array
    /// (`["add", "/x", 1]`: the `op` first, then the other members in order),
    /// so the shape is checked on the value before it is deserialized. A
    /// `patch` that is not an array passes here and is left to the
    /// deserializer; update parsing refuses it as `INVALID_DID_UPDATE`.
    pub fn check_patch_operations(patch: &Value) -> Result<(), PatchShapeError> {
        match patch
            .as_array()
            .and_then(|ops| ops.iter().position(|op| !op.is_object()))
        {
            Some(index) => Err(PatchShapeError::OperationNotObject { index }),
            None => Ok(()),
        }
    }

    /// The JSON Document Hash of this signed update, proof included
    /// (did-btcr2/src/algorithms.md:136-139: RFC 8785 canonical form, then
    /// SHA-256). A Singleton Beacon Signal carries these 32 bytes, and the
    /// resolver matches sidecar updates on them. Computed when the update was
    /// parsed; the crate keys its sidecar lookup on this same value.
    pub fn json_document_hash(&self) -> Sha256Hash {
        self.json_document_hash
    }

    /// The update's `@context`, and its proof's, must be the pinned BTCR2
    /// Unsigned Update context array — same URLs, same order
    /// (did-btcr2/src/operations/resolve.md, "Check update.proof"). Any other
    /// value is an invalid DID update.
    ///
    /// Both arrays are compared as JSON values against [`UPDATE_CONTEXT`]; a
    /// missing key indexes to `Null`, which is not the pinned array, so a
    /// malformed update is rejected the same way with no panic path.
    pub(crate) fn ensure_pinned_context(&self) -> Result<(), Btcr2Error> {
        let pinned = serde_json::json!(UPDATE_CONTEXT);
        if self.json["@context"] != pinned {
            return Err(Btcr2Error::invalid_did_update(
                "update @context is not the pinned BTCR2 Unsigned Update context array",
            ));
        }
        if self.json["proof"]["@context"] != pinned {
            return Err(Btcr2Error::invalid_did_update(
                "update proof @context is not the pinned BTCR2 Unsigned Update context array",
            ));
        }
        Ok(())
    }

    /// Build an **unsigned** singleton-beacon announcement transaction plus each
    /// input's precomputed sighash.
    ///
    /// Sans-I/O primitive and **keyless**: given this signed update plus a
    /// singleton beacon's funding inputs, produce an
    /// [`UnsignedBeaconTx`](crate::UnsignedBeaconTx) whose transaction's **last**
    /// output is `OP_RETURN <32-byte JSON Document Hash>` (the resolver reads
    /// only `outputs.last()`). The 32 signal bytes are
    /// [`Update::json_document_hash`] — the same value the resolver's sidecar
    /// `update_lookup_table` keys on. No beacon
    /// secret key crosses into the core: the caller signs the returned sighashes
    /// (where the beacon key lives) and finalizes into a
    /// [`SignedBeaconTx`](crate::SignedBeaconTx).
    ///
    /// The signing scheme for each input is inferred from its `script_pubkey`:
    /// P2PKH (legacy ECDSA), P2WPKH (segwit-v0 ECDSA), or P2TR (key-path
    /// Schnorr/BIP340). Any other script type yields
    /// [`AnnounceError::UnsupportedScriptType`](crate::AnnounceError::UnsupportedScriptType).
    /// All sighashes are computed on the fully-unsigned transaction (every input
    /// still has an empty `script_sig`/witness), so a later input's sighash never
    /// observes an earlier input's signature.
    ///
    /// Outputs are `[change?, op_return]`: a change output is emitted (before the
    /// OP_RETURN) only when `change > dust`; when `change <= dust` the remainder
    /// folds into the fee. `change = sum(prevouts) - fee` (the OP_RETURN output
    /// has value 0); an absolute `fee` is used with no vsize/feerate estimation.
    /// Broadcasting the finalized transaction is the caller's responsibility
    /// (sans-I/O purity).
    ///
    /// # No secret key (deliberate scope)
    ///
    /// This build path is **keyless**: no beacon secret key is a parameter, so
    /// none is copied into or scrubbed from the core. The beacon key stays with
    /// the wallet, which signs the returned [`Sighash`](crate::Sighash) values
    /// and cross-checks prevout ownership at the signing site.
    ///
    /// # Errors
    ///
    /// [`AnnounceError::NoPrevouts`](crate::AnnounceError::NoPrevouts) for an
    /// empty `prevouts`, and
    /// [`AnnounceError::NoBeaconInput`](crate::AnnounceError::NoBeaconInput)
    /// when no prevout is locked to `beacon_address`'s script: a transaction
    /// that does not spend from the beacon address is not a Beacon Signal
    /// (did-btcr2/src/operations/update.md:162,
    /// did-btcr2/src/operations/resolve.md:141). The rule here is "at least
    /// one": other prevouts may be locked elsewhere. A wallet that wants to
    /// fund only from the beacon enforces that itself, and the signer still
    /// rejects any prevout its key does not own
    /// ([`AnnounceError::KeyDoesNotOwnPrevout`](crate::AnnounceError::KeyDoesNotOwnPrevout)).
    /// [`AnnounceError::InsufficientFunds`](crate::AnnounceError::InsufficientFunds)
    /// when the prevouts do not cover `fee`, and
    /// [`AnnounceError::UnsupportedScriptType`](crate::AnnounceError::UnsupportedScriptType)
    /// for a prevout script outside the three schemes above.
    pub fn build_unsigned(
        &self,
        beacon_address: &esploda::bitcoin::Address,
        prevouts: &[crate::beacon::Prevout],
        fee: u64,
        change_address: &esploda::bitcoin::Address,
    ) -> Result<crate::beacon::UnsignedBeaconTx, crate::beacon::AnnounceError> {
        use crate::beacon::{
            AnnounceError, BeaconInput, BeaconInputScheme, Sighash, UnsignedBeaconTx,
        };
        use esploda::bitcoin::{
            ScriptBuf, Transaction, TxIn, TxOut, Witness,
            absolute::LockTime,
            blockdata::script::{Builder, PushBytesBuf},
            hashes::Hash,
            sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
        };

        // Guard: a zero-input transaction is consensus-invalid even at fee == 0.
        if prevouts.is_empty() {
            return Err(AnnounceError::NoPrevouts);
        }

        // At least one input must spend from the beacon address, or the
        // announcement is not a Beacon Signal (update.md:162, resolve.md:141).
        let beacon_script = beacon_address.script_pubkey();
        if !prevouts.iter().any(|p| p.script_pubkey == beacon_script) {
            return Err(AnnounceError::NoBeaconInput);
        }

        // 1. The 32 signal bytes: the JSON Document Hash of the full signed
        //    update (the sidecar key the resolver matches on).
        let signal: [u8; 32] = *self.json_document_hash().as_bytes();

        // 2. Build the OP_RETURN signal output (value 0).
        let pb = PushBytesBuf::from(signal);
        let op_return_spk: ScriptBuf = Builder::new()
            .push_opcode(esploda::bitcoin::blockdata::opcodes::all::OP_RETURN)
            .push_slice(&pb)
            .into_script();
        let op_return = TxOut {
            value: 0,
            script_pubkey: op_return_spk,
        };

        // 3. change = sum(inputs) - fee; reject underflow.
        let inputs_total: u64 = prevouts.iter().map(|p| p.value).sum();
        if inputs_total < fee {
            return Err(AnnounceError::InsufficientFunds {
                inputs: inputs_total,
                fee,
            });
        }
        let change = inputs_total - fee;
        let change_spk = change_address.script_pubkey();
        let dust: u64 = change_spk.dust_value().to_sat();

        // 4. Output order: [change?, op_return]. OP_RETURN is ALWAYS LAST.
        let mut output = Vec::with_capacity(2);
        if change > dust {
            output.push(TxOut {
                value: change,
                script_pubkey: change_spk,
            });
        }
        output.push(op_return);

        // 5. Assemble the unsigned transaction (empty script_sig/witness).
        let input: Vec<TxIn> = prevouts
            .iter()
            .map(|p| TxIn {
                previous_output: p.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: esploda::bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input,
            output,
        };

        // The P2TR sighash commits to ALL spent outputs, so build them up front
        // in input order.
        let all_txouts: Vec<TxOut> = prevouts
            .iter()
            .map(|p| TxOut {
                value: p.value,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect();

        // 6. Precompute EVERY input's sighash on the fully-unsigned tx (all
        //    script_sigs/witnesses still empty), so a later input's sighash never
        //    observes an earlier input's signature. No secret key is touched: the
        //    scheme is inferred from the prevout scriptPubKey and the ownership
        //    cross-check relocates to the signing site (where the beacon key
        //    lives).
        let mut inputs = Vec::with_capacity(prevouts.len());
        for (idx, prevout) in prevouts.iter().enumerate() {
            let spk = &prevout.script_pubkey;
            let value = prevout.value;

            let (sighash_bytes, scheme): ([u8; 32], BeaconInputScheme) = if spk.is_p2pkh() {
                let sighash = SighashCache::new(&tx)
                    .legacy_signature_hash(idx, spk, EcdsaSighashType::All as u32)
                    .map_err(|e| AnnounceError::Signing(e.to_string()))?;
                (*sighash.as_byte_array(), BeaconInputScheme::P2pkh)
            } else if spk.is_v0_p2wpkh() {
                let script_code = spk
                    .p2wpkh_script_code()
                    .ok_or(AnnounceError::UnsupportedScriptType)?;
                let sighash = SighashCache::new(&tx)
                    .segwit_signature_hash(idx, &script_code, value, EcdsaSighashType::All)
                    .map_err(|e| AnnounceError::Signing(e.to_string()))?;
                (*sighash.as_byte_array(), BeaconInputScheme::P2wpkh)
            } else if spk.is_v1_p2tr() {
                let sighash = SighashCache::new(&tx)
                    .taproot_key_spend_signature_hash(
                        idx,
                        &Prevouts::All(&all_txouts),
                        TapSighashType::Default,
                    )
                    .map_err(|e| AnnounceError::Signing(e.to_string()))?;
                (*sighash.as_byte_array(), BeaconInputScheme::P2tr)
            } else {
                return Err(AnnounceError::UnsupportedScriptType);
            };

            inputs.push(BeaconInput {
                input_index: idx,
                sighash: Sighash::from(sighash_bytes),
                scheme,
                value,
                script_pubkey: spk.clone(),
            });
        }

        // 7. Internal infallible producer — the unsigned tx was built valid here.
        Ok(UnsignedBeaconTx { tx, inputs })
    }
}

impl AsRef<Value> for Update {
    fn as_ref(&self) -> &Value {
        &self.json
    }
}

/// The refusal of anything but a JSON object: a BTCR2 Signed Update is a Map
/// (did-btcr2/src/data-structures.md:185), and an update that is not a JSON
/// object is INVALID_DID_UPDATE (did-btcr2/src/operations/resolve.md:165).
/// Checked before a member is read, so the reason names the shape, not a
/// missing member.
fn check_object(json: &Value) -> Result<(), Error> {
    if json.is_object() {
        Ok(())
    } else {
        Err(Error::NotAnObject)
    }
}

/// The update's `targetVersionId`.
fn read_target_version_id(json: &Value) -> Result<NonZeroU64, Error> {
    // `targetVersionId` is a JSON *number*, intentionally NOT the string form
    // used by the sibling `versionId` field in DocumentMetadata
    // (`version_id_serde`). The spec carries it unquoted
    // (did-btcr2/src/data-structures.md:157-159,
    // did-btcr2/src/example-data/btcr2-signed-update.json:29) and does integer
    // arithmetic/comparison on it during resolve
    // (did-btcr2/src/operations/resolve.md:209-227: `targetVersionId - 2`,
    // `== current_version_id + 1`). Do NOT "fix" this asymmetry by accepting a
    // string here — a string-form value must be rejected as UnexpectedJsonType.
    NonZeroU64::try_from(json_tools::uint_from_object(json, "targetVersionId")?)
        .map_err(Error::InvalidTargetVersionId)
}

/// The version the hash of `json` commits to, for an update whose
/// `targetVersionId` [`read_target_version_id`] refuses: the integer its
/// number's double value is. RFC 8785 writes `2.0`, `2e0` and `2` alike, so
/// an entry written `2.0` has the hash of the update announced as `2`.
fn hashed_target_version_id(json: &Value) -> Option<NonZeroU64> {
    // `u64::MAX as f64` is 2^64. An integral double below it converts exactly.
    json.get("targetVersionId")?
        .as_f64()
        .filter(|version| version.fract() == 0.0 && (1.0..u64::MAX as f64).contains(version))
        .and_then(|version| NonZeroU64::new(version as u64))
}

/// The JSON Document Hash of an update whose numbers
/// [`crate::jcs::check_numbers`] has passed. Cannot fail after that check;
/// reported, not assumed.
fn read_hash(json: &Value) -> Result<Sha256Hash, Error> {
    crate::jcs::hash(json).map_err(Error::NotIJson)
}

/// What the resolver needs of an update to place it in the history.
#[derive(Clone, Copy, Debug)]
struct UpdateHead {
    target_version_id: NonZeroU64,
    json_document_hash: Sha256Hash,
}

impl UpdateHead {
    /// Read the head of an update, whatever its other members hold: a JSON
    /// object, a `targetVersionId` that reads, no number outside I-JSON (the
    /// canonical form writes 2^53 + 1 as 2^53, so the hash could not vouch
    /// for it), and the hash.
    fn read(json: &Value) -> Result<Self, Error> {
        check_object(json)?;
        let target_version_id = read_target_version_id(json)?;
        crate::jcs::check_numbers(json).map_err(Error::NotIJson)?;
        Ok(Self {
            target_version_id,
            json_document_hash: read_hash(json)?,
        })
    }
}

/// Every member of an update the resolver uses, each read and checked.
struct UpdateMembers {
    source_hash: Sha256Hash,
    target_hash: Sha256Hash,
    head: UpdateHead,
    proof: Proof,
    patch: Patch,
}

impl UpdateMembers {
    /// Read an update in full, reporting the first member that is refused.
    fn read(json: &Value) -> Result<Self, Error> {
        use json_tools::*;

        check_object(json)?;

        // TODO: Can we replace this with serde?
        let source_hash = hash_from_object(json, "sourceHash")?;
        let target_hash = hash_from_object(json, "targetHash")?;
        let target_version_id = read_target_version_id(json)?;
        // Refuse an oversized patch before cloning and deserializing it.
        if let Some(ops) = json.get("patch").and_then(Value::as_array)
            && ops.len() > crate::limits::MAX_PATCH_OPERATIONS
        {
            return Err(Error::TooManyPatchOperations {
                count: ops.len(),
                limit: crate::limits::MAX_PATCH_OPERATIONS,
            });
        }
        // RFC 6902 §3: each operation is an object; the patch deserializer
        // would also read one written as an array.
        Update::check_patch_operations(&json["patch"])?;
        // RFC 8785 §5: verify the update is I-JSON before acting on it. Its
        // hash, its proof and the targetHash comparison all run on the
        // canonical form, which writes an integer no double holds as the
        // nearest double; the patch would still carry the exact integer into
        // the resolved document, where no signature covers it. The walk covers
        // every member: patch values, targetVersionId and the proof alike.
        crate::jcs::check_numbers(json).map_err(Error::NotIJson)?;
        // TODO: Check whether "proof" and "path" exists as a key.
        // TODO: Remove these clones
        let proof = serde_json::from_value(json["proof"].clone())?;
        let patch = serde_json::from_value(json["patch"].clone())?;
        let json_document_hash = read_hash(json)?;

        Ok(Self {
            source_hash,
            target_hash,
            head: UpdateHead {
                target_version_id,
                json_document_hash,
            },
            proof,
            patch,
        })
    }
}

/// An update a beacon signal announces, with what the resolver needs to place
/// it in the history: its JSON Document Hash and its `targetVersionId`
/// (did-btcr2/src/operations/resolve.md:162-166, :195). Its other members are
/// judged when it is applied (resolve.md:230-242), so a fault in one has no
/// effect on an update that is never applied.
#[derive(Clone, Debug)]
pub(crate) enum AnnouncedUpdate {
    /// Every member reads.
    WellFormed(Box<Update>),
    /// The hash and `targetVersionId` read, but another member (`sourceHash`,
    /// `targetHash`, the proof or the patch) does not.
    Malformed {
        /// The signed update, as read.
        json: Value,
        /// The JSON Document Hash of `json`.
        json_document_hash: Sha256Hash,
        /// The update's `targetVersionId`.
        target_version_id: NonZeroU64,
    },
}

/// The signed update's JSON, as read.
impl AsRef<Value> for AnnouncedUpdate {
    fn as_ref(&self) -> &Value {
        match self {
            Self::WellFormed(update) => &update.json,
            Self::Malformed { json, .. } => json,
        }
    }
}

impl From<Update> for AnnouncedUpdate {
    fn from(update: Update) -> Self {
        Self::WellFormed(Box::new(update))
    }
}

impl AnnouncedUpdate {
    /// Read an update a signal can announce. Refused only for a fault that
    /// leaves it without a place in the history: not a JSON object, a
    /// `targetVersionId` that does not read, or a number outside I-JSON.
    pub(crate) fn from_json_value(json: Value) -> Result<Self, Error> {
        Self::read(json).map_err(|(_, reason)| reason)
    }

    /// [`Self::from_json_value`], giving a refused update's JSON back with
    /// the reason.
    fn read(json: Value) -> Result<Self, (Value, Error)> {
        if let Ok(members) = UpdateMembers::read(&json) {
            return Ok(Update::from_members(json, members).into());
        }
        match UpdateHead::read(&json) {
            Ok(UpdateHead {
                target_version_id,
                json_document_hash,
            }) => Ok(Self::Malformed {
                json,
                json_document_hash,
                target_version_id,
            }),
            Err(reason) => Err((json, reason)),
        }
    }

    /// The JSON Document Hash of the signed update, by which a signal names
    /// it.
    pub(crate) fn json_document_hash(&self) -> Sha256Hash {
        match self {
            Self::WellFormed(update) => update.json_document_hash,
            Self::Malformed {
                json_document_hash, ..
            } => *json_document_hash,
        }
    }

    pub(crate) fn target_version_id(&self) -> NonZeroU64 {
        match self {
            Self::WellFormed(update) => update.target_version_id,
            Self::Malformed {
                target_version_id, ..
            } => *target_version_id,
        }
    }

    /// The proof's `expires`; `None` also when the update is malformed, which
    /// is refused at Apply before any time is compared.
    pub(crate) fn expires(&self) -> Option<&chrono::DateTime<chrono::Utc>> {
        match self {
            Self::WellFormed(update) => update.proof.inner.expires.as_ref(),
            Self::Malformed { .. } => None,
        }
    }

    /// The update with every member read, for Apply. The only way from a
    /// malformed update to an [`Update`]: the full parse runs again and its
    /// refusal is an `INVALID_DID_UPDATE` that names the update by its hash.
    pub(crate) fn into_update(self) -> Result<Update, Btcr2Error> {
        match self {
            Self::WellFormed(update) => Ok(*update),
            Self::Malformed {
                json,
                json_document_hash,
                ..
            } => Update::parse_json_value(json)
                .map_err(|reason| refused_when_announced(json_document_hash, reason)),
        }
    }

    // Spec section 7.2.2.4
    pub(crate) fn confirm_duplicate(&self, hash_history: &[Sha256Hash]) -> Result<(), Btcr2Error> {
        let target_version_id = self.target_version_id();
        let update_hash = UnsecuredUpdate::without_proof(self.as_ref())
            .hash()
            .map_err(|e| {
                Btcr2Error::invalid_did_update("the unsigned update is not I-JSON").with_source(e)
            })?;
        // target_version_id is u64; on 32-bit hosts a sufficiently long update
        // history would overflow usize. Legitimately fallible -> Result.
        // ErrorCode::InvalidDidUpdate is the closest existing code; we do
        // not introduce a new error code here.
        //
        // checked_sub(2) also defends against the prior u64 underflow when
        // target_version_id == 1 (NonZeroU64 enforces non-zero, not >= 2);
        // without checked_sub, 1u64 - 2 would wrap to 0xFFFF_FFFF_FFFF_FFFF in
        // release mode and the index would then go out of bounds on hash_history.
        //
        // did-btcr2/src/operations/resolve.md:225 (Confirm Duplicate Update):
        // raise INVALID_DID_UPDATE if `update.targetVersionId` is less than 2.
        // A NonZeroU64 below 2 is 1, the only value `checked_sub(2)` refuses.
        let update_hash_index = u64::from(target_version_id)
            .checked_sub(2)
            .ok_or_else(|| {
                Btcr2Error::invalid_did_update(format!(
                    "targetVersionId is {target_version_id}, but an update's targetVersionId must be at least 2"
                ))
            })?;
        let update_hash_index = usize::try_from(update_hash_index).map_err(|e| {
            Btcr2Error::invalid_did_update(
                "target_version_id overflows usize on this host (32-bit limit)",
            )
            .with_source(e)
        })?;
        let historical_update_hash = *hash_history.get(update_hash_index).ok_or_else(|| {
            Btcr2Error::invalid_did_update(format!(
                "targetVersionId is {}, but the update hash history holds {} entries, so it has \
                 no update_hash_history[targetVersionId - 2] to compare with",
                target_version_id,
                hash_history.len()
            ))
        })?;

        if historical_update_hash != update_hash {
            Err(Btcr2Error::late_publishing_mismatch(
                update_hash,
                historical_update_hash,
            ))
        } else {
            Ok(())
        }
    }
}

/// One entry of the sidecar's `updates`, kept as JSON whatever its state.
/// Reading one never fails: a fault in an entry no signal announces has no
/// effect on the resolution (did-btcr2/src/operations/resolve.md:64).
#[derive(Clone, Debug)]
pub(crate) enum UpdateEntry {
    /// An update a signal can announce.
    Announceable(AnnouncedUpdate),
    /// An entry with a JSON Document Hash, so a signal can carry it, but no
    /// place in the history: not a JSON object, a `targetVersionId` that does
    /// not read, or a number outside I-JSON. INVALID_DID_UPDATE when a signal
    /// announces it.
    Refused {
        /// The entry, as read.
        json: Value,
        /// The JSON Document Hash of `json`. The canonical form writes an
        /// integer no double holds as the nearest one, so an entry that is not
        /// I-JSON shares its hash with one that is.
        json_document_hash: Sha256Hash,
        /// The version the entry may have been announced for:
        /// `targetVersionId` when it reads, or the integer another spelling of
        /// it (`2.0`, `2e0`) has the canonical form of. Resolution refuses the
        /// entry either way; only [`UpdateEntry::announceable_head`] uses it.
        target_version_id: Option<NonZeroU64>,
    },
    /// An entry with no JSON Document Hash: it holds a number with no finite
    /// double, which a `Value` holds only under serde_json's
    /// `arbitrary_precision` feature. An announcement commits to a hash, so no
    /// signal can name it.
    Unhashable {
        /// The entry, as read.
        json: Value,
    },
}

impl From<Value> for UpdateEntry {
    fn from(json: Value) -> Self {
        match AnnouncedUpdate::read(json) {
            Ok(update) => Self::Announceable(update),
            Err((json, _)) => match read_hash(&json) {
                Ok(json_document_hash) => Self::Refused {
                    target_version_id: read_target_version_id(&json)
                        .ok()
                        .or_else(|| hashed_target_version_id(&json)),
                    json_document_hash,
                    json,
                },
                Err(_) => Self::Unhashable { json },
            },
        }
    }
}

impl From<AnnouncedUpdate> for UpdateEntry {
    fn from(update: AnnouncedUpdate) -> Self {
        Self::Announceable(update)
    }
}

impl From<Update> for UpdateEntry {
    fn from(update: Update) -> Self {
        Self::Announceable(update.into())
    }
}

/// The entry's JSON, as read.
impl AsRef<Value> for UpdateEntry {
    fn as_ref(&self) -> &Value {
        match self {
            Self::Announceable(update) => update.as_ref(),
            Self::Refused { json, .. } | Self::Unhashable { json } => json,
        }
    }
}

impl UpdateEntry {
    /// The JSON Document Hash, by which a signal names the entry.
    pub(crate) fn json_document_hash(&self) -> Option<Sha256Hash> {
        match self {
            Self::Announceable(update) => Some(update.json_document_hash()),
            Self::Refused {
                json_document_hash, ..
            } => Some(*json_document_hash),
            Self::Unhashable { .. } => None,
        }
    }

    /// The hash and the `targetVersionId` of an entry that may have been
    /// announced: a refused one included, when its `targetVersionId` is a
    /// positive integer in any spelling (`2.0` has the hash of `2`). An entry
    /// with no hash cannot have been.
    pub(crate) fn announceable_head(&self) -> Option<(NonZeroU64, Sha256Hash)> {
        match self {
            Self::Announceable(update) => {
                Some((update.target_version_id(), update.json_document_hash()))
            }
            Self::Refused {
                json_document_hash,
                target_version_id,
                ..
            } => target_version_id.map(|version| (version, *json_document_hash)),
            Self::Unhashable { .. } => None,
        }
    }

    /// Which of two entries sharing a hash the lookup table holds: the higher.
    pub(crate) fn precedence(&self) -> u8 {
        match self {
            Self::Announceable(AnnouncedUpdate::WellFormed(_)) => 2,
            Self::Announceable(AnnouncedUpdate::Malformed { .. }) => 1,
            Self::Refused { .. } | Self::Unhashable { .. } => 0,
        }
    }

    /// The update a signal carrying `hash`, this entry's hash, announces, or
    /// the refusal of an entry that is not one (`INVALID_DID_UPDATE`,
    /// did-btcr2/src/operations/resolve.md:165). The head is read again for
    /// the reason, which the entry does not hold.
    pub(crate) fn announced(&self, hash: Sha256Hash) -> Result<&AnnouncedUpdate, Btcr2Error> {
        match self {
            Self::Announceable(update) => Ok(update),
            Self::Refused { json, .. } | Self::Unhashable { json } => {
                let reason = UpdateHead::read(json)
                    .expect_err("the head of a refused entry was refused when it was read");
                Err(refused_when_announced(hash, reason))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct UnsecuredUpdate {
    pub(crate) json: Value,
}

impl UnsecuredUpdate {
    /// Build an unsigned BTCR2 update directly from its inputs (the spec's
    /// "Construct BTCR2 Unsigned Update" step), independent of signing.
    ///
    /// Assembles the canonical unsigned-update JSON: the four required
    /// `@context` URLs in spec order, the JSON Patch, the source/target hashes
    /// (emitted as base64url-no-pad strings via the `Sha256Hash` serializer),
    /// and the target version id. The resulting struct hashes identically to
    /// the same JSON produced by stripping the proof off a signed `Update`,
    /// so the signing/verify paths share one canonical shape.
    pub(crate) fn construct(
        patch: &Patch,
        source_hash: Sha256Hash,
        target_hash: Sha256Hash,
        target_version_id: NonZeroU64,
    ) -> Self {
        let json = serde_json::json!({
            "@context": UPDATE_CONTEXT,
            "patch": patch,
            "sourceHash": source_hash,
            "targetHash": target_hash,
            "targetVersionId": u64::from(target_version_id),
        });
        Self { json }
    }

    /// The unsigned update inside the signed update `signed`: the same JSON
    /// without its `proof`.
    fn without_proof(signed: &Value) -> Self {
        let mut json = signed.clone();
        if let Value::Object(map) = &mut json {
            map.remove("proof");
        }

        Self { json }
    }
}

impl From<&Update> for UnsecuredUpdate {
    fn from(update: &Update) -> Self {
        Self::without_proof(&update.json)
    }
}

impl AsRef<Value> for UnsecuredUpdate {
    fn as_ref(&self) -> &Value {
        &self.json
    }
}

impl CanonicalHash for UnsecuredUpdate {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use crate::json_tools::{ExpectedType, JsonError};

    /// `confirm_duplicate` must NOT panic when the
    /// caller-supplied sidecar drives the Confirm Duplicate Update index
    /// (`targetVersionId - 2`) past the end of the update hash history. With
    /// `target_version_id - 2 >= hash_history.len()` the
    /// old raw slice index by position panicked out-of-bounds; the fix
    /// uses `.get(idx).ok_or_else(InvalidDidUpdate)` so the resolve path returns a
    /// typed spec error instead.
    ///
    /// The first update in `sidecar-two-updates.json` carries
    /// `targetVersionId: 2` → index 0; an EMPTY `hash_history` makes `0 >= 0`, the
    /// out-of-range path. Must return an `ErrorCode::InvalidDidUpdate` error, never
    /// a panic and never `LATE_PUBLISHING` (which is only reachable once the
    /// index is in range).
    #[test]
    fn confirm_duplicate_index_past_end_returns_err() {
        let raw = include_str!("../fixtures/spec-form/sidecar-two-updates.json");
        let value: Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let first_update_json = value["updates"][0].clone();
        let update =
            Update::from_json_value(first_update_json).expect("first fixture update parses");
        assert_eq!(u64::from(update.target_version_id), 2);

        // Empty history → update_hash_index 0 is past the end (0 >= 0).
        let hash_history: Vec<Sha256Hash> = Vec::new();
        let err = AnnouncedUpdate::from(update)
            .confirm_duplicate(&hash_history)
            .expect_err("out-of-range index must error, not panic");

        match err {
            e if e.code() == ErrorCode::InvalidDidUpdate => {
                let message = e.detail();
                assert_eq!(
                    message,
                    "targetVersionId is 2, but the update hash history holds 0 entries, so it has \
                 no update_hash_history[targetVersionId - 2] to compare with"
                )
            }
            other => panic!("expected InvalidDidUpdate, got {other:?}"),
        }
    }

    /// resolve.md:225 (Confirm Duplicate Update): an update whose
    /// `targetVersionId` is less than 2 raises INVALID_DID_UPDATE. The message
    /// states that rule, not the internal step that checks it. The case is the
    /// first update of `sidecar-two-updates.json` with its `targetVersionId`
    /// set to 1; the proof is never verified on this path.
    #[test]
    fn target_version_id_below_two_names_the_spec_rule() {
        let raw = include_str!("../fixtures/spec-form/sidecar-two-updates.json");
        let value: Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let mut first_update_json = value["updates"][0].clone();
        first_update_json["targetVersionId"] = Value::from(1);
        let update =
            Update::from_json_value(first_update_json).expect("a targetVersionId of 1 parses");
        assert_eq!(u64::from(update.target_version_id), 1);

        let err = AnnouncedUpdate::from(update)
            .confirm_duplicate(&[])
            .expect_err("a targetVersionId below 2 is refused");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            err.detail(),
            "targetVersionId is 1, but an update's targetVersionId must be at least 2"
        );
    }

    /// resolve.md:227 (Confirm Duplicate Update, `LATE_PUBLISHING`): when the
    /// Confirm Duplicate Update index (`targetVersionId - 2`) is
    /// IN RANGE but the historical update hash at that index differs from this
    /// update's hash, `confirm_duplicate` MUST raise `LATE_PUBLISHING` (a
    /// previously-published, conflicting update at the same version height is the
    /// late-publishing condition the spec forbids resolving past).
    ///
    /// The first update in `sidecar-two-updates.json` carries
    /// `targetVersionId: 2` → index 0. A `hash_history` of length 1 whose single
    /// entry is a DIFFERENT hash makes `0` in range AND mismatching, driving the
    /// `historical_update_hash != update_hash` branch. Must return
    /// an `ErrorCode::LatePublishing` error, distinct from the out-of-range
    /// `InvalidDidUpdate` path asserted above.
    #[test]
    fn confirm_duplicate_in_range_mismatch_is_late_publishing() {
        let raw = include_str!("../fixtures/spec-form/sidecar-two-updates.json");
        let value: Value = serde_json::from_str(raw).expect("fixture is valid JSON");
        let first_update_json = value["updates"][0].clone();
        let update =
            Update::from_json_value(first_update_json).expect("first fixture update parses");
        assert_eq!(u64::from(update.target_version_id), 2);

        // In-range (index 0) but the recorded historical hash differs from this
        // update's hash → the late-publishing branch.
        let wrong_hash = Sha256Hash::from([0xAB; 32]);
        let hash_history: Vec<Sha256Hash> = vec![wrong_hash];
        let err = AnnouncedUpdate::from(update)
            .confirm_duplicate(&hash_history)
            .expect_err("an in-range hash mismatch must raise LATE_PUBLISHING");

        assert_eq!(
            err.problem_details()["type"],
            "https://btcr2.dev/ns#LATE_PUBLISHING",
            "a conflicting update at the same version reports the late-publishing problem type"
        );
        match err {
            e if e.code() == ErrorCode::LatePublishing => {}
            other => panic!("expected LATE_PUBLISHING, got {other:?}"),
        }
    }

    /// A small RFC 6902 patch used across the construct tests.
    fn sample_patch() -> Patch {
        serde_json::from_value(serde_json::json!([
            {"op": "add", "path": "/x", "value": 1}
        ]))
        .expect("sample patch is a valid RFC 6902 op array")
    }

    /// a constructed unsigned update carries exactly the four
    /// required `@context` URLs, in spec order
    /// (did-btcr2/src/data-structures.md, "BTCR2 Unsigned Update"). The
    /// verify path requires an exact `@context` match, so a wrong or short
    /// set would break interop. The first assertion is against the literal
    /// spec strings — not `UPDATE_CONTEXT` — so a typo in the const cannot be
    /// self-consistent with its own test; the second pins the const to the
    /// emitted value.
    #[test]
    fn unsigned_update_has_four_contexts() {
        let patch = sample_patch();
        let src = Sha256Hash::from([0x11; 32]);
        let tgt = Sha256Hash::from([0x22; 32]);
        let ver = NonZeroU64::new(2).expect("2 is non-zero");

        let u = UnsecuredUpdate::construct(&patch, src, tgt, ver);

        assert_eq!(
            u.as_ref()["@context"],
            serde_json::json!([
                "https://w3id.org/json-ld-patch/v1",
                "https://w3id.org/zcap/v1",
                "https://w3id.org/security/data-integrity/v2",
                "https://btcr2.dev/context/v1"
            ])
        );
        assert_eq!(u.as_ref()["@context"], serde_json::json!(UPDATE_CONTEXT));
    }

    /// The golden signed update, parsed from its bytes.
    fn golden_update_json() -> Value {
        serde_json::from_str(include_str!(
            "../fixtures/spec-form/golden-signed-update.json"
        ))
        .expect("golden signed update is valid JSON")
    }

    /// The array the emitter carried before the spec pinned the update
    /// `@context`: wrong first URL, wrong order. Kept only as the negative case.
    fn pre_pin_context() -> Value {
        serde_json::json!([
            "https://w3id.org/security/v2",
            "https://w3id.org/zcap/v1",
            "https://w3id.org/json-ld-patch/v1",
            "https://btcr2.dev/context/v1"
        ])
    }

    /// resolve.md "Check update.proof": the golden signed update carries the
    /// pinned array on both the update and its proof, so the check accepts it.
    #[test]
    fn ensure_pinned_context_accepts_the_pinned_array() {
        let update = Update::from_json_value(golden_update_json()).expect("golden update parses");
        assert_eq!(
            update.as_ref()["@context"],
            serde_json::json!(UPDATE_CONTEXT)
        );
        assert_eq!(
            update.as_ref()["proof"]["@context"],
            serde_json::json!(UPDATE_CONTEXT)
        );
        update
            .ensure_pinned_context()
            .expect("the pinned array on update and proof is accepted");
    }

    /// resolve.md "Check update.proof": an update `@context` that is the old
    /// array, the pinned URLs reordered, or a strict prefix of them is an
    /// `INVALID_DID_UPDATE`; so is a proof `@context` that differs from the
    /// pinned array while the update's own is correct. Membership and order
    /// both matter.
    #[test]
    fn ensure_pinned_context_rejects_old_reordered_short_and_proof_mismatch() {
        let mut reversed: Vec<&str> = UPDATE_CONTEXT.to_vec();
        reversed.reverse();
        let short = &UPDATE_CONTEXT[..3];

        let update_level: [(&str, Value); 3] = [
            ("old array", pre_pin_context()),
            ("reversed", serde_json::json!(reversed)),
            ("three elements", serde_json::json!(short)),
        ];
        for (label, context) in update_level {
            let mut json = golden_update_json();
            json["@context"] = context;
            let update = Update::from_json_value(json).expect("a context swap still parses");
            let err = update
                .ensure_pinned_context()
                .expect_err("a non-pinned update @context must be rejected");
            match err {
                e if e.code() == ErrorCode::InvalidDidUpdate => {
                    let msg = e.detail();
                    assert!(
                        msg.contains("update @context") && !msg.contains("proof @context"),
                        "{label}: message must name the update @context, got: {msg}"
                    )
                }
                other => panic!("{label}: expected InvalidDidUpdate, got {other:?}"),
            }
        }

        let mut json = golden_update_json();
        json["proof"]["@context"] = pre_pin_context();
        let update = Update::from_json_value(json).expect("a proof context swap still parses");
        let err = update
            .ensure_pinned_context()
            .expect_err("a proof @context that is not the pinned array must be rejected");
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

        // A missing key indexes to Null and is rejected the same way, not by a
        // panic.
        let mut json = golden_update_json();
        json.as_object_mut()
            .expect("golden update is an object")
            .remove("@context");
        let update = Update::from_json_value(json).expect("an update without @context parses");
        assert!(matches!(
            update.ensure_pinned_context(),
            Err(e) if e.code() == ErrorCode::InvalidDidUpdate
        ));
    }

    /// the constructed unsigned update carries the expected field
    /// set — `targetVersionId` as the numeric version, `patch` round-tripping
    /// back to the input, and the two hashes serialized as JSON strings.
    ///
    /// The whole object is also compared with a literal, so a missing, extra
    /// or retyped member fails (data-structures.md, BTCR2 Unsigned Update).
    /// The hash literals are base64url of `[0x11; 32]` and `[0x22; 32]`.
    #[test]
    fn unsigned_update_field_set() {
        let patch = sample_patch();
        let src = Sha256Hash::from([0x11; 32]);
        let tgt = Sha256Hash::from([0x22; 32]);
        let ver = NonZeroU64::new(2).expect("2 is non-zero");

        let u = UnsecuredUpdate::construct(&patch, src, tgt, ver);
        let json = u.as_ref();

        assert_eq!(json["targetVersionId"], serde_json::json!(2));

        let round_tripped: Patch = serde_json::from_value(json["patch"].clone())
            .expect("patch field round-trips back to a Patch");
        assert_eq!(round_tripped, patch);

        assert!(
            json["sourceHash"].is_string(),
            "sourceHash must serialize as a JSON string"
        );
        assert!(
            json["targetHash"].is_string(),
            "targetHash must serialize as a JSON string"
        );

        assert_eq!(
            u.as_ref(),
            &serde_json::json!({
                "@context": [
                    "https://w3id.org/json-ld-patch/v1",
                    "https://w3id.org/zcap/v1",
                    "https://w3id.org/security/data-integrity/v2",
                    "https://btcr2.dev/context/v1"
                ],
                "patch": [{"op": "add", "path": "/x", "value": 1}],
                "sourceHash": "ERERERERERERERERERERERERERERERERERERERERERE",
                "targetHash": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
                "targetVersionId": 2
            })
        );
    }

    /// Wire form: the hash strings are base64url-no-pad — they contain
    /// none of the base64-standard `+`, `/`, or padding `=` characters. Pins
    /// that the `Sha256Hash` serializer's encoding is preserved through the
    /// constructor.
    #[test]
    fn unsigned_update_hashes_are_base64url_no_pad() {
        let patch = sample_patch();
        let src = Sha256Hash::from([0x11; 32]);
        let tgt = Sha256Hash::from([0x22; 32]);
        let ver = NonZeroU64::new(2).expect("2 is non-zero");

        let u = UnsecuredUpdate::construct(&patch, src, tgt, ver);
        let json = u.as_ref();

        let source_hash = json["sourceHash"]
            .as_str()
            .expect("sourceHash is a JSON string");
        assert!(
            !source_hash.contains(['+', '/', '=']),
            "sourceHash must be base64url-no-pad (no '+', '/', or '='): {source_hash}"
        );
    }

    // ---- from_json_value rejection-class tests -----------------
    //
    // `Update::from_json_value` consumes the signed-update JSON pulled from an
    // OP_RETURN / sidecar, which is attacker-controllable. Each test below
    // starts from the golden signed update (a real, valid update), mutates ONE
    // field into a malformed value, and asserts the INVALID_DID_UPDATE code and
    // the CONCRETE parser refusal behind it — proving every malformed field
    // class is rejected, never partially applied.

    /// The golden signed update as a mutable JSON [`Value`] — a valid base to
    /// corrupt one field at a time.
    fn valid_update_value() -> Value {
        let raw = include_str!("../fixtures/spec-form/golden-signed-update.json");
        serde_json::from_str(raw).expect("golden signed update is valid JSON")
    }

    /// The refusal of a `targetVersionId` of zero: the update error names the
    /// member, and its source is the integer conversion's refusal.
    fn assert_target_version_id_keeps_its_conversion_failure(err: &Btcr2Error) {
        let cause = update_cause(err);
        assert!(
            matches!(cause, Error::InvalidTargetVersionId(_)),
            "expected InvalidTargetVersionId, got {cause:?}"
        );
        assert_eq!(cause.to_string(), "the update's targetVersionId is zero");
        assert!(
            std::error::Error::source(cause)
                .is_some_and(|source| source.is::<std::num::TryFromIntError>()),
            "the conversion failure is not the source: {cause:?}"
        );
    }

    /// `targetVersionId: 0` reads as an unsigned integer and is no version, so
    /// it is `InvalidTargetVersionId`.
    #[test]
    fn test_from_json_value_rejects_target_version_id_zero() {
        let mut bad = valid_update_value();
        bad["targetVersionId"] = serde_json::json!(0);
        let err = Update::from_json_value(bad).expect_err("targetVersionId 0 must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_target_version_id_keeps_its_conversion_failure(&err);
    }

    /// The update's `targetVersionId` set to `value` is refused as a member
    /// that is not an unsigned integer.
    fn assert_target_version_id_is_no_unsigned_integer(value: Value) {
        let mut bad = valid_update_value();
        bad["targetVersionId"] = value.clone();
        let err = Update::from_json_value(bad).expect_err("the targetVersionId is refused");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{value}: {err:?}");
        let cause = update_cause(&err);
        assert!(
            matches!(
                cause,
                Error::JsonValue(JsonError::UnexpectedJsonType(key, ExpectedType::UnsignedInteger))
                    if key == "targetVersionId"
            ),
            "{value}: {cause:?}"
        );
    }

    /// `targetVersionId: -1` is a JSON number but not an unsigned integer.
    #[test]
    fn test_from_json_value_rejects_target_version_id_negative() {
        assert_target_version_id_is_no_unsigned_integer(serde_json::json!(-1));
    }

    /// A string is refused, whatever it holds (the member is a JSON number), and
    /// so is a fraction.
    #[test]
    fn test_from_json_value_rejects_target_version_id_string_or_fraction() {
        for value in [serde_json::json!("2"), serde_json::json!(1.5)] {
            assert_target_version_id_is_no_unsigned_integer(value);
        }
    }

    /// `targetVersionId` absent — `uint_from_object` returns `JsonMissingKey`,
    /// surfaced through the `JsonValue` variant.
    #[test]
    fn test_from_json_value_rejects_target_version_id_missing() {
        let mut bad = valid_update_value();
        bad.as_object_mut()
            .expect("update is a JSON object")
            .remove("targetVersionId");
        let err =
            Update::from_json_value(bad).expect_err("missing targetVersionId must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::JsonValue(JsonError::JsonMissingKey(_)) => {}
            other => panic!("expected JsonValue(JsonMissingKey), got {other:?}"),
        }
    }

    /// `proof` absent — `json["proof"]` is `Null`, and `serde_json::from_value`
    /// into the typed `Proof` fails, surfaced through the `Json` variant.
    /// Confirmed: the missing/null proof routes to `Error::Json`, NOT a
    /// `JsonMissingKey` (there is no explicit key-presence check for proof/patch).
    #[test]
    fn test_from_json_value_rejects_missing_proof() {
        let mut bad = valid_update_value();
        bad.as_object_mut()
            .expect("update is a JSON object")
            .remove("proof");
        let err = Update::from_json_value(bad).expect_err("missing proof must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::Json(_) => {}
            other => panic!("expected Json, got {other:?}"),
        }
    }

    /// `capabilityAction` is a required member of an update's proof
    /// (did-btcr2/src/data-structures.md:221), so an update without it does not
    /// parse. The cause names the member.
    #[test]
    fn an_update_whose_proof_lacks_capability_action_is_invalid_did_update() {
        let mut bad = valid_update_value();
        bad["proof"]
            .as_object_mut()
            .expect("a proof is a JSON object")
            .remove("capabilityAction")
            .expect("the proof has a capabilityAction");
        let err = Update::from_json_value(bad).expect_err("capabilityAction is required");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::Json(e) => assert_eq!(e.to_string(), "missing field `capabilityAction`"),
            other => panic!("expected Json, got {other:?}"),
        }
    }

    /// A proof whose `@context` is `null` does not have an absent one: the
    /// update does not parse. Without the member it does, and applying it is
    /// refused.
    #[test]
    fn an_update_whose_proof_context_is_null_is_invalid_did_update() {
        let mut json = valid_update_value();
        json["proof"]["@context"] = Value::Null;
        let err = Update::from_json_value(json.clone()).expect_err("null is not an array");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::Json(e) => assert_eq!(e.to_string(), "invalid type: null, expected a sequence"),
            other => panic!("expected Json, got {other:?}"),
        }

        json["proof"]
            .as_object_mut()
            .expect("a proof is a JSON object")
            .remove("@context");
        let update = Update::from_json_value(json).expect("an absent @context parses");
        assert_eq!(update.proof.inner.context, None);
    }

    /// `patch` absent — `json["patch"]` is `Null`, and `serde_json::from_value`
    /// into the typed `Patch` fails -> `Error::Json` (same mechanism as proof).
    #[test]
    fn test_from_json_value_rejects_missing_patch() {
        let mut bad = valid_update_value();
        bad.as_object_mut()
            .expect("update is a JSON object")
            .remove("patch");
        let err = Update::from_json_value(bad).expect_err("missing patch must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::Json(_) => {}
            other => panic!("expected Json, got {other:?}"),
        }
    }

    /// `sourceHash` absent — `hash_from_object` -> `string_from_object` returns
    /// `JsonMissingKey`, surfaced through `JsonValue`.
    #[test]
    fn test_from_json_value_rejects_source_hash_missing() {
        let mut bad = valid_update_value();
        bad.as_object_mut()
            .expect("update is a JSON object")
            .remove("sourceHash");
        let err = Update::from_json_value(bad).expect_err("missing sourceHash must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::JsonValue(JsonError::JsonMissingKey(_)) => {}
            other => panic!("expected JsonValue(JsonMissingKey), got {other:?}"),
        }
    }

    /// An update that is not a JSON object is refused as such before any
    /// member is read (did-btcr2/src/operations/resolve.md:165), through the
    /// value and the text entry points alike; an object that lacks
    /// `sourceHash` keeps the missing-member reason. Every case that is not
    /// refused as expected is reported, not only the first.
    #[test]
    fn an_update_that_is_not_a_json_object_is_refused_as_such() {
        let mut failures = Vec::new();
        for value in [
            serde_json::json!([]),
            serde_json::json!("x"),
            serde_json::json!(1),
            serde_json::json!(null),
            serde_json::json!(true),
        ] {
            for (entry, result) in [
                ("value", Update::from_json_value(value.clone())),
                ("text", Update::from_json_string(&value.to_string())),
            ] {
                match result {
                    Ok(_) => failures.push(format!("{value} ({entry}): parsed")),
                    Err(err)
                        if err.code() != ErrorCode::InvalidDidUpdate
                            || !matches!(update_cause(&err), Error::NotAnObject)
                            || err.rendered_detail()
                                != "the update is invalid: the update is not a JSON object" =>
                    {
                        failures.push(format!(
                            "{value} ({entry}): {:?}: {}",
                            err.code(),
                            err.rendered_detail()
                        ));
                    }
                    Err(_) => {}
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));

        let mut no_source_hash = valid_update_value();
        no_source_hash
            .as_object_mut()
            .expect("update is a JSON object")
            .remove("sourceHash");
        let err = Update::from_json_value(no_source_hash).expect_err("no sourceHash");
        assert!(
            err.rendered_detail().starts_with(
                "the update is invalid: a member of the update is missing or malformed"
            ),
            "{}",
            err.rendered_detail()
        );
    }

    /// `sourceHash` present but not base64url-no-pad — the `URL_SAFE_NO_PAD`
    /// decode fails, yielding `JsonError::InvalidHashEncoding` through
    /// `JsonValue`, with the decoder's refusal in the chain.
    #[test]
    fn test_from_json_value_rejects_source_hash_not_base64url() {
        let mut bad = valid_update_value();
        bad["sourceHash"] = serde_json::json!("!!!not base64!!!");
        let err =
            Update::from_json_value(bad).expect_err("non-base64url sourceHash must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::JsonValue(JsonError::InvalidHashEncoding { key, .. }) => {
                assert_eq!(key, "sourceHash");
            }
            other => panic!("expected JsonValue(InvalidHashEncoding), got {other:?}"),
        }
        assert!(
            std::iter::successors(std::error::Error::source(&err), |e| e.source())
                .any(|e| e.is::<base64::DecodeError>()),
            "no base64 decode error in the chain: {err:?}"
        );
    }

    /// `targetHash` decodes cleanly but to the wrong length (31 bytes, not 32)
    /// — the `try_into::<[u8; 32]>()` fails, yielding `JsonError::HashLength`
    /// through `JsonValue` (the decoded-length class, distinct from a decode
    /// error). It keeps no cause: the message names the member and the
    /// length, the whole failure.
    #[test]
    fn test_from_json_value_rejects_target_hash_wrong_length() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut bad = valid_update_value();
        // base64url-no-pad of a 31-byte buffer: decodes fine, wrong length.
        bad["targetHash"] = serde_json::json!(URL_SAFE_NO_PAD.encode([0u8; 31]));
        let err =
            Update::from_json_value(bad).expect_err("wrong-length targetHash must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::JsonValue(cause @ JsonError::HashLength { key, len }) => {
                assert_eq!((key.as_str(), *len), ("targetHash", 31));
                assert!(std::error::Error::source(cause).is_none(), "{cause:?}");
                assert_eq!(
                    cause.to_string(),
                    "invalid SHA256 hash: targetHash decodes to 31 bytes, not 32"
                );
            }
            other => panic!("expected JsonValue(HashLength), got {other:?}"),
        }
    }

    // ---- build_unsigned + beacon-announce tests -----------------

    use crate::beacon::{AnnounceError, Prevout};
    use esploda::bitcoin::{
        Address, Amount, Network as BtcNetwork, OutPoint, PublicKey, ScriptBuf, TxOut, Txid,
        consensus,
        hashes::Hash as _,
        secp256k1::{KeyPair, Secp256k1, SecretKey as BtcSecretKey},
    };

    /// A deterministic test secret key.
    fn test_secret_key() -> BtcSecretKey {
        BtcSecretKey::from_slice(&[0x07; 32]).expect("0x07.. is a valid secret key")
    }

    /// A signed Update to announce. The golden fixture is a real signed update;
    /// `build_unsigned` only consumes `self.json_document_hash()`, so any valid
    /// Update works as the signal source.
    fn sample_signed_update() -> Update {
        let raw = include_str!("../fixtures/spec-form/golden-signed-update.json");
        Update::from_json_string(raw).expect("golden signed update parses")
    }

    /// The public hash is the canonicalizer's hash of the full signed update,
    /// not the hash of the unsigned update (the proof is part of the signal),
    /// and it is the key the sidecar lookup table files the update under, so
    /// the signal bytes and the lookup key are one value.
    #[test]
    fn json_document_hash_is_the_canonical_hash_of_the_signed_update() {
        let update = sample_signed_update();
        let hash = update.json_document_hash();
        assert_eq!(hash, crate::jcs::hash(update.as_ref()).unwrap());
        assert_ne!(hash, UnsecuredUpdate::from(&update).hash().unwrap());

        let sidecar = crate::document::SidecarData::new(None, vec![update], None, None);
        let keys: Vec<_> = sidecar.update_lookup_table.keys().copied().collect();
        assert_eq!(keys, [hash]);
    }

    /// RFC 8785 member order, not the order of the JSON text or of the parsed
    /// map, decides the hash. The update below is written with every member
    /// in reverse order, and its patch value carries U+E000 and U+1F600,
    /// which UTF-8 (and so serde_json's map) orders one way and UTF-16 the
    /// other. Its JSON Document Hash must be the SHA-256 of the canonical form
    /// written out by hand, so a canonicalizer that kept the map's order, or
    /// sorted by UTF-8, fails here.
    #[test]
    fn json_document_hash_follows_rfc8785_member_order() {
        use sha2::Digest as _;

        let text = concat!(
            r#"{"targetVersionId":2,"#,
            r#""targetHash":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","#,
            r#""sourceHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","#,
            r#""proof":{"verificationMethod":"did:btcr2:x#k","type":"DataIntegrityProof","#,
            r#""proofValue":"z1","proofPurpose":"capabilityInvocation","#,
            r#""cryptosuite":"bip340-jcs-2025","capabilityAction":"Write","#,
            r#""capability":"urn:zcap:root:x","@context":["https://btcr2.dev/context/v1"]},"#,
            r#""patch":[{"value":{""#,
            "\u{e000}",
            r#"":1,""#,
            "\u{1f600}",
            r#"":2},"path":"/x","op":"add"}],"#,
            r#""@context":["https://btcr2.dev/context/v1"]}"#
        );
        let canonical = concat!(
            r#"{"@context":["https://btcr2.dev/context/v1"],"#,
            r#""patch":[{"op":"add","path":"/x","value":{""#,
            "\u{1f600}",
            r#"":2,""#,
            "\u{e000}",
            r#"":1}}],"#,
            r#""proof":{"@context":["https://btcr2.dev/context/v1"],"#,
            r#""capability":"urn:zcap:root:x","capabilityAction":"Write","#,
            r#""cryptosuite":"bip340-jcs-2025","proofPurpose":"capabilityInvocation","#,
            r#""proofValue":"z1","type":"DataIntegrityProof","#,
            r#""verificationMethod":"did:btcr2:x#k"},"#,
            r#""sourceHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","#,
            r#""targetHash":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","#,
            r#""targetVersionId":2}"#
        );
        let update = Update::from_json_string(text).expect("the update parses");

        // The parsed map holds the two keys in UTF-8 order, so writing the
        // map out as it stands does not give the canonical form.
        assert_eq!(
            serde_json::to_string(&update.as_ref()["patch"][0]["value"])
                .expect("a value serializes"),
            concat!(r#"{""#, "\u{e000}", r#"":1,""#, "\u{1f600}", r#"":2}"#)
        );
        let expected: [u8; 32] = sha2::Sha256::digest(canonical.as_bytes()).into();
        assert_eq!(update.json_document_hash(), Sha256Hash::from(expected));
    }

    /// The proof is inside the hashed bytes: one changed character of the
    /// proof value changes the hash.
    #[test]
    fn json_document_hash_covers_the_proof() {
        let update = sample_signed_update();
        let mut json = update.as_ref().clone();
        let proof_value = json["proof"]["proofValue"]
            .as_str()
            .expect("the golden proof has a proofValue")
            .to_owned();
        let last = proof_value.chars().last().expect("proofValue is not empty");
        let replacement = if last == 'a' { 'b' } else { 'a' };
        let mut changed = proof_value[..proof_value.len() - last.len_utf8()].to_owned();
        changed.push(replacement);
        json["proof"]["proofValue"] = Value::String(changed);
        let tampered = Update::from_json_value(json).expect("tampered update still parses");
        assert_ne!(tampered.json_document_hash(), update.json_document_hash());
    }

    /// The cross-implementation inputs in `fixtures/js-crosscheck/inputs.json`.
    fn js_crosscheck_inputs() -> Value {
        serde_json::from_str(include_str!("../fixtures/js-crosscheck/inputs.json"))
            .expect("inputs.json is valid JSON")
    }

    /// The JSON value of one cross-check case: inline `json`, or the file named
    /// by `file`, relative to `fixtures/js-crosscheck/`. A missing file panics;
    /// a case is never skipped.
    fn js_crosscheck_case_value(case: &Value) -> Value {
        let name = case["name"].as_str().expect("every case has a name");
        if let Some(file) = case.get("file") {
            let file = file.as_str().expect("`file` is a string");
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures/js-crosscheck")
                .join(file);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("case {name}: read {}: {e}", path.display()));
            serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("case {name}: {} is not JSON: {e}", path.display()))
        } else {
            case.get("json")
                .unwrap_or_else(|| panic!("case {name} has neither `json` nor `file`"))
                .clone()
        }
    }

    /// The cross-implementation case whose signed update holds 2^53 + 1, an
    /// integer no IEEE 754 double holds.
    const NOT_I_JSON_CASE: &str = "signed-update-with-non-ascii-and-prefix-keys";

    /// The `update` cases of the cross-implementation inputs are the two
    /// deterministic goldens the document tests mint and verify. The spec-form
    /// golden parses. The other holds 2^53 + 1 and is refused at the parse
    /// boundary as not I-JSON (RFC 8785 §3.1, §5); with 2^53 in its place it
    /// parses.
    #[test]
    fn js_crosscheck_inputs_parse_as_updates() {
        let inputs = js_crosscheck_inputs();
        let cases = inputs["cases"].as_array().expect("`cases` is an array");
        assert_eq!(cases.len(), 6, "six cross-check cases");
        let mut update_files = Vec::new();
        for case in cases {
            if case["kind"] != "update" {
                continue;
            }
            let name = case["name"].as_str().expect("every case has a name");
            update_files.push(case["file"].as_str().expect("an update case names a file"));
            let value = js_crosscheck_case_value(case);
            if name == NOT_I_JSON_CASE {
                let err = Update::from_json_value(value.clone()).expect_err(name);
                assert!(
                    matches!(update_cause(&err), Error::NotIJson(_)),
                    "case {name} is refused as not I-JSON: {err:?}"
                );
                assert!(
                    Update::from_json_value(with_nearest_double(value)).is_ok(),
                    "case {name} parses with 2^53 in place of 2^53 + 1"
                );
            } else {
                assert!(
                    Update::from_json_value(value).is_ok(),
                    "case {name} parses as a signed update"
                );
            }
        }
        assert_eq!(
            update_files,
            [
                "signed-update.json",
                "../spec-form/golden-signed-update.json"
            ]
        );
    }

    /// The [`NOT_I_JSON_CASE`] update with its `n: 9007199254740993` replaced
    /// by `9007199254740992`, the double RFC 8785 writes for it: the same
    /// canonical bytes, so the same hash and the same valid proof.
    fn with_nearest_double(mut update: Value) -> Value {
        let n = &mut update["patch"][1]["value"]["n"];
        assert_eq!(
            *n,
            serde_json::json!(9_007_199_254_740_993u64),
            "the case holds 2^53 + 1"
        );
        *n = serde_json::json!(9_007_199_254_740_992u64);
        update
    }

    /// The JS implementation pinned by the cross-check outputs.
    const JS_CROSSCHECK_COMMIT: &str = "c123573af6029f747004b0a3af2bb5a45e65232c";
    /// The `json-canonicalize` version that JS implementation locks.
    const JS_CROSSCHECK_JSON_CANONICALIZE: &str = "1.2.0";

    /// Canonical strings and SHA-256 hashes match the JS implementation's own
    /// `canonicalize()` and `hash()` from `@did-btcr2/common` (did-btcr2-js at
    /// [`JS_CROSSCHECK_COMMIT`], `json-canonicalize`
    /// [`JS_CROSSCHECK_JSON_CANONICALIZE`]) for every input in
    /// `fixtures/js-crosscheck/inputs.json`: keys that share a prefix, non-ASCII
    /// keys whose UTF-16 order differs from their UTF-8 order, keys from each
    /// escape class, numbers around and beyond 2^53, and two whole signed
    /// updates, for which the JS hash also equals [`Update::json_document_hash`].
    ///
    /// The JS values were generated once by `fixtures/js-crosscheck/generate.mjs`
    /// and are committed as `outputs.json`; no Node runs at test time. Both
    /// sides start from the same JSON text. Rust rounds an integer above 2^53
    /// in the canonicalizer; JS rounds it when it parses the text. The
    /// canonical bytes agree, the parsed values do not, which is why the
    /// update parser refuses such an integer: for the signed update holding
    /// 2^53 + 1 ([`NOT_I_JSON_CASE`]) the raw value is compared through
    /// `jcs::hash` with every other case, and [`Update::json_document_hash`]
    /// is compared on the same update holding 2^53, the value JS parsed.
    #[test]
    fn json_document_hashes_match_the_js_implementation() {
        let inputs = js_crosscheck_inputs();
        let outputs: Value =
            serde_json::from_str(include_str!("../fixtures/js-crosscheck/outputs.json"))
                .expect("outputs.json is valid JSON");
        assert_eq!(
            outputs["js_commit"], JS_CROSSCHECK_COMMIT,
            "pinned JS commit"
        );
        assert_eq!(
            outputs["json_canonicalize_version"], JS_CROSSCHECK_JSON_CANONICALIZE,
            "pinned json-canonicalize version"
        );
        assert_eq!(outputs["js_package"], "@did-btcr2/common", "JS package");

        let input_cases = inputs["cases"]
            .as_array()
            .expect("inputs: `cases` is an array");
        let output_cases = outputs["cases"]
            .as_array()
            .expect("outputs: `cases` is an array");
        let input_names: Vec<&str> = input_cases
            .iter()
            .map(|c| c["name"].as_str().expect("every input case has a name"))
            .collect();
        let output_names: Vec<&str> = output_cases
            .iter()
            .map(|c| c["name"].as_str().expect("every output case has a name"))
            .collect();
        assert_eq!(
            output_names, input_names,
            "one output per input, same names, same order"
        );

        let mut updates_checked = 0;
        let mut refused_checked = 0;
        for (input, output) in input_cases.iter().zip(output_cases) {
            let name = input["name"].as_str().expect("every input case has a name");
            let js_canonical = output["canonical"]
                .as_str()
                .unwrap_or_else(|| panic!("case {name}: JS `canonical` is a string"));
            let js_hash = output["sha256_hex"]
                .as_str()
                .unwrap_or_else(|| panic!("case {name}: JS `sha256_hex` is a string"));
            let value = js_crosscheck_case_value(input);
            let canonical = crate::jcs::canonicalize(&value).unwrap();

            assert_eq!(canonical, js_canonical, "case {name}: canonical string");
            assert_eq!(
                hex::encode(crate::jcs::hash(&value).unwrap().as_bytes()),
                js_hash,
                "case {name}: SHA-256 of the canonical string"
            );
            if name == "numbers" {
                for written in [js_canonical, canonical.as_str()] {
                    assert!(
                        written.contains("9007199254740992")
                            && written.contains("10000000000000000000")
                            && !written.contains("9007199254740993"),
                        "case {name}: integers above 2^53 are written as doubles: {written}"
                    );
                }
            }
            if input["kind"] == "update" {
                let update = match Update::from_json_value(value.clone()) {
                    Ok(update) => update,
                    Err(e)
                        if name == NOT_I_JSON_CASE
                            && matches!(update_cause(&e), Error::NotIJson(_)) =>
                    {
                        refused_checked += 1;
                        Update::from_json_value(with_nearest_double(value)).unwrap_or_else(|e| {
                            panic!("case {name}: parses with 2^53 in place of 2^53 + 1: {e}")
                        })
                    }
                    Err(e) => panic!("case {name}: parses as a signed update: {e}"),
                };
                assert_eq!(
                    hex::encode(update.json_document_hash().as_bytes()),
                    js_hash,
                    "case {name}: JSON Document Hash of the signed update"
                );
                updates_checked += 1;
            }
        }
        assert_eq!(updates_checked, 2, "both signed updates were compared");
        assert_eq!(
            refused_checked, 1,
            "the update holding 2^53 + 1 was refused and compared as 2^53"
        );
    }

    fn p2pkh_address(sk: &BtcSecretKey) -> Address {
        let secp = Secp256k1::new();
        let pk = PublicKey::new(sk.public_key(&secp));
        Address::p2pkh(&pk, BtcNetwork::Regtest)
    }

    fn p2wpkh_address(sk: &BtcSecretKey) -> Address {
        let secp = Secp256k1::new();
        let pk = PublicKey::new(sk.public_key(&secp));
        Address::p2wpkh(&pk, BtcNetwork::Regtest).expect("compressed key yields p2wpkh")
    }

    fn p2tr_address(sk: &BtcSecretKey) -> Address {
        let secp = Secp256k1::new();
        let kp = KeyPair::from_secret_key(&secp, sk);
        let (xonly, _) = kp.x_only_public_key();
        Address::p2tr(&secp, xonly, None, BtcNetwork::Regtest)
    }

    /// A change address distinct from the signing key (a fixed regtest P2WPKH).
    fn change_address() -> Address {
        let sk = BtcSecretKey::from_slice(&[0x09; 32]).expect("valid key");
        p2wpkh_address(&sk)
    }

    fn outpoint(n: u32) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([n as u8; 32]),
            vout: n,
        }
    }

    /// announce against a single P2PKH prevout → last output is the
    /// 32-byte OP_RETURN signal == update.json_document_hash(), and the input
    /// verifies.
    #[test]
    fn announce_signed_tx_p2pkh() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2pkh_address(&sk);
        let value = 100_000u64;
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value,
            script_pubkey: addr.script_pubkey(),
        }];

        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let tx = signed.as_tx();

        let last = tx.output.last().expect("has outputs");
        assert!(last.script_pubkey.is_op_return());
        let ops: Vec<_> = last.script_pubkey.instructions().flatten().collect();
        let push = match &ops[1] {
            esploda::bitcoin::blockdata::script::Instruction::PushBytes(b) => b.as_bytes(),
            other => panic!("expected push, got {other:?}"),
        };
        assert_eq!(push, update.json_document_hash().as_bytes());
    }

    #[test]
    fn announce_signed_tx_p2wpkh() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2wpkh_address(&sk);
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 100_000,
            script_pubkey: addr.script_pubkey(),
        }];

        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let last = signed.as_tx().output.last().expect("has outputs");
        assert!(last.script_pubkey.is_op_return());
        let ops: Vec<_> = last.script_pubkey.instructions().flatten().collect();
        let push = match &ops[1] {
            esploda::bitcoin::blockdata::script::Instruction::PushBytes(b) => b.as_bytes(),
            other => panic!("expected push, got {other:?}"),
        };
        assert_eq!(push, update.json_document_hash().as_bytes());
    }

    #[test]
    fn announce_signed_tx_p2tr() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2tr_address(&sk);
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 100_000,
            script_pubkey: addr.script_pubkey(),
        }];

        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let last = signed.as_tx().output.last().expect("has outputs");
        assert!(last.script_pubkey.is_op_return());
        let ops: Vec<_> = last.script_pubkey.instructions().flatten().collect();
        let push = match &ops[1] {
            esploda::bitcoin::blockdata::script::Instruction::PushBytes(b) => b.as_bytes(),
            other => panic!("expected push, got {other:?}"),
        };
        assert_eq!(push, update.json_document_hash().as_bytes());
    }

    // -- positive oracle: each produced input passes Script::verify -------

    #[test]
    fn announce_bitcoinconsensus_p2pkh() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2pkh_address(&sk);
        let value = 100_000u64;
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value,
            script_pubkey: addr.script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let serialized = consensus::encode::serialize(signed.as_tx());
        addr.script_pubkey()
            .verify(0, Amount::from_sat(value), &serialized)
            .expect("P2PKH input must verify under bitcoinconsensus");
    }

    #[test]
    fn announce_bitcoinconsensus_p2wpkh() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2wpkh_address(&sk);
        let value = 100_000u64;
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value,
            script_pubkey: addr.script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let serialized = consensus::encode::serialize(signed.as_tx());
        addr.script_pubkey()
            .verify(0, Amount::from_sat(value), &serialized)
            .expect("P2WPKH input must verify under bitcoinconsensus");
    }

    /// Verify a single P2TR key-path input's Schnorr signature directly against
    /// the tweaked output key.
    ///
    /// The workspace-pinned `bitcoinconsensus` (0.20.2-0.5.0, libbitcoinconsensus
    /// from a pre-taproot Bitcoin Core) has NO taproot script-verify support —
    /// not even under `VERIFY_ALL` — so `Script::verify` treats every witness-v1
    /// input as anyone-can-spend and accepts ANY (even tampered) signature. For
    /// the P2TR case the oracle MUST therefore be a direct BIP340 Schnorr verify
    /// of the key-spend sighash against the tweaked output key. This is a
    /// stronger, more specific proof than bitcoinconsensus could give for
    /// taproot, and the matching negative-control below shows it actually
    /// enforces.
    fn p2tr_sig_verifies(
        tx: &esploda::bitcoin::Transaction,
        idx: usize,
        all_txouts: &[TxOut],
    ) -> bool {
        use esploda::bitcoin::{
            key::TapTweak,
            secp256k1::{KeyPair, Message, Secp256k1, schnorr},
            sighash::{Prevouts, SighashCache, TapSighashType},
        };
        let secp = Secp256k1::new();
        let sighash = SighashCache::new(tx)
            .taproot_key_spend_signature_hash(
                idx,
                &Prevouts::All(all_txouts),
                TapSighashType::Default,
            )
            .expect("taproot sighash");
        let msg = Message::from_slice(sighash.as_byte_array()).expect("32-byte msg");
        // Derive the tweaked x-only output key the witness commits to.
        let sk = test_secret_key();
        let untweaked = KeyPair::from_secret_key(&secp, &sk);
        let tweaked = untweaked.tap_tweak(&secp, None);
        let (xonly, _) = tweaked.to_inner().x_only_public_key();
        let witness = tx.input[idx].witness.to_vec();
        let sig = schnorr::Signature::from_slice(&witness[0][..64]).expect("64-byte schnorr sig");
        secp.verify_schnorr(&sig, &msg, &xonly).is_ok()
    }

    fn txouts_of(prevouts: &[Prevout]) -> Vec<TxOut> {
        prevouts
            .iter()
            .map(|p| TxOut {
                value: p.value,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect()
    }

    #[test]
    fn announce_bitcoinconsensus_p2tr() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2tr_address(&sk);
        let value = 100_000u64;
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value,
            script_pubkey: addr.script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let all_txouts = txouts_of(&prevouts);
        assert!(
            p2tr_sig_verifies(signed.as_tx(), 0, &all_txouts),
            "P2TR key-path signature must verify against the tweaked output key"
        );
    }

    // -- NEGATIVE controls: tamper one sig/witness byte → verify MUST Err ------
    // Proves the bitcoinconsensus oracle actually enforces (a witness-v1 P2TR
    // input could otherwise verify trivially as anyone-can-spend under an
    // incomplete flag set).

    #[test]
    fn announce_tamper_rejected_p2pkh() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2pkh_address(&sk);
        let value = 100_000u64;
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value,
            script_pubkey: addr.script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let mut tx = signed.into_inner();
        // Flip a byte in the scriptSig (the signature push lives there for P2PKH).
        let mut bytes = tx.input[0].script_sig.to_bytes();
        bytes[5] ^= 0xff;
        tx.input[0].script_sig = ScriptBuf::from(bytes);
        let serialized = consensus::encode::serialize(&tx);
        assert!(
            addr.script_pubkey()
                .verify(0, Amount::from_sat(value), &serialized)
                .is_err(),
            "tampered P2PKH scriptSig must fail bitcoinconsensus verify"
        );
    }

    #[test]
    fn announce_tamper_rejected_p2wpkh() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2wpkh_address(&sk);
        let value = 100_000u64;
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value,
            script_pubkey: addr.script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let mut tx = signed.into_inner();
        // Flip a byte in witness element 0 (the signature).
        let mut w = tx.input[0].witness.to_vec();
        w[0][5] ^= 0xff;
        let mut new_w = esploda::bitcoin::Witness::new();
        for e in &w {
            new_w.push(e);
        }
        tx.input[0].witness = new_w;
        let serialized = consensus::encode::serialize(&tx);
        assert!(
            addr.script_pubkey()
                .verify(0, Amount::from_sat(value), &serialized)
                .is_err(),
            "tampered P2WPKH witness must fail bitcoinconsensus verify"
        );
    }

    #[test]
    fn announce_tamper_rejected_p2tr() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2tr_address(&sk);
        let value = 100_000u64;
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value,
            script_pubkey: addr.script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let mut tx = signed.into_inner();
        // Flip a byte in witness element 0 (the 64-byte Schnorr signature).
        let mut w = tx.input[0].witness.to_vec();
        w[0][5] ^= 0xff;
        let mut new_w = esploda::bitcoin::Witness::new();
        for e in &w {
            new_w.push(e);
        }
        tx.input[0].witness = new_w;
        // The pinned bitcoinconsensus cannot validate taproot (anyone-can-spend
        // for witness-v1), so the oracle is a direct Schnorr verify against the
        // tweaked output key — the load-bearing negative control proving the
        // oracle actually enforces.
        let all_txouts = txouts_of(&prevouts);
        assert!(
            !p2tr_sig_verifies(&tx, 0, &all_txouts),
            "tampered P2TR Schnorr signature must fail direct BIP340 verify"
        );
    }

    // -- multi-input fan-out: two inputs, OP_RETURN last, both verify ----------

    #[test]
    fn announce_multi_input() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        // One P2WPKH + one P2TR forces both the per-input borrow dance and the
        // taproot Prevouts::All(all_txouts) path.
        let wpkh = p2wpkh_address(&sk);
        let tr = p2tr_address(&sk);
        let v0 = 100_000u64;
        let v1 = 200_000u64;
        let prevouts = vec![
            Prevout {
                outpoint: outpoint(0),
                value: v0,
                script_pubkey: wpkh.script_pubkey(),
            },
            Prevout {
                outpoint: outpoint(1),
                value: v1,
                script_pubkey: tr.script_pubkey(),
            },
        ];
        let unsigned = update
            .build_unsigned(&tr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk)
            .expect("multi-input sign");
        let tx = signed.as_tx();
        assert_eq!(tx.input.len(), 2);
        assert!(tx.output.last().unwrap().script_pubkey.is_op_return());

        let serialized = consensus::encode::serialize(tx);
        wpkh.script_pubkey()
            .verify(0, Amount::from_sat(v0), &serialized)
            .expect("input 0 (P2WPKH) must verify under bitcoinconsensus");
        // The taproot input cannot be validated by the pinned bitcoinconsensus
        // (pre-taproot); verify its Schnorr sig directly against the tweaked key.
        let all_txouts = txouts_of(&prevouts);
        assert!(
            p2tr_sig_verifies(tx, 1, &all_txouts),
            "input 1 (P2TR) key-path signature must verify"
        );
    }

    // -- output ordering: OP_RETURN last with a change output present ----------

    #[test]
    fn op_return_is_last() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2wpkh_address(&sk);
        // Large input, small fee → change >> dust, so a change output is emitted.
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 1_000_000,
            script_pubkey: addr.script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect("build_unsigned");
        let signed = crate::test_signing::sign_and_finalize_for_test(&unsigned, &sk).expect("sign");
        let tx = signed.as_tx();
        assert_eq!(tx.output.len(), 2, "change output + OP_RETURN");
        assert!(
            tx.output.last().unwrap().script_pubkey.is_op_return(),
            "OP_RETURN must be the last output"
        );
        assert!(
            !tx.output[0].script_pubkey.is_op_return(),
            "the change output precedes the OP_RETURN"
        );
    }

    // -- dust logic: change > dust emits, change <= dust folds into fee --------

    #[test]
    fn dust_change_logic() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2wpkh_address(&sk);
        let change_addr = change_address();
        let dust = change_addr.script_pubkey().dust_value().to_sat();

        // Case A: change clearly above dust → change output present (2 outputs).
        let prevouts_big = vec![Prevout {
            outpoint: outpoint(0),
            value: dust + 50_000,
            script_pubkey: addr.script_pubkey(),
        }];
        let big_unsigned = update
            .build_unsigned(&addr, &prevouts_big, 1_000, &change_addr)
            .expect("build_unsigned");
        let big =
            crate::test_signing::sign_and_finalize_for_test(&big_unsigned, &sk).expect("sign");
        assert_eq!(big.as_tx().output.len(), 2, "change above dust is emitted");

        // Case B: change == fee makes change 0 (<= dust) → no change (1 output).
        let prevouts_small = vec![Prevout {
            outpoint: outpoint(0),
            value: 1_000,
            script_pubkey: addr.script_pubkey(),
        }];
        let small_unsigned = update
            .build_unsigned(&addr, &prevouts_small, 1_000, &change_addr)
            .expect("build_unsigned");
        let small =
            crate::test_signing::sign_and_finalize_for_test(&small_unsigned, &sk).expect("sign");
        assert_eq!(
            small.as_tx().output.len(),
            1,
            "change <= dust folds into the fee (only OP_RETURN remains)"
        );
        assert!(small.as_tx().output[0].script_pubkey.is_op_return());
    }

    // -- empty prevouts: rejected before any tx assembly ----------------------

    #[test]
    fn announce_empty_prevouts_rejected() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2wpkh_address(&sk);
        let err = update
            .build_unsigned(&addr, &[], 0, &change_address())
            .expect_err("empty prevouts must be rejected");
        assert!(matches!(err, AnnounceError::NoPrevouts));
    }

    // -- insufficient funds: sum(inputs) < fee → typed error, no underflow ----

    #[test]
    fn announce_insufficient_funds_rejected() {
        let update = sample_signed_update();
        let sk = test_secret_key();
        let addr = p2wpkh_address(&sk);
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 500,
            script_pubkey: addr.script_pubkey(),
        }];
        let err = update
            .build_unsigned(&addr, &prevouts, 1_000, &change_address())
            .expect_err("fee > inputs must be rejected");
        assert!(matches!(
            err,
            AnnounceError::InsufficientFunds {
                inputs: 500,
                fee: 1_000
            }
        ));
    }

    // -- ownership cross-check: a prevout locked to a foreign key is rejected
    //    BEFORE signing, instead of yielding a silently invalid transaction.
    //    The signing key is 0x07; the prevout is locked to a different key
    //    (0x08), so the signing key does not own it. The beacon address passed
    //    to the build is the foreign key's, so the build-time beacon-input rule
    //    is satisfied and the test reaches the signing-site guard.

    /// A distinct key whose scripts do NOT match `test_secret_key` (0x07).
    fn foreign_secret_key() -> BtcSecretKey {
        BtcSecretKey::from_slice(&[0x08; 32]).expect("0x08.. is a valid secret key")
    }

    #[test]
    fn announce_rejects_foreign_p2pkh_prevout() {
        let update = sample_signed_update();
        let signing_sk = test_secret_key();
        let foreign = foreign_secret_key();
        // The beacon address and its prevout belong to the foreign key, but we
        // sign with 0x07.
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 100_000,
            script_pubkey: p2pkh_address(&foreign).script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(
                &p2pkh_address(&foreign),
                &prevouts,
                1_000,
                &change_address(),
            )
            .expect("the prevout is locked to the beacon address, so the build succeeds");
        let err = crate::test_signing::sign_and_finalize_for_test(&unsigned, &signing_sk)
            .expect_err("a P2PKH prevout the beacon key does not own must be rejected");
        assert!(matches!(
            err,
            AnnounceError::KeyDoesNotOwnPrevout { index: 0 }
        ));
    }

    #[test]
    fn announce_rejects_foreign_p2wpkh_prevout() {
        let update = sample_signed_update();
        let signing_sk = test_secret_key();
        let foreign = foreign_secret_key();
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 100_000,
            script_pubkey: p2wpkh_address(&foreign).script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(
                &p2wpkh_address(&foreign),
                &prevouts,
                1_000,
                &change_address(),
            )
            .expect("the prevout is locked to the beacon address, so the build succeeds");
        let err = crate::test_signing::sign_and_finalize_for_test(&unsigned, &signing_sk)
            .expect_err("a P2WPKH prevout the beacon key does not own must be rejected");
        assert!(matches!(
            err,
            AnnounceError::KeyDoesNotOwnPrevout { index: 0 }
        ));
    }

    #[test]
    fn announce_rejects_foreign_p2tr_prevout() {
        let update = sample_signed_update();
        let signing_sk = test_secret_key();
        let foreign = foreign_secret_key();
        // The P2TR check compares the *tweaked* output key, so a foreign
        // internal key yields a different output key and must be rejected.
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 100_000,
            script_pubkey: p2tr_address(&foreign).script_pubkey(),
        }];
        let unsigned = update
            .build_unsigned(&p2tr_address(&foreign), &prevouts, 1_000, &change_address())
            .expect("the prevout is locked to the beacon address, so the build succeeds");
        let err = crate::test_signing::sign_and_finalize_for_test(&unsigned, &signing_sk)
            .expect_err("a P2TR prevout the beacon key does not own must be rejected");
        assert!(matches!(
            err,
            AnnounceError::KeyDoesNotOwnPrevout { index: 0 }
        ));
    }

    #[test]
    fn announce_reports_offending_prevout_index() {
        let update = sample_signed_update();
        let signing_sk = test_secret_key();
        let foreign = foreign_secret_key();
        // Input 0 is owned by the signing key; input 1 is foreign. The guard
        // must reject at index 1, proving the reported index is the offender's.
        let prevouts = vec![
            Prevout {
                outpoint: outpoint(0),
                value: 100_000,
                script_pubkey: p2wpkh_address(&signing_sk).script_pubkey(),
            },
            Prevout {
                outpoint: outpoint(1),
                value: 100_000,
                script_pubkey: p2wpkh_address(&foreign).script_pubkey(),
            },
        ];
        let unsigned = update
            .build_unsigned(
                &p2wpkh_address(&signing_sk),
                &prevouts,
                1_000,
                &change_address(),
            )
            .expect("input 0 is locked to the beacon address, so the build succeeds");
        let err = crate::test_signing::sign_and_finalize_for_test(&unsigned, &signing_sk)
            .expect_err("the second, foreign-owned prevout must be rejected");
        assert!(matches!(
            err,
            AnnounceError::KeyDoesNotOwnPrevout { index: 1 }
        ));
    }

    // -- beacon-input rule: at least one prevout must be locked to the beacon
    //    address, or the transaction would not spend from it and resolvers
    //    would not count it as a Beacon Signal (update.md:162, resolve.md:141).

    #[test]
    fn announce_rejects_prevouts_that_all_spend_from_elsewhere() {
        let update = sample_signed_update();
        let beacon = p2wpkh_address(&test_secret_key());
        let foreign = foreign_secret_key();
        let prevouts = vec![Prevout {
            outpoint: outpoint(0),
            value: 100_000,
            script_pubkey: p2wpkh_address(&foreign).script_pubkey(),
        }];
        let err = update
            .build_unsigned(&beacon, &prevouts, 1_000, &change_address())
            .expect_err("no prevout spends from the beacon address");
        assert!(matches!(err, AnnounceError::NoBeaconInput), "got {err:?}");
    }

    #[test]
    fn announce_builds_with_one_beacon_prevout_among_foreign_ones() {
        let update = sample_signed_update();
        let signing_sk = test_secret_key();
        let foreign = foreign_secret_key();
        // Index 0 is locked to the beacon address, index 1 elsewhere: the
        // build-time rule is "at least one", so this builds.
        let prevouts = vec![
            Prevout {
                outpoint: outpoint(0),
                value: 100_000,
                script_pubkey: p2wpkh_address(&signing_sk).script_pubkey(),
            },
            Prevout {
                outpoint: outpoint(1),
                value: 100_000,
                script_pubkey: p2wpkh_address(&foreign).script_pubkey(),
            },
        ];
        let unsigned = update
            .build_unsigned(
                &p2wpkh_address(&signing_sk),
                &prevouts,
                1_000,
                &change_address(),
            )
            .expect("one prevout spends from the beacon address");
        assert_eq!(unsigned.as_tx().input.len(), 2);
    }

    /// The golden signed update's JSON with its `patch` replaced by `count`
    /// copies of one `test` operation.
    fn signed_update_json_with_operations(count: usize) -> Value {
        let mut json = sample_signed_update().json;
        json["patch"] = Value::Array(vec![
            serde_json::json!({"op": "test", "path": "/id", "value": "x"});
            count
        ]);
        json
    }

    #[test]
    fn from_json_value_rejects_a_patch_over_the_operation_limit() {
        let json = signed_update_json_with_operations(crate::limits::MAX_PATCH_OPERATIONS + 1);
        let err = Update::from_json_value(json).expect_err("1001 operations are refused");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            err.detail(),
            "the update's JSON Patch has 1001 operations; the limit is 1000"
        );
    }

    #[test]
    fn from_json_value_accepts_a_patch_at_the_operation_limit() {
        let json = signed_update_json_with_operations(crate::limits::MAX_PATCH_OPERATIONS);
        let update = Update::from_json_value(json).expect("1000 operations parse");
        assert_eq!(update.patch.len(), 1000);
    }

    /// The operation limit is an `INVALID_DID_UPDATE` that names the count
    /// and the limit in its own detail, with no source behind it.
    #[test]
    fn too_many_patch_operations_reports_invalid_did_update() {
        let err = Btcr2Error::from(Error::TooManyPatchOperations {
            count: 1001,
            limit: 1000,
        });
        let details = err.problem_details();
        assert_eq!(details["type"], "https://btcr2.dev/ns#INVALID_DID_UPDATE");
        assert_eq!(
            details["detail"],
            "the update's JSON Patch has 1001 operations; the limit is 1000"
        );
        assert!(std::error::Error::source(&err).is_none(), "{err:?}");
    }

    /// Every other refusal of the update parser is an `INVALID_DID_UPDATE`
    /// whose own detail is "the update is invalid" and whose source is the
    /// parser's refusal: the wire detail is the own detail, then the
    /// refusal's message, then any cause behind it. A JSON Patch of the
    /// wrong shape has the `PatchShapeError` itself as its source.
    #[test]
    fn update_failures_keep_their_cause_as_source() {
        use serde_json::json;
        let mut not_i_json = valid_update_value();
        not_i_json["patch"][0]["value"] = json!(9_007_199_254_740_993u64);
        let mut wrong_shape = valid_update_value();
        wrong_shape
            .as_object_mut()
            .expect("update is a JSON object")
            .remove("sourceHash");
        let mut bad_version = valid_update_value();
        bad_version["targetVersionId"] = json!(0);
        let mut bad_proof = valid_update_value();
        bad_proof["proof"] = json!("not a proof");
        let duplicate =
            valid_update_value()
                .to_string()
                .replacen('{', r#"{"targetVersionId":2,"#, 1);

        let cases: [(&str, Result<Update, Btcr2Error>); 6] = [
            ("not I-JSON", Update::from_json_value(not_i_json)),
            ("duplicate member", Update::from_json_string(&duplicate)),
            ("malformed JSON text", Update::from_json_string("{")),
            ("malformed proof", Update::from_json_value(bad_proof)),
            ("missing member", Update::from_json_value(wrong_shape)),
            (
                "invalid targetVersionId",
                Update::from_json_value(bad_version),
            ),
        ];
        for (label, result) in cases {
            let err = result.expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
            assert_eq!(err.detail(), "the update is invalid", "{label}");
            assert_eq!(err.to_string(), "the update is invalid", "{label}");
            let source = std::error::Error::source(&err)
                .unwrap_or_else(|| panic!("{label}: the refusal is the source"));
            assert!(source.downcast_ref::<Error>().is_some(), "{label}: {err:?}");
            let rendered = err.rendered_detail();
            assert!(
                rendered.starts_with(&format!("the update is invalid: {source}")),
                "{label}: {rendered}"
            );
            assert_eq!(err.problem_details()["detail"], rendered, "{label}");
        }

        let mut array_operation = valid_update_value();
        array_operation["patch"] =
            json!([valid_update_value()["patch"][0].clone(), ["remove", "/x"]]);
        let err = Update::from_json_value(array_operation).expect_err("an array operation");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        assert_eq!(
            std::error::Error::source(&err).and_then(|s| s.downcast_ref::<PatchShapeError>()),
            Some(&PatchShapeError::OperationNotObject { index: 1 })
        );
        assert_eq!(
            err.rendered_detail(),
            "the update is invalid: the update's JSON Patch operation at index 1 is not a JSON object"
        );
    }

    /// RFC 8785 §3.1 and §5: an update holding an integer no IEEE 754 double
    /// holds is refused before anything acts on it, wherever the integer
    /// sits: in a patch value at depth, as `targetVersionId`, or inside the
    /// proof.
    #[test]
    fn from_json_value_refuses_an_integer_no_double_holds() {
        let inexact = serde_json::json!(9_007_199_254_740_993u64);
        let mut in_patch = valid_update_value();
        in_patch["patch"][0]["value"] = serde_json::json!({ "a": [1, { "b": inexact.clone() }] });
        let mut as_version = valid_update_value();
        as_version["targetVersionId"] = inexact.clone();
        let mut in_proof = valid_update_value();
        in_proof["proof"]["count"] = inexact;

        for (label, json) in [
            ("patch value", in_patch),
            ("targetVersionId", as_version),
            ("proof", in_proof),
        ] {
            let err = Update::from_json_value(json).expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{label}: {err:?}");
            match update_cause(&err) {
                Error::NotIJson(e) => {
                    assert!(e.to_string().contains("9007199254740993"), "{label}: {e}");
                }
                other => panic!("{label}: expected NotIJson, got {other:?}"),
            }
        }
    }

    /// 2^53 is a double, so an update holding it, in a patch value and as
    /// `targetVersionId`, parses.
    #[test]
    fn from_json_value_accepts_an_integer_a_double_holds() {
        let mut json = valid_update_value();
        json["patch"][0]["value"] = serde_json::json!(9_007_199_254_740_992u64);
        json["targetVersionId"] = serde_json::json!(9_007_199_254_740_992u64);
        let update = Update::from_json_value(json).expect("2^53 is I-JSON");
        assert_eq!(u64::from(update.target_version_id), 9_007_199_254_740_992);
    }

    /// `1e400` has no finite double. Under default features serde_json
    /// refuses the text itself. With its `arbitrary_precision` feature, which
    /// any crate in a dependency graph can enable, the text parses and the
    /// update parser refuses the number before anything hashes it; hashing it
    /// used to panic. In sidecar data the text is refused under default
    /// features, and otherwise the entry is kept, with no hash a signal could
    /// name it by.
    #[test]
    fn an_update_holding_a_number_with_no_finite_double_is_refused() {
        let mut json = valid_update_value();
        json["patch"][0]["value"] = Value::String("@@VALUE@@".into());
        let text = serde_json::to_string(&json)
            .expect("an update serializes")
            .replace("\"@@VALUE@@\"", "1e400");
        let err = Update::from_json_string(&text).expect_err("1e400 is refused");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::Json(e) => assert!(e.to_string().contains("number out of range"), "{e}"),
            Error::NotIJson(crate::jcs::Error::NotFinite(n)) => {
                assert!(n.as_f64().is_none(), "{n}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        let sidecar = format!(r#"{{"updates":[{text}]}}"#);
        match serde_json::from_str::<crate::document::SidecarData>(&sidecar) {
            Err(e) => assert!(e.to_string().contains("number out of range"), "{e}"),
            Ok(data) => {
                assert!(data.update_lookup_table.is_empty(), "{data:?}");
                assert!(
                    matches!(data.updates[..], [UpdateEntry::Unhashable { .. }]),
                    "{data:?}"
                );
            }
        }
    }

    /// A direct caller of the update parser gets `INVALID_DID_UPDATE` for an
    /// update that is not I-JSON, with the integer in the detail.
    #[test]
    fn not_i_json_reports_invalid_did_update() {
        let mut json = valid_update_value();
        json["patch"][0]["value"] = serde_json::json!(u64::MAX);
        let err = Update::from_json_value(json).expect_err("u64::MAX is not I-JSON");
        let details = err.problem_details();
        assert_eq!(details["type"], "https://btcr2.dev/ns#INVALID_DID_UPDATE");
        let detail = details["detail"].as_str().expect("detail is a string");
        assert!(detail.contains("18446744073709551615"), "{detail}");
    }

    /// RFC 8785 §3.1 and §5: update text that repeats a member name inside
    /// one object is refused before it is parsed, wherever the repeat sits
    /// (top level, a patch value, the proof), as `INVALID_DID_UPDATE` naming
    /// the repeated member. The same text without the repeat parses, and text
    /// that is not JSON is refused as malformed JSON.
    #[test]
    fn duplicate_member_names_report_invalid_did_update() {
        let compact = valid_update_value().to_string();
        let top_level = compact.replacen('{', r#"{"targetVersionId":2,"#, 1);
        let mut with_object_value = valid_update_value();
        with_object_value["patch"][0]["value"] = serde_json::json!({"dup": 1});
        let object_value = with_object_value.to_string();
        let in_patch_value = object_value.replacen(r#"{"dup":1}"#, r#"{"dup":1,"dup":2}"#, 1);
        let in_proof = compact.replacen(r#""proof":{"#, r#""proof":{"dup":1,"dup":2,"#, 1);

        for (label, base, text, pointer) in [
            ("top level", &compact, &top_level, "/targetVersionId"),
            (
                "patch value",
                &object_value,
                &in_patch_value,
                "/patch/0/value/dup",
            ),
            ("proof", &compact, &in_proof, "/proof/dup"),
        ] {
            assert_ne!(base, text, "{label}: the repeat was inserted");
            let err = Update::from_json_string(text).expect_err(label);
            match update_cause(&err) {
                Error::DuplicateMember { pointer: found } => assert_eq!(found, pointer, "{label}"),
                other => panic!("{label}: expected DuplicateMember, got {other:?}"),
            }
            let details = err.problem_details();
            assert_eq!(
                details["type"], "https://btcr2.dev/ns#INVALID_DID_UPDATE",
                "{label}"
            );
            let detail = details["detail"].as_str().expect("detail is a string");
            assert!(
                detail.contains(&format!("`{pointer}`")),
                "{label}: {detail}"
            );
        }

        Update::from_json_string(&compact).expect("the update without a repeat parses");
        Update::from_json_string(&object_value).expect("the object patch value parses");
        let err = Update::from_json_string("{").expect_err("not JSON");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::Json(_) => {}
            other => panic!("expected Json, got {other:?}"),
        }
    }

    /// RFC 6902 §3-§4: a JSON Patch is an array of operation objects. The
    /// patch deserializer also reads an operation written as an array, which
    /// a resolver following the RFC refuses, so the update parser refuses it
    /// as `INVALID_DID_UPDATE` whose source is the [`PatchShapeError`] naming
    /// the first such operation, the error the patch check itself returns. A
    /// patch that is not an array is also `INVALID_DID_UPDATE`, refused by the
    /// patch deserializer, and an object-form patch still parses and applies.
    #[test]
    fn patch_operations_that_are_not_objects_report_invalid_did_update() {
        use serde_json::json;
        let first_operation = valid_update_value()["patch"][0].clone();
        for (patch, index) in [
            (json!([["add", "/x", 1]]), 0),
            (json!([["remove", "/x"]]), 0),
            (json!([first_operation, ["remove", "/x"]]), 1),
        ] {
            let mut update = valid_update_value();
            update["patch"] = patch.clone();
            let err = Update::from_json_value(update).expect_err("an array operation");
            assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{patch}: {err:?}");
            let expected = PatchShapeError::OperationNotObject { index };
            assert_eq!(
                std::error::Error::source(&err).and_then(|s| s.downcast_ref::<PatchShapeError>()),
                Some(&expected),
                "{patch}"
            );
            let rendered = err.rendered_detail();
            assert!(
                rendered.contains(&format!("index {index}")),
                "{patch}: {rendered}"
            );
            assert_eq!(
                err.problem_details()["type"],
                "https://btcr2.dev/ns#INVALID_DID_UPDATE",
                "{patch}"
            );
            assert_eq!(
                Update::check_patch_operations(&patch),
                Err(expected),
                "{patch}"
            );
        }

        let mut not_an_array = valid_update_value();
        not_an_array["patch"] = json!({});
        let err = Update::from_json_value(not_an_array).expect_err("a patch that is an object");
        assert_eq!(err.code(), ErrorCode::InvalidDidUpdate, "{err:?}");
        match update_cause(&err) {
            Error::Json(_) => {}
            other => panic!("expected Json, got {other:?}"),
        }

        let v = json!([{"op": "add", "path": "/x", "value": 1}]);
        Update::check_patch_operations(&v).expect("an object-form patch passes");
        let ops: json_patch::Patch =
            serde_json::from_value(v).expect("an object-form patch parses");
        let mut doc = json!({"x": 0});
        json_patch::patch(&mut doc, &ops).expect("it applies");
        assert_eq!(doc, json!({"x": 1}));
        Update::from_json_value(valid_update_value()).expect("the golden update parses");
    }
}
