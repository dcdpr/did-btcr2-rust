//! A Rust implementation of the **did:btcr2** Bitcoin DID method.
//!
//! `did:btcr2` is a censorship-resistant DID method anchored to the Bitcoin
//! blockchain. This crate provides the spec-conformant `create`, `resolve`,
//! `update`, and `deactivate` operations over a **sans-I/O** core: the
//! [`resolver`] drives a state machine that asks the caller to fetch
//! blockchain data and feeds the responses back, so the library performs no
//! network or disk I/O itself. I/O-bearing composition lives in the separate
//! `did-btcr2-client` facade.
//!
//! The resolver follows **Singleton**, **CAS** and **SMT** beacons (a CAS
//! Announcement found in the sidecar or asked of the caller by its hash; an
//! SMT Proof found in the sidecar by its root and verified for the DID).
//! Every SMT Beacon signal needs its SMT Proof in the sidecar (`smtProofs`),
//! also a signal that announces nothing for the DID: no endpoint serves
//! proofs, so a signal whose proof the sidecar lacks fails the resolution
//! with `MISSING_UPDATE_DATA` (did-btcr2/src/operations/resolve.md:179).
//! Announcing is narrower: the `did-btcr2-client` facade announces updates
//! only on Singleton beacons, because announcing on a CAS or SMT beacon needs
//! an Aggregation Service (did-btcr2/src/terminology.md:26-30), which it does
//! not implement. A document declaring one Beacon Address under two beacon
//! types is refused as `UNSUPPORTED_BEACON`, because the specification does
//! not say which type reads that address's signals. Canonicalization is JCS
//! (JSON Canonicalization Scheme) with SHA-256, and update proofs use the
//! BIP340 Schnorr Data Integrity cryptosuite.
//!
//! Key entry points: [`Document`] for DID documents, [`identifier::Did`] for
//! parsed identifiers, and [`Resolver`](resolver::Resolver) for resolution.
//!
//! # Trust in the chain-data and content sources
//!
//! The resolver checks every update's proof and every hash, but not that the
//! chain data it is given is real: it makes no SPV, block-header or merkle
//! check, since a sans-I/O core sees only what its caller feeds it. The
//! caller should take chain data from an Esplora endpoint it trusts, ideally
//! its own node
//! ([`ResolutionOptions::esplora_url`](document::ResolutionOptions::esplora_url)).
//!
//! Such an endpoint can omit beacon signals: the
//! [`Resolver`](resolver::Resolver) treats each address history as complete,
//! so it then returns an earlier version as current, and a key rotated away
//! or a DID deactivated by the omitted update stays valid. It can skew block
//! heights and times, and, when the caller leaves the chain tip to be fetched
//! from it, the confirmations behind `minConf`. It cannot make the resolver
//! accept an update the controller did not sign: every applied update carries
//! the controller's proof and follows the previous version (`sourceHash`,
//! `targetVersionId`). A signal transaction is not checked against the chain,
//! though (the resolver trusts the prevouts the endpoint reports), so an
//! endpoint that knows of an update the controller signed and never announced
//! (one prepared but never broadcast) can present it as announced; the
//! resolver applies it if its bytes reach the resolver through the sidecar or
//! a CAS endpoint. An endpoint can also make a valid DID fail to resolve: a
//! fabricated signal whose update no one holds fails the resolution with
//! `MISSING_UPDATE_DATA`, and a signal-shaped transaction reported with an
//! input's prevout left out fails it with `INTERNAL_ERROR`
//! ([`DriverError::MissingPrevout`](resolver::DriverError::MissingPrevout)),
//! because the resolver refuses to judge that transaction rather than skip
//! what may be a real update.
//!
//! A CAS endpoint can withhold content but cannot substitute it: every byte
//! is checked against the SHA-256 it was requested by, and content that does
//! not match is not used (did-btcr2/src/update-data-distribution.md:54).
//! Withheld content fails the resolution with `MISSING_GENESIS_DOCUMENT` (a
//! genesis document) or `MISSING_UPDATE_DATA` (an update or a CAS
//! Announcement). Matching content that is faulty fails it with
//! `INVALID_DID_DOCUMENT` (a genesis document) or `INVALID_DID_UPDATE` (an
//! update or a CAS Announcement, did-btcr2/src/errors.md:21).
//!
//! An SMT Beacon signal is read only through the SMT Proof the sidecar
//! carries for its root: no endpoint serves proofs
//! (did-btcr2/src/operations/resolve.md:179). Whoever supplies the sidecar
//! can withhold that proof, which fails the resolution with
//! `MISSING_UPDATE_DATA`, also for a signal that announces nothing for the
//! DID. Until the tagged leaf values of did-btcr2#410 land, it can also
//! rewrite a proof whose leaf has a `nonce`, or no `updateId`, as one whose
//! bare `updateId` is that leaf value (did-btcr2/src/algorithms.md:183-188).
//! The rewrite verifies for the same root and DID, but no valid update has
//! its hash: the leaf value's preimage is public (the proof's own fields, or
//! 64 zero bytes for an empty leaf) and is not a signed update. On its own
//! the rewrite fails the resolution with `MISSING_UPDATE_DATA` when no source
//! answers, and with `INVALID_DID_UPDATE` when one serves that preimage.
//! Beside the original proof, this resolver refuses the pair as
//! `INVALID_SIGNAL_DATA`; the spec does not say which of two proofs for one
//! root wins (did-btcr2#410). Neither can make the resolver return another
//! document.
//!
//! Both endpoints learn which DIDs a caller resolves. The Esplora endpoint
//! sees every beacon address queried and the CAS endpoint every hash
//! requested. An `x1` DID resolved without its genesis document in the
//! sidecar is fetched by its genesis hash, which is the DID's own payload;
//! update and announcement hashes link to the DID through the chain data.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(unnameable_types)]

pub mod aggregate;
pub mod beacon;
pub mod cid;
pub mod document;
pub mod error;
pub mod identifier;
pub mod json;
pub mod key;
pub mod limits;
pub mod options;
pub mod resolver;
pub mod smt;
pub mod verification;

mod canonical_hash;
mod cryptosuite;
mod jcs;
mod json_tools;
mod update;
mod zcap;

#[cfg(test)]
mod cas_store_cases;

#[cfg(test)]
mod test_signing;

#[cfg(test)]
mod test_vectors;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

// Re-exports of key components
pub use aggregate::{CasAnnouncement, CasAnnouncementError, NoCanonicalForm};
pub use beacon::{
    AnnounceError, BeaconInput, BeaconInputScheme, Prevout, Sig, Sighash, SignedBeaconTx,
    UnsignedBeaconTx,
};
pub use document::{
    Document, DocumentMetadata, ResolutionMetadata, ResolutionOptions, ResolutionResult,
};
pub use key::{KeyPair, PublicKey, SecretKey};
pub use options::{
    MinConf, MinConfError, VersionId, VersionIdError, VersionTime, VersionTimeError,
};
pub use smt::{SmtProof, SmtProofError, SmtVerifyError};
pub use update::{PatchShapeError, UPDATE_CONTEXT, Update};
