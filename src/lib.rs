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
//! The resolver follows **Singleton** and **CAS** beacons (a CAS Announcement
//! found in the sidecar or asked of the caller by its hash); Sparse Merkle
//! Tree beacons are refused as `UNSUPPORTED_BEACON` and are planned for a
//! future milestone. A document declaring one Beacon Address under two beacon
//! types is refused the same way, because the specification does not say
//! which type reads that address's signals. Canonicalization is JCS (JSON
//! Canonicalization Scheme) with SHA-256, and update proofs use the BIP340
//! Schnorr Data Integrity cryptosuite.
//!
//! Key entry points: [`Document`] for DID documents, [`identifier::Did`] for
//! parsed identifiers, and [`Resolver`](resolver::Resolver) for resolution.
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
pub mod resolver;
pub mod verification;

mod canonical_hash;
mod cryptosuite;
mod jcs;
mod json_tools;
mod update;
mod zcap;

#[cfg(test)]
mod test_signing;

#[cfg(test)]
mod test_vectors;

// Re-exports of key components
pub use aggregate::{CasAnnouncement, CasAnnouncementError};
pub use beacon::{
    AnnounceError, BeaconInput, BeaconInputScheme, Prevout, Sig, Sighash, SignedBeaconTx,
    UnsignedBeaconTx,
};
pub use document::{
    Document, DocumentMetadata, ResolutionMetadata, ResolutionOptions, ResolutionResult,
};
pub use key::{KeyPair, PublicKey, SecretKey};
pub use update::{PatchShapeError, UPDATE_CONTEXT, Update};
