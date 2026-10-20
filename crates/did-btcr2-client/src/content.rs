//! The content-source seam.
//!
//! [`ContentSource`] fetches content by its IPFS CID: the genesis documents
//! and signed updates the resolver asks for when the sidecar lacks them
//! (did-btcr2/src/update-data-distribution.md:43-57, :80-104). The client
//! builds each CID from the SHA-256 hash the resolver requested and hands the
//! bytes back unjudged; the core checks every answered byte. An in-process
//! store implementing the trait is injected for offline tests. A client built
//! without a source has [`NoContentSource`] and answers every content request
//! not available.

use did_btcr2::cid::Cid;

use crate::error::ContentSourceError;

/// Fetches content from content-addressed storage by its CID.
///
/// The client asks for each hash of a content round once, in the round's
/// order; the source neither checks nor parses what it returns.
pub trait ContentSource {
    /// Fetch the content stored under `cid`.
    ///
    /// - `Ok(Some(bytes))`: the bytes stored under `cid`, returned as stored.
    /// - `Ok(None)`: the source does not hold them, so the resolver treats the
    ///   content as not available and raises the specification's error for
    ///   it.
    /// - `Err`: the source failed (unreachable, timed out, or answered with
    ///   neither content nor its absence), and the resolve fails as
    ///   [`Error::ContentSource`](crate::Error::ContentSource), with that
    ///   error as its source and no specification code. This is the client's
    ///   choice, not
    ///   a specification rule: resolve.md:84 raises `NOT_FOUND` when a genesis
    ///   document "cannot be retrieved", and the client keeps that for content
    ///   the source reports it does not hold.
    fn fetch(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError>;
}

/// The content source of a client that has none. It has no values, so such a
/// client never fetches content and never spends its request budget on it.
#[derive(Debug)]
pub enum NoContentSource {}

impl ContentSource for NoContentSource {
    fn fetch(&self, _cid: &Cid) -> Result<Option<Vec<u8>>, ContentSourceError> {
        match *self {}
    }
}
