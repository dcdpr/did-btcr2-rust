//! Bit addressing and the collapsed-levels bitmap.
//!
//! The tree is a binary radix tree over 256-bit keys. Bit `i` of a key — where
//! bit 0 is the most-significant bit of byte 0 — selects the child at depth
//! `i`: `0` goes left, `1` goes right. Reading the key bytes as a big-endian
//! integer (the spec's `int(hash(did))`), bit 0 is the integer's highest bit,
//! so the root branches on the highest bit and leaf slots sit at depth 256 in
//! key order, left to right.

use crate::hash::{Hash, HashError, KEY_BITS};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

/// Bit `i` of a key, where bit 0 is the most-significant bit of byte 0.
pub(crate) fn bit(key: &Hash, i: u16) -> bool {
    debug_assert!(i < KEY_BITS);
    let byte = key.as_bytes()[usize::from(i / 8)];

    (byte >> (7 - (i % 8))) & 1 != 0
}

/// The index of the first bit where two keys differ, or [`KEY_BITS`] (256) if
/// they are equal.
pub(crate) fn diverge_bit(a: &Hash, b: &Hash) -> u16 {
    for (i, (x, y)) in a.as_bytes().iter().zip(b.as_bytes()).enumerate() {
        if x != y {
            return (i * 8) as u16 + (x ^ y).leading_zeros() as u16;
        }
    }

    KEY_BITS
}

/// A 256-bit bitmap marking which merge levels of a proof have an *empty*
/// sibling.
///
/// Bit `d` (indexed like key bits: bit 0 is the most-significant bit of byte
/// 0) describes the merge at depth `d`, whose sibling subtree hangs at depth
/// `d + 1`: `1` means the sibling is empty and the verifier substitutes the
/// cached empty-subtree value; `0` means the sibling's value is carried in the
/// proof's `hashes` list.
///
/// This is the `collapsed` field of the spec's SMT Proof data structure. The
/// spec does not define the bitmap's length, bit order, or encoding; this
/// crate pins all three (32 bytes, depth-indexed as above, base64url without
/// padding). See the crate docs.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Bitmap([u8; 32]);

impl Bitmap {
    /// A bitmap with every level marked empty: the proof of any key against
    /// the empty tree root.
    pub(crate) const ALL_EMPTY: Self = Self([0xff; 32]);

    /// Whether the sibling at the merge at `depth` is empty.
    pub(crate) fn is_empty_at(&self, depth: u16) -> bool {
        debug_assert!(depth < KEY_BITS);

        (self.0[usize::from(depth / 8)] >> (7 - (depth % 8))) & 1 != 0
    }

    /// Mark the merge at `depth` as having a real (non-empty) sibling.
    pub(crate) fn set_present(&mut self, depth: u16) {
        debug_assert!(depth < KEY_BITS);
        self.0[usize::from(depth / 8)] &= !(1 << (7 - (depth % 8)));
    }

    /// The number of levels with a real sibling — the expected length of the
    /// proof's `hashes` list.
    pub(crate) fn present_count(&self) -> u16 {
        self.0.iter().map(|byte| byte.count_zeros() as u16).sum()
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Bitmap {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<Vec<u8>> for Bitmap {
    type Error = HashError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| HashError::InvalidLength)?;

        Ok(Self(bytes))
    }
}

impl fmt::Debug for Bitmap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bitmap({})", hex::encode(self.0))
    }
}

impl Serialize for Bitmap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64URL_NOPAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bitmap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let bytes = BASE64URL_NOPAD
            .decode(s.as_bytes())
            .map_err(de::Error::custom)?;

        Self::try_from(bytes).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bit_msb_first() {
        let mut key = [0; 32];
        key[0] = 0b1000_0000;
        key[31] = 0b0000_0001;
        let key = Hash::from(key);

        assert!(bit(&key, 0));
        assert!(!bit(&key, 1));
        assert!(!bit(&key, 254));
        assert!(bit(&key, 255));
    }

    #[test]
    fn test_diverge_bit() {
        let zero = Hash::from([0; 32]);
        assert_eq!(diverge_bit(&zero, &zero), 256);
        assert_eq!(diverge_bit(&Hash::from([0xff; 32]), &zero), 0);

        let mut a = [0; 32];
        a[8..].copy_from_slice(&[0xff; 24]);
        assert_eq!(diverge_bit(&Hash::from(a), &zero), 64);

        // 0x06 = 0b0000_0110: first difference at bit 5 of byte 0.
        assert_eq!(diverge_bit(&Hash::from([6; 32]), &zero), 5);

        // 0x66 = 0b0110_0110: first difference at bit 1 of byte 0.
        assert_eq!(diverge_bit(&Hash::from([0x66; 32]), &zero), 1);

        // Symmetric.
        assert_eq!(
            diverge_bit(&zero, &Hash::from([6; 32])),
            diverge_bit(&Hash::from([6; 32]), &zero)
        );
    }

    #[test]
    fn test_bitmap_set_and_count() {
        let mut bitmap = Bitmap::ALL_EMPTY;
        assert_eq!(bitmap.present_count(), 0);
        assert!(bitmap.is_empty_at(0));
        assert!(bitmap.is_empty_at(255));

        bitmap.set_present(0);
        bitmap.set_present(7);
        bitmap.set_present(8);
        bitmap.set_present(255);
        // Idempotent.
        bitmap.set_present(255);

        assert_eq!(bitmap.present_count(), 4);
        assert!(!bitmap.is_empty_at(0));
        assert!(bitmap.is_empty_at(1));
        assert!(!bitmap.is_empty_at(7));
        assert!(!bitmap.is_empty_at(8));
        assert!(bitmap.is_empty_at(9));
        assert!(!bitmap.is_empty_at(255));

        // Bit order within a byte: depth 0 is the MSB of byte 0.
        assert_eq!(bitmap.as_bytes()[0], 0b0111_1110);
        assert_eq!(bitmap.as_bytes()[1], 0b0111_1111);
        assert_eq!(bitmap.as_bytes()[31], 0b1111_1110);
    }

    #[test]
    fn test_bitmap_try_from_lengths() {
        assert_eq!(Bitmap::try_from(vec![0; 31]), Err(HashError::InvalidLength));
        assert_eq!(Bitmap::try_from(vec![0; 33]), Err(HashError::InvalidLength));
        assert_eq!(
            Bitmap::try_from(vec![0xa5; 32]),
            Ok(Bitmap::from([0xa5; 32]))
        );
    }

    #[test]
    fn test_bitmap_serde_round_trip() {
        let mut bitmap = Bitmap::ALL_EMPTY;
        bitmap.set_present(42);

        let json = serde_json::to_string(&bitmap).unwrap();
        let round_trip: Bitmap = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, bitmap);

        // Wrong length rejected.
        assert!(serde_json::from_str::<Bitmap>("\"AAAA\"").is_err());
    }
}
