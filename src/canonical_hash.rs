#![warn(clippy::unwrap_used)]

use crate::identifier::Sha256Hash;
use serde_json::Value;

pub(crate) trait CanonicalHash: AsRef<Value> {
    fn hash(&self) -> Sha256Hash {
        crate::jcs::hash(self.as_ref())
    }
}
