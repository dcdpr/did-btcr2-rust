#![warn(clippy::unwrap_used)]

use crate::identifier::Sha256Hash;
use serde_json::Value;

/// The JSON Document Hash of a document or an unsigned update. Fails only
/// when the value has no RFC 8785 canonical form, which a value that passed
/// the parse boundaries' `jcs::check_numbers` cannot lack; each caller maps
/// the error to the spec error of its context.
pub(crate) trait CanonicalHash: AsRef<Value> {
    fn hash(&self) -> Result<Sha256Hash, crate::jcs::Error> {
        crate::jcs::hash(self.as_ref())
    }
}
