//! The lines the CLI's error output ends with for an error carrying a
//! specification error code. Included by the binary's unit tests and, through
//! `#[path]`, by its integration tests, so every test pins one shape.

use did_btcr2::error::ErrorCode;

/// The `Code:`, `Type:` and `Title:` lines, in that order, for `code`: its
/// name, its type URL and its title, each line ending in a newline.
pub fn code_tail(code: ErrorCode) -> String {
    format!(
        "  Code: {}\n  Type: {}\n  Title: {}\n",
        code.name(),
        code.type_uri(),
        code.title()
    )
}
