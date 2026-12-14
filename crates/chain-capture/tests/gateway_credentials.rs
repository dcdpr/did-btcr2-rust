//! A gateway URL the client's gateway rule refuses, a credential included, is
//! refused before anything is printed.
//!
//! The binary prints a session line naming the gateway right after it parses
//! its arguments, so the refusal has to happen while parsing. These tests run
//! the built binary and read its stderr. Neither reaches the network: the URL is
//! refused before a transport exists.

use std::process::{Command, Output};

/// Run `chain-capture cas-fetch --network signet --gateway <url>`.
fn cas_fetch(url: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chain-capture"))
        .args(["cas-fetch", "--network", "signet", "--gateway", url])
        .output()
        .expect("the chain-capture binary runs")
}

#[test]
fn a_gateway_with_userinfo_is_refused_without_printing_it() {
    let output = cas_fetch("https://u:p@ipfs.example");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(!stderr.contains("u:p"), "{stderr}");
    assert!(stderr.contains("a userinfo component"), "{stderr}");
    assert!(output.stdout.is_empty(), "nothing on stdout");
}

#[test]
fn a_gateway_with_a_query_is_refused_without_printing_it() {
    let output = cas_fetch("https://ipfs.example/?token=s3cret");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(!stderr.contains("s3cret"), "{stderr}");
    assert!(stderr.contains("a query string"), "{stderr}");
    assert!(output.stdout.is_empty(), "nothing on stdout");
}

#[test]
fn a_gateway_with_a_fragment_is_refused_before_the_session_line() {
    let output = cas_fetch("https://ipfs.example#frag");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("carries a fragment"), "{stderr}");
    assert!(!stderr.contains("#frag"), "{stderr}");
    assert!(!stderr.contains("ipfs.example"), "{stderr}");
    assert!(
        !stderr.contains("cas-fetch (network="),
        "the session line is not printed: {stderr}"
    );
    assert!(output.stdout.is_empty(), "nothing on stdout");
}
