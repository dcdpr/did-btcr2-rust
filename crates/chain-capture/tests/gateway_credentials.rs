//! A gateway URL the client's gateway rule refuses, a credential included, is
//! refused before anything is printed.
//!
//! The binary prints a session line naming the gateway right after it parses
//! its arguments, so the refusal has to happen while parsing. These tests run
//! the built binary and read its stderr. None reaches the network: every
//! argument is refused before a transport exists.
//!
//! An argument the binary does not recognize is named by its flag part only, so
//! a flag joined to its value with `=` (`--gateway=https://user:secret@…`,
//! `--bitcoind-auth=user:password`) never reaches stderr, and neither does a
//! value `--fee` takes in place of its own when that value is not a number.

use std::process::{Command, Output};

/// Run `chain-capture` with `args`.
fn chain_capture(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chain-capture"))
        .args(args)
        .output()
        .expect("the chain-capture binary runs")
}

/// Run `chain-capture cas-fetch --network signet --gateway <url>`.
fn cas_fetch(url: &str) -> Output {
    chain_capture(&["cas-fetch", "--network", "signet", "--gateway", url])
}

/// The credentials and hosts the refused arguments below carry.
const ECHOES: [&str; 6] = [
    "u:p",
    "bitcoind-auth=u",
    "user:secret",
    "secret",
    "host.example",
    "gw.example",
];

/// Run `chain-capture` with `args` and check that it fails, names `flag` on
/// stderr, prints none of [`ECHOES`] nor any of onlyargs' renderings (which
/// quote the argument or misreport it as missing), and prints nothing on
/// stdout.
fn assert_refused_naming_only(args: &[&str], flag: &str) {
    let output = chain_capture(args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{args:?}: {stderr}");
    assert!(stderr.contains(flag), "{args:?}: {stderr}");
    for echoed in ECHOES {
        assert!(
            !stderr.contains(echoed),
            "{args:?} echoed {echoed}: {stderr}"
        );
    }
    for rendering in ["Missing required", "Unknown argument", "value="] {
        assert!(!stderr.contains(rendering), "{args:?}: {stderr}");
    }
    assert!(output.stdout.is_empty(), "{args:?}: nothing on stdout");
}

#[test]
fn a_leading_joined_gateway_flag_is_refused_without_printing_it() {
    assert_refused_naming_only(
        &["--gateway=https://user:secret@gw.example", "cas-fetch"],
        "--gateway",
    );
}

#[test]
fn a_joined_esplora_url_is_refused_without_printing_it() {
    assert_refused_naming_only(
        &[
            "capture",
            "--network",
            "regtest",
            "--esplora-url=https://u:p@host.example",
        ],
        "--esplora-url",
    );
}

#[test]
fn a_joined_bitcoind_auth_is_refused_without_printing_it() {
    assert_refused_naming_only(&["mint", "--bitcoind-auth=u:p"], "--bitcoind-auth");
}

/// `--fee` takes the next argument as its value, so a `--fee` with its value
/// left out swallows `--bitcoind-auth=u:p`. The refusal names `--fee` only.
#[test]
fn a_fee_that_swallows_a_joined_flag_is_refused_without_printing_it() {
    assert_refused_naming_only(&["mint", "--fee", "--bitcoind-auth=u:p"], "--fee");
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
