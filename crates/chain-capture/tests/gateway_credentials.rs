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
//! `--bitcoind-auth=user:password`) never reaches stderr; an unknown
//! single-dash argument longer than `-x` (`-pS3cret`) is not named at all.
//!
//! The session lines of `capture` and `mint` name their endpoint URLs
//! (`--esplora-url`, `--bitcoind-url`), so those are screened for a credential
//! while parsing too. Every endpoint URL, the gateway included, is refused for
//! any `@` or `?`, so a password holding `/`, `?` or `#`, which ends the
//! authority before its `@`, is refused as well. Only a leading scheme is
//! stripped before a value is read, so a `://` later in it, in a query string
//! or after a credential, cannot hide what comes before it. `--network`,
//! `--vector` and `--scenario` are screened in every subcommand, any `@` or
//! `?` included. A
//! value that starts with `-` is refused naming only its flag, for path flags
//! as for value flags, so a flag given without its value never prints the
//! argument it would have taken in its place.
//!
//! The credential file is reported as present and never named, so a credential
//! typed where its path belongs is not printed.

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

/// Check that `stderr` of a refused run holds none of the session lines,
/// which are printed only after every argument has been parsed.
fn assert_no_session_line(args: &[&str], stderr: &str) {
    for line in [
        "capture (network=",
        "mint (scenario=",
        "cas-fetch (network=",
    ] {
        assert!(
            !stderr.contains(line),
            "{args:?}: the session line is not printed: {stderr}"
        );
    }
}

/// Run `chain-capture` with `args`, expecting a refusal, and return its
/// stderr after checking that no session line was printed.
fn refused_stderr(args: &[&str]) -> String {
    let output = chain_capture(args);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success(), "{args:?}: {stderr}");
    assert!(output.stdout.is_empty(), "{args:?}: nothing on stdout");
    assert_no_session_line(args, &stderr);
    stderr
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

/// A `--fee` with its value left out is followed by `--bitcoind-auth=u:p`,
/// which is refused as its value because it starts with `-`. The refusal
/// names `--fee` only.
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

#[test]
fn an_esplora_url_with_userinfo_is_refused_before_the_session_line() {
    for args in [
        &[
            "capture",
            "--network",
            "regtest",
            "--esplora-url",
            "https://u:p@host.example/api",
        ][..],
        &[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--esplora-url",
            "https://u:p@host.example/api",
        ][..],
    ] {
        assert_refused_naming_only(args, "--esplora-url");
        let stderr = refused_stderr(args);
        assert!(
            stderr.contains("a userinfo component"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn an_esplora_url_with_a_query_is_refused_before_the_session_line() {
    let args = [
        "capture",
        "--network",
        "regtest",
        "--esplora-url",
        "https://host.example/api?token=s3cret",
    ];
    let stderr = refused_stderr(&args);
    assert!(stderr.contains("--esplora-url"), "{stderr}");
    assert!(stderr.contains("a query string"), "{stderr}");
    assert!(!stderr.contains("s3cret"), "{stderr}");
    assert!(!stderr.contains("host.example"), "{stderr}");
}

#[test]
fn a_bitcoind_url_with_userinfo_is_refused_before_the_session_line() {
    let args = [
        "mint",
        "--scenario",
        "clean",
        "--network",
        "regtest",
        "--bitcoind-url",
        "http://u:p@host.example:18443",
    ];
    assert_refused_naming_only(&args, "--bitcoind-url");
    let stderr = refused_stderr(&args);
    assert!(stderr.contains("a userinfo component"), "{stderr}");
}

/// A password holding `/` or `#` ends the URL's authority before its `@`, and
/// one holding `?` starts a query there; none of the three reaches stdout or
/// stderr, for any endpoint flag.
#[test]
fn an_endpoint_password_with_a_slash_hash_or_question_mark_is_never_printed() {
    for (prefix, flag, scheme_and_user, host_and_path, host) in [
        (
            &["capture", "--network", "regtest", "--esplora-url"][..],
            "--esplora-url",
            "https://user:",
            "@host.example/api",
            "host.example",
        ),
        (
            &[
                "mint",
                "--scenario",
                "clean",
                "--network",
                "regtest",
                "--esplora-url",
            ][..],
            "--esplora-url",
            "https://user:",
            "@host.example/api",
            "host.example",
        ),
        (
            &[
                "mint",
                "--scenario",
                "clean",
                "--network",
                "regtest",
                "--bitcoind-url",
            ][..],
            "--bitcoind-url",
            "http://rpc:",
            "@host.example:18443",
            "host.example",
        ),
        (
            &["cas-fetch", "--network", "signet", "--gateway"][..],
            "--gateway",
            "https://user:",
            "@ipfs.example",
            "ipfs.example",
        ),
    ] {
        for password in ["s3cr/et", "s3cr#et", "s3cr?et"] {
            let url = format!("{scheme_and_user}{password}{host_and_path}");
            let mut args = prefix.to_vec();
            args.push(&url);
            let stderr = refused_stderr(&args);
            assert!(stderr.contains(flag), "{args:?}: {stderr}");
            assert!(!stderr.contains("s3cr"), "{args:?}: {stderr}");
            assert!(!stderr.contains(host), "{args:?}: {stderr}");
        }
    }
}

/// The session lines name the network, the vector and the scenario, so a
/// credential in one of them, an `@` after a `/` included, is refused before
/// anything is printed, in every subcommand.
#[test]
fn a_network_vector_or_scenario_carrying_a_credential_is_never_printed() {
    const REGTEST: [&str; 3] = [
        "regtest/u:s3cret@host.example",
        "u:s3cret@host.example",
        "regtest?token=s3cret",
    ];
    const SIGNET: [&str; 3] = [
        "signet/u:s3cret@host.example",
        "u:s3cret@host.example",
        "signet?token=s3cret",
    ];
    for (prefix, suffix, flag, values) in [
        (&["capture", "--network"][..], &[][..], "--network", REGTEST),
        (
            &["capture", "--network", "regtest", "--vector"][..],
            &[][..],
            "--vector",
            REGTEST,
        ),
        (
            &["cas-import", "--network"][..],
            &[][..],
            "--network",
            REGTEST,
        ),
        (&["mint", "--scenario"][..], &[][..], "--scenario", REGTEST),
        (
            &["mint", "--scenario", "clean", "--network"][..],
            &[][..],
            "--network",
            REGTEST,
        ),
        (
            &["cas-fetch", "--network"][..],
            &["--gateway", "https://ipfs.example"][..],
            "--network",
            SIGNET,
        ),
    ] {
        for value in values {
            let mut args = prefix.to_vec();
            args.push(value);
            args.extend_from_slice(suffix);
            let stderr = refused_stderr(&args);
            assert!(stderr.contains(flag), "{args:?}: {stderr}");
            assert!(!stderr.contains("s3cret"), "{args:?}: {stderr}");
            assert!(!stderr.contains("host.example"), "{args:?}: {stderr}");
        }
    }
}

/// A value with no scheme and a `://` after its credential, in a query string
/// or a name, is screened whole: only a leading scheme is stripped, so the
/// `@` or `?` before that `://` is refused and the value reaches neither
/// stream, for every screened flag. Each command line is otherwise complete,
/// so a value the screens let through would be printed in the session line.
#[test]
fn a_value_with_a_later_scheme_separator_is_never_printed() {
    const USERINFO: &str = "u:s3cret@host.example/api?r=a://b";
    const QUERY: &str = "host.example/api?apikey=s3cret&cb=https://x";
    const NAME_QUERY: &str = "regtest?token=s3cret&r=a://b";
    let mint = |scenario: &'static str,
                network: &'static str,
                extra: &[&'static str]|
     -> Vec<&'static str> {
        let mut args = vec![
            "mint",
            "--scenario",
            scenario,
            "--network",
            network,
            "--key-file",
            "/nonexistent-k",
            "--state-file",
            "/nonexistent-s",
        ];
        args.extend_from_slice(extra);
        args
    };
    let mut rows: Vec<(Vec<&str>, &str, &str)> = vec![
        (
            mint("clean?token=s3cret&r=a://b", "regtest", &[]),
            "--scenario",
            "a query string",
        ),
        (
            mint("clean", NAME_QUERY, &[]),
            "--network",
            "a query string",
        ),
        (
            vec!["capture", "--network", NAME_QUERY],
            "--network",
            "a query string",
        ),
        (
            vec!["cas-import", "--network", NAME_QUERY, "--blocks", "/b"],
            "--network",
            "a query string",
        ),
        (
            vec![
                "cas-fetch",
                "--network",
                "signet?token=s3cret&r=a://b",
                "--gateway",
                "https://ipfs.example",
            ],
            "--network",
            "a query string",
        ),
    ];
    for (value, part) in [
        (NAME_QUERY, "a query string"),
        (USERINFO, "a userinfo component"),
    ] {
        rows.push((
            vec!["capture", "--network", "regtest", "--vector", value],
            "--vector",
            part,
        ));
    }
    for (value, part) in [
        (USERINFO, "a userinfo component"),
        (QUERY, "a query string"),
    ] {
        rows.push((
            vec!["capture", "--network", "regtest", "--esplora-url", value],
            "--esplora-url",
            part,
        ));
        rows.push((
            mint("clean", "regtest", &["--esplora-url", value]),
            "--esplora-url",
            part,
        ));
        rows.push((
            mint("clean", "regtest", &["--bitcoind-url", value]),
            "--bitcoind-url",
            part,
        ));
    }
    for (value, part) in [
        ("out?token=s3cret&r=a://b", "a query string"),
        ("u:s3cret@host.example/o?r=a://b", "a userinfo component"),
    ] {
        rows.push((
            vec![
                "cas-fetch",
                "--network",
                "signet",
                "--gateway",
                "https://ipfs.example",
                "--out",
                value,
            ],
            "--out",
            part,
        ));
    }
    for (args, flag, part) in rows {
        let stderr = refused_stderr(&args);
        assert!(
            stderr.contains(&format!("{flag} carries {part}")),
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("s3cret"), "{args:?}: {stderr}");
        assert!(!stderr.contains("host.example"), "{args:?}: {stderr}");
    }
}

/// An operator may type the node credential where the credential file's path
/// belongs, as `user:password` or as a bare password. The session line reports
/// only that a file supplies the credential, and the refusal to read it names
/// only the flag, so neither shape is printed.
#[test]
fn a_credential_typed_into_the_auth_file_flag_is_never_printed() {
    for value in ["rpcuser:hunter2", "hunter2bare-pw"] {
        assert!(
            !std::path::Path::new(value).exists(),
            "{value} must not exist in the working directory, or the binary reads it"
        );
        let args = [
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--key-file",
            "k.hex",
            "--state-file",
            "s.json",
            "--bitcoind-auth-file",
            value,
        ];
        let output = chain_capture(&args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}: {stderr}");
        assert!(
            stderr.contains("Error: --bitcoind-auth-file could not be read\n  Caused by: "),
            "{args:?}: the refusal names the flag and keeps the OS cause: {stderr}"
        );
        assert!(
            stderr.contains("bitcoind-auth=<set from file>"),
            "{args:?}: the session line reports the credential as present: {stderr}"
        );
        assert!(
            !stderr.contains("bitcoind-auth-file="),
            "{args:?}: {stderr}"
        );
        for echoed in ["rpcuser", "hunter2"] {
            assert!(
                !stdout.contains(echoed),
                "{args:?} echoed {echoed}: {stdout}"
            );
            assert!(
                !stderr.contains(echoed),
                "{args:?} echoed {echoed}: {stderr}"
            );
        }
    }
}

/// An operator may paste the minting key where `--key-file`'s path belongs.
/// The session line does not name the key file, and neither refusal does: no
/// file by that name (an I/O error, whose text holds no path), and a file by
/// that name that is not a key (named by the flag and a fixed reason). The
/// endpoint is a loopback URL the session never reaches: the key is loaded
/// first.
#[test]
fn a_key_typed_into_the_key_file_flag_is_never_printed() {
    const PASTED_KEY: &str = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";
    let dir =
        std::env::temp_dir().join(format!("chain-capture-key-as-path-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is creatable");
    let args = [
        "mint",
        "--scenario",
        "clean",
        "--network",
        "regtest",
        "--esplora-url",
        "http://127.0.0.1:9",
        "--key-file",
        PASTED_KEY,
        "--state-file",
        "s.json",
    ];
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_chain-capture"))
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("the chain-capture binary runs")
    };
    let absent = run();
    std::fs::write(dir.join(PASTED_KEY), "not a key").expect("the file is writable");
    let not_a_key = run();
    std::fs::remove_dir_all(&dir).expect("the scratch directory is removable");

    for (output, refusal) in [
        (
            absent,
            "Error: the minting session failed\n  Caused by: I/O error\n",
        ),
        (
            not_a_key,
            "Error: the minting session failed\n  Caused by: --key-file names an unusable \
             secret key file: expected 64 hex characters\n",
        ),
    ] {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("mint (scenario=clean,"), "{stderr}");
        assert!(!stderr.contains("key-file="), "{stderr}");
        assert!(stderr.contains(refusal), "{stderr}");
        for start in 0..=PASTED_KEY.len() - 16 {
            let window = &PASTED_KEY[start..start + 16];
            assert!(!stdout.contains(window), "{window}: {stdout}");
            assert!(!stderr.contains(window), "{window}: {stderr}");
        }
    }
}

/// A value flag given without its value is followed by a joined flag, which
/// would otherwise be taken as the value and printed in the session line.
#[test]
fn a_flag_missing_its_value_does_not_print_the_next_argument() {
    for (args, flag) in [
        (
            &["mint", "--network", "--bitcoind-auth=u:p"][..],
            "--network",
        ),
        (
            &["mint", "--scenario", "--bitcoind-auth=u:p"][..],
            "--scenario",
        ),
        (
            &[
                "capture",
                "--vector",
                "--esplora-url=https://u:p@host.example",
            ][..],
            "--vector",
        ),
        (
            &[
                "cas-fetch",
                "--network",
                "--gateway=https://user:secret@gw.example",
            ][..],
            "--network",
        ),
    ] {
        assert_refused_naming_only(args, flag);
        let stderr = refused_stderr(args);
        assert!(stderr.contains("starts with `-`"), "{args:?}: {stderr}");
    }
}

/// A path flag given without its value is followed by a joined flag, which
/// would otherwise be taken as the path and printed in the session line.
#[test]
fn a_path_flag_missing_its_value_does_not_print_the_next_argument() {
    for (args, flag) in [
        (
            &[
                "mint",
                "--scenario",
                "clean",
                "--network",
                "regtest",
                "--key-file",
                "--bitcoind-auth=u:p",
            ][..],
            "--key-file",
        ),
        (
            &[
                "capture",
                "--network",
                "regtest",
                "--out",
                "--esplora-url=https://u:p@host.example",
            ][..],
            "--out",
        ),
    ] {
        assert_refused_naming_only(args, flag);
        let stderr = refused_stderr(args);
        assert!(stderr.contains("starts with `-`"), "{args:?}: {stderr}");
    }
}

/// A single-dash argument longer than `-x` may be a habitually typed
/// `-p<password>`, so it is refused without being named.
#[test]
fn an_unknown_single_dash_token_is_not_named() {
    for args in [
        &["capture", "--network", "regtest", "-pS3cret"][..],
        &["-pS3cret", "capture"][..],
    ] {
        let stderr = refused_stderr(args);
        assert!(stderr.contains("not a flag name"), "{args:?}: {stderr}");
        assert!(!stderr.contains("S3cret"), "{args:?}: {stderr}");
    }
}
