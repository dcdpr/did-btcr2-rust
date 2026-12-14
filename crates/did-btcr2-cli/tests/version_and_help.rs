//! The `did-btcr2` binary writes `--help` and `--version` to stdout, as clap
//! and the GNU tools do, and exits 0 with nothing on stderr. Both name the
//! binary, not the package that builds it, and end in one newline, with no
//! blank line after the text.

use std::process::{Command, Output};

fn run(flag: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_did-btcr2"))
        .arg(flag)
        .output()
        .unwrap_or_else(|e| panic!("run did-btcr2 {flag}: {e}"))
}

fn header() -> String {
    format!("did-btcr2 v{}", env!("CARGO_PKG_VERSION"))
}

/// What `flag` printed to stdout, after checking it exited 0, wrote nothing
/// to stderr, started with the header line and ended in exactly one newline.
fn printed_to_stdout(flag: &str) -> String {
    let out = run(flag);
    assert!(
        out.status.success(),
        "{flag} must exit 0, got {:?}",
        out.status.code()
    );
    assert!(
        out.stderr.is_empty(),
        "{flag} must write nothing to stderr, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("stdout is UTF-8");
    assert_eq!(
        stdout.lines().next(),
        Some(&*header()),
        "{flag}: first stdout line"
    );
    assert!(
        stdout.ends_with('\n') && !stdout.ends_with("\n\n"),
        "{flag} must end in one newline: {stdout:?}"
    );
    stdout
}

#[test]
fn version_is_printed_to_stdout() {
    for flag in ["--version", "-V"] {
        assert_eq!(printed_to_stdout(flag), format!("{}\n", header()), "{flag}");
    }
}

#[test]
fn help_is_printed_to_stdout() {
    for flag in ["--help", "-h"] {
        let help = printed_to_stdout(flag);
        assert!(help.contains("\nCommands:\n"), "{flag}: {help}");
        assert!(help.contains("--ipfs-gateway <url>"), "{flag}: {help}");
    }
}
