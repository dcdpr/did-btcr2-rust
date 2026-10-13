//! The `did-btcr2` binary writes `--help` and `--version` to stdout, as clap
//! and the GNU tools do, and exits 0 with nothing on stderr. Both name the
//! binary, not the package that builds it.

use std::process::{Command, Output};

fn run(flag: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_did-btcr2"))
        .arg(flag)
        .output()
        .unwrap_or_else(|e| panic!("run did-btcr2 {flag}: {e}"))
}

fn assert_printed_to_stdout(flag: &str) {
    let out = run(flag);
    let header = format!("did-btcr2 v{}", env!("CARGO_PKG_VERSION"));
    assert!(
        out.status.success(),
        "{flag} must exit 0, got {:?}",
        out.status.code()
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).lines().next(),
        Some(&*header),
        "{flag}: first stdout line"
    );
    assert!(
        out.stderr.is_empty(),
        "{flag} must write nothing to stderr, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn version_is_printed_to_stdout() {
    assert_printed_to_stdout("--version");
    assert_printed_to_stdout("-V");
}

#[test]
fn help_is_printed_to_stdout() {
    assert_printed_to_stdout("--help");
    assert_printed_to_stdout("-h");
}
