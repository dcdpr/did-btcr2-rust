#![forbid(unsafe_code)]
//! `chain-capture` — developer utility that records beacon-address transactions
//! from a Bitcoin chain into local fixtures, and mints the scenarios those
//! fixtures describe.
//!
//! Four subcommands:
//!
//! - `capture` records the Esplora responses a resolve needs (per-address
//!   `/address/{a}/txs` bodies plus the chain tip) into
//!   `did-btcr2-rust/fixtures/chain/`, so the resolver's on-chain path can be
//!   replayed offline at test time.
//! - `mint` publishes a scenario — a DID with a chain of updates, or a
//!   deliberately conflicting pair of announcements — so there is real chain
//!   data to capture in the first place.
//! - `cas-import` copies the CAS objects the test-suite sets need (genesis
//!   documents, updates, CAS Announcements) from a directory of raw blocks into
//!   `did-btcr2-rust/fixtures/cas/`.
//! - `cas-fetch` fetches the same objects from an IPFS gateway the operator
//!   names. No gateway is built in.
//!
//! Every subcommand takes `--network` explicitly. Nothing here defaults to a
//! chain: the minted scenarios are re-minted on successively more durable
//! chains (regtest, then a public test chain), and each move regenerates the
//! fixtures, their txids, heights and block times. A defaulted network would be
//! a hardcoded chain hiding in an argument parser.
//!
//! All HTTP goes through `did_btcr2_client::UreqTransport`, which already
//! carries the User-Agent public Esplora endpoints require and a global
//! timeout. This crate holds no HTTP client of its own.

mod capture;
mod cas;
mod chain;
mod fixture;
mod mint;
mod pace;
mod record;
mod secret;
mod targets;
#[cfg(test)]
mod test_addresses;
// The client's loopback upstreams, shared with the client, CLI and binding tests.
#[cfg(test)]
#[path = "../../did-btcr2-client/tests/support/upstream.rs"]
mod upstream;
mod validate;

use crate::pace::{PacePolicy, PaceState, PacedTransport, SystemClock};
use crate::secret::Secret;
use crate::targets::CredentialPart;
use did_btcr2_client::{UreqTransport, ipfs_gateway_base_url};
use error_iter::ErrorIter as _;
use onlyargs::{CliError, traits::*};
use onlyerror::Error;
use std::cell::RefCell;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;

/// Subcommands. `capture` reads a chain into fixtures; `mint` writes a scenario
/// onto a chain. Each variant is one match arm in [`run`].
///
/// `Debug` is written by hand: it reports `bitcoind_auth`,
/// `bitcoind_auth_file` and `key_file` as `<set>` or `<unset>`, never their
/// values (see the impl).
enum Command {
    /// Record beacon-address transaction bodies and the chain tip into fixtures.
    Capture {
        /// Chain to capture from: `regtest`, `mutinynet`, `testnet4`, `signet`.
        network: String,
        /// Esplora base URL override (no trailing slash). Required for a chain
        /// with no public endpoint, such as a local regtest stack.
        esplora_url: Option<String>,
        /// Capture a single vector (e.g. `regtest/k1/qgph7nre`) instead of every
        /// drivable one.
        vector: Option<String>,
        /// A suite root holding `{network}/{k1|x1}/{id}/` sets that carry
        /// `signals.json`, such as a test-suite checkout outside this
        /// repository. Captures the one set `vector` names.
        suite_root: Option<PathBuf>,
        /// The output root that receives `{network}/{k1|x1}/{id}.json`; the
        /// repository's `fixtures/chain/` when absent.
        out: Option<PathBuf>,
    },
    /// Publish a scenario onto a chain, then record it.
    Mint {
        /// Which scenario to mint: `clean` (a multi-update chain ending in a
        /// deactivation) or `poisoned` (two conflicting announcements).
        scenario: String,
        /// Chain to mint on: `regtest`, `mutinynet`, `testnet4`, `signet`.
        network: String,
        /// Esplora base URL override (no trailing slash).
        esplora_url: Option<String>,
        /// bitcoind JSON-RPC endpoint. Required for a chain the tool must mine
        /// on (regtest); unused on a chain that mines itself.
        bitcoind_url: Option<String>,
        /// `user:password` for that endpoint's HTTP basic auth, given inline.
        ///
        /// Kept for a disposable local regtest, where the credential is a
        /// fixture. An argv value is readable by any user's `ps` for the life of
        /// the process and lands in shell history, so
        /// `bitcoind_auth_file` is the documented form.
        bitcoind_auth: Option<String>,
        /// A file holding `user:password` for that endpoint.
        bitcoind_auth_file: Option<PathBuf>,
        /// Secret key file (raw 32-byte lowercase hex) controlling the minted
        /// DIDs.
        key_file: PathBuf,
        /// Minting progress file, so an interrupted session resumes instead of
        /// re-announcing.
        state_file: PathBuf,
        /// Absolute fee in satoshis for each announcement transaction.
        fee: u64,
        /// Skip the broadcast confirm prompt.
        yes: bool,
    },
    /// Import the CAS objects the test-suite sets need from raw blocks.
    CasImport {
        /// The network whose sets are served: `regtest`, `mutinynet`,
        /// `testnet4`, `signet`.
        network: String,
        /// A flat directory of raw blocks, such as the regtest Kubo blockstore
        /// after `unzip -j`. Every regular file is hashed; names are not used.
        blocks: PathBuf,
        /// The output root that receives `{network}/{cid}`; the repository's
        /// `fixtures/cas/` when absent.
        out: Option<PathBuf>,
    },
    /// Fetch the CAS objects the test-suite sets need from an IPFS gateway.
    CasFetch {
        /// The network whose sets are served: `regtest`, `mutinynet`,
        /// `testnet4`, `signet`.
        network: String,
        /// The gateway base URL; each object is read from
        /// `{gateway}/ipfs/{cid}?format=raw`. Refused while parsing unless it
        /// passes the client's gateway URL rule: an absolute `http` or `https`
        /// URL with no userinfo, query or fragment, whose path does not end in
        /// `/ipfs`.
        gateway: String,
        /// The output root that receives `{network}/{cid}`; the repository's
        /// `fixtures/cas/` when absent.
        out: Option<PathBuf>,
    },
}

/// Whether a field is set, shown by `Debug` as `<set>` or `<unset>` in place
/// of a value it must not show.
struct Presence(bool);

impl std::fmt::Debug for Presence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0 { "<set>" } else { "<unset>" })
    }
}

/// Every field but three is shown as derived `Debug` would show it. The inline
/// node credential is a credential, and the credential file and the key file
/// are paths where an operator may type the secret itself, so those three are
/// reported by presence: a `{:?}` in a test, a log line or an `expect` never
/// prints them. Each arm destructures every field, so a new one needs a
/// decision here.
impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Capture {
                network,
                esplora_url,
                vector,
                suite_root,
                out,
            } => f
                .debug_struct("Capture")
                .field("network", network)
                .field("esplora_url", esplora_url)
                .field("vector", vector)
                .field("suite_root", suite_root)
                .field("out", out)
                .finish(),
            Self::Mint {
                scenario,
                network,
                esplora_url,
                bitcoind_url,
                bitcoind_auth,
                bitcoind_auth_file,
                key_file: _,
                state_file,
                fee,
                yes,
            } => f
                .debug_struct("Mint")
                .field("scenario", scenario)
                .field("network", network)
                .field("esplora_url", esplora_url)
                .field("bitcoind_url", bitcoind_url)
                .field("bitcoind_auth", &Presence(bitcoind_auth.is_some()))
                .field(
                    "bitcoind_auth_file",
                    &Presence(bitcoind_auth_file.is_some()),
                )
                .field("key_file", &Presence(true))
                .field("state_file", state_file)
                .field("fee", fee)
                .field("yes", yes)
                .finish(),
            Self::CasImport {
                network,
                blocks,
                out,
            } => f
                .debug_struct("CasImport")
                .field("network", network)
                .field("blocks", blocks)
                .field("out", out)
                .finish(),
            Self::CasFetch {
                network,
                gateway,
                out,
            } => f
                .debug_struct("CasFetch")
                .field("network", network)
                .field("gateway", gateway)
                .field("out", out)
                .finish(),
        }
    }
}

/// Parsed command-line arguments. Options are subcommand-scoped; there are no
/// global config flags.
#[derive(Debug)]
struct Args {
    command: Command,
}

/// Top-level error. Argument parsing, JSON (de)serialization, file I/O and every
/// facade call funnel through here to stderr plus a nonzero exit; operator input
/// never panics.
#[derive(Debug, Error)]
enum CaptureRunError {
    /// A refusal onlyargs reports: a flag with no value, a required argument
    /// or command that is missing, or a path flag's value it refuses.
    #[error("invalid command-line arguments")]
    Cli(#[from] CliError),

    /// The first positional argument is not one of the four subcommands. The
    /// token is not echoed.
    #[error("unknown command; expected `capture`, `mint`, `cas-import` or `cas-fetch`")]
    UnknownCommand,

    /// An unrecognized argument whose flag part (the text before its first
    /// `=`) is a plain flag name. Only that part is named: a value joined to
    /// it with `=` may be a credential.
    #[error("unknown argument `{flag}`")]
    UnknownFlag {
        /// The flag part of the argument, as typed.
        flag: String,
    },

    /// An unrecognized argument that is not a flag, or whose flag part is not
    /// a plain flag name. Not echoed: it may be a URL carrying a credential,
    /// or a single-dash token such as `-p<password>`.
    #[error("an unrecognized argument that is not a flag name; it is not echoed")]
    NotAFlag,

    /// An unrecognized argument that is not UTF-8. Not echoed.
    #[error("an unrecognized argument is not UTF-8; it is not echoed")]
    ArgumentNotUtf8,

    /// A flag's value is not UTF-8. It is refused unread and never echoed,
    /// since it may carry a credential.
    #[error("{flag} takes a UTF-8 value; the value given is not, and it is not echoed")]
    ValueNotUtf8 {
        /// The flag whose value was refused.
        flag: String,
    },

    /// A flag's value starts with `-`. No value of this tool does, so the flag
    /// was most likely given without its value and the next argument, which
    /// may be a joined `--flag=<credential>`, stands in its place. It is
    /// refused unread and never echoed. Path flags refuse such a value too: a
    /// file whose name starts with `-` is given as `./-name`.
    #[error(
        "{flag} takes a value; the argument after it starts with `-`, so it is not taken as one and is not echoed"
    )]
    ValueLooksLikeAFlag {
        /// The flag whose value was refused.
        flag: String,
    },

    /// A flag that may be given once was given twice: which value applies
    /// would be a guess.
    #[error("{flag} is given twice; pass it once")]
    GivenTwice {
        /// The repeated flag.
        flag: String,
    },

    /// `capture --suite-root` names no set: the suite root is read for the one
    /// set `--vector` names.
    #[error("--suite-root captures one set; pass --vector <network>/<k1|x1>/<id>")]
    SuiteRootWithoutVector,

    /// A text value the session report prints carries a credential (an
    /// endpoint URL, a `--network`, `--vector` or `--scenario` value, or a
    /// `cas-fetch --out` path). It is refused while parsing, before the report
    /// would print it; the value is not echoed. Only a scheme at the start of
    /// the value is skipped before it is screened, so a `://` later in it
    /// hides nothing.
    #[error(
        "{flag} carries {part}: the session report prints the value, so a credential in it would be published"
    )]
    CredentialInValue {
        /// The flag whose value was refused.
        flag: String,
        /// Which part carries the credential.
        part: CredentialPart,
    },

    /// A `--gateway` value the client's IPFS gateway URL rule refuses. The
    /// rule's reason is the source; neither quotes the URL.
    #[error("{flag} names a URL the IPFS gateway URL rule refuses")]
    GatewayRefused {
        /// The flag whose value was refused.
        flag: String,
        /// Why the rule refuses the URL.
        #[source]
        source: did_btcr2_client::GatewayUrlError,
    },

    /// A numeric flag's value is not a whole number. The value is not echoed.
    /// (A flag given without its value, followed by another argument, is
    /// refused before the number parse as [`CaptureRunError::ValueLooksLikeAFlag`].)
    #[error(
        "{flag} takes a whole number of satoshis; the value given is not one, and it is not echoed"
    )]
    InvalidNumber {
        /// The flag whose value was refused.
        flag: String,
        /// Why the value is not a number; the standard library's messages
        /// never quote the value.
        #[source]
        source: std::num::ParseIntError,
    },

    /// JSON (de)serialization error (fixture body or scenario state).
    #[error("JSON (de)serialization failed")]
    Json(#[from] serde_json::Error),

    /// I/O error (reading a key/state file, writing a fixture).
    #[error("I/O error")]
    Io(#[from] std::io::Error),

    /// An error from the `did-btcr2-client` facade (transport, funding,
    /// broadcast, or a core composition error).
    #[error("the operation failed")]
    Client(#[from] did_btcr2_client::Error),

    /// The capture session failed.
    #[error("the capture session failed")]
    Capture(#[from] capture::CaptureError),

    /// The minting session failed.
    #[error("the minting session failed")]
    Mint(#[from] mint::MintError),

    /// A CAS object import or fetch failed.
    #[error("the CAS object capture failed")]
    Cas(#[from] cas::CasError),

    /// The node credential was named twice, inline and in a file. Names the
    /// flags only: an operator may type the credential where the path belongs.
    #[error(
        "--bitcoind-auth and --bitcoind-auth-file both name a credential — pass one. Prefer the file: a value passed as an argument is readable in /proc/<pid>/cmdline by any user for the life of the process, lands in shell history, and appears in `ps`"
    )]
    AmbiguousBitcoindAuth,

    /// The credential file could not be read. Names the flag, never the path
    /// (an operator may type the credential where the path belongs) nor a byte
    /// of what the file holds.
    #[error("--bitcoind-auth-file could not be read")]
    CredentialFileUnreadable {
        /// Why it could not be read; an I/O error's text does not hold the path.
        #[source]
        source: std::io::Error,
    },

    /// The credential file held nothing usable. Names the flag, never the path.
    #[error("--bitcoind-auth-file names an empty file — it must hold `user:password`")]
    CredentialFileEmpty,
}

/// The help text, as a value rather than a side effect, so a test can assert
/// what it tells an operator about the two ways to supply a node credential.
const HELP_TEXT: &str = concat!(
    env!("CARGO_PKG_NAME"),
    " v",
    env!("CARGO_PKG_VERSION"),
    "\n",
    "Capture chain fixtures for did:btcr2 replay tests, and mint the\n",
    "scenarios those fixtures record.\n\n",
    "Usage:\n  chain-capture [flags] <command> [command args]\n",
    "\nNo flag takes a value that starts with `-`: give a file\n",
    "whose name starts with `-` as ./-name.\n",
    "\nFlags:\n",
    "  -h --help     Show this help message.\n",
    "  -V --version  Show the application version.\n",
    "\nCommands:\n",
    "  capture                      Record per-address transaction bodies and the\n",
    "                               chain tip into fixtures/chain/.\n",
    "    --network <net>             REQUIRED. regtest | mutinynet | testnet4 |\n",
    "                                signet. There is no default: every chain\n",
    "                                produces different txids, heights and block\n",
    "                                times, so the chain is never implied.\n",
    "    --esplora-url <url>         Esplora base URL (no trailing slash). Required\n",
    "                                for a chain with no public endpoint (regtest).\n",
    "                                A URL with an `@` or a query is refused.\n",
    "    --vector <id>               Capture one vector (e.g. regtest/k1/qgph7nre)\n",
    "                                instead of every drivable one.\n",
    "    --suite-root <dir>          Read the set named by --vector (required with\n",
    "                                this flag) from <dir>/<network>/<k1|x1>/<id>/,\n",
    "                                which must carry signals.json.\n",
    "    --out <dir>                 Write fixtures under <dir> instead of\n",
    "                                fixtures/chain/.\n",
    "\n",
    "  mint                         Publish a scenario onto a chain so there is real\n",
    "                               chain data to capture.\n",
    "    --scenario <name>           REQUIRED. clean | poisoned.\n",
    "    --network <net>             REQUIRED. Same values as capture; no default.\n",
    "    --esplora-url <url>         Esplora base URL (no trailing slash). A URL\n",
    "                                with an `@` or a query is refused.\n",
    "    --bitcoind-url <url>        bitcoind JSON-RPC endpoint. Required on a chain\n",
    "                                the tool must mine on (regtest). A URL with\n",
    "                                an `@` or a query is refused: the credential\n",
    "                                goes in --bitcoind-auth-file.\n",
    "    --bitcoind-auth-file <file> File holding `user:password` for that endpoint.\n",
    "                                PREFERRED over --bitcoind-auth.\n",
    "    --bitcoind-auth <user:pass> HTTP basic auth for that endpoint, inline. The\n",
    "                                value is readable by any user's `ps` for the\n",
    "                                life of the process and lands in shell history;\n",
    "                                use it only on a disposable local chain.\n",
    "    --key-file <file>           REQUIRED. Secret key controlling the minted\n",
    "                                DIDs (raw 32-byte lowercase hex).\n",
    "    --state-file <file>         REQUIRED. Minting progress, so an interrupted\n",
    "                                session resumes instead of re-announcing.\n",
    "    --fee <sats>                Absolute fee per announcement (default 1000).\n",
    "    --yes                       Skip the broadcast confirm prompt.\n",
    "\n",
    "  cas-import                   Import the CAS objects the test-suite sets need\n",
    "                               from a directory of raw blocks into\n",
    "                               fixtures/cas/<network>/<cid>.\n",
    "    --network <net>             REQUIRED. Same values as capture; no default.\n",
    "    --blocks <dir>              REQUIRED. A flat directory of raw blocks, such\n",
    "                                as the regtest Kubo blockstore after\n",
    "                                `unzip -j`. Every file is hashed; file names\n",
    "                                are not used.\n",
    "    --out <dir>                 Write objects under <dir> instead of\n",
    "                                fixtures/cas/.\n",
    "\n",
    "  cas-fetch                    Fetch the CAS objects the test-suite sets need\n",
    "                               from an IPFS gateway into\n",
    "                               fixtures/cas/<network>/<cid>.\n",
    "    --network <net>             REQUIRED. Same values as capture; no default.\n",
    "    --gateway <url>             REQUIRED. Gateway base URL; each object is read\n",
    "                                from <url>/ipfs/<cid>?format=raw.\n",
    "                                No gateway is built in. The URL must be\n",
    "                                absolute http or https, with no `@`, query\n",
    "                                or fragment, and a path not ending in\n",
    "                                /ipfs; any other is refused.\n",
    "    --out <dir>                 Write objects under <dir> instead of\n",
    "                                fixtures/cas/.\n",
);

/// The command line is parsed here rather than through `onlyargs::OnlyArgs`,
/// whose `parse` can only return `CliError`: this tool's own refusals (an
/// unrecognized argument or command, a flag given twice, a value that is not
/// UTF-8, carries a credential, breaks the gateway URL rule or is not a
/// number) are typed [`CaptureRunError`] variants, never laundered through a
/// `CliError` variant that would misdescribe them or echo the value.
/// onlyargs' value parsers and its `CliError` serve the rest.
impl Args {
    // onlyargs::impl_version!() expands to this with a trailing `;`, which Rust 1.99 reports as
    // semicolon_in_expressions_from_non_local_macros; use the macro again once onlyargs drops it.
    const VERSION: &'static str = concat!(
        env!("CARGO_PKG_NAME"),
        " v",
        env!("CARGO_PKG_VERSION"),
        "\n"
    );

    fn help() -> ! {
        println!("{HELP_TEXT}");
        std::process::exit(0);
    }

    /// Print the version on stderr and exit 0, as `onlyargs::OnlyArgs`'
    /// default does.
    fn version() -> ! {
        eprintln!("{}", Self::VERSION);
        std::process::exit(0);
    }

    fn parse(args: Vec<OsString>) -> Result<Self, CaptureRunError> {
        let mut positional_args = Vec::new();
        let mut args = args.into_iter();
        // Scan leading global flags until the first non-flag token (the
        // subcommand), which — with the rest of the iterator — is handed to the
        // per-subcommand parser below.
        #[allow(clippy::never_loop)]
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--help") | Some("-h") => Self::help(),
                Some("--version") | Some("-V") => Self::version(),
                // The subcommand and its arguments follow `--`.
                Some("--") => {
                    positional_args.extend(args);
                    break;
                }
                Some(s) if !s.starts_with('-') => {
                    positional_args.push(arg);
                    positional_args.extend(args);
                    break;
                }
                _ => return Err(unknown_argument(arg)),
            }
        }

        let mut sub_args = positional_args.into_iter();
        let Some(subcommand) = sub_args.next() else {
            return Err(CliError::MissingRequired(String::from(
                "A command is required ('capture', 'mint', 'cas-import' or 'cas-fetch')",
            ))
            .into());
        };

        let command = match subcommand.to_str() {
            Some("capture") => parse_capture(sub_args)?,
            Some("mint") => parse_mint(sub_args)?,
            Some("cas-import") => parse_cas_import(sub_args)?,
            Some("cas-fetch") => parse_cas_fetch(sub_args)?,
            _ => return Err(CaptureRunError::UnknownCommand),
        };

        Ok(Self { command })
    }
}

/// An unrecognized argument, refused without echoing a value.
///
/// A flag is named by its flag part only, the text before the first `=`, so a
/// joined `--flag=<value>` never prints the value, which may be a credential
/// (`--bitcoind-auth=user:password`, `--gateway=https://user:secret@…`). The
/// flag part is named only when it is a plain flag name ([`is_plain_flag_name`]:
/// `-x`, or two dashes then ASCII letters, digits and dashes, starting with a
/// letter or digit); any other token, a stray URL included, is
/// [`CaptureRunError::NotAFlag`], and one that is not UTF-8 is
/// [`CaptureRunError::ArgumentNotUtf8`]. A single-dash token longer than `-x`
/// may be a habitually typed credential such as `-pS3cret`, so it is not named;
/// this tool's only single-dash flags are `-h` and `-V`.
fn unknown_argument(arg: OsString) -> CaptureRunError {
    let Some(text) = arg.to_str() else {
        return CaptureRunError::ArgumentNotUtf8;
    };
    if !text.starts_with('-') {
        return CaptureRunError::NotAFlag;
    }
    let flag = text.split_once('=').map_or(text, |(flag, _)| flag);
    if is_plain_flag_name(flag) {
        CaptureRunError::UnknownFlag {
            flag: flag.to_string(),
        }
    } else {
        CaptureRunError::NotAFlag
    }
}

/// `-x`, `--name` or `--two-words`: one dash and exactly one ASCII letter or
/// digit, or two dashes, then an ASCII letter or digit, then ASCII letters,
/// digits and dashes. A single-dash token longer than that (`-pS3cret`) is not
/// a plain flag name.
fn is_plain_flag_name(flag: &str) -> bool {
    if let Some(name) = flag.strip_prefix("--") {
        let mut chars = name.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
    } else if let Some(name) = flag.strip_prefix('-') {
        let mut chars = name.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) && chars.next().is_none()
    } else {
        false
    }
}

/// The value after `flag`, as UTF-8 text, checked in this order:
///
/// - a missing value is `CliError::MissingValue`;
/// - a value that is not UTF-8 is [`CaptureRunError::ValueNotUtf8`], refused
///   unread and never echoed, since it may carry a credential (onlyargs' own
///   string parser would quote it);
/// - a value that starts with `-` is [`CaptureRunError::ValueLooksLikeAFlag`]
///   ([`refuse_dash_led`]): the flag was most likely given without its value,
///   and the next argument, which may be a joined `--flag=<credential>`, would
///   otherwise be taken as the value and printed by [`describe`], which names
///   most values.
fn screened_value(flag: &str, value: Option<OsString>) -> Result<String, CaptureRunError> {
    let text = value
        .ok_or_else(|| CliError::MissingValue(flag.to_string()))?
        .into_string()
        .map_err(|_| CaptureRunError::ValueNotUtf8 {
            flag: flag.to_string(),
        })?;
    refuse_dash_led(flag, text.as_ref())?;
    Ok(text)
}

/// Refuse a flag's value that starts with `-`, as
/// [`CaptureRunError::ValueLooksLikeAFlag`], naming only the flag. Read on the
/// raw bytes, so a value that is not UTF-8 is covered too.
fn refuse_dash_led(flag: &str, value: &std::ffi::OsStr) -> Result<(), CaptureRunError> {
    if value.as_encoded_bytes().first() == Some(&b'-') {
        return Err(CaptureRunError::ValueLooksLikeAFlag {
            flag: flag.to_string(),
        });
    }
    Ok(())
}

/// A path flag's value. A missing value is `CliError::MissingValue`; a value
/// that starts with `-` is refused by [`refuse_dash_led`], since the flag was
/// most likely given without its value and [`describe`] prints most paths. A
/// file whose name starts with `-` is given as `./-name`.
///
/// No credential screen runs on a path. A file name may hold `@` or `?`, and a
/// secret typed where a path belongs has no shape a screen could tell from a
/// file name (a bare password, a hex key beside a file named in hex). The two
/// flags that name a secret's file, `--bitcoind-auth-file` and `--key-file`,
/// are therefore never printed instead. `cas-fetch --out` alone also passes
/// the value screen ([`parse_cas_fetch`]): it has refused a userinfo or a
/// query since `cas-fetch` screened every value it read, an output root needs
/// neither, and dropping the refusal would loosen what the flag accepts. The
/// other output and input paths keep the dash-led screen only.
fn screened_path(flag: &str, value: Option<OsString>) -> Result<PathBuf, CaptureRunError> {
    if let Some(text) = &value {
        refuse_dash_led(flag, text)?;
    }
    Ok(value.parse_path(flag)?)
}

/// The `--network` value is required on every subcommand, with no default.
///
/// The minted scenarios move from a local regtest chain to successively more
/// durable public chains, and each move regenerates every fixture — txids,
/// heights, block times and address HRPs all change. A defaulted network would
/// silently pin one chain into the tool.
fn require_network(network: Option<String>) -> Result<String, CliError> {
    network.ok_or_else(|| {
        CliError::MissingRequired(String::from(
            "--network is required (regtest | mutinynet | testnet4 | signet)",
        ))
    })
}

/// Parse the `capture` subcommand.
///
/// `run` prints [`describe`] right after parsing, so each text value is
/// screened for a credential while parsing, naming the flag and the part,
/// never the value: `--esplora-url` through [`screened_endpoint`] (any `@`,
/// or a query string), `--network` and `--vector` through
/// [`screened_name`]. The path values `--suite-root` and `--out` get the
/// dash-led screen only ([`screened_path`]).
fn parse_capture(mut sub_args: impl Iterator<Item = OsString>) -> Result<Command, CaptureRunError> {
    let mut network: Option<String> = None;
    let mut esplora_url: Option<String> = None;
    let mut vector: Option<String> = None;
    let mut suite_root: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    while let Some(arg) = sub_args.next() {
        match arg.to_str() {
            Some(p @ "--network") => network = Some(screened_name(p, sub_args.next())?),
            Some(p @ "--esplora-url") => {
                esplora_url = Some(screened_endpoint(p, sub_args.next())?);
            }
            Some(p @ "--vector") => vector = Some(screened_name(p, sub_args.next())?),
            Some(p @ "--suite-root") => set_once(&mut suite_root, p, sub_args.next())?,
            Some(p @ "--out") => set_once(&mut out, p, sub_args.next())?,
            // `chain-capture capture --help` is what an operator reaches for; the
            // global scan above only sees a leading `--help`, so each subcommand
            // answers it too rather than reporting an unknown argument.
            Some("--help") | Some("-h") => Args::help(),
            _ => return Err(unknown_argument(arg)),
        }
    }
    let network = require_network(network)?;
    if suite_root.is_some() && vector.is_none() {
        return Err(CaptureRunError::SuiteRootWithoutVector);
    }
    Ok(Command::Capture {
        network,
        esplora_url,
        vector,
        suite_root,
        out,
    })
}

/// Set a path flag that may be given only once, its value read through
/// [`screened_path`].
///
/// A second `--suite-root` or `--out` is refused rather than letting the last
/// one win: the two name where a capture reads and writes, and an operator who
/// passed two should learn which would have been used.
fn set_once(
    slot: &mut Option<PathBuf>,
    flag: &str,
    value: Option<OsString>,
) -> Result<(), CaptureRunError> {
    let path = screened_path(flag, value)?;
    store_once(slot, flag, path)
}

/// Store a flag's value, refusing a second one as
/// [`CaptureRunError::GivenTwice`].
fn store_once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), CaptureRunError> {
    if slot.is_some() {
        return Err(CaptureRunError::GivenTwice {
            flag: flag.to_string(),
        });
    }
    *slot = Some(value);
    Ok(())
}

/// Parse the `cas-import` subcommand.
///
/// A repeated flag is refused, `--network` included: the last one winning
/// would capture another network's objects without a word. `--network` is
/// read through [`screened_name`]; the paths `--blocks` and `--out` get the
/// dash-led screen only ([`screened_path`]).
fn parse_cas_import(
    mut sub_args: impl Iterator<Item = OsString>,
) -> Result<Command, CaptureRunError> {
    let mut network: Option<String> = None;
    let mut blocks: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    while let Some(arg) = sub_args.next() {
        match arg.to_str() {
            Some(p @ "--network") => {
                store_once(&mut network, p, screened_name(p, sub_args.next())?)?;
            }
            Some(p @ "--blocks") => set_once(&mut blocks, p, sub_args.next())?,
            Some(p @ "--out") => set_once(&mut out, p, sub_args.next())?,
            Some("--help") | Some("-h") => Args::help(),
            _ => return Err(unknown_argument(arg)),
        }
    }
    let network = require_network(network)?;
    let blocks = blocks.ok_or_else(|| CliError::MissingRequired(String::from("--blocks <dir>")))?;
    Ok(Command::CasImport {
        network,
        blocks,
        out,
    })
}

/// Run `screen` on a text value the session report prints and refuse a
/// credential it finds, naming the flag and the part, never the value. The
/// screens are [`targets::reject_credential_in_value`],
/// [`targets::reject_credential_in_endpoint`] and
/// [`targets::reject_credential_in_name`]; each fails only with the
/// [`CredentialPart`] it found, so every failure is a refusal.
fn refuse_credential(
    flag: &str,
    value: &str,
    screen: fn(&str) -> Result<(), CredentialPart>,
) -> Result<(), CaptureRunError> {
    screen(value).map_err(|part| CaptureRunError::CredentialInValue {
        flag: flag.to_string(),
        part,
    })
}

/// A name value the session report prints (`--network`, `--vector`,
/// `--scenario`): a [`screened_value`] refused for a credential, including any
/// `@` ([`targets::reject_credential_in_name`]), naming the flag and the part,
/// never the value.
fn screened_name(flag: &str, value: Option<OsString>) -> Result<String, CaptureRunError> {
    let text = screened_value(flag, value)?;
    refuse_credential(flag, &text, targets::reject_credential_in_name)?;
    Ok(text)
}

/// An endpoint URL the session report prints: a [`screened_value`] refused
/// for any `@` as well as a userinfo or a query
/// ([`targets::reject_credential_in_endpoint`]), naming the flag and the
/// part, never the value.
fn screened_endpoint(flag: &str, value: Option<OsString>) -> Result<String, CaptureRunError> {
    let text = screened_value(flag, value)?;
    refuse_credential(flag, &text, targets::reject_credential_in_endpoint)?;
    Ok(text)
}

/// A `cas-fetch` gateway: a [`screened_endpoint`] value, returned as given
/// once it also passes the client's IPFS gateway URL rule.
///
/// The fetch applies the same rule, but `run` prints the gateway in its
/// session report first, so a URL the rule refuses would be printed and then
/// refused. The refusal names the flag, with the rule's reason as its source,
/// which never holds the URL. The credential screen runs first, so any `@`,
/// or a query string, is refused with its own wording.
fn screened_gateway(flag: &str, value: Option<OsString>) -> Result<String, CaptureRunError> {
    let text = screened_endpoint(flag, value)?;
    ipfs_gateway_base_url(&text).map_err(|source| CaptureRunError::GatewayRefused {
        flag: flag.to_string(),
        source,
    })?;
    Ok(text)
}

/// Parse the `cas-fetch` subcommand.
///
/// Every value is checked for a credential as soon as it is read: `run`
/// prints [`describe`] right after parsing, and that line names the network,
/// the gateway and the output root, so a check any later would print the
/// credential first (an unknown network is also named in its refusal).
/// `--network` is refused for any `@` ([`screened_name`]), and `--out` gets
/// the value screen ([`targets::reject_credential_in_value`]: a userinfo or a
/// query), so an output path may hold an `@`. A refusal names the flag and
/// the part, never the value. For the same reason
/// the `--gateway` value must also pass the client's IPFS gateway URL rule
/// ([`ipfs_gateway_base_url`]) while it is parsed; a refusal names the flag,
/// with the rule's reason as its source, never the value. A `--network` or
/// `--gateway` value that is not UTF-8 is refused without being echoed, and an
/// `--out` path is screened as the report prints it. An argument this parser
/// does not recognize is named by its flag part only ([`unknown_argument`]),
/// so a joined `--gateway=…` or a stray URL is never echoed. A repeated flag
/// is refused, as for `cas-import`.
fn parse_cas_fetch(
    mut sub_args: impl Iterator<Item = OsString>,
) -> Result<Command, CaptureRunError> {
    let mut network: Option<String> = None;
    let mut gateway: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    while let Some(arg) = sub_args.next() {
        match arg.to_str() {
            Some(p @ "--network") => {
                store_once(&mut network, p, screened_name(p, sub_args.next())?)?;
            }
            Some(p @ "--gateway") => {
                store_once(&mut gateway, p, screened_gateway(p, sub_args.next())?)?;
            }
            Some(p @ "--out") => {
                let path = screened_path(p, sub_args.next())?;
                refuse_credential(
                    p,
                    &path.to_string_lossy(),
                    targets::reject_credential_in_value,
                )?;
                store_once(&mut out, p, path)?;
            }
            Some("--help") | Some("-h") => Args::help(),
            _ => return Err(unknown_argument(arg)),
        }
    }
    let network = require_network(network)?;
    let gateway =
        gateway.ok_or_else(|| CliError::MissingRequired(String::from("--gateway <url>")))?;
    Ok(Command::CasFetch {
        network,
        gateway,
        out,
    })
}

/// The absolute fee, in satoshis, used for an announcement when `--fee` is
/// absent. Matches the CLI's own default for the small single-input announce tx.
const DEFAULT_FEE_SATS: u64 = 1_000;

/// The `--fee` value: a whole number of satoshis.
///
/// Read through [`screened_value`] and the standard library's integer parser,
/// not onlyargs' integer parser, whose refusal quotes the value. `--fee` given
/// without its value, followed by another argument such as a joined
/// `--bitcoind-auth=user:password`, is refused by [`screened_value`] before
/// the number parse; a value that is not a number is not echoed either.
fn fee_value(flag: &str, value: Option<OsString>) -> Result<u64, CaptureRunError> {
    screened_value(flag, value)?
        .parse::<u64>()
        .map_err(|source| CaptureRunError::InvalidNumber {
            flag: flag.to_string(),
            source,
        })
}

/// Parse the `mint` subcommand.
///
/// `run` prints [`describe`] right after parsing, so each text value is
/// screened for a credential while parsing, naming the flag and the part,
/// never the value: `--esplora-url` and `--bitcoind-url` through
/// [`screened_endpoint`] (any `@`, or a query string), `--scenario` and
/// `--network` through [`screened_name`]. The paths `--key-file` and
/// `--state-file` get the dash-led screen only ([`screened_path`]), and
/// [`describe`] does not print `--key-file`, where the minting key itself may
/// be typed. `--bitcoind-url` needs no userinfo: the node credential comes
/// from `--bitcoind-auth-file` or `--bitcoind-auth`.
fn parse_mint(mut sub_args: impl Iterator<Item = OsString>) -> Result<Command, CaptureRunError> {
    let mut scenario: Option<String> = None;
    let mut network: Option<String> = None;
    let mut esplora_url: Option<String> = None;
    let mut bitcoind_url: Option<String> = None;
    let mut bitcoind_auth: Option<String> = None;
    let mut bitcoind_auth_file: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut fee = DEFAULT_FEE_SATS;
    let mut yes = false;
    while let Some(arg) = sub_args.next() {
        match arg.to_str() {
            Some(p @ "--scenario") => scenario = Some(screened_name(p, sub_args.next())?),
            Some(p @ "--network") => network = Some(screened_name(p, sub_args.next())?),
            Some(p @ "--esplora-url") => {
                esplora_url = Some(screened_endpoint(p, sub_args.next())?);
            }
            Some(p @ "--bitcoind-url") => {
                bitcoind_url = Some(screened_endpoint(p, sub_args.next())?);
            }
            Some(p @ "--bitcoind-auth") => {
                bitcoind_auth = Some(screened_value(p, sub_args.next())?);
            }
            Some(p @ "--bitcoind-auth-file") => {
                bitcoind_auth_file = Some(screened_path(p, sub_args.next())?);
            }
            Some(p @ "--key-file") => key_file = Some(screened_path(p, sub_args.next())?),
            Some(p @ "--state-file") => state_file = Some(screened_path(p, sub_args.next())?),
            Some(p @ "--fee") => fee = fee_value(p, sub_args.next())?,
            Some("--yes") => yes = true,
            Some("--help") | Some("-h") => Args::help(),
            _ => return Err(unknown_argument(arg)),
        }
    }
    Ok(Command::Mint {
        scenario: scenario.ok_or_else(|| {
            CliError::MissingRequired(String::from("--scenario (clean | poisoned)"))
        })?,
        network: require_network(network)?,
        esplora_url,
        bitcoind_url,
        bitcoind_auth,
        bitcoind_auth_file,
        key_file: key_file
            .ok_or_else(|| CliError::MissingRequired(String::from("--key-file <path>")))?,
        state_file: state_file
            .ok_or_else(|| CliError::MissingRequired(String::from("--state-file <path>")))?,
        fee,
        yes,
    })
}

/// Describe a parsed command back to the operator at session start, so a long
/// session says out loud which chain, endpoint and files it is about to use.
///
/// `--bitcoind-auth` is reported as present/absent and NEVER echoed: the
/// credential belongs in an `Authorization` header, not in this tool's output or
/// in anything it persists. `--bitcoind-auth-file` is reported as present, not
/// named, since an operator may type the credential where its path belongs;
/// `--key-file` is not named either, for the same reason (the minting key
/// pasted in place of its path), and being required it has no presence to
/// report.
fn describe(command: &Command) -> String {
    match command {
        Command::Capture {
            network,
            esplora_url,
            vector,
            suite_root,
            out,
        } => format!(
            "capture (network={network}, esplora-url={}, vector={}, suite-root={}, out={})",
            esplora_url.as_deref().unwrap_or("<default>"),
            vector.as_deref().unwrap_or("<all>"),
            suite_root
                .as_ref()
                .map_or_else(|| "<test-suite>".to_string(), |p| p.display().to_string()),
            out.as_ref().map_or_else(
                || "<fixtures/chain>".to_string(),
                |p| p.display().to_string()
            ),
        ),
        Command::Mint {
            scenario,
            network,
            esplora_url,
            bitcoind_url,
            bitcoind_auth,
            bitcoind_auth_file,
            key_file: _,
            state_file,
            fee,
            yes,
        } => format!(
            "mint (scenario={scenario}, network={network}, esplora-url={}, \
             bitcoind-url={}, bitcoind-auth={}, state-file={}, fee={fee}, \
             yes={yes})",
            esplora_url.as_deref().unwrap_or("<default>"),
            bitcoind_url.as_deref().unwrap_or("<unset>"),
            // Presence only, from EITHER source, and never the value. The file
            // is not named either: an operator may type the credential where
            // the path belongs.
            match (bitcoind_auth.is_some(), bitcoind_auth_file.is_some()) {
                (true, _) => "<set on the command line>",
                (false, true) => "<set from file>",
                (false, false) => "<unset>",
            },
            state_file.display(),
        ),
        Command::CasImport {
            network,
            blocks,
            out,
        } => format!(
            "cas-import (network={network}, blocks={}, out={})",
            blocks.display(),
            out.as_ref()
                .map_or_else(|| "<fixtures/cas>".to_string(), |p| p.display().to_string()),
        ),
        // Every value was checked for a credential while it was parsed, and the
        // gateway passed the client's gateway URL rule.
        Command::CasFetch {
            network,
            gateway,
            out,
        } => format!(
            "cas-fetch (network={network}, gateway={gateway}, out={})",
            out.as_ref()
                .map_or_else(|| "<fixtures/cas>".to_string(), |p| p.display().to_string()),
        ),
    }
}

/// Resolve the node credential from whichever source named it.
///
/// The file form is preferred and documented as such: a value passed as
/// `--bitcoind-auth` sits in `/proc/<pid>/cmdline` — world-readable — for the
/// life of the process, lands in shell history, and appears in any `ps` an
/// unrelated user runs. Everything downstream of this point already takes care:
/// the RPC client's `Debug` is redacted by hand, no error variant carries the
/// header, and the session summary reports presence rather than the value. The
/// argument was the weakest link in that chain.
///
/// Naming both is refused rather than silently resolved one way: an operator who
/// passed two credentials should be told which one would have been used.
///
/// Both sources come back as a [`Secret`], which holds the value as bytes it
/// overwrites when it is dropped. The file is read as BYTES for the same reason:
/// `read_to_string` would put the whole credential file into a `String` that is
/// freed intact, which is precisely the leak the minting key's loader goes out of
/// its way to avoid one file over. Two secrets in one crate, one rule.
fn resolve_bitcoind_auth(
    inline: Option<String>,
    file: Option<PathBuf>,
) -> Result<Option<Secret>, CaptureRunError> {
    let Some(path) = file else {
        return Ok(inline.as_deref().map(Secret::from_exposed));
    };
    if inline.is_some() {
        return Err(CaptureRunError::AmbiguousBitcoindAuth);
    }
    // Neither the path nor a byte of the contents is reported: an operator may
    // type the credential where the path belongs.
    let secret = Secret::from_file(&path)
        .map_err(|source| CaptureRunError::CredentialFileUnreadable { source })?;
    if secret.is_empty() {
        return Err(CaptureRunError::CredentialFileEmpty);
    }
    Ok(Some(secret))
}

fn run() -> Result<(), CaptureRunError> {
    let args = Args::parse(std::env::args_os().skip(1).collect())?;
    // The session's own report goes to stderr, so a shell pipeline reading stdout
    // is unaffected by it. The bitcoind credential is reported as present or
    // absent and never echoed.
    eprintln!("{}", describe(&args.command));

    match args.command {
        Command::Capture {
            network,
            esplora_url,
            vector,
            suite_root,
            out,
        } => Ok(capture::run(
            &network,
            esplora_url,
            vector,
            suite_root,
            out,
        )?),
        Command::Mint {
            scenario,
            network,
            esplora_url,
            bitcoind_url,
            bitcoind_auth,
            bitcoind_auth_file,
            key_file,
            state_file,
            fee,
            yes,
        } => Ok(mint::run(
            &scenario,
            &network,
            esplora_url,
            bitcoind_url,
            resolve_bitcoind_auth(bitcoind_auth, bitcoind_auth_file)?,
            &key_file,
            &state_file,
            fee,
            yes,
        )?),
        Command::CasImport {
            network,
            blocks,
            out,
        } => {
            cas::import_blocks(
                &targets::test_suite_root(),
                &network,
                &blocks,
                &out.unwrap_or_else(cas::cas_root),
            )?;
            Ok(())
        }
        Command::CasFetch {
            network,
            gateway,
            out,
        } => {
            // Paced as capture paces a hosted indexer: a public gateway
            // rate-limits a burst of requests. The content transport bounds
            // each request by phase, as the client's gateways do.
            let transport = PacedTransport::sharing(
                UreqTransport::new().for_content(),
                SystemClock,
                PacePolicy::public_indexer(),
                Rc::new(RefCell::new(PaceState::default())),
            );
            cas::fetch_objects(
                &targets::test_suite_root(),
                &network,
                &gateway,
                transport,
                &out.unwrap_or_else(cas::cas_root),
            )?;
            Ok(())
        }
    }
}

/// An error as `main` prints it: `Error: {error}`, then one `  Caused by:`
/// line per source.
fn render(error: &CaptureRunError) -> String {
    let mut out = format!("Error: {error}\n");
    for source in error.sources().skip(1) {
        out.push_str(&format!("  Caused by: {source}\n"));
    }
    out
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprint!("{}", render(&error));
            ExitCode::FAILURE
        }
    }
}

/// Check one error message against the rules every error in this crate
/// follows: one line, not sentence case, no trailing period, equal to the
/// literal the test wrote out by hand. A variant without an explicit message
/// would print its doc comment, which breaks the first or the last rule.
#[cfg(test)]
fn assert_plain_line(message: &str, expected: &str) {
    assert_eq!(message, expected);
    assert_plain(message);
}

/// The rules of [`assert_plain_line`] without the literal, for a message whose
/// full text a test deliberately does not repeat.
#[cfg(test)]
fn assert_plain(message: &str) {
    assert!(!message.contains('\n'), "more than one line: {message}");
    let mut c = message.chars();
    assert!(
        !matches!((c.next(), c.next()), (Some(a), Some(b)) if a.is_uppercase() && b.is_lowercase()),
        "sentence case: {message}"
    );
    assert!(!message.ends_with('.'), "trailing period: {message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    /// The variants of the top-level `enum {name}` in `src`, each paired with
    /// whether an `#[error` attribute precedes it.
    ///
    /// Reads rustfmt's layout, which CI enforces: a variant and its attributes
    /// are indented by exactly four spaces (fields, message continuations and
    /// doc comments are not variant lines), and the enum ends at a line that is
    /// only `}`.
    fn error_variants(src: &str, name: &str) -> Vec<(String, bool)> {
        let header = format!("enum {name} {{\n");
        let start = src
            .find(&header)
            .unwrap_or_else(|| panic!("no `enum {name}` in the scanned source"))
            + header.len();
        let mut variants = Vec::new();
        let mut has_message = false;
        for line in src[start..].lines().take_while(|line| *line != "}") {
            let Some(item) = line.strip_prefix("    ").filter(|i| !i.starts_with(' ')) else {
                continue;
            };
            if item.starts_with("#[error") {
                has_message = true;
            } else if item.starts_with(|c: char| c.is_ascii_uppercase()) {
                let variant = item
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or(item);
                variants.push((variant.to_string(), has_message));
                has_message = false;
            }
        }
        assert!(!variants.is_empty(), "`enum {name}` has no variants");
        variants
    }

    /// A variant with no `#[error]` prints its doc comment, so a maintainer
    /// note edited there would become user-facing output. The message tests
    /// only check the variants they hold a sample for; this scan of the
    /// source checks every variant, sampled or not.
    #[test]
    fn every_error_variant_has_an_explicit_message() {
        let enums = [
            (include_str!("main.rs"), "CaptureRunError", 21),
            (include_str!("capture.rs"), "CaptureError", 15),
            (include_str!("cas.rs"), "CasError", 20),
            (include_str!("chain.rs"), "ChainError", 10),
            (include_str!("fixture.rs"), "FixtureError", 3),
            (include_str!("mint.rs"), "MintError", 28),
            (include_str!("targets.rs"), "TargetError", 14),
            (include_str!("validate.rs"), "ValidateError", 9),
        ];
        for (src, name, count) in enums {
            let variants = error_variants(src, name);
            let missing: Vec<&str> = variants
                .iter()
                .filter(|(_, has_message)| !has_message)
                .map(|(variant, _)| variant.as_str())
                .collect();
            assert!(
                missing.is_empty(),
                "{name} variants with no #[error]: {missing:?}"
            );
            assert_eq!(variants.len(), count, "{name}: {variants:?}");
        }
    }

    /// Every session error prints a one-line message of its own. The `match` in
    /// `variant_name` forces an arm for a new variant, not a sample; the count
    /// below is raised by hand with each new sample, and
    /// `every_error_variant_has_an_explicit_message` catches a variant with no
    /// `#[error]` whether or not it has a sample here.
    #[test]
    fn every_capture_run_error_message_is_one_plain_line() {
        fn variant_name(e: &CaptureRunError) -> &'static str {
            match e {
                CaptureRunError::Cli(_) => "Cli",
                CaptureRunError::UnknownCommand => "UnknownCommand",
                CaptureRunError::UnknownFlag { .. } => "UnknownFlag",
                CaptureRunError::NotAFlag => "NotAFlag",
                CaptureRunError::ArgumentNotUtf8 => "ArgumentNotUtf8",
                CaptureRunError::ValueNotUtf8 { .. } => "ValueNotUtf8",
                CaptureRunError::ValueLooksLikeAFlag { .. } => "ValueLooksLikeAFlag",
                CaptureRunError::GivenTwice { .. } => "GivenTwice",
                CaptureRunError::SuiteRootWithoutVector => "SuiteRootWithoutVector",
                CaptureRunError::CredentialInValue { .. } => "CredentialInValue",
                CaptureRunError::GatewayRefused { .. } => "GatewayRefused",
                CaptureRunError::InvalidNumber { .. } => "InvalidNumber",
                CaptureRunError::Json(_) => "Json",
                CaptureRunError::Io(_) => "Io",
                CaptureRunError::Client(_) => "Client",
                CaptureRunError::Capture(_) => "Capture",
                CaptureRunError::Mint(_) => "Mint",
                CaptureRunError::Cas(_) => "Cas",
                CaptureRunError::AmbiguousBitcoindAuth => "AmbiguousBitcoindAuth",
                CaptureRunError::CredentialFileUnreadable { .. } => "CredentialFileUnreadable",
                CaptureRunError::CredentialFileEmpty => "CredentialFileEmpty",
            }
        }

        let samples: Vec<(CaptureRunError, &str)> = vec![
            (
                CaptureRunError::Cli(CliError::MissingRequired("--network".to_string())),
                "invalid command-line arguments",
            ),
            (
                CaptureRunError::UnknownCommand,
                "unknown command; expected `capture`, `mint`, `cas-import` or `cas-fetch`",
            ),
            (
                CaptureRunError::UnknownFlag {
                    flag: "--bogus".to_string(),
                },
                "unknown argument `--bogus`",
            ),
            (
                CaptureRunError::NotAFlag,
                "an unrecognized argument that is not a flag name; it is not echoed",
            ),
            (
                CaptureRunError::ArgumentNotUtf8,
                "an unrecognized argument is not UTF-8; it is not echoed",
            ),
            (
                CaptureRunError::ValueNotUtf8 {
                    flag: "--network".to_string(),
                },
                "--network takes a UTF-8 value; the value given is not, and it is not echoed",
            ),
            (
                CaptureRunError::ValueLooksLikeAFlag {
                    flag: "--network".to_string(),
                },
                "--network takes a value; the argument after it starts with `-`, so it is not \
                 taken as one and is not echoed",
            ),
            (
                CaptureRunError::GivenTwice {
                    flag: "--out".to_string(),
                },
                "--out is given twice; pass it once",
            ),
            (
                CaptureRunError::SuiteRootWithoutVector,
                "--suite-root captures one set; pass --vector <network>/<k1|x1>/<id>",
            ),
            (
                CaptureRunError::CredentialInValue {
                    flag: "--gateway".to_string(),
                    part: CredentialPart::Userinfo,
                },
                "--gateway carries a userinfo component: the session report prints the value, \
                 so a credential in it would be published",
            ),
            (
                CaptureRunError::CredentialInValue {
                    flag: "--esplora-url".to_string(),
                    part: CredentialPart::AtAfterHost,
                },
                "--esplora-url carries an `@` after the host: the session report prints the \
                 value, so a credential in it would be published",
            ),
            (
                CaptureRunError::CredentialInValue {
                    flag: "--vector".to_string(),
                    part: CredentialPart::AtInName,
                },
                "--vector carries an `@`: the session report prints the value, so a credential \
                 in it would be published",
            ),
            (
                CaptureRunError::GatewayRefused {
                    flag: "--gateway".to_string(),
                    source: did_btcr2_client::GatewayUrlError::NotHttp,
                },
                "--gateway names a URL the IPFS gateway URL rule refuses",
            ),
            (
                CaptureRunError::InvalidNumber {
                    flag: "--fee".to_string(),
                    source: "x".parse::<u64>().unwrap_err(),
                },
                "--fee takes a whole number of satoshis; the value given is not one, and it is \
                 not echoed",
            ),
            (
                CaptureRunError::Json(
                    serde_json::from_str::<serde_json::Value>("{").expect_err("truncated"),
                ),
                "JSON (de)serialization failed",
            ),
            (
                CaptureRunError::Io(std::io::Error::other("gone")),
                "I/O error",
            ),
            (
                CaptureRunError::Client(did_btcr2_client::Error::UnknownNetwork(
                    "bogus".to_string(),
                )),
                "the operation failed",
            ),
            (
                CaptureRunError::Capture(capture::CaptureError::NoTip {
                    vector: "regtest/k1/x".to_string(),
                }),
                "the capture session failed",
            ),
            (
                CaptureRunError::Mint(mint::MintError::Declined),
                "the minting session failed",
            ),
            (
                CaptureRunError::Cas(cas::CasError::GatewayUrl(
                    did_btcr2_client::GatewayUrlError::NotHttp,
                )),
                "the CAS object capture failed",
            ),
            (
                CaptureRunError::AmbiguousBitcoindAuth,
                "--bitcoind-auth and --bitcoind-auth-file both name a credential — pass one. \
                 Prefer the file: a value passed as an argument is readable in \
                 /proc/<pid>/cmdline by any user for the life of the process, lands in shell \
                 history, and appears in `ps`",
            ),
            (
                CaptureRunError::CredentialFileUnreadable {
                    source: std::io::Error::other("gone"),
                },
                "--bitcoind-auth-file could not be read",
            ),
            (
                CaptureRunError::CredentialFileEmpty,
                "--bitcoind-auth-file names an empty file — it must hold `user:password`",
            ),
        ];

        let names: std::collections::BTreeSet<&str> =
            samples.iter().map(|(e, _)| variant_name(e)).collect();
        assert_eq!(names.len(), 21, "one sample per variant: {names:?}");
        for (error, expected) in &samples {
            assert_plain_line(&error.to_string(), expected);
        }
    }

    fn args_from_strings(strings: &[&str]) -> Vec<OsString> {
        strings.iter().map(OsString::from).collect()
    }

    /// Parse `args`, expecting a refusal, and return it with the text `main`
    /// would print for it. The printed text never reads as a missing argument
    /// (each of these arguments was given) and holds none of `absent`.
    fn refusal_os(args: Vec<OsString>, absent: &[&str]) -> (CaptureRunError, String) {
        let shown = format!("{args:?}");
        let error = Args::parse(args).expect_err("the arguments are refused");
        let printed = render(&error);
        assert!(!printed.contains("Missing required"), "{printed}");
        let debug = format!("{error:?}");
        for text in absent {
            assert!(
                !printed.contains(text) && !debug.contains(text),
                "{shown} echoed {text}: {printed} {debug}"
            );
        }
        (error, printed)
    }

    /// [`refusal_os`] for arguments that are all UTF-8.
    fn refusal(args: &[&str], absent: &[&str]) -> (CaptureRunError, String) {
        refusal_os(args_from_strings(args), absent)
    }

    /// The values a joined or stray argument carries in these tests.
    const ECHOES: [&str; 7] = [
        "u:p",
        "user",
        "secret",
        "host.example",
        "gw.example",
        "bitcoind-auth=u",
        "S3cret",
    ];

    /// A flag joined to its value with `=` is not a flag any parser knows,
    /// before the subcommand or after it. The refusal names the flag part only:
    /// the joined value may be a credential.
    #[test]
    fn a_joined_flag_is_refused_naming_only_its_flag() {
        for (args, flag) in [
            (
                &["--gateway=https://user:secret@gw.example", "cas-fetch"][..],
                "--gateway",
            ),
            (
                &[
                    "capture",
                    "--network",
                    "regtest",
                    "--esplora-url=https://u:p@host.example",
                ][..],
                "--esplora-url",
            ),
            (
                &[
                    "cas-import",
                    "--network",
                    "regtest",
                    "--blocks=https://u:p@host.example",
                ][..],
                "--blocks",
            ),
            (
                &[
                    "cas-fetch",
                    "--network",
                    "signet",
                    "--gateway=https://user:secret@gw.example",
                ][..],
                "--gateway",
            ),
            (&["mint", "--bitcoind-auth=u:p"][..], "--bitcoind-auth"),
            (&["mint", "-x=u:p"][..], "-x"),
        ] {
            let (error, printed) = refusal(args, &ECHOES);
            assert!(
                matches!(error, CaptureRunError::UnknownFlag { flag: ref f } if f == flag),
                "{args:?}: {error:?}"
            );
            assert_eq!(printed, format!("Error: unknown argument `{flag}`\n"));
        }
    }

    /// A stray token that is not a flag, a token whose flag part is not a
    /// plain flag name (a single-dash token longer than `-x` included, which
    /// may be a habitually typed `-p<password>`), and a token that is not UTF-8
    /// are refused with a fixed message, before the subcommand or after it.
    #[cfg(unix)]
    #[test]
    fn a_stray_token_is_refused_without_echo() {
        use std::os::unix::ffi::OsStringExt as _;
        for args in [
            &[
                "capture",
                "--network",
                "regtest",
                "https://u:p@host.example",
            ][..],
            &["cas-import", "--network", "regtest", "u:p"][..],
            &["mint", "--https://u:p@host.example"][..],
            &["cas-fetch", "--network", "signet", "--user:secret=x"][..],
            &["--https://u:p@host.example", "capture"][..],
            &["mint", "---secret"][..],
            &["capture", "-"][..],
            &["capture", "--network", "regtest", "-pS3cret"][..],
            &["-pS3cret", "capture"][..],
            &["mint", "-pS3cret=x"][..],
        ] {
            let (error, printed) = refusal(args, &ECHOES);
            assert!(
                matches!(error, CaptureRunError::NotAFlag),
                "{args:?}: {error:?}"
            );
            assert_eq!(
                printed,
                "Error: an unrecognized argument that is not a flag name; it is not echoed\n"
            );
        }

        let raw = || OsString::from_vec(vec![0xff, b'x']);
        for args in [
            vec![raw(), OsString::from("capture")],
            vec![
                OsString::from("capture"),
                OsString::from("--network"),
                OsString::from("regtest"),
                raw(),
            ],
            vec![OsString::from("mint"), raw()],
        ] {
            let (error, printed) = refusal_os(args, &[]);
            assert!(
                matches!(error, CaptureRunError::ArgumentNotUtf8),
                "{error:?}"
            );
            assert_eq!(
                printed,
                "Error: an unrecognized argument is not UTF-8; it is not echoed\n"
            );
        }
    }

    /// Every value flag refuses a value that is not UTF-8 without echoing it,
    /// naming the flag.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_value_is_refused_without_echo() {
        use std::os::unix::ffi::OsStringExt as _;
        for (command, flag) in [
            ("capture", "--network"),
            ("capture", "--esplora-url"),
            ("capture", "--vector"),
            ("cas-import", "--network"),
            ("cas-fetch", "--network"),
            ("cas-fetch", "--gateway"),
            ("mint", "--scenario"),
            ("mint", "--network"),
            ("mint", "--esplora-url"),
            ("mint", "--bitcoind-url"),
            ("mint", "--bitcoind-auth"),
            ("mint", "--fee"),
        ] {
            let args = vec![
                OsString::from(command),
                OsString::from(flag),
                OsString::from_vec(b"u:p@host.example/\xff".to_vec()),
            ];
            let (error, printed) = refusal_os(args, &["u:p", "host.example"]);
            assert!(
                matches!(error, CaptureRunError::ValueNotUtf8 { flag: ref f } if f == flag),
                "{command} {flag}: {error:?}"
            );
            assert_eq!(
                printed,
                format!(
                    "Error: {flag} takes a UTF-8 value; the value given is not, and it is not echoed\n"
                )
            );
        }
    }

    /// An unknown command is refused with the four commands, not the token,
    /// which may be a stray URL. (A first token that is not UTF-8 is an
    /// unrecognized argument: [`a_stray_token_is_refused_without_echo`].)
    #[test]
    fn an_unknown_command_is_refused_without_echo() {
        for args in [
            &["frobnicate", "--network", "regtest"][..],
            &["https://u:p@host.example", "capture"][..],
        ] {
            let (error, printed) = refusal(args, &["frobnicate", "u:p", "host.example"]);
            assert!(
                matches!(error, CaptureRunError::UnknownCommand),
                "{error:?}"
            );
            assert_eq!(
                printed,
                "Error: unknown command; expected `capture`, `mint`, `cas-import` or `cas-fetch`\n"
            );
        }
    }

    /// A `--fee` value that is not a whole number of satoshis, or one too
    /// large for one, is refused naming the flag only; the cause is the
    /// standard library's reason, which quotes nothing. (A value that starts
    /// with `-` is refused before the number parse:
    /// [`a_value_that_starts_with_a_dash_is_refused_naming_only_the_flag`].)
    #[test]
    fn a_fee_that_is_not_a_number_is_refused_without_echo() {
        for (args, absent) in [
            (&["mint", "--fee", "12x"][..], &["12x"][..]),
            (
                &["mint", "--fee", "18446744073709551616"][..],
                &["18446744073709551616"][..],
            ),
        ] {
            let (error, printed) = refusal(args, absent);
            assert!(
                matches!(error, CaptureRunError::InvalidNumber { ref flag, .. } if flag == "--fee"),
                "{args:?}: {error:?}"
            );
            assert!(
                printed.starts_with(
                    "Error: --fee takes a whole number of satoshis; the value given is not one, \
                     and it is not echoed\n  Caused by: "
                ),
                "{printed}"
            );
            assert!(!printed.contains("value="), "{printed}");
        }

        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--key-file",
            "k.hex",
            "--state-file",
            "s.json",
            "--fee",
            "1500",
        ]))
        .expect("a whole number of satoshis parses");
        assert!(
            matches!(parsed.command, Command::Mint { fee: 1500, .. }),
            "{parsed:?}"
        );
    }

    /// An argument or command that really is missing still reads as missing.
    #[test]
    fn a_missing_argument_still_reads_as_missing() {
        for (args, named) in [
            (&["capture"][..], "--network"),
            (&["cas-fetch", "--network", "signet"][..], "--gateway"),
            (&[][..], "A command is required"),
        ] {
            let error = Args::parse(args_from_strings(args)).expect_err("an argument is missing");
            assert!(
                matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains(named)),
                "{args:?}: {error:?}"
            );
            let printed = render(&error);
            assert!(
                printed.contains("Missing required argument") && printed.contains(named),
                "{printed}"
            );
        }
    }

    /// The printed refusal of a flag whose value starts with `-`.
    fn dash_led_refusal(flag: &str) -> String {
        format!(
            "Error: {flag} takes a value; the argument after it starts with `-`, so it is not \
             taken as one and is not echoed\n"
        )
    }

    /// A value flag given without its value would take the next argument as
    /// one, and the session line prints most values. A value that starts with
    /// `-` is refused naming only the flag, so a joined `--bitcoind-auth=u:p`
    /// after it is neither stored nor printed.
    #[test]
    fn a_value_that_starts_with_a_dash_is_refused_naming_only_the_flag() {
        for (command, flag) in [
            ("capture", "--network"),
            ("capture", "--esplora-url"),
            ("capture", "--vector"),
            ("cas-import", "--network"),
            ("cas-fetch", "--network"),
            ("cas-fetch", "--gateway"),
            ("mint", "--scenario"),
            ("mint", "--network"),
            ("mint", "--esplora-url"),
            ("mint", "--bitcoind-url"),
            ("mint", "--bitcoind-auth"),
            ("mint", "--fee"),
        ] {
            let args = [command, flag, "--bitcoind-auth=u:p"];
            let (error, printed) = refusal(&args, &ECHOES);
            assert!(
                matches!(error, CaptureRunError::ValueLooksLikeAFlag { flag: ref f } if f == flag),
                "{args:?}: {error:?}"
            );
            assert_eq!(printed, dash_led_refusal(flag));
        }

        let (error, printed) = refusal(&["mint", "--fee", "-5"], &["-5"]);
        assert!(
            matches!(error, CaptureRunError::ValueLooksLikeAFlag { ref flag } if flag == "--fee"),
            "{error:?}"
        );
        assert_eq!(printed, dash_led_refusal("--fee"));
    }

    /// A path flag given without its value would take the next argument as
    /// its path, and the session line prints most paths. A value that starts
    /// with `-` is refused naming only the flag, read on the raw bytes, so a
    /// value that is not UTF-8 is refused the same way.
    #[cfg(unix)]
    #[test]
    fn a_path_flag_value_that_starts_with_a_dash_is_refused_naming_only_the_flag() {
        use std::os::unix::ffi::OsStringExt as _;
        for (args, flag) in [
            (
                &[
                    "capture",
                    "--network",
                    "regtest",
                    "--suite-root",
                    "--vector=x",
                ][..],
                "--suite-root",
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
            (
                &[
                    "cas-import",
                    "--network",
                    "regtest",
                    "--blocks",
                    "--bitcoind-auth=u:p",
                ][..],
                "--blocks",
            ),
            (
                &[
                    "cas-import",
                    "--network",
                    "regtest",
                    "--out",
                    "--bitcoind-auth=u:p",
                ][..],
                "--out",
            ),
            (
                &[
                    "cas-fetch",
                    "--network",
                    "signet",
                    "--out",
                    "--gateway=https://user:secret@gw.example",
                ][..],
                "--out",
            ),
            (
                &["mint", "--key-file", "--bitcoind-auth=u:p"][..],
                "--key-file",
            ),
            (
                &["mint", "--state-file", "--bitcoind-auth=u:p"][..],
                "--state-file",
            ),
            (
                &["mint", "--bitcoind-auth-file", "--bitcoind-auth=u:p"][..],
                "--bitcoind-auth-file",
            ),
        ] {
            let (error, printed) = refusal(args, &ECHOES);
            assert!(
                matches!(error, CaptureRunError::ValueLooksLikeAFlag { flag: ref f } if f == flag),
                "{args:?}: {error:?}"
            );
            assert_eq!(printed, dash_led_refusal(flag));
        }

        let args = vec![
            OsString::from("mint"),
            OsString::from("--key-file"),
            OsString::from_vec(vec![b'-', 0xff]),
        ];
        let (error, printed) = refusal_os(args, &[]);
        assert!(
            matches!(error, CaptureRunError::ValueLooksLikeAFlag { ref flag } if flag == "--key-file"),
            "{error:?}"
        );
        assert_eq!(printed, dash_led_refusal("--key-file"));
    }

    /// A file whose name starts with `-` is given as `./-name`, which is
    /// taken as the path.
    #[test]
    fn a_path_that_starts_with_dot_slash_dash_is_accepted() {
        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--key-file",
            "./-k.hex",
            "--state-file",
            "./-s.json",
            "--bitcoind-auth-file",
            "./-auth",
        ]))
        .expect("a ./-name path parses");
        let Command::Mint {
            key_file,
            state_file,
            bitcoind_auth_file,
            ..
        } = parsed.command
        else {
            panic!("expected Mint");
        };
        assert_eq!(key_file, PathBuf::from("./-k.hex"));
        assert_eq!(state_file, PathBuf::from("./-s.json"));
        assert_eq!(bitcoind_auth_file, Some(PathBuf::from("./-auth")));

        let parsed = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "regtest",
            "--out",
            "./-out",
        ]))
        .expect("a ./-name output root parses");
        let Command::Capture { out, .. } = parsed.command else {
            panic!("expected Capture");
        };
        assert_eq!(out, Some(PathBuf::from("./-out")));
    }

    /// A screen fails only with the part it found, and `refuse_credential`
    /// turns every such failure into a refusal naming the flag and that part;
    /// a value the screen passes is kept.
    #[test]
    fn refuse_credential_refuses_every_part_a_screen_names() {
        let screen: fn(&str) -> Result<(), CredentialPart> = |value| match value {
            "userinfo" => Err(CredentialPart::Userinfo),
            "query" => Err(CredentialPart::Query),
            "after-host" => Err(CredentialPart::AtAfterHost),
            "in-name" => Err(CredentialPart::AtInName),
            _ => Ok(()),
        };
        for (value, part) in [
            ("userinfo", CredentialPart::Userinfo),
            ("query", CredentialPart::Query),
            ("after-host", CredentialPart::AtAfterHost),
            ("in-name", CredentialPart::AtInName),
        ] {
            let error = refuse_credential("--flag", value, screen).expect_err("refused");
            assert!(
                matches!(error, CaptureRunError::CredentialInValue { ref flag, part: p }
                    if flag == "--flag" && p == part),
                "{value}: {error:?}"
            );
        }
        assert!(refuse_credential("--flag", "plain", screen).is_ok());
    }

    /// `run` prints the session line right after parsing, and it names the
    /// endpoints. `capture` and `mint` refuse an endpoint URL with a userinfo
    /// component or a query string while parsing, naming the flag and the
    /// part, never the value.
    #[test]
    fn capture_and_mint_refuse_a_credential_in_an_endpoint_url() {
        const USERINFO: CredentialPart = CredentialPart::Userinfo;
        const QUERY: CredentialPart = CredentialPart::Query;
        for (args, flag, part) in [
            (
                &[
                    "capture",
                    "--network",
                    "regtest",
                    "--esplora-url",
                    "https://u:p@host.example/api",
                ][..],
                "--esplora-url",
                USERINFO,
            ),
            (
                &[
                    "capture",
                    "--network",
                    "regtest",
                    "--esplora-url",
                    "https://host.example/api?key=secret",
                ][..],
                "--esplora-url",
                QUERY,
            ),
            (
                &["mint", "--esplora-url", "https://u:p@host.example/api"][..],
                "--esplora-url",
                USERINFO,
            ),
            (
                &[
                    "mint",
                    "--esplora-url",
                    "https://host.example/api?key=secret",
                ][..],
                "--esplora-url",
                QUERY,
            ),
            (
                &["mint", "--bitcoind-url", "http://u:p@host.example:18443"][..],
                "--bitcoind-url",
                USERINFO,
            ),
            (
                &[
                    "mint",
                    "--bitcoind-url",
                    "http://host.example:18443/?auth=secret",
                ][..],
                "--bitcoind-url",
                QUERY,
            ),
            // No scheme, and a `://` after the credential: only a leading
            // scheme is stripped, so the whole value is screened.
            (
                &[
                    "capture",
                    "--network",
                    "regtest",
                    "--esplora-url",
                    "u:s3cret@host.example/api?r=a://b",
                ][..],
                "--esplora-url",
                USERINFO,
            ),
            (
                &[
                    "capture",
                    "--network",
                    "regtest",
                    "--esplora-url",
                    "host.example/api?apikey=s3cret&cb=https://x",
                ][..],
                "--esplora-url",
                QUERY,
            ),
            (
                &["mint", "--esplora-url", "u:s3cret@host.example/api?r=a://b"][..],
                "--esplora-url",
                USERINFO,
            ),
            (
                &[
                    "mint",
                    "--esplora-url",
                    "host.example/api?apikey=s3cret&cb=https://x",
                ][..],
                "--esplora-url",
                QUERY,
            ),
            (
                &[
                    "mint",
                    "--bitcoind-url",
                    "u:s3cret@host.example/api?r=a://b",
                ][..],
                "--bitcoind-url",
                USERINFO,
            ),
            (
                &[
                    "mint",
                    "--bitcoind-url",
                    "host.example/api?apikey=s3cret&cb=https://x",
                ][..],
                "--bitcoind-url",
                QUERY,
            ),
        ] {
            let (error, printed) = refusal(args, &["u:p", "secret", "s3cret", "host.example"]);
            assert!(
                matches!(
                    error,
                    CaptureRunError::CredentialInValue { flag: ref f, part: p }
                        if f == flag && p == part
                ),
                "{args:?}: {error:?}"
            );
            assert_eq!(
                printed,
                format!(
                    "Error: {flag} carries {part}: the session report prints the value, so a \
                     credential in it would be published\n"
                )
            );
        }
    }

    /// A password holding `/` or `#` ends the RFC 3986 authority before its
    /// `@`, so the URL has no userinfo component, yet the session line would
    /// print the password. Every endpoint flag refuses any `@` after the
    /// scheme, naming the part as RFC 3986 reads the URL; a `?` in the
    /// password starts a query, and is refused as one.
    #[test]
    fn an_endpoint_password_with_a_slash_hash_or_question_mark_is_refused_naming_only_the_flag() {
        const QUERY: CredentialPart = CredentialPart::Query;
        for (prefix, flag, scheme_and_user, host_and_path) in [
            (
                &["capture", "--network", "regtest", "--esplora-url"][..],
                "--esplora-url",
                "https://user:",
                "@host.example/api",
            ),
            (
                &["mint", "--esplora-url"][..],
                "--esplora-url",
                "https://user:",
                "@host.example/api",
            ),
            (
                &["mint", "--bitcoind-url"][..],
                "--bitcoind-url",
                "http://rpc:",
                "@host.example:18443",
            ),
            (
                &["cas-fetch", "--network", "signet", "--gateway"][..],
                "--gateway",
                "https://user:",
                "@ipfs.example",
            ),
        ] {
            for (password, part) in [
                ("s3cr/et", CredentialPart::AtAfterHost),
                ("s3cr#et", CredentialPart::AtAfterHost),
                ("s3cr?et", QUERY),
            ] {
                let url = format!("{scheme_and_user}{password}{host_and_path}");
                let mut args = prefix.to_vec();
                args.push(&url);
                let (error, printed) = refusal(&args, &["s3cr", "host.example", "ipfs.example"]);
                assert!(
                    matches!(
                        error,
                        CaptureRunError::CredentialInValue { flag: ref f, part: p }
                            if f == flag && p == part
                    ),
                    "{args:?}: {error:?}"
                );
                assert_eq!(
                    printed,
                    format!(
                        "Error: {flag} carries {part}: the session report prints the value, so \
                         a credential in it would be published\n"
                    ),
                    "{args:?}"
                );
            }
        }
    }

    /// `run` prints the network, the vector and the scenario in its session
    /// line, so each is screened for a credential while parsing, in every
    /// subcommand, naming the flag and the part, never the value. The value
    /// screen ends a value's authority at its first `/`, so
    /// `regtest/u:s3cret@host.example` would pass it; a name value never holds
    /// an `@`, so any `@` is refused.
    #[test]
    fn capture_mint_and_cas_import_screen_network_vector_and_scenario_for_a_credential() {
        for (prefix, flag) in [
            (&["capture", "--network"][..], "--network"),
            (
                &["capture", "--network", "regtest", "--vector"][..],
                "--vector",
            ),
            (&["cas-import", "--network"][..], "--network"),
            (&["mint", "--scenario"][..], "--scenario"),
            (
                &["mint", "--scenario", "clean", "--network"][..],
                "--network",
            ),
        ] {
            for (value, part) in [
                ("regtest/u:s3cret@host.example", CredentialPart::AtInName),
                ("u:s3cret@host.example", CredentialPart::Userinfo),
                ("regtest?token=s3cret", CredentialPart::Query),
                // A `://` after the credential is not a leading scheme's.
                ("regtest?token=s3cret&r=a://b", CredentialPart::Query),
                ("clean?token=s3cret&r=a://b", CredentialPart::Query),
                (
                    "u:s3cret@host.example/api?r=a://b",
                    CredentialPart::Userinfo,
                ),
            ] {
                let mut args = prefix.to_vec();
                args.push(value);
                let (error, printed) = refusal(&args, &["s3cret", "host.example"]);
                assert!(
                    matches!(
                        error,
                        CaptureRunError::CredentialInValue { flag: ref f, part: p }
                            if f == flag && p == part
                    ),
                    "{args:?}: {error:?}"
                );
                assert_eq!(
                    printed,
                    format!(
                        "Error: {flag} carries {part}: the session report prints the value, so \
                         a credential in it would be published\n"
                    ),
                    "{args:?}"
                );
            }
        }

        // A name value holding `/` and no `@` still parses.
        let parsed = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "regtest",
            "--vector",
            "regtest/k1/qgph7nre",
        ]))
        .expect("a vector id parses");
        assert!(
            matches!(
                parsed.command,
                Command::Capture { vector: Some(ref v), .. } if v == "regtest/k1/qgph7nre"
            ),
            "{parsed:?}"
        );
        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--key-file",
            "k",
            "--state-file",
            "s",
        ]))
        .expect("a plain scenario and network parse");
        assert!(
            matches!(
                parsed.command,
                Command::Mint { ref scenario, ref network, .. }
                    if scenario == "clean" && network == "regtest"
            ),
            "{parsed:?}"
        );
    }

    /// The subcommand and its arguments may follow a leading `--`; a `--`
    /// with nothing after it still reads as a missing command.
    #[test]
    fn a_leading_double_dash_keeps_the_arguments_after_it() {
        let parsed = Args::parse(args_from_strings(&[
            "--",
            "capture",
            "--network",
            "regtest",
        ]))
        .expect("the command after `--` parses");
        assert!(
            matches!(parsed.command, Command::Capture { ref network, .. } if network == "regtest"),
            "{parsed:?}"
        );

        let error = Args::parse(args_from_strings(&["--"])).expect_err("no command is given");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("A command is required")),
            "{error:?}"
        );
    }

    /// The help states which endpoint URLs are refused, where the node
    /// credential goes instead, and how to name a file that starts with `-`.
    #[test]
    fn the_help_text_states_which_endpoint_urls_are_refused() {
        let joined = HELP_TEXT.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            joined.matches("with an `@` or a query is refused").count(),
            3,
            "{HELP_TEXT}"
        );
        assert!(
            joined.contains("with no `@`, query or fragment"),
            "{HELP_TEXT}"
        );
        assert!(
            joined.contains("the credential goes in --bitcoind-auth-file"),
            "{HELP_TEXT}"
        );
        assert!(joined.contains("as ./-name"), "{HELP_TEXT}");
    }

    /// `--version` prints the package name and version; the literal name keeps the
    /// test meaningful if the constant stops being derived from the manifest.
    #[test]
    fn version_names_the_package() {
        assert_eq!(
            Args::VERSION,
            format!("chain-capture v{}\n", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn test_parse_capture_command() {
        let parsed = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "regtest",
            "--esplora-url",
            "http://localhost:3000",
        ]))
        .expect("a capture with an explicit network parses");
        let Command::Capture {
            network,
            esplora_url,
            vector,
            suite_root,
            out,
        } = parsed.command
        else {
            panic!("expected Capture");
        };
        assert_eq!(network, "regtest");
        assert_eq!(esplora_url, Some("http://localhost:3000".to_string()));
        assert_eq!(vector, None);
        assert_eq!(suite_root, None);
        assert_eq!(out, None);
    }

    #[test]
    fn test_parse_capture_from_a_suite_root_into_an_output_root() {
        let parsed = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "signet",
            "--suite-root",
            "/tmp/s",
            "--vector",
            "signet/k1/abc",
            "--out",
            "/tmp/o",
        ]))
        .expect("a suite-root capture of one set parses");
        let Command::Capture {
            network,
            esplora_url,
            vector,
            suite_root,
            out,
        } = parsed.command
        else {
            panic!("expected Capture");
        };
        assert_eq!(network, "signet");
        assert_eq!(esplora_url, None);
        assert_eq!(vector, Some("signet/k1/abc".to_string()));
        assert_eq!(suite_root, Some(PathBuf::from("/tmp/s")));
        assert_eq!(out, Some(PathBuf::from("/tmp/o")));
    }

    #[test]
    fn test_suite_root_without_a_vector_is_an_error() {
        let error = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "signet",
            "--suite-root",
            "/tmp/s",
        ]))
        .expect_err("a suite root captures one named set");
        assert!(
            matches!(error, CaptureRunError::SuiteRootWithoutVector),
            "{error:?}"
        );
        let printed = render(&error);
        assert!(
            printed.contains("--suite-root") && printed.contains("--vector"),
            "the error names both flags: {printed}"
        );
        assert!(!printed.contains("Missing required"), "{printed}");
    }

    #[test]
    fn test_out_alone_redirects_the_default_capture() {
        let parsed = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "mutinynet",
            "--out",
            "/tmp/o",
        ]))
        .expect("an output root needs no suite root");
        let Command::Capture {
            vector,
            suite_root,
            out,
            ..
        } = parsed.command
        else {
            panic!("expected Capture");
        };
        assert_eq!(vector, None);
        assert_eq!(suite_root, None);
        assert_eq!(out, Some(PathBuf::from("/tmp/o")));
    }

    #[test]
    fn test_suite_root_given_twice_is_an_error() {
        let error = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "signet",
            "--suite-root",
            "/tmp/a",
            "--suite-root",
            "/tmp/b",
            "--vector",
            "signet/k1/abc",
        ]))
        .expect_err("two suite roots are ambiguous");
        assert!(
            matches!(error, CaptureRunError::GivenTwice { ref flag } if flag == "--suite-root"),
            "{error:?}"
        );
        assert_eq!(
            render(&error),
            "Error: --suite-root is given twice; pass it once\n"
        );

        let error = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "signet",
            "--out",
            "/tmp/a",
            "--out",
            "/tmp/b",
        ]))
        .expect_err("two output roots are ambiguous");
        assert!(
            matches!(error, CaptureRunError::GivenTwice { ref flag } if flag == "--out"),
            "{error:?}"
        );
    }

    #[test]
    fn test_suite_root_without_a_value_is_an_error() {
        let error = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "signet",
            "--suite-root",
        ]))
        .expect_err("the flag needs a directory");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingValue(ref flag)) if flag == "--suite-root"),
            "{error}"
        );
        let error = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "signet",
            "--out",
        ]))
        .expect_err("the flag needs a directory");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingValue(ref flag)) if flag == "--out"),
            "{error}"
        );
    }

    #[test]
    fn test_the_help_text_documents_the_suite_and_output_roots() {
        assert!(HELP_TEXT.contains("--suite-root <dir>"), "{HELP_TEXT}");
        assert!(HELP_TEXT.contains("--out <dir>"), "{HELP_TEXT}");
    }

    #[test]
    fn the_help_text_documents_the_cas_subcommands() {
        for phrase in [
            "cas-import",
            "--blocks <dir>",
            "unzip -j",
            "cas-fetch",
            "--gateway <url>",
            "<url>/ipfs/<cid>?format=raw",
            "No gateway is built in.",
            "fixtures/cas/<network>/<cid>",
            "instead of\n                                fixtures/cas/.",
        ] {
            assert!(HELP_TEXT.contains(phrase), "{phrase}: {HELP_TEXT}");
        }
    }

    #[test]
    fn test_parse_cas_import_command() {
        let parsed = Args::parse(args_from_strings(&[
            "cas-import",
            "--network",
            "regtest",
            "--blocks",
            "/x",
        ]))
        .expect("an import with a network and a block directory parses");
        let Command::CasImport {
            network,
            blocks,
            out,
        } = parsed.command
        else {
            panic!("expected CasImport");
        };
        assert_eq!(network, "regtest");
        assert_eq!(blocks, PathBuf::from("/x"));
        assert_eq!(out, None);

        let parsed = Args::parse(args_from_strings(&[
            "cas-import",
            "--network",
            "regtest",
            "--blocks",
            "/x",
            "--out",
            "/o",
        ]))
        .expect("an output root parses");
        let described = describe(&parsed.command);
        let Command::CasImport { out, .. } = parsed.command else {
            panic!("expected CasImport");
        };
        assert_eq!(out, Some(PathBuf::from("/o")));
        assert_eq!(described, "cas-import (network=regtest, blocks=/x, out=/o)");
    }

    #[test]
    fn test_cas_import_refuses_a_missing_or_repeated_flag() {
        let error = Args::parse(args_from_strings(&[
            "cas-import",
            "--network",
            "regtest",
            "--blocks",
            "/a",
            "--blocks",
            "/b",
        ]))
        .expect_err("two block directories are ambiguous");
        assert!(
            matches!(error, CaptureRunError::GivenTwice { ref flag } if flag == "--blocks"),
            "{error:?}"
        );
        assert!(!render(&error).contains("Missing required"), "{error:?}");

        let error = Args::parse(args_from_strings(&["cas-import", "--network", "regtest"]))
            .expect_err("the block directory is required");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("--blocks <dir>")),
            "{error}"
        );

        let error = Args::parse(args_from_strings(&["cas-import", "--blocks", "/x"]))
            .expect_err("the network is required");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("--network")),
            "{error}"
        );
    }

    /// A second `--network` in either CAS subcommand is refused rather than
    /// silently replacing the first, which would capture another network's
    /// objects.
    #[test]
    fn a_repeated_network_is_refused_in_both_cas_subcommands() {
        for args in [
            vec![
                "cas-import",
                "--network",
                "signet",
                "--blocks",
                "/x",
                "--network",
                "testnet4",
            ],
            vec![
                "cas-fetch",
                "--network",
                "signet",
                "--gateway",
                "https://ipfs.example",
                "--network",
                "testnet4",
            ],
        ] {
            let error = Args::parse(args_from_strings(&args)).expect_err("two networks");
            assert!(
                matches!(error, CaptureRunError::GivenTwice { ref flag } if flag == "--network"),
                "{}: {error:?}",
                args[0]
            );
        }
    }

    #[test]
    fn test_parse_cas_fetch_command() {
        let parsed = Args::parse(args_from_strings(&[
            "cas-fetch",
            "--network",
            "signet",
            "--gateway",
            "https://ipfs.jintek.co",
        ]))
        .expect("a fetch with a network and a gateway parses");
        assert_eq!(
            describe(&parsed.command),
            "cas-fetch (network=signet, gateway=https://ipfs.jintek.co, out=<fixtures/cas>)"
        );
        let Command::CasFetch {
            network,
            gateway,
            out,
        } = parsed.command
        else {
            panic!("expected CasFetch");
        };
        assert_eq!(network, "signet");
        assert_eq!(gateway, "https://ipfs.jintek.co");
        assert_eq!(out, None);

        let error = Args::parse(args_from_strings(&["cas-fetch", "--network", "signet"]))
            .expect_err("the gateway is required");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("--gateway <url>")),
            "{error}"
        );

        let error = Args::parse(args_from_strings(&[
            "cas-fetch",
            "--network",
            "signet",
            "--gateway",
            "https://a.example",
            "--gateway",
            "https://b.example",
        ]))
        .expect_err("two gateways are ambiguous");
        assert!(
            matches!(error, CaptureRunError::GivenTwice { ref flag } if flag == "--gateway"),
            "{error:?}"
        );
    }

    #[test]
    fn a_gateway_carrying_a_credential_is_refused_while_parsing_without_echoing_it() {
        for (url, part, secret) in [
            ("https://u:p@ipfs.example", CredentialPart::Userinfo, "u:p"),
            (
                "https://ipfs.example/?token=s3cret",
                CredentialPart::Query,
                "s3cret",
            ),
        ] {
            let (error, printed) = refusal(
                &["cas-fetch", "--network", "signet", "--gateway", url],
                &[secret, "ipfs.example"],
            );
            assert!(
                matches!(error, CaptureRunError::CredentialInValue { ref flag, part: p }
                    if flag == "--gateway" && p == part),
                "{error:?}"
            );
            assert!(printed.contains(&part.to_string()), "{printed}");
        }

        // An argument the parser does not know is named by its flag part
        // only, so one carrying a credential is never echoed.
        for (stray, flag) in [
            ("--gateway=https://u:p@ipfs.example", Some("--gateway")),
            ("https://ipfs.example/?token=s3cret", None),
        ] {
            let (error, _) = refusal(
                &["cas-fetch", "--network", "signet", stray],
                &["u:p", "s3cret", "ipfs.example"],
            );
            match flag {
                Some(flag) => assert!(
                    matches!(error, CaptureRunError::UnknownFlag { flag: ref f } if f == flag),
                    "{error:?}"
                ),
                None => assert!(matches!(error, CaptureRunError::NotAFlag), "{error:?}"),
            }
        }
        assert!(matches!(
            parse_cas_fetch(args_from_strings(&["--bogus"]).into_iter()),
            Err(CaptureRunError::UnknownFlag { ref flag }) if flag == "--bogus"
        ));
    }

    /// `run` prints the gateway in its session report right after parsing, so
    /// a gateway the client's gateway URL rule refuses is refused while
    /// parsing, naming the flag and the rule's reason, never the value. The
    /// reason texts name the faulty part generically ("a fragment", "/ipfs"),
    /// so the assertions look for the host and the operator's own text.
    #[test]
    fn a_gateway_the_url_rule_refuses_is_refused_while_parsing_without_echoing_it() {
        for (url, reason, echoes) in [
            (
                "https://gw.example#frag",
                "carries a fragment",
                &["gw.example", "#frag"][..],
            ),
            (
                "ftp://gw.example",
                "absolute http or https URL",
                &["gw.example", "ftp:"][..],
            ),
            (
                "https://gw.example/ipfs/",
                "ends in /ipfs",
                &["gw.example"][..],
            ),
            (
                "https://gw.example/ipfs",
                "ends in /ipfs",
                &["gw.example"][..],
            ),
            (
                "gw.example",
                "absolute http or https URL",
                &["gw.example"][..],
            ),
            (
                "https://gw example",
                "does not form a valid request URI",
                &["gw example"][..],
            ),
        ] {
            let (error, printed) = refusal(
                &["cas-fetch", "--network", "signet", "--gateway", url],
                echoes,
            );
            assert!(
                matches!(error, CaptureRunError::GatewayRefused { ref flag, .. } if flag == "--gateway"),
                "{url}: {error:?}"
            );
            assert!(
                printed.starts_with(
                    "Error: --gateway names a URL the IPFS gateway URL rule refuses\n  Caused by: "
                ) && printed.contains(reason),
                "{url}: {printed}"
            );
        }

        // A gateway with a path prefix passes the rule and is stored as typed.
        let parsed = parse_cas_fetch(
            args_from_strings(&[
                "--network",
                "signet",
                "--gateway",
                "https://gw.example/prefix/",
            ])
            .into_iter(),
        )
        .expect("a gateway with a path prefix parses");
        assert_eq!(
            describe(&parsed),
            "cas-fetch (network=signet, gateway=https://gw.example/prefix/, out=<fixtures/cas>)"
        );
        assert!(
            matches!(parsed, Command::CasFetch { ref gateway, .. } if gateway == "https://gw.example/prefix/"),
            "{parsed:?}"
        );
    }

    /// `run` prints every `cas-fetch` value in its session report, and an
    /// unknown network is named in its refusal, so a credential in the network
    /// or the output root is refused while parsing, naming the flag and never
    /// the value.
    #[test]
    fn a_network_or_output_root_carrying_a_credential_is_refused_without_echoing_it() {
        for (flag, value, part, secret) in [
            (
                "--network",
                "https://u:p@gw.example",
                CredentialPart::Userinfo,
                "u:p",
            ),
            (
                "--network",
                "signet?token=s3cret",
                CredentialPart::Query,
                "s3cret",
            ),
            (
                "--network",
                "signet/u:s3cret@host.example",
                CredentialPart::AtInName,
                "s3cret",
            ),
            (
                "--out",
                "https://u:p@gw.example",
                CredentialPart::Userinfo,
                "u:p",
            ),
            ("--out", "/o?token=s3cret", CredentialPart::Query, "s3cret"),
            // A `://` after the credential is not a leading scheme's.
            (
                "--network",
                "signet?token=s3cret&r=a://b",
                CredentialPart::Query,
                "s3cret",
            ),
            (
                "--out",
                "out?token=s3cret&r=a://b",
                CredentialPart::Query,
                "s3cret",
            ),
            (
                "--out",
                "u:s3cret@host.example/o?r=a://b",
                CredentialPart::Userinfo,
                "s3cret",
            ),
        ] {
            let mut args = vec![
                "--network",
                "signet",
                "--gateway",
                "https://ipfs.example",
                "--out",
                "/o",
            ];
            let at = args.iter().position(|a| *a == flag).expect("the flag") + 1;
            args[at] = value;
            args.insert(0, "cas-fetch");
            let (error, printed) = refusal(&args, &[secret]);
            assert!(
                matches!(error, CaptureRunError::CredentialInValue { flag: ref f, part: p }
                    if f == flag && p == part),
                "{flag}: {error:?}"
            );
            assert!(
                printed.starts_with(&format!("Error: {flag} carries {part}: ")),
                "{printed}"
            );
        }

        // A plain output root still parses.
        let parsed = parse_cas_fetch(
            args_from_strings(&[
                "--network",
                "signet",
                "--gateway",
                "https://ipfs.example",
                "--out",
                "/data/fixtures/cas",
            ])
            .into_iter(),
        )
        .expect("a plain output root parses");
        assert!(
            matches!(parsed, Command::CasFetch { out: Some(ref o), .. } if o == &PathBuf::from("/data/fixtures/cas"))
        );

        // An output root is a local path, where an `@` is legitimate: only the
        // endpoint URLs refuse any `@`.
        let parsed = parse_cas_fetch(
            args_from_strings(&[
                "--network",
                "signet",
                "--gateway",
                "https://ipfs.example",
                "--out",
                "/data/u@corp/fixtures",
            ])
            .into_iter(),
        )
        .expect("an output root holding an `@` parses");
        assert!(
            matches!(parsed, Command::CasFetch { out: Some(ref o), .. } if o == &PathBuf::from("/data/u@corp/fixtures")),
            "{parsed:?}"
        );
    }

    /// onlyargs echoes a value that is not UTF-8 in its refusals (its string
    /// parser and an unknown argument), so `cas-fetch` refuses such a value,
    /// and an unrecognized argument that is not UTF-8, with a message that does
    /// not hold it. An output root is a path, not text: one that is not UTF-8
    /// is screened as the report prints it.
    #[cfg(unix)]
    #[test]
    fn a_cas_fetch_value_that_is_not_utf8_is_refused_without_echoing_it() {
        use std::os::unix::ffi::OsStringExt as _;
        let raw = || OsString::from_vec(b"https://u:p@gw.example/\xff".to_vec());
        let base =
            || args_from_strings(&["--network", "signet", "--gateway", "https://ipfs.example"]);
        for flag in ["--network", "--gateway"] {
            let mut args = base();
            let at = args.iter().position(|a| a == flag).expect("the flag") + 1;
            args[at] = raw();
            let error = parse_cas_fetch(args.into_iter()).expect_err("not UTF-8 is refused");
            assert!(
                matches!(error, CaptureRunError::ValueNotUtf8 { flag: ref f } if f == flag),
                "{flag}: {error:?}"
            );
            let rendered = format!("{} {error:?}", render(&error));
            assert!(!rendered.contains("u:p"), "{flag}: {rendered}");
        }

        let mut stray = base();
        stray.push(raw());
        let error = parse_cas_fetch(stray.into_iter()).expect_err("an unknown argument");
        assert!(
            matches!(error, CaptureRunError::ArgumentNotUtf8),
            "{error:?}"
        );
        assert!(!format!("{error} {error:?}").contains("u:p"), "{error:?}");

        let mut out = base();
        out.extend([OsString::from("--out"), raw()]);
        let error = parse_cas_fetch(out.into_iter()).expect_err("a credential in the path");
        assert!(
            matches!(error, CaptureRunError::CredentialInValue { ref flag, part: CredentialPart::Userinfo }
                if flag == "--out"),
            "{error:?}"
        );
        assert!(!format!("{error} {error:?}").contains("u:p"), "{error:?}");

        let mut plain = base();
        plain.extend([
            OsString::from("--out"),
            OsString::from_vec(b"/data/\xff".to_vec()),
        ]);
        let parsed = parse_cas_fetch(plain.into_iter()).expect("a non-UTF-8 output root parses");
        assert!(
            matches!(parsed, Command::CasFetch { out: Some(ref o), .. } if o.as_os_str().as_encoded_bytes() == b"/data/\xff"),
            "{parsed:?}"
        );
    }

    #[test]
    fn test_parse_capture_vector() {
        let parsed = Args::parse(args_from_strings(&[
            "capture",
            "--network",
            "mutinynet",
            "--vector",
            "mutinynet/k1/q5pqhkks",
        ]))
        .expect("a capture with a vector id parses");
        let Command::Capture {
            network, vector, ..
        } = parsed.command
        else {
            panic!("expected Capture");
        };
        assert_eq!(network, "mutinynet");
        assert_eq!(vector, Some("mutinynet/k1/q5pqhkks".to_string()));
    }

    #[test]
    fn test_capture_without_network_is_an_error() {
        let error = Args::parse(args_from_strings(&["capture"]))
            .expect_err("capture must not default a chain");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("--network")),
            "the missing-network error must name the flag: {error}"
        );
        assert!(
            render(&error).contains("--network"),
            "the displayed error must name the flag: {error}"
        );
    }

    #[test]
    fn test_parse_mint_command_defaults() {
        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--key-file",
            "k.hex",
            "--state-file",
            "s.json",
            "--bitcoind-url",
            "http://127.0.0.1:18443",
            "--bitcoind-auth",
            "polaruser:polarpass",
        ]))
        .expect("a fully-specified mint parses");
        let Command::Mint {
            scenario,
            network,
            esplora_url,
            bitcoind_url,
            bitcoind_auth,
            bitcoind_auth_file,
            key_file,
            state_file,
            fee,
            yes,
        } = parsed.command
        else {
            panic!("expected Mint");
        };
        assert_eq!(scenario, "clean");
        assert_eq!(network, "regtest");
        assert_eq!(esplora_url, None);
        assert_eq!(bitcoind_url, Some("http://127.0.0.1:18443".to_string()));
        assert_eq!(bitcoind_auth, Some("polaruser:polarpass".to_string()));
        assert_eq!(bitcoind_auth_file, None);
        assert_eq!(key_file, PathBuf::from("k.hex"));
        assert_eq!(state_file, PathBuf::from("s.json"));
        assert_eq!(fee, 1000);
        assert!(!yes);
    }

    #[test]
    fn test_parse_mint_fee_and_yes() {
        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "poisoned",
            "--network",
            "regtest",
            "--key-file",
            "k.hex",
            "--state-file",
            "s.json",
            "--fee",
            "2500",
            "--yes",
        ]))
        .expect("an explicit fee and --yes parse");
        let Command::Mint {
            scenario, fee, yes, ..
        } = parsed.command
        else {
            panic!("expected Mint");
        };
        assert_eq!(scenario, "poisoned");
        assert_eq!(fee, 2500);
        assert!(yes);
    }

    #[test]
    fn test_mint_without_network_is_an_error() {
        let error = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--key-file",
            "k.hex",
            "--state-file",
            "s.json",
        ]))
        .expect_err("mint must not default a chain");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("--network")),
            "the missing-network error must name the flag: {error}"
        );
    }

    #[test]
    fn test_mint_without_key_file_is_an_error() {
        let error = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--state-file",
            "s.json",
        ]))
        .expect_err("mint requires a key file");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("--key-file")),
            "the missing-key-file error must name the flag: {error}"
        );
    }

    #[test]
    fn test_describe_never_echoes_the_bitcoind_credential() {
        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--key-file",
            "k.hex",
            "--state-file",
            "s.json",
            "--bitcoind-auth",
            "polaruser:polarpass",
        ]))
        .expect("a mint with auth parses");
        let described = describe(&parsed.command);
        assert!(
            !described.contains("polarpass") && !described.contains("polaruser"),
            "the bitcoind credential must never be echoed: {described}"
        );
        assert!(
            described.contains("bitcoind-auth=<set on the command line>"),
            "presence of the credential is still reported, and so is the source that \
             put it in argv: {described}"
        );
    }

    /// A scratch directory unique to one test, removed by the test itself.
    fn scratch_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "chain-capture-main-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch directory is creatable");
        dir
    }

    /// A credential that would be conspicuous in any output that leaked it.
    const CREDENTIAL: &str = "rpcuser:s3cr3t-node-password";

    #[test]
    fn a_credential_file_is_read_trimmed_and_preferred_to_an_argv_value() {
        let dir = scratch_dir("auth-file");
        let path = dir.join("rpc.auth");
        std::fs::write(&path, format!("  {CREDENTIAL}\n")).expect("the file is writable");

        let parsed = Args::parse(args_from_strings(&[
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
            &path.display().to_string(),
        ]))
        .expect("a mint with a credential file parses");
        let Command::Mint {
            bitcoind_auth,
            bitcoind_auth_file,
            ..
        } = &parsed.command
        else {
            panic!("expected Mint");
        };
        assert_eq!(*bitcoind_auth, None, "no credential is in argv");
        assert_eq!(bitcoind_auth_file.as_deref(), Some(path.as_path()));

        let resolved = resolve_bitcoind_auth(bitcoind_auth.clone(), bitcoind_auth_file.clone())
            .expect("the credential file resolves");
        assert_eq!(
            resolved.as_ref().map(Secret::expose),
            Some(CREDENTIAL),
            "surrounding whitespace is not part of the credential"
        );
        assert_eq!(
            format!("{resolved:?}"),
            "Some(<redacted>)",
            "the resolved credential renders redacted, so it cannot reach a log \
             through a Debug on anything holding it"
        );

        // The session summary still reports presence and never the value, and it
        // says which source supplied it.
        let described = describe(&parsed.command);
        assert!(
            !described.contains("s3cr3t-node-password") && !described.contains("rpcuser"),
            "the credential must never be echoed: {described}"
        );
        assert!(
            described.contains("bitcoind-auth=<set from file>"),
            "the summary says the credential came from a file: {described}"
        );
        assert!(
            !described.contains("rpc.auth") && !described.contains("bitcoind-auth-file="),
            "the credential file is reported as present, never named: {described}"
        );

        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    #[test]
    fn a_credential_typed_as_the_auth_file_path_is_never_described_or_echoed() {
        // A bare password has no `:`, so no shape check on the path could tell
        // it from a file name; the path is simply never printed.
        for value in ["rpcuser:hunter2", "hunter2bare-pw"] {
            assert!(
                !std::path::Path::new(value).exists(),
                "{value} must not exist in the working directory, or it is read"
            );
            let parsed = Args::parse(args_from_strings(&[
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
            ]))
            .expect("a path is not inspected while parsing");
            let described = describe(&parsed.command);
            assert!(
                !described.contains("rpcuser") && !described.contains("hunter2"),
                "{value}: the credential must never be described: {described}"
            );
            assert!(
                described.contains("bitcoind-auth=<set from file>"),
                "{value}: presence is still reported: {described}"
            );

            let error = resolve_bitcoind_auth(None, Some(PathBuf::from(value)))
                .expect_err("no file by that name exists");
            assert!(
                matches!(error, CaptureRunError::CredentialFileUnreadable { .. }),
                "{value}: got {error:?}"
            );
            let printed = render(&error);
            let debug = format!("{error:?}");
            assert!(!printed.contains("hunter2"), "{value}: {printed}");
            assert!(!debug.contains("hunter2"), "{value}: {debug}");
        }
    }

    /// `Debug` on a parsed command reports the inline node credential, the
    /// credential file and the key file by presence only, so a `{:?}` never
    /// prints a secret typed into any of them; every other field shows as
    /// derived `Debug` would show it.
    #[test]
    fn a_parsed_command_debugs_without_its_secrets() {
        const PASTED_KEY: &str = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";
        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--bitcoind-auth",
            "rpcuser:hunter2",
            "--bitcoind-auth-file",
            "authfile-s3cret",
            "--key-file",
            PASTED_KEY,
            "--state-file",
            "s.json",
        ]))
        .expect("both credential sources parse; their ambiguity is refused later");
        let debug = format!("{parsed:?}");
        assert_eq!(
            debug,
            format!(
                "Args {{ command: Mint {{ scenario: \"clean\", network: \"regtest\", \
                 esplora_url: None, bitcoind_url: None, bitcoind_auth: <set>, \
                 bitcoind_auth_file: <set>, key_file: <set>, state_file: \"s.json\", \
                 fee: {DEFAULT_FEE_SATS}, yes: false }} }}"
            )
        );
        for secret in ["rpcuser", "hunter2", "s3cret", &PASTED_KEY[..16]] {
            assert!(!debug.contains(secret), "{secret}: {debug}");
            assert!(
                !format!("{:#?}", parsed.command).contains(secret),
                "{secret}"
            );
        }

        let parsed = Args::parse(args_from_strings(&[
            "mint",
            "--scenario",
            "clean",
            "--network",
            "regtest",
            "--key-file",
            "k.hex",
            "--state-file",
            "s.json",
        ]))
        .expect("a mint command parses");
        let debug = format!("{:?}", parsed.command);
        assert!(
            debug.contains("bitcoind_auth: <unset>, bitcoind_auth_file: <unset>, key_file: <set>"),
            "{debug}"
        );

        for (args, expected) in [
            (
                &[
                    "capture",
                    "--network",
                    "regtest",
                    "--vector",
                    "regtest/k1/x",
                ][..],
                "Capture { network: \"regtest\", esplora_url: None, vector: \
                 Some(\"regtest/k1/x\"), suite_root: None, out: None }",
            ),
            (
                &["cas-import", "--network", "regtest", "--blocks", "b"][..],
                "CasImport { network: \"regtest\", blocks: \"b\", out: None }",
            ),
            (
                &[
                    "cas-fetch",
                    "--network",
                    "signet",
                    "--gateway",
                    "https://ipfs.example",
                ][..],
                "CasFetch { network: \"signet\", gateway: \"https://ipfs.example\", out: None }",
            ),
        ] {
            let parsed = Args::parse(args_from_strings(args)).expect("the command parses");
            assert_eq!(format!("{:?}", parsed.command), expected);
        }
    }

    /// An operator may paste the minting key where `--key-file`'s path
    /// belongs. The session line does not name the key file, whatever its
    /// value, and still names the state file.
    #[test]
    fn the_key_file_path_is_never_described() {
        const PASTED_KEY: &str = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";
        for value in [PASTED_KEY, "keys/clean.hex"] {
            let parsed = Args::parse(args_from_strings(&[
                "mint",
                "--scenario",
                "clean",
                "--network",
                "regtest",
                "--key-file",
                value,
                "--state-file",
                "s.json",
            ]))
            .expect("a path is not inspected while parsing");
            assert!(
                matches!(&parsed.command, Command::Mint { key_file, .. } if key_file == &PathBuf::from(value)),
                "{value}: the path is kept for the session"
            );
            let described = describe(&parsed.command);
            assert_eq!(
                described,
                "mint (scenario=clean, network=regtest, esplora-url=<default>, \
                 bitcoind-url=<unset>, bitcoind-auth=<unset>, state-file=s.json, fee=1000, \
                 yes=false)",
                "{value}"
            );
        }
    }

    #[test]
    fn naming_the_credential_twice_is_refused_rather_than_resolved_silently() {
        let dir = scratch_dir("auth-both");
        let path = dir.join("rpc.auth");
        std::fs::write(&path, CREDENTIAL).expect("the file is writable");

        let error = resolve_bitcoind_auth(Some(CREDENTIAL.to_string()), Some(path.clone()))
            .expect_err("two credentials is an ambiguity, not a preference");
        assert!(
            matches!(error, CaptureRunError::AmbiguousBitcoindAuth),
            "expected AmbiguousBitcoindAuth, got {error:?}"
        );
        // Names the flags only: neither the file nor either credential.
        let printed = render(&error);
        let debug = format!("{error:?}");
        for leaked in ["rpc.auth", CREDENTIAL] {
            assert!(!printed.contains(leaked), "{leaked}: {printed}");
            assert!(!debug.contains(leaked), "{leaked}: {debug}");
        }

        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    #[test]
    fn an_unusable_credential_file_is_refused_naming_only_the_flag() {
        let dir = scratch_dir("auth-bad");
        let empty = dir.join("empty.auth");
        std::fs::write(&empty, "   \n").expect("the file is writable");

        let error = resolve_bitcoind_auth(None, Some(empty.clone()))
            .expect_err("an empty credential file is not a credential");
        assert!(
            matches!(error, CaptureRunError::CredentialFileEmpty),
            "got {error:?}"
        );
        let printed = render(&error);
        assert!(
            printed.starts_with("Error: --bitcoind-auth-file "),
            "{printed}"
        );
        assert!(!printed.contains("empty.auth"), "{printed}");
        assert!(!format!("{error:?}").contains("empty.auth"), "{error:?}");

        let absent = dir.join("absent.auth");
        let error = resolve_bitcoind_auth(None, Some(absent.clone()))
            .expect_err("a missing credential file is a failure, not an absent credential");
        assert!(
            matches!(error, CaptureRunError::CredentialFileUnreadable { .. }),
            "got {error:?}"
        );
        assert_eq!(error.to_string(), "--bitcoind-auth-file could not be read");
        let printed = render(&error);
        assert!(
            printed.starts_with("Error: --bitcoind-auth-file "),
            "{printed}"
        );
        assert!(
            printed.contains("  Caused by: "),
            "the I/O cause is kept as the source: {printed}"
        );
        assert!(!printed.contains("absent.auth"), "{printed}");
        assert!(!format!("{error:?}").contains("absent.auth"), "{error:?}");

        // With neither source, there is no credential and no failure: a chain
        // that mines itself needs none.
        assert!(
            resolve_bitcoind_auth(None, None)
                .expect("no credential is not an error")
                .is_none()
        );

        std::fs::remove_dir_all(&dir).expect("scratch directory is removable");
    }

    #[test]
    fn the_help_text_prefers_the_credential_file_and_names_the_argv_exposure() {
        // The flag stays for a disposable local chain, so the documentation is
        // what steers an operator on any other one.
        let help = HELP_TEXT;
        assert!(help.contains("--bitcoind-auth-file"), "{help}");
        assert!(
            help.contains("PREFERRED"),
            "the file form is marked as preferred: {help}"
        );
        assert!(
            help.contains("shell history") && help.contains("`ps`"),
            "the inline form's exposure is stated where an operator reads it: {help}"
        );
    }

    #[test]
    fn test_parse_no_command() {
        assert!(matches!(
            Args::parse(args_from_strings(&[])).expect_err("a command is required"),
            CaptureRunError::Cli(CliError::MissingRequired(_))
        ));
    }

    #[test]
    fn test_parse_unknown_command() {
        let error = Args::parse(args_from_strings(&["replay", "--network", "regtest"]))
            .expect_err("only the four subcommands exist");
        assert!(
            matches!(error, CaptureRunError::UnknownCommand),
            "{error:?}"
        );
        let printed = render(&error);
        assert!(
            ["`capture`", "`mint`", "`cas-import`", "`cas-fetch`"]
                .iter()
                .all(|name| printed.contains(name))
                && !printed.contains("replay"),
            "{printed}"
        );
        let error = Args::parse(args_from_strings(&[])).expect_err("a command is required");
        assert!(
            matches!(error, CaptureRunError::Cli(CliError::MissingRequired(ref m)) if m.contains("'cas-fetch'")),
            "{error}"
        );
    }

    #[test]
    fn test_parse_unknown_flag() {
        assert!(matches!(
            Args::parse(args_from_strings(&[
                "capture",
                "--network",
                "regtest",
                "--bogus"
            ]))
            .expect_err("an unknown flag is rejected"),
            CaptureRunError::UnknownFlag { ref flag } if flag == "--bogus"
        ));
    }

    /// The messages `main` prints for an error and its chain.
    fn printed_chain(error: &CaptureRunError) -> Vec<String> {
        error.sources().map(ToString::to_string).collect()
    }

    /// An I/O failure at any layer, and a vector sidecar that is not sidecar
    /// data, display their own message only: the underlying reason is the
    /// source, so `main` prints it once, as the last `Caused by:` line.
    #[test]
    fn cause_is_printed_once() {
        const REASON: &str = "the disk went away";
        let io = || std::io::Error::other(REASON);
        for (error, own) in [
            (CaptureRunError::Io(io()), "I/O error"),
            (
                CaptureRunError::Capture(capture::CaptureError::Fixture(
                    fixture::FixtureError::Io(io()),
                )),
                "I/O error",
            ),
            (
                CaptureRunError::Mint(mint::MintError::Io(io())),
                "I/O error",
            ),
        ] {
            let chain = printed_chain(&error);
            assert_eq!(
                chain.iter().filter(|m| m.contains(REASON)).count(),
                1,
                "{chain:?}"
            );
            assert_eq!(chain.last().map(String::as_str), Some(REASON), "{chain:?}");
            assert_eq!(chain[chain.len() - 2], own, "{chain:?}");
        }

        // A sidecar the core refuses prints the variant's message, then the
        // core's refusal, then serde_json's reason, once.
        let refusal = did_btcr2::document::SidecarData::from_json_value(serde_json::json!([]))
            .expect_err("an array is not sidecar data");
        let reason = std::error::Error::source(&refusal)
            .expect("serde_json's error")
            .to_string();
        let error = CaptureRunError::Capture(capture::CaptureError::Sidecar(refusal));
        let chain = printed_chain(&error);
        assert_eq!(
            chain.iter().filter(|m| m.contains(&reason)).count(),
            1,
            "{chain:?}"
        );
        assert_eq!(chain.last(), Some(&reason), "{chain:?}");
        assert_eq!(
            chain[chain.len() - 2],
            "the sidecar does not parse as sidecar data",
            "{chain:?}"
        );
        assert_eq!(
            chain[chain.len() - 3],
            "the vector's `resolutionOptions.sidecar` is not sidecar data the resolver accepts",
            "{chain:?}"
        );
    }
}
