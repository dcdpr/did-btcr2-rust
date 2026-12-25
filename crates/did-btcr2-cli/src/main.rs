//! `did-btcr2` — command-line client for the `did:btcr2` DID method.
//!
//! This binary is a thin shell over the `did-btcr2-client` facade. It parses
//! subcommands and loads input (DIDs, patch files, secret
//! keys) and then dispatches into [`did_btcr2_client::Client`], which owns all
//! operation composition: the resolver FSM loop, beacon funding, fee resolution,
//! and broadcast. The CLI carries NO FSM pump, no UTXO/fee math, and no
//! announce/broadcast logic of its own; the sans-I/O core (`did-btcr2`) makes no
//! network calls, and all HTTP lives behind the facade's transport seam.

#![forbid(unsafe_code)]

use did_btcr2::{
    MinConf, ResolutionResult,
    document::{IntermediateDocument, SidecarData},
};
use did_btcr2_client::{
    BtcTransport, Client, ContentSource, Fee, IpfsGateway, ResolutionOptions, UreqTransport,
};
use error_iter::ErrorIter as _;
use onlyargs::{CliError, traits::*};
use onlyerror::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod keyload;

use keyload::KeySource;

/// CLI subcommands. `resolve` reads a DID; `update`/`deactivate` write a beacon
/// announcement. Each variant is one match arm in `run()` that builds a
/// [`Client`] and dispatches into the facade.
#[derive(Debug)]
enum Command {
    Create {
        network: Option<String>,
        key_file: Option<PathBuf>,
        key_stdin: bool,
        generate: bool,
        /// External (`x1`) creation: an externally-authored intermediate DID
        /// document. Mutually exclusive with `--generate`/key sources (this mode
        /// consumes NO signing key).
        intermediate_document: Option<PathBuf>,
        /// Write a ready-to-use `{"genesisDocument": ..}` sidecar for
        /// `resolve --sidecar` to this path (external mode only).
        sidecar_out: Option<PathBuf>,
    },
    Resolve {
        did: String,
        network: Option<String>,
        esplora_url: Option<String>,
        /// `--ipfs-gateway <url>`: the IPFS gateway base URL, already checked
        /// and normalized by the client's gateway rule.
        ipfs_gateway: Option<String>,
        sidecar: Option<PathBuf>,
        /// `--min-conf <n>`: confirmations a beacon signal needs before the
        /// resolver processes it (the resolver's default of six when absent).
        min_conf: Option<MinConf>,
    },
    Update {
        did: String,
        patch: PathBuf,
        vm_id: Option<String>,
        key_file: Option<PathBuf>,
        key_stdin: bool,
        beacon_key_file: Option<PathBuf>,
        beacon_key_stdin: bool,
        fee: FeeArg,
        change: Option<String>,
        beacon: Option<String>,
        dry_run: bool,
        yes: bool,
        network: Option<String>,
        esplora_url: Option<String>,
        /// `--ipfs-gateway <url>`: the IPFS gateway base URL, already checked
        /// and normalized by the client's gateway rule.
        ipfs_gateway: Option<String>,
        sidecar: Option<PathBuf>,
        /// Write the merged wire `SidecarData` (input `--sidecar` chain + the
        /// newly-signed update) to this path AFTER a successful broadcast, for
        /// a later `resolve --sidecar`. Content fetched through
        /// `--ipfs-gateway` is not in it, so that resolve needs the gateway too.
        sidecar_out: Option<PathBuf>,
        /// `--min-conf <n>` for the resolve the update is built against.
        min_conf: Option<MinConf>,
    },
    Deactivate {
        did: String,
        vm_id: Option<String>,
        key_file: Option<PathBuf>,
        key_stdin: bool,
        beacon_key_file: Option<PathBuf>,
        beacon_key_stdin: bool,
        fee: FeeArg,
        change: Option<String>,
        beacon: Option<String>,
        dry_run: bool,
        yes: bool,
        network: Option<String>,
        esplora_url: Option<String>,
        /// `--ipfs-gateway <url>`: the IPFS gateway base URL, already checked
        /// and normalized by the client's gateway rule.
        ipfs_gateway: Option<String>,
        sidecar: Option<PathBuf>,
        /// Write the merged wire `SidecarData` (input `--sidecar` chain + the
        /// newly-signed deactivation update) to this path AFTER a successful
        /// broadcast, for a later `resolve --sidecar`. Content fetched through
        /// `--ipfs-gateway` is not in it, so that resolve needs the gateway too.
        sidecar_out: Option<PathBuf>,
        /// `--min-conf <n>` for the resolve the deactivation is built against.
        min_conf: Option<MinConf>,
    },
}

/// How the broadcast fee is specified on the command line: an absolute sat
/// amount (`--fee`), a sat/vB rate (`--feerate`), or unset (a built-in default
/// absolute fee).
#[derive(Debug, Clone, PartialEq)]
enum FeeArg {
    /// `--fee <sats>`: an absolute fee in satoshis.
    Absolute(u64),
    /// `--feerate <sat/vB>`: a fee rate.
    Rate(f64),
    /// Neither flag supplied: use the built-in default absolute fee.
    Default,
}

impl FeeArg {
    /// The built-in default absolute fee (sats) when neither `--fee` nor
    /// `--feerate` is given. A conservative fixed amount for the small,
    /// single-input singleton announce tx.
    const DEFAULT_ABSOLUTE_SATS: u64 = 1_000;

    /// Convert to the facade's [`Fee`] model.
    fn to_fee(&self) -> Fee {
        match self {
            FeeArg::Absolute(n) => Fee::Absolute(*n),
            FeeArg::Rate(r) => Fee::Rate(*r),
            FeeArg::Default => Fee::Absolute(Self::DEFAULT_ABSOLUTE_SATS),
        }
    }
}

/// Parsed command-line arguments. Subcommand options are subcommand-scoped
/// so there are no global config flags.
#[derive(Debug)]
struct Args {
    command: Command,
}

/// The value `--beacon` selected with: the one given, or the default when
/// the flag is omitted. Its `Display` is how the refusals name it: quoted
/// and escaped as a Rust string literal, so a control character in the
/// value is printed as its escape, and a fragment id such as `"#dup"` can be
/// pasted back into a shell without starting a comment.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BeaconRequest {
    /// `--beacon <value>` as given.
    Given(String),
    /// No `--beacon`: select as for `--beacon P2WPKH`.
    Default,
}

impl BeaconRequest {
    /// The value selected with.
    fn value(&self) -> &str {
        match self {
            Self::Given(value) => value,
            Self::Default => "P2WPKH",
        }
    }
}

impl std::fmt::Display for BeaconRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Given(value) => write!(f, "{value:?}"),
            Self::Default => write!(f, "{:?} (the default)", self.value()),
        }
    }
}

/// Top-level CLI error. Argument parsing, the DID parse, key loading, JSON
/// (de)serialization, file I/O, and every facade call flow through here to
/// stderr + a nonzero exit; the CLI never panics on these.
#[derive(Debug, Error)]
enum CliRunError {
    /// Argument parsing error.
    #[error("invalid command-line arguments")]
    Cli(#[from] CliError),

    /// Invalid DID identifier: `INVALID_DID`, or `METHOD_NOT_SUPPORTED` for
    /// another method. Built explicitly where a DID is parsed, with no
    /// `From`, so no other core error can be reported as a DID parse.
    /// Its message is fixed; the spec error is the source.
    #[error("invalid or unsupported DID")]
    DidParse(#[source] did_btcr2::error::Btcr2Error),

    /// An error from the `did-btcr2-client` facade (resolve/update/deactivate:
    /// transport, funding, broadcast, or a core composition error).
    #[error("the operation failed")]
    Client(#[from] did_btcr2_client::Error),

    /// Secret-key loading error (file/stdin/env, hex decode, key validity).
    #[error("the secret key could not be loaded")]
    Key(#[from] keyload::KeyError),

    /// JSON (de)serialization error (patch or intermediate document parse, or output build).
    #[error("JSON (de)serialization failed")]
    Json(#[from] serde_json::Error),

    /// The `--patch` file repeats a member name inside an object, so its text
    /// could mean something other than what it parses to (RFC 8785 §3.1).
    #[error("--patch repeats the member name at `{pointer}`")]
    PatchRepeatsMember {
        /// RFC 6901 JSON Pointer to the repeated member.
        pointer: String,
    },

    /// I/O error (opening the sidecar/patch file, prompting on stdin).
    #[error("I/O error")]
    Io(#[from] std::io::Error),

    /// A write/flush to stdout failed (e.g. the downstream reader closed the
    /// pipe). Kept distinct from `Io` so `main()` can map ONLY a stdout
    /// `BrokenPipe` to a clean exit — a closed stdin/file stays `Io` and a
    /// failure. No `#[from]`: the stdout display sites map into it explicitly.
    #[error("stdout write failed: {0}")]
    StdoutClosed(std::io::Error),

    /// `--key-stdin` (or `--beacon-key-stdin`) was combined with an interactive
    /// broadcast confirm: both would read stdin, so the key and the y/N answer
    /// cannot be disambiguated. Pass `--yes` (to skip the prompt) or use
    /// `--key-file` instead.
    #[error(
        "--key-stdin cannot be combined with an interactive confirm prompt; pass --yes or use --key-file"
    )]
    StdinConflict,

    /// `create` was given both `--generate` and a key source
    /// (`--key-file`/`--key-stdin`/`DIDBTCR2_KEY`). The two key modes are
    /// mutually exclusive: `--generate` mints a fresh secret, while a key source
    /// derives the public key from a secret you already hold.
    #[error(
        "use either --generate or a key source (--key-file/--key-stdin/DIDBTCR2_KEY), not both"
    )]
    CreateKeySourceConflict,

    /// The `--patch` file is not an RFC 6902 JSON Patch: an operation in it is
    /// not a JSON object (RFC 6902 §3). An input-file failure, so it carries
    /// no specification code: the `PatchShapeError` is deliberately not a
    /// source, so the code walk never reaches it.
    #[error("--patch is not an RFC 6902 JSON Patch: {0}")]
    PatchRefused(did_btcr2::PatchShapeError),

    /// The `--patch` file is not UTF-8, so it is not JSON text (RFC 8259
    /// §8.1). An input-file failure, so it carries no specification code; the
    /// UTF-8 decoder's error is the source and quotes none of the file.
    #[error("--patch is not JSON: it is not UTF-8 text")]
    PatchNotUtf8(#[source] std::str::Utf8Error),

    /// `--change` was given for a DID whose network has no Bitcoin network (a
    /// custom network), so the change address cannot be checked against it.
    /// An input refusal: it carries no specification code.
    #[error("--change cannot be checked: the DID's network {0:?} has no Bitcoin network")]
    ChangeWithoutBitcoinNetwork(did_btcr2::identifier::Network),

    /// The `--sidecar` input holds an update announced for a later version
    /// than a fresh resolution returns: its announcement is not processed yet
    /// (unconfirmed, or below `--min-conf`). A DID controller MUST NOT
    /// announce now (did-btcr2/src/operations/update.md:63): a second update
    /// would reuse that `targetVersionId` and, once both confirm, every
    /// resolver raises LATE_PUBLISHING for the DID. Removing the update from
    /// the sidecar is not a way out: if its signal confirms later, the same
    /// failure follows.
    #[error(
        "the sidecar holds an update for targetVersionId {announced} (update hash {update_hash}), but a fresh resolution returns versionId {resolved}: that update's announcement is not processed yet; wait until its beacon signal has {min_conf} confirmations, then run this command again; a sidecar for another DID also trips this check"
    )]
    UnprocessedAnnouncement {
        /// The `versionId` the fresh resolution returned.
        resolved: u64,
        /// The highest `targetVersionId` in the `--sidecar` input.
        announced: u64,
        /// Lowercase hex of that update's JSON Document Hash: the 32 bytes
        /// its beacon signal's OP_RETURN carries.
        update_hash: String,
        /// The confirmations the resolution required: `--min-conf`, or
        /// `ResolutionOptions::DEFAULT_MIN_CONF` when the flag is absent.
        min_conf: u64,
    },

    /// `--beacon` names no beacon of the resolved document: no beacon of any
    /// type with that address type, or no service with that id.
    #[error("no beacon in the resolved document matches --beacon {requested}")]
    NoMatchingBeacon {
        /// The `--beacon` value, or the default when the flag is omitted.
        requested: BeaconRequest,
    },

    /// `--beacon` matches more than one beacon of the resolved document, so
    /// the CLI does not guess which one announces. The message lists the
    /// matching ids and gives no advice: a document that declares one id
    /// more than once lists it more than once, and no value names one of
    /// those beacons.
    #[error("--beacon {requested} matches more than one beacon: {ids}")]
    AmbiguousBeacon {
        /// The `--beacon` value, or the default when the flag is omitted.
        requested: BeaconRequest,
        /// The matching service ids, resolved against the document's DID so
        /// each can be passed back to `--beacon`, each quoted and escaped as a
        /// Rust string literal (the ids come from the document), joined with
        /// `, `.
        ids: String,
    },

    /// `--esplora-url` names a URL request URIs cannot be formed from. The
    /// reason is the source, and neither names the URL, which may carry a
    /// credential. An operator fault: it carries no specification code.
    #[error("--esplora-url <url> is refused")]
    EsploraUrl(#[source] did_btcr2_client::EsploraUrlRefusal),

    /// `--ipfs-gateway` names a URL the client's gateway rule refuses. The
    /// reason is the source, and neither names the URL, which may carry a
    /// credential. Refused while the arguments are parsed.
    #[error("--ipfs-gateway <url> is refused")]
    IpfsGateway(#[source] did_btcr2_client::GatewayUrlError),

    /// `--min-conf` names no `minConf`: it is not ASCII digits that do not
    /// start with `0`, or is above 2^53 - 1. The rule it breaks is the source.
    /// Refused while the arguments are parsed.
    #[error("--min-conf <n> is refused")]
    MinConf(#[source] did_btcr2::options::MinConfError),

    /// The value of a URL flag or of `--min-conf` is not UTF-8. It is refused
    /// unread and never echoed, since a URL may carry a credential.
    #[error("{flag} takes a value in UTF-8; the value given is not, and it is not echoed")]
    NotUtf8 {
        /// The flag, as typed.
        flag: &'static str,
    },

    /// An unrecognized argument that looks like a URL: a URL glued to its
    /// flag with `=`, or a stray URL. Refused without echo, since it may
    /// carry a credential; any other unrecognized argument is
    /// `CliError::Unknown`, which names it.
    #[error(
        "an unrecognized argument looks like a URL and is not echoed; pass a URL as the value after its flag, as in --esplora-url <url> or --ipfs-gateway <url>"
    )]
    UrlArgument,

    /// The first argument after the global flags names no command.
    #[error("unknown command; expected create, resolve, update or deactivate")]
    UnknownCommand,
}

/// Print `text` to stdout and exit 0, as `--help` and `--version` do in
/// clap and the GNU tools. A closed stdout (`did-btcr2 --help | head -1`)
/// is not an error here: there is nothing left to do but exit. `text` ends
/// in its own newline, so none is added.
fn print_and_exit(text: &str) -> ! {
    let mut stdout = std::io::stdout().lock();
    let _ = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush());
    std::process::exit(0);
}

/// The command line is parsed here rather than through `onlyargs::OnlyArgs`,
/// whose `parse` can only return `CliError`: this binary's own refusals (a
/// URL flag's or `--min-conf`'s value that is refused or not UTF-8, an
/// unrecognized argument that looks like a URL, an unknown command) are typed `CliRunError`
/// variants, never laundered through a `CliError` variant that would
/// misdescribe them. onlyargs' value parsers and its `CliError` serve the
/// rest.
impl Args {
    // The version names the binary, did-btcr2, not the package;
    // onlyargs::impl_version!() names the package, so it does not apply here.
    const VERSION: &'static str = concat!(
        env!("CARGO_BIN_NAME"),
        " v",
        env!("CARGO_PKG_VERSION"),
        "\n"
    );

    /// The help prints every flag of every command. A command's section
    /// starts at a line indented by exactly two spaces whose first word is the
    /// command; a flag line starts with `--` after its indentation and names
    /// its flags before the description column; no description line may start
    /// with `--`. The test that compares these flags with the README reads
    /// that layout.
    const HELP: &'static str = concat!(
        env!("CARGO_BIN_NAME"),
        " v",
        env!("CARGO_PKG_VERSION"),
        "\n",
        "Command-line client for the did:btcr2 DID method.\n\n",
        "Usage:\n  did-btcr2 [flags] <command> [command args]\n",
        "\nFlags:\n",
        "  -h --help     Show this help message.\n",
        "  -V --version  Show the application version.\n",
        "\nCommands:\n",
        "  create                       Mint a did:btcr2 document OFFLINE and print\n",
        "                               it. No broadcast; no network calls. Prints the\n",
        "                               DID identifier and the document as JSON.\n",
        "                               Key-based (default) mints a k1 DID; external\n",
        "                               (--intermediate-document) mints an x1 DID.\n",
        "    --generate                  Mint a fresh secp256k1 key; the generated\n",
        "                                secret is printed (store it — it controls\n",
        "                                the DID).\n",
        "    --key-file <file>           Derive the pubkey from this secret key file\n",
        "                                (raw 32-byte lowercase hex); no secret echoed.\n",
        "    --key-stdin                 Read that secret key from stdin instead\n",
        "                                (or set DIDBTCR2_KEY).\n",
        "    --intermediate-document <f> Mint an external x1 DID from this\n",
        "                                externally-authored intermediate document.\n",
        "                                Consumes NO signing key (mutually exclusive\n",
        "                                with --generate/--key-file/--key-stdin). The\n",
        "                                x1 DID is not deterministically resolvable.\n",
        "    --sidecar-out <file>        (external mode) Write a {\"genesisDocument\":..}\n",
        "                                sidecar for a later `resolve --sidecar <file>`.\n",
        "                                An OUTPUT, distinct from resolve's --sidecar.\n",
        "    --network <net>             Network: testnet (default), testnet4, signet,\n",
        "                                mainnet, mutinynet, or regtest.\n",
        "\n",
        "  resolve <did>                Resolve a did:btcr2 identifier and print the\n",
        "                               DID resolution result as JSON.\n",
        "    --network <net>             Network: mainnet, signet, testnet, testnet4,\n",
        "                                mutinynet, or regtest. Defaults to the network\n",
        "                                the DID is anchored to; a flag naming another\n",
        "                                chain is an error.\n",
        "    --esplora-url <url>         Esplora base URL override (no trailing slash;\n",
        "                                required for regtest).\n",
        "    --ipfs-gateway <url>        IPFS gateway for a genesis document or updates\n",
        "                                held only in CAS: a base URL serving\n",
        "                                /ipfs/<cid>?format=raw, without the /ipfs\n",
        "                                path and with no credential, query or\n",
        "                                fragment. None by default. Name an IPFS\n",
        "                                gateway, which other resolvers can read.\n",
        "    --sidecar <file>            Path to a sidecar data JSON file. Required\n",
        "                                for a DID with an SMT beacon signal: its SMT\n",
        "                                Proofs come only from the sidecar.\n",
        "    --min-conf <n>              Confirmations a beacon signal needs before it\n",
        "                                is processed (default 6; must be at least 1).\n",
        "\n",
        "  update <did>                 Update a did:btcr2 document via a beacon signal.\n",
        "    --patch <file.json>         REQUIRED. RFC-6902 JSON Patch to apply.\n",
        "    --vm <id>                   Verification method id to sign with\n",
        "                                (default: <did>#initialKey).\n",
        "    --key-file <file>           Secret key file (raw 32-byte lowercase hex).\n",
        "    --key-stdin                 Read the secret key from stdin.\n",
        "                                (or set DIDBTCR2_KEY)\n",
        "    --beacon-key-file <file>    Beacon secret key file (defaults to the key).\n",
        "    --beacon-key-stdin          Read the beacon secret key from stdin.\n",
        "                                (or set DIDBTCR2_BEACON_KEY)\n",
        "    --fee <sats>                Absolute fee in satoshis.\n",
        "    --feerate <sat/vB>          Fee rate (single-input only).\n",
        "    --change <addr>             Change address (defaults to the beacon address).\n",
        "    --beacon <type|id>          Beacon to announce on: P2PKH, P2WPKH or P2TR\n",
        "                                (any case) names the Singleton beacon with that\n",
        "                                address type; with none, a CAS or SMT beacon of\n",
        "                                that type is selected and refused by its beacon\n",
        "                                type. A service id (#initialP2WPKH or the full\n",
        "                                DID URL) names that service.\n",
        "                                Default: P2WPKH.\n",
        "    --dry-run                   Build and print the tx without broadcasting.\n",
        "    --yes                       Skip the broadcast confirm prompt.\n",
        "    --sidecar-out <file>        After a broadcast, write the --sidecar input\n",
        "                                plus the new update to this file, for a later\n",
        "                                `resolve --sidecar <file>`. Content fetched\n",
        "                                through --ipfs-gateway is not written, so that\n",
        "                                resolve of a DID with content held only in\n",
        "                                CAS needs the same gateway.\n",
        "    --network / --esplora-url / --ipfs-gateway / --sidecar / --min-conf   As for resolve.\n",
        "\n",
        "  deactivate <did>             Deactivate a did:btcr2 document via a beacon\n",
        "                               signal. Takes no patch.\n",
        "    --vm / --key-file / --key-stdin   As for update.\n",
        "    --beacon-key-file / --beacon-key-stdin   As for update.\n",
        "    --fee / --feerate / --change / --beacon   As for update.\n",
        "    --dry-run / --yes / --sidecar-out   As for update.\n",
        "    --network / --esplora-url / --ipfs-gateway / --sidecar / --min-conf   As for resolve.\n",
    );

    fn help() -> ! {
        print_and_exit(Self::HELP)
    }

    fn version() -> ! {
        print_and_exit(Self::VERSION)
    }

    fn parse(args: Vec<OsString>) -> Result<Self, CliRunError> {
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
                Some("--") => break,
                Some(s) if !s.starts_with('-') => {
                    positional_args.push(arg);
                    positional_args.extend(args);
                    break;
                }
                _ => return Err(unknown_argument(arg)),
            }
        }

        if positional_args.is_empty() {
            return Err(CliError::MissingRequired(String::from(
                "A command is required ('create', 'resolve', 'update', or 'deactivate')",
            ))
            .into());
        }

        let subcommand = positional_args[0].to_string_lossy().to_string();
        let sub_args = positional_args.into_iter().skip(1);

        let command = match subcommand.as_ref() {
            "create" => parse_create(sub_args)?,
            "resolve" => parse_resolve(sub_args)?,
            "update" => parse_write(sub_args, WriteKind::Update)?,
            "deactivate" => parse_write(sub_args, WriteKind::Deactivate)?,
            _ => return Err(CliRunError::UnknownCommand),
        };

        Ok(Self { command })
    }
}

/// Parse the `create` subcommand.
///
/// Two creation modes:
/// - key-based (default): `--network <net>`, the key-input trio (`--key-file
///   <path>` / `--key-stdin`, with `DIDBTCR2_KEY` consulted at run time), and
///   `--generate`.
/// - external (`x1`): `--intermediate-document <file>` mints an `x1` DID from an
///   externally-authored intermediate document and consumes NO signing key
///   (combining it with `--generate` or any key source is a conflict).
///   `--sidecar-out <file>` optionally writes a `{"genesisDocument": ..}` sidecar
///   for a later `resolve --sidecar <file>`.
///
/// There is NO positional `<did>` and NO `--key <hex>` arm (argv-secret hygiene).
/// `--sidecar-out` is an OUTPUT distinct from resolve's `--sidecar` INPUT; other
/// funding/broadcast flags (`--esplora-url`, `--ipfs-gateway`, `--patch`,
/// `--fee`, …) do not apply to the offline `create` and are rejected as
/// Unknown; an argument that looks like a URL is refused without being echoed
/// ([`unknown_argument`]).
fn parse_create(mut sub_args: impl Iterator<Item = OsString>) -> Result<Command, CliRunError> {
    let mut network: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut key_stdin = false;
    let mut generate = false;
    let mut intermediate_document: Option<PathBuf> = None;
    let mut sidecar_out: Option<PathBuf> = None;
    while let Some(arg) = sub_args.next() {
        match arg.to_str() {
            Some(p @ "--network") => network = Some(sub_args.next().parse_str(p)?),
            Some(p @ "--key-file") => key_file = Some(sub_args.next().parse_path(p)?),
            Some("--key-stdin") => key_stdin = true,
            Some("--generate") => generate = true,
            Some(p @ "--intermediate-document") => {
                intermediate_document = Some(sub_args.next().parse_path(p)?)
            }
            Some(p @ "--sidecar-out") => sidecar_out = Some(sub_args.next().parse_path(p)?),
            _ => return Err(unknown_argument(arg)),
        }
    }
    Ok(Command::Create {
        network,
        key_file,
        key_stdin,
        generate,
        intermediate_document,
        sidecar_out,
    })
}

/// The value after a flag, as UTF-8 text. A missing value is
/// `CliError::MissingValue`; a value that is not UTF-8 is
/// [`CliRunError::NotUtf8`], refused unread and never echoed, since it may
/// carry a credential (onlyargs' own parser would quote it).
fn flag_text(flag: &'static str, value: Option<OsString>) -> Result<String, CliRunError> {
    value
        .ok_or_else(|| CliError::MissingValue(flag.to_string()))?
        .into_string()
        .map_err(|_| CliRunError::NotUtf8 { flag })
}

/// `--ipfs-gateway <url>`: the value, checked by the client's gateway rule
/// ([`did_btcr2_client::ipfs_gateway_base_url`]) while parsing and returned
/// normalized. A refusal is [`CliRunError::IpfsGateway`], naming the flag
/// and why, never the value, which may carry a credential.
fn gateway_flag(value: Option<OsString>) -> Result<String, CliRunError> {
    let text = flag_text("--ipfs-gateway", value)?;
    did_btcr2_client::ipfs_gateway_base_url(&text).map_err(CliRunError::IpfsGateway)
}

/// `--min-conf <n>`: the value, by the string rule of the `minConf` resolution
/// option (did-btcr2/src/data-structures.md:346), which is the core's
/// [`MinConf`] parser. A refusal is [`CliRunError::MinConf`], naming the flag
/// and the rule, never the value.
fn min_conf_flag(value: Option<OsString>) -> Result<MinConf, CliRunError> {
    let text = flag_text("--min-conf", value)?;
    text.parse().map_err(CliRunError::MinConf)
}

/// An unrecognized argument, refused. One that looks like a URL
/// (`--ipfs-gateway=<url>`, `--esplora-url=<url>` or a stray URL) is
/// [`CliRunError::UrlArgument`], refused without echo, since it may carry a
/// credential; any other is `CliError::Unknown`, which names it.
fn unknown_argument(arg: OsString) -> CliRunError {
    let text = arg.to_string_lossy();
    if text.contains("://")
        || text.starts_with("--ipfs-gateway=")
        || text.starts_with("--esplora-url=")
    {
        return CliRunError::UrlArgument;
    }
    CliRunError::Cli(CliError::Unknown(arg))
}

/// Map a `--network` string to a [`did_btcr2::identifier::Network`] for
/// `create`, which has no DID to derive the network from.
///
/// `None` is the `create` default (testnet, `TestnetV3`). The name table lives
/// in the client ([`did_btcr2_client::network_from_name`]) so the CLI and the
/// facade cannot drift; an unrecognized name is its typed
/// [`did_btcr2_client::Error::UnknownNetwork`] (surfaced via
/// `CliRunError::Client`), never laundered through another variant.
fn network_from_str(network: Option<&str>) -> Result<did_btcr2::identifier::Network, CliRunError> {
    match network {
        None => Ok(did_btcr2::identifier::Network::TestnetV3),
        Some(name) => did_btcr2_client::network_from_name(name).map_err(CliRunError::Client),
    }
}

/// Which key the offline `create` uses: a freshly generated keypair
/// (`--generate`) or a public key derived from a supplied secret (the key-input
/// trio). The two are mutually exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreateKeyMode {
    /// `--generate`: mint a fresh keypair; print the generated secret.
    Generate,
    /// A key source was supplied: derive the public key from it; no secret
    /// echoed.
    Supplied,
}

/// Decide the key mode for `create` from the two boolean inputs, keeping the
/// conflict/missing-source logic in one pure, directly-testable place.
///
/// - both `--generate` and a key source → [`CliRunError::CreateKeySourceConflict`].
/// - neither → the typed missing-source error (reusing
///   [`keyload::KeyError::MissingSource`] so the wording matches
///   `update`/`deactivate`).
fn resolve_create_key_mode(
    generate: bool,
    key_source_given: bool,
) -> Result<CreateKeyMode, CliRunError> {
    match (generate, key_source_given) {
        (true, true) => Err(CliRunError::CreateKeySourceConflict),
        (true, false) => Ok(CreateKeyMode::Generate),
        (false, true) => Ok(CreateKeyMode::Supplied),
        (false, false) => Err(CliRunError::Key(keyload::KeyError::MissingSource(
            "DIDBTCR2_KEY",
        ))),
    }
}

/// Parse the `resolve` subcommand.
fn parse_resolve(mut sub_args: impl Iterator<Item = OsString>) -> Result<Command, CliRunError> {
    let mut did: Option<String> = None;
    let mut network: Option<String> = None;
    let mut esplora_url: Option<String> = None;
    let mut ipfs_gateway: Option<String> = None;
    let mut sidecar: Option<PathBuf> = None;
    let mut min_conf: Option<MinConf> = None;
    while let Some(arg) = sub_args.next() {
        match arg.to_str() {
            Some(p @ "--network") => network = Some(sub_args.next().parse_str(p)?),
            Some("--esplora-url") => {
                esplora_url = Some(flag_text("--esplora-url", sub_args.next())?)
            }
            Some("--ipfs-gateway") => ipfs_gateway = Some(gateway_flag(sub_args.next())?),
            Some(p @ "--sidecar") => sidecar = Some(sub_args.next().parse_path(p)?),
            Some("--min-conf") => min_conf = Some(min_conf_flag(sub_args.next())?),
            Some(s) if !s.starts_with('-') => {
                if did.is_some() {
                    return Err(unknown_argument(arg));
                }
                did = Some(s.to_string());
            }
            _ => return Err(unknown_argument(arg)),
        }
    }
    Ok(Command::Resolve {
        did: did.ok_or_else(|| CliError::MissingRequired("did".to_string()))?,
        network,
        esplora_url,
        ipfs_gateway,
        sidecar,
        min_conf,
    })
}

/// Which write subcommand is being parsed (they share a flag set).
#[derive(Debug, Clone, Copy)]
enum WriteKind {
    Update,
    Deactivate,
}

/// Parse the `update` / `deactivate` subcommands. They share a flag set, except
/// `--patch`: `update` requires it, and `deactivate`, which applies no patch,
/// refuses it as an unknown argument rather than ignore it.
fn parse_write(
    mut sub_args: impl Iterator<Item = OsString>,
    kind: WriteKind,
) -> Result<Command, CliRunError> {
    let mut did: Option<String> = None;
    let mut patch: Option<PathBuf> = None;
    let mut vm_id: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut key_stdin = false;
    let mut beacon_key_file: Option<PathBuf> = None;
    let mut beacon_key_stdin = false;
    let mut fee = FeeArg::Default;
    let mut change: Option<String> = None;
    let mut beacon: Option<String> = None;
    let mut dry_run = false;
    let mut yes = false;
    let mut network: Option<String> = None;
    let mut esplora_url: Option<String> = None;
    let mut ipfs_gateway: Option<String> = None;
    let mut sidecar: Option<PathBuf> = None;
    let mut sidecar_out: Option<PathBuf> = None;
    let mut min_conf: Option<MinConf> = None;

    while let Some(arg) = sub_args.next() {
        match arg.to_str() {
            Some(p @ "--patch") if matches!(kind, WriteKind::Update) => {
                patch = Some(sub_args.next().parse_path(p)?)
            }
            Some(p @ "--vm") => vm_id = Some(sub_args.next().parse_str(p)?),
            Some(p @ "--key-file") => key_file = Some(sub_args.next().parse_path(p)?),
            Some("--key-stdin") => key_stdin = true,
            Some(p @ "--beacon-key-file") => beacon_key_file = Some(sub_args.next().parse_path(p)?),
            Some("--beacon-key-stdin") => beacon_key_stdin = true,
            Some(p @ "--fee") => fee = FeeArg::Absolute(sub_args.next().parse_int::<u64, _>(p)?),
            Some(p @ "--feerate") => fee = FeeArg::Rate(sub_args.next().parse_float::<f64, _>(p)?),
            Some(p @ "--change") => change = Some(sub_args.next().parse_str(p)?),
            Some(p @ "--beacon") => beacon = Some(sub_args.next().parse_str(p)?),
            Some("--dry-run") => dry_run = true,
            Some("--yes") => yes = true,
            Some(p @ "--network") => network = Some(sub_args.next().parse_str(p)?),
            Some("--esplora-url") => {
                esplora_url = Some(flag_text("--esplora-url", sub_args.next())?)
            }
            Some("--ipfs-gateway") => ipfs_gateway = Some(gateway_flag(sub_args.next())?),
            Some(p @ "--sidecar") => sidecar = Some(sub_args.next().parse_path(p)?),
            Some(p @ "--sidecar-out") => sidecar_out = Some(sub_args.next().parse_path(p)?),
            Some("--min-conf") => min_conf = Some(min_conf_flag(sub_args.next())?),
            Some(s) if !s.starts_with('-') => {
                if did.is_some() {
                    return Err(unknown_argument(arg));
                }
                did = Some(s.to_string());
            }
            _ => return Err(unknown_argument(arg)),
        }
    }

    let did = did.ok_or_else(|| CliError::MissingRequired("did".to_string()))?;
    match kind {
        WriteKind::Update => {
            let patch = patch.ok_or_else(|| CliError::MissingRequired("--patch".to_string()))?;
            Ok(Command::Update {
                did,
                patch,
                vm_id,
                key_file,
                key_stdin,
                beacon_key_file,
                beacon_key_stdin,
                fee,
                change,
                beacon,
                dry_run,
                yes,
                network,
                esplora_url,
                ipfs_gateway,
                sidecar,
                sidecar_out,
                min_conf,
            })
        }
        WriteKind::Deactivate => Ok(Command::Deactivate {
            did,
            vm_id,
            key_file,
            key_stdin,
            beacon_key_file,
            beacon_key_stdin,
            fee,
            change,
            beacon,
            dry_run,
            yes,
            network,
            esplora_url,
            ipfs_gateway,
            sidecar,
            sidecar_out,
            min_conf,
        }),
    }
}

/// Build the spec-key resolution JSON triple.
///
/// `ResolutionResult` does NOT implement `Serialize`, so this uses
/// `serde_json::json!` at the build site. `didResolutionMetadata.contentType`
/// is the media type the core reports, always `application/did`.
fn build_resolution_json(result: &ResolutionResult) -> serde_json::Value {
    serde_json::json!({
        "didResolutionMetadata": {
            "contentType": result.resolution_metadata.content_type,
        },
        "didDocument": result.document.as_ref(),
        "didDocumentMetadata": result.document_metadata,
    })
}

/// What `resolve` prints: the resolution triple as pretty JSON, terminal
/// controls in its strings escaped ([`stdout_json`]).
fn resolution_output(result: &ResolutionResult) -> Result<String, serde_json::Error> {
    stdout_json(&build_resolution_json(result))
}

/// The beacon `--beacon` names in the resolved document `doc`.
///
/// `P2PKH`, `P2WPKH` or `P2TR` (any case) is an address type: it names the
/// one Singleton beacon whose address has that type. When the document has
/// no Singleton beacon of that type, a CAS or SMT beacon whose address has
/// that type is selected, the first in document order if there are several,
/// so the client refuses it by its beacon type and names the service. Every
/// such beacon is refused the same way, so listing them as `AmbiguousBeacon`
/// would ask for an id that is refused anyway. No beacon of any type with
/// that address type is `NoMatchingBeacon`.
///
/// Any other value is a service id, such as `#initialP2WPKH` or the full DID
/// URL, compared with
/// [`Document::beacons_with_id`](did_btcr2::Document::beacons_with_id); it is
/// not limited to Singleton beacons, so the client's beacon-type refusal
/// reports a CAS or SMT service by name. A service whose relative id is
/// spelled like an address type is named by its full DID URL. Without the
/// flag the type is `P2WPKH`, and a document with no such beacon is refused as
/// for the explicit flag. A value matching several Singleton beacons, or a
/// service id the document declares more than once, is refused as
/// `AmbiguousBeacon`.
fn select_beacon<'d>(
    doc: &'d did_btcr2::Document,
    flag: Option<&str>,
) -> Result<&'d did_btcr2::beacon::Beacon, CliRunError> {
    use did_btcr2::beacon::BeaconType;
    use esploda::bitcoin::AddressType;
    let requested = flag.map_or(BeaconRequest::Default, |value| {
        BeaconRequest::Given(value.to_string())
    });
    let address_type = match requested.value().to_ascii_uppercase().as_str() {
        "P2PKH" => Some(AddressType::P2pkh),
        "P2WPKH" => Some(AddressType::P2wpkh),
        "P2TR" => Some(AddressType::P2tr),
        _ => None,
    };
    let matches: Vec<&did_btcr2::beacon::Beacon> = match address_type {
        Some(ty) => {
            let (singleton, other): (Vec<_>, Vec<_>) = doc
                .beacons()
                .filter(|b| b.address().address_type() == Some(ty))
                .partition(|b| b.beacon_type() == BeaconType::Singleton);
            if singleton.is_empty() {
                // The client refuses a CAS or SMT beacon before any request
                // (`Client::build_update_tx`), naming it and its type.
                if let Some(first) = other.first() {
                    return Ok(first);
                }
            }
            singleton
        }
        None => doc.beacons_with_id(requested.value()).collect(),
    };
    match matches.as_slice() {
        [] => Err(CliRunError::NoMatchingBeacon { requested }),
        [beacon] => Ok(beacon),
        several => Err(CliRunError::AmbiguousBeacon {
            ids: several
                .iter()
                .map(|b| format!("{:?}", b.id().to_string()))
                .collect::<Vec<_>>()
                .join(", "),
            requested,
        }),
    }
}

/// Build the resolution options from the optional sidecar file and the
/// `--min-conf` flag.
fn load_sidecar(
    sidecar: Option<PathBuf>,
    min_conf: Option<MinConf>,
) -> Result<ResolutionOptions, CliRunError> {
    let sidecar_data = match sidecar {
        Some(path) => Some(parse_sidecar(&std::fs::read(path)?)?),
        None => None,
    };
    let mut options = ResolutionOptions::default();
    options.sidecar_data = sidecar_data;
    options.min_conf = min_conf;
    Ok(options)
}

/// Read a `--sidecar` file's bytes through the core's checked entry point,
/// [`SidecarData::from_json_slice`], which scans them for nesting before it
/// checks them as UTF-8: a file nested past the document depth bound is
/// refused first, with a detail that says where the nesting sits, even when it
/// is not UTF-8. Otherwise bytes that are not UTF-8 (not JSON text, RFC 8259
/// §8.1), text that is not JSON, JSON that is not sidecar data and a repeated
/// member name are refused; a repeat inside `genesisDocument` is reported only
/// when nothing else is wrong with the file, whatever the order of its members.
/// Every one of these refusals is `INVALID_OPTIONS`.
fn parse_sidecar(bytes: &[u8]) -> Result<SidecarData, CliRunError> {
    Ok(SidecarData::from_json_slice(bytes).map_err(did_btcr2_client::Error::Btcr2)?)
}

/// The RFC 6901 pointer of the first member name `bytes` repeats inside an
/// object, if any. Text that is not JSON is left to the parse that follows,
/// which reports it as before.
fn repeated_member(bytes: &[u8]) -> Option<String> {
    match did_btcr2::json::check_member_names(bytes) {
        Err(did_btcr2::json::MemberNameError::Duplicate { pointer }) => Some(pointer),
        _ => None,
    }
}

/// Run the `resolve` subcommand: dispatch into the facade and print the spec
/// resolution triple. The facade owns the chain-tip fetch and the FSM loop.
/// With `--ipfs-gateway`, content the resolver asks for by hash (a genesis
/// document or an update held only in CAS) is fetched from that gateway;
/// without it there is no content source.
fn run_resolve(
    did_str: &str,
    network: Option<&str>,
    esplora_url: Option<String>,
    ipfs_gateway: Option<String>,
    sidecar: Option<PathBuf>,
    min_conf: Option<MinConf>,
) -> Result<(), CliRunError> {
    let did: did_btcr2::identifier::Did = did_str.parse().map_err(CliRunError::DidParse)?;
    let opts = load_sidecar(sidecar, min_conf)?;
    let client = client_for(&did, network, esplora_url, ipfs_gateway)?;
    let result = client.resolve(&did, opts)?;
    writeln!(std::io::stdout().lock(), "{}", resolution_output(&result)?)
        .map_err(CliRunError::StdoutClosed)?;
    Ok(())
}

/// The production client for `did`: Esplora over [`UreqTransport`], and the
/// IPFS gateway as its content source when one was given. The gateway goes
/// through [`UreqTransport::for_content`], an agent of its own that bounds
/// each request by phase, so a gateway that took the request and timed out is
/// told apart from one that could not be reached.
///
/// An `--esplora-url` the core's rule refuses is
/// [`CliRunError::EsploraUrl`], before any request, with a reason that does
/// not echo the URL ([`did_btcr2_client::esplora_base_url_without_echo`]).
/// The gateway URL was checked at the flag; [`IpfsGateway::new`] applies the
/// same rule again, and its refusal, which the command line cannot reach, is
/// [`did_btcr2_client::Error::InvalidGatewayUrl`].
fn client_for(
    did: &did_btcr2::identifier::Did,
    network: Option<&str>,
    esplora_url: Option<String>,
    ipfs_gateway: Option<String>,
) -> Result<Client<UreqTransport, IpfsGateway<UreqTransport>>, CliRunError> {
    let esplora_url = esplora_url
        .as_deref()
        .map(did_btcr2_client::esplora_base_url_without_echo)
        .transpose()
        .map_err(CliRunError::EsploraUrl)?;
    let transport = UreqTransport::new();
    let gateway = ipfs_gateway
        .map(|url| IpfsGateway::new(&url, transport.for_content()))
        .transpose()
        .map_err(did_btcr2_client::Error::from)?;
    Ok(
        Client::for_did(did, network, esplora_url, transport)?
            .with_optional_content_source(gateway),
    )
}

/// Mint a genesis document via the facade and print the DID identifier + the
/// document as pretty JSON.
///
/// Generic over the transport so the dispatch test can inject an in-process fake
/// and assert that `create` issues ZERO transport calls — the facade's
/// `create` is pure composition and never touches the transport. Returns the
/// parsed [`did_btcr2::identifier::Did`] (already printed) so a caller/test can
/// assert on it.
fn create_and_print<T: BtcTransport>(
    client: &Client<T>,
    public_key: &did_btcr2::key::PublicKey,
    network: did_btcr2::identifier::Network,
) -> Result<did_btcr2::identifier::Did, CliRunError> {
    let doc = client.create(public_key, network)?;
    let id = doc.as_ref()["id"].as_str().ok_or_else(|| {
        CliRunError::DidParse(did_btcr2::error::Btcr2Error::invalid_did(
            "genesis document has no string \"id\" field",
        ))
    })?;
    let did: did_btcr2::identifier::Did = id.parse().map_err(CliRunError::DidParse)?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{id}").map_err(CliRunError::StdoutClosed)?;
    writeln!(stdout, "{}", stdout_json(doc.as_ref())?).map_err(CliRunError::StdoutClosed)?;
    Ok(did)
}

/// Mint an external (`x1`) DID via the facade and print the DID identifier + the
/// initial document as pretty JSON, plus a stderr note that the `x1` DID is not
/// deterministically resolvable and must be resolved with `resolve --sidecar`.
///
/// If `sidecar_out` is `Some`, writes a `{"genesisDocument": <intermediate
/// placeholder doc>}` payload — the INTERMEDIATE (placeholder-DID) document the
/// facade was given, NOT the placeholder-substituted initial document — which is
/// exactly what `SidecarData`'s `genesisDocument` wire key and the resolve-side
/// bridge consume. No secret is printed (external mode has none).
///
/// Generic over the transport so tests can inject an in-process fake and assert
/// zero transport calls. Returns the minted DID (already printed).
fn create_external_and_print<T: BtcTransport>(
    client: &Client<T>,
    intermediate_json: serde_json::Value,
    network: did_btcr2::identifier::Network,
    sidecar_out: Option<PathBuf>,
) -> Result<did_btcr2::identifier::Did, CliRunError> {
    // A structural error in the intermediate document is the core's
    // INVALID_DID_DOCUMENT; route it through the facade's `Error::Btcr2` so it
    // surfaces as a typed `CliRunError::Client` with its code (no new CLI
    // error variant, no panic).
    let intermediate = IntermediateDocument::from_json_value(intermediate_json.clone(), network)
        .map_err(did_btcr2_client::Error::from)?;
    let (did, doc) = client.create_external(intermediate, network)?;
    {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{}", did.encode()).map_err(CliRunError::StdoutClosed)?;
        writeln!(stdout, "{}", stdout_json(doc.as_ref())?).map_err(CliRunError::StdoutClosed)?;
    }
    eprintln!(
        "this x1 DID is not deterministically resolvable; resolve it with: \
         did-btcr2 resolve --sidecar <file>"
    );

    if let Some(out) = sidecar_out {
        let sidecar = serde_json::json!({ "genesisDocument": intermediate_json });
        let mut file = File::create(out)?;
        file.write_all(serde_json::to_string_pretty(&sidecar)?.as_bytes())?;
    }

    Ok(did)
}

/// Run the `create` subcommand: mint a genesis `did:btcr2` document OFFLINE and
/// print the DID + document (+ the generated secret with `--generate`).
///
/// `create` makes ZERO transport calls — the facade's `create`/`create_external`
/// are pure composition — so the `Client` is built only to reach those methods;
/// its URL and transport are never used.
///
/// `--intermediate-document` selects the external (`x1`) mode, which consumes no
/// signing key; combining it with `--generate` or any key source is a conflict.
fn run_create(
    network: Option<&str>,
    key_file: Option<PathBuf>,
    key_stdin: bool,
    generate: bool,
    intermediate_document: Option<PathBuf>,
    sidecar_out: Option<PathBuf>,
) -> Result<(), CliRunError> {
    // A key source is "given" if any of file/stdin/env is present, mirroring
    // KeySource precedence (file > stdin > env) and the conflict/missing
    // semantics.
    let key_source_given = key_file.is_some() || key_stdin || std::env::var("DIDBTCR2_KEY").is_ok();

    // External (x1) mode: mint from an intermediate document with NO signing key.
    if let Some(path) = intermediate_document {
        // A key source or --generate is a conflict: the external document is
        // prepared out-of-band and takes no key. Reject BEFORE reading any key.
        if generate || key_source_given {
            return Err(CliRunError::CreateKeySourceConflict);
        }
        let net = network_from_str(network)?;
        // Load the raw intermediate JSON (typed Io/Json errors, no panic). The
        // facade re-parses/validates it into an IntermediateDocument; the raw
        // value is also what a --sidecar-out genesisDocument carries verbatim.
        // A parsed value keeps only the last of repeated member names, so the
        // text is checked first: a whole DID document that repeats one is not
        // I-JSON (RFC 8785 §3.1), `INVALID_DID_DOCUMENT`.
        let bytes = std::fs::read(path)?;
        // Past serde_json's own nesting limit (127) the file would fail as
        // JSON with no code, while at 65-127 levels x1 creation refuses it
        // as `INVALID_DID_DOCUMENT` (the document bound); the scan gives that
        // code at any depth. The file is the document, so no envelope.
        if did_btcr2::limits::text_depth_breach(&bytes, 0).is_some() {
            return Err(did_btcr2_client::Error::Btcr2(
                did_btcr2::error::Btcr2Error::invalid_did_document(
                    "--intermediate-document nests past the document depth bound",
                )
                .with_source(did_btcr2::limits::LimitBreach::Depth {
                    limit: did_btcr2::limits::MAX_DOCUMENT_DEPTH,
                }),
            )
            .into());
        }
        if let Some(pointer) = repeated_member(&bytes) {
            return Err(did_btcr2_client::Error::Btcr2(
                did_btcr2::error::Btcr2Error::invalid_did_document(format!(
                    "--intermediate-document is not I-JSON: the member name at `{pointer}` is given more than once"
                )),
            )
            .into());
        }
        let intermediate_json: serde_json::Value = serde_json::from_slice(&bytes)?;
        // The external facade never touches the transport, and `create` does no
        // endpoint selection: build the client with a placeholder base URL so
        // offline creation works for every recognized network — including
        // regtest, which has no default Esplora endpoint (with_network would
        // reject regtest before this zero-I/O path could ever run).
        let client = Client::new(String::new(), UreqTransport::new());
        create_external_and_print(&client, intermediate_json, net, sidecar_out)?;
        return Ok(());
    }

    let mode = resolve_create_key_mode(generate, key_source_given)?;

    let secp = secp256k1::Secp256k1::new();
    // `generated_secret` is `Some` only in the --generate path, printed last.
    let (public_key, generated_secret) = match mode {
        CreateKeyMode::Generate => {
            // Generate a raw secp256k1 key here (not did_btcr2::key::KeyPair):
            // the --generate path must print the secret bytes as hex, and the
            // crate newtype intentionally does not expose its bytes publicly.
            // Keeping the secret-bytes-printing local to the CLI avoids widening
            // the newtype's public surface. Mint from OsRng (the OS CSPRNG),
            // matching the crate newtype's SecretKey::generate — one RNG source
            // for the "mint a signing key" operation, not thread_rng here and
            // OsRng there.
            let sk = secp256k1::SecretKey::new(&mut secp256k1::rand::rngs::OsRng);
            (sk.public_key(&secp), Some(sk))
        }
        CreateKeyMode::Supplied => {
            let sk = KeySource {
                file: key_file,
                stdin: key_stdin,
                env_var: "DIDBTCR2_KEY",
            }
            .load()?;
            (sk.public_key(&secp), None)
        }
    };

    let net = network_from_str(network)?;

    // `create` invokes no transport and does no endpoint selection, so build the
    // client with a placeholder base URL. This keeps offline creation working for
    // every recognized network — including regtest, which has no default Esplora
    // endpoint (with_network would reject regtest before this zero-I/O path runs).
    let client = Client::new(String::new(), UreqTransport::new());

    create_and_print(&client, &public_key, net)?;

    if let Some(secret_key) = generated_secret {
        eprintln!("store this secret — it controls the DID and is shown only once:");
        // secret-key output failure is always FAILURE (never exit-0): a truncated,
        // unrecoverable secret must map to CliRunError::Io (plain `?`), NOT
        // StdoutClosed, so `create --generate | head` never silently exits 0.
        writeln!(
            std::io::stdout().lock(),
            "{}",
            hex::encode(secret_key.secret_bytes())
        )?;
    }
    Ok(())
}

/// The two write operations share their entire dispatch shape except the final
/// facade call; this carries the parsed-and-loaded arguments.
struct WriteDispatch {
    did: String,
    /// `Some(patch)` for update; `None` for deactivate (the patch is implicit).
    patch: Option<PathBuf>,
    vm_id: Option<String>,
    key: KeySource,
    beacon_key_file: Option<PathBuf>,
    beacon_key_stdin: bool,
    fee: FeeArg,
    change: Option<String>,
    beacon: Option<String>,
    dry_run: bool,
    yes: bool,
    network: Option<String>,
    esplora_url: Option<String>,
    /// `--ipfs-gateway <url>`, checked and normalized at the flag.
    ipfs_gateway: Option<String>,
    sidecar: Option<PathBuf>,
    sidecar_out: Option<PathBuf>,
    min_conf: Option<MinConf>,
}

/// Run a write operation (`update` or `deactivate`) through the facade.
///
/// Order of operations:
/// 1. Guard the stdin double-consume hazard FIRST, before any stdin read.
/// 2. Load the update + beacon keys (file/stdin/env; beacon defaults to update).
/// 3. Resolve the CURRENT document to obtain its `document_metadata.version_id`
///    — the `current_version_id` the facade needs (never hardcoded).
/// 4. `--dry-run`: build the tx via the facade and print hex + txid; no POST.
/// 5. real run: print a summary, prompt `y/N` (unless `--yes`), then dispatch
///    into `client.update` / `client.deactivate` and print the broadcast txid.
fn run_write(d: WriteDispatch) -> Result<(), CliRunError> {
    // Step 1: stdin guard. A stdin key cannot coexist with an interactive
    // prompt. The key reads stdin only when no file/env source supersedes it.
    let key_uses_stdin = d.key.reads_stdin();
    keyload::guard_stdin_confirm(key_uses_stdin, d.yes, d.dry_run)?;

    // Step 2: load keys. The beacon key defaults to the update key. Load
    // the update key first; the beacon key is loaded only if a source is given.
    let beacon_key_source_given = d.beacon_key_file.is_some() || d.beacon_key_stdin;
    if beacon_key_source_given && d.beacon_key_stdin && d.key.reads_stdin() {
        // Two distinct stdin readers (update key + beacon key) also cannot
        // coexist — surface the same typed conflict rather than reading twice.
        return Err(CliRunError::StdinConflict);
    }
    // The DID-update key is loaded as a raw secp key by keyload, then converted
    // to the crate-owned newtype at this boundary (the update-signing path takes
    // the newtype). The beacon key signs the Bitcoin announcement tx and stays a
    // raw secp key; when no separate beacon key is given it reuses the loaded
    // update key (secp `SecretKey` is `Copy`).
    let loaded_update_sk = d.key.load()?;
    let beacon_sk = if beacon_key_source_given {
        KeySource {
            file: d.beacon_key_file,
            stdin: d.beacon_key_stdin,
            env_var: "DIDBTCR2_BEACON_KEY",
        }
        .load()?
    } else {
        loaded_update_sk
    };
    // `loaded_update_sk` is already a valid secp256k1 secret key, so its 32
    // bytes are a valid scalar and this conversion cannot fail. Use the array
    // constructor (not `.to_vec()`): a heap `Vec<u8>` of raw secret bytes would
    // be dropped by the ordinary `Vec` destructor, which does NOT scrub its
    // buffer, leaving a copy of the secret on the heap. The array form copies
    // only onto the stack (unavoidable, since `secret_bytes()` returns an array).
    let update_sk = did_btcr2::key::SecretKey::try_from(loaded_update_sk.secret_bytes())
        .expect("bytes from a valid secp256k1::SecretKey are a valid secret key");

    let did: did_btcr2::identifier::Did = d.did.parse().map_err(CliRunError::DidParse)?;
    let vm_id = d
        .vm_id
        .unwrap_or_else(|| format!("{}#initialKey", did.encode()));
    let fee = d.fee.to_fee();
    let change = match d.change {
        Some(addr) => {
            // The change output is spent on the DID's network, so the --change
            // address must match it (nothing downstream re-checks this).
            let btc_network = change_network(did.components().network())?;
            Some(parse_change_address(&addr, btc_network)?)
        }
        None => None,
    };

    let client = client_for(&did, d.network.as_deref(), d.esplora_url, d.ipfs_gateway)?;

    execute_write(
        &client,
        WriteParams {
            did,
            patch: d.patch,
            vm_id,
            update_sk,
            beacon_sk,
            beacon: d.beacon,
            fee,
            change,
            dry_run: d.dry_run,
            yes: d.yes,
            sidecar: d.sidecar,
            sidecar_out: d.sidecar_out,
            min_conf: d.min_conf,
        },
        confirm_broadcast,
    )
}

/// Loaded-and-validated parameters for a write dispatch, transport-agnostic so
/// [`execute_write`] can be driven by either the production transport or an
/// in-process fake.
struct WriteParams {
    did: did_btcr2::identifier::Did,
    /// `Some(path)` for update; `None` for deactivate.
    patch: Option<PathBuf>,
    vm_id: String,
    update_sk: did_btcr2::key::SecretKey,
    beacon_sk: secp256k1::SecretKey,
    /// `--beacon` as given; selected against the resolved document.
    beacon: Option<String>,
    fee: Fee,
    change: Option<esploda::bitcoin::Address>,
    dry_run: bool,
    yes: bool,
    sidecar: Option<PathBuf>,
    sidecar_out: Option<PathBuf>,
    /// `--min-conf` for the resolve the update is built against.
    min_conf: Option<MinConf>,
}

/// Dispatch a write operation into the facade. Generic over the transport so a
/// fake can assert that a `--dry-run` issues zero `POST /tx`, over the content
/// source the resolve fetches CAS content through (the `--ipfs-gateway`, or
/// none), and over the broadcast confirm so a test never reads the process's
/// real stdin.
///
/// This is orchestration only: it resolves the current document for its
/// `version_id`, refuses when the `--sidecar` input holds an update for a
/// later version (an announcement not processed yet), constructs the signed
/// update for the `--dry-run` preview/print, and otherwise hands everything
/// to `client.update` / `client.deactivate`. No FSM pump, UTXO/fee math, or
/// broadcast logic lives here — those are the facade's.
fn execute_write<T: BtcTransport, C: ContentSource>(
    client: &Client<T, C>,
    p: WriteParams,
    mut confirm: impl FnMut() -> Result<bool, CliRunError>,
) -> Result<(), CliRunError> {
    // Read the --sidecar INPUT file exactly once into an in-memory buffer, then
    // parse those same bytes twice: once for the resolve options, once (later, on
    // the broadcast success path) as the merge base for the --sidecar-out emit.
    // Reusing the buffer — never re-opening the file — is what makes a same-path
    // `--sidecar == --sidecar-out` write safe: the input is fully in memory before
    // the out-file is ever created.
    let input_bytes: Option<Vec<u8>> = match &p.sidecar {
        Some(path) => Some(std::fs::read(path)?),
        None => None,
    };

    // Resolve the current document for its version_id. Any
    // --sidecar data is threaded in so a DID with prior sidecar-only updates
    // resolves to its true current state before the next update is built.
    let resolve_sidecar = match &input_bytes {
        Some(b) => Some(parse_sidecar(b)?),
        None => None,
    };
    // Read before `resolve_sidecar` moves into the options: the refusal below
    // needs only these two `Copy` values, so the sidecar is neither cloned
    // nor parsed again.
    let announced = resolve_sidecar
        .as_ref()
        .and_then(SidecarData::highest_announced_update);
    let mut opts = ResolutionOptions::default();
    opts.sidecar_data = resolve_sidecar;
    opts.min_conf = p.min_conf;
    let current = client.resolve(&p.did, opts)?;
    let current_version_id = current.document_metadata.version_id;
    // A fresh resolution skips signals that are unconfirmed or below
    // `minConf`, so an update the sidecar records may not be counted yet.
    // Building on it would reuse its targetVersionId: refuse before anything
    // is signed, a dry run and a deactivation included
    // (did-btcr2/src/operations/update.md:63).
    if let Some((target_version_id, update_hash)) = announced
        && target_version_id > current_version_id
    {
        return Err(CliRunError::UnprocessedAnnouncement {
            resolved: current_version_id.get(),
            announced: target_version_id.get(),
            update_hash: hex::encode(update_hash.as_bytes()),
            min_conf: p
                .min_conf
                .unwrap_or(ResolutionOptions::DEFAULT_MIN_CONF)
                .get(),
        });
    }
    let doc = did_btcr2::Document::from_json_value(current.document.as_ref().clone())
        .map_err(did_btcr2_client::Error::from)?;
    let target = current_version_id
        .checked_add(1)
        .ok_or(CliRunError::Client(
            did_btcr2_client::Error::VersionIdOverflow,
        ))?;
    // The beacon is chosen from the document just resolved, before anything
    // is read or signed, so a refusal costs no funding request.
    let beacon = select_beacon(&doc, p.beacon.as_deref())?;

    // Read the patch once (update only); deactivate has an implicit patch.
    let patch = match &p.patch {
        Some(path) => {
            let patch_bytes = std::fs::read(path)?;
            // The patch array and one operation object sit around an
            // operation's value, so the scan bounds the patch text as a whole,
            // as the core bounds update text: a value that lands in the
            // document is never deeper than it, and a `test` value or an unused
            // member nested past the bound is refused here too. Past
            // serde_json's own nesting limit (127) the file would fail as JSON
            // with no code, while at 65-127 levels the patched-document bound
            // refuses it as `INVALID_DID_UPDATE`; the scan gives that code at
            // any depth, and before any other check of the text. It reads the
            // raw bytes, before the UTF-8 check, so a deep file that is also
            // not UTF-8 gets the depth code too.
            if did_btcr2::limits::text_depth_breach(
                &patch_bytes,
                did_btcr2::limits::PATCH_TEXT_EXTRA_DEPTH,
            )
            .is_some()
            {
                return Err(did_btcr2_client::Error::Btcr2(
                    did_btcr2::error::Btcr2Error::invalid_did_update(
                        "--patch nests past the document depth bound",
                    )
                    .with_source(did_btcr2::limits::LimitBreach::Depth {
                        limit: did_btcr2::limits::MAX_DOCUMENT_DEPTH,
                    }),
                )
                .into());
            }
            let patch_json = String::from_utf8(patch_bytes)
                .map_err(|e| CliRunError::PatchNotUtf8(e.utf8_error()))?;
            // The typed parse keeps only the last of repeated member names, and
            // the update is signed over what it parsed, so the text is checked
            // first.
            if let Some(pointer) = repeated_member(patch_json.as_bytes()) {
                return Err(CliRunError::PatchRepeatsMember { pointer });
            }
            // The JSON Patch parser also reads an operation written as an
            // array (`["add", "/x", 1]`), and the update is signed over the
            // typed operations in object form, so the file's own shape is
            // checked with the core's rule before the typed parse. The text is
            // parsed again below so a patch that is not an array, or names an
            // unknown `op`, keeps its message with line and column.
            let value: serde_json::Value = serde_json::from_str(&patch_json)?;
            did_btcr2::Update::check_patch_operations(&value).map_err(CliRunError::PatchRefused)?;
            Some(serde_json::from_str::<did_btcr2_client::Patch>(
                &patch_json,
            )?)
        }
        None => None,
    };

    // Build the signed update so a --dry-run can print the tx without broadcast,
    // and so the real run can show a pre-confirm summary.
    let signed = match patch.clone() {
        Some(patch) => doc
            .construct_signed_update(patch, target, &p.vm_id, p.update_sk)
            .map_err(did_btcr2_client::Error::from)?,
        None => doc
            .deactivate(&p.vm_id, p.update_sk, target)
            .map_err(did_btcr2_client::Error::from)?,
    };

    // Clone the signed update BEFORE it is moved into build_update_tx, so the
    // after-broadcast --sidecar-out emit can append it to the merged chain.
    let signed_for_emit = signed.clone();

    // --dry-run — build the tx via the facade, print hex + txid, no POST.
    if p.dry_run {
        let tx = client.build_update_tx(&doc, signed, beacon.id(), p.fee, p.change, p.beacon_sk)?;
        let raw = esploda::bitcoin::consensus::encode::serialize(tx.as_tx());
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "dry-run: tx not broadcast").map_err(CliRunError::StdoutClosed)?;
        writeln!(stdout, "txid: {}", tx.as_tx().txid()).map_err(CliRunError::StdoutClosed)?;
        writeln!(stdout, "raw:  {}", hex::encode(raw)).map_err(CliRunError::StdoutClosed)?;
        return Ok(());
    }

    // Real run: print a summary, confirm, then dispatch into the facade.
    let preview = client.build_update_tx(
        &doc,
        signed,
        beacon.id(),
        p.fee,
        p.change.clone(),
        p.beacon_sk,
    )?;
    print_tx_summary(&preview)?;
    write_unprocessed_announcement_note(
        &mut std::io::stdout().lock(),
        p.sidecar.as_deref(),
        current_version_id,
    )
    .map_err(CliRunError::StdoutClosed)?;

    if !p.yes && !confirm()? {
        writeln!(std::io::stdout().lock(), "aborted: not broadcast")
            .map_err(CliRunError::StdoutClosed)?;
        return Ok(());
    }

    // Broadcast the EXACT tx the user just confirmed. Calling
    // client.update / client.deactivate here would re-resolve, re-fund, and
    // rebuild the tx — if the confirmed UTXO set changed between the preview's
    // /utxo GET and that second GET, the broadcast tx (and its txid) would differ
    // from the one shown in the summary. Broadcasting `preview` makes the
    // confirmed bytes and the broadcast bytes identical.
    let txid = client.broadcast(&preview)?;
    writeln!(std::io::stdout().lock(), "broadcast txid: {txid}")
        .map_err(CliRunError::StdoutClosed)?;

    // Emit the merged wire SidecarData ONLY after a successful broadcast. This is
    // the sole emit site: --dry-run and a declined confirm both return earlier, so
    // a --sidecar-out file only ever exists for a broadcast update.
    // The merge base is a RE-parse of the same in-memory input buffer (no second
    // file open), preserving the input's genesisDocument + prior updates.
    if let Some(out) = &p.sidecar_out {
        let mut sc = match &input_bytes {
            Some(b) => parse_sidecar(b)?,
            None => SidecarData::new(None, Vec::new(), None, None),
        };
        sc.push_update(signed_for_emit);
        // Atomic write: the entire output is built in memory, written to a temp
        // file in the SAME directory, then renamed over the target. Rename is
        // atomic on the same filesystem, so a failed/interrupted write (disk full,
        // permission revoked mid-write, process killed) can never truncate or
        // corrupt the previous file. This matters because the on-chain artifact is
        // only a 32-byte OP_RETURN hash pointer — the sidecar file is the sole
        // durable record of the full signed update chain, including prior updates
        // preserved across a same-path (--sidecar == --sidecar-out) merge.
        if let Err(e) = write_sidecar_atomic(out, &sc) {
            // The broadcast already succeeded, so plainly returning the error would
            // leave the user with an on-chain update but no emitted payload and no
            // guidance. Signing is deterministic, so re-running the identical
            // update/deactivate command (same patch, target, key, prior state)
            // regenerates the exact payload — surface that recovery path on stderr.
            eprintln!("{}", sidecar_write_failure(&txid, out));
            return Err(e);
        }
        writeln!(std::io::stdout().lock(), "wrote sidecar: {}", out.display())
            .map_err(CliRunError::StdoutClosed)?;
    }
    Ok(())
}

/// Serialize `sc` and write it to `out` atomically.
///
/// The full JSON body is built in memory, written to a temporary file in the same
/// directory as `out`, then renamed over the target. Rename is atomic on the same
/// filesystem, so an interrupted or failed write never leaves `out` truncated or
/// holding invalid JSON — the previous contents survive intact. This is the durable
/// record of the signed update chain (the chain is only a 32-byte hash on-chain),
/// so a torn write here would be data loss, not a recoverable transient.
fn write_sidecar_atomic(out: &Path, sc: &SidecarData) -> Result<(), CliRunError> {
    let body = serde_json::to_string_pretty(sc)?;
    let tmp = out.with_extension("json.tmp");
    std::fs::write(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, out)?;
    Ok(())
}

/// The recovery note printed when the broadcast succeeded but the sidecar
/// could not be written: the txid, the path and how to get the payload back.
///
/// It names no reason: the error is returned right after this note, and
/// `render_error` prints its message and every cause once, below it.
fn sidecar_write_failure(txid: &esploda::bitcoin::Txid, out: &Path) -> String {
    format!(
        "broadcast txid {txid} succeeded but writing sidecar {} failed\n\
         re-run the identical update/deactivate command to regenerate this \
         payload (signing is deterministic)",
        out.display()
    )
}

/// The Bitcoin network a `--change` address is checked against: the DID's,
/// refused when the DID's network is a custom one with no Bitcoin network.
fn change_network(
    network: did_btcr2::identifier::Network,
) -> Result<esploda::bitcoin::Network, CliRunError> {
    network
        .bitcoin_network()
        .ok_or(CliRunError::ChangeWithoutBitcoinNetwork(network))
}

/// Parse a `--change` address string into a Bitcoin address checked against the
/// DID's network.
///
/// A wrong-network change address is NOT caught anywhere downstream: the funding
/// path only calls `change_address.script_pubkey()` (no network comparison), so a
/// mainnet `--change` on a testnet DID would silently produce an unspendable
/// change output. The CLI already knows the target network, so require it here.
fn parse_change_address(
    addr: &str,
    network: esploda::bitcoin::Network,
) -> Result<esploda::bitcoin::Address, CliRunError> {
    use std::str::FromStr as _;
    esploda::bitcoin::Address::from_str(addr)
        .and_then(|a| a.require_network(network))
        .map_err(|e| {
            CliRunError::Io(std::io::Error::other(format!(
                "invalid --change address: {e}"
            )))
        })
}

/// Print a one-paragraph transaction summary before the confirm prompt.
fn print_tx_summary(tx: &did_btcr2::SignedBeaconTx) -> Result<(), CliRunError> {
    let bitcoin_tx = tx.as_tx();
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "about to broadcast a beacon-signal transaction:")
        .map_err(CliRunError::StdoutClosed)?;
    writeln!(stdout, "  txid:    {}", bitcoin_tx.txid()).map_err(CliRunError::StdoutClosed)?;
    writeln!(stdout, "  inputs:  {}", bitcoin_tx.input.len()).map_err(CliRunError::StdoutClosed)?;
    writeln!(stdout, "  outputs: {}", bitcoin_tx.output.len())
        .map_err(CliRunError::StdoutClosed)?;
    writeln!(stdout, "  vsize:   {} vB", bitcoin_tx.vsize()).map_err(CliRunError::StdoutClosed)?;
    Ok(())
}

/// The confirm-summary line for a write without `--sidecar`: the `versionId`
/// the update builds on, and that an earlier announcement the resolution
/// could not see yet would conflict with it.
fn unprocessed_announcement_note(resolved: NonZeroU64) -> String {
    format!(
        "  resolved versionId {resolved}; an update announced earlier and not yet processed would conflict with this one (no --sidecar to check)"
    )
}

/// Without `--sidecar` the CLI has no record of earlier announcements, so
/// the confirm summary states the `versionId` this update builds on.
fn write_unprocessed_announcement_note(
    out: &mut impl std::io::Write,
    sidecar: Option<&Path>,
    resolved: NonZeroU64,
) -> std::io::Result<()> {
    if sidecar.is_none() {
        writeln!(out, "{}", unprocessed_announcement_note(resolved))?;
    }
    Ok(())
}

/// Prompt `y/N` on stderr and read a single answer from stdin. Anything other
/// than an explicit `y`/`yes` (case-insensitive) is a "no".
fn confirm_broadcast() -> Result<bool, CliRunError> {
    eprint!("broadcast this transaction? [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let answer = answer.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

fn run() -> Result<(), CliRunError> {
    let args = Args::parse(std::env::args_os().skip(1).collect())?;
    let result = match args.command {
        Command::Create {
            network,
            key_file,
            key_stdin,
            generate,
            intermediate_document,
            sidecar_out,
        } => run_create(
            network.as_deref(),
            key_file,
            key_stdin,
            generate,
            intermediate_document,
            sidecar_out,
        ),
        Command::Resolve {
            did,
            network,
            esplora_url,
            ipfs_gateway,
            sidecar,
            min_conf,
        } => run_resolve(
            &did,
            network.as_deref(),
            esplora_url,
            ipfs_gateway,
            sidecar,
            min_conf,
        ),
        Command::Update {
            did,
            patch,
            vm_id,
            key_file,
            key_stdin,
            beacon_key_file,
            beacon_key_stdin,
            fee,
            change,
            beacon,
            dry_run,
            yes,
            network,
            esplora_url,
            ipfs_gateway,
            sidecar,
            sidecar_out,
            min_conf,
        } => run_write(WriteDispatch {
            did,
            patch: Some(patch),
            vm_id,
            key: KeySource {
                file: key_file,
                stdin: key_stdin,
                env_var: "DIDBTCR2_KEY",
            },
            beacon_key_file,
            beacon_key_stdin,
            fee,
            change,
            beacon,
            dry_run,
            yes,
            network,
            esplora_url,
            ipfs_gateway,
            sidecar,
            sidecar_out,
            min_conf,
        }),
        Command::Deactivate {
            did,
            vm_id,
            key_file,
            key_stdin,
            beacon_key_file,
            beacon_key_stdin,
            fee,
            change,
            beacon,
            dry_run,
            yes,
            network,
            esplora_url,
            ipfs_gateway,
            sidecar,
            sidecar_out,
            min_conf,
        } => run_write(WriteDispatch {
            did,
            patch: None,
            vm_id,
            key: KeySource {
                file: key_file,
                stdin: key_stdin,
                env_var: "DIDBTCR2_KEY",
            },
            beacon_key_file,
            beacon_key_stdin,
            fee,
            change,
            beacon,
            dry_run,
            yes,
            network,
            esplora_url,
            ipfs_gateway,
            sidecar,
            sidecar_out,
            min_conf,
        }),
    };
    // Surface a subcommand error first, then flush any residual buffered stdout so
    // a late EPIPE (a no-newline `write!` whose bytes were still buffered) is
    // `?`-propagated as StdoutClosed and catchable in main(), rather than silently
    // dropped in Stdout's destructor.
    result?;
    std::io::stdout()
        .flush()
        .map_err(CliRunError::StdoutClosed)?;
    Ok(())
}

/// A character that can drive a terminal or reorder the line it is printed
/// on: a control character (`char::is_control`: the C0 controls, DEL and the
/// C1 controls) or a Unicode bidi control. The bidi controls (ALM, LRM, RLM,
/// the embeddings and overrides, the isolates) are format characters, which
/// `is_control` does not cover. Error output ([`escape_control`]) and JSON
/// output ([`stdout_json`]) escape this one set.
fn is_terminal_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Signer-controlled text (a JSON Patch path, a verification method id) reaches
/// error messages, so every [`is_terminal_control`] character is written as
/// its Rust escape (`\u{1b}`, `\n`, `\u{202e}`, …): a message cannot move the
/// cursor, clear the screen, reorder the line it is printed on or start a
/// forged `Code:`, `Type:` or `Title:` line. Other characters, non-ASCII
/// included, are kept.
fn escape_control(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_terminal_control(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// serde_json's pretty formatter, except that an [`is_terminal_control`]
/// character inside a JSON string is written as a `\uXXXX` escape. serde_json
/// escapes U+0000 to U+001F itself; this adds DEL, the C1 controls and the
/// bidi controls, which it writes raw.
struct TerminalSafeFormatter(serde_json::ser::PrettyFormatter<'static>);

impl serde_json::ser::Formatter for TerminalSafeFormatter {
    fn write_string_fragment<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> std::io::Result<()> {
        let mut start = 0;
        for (i, c) in fragment.char_indices() {
            if is_terminal_control(c) {
                self.0.write_string_fragment(writer, &fragment[start..i])?;
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(writer, "\\u{unit:04x}")?;
                }
                start = i + c.len_utf8();
            }
        }
        self.0.write_string_fragment(writer, &fragment[start..])
    }

    // The layout is the pretty formatter's: every method it defines is passed
    // through.
    fn begin_array<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.begin_array(w)
    }

    fn end_array<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.end_array(w)
    }

    fn begin_array_value<W: ?Sized + std::io::Write>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        self.0.begin_array_value(w, first)
    }

    fn end_array_value<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.end_array_value(w)
    }

    fn begin_object<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.begin_object(w)
    }

    fn end_object<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.end_object(w)
    }

    fn begin_object_key<W: ?Sized + std::io::Write>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        self.0.begin_object_key(w, first)
    }

    fn end_object_key<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.end_object_key(w)
    }

    fn begin_object_value<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.begin_object_value(w)
    }

    fn end_object_value<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.0.end_object_value(w)
    }
}

/// `value` as the pretty JSON the CLI prints on stdout, with every
/// [`is_terminal_control`] character inside a string written as a `\uXXXX`
/// escape. A DID document is controller-authored, and serde_json writes DEL,
/// the C1 controls and the bidi controls raw, so a document could otherwise
/// drive the terminal or reorder the lines it is printed on. The escape is
/// applied whether or not stdout is a terminal, so the output is the same
/// everywhere; it parses to the same value, and other non-ASCII text is
/// printed as is.
fn stdout_json(value: &serde_json::Value) -> Result<String, serde_json::Error> {
    use serde::Serialize as _;
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(
        &mut out,
        TerminalSafeFormatter(serde_json::ser::PrettyFormatter::new()),
    );
    value.serialize(&mut ser)?;
    // Every byte written came from a `&str` or is ASCII, so this cannot fail;
    // it is reported, not assumed away.
    String::from_utf8(out)
        .map_err(|e| serde_json::Error::io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
}

/// What `main` prints for a failed command: the error, one `Caused by:` line
/// per source, and, when an error in the chain carries a specification error
/// code, a `Code:` line with its name followed by a `Type:` line with its type
/// URL and a `Title:` line with its title (fixed strings from
/// [`ErrorCode::type_uri`](did_btcr2::error::ErrorCode::type_uri) and
/// [`ErrorCode::title`](did_btcr2::error::ErrorCode::title)). The three lines
/// come together or not at all; where this says a `Code:` line, it means all
/// three. Every subcommand's failure passes through
/// here, so a malformed DID reports `INVALID_DID` (or `METHOD_NOT_SUPPORTED`)
/// whichever subcommand parsed it, while argument (a refused
/// `--min-conf` included), I/O, key, JSON (a `--patch` or
/// `--intermediate-document` file that is not JSON, unless it nests past the
/// document depth bound: a `--patch` then prints `INVALID_DID_UPDATE` and an
/// `--intermediate-document` `INVALID_DID_DOCUMENT`, at any depth, the scan
/// coming before every other check of the file) and transport failures
/// (an unreachable Esplora) print no `Code:` line; the HTTP binding reports a
/// refused `minConf` as `INVALID_OPTIONS` and an unreachable Esplora as
/// `INTERNAL_ERROR`. A `--sidecar` file is read through the core's
/// `SidecarData::from_json_slice`, so one nested past the document depth bound
/// prints `INVALID_OPTIONS` and where the nesting sits, even when it is not
/// UTF-8, and a `--patch` file nested past the bound
/// prints `INVALID_DID_UPDATE` even when it is not UTF-8; otherwise a sidecar
/// that is not UTF-8, not JSON or not sidecar data, or that repeats a member
/// name, its `genesisDocument` included, prints `INVALID_OPTIONS`, the code
/// the HTTP binding answers for a malformed sidecar; a repeat in an
/// `--intermediate-document` file prints `INVALID_DID_DOCUMENT`, as does an
/// `--intermediate-document` that is not a conformant DID document. A
/// `--patch` file that is not UTF-8, a repeat in a `--patch` file, or an
/// operation in it that is not a JSON object, prints no `Code:` line. Neither
/// does the
/// refusal to announce while the `--sidecar` input holds an unprocessed
/// update: that is a rule for the DID controller, not a resolution outcome.
/// A driver precondition (the resolver was not given what it asked for)
/// prints `INTERNAL_ERROR`.
/// Control characters and Unicode bidi controls in the messages are printed
/// as escapes (`escape_control`).
fn render_error(error: &CliRunError) -> String {
    let mut out = format!("Error: {}\n", escape_control(&error.to_string()));
    for source in error.sources().skip(1) {
        out.push_str(&format!(
            "  Caused by: {}\n",
            escape_control(&source.to_string())
        ));
    }
    if let Some(code) = did_btcr2_client::spec_code_in_chain(error) {
        out.push_str(&format!("  Code: {}\n", code.name()));
        out.push_str(&format!("  Type: {}\n", code.type_uri()));
        out.push_str(&format!("  Title: {}\n", code.title()));
    }
    out
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        // An early-closing stdout reader (`create … | head`, `… | grep -q`, a quit
        // pager) is normal Unix pipeline usage, not a failure: map ONLY a stdout
        // BrokenPipe to a clean exit, printing nothing to stderr. Scoped to the
        // dedicated StdoutClosed variant (not a chain-wide probe) so a closed
        // stdin/file BrokenPipe stays CliRunError::Io and remains a FAILURE.
        Err(CliRunError::StdoutClosed(ref e)) if e.kind() == std::io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprint!("{}", render_error(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/code_tail.rs"]
mod code_tail;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_tail::code_tail;
    use did_btcr2::error::ErrorCode;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;

    const SAMPLE_DID: &str =
        "did:btcr2:k1qqpuwwde82nennsavvf0lqfnlvx7frrgzs57lchr02q8mz49qzaaxmqphnvcx";

    fn args_from_strings(strings: &[&str]) -> Vec<OsString> {
        strings.iter().map(OsString::from).collect()
    }

    /// `--version` and the first line of `--help` name the binary a user runs,
    /// `did-btcr2`, not the package that builds it, `did-btcr2-cli`. The
    /// literal name keeps the test meaningful if the constants stop being
    /// derived from the manifest.
    #[test]
    fn version_and_help_name_the_binary() {
        let header = format!("did-btcr2 v{}", env!("CARGO_PKG_VERSION"));
        assert_eq!(Args::VERSION, format!("{header}\n"));
        assert_eq!(Args::HELP.lines().next(), Some(&*header));
    }

    /// `deactivate` applies no patch, so a `--patch` is refused by name
    /// instead of being accepted and ignored.
    #[test]
    fn deactivate_refuses_a_patch() {
        let err = Args::parse(args_from_strings(&[
            "deactivate",
            SAMPLE_DID,
            "--patch",
            "p.json",
        ]))
        .expect_err("deactivate takes no patch");
        assert!(
            matches!(err, CliRunError::Cli(CliError::Unknown(ref a)) if a == "--patch"),
            "got {err:?}"
        );
    }

    /// The guard that refuses `deactivate --patch` leaves `update`'s alone.
    #[test]
    fn update_still_takes_a_patch() {
        let parsed = Args::parse(args_from_strings(&[
            "update", SAMPLE_DID, "--patch", "p.json",
        ]))
        .expect("update takes a patch");
        let Command::Update { patch, .. } = parsed.command else {
            panic!("expected an Update command");
        };
        assert_eq!(patch, PathBuf::from("p.json"));
    }

    const COMMANDS: [&str; 4] = ["create", "resolve", "update", "deactivate"];

    /// The `--flag` names each command lists in the help. A command's section
    /// starts at a line indented by exactly two spaces whose first word is the
    /// command; a flag line starts with `--` after its indentation, and its
    /// flags are the `--name` tokens before the description column (the first
    /// run of two spaces).
    fn help_flags(help: &str) -> BTreeMap<&'static str, BTreeSet<String>> {
        let mut flags: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
        let mut current = None;
        for line in help.lines() {
            if line.starts_with("  ") && !line.starts_with("   ") {
                let first = line.split_whitespace().next();
                current = COMMANDS.into_iter().find(|c| Some(*c) == first);
                if let Some(command) = current {
                    flags.entry(command).or_default();
                }
                continue;
            }
            let (Some(command), Some(names)) = (current, line.trim_start().strip_prefix("--"))
            else {
                continue;
            };
            let names = format!("--{}", names.split("  ").next().unwrap_or_default());
            flags.entry(command).or_default().extend(
                names
                    .split_whitespace()
                    .filter(|token| token.starts_with("--"))
                    .map(str::to_string),
            );
        }
        flags
    }

    /// The `--flag` names each command lists in the README's
    /// `## Command-line client` section. The section runs from that heading to
    /// the next line starting with `## ` (a `### ` heading does not end it); in
    /// it, a `### <command>` heading starts a command, and each list item that
    /// starts ``- `--name`` names one flag.
    fn readme_flags(readme: &str) -> BTreeMap<&'static str, BTreeSet<String>> {
        let mut lines = readme
            .lines()
            .skip_while(|line| *line != "## Command-line client");
        assert!(
            lines.next().is_some(),
            "the README has no `## Command-line client` section"
        );
        let mut flags: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
        let mut current = None;
        for line in lines.take_while(|line| !line.starts_with("## ")) {
            if let Some(heading) = line.strip_prefix("### ") {
                current = COMMANDS.into_iter().find(|c| *c == heading.trim());
                if let Some(command) = current {
                    flags.entry(command).or_default();
                }
                continue;
            }
            let (Some(command), Some(item)) = (current, line.strip_prefix("- `--")) else {
                continue;
            };
            let name: String = item
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            flags
                .entry(command)
                .or_default()
                .insert(format!("--{name}"));
        }
        flags
    }

    fn set(flags: &[&str]) -> BTreeSet<String> {
        flags.iter().map(|f| f.to_string()).collect()
    }

    /// The two extractors read the layouts their doc comments state, and
    /// nothing else: description text that mentions a flag, lines outside a
    /// command, and anything after the README section adds no flag.
    #[test]
    fn flag_extractors_read_their_layouts() {
        let help = concat!(
            "tool v1\n",
            "Usage:\n  tool <command>\n",
            "Commands:\n",
            "  update <did>     Change it.\n",
            "    --a <x>        Mentions --c in its description.\n",
            "                   A continuation naming --d.\n",
            "    --b / --e   As for x.\n",
            "  -h --help        Not a command.\n",
            "    --outside      Not under a command.\n",
            "  deactivate <did> End it.\n",
            "    --f   As for update.\n",
        );
        let flags = help_flags(help);
        assert_eq!(
            flags.keys().copied().collect::<Vec<_>>(),
            ["deactivate", "update"]
        );
        assert_eq!(flags["update"], set(&["--a", "--b", "--e"]));
        assert_eq!(flags["deactivate"], set(&["--f"]));

        let readme = concat!(
            "# tool\n",
            "### update\n",
            "- `--before` — above the section.\n",
            "## Command-line client\n",
            "Prose naming `--prose`.\n",
            "### resolve\n",
            "- `--r <n>` — like `--other`, but not it.\n",
            "### update\n",
            "- `--a` — x\n",
            "## Next\n",
            "- `--late` — y\n",
            "### deactivate\n",
            "- `--later` — z\n",
            "### update\n",
            "- `--latest` — w\n",
        );
        let flags = readme_flags(readme);
        assert_eq!(
            flags.keys().copied().collect::<Vec<_>>(),
            ["resolve", "update"]
        );
        assert_eq!(flags["resolve"], set(&["--r"]));
        assert_eq!(flags["update"], set(&["--a"]));
    }

    /// The README's `## Command-line client` section and `--help` list the
    /// same flags for every command, so neither can gain or lose one alone.
    #[test]
    fn the_readme_and_the_help_list_the_same_flags_for_each_command() {
        // Reaches outside this crate to the workspace root; fine for an
        // unpublished binary crate.
        let readme = readme_flags(include_str!("../../../README.md"));
        let help = help_flags(Args::HELP);
        let commands: BTreeSet<&str> = COMMANDS.into_iter().collect();
        assert_eq!(help.keys().copied().collect::<BTreeSet<_>>(), commands);
        assert_eq!(readme.keys().copied().collect::<BTreeSet<_>>(), commands);
        for command in COMMANDS {
            let (in_help, in_readme) = (&help[command], &readme[command]);
            assert!(!in_help.is_empty(), "the help lists no `{command}` flag");
            let help_only: Vec<_> = in_help.difference(in_readme).collect();
            let readme_only: Vec<_> = in_readme.difference(in_help).collect();
            assert!(
                help_only.is_empty() && readme_only.is_empty(),
                "`{command}`: in the help only: {help_only:?}; in the README only: {readme_only:?}"
            );
        }
    }

    /// Whether `command`'s parser takes `flag`: it does unless parsing
    /// `flag x` (after the DID, for a command that takes one) fails with
    /// `flag` itself as the unknown argument.
    fn accepts(command: &str, flag: &str) -> bool {
        let args = if command == "create" {
            vec![command, flag, "x"]
        } else {
            vec![command, SAMPLE_DID, flag, "x"]
        };
        !matches!(
            Args::parse(args_from_strings(&args)),
            Err(CliRunError::Cli(CliError::Unknown(arg))) if arg.to_string_lossy() == flag
        )
    }

    /// Every `"--name"` string literal in the bodies of the subcommand
    /// parsers `parse_create`, `parse_resolve` and `parse_write`, read from
    /// `src`. A body runs from its unindented `fn` line to the next line that
    /// is exactly `}`. Each flag a parser matches is spelled as such a
    /// literal; a literal that names no flag of a given command (the
    /// `--patch` of `update`'s missing-argument error, which `deactivate`
    /// refuses) is left for [`accepts`] to filter out.
    fn parser_flag_literals(src: &str) -> BTreeSet<String> {
        let mut literals = BTreeSet::new();
        for parser in ["parse_create", "parse_resolve", "parse_write"] {
            let start = src
                .find(&format!("\nfn {parser}("))
                .unwrap_or_else(|| panic!("no `fn {parser}` in the source"));
            let body = &src[start..];
            let body = &body[..body.find("\n}\n").expect("the parser's body ends")];
            for (at, _) in body.match_indices("\"--") {
                let rest = &body[at + 3..];
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                    .collect();
                if !name.is_empty() && rest[name.len()..].starts_with('"') {
                    literals.insert(format!("--{name}"));
                }
            }
        }
        literals
    }

    /// The literal scan reads the layout its doc comment states: flag
    /// literals inside the named parsers, and nothing outside them.
    #[test]
    fn parser_flag_literals_reads_only_the_parsers() {
        let src = concat!(
            "fn other() {\n    Some(\"--outside\")\n}\n",
            "fn parse_create(a: A) -> B {\n",
            "    Some(p @ \"--network\") => x,\n",
            "    Some(\"--generate\") => y,\n",
            "    Some(\"--\") => z,\n",
            "    \"--not a flag\"\n",
            "}\n",
            "fn parse_resolve(a: A) -> B {\n    Some(p @ \"--min-conf\") => x,\n}\n",
            "fn parse_write(a: A) -> B {\n    MissingRequired(\"--patch\".to_string())\n}\n",
            "fn after() {\n    Some(\"--after\")\n}\n",
        );
        assert_eq!(
            parser_flag_literals(src),
            set(&["--generate", "--min-conf", "--network", "--patch"])
        );
    }

    /// Every flag the help lists for a command is one that command's parser
    /// takes; the help cannot advertise a flag the parser refuses.
    #[test]
    fn every_flag_in_the_help_is_accepted_by_its_command() {
        for (command, flags) in help_flags(Args::HELP) {
            for flag in &flags {
                assert!(
                    accepts(command, flag),
                    "`{command}` refuses {flag}, which its help lists"
                );
            }
        }
    }

    /// Every flag a command's parser takes is listed in that command's help;
    /// a flag cannot be added to a parser without the help naming it.
    #[test]
    fn every_flag_a_command_accepts_is_in_its_help() {
        let literals = parser_flag_literals(include_str!("main.rs"));
        for flag in ["--generate", "--min-conf", "--patch", "--sidecar-out"] {
            assert!(
                literals.contains(flag),
                "the scan finds {flag}: {literals:?}"
            );
        }
        let help = help_flags(Args::HELP);
        for command in COMMANDS {
            let accepted: BTreeSet<String> = literals
                .iter()
                .filter(|flag| accepts(command, flag))
                .cloned()
                .collect();
            let unlisted: Vec<_> = accepted.difference(&help[command]).collect();
            assert!(
                unlisted.is_empty(),
                "`{command}` accepts {unlisted:?}, which its help does not list"
            );
        }
        assert!(accepts("update", "--patch"));
        assert!(!accepts("deactivate", "--patch"));
    }

    /// The resolve output's `didResolutionMetadata` carries the `contentType`
    /// the core reports, beside the document and its metadata under their
    /// spec keys (`versionId` as a string).
    ///
    /// Spec: did-btcr2/src/data-structures.md "DID Resolution Metadata"
    /// (`contentType` records the media type of the DID document itself).
    #[test]
    fn build_resolution_json_carries_content_type() {
        use did_btcr2::document::{DocumentMetadata, InitialDocument};
        use std::num::NonZeroU64;
        use std::str::FromStr as _;

        let did_str = "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6";
        let did = did_btcr2::identifier::Did::from_str(did_str).expect("well-formed k1 DID");
        let document = did_btcr2::Document::from(
            InitialDocument::from_did(&did, &ResolutionOptions::default())
                .expect("k1 DID generates its initial document"),
        );
        let document_metadata = DocumentMetadata::new(NonZeroU64::MIN, 0);
        let mut result = ResolutionResult::new(document, document_metadata);
        result.resolution_metadata.content_type = Some("application/did".to_string());

        let out = build_resolution_json(&result);
        assert_eq!(
            out["didResolutionMetadata"]["contentType"], "application/did",
            "contentType is the media type the core reports"
        );
        assert_eq!(out["didDocument"]["id"], did_str);
        assert_eq!(
            out["didDocumentMetadata"]["versionId"], "1",
            "versionId is an ASCII string on the wire"
        );
    }

    #[test]
    fn test_parse_resolve_command() {
        let parsed = Args::parse(args_from_strings(&["resolve", SAMPLE_DID])).unwrap();
        assert!(matches!(parsed.command, Command::Resolve { .. }));
        let Command::Resolve { did, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(did, SAMPLE_DID);
    }

    #[test]
    fn test_parse_network() {
        let parsed = Args::parse(args_from_strings(&[
            "resolve",
            "--network",
            "signet",
            SAMPLE_DID,
        ]))
        .unwrap();
        let Command::Resolve { network, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(network, Some("signet".to_string()));
    }

    #[test]
    fn test_parse_esplora_url_override() {
        let parsed = Args::parse(args_from_strings(&[
            "resolve",
            "--esplora-url",
            "https://node.example/api",
            SAMPLE_DID,
        ]))
        .unwrap();
        let Command::Resolve { esplora_url, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(esplora_url, Some("https://node.example/api".to_string()));
    }

    /// `--ipfs-gateway` is parsed into the gateway's base URL, normalized by
    /// the client's gateway rule (the trailing slash dropped).
    #[test]
    fn test_parse_ipfs_gateway_on_resolve() {
        let parsed = Args::parse(args_from_strings(&[
            "resolve",
            "--ipfs-gateway",
            "https://ipfs.example/",
            SAMPLE_DID,
        ]))
        .unwrap();
        let Command::Resolve { ipfs_gateway, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(ipfs_gateway.as_deref(), Some("https://ipfs.example"));
    }

    #[test]
    fn test_parse_ipfs_gateway_on_update() {
        let parsed = Args::parse(args_from_strings(&[
            "update",
            SAMPLE_DID,
            "--patch",
            "p.json",
            "--ipfs-gateway",
            "https://ipfs.example/",
        ]))
        .unwrap();
        let Command::Update { ipfs_gateway, .. } = parsed.command else {
            panic!("expected Update");
        };
        assert_eq!(ipfs_gateway.as_deref(), Some("https://ipfs.example"));
    }

    #[test]
    fn test_parse_ipfs_gateway_on_deactivate() {
        let parsed = Args::parse(args_from_strings(&[
            "deactivate",
            SAMPLE_DID,
            "--ipfs-gateway",
            "https://ipfs.example/",
        ]))
        .unwrap();
        let Command::Deactivate { ipfs_gateway, .. } = parsed.command else {
            panic!("expected Deactivate");
        };
        assert_eq!(ipfs_gateway.as_deref(), Some("https://ipfs.example"));
    }

    /// No gateway is compiled in: without the flag there is none.
    #[test]
    fn resolve_without_ipfs_gateway_has_none() {
        let parsed = Args::parse(args_from_strings(&["resolve", SAMPLE_DID])).unwrap();
        let Command::Resolve { ipfs_gateway, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(ipfs_gateway, None);
    }

    /// `args` for `command` on `SAMPLE_DID` (with the `--patch` `update`
    /// requires), followed by `flag` and `value`.
    fn command_with(command: &str, flag: &str, value: OsString) -> Vec<OsString> {
        let mut args = args_from_strings(&[command, SAMPLE_DID, "--patch", "p.json"]);
        if command != "update" {
            args.truncate(2);
        }
        args.push(OsString::from(flag));
        args.push(value);
        args
    }

    /// No refusal prints as onlyargs' "Missing required argument", and none
    /// quotes any of `leaked`.
    fn assert_refusal_hides(printed: &str, leaked: &[&str]) {
        assert!(!printed.contains("Missing required"), "{printed}");
        for text in leaked {
            assert!(!printed.contains(text), "echoes {text}: {printed}");
        }
    }

    /// A gateway URL the client's rule refuses fails while parsing: stderr
    /// names the flag, then the reason, and no part of the value, which may
    /// carry a credential.
    #[test]
    fn an_unusable_ipfs_gateway_is_refused_without_echo() {
        for (value, reason) in [
            (
                "https://u:p@ipfs.example",
                "the IPFS gateway URL carries a userinfo component; pass the gateway's base URL \
                 alone",
            ),
            (
                "https://ipfs.example/?k=v",
                "the IPFS gateway URL carries a query string; pass the gateway's base URL alone",
            ),
            (
                "https://ipfs.example#f",
                "the IPFS gateway URL carries a fragment; pass the gateway's base URL alone",
            ),
            (
                "ftp://ipfs.example",
                "the IPFS gateway URL must be an absolute http or https URL",
            ),
            (
                "https://ipfs.example/ipfs/",
                "the IPFS gateway URL ends in /ipfs; pass the gateway's base URL, without the \
                 /ipfs path",
            ),
        ] {
            for command in ["resolve", "update", "deactivate"] {
                let args = command_with(command, "--ipfs-gateway", OsString::from(value));
                let err = Args::parse(args).expect_err("an unusable gateway URL is refused");
                assert!(
                    matches!(err, CliRunError::IpfsGateway(_)),
                    "{command} `{value}`: got {err:?}"
                );
                let printed = render_error(&err);
                assert_eq!(
                    printed,
                    format!("Error: --ipfs-gateway <url> is refused\n  Caused by: {reason}\n"),
                    "{command} `{value}`"
                );
                assert_refusal_hides(&printed, &["u:p", "k=v", "#f", "ipfs.example"]);
            }
        }
    }

    /// A URL flag's value that is not UTF-8 is refused unread: stderr names
    /// the flag and quotes no byte of the value. onlyargs' own string parser
    /// would quote it.
    #[test]
    fn a_url_flag_value_that_is_not_utf8_is_refused_without_echo() {
        use std::os::unix::ffi::OsStringExt as _;
        for flag in ["--ipfs-gateway", "--esplora-url"] {
            for command in ["resolve", "update", "deactivate"] {
                let value = OsString::from_vec(b"https://u:p@h.example/\xff".to_vec());
                let err = Args::parse(command_with(command, flag, value))
                    .expect_err("a value that is not UTF-8 is refused");
                assert!(
                    matches!(err, CliRunError::NotUtf8 { flag: f } if f == flag),
                    "{command} {flag}: got {err:?}"
                );
                let printed = render_error(&err);
                assert_eq!(
                    printed,
                    format!(
                        "Error: {flag} takes a value in UTF-8; the value given is not, and it is \
                         not echoed\n"
                    ),
                    "{command} {flag}"
                );
                assert_refusal_hides(&printed, &["u:p", "h.example"]);
            }
        }
    }

    /// `--esplora-url` is checked when the client is built, not while
    /// parsing; a UTF-8 value parses as given.
    #[test]
    fn an_esplora_url_value_parses_as_given() {
        for command in ["resolve", "update", "deactivate"] {
            let args = command_with(command, "--esplora-url", OsString::from("http://h/api/"));
            let parsed = Args::parse(args).expect("a UTF-8 value parses");
            let esplora_url = match parsed.command {
                Command::Resolve { esplora_url, .. }
                | Command::Update { esplora_url, .. }
                | Command::Deactivate { esplora_url, .. } => esplora_url,
                Command::Create { .. } => panic!("{command}: not a resolving command"),
            };
            assert_eq!(esplora_url.as_deref(), Some("http://h/api/"), "{command}");
        }
    }

    #[test]
    fn ipfs_gateway_needs_a_value() {
        let err = Args::parse(args_from_strings(&[
            "resolve",
            SAMPLE_DID,
            "--ipfs-gateway",
        ]))
        .expect_err("the flag needs a value");
        assert!(
            matches!(err, CliRunError::Cli(CliError::MissingValue(ref flag)) if flag == "--ipfs-gateway"),
            "got {err:?}"
        );
    }

    /// What stderr shows for an unrecognized argument that looks like a URL.
    const URL_ARGUMENT_PRINTED: &str = "Error: an unrecognized argument looks like a URL and is \
        not echoed; pass a URL as the value after its flag, as in --esplora-url <url> or \
        --ipfs-gateway <url>\n";

    /// An unrecognized argument that looks like a URL is refused without echo
    /// by every resolving command: a URL glued to its flag with `=`, or a
    /// stray URL after the DID. Any other unrecognized argument is still
    /// named.
    #[test]
    fn an_unrecognized_url_argument_is_refused_without_echo() {
        for command in ["resolve", "update", "deactivate"] {
            for stray in [
                "--ipfs-gateway=https://u:p@h",
                "--esplora-url=https://u:p@h",
                "https://u:p@h",
            ] {
                let err = Args::parse(args_from_strings(&[command, SAMPLE_DID, stray]))
                    .expect_err("a URL-shaped unrecognized argument is refused");
                assert!(
                    matches!(err, CliRunError::UrlArgument),
                    "{command} `{stray}`: got {err:?}"
                );
                let printed = render_error(&err);
                assert_eq!(printed, URL_ARGUMENT_PRINTED, "{command} `{stray}`");
                assert_refusal_hides(&printed, &["u:p", "@h"]);
            }
            let err = Args::parse(args_from_strings(&[command, SAMPLE_DID, "--bogus"]))
                .expect_err("an unknown flag is refused");
            assert!(
                matches!(err, CliRunError::Cli(CliError::Unknown(ref arg)) if arg == "--bogus"),
                "{command}: got {err:?}"
            );
        }
    }

    /// The same refusal before the command (the global-flag loop) and in
    /// `create`, which takes neither URL flag.
    #[test]
    fn a_url_argument_before_the_command_or_to_create_is_refused_without_echo() {
        let cases: [&[&str]; 5] = [
            &["--ipfs-gateway=https://u:p@h", "resolve", SAMPLE_DID],
            &["--esplora-url=https://u:p@h", "resolve", SAMPLE_DID],
            &["create", "--ipfs-gateway=https://u:p@h"],
            &["create", "--esplora-url=https://u:p@h"],
            &["create", "https://u:p@h"],
        ];
        for args in cases {
            let err = Args::parse(args_from_strings(args))
                .expect_err("a URL-shaped unrecognized argument is refused");
            assert!(
                matches!(err, CliRunError::UrlArgument),
                "{args:?}: got {err:?}"
            );
            let printed = render_error(&err);
            assert_eq!(printed, URL_ARGUMENT_PRINTED, "{args:?}");
            assert_refusal_hides(&printed, &["u:p", "@h"]);
        }
        let cases: [&[&str]; 2] = [&["--bogus", "resolve", SAMPLE_DID], &["create", "--bogus"]];
        for args in cases {
            let err = Args::parse(args_from_strings(args)).expect_err("an unknown flag is refused");
            assert!(
                matches!(err, CliRunError::Cli(CliError::Unknown(ref arg)) if arg == "--bogus"),
                "{args:?}: got {err:?}"
            );
        }
    }

    /// The commands that resolve, each of which takes `--min-conf`.
    const RESOLVING_COMMANDS: [&str; 3] = ["resolve", "update", "deactivate"];

    /// `--min-conf` takes the `minConf` strings of the specification
    /// (did-btcr2/src/data-structures.md:346) and refuses every other value
    /// while the arguments are parsed, so before any request.
    #[test]
    fn test_parse_min_conf() {
        use did_btcr2::options::MinConfError;

        for command in RESOLVING_COMMANDS {
            for (text, value) in [
                ("1", 1),
                ("6", 6),
                ("4294967296", 1 << 32),
                ("9007199254740991", (1 << 53) - 1),
            ] {
                let args = command_with(command, "--min-conf", OsString::from(text));
                let parsed = Args::parse(args).expect("a minConf parses");
                let (Command::Resolve { min_conf, .. }
                | Command::Update { min_conf, .. }
                | Command::Deactivate { min_conf, .. }) = parsed.command
                else {
                    panic!("{command}: expected a command that resolves");
                };
                assert_eq!(min_conf.map(MinConf::get), Some(value), "{command} {text}");
            }

            for (bad, expected) in [
                ("06", MinConfError::Form),
                ("+2", MinConfError::Form),
                ("-2", MinConfError::Form),
                ("0", MinConfError::Form),
                ("six", MinConfError::Form),
                ("", MinConfError::Form),
                ("6.0", MinConfError::Form),
                ("9007199254740992", MinConfError::OutOfRange),
            ] {
                let args = command_with(command, "--min-conf", OsString::from(bad));
                let err = Args::parse(args).expect_err("not a minConf");
                assert!(
                    matches!(err, CliRunError::MinConf(e) if e == expected),
                    "{command} `{bad}`: got {err:?}"
                );
                assert_eq!(
                    render_error(&err),
                    format!("Error: --min-conf <n> is refused\n  Caused by: {expected}\n"),
                    "{command} `{bad}`"
                );
            }
        }

        // Absent: the resolver's default applies, the CLI pins nothing.
        let parsed = Args::parse(args_from_strings(&["resolve", SAMPLE_DID])).unwrap();
        let Command::Resolve { min_conf, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(min_conf, None);
    }

    /// A `--min-conf` value that is not UTF-8 is refused unread, and a
    /// missing one is a missing value, each naming the flag.
    #[test]
    fn a_min_conf_that_is_not_utf8_or_missing_names_the_flag() {
        use std::os::unix::ffi::OsStringExt as _;
        for command in RESOLVING_COMMANDS {
            let args = command_with(command, "--min-conf", OsString::from_vec(b"6\xff".to_vec()));
            let err = Args::parse(args.clone()).expect_err("not UTF-8");
            assert!(
                matches!(err, CliRunError::NotUtf8 { flag: "--min-conf" }),
                "{command}: got {err:?}"
            );
            assert_eq!(
                render_error(&err),
                "Error: --min-conf takes a value in UTF-8; the value given is not, and it is not \
                 echoed\n",
                "{command}"
            );

            let without_value = args[..args.len() - 1].to_vec();
            let err = Args::parse(without_value).expect_err("no value");
            assert!(
                matches!(err, CliRunError::Cli(CliError::MissingValue(ref flag)) if flag == "--min-conf"),
                "{command}: got {err:?}"
            );
        }
    }

    #[test]
    fn test_parse_sidecar() {
        let parsed = Args::parse(args_from_strings(&[
            "resolve",
            "--sidecar",
            "/tmp/s.json",
            SAMPLE_DID,
        ]))
        .unwrap();
        let Command::Resolve { sidecar, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(sidecar, Some(PathBuf::from("/tmp/s.json")));
    }

    #[test]
    fn test_parse_sidecar_absent_is_none() {
        let parsed = Args::parse(args_from_strings(&["resolve", SAMPLE_DID])).unwrap();
        let Command::Resolve { sidecar, .. } = parsed.command else {
            panic!("expected Resolve");
        };
        assert_eq!(sidecar, None);
    }

    #[test]
    fn test_parse_no_command() {
        assert!(matches!(
            Args::parse(args_from_strings(&[])).unwrap_err(),
            CliRunError::Cli(CliError::MissingRequired(_))
        ));
    }

    /// A first argument that names no command is refused as such, without
    /// being described as a missing argument and without quoting it.
    #[test]
    fn test_parse_unknown_command() {
        for command in ["frobnicate", "https://u:p@h"] {
            let err = Args::parse(args_from_strings(&[command, SAMPLE_DID])).unwrap_err();
            assert!(
                matches!(err, CliRunError::UnknownCommand),
                "{command}: {err:?}"
            );
            let printed = render_error(&err);
            assert_eq!(
                printed,
                "Error: unknown command; expected create, resolve, update or deactivate\n"
            );
            assert_refusal_hides(&printed, &[command]);
        }
    }

    #[test]
    fn test_parse_unknown_flag() {
        let err = Args::parse(args_from_strings(&["resolve", "--bogus", SAMPLE_DID])).unwrap_err();
        assert!(
            matches!(err, CliRunError::Cli(CliError::Unknown(_))),
            "{err:?}"
        );
        assert_eq!(
            render_error(&err),
            "Error: invalid command-line arguments\n  Caused by: Unknown argument: \"--bogus\"\n"
        );
    }

    #[test]
    fn parse_update_command() {
        let parsed = Args::parse(args_from_strings(&[
            "update",
            SAMPLE_DID,
            "--patch",
            "p.json",
            "--key-file",
            "k.hex",
            "--fee",
            "500",
            "--sidecar-out",
            "out.json",
        ]))
        .unwrap();
        let Command::Update {
            did,
            patch,
            key_file,
            fee,
            sidecar_out,
            ..
        } = parsed.command
        else {
            panic!("expected an Update command");
        };
        assert_eq!(did, SAMPLE_DID);
        assert_eq!(patch, PathBuf::from("p.json"));
        assert_eq!(key_file, Some(PathBuf::from("k.hex")));
        assert_eq!(fee, FeeArg::Absolute(500));
        // The write-path `--sidecar-out` OUTPUT threads to Command::Update.
        assert_eq!(sidecar_out, Some(PathBuf::from("out.json")));
    }

    #[test]
    fn parse_update_sidecar_out_absent_is_none() {
        let parsed = Args::parse(args_from_strings(&[
            "update",
            SAMPLE_DID,
            "--patch",
            "p.json",
            "--key-file",
            "k.hex",
        ]))
        .unwrap();
        let Command::Update { sidecar_out, .. } = parsed.command else {
            panic!("expected an Update command");
        };
        assert_eq!(sidecar_out, None);
    }

    #[test]
    fn parse_update_requires_patch() {
        // `update` without --patch is a missing-required error.
        assert!(matches!(
            Args::parse(args_from_strings(&[
                "update",
                SAMPLE_DID,
                "--key-file",
                "k.hex"
            ]))
            .unwrap_err(),
            CliRunError::Cli(CliError::MissingRequired(_))
        ));
    }

    #[test]
    fn parse_deactivate_command() {
        let parsed = Args::parse(args_from_strings(&[
            "deactivate",
            SAMPLE_DID,
            "--key-stdin",
            "--yes",
            "--feerate",
            "2.5",
            "--sidecar-out",
            "out.json",
        ]))
        .unwrap();
        let Command::Deactivate {
            did,
            key_stdin,
            yes,
            fee,
            sidecar_out,
            ..
        } = parsed.command
        else {
            panic!("expected a Deactivate command");
        };
        assert_eq!(did, SAMPLE_DID);
        assert!(key_stdin);
        assert!(yes);
        assert_eq!(fee, FeeArg::Rate(2.5));
        // The write-path `--sidecar-out` OUTPUT threads to Command::Deactivate.
        assert_eq!(sidecar_out, Some(PathBuf::from("out.json")));
    }

    #[test]
    fn parse_deactivate_sidecar_out_absent_is_none() {
        let parsed = Args::parse(args_from_strings(&[
            "deactivate",
            SAMPLE_DID,
            "--key-stdin",
            "--yes",
        ]))
        .unwrap();
        let Command::Deactivate { sidecar_out, .. } = parsed.command else {
            panic!("expected a Deactivate command");
        };
        assert_eq!(sidecar_out, None);
    }

    /// A client-created Mutinynet document of the test key, its `service`
    /// list (`[P2PKH, P2WPKH, P2TR]`, ids `<did>#initial…`) changed by
    /// `edit`, parsed again.
    fn created_document_with(
        edit: impl FnOnce(&mut Vec<serde_json::Value>),
    ) -> (did_btcr2::identifier::Did, did_btcr2::Document) {
        let client = Client::new(
            "http://fake".to_string(),
            FakeTransport::new(Rc::new(Cell::new(0))),
        );
        let pk = test_secret_key().public_key(&secp256k1::Secp256k1::new());
        let created = client
            .create(&pk, did_btcr2::identifier::Network::Mutinynet)
            .expect("create succeeds");
        let mut json = created.as_ref().clone();
        let did: did_btcr2::identifier::Did = json["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");
        edit(json["service"].as_array_mut().expect("service is an array"));
        let doc = did_btcr2::Document::from_json_value(json).expect("the edited document parses");
        (did, doc)
    }

    /// A `SingletonBeacon` service named `id` on `endpoint`.
    fn singleton_service(id: &str, endpoint: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({"id": id, "type": "SingletonBeacon", "serviceEndpoint": endpoint})
    }

    /// The declared id of the beacon `select_beacon` picks for `flag`.
    fn selected_id(doc: &did_btcr2::Document, flag: Option<&str>) -> String {
        select_beacon(doc, flag)
            .unwrap_or_else(|e| panic!("--beacon {flag:?} selects a beacon: {e:?}"))
            .id()
            .as_str()
            .to_owned()
    }

    /// An address type names the Singleton beacon whose address has that
    /// type, wherever the document lists it: in `[P2TR, P2PKH, P2WPKH]` the
    /// old fixed position of the default holds the P2PKH beacon.
    #[test]
    fn select_beacon_picks_the_singleton_beacon_with_the_requested_address_type() {
        let (did, doc) = created_document_with(|services| {
            let rotated = vec![
                services[2].clone(),
                services[0].clone(),
                services[1].clone(),
            ];
            *services = rotated;
        });
        let id = |fragment: &str| format!("{}{fragment}", did.encode());

        for flag in [None, Some("p2wpkh"), Some("P2WPKH")] {
            assert_eq!(selected_id(&doc, flag), id("#initialP2WPKH"), "{flag:?}");
        }
        assert_eq!(selected_id(&doc, Some("P2PKH")), id("#initialP2PKH"));
        assert_eq!(selected_id(&doc, Some("p2tr")), id("#initialP2TR"));

        let default = select_beacon(&doc, None).expect("the P2WPKH beacon");
        let last = doc
            .beacons()
            .nth(2)
            .expect("the document has three beacons");
        assert_eq!(default.id(), last.id());
    }

    /// Two Singleton beacons with the requested address type are refused,
    /// listing both ids in a form `--beacon` accepts; the omitted flag gets
    /// the same variant, and its message names the default.
    #[test]
    fn select_beacon_refuses_two_singleton_beacons_with_the_requested_type() {
        let (did, doc) = created_document_with(|services| {
            let second = singleton_service("#second", &services[1]["serviceEndpoint"]);
            services.push(second);
        });
        let ids = format!(
            r#""{did}#initialP2WPKH", "{did}#second""#,
            did = did.encode()
        );

        let omitted = select_beacon(&doc, None).expect_err("two P2WPKH beacons");
        match &omitted {
            CliRunError::AmbiguousBeacon {
                requested: BeaconRequest::Default,
                ids: listed,
            } => assert_eq!(listed, &ids),
            other => panic!("expected AmbiguousBeacon for the default, got {other:?}"),
        }
        assert_eq!(
            omitted.to_string(),
            format!("--beacon \"P2WPKH\" (the default) matches more than one beacon: {ids}")
        );

        let explicit = select_beacon(&doc, Some("P2WPKH")).expect_err("two P2WPKH beacons");
        match &explicit {
            CliRunError::AmbiguousBeacon {
                requested,
                ids: listed,
            } => {
                assert_eq!(requested, &BeaconRequest::Given("P2WPKH".to_string()));
                assert_eq!(listed, &ids);
            }
            other => panic!("expected AmbiguousBeacon, got {other:?}"),
        }
        let message = explicit.to_string();
        assert!(
            message.starts_with(r#"--beacon "P2WPKH" matches"#),
            "{message}"
        );
    }

    /// A document with no P2WPKH beacon of any type refuses the omitted flag
    /// as it refuses `--beacon P2WPKH`, with no fallback to a beacon of
    /// another address type; only the message says the value was the default.
    #[test]
    fn select_beacon_without_a_p2wpkh_beacon_fails_like_an_explicit_p2wpkh() {
        let (_, doc) = created_document_with(|services| {
            services.remove(1);
        });

        let omitted = select_beacon(&doc, None).expect_err("no P2WPKH beacon");
        assert!(
            matches!(
                &omitted,
                CliRunError::NoMatchingBeacon {
                    requested: BeaconRequest::Default
                }
            ),
            "{omitted:?}"
        );
        assert_eq!(
            omitted.to_string(),
            r#"no beacon in the resolved document matches --beacon "P2WPKH" (the default)"#
        );

        let explicit = select_beacon(&doc, Some("P2WPKH")).expect_err("no P2WPKH beacon");
        match &explicit {
            CliRunError::NoMatchingBeacon { requested } => {
                assert_eq!(requested, &BeaconRequest::Given("P2WPKH".to_string()));
            }
            other => panic!("expected NoMatchingBeacon, got {other:?}"),
        }
        assert_eq!(
            explicit.to_string(),
            r#"no beacon in the resolved document matches --beacon "P2WPKH""#
        );
    }

    /// A service id names a service by its fragment or its full DID URL,
    /// exactly otherwise; a duplicated id is refused, listed once for each
    /// service declaring it, not resolved to the first one.
    #[test]
    fn select_beacon_matches_a_service_id_by_fragment_or_full_url() {
        let (did, doc) = created_document_with(|services| {
            let endpoint = services[1]["serviceEndpoint"].clone();
            services.push(singleton_service("#dup", &endpoint));
            services.push(singleton_service("#dup", &endpoint));
        });
        let p2tr = format!("{}#initialP2TR", did.encode());

        assert_eq!(selected_id(&doc, Some("#initialP2TR")), p2tr);
        assert_eq!(selected_id(&doc, Some(&p2tr)), p2tr);

        for value in ["initialP2TR", "#initialp2tr"] {
            match select_beacon(&doc, Some(value)) {
                Err(CliRunError::NoMatchingBeacon { requested }) => {
                    assert_eq!(requested, BeaconRequest::Given(value.to_string()));
                }
                other => panic!("--beacon {value} must match nothing, got {other:?}"),
            }
        }

        let dup = format!("{}#dup", did.encode());
        for value in ["#dup", dup.as_str()] {
            match select_beacon(&doc, Some(value)) {
                Err(CliRunError::AmbiguousBeacon { requested, ids }) => {
                    assert_eq!(requested, BeaconRequest::Given(value.to_string()));
                    assert_eq!(ids, format!(r#""{dup}", "{dup}""#));
                }
                other => panic!("two services named #dup must be refused, got {other:?}"),
            }
        }
    }

    /// Every match of a value naming more than one beacon is listed, once per
    /// service, whether or not the ids repeat, and the refusal advises no
    /// value: when the document declares an id more than once, that id names
    /// none of its beacons. An id spelled relative and absolute is one id. An
    /// id declared once still selects its beacon.
    #[test]
    fn select_beacon_lists_every_match_and_advises_no_value() {
        let (did, shared) = created_document_with(|services| {
            let p2wpkh = services.remove(1);
            let full = p2wpkh["id"]
                .as_str()
                .expect("a string id")
                .replace("#initialP2WPKH", "#dup");
            services.push(singleton_service("#dup", &p2wpkh["serviceEndpoint"]));
            services.push(singleton_service(&full, &p2wpkh["serviceEndpoint"]));
        });
        let dup = format!("{}#dup", did.encode());
        let twice = format!(r#""{dup}", "{dup}""#);

        let omitted = select_beacon(&shared, None).expect_err("two P2WPKH beacons, one id");
        assert_eq!(
            omitted.to_string(),
            format!("--beacon \"P2WPKH\" (the default) matches more than one beacon: {twice}")
        );
        let by_id = select_beacon(&shared, Some(&dup)).expect_err("the id names two beacons");
        assert!(
            matches!(&by_id, CliRunError::AmbiguousBeacon { ids, .. } if ids == &twice),
            "{by_id:?}"
        );

        let id = |fragment: &str| format!("{}{fragment}", did.encode());
        let p2wpkh = id("#initialP2WPKH");
        let (_, pairs) = created_document_with(|services| {
            let endpoint = services[1]["serviceEndpoint"].clone();
            for id in ["#a", "#a", "#b", "#b"] {
                services.push(singleton_service(id, &endpoint));
            }
        });
        match select_beacon(&pairs, None) {
            Err(CliRunError::AmbiguousBeacon { ids, .. }) => assert_eq!(
                ids,
                format!(
                    r#""{p2wpkh}", "{a}", "{a}", "{b}", "{b}""#,
                    a = id("#a"),
                    b = id("#b"),
                )
            ),
            other => {
                panic!("five P2WPKH beacons, three ids: expected AmbiguousBeacon, got {other:?}")
            }
        }
        for fragment in ["#a", "#b"] {
            assert!(
                matches!(
                    select_beacon(&pairs, Some(fragment)),
                    Err(CliRunError::AmbiguousBeacon { .. })
                ),
                "{fragment} is declared twice"
            );
        }

        let (_, mixed) = created_document_with(|services| {
            let endpoint = services[1]["serviceEndpoint"].clone();
            services.push(singleton_service("#dup", &endpoint));
            services.push(singleton_service("#dup", &endpoint));
        });
        match select_beacon(&mixed, None) {
            Err(CliRunError::AmbiguousBeacon { ids, .. }) => {
                assert_eq!(ids, format!(r#""{p2wpkh}", {twice}"#));
            }
            other => {
                panic!("three P2WPKH beacons, two ids: expected AmbiguousBeacon, got {other:?}")
            }
        }
        assert_eq!(selected_id(&mixed, Some(&p2wpkh)), p2wpkh);
    }

    /// The `--beacon` value and the document's service ids reach the
    /// refusals quoted and escaped as Rust string literals, so a control
    /// character in either prints as its escape, not raw.
    #[test]
    fn select_beacon_refusals_quote_and_escape_the_value_and_the_ids() {
        let (did, doc) = created_document_with(|services| {
            let endpoint = services[1]["serviceEndpoint"].clone();
            services.push(singleton_service("#a\u{1b}[2J", &endpoint));
            services.push(singleton_service("#a\u{1b}[2J", &endpoint));
        });

        let nothing = select_beacon(&doc, Some("#x\ny")).expect_err("no such id");
        assert_eq!(
            nothing.to_string(),
            r##"no beacon in the resolved document matches --beacon "#x\ny""##
        );

        let dup = select_beacon(&doc, Some("#a\u{1b}[2J")).expect_err("declared twice");
        assert_eq!(
            dup.to_string(),
            format!(
                r##"--beacon "#a\u{{1b}}[2J" matches more than one beacon: "{did}#a\u{{1b}}[2J", "{did}#a\u{{1b}}[2J""##,
                did = did.encode()
            )
        );

        let (_, mixed) = created_document_with(|services| {
            let endpoint = services[1]["serviceEndpoint"].clone();
            services.push(singleton_service("#b\u{202e}", &endpoint));
        });
        let ambiguous = select_beacon(&mixed, None).expect_err("two P2WPKH beacons");
        let message = ambiguous.to_string();
        assert!(message.contains(r#"#b\u{202e}""#), "{message}");
        assert!(!message.contains('\u{202e}'), "{message}");
    }

    #[test]
    fn parse_change_rejects_wrong_network() {
        // a mainnet address must be rejected when the DID is on testnet —
        // nothing downstream re-checks the change-address network.
        let mainnet = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let err = parse_change_address(mainnet, esploda::bitcoin::Network::Testnet)
            .expect_err("a mainnet change address on testnet must be rejected");
        assert!(matches!(err, CliRunError::Io(_)), "got {err:?}");
    }

    #[test]
    fn parse_change_accepts_matching_network() {
        // A testnet address on the testnet network parses.
        let testnet = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        parse_change_address(testnet, esploda::bitcoin::Network::Testnet)
            .expect("a testnet change address on testnet is accepted");
    }

    #[test]
    fn fee_arg_to_fee() {
        assert!(matches!(FeeArg::Absolute(7).to_fee(), Fee::Absolute(7)));
        assert!(matches!(FeeArg::Default.to_fee(), Fee::Absolute(_)));
        match FeeArg::Rate(3.0).to_fee() {
            Fee::Rate(r) => assert!((r - 3.0).abs() < f64::EPSILON),
            other => panic!("expected a rate fee, got {other:?}"),
        }
    }

    // ── Dispatch test: --dry-run performs ZERO broadcast ─────────────────────

    use std::cell::Cell;
    use std::rc::Rc;

    use ureq::http;

    /// An in-process fake transport for the dispatch test. Routes by path +
    /// method and counts `POST /tx` into a SHARED handle (so the test can read
    /// the count after the fake is moved into the `Client`). Serves an empty
    /// `/txs` (genesis v1), a chain tip, and a funding `/utxo` so the dry-run
    /// build path completes.
    struct FakeTransport {
        post_tx_calls: Rc<Cell<usize>>,
        utxo_calls: Rc<Cell<usize>>,
        /// The path of every `/utxo` request, in order.
        utxo_paths: Rc<RefCell<Vec<String>>>,
    }

    impl FakeTransport {
        fn new(counter: Rc<Cell<usize>>) -> Self {
            Self::with_utxo_counter(counter, Rc::new(Cell::new(0)))
        }

        fn with_utxo_counter(post: Rc<Cell<usize>>, utxo: Rc<Cell<usize>>) -> Self {
            Self::with_utxo_paths(post, utxo, Rc::new(RefCell::new(Vec::new())))
        }

        fn with_utxo_paths(
            post: Rc<Cell<usize>>,
            utxo: Rc<Cell<usize>>,
            paths: Rc<RefCell<Vec<String>>>,
        ) -> Self {
            Self {
                post_tx_calls: post,
                utxo_calls: utxo,
                utxo_paths: paths,
            }
        }
    }

    impl BtcTransport for FakeTransport {
        fn execute(
            &self,
            req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, did_btcr2_client::TransportError> {
            let method = req.method().clone();
            let path = req.uri().path();

            if method == http::Method::POST && path.ends_with("/tx") {
                self.post_tx_calls.set(self.post_tx_calls.get() + 1);
                // Recover the posted tx from its hex body and echo its real txid;
                // the facade cross-checks the response body against the locally
                // computed txid, so an arbitrary body would be rejected.
                let raw = hex::decode(req.body()).expect("the facade posts ASCII hex");
                let tx: esploda::bitcoin::Transaction =
                    esploda::bitcoin::consensus::encode::deserialize(&raw)
                        .expect("the facade posts a consensus-encoded tx");
                return Ok(http::Response::builder()
                    .status(200)
                    .body(tx.txid().to_string().into_bytes())
                    .expect("static status is valid"));
            }

            let body: Vec<u8> = if path.ends_with("/blocks/tip/height") {
                b"100".to_vec()
            } else if path.contains("/address/") && path.ends_with("/utxo") {
                self.utxo_calls.set(self.utxo_calls.get() + 1);
                self.utxo_paths.borrow_mut().push(path.to_string());
                serde_json::json!([{
                    "txid": "0000000000000000000000000000000000000000000000000000000000000001",
                    "vout": 0,
                    "value": 100_000u64,
                    "status": { "confirmed": true, "block_height": 90 }
                }])
                .to_string()
                .into_bytes()
            } else {
                // /txs (empty → genesis) and any other tx-list probe.
                b"[]".to_vec()
            };

            Ok(http::Response::builder()
                .status(200)
                .body(body)
                .expect("static status is valid"))
        }
    }

    // ── Growing-/txs fake transport (CLI round-trip + same-path tests) ───────
    //
    // The constant `FakeTransport` above serves an empty `/txs` forever, pinning
    // a resolve at genesis (v1) — it can never reach v2/v3. To drive the CLI
    // round-trip we need a `/txs` snapshot that GROWS by one confirmed announce
    // tx on each `POST /tx`. Ported from `did-btcr2-client/tests/e2e.rs`.

    use std::cell::RefCell;

    /// Build the served Esplora JSON-API transaction from a recovered broadcast
    /// `bitcoin::Transaction`. The resolver reads the LAST output's
    /// scriptPubKey, the confirmed status, the txid, and each input's prevout
    /// script, so only those carry real data; `status.confirmed` MUST be true or
    /// the re-resolve hits an unconfirmed-beacon-tx error. The announcement is
    /// funded only from `beacon` (the facade's funding selection spends beacon
    /// UTXOs alone), so every input's prevout is `beacon`'s script.
    fn esplora_tx_from_bitcoin(
        tx: &esploda::bitcoin::Transaction,
        beacon: &esploda::bitcoin::Address,
        block_height: u32,
        block_time: i64,
    ) -> serde_json::Value {
        let vin: Vec<serde_json::Value> = tx
            .input
            .iter()
            .map(|input| {
                serde_json::json!({
                    "txid": input.previous_output.txid.to_string(),
                    "vout": input.previous_output.vout,
                    "is_coinbase": false,
                    "scriptsig": "",
                    "sequence": input.sequence.0,
                    "prevout": {
                        "scriptpubkey": beacon.script_pubkey().to_hex_string(),
                        "value": 0,
                    },
                })
            })
            .collect();
        let vout: Vec<serde_json::Value> = tx
            .output
            .iter()
            .map(|o| {
                serde_json::json!({
                    "scriptpubkey": o.script_pubkey.to_hex_string(),
                    "value": o.value,
                })
            })
            .collect();
        let json = serde_json::json!({
            "txid": tx.txid().to_string(),
            "version": tx.version,
            "locktime": 0,
            "vin": vin,
            "vout": vout,
            "size": 0,
            "weight": 0,
            "fee": 0,
            "status": {
                "confirmed": true,
                "block_height": block_height,
                "block_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "block_time": block_time,
            },
        });
        let bridged: esploda::esplora::Transaction =
            serde_json::from_value(json.clone()).expect("the bridged transaction deserializes");
        assert!(
            did_btcr2::beacon::spends_from(&bridged, beacon),
            "esplora_tx_from_bitcoin: the announcement does not spend from {beacon}"
        );
        json
    }

    /// Whether the Esplora JSON transaction `tx` touches `address`, which is
    /// what puts a transaction in an address's history on Esplora: an input
    /// spends a prevout locked to the address's script, or an output pays it.
    /// An address that does not parse touches nothing.
    fn touches(tx: &serde_json::Value, address: &str) -> bool {
        let Ok(address) = address
            .parse::<esploda::bitcoin::Address<esploda::bitcoin::address::NetworkUnchecked>>()
        else {
            return false;
        };
        let script = address.assume_checked().script_pubkey().to_hex_string();
        let locked_here = |spk: &serde_json::Value| spk.as_str() == Some(script.as_str());
        let spends = tx["vin"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|input| locked_here(&input["prevout"]["scriptpubkey"]));
        let pays = tx["vout"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|output| locked_here(&output["scriptpubkey"]));
        spends || pays
    }

    /// Whether `tx` is a signal-shaped transaction by the resolver's own
    /// definition, [`did_btcr2::beacon::signal_bytes`]. [`GrowingTransport`]
    /// lists such a transaction only under the addresses it [`touches`], so
    /// an announcement reaches the resolver only through the beacon it spends
    /// from (and pays its change to), never as a copy in another beacon's
    /// history. Every transaction the fake serves is an announcement; the
    /// check keeps any other entry under every address, as the client's
    /// unit-test fake does.
    fn is_signal_shaped(tx: &serde_json::Value) -> bool {
        serde_json::from_value::<esploda::esplora::Transaction>(tx.clone())
            .ok()
            .and_then(|tx| did_btcr2::beacon::signal_bytes(&tx))
            .is_some()
    }

    /// Shared, interior-mutable state for the growing-/txs transport. Held behind
    /// an `Rc` so the test keeps a handle after the transport is moved into the
    /// `Client`. Each test owns its own instance (single-threaded), so
    /// `RefCell`/`Cell` are correct. Built only by [`GrowingTransport::new`]:
    /// a derived default would start the chain tip at 0, below every block.
    struct GrowingFakeState {
        /// Confirmed beacon announce txs served by `/txs`, as Esplora JSON-API
        /// values. Starts empty and grows by one on each `POST /tx`.
        served_txs: RefCell<Vec<serde_json::Value>>,
        /// Monotonic counter so each `/utxo` call hands back a distinct funding
        /// UTXO (never starves the second announce build).
        utxo_seq: Cell<u32>,
        /// The beacon address of the most recent `/utxo` query: the address
        /// the next broadcast announcement is funded from.
        funding_address: RefCell<Option<String>>,
        /// Count of `POST /tx` calls (broadcasts).
        post_tx_calls: Cell<usize>,
        /// The chain-tip height `/blocks/tip/height` answers. A transaction
        /// mined at height `h` has `tip - h + 1` confirmations. Starts at 200;
        /// a test moves it to age (or not) the announcements already mined.
        tip: Cell<u32>,
        /// The `block_height` the next `POST /tx` is mined at. Starts at 100;
        /// keep it at or below `tip`.
        mine_height: Cell<u32>,
    }

    /// A stateful in-process transport whose `/txs` snapshot GROWS on each
    /// broadcast, so a `resolve --sidecar` after the emit reaches the next
    /// `versionId`.
    struct GrowingTransport {
        state: Rc<GrowingFakeState>,
    }

    impl GrowingTransport {
        /// A fresh fake with the chain tip at 200 and broadcasts mined at
        /// height 100 (101 confirmations, far above any `minConf` the tests
        /// use), plus a handle on its shared state.
        fn new() -> (Self, Rc<GrowingFakeState>) {
            let state = Rc::new(GrowingFakeState {
                served_txs: RefCell::new(Vec::new()),
                utxo_seq: Cell::new(0),
                funding_address: RefCell::new(None),
                post_tx_calls: Cell::new(0),
                tip: Cell::new(200),
                mine_height: Cell::new(100),
            });
            (
                Self {
                    state: Rc::clone(&state),
                },
                state,
            )
        }

        /// A fresh confirmed funding UTXO (distinct outpoint per call) covering
        /// the fee, so both the update and deactivate announce builds are funded
        /// even though the fake does not track spentness.
        fn utxo_body(&self) -> Vec<u8> {
            let n = self.state.utxo_seq.get();
            self.state.utxo_seq.set(n + 1);
            let txid = format!("{n:064x}");
            serde_json::json!([{
                "txid": txid,
                "vout": 0,
                "value": 100_000u64,
                "status": { "confirmed": true, "block_height": 90 }
            }])
            .to_string()
            .into_bytes()
        }
    }

    impl BtcTransport for GrowingTransport {
        fn execute(
            &self,
            req: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, did_btcr2_client::TransportError> {
            let method = req.method().clone();
            let path = req.uri().path();

            // POST /tx: recover the broadcast tx from hex, BUILD the Esplora
            // JSON-API shape (not consensus-decode into it), push it into /txs.
            if method == http::Method::POST && path.ends_with("/tx") {
                self.state
                    .post_tx_calls
                    .set(self.state.post_tx_calls.get() + 1);
                let raw = hex::decode(req.body()).expect("the facade posts ASCII hex");
                let tx: esploda::bitcoin::Transaction =
                    esploda::bitcoin::consensus::encode::deserialize(&raw)
                        .expect("the facade posts a consensus-encoded tx");
                let beacon = self
                    .state
                    .funding_address
                    .borrow()
                    .as_deref()
                    .expect("a broadcast follows the /utxo query that funded it")
                    .parse::<esploda::bitcoin::Address<esploda::bitcoin::address::NetworkUnchecked>>()
                    .expect("the queried beacon address parses")
                    .assume_checked();
                let esplora = esplora_tx_from_bitcoin(
                    &tx,
                    &beacon,
                    self.state.mine_height.get(),
                    1_700_000_000,
                );
                self.state.served_txs.borrow_mut().push(esplora);
                return Ok(http::Response::builder()
                    .status(200)
                    .body(tx.txid().to_string().into_bytes())
                    .expect("static status is valid"));
            }

            let body: Vec<u8> = if path.ends_with("/blocks/tip/height") {
                self.state.tip.get().to_string().into_bytes()
            } else if path.contains("/address/") && path.ends_with("/txs") {
                // The current snapshot of confirmed announce txs, as Esplora
                // lists it under this address.
                let address = path
                    .rsplit('/')
                    .nth(1)
                    .expect("an /address/{address}/txs path names the address");
                let listed: Vec<serde_json::Value> = self
                    .state
                    .served_txs
                    .borrow()
                    .iter()
                    .filter(|tx| !is_signal_shaped(tx) || touches(tx, address))
                    .cloned()
                    .collect();
                serde_json::Value::Array(listed).to_string().into_bytes()
            } else if path.contains("/address/") && path.ends_with("/utxo") {
                let address = path
                    .rsplit('/')
                    .nth(1)
                    .expect("an /address/{address}/utxo path names the address");
                *self.state.funding_address.borrow_mut() = Some(address.to_string());
                self.utxo_body()
            } else if path.ends_with("/fee-estimates") {
                br#"{"6":1.0}"#.to_vec()
            } else {
                b"[]".to_vec()
            };

            Ok(http::Response::builder()
                .status(200)
                .body(body)
                .expect("static status is valid"))
        }
    }

    /// The deterministic key backing the DID, the update proof, and the beacon
    /// inputs (default singleton path).
    fn test_secret_key() -> secp256k1::SecretKey {
        secp256k1::SecretKey::from_slice(&[0x07; 32]).expect("[7u8; 32] is valid")
    }

    /// The same key material as [`test_secret_key`] but as the crate-owned
    /// newtype `WriteParams.update_sk` now takes.
    fn test_update_sk() -> did_btcr2::key::SecretKey {
        did_btcr2::key::SecretKey::try_from([0x07; 32]).expect("[7u8; 32] is valid")
    }

    #[test]
    fn dry_run_no_broadcast() {
        let post_count = Rc::new(Cell::new(0usize));
        let transport = FakeTransport::new(Rc::clone(&post_count));
        let client = Client::new("http://fake".to_string(), transport);
        let sk = test_secret_key();
        let secp = secp256k1::Secp256k1::new();
        let pk = sk.public_key(&secp);

        // Create a genesis DID document via the facade (no I/O).
        let doc = client
            .create(&pk, did_btcr2::identifier::Network::Mutinynet)
            .expect("create succeeds");
        let did: did_btcr2::identifier::Did = doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");
        let vm_id = format!("{}#initialKey", did.encode());

        // Write a benign patch file the dispatch reads.
        let dir = std::env::temp_dir();
        let patch_path = dir.join(format!("did-btcr2-cli-dryrun-{}.json", std::process::id()));
        // A fresh --sidecar-out path that must NOT exist after a --dry-run.
        let sc_path = dir.join(format!(
            "did-btcr2-cli-dryrun-sidecar-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sc_path);
        std::fs::write(
            &patch_path,
            serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                .to_string(),
        )
        .expect("write patch file");

        let result = execute_write(
            &client,
            WriteParams {
                did,
                patch: Some(patch_path.clone()),
                vm_id,
                update_sk: test_update_sk(),
                beacon_sk: sk,
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: true,
                yes: true,
                sidecar: None,
                sidecar_out: Some(sc_path.clone()),
                min_conf: None,
            },
            || unreachable!("--yes skips the broadcast confirm"),
        );

        let _ = std::fs::remove_file(&patch_path);
        // Keep the client (and its moved-in fake) alive until the assertion.
        drop(client);
        result.expect("dry-run dispatch succeeds");

        // The whole point: a --dry-run issues ZERO POST /tx.
        assert_eq!(post_count.get(), 0, "a --dry-run broadcasts nothing");
        // A --dry-run --sidecar-out writes NO file (emit sits after broadcast).
        assert!(
            !sc_path.exists(),
            "a --dry-run --sidecar-out writes no file"
        );
        let _ = std::fs::remove_file(&sc_path);
    }

    /// The test key's regtest P2PKH and P2WPKH addresses. Signing uses the
    /// compressed key, so they are derived from its 33-byte serialization.
    fn test_key_regtest_addresses() -> (esploda::bitcoin::Address, esploda::bitcoin::Address) {
        let pk = test_secret_key().public_key(&secp256k1::Secp256k1::new());
        let key = esploda::bitcoin::PublicKey::from_slice(&pk.serialize())
            .expect("a compressed secp256k1 key");
        let network = esploda::bitcoin::Network::Regtest;
        let p2pkh = esploda::bitcoin::Address::p2pkh(&key, network);
        let p2wpkh = esploda::bitcoin::Address::p2wpkh(&key, network)
            .expect("a compressed key has a P2WPKH address");
        (p2pkh, p2wpkh)
    }

    /// The test key's regtest P2TR address: the key-path output of its x-only
    /// key, with no script tree.
    fn test_key_regtest_p2tr() -> esploda::bitcoin::Address {
        let secp = secp256k1::Secp256k1::new();
        let keypair = secp256k1::KeyPair::from_secret_key(&secp, &test_secret_key());
        let (xonly, _parity) = keypair.x_only_public_key();
        esploda::bitcoin::Address::p2tr(&secp, xonly, None, esploda::bitcoin::Network::Regtest)
    }

    /// An x1 regtest DID created offline: its genesis document carries the
    /// test key as its verification method and one `SingletonBeacon` service
    /// per address in `beacons`, `did:btcr2:_#service-<n>` in order. Returns
    /// the DID, its `--sidecar` file and a patch file that only has to sign.
    fn x1_did_with_beacons<T: BtcTransport>(
        client: &Client<T>,
        beacons: &[&esploda::bitcoin::Address],
        tag: &str,
    ) -> (did_btcr2::identifier::Did, PathBuf, PathBuf) {
        let typed: Vec<(&str, &esploda::bitcoin::Address)> = beacons
            .iter()
            .map(|address| ("SingletonBeacon", *address))
            .collect();
        x1_did_with_typed_beacons(client, &typed, tag)
    }

    /// [`x1_did_with_beacons`] with one beacon service per
    /// `(beacon type, address)`, in order.
    fn x1_did_with_typed_beacons<T: BtcTransport>(
        client: &Client<T>,
        beacons: &[(&str, &esploda::bitcoin::Address)],
        tag: &str,
    ) -> (did_btcr2::identifier::Did, PathBuf, PathBuf) {
        let pk = test_secret_key().public_key(&secp256k1::Secp256k1::new());
        let mut intermediate = x1_intermediate_json();
        intermediate["verificationMethod"][0]["publicKeyMultibase"] =
            serde_json::json!(did_btcr2::key::PublicKeyExt::to_multikey(&pk));
        intermediate["service"] = beacons
            .iter()
            .enumerate()
            .map(|(n, (beacon_type, address))| {
                serde_json::json!({
                    "id": format!("did:btcr2:_#service-{n}"),
                    "type": beacon_type,
                    "serviceEndpoint": format!("bitcoin:{address}"),
                })
            })
            .collect();

        let sidecar_path = unique_temp_path(&format!("{tag}-sidecar"));
        let patch_path = unique_temp_path(&format!("{tag}-patch"));
        let did = create_external_and_print(
            client,
            intermediate,
            did_btcr2::identifier::Network::Regtest,
            Some(sidecar_path.clone()),
        )
        .expect("external create succeeds offline");
        // The genesis document has no `alsoKnownAs`, so the add creates it as a
        // set of one URI.
        std::fs::write(
            &patch_path,
            serde_json::json!([{
                "op": "add",
                "path": "/alsoKnownAs",
                "value": ["https://example.com/alias"]
            }])
            .to_string(),
        )
        .expect("write patch file");
        (did, sidecar_path, patch_path)
    }

    /// `WriteParams` for a DID from [`x1_did_with_beacons`], signed and funded
    /// by the test key.
    fn x1_write_params(
        did: &did_btcr2::identifier::Did,
        sidecar: &Path,
        patch: Option<PathBuf>,
        beacon: Option<&str>,
        dry_run: bool,
    ) -> WriteParams {
        WriteParams {
            did: did.clone(),
            patch,
            vm_id: format!("{}#key-0", did.encode()),
            update_sk: test_update_sk(),
            beacon_sk: test_secret_key(),
            beacon: beacon.map(str::to_owned),
            fee: Fee::Absolute(1_000),
            change: None,
            dry_run,
            yes: true,
            sidecar: Some(sidecar.to_path_buf()),
            sidecar_out: None,
            min_conf: None,
        }
    }

    /// A content source that holds nothing and records every CID it is asked
    /// for, in order.
    struct RecordingSource {
        asked: Rc<RefCell<Vec<did_btcr2::cid::Cid>>>,
    }

    impl ContentSource for RecordingSource {
        fn fetch(
            &self,
            cid: &did_btcr2::cid::Cid,
        ) -> Result<Option<Vec<u8>>, did_btcr2_client::ContentSourceError> {
            self.asked.borrow_mut().push(*cid);
            Ok(None)
        }
    }

    /// The resolve a write builds on fetches CAS content through the client's
    /// content source, as `resolve` does: with no `--sidecar`, an x1 DID's
    /// genesis document is asked for by its CID, once, and a source that does
    /// not hold it fails the write `MISSING_GENESIS_DOCUMENT` before any
    /// funding request or broadcast.
    #[test]
    fn execute_write_resolves_through_the_clients_content_source() {
        let (did, sidecar_path, patch_path) = {
            let creator = Client::new(
                "http://fake".to_string(),
                FakeTransport::new(Rc::new(Cell::new(0))),
            );
            let (p2pkh, _) = test_key_regtest_addresses();
            x1_did_with_beacons(&creator, &[&p2pkh], "content-source")
        };
        let did_btcr2::identifier::IdType::External(genesis_hash) = did.components().id_type()
        else {
            panic!("an x1 DID carries its genesis document's hash");
        };

        for patch in [Some(patch_path.clone()), None] {
            let post_count = Rc::new(Cell::new(0usize));
            let utxo_count = Rc::new(Cell::new(0usize));
            let asked = Rc::new(RefCell::new(Vec::new()));
            let client = Client::new(
                "http://fake".to_string(),
                FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count)),
            )
            .with_optional_content_source(Some(RecordingSource {
                asked: Rc::clone(&asked),
            }));
            let mut params = x1_write_params(&did, &sidecar_path, patch.clone(), None, false);
            params.sidecar = None;

            let err = execute_write(&client, params, || {
                unreachable!("the resolve fails before the confirm")
            })
            .expect_err("the source does not hold the genesis document");

            let label = if patch.is_some() {
                "update"
            } else {
                "deactivate"
            };
            assert_eq!(
                did_btcr2_client::spec_code_in_chain(&err),
                Some(ErrorCode::MissingGenesisDocument),
                "{label}: {err:?}"
            );
            assert_eq!(
                *asked.borrow(),
                [did_btcr2::cid::Cid::from(genesis_hash)],
                "{label}: the genesis document is asked for once, by its CID"
            );
            assert_eq!(
                (utxo_count.get(), post_count.get()),
                (0, 0),
                "{label}: no funding request and no broadcast"
            );
        }

        let _ = std::fs::remove_file(&sidecar_path);
        let _ = std::fs::remove_file(&patch_path);
    }

    /// `--beacon P2TR` on a DID whose one beacon is P2PKH names no beacon,
    /// and `execute_write` refuses the update dry run and the deactivation
    /// with `NoMatchingBeacon` before any funding request or broadcast.
    ///
    /// Driven end to end through `execute_write`: an x1 regtest DID resolved
    /// from its `--sidecar` file, whose genesis document carries the test key
    /// as its verification method and the test key's P2PKH address as its one
    /// Singleton beacon. The control with `--beacon P2PKH` then signs for the
    /// beacon's own prevout, so only the flag decides.
    #[test]
    fn cli_beacon_with_no_matching_beacon_is_refused_before_funding() {
        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);

        let (p2pkh, _) = test_key_regtest_addresses();
        assert_ne!(
            p2pkh.to_string(),
            "mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF",
            "the fixture's beacon endpoint is replaced by the test key's address"
        );
        let (did, sidecar_path, patch_path) = x1_did_with_beacons(&client, &[&p2pkh], "no-beacon");

        let update = execute_write(
            &client,
            x1_write_params(
                &did,
                &sidecar_path,
                Some(patch_path.clone()),
                Some("P2TR"),
                true,
            ),
            || unreachable!("the selection fails before the confirm"),
        );
        let deactivate = execute_write(
            &client,
            x1_write_params(&did, &sidecar_path, None, Some("P2TR"), false),
            || unreachable!("the selection fails before the confirm"),
        );
        let after_refusals = (utxo_count.get(), post_count.get());
        let control = execute_write(
            &client,
            x1_write_params(
                &did,
                &sidecar_path,
                Some(patch_path.clone()),
                Some("P2PKH"),
                true,
            ),
            || unreachable!("--dry-run never confirms"),
        );
        let after_control = (utxo_count.get(), post_count.get());

        let _ = std::fs::remove_file(&sidecar_path);
        let _ = std::fs::remove_file(&patch_path);
        drop(client);

        for (label, result) in [("update --dry-run", update), ("deactivate", deactivate)] {
            let err = result.expect_err("the DID has no P2TR beacon");
            match &err {
                CliRunError::NoMatchingBeacon { requested } => {
                    assert_eq!(
                        requested,
                        &BeaconRequest::Given("P2TR".to_string()),
                        "{label}"
                    );
                }
                other => panic!("{label}: expected NoMatchingBeacon, got {other:?}"),
            }
            let printed = render_error(&err);
            assert!(printed.starts_with("Error: "), "{label}: {printed}");
            assert!(!printed.contains("Code:"), "{label}: {printed}");
        }
        assert_eq!(
            after_refusals,
            (0, 0),
            "no funding request (/utxo) and no broadcast (POST /tx) before NoMatchingBeacon"
        );

        control.expect("--beacon P2PKH builds the dry-run transaction");
        assert_eq!(
            after_control,
            (1, 0),
            "the control funds once and broadcasts nothing"
        );
    }

    /// Asserts that `result` is the client's refusal of the CAS or SMT beacon
    /// `id` of type `beacon_type`: the error names the service id and the
    /// type, says announcing on such a beacon needs an Aggregation Service,
    /// prints one `Caused by:` line per source and no `Code:` line. `row`
    /// names the row in a failure.
    fn assert_refused_as_unsupported_beacon(
        result: Result<(), CliRunError>,
        id: &str,
        beacon_type: &str,
        row: &str,
    ) {
        let err = result.expect_err("a CAS or SMT beacon cannot carry the announcement");
        match &err {
            CliRunError::Client(did_btcr2_client::Error::UnsupportedBeacon {
                id: refused_id,
                beacon_type: refused_type,
            }) => {
                assert_eq!(refused_id, id, "{row}");
                assert_eq!(refused_type.to_string(), beacon_type, "{row}");
            }
            other => panic!("{row}: expected UnsupportedBeacon, got {other:?}"),
        }
        let printed = render_error(&err);
        assert!(printed.starts_with("Error: "), "{row}: {printed}");
        assert!(printed.contains(id), "{row}: {printed}");
        assert!(printed.contains(beacon_type), "{row}: {printed}");
        assert!(
            printed.contains("only SingletonBeacon announcements are supported"),
            "{row}: {printed}"
        );
        assert!(printed.contains("Aggregation Service"), "{row}: {printed}");
        assert_eq!(
            caused_by_lines(&printed),
            err.sources().skip(1).count(),
            "{row}: {printed}"
        );
        assert!(!printed.contains("Code:"), "{row}: {printed}");
    }

    /// `--beacon` naming a CAS or SMT beacon of a DID that resolves, by its
    /// service id or by the full DID URL, is refused by the client through
    /// `execute_write`, for an update dry run and for a deactivation, whether
    /// that beacon is the DID's second service or its first: the error names
    /// the service id and the beacon type, says announcing on such a beacon
    /// needs an Aggregation Service, prints no `Code:` line, and comes before
    /// any funding request or broadcast. The DID's Singleton beacon is not
    /// chosen in its place.
    #[test]
    fn cli_beacon_onto_a_cas_or_smt_beacon_is_refused_through_execute_write() {
        let (p2pkh, p2wpkh) = test_key_regtest_addresses();
        for beacon_type in ["CASBeacon", "SMTBeacon"] {
            let post_count = Rc::new(Cell::new(0usize));
            let utxo_count = Rc::new(Cell::new(0usize));
            let transport =
                FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
            let client = Client::new("http://fake".to_string(), transport);

            // The refused beacon as the DID's second service, then as its
            // first with the Singleton beacon second.
            let rows = [
                (
                    1,
                    [("SingletonBeacon", &p2pkh), (beacon_type, &p2wpkh)],
                    format!("{beacon_type}-second"),
                ),
                (
                    0,
                    [(beacon_type, &p2pkh), ("SingletonBeacon", &p2wpkh)],
                    format!("{beacon_type}-first"),
                ),
            ];
            let mut results = Vec::new();
            for (position, beacons, tag) in rows {
                let (did, sidecar_path, patch_path) =
                    x1_did_with_typed_beacons(&client, &beacons, &tag);
                let id = format!("{}#service-{position}", did.encode());
                let short = format!("#service-{position}");
                for requested in [short.as_str(), id.as_str()] {
                    let update = execute_write(
                        &client,
                        x1_write_params(
                            &did,
                            &sidecar_path,
                            Some(patch_path.clone()),
                            Some(requested),
                            true,
                        ),
                        || unreachable!("the refusal comes before the confirm"),
                    );
                    results.push((id.clone(), requested.to_owned(), "update --dry-run", update));
                    let deactivate = execute_write(
                        &client,
                        x1_write_params(&did, &sidecar_path, None, Some(requested), false),
                        || unreachable!("the refusal comes before the confirm"),
                    );
                    results.push((id.clone(), requested.to_owned(), "deactivate", deactivate));
                }
                let _ = std::fs::remove_file(&sidecar_path);
                let _ = std::fs::remove_file(&patch_path);
            }
            let counters = (utxo_count.get(), post_count.get());
            drop(client);

            assert_eq!(results.len(), 8, "{beacon_type}");
            for (id, requested, label, result) in results {
                assert_refused_as_unsupported_beacon(
                    result,
                    &id,
                    beacon_type,
                    &format!("{beacon_type} {requested} {label}"),
                );
            }
            assert_eq!(
                counters,
                (0, 0),
                "{beacon_type}: no funding request and no broadcast"
            );
        }
    }

    /// A regtest P2WPKH address of a key other than [`test_secret_key`].
    fn other_regtest_p2wpkh() -> esploda::bitcoin::Address {
        let sk = secp256k1::SecretKey::from_slice(&[0x09; 32]).expect("[9u8; 32] is valid");
        let pk = sk.public_key(&secp256k1::Secp256k1::new());
        let key = esploda::bitcoin::PublicKey::from_slice(&pk.serialize())
            .expect("a compressed secp256k1 key");
        esploda::bitcoin::Address::p2wpkh(&key, esploda::bitcoin::Network::Regtest)
            .expect("a compressed key has a P2WPKH address")
    }

    /// The document `execute_write` selects the beacon from: the DID resolved
    /// with its `--sidecar` file.
    fn x1_resolved_document<T: BtcTransport>(
        client: &Client<T>,
        did: &did_btcr2::identifier::Did,
        sidecar: &Path,
    ) -> did_btcr2::Document {
        let bytes = std::fs::read(sidecar).expect("read the sidecar file");
        let mut opts = ResolutionOptions::default();
        opts.sidecar_data = Some(parse_sidecar(&bytes).expect("the sidecar parses"));
        let resolved = client.resolve(did, opts).expect("the DID resolves");
        did_btcr2::Document::from_json_value(resolved.document.as_ref().clone())
            .expect("the resolved document parses")
    }

    /// An address type whose only beacon is a CAS or SMT beacon selects it,
    /// and the client refuses it through `execute_write` for an update dry
    /// run and for a deactivation: `--beacon P2WPKH` and the omitted flag on
    /// a DID whose P2WPKH beacon is the CAS or SMT beacon, and `--beacon P2TR`
    /// on a DID whose P2TR beacon is. The error names the service id and the
    /// beacon type, and comes before any funding request or broadcast; the
    /// DID's P2PKH Singleton beacon is not chosen in its place.
    #[test]
    fn cli_beacon_by_address_type_onto_a_cas_or_smt_beacon_is_refused_through_execute_write() {
        let (p2pkh, p2wpkh) = test_key_regtest_addresses();
        let p2tr = test_key_regtest_p2tr();
        for beacon_type in ["CASBeacon", "SMTBeacon"] {
            let post_count = Rc::new(Cell::new(0usize));
            let utxo_count = Rc::new(Cell::new(0usize));
            let transport =
                FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
            let client = Client::new("http://fake".to_string(), transport);

            let rows: [(&esploda::bitcoin::Address, &[Option<&str>], String); 2] = [
                (
                    &p2wpkh,
                    &[None, Some("P2WPKH")],
                    format!("{beacon_type}-p2wpkh"),
                ),
                (&p2tr, &[Some("P2TR")], format!("{beacon_type}-p2tr")),
            ];
            let mut results = Vec::new();
            for (address, requests, tag) in rows {
                let (did, sidecar_path, patch_path) = x1_did_with_typed_beacons(
                    &client,
                    &[("SingletonBeacon", &p2pkh), (beacon_type, address)],
                    &tag,
                );
                let id = format!("{}#service-1", did.encode());
                for &beacon in requests {
                    let update = execute_write(
                        &client,
                        x1_write_params(
                            &did,
                            &sidecar_path,
                            Some(patch_path.clone()),
                            beacon,
                            true,
                        ),
                        || unreachable!("the refusal comes before the confirm"),
                    );
                    results.push((id.clone(), beacon, "update --dry-run", update));
                    let deactivate = execute_write(
                        &client,
                        x1_write_params(&did, &sidecar_path, None, beacon, false),
                        || unreachable!("the refusal comes before the confirm"),
                    );
                    results.push((id.clone(), beacon, "deactivate", deactivate));
                }
                let _ = std::fs::remove_file(&sidecar_path);
                let _ = std::fs::remove_file(&patch_path);
            }
            let counters = (utxo_count.get(), post_count.get());
            drop(client);

            assert_eq!(results.len(), 6, "{beacon_type}");
            for (id, beacon, label, result) in results {
                assert_refused_as_unsupported_beacon(
                    result,
                    &id,
                    beacon_type,
                    &format!("{beacon_type} {beacon:?} {label}"),
                );
            }
            assert_eq!(
                counters,
                (0, 0),
                "{beacon_type}: no funding request and no broadcast"
            );
        }
    }

    /// A Singleton beacon of the requested address type wins over a CAS
    /// beacon of the same type at another address, for the omitted flag and
    /// for `--beacon P2WPKH`: the dry run funds the Singleton beacon's
    /// address once and broadcasts nothing.
    #[test]
    fn cli_beacon_by_address_type_prefers_a_singleton_over_a_cas_beacon() {
        let (_, p2wpkh) = test_key_regtest_addresses();
        let other = other_regtest_p2wpkh();
        assert_ne!(p2wpkh, other, "two distinct P2WPKH addresses");

        for beacon in [None, Some("P2WPKH")] {
            let post_count = Rc::new(Cell::new(0usize));
            let utxo_count = Rc::new(Cell::new(0usize));
            let utxo_paths = Rc::new(RefCell::new(Vec::new()));
            let transport = FakeTransport::with_utxo_paths(
                Rc::clone(&post_count),
                Rc::clone(&utxo_count),
                Rc::clone(&utxo_paths),
            );
            let client = Client::new("http://fake".to_string(), transport);
            let (did, sidecar_path, patch_path) = x1_did_with_typed_beacons(
                &client,
                &[("CASBeacon", &other), ("SingletonBeacon", &p2wpkh)],
                "singleton-over-cas",
            );

            let doc = x1_resolved_document(&client, &did, &sidecar_path);
            let selected = select_beacon(&doc, beacon)
                .unwrap_or_else(|e| panic!("{beacon:?} selects a beacon: {e:?}"));
            assert_eq!(
                selected.id().to_string(),
                format!("{}#service-1", did.encode()),
                "{beacon:?}"
            );
            assert_eq!(
                selected.beacon_type(),
                did_btcr2::beacon::BeaconType::Singleton,
                "{beacon:?}"
            );

            let result = execute_write(
                &client,
                x1_write_params(&did, &sidecar_path, Some(patch_path.clone()), beacon, true),
                || unreachable!("--dry-run never confirms"),
            );
            let counters = (utxo_count.get(), post_count.get());

            let _ = std::fs::remove_file(&sidecar_path);
            let _ = std::fs::remove_file(&patch_path);
            drop(client);

            result.unwrap_or_else(|e| panic!("{beacon:?}: the dry run builds: {e:?}"));
            assert_eq!(
                counters,
                (1, 0),
                "{beacon:?}: funds once, broadcasts nothing"
            );
            let paths = utxo_paths.borrow();
            assert!(
                paths[0].contains(&p2wpkh.to_string()) && !paths[0].contains(&other.to_string()),
                "{beacon:?}: the funding request is for the Singleton beacon {p2wpkh}: {paths:?}"
            );
        }
    }

    /// Two CAS beacons of the requested address type and no Singleton one:
    /// the first in document order is selected, so its refusal by beacon
    /// type is the one reported, not a list of ids that are all refused.
    #[test]
    fn cli_beacon_by_address_type_selects_the_first_of_several_cas_beacons() {
        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);

        let (p2pkh, p2wpkh) = test_key_regtest_addresses();
        let other = other_regtest_p2wpkh();
        let (did, sidecar_path, patch_path) = x1_did_with_typed_beacons(
            &client,
            &[
                ("SingletonBeacon", &p2pkh),
                ("CASBeacon", &other),
                ("CASBeacon", &p2wpkh),
            ],
            "two-cas",
        );
        let first = format!("{}#service-1", did.encode());

        let doc = x1_resolved_document(&client, &did, &sidecar_path);
        for beacon in [None, Some("P2WPKH"), Some("p2wpkh")] {
            let selected = select_beacon(&doc, beacon)
                .unwrap_or_else(|e| panic!("{beacon:?} selects a CAS beacon: {e:?}"));
            assert_eq!(selected.id().to_string(), first, "{beacon:?}");
        }

        let result = execute_write(
            &client,
            x1_write_params(&did, &sidecar_path, Some(patch_path.clone()), None, true),
            || unreachable!("the refusal comes before the confirm"),
        );
        let counters = (utxo_count.get(), post_count.get());

        let _ = std::fs::remove_file(&sidecar_path);
        let _ = std::fs::remove_file(&patch_path);
        drop(client);

        match result {
            Err(CliRunError::Client(did_btcr2_client::Error::UnsupportedBeacon {
                id,
                beacon_type,
            })) => {
                assert_eq!(id, first);
                assert_eq!(beacon_type.to_string(), "CASBeacon");
            }
            other => panic!("expected UnsupportedBeacon for the first CAS beacon, got {other:?}"),
        }
        assert_eq!(counters, (0, 0), "no funding request and no broadcast");
    }

    /// Without `--beacon`, a dry run funds the P2WPKH beacon's address, read
    /// from the resolved document: here it is listed first, where the old
    /// fixed position of the default holds the P2PKH beacon.
    #[test]
    fn cli_beacon_follows_the_address_type_after_the_beacons_are_reordered() {
        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let utxo_paths = Rc::new(RefCell::new(Vec::new()));
        let transport = FakeTransport::with_utxo_paths(
            Rc::clone(&post_count),
            Rc::clone(&utxo_count),
            Rc::clone(&utxo_paths),
        );
        let client = Client::new("http://fake".to_string(), transport);

        let (p2pkh, p2wpkh) = test_key_regtest_addresses();
        let (did, sidecar_path, patch_path) =
            x1_did_with_beacons(&client, &[&p2wpkh, &p2pkh], "reordered");

        let result = execute_write(
            &client,
            x1_write_params(&did, &sidecar_path, Some(patch_path.clone()), None, true),
            || unreachable!("--dry-run never confirms"),
        );

        let _ = std::fs::remove_file(&sidecar_path);
        let _ = std::fs::remove_file(&patch_path);
        drop(client);

        result.expect("the dry run builds on the P2WPKH beacon");
        let paths = utxo_paths.borrow();
        assert_eq!(paths.len(), 1, "one funding request: {paths:?}");
        assert!(
            paths[0].contains(&p2wpkh.to_string()),
            "the funding request is for the P2WPKH address {p2wpkh}: {paths:?}"
        );
        assert_eq!(post_count.get(), 0, "a dry run broadcasts nothing");
    }

    /// Two Singleton beacons with the default address type are refused
    /// before any funding request, listing both service ids resolved against
    /// the DID.
    #[test]
    fn cli_two_beacons_with_the_requested_type_are_refused_before_funding() {
        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);

        let (_, p2wpkh) = test_key_regtest_addresses();
        let (did, sidecar_path, patch_path) =
            x1_did_with_beacons(&client, &[&p2wpkh, &p2wpkh], "two-p2wpkh");

        let result = execute_write(
            &client,
            x1_write_params(&did, &sidecar_path, Some(patch_path.clone()), None, true),
            || unreachable!("the selection fails before the confirm"),
        );
        let counters = (utxo_count.get(), post_count.get());

        let _ = std::fs::remove_file(&sidecar_path);
        let _ = std::fs::remove_file(&patch_path);
        drop(client);

        match result {
            Err(CliRunError::AmbiguousBeacon {
                requested: BeaconRequest::Default,
                ids,
            }) => {
                for n in 0..2 {
                    let id = format!("{}#service-{n}", did.encode());
                    assert!(ids.contains(&id), "{id} is listed: {ids}");
                }
                assert!(!ids.contains("did:btcr2:_"), "{ids}");
            }
            other => panic!("expected AmbiguousBeacon for the default, got {other:?}"),
        }
        assert_eq!(counters, (0, 0), "no funding request and no broadcast");
    }

    #[test]
    fn real_write_funds_once_and_broadcasts_preview() {
        // a real (non-dry-run) write must build the funded tx ONCE for the
        // confirmation preview and broadcast THAT exact tx — not rebuild it. The
        // old code called client.update, which re-fetched /utxo and rebuilt the
        // tx, so a UTXO change between the two /utxo GETs could broadcast a tx
        // different from the previewed one. With the fix, /utxo is fetched
        // exactly once. (The broadcast also only succeeds because the fake echoes
        // the posted tx's real txid, which the facade cross-checks.)
        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);
        let sk = test_secret_key();
        let secp = secp256k1::Secp256k1::new();
        let pk = sk.public_key(&secp);

        let doc = client
            .create(&pk, did_btcr2::identifier::Network::Mutinynet)
            .expect("create succeeds");
        let did: did_btcr2::identifier::Did = doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");
        let vm_id = format!("{}#initialKey", did.encode());

        let dir = std::env::temp_dir();
        let patch_path = dir.join(format!(
            "did-btcr2-cli-realwrite-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &patch_path,
            serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                .to_string(),
        )
        .expect("write patch file");

        let result = execute_write(
            &client,
            WriteParams {
                did,
                patch: Some(patch_path.clone()),
                vm_id,
                update_sk: test_update_sk(),
                beacon_sk: sk,
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: false,
                yes: true, // skip the interactive confirm
                sidecar: None,
                sidecar_out: None,
                min_conf: None,
            },
            || unreachable!("--yes skips the broadcast confirm"),
        );

        let _ = std::fs::remove_file(&patch_path);
        drop(client);
        result.expect("a real write broadcasts the confirmed tx");

        assert_eq!(post_count.get(), 1, "a real write broadcasts exactly once");
        assert_eq!(
            utxo_count.get(),
            1,
            "a real write funds (fetches /utxo) exactly once — the previewed tx \
             is the broadcast tx, not a rebuild"
        );
    }

    // ── Sidecar round-trip + invariants (the whole point of --sidecar-out) ───

    /// Mint a genesis singleton DID via the facade and return `(did, vm_id)`.
    fn genesis_did<T: BtcTransport>(client: &Client<T>) -> (did_btcr2::identifier::Did, String) {
        let sk = test_secret_key();
        let secp = secp256k1::Secp256k1::new();
        let pk = sk.public_key(&secp);
        let doc = client
            .create(&pk, did_btcr2::identifier::Network::Mutinynet)
            .expect("create succeeds");
        let did: did_btcr2::identifier::Did = doc.as_ref()["id"]
            .as_str()
            .expect("document has a string id")
            .parse()
            .expect("document id parses as a Did");
        let vm_id = format!("{}#initialKey", did.encode());
        (did, vm_id)
    }

    /// Drive the FULL create→update→resolve(v2)→deactivate→resolve(v3) lifecycle
    /// through the CLI's `execute_write` path (NOT hand-built SidecarData) against
    /// the growing-/txs fake, emitting real `--sidecar-out` files and feeding each
    /// back via `resolve --sidecar`. Proves an emitted update sidecar resolves to
    /// v2 (no MISSING_UPDATE_DATA) and an emitted deactivate sidecar resolves to
    /// v3 with `deactivated == true` — roadmap criteria #2 and #3.
    #[test]
    fn cli_sidecar_out_roundtrip() {
        let (transport, _state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let patch_path = dir.join(format!("did-btcr2-cli-rt-patch-{pid}.json"));
        let v2_path = dir.join(format!("did-btcr2-cli-rt-v2-{pid}.json"));
        let v3_path = dir.join(format!("did-btcr2-cli-rt-v3-{pid}.json"));
        std::fs::write(
            &patch_path,
            serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                .to_string(),
        )
        .expect("write patch file");

        // UPDATE: resolves genesis (/txs empty → v1), broadcasts the v2 update
        // (pushes it into /txs), and emits v2.json = {"updates":[update1]}.
        execute_write(
            &client,
            WriteParams {
                did: did.clone(),
                patch: Some(patch_path.clone()),
                vm_id: vm_id.clone(),
                update_sk: test_update_sk(),
                beacon_sk: test_secret_key(),
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: false,
                yes: true,
                sidecar: None,
                sidecar_out: Some(v2_path.clone()),
                min_conf: None,
            },
            || unreachable!("--yes skips the broadcast confirm"),
        )
        .expect("the update write broadcasts and emits v2.json");

        // Criterion #2: the emitted update sidecar resolves to v2, not deactivated.
        let r2 = client
            .resolve(
                &did,
                load_sidecar(Some(v2_path.clone()), None).expect("v2 sidecar loads"),
            )
            .expect("the v2 sidecar resolves (no MISSING_UPDATE_DATA)");
        assert_eq!(
            r2.document_metadata.version_id.get(),
            2,
            "the emitted update sidecar drives resolve to version 2",
        );
        assert!(
            !r2.document_metadata.deactivated,
            "the v2 document is not deactivated",
        );

        // DEACTIVATE: resolves to v2 (v2.json sidecar + /txs=[update1]), broadcasts
        // the deactivate (pushes it → /txs=[update1, deactivate]), and merges
        // v2.json + deactivate → v3.json = {"updates":[update1, deactivate]}.
        execute_write(
            &client,
            WriteParams {
                did: did.clone(),
                patch: None,
                vm_id: vm_id.clone(),
                update_sk: test_update_sk(),
                beacon_sk: test_secret_key(),
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: false,
                yes: true,
                sidecar: Some(v2_path.clone()),
                sidecar_out: Some(v3_path.clone()),
                min_conf: None,
            },
            || unreachable!("--yes skips the broadcast confirm"),
        )
        .expect("the deactivate write broadcasts and emits v3.json");

        // Criterion #3: the emitted deactivate sidecar resolves to v3, deactivated.
        let r3 = client
            .resolve(
                &did,
                load_sidecar(Some(v3_path.clone()), None).expect("v3 sidecar loads"),
            )
            .expect("the v3 sidecar resolves");
        assert_eq!(
            r3.document_metadata.version_id.get(),
            3,
            "the emitted deactivate sidecar drives resolve to version 3",
        );
        assert!(
            r3.document_metadata.deactivated,
            "the v3 document is deactivated",
        );

        // Keep the client (and its moved-in fake) alive until the assertions.
        drop(client);
        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&v2_path);
        let _ = std::fs::remove_file(&v3_path);
    }

    /// A declined confirm (no `--yes`, EOF stdin under `cargo test`) returns
    /// Ok("aborted: not broadcast") BEFORE the broadcast, so a `--sidecar-out`
    /// file is never written and zero `POST /tx` cross the transport.
    #[test]
    fn declined_confirm_writes_no_sidecar() {
        let post_count = Rc::new(Cell::new(0usize));
        let transport = FakeTransport::new(Rc::clone(&post_count));
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let patch_path = dir.join(format!("did-btcr2-cli-declined-patch-{pid}.json"));
        let sc_path = dir.join(format!("did-btcr2-cli-declined-sidecar-{pid}.json"));
        std::fs::write(
            &patch_path,
            serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                .to_string(),
        )
        .expect("write patch file");
        // Ensure a stale file from a prior run does not mask the assertion.
        let _ = std::fs::remove_file(&sc_path);

        let result = execute_write(
            &client,
            WriteParams {
                did,
                patch: Some(patch_path.clone()),
                vm_id,
                update_sk: test_update_sk(),
                beacon_sk: test_secret_key(),
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: false,
                yes: false, // the injected confirm below declines; real stdin is never read
                sidecar: None,
                sidecar_out: Some(sc_path.clone()),
                min_conf: None,
            },
            || Ok(false),
        );

        drop(client);
        let _ = std::fs::remove_file(&patch_path);
        result.expect("a declined confirm returns Ok (aborted is not an error)");

        assert!(
            !sc_path.exists(),
            "a declined confirm --sidecar-out writes no file",
        );
        assert_eq!(post_count.get(), 0, "a declined confirm broadcasts nothing",);
        let _ = std::fs::remove_file(&sc_path);
    }

    /// Reading and truncating the SAME path (`--sidecar` == `--sidecar-out`)
    /// does not corrupt or lose the merged chain. Emit a v2 file at `p` via a real
    /// update, then run a real deactivate with `p` as BOTH input and output — the
    /// resulting `p` must still resolve to v3 with `deactivated == true`.
    #[test]
    fn cli_sidecar_same_path_in_out_roundtrips() {
        let (transport, _state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let patch_path = dir.join(format!("did-btcr2-cli-samepath-patch-{pid}.json"));
        let p = dir.join(format!("did-btcr2-cli-samepath-sidecar-{pid}.json"));
        std::fs::write(
            &patch_path,
            serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                .to_string(),
        )
        .expect("write patch file");

        // Real update: emit v2 at `p` (no input sidecar).
        execute_write(
            &client,
            WriteParams {
                did: did.clone(),
                patch: Some(patch_path.clone()),
                vm_id: vm_id.clone(),
                update_sk: test_update_sk(),
                beacon_sk: test_secret_key(),
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: false,
                yes: true,
                sidecar: None,
                sidecar_out: Some(p.clone()),
                min_conf: None,
            },
            || unreachable!("--yes skips the broadcast confirm"),
        )
        .expect("the update write emits v2 at p");

        let r2 = client
            .resolve(&did, load_sidecar(Some(p.clone()), None).expect("p loads"))
            .expect("p resolves to v2");
        assert_eq!(r2.document_metadata.version_id.get(), 2, "p is at v2");

        // Real deactivate with the SAME path for input AND output: read-fully then
        // truncate-write must not lose the merged chain.
        execute_write(
            &client,
            WriteParams {
                did: did.clone(),
                patch: None,
                vm_id: vm_id.clone(),
                update_sk: test_update_sk(),
                beacon_sk: test_secret_key(),
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: false,
                yes: true,
                sidecar: Some(p.clone()),
                sidecar_out: Some(p.clone()),
                min_conf: None,
            },
            || unreachable!("--yes skips the broadcast confirm"),
        )
        .expect("the same-path deactivate write succeeds");

        let r3 = client
            .resolve(&did, load_sidecar(Some(p.clone()), None).expect("p loads"))
            .expect("p resolves to v3");
        assert_eq!(
            r3.document_metadata.version_id.get(),
            3,
            "the same-path write still round-trips to v3",
        );
        assert!(
            r3.document_metadata.deactivated,
            "the same-path v3 document is deactivated",
        );

        drop(client);
        let _ = std::fs::remove_file(&patch_path);
        let _ = std::fs::remove_file(&p);
    }

    // ── create: parse paths ──────────────────────────────────────────────────

    #[test]
    fn parse_create_generate() {
        let parsed = Args::parse(args_from_strings(&["create", "--generate"])).unwrap();
        let Command::Create {
            generate,
            key_file,
            key_stdin,
            network,
            intermediate_document,
            sidecar_out,
        } = parsed.command
        else {
            panic!("expected a Create command");
        };
        assert!(generate);
        assert_eq!(key_file, None);
        assert!(!key_stdin);
        assert_eq!(network, None);
        assert_eq!(intermediate_document, None);
        assert_eq!(sidecar_out, None);
    }

    #[test]
    fn parse_create_supplied_key_and_network() {
        let parsed = Args::parse(args_from_strings(&[
            "create",
            "--key-file",
            "k.hex",
            "--network",
            "signet",
        ]))
        .unwrap();
        let Command::Create {
            generate,
            key_file,
            network,
            ..
        } = parsed.command
        else {
            panic!("expected a Create command");
        };
        assert!(!generate);
        assert_eq!(key_file, Some(PathBuf::from("k.hex")));
        assert_eq!(network, Some("signet".to_string()));
    }

    #[test]
    fn parse_create_rejects_positional() {
        // create takes no positional <did>.
        assert!(matches!(
            Args::parse(args_from_strings(&["create", SAMPLE_DID])).unwrap_err(),
            CliRunError::Cli(CliError::Unknown(_))
        ));
    }

    #[test]
    fn parse_create_rejects_inapplicable_flags() {
        // funding/resolution flags do not apply to the offline create.
        assert!(matches!(
            Args::parse(args_from_strings(&[
                "create",
                "--esplora-url",
                "https://node.example/api"
            ]))
            .unwrap_err(),
            CliRunError::Cli(CliError::Unknown(_))
        ));
        assert!(matches!(
            Args::parse(args_from_strings(&["create", "--sidecar", "/tmp/s.json"])).unwrap_err(),
            CliRunError::Cli(CliError::Unknown(_))
        ));
        assert!(matches!(
            Args::parse(args_from_strings(&[
                "create",
                "--ipfs-gateway",
                "https://ipfs.example"
            ]))
            .unwrap_err(),
            CliRunError::Cli(CliError::Unknown(ref arg)) if arg == "--ipfs-gateway"
        ));
        // Glued to its flag, the URL is one unrecognized argument; it is
        // refused without being echoed.
        for glued in [
            "--ipfs-gateway=https://u:p@h",
            "--esplora-url=https://u:p@h",
        ] {
            let err = Args::parse(args_from_strings(&["create", glued])).unwrap_err();
            assert!(
                matches!(err, CliRunError::UrlArgument),
                "`{glued}`: {err:?}"
            );
            assert_refusal_hides(&render_error(&err), &["u:p", "@h"]);
        }
    }

    // ── create: network mapping ──────────────────────────────────────────────

    #[test]
    fn network_from_str_maps_known_and_default() {
        use did_btcr2::identifier::Network;
        assert!(matches!(
            network_from_str(None).unwrap(),
            Network::TestnetV3
        ));
        assert!(matches!(
            network_from_str(Some("testnet")).unwrap(),
            Network::TestnetV3
        ));
        assert!(matches!(
            network_from_str(Some("testnet4")).unwrap(),
            Network::TestnetV4
        ));
        assert!(matches!(
            network_from_str(Some("signet")).unwrap(),
            Network::Signet
        ));
        assert!(matches!(
            network_from_str(Some("mainnet")).unwrap(),
            Network::Mainnet
        ));
        assert!(matches!(
            network_from_str(Some("mutinynet")).unwrap(),
            Network::Mutinynet
        ));
        assert!(matches!(
            network_from_str(Some("regtest")).unwrap(),
            Network::Regtest
        ));
        // an unknown network is its own typed variant.
        match network_from_str(Some("bogus")).unwrap_err() {
            CliRunError::Client(did_btcr2_client::Error::UnknownNetwork(n)) => {
                assert_eq!(n, "bogus");
            }
            other => panic!("expected UnknownNetwork, got {other:?}"),
        }
    }

    /// `resolve` derives its endpoint from the DID; a `--network` naming
    /// another chain is refused before any request, and the error chain
    /// `main` prints (`Error:` plus its `Caused by:` lines) names both chains
    /// so the user can see which flag to drop.
    #[test]
    fn resolve_refuses_a_network_flag_that_contradicts_the_did() {
        use did_btcr2::identifier::{Did, Network};
        let did: Did = SAMPLE_DID.parse().expect("the sample DID parses");
        assert_eq!(
            did.components().network(),
            Network::Mainnet,
            "the sample DID is anchored to mainnet"
        );

        let err = run_resolve(SAMPLE_DID, Some("signet"), None, None, None, None)
            .expect_err("signet contradicts a mainnet DID");
        assert!(
            matches!(
                err,
                CliRunError::Client(did_btcr2_client::Error::NetworkMismatch { .. })
            ),
            "got {err:?}"
        );
        let printed = render_error(&err);
        assert!(
            printed.contains("--network signet") && printed.contains("anchored to mainnet"),
            "the printed chain names the flag and the DID's network: {printed}"
        );
        assert!(
            !printed.contains("Code:"),
            "a network contradiction is not a resolution outcome: {printed}"
        );
    }

    // ── main's error rendering: the specification error code ─────────────────

    /// One code from each namespace (did:btcr2, DID Resolution, VC Data
    /// Integrity, this crate's own) prints its name, its type URL and its
    /// title after the cause chain, in that order, as the last three lines.
    #[test]
    fn render_error_prints_the_type_and_title_after_the_code() {
        use did_btcr2::error::Btcr2Error;
        for (error, tail) in [
            (
                Btcr2Error::missing_update_data(did_btcr2::identifier::Sha256Hash::from([1; 32])),
                "  Code: MISSING_UPDATE_DATA\n  Type: https://btcr2.dev/ns#MISSING_UPDATE_DATA\n  Title: Missing Update Data\n",
            ),
            (
                Btcr2Error::invalid_did("bad"),
                "  Code: INVALID_DID\n  Type: https://www.w3.org/ns/did#INVALID_DID\n  Title: An invalid DID was detected during DID Resolution\n",
            ),
            (
                Btcr2Error::proof_verification_error("bad"),
                "  Code: PROOF_VERIFICATION_ERROR\n  Type: https://w3id.org/security#PROOF_VERIFICATION_ERROR\n  Title: Proof verification error\n",
            ),
            (
                Btcr2Error::resource_limit_exceeded("bad"),
                "  Code: RESOURCE_LIMIT_EXCEEDED\n  Type: https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded\n  Title: Resource limit exceeded\n",
            ),
        ] {
            let code = error.code();
            let err = CliRunError::Client(did_btcr2_client::Error::Btcr2(error));
            let printed = render_error(&err);
            assert!(printed.ends_with(tail), "{code:?}: {printed}");
            assert_eq!(code_tail(code), tail, "{code:?}");
            let lines: Vec<&str> = printed.lines().collect();
            assert_eq!(lines.len(), 1 + caused_by_lines(&printed) + 3, "{printed}");
            for prefix in ["  Code: ", "  Type: ", "  Title: "] {
                assert_eq!(
                    lines.iter().filter(|l| l.starts_with(prefix)).count(),
                    1,
                    "{code:?} {prefix:?}: {printed}"
                );
            }
        }
    }

    /// The `Caused by:` lines `render_error` prints, one per source.
    fn caused_by_lines(printed: &str) -> usize {
        printed
            .lines()
            .filter(|l| l.starts_with("  Caused by: "))
            .count()
    }

    /// A resolve that reaches an on-chain update without its sidecar fails
    /// with `MISSING_UPDATE_DATA`, and the rendered error says so on its last
    /// three lines (code, type URL and title), after the cause chain.
    #[test]
    fn render_error_names_missing_update_data_for_a_resolve_without_its_sidecar() {
        let (transport, _state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);

        let patch_path = std::env::temp_dir().join(format!(
            "did-btcr2-cli-code-patch-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &patch_path,
            serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                .to_string(),
        )
        .expect("write patch file");

        let written = execute_write(
            &client,
            WriteParams {
                did: did.clone(),
                patch: Some(patch_path.clone()),
                vm_id,
                update_sk: test_update_sk(),
                beacon_sk: test_secret_key(),
                beacon: None,
                fee: Fee::Absolute(1_000),
                change: None,
                dry_run: false,
                yes: true,
                sidecar: None,
                sidecar_out: None,
                min_conf: None,
            },
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&patch_path);
        written.expect("the update write broadcasts");

        let err = match client.resolve(&did, load_sidecar(None, None).expect("no sidecar")) {
            Err(e) => e,
            Ok(r) => panic!(
                "a resolve without the update's sidecar must fail, got versionId {}",
                r.document_metadata.version_id
            ),
        };
        let err = CliRunError::Client(err);
        let printed = render_error(&err);
        assert!(printed.starts_with("Error: "), "{printed}");
        assert_eq!(
            caused_by_lines(&printed),
            err.sources().skip(1).count(),
            "{printed}"
        );
        assert!(
            printed.contains(&code_tail(ErrorCode::MissingUpdateData)),
            "{printed}"
        );
        assert!(
            printed.ends_with(&code_tail(ErrorCode::MissingUpdateData)),
            "the code follows the cause chain: {printed}"
        );
    }

    /// A malformed DID is a resolution outcome on every subcommand: each one
    /// turns the parse failure into `CliRunError::DidParse`, and the rendered
    /// error carries `INVALID_DID`, or `METHOD_NOT_SUPPORTED` for another
    /// method.
    #[test]
    fn render_error_names_invalid_did_for_a_malformed_did() {
        let err = run_resolve("did:btcr2:notbech32", None, None, None, None, None)
            .expect_err("a malformed DID is refused");
        assert!(matches!(err, CliRunError::DidParse(_)), "got {err:?}");
        let printed = render_error(&err);
        assert!(
            printed.starts_with("Error: invalid or unsupported DID\n"),
            "{printed}"
        );
        assert!(
            printed.ends_with(&code_tail(ErrorCode::InvalidDid)),
            "{printed}"
        );

        let other_method = CliRunError::DidParse(
            "did:example:123"
                .parse::<did_btcr2::identifier::Did>()
                .expect_err("another method"),
        );
        let printed = render_error(&other_method);
        assert!(
            printed.starts_with("Error: invalid or unsupported DID\n"),
            "{printed}"
        );
        assert!(
            printed.ends_with(&format!("\n{}", code_tail(ErrorCode::MethodNotSupported))),
            "{printed}"
        );

        let malformed = CliRunError::DidParse(
            "did:btcr2:notbech32"
                .parse::<did_btcr2::identifier::Did>()
                .expect_err("not bech32"),
        );
        let printed = render_error(&malformed);
        assert!(
            printed.starts_with("Error: invalid or unsupported DID\n"),
            "{printed}"
        );
        assert!(
            printed.ends_with(&format!("\n{}", code_tail(ErrorCode::InvalidDid))),
            "{printed}"
        );
    }

    /// The key-based spec example re-checksummed with the Bech32 (BIP 173,
    /// constant 1) checksum. The core refuses it at `Did::from_str`
    /// (`src/identifier.rs`, `Error::NotBech32m`); this pins that the CLI adds
    /// no pre-parse that would let it through.
    const BECH32_PROBE: &str =
        "did:btcr2:k1qqp8n0nx0muaewav2ksx99wwsu9swq5mlndjmn3gm9vl9q2mzmup0xqz8x9qc";

    /// A DID whose method-specific-id carries a Bech32 checksum, not Bech32m,
    /// is `INVALID_DID` on `resolve`: refused at the parse, before a client is
    /// built, so no request is made.
    #[test]
    fn render_error_names_invalid_did_for_a_bech32_checksum_did() {
        let err = run_resolve(BECH32_PROBE, None, None, None, None, None)
            .expect_err("a Bech32-checksummed DID is refused");
        match &err {
            CliRunError::DidParse(e) => assert_eq!(e.code(), ErrorCode::InvalidDid, "{e:?}"),
            other => panic!("expected DidParse, got {other:?}"),
        }
        let printed = render_error(&err);
        assert!(
            printed.starts_with("Error: invalid or unsupported DID\n"),
            "{printed}"
        );
        assert!(
            printed.contains("did:btcr2 requires Bech32m (BIP350)"),
            "the cause names the checksum: {printed}"
        );
        assert!(
            printed.ends_with(&code_tail(ErrorCode::InvalidDid)),
            "{printed}"
        );
    }

    /// A DID of another method is refused before any request, and the
    /// printed cause says in a sentence which method is not supported.
    #[test]
    fn render_error_explains_a_did_method_that_is_not_supported() {
        let err = run_resolve("did:example:abc", None, None, None, None, None)
            .expect_err("another method is refused");
        assert!(matches!(err, CliRunError::DidParse(_)), "{err:?}");
        let printed = render_error(&err);
        assert_eq!(
            printed,
            format!(
                "Error: invalid or unsupported DID\n  Caused by: DID method `example` is not supported\n{}",
                code_tail(ErrorCode::MethodNotSupported)
            )
        );
        assert!(printed.contains("not supported"), "{printed}");
    }

    /// An `--esplora-url` request URIs cannot be formed from is refused
    /// before any request, as an operator fault: the printed error names the
    /// flag and the reason, never the URL, which may carry a credential, and
    /// carries no `Code:` line.
    #[test]
    fn resolve_with_an_unusable_esplora_url_names_the_flag_without_the_url() {
        for (url, reason) in [
            ("ftp://esplora.example/api", "absolute http or https URL"),
            ("http://esplora.example/api?k=v", "query string"),
            ("http://esplora.example/api#frag", "fragment"),
            ("http://u:p@esplora.example/api", "userinfo"),
        ] {
            let err = run_resolve(SAMPLE_DID, None, Some(url.to_string()), None, None, None)
                .expect_err("an unusable URL is refused");
            assert!(
                matches!(err, CliRunError::EsploraUrl(_)),
                "{url}: got {err:?}"
            );
            let printed = render_error(&err);
            assert!(
                printed.starts_with("Error: --esplora-url <url> is refused\n  Caused by: "),
                "{printed}"
            );
            assert!(printed.contains(reason), "{url}: {printed}");
            assert_eq!(caused_by_lines(&printed), 1, "{printed}");
            for leaked in ["esplora.example", "u:p", "k=v", "#frag", "ftp:"] {
                assert!(
                    !printed.contains(leaked),
                    "{url} echoes {leaked}: {printed}"
                );
            }
            assert!(!printed.contains("Code:"), "{printed}");
        }
    }

    /// Failures that are not resolution outcomes (argument conflicts, a
    /// refused `--min-conf`, I/O, JSON, network selection, an unreachable
    /// Esplora) print their chain and no `Code:` line.
    #[test]
    fn render_error_prints_no_code_for_errors_outside_the_spec() {
        let json = serde_json::from_str::<serde_json::Value>("{").expect_err("truncated JSON");
        let bogus = network_from_str(Some("bogus")).expect_err("an unknown network");
        let mismatch = CliRunError::Client(did_btcr2_client::Error::NetworkMismatch {
            flag: "signet".to_string(),
            did_network: "mainnet".to_string(),
        });
        let min_conf = Args::parse(args_from_strings(&[
            "resolve",
            "--min-conf",
            "six",
            SAMPLE_DID,
        ]))
        .expect_err("`six` is not a minConf");
        let gateway = Args::parse(args_from_strings(&[
            "resolve",
            SAMPLE_DID,
            "--ipfs-gateway",
            "ftp://h",
        ]))
        .expect_err("not an http gateway");
        let unreachable = CliRunError::Client(did_btcr2_client::Error::Transport(
            did_btcr2_client::TransportError::Io(std::io::Error::other("connection refused")),
        ));
        let cases = [
            CliRunError::StdinConflict,
            CliRunError::Io(std::io::Error::other("x")),
            CliRunError::Json(json),
            bogus,
            mismatch,
            min_conf,
            gateway,
            CliRunError::EsploraUrl(did_btcr2_client::EsploraUrlRefusal::Query),
            CliRunError::NotUtf8 {
                flag: "--esplora-url",
            },
            CliRunError::UrlArgument,
            CliRunError::UnknownCommand,
            CliRunError::PatchNotUtf8(utf8_error()),
            unreachable,
        ];
        for err in cases {
            let printed = render_error(&err);
            assert!(printed.starts_with("Error: "), "{printed}");
            assert_eq!(
                caused_by_lines(&printed),
                err.sources().skip(1).count(),
                "{printed}"
            );
            assert!(!printed.contains("Code:"), "{err:?} printed: {printed}");
        }
    }

    /// An I/O failure, opening an input file or reading the secret key,
    /// displays its own message only: the operating system's reason is the
    /// source, printed once, as its own `Caused by:` line.
    #[test]
    fn cause_is_printed_once() {
        const REASON: &str = "the disk went away";
        for (err, own) in [
            (
                CliRunError::Io(std::io::Error::other(REASON)),
                "Error: I/O error\n",
            ),
            (
                CliRunError::Key(keyload::KeyError::Io(std::io::Error::other(REASON))),
                "  Caused by: I/O error reading the secret key\n",
            ),
        ] {
            assert!(!err.to_string().contains(REASON), "{err}");
            let printed = render_error(&err);
            assert!(printed.contains(own), "{printed}");
            assert_eq!(printed.matches(REASON).count(), 1, "{printed}");
            assert!(
                printed.contains(&format!("  Caused by: {REASON}\n")),
                "{printed}"
            );
            assert_eq!(
                caused_by_lines(&printed),
                err.sources().skip(1).count(),
                "{printed}"
            );
        }
    }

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
    /// below only check the variants they hold a sample for; this scan of the
    /// source checks every variant, sampled or not.
    #[test]
    fn every_error_variant_has_an_explicit_message() {
        let enums = [
            (include_str!("main.rs"), "CliRunError", 22),
            (include_str!("keyload.rs"), "KeyError", 5),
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

    /// Every CLI error prints a one-line message of its own: a variant without
    /// an explicit message would print its doc comment, so a maintainer note
    /// edited there would become user-facing output. The `match` in
    /// `variant_name` forces an arm for a new variant, not a sample; the count
    /// below is raised by hand with each new sample, and
    /// `every_error_variant_has_an_explicit_message` catches a variant with no
    /// `#[error]` whether or not it has a sample here.
    #[test]
    fn every_cli_error_message_is_one_plain_line() {
        fn variant_name(e: &CliRunError) -> &'static str {
            match e {
                CliRunError::Cli(_) => "Cli",
                CliRunError::DidParse(_) => "DidParse",
                CliRunError::Client(_) => "Client",
                CliRunError::Key(_) => "Key",
                CliRunError::Json(_) => "Json",
                CliRunError::PatchRepeatsMember { .. } => "PatchRepeatsMember",
                CliRunError::Io(_) => "Io",
                CliRunError::StdoutClosed(_) => "StdoutClosed",
                CliRunError::StdinConflict => "StdinConflict",
                CliRunError::CreateKeySourceConflict => "CreateKeySourceConflict",
                CliRunError::PatchRefused(_) => "PatchRefused",
                CliRunError::PatchNotUtf8(_) => "PatchNotUtf8",
                CliRunError::ChangeWithoutBitcoinNetwork(_) => "ChangeWithoutBitcoinNetwork",
                CliRunError::UnprocessedAnnouncement { .. } => "UnprocessedAnnouncement",
                CliRunError::NoMatchingBeacon { .. } => "NoMatchingBeacon",
                CliRunError::AmbiguousBeacon { .. } => "AmbiguousBeacon",
                CliRunError::EsploraUrl(_) => "EsploraUrl",
                CliRunError::IpfsGateway(_) => "IpfsGateway",
                CliRunError::MinConf(_) => "MinConf",
                CliRunError::NotUtf8 { .. } => "NotUtf8",
                CliRunError::UrlArgument => "UrlArgument",
                CliRunError::UnknownCommand => "UnknownCommand",
            }
        }

        let hash = "ab".repeat(32);
        let announcement = format!(
            "the sidecar holds an update for targetVersionId 2 (update hash {hash}), but a fresh \
             resolution returns versionId 1: that update's announcement is not processed yet; \
             wait until its beacon signal has 6 confirmations, then run this command again; a \
             sidecar for another DID also trips this check"
        );
        let samples: Vec<(CliRunError, &str)> = vec![
            (
                Args::parse(args_from_strings(&["resolve", SAMPLE_DID, "--network"]))
                    .expect_err("--network needs a value"),
                "invalid command-line arguments",
            ),
            (
                Args::parse(args_from_strings(&[
                    "resolve",
                    "--min-conf",
                    "six",
                    SAMPLE_DID,
                ]))
                .expect_err("`six` is not a minConf"),
                "--min-conf <n> is refused",
            ),
            (
                CliRunError::DidParse(did_btcr2::error::Btcr2Error::invalid_did("x")),
                "invalid or unsupported DID",
            ),
            (
                CliRunError::Client(did_btcr2_client::Error::UnknownNetwork("bogus".to_string())),
                "the operation failed",
            ),
            (
                CliRunError::Key(keyload::KeyError::Io(std::io::Error::other("gone"))),
                "the secret key could not be loaded",
            ),
            (
                CliRunError::Json(
                    serde_json::from_str::<serde_json::Value>("{").expect_err("truncated"),
                ),
                "JSON (de)serialization failed",
            ),
            (
                CliRunError::PatchRepeatsMember {
                    pointer: "/0/value/a".to_string(),
                },
                "--patch repeats the member name at `/0/value/a`",
            ),
            (CliRunError::Io(std::io::Error::other("gone")), "I/O error"),
            (
                CliRunError::StdoutClosed(std::io::Error::other("closed")),
                "stdout write failed: closed",
            ),
            (
                CliRunError::StdinConflict,
                "--key-stdin cannot be combined with an interactive confirm prompt; pass --yes \
                 or use --key-file",
            ),
            (
                CliRunError::CreateKeySourceConflict,
                "use either --generate or a key source (--key-file/--key-stdin/DIDBTCR2_KEY), \
                 not both",
            ),
            (
                CliRunError::PatchRefused(
                    did_btcr2::Update::check_patch_operations(&serde_json::json!([1]))
                        .expect_err("not an object"),
                ),
                "--patch is not an RFC 6902 JSON Patch: the update's JSON Patch operation at \
                 index 0 is not a JSON object",
            ),
            (
                CliRunError::PatchNotUtf8(utf8_error()),
                "--patch is not JSON: it is not UTF-8 text",
            ),
            (
                CliRunError::ChangeWithoutBitcoinNetwork(did_btcr2::identifier::Network::Custom(
                    12,
                )),
                "--change cannot be checked: the DID's network Custom(12) has no Bitcoin network",
            ),
            (
                CliRunError::UnprocessedAnnouncement {
                    resolved: 1,
                    announced: 2,
                    update_hash: hash.clone(),
                    min_conf: 6,
                },
                &announcement,
            ),
            (
                CliRunError::NoMatchingBeacon {
                    requested: BeaconRequest::Given("P2TR".to_string()),
                },
                r#"no beacon in the resolved document matches --beacon "P2TR""#,
            ),
            (
                CliRunError::AmbiguousBeacon {
                    requested: BeaconRequest::Default,
                    ids: r#""did:btcr2:k1x#initialP2WPKH", "did:btcr2:k1x#second""#.to_string(),
                },
                r#"--beacon "P2WPKH" (the default) matches more than one beacon: "did:btcr2:k1x#initialP2WPKH", "did:btcr2:k1x#second""#,
            ),
            (
                CliRunError::EsploraUrl(did_btcr2_client::EsploraUrlRefusal::UserInfo),
                "--esplora-url <url> is refused",
            ),
            (
                CliRunError::IpfsGateway(did_btcr2_client::GatewayUrlError::Query),
                "--ipfs-gateway <url> is refused",
            ),
            (
                CliRunError::NotUtf8 {
                    flag: "--ipfs-gateway",
                },
                "--ipfs-gateway takes a value in UTF-8; the value given is not, and it is not echoed",
            ),
            (
                CliRunError::UrlArgument,
                "an unrecognized argument looks like a URL and is not echoed; pass a URL as the \
                 value after its flag, as in --esplora-url <url> or --ipfs-gateway <url>",
            ),
            (
                CliRunError::UnknownCommand,
                "unknown command; expected create, resolve, update or deactivate",
            ),
        ];

        let names: std::collections::BTreeSet<&str> =
            samples.iter().map(|(err, _)| variant_name(err)).collect();
        assert_eq!(names.len(), 22, "one sample per variant: {names:?}");

        for (err, expected) in &samples {
            let message = err.to_string();
            assert_eq!(&message, expected, "{err:?}");
            assert!(!message.contains('\n'), "{message}");
            let mut c = message.chars();
            assert!(
                !matches!((c.next(), c.next()), (Some(a), Some(b)) if a.is_uppercase() && b.is_lowercase()),
                "sentence case: {message}"
            );
            assert!(!message.ends_with('.'), "{message}");
            let printed = render_error(err);
            assert_eq!(
                printed.lines().next(),
                Some(format!("Error: {expected}").as_str()),
                "{printed}"
            );
        }
    }

    /// A driver precondition the resolver refused is an `INTERNAL_ERROR`:
    /// the rendered error ends with that code, after a `Caused by:` line
    /// carrying the driver error's own message.
    #[test]
    fn render_error_prints_internal_error_for_a_driver_precondition() {
        let driver = did_btcr2::resolver::DriverError::UnrequestedBeaconHistory {
            address: "bc1qexample".to_string(),
        };
        let message = driver.to_string();
        let err = CliRunError::Client(did_btcr2_client::Error::Btcr2(
            did_btcr2::error::Btcr2Error::from(driver),
        ));
        let printed = render_error(&err);
        assert!(printed.starts_with("Error: "), "{printed}");
        assert_eq!(
            caused_by_lines(&printed),
            err.sources().skip(1).count(),
            "{printed}"
        );
        assert!(
            printed
                .lines()
                .any(|l| l.starts_with("  Caused by: ") && l.contains(&message)),
            "a Caused by: line carries the driver error: {printed}"
        );
        assert!(
            printed.ends_with(&code_tail(ErrorCode::InternalError)),
            "the code follows the cause chain: {printed}"
        );
    }

    /// Control characters and the Unicode bidi controls are escaped; every
    /// other character, non-ASCII included, is printed as is.
    #[test]
    fn escape_control_escapes_control_characters_only() {
        assert_eq!(escape_control("a\x1b[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(
            escape_control("x\n  Code: INVALID_DID"),
            "x\\n  Code: INVALID_DID"
        );
        assert_eq!(escape_control("café \u{7}"), "café \\u{7}");
        assert_eq!(escape_control("plain"), "plain");
        // Bidi controls are format characters, not `is_control`.
        assert_eq!(
            escape_control("a\u{202E}b\u{2066}c"),
            "a\\u{202e}b\\u{2066}c"
        );
    }

    /// Every bidi control `escape_control` lists (ALM, LRM, RLM, the
    /// embeddings and overrides U+202A to U+202E, the isolates U+2066 to
    /// U+2069) is written as its escape, and the code points beside each
    /// listed one are printed as is.
    #[test]
    fn escape_control_escapes_every_listed_bidi_control() {
        let backslash = char::from(0x5c_u8);
        for cp in [
            0x061C_u32, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067,
            0x2068, 0x2069,
        ] {
            let c = char::from_u32(cp).expect("a Unicode scalar value");
            assert_eq!(
                escape_control(&format!("a{c}b")),
                format!("a{backslash}u{{{cp:x}}}b"),
                "U+{cp:04X} is escaped"
            );
        }
        for cp in [
            0x061B_u32, 0x061D, 0x200D, 0x2010, 0x2029, 0x202F, 0x2065, 0x206A,
        ] {
            let c = char::from_u32(cp).expect("a Unicode scalar value");
            assert_eq!(
                escape_control(&format!("a{c}b")),
                format!("a{c}b"),
                "U+{cp:04X} is printed as is"
            );
        }
    }

    /// ESC, DEL, the C1 control NEL (U+0085) and the bidi override U+202E.
    fn hostile_text() -> String {
        [0x1b_u32, 0x7f, 0x85, 0x202e]
            .iter()
            .map(|&cp| char::from_u32(cp).expect("a Unicode scalar value"))
            .collect()
    }

    /// The JSON the CLI prints writes each terminal control in a string as a
    /// `\uXXXX` escape, in a value and in a member name: ESC, which serde_json
    /// escapes itself, and DEL, NEL and U+202E, which it would print raw. None
    /// reaches the output raw, the output parses back to the same value, and
    /// other non-ASCII text is printed as is.
    #[test]
    fn stdout_json_escapes_terminal_controls_and_round_trips() {
        let backslash = char::from(0x5c_u8);
        let hostile = hostile_text();
        let mut value = serde_json::json!({
            "id": "did:btcr2:k1q",
            "note": format!("a{hostile}b é 日本"),
        });
        value[format!("key{hostile}").as_str()] =
            serde_json::json!([hostile.clone(), 1, {"x": hostile.clone()}]);

        let printed = stdout_json(&value).expect("serialises");
        for c in hostile.chars() {
            let cp = u32::from(c);
            assert!(!printed.contains(c), "U+{cp:04X} printed raw: {printed:?}");
            assert!(
                printed.contains(&format!("{backslash}u{cp:04x}")),
                "U+{cp:04X} is escaped: {printed}"
            );
        }
        assert!(printed.contains("b é 日本"), "{printed}");
        let reparsed: serde_json::Value =
            serde_json::from_str(&printed).expect("the output is JSON");
        assert_eq!(reparsed, value);
    }

    /// Error output and JSON output escape one set: for every Unicode scalar
    /// value up to U+3000, the JSON output holds the character raw exactly
    /// when `escape_control` keeps it, and both follow `is_terminal_control`.
    /// U+0000 to U+001F, which serde_json escapes itself, are in the set; `"`
    /// and the backslash, which JSON escapes as syntax, appear raw in both.
    #[test]
    fn stdout_json_and_escape_control_escape_one_set() {
        for c in (0..=0x3000_u32).filter_map(char::from_u32) {
            let text = c.to_string();
            let escaped_in_errors = escape_control(&text) != text;
            let printed = stdout_json(&serde_json::Value::String(text)).expect("serialises");
            let escaped_in_json = !printed.contains(c);
            let cp = u32::from(c);
            assert_eq!(escaped_in_json, escaped_in_errors, "U+{cp:04X}");
            if c != '"' && c != char::from(0x5c_u8) {
                assert_eq!(escaped_in_errors, is_terminal_control(c), "U+{cp:04X}");
            }
        }
    }

    /// Without terminal controls the output is serde_json's pretty form byte
    /// for byte: the formatter changes the escapes and nothing else.
    #[test]
    fn stdout_json_lays_out_like_serde_json_pretty() {
        let value = serde_json::json!({
            "a": [],
            "b": {},
            "c": [1, 2.5, -3, true, null, {"d": "é 日本"}],
            "e": {"f": ["g", [[]]]},
        });
        assert_eq!(
            stdout_json(&value).expect("serialises"),
            serde_json::to_string_pretty(&value).expect("serialises")
        );
    }

    /// What `resolve` prints escapes the terminal controls a controller put
    /// in its DID document (a member it added and a service endpoint), and
    /// parses back to the resolution triple.
    #[test]
    fn resolution_output_escapes_terminal_controls_in_the_document() {
        use did_btcr2::document::{DocumentMetadata, InitialDocument};
        use std::num::NonZeroU64;
        use std::str::FromStr as _;

        let hostile = hostile_text();
        let did = did_btcr2::identifier::Did::from_str(
            "did:btcr2:k1qgpakaw4lwemekywf0lyth9hf6j8r2td7gqtrs4aztqfky50jnx7s8gfapup6",
        )
        .expect("well-formed k1 DID");
        let initial = InitialDocument::from_did(&did, &ResolutionOptions::default())
            .expect("k1 DID generates its initial document");
        let mut json = initial.as_ref().clone();
        json["note"] = serde_json::json!(format!("{hostile} é 日本"));
        json["service"]
            .as_array_mut()
            .expect("service is an array")
            .push(serde_json::json!({
                "id": format!("{}#hub", did.encode()),
                "type": "LinkedDomains",
                "serviceEndpoint": format!("https://hub.example/{hostile}"),
            }));
        let document = did_btcr2::Document::from_json_value(json).expect("the document parses");
        let document_metadata = DocumentMetadata::new(NonZeroU64::MIN, 0);
        let mut result = ResolutionResult::new(document, document_metadata);
        result.resolution_metadata.content_type = Some("application/did".to_string());

        let printed = resolution_output(&result).expect("serialises");
        for c in hostile.chars() {
            assert!(
                !printed.contains(c),
                "U+{:04X} printed raw: {printed:?}",
                u32::from(c)
            );
        }
        assert!(printed.contains(" é 日本"), "{printed}");
        let reparsed: serde_json::Value =
            serde_json::from_str(&printed).expect("the output is JSON");
        assert_eq!(reparsed, build_resolution_json(&result));
        assert_eq!(
            reparsed["didDocument"]["note"],
            serde_json::json!(format!("{hostile} é 日本"))
        );
    }

    /// A DID controller chooses the JSON Patch paths its updates carry, and an
    /// update rejection quotes the path that failed. An ESC/CSI sequence in
    /// that path reaches the printed error as an escape, not as a terminal
    /// control, and the code line still closes the output.
    #[test]
    fn render_error_escapes_terminal_sequences_in_an_update_rejection() {
        let (transport, _state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);
        let current = client
            .resolve(&did, ResolutionOptions::default())
            .expect("the genesis document resolves");
        let doc = did_btcr2::Document::from_json_value(current.document.as_ref().clone())
            .expect("the resolved document parses");
        let target = current
            .document_metadata
            .version_id
            .checked_add(1)
            .expect("the next version fits");
        let patch: did_btcr2_client::Patch = serde_json::from_value(serde_json::json!([
            {"op": "remove", "path": "/\u{1b}[2J"}
        ]))
        .expect("a well-formed patch");

        let err = doc
            .construct_signed_update(patch, target, &vm_id, test_update_sk())
            .expect_err("removing a member the document lacks is refused");
        let err = CliRunError::Client(did_btcr2_client::Error::from(err));
        let printed = render_error(&err);
        assert!(!printed.contains('\x1b'), "{printed:?}");
        assert!(printed.contains("\\u{1b}[2J"), "{printed}");
        assert!(
            printed.ends_with(&code_tail(ErrorCode::InvalidDidUpdate)),
            "{printed}"
        );
    }

    /// A newline in a message cannot start a line of its own, so the only
    /// `Code:`, `Type:` and `Title:` lines are the ones `render_error` writes.
    #[test]
    fn render_error_cannot_forge_a_code_line() {
        let err = CliRunError::Client(did_btcr2_client::Error::Btcr2(
            did_btcr2::error::Btcr2Error::invalid_did_update(
                "bad\n  Code: INVALID_DID\n  Type: https://x.example/\n  Title: x",
            ),
        ));
        let printed = render_error(&err);
        let fixed: Vec<&str> = printed
            .lines()
            .filter(|l| {
                l.starts_with("  Code:") || l.starts_with("  Type:") || l.starts_with("  Title:")
            })
            .collect();
        assert_eq!(
            fixed,
            [
                "  Code: INVALID_DID_UPDATE",
                "  Type: https://btcr2.dev/ns#INVALID_DID_UPDATE",
                "  Title: Invalid BTCR2 Update"
            ],
            "{printed}"
        );
        assert_eq!(
            caused_by_lines(&printed),
            err.sources().skip(1).count(),
            "{printed}"
        );
    }

    #[test]
    fn regtest_cli_path_recognizes_network_but_has_no_default_endpoint() {
        use did_btcr2::identifier::Network;
        use did_btcr2_client::{Error, resolve_base_url};

        // 1. The CLI string->enum map RECOGNIZES regtest.
        assert!(matches!(
            network_from_str(Some("regtest")).unwrap(),
            Network::Regtest
        ));

        // 2. The network->URL map REFUSES a default for regtest and demands
        //    --esplora-url via the dedicated typed error — NOT a testnet URL,
        //    NOT UnknownNetwork. This is the real
        //    end-to-end path a CLI user hits with `resolve --network regtest`
        //    and no --esplora-url.
        match resolve_base_url(Some("regtest"), None) {
            Err(Error::NoDefaultEndpoint(net)) => assert_eq!(net, "regtest"),
            other => panic!("expected NoDefaultEndpoint, got {other:?}"),
        }

        // 3. A supplied --esplora-url wins for regtest.
        assert_eq!(
            resolve_base_url(
                Some("regtest"),
                Some("http://localhost:3000/api".to_string())
            )
            .unwrap(),
            "http://localhost:3000/api"
        );
    }

    // ── create: key-mode truth table (pure helper, no env touch) ──────────────

    #[test]
    fn resolve_create_key_mode_truth_table() {
        assert_eq!(
            resolve_create_key_mode(true, false).unwrap(),
            CreateKeyMode::Generate
        );
        assert_eq!(
            resolve_create_key_mode(false, true).unwrap(),
            CreateKeyMode::Supplied
        );
        // neither --generate nor a key source → typed missing-source error.
        assert!(matches!(
            resolve_create_key_mode(false, false).unwrap_err(),
            CliRunError::Key(keyload::KeyError::MissingSource(_))
        ));
        // both → typed conflict.
        assert!(matches!(
            resolve_create_key_mode(true, true).unwrap_err(),
            CliRunError::CreateKeySourceConflict
        ));
    }

    // ── create: zero-transport dispatch yields a parseable genesis DID ────────

    #[test]
    fn create_makes_zero_transport_calls() {
        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        // A counter the fake bumps on EVERY execute() call. create must never
        // reach the transport at all, so this stays 0.
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);

        let sk = test_secret_key();
        let secp = secp256k1::Secp256k1::new();
        let pk = sk.public_key(&secp);

        let did = create_and_print(&client, &pk, did_btcr2::identifier::Network::Mutinynet)
            .expect("create dispatch succeeds offline");

        drop(client);
        // create is pure composition — it issues no POST /tx and no /utxo GET.
        assert_eq!(post_count.get(), 0, "create broadcasts nothing");
        assert_eq!(utxo_count.get(), 0, "create funds nothing");
        // The produced document yields a parseable did:btcr2: identifier.
        assert!(did.encode().starts_with("did:btcr2:"));
    }

    // ── create: external (x1) mode ────────────────────────────────────────────

    /// A self-contained x1 intermediate (placeholder-DID) document JSON, matching
    /// the spec `did:btcr2:_` genesis-document shape. Inlined so the CLI test does
    /// not depend on the `did-btcr2` crate's test-suite submodule.
    fn x1_intermediate_json() -> serde_json::Value {
        serde_json::json!({
            "id": "did:btcr2:_",
            "@context": [
                "https://www.w3.org/ns/did/v1.1",
                "https://btcr2.dev/context/v1"
            ],
            "verificationMethod": [{
                "id": "did:btcr2:_#key-0",
                "type": "Multikey",
                "controller": "did:btcr2:_",
                "publicKeyMultibase": "zQ3shTHn9hZ1BHtoZayz4VmPAZT97p2v8swmuPEUwBKHCanTL"
            }],
            "authentication": ["did:btcr2:_#key-0"],
            "assertionMethod": ["did:btcr2:_#key-0"],
            "capabilityInvocation": ["did:btcr2:_#key-0"],
            "capabilityDelegation": ["did:btcr2:_#key-0"],
            "service": [{
                "id": "did:btcr2:_#service-0",
                "serviceEndpoint": "bitcoin:mnDXvNsFTf9cs4hWigPkENCBDp9eJpfyxF",
                "type": "SingletonBeacon"
            }]
        })
    }

    /// A unique path under the OS temp dir (no `tempfile` dev-dep in this crate).
    fn unique_temp_path(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        std::env::temp_dir().join(format!("did-btcr2-cli-test-{tag}-{pid}-{n}.json"))
    }

    #[test]
    fn write_sidecar_atomic_replaces_without_torn_write() {
        // The sidecar file is the sole durable record of the signed update chain
        // (on-chain is only a 32-byte hash), so the emit MUST be atomic: an
        // existing file is either the old contents or the fully-written new
        // contents, never a truncated/half-written mix, and no temp file is left
        // behind on success.
        let out = unique_temp_path("atomic-write");
        let genesis = serde_json::json!({ "id": "did:btcr2:example", "marker": 1 });

        // Pre-seed the target with prior valid contents so we exercise the
        // rename-over-existing path (not just first-write).
        let first = SidecarData::new(Some(genesis.clone()), Vec::new(), None, None);
        write_sidecar_atomic(&out, &first).expect("first atomic write succeeds");

        // Overwrite with new contents; rename replaces the prior file atomically.
        let second_genesis = serde_json::json!({ "id": "did:btcr2:example", "marker": 2 });
        let second = SidecarData::new(Some(second_genesis.clone()), Vec::new(), None, None);
        write_sidecar_atomic(&out, &second).expect("second atomic write succeeds");

        // The file holds the fully-written second payload (valid JSON, not torn),
        // and the sibling temp file was renamed away — none is left behind.
        let bytes = std::fs::read(&out).expect("sidecar file exists after write");
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).expect("sidecar file is valid JSON, not truncated");
        assert_eq!(value["genesisDocument"]["marker"], 2);
        let tmp = out.with_extension("json.tmp");
        assert!(
            !tmp.exists(),
            "temp file {} must not be left behind after a successful atomic write",
            tmp.display()
        );

        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&tmp);
    }

    /// After a successful broadcast, a sidecar that cannot be written gets a
    /// recovery note, then the returned error; together they name the
    /// operating system's reason exactly once, in the error's cause chain.
    #[test]
    fn a_failed_sidecar_write_names_the_reason_once() {
        let missing_dir = unique_temp_path("no-such-dir");
        assert!(!missing_dir.exists());
        let out = missing_dir.join("sidecar.json");
        let sc = SidecarData::new(None, Vec::new(), None, None);

        let err = write_sidecar_atomic(&out, &sc).expect_err("the directory does not exist");
        let CliRunError::Io(io) = &err else {
            panic!("expected an I/O error, got {err:?}");
        };
        assert_eq!(io.kind(), std::io::ErrorKind::NotFound);
        assert!(
            io.raw_os_error().is_some(),
            "the cause is the OS's own error"
        );

        let txid: esploda::bitcoin::Txid =
            "0000000000000000000000000000000000000000000000000000000000000001"
                .parse()
                .unwrap();
        let note = sidecar_write_failure(&txid, &out);
        assert_eq!(
            note,
            format!(
                "broadcast txid {txid} succeeded but writing sidecar {} failed\n\
                 re-run the identical update/deactivate command to regenerate this payload \
                 (signing is deterministic)",
                out.display()
            )
        );
        let stderr = format!("{note}\n{}", render_error(&err));
        let reason = escape_control(&io.to_string());
        assert_eq!(stderr.matches(reason.as_str()).count(), 1, "{stderr}");
        assert!(
            stderr.contains(&format!("  Caused by: {reason}\n")),
            "{stderr}"
        );
    }

    #[test]
    fn parse_create_accepts_intermediate_and_sidecar_out() {
        let parsed = Args::parse(args_from_strings(&[
            "create",
            "--intermediate-document",
            "genesis.json",
            "--sidecar-out",
            "sc.json",
        ]))
        .unwrap();
        let Command::Create {
            intermediate_document,
            sidecar_out,
            generate,
            key_file,
            key_stdin,
            ..
        } = parsed.command
        else {
            panic!("expected a Create command");
        };
        assert_eq!(intermediate_document, Some(PathBuf::from("genesis.json")));
        assert_eq!(sidecar_out, Some(PathBuf::from("sc.json")));
        assert!(!generate);
        assert_eq!(key_file, None);
        assert!(!key_stdin);
    }

    #[test]
    fn external_create_rejects_generate_conflict() {
        // --intermediate-document + --generate → CreateKeySourceConflict, and the
        // conflict is detected before any key is read.
        let err = run_create(
            Some("regtest"),
            None,
            false,
            true, // --generate
            Some(unique_temp_path("noexist")),
            None,
        )
        .expect_err("external mode + --generate must conflict");
        assert!(
            matches!(err, CliRunError::CreateKeySourceConflict),
            "got {err:?}"
        );
    }

    #[test]
    fn external_create_rejects_key_source_conflict() {
        // --intermediate-document + a key source (here a key file) → conflict,
        // before any file is opened.
        let err = run_create(
            Some("regtest"),
            Some(PathBuf::from("some-key.hex")),
            false,
            false,
            Some(unique_temp_path("noexist")),
            None,
        )
        .expect_err("external mode + key source must conflict");
        assert!(
            matches!(err, CliRunError::CreateKeySourceConflict),
            "got {err:?}"
        );
    }

    #[test]
    fn external_create_missing_file_is_typed_io_error() {
        let missing = unique_temp_path("definitely-missing");
        let err = run_create(Some("signet"), None, false, false, Some(missing), None)
            .expect_err("a missing intermediate-document file must error");
        assert!(matches!(err, CliRunError::Io(_)), "got {err:?}");
    }

    #[test]
    fn external_create_malformed_json_is_typed_json_error() {
        let path = unique_temp_path("malformed");
        std::fs::write(&path, b"{ this is not json").unwrap();
        let err = run_create(Some("signet"), None, false, false, Some(path.clone()), None)
            .expect_err("malformed intermediate-document JSON must error");
        let _ = std::fs::remove_file(&path);
        assert!(matches!(err, CliRunError::Json(_)), "got {err:?}");
    }

    #[test]
    fn external_create_roundtrip_resolves_via_sidecar() {
        use did_btcr2::identifier::Network;

        // 1. Mint an x1 DID from the intermediate document and write a
        //    --sidecar-out payload, all offline through a fake transport.
        let sidecar_path = unique_temp_path("sidecar-out");
        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);

        let did = create_external_and_print(
            &client,
            x1_intermediate_json(),
            Network::Regtest,
            Some(sidecar_path.clone()),
        )
        .expect("external create succeeds offline");

        assert!(
            did.encode().starts_with("did:btcr2:x1"),
            "external create must mint an x1 DID, got {}",
            did.encode()
        );
        // Minting touches no transport.
        assert_eq!(post_count.get(), 0);
        assert_eq!(utxo_count.get(), 0);

        // The sidecar carries the genesisDocument wire key = the INTERMEDIATE doc
        // (placeholder id), NOT the substituted initial document.
        let written: serde_json::Value =
            serde_json::from_reader(File::open(&sidecar_path).unwrap()).unwrap();
        assert_eq!(written["genesisDocument"], x1_intermediate_json());
        assert_eq!(written["genesisDocument"]["id"], "did:btcr2:_");

        // 2. Feed the written sidecar back through load_sidecar + the facade's
        //    resolve (offline, empty /txs → genesis version 1). This exercises the
        //    REAL serde/CLI path and the resolve-side genesis→initial bridge.
        let opts = load_sidecar(Some(sidecar_path.clone()), None).expect("load_sidecar");
        assert_eq!(opts.min_conf, None, "no --min-conf pins nothing");
        assert_eq!(
            load_sidecar(None, MinConf::new(3))
                .expect("load_sidecar")
                .min_conf,
            MinConf::new(3),
            "--min-conf reaches the resolution options"
        );
        let result = client
            .resolve(&did, opts)
            .expect("x1 resolve via genesisDocument sidecar succeeds");
        let _ = std::fs::remove_file(&sidecar_path);

        // The resolved document is the minted x1 DID's initial document.
        assert_eq!(
            result.document.as_ref().get("id").and_then(|v| v.as_str()),
            Some(did.encode())
        );
    }

    #[test]
    fn run_create_regtest_offline_needs_no_esplora_endpoint() {
        // Regression guard for the offline-create endpoint-selection bug: `create`
        // does ZERO I/O and no endpoint selection, so it must succeed for regtest
        // even though regtest has no default Esplora endpoint. Both create
        // client-build sites (key-based and x1-external) are exercised here; before
        // the fix they aborted with NoDefaultEndpoint before minting anything, and
        // `create` exposes no --esplora-url flag to work around it.
        use did_btcr2::identifier::Network;

        // (a) key-based create path (--generate): mints a k1 regtest DID offline.
        run_create(Some("regtest"), None, false, true, None, None)
            .expect("key-based regtest create must not require an Esplora endpoint");

        // (b) x1-external create path: mints an x1 regtest DID from an intermediate
        //     document, again with no endpoint selection.
        let intermediate_path = unique_temp_path("regtest-intermediate");
        std::fs::write(
            &intermediate_path,
            serde_json::to_vec(&x1_intermediate_json()).unwrap(),
        )
        .unwrap();
        let sidecar_path = unique_temp_path("regtest-sidecar-out");
        run_create(
            Some("regtest"),
            None,
            false,
            false,
            Some(intermediate_path.clone()),
            Some(sidecar_path.clone()),
        )
        .expect("x1-external regtest create must not require an Esplora endpoint");

        // The x1 path wrote a sidecar carrying the intermediate (placeholder-id)
        // document — confirming create actually ran to completion for regtest.
        let written: serde_json::Value =
            serde_json::from_reader(File::open(&sidecar_path).unwrap()).unwrap();
        assert_eq!(written["genesisDocument"]["id"], "did:btcr2:_");
        let _ = std::fs::remove_file(&intermediate_path);
        let _ = std::fs::remove_file(&sidecar_path);

        // Sanity: the network name is still validated (regtest is recognized).
        assert!(matches!(
            network_from_str(Some("regtest")).unwrap(),
            Network::Regtest
        ));
    }

    // ── input files: repeated member names, sidecar data, patch shape ────────

    /// Write `bytes` to a fresh temp file and return its path.
    fn temp_file(tag: &str, bytes: &[u8]) -> PathBuf {
        let path = unique_temp_path(tag);
        std::fs::write(&path, bytes).expect("write temp file");
        path
    }

    /// `load_sidecar` on a file holding `bytes`; the file is removed after.
    fn load_sidecar_bytes(bytes: &[u8]) -> Result<ResolutionOptions, CliRunError> {
        let path = temp_file("sidecar-in", bytes);
        let loaded = load_sidecar(Some(path.clone()), None);
        let _ = std::fs::remove_file(&path);
        loaded
    }

    /// The `WriteParams` of an update of `did` that patches with the file at
    /// `patch` and reads the optional `--sidecar` file.
    fn update_params(
        did: &did_btcr2::identifier::Did,
        vm_id: &str,
        patch: PathBuf,
        sidecar: Option<PathBuf>,
        dry_run: bool,
    ) -> WriteParams {
        WriteParams {
            did: did.clone(),
            patch: Some(patch),
            vm_id: vm_id.to_string(),
            update_sk: test_update_sk(),
            beacon_sk: test_secret_key(),
            beacon: None,
            fee: Fee::Absolute(1_000),
            change: None,
            dry_run,
            yes: true,
            sidecar,
            sidecar_out: None,
            min_conf: None,
        }
    }

    /// Whether `err` is the core's `Btcr2Error` carried by the client error, as
    /// the matcher says.
    fn is_core_error(
        err: &CliRunError,
        matcher: fn(&did_btcr2::error::Btcr2Error) -> bool,
    ) -> bool {
        matches!(err, CliRunError::Client(did_btcr2_client::Error::Btcr2(e)) if matcher(e))
    }

    /// A `--sidecar` file is read through the core's
    /// `SidecarData::from_json_slice`, which refuses repeated member names (RFC
    /// 8785 §3.1: a parsed value keeps only the last of repeated names). A
    /// repeat inside `genesisDocument` leaves its hash unable to vouch for it,
    /// so it is refused as a hash mismatch is, and anywhere else the sidecar
    /// is a malformed resolution option: `INVALID_OPTIONS` either way. The
    /// printed error names the pointer and ends with the code.
    #[test]
    fn sidecar_file_reports_the_core_code_for_a_repeated_member() {
        let err = load_sidecar_bytes(br#"{"genesisDocument": {"id": "a", "id": "b"}}"#)
            .expect_err("a repeat inside genesisDocument is refused");
        assert!(
            is_core_error(&err, |e| e.code() == ErrorCode::InvalidOptions),
            "got {err:?}"
        );
        let printed = render_error(&err);
        assert!(
            printed.contains("the sidecar genesis document is not I-JSON"),
            "{printed}"
        );
        assert!(printed.contains("`/genesisDocument/id`"), "{printed}");
        assert!(
            printed.ends_with(&code_tail(ErrorCode::InvalidOptions)),
            "{printed}"
        );

        for (text, pointer) in [
            (&br#"{"updates": [], "updates": []}"#[..], "`/updates`"),
            (
                &br#"{"updates": [{"patch": [], "patch": []}]}"#[..],
                "`/updates/0/patch`",
            ),
        ] {
            let err = load_sidecar_bytes(text).expect_err("a repeated member is refused");
            assert!(
                is_core_error(&err, |e| e.code() == ErrorCode::InvalidOptions),
                "got {err:?}"
            );
            let printed = render_error(&err);
            assert!(printed.contains(pointer), "{printed}");
            assert!(printed.contains("is given more than once"), "{printed}");
            assert!(
                printed.ends_with(&code_tail(ErrorCode::InvalidOptions)),
                "{printed}"
            );
        }
    }

    /// A `--sidecar` file that is not UTF-8, not JSON, or not sidecar data (an
    /// array included) prints `INVALID_OPTIONS`, the code the HTTP binding
    /// answers for a malformed sidecar (did-btcr2/src/operations/resolve.md:76).
    /// A missing file is an I/O failure and prints no code.
    #[test]
    fn sidecar_file_that_is_not_sidecar_data_reports_invalid_options() {
        for (text, names) in [
            (&b"{ this is not json"[..], "not JSON"),
            (&[b'{', 0xff, b'}'][..], "not UTF-8"),
            (&br#"{"updates": 5}"#[..], "sidecar data"),
            (&b"[]"[..], "sidecar data"),
        ] {
            let err = load_sidecar_bytes(text).expect_err("not sidecar data");
            assert!(
                is_core_error(&err, |e| e.code() == ErrorCode::InvalidOptions),
                "{text:?}: got {err:?}"
            );
            let printed = render_error(&err);
            assert!(printed.contains(names), "{printed}");
            assert!(
                printed.ends_with(&code_tail(ErrorCode::InvalidOptions)),
                "{printed}"
            );
        }
        // The control: sidecar data loads.
        let opts = load_sidecar_bytes(br#"{"updates": []}"#).expect("sidecar data loads");
        assert!(opts.sidecar_data.is_some());

        let err = load_sidecar(Some(unique_temp_path("missing-sidecar")), None)
            .expect_err("a missing file is refused");
        assert!(matches!(err, CliRunError::Io(_)), "got {err:?}");
        let printed = render_error(&err);
        assert!(!printed.contains("Code:"), "{printed}");
    }

    /// A `--sidecar` file that is not UTF-8 keeps the UTF-8 decoder's refusal
    /// as the source: printed once, as its own `Caused by:` line, after an
    /// `Error:` line that does not repeat it.
    #[test]
    fn non_utf8_sidecar_keeps_its_cause() {
        let err = parse_sidecar(&[b'{', 0xff, b'}']).expect_err("not UTF-8");
        let CliRunError::Client(did_btcr2_client::Error::Btcr2(core)) = &err else {
            panic!("expected a core error, got {err:?}");
        };
        assert_eq!(core.code(), ErrorCode::InvalidOptions, "{core:?}");
        assert_eq!(
            core.detail(),
            "the sidecar is not JSON: it is not UTF-8 text"
        );
        let cause = std::error::Error::source(core)
            .and_then(|e| e.downcast_ref::<std::str::Utf8Error>())
            .unwrap_or_else(|| panic!("the UTF-8 refusal is the source: {core:?}"));
        assert!(!core.to_string().contains(&cause.to_string()), "{core}");
        assert!(
            core.problem_details()["detail"]
                .as_str()
                .is_some_and(|d| d.ends_with(&format!("UTF-8 text: {cause}"))),
            "{}",
            core.problem_details()
        );
        let printed = render_error(&err);
        assert_eq!(
            printed.matches(&cause.to_string()).count(),
            1,
            "the cause is printed once: {printed}"
        );
        assert!(
            printed.contains(&format!("  Caused by: {cause}\n")),
            "{printed}"
        );
    }

    /// `update --sidecar` read its file as a `Value`, which kept the last of a
    /// repeated top-level member. Read through the core's checked entry point,
    /// the file is refused with `INVALID_OPTIONS` before anything is signed,
    /// and nothing is broadcast, dry run or not.
    #[test]
    fn update_with_a_repeated_member_in_its_sidecar_broadcasts_nothing() {
        for dry_run in [false, true] {
            let (transport, state) = GrowingTransport::new();
            let client = Client::new("http://fake".to_string(), transport);
            let (did, vm_id) = genesis_did(&client);
            let patch = temp_file(
                "patch",
                serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                    .to_string()
                    .as_bytes(),
            );
            let sidecar = temp_file("sidecar-repeat", br#"{"updates": [], "updates": []}"#);
            let result = execute_write(
                &client,
                update_params(&did, &vm_id, patch.clone(), Some(sidecar.clone()), dry_run),
                || unreachable!("--yes skips the broadcast confirm"),
            );
            let _ = std::fs::remove_file(&patch);
            let _ = std::fs::remove_file(&sidecar);
            let err = result.expect_err("a sidecar with a repeated member is refused");
            let printed = render_error(&err);
            assert!(printed.contains("`/updates`"), "{printed}");
            assert!(
                printed.ends_with(&code_tail(ErrorCode::InvalidOptions)),
                "{printed}"
            );
            assert_eq!(
                state.post_tx_calls.get(),
                0,
                "dry run {dry_run}: nothing is broadcast"
            );
        }
    }

    /// `count` Singleton beacon services under `did` on `network`, at distinct
    /// addresses: three from each key-based document of a run of fixed keys,
    /// none of them `test_secret_key`.
    fn beacon_services<T: BtcTransport>(
        client: &Client<T>,
        did: &str,
        count: usize,
        network: did_btcr2::identifier::Network,
    ) -> Vec<serde_json::Value> {
        let secp = secp256k1::Secp256k1::new();
        let mut endpoints = Vec::new();
        for seed in 100u8.. {
            if endpoints.len() >= count {
                break;
            }
            let sk = secp256k1::SecretKey::from_slice(&[seed; 32]).expect("a valid key");
            let doc = client
                .create(&sk.public_key(&secp), network)
                .expect("create succeeds");
            let services = doc.as_ref()["service"].as_array().expect("services");
            endpoints.extend(services.iter().map(|s| s["serviceEndpoint"].clone()));
        }
        endpoints
            .into_iter()
            .take(count)
            .enumerate()
            .map(|(i, endpoint)| {
                serde_json::json!({
                    "id": format!("{did}#extraBeacon{i}"),
                    "type": "SingletonBeacon",
                    "serviceEndpoint": endpoint,
                })
            })
            .collect()
    }

    /// `create --intermediate-document` on a genesis declaring more beacons
    /// than this implementation's resolver processes mints no DID, and the
    /// printed error ends with the resource-limit code.
    #[test]
    fn create_external_past_the_beacon_limit_is_refused() {
        use did_btcr2::identifier::Network;

        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);
        let mut genesis = x1_intermediate_json();
        genesis["service"] = serde_json::Value::Array(beacon_services(
            &client,
            "did:btcr2:_",
            33,
            Network::Regtest,
        ));

        let err = create_external_and_print(&client, genesis, Network::Regtest, None)
            .expect_err("a genesis past the beacon limit is refused");
        let printed = render_error(&err);
        assert!(
            printed.contains("33") && printed.contains("32"),
            "{printed}"
        );
        assert!(
            printed.ends_with(&code_tail(ErrorCode::ResourceLimitExceeded)),
            "{printed}"
        );
        assert_eq!(post_count.get(), 0);
        assert_eq!(utxo_count.get(), 0);
    }

    /// An intermediate document that is not a conformant DID document (here
    /// it has no `@context`) is the core's `INVALID_DID_DOCUMENT`: the printed
    /// error names the missing member once and ends with the code, and
    /// nothing reaches the network.
    #[test]
    fn create_external_of_a_non_conformant_document_prints_invalid_did_document() {
        use did_btcr2::identifier::Network;

        let post_count = Rc::new(Cell::new(0usize));
        let utxo_count = Rc::new(Cell::new(0usize));
        let transport =
            FakeTransport::with_utxo_counter(Rc::clone(&post_count), Rc::clone(&utxo_count));
        let client = Client::new("http://fake".to_string(), transport);
        let mut genesis = x1_intermediate_json();
        genesis
            .as_object_mut()
            .expect("the intermediate document is an object")
            .remove("@context");

        let err = create_external_and_print(&client, genesis, Network::Regtest, None)
            .expect_err("a document without @context is refused");
        assert!(
            is_core_error(&err, |e| e.code() == ErrorCode::InvalidDidDocument),
            "got {err:?}"
        );
        let printed = render_error(&err);
        assert_eq!(
            printed.matches("`@context` does not exist").count(),
            1,
            "{printed}"
        );
        assert!(
            printed.ends_with(&code_tail(ErrorCode::InvalidDidDocument)),
            "{printed}"
        );
        assert_eq!(post_count.get(), 0);
        assert_eq!(utxo_count.get(), 0);
    }

    /// An update whose patched document would declare more beacons than this
    /// implementation's resolver processes is refused before it is signed,
    /// and nothing is broadcast, dry run or not.
    #[test]
    fn update_past_the_beacon_limit_broadcasts_nothing() {
        for dry_run in [false, true] {
            let (transport, state) = GrowingTransport::new();
            let client = Client::new("http://fake".to_string(), transport);
            let (did, vm_id) = genesis_did(&client);
            let ops: Vec<serde_json::Value> = beacon_services(
                &client,
                did.encode(),
                30,
                did_btcr2::identifier::Network::Mutinynet,
            )
            .into_iter()
            .map(|beacon| serde_json::json!({"op": "add", "path": "/service/-", "value": beacon}))
            .collect();
            let patch = temp_file(
                "patch-beacons",
                serde_json::Value::Array(ops).to_string().as_bytes(),
            );
            let result = execute_write(
                &client,
                update_params(&did, &vm_id, patch.clone(), None, dry_run),
                || unreachable!("--yes skips the broadcast confirm"),
            );
            let _ = std::fs::remove_file(&patch);
            let err = result.expect_err("an update past the beacon limit is refused");
            let printed = render_error(&err);
            assert!(
                printed.contains("33") && printed.contains("32"),
                "{printed}"
            );
            assert!(
                printed.ends_with(&code_tail(ErrorCode::ResourceLimitExceeded)),
                "{printed}"
            );
            assert_eq!(
                state.post_tx_calls.get(),
                0,
                "dry run {dry_run}: nothing is broadcast"
            );
        }
    }

    /// A `--sidecar` file that is not UTF-8, or that is JSON but not sidecar
    /// data (an empty array, a positional array), stops update and deactivate
    /// before anything is signed. Nothing is broadcast, dry run or not, and the
    /// printed error ends with `INVALID_OPTIONS`
    /// (did-btcr2/src/operations/resolve.md:76).
    #[test]
    fn update_and_deactivate_with_a_sidecar_that_is_not_sidecar_data_broadcast_nothing() {
        for (text, names) in [
            (&[b'{', 0xff, b'}'][..], "not UTF-8"),
            (&b"[]"[..], "sidecar data"),
            (&b"[null, []]"[..], "sidecar data"),
        ] {
            for deactivate in [false, true] {
                for dry_run in [false, true] {
                    let (transport, state) = GrowingTransport::new();
                    let client = Client::new("http://fake".to_string(), transport);
                    let (did, vm_id) = genesis_did(&client);
                    let patch = temp_file(
                        "patch",
                        serde_json::json!([
                            {"op": "add", "path": "/assertionMethod/-", "value": vm_id}
                        ])
                        .to_string()
                        .as_bytes(),
                    );
                    let sidecar = temp_file("sidecar-not-data", text);
                    let mut params =
                        update_params(&did, &vm_id, patch.clone(), Some(sidecar.clone()), dry_run);
                    if deactivate {
                        params.patch = None;
                    }
                    let result = execute_write(&client, params, || {
                        unreachable!("--yes skips the broadcast confirm")
                    });
                    let _ = std::fs::remove_file(&patch);
                    let _ = std::fs::remove_file(&sidecar);
                    assert_eq!(
                        state.post_tx_calls.get(),
                        0,
                        "{names} ({text:?}), deactivate {deactivate}, dry run {dry_run}: nothing is broadcast"
                    );
                    let err = result.expect_err("a sidecar that is not sidecar data is refused");
                    let printed = render_error(&err);
                    assert!(printed.contains(names), "{printed}");
                    assert!(
                        printed.ends_with(&code_tail(ErrorCode::InvalidOptions)),
                        "{printed}"
                    );
                }
            }
        }
    }

    /// A repeated member name in the CLI's other input files: in an
    /// `--intermediate-document` (a whole DID document) it is
    /// `INVALID_DID_DOCUMENT`; in a `--patch` it is an input-file error with no
    /// code, refused before anything is signed or broadcast. A missing or
    /// non-JSON file keeps its I/O or JSON error.
    #[test]
    fn intermediate_document_and_patch_with_a_repeated_member_are_refused() {
        // The intermediate document with `id` written twice: parsed as a value
        // it is the valid document (the control below mints it), so only the
        // text check can refuse it.
        let valid = serde_json::to_string(&x1_intermediate_json()).expect("serialises");
        let repeated = format!(r#"{{"id": "did:btcr2:_", {}"#, &valid[1..]);
        for text in [
            repeated.as_str(),
            r#"{"id": "did:btcr2:_", "id": "did:btcr2:_"}"#,
        ] {
            let path = temp_file("intermediate-repeat", text.as_bytes());
            let err = run_create(
                Some("regtest"),
                None,
                false,
                false,
                Some(path.clone()),
                None,
            )
            .expect_err("a repeated member is refused");
            let _ = std::fs::remove_file(&path);
            assert!(
                is_core_error(&err, |e| e.code() == ErrorCode::InvalidDidDocument),
                "got {err:?}"
            );
            let printed = render_error(&err);
            assert!(
                printed.contains("`/id` is given more than once"),
                "{printed}"
            );
            assert!(
                printed.ends_with(&code_tail(ErrorCode::InvalidDidDocument)),
                "{printed}"
            );
        }
        let path = temp_file("intermediate-valid", valid.as_bytes());
        let minted = run_create(
            Some("regtest"),
            None,
            false,
            false,
            Some(path.clone()),
            None,
        );
        let _ = std::fs::remove_file(&path);
        minted.expect("the same document without the repeat mints");

        for dry_run in [false, true] {
            let (transport, state) = GrowingTransport::new();
            let client = Client::new("http://fake".to_string(), transport);
            let (did, vm_id) = genesis_did(&client);
            for (text, expected) in [
                // A repeat inside an operation's `value`: the typed parse keeps
                // `{"a": 2}` without a word, so without the check this update
                // is signed and broadcast.
                (
                    r#"[{"op": "add", "path": "/x", "value": {"a": 1, "a": 2}}]"#.to_string(),
                    "/0/value/a",
                ),
                // A repeated `op`: the typed parse refuses it too, as a JSON
                // error; the check reports it as a repeat, naming the pointer.
                (
                    format!(
                        r#"[{{"op": "add", "op": "add", "path": "/assertionMethod/-", "value": "{vm_id}"}}]"#
                    ),
                    "/0/op",
                ),
            ] {
                let patch = temp_file("patch-repeat", text.as_bytes());
                let result = execute_write(
                    &client,
                    update_params(&did, &vm_id, patch.clone(), None, dry_run),
                    || unreachable!("--yes skips the broadcast confirm"),
                );
                let _ = std::fs::remove_file(&patch);
                let err = result.expect_err("a patch with a repeated member is refused");
                assert!(
                    matches!(&err, CliRunError::PatchRepeatsMember { pointer } if pointer == expected),
                    "{text}: got {err:?}"
                );
                let printed = render_error(&err);
                assert!(
                    printed.starts_with(&format!(
                        "Error: --patch repeats the member name at `{expected}`"
                    )),
                    "{printed}"
                );
                assert!(!printed.contains("Code:"), "{printed}");
                assert_eq!(
                    state.post_tx_calls.get(),
                    0,
                    "dry run {dry_run}: nothing is broadcast"
                );
            }
        }

        // A missing or non-JSON `--patch` keeps its I/O or JSON error.
        let (transport, state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);
        let missing = unique_temp_path("missing-patch");
        let err = execute_write(
            &client,
            update_params(&did, &vm_id, missing, None, false),
            || unreachable!("--yes skips the broadcast confirm"),
        )
        .expect_err("a missing patch file is refused");
        assert!(matches!(err, CliRunError::Io(_)), "got {err:?}");
        let patch = temp_file("patch-not-json", b"{ this is not json");
        let result = execute_write(
            &client,
            update_params(&did, &vm_id, patch.clone(), None, false),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&patch);
        let err = result.expect_err("a patch that is not JSON is refused");
        assert!(matches!(err, CliRunError::Json(_)), "got {err:?}");
        assert!(!render_error(&err).contains("Code:"));
        assert_eq!(state.post_tx_calls.get(), 0);
    }

    /// The JSON Patch parser reads an operation written as an array
    /// (`["add", "/x", 1]`, the `op` first) as an add, and the CLI signs the
    /// typed operations in object form, so the core's check on a parsed update
    /// never sees what the file said. The CLI applies the core's operation
    /// shape rule to the file's value first: the update is refused before
    /// anything is signed, with no code (an input-file failure, RFC 6902 §3),
    /// and nothing is broadcast, dry run or not.
    #[test]
    fn patch_with_an_array_form_operation_is_refused() {
        for dry_run in [false, true] {
            let (transport, state) = GrowingTransport::new();
            let client = Client::new("http://fake".to_string(), transport);
            let (did, vm_id) = genesis_did(&client);
            for (patch, index) in [
                (serde_json::json!([["add", "/x", 1]]), 0),
                (
                    serde_json::json!([
                        {"op": "add", "path": "/assertionMethod/-", "value": vm_id},
                        ["remove", "/x"]
                    ]),
                    1,
                ),
            ] {
                let path = temp_file("patch-array-form", patch.to_string().as_bytes());
                let result = execute_write(
                    &client,
                    update_params(&did, &vm_id, path.clone(), None, dry_run),
                    || unreachable!("--yes skips the broadcast confirm"),
                );
                let _ = std::fs::remove_file(&path);
                let err = result.expect_err("an array-form operation is refused");
                assert!(
                    matches!(
                        err,
                        CliRunError::PatchRefused(
                            did_btcr2::PatchShapeError::OperationNotObject { index: i }
                        ) if i == index
                    ),
                    "{patch}: got {err:?}"
                );
                let printed = render_error(&err);
                assert!(
                    printed.starts_with("Error: --patch is not an RFC 6902 JSON Patch: "),
                    "{printed}"
                );
                assert!(printed.contains(&format!("index {index}")), "{printed}");
                assert!(!printed.contains("Code:"), "{printed}");
                assert_eq!(
                    state.post_tx_calls.get(),
                    0,
                    "dry run {dry_run}: nothing is broadcast"
                );
            }
        }

        // A `--patch` that is not JSON keeps its JSON error.
        let (transport, _state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);
        let path = temp_file("patch-not-json", b"[[\"add\", \"/x\", 1]");
        let result = execute_write(
            &client,
            update_params(&did, &vm_id, path.clone(), None, true),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&path);
        let err = result.expect_err("a truncated patch is refused");
        assert!(matches!(err, CliRunError::Json(_)), "got {err:?}");
    }

    // ── input files nested past the document depth bound ──────────────────

    /// An object `depth` levels deep, as text: a member named by a marker no
    /// refusal may echo, opening `depth - 1` nested objects, the innermost
    /// holding the marker again. Built as text, never as a `Value`, so depths
    /// past serde_json's limit can be written.
    fn deep_object_text(depth: usize) -> String {
        assert!(depth >= 2, "the object and at least one more");
        format!(
            r#"{{"secret-marker":{}"secret-marker"{}"#,
            r#"{"a":"#.repeat(depth - 1),
            "}".repeat(depth)
        )
    }

    /// The printed refusal of a file nested past the bound: the depth cause,
    /// the `Code:`, `Type:` and `Title:` lines last, and none of the file's
    /// text.
    fn assert_depth_printed(label: &str, err: &CliRunError, code: ErrorCode) {
        assert!(
            !matches!(err, CliRunError::Json(_)),
            "{label}: not a JSON error: {err:?}"
        );
        let printed = render_error(err);
        assert!(printed.contains("deeper than 64"), "{label}: {printed}");
        assert!(printed.ends_with(&code_tail(code)), "{label}: {printed}");
        assert!(!printed.contains("secret-marker"), "{label}: {printed}");
    }

    /// An `--intermediate-document` nested past the document bound is
    /// `INVALID_DID_DOCUMENT` at every depth, the code x1 creation gives it at
    /// 65; past serde_json's limit (128 and deeper) it used to be a JSON error
    /// with no code.
    #[test]
    fn intermediate_document_past_the_depth_bound_prints_invalid_did_document_at_any_depth() {
        for depth in [65, 127, 128, 10_000] {
            let label = format!("intermediate document at {depth}");
            let path = temp_file("intermediate-deep", deep_object_text(depth).as_bytes());
            let result = run_create(
                Some("regtest"),
                None,
                false,
                false,
                Some(path.clone()),
                None,
            );
            let _ = std::fs::remove_file(&path);
            let err = result.expect_err(&label);
            assert!(
                is_core_error(&err, |e| e.code() == ErrorCode::InvalidDidDocument),
                "{label}: got {err:?}"
            );
            assert_depth_printed(&label, &err, ErrorCode::InvalidDidDocument);
            assert!(
                render_error(&err).contains("--intermediate-document nests past"),
                "{label}: refused by the scan"
            );
        }
    }

    /// A valid intermediate document with one member nested so the document
    /// is exactly 64 deep passes the scan and the document bound, and mints.
    #[test]
    fn intermediate_document_at_the_depth_bound_mints_a_did() {
        let valid = serde_json::to_string(&x1_intermediate_json()).expect("serialises");
        let deep = format!(
            r#"{},"x":{}{}}}"#,
            &valid[..valid.len() - 1],
            "[".repeat(63),
            "]".repeat(63)
        );
        assert_eq!(
            did_btcr2::limits::depth(&serde_json::from_str(&deep).expect("JSON")),
            64
        );
        let path = temp_file("intermediate-at-bound", deep.as_bytes());
        let minted = run_create(
            Some("regtest"),
            None,
            false,
            false,
            Some(path.clone()),
            None,
        );
        let _ = std::fs::remove_file(&path);
        minted.expect("a document at the bound mints");
    }

    /// A `--patch` file of one `add` at `/x` whose value is `value_depth`
    /// deep.
    fn deep_patch_text(value_depth: usize) -> String {
        format!(
            r#"[{{"op":"add","path":"/x","value":{}}}]"#,
            deep_object_text(value_depth)
        )
    }

    /// A `--patch` whose operation value nests past the document bound is
    /// `INVALID_DID_UPDATE` at every depth, the code the patched-document
    /// bound gives at 65, before any funding request, dry run or not; past
    /// serde_json's limit it used to be a JSON error with no code.
    #[test]
    fn patch_past_the_depth_bound_prints_invalid_did_update_at_any_depth() {
        for dry_run in [false, true] {
            let (transport, state) = GrowingTransport::new();
            let client = Client::new("http://fake".to_string(), transport);
            let (did, vm_id) = genesis_did(&client);
            for depth in [65, 127, 128, 10_000] {
                let label = format!("patch value at {depth}, dry run {dry_run}");
                let path = temp_file("patch-deep", deep_patch_text(depth).as_bytes());
                let result = execute_write(
                    &client,
                    update_params(&did, &vm_id, path.clone(), None, dry_run),
                    || unreachable!("--yes skips the broadcast confirm"),
                );
                let _ = std::fs::remove_file(&path);
                let err = result.expect_err(&label);
                assert!(
                    is_core_error(&err, |e| e.code() == ErrorCode::InvalidDidUpdate),
                    "{label}: got {err:?}"
                );
                assert_depth_printed(&label, &err, ErrorCode::InvalidDidUpdate);
                assert!(
                    render_error(&err).contains("--patch nests past"),
                    "{label}: refused by the scan"
                );
                assert_eq!(state.utxo_seq.get(), 0, "{label}: no funding request");
                assert_eq!(
                    state.post_tx_calls.get(),
                    0,
                    "{label}: nothing is broadcast"
                );
            }
        }
    }

    /// The scan's boundary agrees with the patched-document bound: a value
    /// 64 deep under `/x` passes the scan and makes the document 65 deep, so
    /// the bound refuses it with the same code and cause; a value 63 deep
    /// dry-runs.
    #[test]
    fn patch_value_at_the_depth_bound_agrees_with_the_patched_document_bound() {
        let (transport, state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);
        let text = deep_patch_text(64);
        assert!(
            did_btcr2::limits::text_depth_breach(
                text.as_bytes(),
                did_btcr2::limits::PATCH_TEXT_EXTRA_DEPTH
            )
            .is_none(),
            "a value at the bound passes the scan"
        );
        let path = temp_file("patch-at-bound", text.as_bytes());
        let result = execute_write(
            &client,
            update_params(&did, &vm_id, path.clone(), None, true),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&path);
        let err = result.expect_err("the patched document is 65 deep");
        assert!(
            is_core_error(&err, |e| e.code() == ErrorCode::InvalidDidUpdate),
            "got {err:?}"
        );
        let printed = render_error(&err);
        assert!(
            !printed.contains("--patch nests past"),
            "refused by the document bound, not the scan: {printed}"
        );
        assert_depth_printed("value at 64", &err, ErrorCode::InvalidDidUpdate);
        assert_eq!(state.post_tx_calls.get(), 0);

        let path = temp_file("patch-below-bound", deep_patch_text(63).as_bytes());
        let result = execute_write(
            &client,
            update_params(&did, &vm_id, path.clone(), None, true),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&path);
        result.expect("a value 63 deep dry-runs");
        assert_eq!(state.post_tx_calls.get(), 0, "a dry run broadcasts nothing");
    }

    /// Text that is both deep and otherwise faulty: the depth scan is the
    /// first rung, so a deep patch that also repeats a member name is
    /// `INVALID_DID_UPDATE`, not the repeat's codeless refusal. An
    /// unterminated string hides every bracket after it from the scan, so a
    /// patch whose string never closes before 200 openers keeps its JSON
    /// error with no code.
    #[test]
    fn a_malformed_and_deep_patch_is_pinned() {
        let (transport, state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);
        let repeated = format!(
            r#"[{{"op":"add","op":"add","path":"/x","value":{}}}]"#,
            deep_object_text(200)
        );
        let unterminated = format!(
            r#"[{{"op":"add","path":"/x","value":"secret-marker{}"#,
            "[".repeat(200)
        );
        for (label, text, coded) in [
            ("deep and repeated", repeated, true),
            ("unterminated string", unterminated, false),
        ] {
            let path = temp_file("patch-malformed-deep", text.as_bytes());
            let result = execute_write(
                &client,
                update_params(&did, &vm_id, path.clone(), None, true),
                || unreachable!("--yes skips the broadcast confirm"),
            );
            let _ = std::fs::remove_file(&path);
            let err = result.expect_err(label);
            if coded {
                assert!(
                    is_core_error(&err, |e| e.code() == ErrorCode::InvalidDidUpdate),
                    "{label}: got {err:?}"
                );
                assert_depth_printed(label, &err, ErrorCode::InvalidDidUpdate);
            } else {
                assert!(matches!(err, CliRunError::Json(_)), "{label}: got {err:?}");
                let printed = render_error(&err);
                assert!(!printed.contains("Code:"), "{label}: {printed}");
                assert!(!printed.contains("secret-marker"), "{label}: {printed}");
            }
        }
        assert_eq!(state.post_tx_calls.get(), 0);
    }

    /// The UTF-8 decoder's refusal of a byte that never starts a character.
    fn utf8_error() -> std::str::Utf8Error {
        let bytes = vec![0xff_u8];
        std::str::from_utf8(&bytes).expect_err("0xff is not UTF-8")
    }

    /// `prefix`, `levels` opening brackets, `middle`, `levels` closing
    /// brackets and `suffix`, as bytes, so the file can hold a byte that is
    /// not UTF-8.
    fn nested_file_bytes(prefix: &[u8], levels: usize, middle: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut bytes = prefix.to_vec();
        bytes.extend(std::iter::repeat_n(b'[', levels));
        bytes.extend_from_slice(middle);
        bytes.extend(std::iter::repeat_n(b']', levels));
        bytes.extend_from_slice(suffix);
        bytes
    }

    /// A `--sidecar` file nested past the document bound that is also not
    /// UTF-8 prints `INVALID_OPTIONS` with the depth cause and the detail of
    /// the member the nesting sits under, as the HTTP binding answers, wherever
    /// the invalid byte sits: the bytes are scanned before they are checked as
    /// UTF-8.
    #[test]
    fn a_deep_sidecar_file_that_is_not_utf8_prints_the_depth_code() {
        let invalid = [0xff_u8];
        let genesis = nested_file_bytes(br#"{"genesisDocument":"#, 200, &invalid, b"}");
        let mut genesis_led_by_invalid = invalid.to_vec();
        genesis_led_by_invalid.extend_from_slice(&genesis);
        let updates = nested_file_bytes(br#"{"updates":["#, 200, &invalid, b"]}");
        let mut updates_led_by_invalid = br#"{"x":""#.to_vec();
        updates_led_by_invalid.extend_from_slice(&invalid);
        updates_led_by_invalid.extend_from_slice(&nested_file_bytes(
            br#"","updates":["#,
            200,
            b"",
            b"]}",
        ));
        const GENESIS: &str = "the sidecar genesis document nests past";
        const UPDATE: &str = "updates entry 0: the update nests past";
        for (label, bytes, detail) in [
            ("genesis", genesis, GENESIS),
            (
                "genesis led by the invalid byte",
                genesis_led_by_invalid,
                GENESIS,
            ),
            ("updates", updates, UPDATE),
            (
                "updates led by the invalid byte",
                updates_led_by_invalid,
                UPDATE,
            ),
        ] {
            assert!(std::str::from_utf8(&bytes).is_err(), "{label}: not UTF-8");
            let path = temp_file("sidecar-deep-not-utf8", &bytes);
            let loaded = load_sidecar(Some(path.clone()), None);
            let _ = std::fs::remove_file(&path);
            let err = loaded.expect_err(label);
            let CliRunError::Client(did_btcr2_client::Error::Btcr2(core)) = &err else {
                panic!("{label}: expected a core error, got {err:?}");
            };
            assert_eq!(core.code(), ErrorCode::InvalidOptions, "{label}");
            assert_depth_printed(label, &err, ErrorCode::InvalidOptions);
            assert!(core.detail().starts_with(detail), "{label}: {core:?}");
            assert!(
                !render_error(&err).contains("UTF-8"),
                "{label}: the depth breach wins over the UTF-8 fault"
            );
        }
    }

    /// A `--patch` file nested past the document bound that is also not
    /// UTF-8 prints `INVALID_DID_UPDATE` with the depth cause before any
    /// funding request, dry run or not, wherever the invalid byte sits.
    #[test]
    fn a_deep_patch_file_that_is_not_utf8_prints_invalid_did_update() {
        let invalid_string = [b'"', 0xff_u8, b'"'];
        let inside = nested_file_bytes(
            br#"[{"op":"add","path":"/x","value":"#,
            200,
            &invalid_string,
            b"}]",
        );
        let mut led_by_invalid = br#"[{"op":"add","path":"/x"#.to_vec();
        led_by_invalid.push(0xff);
        led_by_invalid.extend_from_slice(&nested_file_bytes(br#"","value":"#, 200, b"1", b"}]"));
        for dry_run in [false, true] {
            let (transport, state) = GrowingTransport::new();
            let client = Client::new("http://fake".to_string(), transport);
            let (did, vm_id) = genesis_did(&client);
            for (name, bytes) in [("inside", &inside), ("led by", &led_by_invalid)] {
                let label = format!("invalid byte {name} the nesting, dry run {dry_run}");
                assert!(std::str::from_utf8(bytes).is_err(), "{label}: not UTF-8");
                let path = temp_file("patch-deep-not-utf8", bytes);
                let result = execute_write(
                    &client,
                    update_params(&did, &vm_id, path.clone(), None, dry_run),
                    || unreachable!("--yes skips the broadcast confirm"),
                );
                let _ = std::fs::remove_file(&path);
                let err = result.expect_err(&label);
                assert!(
                    is_core_error(&err, |e| e.code() == ErrorCode::InvalidDidUpdate),
                    "{label}: got {err:?}"
                );
                assert_depth_printed(&label, &err, ErrorCode::InvalidDidUpdate);
                assert!(
                    render_error(&err).contains("--patch nests past"),
                    "{label}: refused by the scan"
                );
                assert_eq!(state.utxo_seq.get(), 0, "{label}: no funding request");
                assert_eq!(
                    state.post_tx_calls.get(),
                    0,
                    "{label}: nothing is broadcast"
                );
            }
        }
    }

    /// A `--patch` file that is not UTF-8 and not nested past the bound is
    /// not JSON text: refused as such, with the UTF-8 decoder's error printed
    /// once as the cause and no `Code:` line, before any funding request.
    #[test]
    fn a_shallow_patch_file_that_is_not_utf8_is_refused_as_not_utf8() {
        let mut bytes = br#"[{"op":"add","path":"/x","value":""#.to_vec();
        bytes.push(0xff);
        bytes.extend_from_slice(br#""}]"#);
        assert!(std::str::from_utf8(&bytes).is_err());
        for dry_run in [false, true] {
            let label = format!("dry run {dry_run}");
            let (transport, state) = GrowingTransport::new();
            let client = Client::new("http://fake".to_string(), transport);
            let (did, vm_id) = genesis_did(&client);
            let path = temp_file("patch-not-utf8", &bytes);
            let result = execute_write(
                &client,
                update_params(&did, &vm_id, path.clone(), None, dry_run),
                || unreachable!("--yes skips the broadcast confirm"),
            );
            let _ = std::fs::remove_file(&path);
            let err = result.expect_err(&label);
            let CliRunError::PatchNotUtf8(cause) = &err else {
                panic!("{label}: expected PatchNotUtf8, got {err:?}");
            };
            let printed = render_error(&err);
            assert!(
                printed.starts_with("Error: --patch is not JSON: it is not UTF-8 text\n"),
                "{label}: {printed}"
            );
            assert_eq!(
                printed.matches(&cause.to_string()).count(),
                1,
                "{label}: the cause is printed once: {printed}"
            );
            assert!(
                printed.contains(&format!("  Caused by: {cause}\n")),
                "{label}: {printed}"
            );
            assert!(!printed.contains("Code:"), "{label}: {printed}");
            assert_eq!(state.utxo_seq.get(), 0, "{label}: no funding request");
            assert_eq!(
                state.post_tx_calls.get(),
                0,
                "{label}: nothing is broadcast"
            );
        }
    }

    /// A `--change` address is checked against the DID's Bitcoin network. A
    /// custom network has none, which is an input refusal naming `--change`
    /// with no specification code; the DID itself parsed.
    #[test]
    fn change_network_refuses_a_network_without_a_bitcoin_network() {
        use did_btcr2::identifier::Network;
        assert!(matches!(
            change_network(Network::Signet),
            Ok(esploda::bitcoin::Network::Signet)
        ));
        let err = change_network(Network::Custom(12)).expect_err("no Bitcoin network");
        assert!(
            matches!(
                err,
                CliRunError::ChangeWithoutBitcoinNetwork(Network::Custom(12))
            ),
            "{err:?}"
        );
        let printed = render_error(&err);
        assert!(printed.contains("--change"), "{printed}");
        assert!(!printed.contains("Code:"), "{printed}");
    }

    // ── an earlier announcement that is not processed yet ───────────────────

    /// A DID whose first update (U1, a `/assertionMethod/-` patch) was
    /// broadcast with the chain tip at 100 and mined at height 100, so it has
    /// one confirmation. `sidecar` is the file `execute_write` emitted for U1,
    /// and `u1_hash` is the lowercase hex of U1's JSON Document Hash, read
    /// from that file without going through `SidecarData`.
    struct AnnouncedOnce {
        client: Client<GrowingTransport>,
        state: Rc<GrowingFakeState>,
        did: did_btcr2::identifier::Did,
        vm_id: String,
        sidecar: PathBuf,
        u1_hash: String,
    }

    fn announce_once() -> AnnouncedOnce {
        let (transport, state) = GrowingTransport::new();
        state.tip.set(100);
        state.mine_height.set(100);
        let client = Client::new("http://fake".to_string(), transport);
        let (did, vm_id) = genesis_did(&client);
        let patch = temp_file(
            "u1-patch",
            serde_json::json!([{"op": "add", "path": "/assertionMethod/-", "value": vm_id}])
                .to_string()
                .as_bytes(),
        );
        let sidecar = unique_temp_path("u1-sidecar");
        let result = execute_write(
            &client,
            WriteParams {
                sidecar_out: Some(sidecar.clone()),
                ..update_params(&did, &vm_id, patch.clone(), None, false)
            },
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&patch);
        result.expect("U1 resolves version 1, broadcasts and emits its sidecar");
        assert_eq!(state.post_tx_calls.get(), 1, "U1 is broadcast");

        let emitted: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&sidecar).expect("U1's sidecar was written"),
        )
        .expect("U1's sidecar is JSON");
        let u1 = did_btcr2::Update::from_json_value(emitted["updates"][0].clone())
            .expect("U1's sidecar holds a signed update");
        let u1_hash = hex::encode(u1.json_document_hash().as_bytes());
        AnnouncedOnce {
            client,
            state,
            did,
            vm_id,
            sidecar,
            u1_hash,
        }
    }

    /// The `WriteParams` of a second write of `a.did` with `--sidecar` set to
    /// U1's emitted sidecar: an update with the patch file at `patch`, or a
    /// deactivate when `patch` is `None`.
    fn second_write(
        a: &AnnouncedOnce,
        patch: Option<PathBuf>,
        dry_run: bool,
        min_conf: Option<MinConf>,
        sidecar_out: Option<PathBuf>,
    ) -> WriteParams {
        WriteParams {
            did: a.did.clone(),
            patch,
            vm_id: a.vm_id.clone(),
            update_sk: test_update_sk(),
            beacon_sk: test_secret_key(),
            beacon: None,
            fee: Fee::Absolute(1_000),
            change: None,
            dry_run,
            yes: true,
            sidecar: Some(a.sidecar.clone()),
            sidecar_out,
            min_conf,
        }
    }

    /// A second update's patch file (`/authentication/-`), distinct from U1's.
    fn second_patch(a: &AnnouncedOnce) -> PathBuf {
        temp_file(
            "u2-patch",
            serde_json::json!([{"op": "add", "path": "/authentication/-", "value": a.vm_id}])
                .to_string()
                .as_bytes(),
        )
    }

    /// Asserts `err` is the refusal for U1 (`targetVersionId` 2 over a fresh
    /// resolution at version 1, at `min_conf` confirmations), that its text
    /// names both versions, U1's hash, the confirmations to wait for and the
    /// other cause of the same refusal (a sidecar for another DID), cites no
    /// specification file, ends without a period, gives no advice to remove
    /// the update, and prints no `Code:` line.
    fn assert_refused_for_u1(err: &CliRunError, u1_hash: &str, min_conf: u64) {
        match err {
            CliRunError::UnprocessedAnnouncement {
                resolved: 1,
                announced: 2,
                update_hash,
                min_conf: m,
            } if *m == min_conf => assert_eq!(update_hash, u1_hash, "the refusal names U1"),
            other => panic!("expected UnprocessedAnnouncement for U1, got {other:?}"),
        }
        let msg = err.to_string();
        for needle in [
            "targetVersionId 2",
            u1_hash,
            "versionId 1",
            &format!("{min_conf} confirmations"),
            "wait until",
            "a sidecar for another DID also trips this check",
        ] {
            assert!(msg.contains(needle), "{needle:?} is missing from: {msg}");
        }
        assert!(!msg.ends_with('.'), "{msg}");
        assert!(!msg.contains("update.md"), "{msg}");
        assert!(
            !msg.to_lowercase().contains("remov"),
            "the refusal gives no advice to remove the update: {msg}"
        );
        let printed = render_error(err);
        assert!(
            !printed.contains("Code:"),
            "a controller rule, not a resolution error: {printed}"
        );
    }

    /// The reproduction of a DID broken by two updates for one version.
    /// U1 was broadcast and mined at height 100. With the tip at 102 it has 3
    /// confirmations, below the default `minConf` of 6, so a fresh resolution
    /// skips its signal and returns version 1. U2, built over that resolution,
    /// would also get `targetVersionId` 2; once both confirm, every resolver
    /// raises LATE_PUBLISHING for the DID. U1 is in the `--sidecar` input, so
    /// the CLI refuses before signing (did-btcr2/src/operations/update.md:63).
    #[test]
    fn update_refuses_while_an_earlier_announcement_is_unprocessed() {
        let a = announce_once();
        a.state.tip.set(102);
        let patch = second_patch(&a);
        let out = unique_temp_path("u2-sidecar-out");
        let result = execute_write(
            &a.client,
            second_write(&a, Some(patch.clone()), false, None, Some(out.clone())),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&patch);
        let _ = std::fs::remove_file(&a.sidecar);
        // Checked before the result: without the refusal, U2 is a second
        // broadcast for targetVersionId 2.
        assert_eq!(a.state.post_tx_calls.get(), 1, "U2 is not broadcast");
        assert!(!out.exists(), "a refused update emits no sidecar");
        let err = result.expect_err("U2 is refused while U1 is unprocessed");
        assert_refused_for_u1(&err, &a.u1_hash, 6);
    }

    /// The JSON Document Hash of `update`, computed without the core: an
    /// update's member names are ASCII and its numbers small integers, so
    /// serde_json's sorted, compact text is its RFC 8785 form.
    fn json_document_hash_of(update: &serde_json::Value) -> String {
        use esploda::bitcoin::hashes::{Hash as _, sha256};
        hex::encode(sha256::Hash::hash(update.to_string().as_bytes()).to_byte_array())
    }

    /// U1's entry in the sidecar gets a malformed member after U1 was
    /// broadcast. Resolution would refuse the entry only on applying it, so
    /// the sidecar loads, and the entry still counts as announced: a second
    /// update for version 2 is refused and nothing more is broadcast. An entry
    /// whose `targetVersionId` is written `2.0`, as a tool that holds numbers
    /// as doubles writes `2` back, keeps U1's hash, so the refusal names U1.
    #[test]
    fn a_malformed_sidecar_update_still_blocks_a_second_announcement() {
        for (member, malformed, keeps_hash) in [
            ("sourceHash", r#""not a hash=""#, false),
            ("targetHash", "7", false),
            ("proof", "{}", false),
            ("patch", r#"[["remove","/x"]]"#, false),
            ("targetVersionId", "2.0", true),
            ("targetVersionId", "2e0", true),
            ("targetVersionId", "0.2e1", true),
        ] {
            let mut a = announce_once();
            a.state.tip.set(102);
            let mut sidecar: serde_json::Value = serde_json::from_slice(
                &std::fs::read(&a.sidecar).expect("U1's sidecar was written"),
            )
            .expect("U1's sidecar is JSON");
            assert_eq!(json_document_hash_of(&sidecar["updates"][0]), a.u1_hash);
            // Written as text, so the file holds the number as spelled here.
            sidecar["updates"][0][member] = serde_json::json!("@@");
            let text = sidecar.to_string().replace(r#""@@""#, malformed);
            let sidecar: serde_json::Value =
                serde_json::from_str(&text).expect("the rewritten sidecar is JSON");
            did_btcr2::Update::from_json_value(sidecar["updates"][0].clone())
                .expect_err("the entry is no longer a signed update");
            if !keeps_hash {
                a.u1_hash = json_document_hash_of(&sidecar["updates"][0]);
            }
            std::fs::write(&a.sidecar, text).expect("the sidecar is rewritten");

            let patch = second_patch(&a);
            let out = unique_temp_path("u2-malformed-sidecar-out");
            let result = execute_write(
                &a.client,
                second_write(&a, Some(patch.clone()), false, None, Some(out.clone())),
                || unreachable!("--yes skips the broadcast confirm"),
            );
            let _ = std::fs::remove_file(&patch);
            let _ = std::fs::remove_file(&a.sidecar);
            assert_eq!(
                a.state.post_tx_calls.get(),
                1,
                "{member} {malformed}: U2 is not broadcast"
            );
            assert!(
                !out.exists(),
                "{member} {malformed}: a refused update emits no sidecar"
            );
            let err = result.expect_err("U2 is refused while U1 is unprocessed");
            assert_refused_for_u1(&err, &a.u1_hash, 6);
        }
    }

    /// `--sidecar-out` writes the input sidecar's updates back as they were
    /// read, one with malformed members included, followed by the new update.
    #[test]
    fn sidecar_out_keeps_a_malformed_update() {
        let a = announce_once();
        a.state.tip.set(110);
        a.state.mine_height.set(110);
        let mut input: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&a.sidecar).expect("U1's sidecar was written"))
                .expect("U1's sidecar is JSON");
        let mut malformed = input["updates"][0].clone();
        malformed["proof"] = serde_json::json!({ "x": 1 });
        malformed["patch"] = serde_json::json!("none");
        input["updates"]
            .as_array_mut()
            .expect("updates is an array")
            .insert(0, malformed);
        std::fs::write(&a.sidecar, input.to_string()).expect("the sidecar is rewritten");

        let patch = second_patch(&a);
        let out = unique_temp_path("malformed-sidecar-out");
        let result = execute_write(
            &a.client,
            second_write(&a, Some(patch.clone()), false, None, Some(out.clone())),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let written = std::fs::read(&out);
        let _ = std::fs::remove_file(&patch);
        let _ = std::fs::remove_file(&a.sidecar);
        let _ = std::fs::remove_file(&out);
        result.expect("the unannounced malformed update has no effect");
        let written: serde_json::Value =
            serde_json::from_slice(&written.expect("the merged sidecar was written"))
                .expect("the merged sidecar is JSON");
        let written = written["updates"].as_array().expect("updates is an array");
        assert_eq!(written.len(), 3);
        assert_eq!(
            written[..2],
            input["updates"].as_array().expect("an array")[..]
        );
    }

    /// A dry run is refused the same way, and the refusal names the
    /// `--min-conf` the resolution used: 3 confirmations are below 4.
    #[test]
    fn dry_run_refuses_while_an_earlier_announcement_is_unprocessed() {
        let a = announce_once();
        a.state.tip.set(102);
        let patch = second_patch(&a);
        let result = execute_write(
            &a.client,
            second_write(&a, Some(patch.clone()), true, MinConf::new(4), None),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&patch);
        let _ = std::fs::remove_file(&a.sidecar);
        assert_eq!(a.state.post_tx_calls.get(), 1, "nothing more is broadcast");
        let err = result.expect_err("the dry run is refused while U1 is unprocessed");
        assert_refused_for_u1(&err, &a.u1_hash, 4);
    }

    /// A deactivation is an update too: refused the same way.
    #[test]
    fn deactivate_refuses_while_an_earlier_announcement_is_unprocessed() {
        let a = announce_once();
        a.state.tip.set(102);
        let out = unique_temp_path("deactivate-sidecar-out");
        let result = execute_write(
            &a.client,
            second_write(&a, None, false, None, Some(out.clone())),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&a.sidecar);
        assert_eq!(
            a.state.post_tx_calls.get(),
            1,
            "the deactivation is not broadcast"
        );
        assert!(!out.exists(), "a refused deactivation emits no sidecar");
        let err = result.expect_err("the deactivation is refused while U1 is unprocessed");
        assert_refused_for_u1(&err, &a.u1_hash, 6);
    }

    /// Once U1 has the default 6 confirmations (11, with the tip at 110), the
    /// fresh resolution returns version 2, which is U1's `targetVersionId`:
    /// U2 is built for version 3 and broadcast, and the merged sidecar
    /// resolves to version 3.
    #[test]
    fn update_proceeds_once_the_earlier_announcement_is_processed() {
        let a = announce_once();
        a.state.tip.set(110);
        a.state.mine_height.set(110);
        let patch = second_patch(&a);
        let out = unique_temp_path("u2-sidecar-out");
        let result = execute_write(
            &a.client,
            second_write(&a, Some(patch.clone()), false, None, Some(out.clone())),
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&patch);
        let _ = std::fs::remove_file(&a.sidecar);
        assert_eq!(a.state.post_tx_calls.get(), 2, "U2 is broadcast");
        result.expect("U2 proceeds once U1 is processed");

        // U2, mined at 110, has 6 confirmations with the tip at 115.
        a.state.tip.set(115);
        let resolved = a
            .client
            .resolve(
                &a.did,
                load_sidecar(Some(out.clone()), None).expect("the merged sidecar loads"),
            )
            .expect("the merged sidecar resolves, with no LATE_PUBLISHING");
        let _ = std::fs::remove_file(&out);
        assert_eq!(resolved.document_metadata.version_id.get(), 3);
    }

    /// A confirmed SMT Beacon signal spent from `beacon` and committing to
    /// `root` in its last output, as the fake Esplora serves it: one input,
    /// one `OP_RETURN <root>` output.
    fn smt_signal_tx(
        beacon: &esploda::bitcoin::Address,
        root: [u8; 32],
        height: u32,
    ) -> serde_json::Value {
        use esploda::bitcoin::blockdata::opcodes::all::OP_RETURN;
        use esploda::bitcoin::blockdata::script::{Builder, PushBytesBuf};
        use esploda::bitcoin::hashes::Hash as _;
        use esploda::bitcoin::{
            OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
            absolute::LockTime,
        };
        let mut payload = PushBytesBuf::new();
        payload
            .extend_from_slice(&root)
            .expect("32 bytes fit one push");
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                // Never a funding UTXO the fake hands out: those are
                // `format!("{n:064x}")`.
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([0x5a; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: 0,
                script_pubkey: Builder::new()
                    .push_opcode(OP_RETURN)
                    .push_slice(&payload)
                    .into_script(),
            }],
        };
        esplora_tx_from_bitcoin(&tx, beacon, height, 1_700_000_000)
    }

    /// An update of a DID with an SMT beacon signal in its history writes a
    /// `--sidecar-out` file that keeps the input sidecar's SMT Proofs, and
    /// that file resolves to the new version. Without the proofs the same
    /// file fails `MISSING_UPDATE_DATA`: every SMT Beacon signal needs its
    /// proof in the sidecar, also one that announces nothing for the DID
    /// (did-btcr2/src/operations/resolve.md:179).
    #[test]
    fn sidecar_out_keeps_the_smt_proofs_of_the_input_sidecar() {
        let (transport, state) = GrowingTransport::new();
        let client = Client::new("http://fake".to_string(), transport);
        let (p2pkh, p2wpkh) = test_key_regtest_addresses();
        // The Singleton beacon sits on P2WPKH, the address type the default
        // `--beacon` selects; on P2PKH the SMT beacon would be selected and
        // refused.
        let (did, sidecar_path, patch_path) = x1_did_with_typed_beacons(
            &client,
            &[("SMTBeacon", &p2pkh), ("SingletonBeacon", &p2wpkh)],
            "smt-sidecar-out",
        );

        // A one-leaf tree whose leaf has a nonce and no `updateId`: the
        // signal announces no update for the DID.
        let mut tree = did_btcr2::test_support::smt::Tree::new();
        tree.insert(&did, Some([0x6e; 32].as_slice()), None);
        state
            .served_txs
            .borrow_mut()
            .push(smt_signal_tx(&p2pkh, tree.root(), 90));

        let mut input: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&sidecar_path).expect("the created sidecar reads"),
        )
        .expect("the created sidecar is JSON");
        input["smtProofs"] = serde_json::json!([tree.proof(&did)]);
        std::fs::write(
            &sidecar_path,
            serde_json::to_vec(&input).expect("the sidecar serializes"),
        )
        .expect("write the sidecar with its SMT Proof");

        /// Removes the file at its path when dropped, on a panic too.
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let out_guard = RemoveOnDrop(unique_temp_path("smt-sidecar-out-written"));
        let out = &out_guard.0;
        let result = execute_write(
            &client,
            WriteParams {
                sidecar_out: Some(out.clone()),
                ..x1_write_params(&did, &sidecar_path, Some(patch_path.clone()), None, false)
            },
            || unreachable!("--yes skips the broadcast confirm"),
        );
        let _ = std::fs::remove_file(&sidecar_path);
        let _ = std::fs::remove_file(&patch_path);
        result.expect("the update broadcasts and writes the merged sidecar");
        assert_eq!(state.post_tx_calls.get(), 1, "the update is broadcast once");

        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out).expect("the merged sidecar is written"))
                .expect("the merged sidecar is JSON");
        assert_eq!(written["smtProofs"], input["smtProofs"]);
        assert_eq!(written["genesisDocument"], input["genesisDocument"]);
        assert_eq!(written["updates"].as_array().map(Vec::len), Some(1));

        let resolved = client
            .resolve(
                &did,
                load_sidecar(Some(out.clone()), None).expect("the written sidecar loads"),
            )
            .expect("the written sidecar resolves");
        assert_eq!(resolved.document_metadata.version_id.get(), 2);

        let mut stripped = written.clone();
        stripped
            .as_object_mut()
            .expect("the merged sidecar is an object")
            .remove("smtProofs");
        let stripped_path = temp_file(
            "smt-sidecar-out-stripped",
            &serde_json::to_vec(&stripped).expect("the stripped sidecar serializes"),
        );
        let loaded = load_sidecar(Some(stripped_path.clone()), None);
        let _ = std::fs::remove_file(&stripped_path);
        let err = client
            .resolve(&did, loaded.expect("the stripped sidecar loads"))
            .expect_err("no SMT Proof for the signal");
        assert_eq!(
            did_btcr2_client::spec_code_in_chain(&err),
            Some(ErrorCode::MissingUpdateData),
            "{err:?}"
        );
        let did_btcr2_client::Error::Btcr2(core) = &err else {
            panic!("expected a core error, got {err:?}");
        };
        assert_eq!(
            core.detail(),
            format!(
                "smt_root={}: no SMT Proof in the sidecar has this id",
                hex::encode(tree.root())
            )
        );
    }

    #[test]
    fn unprocessed_announcement_note_names_the_resolved_version() {
        let note = unprocessed_announcement_note(NonZeroU64::new(1).expect("1 is non-zero"));
        assert!(note.contains("versionId 1"), "{note}");
        assert!(note.contains("conflict"), "{note}");
        let note = unprocessed_announcement_note(NonZeroU64::new(7).expect("7 is non-zero"));
        assert!(note.contains("versionId 7"), "{note}");
    }

    /// The confirm summary carries the note only when no `--sidecar` was
    /// given: with one, the refusal above already checked the announcements
    /// it records.
    #[test]
    fn unprocessed_announcement_note_is_written_only_without_a_sidecar() {
        let v1 = NonZeroU64::new(1).expect("1 is non-zero");

        let mut buf = Vec::new();
        write_unprocessed_announcement_note(&mut buf, None, v1).expect("a Vec takes the note");
        let written = String::from_utf8(buf).expect("the note is UTF-8");
        assert_eq!(written, format!("{}\n", unprocessed_announcement_note(v1)));
        assert!(written.contains("versionId 1"), "{written}");
        assert!(written.contains("conflict"), "{written}");

        let mut buf = Vec::new();
        write_unprocessed_announcement_note(&mut buf, Some(Path::new("sidecar.json")), v1)
            .expect("nothing to write");
        assert!(
            buf.is_empty(),
            "with --sidecar no note is written: {:?}",
            String::from_utf8_lossy(&buf)
        );
    }
}
