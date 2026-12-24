//! `did-btcr2-resolver-http` — serve the W3C DID Resolution GET and POST bindings for
//! `did:btcr2` over plain HTTP. One process serves every network: the Esplora
//! endpoint is derived from each DID's own network, with `--esplora-url`
//! overrides per network (required for regtest and custom, which have no
//! hosted default), and each network's CAS endpoint is the IPFS gateway
//! `--ipfs-gateway` names for it (none by default). Successful results are
//! cached in memory for 60 s per DID and option set, and every request is
//! logged as one JSON object on stderr; TLS belongs to a fronting proxy.
//! `/health` (GET or HEAD) is a liveness route for the supervisor, the proxy
//! and uptime pollers: it answers without touching Esplora. `/demo` (GET or
//! HEAD) serves a static page whose Resolve buttons send test-suite vectors to
//! the resolver path as `POST`s on the same origin. The process aborts
//! on a panic outside a request handler and exits nonzero if its workers stop,
//! so a supervisor restarts it instead of leaving a listener that answers
//! nothing.
//!
//! The binding forwards every caller's resolution to the Esplora endpoint and
//! the IPFS gateway of the DID's network, configured or default, so those
//! endpoints learn which DIDs the binding's callers resolve: the beacon
//! addresses queried and the content hashes requested. The hosted Esplora
//! defaults are third parties (blockstream.info, mempool.space,
//! mutinynet.com). Run the binding against endpoints the operator trusts. An
//! Esplora endpoint can omit beacon signals (an earlier version is then
//! returned as current), skew block heights, times and confirmations, and
//! make a valid DID fail to resolve, but it cannot make the resolver accept an
//! update the controller did not sign. A gateway can withhold content but
//! cannot substitute it, because every byte is checked against the requested
//! hash. The `did-btcr2` crate documentation gives the full account.

#![forbid(unsafe_code)]

use did_btcr2_resolver_http::{
    CACHE_CAPACITY, CACHE_TTL, CachingResolver, ClientResolver, GatewayConfigError,
    abort_on_unhandled_panic, serve,
};
use error_iter::ErrorIter as _;
use onlyargs::{CliError, traits::*};
use onlyerror::Error;
use std::collections::HashMap;
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::process::ExitCode;
use std::sync::Arc;

/// The keys `--esplora-url` and `--ipfs-gateway` accept: the
/// `did_btcr2_client::network_name` outputs, which is also how the resolver
/// looks an override or a gateway up.
const NETWORK_NAMES: [&str; 7] = [
    "mainnet",
    "signet",
    "regtest",
    "testnet",
    "testnet4",
    "mutinynet",
    "custom",
];

/// The help text, as a value so a test can assert what it tells an operator.
const HELP_TEXT: &str = concat!(
    env!("CARGO_PKG_NAME"),
    " v",
    env!("CARGO_PKG_VERSION"),
    "\n",
    "Serve the DID Resolution HTTP GET and POST bindings for did:btcr2.\n",
    "\n",
    "Usage:\n",
    "  did-btcr2-resolver-http [flags]\n",
    "\n",
    "Flags:\n",
    "  --bind <addr>                  Listen address (default 127.0.0.1:8080, also a local Kubo gateway's port)\n",
    "  --esplora-url <network>=<url>  Esplora base URL for a network; repeatable.\n",
    "                                 Networks: mainnet, signet, regtest, testnet, testnet4, mutinynet, custom.\n",
    "                                 mainnet, signet, testnet, testnet4 and mutinynet have hosted defaults;\n",
    "                                 regtest and custom need an override or answer 501. Every custom\n",
    "                                 network shares the one `custom` override.\n",
    "  --ipfs-gateway <network>=<url> IPFS gateway for a network's CAS content; repeatable, same networks.\n",
    "                                 A base URL serving /ipfs/<cid>?format=raw, without the /ipfs path and with\n",
    "                                 no credential, query or fragment.\n",
    "                                 A network with no entry has no CAS endpoint: a DID whose genesis\n",
    "                                 document or updates are only in CAS answers 400 MISSING_GENESIS_DOCUMENT\n",
    "                                 or 400 MISSING_UPDATE_DATA. Name an IPFS gateway, which other resolvers can\n",
    "                                 read.\n",
    "  --threads <n>                  Request-handler threads (default 4; must be > 0)\n",
    "  --request-budget <n>           Upstream requests (Esplora and IPFS gateway) one resolution may make (default 1000;\n",
    "                                 must be > 0); past it the answer is 503 RESOURCE_LIMIT_EXCEEDED\n",
    "  -h, --help                     Show this help\n",
    "  -V, --version                  Show the version\n",
    "\n",
    "Endpoint: GET /1.0/identifiers/{did}[?versionId=|versionTime=|minConf=]\n",
    "          POST /1.0/identifiers/{did} with a JSON body of options, e.g. {\"sidecar\": {...}, \"versionId\": \"2\"};\n",
    "          versionId as a digit string, minConf as a JSON number or a digit string;\n",
    "          body <= 1 MiB, Content-Type absent or JSON;\n",
    "          a POST is never served from or written to the cache\n",
    "Health:   GET|HEAD /health -> 200 {\"status\":\"ok\"} (liveness only; no Esplora probe)\n",
    "Demo:     GET|HEAD /demo -> 200 text/html (a page that resolves test-suite vectors through POST)\n",
    "Cache:    successful results for 60 s, keyed by DID + versionId/versionTime/minConf (not Accept);\n",
    "          errors are never cached; noCache=false (the default) is accepted, noCache=true answers 501 FEATURE_NOT_SUPPORTED\n",
    "Log:      one JSON object per request on stderr: method, path, did, accept, status, latency_ms, cache, network, body_bytes, sidecar_updates\n",
);

/// The parsed command line.
#[derive(Debug)]
struct Args {
    /// `--bind <addr>`: the listen address.
    bind: String,
    /// `--threads <n>`: request-handler workers.
    threads: NonZeroUsize,
    /// `--request-budget <n>`: upstream requests one resolve may make.
    request_budget: NonZeroUsize,
    /// `--esplora-url <network>=<url>` entries, keyed by network name.
    esplora_urls: HashMap<String, String>,
    /// `--ipfs-gateway <network>=<url>` entries, keyed by network name.
    ipfs_gateways: HashMap<String, String>,
}

/// The command line is parsed here rather than through `onlyargs::OnlyArgs`,
/// whose `parse` can only return `CliError`: this binary's own refusals (a
/// `<network>=<url>` entry that is malformed, names an unknown network, repeats
/// one or carries a refused URL, a value that is not UTF-8, an unrecognized
/// argument that looks like a URL) are typed `RunError` variants, never
/// laundered through a `CliError` variant that would misdescribe them.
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

    fn parse(args: Vec<OsString>) -> Result<Self, RunError> {
        let mut args = args.into_iter();
        let mut bind: Option<String> = None;
        let mut threads: Option<NonZeroUsize> = None;
        let mut request_budget: Option<NonZeroUsize> = None;
        let mut raw_urls: Vec<String> = Vec::new();
        let mut raw_gateways: Vec<String> = Vec::new();
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some(p @ "--bind") => bind = Some(args.next().parse_str(p)?),
                // `NonZeroUsize` rejects `0` at the flag: zero workers would
                // accept connections and never answer them.
                Some(p @ "--threads") => {
                    threads = Some(args.next().parse_int::<NonZeroUsize, _>(p)?);
                }
                // A zero budget would fail every resolution before its first
                // request, so it is refused at the flag like zero threads.
                Some(p @ "--request-budget") => {
                    request_budget = Some(args.next().parse_int::<NonZeroUsize, _>(p)?);
                }
                Some("--esplora-url") => {
                    raw_urls.push(screened_value(ESPLORA_URL.name, args.next())?);
                }
                Some("--ipfs-gateway") => {
                    raw_gateways.push(screened_value(IPFS_GATEWAY.name, args.next())?);
                }
                Some("--help") | Some("-h") => Self::help(),
                Some("--version") | Some("-V") => Self::version(),
                _ => return Err(unknown_argument(arg)),
            }
        }
        Ok(Self {
            bind: bind.unwrap_or_else(|| "127.0.0.1:8080".to_string()),
            threads: threads.unwrap_or(NonZeroUsize::new(4).expect("4 is non-zero")),
            request_budget: request_budget.unwrap_or(did_btcr2_client::DEFAULT_REQUEST_BUDGET),
            esplora_urls: parse_network_urls(&ESPLORA_URL, raw_urls)?,
            ipfs_gateways: parse_network_urls(&IPFS_GATEWAY, raw_gateways)?,
        })
    }
}

/// The value after `flag`, as UTF-8 text. A missing value is
/// `CliError::MissingValue`; a value that is not UTF-8 is
/// [`RunError::NotUtf8`], refused unread and never echoed, since it may carry
/// a credential (onlyargs' own string parser would quote it).
fn screened_value(flag: &'static str, value: Option<OsString>) -> Result<String, RunError> {
    value
        .ok_or_else(|| CliError::MissingValue(flag.to_string()))?
        .into_string()
        .map_err(|_| RunError::NotUtf8 { flag })
}

/// An unrecognized argument, refused. One that looks like a URL
/// (`--ipfs-gateway=<entry>`, `--esplora-url=<entry>` or a stray URL) is
/// [`RunError::UrlArgument`], refused without echo, since it may carry a
/// credential; any other is `CliError::Unknown`, which names it.
fn unknown_argument(arg: OsString) -> RunError {
    let text = arg.to_string_lossy();
    if text.contains("://")
        || text.starts_with("--ipfs-gateway=")
        || text.starts_with("--esplora-url=")
    {
        return RunError::UrlArgument;
    }
    RunError::Cli(CliError::Unknown(arg))
}

/// How one `<network>=<url>` flag checks its URL.
struct NetworkUrlFlag {
    /// The flag, as typed.
    name: &'static str,
    /// The URL rule, given the entry's network and URL: the normalized URL,
    /// or the refusal, which names the flag and the network and never quotes
    /// the URL.
    check: fn(&'static str, &str) -> Result<String, RunError>,
}

/// `--esplora-url`: the core's Esplora URL rule, with reasons that do not
/// quote the URL ([`did_btcr2_client::esplora_base_url_without_echo`]).
const ESPLORA_URL: NetworkUrlFlag = NetworkUrlFlag {
    name: "--esplora-url",
    check: |network, url| {
        did_btcr2_client::esplora_base_url_without_echo(url)
            .map_err(|source| RunError::EsploraUrl { network, source })
    },
};

/// `--ipfs-gateway`: the client's gateway rule, whose reasons never quote the
/// URL.
const IPFS_GATEWAY: NetworkUrlFlag = NetworkUrlFlag {
    name: "--ipfs-gateway",
    check: |network, url| {
        did_btcr2_client::ipfs_gateway_base_url(url)
            .map_err(|source| RunError::IpfsGateway { network, source })
    },
};

/// `<network>=<url>` entries of `flag` -> a map keyed by network name. A
/// malformed, unknown-network, duplicated or URL-less entry, or a URL the
/// flag's rule refuses (for `--esplora-url` the core's `esplora_base_url`, for
/// `--ipfs-gateway` the client's `ipfs_gateway_base_url`: not an absolute http
/// or https URI, or carrying a query string, a fragment or user information),
/// is a typed error naming the flag, so a typo cannot silently resolve against
/// the wrong backend. No refusal quotes the entry or the URL, which may carry
/// a credential. The stored URL is the normalized one.
fn parse_network_urls(
    flag: &NetworkUrlFlag,
    entries: Vec<String>,
) -> Result<HashMap<String, String>, RunError> {
    let name = flag.name;
    let mut urls = HashMap::new();
    for entry in entries {
        let Some((network, url)) = entry.split_once('=') else {
            return Err(RunError::EntryShape { flag: name });
        };
        let Some(network) = NETWORK_NAMES.into_iter().find(|known| *known == network) else {
            return Err(RunError::UnknownNetwork { flag: name });
        };
        if url.is_empty() {
            return Err(RunError::EmptyUrl {
                flag: name,
                network,
            });
        }
        let url = (flag.check)(network, url)?;
        if urls.insert(network.to_string(), url).is_some() {
            return Err(RunError::DuplicateNetwork {
                flag: name,
                network,
            });
        }
    }
    Ok(urls)
}

/// Top-level error: argument parsing, the bind failure and the workers
/// stopping funnel to stderr plus a nonzero exit; operator input never panics.
#[derive(Debug, Error)]
enum RunError {
    /// A refusal onlyargs reports: a flag with no value, a value its parser
    /// refuses, or an unrecognized argument, which it names.
    #[error("invalid command-line arguments")]
    Cli(#[from] CliError),

    /// The value of a URL flag is not UTF-8. It is refused unread and never
    /// echoed, since it may carry a credential.
    #[error("{flag} takes <network>=<url> in UTF-8; the value given is not, and it is not echoed")]
    NotUtf8 {
        /// The flag, as typed.
        flag: &'static str,
    },

    /// An unrecognized argument that looks like a URL: an entry glued to its
    /// flag with `=`, or a stray URL. Refused without echo, since it may
    /// carry a credential.
    #[error(
        "an unrecognized argument looks like a URL and is not echoed; pass a URL as the value after its flag, as in --esplora-url <network>=<url> or --ipfs-gateway <network>=<url>"
    )]
    UrlArgument,

    /// A `<network>=<url>` entry with no `=`. Not echoed: it may be a URL
    /// carrying a credential.
    #[error("{flag} expects <network>=<url>; the value given is not echoed")]
    EntryShape {
        /// The flag, as typed.
        flag: &'static str,
    },

    /// A `<network>=<url>` entry whose network is not one of
    /// [`NETWORK_NAMES`]. Not echoed: the text before the first `=` may be
    /// part of a URL carrying a credential.
    #[error(
        "{flag} names an unknown network; expected one of mainnet, signet, regtest, testnet, testnet4, mutinynet, custom; the value given is not echoed"
    )]
    UnknownNetwork {
        /// The flag, as typed.
        flag: &'static str,
    },

    /// A `<network>=<url>` entry with nothing after the `=`.
    #[error("{flag} gives an empty URL for `{network}`")]
    EmptyUrl {
        /// The flag, as typed.
        flag: &'static str,
        /// The entry's network.
        network: &'static str,
    },

    /// A network given twice for the same flag: which URL applies would be
    /// a guess.
    #[error("{flag} gives network `{network}` more than once")]
    DuplicateNetwork {
        /// The flag, as typed.
        flag: &'static str,
        /// The repeated network.
        network: &'static str,
    },

    /// An `--esplora-url` entry whose URL request URIs cannot be formed from.
    /// The reason is the source; neither quotes the URL.
    #[error("--esplora-url for network `{network}` is refused")]
    EsploraUrl {
        /// The entry's network.
        network: &'static str,
        /// Why the URL is refused.
        #[source]
        source: did_btcr2_client::EsploraUrlRefusal,
    },

    /// An `--ipfs-gateway` entry whose URL the client's gateway rule
    /// refuses. The reason is the source; neither quotes the URL.
    #[error("--ipfs-gateway for network `{network}` is refused")]
    IpfsGateway {
        /// The entry's network.
        network: &'static str,
        /// Why the URL is refused.
        #[source]
        source: did_btcr2_client::GatewayUrlError,
    },

    /// A configured IPFS gateway URL was refused when the resolver was built.
    /// The flag parse refuses the same URLs first, so the binary does not
    /// reach this; it is reported, not unwrapped.
    #[error("the IPFS gateways could not be configured")]
    Gateways(#[from] GatewayConfigError),

    /// The listener could not be bound. `tiny_http` reports the cause as a
    /// boxed `dyn Error`, which `onlyerror` cannot chain as a source, so the
    /// cause is rendered into the message.
    #[error("bind {addr}: {reason}")]
    Bind {
        /// The address that was requested.
        addr: String,
        /// Why the bind failed.
        reason: String,
    },

    /// Every request worker returned. The binary never asks them to stop, so
    /// this is a failure: the process exits nonzero so a supervisor restarts
    /// it.
    #[error("every worker stopped; the server is no longer answering")]
    WorkersStopped,
}

fn run() -> Result<(), RunError> {
    abort_on_unhandled_panic();
    let args = Args::parse(std::env::args_os().skip(1).collect())?;
    let resolver = ClientResolver::new(args.esplora_urls)
        .with_gateways(args.ipfs_gateways)?
        .with_request_budget(args.request_budget);
    let server = tiny_http::Server::http(&args.bind).map_err(|e| RunError::Bind {
        addr: args.bind.clone(),
        reason: e.to_string(),
    })?;
    eprintln!("listening on {}", server.server_addr());
    let workers = serve(
        Arc::new(server),
        args.threads,
        CachingResolver::new(resolver, CACHE_TTL, CACHE_CAPACITY),
    );
    Err(wait_for_workers(workers))
}

/// Join every worker and report that the server stopped. A worker only
/// returns when the listener fails, and `run` never unblocks it, so returning
/// at all is the failure.
fn wait_for_workers(workers: Vec<std::thread::JoinHandle<()>>) -> RunError {
    for worker in workers {
        if worker.join().is_err() {
            eprintln!("a worker panicked");
        }
    }
    RunError::WorkersStopped
}

/// What `main` prints for a failure: the error, then one `Caused by:` line
/// per source.
fn render(error: &RunError) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args_from_strings(strings: &[&str]) -> Vec<OsString> {
        strings.iter().map(OsString::from).collect()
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
    /// only check the variants they hold a sample for; this scan of the
    /// source checks every variant, sampled or not.
    #[test]
    fn every_error_variant_has_an_explicit_message() {
        let enums = [(include_str!("main.rs"), "RunError", 12)];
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

    /// Each binary error prints a one-line message of its own, never a doc
    /// comment. The `match` in `variant_name` forces an arm for a new variant,
    /// not a sample; the count below is raised by hand with each new sample,
    /// and `every_error_variant_has_an_explicit_message` catches a variant with
    /// no `#[error]` whether or not it has a sample here.
    #[test]
    fn run_error_messages_are_plain_lines() {
        fn variant_name(e: &RunError) -> &'static str {
            match e {
                RunError::Cli(_) => "Cli",
                RunError::NotUtf8 { .. } => "NotUtf8",
                RunError::UrlArgument => "UrlArgument",
                RunError::EntryShape { .. } => "EntryShape",
                RunError::UnknownNetwork { .. } => "UnknownNetwork",
                RunError::EmptyUrl { .. } => "EmptyUrl",
                RunError::DuplicateNetwork { .. } => "DuplicateNetwork",
                RunError::EsploraUrl { .. } => "EsploraUrl",
                RunError::IpfsGateway { .. } => "IpfsGateway",
                RunError::Gateways(_) => "Gateways",
                RunError::Bind { .. } => "Bind",
                RunError::WorkersStopped => "WorkersStopped",
            }
        }

        let samples = [
            (
                RunError::Cli(CliError::MissingValue("--bind".to_string())),
                "invalid command-line arguments",
            ),
            (
                RunError::NotUtf8 {
                    flag: "--esplora-url",
                },
                "--esplora-url takes <network>=<url> in UTF-8; the value given is not, and it is \
                 not echoed",
            ),
            (
                RunError::UrlArgument,
                "an unrecognized argument looks like a URL and is not echoed; pass a URL as the \
                 value after its flag, as in --esplora-url <network>=<url> or --ipfs-gateway \
                 <network>=<url>",
            ),
            (
                RunError::EntryShape {
                    flag: "--ipfs-gateway",
                },
                "--ipfs-gateway expects <network>=<url>; the value given is not echoed",
            ),
            (
                RunError::UnknownNetwork {
                    flag: "--esplora-url",
                },
                "--esplora-url names an unknown network; expected one of mainnet, signet, \
                 regtest, testnet, testnet4, mutinynet, custom; the value given is not echoed",
            ),
            (
                RunError::EmptyUrl {
                    flag: "--ipfs-gateway",
                    network: "regtest",
                },
                "--ipfs-gateway gives an empty URL for `regtest`",
            ),
            (
                RunError::DuplicateNetwork {
                    flag: "--esplora-url",
                    network: "signet",
                },
                "--esplora-url gives network `signet` more than once",
            ),
            (
                RunError::EsploraUrl {
                    network: "regtest",
                    source: did_btcr2_client::EsploraUrlRefusal::Query,
                },
                "--esplora-url for network `regtest` is refused",
            ),
            (
                RunError::IpfsGateway {
                    network: "signet",
                    source: did_btcr2_client::GatewayUrlError::UserInfo,
                },
                "--ipfs-gateway for network `signet` is refused",
            ),
            (
                RunError::Gateways(GatewayConfigError::InvalidUrl {
                    network: "regtest".to_string(),
                    source: did_btcr2_client::GatewayUrlError::Query,
                }),
                "the IPFS gateways could not be configured",
            ),
            (
                RunError::Bind {
                    addr: "127.0.0.1:1".to_string(),
                    reason: "in use".to_string(),
                },
                "bind 127.0.0.1:1: in use",
            ),
            (
                RunError::WorkersStopped,
                "every worker stopped; the server is no longer answering",
            ),
        ];
        let names: std::collections::BTreeSet<&str> =
            samples.iter().map(|(err, _)| variant_name(err)).collect();
        assert_eq!(names.len(), 12, "one sample per variant: {names:?}");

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
        }
    }

    /// Workers that return, normally or by a panic, mean the server stopped
    /// answering: waiting on them ends in the failure, never a success.
    #[test]
    fn stopped_workers_are_a_failure() {
        let returned = vec![std::thread::spawn(|| {}), std::thread::spawn(|| {})];
        assert!(matches!(
            wait_for_workers(returned),
            RunError::WorkersStopped
        ));
        let panicked = vec![std::thread::spawn(|| panic!("scripted worker panic"))];
        assert!(matches!(
            wait_for_workers(panicked),
            RunError::WorkersStopped
        ));
    }

    /// `--version` prints the package name and version; the literal name keeps the
    /// test meaningful if the constant stops being derived from the manifest.
    #[test]
    fn version_names_the_package() {
        assert_eq!(
            Args::VERSION,
            format!("did-btcr2-resolver-http v{}\n", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn defaults_are_loopback_8080_and_four_threads() {
        let parsed = Args::parse(args_from_strings(&[])).expect("no flags is valid");
        assert_eq!(parsed.bind, "127.0.0.1:8080");
        assert_eq!(parsed.threads, NonZeroUsize::new(4).expect("4"));
        assert_eq!(parsed.request_budget.get(), 1000);
        assert_eq!(
            parsed.request_budget,
            did_btcr2_client::DEFAULT_REQUEST_BUDGET
        );
        assert!(parsed.esplora_urls.is_empty());
        assert!(parsed.ipfs_gateways.is_empty());
    }

    #[test]
    fn flags_parse_into_bind_threads_and_overrides() {
        let parsed = Args::parse(args_from_strings(&[
            "--bind",
            "0.0.0.0:9000",
            "--threads",
            "8",
            "--request-budget",
            "25",
            "--esplora-url",
            "regtest=http://localhost:3000",
            "--esplora-url",
            "testnet4=http://h:1",
        ]))
        .expect("every flag is valid");
        assert_eq!(parsed.bind, "0.0.0.0:9000");
        assert_eq!(parsed.threads, NonZeroUsize::new(8).expect("8"));
        assert_eq!(parsed.request_budget, NonZeroUsize::new(25).expect("25"));
        assert_eq!(parsed.esplora_urls.len(), 2);
        assert_eq!(
            parsed.esplora_urls.get("regtest").map(String::as_str),
            Some("http://localhost:3000")
        );
        assert_eq!(
            parsed.esplora_urls.get("testnet4").map(String::as_str),
            Some("http://h:1")
        );
    }

    #[test]
    fn threads_zero_is_rejected_at_the_flag() {
        let error = Args::parse(args_from_strings(&["--threads", "0"]))
            .expect_err("zero workers would never answer");
        assert!(
            matches!(error, RunError::Cli(CliError::ParseIntError(ref flag, _, _)) if flag == "--threads"),
            "{error:?}"
        );
    }

    #[test]
    fn request_budget_zero_is_rejected_at_the_flag() {
        let error = Args::parse(args_from_strings(&["--request-budget", "0"]))
            .expect_err("a zero budget would fail every resolution");
        assert!(
            matches!(error, RunError::Cli(CliError::ParseIntError(ref flag, _, _)) if flag == "--request-budget"),
            "{error:?}"
        );
        let error = Args::parse(args_from_strings(&["--request-budget", "many"]))
            .expect_err("the budget is a number");
        assert!(
            matches!(error, RunError::Cli(CliError::ParseIntError(ref flag, _, _)) if flag == "--request-budget"),
            "{error:?}"
        );
    }

    /// What stderr shows for a refused command line, after checking that it
    /// does not read as onlyargs' "Missing required argument" and quotes none
    /// of `absent`.
    fn refusal(args: &[&str], absent: &[&str]) -> (RunError, String) {
        let error = Args::parse(args_from_strings(args)).expect_err("the entry is refused");
        let printed = render(&error);
        assert!(!printed.contains("Missing required"), "{printed}");
        for text in absent {
            assert!(!printed.contains(text), "{args:?} echoed {text}: {printed}");
        }
        (error, printed)
    }

    /// The flags that take `<network>=<url>` entries.
    const URL_FLAGS: [&str; 2] = ["--esplora-url", "--ipfs-gateway"];

    #[test]
    fn an_entry_without_equals_is_rejected_without_echo() {
        for flag in URL_FLAGS {
            let (error, printed) = refusal(
                &[flag, "https://u:p@no-equals"],
                &["u:p", "https://", "no-equals"],
            );
            assert!(
                matches!(error, RunError::EntryShape { flag: f } if f == flag),
                "{error:?}"
            );
            assert_eq!(
                printed,
                format!("Error: {flag} expects <network>=<url>; the value given is not echoed\n")
            );
        }
    }

    /// An unknown network is refused naming every known one, and quoting
    /// nothing of the entry: the text before its first `=` may be part of a
    /// URL with a credential.
    #[test]
    fn an_unknown_network_is_rejected_without_echo() {
        for flag in URL_FLAGS {
            for entry in [
                "bogus=https://h",
                "https://u:p@h/x?a=b",
                "user:pass@h/x?a=b",
            ] {
                let (error, printed) = refusal(
                    &[flag, entry],
                    &["bogus", "u:p", "user:pass", "a=b", "https://", "://h"],
                );
                assert!(
                    matches!(error, RunError::UnknownNetwork { flag: f } if f == flag),
                    "{error:?}"
                );
                assert!(
                    printed.starts_with(&format!("Error: {flag} names an unknown network; ")),
                    "{printed}"
                );
                for network in NETWORK_NAMES {
                    assert!(printed.contains(network), "{printed} names {network}");
                }
                assert_eq!(printed.lines().count(), 1, "{printed}");
            }
        }
    }

    #[test]
    fn a_duplicate_network_is_rejected() {
        for flag in URL_FLAGS {
            let (error, printed) = refusal(
                &[flag, "regtest=https://a", flag, "regtest=https://b"],
                &["https://a", "https://b"],
            );
            assert!(
                matches!(error, RunError::DuplicateNetwork { flag: f, network: "regtest" } if f == flag),
                "{error:?}"
            );
            assert_eq!(
                printed,
                format!("Error: {flag} gives network `regtest` more than once\n")
            );
        }
    }

    #[test]
    fn an_empty_url_is_rejected() {
        for flag in URL_FLAGS {
            let (error, printed) = refusal(&[flag, "regtest="], &[]);
            assert!(
                matches!(error, RunError::EmptyUrl { flag: f, network: "regtest" } if f == flag),
                "{error:?}"
            );
            assert_eq!(
                printed,
                format!("Error: {flag} gives an empty URL for `regtest`\n")
            );
        }
    }

    /// A URL request URIs cannot be formed from is refused at startup, never
    /// per request: stderr names the flag and the network, then the reason,
    /// and never the URL, which may carry a credential. A trailing slash is
    /// dropped.
    #[test]
    fn an_unusable_esplora_url_is_rejected_without_echo() {
        for (url, reason) in [
            (
                "ftp://esplora.example",
                "the Esplora URL must be an absolute http or https URL",
            ),
            (
                "ws://esplora.example/api",
                "the Esplora URL must be an absolute http or https URL",
            ),
            (
                "/api",
                "the Esplora URL must be an absolute http or https URL",
            ),
            (
                "http://esplora.example/api?k=v",
                "the Esplora URL carries a query string; pass the Esplora base URL alone",
            ),
            (
                "http://esplora.example/api#frag",
                "the Esplora URL carries a fragment; pass the Esplora base URL alone",
            ),
            (
                "http://u:p@esplora.example/api",
                "the Esplora URL carries a userinfo component; pass the Esplora base URL alone",
            ),
        ] {
            let entry = format!("regtest={url}");
            let (error, printed) = refusal(
                &["--esplora-url", &entry],
                &[
                    "esplora.example",
                    "u:p",
                    "k=v",
                    "#frag",
                    "ftp:",
                    "ws:",
                    "/api",
                ],
            );
            assert!(
                matches!(
                    error,
                    RunError::EsploraUrl {
                        network: "regtest",
                        ..
                    }
                ),
                "{url}: {error:?}"
            );
            assert_eq!(
                printed,
                format!(
                    "Error: --esplora-url for network `regtest` is refused\n  Caused by: {reason}\n"
                ),
                "{url}"
            );
        }
        let parsed = Args::parse(args_from_strings(&[
            "--esplora-url",
            "regtest=https://h/api/",
        ]))
        .expect("https is accepted");
        assert_eq!(
            parsed.esplora_urls.get("regtest").map(String::as_str),
            Some("https://h/api")
        );
    }

    #[test]
    fn unknown_flag_is_rejected() {
        let (error, printed) = refusal(&["--frobnicate"], &[]);
        assert!(
            matches!(error, RunError::Cli(CliError::Unknown(_))),
            "{error:?}"
        );
        assert_eq!(
            printed,
            "Error: invalid command-line arguments\n  Caused by: Unknown argument: \"--frobnicate\"\n"
        );
    }

    #[test]
    fn ipfs_gateway_parses_per_network() {
        let parsed = Args::parse(args_from_strings(&[
            "--ipfs-gateway",
            "regtest=http://127.0.0.1:8081/",
            "--ipfs-gateway",
            "signet=https://ipfs.example",
        ]))
        .expect("both entries are valid");
        let expected: HashMap<String, String> = [
            ("regtest".to_string(), "http://127.0.0.1:8081".to_string()),
            ("signet".to_string(), "https://ipfs.example".to_string()),
        ]
        .into();
        assert_eq!(parsed.ipfs_gateways, expected);
        assert!(parsed.esplora_urls.is_empty());
    }

    /// A URL the client's gateway rule refuses is refused at the flag: stderr
    /// names the flag and the network, then the rule's reason, and never the
    /// URL.
    #[test]
    fn an_unusable_ipfs_gateway_url_is_rejected_without_echo() {
        for (entry, reason) in [
            (
                "regtest=https://u:p@h",
                "the IPFS gateway URL carries a userinfo component; pass the gateway's base URL \
                 alone",
            ),
            (
                "regtest=https://h/?k=v",
                "the IPFS gateway URL carries a query string; pass the gateway's base URL alone",
            ),
            (
                "regtest=https://h/#f",
                "the IPFS gateway URL carries a fragment; pass the gateway's base URL alone",
            ),
            (
                "regtest=ftp://h",
                "the IPFS gateway URL must be an absolute http or https URL",
            ),
            (
                "regtest=https://h/ipfs/",
                "the IPFS gateway URL ends in /ipfs; pass the gateway's base URL, without the \
                 /ipfs path",
            ),
        ] {
            let (error, printed) = refusal(
                &["--ipfs-gateway", entry],
                &["u:p", "k=v", "#f", "ftp://", "://h"],
            );
            assert!(
                matches!(
                    error,
                    RunError::IpfsGateway {
                        network: "regtest",
                        ..
                    }
                ),
                "{entry}: {error:?}"
            );
            assert_eq!(
                printed,
                format!(
                    "Error: --ipfs-gateway for network `regtest` is refused\n  Caused by: {reason}\n"
                ),
                "{entry}"
            );
        }

        let error = Args::parse(args_from_strings(&["--ipfs-gateway"]))
            .expect_err("the flag needs a value");
        assert!(
            matches!(error, RunError::Cli(CliError::MissingValue(ref flag)) if flag == "--ipfs-gateway"),
            "{error:?}"
        );
    }

    /// A value that is not UTF-8 is refused unread for either URL flag:
    /// stderr names the flag and quotes no byte of the value. onlyargs' own
    /// string parser would quote it.
    #[cfg(unix)]
    #[test]
    fn a_url_flag_value_that_is_not_utf8_is_rejected_without_echo() {
        use std::os::unix::ffi::OsStringExt as _;
        for flag in URL_FLAGS {
            let args = vec![
                OsString::from(flag),
                OsString::from_vec(b"regtest=https://u:p@h/\xff".to_vec()),
            ];
            let error = Args::parse(args).expect_err("a value that is not UTF-8 is refused");
            assert!(
                matches!(error, RunError::NotUtf8 { flag: f } if f == flag),
                "{error:?}"
            );
            let printed = render(&error);
            assert_eq!(
                printed,
                format!(
                    "Error: {flag} takes <network>=<url> in UTF-8; the value given is not, and \
                     it is not echoed\n"
                )
            );
            assert!(!printed.contains("u:p"), "{printed}");
        }
    }

    /// An unrecognized argument that looks like a URL may carry a credential:
    /// it is refused without echo. Any other unrecognized argument is named.
    #[test]
    fn an_unrecognized_url_argument_is_rejected_without_echo() {
        for arg in [
            "--ipfs-gateway=regtest=https://u:p@h",
            "--esplora-url=regtest=https://u:p@h",
            "https://u:p@h",
        ] {
            let (error, printed) = refusal(&[arg], &["u:p", "@h"]);
            assert!(matches!(error, RunError::UrlArgument), "{arg}: {error:?}");
            assert_eq!(
                printed,
                "Error: an unrecognized argument looks like a URL and is not echoed; pass a URL \
                 as the value after its flag, as in --esplora-url <network>=<url> or \
                 --ipfs-gateway <network>=<url>\n",
                "{arg}"
            );
        }
        let error =
            Args::parse(args_from_strings(&["--bogus"])).expect_err("an unknown flag is an error");
        assert!(
            matches!(error, RunError::Cli(CliError::Unknown(ref arg)) if arg == "--bogus"),
            "{error:?}"
        );
    }

    #[test]
    fn help_text_documents_the_networks_and_the_custom_sharing() {
        assert!(HELP_TEXT.contains("--bind"));
        assert!(HELP_TEXT.contains("--esplora-url <network>=<url>"));
        assert!(HELP_TEXT.contains("--ipfs-gateway <network>=<url>"));
        assert!(HELP_TEXT.contains("Upstream requests (Esplora and IPFS gateway)"));
        assert!(HELP_TEXT.contains("8080"));
        assert!(HELP_TEXT.contains("also a local Kubo gateway's port"));
        assert!(HELP_TEXT.contains("A network with no entry has no CAS endpoint"));
        assert!(HELP_TEXT.contains("--threads"));
        assert!(HELP_TEXT.contains("--request-budget"));
        assert!(HELP_TEXT.contains("503 RESOURCE_LIMIT_EXCEEDED"));
        assert!(HELP_TEXT.contains("Health:   GET|HEAD /health -> 200"));
        assert!(HELP_TEXT.contains("Demo:     GET|HEAD /demo -> 200 text/html"));
        for network in NETWORK_NAMES {
            assert!(HELP_TEXT.contains(network), "help names {network}");
        }
        assert!(HELP_TEXT.contains("testnet4 and mutinynet have hosted defaults"));
        assert!(HELP_TEXT.contains("regtest and custom need an override or answer 501"));
        assert!(HELP_TEXT.contains("Every custom\n"));
        assert!(HELP_TEXT.contains("network shares the one `custom` override"));
        assert!(HELP_TEXT.contains("Cache:    successful results for 60 s"));
        assert!(HELP_TEXT.contains("noCache=false (the default) is accepted"));
        assert!(HELP_TEXT.contains("noCache=true answers 501 FEATURE_NOT_SUPPORTED"));
        assert!(HELP_TEXT.contains("POST /1.0/identifiers/{did} with a JSON body of options"));
        assert!(HELP_TEXT.contains(r#"e.g. {"sidecar": {...}, "versionId": "2"}"#));
        assert!(
            HELP_TEXT.contains(
                "versionId as a digit string, minConf as a JSON number or a digit string"
            )
        );
        assert!(HELP_TEXT.contains("body <= 1 MiB, Content-Type absent or JSON"));
        assert!(HELP_TEXT.contains("a POST is never served from or written to the cache"));
        assert!(HELP_TEXT.contains(
            "Log:      one JSON object per request on stderr: method, path, did, accept, status, latency_ms, cache, network, body_bytes, sidecar_updates\n"
        ));
    }
}
