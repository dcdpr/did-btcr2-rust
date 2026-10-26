//! `did-btcr2-resolver-http` — serve the W3C DID Resolution GET and POST bindings for
//! `did:btcr2` over plain HTTP. One process serves every network: the Esplora
//! endpoint is derived from each DID's own network, with `--esplora-url`
//! overrides for networks that have no hosted default (regtest, custom). Successful results are cached in memory for 60 s per DID and
//! option set, and every request is logged as one JSON object on stderr; TLS
//! belongs to a fronting proxy. `/health` (GET or HEAD) is a liveness route
//! for the supervisor, the proxy and uptime pollers: it answers without
//! touching Esplora. The process aborts on a panic outside a request handler
//! and exits nonzero if its workers stop, so a supervisor restarts it instead
//! of leaving a listener that answers nothing.

#![forbid(unsafe_code)]

use did_btcr2_resolver_http::{
    CACHE_CAPACITY, CACHE_TTL, CachingResolver, ClientResolver, abort_on_unhandled_panic, serve,
};
use error_iter::ErrorIter as _;
use onlyargs::{CliError, OnlyArgs, traits::*};
use onlyerror::Error;
use std::collections::HashMap;
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::process::ExitCode;
use std::sync::Arc;

/// The keys `--esplora-url` accepts: the `did_btcr2_client::network_name`
/// outputs, which is also how the resolver looks an override up.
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
    "  --bind <addr>                  Listen address (default 127.0.0.1:8080)\n",
    "  --esplora-url <network>=<url>  Esplora base URL for a network; repeatable.\n",
    "                                 Networks: mainnet, signet, regtest, testnet, testnet4, mutinynet, custom.\n",
    "                                 mainnet, signet, testnet, testnet4 and mutinynet have hosted defaults;\n",
    "                                 regtest and custom need an override or answer 501. Every custom\n",
    "                                 network shares the one `custom` override.\n",
    "  --threads <n>                  Request-handler threads (default 4; must be > 0)\n",
    "  --request-budget <n>           Upstream Esplora requests one resolution may make (default 1000;\n",
    "                                 must be > 0); past it the answer is 503 RESOURCE_LIMIT_EXCEEDED\n",
    "  -h, --help                     Show this help\n",
    "  -V, --version                  Show the version\n",
    "\n",
    "Endpoint: GET /1.0/identifiers/{did}[?versionId=|versionTime=|minConf=]\n",
    "          POST /1.0/identifiers/{did} with a JSON body of options, e.g. {\"sidecar\": {...}, \"versionId\": 2};\n",
    "          versionId/minConf as a JSON number or a digit string; body <= 1 MiB, Content-Type absent or JSON;\n",
    "          a POST is never served from or written to the cache\n",
    "Health:   GET|HEAD /health -> 200 {\"status\":\"ok\"} (liveness only; no Esplora probe)\n",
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
}

impl OnlyArgs for Args {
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

    fn parse(args: Vec<OsString>) -> Result<Self, CliError> {
        let mut args = args.into_iter();
        let mut bind: Option<String> = None;
        let mut threads: Option<NonZeroUsize> = None;
        let mut request_budget: Option<NonZeroUsize> = None;
        let mut raw_urls: Vec<String> = Vec::new();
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
                Some(p @ "--esplora-url") => raw_urls.push(args.next().parse_str(p)?),
                Some("--help") | Some("-h") => Self::help(),
                Some("--version") | Some("-V") => Self::version(),
                _ => return Err(CliError::Unknown(arg)),
            }
        }
        Ok(Self {
            bind: bind.unwrap_or_else(|| "127.0.0.1:8080".to_string()),
            threads: threads.unwrap_or(NonZeroUsize::new(4).expect("4 is non-zero")),
            request_budget: request_budget.unwrap_or(did_btcr2_client::DEFAULT_REQUEST_BUDGET),
            esplora_urls: parse_overrides(raw_urls)?,
        })
    }
}

/// `<network>=<url>` entries -> a map keyed by network name. A malformed,
/// unknown-network, duplicated or URL-less entry, or a URL the core's
/// `esplora_base_url` refuses (not an absolute http or https URI, or carrying
/// a query string, a fragment or user information), is a typed error naming
/// the flag, so a typo cannot silently resolve against the wrong backend. The
/// stored URL is the normalized one.
fn parse_overrides(entries: Vec<String>) -> Result<HashMap<String, String>, CliError> {
    let mut overrides = HashMap::new();
    for entry in entries {
        let Some((network, url)) = entry.split_once('=') else {
            return Err(CliError::MissingRequired(format!(
                "--esplora-url expects <network>=<url>, got `{entry}`"
            )));
        };
        if !NETWORK_NAMES.contains(&network) {
            return Err(CliError::MissingRequired(format!(
                "--esplora-url: unknown network `{network}`; expected one of {}",
                NETWORK_NAMES.join(", ")
            )));
        }
        if url.is_empty() {
            return Err(CliError::MissingRequired(format!(
                "--esplora-url: empty URL for `{network}`"
            )));
        }
        let url = did_btcr2::resolver::esplora_base_url(url)
            .map_err(|e| CliError::MissingRequired(format!("--esplora-url: {e}")))?;
        if overrides.insert(network.to_string(), url).is_some() {
            return Err(CliError::MissingRequired(format!(
                "--esplora-url: network `{network}` given more than once"
            )));
        }
    }
    Ok(overrides)
}

/// Top-level error: argument parsing, the bind failure and the workers
/// stopping funnel to stderr plus a nonzero exit; operator input never panics.
#[derive(Debug, Error)]
enum RunError {
    /// Argument parsing error.
    #[error("invalid command-line arguments")]
    Cli(#[from] CliError),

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
    let args: Args = onlyargs::parse()?;
    let server = tiny_http::Server::http(&args.bind).map_err(|e| RunError::Bind {
        addr: args.bind.clone(),
        reason: e.to_string(),
    })?;
    eprintln!("listening on {}", server.server_addr());
    let workers = serve(
        Arc::new(server),
        args.threads,
        CachingResolver::new(
            ClientResolver::new(args.esplora_urls).with_request_budget(args.request_budget),
            CACHE_TTL,
            CACHE_CAPACITY,
        ),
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

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            for source in error.sources().skip(1) {
                eprintln!("  Caused by: {source}");
            }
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
        let enums = [(include_str!("main.rs"), "RunError", 3)];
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
                RunError::Bind { .. } => "Bind",
                RunError::WorkersStopped => "WorkersStopped",
            }
        }

        let samples = [
            (
                RunError::Cli(CliError::MissingRequired("--bind".to_string())),
                "invalid command-line arguments",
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
        assert_eq!(names.len(), 3, "one sample per variant: {names:?}");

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
            <Args as OnlyArgs>::VERSION,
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
            matches!(error, CliError::ParseIntError(ref flag, _, _) if flag == "--threads"),
            "{error:?}"
        );
    }

    #[test]
    fn request_budget_zero_is_rejected_at_the_flag() {
        let error = Args::parse(args_from_strings(&["--request-budget", "0"]))
            .expect_err("a zero budget would fail every resolution");
        assert!(
            matches!(error, CliError::ParseIntError(ref flag, _, _) if flag == "--request-budget"),
            "{error:?}"
        );
        let error = Args::parse(args_from_strings(&["--request-budget", "many"]))
            .expect_err("the budget is a number");
        assert!(
            matches!(error, CliError::ParseIntError(ref flag, _, _) if flag == "--request-budget"),
            "{error:?}"
        );
    }

    #[test]
    fn esplora_url_without_equals_is_rejected() {
        let error = Args::parse(args_from_strings(&["--esplora-url", "http://no-equals"]))
            .expect_err("an entry without `=` names no network");
        assert!(
            matches!(error, CliError::MissingRequired(ref m)
                if m.contains("--esplora-url") && m.contains("<network>=<url>")),
            "{error:?}"
        );
    }

    #[test]
    fn esplora_url_unknown_network_is_rejected() {
        let error = Args::parse(args_from_strings(&["--esplora-url", "bogus=http://h"]))
            .expect_err("an unknown network name is a typo, not a new network");
        assert!(
            matches!(error, CliError::MissingRequired(ref m)
                if m.contains("bogus") && m.contains("mainnet")),
            "{error:?}"
        );
    }

    #[test]
    fn esplora_url_duplicate_network_is_rejected() {
        let error = Args::parse(args_from_strings(&[
            "--esplora-url",
            "regtest=http://a",
            "--esplora-url",
            "regtest=http://b",
        ]))
        .expect_err("a network named twice is ambiguous");
        assert!(
            matches!(error, CliError::MissingRequired(ref m)
                if m.contains("regtest") && m.contains("more than once")),
            "{error:?}"
        );
    }

    #[test]
    fn esplora_url_empty_url_is_rejected() {
        let error = Args::parse(args_from_strings(&["--esplora-url", "regtest="]))
            .expect_err("an empty URL configures nothing");
        assert!(
            matches!(error, CliError::MissingRequired(ref m) if m.contains("empty")),
            "{error:?}"
        );
    }

    /// A URL request URIs cannot be formed from is refused at startup, naming
    /// the flag and the URL, never per request; a trailing slash is dropped.
    #[test]
    fn esplora_url_with_a_non_http_scheme_is_rejected() {
        for url in [
            "ftp://h",
            "ws://h/api",
            "http://h/api?x=1",
            "http://h/api#x",
            "http://u:p@h/api",
            "/api",
        ] {
            let entry = format!("regtest={url}");
            let error = Args::parse(args_from_strings(&["--esplora-url", &entry]))
                .expect_err("an unusable URL is refused");
            assert!(
                matches!(error, CliError::MissingRequired(ref m)
                    if m.contains("--esplora-url") && m.contains(url)),
                "{url}: {error:?}"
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
        let error = Args::parse(args_from_strings(&["--frobnicate"]))
            .expect_err("an unknown flag is an error, not ignored");
        assert!(matches!(error, CliError::Unknown(_)), "{error:?}");
    }

    #[test]
    fn help_text_documents_the_networks_and_the_custom_sharing() {
        assert!(HELP_TEXT.contains("--bind"));
        assert!(HELP_TEXT.contains("--esplora-url <network>=<url>"));
        assert!(HELP_TEXT.contains("--threads"));
        assert!(HELP_TEXT.contains("--request-budget"));
        assert!(HELP_TEXT.contains("503 RESOURCE_LIMIT_EXCEEDED"));
        assert!(HELP_TEXT.contains("Health:   GET|HEAD /health -> 200"));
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
        assert!(HELP_TEXT.contains("versionId/minConf as a JSON number or a digit string"));
        assert!(HELP_TEXT.contains("body <= 1 MiB, Content-Type absent or JSON"));
        assert!(HELP_TEXT.contains("a POST is never served from or written to the cache"));
        assert!(HELP_TEXT.contains(
            "Log:      one JSON object per request on stderr: method, path, did, accept, status, latency_ms, cache, network, body_bytes, sidecar_updates\n"
        ));
    }
}
