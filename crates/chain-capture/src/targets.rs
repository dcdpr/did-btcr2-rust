//! Which vendor vectors this tool captures chain data for, and what each one
//! expects.
//!
//! Three things live here: the target set (with the derivation that produced
//! it, plus a test that re-derives it from the tree), the loader that reads a
//! set's DID, sidecar, expected resolve output and `signals.json` record from
//! its own files ([`load_in`], reached through the allow-list by [`load`]), and
//! the endpoint rule that maps a chain name onto an Esplora base URL.

use did_btcr2::identifier::{Did, Network};
use did_btcr2_client::resolve_base_url;
use onlyerror::Error;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

/// The sets this tool drives on-chain: fifty-two per network.
///
/// Derived, not chosen. A set is drivable when it ships `signals.json` (it
/// announces at least one Beacon Signal), whatever beacon types its genesis
/// document declares; whether its expected outcome is one the capture can
/// check is decided when the set is loaded ([`load_in`]). A set whose data is
/// served from CAS — a genesis document, an update or a CAS Announcement the
/// sidecar does not carry, including a signal aggregated in a CAS cohort — is
/// drivable too: the capture reads that content from the repository's CAS
/// fixture store, `fixtures/cas/<network>/`, the same bytes the replay reads
/// (see [`crate::capture::content_for_session`]). A set announcing through an
/// SMT Beacon carries its SMT Proofs in the sidecar's `smtProofs`, which the
/// capture's resolve reads like the rest of the sidecar.
///
/// Sets that expect an error are captured too. Their capture gate proves that
/// the recorded chain makes the resolve fail with a specification error, any
/// code but `INTERNAL_ERROR`, so replay exercises a failure against real
/// transactions rather than an absent chain. Whether it is the code and cause
/// the set names is the core crate's harness's judgement, on the replay that
/// follows the capture (see `check_outcome` in [`crate::capture`]).
///
/// Written out as an allow-list rather than re-derived at runtime because the
/// core crate's vector-classification machinery is test-only and unreachable from
/// here: a runtime re-derivation would be a SECOND independent implementation of
/// the same rules, able to drift in two directions instead of one. The derivation
/// instead lives in `drivable_set_matches_the_tree` below, which recomputes the
/// list from the vector files and fails if they disagree — the drift check
/// without the duplicate control flow.
///
/// Ordered by network (regtest, mutinynet, signet, testnet4), then by id.
pub const DRIVABLE_VECTORS: &[&str] = &[
    "regtest/k1/qgp040ju",
    "regtest/k1/qgp0enf0",
    "regtest/k1/qgp2ht79",
    "regtest/k1/qgp33y4v",
    "regtest/k1/qgp3e09g",
    "regtest/k1/qgp5fh0e",
    "regtest/k1/qgp5wcmx",
    "regtest/k1/qgp6fp4d",
    "regtest/k1/qgpejq0v",
    "regtest/k1/qgpepnx0",
    "regtest/k1/qgpf5yjw",
    "regtest/k1/qgpgm6kn",
    "regtest/k1/qgph7nre",
    "regtest/k1/qgphrh53",
    "regtest/k1/qgpl0zen",
    "regtest/k1/qgpmreat",
    "regtest/k1/qgpnkuln",
    "regtest/k1/qgpp9e44",
    "regtest/k1/qgpq3zd0",
    "regtest/k1/qgpq4wrg",
    "regtest/k1/qgpqx326",
    "regtest/k1/qgpseq0v",
    "regtest/k1/qgpw4847",
    "regtest/k1/qgpw65qy",
    "regtest/k1/qgpx06u2",
    "regtest/k1/qgpxl5uu",
    "regtest/k1/qgpz0cp4",
    "regtest/x1/q2tyuy6t",
    "regtest/x1/q2z78yxz",
    "regtest/x1/qf0zm452",
    "regtest/x1/qf9ruh87",
    "regtest/x1/qfaqdrxu",
    "regtest/x1/qfgeftze",
    "regtest/x1/qfgm2swr",
    "regtest/x1/qfmlfxut",
    "regtest/x1/qfqxmcf0",
    "regtest/x1/qfuuz6h4",
    "regtest/x1/qfwwah7z",
    "regtest/x1/qfzppzx5",
    "regtest/x1/qg4zny9h",
    "regtest/x1/qg5kgjm0",
    "regtest/x1/qg935lwg",
    "regtest/x1/qgncuznq",
    "regtest/x1/qgxluz9h",
    "regtest/x1/qt04c7dn",
    "regtest/x1/qtcszm9j",
    "regtest/x1/qtg5vcwk",
    "regtest/x1/qtk24dpv",
    "regtest/x1/qtrhj3w0",
    "regtest/x1/qttq27ml",
    "regtest/x1/qtxu0aj9",
    "regtest/x1/qty0lp74",
    "mutinynet/k1/q5p08ynf",
    "mutinynet/k1/q5p0w6a9",
    "mutinynet/k1/q5p4s0y9",
    "mutinynet/k1/q5p8svrz",
    "mutinynet/k1/q5p97uqz",
    "mutinynet/k1/q5p9uafd",
    "mutinynet/k1/q5p9zf8s",
    "mutinynet/k1/q5paaduz",
    "mutinynet/k1/q5pduhpu",
    "mutinynet/k1/q5pe44p3",
    "mutinynet/k1/q5petkk0",
    "mutinynet/k1/q5pfvsce",
    "mutinynet/k1/q5pggxe7",
    "mutinynet/k1/q5pj0t23",
    "mutinynet/k1/q5pkk6xt",
    "mutinynet/k1/q5pmrprx",
    "mutinynet/k1/q5ppjlgm",
    "mutinynet/k1/q5pqhkks",
    "mutinynet/k1/q5pqp5tn",
    "mutinynet/k1/q5pqss3y",
    "mutinynet/k1/q5pt9ln3",
    "mutinynet/k1/q5ptfnef",
    "mutinynet/k1/q5pueuxw",
    "mutinynet/k1/q5puvng8",
    "mutinynet/k1/q5py5sz0",
    "mutinynet/k1/q5pyz053",
    "mutinynet/k1/q5pzmjfx",
    "mutinynet/x1/q4as9ul0",
    "mutinynet/x1/q4d3qyze",
    "mutinynet/x1/q4nw2tdl",
    "mutinynet/x1/q4typvtp",
    "mutinynet/x1/q4u560pr",
    "mutinynet/x1/q4zfcvh0",
    "mutinynet/x1/q52dx36q",
    "mutinynet/x1/q53st3h5",
    "mutinynet/x1/q5cegwvp",
    "mutinynet/x1/q5k5xn0z",
    "mutinynet/x1/q5kssq8u",
    "mutinynet/x1/q5mp6cxq",
    "mutinynet/x1/q5pzvvxz",
    "mutinynet/x1/q5rp7phe",
    "mutinynet/x1/q5x8n94l",
    "mutinynet/x1/qh2etls9",
    "mutinynet/x1/qhem7zpy",
    "mutinynet/x1/qhfjzym7",
    "mutinynet/x1/qhwkcy3u",
    "mutinynet/x1/qhwufjvy",
    "mutinynet/x1/qhyt2nkm",
    "mutinynet/x1/qk58te4e",
    "mutinynet/x1/qk66z56a",
    "mutinynet/x1/qkj4a5xu",
    "mutinynet/x1/qklrxhg4",
    "signet/k1/qyp0nl7q",
    "signet/k1/qyp2ju95",
    "signet/k1/qyp3yvm3",
    "signet/k1/qyp527dr",
    "signet/k1/qyp5h7kz",
    "signet/k1/qyp7s8n5",
    "signet/k1/qypc0v9c",
    "signet/k1/qypcaw4m",
    "signet/k1/qypda5tj",
    "signet/k1/qypdef8c",
    "signet/k1/qypdscmf",
    "signet/k1/qype9x7f",
    "signet/k1/qyph2fjv",
    "signet/k1/qyphftn0",
    "signet/k1/qyphkqcy",
    "signet/k1/qyphxahc",
    "signet/k1/qypjcajt",
    "signet/k1/qypkdal6",
    "signet/k1/qyplj6cu",
    "signet/k1/qypljzfn",
    "signet/k1/qypp2qva",
    "signet/k1/qyprgq5l",
    "signet/k1/qypv877a",
    "signet/k1/qypws7tm",
    "signet/k1/qypxn45q",
    "signet/k1/qypxr0l9",
    "signet/k1/qypyl83s",
    "signet/x1/q82utypv",
    "signet/x1/q84gyrkg",
    "signet/x1/q8sxjrau",
    "signet/x1/q8wpt5qu",
    "signet/x1/q8y5x5f3",
    "signet/x1/q93l6dxt",
    "signet/x1/q98uadmd",
    "signet/x1/q99qwj9u",
    "signet/x1/q9j6lwt5",
    "signet/x1/q9nhcz2z",
    "signet/x1/q9pspvd9",
    "signet/x1/q9rxnv97",
    "signet/x1/q9wkxze8",
    "signet/x1/qx6ld2rx",
    "signet/x1/qxkut6n0",
    "signet/x1/qxqfmajn",
    "signet/x1/qxrwycar",
    "signet/x1/qxs3zu4m",
    "signet/x1/qxsfdgg9",
    "signet/x1/qxtpqesc",
    "signet/x1/qxunyl82",
    "signet/x1/qxvg5h46",
    "signet/x1/qy0glluz",
    "signet/x1/qyuvshka",
    "signet/x1/qyzmtprn",
    "testnet4/k1/qsp2x348",
    "testnet4/k1/qsp3k0pq",
    "testnet4/k1/qsp472vc",
    "testnet4/k1/qsp622hd",
    "testnet4/k1/qsp854zk",
    "testnet4/k1/qsp8g0tw",
    "testnet4/k1/qsp9820e",
    "testnet4/k1/qspaj3wh",
    "testnet4/k1/qspe8u25",
    "testnet4/k1/qspf02mv",
    "testnet4/k1/qspk7udk",
    "testnet4/k1/qspm6rmq",
    "testnet4/k1/qspmajv6",
    "testnet4/k1/qspmsf53",
    "testnet4/k1/qspn3pvr",
    "testnet4/k1/qspq6yml",
    "testnet4/k1/qspqm6j2",
    "testnet4/k1/qspqn994",
    "testnet4/k1/qspqqxgv",
    "testnet4/k1/qsprptnr",
    "testnet4/k1/qsps5avm",
    "testnet4/k1/qsptz2u9",
    "testnet4/k1/qspurjp5",
    "testnet4/k1/qspxna3u",
    "testnet4/k1/qspxpjr0",
    "testnet4/k1/qspz5wep",
    "testnet4/k1/qspzu0kw",
    "testnet4/x1/q359fq2n",
    "testnet4/x1/q37ws22m",
    "testnet4/x1/q3kwecw9",
    "testnet4/x1/q3wj7wpq",
    "testnet4/x1/q3zsv63l",
    "testnet4/x1/qj0ku5u9",
    "testnet4/x1/qj7t8rsc",
    "testnet4/x1/qjdupajy",
    "testnet4/x1/qjg3rvgl",
    "testnet4/x1/qjmhfkyx",
    "testnet4/x1/qjszxrzd",
    "testnet4/x1/qjw0t0e4",
    "testnet4/x1/qn7jezzt",
    "testnet4/x1/qnenf7q8",
    "testnet4/x1/qnwp673e",
    "testnet4/x1/qny5xjfv",
    "testnet4/x1/qs3ep4v7",
    "testnet4/x1/qs7clm0n",
    "testnet4/x1/qsjx2r7d",
    "testnet4/x1/qsk6l540",
    "testnet4/x1/qsp4ahzq",
    "testnet4/x1/qsryv830",
    "testnet4/x1/qsukh94m",
    "testnet4/x1/qsvhmpzp",
    "testnet4/x1/qsvpyve8",
];

/// The drivable sets expecting an error that withhold CAS content on purpose:
/// scenario n05 on each network, whose one Singleton signal names an update
/// that neither the sidecar nor CAS serves, so its resolve fails with
/// `MISSING_UPDATE_DATA`. The store leaves that update out, and the capture
/// does not require it ([`crate::capture::content_for_session`]); any other set
/// expecting an error must find every object it derives in the store.
///
/// Ordered like [`DRIVABLE_VECTORS`].
pub const WITHHELD_CAS_SETS: &[&str] = &[
    "regtest/x1/qfuuz6h4",
    "mutinynet/x1/qhwufjvy",
    "signet/x1/qyzmtprn",
    "testnet4/x1/qnwp673e",
];

/// Target-layer failures. Every message names the vector it is about, including
/// the network segment, so an operator reading a capture log knows which row
/// failed without cross-referencing.
#[derive(Debug, Error)]
pub enum TargetError {
    /// The id is not one this tool captures. Checked before any path is built,
    /// so an operator-supplied `--vector` is never a free-form path.
    #[error(
        "{vector}: not a vector this tool captures. The drivable set is: {drivable}. Capture is scoped to what the resolver can replay"
    )]
    NotDrivable {
        /// The rejected id, verbatim.
        vector: String,
        /// The drivable ids, comma-separated.
        drivable: String,
    },

    /// An id handed to [`load_in`] is not shaped like a set id. Checked before
    /// any path is built, so the id is never a free-form path under the root.
    #[error(
        "{vector}: is not a set id of the form `<network>/<k1|x1>/<id>` (lowercase letters and digits in the last segment); pass the id as it appears under the suite root"
    )]
    InvalidVectorId {
        /// The rejected id, verbatim.
        vector: String,
    },

    /// The set ships no `signals.json`.
    #[error(
        "{vector}: ships no signals.json, so it records no Beacon Signal for the capture to check the chain against — this tool captures only sets that carry one"
    )]
    NoSignals {
        /// The set that ships no `signals.json`.
        vector: String,
    },

    /// A fixture the vector must ship could not be read.
    #[error(
        "{vector}: could not read {path} — run `git submodule update --init --recursive` if the test-suite submodule is absent, or check whether the vector was renamed upstream"
    )]
    MissingFixture {
        /// The vector whose fixture is missing.
        vector: String,
        /// The path that was attempted.
        path: String,
        /// The underlying I/O failure.
        #[source]
        source: std::io::Error,
    },

    /// A fixture is present but is not valid JSON.
    #[error("{vector}: {path} is not valid JSON")]
    UnparseableFixture {
        /// The vector whose fixture is malformed.
        vector: String,
        /// The path that failed to parse.
        path: String,
        /// The underlying parse failure.
        #[source]
        source: serde_json::Error,
    },

    /// A fixture parses as JSON but does not carry a field this tool needs, or
    /// carries it in a shape that cannot be read.
    #[error("{vector}: {path} is unusable: {detail}")]
    MalformedFixture {
        /// The vector whose fixture is unusable.
        vector: String,
        /// The path that is unusable.
        path: String,
        /// What is wrong, and what was expected instead.
        detail: String,
    },

    /// A cohort entry names a beacon of the set's DID that no genesis copy
    /// declares. Such a beacon may be one an update adds, which the
    /// specification allows and the resolver scans, so the set is not known
    /// to be malformed: this tool reads a cohort beacon's type from the
    /// genesis document only, and cannot tell what the set needs from CAS.
    #[error(
        "{vector}: {path}: entry {index} is a cohort signal on beacon `{beacon_id}`, which no genesis document of the set declares — this tool reads a cohort beacon's type from the genesis document only (other.json or the sidecar) and does not classify a beacon an update adds, so it cannot derive what the set reads from CAS; the set itself may be valid"
    )]
    UnclassifiedBeacon {
        /// The set whose entry it is.
        vector: String,
        /// Its `signals.json`.
        path: String,
        /// The entry's index in `signals.json`.
        index: usize,
        /// The entry's `beaconId`.
        beacon_id: String,
    },

    /// The vector's `did` field is not a valid `did:btcr2` identifier.
    #[error("{vector}: `{did}` is not a valid did:btcr2 identifier")]
    Identifier {
        /// The vector carrying the bad identifier.
        vector: String,
        /// The identifier, verbatim.
        did: String,
        /// The underlying parse failure (`INVALID_DID`, or
        /// `METHOD_NOT_SUPPORTED` for another method).
        #[source]
        source: did_btcr2::error::Btcr2Error,
    },

    /// The set resolves past genesis, but its record announces no update that
    /// produced the resolved version, so the count it states cannot be derived.
    #[error(
        "{vector}: the set resolves to version {version_id}, but its signals.json records no announcement of update {update}, which produced that version — the confirmations cannot be derived from the record, so the set is refused; report it upstream"
    )]
    UnannouncedVersion {
        /// The set being loaded.
        vector: String,
        /// The resolved version.
        version_id: u64,
        /// The update step that produced it.
        update: u64,
    },

    /// The set states more confirmations than its own record gives.
    #[error(
        "{vector}: the set states {stated} confirmations, but its signals.json gives {derived} at its recordedTip {recorded_tip} (announcing block {height}) — a count at a tip can be no more than that, so the set is refused; report it upstream"
    )]
    ConfirmationsAboveRecord {
        /// The set being loaded.
        vector: String,
        /// The count `resolve/output.json` states.
        stated: u64,
        /// `recordedTip - height + 1`.
        derived: u64,
        /// The set's `recordedTip`.
        recorded_tip: u32,
        /// The block the resolved version was announced in.
        height: u32,
    },

    /// The set resolves to its genesis version but states a nonzero count.
    #[error(
        "{vector}: the set resolves to its genesis version and states {stated} confirmations, but a resolve that applies no update reports 0 — the set is refused; report it upstream"
    )]
    ConfirmationsAtGenesis {
        /// The set being loaded.
        vector: String,
        /// The count `resolve/output.json` states.
        stated: u64,
    },

    /// A network name this crate does not model.
    #[error(
        "unknown network `{0}`: expected mainnet, signet, regtest, mutinynet, testnet, testnet3 or testnet4"
    )]
    UnknownNetwork(String),

    /// No Esplora base URL could be resolved for a network.
    ///
    /// Carries the underlying rule's own error as its source, so the distinction
    /// between "recognized chain with no hosted endpoint" and "name the endpoint
    /// table does not know" survives to the operator.
    #[error(
        "{network}: no Esplora endpoint could be resolved — pass --esplora-url with the base URL of an endpoint serving this chain"
    )]
    Endpoint {
        /// The network that could not be resolved.
        network: String,
        /// The endpoint rule's own error.
        #[source]
        source: did_btcr2_client::Error,
    },

    /// The `--esplora-url` base URL [`endpoint`] would record carries
    /// something that must not be recorded.
    ///
    /// Names the FLAG and the part that is unusable, never the URL: the whole
    /// point is that the value may be a credential. Only [`endpoint`] returns
    /// it; the parse-time screens return a bare [`CredentialPart`], which
    /// `main.rs` names under the flag it screened.
    #[error(
        "--esplora-url carries {part}, and every capture and minting session records its base URL verbatim into a fixture this repository commits and into the state file beside it — so a credential in the endpoint would be published. Pass the base URL alone (scheme, host, port and path) and supply the credential another way, such as a local proxy that adds it"
    )]
    CredentialInEndpoint {
        /// Which part is unusable, as [`reject_credential_in_endpoint`]
        /// names it.
        part: CredentialPart,
    },
}

/// The part of a text value a credential screen refuses, named in the
/// refusal in place of the value.
///
/// The screens ([`reject_credential_in_value`], [`reject_credential_in_name`],
/// [`reject_credential_in_endpoint`]) return nothing else, so a caller that
/// maps their error onto its own refusal has no other case to let through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CredentialPart {
    /// An `@` inside the RFC 3986 authority.
    Userinfo,
    /// A `?`, which starts an RFC 3986 query.
    Query,
    /// An `@` outside an endpoint URL's authority.
    ///
    /// A password holding `/`, `?` or `#` ends the RFC 3986 authority before
    /// its `@` (RFC 3986 §3.2), so the URL has no userinfo component and its
    /// host is the user name, yet the password is in the text.
    AtAfterHost,
    /// An `@` in a name value (a network, a vector id, a scenario), which has
    /// no host, so [`CredentialPart::AtAfterHost`]'s wording would misname
    /// it.
    AtInName,
}

impl std::fmt::Display for CredentialPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Userinfo => "a userinfo component",
            Self::Query => "a query string",
            Self::AtAfterHost => "an `@` after the host",
            Self::AtInName => "an `@`",
        })
    }
}

/// Absolute path of the nested `test-suite/` submodule.
///
/// Derived from the crate manifest directory, which is fixed at compile time, so
/// this is stable regardless of the directory the tool is invoked from.
pub fn test_suite_root() -> PathBuf {
    PathBuf::from(format!("{}/../../test-suite", env!("CARGO_MANIFEST_DIR")))
}

/// The network directories a vector tree may hold.
pub(crate) const SUITE_NETWORK_DIRS: [&str; 4] = ["regtest", "mutinynet", "signet", "testnet4"];

/// True iff `root` holds at least one set directory: some network directory
/// with a `k1` or `x1` directory that has a subdirectory of its own.
///
/// Content-based on purpose. A probe on one named set would turn every
/// corpus-reading test into a silent skip the moment that set is renamed or
/// dropped; this one only answers "is a corpus checked out", so a present
/// corpus that lacks the set a test reads makes that test fail.
#[cfg(test)]
pub(crate) fn test_suite_present_in(root: &Path) -> bool {
    SUITE_NETWORK_DIRS.iter().any(|network| {
        ["k1", "x1"].iter().any(|kind| {
            std::fs::read_dir(root.join(network).join(kind)).is_ok_and(|entries| {
                entries
                    .filter_map(Result::ok)
                    .any(|entry| entry.path().is_dir())
            })
        })
    })
}

/// [`test_suite_present_in`] over the real submodule, printing the skip line
/// when it is absent. A non-recursive clone leaves the submodule empty; every
/// test that reads it calls this first and skips green in that case only.
#[cfg(test)]
pub(crate) fn test_suite_present() -> bool {
    if test_suite_present_in(&test_suite_root()) {
        return true;
    }
    eprintln!(
        "SKIP: test-suite submodule absent; \
         run `git submodule update --init --recursive` to enable"
    );
    false
}

/// Map a `test-suite/` network directory name onto a [`Network`].
///
/// Nothing is defaulted: an unrecognized name is a typed error naming the value,
/// because this is operator-facing tooling where a mistyped chain must stop the
/// run rather than quietly capture a different one.
pub fn network_from_dir(name: &str) -> Result<Network, TargetError> {
    match name {
        "mainnet" => Ok(Network::Mainnet),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        "mutinynet" => Ok(Network::Mutinynet),
        "testnet" | "testnet3" => Ok(Network::TestnetV3),
        "testnet4" => Ok(Network::TestnetV4),
        other => Err(TargetError::UnknownNetwork(other.to_string())),
    }
}

/// Require `id` to be a set id: exactly `{network}/{k1|x1}/{short}`, where
/// `network` is a name [`network_from_dir`] knows and `short` is non-empty
/// lowercase letters and digits.
///
/// A whitelist of the shape, not a blacklist of dangerous characters: nothing
/// that passes can be absolute, climb out of the root with `..`, or reach a
/// deeper directory than a set's own.
fn check_vector_id(id: &str) -> Result<(), TargetError> {
    let invalid = || TargetError::InvalidVectorId {
        vector: id.to_string(),
    };
    let segments: Vec<&str> = id.split('/').collect();
    let [network, kind, short] = segments[..] else {
        return Err(invalid());
    };
    network_from_dir(network).map_err(|_| invalid())?;
    if kind != "k1" && kind != "x1" {
        return Err(invalid());
    }
    if short.is_empty()
        || !short
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(invalid());
    }
    Ok(())
}

/// Resolve the Esplora base URL for a network, honouring an operator override.
///
/// A thin wrapper over the client's own endpoint rule so every chain this tool
/// runs against goes through ONE rule set: `mutinynet`, `signet` and `testnet4`
/// resolve their hosted endpoints, while `regtest` has none and requires
/// `--esplora-url`. There is deliberately no fallback — a fallback would
/// silently capture a different chain than the operator named. An override the
/// client refuses (not an absolute http or https URI, or carrying a fragment)
/// is [`TargetError::Endpoint`].
///
/// An override is first checked for anything that must not be recorded (see
/// [`reject_credential_in_endpoint`]), before the client's rule, whose refusal
/// would echo the URL, credential included.
pub fn endpoint(network: &str, override_url: Option<String>) -> Result<String, TargetError> {
    if let Some(url) = &override_url {
        reject_credential_in_endpoint(url)
            .map_err(|part| TargetError::CredentialInEndpoint { part })?;
    }
    resolve_base_url(Some(network), override_url).map_err(|source| TargetError::Endpoint {
        network: network.to_string(),
        source,
    })
}

/// The text after a value's leading scheme and its `://`, or the whole value
/// when it does not start with one.
///
/// Only a scheme as RFC 3986 §3.1 spells it is stripped: a letter, then
/// letters, digits, `+`, `-` and `.`. A `://` anywhere else, such as inside a
/// query string (`host/api?cb=https://x`) or after a credential
/// (`u:s3cret@host/api?r=a://b`), is not a scheme's, so the screens read the
/// whole value: the text before such a `://` holds the `@` or the `?`.
fn after_scheme(url: &str) -> &str {
    match url.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => rest,
        _ => url,
    }
}

/// Whether `text` is an RFC 3986 §3.1 scheme:
/// `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`. A scheme never holds an `@`
/// or a `?`.
fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Screen a text value the session report prints for a credential the way a
/// URL carries one: a userinfo component (an `@` inside the RFC 3986
/// authority) or a query string (a `?` after it). Since a scheme holds no
/// `?`, any `?` in the value is refused.
pub(crate) fn reject_credential_in_value(value: &str) -> Result<(), CredentialPart> {
    // Hand-parsed rather than through a URI type: only two components matter,
    // and the check must not depend on a parser accepting the whole URL — an
    // endpoint this rejected for being unparseable would be one an operator
    // could not diagnose from the message, which names no part of the value.
    let after_scheme = after_scheme(value);
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    if after_scheme[..authority_end].contains('@') {
        return Err(CredentialPart::Userinfo);
    }
    if after_scheme[authority_end..].contains('?') {
        return Err(CredentialPart::Query);
    }
    Ok(())
}

/// Refuse a name value the session report prints (a network, a vector id, a
/// scenario) that carries a credential.
///
/// The value screen ([`reject_credential_in_value`]) runs first, so a userinfo
/// component or a query string (any `?`) is named as such; then any `@`
/// anywhere in the value is refused ([`CredentialPart::AtInName`]). A name value has no
/// host, and none ever holds an `@`; the value screen's authority ends at the
/// first `/`, so `regtest/u:s3cret@host` would pass it.
pub(crate) fn reject_credential_in_name(value: &str) -> Result<(), CredentialPart> {
    reject_credential_in_value(value)?;
    if value.contains('@') {
        return Err(CredentialPart::AtInName);
    }
    Ok(())
}

/// Refuse a base URL that carries a credential.
///
/// `resolve_base_url` returns an operator's `--esplora-url` with only trailing
/// slashes trimmed, and both sessions RECORD that value: a capture
/// writes it into `endpoint` in a fixture this repository commits, and a minting
/// session writes it there and into the state file. The fixture field's own
/// documentation says no credential ever belongs in a committed fixture, and
/// nothing enforced it. An endpoint of the form `https://user:token@host/api` or
/// `https://host/api?apikey=…` would publish that credential into git.
///
/// Refused rather than quietly stripped, so an operator who passed a credential
/// learns it was in scope instead of watching the endpoint answer 401. Refused
/// here, before a single request goes out, rather than at the write: a capture
/// taken against an endpoint whose URL could not be recorded anyway is a session
/// spent for nothing.
///
/// No Esplora, bitcoind or gateway base URL needs an `@` anywhere, so any `@`
/// in the value is refused, not only one inside the authority: a password
/// holding `/`, `?` or `#` ends the authority before its `@`. The part is
/// named as RFC 3986 reads the URL ([`reject_credential_in_value`] first, then
/// [`CredentialPart::AtAfterHost`]).
pub(crate) fn reject_credential_in_endpoint(url: &str) -> Result<(), CredentialPart> {
    reject_credential_in_value(url)?;
    if url.contains('@') {
        return Err(CredentialPart::AtAfterHost);
    }
    Ok(())
}

/// One vector's capture target: what to resolve, what to resolve it with, and
/// what the result must be.
#[derive(Debug, Clone)]
pub struct VectorTarget {
    /// The vector id, e.g. `regtest/k1/qgph7nre`.
    pub id: String,
    /// The leading path segment, e.g. `regtest`.
    pub network_dir: String,
    /// The chain that segment names.
    pub network: Network,
    /// The DID the vector resolves.
    pub did: Did,
    /// `resolve/input.json`'s `resolutionOptions.sidecar`, verbatim.
    pub sidecar: Value,
    /// What `resolve/output.json` says the resolve produces.
    pub expected: ExpectedOutcome,
    /// The set's `signals.json`. Every target carries one: [`load_in`], the
    /// one loader, refuses a set without it, because that record is what the
    /// capture gate compares the chain with and what pins the capture's tip.
    pub signals: CaptureSignals,
}

/// What a set's `resolve/output.json` says resolving its DID produces.
#[derive(Debug, Clone, PartialEq)]
pub enum ExpectedOutcome {
    /// The resolve succeeds with this document and metadata.
    Resolved {
        /// `didDocument`.
        document: Value,
        /// `didDocumentMetadata.versionId`, a decimal string on the wire (see
        /// [`version_id`]).
        version_id: u64,
        /// `didDocumentMetadata.deactivated`.
        deactivated: bool,
        /// `didDocumentMetadata.confirmations`, `None` when the set states none.
        confirmations: Option<u64>,
    },
    /// The resolve fails; `didResolutionMetadata.error` names the code.
    Error {
        /// The error code the set records, verbatim.
        code: String,
    },
}

impl ExpectedOutcome {
    /// The confirmations the set states, `None` for a set that states none or
    /// expects an error.
    pub fn confirmations(&self) -> Option<u64> {
        match self {
            Self::Resolved { confirmations, .. } => *confirmations,
            Self::Error { .. } => None,
        }
    }
}

/// One entry of a set's `signals.json`: a Beacon Signal the set records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalRecord {
    /// The 1-based update step the signal announces, `None` for a cohort
    /// member whose share of an aggregated signal carries no update of its own.
    pub update: Option<u64>,
    /// A later announcement of an update an earlier entry already announced.
    pub duplicate: bool,
    /// The beacon address the signal belongs to.
    pub address: String,
    /// The signalling transaction, lowercase hex.
    pub txid: String,
    /// The height of the block confirming it.
    pub block_height: u32,
    /// The hash of that block, lowercase hex.
    pub block_hash: String,
    /// The 32 bytes the transaction's last output pushes.
    pub signal_bytes: [u8; 32],
    /// The chain tip the set's expected outputs were recorded against.
    pub recorded_tip: u32,
    /// The cohort's `id`, when the signal is aggregated.
    pub cohort: Option<String>,
}

/// A set's `signals.json`: the upstream record of every Beacon Signal of the
/// set, and the tip its expected outputs were recorded against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureSignals {
    /// The `recordedTip` every entry agrees on.
    pub recorded_tip: u32,
    /// The entries, in file order.
    pub entries: Vec<SignalRecord>,
}

impl CaptureSignals {
    /// The block a resolve that ends at `version_id` counts its
    /// `confirmations` from: the height of the entry announcing the update
    /// that produced that version (update step `version_id - 1`), the earliest
    /// one when the update was announced again. `None` for version 1, which
    /// no update produced, and when no entry announces that update.
    pub fn announcing_height(&self, version_id: u64) -> Option<u32> {
        let update = version_id.checked_sub(1).filter(|&update| update > 0)?;
        self.entries
            .iter()
            .filter(|entry| entry.update == Some(update))
            .map(|entry| entry.block_height)
            .min()
    }

    /// The `confirmations` a resolve that ends at `version_id` reports at
    /// `recordedTip`, checked against the count the set states.
    ///
    /// `0` at genesis, where no update was applied. Past genesis,
    /// `recordedTip - height + 1` for the block [`Self::announcing_height`]
    /// names. The set's stated count is a lower bound on that and may not
    /// exceed it.
    ///
    /// Depends on the set's own files alone, so the loader runs it before any
    /// request goes out, and a set inconsistent with its record is refused as
    /// such rather than surfacing, after a resolve, as a resolver mismatch.
    ///
    /// TWIN: the core crate's conformance harness derives the same count from
    /// its own reading of the file, in `derived_confirmations`
    /// (`tests/vectors/chain_fixtures.rs`). Neither crate can call the
    /// other's, so the rule lives twice; a change to one (the genesis value, the
    /// anchor entry, the arithmetic) must be made to both. Both also refuse a stated count above
    /// the derived one, and a nonzero stated count at genesis, as a set
    /// defect: this function here, the harness in `replayed_confirmations`
    /// before its lower bound.
    pub fn derived_confirmations(
        &self,
        vector: &str,
        version_id: u64,
        stated: Option<u64>,
    ) -> Result<u64, TargetError> {
        if version_id <= 1 {
            return match stated {
                Some(stated) if stated > 0 => Err(TargetError::ConfirmationsAtGenesis {
                    vector: vector.to_string(),
                    stated,
                }),
                _ => Ok(0),
            };
        }
        let height =
            self.announcing_height(version_id)
                .ok_or_else(|| TargetError::UnannouncedVersion {
                    vector: vector.to_string(),
                    version_id,
                    update: version_id - 1,
                })?;
        let below_tip =
            self.recorded_tip
                .checked_sub(height)
                .ok_or_else(|| TargetError::MalformedFixture {
                    vector: vector.to_string(),
                    path: "signals.json".to_string(),
                    detail: format!(
                        "update {} is announced in block {height}, above the recordedTip {}",
                        version_id - 1,
                        self.recorded_tip
                    ),
                })?;
        let derived = u64::from(below_tip) + 1;
        match stated {
            Some(stated) if stated > derived => Err(TargetError::ConfirmationsAboveRecord {
                vector: vector.to_string(),
                stated,
                derived,
                recorded_tip: self.recorded_tip,
                height,
            }),
            _ => Ok(derived),
        }
    }
}

/// The wire shape of one `signals.json` entry, before its rules are checked.
///
/// Only the members this tool reads; members upstream adds later are ignored
/// rather than rejected, because the file is extended additively.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSignalEntry {
    #[serde(default)]
    update: Option<u64>,
    #[serde(default)]
    duplicate: bool,
    address: String,
    txid: String,
    block_height: u32,
    block_hash: String,
    signal_bytes: String,
    recorded_tip: u32,
    #[serde(default)]
    cohort: Option<RawCohort>,
}

/// The part of a `cohort` member this tool reads.
#[derive(serde::Deserialize)]
struct RawCohort {
    id: String,
}

/// Load one allow-listed set's capture target from the test-suite tree.
///
/// The id is matched against the allow-list BEFORE any path is built, so an
/// operator-supplied id is never joined onto the fixture root as a free-form
/// path. The set is then read by [`load_in`], the one loader every capture goes
/// through.
pub fn load(id: &str) -> Result<VectorTarget, TargetError> {
    load_from(&test_suite_root(), id)
}

/// [`load`] against an explicit root, so the allow-list prologue and the
/// missing-fixture paths are testable without mutating the repository's tree.
fn load_from(root: &Path, id: &str) -> Result<VectorTarget, TargetError> {
    if !DRIVABLE_VECTORS.contains(&id) {
        return Err(TargetError::NotDrivable {
            vector: id.to_string(),
            drivable: DRIVABLE_VECTORS.join(", "),
        });
    }
    load_in(root, id)
}

/// Load one set from an explicit suite root.
///
/// The single loader: [`load`] reaches it after its allow-list check, and an
/// explicit `--test-suite-root` reaches it directly, for sets the allow-list
/// does not name. Either way the id is shape-checked ([`check_vector_id`])
/// before any path is built, and only a set that ships `signals.json` is
/// accepted, because that record is what the capture gate compares the chain
/// with.
///
/// Refusals, in order: a malformed id; no `signals.json`; a `signals.json` that
/// breaks its shape rules; a `resolve/input.json` or `resolve/output.json` that
/// cannot be read as JSON; a main input with no DID string, a DID that does not
/// parse, a refused option or a sidecar that is not an object; an expected
/// outcome that is malformed or that the signals record cannot support. The
/// beacon types the genesis document declares are not checked. A set whose
/// signals are aggregated in a cohort is accepted: for a CAS Beacon its CAS
/// Announcement and the update it names are read from the CAS fixture store
/// when the set is captured; for an SMT Beacon the capture's resolve reads the
/// sidecar's `smtProofs`.
///
/// A set may carry no sidecar (read as `{}`, as the core crate's replay reads
/// it), a sidecar without `updates`, and an expected error rather than a
/// resolved document: the sets that expect `MISSING_UPDATE_DATA` withhold their
/// update on purpose. A main input carrying `versionId`, `versionTime` or
/// `minConf` is refused, and so is a positive set whose stated outcome its own
/// record cannot support ([`CaptureSignals::derived_confirmations`]).
pub fn load_in(suite_root: &Path, id: &str) -> Result<VectorTarget, TargetError> {
    check_vector_id(id)?;
    let network_dir = id
        .split('/')
        .next()
        .expect("`check_vector_id` accepted exactly three segments")
        .to_string();
    let network = network_from_dir(&network_dir)?;
    let set_dir = suite_root.join(id);

    let signals_path = set_dir.join("signals.json");
    if !signals_path.is_file() {
        return Err(TargetError::NoSignals {
            vector: id.to_string(),
        });
    }
    let signals = parse_signals(id, &signals_path, &read_json(id, &signals_path)?)?;

    let input_path = set_dir.join("resolve/input.json");
    let output_path = set_dir.join("resolve/output.json");
    let input = read_json(id, &input_path)?;
    let output = read_json(id, &output_path)?;

    let did_str = input["did"].as_str().ok_or_else(|| {
        malformed(
            id,
            &input_path,
            "no `did` string at the top level; a resolve vector must name the DID it resolves",
        )
    })?;
    let did = Did::from_str(did_str).map_err(|source| TargetError::Identifier {
        vector: id.to_string(),
        did: did_str.to_string(),
        source,
    })?;

    refuse_target_options(id, &input_path, &input)?;

    // A set whose update is delivered some other way, or withheld on purpose,
    // carries no sidecar or one without `updates`; the gate for these sets is
    // the signals record, not the sidecar, so an empty sidecar is not vacuous.
    let sidecar = match &input["resolutionOptions"]["sidecar"] {
        Value::Null => Value::Object(serde_json::Map::new()),
        object @ Value::Object(_) => object.clone(),
        other => {
            return Err(malformed(
                id,
                &input_path,
                &format!("`resolutionOptions.sidecar` is `{other}`, expected an object"),
            ));
        }
    };

    let expected = match &output["didResolutionMetadata"]["error"] {
        Value::Null => resolved_outcome(id, &output_path, &output)?,
        Value::String(code) => ExpectedOutcome::Error { code: code.clone() },
        other => {
            return Err(malformed(
                id,
                &output_path,
                &format!("`didResolutionMetadata.error` is `{other}`, expected an error code"),
            ));
        }
    };

    // A set whose stated outcome is inconsistent with its own record is
    // refused here, before any request, rather than after a resolve where it
    // would read as a resolver mismatch.
    if let ExpectedOutcome::Resolved {
        version_id,
        confirmations,
        ..
    } = &expected
    {
        signals.derived_confirmations(id, *version_id, *confirmations)?;
    }

    Ok(VectorTarget {
        id: id.to_string(),
        network_dir,
        network,
        did,
        sidecar,
        expected,
        signals,
    })
}

/// Read a positive `resolve/output.json`: its document, versionId, deactivated
/// flag and confirmations.
fn resolved_outcome(
    vector: &str,
    path: &Path,
    output: &Value,
) -> Result<ExpectedOutcome, TargetError> {
    let document = output["didDocument"].clone();
    if !document.is_object() {
        return Err(malformed(
            vector,
            path,
            "no `didDocument` object; a resolve vector must state the document it expects",
        ));
    }

    let metadata = &output["didDocumentMetadata"];
    let version_id = version_id(vector, path, &metadata["versionId"])?;
    let deactivated = metadata["deactivated"]
        .as_bool()
        .ok_or_else(|| malformed(vector, path, "no `didDocumentMetadata.deactivated` boolean"))?;
    let confirmations = confirmations(vector, path, &metadata["confirmations"])?;
    Ok(ExpectedOutcome::Resolved {
        document,
        version_id,
        deactivated,
        confirmations,
    })
}

/// True for 64 lowercase hex characters: a txid, a block hash, 32 signal bytes.
fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse and check a set's `signals.json`.
///
/// A second reader of the file the core crate's test harness parses — by
/// necessity, since that parser is test-only and unreachable from here — so the
/// two apply the same rules and both follow the upstream shape; unknown members
/// are ignored, not rejected. The rules:
///
/// - the file is a bare array of at least one entry, all agreeing on
///   `recordedTip`, none with a `blockHeight` above it;
/// - `txid`, `blockHash` and `signalBytes` are 64 lowercase hex, and no two
///   entries share a `txid` (the gate would otherwise report the second as a
///   signal not on chain, pointing at the chain instead of the file);
/// - `update` is optional, but an entry without it must carry `cohort`, and
///   `duplicate` on an entry without `update` is malformed;
/// - an entry carrying a cohort is read like any other, and may name no
///   update: its signal bytes are the cohort's CAS Announcement hash for a CAS
///   Beacon and the root of the cohort's tree for an SMT Beacon
///   (did-btcr2/src/operations/resolve.md:177-181), and the gate compares them
///   with the chain the same way;
/// - duplicates are keyed on `update`, never on `signalBytes`: an entry repeating
///   an earlier entry's `update` needs `duplicate: true`, the same
///   `signalBytes` and a strictly higher `blockHeight`, and `duplicate: true` on
///   a first announcement is malformed.
fn parse_signals(vector: &str, path: &Path, raw: &Value) -> Result<CaptureSignals, TargetError> {
    let bad = |detail: String| malformed(vector, path, &detail);

    let array = raw.as_array().ok_or_else(|| {
        bad("signals.json must be a bare array of signal entries, not an object or a scalar".into())
    })?;
    if array.is_empty() {
        return Err(bad(
            "signals.json holds no entry, so it records no recordedTip — a set with no Beacon \
             Signal ships no signals.json"
                .into(),
        ));
    }

    let mut entries = Vec::with_capacity(array.len());
    let mut first_txid: BTreeMap<String, usize> = BTreeMap::new();
    for (index, raw_entry) in array.iter().enumerate() {
        let entry: RawSignalEntry = serde_json::from_value(raw_entry.clone())
            .map_err(|e| bad(format!("entry {index} is not a signal entry ({e})")))?;
        for (member, value) in [
            ("txid", &entry.txid),
            ("blockHash", &entry.block_hash),
            ("signalBytes", &entry.signal_bytes),
        ] {
            if !is_hex64(value) {
                return Err(bad(format!(
                    "entry {index} {member} must be 64 lowercase hex characters, got {value:?}"
                )));
            }
        }
        if let Some(first) = first_txid.insert(entry.txid.clone(), index) {
            return Err(bad(format!(
                "entries {first} and {index} both record transaction {} — one transaction \
                 carries one Beacon Signal, so it has one entry; a repeated announcement is a \
                 later transaction",
                entry.txid
            )));
        }
        if entry.update.is_none() {
            if entry.cohort.is_none() {
                return Err(bad(format!(
                    "entry {index} carries neither `update` nor `cohort` — an entry announcing \
                     no update step of this set must name the cohort it shares a signal with"
                )));
            }
            if entry.duplicate {
                return Err(bad(format!(
                    "entry {index} sets `duplicate` but carries no `update` — only a repeated \
                     announcement of an update step can be a duplicate"
                )));
            }
        }
        let mut signal_bytes = [0u8; 32];
        hex::decode_to_slice(&entry.signal_bytes, &mut signal_bytes)
            .expect("64 lowercase hex characters decode to 32 bytes");
        entries.push(SignalRecord {
            update: entry.update,
            duplicate: entry.duplicate,
            address: entry.address,
            txid: entry.txid,
            block_height: entry.block_height,
            block_hash: entry.block_hash,
            signal_bytes,
            recorded_tip: entry.recorded_tip,
            cohort: entry.cohort.map(|c| c.id),
        });
    }

    let recorded_tip = entries[0].recorded_tip;
    if let Some((index, entry)) = entries
        .iter()
        .enumerate()
        .find(|(_, e)| e.recorded_tip != recorded_tip)
    {
        return Err(bad(format!(
            "entry {index} records recordedTip {} but entry 0 records {recorded_tip} — every \
             entry of one file is recorded against the same tip",
            entry.recorded_tip
        )));
    }
    if let Some((index, entry)) = entries
        .iter()
        .enumerate()
        .find(|(_, e)| e.block_height > recorded_tip)
    {
        return Err(bad(format!(
            "entry {index} records blockHeight {} above the recordedTip {recorded_tip} — a \
             signal the set records was confirmed at or below the tip it was recorded against",
            entry.block_height
        )));
    }

    let mut first_announcement: BTreeMap<u64, usize> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let Some(update) = entry.update else {
            continue;
        };
        match first_announcement.get(&update) {
            None => {
                if entry.duplicate {
                    return Err(bad(format!(
                        "entry {index} sets `duplicate` on the first announcement of update \
                         {update}"
                    )));
                }
                first_announcement.insert(update, index);
            }
            Some(&first) => {
                let original = &entries[first];
                if !entry.duplicate {
                    return Err(bad(format!(
                        "entry {index} announces update {update} again (entry {first} announced \
                         it first) without `duplicate: true`"
                    )));
                }
                if entry.signal_bytes != original.signal_bytes {
                    return Err(bad(format!(
                        "entry {index} is a duplicate of entry {first} but pushes signalBytes \
                         {} instead of {}",
                        hex::encode(entry.signal_bytes),
                        hex::encode(original.signal_bytes)
                    )));
                }
                if entry.block_height <= original.block_height {
                    return Err(bad(format!(
                        "entry {index} is a duplicate of entry {first} at blockHeight {}, not \
                         above the first announcement's {}",
                        entry.block_height, original.block_height
                    )));
                }
            }
        }
    }

    Ok(CaptureSignals {
        recorded_tip,
        entries,
    })
}

/// Every drivable target filed under `network_dir`, in [`DRIVABLE_VECTORS`]
/// order.
pub fn load_all(network_dir: &str) -> Result<Vec<VectorTarget>, TargetError> {
    DRIVABLE_VECTORS
        .iter()
        .filter(|id| id.split('/').next() == Some(network_dir))
        .map(|id| load(id))
        .collect()
}

/// Read a vector fixture as JSON, distinguishing "not there" from "there and
/// unusable".
///
/// A parsed value keeps only the last of repeated member names, and the
/// update and sidecar parsers this tool calls see only the parsed value, so
/// the text is checked here: a repeat is a malformed fixture naming its
/// RFC 6901 pointer (RFC 8785 §3.1 refuses repeated names). Text that is not
/// JSON falls through to the parse, which reports it as unparseable.
pub(crate) fn read_json(vector: &str, path: &Path) -> Result<Value, TargetError> {
    let raw = std::fs::read_to_string(path).map_err(|source| TargetError::MissingFixture {
        vector: vector.to_string(),
        path: path.display().to_string(),
        source,
    })?;
    if let Err(did_btcr2::json::MemberNameError::Duplicate { pointer }) =
        did_btcr2::json::check_member_names(raw.as_bytes())
    {
        return Err(malformed(
            vector,
            path,
            &format!("repeats the member name at `{pointer}`; RFC 8785 refuses repeated names"),
        ));
    }
    serde_json::from_str(&raw).map_err(|source| TargetError::UnparseableFixture {
        vector: vector.to_string(),
        path: path.display().to_string(),
        source,
    })
}

/// A [`TargetError::MalformedFixture`] naming the vector, the file and the fault.
pub(crate) fn malformed(vector: &str, path: &Path, detail: &str) -> TargetError {
    TargetError::MalformedFixture {
        vector: vector.to_string(),
        path: path.display().to_string(),
        detail: detail.to_string(),
    }
}

/// The resolution options a main resolve input may not carry here: a target
/// condition and a confirmation depth.
const TARGET_OPTIONS: [&str; 3] = ["versionId", "versionTime", "minConf"];

/// Refuse a main resolve input that asks for a target condition or a
/// confirmation depth, because this tool cannot yet capture such a resolve.
///
/// Capture resolves the main pair with its sidecar and the pinned tip and
/// nothing else ([`crate::capture::resolution_options_for`]). The core crate's
/// replay honours `versionId`, `versionTime` and `minConf` wherever an input
/// carries them, so a main input carrying one would have capture validate a
/// different resolve from the one replay runs, and the refuse-to-write gate
/// could refuse a valid set or bless a recording of another walk. This is a
/// limitation of the capture, not a defect in the set: capturing it needs
/// this tool extended to resolve with the input's options.
fn refuse_target_options(vector: &str, path: &Path, input: &Value) -> Result<(), TargetError> {
    match TARGET_OPTIONS
        .into_iter()
        .find(|option| !input["resolutionOptions"][*option].is_null())
    {
        None => Ok(()),
        Some(option) => Err(malformed(
            vector,
            path,
            &format!(
                "the main resolve input sets `resolutionOptions.{option}`; this tool does not \
                 yet capture a main resolve with a target option — it resolves the main pair \
                 with only its sidecar and the recorded tip, so a capture would validate a \
                 different resolve from the one the suite replays. Capturing such a set needs \
                 this tool extended to resolve with the input's options."
            ),
        )),
    }
}

/// Read `didDocumentMetadata.versionId`, which DID Resolution defines as a
/// string. This tool reads it as an ASCII-decimal string and nothing else: a
/// JSON number is a malformed fixture, not an encoding to tolerate, because a
/// fixture that disagrees with the wire shape is a defect to fix upstream.
fn version_id(vector: &str, path: &Path, value: &Value) -> Result<u64, TargetError> {
    match value {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse::<u64>().map_err(|e| {
                malformed(
                    vector,
                    path,
                    &format!("`didDocumentMetadata.versionId` is `{s}`, out of range ({e})"),
                )
            })
        }
        Value::String(s) => Err(malformed(
            vector,
            path,
            &format!("`didDocumentMetadata.versionId` is `{s}`, not a decimal string"),
        )),
        Value::Number(n) => Err(malformed(
            vector,
            path,
            &format!("versionId must be a string, found a number (`{n}`)"),
        )),
        other => Err(malformed(
            vector,
            path,
            &format!("`didDocumentMetadata.versionId` is `{other}`, expected a string"),
        )),
    }
}

/// Read a `confirmations` value: absent or null means the vector states none.
///
/// A present-but-unreadable value is an error rather than a silent `None`, which
/// would turn a malformed expectation into a skipped check.
fn confirmations(vector: &str, path: &Path, value: &Value) -> Result<Option<u64>, TargetError> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => n.as_u64().map(Some).ok_or_else(|| {
            malformed(
                vector,
                path,
                &format!(
                    "`didDocumentMetadata.confirmations` is `{n}`, not a non-negative integer"
                ),
            )
        }),
        other => Err(malformed(
            vector,
            path,
            &format!("`didDocumentMetadata.confirmations` is `{other}`, expected a number or null"),
        )),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_addresses::BEACON_REGTEST;
    use crate::upstream::{SMT_CAS_DELIVERED_IDS, SMT_WITHHELD_PROOF_ID};
    use std::collections::BTreeSet;

    /// With `BTCR2_REQUIRE_TEST_SUITE` set, an empty submodule fails here by
    /// name instead of letting every vector test skip green. The gate is the
    /// shared loopback support's, whose decision table the client's tests pin.
    #[test]
    fn test_suite_is_checked_out_when_required() {
        crate::upstream::test_suite_gate(
            std::env::var_os(crate::upstream::REQUIRE_TEST_SUITE_VAR).as_deref(),
            test_suite_present_in(&test_suite_root()),
        )
        .unwrap_or_else(|message| panic!("{message}"));
    }

    /// The resolved expectation's fields, for the assertions written before the
    /// outcome could be an expected error.
    impl VectorTarget {
        fn resolved(&self) -> (&Value, u64, bool, Option<u64>) {
            match &self.expected {
                ExpectedOutcome::Resolved {
                    document,
                    version_id,
                    deactivated,
                    confirmations,
                } => (document, *version_id, *deactivated, *confirmations),
                ExpectedOutcome::Error { code } => {
                    panic!("{}: expects the error {code}, not a resolution", self.id)
                }
            }
        }
        fn expected_document(&self) -> &Value {
            self.resolved().0
        }
        fn expected_version_id(&self) -> u64 {
            self.resolved().1
        }
        fn expected_deactivated(&self) -> bool {
            self.resolved().2
        }
        fn expected_confirmations(&self) -> Option<u64> {
            self.resolved().3
        }
    }

    /// Sorted names of `dir`'s child directories, dot entries excluded. An absent
    /// directory yields nothing; an unreadable one panics, because a directory
    /// that silently disappears would shrink the recomputed set and let the drift
    /// check pass on a tree it never saw.
    fn child_dirs(dir: &Path) -> Vec<String> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(e) => panic!("{}: could not be read ({e})", dir.display()),
        };
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap_or_else(|e| panic!("{}: {e}", dir.display())))
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        names
    }

    /// Where the derived capture rule puts one set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SetClass {
        /// In [`DRIVABLE_VECTORS`].
        Drivable,
        /// Not in the list: no Beacon Signal to capture.
        Neither,
    }

    /// A set file as JSON, `None` when absent. A present file that cannot be
    /// read or parsed panics: skipping it would move the set between classes.
    fn optional_json(path: &Path) -> Option<Value> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => panic!("{}: could not be read ({e})", path.display()),
        };
        Some(
            serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("{}: is not JSON ({e})", path.display())),
        )
    }

    /// The capture rule, stated once, over a set directory
    /// `<root>/<network>/<k1|x1>/<id>`:
    ///
    /// - no `signals.json`: nothing announced on chain, so not in the list;
    /// - everything else, whatever beacon types its genesis document declares,
    ///   including a set whose data is served from CAS and a set aggregated in
    ///   a CAS or SMT cohort: drivable.
    fn classify_set(set_dir: &Path) -> SetClass {
        if optional_json(&set_dir.join("signals.json")).is_none() {
            return SetClass::Neither;
        }
        if optional_json(&set_dir.join("resolve/input.json")).is_none() {
            panic!(
                "{}: a set with signals.json must ship resolve/input.json",
                set_dir.display()
            );
        }
        SetClass::Drivable
    }

    /// Recompute the target list from the vector tree with [`classify_set`]
    /// and require it to match [`DRIVABLE_VECTORS`]. If this fails, the tree
    /// gained or lost a set, or a set changed class, and the constant needs
    /// recomputing; the message names the ids on each side.
    #[test]
    fn drivable_set_matches_the_tree() {
        if !test_suite_present() {
            return;
        }
        let root = test_suite_root();
        let mut drivable = BTreeSet::new();
        let mut seen = 0usize;

        for network_dir in SUITE_NETWORK_DIRS {
            for kind in ["k1", "x1"] {
                let kind_dir = root.join(network_dir).join(kind);
                for short_id in child_dirs(&kind_dir) {
                    seen += 1;
                    let id = format!("{network_dir}/{kind}/{short_id}");
                    match classify_set(&kind_dir.join(&short_id)) {
                        SetClass::Drivable => {
                            drivable.insert(id);
                        }
                        SetClass::Neither => {}
                    }
                }
            }
        }
        assert!(
            seen > 0,
            "the probe found a corpus but no set was classified"
        );

        let declared: BTreeSet<String> = DRIVABLE_VECTORS.iter().map(|s| s.to_string()).collect();
        let only_in_tree: Vec<&String> = drivable.difference(&declared).collect();
        let only_declared: Vec<&String> = declared.difference(&drivable).collect();
        assert!(
            only_in_tree.is_empty() && only_declared.is_empty(),
            "DRIVABLE_VECTORS does not match the set re-derived from the tree.\n\
             derived but not declared: {only_in_tree:?}\n\
             declared but not derived: {only_declared:?}"
        );
    }

    /// A scratch set under `root/id` with a signals record, for the rule tests.
    fn rule_set(root: &Path, id: &str, signals: Value, sidecar: Option<Value>, output: Value) {
        write_set(root, id, Some(signals), sidecar, output, None);
    }

    #[test]
    fn the_capture_rule_classifies_each_branch() {
        let root = scratch_suite("rule");
        let one = || serde_json::json!([entry(Some(1), 0x11, 100, 0xaa, 110)]);
        let genesis = serde_json::json!({ "service": [{ "type": "SingletonBeacon" }] });

        write_set(
            &root,
            "regtest/k1/qnosignal",
            None,
            None,
            positive_output(),
            None,
        );
        assert_eq!(
            classify_set(&root.join("regtest/k1/qnosignal")),
            SetClass::Neither
        );

        rule_set(
            &root,
            "regtest/k1/qcohort",
            serde_json::json!([cohort_entry(0x21)]),
            None,
            positive_output(),
        );
        assert_eq!(
            classify_set(&root.join("regtest/k1/qcohort")),
            SetClass::Drivable,
            "a signal aggregated in a CAS cohort is captured through the CAS store"
        );

        write_set(
            &root,
            "regtest/x1/qcasother",
            Some(one()),
            Some(serde_json::json!({ "updates": [{}] })),
            positive_output(),
            Some(serde_json::json!({
                "genesisDocument": { "service": [{ "type": "CASBeacon" }] }
            })),
        );
        assert_eq!(
            classify_set(&root.join("regtest/x1/qcasother")),
            SetClass::Drivable,
            "a CAS genesis beacon is captured through the CAS store"
        );

        write_set(
            &root,
            "regtest/x1/qsmtother",
            Some(one()),
            Some(serde_json::json!({ "updates": [{}] })),
            positive_output(),
            Some(serde_json::json!({
                "genesisDocument": { "service": [{ "type": "SMTBeacon" }] }
            })),
        );
        assert_eq!(
            classify_set(&root.join("regtest/x1/qsmtother")),
            SetClass::Drivable,
            "an SMT genesis beacon in other.json does not change the class"
        );

        rule_set(
            &root,
            "regtest/x1/qsmtside",
            one(),
            Some(serde_json::json!({
                "genesisDocument": { "service": [{ "type": "SMTBeacon" }] }
            })),
            error_output("INVALID_SIGNAL_DATA"),
        );
        assert_eq!(
            classify_set(&root.join("regtest/x1/qsmtside")),
            SetClass::Drivable,
            "an SMT genesis beacon in the sidecar does not change the class"
        );

        rule_set(
            &root,
            "regtest/x1/qcasgenesis",
            one(),
            Some(serde_json::json!({})),
            positive_output(),
        );
        assert_eq!(
            classify_set(&root.join("regtest/x1/qcasgenesis")),
            SetClass::Drivable,
            "a positive x1 set whose genesis document is served from CAS is captured"
        );

        rule_set(
            &root,
            "regtest/x1/qnegative",
            one(),
            None,
            error_output("MISSING_UPDATE_DATA"),
        );
        assert_eq!(
            classify_set(&root.join("regtest/x1/qnegative")),
            SetClass::Drivable
        );

        rule_set(
            &root,
            "regtest/k1/qcasupdate",
            one(),
            Some(serde_json::json!({ "updates": [] })),
            positive_output(),
        );
        std::fs::create_dir_all(root.join("regtest/k1/qcasupdate/update/01"))
            .expect("the update directory is creatable");
        assert_eq!(
            classify_set(&root.join("regtest/k1/qcasupdate")),
            SetClass::Drivable,
            "a positive set whose update is served from CAS is captured"
        );

        rule_set(
            &root,
            "regtest/k1/qsidecar",
            one(),
            Some(serde_json::json!({ "updates": [{}] })),
            positive_output(),
        );
        std::fs::create_dir_all(root.join("regtest/k1/qsidecar/update/01"))
            .expect("the update directory is creatable");
        assert_eq!(
            classify_set(&root.join("regtest/k1/qsidecar")),
            SetClass::Drivable
        );

        rule_set(
            &root,
            "regtest/x1/qsidegen",
            one(),
            Some(serde_json::json!({ "genesisDocument": genesis, "updates": [{}] })),
            positive_output(),
        );
        assert_eq!(
            classify_set(&root.join("regtest/x1/qsidegen")),
            SetClass::Drivable
        );

        std::fs::remove_dir_all(&root).expect("the scratch root is removable");
    }

    /// Network order of the allow-list: regtest, mutinynet, signet, testnet4.
    fn list_order(id: &str) -> (usize, &str) {
        let (network, rest) = id.split_once('/').expect("an id has a network segment");
        let rank = SUITE_NETWORK_DIRS
            .iter()
            .position(|n| *n == network)
            .unwrap_or_else(|| panic!("{id}: not a suite network"));
        (rank, rest)
    }

    #[test]
    fn drivable_vectors_are_sorted_and_unique() {
        for pair in DRIVABLE_VECTORS.windows(2) {
            assert!(
                list_order(pair[0]) < list_order(pair[1]),
                "DRIVABLE_VECTORS: `{}` must come before `{}` (network order, then id; no repeats)",
                pair[0],
                pair[1]
            );
        }
        for network in SUITE_NETWORK_DIRS {
            let count = DRIVABLE_VECTORS
                .iter()
                .filter(|id| id.split('/').next() == Some(network))
                .count();
            assert_eq!(count, 52, "DRIVABLE_VECTORS: {network} holds {count} sets");
        }
        assert_eq!(DRIVABLE_VECTORS.len(), 208);
        for id in DRIVABLE_VECTORS {
            check_vector_id(id).unwrap_or_else(|e| panic!("DRIVABLE_VECTORS: {e}"));
        }
    }

    /// A set file from the real tree, as JSON.
    fn tree_json(id: &str, file: &str) -> Value {
        let path = test_suite_root().join(id).join(file);
        serde_json::from_str(
            &std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: must be readable ({e})", path.display())),
        )
        .unwrap_or_else(|e| panic!("{}: must be JSON ({e})", path.display()))
    }

    #[test]
    fn load_reads_a_regtest_target_from_its_own_files() {
        if !test_suite_present() {
            return;
        }
        let id = "regtest/k1/qgph7nre";
        let target = load(id).expect("a drivable regtest set loads");
        let input = tree_json(id, "resolve/input.json");
        let metadata = tree_json(id, "resolve/output.json")["didDocumentMetadata"].clone();

        assert_eq!(target.id, id);
        assert_eq!(target.network_dir, "regtest");
        assert_eq!(target.network, Network::Regtest);
        assert_eq!(
            target.did.encode(),
            input["did"].as_str().expect("the set names its DID"),
            "the DID comes from the set's own input.json"
        );
        assert_eq!(
            target.sidecar["updates"]
                .as_array()
                .expect("the sidecar carries an updates array")
                .len(),
            1,
            "this set announces exactly one update"
        );
        let stated_version: u64 = metadata["versionId"]
            .as_str()
            .expect("the set states versionId as a string")
            .parse()
            .expect("the stated versionId is decimal");
        assert_eq!(target.expected_version_id(), stated_version);
        assert_eq!(
            target.expected_confirmations(),
            metadata["confirmations"].as_u64()
        );
        assert!(
            target.expected_confirmations().is_some(),
            "the set states confirmations"
        );
        assert!(!target.expected_deactivated());
        assert_eq!(
            target.expected_document()["id"],
            *target.did.encode(),
            "the expected document is the one the set states"
        );
        assert!(
            !target.signals.entries.is_empty(),
            "the set ships its signals record"
        );
    }

    #[test]
    fn load_reads_a_set_that_signals_below_the_current_height() {
        if !test_suite_present() {
            return;
        }
        let target = load("regtest/k1/qgpqx326").expect("a drivable regtest set loads");
        assert_eq!(target.expected_version_id(), 2);
        assert!(
            !target.signals.entries.is_empty(),
            "the set ships its signals record"
        );
    }

    #[test]
    fn load_reads_an_allow_listed_set_that_expects_an_error() {
        if !test_suite_present() {
            return;
        }
        let target = load("regtest/x1/qfuuz6h4").expect("a drivable negative set loads");
        assert_eq!(
            target.expected,
            ExpectedOutcome::Error {
                code: "MISSING_UPDATE_DATA".to_string()
            }
        );
        assert!(
            !target.signals.entries.is_empty(),
            "a negative set is captured against its signals record"
        );
    }

    #[test]
    fn load_reads_a_real_cas_cohort_set() {
        if !test_suite_present() {
            return;
        }
        // test-suite/regtest/x1/qg5kgjm0: a CAS Beacon cohort member whose
        // update and announcement are both served from CAS.
        let id = "regtest/x1/qg5kgjm0";
        let target = load(id).expect("a CAS cohort set is a capture target");
        assert_eq!(target.expected_version_id(), 2);
        assert!(!target.signals.entries.is_empty());
        for entry in &target.signals.entries {
            assert_eq!(
                entry.cohort.as_deref(),
                Some("cas-09"),
                "{id}: every entry is read with its cohort"
            );
            assert_eq!(entry.update, Some(1));
        }
    }

    #[test]
    fn load_reads_a_real_smt_set_and_refuses_a_real_set_without_signals() {
        if !test_suite_present() {
            return;
        }
        // The 11a set's signals.json: an SMT cohort member whose genesis
        // document and update are served from CAS.
        let smt = &format!("regtest/x1/{}", SMT_CAS_DELIVERED_IDS[0]);
        let target = load(smt).expect("an SMT cohort set is a capture target");
        assert_eq!(target.expected_version_id(), 2);
        assert_eq!(target.signals.entries.len(), 1, "{smt}: one announcement");
        let entry = &target.signals.entries[0];
        assert_eq!(
            entry.cohort.as_deref(),
            Some("smt-11"),
            "{smt}: the entry is read with its cohort"
        );
        assert_eq!(entry.update, Some(1));
        assert!(
            target.sidecar.get("genesisDocument").is_none()
                && target.sidecar.get("updates").is_none(),
            "{smt}: the sidecar carries neither the genesis document nor the update"
        );
        assert!(
            target.sidecar.get("smtProofs").is_some(),
            "{smt}: the sidecar's SMT Proofs reach the capture"
        );
        assert!(
            load_in(&test_suite_root(), smt).is_ok(),
            "{smt}: the loader reads it through an explicit root too, not only the allow-list"
        );
        assert!(
            matches!(
                load("regtest/k1/qgp45a3y"),
                Err(TargetError::NotDrivable { ref vector, .. }) if vector == "regtest/k1/qgp45a3y"
            ),
            "a set with nothing on chain is not a capture target"
        );
    }

    #[test]
    fn load_rejects_a_number_encoded_version_id() {
        let root = scratch_suite("number-version");
        let id = "regtest/k1/qnumber";
        let mut output = positive_output();
        output["didDocumentMetadata"]["versionId"] = serde_json::json!(2);
        write_set(
            &root,
            id,
            Some(serde_json::json!([entry(Some(1), 0xb1, 300, 0x11, 310)])),
            Some(serde_json::json!({})),
            output,
            None,
        );
        match load_in(&root, id) {
            Err(TargetError::MalformedFixture { path, detail, .. }) => {
                assert!(
                    path.ends_with("resolve/output.json"),
                    "names the file: {path}"
                );
                assert!(detail.contains("string"), "names the wire shape: {detail}");
                assert!(detail.contains("number"), "names what it found: {detail}");
            }
            other => panic!("a number-encoded versionId must be refused, got {other:?}"),
        }

        let mut output = positive_output();
        output["didDocumentMetadata"]["versionId"] = serde_json::json!("+2");
        write_set(
            &root,
            id,
            Some(serde_json::json!([entry(Some(1), 0xb1, 300, 0x11, 310)])),
            Some(serde_json::json!({})),
            output,
            None,
        );
        assert!(
            matches!(
                load_in(&root, id),
                Err(TargetError::MalformedFixture { ref detail, .. }) if detail.contains("decimal")
            ),
            "only ASCII decimal digits are a versionId"
        );
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_reads_an_smt_negative_with_its_expected_error() {
        if !test_suite_present() {
            return;
        }
        // Set n31: the SMT Proof for the cohort's root is withheld from the
        // sidecar.
        let target = load(&format!("regtest/x1/{SMT_WITHHELD_PROOF_ID}"))
            .expect("a drivable SMT negative set loads");
        assert_eq!(
            target.expected,
            ExpectedOutcome::Error {
                code: "MISSING_UPDATE_DATA".to_string()
            }
        );
        assert!(
            !target.signals.entries.is_empty(),
            "an SMT negative set is captured against its signals record"
        );
        assert!(
            target
                .signals
                .entries
                .iter()
                .all(|entry| entry.cohort.is_some()),
            "every entry is read with its cohort"
        );
    }

    #[test]
    fn load_refuses_an_id_outside_the_drivable_set() {
        let error = load("regtest/nope/nope").expect_err("an unknown id must not load");
        let message = error.to_string();
        assert!(
            matches!(error, TargetError::NotDrivable { ref vector, .. } if vector == "regtest/nope/nope"),
            "got: {error}"
        );
        assert!(
            message.contains("regtest/nope/nope"),
            "the message names the rejected id: {message}"
        );
        for id in DRIVABLE_VECTORS {
            assert!(
                message.contains(id),
                "the message lists the drivable set, missing {id}: {message}"
            );
        }
    }

    #[test]
    fn load_refuses_a_traversal_id_before_touching_the_filesystem() {
        // The allow-list check runs before any path join, so an operator-supplied
        // id can never be used as a free-form path.
        for bad in [
            "../../../etc/passwd",
            "/etc/passwd",
            "regtest/../../etc/x",
            "",
        ] {
            let error = load(bad).expect_err("an id outside the allow-list must not load");
            assert!(
                matches!(error, TargetError::NotDrivable { .. }),
                "`{bad}` must be rejected by the allow-list, got: {error}"
            );
        }
    }

    /// A fixture whose text repeats a member name is a malformed fixture naming
    /// the pointer: a parsed value would keep only the last occurrence, and the
    /// update and sidecar parsers downstream only ever see the parsed value. A
    /// fixture that is not JSON stays unparseable; a valid one still reads.
    #[test]
    fn read_json_refuses_a_repeated_member_name() {
        let root = scratch_suite("repeated-member");
        let id = "regtest/k1/qgph7nre";
        let path = root.join("input.json");

        std::fs::write(
            &path,
            r#"{"sidecar": {"updates": [{"proof": 1, "proof": 2}]}}"#,
        )
        .expect("the fixture is writable");
        match read_json(id, &path) {
            Err(TargetError::MalformedFixture { vector, detail, .. }) => {
                assert_eq!(vector, id);
                assert!(
                    detail.contains("`/sidecar/updates/0/proof`"),
                    "the detail names the pointer: {detail}"
                );
            }
            other => panic!("expected MalformedFixture, got {other:?}"),
        }

        std::fs::write(&path, r#"{"a": 1, "a": 2"#).expect("the fixture is writable");
        assert!(
            matches!(
                read_json(id, &path),
                Err(TargetError::UnparseableFixture { .. })
            ),
            "text that is not JSON stays unparseable"
        );

        std::fs::write(&path, r#"{"sidecar": {"updates": [{"proof": 1}]}}"#)
            .expect("the fixture is writable");
        let value = read_json(id, &path).expect("a fixture without a repeat reads");
        assert_eq!(value["sidecar"]["updates"][0]["proof"], 1);

        std::fs::remove_dir_all(&root).expect("the scratch suite is removable");
    }

    #[test]
    fn a_missing_fixture_names_the_path() {
        let root = scratch_suite("missing-fixture");
        let id = "regtest/k1/qgph7nre";
        std::fs::create_dir_all(root.join(id)).expect("the set directory is creatable");
        std::fs::write(
            root.join(id).join("signals.json"),
            serde_json::json!([entry(Some(1), 0xc1, 300, 0x11, 310)]).to_string(),
        )
        .expect("signals.json is writable");
        let error = load_from(&root, id)
            .expect_err("an absent fixture must be an error, not an empty target");
        let message = error.to_string();
        assert!(
            matches!(error, TargetError::MissingFixture { .. }),
            "got: {error}"
        );
        assert!(
            message.contains("resolve/input.json"),
            "the message names the missing path: {message}"
        );
        assert!(message.contains(id), "the message names the set: {message}");

        std::fs::remove_file(root.join(id).join("signals.json")).expect("removable");
        assert!(
            matches!(load_from(&root, id), Err(TargetError::NoSignals { ref vector }) if vector == id),
            "an allow-listed set with no signals record is refused"
        );
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_all_returns_only_the_named_network() {
        if !test_suite_present() {
            return;
        }
        for network in SUITE_NETWORK_DIRS {
            let targets =
                load_all(network).unwrap_or_else(|e| panic!("every {network} target loads: {e}"));
            assert_eq!(targets.len(), 52, "{network}");
            assert!(targets.iter().all(|t| t.network_dir == network));
            assert!(
                targets
                    .iter()
                    .filter(|t| matches!(t.expected, ExpectedOutcome::Resolved { .. }))
                    .all(|t| t.expected_confirmations().is_some()),
                "every positive {network} set pins a confirmations count"
            );
        }
        assert!(
            load_all("mainnet")
                .expect("an unrepresented network loads nothing")
                .is_empty()
        );
    }

    #[test]
    fn endpoint_selection_covers_every_chain_this_tool_runs_against() {
        // A chain with a confirmed hosted endpoint resolves on its own.
        assert_eq!(
            endpoint("mutinynet", None).expect("mutinynet has a hosted endpoint"),
            "https://mutinynet.com/api"
        );
        assert_eq!(
            endpoint("signet", None).expect("signet has a hosted endpoint"),
            "https://mempool.space/signet/api"
        );
        assert_eq!(
            endpoint("testnet4", None).expect("testnet4 has a hosted endpoint"),
            "https://mempool.space/testnet4/api"
        );

        // regtest is a recognized chain with no hosted endpoint: it must fail,
        // and the failure must point at the override rather than fall back.
        let error = endpoint("regtest", None).expect_err("regtest has no default endpoint");
        assert!(
            error.to_string().contains("--esplora-url"),
            "the message names the next action: {error}"
        );
        assert!(
            error.to_string().contains("regtest"),
            "the message names the chain: {error}"
        );
        assert!(matches!(
            error,
            TargetError::Endpoint {
                source: did_btcr2_client::Error::NoDefaultEndpoint("regtest"),
                ..
            }
        ));

        // An explicit override wins for every chain, trailing slash trimmed.
        assert_eq!(
            endpoint("regtest", Some("http://localhost:3000".to_string()))
                .expect("an override resolves"),
            "http://localhost:3000"
        );
        assert_eq!(
            endpoint("testnet4", Some("http://localhost:3002/".to_string()))
                .expect("an override resolves"),
            "http://localhost:3002"
        );
    }

    /// An override the client's URL rule refuses is an endpoint failure for
    /// that chain, before any request.
    #[test]
    fn an_endpoint_the_client_refuses_is_an_endpoint_error() {
        for url in ["ftp://h/api", "ws://h/api", "http://h/api#x", "/api"] {
            let error = endpoint("regtest", Some(url.to_string()))
                .expect_err("the client refuses this URL");
            assert!(
                matches!(
                    &error,
                    TargetError::Endpoint {
                        network,
                        source: did_btcr2_client::Error::InvalidEsploraUrl(_),
                    } if network == "regtest"
                ),
                "`{url}`: got {error:?}"
            );
        }
    }

    #[test]
    fn an_endpoint_carrying_a_credential_is_refused_before_any_request() {
        // Every session records its base URL verbatim into a fixture this
        // repository commits and into the state file beside it, so an
        // authenticated endpoint would publish the credential. Nothing enforced
        // the fixture field's own "no credential ever belongs in a committed
        // fixture", and both committed endpoints being clean made it latent.
        for (url, part) in [
            ("https://user:token@esplora.example/api", "userinfo"),
            ("https://token@esplora.example/api", "userinfo"),
            ("https://esplora.example/api?apikey=abc123", "query"),
            ("http://u:p@localhost:3000", "userinfo"),
            // A password holding `/` or `#` ends the RFC 3986 authority before
            // its `@`, so the URL has no userinfo, yet the password is in it.
            ("https://user:tok/en@esplora.example/api", "after the host"),
            ("https://user:tok#en@esplora.example/api", "after the host"),
            ("https://user:tok?en@esplora.example/api", "query"),
            // No scheme, and a `://` after the credential: the whole value is
            // screened, since only a leading scheme is stripped.
            ("u:s3cret@host.example/api?r=a://b", "userinfo"),
            ("host.example/api?apikey=s3cret&cb=https://x", "query"),
        ] {
            let error = endpoint("regtest", Some(url.to_string()))
                .expect_err("an endpoint carrying a credential must not be recorded");
            assert!(
                matches!(error, TargetError::CredentialInEndpoint { .. }),
                "`{url}` must be refused as a credential-bearing endpoint, got {error:?}"
            );
            let message = error.to_string();
            assert!(
                message.contains(part) && message.contains("--esplora-url"),
                "the refusal names the part and the flag: {message}"
            );
            assert!(
                !message.contains("token")
                    && !message.contains("tok")
                    && !message.contains("abc123")
                    && !message.contains("s3cret")
                    && !message.contains("esplora.example")
                    && !message.contains("host.example"),
                "the refusal must not echo the value it is refusing: {message}"
            );
        }

        // The shapes this project actually uses stay accepted, including a port,
        // a path and a trailing slash.
        for url in [
            "http://localhost:3000",
            "https://mutinynet.com/api",
            "http://127.0.0.1:3002/api/",
        ] {
            endpoint("regtest", Some(url.to_string()))
                .unwrap_or_else(|e| panic!("`{url}` is a plain base URL and must resolve: {e}"));
        }
    }

    /// Only a leading RFC 3986 scheme is stripped before the screens read a
    /// value, so a `://` inside a query string or after a credential cannot
    /// move the screened text past the credential: any `?` is refused by
    /// every screen, and any `@` by the endpoint and name screens, wherever a
    /// `://` sits.
    #[test]
    fn the_screens_strip_only_a_leading_scheme() {
        for (value, rest) in [
            ("https://host.example/api", "host.example/api"),
            ("git+ssh://host.example", "host.example"),
            ("a.b-c://x", "x"),
            (
                "u:s3cret@host.example/api?r=a://b",
                "u:s3cret@host.example/api?r=a://b",
            ),
            (
                "host.example/api?apikey=s3cret&cb=https://x",
                "host.example/api?apikey=s3cret&cb=https://x",
            ),
            (
                "regtest?token=s3cret&r=a://b",
                "regtest?token=s3cret&r=a://b",
            ),
            ("1http://x", "1http://x"),
            ("://x", "://x"),
            ("plain", "plain"),
        ] {
            assert_eq!(after_scheme(value), rest, "`{value}`");
        }

        for value in [
            "regtest?token=s3cret&r=a://b",
            "host.example/api?apikey=s3cret&cb=https://x",
            "https://host.example/api?k=a://b",
            "x?y://z",
            "?://",
        ] {
            for (screen, name) in [
                (reject_credential_in_value as fn(&str) -> _, "value"),
                (reject_credential_in_name, "name"),
                (reject_credential_in_endpoint, "endpoint"),
            ] {
                assert_eq!(
                    screen(value),
                    Err(CredentialPart::Query),
                    "{name} `{value}`"
                );
            }
        }

        for (value, endpoint_part, name_part) in [
            (
                "u:s3cret@host.example/api?r=a://b",
                CredentialPart::Userinfo,
                CredentialPart::Userinfo,
            ),
            (
                "host.example/p@x://y",
                CredentialPart::AtAfterHost,
                CredentialPart::AtInName,
            ),
            (
                "https://host.example/p@x://y",
                CredentialPart::AtAfterHost,
                CredentialPart::AtInName,
            ),
        ] {
            for (screen, part, name) in [
                (
                    reject_credential_in_endpoint as fn(&str) -> _,
                    endpoint_part,
                    "endpoint",
                ),
                (reject_credential_in_name, name_part, "name"),
            ] {
                assert_eq!(screen(value), Err(part), "{name} `{value}`");
            }
        }
    }

    #[test]
    fn a_name_value_carrying_an_at_anywhere_is_refused() {
        // The value screen ends a value's authority at its first `/`, so
        // `regtest/u:s3cret@host.example` passes it; a name value never holds
        // an `@`, so any `@` is refused.
        for (value, part) in [
            ("regtest/u:s3cret@host.example", CredentialPart::AtInName),
            ("u:s3cret@host.example", CredentialPart::Userinfo),
            ("regtest?token=s3cret", CredentialPart::Query),
            // A `://` after the credential is not a leading scheme's.
            ("regtest?token=s3cret&r=a://b", CredentialPart::Query),
            ("clean?token=s3cret&r=a://b", CredentialPart::Query),
            (
                "regtest/u:s3cret@host.example/r=a://b",
                CredentialPart::AtInName,
            ),
            ("u:s3cret@host.example/r=a://b", CredentialPart::Userinfo),
        ] {
            assert_eq!(reject_credential_in_name(value), Err(part), "`{value}`");
        }
        for value in ["regtest", "signet", "clean", "regtest/k1/qgph7nre"] {
            assert!(reject_credential_in_name(value).is_ok(), "`{value}`");
        }
    }

    #[test]
    fn network_from_dir_maps_the_tree_names_and_refuses_anything_else() {
        assert_eq!(
            network_from_dir("regtest").expect("regtest"),
            Network::Regtest
        );
        assert_eq!(
            network_from_dir("mutinynet").expect("mutinynet"),
            Network::Mutinynet
        );
        assert_eq!(network_from_dir("signet").expect("signet"), Network::Signet);
        assert_eq!(
            network_from_dir("mainnet").expect("mainnet"),
            Network::Mainnet
        );
        assert_eq!(
            network_from_dir("testnet").expect("testnet"),
            Network::TestnetV3
        );
        assert_eq!(
            network_from_dir("testnet3").expect("testnet3"),
            Network::TestnetV3
        );
        assert_eq!(
            network_from_dir("testnet4").expect("testnet4"),
            Network::TestnetV4
        );

        let error = network_from_dir("mutiny").expect_err("no defaulting");
        assert!(
            matches!(error, TargetError::UnknownNetwork(ref n) if n == "mutiny"),
            "got: {error}"
        );
        assert!(
            error.to_string().contains("mutiny"),
            "the message names the value: {error}"
        );
    }

    /// A DID from the vendor vectors. `load_in` does not compare a set's DID
    /// with its directory (the capture does, before any request), so the scratch
    /// sets below reuse it under every network.
    pub(crate) const REGTEST_DID: &str =
        "did:btcr2:k1qgph7nrekhzerkmsktp8l7rdtpxh2mw45xp6e90sjvxszpz6au0grssegjx6z";

    /// A scratch suite root unique to one test, removed by the test itself.
    pub(crate) fn scratch_suite(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "chain-capture-suite-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch suite root is creatable");
        dir
    }

    /// One `signals.json` entry in the upstream shape. `seed` fills the txid,
    /// `bytes` the signal bytes.
    pub(crate) fn entry(update: Option<u64>, seed: u8, height: u32, bytes: u8, tip: u32) -> Value {
        let mut entry = serde_json::json!({
            "beaconId": format!("{REGTEST_DID}#initialP2WPKH"),
            "address": BEACON_REGTEST,
            "txid": format!("{seed:02x}").repeat(32),
            "blockHeight": height,
            "blockHash": format!("{:064x}", height),
            "blockTime": 1_700_000_000,
            "mediantime": 1_699_999_900,
            "signalBytes": format!("{bytes:02x}").repeat(32),
            "recordedTip": tip,
            "someLaterMember": "ignored",
        });
        if let Some(update) = update {
            entry["update"] = serde_json::json!(update);
        }
        entry
    }

    /// A cohort member entry: no `update`, a `cohort`.
    pub(crate) fn cohort_entry(seed: u8) -> Value {
        let mut entry = entry(None, seed, 1000, 0x7c, 1010);
        entry["cohort"] = serde_json::json!({ "id": "cas-09", "members": ["a", "b"] });
        entry
    }

    pub(crate) fn positive_output() -> Value {
        serde_json::json!({
            "didDocument": { "id": REGTEST_DID },
            "didDocumentMetadata": {
                "versionId": "2",
                "deactivated": false,
                "confirmations": 11,
            },
            "didResolutionMetadata": { "contentType": "application/did" },
        })
    }

    pub(crate) fn error_output(code: &str) -> Value {
        serde_json::json!({
            "didDocumentMetadata": {},
            "didResolutionMetadata": { "error": code, "errorMessage": "JS text" },
        })
    }

    /// Write a set's files under `root/id`. `None` leaves a file out.
    pub(crate) fn write_set(
        root: &Path,
        id: &str,
        signals: Option<Value>,
        sidecar: Option<Value>,
        output: Value,
        other: Option<Value>,
    ) {
        let dir = root.join(id);
        std::fs::create_dir_all(dir.join("resolve")).expect("the set directory is creatable");
        let write = |name: &str, value: &Value| {
            std::fs::write(
                dir.join(name),
                serde_json::to_string_pretty(value).expect("JSON serializes"),
            )
            .expect("the set file is writable");
        };
        let mut input = serde_json::json!({ "did": REGTEST_DID, "resolutionOptions": {} });
        if let Some(sidecar) = sidecar {
            input["resolutionOptions"]["sidecar"] = sidecar;
        }
        write("resolve/input.json", &input);
        write("resolve/output.json", &output);
        if let Some(signals) = signals {
            write("signals.json", &signals);
        }
        if let Some(other) = other {
            write("other.json", &other);
        }
    }

    #[test]
    fn the_probe_finds_no_corpus_in_an_empty_root() {
        let root = scratch_suite("probe-empty");
        assert!(!test_suite_present_in(&root));
        assert!(!test_suite_present_in(&root.join("absent")));
        std::fs::remove_dir_all(&root).expect("the scratch root is removable");
    }

    #[test]
    fn the_probe_finds_a_corpus_holding_one_set_directory() {
        let root = scratch_suite("probe-set");
        std::fs::create_dir_all(root.join("regtest/k1/qanyset"))
            .expect("the set directory is creatable");
        assert!(test_suite_present_in(&root));
        std::fs::remove_dir_all(&root).expect("the scratch root is removable");

        let root = scratch_suite("probe-x1");
        std::fs::create_dir_all(root.join("testnet4/x1/qanyset"))
            .expect("the set directory is creatable");
        assert!(test_suite_present_in(&root));
        std::fs::remove_dir_all(&root).expect("the scratch root is removable");
    }

    #[test]
    fn the_probe_ignores_network_directories_without_set_directories() {
        let root = scratch_suite("probe-hollow");
        std::fs::create_dir_all(root.join("regtest")).expect("the network dir is creatable");
        std::fs::create_dir_all(root.join("signet/k1")).expect("the kind dir is creatable");
        std::fs::write(root.join("signet/k1/README.md"), "not a set")
            .expect("a stray file is writable");
        std::fs::create_dir_all(root.join("elsewhere/k1/qnotanetwork"))
            .expect("an unrelated dir is creatable");
        assert!(!test_suite_present_in(&root));
        std::fs::remove_dir_all(&root).expect("the scratch root is removable");
    }

    /// `parse_signals` on an in-memory file.
    fn parse(raw: Value) -> Result<CaptureSignals, TargetError> {
        parse_signals("regtest/k1/qsignals", Path::new("signals.json"), &raw)
    }

    /// The detail of a malformed-fixture refusal, or a panic naming what came
    /// back instead.
    fn malformed_detail(result: Result<CaptureSignals, TargetError>) -> String {
        match result {
            Err(TargetError::MalformedFixture { detail, .. }) => detail,
            other => panic!("expected a malformed-fixture refusal, got {other:?}"),
        }
    }

    #[test]
    fn load_in_reads_a_set_with_its_signals_and_expected_resolution() {
        let root = scratch_suite("happy");
        let id = "signet/k1/qyp5h7kz";
        write_set(
            &root,
            id,
            Some(serde_json::json!([
                entry(Some(1), 0xa1, 300, 0x11, 310),
                entry(Some(2), 0xa2, 305, 0x22, 310),
            ])),
            Some(serde_json::json!({ "updates": [] })),
            positive_output(),
            Some(serde_json::json!({ "scenarioId": "k1-two-updates" })),
        );

        let target = load_in(&root, id).expect("a set carrying signals.json loads");
        assert_eq!(target.id, id);
        assert_eq!(target.network_dir, "signet");
        assert_eq!(target.network, Network::Signet);
        let signals = &target.signals;
        assert_eq!(signals.recorded_tip, 310);
        assert_eq!(signals.entries.len(), 2);
        assert_eq!(signals.entries[0].update, Some(1));
        assert_eq!(signals.entries[0].txid, "a1".repeat(32));
        assert_eq!(signals.entries[0].block_height, 300);
        assert_eq!(signals.entries[0].block_hash, format!("{:064x}", 300));
        assert_eq!(signals.entries[1].signal_bytes, [0x22; 32]);
        assert!(!signals.entries[1].duplicate);
        assert_eq!(signals.entries[1].cohort, None);
        assert_eq!(
            target.expected,
            ExpectedOutcome::Resolved {
                document: serde_json::json!({ "id": REGTEST_DID }),
                version_id: 2,
                deactivated: false,
                confirmations: Some(11),
            }
        );

        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    /// A positive output at `version_id` stating `confirmations`.
    fn output_at(version_id: &str, confirmations: u64) -> Value {
        let mut output = positive_output();
        output["didDocumentMetadata"]["versionId"] = serde_json::json!(version_id);
        output["didDocumentMetadata"]["confirmations"] = serde_json::json!(confirmations);
        output
    }

    /// A set whose stated outcome its own record cannot support is refused
    /// at load, from its files alone: a version no entry announces, a count
    /// above the one the record gives, a nonzero count at genesis. A stated
    /// count below the derived one is a lower bound and loads.
    #[test]
    fn load_in_refuses_a_stated_outcome_its_record_cannot_support() {
        let root = scratch_suite("record-consistency");
        let id = "signet/k1/qyp5h7kz";
        let load_with = |output: Value| {
            write_set(
                &root,
                id,
                Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
                None,
                output,
                None,
            );
            load_in(&root, id)
        };

        load_with(output_at("2", 11)).expect("the derived count loads");
        load_with(output_at("2", 10)).expect("a count below the derived one loads");
        load_with(output_at("1", 0)).expect("a genesis count of 0 loads");

        let error = load_with(output_at("2", 12)).expect_err("12 is above the derived 11");
        assert!(
            matches!(
                error,
                TargetError::ConfirmationsAboveRecord {
                    stated: 12,
                    derived: 11,
                    recorded_tip: 310,
                    height: 300,
                    ..
                }
            ),
            "got: {error}"
        );
        let error = load_with(output_at("3", 5)).expect_err("no entry announces update 2");
        assert!(
            matches!(
                error,
                TargetError::UnannouncedVersion {
                    version_id: 3,
                    update: 2,
                    ..
                }
            ),
            "got: {error}"
        );
        let error = load_with(output_at("1", 1)).expect_err("genesis counts 0");
        assert!(
            matches!(error, TargetError::ConfirmationsAtGenesis { stated: 1, .. }),
            "got: {error}"
        );

        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_in_accepts_every_network_the_tree_names() {
        let root = scratch_suite("networks");
        for (id, network) in [
            ("testnet4/x1/q9pspvd9", Network::TestnetV4),
            ("regtest/k1/qgpepnx0", Network::Regtest),
            ("mutinynet/k1/q5pqhkks", Network::Mutinynet),
        ] {
            write_set(
                &root,
                id,
                Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
                None,
                positive_output(),
                None,
            );
            let target = load_in(&root, id).unwrap_or_else(|e| panic!("{id} loads: {e}"));
            assert_eq!(target.network, network);
        }
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_in_refuses_a_malformed_id_before_reading_anything() {
        // A root that does not exist: any file read would surface as NoSignals
        // or MissingFixture, so InvalidVectorId proves the id was refused first.
        let root = std::env::temp_dir().join("chain-capture-suite-that-does-not-exist");
        for bad in [
            "../x/k1/a",
            "/abs/k1/a",
            "signet/k1/a/b",
            "signet/z1/a",
            "signet/k1/",
            "Signet/k1/a",
            "signet/k1/A",
            "signet/k1/a.b",
            "signet/k1/..",
            "nowhere/k1/a",
            "signet/k1",
            "",
        ] {
            let error = load_in(&root, bad).expect_err("a malformed id must not load");
            assert!(
                matches!(error, TargetError::InvalidVectorId { ref vector } if vector == bad),
                "`{bad}` must be refused as an id, got: {error}"
            );
            let message = error.to_string();
            assert!(
                message.contains("<network>/<k1|x1>/<id>"),
                "the message states the shape: {message}"
            );
        }
    }

    #[test]
    fn load_in_refuses_a_set_without_signals() {
        let root = scratch_suite("no-signals");
        let id = "regtest/k1/qgph7nre";
        write_set(&root, id, None, None, positive_output(), None);

        let error = load_in(&root, id).expect_err("a set without signals.json must not load");
        assert!(
            matches!(error, TargetError::NoSignals { ref vector } if vector == id),
            "got: {error}"
        );
        assert!(error.to_string().contains(id), "names the set: {error}");
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    /// A set whose `did` does not parse is refused naming the set and the
    /// DID, with the core's classified parse failure as source: a malformed
    /// DID is `INVALID_DID`, another method `METHOD_NOT_SUPPORTED`.
    #[test]
    fn load_in_refuses_a_set_whose_did_does_not_parse() {
        use did_btcr2::error::ErrorCode;
        let id = "regtest/k1/qgph7nre";
        for (bad, code) in [
            ("did:btcr2:notbech32", ErrorCode::InvalidDid),
            ("did:example:abc", ErrorCode::MethodNotSupported),
        ] {
            let root = scratch_suite("bad-did");
            write_set(
                &root,
                id,
                Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
                None,
                positive_output(),
                None,
            );
            std::fs::write(
                root.join(id).join("resolve/input.json"),
                serde_json::json!({ "did": bad, "resolutionOptions": {} }).to_string(),
            )
            .expect("the input is writable");

            let error = load_in(&root, id).expect_err("a set whose DID does not parse");
            match &error {
                TargetError::Identifier {
                    vector,
                    did,
                    source,
                } => {
                    assert_eq!((vector.as_str(), did.as_str()), (id, bad));
                    assert_eq!(source.code(), code, "{bad}: {source:?}");
                }
                other => panic!("{bad}: expected an identifier refusal, got {other:?}"),
            }
            assert_eq!(
                error.to_string(),
                format!("{id}: `{bad}` is not a valid did:btcr2 identifier")
            );
            std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
        }
    }

    #[test]
    fn signals_record_must_be_a_bare_array() {
        let detail = malformed_detail(parse(serde_json::json!({})));
        assert!(detail.contains("bare array"), "{detail}");
        let detail = malformed_detail(parse(serde_json::json!({ "signals": [] })));
        assert!(detail.contains("bare array"), "{detail}");
        let detail = malformed_detail(parse(serde_json::json!([])));
        assert!(detail.contains("no entry"), "{detail}");
    }

    #[test]
    fn signals_record_refuses_disagreeing_recorded_tips() {
        let detail = malformed_detail(parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 310),
            entry(Some(2), 0xa2, 305, 0x22, 312),
        ])));
        assert!(
            detail.contains("310") && detail.contains("312"),
            "names both tips: {detail}"
        );
    }

    #[test]
    fn signals_record_refuses_an_entry_above_the_recorded_tip() {
        let detail = malformed_detail(parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 310),
            entry(Some(2), 0xa2, 311, 0x22, 310),
        ])));
        assert!(
            detail.contains("entry 1") && detail.contains("311") && detail.contains("310"),
            "{detail}"
        );
        parse(serde_json::json!([entry(Some(1), 0xa1, 310, 0x11, 310)]))
            .expect("an entry at recordedTip is accepted");

        // A tip well below the announcement: the record is malformed, not a
        // signal with one confirmation.
        let low_tip = serde_json::json!([entry(Some(1), 0xa1, 120, 0x11, 100)]);
        let detail = malformed_detail(parse(low_tip));
        assert!(
            detail.contains("120") && detail.contains("100"),
            "names the height and the tip: {detail}"
        );
    }

    /// A record built past the parser with an entry above its tip fails the
    /// derivation rather than counting 1. The record, not the chain, is at
    /// fault: its tip was taken below a signal it records, so capturing again
    /// against the same set reproduces the refusal.
    #[test]
    fn derived_confirmations_refuse_an_entry_above_the_recorded_tip() {
        let above = |recorded_tip: u32, block_height: u32| CaptureSignals {
            recorded_tip,
            entries: vec![SignalRecord {
                update: Some(1),
                duplicate: false,
                address: BEACON_REGTEST.to_string(),
                txid: "a1".repeat(32),
                block_height,
                block_hash: "00".repeat(32),
                signal_bytes: [0x11; 32],
                recorded_tip,
                cohort: None,
            }],
        };
        let error = above(310, 315)
            .derived_confirmations("signet/k1/qabove", 2, None)
            .expect_err("315 is above the tip 310");
        assert!(
            matches!(error, TargetError::MalformedFixture { ref detail, .. }
                if detail.contains("315") && detail.contains("310")),
            "got: {error}"
        );

        let signals = CaptureSignals {
            recorded_tip: 100,
            entries: vec![SignalRecord {
                block_height: 120,
                recorded_tip: 100,
                ..above(310, 315).entries.remove(0)
            }],
        };
        let error = signals
            .derived_confirmations("signet/k1/qabove", 2, None)
            .expect_err("120 is above the tip 100");
        assert!(
            matches!(error, TargetError::MalformedFixture { ref detail, .. }
                if detail.contains("120") && detail.contains("100")),
            "never counted as one confirmation; got: {error}"
        );
    }

    #[test]
    fn signals_record_refuses_non_hex_members() {
        for member in ["signalBytes", "txid", "blockHash"] {
            let mut bad = entry(Some(1), 0xa1, 300, 0x11, 310);
            bad[member] = serde_json::json!("zz".repeat(32));
            let detail = malformed_detail(parse(serde_json::json!([bad])));
            assert!(detail.contains(member), "names {member}: {detail}");
        }
        let mut upper = entry(Some(1), 0xa1, 300, 0x11, 310);
        upper["signalBytes"] = serde_json::json!("AB".repeat(32));
        let detail = malformed_detail(parse(serde_json::json!([upper])));
        assert!(detail.contains("lowercase hex"), "{detail}");
    }

    #[test]
    fn signals_record_refuses_an_entry_missing_a_required_member() {
        let mut bad = entry(Some(1), 0xa1, 300, 0x11, 310);
        bad.as_object_mut()
            .expect("an entry is an object")
            .remove("recordedTip");
        let detail = malformed_detail(parse(serde_json::json!([bad])));
        assert!(detail.contains("recordedTip"), "{detail}");
    }

    #[test]
    fn signals_record_refuses_an_unflagged_repeat() {
        let detail = malformed_detail(parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 330),
            entry(Some(1), 0xa2, 326, 0x11, 330),
        ])));
        assert!(detail.contains("duplicate"), "{detail}");
    }

    #[test]
    fn signals_record_refuses_a_repeated_txid() {
        // A flagged duplicate at a higher block is otherwise well-formed; it is
        // the shared txid that the record refuses, naming both entries.
        let mut repeat = entry(Some(1), 0xa1, 326, 0x11, 330);
        repeat["duplicate"] = serde_json::json!(true);
        let detail = malformed_detail(parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 330),
            repeat
        ])));
        assert!(
            detail.contains("entries 0 and 1") && detail.contains(&"a1".repeat(32)),
            "the refusal names both entries and the transaction: {detail}"
        );

        // Two cohort entries sharing a transaction are malformed like any other.
        let detail = malformed_detail(parse(serde_json::json!([
            cohort_entry(0xc1),
            cohort_entry(0xc1)
        ])));
        assert!(detail.contains("entries 0 and 1"), "{detail}");
    }

    #[test]
    fn signals_record_accepts_a_flagged_repeat() {
        let mut repeat = entry(Some(1), 0xa2, 326, 0x11, 330);
        repeat["duplicate"] = serde_json::json!(true);
        let signals = parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 330),
            repeat
        ]))
        .expect("a flagged repeat at a higher block is a duplicate");
        assert!(signals.entries[1].duplicate);
        assert_eq!(signals.entries[1].update, Some(1));
    }

    #[test]
    fn signals_record_refuses_a_flagged_repeat_that_differs_or_is_not_higher() {
        let mut other_bytes = entry(Some(1), 0xa2, 326, 0x12, 330);
        other_bytes["duplicate"] = serde_json::json!(true);
        let detail = malformed_detail(parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 330),
            other_bytes
        ])));
        assert!(detail.contains("signalBytes"), "{detail}");

        let mut same_block = entry(Some(1), 0xa2, 300, 0x11, 330);
        same_block["duplicate"] = serde_json::json!(true);
        let detail = malformed_detail(parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 330),
            same_block
        ])));
        assert!(detail.contains("blockHeight 300"), "{detail}");
    }

    #[test]
    fn signals_record_refuses_duplicate_on_a_first_occurrence() {
        let mut first = entry(Some(1), 0xa1, 300, 0x11, 330);
        first["duplicate"] = serde_json::json!(true);
        let detail = malformed_detail(parse(serde_json::json!([first])));
        assert!(detail.contains("first announcement"), "{detail}");
    }

    #[test]
    fn signals_record_refuses_duplicate_without_update() {
        let mut orphan = entry(None, 0xa1, 300, 0x11, 330);
        orphan["duplicate"] = serde_json::json!(true);
        orphan["cohort"] = serde_json::json!({ "id": "cas-09", "members": [] });
        let detail = malformed_detail(parse(serde_json::json!([orphan])));
        assert!(
            detail.contains("duplicate") && detail.contains("no `update`"),
            "{detail}"
        );
    }

    #[test]
    fn signals_record_keys_duplicates_on_update_not_on_bytes() {
        // Two different updates whose entries carry the same signal bytes are
        // two first announcements, not a repeat: the rule keys on `update`.
        let signals = parse(serde_json::json!([
            entry(Some(1), 0xa1, 300, 0x11, 330),
            entry(Some(2), 0xa2, 305, 0x11, 330),
        ]))
        .expect("equal bytes under different updates are not duplicates");
        assert!(signals.entries.iter().all(|e| !e.duplicate));
    }

    #[test]
    fn signals_record_refuses_an_entry_with_neither_update_nor_cohort() {
        let detail = malformed_detail(parse(serde_json::json!([entry(
            None, 0xa1, 300, 0x11, 330
        )])));
        assert!(
            detail.contains("`update`") && detail.contains("`cohort`"),
            "names both members: {detail}"
        );
    }

    /// A genesis document declaring a Singleton beacon and one of `kind`.
    pub(crate) fn genesis_with_beacon(kind: &str) -> Value {
        serde_json::json!({
            "id": REGTEST_DID,
            "service": [
                { "id": "#a", "type": "SingletonBeacon", "serviceEndpoint": "bitcoin:x" },
                { "id": "#b", "type": kind, "serviceEndpoint": "bitcoin:y" },
            ],
        })
    }

    /// Write a set announcing through a CAS Beacon under `root/id`: its genesis
    /// document (in other.json) declares a CAS Beacon `#b`, its one cohort
    /// entry names that beacon and carries the signal bytes `0x7c…`, and its
    /// sidecar is empty, so its resolve needs the CAS Announcement those bytes
    /// name.
    pub(crate) fn write_cas_cohort_set(root: &Path, id: &str, output: Value) {
        let mut member = cohort_entry(0xc1);
        member["beaconId"] = serde_json::json!(format!("{REGTEST_DID}#b"));
        write_set(
            root,
            id,
            Some(serde_json::json!([member])),
            Some(serde_json::json!({})),
            output,
            Some(serde_json::json!({ "genesisDocument": genesis_with_beacon("CASBeacon") })),
        );
    }

    #[test]
    fn load_in_accepts_a_cas_genesis_beacon_and_a_cohort_entry() {
        let root = scratch_suite("cas-cohort");
        let mut member = entry(Some(1), 0xa1, 300, 0x11, 310);
        member["cohort"] = serde_json::json!({ "id": "cas-09", "members": ["a", "b"] });

        // Once in other.json with a positive outcome, once in the sidecar with
        // an expected error.
        let in_other = "regtest/x1/qcasother";
        write_set(
            &root,
            in_other,
            Some(serde_json::json!([member.clone()])),
            None,
            positive_output(),
            Some(serde_json::json!({ "genesisDocument": genesis_with_beacon("CASBeacon") })),
        );
        let in_sidecar = "regtest/x1/qcasside";
        write_set(
            &root,
            in_sidecar,
            Some(serde_json::json!([member])),
            Some(serde_json::json!({ "genesisDocument": genesis_with_beacon("CASBeacon") })),
            error_output("INVALID_DID_UPDATE"),
            None,
        );

        for id in [in_other, in_sidecar] {
            let target =
                load_in(&root, id).unwrap_or_else(|e| panic!("{id}: a CAS cohort set loads: {e}"));
            let [entry] = target.signals.entries.as_slice() else {
                panic!("{id}: one entry, got {:?}", target.signals.entries);
            };
            assert_eq!(entry.cohort.as_deref(), Some("cas-09"), "{id}");
            assert_eq!(entry.update, Some(1), "{id}");
        }
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_in_accepts_an_smt_genesis_beacon_and_a_cohort_entry() {
        let root = scratch_suite("smt-cohort");
        let mut member = entry(Some(1), 0xa1, 300, 0x11, 310);
        member["cohort"] = serde_json::json!({ "id": "smt-11", "members": ["a", "b"] });

        // Once in other.json with a positive outcome, once in the sidecar with
        // an expected error.
        let in_other = "regtest/x1/qsmtother";
        write_set(
            &root,
            in_other,
            Some(serde_json::json!([member.clone()])),
            None,
            positive_output(),
            Some(serde_json::json!({ "genesisDocument": genesis_with_beacon("SMTBeacon") })),
        );
        let in_sidecar = "regtest/x1/qsmtside";
        write_set(
            &root,
            in_sidecar,
            Some(serde_json::json!([member])),
            Some(serde_json::json!({ "genesisDocument": genesis_with_beacon("SMTBeacon") })),
            error_output("MISSING_UPDATE_DATA"),
            None,
        );

        for id in [in_other, in_sidecar] {
            let target =
                load_in(&root, id).unwrap_or_else(|e| panic!("{id}: an SMT cohort set loads: {e}"));
            let [entry] = target.signals.entries.as_slice() else {
                panic!("{id}: one entry, got {:?}", target.signals.entries);
            };
            assert_eq!(entry.cohort.as_deref(), Some("smt-11"), "{id}");
            assert_eq!(entry.update, Some(1), "{id}");
        }
        assert_eq!(
            load_in(&root, in_sidecar)
                .expect("the sidecar set loads")
                .expected,
            ExpectedOutcome::Error {
                code: "MISSING_UPDATE_DATA".to_string()
            }
        );
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_in_reads_an_expected_error() {
        // The withheld-update shape: update present, a sidecar carrying only
        // the genesis document, and an expected error.
        let root = scratch_suite("negative");
        let id = "regtest/x1/qn05miss";
        write_set(
            &root,
            id,
            Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
            Some(serde_json::json!({ "genesisDocument": { "id": REGTEST_DID, "service": [] } })),
            error_output("MISSING_UPDATE_DATA"),
            None,
        );

        let target = load_in(&root, id).expect("a negative set loads");
        assert_eq!(
            target.expected,
            ExpectedOutcome::Error {
                code: "MISSING_UPDATE_DATA".to_string()
            }
        );
        assert_eq!(target.expected.confirmations(), None);
        assert!(target.sidecar.get("updates").is_none());
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_in_accepts_an_absent_sidecar_and_one_without_updates() {
        let root = scratch_suite("sidecars");
        let absent = "regtest/k1/qabsent";
        write_set(
            &root,
            absent,
            Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
            None,
            positive_output(),
            None,
        );
        assert_eq!(
            load_in(&root, absent)
                .expect("an absent sidecar loads")
                .sidecar,
            serde_json::json!({})
        );

        let empty = "regtest/k1/qempty";
        write_set(
            &root,
            empty,
            Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
            Some(serde_json::json!({})),
            positive_output(),
            None,
        );
        assert_eq!(
            load_in(&root, empty)
                .expect("a sidecar without updates loads")
                .sidecar,
            serde_json::json!({})
        );

        let scalar = "regtest/k1/qscalar";
        write_set(
            &root,
            scalar,
            Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
            Some(serde_json::json!("nope")),
            positive_output(),
            None,
        );
        assert!(matches!(
            load_in(&root, scalar),
            Err(TargetError::MalformedFixture { .. })
        ));
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn load_from_reads_signals_when_an_allow_listed_vector_ships_them() {
        let root = scratch_suite("allow-listed");
        let id = "regtest/k1/qgph7nre";
        write_set(
            &root,
            id,
            None,
            Some(serde_json::json!({ "updates": [] })),
            positive_output(),
            None,
        );
        assert!(
            matches!(load_from(&root, id), Err(TargetError::NoSignals { .. })),
            "an allow-listed set is read through the one loader, which needs signals.json"
        );

        std::fs::write(
            root.join(id).join("signals.json"),
            serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)]).to_string(),
        )
        .expect("signals.json is writable");
        let target = load_from(&root, id).expect("the allow-listed set loads");
        assert_eq!(
            target.signals.recorded_tip, 310,
            "a set that ships signals.json carries its record"
        );
        assert_eq!(target.expected.confirmations(), Some(11));

        std::fs::write(
            root.join(id).join("resolve/output.json"),
            error_output("INVALID_DID_UPDATE").to_string(),
        )
        .expect("the output is writable");
        let target = load_from(&root, id).expect("an allow-listed negative set loads");
        assert_eq!(
            target.expected,
            ExpectedOutcome::Error {
                code: "INVALID_DID_UPDATE".to_string()
            }
        );
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    /// Add `resolutionOptions.{option}` to the main input of `root/id`.
    fn set_main_option(root: &Path, id: &str, option: &str, value: Value) {
        let path = root.join(id).join("resolve/input.json");
        let mut input: Value = serde_json::from_str(
            &std::fs::read_to_string(&path).expect("the main input was written"),
        )
        .expect("the main input is JSON");
        input["resolutionOptions"][option] = value;
        std::fs::write(&path, input.to_string()).expect("the main input is writable");
    }

    #[test]
    fn both_loaders_refuse_a_target_condition_or_depth_on_the_main_input() {
        let root = scratch_suite("target-options");
        for (n, (option, value)) in [
            ("versionId", serde_json::json!("2")),
            ("versionTime", serde_json::json!("2026-09-21T07:07:00Z")),
            ("minConf", serde_json::json!(1)),
        ]
        .into_iter()
        .enumerate()
        {
            let set = format!("regtest/k1/qoption{n}");
            write_set(
                &root,
                &set,
                Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
                Some(serde_json::json!({})),
                positive_output(),
                None,
            );
            load_in(&root, &set).expect("the set loads before the option is added");
            set_main_option(&root, &set, option, value.clone());
            match load_in(&root, &set) {
                Err(TargetError::MalformedFixture { detail, .. }) => {
                    assert!(
                        detail.contains(&format!("resolutionOptions.{option}"))
                            && detail.contains("does not yet capture")
                            && detail.contains("extended"),
                        "the refusal names the option as a capture limitation: {detail}"
                    );
                    assert!(
                        !detail.contains("resolve/NN/"),
                        "the refusal does not blame the set's layout: {detail}"
                    );
                }
                other => panic!("{option}: expected a refusal, got {other:?}"),
            }

            let allow_listed = "regtest/k1/qgph7nre";
            write_set(
                &root,
                allow_listed,
                Some(serde_json::json!([entry(Some(1), 0xa1, 300, 0x11, 310)])),
                Some(serde_json::json!({ "updates": [] })),
                positive_output(),
                None,
            );
            set_main_option(&root, allow_listed, option, value);
            assert!(
                matches!(
                    load_from(&root, allow_listed),
                    Err(TargetError::MalformedFixture { ref detail, .. })
                        if detail.contains(&format!("resolutionOptions.{option}"))
                ),
                "{option}: the allow-listed loader refuses it too"
            );
        }
        std::fs::remove_dir_all(&root).expect("scratch suite root is removable");
    }

    #[test]
    fn every_drivable_target_carries_its_signals_record() {
        if !test_suite_present() {
            return;
        }
        let mut resolved = 0usize;
        let mut error = 0usize;
        for id in DRIVABLE_VECTORS {
            let target = load(id).unwrap_or_else(|e| panic!("{id} loads: {e}"));
            assert!(
                !target.signals.entries.is_empty(),
                "{id} (expecting {:?}) must carry its signals record",
                target.expected
            );
            if matches!(target.expected, ExpectedOutcome::Resolved { .. }) {
                resolved += 1;
            } else if matches!(target.expected, ExpectedOutcome::Error { .. }) {
                error += 1;
            }
        }
        eprintln!("drivable targets: {resolved} resolved, {error} expecting an error");
        assert!(
            resolved > 0,
            "no drivable target expects a resolved document"
        );
        assert!(error > 0, "no drivable target expects an error");
        assert_eq!(resolved + error, DRIVABLE_VECTORS.len());
    }

    /// Every target error prints a one-line message of its own. The `match` in
    /// `variant_name` forces an arm for a new variant, not a sample; the count
    /// below is raised by hand with each new sample, and
    /// `every_error_variant_has_an_explicit_message` (in main.rs) catches a
    /// variant with no `#[error]` whether or not it has a sample here.
    #[test]
    fn every_target_error_message_is_one_plain_line() {
        fn variant_name(e: &TargetError) -> &'static str {
            match e {
                TargetError::NotDrivable { .. } => "NotDrivable",
                TargetError::InvalidVectorId { .. } => "InvalidVectorId",
                TargetError::NoSignals { .. } => "NoSignals",
                TargetError::MissingFixture { .. } => "MissingFixture",
                TargetError::UnparseableFixture { .. } => "UnparseableFixture",
                TargetError::MalformedFixture { .. } => "MalformedFixture",
                TargetError::UnclassifiedBeacon { .. } => "UnclassifiedBeacon",
                TargetError::Identifier { .. } => "Identifier",
                TargetError::UnannouncedVersion { .. } => "UnannouncedVersion",
                TargetError::ConfirmationsAboveRecord { .. } => "ConfirmationsAboveRecord",
                TargetError::ConfirmationsAtGenesis { .. } => "ConfirmationsAtGenesis",
                TargetError::UnknownNetwork(_) => "UnknownNetwork",
                TargetError::Endpoint { .. } => "Endpoint",
                TargetError::CredentialInEndpoint { .. } => "CredentialInEndpoint",
            }
        }

        let vector = || "regtest/k1/x".to_string();
        let path = || "/tmp/k".to_string();
        let samples: Vec<(TargetError, &str)> = vec![
            (
                TargetError::NotDrivable {
                    vector: vector(),
                    drivable: "regtest/k1/y".to_string(),
                },
                "regtest/k1/x: not a vector this tool captures. The drivable set is: \
                 regtest/k1/y. Capture is scoped to what the resolver can replay",
            ),
            (
                TargetError::InvalidVectorId {
                    vector: "regtest/k1/X".to_string(),
                },
                "regtest/k1/X: is not a set id of the form `<network>/<k1|x1>/<id>` (lowercase \
                 letters and digits in the last segment); pass the id as it appears under the \
                 suite root",
            ),
            (
                TargetError::NoSignals { vector: vector() },
                "regtest/k1/x: ships no signals.json, so it records no Beacon Signal for the \
                 capture to check the chain against — this tool captures only sets that carry \
                 one",
            ),
            (
                TargetError::MissingFixture {
                    vector: vector(),
                    path: path(),
                    source: std::io::Error::other("gone"),
                },
                "regtest/k1/x: could not read /tmp/k — run `git submodule update --init \
                 --recursive` if the test-suite submodule is absent, or check whether the vector \
                 was renamed upstream",
            ),
            (
                TargetError::UnparseableFixture {
                    vector: vector(),
                    path: path(),
                    source: serde_json::from_str::<serde_json::Value>("{").expect_err("truncated"),
                },
                "regtest/k1/x: /tmp/k is not valid JSON",
            ),
            (
                TargetError::MalformedFixture {
                    vector: vector(),
                    path: path(),
                    detail: "no `did`".to_string(),
                },
                "regtest/k1/x: /tmp/k is unusable: no `did`",
            ),
            (
                TargetError::UnclassifiedBeacon {
                    vector: vector(),
                    path: path(),
                    index: 2,
                    beacon_id: "did:btcr2:x#b".to_string(),
                },
                "regtest/k1/x: /tmp/k: entry 2 is a cohort signal on beacon `did:btcr2:x#b`, \
                 which no genesis document of the set declares — this tool reads a cohort \
                 beacon's type from the genesis document only (other.json or the sidecar) and \
                 does not classify a beacon an update adds, so it cannot derive what the set \
                 reads from CAS; the set itself may be valid",
            ),
            (
                TargetError::Identifier {
                    vector: vector(),
                    did: "did:btcr2:x".to_string(),
                    source: did_btcr2::error::Btcr2Error::invalid_did("x"),
                },
                "regtest/k1/x: `did:btcr2:x` is not a valid did:btcr2 identifier",
            ),
            (
                TargetError::UnannouncedVersion {
                    vector: vector(),
                    version_id: 2,
                    update: 1,
                },
                "regtest/k1/x: the set resolves to version 2, but its signals.json records no \
                 announcement of update 1, which produced that version — the confirmations \
                 cannot be derived from the record, so the set is refused; report it upstream",
            ),
            (
                TargetError::ConfirmationsAboveRecord {
                    vector: vector(),
                    stated: 9,
                    derived: 3,
                    recorded_tip: 215,
                    height: 213,
                },
                "regtest/k1/x: the set states 9 confirmations, but its signals.json gives 3 at \
                 its recordedTip 215 (announcing block 213) — a count at a tip can be no more \
                 than that, so the set is refused; report it upstream",
            ),
            (
                TargetError::ConfirmationsAtGenesis {
                    vector: vector(),
                    stated: 1,
                },
                "regtest/k1/x: the set resolves to its genesis version and states 1 \
                 confirmations, but a resolve that applies no update reports 0 — the set is \
                 refused; report it upstream",
            ),
            (
                TargetError::UnknownNetwork("bogus".to_string()),
                "unknown network `bogus`: expected mainnet, signet, regtest, mutinynet, testnet, \
                 testnet3 or testnet4",
            ),
            (
                TargetError::Endpoint {
                    network: "regtest".to_string(),
                    source: did_btcr2_client::Error::UnknownNetwork("bogus".to_string()),
                },
                "regtest: no Esplora endpoint could be resolved — pass --esplora-url with the \
                 base URL of an endpoint serving this chain",
            ),
            (
                TargetError::CredentialInEndpoint {
                    part: CredentialPart::Userinfo,
                },
                "--esplora-url carries a userinfo component, and every capture and minting \
                 session records its base URL verbatim into a fixture this repository commits \
                 and into the state file beside it — so a credential in the endpoint would be \
                 published. Pass the base URL alone (scheme, host, port and path) and supply the \
                 credential another way, such as a local proxy that adds it",
            ),
            (
                TargetError::CredentialInEndpoint {
                    part: CredentialPart::Query,
                },
                "--esplora-url carries a query string, and every capture and minting session \
                 records its base URL verbatim into a fixture this repository commits and into \
                 the state file beside it — so a credential in the endpoint would be published. \
                 Pass the base URL alone (scheme, host, port and path) and supply the credential \
                 another way, such as a local proxy that adds it",
            ),
            (
                TargetError::CredentialInEndpoint {
                    part: CredentialPart::AtAfterHost,
                },
                "--esplora-url carries an `@` after the host, and every capture and minting \
                 session records its base URL verbatim into a fixture this repository commits \
                 and into the state file beside it — so a credential in the endpoint would be \
                 published. Pass the base URL alone (scheme, host, port and path) and supply the \
                 credential another way, such as a local proxy that adds it",
            ),
        ];

        let names: BTreeSet<&str> = samples.iter().map(|(e, _)| variant_name(e)).collect();
        assert_eq!(names.len(), 14, "one sample per variant: {names:?}");
        for (error, expected) in &samples {
            crate::assert_plain_line(&error.to_string(), expected);
        }
    }

    /// Each part a credential screen names renders as the phrase a refusal
    /// puts after "carries", and none quotes a value.
    #[test]
    fn every_credential_part_renders_its_phrase() {
        fn variant_name(part: CredentialPart) -> &'static str {
            match part {
                CredentialPart::Userinfo => "Userinfo",
                CredentialPart::Query => "Query",
                CredentialPart::AtAfterHost => "AtAfterHost",
                CredentialPart::AtInName => "AtInName",
            }
        }
        let samples = [
            (CredentialPart::Userinfo, "a userinfo component"),
            (CredentialPart::Query, "a query string"),
            (CredentialPart::AtAfterHost, "an `@` after the host"),
            (CredentialPart::AtInName, "an `@`"),
        ];
        let names: BTreeSet<&str> = samples.iter().map(|(p, _)| variant_name(*p)).collect();
        assert_eq!(names.len(), 4, "one sample per variant: {names:?}");
        for (part, expected) in samples {
            crate::assert_plain_line(&part.to_string(), expected);
        }
    }
}
