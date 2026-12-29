//! The captured chain fixtures: their lists, the reader and its checks of
//! `signals.json`, and the announcements and confirmations read from them.

use super::*;
use esploda::esplora::{Status, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// Every captured chain fixture committed to this repository.
///
/// Written down on purpose, unlike the `test-suite/` vectors, which are
/// discovered: a fixture that vanished from disk would simply stop being walked
/// by a directory scan, which is the silent-coverage-loss this whole module
/// exists to prevent. Listing them makes a deletion fail by name.
pub(crate) const ALL_CHAIN_FIXTURES: &[&str] = &[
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
    "minted/clean-rotating-beacons",
    "minted/late-publishing-fork",
];

/// Every captured chain fixture of a synthetic corpus, as `(corpus, set id,
/// source capture)`: the corpus under `fixtures/layout/`, the set whose chain
/// snapshot it is, and the [`ALL_CHAIN_FIXTURES`] capture it was copied from.
///
/// Written down for the same reason as [`ALL_CHAIN_FIXTURES`]: a deletion
/// fails by name. The source column is what keeps the copy honest — the copy
/// must equal its source on everything the chain says, so no chain data in a
/// synthetic corpus is invented.
pub(crate) const SYNTHETIC_CHAIN_FIXTURES: &[(&str, &str, &str)] = &[
    (
        "options",
        "mutinynet/k1/q5pew2jc",
        "minted/clean-rotating-beacons",
    ),
    (
        "late-code",
        "regtest/k1/qgph42l3",
        "minted/late-publishing-fork",
    ),
    (
        "withheld",
        "regtest/k1/qgph42l3",
        "minted/late-publishing-fork",
    ),
];

/// Chain copies of a synthetic corpus read at an EARLIER tip than their source,
/// as `(corpus, set id, source capture, tip)`.
///
/// Such a copy is what a capture pinned to `recordedTip = tip` would have
/// written, provided every transaction the source recorded confirmed at or
/// below `tip`: the address histories, blocks and signals are then the same,
/// and only `tip_height` differs. A test holds each copy to exactly that, and
/// its set's `signals.json` to `recordedTip = tip`.
pub(crate) const SYNTHETIC_CHAIN_FIXTURES_AT_EARLIER_TIP: &[(&str, &str, &str, u32)] = &[(
    "below-min-conf",
    "mutinynet/k1/q5pew2jc",
    "minted/clean-rotating-beacons",
    3_443_748,
)];

/// One captured chain snapshot: what the beacon addresses returned, the tip they
/// were read against, and the signals found in them.
#[derive(Debug, serde::Deserialize)]
pub(crate) struct ChainFixture {
    /// The set the capture was taken for, e.g. `regtest/k1/qgph7nre` or
    /// `minted/clean-rotating-beacons`; names the fixture in reader panics.
    pub(crate) vector: String,
    /// The Esplora endpoint the snapshot was read from. Recorded, not used as a
    /// routing key: replay keys on the ADDRESS, because the resolver builds its
    /// request URIs from its own `rpc_host`.
    pub(crate) endpoint: String,
    /// The chain the snapshot came from. Read, never assumed: each rung of the
    /// minting ladder re-mints the minted fixtures on a different network.
    pub(crate) network: String,
    pub(crate) tip_height: u32,
    pub(crate) signals: Vec<CapturedSignal>,
    /// A key present with an empty vector means captured-and-empty; a key ABSENT
    /// means never captured, and only the latter is a replay failure.
    pub(crate) addresses: BTreeMap<String, Vec<Transaction>>,
    /// The DID the capture resolved.
    #[serde(default)]
    pub(crate) did: Option<String>,
    /// Minted scenarios only.
    #[serde(default)]
    pub(crate) sidecar: Option<serde_json::Value>,
    /// Minted scenarios only.
    #[serde(default)]
    pub(crate) expected: Option<serde_json::Value>,
    /// `GET /block/{hash}` bodies keyed by block hash, present only when a
    /// replay needs a block's mediantime (an update proof carrying `expires`).
    #[serde(default)]
    pub(crate) blocks: BTreeMap<String, serde_json::Value>,
}

/// One beacon signal found in a captured snapshot: which address announced it,
/// in which transaction and block, and the update hash it pushed.
///
/// DERIVED from [`ChainFixture::addresses`] at capture time and committed next
/// to its source; [`assert_signals_consistent`] re-derives it on every read.
#[derive(Debug, serde::Deserialize)]
pub(crate) struct CapturedSignal {
    pub(crate) address: String,
    pub(crate) txid: String,
    pub(crate) block_height: u32,
    pub(crate) block_time: i64,
    pub(crate) update_hash: String,
}

/// A group of sets whose announcements share one aggregated Beacon Signal.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct Cohort {
    /// The cohort's own name, e.g. `"cas-09"`.
    pub(crate) id: String,
    /// The scenario ids (`other.json.scenarioId`) of every member set,
    /// including the set this entry belongs to.
    pub(crate) members: Vec<String>,
}

/// One entry of a set's `signals.json`: a Beacon Signal on chain that belongs
/// to this set.
///
/// Members upstream adds later are ignored rather than rejected: the file is
/// extended additively.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignalEntry {
    /// The 1-based update step this signal announces, `update/{NN}`. Absent on
    /// an entry that announces no update of this set — a cohort member whose
    /// share of the aggregated signal carries no update of its own — which
    /// must then name its `cohort`.
    #[serde(default)]
    pub(crate) update: Option<u64>,
    /// A later announcement of an update an earlier entry already announced.
    #[serde(default)]
    pub(crate) duplicate: bool,
    /// The beacon service, as `{did}#{service id}`.
    pub(crate) beacon_id: String,
    /// The beacon address the signal was spent to.
    pub(crate) address: String,
    /// The signalling transaction, 64 lowercase hex.
    pub(crate) txid: String,
    /// The height of the block confirming it.
    pub(crate) block_height: u32,
    /// The hash of the block confirming it, 64 lowercase hex.
    pub(crate) block_hash: String,
    /// That block's header time.
    pub(crate) block_time: i64,
    /// That block's median time past.
    pub(crate) mediantime: i64,
    /// The 32 signal bytes the transaction's last output pushes, 64 lowercase
    /// hex.
    pub(crate) signal_bytes: String,
    /// The chain tip the set's expected outputs were recorded against.
    pub(crate) recorded_tip: u32,
    /// The cohort this signal is shared with, when it is aggregated.
    #[serde(default)]
    pub(crate) cohort: Option<Cohort>,
}

/// A set's `signals.json`: the upstream record of every Beacon Signal of the
/// set, and the tip its expected outputs were recorded against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Signals {
    /// The `recordedTip` every entry agrees on: the chain tip the set's
    /// expected outputs (their `confirmations` in particular) were recorded
    /// against.
    pub(crate) recorded_tip: u32,
    /// The entries, in file order.
    pub(crate) entries: Vec<SignalEntry>,
}

/// True for 64 lowercase hex characters: a txid, a block hash, 32 signal bytes.
fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse and validate a set's `signals.json` against the update steps the set
/// ships. `ctx` names the file in every message.
///
/// The file is a bare array of entries, at least one, all agreeing on
/// `recordedTip`, none with a `blockHeight` above it. An entry's `update` N,
/// when present, must name an update step the set has — `update/{NN}` in a
/// numbered layout, or N = 1 for a flat `update/` — and an entry without
/// `update` must name its `cohort`. The `txid`, `blockHash` and `signalBytes`
/// are 64 lowercase hex, and no two entries share a `txid`.
///
/// Duplicates are keyed on `update` alone: an entry repeating an earlier
/// entry's `update` must set `duplicate: true`, push the same `signalBytes`,
/// and sit in a strictly higher block. `duplicate: true` on a first
/// announcement, or on an entry without `update`, is an error. Entries without
/// `update` are never duplicates of one another. The capture tool reads the
/// same file with the same keying.
pub(crate) fn parse_signals(
    raw: &str,
    ctx: &str,
    layout: &UpdateLayout,
) -> Result<Signals, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("{ctx}: not valid JSON: {e}"))?;
    let Some(array) = value.as_array() else {
        return Err(format!(
            "{ctx}: signals.json must be a bare array of signal entries, got {}",
            match value {
                serde_json::Value::Object(_) => "an object",
                _ => "a scalar",
            }
        ));
    };
    if array.is_empty() {
        return Err(format!(
            "{ctx}: signals.json holds no entry, so it records no recordedTip — a set with no \
             Beacon Signal ships no signals.json"
        ));
    }

    let mut entries = Vec::with_capacity(array.len());
    for (index, raw_entry) in array.iter().enumerate() {
        let entry: SignalEntry = serde_json::from_value(raw_entry.clone())
            .map_err(|e| format!("{ctx}: entry {index} is not a signal entry: {e}"))?;
        entries.push(entry);
    }

    let recorded_tip = entries[0].recorded_tip;
    if let Some((index, entry)) = entries
        .iter()
        .enumerate()
        .find(|(_, e)| e.recorded_tip != recorded_tip)
    {
        return Err(format!(
            "{ctx}: entry {index} records recordedTip {} but entry 0 records {recorded_tip} — \
             every entry of one file is recorded against the same tip",
            entry.recorded_tip
        ));
    }
    if let Some((index, entry)) = entries
        .iter()
        .enumerate()
        .find(|(_, e)| e.block_height > recorded_tip)
    {
        return Err(format!(
            "{ctx}: entry {index} records blockHeight {} above the recordedTip {recorded_tip} — \
             a signal the set records was confirmed at or below the tip it was recorded \
             against",
            entry.block_height
        ));
    }

    let mut first_announcement: BTreeMap<u64, usize> = BTreeMap::new();
    let mut first_txid: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        for (member, value) in [
            ("txid", &entry.txid),
            ("blockHash", &entry.block_hash),
            ("signalBytes", &entry.signal_bytes),
        ] {
            if !is_hex64(value) {
                return Err(format!(
                    "{ctx}: entry {index} {member} must be 64 lowercase hex characters, got \
                     {value:?}"
                ));
            }
        }
        if let Some(first) = first_txid.insert(&entry.txid, index) {
            return Err(format!(
                "{ctx}: entries {first} and {index} both record transaction {} — one \
                 transaction carries one Beacon Signal, so it has one entry; a repeated \
                 announcement is a later transaction",
                entry.txid
            ));
        }

        let Some(update) = entry.update else {
            if entry.cohort.is_none() {
                return Err(format!(
                    "{ctx}: entry {index} carries neither `update` nor `cohort` — an entry \
                     announcing no update step of this set must name the cohort it shares a \
                     signal with"
                ));
            }
            if entry.duplicate {
                return Err(format!(
                    "{ctx}: entry {index} sets `duplicate` but carries no `update` — only a \
                     repeated announcement of an update step can be a duplicate"
                ));
            }
            continue;
        };

        let has_step = match layout {
            UpdateLayout::None => false,
            UpdateLayout::Flat => update == 1,
            UpdateLayout::Numbered(steps) => steps.iter().any(|s| s.parse::<u64>() == Ok(update)),
        };
        if !has_step {
            return Err(format!(
                "{ctx}: entry {index} announces update {update}, but the set has no \
                 `update/{update:02}` step"
            ));
        }

        match first_announcement.get(&update) {
            None => {
                if entry.duplicate {
                    return Err(format!(
                        "{ctx}: entry {index} sets `duplicate` on the first announcement of \
                         update {update}"
                    ));
                }
                first_announcement.insert(update, index);
            }
            Some(&first) => {
                let original = &entries[first];
                if !entry.duplicate {
                    return Err(format!(
                        "{ctx}: entry {index} announces update {update} again (entry {first} \
                         announced it first) without `duplicate: true`"
                    ));
                }
                if entry.signal_bytes != original.signal_bytes {
                    return Err(format!(
                        "{ctx}: entry {index} is a duplicate of entry {first} but pushes \
                         signalBytes {} instead of {}",
                        entry.signal_bytes, original.signal_bytes
                    ));
                }
                if entry.block_height <= original.block_height {
                    return Err(format!(
                        "{ctx}: entry {index} is a duplicate of entry {first} at blockHeight {}, \
                         not above the first announcement's {}",
                        entry.block_height, original.block_height
                    ));
                }
            }
        }
    }

    Ok(Signals {
        recorded_tip,
        entries,
    })
}

/// Check every cohort the discovered sets record.
///
/// Each member scenario id of a cohort must be the `other.json.scenarioId` of
/// exactly one set on the same network, and that set's own `signals.json` must
/// record the same cohort id in the same transaction. Structure only: the
/// aggregated signal is not replayed.
pub(crate) fn check_cohorts(vectors: &[Vector]) -> Result<(), String> {
    for vector in vectors {
        let Some(signals) = &vector.signals else {
            continue;
        };
        for entry in &signals.entries {
            let Some(cohort) = &entry.cohort else {
                continue;
            };
            for member in &cohort.members {
                let matches: Vec<&Vector> = vectors
                    .iter()
                    .filter(|other| {
                        other.network_dir == vector.network_dir
                            && other.scenario_id.as_deref() == Some(member.as_str())
                    })
                    .collect();
                let [partner] = matches[..] else {
                    let ids: Vec<&str> = matches.iter().map(|v| v.id.as_str()).collect();
                    return Err(format!(
                        "{}: cohort `{}` names member `{member}`, which matches {} set(s) on \
                         {} by other.json.scenarioId (exactly one is required): {ids:?}",
                        vector.id,
                        cohort.id,
                        matches.len(),
                        vector.network_dir
                    ));
                };
                let recorded = partner.signals.iter().flat_map(|s| &s.entries).any(|e| {
                    e.txid == entry.txid && e.cohort.as_ref().is_some_and(|c| c.id == cohort.id)
                });
                if !recorded {
                    return Err(format!(
                        "{}: cohort `{}` member `{member}` ({}) records no signals.json entry for \
                         that cohort in transaction {}",
                        vector.id, cohort.id, partner.id, entry.txid
                    ));
                }
            }
        }
    }
    Ok(())
}

impl ChainFixture {
    /// The signal carrying the most-recently-applied update — the one
    /// `Resolver::terminal_state` computes `confirmations` from, through the
    /// `current_block_height` that `Resolver::apply_signals` sets.
    ///
    /// The signal announcing the update with the highest `targetVersionId`, the
    /// lowest block among them where it was announced more than once. That is
    /// the block the resolver measures from only because
    /// [`assert_version_and_height_agree`] holds on every fixture read: every
    /// announcement of the last update sits in one block, at or above every
    /// other announcement. Without that, a lower announcement on a beacon added
    /// by a later update would be below the `current_block_height` the beacon is
    /// scanned at, Find Beacon Signals would not find it, and the resolver would
    /// measure from a higher block. The capture gate (`validate_signals` in the
    /// chain-capture crate) does not check this rule: it matches the chain
    /// against the set's `signals.json` exactly and reads nothing from the
    /// sidecar. The rule is enforced only here, on fixture read, by
    /// [`assert_version_and_height_agree`].
    ///
    /// A fixture that carries no sidecar of its own (every vendor row: the
    /// sidecar lives in the test-suite tree) falls back to the highest block.
    /// [`assert_signals_consistent`] requires the two rules to agree on every
    /// fixture that can be checked, so the fallback is never a different answer —
    /// and a fixture where they diverged would fail as a fixture problem rather
    /// than as a resolver one.
    pub(crate) fn latest_signal(&self) -> Option<&CapturedSignal> {
        match self.applied_update_hash() {
            Some(hash) => self
                .signals
                .iter()
                .filter(|signal| signal.update_hash == hash)
                .min_by_key(|signal| signal.block_height),
            None => self.signals.iter().max_by_key(|signal| signal.block_height),
        }
    }

    /// The announcement hash of the sidecar update with the highest
    /// `targetVersionId`, when this fixture carries its own sidecar.
    ///
    /// The hash is recomputed here — JCS then SHA-256 over the full signed
    /// update, through the core's own `Update` — rather than read from
    /// `signals`, so the pairing of "which update is last" with "which signal
    /// announced it" is derived from the update itself.
    pub(super) fn applied_update_hash(&self) -> Option<String> {
        let updates = self.sidecar.as_ref()?.get("updates")?.as_array()?;
        let (_, last) = updates
            .iter()
            .enumerate()
            .max_by_key(|(index, update)| self.sidecar_target_version(*index, update))?;
        let parsed = crate::Update::from_json_value(last.clone()).ok()?;
        Some(hex::encode(parsed.json_document_hash().as_bytes()))
    }

    /// `(announcement hash, targetVersionId)` for every sidecar update this
    /// fixture carries, hashed the same way as [`Self::applied_update_hash`].
    /// Empty when the fixture has no sidecar of its own. Every update's
    /// `targetVersionId` is read strictly first; an update the core cannot
    /// parse is then left out, because no signal can announce it.
    pub(super) fn sidecar_update_versions(&self) -> Vec<(String, u64)> {
        let Some(updates) = self
            .sidecar
            .as_ref()
            .and_then(|sidecar| sidecar.get("updates"))
            .and_then(serde_json::Value::as_array)
        else {
            return Vec::new();
        };
        updates
            .iter()
            .enumerate()
            .filter_map(|(index, update)| {
                let version = self.sidecar_target_version(index, update);
                let parsed = crate::Update::from_json_value(update.clone()).ok()?;
                Some((hex::encode(parsed.json_document_hash().as_bytes()), version))
            })
            .collect()
    }

    /// `sidecar.updates[index].targetVersionId`, read strictly: anything but
    /// a non-negative JSON integer, including a missing member, panics by
    /// fixture and index.
    fn sidecar_target_version(&self, index: usize, update: &serde_json::Value) -> u64 {
        update_version_number(
            update
                .get("targetVersionId")
                .unwrap_or(&serde_json::Value::Null),
            &format!("{} sidecar.updates[{index}].targetVersionId", self.vector),
        )
    }

    /// The minimum `block_time` across the signals — the anchor for a
    /// `versionTime` probe that must land BEFORE the first update.
    pub(crate) fn earliest_block_time(&self) -> Option<i64> {
        self.signals.iter().map(|signal| signal.block_time).min()
    }

    /// The hash of the block confirming each captured signal, read off the
    /// address body the signal was scanned from.
    pub(crate) fn signal_block_hashes(&self) -> BTreeSet<String> {
        self.signals
            .iter()
            .filter_map(|signal| {
                self.addresses
                    .get(&signal.address)?
                    .iter()
                    .find(|tx| tx.txid.to_string() == signal.txid)
                    .and_then(|tx| match &tx.status {
                        Status::Confirmed { block_hash, .. } => Some(block_hash.to_string()),
                        Status::Unconfirmed => None,
                    })
            })
            .collect()
    }

    /// The earliest `mediantime` among the blocks confirming the captured
    /// signals, or the first such block the fixture holds no `/block/{hash}`
    /// body for. A `versionTime` probe is a comparison against these
    /// mediantimes, so a fixture missing one cannot host the probe.
    pub(crate) fn earliest_signal_mediantime(&self) -> Result<i64, String> {
        let mut earliest: Option<i64> = None;
        for hash in self.signal_block_hashes() {
            let mediantime = self
                .blocks
                .get(&hash)
                .and_then(|body| body["mediantime"].as_i64())
                .ok_or(hash)?;
            earliest = Some(earliest.map_or(mediantime, |e| e.min(mediantime)));
        }
        earliest.ok_or_else(|| "no captured signal".to_string())
    }
}

/// The command that (re)produces the fixture for `vector_id`, for the panic
/// messages. Vendor vectors are captured off a chain; the two minted scenarios
/// are published onto one first.
fn chain_capture_command(vector_id: &str) -> String {
    let network = vector_id.split('/').next().unwrap_or(vector_id);
    if network == "minted" {
        let scenario = match vector_id {
            "minted/clean-rotating-beacons" => "clean",
            "minted/late-publishing-fork" => "poisoned",
            _ => "clean | poisoned",
        };
        format!("cargo run -p chain-capture -- mint --scenario {scenario} --network <net>")
    } else {
        format!("cargo run -p chain-capture -- capture --network {network} --vector {vector_id}")
    }
}

/// Re-derive every `signals` entry from `addresses` and require agreement.
///
/// `signals` is DERIVED data committed next to its source, which is convenient
/// for the assertions but means a hand edit or a partial re-capture could
/// desynchronize the two — and then a confirmations assertion would be comparing
/// resolver output against a stale parallel copy. Checking on read gives the
/// fixture one source of truth without giving up the convenience.
pub(super) fn assert_signals_consistent(fixture: &ChainFixture, vector_id: &str) {
    let rerun = chain_capture_command(vector_id);
    for signal in &fixture.signals {
        let address = &signal.address;
        let txid = &signal.txid;

        let txs = fixture.addresses.get(address).unwrap_or_else(|| {
            panic!(
                "{vector_id}: signal {txid} names address {address}, which the capture holds \
                 no response for — `signals` is derived from `addresses`, so re-run \
                 `{rerun}` rather than editing the fixture"
            )
        });
        let tx = txs
            .iter()
            .find(|tx| tx.txid.to_string() == *txid)
            .unwrap_or_else(|| {
                panic!(
                    "{vector_id}: signal txid {txid} is not among the {} transaction(s) \
                     captured for address {address} — re-run `{rerun}` rather than editing \
                     the fixture",
                    txs.len()
                )
            });

        // resolve.md:141: a Beacon Signal spends from its Beacon Address. A
        // transaction that only pays the address (or is change from another
        // one) is skipped by `find_next_signals`, so a signal recorded for it
        // is one the resolver will never read.
        let beacon = address
            .parse::<esploda::bitcoin::Address<esploda::bitcoin::address::NetworkUnchecked>>()
            .unwrap_or_else(|e| {
                panic!(
                    "{vector_id}: signal {txid} names address {address}, which does not parse \
                     as a Bitcoin address ({e}) — re-run `{rerun}` rather than editing the \
                     fixture"
                )
            })
            .assume_checked();
        assert!(
            crate::beacon::spends_from(tx, &beacon),
            "{vector_id}: signal txid {txid} does not spend from {address} — re-run `{rerun}` \
             rather than editing the fixture"
        );

        let Status::Confirmed {
            block_height,
            block_time,
            ..
        } = &tx.status
        else {
            panic!(
                "{vector_id}: signal txid {txid} is unconfirmed in the capture, so it cannot \
                 carry a block_height — re-run `{rerun}`"
            )
        };
        assert_eq!(
            *block_height, signal.block_height,
            "{vector_id}: signal {txid} records block_height {} but its captured transaction \
             confirmed at {block_height} — re-run `{rerun}` rather than editing the fixture",
            signal.block_height
        );
        assert_eq!(
            block_time.timestamp(),
            signal.block_time,
            "{vector_id}: signal {txid} records block_time {} but its captured transaction \
             confirmed at {} — re-run `{rerun}` rather than editing the fixture",
            signal.block_time,
            block_time.timestamp()
        );

        // The LAST output only, mirroring `find_next_signals`: the spec puts the
        // Signal Bytes there, so a signal derived from any other output would be
        // one the resolver will never read.
        let script = tx
            .outputs
            .last()
            .map(|txout| hex::encode(txout.script_pubkey.as_bytes()))
            .unwrap_or_default();
        assert_eq!(
            script,
            format!("6a20{}", signal.update_hash),
            "{vector_id}: signal {txid} records update_hash {} but its captured transaction's \
             LAST output is {script} — re-run `{rerun}` rather than editing the fixture",
            signal.update_hash
        );
    }

    assert_version_and_height_agree(fixture, vector_id, &rerun);
}

/// Require the fixture's signals to be ordered the same way by version and by
/// height.
///
/// Two rules, enforced here when a fixture is read:
///
/// - every announcement of an update sits at or above every announcement of an
///   update with a lower `targetVersionId`; and
/// - every announcement of the last update sits in one block, at or above every
///   other announcement.
///
/// The capture gate (`validate_signals` in the chain-capture crate) does not
/// apply them: it matches the chain against `signals.json` exactly and reads
/// nothing from the sidecar, so a set breaking either rule is captured and
/// then fails here.
///
/// Find Beacon Signals does not find a transaction below the
/// `current_block_height` in force when its beacon is scanned — the block of
/// the update that introduced the beacon, for any beacon but a genesis one. A
/// fixture breaking the first rule could have an update the resolver never
/// finds; one breaking the second could have its last update applied from a
/// higher block than [`ChainFixture::latest_signal`] names. Either way a replay
/// would assert against something the resolver never saw, producing a failure
/// that pointed at the resolver. On any chain minted step by step both rules
/// hold; a reorg, a mempool race on a public chain, or a hand-edited fixture can
/// break them.
///
/// Checked here so it fails as what it is: a problem with the fixture. Updates
/// sharing a `targetVersionId` (a late-publishing fork) are not ordered against
/// each other.
///
/// A set that carries `signals.json` is checked by the exact match of its
/// replayed announcements against that file ([`signals_match`]) instead, and
/// its capture carries no sidecar, so this check does not run for it: the
/// regenerated suite ships sets that break this ordering on purpose (a
/// duplicate at a later height, an announcement below the current height).
pub(super) fn assert_version_and_height_agree(
    fixture: &ChainFixture,
    vector_id: &str,
    rerun: &str,
) {
    let Some(applied) = fixture.applied_update_hash() else {
        return;
    };
    let heights = |hash: &str| -> Vec<u32> {
        fixture
            .signals
            .iter()
            .filter(|signal| signal.update_hash == hash)
            .map(|signal| signal.block_height)
            .collect()
    };
    let versions = fixture.sidecar_update_versions();
    for (earlier_hash, earlier_version) in &versions {
        let Some(earlier_top) = heights(earlier_hash).into_iter().max() else {
            continue;
        };
        for (later_hash, later_version) in versions.iter().filter(|(_, v)| v > earlier_version) {
            if let Some(later_bottom) = heights(later_hash).into_iter().min() {
                assert!(
                    later_bottom >= earlier_top,
                    "{vector_id}: update {later_hash} (targetVersionId {later_version}) is \
                     announced in block {later_bottom}, below block {earlier_top}, which \
                     announces update {earlier_hash} (targetVersionId {earlier_version}) — the \
                     announcements are not ordered by version and height alike, so the resolver \
                     may never find the later one. Re-run `{rerun}` rather than editing the \
                     fixture"
                );
            }
        }
    }
    let Some(by_version) = fixture
        .signals
        .iter()
        .filter(|signal| signal.update_hash == applied)
        .min_by_key(|signal| signal.block_height)
    else {
        panic!(
            "{vector_id}: the sidecar's highest-version update {applied} is announced by no \
             captured signal — re-run `{rerun}` rather than editing the fixture"
        );
    };
    let highest = fixture
        .signals
        .iter()
        .map(|signal| signal.block_height)
        .max()
        .unwrap_or_default();
    assert_eq!(
        by_version.block_height, highest,
        "{vector_id}: the last update ({applied}) is announced in block {}, but the highest \
         captured signal is in block {highest} — the announcements are not ordered by \
         version and height alike, so `confirmations` would be asserted against a block \
         the resolver never measured from. Re-run `{rerun}` rather than editing the fixture",
        by_version.block_height
    );
}

/// Read a captured chain fixture. **Panics** when it is not there, or when its
/// derived `signals` no longer agree with its source `addresses`.
///
/// Deliberately unlike [`read_fixture_or_skip`], whose absent arm returns `None`
/// for the legitimately-absent test-suite submodule. These fixtures live in this
/// repository: a missing one for a row the ledger says is driven is a bug, and
/// skipping would let on-chain coverage vanish while the suite stayed green.
pub(crate) fn read_chain_fixture(vector_id: &str) -> ChainFixture {
    read_chain_fixture_in(&chain_fixture_root(), vector_id)
}

/// [`read_chain_fixture`] under an explicit chain-fixture root: a corpus's
/// [`Corpus::chain`] directory, so a synthetic corpus replays its own captures.
/// The same checks run on read.
pub(crate) fn read_chain_fixture_in(chain_root: &Path, vector_id: &str) -> ChainFixture {
    let path = chain_root.join(format!("{vector_id}.json"));
    let rerun = chain_capture_command(vector_id);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{vector_id}: no captured chain fixture at {} ({e}). These fixtures live in this \
             repository, not a submodule, so an absent one is a bug — run `{rerun}` (see \
             crates/chain-capture/RUNBOOK.md).",
            path.display()
        )
    });
    let fixture: ChainFixture = serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!(
            "{vector_id}: {} does not deserialize as a capture envelope ({e}) — re-run \
             `{rerun}` rather than editing the fixture.",
            path.display()
        )
    });
    assert_signals_consistent(&fixture, vector_id);
    fixture
}

/// One Beacon Signal on chain, as the exact-match check between a set's
/// `signals.json` and its replayed chain compares it: which transaction, in
/// which block, pushing which 32 bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Announcement {
    /// The signalling transaction, 64 lowercase hex.
    pub(crate) txid: String,
    /// The height of the block confirming it.
    pub(crate) block_height: u32,
    /// The hash of the block confirming it, 64 lowercase hex.
    pub(crate) block_hash: String,
    /// The 32 bytes its last output pushes, 64 lowercase hex.
    pub(crate) signal_bytes: String,
}

impl fmt::Display for Announcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "txid {} at block {} ({}) pushing {}",
            self.txid, self.block_height, self.block_hash, self.signal_bytes
        )
    }
}

/// One announcement the replayed chain serves, with every captured address
/// whose history lists its transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainAnnouncement {
    /// The announcement, as the multiset balance compares it.
    pub(crate) announcement: Announcement,
    /// Every captured address whose history lists the transaction.
    pub(crate) addresses: BTreeSet<String>,
}

impl From<&SignalEntry> for Announcement {
    fn from(entry: &SignalEntry) -> Self {
        Self {
            txid: entry.txid.clone(),
            block_height: entry.block_height,
            block_hash: entry.block_hash.clone(),
            signal_bytes: entry.signal_bytes.clone(),
        }
    }
}

/// The 32 bytes `tx` announces, when its LAST output is exactly
/// `OP_RETURN <32 bytes>`.
///
/// Mirrors the resolver's Find Beacon Signals and the capture tool's gate: last
/// output only, the whole script must parse cleanly, and it must be exactly two
/// instructions pushing exactly 32 bytes.
fn announced_bytes(tx: &Transaction) -> Option<[u8; 32]> {
    use esploda::bitcoin::{opcodes::all::OP_RETURN, script::Instruction};

    let txout = tx.outputs.last()?;
    let ops = txout
        .script_pubkey
        .instructions()
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let [Instruction::Op(OP_RETURN), Instruction::PushBytes(bytes)] = ops[..] else {
        return None;
    };
    <[u8; 32]>::try_from(bytes.as_bytes()).ok()
}

/// Every announcement the replayed chain serves: one per confirmed transaction
/// whose last output is `OP_RETURN <32 bytes>` and that spends from a captured
/// address (resolve.md:141), counted once however many captured addresses list
/// it. An unconfirmed announcement is left out, as the resolver leaves it out.
/// The result is sorted by announcement.
///
/// Each announcement carries every captured address whose history lists the
/// transaction AND that the transaction spends from. A transaction that spends
/// from one beacon and pays change to another sits in both address histories,
/// but it is an announcement of the beacon it spends from only: the change
/// listing is not attached, as the resolver does not read it as a signal. A
/// transaction that spends from two captured addresses carries both.
///
/// Keyed by txid, as the capture tool's signals gate keys it, so a
/// transaction listed by several addresses is still one announcement with one
/// `signals.json` entry. Counting it per address would make this cross-check
/// reject a capture the gate accepted, and a re-capture would reproduce the
/// same fixture. An address key that does not parse carries no announcements.
pub(crate) fn fixture_announcements(fixture: &ChainFixture) -> Vec<ChainAnnouncement> {
    let mut by_txid: BTreeMap<String, ChainAnnouncement> = BTreeMap::new();
    for (address, txs) in &fixture.addresses {
        let Ok(beacon) = address
            .parse::<esploda::bitcoin::Address<esploda::bitcoin::address::NetworkUnchecked>>()
        else {
            continue;
        };
        let beacon = beacon.assume_checked();
        for tx in txs {
            if !crate::beacon::spends_from(tx, &beacon) {
                continue;
            }
            let Some(bytes) = announced_bytes(tx) else {
                continue;
            };
            let Status::Confirmed {
                block_height,
                block_hash,
                ..
            } = &tx.status
            else {
                continue;
            };
            by_txid
                .entry(tx.txid.to_string())
                .or_insert_with(|| ChainAnnouncement {
                    announcement: Announcement {
                        txid: tx.txid.to_string(),
                        block_height: *block_height,
                        block_hash: block_hash.to_string(),
                        signal_bytes: hex::encode(bytes),
                    },
                    addresses: BTreeSet::new(),
                })
                .addresses
                .insert(address.clone());
        }
    }
    let mut announcements: Vec<ChainAnnouncement> = by_txid.into_values().collect();
    announcements.sort_by(|a, b| a.announcement.cmp(&b.announcement));
    announcements
}

/// `signals.json` and the replayed chain agree exactly: the same announcements,
/// counted with multiplicity, on `txid`, `blockHeight`, `blockHash` and
/// `signalBytes`; and each entry's `address` is one whose captured history
/// carries its transaction and that the transaction spends from (a
/// transaction that spends from one beacon and pays change to another is an
/// announcement of the first only; one that spends from two carries both).
///
/// Multiset equality is what makes a flagged duplicate — a second entry for an
/// update already announced — a real claim: it must be matched by a second
/// announcement on chain, and a chain holding only the first fails. `Err` names
/// the first announcement one side has and the other lacks, or the first entry
/// whose address does not carry its transaction together with the addresses
/// that do.
pub(crate) fn signals_match(
    entries: &[SignalEntry],
    on_chain: &[ChainAnnouncement],
) -> Result<(), String> {
    let mut balance: BTreeMap<Announcement, i64> = BTreeMap::new();
    for entry in entries {
        *balance.entry(Announcement::from(entry)).or_default() += 1;
    }
    for chain in on_chain {
        *balance.entry(chain.announcement.clone()).or_default() -= 1;
    }
    match balance.into_iter().find(|(_, count)| *count != 0) {
        None => {}
        Some((announcement, count)) if count > 0 => {
            return Err(format!(
                "signals.json records {announcement}, which the replayed chain does not serve \
                 ({count} more in signals.json than on chain)"
            ));
        }
        Some((announcement, count)) => {
            return Err(format!(
                "the replayed chain serves {announcement}, which signals.json does not record \
                 ({} more on chain than in signals.json)",
                -count
            ));
        }
    }

    let carriers: BTreeMap<&str, &BTreeSet<String>> = on_chain
        .iter()
        .map(|chain| (chain.announcement.txid.as_str(), &chain.addresses))
        .collect();
    for entry in entries {
        let addresses = carriers
            .get(entry.txid.as_str())
            .expect("the balance above matched every entry's txid to an announcement");
        if !addresses.contains(&entry.address) {
            return Err(format!(
                "signals.json names address {} for transaction {}, but on the replayed chain \
                 that transaction is an announcement only at {} (an address both listing it and \
                 spent from by it)",
                entry.address,
                entry.txid,
                addresses
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    Ok(())
}

/// A resolved `confirmations` is at least the recorded one.
///
/// The recorded value was taken at the set's recorded tip; a replay served at
/// that tip or later can only see as many confirmations or more, so below is a
/// failure and above is not. `recorded` absent asserts nothing here: the
/// older layout states no number on some sets, and the driver checks those by
/// provenance instead.
pub(crate) fn confirmations_at_least(resolved: u32, recorded: Option<u64>) -> Result<(), String> {
    let Some(recorded) = recorded else {
        return Ok(());
    };
    if u64::from(resolved) >= recorded {
        Ok(())
    } else {
        Err(format!(
            "resolved confirmations {resolved} is below the recorded {recorded}"
        ))
    }
}

/// A resolved `confirmations` equals the recorded one: the stricter check for a
/// set whose replay tip is pinned to the recorded tip, where the value is fixed
/// and an over-report is as wrong as an under-report. An output that records no
/// count matches no resolution, which always reports one.
pub(crate) fn confirmations_exact(resolved: u32, recorded: Option<u64>) -> Result<(), String> {
    if Some(u64::from(resolved)) == recorded {
        Ok(())
    } else {
        Err(format!(
            "resolved confirmations {resolved} must equal the recorded {}",
            recorded.map_or("absent".to_string(), |r| r.to_string()),
        ))
    }
}

/// The `confirmations` a replayed resolve that ends at `version_id` reports at
/// the set's `recordedTip`.
///
/// At genesis the count is `0` whatever the set records: no update was
/// applied, and the resolver starts its count at `0`
/// (`Resolver::terminal_state`). Past genesis it is derived from `signals.json` alone:
/// `recordedTip - blockHeight + 1`, where `blockHeight` is that of the entry
/// announcing the update that produced the version (update step
/// `version_id - 1`), the earliest one when the update was announced again.
///
/// `Ok(None)` past genesis on a set without `signals.json`, which gives no
/// block to count from. A version past genesis whose update no entry
/// announces is an error: the record cannot say where the count starts.
///
/// TWIN: the capture tool derives the same count from its own reading of the
/// file, in `CaptureSignals::derived_confirmations`
/// (`crates/chain-capture/src/targets.rs`). Neither crate can call the
/// other's, so the rule lives twice; a change to one (the genesis value, the
/// anchor entry, the arithmetic) must be made to both. Both also refuse a
/// stated count above the derived one, and a nonzero stated count at genesis,
/// as a set defect: the capture tool in that function, this harness in
/// [`replayed_confirmations`] before its lower bound.
pub(crate) fn derived_confirmations(
    signals: Option<&Signals>,
    version_id: u64,
) -> Result<Option<u64>, String> {
    if version_id <= 1 {
        return Ok(Some(0));
    }
    let Some(signals) = signals else {
        return Ok(None);
    };
    let update = version_id - 1;
    let height = signals
        .entries
        .iter()
        .filter(|entry| entry.update == Some(update))
        .map(|entry| entry.block_height)
        .min()
        .ok_or_else(|| {
            format!(
                "the resolve reached version {version_id}, but signals.json records no \
                 announcement of update {update}, which produced it"
            )
        })?;
    let below_tip = signals.recorded_tip.checked_sub(height).ok_or_else(|| {
        format!(
            "signals.json announces update {update} in block {height}, above its recordedTip {}",
            signals.recorded_tip
        )
    })?;
    Ok(Some(u64::from(below_tip) + 1))
}

/// Judge a replayed positive resolve's `confirmations`: at least the count the
/// set states ([`confirmations_at_least`]), and equal to the count derived for
/// the version it reached ([`derived_confirmations`]) wherever one can be
/// derived — always at genesis, and past it on a set with `signals.json`.
///
/// The equality pins the block the resolver counts from. The lower bound
/// alone accepts a resolver that anchors its count on an earlier block, and at
/// genesis, where every set states `0`, it accepts any count at all.
///
/// Before the lower bound, a stated count above the derived one — any nonzero
/// count at genesis — is refused as a set inconsistent with its own record,
/// so it does not read as a resolver reporting too few.
pub(crate) fn replayed_confirmations(
    resolved: u32,
    stated: Option<u64>,
    signals: Option<&Signals>,
    version_id: u64,
) -> Result<(), String> {
    let derived = derived_confirmations(signals, version_id)?;
    if let (Some(stated), Some(derived)) = (stated, derived)
        && stated > derived
    {
        let given = match signals {
            Some(signals) if version_id > 1 => format!(
                "its signals.json gives {derived} (recordedTip {} - the block announcing \
                 version {version_id} + 1)",
                signals.recorded_tip
            ),
            _ => "a resolve that applies no update counts 0".to_string(),
        };
        return Err(format!(
            "the set states {stated} confirmations at version {version_id}, but {given}: \
             the set is inconsistent with its own record, not a resolver shortfall"
        ));
    }
    confirmations_at_least(resolved, stated)?;
    let Some(derived) = derived else {
        return Ok(());
    };
    confirmations_exact(resolved, Some(derived)).map_err(|e| match signals {
        Some(signals) if version_id > 1 => format!(
            "{e}, derived from signals.json as recordedTip {} - the block announcing version \
             {version_id} + 1",
            signals.recorded_tip
        ),
        _ => format!("{e}: a resolve that applies no update counts 0"),
    })
}

/// The resolved `versionId` matches an expected positive outcome.
///
/// The output records `versionId` as the ASCII string the specification
/// requires, and the comparison is between strings, with no numeric coercion: a
/// recorded `"03"` does not match a resolved 3. An error outcome never matches.
pub(crate) fn version_id_matches(resolved: u64, expected: &Outcome) -> Result<(), String> {
    match expected {
        Outcome::Positive {
            version_id_string: recorded,
            ..
        } => {
            let resolved = resolved.to_string();
            (resolved == *recorded).then_some(()).ok_or_else(|| {
                format!("resolved versionId \"{resolved}\" must equal the recorded \"{recorded}\"")
            })
        }
        Outcome::Error { code } => Err(format!(
            "resolved versionId {resolved}, but the output records error {code}"
        )),
    }
}
