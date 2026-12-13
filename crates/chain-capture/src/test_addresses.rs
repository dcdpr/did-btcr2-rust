//! Real, checksum-valid addresses for tests. Classification parses every
//! address key and skips one that does not parse, so a test written with a
//! made-up key would pass an "ignored" assertion for the wrong reason.

use esploda::bitcoin::{Address, ScriptBuf, address::NetworkUnchecked};
use serde_json::{Value, json};

/// A testnet P2WPKH beacon.
pub(crate) const BEACON: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
/// A testnet P2WSH address with a different script: a change output.
pub(crate) const CHANGE: &str = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";
/// A third testnet address whose script differs from both: someone else.
pub(crate) const OTHER: &str = "tb1q7mss0haz2pjzh6kry4ythrat3mpk4rj5hhgy4l";
/// The regtest encoding of [`BEACON`]: the same script.
pub(crate) const BEACON_REGTEST: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The regtest encoding of [`CHANGE`]: the same script.
pub(crate) const CHANGE_REGTEST: &str =
    "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";

/// The script `address` locks an output to. Panics if it does not parse.
fn script(address: &str) -> ScriptBuf {
    address
        .parse::<Address<NetworkUnchecked>>()
        .unwrap_or_else(|e| panic!("{address} must parse: {e}"))
        .assume_checked()
        .script_pubkey()
}

/// An Esplora `vin` entry spending an output locked to `address`'s script, so
/// the transaction it sits in spends from `address`.
pub(crate) fn input_from(address: &str) -> Value {
    json!({
        "txid": "11".repeat(32),
        "vout": 0,
        "is_coinbase": false,
        "scriptsig": "",
        "sequence": 4_294_967_295u32,
        "prevout": {
            "scriptpubkey": script(address).to_hex_string(),
            "value": 2_000,
        },
    })
}

#[test]
fn test_addresses_parse_and_have_distinct_scripts() {
    let (beacon, change, other) = (script(BEACON), script(CHANGE), script(OTHER));
    assert_ne!(beacon, change);
    assert_ne!(beacon, other);
    assert_ne!(change, other);
    assert_eq!(script(BEACON_REGTEST), beacon);
    assert_eq!(script(CHANGE_REGTEST), change);
}

#[test]
fn an_input_from_an_address_spends_from_it_and_from_no_other() {
    let tx: esploda::esplora::Transaction = serde_json::from_value(json!({
        "txid": "aa".repeat(32),
        "version": 2,
        "locktime": 0,
        "vin": [input_from(BEACON)],
        "vout": [],
        "size": 0,
        "weight": 0,
        "fee": 0,
        "status": { "confirmed": false },
    }))
    .expect("the body deserializes");
    let parse = |address: &str| {
        address
            .parse::<Address<NetworkUnchecked>>()
            .expect("a test address parses")
            .assume_checked()
    };
    assert!(did_btcr2::beacon::spends_from(&tx, &parse(BEACON)));
    assert!(did_btcr2::beacon::spends_from(&tx, &parse(BEACON_REGTEST)));
    assert!(!did_btcr2::beacon::spends_from(&tx, &parse(CHANGE)));
    assert!(!did_btcr2::beacon::spends_from(&tx, &parse(OTHER)));
}
