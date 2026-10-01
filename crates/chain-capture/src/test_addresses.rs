//! Real, checksum-valid addresses for tests. Classification parses every
//! address key and skips one that does not parse, so a test written with a
//! made-up key would pass an "ignored" assertion for the wrong reason.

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

#[test]
fn test_addresses_parse_and_have_distinct_scripts() {
    use esploda::bitcoin::{Address, ScriptBuf, address::NetworkUnchecked};

    let script = |address: &str| -> ScriptBuf {
        address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap_or_else(|e| panic!("{address} must parse: {e}"))
            .assume_checked()
            .script_pubkey()
    };
    let (beacon, change, other) = (script(BEACON), script(CHANGE), script(OTHER));
    assert_ne!(beacon, change);
    assert_ne!(beacon, other);
    assert_ne!(change, other);
    assert_eq!(script(BEACON_REGTEST), beacon);
    assert_eq!(script(CHANGE_REGTEST), change);
}
