// Local implementation config for w3c/did-resolution-test-suite at 41da570f.
//
// Copy this file to w3c-resolution-suite/localConfig.cjs (the suite is a git
// submodule; the copy is never committed there) and run
// `npm test -- --reporter spec` from that directory (the flag overrides the
// suite's .mocharc.yaml interop reporter, which prints no summary). With the
// file present, vc-test-suite-implementations runs only the implementations
// listed here (testAllImplementations defaults to false).
//
// `valid` and `notFound` are both the README's array of
// {did, resolutionOptions} objects. That is the shape the suite reads at this
// pin: each entry is iterated with .forEach and destructured on those two keys
// (tests/10-bindings.js:53 and :193, tests/4-did-resolution.js:31 and :170),
// so a bare DID string does not work.
//
// The one other optional `supportedDids` entry (the DIDs whose resolution
// answers 410) is omitted on purpose: an absent entry reads as the empty array
// and generates no rows (tests/10-bindings.js:37-39,
// tests/4-did-resolution.js:183), which leaves out the 410 row of
// 10-bindings.js and both deactivation rows of 4-did-resolution.js; a mainnet
// deactivation needs an on-chain update.
//
// `valid` and `notFound` name the same k1 DID, as the upstream test suite's
// did-methods/btcr2.json lists it: `valid` with no options, `notFound` with
// versionId "2". The DID has one version and can never have another (nobody
// holds its key), so a versionId it never reached is NOT_FOUND, 404. The x1
// DID FIXTURES.md also records answers 400 MISSING_GENESIS_DOCUMENT, not 404,
// so it is not a notFound case. Both DIDs are documented in FIXTURES.md.
module.exports = {
  "implementations": [{
    "name": "DCD did-btcr2-rust",
    "implementation": "did-btcr2-resolver-http",
    "didResolvers": [{
      "id": "https://rust.resolver.btcr2.dev",
      "endpoint": "https://rust.resolver.btcr2.dev/1.0/identifiers",
      "tags": ["did-resolution"],
      "supportedDids": {
        "valid": [
          {"did": "did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv", "resolutionOptions": {}}
        ],
        "notFound": [
          {"did": "did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv", "resolutionOptions": {"versionId": "2"}}
        ]
      }
    }]
  }]
};
