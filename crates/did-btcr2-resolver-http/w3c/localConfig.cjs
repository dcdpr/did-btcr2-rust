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
// deactivation needs an on-chain update. Both fixtures are documented in
// FIXTURES.md.
module.exports = {
  "implementations": [{
    "name": "DCD did-btcr2-rust",
    "implementation": "did-btcr2-resolver-http",
    "didResolvers": [{
      "id": "https://143-198-140-182.sslip.io",
      "endpoint": "https://143-198-140-182.sslip.io/1.0/identifiers",
      "tags": ["did-resolution"],
      "supportedDids": {
        "valid": [
          {"did": "did:btcr2:k1qqphzydl2apenfzenkm8lcs4cnxz4nryeetpvhqwlgs6k0ul8p95u8q5tzlsv", "resolutionOptions": {}}
        ],
        "notFound": [
          {"did": "did:btcr2:x1qp98pkkg4mp3e4k2yj9a5z5uu4x8jxkr0cqcvkt0s58k7fe87uh3v63tlqq", "resolutionOptions": {}}
        ]
      }
    }]
  }]
};
