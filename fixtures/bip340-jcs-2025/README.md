# bip340-jcs-2025 specification vectors

- Source: https://github.com/dcdpr/data-integrity-schnorr-secp256k1, commit
  5673d1637fd6955f61dc923bf0217fd3d09bde88 (the `specs/data-integrity-schnorr-secp256k1`
  submodule pin); `TestVectors/` last changed at 039ef99f3b1c40a3e9725a4cb4b07d2ac116b854
  (2025-03-26). Copied 2026-10-02 with `git show <commit>:<path>`.
- Copied verbatim (byte-identical, blob ids checked): `canonDocJCS.txt`, `docHashJCS.txt`,
  `proofConfigJCS.json`, `proofCanonJCS.txt`, `proofHashJCS.txt`, `hashDataJCS.txt`,
  `finalHashJCS.txt`, `signedJCS.json`, `sigHexJCS.txt` and `sigBTC58JCS.txt` from
  `TestVectors/bip340-jcs-2025/`, and `unsigned.json` from `TestVectors/unsigned.json`.
- Derived, not a copy: `publicKeyMultibase.txt` = the `publicKeyMultibase` member of
  `TestVectors/keyPair.json`, with no trailing newline. The private key is not copied: the tests
  only verify (they never sign with the spec key), and a secret key has no place in the tree even
  when it is a published test key.
- Not copied: `combinedHashJCS.txt` (same bytes as `hashDataJCS.txt`) and `randomAuxHexJCS.txt`;
  reproducing the signature would need an auxiliary-randomness signer this crate does not have
  (it signs deterministically with no auxiliary randomness).
- Licence: W3C Software and Document License
  (https://www.w3.org/Consortium/Legal/copyright-software), per the repository's LICENSE.md.
- Read by: `cryptosuite::tests::bip340_jcs_2025_vectors_canonicalize_and_hash` and the two
  verification tests next to it. Do not edit the copies here.
