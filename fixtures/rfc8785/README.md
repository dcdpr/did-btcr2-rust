# RFC 8785 test vectors

- Source: https://github.com/cyberphone/json-canonicalization, commit
  19d51d7fe467d4706a3ff08adf8a748f29fc21e0 (2024-12-13), copied 2026-10-02.
- Copied verbatim: `testdata/input/*.json` into `input/`, `testdata/output/*.json` into
  `output/` (the six pairs `arrays`, `french`, `structures`, `unicode`, `values`, `weird`), and
  `LICENSE`; byte-identical to that commit (git blob ids checked against it). Not copied:
  `testdata/outhex/`, `numgen.go`, `numgen.js` and the 100-million-number file they generate.
- Licence: Apache-2.0, Copyright 2018 Anders Rundgren (`LICENSE` alongside).
- Ours, not copied: the RFC 8785 Appendix B number table, the §3.2.3 sort example and the extra
  key-order and large-integer cases live as tables in the tests of `src/jcs.rs`.
- Read by: `jcs::tests::rfc8785_vectors_canonicalize_byte_exactly`. Do not edit the copies here.
