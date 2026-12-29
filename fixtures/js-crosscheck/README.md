# JS cross-check fixtures

- **What:** canonical strings and SHA-256 hashes computed by the JS implementation's own
  `canonicalize()` and `hash()` from `@did-btcr2/common`, for comparison with this crate's
  RFC 8785 canonicalizer and `Update::json_document_hash`.
- **JS source:** https://github.com/dcdpr/did-btcr2-js at
  `c123573af6029f747004b0a3af2bb5a45e65232c`, `json-canonicalize` 1.2.0 (from the JS
  repository's `pnpm-lock.yaml`), Node v24.13.1 (recorded in `outputs.json` as
  `node_version`).
- **How it was generated** (from the parent of this repository's checkout):
  1. `npx --yes pnpm@11.4.0 -C ~/src/did-btcr2-js install --frozen-lockfile`
  2. `npx --yes pnpm@11.4.0 -C ~/src/did-btcr2-js --filter @did-btcr2/common build`
  3. `node did-btcr2-rust/fixtures/js-crosscheck/generate.mjs ~/src/did-btcr2-js`

  Before it imports the build, `generate.mjs` refuses a `packages/common/dist` that is
  missing, holds no file, or holds a file older than the pinned commit's committer time
  (`git log -1 --format=%ct`). That is a timestamp heuristic, not proof: a build made later
  from another commit passes it. The walk names each nested file through
  `Dirent.parentPath`, so the script needs Node 20.12 or later; an older Node is refused by
  name.
- **Run once; the outputs are committed. Nothing in CI runs Node.**
- **Inputs are ours** (`inputs.json`): hand-written value cases (prefix-sharing keys,
  non-ASCII keys, keys from each escape class, numbers around and beyond 2^53) plus two
  signed updates minted by this crate's deterministic test signer:
  `../spec-form/golden-signed-update.json` and `signed-update.json`.
- **`signed-update.json` is a negative fixture.** Its patch holds `n: 9007199254740993`
  (2^53 + 1), which no IEEE 754 double holds. It is the signer's output for
  `n: 9007199254740992` with that one integer edited: RFC 8785 writes both as
  `9007199254740992`, so one signature covers both texts. The crate refuses it as not I-JSON
  (RFC 8785 §3.1, §5) and so does its signer;
  `document::tests::update_format::golden_cross_implementation_signed_update_bytes` checks all of that and
  rewrites the file under `BLESS=1`. The JS side rounds the integer when it parses, so its
  hash for this case is the hash of the update holding 2^53, which the Rust test compares
  with `Update::json_document_hash`.
- **The generator is ours** (`generate.mjs`, Node built-ins only). No JS code is copied;
  the JS repository is MPL-2.0.
- **Read by** `update::tests::json_document_hashes_match_the_js_implementation`, which asserts
  the pinned JS commit and `json-canonicalize` version.
- **Regenerating** at another JS commit is a deliberate change to the test's pinned commit.
