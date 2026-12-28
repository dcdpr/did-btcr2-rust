# conformance-mutations

Per-row source mutations that show each conformance-matrix citation fails when its requirement is
broken. `tests/conformance.rs` lists, for every spec MUST, the tests that cover it (`CURATED`), and
its guards check that the citations exist, run, and name the error a rejection raises. They cannot
check that a cited test would notice the requirement being broken. This kit does: for each matrix row
it applies small edits to a copy of the crate that break the requirement (accept a wrong hash, skip a
check, return the wrong error code), runs the row's cited tests against the broken copy, records
which went red and where they panicked, and restores the copy.

| File | Role |
|---|---|
| `mutate.py` | runs a catalog of mutations against a copy of the tree; `--check` verifies a catalog against the real tree |
| `report.py` | summarises results files; `--cited` lists the matrix citations no result turns red |
| `render_md.py` | fills the tables of a markdown record from results files |
| `test_mutate.py` | self-test of the kit against a tree |

Catalogs of mutations (`spec-<group>.json`, format below) go beside the scripts.

## Why it is not in CI

A full pass applies each mutation, rebuilds the crate's tests and runs them: tens of minutes for the
whole matrix. Run it when the matrix's citations or the code under them change in a way that could
leave a citation unable to fail.

## Requirements

`python3` 3.10 or later (standard library only), `rsync`, `diff` and `cargo` on `PATH`.

## Running it

The kit edits a copy of `did-btcr2-rust`, never the real tree, and compares the copy with the real
tree before the pass and after every revert. Below, `ORIG` is the absolute path of the real
`did-btcr2-rust` and `SCR` a scratch directory. `SCR` must be neither `ORIG`, nor a directory inside
it, nor one of its ancestors: the copy is `$SCR/did-btcr2-rust`, and with the superproject root as
`SCR` that path is the real tree itself.

1. Make the copy. It must include `test-suite/`, `fixtures/chain/` and `fixtures/cas/`; it leaves out
   the build directory, git metadata and the W3C suite checkout. Run the commands from this
   directory; `mutate.py --check-scratch` exits 2, and the `&&` chain stops before `rm`, when the copy
   would be the real tree, lie inside it or contain it (resolved paths, symbolic links followed):

   ```
   SCR="$SCR" ORIG="$ORIG" python3 -I -B mutate.py --check-scratch \
     && rm -rf "$SCR/did-btcr2-rust" && mkdir -p "$SCR" \
     && rsync -a --delete --exclude /target --exclude .git --exclude /w3c-resolution-suite "$ORIG/" "$SCR/did-btcr2-rust/" \
     && find "$SCR/did-btcr2-rust" -name .git
   ```

   `find` must print nothing: no git command may run inside the copy.

2. Build the copy once, cold, with its own target directory. This keeps the first build out of the
   first mutation's time limit and shows the baseline passes:

   ```
   (cd "$SCR/did-btcr2-rust" && CARGO_TARGET_DIR="$SCR/target" BTCR2_REQUIRE_TEST_SUITE=1 cargo test -p did-btcr2 --lib --locked)
   ```

   `CARGO_TARGET_DIR` must differ from `did-btcr2-rust/target`: building the copy there overwrites
   the real tree's build fingerprints, and the real tree's later builds then reuse stale artifacts.
   `mutate.py` builds in `$SCR/target` and refuses to run (exit 2) when that path resolves to the real
   tree's `target`, or when `$SCR/did-btcr2-rust` is not a tree apart from the real one (the check
   of step 1).

3. Check the catalog against the real tree, then run it:

   ```
   ORIG="$ORIG" python3 -I -B mutate.py --check spec-<group>.json
   SCR="$SCR" ORIG="$ORIG" python3 -I -B mutate.py spec-<group>.json "$SCR/results-<group>.jsonl"
   ```

During a pass, write nothing into the real tree: results files, sub-catalogs and logs go in `$SCR`.
A file that appears in the real tree (an editor swap file, a results file, a `__pycache__/`) makes
the copy differ, and the run stops with exit 2. Run every script with `-B`, so Python writes no
bytecode beside it, and never with `-O`.

## What a pass does

For each mutation of the catalog, `mutate.py`:

1. applies each edit to the copy (each `old` snippet must occur exactly once in its file; otherwise,
   or when the file cannot be read, the record carries `spec_error`, nothing runs for that
   mutation, and the pass goes on);
2. runs `cargo test -p did-btcr2 --lib --locked -- --exact <the row's cited tests>` in the copy;
3. classifies each red cited test by its first `panicked at file:line`, against spans computed on the
   mutated copy with the conformance guard's rules (below):
   - `own`: inside the cited test;
   - `helper`: inside an allowlisted assertion helper (`HELPERS`);
   - `collateral`: anywhere else, with the enclosing fn;
   - `unlocated`: no panic line;
4. when every cited test stays green, runs the whole `--lib` suite once with the mutation applied and
   records the uncited tests that went red (`uncited_red`, `[]` when none);
5. restores the saved bytes, touches the file so cargo rebuilds it, and diffs the copy against the
   real tree; a difference prints the paths and stops the run (exit 2) without recording the
   mutation.

A cited test is found by the rule `tests/conformance.rs` resolves a citation with:

- the top segment is the first `mod <top>;` in `src/lib.rs`. A file under `src/` that no declaration
  leads to is not compiled, so it does not count;
- each next segment is the first `mod m {` or `mod m;` at the exact item indent. An inline module is
  descended into; `mod m;`, the top one included, is followed to its file: its `#[path]`, from the
  directory of the declaring file, else `m.rs` or `m/mod.rs` in the directory of the declaring file's
  child modules;
- that directory is the file's own for `lib.rs`, a `mod.rs` or a file reached through `#[path]`, and
  `<dir>/<stem>` otherwise, plus the name of each inline module around the declaration;
- only files under `src/` and `tests/vectors/` count. A missing file, and a `#[path]` inside an inline
  module or in a `cfg_attr`, do not resolve;
- the test, and each module and module file on the way to it, may be under `cfg(test)` or
  `cfg(any(test, feature = "test-support"))`. Under any other `cfg`, or a `cfg_attr`, the test may not
  be compiled, so it does not resolve;
- a fn body ends at the first later line equal to its indent plus `}`.

A panic's file is normalized before it is compared, since a module reached through `#[path]` reports
`src/../tests/vectors/<file>.rs`.

Every cargo and diff run has a 900 s limit. On expiry the whole process group is killed (a hung test
binary dies with cargo) and the record says `"timeout": true`. Each record is appended to the results
file as one JSON line.

`HELPERS` in `mutate.py` must equal `TOKEN_HELPERS` in `tests/conformance.rs`, or a red located in a
helper is called collateral, and `TEST_CFGS` the constant of that name, or the two resolve different
citations. `test_mutate.py` checks that the lists are equal.

## Catalog format

A catalog is a JSON array of mutations:

```
[{"row": "<matrix row id>", "label": "a", "desc": "what the mutation breaks",
  "tests": ["module::tests::cited_test", ...],
  "edits": [{"file": "src/<file>.rs", "old": "exact snippet", "new": "replacement"}]}]
```

`row` is a `CURATED` row id, or `control` for a mutation that checks the kit itself rather than a
row, or `note:<topic>` for evidence recorded beside the matrix. `file` is relative to the crate root.
Each `old` must occur exactly once in its file on the tree being tested.

## Read-only checks

- `ORIG=<tree> python3 -I -B mutate.py --check spec-<group>.json` prints
  `<row> <label> <file>: the old snippet occurs N times` for every edit whose snippet does not occur
  exactly once (a missing file counts as 0), then `N of M mutations broken`, and exits 1 when N > 0.
  Run it before a pass and after the tree changes; a broken mutation is rewritten to the equivalent
  edit on the current code.
- `SCR=<scratch> ORIG=<tree> python3 -I -B mutate.py --check-scratch` exits 2, naming the problem, when
  `$SCR/did-btcr2-rust` is the real tree, lies inside it or contains it, or `$SCR/target` is the real
  tree's `target`; otherwise it prints nothing and exits 0. A run makes the same checks first.
- `python3 -I -B report.py --cited <tree>/tests/conformance.rs RESULTS.jsonl...` prints
  `<row id> <Covered|Partial> <citation>` for each citation of a Covered or Partial row that no record
  of the same row lists in `red`, and `<row id> <Covered|Partial> (no record)` for such a row with no
  record. Records of `control` and `note:` rows evidence no matrix row. It exits 1 when it prints a
  Covered line (Partial lines are informational) and 2 on an input error.

## Reports

- `python3 -I -B report.py RESULTS.jsonl...` prints one markdown table line per record, the citations
  of each row that never went red, the rows with no `own` or `helper` red (`NO OWN-BODY RED`), and
  flags for unusable records (spec errors, compile errors, timeouts, cited tests that did not run).
- `python3 -I -B render_md.py TEMPLATE.md OUT.md RESULTS.jsonl...` fills the three markers of the
  template, each present exactly once: `@@TABLE@@` (one line per mutation), `@@FLOOR@@` (the own-body
  red per row) and `@@CITATIONS@@` (each citation and the mutations that turned it red). The table's
  uncited-red cell is `none` only for a mutation that every test survived in a finished full-suite
  run; it reads `spec error`, `did not compile`, `timeout`, `full suite not run` or
  `full suite timed out` for one that was not tested that far.

In every results reader a later record of the same `(row, label)` replaces the earlier one, so a
re-run after a fix-up supersedes the first attempt.

## Self-test

```
python3 -I -B test_mutate.py <path of did-btcr2-rust>
```

It reads the tree only (temporary files go to the system temp directory), prints `ok` and exits 0,
or names the first failed check and exits 1.
