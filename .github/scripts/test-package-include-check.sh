#!/usr/bin/env bash
# Tests package-include-check.sh against throwaway git repositories and a stub `cargo` that
# prints a canned package list and logs its calls.
#
# The stub refuses any arguments but the guard's exact `cargo package` call, so a changed
# invocation fails here instead of being compared against a canned list it no longer produces.
# The repositories stage their files without committing, so no git identity is needed:
# `git ls-files` lists the index. Needs bash, git and coreutils; no Rust toolchain and no network.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

mkdir "$work/bin"
cat > "$work/bin/cargo" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$CARGO_STUB_LOG"
if [ "$*" != "package -p did-btcr2 --list --allow-dirty --locked" ]; then
  echo "cargo stub: unexpected arguments: $*" >&2
  exit 3
fi
if [ -n "${CARGO_STUB_FAIL-}" ]; then
  exit 101
fi
cat "$CARGO_STUB_LIST"
STUB
chmod +x "$work/bin/cargo"

# One tracked file in each checked directory, one tracked file outside them, and one untracked
# file inside them.
git -c init.defaultBranch=main init -q "$work/repo"
for f in src/lib.rs tests/a.rs fixtures/v/x.txt specs-snapshot/i.md docs/notes.md; do
  mkdir -p "$work/repo/${f%/*}"
  echo x > "$work/repo/$f"
done
git -C "$work/repo" add src/lib.rs tests/a.rs fixtures/v/x.txt specs-snapshot/i.md docs/notes.md
echo x > "$work/repo/fixtures/v/untracked.txt"

# Nothing tracked under the checked directories.
git -c init.defaultBranch=main init -q "$work/empty"
mkdir -p "$work/empty/docs"
echo x > "$work/empty/docs/notes.md"
git -C "$work/empty" add docs/notes.md

cat > "$work/complete.list" <<'LIST'
.cargo_vcs_info.json
Cargo.toml
Cargo.toml.orig
fixtures/v/x.txt
specs-snapshot/i.md
src/lib.rs
tests/a.rs
LIST
grep -vxF 'fixtures/v/x.txt' "$work/complete.list" > "$work/missing-x.list"
# Cargo.toml.orig stays, so only an exact-line match finds the manifest missing.
grep -vxF 'Cargo.toml' "$work/complete.list" > "$work/no-manifest.list"
: > "$work/empty.list"

# run <name> <expected exit: a number or "nonzero"> <directory> <list file> [guard args...]:
# runs the guard in <directory> against the stub. Its output goes to $work/<name>.out and the
# stub's call log to $work/<name>.calls. Set CARGO_STUB_FAIL to make the stub fail.
run() {
  local name=$1 want=$2 dir=$3 list=$4 got=0
  shift 4
  : > "$work/$name.calls"
  (cd "$dir" && PATH="$work/bin:$PATH" CARGO_STUB_LIST="$list" CARGO_STUB_LOG="$work/$name.calls" CARGO_STUB_FAIL="${CARGO_STUB_FAIL-}" bash "$here/package-include-check.sh" "$@") > "$work/$name.out" 2>&1 || got=$?
  if [ "$want" = nonzero ]; then
    [ "$got" -ne 0 ] || fail "$name: exit 0, expected non-zero"
  elif [ "$got" -ne "$want" ]; then
    fail "$name: exit $got, expected $want; output: $(paste -sd '|' - < "$work/$name.out")"
  fi
}

expect_output() {
  grep -qF -- "$2" "$work/$1.out" || fail "$1: output lacks '$2'"
}

expect_no_output() {
  if grep -qF -- "$2" "$work/$1.out"; then fail "$1: output names '$2'"; fi
}

# Everything tracked is packaged.
run complete 0 "$work/repo" "$work/complete.list"
expect_output complete 'is packaged'

# The guard finds the repository root from a subdirectory.
run from-subdirectory 0 "$work/repo/fixtures/v" "$work/complete.list"

# A tracked fixture the package leaves out is named, and nothing else is: not the packaged
# files, not a tracked file outside the checked directories, not an untracked file.
run missing-file 1 "$work/repo" "$work/missing-x.list"
expect_output missing-file 'fixtures/v/x.txt'
for other in src/lib.rs docs/notes.md fixtures/v/untracked.txt; do
  expect_no_output missing-file "$other"
done

# Nothing tracked under the checked directories is a failure, not an empty comparison.
run empty-tracked-list 1 "$work/empty" "$work/complete.list"
expect_output empty-tracked-list 'lists no file'

# A list without Cargo.toml is not a cargo package list, whatever else it holds.
run no-manifest 1 "$work/repo" "$work/no-manifest.list"
expect_output no-manifest 'no Cargo.toml'

run empty-package-list 1 "$work/repo" "$work/empty.list"
expect_output empty-package-list 'no Cargo.toml'

# A failing cargo is not a pass.
CARGO_STUB_FAIL=1 run cargo-fails nonzero "$work/repo" "$work/complete.list"
expect_no_output cargo-fails 'is packaged'

# An argument is a usage error that runs nothing.
run usage 2 "$work/repo" "$work/complete.list" extra
expect_output usage 'usage:'
if [ -s "$work/usage.calls" ]; then fail "usage: the cargo stub was called"; fi

if [ "$failures" -ne 0 ]; then
  echo "$failures failure(s)" >&2
  exit 1
fi
echo "package-include-check.sh: all cases passed"
