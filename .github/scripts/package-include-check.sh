#!/usr/bin/env bash
# Fails when a tracked file under src, tests, fixtures or specs-snapshot is not in the packaged
# crate. The include allowlist in Cargo.toml decides what `cargo package` ships, so a fixture with
# a new extension, or a pattern dropped from the list, leaves a test target that does not build
# from the published crate, unnoticed until publishing.
#
# Compares `cargo package -p did-btcr2 --list` with `git ls-files` over those four directories.
# It uses --list only: a full `cargo package` fails on the unpublished bech32-rust path
# dependency. It also fails, instead of passing with nothing to compare, when git lists no file
# under the four directories or when the package list has no Cargo.toml.
#
# Usage: package-include-check.sh (no arguments; run from anywhere inside the repository)
set -euo pipefail

usage() {
  echo "usage: $0 (no arguments)" >&2
  exit 2
}

[ $# -eq 0 ] || usage

# sort and comm must agree on the order.
export LC_ALL=C

cd "$(git rev-parse --show-toplevel)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Under pipefail a failing cargo or git aborts the script instead of leaving an empty list.
cargo package -p did-btcr2 --list --allow-dirty --locked | sort > "$tmp/packaged"
git -c core.quotePath=false ls-files src tests fixtures specs-snapshot | sort > "$tmp/tracked"

# Either list being empty would make the comparison below pass vacuously.
if [[ ! -s "$tmp/tracked" ]]; then
  echo "package-include-check: git ls-files lists no file under src, tests, fixtures or specs-snapshot" >&2
  exit 1
fi
if ! grep -qxF 'Cargo.toml' "$tmp/packaged"; then
  echo "package-include-check: the package list has no Cargo.toml, so it is not a cargo package list" >&2
  exit 1
fi

missing=$(comm -23 "$tmp/tracked" "$tmp/packaged")
if [[ -n "$missing" ]]; then
  echo "package-include-check: tracked files the packaged crate leaves out (widen include in Cargo.toml):" >&2
  echo "$missing" >&2
  exit 1
fi
echo "package-include-check: every tracked file under src, tests, fixtures and specs-snapshot is packaged"
