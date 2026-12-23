#!/usr/bin/env bash
# Set the next version in Cargo.toml, Cargo.lock and README.md.
# Usage: bump-version.sh none|patch|minor|major
# Prints the resulting version on stdout.

set -euo pipefail

bump="${1:?usage: bump-version.sh none|patch|minor|major}"

current=$(sed -n '/^\[package\]/,/^\[dependencies\]/s/^version = "\(.*\)"\r\{0,1\}$/\1/p' Cargo.toml)
if [[ ! "$current" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  echo "Unexpected version in Cargo.toml: '$current'" >&2
  exit 1
fi
major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}

case "$bump" in
  none) echo "$current"; exit 0 ;;
  patch) next="$major.$minor.$((patch + 1))" ;;
  minor) next="$major.$((minor + 1)).0" ;;
  major) next="$((major + 1)).0.0" ;;
  *) echo "Unknown bump: '$bump'" >&2; exit 1 ;;
esac

escaped=${current//./\\.}
sed -i "/^\[package\]/,/^\[dependencies\]/s/^version = \"$escaped\"/version = \"$next\"/" Cargo.toml
sed -i "s/v$escaped\b/v$next/g" README.md
cargo update --workspace --quiet

echo "$next"
