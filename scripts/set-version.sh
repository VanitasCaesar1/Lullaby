#!/bin/sh
# Set the release version everywhere it is written: the workspace Cargo.toml (the one source the
# server reports at /version), Cargo.lock, web/package.json and its lockfile. Then add the
# CHANGELOG.md section and tag: see site/content/docs/getting-started/upgrading.mdx ("Making a release").
#   scripts/set-version.sh 0.2.0
set -eu
version="${1:?usage: scripts/set-version.sh <major.minor.patch>}"
case "$version" in
  *[!0-9.]* | .* | *. | *..*) echo "not a version: $version" >&2; exit 1 ;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
# [workspace.package] version = "..."
awk -v v="$version" '
  /^\[workspace.package\]/ { in_pkg = 1 }
  /^\[/ && !/^\[workspace.package\]/ { in_pkg = 0 }
  in_pkg && /^version = / { print "version = \"" v "\""; next }
  { print }
' Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml
cargo update --workspace --offline >/dev/null 2>&1 || cargo update --workspace >/dev/null
(cd web && npm version "$version" --no-git-tag-version --allow-same-version >/dev/null)
echo "version $version: Cargo.toml, Cargo.lock, web/package.json, web/package-lock.json"
grep -q "^## $version" CHANGELOG.md || echo "now add a '## $version (<date>)' section to CHANGELOG.md"
