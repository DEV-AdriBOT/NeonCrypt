#!/usr/bin/env bash
# Build release binaries for one target and package them with a SHA-256 checksum.
# Usage: scripts/build-release.sh <target-triple> [version]
# Reproducibility: --locked, fixed codegen settings (Cargo.toml), path remapping, SOURCE_DATE_EPOCH for archive mtimes.
set -euo pipefail
target="${1:?usage: $0 <target-triple> [version]}"
version="${2:-$(cargo metadata --no-deps --format-version 1 | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["packages"][0]["version"])')}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --pretty=%ct 2>/dev/null || echo 0)}"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${root}=/neoncrypt --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export CARGO_INCREMENTAL=0

cargo build --release --locked --target "$target" -p nc-cli -p ns-cli

name="neoncrypt-${version}-${target}"
stage="dist/${name}"
rm -rf "$stage" && mkdir -p "$stage"
ext=""; case "$target" in *windows*) ext=".exe";; esac
cp "target/${target}/release/nc${ext}" "target/${target}/release/ns${ext}" "$stage/"
cp README.md LICENSE SECURITY.md CHANGELOG.md "$stage/"
cp -r specifications docs "$stage/"

cd dist
case "$target" in
  *windows*) (command -v zip >/dev/null && zip -qr -X "${name}.zip" "$name") || 7z a -bso0 "${name}.zip" "$name"; archive="${name}.zip" ;;
  *) tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner -czf "${name}.tar.gz" "$name" 2>/dev/null \
       || tar -czf "${name}.tar.gz" "$name"; archive="${name}.tar.gz" ;;
esac
if command -v sha256sum >/dev/null; then sha256sum "$archive" > "${archive}.sha256"; else shasum -a 256 "$archive" > "${archive}.sha256"; fi
echo "built dist/${archive}"; cat "${archive}.sha256"
