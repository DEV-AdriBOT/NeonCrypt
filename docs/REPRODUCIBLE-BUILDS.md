# Reproducible builds

`scripts/build-release.sh <target>` builds with `--locked` (exact `Cargo.lock`), `CARGO_INCREMENTAL=0`, the fixed release
profile in `Cargo.toml` (lto, 1 codegen unit, strip, panic=abort), `--remap-path-prefix` for the source and cargo
directories, and archive timestamps from `SOURCE_DATE_EPOCH` (last commit time; 0 outside git).

**Checked here:** on one machine (Apple M1, same checkout path, same toolchain), building `aarch64-apple-darwin` twice from a
wiped target directory produced byte-identical `nc` and `ns` binaries
(`nc` sha256 `8eece59ded059d7b076d6c1be61d202c2da231bc807f5e2f2e657185d55931c1`, `ns` sha256 `739f81575efa9d9475b17f0d4e8dc5eddb738b7074bd6527d6766448892817a2`; both builds matched).

**Not checked:** bit-for-bit equality across different machines, paths, OS versions or toolchain versions; Windows and Linux.
Builds are reproducible only with the same Rust version (pin one when verifying a release) and the same target. The `.tar.gz`
uses GNU tar options for deterministic ordering/ownership; macOS's bsdtar falls back to a plain archive, so compare the
binaries inside, not the archives, on macOS.

To verify a release: check out the tag, install the toolchain version noted in the release, run the script, compare the
SHA-256 of `nc`/`ns` with those extracted from the release archive.
