# Installation

## From a release archive

Download `neoncrypt-<version>-<target>.tar.gz` (or `.zip` on Windows) and its `.sha256`, then verify and unpack:

```bash
shasum -a 256 -c neoncrypt-0.1.0-aarch64-apple-darwin.tar.gz.sha256      # Linux: sha256sum -c ...
tar xzf neoncrypt-0.1.0-aarch64-apple-darwin.tar.gz
# put nc and ns on your PATH
```

Windows (PowerShell): `Get-FileHash .\neoncrypt-0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256` and compare with the `.sha256` file.
The release workflow also publishes a combined `SHA256SUMS`. Checksums prove the download matches the build, not that the
build is trustworthy; for that, build from source and compare (see REPRODUCIBLE-BUILDS.md).

Targets: `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`. (Release binaries have not been produced by CI yet; see TESTING.md for what was verified.)

## From source

Requires Rust >= 1.89 (`rustup update stable`).

```bash
git clone <repo> && cd NeonCrypt
cargo build --release          # binaries: target/release/nc, target/release/ns
cargo install --path crates/nc-cli && cargo install --path crates/ns-cli
```

Linux: the OS-keyring backend uses the Secret Service over D-Bus; building needs `libdbus-1-dev` and `pkg-config`
(Debian/Ubuntu) or the equivalent, and running needs a Secret Service provider (GNOME Keyring, KeePassXC...). Without one,
use `--keystore passphrase`. Run `ns doctor` after installing.

## Verify an installation

```bash
nc test && nc vectors --verify
ns doctor
```
