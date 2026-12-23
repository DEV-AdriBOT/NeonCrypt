# Testing — what was run, and what was not

Last full run: Apple M1, macOS, Rust 1.100 stable (2026-12). `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings` and `cargo test --workspace`: all clean, **69 tests passed, 1 ignored** (the OS-keyring test,
which needs a desktop credential store; it was run separately with `-- --ignored` and passed on macOS).

| Area | Tests |
|---|---|
| `nc-core` (12) | round-trip for every round count 1–64, boundary lengths (0, 1, 63, 64, 65...), invalid rounds/key length, permutation/rotation constraints, trace consistency; property tests: block round-trip, injectivity under 1-bit change, CTR round-trip |
| `nc-research` (14) | frozen vectors, challenge create/verify/reveal, package never contains plaintext or the full key, 14 malformed-package cases rejected, input validation, a real brute-force solve of the 16-bit variant, avalanche/key-sensitivity thresholds, seed reproducibility, statistical tests pass on keystream **and fail on biased data**, hex/base64 |
| `ns-core` (10) | RFC 7748 §6.1 (X25519), RFC 8032 test 1 (Ed25519), RFC 4231 case 1 (HMAC-SHA-512), HKDF-SHA-512 vs an independent Python implementation, AEAD tamper cases, ML-KEM-1024 round trip/implicit rejection/non-canonical key rejection, hybrid signature needs both |
| `ns-protocol` (23) | full conversation both ways, replay (messages, initial message, after session deletion), out-of-order and skipped keys, `MAX_SKIP`, tamper (ciphertext/header/handshake fields) without corrupting state, wrong recipient, identity substitution, prekey rotation/purge, state persistence mid-conversation, padding, armor, canonical decoding; property tests: decoders never panic on random bytes, bit-flipped packets never decrypt, any delivery order decrypts exactly once |
| `ns-keystore` (5 + 1 ignored) | Argon2id keystore round trip, wrong passphrase, tamper detection (record bytes, record renamed, weakened KDF parameters), Unix file modes 0700/0600, typed vault |
| `ns-cli` (5) | end-to-end through the real binary with two keystores: verify, encrypt/decrypt, replay, **regression for the replayed-first-flight session reset**, tamper, unverified refusal, wrong passphrase, no passphrase flag, malformed packets, doctor/status output |

## Cross-checks

* NC vectors are reproduced by the independent `tests/reference/nc512_ref.py` (CI job `vectors-cross-check`).
* **Official vectors used:** RFC 7748, RFC 8032, RFC 4231. **Not used:** NIST ACVP vectors for ML-KEM/ML-DSA and the
  XChaCha20-Poly1305 draft vectors — NS relies on the upstream crates' own test suites for those and tests behaviour only.
  HKDF-SHA-512 has no RFC vectors; the independent Python check is the substitute.

## Fuzzing

`fuzz/` (cargo-fuzz, nightly): `nc_challenge_json`, `nc_block_roundtrip`, `ns_packet_decode`, `ns_armor_decode`,
`ns_state_decode`. One run of 45 s per target: no crashes (about 5.2 M, 10.1 M, 2.9 M, 2.5 M and 35 k executions). That is a
smoke test, not a campaign. Coverage of `ns_packet_decode` is shallow by nature: a fuzzer cannot forge valid ML-DSA/Ed25519
signatures, so most inputs are rejected at signature checks; `ns_state_decode` (unsigned persisted state) goes deeper but
runs slowly (ML-DSA key derivation per input).

## Other verification

* `cargo audit` (advisory DB loaded 2026-12-23): 0 vulnerabilities, 3 unmaintained-crate warnings (`zbus_names`, `zvariant`,
  `zvariant_derive`; Linux Secret Service path).
* Live: TCP chat between two keystores on localhost (both directions, clean exit); macOS Keychain keystore; release packaging
  for `aarch64-apple-darwin` with SHA-256 file; reproducibility check (identical binaries over two clean builds).
* Cross-platform: `x86_64-apple-darwin` **built**; `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu` only passed `cargo check` (compiles; never linked or run).

## Not run

The GitHub Actions workflows (`ci.yml`, `release.yml`) have never executed (YAML syntax parses). Tests on Windows and Linux,
Linux Secret Service, Windows Credential Manager, x86-64 runtime, and any multi-machine reproducibility are untested.
There is no third-party audit of NS and no cryptanalysis of NC.
