# Architecture decisions

## Layout changes relative to the original plan

* The **challenge package logic lives in `nc-research`** (`challenge.rs`), not in `nc-cli`, so it is testable and fuzzable
  as a library. `nc-cli` only does I/O and prompting.
* `ns-core` is a thin *primitive wrapper* layer; **PQXDH, the Double Ratchet and the wire format live in `ns-protocol`**;
  persistence lives in `ns-keystore`. TCP chat lives in `ns-cli` (`chat.rs`) because it is only a transport for packets.
* `tests/` at the repo root holds the **independent Python reference** and the permutation search; Rust tests live next to
  their crates (`crates/*/tests/`). `fuzz/` is a separate cargo-fuzz package excluded from the workspace.
* `examples/` has a sample challenge and an NS walkthrough; `crates/nc-research/examples/solve_brute_force.rs` is a runnable solver.
* `rust-toolchain.toml` pins "stable"; MSRV 1.89 is set by `ml-kem` and `aes`.

## Decisions

1. **NC and NS are fully independent.** NS crates have no path to `nc-*`; CI checks `cargo tree`.
2. **NC reduced rounds and deliberate hints** (revealed key prefix, known plaintext) exist so challenges can be solvable at
   several difficulty levels. Hints are explicit fields in the public package.
3. **Challenge verification uses a private secret file** holding the key (never the plaintext): the creator re-encrypts a
   proposal and compares in constant time. No hash/commitment of the plaintext is published (it would permit offline guessing).
4. **No custom protocol for NS.** Published PQXDH + Double Ratchet, instantiated with SHA-512 HKDF/HMAC and XChaCha20-Poly1305.
   Deviations (AD binding, separate Ed25519/X25519 identity keys cross-signed in the card, padding, no one-time prekeys)
   are listed in the spec.
5. **Hybrid signatures = both must verify**; used for cards and bundles only.
6. **Canonical hand-written binary encoding** (no serde for protocol data): one encoding per value, size caps before
   allocation, trailing bytes rejected, easy to fuzz.
7. **No silent fallback.** Unavailable OS keystore => failure with reason. FIDO2 => reported unsupported.
8. **Secrets never in argv**; passphrases from prompt, file or stdin; keys likewise.
9. **State commit after authentication** in the ratchet, **persisted seen-handshake ids** against replayed first flights.
10. **Secret storage via sealed records** with AAD binding record name and vault id; Argon2id parameters validated on open.
11. **Dependency policy:** maintained RustCrypto/dalek crates; `cargo audit` in CI. Heavy crates (`keyring`, `argon2`) are
    confined to `ns-keystore`.
