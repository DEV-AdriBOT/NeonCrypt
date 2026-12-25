# Changelog

All notable changes. Format: Keep a Changelog; versions follow SemVer. Pre-1.0: no stability promise for file formats.

## [Unreleased]

### Added
- NS: one-time X25519 prekeys (PQXDH `OPK`/`DH4`) for use with a server. New packet type 5, `Handshake::one_time_id`,
  `PrekeyStore::{generate_one_time, find_one_time, consume_one_time}`, `Session::initiate_with_one_time`.
  Existing packets and records are unchanged; session and prekey records move to version 2 only when they hold a
  one-time prekey. The caller deletes a one-time prekey only after the first message authenticated.

## [0.1.0] - unreleased

### Added
- **NC-512/v0.1**: 512-bit ARX block cipher (8×64-bit words, 64 rounds, reduced-round variants), experimental CTR mode,
  key schedule, independent Python reference implementation and 8 cross-checked test vectors.
- `nc` CLI: `version keygen encrypt decrypt challenge {create,inspect,verify,check-key,reveal} test benchmark avalanche vectors inspect`.
- Research tooling: per-round avalanche and key-sensitivity (SAC) measurements, keystream sanity battery,
  throughput comparison with AES-256 and ChaCha20, round-by-round state inspection.
- Challenge packages (`neoncrypt.nc.challenge` v1) with presets `brute-force`, `reduced`, `full`.
- **NS v1**: PQXDH (X25519 + ML-KEM-1024, HKDF-SHA-512), Double Ratchet (XChaCha20-Poly1305), Ed25519 + ML-DSA-87
  dual-signed identity cards and prekey bundles, ASCII-armored packets, padding, replay protection.
- `ns` CLI: `version identity {create,export,import,verify,show,list} encrypt decrypt session {create,list,delete}
  keystore status doctor chat {listen,connect}`.
- Keystore: Argon2id-protected software keystore and OS credential store (macOS Keychain verified; Windows and Linux
  backends compile but are not tested on those systems).
- Tests: unit, property-based, CLI end-to-end, malformed-input; fuzz targets; CI and release workflows.

### Fixed during development
- `ns decrypt` accepted a replayed initial message and replaced the existing session (found by manual end-to-end
  testing; now rejected, with persistent handshake-id tracking and a regression test).
- `ns chat` did not terminate when its input ended (socket now shut down on EOF).

### Not implemented
FIDO2, one-time prekeys, post-quantum ratchet, group messaging. See `ns doctor`.
