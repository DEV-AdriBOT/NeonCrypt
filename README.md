# NeonCrypt

Developed by **NeonDev**. Two independent projects in one Cargo workspace:

| | **NC — NeonCipher-512** | **NS — NeonSecure** |
|---|---|---|
| What | An *original, experimental* 512-bit ARX block cipher for research and friendly cryptanalysis challenges | A command-line messenger built from **established** primitives and **published** protocols |
| Binary | `nc` | `ns` |
| Security status | **Unanalysed. Must not protect real information.** | **Not independently audited.** Uses libraries that themselves state they are unaudited (`ml-kem`, `ml-dsa`) |
| Depends on the other? | No | No — NS never uses NC |

> **NC is a toy for cryptography games.** Failing to break an NC challenge does not make NC secure, and nothing here
> claims it does. For real secrets use a vetted tool; NS is a careful implementation of published designs, not a
> substitute for an audited messenger.

## Quick start

```bash
cargo build --release          # target/release/nc and target/release/ns
cargo test --workspace
```

### NC: make a challenge for a friend

```bash
nc challenge create            # interactive: message, difficulty, writes two files
#  share:  challenge-<id>.json          (ciphertext + public parameters; no plaintext, no full key)
#  keep:   challenge-<id>.secret.json   (private)
nc challenge verify --package challenge-<id>.json --secret challenge-<id>.secret.json --solution-file guess.txt
```

Difficulty presets: `brute-force` (8 rounds, 24 key bits hidden, solvable by a script in seconds), `reduced` (4 rounds,
full key hidden, 64 known plaintext bytes — a genuine toy cryptanalysis target), `full` (64 rounds, nothing revealed —
expected to stay unsolved). See [docs/CHALLENGES.md](docs/CHALLENGES.md).

### NS: offline encrypted messages

```bash
ns identity create --name alice --keystore passphrase      # or --keystore os
ns identity export --out alice-bundle.txt                  # public; send to your contact
ns identity import bob-bundle.txt                          # shows Bob's fingerprint (UNVERIFIED)
ns identity verify bob                                     # type the fingerprint Bob read to you
echo "hello" | ns encrypt --to bob --out message.txt
ns decrypt --in message.txt                                # on the recipient's machine
```

Optional live chat over TCP: `ns chat listen 0.0.0.0:7777` / `ns chat connect host:7777 --to bob`.
See [docs/CLI.md](docs/CLI.md) and [specifications/NS-Protocol.md](specifications/NS-Protocol.md).

## What is implemented (and what is not)

Implemented and tested here: everything in the two CLIs listed in `docs/CLI.md`, including PQXDH (X25519 + ML-KEM-1024),
the Double Ratchet, Ed25519 + ML-DSA-87 dual-signed identity cards/bundles, Argon2id and OS-credential-store keystores,
replay protection, and TCP chat.

**Not implemented**, reported by `ns doctor` rather than faked: FIDO2 key protection, one-time prekeys, a post-quantum
ratchet, group chat. Reasons are in [docs/KEY-MANAGEMENT.md](docs/KEY-MANAGEMENT.md) and
[specifications/NS-Protocol.md](specifications/NS-Protocol.md) §9.

## Documentation

* [Installation](docs/INSTALL.md) · [CLI reference](docs/CLI.md) · [Challenges](docs/CHALLENGES.md)
* [NC-512 specification](specifications/NC-512.md) · [NS protocol](specifications/NS-Protocol.md)
* [Threat model](docs/THREAT-MODEL.md) · [Key management](docs/KEY-MANAGEMENT.md) · [Terminology](docs/TERMINOLOGY.md)
* [Research methodology](docs/RESEARCH-METHODOLOGY.md) · [Benchmarks & measurements](docs/BENCHMARKS.md) · [Testing](docs/TESTING.md)
* [Architecture decisions](docs/ARCHITECTURE.md) · [Reproducible builds](docs/REPRODUCIBLE-BUILDS.md)
* [SECURITY.md](SECURITY.md) (vulnerability disclosure, known limitations) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)

## Repository layout

```
crates/nc-core       NC-512 cipher, CTR mode (no NS dependency)
crates/nc-research   avalanche, key sensitivity, statistics, benchmarks, vectors, challenge packages
crates/nc-cli        `nc` binary
crates/ns-core       thin wrappers over audited-library primitives
crates/ns-protocol   identities, bundles, PQXDH, Double Ratchet, wire format
crates/ns-keystore   Argon2id / OS-credential-store protected storage
crates/ns-cli        `ns` binary (+ TCP chat)
specifications/      NC-512.md, NS-Protocol.md
tests/reference/     independent Python reference for NC-512; permutation search script
fuzz/                cargo-fuzz targets          benchmarks/  recorded measurements
examples/            sample challenge, NS walkthrough
```

## License

MIT, see [LICENSE](LICENSE).
