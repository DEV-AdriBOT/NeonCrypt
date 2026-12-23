# Threat model

## NC

NC has **no** threat model beyond "friends playing a cryptanalysis game". It does not defend any asset. Adversaries,
guarantees and assumptions are intentionally absent; see [specifications/NC-512.md](../specifications/NC-512.md) §7.

## NS

### Assets
Identity private keys (Ed25519, ML-DSA-87, X25519), prekey secrets, ratchet/session state, message plaintext, contact
verification state.

### Adversaries considered

| Adversary | Can | Defended? |
|---|---|---|
| Passive network observer / recorder | read every packet, store it for decades | Yes: AEAD + hybrid key agreement; resists a future quantum computer through ML-KEM-1024. Sees metadata (see below) |
| Active network attacker | drop, delay, reorder, replay, modify, inject packets | Yes: AEAD integrity, replay rejection, state committed only after authentication. Cannot prevent dropping/delay |
| Malicious bundle distributor (MITM at key exchange) | substitute a bundle with their own | **Only if the user verifies the fingerprint.** Unverified contacts are refused by default for encryption; decrypt labels unverified senders |
| Someone who steals the keystore directory | read files | Contents are encrypted with XChaCha20-Poly1305 under a master key. Passphrase keystore: offline guessing is slowed by Argon2id (64 MiB, 3 passes) and strength depends on the passphrase (minimum 10 chars enforced). OS keystore: the attacker also needs the OS credential store |
| Someone who steals the keystore **and** the passphrase / OS login | decrypt | No |
| Future compromise of long-term keys (device theft, later) | read recorded traffic | Past messages in established sessions stay protected (message keys deleted). **First-flight** messages are exposed if the prekeys they used were not yet purged |
| Quantum computer (future) | break X25519 / Ed25519 | Confidentiality of recorded sessions: protected by ML-KEM-1024 (assuming it holds). Identity authentication: requires breaking *both* Ed25519 and ML-DSA-87 |
| Cryptanalytic break of one primitive | | Hybrid design tolerates the break of X25519 *or* ML-KEM for key agreement, Ed25519 *or* ML-DSA for authentication |
| Malformed-input attacker | send crafted packets/files | Parsers bounds-checked, size-capped, canonical, fuzzed; panics are bugs |

### Not defended
* A compromised endpoint (malware, keyloggers, a debugger, memory dumps, swap, core dumps).
* Traffic analysis: who talks to whom, when, how much (sizes bucketed to 256 bytes only). The first packet carries the
  sender's name and public keys in clear. TCP chat exposes IP addresses.
* Rollback/clone of the keystore (breaks replay protection and forward secrecy).
* Denial of service by an attacker who can corrupt files or flood packets.
* Implementation bugs in the unaudited NS code or in `ml-kem`/`ml-dsa`.
* Side channels beyond what the libraries provide (the `*-dalek` and RustCrypto crates aim at constant-time operation;
  not verified here). `ns` is not designed for shared multi-user machines.
* Social engineering of the fingerprint comparison.

### Security assumptions
1. The OS CSPRNG is sound. 2. X25519/ML-KEM or (for combined security) at least one of them is secure; HKDF-SHA-512 /
HMAC-SHA-512 behave as PRFs; XChaCha20-Poly1305 is a secure AEAD; Ed25519/ML-DSA-87 are unforgeable. 3. Users compare
fingerprints over a channel the attacker does not control. 4. The local machine is not compromised while keys are in use.
5. The keystore is not restored from old backups.
