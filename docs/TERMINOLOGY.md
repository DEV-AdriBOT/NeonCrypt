# Cryptographic terminology used in this repository

* **ARX** — a cipher built only from modular **A**ddition, bit **R**otation and **X**OR.
* **Block cipher** — a keyed permutation of fixed-size blocks (NC: 512 bits). **Mode** (CTR) turns it into a stream cipher.
* **CTR mode** — encrypts a counter and XORs the result with the data. Needs a unique nonce per message; gives no authentication.
* **Nonce** — "number used once". Reusing one with the same key in CTR mode reveals the XOR of two plaintexts.
* **Round / subkey / key schedule** — a round is one application of the repeated step; the key schedule expands the key
  into per-round subkeys.
* **Avalanche effect** — flipping one input bit should flip about half the output bits. Measured, not proven.
* **SAC (strict avalanche criterion)** — each output bit flips with probability 1/2 when any single input bit flips.
* **Diffusion / confusion** — spreading input influence over all output bits / making the relation to the key complex.
* **Known-plaintext attack** — the attacker knows some (plaintext, ciphertext) pairs.
* **Differential / linear / rotational / integral cryptanalysis** — families of attacks on block ciphers (not performed on NC).
* **Security level** — the work an attacker needs, as the best *known* attack, in bits. A key size is only an upper bound.
* **AEAD** — authenticated encryption with associated data: confidentiality plus integrity (XChaCha20-Poly1305).
* **KEM** — key-encapsulation mechanism: a public-key way to agree on a random secret (ML-KEM-1024).
* **ML-KEM / ML-DSA** — NIST FIPS 203 / 204 post-quantum KEM / signature (formerly Kyber / Dilithium).
* **X25519 / Ed25519** — elliptic-curve Diffie-Hellman / signature on Curve25519.
* **Hybrid** — combining a classical and a post-quantum scheme so the result is secure if *either* holds.
* **HKDF** — HMAC-based key derivation function; **Argon2id** — memory-hard password hashing.
* **PQXDH** — Signal's asynchronous key agreement using X25519 plus a post-quantum KEM. **X3DH** — its classical predecessor.
* **Double Ratchet** — Signal's per-message key evolution giving forward secrecy and post-compromise security.
* **Forward secrecy** — a later key compromise does not reveal earlier messages. **Post-compromise security** — a session
  heals after a compromise once fresh key exchanges happen.
* **Prekey / prekey bundle** — public keys published in advance so someone can start a session while you are offline.
* **Fingerprint / safety number** — a hash of your public keys compared out of band to detect impersonation.
* **Replay** — resending a captured valid message to have it accepted again.
* **Harvest now, decrypt later** — recording ciphertext today to break it with a future quantum computer.
* **Zeroize** — overwriting secret memory when no longer needed.
