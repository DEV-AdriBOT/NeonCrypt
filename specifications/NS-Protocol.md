# NeonSecure (NS) Protocol — Specification v1

**Status:** implemented and tested, **not independently audited**. NS composes published, reviewed protocols from
established primitives. It introduces no new key-combination or ratcheting construction. Where this document says
"as specified", the cited specification is authoritative and this document only records the instantiation choices.

## 1. References

| Item | Reference |
|---|---|
| Key agreement | Signal, *The PQXDH Key Agreement Protocol* (Kret, Schmidt) — X25519 + a post-quantum KEM |
| Session / ratchet | Signal, *The Double Ratchet Algorithm* (Perrin, Marlinspike), revision 1 |
| Predecessor of PQXDH | Signal, *The X3DH Key Agreement Protocol* |
| X25519 | RFC 7748 |
| Ed25519 | RFC 8032 |
| ML-KEM-1024 | NIST FIPS 203 |
| ML-DSA-87 | NIST FIPS 204 |
| HKDF / HMAC | RFC 5869 / RFC 2104 (SHA-512, FIPS 180-4) |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha, RFC 8439 |
| Argon2id | RFC 9106 |

## 2. Primitives and libraries

| Capability | Algorithm | Library (crate) |
|---|---|---|
| Classical key agreement | X25519 | `x25519-dalek` |
| Post-quantum KEM | ML-KEM-1024 | `ml-kem` (RustCrypto) |
| AEAD | XChaCha20-Poly1305 | `chacha20poly1305` (RustCrypto) |
| Classical signatures | Ed25519 (strict verification) | `ed25519-dalek` |
| Post-quantum signatures | ML-DSA-87 | `ml-dsa` (RustCrypto) |
| KDF | HKDF-SHA-512, HMAC-SHA-512 | `hkdf`, `hmac`, `sha2` |
| Password KDF (keystore) | Argon2id, 64 MiB / 3 passes / 1 lane | `argon2` |
| Randomness | OS CSPRNG | `getrandom` |

`ml-kem` and `ml-dsa` state in their own README files that they have **never been independently audited**. NS inherits
that caveat. No primitive is implemented in this repository; `ns-core` only fixes parameters, checks lengths and
zeroizes secrets.

## 3. Identities

An identity holds three key pairs: Ed25519 (signing), ML-DSA-87 (signing), X25519 (identity DH key `IK`).

**Identity card** (public):

```
name (<=64 bytes UTF-8, printable) | created (u64) | Ed25519 pk (32) | ML-DSA-87 pk (2592) | X25519 IK pk (32)
| Ed25519 signature (64) | ML-DSA-87 signature (4627)
```

Both signatures cover `"NeonSecure-v1 identity-card\0" || body`. A card is valid only if **both** verify
(logical AND: a forger must break both schemes). The self-signature shows the keys belong together; it does not show who
owns them. Binding a card to a person is done by the user comparing fingerprints out of band.

**Fingerprint** = SHA-512(`"NeonSecure-v1 fingerprint\0" || Ed25519 pk || ML-DSA pk || IK pk`). It is shown as the first
24 bytes (192 bits) in 8 groups of 6 hex digits. It covers every public key, including the post-quantum key. The name is
not part of it.

*Deviation from Signal:* Signal uses one Curve25519 key for both DH and (via XEdDSA) signing. NS keeps a separate
Ed25519 key and cross-signs the X25519 key inside the card, which avoids XEdDSA/Ed25519 key conversion.

## 4. Prekey bundle (offline key publication)

```
card | spk_id (u32) | SPK pk (X25519, 32) | pq_id (u32) | PQSPK ek (ML-KEM-1024, 1568) | created (u64) | expires (u64)
| Ed25519 sig (64) | ML-DSA-87 sig (4627)
```

Signatures cover `"NeonSecure-v1 prekey-bundle\0" || body` and are made with the identity's signing keys. Receivers check
both signatures, `expires > now`, `created <= now + 24 h`, and `expires - created <= 366 days`. The ML-KEM-1024
encapsulation key is checked by the FIPS 203 modulus test when it is used. The bundle is exchanged **out of band** (a
file or pasted text) or, with a server, by upload.

A bundle holds a *signed prekey + post-quantum last-resort prekey*. **One-time prekeys** are optional and are *not*
part of the bundle: they are X25519 keys (`id (u32)`, public key (32)) that a server hands out once each, next to the
bundle. They are not signed, as in PQXDH. A server that substitutes its own one-time key can make the handshake fail,
but it learns nothing, because `SK` also depends on `DH1`, `DH2`, `DH3` and the KEM secret. The post-quantum prekey stays
a last-resort key: PQXDH defines one-time prekeys for the X25519 part only.

*Added after v1:* one-time prekey secrets live in the `PrekeyStore` (at most 256). A record without one-time prekeys is
written exactly as before (record version 1); one with them uses record version 2. Version 1 records still load.

## 5. Key agreement (PQXDH as specified)

Alice (initiator) holds identity `IK_A`; Bob's verified bundle gives `IK_B`, `SPK_B`, `PQSPK_B`.

```
EK_A      = fresh X25519 key pair
(CT, SS)  = ML-KEM-1024.Encaps(PQSPK_B)
DH1 = DH(IK_A, SPK_B)    DH2 = DH(EK_A, IK_B)    DH3 = DH(EK_A, SPK_B)
DH4 = DH(EK_A, OPK_B)    only if Alice was given a one-time prekey
SK  = HKDF-SHA-512( salt = 0^64, ikm = 0xFF^32 || DH1 || DH2 || DH3 [|| DH4] || SS,
                    info = "NeonSecure-v1 PQXDH X25519 ML-KEM-1024 HKDF-SHA-512", L = 32 )
```

All DH outputs equal to zero (low-order points) abort. Bob computes the same values from `SPK_B`, `IK_B`, the matching
one-time secret (if the handshake names one) and the decapsulated `SS`. ML-KEM decapsulation uses implicit rejection: a corrupted ciphertext produces a random key and the
first AEAD authentication fails.

Associated data of the session:

```
AD = fp(IK_A) || fp(IK_B) || SHA-512("NeonSecure-v1 handshake\0" || EK_A || CT || spk_id || pq_id [|| opk_id])[0..32]
```

**Handshake encoding.** Without a one-time prekey the handshake is `EK_A (32) | CT (1568) | spk_id | pq_id` and the
initial message is packet type 3, unchanged. With one it is the same followed by `opk_id (u32)` and the packet type is
**5**. A decoder that does not know type 5 rejects it, so a one-time prekey is never silently ignored.

**Consuming a one-time prekey.** `Session::respond` only reads the prekey store. The caller deletes the one-time
secret (`PrekeyStore::consume_one_time`) after `respond` returned `Ok`, that is, after the first message authenticated
under the derived key. A forged or corrupted initial message therefore cannot use up keys. Once deleted, the key is
gone: a replayed initial message that names it fails with `UnknownPrekey`. An application must route repeats of an
accepted handshake to the session that owns it (section 8) before calling `respond` again. The relay side, delivering
each public key only once, is outside NS. A relay that delivers one twice defeats the one-time property, not
confidentiality: the second initiator's message cannot be decrypted once the secret is gone. Running out of one-time
keys is handled by omitting them (the handshake then has the original form).

*Deviation (adds context only):* PQXDH's AD is the two identity keys. NS also binds the full SHA-512 fingerprints (thus
the post-quantum signing keys) and the handshake transcript, so every message authenticates exactly this handshake. The
32-byte handshake hash is the **handshake id**.

## 6. Session: Double Ratchet (as specified)

Instantiation of the Double Ratchet's abstract functions:

| Function | Instantiation |
|---|---|
| `GENERATE_DH`, `DH` | X25519 (zero output rejected) |
| `KDF_RK(rk, dh_out)` | HKDF-SHA-512, salt = `rk`, ikm = `dh_out`, info = `"NeonSecure-v1 DoubleRatchet RK"`, 64 bytes → (new `rk`, `ck`) |
| `KDF_CK(ck)` | `mk = HMAC-SHA-512(ck, 0x01)[0..32]`, `ck' = HMAC-SHA-512(ck, 0x02)[0..32]` |
| `ENCRYPT(mk, pt, ad)` | HKDF-SHA-512(salt = 0^64, ikm = `mk`, info = `"NeonSecure-v1 DoubleRatchet MSG"`, 56 bytes) → XChaCha20-Poly1305 key (32) and nonce (24); AD = `AD || header` |
| `HEADER` | `dh (32) || pn (u32) || n (u32)` — authenticated, **not** encrypted |

Initialisation: Alice runs `RatchetInitAlice(SK, SPK_B)`; Bob runs `RatchetInitBob(SK, SPK_B key pair)` — Bob's signed
prekey is his first ratchet key, as in the Signal specifications. Nonces are derived, not random; that is safe because
each message key is used for exactly one message.

Constants: `MAX_SKIP = 1000` messages per chain (a larger gap is rejected), at most 2000 stored skipped keys (oldest
evicted). Decryption works on a copy of the state and commits only after the AEAD tag verifies, so forged packets cannot
desynchronise a session.

**Padding** (not in the Signal specs): plaintexts are padded ISO/IEC 7816-4 style (`0x80` then zeros) to a multiple of
256 bytes inside the AEAD. Maximum plaintext 1 MiB.

**Initial-message re-sending:** until the initiator authenticates a message from the responder, every outgoing packet is
an *initial message* (handshake parameters repeated). This lets the responder start from any of the first messages if
they arrive out of order. After the first reply the initiator sends plain *message* packets.

The responder cannot send until it has received (Double Ratchet property): `ns encrypt` reports this clearly.

## 7. Wire format

All integers big-endian. Fields are length-prefixed (`u32`) or fixed-size; decoders are bounds-checked, enforce maximum
sizes before allocating, and reject trailing bytes (one canonical encoding per value; fuzzed).

```
packet   = "NSEC" | version (1) | type (1) | body
type 1   identity card          type 2   prekey bundle
type 3   initial message = len32(sender card) | EK_A (32) | CT (1568) | spk_id | pq_id | header (40) | len32(ciphertext)
type 4   message         = header (40) | len32(ciphertext)
type 5   initial message with one-time prekey = as type 3, with `opk_id (u32)` after `pq_id`
```

Packets are exchanged as ASCII armor: Base64 in 64-column lines between `-----BEGIN NEONSECURE <TYPE>-----` and
`-----END NEONSECURE <TYPE>-----`; the label must match the packet type.

## 8. Replay protection

1. **Within a session:** each message key is deleted when used. A message whose number is below the chain position and not
   in the skipped-key store is rejected as a replay; a used skipped key is deleted.
2. **Initial messages:** the CLI persists the id of every accepted handshake per contact. A replayed initial message is
   processed only by the session that owns that handshake (and rejected by rule 1), and is rejected outright if that
   session was replaced or deleted. It can never reset or recreate a session. *(Manual end-to-end testing found a bug in an
   earlier draft of the CLI that let a replayed initial message reset the session; it was fixed and a regression test now
   covers it.)*
3. Replays older than a purged prekey cannot be decrypted at all (the key is gone).

Limitation: replay protection depends on the persisted state. Restoring an old copy of the keystore (a rollback) or
loading it on a second device resurrects message keys and seen-handshake ids and defeats rules 1–2.

## 9. Guarantees — offline messages versus established sessions

NS can be used with no network and no server (files or pasted text). The guarantees differ by phase.

| Property | First flight (initial messages, before the peer has replied) | Established session (after one round trip) |
|---|---|---|
| Confidentiality against network attacker | Yes, if the bundle came from the real owner. Hybrid: holds if **either** X25519 **or** ML-KEM-1024 holds | Same |
| Harvest-now-decrypt-later (future quantum computer) | Protected (ML-KEM-1024 contributes to `SK`) | Protected: every root key derives from `SK`; ratchet DH steps are classical but chain from it |
| Forward secrecy | **Limited** (improved when a one-time prekey was used and deleted, see section 5: then compromising `SPK_B` and `IK_B` no longer exposes the first flight, unless the post-quantum last-resort prekey is also broken or kept): protected only until Bob deletes the prekeys (`SPK_B`, `PQSPK_B`). Compromise of those prekeys plus `IK_B` exposes `SK` and everything sent before Bob's first reply. Rotating (`ns identity export --rotate-prekeys`) and purging (`--purge-retired`) limits the window | **Yes, per message:** message keys are deleted after use and the DH ratchet renews the root key; compromise of current state does not reveal past messages |
| Post-compromise security (healing) | No | Yes, after a DH-ratchet round trip — classical (X25519) only; **no post-quantum post-compromise security** |
| Sender authentication | Implicit via `DH1`: only the holder of `IK_A` can derive `SK`. Meaningful only if the receiver verified Alice's fingerprint | Same (AD binds both fingerprints and the handshake) |
| Message integrity | AEAD (Poly1305) | AEAD |
| Replay protection | Yes (§8); depends on persisted state | Yes |
| Deniability | Messages are not signed (deniable). The bundle is signed (publishing it is attributable) | Same |
| Out-of-order / lost messages | Tolerated up to `MAX_SKIP` | Tolerated up to `MAX_SKIP` |
| Metadata | Sender card (name, public keys) and handshake are **in the clear** in the initial packet; ratchet public keys and counters are in clear headers; length is visible at 256-byte granularity | Ratchet header and sizes visible |

Not provided: group messaging, multi-device, post-quantum ratchet (e.g. Signal's SPQR/triple ratchet), post-quantum
one-time prekeys, header encryption, anonymity, transport-level protection of metadata, protection against a compromised endpoint.

## 10. Identity verification

A newly imported contact is **unverified**. `ns encrypt` refuses to encrypt to an unverified contact unless
`--allow-unverified` is passed; `ns decrypt` labels messages from unverified identities. `ns identity verify` marks a
contact verified only if the user types the contact's real fingerprint (obtained over a trusted channel) and it
matches. Verification pins the *keys*: a later card with different keys has a different fingerprint and is a different
contact.

## 11. Hybrid signature rule

Cards and bundles carry independent Ed25519 and ML-DSA-87 signatures; both must verify. This is plain dual signing,
not a new construction. Messages themselves are not signed. NS therefore uses ML-DSA-87 only where it is meaningful
(authenticating public key material); the Double Ratchet has no use for signatures.

## 12. Algorithm availability

Nothing is substituted silently. If the OS credential store is unavailable the keystore is not created and the user is
told (`--keystore passphrase` is an explicit choice). FIDO2 is reported as unsupported (see `docs/KEY-MANAGEMENT.md`).
`ns doctor` lists every unsupported feature.
