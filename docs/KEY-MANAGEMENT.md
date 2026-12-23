# Key management (NS)

## Layout

```
<home>/keystore.json      public header: format, vault id, protection, Argon2id parameters + wrapped master key
<home>/records/*.rec      identity, prekeys, contact-*, session-*, seen-*  (each AEAD-sealed)
```

Directory mode 0700, files 0600 on Unix; writes are atomic (temp file + rename). Records are
`"NSK1" || nonce(24) || XChaCha20-Poly1305(record_key, nonce, AAD = "NeonSecure-v1 record|<vault id>|<name>")`, so a record
copied under another name fails authentication. `record_key = HKDF-SHA-512(salt = vault id, ikm = master key)`.

## Protections (chosen explicitly at creation; never substituted silently)

| `--keystore` | Master key lives in | Notes |
|---|---|---|
| `passphrase` | the header, wrapped with `Argon2id(passphrase, salt)` (64 MiB, t=3, p=1) → XChaCha20-Poly1305; the AAD binds the vault id and KDF parameters | passphrase ≥ 10 characters enforced; supplied via hidden prompt, `--passphrase-file`, or `--passphrase-stdin`. Opening refuses Argon2id parameters below 19 MiB / 2 passes (downgrade protection) |
| `os` | the OS credential store: macOS Keychain, Windows Credential Manager, Linux Secret Service (D-Bus) via the `keyring` crate | creation first probes the store (write/read/delete); if unavailable it **fails** with the reason — it does not fall back to a passphrase store. The data files are still encrypted; deleting the credential makes them unrecoverable |

Verified in this project: macOS Keychain on Apple Silicon (`cargo test -p ns-keystore -- --ignored` and
`ns keystore status`). Windows and Linux backends are compiled against but have **not** been run on those systems.

## FIDO2 — not supported (blocker, not an omission by accident)

The natural design is the CTAP2 `hmac-secret` extension: a security key derives a per-credential secret that wraps the
master key (a second factor next to the passphrase). It was not implemented because no authenticator was available to
test against, and untested authentication code is worse than none. (A Rust CTAP crate, `ctap-hid-fido2`, exists; it was
not evaluated.) `ns keystore status` and `ns doctor` report `fido2: UNSUPPORTED`. If you want it, open an issue naming the
authenticators you can test with.

## Lifecycle

* **Identity**: generated once; there is no rotation or revocation protocol (a new identity is a new fingerprint to verify).
  The only backup is the keystore directory itself (plus its passphrase / OS credential). Restoring an old backup breaks
  forward secrecy and replay protection (see the specification).
* **Prekeys**: `ns identity export --rotate-prekeys` creates a fresh signed prekey + ML-KEM prekey; up to 8 previous sets
  stay as *retired* so late first-flight messages still decrypt; `--purge-retired` deletes them (forward secrecy for those
  first flights; late messages to them then fail). Bundles are valid for `--validity-days` (default 30, max 365).
* **Sessions**: kept until `ns session delete`; message keys are deleted when used.
* **Memory**: secrets are wrapped in zeroizing types and cleared on drop where the libraries allow; no `mlock`, so they can
  reach swap or core dumps.
* **NC keys**: `nc keygen` writes a hex test key (0600). NC keys are throwaway test data.
