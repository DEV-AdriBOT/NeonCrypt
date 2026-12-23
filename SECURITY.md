# Security Policy

## Status of the two projects

* **NeonCipher-512 (NC) is experimental research software.** It has had no cryptanalysis. It must not be used to protect
  real, sensitive or valuable information, in any form. A discovered weakness in NC is an *expected research outcome*,
  not a vulnerability in a product; please still report it (see below) — it is welcome.
* **NeonSecure (NS) has not been independently audited.** It is built from reviewed protocols and maintained libraries,
  but the composition, the CLI and the storage layer are new code. The post-quantum crates it relies on
  (`ml-kem`, `ml-dsa`) state in their own documentation that they have never been independently audited. Do not treat NS
  as equivalent to an audited messenger. No audit has taken place; if one ever does, this file will name the auditor,
  scope and date.

## Reporting a vulnerability

Please report privately, not in a public issue:

1. Use GitHub's *Private vulnerability reporting* ("Security" tab → "Report a vulnerability") on the repository. (The
   maintainers should enable this feature in the repository settings and may add a security e-mail address here once
   one is chosen; none is published yet.)
2. Include: affected component and version/commit, a description, steps or a proof of concept, and your assessment of impact.
3. Expect an acknowledgement within 7 days and a fix or a documented decision within 90 days. We ask for coordinated
   disclosure: please allow that window before publishing, and tell us if you need a different timeline.
4. Credit is given in the changelog unless you prefer otherwise.

In scope: NS protocol/implementation flaws (key handling, replay, authentication bypass, parsing crashes, storage),
NC implementation bugs (non-invertibility, panics on untrusted input). NC cryptanalytic results (distinguishers,
key recovery, reduced-round attacks) are research contributions: report them and they will be recorded in
`docs/RESEARCH-METHODOLOGY.md` with credit.

Out of scope: attacks that require a compromised endpoint (malware, a debugger, physical access to an unlocked session),
breaking the underlying primitives (report those upstream), and the documented limitations below.

## Known limitations (non-exhaustive; see the specifications)

NC
* No cryptanalysis. The key schedule is invertible (one subkey reveals the key). CTR mode has no authentication.
* Round count (64) and rotation constants are unjustified by analysis.

NS
* Not audited (above). `ml-kem`/`ml-dsa` unaudited.
* First-flight messages have limited forward secrecy until the recipient rotates/purges prekeys; no one-time prekeys.
* The double ratchet's DH steps are classical: no post-quantum post-compromise security.
* The initial packet reveals the sender's card (name and public keys); headers and message sizes (256-byte buckets) are visible.
* Replay and forward-secrecy guarantees depend on the local keystore; restoring an old backup or copying it to a second
  device breaks them.
* The OS credential store protects against other users and (depending on the OS) other applications; it does not protect
  against malware running as you. Passphrase keystores are only as strong as the passphrase.
* `ns chat` uses plain TCP: payloads are end-to-end encrypted, but IP addresses, timing and sizes are visible. Peer
  authentication comes from verified identities, not from the connection.
* Key material is zeroized on drop where the libraries allow, but process memory, swap and core dumps are not protected
  (no `mlock`).
* FIDO2 is not supported.
* Dependency audit: `cargo audit` reports no vulnerabilities; it reports three *unmaintained* crates (`zbus_names`,
  `zvariant`, `zvariant_derive`) pulled in by the Linux Secret Service backend of `keyring`.
