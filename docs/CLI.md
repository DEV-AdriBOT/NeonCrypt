# CLI reference

Both tools accept `--help` on every command. Secrets (keys, passphrases) are **never** accepted as command-line
arguments, so they cannot leak through shell history or process listings. They come from a hidden terminal prompt, a
file, or the first line of stdin. Error messages and `--json` outputs never contain secret material.

## `nc` — NeonCipher-512 (experimental)

| Command | Purpose |
|---|---|
| `nc version [--json]` | tool version and cipher parameters |
| `nc keygen --out PATH` / `--stdout` | random 512-bit test key (hex); refuses to print unless asked; file mode 0600; no overwrite without `--force` |
| `nc encrypt` / `nc decrypt` | CTR message mode, JSON envelope; `--block` for one raw 64-byte block (128 hex chars); `--rounds N`; `--format hex\|base64` |
| `nc challenge create` | interactive (or flags) challenge creation → package + secret file |
| `nc challenge inspect PKG [--json]` | validate and display a package |
| `nc challenge verify --package P --secret S [--solution-file F] [--trim] [--json]` | creator checks a proposed plaintext (exit 0 correct, 2 incorrect) |
| `nc challenge check-key --package P (--key-file F \| --key-stdin)` | test a candidate key against the package's known-plaintext hint |
| `nc challenge reveal --package P --secret S` | decrypt with the secret (gives away the answer) |
| `nc test [--seed N] [--json]` | built-in correctness checks and statistical measurements (cryptanalysis: *not performed*) |
| `nc benchmark [--seconds S] [--buffer-kib K] [--json]` | throughput vs AES-256 and ChaCha20 (use a release build) |
| `nc avalanche --target plaintext\|key --rounds R --trials N --seed S [--json]` | per-round avalanche / key-sensitivity measurement |
| `nc vectors [--verify] [--json]` | print / verify the frozen test vectors |
| `nc inspect [--rounds R] [--block-hex H] [--flip-bit B] [--key-file F] [--json]` | internal state after every round for synthetic data (default synthetic key `00..3f`) |

Key sources for `encrypt`, `decrypt`, `inspect`, `challenge check-key`: `--key-file PATH` (hex), `--key-stdin` (first line;
then data must come from `--in`), or a hidden prompt when interactive. Input: `--in FILE`, piped stdin, or a prompt.

Exit codes: `0` success, `1` error, `2` negative verification result.

## `ns` — NeonSecure

Global options: `--home DIR` (default: macOS `~/Library/Application Support/NeonSecure`, Windows `%APPDATA%\NeonSecure`,
Linux `$XDG_DATA_HOME/neonsecure` or `~/.local/share/neonsecure`; or `$NS_HOME`), `--passphrase-file PATH`,
`--passphrase-stdin`.

| Command | Purpose |
|---|---|
| `ns version [--json]` | version and algorithm suite |
| `ns identity create [--name N] [--keystore os\|passphrase]` | create the keystore, your identity and first prekeys |
| `ns identity export [--out F] [--card-only] [--rotate-prekeys] [--purge-retired] [--validity-days N]` | public card / prekey bundle (armored) |
| `ns identity import [FILE]` | import a contact's card or bundle (file or stdin); starts **unverified** |
| `ns identity verify CONTACT [--fingerprint "…"]` | mark verified after you type the fingerprint received out of band |
| `ns identity show \| list [--json]` | your identity / your contacts |
| `ns encrypt --to CONTACT [--in F] [--out F] [--allow-unverified]` | encrypt; starts a session (PQXDH) if none exists |
| `ns decrypt [--in F] [--out F] [--json]` | decrypt a packet; creates the session/contact for a first message |
| `ns session create --to CONTACT` | start a session now (the packet carries a short notice message) |
| `ns session list [--json]`, `ns session delete CONTACT` | manage sessions |
| `ns keystore status [--json]` | location, protection, available backends (OS store probed live; FIDO2 reported unsupported) |
| `ns doctor [--json]` | crypto self-tests (RFC vectors, ML-KEM, ML-DSA, AEAD), keystore, permissions, **list of unsupported features** |
| `ns chat listen ADDR [--to C]` / `ns chat connect ADDR --to C [--allow-unverified]` | optional TCP terminal chat |

`--json` is available on `nc` and `ns` commands that report data (`version`, `keygen --stdout`, `test`, `benchmark`,
`avalanche`, `vectors`, `inspect`, `challenge …`, `identity show/list`, `decrypt`, `session list`, `keystore status`,
`doctor`).

## Offline NS workflow

```
Bob:    ns identity create --name bob --keystore passphrase
Bob:    ns identity export --out bob.txt            # public → send to Alice (any channel)
Alice:  ns identity import bob.txt                  # prints Bob's fingerprint, status UNVERIFIED
        # Alice and Bob compare fingerprints by voice / in person (`ns identity show` prints your own)
Alice:  ns identity verify bob                      # type what Bob reads out
Alice:  echo "hello" | ns encrypt --to bob --out m1.txt        # send m1.txt to Bob
Bob:    ns decrypt --in m1.txt                      # also imports Alice's card (unverified until Bob verifies her)
Bob:    echo "hi" | ns encrypt --to alice --out m2.txt         # Bob can reply once he has received once
```

Keep prekeys fresh: `ns identity export --rotate-prekeys` (and occasionally `--purge-retired`) — see
[NS-Protocol §9](../specifications/NS-Protocol.md) for the forward-secrecy trade-off.
