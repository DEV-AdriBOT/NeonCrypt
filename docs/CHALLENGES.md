# Cryptography challenges with NC

NC exists so friends can try to break it. A challenge is a ciphertext plus the public description of the cipher.

## Creating one

```bash
nc challenge create                       # interactive
# or non-interactive:
echo "a synthetic riddle" | nc challenge create --preset reduced --title "Round 1" --yes
```

Never use real information as the message. Outputs:

* `challenge-<id>.json` — **share this.** Contains: format/version, challenge id, the cipher name and spec version, the full
  public algorithm description (rotations, permutation, key schedule, constants, CTR layout), public parameters (rounds,
  nonce, plaintext length, any deliberate hints), and the ciphertext in hex and base64. It does **not** contain the
  plaintext or the full key.
* `challenge-<id>.secret.json` — **keep this.** Holds the key (mode 0600). It does not hold the plaintext.

### Presets

| Preset | Rounds | Hidden key | Hint | Meaning |
|---|---|---|---|---|
| `brute-force` | 8 | 24 bits | key prefix revealed; first 16 plaintext bytes known | solvable by exhaustive search in seconds (`cargo run --release -p nc-research --example solve_brute_force -- challenge.json` does it). Good for teaching how a "crib" works |
| `reduced` | 4 | all 512 bits | first 64 plaintext bytes known (one full keystream block); for messages of 64 bytes or fewer only the first half is revealed, so use a longer message for the full-block version | a real exercise: recover the key or the rest of the message from one known (counter block → keystream block) pair on a 4-round version. Not known to be easy or hard — nobody has tried |
| `full` | 64 | all 512 bits | none | the real cipher. Expect it to stay unsolved |

Custom: `--rounds N --hidden-key-bytes K --known-plaintext-bytes M`. Hints are shown in the package (`nc challenge inspect`).

## Checking a solution (creator side)

```bash
nc challenge verify --package challenge-ab12cd34.json --secret challenge-ab12cd34.secret.json --solution-file guess.txt
```

The exact bytes of the proposed plaintext are encrypted with the secret key and compared (in constant time) with the
ciphertext; use `--trim` to ignore one trailing newline. Exit 0 = correct, 2 = incorrect. Friends who found a *key*
can test it themselves against packages that carry a known-plaintext hint: `nc challenge check-key`.
`nc challenge reveal` prints the answer when the game is over.

## Attacker's view

You receive the package. Everything about the cipher is specified in `specifications/NC-512.md` (and embedded in the
package); a Python reference lives in `tests/reference/nc512_ref.py`; `nc inspect` shows round-by-round internal state of
synthetic data, `nc avalanche` measures diffusion. With CTR mode and a known plaintext prefix, the attacker knows
`keystream = ciphertext XOR plaintext` for those bytes, i.e. one or more `Encrypt(counter block)` outputs for known
inputs — a known-plaintext attack on the block cipher.

## Why failing to break a challenge proves nothing

* A cipher is secure only against the attacks that have been tried; a challenge shows that *these* friends with *this*
  much effort did not succeed. Practically every broken cipher survived someone's casual attempt.
* Real cryptanalysis takes years of expert work and public scrutiny (AES, SHA-3 and ML-KEM were each analysed by
  hundreds of researchers over years). A weekend with friends is a negligible sample.
* Designs fail for reasons unrelated to effort: a structural property nobody has looked for yet.
* Conversely, *breaking* a reduced-round challenge says little about 64 rounds. It is a hint about margin, nothing more.

NC's package therefore says so in its `notice` field. Treat challenge results as a game.
