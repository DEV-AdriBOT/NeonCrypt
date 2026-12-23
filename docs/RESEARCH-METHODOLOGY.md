# Research methodology

Three kinds of evidence exist in this repository. They are kept apart on purpose.

| Kind | What it shows | Where | Status for NC |
|---|---|---|---|
| **Correctness** | The code does what the spec says: round trips, frozen test vectors, an independent reference implementation, property tests, fuzzing | `nc test`, `nc vectors --verify`, `cargo test`, `fuzz/` | Done |
| **Statistical measurement** | Output is not trivially structured: per-round avalanche, SAC, key sensitivity, keystream sanity tests | `nc avalanche`, `nc test`, `docs/BENCHMARKS.md` | Done, limited power |
| **Cryptanalysis** | The cost of the best attack: differential/linear/rotational/integral/related-key/algebraic analysis, bounds, proofs | none | **Not performed** |

## Method

* Experiments are deterministic: seeds are recorded, a non-cryptographic xoshiro256** generator drives sampling, so any
  number in the docs can be regenerated with the printed command.
* Avalanche is computed on the full 512-bit internal state after every round using one encryption trace per (sample,
  flipped bit); reported statistics are the mean, the per-input-bit extremes, and the strict-avalanche matrix deviation
  (max and RMS) against the noise floor `0.5/sqrt(samples)`.
* Interpretation rule: a measurement may *falsify* a design ("diffusion is incomplete at round r") but cannot *establish*
  security. Passing everything is the expected outcome for any reasonable ARX design.
* Design choices that were searched rather than guessed (the word permutation) have their search script in the repo
  (`tests/reference/perm_search.py`); choices that were guessed (rotation constants, round count) are labelled as such.
* Reduced-round variants are exposed (`--rounds`) precisely so that attacks can be measured against round count, the usual
  way a cipher's margin is estimated.

## What would count as real analysis

Public, reproducible work such as: a differential/linear trail search with computed bounds per round count; a rotational-XOR
analysis; an integral/division-property study; a related-key analysis exploiting the invertible schedule; attacks on the
challenge presets with documented cost. Contributions are welcome via pull request to this file (see CONTRIBUTING.md).
Results found so far: none.
