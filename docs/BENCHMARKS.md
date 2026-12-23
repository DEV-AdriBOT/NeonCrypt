# Measurements and benchmarks

**These are measurements, not security proofs.** Reproduce with the commands shown; raw outputs are in
`benchmarks/results/`.

## 1. Avalanche (plaintext), 64 rounds

`nc avalanche --target plaintext --rounds 64 --trials 64 --seed 1` — 64 random (key, block) samples, each flipping all 512
input bits one at a time. Round 0 is the state after the initial key addition. "mean" is the average fraction of the 512
state bits that differ (ideal 0.5); "SAC rms" is the RMS deviation of the per-(input bit, output bit) flip probability from
0.5. With 64 samples the pure-noise floor of that RMS is 0.5/sqrt(64) = **0.0625**.

| Round | mean | min input bit | max input bit | SAC rms |
|---|---|---|---|---|
| 0 | 0.0039 | 0.0020 | 0.0052 | 0.4988 |
| 1 | 0.0110 | 0.0039 | 0.0155 | 0.4960 |
| 2 | 0.0298 | 0.0078 | 0.0488 | 0.4881 |
| 3 | 0.0766 | 0.0198 | 0.1107 | 0.4672 |
| 4 | 0.1423 | 0.0254 | 0.2188 | 0.4263 |
| 6 | 0.4002 | 0.1658 | 0.4754 | 0.2308 |
| 8 | 0.4979 | 0.4327 | 0.5086 | 0.0664 |
| 9 | 0.4998 | 0.4909 | 0.5080 | 0.0625 |
| 12 | 0.5000 | 0.4929 | 0.5098 | 0.0625 |
| 16 | 0.5001 | 0.4926 | 0.5081 | 0.0625 |
| 32 | 0.4999 | 0.4926 | 0.5096 | 0.0626 |
| 64 | 0.5001 | 0.4933 | 0.5074 | 0.0624 |

Reading: the mean reaches 0.5 (within 0.01) at round 8, and the SAC RMS sits at the noise floor from round 9 on. With 64
samples the test cannot see deviations much smaller than ~0.06 per cell, so this says "no gross diffusion defect", nothing more.

## 2. Key sensitivity, 64 rounds

`nc avalanche --target key --rounds 64 --trials 32 --seed 1` (noise floor 0.5/sqrt(32) = 0.088).

| Round | mean | min | max | SAC rms |
|---|---|---|---|---|
| 0 | 0.0283 | 0.0078 | 0.0450 | 0.4894 |
| 1 | 0.1646 | 0.0432 | 0.2452 | 0.4209 |
| 2 | 0.4051 | 0.1959 | 0.4789 | 0.2278 |
| 3 | 0.4978 | 0.4633 | 0.5109 | 0.0917 |
| 4 | 0.4999 | 0.4889 | 0.5121 | 0.0884 |
| 8 | 0.5001 | 0.4844 | 0.5133 | 0.0885 |
| 64 | 0.5000 | 0.4868 | 0.5109 | 0.0882 |

The key schedule diffuses faster than the data path (mean 0.498 at round 3).

## 3. Throughput

`nc benchmark --seconds 2` on **Apple M1, macOS 27.4, single thread, Rust 1.100 release build** (lto, 1 codegen unit):

| Algorithm | MiB/s |
|---|---|
| NC-512, 64 rounds (CTR) | 442.7 |
| NC-512, 32 rounds | 843.0 |
| NC-512, 16 rounds | 1553.4 |
| AES-256 (`aes` crate, ARMv8 crypto extensions, 16-byte block loop) | 7386.9 |
| ChaCha20 (`chacha20` crate) | 1764.5 |

NC at 64 rounds is about 4x slower than ChaCha20 and 17x slower than hardware-accelerated AES on this machine. These are
single runs on one machine; the AES figure uses dedicated CPU instructions, NC and ChaCha20 are portable software. Speed
says nothing about security. A second run a few minutes earlier gave 462/889/1680/7871/1826 (about 5% variation).

## 4. Correctness and statistical checks (`nc test`)

Keystream tests on 1 MiB of 64-round CTR output (monobit, byte chi-square, lag-1 serial correlation) pass; the same tests are
shown to *fail* on constant, biased and ramp data (`statistical_battery_passes_on_keystream_and_fails_on_bias`). They are a
sanity check only, not NIST STS / TestU01.

## 5. Not measured

No differential/linear/rotational/integral analysis, no bit-level diffusion bound, no related-key or slide analysis, no
cache/timing measurements, no results on x86-64, Windows or Linux hardware.
