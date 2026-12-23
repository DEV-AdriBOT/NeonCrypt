# Benchmarks

Recorded outputs live in `results/`. Regenerate:

```bash
cargo build --release
./target/release/nc benchmark --seconds 2
./target/release/nc avalanche --target plaintext --rounds 64 --trials 64 --seed 1
./target/release/nc avalanche --target key --rounds 64 --trials 32 --seed 1
```

Interpretation and caveats: `docs/BENCHMARKS.md`. Results are from one Apple M1 and are not portable.
