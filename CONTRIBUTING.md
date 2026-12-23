# Contributing

Thank you for helping. Ground rules specific to this project:

1. **Honesty over polish.** Do not add security claims, benchmark numbers or test results that you did not produce.
   Measurements go in `benchmarks/results/` with the command, seed and machine noted.
2. **Keep NC and NS separate.** NS must never depend on `nc-*` crates. CI enforces this (`cargo tree` check).
3. **No home-made primitives in NS.** New cryptography in NS must come from maintained libraries and a published
   protocol. Changes to the protocol need a spec update in `specifications/NS-Protocol.md` in the same pull request.
4. **Changing NC means a new spec version** (`SPEC_VERSION`), new test vectors cross-checked with
   `tests/reference/nc512_ref.py`, and an updated `specifications/NC-512.md`.
5. **Secrets never travel through argv, logs or error messages.** Reviewers will look for this.

## Before opening a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit
# if you touched parsers or protocol state, run the fuzzers for a few minutes:
cd fuzz && cargo +nightly fuzz run ns_packet_decode -- -max_total_time=120
```

Add a test with every bug fix (the replay-reset bug in `ns decrypt` is the model: found by hand, then pinned by
`offline_exchange_replay_and_tamper`). Cryptanalytic results on NC are welcome as issues or PRs to
`docs/RESEARCH-METHODOLOGY.md`. Report security issues privately per [SECURITY.md](SECURITY.md).

By contributing you agree your work is licensed under the MIT license of this repository.
