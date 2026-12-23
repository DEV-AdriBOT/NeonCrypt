# Demo challenge

`demo-challenge.json` is a real `brute-force` preset package (8 rounds, 24 key bits hidden, 16 plaintext bytes known).
`demo-challenge.secret.json` is included **only because this is a public demo**; in a real challenge you never share it.

```bash
nc challenge inspect demo-challenge.json
cargo run --release -p nc-research --example solve_brute_force -- examples/challenge-demo/demo-challenge.json   # seconds
nc challenge verify --package demo-challenge.json --secret demo-challenge.secret.json --solution-file guess.txt --trim
```

Try writing your own solver from `specifications/NC-512.md` (or `tests/reference/nc512_ref.py`).
