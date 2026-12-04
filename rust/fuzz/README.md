# Fuzz targets

Coverage-guided fuzzing with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(needs a nightly Rust toolchain).

| Target | What it checks |
|---|---|
| `decrypt` | Arbitrary bytes opened as a file never panic, hang or exhaust memory |
| `keys` | Arbitrary bytes through every key parser; anything accepted encodes back to the same bytes |
| `tamper` | Any edit to a valid file (signed or not) makes decryption fail |

```bash
cargo install cargo-fuzz --locked
```

Seed the `decrypt` target with the test vectors, then run it for five minutes:

```bash
mkdir -p rust/fuzz/corpus/decrypt && cp vectors/*.qle rust/fuzz/corpus/decrypt/
```

```bash
cd rust && cargo +nightly fuzz run decrypt -- -max_total_time=300 -max_len=300000
```

Password-mode files are parsed but never key-stretched here, because 600,000 rounds of
PBKDF2 per input would make fuzzing useless; that path is covered by the test vectors.

The other two targets need no seed files:

```bash
cd rust && cargo +nightly fuzz run keys -- -max_total_time=300
```

```bash
cd rust && cargo +nightly fuzz run tamper -- -max_total_time=300
```

`decrypt` and `tamper` are slow: each input does real key-exchange work, so they manage
a few dozen inputs per second on one core, against several thousand for `keys`. A
five-minute run is a smoke test, not a fuzzing campaign.
