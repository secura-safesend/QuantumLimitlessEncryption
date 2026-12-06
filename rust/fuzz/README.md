# Fuzz targets

Coverage-guided fuzzing with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(needs a nightly Rust toolchain). Every target covers both format versions.

| Target | What it checks |
|---|---|
| `decrypt` | Arbitrary bytes opened as a file never panic, hang or exhaust memory; streaming and all-or-nothing decryption agree on every input |
| `keys` | Arbitrary bytes through every key parser; anything accepted encodes back to the same bytes and keeps its version |
| `tamper` | Any edit to a valid file (version 1 or 2, signed or not, empty or not) makes decryption fail |
| `roundtrip` | Arbitrary plaintext and options: decryption gives back exactly the plaintext and signer, and a wrong key, pre-shared key or sender fails |

```bash
cargo install cargo-fuzz --locked
```

Seed the `decrypt` target with the test vectors of both versions (all but the 24 MB
one), then run it for five minutes:

```bash
mkdir -p rust/fuzz/corpus/decrypt && find vectors -name '*.qle' -size -300k -exec cp {} rust/fuzz/corpus/decrypt/ \;
```

```bash
cd rust && cargo +nightly fuzz run decrypt -- -max_total_time=300 -max_len=300000
```

Password-mode files are parsed but never key-stretched here, because Argon2id (or
600,000 rounds of PBKDF2) per input would make fuzzing useless; that path is covered by
the test vectors and `tests/robustness.rs`.

The other targets need no seed files:

```bash
cd rust && cargo +nightly fuzz run keys -- -max_total_time=300
```

```bash
cd rust && cargo +nightly fuzz run tamper -- -max_total_time=300
```

```bash
cd rust && cargo +nightly fuzz run roundtrip -- -max_total_time=300 -max_len=200000
```

`decrypt`, `tamper` and `roundtrip` are slow: each input does real key-exchange work
(a version 2 file costs a FrodoKEM operation per recipient, about 9 ms), so they manage
tens of inputs per second on one core, against thousands for `keys`. A five-minute run
is a smoke test, not a fuzzing campaign. The scheduled CI workflow runs each target for
longer and keeps no corpus between runs.
