# Verifying QLE yourself

Nothing here asks you to trust the authors. Each claim can be checked from this repository.

## 1. Check that two independent implementations agree

The Python reference uses OpenSSL (through the `cryptography` package). The Rust
library uses pure-Rust RustCrypto crates. They share no cryptographic code, and both
encrypt and decrypt.

```bash
pip install -r reference/python/requirements.txt
```

```bash
python3 reference/python/verify_vectors.py
```

```bash
cargo test --release --locked --manifest-path rust/Cargo.toml
```

The Python command ends with `39/39 passed`; the Rust command reports its tests as `ok`
(one of them checks the same 39 vectors).

Then check that each implementation can read what the other writes, in both modes and
with a pre-shared key:

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
python3 reference/python/interop_test.py rust/target/release/qle
```

This ends with `interop: 41 checks passed`. The same commands run in CI on every push
(`.github/workflows/verify.yml`).

## 2. Check the design against the specification

| Claim | Where to check |
|---|---|
| Exact byte format and key schedule | [`SPEC.md`](SPEC.md) |
| The code does what the spec says | `reference/python/qle.py` (about 300 lines, sections cited) |
| Every known weakness and the rule that blocks it | [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) |
| Tampered, truncated and malformed files are rejected | the `bad-*` files in [`vectors/`](../vectors) |

## 3. Round-trip a file yourself

```bash
python3 reference/python/qle.py keygen my.key
```

```bash
python3 reference/python/qle.py encrypt "$(python3 reference/python/qle.py pub my.key)" README.md out.qle
```

```bash
python3 reference/python/qle.py decrypt my.key out.qle roundtrip.md
```

## What is not verifiable yet

- **No external audit.** Nobody independent has reviewed the design or the code.
- **No constant-time verification, fuzzing or formal proof yet.** These are rules in the
  register that are not yet enforced by tooling.
- **Vectors are not reproducible byte-for-byte.** Encryption uses fresh randomness, so
  the committed files are canonical; regenerating gives different valid files.
- **The website's WebAssembly file is committed prebuilt** (`site/pkg`). You can rebuild
  it with `wasm/build.sh`, but byte-for-byte reproducibility has not been established.
- **Underlying libraries.** Their audit and FIPS-validation status has not been
  confirmed from primary sources.
