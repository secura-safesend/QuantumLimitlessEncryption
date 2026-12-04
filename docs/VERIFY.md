# Verifying QLE yourself

Nothing here asks you to trust the authors. Each claim can be checked from this repository.

## 1. Check that two independent implementations agree

The Python reference uses OpenSSL (through the `cryptography` package). The Rust
verifier uses pure-Rust RustCrypto crates. They share no cryptographic code.

```bash
pip install -r reference/python/requirements.txt
```

```bash
python3 reference/python/verify_vectors.py
```

```bash
cargo run --release --locked --manifest-path reference/rust/Cargo.toml -- vectors
```

Each prints one line per test and ends with `39/39 passed`. The same commands run in
CI on every push (`.github/workflows/verify.yml`).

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
- **Encryption is implemented once.** The Rust verifier only decrypts and derives keys,
  so the writer side has a single implementation.
- **No constant-time verification, fuzzing or formal proof yet.** These are rules in the
  register that are not yet enforced by tooling.
- **Vectors are not reproducible byte-for-byte.** Encryption uses fresh randomness, so
  the committed files are canonical; regenerating gives different valid files.
- **Underlying libraries.** Their audit and FIPS-validation status has not been
  confirmed from primary sources.
