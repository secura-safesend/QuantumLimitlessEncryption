# Verifying QLE yourself

Nothing here asks you to trust the authors. Each claim can be checked from this repository.

## 1. Check that two independent implementations agree

The Python reference uses OpenSSL (through the `cryptography` package). The Rust
library uses RustCrypto crates for key exchange, key derivation and key wrapping, and
by default AWS-LC for bulk AES-GCM. AWS-LC and OpenSSL share ancestry, so the Rust
tests are also run with `--no-default-features`, which uses pure-Rust AES-GCM and
shares no cryptographic code with the Python side. Both implementations encrypt and
decrypt.

```bash
pip install -r reference/python/requirements.txt
```

```bash
python3 reference/python/verify_vectors.py
```

```bash
cargo test --release --locked --manifest-path rust/Cargo.toml
```

```bash
cargo test --release --locked --no-default-features --manifest-path rust/Cargo.toml
```

The Python command ends with `90/90 passed`: 66 test files, 5 key derivations and 19
key-parsing cases. The Rust commands report their tests as `ok`; one test checks the
same 90 cases. Both implementations sign and verify; 26 of the files test signatures.

Then check that each implementation can read what the other writes, in both modes,
with a pre-shared key, and signed:

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
python3 reference/python/interop_test.py rust/target/release/qle
```

This ends with `interop: 55 checks passed`. These commands run in CI on every push
(`.github/workflows/verify.yml`), together with a linter, a dependency advisory scan and
a WebAssembly build.

## 2. Check the design against the specification

| Claim | Where to check |
|---|---|
| Exact byte format and key schedule | [`SPEC.md`](SPEC.md) |
| The code does what the spec says | `reference/python/qle.py` (about 480 lines, sections cited) |
| Known weaknesses, the rule for each, and what enforces it today | [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) |
| What is and is not protected | [`THREAT-MODEL.md`](THREAT-MODEL.md) |
| What the code depends on | [`DEPENDENCIES.md`](DEPENDENCIES.md) |
| Tampered, truncated and malformed files are rejected | the `bad-*` files in [`vectors/`](../vectors) |

## 3. Round-trip a file yourself

```bash
python3 reference/python/qle.py keygen /tmp/qle-demo.key
```

```bash
python3 reference/python/qle.py encrypt "$(python3 reference/python/qle.py pub /tmp/qle-demo.key)" README.md /tmp/qle-demo.qle
```

```bash
python3 reference/python/qle.py decrypt /tmp/qle-demo.key /tmp/qle-demo.qle /tmp/qle-demo.md
```

## 4. Measure the speed

```bash
cargo run --release --locked --manifest-path rust/Cargo.toml --example bench
```

This encrypts and decrypts 1 GiB in memory. On the 4-core cloud machine used during
development it reported about 3.7 GiB per second for encryption and decryption, and
about 1.1 GiB per second for encrypting and signing. Signing is slower because every
chunk is also hashed with SHA-384, which that machine's processor does not accelerate.
Your numbers will differ.

## What is not verifiable yet

- **No external audit.** Nobody independent has reviewed the design or the code.
- **No constant-time verification, coverage-guided fuzzing or formal proof yet.** Section 9
  of the register lists which rules are not yet enforced by tooling.
- **The combiner has no published security proof.**
- **Vectors are not reproducible byte-for-byte.** Encryption uses fresh randomness, so
  the committed files are canonical; regenerating gives different valid files.
- **The website's WebAssembly file is committed prebuilt** (`site/pkg`). You can rebuild
  it with `wasm/build.sh`, but byte-for-byte reproducibility has not been established.
- **Underlying libraries.** Their audit and FIPS-validation status has not been
  confirmed from primary sources.
