# Verifying QLE yourself

Nothing here asks you to trust the authors. Each claim can be checked from this repository.

You need Python 3.10 or later, Rust 1.89 or later, and a C compiler (for the default
build's AES code). All commands are run from the repository root.

## 1. Check that two implementations agree

Both implementations were written by this project. What is separate is the cryptographic
code underneath them. The Python reference uses OpenSSL (through the `cryptography` package). The Rust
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

The Python command ends with `97/97 passed`: 69 test files, 5 key derivations and 23
key-parsing cases. The Rust commands report their tests as `ok`; one test checks the
same 97 cases. Both implementations sign and verify; 28 of the files test signatures.

The libraries underneath are checked against NIST's own vectors for ML-KEM-1024 and
ML-DSA-87 (`vectors/nist-acvp.json`). The Rust tests above include them (110 checks).
For the Python side:

```bash
python3 reference/python/verify_nist.py
```

This ends with `NIST vectors: 75/75 passed`. The Python library offers no way to run
NIST's encapsulation and decapsulation groups, so those are covered on the Rust side only.

Then check that each implementation can read what the other writes, in both modes,
with a pre-shared key, and signed:

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
python3 reference/python/interop_test.py rust/target/release/qle
```

This ends with `interop: 57 checks passed`. These commands run in CI on every push
(`.github/workflows/verify.yml`), together with a linter, dependency advisory scans, the
tests of the website's server function, and a rebuild of the website's WebAssembly file
that must match the committed one (section 5).

## 2. Check the design against the specification

| Claim | Where to check |
|---|---|
| Exact byte format and key schedule | [`SPEC.md`](SPEC.md) |
| The code does what the spec says | `reference/python/qle.py` (about 500 lines, sections cited) |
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

`/tmp/qle-demo.md` is now a copy of `README.md`. Nothing is ever overwritten, so remove
the three files before running these commands again:

```bash
rm /tmp/qle-demo.key /tmp/qle-demo.qle /tmp/qle-demo.md
```

## 4. Measure the speed

```bash
cargo run --release --locked --manifest-path rust/Cargo.toml --example bench
```

This encrypts and decrypts 1 GiB in memory, writing to nothing, so it measures the
library and not a disk. It prints MiB per second (1 GiB is 1024 MiB). On the 4-core
cloud machine used during development (Intel Xeon at 2.8 GHz with hardware AES), runs
at different times gave between about 2.1 and 3.7 GiB per second for encryption, 2.3
and 3.7 for decryption, and 0.6 to 1.1 for encrypting and signing. Signing is slower
because every chunk is also hashed with SHA-384, which that processor does not
accelerate. Your numbers will differ.

## 5. Check the website's WebAssembly file

The demo on the website runs `site/pkg/qle_wasm_bg.wasm`, which is committed to this
repository. To check that it is exactly what the source builds (on x86-64 Linux, with
rustup installed):

```bash
cargo install wasm-bindgen-cli --locked --version 0.2.130
```

```bash
sh wasm/build.sh /tmp/qle-pkg
```

```bash
cmp /tmp/qle-pkg/qle_wasm_bg.wasm site/pkg/qle_wasm_bg.wasm && cmp /tmp/qle-pkg/qle_wasm.js site/pkg/qle_wasm.js && echo identical
```

The script pins the compiler and builds a copy of the sources at a fixed path, because
the compiler's output depends on both. CI runs the same comparison on every push.

## What is not verifiable yet

- **No external audit.** Nobody independent has reviewed the design or the code.
- **Fuzzing has only just begun.** `rust/fuzz` holds three coverage-guided fuzz targets
  with instructions. They have had runs of a few minutes each, with no finding. The two
  targets that open whole files do real key-exchange work for every input and manage
  only a few dozen inputs per second, so their longest run so far (ten minutes) covered
  about 20,000 and 37,000 inputs. That is a smoke test, not a fuzzing campaign, and nothing runs
  continuously yet.
- **No constant-time verification or formal proof yet.** Section 9
  of the register lists which rules are not yet enforced by tooling.
- **The combiner has no published security proof.**
- **Vectors are not reproducible byte-for-byte.** Encryption uses fresh randomness, so
  the committed files are canonical; regenerating gives different valid files.
- **The website you visit.** Section 5 shows that the WebAssembly file in this
  repository is what the source builds. It cannot show that a web server is serving
  that file to you; a website can change what it serves on any visit.
- **Underlying libraries.** Their audit and FIPS-validation status has not been
  confirmed from primary sources.
