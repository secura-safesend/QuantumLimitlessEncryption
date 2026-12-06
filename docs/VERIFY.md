# Verifying QLE yourself

Nothing here asks you to trust the authors. Each claim can be checked from this repository.

You need Python 3.12 or later, Rust 1.89 or later, and a C compiler (for the default
build's AES code). Sections 6 to 8 need more, as they say. All commands are run from
the repository root.

## 1. Check that two implementations agree

Both implementations were written by this project. What is separate is the cryptographic
code underneath them. The Python reference uses OpenSSL (through the `cryptography`
package) and, for FrodoKEM, this project's own `frodokem.py`. The Rust library uses
RustCrypto crates and `frodo-kem-rs` for key exchange, key derivation, password
stretching, signatures and key wrapping, and by default AWS-LC for bulk AES-GCM. AWS-LC
and OpenSSL share ancestry, so the Rust tests are also run with `--no-default-features`,
which uses pure-Rust AES-GCM and shares no cryptographic code with the Python side. Both
implementations encrypt and decrypt, in both format versions.

Install the exact Python packages CI uses; pip checks each against its recorded hash:

```bash
pip install --require-hashes -r reference/python/requirements.lock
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

The Python command ends with `total: 290/290 passed`: 113 checks for version 1 (81 test
files, 5 key derivations and 27 key-parsing cases) and 177 for version 2 (106 test files,
5 key derivations and 66 key-parsing cases). Both it and the Rust test that checks the
same 290 cases fail if a manifest lists a different number of checks, or a test file is
not in its manifest. The Rust commands report their tests as `ok`. Both implementations sign and verify; 27 of
the version 1 files and 43 of the version 2 files test signatures, ten of the version 2
ones each a different way an ECDSA signature or key can be wrong.

The libraries underneath are checked against outside test vectors:

| Vectors | What they test | Rust | Python |
|---|---|---|---|
| NIST ACVP (`vectors/nist-acvp.json`) | ML-KEM-1024 and ML-DSA-87 | 120 checks | 85 checks |
| FrodoKEM team's known answers (`vectors/frodokem-kat.json`) | FrodoKEM-1344-SHAKE key generation, encapsulation and decapsulation | 10 cases | 10 cases |
| Project Wycheproof (`vectors/wycheproof/`) | P-384 ECDH and ECDSA, AES-256-GCM, HKDF, HMAC, PBKDF2, ML-KEM-1024, ML-DSA-87 | 2,272 cases | |

The Rust tests above run all three. For the Python side:

```bash
python3 reference/python/verify_nist.py
```

```bash
python3 reference/python/verify_frodokem_kat.py
```

These end with `NIST vectors: 85/85 passed` and `FrodoKEM KAT: 10/10 passed`. The
Python library offers no way to run NIST's encapsulation and decapsulation groups, so
those are covered on the Rust side only.

Then check that each implementation can read what the other writes, in both versions,
in both modes, with a pre-shared key, and signed, and run the `qle` tool through
real-life scenarios:

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
python3 reference/python/interop_test.py rust/target/release/qle
```

```bash
python3 tests/e2e.py rust/target/release/qle
```

These end with `interop: 133 checks passed` and `e2e: 18/18 scenarios passed`. All
of the commands in this section run in CI on every push and every week
(`.github/workflows/verify.yml`): the Rust tests, the interoperability check and the
end-to-end scenarios on x86-64 Linux, aarch64 Linux and aarch64 macOS, and the Python
checks on x86-64 Linux. CI also runs a linter, the checks of sections 6 and 8, the
tests of the website's server function, and a rebuild of the website's WebAssembly
file that must match the committed one (section 5).

## 2. Check the design against the specification

| Claim | Where to check |
|---|---|
| Exact byte format and key schedule | [`SPEC.md`](SPEC.md) (version 2), [`SPEC-V1.md`](SPEC-V1.md) (version 1) |
| The code does what the spec says | `reference/python/qle.py` (about 900 lines for both versions, sections cited) |
| The argument for the key combiner, and what it does not establish | [`COMBINER.md`](COMBINER.md) |
| Known weaknesses, the rule for each, and what enforces it today | [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) |
| What is and is not protected | [`THREAT-MODEL.md`](THREAT-MODEL.md) |
| What the code depends on | [`DEPENDENCIES.md`](DEPENDENCIES.md) |
| Moving files and keys from version 1 to version 2 | [`MIGRATION.md`](MIGRATION.md) |
| What to do if P-384 is broken | [`ADVISORY-P384.md`](ADVISORY-P384.md) |
| What an external audit should cover | [`AUDIT-SCOPE.md`](AUDIT-SCOPE.md) |
| Tampered, truncated and malformed files are rejected | the `bad-*` and `sig-bad-*` files in [`vectors/`](../vectors) and [`vectors/v2/`](../vectors/v2) |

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

`/tmp/qle-demo.md` is now a copy of `README.md`, and `/tmp/qle-demo.qle` is a version 2
file (it starts with `QLE2`). Nothing is ever overwritten, so remove the three files
before running these commands again:

```bash
rm /tmp/qle-demo.key /tmp/qle-demo.qle /tmp/qle-demo.md
```

## 4. Measure the speed

```bash
cargo run --release --locked --manifest-path rust/Cargo.toml --example bench
```

This first prints the time to generate a key and the fixed cost of an empty file in
each version, which is almost all key exchange. Then it encrypts and decrypts 1 GiB in
memory, writing to nothing, so it measures the library and not a disk, and prints MiB
per second (1 GiB is 1024 MiB). Last, it times Argon2id at the minimum and the default
settings of version 2. On the 4-core cloud machine used during development (Intel Xeon at 2.8 GHz
with hardware AES), runs at different times gave between about 2.1 and 3.7 GiB per
second for encryption, 2.3 and 3.7 for decryption, and 0.6 to 1.1 for encrypting and
signing. Signing is slower because every chunk is also hashed with SHA-384, which that
processor does not accelerate. Your numbers will differ.

## 5. Check the website's WebAssembly file

The demo on the website runs `site/pkg/qle_wasm_bg.wasm`, and its password check
`site/pkg/qle_policy_wasm_bg.wasm`; both are committed to this repository with their
JavaScript glue. To check that it is exactly what the source builds (on x86-64 Linux, with
rustup installed):

```bash
cargo install wasm-bindgen-cli --locked --version 0.2.130
```

```bash
sh wasm/build.sh /tmp/qle-pkg
```

```bash
diff -r /tmp/qle-pkg site/pkg && echo identical
```

The script pins the compiler and builds a copy of the sources at a fixed path, because
the compiler's output depends on both. CI runs the same comparison on every push.

## 6. Check for timing leaks

On x86-64 Linux with Valgrind 3.22 or later:

```bash
sh rust/ct/run.sh
```

```bash
sh rust/ct/run.sh --pure
```

```bash
sh rust/ct/run.sh --baseline
```

Each prints `pass` for every check, and the first two also for the canary, a planted
leak that must be reported; each exits with status 0. The
first runs the library's default build under Valgrind through key generation,
encryption, decryption and signing in both versions, and each primitive alone, with the
secrets marked (keys, passwords, pre-shared keys, plaintext and every random byte the
library draws), looking for branches and memory addresses that depend on them;
the second does the same for the pure-Rust build the website compiles; the third is a
control with nothing marked. [`rust/ct/README.md`](../rust/ct/README.md) explains the
method, its controls, the reports accepted in third-party code and why, and its limits.
CI runs all three on every push, with the compiler version pinned.

## 7. Fuzz the library

Coverage-guided fuzzing needs a nightly Rust toolchain and `cargo-fuzz`;
[`rust/fuzz/README.md`](../rust/fuzz/README.md) has the commands, the speed of each
target and the results of the campaigns run so far. CI runs each target for half an
hour every week.

## 8. Check the dependencies for known vulnerabilities

```bash
cargo install cargo-audit --locked --version 0.23.0
```

```bash
cargo install cargo-deny --locked --version 0.22.3
```

```bash
for lock in rust/Cargo.lock wasm/Cargo.lock rust/fuzz/Cargo.lock rust/ct/Cargo.lock; do cargo audit --file "$lock"; done
```

```bash
for dir in rust wasm rust/fuzz rust/ct; do cargo deny --manifest-path "$dir/Cargo.toml" --workspace --config deny.toml check; done
```

`cargo audit` checks every Rust lock file against the RustSec database. `cargo deny`
also refuses yanked or unmaintained crates, licences outside the list in `deny.toml`,
and any source other than crates.io. CI runs both on every push and every week, and
also runs `osv-scanner` over the Rust, Python and npm lock files together, which adds
the advisories published only in GitHub's database, and `npm audit` for the website's
server function. [`DEPENDENCIES.md`](DEPENDENCIES.md) says what each dependency is for.

## 9. Run the tools independent reviewers use

[`SECURITY-TOOLS.md`](SECURITY-TOOLS.md) lists the tools reviewers of encryption
software use, from coverage and mutation testing to semgrep, zizmor and gitleaks; says
which were run on 6 December 2026, with versions, results and what was done about each
finding; recommends the ones not run yet; and gives the commands to repeat each run.

## What is not verifiable yet

- **No external audit.** Nobody independent has reviewed the design or the code.
  [`AUDIT-SCOPE.md`](AUDIT-SCOPE.md) sets out what an audit should cover.
- **No security proof.** [`COMBINER.md`](COMBINER.md) argues the combiner's security,
  building on published results and marking the steps that are its own; no proof of
  the combiner or of QLE as a whole has been written or checked, and nothing is
  formally verified.
- **Timing is checked on one platform.** The constant-time harness covers x86-64 with
  one compiler version. aarch64, WebAssembly and other compilers are not checked, and
  Valgrind sees branches and memory addresses, not how long each instruction takes.
- **Fuzzing is weekly, not continuous.** The targets that open whole files manage only
  a few inputs a second under the fuzzer's instrumentation, so even the weekly runs
  cover thousands of inputs, not millions. No fuzzing service runs continuously.
- **Vectors are not reproducible byte-for-byte.** Encryption uses fresh randomness, so
  the committed files are canonical; regenerating gives different valid files.
- **The website you visit.** Section 5 shows that the WebAssembly file in this
  repository is what the source builds. It cannot show that a web server is serving
  that file to you; a website can change what it serves on any visit.
- **Underlying libraries.** Their audit and FIPS-validation status has not been
  confirmed from primary sources. Several are young, and some have shipped security
  fixes without an advisory, which no scanner can see.
