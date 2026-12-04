# QLE — Quantum Limitless Encryption

> **Status: draft specification with two implementations. Experimental and unaudited.
> Do not use to protect real data yet.** Much of this project was written with AI
> assistance under human direction, and no independent expert has reviewed it.

QLE is an open, post-quantum encryption format for files and messages. It encrypts to
public keys or to a password. It uses **only NIST-standardised algorithms**; the way it
combines them is its own design, set out in a public specification that anyone can
implement and check.

It does not invent new ciphers, and it has no algorithm choices to get wrong.

| Layer | Choice | Standard |
|---|---|---|
| Key exchange | ML-KEM-1024 and ECDH P-384 | FIPS 203, SP 800-56A |
| Combining the two | HKDF-SHA-384 over both secrets and ciphertexts | QLE-specific; no published proof |
| Encryption | AES-256-GCM in 64 KiB chunks | FIPS 197, SP 800-38D |
| Key derivation and header MAC | HKDF / HMAC with SHA-384 | SP 800-56C, FIPS 198-1 |
| Password mode | PBKDF2-HMAC-SHA-512 | SP 800-132 |
| Optional | Pre-shared key mixed into key derivation | — |

ML-KEM-1024, AES-256 and SHA-384/512 are drawn from the NSA's CNSA 2.0 list. P-384 and
PBKDF2 are NIST-approved but not on that list. The composition is **not** a
NIST-approved scheme. QLE is **not** FIPS validated or compliant, and is **not** endorsed
by the NSA or any government body.

## Should you use this or age?

For real data today, use [age](https://age-encryption.org): it is mature, widely
reviewed, and since version 1.3 has its own post-quantum hybrid recipients. QLE's overall
structure follows age's.

QLE exists to explore a different set of choices in the open:

- the highest standard parameter sets throughout (ML-KEM-1024, P-384, AES-256, SHA-384),
  where age uses ML-KEM-768, X25519 and ChaCha20-Poly1305;
- an optional pre-shared key that keeps a file safe even if both public-key algorithms fail;
- a fixed-size binary header with no parsing options;
- chunks processed in parallel, at about 3.5 GiB per second on a 4-core machine.

Whether those choices are worth a new format is an open question, and until QLE has
been independently reviewed the honest answer for production use is age.

## Verify it yourself

Two implementations must agree on 58 test-vector checks (40 files, 2 key derivations,
16 key-parsing cases), and each must read what the other writes:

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

The last command uses pure-Rust code for everything, so it shares no cryptographic code
with the Python side. More in [`docs/VERIFY.md`](docs/VERIFY.md), including what cannot
be verified yet.

## Try it

Build the command-line tool (needs Rust and a C compiler):

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
rust/target/release/qle keygen /tmp/qle-readme.key
```

This writes a secret key and prints the matching public key. Then:

```bash
rust/target/release/qle encrypt -r "$(rust/target/release/qle pub /tmp/qle-readme.key)" README.md /tmp/readme.qle
```

```bash
rust/target/release/qle decrypt -k /tmp/qle-readme.key /tmp/readme.qle /tmp/readme.copy
```

Use `-p` for a password instead of keys. `rust/target/release/qle --help` lists every option.

To use the library from Rust, see the example at the top of `rust/src/lib.rs`. It is
not yet published to a package registry.

## Documents

| Document | What it is for |
|---|---|
| [`docs/SPEC.md`](docs/SPEC.md) | The exact format and key schedule |
| [`docs/IMPLEMENTING.md`](docs/IMPLEMENTING.md) | Step-by-step guide and checklist for your own implementation |
| [`docs/VERIFY.md`](docs/VERIFY.md) | How to check every claim from this repository |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | What QLE protects, against whom, and what it leaves to you |
| [`docs/KNOWN-ISSUES.md`](docs/KNOWN-ISSUES.md) | Known weaknesses of each building block, the rule for each, and what enforces it today |
| [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md) | The cryptographic libraries each implementation relies on |
| [`CHANGELOG.md`](CHANGELOG.md) | What changed, and the stability policy |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability |

## Repository layout

```
docs/               specification and guides
site/               the website (static; deployed with Netlify from netlify.toml)
wasm/               WebAssembly bindings for the website; wasm/build.sh rebuilds site/pkg
challenge/          generator for the public decryption challenge
reference/python/   readable reference implementation, vector and interop tests
rust/               Rust library and `qle` command-line tool (streaming, any file size)
vectors/            test files: 10 valid, 30 that must be rejected, plus manifest.json
```

## Website and challenge

`site/` is a static website with an in-browser demo (the Rust library compiled to
WebAssembly), a speed test, and a three-level decryption challenge. Levels 1 and 2 are
deliberately weakened and solvable; level 3 is QLE as specified. To preview locally:

```bash
python3 -m http.server --directory site 8000
```

The challenge answers and the level 3 secret key are not in this repository.

## What QLE does not do (version 1)

- It does not prove who sent a file. Signatures are planned.
- It does not hide file size or the number of recipients.
- It has no forward secrecy: a stolen secret key decrypts past files.
- It has not been audited or formally verified, and has had only basic fuzz-style testing.
- Password mode uses PBKDF2, which resists guessing less well than newer password hashes. Prefer keys.

## Roadmap

Sender signatures (ML-DSA-87), coverage-guided fuzzing and constant-time checks in CI,
official NIST ML-KEM vectors, published packages, a formal analysis of the combiner,
and an external audit.

## Licence

Code is licensed under [Apache-2.0](LICENSE). The specification, guides and test
vectors (`docs/`, `vectors/`) are dedicated to the public domain under
[CC0 1.0](LICENSES/CC0-1.0.txt), so anyone may implement QLE freely. See [`NOTICE`](NOTICE).
