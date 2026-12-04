# QLE — Quantum Limitless Encryption

> **Status: draft specification with a reference implementation. Experimental and
> unaudited. Do not use to protect real data yet.**

QLE is an open, post-quantum encryption format for files and messages. It encrypts to
public keys or to a password, and is built **only from NIST-approved algorithms** so
that anyone can implement it with a standard cryptographic library and anyone can check it.

It does not invent new ciphers. It combines vetted ones into a single design with no
options to get wrong.

| Layer | Choice | Standard |
|---|---|---|
| Key exchange | ML-KEM-1024 + ECDH P-384 hybrid | FIPS 203, SP 800-56A |
| Encryption | AES-256-GCM in 64 KiB chunks | FIPS 197, SP 800-38D |
| Key derivation and header MAC | HKDF / HMAC with SHA-384 | SP 800-56C, FIPS 198-1 |
| Password mode | PBKDF2-HMAC-SHA-512 | SP 800-132 |
| Optional | Pre-shared key mixed into key derivation | — |

The core set (ML-KEM-1024, AES-256, SHA-384/512) is the NSA's CNSA 2.0 list. The P-384
hybrid partner and PBKDF2 are NIST-approved additions outside that list. QLE is **not**
FIPS validated and **not** endorsed by the NSA or any government body.

## Verify it yourself

Two implementations that share no cryptographic code must agree on all 39 test vectors,
and each must read what the other writes:

```bash
pip install -r reference/python/requirements.txt
```

```bash
python3 reference/python/verify_vectors.py
```

```bash
cargo test --release --locked --manifest-path rust/Cargo.toml
```

More in [`docs/VERIFY.md`](docs/VERIFY.md), including what cannot be verified yet.

## Try it

Build the command-line tool (needs Rust):

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
rust/target/release/qle keygen my.key
```

This writes a secret key to `my.key` and prints the matching public key. Then:

```bash
rust/target/release/qle encrypt -r "$(rust/target/release/qle pub my.key)" README.md readme.qle
```

```bash
rust/target/release/qle decrypt -k my.key readme.qle readme.copy
```

Use `-p` for a password instead of keys. Run `rust/target/release/qle` alone for all options.

## Documents

| Document | What it is for |
|---|---|
| [`docs/SPEC.md`](docs/SPEC.md) | The exact format and key schedule |
| [`docs/IMPLEMENTING.md`](docs/IMPLEMENTING.md) | Step-by-step guide and checklist for your own implementation |
| [`docs/VERIFY.md`](docs/VERIFY.md) | How to check every claim from this repository |
| [`docs/KNOWN-ISSUES.md`](docs/KNOWN-ISSUES.md) | Every known weakness of each building block and the rule that blocks it |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability |

## Repository layout

```
docs/               specification and guides
reference/python/   readable reference implementation, vector and interop tests
rust/               Rust library and `qle` command-line tool (streaming, any file size)
vectors/            test files: 9 valid, 28 that must be rejected, plus manifest.json
```

## What QLE does not do (version 1)

- It does not prove who sent a file. Signatures are planned.
- It does not hide file size or the number of recipients.
- It has no forward secrecy: a stolen secret key decrypts past files.
- It has not been audited, fuzzed or formally verified.

## Roadmap

Parallel chunk processing and a faster AES backend, WebAssembly and npm package, sender signatures
(ML-DSA-87), fuzzing and constant-time checks in CI, an external audit, and a demo
website with a public decryption challenge.
