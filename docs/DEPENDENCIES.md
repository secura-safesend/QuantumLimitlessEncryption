# Cryptographic dependencies

QLE implements no cryptographic primitive itself, with two exceptions in the Python
reference, noted below: its FrodoKEM, and HKDF, which it builds from the standard
library's HMAC. This table lists what each implementation relies on.
**Audit status has not been confirmed from primary sources for any of them**; treat
every entry as unaudited until a report is cited here.

## Rust library (`rust/`)

| Crate | Used for | Notes |
|---|---|---|
| `ml-kem` (RustCrypto) | ML-KEM-1024, both versions | Pure Rust. Its README states that it has never been independently audited |
| `frodo-kem-rs` | FrodoKEM-1344-SHAKE, version 2 | Pure Rust, pinned at 0.10.0. Young; audit status unconfirmed. Checked against the FrodoKEM team's known-answer tests (`rust/tests/frodokem_kat.rs`) |
| `ml-dsa` (RustCrypto) | ML-DSA-87 sender signatures, both versions | Pure Rust, version 0.1. Young; audit status unconfirmed. The pinned 0.1.2 includes the fixes for RUSTSEC-2025-0144, GHSA-5x2r-hc65-25f9 and GHSA-h37v-hp6w-2pp8 |
| `p384`, `ecdsa` (RustCrypto) | ECDH on P-384 and point validation (both versions); ECDSA P-384 signatures with hedged RFC 6979 nonces (version 2) | Pure Rust. Audit status unconfirmed |
| `aws-lc-rs` | AES-256-GCM for payload chunks (default `fast-aes` feature, native only) | Rust wrapper around AWS-LC (C and assembly). A FIPS-validated build of AWS-LC exists, but QLE does not use or claim it |
| `aes-gcm` (RustCrypto) | AES-256-GCM for the file-key wrap; payload chunks without `fast-aes` and in WebAssembly | Pure Rust. Audit status unconfirmed |
| `hkdf`, `hmac`, `sha2`, `pbkdf2` (RustCrypto) | HKDF-SHA-384, HMAC-SHA-384, SHA-384, PBKDF2-HMAC-SHA-512 (version 1 passwords) | Pure Rust |
| `argon2` (RustCrypto) | Argon2id, version 2 passwords | Pure Rust, pinned at 0.6.0. With the default `parallel-kdf` feature it computes the four lanes on four threads through `rayon`; the result is the same either way |
| `getrandom` | Operating-system random generator; the only source of randomness | |
| `subtle` | Constant-time comparison | |
| `zeroize` | Wiping secrets from memory | |
| `base64ct` (RustCrypto) | The text form of keys, including the secret key | Written to run in constant time; the constant-time harness checks the secret key's decoding. Replaced `base64` in 0.2.0 |
| `crypto-bigint` (RustCrypto, through `p384`) | Reducing a 56-byte secret to a P-384 scalar | Version 0.7.9 or later. Timing advisory RUSTSEC-2026-0387 was first fixed in 0.7.6, but 0.7.6 to 0.7.8 were yanked |
| `ctrlc`, `rpassword`, `unicode-normalization`, `zxcvbn`; `nix` on Unix | Used only by the command-line tool: clean-up on interrupt, password prompt, password normalisation, the strength estimate for new passwords; and, through `nix` (which `ctrlc` already uses on every Unix), unnamed output files and renaming without replacing (`O_TMPFILE`, `linkat`, `renameat2`, Linux), no core dumps (`setrlimit`, `prctl`), Ctrl-\ (`sigwait`) and the terminal's settings after an interrupted prompt (`tcsetattr`). The tool and the library are one crate, so these are also built when the library is used natively, though not for WebAssembly. `zxcvbn` is the exception: with `rust/src/policy.rs` it is also built into the website's password check (`wasm/policy`) | Not cryptographic |

The full, pinned dependency sets are in `rust/Cargo.lock`, `wasm/Cargo.lock`,
`rust/fuzz/Cargo.lock` (fuzzing only) and `rust/ct/Cargo.lock` (the constant-time
harness only). On every push and every week, CI checks all four with `cargo audit`
(the RustSec database) and `cargo deny` (advisories, yanked crates, licences and
sources, by the policy in `deny.toml`), and checks them together with the Python and npm
lock files with `osv-scanner`, whose OSV database includes the advisories published only
in GitHub's database. Four such GitHub-only advisories concern crates in the tree (two in
`ml-dsa`, one each in `cmov` and `block-buffer`); all four are fixed in the pinned
versions. A security fix released without any advisory, as has happened for `ml-kem` and
`ml-dsa`, is still missed.

## Website server function (`netlify/`)

| Package | Used for | Notes |
|---|---|---|
| `@netlify/blobs` | Storing when each challenge level was first solved | Not cryptographic. Pinned in `package-lock.json`; `npm audit` and `osv-scanner` check it in CI |

## Python reference (`reference/python/`)

| Package | Used for | Notes |
|---|---|---|
| `cryptography` (51.0.1 or later) | ML-KEM-1024, ML-DSA-87, P-384 ECDH and ECDSA, AES-256-GCM and Argon2id, through OpenSSL | 51.0.1 bundles OpenSSL 4.1.1. `requirements.txt` sets the floor; CI installs the exact versions in `requirements.lock`, checking their hashes |
| `numpy` | Matrix arithmetic in `frodokem.py`, this project's own FrodoKEM-1344-SHAKE | The one primitive QLE implements itself, for the reference only, because no Python library offered it. Checked against the FrodoKEM team's known-answer tests (`verify_frodokem_kat.py`) |
| Python standard library `hashlib`, `hmac` | SHA-384, SHAKE, HMAC, PBKDF2 (OpenSSL underneath) | HKDF-SHA-384 is built from `hmac` in `qle.py`, following RFC 5869 |

The Python reference is written for readability. Python cannot guarantee constant-time
behaviour or wipe secrets from memory, so it is a specification aid, not a product.

## Shared code between the two implementations

Both implementations were written by this project, so they can share a misreading of
the specification. What is separate is the cryptographic code underneath: they share
none except, by default, bulk AES-GCM, because AWS-LC and OpenSSL share ancestry.
Building the Rust library with `--no-default-features` uses pure-Rust AES-GCM instead,
and CI runs the tests both ways. For FrodoKEM the two sides are a Rust library and this
project's own Python code, both checked against the FrodoKEM team's known answers.
