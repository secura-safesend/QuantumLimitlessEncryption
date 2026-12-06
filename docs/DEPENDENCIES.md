# Cryptographic dependencies

QLE implements no cryptographic primitive itself. This table lists what each
implementation relies on. **Audit status has not been confirmed from primary sources for
any of them**; treat every entry as unaudited until a report is cited here.

## Rust library (`rust/`)

| Crate | Used for | Notes |
|---|---|---|
| `ml-kem` (RustCrypto) | ML-KEM-1024 | Pure Rust. Its README states that it has never been independently audited |
| `ml-dsa` (RustCrypto) | ML-DSA-87 sender signatures | Pure Rust, version 0.1. Young; audit status unconfirmed. The pinned 0.1.2 includes the fixes for RUSTSEC-2025-0144, GHSA-5x2r-hc65-25f9 and GHSA-h37v-hp6w-2pp8 |
| `p384` (RustCrypto) | ECDH on P-384, point validation | Pure Rust. Audit status unconfirmed |
| `aws-lc-rs` | AES-256-GCM for payload chunks (default `fast-aes` feature, native only) | Rust wrapper around AWS-LC (C and assembly). A FIPS-validated build of AWS-LC exists, but QLE does not use or claim it |
| `aes-gcm` (RustCrypto) | AES-256-GCM for the file-key wrap; payload chunks without `fast-aes` and in WebAssembly | Pure Rust. Audit status unconfirmed |
| `hkdf`, `hmac`, `sha2`, `pbkdf2` (RustCrypto) | HKDF-SHA-384, HMAC-SHA-384, SHA-384, PBKDF2-HMAC-SHA-512 | Pure Rust |
| `getrandom` | Operating-system random generator; the only source of randomness | |
| `subtle` | Constant-time comparison | |
| `zeroize` | Wiping secrets from memory | |
| `base64` | The text form of keys, including the secret key | Not written to run in constant time |
| `crypto-bigint` (RustCrypto, through `p384`) | Reducing a 56-byte secret to a P-384 scalar | Version 0.7.9 or later. Timing advisory RUSTSEC-2026-0387 was first fixed in 0.7.6, but 0.7.6 to 0.7.8 were yanked |
| `ctrlc`, `rpassword`, `unicode-normalization` | Used only by the command-line tool: clean-up on interrupt, password prompt, password normalisation. The tool and the library are one crate, so these are also built when the library is used natively, though not for WebAssembly | Not cryptographic |

The full, pinned dependency sets are in `rust/Cargo.lock`, `wasm/Cargo.lock` and
`rust/fuzz/Cargo.lock` (fuzzing only). `cargo audit` checks all three against the
RustSec advisory database in CI, on every push. It does not see advisories published only
in GitHub's database: four such advisories concern crates in the tree (two in `ml-dsa`,
one each in `cmov` and `block-buffer`), and all four are fixed in the pinned versions.

## Website server function (`netlify/`)

| Package | Used for | Notes |
|---|---|---|
| `@netlify/blobs` | Storing when each challenge level was first solved | Not cryptographic. Pinned in `package-lock.json`; `npm audit` checks it in CI |

## Python reference (`reference/python/`)

| Package | Used for | Notes |
|---|---|---|
| `cryptography` (version 50 or later) | ML-KEM-1024, ML-DSA-87, P-384, AES-256-GCM, through OpenSSL | The version is a floor, not a pin |
| Python standard library `hashlib`, `hmac` | SHA-384, HMAC, PBKDF2 (OpenSSL underneath) | |

The Python reference is written for readability. Python cannot guarantee constant-time
behaviour or wipe secrets from memory, so it is a specification aid, not a product.

## Shared code between the two implementations

Both implementations were written by this project, so they can share a misreading of
the specification. What is separate is the cryptographic code underneath: they share
none except, by default, bulk AES-GCM, because AWS-LC and OpenSSL share ancestry.
Building the Rust library with `--no-default-features` uses pure-Rust AES-GCM instead,
and CI runs the tests both ways.
