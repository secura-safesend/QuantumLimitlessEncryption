# QLE external audit: scope and briefing

> **Status: prepared on 6 December 2026. No audit has taken place yet.** This is the
> briefing for QLE's first independent audit, by an audit firm or an academic
> cryptographer. The project prepared it with AI assistance under human direction, like
> the rest of this repository, and nobody independent has reviewed it. Counts, versions
> and commands were checked against the repository on that date; recount them at the
> commit the engagement fixes (section 7.1).

The December 2026 threat review puts this audit first among its recommendations:
"Commission the external audit. Put the combiner proof (R-14), the password and
pre-shared-key paths and the streaming API in scope, and point AI vulnerability-discovery
tools at QLE and its pinned crates before others do"
([`THREAT-REVIEW-2026-12.md`](THREAT-REVIEW-2026-12.md)). This document turns that into a
scope. Rule numbers such as R-14, and entry numbers such as 3.2, refer to the known-issues
register, [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md).

## 1. What QLE is, and what it is not

QLE is a file-encryption format with a public specification and two implementations,
both written by this project: a Rust library with the `qle` command-line tool, and a
readable Python reference. The Rust library is also compiled to WebAssembly for a demo
website. QLE is at draft 0.2: the format may still change, and nothing in it should be
used to protect real data yet ([`CHANGELOG.md`](../CHANGELOG.md)). Almost all of the code,
specification and tests were written by an AI assistant under human direction, and the
reviews recorded so far were done the same way ([`README.md`](../README.md)).

The tools write version 2 by default and read both versions:

- **Version 2** ([`SPEC.md`](SPEC.md)). A random 32-byte file key is wrapped once per
  recipient, under a key that HKDF-SHA-384 derives from three shared secrets: P-384
  ECDH, ML-KEM-1024 and FrodoKEM-1344-SHAKE. In password mode it is wrapped under a key
  from Argon2id (256 to 2048 MiB, 1 to 4 passes). An HMAC-SHA-384 header MAC commits to
  the file key and to every header byte. The payload is AES-256-GCM in 64 KiB chunks,
  each nonce holding the chunk index and a final flag. An optional 32-byte pre-shared key
  is mixed into the keys derived from the file key. An optional signature, ML-DSA-87 and
  ECDSA P-384 over one message, both required, is encrypted at the end of the file.
- **Version 1** ([`SPEC-V1.md`](SPEC-V1.md)), frozen and still written on request, uses
  only NIST-approved algorithms: P-384 ECDH and ML-KEM-1024, PBKDF2-HMAC-SHA-512 for
  passwords, and ML-DSA-87 alone for signatures.

QLE invents no primitive. How it combines them (the combiner, the key schedule, the
binding of a signature to a file) is its own design, and is the part that has had the
least outside scrutiny.

### Security goals

As stated in [`THREAT-MODEL.md`](THREAT-MODEL.md) and section 10 of the specification:

| Goal | What QLE claims |
|---|---|
| Confidentiality | Without a recipient's secret key, or the password, a file reveals nothing about its content except its length. |
| Integrity | Any change by someone who cannot decrypt the file, including truncation, reordering or appended data, makes decryption fail. |
| Hedged key exchange | Confidentiality holds if any one key exchange is unbroken: ML-KEM-1024 or P-384 ECDH in version 1; ML-KEM-1024, FrodoKEM-1344 or P-384 ECDH in version 2. It also holds if a pre-shared key is used and stays secret. Both rest on properties of HKDF-SHA-384 and HMAC-SHA-384 that [`COMBINER.md`](COMBINER.md) sets out, in an argument that has not been proven. |
| Harvest now, decrypt later | Against a future quantum computer, a file stays confidential while ML-KEM-1024 holds (version 1), or while either ML-KEM-1024 or FrodoKEM-1344 holds (version 2). |
| Key commitment | A file cannot be crafted to decrypt to different contents under different keys (R-20). |
| Sender authentication | If a file is signed and the reader names the sender's signing key, the content was signed by that key, for this exact file. Another recipient cannot alter it or pass it on as if it were addressed to someone else (R-41, R-42). In version 2 a forgery needs both ML-DSA-87 and ECDSA P-384 broken (R-47). |
| No silent downgrade | Nothing is negotiated; a file's version is its first four bytes, under the header MAC (R-22). A reader that names a version 2 signing key rejects every version 1 file. |
| Sender privacy | Only those who can decrypt a signed file learn who signed it (R-44). |

The attacker QLE is designed against can read, copy, store, modify, replace, truncate and
replay any file; knows the specification and the code; knows recipients' public keys and
can make keys and files of its own; can submit crafted files to a decrypting system and
see whether they open; may later run a large quantum computer against recorded files; and
can guess passwords offline at high speed.

### What QLE is not

- Not audited, not formally verified, not FIPS-validated or compliant, and not a
  NIST-approved scheme. FrodoKEM-1344 and Argon2id are not NIST algorithms.
- No forward secrecy: a stolen secret key decrypts every file ever sent to it (R-33).
- No hiding of metadata: file length, recipient count and whether a file is signed are
  visible (R-34).
- No protection against the other recipients of a file: anyone who can decrypt it can
  write a different valid file, with other content, other recipients or the signature
  removed (8.4a). Only a signature checked against a sender the reader names says who
  wrote the content; an unsigned file says nothing about where it came from.
- No replay protection, no deniability, and no public-key infrastructure: keys must be
  checked through a channel the user trusts.
- No protection on a compromised device, against physical side channels, or against
  traffic analysis.
- No rescue for a weak password: Argon2id makes each guess cost at least 256 MiB, and
  version 1's PBKDF2 costs far less (R-25, R-27).
- The website is a demonstration, not for real secrets: a web server can change the
  code it serves on any visit (R-36).

## 2. What is in scope

### 2.1 Components

| Component | Paths | Lines | What matters most |
|---|---|---|---|
| Specification | `docs/SPEC.md`, `docs/SPEC-V1.md`, [`docs/COMBINER.md`](COMBINER.md) | prose | Whether two careful readers could implement it differently; the key schedule (section 5), the decryption rules (8) and the signature binding (9) |
| Rust library | `rust/src/lib.rs`, `keys.rs`, `wrap.rs`, `payload.rs`, `sign.rs`, `util.rs`, `ct.rs` | 1,763 | The combiner and key wrap (`wrap.rs`); the order of checks in decryption and its single error (`lib.rs`); chunk nonces, batch verification and the held-back signature block (`payload.rs`); the composite signature (`sign.rs`); key derivation and parsing (`keys.rs`, `util.rs`); which secret-derived values are declared public (`ct.rs`) |
| `qle` command-line tool | `rust/src/main.rs`, `rust/src/policy.rs` | 1,357 | Output files, temporary files, permissions and signals; `qle reencrypt`; password input, normalisation and retry; the floor for new passwords and the passphrase generator (`policy.rs`, also compiled for the website) |
| WebAssembly bindings | `wasm/src/lib.rs`, `wasm/policy/src/lib.rs`; `wasm/build.sh` | 127 | What the browser can call, with which fixed parameters; whether the committed build is reproducible |
| Website | `site/app.js`, `site/worker.js`, `site/index.html`, `netlify.toml` | 423 | Where the secret key and the password go in the page and the worker; how signature results are shown; the Content Security Policy |
| Python reference | `reference/python/qle.py`, `reference/python/frodokem.py` | 1,091 | Agreement with the specification; `frodokem.py`, the one primitive this project implements itself, for the reference only |
| Test vectors and their generators | `vectors/` (version 1: a manifest and 81 files), `vectors/v2/` (a manifest and 106 files); `reference/python/gen_*.py`, `reference/python/vector_tools.py` | 2,062 | Whether each file that must be rejected fails for the reason its `note` gives, and which cases are missing |
| Website server function | `netlify/functions/challenge.mjs`, `netlify/lib/challenge-core.mjs` | 176 | Lowest priority: the public record of solved challenge levels, which only the published production deploy may write |
| Pinned third-party code | `rust/Cargo.lock`, `wasm/Cargo.lock`, `rust/fuzz/Cargo.lock`, `rust/ct/Cargo.lock`, `reference/python/requirements.lock`, `package-lock.json` | — | Section 2.3 |
| Assurance code | `rust/tests/`, `rust/fuzz/`, `rust/ct/`, the Python check scripts, `tests/`, `.github/workflows/verify.yml` | not counted | Whether each check tests what the documents say it does (section 4) |

**How the lines were counted.** Physical lines from `wc -l` on 6 December 2026, in Rust,
Python and JavaScript only (so `wasm/build.sh`, `site/index.html` and `netlify.toml`,
though listed, are not counted), and comments and blank lines are included; the Rust sources
are heavily commented. Five Rust files end in an inline test module (`main.rs`,
`payload.rs`, `policy.rs`, `sign.rs`, `util.rs`); they were counted up to the
`#[cfg(test)]` line, which leaves out 335 lines of tests:

```bash
for f in rust/src/*.rs; do printf '%6d %s\n' "$(sed '/^#\[cfg(test)\]/,$d' "$f" | wc -l)" "$f"; done
```

Per file: `lib.rs` 551, `keys.rs` 323, `wrap.rs` 171, `payload.rs` 277, `sign.rs` 115,
`util.rs` 278, `ct.rs` 48, `main.rs` 1,230 and `policy.rs` 127. Not counted: the generated
JavaScript in `site/pkg` (838 lines) and the two WebAssembly binaries beside it; the
tests in `rust/tests` (1,060 lines); the fuzz targets (244); the constant-time harness
(390); the Python check scripts `verify_vectors.py`, `verify_nist.py`,
`verify_frodokem_kat.py` and `interop_test.py` (643); `tests/e2e.py` and
`tests/challenge_function_test.mjs` (818); the interrupt stress test in `tests/interrupt_race`
(153, with its C shim); `rust/examples/bench.rs` (72);
`challenge/make_challenge.py` (134); and shell scripts. The specification is prose:
`SPEC.md` has 517 lines and `SPEC-V1.md` 384.

In total: 3,247 lines of Rust in the library, the tool and the bindings, and 6,999 lines
with the website, the server function, the Python reference and the vector generators.

### 2.2 Areas of concern, ranked

Ranked by how much of QLE's security rests on each area and how little outside scrutiny
it has had. Each says where to look; section 6 turns them into questions.

#### 1. The combiner (R-14)

**Why first.** The confidentiality of every file encrypted to public keys rests on it,
and it is the one cryptographic construction QLE did not take from a standard. It is an
HKDF-SHA-384 combiner in the style of SP 800-56C: an empty salt; as input keying
material, the shared secrets in the order ECDH, ML-KEM, FrodoKEM; and as `info`, a label
naming the suite followed by SHA-384 of every ciphertext and the whole recipient public
key (SPEC.md 5.1).

It has no published proof. [`COMBINER.md`](COMBINER.md) sets out the project's argument,
which is not a formal proof and has not been reviewed independently (3.2). For version 1,
the December review found it close to ETSI's CatKDF parameter set
HKDFwSHA384_P384_ML-KEM-1024. The differences go beyond QLE's empty salt and its context
without length prefixes: CatKDF uses its label as the salt, hashes the public keys and
ciphertexts with length prefixes, puts the pre-shared key into the keying material and
combines only pairs ([`COMBINER.md`](COMBINER.md) section 6). No existing proof or
certification carries over.

**Where.** Sections 5.1 to 5.4 and 9 of SPEC.md and SPEC-V1.md; `recipient_wrap_key`,
`make_stanza`, `open_stanza`, `wrap` and `unwrap` in `rust/src/wrap.rs`; `file_keys` and
`signature_key` in `rust/src/lib.rs`; the same steps in `reference/python/qle.py`.

**Look for.** Whether "secure if any one component holds" follows for each component, and
under what assumption on HMAC-SHA-384 with an all-zero key; the multi-recipient setting,
in which a reader tries every stanza and every candidate file key; the file-key wrap with
a zero nonce, which on its own is not key-committing (4.2); and how the header MAC,
payload and signature keys are derived from the file key and the pre-shared key.

#### 2. The password and pre-shared-key paths

**Why.** The review names them, and they are where 2026's AI-assisted audits of other
formats found most of their bugs: parameters read from a file and acted on before
anything is authenticated (8.7). A password file names its own cost: Argon2id memory and
passes in version 2, PBKDF2 iterations in version 1, each within bounds (R-26).

The `qle` tool normalises a password to Unicode NFC and, if the file does not open, tries
again with the bytes as given, replaying up to 4,096 bytes of input; the website
normalises without a retry. The pre-shared key is the HKDF-Extract salt over the file key
(SPEC.md 5.4). It is meant to keep the content safe if every public-key algorithm fails
(R-38), but it does not protect a password, which can be confirmed without it.

**Where.** SPEC.md 5.2 and 5.4, SPEC-V1.md 5.2; the password branch of
`decrypt_streaming` and `PasswordKdf::in_range` in `rust/src/lib.rs`;
`password_wrap_key_v1` and `password_wrap_key_v2` in `rust/src/wrap.rs` (the latter
reserves Argon2id's memory fallibly and wipes it); `password_ok` and `check_psk` in
`rust/src/util.rs`; `normalise`, `raw_password`, `Replay`, `read_psk` and `reencrypt` in
`rust/src/main.rs`; `rust/src/policy.rs`.

**Look for.** Bounds checked before any work and before any multiplication, in both
implementations and in 32-bit WebAssembly; the time and memory a crafted file can make a
reader spend; equivalent passwords or oracles arising from the rule of 1 to 128 bytes
with no zero byte (R-27a) or from the retry; how password and pre-shared-key files are
read; and whether R-38 and its stated limit are exact.

#### 3. Streaming decryption and the all-or-nothing default

**Why.** `decrypt` returns plaintext only after every chunk and any signature have been
checked, and wipes what it decrypted on failure. `decrypt_streaming`, for files too large
for memory, writes each batch as soon as its chunks verify, so a later failure, or a
failed signature (checked last), comes after plaintext has been released (8.6, 8a.11,
R-30). The `qle` tool relies on its output handling (area 8) to make that safe.
`qle reencrypt` pipes plaintext from a decrypting thread into a new encryption, whose
input ends only once the source has verified ([`MIGRATION.md`](MIGRATION.md), section 7).

**Where.** SPEC.md sections 6 and 8; `decrypt` and `decrypt_streaming` in
`rust/src/lib.rs`; `open_all`, `open_batch`, `chunk_nonce`, `Holdback` and the two
`ChunkCipher` backends in `rust/src/payload.rs`; `SecretBuffer` in `rust/src/util.rs`;
`reencrypt_once`, `PipeReader` and `PipeWriter` in `rust/src/main.rs`.

**Look for.** Any path that releases plaintext from a chunk whose tag has not verified;
boundary cases (an empty plaintext, an exact multiple of 64 KiB, a signature block split
across reads, the limit of 2^32 chunks); wiping on every error path; whether the
re-encryption pipeline can complete an output from input that failed; and whether the
documentation of `decrypt_streaming` is enough for a library caller to use it safely.

#### 4. The composite signature and its verification

**Why.** New in version 2. Both halves sign one message: a label naming the composite,
SHA-384 of the whole signing public key, the header MAC and a content root (SPEC.md 9).
ML-DSA-87 signs hedged, with context `QLE2`; ECDSA signs SHA-384 of the message, hashed
once, with hedged RFC 6979 nonces, and only the low form of `s` is written or accepted.
The writer verifies both halves before writing (R-48), and the block is encrypted so that
only readers learn the signer (R-44).

How a signature is bound to the file is QLE's own design. A slip in verification, such as
accepting one valid half, a high `s` or a digest hashed twice, would silently remove the
protection of R-47.

**Where.** Section 9 of SPEC.md and SPEC-V1.md; `message_v2`, `make_block`, `verify` and
`open_block` in `rust/src/sign.rs`; the expected-sender and version checks in
`decrypt_streaming`; signing-key derivation and `SigningPublicKey::from_bytes` in
`rust/src/keys.rs`; the Python counterpart.

**Look for.** Unforgeability and non-separability of the composite; substitution between
versions (version 1 signs a message starting `QLE1 signed file`, with context `QLE1`); the
content root, a flat SHA-384 over the SHA-384 of each chunk; the rule of one signature
block per file key, since the block is sealed with a zero nonce; and what a reader is
told when it names no sender (R-45).

#### 5. Parsing of untrusted files and keys

**Why.** Until the header MAC verifies, every byte of a file is the attacker's, and the
mode, flags, recipient count, stanzas and password parameters are all read and acted on
before then. Keys arrive, as text or bytes, from other people. The header has only
fixed-size fields, and the library, the tool and the bindings are Rust with
`#![forbid(unsafe_code)]` and overflow checks in release builds. That narrows the risk
without removing it: a panic, an unbounded allocation, a hang or an accepted malformed
input is still a finding. A version 2 file may hold 1,024 stanzas of 23,409 bytes, and
each costs a FrodoKEM decapsulation to try (SPEC.md 10).

**Where.** `decrypt_streaming` in `rust/src/lib.rs`; `from_text`, `from_bytes` and
`decode_text` in `rust/src/keys.rs`; `parse_point`, `parse_kem_key`, `trim_key_text` and
`read_exact_or_fail` in `rust/src/util.rs`; `open_block` in `rust/src/sign.rs`; the
handling of arguments, recipients files, `--from` (a key or a path) and
`qle fingerprint` (a key, or a file of keys) in `rust/src/main.rs`; the parsers in
`reference/python/qle.py`.

**Look for.** Every length and range checked before allocation or work; panics reachable
from input; one error for every way a file fails (R-06); the two implementations
accepting exactly the same inputs; and the validation QLE leaves to its libraries (P-384
points and ML-KEM keys, R-02 and R-08; any 21,520 bytes are a valid FrodoKEM public key,
by design).

#### 6. The pinned third-party crates

**Why.** QLE's Rust code implements no primitive, so its correctness and its timing are
those of the crates in section 2.3, at the exact versions pinned. Several are young:
`ml-dsa` 0.1.2 includes the fixes for three earlier advisories (8a.12), `ml-kem` states in
its README that it has never been independently audited, and `frodo-kem-rs` 0.10.0 is not
independently audited (3a.4). The audit status of every dependency is unconfirmed
([`DEPENDENCIES.md`](DEPENDENCIES.md)), and `ml-kem` and `ml-dsa` have shipped security
fixes without an advisory, which no scanner sees.

**Where.** Section 2.3, and the calls into each crate from `rust/src/`.

**Look for.** The paths QLE actually calls, with malformed and boundary inputs: ML-DSA
key and signature decoding and verification, FrodoKEM ciphertext handling and
decapsulation, ML-KEM key checks and decapsulation, SEC1 point parsing and ECDSA
verification, base64ct decoding, Argon2id; panics and `unsafe` code reachable from QLE;
and defects fixed upstream since the pinned versions.

#### 7. Constant-time behaviour

**Why.** QLE relies on its own code and its crates running in time independent of
secrets (R-03, R-05). Such leaks usually come from compilers and libraries, as KyberSlash
(2.2), the timing attack on FrodoKEM's reference code (3a.3) and crypto-bigint's
RUSTSEC-2026-0387 showed. The project's evidence is a Valgrind harness written in
December 2026 ([`rust/ct/README.md`](../rust/ct/README.md)). It finds branches and memory
addresses that depend on secrets, on x86-64 with one compiler version, and accepts 29
reports in third-party code, each with a reason.

**Known gaps in the harness.** (Three gaps found while this scope was written were
closed in December 2026: the randomness an encrypting writer draws is now marked secret,
and checks were added for version 1 signing, for opening a version 1 signed file and for
the writer's Argon2id run.)

- The `qle` tool's password handling is not checked: NFC normalisation, and the zxcvbn
  strength estimate, which depends on the password by nature.
- aarch64 and WebAssembly are not checked.
- Argon2id's data-dependent addressing is accepted by design (6a.2).

**Where.** `rust/ct/` (`README.md`, `ct.supp`, `src/main.rs`, `run.sh`);
`rust/src/ct.rs` and its callers in `keys.rs`, `lib.rs`, `payload.rs`, `sign.rs` and
`util.rs`; `scalar_from_wide` in `rust/src/util.rs`.

**Look for.** Whether each declassification is justified, including those of the content
root and the signature, which the library treats as public by design, and whether each
accepted report is; leaks the method cannot see (instruction timing, other compilers and
targets); and, ideally, statistical measurements on real x86-64 and aarch64 processors.

#### 8. The command-line tool's file handling

**Why.** The tool makes streaming safe only through the way it writes output, and it reads
secret keys, passwords and pre-shared keys from files, often on shared machines.

**How it writes output.**

- On Linux: an unnamed `O_TMPFILE` file, mode 0600, in the target's directory, linked
  into place with `linkat` through `/proc/self/fd` only once everything has verified, so
  nothing remains even after SIGKILL.
- Where that is not possible: a named `.qle-tmp-` file with a random 16-hex-digit suffix,
  created exclusively with mode 0600, and removed on an error, on a panic and on SIGINT,
  SIGTERM, SIGHUP or SIGQUIT. It is put in place with a hard link or, where hard links
  are unavailable, with `renameat2(RENAME_NOREPLACE)` (Linux with glibc) or by claiming
  the name with a new empty file and renaming over it; an interrupt between the two
  removes the claimed name too. Outside Linux, SIGKILL can leave the file behind (R-30).
- Core dumps are off for the whole run, and an interrupted password prompt puts the
  terminal's settings back.
- Output never replaces an existing file. On Windows, which is not supported, new files
  get the folder's default permissions (8.15).

**Where.** `private_new_file`, `with_output`, `with_named_output`, `place`, the `unnamed`
module, `TempFile`, `install_cleanup_handler`, `clean_up_and_exit`, `watch_quit`,
`no_core_dumps`, `read_private`, `read_secret`, `read_psk`, `raw_password`, `Replay` and
`reencrypt_once` in `rust/src/main.rs`.

**Look for.** Races with another local user in a shared directory (symbolic links, hard
links, the claim-then-rename fallback); the moment between creating the named temporary
file and registering it for clean-up; filesystems without `O_TMPFILE`, `/proc` or hard
links; the clean-up handler calling `exit` on its own thread while the main thread
writes; and secrets left in memory, in temporary files or in messages.

#### 9. The WebAssembly build and the website's handling of keys

**Why.** A web page holds secrets where nothing can wipe them (8.11), and a web server can
change the code it serves on any visit, which is why the site is labelled not for real
secrets (R-36). People will still paste real keys into it.

**What the site does.**

- The demo runs the library, compiled to WebAssembly, in a Web Worker. The page keeps the
  secret key in a form field and in JavaScript strings, and passes it to the worker with
  `postMessage`.
- The bindings offer key generation, encryption to one public key or under a password
  (Argon2id at 256 MiB and 3 passes), optional signing, and all-or-nothing decryption,
  with no pre-shared key and no expected sender.
- When the signer is the user's own version 2 signing key, the page says "Signature
  valid: signed by the secret key above."; otherwise it shows the signer's fingerprint.
- The production headers, a Content Security Policy among them, come from
  `netlify.toml`; a local preview does not apply them.

**Where.** `wasm/src/lib.rs`, `wasm/policy/src/lib.rs`, `wasm/build.sh`,
`wasm/rust-toolchain.toml`, `site/app.js`, `site/worker.js`, `site/index.html`,
`netlify.toml`; at the lowest priority, `netlify/`.

**Look for.** Any way key material, passwords or plaintext could leave the page (network,
storage, logs, error text); injection through file names, key text or error messages;
gaps in the Content Security Policy; the browser's random generator (getrandom's
`wasm_js` backend); memory exhaustion from crafted files (Argon2id up to 2,048 MiB); and
whether `wasm/build.sh` reproduces the committed `site/pkg` on another machine.

### 2.3 Pinned third-party code

Every cryptographic crate has the same version in all four Rust lock files
(`rust/Cargo.lock`, `wasm/Cargo.lock`, `rust/fuzz/Cargo.lock`, `rust/ct/Cargo.lock`);
AWS-LC is not in the WebAssembly build. The versions, from `rust/Cargo.lock`:

| Used for | Crates |
|---|---|
| ML-KEM-1024 | `ml-kem` 0.3.4, `module-lattice` 0.2.4, `kem` 0.3.0 |
| FrodoKEM-1344-SHAKE | `frodo-kem-rs` 0.10.0 |
| ML-DSA-87 | `ml-dsa` 0.1.2, `signature` 3.0.0 |
| P-384 ECDH and ECDSA | `p384` 0.14.0, `ecdsa` 0.17.0, `elliptic-curve` 0.14.3, `primeorder` 0.14.0, `primefield` 0.14.0, `fiat-crypto` 0.3.0, `crypto-bigint` 0.7.11, `rfc6979` 0.6.0, `sec1` 0.8.1 |
| SHA-3 and SHAKE, inside ML-KEM, ML-DSA and FrodoKEM | `sha3` 0.12.0, `shake` 0.1.0, `keccak` 0.2.2 |
| AES-256-GCM in pure Rust: the file-key wrap and the signature block; payload chunks without the `fast-aes` feature and in WebAssembly | `aes-gcm` 0.11.1, `aes` 0.9.4, `ghash` 0.6.0, `polyval` 0.7.3, `ctr` 0.10.1, `aead` 0.6.1, `cipher` 0.5.2, `universal-hash` 0.6.1 |
| AES-256-GCM for payload chunks in the default native build | `aws-lc-rs` 1.19.0, `aws-lc-sys` 0.47.0 (AWS-LC, in C and assembly) |
| SHA-2, HMAC, HKDF | `sha2` 0.11.3, `hmac` 0.13.0, `hkdf` 0.13.0, `digest` 0.11.3, `block-buffer` 0.12.1 |
| Password stretching | `argon2` 0.6.0, `blake2` 0.11.0, `pbkdf2` 0.13.0; `rayon` 1.12.0 computes Argon2id's four lanes in parallel (default `parallel-kdf` feature) |
| Constant-time helpers | `subtle` 2.6.1, `ctutils` 0.4.8, `cmov` 0.5.4 |
| Randomness, encoding, memory | `getrandom` 0.4.3, `rand_core` 0.10.1, `base64ct` 1.8.3, `zeroize` 1.9.2, `hybrid-array` 0.4.15 |
| The `qle` tool only; not cryptographic | `ctrlc` 3.5.3, `nix` 0.32.0 (Unix), `rpassword` 7.5.5, `unicode-normalization` 0.1.26, `zxcvbn` 3.1.2 (also in the website's policy module) |
| WebAssembly bindings | `wasm-bindgen` 0.2.130 |

The Python reference uses `cryptography` 51.0.1 (which bundles OpenSSL 4.1.1, according
to [`DEPENDENCIES.md`](DEPENDENCIES.md)), `numpy` 2.5.5, `cffi` 2.1.1 and `pycparser`
3.12, installed from the hash-checked `reference/python/requirements.lock`. The server
function depends on `@netlify/blobs` 11.1.12 (`package-lock.json`).

## 3. What is out of scope

- **The primitives themselves.** The security of ML-KEM-1024, FrodoKEM-1344, ML-DSA-87,
  P-384 ECDH and ECDSA, AES-256-GCM, SHA-2, HMAC, HKDF, Argon2id and PBKDF2 is studied
  elsewhere, and QLE assumes it (assumption 3 of the threat model). In scope is whether
  QLE uses them correctly, and whether the pinned implementations behave correctly as QLE
  calls them (area 6).
- **The December 2026 disclosures** (1.7, 2.11). What they affect has not been made
  public. The register tracks them, and [`ADVISORY-P384.md`](ADVISORY-P384.md) is the
  response written in advance in case P-384 is named. Your view is welcome, but an
  assessment is not asked for.
- **Physical attacks and microarchitecture.** Power, electromagnetic and fault attacks
  (R-07), and effects beyond branches and memory addresses, such as speculative execution
  and frequency scaling, are outside the threat model and beyond what software checks can
  show. Timing measured on real processors is in scope (area 7).
- **What the threat model leaves out**: compromised devices, the binding of keys to
  people, traffic analysis, metadata and forward secrecy.
- **Compliance.** No FIPS 140-3 or other compliance assessment: QLE makes no such claim
  (section 11 of the register).
- **Windows**, which is not supported and is only compiled in CI (8.15).
- **The Python reference as a product.** Python cannot guarantee constant time or wipe
  memory, so the reference is a specification aid. Its agreement with the specification,
  and the correctness of `frodokem.py`, are in scope; its side channels are not.
- **AWS-LC and OpenSSL internals.** Large libraries with reviews of their own. QLE's use
  of AWS-LC for payload AES-GCM is in scope.
- **The challenge.** Levels 1 and 2 are deliberately weak, `challenge/make_challenge.py`
  only produces the files, and level 3 is QLE as specified, covered by the rest of this
  scope. The Netlify platform and the live site are out of scope.
- **Performance** (`rust/examples/bench.rs`).

## 4. Existing assurance you can reuse

Everything below runs from the repository: reuse it, extend it, or show where it falls
short. The counts were taken on 6 December 2026 from the vector manifests, the Wycheproof
files and the test sources. Every suite below was run that day and passed, with the locked
Python packages; [`SECURITY-TOOLS.md`](SECURITY-TOOLS.md) records those runs and those of
the tools independent reviewers use (coverage, mutation testing, Miri, dependency, CI and
static analysis), with versions, results and what was done about each finding. Section
7.3 has the commands, and [`VERIFY.md`](VERIFY.md) describes the same checks for a general
reader.

### 4.1 Test vectors and tests

| Set | Size | Runs in |
|---|---|---|
| QLE vectors, version 1 | 113 checks: 81 files (25 valid, 56 that must be rejected), 5 key derivations, 27 key-parsing cases (11 binary public keys, 16 key texts) | `reference/python/verify_vectors.py`; `rust/tests/vectors.rs` |
| QLE vectors, version 2 | 177 checks: 106 files (24 valid, 82 that must be rejected), 5 key derivations, 66 key-parsing cases (14 public keys, 14 signing public keys, 38 key texts) | the same |
| NIST ACVP, ML-KEM-1024 and ML-DSA-87 (`vectors/nist-acvp.json`) | 120 checks in Rust (80 for ML-KEM-1024, 40 for ML-DSA-87); 85 in Python | `rust/tests/nist.rs`; `reference/python/verify_nist.py` |
| FrodoKEM-1344-SHAKE known answers, from the FrodoKEM team's reference implementation (`vectors/frodokem-kat.json`) | 10 cases | `rust/tests/frodokem_kat.rs`; `reference/python/verify_frodokem_kat.py` |
| Project Wycheproof (`vectors/wycheproof/`) | 2,272 cases in 11 files | `rust/tests/wycheproof.rs`, Rust only; AES-GCM against both backends |
| Interoperability of the `qle` tool and the Python reference | 133 checks: both versions, both modes, each side's default password stretching, pre-shared keys, signatures, re-encryption, refusals | `reference/python/interop_test.py` |
| Robustness | 10 tests: every single-bit flip, truncation and extension rejected; password-file tampering; hostile password parameters refused quickly; 3,000 pseudo-random inputs; batch boundaries; all-or-nothing against streaming; signed-file tampering; the maximum recipient count | `rust/tests/robustness.rs` |
| End-to-end runs of the `qle` tool | 18 scenarios | `tests/e2e.py` |

The Wycheproof extracts come from upstream commit
`c0cfeee0654850a5f407628a00381e6e685227cd`. Only the test groups for QLE's parameters are
kept, and the cases are unchanged; each file records its source and that file's SHA-256.
Cases per file: `aes_gcm` 66, `ecdh_secp384r1_ecpoint` 790,
`ecdsa_secp384r1_sha384_p1363` 280, `hkdf_sha384` 83, `hmac_sha384` 87,
`mldsa_87_sign_seed` 96, `mldsa_87_verify` 241, `mlkem_1024_encaps` 269,
`mlkem_1024_keygen_seed` 100, `mlkem_1024` 202, `pbkdf2_hmacsha512` 58.

### 4.2 Constant-time checks

`rust/ct` runs 25 checks under Valgrind's Memcheck, in the manner of Adam Langley's
ctgrind: key generation; opening files of both versions, signed or not, a file that
lists its reader twice (whose two file keys are compared), and files with a
pre-shared key or a password of either version; signing in both versions; encryption
under a pre-shared key and under a password of either version; decoding a secret key's
text form; and each primitive alone. Every random byte the library draws is marked
secret as it is drawn, so the writer's file key, ephemeral scalar and KEM randomness are
tracked as well. Three controls guard the method: a baseline run with
nothing marked secret and no suppressions must be clean; a canary that branches on a
secret and reads at a secret address must be reported; and the same Argon2 code with
data-independent addressing (Argon2i) must pass with no suppressions.

It runs against the default build and against the pure-Rust build the website uses, as a
CI gate, with the compiler pinned to 1.97.0 because the accepted reports depend on
inlining. Results recorded for December 2026 (rustc 1.97.0, Valgrind 3.22.0): every check
passes in both builds, and 29 reports in third-party code are accepted, each with its
reason, in `ct.supp`. A separate search of the binary found no hardware division in the
cryptographic code. The gaps are listed under area 7.

### 4.3 Fuzzing

Four cargo-fuzz targets cover both versions: `decrypt` (arbitrary bytes opened as a file;
streaming and all-or-nothing decryption must agree), `keys` (every key parser; anything
accepted must encode back to the same bytes), `tamper` (any edit to a valid file must make
it fail) and `roundtrip` (arbitrary plaintext and options). CI runs each target for 30
minutes every week and on demand, seeding `decrypt` with the test vectors and keeping no
corpus between runs. [`rust/fuzz/README.md`](../rust/fuzz/README.md) records the campaigns
run so far: the first, in December 2026, ran each target for 20 to 40 minutes, found
nothing, and showed that two targets had hardly grown their inputs, which led to changes
in the targets and their settings.

### 4.4 Dependency checks and the reproducible WebAssembly build

On every push and every week, CI runs `cargo audit` on the four Rust lock files;
`cargo deny` with [`deny.toml`](../deny.toml), which refuses advisories, yanked and
unmaintained crates, licences outside an allow-list and any source but crates.io;
`osv-scanner` over the Rust, Python and npm lock files, which also sees advisories
published only in GitHub's database; and `npm audit`. Another job rebuilds `site/pkg`
with `wasm/build.sh` and fails if any file differs from the committed one.

### 4.5 Continuous integration

[`.github/workflows/verify.yml`](../.github/workflows/verify.yml) runs on every push and
pull request, weekly (Mondays at 05:23 UTC) and on demand:

- the Python vector, NIST and FrodoKEM checks, with the hash-checked Python packages;
- on x86-64 Linux, aarch64 Linux and aarch64 macOS: the Rust tests with and without
  default features, Clippy with warnings as errors (also with the `ct-hooks` feature),
  and the interop and end-to-end tests; on x86-64 Linux also a compile check for Windows,
  a check with the oldest supported compiler (1.89.0) and the server function's tests;
- the constant-time checks (section 4.2);
- the WebAssembly rebuild and the dependency checks (section 4.4);
- fuzzing, weekly and on demand only (section 4.3).

### 4.6 Limits

- All of it was written and run by the project, and none of it has been reproduced
  independently. Both implementations can share a misreading of the specification
  (R-12), and a vector that must be rejected tests only the mistake its author thought of.
- Encryption is randomised, so the vectors are not reproducible byte for byte;
  regenerating them gives different valid files.
- Wycheproof runs only against the Rust crates, and has no Argon2id, FrodoKEM or SHAKE
  sets. Argon2id has no known-answer test of its own: it is checked only through the
  version 2 password vectors, on which RustCrypto's `argon2` and OpenSSL's Argon2id
  (through `cryptography`) must agree.
- The constant-time harness covers x86-64 and one compiler version, sees branches and
  memory addresses but not instruction timing, and has the gaps listed under area 7. No
  statistical timing test has been run, and whether every way of failing takes the same
  time (R-06) has not been measured.
- Fuzzing runs weekly for 30 minutes per target, with no kept corpus and no continuous
  service. The targets that open whole files do real key-exchange work for every input,
  so they manage only a few inputs a second, and `decrypt` never stretches a password:
  password files that pass the parameter checks are covered only by vectors and tests.
- The end-to-end tests interrupt the tool with SIGINT, SIGTERM and SIGHUP, and on Linux
  with SIGKILL. SIGKILL is not sent elsewhere, where it can leave a temporary file
  behind (R-30), and the interop test sends no signals.
- The advisory scanners miss security fixes released without an advisory, and say
  nothing about code that nobody has audited.
- Windows is compiled, not tested; aarch64 runs the tests but not the constant-time
  checks. No tool checks that secrets are wiped from memory (R-35).

## 5. Known issues and accepted risks

[`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) lists the known weaknesses of each building block,
the rule meant to prevent each, and its status: Design (the format prevents it), Impl
(each implementation must get it right), Accepted (a documented limit) or Fixed. Its
section 9 says what enforces each rule today, section 10 what limits the damage of flaws
nobody has found, and section 11 what is still open. Please read it before starting. A
finding that restates a documented limit is most useful when it shows the limit to be
wrong, or larger than the register says.

The open items of section 11, in short:

- **Combiner.** QLE keeps its own HKDF-SHA-384 combiner, to stay within the hash
  functions CNSA 2.0 lists; the alternative is a SHA-3-based IETF combiner once one is
  published as an RFC. Area 1 asks you to assess it.
- **Hybrid.** QLE stays hybrid rather than using ML-KEM-1024 alone.
- **FIPS.** QLE is not FIPS compliant. Its fixed-nonce key wrap, counter nonces and
  seed-derived keys would need review under FIPS 140-3 before any such claim.
- **Prior art.** No detailed comparison has been made with age, whose chunked payload
  QLE's resembles and which has its own post-quantum hybrid recipient.
- **December 2026 disclosures.** The undisclosed classical weakness and the lattice
  result are tracked separately; if P-384 is named, the advisory is ready.
- **Beyond structured lattices.** Done for content (FrodoKEM-1344) and for classical
  breaks of signatures (ECDSA). Open: a signature that survives a quantum computer
  without structured lattices, such as SLH-DSA.
- **Passwords.** Done: Argon2id in version 2, while version 1 keeps PBKDF2 for the NIST
  route.
- **Migration.** Version 1 files stay readable, with no end date set;
  [`MIGRATION.md`](MIGRATION.md) gives the plan, and `qle reencrypt` does the work.
- **Windows.** Support would need owner-only permissions on new files, and tests run
  there.

Section 9 also records what nothing automated enforces yet: equal timing for every way
decryption fails (R-06); rules checked by code review only (R-11, R-15, R-15a, R-39,
R-48) or stated as documentation only (R-04, R-07, R-14, R-27, R-33, R-34, R-36); a
temporary file left by SIGKILL outside Linux (R-30); continuous fuzzing (R-31); the
wiping of secrets (R-35); and that the encrypted signature block reveals nothing more
(R-44). Section 10 names what the project says must come before any "stable" label: this
audit, continuous fuzzing with a kept corpus, constant-time checks beyond x86-64 with a
statistical timing test, and an independent review of the combiner argument.

Accepted risks to check for accuracy, rather than to report as new: no forward secrecy
(8.9), visible metadata (8.10), rewriting by another recipient (8.4a), replay (8a.5a), no
deniability (8a.9), one seed for both the decryption and the signing keys (8a.10),
Argon2id's data-dependent addressing (6a.2), and PBKDF2's weakness against graphics cards
(6.1).

## 6. Questions we want answered

For each, please say whether it was examined, what was found, and how confident you are.

**The combiner and key schedule (area 1)**

1. Under which assumptions, if any, is the version 2 recipient wrap key indistinguishable
   from random to an attacker who has broken any two of P-384 ECDH, ML-KEM-1024 and
   FrodoKEM-1344, and can have other stanzas and files decrypted? The same for version 1,
   with one of its two components broken. Does [`COMBINER.md`](COMBINER.md) establish
   this, and if not, what is missing?
2. Is HKDF-SHA-384 with an empty salt, the secrets concatenated as ECDH, ML-KEM, FrodoKEM,
   and SHA-384 of the ciphertexts and the recipient key in `info`, a sound instantiation,
   given that every field has a fixed length and none has a length prefix? Does the
   condition the CFRG drafts set for HKDF hold, that the input keying material differ in
   length from `info ‖ 0x01` and from `info` plus one HMAC output and a byte (80 bytes
   against 68 and 116 in version 1, 112 against 106 and 154 in version 2), and is it
   sufficient?
3. Is the zero-nonce AES-256-GCM wrap of the file key safe with many recipients, and is a
   file key-committing as R-20 claims, including when a malicious sender makes different
   stanzas unwrap to different file keys?

**Passwords and the pre-shared key (area 2)**

4. What is the most time and memory a crafted file can make a reader spend before it
   fails: Argon2id at 2,048 MiB and 4 passes (twice in the `qle` tool, which retries with
   the password as given), PBKDF2 at 10,000,000 iterations, or 1,024 stanzas each needing
   a FrodoKEM decapsulation? Is every bound checked before work begins, and before any
   arithmetic that could overflow, in both implementations and in 32-bit WebAssembly?
5. Does a file with a pre-shared key stay confidential to an attacker who learns its file
   key, for example by breaking every public-key algorithm (R-38)? Is the stated limit
   exact: that in password mode a guess can be confirmed without the pre-shared key?
6. Can the password rules (1 to 128 bytes, no zero byte), NFC normalisation and the
   tool's retry with the raw bytes let two different passwords open the same file beyond
   the documented cases, or give an attacker an oracle?

**Streaming (area 3)**

7. Is there any input for which `decrypt` returns plaintext, or `decrypt_streaming`
   writes the plaintext of a chunk, before that chunk's tag has verified? Does `decrypt`
   wipe partial plaintext on every error path?
8. Can `qle decrypt` or `qle reencrypt` leave any plaintext, or a completed output file,
   when the input fails at any point, including in the signature block or against
   `--from`?

**Signatures (area 4)**

9. Is the version 2 composite unforgeable unless both ML-DSA-87 and ECDSA P-384 are
   broken? Can either half be stripped, paired with another key, or moved between format
   versions?
10. Do the signed header MAC and content root give R-41 (no surreptitious forwarding) and
    R-42 (a recipient cannot change the content and keep the signature), given that the
    content root is a flat SHA-384 over per-chunk hashes with no index or final flag of
    its own?
11. Can someone who cannot decrypt a signed file learn anything about its signer (R-44),
    from sizes, from timing or from error behaviour?

**Parsing (area 5)**

12. Can any input to the library, the `qle` tool or the WebAssembly functions (a file, a
    public key, a signing key, a secret key's text form, a pre-shared-key file, a password
    file, a recipients file, a file of keys for `qle fingerprint`) cause a panic, an
    abort, unbounded allocation or a hang, or be accepted by one implementation and
    rejected by the other?
13. Does every way a file can fail produce the same error in both implementations (R-06),
    and how much does the time to fail depend on the cause?

**Third-party crates (area 6)**

14. Do the pinned cryptographic crates, called as QLE calls them, handle malformed and
    boundary inputs correctly, and do they contain known or new defects reachable from
    QLE, including panics and `unsafe` code? Start with `ml-dsa` 0.1.2, `frodo-kem-rs`
    0.10.0, `ml-kem` 0.3.4, `argon2` 0.6.0, `base64ct` 1.8.3 and the P-384 crates.

**Constant time (area 7)**

15. Is the harness's method sound, and are its 29 accepted reports and the library's
    declassification points justified? Which secret-handling code does it not run, beyond
    the gaps listed under area 7?
16. Do statistical timing measurements on real x86-64 and aarch64 processors show
    secret-dependent timing in ML-KEM or FrodoKEM decapsulation, P-384 scalar
    multiplication, the reduction of a 56-byte value to a P-384 scalar
    (`scalar_from_wide`), signing, or either AES-GCM backend?

**The command-line tool (area 8)**

17. Can a local attacker who shares the output directory, or a filesystem without
    `O_TMPFILE` or hard links, make the tool write plaintext or a secret key with
    permissions wider than 0600, to a path other than the one named, or over an existing
    file, or leave it behind after SIGINT, SIGTERM, SIGHUP or SIGKILL?

**The website (area 9)**

18. Can a crafted file, file name or key text make the website run script, send key
    material or plaintext anywhere, or show a misleading signature result? Does the
    Content Security Policy in `netlify.toml` stop what it is meant to?
19. Does `wasm/build.sh` reproduce the committed `site/pkg` exactly on a machine other
    than the project's?

**Overall**

20. Is anything in [`SPEC.md`](SPEC.md) or [`SPEC-V1.md`](SPEC-V1.md) ambiguous enough
    that two careful implementations could disagree? [`SECURITY.md`](../SECURITY.md)
    counts such an ambiguity as a security bug.

## 7. Practical information

### 7.1 Source

- Repository: https://github.com/secura-safesend/QuantumLimitlessEncryption. It uses
  git's SHA-256 object format, so clone it with a git that supports that format (2.43.0
  was used here). GitHub's `actions/checkout` cannot fetch it, which is why CI clones with
  plain git, and Cargo cannot use it as a git dependency.
- Commit to audit: **[to be named by the project when the engagement starts]**. This
  briefing describes draft 0.2 (crate version 0.2.0) as of 6 December 2026.
- Read first: [`SPEC.md`](SPEC.md), [`COMBINER.md`](COMBINER.md),
  [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) and [`THREAT-MODEL.md`](THREAT-MODEL.md); then
  [`SPEC-V1.md`](SPEC-V1.md), [`DEPENDENCIES.md`](DEPENDENCIES.md),
  [`MIGRATION.md`](MIGRATION.md), [`rust/ct/README.md`](../rust/ct/README.md) and
  [`rust/fuzz/README.md`](../rust/fuzz/README.md). In the code, start at `encrypt_inner`
  and `decrypt_streaming` in `rust/src/lib.rs`.

### 7.2 Toolchains

| Tool | Version | Where it is set |
|---|---|---|
| Rust for the library, the tool and the tests | stable, 1.89 or later | `rust-version` in `rust/Cargo.toml`. CI uses the runner's stable compiler and checks that 1.89.0 still builds; the project's development machine has 1.97.0 |
| Rust for the constant-time harness | 1.97.0 | `RUSTUP_TOOLCHAIN` in the CI job; the accepted reports depend on it |
| Rust for WebAssembly | 1.97.0, target `wasm32-unknown-unknown` | `wasm/rust-toolchain.toml` |
| Rust for fuzzing | nightly, not pinned | CI installs the current nightly |
| C compiler | any | For `aws-lc-sys` in the default build |
| Python | 3.13 | CI; `requirements.lock` was generated with it |
| Python packages | `cryptography` 51.0.1, `numpy` 2.5.5, `cffi` 2.1.1, `pycparser` 3.12 | `reference/python/requirements.lock`, with hashes |
| Valgrind | 3.22 or later (3.22.0 used) | `rust/ct/README.md` |
| cargo-fuzz | 0.13.2 | CI |
| cargo-audit, cargo-deny | 0.23.0, 0.22.3 | CI |
| osv-scanner | 2.7.1, installed with Go | CI |
| wasm-bindgen-cli | 0.2.130 | `wasm/build.sh`; the `wasm-bindgen` crate is pinned to the same version |
| Node.js | the CI runner's default | For the server function's tests |

### 7.3 Commands

Run these from the repository root; they are the commands CI runs. The version 2 password
vectors run Argon2id with at least 256 MiB each.

The Python reference and the vectors:

```bash
pip install --require-hashes -r reference/python/requirements.lock
```

```bash
python3 reference/python/verify_vectors.py
```

```bash
python3 reference/python/verify_nist.py
```

```bash
python3 reference/python/verify_frodokem_kat.py
```

The Rust library, with AWS-LC and then with pure-Rust cryptography only, and the lints:

```bash
cargo test --release --locked --manifest-path rust/Cargo.toml
```

```bash
cargo test --release --locked --no-default-features --manifest-path rust/Cargo.toml
```

```bash
cargo clippy --release --locked --all-targets --manifest-path rust/Cargo.toml -- -D warnings
```

```bash
cargo clippy --release --locked --all-targets --features ct-hooks --manifest-path rust/Cargo.toml -- -D warnings
```

The tool, against the Python reference and through real-life scenarios, then the server
function's tests:

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
python3 reference/python/interop_test.py rust/target/release/qle
```

```bash
python3 tests/e2e.py rust/target/release/qle
```

```bash
node --test tests/challenge_function_test.mjs
```

The constant-time checks, on x86-64 Linux with Valgrind, about two minutes each:

```bash
sh rust/ct/run.sh
```

```bash
sh rust/ct/run.sh --pure
```

```bash
sh rust/ct/run.sh --baseline
```

Fuzzing needs nightly Rust. Seed `decrypt` with the vectors of both versions (184 of the
187 files: the size limit leaves out each version's `bad-count-too-large.qle`, of 1.8 MB
and 24 MB, and version 1's `ok-recipient-count-max.qle`, of 1.8 MB), then run each target as the `fuzz` job in `verify.yml` does; `keys`, `tamper`
and `roundtrip` take `-max_len=4096`:

```bash
cargo install cargo-fuzz --locked --version 0.13.2
```

```bash
mkdir -p rust/fuzz/corpus/decrypt && find vectors -name '*.qle' -size -300k | while read -r f; do cp "$f" "rust/fuzz/corpus/decrypt/$(echo "$f" | tr / _)"; done
```

```bash
cd rust && cargo +nightly fuzz run decrypt -- -max_total_time=1800 -fork=4 -len_control=0 -max_len=300000 -ignore_timeouts=0 -ignore_ooms=0 -timeout=120
```

The dependency checks. Give `cargo deny` its options in this order: cargo-deny 0.22.3
rejects `--config` after `check`.

```bash
for lock in rust/Cargo.lock wasm/Cargo.lock rust/fuzz/Cargo.lock rust/ct/Cargo.lock; do cargo audit --file "$lock"; done
```

```bash
for dir in rust wasm rust/fuzz rust/ct; do cargo deny --manifest-path "$dir/Cargo.toml" --config deny.toml check; done
```

```bash
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1
```

```bash
"$(go env GOPATH)/bin/osv-scanner" scan source -L rust/Cargo.lock -L wasm/Cargo.lock -L rust/fuzz/Cargo.lock -L rust/ct/Cargo.lock -L requirements.txt:reference/python/requirements.lock -L package-lock.json
```

```bash
npm audit --omit=dev
```

The WebAssembly build. `wasm/build.sh` builds in the fixed directory
`/tmp/qle-wasm-build` and deletes it before and after, so do not run two builds at once
on one machine.

```bash
cargo install wasm-bindgen-cli --locked --version 0.2.130
```

```bash
sh wasm/build.sh /tmp/qle-pkg
```

```bash
diff -r /tmp/qle-pkg site/pkg && echo identical
```

### 7.4 Reporting findings

- **Engagement contact: [to be named by the project. No audit contact, e-mail address
  or encryption key exists yet.]**
- Until one is named, [`SECURITY.md`](../SECURITY.md) applies: report privately through
  GitHub's "Report a vulnerability" button under the repository's Security tab, never in
  a public issue. The project publishes no e-mail address or encryption key, and whether
  private vulnerability reporting is switched on for the repository was not checked when
  this was written; the project should confirm it before the engagement starts.
- The project has no security team and promises no response time. Confirmed problems are
  fixed in public, recorded in [`CHANGELOG.md`](../CHANGELOG.md) and credited.
  SECURITY.md lets an outside reporter publish after 30 days without a reply; for this
  audit, agree the disclosure timetable in the engagement.
- Report problems in third-party crates to their maintainers, through their own
  channels, and tell the project.

### 7.5 Deliverables

1. A written report: the commit and the files covered; the method, and the time spent on
   each area; and each finding with a severity rating (on a scale the report defines),
   its location, its impact, how to reproduce it (a test, a crafted file or an argument)
   and a recommended fix. Observations that are not vulnerabilities are welcome, marked
   as such.
2. Answers to the questions in section 6, including "not examined" where that applies.
3. Reproducers as files the project can add to `vectors/`, `rust/tests/` or the fuzz
   corpora.
4. A retest of the fixes, with a short addendum saying which findings are fixed, partly
   fixed or still open.
5. Permission to publish the report and the addendum in this repository, so that the
   README and the register can cite them.

## 8. AI-assisted vulnerability discovery

The December review recommends pointing AI vulnerability-discovery tools at QLE and its
pinned crates before others do. In 2026, AI-assisted audits found many parser and
parameter-validation bugs in other encryption formats (8.7), and attackers have the same
tools. We recommend the following, as part of the audit or alongside it.

**What to point the tools at**

- QLE's own code: all of `rust/src`, `wasm/`, `site/app.js` and `site/worker.js`,
  `reference/python/qle.py` and `frodokem.py`, and `netlify/`.
- The specification against both implementations: for each MUST in
  [`SPEC.md`](SPEC.md) and [`SPEC-V1.md`](SPEC-V1.md), the code that enforces it and the
  vector or test that checks it.
- The pinned crates at the exact versions in section 2.3, youngest first: `ml-dsa` 0.1.2,
  `frodo-kem-rs` 0.10.0, `ml-kem` 0.3.4 with `module-lattice` 0.2.4, `argon2` 0.6.0,
  `base64ct` 1.8.3, and the P-384 crates (`p384`, `ecdsa`, `primeorder`,
  `crypto-bigint`). `cargo vendor --locked --manifest-path rust/Cargo.toml DIR` copies
  their exact sources, as the lock file pins them, into `DIR`.

**Kinds of tool**

- Code-reading assistants built on large language models, used as reviewers. Take them
  through the areas of section 2.2 function by function, and ask for inputs that break a
  stated rule rather than for general opinions.
- Assistants that write fuzz harnesses: new cargo-fuzz targets for the crate functions
  QLE calls (ML-DSA signature decoding and verification, FrodoKEM ciphertext parsing and
  decapsulation, SEC1 point parsing, base64ct decoding), and a structure-aware mutator for
  QLE's header that keeps its lengths consistent, so that inputs get past the first
  checks.
- Differential testing: generated inputs given to both QLE implementations, and to other
  implementations of the same primitive, with any disagreement flagged.
- Specification-to-test generation: a negative vector for each MUST that has none.
- Constant-time reasoning: counterexamples to each justification in
  `rust/ct/README.md` and `ct.supp`, and secret-dependent branches in code the harness
  does not run.

Alongside them, run deterministic open-source tools: cargo-fuzz, already in use;
cargo-mutants, which shows which changes to `rust/src` no test notices; Miri (nightly
Rust) on the pure-Rust tests, for the `unsafe` code in dependencies, since QLE's own
crates forbid it; statistical timing tests in the style of dudect; and binary-level
constant-time analysis such as BINSEC, which the December review names.
[`SECURITY-TOOLS.md`](SECURITY-TOOLS.md) records which of these have been run so far, on
which code, and what remains.

**Ground rules**

- A finding counts only with a reproducible artefact: a failing test, a crafted file, or
  an argument a person has checked. Expect false positives, and budget time to sort them.
- Record which tool, version and configuration produced each finding, so that the run
  can be repeated after a fix or a dependency update.
- The repository is public, but unpublished findings are not: check how a hosted service
  handles what it is sent before giving it findings or exploit code.
- Report crate problems to their maintainers privately, following each project's policy
  (section 7.4).
- Repeat the runs after each fix and each dependency update; a scheduled run costs far
  less than an audit.
