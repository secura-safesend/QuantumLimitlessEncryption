# Constant-time checks

Code that handles a secret should take the same time whatever the secret is. The
two ways compiled code fails at this are a conditional branch on a secret and a
memory access at an address computed from a secret (a table lookup); both can be
measured from outside, sometimes across a network. This harness looks for both.

## Method

The checks use Valgrind's Memcheck the way Adam Langley's *ctgrind* does. Memcheck
tracks, bit by bit, which values in a program are "undefined", and reports every
branch and every memory address that depends on an undefined value. A check marks
its secret inputs as undefined (a seed, a password, a pre-shared key, a plaintext),
runs real library code on them, and marks the outputs that are public by design
(a public key, a ciphertext, a signature) as defined again. Any report in between
is a place where time can depend on the secret.

Every random byte the library draws is marked the same way, as it is drawn: a file
key, an ephemeral P-384 scalar, the KEMs' randomness, a salt, a signature's added
randomness. `run.sh` builds the harness with `--cfg getrandom_backend="custom"`,
which sends the `getrandom` crate's requests to a function in the harness that reads
`/dev/urandom` and marks the result secret; a check refuses to run if that function
is not in use.

Some secret-derived values are public by design: whether a MAC matched, whether a
password is acceptable, a public key that goes into a file. A few others are not
public, but the time taken to handle them is accepted (see below). The library marks
each of them where it becomes public, through `rust/src/ct.rs`, the way BoringSSL's
`CONSTTIME_DECLASSIFY` does. Those calls do nothing unless the `ct-hooks` feature
is enabled, which only this harness does. Third-party code cannot be annotated, so
reports in it that are understood and accepted are listed in `ct.supp`, each with
the reason; the next section summarises them.

Three controls keep the method honest:

- **baseline** runs every check with nothing marked secret and no suppressions.
  It must be clean, which shows that no report comes from a real read of
  uninitialised memory. (With `--track-origins=yes` many reports name a stack
  allocation as their origin; that is Memcheck choosing one origin when values
  mix, not uninitialised memory.)
- **canary** branches on a secret byte and reads a table at it. Both must be
  reported, with the suppressions in force.
- **argon2i** runs the Argon2 code with data-independent addressing throughout and
  must pass with no suppressions at all. It shows that the reports accepted for
  Argon2id come only from its data-dependent part.

## Running

Needs Valgrind (3.22 or later) and stable Rust, on Linux x86-64.

```bash
sh rust/ct/run.sh
```

```bash
sh rust/ct/run.sh --pure
```

```bash
sh rust/ct/run.sh --baseline
```

The first checks the library's default build (AWS-LC for the payload's
AES-256-GCM, Argon2id on four threads). `--pure` checks the pure-Rust build the
website compiles, with the software AES and POLYVAL backends forced so that the
code the browser runs is the code checked. Each takes about two minutes. A check
can also be run alone:

```bash
cd rust/ct && RUSTFLAGS='--cfg getrandom_backend="custom"' cargo build --release --locked && valgrind --error-exitcode=1 --suppressions=ct.supp target/release/qle-ct decrypt-v2
```

## The checks

| Check | Secret | What runs |
|---|---|---|
| `keygen` | the 32-byte seed | every key derivation: HKDF, the P-384 scalar, ML-KEM, FrodoKEM, ML-DSA and ECDSA keys |
| `decrypt-v1`, `decrypt-v2` | the recipient's seed | ECDH, ML-KEM (and FrodoKEM) decapsulation, the combiner, the file-key unwrap, the header MAC, every chunk |
| `decrypt-signed-v1`, `decrypt-signed-v2` | the recipient's seed | the same, then the signature block's decryption and verification |
| `decrypt-listed-twice` | the recipient's seed | a version 2 file that lists its reader twice: both stanzas open, and the two file keys are compared before the header MAC (the same code in both versions). As a control, a comparison that stops at the first differing byte was put in its place once: it was reported |
| `psk` | a pre-shared key | decryption of a file that uses one |
| `password-v1`, `password-v2` | a password | PBKDF2 or Argon2id, then decryption |
| `sign-v1`, `sign-v2` | the signer's seed and the plaintext | ML-DSA-87 (and in version 2 ECDSA) signing, the library's check of the new signature |
| `encrypt-v2` | a pre-shared key and the plaintext | encryption to a public key |
| `encrypt-password-v1`, `encrypt-password-v2` | a password and the plaintext | encryption under a password, with PBKDF2 or Argon2id |
| `key-text` | the secret key's text form | parsing and base64 decoding |
| `ecdh`, `ml-kem-decaps`, `frodo-decaps`, `aes-gcm`, `hmac-hkdf`, `ecdsa-sign`, `ml-dsa-sign`, `pbkdf2`, `argon2id`, `argon2i` | each primitive's secret alone | each primitive through its own crate, with only its secret part marked (for example, only `s` and `S^T` of a FrodoKEM key) |

Every check that encrypts, including the encryption that makes each decryption
check's file, also runs the writer's side with its randomness secret: the ephemeral
scalar and its public key, ML-KEM and FrodoKEM encapsulation, the file key's
wrapping and the encryption of every chunk.

## Results

December 2026, rustc 1.97.0, Valgrind 3.22.0, x86-64: every check passes in both
builds; the baseline is clean, the canary is reported and `argon2i` passes with no
suppressions. Every entry in `ct.supp` was used by at least one build: the AWS-LC
entry by the default build only, and two AES-GCM entries by the pure-Rust build only,
whose inlining differs. Nothing was found that reveals a secret key, password or
plaintext. What is accepted:

| Where | What depends on secret-derived data | Why it is accepted |
|---|---|---|
| ML-KEM, ML-DSA key expansion | rejection sampling of the matrix A | its seed rho is part of the public key; it is derived from the secret seed, which is why it is tracked |
| ML-DSA ExpandS | which half-bytes are rejected while sampling s1 and s2 | rejected values are discarded and independent of those kept |
| ML-DSA signing | whether each attempt is rejected, SampleInBall, MakeHint's `None` check, ExpandMask's range assertion, encoding the finished signature | the norms of z, r0 and ct0 are computed without branches and only the decision branches; side-channel analyses of ML-DSA treat the decisions as observable, and w1 and the challenge c as safe to leak even for a rejected attempt (Azouaoui et al., "Leveling Dilithium against Leakage", section 3.2.2 and its footnote 2;
published as "Protecting Dilithium against Leakage", TCHES 2023(4); see Sources below); the assertion and the `None` check always go the same way; the signature is public |
| ECDSA signing | RFC 6979's retry, checks that the nonce and its inverse exist, r and s non-zero, the recovery id's comparison, `normalize_s` | always the same way except with probability below 2^-190, or about the signature itself |
| P-384 keys | `SecretKey::from_slice` on QLE's derived scalar | the scalar is in [1, n - 1] by construction |
| AES-GCM (RustCrypto, AWS-LC) and base64ct | whether the tag matched, whether the encoding is valid | public by design: the operation fails or succeeds |
| Argon2id | the blocks read after the first half of the first pass | data-dependent addressing is Argon2id's design (RFC 9106, section 3.4); the first half-pass is data-independent, which is what resists cache-timing attacks |

The library declares these values public (`rust/src/ct.rs` and its callers):
whether a password or pre-shared key is acceptable, whether the file keys that a
file's stanzas give agree, whether the header MAC and every chunk authenticated,
the public keys it derives (each file's ephemeral key among them), and the header
MAC a writer puts in the file. It also releases three values that are not public,
for signature checking: the signer's public key, the signature and the content
root (a hash of the plaintext). They are encrypted in the file, to hide who signed,
and verification takes time that depends on them; that timing is accepted. ECDSA
verification depends on the content root only through `u1 = z * s^-1`, where `s` is
in the encrypted signature block, and ML-DSA verification only hashes it. No secret
key is involved.

Three changes to QLE came out of this work. Parsing a secret key's text form used
to trim surrounding whitespace by examining the key's own characters; those
branches always went the same way for a valid key, but the key's characters now
reach only the constant-time decoder. The library now marks its public-by-design
values itself, so that a new secret-dependent branch in QLE's own code cannot hide
among accepted reports. And once the randomness a writer draws was marked secret,
two such values turned out to be undeclared: each file's ephemeral public key,
which the `sec1` crate's encoder handled by branching on its tag byte, and the
header MAC, on which a writer's check of its own new signature depends. P-384
public keys are now encoded from their coordinates and marked public, as is the
header MAC where it is written, which also made the two accepted reports for the
tag byte unnecessary.

Memcheck does not see instruction timing, so the binary was also searched for
hardware division (the cause of KyberSlash): there is none in the ML-KEM, ML-DSA,
FrodoKEM, P-384, AES, SHA-2, SHA-3 or HMAC code. The `div` instructions that exist
divide lengths and thread counts, and Argon2's block index in its data-dependent
part:

```bash
objdump -d --no-show-raw-insn -C rust/ct/target/release/qle-ct | awk '/^[0-9a-f]+ <.*>:$/ {f=$0} /\t(div|idiv)[lqwb]? / {print f}' | sort -u
```

## Limits

- Only the code paths the checks run are covered, on x86-64, with this compiler.
  The `qle` tool's and the website's own password handling is not run: Unicode
  normalisation, and the strength estimate for a new password (zxcvbn), whose time
  depends on the password by nature.
  A different compiler, target or CPU can turn a constant-time source into
  variable-time machine code; aarch64 and WebAssembly are not checked here (the
  pure-Rust build is the website's source, checked on x86-64).
- Memcheck sees branches and addresses, not the time instructions take. Hardware
  division is checked separately, above; multiplication is constant-time on the
  x86-64 and aarch64 processors QLE targets, but not on every processor.
- Microarchitectural effects beyond branches and addresses (speculative
  execution, frequency scaling as in Hertzbleed, power) are out of scope, as they
  are for every software-only check.
- Valgrind's view of hand-written assembly (AWS-LC's AES-GCM) is only as precise
  as its model of each instruction. AES-NI and carry-less multiplication take
  constant time by design; the `--pure` run checks the software path.
- Statistical timing tests (dudect and similar) measure the real processor and
  complement this method; they are not part of this harness.

## Sources

- The method: Adam Langley, [ctgrind](https://github.com/agl/ctgrind) (2010).
- ML-DSA's rejection loop: M. Azouaoui, O. Bronchain, G. Cassiers, C. Hoffmann,
  Y. Kuzovkova, J. Renes, T. Schneider, M. Schönauer, F.-X. Standaert and
  C. van Vredendaal, "Leveling Dilithium against Leakage: Revisited Sensitivity Analysis
  and Improved Implementations", [preprint](https://perso.uclouvain.be/fstandae/PUBLIS/304b.pdf)
  (the version whose section and footnote are cited above); published as "Protecting
  Dilithium against Leakage", [TCHES 2023(4), pp. 58-79](https://tches.iacr.org/index.php/TCHES/article/view/11158).
- Argon2id's addressing: [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106), section 3.4.
