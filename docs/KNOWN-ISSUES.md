# QLE known-issues register

This register lists every weakness we know of in each building block of QLE, and the
concrete rule in the QLE design that prevents it. Each rule has an ID (`R-nn`) that the
specification and the test suite must reference. A rule without a test is not done.

**Honest limit:** nobody can prove the absence of *unknown* flaws. Section 9 lists what
we do to limit the damage if one is found. That is the most any encryption system can offer.

Status key: **Design** = prevented by the format itself. **Impl** = must be enforced by
every implementation and covered by a test vector. **Accepted** = a documented limit we
do not fix in v1.

Last reviewed: 2026-12-04.

---

## 1. ECDH P-384 (classical key exchange, NIST SP 800-56A)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 1.1 | Broken by a large quantum computer (Shor's algorithm). Recorded data can be decrypted later. | R-01: P-384 is never used alone; always inside the hybrid with ML-KEM-1024. | Design |
| 1.2 | Invalid-curve attacks: a public key that is not on the curve leaks the private key over repeated use. | R-02: every received public key is fully validated (on curve, in range, not the identity) before use; negative test vectors cover each case. | Impl |
| 1.3 | Several encodings of one point (compressed, uncompressed, hybrid) allow malleability and parser bugs. | R-02a: exactly one encoding is accepted (uncompressed, 97 bytes); the exact bytes are bound into the combined secret. | Design |
| 1.4 | Variable-time scalar multiplication or incomplete addition formulas leak the private key through timing. | R-03: only constant-time implementations with complete formulas are allowed; listed in the dependency table. | Impl |
| 1.5 | Roughly 192-bit classical security, not 256-bit. | R-04: QLE documents its level as "about 192-bit classical, NIST category 5 post-quantum". Marketing must not say more. | Accepted |
| 1.6 | Some cryptographers distrust the origin of the NIST curve constants. No weakness has been shown. | R-01: the hybrid means a P-384 failure alone does not break QLE. | Accepted |

## 2. ML-KEM-1024 (post-quantum key exchange, FIPS 203)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 2.1 | Young algorithm. Lattice cryptanalysis is still improving; a mathematical break is possible. | R-01: hybrid. QLE stays secure if either P-384 or ML-KEM holds. An optional pre-shared key (R-38) covers the case where both fail. | Design |
| 2.2 | KyberSlash 1 and 2: secret-dependent division timing recovered private keys in minutes to hours from many implementations, including the reference code. | R-03, plus R-05: the chosen library must post-date the KyberSlash fixes and be checked with a constant-time analysis tool in CI. | Impl |
| 2.3 | Further timing leaks found in *patched* implementations (compiler-introduced branches, plaintext-checking oracles in decapsulation). | R-05, and R-06: decryption returns one single generic error for every failure, with no timing difference between failure kinds. | Impl |
| 2.4 | Power and fault attacks on embedded devices (for example key recovery on Cortex-M4). | R-07: physical side channels are out of scope for v1 and stated so in the threat model. | Accepted |
| 2.5 | Missing input validation: FIPS 203 requires a modulus check on encapsulation keys and length checks on ciphertexts. Skipping them has caused real bugs. | R-08: all FIPS 203 input checks are mandatory; negative test vectors cover each. | Impl |
| 2.6 | Decapsulation failure is silent by design (implicit rejection returns a pseudo-random key). | R-09: the header MAC (R-20) detects a wrong key; nothing is decrypted before it verifies. | Design |
| 2.7 | Private-key format confusion (64-byte seed versus expanded key) has caused interoperability and validation bugs. | R-10: QLE stores only the seed; expanded keys are never serialised. | Design |
| 2.8 | Bad randomness at encapsulation exposes the shared secret. | R-11: randomness comes only from the operating system generator (or the validated module's generator); failure aborts. | Impl |
| 2.9 | Bugs have been reported even in formally verified libraries and their specifications. "Verified" is not "bug-free". | R-12: two independent implementations must agree on all vectors, including official NIST vectors. | Impl |
| 2.10 | Large sizes: public key 1568 bytes, ciphertext 1568 bytes per recipient. | Documented; acceptable for files, heavy for very short messages. | Accepted |

## 3. The hybrid combiner (ML-KEM-1024 + P-384)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 3.1 | Naive combiners (hash only the two secrets) are not secure in general. | R-13: QLE uses a published combiner that binds both ciphertexts and both public keys into the secret; no custom design. | Design |
| 3.2 | The candidate combiners (CFRG hybrid-KEMs draft, HPKE post-quantum draft) are still Internet-Drafts and may change. | R-14: the spec pins one exact draft version and embeds its test vectors. Any later change means a new QLE version number, never a silent change. | Design |
| 3.3 | The draft combiners use SHA-3. SHA-3 is FIPS-approved (FIPS 202) but is not on the NSA CNSA 2.0 list, which names SHA-384 and SHA-512. | R-14a: open decision; see section 10. | Open |
| 3.4 | The NSA does not require hybrids and has said it wants standalone ML-KEM-1024; its concern is complexity, not security. European agencies require hybrids. | R-01 stands: QLE is hybrid. See section 10 for the trade-off. | Accepted |

## 4. AES-256-GCM (bulk cipher, FIPS 197 and NIST SP 800-38D)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 4.1 | Nonce reuse under one key is catastrophic: it reveals plaintext differences and the authentication key, allowing unlimited forgeries. | R-15: every file has a fresh random 256-bit file key; the nonce is a chunk counter, never random and never caller-supplied. | Design |
| 4.2 | Not key-committing: one ciphertext can be valid under several keys ("invisible salamanders", partitioning-oracle password attacks). | R-20: header MAC (HMAC-SHA-384) commits to the file key before any chunk is opened. | Design |
| 4.3 | One message is limited to about 64 GiB. | R-16: fixed 64 KiB chunks, far below the limit. | Design |
| 4.4 | Limits on the number of encryptions per key; counter overflow for huge files. | R-17: maximum chunk count is fixed in the spec; writers and readers must fail at the limit. | Impl |
| 4.5 | Truncated tags weaken authentication sharply. | R-18: the full 128-bit tag is mandatory. | Design |
| 4.6 | Without hardware AES and carry-less multiply, table-based software leaks keys through cache timing. | R-19a: hardware acceleration is used where present; otherwise only a constant-time (bitsliced) implementation is allowed. | Impl |
| 4.7 | Releasing plaintext before the tag is checked enables attacks. | R-19: a chunk's plaintext is released only after that chunk's tag verifies. | Impl |
| 4.8 | Variable-time tag comparison leaks the tag byte by byte. | R-03. | Impl |
| 4.9 | AES-256 has theoretical related-key attacks. | Not reachable: all keys are independent outputs of HKDF. | Design |

## 5. HKDF-SHA-384 and HMAC-SHA-384 (key derivation and header MAC)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 5.1 | Reusing the same derived key for two purposes links their security. | R-23: every derivation uses a distinct, fixed label that includes the QLE version. | Design |
| 5.2 | HKDF is not a password hash; passwords fed into it are easy to guess. | R-24: passwords only ever go through the password KDF (section 6). | Design |
| 5.3 | SHA-2 length extension. | Not applicable: HKDF and the header MAC are built on HMAC, and SHA-384 is itself truncated. | Design |
| 5.4 | Variable-time MAC comparison. | R-03. | Impl |

## 6. PBKDF2-HMAC-SHA-512 (password mode, NIST SP 800-132)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 6.1 | Not memory-hard: attackers with GPUs or custom chips guess passwords far faster than with Argon2id. This is the main cost of staying inside the federal algorithm list. | R-25: a high mandatory minimum iteration count fixed in the spec; the CLI generates high-entropy passphrases and recommends key files over passwords. | Accepted |
| 6.2 | A crafted file can demand a huge iteration count and stall the reader. | R-26: readers enforce an upper bound before running the KDF. | Impl |
| 6.3 | No algorithm can save a weak password. | R-27: documented. | Accepted |
| 6.4 | Passwords longer than the hash block are pre-hashed, creating trivially equivalent passwords. | R-27a: QLE limits password length to the block size (128 bytes). | Design |
| 6.5 | Asking for more output than one hash length multiplies the defender's cost but not the attacker's. | R-27b: QLE derives at most 64 bytes, then expands with HKDF. | Design |
| 6.6 | Partitioning-oracle attacks on password-based encryption. | R-20. | Design |
| 6.7 | Salt reuse lets one guessing effort attack many files. | R-28: fresh random 16-byte salt per file. | Design |

## 7. Removed from the design

X25519, X-Wing, ChaCha20-Poly1305, AEGIS-256 and Argon2id were in earlier drafts. They
were removed so that QLE has a single suite built only from FIPS-approved algorithms.
Their issue lists are in the git history of this file.

## 8. The QLE construction itself (streaming format and usage)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 8.1 | Truncation: an attacker cuts the file at a chunk boundary. | R-29: the last chunk carries a "final" flag inside its nonce; a stream without it is an error. | Design |
| 8.2 | Reordering, duplicating or dropping chunks. | R-29: the chunk counter is in the nonce. | Design |
| 8.3 | Splicing chunks between two files. | R-15: different file keys. | Design |
| 8.4 | Header tampering (suite, parameters, recipients). | R-20: the header MAC covers every header byte. | Design |
| 8.5 | A malicious sender gives different recipients different content. | R-20: one file key, committed by the header MAC. | Design |
| 8.6 | Streaming readers act on early chunks before the whole file is verified. | R-30: documented; the API offers an "all or nothing" mode that buffers to a temporary file. | Accepted |
| 8.7 | Parser bugs: integer overflow, unbounded allocation, malformed lengths. | R-31: fixed-size fields wherever possible, strict limits on the rest, memory-safe languages, continuous fuzzing. | Impl |
| 8.8 | No sender authentication: anyone can encrypt to a recipient. | R-32: v1 is confidentiality-only and says so. ML-DSA-87 signatures are planned for v1.1. | Accepted |
| 8.9 | No forward secrecy: a stolen private key decrypts all past files. | R-33: inherent to file encryption; documented, with key-rotation guidance. | Accepted |
| 8.10 | File size and recipient count are visible. | R-34: documented; optional padding is planned. | Accepted |
| 8.11 | Keys linger in memory, swap or crash dumps. | R-35: secrets are zeroised on drop in native code. Not guaranteed in browsers; documented. | Impl |
| 8.12 | Browser-delivered code can be altered by the server on any page load. | R-36: the website demo is labelled "not for real secrets"; the CLI and packages are the supported route. | Accepted |
| 8.13 | A future break of every public-key algorithm in QLE. | R-38: optional pre-shared key mixed into key derivation; the file stays secure while that key is secret. | Design |
| 8.14 | Supply-chain compromise of a dependency. | R-37: minimal dependencies, pinned versions with a lock file, automated advisory checks, and a table of each dependency's audit status. | Impl |

## 9. Unknown issues: what limits the damage

We cannot list what nobody has found. These measures bound the harm:

1. **Hybrid key exchange.** Two unrelated mathematical problems must both fail.
2. **No home-made primitives.** Every algorithm has years of public analysis.
3. **One suite per version.** There is no negotiation and no choice to get wrong. A broken algorithm is retired by a new format version; old files remain readable, new files stop using it.
4. **Conservative limits.** Data and usage limits sit far below the best known attacks.
5. **Two independent implementations** that must agree on every test vector, positive and negative.
6. **Continuous fuzzing and constant-time checks** in CI.
7. **Public specification, bug bounty and disclosure policy** (`SECURITY.md`).
8. **External audit before any "stable" label.** Until then QLE is marked experimental.
9. **This register is reviewed on every release** and whenever a new attack is published.

## 10. Open items and decisions

- **Combiner hash (3.3).** Either adopt a draft combiner as published (SHA-3 based,
  FIPS-approved but outside the CNSA 2.0 list), or use the NIST SP 800-56C approach with
  SHA-384 and bind ciphertexts and public keys ourselves. The first is less custom; the
  second matches the NSA list exactly.
- **Hybrid versus standalone ML-KEM-1024 (3.4).** Current choice: hybrid. Switching to
  standalone would match the NSA's stated preference but remove the safety net against
  an ML-KEM flaw or implementation bug.
- **Library choice.** The implementation should call a FIPS 140-3 validated module. Which
  validated modules include ML-KEM-1024 today has not been checked yet. The dependency
  table must cite certificates and primary audit reports.
- **Browser support.** AES-256-GCM, P-384 and HKDF are built into browsers; ML-KEM-1024
  availability in browsers has not been checked and may need WebAssembly.
- Bugs were reported in 2026 against a formally verified ML-KEM library and its
  specification, by a competing research group; not independently confirmed here. This
  reinforces R-12.
- age (v1.3.0 and later) ships an `mlkem768x25519` hybrid recipient. QLE should study
  its format and any issues reported against it before the spec is frozen.

## Sources

- Hybrid combiners: [draft-irtf-cfrg-hybrid-kems](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-hybrid-kems/), [concrete hybrid KEMs draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-00), [TLS ECDHE-MLKEM draft](https://www.ietf.org/archive/id/draft-ietf-tls-ecdhe-mlkem-04.html)
- NSA position: [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF), [IETF LAMPS thread quoting NSA on standalone algorithms](https://mailarchive.ietf.org/arch/msg/spasm/WJMl6inph8t8m898kcBzhpWZC0o/)
- KyberSlash: [TCHES paper](https://tches.iacr.org/index.php/TCHES/article/view/12046), [ePrint 2024/1049](https://eprint.iacr.org/2024/1049), [follow-up power analysis, ePrint 2024/2051](https://eprint.iacr.org/2024/2051.pdf)
- ML-KEM decapsulation timing: [NIST PQC forum thread](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/ldX0ThYJuBo/m/ovODsdY7AwAJ)
- ML-KEM in Rust: [Verifying Libcrux's ML-KEM](https://cryspen.com/post/ml-kem-verification/), [Symbolic Software report, 2026](https://symbolic.software/blog/2026-02-12-ce-labs-response/), [NIST PQC forum review of Rust PQC](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/94RfGMmFqt0)
- age post-quantum recipients: [filippo.io/age v1.3.0](https://pkg.go.dev/filippo.io/age@v1.3.0)
