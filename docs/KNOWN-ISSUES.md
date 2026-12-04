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

## 1. X25519 (classical key exchange)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 1.1 | Broken by a large quantum computer (Shor's algorithm). Recorded traffic can be decrypted later. | R-01: X25519 is never used alone; always inside the X-Wing hybrid. | Design |
| 1.2 | Low-order points make the shared secret all zeros, so an attacker can force a known key. | R-02: X-Wing hashes both public key and ciphertext into the final secret, so a forced X25519 output does not give a known key. Implementations may additionally reject the all-zero output. | Design |
| 1.3 | Non-canonical point encodings give several byte strings for one key (malleability). | R-02 (as above: the exact bytes are bound into the secret). | Design |
| 1.4 | Variable-time scalar multiplication leaks the private key through timing. | R-03: only constant-time implementations are allowed; listed in the dependency table. | Impl |
| 1.5 | Roughly 128-bit classical security, not 256-bit. | R-04: QLE documents its security level as "about 128-bit classical, NIST category 3 post-quantum". Marketing must not say "256-bit". | Accepted |

## 2. ML-KEM-768 (post-quantum key exchange, FIPS 203)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 2.1 | Young algorithm. Lattice cryptanalysis is still improving; a mathematical break is possible. | R-01: hybrid. QLE stays secure if either X25519 or ML-KEM holds. | Design |
| 2.2 | KyberSlash 1 and 2: secret-dependent division timing recovered private keys in minutes to hours from many implementations, including the reference code. | R-03, plus R-05: the chosen library must post-date the KyberSlash fixes and be checked with a constant-time analysis tool in CI. | Impl |
| 2.3 | Further timing leaks found in *patched* implementations (compiler-introduced branches, plaintext-checking oracles in decapsulation). | R-05, and R-06: decryption returns one single generic error for every failure, with no timing difference between failure kinds. | Impl |
| 2.4 | Power and fault attacks on embedded devices (for example key recovery on Cortex-M4). | R-07: physical side channels are out of scope for v1 and stated so in the threat model. | Accepted |
| 2.5 | Missing input validation: FIPS 203 requires a modulus check on encapsulation keys and length checks on ciphertexts. Skipping them has caused real bugs. | R-08: all FIPS 203 input checks are mandatory; negative test vectors cover each. | Impl |
| 2.6 | Decapsulation failure is silent by design (implicit rejection returns a pseudo-random key). | R-09: the header MAC (R-20) detects a wrong key; nothing is decrypted before it verifies. | Design |
| 2.7 | Private-key format confusion (64-byte seed versus expanded key) has caused interoperability and validation bugs. | R-10: QLE stores only the 32-byte X-Wing seed; expanded keys are never serialised. | Design |
| 2.8 | Bad randomness at encapsulation exposes the shared secret. | R-11: randomness comes only from the operating system generator; failure aborts. | Impl |
| 2.9 | Bugs have been reported even in formally verified libraries and their specifications. "Verified" is not "bug-free". | R-12: two independent implementations (Rust and TypeScript) must agree on all vectors, including official NIST vectors. | Impl |

## 3. X-Wing (the hybrid combiner)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 3.1 | Naive combiners (concatenate and hash only the secrets) are not secure in general. | R-13: QLE uses X-Wing exactly as written; no custom combiner. | Design |
| 3.2 | X-Wing is still an Internet-Draft (version 11, September 2026), not an RFC. Details could change. | R-14: the spec pins one exact draft version and embeds its test vectors. Any later change means a new QLE suite number, never a silent change. | Design |
| 3.3 | X-Wing's proof relies on specific properties of ML-KEM. It is not a generic combiner and cannot be reused with other algorithms. | R-13: no substitution of either component. | Design |

## 4. ChaCha20-Poly1305 (universal bulk cipher, RFC 8439)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 4.1 | Nonce reuse under one key reveals plaintext differences and allows forgeries. | R-15: every file has a fresh random 256-bit file key; the nonce is a chunk counter, never random and never caller-supplied. | Design |
| 4.2 | Not key-committing: one ciphertext can be made valid under several keys (the basis of "partitioning oracle" password attacks). | R-20: header MAC commits to the file key before any chunk is opened. | Design |
| 4.3 | 32-bit block counter limits one message to about 256 GiB. | R-16: fixed 64 KiB chunks, far below the limit. | Design |
| 4.4 | Counter overflow or wrap for very large files. | R-17: maximum chunk count is fixed in the spec; writers and readers must fail at the limit. | Impl |
| 4.5 | Variable-time tag comparison leaks the tag byte by byte. | R-03. | Impl |
| 4.6 | Forgery probability grows with message length and number of attempts. | R-16, and the per-file key bounds the data under one key. | Design |

## 5. AEGIS-256 (native fast bulk cipher, RFC 10032)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 5.1 | Not key-committing. A practical, constant-effort attack works on all AEGIS variants. | R-20: header MAC commits to the file key. Committing security is never taken from AEGIS. | Design |
| 5.2 | Nonce reuse is catastrophic: internal state and plaintext can be recovered. | R-15. | Design |
| 5.3 | Without hardware AES, software AES is slow and table-based code leaks keys through cache timing. | R-18: the AEGIS suite must refuse to run without hardware AES. No software fallback. Not offered in WebAssembly. | Impl |
| 5.4 | A keystream distinguisher exists at about 2^78 blocks of data. | R-17: per-file data limits are many orders of magnitude below this. | Design |
| 5.5 | Releasing plaintext before the tag is checked enables attacks. | R-19: a chunk's plaintext is released only after that chunk's tag verifies. | Impl |
| 5.6 | Published as an Informational RFC, not a NIST or FIPS standard. Less analysed than AES-GCM or ChaCha20. | R-21: AEGIS is optional for writers. ChaCha20-Poly1305 is the default, and required where compliance matters. | Accepted |
| 5.7 | Two suites create a downgrade and complexity risk. | R-22: the suite ID is inside the authenticated header and bound into key derivation; there is no negotiation. | Design |

## 6. HKDF-SHA-256 (key derivation, RFC 5869)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 6.1 | Reusing the same derived key for two purposes links their security. | R-23: every derivation uses a distinct, fixed label that includes the QLE version and suite ID. | Design |
| 6.2 | HKDF is not a password hash; it is fast, so passwords fed into it are easy to guess. | R-24: passwords only ever go through Argon2id. | Design |
| 6.3 | Output is limited to 8160 bytes per call. | Not reachable: QLE derives 32-byte keys only. | Design |
| 6.4 | SHA-256 length extension. | Not applicable: HKDF is built on HMAC, which is immune. | Design |

## 7. Argon2id (password mode, RFC 9106)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 7.1 | Weak parameters make offline guessing cheap. | R-25: the spec fixes a minimum (memory, passes) and writers must not go below it. | Impl |
| 7.2 | A crafted file can demand huge memory or time and crash the reader. | R-26: readers enforce an upper bound on parameters before running Argon2id. | Impl |
| 7.3 | No algorithm can save a weak password. | R-27: documented; the CLI generates strong passphrases on request. | Accepted |
| 7.4 | Browser memory limits force weaker parameters than native. | R-25: the browser uses the same minimum or refuses; it is never silently weaker. | Impl |
| 7.5 | Partitioning-oracle attacks on password-based encryption. | R-20. | Design |
| 7.6 | Salt reuse lets one guessing effort attack many files. | R-28: fresh random 16-byte salt per file. | Design |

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
| 8.8 | No sender authentication: anyone can encrypt to a recipient. | R-32: v1 is confidentiality-only and says so. Signatures are planned for v1.1. | Accepted |
| 8.9 | No forward secrecy: a stolen private key decrypts all past files. | R-33: inherent to file encryption; documented, with key-rotation guidance. | Accepted |
| 8.10 | File size and recipient count are visible. | R-34: documented; optional padding is planned. | Accepted |
| 8.11 | Keys linger in memory, swap or crash dumps. | R-35: secrets are zeroised on drop in native code. Not guaranteed in browsers; documented. | Impl |
| 8.12 | Browser-delivered code can be altered by the server on any page load. | R-36: the website demo is labelled "not for real secrets"; the CLI and packages are the supported route. | Accepted |
| 8.13 | Supply-chain compromise of a dependency. | R-37: minimal dependencies, pinned versions with a lock file, automated advisory checks, and a table of each dependency's audit status. | Impl |

## 9. Unknown issues: what limits the damage

We cannot list what nobody has found. These measures bound the harm:

1. **Hybrid key exchange.** Two unrelated mathematical problems must both fail.
2. **No home-made primitives.** Every algorithm has years of public analysis.
3. **Versioned suites.** A broken algorithm is retired by a new suite number; old files remain readable, new files stop using it.
4. **Conservative limits.** Data and usage limits sit far below the best known attacks.
5. **Two independent implementations** that must agree on every test vector, positive and negative.
6. **Continuous fuzzing and constant-time checks** in CI.
7. **Public specification, bug bounty and disclosure policy** (`SECURITY.md`).
8. **External audit before any "stable" label.** Until then QLE is marked experimental.
9. **This register is reviewed on every release** and whenever a new attack is published.

## 10. Open items

- Audit status of each candidate Rust library is not yet confirmed. Claims that a given
  ML-KEM crate is "audited" were found only second-hand, and no audit information was
  found for the AEGIS crate. The dependency table must cite primary audit reports.
- Bugs were reported in 2026 against a formally verified ML-KEM library and its
  specification, by a competing research group; not independently confirmed here. This
  reinforces R-12.
- The exact text of the "Committing Security" section of RFC 10032 has not been read
  yet; R-20 does not depend on it.
- age (v1.3.0 and later) already ships an `mlkem768x25519` hybrid recipient. QLE should
  study its format and any issues reported against it before the spec is frozen.

## Sources

- AEGIS: [RFC 10032](https://www.rfc-editor.org/rfc/rfc10032.html)
- AEGIS key commitment: [Key Committing Attacks against AES-based AEAD Schemes (ToSC 2024)](https://tosc.iacr.org/index.php/ToSC/article/view/11404), [ePrint 2023/1495](https://eprint.iacr.org/2023/1495)
- X-Wing: [draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- KyberSlash: [TCHES paper](https://tches.iacr.org/index.php/TCHES/article/view/12046), [ePrint 2024/1049](https://eprint.iacr.org/2024/1049), [follow-up power analysis, ePrint 2024/2051](https://eprint.iacr.org/2024/2051.pdf)
- ML-KEM decapsulation timing: [NIST PQC forum thread](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/ldX0ThYJuBo/m/ovODsdY7AwAJ)
- ML-KEM in Rust: [Verifying Libcrux's ML-KEM](https://cryspen.com/post/ml-kem-verification/), [Symbolic Software report, 2026](https://symbolic.software/blog/2026-02-12-ce-labs-response/), [NIST PQC forum review of Rust PQC](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/94RfGMmFqt0)
- age post-quantum recipients: [filippo.io/age v1.3.0](https://pkg.go.dev/filippo.io/age@v1.3.0)
