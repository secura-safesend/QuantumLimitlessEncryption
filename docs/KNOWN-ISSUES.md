# QLE known-issues register

This register lists every weakness we know of in each building block of QLE, and the
rule in the QLE design that is meant to prevent it. Each rule has an ID (`R-nn`).

**A rule is a requirement, not a claim that it is enforced.** Section 9 lists, rule by
rule, what enforces it today. Several rules are not yet enforced by any test or tool,
and that section says so. There is no rule R-21 and no item 3.3: both belonged to
parts of earlier drafts that were removed (section 7).

**Honest limit:** nobody can prove the absence of *unknown* flaws. Section 10 lists what
limits the damage if one is found.

Status key: **Design** = prevented by the format itself: a reader following the
specification rejects the bad case. **Impl** = depends on every writer or implementation
doing the right thing; a reader cannot always tell when one did not. **Accepted** = a
documented limit we do not fix in v1.

Last reviewed: 2026-12-04.

---

## 1. ECDH P-384 (classical key exchange, NIST SP 800-56A)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 1.1 | Broken by a large quantum computer (Shor's algorithm). Recorded data can be decrypted later. | R-01: P-384 is never used alone; always inside the hybrid with ML-KEM-1024. | Design |
| 1.2 | Invalid-curve attacks: a public key that is not on the curve leaks the private key over repeated use. | R-02: every received public key is fully validated (on curve, in range, not the identity) before use. | Impl |
| 1.3 | Several encodings of one point (compressed, uncompressed, hybrid) allow malleability and parser bugs. | R-02a: exactly one encoding is accepted (uncompressed, 97 bytes); the exact bytes are bound into the combined secret. | Design |
| 1.4 | Variable-time scalar multiplication or incomplete addition formulas leak the private key through timing. | R-03: only constant-time implementations with complete formulas are allowed; see [`DEPENDENCIES.md`](DEPENDENCIES.md). | Impl |
| 1.5 | Roughly 192-bit classical security, not 256-bit. | R-04: QLE documents its level as "about 192-bit classical, NIST category 5 post-quantum". Marketing must not say more. | Accepted |
| 1.6 | Some cryptographers distrust the origin of the NIST curve constants. No weakness has been shown. | R-01: the hybrid means a P-384 failure alone does not break QLE. | Accepted |

## 2. ML-KEM-1024 (post-quantum key exchange, FIPS 203)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 2.1 | Young algorithm. Lattice cryptanalysis is still improving; a mathematical break is possible. | R-01: hybrid. QLE stays secure if either P-384 or ML-KEM holds. An optional pre-shared key (R-38) covers the case where both fail. | Design |
| 2.2 | KyberSlash 1 and 2: secret-dependent division timing recovered private keys in minutes to hours from many implementations, including the reference code. | R-03, plus R-05: the chosen library must post-date the KyberSlash fixes and be checked with a constant-time analysis tool. | Impl |
| 2.3 | Further timing leaks found in *patched* implementations (compiler-introduced branches, plaintext-checking oracles in decapsulation). | R-05, and R-06: decryption returns one single generic error for every failure. Timing is not equalised: for example a wrong mode fails at once and a wrong password only after key stretching. | Impl |
| 2.4 | Power and fault attacks on embedded devices (for example key recovery on Cortex-M4). | R-07: physical side channels are out of scope for v1; see [`THREAT-MODEL.md`](THREAT-MODEL.md). | Accepted |
| 2.5 | Missing input validation: FIPS 203 requires a modulus check on encapsulation keys and length checks on ciphertexts. Skipping them has caused real bugs. | R-08: all FIPS 203 input checks are mandatory. | Impl |
| 2.6 | Decapsulation failure is silent by design (implicit rejection returns a pseudo-random key). | R-09: the header MAC (R-20) detects a wrong key; nothing is decrypted before it verifies. | Design |
| 2.7 | Private-key format confusion (64-byte seed versus expanded key) has caused interoperability and validation bugs. | R-10: QLE stores only the seed; expanded keys are never serialised. | Design |
| 2.8 | Bad randomness at encapsulation exposes the shared secret. | R-11: randomness comes only from the operating system generator (or the validated module's generator); failure aborts. | Impl |
| 2.9 | Bugs have been reported even in formally verified libraries and their specifications. "Verified" is not "bug-free". | R-12: two implementations built on unrelated cryptographic libraries must agree on all vectors. Both were written by this project, so they can share a misreading of the specification. | Impl |
| 2.10 | Large sizes: public key 1568 bytes, ciphertext 1568 bytes per recipient. | Documented; acceptable for files, heavy for very short messages. | Accepted |

## 3. The hybrid combiner (ML-KEM-1024 + P-384)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 3.1 | Naive combiners (hash only the two secrets) are not secure in general. | R-13: the combiner hashes both shared secrets and binds both ciphertexts and the full recipient public key (SPEC 5.1). | Design |
| 3.2 | The IETF hybrid-KEM combiners are still Internet-Drafts, and use SHA-3, where the CNSA 2.0 list names SHA-384 and SHA-512. QLE therefore uses its own SP 800-56C-style HKDF-SHA-384 combiner. (QLE is not strictly within that list either: it offers no classical key exchange and no password hash, so P-384 and PBKDF2 come from the wider NIST set.) | R-14: this combiner is simple and follows a NIST pattern, but it is QLE-specific and has no published proof. It is a priority item for external review. | Accepted |
| 3.4 | The NSA does not require hybrids and has said it wants standalone ML-KEM-1024; its concern is complexity, not security. The German and French agencies (BSI, ANSSI) recommend hybrids. | R-01 stands: QLE is hybrid. See section 11 for the decision. | Accepted |

## 4. AES-256-GCM (bulk cipher, FIPS 197 and NIST SP 800-38D)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 4.1 | Nonce reuse under one key is catastrophic: it reveals plaintext differences and the authentication key, allowing unlimited forgeries. | R-15: every file has a fresh random 256-bit file key; the nonce is a chunk counter, never random and never caller-supplied. | Design |
| 4.2 | Not key-committing: one ciphertext can be valid under several keys ("invisible salamanders", partitioning-oracle password attacks). | R-20: header MAC (HMAC-SHA-384) commits to the file key before any chunk is opened. The 48-byte key wrap itself is not committing, so a crafted file can pass the unwrap step under a few candidate keys; all but one then fail the MAC. | Design |
| 4.3 | One message is limited to about 64 GiB. | R-16: fixed 64 KiB chunks, far below the limit. | Design |
| 4.3a | The file key is wrapped with an all-zero nonce. | Safe only because each wrap key is used once (fresh ephemeral key, encapsulation or salt per file). R-15a: these values are never caller-supplied. | Impl |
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
| 6.1 | Not memory-hard: attackers with GPUs or custom chips guess passwords far faster than with Argon2id. This is the main cost of staying inside the federal algorithm list. | R-25: a high mandatory minimum iteration count fixed in the spec; the `qle` tool refuses new passwords shorter than 12 characters. Keys are recommended over passwords. | Accepted |
| 6.2 | A crafted file can demand a huge iteration count and stall the reader. | R-26: readers enforce an upper bound before running the KDF. | Impl |
| 6.3 | No algorithm can save a weak password. | R-27: documented. | Accepted |
| 6.4 | Passwords longer than the hash block are pre-hashed, creating trivially equivalent passwords. | R-27a: QLE limits password length to the block size (128 bytes) and forbids zero bytes, because HMAC zero-pads short keys and a trailing zero byte would otherwise give an equivalent password. | Design |
| 6.5 | Asking for more output than one hash length multiplies the defender's cost but not the attacker's. | R-27b: QLE derives at most 64 bytes, then expands with HKDF. | Design |
| 6.6 | Partitioning-oracle attacks on password-based encryption. | R-20. | Design |
| 6.7 | Salt reuse lets one guessing effort attack many files. | R-28: fresh random 16-byte salt per file. | Impl |

## 7. Removed from the design

X25519, X-Wing, ChaCha20-Poly1305, AEGIS-256 and Argon2id were in earlier drafts. They
were removed so that QLE has a single suite built only from NIST-approved algorithms.
Their issue lists are in the git history of this file.

## 8. The QLE construction itself (streaming format and usage)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 8.1 | Truncation: an attacker cuts the file at a chunk boundary. | R-29: the last chunk carries a "final" flag inside its nonce; a stream without it is an error. | Design |
| 8.2 | Reordering, duplicating or dropping chunks. | R-29: the chunk counter is in the nonce. | Design |
| 8.3 | Splicing chunks between two files. | R-15: different file keys. | Design |
| 8.4 | Header tampering (mode, flags, parameters, recipients) by someone who cannot decrypt the file. | R-20: the header MAC covers every header byte. | Design |
| 8.4a | A recipient, or anyone with the password, holds the file key and can build a different valid header and payload: change the content, drop recipients, add one, or remove a signature. | Cannot be prevented by any format: it equals writing a new file. Readers who need to know the author must name the sender of a signed file (R-45). Vector `ok-insider-removed-signature` shows the accepted case. | Accepted |
| 8.5 | A malicious sender gives different recipients different content. | R-20: one file key, committed by the header MAC. | Design |
| 8.6 | Streaming readers act on early chunks before the whole file is verified. | R-30: documented in the spec and threat model. The `qle` tool writes to a temporary file and discards it on failure; library callers must do the same. | Accepted |
| 8.7 | Parser bugs: integer overflow, unbounded allocation, malformed lengths. | R-31: fixed-size fields wherever possible, strict limits on the rest, memory-safe languages, and fuzzing. | Impl |
| 8.8 | No sender authentication: anyone can encrypt to a recipient. | R-32: a sender can sign a file with ML-DSA-87 (section 8a). An unsigned file still proves nothing about its origin, and the tool says so on every decryption. | Design |
| 8.9 | No forward secrecy: a stolen private key decrypts all past files. | R-33: inherent to file encryption; documented in the threat model. | Accepted |
| 8.10 | File size and recipient count are visible. | R-34: documented. Version 1 has no padding; pad the content yourself if its size is sensitive. | Accepted |
| 8.11 | Keys linger in memory, swap or crash dumps. | R-35: the Rust library wipes the secrets it holds directly and enables wiping in its ML-KEM and AES-GCM libraries. Some intermediate values inside dependencies (for example the HKDF state) are not wiped. Not possible in Python or browsers. | Impl |
| 8.12 | Browser-delivered code can be altered by the server on any page load. | R-36: the website demo is labelled "not for real secrets". The command-line tool, built from source, is the way to test QLE; nothing here is recommended for real data yet. | Accepted |
| 8.13 | Downgrade to a weaker algorithm through negotiation. | R-22: there is exactly one algorithm set and nothing is negotiated; the format version is the magic value. | Design |
| 8.13a | A future break of every public-key algorithm in QLE. | R-38: optional pre-shared key mixed into key derivation; the file stays secure while that key is secret. The key must be 32 random bytes; an all-zero key would equal no key and is refused. It protects the content, not a password: a guessed password can still be confirmed without it. | Design |
| 8.14 | Supply-chain compromise of a dependency. | R-37: pinned versions with lock files, an automated advisory check, and a table of each direct dependency ([`DEPENDENCIES.md`](DEPENDENCIES.md)). | Impl |

## 8a. Sender signatures (ML-DSA-87, FIPS 204)

| # | Known issue | QLE rule | Status |
|---|---|---|---|
| 8a.1 | Deterministic lattice signatures are easier to attack with faults and power analysis, because the same message always gives the same internal values. | R-39: only the hedged mode of FIPS 204 is used, with fresh randomness from the operating system for every signature. A reader cannot tell which mode a writer used. | Impl |
| 8a.2 | A signature made for one purpose is replayed in another protocol that uses the same key. | R-40: the FIPS 204 context string is `QLE1` and the signed message starts with the label `QLE1 signed file`. The pre-hash variant (HashML-DSA) is not used. | Design |
| 8a.3 | Sign-then-encrypt "surreptitious forwarding": a recipient decrypts a signed message and re-encrypts it to someone else, who believes the sender wrote to them. | R-41: the signature covers the header MAC, which is unique to one file and its file key. A re-encrypted file has a new header, and the signature does not verify. | Design |
| 8a.4 | A recipient knows every symmetric key in the file, so authenticated encryption alone does not stop them from changing the content and passing it on to the other recipients. | R-42: the signature covers a hash of the plaintext (a SHA-384 hash of the SHA-384 hash of each chunk), not just the keys. | Design |
| 8a.5 | Signature stripping: the attacker removes the signature so the file looks like an ordinary unsigned one. | R-43: the "signed" flag is covered by the header MAC, and a signed file without exactly one valid block is rejected. This stops anyone who cannot decrypt the file. A recipient can still rebuild the file as unsigned (8.4a); only naming the sender (R-45) stops that. | Design, against outsiders only |
| 8a.5a | Replay: a genuine signed file is delivered again later. | Not addressed: a signature carries no date or counter. Put a date or sequence number in the content if it matters. | Accepted |
| 8a.6 | A signature in the clear tells every observer who sent the file, and lets them test guesses about its content. | R-44: the signer's public key and the signature are encrypted under a key only readers of the file can derive. Outsiders see that a file is signed, and nothing else. | Design |
| 8a.7 | A reader accepts "validly signed by someone" as if it meant "signed by the person I expect". An attacker replaces the file with one signed by their own key, or with an unsigned one. | R-45: the reader can name the expected sender; then an unsigned file, or one signed by any other key, fails. Without it, the tool prints the signer's fingerprint and a warning. Which key belongs to whom is outside the format. | Accepted |
| 8a.8 | Only one signature algorithm: there is no classical signature alongside ML-DSA-87, unlike the hybrid key exchange. | Accepted to keep the format small. A break of ML-DSA-87 allows forged signatures; it does not expose any file's content. CNSA 2.0 also specifies ML-DSA-87 alone. | Accepted |
| 8a.9 | Signatures are transferable proof: a recipient can show a third party that the signer signed the content. There is no deniability. | Documented in the specification. | Accepted |
| 8a.10 | The signing key and the decryption key come from the same 32-byte seed, so one stolen file loses both. | Accepted: each is derived under its own HKDF label, so neither reveals the other, and one file is easier to protect than two. | Accepted |
| 8a.11 | A streaming reader has released the plaintext before it reaches the signature at the end of the file. | R-30 applies unchanged: the `qle` tool writes to a private temporary file and discards it if the signature fails. | Accepted |
| 8a.12 | Implementation bugs and timing leaks in ML-DSA libraries (rejection sampling, hint decoding). The Rust library used here is young and marks itself as unaudited. | Two implementations on unrelated libraries (OpenSSL and RustCrypto) must agree on every signed vector, including 17 that must be rejected; pinned versions; advisory scan in CI. Constant-time behaviour is **not** verified (R-03). | Impl |

## 9. What enforces each rule today

"Vectors" means the files in `vectors/`, checked by both implementations. "Rust tests"
means `rust/tests/`. **NOT YET** means nothing automated enforces the rule.

| Rule | Enforced today by |
|---|---|
| R-01, R-13, R-22 | The format itself; vectors |
| R-02, R-02a | Vectors `bad-ephemeral-key`, `bad-point-not-uncompressed` (a fully consistent file that only this rule rejects); the `public_keys` list in the manifest (wrong length, wrong prefix, off-curve, all-zero point). Relies on the P-384 library's validation |
| R-03, R-05 | **NOT YET.** No constant-time analysis is run. The header MAC comparison uses a constant-time function. `cargo audit` did flag a published timing advisory in an older big-integer library (RUSTSEC-2026-0387); the dependency was upgraded past it |
| R-06 | One error value in both implementations; every `bad-*` vector must return it. Timing equality is **NOT YET** measured |
| R-08 | The `public_keys` list in the manifest (ML-KEM key with a coefficient not below q, wrong lengths); vector `bad-kem-ciphertext`. Relies on the ML-KEM library's checks |
| R-09, R-20 | Vectors `bad-header-mac`, `bad-wrapped-key`, `bad-unknown-flag`; Rust test `every_single_bit_flip_is_rejected` |
| R-32, R-45 | Vectors `sig-ok-*`, `sig-bad-wrong-sender`, `sig-bad-unsigned-expected`; interop and end-to-end tests of `--sign` and `--from` |
| R-39 | Code review only: the Rust library draws 32 random bytes per signature; the Python reference uses its library's default hedged mode |
| R-40 | Vectors `sig-bad-context`, `sig-bad-label`, `sig-bad-flat-hash` (correctly encrypted blocks whose signature was made the wrong way) |
| R-41 | Vector `sig-bad-forwarded`; Rust test `signed_file_tampering_is_rejected` (a block moved between two files from the same signer to the same reader) |
| R-42 | Vectors `sig-bad-content-swapped`, `sig-bad-chunks-reordered` (content re-encrypted by a recipient under the file's own keys) |
| R-43 | Outsider cases only. The insider case is vectors `ok-insider-removed-signature` (accepted, as expected) and `bad-insider-removed-signature` (refused when the sender is named). Vectors `sig-bad-flag-cleared`, `sig-bad-flag-cleared-block-removed`, `sig-bad-block-missing`, `sig-bad-flag-set-no-block`, `sig-bad-block-truncated`, `sig-bad-trailing-byte` |
| R-44 | End-to-end test: the signer's public key does not appear in a signed file. That the encrypted block leaks nothing else is by design, not by test |
| R-04, R-07, R-14, R-27, R-33, R-34, R-36 | Documentation only. These rules state a limit or a scope; there is nothing for a test to enforce |
| R-10 | Key format (seed only); key-derivation checks in the vector manifest |
| R-11, R-15, R-15a | Code review only. The API takes no nonce, key or salt from callers |
| R-12 | 97 vector checks (69 files, 5 key derivations, 23 key-parsing cases) run by Python and Rust; 57 interop checks. NIST's own ML-KEM-1024 and ML-DSA-87 vectors (`vectors/nist-acvp.json`): 75 checks against the Python side's library and 110 against the Rust side's. The Python library cannot run NIST's encapsulation and decapsulation groups, so those are Rust-only |
| R-16, R-17, R-18 | Constants in the spec and code. The chunk-count limit is tested at the batch level (Rust unit test `chunk_count_limit`); a whole file that large would be 256 TiB |
| R-19, R-19a | Rust decrypts a batch fully before releasing it. The pure-Rust AES is a constant-time bitsliced implementation when hardware AES is unavailable; this is the library's property and is **NOT YET** verified here |
| R-23, R-24 | Fixed labels in the spec; vectors |
| R-25, R-26 | Vectors `bad-password-iterations-low`, `bad-password-iterations-high`; `qle` tool minimum password length (interop test) |
| R-27a, R-27b, R-28 | Vector `bad-password-trailing-zero`; Rust test `rejects_bad_inputs` (length, zero byte) |
| R-29 | Vectors `bad-truncated-*`, `bad-chunks-swapped`, `bad-chunk-duplicated`, `bad-trailing-data`, `bad-empty-final-chunk`, `bad-missing-final-flag`; Rust truncation and batch-boundary tests |
| R-30 | `qle` tool: private temporary file, removed on failure, on a panic and on SIGINT, SIGTERM or SIGHUP, and never moved over an existing file; interop test checks no partial output is left and nothing is overwritten. If the process is killed outright (SIGKILL, SIGQUIT, power loss) a file named `.qle-tmp-…` holding partial output can remain: **NOT YET** prevented |
| R-31 | Rust test `garbage_never_panics_or_decrypts` (3,000 pseudo-random inputs). Three coverage-guided fuzz targets in `rust/fuzz` (arbitrary files, key parsers, tampering with valid files); they have had runs of a few minutes each with no finding, which for the two slow targets is only a few thousand inputs (see `VERIFY.md`). They do **NOT YET** run continuously or in CI |
| R-35 | `zeroize` on secrets in Rust. Not verified by tooling; not possible in Python or browsers |
| R-37 | Lock files; `cargo audit` in CI. Audit status of dependencies is unconfirmed (see `DEPENDENCIES.md`) |
| R-38 | Vectors `ok-*-psk`, `bad-psk-*` (a missing key, a wrong key one bit away from the right one, a zero-padded key and an all-zero key) |

## 10. Unknown issues: what limits the damage

We cannot list what nobody has found. These measures bound the harm:

1. **Hybrid key exchange.** Two unrelated mathematical problems must both fail.
2. **No home-made primitives.** Every algorithm has years of public analysis. The way
   they are combined is QLE's own and has not had that analysis.
3. **One suite per version.** There is no negotiation and no choice to get wrong. A
   broken algorithm is retired by a new format version.
4. **Conservative limits.** Data and usage limits sit far below the best known attacks.
5. **Two implementations**, on unrelated cryptographic libraries, that must agree on
   every test vector, positive and negative.
6. **Public specification and a private reporting channel** (`SECURITY.md`).
7. **This register is reviewed on every release** and whenever a new attack is published.

Not yet in place, and needed before any "stable" label: an external audit, sustained
fuzzing (the targets exist but have only had short runs), constant-time verification,
and a formal analysis of the combiner.

## 11. Open items and decisions

- **Combiner (3.2).** QLE v1 uses its own HKDF-SHA-384 combiner to stay inside the
  CNSA 2.0 hash list. The alternative is to adopt an IETF combiner (SHA-3 based) once
  one is published as an RFC.
- **Hybrid versus standalone ML-KEM-1024 (3.4).** Current choice: hybrid.
- **FIPS route.** QLE is not FIPS compliant. Its fixed-nonce key wrap, counter nonces
  and seed-derived keys are QLE's own constructions and would need review against
  FIPS 140-3 rules before any compliance claim. Using a validated module for the
  primitives would not by itself make QLE compliant.
- **Prior art.** age (v1.3.0 and later) ships an `mlkem768x25519` hybrid recipient and a
  chunked payload design that QLE's resembles. A detailed comparison of the two
  formats has not been done.
- Bugs were reported in 2026 against a formally verified ML-KEM library and its
  specification, by a competing research group; not independently confirmed here.

## Sources

- Hybrid combiners: [draft-irtf-cfrg-hybrid-kems](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-hybrid-kems/), [concrete hybrid KEMs draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-00), [TLS ECDHE-MLKEM draft](https://www.ietf.org/archive/id/draft-ietf-tls-ecdhe-mlkem-04.html)
- NSA position: [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF), [IETF LAMPS thread quoting NSA on standalone algorithms](https://mailarchive.ietf.org/arch/msg/spasm/WJMl6inph8t8m898kcBzhpWZC0o/)
- KyberSlash: [TCHES paper](https://tches.iacr.org/index.php/TCHES/article/view/12046), [ePrint 2024/1049](https://eprint.iacr.org/2024/1049), [follow-up power analysis, ePrint 2024/2051](https://eprint.iacr.org/2024/2051.pdf)
- ML-KEM decapsulation timing: [NIST PQC forum thread](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/ldX0ThYJuBo/m/ovODsdY7AwAJ)
- ML-KEM in Rust: [Verifying Libcrux's ML-KEM](https://cryspen.com/post/ml-kem-verification/), [Symbolic Software report, 2026](https://symbolic.software/blog/2026-02-12-ce-labs-response/), [NIST PQC forum review of Rust PQC](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/94RfGMmFqt0)
- age post-quantum recipients: [filippo.io/age v1.3.0](https://pkg.go.dev/filippo.io/age@v1.3.0)
