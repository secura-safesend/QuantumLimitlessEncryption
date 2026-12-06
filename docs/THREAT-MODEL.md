# QLE threat model

This document says what QLE is meant to protect, against whom, and what it leaves to
you. It covers both format versions: version 2 ([`SPEC.md`](SPEC.md)), which the `qle`
tool writes by default, and version 1 ([`SPEC-V1.md`](SPEC-V1.md)), which it still reads
and writes on request. Where they differ, the tables say so. Rule numbers such as R-20,
and entry numbers such as 2.11, refer to [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md).

## What QLE protects

A QLE file is expected to travel over, or rest on, something you do not trust: a cloud
drive, an email, a USB stick, a network.

| Goal | Meaning |
|---|---|
| Confidentiality | Without a recipient's secret key (or the password), the file reveals nothing about its content except its length. |
| Integrity | Any change to the file by someone who cannot decrypt it, including truncation, reordering or appended data, makes decryption fail. |
| Harvest-now, decrypt-later resistance | A file recorded today stays confidential against a future quantum computer, as long as ML-KEM-1024 holds (version 1), or as long as **either** ML-KEM-1024 **or** FrodoKEM-1344 holds (version 2). FrodoKEM rests on unstructured lattices, which the November 2026 quantum result on structured lattices does not reach (2.11, R-46). |
| Hedged key exchange | Confidentiality holds if **any one** of the key exchanges is unbroken: ML-KEM-1024 or P-384 ECDH in version 1; ML-KEM-1024, FrodoKEM-1344 or P-384 ECDH in version 2. This rests on properties of HKDF-SHA-384 (assumption 3) and on an argument that has not been proven ([`COMBINER.md`](COMBINER.md)). |
| Key commitment | A file cannot be crafted to decrypt to different contents under different keys (R-20). |
| Sender authentication (signed files) | If the sender signs and the reader names the sender's signing key, the content was signed by that key, for this exact file. Another recipient of the file cannot alter it or pass it on as if it were addressed to someone else (R-41, R-42). In version 2, a forgery needs both ML-DSA-87 and ECDSA P-384 broken (R-47). |
| No silent downgrade | Nothing is negotiated, and a file's version is its first four bytes (R-22). A reader that names a version 2 signing key rejects every version 1 file, so a forged version 1 signature cannot stand in for a version 2 one; each version's keys are derived from the seed separately. |
| Sender privacy (signed files) | Only those who can decrypt a signed file learn who signed it (R-44). |

## The attacker we design for

The attacker can:

- read, copy, store, modify, replace, truncate and replay any QLE file;
- know the full specification and source code;
- know recipients' public keys, and create their own keys and files;
- submit crafted files to a decrypting system and observe whether it succeeds;
- in the future, run a large quantum computer against recorded files;
- try passwords offline at high speed against a password-protected file.

## What QLE does not protect against

| Not covered | Why, and what to do |
|---|---|
| A compromised device | Malware on the machine that encrypts or decrypts sees the plaintext and the keys. No file format can prevent this. |
| A stolen secret key | It decrypts every file ever sent to it; QLE has no forward secrecy (R-33). Protect key files and rotate keys. |
| Unsigned files | Anyone with your public key can encrypt a file to you. An unsigned file proves nothing about who sent it (R-32). |
| Changes by another recipient | Everyone who can decrypt a file can also build a different one that opens with the same keys: other content, fewer or more recipients, or with a signature removed. If you need to know who wrote what you received, the file must be signed **and** you must name the sender when decrypting. |
| Replay | A genuine file, signed or not, can be delivered to you again later. Nothing in the format carries a date. |
| Signed by whom? | A signature proves which key signed, not which person. If you do not tell the reader which sender to expect, any key will do, including an attacker's (R-45). Get signing keys through a channel you trust. |
| Deniability | A signature is lasting proof. A recipient can show others that the signer signed the content. |
| A break of ML-DSA-87 | Version 1 signatures use one algorithm: if it is broken, they can be forged. A version 2 signature also needs ECDSA P-384 broken, which a large quantum computer would do, so against a quantum attacker it is as strong as ML-DSA-87 alone. File contents stay confidential either way. |
| Weak passwords | PBKDF2 (version 1) and Argon2id (version 2) only slow guessing. A guessable password will be guessed (R-25, R-27). The `qle` tool and the website refuse new passwords estimated to fall to fewer than 10^12 guesses, and `qle passphrase` makes strong ones. Prefer keys or long random passphrases. |
| Metadata | File length, recipient count, whether the file is signed, and the fact that QLE is in use are visible (R-34). File names and timestamps are outside the format. |
| Traffic analysis | When and between whom files move is not hidden. |
| Physical side channels | Power, electromagnetic and fault attacks on the decrypting device are out of scope (R-07). |
| Timing side channels | QLE relies on its own code and its libraries being constant-time. A Valgrind-based harness checks the Rust library's key generation, encryption, decryption and signing in both versions, and each primitive, for secret-dependent branches and memory addresses, as a CI gate, but only on x86-64 with one compiler; it does not run the password-strength check, and it does not measure instruction timing (R-03, R-05; [`rust/ct/README.md`](../rust/ct/README.md)). After the first half of its first pass, Argon2id reads memory at password-dependent addresses by design (6a.2). |
| Denial of service | An attacker who can modify a file can always make it undecryptable. |
| Code delivered by a web page | A website can change the code it serves on any visit. The browser demo is for exploration only (R-36). |
| Flaws not yet found | QLE is unaudited; the scope for an external audit is prepared in [`AUDIT-SCOPE.md`](AUDIT-SCOPE.md). See section 10 of the known-issues register for how damage is limited. |

## Assumptions

QLE's guarantees hold only if all of these are true:

1. The operating system's random generator is sound (R-11).
2. At least one of the file's key exchanges is secure (ML-KEM-1024 or P-384 ECDH; in
   version 2 also FrodoKEM-1344), **or** a pre-shared key is used, was generated
   randomly and stays secret (R-01, R-38).
3. AES-256-GCM, HMAC-SHA-384, HKDF-SHA-384 and SHA-384 are secure. For the key
   combiner this means specific properties: HKDF-SHA-384 behaves like a random oracle
   (needed if only P-384 holds) and is a split-key pseudorandom function (if only a
   lattice KEM holds), and HMAC-SHA-384 is a pseudorandom function (for the pre-shared
   key) ([`COMBINER.md`](COMBINER.md)). For signatures, ML-DSA-87 is secure, or in
   version 2 either ML-DSA-87 or ECDSA P-384 is.
4. The implementation and its libraries are correct and constant-time.
5. The recipient's public key really belongs to the intended recipient. QLE has no
   public-key infrastructure; you must obtain keys through a channel you trust, for
   example by comparing fingerprints in person or by phone (`qle fingerprint` prints a
   received key's, `qle pub` and `qle sigpub` the owner's). The same holds for a
   sender's signing public key.
6. The devices that encrypt and decrypt are not compromised.

## Streaming caveat

The Rust library's `decrypt` returns the plaintext only once the whole file, and its
signature if any, has been verified: it is all-or-nothing. `decrypt_streaming`, for
files too large to hold in memory, writes plaintext in batches, each only after that
batch has been verified. If a later part of the file has been tampered with, it fails
**after** earlier plaintext has been written. A signature is checked last of all, so
this matters for signed files too: nothing it wrote should be trusted until it has
returned success. The `qle` command-line tool uses it safely: on Linux it writes to an
unnamed file that gets its name only when complete, so nothing is left even if the
process is killed; elsewhere it writes to a private temporary file that it removes on
failure or interruption (R-30).
