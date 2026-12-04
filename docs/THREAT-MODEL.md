# QLE threat model

This document says what QLE v1 is meant to protect, against whom, and what it leaves
to you. Rule numbers such as R-20 refer to [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md).

## What QLE protects

A QLE file is expected to travel over, or rest on, something you do not trust: a cloud
drive, an email, a USB stick, a network.

| Goal | Meaning |
|---|---|
| Confidentiality | Without a recipient's secret key (or the password), the file reveals nothing about its content except its length. |
| Integrity | Any change to the file, including truncation, reordering or appended data, makes decryption fail. |
| Harvest-now, decrypt-later resistance | A file recorded today stays confidential against a future quantum computer, as long as ML-KEM-1024 holds. |
| Hedged key exchange | Confidentiality holds if **either** ML-KEM-1024 **or** P-384 ECDH is unbroken. |
| Key commitment | A file cannot be crafted to decrypt to different contents under different keys (R-20). |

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
| Forgery by the sender's impersonator | QLE v1 does not authenticate the sender. Anyone with your public key can encrypt a file to you (R-32). Verify the source another way until signatures are added. |
| Weak passwords | PBKDF2 only slows guessing. A guessable password will be guessed (R-25, R-27). Prefer keys or long random passphrases. |
| Metadata | File length, recipient count, and the fact that QLE is in use are visible (R-34). File names and timestamps are outside the format. |
| Traffic analysis | When and between whom files move is not hidden. |
| Physical side channels | Power, electromagnetic and fault attacks on the decrypting device are out of scope (R-07). |
| Timing side channels in dependencies | QLE relies on its cryptographic libraries being constant-time; this is not yet verified by tooling (R-03, R-05). |
| Denial of service | An attacker who can modify a file can always make it undecryptable. |
| Code delivered by a web page | A website can change the code it serves on any visit. The browser demo is for exploration only (R-36). |
| Flaws not yet found | QLE is unaudited. See section 9 of the known-issues register for how damage is limited. |

## Assumptions

QLE's guarantees hold only if all of these are true:

1. The operating system's random generator is sound (R-11).
2. At least one of ML-KEM-1024 and P-384 ECDH is secure, **or** a pre-shared key is used
   and stays secret (R-01, R-38).
3. AES-256-GCM, HMAC-SHA-384, HKDF-SHA-384 and SHA-384 are secure.
4. The implementation and its libraries are correct and constant-time.
5. The recipient's public key really belongs to the intended recipient. QLE has no
   public-key infrastructure; you must obtain keys through a channel you trust.
6. The devices that encrypt and decrypt are not compromised.

## Streaming caveat

The Rust library writes plaintext in batches, each only after it has been verified. If
a later part of the file has been tampered with, decryption fails **after** earlier
plaintext has been written. The `qle` command-line tool hides this by writing to a
temporary file and discarding it on failure. Library users who need all-or-nothing
behaviour must do the same (R-30).
