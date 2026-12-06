# Implementing QLE in your own system

> **QLE is a draft: experimental, unaudited, and its format may still change.** This
> guide is for people who want to test the specification by implementing it. It is not
> a recommendation to protect real data with QLE yet.

QLE needs only standard building blocks, so you can implement it in any language
with a modern cryptographic library. The Python reference (`reference/python/qle.py`,
about 900 lines for both versions) is written to be read; the Rust library in
`rust/src/` shows a streaming implementation.

Implement **version 2** ([`SPEC.md`](SPEC.md)), the current format. Version 1
([`SPEC-V1.md`](SPEC-V1.md)) is frozen: implement it only if you must read files that
already exist. The two share their payload format, their secret key and the shape of
every step, so a reader of both is little more work than a reader of one. A file's
first four bytes, `QLE1` or `QLE2`, say which it is; nothing is negotiated.

## What your library must provide

| Building block | Version | Notes |
|---|---|---|
| ML-KEM-1024 (FIPS 203) | both | Key generation **from a 64-byte seed** (`d` and `z`), encapsulate, decapsulate |
| FrodoKEM-1344-SHAKE | 2 | The standard (salted) variant, not eFrodoKEM. Key generation **from its 112 bytes of randomness** (`s`, `seedSE`, `z`), encapsulate, decapsulate. Few libraries offer it; check yours against `vectors/frodokem-kat.json` |
| ECDH on P-384 | both | Private key from a scalar; uncompressed point import with full validation |
| AES-256-GCM | both | 12-byte nonce, 16-byte tag, associated data |
| HKDF-SHA-384, HMAC-SHA-384, SHA-384 | both | Separate Extract and Expand calls are needed |
| Argon2id (RFC 9106) | 2 | Only for password mode: version 0x13, 4 lanes, up to 2 GiB of memory |
| PBKDF2-HMAC-SHA-512 | 1 | Only for password mode |
| ML-DSA-87 (FIPS 204) | both | Only for signatures. Key generation **from a 32-byte seed**; hedged signing and verification with a context string |
| ECDSA on P-384 with SHA-384 (FIPS 186-5) | 2 | Only for signatures. Signing from a given private scalar; verification that accepts a precomputed digest or hashes exactly once |
| A secure random generator | both | From the operating system |

The two implementations here use OpenSSL 3.5 or later (through Python's `cryptography`
package, with this project's own FrodoKEM in `frodokem.py`) and the RustCrypto crates
with `frodo-kem-rs`. AWS-LC is used here only for AES-256-GCM.

QLE is not a FIPS-approved scheme, and building it on a FIPS-validated module does not
make it one; see "Standards status" in the specification. FrodoKEM in particular is not
approved by NIST.

## Steps

Test vectors are in `vectors/v2/manifest.json` (version 2) and `vectors/manifest.json`
(version 1); section 13 of `SPEC.md` and section 11 of `SPEC-V1.md` describe their fields.

1. **Keys** — [SPEC section 3](SPEC.md#3-keys). Derive the key pairs from the 32-byte
   seed. Check: your public keys match `keys`, your signing public keys match
   `signing_keys`, and you accept or reject every entry in `public_keys`,
   `signing_public_keys` and `key_texts` as marked.
2. **Decrypt first** — [SPEC sections 4 to 6 and 8](SPEC.md#8-decryption). Check: every
   `ok-*` vector decrypts to the listed SHA-256.
3. **Reject bad input.** Check: every `bad-*` vector fails. Each one targets a specific
   mistake; the `note` field in the manifest says which. One of them,
   `bad-insider-removed-signature`, fails only because the manifest names an expected
   sender (`expect_sender`), which you add in step 5.
4. **Encrypt** — [SPEC section 7](SPEC.md#7-encryption). Check: the Python reference
   decrypts your output, and you decrypt its output. `reference/python/interop_test.py`
   shows how this is automated for the Rust tool.
5. **Signatures** — [SPEC section 9](SPEC.md#9-sender-signature-optional). Even a
   reader that never needs to know the sender must do this: a signed file whose
   signature has not been verified MUST NOT be accepted. Check: every `sig-ok-*` vector
   reports the listed signer, and every `sig-bad-*` vector fails; in version 2 they
   include each way of getting ECDSA wrong (`sig-bad-ecdsa-*`). If your library lacks
   either signature algorithm, reject every file with the signed flag.
6. **Primitives.** Check your libraries against `vectors/nist-acvp.json` (ML-KEM-1024
   and ML-DSA-87), `vectors/frodokem-kat.json` (FrodoKEM-1344-SHAKE) and the Project
   Wycheproof sets in `vectors/wycheproof/` (P-384 ECDH and ECDSA, AES-256-GCM, HKDF,
   HMAC, PBKDF2, ML-KEM, ML-DSA). `reference/python/verify_nist.py`,
   `verify_frodokem_kat.py` and `rust/tests/wycheproof.rs` show how.

## Checklist for a conforming implementation

Both versions:

- [ ] One generic error for every decryption failure; no "wrong password" versus "corrupt file".
- [ ] Constant-time comparison for the header MAC and for an expected sender's key.
- [ ] Ephemeral P-384 points validated: 97 bytes, leading `0x04`, coordinates below p, on the curve.
- [ ] Unknown flag bits and modes rejected.
- [ ] No plaintext released from a chunk whose tag has not verified.
- [ ] Trailing bytes after the final chunk rejected.
- [ ] Fresh file key, ephemeral key, encapsulations and salt for every file; never caller-supplied.
- [ ] Secrets wiped from memory where the language allows.
- [ ] Passwords and pre-shared keys checked: 1 to 128 bytes with no zero byte; exactly 32 bytes.
- [ ] Exactly one credential (secret key or password) is accepted per call.
- [ ] A plaintext of exactly 65536 × k bytes gives k chunks; no empty chunk is added.
- [ ] One signature block per file key: a retry starts from a new file key.
- [ ] Key text decoding is strict: canonical unpadded base64url only, and only the prefixes the specification lists (there is no `QLE2SEC_`).
- [ ] Around key text, only space, tab, line feed and carriage return are removed.
- [ ] An invalid stanza is skipped, not fatal.
- [ ] Output files are created privately and never overwrite an existing file.
- [ ] Decryption is all-or-nothing by default; streaming, if offered, is an explicit choice whose output the caller treats as unverified until it succeeds.
- [ ] A signed file is never accepted without verifying its signature block.
- [ ] With an expected sender: unsigned files, files signed by any other key, and files of the other version all fail.
- [ ] Without an expected sender: the caller is told who signed, or that nobody did.
- [ ] An all-zero pre-shared key is refused when writing and when reading.
- [ ] All vector checks of every version you support pass in your CI, and your libraries pass the primitive vectors of step 6.

Version 2:

- [ ] All recipients of a file have version 2 public keys.
- [ ] Argon2id's `memory_mib` (256 to 2048) and `passes` (1 to 4) checked **before** running it.
- [ ] The three shared secrets enter HKDF in the order ECDH, ML-KEM, FrodoKEM, with the transcript in the label.
- [ ] ML-DSA-87 signs hedged with context `QLE2`; ECDSA uses fresh or hedged RFC 6979 nonces and writes only the low form of `s`.
- [ ] ECDSA's digest is `SHA-384(signed)`, hashed once: not hashed again by the signing or verifying function.
- [ ] A reader checks both component signatures and rejects `r` or `s` outside `[1, n - 1]` and a high `s`.
- [ ] The writer verifies each new signature before writing it.

Version 1:

- [ ] `iterations` range checked **before** running PBKDF2.
- [ ] ML-DSA-87 signs hedged with the context string `QLE1`.

## API shape we recommend

```
encrypt(plaintext, recipients = [public_key, ...], psk = optional)   -> bytes
encrypt(plaintext, password = ..., psk = optional)                   -> bytes
encrypt(..., signer = secret_key)                                    -> signed bytes
decrypt(bytes, secret_key | password, psk = optional)                -> plaintext or one error
decrypt(..., expected_sender = signing_public_key)                   -> plaintext and signer, or one error
```

Write version 2 unless the caller asks for version 1, and let the reader accept either
by the file's magic. Do not expose nonces, chunk sizes, Argon2id parameters or
iteration counts below the minimum, or algorithm choices to callers.
