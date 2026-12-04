# Implementing QLE in your own system

> **QLE is a draft: experimental, unaudited, and its format may still change.** This
> guide is for people who want to test the specification by implementing it. It is not
> a recommendation to protect real data with QLE yet.

QLE needs only standard building blocks, so you can implement it in any language
with a modern cryptographic library. The Python reference is about 500 lines; the Rust
library in `rust/src/lib.rs` shows a streaming implementation.

## What your library must provide

| Building block | Notes |
|---|---|
| ML-KEM-1024 (FIPS 203) | Key generation **from a 64-byte seed**, encapsulate, decapsulate |
| ECDH on P-384 | Private key from a scalar; uncompressed point import with on-curve validation |
| AES-256-GCM | 12-byte nonce, 16-byte tag, associated data |
| HKDF-SHA-384, HMAC-SHA-384, SHA-384 | Separate Extract and Expand calls are needed |
| PBKDF2-HMAC-SHA-512 | Only for password mode |
| ML-DSA-87 (FIPS 204) | Only for signatures. Key generation **from a 32-byte seed**; sign and verify with a context string |
| A secure random generator | From the operating system |

The two implementations here use OpenSSL 3.5 or later (through Python's `cryptography`
package) and the RustCrypto crates. AWS-LC is used here only for AES-256-GCM.

QLE is not a FIPS-approved scheme, and building it on a FIPS-validated module does not
make it one; see "Standards status" in the specification.

## Steps

1. **Keys** — [SPEC section 3](SPEC.md#3-keys). Derive the key pair from the 32-byte
   seed. Check: your public keys match `keys` in `vectors/manifest.json`, and you accept
   or reject every entry in `public_keys` and `key_texts` as marked.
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
   signature has not been verified MUST NOT be accepted. Check: your signing public
   keys match `signing_keys`, every `sig-ok-*` vector reports the listed signer, and
   every `sig-bad-*` vector fails. If your library has no ML-DSA-87, reject every file
   with the signed flag.

## Checklist for a conforming implementation

- [ ] One generic error for every decryption failure; no "wrong password" versus "corrupt file".
- [ ] Constant-time comparison for the header MAC.
- [ ] `iterations` range checked **before** running PBKDF2.
- [ ] Ephemeral P-384 points validated: 97 bytes, leading `0x04`, on the curve.
- [ ] Unknown flag bits and modes rejected.
- [ ] No plaintext released from a chunk whose tag has not verified.
- [ ] Trailing bytes after the final chunk rejected.
- [ ] Fresh file key, ephemeral key, encapsulation and salt for every file; never caller-supplied.
- [ ] Secrets wiped from memory where the language allows.
- [ ] Passwords and pre-shared keys checked: 1 to 128 bytes with no zero byte; exactly 32 bytes.
- [ ] Exactly one credential (secret key or password) is accepted per call.
- [ ] A plaintext of exactly 65536 × k bytes gives k chunks; no empty chunk is added.
- [ ] One signature block per file key: a retry starts from a new file key.
- [ ] Key text decoding is strict: canonical unpadded base64url only.
- [ ] An invalid stanza is skipped, not fatal.
- [ ] Output files are created privately and never overwrite an existing file.
- [ ] A signed file is never accepted without verifying its signature block.
- [ ] With an expected sender: unsigned files and files signed by any other key fail.
- [ ] Without an expected sender: the caller is told who signed, or that nobody did.
- [ ] Signing uses the hedged (randomised) mode with the context string `QLE1`.
- [ ] An all-zero pre-shared key is refused when writing and when reading.
- [ ] Around key text, only space, tab, line feed and carriage return are removed.
- [ ] All 97 vector checks pass in your CI, and your library passes `vectors/nist-acvp.json`.

## API shape we recommend

```
encrypt(plaintext, recipients = [public_key, ...], psk = optional)   -> bytes
encrypt(plaintext, password = ..., psk = optional)                   -> bytes
encrypt(..., signer = secret_key)                                    -> signed bytes
decrypt(bytes, secret_key | password, psk = optional)                -> plaintext or one error
decrypt(..., expected_sender = signing_public_key)                   -> plaintext and signer, or one error
```

Do not expose nonces, chunk sizes, iteration counts below the minimum, or algorithm
choices to callers.
