# QLE version 1 — specification (draft)

**Status: draft. Experimental and unaudited.** The format may still change before it is
declared stable; any change after that point gets a new magic value.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.
Rule numbers such as R-20 refer to [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md).

## 1. Overview

QLE encrypts a byte string (a file or message) either to one or more **recipients**
(public keys) or under a **password**. An optional **pre-shared key** can be mixed in.

1. A random 32-byte **file key** is generated for every file.
2. The file key is **wrapped** once per recipient (or once under the password).
3. A **header MAC** keyed from the file key authenticates the whole header.
4. The payload is encrypted in 64 KiB chunks under a **payload key** derived from the
   file key and the header MAC.

QLE v1 provides confidentiality and integrity. It does **not** authenticate the sender.

### Prior art

The overall shape (a random file key wrapped per recipient, a header MAC, and a payload
of independently authenticated chunks with the chunk index and a final flag in the
nonce) follows [age](https://age-encryption.org/v1) and the STREAM construction of
Hoang, Reyhanitabar, Rogaway and Vizár. QLE differs in its algorithm set, its hybrid
combiner, its optional pre-shared key and its binary header.

### Standards status

Every primitive in section 2 is a NIST standard. The way they are combined here is
QLE's own and is **not** a NIST-approved scheme. In particular the fixed-nonce key wrap
(5.3), the counter nonces (6) and the derivation of key pairs from a seed (3) have not
been assessed against FIPS 140-3 requirements. QLE makes no compliance claim.

## 2. Algorithms and constants

| Purpose | Algorithm | Reference |
|---|---|---|
| Post-quantum KEM | ML-KEM-1024 | FIPS 203 |
| Classical key agreement | ECDH on P-384, shared secret = x-coordinate (48 bytes) | SP 800-56A |
| Encryption | AES-256-GCM, 96-bit nonce, 128-bit tag | FIPS 197, SP 800-38D |
| Key derivation | HKDF-SHA-384 | RFC 5869, SP 800-56C |
| Header MAC | HMAC-SHA-384 | FIPS 198-1 |
| Password stretching | PBKDF2-HMAC-SHA-512 | SP 800-132 |
| Hash | SHA-384 | FIPS 180-4 |

There is exactly one algorithm set. Nothing is negotiated (R-22).

| Constant | Value |
|---|---|
| Magic | ASCII `QLE1` (`51 4C 45 31`) |
| Chunk size | 65536 plaintext bytes |
| Maximum chunks | 2^32 |
| Maximum recipients | 1024 |
| PBKDF2 iterations | minimum 600,000; default 1,000,000; maximum 10,000,000 |
| Password | 1 to 128 bytes, none of them zero (`0x00`) |
| Pre-shared key length | exactly 32 bytes |
| Maximum plaintext | 2^48 bytes (2^32 chunks of 65536 bytes) |

All integers, including the chunk index in section 6, are big-endian. `||` is concatenation. Labels are ASCII without a
terminator. `HKDF(ikm, salt, info, L)` is HKDF-Extract then HKDF-Expand with SHA-384; an
empty salt means 48 zero bytes, as in RFC 5869.

## 3. Keys

A **secret key** is a 32-byte uniformly random seed. Everything else is derived:

```
okm        = HKDF(ikm = seed, salt = empty, info = "QLE1 keygen", L = 120)
d          = (OS2IP(okm[0..56]) mod (n - 1)) + 1        # P-384 private scalar
kem_seed   = okm[56..120]                               # FIPS 203 seed (d || z)
```

`n` is the order of P-384. `OS2IP` reads bytes as a big-endian integer. The ML-KEM-1024
key pair is `ML-KEM.KeyGen_internal(d = kem_seed[0..32], z = kem_seed[32..64])`.

A **public key** is 1665 bytes:

```
public_key = ec_public (97) || kem_public (1568)
```

- `ec_public` is the P-384 point in uncompressed SEC 1 form: `0x04 || X (48) || Y (48)`.
  No other point encoding is valid (R-02a).
- `kem_public` is the ML-KEM-1024 encapsulation key.

Text forms use base64url without padding (RFC 4648 section 5):

```
QLE1PUB_<base64url(public_key)>
QLE1SEC_<base64url(seed)>
```

The encoding MUST be canonical: only the 64 base64url characters, no `=` padding, no
whitespace or other characters inside, and zero in the unused trailing bits. Readers
MUST reject anything else. Readers MAY strip ASCII whitespace before and after the
whole string.

Implementations MUST validate a public key before use: length, leading `0x04`, point on
the curve and not the identity (R-02), and the FIPS 203 encapsulation-key check (R-08).

## 4. File layout

```
file    = header_body || header_mac (48) || payload

header_body (recipient mode) =
    magic (4) || mode = 0x01 (1) || flags (1) || count (2) || stanza * count

header_body (password mode) =
    magic (4) || mode = 0x02 (1) || flags (1) || salt (16) || iterations (4) || wrapped_key (48)

stanza  = eph_public (97) || kem_ciphertext (1568) || wrapped_key (48)      # 1713 bytes
```

- `flags`: bit 0 (`0x01`) set means a pre-shared key is required. All other bits MUST be
  zero; readers MUST reject files with unknown bits.
- `count`: 1 to 1024.
- `iterations`: readers MUST reject values outside 600,000 to 10,000,000 **before**
  running PBKDF2 (R-26).

Stanzas carry no recipient identifier. A reader tries each one.

## 5. Key schedule

### 5.1 Recipient wrap key

For each recipient the writer generates a fresh P-384 ephemeral key pair and performs a
fresh ML-KEM encapsulation:

```
ss_ecdh              = ECDH(eph_secret, recipient ec_public)          # 48 bytes
(ss_kem, kem_ct)     = ML-KEM-1024.Encaps(recipient kem_public)       # 32 bytes, 1568 bytes
binding              = SHA-384(eph_public || kem_ct || recipient public_key)
wrap_key             = HKDF(ikm = ss_ecdh || ss_kem, salt = empty,
                            info = "QLE1 recipient wrap" || binding, L = 32)
```

The combiner follows the SP 800-56C pattern of concatenated shared secrets, and binds
both ciphertexts and the full recipient public key (R-13).

### 5.2 Password wrap key

```
stretched = PBKDF2-HMAC-SHA-512(password, salt, iterations, dkLen = 64)
wrap_key  = HKDF(ikm = stretched, salt = empty, info = "QLE1 password wrap", L = 32)
```

`salt` is 16 fresh random bytes per file. The password is used as raw bytes; applications
SHOULD normalise text passwords to Unicode NFC, UTF-8.

A password MUST be 1 to 128 bytes and MUST NOT contain a zero byte; writers and readers
MUST both enforce this. (HMAC pads short keys with zeros, so without this rule a
password and the same password followed by zero bytes would be equivalent.)

### 5.3 Wrapping the file key

```
wrapped_key = AES-256-GCM(key = wrap_key, nonce = 12 zero bytes,
                          aad = "QLE1 file key", plaintext = file_key)   # 32 + 16 bytes
```

The zero nonce is safe because every wrap key is used exactly once.

### 5.4 Header MAC and payload key

```
prk         = HKDF-Extract(salt = psk if present else empty, ikm = file_key)   # psk: exactly 32 bytes
mac_key     = HKDF-Expand(prk, "QLE1 header mac", 48)
header_mac  = HMAC-SHA-384(mac_key, header_body)
payload_key = HKDF-Expand(prk, "QLE1 payload" || header_mac, 32)
```

The header MAC commits to the file key and to every header byte (R-20). With a
pre-shared key, knowing the file key alone is not enough to read the payload (R-38).

## 6. Payload

The plaintext is split into chunks of 65536 bytes; the last chunk holds the remainder
(0 to 65536 bytes). Chunk `i` (from 0) is:

```
nonce   = i as 11 bytes || final (1 byte: 0x01 for the last chunk, else 0x00)
chunk_i = AES-256-GCM(key = payload_key, nonce, aad = empty, plaintext_i)
```

- Every chunk except the last MUST hold exactly 65536 plaintext bytes.
- The last chunk MUST be marked final. It MAY be empty only when it is the only chunk
  (an empty plaintext).
- There are at most 2^32 chunks (R-17).

Readers MUST reject: a payload shorter than one tag, a non-final chunk that is short, an
empty final chunk after other chunks, any chunk whose tag fails, and any bytes after the
final chunk. Truncation, reordering and duplication all fail because the index and the
final flag are in the nonce (R-29). Chunks are independent, so they MAY be processed in
parallel.

A reader MUST NOT release a chunk's plaintext before that chunk's tag verifies (R-19).
A streaming reader that has released earlier chunks MUST report failure if a later chunk
fails; callers that need all-or-nothing behaviour MUST buffer (R-30).

## 7. Encryption

1. Generate `file_key` (32 random bytes) from the operating system generator (R-11).
2. Build `header_body` (section 4), wrapping `file_key` per section 5.
3. Compute `header_mac` and `payload_key` (section 5.4).
4. Output `header_body || header_mac || chunks`.

## 8. Decryption

1. Check magic, mode and flags. Check that a pre-shared key is supplied exactly when
   the flag says one is required, and that it is 32 bytes. A recipient-mode file
   opened with a password, or a password-mode file opened with a secret key, fails.
2. Recipient mode: for each stanza, validate `eph_public`, compute `wrap_key`, and try
   to unwrap. A stanza that is invalid or does not unwrap MUST be skipped, not treated
   as fatal: it may belong to another recipient. The file fails only if no stanza
   yields a file key that passes step 3. Password mode: check `iterations`, compute `wrap_key`, try to unwrap.
3. For each unwrapped candidate, compute `header_mac` and compare it with the stored
   value in constant time. No candidate matches: fail.
4. Decrypt the payload under `payload_key`.

Every way in which a file fails to decrypt MUST produce the same error, with no
indication of the cause (R-06). Failures of the environment, such as being unable to
read the input or write the output, are not decryption failures and MAY be reported
distinctly.

## 9. Security properties and limits

- Security level: about 192-bit classical (P-384), NIST category 5 post-quantum
  (ML-KEM-1024). The file stays confidential if **either** holds, or if a pre-shared key
  is used and stays secret.
- No sender authentication, no forward secrecy, and the file length and recipient count
  are visible. See [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) section 8.
- Overhead: 56 + 1713 × recipients bytes of header, plus 16 bytes per 64 KiB chunk.

## 10. Test vectors

[`vectors/`](../vectors) holds valid files and files that MUST be rejected, described
in `manifest.json`. A conforming implementation:

- derives the listed public keys from the listed seeds (`keys`);
- accepts or rejects each binary public key as marked (`public_keys`);
- accepts or rejects each text key as marked (`key_texts`);
- decrypts every valid file to the listed SHA-256 and rejects every invalid file (`cases`). See [`VERIFY.md`](VERIFY.md).
