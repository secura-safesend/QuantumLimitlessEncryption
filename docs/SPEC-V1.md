# QLE version 1 — specification (draft)

**Status: draft. Experimental and unaudited.** Version 2 ([`SPEC.md`](SPEC.md)) is the
default format. Version 1 is kept, unchanged, for two reasons: readers must still open
existing version 1 files, and it is the suite built only from NIST-approved algorithms
(version 2 adds FrodoKEM and Argon2id, which are not). The `qle` tool reads both and
writes version 1 only when asked to (`--format 1`).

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

5. Optionally, the sender **signs** the file. The signature covers the header and the
   content, and is itself encrypted, so only those who can read the file can see who
   signed it (section 9).

QLE v1 provides confidentiality and integrity, and sender authentication when the file
is signed. An unsigned file says nothing about who made it.

### Prior art

The overall shape (a random file key wrapped per recipient, a header MAC, and a payload
of independently authenticated chunks with the chunk index and a final flag in the
nonce) follows [age](https://age-encryption.org/v1) and the STREAM construction of
Hoang, Reyhanitabar, Rogaway and Vizár. QLE differs in its algorithm set, its hybrid
combiner, its optional pre-shared key, its binary header and its signature (section 9).
Signing content together with the encryption header, and encrypting the signature, are
known techniques from the signcryption literature and from formats such as Saltpack;
section 9 states which ones QLE uses.

### Standards status

Every primitive in section 2 is a NIST standard. The way they are combined here is
QLE's own and is **not** a NIST-approved scheme. In particular the fixed-nonce key wrap
(5.3 and 9), the counter nonces (6) and the derivation of key pairs from a seed (3) have not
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
| Sender signature (optional) | ML-DSA-87, hedged, context string `QLE1` | FIPS 204 |

There is exactly one algorithm set. Nothing is negotiated (R-22).

| Constant | Value |
|---|---|
| Magic | ASCII `QLE1` (`51 4C 45 31`) |
| Chunk size | 65536 plaintext bytes |
| Maximum chunks | 2^32 |
| Maximum recipients | 1024 |
| PBKDF2 iterations | minimum 600,000; default 1,000,000; maximum 10,000,000 |
| Password | 1 to 128 bytes, none of them zero (`0x00`) |
| Pre-shared key | exactly 32 uniformly random bytes; never all zero |
| Maximum plaintext | 2^48 bytes (2^32 chunks of 65536 bytes) |
| Signing public key | 2592 bytes |
| Signature | 4627 bytes |
| Signature block | 7235 bytes (2592 + 4627 + 16) |

All integers, including the chunk index in section 6, are big-endian. `||` is concatenation. Labels are ASCII without a
terminator. `HKDF(ikm, salt, info, L)` is HKDF-Extract then HKDF-Expand with SHA-384; an
empty salt means 48 zero bytes, as in RFC 5869.

## 3. Keys

A **secret key** is a 32-byte uniformly random seed. Everything else is derived:

```
okm        = HKDF(ikm = seed, salt = empty, info = "QLE1 keygen", L = 120)
d          = (OS2IP(okm[0..56]) mod (n - 1)) + 1        # P-384 private scalar
kem_seed   = okm[56..120]                               # FIPS 203 seed (d || z)
sig_seed   = HKDF(ikm = seed, salt = empty, info = "QLE1 signing keygen", L = 32)
```

`n` is the order of P-384. `OS2IP` reads bytes as a big-endian integer. The ML-KEM-1024
key pair is `ML-KEM.KeyGen_internal(d = kem_seed[0..32], z = kem_seed[32..64])`.

The ML-DSA-87 signing key pair is `ML-DSA.KeyGen_internal(xi = sig_seed)`. One seed
therefore gives both a decryption key and a signing key, under separate labels.

A **public key** is 1665 bytes:

```
public_key = ec_public (97) || kem_public (1568)
```

- `ec_public` is the P-384 point in uncompressed SEC 1 form: `0x04 || X (48) || Y (48)`.
  No other point encoding is valid (R-02a).
- `kem_public` is the ML-KEM-1024 encapsulation key.

A **signing public key** is the 2592-byte ML-DSA-87 public key. It is a separate value
from the public key above: you give people your public key so they can encrypt to you,
and your signing public key so they can check what you send.

Text forms use base64url without padding (RFC 4648 section 5):

```
QLE1PUB_<base64url(public_key)>
QLE1SIG_<base64url(signing_public_key)>
QLE1SEC_<base64url(seed)>
```

The **fingerprint** of a public key or of a signing public key is the first 32 bytes of
the SHA-384 hash of its binary form, in lowercase hexadecimal. It is for people to
compare and is not part of the file format.

The encoding MUST be canonical: only the 64 base64url characters, no `=` padding, no
whitespace or other characters inside, and zero in the unused trailing bits. Readers
MUST first remove any run of these four characters from the start and the end of the
whole string, and no others: space (`0x20`), tab (`0x09`), line feed (`0x0A`) and
carriage return (`0x0D`). Readers MUST reject anything else, including other kinds of
whitespace such as a no-break space.

Implementations MUST validate a public key before use: length, leading `0x04`, point on
the curve and not the identity (R-02), and the FIPS 203 encapsulation-key check (R-08).

## 4. File layout

```
file    = header_body || header_mac (48) || payload [|| signature_block (7235)]

header_body (recipient mode) =
    magic (4) || mode = 0x01 (1) || flags (1) || count (2) || stanza * count

header_body (password mode) =
    magic (4) || mode = 0x02 (1) || flags (1) || salt (16) || iterations (4) || wrapped_key (48)

stanza  = eph_public (97) || kem_ciphertext (1568) || wrapped_key (48)      # 1713 bytes
```

- `flags`: bit 0 (`0x01`) set means a pre-shared key is required. Bit 1 (`0x02`) set
  means the file is signed and ends with a signature block (section 9). All other bits
  MUST be zero; readers MUST reject files with unknown bits.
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
prk         = HKDF-Extract(salt = psk if present else empty, ikm = file_key)   # psk: 32 random bytes
mac_key     = HKDF-Expand(prk, "QLE1 header mac", 48)
header_mac  = HMAC-SHA-384(mac_key, header_body)
payload_key = HKDF-Expand(prk, "QLE1 payload" || header_mac, 32)
```

The header MAC commits to the file key and to every header byte (R-20). With a
pre-shared key, knowing the file key alone is not enough to read the payload (R-38).

A pre-shared key MUST be 32 bytes from a cryptographic random generator. It is used
directly as a key, so a guessable value gives no protection. Writers and readers MUST
reject a pre-shared key that is all zero bytes: HKDF pads its salt with zeros, so that
value would behave exactly like no pre-shared key.

The header MAC protects the header against anyone who does **not** hold the file key.
Every recipient, and anyone with the password, holds the file key, so they can build a
different valid header and payload. This cannot be prevented; it is the same as their
writing a new file. Only a signature checked against a sender the reader names
(section 9) says who wrote the content.

The pre-shared key protects the content, not the password: in password mode a guessed
password can be confirmed from the wrapped file key alone, without the pre-shared key.

## 6. Payload

The plaintext is split into chunks of 65536 bytes; the last chunk holds what is left:
1 to 65536 bytes, or 0 bytes only when the whole plaintext is empty. A plaintext of
exactly 65536 × k bytes therefore has k chunks, not k + 1. Chunk `i` (from 0) is:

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
final chunk (in a signed file, any bytes other than exactly one signature block). Truncation, reordering and duplication all fail because the index and the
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
5. If signing, set flag bit 1 in step 2 and append the signature block (section 9).

## 8. Decryption

1. Check magic, mode and flags. Check that a pre-shared key is supplied exactly when
   the flag says one is required, and that it is 32 bytes and not all zero. The caller
   supplies exactly one credential, a secret key or a password. A recipient-mode file
   opened with a password, or a password-mode file opened with a secret key, fails.
2. Recipient mode: for each stanza, validate `eph_public`, compute `wrap_key`, and try
   to unwrap. A stanza that is invalid or does not unwrap MUST be skipped, not treated
   as fatal: it may belong to another recipient. Password mode: check `iterations`,
   compute `wrap_key`, try to unwrap.
3. No unwrapped file key: fail. A writer wraps the same file key in every stanza, so
   if two of the unwrapped keys differ, compared in constant time, fail, before any
   header MAC is computed. (Computing one for each key would let a file of 1024
   stanzas, each wrapping a different key, cost 1024 MACs over its 1.75 MB header.)
   Otherwise compute `header_mac` from the file key and compare it with the stored
   value in constant time. No match: fail. This rule was added in draft 0.2; no file
   a writer makes is affected by it.
4. Decrypt the payload under `payload_key`. In a signed file the payload is everything
   between the header MAC and the last 7235 bytes.
5. If the file is signed, verify the signature block (section 9). This step is not
   optional: a reader MUST NOT accept a signed file whose signature it has not verified.
6. If the caller named an expected sender, the file MUST be signed and the signer's
   public key MUST equal the expected one, compared in constant time.

Every way in which a file fails to decrypt MUST produce the same error, with no
indication of the cause (R-06). Failures of the environment, such as being unable to
read the input or write the output, are not decryption failures and MAY be reported
distinctly.

## 9. Sender signature (optional)

A writer who holds a secret key MAY sign the file. Signing sets one flag bit in the
header and adds one block at the end of the file. Because the flag is part of the
header, the header MAC, the payload key and every chunk differ from those of an
unsigned file: a signature is made while the file is written and cannot be added to an
existing file.

```
h_i           = SHA-384(plaintext of chunk i)               # an empty file has one empty chunk
content_root  = SHA-384(h_0 || h_1 || ... || h_last)
signed        = "QLE1 signed file" || header_mac (48) || content_root (48)
signature     = ML-DSA-87.Sign(signer secret key, M = signed, ctx = "QLE1")     # 4627 bytes
sig_key       = HKDF-Expand(prk, "QLE1 signature key" || header_mac, 32)        # prk from 5.4
signature_block = AES-256-GCM(key = sig_key, nonce = 12 zero bytes,
                              aad = "QLE1 signature block",
                              plaintext = signer signing_public_key (2592) || signature)
```

Signing is the "pure" ML-DSA of FIPS 204 with the 4-byte context string `QLE1`, in its
default hedged mode (fresh randomness for each signature). The zero nonce is safe
because `sig_key` is used exactly once: a writer MUST produce exactly one signature
block for a file key and MUST NOT sign the same header again, for example on a retry.
A retry starts again from a new file key.

To verify, a reader decrypts the block with `sig_key`, recomputes `content_root` from
the plaintext it decrypted, and checks the signature with the public key found in the
block. Any failure is the same single decryption error as every other failure (R-06).
The reader then reports the signer's public key to the caller, or compares it with the
sender the caller expects.

What each part is for:

| Design point | Purpose |
|---|---|
| `header_mac` is signed | The signature belongs to this file only. Someone who can read the file cannot re-encrypt the content to a new recipient and keep the sender's signature, because a new header has a new MAC. |
| `content_root` is signed | A recipient knows every symmetric key in the file, so chunk tags alone would not stop them from changing the content. The signature fixes the content itself. |
| Hash of chunk hashes | Chunks are hashed independently, so signing and verifying stay parallel like the rest of the payload. The order and number of chunks are fixed by the root. |
| The block is encrypted | Only someone who can decrypt the file learns who signed it. To everyone else a signed file shows that it is signed, and nothing about by whom. |
| The flag is under the header MAC | Someone who cannot decrypt the file cannot strip the signature: clearing the flag changes the header, and the MAC fails. |
| Context string and label | A QLE signature cannot be mistaken for an ML-DSA signature made for another purpose, or the reverse. |

Limits a user needs to know:

- A signature proves which **signing key** signed. Whether that key belongs to a given
  person is outside the format: obtain signing public keys through a channel you trust,
  and compare fingerprints.
- A reader that does not name an expected sender learns only that some key signed the
  file, or that none did. Anyone can create a key and sign. A recipient of a signed
  file can also turn it into an unsigned file, or re-sign it with their own key, with
  any content, because they hold the file key. Name the sender whenever you know who
  it should be: then all of these fail.
- A signature has no date and no counter. A genuine signed file can be delivered to the
  same reader again later.
- Signatures are **not deniable**. A recipient can show the decrypted block, header MAC
  and content to a third party as proof that the signer signed that content.
- A streaming reader has already released plaintext when it reaches the signature block
  at the end. The rule of section 6 applies: treat the output as unverified until the
  whole file, including the signature, has been checked (R-30).
- Only ML-DSA-87 is used; there is no second, classical signature. If ML-DSA-87 is
  broken, signatures can be forged. Confidentiality does not depend on it.
- Signing reads the content once more to hash it. In the reference implementation this
  makes signed files slower than unsigned ones (see `VERIFY.md` for measurements).

## 10. Security properties and limits

- Security level: about 192-bit classical (P-384), NIST category 5 post-quantum
  (ML-KEM-1024). The file stays confidential if **either** holds, or if a pre-shared key
  is used and stays secret.
- Sender authentication only when the file is signed and the reader names the expected
  sender; signatures rest on ML-DSA-87 alone (NIST category 5).
- No forward secrecy, and the file length, the recipient count and whether the file is
  signed are visible. See [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) section 8.
- Overhead: a header of 56 + 1713 × recipients bytes (122 bytes in password mode), plus
  16 bytes per 64 KiB chunk, plus 7235 bytes if signed.

## 11. Test vectors

[`vectors/`](../vectors) holds valid files and files that MUST be rejected, described
in `manifest.json`. A conforming implementation:

- derives the listed public keys and fingerprints from the listed seeds (`keys`), and
  the listed signing public keys and fingerprints (`signing_keys`);
- accepts or rejects each binary public key as marked (`public_keys`);
- accepts or rejects each text key as marked (`key_texts`);
- decrypts every valid file to the listed SHA-256 and rejects every invalid file (`cases`).
  A case may name `expect_sender` (the seed of the sender the reader must require) and
  `signed_by` (the seed of the signer a successful reader must report; absent or null
  for an unsigned file). The `sig-bad-*` cases include content re-encrypted by a recipient
  under the file's own keys and a signature re-encrypted for a new recipient. A
  signature block moved between files is tested by the Rust test
  `signed_file_tampering_is_rejected` (`rust/tests/robustness.rs`), not by a vector. `ok-insider-removed-signature` and
  `bad-insider-removed-signature` are the same bytes: a file from which a recipient
  removed the sender's signature, accepted as unsigned and refused when the reader
  names the sender.

[`vectors/nist-acvp.json`](../vectors/nist-acvp.json) holds NIST's own vectors for
ML-KEM-1024 and ML-DSA-87, to check the library underneath an implementation. See [`VERIFY.md`](VERIFY.md).
