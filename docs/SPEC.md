# QLE version 2 — specification (draft)

**Status: draft. Experimental and unaudited.** The format may still change before it is
declared stable. An incompatible change gets a new magic value, so that files of
different versions are never confused.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.
Rule numbers such as R-20 refer to [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md). Version 1 is
specified in [`SPEC-V1.md`](SPEC-V1.md); section 12 says how the two versions relate.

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

QLE v2 provides confidentiality and integrity, and sender authentication when the file
is signed. An unsigned file says nothing about who made it.

### What changed from version 1

Version 2 keeps the shape of version 1 (the same chunked payload, header MAC, key
commitment and encrypted signature block) and changes three components, each to
remove a dependence on a single mathematical assumption:

| Component | Version 1 | Version 2 | Why |
|---|---|---|---|
| Recipient key exchange | P-384 ECDH + ML-KEM-1024 | P-384 ECDH + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-KEM rests on structured (module) lattices. FrodoKEM rests on unstructured lattices, which the 2026 structured-lattice results do not reach (R-46) |
| Password stretching | PBKDF2-HMAC-SHA-512 | Argon2id, at least 256 MiB | PBKDF2 is not memory-hard; graphics cards and custom chips guess quickly (R-25) |
| Sender signature | ML-DSA-87 | ML-DSA-87 **and** ECDSA P-384, both required | A forger must break both a lattice and an elliptic-curve scheme (R-47) |

The combiner now names the algorithm suite in its label and binds all three
ciphertexts and the full recipient public key (R-13).

### Prior art

The overall shape (a random file key wrapped per recipient, a header MAC, and a payload
of independently authenticated chunks with the chunk index and a final flag in the
nonce) follows [age](https://age-encryption.org/v1) and the STREAM construction of
Hoang, Reyhanitabar, Rogaway and Vizár. The key combiner hashes every shared secret and
ciphertext, like the combiners of Giacon, Heuer and Poettering and of NIST SP 800-227,
and also the recipient's whole public key; the composite
signature follows the approach of [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)
(both components sign one message that names the composite). [`COMBINER.md`](COMBINER.md) gives the security argument for
the combiner and its limits.

### Standards status

Every primitive except FrodoKEM and Argon2id is a NIST standard. FrodoKEM is
standardised in ISO/IEC 18033-2:2006/Amd 2:2026 and recommended by Germany's BSI;
Argon2id is RFC 9106 and recommended by BSI. The way the primitives are combined is
QLE's own and is **not** a NIST-approved scheme. NIST allows a hybrid key-establishment
scheme to include an unapproved component as long as one input comes from an approved
scheme, but QLE makes no compliance claim (see SPEC-V1 for the version built only from
NIST-approved algorithms).

## 2. Algorithms and constants

| Purpose | Algorithm | Reference |
|---|---|---|
| Post-quantum KEM, module lattice | ML-KEM-1024 | FIPS 203 |
| Post-quantum KEM, unstructured lattice | FrodoKEM-1344-SHAKE, the standard (salted) variant, not eFrodoKEM | ISO/IEC 18033-2:2006/Amd 2:2026 |
| Classical key agreement | ECDH on P-384, shared secret = x-coordinate (48 bytes) | SP 800-56A |
| Encryption | AES-256-GCM, 96-bit nonce, 128-bit tag | FIPS 197, SP 800-38D |
| Key derivation | HKDF-SHA-384 | RFC 5869, SP 800-56C |
| Header MAC | HMAC-SHA-384 | FIPS 198-1 |
| Password stretching | Argon2id, version 0x13 | RFC 9106 |
| Hash | SHA-384 | FIPS 180-4 |
| Sender signature (optional) | Composite: ML-DSA-87 (hedged, context string `QLE2`) and ECDSA on P-384 with SHA-384 | FIPS 204, FIPS 186-5 |

There is exactly one algorithm set. Nothing is negotiated (R-22).

| Constant | Value |
|---|---|
| Magic | ASCII `QLE2` (`51 4C 45 32`) |
| Chunk size | 65536 plaintext bytes |
| Maximum chunks | 2^32 |
| Maximum plaintext | 2^48 bytes (2^32 chunks of 65536 bytes) |
| Maximum recipients | 1024 |
| Argon2id memory | 256 to 2048 MiB, in whole MiB; default 1024 |
| Argon2id passes | 1 to 4; default 3 |
| Argon2id lanes | 4 (fixed) |
| Argon2id salt | 16 bytes |
| Password | 1 to 128 bytes, none of them zero (`0x00`) |
| Pre-shared key | exactly 32 uniformly random bytes; never all zero |
| Public key | 23185 bytes (97 + 1568 + 21520) |
| Stanza | 23409 bytes (97 + 1568 + 21696 + 48) |
| Signing public key | 2689 bytes (2592 + 97) |
| Signature | 4723 bytes (4627 + 96) |
| Signature block | 7428 bytes (2689 + 4723 + 16) |

All integers, including the chunk index in section 6, are big-endian. `||` is
concatenation. Labels are ASCII without a terminator. `HKDF(ikm, salt, info, L)` is
HKDF-Extract then HKDF-Expand with SHA-384; an empty salt means 48 zero bytes, as in
RFC 5869. `n` is the order of the P-384 group and `OS2IP` reads bytes as a big-endian
integer. For a 56-byte string `x`, `Scalar(x) = (OS2IP(x) mod (n - 1)) + 1`, a value
in `[1, n - 1]` whose bias is below 2^-64.

Every label used in version 2 is listed in section 11. All of them start with `QLE2`,
and none is used in version 1.

## 3. Keys

A **secret key** is a 32-byte uniformly random seed, the same as in version 1, with the
same text form (`QLE1SEC_…`, see below). One seed gives both a version 1 and a version 2
key pair; the version 2 keys are derived under their own labels, so the two versions
share no key:

```
d_kex       = Scalar(HKDF(seed, empty, "QLE2 keygen P-384", 56))             # ECDH private scalar
kem_seed    = HKDF(seed, empty, "QLE2 keygen ML-KEM-1024", 64)              # FIPS 203 d || z
frodo_seed  = HKDF(seed, empty, "QLE2 keygen FrodoKEM-1344-SHAKE", 112)     # s (32) || seedSE (64) || z (16)
xi          = HKDF(seed, empty, "QLE2 keygen ML-DSA-87", 32)                # FIPS 204 seed
d_sig       = Scalar(HKDF(seed, empty, "QLE2 keygen ECDSA P-384", 56))      # ECDSA private scalar
```

- The ML-KEM-1024 key pair is `ML-KEM.KeyGen_internal(d = kem_seed[0..32], z = kem_seed[32..64])`.
- The FrodoKEM-1344-SHAKE key pair is `FrodoKEM.KeyGen` with its randomness input
  `s || seedSE || z` set to `frodo_seed`, in that order: 32, 64 and 16 bytes.
- The label `QLE2 keygen FrodoKEM-1344-SHAKE` is 31 bytes, so `info || 0x01` is as long
  as the seed. This is the one HKDF call in QLE that does not meet the CFRG drafts'
  length condition for HKDF's inputs. That condition matters where HKDF must act like a
  random oracle; key derivation needs only its pseudorandomness
  ([`COMBINER.md`](COMBINER.md) sections 3.5 and 5).
- The ML-DSA-87 key pair is `ML-DSA.KeyGen_internal(xi)`.
- The ECDSA key pair has private scalar `d_sig`.

A **public key** is 23185 bytes:

```
public_key = ec_public (97) || kem_public (1568) || frodo_public (21520)
```

- `ec_public` is `d_kex · G` in uncompressed SEC 1 form: `0x04 || X (48) || Y (48)`.
  No other point encoding is valid (R-02a).
- `kem_public` is the ML-KEM-1024 encapsulation key.
- `frodo_public` is the FrodoKEM-1344-SHAKE public key.

A **signing public key** is 2689 bytes:

```
signing_public_key = mldsa_public (2592) || ecdsa_public (97)
```

`ecdsa_public` is `d_sig · G` in uncompressed SEC 1 form. Like version 1, the public
key (for encrypting to you) and the signing public key (for checking what you send)
are separate values.

Text forms use base64url without padding (RFC 4648 section 5):

```
QLE2PUB_<base64url(public_key)>
QLE2SIG_<base64url(signing_public_key)>
QLE1SEC_<base64url(seed)>
```

The secret key keeps its version 1 prefix because the seed is the same for both
versions. There is no `QLE2SEC_` form: readers MUST reject it like any other unknown
prefix.

The **fingerprint** of a public key or of a signing public key is the first 32 bytes of
the SHA-384 hash of its binary form, in lowercase hexadecimal. It is for people to
compare and is not part of the file format. A version 1 and a version 2 key from the
same seed have different fingerprints.

The encoding MUST be canonical: only the 64 base64url characters, no `=` padding, no
whitespace or other characters inside, and zero in the unused trailing bits. Readers
MUST first remove any run of these four characters from the start and the end of the
whole string, and no others: space (`0x20`), tab (`0x09`), line feed (`0x0A`) and
carriage return (`0x0D`). Readers MUST reject anything else, including other kinds of
whitespace such as a no-break space.

Implementations MUST validate a public key before use: its length, the P-384 point
(leading `0x04`, both coordinates less than the field prime p as SEC 1 requires, on the
curve, not the identity: R-02), and the FIPS 203
encapsulation-key check (R-08). Every byte string of the right length is a valid
FrodoKEM public key. A signing public key is validated by its length and by the same
point checks on `ecdsa_public`.

## 4. File layout

```
file    = header_body || header_mac (48) || payload [|| signature_block (7428)]

header_body (recipient mode) =
    magic (4) || mode = 0x01 (1) || flags (1) || count (2) || stanza * count

header_body (password mode) =
    magic (4) || mode = 0x02 (1) || flags (1) || salt (16) || memory_mib (4) || passes (4) || wrapped_key (48)

stanza  = eph_public (97) || kem_ciphertext (1568) || frodo_ciphertext (21696) || wrapped_key (48)     # 23409 bytes
```

- `flags`: bit 0 (`0x01`) set means a pre-shared key is required. Bit 1 (`0x02`) set
  means the file is signed and ends with a signature block (section 9). All other bits
  MUST be zero; readers MUST reject files with unknown bits.
- `count`: 1 to 1024. Readers MUST check it before reading any stanza.
- `memory_mib` and `passes`: readers MUST reject values outside 256 to 2048 and 1 to 4
  **before** running Argon2id (R-26).

Stanzas carry no recipient identifier. A reader tries each one.

## 5. Key schedule

### 5.1 Recipient wrap key

For each recipient the writer generates a fresh P-384 ephemeral key pair and performs a
fresh encapsulation with each KEM, all with randomness from the operating system's
generator or from a cryptographic library's generator seeded from it (R-11):

```
ss_ecdh               = ECDH(eph_secret, recipient ec_public)                   # 48 bytes
(ss_kem, kem_ct)      = ML-KEM-1024.Encaps(recipient kem_public)                # 32 bytes, 1568 bytes
(ss_frodo, frodo_ct)  = FrodoKEM-1344-SHAKE.Encaps(recipient frodo_public)      # 32 bytes, 21696 bytes
transcript            = SHA-384(eph_public || kem_ct || frodo_ct || recipient public_key)
wrap_key              = HKDF(ikm  = ss_ecdh || ss_kem || ss_frodo,
                             salt = empty,
                             info = "QLE2 recipient wrap P-384 ML-KEM-1024 FrodoKEM-1344-SHAKE" || transcript,
                             L    = 32)
```

`eph_secret` is `Scalar` of 56 fresh random bytes. ML-KEM encapsulation uses 32 fresh
random bytes as its message `m`; FrodoKEM encapsulation uses 32 fresh random bytes as
`mu` and 64 as `salt`. Writers MUST NOT reuse any of them.

The ECDH secret comes first, then ML-KEM's, then FrodoKEM's. A secret from a
NIST-approved scheme thus comes first, as in SP 800-56C's hybrid form `Z' = Z || T`,
ECDH and ML-KEM are in the order RFC 10024 uses, and FrodoKEM, which is not
NIST-approved, comes last. The label names the components and their order, as
SP 800-227 recommends. The transcript binds every ciphertext and the whole recipient
public key. The intent is that the wrap key is secure if any one of the three
components is, given suitable properties of HKDF-SHA-384; [`COMBINER.md`](COMBINER.md)
sets out that argument, which is not a proof (R-13).

### 5.2 Password wrap key

```
stretched = Argon2id(password, salt, memory = memory_mib × 1024 KiB, passes,
                     lanes = 4, tag length = 64, version = 0x13,
                     secret = empty, associated data = empty)
wrap_key  = HKDF(ikm = stretched, salt = empty, info = "QLE2 password wrap Argon2id", L = 32)
```

`salt` is 16 fresh random bytes per file. The password is used as raw bytes;
applications SHOULD normalise text passwords to Unicode NFC, UTF-8.

A password MUST be 1 to 128 bytes and MUST NOT contain a zero byte; writers and readers
MUST both enforce this. (Argon2id does not need these limits; they are kept from
version 1 so that one rule covers both versions.)

Argon2id with 4 lanes needs `memory_mib` MiB of memory and `passes` passes over it.
A reader that cannot allocate the memory MAY report that as a failure of the
environment (section 8).

### 5.3 Wrapping the file key

```
wrapped_key = AES-256-GCM(key = wrap_key, nonce = 12 zero bytes,
                          aad = "QLE2 file key", plaintext = file_key)   # 32 + 16 bytes
```

The zero nonce is safe because every wrap key is used exactly once.

### 5.4 Header MAC and payload key

```
prk         = HKDF-Extract(salt = psk if present else empty, ikm = file_key)   # psk: 32 random bytes
mac_key     = HKDF-Expand(prk, "QLE2 header mac", 48)
header_mac  = HMAC-SHA-384(mac_key, header_body)
payload_key = HKDF-Expand(prk, "QLE2 payload" || header_mac, 32)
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

The payload is exactly as in version 1, under the version 2 payload key. The plaintext
is split into chunks of 65536 bytes; the last chunk holds what is left: 1 to 65536
bytes, or 0 bytes only when the whole plaintext is empty. A plaintext of exactly
65536 × k bytes therefore has k chunks, not k + 1. Chunk `i` (from 0) is:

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
final chunk (in a signed file, any bytes other than exactly one signature block).
Truncation, reordering and duplication all fail because the index and the final flag
are in the nonce (R-29). Chunks are independent, so they MAY be processed in parallel.

A reader MUST NOT release a chunk's plaintext before that chunk's tag verifies (R-19).
A streaming reader that has released earlier chunks MUST report failure if a later chunk
fails, and its caller MUST treat everything released as unverified until the whole file
has been checked. A library SHOULD make all-or-nothing decryption its default and
streaming an explicit choice (R-30).

## 7. Encryption

1. Generate `file_key` (32 random bytes) from the operating system generator (R-11).
2. Build `header_body` (section 4), wrapping `file_key` per section 5.
3. Compute `header_mac` and `payload_key` (section 5.4).
4. Output `header_body || header_mac || chunks`.
5. If signing, set flag bit 1 in step 2 and append the signature block (section 9).

All recipients of one file MUST have version 2 public keys.

## 8. Decryption

1. Check magic, mode and flags. Check that a pre-shared key is supplied exactly when
   the flag says one is required, and that it is 32 bytes and not all zero. The caller
   supplies exactly one credential, a secret key or a password. A recipient-mode file
   opened with a password, or a password-mode file opened with a secret key, fails.
2. Recipient mode: check `count`, then, for each stanza, validate `eph_public`, compute
   `wrap_key`, and try to unwrap. A stanza that is invalid or does not unwrap MUST be
   skipped, not treated as fatal: it may belong to another recipient. Password mode:
   check `memory_mib` and `passes`, compute `wrap_key`, try to unwrap.
3. No unwrapped file key: fail. A writer wraps the same file key in every stanza, so
   if two of the unwrapped keys differ, compared in constant time, fail, before any
   header MAC is computed. (Computing one for each key would let a file of 1024
   stanzas, each wrapping a different key, cost 1024 MACs over its 24 MB header.)
   Otherwise compute `header_mac` from the file key and compare it with the stored
   value in constant time. No match: fail.
4. Decrypt the payload under `payload_key`. In a signed file the payload is everything
   between the header MAC and the last 7428 bytes.
5. If the file is signed, verify the signature block (section 9). This step is not
   optional: a reader MUST NOT accept a signed file whose signature it has not verified.
6. If the caller named an expected sender, the file MUST be signed and the signer's
   signing public key MUST equal the expected one, compared in constant time. A
   version 1 signing public key never matches a version 2 file, or the reverse.

Every way in which a file fails to decrypt MUST produce the same error, with no
indication of the cause (R-06). Failures of the environment, such as being unable to
read the input, write the output or allocate Argon2id's memory, are not decryption
failures and MAY be reported distinctly. An application MAY add a hint drawn only from
what anyone holding the file can see and from the caller's own input, such as a file
whose magic says version 1 when the caller named a version 2 signing key; nothing
learned while decrypting may shape the message.

## 9. Sender signature (optional)

A writer who holds a secret key MAY sign the file. Signing sets one flag bit in the
header and adds one block at the end of the file. Because the flag is part of the
header, the header MAC, the payload key and every chunk differ from those of an
unsigned file: a signature is made while the file is written and cannot be added to an
existing file.

```
h_i           = SHA-384(plaintext of chunk i)               # an empty file has one empty chunk
content_root  = SHA-384(h_0 || h_1 || ... || h_last)
signed        = "QLE2 composite signature ML-DSA-87 ECDSA-P-384-SHA-384"
                || SHA-384(signing_public_key) (48) || header_mac (48) || content_root (48)
sig_mldsa     = ML-DSA-87.Sign(mldsa secret key, M = signed, ctx = "QLE2")      # 4627 bytes
sig_ecdsa     = ECDSA-P-384.Sign(d_sig, SHA-384(signed))                        # r (48) || s (48)
signature     = sig_mldsa || sig_ecdsa                                          # 4723 bytes
sig_key       = HKDF-Expand(prk, "QLE2 signature key" || header_mac, 32)        # prk from 5.4
signature_block = AES-256-GCM(key = sig_key, nonce = 12 zero bytes,
                              aad = "QLE2 signature block",
                              plaintext = signing_public_key (2689) || signature (4723))
```

- ML-DSA-87 signing is the "pure" ML-DSA of FIPS 204 in its default hedged mode (fresh
  randomness for each signature).
- ECDSA hashes `signed` once: the digest `e` of FIPS 186-5 is `SHA-384(signed)`, and
  it is not hashed again. A signing function that hashes its input is given `signed`;
  one that takes a digest is given `SHA-384(signed)`.
- ECDSA signing uses a nonce `k` that is either fresh from a cryptographic
  random generator or derived as in RFC 6979 with fresh randomness added (hedged). `r`
  and `s` are each written as 48 bytes. Writers MUST output the low form of `s`: if
  `s > (n - 1) / 2`, write `n - s` instead.
- Before writing the block, a writer SHOULD verify both component signatures it has
  just made, and MUST NOT write a block whose signature fails to verify (R-48).

The zero nonce is safe because `sig_key` is used exactly once: a writer MUST produce
exactly one signature block for a file key and MUST NOT sign the same header again,
for example on a retry. A retry starts again from a new file key.

To verify, a reader decrypts the block with `sig_key`, splits it into the signing public
key and the signature, validates `ecdsa_public` (section 3), recomputes `content_root`
from the plaintext it decrypted, and checks **both** components:

- `sig_mldsa` with `mldsa_public`, message `signed` and context `QLE2`;
- `sig_ecdsa` with `ecdsa_public` and the digest `SHA-384(signed)`, hashed once as when
  signing, where `r` and `s` MUST each be in `[1, n - 1]` and `s` MUST be at most
  `(n - 1) / 2`.

Any failure is the same single decryption error as every other failure (R-06). The
reader then reports the signer's signing public key to the caller, or compares it with
the sender the caller expects.

What each part is for:

| Design point | Purpose |
|---|---|
| `header_mac` is signed | The signature belongs to this file only. Someone who can read the file cannot re-encrypt the content to a new recipient and keep the sender's signature, because a new header has a new MAC. |
| `content_root` is signed | A recipient knows every symmetric key in the file, so chunk tags alone would not stop them from changing the content. The signature fixes the content itself. |
| Hash of chunk hashes | Chunks are hashed independently, so signing and verifying stay parallel like the rest of the payload. The order and number of chunks are fixed by the root. |
| Both components sign one message that names the composite | Neither component signature can be cut out and presented as a signature of another kind, and a forger must break both ML-DSA-87 and ECDSA P-384. |
| The signing public key's hash is signed | Binds the two halves of the key together, so an ECDSA signature cannot be paired with a different ECDSA key that an attacker made to fit it. |
| Low `s` only | Each signature has one valid encoding, so a signed file cannot be changed without breaking it. |
| The block is encrypted | Only someone who can decrypt the file learns who signed it. To everyone else a signed file shows that it is signed, and nothing about by whom. |
| The flag is under the header MAC | Someone who cannot decrypt the file cannot strip the signature: clearing the flag changes the header, and the MAC fails. |
| Context string and labels | A QLE signature cannot be mistaken for a signature made for another purpose, including a version 1 QLE signature, or the reverse. |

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
- ECDSA P-384 falls to a large quantum computer. After that, signatures rest on
  ML-DSA-87 alone; before it, a forger must break both.

## 10. Security properties and limits

- Confidentiality holds if **any one** of P-384 ECDH, ML-KEM-1024 and FrodoKEM-1344
  holds, or if a pre-shared key is used and stays secret, provided HKDF-SHA-384 and
  HMAC-SHA-384 have the properties [`COMBINER.md`](COMBINER.md) assumes; that argument
  has not been proven. Against a quantum computer,
  if either ML-KEM-1024 or FrodoKEM-1344 holds. FrodoKEM-1344 targets NIST category 5.
- Signatures: a forger must break both ML-DSA-87 and ECDSA P-384 (until a quantum
  computer breaks ECDSA, after which ML-DSA-87 alone).
- Sender authentication only when the file is signed and the reader names the expected
  sender.
- Password mode: Argon2id with at least 256 MiB per guess. No algorithm can save a
  guessable password (R-27).
- No forward secrecy, and the file length, the recipient count and whether the file is
  signed are visible. See [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) section 8.
- Overhead: a header of 56 + 23409 × recipients bytes (126 bytes in password mode),
  plus 16 bytes per 64 KiB chunk, plus 7428 bytes if signed.
- Cost: every stanza takes one FrodoKEM decapsulation (a few milliseconds) to try, so a
  file with the maximum 1024 recipients takes seconds of work to open. Readers SHOULD
  process stanzas in parallel. The header MAC is computed at most once (section 8,
  step 3), so no file, however crafted, costs much more than that.

## 11. Labels

| Label | Where |
|---|---|
| `QLE2 keygen P-384`, `QLE2 keygen ML-KEM-1024`, `QLE2 keygen FrodoKEM-1344-SHAKE`, `QLE2 keygen ML-DSA-87`, `QLE2 keygen ECDSA P-384` | Key derivation (3) |
| `QLE2 recipient wrap P-384 ML-KEM-1024 FrodoKEM-1344-SHAKE` | Recipient wrap key (5.1) |
| `QLE2 password wrap Argon2id` | Password wrap key (5.2) |
| `QLE2 file key` | AAD of the wrapped file key (5.3) |
| `QLE2 header mac`, `QLE2 payload` | Header MAC and payload key (5.4) |
| `QLE2 signature key`, `QLE2 signature block` | Signature block key and AAD (9) |
| `QLE2 composite signature ML-DSA-87 ECDSA-P-384-SHA-384` | Start of the signed message (9) |
| `QLE2` | ML-DSA-87 context string (9) |

## 12. Versions

A reader identifies the version from the magic value and follows that version's
specification; there is no fallback from one to the other, and the magic value is under
the header MAC. A reader that supports version 2 SHOULD also read version 1.

Writers SHOULD write version 2. Version 1 ([`SPEC-V1.md`](SPEC-V1.md)) remains for
deployments that must use only NIST-approved algorithms. A file cannot be converted
from one version to the other without decrypting it; [`MIGRATION.md`](MIGRATION.md)
describes re-encryption.

## 13. Test vectors

[`vectors/v2/`](../vectors/v2) holds valid files and files that MUST be rejected,
described in `manifest.json` with the same fields as version 1 (SPEC-V1 section 11). A
conforming implementation:

- derives the listed public keys and fingerprints from the listed seeds (`keys`), and
  the listed signing public keys and fingerprints (`signing_keys`);
- accepts or rejects each binary public key (`public_keys`), binary signing public key
  (`signing_public_keys`) and text key (`key_texts`) as marked. `signing_public_keys` is
  new in version 2; like `public_keys`, each entry has the key in hexadecimal
  (`public_key`), whether it is valid (`valid`) and a description (`note`);
- decrypts every valid file to the listed SHA-256, reports the listed signer, and
  rejects every invalid file (`cases`).

[`vectors/frodokem-kat.json`](../vectors/frodokem-kat.json) holds known-answer tests for
FrodoKEM-1344-SHAKE taken from the FrodoKEM team's reference implementation, to check
the library underneath an implementation. See [`VERIFY.md`](VERIFY.md).
