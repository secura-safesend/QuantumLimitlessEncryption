#!/usr/bin/env python3
"""QLE versions 1 and 2 -- reference implementation.

Written for readability, not speed. Version 2 follows docs/SPEC.md and version 1
docs/SPEC-V1.md, section by section; comments name the section ("SPEC 5.1" is
version 2, "SPEC-V1 5.1" is version 1). Decryption reads both versions; the
magic value at the start of a file says which.
EXPERIMENTAL AND UNAUDITED: do not use to protect real data.

Requires: Python 3.12+, cryptography >= 51.0.1 (for ML-KEM-1024, ML-DSA-87 and
Argon2id; requirements.txt), numpy (for FrodoKEM-1344, in frodokem.py).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed, decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

import frodokem

# ---- Constants (SPEC-V1 section 2) ------------------------------------------
MAGIC = b"QLE1"
MODE_RECIPIENT = 0x01
MODE_PASSWORD = 0x02
FLAG_PSK = 0x01
FLAG_SIGNED = 0x02
CHUNK = 65536
TAG = 16
MAX_CHUNKS = 2**32
MAX_RECIPIENTS = 1024
EC_PK_LEN = 97
KEM_PK_LEN = 1568
KEM_CT_LEN = 1568
PUB_LEN = EC_PK_LEN + KEM_PK_LEN  # 1665
WRAPPED_LEN = 32 + TAG  # 48
STANZA_LEN = EC_PK_LEN + KEM_CT_LEN + WRAPPED_LEN  # 1713
MAC_LEN = 48
SALT_LEN = 16
PBKDF2_MIN = 600_000
PBKDF2_DEFAULT = 1_000_000
PBKDF2_MAX = 10_000_000
PSK_LEN = 32
PASSWORD_MAX = 128
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
PUB_PREFIX = "QLE1PUB_"
SEC_PREFIX = "QLE1SEC_"
SIG_PREFIX = "QLE1SIG_"
KEY_TEXT_SPACE = " \t\n\r"  # the only characters allowed around a key's text form
SIG_PK_LEN = 2592       # ML-DSA-87 public key
SIG_LEN = 4627          # ML-DSA-87 signature
SIG_BLOCK_LEN = SIG_PK_LEN + SIG_LEN + TAG  # 7235
SIG_CONTEXT = b"QLE1"

# ---- Constants (SPEC section 2): version 2 ------------------------------------
# Modes, flags, chunk size, tag, MAC, salt, pre-shared key and password limits
# are the same as in version 1.
MAGIC2 = b"QLE2"
FRODO_PK_LEN = frodokem.PUBLIC_KEY_LEN      # 21520
FRODO_CT_LEN = frodokem.CIPHERTEXT_LEN      # 21696
PUB2_LEN = EC_PK_LEN + KEM_PK_LEN + FRODO_PK_LEN                # 23185
STANZA2_LEN = EC_PK_LEN + KEM_CT_LEN + FRODO_CT_LEN + WRAPPED_LEN  # 23409
PASSWORD_HEADER2_LEN = 6 + SALT_LEN + 4 + 4 + WRAPPED_LEN       # 78
ARGON2_MEMORY_MIN = 256      # MiB
ARGON2_MEMORY_DEFAULT = 1024
ARGON2_MEMORY_MAX = 2048
ARGON2_PASSES_MIN = 1
ARGON2_PASSES_DEFAULT = 3
ARGON2_PASSES_MAX = 4
ARGON2_LANES = 4
ECDSA_SIG_LEN = 96                           # r (48) || s (48)
SIG2_PK_LEN = SIG_PK_LEN + EC_PK_LEN         # 2689: ML-DSA-87 key || ECDSA P-384 key
SIG2_LEN = SIG_LEN + ECDSA_SIG_LEN           # 4723
SIG2_BLOCK_LEN = SIG2_PK_LEN + SIG2_LEN + TAG  # 7428
SIG2_CONTEXT = b"QLE2"
PUB2_PREFIX = "QLE2PUB_"
SIG2_PREFIX = "QLE2SIG_"
WRAP2_LABEL = b"QLE2 recipient wrap P-384 ML-KEM-1024 FrodoKEM-1344-SHAKE"
SIGNED2_LABEL = b"QLE2 composite signature ML-DSA-87 ECDSA-P-384-SHA-384"


class QLEError(Exception):
    """The single, generic failure. Decryption never says why it failed."""


# ---- HKDF-SHA-384 (RFC 5869) ----------------------------------------------
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else b"\x00" * 48, ikm, hashlib.sha384).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha384).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


# ---- Keys (SPEC-V1 section 3) ----------------------------------------------
def _check_version(version: int):
    if version not in (1, 2):
        raise ValueError("version must be 1 or 2")


def derive_keypair(seed: bytes):
    """32-byte seed -> (P-384 private key, ML-KEM-1024 private key), version 1."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    okm = hkdf(seed, b"", b"QLE1 keygen", 120)
    d = int.from_bytes(okm[:56], "big") % (P384_N - 1) + 1
    ec_sk = ec.derive_private_key(d, ec.SECP384R1())
    kem_sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(okm[56:120])
    return ec_sk, kem_sk


def ec_public_bytes(pk) -> bytes:
    return pk.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def public_key(seed: bytes, version: int = 2) -> bytes:
    """32-byte seed -> public key. Version 1: 1665 bytes (P-384 point || ML-KEM-1024
    key). Version 2: 23185 bytes (the same || FrodoKEM-1344 key), SPEC section 3."""
    _check_version(version)
    if version == 1:
        ec_sk, kem_sk = derive_keypair(seed)
        return ec_public_bytes(ec_sk.public_key()) + kem_sk.public_key().public_bytes_raw()
    ec_sk, kem_sk, frodo_pk, _ = derive_keypair2(seed)
    return ec_public_bytes(ec_sk.public_key()) + kem_sk.public_key().public_bytes_raw() + frodo_pk


def signing_key(seed: bytes):
    """32-byte seed -> ML-DSA-87 private key, version 1 (SPEC-V1 section 3)."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(hkdf(seed, b"", b"QLE1 signing keygen", 32))


def signing_public_key(seed: bytes, version: int = 2) -> bytes:
    """32-byte seed -> signing public key. Version 1: the 2592-byte ML-DSA-87 key.
    Version 2: 2689 bytes, ML-DSA-87 key || ECDSA P-384 point (SPEC section 3)."""
    _check_version(version)
    if version == 1:
        return signing_key(seed).public_key().public_bytes_raw()
    mldsa_sk, ecdsa_sk = signing_keys2(seed)
    return mldsa_sk.public_key().public_bytes_raw() + ec_public_bytes(ecdsa_sk.public_key())


def fingerprint(key: bytes) -> str:
    """A short name for a public key or signing public key, for people to
    compare: the first 32 bytes of its SHA-384 hash, in lowercase hex."""
    return hashlib.sha384(key).digest()[:32].hex()


signing_fingerprint = fingerprint


def encode_signing_public(pub: bytes) -> str:
    """Text form; the prefix (QLE1SIG_ or QLE2SIG_) follows from the length."""
    prefix = {SIG_PK_LEN: SIG_PREFIX, SIG2_PK_LEN: SIG2_PREFIX}.get(len(pub))
    if prefix is None:
        raise ValueError("bad signing public key length")
    return prefix + _b64(pub)


def parse_signing_public(pub: bytes):
    """Validate a version 1 signing public key -> ML-DSA-87 public key."""
    if len(pub) != SIG_PK_LEN:
        raise ValueError("bad signing public key length")
    return mldsa.MLDSA87PublicKey.from_public_bytes(pub)


def decode_signing_public(text: str) -> bytes:
    """Text form of either version -> validated binary signing public key."""
    text = text.strip(KEY_TEXT_SPACE)
    for prefix, parse in ((SIG_PREFIX, parse_signing_public), (SIG2_PREFIX, parse_signing_public2)):
        if text.startswith(prefix):
            pub = _unb64(text[len(prefix):])
            parse(pub)
            return pub
    raise ValueError("not a QLE signing public key")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    """Strict: canonical unpadded base64url only (SPEC section 3)."""
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raise ValueError("bad base64url") from None
    if "=" in text or _b64(data) != text:
        raise ValueError("non-canonical base64url")
    return data


def encode_public(pub: bytes) -> str:
    """Text form; the prefix (QLE1PUB_ or QLE2PUB_) follows from the length."""
    prefix = {PUB_LEN: PUB_PREFIX, PUB2_LEN: PUB2_PREFIX}.get(len(pub))
    if prefix is None:
        raise ValueError("bad public key length")
    return prefix + _b64(pub)


def decode_public(text: str) -> bytes:
    """Text form of either version -> validated binary public key."""
    text = text.strip(KEY_TEXT_SPACE)
    for prefix, parse in ((PUB_PREFIX, parse_public), (PUB2_PREFIX, parse_public2)):
        if text.startswith(prefix):
            pub = _unb64(text[len(prefix):])
            parse(pub)
            return pub
    raise ValueError("not a QLE public key")


def encode_secret(seed: bytes) -> str:
    return SEC_PREFIX + _b64(seed)


def decode_secret(text: str) -> bytes:
    """The secret key text keeps the QLE1SEC_ prefix in both versions (SPEC section 3)."""
    text = text.strip(KEY_TEXT_SPACE)
    if not text.startswith(SEC_PREFIX):
        raise ValueError("not a QLE secret key")
    seed = _unb64(text[len(SEC_PREFIX):])
    if len(seed) != 32:
        raise ValueError("bad secret key length")
    return seed


def parse_ec_point(data: bytes):
    """Accept only the 97-byte uncompressed form; the library checks the curve."""
    if len(data) != EC_PK_LEN or data[0] != 0x04:
        raise ValueError("bad P-384 point")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), data)


def parse_public(pub: bytes):
    """Validate a version 1 public key -> (P-384 key, ML-KEM-1024 key)."""
    if len(pub) != PUB_LEN:
        raise ValueError("bad public key length")
    ec_pk = parse_ec_point(pub[:EC_PK_LEN])
    kem_pk = mlkem.MLKEM1024PublicKey.from_public_bytes(pub[EC_PK_LEN:])
    return ec_pk, kem_pk


# ---- Keys (SPEC section 3): version 2 ----------------------------------------
def scalar(x: bytes) -> int:
    """Scalar(x) of SPEC section 2: a 56-byte string -> an integer in [1, n - 1]."""
    if len(x) != 56:
        raise ValueError("Scalar needs 56 bytes")
    return int.from_bytes(x, "big") % (P384_N - 1) + 1


def derive_keypair2(seed: bytes):
    """32-byte seed -> version 2 decryption keys: (P-384 private key, ML-KEM-1024
    private key, FrodoKEM-1344 public key, FrodoKEM-1344 secret key)."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    d_kex = scalar(hkdf(seed, b"", b"QLE2 keygen P-384", 56))
    kem_seed = hkdf(seed, b"", b"QLE2 keygen ML-KEM-1024", 64)            # FIPS 203 d || z
    frodo_seed = hkdf(seed, b"", b"QLE2 keygen FrodoKEM-1344-SHAKE", 112)  # s || seedSE || z
    ec_sk = ec.derive_private_key(d_kex, ec.SECP384R1())
    kem_sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(kem_seed)
    frodo_pk, frodo_sk = frodokem.keygen(frodo_seed)
    return ec_sk, kem_sk, frodo_pk, frodo_sk


def signing_keys2(seed: bytes):
    """32-byte seed -> version 2 signing keys: (ML-DSA-87 private key, ECDSA
    P-384 private key), SPEC section 3."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    xi = hkdf(seed, b"", b"QLE2 keygen ML-DSA-87", 32)
    d_sig = scalar(hkdf(seed, b"", b"QLE2 keygen ECDSA P-384", 56))
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(xi), ec.derive_private_key(d_sig, ec.SECP384R1())


def parse_public2(pub: bytes):
    """Validate a version 2 public key -> (P-384 key, ML-KEM-1024 key, FrodoKEM key).
    Every 21520-byte string is a valid FrodoKEM-1344 public key."""
    if len(pub) != PUB2_LEN:
        raise ValueError("bad public key length")
    ec_pk = parse_ec_point(pub[:EC_PK_LEN])
    kem_pk = mlkem.MLKEM1024PublicKey.from_public_bytes(pub[EC_PK_LEN:EC_PK_LEN + KEM_PK_LEN])
    return ec_pk, kem_pk, pub[EC_PK_LEN + KEM_PK_LEN:]


def parse_signing_public2(pub: bytes):
    """Validate a version 2 signing public key: its length and the ECDSA point
    (SPEC section 3) -> (ML-DSA-87 public key, ECDSA P-384 public key)."""
    if len(pub) != SIG2_PK_LEN:
        raise ValueError("bad signing public key length")
    return (mldsa.MLDSA87PublicKey.from_public_bytes(pub[:SIG_PK_LEN]),
            parse_ec_point(pub[SIG_PK_LEN:]))


# ---- Key schedule (SPEC-V1 section 5) ----------------------------------------
def recipient_wrap_key(ss_ecdh, ss_kem, eph_pk, kem_ct, recipient_pub) -> bytes:
    binding = hashlib.sha384(eph_pk + kem_ct + recipient_pub).digest()
    return hkdf(ss_ecdh + ss_kem, b"", b"QLE1 recipient wrap" + binding, 32)


def password_wrap_key(password: bytes, salt: bytes, iterations: int) -> bytes:
    stretched = hashlib.pbkdf2_hmac("sha512", password, salt, iterations, 64)
    return hkdf(stretched, b"", b"QLE1 password wrap", 32)


def wrap_file_key(wrap_key: bytes, file_key: bytes) -> bytes:
    return AESGCM(wrap_key).encrypt(b"\x00" * 12, file_key, b"QLE1 file key")


def unwrap_file_key(wrap_key: bytes, wrapped: bytes) -> bytes:
    return AESGCM(wrap_key).decrypt(b"\x00" * 12, wrapped, b"QLE1 file key")


def file_keys(file_key: bytes, psk: bytes | None, header_body: bytes):
    """-> (header MAC, payload key). header_body = header without its MAC."""
    prk = hkdf_extract(psk if psk else b"", file_key)
    mac_key = hkdf_expand(prk, b"QLE1 header mac", 48)
    mac = hmac.new(mac_key, header_body, hashlib.sha384).digest()
    payload_key = hkdf_expand(prk, b"QLE1 payload" + mac, 32)
    return mac, payload_key


def signature_key(file_key: bytes, psk: bytes | None, mac: bytes) -> bytes:
    """Key that encrypts the signature block (SPEC-V1 section 9)."""
    prk = hkdf_extract(psk if psk else b"", file_key)
    return hkdf_expand(prk, b"QLE1 signature key" + mac, 32)


# ---- Key schedule (SPEC section 5): version 2 --------------------------------
def recipient_wrap_key2(ss_ecdh, ss_kem, ss_frodo, eph_pk, kem_ct, frodo_ct, recipient_pub) -> bytes:
    """SPEC 5.1: the three-way combiner."""
    transcript = hashlib.sha384(eph_pk + kem_ct + frodo_ct + recipient_pub).digest()
    return hkdf(ss_ecdh + ss_kem + ss_frodo, b"", WRAP2_LABEL + transcript, 32)


def password_wrap_key2(password: bytes, salt: bytes, memory_mib: int, passes: int) -> bytes:
    """SPEC 5.2: Argon2id, version 0x13, 4 lanes, 64-byte tag, no secret or
    associated data. The library takes the memory in KiB."""
    stretched = Argon2id(salt=salt, length=64, iterations=passes, lanes=ARGON2_LANES,
                         memory_cost=memory_mib * 1024).derive(password)
    return hkdf(stretched, b"", b"QLE2 password wrap Argon2id", 32)


def wrap_file_key2(wrap_key: bytes, file_key: bytes) -> bytes:
    """SPEC 5.3."""
    return AESGCM(wrap_key).encrypt(b"\x00" * 12, file_key, b"QLE2 file key")


def unwrap_file_key2(wrap_key: bytes, wrapped: bytes) -> bytes:
    return AESGCM(wrap_key).decrypt(b"\x00" * 12, wrapped, b"QLE2 file key")


def file_keys2(file_key: bytes, psk: bytes | None, header_body: bytes):
    """SPEC 5.4 -> (header MAC, payload key). header_body = header without its MAC."""
    prk = hkdf_extract(psk if psk else b"", file_key)
    mac_key = hkdf_expand(prk, b"QLE2 header mac", 48)
    mac = hmac.new(mac_key, header_body, hashlib.sha384).digest()
    payload_key = hkdf_expand(prk, b"QLE2 payload" + mac, 32)
    return mac, payload_key


def signature_key2(file_key: bytes, psk: bytes | None, mac: bytes) -> bytes:
    """Key that encrypts the signature block (SPEC section 9)."""
    prk = hkdf_extract(psk if psk else b"", file_key)
    return hkdf_expand(prk, b"QLE2 signature key" + mac, 32)


# ---- Sender signature (SPEC-V1 section 9) --------------------------------------
def content_root(plaintext: bytes) -> bytes:
    """SHA-384 over the SHA-384 of each plaintext chunk, in order (both versions)."""
    count = max(1, -(-len(plaintext) // CHUNK))
    root = hashlib.sha384()
    for i in range(count):
        root.update(hashlib.sha384(plaintext[i * CHUNK:(i + 1) * CHUNK]).digest())
    return root.digest()


def signed_message(mac: bytes, root: bytes) -> bytes:
    return b"QLE1 signed file" + mac + root


def seal_signature(sig_key: bytes, sender_pub: bytes, signature: bytes) -> bytes:
    return AESGCM(sig_key).encrypt(b"\x00" * 12, sender_pub + signature, b"QLE1 signature block")


def make_signature_block(signer_seed, file_key, psk, mac, plaintext) -> bytes:
    sk = signing_key(signer_seed)
    signature = sk.sign(signed_message(mac, content_root(plaintext)), SIG_CONTEXT)
    return seal_signature(signature_key(file_key, psk, mac),
                          sk.public_key().public_bytes_raw(), signature)


def open_signature_block(block, file_key, psk, mac, plaintext) -> bytes:
    """Verify the block; return the sender's signing public key."""
    inner = AESGCM(signature_key(file_key, psk, mac)).decrypt(
        b"\x00" * 12, block, b"QLE1 signature block")
    sender_pub, signature = inner[:SIG_PK_LEN], inner[SIG_PK_LEN:]
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(sender_pub).verify(
            signature, signed_message(mac, content_root(plaintext)), SIG_CONTEXT)
    except InvalidSignature:
        raise QLEError() from None
    return sender_pub


# ---- Sender signature (SPEC section 9): version 2, composite ---------------------
def signed_message2(signer_pub: bytes, mac: bytes, root: bytes) -> bytes:
    """The one message both components sign. It names the composite and binds the
    whole signing public key, so its two halves cannot be separated."""
    return SIGNED2_LABEL + hashlib.sha384(signer_pub).digest() + mac + root


def ecdsa_sign(ecdsa_sk, message: bytes) -> bytes:
    """ECDSA-P-384.Sign(d_sig, SHA-384(message)) -> r (48) || s (48), low s.
    The library draws a fresh nonce for every signature."""
    digest = hashlib.sha384(message).digest()
    r, s = decode_dss_signature(ecdsa_sk.sign(digest, ec.ECDSA(Prehashed(hashes.SHA384()))))
    if s > (P384_N - 1) // 2:
        s = P384_N - s  # writers output only the low form of s
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


def ecdsa_verify(ecdsa_pk, signature: bytes, message: bytes):
    """Raise unless signature = r || s is a valid low-s ECDSA signature of SHA-384(message).
    The ranges are checked before the library sees the signature."""
    if len(signature) != ECDSA_SIG_LEN:
        raise QLEError()
    r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
    if not (1 <= r <= P384_N - 1 and 1 <= s <= (P384_N - 1) // 2):
        raise QLEError()
    digest = hashlib.sha384(message).digest()
    try:
        ecdsa_pk.verify(encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA384())))
    except InvalidSignature:
        raise QLEError() from None


def verify_signature2(signer_pub: bytes, signature: bytes, message: bytes):
    """Check BOTH components of a composite signature; raise QLEError if either fails."""
    mldsa_pk, ecdsa_pk = parse_signing_public2(signer_pub)   # ValueError if invalid
    if len(signature) != SIG2_LEN:
        raise QLEError()
    try:
        mldsa_pk.verify(signature[:SIG_LEN], message, SIG2_CONTEXT)
    except InvalidSignature:
        raise QLEError() from None
    ecdsa_verify(ecdsa_pk, signature[SIG_LEN:], message)


def seal_signature2(sig_key: bytes, signer_pub: bytes, signature: bytes) -> bytes:
    return AESGCM(sig_key).encrypt(b"\x00" * 12, signer_pub + signature, b"QLE2 signature block")


def make_signature_block2(signer_seed, file_key, psk, mac, plaintext) -> bytes:
    mldsa_sk, ecdsa_sk = signing_keys2(signer_seed)
    signer_pub = mldsa_sk.public_key().public_bytes_raw() + ec_public_bytes(ecdsa_sk.public_key())
    message = signed_message2(signer_pub, mac, content_root(plaintext))
    signature = mldsa_sk.sign(message, SIG2_CONTEXT) + ecdsa_sign(ecdsa_sk, message)
    try:
        verify_signature2(signer_pub, signature, message)  # never write a bad block (R-48)
    except QLEError:
        raise RuntimeError("the new signature does not verify; nothing was written") from None
    return seal_signature2(signature_key2(file_key, psk, mac), signer_pub, signature)


def open_signature_block2(block, file_key, psk, mac, plaintext) -> bytes:
    """Verify the block; return the signer's signing public key."""
    inner = AESGCM(signature_key2(file_key, psk, mac)).decrypt(
        b"\x00" * 12, block, b"QLE2 signature block")
    signer_pub, signature = inner[:SIG2_PK_LEN], inner[SIG2_PK_LEN:]
    verify_signature2(signer_pub, signature,
                      signed_message2(signer_pub, mac, content_root(plaintext)))
    return signer_pub


# ---- Payload (SPEC section 6, the same in both versions) ---------------------
def chunk_nonce(index: int, final: bool) -> bytes:
    return index.to_bytes(11, "big") + (b"\x01" if final else b"\x00")


def seal_payload(payload_key: bytes, plaintext: bytes) -> bytes:
    aead = AESGCM(payload_key)
    count = max(1, -(-len(plaintext) // CHUNK))
    if count > MAX_CHUNKS:
        raise ValueError("plaintext too large")
    out = []
    for i in range(count):
        piece = plaintext[i * CHUNK:(i + 1) * CHUNK]
        out.append(aead.encrypt(chunk_nonce(i, i == count - 1), piece, None))
    return b"".join(out)


def open_payload(payload_key: bytes, payload: bytes) -> bytes:
    aead = AESGCM(payload_key)
    full = CHUNK + TAG
    if len(payload) < TAG:
        raise QLEError()
    count = -(-len(payload) // full)
    if count > MAX_CHUNKS:
        raise QLEError()
    out = []
    for i in range(count):
        piece = payload[i * full:(i + 1) * full]
        final = i == count - 1
        # An empty final chunk is only legal when it is the only chunk.
        if len(piece) < TAG or (len(piece) == TAG and i > 0):
            raise QLEError()
        out.append(aead.decrypt(chunk_nonce(i, final), piece, None))
    return b"".join(out)


# ---- Encrypt (SPEC-V1 section 7) -------------------------------------------
def _check_psk(psk):
    # HKDF pads its salt with zeros, so an all-zero key would equal no key (R-38).
    if psk is not None and (len(psk) != PSK_LEN or not any(psk)):
        raise ValueError("pre-shared key must be exactly 32 bytes and not all zero")


def password_ok(password: bytes) -> bool:
    """1 to 128 bytes, no zero byte (rule R-27a). The same rule in both versions."""
    return 1 <= len(password) <= PASSWORD_MAX and 0 not in password


def make_stanza(recipient_pub: bytes, file_key: bytes) -> bytes:
    ec_pk, kem_pk = parse_public(recipient_pub)
    eph = ec.generate_private_key(ec.SECP384R1())
    eph_pk = ec_public_bytes(eph.public_key())
    ss_ecdh = eph.exchange(ec.ECDH(), ec_pk)
    ss_kem, kem_ct = kem_pk.encapsulate()
    wrap_key = recipient_wrap_key(ss_ecdh, ss_kem, eph_pk, kem_ct, recipient_pub)
    return eph_pk + kem_ct + wrap_file_key(wrap_key, file_key)


def encrypt(plaintext: bytes, *, recipients=None, password: bytes | None = None,
            psk: bytes | None = None, signer: bytes | None = None, version: int = 2,
            iterations: int = PBKDF2_DEFAULT, memory_mib: int = ARGON2_MEMORY_DEFAULT,
            passes: int = ARGON2_PASSES_DEFAULT) -> bytes:
    """Encrypt to `recipients` (public keys of `version`) or under `password`.

    `signer` is the sender's 32-byte secret seed; if given, the file is signed.
    `iterations` (PBKDF2) is for version 1 only; `memory_mib` and `passes`
    (Argon2id) are for version 2 only, and the other version's must be left at
    their defaults.
    """
    _check_version(version)
    other = {1: PUB2_LEN, 2: PUB_LEN}[version]
    if recipients and any(len(r) == other for r in recipients):
        raise ValueError(f"a version {version} file needs version {version} public keys")
    if version == 1:
        if (memory_mib, passes) != (ARGON2_MEMORY_DEFAULT, ARGON2_PASSES_DEFAULT):
            raise ValueError("memory_mib and passes are for version 2 only")
        return _encrypt_v1(plaintext, recipients, password, psk, iterations, signer)
    if iterations != PBKDF2_DEFAULT:
        raise ValueError("iterations is for version 1 only")
    return _encrypt_v2(plaintext, recipients, password, psk, memory_mib, passes, signer)


def _encrypt_v1(plaintext, recipients, password, psk, iterations, signer) -> bytes:
    _check_psk(psk)
    if bool(recipients) == (password is not None):
        raise ValueError("give either recipients or a password")
    file_key = os.urandom(32)
    flags = (FLAG_PSK if psk is not None else 0) | (FLAG_SIGNED if signer is not None else 0)
    if recipients:
        if len(recipients) > MAX_RECIPIENTS:
            raise ValueError("too many recipients")
        body = MAGIC + bytes([MODE_RECIPIENT, flags]) + len(recipients).to_bytes(2, "big")
        body += b"".join(make_stanza(r, file_key) for r in recipients)
    else:
        if not password_ok(password):
            raise ValueError("password must be 1 to 128 bytes with no zero byte")
        if not (PBKDF2_MIN <= iterations <= PBKDF2_MAX):
            raise ValueError("iteration count out of range")
        salt = os.urandom(SALT_LEN)
        wrap_key = password_wrap_key(password, salt, iterations)
        body = MAGIC + bytes([MODE_PASSWORD, flags]) + salt + iterations.to_bytes(4, "big")
        body += wrap_file_key(wrap_key, file_key)
    mac, payload_key = file_keys(file_key, psk, body)
    out = body + mac + seal_payload(payload_key, plaintext)
    if signer is not None:
        out += make_signature_block(signer, file_key, psk, mac, plaintext)
    return out


# ---- Encrypt (SPEC section 7): version 2 ----------------------------------------
def make_stanza2(recipient_pub: bytes, file_key: bytes) -> bytes:
    """SPEC 5.1: a fresh ephemeral key and a fresh encapsulation with each KEM.
    The ephemeral scalar and FrodoKEM's inputs come from the operating system's
    generator; the library draws ML-KEM's message m, as SPEC 5.1 allows (R-11)."""
    ec_pk, kem_pk, frodo_pk = parse_public2(recipient_pub)
    eph = ec.derive_private_key(scalar(os.urandom(56)), ec.SECP384R1())
    eph_pk = ec_public_bytes(eph.public_key())
    ss_ecdh = eph.exchange(ec.ECDH(), ec_pk)
    ss_kem, kem_ct = kem_pk.encapsulate()   # the library draws the 32-byte message m
    frodo_ct, ss_frodo = frodokem.encaps(frodo_pk, os.urandom(32), os.urandom(64))
    wrap_key = recipient_wrap_key2(ss_ecdh, ss_kem, ss_frodo, eph_pk, kem_ct, frodo_ct,
                                   recipient_pub)
    return eph_pk + kem_ct + frodo_ct + wrap_file_key2(wrap_key, file_key)


def _encrypt_v2(plaintext, recipients, password, psk, memory_mib, passes, signer) -> bytes:
    _check_psk(psk)
    if bool(recipients) == (password is not None):
        raise ValueError("give either recipients or a password")
    file_key = os.urandom(32)
    flags = (FLAG_PSK if psk is not None else 0) | (FLAG_SIGNED if signer is not None else 0)
    if recipients:
        if len(recipients) > MAX_RECIPIENTS:
            raise ValueError("too many recipients")
        body = MAGIC2 + bytes([MODE_RECIPIENT, flags]) + len(recipients).to_bytes(2, "big")
        body += b"".join(make_stanza2(r, file_key) for r in recipients)
    else:
        if not password_ok(password):
            raise ValueError("password must be 1 to 128 bytes with no zero byte")
        if not (ARGON2_MEMORY_MIN <= memory_mib <= ARGON2_MEMORY_MAX):
            raise ValueError("Argon2id memory must be 256 to 2048 MiB")
        if not (ARGON2_PASSES_MIN <= passes <= ARGON2_PASSES_MAX):
            raise ValueError("Argon2id passes must be 1 to 4")
        salt = os.urandom(SALT_LEN)
        wrap_key = password_wrap_key2(password, salt, memory_mib, passes)
        body = (MAGIC2 + bytes([MODE_PASSWORD, flags]) + salt + memory_mib.to_bytes(4, "big")
                + passes.to_bytes(4, "big") + wrap_file_key2(wrap_key, file_key))
    mac, payload_key = file_keys2(file_key, psk, body)
    out = body + mac + seal_payload(payload_key, plaintext)
    if signer is not None:
        out += make_signature_block2(signer, file_key, psk, mac, plaintext)
    return out


# ---- Decrypt (SPEC-V1 section 8) ----------------------------------------------
def _recover_file_key(data, mode, seed, password):
    """-> (file key candidates, header body length). Version 1."""
    if mode == MODE_RECIPIENT:
        if seed is None or len(data) < 8:
            raise QLEError()
        count = int.from_bytes(data[6:8], "big")
        if not (1 <= count <= MAX_RECIPIENTS):
            raise QLEError()
        body_len = 8 + count * STANZA_LEN
        if len(data) < body_len + MAC_LEN:
            raise QLEError()
        ec_sk, kem_sk = derive_keypair(seed)
        my_pub = ec_public_bytes(ec_sk.public_key()) + kem_sk.public_key().public_bytes_raw()
        candidates = []
        for i in range(count):
            s = data[8 + i * STANZA_LEN: 8 + (i + 1) * STANZA_LEN]
            eph_pk, kem_ct = s[:EC_PK_LEN], s[EC_PK_LEN:EC_PK_LEN + KEM_CT_LEN]
            wrapped = s[EC_PK_LEN + KEM_CT_LEN:]
            try:
                ss_ecdh = ec_sk.exchange(ec.ECDH(), parse_ec_point(eph_pk))
                ss_kem = kem_sk.decapsulate(kem_ct)
                wrap_key = recipient_wrap_key(ss_ecdh, ss_kem, eph_pk, kem_ct, my_pub)
                candidates.append(unwrap_file_key(wrap_key, wrapped))
            except (InvalidTag, ValueError):
                continue
        return candidates, body_len
    if mode == MODE_PASSWORD:
        body_len = 6 + SALT_LEN + 4 + WRAPPED_LEN
        if password is None or len(data) < body_len + MAC_LEN:
            raise QLEError()
        if not password_ok(password):
            raise QLEError()
        salt = data[6:22]
        iterations = int.from_bytes(data[22:26], "big")
        if not (PBKDF2_MIN <= iterations <= PBKDF2_MAX):
            raise QLEError()  # checked BEFORE running the KDF
        wrap_key = password_wrap_key(password, salt, iterations)
        try:
            return [unwrap_file_key(wrap_key, data[26:body_len])], body_len
        except InvalidTag:
            return [], body_len
    raise QLEError()


def decrypt_verified(data: bytes, *, seed: bytes | None = None, password: bytes | None = None,
                     psk: bytes | None = None, sender: bytes | None = None):
    """-> (plaintext, sender signing public key or None), for a version 1 or 2 file.

    The magic value selects the version, with no fallback (SPEC section 12).
    If the file is signed, the signature is always verified. If `sender` (a
    signing public key) is given, the file must be signed by exactly that key;
    a key of the other version never matches.
    """
    try:
        if len(data) < 6:
            raise QLEError()
        if data[:4] == MAGIC:
            return _decrypt_v1(data, seed, password, psk, sender)
        if data[:4] == MAGIC2:
            return _decrypt_v2(data, seed, password, psk, sender)
        raise QLEError()
    except (InvalidTag, ValueError, QLEError):
        raise QLEError("decryption failed") from None


def _decrypt_v1(data, seed, password, psk, sender):
    mode, flags = data[4], data[5]
    if flags & ~(FLAG_PSK | FLAG_SIGNED):
        raise QLEError()
    if bool(flags & FLAG_PSK) != (psk is not None):
        raise QLEError()
    if psk is not None and (len(psk) != PSK_LEN or not any(psk)):
        raise QLEError()
    if (seed is None) == (password is None):
        raise QLEError()  # exactly one credential
    signed = bool(flags & FLAG_SIGNED)
    if sender is not None and not signed:
        raise QLEError()
    candidates, body_len = _recover_file_key(data, mode, seed, password)
    body = data[:body_len]
    stored_mac = data[body_len:body_len + MAC_LEN]
    end = len(data) - (SIG_BLOCK_LEN if signed else 0)
    if end < body_len + MAC_LEN:
        raise QLEError()
    file_key = _agreed_file_key(candidates)
    mac, payload_key = file_keys(file_key, psk, body)
    if not hmac.compare_digest(mac, stored_mac):
        raise QLEError()
    plaintext = open_payload(payload_key, data[body_len + MAC_LEN:end])
    if not signed:
        return plaintext, None
    signed_by = open_signature_block(data[end:], file_key, psk, mac, plaintext)
    if sender is not None and not hmac.compare_digest(sender, signed_by):
        raise QLEError()
    return plaintext, signed_by


def _agreed_file_key(candidates):
    """SPEC section 8 step 3 (both versions): the one file key that every stanza
    which unwrapped gives. None, or two that differ: the file is refused, before
    any header MAC is computed."""
    if not candidates or not all(hmac.compare_digest(k, candidates[0]) for k in candidates):
        raise QLEError()
    return candidates[0]


# ---- Decrypt (SPEC section 8): version 2 ------------------------------------------
def _recover_file_key2(data, mode, seed, password):
    """-> (file key candidates, header body length). Version 2."""
    if mode == MODE_RECIPIENT:
        if seed is None or len(data) < 8:
            raise QLEError()
        count = int.from_bytes(data[6:8], "big")
        if not (1 <= count <= MAX_RECIPIENTS):
            raise QLEError()  # checked before reading any stanza
        body_len = 8 + count * STANZA2_LEN
        if len(data) < body_len + MAC_LEN:
            raise QLEError()
        ec_sk, kem_sk, frodo_pk, frodo_sk = derive_keypair2(seed)
        my_pub = (ec_public_bytes(ec_sk.public_key()) + kem_sk.public_key().public_bytes_raw()
                  + frodo_pk)
        candidates = []
        for i in range(count):
            s = data[8 + i * STANZA2_LEN: 8 + (i + 1) * STANZA2_LEN]
            eph_pk = s[:EC_PK_LEN]
            kem_ct = s[EC_PK_LEN:EC_PK_LEN + KEM_CT_LEN]
            frodo_ct = s[EC_PK_LEN + KEM_CT_LEN:EC_PK_LEN + KEM_CT_LEN + FRODO_CT_LEN]
            wrapped = s[EC_PK_LEN + KEM_CT_LEN + FRODO_CT_LEN:]
            try:  # an invalid stanza is skipped: it may belong to another recipient
                ss_ecdh = ec_sk.exchange(ec.ECDH(), parse_ec_point(eph_pk))
                ss_kem = kem_sk.decapsulate(kem_ct)
                ss_frodo = frodokem.decaps(frodo_sk, frodo_ct)
                wrap_key = recipient_wrap_key2(ss_ecdh, ss_kem, ss_frodo, eph_pk, kem_ct,
                                               frodo_ct, my_pub)
                candidates.append(unwrap_file_key2(wrap_key, wrapped))
            except (InvalidTag, ValueError):
                continue
        return candidates, body_len
    if mode == MODE_PASSWORD:
        body_len = PASSWORD_HEADER2_LEN
        if password is None or len(data) < body_len + MAC_LEN:
            raise QLEError()
        if not password_ok(password):
            raise QLEError()
        salt = data[6:22]
        memory_mib = int.from_bytes(data[22:26], "big")
        passes = int.from_bytes(data[26:30], "big")
        if not (ARGON2_MEMORY_MIN <= memory_mib <= ARGON2_MEMORY_MAX
                and ARGON2_PASSES_MIN <= passes <= ARGON2_PASSES_MAX):
            raise QLEError()  # checked BEFORE running Argon2id (R-26)
        wrap_key = password_wrap_key2(password, salt, memory_mib, passes)
        try:
            return [unwrap_file_key2(wrap_key, data[30:body_len])], body_len
        except InvalidTag:
            return [], body_len
    raise QLEError()


def _decrypt_v2(data, seed, password, psk, sender):
    mode, flags = data[4], data[5]
    if flags & ~(FLAG_PSK | FLAG_SIGNED):
        raise QLEError()
    if bool(flags & FLAG_PSK) != (psk is not None):
        raise QLEError()
    if psk is not None and (len(psk) != PSK_LEN or not any(psk)):
        raise QLEError()
    if (seed is None) == (password is None):
        raise QLEError()  # exactly one credential
    signed = bool(flags & FLAG_SIGNED)
    if sender is not None and not signed:
        raise QLEError()
    candidates, body_len = _recover_file_key2(data, mode, seed, password)
    body = data[:body_len]
    stored_mac = data[body_len:body_len + MAC_LEN]
    end = len(data) - (SIG2_BLOCK_LEN if signed else 0)
    if end < body_len + MAC_LEN:
        raise QLEError()
    file_key = _agreed_file_key(candidates)
    mac, payload_key = file_keys2(file_key, psk, body)
    if not hmac.compare_digest(mac, stored_mac):
        raise QLEError()
    plaintext = open_payload(payload_key, data[body_len + MAC_LEN:end])
    if not signed:
        return plaintext, None
    signed_by = open_signature_block2(data[end:], file_key, psk, mac, plaintext)
    if sender is not None and not hmac.compare_digest(sender, signed_by):
        raise QLEError()  # also when `sender` is a version 1 key
    return plaintext, signed_by


def decrypt(data: bytes, **kwargs) -> bytes:
    """Like decrypt_verified, but returns only the plaintext."""
    return decrypt_verified(data, **kwargs)[0]


# ---- Minimal command line ----------------------------------------------------
USAGE = """usage:
  qle.py keygen SECRET_FILE            write a new secret key, print the public key
  qle.py pub SECRET_FILE               print the public key for a secret key
  qle.py sigpub SECRET_FILE            print the signing public key for a secret key
  qle.py pub1 SECRET_FILE              print the version 1 public key
  qle.py sigpub1 SECRET_FILE           print the version 1 signing public key
  qle.py encrypt PUBLIC_KEY IN OUT     encrypt IN to OUT for one recipient; a QLE1PUB_
                                       key gives a version 1 file, QLE2PUB_ version 2
  qle.py decrypt SECRET_FILE IN OUT    decrypt IN (version 1 or 2) to OUT
Public keys are version 2 unless the command ends in 1.
"""


def _write_new(path, data):
    """Create the file privately; never overwrite an existing one."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def main(argv):
    if len(argv) == 3 and argv[1] == "keygen":
        seed = os.urandom(32)
        fd = os.open(argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(encode_secret(seed) + "\n")
        print(encode_public(public_key(seed)))
    elif len(argv) == 3 and argv[1] in ("pub", "pub1"):
        version = 1 if argv[1] == "pub1" else 2
        print(encode_public(public_key(decode_secret(open(argv[2]).read()), version)))
    elif len(argv) == 3 and argv[1] in ("sigpub", "sigpub1"):
        version = 1 if argv[1] == "sigpub1" else 2
        print(encode_signing_public(
            signing_public_key(decode_secret(open(argv[2]).read()), version)))
    elif len(argv) == 5 and argv[1] == "encrypt":
        data = open(argv[3], "rb").read()
        pub = decode_public(argv[2])
        version = 1 if len(pub) == PUB_LEN else 2
        _write_new(argv[4], encrypt(data, recipients=[pub], version=version))
    elif len(argv) == 5 and argv[1] == "decrypt":
        seed = decode_secret(open(argv[2]).read())
        try:
            plain, signer = decrypt_verified(open(argv[3], "rb").read(), seed=seed)
        except QLEError:
            sys.exit("decryption failed")
        print("signed by a key with fingerprint " + fingerprint(signer) if signer
              else "not signed: nothing proves who sent this file", file=sys.stderr)
        _write_new(argv[4], plain)
    else:
        sys.exit(USAGE)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (OSError, ValueError) as error:
        # For example: the output file already exists, or the key text is malformed.
        sys.exit(f"qle.py: {error}")
