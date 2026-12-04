#!/usr/bin/env python3
"""QLE version 1 -- reference implementation.

Written for readability, not speed. It follows docs/SPEC.md section by section.
EXPERIMENTAL AND UNAUDITED: do not use to protect real data.

Requires: Python 3.10+, cryptography >= 50 (for ML-KEM-1024).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---- Constants (SPEC section 2) -------------------------------------------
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


# ---- Keys (SPEC section 3) -------------------------------------------------
def derive_keypair(seed: bytes):
    """32-byte seed -> (P-384 private key, ML-KEM-1024 private key)."""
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


def public_key(seed: bytes) -> bytes:
    """32-byte seed -> 1665-byte public key (P-384 point || ML-KEM-1024 key)."""
    ec_sk, kem_sk = derive_keypair(seed)
    return ec_public_bytes(ec_sk.public_key()) + kem_sk.public_key().public_bytes_raw()


def signing_key(seed: bytes):
    """32-byte seed -> ML-DSA-87 private key (SPEC section 3)."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(hkdf(seed, b"", b"QLE1 signing keygen", 32))


def signing_public_key(seed: bytes) -> bytes:
    """32-byte seed -> 2592-byte ML-DSA-87 public key."""
    return signing_key(seed).public_key().public_bytes_raw()


def fingerprint(key: bytes) -> str:
    """A short name for a public key or signing public key, for people to
    compare: the first 32 bytes of its SHA-384 hash, in lowercase hex."""
    return hashlib.sha384(key).digest()[:32].hex()


signing_fingerprint = fingerprint


def encode_signing_public(pub: bytes) -> str:
    return SIG_PREFIX + _b64(pub)


def decode_signing_public(text: str) -> bytes:
    text = text.strip(KEY_TEXT_SPACE)
    if not text.startswith(SIG_PREFIX):
        raise ValueError("not a QLE signing public key")
    pub = _unb64(text[len(SIG_PREFIX):])
    if len(pub) != SIG_PK_LEN:
        raise ValueError("bad signing public key length")
    mldsa.MLDSA87PublicKey.from_public_bytes(pub)
    return pub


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
    return PUB_PREFIX + _b64(pub)


def decode_public(text: str) -> bytes:
    text = text.strip(KEY_TEXT_SPACE)
    if not text.startswith(PUB_PREFIX):
        raise ValueError("not a QLE public key")
    pub = _unb64(text[len(PUB_PREFIX):])
    parse_public(pub)
    return pub


def encode_secret(seed: bytes) -> str:
    return SEC_PREFIX + _b64(seed)


def decode_secret(text: str) -> bytes:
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
    if len(pub) != PUB_LEN:
        raise ValueError("bad public key length")
    ec_pk = parse_ec_point(pub[:EC_PK_LEN])
    kem_pk = mlkem.MLKEM1024PublicKey.from_public_bytes(pub[EC_PK_LEN:])
    return ec_pk, kem_pk


# ---- Key schedule (SPEC section 5) ----------------------------------------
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
    """Key that encrypts the signature block (SPEC section 9)."""
    prk = hkdf_extract(psk if psk else b"", file_key)
    return hkdf_expand(prk, b"QLE1 signature key" + mac, 32)


# ---- Sender signature (SPEC section 9) ---------------------------------------
def content_root(plaintext: bytes) -> bytes:
    """SHA-384 over the SHA-384 of each plaintext chunk, in order."""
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


# ---- Payload (SPEC section 6) ----------------------------------------------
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


# ---- Encrypt (SPEC section 7) ----------------------------------------------
def _check_psk(psk):
    # HKDF pads its salt with zeros, so an all-zero key would equal no key (R-38).
    if psk is not None and (len(psk) != PSK_LEN or not any(psk)):
        raise ValueError("pre-shared key must be exactly 32 bytes and not all zero")


def password_ok(password: bytes) -> bool:
    """1 to 128 bytes, no zero byte (rule R-27a)."""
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
            psk: bytes | None = None, iterations: int = PBKDF2_DEFAULT,
            signer: bytes | None = None) -> bytes:
    """`signer` is the sender's 32-byte secret seed; if given, the file is signed."""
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


# ---- Decrypt (SPEC section 8) ----------------------------------------------
def _recover_file_key(data, mode, seed, password):
    """-> (file key candidates, header body length)."""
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
    """-> (plaintext, sender signing public key or None).

    If the file is signed, the signature is always verified. If `sender` (an
    ML-DSA-87 public key) is given, the file must be signed by exactly that key.
    """
    try:
        if len(data) < 6 or data[:4] != MAGIC:
            raise QLEError()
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
        for file_key in candidates:
            mac, payload_key = file_keys(file_key, psk, body)
            if hmac.compare_digest(mac, stored_mac):
                plaintext = open_payload(payload_key, data[body_len + MAC_LEN:end])
                if not signed:
                    return plaintext, None
                signed_by = open_signature_block(data[end:], file_key, psk, mac, plaintext)
                if sender is not None and not hmac.compare_digest(sender, signed_by):
                    raise QLEError()
                return plaintext, signed_by
        raise QLEError()
    except (InvalidTag, ValueError, QLEError):
        raise QLEError("decryption failed") from None


def decrypt(data: bytes, **kwargs) -> bytes:
    """Like decrypt_verified, but returns only the plaintext."""
    return decrypt_verified(data, **kwargs)[0]


# ---- Minimal command line ----------------------------------------------------
USAGE = """usage:
  qle.py keygen SECRET_FILE            write a new secret key, print the public key
  qle.py pub SECRET_FILE               print the public key for a secret key
  qle.py sigpub SECRET_FILE            print the signing public key for a secret key
  qle.py encrypt PUBLIC_KEY IN OUT     encrypt IN to OUT for one recipient
  qle.py decrypt SECRET_FILE IN OUT    decrypt IN to OUT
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
    elif len(argv) == 3 and argv[1] == "pub":
        print(encode_public(public_key(decode_secret(open(argv[2]).read()))))
    elif len(argv) == 3 and argv[1] == "sigpub":
        print(encode_signing_public(signing_public_key(decode_secret(open(argv[2]).read()))))
    elif len(argv) == 5 and argv[1] == "encrypt":
        data = open(argv[3], "rb").read()
        _write_new(argv[4], encrypt(data, recipients=[decode_public(argv[2])]))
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
