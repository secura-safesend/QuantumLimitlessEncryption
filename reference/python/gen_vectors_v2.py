#!/usr/bin/env python3
"""Generate the QLE version 2 test vectors in ../../vectors/v2 (docs/SPEC.md section 13).

manifest.json has the fields of the version 1 manifest (docs/SPEC-V1.md section 11)
and one more list, `signing_public_keys`: binary signing public keys that a reader
must accept or reject. Every invalid file is consistent except for the one thing
it tests: header MACs, payloads and signature blocks are recomputed from the file
key wherever a change would otherwise break them, so only the rule under test can
reject the file. The generator checks this for the subtle cases by opening each
file with that one rule switched off. Each case's note says what a correct reader
must do.

This rewrites the whole folder; gen_added_vectors_v2.py then adds the vectors that
came out of review, so run it next. Encryption and signing use fresh randomness, so
re-running this produces different, equally valid files; the committed vectors are
the canonical ones. A run takes under
a minute and briefly needs 2 GiB of memory (one Argon2id run with 2049 MiB).
"""
import hashlib
import json
import os
import pathlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed, decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import frodokem
import qle

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "v2"
OUT.mkdir(parents=True, exist_ok=True)
for stale in OUT.glob("*.qle"):
    stale.unlink()

SEED_A = bytes(range(32))
SEED_B = bytes(range(32, 64))
SEED_C = bytes(range(64, 96))  # never a recipient
PUB_A, PUB_B = qle.public_key(SEED_A), qle.public_key(SEED_B)
SIG_A, SIG_B, SIG_C = (qle.signing_public_key(s) for s in (SEED_A, SEED_B, SEED_C))
MLDSA_B, ECDSA_B = qle.signing_keys2(SEED_B)
MLDSA_C, ECDSA_C = qle.signing_keys2(SEED_C)
PSK = bytes(range(100, 132))
PASSWORD = b"correct horse battery staple"
MEMORY, PASSES = qle.ARGON2_MEMORY_MIN, qle.ARGON2_PASSES_MIN  # 256 MiB, 1 pass: fast to check
N = qle.P384_N
P = 2**384 - 2**128 - 2**96 + 2**32 - 1  # the P-384 field prime
ZERO = b"\x00" * 12
H = 8 + qle.STANZA2_LEN       # header body length for one recipient
OFF_KEM = qle.EC_PK_LEN       # offsets inside a stanza
OFF_FRODO = OFF_KEM + qle.KEM_CT_LEN
OFF_WRAP = OFF_FRODO + qle.FRODO_CT_LEN
SL = qle.SIG_LEN              # where the ECDSA part starts in a composite signature
SPK = qle.SIG_PK_LEN          # where the ECDSA key starts in a signing public key


def pattern(n):
    return bytes(i % 251 for i in range(n))


def flip(data, offset):
    b = bytearray(data)
    b[offset] ^= 0x01
    return bytes(b)


def sha384(data):
    return hashlib.sha384(data).digest()


cases = []


def add(name, data, expect, note, *, seed=None, password=None, psk=None,
        expect_sender=None, signed_by=None):
    """expect is the plaintext, or None when decryption must fail.
    expect_sender: seed whose signing key the reader requires. signed_by: seed
    of the key a successful reader must report (None for an unsigned file)."""
    (OUT / f"{name}.qle").write_bytes(data)
    sender = qle.signing_public_key(expect_sender) if expect_sender else None
    try:
        got, who = qle.decrypt_verified(data, seed=seed, password=password, psk=psk, sender=sender)
    except qle.QLEError:
        got, who = None, None
    assert got == expect, name
    assert who == (qle.signing_public_key(signed_by) if signed_by else None), name
    cases.append({
        "name": name,
        "file": f"{name}.qle",
        "note": note,
        "seed": seed.hex() if seed else None,
        "password": password.decode() if password is not None else None,  # may contain U+0000
        "psk": psk.hex() if psk is not None else None,
        "expect_sender": expect_sender.hex() if expect_sender else None,
        "signed_by": signed_by.hex() if signed_by else None,
        "valid": expect is not None,
        "plaintext_len": len(expect) if expect is not None else None,
        "plaintext_sha256": hashlib.sha256(expect).hexdigest() if expect is not None else None,
    })


# ---- Building files by hand ---------------------------------------------------------
def header(stanzas, *, flags=0, count=None, magic=qle.MAGIC2, mode=qle.MODE_RECIPIENT):
    n = len(stanzas) if count is None else count
    return magic + bytes([mode, flags]) + n.to_bytes(2, "big") + b"".join(stanzas)


def seal(body, file_key, plaintext, *, psk=None, payload_fn=None):
    """Header body -> whole file, with the header MAC and payload computed from the file key."""
    mac, payload_key = qle.file_keys2(file_key, psk, body)
    return body + mac + (payload_fn or qle.seal_payload)(payload_key, plaintext)


def recipient_file(plaintext, *, flags=0, psk=None, count=None, stanza_edit=None,
                   payload_fn=None, magic=qle.MAGIC2, mode=qle.MODE_RECIPIENT):
    """A recipient-mode file for PUB_A, with optional defects; the MAC always fits."""
    file_key = os.urandom(32)
    stanza = qle.make_stanza2(PUB_A, file_key)
    if stanza_edit:
        stanza = stanza_edit(stanza)
    body = header([stanza], flags=flags, count=count, magic=magic, mode=mode)
    return seal(body, file_key, plaintext, psk=psk, payload_fn=payload_fn)


def password_file(plaintext, *, memory=MEMORY, passes=PASSES, kdf=None, password=PASSWORD,
                  psk=None, salt_edit=None):
    """A password-mode file whose header says (memory, passes). The file key is
    wrapped under Argon2id run with kdf = (memory MiB, passes), by default the
    header's own values. The header MAC always fits."""
    file_key, salt = os.urandom(32), os.urandom(qle.SALT_LEN)
    wrap_key = qle.password_wrap_key2(password, salt, *(kdf or (memory, passes)))
    if salt_edit:
        salt = salt_edit(salt)
    body = (qle.MAGIC2 + bytes([qle.MODE_PASSWORD, qle.FLAG_PSK if psk else 0]) + salt
            + memory.to_bytes(4, "big") + passes.to_bytes(4, "big")
            + qle.wrap_file_key2(wrap_key, file_key))
    return seal(body, file_key, plaintext, psk=psk)


def lenient_open(data, *, seed=None, password=None, psk=None, kdf=None, hybrid_ok=False):
    """Open a version 2 file the way a reader WITHOUT the rule under test would:
    no checks of the magic, mode, flags, recipient count, Argon2id ranges or
    password rules, and (with hybrid_ok) an ephemeral key in SEC 1 hybrid form
    accepted. -> plaintext or None. Used only to show that an invalid vector is
    otherwise fully consistent."""
    if seed is not None:
        count = int.from_bytes(data[6:8], "big")
        body_len = 8 + count * qle.STANZA2_LEN
        ec_sk, kem_sk, frodo_pk, frodo_sk = qle.derive_keypair2(seed)
        my_pub = qle.public_key(seed)
        candidates = []
        for i in range(count):
            s = data[8 + i * qle.STANZA2_LEN:8 + (i + 1) * qle.STANZA2_LEN]
            eph, kem_ct = s[:OFF_KEM], s[OFF_KEM:OFF_FRODO]
            frodo_ct, wrapped = s[OFF_FRODO:OFF_WRAP], s[OFF_WRAP:]
            point = b"\x04" + eph[1:] if hybrid_ok and eph[0] in (6, 7) else eph
            try:
                ss_ecdh = ec_sk.exchange(ec.ECDH(), qle.parse_ec_point(point))
            except ValueError:
                continue
            wrap_key = qle.recipient_wrap_key2(ss_ecdh, kem_sk.decapsulate(kem_ct),
                                               frodokem.decaps(frodo_sk, frodo_ct),
                                               eph, kem_ct, frodo_ct, my_pub)
            try:
                candidates.append(qle.unwrap_file_key2(wrap_key, wrapped))
            except Exception:
                continue
    else:
        body_len = qle.PASSWORD_HEADER2_LEN
        memory, passes = kdf or (int.from_bytes(data[22:26], "big"), int.from_bytes(data[26:30], "big"))
        wrap_key = qle.password_wrap_key2(password, data[6:22], memory, passes)
        try:
            candidates = [qle.unwrap_file_key2(wrap_key, data[30:78])]
        except Exception:
            candidates = []
    end = len(data) - (qle.SIG2_BLOCK_LEN if data[5] & qle.FLAG_SIGNED else 0)
    for file_key in candidates:
        mac, payload_key = qle.file_keys2(file_key, psk, data[:body_len])
        if mac == data[body_len:body_len + qle.MAC_LEN]:
            return qle.open_payload(payload_key, data[body_len + qle.MAC_LEN:end])
    return None


# ---- Valid files ------------------------------------------------------------------------
msg = b"QLE test vector: hello, world."
add("ok-recipient-short", qle.encrypt(msg, recipients=[PUB_A]), msg,
    "one recipient, short message: a reader must decrypt it", seed=SEED_A)
add("ok-recipient-empty", qle.encrypt(b"", recipients=[PUB_A]), b"",
    "empty plaintext: a single empty final chunk", seed=SEED_A)
add("ok-recipient-one-full-chunk", qle.encrypt(pattern(65536), recipients=[PUB_A]),
    pattern(65536), "exactly one full chunk, which is also the final chunk", seed=SEED_A)
add("ok-recipient-three-chunks", qle.encrypt(pattern(140000), recipients=[PUB_A]),
    pattern(140000), "three chunks; plaintext byte i is i mod 251", seed=SEED_A)
two = qle.encrypt(msg, recipients=[PUB_A, PUB_B])
add("ok-two-recipients-first", two, msg, "two recipients, decrypt as the first", seed=SEED_A)
add("ok-two-recipients-second", two, msg,
    "same bytes, decrypt as the second: the first stanza must be skipped", seed=SEED_B)
add("ok-recipient-psk", qle.encrypt(msg, recipients=[PUB_A], psk=PSK), msg,
    "recipient mode with a pre-shared key", seed=SEED_A, psk=PSK)
add("ok-password", qle.encrypt(msg, password=PASSWORD, memory_mib=MEMORY, passes=PASSES), msg,
    "password mode, Argon2id with the minimum parameters (256 MiB, 1 pass)", password=PASSWORD)
add("ok-password-psk",
    qle.encrypt(msg, password=PASSWORD, psk=PSK, memory_mib=MEMORY, passes=PASSES), msg,
    "password mode with a pre-shared key (256 MiB, 1 pass)", password=PASSWORD, psk=PSK)
max_pw = (PASSWORD + b" ") * 4 + b"x" * 12
assert len(max_pw) == qle.PASSWORD_MAX
add("ok-password-max-length",
    qle.encrypt(msg, password=max_pw, memory_mib=MEMORY, passes=PASSES), msg,
    "password of exactly 128 bytes, the longest allowed (256 MiB, 1 pass)", password=max_pw)


def first_stanza_garbage():
    file_key = os.urandom(32)
    body = header([os.urandom(qle.STANZA2_LEN), qle.make_stanza2(PUB_A, file_key)])
    return seal(body, file_key, msg)


add("ok-first-stanza-invalid", first_stanza_garbage(), msg,
    "two stanzas; the first is random bytes and must be skipped, not fatal", seed=SEED_A)

# ---- Files that MUST be rejected: structure and recipients --------------------------------
good = qle.encrypt(pattern(140000), recipients=[PUB_A])
PO = H + qle.MAC_LEN      # payload offset
C = qle.CHUNK + qle.TAG
add("bad-wrong-key", good, None, "valid file, but the key is not a recipient: reject", seed=SEED_C)
data = recipient_file(msg, magic=b"PLE2")
assert lenient_open(data, seed=SEED_A) == msg
add("bad-magic", data, None,
    "magic 'PLE2' (one bit of 'QLE2' flipped) on a version 2 body, header MAC recomputed: "
    "reject", seed=SEED_A)
for name, magic in (("bad-magic-qle1", b"QLE1"), ("bad-magic-qle3", b"QLE3")):
    data = recipient_file(msg, magic=magic)
    assert lenient_open(data, seed=SEED_A) == msg
    add(name, data, None,
        f"a version 2 body under the magic {magic.decode()}, header MAC recomputed with the "
        "version 2 key schedule: the magic selects the version and there is no fallback, so a "
        "reader must reject it", seed=SEED_A)
data = recipient_file(msg, mode=0x03)
assert lenient_open(data, seed=SEED_A) == msg
add("bad-mode", data, None, "unknown mode byte 0x03, header MAC recomputed: reject", seed=SEED_A)
data = recipient_file(msg, flags=0x04)
assert lenient_open(data, seed=SEED_A) == msg
add("bad-unknown-flag", data, None,
    "reserved flag bit 0x04 set, header MAC recomputed: reject unknown flag bits", seed=SEED_A)
add("bad-count-zero", recipient_file(msg, count=0), None,
    "recipient count of zero (one stanza follows; header MAC computed over the whole header): "
    "reject", seed=SEED_A)


def too_many_recipients():
    """1025 stanzas: the first valid, the other 1024 all zero bytes (invalid points,
    which a reader would skip), with a correct header MAC."""
    file_key = os.urandom(32)
    stanzas = [qle.make_stanza2(PUB_A, file_key)] + [bytes(qle.STANZA2_LEN)] * 1024
    return seal(header(stanzas), file_key, msg)


data = too_many_recipients()
assert lenient_open(data, seed=SEED_A) == msg
add("bad-count-too-large", data, None,
    "1025 recipients; the first stanza and the header MAC are correct and the other stanzas "
    "are zero bytes: a reader must reject the count before reading any stanza", seed=SEED_A)
add("bad-ephemeral-key", recipient_file(msg, stanza_edit=lambda s: flip(s, 20)), None,
    "one bit of the ephemeral P-384 point flipped, so it is not on the curve; header MAC "
    "recomputed: the stanza must be skipped, so no file key is found: reject", seed=SEED_A)


def hybrid_point_stanza(file_key):
    """Ephemeral key with prefix 0x06/0x07 (SEC 1 hybrid form). The wrap key is
    bound to those exact bytes, so only the 'must start with 0x04' rule rejects it."""
    ec_pk, kem_pk, frodo_pk = qle.parse_public2(PUB_A)
    eph = ec.derive_private_key(qle.scalar(os.urandom(56)), ec.SECP384R1())
    eph_pk = qle.ec_public_bytes(eph.public_key())
    eph_pk = bytes([0x06 | (eph_pk[-1] & 1)]) + eph_pk[1:]
    ss_kem, kem_ct = kem_pk.encapsulate()
    frodo_ct, ss_frodo = frodokem.encaps(frodo_pk, os.urandom(32), os.urandom(64))
    wrap_key = qle.recipient_wrap_key2(eph.exchange(ec.ECDH(), ec_pk), ss_kem, ss_frodo,
                                       eph_pk, kem_ct, frodo_ct, PUB_A)
    return eph_pk + kem_ct + frodo_ct + qle.wrap_file_key2(wrap_key, file_key)


file_key = os.urandom(32)
data = seal(header([hybrid_point_stanza(file_key)]), file_key, msg)
assert lenient_open(data, seed=SEED_A, hybrid_ok=True) == msg
add("bad-point-not-uncompressed", data, None,
    "ephemeral key in SEC 1 hybrid form (prefix 0x06/0x07); otherwise fully consistent: "
    "only the uncompressed form (0x04) is valid, so the stanza must be skipped: reject",
    seed=SEED_A)
add("bad-kem-ciphertext", recipient_file(msg, stanza_edit=lambda s: flip(s, OFF_KEM + 500)), None,
    "one bit of the ML-KEM ciphertext flipped, header MAC recomputed: implicit rejection "
    "gives another shared secret, the stanza does not unwrap: reject", seed=SEED_A)
add("bad-frodo-ciphertext",
    recipient_file(msg, stanza_edit=lambda s: flip(s, OFF_FRODO + 1000)), None,
    "one bit of the FrodoKEM ciphertext (c1) flipped, header MAC recomputed: the shared "
    "secret and the wrap key both depend on the whole ciphertext, so the stanza does not "
    "unwrap, whatever decapsulation returns: reject. FrodoKEM's own check of the "
    "ciphertext is tested by bad-frodo-c2", seed=SEED_A)
add("bad-frodo-salt",
    recipient_file(msg, stanza_edit=lambda s: flip(s, OFF_WRAP - 10)), None,
    "one bit of the salt at the end of the FrodoKEM ciphertext flipped, header MAC "
    "recomputed: the shared secret and the wrap key both depend on the whole ciphertext, "
    "so the stanza does not unwrap, whatever decapsulation returns: reject. FrodoKEM's "
    "own check of the ciphertext is tested by bad-frodo-c2", seed=SEED_A)
add("bad-wrapped-key", recipient_file(msg, stanza_edit=lambda s: flip(s, OFF_WRAP + 5)), None,
    "wrapped file key altered, header MAC recomputed: the unwrap fails: reject", seed=SEED_A)
add("bad-header-mac", flip(good, H + 5), None, "header MAC altered: reject", seed=SEED_A)
add("bad-chunk-ciphertext", flip(good, PO + 1000), None, "first chunk altered: reject", seed=SEED_A)
add("bad-chunk-tag", flip(good, len(good) - 1), None, "last chunk tag altered: reject", seed=SEED_A)
add("bad-truncated-at-chunk", good[:PO + 2 * C], None,
    "final chunk removed (truncation at a chunk boundary): reject", seed=SEED_A)
add("bad-truncated-mid-chunk", good[:-5], None, "last five bytes removed: reject", seed=SEED_A)
add("bad-chunks-swapped", good[:PO] + good[PO + C:PO + 2 * C] + good[PO:PO + C] + good[PO + 2 * C:],
    None, "first two chunks swapped: reject", seed=SEED_A)
add("bad-chunk-duplicated", good[:PO + C] + good[PO:], None, "first chunk repeated: reject",
    seed=SEED_A)
add("bad-trailing-data", good + b"\x00", None, "one extra byte after the final chunk: reject",
    seed=SEED_A)
add("bad-no-payload", good[:PO], None, "header only, no chunks: reject", seed=SEED_A)


def empty_final_after_full(key, plaintext):
    a = AESGCM(key)
    return (a.encrypt(qle.chunk_nonce(0, False), plaintext, None)
            + a.encrypt(qle.chunk_nonce(1, True), b"", None))


add("bad-empty-final-chunk", recipient_file(pattern(65536), payload_fn=empty_final_after_full),
    None, "full chunk followed by an empty final chunk (correctly keyed, still illegal): reject",
    seed=SEED_A)


def missing_final_flag(key, plaintext):
    return AESGCM(key).encrypt(qle.chunk_nonce(0, False), plaintext, None)


add("bad-missing-final-flag", recipient_file(msg, payload_fn=missing_final_flag), None,
    "only chunk sealed without the final flag: reject", seed=SEED_A)

# ---- Pre-shared keys --------------------------------------------------------------------
psk_file = qle.encrypt(msg, recipients=[PUB_A], psk=PSK)
add("bad-psk-missing", psk_file, None, "file needs a pre-shared key, none supplied: reject",
    seed=SEED_A)
add("bad-psk-wrong", psk_file, None,
    "wrong pre-shared key: the right one with its last bit flipped: reject",
    seed=SEED_A, psk=PSK[:-1] + bytes([PSK[-1] ^ 1]))
add("bad-psk-zero-padded", psk_file, None,
    "correct pre-shared key with one zero byte appended (33 bytes); wrong length: reject",
    seed=SEED_A, psk=PSK + b"\x00")
add("bad-psk-unexpected", qle.encrypt(msg, recipients=[PUB_A]), None,
    "pre-shared key supplied but the file does not use one: reject", seed=SEED_A, psk=PSK)
data = recipient_file(b"zero key", flags=qle.FLAG_PSK, psk=bytes(32))
assert lenient_open(data, seed=SEED_A, psk=bytes(32)) == b"zero key"
add("bad-psk-all-zero", data, None,
    "consistent file made with a pre-shared key of 32 zero bytes, opened with that key: HKDF "
    "treats it exactly like no key, so readers and writers must refuse it", seed=SEED_A,
    psk=bytes(32))

# ---- Passwords --------------------------------------------------------------------------
pw_file = qle.encrypt(msg, password=PASSWORD, memory_mib=MEMORY, passes=PASSES)
add("bad-password-wrong", pw_file, None, "wrong password: reject", password=b"incorrect")
zero_pw = PASSWORD + b"\x00"
data = password_file(msg, password=zero_pw)
assert lenient_open(data, password=zero_pw) == msg
add("bad-password-trailing-zero", data, None,
    "file made by hand with Argon2id over the password followed by a zero byte, opened with "
    "that same password: otherwise fully consistent, but passwords may not contain a zero "
    "byte, so a reader must refuse the password", password=zero_pw)
long_pw = (PASSWORD + b" ") * 4 + b"x" * 13
assert len(long_pw) == 129
data = password_file(msg, password=long_pw)
assert lenient_open(data, password=long_pw) == msg
add("bad-password-too-long", data, None,
    "file made by hand with Argon2id over a 129-byte password, opened with it: otherwise fully "
    "consistent, but passwords are 1 to 128 bytes, so a reader must refuse the password",
    password=long_pw)
add("bad-password-salt", password_file(msg, salt_edit=lambda s: flip(s, 3)), None,
    "salt altered after the key was wrapped, header MAC recomputed: the unwrap fails: reject",
    password=PASSWORD)
for name, memory, passes, kdf, why in (
        ("bad-password-memory-low", 255, 1, None,
         "Argon2id memory 255 MiB, one below the minimum; the file key really is wrapped under "
         "Argon2id with 255 MiB and 1 pass"),
        ("bad-password-memory-high", 2049, 1, None,
         "Argon2id memory 2049 MiB, one above the maximum; the file key really is wrapped under "
         "Argon2id with 2049 MiB and 1 pass"),
        ("bad-password-memory-overflow", 2**22 + 256, 1, (256, 1),
         "Argon2id memory 4194560 MiB (2^22 + 256), whose size in KiB wraps to 256 MiB in 32-bit "
         "arithmetic; the file key is wrapped under Argon2id with 256 MiB and 1 pass, so a "
         "reader that multiplies before checking would decrypt it"),
        ("bad-password-passes-zero", 256, 0, (256, 1),
         "Argon2id passes 0, below the minimum; Argon2id is undefined for 0 passes, so the file "
         "key is wrapped with 1 pass, which a reader that rounds 0 up to 1 would accept"),
        ("bad-password-passes-high", 256, 5, None,
         "Argon2id passes 5, one above the maximum; the file key really is wrapped under "
         "Argon2id with 256 MiB and 5 passes")):
    data = password_file(msg, memory=memory, passes=passes, kdf=kdf)
    assert lenient_open(data, password=PASSWORD, kdf=kdf) == msg
    add(name, data, None,
        why + "; header MAC correct. A reader must reject the value before running Argon2id",
        password=PASSWORD)

# ---- The wrong kind or number of credentials ----------------------------------------------
add("bad-password-for-recipient-file", qle.encrypt(msg, recipients=[PUB_A]), None,
    "recipient-mode file opened with a password: reject", password=PASSWORD)
add("bad-key-for-password-file", pw_file, None,
    "password-mode file opened with a secret key: reject", seed=SEED_A)
add("bad-two-credentials", pw_file, None,
    "password-mode file opened with the right password AND a secret key: the caller must "
    "supply exactly one credential: reject", seed=SEED_A, password=PASSWORD)

# ---- Signed files that MUST be accepted ----------------------------------------------------
smsg = b"QLE test vector: a signed message."
short = qle.encrypt(smsg, recipients=[PUB_A], signer=SEED_B)
add("sig-ok-short", short, smsg, "signed by B; reader does not name a sender; must report B",
    seed=SEED_A, signed_by=SEED_B)
add("sig-ok-short-expected", short, smsg, "same bytes; reader requires sender B",
    seed=SEED_A, expect_sender=SEED_B, signed_by=SEED_B)
add("sig-ok-empty", qle.encrypt(b"", recipients=[PUB_A], signer=SEED_B), b"",
    "signed empty plaintext", seed=SEED_A, expect_sender=SEED_B, signed_by=SEED_B)
add("sig-ok-one-full-chunk", qle.encrypt(pattern(65536), recipients=[PUB_A], signer=SEED_B),
    pattern(65536), "signed, exactly one full chunk", seed=SEED_A, expect_sender=SEED_B,
    signed_by=SEED_B)
three = qle.encrypt(pattern(140000), recipients=[PUB_A, PUB_B], signer=SEED_C)
add("sig-ok-three-chunks", three, pattern(140000),
    "signed by C, three chunks, two recipients; read as A", seed=SEED_A, expect_sender=SEED_C,
    signed_by=SEED_C)
add("sig-ok-three-chunks-second", three, pattern(140000), "same bytes; read as B",
    seed=SEED_B, expect_sender=SEED_C, signed_by=SEED_C)
add("sig-ok-self", qle.encrypt(smsg, recipients=[PUB_A], signer=SEED_A), smsg,
    "signed with the recipient's own key", seed=SEED_A, expect_sender=SEED_A, signed_by=SEED_A)
add("sig-ok-psk", qle.encrypt(smsg, recipients=[PUB_A], psk=PSK, signer=SEED_B), smsg,
    "signed, with a pre-shared key", seed=SEED_A, psk=PSK, expect_sender=SEED_B, signed_by=SEED_B)
add("sig-ok-password",
    qle.encrypt(smsg, password=PASSWORD, memory_mib=MEMORY, passes=PASSES, signer=SEED_B), smsg,
    "signed, password mode (256 MiB, 1 pass)", password=PASSWORD, expect_sender=SEED_B,
    signed_by=SEED_B)

# ---- Signed files that MUST be rejected: the version 1 set ----------------------------------
BLOCK = qle.SIG2_BLOCK_LEN
add("sig-bad-wrong-sender", short, None, "valid signature by B, but the reader requires C: reject",
    seed=SEED_A, expect_sender=SEED_C)
add("sig-bad-unsigned-expected", qle.encrypt(smsg, recipients=[PUB_A]), None,
    "unsigned file, but the reader requires a sender (the file has no signature to check): "
    "reject", seed=SEED_A, expect_sender=SEED_B)
add("sig-bad-block-flipped", flip(short, len(short) - 100), None,
    "one bit of the encrypted signature block altered: reject", seed=SEED_A)
# These five, sig-bad-flag-set-no-block and sig-bad-v1-block are refused before any
# signature is checked; each note says by what.
add("sig-bad-block-missing", short[:-BLOCK], None,
    "signature block removed: the file is then too short to hold a signature block, so a "
    "reader refuses it before any MAC or signature is checked: reject", seed=SEED_A)
add("sig-bad-block-truncated", short[:-1], None,
    "last byte of the signature block removed: a reader takes the last 7428 bytes as the "
    "block, so the payload's final chunk loses a byte and fails before any signature is "
    "checked: reject", seed=SEED_A)
add("sig-bad-trailing-byte", short + b"\x00", None,
    "one byte appended after the signature block: a reader takes the last 7428 bytes as the "
    "block, so the payload's final chunk gains a byte and fails before any signature is "
    "checked: reject", seed=SEED_A)
add("sig-bad-flag-cleared", short[:5] + b"\x00" + short[6:], None,
    "signed flag cleared in the header by someone without the file key: the header MAC "
    "covers the flag, so it fails before any signature is checked: reject", seed=SEED_A)
add("sig-bad-flag-cleared-block-removed", short[:5] + b"\x00" + short[6:-BLOCK], None,
    "signed flag cleared and block removed by an outsider, an attempt to strip the signature: "
    "the header MAC covers the flag, so it fails before any signature is checked: reject",
    seed=SEED_A)
file_key = os.urandom(32)
body = header([qle.make_stanza2(PUB_A, file_key)], flags=qle.FLAG_SIGNED)
add("sig-bad-flag-set-no-block", seal(body, file_key, pattern(20000)), None,
    "signed flag set with a correct header MAC, but no signature block: a reader takes the "
    "payload's last 7428 bytes as the block, so the payload fails before any signature is "
    "checked: reject", seed=SEED_A)
other = qle.encrypt(smsg, recipients=[PUB_A], signer=SEED_B)
add("sig-bad-block-moved", short[:-BLOCK] + other[-BLOCK:], None,
    "the signature block of another file, signed by B with the same content for the same "
    "recipient, moved onto this one: it is encrypted under the other file's keys and signs "
    "the other header MAC: reject", seed=SEED_A)


def parts(data, seed, psk=None):
    """-> (file key, header body, MAC, payload, signature block) of a signed file."""
    candidates, body_len = qle._recover_file_key2(data, data[4], seed, None)
    body = data[:body_len]
    for file_key in candidates:
        mac, _ = qle.file_keys2(file_key, psk, body)
        if mac == data[body_len:body_len + qle.MAC_LEN]:
            return file_key, body, mac, data[body_len + qle.MAC_LEN:-BLOCK], data[-BLOCK:]
    raise AssertionError


def reseal(data, edit, seed=SEED_A):
    """Decrypt the signature block, apply edit(signing public key, signature), and
    encrypt it again correctly, so only the signature checks can reject it."""
    file_key, body, mac, payload, block = parts(data, seed)
    key = qle.signature_key2(file_key, None, mac)
    inner = AESGCM(key).decrypt(ZERO, block, b"QLE2 signature block")
    pub, sig = edit(inner[:qle.SIG2_PK_LEN], inner[qle.SIG2_PK_LEN:])
    assert len(pub) == qle.SIG2_PK_LEN and len(sig) == qle.SIG2_LEN
    return body + mac + payload + qle.seal_signature2(key, pub, sig)


file_key, _, MAC, _, block = parts(short, SEED_A)
inner = AESGCM(qle.signature_key2(file_key, None, MAC)).decrypt(ZERO, block, b"QLE2 signature block")
SIG = inner[qle.SIG2_PK_LEN:]                    # B's composite signature in `short`
R, S = int.from_bytes(SIG[SL:SL + 48], "big"), int.from_bytes(SIG[SL + 48:], "big")
ROOT = qle.content_root(smsg)
MESSAGE = qle.signed_message2(SIG_B, MAC, ROOT)  # what B signed
assert inner[:qle.SIG2_PK_LEN] == SIG_B and 1 <= S <= (N - 1) // 2


def composite(message, mldsa_sk=MLDSA_B, ecdsa_sk=ECDSA_B, context=qle.SIG2_CONTEXT):
    return mldsa_sk.sign(message, context) + qle.ecdsa_sign(ecdsa_sk, message)


def ecdsa_accepts(point, signature, digest):
    """Does plain ECDSA (no range or low-s rule) accept signature = r || s for digest?"""
    r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
    try:
        qle.parse_ec_point(point).verify(encode_dss_signature(r, s), digest,
                                         ec.ECDSA(Prehashed(hashes.SHA384())))
        return True
    except (InvalidSignature, ValueError):
        return False


def mldsa_accepts(pub, signature, message, context=qle.SIG2_CONTEXT):
    try:
        qle.mldsa.MLDSA87PublicKey.from_public_bytes(pub[:SPK]).verify(signature[:SL], message, context)
        return True
    except InvalidSignature:
        return False


def with_rs(r, s):
    return lambda pub, sig: (pub, sig[:SL] + r.to_bytes(48, "big") + s.to_bytes(48, "big"))


add("sig-bad-mldsa-bit", reseal(short, lambda pub, sig: (pub, flip(sig, 1000))), None,
    "block encrypted correctly, one bit of the ML-DSA-87 component altered; the ECDSA component "
    "is still valid. Both components must verify: reject", seed=SEED_A)
add("sig-bad-signer-key-swapped", reseal(short, lambda pub, sig: (SIG_C, sig)), None,
    "block encrypted correctly, signer's signing public key replaced with C's: reject",
    seed=SEED_A)
for name, context, what in (("sig-bad-context", b"", "an empty ML-DSA context string"),
                            ("sig-bad-context-qle1", b"QLE1", "the version 1 context string \"QLE1\"")):
    sig = composite(MESSAGE, context=context)
    assert mldsa_accepts(SIG_B, sig, MESSAGE, context)
    add(name, reseal(short, lambda pub, s, sig=sig: (pub, sig)), None,
        f"ML-DSA component made over the right message but with {what} instead of \"QLE2\"; "
        "the ECDSA component is valid: reject", seed=SEED_A)
for name, message, what in (
        ("sig-bad-label", sha384(SIG_B) + MAC + ROOT, "without the composite label"),
        ("sig-bad-v1-label", b"QLE1 signed file" + sha384(SIG_B) + MAC + ROOT,
         "with the version 1 label \"QLE1 signed file\" in place of the version 2 label"),
        ("sig-bad-no-key-hash", qle.SIGNED2_LABEL + MAC + ROOT,
         "without SHA-384 of the signing public key"),
        ("sig-bad-flat-hash", qle.signed_message2(SIG_B, MAC, sha384(smsg)),
         "with SHA-384 of the whole plaintext in place of the hash of chunk hashes")):
    sig = composite(message)
    assert mldsa_accepts(SIG_B, sig, message) and ecdsa_accepts(SIG_B[SPK:], sig[SL:], sha384(message))
    add(name, reseal(short, lambda pub, s, sig=sig: (pub, sig)), None,
        f"both components signed by B over a message {what}: reject", seed=SEED_A)

# A recipient who can decrypt the file knows every symmetric key in it. They must
# still not be able to change the content and keep the sender's signature.
file_key, body, mac, payload, block = parts(three, SEED_B)
_, payload_key = qle.file_keys2(file_key, None, body)
swapped = bytearray(pattern(140000))
swapped[70000] ^= 1
add("sig-bad-content-swapped", body + mac + qle.seal_payload(payload_key, bytes(swapped)) + block,
    None, "recipient B re-encrypted altered content under the file's own keys and kept C's "
    "signature block: reject", seed=SEED_A, expect_sender=SEED_C)
reordered = pattern(140000)[65536:131072] + pattern(140000)[:65536] + pattern(140000)[131072:]
add("sig-bad-chunks-reordered", body + mac + qle.seal_payload(payload_key, reordered) + block, None,
    "recipient B swapped the first two chunks of plaintext and re-encrypted; signature block "
    "kept: reject", seed=SEED_A, expect_sender=SEED_C)


def forwarded():
    """A decrypts a file signed by B, encrypts the same content to a new
    recipient, and re-encrypts B's public key and signature for the new file."""
    new_key = os.urandom(32)
    body = header([qle.make_stanza2(PUB_B, new_key)], flags=qle.FLAG_SIGNED)
    new_mac, payload_key = qle.file_keys2(new_key, None, body)
    return (body + new_mac + qle.seal_payload(payload_key, smsg)
            + qle.seal_signature2(qle.signature_key2(new_key, None, new_mac), SIG_B, SIG))


add("sig-bad-forwarded", forwarded(), None,
    "recipient A re-encrypted B's signed content and signature to a new recipient: the "
    "signature covers the original header, so it does not transfer: reject",
    seed=SEED_B, expect_sender=SEED_B)

# ---- The composite signature ----------------------------------------------------------------
add("sig-bad-ecdsa-bit", reseal(short, lambda pub, sig: (pub, flip(sig, SL + 20))), None,
    "block encrypted correctly, one bit of the ECDSA r altered; the ML-DSA component is "
    "still valid. Both components must verify: reject", seed=SEED_A)
assert ecdsa_accepts(SIG_B[SPK:], R.to_bytes(48, "big") + (N - S).to_bytes(48, "big"),
                     sha384(MESSAGE))
add("sig-bad-ecdsa-high-s", reseal(short, with_rs(R, N - S)), None,
    "ECDSA s replaced by n - s: a mathematically valid ECDSA signature, but only the low form "
    "s <= (n - 1) / 2 is accepted: reject", seed=SEED_A)
for name, r, s, what in (("sig-bad-ecdsa-r-zero", 0, S, "r = 0"),
                         ("sig-bad-ecdsa-s-zero", R, 0, "s = 0"),
                         ("sig-bad-ecdsa-r-n", N, S, "r = n"),
                         ("sig-bad-ecdsa-s-n", R, N, "s = n")):
    add(name, reseal(short, with_rs(r, s)), None,
        f"ECDSA {what}, outside [1, n - 1]; ML-DSA component valid: reject", seed=SEED_A)

point_b = SIG_B[SPK:]
off_curve = flip(point_b, 60)
try:
    qle.parse_ec_point(off_curve)
    raise AssertionError("off-curve point accepted")
except ValueError:
    pass
pub = SIG_B[:SPK] + off_curve
add("sig-bad-ecdsa-key-off-curve",
    reseal(short, lambda p, s: (pub, composite(qle.signed_message2(pub, MAC, ROOT)))), None,
    "the ECDSA public key in the block is not on the curve (one bit of y flipped); the block "
    "is correctly encrypted and both components are B's signatures over the message that "
    "binds this key, so the ML-DSA component verifies (no ECDSA signature can be valid for a "
    "point off the curve): the point check of section 3 must reject the key",
    seed=SEED_A)
hybrid = bytes([0x06 | (point_b[-1] & 1)]) + point_b[1:]
pub_h = SIG_B[:SPK] + hybrid
message = qle.signed_message2(pub_h, MAC, ROOT)
sig = composite(message)
assert mldsa_accepts(pub_h, sig, message) and ecdsa_accepts(point_b, sig[SL:], sha384(message))
add("sig-bad-ecdsa-key-hybrid", reseal(short, lambda p, s: (pub_h, sig)), None,
    "B's own ECDSA point written in SEC 1 hybrid form (prefix 0x06/0x07); B signed the message "
    "for this key with both components, which both verify for that point: only the "
    "uncompressed form is valid: reject", seed=SEED_A)

pub_x = SIG_B[:SPK] + SIG_C[SPK:]           # B's ML-DSA key with C's ECDSA key
message = qle.signed_message2(pub_x, MAC, ROOT)
sig = SIG[:SL] + qle.ecdsa_sign(ECDSA_C, message)
assert ecdsa_accepts(SIG_C[SPK:], sig[SL:], sha384(message))
assert mldsa_accepts(SIG_B, sig, MESSAGE) and not mldsa_accepts(SIG_B, sig, message)
add("sig-bad-ecdsa-half-replaced", reseal(short, lambda p, s: (pub_x, sig)), None,
    "B's ML-DSA key and B's original ML-DSA signature, paired with C's ECDSA key and a valid "
    "ECDSA signature by C over the message for that pair: the signed message binds the whole "
    "signing public key, so B's ML-DSA signature does not verify: reject", seed=SEED_A)
pub_y = SIG_C[:SPK] + SIG_B[SPK:]           # C's ML-DSA key with B's ECDSA key
message = qle.signed_message2(pub_y, MAC, ROOT)
sig_y = MLDSA_C.sign(message, qle.SIG2_CONTEXT) + SIG[SL:]
assert mldsa_accepts(pub_y, sig_y, message)
assert ecdsa_accepts(point_b, sig_y[SL:], sha384(MESSAGE))
assert not ecdsa_accepts(point_b, sig_y[SL:], sha384(message))
add("sig-bad-mldsa-half-replaced", reseal(short, lambda p, s: (pub_y, sig_y)), None,
    "C's ML-DSA key and a valid ML-DSA signature by C over the message for that pair, with B's "
    "ECDSA key and B's original ECDSA signature: B's ECDSA signature does not cover the new "
    "key, so it does not verify: reject", seed=SEED_A)
digest2 = sha384(sha384(MESSAGE))
r2, s2 = decode_dss_signature(ECDSA_B.sign(digest2, ec.ECDSA(Prehashed(hashes.SHA384()))))
s2 = min(s2, N - s2)
sig = SIG[:SL] + r2.to_bytes(48, "big") + s2.to_bytes(48, "big")
assert ecdsa_accepts(point_b, sig[SL:], digest2)
add("sig-bad-ecdsa-double-hash", reseal(short, lambda p, s: (SIG_B, sig)), None,
    "ECDSA component (low s) made over SHA-384(SHA-384(signed)), i.e. ECDSA with SHA-384 "
    "applied to the 48-byte digest a second time; ML-DSA component valid. The ECDSA input is "
    "SHA-384(signed), hashed once: reject", seed=SEED_A)


def v1_block_file():
    """A version 1 signature block (SPEC-V1 section 9: v1 labels, v1 key, ML-DSA
    only, 7235 bytes) by B, made for this version 2 file's header and content."""
    file_key, body, mac, payload, _ = parts(short, SEED_A)
    v1_sig = qle.signing_key(SEED_B).sign(qle.signed_message(mac, ROOT), qle.SIG_CONTEXT)
    v1_block = qle.seal_signature(qle.signature_key(file_key, None, mac),
                                  qle.signing_public_key(SEED_B, version=1), v1_sig)
    assert len(v1_block) == qle.SIG_BLOCK_LEN
    assert qle.open_signature_block(v1_block, file_key, None, mac, smsg) == \
        qle.signing_public_key(SEED_B, version=1)
    return body + mac + payload + v1_block


add("sig-bad-v1-block", v1_block_file(), None,
    "a version 2 file with the signed flag whose last bytes are a valid version 1 signature "
    "block (7235 bytes) by B for this header and content: a version 2 file needs a 7428-byte "
    "composite block, and this one is too short to hold it, so a reader refuses it before "
    "any MAC or signature is checked; there is no fallback to version 1: reject", seed=SEED_A)

# ---- What a recipient can do: remove the sender's signature ---------------------------------
original = b"Pay Bob 10."
signed = qle.encrypt(original, recipients=[PUB_A, PUB_B], signer=SEED_C)
candidates, body_len = qle._recover_file_key2(signed, signed[4], SEED_B, None)
file_key = next(k for k in candidates
                if qle.file_keys2(k, None, signed[:body_len])[0] == signed[body_len:body_len + qle.MAC_LEN])
body = signed[:5] + b"\x00" + signed[6:body_len]      # same stanzas, signed flag cleared
forged = b"Pay Bob 10000."
resealed = seal(body, file_key, forged)
add("ok-insider-removed-signature", resealed, forged,
    "recipient B rebuilt C's signed file as an unsigned one with different content. A reader "
    "that names no sender accepts it as an ordinary unsigned file: this is expected",
    seed=SEED_A)
add("bad-insider-removed-signature", resealed, None,
    "the same bytes, but the reader requires sender C: refused", seed=SEED_A, expect_sender=SEED_C)

# ---- Binary public keys and signing public keys ---------------------------------------------
public_keys, signing_public_keys, key_texts = [], [], []


def find_x0_point():
    """The P-384 point with x = 0 (it exists), in uncompressed form."""
    b = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
    y = pow(b, (P + 1) // 4, P)
    assert y * y % P == b
    return bytes(48), y.to_bytes(48, "big")


X0, Y0 = find_x0_point()
points = [  # (note, function: real 97-byte point -> test point, valid)
    ("with prefix 0x02", lambda pt: b"\x02" + pt[1:], False),
    ("in SEC 1 hybrid form (prefix 0x06 or 0x07)", lambda pt: bytes([0x06 | (pt[-1] & 1)]) + pt[1:], False),
    ("not on the curve (one bit of y flipped)", lambda pt: flip(pt, 60), False),
    ("with all-zero coordinates", lambda pt: b"\x04" + bytes(96), False),
    ("with x = 0, which is on the curve", lambda pt: b"\x04" + X0 + Y0, True),
    ("with x = 0 written as p, not reduced modulo p", lambda pt: b"\x04" + P.to_bytes(48, "big") + Y0, False),
]


def pk(note, data, valid):
    public_keys.append({"note": note, "public_key": data.hex(), "valid": valid})


def spk(note, data, valid):
    signing_public_keys.append({"note": note, "public_key": data.hex(), "valid": valid})


big_coeff = bytearray(PUB_A)
big_coeff[97:99] = b"\xff\xff"  # first 12-bit coefficient = 4095 >= q
pk("valid key", PUB_A, True)
pk("one byte short", PUB_A[:-1], False)
pk("one byte long", PUB_A + b"\x00", False)
pk("a version 1 public key (1665 bytes; version 2 keys have 23185)",
   qle.public_key(SEED_A, version=1), False)
for note, edit, valid in points:
    pk(f"P-384 point {note}", edit(PUB_A[:97]) + PUB_A[97:], valid)
pk("ML-KEM key with a coefficient not below q", bytes(big_coeff), False)
pk("FrodoKEM key of 21520 bytes 0xff: every byte string of that length is a valid FrodoKEM key",
   PUB_A[:97 + 1568] + b"\xff" * qle.FRODO_PK_LEN, True)

spk("valid signing public key", SIG_B, True)
spk("one byte short", SIG_B[:-1], False)
spk("one byte long", SIG_B + b"\x00", False)
spk("a version 1 signing public key (2592 bytes; version 2 keys have 2689)",
    qle.signing_public_key(SEED_B, version=1), False)
for note, edit, valid in points:
    spk(f"ECDSA point {note}", SIG_B[:SPK] + edit(SIG_B[SPK:]), valid)
spk("ML-DSA key of 2592 zero bytes: only its length is checked", bytes(SPK) + SIG_B[SPK:], True)
spk("the two halves in the wrong order (ECDSA point first)", SIG_B[SPK:] + SIG_B[:SPK], False)

# ---- Key texts -------------------------------------------------------------------------------
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
pub_text = qle.encode_public(PUB_A)
sig_text = qle.encode_signing_public(SIG_B)
sec_text = qle.encode_secret(SEED_A)


def txt(note, text, valid):
    key_texts.append({"note": note, "text": text, "valid": valid})


def non_canonical(text):
    """Set an unused trailing bit of the last base64url character."""
    out = text[:-1] + ALPHABET[ALPHABET.index(text[-1]) | 1]
    assert out != text
    return out


def standard_alphabet(prefix, text):
    body = text[len(prefix):]
    assert "-" in body or "_" in body
    return prefix + body.replace("-", "+").replace("_", "/")


txt("valid public key", pub_text, True)
txt("valid signing public key", sig_text, True)
txt("valid secret key (the secret key keeps the QLE1SEC_ prefix)", sec_text, True)
txt("public key surrounded by space, tab, CR and LF", " \t" + pub_text + "\r\n", True)
txt("signing public key surrounded by line feeds", "\n" + sig_text + "\n", True)
for kind, text, prefix, data in (("public key", pub_text, qle.PUB2_PREFIX, PUB_A),
                                 ("signing public key", sig_text, qle.SIG2_PREFIX, SIG_B)):
    txt(f"{kind} one byte short", prefix + qle._b64(data[:-1]), False)
    txt(f"{kind} with base64 padding", text + "==", False)
    txt(f"{kind} with non-canonical trailing bits", non_canonical(text), False)
    txt(f"{kind} in the standard base64 alphabet (+ and /)", standard_alphabet(prefix, text), False)
    txt(f"{kind} with a space inside", text[:40] + " " + text[40:], False)
    txt(f"{kind} with a line feed inside", text[:100] + "\n" + text[100:], False)
txt("public key followed by a no-break space (U+00A0)", pub_text + "\u00a0", False)
txt("signing public key preceded by a no-break space (U+00A0)", "\u00a0" + sig_text, False)
txt("signing public key followed by a vertical tab (U+000B)", sig_text + "\u000b", False)
txt("public key preceded by a file separator (U+001C)", "\u001c" + pub_text, False)
txt("public key wrapped into lines of 64 characters",
    "\n".join(pub_text[i:i + 64] for i in range(0, len(pub_text), 64)), False)
txt("public key text with a P-384 point with prefix 0x02",
    qle.PUB2_PREFIX + qle._b64(b"\x02" + PUB_A[1:]), False)
txt("public key text with a P-384 point not on the curve",
    qle.PUB2_PREFIX + qle._b64(flip(PUB_A, 60)), False)
txt("public key text with an ML-KEM coefficient not below q",
    qle.PUB2_PREFIX + qle._b64(bytes(big_coeff)), False)
txt("signing public key text with an ECDSA point with prefix 0x02",
    qle.SIG2_PREFIX + qle._b64(SIG_B[:SPK] + b"\x02" + SIG_B[SPK + 1:]), False)
txt("signing public key text with an ECDSA point not on the curve",
    qle.SIG2_PREFIX + qle._b64(SIG_B[:SPK] + flip(SIG_B[SPK:], 60)), False)
txt("version 1 prefix on a version 2 public key (QLE1PUB_)", qle.PUB_PREFIX + pub_text[8:], False)
txt("version 1 prefix on a version 2 signing public key (QLE1SIG_)",
    qle.SIG_PREFIX + sig_text[8:], False)
txt("version 2 prefix on a version 1 public key",
    qle.PUB2_PREFIX + qle._b64(qle.public_key(SEED_A, version=1)), False)
txt("version 2 prefix on a version 1 signing public key",
    qle.SIG2_PREFIX + qle._b64(qle.signing_public_key(SEED_B, version=1)), False)
txt("public-key prefix on a signing public key", qle.PUB2_PREFIX + sig_text[8:], False)
txt("signing-key prefix on a public key", qle.SIG2_PREFIX + pub_text[8:], False)
txt("signing public key with a lowercase prefix (qle2sig_)", "qle2sig_" + sig_text[8:], False)
txt("secret key with the prefix QLE2SEC_ (the secret key keeps QLE1SEC_)",
    "QLE2SEC_" + sec_text[8:], False)
txt("secret key with base64 padding", sec_text + "=", False)
txt("secret key with non-canonical trailing bits", non_canonical(sec_text), False)
txt("secret key one byte short", qle.SEC_PREFIX + qle._b64(SEED_A[:-1]), False)


def accepts(parse, *args):
    try:
        parse(*args)
        return True
    except ValueError:
        return False


def decode_key_text(text):
    """The same choice of decoder as verify_vectors.py."""
    if qle.PUB_PREFIX in text or qle.PUB2_PREFIX in text:
        return qle.decode_public(text)
    if qle.SIG_PREFIX in text or qle.SIG2_PREFIX in text:
        return qle.decode_signing_public(text)
    return qle.decode_secret(text)


for item in public_keys:
    assert accepts(qle.parse_public2, bytes.fromhex(item["public_key"])) == item["valid"], item["note"]
for item in signing_public_keys:
    assert accepts(qle.parse_signing_public2, bytes.fromhex(item["public_key"])) == item["valid"], \
        item["note"]
for item in key_texts:
    assert accepts(decode_key_text, item["text"]) == item["valid"], item["note"]
assert len({c["name"] for c in cases}) == len(cases)

manifest = {
    "format": "QLE2",
    "keys": {
        seed.hex(): {"public_key": pub.hex(), "public_key_text": qle.encode_public(pub),
                     "secret_key_text": qle.encode_secret(seed), "fingerprint": qle.fingerprint(pub)}
        for seed, pub in ((SEED_A, PUB_A), (SEED_B, PUB_B))
    },
    "signing_keys": {
        seed.hex(): {"public_key": pub.hex(), "public_key_text": qle.encode_signing_public(pub),
                     "fingerprint": qle.signing_fingerprint(pub)}
        for seed, pub in ((SEED_A, SIG_A), (SEED_B, SIG_B), (SEED_C, SIG_C))
    },
    "public_keys": public_keys,
    "signing_public_keys": signing_public_keys,
    "key_texts": key_texts,
    "cases": cases,
}
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(f"wrote {len(cases)} files, {len(public_keys)} public keys, "
      f"{len(signing_public_keys)} signing public keys, {len(key_texts)} key texts to {OUT}")
