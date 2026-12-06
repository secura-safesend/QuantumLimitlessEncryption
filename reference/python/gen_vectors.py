#!/usr/bin/env python3
"""Generate the QLE v1 test vectors in ../../vectors.

This makes the manifest anew. The whole set is made by this script, then
gen_signature_vectors.py, then gen_added_vectors.py, which add to it: run all
three, in that order. Encryption uses fresh randomness, so re-running this
produces different (equally valid) files. The committed vectors are the
canonical ones; do not regenerate them unless the format changes.
"""
import hashlib
import json
import os
import pathlib

import qle

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors"
OUT.mkdir(exist_ok=True)

SEED_A = bytes(range(32))
SEED_B = bytes(range(32, 64))
SEED_C = bytes(range(64, 96))  # never a recipient
PUB_A, PUB_B = qle.public_key(SEED_A, version=1), qle.public_key(SEED_B, version=1)
PSK = bytes(range(100, 132))
PASSWORD = b"correct horse battery staple"
ITER = qle.PBKDF2_MIN


def pattern(n):
    return bytes(i % 251 for i in range(n))


cases = []
public_keys = []   # binary public keys that must be accepted or rejected
key_texts = []     # text encodings that must be accepted or rejected


def add(name, data, expect, note, *, seed=None, password=None, psk=None):
    """expect is the plaintext, or None when decryption must fail."""
    (OUT / f"{name}.qle").write_bytes(data)
    kwargs = dict(seed=seed, password=password, psk=psk)
    try:
        got = qle.decrypt(data, **kwargs)
    except qle.QLEError:
        got = None
    assert got == expect, name
    cases.append({
        "name": name,
        "file": f"{name}.qle",
        "note": note,
        "seed": seed.hex() if seed else None,
        "password": password.decode() if password else None,  # may contain U+0000
        "psk": psk.hex() if psk else None,
        "valid": expect is not None,
        "plaintext_len": len(expect) if expect is not None else None,
        "plaintext_sha256": hashlib.sha256(expect).hexdigest() if expect is not None else None,
    })


def raw_recipient_file(plaintext, *, flags=0, psk=None, count=None, stanza_edit=None,
                       payload_fn=None, magic=qle.MAGIC, mode=qle.MODE_RECIPIENT):
    """Build a recipient-mode file for PUB_A by hand, with optional defects; the
    header MAC always fits."""
    file_key = os.urandom(32)
    stanza = qle.make_stanza(PUB_A, file_key)
    if stanza_edit:
        stanza = stanza_edit(stanza)
    n = 1 if count is None else count
    body = magic + bytes([mode, flags]) + n.to_bytes(2, "big") + stanza
    mac, payload_key = qle.file_keys(file_key, psk, body)
    payload = (payload_fn or qle.seal_payload)(payload_key, plaintext)
    return body + mac + payload


def raw_password_file(plaintext, iterations):
    file_key, salt = os.urandom(32), os.urandom(16)
    wrap_key = qle.password_wrap_key(PASSWORD, salt, iterations)
    body = (qle.MAGIC + bytes([qle.MODE_PASSWORD, 0]) + salt
            + iterations.to_bytes(4, "big") + qle.wrap_file_key(wrap_key, file_key))
    mac, payload_key = qle.file_keys(file_key, None, body)
    return body + mac + qle.seal_payload(payload_key, plaintext)


def flip(data, offset):
    b = bytearray(data)
    b[offset] ^= 0x01
    return bytes(b)


# ---- Valid files -----------------------------------------------------------
msg = b"QLE test vector: hello, world."
add("ok-recipient-short", qle.encrypt(msg, recipients=[PUB_A], version=1), msg,
    "one recipient, short message", seed=SEED_A)
add("ok-recipient-empty", qle.encrypt(b"", recipients=[PUB_A], version=1), b"",
    "empty plaintext: a single empty final chunk", seed=SEED_A)
add("ok-recipient-one-full-chunk", qle.encrypt(pattern(65536), recipients=[PUB_A], version=1),
    pattern(65536), "exactly one full chunk, which is also the final chunk", seed=SEED_A)
add("ok-recipient-three-chunks", qle.encrypt(pattern(140000), recipients=[PUB_A], version=1),
    pattern(140000), "three chunks; plaintext byte i is i mod 251", seed=SEED_A)
two = qle.encrypt(msg, recipients=[PUB_A, PUB_B], version=1)
add("ok-two-recipients-first", two, msg, "two recipients, decrypt as the first", seed=SEED_A)
add("ok-two-recipients-second", two, msg, "same bytes, decrypt as the second", seed=SEED_B)
add("ok-recipient-psk", qle.encrypt(msg, recipients=[PUB_A], psk=PSK, version=1), msg,
    "recipient mode with a pre-shared key", seed=SEED_A, psk=PSK)
add("ok-password", qle.encrypt(msg, password=PASSWORD, iterations=ITER, version=1), msg,
    "password mode, minimum iteration count", password=PASSWORD)
add("ok-password-psk", qle.encrypt(msg, password=PASSWORD, psk=PSK, iterations=ITER, version=1), msg,
    "password mode with a pre-shared key", password=PASSWORD, psk=PSK)

# ---- Files that MUST be rejected ---------------------------------------------
good = qle.encrypt(pattern(140000), recipients=[PUB_A], version=1)
H = 8 + qle.STANZA_LEN  # header body length for one recipient
P = H + qle.MAC_LEN     # payload offset
C = qle.CHUNK + qle.TAG
add("bad-wrong-key", good, None, "valid file, but the key is not a recipient", seed=SEED_C)
add("bad-magic", raw_recipient_file(msg, magic=b"PLE1"), None,
    "magic 'PLE1' (one bit of 'QLE1' flipped) on a version 1 body, header MAC recomputed: "
    "reject", seed=SEED_A)
add("bad-mode", raw_recipient_file(msg, mode=0x03), None,
    "unknown mode byte 0x03 on a recipient-mode body, header MAC recomputed: reject", seed=SEED_A)
add("bad-unknown-flag", raw_recipient_file(msg, flags=0x04), None,
    "reserved flag bit set (header MAC is otherwise correct)", seed=SEED_A)
add("bad-count-zero", raw_recipient_file(msg, count=0), None,
    "recipient count of zero", seed=SEED_A)


def too_many_recipients():
    """1025 stanzas, the first valid, with a correct header MAC."""
    file_key = os.urandom(32)
    body = (qle.MAGIC + bytes([qle.MODE_RECIPIENT, 0]) + (1025).to_bytes(2, "big")
            + qle.make_stanza(PUB_A, file_key) + os.urandom(1024 * qle.STANZA_LEN))
    mac, payload_key = qle.file_keys(file_key, None, body)
    return body + mac + qle.seal_payload(payload_key, msg)


add("bad-count-too-large", too_many_recipients(), None,
    "1025 recipients; the first stanza and the header MAC are correct", seed=SEED_A)
add("bad-ephemeral-key", flip(good, 8 + 20), None, "ephemeral P-384 key altered", seed=SEED_A)


def wrong_prefix_file():
    """Ephemeral key with prefix 0x06 (the SEC 1 'hybrid' form). The wrap key is
    bound to those exact bytes, so the file is consistent and only the
    'must start with 0x04' rule rejects it."""
    from cryptography.hazmat.primitives.asymmetric import ec
    ec_pk, kem_pk = qle.parse_public(PUB_A)
    file_key = os.urandom(32)
    eph = ec.generate_private_key(ec.SECP384R1())
    eph_pk = qle.ec_public_bytes(eph.public_key())
    eph_pk = bytes([0x06 | (eph_pk[-1] & 1)]) + eph_pk[1:]
    ss_kem, kem_ct = kem_pk.encapsulate()
    wrap_key = qle.recipient_wrap_key(eph.exchange(ec.ECDH(), ec_pk), ss_kem, eph_pk, kem_ct, PUB_A)
    body = (qle.MAGIC + bytes([qle.MODE_RECIPIENT, 0, 0, 1]) + eph_pk + kem_ct
            + qle.wrap_file_key(wrap_key, file_key))
    mac, payload_key = qle.file_keys(file_key, None, body)
    return body + mac + qle.seal_payload(payload_key, msg)


add("bad-point-not-uncompressed", wrong_prefix_file(), None,
    "ephemeral key in SEC 1 hybrid form (prefix 0x06/0x07); otherwise fully consistent",
    seed=SEED_A)


def first_stanza_garbage():
    file_key = os.urandom(32)
    body = (qle.MAGIC + bytes([qle.MODE_RECIPIENT, 0, 0, 2]) + os.urandom(qle.STANZA_LEN)
            + qle.make_stanza(PUB_A, file_key))
    mac, payload_key = qle.file_keys(file_key, None, body)
    return body + mac + qle.seal_payload(payload_key, msg)


add("ok-first-stanza-invalid", first_stanza_garbage(), msg,
    "two stanzas; the first is random bytes and must be skipped, not fatal", seed=SEED_A)
add("bad-kem-ciphertext", flip(good, 8 + 97 + 500), None, "ML-KEM ciphertext altered", seed=SEED_A)
add("bad-wrapped-key", flip(good, H - 20), None, "wrapped file key altered", seed=SEED_A)
add("bad-header-mac", flip(good, H + 5), None, "header MAC altered", seed=SEED_A)
add("bad-chunk-ciphertext", flip(good, P + 1000), None, "first chunk altered", seed=SEED_A)
add("bad-chunk-tag", flip(good, len(good) - 1), None, "last chunk tag altered", seed=SEED_A)
add("bad-truncated-at-chunk", good[:P + 2 * C], None,
    "final chunk removed (truncation at a chunk boundary)", seed=SEED_A)
add("bad-truncated-mid-chunk", good[:-5], None, "last five bytes removed", seed=SEED_A)
add("bad-chunks-swapped", good[:P] + good[P + C:P + 2 * C] + good[P:P + C] + good[P + 2 * C:],
    None, "first two chunks swapped", seed=SEED_A)
add("bad-chunk-duplicated", good[:P + C] + good[P:], None, "first chunk repeated", seed=SEED_A)
add("bad-trailing-data", good + b"\x00", None, "one extra byte after the final chunk", seed=SEED_A)
add("bad-no-payload", good[:P], None, "header only, no chunks", seed=SEED_A)


def empty_final_after_full(key, plaintext):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    a = AESGCM(key)
    return (a.encrypt(qle.chunk_nonce(0, False), plaintext, None)
            + a.encrypt(qle.chunk_nonce(1, True), b"", None))


add("bad-empty-final-chunk", raw_recipient_file(pattern(65536), payload_fn=empty_final_after_full),
    None, "full chunk followed by an empty final chunk (correctly keyed, still illegal)",
    seed=SEED_A)


def missing_final_flag(key, plaintext):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).encrypt(qle.chunk_nonce(0, False), plaintext, None)


add("bad-missing-final-flag", raw_recipient_file(msg, payload_fn=missing_final_flag), None,
    "only chunk sealed without the final flag", seed=SEED_A)
psk_file = qle.encrypt(msg, recipients=[PUB_A], psk=PSK, version=1)
add("bad-psk-missing", psk_file, None, "file needs a pre-shared key, none supplied", seed=SEED_A)
add("bad-psk-wrong", psk_file, None, "wrong pre-shared key: the right one with its last bit flipped",
    seed=SEED_A, psk=PSK[:-1] + bytes([PSK[-1] ^ 1]))
add("bad-psk-zero-padded", psk_file, None,
    "correct pre-shared key with one zero byte appended (33 bytes); wrong length",
    seed=SEED_A, psk=PSK + b"\x00")
add("bad-psk-unexpected", qle.encrypt(msg, recipients=[PUB_A], version=1), None,
    "pre-shared key supplied but the file does not use one", seed=SEED_A, psk=PSK)
pw_file = qle.encrypt(msg, password=PASSWORD, iterations=ITER, version=1)
add("bad-password-wrong", pw_file, None, "wrong password", password=b"incorrect")
add("bad-password-trailing-zero", pw_file, None,
    "correct password with a zero byte appended; passwords may not contain zero bytes",
    password=PASSWORD + b"\x00")
add("bad-password-salt", flip(pw_file, 10), None, "salt altered", password=PASSWORD)
add("bad-password-iterations-low", raw_password_file(msg, 1000), None,
    "iteration count below the minimum (file is otherwise correct)", password=PASSWORD)
add("bad-password-iterations-high", pw_file[:22] + b"\xff\xff\xff\xff" + pw_file[26:], None,
    "iteration count 2^32 - 1, above the maximum; must be rejected before running PBKDF2, "
    "which would take hours. Only the count was changed, so the header MAC no longer matches; "
    "the version 2 vectors test each bound with a correct MAC",
    password=PASSWORD)

# ---- Public keys and text encodings ----------------------------------------------
def pk(note, data, valid):
    public_keys.append({"note": note, "public_key": data.hex(), "valid": valid})


off_curve = bytearray(PUB_A)
off_curve[60] ^= 1
big_coeff = bytearray(PUB_A)
big_coeff[97:99] = b"\xff\xff"  # first 12-bit coefficient = 4095 >= q
pk("valid key", PUB_A, True)
pk("one byte short", PUB_A[:-1], False)
pk("one byte long", PUB_A + b"\x00", False)
pk("P-384 point with prefix 0x02", b"\x02" + PUB_A[1:], False)
pk("P-384 point not on the curve", bytes(off_curve), False)
pk("P-384 point with all-zero coordinates", b"\x04" + bytes(96) + PUB_A[97:], False)
pk("ML-KEM key with a coefficient not below q", bytes(big_coeff), False)

good_text = qle.encode_public(PUB_A)
sec_text = qle.encode_secret(SEED_A)
last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def txt(note, text, valid):
    key_texts.append({"note": note, "text": text, "valid": valid})


# 32 bytes -> 43 characters; the last character carries 4 data bits + 2 unused bits.
non_canonical = sec_text[:-1] + last[last.index(sec_text[-1]) | 1]
txt("valid public key", good_text, True)
txt("valid secret key", sec_text, True)
txt("surrounding whitespace is allowed", "  " + good_text + "\n", True)
txt("padding characters", sec_text + "=", False)
txt("whitespace inside", good_text[:40] + " " + good_text[40:], False)
txt("standard base64 alphabet (+ and /)",
    good_text[:8] + good_text[8:].replace("-", "+").replace("_", "/"), False)
txt("non-canonical trailing bits", non_canonical, non_canonical == sec_text)
txt("wrong prefix", "QLE2PUB_" + good_text[8:], False)
txt("secret key one byte short", qle.SEC_PREFIX + qle._b64(SEED_A[:31]), False)
assert any("-" in t["text"] or "_" in t["text"] for t in key_texts[:1])


def text_ok(text):
    try:
        t = text.strip()
        (qle.decode_public if t.startswith(qle.PUB_PREFIX) else qle.decode_secret)(t)
        return True
    except ValueError:
        return False


def pk_ok(data):
    try:
        qle.parse_public(data)
        return True
    except ValueError:
        return False


for item in public_keys:
    assert pk_ok(bytes.fromhex(item["public_key"])) == item["valid"], item["note"]
for item in key_texts:
    assert text_ok(item["text"]) == item["valid"], item["note"]

manifest = {
    "format": "QLE1",
    "keys": {
        SEED_A.hex(): {"public_key": PUB_A.hex(), "public_key_text": qle.encode_public(PUB_A),
                       "secret_key_text": qle.encode_secret(SEED_A)},
        SEED_B.hex(): {"public_key": PUB_B.hex(), "public_key_text": qle.encode_public(PUB_B),
                       "secret_key_text": qle.encode_secret(SEED_B)},
    },
    "public_keys": public_keys,
    "key_texts": key_texts,
    "cases": cases,
}
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(f"wrote {len(cases)} files, {len(public_keys)} public keys, {len(key_texts)} key texts to {OUT}")
