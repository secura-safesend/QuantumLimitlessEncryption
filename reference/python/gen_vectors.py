#!/usr/bin/env python3
"""Generate the QLE v1 test vectors in ../../vectors.

Encryption uses fresh randomness, so re-running this produces different (equally
valid) files. The committed vectors are the canonical ones; do not regenerate
them unless the format changes.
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
PUB_A, PUB_B = qle.public_key(SEED_A), qle.public_key(SEED_B)
PSK = bytes(range(100, 132))
PASSWORD = b"correct horse battery staple"
ITER = qle.PBKDF2_MIN


def pattern(n):
    return bytes(i % 251 for i in range(n))


cases = []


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
        "password": password.decode() if password else None,
        "psk": psk.hex() if psk else None,
        "valid": expect is not None,
        "plaintext_len": len(expect) if expect is not None else None,
        "plaintext_sha256": hashlib.sha256(expect).hexdigest() if expect is not None else None,
    })


def raw_recipient_file(plaintext, *, flags=0, psk=None, count=None, stanza_edit=None,
                       payload_fn=None):
    """Build a recipient-mode file for PUB_A by hand, with optional defects."""
    file_key = os.urandom(32)
    stanza = qle.make_stanza(PUB_A, file_key)
    if stanza_edit:
        stanza = stanza_edit(stanza)
    n = 1 if count is None else count
    body = qle.MAGIC + bytes([qle.MODE_RECIPIENT, flags]) + n.to_bytes(2, "big") + stanza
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
add("ok-recipient-short", qle.encrypt(msg, recipients=[PUB_A]), msg,
    "one recipient, short message", seed=SEED_A)
add("ok-recipient-empty", qle.encrypt(b"", recipients=[PUB_A]), b"",
    "empty plaintext: a single empty final chunk", seed=SEED_A)
add("ok-recipient-one-full-chunk", qle.encrypt(pattern(65536), recipients=[PUB_A]),
    pattern(65536), "exactly one full chunk, which is also the final chunk", seed=SEED_A)
add("ok-recipient-three-chunks", qle.encrypt(pattern(140000), recipients=[PUB_A]),
    pattern(140000), "three chunks; plaintext byte i is i mod 251", seed=SEED_A)
two = qle.encrypt(msg, recipients=[PUB_A, PUB_B])
add("ok-two-recipients-first", two, msg, "two recipients, decrypt as the first", seed=SEED_A)
add("ok-two-recipients-second", two, msg, "same bytes, decrypt as the second", seed=SEED_B)
add("ok-recipient-psk", qle.encrypt(msg, recipients=[PUB_A], psk=PSK), msg,
    "recipient mode with a pre-shared key", seed=SEED_A, psk=PSK)
add("ok-password", qle.encrypt(msg, password=PASSWORD, iterations=ITER), msg,
    "password mode, minimum iteration count", password=PASSWORD)
add("ok-password-psk", qle.encrypt(msg, password=PASSWORD, psk=PSK, iterations=ITER), msg,
    "password mode with a pre-shared key", password=PASSWORD, psk=PSK)

# ---- Files that MUST be rejected ---------------------------------------------
good = qle.encrypt(pattern(140000), recipients=[PUB_A])
H = 8 + qle.STANZA_LEN  # header body length for one recipient
P = H + qle.MAC_LEN     # payload offset
C = qle.CHUNK + qle.TAG
add("bad-wrong-key", good, None, "valid file, but the key is not a recipient", seed=SEED_C)
add("bad-magic", flip(good, 0), None, "magic altered", seed=SEED_A)
add("bad-mode", good[:4] + b"\x03" + good[5:], None, "unknown mode byte", seed=SEED_A)
add("bad-unknown-flag", raw_recipient_file(msg, flags=0x02), None,
    "reserved flag bit set (header MAC is otherwise correct)", seed=SEED_A)
add("bad-count-zero", raw_recipient_file(msg, count=0), None,
    "recipient count of zero", seed=SEED_A)
add("bad-count-too-large", good[:6] + (1025).to_bytes(2, "big") + good[8:], None,
    "recipient count above 1024", seed=SEED_A)
add("bad-ephemeral-key", flip(good, 8 + 20), None, "ephemeral P-384 key altered", seed=SEED_A)
add("bad-point-not-uncompressed", raw_recipient_file(
    msg, stanza_edit=lambda s: b"\x02" + s[1:]), None,
    "ephemeral key does not start with 0x04", seed=SEED_A)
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
psk_file = qle.encrypt(msg, recipients=[PUB_A], psk=PSK)
add("bad-psk-missing", psk_file, None, "file needs a pre-shared key, none supplied", seed=SEED_A)
add("bad-psk-wrong", psk_file, None, "wrong pre-shared key", seed=SEED_A, psk=bytes(32))
add("bad-psk-unexpected", qle.encrypt(msg, recipients=[PUB_A]), None,
    "pre-shared key supplied but the file does not use one", seed=SEED_A, psk=PSK)
pw_file = qle.encrypt(msg, password=PASSWORD, iterations=ITER)
add("bad-password-wrong", pw_file, None, "wrong password", password=b"incorrect")
add("bad-password-salt", flip(pw_file, 10), None, "salt altered", password=PASSWORD)
add("bad-password-iterations-low", raw_password_file(msg, 1000), None,
    "iteration count below the minimum (file is otherwise correct)", password=PASSWORD)
add("bad-password-iterations-high", pw_file[:22] + b"\xff\xff\xff\xff" + pw_file[26:], None,
    "iteration count above the maximum; must be rejected before running PBKDF2",
    password=PASSWORD)

manifest = {
    "format": "QLE1",
    "keys": {
        SEED_A.hex(): {"public_key": PUB_A.hex(), "public_key_text": qle.encode_public(PUB_A),
                       "secret_key_text": qle.encode_secret(SEED_A)},
        SEED_B.hex(): {"public_key": PUB_B.hex(), "public_key_text": qle.encode_public(PUB_B),
                       "secret_key_text": qle.encode_secret(SEED_B)},
    },
    "cases": cases,
}
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(f"wrote {len(cases)} vectors to {OUT}")
