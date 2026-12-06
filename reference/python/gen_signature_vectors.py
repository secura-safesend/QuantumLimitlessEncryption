#!/usr/bin/env python3
"""Add the sender-signature test vectors to ../../vectors.

This only touches cases whose name starts with "sig-" (and the one file
bad-unknown-flag.qle), so the other committed vectors stay byte-for-byte the
same. Run it after gen_vectors.py, and gen_added_vectors.py after it. Signing
and encryption use fresh randomness, so re-running this produces different,
equally valid files; do not regenerate unless the format changes.
"""
import hashlib
import json
import os
import pathlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import qle

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors"
manifest = json.loads((OUT / "manifest.json").read_text())

SEED_A = bytes(range(32))
SEED_B = bytes(range(32, 64))
SEED_C = bytes(range(64, 96))
PUB_A, PUB_B = qle.public_key(SEED_A, version=1), qle.public_key(SEED_B, version=1)
PSK = bytes(range(100, 132))
PASSWORD = b"correct horse battery staple"
ITER = qle.PBKDF2_MIN
ZERO = b"\x00" * 12
AAD = b"QLE1 signature block"
BLOCK = qle.SIG_BLOCK_LEN

cases = [c for c in manifest["cases"] if not c["name"].startswith("sig-")]


def pattern(n):
    return bytes(i % 251 for i in range(n))


def add(name, data, expect, note, *, seed=None, password=None, psk=None,
        expect_sender=None, signed_by=None):
    """expect is the plaintext, or None when decryption must fail.
    expect_sender: seed whose signing key the reader requires. signed_by: seed
    of the key a successful reader must report (None for an unsigned file)."""
    global cases
    (OUT / f"{name}.qle").write_bytes(data)
    sender = qle.signing_public_key(expect_sender, version=1) if expect_sender else None
    try:
        got, who = qle.decrypt_verified(data, seed=seed, password=password, psk=psk, sender=sender)
    except qle.QLEError:
        got, who = None, None
    assert got == expect, name
    assert who == (qle.signing_public_key(signed_by, version=1) if signed_by else None), name
    cases = [c for c in cases if c["name"] != name]
    cases.append({
        "name": name,
        "file": f"{name}.qle",
        "note": note,
        "seed": seed.hex() if seed else None,
        "password": password.decode() if password else None,
        "psk": psk.hex() if psk else None,
        "expect_sender": expect_sender.hex() if expect_sender else None,
        "signed_by": signed_by.hex() if signed_by else None,
        "valid": expect is not None,
        "plaintext_len": len(expect) if expect is not None else None,
        "plaintext_sha256": hashlib.sha256(expect).hexdigest() if expect is not None else None,
    })


def parts(data, seed):
    """-> (file key, header body, MAC, payload, signature block) of a signed file."""
    candidates, body_len = qle._recover_file_key(data, data[4], seed, None)
    body = data[:body_len]
    for file_key in candidates:
        mac, _ = qle.file_keys(file_key, None, body)
        if mac == data[body_len:body_len + qle.MAC_LEN]:
            return file_key, body, mac, data[body_len + qle.MAC_LEN:-BLOCK], data[-BLOCK:]
    raise AssertionError


def reseal(data, seed, edit):
    """Decrypt the signature block, apply edit(public key, signature), and
    encrypt it again correctly, so only the signature check can reject it."""
    file_key, body, mac, payload, block = parts(data, seed)
    key = qle.signature_key(file_key, None, mac)
    inner = AESGCM(key).decrypt(ZERO, block, AAD)
    pub, sig = edit(inner[:qle.SIG_PK_LEN], inner[qle.SIG_PK_LEN:])
    return body + mac + payload + qle.seal_signature(key, pub, sig)


def flip(data, offset):
    b = bytearray(data)
    b[offset] ^= 0x01
    return bytes(b)


# ---- Unknown flag: bit 0x02 now means "signed", so use the next reserved bit ----
file_key = os.urandom(32)
body = qle.MAGIC + bytes([qle.MODE_RECIPIENT, 0x04, 0, 1]) + qle.make_stanza(PUB_A, file_key)
mac, payload_key = qle.file_keys(file_key, None, body)
add("bad-unknown-flag", body + mac + qle.seal_payload(payload_key, b"QLE test vector: hello, world."),
    None, "reserved flag bit set (header MAC is otherwise correct)", seed=SEED_A)

# ---- Valid signed files -------------------------------------------------------
msg = b"QLE test vector: a signed message."
short = qle.encrypt(msg, recipients=[PUB_A], signer=SEED_B, version=1)
add("sig-ok-short", short, msg, "signed by B; reader does not name a sender",
    seed=SEED_A, signed_by=SEED_B)
add("sig-ok-short-expected", short, msg, "same bytes; reader requires sender B",
    seed=SEED_A, expect_sender=SEED_B, signed_by=SEED_B)
add("sig-ok-empty", qle.encrypt(b"", recipients=[PUB_A], signer=SEED_B, version=1), b"",
    "signed empty plaintext", seed=SEED_A, expect_sender=SEED_B, signed_by=SEED_B)
add("sig-ok-one-full-chunk", qle.encrypt(pattern(65536), recipients=[PUB_A], signer=SEED_B, version=1),
    pattern(65536), "signed, exactly one full chunk", seed=SEED_A, expect_sender=SEED_B, signed_by=SEED_B)
three = qle.encrypt(pattern(140000), recipients=[PUB_A, PUB_B], signer=SEED_C, version=1)
add("sig-ok-three-chunks", three, pattern(140000), "signed by C, three chunks, two recipients; read as A",
    seed=SEED_A, expect_sender=SEED_C, signed_by=SEED_C)
add("sig-ok-three-chunks-second", three, pattern(140000), "same bytes; read as B",
    seed=SEED_B, expect_sender=SEED_C, signed_by=SEED_C)
add("sig-ok-self", qle.encrypt(msg, recipients=[PUB_A], signer=SEED_A, version=1), msg,
    "signed with the recipient's own key", seed=SEED_A, expect_sender=SEED_A, signed_by=SEED_A)
add("sig-ok-psk", qle.encrypt(msg, recipients=[PUB_A], psk=PSK, signer=SEED_B, version=1), msg,
    "signed, with a pre-shared key", seed=SEED_A, psk=PSK, expect_sender=SEED_B, signed_by=SEED_B)
add("sig-ok-password", qle.encrypt(msg, password=PASSWORD, iterations=ITER, signer=SEED_B, version=1), msg,
    "signed, password mode", password=PASSWORD, expect_sender=SEED_B, signed_by=SEED_B)

# ---- Signed files that MUST be rejected ----------------------------------------
add("sig-bad-wrong-sender", short, None, "valid signature by B, but the reader requires C",
    seed=SEED_A, expect_sender=SEED_C)
add("sig-bad-unsigned-expected", qle.encrypt(msg, recipients=[PUB_A], version=1), None,
    "unsigned file, but the reader requires a sender (the file has no signature to check)",
    seed=SEED_A, expect_sender=SEED_B)
add("sig-bad-block-flipped", flip(short, len(short) - 100), None,
    "one bit of the signature block altered", seed=SEED_A)
# These five, and sig-bad-flag-set-no-block, are refused before any signature is
# checked; each note says by what.
add("sig-bad-block-missing", short[:-BLOCK], None,
    "signature block removed. The file is then too short to hold a signature block, so a "
    "reader refuses it before any MAC or signature is checked", seed=SEED_A)
add("sig-bad-block-truncated", short[:-1], None,
    "last byte of the signature block removed. A reader takes the last 7235 bytes as the "
    "block, so the payload's final chunk loses a byte and fails before any signature is "
    "checked", seed=SEED_A)
add("sig-bad-trailing-byte", short + b"\x00", None,
    "one byte appended after the signature block. A reader takes the last 7235 bytes as the "
    "block, so the payload's final chunk gains a byte and fails before any signature is "
    "checked", seed=SEED_A)
add("sig-bad-flag-cleared", short[:5] + b"\x00" + short[6:], None,
    "signed flag cleared in the header. The header MAC covers the flag, so it fails before "
    "any signature is checked", seed=SEED_A)
add("sig-bad-flag-cleared-block-removed", short[:5] + b"\x00" + short[6:-BLOCK], None,
    "signed flag cleared and block removed: an attempt to strip the signature. The header "
    "MAC covers the flag, so it fails before any signature is checked", seed=SEED_A)

file_key = os.urandom(32)
body = qle.MAGIC + bytes([qle.MODE_RECIPIENT, qle.FLAG_SIGNED, 0, 1]) + qle.make_stanza(PUB_A, file_key)
mac, payload_key = qle.file_keys(file_key, None, body)
add("sig-bad-flag-set-no-block", body + mac + qle.seal_payload(payload_key, pattern(20000)), None,
    "signed flag set with a correct header MAC, but no signature block. A reader takes the "
    "payload's last 7235 bytes as the block, so the payload fails before any signature is "
    "checked", seed=SEED_A)

add("sig-bad-signature-bit", reseal(short, SEED_A, lambda pub, sig: (pub, flip(sig, 1000))), None,
    "block encrypted correctly, one bit of the ML-DSA signature altered", seed=SEED_A)
add("sig-bad-signer-key-swapped",
    reseal(short, SEED_A, lambda pub, sig: (qle.signing_public_key(SEED_C, version=1), sig)), None,
    "block encrypted correctly, signer's public key replaced with C's", seed=SEED_A)


def sign_raw(seed, message, context):
    return lambda pub, sig: (pub, qle.signing_key(seed).sign(message, context))


_, _, short_mac, _, _ = parts(short, SEED_A)
good_message = qle.signed_message(short_mac, qle.content_root(msg))
add("sig-bad-context", reseal(short, SEED_A, sign_raw(SEED_B, good_message, b"")), None,
    "signature made with an empty ML-DSA context string instead of \"QLE1\"", seed=SEED_A)
add("sig-bad-label",
    reseal(short, SEED_A, sign_raw(SEED_B, short_mac + qle.content_root(msg), qle.SIG_CONTEXT)), None,
    "signature over MAC || root without the \"QLE1 signed file\" label", seed=SEED_A)
add("sig-bad-flat-hash",
    reseal(short, SEED_A, sign_raw(SEED_B, qle.signed_message(short_mac, hashlib.sha384(msg).digest()),
                                   qle.SIG_CONTEXT)), None,
    "signature over SHA-384(plaintext) instead of the hash of chunk hashes", seed=SEED_A)

# A recipient who can decrypt the file knows every symmetric key in it. They must
# still not be able to change the content and keep the sender's signature.
file_key, body, mac, payload, block = parts(three, SEED_B)
_, payload_key = qle.file_keys(file_key, None, body)
swapped = bytearray(pattern(140000))
swapped[70000] ^= 1
add("sig-bad-content-swapped", body + mac + qle.seal_payload(payload_key, bytes(swapped)) + block, None,
    "recipient B re-encrypted altered content under the file's own keys and kept C's signature block",
    seed=SEED_A, expect_sender=SEED_C)
reordered = pattern(140000)[65536:131072] + pattern(140000)[:65536] + pattern(140000)[131072:]
add("sig-bad-chunks-reordered", body + mac + qle.seal_payload(payload_key, reordered) + block, None,
    "recipient B swapped the first two chunks of plaintext and re-encrypted; signature block kept",
    seed=SEED_A, expect_sender=SEED_C)


def forwarded():
    """A decrypts a file signed by B, encrypts the same content to a new
    recipient, and re-encrypts B's public key and signature for the new file."""
    file_key, _, mac, _, block = parts(short, SEED_A)
    inner = AESGCM(qle.signature_key(file_key, None, mac)).decrypt(ZERO, block, AAD)
    new_key = os.urandom(32)
    body = qle.MAGIC + bytes([qle.MODE_RECIPIENT, qle.FLAG_SIGNED, 0, 1]) + qle.make_stanza(PUB_B, new_key)
    new_mac, payload_key = qle.file_keys(new_key, None, body)
    return (body + new_mac + qle.seal_payload(payload_key, msg)
            + qle.seal_signature(qle.signature_key(new_key, None, new_mac),
                                 inner[:qle.SIG_PK_LEN], inner[qle.SIG_PK_LEN:]))


add("sig-bad-forwarded", forwarded(), None,
    "recipient A re-encrypted B's signed content and signature to a new recipient: "
    "the signature covers the original header, so it does not transfer", seed=SEED_B, expect_sender=SEED_B)

# ---- Signing keys and their text form --------------------------------------------
manifest["signing_keys"] = {
    seed.hex(): {
        "public_key": qle.signing_public_key(seed, version=1).hex(),
        "public_key_text": qle.encode_signing_public(qle.signing_public_key(seed, version=1)),
        "fingerprint": qle.signing_fingerprint(qle.signing_public_key(seed, version=1)),
    } for seed in (SEED_A, SEED_B, SEED_C)
}
sig_text = qle.encode_signing_public(qle.signing_public_key(SEED_B, version=1))
texts = [t for t in manifest["key_texts"] if "signing" not in t["note"]]
texts += [
    {"note": "valid signing public key", "text": sig_text, "valid": True},
    {"note": "signing public key with base64 padding", "text": sig_text + "=", "valid": False},
    {"note": "signing public key one byte short",
     "text": qle.SIG_PREFIX + qle._b64(qle.signing_public_key(SEED_B, version=1)[:-1]), "valid": False},
]
for t in texts[-3:]:
    try:
        qle.decode_signing_public(t["text"])
        ok = True
    except ValueError:
        ok = False
    assert ok == t["valid"], t["note"]
manifest["key_texts"] = texts
manifest["cases"] = cases
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(f"{len(cases)} cases, {len(texts)} key texts, {len(manifest['signing_keys'])} signing keys")
