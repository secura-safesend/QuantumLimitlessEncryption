#!/usr/bin/env python3
"""Add the test vectors that came out of review to ../../vectors.

Each run replaces only the cases defined here; every other committed vector
stays byte-for-byte the same. Encryption uses fresh randomness, so re-running
gives different, equally valid files; do not regenerate unless the format changes.
"""
import hashlib
import json
import os
import pathlib

import qle

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors"
manifest = json.loads((OUT / "manifest.json").read_text())
SEED_A, SEED_B, SEED_C = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
PUB_A, PUB_B = qle.public_key(SEED_A, version=1), qle.public_key(SEED_B, version=1)


def add(name, data, expect, note, *, seed=None, psk=None, expect_sender=None, signed_by=None):
    (OUT / f"{name}.qle").write_bytes(data)
    sender = qle.signing_public_key(expect_sender, version=1) if expect_sender else None
    try:
        got, who = qle.decrypt_verified(data, seed=seed, psk=psk, sender=sender)
    except qle.QLEError:
        got, who = None, None
    assert got == expect, name
    assert who == (qle.signing_public_key(signed_by, version=1) if signed_by else None), name
    manifest["cases"] = [c for c in manifest["cases"] if c["name"] != name] + [{
        "name": name, "file": f"{name}.qle", "note": note,
        "seed": seed.hex() if seed else None, "password": None,
        "psk": psk.hex() if psk else None,
        "expect_sender": expect_sender.hex() if expect_sender else None,
        "signed_by": signed_by.hex() if signed_by else None,
        "valid": expect is not None,
        "plaintext_len": len(expect) if expect is not None else None,
        "plaintext_sha256": hashlib.sha256(expect).hexdigest() if expect is not None else None,
    }]


# ---- An all-zero pre-shared key is the same as none, so it is refused ---------------
file_key = os.urandom(32)
body = qle.MAGIC + bytes([qle.MODE_RECIPIENT, qle.FLAG_PSK, 0, 1]) + qle.make_stanza(PUB_A, file_key)
mac, payload_key = qle.file_keys(file_key, bytes(32), body)
add("bad-psk-all-zero", body + mac + qle.seal_payload(payload_key, b"zero key"), None,
    "consistent file made with a pre-shared key of 32 zero bytes, opened with that key: "
    "HKDF treats it exactly like no key, so readers and writers must refuse it",
    seed=SEED_A, psk=bytes(32))

# ---- What a recipient can do: remove the sender's signature --------------------------
# B can read the file, so B knows the file key and can build a new, unsigned file
# with the same stanzas and any content. Nothing in the format can stop that: it
# is the same as B writing a new unsigned file. A reader is protected only by
# naming the sender it expects.
original = b"Pay Bob 10."
signed = qle.encrypt(original, recipients=[PUB_A, PUB_B], signer=SEED_C, version=1)
candidates, body_len = qle._recover_file_key(signed, signed[4], SEED_B, None)
file_key = next(k for k in candidates
                if qle.file_keys(k, None, signed[:body_len])[0] == signed[body_len:body_len + qle.MAC_LEN])
body = signed[:5] + b"\x00" + signed[6:body_len]      # same stanzas, signed flag cleared
mac, payload_key = qle.file_keys(file_key, None, body)
forged = b"Pay Bob 10000."
resealed = body + mac + qle.seal_payload(payload_key, forged)
add("ok-insider-removed-signature", resealed, forged,
    "recipient B rebuilt C's signed file as an unsigned one with different content. A reader "
    "that names no sender accepts it as an ordinary unsigned file: this is expected",
    seed=SEED_A)
add("bad-insider-removed-signature", resealed, None,
    "the same bytes, but the reader requires sender C: refused",
    seed=SEED_A, expect_sender=SEED_C)

# ---- Key text: only space, tab, line feed and carriage return may surround it ------
text = qle.encode_public(PUB_A)
added = [
    {"note": "public key surrounded by space, tab, CR and LF", "text": " \t" + text + "\r\n", "valid": True},
    {"note": "public key followed by a no-break space (U+00A0)", "text": text + " ", "valid": False},
    {"note": "public key preceded by a file separator (U+001C)", "text": "\u001c" + text, "valid": False},
    {"note": "public key followed by a vertical tab (U+000B)", "text": text + "\u000b", "valid": False},
]
for t in added:
    try:
        qle.decode_public(t["text"])
        ok = True
    except ValueError:
        ok = False
    assert ok == t["valid"], t["note"]
notes = {t["note"] for t in added}
manifest["key_texts"] = [t for t in manifest["key_texts"] if t["note"] not in notes] + added

# ---- Fingerprints -------------------------------------------------------------------
for seed_hex, key in manifest["keys"].items():
    key["fingerprint"] = qle.fingerprint(qle.public_key(bytes.fromhex(seed_hex), version=1))

(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(len(manifest["cases"]), "cases,", len(manifest["key_texts"]), "key texts")
