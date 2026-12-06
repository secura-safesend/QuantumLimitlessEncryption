#!/usr/bin/env python3
"""Add the version 1 test vectors that came out of review to ../../vectors.

Each run replaces, in place, only the cases, public keys and key texts defined
here, matched by name or note; every other committed vector stays byte-for-byte
the same. The whole set is made by gen_vectors.py, then gen_signature_vectors.py,
then this script: after either of the others, run this one again, or these
vectors are lost or out of date. Encryption uses fresh randomness, so re-running
gives different, equally valid files; do not regenerate unless the format changes.

Each file that must be rejected is shown to be otherwise consistent where that
is possible: the reference opens it once the rule under test is switched off.
A run takes about a minute, most of it in PBKDF2 at 10 million iterations.
"""
import hashlib
import json
import os
import pathlib

from cryptography.hazmat.primitives.asymmetric import ec

import qle
import vector_tools as vt

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors"
manifest = json.loads((OUT / "manifest.json").read_text())
SEED_A, SEED_B, SEED_C = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
PUB_A, PUB_B = qle.public_key(SEED_A, version=1), qle.public_key(SEED_B, version=1)
PASSWORD = b"correct horse battery staple"
MSG = b"QLE test vector: hello, world."


def put(items, key, entry):
    """Replace the entry whose `key` field matches, in place, or append it."""
    for i, item in enumerate(items):
        if item[key] == entry[key]:
            items[i] = entry
            return
    items.append(entry)


def add(name, data, expect, note, *, seed=None, password=None, psk=None, expect_sender=None,
        signed_by=None):
    """expect is the plaintext, or None when decryption must fail."""
    (OUT / f"{name}.qle").write_bytes(data)
    sender = qle.signing_public_key(expect_sender, version=1) if expect_sender else None
    try:
        got, who = qle.decrypt_verified(data, seed=seed, password=password, psk=psk, sender=sender)
    except qle.QLEError:
        got, who = None, None
    assert got == expect, name
    assert who == (qle.signing_public_key(signed_by, version=1) if signed_by else None), name
    put(manifest["cases"], "name", {
        "name": name, "file": f"{name}.qle", "note": note,
        "seed": seed.hex() if seed is not None else None,
        "password": password.decode() if password is not None else None,
        "psk": psk.hex() if psk is not None else None,
        "expect_sender": expect_sender.hex() if expect_sender else None,
        "signed_by": signed_by.hex() if signed_by else None,
        "valid": expect is not None,
        "plaintext_len": len(expect) if expect is not None else None,
        "plaintext_sha256": hashlib.sha256(expect).hexdigest() if expect is not None else None,
    })


def opens(data, **credential):
    """Whether the reference, as the caller has patched it, opens the file to MSG."""
    try:
        return qle.decrypt(data, **credential) == MSG
    except qle.QLEError:
        return False


def header(stanzas, *, magic=qle.MAGIC, mode=qle.MODE_RECIPIENT, flags=0):
    return magic + bytes([mode, flags]) + len(stanzas).to_bytes(2, "big") + b"".join(stanzas)


def seal(body, file_key, plaintext=MSG, psk=None):
    mac, payload_key = qle.file_keys(file_key, psk, body)
    return body + mac + qle.seal_payload(payload_key, plaintext)


def password_file(password, iterations):
    """A password-mode file whose key is wrapped with exactly these inputs."""
    salt, key = os.urandom(qle.SALT_LEN), os.urandom(32)
    wrap_key = qle.password_wrap_key(password, salt, iterations)
    return seal(qle.MAGIC + bytes([qle.MODE_PASSWORD, 0]) + salt + iterations.to_bytes(4, "big")
                + qle.wrap_file_key(wrap_key, key), key)


# ---- An all-zero pre-shared key is the same as none, so it is refused ---------------
file_key = os.urandom(32)
body = qle.MAGIC + bytes([qle.MODE_RECIPIENT, qle.FLAG_PSK, 0, 1]) + qle.make_stanza(PUB_A, file_key)
add("bad-psk-all-zero", seal(body, file_key, b"zero key", psk=bytes(32)), None,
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
forged = b"Pay Bob 10000."
resealed = seal(signed[:5] + b"\x00" + signed[6:body_len], file_key, forged)  # signed flag cleared
add("ok-insider-removed-signature", resealed, forged,
    "recipient B rebuilt C's signed file as an unsigned one with different content. A reader "
    "that names no sender accepts it as an ordinary unsigned file: this is expected",
    seed=SEED_A)
add("bad-insider-removed-signature", resealed, None,
    "the same bytes, but the reader requires sender C: refused",
    seed=SEED_A, expect_sender=SEED_C)

# ---- Section 8, step 3 (draft 0.2): the stanzas must agree on the file key -----------
recover = qle._recover_file_key


def each_key_in_turn(data, mode, seed, password):
    """_recover_file_key for a reader without step 3's rule: it keeps the first
    key the stanzas give whose header MAC fits."""
    candidates, body_len = recover(data, mode, seed, password)
    mac = data[body_len:body_len + qle.MAC_LEN]
    return [k for k in candidates if qle.file_keys(k, None, data[:body_len])[0] == mac][:1], body_len


key_1, key_2 = os.urandom(32), os.urandom(32)
for which, mac_key in (("first", key_1), ("second", key_2)):
    data = seal(header([qle.make_stanza(PUB_A, key_1), qle.make_stanza(PUB_A, key_2)]), mac_key)
    with vt.replaced(qle, "_recover_file_key", each_key_in_turn):
        assert opens(data, seed=SEED_A)
    add(f"bad-stanzas-disagree-{which}", data, None,
        "two stanzas for the reader that wrap different file keys; the header MAC and the "
        f"payload fit the {which} stanza's key, so a reader that tried each key in turn "
        "would open it. A writer wraps one file key in every stanza, so a reader must "
        "refuse the file before computing any header MAC (section 8, step 3)", seed=SEED_A)
key = os.urandom(32)
add("ok-recipient-listed-twice",
    seal(header([qle.make_stanza(PUB_A, key), qle.make_stanza(PUB_A, key)]), key), MSG,
    "the reader listed twice: two stanzas, each wrapping the same file key", seed=SEED_A)


def most_recipients():
    """1024 stanzas, the most allowed: 1023 of zero bytes, whose ephemeral keys
    are not points, and the reader's last."""
    key = os.urandom(32)
    return seal(header([bytes(qle.STANZA_LEN)] * 1023 + [qle.make_stanza(PUB_A, key)]), key)


add("ok-recipient-count-max", most_recipients(), MSG,
    "1024 recipients, the most allowed; the first 1023 stanzas are zero bytes and must be "
    "skipped, and the last is the reader's", seed=SEED_A)

# ---- The magic value and the mode, with the header MAC recomputed ---------------------
key = os.urandom(32)
data = seal(header([qle.make_stanza(PUB_A, key)], magic=b"PLE1"), key)
with vt.replaced(qle, "MAGIC", b"PLE1"):
    assert opens(data, seed=SEED_A)
add("bad-magic", data, None,
    "magic 'PLE1' (one bit of 'QLE1' flipped) on a version 1 body, header MAC recomputed: "
    "reject", seed=SEED_A)
key = os.urandom(32)
data = seal(header([qle.make_stanza(PUB_A, key)], mode=0x03), key)
with vt.replaced(qle, "MODE_RECIPIENT", 0x03):
    assert opens(data, seed=SEED_A)
add("bad-mode", data, None,
    "unknown mode byte 0x03 on a recipient-mode body, header MAC recomputed: reject", seed=SEED_A)

# ---- Passwords and PBKDF2's iteration count ---------------------------------------------
data = password_file(b"", qle.PBKDF2_MIN)
with vt.replaced(qle, "password_ok", lambda password: True):
    assert opens(data, password=b"")
add("bad-password-empty", data, None,
    "file key wrapped under the empty password (PBKDF2, 600,000 iterations), opened with the "
    "empty password: a password has 1 to 128 bytes, so a reader must refuse it, without "
    "running PBKDF2, though the file is otherwise consistent", password=b"")
add("ok-password-one-byte", qle.encrypt(MSG, password=b"x", iterations=qle.PBKDF2_MIN, version=1),
    MSG, "password of one byte, the shortest allowed", password=b"x")
for name, iterations, note in (
        ("ok-password-iterations-default", qle.PBKDF2_DEFAULT, "1,000,000, the tool's default"),
        ("ok-password-iterations-max", qle.PBKDF2_MAX, "10,000,000, the most allowed")):
    add(name, qle.encrypt(MSG, password=PASSWORD, iterations=iterations, version=1), MSG,
        f"password mode, PBKDF2 with {note}", password=PASSWORD)
for name, iterations, bound, note in (
        ("bad-password-iterations-below-min", qle.PBKDF2_MIN - 1, "PBKDF2_MIN", "599,999, one below the minimum"),
        ("bad-password-iterations-above-max", qle.PBKDF2_MAX + 1, "PBKDF2_MAX", "10,000,001, one above the maximum")):
    data = password_file(PASSWORD, iterations)
    with vt.replaced(qle, bound, iterations):
        assert opens(data, password=PASSWORD)
    add(name, data, None,
        f"iteration count {note}, and the file key wrapped with exactly that count, so the "
        "file is otherwise consistent: a reader must refuse it before running PBKDF2",
        password=PASSWORD)

# ---- Coordinates must be below the field prime ---------------------------------------------
X0, Y0 = vt.point_with_x0()
X1, Y1 = vt.point_with_small_y()


def reducing_parse(data):
    """parse_ec_point for a reader that reduces each coordinate modulo p."""
    if len(data) != qle.EC_PK_LEN or data[0] != 0x04:
        raise ValueError("bad P-384 point")
    x, y = (int.from_bytes(data[i:i + 48], "big") % vt.P for i in (1, 49))
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), vt.encode(x, y))


def stanza_from(eph_pk, file_key):
    """A stanza for A whose ephemeral key is eph_pk, a point whose discrete
    logarithm nobody knows: the ECDH secret is computed with A's secret key."""
    ec_sk = qle.derive_keypair(SEED_A)[0]
    _, kem_pk = qle.parse_public(PUB_A)
    ss_kem, kem_ct = kem_pk.encapsulate()
    wrap_key = qle.recipient_wrap_key(ec_sk.exchange(ec.ECDH(), reducing_parse(eph_pk)), ss_kem,
                                      eph_pk, kem_ct, PUB_A)
    return eph_pk + kem_ct + qle.wrap_file_key(wrap_key, file_key)


for name, eph_pk, what in (
        ("bad-ephemeral-x-not-reduced", vt.encode(X0 + vt.P, Y0), "the point with x = 0, its x written as p"),
        ("bad-ephemeral-y-not-reduced", vt.encode(X1, Y1 + vt.P), f"a point with y = {Y1}, its y written as {Y1} + p")):
    key = os.urandom(32)
    data = seal(header([stanza_from(eph_pk, key)]), key)
    with vt.replaced(qle, "parse_ec_point", reducing_parse):
        assert opens(data, seed=SEED_A)
    add(name, data, None,
        f"the ephemeral key is {what}, not reduced modulo p; the wrap key binds these exact "
        "bytes, so a reader that reduced the coordinate would open the file. Coordinates must "
        "be below p, so the stanza must be skipped: reject", seed=SEED_A)

for note, point, valid in (
        ("with x = 0, which is on the curve", vt.encode(X0, Y0), True),
        ("with x = 0 written as p, not reduced modulo p", vt.encode(X0 + vt.P, Y0), False),
        (f"with y = {Y1}, which is on the curve", vt.encode(X1, Y1), True),
        (f"with y = {Y1} written as {Y1} + p, not reduced modulo p", vt.encode(X1, Y1 + vt.P), False)):
    data = point + PUB_A[qle.EC_PK_LEN:]
    try:
        qle.parse_public(data)
        accepted = True
    except ValueError:
        accepted = False
    assert accepted == valid, note
    put(manifest["public_keys"], "note", {"note": f"P-384 point {note}", "public_key": data.hex(), "valid": valid})

# ---- Key text: only space, tab, line feed and carriage return may surround it ------
text = qle.encode_public(PUB_A)
body = text[len(qle.PUB_PREFIX):]
assert "-" in body and "_" in body
added = [
    {"note": "public key surrounded by space, tab, CR and LF", "text": " \t" + text + "\r\n", "valid": True},
    {"note": "public key followed by a no-break space (U+00A0)", "text": text + "\u00a0", "valid": False},
    {"note": "public key preceded by a file separator (U+001C)", "text": "\u001c" + text, "valid": False},
    {"note": "public key followed by a vertical tab (U+000B)", "text": text + "\u000b", "valid": False},
    # Corrected forms of two texts gen_vectors.py first wrote: the first changed the
    # prefix too, and the second was a length no base64 text can have.
    {"note": "standard base64 alphabet (+ and /)",
     "text": qle.PUB_PREFIX + body.replace("-", "+").replace("_", "/"), "valid": False},
    {"note": "secret key one byte short", "text": qle.SEC_PREFIX + qle._b64(SEED_A[:31]), "valid": False},
]
for t in added:
    try:
        (qle.decode_secret if qle.SEC_PREFIX in t["text"] else qle.decode_public)(t["text"])
        ok = True
    except ValueError:
        ok = False
    assert ok == t["valid"], t["note"]
    put(manifest["key_texts"], "note", t)

# ---- Fingerprints -------------------------------------------------------------------
for seed_hex, key in manifest["keys"].items():
    key["fingerprint"] = qle.fingerprint(qle.public_key(bytes.fromhex(seed_hex), version=1))

(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(len(manifest["cases"]), "cases,", len(manifest["public_keys"]), "public keys,",
      len(manifest["key_texts"]), "key texts")
