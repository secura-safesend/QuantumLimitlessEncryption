#!/usr/bin/env python3
"""Add to ../../vectors/v2 the version 2 test vectors that came out of review.

Each run replaces, in place, only the cases and public keys defined here,
matched by name or note; every other vector stays byte-for-byte the same.
gen_vectors_v2.py rewrites the whole folder, so run this script again after
it, or these vectors are lost. Encryption uses fresh randomness, so a run
gives different, equally valid files; do not re-run unless the format changes.

Each file that must be rejected is shown to be otherwise consistent: the
reference opens it once the rule under test is switched off. A run takes
about a minute and needs about 300 MiB of memory.
"""
import hashlib
import json
import os
import pathlib

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec

import frodokem
import qle
import vector_tools as vt

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "v2"
manifest = json.loads((OUT / "manifest.json").read_text())
SEED_A, SEED_B = bytes(range(32)), bytes(range(32, 64))
PUB_A, SIG_B = qle.public_key(SEED_A), qle.signing_public_key(SEED_B)
PASSWORD = b"correct horse battery staple"
MSG = b"QLE test vector: hello, world."


def put(items, key, entry):
    """Replace the entry whose `key` field matches, in place, or append it."""
    for i, item in enumerate(items):
        if item[key] == entry[key]:
            items[i] = entry
            return
    items.append(entry)


def add(name, data, expect, note, *, seed=None, password=None):
    """expect is the plaintext, or None when decryption must fail."""
    (OUT / f"{name}.qle").write_bytes(data)
    try:
        got, signer = qle.decrypt_verified(data, seed=seed, password=password)
    except qle.QLEError:
        got, signer = None, None
    assert got == expect and signer is None, name
    put(manifest["cases"], "name", {
        "name": name, "file": f"{name}.qle", "note": note,
        "seed": seed.hex() if seed is not None else None,
        "password": password.decode() if password is not None else None,
        "psk": None, "expect_sender": None, "signed_by": None,
        "valid": expect is not None,
        "plaintext_len": len(expect) if expect is not None else None,
        "plaintext_sha256": hashlib.sha256(expect).hexdigest() if expect is not None else None,
    })


def opens(data, **credential):
    """Whether the reference, as the caller has patched it, opens the file."""
    try:
        return qle.decrypt(data, **credential) == MSG
    except qle.QLEError:
        return False


def header(stanzas):
    return qle.MAGIC2 + bytes([qle.MODE_RECIPIENT, 0]) + len(stanzas).to_bytes(2, "big") + b"".join(stanzas)


def seal(body, file_key):
    mac, payload_key = qle.file_keys2(file_key, None, body)
    return body + mac + qle.seal_payload(payload_key, MSG)


# ---- Section 8, step 3: the stanzas must agree on the file key ----------------------------
recover = qle._recover_file_key2


def each_key_in_turn(data, mode, seed, password):
    """_recover_file_key2 for a reader without step 3's rule: it keeps the first
    key the stanzas give whose header MAC fits."""
    candidates, body_len = recover(data, mode, seed, password)
    mac = data[body_len:body_len + qle.MAC_LEN]
    return [k for k in candidates if qle.file_keys2(k, None, data[:body_len])[0] == mac][:1], body_len


key_1, key_2 = os.urandom(32), os.urandom(32)
for which, mac_key in (("first", key_1), ("second", key_2)):
    data = seal(header([qle.make_stanza2(PUB_A, key_1), qle.make_stanza2(PUB_A, key_2)]), mac_key)
    with vt.replaced(qle, "_recover_file_key2", each_key_in_turn):
        assert opens(data, seed=SEED_A)
    add(f"bad-stanzas-disagree-{which}", data, None,
        "two stanzas for the reader that wrap different file keys; the header MAC and the "
        f"payload fit the {which} stanza's key, so a reader that tried each key in turn "
        "would open it. A writer wraps one file key in every stanza, so a reader must "
        "refuse the file before computing any header MAC (section 8, step 3)", seed=SEED_A)
key = os.urandom(32)
add("ok-recipient-listed-twice",
    seal(header([qle.make_stanza2(PUB_A, key), qle.make_stanza2(PUB_A, key)]), key), MSG,
    "the reader listed twice: two stanzas, each wrapping the same file key: a reader must "
    "decrypt it", seed=SEED_A)

# ---- Passwords ----------------------------------------------------------------------------
salt, key = os.urandom(qle.SALT_LEN), os.urandom(32)
wrap_key = qle.password_wrap_key2(b"", salt, qle.ARGON2_MEMORY_MIN, qle.ARGON2_PASSES_MIN)
data = seal(qle.MAGIC2 + bytes([qle.MODE_PASSWORD, 0]) + salt
            + qle.ARGON2_MEMORY_MIN.to_bytes(4, "big") + qle.ARGON2_PASSES_MIN.to_bytes(4, "big")
            + qle.wrap_file_key2(wrap_key, key), key)
with vt.replaced(qle, "password_ok", lambda password: True):
    assert opens(data, password=b"")
add("bad-password-empty", data, None,
    "file key wrapped under the empty password (Argon2id, 256 MiB, 1 pass), opened with the "
    "empty password: a password has 1 to 128 bytes, so a reader must refuse it, without "
    "running Argon2id, though the file is otherwise consistent", password=b"")
for name, memory, passes, note in (
        ("ok-password-passes-max", 256, 4, "Argon2id with 256 MiB and 4 passes, the most allowed"),
        ("ok-password-memory-300", 300, 2, "Argon2id with 300 MiB, not a power of two, and 2 passes")):
    add(name, qle.encrypt(MSG, password=PASSWORD, memory_mib=memory, passes=passes), MSG,
        f"password mode, {note}: a reader must decrypt it", password=PASSWORD)

# ---- FrodoKEM: decapsulation must compare C as well as B' --------------------------------
C1_LEN = frodokem.D * frodokem.NBAR * frodokem.N // 8


def c_not_compared(sk, ct):
    """FrodoKEM decapsulation that compares only B', not C, with its re-encryption."""
    f = frodokem
    c1, c2, salt = ct[:C1_LEN], ct[C1_LEN:-f.LEN_SALT], ct[-f.LEN_SALT:]
    pk = sk[f.LEN_S:f.LEN_S + f.PUBLIC_KEY_LEN]
    s_t = np.frombuffer(sk[f.LEN_S + f.PUBLIC_KEY_LEN:-f.LEN_PKH], dtype="<u2").astype(np.uint16)
    b_p = f.unpack(c1, f.NBAR, f.N)
    mu = f.decode(f.unpack(c2, f.NBAR, f.NBAR) - f.mul(b_p, s_t.reshape(f.NBAR, f.N).T))
    g2 = f.shake(sk[-f.LEN_PKH:] + mu + salt, f.LEN_SEED_SE + f.LEN_K)
    b_pp, _ = f._encrypt_matrices(pk[:f.LEN_SEED_A], pk[f.LEN_SEED_A:], g2[:f.LEN_SEED_SE], mu)
    k = g2[f.LEN_SEED_SE:] if np.array_equal(b_p, b_pp) else sk[:f.LEN_S]
    return f.shake(c1 + c2 + salt + k, f.LEN_SS)


def c2_changed_stanza(file_key):
    """A stanza whose FrodoKEM ciphertext has C[0,0] changed by 1, which does not
    change the message it decodes to, and whose wrap key uses the shared secret
    that c_not_compared returns for it."""
    ec_pk, kem_pk, frodo_pk = qle.parse_public2(PUB_A)
    eph = ec.derive_private_key(qle.scalar(os.urandom(56)), ec.SECP384R1())
    eph_pk = qle.ec_public_bytes(eph.public_key())
    ss_kem, kem_ct = kem_pk.encapsulate()
    mu, salt = os.urandom(frodokem.LEN_MU), os.urandom(frodokem.LEN_SALT)
    frodo_ct, ss_frodo = frodokem.encaps(frodo_pk, mu, salt)
    g2 = frodokem.shake(frodokem.shake(frodo_pk, frodokem.LEN_PKH) + mu + salt,
                        frodokem.LEN_SEED_SE + frodokem.LEN_K)
    k = g2[frodokem.LEN_SEED_SE:]
    assert frodokem.shake(frodo_ct + k, frodokem.LEN_SS) == ss_frodo
    changed = bytearray(frodo_ct)
    changed[C1_LEN + 1] ^= 0x01  # the low byte of C[0,0], packed most significant byte first
    changed = bytes(changed)
    wrap_key = qle.recipient_wrap_key2(eph.exchange(ec.ECDH(), ec_pk), ss_kem,
                                       frodokem.shake(changed + k, frodokem.LEN_SS),
                                       eph_pk, kem_ct, changed, PUB_A)
    return eph_pk + kem_ct + changed + qle.wrap_file_key2(wrap_key, file_key)


key = os.urandom(32)
data = seal(header([c2_changed_stanza(key)]), key)
with vt.replaced(frodokem, "decaps", c_not_compared):
    assert opens(data, seed=SEED_A)
add("bad-frodo-c2", data, None,
    "the low bit of the first entry of C, in the FrodoKEM ciphertext's c2, flipped, which "
    "leaves the message it decodes to unchanged; the wrap key uses the shared secret that a "
    "decapsulation comparing only B' with its re-encryption would return; header MAC "
    "recomputed. Decapsulation must compare C too, so it rejects implicitly and the stanza "
    "does not unwrap: reject", seed=SEED_A)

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
    ec_sk = qle.derive_keypair2(SEED_A)[0]
    _, kem_pk, frodo_pk = qle.parse_public2(PUB_A)
    ss_ecdh = ec_sk.exchange(ec.ECDH(), reducing_parse(eph_pk))
    ss_kem, kem_ct = kem_pk.encapsulate()
    frodo_ct, ss_frodo = frodokem.encaps(frodo_pk, os.urandom(32), os.urandom(64))
    wrap_key = qle.recipient_wrap_key2(ss_ecdh, ss_kem, ss_frodo, eph_pk, kem_ct, frodo_ct, PUB_A)
    return eph_pk + kem_ct + frodo_ct + qle.wrap_file_key2(wrap_key, file_key)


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
        (f"with y = {Y1}, which is on the curve", vt.encode(X1, Y1), True),
        (f"with y = {Y1} written as {Y1} + p, not reduced modulo p", vt.encode(X1, Y1 + vt.P), False)):
    for items, kind, data, parse in (
            ("public_keys", "P-384", point + PUB_A[qle.EC_PK_LEN:], qle.parse_public2),
            ("signing_public_keys", "ECDSA", SIG_B[:qle.SIG_PK_LEN] + point, qle.parse_signing_public2)):
        try:
            parse(data)
            accepted = True
        except ValueError:
            accepted = False
        assert accepted == valid, note
        put(manifest[items], "note", {"note": f"{kind} point {note}", "public_key": data.hex(), "valid": valid})

(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(len(manifest["cases"]), "cases,", len(manifest["public_keys"]), "public keys,",
      len(manifest["signing_public_keys"]), "signing public keys,", len(manifest["key_texts"]), "key texts")
