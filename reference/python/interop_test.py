#!/usr/bin/env python3
"""Cross-check the Rust `qle` tool against the Python reference, both ways.

usage: interop_test.py PATH_TO_QLE_BINARY
"""
import os
import pathlib
import subprocess
import sys
import tempfile

import qle

BIN = sys.argv[1]
PASSWORD = "interop password"
checks = 0


def run(*args, ok=True):
    r = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True)
    assert (r.returncode == 0) == ok, (args, r.stderr)
    return r.stdout.strip()


with tempfile.TemporaryDirectory() as d:
    d = pathlib.Path(d)
    # Keys made by Rust must be read identically by Python, and the reverse.
    rust_pub = run("keygen", d / "rust.key")
    rust_seed = qle.decode_secret((d / "rust.key").read_text())
    assert qle.encode_public(qle.public_key(rust_seed)) == rust_pub
    py_seed = os.urandom(32)
    (d / "py.key").write_text(qle.encode_secret(py_seed) + "\n")
    assert run("pub", d / "py.key") == qle.encode_public(qle.public_key(py_seed))
    psk = os.urandom(32)
    (d / "psk").write_bytes(psk)

    for n in (0, 1, 65535, 65536, 65537, 300_000):
        msg = os.urandom(n)
        (d / "in").write_bytes(msg)
        for use_psk in (False, True):
            extra = ["--psk-file", d / "psk"] if use_psk else []
            kw = {"psk": psk} if use_psk else {}
            # Rust encrypts, Python decrypts (to two recipients).
            out = d / f"r{n}{use_psk}.qle"
            run("encrypt", "-r", rust_pub, "-r", qle.encode_public(qle.public_key(py_seed)),
                *extra, d / "in", out)
            assert qle.decrypt(out.read_bytes(), seed=py_seed, **kw) == msg
            assert qle.decrypt(out.read_bytes(), seed=rust_seed, **kw) == msg
            # Python encrypts, Rust decrypts.
            src = d / f"p{n}{use_psk}.qle"
            src.write_bytes(qle.encrypt(msg, recipients=[qle.public_key(rust_seed)], **kw))
            plain = d / f"p{n}{use_psk}.out"
            run("decrypt", "-k", d / "rust.key", *extra, src, plain)
            assert plain.read_bytes() == msg
            checks += 3

    # Signed files, both directions, and the signing public key text form.
    rust_sig = run("sigpub", d / "rust.key")
    assert rust_sig == qle.encode_signing_public(qle.signing_public_key(rust_seed))
    (d / "py.sig").write_text(qle.encode_signing_public(qle.signing_public_key(py_seed)) + "\n")
    (d / "rust.sig").write_text(rust_sig + "\n")
    for n in (0, 1, 65536, 300_000):
        msg = os.urandom(n)
        (d / "sin").write_bytes(msg)
        out = d / f"sr{n}.qle"
        run("encrypt", "-r", qle.encode_public(qle.public_key(py_seed)), "--sign", d / "rust.key", d / "sin", out)
        plain, who = qle.decrypt_verified(out.read_bytes(), seed=py_seed,
                                          sender=qle.signing_public_key(rust_seed))
        assert plain == msg and who == qle.signing_public_key(rust_seed)
        src = d / f"sp{n}.qle"
        src.write_bytes(qle.encrypt(msg, recipients=[qle.public_key(rust_seed)], signer=py_seed))
        run("decrypt", "-k", d / "rust.key", "--from", d / "py.sig", src, d / f"sp{n}.out")
        assert (d / f"sp{n}.out").read_bytes() == msg
        # The wrong expected sender must fail and leave no output.
        run("decrypt", "-k", d / "rust.key", "--from", d / "rust.sig", src, d / f"sp{n}.bad", ok=False)
        assert not (d / f"sp{n}.bad").exists()
        checks += 3

    # Password mode, both directions.
    msg = b"password interop"
    (d / "pin").write_bytes(msg)
    (d / "pwfile").write_text(PASSWORD + "\n")
    (d / "wrongpw").write_text("not the password\n")
    run("encrypt", "--password-file", d / "pwfile", "--iterations", qle.PBKDF2_MIN, d / "pin", d / "pw.qle")
    assert qle.decrypt((d / "pw.qle").read_bytes(), password=PASSWORD.encode()) == msg
    (d / "pw2.qle").write_bytes(qle.encrypt(msg, password=PASSWORD.encode(), iterations=qle.PBKDF2_MIN))
    run("decrypt", "--password-file", d / "pwfile", d / "pw2.qle", d / "pw2.out")
    assert (d / "pw2.out").read_bytes() == msg
    checks += 2

    # A password that is not Unicode-normalised (here "e" + combining accent) is
    # valid in the format. The tool normalises what it is given, so it must also
    # try the exact bytes.
    raw = b"cafe\xcc\x81 au lait 12345"
    (d / "nfd.qle").write_bytes(qle.encrypt(msg, password=raw, iterations=qle.PBKDF2_MIN))
    (d / "nfdpw").write_bytes(raw + b"\n")
    run("decrypt", "--password-file", d / "nfdpw", d / "nfd.qle", d / "nfd.out")
    assert (d / "nfd.out").read_bytes() == msg
    # An all-zero pre-shared key is refused by both, when writing.
    (d / "zeropsk").write_bytes(bytes(32))
    run("encrypt", "-r", rust_pub, "--psk-file", d / "zeropsk", d / "pin", d / "zero.qle", ok=False)
    assert not (d / "zero.qle").exists()
    try:
        qle.encrypt(msg, recipients=[qle.public_key(rust_seed)], psk=bytes(32))
        raise AssertionError("all-zero pre-shared key accepted")
    except ValueError:
        pass
    checks += 2

    # A failed decryption must leave no output file behind.
    run("decrypt", "--password-file", d / "wrongpw", d / "pw2.qle", d / "bad.out", ok=False)
    bad = bytearray((d / "r300000False.qle").read_bytes())
    bad[-1] ^= 1  # corrupt the last chunk only
    (d / "corrupt.qle").write_bytes(bad)
    run("decrypt", "-k", d / "rust.key", d / "corrupt.qle", d / "bad.out", ok=False)
    assert not (d / "bad.out").exists()
    assert not [p for p in d.iterdir() if "qle-tmp" in p.name]
    # Refuses to overwrite.
    run("decrypt", "--password-file", d / "pwfile", d / "pw2.qle", d / "pw2.out", ok=False)
    assert (d / "pw2.out").read_bytes() == msg
    # Refuses a short new password.
    (d / "shortpw").write_text("short\n")
    run("encrypt", "--password-file", d / "shortpw", d / "pin", d / "short.qle", ok=False)
    assert not (d / "short.qle").exists()
    # Output files are private to the owner.
    assert (d / "pw2.out").stat().st_mode & 0o077 == 0
    checks += 5

print(f"interop: {checks} checks passed")
