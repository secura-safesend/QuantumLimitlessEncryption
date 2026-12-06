#!/usr/bin/env python3
"""Cross-check the Rust `qle` tool against the Python reference, both ways, for
both format versions.

usage: interop_test.py PATH_TO_QLE_BINARY
"""
import os
import pathlib
import subprocess
import sys
import tempfile

import qle

BIN = sys.argv[1]
ROOT = pathlib.Path(__file__).resolve().parents[2]
# The passphrase word list. Some words contain a dash (t-shirt), so a phrase is
# checked against the list rather than split on dashes.
WORDS = {line.split("\t")[1] for line in (ROOT / "rust" / "data" / "eff_large_wordlist.txt").read_text().splitlines()}
# Strong enough for the tool's floor on new passwords.
PASSWORD = "interop-pumice-brittle-overcast-sly"
# The cheapest Argon2id the format allows, to keep the test quick.
CHEAP = {"memory_mib": 256, "passes": 1}
CHEAP_ARGS = ["--memory", 256, "--passes", 1]
checks = 0


class Failed(Exception):
    """A check failed. The checks do not use assert, which python -O removes."""


def require(ok, *context):
    if not ok:
        raise Failed(*context)


def is_phrase(phrase, count):
    """Whether `phrase` is `count` words of the list joined by dashes."""
    if count == 1:
        return phrase in WORDS
    return any(phrase[:i] in WORDS and is_phrase(phrase[i + 1:], count - 1) for i, c in enumerate(phrase) if c == "-")


def run(*args, ok=True):
    r = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True)
    require((r.returncode == 0) == ok, (args, r.stderr))
    return r.stdout.strip() if ok else r.stderr.strip()


def recipients_file(path, *keys):
    path.write_text("".join(qle.encode_public(k) + "\n" for k in keys))
    return path


with tempfile.TemporaryDirectory() as d:
    d = pathlib.Path(d)
    # Keys made by Rust must be read identically by Python, and the reverse, in
    # both versions.
    rust_pub = run("keygen", d / "rust.key")
    rust_seed = qle.decode_secret((d / "rust.key").read_text())
    require(qle.encode_public(qle.public_key(rust_seed)) == rust_pub)
    require(rust_pub.startswith("QLE2PUB_"))
    py_seed = os.urandom(32)
    (d / "py.key").write_text(qle.encode_secret(py_seed) + "\n")
    for version in (1, 2):
        require(run("pub", "--format", version, d / "py.key") == qle.encode_public(qle.public_key(py_seed, version=version)))
        require(run("sigpub", "--format", version, d / "py.key") == qle.encode_signing_public(
            qle.signing_public_key(py_seed, version=version)))
        checks += 2
    require(run("pub", d / "py.key") == qle.encode_public(qle.public_key(py_seed)))
    psk = os.urandom(32)
    (d / "psk").write_bytes(psk)

    for version in (1, 2):
        rust_key, py_key = qle.public_key(rust_seed, version=version), qle.public_key(py_seed, version=version)
        # Writing version 1 must be asked for: version 1 keys alone are refused.
        fmt = ["--format", 1] if version == 1 else []
        sizes = (0, 1, 65535, 65536, 65537, 300_000) if version == 1 else (0, 1, 65536, 65537, 300_000)
        for n in sizes:
            msg = os.urandom(n)
            (d / "in").write_bytes(msg)
            for use_psk in (False, True):
                extra = ["--psk-file", d / "psk"] if use_psk else []
                kw = {"psk": psk} if use_psk else {}
                # Rust encrypts, Python decrypts (to two recipients: one given on
                # the command line, one in a recipients file).
                out = d / f"r{version}-{n}{use_psk}.qle"
                run("encrypt", *fmt, "-r", qle.encode_public(rust_key), "-R", recipients_file(d / "rcpt", py_key),
                    *extra, d / "in", out)
                require(out.read_bytes()[:4] == f"QLE{version}".encode())
                require(qle.decrypt(out.read_bytes(), seed=py_seed, **kw) == msg)
                require(qle.decrypt(out.read_bytes(), seed=rust_seed, **kw) == msg)
                # Python encrypts, Rust decrypts.
                src = d / f"p{version}-{n}{use_psk}.qle"
                src.write_bytes(qle.encrypt(msg, recipients=[rust_key], version=version, **kw))
                plain = d / f"p{version}-{n}{use_psk}.out"
                run("decrypt", "-k", d / "rust.key", *extra, src, plain)
                require(plain.read_bytes() == msg)
                checks += 3

    # Signed files, both directions and both versions, and the signing public key text forms.
    for version in (1, 2):
        rust_sig_key = qle.signing_public_key(rust_seed, version=version)
        rust_sig = run("sigpub", "--format", version, d / "rust.key")
        require(rust_sig == qle.encode_signing_public(rust_sig_key))
        (d / "py.sig").write_text(qle.encode_signing_public(qle.signing_public_key(py_seed, version=version)) + "\n")
        (d / "rust.sig").write_text(rust_sig + "\n")
        other = 3 - version
        (d / "py-other.sig").write_text(qle.encode_signing_public(qle.signing_public_key(py_seed, version=other)) + "\n")
        py_key = qle.public_key(py_seed, version=version)
        fmt = ["--format", 1] if version == 1 else []
        for n in (0, 1, 65536, 300_000):
            msg = os.urandom(n)
            (d / "sin").write_bytes(msg)
            out = d / f"sr{version}-{n}.qle"
            run("encrypt", *fmt, "-r", qle.encode_public(py_key), "--sign", d / "rust.key", d / "sin", out)
            plain, who = qle.decrypt_verified(out.read_bytes(), seed=py_seed, sender=rust_sig_key)
            require(plain == msg and who == rust_sig_key)
            src = d / f"sp{version}-{n}.qle"
            src.write_bytes(qle.encrypt(msg, recipients=[qle.public_key(rust_seed, version=version)], signer=py_seed,
                                        version=version))
            run("decrypt", "-k", d / "rust.key", "--from", d / "py.sig", src, d / f"sp{version}-{n}.out")
            require((d / f"sp{version}-{n}.out").read_bytes() == msg)
            # The wrong expected sender must fail and leave no output.
            run("decrypt", "-k", d / "rust.key", "--from", d / "rust.sig", src, d / f"sp{version}-{n}.bad", ok=False)
            require(not (d / f"sp{version}-{n}.bad").exists())
            # So must the right sender's key of the other version, with a hint.
            err = run("decrypt", "-k", d / "rust.key", "--from", d / "py-other.sig", src, d / f"sp{version}-{n}.bad",
                      ok=False)
            require("version" in err, err)
            require(not (d / f"sp{version}-{n}.bad").exists())
            checks += 4

    # Password mode, both directions and both versions.
    msg = b"password interop"
    (d / "pin").write_bytes(msg)
    (d / "pwfile").write_text(PASSWORD + "\n")
    (d / "wrongpw").write_text("not-the-password-at-all-really\n")
    run("encrypt", "--password-file", d / "pwfile", *CHEAP_ARGS, d / "pin", d / "pw.qle")
    require((d / "pw.qle").read_bytes()[:4] == b"QLE2")
    require(qle.decrypt((d / "pw.qle").read_bytes(), password=PASSWORD.encode()) == msg)
    run("encrypt", "--format", 1, "--password-file", d / "pwfile", "--iterations", qle.PBKDF2_MIN, d / "pin", d / "pw1.qle")
    require((d / "pw1.qle").read_bytes()[:4] == b"QLE1")
    require(qle.decrypt((d / "pw1.qle").read_bytes(), password=PASSWORD.encode()) == msg)
    (d / "pw2.qle").write_bytes(qle.encrypt(msg, password=PASSWORD.encode(), **CHEAP))
    run("decrypt", "--password-file", d / "pwfile", d / "pw2.qle", d / "pw2.out")
    require((d / "pw2.out").read_bytes() == msg)
    (d / "pw3.qle").write_bytes(qle.encrypt(msg, password=PASSWORD.encode(), version=1, iterations=qle.PBKDF2_MIN))
    run("decrypt", "--password-file", d / "pwfile", d / "pw3.qle", d / "pw3.out")
    require((d / "pw3.out").read_bytes() == msg)
    checks += 4
    # PBKDF2 settings are refused for version 2, and Argon2id settings for version 1.
    run("encrypt", "--password-file", d / "pwfile", "--iterations", qle.PBKDF2_MIN, d / "pin", d / "x.qle", ok=False)
    run("encrypt", "--format", 1, "--password-file", d / "pwfile", "--memory", 256, d / "pin", d / "x.qle", ok=False)
    # Argon2id settings outside the format's range are refused.
    run("encrypt", "--password-file", d / "pwfile", "--memory", 255, d / "pin", d / "x.qle", ok=False)
    run("encrypt", "--password-file", d / "pwfile", "--passes", 5, d / "pin", d / "x.qle", ok=False)
    require(not (d / "x.qle").exists())
    checks += 4

    # A password that is not Unicode-normalised (here "e" + combining accent) is
    # valid in the format. The tool normalises what it is given, so it must also
    # try the exact bytes.
    raw = b"cafe\xcc\x81 au lait 12345"
    (d / "nfdpw").write_bytes(raw + b"\n")
    (d / "nfd.qle").write_bytes(qle.encrypt(msg, password=raw, **CHEAP))
    run("decrypt", "--password-file", d / "nfdpw", d / "nfd.qle", d / "nfd.out")
    require((d / "nfd.out").read_bytes() == msg)
    (d / "nfd1.qle").write_bytes(qle.encrypt(msg, password=raw, version=1, iterations=qle.PBKDF2_MIN))
    run("decrypt", "--password-file", d / "nfdpw", d / "nfd1.qle", d / "nfd1.out")
    require((d / "nfd1.out").read_bytes() == msg)
    # An all-zero pre-shared key is refused by both, when writing.
    (d / "zeropsk").write_bytes(bytes(32))
    run("encrypt", "-r", rust_pub, "--psk-file", d / "zeropsk", d / "pin", d / "zero.qle", ok=False)
    require(not (d / "zero.qle").exists())
    try:
        qle.encrypt(msg, recipients=[qle.public_key(rust_seed)], psk=bytes(32))
        raise Failed("all-zero pre-shared key accepted")
    except ValueError:
        pass
    # Version 1 keys without --format 1 are refused, with advice.
    err = run("encrypt", "-r", qle.encode_public(qle.public_key(py_seed, version=1)), d / "pin", d / "v1.qle", ok=False)
    require("--format 1" in err, err)
    require(not (d / "v1.qle").exists())
    # Recipients of mixed versions are refused by both.
    mixed = ["-r", qle.encode_public(qle.public_key(py_seed, version=1)), "-r", rust_pub]
    run("encrypt", *mixed, d / "pin", d / "mixed.qle", ok=False)
    require(not (d / "mixed.qle").exists())
    try:
        qle.encrypt(msg, recipients=[qle.public_key(py_seed, version=1), qle.public_key(rust_seed)])
        raise Failed("mixed-version recipients accepted")
    except ValueError:
        pass
    checks += 6

    # Re-encryption: a version 1 file (here signed and with a pre-shared key) is
    # opened and locked again as version 2, for Python to read.
    msg = os.urandom(70_000)
    (d / "old.qle").write_bytes(qle.encrypt(msg, recipients=[qle.public_key(rust_seed, version=1)], psk=psk,
                                            signer=py_seed, version=1))
    (d / "py1.sig").write_text(qle.encode_signing_public(qle.signing_public_key(py_seed, version=1)) + "\n")
    run("reencrypt", "-k", d / "rust.key", "--psk-file", d / "psk", "--from", d / "py1.sig",
        "-r", qle.encode_public(qle.public_key(py_seed)), d / "old.qle", d / "new.qle")
    require((d / "new.qle").read_bytes()[:4] == b"QLE2")
    require(qle.decrypt_verified((d / "new.qle").read_bytes(), seed=py_seed) == (msg, None))
    # Re-encryption to a new password, then back to keys with a new pre-shared key.
    run("reencrypt", "-k", d / "rust.key", "--psk-file", d / "psk", "--new-password-file", d / "pwfile", *CHEAP_ARGS,
        d / "old.qle", d / "new-pw.qle")
    require(qle.decrypt((d / "new-pw.qle").read_bytes(), password=PASSWORD.encode()) == msg)
    psk2 = os.urandom(32)
    (d / "psk2").write_bytes(psk2)
    run("reencrypt", "--password-file", d / "pwfile", "--new-psk-file", d / "psk2", "-r", rust_pub,
        d / "new-pw.qle", d / "new-psk.qle")
    require(qle.decrypt((d / "new-psk.qle").read_bytes(), seed=rust_seed, psk=psk2) == msg)
    # A file that fails to open leaves no output.
    run("reencrypt", "-k", d / "rust.key", "-r", rust_pub, d / "old.qle", d / "nopsk.qle", ok=False)
    require(not (d / "nopsk.qle").exists())
    checks += 4

    # A failed decryption must leave no output file behind.
    run("decrypt", "--password-file", d / "wrongpw", d / "pw2.qle", d / "bad.out", ok=False)
    for version in (1, 2):
        bad = bytearray((d / f"r{version}-300000False.qle").read_bytes())
        bad[-1] ^= 1  # corrupt the last chunk only
        (d / "corrupt.qle").write_bytes(bad)
        run("decrypt", "-k", d / "rust.key", d / "corrupt.qle", d / "bad.out", ok=False)
        require(not (d / "bad.out").exists())
    require(not [p for p in d.iterdir() if "qle-tmp" in p.name])
    # Refuses to overwrite.
    run("decrypt", "--password-file", d / "pwfile", d / "pw2.qle", d / "pw2.out", ok=False)
    require((d / "pw2.out").read_bytes() == b"password interop")
    # Refuses a short or easily guessed new password.
    for weak in ("short", "password1234", "correcthorsebatterystaple"):
        (d / "weakpw").write_text(weak + "\n")
        run("encrypt", "--password-file", d / "weakpw", d / "pin", d / "weak.qle", ok=False)
        require(not (d / "weak.qle").exists())
    # A generated passphrase is accepted.
    phrase = run("passphrase")
    require(is_phrase(phrase, 6), phrase)
    (d / "phrase").write_text(phrase + "\n")
    run("encrypt", "--password-file", d / "phrase", *CHEAP_ARGS, d / "pin", d / "phrase.qle")
    require(qle.decrypt((d / "phrase.qle").read_bytes(), password=phrase.encode()) == b"password interop")
    # Output files are private to the owner.
    require((d / "pw2.out").stat().st_mode & 0o077 == 0)
    require((d / "phrase.qle").stat().st_mode & 0o077 == 0)
    checks += 9

    # Each side's default password stretching, which the other must read: the
    # tool's defaults are those the specifications recommend.
    msg = b"defaults interop"
    (d / "din").write_bytes(msg)
    run("encrypt", "--password-file", d / "pwfile", d / "din", d / "d2.qle")
    data = (d / "d2.qle").read_bytes()
    require(data[:4] == b"QLE2" and int.from_bytes(data[22:26], "big") == qle.ARGON2_MEMORY_DEFAULT
            and int.from_bytes(data[26:30], "big") == qle.ARGON2_PASSES_DEFAULT, data[:30])
    require(qle.decrypt(data, password=PASSWORD.encode()) == msg)
    run("encrypt", "--format", 1, "--password-file", d / "pwfile", d / "din", d / "d1.qle")
    data = (d / "d1.qle").read_bytes()
    require(data[:4] == b"QLE1" and int.from_bytes(data[22:26], "big") == qle.PBKDF2_DEFAULT, data[:26])
    require(qle.decrypt(data, password=PASSWORD.encode()) == msg)
    for version in (1, 2):
        (d / f"pd{version}.qle").write_bytes(qle.encrypt(msg, password=PASSWORD.encode(), version=version))
        run("decrypt", "--password-file", d / "pwfile", d / f"pd{version}.qle", d / f"pd{version}.out")
        require((d / f"pd{version}.out").read_bytes() == msg)
    checks += 4

print(f"interop: {checks} checks passed")
