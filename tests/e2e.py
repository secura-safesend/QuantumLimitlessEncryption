#!/usr/bin/env python3
"""End-to-end tests of the `qle` command-line tool in real-life scenarios.

usage: e2e.py PATH_TO_QLE_BINARY

Set QLE_E2E_BIG_MIB to change the size of the large-file test (default 256).
Unix only. Needs `tar`. Uses the Python reference for cross-checks if importable.
"""
import hashlib
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor

if not __debug__:  # python -O removes assert statements, and most checks below are asserts
    sys.exit("e2e.py: run it without -O (or PYTHONOPTIMIZE): its checks use assert, which -O removes")

BIN = os.path.abspath(sys.argv[1])
BIG_MIB = int(os.environ.get("QLE_E2E_BIG_MIB", "256"))
# Sizes in a version 2 file (docs/SPEC.md): the fixed header, one recipient's
# stanza, the header MAC, a chunk's tag, and the signature block.
HEADER, STANZA, MAC, TAG, SIGNATURE_BLOCK = 8, 23409, 48, 16, 7428
STANZA_V1, SIGNATURE_BLOCK_V1 = 1713, 7235
# The cheapest password stretching the format allows, to keep the tests quick.
CHEAP = ("--memory", 256, "--passes", 1)
STRONG_PASSWORD = "plinth-oyster-gravel-sonnet-mosaic"
ROOT = pathlib.Path(__file__).resolve().parents[1]
# The passphrase word list. Some words contain a dash (t-shirt), so a phrase is
# checked against the list rather than split on dashes.
WORDS = {line.split("\t")[1] for line in (ROOT / "rust" / "data" / "eff_large_wordlist.txt").read_text().splitlines()}
results = []


def is_phrase(phrase, count):
    """Whether `phrase` is `count` words of the list joined by dashes."""
    if count == 1:
        return phrase in WORDS
    return any(phrase[:i] in WORDS and is_phrase(phrase[i + 1:], count - 1) for i, c in enumerate(phrase) if c == "-")


def qle(*args, ok=True, cwd=None):
    r = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True, cwd=cwd)
    if (r.returncode == 0) != ok:
        raise AssertionError(f"qle {' '.join(map(str, args))}: exit {r.returncode}: {r.stderr.strip()}")
    return r.stdout.strip()


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def leftovers(directory):
    return [p.name for p in pathlib.Path(directory).iterdir() if "qle-tmp" in p.name]


def scenario(fn):
    start = time.time()
    with tempfile.TemporaryDirectory(prefix="qle-e2e-") as d:
        try:
            detail = fn(pathlib.Path(d)) or ""
            results.append((True, fn.__doc__.strip(), detail, time.time() - start))
        except Exception as e:  # noqa: BLE001 - report every failure
            results.append((False, fn.__doc__.strip(), f"{type(e).__name__}: {e}", time.time() - start))
    return fn


def keypair(d, name):
    pub = qle("keygen", d / f"{name}.key")
    return d / f"{name}.key", pub


@scenario
def large_file(d):
    """Large file: encrypt, decrypt, compare"""
    key, pub = keypair(d, "me")
    src = d / "big.bin"
    block = os.urandom(1 << 20)
    with open(src, "wb") as f:
        for i in range(BIG_MIB):
            f.write(i.to_bytes(8, "big") + block[8:])
        f.write(b"tail")  # not a multiple of the chunk size
    t = time.time()
    qle("encrypt", "-r", pub, src, d / "big.qle")
    enc = time.time() - t
    t = time.time()
    qle("decrypt", "-k", key, d / "big.qle", d / "big.out")
    dec = time.time() - t
    assert sha(src) == sha(d / "big.out")
    size = src.stat().st_size
    overhead = (d / "big.qle").stat().st_size - size
    assert overhead == HEADER + STANZA + MAC + TAG * -(-size // 65536)
    return f"{BIG_MIB} MiB: encrypt {BIG_MIB / enc:.0f} MiB/s, decrypt {BIG_MIB / dec:.0f} MiB/s including disk"


@scenario
def folder_backup(d):
    """Back up a folder: tar, encrypt, decrypt, untar, compare every file"""
    key, pub = keypair(d, "backup")
    tree = d / "docs"
    files = {
        "report.txt": b"Quarterly numbers\n" * 500,
        "empty.dat": b"",
        "photo.jpg": os.urandom(300_000),
        "notes/日本語 メモ.txt": "こんにちは\n".encode(),
        "notes/with spaces & symbols!.md": b"# title\n",
        "data/exact-chunk.bin": os.urandom(65536),
        "data/two-chunks-plus-one.bin": os.urandom(131073),
    }
    for name, content in files.items():
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    subprocess.run(["tar", "-cf", d / "docs.tar", "-C", d, "docs"], check=True)
    qle("encrypt", "-r", pub, d / "docs.tar", d / "docs.tar.qle")
    (d / "restore").mkdir()
    qle("decrypt", "-k", key, d / "docs.tar.qle", d / "restore" / "docs.tar")
    subprocess.run(["tar", "-xf", d / "restore" / "docs.tar", "-C", d / "restore"], check=True)
    for name, content in files.items():
        assert (d / "restore" / "docs" / name).read_bytes() == content, name
    return f"{len(files)} files, including empty, Unicode-named and chunk-boundary sizes"


@scenario
def team_sharing(d):
    """Share with a team: five recipients from a list file; an outsider is refused"""
    people = {n: keypair(d, n) for n in ("ana", "ben", "chen", "dia", "eli")}
    _, outsider_pub = keypair(d, "outsider")
    (d / "team.txt").write_text(
        "# project team\n\n" + "\n".join(f"{pub}" for _, pub in people.values()) + "\n# end\n")
    (d / "plan.txt").write_bytes(b"launch on Friday\n")
    qle("encrypt", "-R", d / "team.txt", d / "plan.txt", d / "plan.qle")
    for name, (key, _) in people.items():
        qle("decrypt", "-k", key, d / "plan.qle", d / f"plan-{name}.txt")
        assert (d / f"plan-{name}.txt").read_bytes() == b"launch on Friday\n"
    qle("decrypt", "-k", d / "outsider.key", d / "plan.qle", d / "stolen.txt", ok=False)
    assert not (d / "stolen.txt").exists()
    assert (d / "plan.qle").stat().st_size == HEADER + 5 * STANZA + MAC + 17 + TAG
    return "5 recipients each decrypt; outsider gets nothing"


@scenario
def password_with_unicode(d):
    """Password with accents typed two ways (composed and decomposed) opens the same file"""
    composed = unicodedata.normalize("NFC", "Grüße-aus-Köln-über-Zürich")
    decomposed = unicodedata.normalize("NFD", composed)
    assert composed != decomposed
    (d / "pw-nfc").write_text(composed + "\n", encoding="utf-8")
    (d / "pw-nfd").write_text(decomposed + "\n", encoding="utf-8")
    (d / "pw-other").write_text("Gruesse-aus-Koeln-ueber-Zuerich\n")
    (d / "in").write_bytes(b"geheim")
    qle("encrypt", "--password-file", d / "pw-nfc", *CHEAP, d / "in", d / "f.qle")
    qle("decrypt", "--password-file", d / "pw-nfd", d / "f.qle", d / "out")
    assert (d / "out").read_bytes() == b"geheim"
    qle("decrypt", "--password-file", d / "pw-other", d / "f.qle", d / "out2", ok=False)
    return "NFC and NFD forms are treated as the same password"


@scenario
def pre_shared_key(d):
    """Pre-shared key: required to decrypt even with the right secret key"""
    key, pub = keypair(d, "me")
    (d / "psk").write_bytes(os.urandom(32))
    (d / "other-psk").write_bytes(os.urandom(32))
    (d / "bad-psk").write_bytes(os.urandom(31))
    (d / "in").write_bytes(b"belt and braces")
    qle("encrypt", "-r", pub, "--psk-file", d / "psk", d / "in", d / "f.qle")
    qle("decrypt", "-k", key, "--psk-file", d / "psk", d / "f.qle", d / "out")
    assert (d / "out").read_bytes() == b"belt and braces"
    qle("decrypt", "-k", key, d / "f.qle", d / "o2", ok=False)
    qle("decrypt", "-k", key, "--psk-file", d / "other-psk", d / "f.qle", d / "o3", ok=False)
    qle("encrypt", "-r", pub, "--psk-file", d / "bad-psk", d / "in", d / "f2.qle", ok=False)
    return "missing, wrong and wrong-length pre-shared keys are all refused"


@scenario
def damaged_in_transit(d):
    """Damaged in transit: one flipped bit, a cut-off download and appended junk all fail cleanly"""
    key, pub = keypair(d, "me")
    (d / "in").write_bytes(os.urandom(5_000_000))
    qle("encrypt", "-r", pub, d / "in", d / "good.qle")
    good = (d / "good.qle").read_bytes()
    damaged = {
        "bit flipped near the end": good[:-100] + bytes([good[-100] ^ 1]) + good[-99:],
        "bit flipped in the header": good[:50] + bytes([good[50] ^ 0x10]) + good[51:],
        "download cut at 60%": good[: len(good) * 6 // 10],
        "cut exactly at a chunk boundary": good[: HEADER + STANZA + MAC + 10 * 65552],
        "junk appended": good + b"\n<html>error</html>",
        "empty file": b"",
        "not a QLE file": b"%PDF-1.7 not encrypted at all" * 100,
    }
    for name, data in damaged.items():
        (d / "bad.qle").write_bytes(data)
        qle("decrypt", "-k", key, d / "bad.qle", d / "out", ok=False)
        assert not (d / "out").exists(), name
        assert not leftovers(d), name
    return f"{len(damaged)} kinds of damage rejected with no output and no temporary file left"


@scenario
def interrupted(d):
    """Interrupted run: Ctrl-C, hang-up and kill during decryption leave nothing behind"""
    key, pub = keypair(d, "me")
    size = max(BIG_MIB, 256) << 20
    with open(d / "in", "wb") as f:
        f.truncate(size)
    qle("encrypt", "-r", pub, d / "in", d / "f.qle")
    want = sha(d / "in")
    hit = runs = 0
    signals = [signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT]
    # SIGKILL cannot be caught: only Linux's unnamed O_TMPFILE output survives it
    # without a trace (R-30); elsewhere a .qle-tmp- file can remain.
    if sys.platform.startswith("linux"):
        signals.append(signal.SIGKILL)
    for sig in signals:
        for delay in (0.02, 0.08, 0.3):
            runs += 1
            p = subprocess.Popen([BIN, "decrypt", "-k", key, d / "f.qle", d / "out"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(delay)
            p.send_signal(sig)
            code = p.wait()
            if (d / "out").exists():
                # Finished before the signal arrived, or just as it did: it can be
                # handled after the output is named. Either way the output is whole.
                assert sha(d / "out") == want, f"partial output after signal {sig.name}"
                os.remove(d / "out")
            else:
                assert code != 0, "no output, yet success was reported"
                hit += 1
            assert not leftovers(d), f"temporary file left after signal {sig.name}"
    assert hit > 0, "no run was actually interrupted; increase QLE_E2E_BIG_MIB"
    names = "/".join(s.name for s in signals)
    return f"{hit} of {runs} runs interrupted mid-way ({names}); no partial or temporary file remained"


@scenario
def file_safety(d):
    """File safety: never overwrites, private permissions, unwritable folder handled"""
    key, pub = keypair(d, "me")
    assert key.stat().st_mode & 0o077 == 0, "secret key file is not private"
    qle("keygen", key, ok=False)  # refuses to overwrite a key
    (d / "in").write_bytes(b"data")
    (d / "precious.txt").write_bytes(b"do not lose me")
    qle("encrypt", "-r", pub, d / "in", d / "precious.txt", ok=False)
    assert (d / "precious.txt").read_bytes() == b"do not lose me"
    os.symlink(d / "nowhere", d / "link")
    qle("encrypt", "-r", pub, d / "in", d / "link", ok=False)  # dangling symlink
    qle("encrypt", "-r", pub, d / "in", d / "f.qle")
    qle("decrypt", "-k", key, d / "f.qle", d / "out")
    assert (d / "out").stat().st_mode & 0o077 == 0, "decrypted file is not private"
    detail = "no overwrite (file, key, symlink); key and plaintext are owner-only"
    if os.geteuid() != 0:
        (d / "ro").mkdir()
        os.chmod(d / "ro", 0o500)
        qle("decrypt", "-k", key, d / "f.qle", d / "ro" / "out", ok=False)
        os.chmod(d / "ro", 0o700)
        detail += "; unwritable folder reported"
    qle("decrypt", "-k", key, d / "missing.qle", d / "out2", ok=False)
    assert not leftovers(d)
    return detail


@scenario
def wrong_credentials(d):
    """Wrong credentials: wrong key, wrong mode and a corrupt key file all give the same plain error"""
    key, pub = keypair(d, "me")
    other, _ = keypair(d, "other")
    (d / "pw").write_text(STRONG_PASSWORD + "\n")
    (d / "in").write_bytes(b"data")
    qle("encrypt", "-r", pub, d / "in", d / "k.qle")
    qle("encrypt", "--password-file", d / "pw", *CHEAP, d / "in", d / "p.qle")
    messages = set()
    for args in (("-k", other, d / "k.qle"), ("--password-file", d / "pw", d / "k.qle"),
                 ("-k", key, d / "p.qle")):
        r = subprocess.run([BIN, "decrypt", *map(str, args), str(d / "o")], capture_output=True, text=True)
        assert r.returncode != 0
        messages.add(r.stderr.strip())
    assert messages == {"qle: decryption failed"}, messages
    (d / "bad.key").write_text("QLE1SEC_not-a-real-key\n")
    qle("decrypt", "-k", d / "bad.key", d / "k.qle", d / "o", ok=False)
    qle("encrypt", "-r", "QLE1PUB_AAAA", d / "in", d / "x.qle", ok=False)
    qle("encrypt", "-r", "QLE2PUB_AAAA", d / "in", d / "x.qle", ok=False)
    return "one identical message for every decryption failure"


@scenario
def key_rotation(d):
    """Key rotation: re-encrypt an archive from an old key to a new one, without a plaintext copy on disk"""
    old, old_pub = keypair(d, "old")
    new, new_pub = keypair(d, "new")
    (d / "in").write_bytes(os.urandom(200_000))
    qle("encrypt", "-r", old_pub, d / "in", d / "archive-old.qle")
    qle("reencrypt", "-k", old, "-r", new_pub, d / "archive-old.qle", d / "archive-new.qle")
    qle("decrypt", "-k", new, d / "archive-new.qle", d / "out")
    assert (d / "out").read_bytes() == (d / "in").read_bytes()
    qle("decrypt", "-k", old, d / "archive-new.qle", d / "o2", ok=False)
    # A damaged archive is refused and leaves nothing behind.
    bad = bytearray((d / "archive-old.qle").read_bytes())
    bad[-20] ^= 1
    (d / "bad.qle").write_bytes(bad)
    qle("reencrypt", "-k", old, "-r", new_pub, d / "bad.qle", d / "bad-new.qle", ok=False)
    assert not (d / "bad-new.qle").exists() and not leftovers(d)
    return "old key no longer opens the re-encrypted archive; a damaged one is refused"


@scenario
def version_1_migration(d):
    """Version 1 files: still read and written on request, and migrated to version 2"""
    key, pub = keypair(d, "me")
    pub1 = qle("pub", "--format", 1, key)
    assert pub.startswith("QLE2PUB_") and pub1.startswith("QLE1PUB_")
    assert qle("sigpub", key).startswith("QLE2SIG_") and qle("sigpub", "--format", 1, key).startswith("QLE1SIG_")
    assert "writes version 2" in qle("--version")
    (d / "in").write_bytes(os.urandom(100_000))
    # Version 1 keys need --format 1; the advice says so.
    r = subprocess.run([BIN, "encrypt", "-r", pub1, str(d / "in"), str(d / "x.qle")], capture_output=True, text=True)
    assert r.returncode != 0 and "--format 1" in r.stderr, r.stderr
    qle("encrypt", "--format", 1, "-r", pub1, "--sign", key, d / "in", d / "old.qle")
    assert (d / "old.qle").read_bytes()[:4] == b"QLE1"
    (d / "me1.sig").write_text(qle("sigpub", "--format", 1, key) + "\n")
    (d / "me2.sig").write_text(qle("sigpub", key) + "\n")
    qle("decrypt", "-k", key, "--from", d / "me1.sig", d / "old.qle", d / "out1")
    assert (d / "out1").read_bytes() == (d / "in").read_bytes()
    # The version 2 signing key does not vouch for a version 1 file.
    qle("decrypt", "-k", key, "--from", d / "me2.sig", d / "old.qle", d / "out2", ok=False)
    # reencrypt writes only version 2, so it does not suggest --format 1 for a version 1 key.
    r = subprocess.run([BIN, "reencrypt", "-k", str(key), "-r", pub1, str(d / "old.qle"), str(d / "x.qle")], capture_output=True, text=True)
    assert r.returncode != 0 and "only version 2" in r.stderr and "--format 1" not in r.stderr, r.stderr
    # Migration: the same key, now as version 2, signed again; the tool says the
    # original signature was replaced.
    r = subprocess.run([BIN, "reencrypt", "-k", str(key), "--from", str(d / "me1.sig"), "-r", pub, "--sign", str(key),
                        str(d / "old.qle"), str(d / "new.qle")], capture_output=True, text=True)
    assert r.returncode == 0 and "signed by your key instead" in r.stderr, r.stderr
    assert (d / "new.qle").read_bytes()[:4] == b"QLE2"
    qle("decrypt", "-k", key, "--from", d / "me2.sig", d / "new.qle", d / "out3")
    assert (d / "out3").read_bytes() == (d / "in").read_bytes()
    # Password files of version 1 use PBKDF2; version 2 refuses PBKDF2 settings.
    (d / "pw").write_text(STRONG_PASSWORD + "\n")
    qle("encrypt", "--format", 1, "--password-file", d / "pw", "--iterations", 600000, d / "in", d / "p1.qle")
    qle("encrypt", "--password-file", d / "pw", "--iterations", 600000, d / "in", d / "p2.qle", ok=False)
    qle("reencrypt", "--password-file", d / "pw", "--new-password-file", d / "pw", *CHEAP, d / "p1.qle", d / "p2.qle")
    qle("decrypt", "--password-file", d / "pw", d / "p2.qle", d / "out4")
    assert (d / "out4").read_bytes() == (d / "in").read_bytes()
    return "--format 1 round trip, version-matched senders, key and password files migrated to version 2"


@scenario
def new_passwords(d):
    """New passwords: weak ones refused, generated passphrases accepted"""
    (d / "in").write_bytes(b"data")
    for weak in ("short", "password1234", "qwertyuiopasdf", "correcthorsebatterystaple", "Summer2026!Summer",
                 "1 2 3 4 5 6 7 8", "Tq7%mZ!e2#Vb9w\tLs"):
        (d / "pw").write_text(weak + "\n")
        r = subprocess.run([BIN, "encrypt", "--password-file", str(d / "pw"), *map(str, CHEAP), str(d / "in"),
                            str(d / "w.qle")], capture_output=True, text=True)
        assert r.returncode != 0 and "qle passphrase" in r.stderr, (weak, r.stderr)
        assert not (d / "w.qle").exists()
    phrases = {qle("passphrase") for _ in range(5)}
    assert len(phrases) == 5 and all(is_phrase(p, 6) for p in phrases), phrases
    longest = qle("passphrase", "--words", 12)
    assert is_phrase(longest, 12) and len(longest.encode()) <= 128, longest
    qle("passphrase", "--words", 13, ok=False)
    qle("passphrase", "--words", 4, ok=False)
    (d / "pw").write_text(longest + "\n")
    qle("encrypt", "--password-file", d / "pw", *CHEAP, d / "in", d / "ok.qle")
    qle("decrypt", "--password-file", d / "pw", d / "ok.qle", d / "out")
    assert (d / "out").read_bytes() == b"data"
    # Reading is never refused for a weak password: the floor is for new ones.
    (d / "weak").write_text("password1234\n")
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "reference" / "python"))
        import qle as ref
        (d / "weak.qle").write_bytes(ref.encrypt(b"old", password=b"password1234", memory_mib=256, passes=1))
        qle("decrypt", "--password-file", d / "weak", d / "weak.qle", d / "weak.out")
        assert (d / "weak.out").read_bytes() == b"old"
    except ImportError:
        pass
    return "7 weak passwords refused with advice, one with a tab; 6- and 12-word passphrases accepted"


def on_terminal(args, typed, timeout=120):
    """Run qle with a new terminal as its controlling terminal, typing each
    string in `typed` after the next prompt (None types Ctrl-C). Returns the
    exit code, everything the terminal showed, and whether the terminal echoes
    again once qle has exited."""
    import pty
    import select
    import termios
    pid, fd = pty.fork()
    if pid == 0:  # the child: /dev/tty is now the new terminal
        try:
            os.execv(BIN, [BIN, *map(str, args)])
        finally:
            os._exit(127)
    shown, deadline = b"", time.time() + timeout

    def read_some():
        nonlocal shown
        if not select.select([fd], [], [], max(0.0, deadline - time.time()))[0]:
            raise TimeoutError(f"qle stopped responding; the terminal showed {shown!r}")
        try:
            chunk = os.read(fd, 4096)
        except OSError:  # EIO: qle has exited and closed the terminal
            chunk = b""
        shown += chunk
        return chunk

    def echoing():
        return bool(termios.tcgetattr(fd)[3] & termios.ECHO)

    try:
        for text in typed:
            start = len(shown)
            while not shown[start:].rstrip().endswith(b":"):
                if not read_some():
                    raise AssertionError(f"qle exited before asking; the terminal showed {shown!r}")
            # The prompt appears before echo is turned off: wait for that, or
            # what is typed could be shown.
            wait_until = time.time() + 10
            while echoing() and time.time() < wait_until:
                time.sleep(0.001)
            os.write(fd, b"\x03" if text is None else text.encode() + b"\n")
        while read_some():
            pass
        status = os.waitpid(pid, 0)[1]
        echoes = echoing()
    finally:
        os.close(fd)
    return os.waitstatus_to_exitcode(status), shown.decode(errors="replace"), echoes


@scenario
def typed_passwords(d):
    """Typed passwords: never shown, asked twice when new, and a mistyped or weak one refused"""
    (d / "in").write_bytes(b"typed")
    encrypt = ["encrypt", "--password", *CHEAP, d / "in"]
    code, shown, _ = on_terminal([*encrypt, d / "mistyped.qle"], [STRONG_PASSWORD, STRONG_PASSWORD + "x"])
    assert code != 0 and "passwords do not match" in shown, shown
    code, shown, _ = on_terminal([*encrypt, d / "weak.qle"], ["password1234", "password1234"])
    assert code != 0 and "qle passphrase" in shown, shown
    assert not (d / "mistyped.qle").exists() and not (d / "weak.qle").exists()
    code, shown, _ = on_terminal([*encrypt, d / "f.qle"], [STRONG_PASSWORD, STRONG_PASSWORD])
    assert code == 0 and "Password: " in shown and "Repeat password: " in shown, shown
    assert STRONG_PASSWORD not in shown, "the password was shown on the terminal"
    code, shown, _ = on_terminal(["decrypt", "--password", d / "f.qle", d / "out"], [STRONG_PASSWORD])
    assert code == 0 and "Repeat" not in shown and STRONG_PASSWORD not in shown, shown
    assert (d / "out").read_bytes() == b"typed"
    code, shown, _ = on_terminal(["decrypt", "--password", d / "f.qle", d / "out2"], [STRONG_PASSWORD + "x"])
    assert code != 0 and "decryption failed" in shown and not (d / "out2").exists(), shown
    # Ctrl-C at the prompt stops the run like any interrupt, and the terminal
    # echoes again afterwards.
    for _ in range(3):
        code, shown, echoes = on_terminal(["decrypt", "--password", d / "f.qle", d / "out3"], [None])
        assert code == 130 and echoes and "cannot ask" not in shown and not (d / "out3").exists(), (code, echoes, shown)
    return "nothing typed is echoed; a mismatch and a weak password are refused; a wrong one fails; Ctrl-C restores the terminal"


@scenario
def careful_messages(d):
    """Mistakes: a key or password given where a file name belongs is never repeated"""
    key, pub = keypair(d, "me")
    secret = key.read_text().strip()
    seed = secret[len("QLE1SEC_"):]
    password = "My-Secret-Pass-2026!"
    (d / "in").write_bytes(b"data")
    qle("encrypt", "-r", pub, d / "in", d / "f.qle")
    attempts = [
        ["decrypt", "-k", secret, d / "f.qle", d / "o"],
        ["encrypt", "-r", pub, "-s", secret, d / "in", d / "o"],
        ["decrypt", "-k", key, "-f", secret, d / "f.qle", d / "o"],
        ["encrypt", "-R", secret, d / "in", d / "o"],
        ["pub", secret],
        ["sigpub", secret],
        ["reencrypt", "-k", secret, "-r", pub, d / "f.qle", d / "o"],
        ["encrypt", "--password-file", password, d / "in", d / "o"],
        ["decrypt", "--password-file", password, d / "f.qle", d / "o"],
        ["decrypt", "-p" + password, d / "f.qle", d / "o"],
        ["decrypt", "-k", key, "--psk-file", password, d / "f.qle", d / "o"],
        ["fingerprint", "\u00a0" + secret],
        ["fingerprint", "\u201c" + secret + "\u201d"],
        ["fingerprint", seed],
    ]
    for args in attempts:
        r = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True)
        assert r.returncode == 1 and not (d / "o").exists(), (args, r.stderr)
        for given in (secret, seed, password):
            assert given not in r.stdout + r.stderr, (args, r.stderr)
    # A file name that is not UTF-8 is refused with a message, not a panic, and
    # control characters in a name are not sent to the terminal.
    r = subprocess.run([os.fsencode(BIN), b"decrypt", b"-k", os.fsencode(key), os.fsencode(d) + b"/caf\xe9.qle",
                        os.fsencode(d / "o")], capture_output=True)
    assert r.returncode == 1 and b"UTF-8" in r.stderr and b"panicked" not in r.stderr, r.stderr
    r = subprocess.run([BIN, "decrypt", "-k", key, d / "red\x1b[31m.qle", d / "o"], capture_output=True, text=True)
    assert r.returncode == 1 and "\x1b" not in r.stderr and "\\u{1b}" in r.stderr, r.stderr
    # reencrypt describes the input and the output each for what it is.
    r = subprocess.run([BIN, "reencrypt", "-k", key, "-r", pub, "--sign", key, d / "f.qle", d / "re.qle"],
                       capture_output=True, text=True)
    assert r.returncode == 0 and "the input was not signed" in r.stderr and "the output is signed by your key" in r.stderr, r.stderr
    (d / "me.sig").write_text(qle("sigpub", key) + "\n")
    qle("decrypt", "-k", key, "--from", d / "me.sig", d / "re.qle", d / "re.out")
    assert (d / "re.out").read_bytes() == b"data"
    return f"{len(attempts)} misplaced keys and passwords never echoed; odd file names handled; reencrypt reports both sides"


@scenario
def many_at_once(d):
    """Many at once: 16 encryptions and decryptions running in parallel"""
    key, pub = keypair(d, "me")
    (d / "in").write_bytes(os.urandom(3_000_000))
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda i: qle("encrypt", "-r", pub, d / "in", d / f"{i}.qle"), range(16)))
        list(pool.map(lambda i: qle("decrypt", "-k", key, d / f"{i}.qle", d / f"{i}.out"), range(16)))
    want = sha(d / "in")
    assert all(sha(d / f"{i}.out") == want for i in range(16))
    assert len({sha(d / f"{i}.qle") for i in range(16)}) == 16, "two encryptions were identical"
    return "16 distinct ciphertexts of one file, all decrypt correctly"


@scenario
def cross_implementation(d):
    """Cross-implementation: a file from the Python reference opens in the tool, and the reverse"""
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "reference" / "python"))
        import qle as ref
    except ImportError:
        return "skipped: Python reference not importable"
    key, pub = keypair(d, "me")
    seed = ref.decode_secret(key.read_text())
    msg = os.urandom(150_000)
    (d / "py.qle").write_bytes(ref.encrypt(msg, recipients=[ref.decode_public(pub)]))
    qle("decrypt", "-k", key, d / "py.qle", d / "out")
    assert (d / "out").read_bytes() == msg
    (d / "in").write_bytes(msg)
    qle("encrypt", "-r", pub, d / "in", d / "rs.qle")
    assert ref.decrypt((d / "rs.qle").read_bytes(), seed=seed) == msg
    return "both directions"


@scenario
def fingerprints(d):
    """Fingerprints: a key received from someone can be compared with its owner's"""
    key = d / "alice.key"
    owner = {}
    for command, fmt in (("pub", 2), ("pub", 1), ("sigpub", 2), ("sigpub", 1)):
        if not key.exists():
            qle("keygen", key)
        r = subprocess.run([BIN, command, "--format", str(fmt), str(key)], capture_output=True, text=True, check=True)
        printed = r.stderr.split("fingerprint: ")[1].strip()
        owner[(command, fmt)] = (r.stdout.strip(), printed)
    # The key itself, or a file of keys with comments; each line names the kind and version.
    for (command, fmt), (text, printed) in owner.items():
        kind = "public key" if command == "pub" else "signing public key"
        assert qle("fingerprint", text) == f"{printed}  {kind}, version {fmt}"
    (d / "keys.txt").write_text("# Alice\n" + "\n".join(text for text, _ in owner.values()) + "  # end\n")
    lines = qle("fingerprint", d / "keys.txt").splitlines()
    assert [line.split()[0] for line in lines] == [printed for _, printed in owner.values()], lines
    # A secret key is refused without being echoed; so is anything else.
    secret = key.read_text().strip()
    r = subprocess.run([BIN, "fingerprint", str(key)], capture_output=True, text=True)
    assert r.returncode != 0 and "secret key" in r.stderr and secret not in r.stderr + r.stdout, r.stderr
    r = subprocess.run([BIN, "fingerprint", secret], capture_output=True, text=True)
    assert r.returncode != 0 and secret not in r.stderr + r.stdout, r.stderr
    qle("fingerprint", owner[("pub", 2)][0][:-1], ok=False)  # one character short
    (d / "empty.txt").write_text("# nothing\n")
    qle("fingerprint", d / "empty.txt", ok=False)
    return "4 key kinds match their owner's fingerprints; secret keys refused unechoed"


@scenario
def signed_delivery(d):
    """Signed delivery: the reader can require a known sender; forgeries and swaps fail"""
    alice, alice_pub = keypair(d, "alice")
    bob, bob_pub = keypair(d, "bob")
    mallory, mallory_pub = keypair(d, "mallory")
    (d / "alice.sig").write_text(qle("sigpub", alice) + "\n")
    (d / "mallory.sig").write_text(qle("sigpub", mallory) + "\n")
    (d / "contract.pdf").write_bytes(os.urandom(3_000_000))
    qle("encrypt", "-r", bob_pub, "-r", mallory_pub, "--sign", alice, d / "contract.pdf", d / "c.qle")
    qle("decrypt", "-k", bob, "--from", d / "alice.sig", d / "c.qle", d / "out.pdf")
    assert sha(d / "out.pdf") == sha(d / "contract.pdf")
    # Bob expects Alice; a file really signed by Mallory must be refused.
    qle("encrypt", "-r", bob_pub, "--sign", mallory, d / "contract.pdf", d / "m.qle")
    qle("decrypt", "-k", bob, "--from", d / "alice.sig", d / "m.qle", d / "m.out", ok=False)
    # An unsigned file must be refused when a sender is required.
    qle("encrypt", "-r", bob_pub, d / "contract.pdf", d / "u.qle")
    qle("decrypt", "-k", bob, "--from", d / "alice.sig", d / "u.qle", d / "u.out", ok=False)
    # Moving Alice's signature block onto another file must fail.
    (d / "other.pdf").write_bytes(os.urandom(3_000_000))
    qle("encrypt", "-r", bob_pub, "--sign", alice, d / "other.pdf", d / "o.qle")
    a, b = (d / "c.qle").read_bytes(), (d / "o.qle").read_bytes()
    (d / "mix.qle").write_bytes(b[:-SIGNATURE_BLOCK] + a[-SIGNATURE_BLOCK:])
    qle("decrypt", "-k", bob, d / "mix.qle", d / "mix.out", ok=False)
    # Stripping the signature block must fail, even without --from.
    (d / "strip.qle").write_bytes(a[:-SIGNATURE_BLOCK])
    qle("decrypt", "-k", bob, d / "strip.qle", d / "strip.out", ok=False)
    for name in ("m.out", "u.out", "mix.out", "strip.out"):
        assert not (d / name).exists(), name
    assert not leftovers(d)
    # Nobody without a recipient key can tell who signed: the block is encrypted,
    # so neither half of Alice's signing key appears in the file.
    import base64
    text = (d / "alice.sig").read_text().strip()[8:]
    alice_sig = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))  # the key text has no padding
    assert len(alice_sig) == 2689
    assert alice_sig[:64] not in a and alice_sig[-97:] not in a
    return "verified sender, 4 forgeries refused, signer hidden from outsiders"


width = max(len(name) for _, name, _, _ in results)
for ok, name, detail, seconds in results:
    print(f"{'PASS' if ok else 'FAIL'}  {name}\n      {detail} ({seconds:.1f}s)")
failed = sum(not ok for ok, *_ in results)
print(f"\ne2e: {len(results) - failed}/{len(results)} scenarios passed")
sys.exit(1 if failed else 0)
