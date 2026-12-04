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

BIN = os.path.abspath(sys.argv[1])
BIG_MIB = int(os.environ.get("QLE_E2E_BIG_MIB", "256"))
results = []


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
    assert overhead == 8 + 1713 + 48 + 16 * -(-size // 65536)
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
    assert (d / "plan.qle").stat().st_size == 8 + 5 * 1713 + 48 + 17 + 16
    return "5 recipients each decrypt; outsider gets nothing"


@scenario
def password_with_unicode(d):
    """Password with accents typed two ways (composed and decomposed) opens the same file"""
    composed = unicodedata.normalize("NFC", "pässwörd-für-tests")
    decomposed = unicodedata.normalize("NFD", composed)
    assert composed != decomposed
    (d / "pw-nfc").write_text(composed + "\n", encoding="utf-8")
    (d / "pw-nfd").write_text(decomposed + "\n", encoding="utf-8")
    (d / "pw-other").write_text("passwoerd-fuer-tests\n")
    (d / "in").write_bytes(b"geheim")
    qle("encrypt", "--password-file", d / "pw-nfc", "--iterations", 600000, d / "in", d / "f.qle")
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
        "cut exactly at a chunk boundary": good[: 8 + 1713 + 48 + 10 * 65552],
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
    """Interrupted run: Ctrl-C and kill during decryption leave nothing behind"""
    key, pub = keypair(d, "me")
    size = max(BIG_MIB, 256) << 20
    with open(d / "in", "wb") as f:
        f.truncate(size)
    qle("encrypt", "-r", pub, d / "in", d / "f.qle")
    hit = 0
    for sig in (signal.SIGINT, signal.SIGTERM):
        for delay in (0.02, 0.08):
            p = subprocess.Popen([BIN, "decrypt", "-k", key, d / "f.qle", d / "out"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(delay)
            p.send_signal(sig)
            code = p.wait()
            if code != 0:
                hit += 1
                assert not (d / "out").exists()
            else:
                os.remove(d / "out")  # finished before the signal arrived
            assert not leftovers(d), f"temporary file left after signal {sig}"
    assert hit > 0, "no run was actually interrupted; increase QLE_E2E_BIG_MIB"
    return f"{hit} of 4 runs interrupted mid-way; no partial or temporary file remained"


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
    (d / "pw").write_text("a long enough password\n")
    (d / "in").write_bytes(b"data")
    qle("encrypt", "-r", pub, d / "in", d / "k.qle")
    qle("encrypt", "--password-file", d / "pw", "--iterations", 600000, d / "in", d / "p.qle")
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
    return "one identical message for every decryption failure"


@scenario
def key_rotation(d):
    """Key rotation: re-encrypt an archive from an old key to a new one"""
    old, old_pub = keypair(d, "old")
    new, new_pub = keypair(d, "new")
    (d / "in").write_bytes(os.urandom(200_000))
    qle("encrypt", "-r", old_pub, d / "in", d / "archive-old.qle")
    qle("decrypt", "-k", old, d / "archive-old.qle", d / "plain.tmp")
    qle("encrypt", "-r", new_pub, d / "plain.tmp", d / "archive-new.qle")
    os.remove(d / "plain.tmp")
    qle("decrypt", "-k", new, d / "archive-new.qle", d / "out")
    assert (d / "out").read_bytes() == (d / "in").read_bytes()
    qle("decrypt", "-k", old, d / "archive-new.qle", d / "o2", ok=False)
    return "old key no longer opens the re-encrypted archive"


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
    (d / "mix.qle").write_bytes(b[:-7235] + a[-7235:])
    qle("decrypt", "-k", bob, d / "mix.qle", d / "mix.out", ok=False)
    # Stripping the signature block must fail, even without --from.
    (d / "strip.qle").write_bytes(a[:-7235])
    qle("decrypt", "-k", bob, d / "strip.qle", d / "strip.out", ok=False)
    for name in ("m.out", "u.out", "mix.out", "strip.out"):
        assert not (d / name).exists(), name
    assert not leftovers(d)
    # Nobody without a recipient key can tell who signed: the block is encrypted,
    # so Alice's public key does not appear in the file.
    import base64
    alice_sig = base64.urlsafe_b64decode((d / "alice.sig").read_text().strip()[8:])
    assert alice_sig[:64] not in a and len(alice_sig) == 2592
    return "verified sender, 4 forgeries refused, signer hidden from outsiders"


width = max(len(name) for _, name, _, _ in results)
for ok, name, detail, seconds in results:
    print(f"{'PASS' if ok else 'FAIL'}  {name}\n      {detail} ({seconds:.1f}s)")
failed = sum(not ok for ok, *_ in results)
print(f"\ne2e: {len(results) - failed}/{len(results)} scenarios passed")
sys.exit(1 if failed else 0)
