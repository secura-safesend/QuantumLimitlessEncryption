#!/usr/bin/env python3
"""Check the cryptographic library under the Python reference against NIST's own
test vectors for ML-KEM-1024 and ML-DSA-87 (../../vectors/nist-acvp.json).

This tests the library (OpenSSL through `cryptography`), not QLE's format. The
library offers no way to choose encapsulation randomness or to load an expanded
decapsulation key, so those two NIST groups are checked only by the Rust tests.
The number of checks is fixed below, so that a group lost from the file is noticed.
"""
import json
import pathlib
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

import qle

V = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "nist-acvp.json").read_text())
h = bytes.fromhex
EXPECTED = 85
failed = total = 0


def check(ok, what):
    global failed, total
    total += 1
    failed += not ok
    if not ok:
        print("FAIL", what)


for t in V["mlkem1024_keygen"]:
    key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(h(t["d"]) + h(t["z"]))
    check(key.public_key().public_bytes_raw() == h(t["ek"]), f"ML-KEM keygen {t['tcId']}")

# Through QLE's own public-key parsers: a valid P-384 point followed by the NIST
# key, and in version 2 also by a FrodoKEM key (any 21520 bytes are valid).
point = qle.public_key(bytes(32), version=1)[:qle.EC_PK_LEN]
frodo = qle.public_key(bytes(32), version=2)[qle.EC_PK_LEN + qle.KEM_PK_LEN:]
for t in V["mlkem1024_encapsulation_key_check"]:
    for version, parse, key in ((1, qle.parse_public, point + h(t["ek"])),
                                (2, qle.parse_public2, point + h(t["ek"]) + frodo)):
        try:
            parse(key)
            accepted = True
        except ValueError:
            accepted = False
        check(accepted == t["testPassed"],
              f"ML-KEM key check {t['tcId']} ({t['reason']}), version {version} parser")

for t in V["mldsa87_keygen"]:
    key = mldsa.MLDSA87PrivateKey.from_seed_bytes(h(t["seed"]))
    check(key.public_key().public_bytes_raw() == h(t["pk"]), f"ML-DSA keygen {t['tcId']}")

for t in V["mldsa87_verify"]:
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(h(t["pk"])).verify(
            h(t["signature"]), h(t["message"]), h(t["context"]))
        accepted = True
    except (InvalidSignature, ValueError):
        accepted = False
    check(accepted == t["testPassed"], f"ML-DSA verify {t['tcId']} ({t['reason']})")

print(f"NIST vectors: {total - failed}/{total} passed")
if total != EXPECTED:
    print(f"FAIL {total} checks made, {EXPECTED} expected")
sys.exit(1 if failed or total != EXPECTED else 0)
