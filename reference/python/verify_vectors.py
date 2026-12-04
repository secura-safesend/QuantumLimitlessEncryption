#!/usr/bin/env python3
"""Check the reference implementation against every vector in ../../vectors."""
import hashlib
import json
import pathlib
import sys

import qle

VEC = pathlib.Path(__file__).resolve().parents[2] / "vectors"
manifest = json.loads((VEC / "manifest.json").read_text())
failed = 0

for seed_hex, key in manifest["keys"].items():
    seed = bytes.fromhex(seed_hex)
    ok = (qle.public_key(seed).hex() == key["public_key"]
          and qle.encode_public(qle.public_key(seed)) == key["public_key_text"]
          and qle.decode_secret(key["secret_key_text"]) == seed
          and qle.fingerprint(qle.public_key(seed)) == key["fingerprint"])
    failed += not ok
    print(("PASS" if ok else "FAIL"), "keygen", seed_hex[:16])

for seed_hex, key in manifest["signing_keys"].items():
    pub = qle.signing_public_key(bytes.fromhex(seed_hex))
    ok = (pub.hex() == key["public_key"]
          and qle.encode_signing_public(pub) == key["public_key_text"]
          and qle.decode_signing_public(key["public_key_text"]) == pub
          and qle.signing_fingerprint(pub) == key["fingerprint"])
    failed += not ok
    print(("PASS" if ok else "FAIL"), "signing keygen", seed_hex[:16])

for item in manifest["public_keys"]:
    try:
        qle.parse_public(bytes.fromhex(item["public_key"]))
        got = True
    except ValueError:
        got = False
    failed += got != item["valid"]
    print(("PASS" if got == item["valid"] else "FAIL"), "public key:", item["note"])

for item in manifest["key_texts"]:
    text = item["text"]  # passed on untouched: surrounding characters are part of the test
    kind = next((p for p in (qle.PUB_PREFIX, qle.SIG_PREFIX) if p in text), None)
    try:
        decode = {qle.PUB_PREFIX: qle.decode_public, qle.SIG_PREFIX: qle.decode_signing_public}
        decode.get(kind, qle.decode_secret)(text)
        got = True
    except ValueError:
        got = False
    failed += got != item["valid"]
    print(("PASS" if got == item["valid"] else "FAIL"), "key text:", item["note"])

for case in manifest["cases"]:
    data = (VEC / case["file"]).read_bytes()
    kwargs = {
        "seed": bytes.fromhex(case["seed"]) if case["seed"] else None,
        "password": case["password"].encode() if case["password"] else None,
        "psk": bytes.fromhex(case["psk"]) if case["psk"] else None,
    }
    signer = lambda key: qle.signing_public_key(bytes.fromhex(case[key])) if case.get(key) else None
    try:
        plain, signed_by = qle.decrypt_verified(data, sender=signer("expect_sender"), **kwargs)
    except qle.QLEError:
        plain = None
    if case["valid"]:
        ok = (plain is not None and len(plain) == case["plaintext_len"]
              and hashlib.sha256(plain).hexdigest() == case["plaintext_sha256"]
              and signed_by == signer("signed_by"))
    else:
        ok = plain is None
    failed += not ok
    print(("PASS" if ok else "FAIL"), case["name"])

total = (len(manifest["keys"]) + len(manifest["signing_keys"]) + len(manifest["public_keys"]) + len(manifest["key_texts"])
         + len(manifest["cases"]))
print(f"{total - failed}/{total} passed")
sys.exit(1 if failed else 0)
