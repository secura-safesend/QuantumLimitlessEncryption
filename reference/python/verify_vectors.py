#!/usr/bin/env python3
"""Check the reference implementation against every vector in ../../vectors
(version 1) and ../../vectors/v2 (version 2).

The number of checks is fixed below, and every .qle file in each folder must
be listed in its manifest, so that a vector lost from a manifest is noticed;
rust/tests/vectors.rs holds the same numbers. Update both when vectors are added."""
import hashlib
import json
import pathlib
import sys

import qle

VEC = pathlib.Path(__file__).resolve().parents[2] / "vectors"
EXPECTED = {1: 113, 2: 177}  # checks per version
PUB_PREFIXES = (qle.PUB_PREFIX, qle.PUB2_PREFIX)
SIG_PREFIXES = (qle.SIG_PREFIX, qle.SIG2_PREFIX)


def accepts(parse, *args) -> bool:
    try:
        parse(*args)
        return True
    except ValueError:
        return False


def decode_key_text(text: str):
    """Decode a key text with the decoder its prefix names (secret key otherwise).
    The text is passed on untouched: surrounding characters are part of the test."""
    if any(p in text for p in PUB_PREFIXES):
        return qle.decode_public(text)
    if any(p in text for p in SIG_PREFIXES):
        return qle.decode_signing_public(text)
    return qle.decode_secret(text)


def check_manifest(directory: pathlib.Path, version: int):
    """Check one manifest; -> (passed, total)."""
    manifest = json.loads((directory / "manifest.json").read_text())
    parse_public = {1: qle.parse_public, 2: qle.parse_public2}[version]
    tag = f"[v{version}]"
    results = []

    def result(ok, what):
        results.append(ok)
        print("PASS" if ok else "FAIL", tag, what)

    for seed_hex, key in manifest["keys"].items():
        seed = bytes.fromhex(seed_hex)
        pub = qle.public_key(seed, version)
        result(pub.hex() == key["public_key"]
               and qle.encode_public(pub) == key["public_key_text"]
               and qle.decode_public(key["public_key_text"]) == pub
               and qle.decode_secret(key["secret_key_text"]) == seed
               and qle.fingerprint(pub) == key["fingerprint"], f"keygen {seed_hex[:16]}")

    for seed_hex, key in manifest["signing_keys"].items():
        pub = qle.signing_public_key(bytes.fromhex(seed_hex), version)
        result(pub.hex() == key["public_key"]
               and qle.encode_signing_public(pub) == key["public_key_text"]
               and qle.decode_signing_public(key["public_key_text"]) == pub
               and qle.signing_fingerprint(pub) == key["fingerprint"],
               f"signing keygen {seed_hex[:16]}")

    for item in manifest["public_keys"]:
        got = accepts(parse_public, bytes.fromhex(item["public_key"]))
        result(got == item["valid"], f"public key: {item['note']}")

    for item in manifest.get("signing_public_keys", []):   # version 2 only
        got = accepts(qle.parse_signing_public2, bytes.fromhex(item["public_key"]))
        result(got == item["valid"], f"signing public key: {item['note']}")

    for item in manifest["key_texts"]:
        got = accepts(decode_key_text, item["text"])
        result(got == item["valid"], f"key text: {item['note']}")

    for case in manifest["cases"]:
        data = (directory / case["file"]).read_bytes()
        kwargs = {  # an empty password is a password: bad-password-empty
            "seed": bytes.fromhex(case["seed"]) if case["seed"] is not None else None,
            "password": case["password"].encode() if case["password"] is not None else None,
            "psk": bytes.fromhex(case["psk"]) if case["psk"] is not None else None,
        }
        signer = lambda key: (qle.signing_public_key(bytes.fromhex(case[key]), version)
                              if case.get(key) else None)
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
        result(ok, case["name"])

    # Not checks of the reference, so not counted: a failure fails the run.
    listed = {case["file"] for case in manifest["cases"]}
    on_disk = {path.name for path in directory.glob("*.qle")}
    if listed != on_disk or len(listed) != len(manifest["cases"]):
        problems.append(f"{tag} files not listed: {sorted(on_disk - listed)}; listed but missing: "
                        f"{sorted(listed - on_disk)}; listed twice: {len(manifest['cases']) - len(listed)}")
    if len(results) != EXPECTED[version]:
        problems.append(f"{tag} {len(results)} checks made, {EXPECTED[version]} expected")
    return sum(results), len(results)


problems = []
totals = {1: check_manifest(VEC, 1), 2: check_manifest(VEC / "v2", 2)}
for version, (passed, total) in totals.items():
    print(f"v{version}: {passed}/{total} passed")
passed, total = (sum(t[i] for t in totals.values()) for i in (0, 1))
print(f"total: {passed}/{total} passed")
for problem in problems:
    print("FAIL", problem)
sys.exit(0 if passed == total and not problems else 1)
