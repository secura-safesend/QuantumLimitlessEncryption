#!/usr/bin/env python3
"""Check frodokem.py against the FrodoKEM team's known-answer tests (KATs).

usage:
  verify_frodokem_kat.py                    check every case in vectors/frodokem-kat.json
  verify_frodokem_kat.py --rsp PATH         also check every case of the original
                                            PQCkemKAT_43088_shake.rsp
  verify_frodokem_kat.py --rsp PATH --write-json
                                            then rewrite vectors/frodokem-kat.json from the
                                            first 10 cases of that file (values copied from
                                            the file, never computed here)

How the KAT file was made (FrodoKEM/tests/PQCtestKAT_kem1344_shake.c and
FrodoKEM/tests/rng.c in the reference implementation): for each case, NIST's
AES-256 CTR DRBG is seeded with the case's 48-byte `seed` (randombytes_init).
Key generation then makes ONE randombytes() call of 112 bytes, used as
s (32) || seedSE (64) || z (16), and encapsulation ONE call of 96 bytes, used as
mu (32) || salt (64). Decapsulation uses no randomness. Every randombytes() call
ends with a DRBG update, so the two calls are not one 208-byte stream. The
case seeds come from the same DRBG seeded with the bytes 00 01 ... 2f, 48 bytes
per case, as in NIST's PQCgenKAT_kem.c.
"""
import argparse
import hashlib
import json
import pathlib
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import frodokem

JSON_PATH = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "frodokem-kat.json"
PROVENANCE = {
    "repository": "https://github.com/microsoft/PQCrypto-LWEKE",
    "commit": "e1edeb3af1fae0d5727683bd2f5465280ec2437a",
    "file": "FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp",
    "url": "https://github.com/microsoft/PQCrypto-LWEKE/blob/"
           "e1edeb3af1fae0d5727683bd2f5465280ec2437a/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp",
    "licence": "MIT",
}
JSON_CASES = 10


class NistDrbg:
    """The AES-256 CTR DRBG of NIST's PQC rng.c: randombytes_init() and randombytes()."""

    def __init__(self, entropy_input: bytes):
        assert len(entropy_input) == 48
        self.key, self.v = bytes(32), bytes(16)
        self._update(entropy_input)

    def _next_blocks(self, count: int) -> bytes:
        # rng.c adds 1 to V, a 128-bit big-endian counter, and encrypts it, once per block.
        # AES in counter mode from V + 1, applied to zeros, gives the same blocks.
        start = (int.from_bytes(self.v, "big") + 1) % 2**128
        encryptor = Cipher(algorithms.AES(self.key), modes.CTR(start.to_bytes(16, "big"))).encryptor()
        self.v = ((start + count - 1) % 2**128).to_bytes(16, "big")
        return encryptor.update(bytes(16 * count)) + encryptor.finalize()

    def _update(self, provided_data: bytes | None):
        temp = self._next_blocks(3)
        if provided_data is not None:
            temp = bytes(a ^ b for a, b in zip(temp, provided_data))
        self.key, self.v = temp[:32], temp[32:]

    def randombytes(self, length: int) -> bytes:
        out = self._next_blocks(-(-length // 16))
        self._update(None)
        return out[:length]


def case_seeds(count: int) -> list[bytes]:
    """The seeds NIST's PQCgenKAT_kem.c writes into a KAT file."""
    master = NistDrbg(bytes(range(48)))
    return [master.randombytes(48) for _ in range(count)]


def run(seed: bytes):
    """Key generation and encapsulation exactly as the KAT program runs them."""
    drbg = NistDrbg(seed)
    pk, sk = frodokem.keygen(drbg.randombytes(frodokem.KEYGEN_RANDOMNESS_LEN))
    mu_salt = drbg.randombytes(frodokem.LEN_MU + frodokem.LEN_SALT)
    ct, ss = frodokem.encaps(pk, mu_salt[:frodokem.LEN_MU], mu_salt[frodokem.LEN_MU:])
    return pk, sk, ct, ss


C1_LEN = frodokem.D * frodokem.NBAR * frodokem.N // 8


def decaps_ok(sk: bytes, ct: bytes, ss: bytes) -> bool:
    """Decapsulation recovers ss, and a ciphertext with one bit flipped gets the
    implicit-rejection value SHAKE256(c1 || c2 || salt || s) instead: a bit of
    c1 (B'), the low bit of C[0,0] in c2, which leaves the decoded message as it
    was, so that only the comparison of C catches it, and a bit of the salt."""
    if frodokem.decaps(sk, ct) != ss:
        return False
    for offset in (1000, C1_LEN + 1, len(ct) - 1):
        bad = bytearray(ct)
        bad[offset] ^= 0x01
        bad = bytes(bad)
        if frodokem.decaps(sk, bad) != frodokem.shake(bad + sk[:frodokem.LEN_S], frodokem.LEN_SS):
            return False
    return True


def read_rsp(path: pathlib.Path) -> list[dict]:
    cases = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition(" = ")
        if key == "count":
            cases.append({"count": int(value)})
        else:
            cases[-1][key] = bytes.fromhex(value)
    return cases


sha256 = lambda data: hashlib.sha256(data).hexdigest()
failed = total = 0


def check(ok: bool, what: str):
    global failed, total
    total += 1
    failed += not ok
    print("PASS" if ok else "FAIL", what)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rsp", type=pathlib.Path, help="path of PQCkemKAT_43088_shake.rsp")
    parser.add_argument("--write-json", action="store_true",
                        help="rewrite vectors/frodokem-kat.json from the .rsp file")
    args = parser.parse_args()
    if args.write_json and not args.rsp:
        parser.error("--write-json needs --rsp")

    if not args.write_json:
        kat = json.loads(JSON_PATH.read_text())
        seeds = case_seeds(1 + max(case["count"] for case in kat["cases"]))
        for case in kat["cases"]:
            seed = bytes.fromhex(case["seed"])
            pk, sk, ct, ss = run(seed)
            ok = (seed == seeds[case["count"]] and sha256(pk) == case["pk_sha256"]
                  and sha256(sk) == case["sk_sha256"] and sha256(ct) == case["ct_sha256"]
                  and ss.hex() == case["ss"] and decaps_ok(sk, ct, ss))
            check(ok, f"{JSON_PATH.name} count {case['count']}")

    if args.rsp:
        raw = args.rsp.read_bytes()
        cases = read_rsp(args.rsp)
        if not args.write_json:
            check(sha256(raw) == kat["provenance"]["sha256"],
                  f"{args.rsp.name} has the SHA-256 recorded in {JSON_PATH.name}")
        seeds = case_seeds(1 + max(case["count"] for case in cases))
        for case in cases:
            pk, sk, ct, ss = run(case["seed"])
            ok = (case["seed"] == seeds[case["count"]] and pk == case["pk"] and sk == case["sk"]
                  and ct == case["ct"] and ss == case["ss"] and decaps_ok(sk, ct, ss))
            check(ok, f"{args.rsp.name} count {case['count']}")
        if args.write_json and not failed:
            kat = {
                "algorithm": "FrodoKEM-1344-SHAKE (standard variant with salt, not eFrodoKEM)",
                "note": "Known-answer tests from the FrodoKEM team's reference implementation. "
                        "Public key, secret key and ciphertext are given as SHA-256 hashes. "
                        "See reference/python/verify_frodokem_kat.py for how the randomness "
                        "is drawn from each seed.",
                "provenance": dict(PROVENANCE, sha256=sha256(raw), cases_in_file=len(cases)),
                "cases": [{
                    "count": c["count"],
                    "seed": c["seed"].hex(),
                    "pk_sha256": sha256(c["pk"]),
                    "sk_sha256": sha256(c["sk"]),
                    "ct_sha256": sha256(c["ct"]),
                    "ss": c["ss"].hex(),
                } for c in cases[:JSON_CASES]],
            }
            JSON_PATH.write_text(json.dumps(kat, indent=1) + "\n")
            print(f"wrote {len(kat['cases'])} cases to {JSON_PATH}")

    print(f"FrodoKEM KAT: {total - failed}/{total} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
