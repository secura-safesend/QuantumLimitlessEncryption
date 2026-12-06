#!/usr/bin/env python3
"""FrodoKEM-1344-SHAKE -- reference implementation for QLE version 2.

This is the standard FrodoKEM with a salt in the ciphertext, not eFrodoKEM:
"FrodoKEM: Learning With Errors Key Encapsulation", preliminary
standardization proposal (2023), standardised in ISO/IEC 18033-2:2006/Amd 2:2026,
clause 14. Function names follow the algorithm names of that document
(Frodo.Gen, Frodo.Sample, Frodo.Pack, FrodoKEM.KeyGen, ...).

Matrices are numpy arrays of uint16 and all arithmetic is modulo q = 2^16, so
an operation takes a few tens of milliseconds. The randomness is an explicit
input, which lets verify_frodokem_kat.py reproduce the FrodoKEM team's
known-answer tests; qle.py passes fresh operating-system randomness.

Written for readability, not speed, and NOT constant time (decapsulation
compares and selects with ordinary Python code). EXPERIMENTAL AND UNAUDITED.

Requires: Python 3.10+, numpy.
"""
from __future__ import annotations

import hashlib

import numpy as np

# ---- Parameters of FrodoKEM-1344 ---------------------------------------------
N = 1344                 # n
NBAR = 8                 # n-bar = m-bar
D = 16                   # q = 2^D
B = 4                    # bits of mu encoded in each matrix entry
LEN_SEED_A = 16          # lengths in bytes
LEN_Z = 16
LEN_MU = 32
LEN_SEED_SE = 64
LEN_SALT = 64
LEN_S = 32
LEN_K = 32
LEN_PKH = 32
LEN_SS = 32
T_CHI = (9142, 23462, 30338, 32361, 32725, 32765, 32767)  # CDF table of the error distribution

PUBLIC_KEY_LEN = LEN_SEED_A + D * N * NBAR // 8                        # 21520
SECRET_KEY_LEN = LEN_S + PUBLIC_KEY_LEN + 2 * N * NBAR + LEN_PKH        # 43088
CIPHERTEXT_LEN = D * NBAR * N // 8 + D * NBAR * NBAR // 8 + LEN_SALT    # 21696
SHARED_SECRET_LEN = LEN_SS                                              # 32
KEYGEN_RANDOMNESS_LEN = LEN_S + LEN_SEED_SE + LEN_Z                     # 112: s || seedSE || z


def shake(data: bytes, length: int) -> bytes:
    """The SHAKE of FrodoKEM-1344 is SHAKE256."""
    return hashlib.shake_256(data).digest(length)


# ---- Matrices modulo q = 2^16 --------------------------------------------------
def mul(x: np.ndarray, y: np.ndarray) -> np.ndarray:
    """x * y mod q. The product is formed in uint32, whose wrap-around (mod 2^32)
    keeps every value correct mod 2^16, then reduced to uint16."""
    return (x.astype(np.uint32) @ y.astype(np.uint32)).astype(np.uint16)


def gen(seed_a: bytes) -> np.ndarray:
    """Frodo.Gen with SHAKE128: row i of A is SHAKE128(i || seedA, 2n bytes), with i
    as 16 bits little-endian, read as n 16-bit little-endian integers."""
    rows = b"".join(hashlib.shake_128(i.to_bytes(2, "little") + seed_a).digest(2 * N)
                    for i in range(N))
    return np.frombuffer(rows, dtype="<u2").astype(np.uint16).reshape(N, N)


def sample_matrix(r: np.ndarray, rows: int, cols: int) -> np.ndarray:
    """Frodo.SampleMatrix: Frodo.Sample on each 16-bit value r_i, row by row.
    Frodo.Sample drops bit 0, counts the table entries T_chi(0..5) that the
    remaining 15 bits exceed, and uses bit 0 as the sign."""
    r = r.astype(np.int64)
    t = r >> 1
    e = np.zeros(len(r), dtype=np.int64)
    for threshold in T_CHI[:-1]:
        e += t > threshold
    e = np.where(r & 1, -e, e)
    return (e % 2**D).astype(np.uint16).reshape(rows, cols)


def pack(m: np.ndarray) -> bytes:
    """Frodo.Pack with D = 16: every entry as 16 bits, most significant bit first,
    row by row."""
    return m.astype(">u2").tobytes()


def unpack(data: bytes, rows: int, cols: int) -> np.ndarray:
    """Frodo.Unpack, the inverse of Frodo.Pack."""
    return np.frombuffer(data, dtype=">u2").astype(np.uint16).reshape(rows, cols)


def encode(mu: bytes) -> np.ndarray:
    """Frodo.Encode: bits of mu, least significant bit of each byte first, B = 4 at
    a time; entry (i, j) takes bits (8i + j) * 4 ... + 3 and holds them times q / 2^B."""
    data = np.frombuffer(mu, dtype=np.uint8).astype(np.uint16)
    pieces = np.empty(2 * len(data), dtype=np.uint16)
    pieces[0::2] = data & 0x0F
    pieces[1::2] = data >> 4
    return (pieces << (D - B)).reshape(NBAR, NBAR)


def decode(k: np.ndarray) -> bytes:
    """Frodo.Decode: round(entry * 2^B / q) mod 2^B for each entry, the inverse
    bit order of Frodo.Encode. round(x) is floor(x + 1/2)."""
    pieces = (((k.astype(np.uint32) + (1 << (D - B - 1))) >> (D - B)) & 0x0F).reshape(-1)
    return (pieces[0::2] | (pieces[1::2] << 4)).astype(np.uint8).tobytes()


def _sample_noise(seed: bytes, *shapes) -> list[np.ndarray]:
    """r = SHAKE(seed) parsed as 16-bit little-endian values, then one
    Frodo.SampleMatrix per shape, consuming r in order."""
    count = sum(rows * cols for rows, cols in shapes)
    r = np.frombuffer(shake(seed, 2 * count), dtype="<u2")
    out, start = [], 0
    for rows, cols in shapes:
        out.append(sample_matrix(r[start:start + rows * cols], rows, cols))
        start += rows * cols
    return out


def _encrypt_matrices(seed_a: bytes, b: bytes, seed_se: bytes, mu: bytes):
    """Steps shared by FrodoKEM.Encaps and FrodoKEM.Decaps: -> (B', C)."""
    s_p, e_p, e_pp = _sample_noise(b"\x96" + seed_se, (NBAR, N), (NBAR, N), (NBAR, NBAR))
    b_p = mul(s_p, gen(seed_a)) + e_p                  # B' = S' A + E'
    v = mul(s_p, unpack(b, N, NBAR)) + e_pp            # V = S' B + E''
    return b_p, v + encode(mu)                         # C = V + Frodo.Encode(mu)


# ---- The KEM ---------------------------------------------------------------------
def keygen(randomness: bytes) -> tuple[bytes, bytes]:
    """FrodoKEM.KeyGen. randomness = s (32) || seedSE (64) || z (16).
    -> (public key 21520 bytes, secret key 43088 bytes)."""
    if len(randomness) != KEYGEN_RANDOMNESS_LEN:
        raise ValueError("FrodoKEM key generation needs 112 bytes of randomness")
    s = randomness[:LEN_S]
    seed_se = randomness[LEN_S:LEN_S + LEN_SEED_SE]
    z = randomness[LEN_S + LEN_SEED_SE:]
    seed_a = shake(z, LEN_SEED_A)
    s_t, e = _sample_noise(b"\x5f" + seed_se, (NBAR, N), (N, NBAR))   # S^T, E
    b = mul(gen(seed_a), s_t.T) + e                                  # B = A S + E
    pk = seed_a + pack(b)
    pkh = shake(pk, LEN_PKH)
    # sk = s || seedA || b || S^T (16-bit little-endian entries) || pkh
    return pk, s + pk + s_t.astype("<u2").tobytes() + pkh


def encaps(pk: bytes, mu: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """FrodoKEM.Encaps with its randomness mu (32 bytes) and salt (64 bytes) given.
    -> (ciphertext c1 || c2 || salt, 21696 bytes; shared secret, 32 bytes)."""
    if len(pk) != PUBLIC_KEY_LEN or len(mu) != LEN_MU or len(salt) != LEN_SALT:
        raise ValueError("bad FrodoKEM public key, mu or salt length")
    seed_a, b = pk[:LEN_SEED_A], pk[LEN_SEED_A:]
    pkh = shake(pk, LEN_PKH)
    g2 = shake(pkh + mu + salt, LEN_SEED_SE + LEN_K)
    seed_se, k = g2[:LEN_SEED_SE], g2[LEN_SEED_SE:]
    b_p, c = _encrypt_matrices(seed_a, b, seed_se, mu)
    c1, c2 = pack(b_p), pack(c)
    return c1 + c2 + salt, shake(c1 + c2 + salt + k, LEN_SS)


def decaps(sk: bytes, ct: bytes) -> bytes:
    """FrodoKEM.Decaps with implicit rejection: a ciphertext that does not
    re-encrypt to itself gives SHAKE(c1 || c2 || salt || s), a value unrelated
    to any encapsulation. -> shared secret, 32 bytes."""
    if len(sk) != SECRET_KEY_LEN or len(ct) != CIPHERTEXT_LEN:
        raise ValueError("bad FrodoKEM secret key or ciphertext length")
    c1_len, c2_len = D * NBAR * N // 8, D * NBAR * NBAR // 8
    c1, c2, salt = ct[:c1_len], ct[c1_len:c1_len + c2_len], ct[c1_len + c2_len:]
    s = sk[:LEN_S]
    pk = sk[LEN_S:LEN_S + PUBLIC_KEY_LEN]
    seed_a, b = pk[:LEN_SEED_A], pk[LEN_SEED_A:]
    s_t = np.frombuffer(sk[LEN_S + PUBLIC_KEY_LEN:-LEN_PKH], dtype="<u2").astype(np.uint16)
    s_t = s_t.reshape(NBAR, N)
    pkh = sk[-LEN_PKH:]
    b_p = unpack(c1, NBAR, N)
    c = unpack(c2, NBAR, NBAR)
    mu_p = decode(c - mul(b_p, s_t.T))                 # M = C - B' S
    g2 = shake(pkh + mu_p + salt, LEN_SEED_SE + LEN_K)
    seed_se_p, k_p = g2[:LEN_SEED_SE], g2[LEN_SEED_SE:]
    b_pp, c_p = _encrypt_matrices(seed_a, b, seed_se_p, mu_p)
    # The specification requires this comparison and selection to run in
    # constant time. Python cannot promise that; this is a readable reference.
    same = np.array_equal(b_p, b_pp) and np.array_equal(c, c_p)
    k_bar = k_p if same else s
    return shake(c1 + c2 + salt + k_bar, LEN_SS)
