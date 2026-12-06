"""Helpers for the additive vector generators (gen_added_vectors.py and
gen_added_vectors_v2.py): P-384 points with unusual coordinates, and a way to
switch off one rule of the reference, to show that a vector which must be
rejected is otherwise fully consistent."""
import contextlib
import os

P = 2**384 - 2**128 - 2**96 + 2**32 - 1  # the P-384 field prime
B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF


def on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - (x**3 - 3 * x + B)) % P == 0


def encode(x: int, y: int) -> bytes:
    """Uncompressed SEC 1 form, with the coordinates as given (not reduced)."""
    return b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")


def point_with_x0() -> tuple[int, int]:
    """The P-384 point with x = 0 (it exists: B is a square modulo P)."""
    y = pow(B, (P + 1) // 4, P)
    assert on_curve(0, y)
    return 0, y


# ---- Polynomials modulo P, as coefficient lists, lowest degree first -----------
def _strip(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def _monic(a):
    inverse = pow(a[-1], -1, P)
    return [c * inverse % P for c in a]


def _rem(a, f):
    """a mod f, for a monic f."""
    a = _strip(list(a))
    while len(a) >= len(f):
        c, shift = a[-1], len(a) - len(f)
        for i, fi in enumerate(f):
            a[shift + i] = (a[shift + i] - c * fi) % P
        _strip(a)
    return a


def _mul(a, b):
    out = [0] * max(len(a) + len(b) - 1, 0)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] = (out[i + j] + x * y) % P
    return out


def _pow(base, exponent, f):
    result = [1]
    while exponent:
        if exponent & 1:
            result = _rem(_mul(result, base), f)
        base = _rem(_mul(base, base), f)
        exponent >>= 1
    return result


def _gcd(a, b):
    a, b = _strip(list(a)), _strip(list(b))
    while b:
        b = _monic(b)
        a, b = b, _rem(a, b)
    return _monic(a)


def _sub_x(a):
    """a - x."""
    a = list(a) + [0] * (2 - len(a))
    a[1] = (a[1] - 1) % P
    return a


def _a_root(f):
    """A root modulo P of the monic polynomial f, or None if it has none
    (Cantor-Zassenhaus: gcd with x^P - x keeps the linear factors, and a
    random split separates them)."""
    g = _gcd(f, _sub_x(_pow([0, 1], P, f)))     # the product of f's linear factors
    while len(g) > 2:                            # two or three of them: split g
        delta = int.from_bytes(os.urandom(48), "big") % P
        h = _pow([delta, 1], (P - 1) // 2, g) or [0]
        h[0] = (h[0] - 1) % P                    # (x + delta)^((P - 1) / 2) - 1
        d = _gcd(g, h)
        if 1 < len(d) < len(g):
            g = d
    return (-g[0]) % P if len(g) == 2 else None


def point_with_small_y() -> tuple[int, int]:
    """A P-384 point whose y is below 2^384 - P (about 2^128), so that y + P
    still fits in 48 bytes: the smallest y >= 1 for which x^3 - 3x + B = y^2
    has a solution, with the smallest such x, so that every run gives the same
    point."""
    y = 1
    while True:
        r = _a_root([(B - y * y) % P, P - 3, 0, 1])
        if r is not None:
            # x^3 - 3x + c = (x - r)(x^2 + r x + r^2 - 3): the other roots, if any,
            # come from the quadratic, whose discriminant is 12 - 3 r^2.
            roots = [r]
            disc = (12 - 3 * r * r) % P
            s = pow(disc, (P + 1) // 4, P)  # a square root, as P = 3 mod 4
            if s * s % P == disc:
                half = pow(2, -1, P)
                roots += [(-r + s) * half % P, (-r - s) * half % P]
            x = min(roots)
            assert on_curve(x, y) and y + P < 2**384
            return x, y
        y += 1


@contextlib.contextmanager
def replaced(module, name, value):
    """Replace module.name for the length of a with block."""
    original = getattr(module, name)
    setattr(module, name, value)
    try:
        yield
    finally:
        setattr(module, name, original)
