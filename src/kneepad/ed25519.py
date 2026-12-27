"""Ed25519 signatures (RFC 8032) in pure Python, so signed policies and approvals need no dependency.

Verification handles only public data, so its timing does not matter. Signing is NOT constant time: sign on a machine
you trust, not on one an attacker can time. The test suite runs the RFC 8032 vectors and compares against OpenSSL
when it is installed.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Optional, Tuple

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
_SQRT_M1 = pow(2, (P - 1) // 4, P)
Point = Tuple[int, int, int, int]  # extended coordinates: x = X/Z, y = Y/Z, x*y = T/Z


def _add(p: Point, q: Point) -> Point:
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _double(p: Point) -> Point:
    a = p[0] * p[0] % P
    b = p[1] * p[1] % P
    c = 2 * p[2] * p[2] % P
    h = a + b
    e = h - (p[0] + p[1]) * (p[0] + p[1]) % P
    g = a - b
    f = c + g
    return e * f % P, g * h % P, f * g % P, e * h % P


_ZERO: Point = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * _SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    return P - x if (x & 1) != sign else x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0) or 0
G: Point = (_GX, _GY, 1, _GX * _GY % P)


def _mul(s: int, p: Point) -> Point:
    q = _ZERO
    for i in range(s.bit_length() - 1, -1, -1):
        q = _double(q)
        if (s >> i) & 1:
            q = _add(q, p)
    return q


def _mul_add(a: int, p: Point, b: int, q: Point) -> Point:
    """a*p + b*q in one pass."""
    pq = _add(p, q)
    out = _ZERO
    for i in range(max(a.bit_length(), b.bit_length()) - 1, -1, -1):
        out = _double(out)
        k = ((a >> i) & 1) | (((b >> i) & 1) << 1)
        if k:
            out = _add(out, p if k == 1 else q if k == 2 else pq)
    return out


def _equal(p: Point, q: Point) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % P == 0 and (p[1] * q[2] - q[1] * p[2]) % P == 0


def _compress(p: Point) -> bytes:
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(s: bytes) -> Optional[Point]:
    if len(s) != 32:
        return None
    n = int.from_bytes(s, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def _expand(seed: bytes) -> Tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("an Ed25519 private key is 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    return (a & ((1 << 254) - 8)) | (1 << 254), h[32:]


def _hash_int(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % L


def generate_seed() -> bytes:
    return secrets.token_bytes(32)


def public_key(seed: bytes) -> bytes:
    return _compress(_mul(_expand(seed)[0], G))


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _expand(seed)
    pub = _compress(_mul(a, G))
    r = _hash_int(prefix, msg)
    big_r = _compress(_mul(r, G))
    s = (r + _hash_int(big_r, pub, msg) * a) % L
    return big_r + s.to_bytes(32, "little")


def verify(public: bytes, msg: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a, r = _decompress(public), _decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L:
        return False
    if _equal(_double(_double(_double(a))), _ZERO):
        return False  # a small-order "key" would accept signatures nobody made
    k = _hash_int(signature[:32], public, msg)
    neg_a: Point = (P - a[0], a[1], a[2], P - a[3])
    return _equal(_mul_add(s, G, k, neg_a), r)
