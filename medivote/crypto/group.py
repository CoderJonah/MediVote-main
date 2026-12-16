"""The prime-order group used by every MediVote proof: secp256k1.

This is a dependency-free reference implementation written for clarity and
auditability.  Group elements are :class:`Point` objects, scalars are Python
integers modulo :data:`N`.

Security notes
--------------
* secp256k1 has cofactor 1, so every valid curve point other than infinity
  generates the whole group; decoding therefore needs only an on-curve check.
* Python integers are **not constant time**.  A process that signs or decrypts
  with long-term secrets on a machine an attacker can time precisely may leak
  them.  See docs/THREAT_MODEL.md.  The arithmetic is isolated in this module
  so a constant-time backend can replace it without touching the protocols.
* The point at infinity is a legal in-memory value (for example an ElGamal
  plaintext of zero) but has no wire encoding: :meth:`Point.to_bytes` and
  :meth:`Point.from_bytes` both refuse it, so it can never arrive from the
  network.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Iterable, Optional

from ..codec import tagged_hash
from ..errors import CryptoError, InvalidPoint

# Curve y^2 = x^3 + 7 over F_P, group order N.
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_B = 7
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

POINT_BYTES = 33
SCALAR_BYTES = 32

# ---------------------------------------------------------------------------
# Jacobian arithmetic on raw integer tuples (X, Y, Z); ``None`` is infinity.
# ---------------------------------------------------------------------------

_Jac = Optional[tuple[int, int, int]]
_Aff = Optional[tuple[int, int]]


def _jdouble(p: _Jac) -> _Jac:
    if p is None:
        return None
    x1, y1, z1 = p
    if y1 == 0:
        return None
    a = x1 * x1 % P
    b = y1 * y1 % P
    c = b * b % P
    t = x1 + b
    d = 2 * (t * t - a - c) % P
    e = 3 * a % P
    x3 = (e * e - 2 * d) % P
    y3 = (e * (d - x3) - 8 * c) % P
    z3 = 2 * y1 * z1 % P
    return (x3, y3, z3)


def _jadd(p: _Jac, q: _Jac) -> _Jac:
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1 = z1 * z1 % P
    z2z2 = z2 * z2 % P
    u1 = x1 * z2z2 % P
    u2 = x2 * z1z1 % P
    s1 = y1 * z2 * z2z2 % P
    s2 = y2 * z1 * z1z1 % P
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    if h == 0:
        return _jdouble(p) if r == 0 else None
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    z3 = z1 * z2 * h % P
    return (x3, y3, z3)


def _jadd_affine(p: _Jac, q: tuple[int, int]) -> _Jac:
    """Add an affine point ``q`` (never infinity) to a Jacobian point."""
    if p is None:
        return (q[0], q[1], 1)
    x1, y1, z1 = p
    x2, y2 = q
    z1z1 = z1 * z1 % P
    u2 = x2 * z1z1 % P
    s2 = y2 * z1 * z1z1 % P
    h = (u2 - x1) % P
    r = (s2 - y1) % P
    if h == 0:
        return _jdouble(p) if r == 0 else None
    hh = h * h % P
    hhh = h * hh % P
    v = x1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - y1 * hhh) % P
    z3 = z1 * h % P
    return (x3, y3, z3)


def _to_affine(p: _Jac) -> _Aff:
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _window_table(aff: tuple[int, int]) -> list[_Jac]:
    """Multiples 0..15 of an affine point, in Jacobian coordinates."""
    table: list[_Jac] = [None] * 16
    table[1] = (aff[0], aff[1], 1)
    table[2] = _jdouble(table[1])
    for i in range(3, 16):
        table[i] = _jadd_affine(table[i - 1], aff)
    return table


def _jmulti(pairs: list[tuple[int, tuple[int, int]]]) -> _Jac:
    """Straus multi-scalar multiplication with shared doublings (4-bit windows)."""
    tables = [(k, _window_table(aff)) for k, aff in pairs if k]
    if not tables:
        return None
    acc: _Jac = None
    for shift in range(252, -1, -4):
        if acc is not None:
            acc = _jdouble(_jdouble(_jdouble(_jdouble(acc))))
        for k, table in tables:
            w = (k >> shift) & 15
            if w:
                acc = _jadd(acc, table[w])
    return acc


_BASE_TABLE: list[list[_Aff]] | None = None


def _base_table() -> list[list[_Aff]]:
    """``table[i][w] = w * 16**i * G`` in affine coordinates, built on first use."""
    global _BASE_TABLE
    if _BASE_TABLE is None:
        table: list[list[_Aff]] = []
        base: tuple[int, int] = (_GX, _GY)
        for _ in range(64):
            row: list[_Aff] = [None] * 16
            row[1] = base
            acc: _Jac = (base[0], base[1], 1)
            for w in range(2, 16):
                acc = _jadd_affine(acc, base)
                row[w] = _to_affine(acc)
            table.append(row)
            nxt = _to_affine(_jadd_affine(acc, base))
            assert nxt is not None
            base = nxt
        _BASE_TABLE = table
    return _BASE_TABLE


def _jbase_mul(k: int) -> _Jac:
    table = _base_table()
    acc: _Jac = None
    i = 0
    while k:
        w = k & 15
        if w:
            entry = table[i][w]
            assert entry is not None
            acc = _jadd_affine(acc, entry)
        k >>= 4
        i += 1
    return acc


def _on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x - _B) % P == 0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


class Point:
    """An immutable element of the secp256k1 group (affine, or infinity)."""

    __slots__ = ("_x", "_y")
    _x: Optional[int]
    _y: Optional[int]

    def __init__(self, x: int | None, y: int | None) -> None:
        if x is None or y is None:
            if x is not None or y is not None:
                raise InvalidPoint("infinity must have both coordinates None")
        elif not (isinstance(x, int) and isinstance(y, int)) or not _on_curve(x, y):
            raise InvalidPoint("point is not on the curve")
        object.__setattr__(self, "_x", x)
        object.__setattr__(self, "_y", y)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Point is immutable")

    # -- constructors ------------------------------------------------------

    @classmethod
    def _unchecked(cls, aff: _Aff) -> "Point":
        obj = object.__new__(cls)
        object.__setattr__(obj, "_x", None if aff is None else aff[0])
        object.__setattr__(obj, "_y", None if aff is None else aff[1])
        return obj

    @classmethod
    def infinity(cls) -> "Point":
        return cls._unchecked(None)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Point":
        """Decode a 33-byte compressed point; reject anything non-canonical."""
        if not isinstance(data, (bytes, bytearray)) or len(data) != POINT_BYTES:
            raise InvalidPoint("a point is exactly 33 bytes")
        prefix = data[0]
        if prefix not in (2, 3):
            raise InvalidPoint("bad point prefix")
        x = int.from_bytes(data[1:], "big")
        if x >= P:
            raise InvalidPoint("x coordinate out of range")
        y2 = (x * x * x + _B) % P
        y = pow(y2, (P + 1) // 4, P)
        if y * y % P != y2:
            raise InvalidPoint("x is not on the curve")
        if (y & 1) != (prefix & 1):
            y = P - y
        return cls._unchecked((x, y))

    @classmethod
    def from_hex(cls, text: str) -> "Point":
        if not isinstance(text, str) or len(text) != 2 * POINT_BYTES:
            raise InvalidPoint("a point is 66 hex characters")
        if text != text.lower():
            raise InvalidPoint("point hex must be lowercase")
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise InvalidPoint("point is not hex") from exc
        return cls.from_bytes(raw)

    # -- accessors ---------------------------------------------------------

    @property
    def is_infinity(self) -> bool:
        return self._x is None

    @property
    def x(self) -> int:
        if self._x is None:
            raise CryptoError("infinity has no coordinates")
        return self._x

    @property
    def y(self) -> int:
        if self._y is None:
            raise CryptoError("infinity has no coordinates")
        return self._y

    def _aff(self) -> _Aff:
        return None if self._x is None else (self._x, self._y)  # type: ignore[return-value]

    def to_bytes(self) -> bytes:
        """33-byte compressed SEC1 encoding.  Infinity has no encoding."""
        if self._x is None:
            raise CryptoError("the point at infinity cannot be encoded")
        assert self._y is not None
        return bytes([2 + (self._y & 1)]) + self._x.to_bytes(32, "big")

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    # -- group law ---------------------------------------------------------

    def __add__(self, other: "Point") -> "Point":
        if not isinstance(other, Point):
            return NotImplemented
        a, b = self._aff(), other._aff()
        if a is None:
            return other
        if b is None:
            return self
        return Point._unchecked(_to_affine(_jadd_affine((a[0], a[1], 1), b)))

    def __neg__(self) -> "Point":
        if self._x is None:
            return self
        assert self._y is not None
        return Point._unchecked((self._x, (P - self._y) % P))

    def __sub__(self, other: "Point") -> "Point":
        if not isinstance(other, Point):
            return NotImplemented
        return self + (-other)

    def __mul__(self, scalar: int) -> "Point":
        if isinstance(scalar, bool) or not isinstance(scalar, int):
            return NotImplemented
        k = scalar % N
        aff = self._aff()
        if k == 0 or aff is None:
            return Point.infinity()
        if aff[0] == _GX and aff[1] == _GY:
            return Point._unchecked(_to_affine(_jbase_mul(k)))
        return Point._unchecked(_to_affine(_jmulti([(k, aff)])))

    __rmul__ = __mul__

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return NotImplemented
        return self._x == other._x and self._y == other._y

    def __hash__(self) -> int:
        return hash((self._x, self._y))

    def __repr__(self) -> str:
        return "Point(infinity)" if self._x is None else f"Point({self.to_hex()})"


G = Point(_GX, _GY)
INFINITY = Point.infinity()


def base_mul(scalar: int) -> Point:
    """``scalar * G`` using the fixed-base table."""
    return G * scalar


def multi_mul(pairs: Iterable[tuple[int, Point]]) -> Point:
    """Return ``sum(k_i * P_i)``; faster than separate multiplications."""
    work: list[tuple[int, tuple[int, int]]] = []
    acc: _Jac = None
    for scalar, point in pairs:
        if isinstance(scalar, bool) or not isinstance(scalar, int) or not isinstance(point, Point):
            raise CryptoError("multi_mul takes (int, Point) pairs")
        k = scalar % N
        aff = point._aff()
        if k == 0 or aff is None:
            continue
        if aff[0] == _GX and aff[1] == _GY:
            acc = _jadd(acc, _jbase_mul(k))
        else:
            work.append((k, aff))
    return Point._unchecked(_to_affine(_jadd(acc, _jmulti(work))))


# -- scalars ----------------------------------------------------------------


def scalar_to_bytes(scalar: int) -> bytes:
    """32-byte big-endian encoding of a scalar already reduced modulo N."""
    if isinstance(scalar, bool) or not isinstance(scalar, int) or not 0 <= scalar < N:
        raise CryptoError("scalar out of range")
    return scalar.to_bytes(SCALAR_BYTES, "big")


def scalar_from_bytes(data: bytes, allow_zero: bool = False) -> int:
    """Decode a canonical 32-byte scalar (must be below N)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != SCALAR_BYTES:
        raise CryptoError("a scalar is exactly 32 bytes")
    value = int.from_bytes(data, "big")
    if value >= N or (value == 0 and not allow_zero):
        raise CryptoError("scalar out of range")
    return value


def scalar_to_hex(scalar: int) -> str:
    return scalar_to_bytes(scalar).hex()


def scalar_from_hex(text: str, allow_zero: bool = False) -> int:
    if not isinstance(text, str) or len(text) != 2 * SCALAR_BYTES or text != text.lower():
        raise CryptoError("a scalar is 64 lowercase hex characters")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise CryptoError("scalar is not hex") from exc
    return scalar_from_bytes(raw, allow_zero=allow_zero)


def random_scalar() -> int:
    """A uniformly random non-zero scalar from the operating system CSPRNG."""
    return secrets.randbelow(N - 1) + 1


def scalar_inv(scalar: int) -> int:
    k = scalar % N
    if k == 0:
        raise CryptoError("zero has no inverse")
    return pow(k, -1, N)


def hash_to_scalar(tag: str, *parts: bytes) -> int:
    """Hash to a scalar with negligible bias (512 bits reduced modulo N)."""
    seed = tagged_hash("medivote/h2s/" + tag, *parts)
    wide = hashlib.sha512(b"medivote/h2s/expand" + seed).digest()
    return int.from_bytes(wide, "big") % N


def hash_to_point(tag: str, *parts: bytes) -> Point:
    """Hash to a group element whose discrete log nobody knows.

    Try-and-increment.  It is variable time, so it must only ever be given
    public inputs (election identifiers, domain tags), never secrets.
    """
    counter = 0
    while True:
        digest = tagged_hash("medivote/h2c/" + tag, *parts, counter.to_bytes(4, "big"))
        x = int.from_bytes(digest, "big")
        if x < P:
            y2 = (x * x * x + _B) % P
            y = pow(y2, (P + 1) // 4, P)
            if y * y % P == y2:
                if y & 1:
                    y = P - y
                return Point._unchecked((x, y))
        counter += 1
