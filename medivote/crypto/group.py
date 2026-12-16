"""The prime-order group used by every MediVote proof: secp256k1.

This is a dependency-free implementation in pure Python.  Group elements are
:class:`Point` objects, scalars are Python integers modulo :data:`N`.

How the arithmetic is made fast
-------------------------------
Nothing here changes *what* is computed, only how many field operations it
takes.  Every fast path is compared in the tests with a plain double-and-add
written from the curve equation, and with OpenSSL.

* ``k * G`` reads a table of multiples of the generator (signed 8-bit
  windows), so it needs additions only and no doublings.  :class:`FixedBase`
  builds the same kind of table for any point that is multiplied many times.
* ``k * P`` and :func:`multi_mul` split every scalar with the secp256k1
  endomorphism (``lambda * (x, y) = (beta * x, y)``) into two halves of about
  128 bits, write the halves in width-5 non-adjacent form and share one chain
  of about 128 doublings between all of them (Straus's method).
* Tables are kept in affine coordinates, so the main loops use the cheaper
  mixed addition.  Affine results are obtained in batches with one modular
  inversion (Montgomery's trick).  Large sums add independent pairs of affine
  points in batches the same way, and very large ones sort the points into
  buckets first (Pippenger's method).

Security notes
--------------
* secp256k1 has cofactor 1, so every valid curve point other than infinity
  generates the whole group; decoding therefore needs only an on-curve check.
* Python integers are **not constant time**, and the methods above make the
  running time depend on the scalar even more directly than before: the
  number and the order of the additions follow the digits of the scalar, and
  a small cache makes a repeated multiplication of the same point faster.  A
  process that signs or decrypts with long-term secrets on a machine an
  attacker can time precisely may leak them.  See docs/THREAT_MODEL.md.  The
  arithmetic is isolated in this module so a constant-time backend can
  replace it without touching the protocols.
* The caches (the generator table and a bounded table of small multiples of
  recently multiplied points) hold points only, never scalars.  They do show
  which points were multiplied recently, until :func:`clear_caches` empties
  them or newer points push the old ones out.
* The point at infinity is a legal in-memory value (for example an ElGamal
  plaintext of zero) but has no wire encoding: :meth:`Point.to_bytes` and
  :meth:`Point.from_bytes` both refuse it, so it can never arrive from the
  network.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
from collections.abc import Iterable, Sequence
from typing import Optional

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

# The endomorphism phi(x, y) = (_BETA * x, y) equals multiplication by
# _LAMBDA: _BETA is a cube root of unity modulo P, _LAMBDA modulo N.
_BETA = 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE
_LAMBDA = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72
# Two short vectors (a, b) with a + b * _LAMBDA = 0 (mod N).  They span the
# lattice of all such pairs and are used to split a scalar in two halves.
_GLV_A1 = 0x3086D221A7D46BCDE86C90E49284EB15
_GLV_B1 = -0xE4437ED6010E88286F547FA90ABFE4C3
_GLV_A2 = 0x114CA50F7A8E2F3F657C1108D9D44CFD8
_GLV_B2 = _GLV_A1
_HALF_N = N >> 1

# Width of the non-adjacent form used for points without a fixed table: the
# digits are odd and lie in (-16, 16), so a table holds P, 3P, ..., 15P.
_WNAF_WIDTH = 5
_WNAF_FULL = 1 << _WNAF_WIDTH
_WNAF_HALF = _WNAF_FULL >> 1
_WNAF_MASK = _WNAF_FULL - 1

# 2**256 = _FOLD (mod P), so for every integer t, negative ones included
# (Python's >> rounds down, which keeps t = (t >> 256) * 2**256 + (t & _M256)):
#
#     t = (t & _M256) + (t >> 256) * _FOLD   (mod P)
#
# For a product of two field elements the right-hand side has about 290 bits
# instead of 512, and ``% P`` is several times faster on it.  The three inner
# loops (_horner, _jadd_all, _batch_add) reduce every product this way; the
# result is the same canonical value in [0, P) that a plain ``% P`` gives.
_M256 = (1 << 256) - 1
_FOLD = (1 << 256) - P

_G_WINDOW = 8  # window of the generator table
_FIXED_WINDOWS = range(2, 11)  # windows a FixedBase may use
_TABLE_CACHE_SIZE = 256  # points whose small multiples are remembered
_CACHE_MAX_TERMS = 4  # sums with more terms than this bypass that cache
_BATCH_TABLES_MIN = 3  # from this many new tables on, build them in lock step
_BATCH_SLOTS_MIN = 8  # from this many terms on, add table entries in batches
_PIPPENGER_MIN = 96  # from this many terms on, multi_mul uses buckets
_PIPPENGER_WINDOWS = range(2, 13)

# ---------------------------------------------------------------------------
# Raw coordinates.  Affine points are (x, y), Jacobian points (X, Y, Z) with
# x = X / Z^2 and y = Y / Z^3; ``None`` is the point at infinity in both.
# Every coordinate handed around is reduced to [0, P), so two representations
# can be compared with ``==``.
# ---------------------------------------------------------------------------

_AffPoint = tuple[int, int]
_JacPoint = tuple[int, int, int]
_Aff = Optional[_AffPoint]
_Jac = Optional[_JacPoint]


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


def _jadd_affine(p: _Jac, q: _AffPoint) -> _Jac:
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


def _affine_add(p: _AffPoint, q: _AffPoint) -> _Aff:
    """The chord-and-tangent rule, straight from the curve equation."""
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if y1 != y2 or y1 == 0:
            return None  # q = -p
        slope = 3 * x1 * x1 * pow(2 * y1, -1, P) % P  # tangent at p
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P, -1, P) % P  # chord through p and q
    x3 = (slope * slope - x1 - x2) % P
    return (x3, (slope * (x1 - x3) - y1) % P)


def _batch_to_affine(points: Sequence[_Jac]) -> list[_Aff]:
    """Convert many Jacobian points with one inversion (Montgomery's trick)."""
    out: list[_Aff] = [None] * len(points)
    live: list[tuple[int, _JacPoint, int]] = []  # index, point, product of the Z before it
    product = 1
    for index, p in enumerate(points):
        if p is not None and p[2]:
            live.append((index, p, product))
            product = product * p[2] % P
    if not live:
        return out
    inverse = pow(product, -1, P)  # of the product of every remaining Z
    for index, (x, y, z), before in reversed(live):
        zi = inverse * before % P
        inverse = inverse * z % P
        zi2 = zi * zi % P
        out[index] = (x * zi2 % P, y * zi2 % P * zi % P)
    return out


def _batch_add(ps: Sequence[_Aff], qs: Sequence[_Aff]) -> list[_Aff]:
    """``[p + q for p, q in zip(ps, qs)]`` in affine coordinates, one inversion in all.

    Each sum is the chord-and-tangent rule of :func:`_affine_add`; only the
    divisions are shared.  Every special case is decided before the shared
    inversion: infinity on either side, ``q = -p`` (the sum is infinity) and
    ``q = p`` (the tangent replaces the chord).  That leaves only non-zero
    denominators in the product.
    """
    out: list[_Aff] = [None] * len(ps)
    # index, x1, y1, x2, numerator, denominator, product of the denominators before it
    live: list[tuple[int, int, int, int, int, int, int]] = []
    product = 1
    index = 0
    for p, q in zip(ps, qs, strict=True):
        if p is None:
            out[index] = q
        elif q is None:
            out[index] = p
        else:
            x1, y1 = p
            x2, y2 = q
            if x1 != x2:
                den = x2 - x1  # chord
                live.append((index, x1, y1, x2, y2 - y1, den, product))
            elif y1 == y2 and y1:
                den = 2 * y1  # tangent
                live.append((index, x1, y1, x2, 3 * x1 * x1, den, product))
            else:
                index += 1
                continue  # q = -p: the sum stays None
            t = product * den
            product = ((t & _M256) + (t >> 256) * _FOLD) % P
        index += 1
    if not live:
        return out
    inverse = pow(product, -1, P)  # of the product of every remaining denominator
    for index, x1, y1, x2, num, den, before in reversed(live):
        # slope = num / den, with 1 / den = inverse * before
        t = inverse * before
        t = num * ((t & _M256) + (t >> 256) * _FOLD)
        slope = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = inverse * den
        inverse = ((t & _M256) + (t >> 256) * _FOLD) % P
        # x3 = slope^2 - x1 - x2,  y3 = slope * (x1 - x3) - y1
        t = slope * slope - x1 - x2
        x3 = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = slope * (x1 - x3) - y1
        out[index] = (x3, ((t & _M256) + (t >> 256) * _FOLD) % P)
    return out


def _batch_sum(groups: Sequence[Sequence[_Aff]]) -> list[_Aff]:
    """The sum of every group of affine points.

    All groups shrink together: each round adds neighbours pairwise with
    :func:`_batch_add`, which halves every group for the price of one
    inversion.
    """
    work: list[list[_Aff]] = [list(group) for group in groups]
    while True:
        lefts: list[_Aff] = []
        rights: list[_Aff] = []
        for group in work:
            size = len(group)
            if size > 1:
                lefts += group[0 : size - 1 : 2]
                rights += group[1::2]
        if not lefts:
            return [group[0] if group else None for group in work]
        sums = _batch_add(lefts, rights)
        taken = 0
        for index, group in enumerate(work):
            size = len(group)
            if size > 1:
                pairs = size >> 1
                merged = sums[taken : taken + pairs]
                taken += pairs
                if size & 1:
                    merged.append(group[-1])
                work[index] = merged


def _horner(slots: Sequence[Sequence[_AffPoint]]) -> _Jac:
    """``sum(2**i * sum(slots[i]))``: one doubling per slot, one mixed addition per entry.

    The accumulator is Jacobian and lives in three local variables; ``z == 0``
    means infinity.  The addition is the same formula as :func:`_jadd_affine`,
    repeated here because this loop is where almost all the time goes.  It
    handles an accumulator that is infinity, equal to the entry (double it)
    or opposite to the entry (the sum is infinity).
    """
    x = y = z = 0
    for entries in reversed(slots):
        if z:
            # Double:  S = 4 X Y^2,  M = 3 X^2,
            #          X' = M^2 - 2 S,  Y' = M (S - X') - 8 Y^4,  Z' = 2 Y Z
            t = y * y
            yy = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = 4 * x * yy
            s = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = 3 * x * x
            m = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = m * m - 2 * s
            x3 = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = 2 * y * z
            z = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = m * (s - x3) - 8 * yy * yy
            y = ((t & _M256) + (t >> 256) * _FOLD) % P
            x = x3
        for x2, y2 in entries:
            if not z:
                x, y, z = x2, y2, 1
                continue
            # Add (x2, y2):  H = x2 Z^2 - X,  R = y2 Z^3 - Y,
            #   X' = R^2 - H^3 - 2 X H^2,  Y' = R (X H^2 - X') - Y H^3,  Z' = Z H
            t = z * z
            zz = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = x2 * zz - x
            h = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = y2 * z
            t = ((t & _M256) + (t >> 256) * _FOLD) * zz - y
            r = ((t & _M256) + (t >> 256) * _FOLD) % P
            if not h:
                # Same x: the entry is the accumulator (double it) or its negative.
                doubled = _jdouble((x, y, z)) if not r else None
                x, y, z = doubled if doubled is not None else (0, 0, 0)
                continue
            t = h * h
            hh = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = h * hh
            hhh = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = x * hh
            v = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = r * r - hhh - 2 * v
            x3 = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = r * (v - x3) - y * hhh
            y = ((t & _M256) + (t >> 256) * _FOLD) % P
            t = z * h
            z = ((t & _M256) + (t >> 256) * _FOLD) % P
            x = x3
    return (x, y, z) if z else None


# ---------------------------------------------------------------------------
# Scalars: endomorphism split and non-adjacent form.
# ---------------------------------------------------------------------------


def _glv_split(k: int) -> tuple[int, int]:
    """``(k1, k2)`` with ``k = k1 + k2 * _LAMBDA (mod N)``, both about 128 bits, signed.

    The pair ``(k, 0)`` minus the lattice point nearest to it.  Whatever the
    rounding does, the result satisfies the congruence, because only
    multiples of the two lattice vectors are subtracted; the rounding only
    decides how short the halves are.
    """
    c1 = (_GLV_B2 * k + _HALF_N) // N
    c2 = (-_GLV_B1 * k + _HALF_N) // N
    return k - c1 * _GLV_A1 - c2 * _GLV_A2, -c1 * _GLV_B1 - c2 * _GLV_B2


def _wnaf_fill(slots: list[list[_AffPoint]], k: int, table: Sequence[_AffPoint]) -> None:
    """Add ``k * B`` to ``slots`` for ``k >= 0``, given the signed table of ``B``.

    ``k`` is written as ``sum(d_i * 2**i)`` with digits that are zero or odd
    and smaller than 16 in absolute value; after a non-zero digit come at
    least four zeros.  The entry ``d_i * B`` goes into ``slots[i]``.  The low
    five bits ``v`` of an odd ``k`` stand for the digit ``v`` if ``v < 16``
    and for ``v - 32`` plus a carry otherwise; ``table[v >> 1]`` is that
    digit times ``B`` either way (see :func:`_signed_table`).
    """
    position = 0
    while k:
        if not k & 1:
            zeros = (k & -k).bit_length() - 1
            k >>= zeros
            position += zeros
        low = k & _WNAF_MASK
        slots[position].append(table[low >> 1])
        k = (k >> _WNAF_WIDTH) + (low >> (_WNAF_WIDTH - 1))
        position += _WNAF_WIDTH


# ---------------------------------------------------------------------------
# Tables.
# ---------------------------------------------------------------------------

# Four signed tables for one point B, see _signed_table: for B and -B, and
# for phi(B) and -phi(B).  A scalar half picks one by its sign.
_SignedTable = tuple[_AffPoint, ...]
_PointTables = tuple[_SignedTable, _SignedTable, _SignedTable, _SignedTable]

_cache_lock = threading.Lock()
_table_cache: dict[_AffPoint, _PointTables] = {}  # least recently used first
_g_rows: Optional[list[list[_Aff]]] = None


def _signed_table(odd: Sequence[_AffPoint]) -> tuple[_SignedTable, _SignedTable]:
    """From ``(B, 3B, ..., 15B)``: the tables for the digits of ``+B`` and of ``-B``.

    ``table[v >> 1]`` is ``v * B`` for odd ``v`` below 16 and ``(v - 32) * B``
    for odd ``v`` above 16, so the positive multiples are followed by the
    negated ones in reverse order.  The table of ``-B`` holds the negatives.
    """
    negated = [(x, -y % P) for x, y in odd]
    return (*odd, *reversed(negated)), (*negated, *reversed(odd))


def _point_tables(odd: Sequence[_Aff]) -> _PointTables:
    """The four signed tables from the odd multiples ``(B, 3B, ..., 15B)``."""
    direct: list[_AffPoint] = []
    for multiple in odd:
        if multiple is None:
            # No on-curve point has an odd multiple below N at infinity.
            raise CryptoError("point is not in the prime-order group")
        direct.append(multiple)
    mapped = [(x * _BETA % P, y) for x, y in direct]  # phi of every multiple
    return (*_signed_table(direct), *_signed_table(mapped))


def _odd_tables(points: Sequence[_AffPoint]) -> list[_PointTables]:
    """The tables of the odd multiples ``B, 3B, ..., 15B`` of every point."""
    count = _WNAF_HALF >> 1
    if len(points) < _BATCH_TABLES_MIN:
        # Few points: Jacobian chains, then one inversion for all of them.
        chain: list[_Jac] = []
        for x, y in points:
            current: _Jac = (x, y, 1)
            twice = _jdouble(current)
            for _ in range(count - 1):
                current = _jadd(current, twice)
                chain.append(current)
        rest = _batch_to_affine(chain)
        return [
            _point_tables([point, *rest[i * (count - 1) : (i + 1) * (count - 1)]])
            for i, point in enumerate(points)
        ]
    # Many points: every step is one batch of affine additions.
    column: list[_Aff] = list(points)
    twices = _batch_add(column, column)
    columns = [column]
    for _ in range(count - 1):
        column = _batch_add(column, twices)
        columns.append(column)
    return [_point_tables(multiples) for multiples in zip(*columns)]


def _cached_tables(points: Sequence[_AffPoint]) -> list[_PointTables]:
    """:func:`_odd_tables` behind a small least-recently-used cache."""
    found: list[Optional[_PointTables]] = []
    with _cache_lock:
        for point in points:
            tables = _table_cache.pop(point, None)
            if tables is not None:
                _table_cache[point] = tables  # most recently used last
            found.append(tables)
    missing = list(dict.fromkeys(p for p, tables in zip(points, found) if tables is None))
    if missing:
        built = dict(zip(missing, _odd_tables(missing)))
        with _cache_lock:
            _table_cache.update(built)
            while len(_table_cache) > _TABLE_CACHE_SIZE:
                del _table_cache[next(iter(_table_cache))]
        return [tables if tables is not None else built[p] for p, tables in zip(points, found)]
    return [tables for tables in found if tables is not None]


def _comb_rows(base: _AffPoint, window: int) -> list[list[_Aff]]:
    """``rows[i][j] = (j + 1) * 2**(window * i) * base`` for ``j < 2**(window - 1)``.

    There is one row more than 256 bits need, for the carry that signed
    digits can push out of the top window.
    """
    firsts: list[_Jac] = []
    current: _Jac = (base[0], base[1], 1)
    for _ in range(256 // window + 1):
        firsts.append(current)
        for _ in range(window):
            current = _jdouble(current)
    column = _batch_to_affine(firsts)
    columns = [column]
    for _ in range((1 << (window - 1)) - 1):
        column = _batch_add(column, columns[0])  # the first step doubles
        columns.append(column)
    return [list(row) for row in zip(*columns)]


def _comb_add(acc: _Jac, rows: Sequence[Sequence[_Aff]], window: int, k: int) -> _Jac:
    """``acc + k * base`` for ``0 <= k < 2**256``, with the table of :func:`_comb_rows`.

    ``k`` is cut into ``window`` bits at a time, lowest first.  A digit above
    half the window size is replaced by itself minus ``2**window`` and a
    carry into the next digit, so only half of the multiples are stored and
    the other half are negations.  One mixed addition per non-zero digit.
    """
    full = 1 << window
    half = full >> 1
    mask = full - 1
    entries: list[_AffPoint] = []
    for row in rows:
        if not k:
            break
        digit = k & mask
        k >>= window
        if digit > half:
            digit -= full
            k += 1
        if digit > 0:
            entry = row[digit - 1]
            if entry is not None:
                entries.append(entry)
        elif digit < 0:
            entry = row[-digit - 1]
            if entry is not None:
                entries.append((entry[0], -entry[1] % P))
    if k:
        raise CryptoError("scalar does not fit the precomputed table")
    return _jadd_all(acc, entries)


def _jadd_all(acc: _Jac, entries: Iterable[_AffPoint]) -> _Jac:
    """``acc`` plus every affine point in ``entries`` (mixed additions, as in :func:`_horner`)."""
    x, y, z = acc if acc is not None else (0, 0, 0)
    for x2, y2 in entries:
        if not z:
            x, y, z = x2, y2, 1
            continue
        t = z * z
        zz = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = x2 * zz - x
        h = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = y2 * z
        t = ((t & _M256) + (t >> 256) * _FOLD) * zz - y
        r = ((t & _M256) + (t >> 256) * _FOLD) % P
        if not h:
            doubled = _jdouble((x, y, z)) if not r else None
            x, y, z = doubled if doubled is not None else (0, 0, 0)
            continue
        t = h * h
        hh = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = h * hh
        hhh = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = x * hh
        v = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = r * r - hhh - 2 * v
        x3 = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = r * (v - x3) - y * hhh
        y = ((t & _M256) + (t >> 256) * _FOLD) % P
        t = z * h
        z = ((t & _M256) + (t >> 256) * _FOLD) % P
        x = x3
    return (x, y, z) if z else None


def _generator_rows() -> list[list[_Aff]]:
    """The table for ``G``, built on first use (about 4,000 points)."""
    global _g_rows
    rows = _g_rows
    if rows is None:
        rows = _g_rows = _comb_rows((_GX, _GY), _G_WINDOW)
    return rows


# ---------------------------------------------------------------------------
# Multi-scalar multiplication.
# ---------------------------------------------------------------------------


def _straus(terms: Sequence[tuple[int, _AffPoint]]) -> _Jac:
    """``sum(k * B for k, B in terms)`` for scalars in ``[1, N)``; the points may repeat.

    Every scalar is split in two halves, every half written in non-adjacent
    form; ``slots[i]`` collects the table entries that have to be added at
    bit ``i``, and :func:`_horner` walks down the bits doubling once per bit.
    With many terms the entries of each slot are first added up in affine
    batches, which is cheaper per addition than the Jacobian accumulator.
    """
    if not terms:
        return None
    points = [point for _, point in terms]
    if len(terms) <= _CACHE_MAX_TERMS:
        tables = _cached_tables(points)
    else:
        tables = _odd_tables(points)
    halves = [_glv_split(k) for k, _ in terms]
    bits = max(max(abs(k1), abs(k2)).bit_length() for k1, k2 in halves)
    slots: list[list[_AffPoint]] = [[] for _ in range(bits + 1)]
    for (k1, k2), (direct, direct_neg, mapped, mapped_neg) in zip(halves, tables):
        if k1 < 0:
            _wnaf_fill(slots, -k1, direct_neg)
        else:
            _wnaf_fill(slots, k1, direct)
        if k2 < 0:
            _wnaf_fill(slots, -k2, mapped_neg)
        else:
            _wnaf_fill(slots, k2, mapped)
    if len(terms) >= _BATCH_SLOTS_MIN:
        return _horner([() if total is None else (total,) for total in _batch_sum(slots)])
    return _horner(slots)


def _pippenger_window(count: int) -> int:
    """The bucket window that needs the fewest additions for ``count`` half scalars."""

    def additions(window: int) -> int:
        digits = 128 // window + 2
        # one per scalar and digit, two per bucket and digit, and (counted as
        # four additions each) one inversion per bucket
        return digits * (count + (1 << window)) + (2 << window)

    return min(_PIPPENGER_WINDOWS, key=additions)


def _pippenger(terms: Sequence[tuple[int, _AffPoint]], window: int = 0) -> _Jac:
    """``sum(k * B for k, B in terms)`` by the bucket method, for very many terms.

    Every scalar half is cut into signed digits of ``window`` bits.  For each
    digit position there is one bucket per absolute digit value ``v``; a point
    whose digit is ``v`` goes into bucket ``v`` and one whose digit is ``-v``
    goes there negated.  No tables of multiples are needed: with ``S_v`` the
    sum of bucket ``v``, the position contributes ``sum(v * S_v)``, which is
    the sum of the running totals ``S_top``, ``S_top + S_(top-1)``, ...
    Finally :func:`_horner` combines the positions.  All additions are affine
    and batched.
    """
    halves: list[tuple[int, _AffPoint]] = []  # (non-negative half scalar, point)
    for k, (x, y) in terms:
        k1, k2 = _glv_split(k)
        if k1:
            halves.append((k1, (x, y)) if k1 > 0 else (-k1, (x, -y % P)))
        if k2:
            x = x * _BETA % P
            halves.append((k2, (x, y)) if k2 > 0 else (-k2, (x, -y % P)))
    if not halves:
        return None
    if not window:
        window = _pippenger_window(len(halves))
    full = 1 << window
    half = full >> 1
    mask = full - 1
    # One position more than the longest half needs when its length is a
    # multiple of the window: the top digit can still carry.
    positions = max(k.bit_length() for k, _ in halves) // window + 1
    buckets: list[list[_AffPoint]] = [[] for _ in range(positions * half)]
    for k, point in halves:
        negated = (point[0], -point[1] % P)
        first = -1  # bucket v of the current position is buckets[first + v]
        while k:
            digit = k & mask
            k >>= window
            if digit > half:
                buckets[first + full - digit].append(negated)  # digit - full, and carry
                k += 1
            elif digit:
                buckets[first + digit].append(point)
            first += half
    sums = _batch_sum(buckets)
    running: list[_Aff] = [None] * positions
    totals: list[_Aff] = [None] * positions
    for value in range(half - 1, -1, -1):
        # In one batch, for every position: the old running total joins the
        # result while the next bucket joins the running total.
        both = _batch_add(running + totals, sums[value::half] + running)
        running, totals = both[:positions], both[positions:]
    totals = _batch_add(totals, running)
    slots: list[Sequence[_AffPoint]] = [()] * (window * positions)
    for position, total in enumerate(totals):
        if total is not None:
            slots[window * position] = (total,)
    return _horner(slots)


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
        return Point._unchecked(_affine_add(a, b))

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
            return Point._unchecked(_to_affine(_comb_add(None, _generator_rows(), _G_WINDOW, k)))
        return Point._unchecked(_to_affine(_straus([(k, aff)])))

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


class FixedBase:
    """A point with a table of its multiples, for a base that is multiplied many times.

    ``base * k`` then needs about ``256 / window`` additions and no doublings,
    roughly a third of the time of ``point * k``.  Building the table costs
    about as much as eight ordinary multiplications at the default window of
    6 (about four at window 4, a little over twenty at window 8), and the
    table holds about ``256 / window * 2**(window - 1)`` points.  So it pays
    off for a base used more than about twenty times: the link base of an
    election, an election key, a key image checked against every member of a
    ring.

    A ``FixedBase`` is not a :class:`Point`; :attr:`point` gives the point
    back.  It can be multiplied by a scalar and used as the point of a
    :func:`multi_mul` pair.  The table holds multiples of the point only, and
    lives as long as the object does (it is not in the module's caches).
    """

    __slots__ = ("_point", "_window", "_rows")
    _point: Point
    _window: int
    _rows: Optional[list[list[_Aff]]]

    def __init__(self, point: Point, window: int = 6) -> None:
        if not isinstance(point, Point):
            raise CryptoError("FixedBase takes a Point")
        if isinstance(window, bool) or not isinstance(window, int) or window not in _FIXED_WINDOWS:
            raise CryptoError("FixedBase window must be an integer from 2 to 10")
        aff = point._aff()
        object.__setattr__(self, "_point", point)
        object.__setattr__(self, "_window", window)
        object.__setattr__(self, "_rows", None if aff is None else _comb_rows(aff, window))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("FixedBase is immutable")

    @property
    def point(self) -> Point:
        return self._point

    @property
    def window(self) -> int:
        return self._window

    def _add_to(self, acc: _Jac, k: int) -> _Jac:
        """``acc + k * point`` for ``k`` already reduced modulo N."""
        if self._rows is None or k == 0:
            return acc
        return _comb_add(acc, self._rows, self._window, k)

    def __mul__(self, scalar: int) -> Point:
        if isinstance(scalar, bool) or not isinstance(scalar, int):
            return NotImplemented
        return Point._unchecked(_to_affine(self._add_to(None, scalar % N)))

    __rmul__ = __mul__

    def __repr__(self) -> str:
        return f"FixedBase({self._point!r}, window={self._window})"


def base_mul(scalar: int) -> Point:
    """``scalar * G`` using the fixed-base table."""
    return G * scalar


def multi_mul(pairs: Iterable[tuple[int, Point | FixedBase]]) -> Point:
    """Return ``sum(k_i * P_i)``; faster than separate multiplications.

    A point may be given as a :class:`FixedBase` to use its table.  Terms
    with the same point are merged first, so a base that appears many times
    costs one multiplication.
    """
    generator = 0
    fixed: list[tuple[int, FixedBase]] = []
    merged: dict[_AffPoint, int] = {}
    for scalar, point in pairs:
        if isinstance(scalar, bool) or not isinstance(scalar, int):
            raise CryptoError("multi_mul takes (int, Point) pairs")
        if isinstance(point, Point):
            k = scalar % N
            aff = point._aff()
            if k == 0 or aff is None:
                continue
            if aff[0] == _GX and aff[1] == _GY:
                generator += k
            else:
                merged[aff] = merged.get(aff, 0) + k
        elif isinstance(point, FixedBase):
            fixed.append((scalar % N, point))
        else:
            raise CryptoError("multi_mul takes (int, Point) pairs")
    terms = [(k % N, aff) for aff, k in merged.items() if k % N]
    acc = _straus(terms) if len(terms) < _PIPPENGER_MIN else _pippenger(terms)
    generator %= N
    if generator:
        acc = _comb_add(acc, _generator_rows(), _G_WINDOW, generator)
    for k, base in fixed:
        acc = base._add_to(acc, k)
    return Point._unchecked(_to_affine(acc))


def sum_points(points: Iterable[Point]) -> Point:
    """The sum of many points; much cheaper than adding them one at a time."""
    affine: list[_Aff] = []
    for point in points:
        if not isinstance(point, Point):
            raise CryptoError("sum_points takes Point objects")
        affine.append(point._aff())
    return Point._unchecked(_batch_sum([affine])[0])


def clear_caches() -> None:
    """Forget every precomputed table (they are rebuilt when next needed).

    The tables hold multiples of points that were multiplied, never scalars.
    Clearing them changes no result, only the time the next call takes.
    """
    global _g_rows
    with _cache_lock:
        _table_cache.clear()
    _g_rows = None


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
