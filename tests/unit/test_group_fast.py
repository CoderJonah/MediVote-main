"""Differential tests of the fast secp256k1 arithmetic in ``medivote.crypto.group``.

Two independent opinions are used throughout:

* ``ref_add`` / ``ref_mul`` below: the chord-and-tangent rule written from the
  curve equation and plain double-and-add, one modular inversion per step.
  Slow and obviously right.
* OpenSSL through ``cryptography``: public-key derivation gives ``k * G`` with
  both coordinates, ECDH gives the x coordinate of ``k * P``.

Every fast path (generator table, endomorphism split, non-adjacent form,
Straus, batched affine additions, bucket method, ``FixedBase``, the table
cache) is compared with them on edge cases and on random inputs.  The random
inputs come from seeded generators, so a failure can be reproduced.

OpenSSL takes about 0.7 ms to derive a public key here and the reference
about 7 ms per multiplication, so the default run does a few thousand
comparisons and the tests marked ``slow`` many thousands more.  Sums of many
terms are checked through points with known logarithms: ``sum(k_i * (a_i * G))``
must be OpenSSL's ``(sum(k_i * a_i)) * G``.  Those points ``a_i * G`` are made
with the generator table, which is itself compared with OpenSSL directly.
"""
from __future__ import annotations

import random
import threading
from typing import Optional

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from medivote.crypto import group
from medivote.crypto.group import (
    G,
    INFINITY,
    N,
    P,
    FixedBase,
    Point,
    base_mul,
    clear_caches,
    hash_to_point,
    multi_mul,
    sum_points,
)
from medivote.errors import CryptoError

# ---------------------------------------------------------------------------
# The reference: secp256k1 from its definition.
# ---------------------------------------------------------------------------

REF_P = 2**256 - 2**32 - 977
REF_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
REF_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Ref = Optional[tuple[int, int]]  # an affine point, None for infinity


def ref_on_curve(p: Ref) -> bool:
    return p is None or (p[1] * p[1] - p[0] ** 3 - 7) % REF_P == 0


def ref_neg(p: Ref) -> Ref:
    return None if p is None else (p[0], -p[1] % REF_P)


def ref_add(p: Ref, q: Ref) -> Ref:
    if p is None:
        return q
    if q is None:
        return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2:
        if (y1 + y2) % REF_P == 0:
            return None
        slope = 3 * x1 * x1 * pow(2 * y1, -1, REF_P) % REF_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, REF_P) % REF_P
    x3 = (slope * slope - x1 - x2) % REF_P
    return (x3, (slope * (x1 - x3) - y1) % REF_P)


def ref_mul(k: int, p: Ref) -> Ref:
    k %= REF_N
    total: Ref = None
    while k:
        if k & 1:
            total = ref_add(total, p)
        p = ref_add(p, p)
        k >>= 1
    return total


def ref_sum(points: list[Ref]) -> Ref:
    total: Ref = None
    for p in points:
        total = ref_add(total, p)
    return total


def ref(point: Point) -> Ref:
    return None if point.is_infinity else (point.x, point.y)


def pt(p: Ref) -> Point:
    return INFINITY if p is None else Point(p[0], p[1])


def scaled(p: Ref, z: int) -> group._Jac:
    """The Jacobian representation of ``p`` with the given ``Z``."""
    return None if p is None else (p[0] * z * z % P, p[1] * z**3 % P, z % P)


def openssl_point(k: int) -> Point:
    """``k * G`` as OpenSSL computes it (both coordinates), for ``1 <= k < N``."""
    numbers = ec.derive_private_key(k, ec.SECP256K1()).public_key().public_numbers()
    return Point(numbers.x, numbers.y)


# ---------------------------------------------------------------------------
# Inputs.
# ---------------------------------------------------------------------------

LAMBDA = group._LAMBDA
BETA = group._BETA

EDGE_SCALARS = [
    0, 1, 2, 3, 4, 5, 15, 16, 17, 31, 32, 33, 127, 128, 255, 256, 257,
    N - 1, N, N + 1, N - 2, 2 * N, 2 * N - 1, 3 * N + 7,
    -1, -2, -N, -N - 1, -(2**200),
    2**255, 2**256, 2**256 - 1, 2**256 + 1, 2**300 + 12345,
    2**127 - 1, 2**127, 2**127 + 1, 2**128 - 1, 2**128, 2**128 + 1, 2**129,
    (N - 1) // 2, (N + 1) // 2,
    # long runs of ones and zeros, and alternating bits
    2**255 + 1, (2**128 - 1) << 64, (2**64 - 1) << 190, int("f0" * 32, 16), int("0f" * 32, 16),
    int("aa" * 32, 16), int("55" * 32, 16), int("ff00" * 16, 16), 2**200 - 2**100 + 1,
    # the endomorphism: lambda, lambda^2, their negatives and neighbours
    LAMBDA, N - LAMBDA, LAMBDA * LAMBDA % N, N - LAMBDA * LAMBDA % N,
    LAMBDA + 1, LAMBDA - 1, 2 * LAMBDA % N, (N - LAMBDA) // 2,
]  # fmt: skip

# Scalars built from chosen halves k1 + k2 * lambda: one half zero, one or
# both negative, halves at the edges of what the split can produce.
HALVES = [
    (0, 1), (0, -1), (0, 2), (0, 2**126 + 5), (0, -(2**126) - 5), (1, 1), (1, -1), (-1, 1), (-1, -1),
    (2**127 - 1, 0), (-(2**127) + 1, 0), (2**126, 2**126), (-(2**126), 2**126), (2**126, -(2**126)),
    (-(2**126), -(2**126)), (2**127 - 3, -(2**127) + 3), (16, 16), (-16, 15), (31, -32), (1, 2**100),
    (2**100, -1), (-(2**64), 2**64 + 1), (2**127 + 2**126, 5), (5, -(2**127) - 2**126),
]  # fmt: skip
HALF_SCALARS = [(k1 + k2 * LAMBDA) % N for k1, k2 in HALVES]

ALL_EDGE_SCALARS = EDGE_SCALARS + HALF_SCALARS


def rng(seed: int) -> random.Random:
    return random.Random(0x6D656469766F7465 + seed)


def rand_scalar(r: random.Random) -> int:
    """A scalar in [1, N) with a random shape: uniform, short, sparse or dense."""
    kind = r.randrange(8)
    if kind == 0:
        k = r.getrandbits(r.randrange(1, 257))
    elif kind == 1:
        k = sum(1 << r.randrange(256) for _ in range(r.randrange(1, 6)))
    elif kind == 2:
        k = (1 << 256) - 1 - sum(1 << r.randrange(256) for _ in range(r.randrange(1, 6)))
    elif kind == 3:
        k1 = r.getrandbits(r.randrange(1, 129)) * r.choice((1, -1))
        k2 = r.getrandbits(r.randrange(1, 129)) * r.choice((1, -1))
        k = k1 + k2 * LAMBDA
    else:
        k = r.randrange(1, N)
    return k % N or 1


def rand_point(r: random.Random) -> Point:
    return hash_to_point("test/fast", r.getrandbits(64).to_bytes(8, "big"))


_REF_G2 = ref_add(REF_G, REF_G)
EDGE_POINTS = [
    G,
    -G,
    pt(_REF_G2),
    INFINITY,
    pt((BETA * REF_G[0] % P, REF_G[1])),  # phi(G) = lambda * G
    hash_to_point("test/fast", b"edge"),
    -hash_to_point("test/fast", b"edge"),
]


@pytest.fixture(autouse=True)
def _fresh_caches():
    """Every test starts without precomputed tables, so no test depends on another."""
    clear_caches()
    yield
    clear_caches()


# ---------------------------------------------------------------------------
# The reference itself, and the constants the fast paths rely on.
# ---------------------------------------------------------------------------


def test_reference_agrees_with_published_vectors_and_openssl():
    assert (REF_P, REF_N, REF_G) == (P, N, (G.x, G.y))
    assert ref_on_curve(REF_G)
    assert pt(ref_mul(2, REF_G)).to_hex() == "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    assert pt(ref_mul(3, REF_G)).to_hex() == "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    assert ref_mul(REF_N, REF_G) is None
    assert ref_mul(REF_N - 1, REF_G) == ref_neg(REF_G)
    r = rng(1)
    for _ in range(20):
        k = r.randrange(1, N)
        assert ref_mul(k, REF_G) == ref(openssl_point(k))


def test_endomorphism_constants():
    assert BETA != 1 and pow(BETA, 3, P) == 1
    assert LAMBDA != 1 and pow(LAMBDA, 3, N) == 1
    # lambda and beta belong together: lambda * (x, y) = (beta * x, y)
    for point in (REF_G, _REF_G2, ref(hash_to_point("test/fast", b"endo"))):
        assert point is not None
        assert ref_mul(LAMBDA, point) == (BETA * point[0] % P, point[1])
    a1, b1, a2, b2 = group._GLV_A1, group._GLV_B1, group._GLV_A2, group._GLV_B2
    # both vectors are in the lattice {(a, b): a + b * lambda = 0 mod N} ...
    assert (a1 + b1 * LAMBDA) % N == 0 and (a2 + b2 * LAMBDA) % N == 0
    # ... they span all of it (the lattice has determinant N) ...
    assert abs(a1 * b2 - a2 * b1) == N
    # ... and they are short, which is what makes the halves short.
    assert max(abs(a1), abs(b1), abs(a2), abs(b2)).bit_length() <= 129


def test_fold_reduction_identity():
    assert group._M256 == 2**256 - 1 and group._FOLD == 2**256 - P == 2**32 + 977
    r = rng(2)
    values = [0, 1, -1, P, -P, P - 1, 2**256, -(2**256), 2**512, -(2**512), (P - 1) ** 2, -((P - 1) ** 2) * 9]
    values += [r.getrandbits(r.randrange(1, 800)) * r.choice((1, -1)) for _ in range(2000)]
    for t in values:
        assert ((t & group._M256) + (t >> 256) * group._FOLD) % P == t % P


# ---------------------------------------------------------------------------
# Building blocks.
# ---------------------------------------------------------------------------


def test_glv_split_is_exact_and_short():
    r = rng(3)
    scalars = [k % N for k in ALL_EDGE_SCALARS] + [rand_scalar(r) for _ in range(3000)]
    seen_signs = set()
    for k in scalars:
        k1, k2 = group._glv_split(k)
        assert (k1 + k2 * LAMBDA) % N == k
        assert abs(k1).bit_length() <= 128 and abs(k2).bit_length() <= 128
        seen_signs.add((k1 > 0) - (k1 < 0))
        seen_signs.add(((k2 > 0) - (k2 < 0)) * 10)
    assert seen_signs == {-1, 0, 1, -10, 10}  # negative, zero and positive halves all occurred
    assert group._glv_split(0) == (0, 0)
    for k1, k2 in HALVES:  # short halves come back as they went in
        if max(abs(k1), abs(k2)) < 2**126:
            assert group._glv_split((k1 + k2 * LAMBDA) % N) == (k1, k2)


def _digits(k: int) -> dict[int, int]:
    """The digits :func:`group._wnaf_fill` chooses for ``k``, by bit position.

    The table handed in holds the digit values themselves instead of points.
    """
    values = [1, 3, 5, 7, 9, 11, 13, 15]
    table = [(v, 0) for v in values] + [(-v, 0) for v in reversed(values)]
    slots: list[list[tuple[int, int]]] = [[] for _ in range(k.bit_length() + 1)]
    group._wnaf_fill(slots, k, table)
    assert all(len(slot) <= 1 for slot in slots)
    return {i: slot[0][0] for i, slot in enumerate(slots) if slot}


def test_wnaf_digits_rebuild_the_scalar():
    r = rng(4)
    scalars = [abs(k) for k in ALL_EDGE_SCALARS] + [abs(h) for pair in HALVES for h in pair]
    scalars += [2**i for i in range(0, 140, 7)] + [2**i - 1 for i in range(1, 140, 7)]
    scalars += [r.getrandbits(r.randrange(1, 135)) for _ in range(3000)]
    for k in scalars:
        digits = _digits(k)
        assert sum(d << i for i, d in digits.items()) == k
        assert all(d % 2 == 1 and abs(d) < 16 for d in digits.values())
        positions = sorted(digits)
        assert all(b - a >= 5 for a, b in zip(positions, positions[1:]))  # non-adjacent
    assert _digits(0) == {}
    assert _digits(31) == {0: -1, 5: 1}  # a carry: 31 = 32 - 1
    assert _digits(17) == {0: -15, 5: 1}
    assert _digits(15) == {0: 15}
    assert _digits(2**128 - 1) == {0: -1, 128: 1}  # the longest carry chain needs bit 128


def test_signed_tables_hold_every_digit_times_the_point():
    for base in (REF_G, ref(hash_to_point("test/fast", b"table"))):
        assert base is not None
        mapped_base = (BETA * base[0] % P, base[1])
        assert mapped_base == ref_mul(LAMBDA, base)
        for points in ([base], [base] * 5):  # the Jacobian chain and the batched build
            direct, direct_neg, mapped, mapped_neg = group._odd_tables(points)[-1]
            for low in range(1, 32, 2):
                digit = low if low < 16 else low - 32
                assert direct[low >> 1] == ref_mul(digit, base)
                assert direct_neg[low >> 1] == ref_neg(ref_mul(digit, base))
                assert mapped[low >> 1] == ref_mul(digit, mapped_base)
                assert mapped_neg[low >> 1] == ref_neg(ref_mul(digit, mapped_base))
    assert len(group._odd_tables([])) == 0


def test_point_tables_refuse_an_infinite_multiple():
    odd = [ref_mul(d, REF_G) for d in range(1, 16, 2)]
    assert len(group._point_tables(odd)) == 4
    odd[3] = None
    with pytest.raises(CryptoError):
        group._point_tables(odd)


def test_batch_to_affine():
    r = rng(5)
    points = [ref(rand_point(r)) for _ in range(12)]
    jac = [scaled(p, r.randrange(1, P)) for p in points]
    jac[3] = None
    jac[7] = scaled(points[7], 1)
    expected = list(points)
    expected[3] = None
    assert group._batch_to_affine(jac) == expected
    assert group._batch_to_affine(jac) == [group._to_affine(p) for p in jac]
    assert group._batch_to_affine([]) == []
    assert group._batch_to_affine([None, None]) == [None, None]
    assert group._batch_to_affine([(5, 7, 0)]) == [None]  # Z = 0 is infinity, not a crash


def test_jacobian_helpers_handle_every_special_case():
    r = rng(6)
    a, b = ref(rand_point(r)), ref(rand_point(r))
    assert a is not None and b is not None
    for z1 in (1, 2, r.randrange(1, P)):
        for z2 in (1, 3, r.randrange(1, P)):
            ja, jb = scaled(a, z1), scaled(b, z2)
            assert group._to_affine(group._jadd(ja, jb)) == ref_add(a, b)
            assert group._to_affine(group._jadd(ja, scaled(a, z2))) == ref_add(a, a)  # equal: doubles
            assert group._jadd(ja, scaled(ref_neg(a), z2)) is None  # opposite
            assert group._to_affine(group._jadd_affine(ja, b)) == ref_add(a, b)
            assert group._to_affine(group._jadd_affine(ja, a)) == ref_add(a, a)
            assert group._jadd_affine(ja, (a[0], -a[1] % P)) is None
            assert group._to_affine(group._jdouble(ja)) == ref_add(a, a)
    assert group._jadd(None, scaled(a, 5)) == scaled(a, 5) and group._jadd(scaled(a, 5), None) == scaled(a, 5)
    assert group._jadd(None, None) is None and group._jdouble(None) is None
    assert group._jadd_affine(None, a) == (a[0], a[1], 1)
    assert group._jdouble((5, 0, 1)) is None  # y = 0 would be a point of order two
    assert group._affine_add(a, b) == ref_add(a, b)
    assert group._affine_add(a, a) == ref_add(a, a)
    assert group._affine_add(a, (a[0], -a[1] % P)) is None
    # y = 0 cannot happen on this curve; the code still treats it as a point of order two
    assert group._affine_add((5, 0), (5, 0)) is None
    assert group._batch_add([(5, 0), a], [(5, 0), b]) == [None, ref_add(a, b)]


def test_batch_add_matches_reference_with_special_cases_mixed_in():
    r = rng(7)
    pool = [ref(rand_point(r)) for _ in range(12)] + [REF_G, ref_neg(REF_G), _REF_G2, None]
    ps: list[Ref] = []
    qs: list[Ref] = []
    for _ in range(600):
        p = r.choice(pool)
        kind = r.randrange(6)
        q = p if kind == 0 else ref_neg(p) if kind == 1 else None if kind == 2 else r.choice(pool)
        ps.append(p)
        qs.append(q)
    expected = [ref_add(p, q) for p, q in zip(ps, qs)]
    assert group._batch_add(ps, qs) == expected
    # every special case occurred, next to ordinary additions
    kinds = {
        "infinity_left": any(p is None and q is not None for p, q in zip(ps, qs)),
        "infinity_right": any(q is None and p is not None for p, q in zip(ps, qs)),
        "both_infinity": any(p is None and q is None for p, q in zip(ps, qs)),
        "double": any(p is not None and p == q for p, q in zip(ps, qs)),
        "opposite": any(p is not None and q == ref_neg(p) for p, q in zip(ps, qs)),
        "ordinary": any(p and q and p[0] != q[0] for p, q in zip(ps, qs)),
    }
    assert all(kinds.values()), kinds
    # single special cases, alone in a batch and at either end of one
    a, b = pool[0], pool[1]
    assert group._batch_add([], []) == []
    assert group._batch_add([a], [a]) == [ref_add(a, a)]
    assert group._batch_add([a], [ref_neg(a)]) == [None]
    assert group._batch_add([None], [None]) == [None]
    assert group._batch_add([a, None], [None, b]) == [a, b]
    assert group._batch_add([a, a, b], [ref_neg(a), b, b]) == [None, ref_add(a, b), ref_add(b, b)]
    assert group._batch_add([a, b, a], [b, a, ref_neg(a)]) == [ref_add(a, b), ref_add(a, b), None]
    with pytest.raises(ValueError):
        group._batch_add([a, b], [a])


def test_batch_sum_matches_reference():
    r = rng(8)
    pool = [ref(rand_point(r)) for _ in range(10)] + [REF_G, ref_neg(REF_G), _REF_G2, None]
    groups: list[list[Ref]] = [[r.choice(pool) for _ in range(size)] for size in list(range(12)) + [33, 64, 65]]
    a = pool[0]
    groups += [
        [a] * 16,  # all equal: every pair doubles, in every round
        [a] * 7,
        [a, ref_neg(a)] * 8,  # everything cancels
        [a, a, ref_neg(a), ref_neg(a), a],
        [None] * 5,
        [a, ref_neg(a), a, ref_neg(a), REF_G],
        [ref_add(a, a), a, a],  # 2a meets the sum a + a in the second round
    ]
    assert group._batch_sum(groups) == [ref_sum(g) for g in groups]
    assert group._batch_sum([]) == []
    assert group._batch_sum([[]]) == [None]


def _ref_horner(slots: list[list[tuple[int, int]]]) -> Ref:
    total: Ref = None
    for entries in reversed(slots):
        total = ref_add(total, total)
        for entry in entries:
            total = ref_add(total, entry)
    return total


def test_horner_and_jadd_all_handle_equal_and_opposite_points():
    r = rng(9)
    a, b, c = (ref(rand_point(r)) for _ in range(3))
    assert a is not None and b is not None and c is not None
    two_a, neg_a = ref_add(a, a), ref_neg(a)
    assert two_a is not None and neg_a is not None
    cases: list[list[list[tuple[int, int]]]] = [
        [],
        [[]],
        [[], [], []],
        [[a]],
        [[a, a]],  # accumulator equals the entry: must double
        [[a, a, a, a]],
        [[a, neg_a]],  # accumulator is the negative: infinity
        [[a, neg_a, b]],  # ... and it carries on from infinity
        [[b], [a, neg_a]],
        [[two_a], [a]],  # after doubling, 2a meets the entry 2a
        [[ref_neg(two_a)], [a]],  # after doubling, 2a meets -2a
        [[c], [ref_neg(two_a)], [a]],  # ... and the next slot starts from infinity
        [[c], [], [ref_neg(two_a)], [a]],  # infinity is doubled, then c arrives
        [[a], [], [], [b, c], [], [a]],
        [[], [], [a]],  # leading empty slots at the top are skipped
        [[a], [], []],
    ]
    for _ in range(40):
        pool = [a, b, c, neg_a, two_a, ref_neg(b)]
        cases.append([[r.choice(pool) for _ in range(r.randrange(4))] for _ in range(r.randrange(1, 9))])
    for slots in cases:
        assert group._to_affine(group._horner(slots)) == _ref_horner(slots)
    # _jadd_all: the same additions without doublings, from any starting point
    for start in (None, a, two_a, neg_a):
        for z in (1, r.randrange(2, P)):
            for entries in ([], [a], [a, a], [neg_a], [neg_a, b], [a, b, c, ref_neg(b)], [two_a, neg_a, neg_a, neg_a]):
                got = group._to_affine(group._jadd_all(scaled(start, z), entries))
                assert got == ref_sum([start, *entries])


@pytest.mark.parametrize("window", list(group._FIXED_WINDOWS))
def test_comb_table_and_signed_digits(window):
    r = rng(10 + window)
    base = ref(rand_point(r)) if window % 2 else REF_G
    assert base is not None
    rows = group._comb_rows(base, window)
    half = 1 << (window - 1)
    assert len(rows) == 256 // window + 1 and all(len(row) == half for row in rows)
    for i, j in {(0, 0), (0, half - 1), (1, 0), (len(rows) - 1, 0), (len(rows) - 1, half - 1)} | {
        (r.randrange(len(rows)), r.randrange(half)) for _ in range(4)
    }:
        assert rows[i][j] == ref_mul((j + 1) << (window * i), base)
    scalars = [
        0, 1, 2, half - 1, half, half + 1, 2 * half - 1, 2 * half, 2 * half + 1,  # around one digit and its carry
        2**256 - 1,  # every digit carries, and the carry leaves the top window
        2**256 - half, 2**255, N - 1, N, int("aa" * 32, 16), (2**256 - 1) // (2 * half - 1) * half,
    ]  # fmt: skip
    scalars += [r.getrandbits(256) for _ in range(6)]
    for k in scalars:
        assert group._to_affine(group._comb_add(None, rows, window, k)) == ref_mul(k, base) if k % N else True
        if k < N:
            assert group._to_affine(group._comb_add(None, rows, window, k)) == ref_mul(k, base)
    # into an accumulator that is the point itself, its negative, or something else
    other = ref(rand_point(r))
    for start in (base, ref_neg(base), other):
        for k in (1, 2, half, N - 1):
            got = group._to_affine(group._comb_add(scaled(start, r.randrange(2, P)), rows, window, k))
            assert got == ref_add(start, ref_mul(k, base))
    with pytest.raises(CryptoError):  # a scalar the table cannot represent is refused, not truncated
        group._comb_add(None, rows, window, 1 << (window * len(rows)))


# ---------------------------------------------------------------------------
# The public API against the reference: edge cases.
# ---------------------------------------------------------------------------


def test_scalar_multiplication_edge_cases_match_reference():
    # G itself has its own test below; -H behaves like H with the scalar negated.
    for point in EDGE_POINTS[1:6]:
        base = ref(point)
        fixed = FixedBase(point, window=4)
        for k in ALL_EDGE_SCALARS:
            expected = ref_mul(k, base)
            assert ref(point * k) == expected, (k, point)
            assert ref(k * point) == expected
            assert ref(multi_mul([(k, point)])) == expected
            assert ref(fixed * k) == expected
    last = EDGE_POINTS[6]
    for k in ALL_EDGE_SCALARS:
        assert last * k == EDGE_POINTS[5] * -k


def test_generator_edge_cases_match_reference_and_openssl():
    for k in ALL_EDGE_SCALARS:
        expected = ref_mul(k, REF_G)
        assert ref(G * k) == expected and ref(base_mul(k)) == expected
        assert ref(multi_mul([(k, G)])) == expected
        if k % N:
            assert G * k == openssl_point(k % N)
        else:
            assert (G * k).is_infinity
    # every signed digit of the generator table, in the lowest and in a middle window
    for d in list(range(1, 260)) + [d << 120 for d in range(1, 260, 7)]:
        assert G * d == openssl_point(d)


def test_point_addition_matches_reference():
    r = rng(30)
    points = EDGE_POINTS + [rand_point(r) for _ in range(6)]
    for a in points:
        for b in points:
            assert ref(a + b) == ref_add(ref(a), ref(b))
            assert ref(a - b) == ref_add(ref(a), ref_neg(ref(b)))
        assert (a + a) == a * 2 and (a - a).is_infinity


def test_multi_mul_edge_cases_match_reference():
    r = rng(31)
    a, b = rand_point(r), rand_point(r)
    k, m = rand_scalar(r), rand_scalar(r)
    cases: list[list[tuple[int, Point]]] = [
        [],
        [(0, G)],
        [(k, INFINITY)],
        [(k, a), (k, a)],  # the same point twice
        [(k, a), (m, a)],
        [(k, a), (N - k, a)],  # scalars that sum to zero modulo N
        [(k, a), (-k, a)],
        [(k, a), (k, -a)],  # P and -P
        [(1, a), (1, a)],
        [(1, a), (1, -a)],
        [(1, a), (1, a), (1, a), (N - 3, a)],
        [(2, a), (1, a * 2)],  # different points with a known relation
        [(2, a), (N - 1, a * 2)],
        [(k, a), (m, b), (k, a), (m, b)],
        [(k, G), (m, G), (N - k, G)],  # the generator several times
        [(k, G), (N - k, G)],
        [(k, G), (k, -G)],
        [(1, G), (1, G * 2), (N - 3, G)],
        [(k, a), (0, b), (m, INFINITY), (k, G)],
        [(LAMBDA, a), (N - 1, pt((BETA * a.x % P, a.y)))],  # lambda * a - phi(a) = infinity
        [(LAMBDA, G), (LAMBDA, a), (N - LAMBDA, b)],
        [(2**128, a), (2**128 - 1, b), (2**127, G)],
        [(k, a)] * 9,  # more terms than the batched path needs, all merged
        [(k, a), (k, -a)] * 6,
        [(1, a * i) for i in range(1, 13)],  # twelve related points
        [(i, a * i) for i in range(1, 13)],
    ]
    for pairs in cases:
        expected = ref_sum([ref_mul(s, ref(p)) for s, p in pairs])
        assert ref(multi_mul(pairs)) == expected
        assert ref(multi_mul(iter(pairs))) == expected  # any iterable
        assert ref(multi_mul(reversed(pairs))) == expected


def test_straus_with_repeated_and_opposite_points():
    """Below ``multi_mul`` nothing is merged: equal inputs meet inside the additions."""
    r = rng(32)
    a, b = ref(rand_point(r)), ref(rand_point(r))
    assert a is not None and b is not None
    neg_a, two_a = ref_neg(a), ref_add(a, a)
    assert neg_a is not None and two_a is not None
    k, m = rand_scalar(r), rand_scalar(r)
    cases: list[list[tuple[int, tuple[int, int]]]] = [
        [(k, a), (k, a)],
        [(k, a), (N - k, a)],
        [(k, a), (k, neg_a)],
        [(1, a), (1, a)],
        [(1, a), (1, neg_a)],
        [(1, a), (1, a), (1, a)],
        [(2, a), (1, two_a)],
        [(2, a), (N - 1, two_a)],
        [(k, a), (m, b), (N - k, a), (N - m, b)],
        [(LAMBDA, a), (N - 1, (BETA * a[0] % P, a[1]))],
        [(k, a)] * 8,  # eight and more terms take the batched path
        [(k, a)] * 16,
        [(1, a)] * 16,
        [(k, a), (k, neg_a)] * 8,
        [(k, a), (N - k, a)] * 5,
        [(k, a), (m, b)] * 4 + [(N - k, a), (N - m, b)] * 4,
        [(k, a)] * 15 + [(N - 15 * k % N, a)],
        [(1, a), (2, a), (3, a), (4, a), (5, a), (6, a), (7, a), (N - 28, a)],
    ]
    products: dict[tuple[int, tuple[int, int]], Ref] = {}
    for terms in cases:
        for term in terms:
            if term not in products:
                products[term] = ref_mul(*term)
        expected = ref_sum([products[term] for term in terms])
        assert group._to_affine(group._straus(terms)) == expected
        assert group._to_affine(group._pippenger(terms)) == expected
    assert group._straus([]) is None and group._pippenger([]) is None


def test_multi_mul_merges_and_is_order_independent():
    r = rng(33)
    a, b = rand_point(r), rand_point(r)
    k, m, n = rand_scalar(r), rand_scalar(r), rand_scalar(r)
    assert multi_mul([(k, a), (m, a)]) == a * ((k + m) % N)
    assert multi_mul([(k, a), (m, b), (n, G)]) == multi_mul([(n, G), (m, b), (k, a)])
    assert multi_mul([(k, a), (m, b), (n, G)]) == a * k + b * m + G * n


# ---------------------------------------------------------------------------
# The public API against the reference and OpenSSL: random inputs.
# ---------------------------------------------------------------------------


def _check_random_against_reference(seed: int, count: int) -> None:
    r = rng(seed)
    for _ in range(count):
        k, point = rand_scalar(r), rand_point(r)
        assert ref(point * k) == ref_mul(k, ref(point))
        m, other = rand_scalar(r), rand_point(r)
        expected = ref_add(ref_mul(k, ref(point)), ref_mul(m, ref(other)))
        assert ref(multi_mul([(k, point), (m, other)])) == expected
        assert ref(multi_mul([(k, G), (m, other)])) == ref_add(ref_mul(k, REF_G), ref_mul(m, ref(other)))


def test_random_multiplications_match_reference():
    _check_random_against_reference(40, 30)


@pytest.mark.slow
def test_many_random_multiplications_match_reference():
    _check_random_against_reference(41, 600)


def _check_base_against_openssl(seed: int, count: int) -> None:
    r = rng(seed)
    for _ in range(count):
        k = rand_scalar(r)
        assert G * k == openssl_point(k)


def test_base_multiplication_matches_openssl():
    _check_base_against_openssl(42, 800)


@pytest.mark.slow
def test_base_multiplication_matches_openssl_on_thousands():
    _check_base_against_openssl(142, 5000)


def _known_point(r: random.Random) -> tuple[int, Point]:
    """A point with a known discrete logarithm (see the module docstring)."""
    a = rand_scalar(r)
    return a, G * a


def _check_variable_base_against_openssl(seed: int, count: int) -> None:
    r = rng(seed)
    repeated = _known_point(r)  # also multiplied again and again, from the cache
    for i in range(count):
        a, q = repeated if i % 5 == 4 else _known_point(r)
        k = rand_scalar(r)
        product = a * k % N
        if product:
            assert q * k == openssl_point(product)


def test_variable_base_matches_openssl():
    _check_variable_base_against_openssl(43, 400)


@pytest.mark.slow
def test_variable_base_matches_openssl_on_thousands():
    _check_variable_base_against_openssl(143, 3000)


def test_variable_base_matches_openssl_ecdh_for_hashed_points():
    r = rng(44)
    for _ in range(150):
        q, k = rand_point(r), rand_scalar(r)
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), q.to_bytes())
        shared = ec.derive_private_key(k, ec.SECP256K1()).exchange(ec.ECDH(), peer)
        assert (q * k).x.to_bytes(32, "big") == shared


def _check_double_scalar_against_openssl(seed: int, count: int) -> None:
    r = rng(seed)
    for _ in range(count):
        (a, q), (b, s) = _known_point(r), _known_point(r)
        k, m, n = rand_scalar(r), rand_scalar(r), rand_scalar(r)
        total = (k + m * a) % N
        if total:
            assert multi_mul([(k, G), (m, q)]) == openssl_point(total)
        total = (m * a + n * b) % N
        if total:
            assert multi_mul([(m, q), (n, s)]) == openssl_point(total)


def test_double_scalar_matches_openssl():
    _check_double_scalar_against_openssl(45, 250)


@pytest.mark.slow
def test_double_scalar_matches_openssl_on_thousands():
    _check_double_scalar_against_openssl(145, 1500)


def _check_multi_against_openssl(r: random.Random, size: int) -> None:
    known = [_known_point(r) for _ in range(size)]
    scalars = [rand_scalar(r) for _ in range(size)]
    pairs = [(k, q) for k, (_, q) in zip(scalars, known)]
    total = sum(k * a for k, (a, _) in zip(scalars, known))
    if r.randrange(2):
        k = rand_scalar(r)
        pairs.insert(r.randrange(size + 1), (k, G))
        total += k
    if size and r.randrange(2):  # a repeated point and a negated one
        k, m = rand_scalar(r), rand_scalar(r)
        a, q = known[r.randrange(size)]
        pairs += [(k, q), (m, -q)]
        total += (k - m) * a
    total %= N
    got = multi_mul(pairs)
    assert got == (openssl_point(total) if total else INFINITY)


def test_multi_mul_of_every_small_size_matches_openssl():
    r = rng(46)
    for size in range(0, 41):
        _check_multi_against_openssl(r, size)
    for size in (63, 64, 65, 100, group._PIPPENGER_MIN - 1, group._PIPPENGER_MIN, group._PIPPENGER_MIN + 1):
        _check_multi_against_openssl(r, size)


@pytest.mark.slow
def test_multi_mul_of_many_sizes_matches_openssl():
    r = rng(47)
    for _ in range(6):
        for size in list(range(0, 70)) + [127, 128, 129, 255, 256, 257]:
            _check_multi_against_openssl(r, size)
    for size in (group._PIPPENGER_MIN + 2, 2 * group._PIPPENGER_MIN, 1024, 1500, 3000):
        _check_multi_against_openssl(r, size)


def test_straus_and_pippenger_agree_with_reference_on_random_terms():
    r = rng(48)
    for size in (1, 2, 3, 4, 5, 7, 8, 9, 13):
        terms = [(rand_scalar(r), (q.x, q.y)) for q in (rand_point(r) for _ in range(size))]
        expected = ref_sum([ref_mul(k, p) for k, p in terms])
        assert group._to_affine(group._straus(terms)) == expected
        assert group._to_affine(group._pippenger(terms)) == expected


@pytest.mark.parametrize("window", list(group._PIPPENGER_WINDOWS))
def test_pippenger_with_every_window_matches_openssl(window):
    r = rng(60 + window)
    known = [_known_point(r) for _ in range(24)]
    log_of = {(q.x, q.y): a for a, q in known}
    points = list(log_of)
    terms = [(rand_scalar(r), p) for p in points]
    terms += terms[:3] + [(N - k, p) for k, p in terms[3:6]]  # repeated and cancelling terms
    terms += [(k % N, r.choice(points)) for k in ALL_EDGE_SCALARS if k % N]
    total = sum(k * log_of[p] for k, p in terms) % N
    expected = ref(openssl_point(total))
    assert group._to_affine(group._pippenger(terms, window)) == expected
    assert group._to_affine(group._straus(terms)) == expected
    # Halves made of ones only: every digit carries.  When the length of the
    # longest half is a multiple of the window the carry needs one position
    # more than the bits do.
    for bits in (24, 60, 120, 126):
        ones = (1 << bits) - 1
        assert group._glv_split(ones) == (ones, 0)
        terms = [(ones, points[0]), (ones, points[1]), (ones * LAMBDA % N, points[2]), (N - ones, points[3]), (5, points[4])]
        total = sum(k * log_of[p] for k, p in terms) % N
        assert group._to_affine(group._pippenger(terms, window)) == ref(openssl_point(total))
        assert group._to_affine(group._straus(terms)) == ref(openssl_point(total))


def test_pippenger_window_choice_grows_with_the_size():
    choices = [group._pippenger_window(count) for count in (1, 10, 100, 1000, 10_000, 100_000, 10**7)]
    assert choices == sorted(choices) and choices[0] >= 2 and choices[-1] == group._PIPPENGER_WINDOWS[-1]
    assert all(choice in group._PIPPENGER_WINDOWS for choice in choices)


# ---------------------------------------------------------------------------
# FixedBase.
# ---------------------------------------------------------------------------


def test_fixed_base_matches_openssl_and_reference():
    r = rng(50)
    for window in group._FIXED_WINDOWS:
        a, q = _known_point(r)
        fixed = FixedBase(q, window=window)
        assert fixed.point == q and fixed.window == window
        for _ in range(12):
            k = rand_scalar(r)
            total = a * k % N
            assert fixed * k == k * fixed == (openssl_point(total) if total else INFINITY)
        for k in (0, N, 1, N - 1, -1, 2**256 - 1, 2**300):
            assert ref(fixed * k) == ref_mul(k, ref(q))
    assert FixedBase(G).window == FixedBase(G, 6).window
    assert FixedBase(G) * 12345 == G * 12345


def test_fixed_base_in_multi_mul():
    r = rng(51)
    a, b = rand_point(r), rand_point(r)
    fa, fb, fg = FixedBase(a, window=3), FixedBase(b, window=7), FixedBase(G, window=5)
    for _ in range(8):
        k, m, n = rand_scalar(r), rand_scalar(r), rand_scalar(r)
        expected = ref_sum([ref_mul(k, ref(a)), ref_mul(m, ref(b)), ref_mul(n, REF_G)])
        assert ref(multi_mul([(k, fa), (m, fb), (n, G)])) == expected
        assert ref(multi_mul([(k, fa), (m, b), (n, fg)])) == expected
        assert ref(multi_mul([(k, a), (m, fb), (n, fg)])) == expected
    k = rand_scalar(r)
    # a table next to the plain point, and tables that cancel each other
    assert multi_mul([(k, fa), (k, a)]) == a * (2 * k)
    assert multi_mul([(k, fa), (N - k, a)]).is_infinity
    assert multi_mul([(k, fa), (N - k, fa)]).is_infinity
    assert multi_mul([(k, fa), (k, FixedBase(-a, window=4))]).is_infinity
    assert multi_mul([(1, fa), (1, fa)]) == a * 2  # the second addition must double
    assert multi_mul([(0, fa)]).is_infinity and multi_mul([(N, fa), (k, G)]) == G * k
    # scalars outside [0, N) are reduced before the table is used
    assert multi_mul([(-k, fa), (k, a)]).is_infinity
    assert multi_mul([(k - 3 * N, fa)]) == a * k == multi_mul([(k + 2**300 * N, fa)])
    assert multi_mul([(k, fg), (N - k, G)]).is_infinity


def test_fixed_base_of_infinity_and_bad_arguments():
    nothing = FixedBase(INFINITY)
    assert (nothing * 5).is_infinity and nothing.point.is_infinity
    assert multi_mul([(7, nothing), (3, G)]) == G * 3
    for bad in (None, 5, (1, 2), "G", FixedBase(G, window=2)):
        with pytest.raises(CryptoError):
            FixedBase(bad)  # type: ignore[arg-type]
    for bad_window in (0, 1, 11, -4, 4.0, "4", True, None):
        with pytest.raises(CryptoError):
            FixedBase(G, window=bad_window)  # type: ignore[arg-type]
    fixed = FixedBase(G, window=2)
    with pytest.raises(AttributeError):
        fixed._window = 3  # type: ignore[misc]
    with pytest.raises(AttributeError):
        fixed.point = INFINITY  # type: ignore[misc]
    for bad_scalar in (1.5, True, "3", None):
        with pytest.raises(TypeError):
            fixed * bad_scalar  # type: ignore[operator]
    assert "FixedBase(" in repr(fixed) and "window=2" in repr(fixed)
    assert not isinstance(fixed, Point)


# ---------------------------------------------------------------------------
# sum_points.
# ---------------------------------------------------------------------------


def test_sum_points_matches_reference_and_openssl():
    r = rng(52)
    a, b = rand_point(r), rand_point(r)
    cases: list[list[Point]] = [
        [],
        [a],
        [INFINITY],
        [a, a],
        [a, -a],
        [a, INFINITY, b, INFINITY],
        [a] * 9,
        [a, -a] * 5 + [b],
        [G, G, -G, a, a * 2, -(a * 3)],
        [rand_point(r) for _ in range(33)],
    ]
    for points in cases:
        expected = ref_sum([ref(p) for p in points])
        assert ref(sum_points(points)) == expected
        assert ref(sum_points(iter(points))) == expected
        assert ref(sum_points(tuple(reversed(points)))) == expected
    for size in (1, 2, 3, 64, 257, 1000):
        known = [_known_point(r) for _ in range(size)]
        known += known[: size // 3] + [(N - k, -q) for k, q in known[: size // 5]]  # repeats, negatives
        total = sum(k for k, _ in known) % N
        assert sum_points(q for _, q in known) == openssl_point(total)
    for bad in ([G, None], [(G.x, G.y)], [G, FixedBase(G)], [1]):
        with pytest.raises(CryptoError):
            sum_points(bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# What must not have changed.
# ---------------------------------------------------------------------------


def test_public_names_and_signatures_are_unchanged():
    import inspect

    expected = {
        "base_mul": "(scalar: 'int') -> 'Point'",
        "scalar_to_bytes": "(scalar: 'int') -> 'bytes'",
        "scalar_from_bytes": "(data: 'bytes', allow_zero: 'bool' = False) -> 'int'",
        "scalar_to_hex": "(scalar: 'int') -> 'str'",
        "scalar_from_hex": "(text: 'str', allow_zero: 'bool' = False) -> 'int'",
        "random_scalar": "() -> 'int'",
        "scalar_inv": "(scalar: 'int') -> 'int'",
        "hash_to_scalar": "(tag: 'str', *parts: 'bytes') -> 'int'",
        "hash_to_point": "(tag: 'str', *parts: 'bytes') -> 'Point'",
    }
    for name, signature in expected.items():
        assert str(inspect.signature(getattr(group, name))) == signature, name
    # multi_mul takes the same single argument; its pairs may now also hold a FixedBase
    assert list(inspect.signature(multi_mul).parameters) == ["pairs"]
    assert (group.P, group.N, group.POINT_BYTES, group.SCALAR_BYTES) == (REF_P, REF_N, 33, 32)
    assert isinstance(group.G, Point) and isinstance(group.INFINITY, Point)
    for name in ("infinity", "from_bytes", "from_hex", "is_infinity", "x", "y", "to_bytes", "to_hex"):
        assert hasattr(Point, name)
    assert str(inspect.signature(Point.__init__)) == "(self, x: 'int | None', y: 'int | None') -> 'None'"
    assert str(inspect.signature(Point.from_bytes)) == "(data: 'bytes') -> \"'Point'\""
    assert str(inspect.signature(Point.from_hex)) == "(text: 'str') -> \"'Point'\""


def test_multi_mul_errors_are_unchanged():
    for bad in ([(1.5, G)], [(True, G)], [("1", G)], [(1, "G")], [(1, None)], [(1, (G.x, G.y))], [(0, 5)]):
        with pytest.raises(CryptoError):
            multi_mul(bad)  # type: ignore[arg-type]
    with pytest.raises(CryptoError):  # a bad pair after good ones, and next to a table
        multi_mul([(1, G), (2, FixedBase(G)), (3, object())])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        multi_mul([(1,)])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        multi_mul([(1, G, G)])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        multi_mul(5)  # type: ignore[arg-type]
    assert type(multi_mul([])) is Point and multi_mul([]).is_infinity
    assert type(multi_mul([(1, G)])) is Point


def test_results_are_canonical_points():
    r = rng(53)
    a = rand_point(r)
    results = [a * rand_scalar(r), G * rand_scalar(r), multi_mul([(3, a), (5, G)]), sum_points([a, G]), a + G]
    results.append(FixedBase(a) * rand_scalar(r))
    for point in results:
        assert type(point) is Point
        assert 0 <= point.x < P and 0 <= point.y < P
        assert Point(point.x, point.y) == point  # on the curve
        assert Point.from_bytes(point.to_bytes()) == point
    assert (a * 0).is_infinity and (a * N).is_infinity and (INFINITY * 5).is_infinity
    assert hash(a * 7) == hash(pt(ref_mul(7, ref(a))))


# ---------------------------------------------------------------------------
# Caches.
# ---------------------------------------------------------------------------


def _cache_integers() -> set[int]:
    """Every integer held by the module's caches."""
    found: set[int] = set()
    for key, tables in group._table_cache.items():
        found.update(key)
        for table in tables:
            for x, y in table:
                found.update((x, y))
    for row in group._g_rows or []:
        for entry in row:
            assert entry is not None
            found.update(entry)
    return found


def test_caches_hold_points_only_and_never_the_scalars():
    r = rng(54)
    a, b = rand_point(r), rand_point(r)
    secrets_used = [rand_scalar(r) for _ in range(6)]
    k, m, n, s, t, u = secrets_used
    a * k, G * m, multi_mul([(n, a), (s, b), (t, G)]), b * u
    assert set(group._table_cache) == {(a.x, a.y), (b.x, b.y)}
    held = _cache_integers()
    forbidden = set(secrets_used)
    for secret in secrets_used:
        forbidden.update(abs(half) for half in group._glv_split(secret))
        forbidden.update((N - secret, secret % 2**128, secret >> 128))
    assert not held & forbidden
    # everything that is held is a coordinate pair of a curve point
    for tables in group._table_cache.values():
        assert all(ref_on_curve(entry) for table in tables for entry in table)
    assert all(ref_on_curve(entry) for row in group._g_rows or [] for entry in row)


def test_table_cache_is_bounded_and_least_recently_used(monkeypatch):
    monkeypatch.setattr(group, "_TABLE_CACHE_SIZE", 5)
    r = rng(55)
    points = [rand_point(r) for _ in range(9)]
    for point in points[:5]:
        point * 3
    assert list(group._table_cache) == [(p.x, p.y) for p in points[:5]]
    points[0] * 5  # touching the oldest makes it the newest
    assert list(group._table_cache)[-1] == (points[0].x, points[0].y)
    for point in points[5:]:
        point * 3
        assert len(group._table_cache) == 5
    assert list(group._table_cache) == [(p.x, p.y) for p in [points[0], *points[5:]]]
    multi_mul([(3, points[1]), (4, points[2]), (5, points[1])])
    assert len(group._table_cache) == 5 and list(group._table_cache)[-2:] == [(p.x, p.y) for p in points[1:3]]
    # sums with many terms neither read nor fill the cache
    before = list(group._table_cache)
    multi_mul([(k + 2, rand_point(r)) for k in range(group._CACHE_MAX_TERMS + 1)])
    assert list(group._table_cache) == before
    # G and FixedBase have their own tables and never enter it
    clear_caches()
    G * 5, FixedBase(points[3]) * 7, multi_mul([(3, G), (4, FixedBase(points[4]))])
    assert not group._table_cache
    assert group._g_rows is not None
    clear_caches()
    assert group._g_rows is None and not group._table_cache


def test_results_do_not_depend_on_the_cache():
    r = rng(56)
    points = [rand_point(r) for _ in range(4)]
    scalars = [rand_scalar(r) for _ in range(4)]

    def compute() -> list[Point]:
        out = [p * k for p, k in zip(points, scalars)]
        out.append(multi_mul(list(zip(scalars, points))))
        out.append(multi_mul([(scalars[0], G), (scalars[1], points[0])]))
        out.append(G * scalars[2])
        return out

    cold = compute()
    warm = compute()
    clear_caches()
    assert cold == warm == compute()
    assert [ref(p) for p in cold[:4]] == [ref_mul(k, ref(p)) for p, k in zip(points, scalars)]


def test_concurrent_use_gives_the_same_results(monkeypatch):
    monkeypatch.setattr(group, "_TABLE_CACHE_SIZE", 3)  # constant eviction
    r = rng(57)
    points = [rand_point(r) for _ in range(6)]
    scalars = [rand_scalar(r) for _ in range(24)]
    expected = [points[i % 6] * k + G * k for i, k in enumerate(scalars)]
    clear_caches()
    failures: list[BaseException] = []

    def worker(offset: int) -> None:
        try:
            for _ in range(2):
                for i in range(len(scalars)):
                    j = (i + offset) % len(scalars)
                    assert multi_mul([(scalars[j], points[j % 6]), (scalars[j], G)]) == expected[j]
        except BaseException as exc:  # noqa: BLE001 - reported below
            failures.append(exc)

    threads = [threading.Thread(target=worker, args=(7 * n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not failures
    assert len(group._table_cache) <= 3
