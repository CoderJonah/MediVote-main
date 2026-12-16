"""The pure-Python group is cross-checked against OpenSSL (via `cryptography`)."""
import secrets

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from medivote.crypto.group import (
    G,
    INFINITY,
    N,
    P,
    Point,
    base_mul,
    hash_to_point,
    hash_to_scalar,
    multi_mul,
    random_scalar,
    scalar_from_bytes,
    scalar_from_hex,
    scalar_inv,
    scalar_to_bytes,
    scalar_to_hex,
)
from medivote.errors import CryptoError, InvalidPoint

EDGE_SCALARS = [1, 2, 3, 15, 16, 17, 2**128, N - 2, N - 1, (N - 1) // 2, (N + 1) // 2]


def _openssl_pub(k: int) -> bytes:
    key = ec.derive_private_key(k, ec.SECP256K1())
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )


def _scalars(count: int) -> list[int]:
    return EDGE_SCALARS + [random_scalar() for _ in range(count)]


def test_generator_and_known_vectors():
    assert G.to_hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert (G * 2).to_hex() == "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    assert (G * 3).to_hex() == "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    assert (G * (N - 1)) == -G


def test_base_mul_matches_openssl():
    for k in _scalars(25):
        assert base_mul(k).to_bytes() == _openssl_pub(k)


def test_variable_base_mul_matches_openssl_ecdh():
    for _ in range(12):
        a, b = random_scalar(), random_scalar()
        q = G * a
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), q.to_bytes())
        shared = ec.derive_private_key(b, ec.SECP256K1()).exchange(ec.ECDH(), peer)
        assert (q * b).x.to_bytes(32, "big") == shared
        assert q * b == G * (a * b % N)


def test_group_laws():
    a, b, c = (G * random_scalar() for _ in range(3))
    assert a + b == b + a
    assert (a + b) + c == a + (b + c)
    assert a + INFINITY == a and INFINITY + a == a
    assert a - a == INFINITY
    assert a + a == a * 2
    assert -(-a) == a
    assert (-a) + a == INFINITY
    assert INFINITY * 5 == INFINITY and a * 0 == INFINITY and a * N == INFINITY
    assert INFINITY + INFINITY == INFINITY and -INFINITY == INFINITY
    k1, k2 = random_scalar(), random_scalar()
    assert a * k1 + a * k2 == a * ((k1 + k2) % N)
    assert (a * k1) * k2 == a * (k1 * k2 % N)
    assert a * (-1) == -a
    assert 7 * a == a * 7


def test_multi_mul_matches_naive():
    for size in range(0, 6):
        pairs = [(random_scalar(), G * random_scalar()) for _ in range(size)]
        pairs += [(0, G), (random_scalar(), INFINITY), (random_scalar(), G)]
        expected = INFINITY
        for k, pt in pairs:
            expected = expected + pt * k
        assert multi_mul(pairs) == expected
    q = G * random_scalar()
    assert multi_mul([(5, q), (N - 5, q)]) == INFINITY


def test_encoding_roundtrip_and_rejections():
    for k in _scalars(10):
        pt = G * k
        assert Point.from_bytes(pt.to_bytes()) == pt
        assert Point.from_hex(pt.to_hex()) == pt
    with pytest.raises(CryptoError):
        INFINITY.to_bytes()
    good = G.to_bytes()
    bad_inputs = [
        b"", good[:-1], good + b"\x00", b"\x00" * 33, b"\x04" + good[1:],
        b"\x02" + P.to_bytes(32, "big"), b"\x02" + (P + 1).to_bytes(32, "big"),
        b"\x02" + (5).to_bytes(32, "big"),  # x=5 is not on the curve
    ]
    for bad in bad_inputs:
        with pytest.raises(InvalidPoint):
            Point.from_bytes(bad)
    for bad_hex in [G.to_hex().upper(), G.to_hex()[:-2], "zz" * 33, 5]:
        with pytest.raises(InvalidPoint):
            Point.from_hex(bad_hex)  # type: ignore[arg-type]


def test_point_validation_and_immutability():
    with pytest.raises(InvalidPoint):
        Point(1, 1)
    with pytest.raises(InvalidPoint):
        Point(None, 1)
    with pytest.raises(AttributeError):
        G._x = 5  # type: ignore[misc]
    assert len({G, G * 1, Point.from_bytes(G.to_bytes())}) == 1
    with pytest.raises(CryptoError):
        _ = INFINITY.x
    with pytest.raises(TypeError):
        G * 1.5  # type: ignore[operator]
    with pytest.raises(TypeError):
        G * True


def test_scalar_helpers():
    for k in [0, 1, N - 1]:
        assert scalar_from_bytes(scalar_to_bytes(k), allow_zero=True) == k
        assert scalar_from_hex(scalar_to_hex(k), allow_zero=True) == k
    for bad in [-1, N, N + 1, True, "1"]:
        with pytest.raises(CryptoError):
            scalar_to_bytes(bad)  # type: ignore[arg-type]
    with pytest.raises(CryptoError):
        scalar_from_bytes(bytes(32))
    with pytest.raises(CryptoError):
        scalar_from_bytes(N.to_bytes(32, "big"))
    with pytest.raises(CryptoError):
        scalar_from_bytes(b"\x01" * 31)
    with pytest.raises(CryptoError):
        scalar_from_hex("AA" * 32)
    k = random_scalar()
    assert k * scalar_inv(k) % N == 1
    with pytest.raises(CryptoError):
        scalar_inv(N)
    assert all(1 <= random_scalar() < N for _ in range(200))


def test_hash_to_scalar_and_point():
    assert hash_to_scalar("t", b"a") == hash_to_scalar("t", b"a")
    assert hash_to_scalar("t", b"a") != hash_to_scalar("u", b"a")
    assert hash_to_scalar("t", b"ab") != hash_to_scalar("t", b"a", b"b")
    assert 0 <= hash_to_scalar("t", secrets.token_bytes(8)) < N
    h1, h2 = hash_to_point("t", b"a"), hash_to_point("t", b"a")
    assert h1 == h2 and not h1.is_infinity
    assert hash_to_point("t", b"b") != h1 and hash_to_point("u", b"a") != h1
    assert Point.from_bytes(h1.to_bytes()) == h1
    assert h1 * N == INFINITY
