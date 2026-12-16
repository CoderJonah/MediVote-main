"""Exponential ElGamal: correctness, homomorphism, encoding and rejections."""
import pytest

from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto.elgamal import (
    Ciphertext,
    decrypt,
    decrypt_point,
    encrypt,
    rerandomize,
    sum_ciphertexts,
)
from medivote.crypto.group import G, INFINITY, N, Point, random_scalar
from medivote.errors import CryptoError, InvalidPoint

SECRET = random_scalar()
KEY = G * SECRET


def test_encrypt_matches_the_definition_and_decrypts():
    for message in [0, 1, 2, 7, 1000, 65_537]:
        ct, r = encrypt(KEY, message)
        assert 1 <= r < N
        assert ct.a == G * r
        assert ct.b == G * message + KEY * r
        assert decrypt_point(SECRET, ct) == G * message
        assert decrypt(SECRET, ct, 70_000) == message


def test_zero_decrypts_to_infinity_and_to_zero():
    ct, _ = encrypt(KEY, 0)
    assert decrypt_point(SECRET, ct) == INFINITY
    assert decrypt(SECRET, ct, 0) == 0
    assert not ct.a.is_infinity and not ct.b.is_infinity


def test_explicit_randomness_is_used_and_reduced():
    r = random_scalar()
    ct, used = encrypt(KEY, 5, r)
    assert used == r and ct == Ciphertext(G * r, G * 5 + KEY * r)
    assert encrypt(KEY, 5, r) == (ct, r)
    assert encrypt(KEY, 5, r + N) == (ct, r)
    assert encrypt(KEY, 5, r - N) == (ct, r)
    assert encrypt(KEY, 5, 1)[0] == Ciphertext(G, G * 5 + KEY)


def test_fresh_randomness_differs_every_time():
    first, r1 = encrypt(KEY, 1)
    second, r2 = encrypt(KEY, 1)
    assert r1 != r2 and first != second
    assert first.a != second.a and first.b != second.b


def test_message_is_reduced_modulo_the_order():
    r = random_scalar()
    assert encrypt(KEY, -1, r) == encrypt(KEY, N - 1, r)
    assert encrypt(KEY, N + 5, r) == encrypt(KEY, 5, r)
    assert encrypt(KEY, 5 - 3 * N, r) == encrypt(KEY, 5, r)
    assert encrypt(KEY, 2**300 + 1, r) == encrypt(KEY, (2**300 + 1) % N, r)
    assert decrypt(SECRET, encrypt(KEY, N + 5)[0], 10) == 5
    ct, _ = encrypt(KEY, -3)
    assert decrypt_point(SECRET, ct) == -(G * 3)
    with pytest.raises(CryptoError):
        decrypt(SECRET, ct, 1000)  # a negative message is not in [0, max]


def test_sums_and_differences():
    c5, r5 = encrypt(KEY, 5)
    c9, r9 = encrypt(KEY, 9)
    assert decrypt(SECRET, c5 + c9, 100) == 14
    assert decrypt(SECRET, c9 - c5, 100) == 4
    assert decrypt(SECRET, c5 + c5 + c9, 100) == 19
    # The randomness adds up the same way, which is what proofs about sums rely on.
    assert c5 + c9 == encrypt(KEY, 14, r5 + r9)[0]
    assert c9 - c5 == encrypt(KEY, 4, r9 - r5)[0]
    assert c5 - c9 == encrypt(KEY, -4, r5 - r9)[0]
    assert c5 + c9 == c9 + c5
    assert (c5 + c9) - c9 == c5
    with pytest.raises(CryptoError):
        decrypt(SECRET, c5 - c9, 100)  # 5 - 9 is negative


def test_negative_messages_cancel_in_sums():
    minus3, _ = encrypt(KEY, -3)
    plus5, _ = encrypt(KEY, 5)
    assert decrypt(SECRET, minus3 + plus5, 10) == 2
    below_zero = plus5 + minus3 + minus3
    assert decrypt_point(SECRET, below_zero) == -G
    with pytest.raises(CryptoError):
        decrypt(SECRET, below_zero, 10)
    assert decrypt(SECRET, -minus3, 10) == 3


def test_negation():
    ct, r = encrypt(KEY, 6)
    assert -ct == Ciphertext(-ct.a, -ct.b)
    assert -ct == encrypt(KEY, -6, -r)[0]
    assert -(-ct) == ct
    assert decrypt_point(SECRET, -ct) == -(G * 6)
    assert decrypt_point(SECRET, ct + (-ct)) == INFINITY
    total, _ = encrypt(KEY, 10)
    assert decrypt(SECRET, total + (-ct), 10) == 4


def test_scaling():
    ct, r = encrypt(KEY, 7)
    assert decrypt(SECRET, ct.scale(3), 100) == 21
    assert ct.scale(3) == ct + ct + ct
    assert ct.scale(3) == encrypt(KEY, 21, 3 * r)[0]
    assert ct.scale(1) == ct
    assert ct.scale(-1) == -ct
    assert ct.scale(N + 2) == ct + ct
    assert decrypt_point(SECRET, ct.scale(-2)) == -(G * 14)
    assert ct.scale(0) == Ciphertext(INFINITY, INFINITY)
    assert decrypt(SECRET, ct.scale(0), 5) == 0
    for bad in [True, 1.0, "2", None]:
        with pytest.raises(CryptoError):
            ct.scale(bad)  # type: ignore[arg-type]


def test_linear_combination_of_bits():
    # The shape the ballot proofs use: x + y - z.
    for x, y, z in [(0, 0, 0), (1, 0, 0), (1, 1, 1), (0, 1, 0), (1, 1, 0), (0, 0, 1)]:
        (cx, rx), (cy, ry), (cz, rz) = encrypt(KEY, x), encrypt(KEY, y), encrypt(KEY, z)
        combined = cx + cy - cz
        assert combined == encrypt(KEY, x + y - z, rx + ry - rz)[0]
        assert decrypt_point(SECRET, combined) == G * (x + y - z)


def test_sum_ciphertexts():
    messages = [0, 1, 1, 0, 1, 5, 40]
    pairs = [encrypt(KEY, m) for m in messages]
    cts = [ct for ct, _ in pairs]
    total = sum_ciphertexts(cts)
    assert decrypt(SECRET, total, 100) == sum(messages)
    assert total == encrypt(KEY, sum(messages), sum(r for _, r in pairs))[0]
    expected = cts[0]
    for ct in cts[1:]:
        expected = expected + ct
    assert total == expected
    assert sum_ciphertexts(iter(cts)) == total  # any iterable, consumed once
    assert sum_ciphertexts(ct for ct in cts) == total
    assert sum_ciphertexts(tuple(cts)) == total
    assert sum_ciphertexts([cts[0]]) == cts[0]


def test_sum_ciphertexts_rejects_empty_and_foreign_items():
    for empty in [[], (), iter([])]:
        with pytest.raises(CryptoError):
            sum_ciphertexts(empty)
    ct, _ = encrypt(KEY, 1)
    for bad in [[ct, None], [G], [ct, (ct.a, ct.b)], [ct.to_obj()]]:
        with pytest.raises(CryptoError):
            sum_ciphertexts(bad)  # type: ignore[arg-type]


def test_decryption_with_the_wrong_key_fails():
    other = random_scalar()
    for message in [0, 1, 250]:
        ct, _ = encrypt(KEY, message)
        assert decrypt_point(other, ct) != G * message
        with pytest.raises(CryptoError):
            decrypt(other, ct, 100_000)
    ct, _ = encrypt(G * other, 3)
    assert decrypt(other, ct, 10) == 3
    with pytest.raises(CryptoError):
        decrypt(SECRET, ct, 10)


def test_decrypt_respects_max_message():
    ct, _ = encrypt(KEY, 50)
    assert decrypt(SECRET, ct, 50) == 50
    with pytest.raises(CryptoError):
        decrypt(SECRET, ct, 49)
    for bad_max in [-1, True, None, 2**33]:
        with pytest.raises(CryptoError):
            decrypt(SECRET, ct, bad_max)  # type: ignore[arg-type]


def test_secret_is_reduced_and_must_not_be_zero():
    ct, _ = encrypt(KEY, 4)
    assert decrypt_point(SECRET + N, ct) == G * 4
    assert decrypt_point(SECRET - N, ct) == G * 4
    for bad in [0, N, -N, 2 * N, True, None, "1", 1.5]:
        with pytest.raises(CryptoError):
            decrypt_point(bad, ct)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            decrypt(bad, ct, 10)  # type: ignore[arg-type]
    for bad_ct in [None, (ct.a, ct.b), ct.to_obj(), ct.a]:
        with pytest.raises(CryptoError):
            decrypt_point(SECRET, bad_ct)  # type: ignore[arg-type]


def test_rerandomize_keeps_the_message_and_changes_the_ciphertext():
    ct, r = encrypt(KEY, 9)
    fresh, added = rerandomize(KEY, ct)
    assert 1 <= added < N
    assert fresh != ct and fresh.a != ct.a and fresh.b != ct.b
    assert decrypt(SECRET, fresh, 10) == 9
    assert fresh == encrypt(KEY, 9, r + added)[0]
    assert fresh - ct == encrypt(KEY, 0, added)[0]
    again, added_again = rerandomize(KEY, ct)
    assert again != fresh and added_again != added
    fixed, used = rerandomize(KEY, ct, 5)
    assert used == 5 and fixed == Ciphertext(ct.a + G * 5, ct.b + KEY * 5)
    assert rerandomize(KEY, ct, 5 + N) == (fixed, 5)


def test_rerandomize_works_on_ciphertexts_with_infinite_components():
    ct, _ = encrypt(KEY, 3)
    zero = ct - ct
    fresh, added = rerandomize(KEY, zero)
    assert fresh == encrypt(KEY, 0, added)[0]
    assert decrypt(SECRET, fresh, 1) == 0


def test_invalid_keys_messages_and_randomness_are_rejected():
    ct, _ = encrypt(KEY, 1)
    for bad_key in [INFINITY, None, KEY.to_bytes(), KEY.to_hex(), 5]:
        with pytest.raises(CryptoError):
            encrypt(bad_key, 1)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            rerandomize(bad_key, ct)  # type: ignore[arg-type]
    for bad_message in [True, False, None, "1", 1.0, b"\x01"]:
        with pytest.raises(CryptoError):
            encrypt(KEY, bad_message)  # type: ignore[arg-type]
    for bad_randomness in [0, N, -N, 3 * N, True, "5", 2.0, b"\x05"]:
        with pytest.raises(CryptoError):
            encrypt(KEY, 1, bad_randomness)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            rerandomize(KEY, ct, bad_randomness)  # type: ignore[arg-type]
    for bad_ct in [None, (ct.a, ct.b), ct.to_obj()]:
        with pytest.raises(CryptoError):
            rerandomize(KEY, bad_ct)  # type: ignore[arg-type]


def test_ciphertext_components_must_be_points():
    for a, b in [(1, 2), (G, None), (G.to_bytes(), G), (G, G.to_hex())]:
        with pytest.raises(CryptoError):
            Ciphertext(a, b)  # type: ignore[arg-type]


def test_ciphertext_is_immutable_hashable_and_typed_in_arithmetic():
    ct, r = encrypt(KEY, 2)
    with pytest.raises(AttributeError):
        ct.a = G  # type: ignore[misc]
    assert len({ct, Ciphertext(ct.a, ct.b), encrypt(KEY, 2, r)[0]}) == 1
    for other in [5, G, None, (ct.a, ct.b)]:
        with pytest.raises(TypeError):
            ct + other  # type: ignore[operator]
        with pytest.raises(TypeError):
            ct - other  # type: ignore[operator]
    with pytest.raises(TypeError):
        sum([ct, ct])  # the built-in starts from the integer 0


def test_infinite_components_compute_but_do_not_encode():
    ct, r = encrypt(KEY, 4)
    zero = ct - ct
    assert zero == Ciphertext(INFINITY, INFINITY)
    with pytest.raises(CryptoError):
        zero.to_obj()
    assert zero + ct == ct and ct + zero == ct and ct - zero == ct
    assert -zero == zero and zero.scale(7) == zero
    assert decrypt_point(SECRET, zero) == INFINITY
    assert decrypt(SECRET, zero, 3) == 0
    assert sum_ciphertexts([ct, zero, ct]) == ct + ct
    # Only one component at infinity: a "ciphertext" with no randomness at all.
    exposed = Ciphertext(INFINITY, G * 4)
    with pytest.raises(CryptoError):
        exposed.to_obj()
    assert decrypt(SECRET, exposed, 4) == 4
    assert decrypt(SECRET, exposed + ct, 8) == 8
    half = Ciphertext(ct.a, INFINITY)
    with pytest.raises(CryptoError):
        half.to_obj()
    assert (half + ct).b == ct.b


def test_encoding_round_trip():
    for message in [0, 1, -1, 12345]:
        ct, _ = encrypt(KEY, message)
        obj = ct.to_obj()
        assert set(obj) == {"a", "b"}
        assert obj == {"a": ct.a.to_hex(), "b": ct.b.to_hex()}
        assert all(isinstance(v, str) and len(v) == 66 and v == v.lower() for v in obj.values())
        assert Ciphertext.from_obj(obj) == ct
        assert Ciphertext.from_obj(canonical_loads(canonical_bytes(obj))) == ct
        assert Ciphertext.from_obj(obj).to_obj() == obj


def test_from_obj_is_strict():
    ct, _ = encrypt(KEY, 1)
    good = ct.to_obj()
    not_on_curve = "02" + (5).to_bytes(32, "big").hex()
    bad_objects = [
        None,
        [],
        [good["a"], good["b"]],
        (good["a"], good["b"]),
        "ab",
        5,
        ct,
        {},
        {"a": good["a"]},
        {"b": good["b"]},
        {**good, "c": good["a"]},
        {"a": good["a"], "B": good["b"]},
        {"a": good["a"], "b": good["b"], "": ""},
        {"a": good["a"].upper(), "b": good["b"]},
        {"a": good["a"], "b": good["b"].upper()},
        {"a": good["a"][:-2], "b": good["b"]},
        {"a": good["a"] + "00", "b": good["b"]},
        {"a": " " + good["a"][1:], "b": good["b"]},
        {"a": good["a"][:64] + "  ", "b": good["b"]},
        {"a": good["a"], "b": good["b"] + "\n"},
        {"a": "0x" + good["a"][2:], "b": good["b"]},
        {"a": good["a"], "b": "zz" * 33},
        {"a": good["a"], "b": "00" * 33},
        {"a": good["a"], "b": "04" + good["b"][2:]},
        {"a": not_on_curve, "b": good["b"]},
        {"a": good["a"], "b": not_on_curve},
        {"a": bytes.fromhex(good["a"]), "b": good["b"]},
        {"a": good["a"], "b": None},
        {"a": 1, "b": 2},
        {"a": True, "b": False},
        {"a": ct.a, "b": ct.b},
        {"a": [good["a"]], "b": good["b"]},
    ]
    for bad in bad_objects:
        with pytest.raises(CryptoError):
            Ciphertext.from_obj(bad)
    with pytest.raises(InvalidPoint):
        Ciphertext.from_obj({"a": good["a"], "b": not_on_curve})


def test_decoded_ciphertexts_never_hold_infinity():
    ct, _ = encrypt(KEY, 1)
    decoded = Ciphertext.from_obj(ct.to_obj())
    assert isinstance(decoded.a, Point) and isinstance(decoded.b, Point)
    assert not decoded.a.is_infinity and not decoded.b.is_infinity


def test_threshold_style_partial_decryption():
    # Trustees each remove their share of the mask; elgamal must not get in the way.
    x1, x2 = random_scalar(), random_scalar()
    joint = G * x1 + G * x2
    ct, _ = encrypt(joint, 17)
    assert ct.b - ct.a * x1 - ct.a * x2 == G * 17
    assert decrypt(x1 + x2, ct, 20) == 17
