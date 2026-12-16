"""Hedged encryption randomness: ``elgamal.encrypt(..., hedge=)`` and ``kem.seal(..., hedge=)``.

A voter's encryptions must not depend on the random number generator alone.
These tests break the generator (stuck on one byte, known to the attacker)
and check what is left.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from unittest import mock

import pytest

from medivote.crypto import elgamal, kem
from medivote.crypto.group import G, N, base_mul, hash_to_scalar, scalar_to_bytes
from medivote.errors import CryptoError

SECRET = 0x1234567
K = base_mul(SECRET)
HEDGE = bytes([7]) * 32
OTHER = bytes([8]) * 32


@contextmanager
def stuck(byte: int, *, allow_bare: bool = False) -> Iterator[list[int]]:
    """A generator stuck on ``byte``.  Unless allowed, a bare scalar draw is an error."""
    sizes: list[int] = []

    def token_bytes(count: int = 32) -> bytes:
        sizes.append(count)
        return bytes([byte]) * count

    def randbelow(limit: int) -> int:
        if not allow_bare:
            raise AssertionError("an unhedged random draw")
        return int.from_bytes(bytes([byte]) * 32, "big") % limit

    with (
        mock.patch.object(secrets, "token_bytes", token_bytes),
        mock.patch.object(secrets, "randbelow", randbelow),
    ):
        yield sizes


def test_hedged_randomness_is_the_documented_hash() -> None:
    with stuck(0x5A):
        r = elgamal.hedged_randomness(HEDGE, K, 1)
    expected = hash_to_scalar(
        "medivote/nonce/elgamal/randomness",
        scalar_to_bytes(hash_to_scalar("elgamal/hedge", HEDGE)),
        bytes([0x5A]) * 32,
        K.to_bytes(),
        scalar_to_bytes(1),
    )
    assert r == expected and 0 < r < N


@pytest.mark.parametrize("byte", [0x00, 0x01, 0x5A, 0xFF])
def test_a_stuck_generator_never_gives_two_messages_slots_or_keys_one_r(byte: int) -> None:
    seen: set[int] = set()
    for key in (K, base_mul(99)):
        for hedge in (HEDGE, OTHER, HEDGE + b"x"):
            for message in (0, 1, 2):
                with stuck(byte) as sizes:
                    ct, r = elgamal.encrypt(key, message, hedge=hedge)
                    again, r_again = elgamal.encrypt(key, message, hedge=hedge)
                assert sizes == [32, 32]  # one fresh 32-byte draw per encryption, nothing else
                assert (ct, r) == (again, r_again)  # stuck means stuck
                assert ct == elgamal.encrypt(key, message, r)[0]
                assert r not in seen
                seen.add(r)


def test_the_leak_the_hedge_removes() -> None:
    # Unhedged, a stuck generator gives both votes one r and b1 - b0 is G: the difference in the clear.
    with stuck(0x01, allow_bare=True):
        bare0, r0 = elgamal.encrypt(K, 0)
        bare1, r1 = elgamal.encrypt(K, 1)
    assert r0 == r1 and bare1.b - bare0.b == G
    with stuck(0x01):
        ct0, s0 = elgamal.encrypt(K, 0, hedge=HEDGE)
        ct1, s1 = elgamal.encrypt(K, 1, hedge=HEDGE)
    assert s0 != s1 and ct0.a != ct1.a and ct1.b - ct0.b != G
    assert r0 not in (s0, s1)  # and it is not the value an attacker who knows the generator expects


def test_a_healthy_generator_still_decides() -> None:
    first, r1 = elgamal.encrypt(K, 1, hedge=HEDGE)
    second, r2 = elgamal.encrypt(K, 1, hedge=HEDGE)
    assert r1 != r2 and first != second
    assert elgamal.decrypt(SECRET, first, 3) == 1 == elgamal.decrypt(SECRET, second, 3)


def test_messages_are_reduced_before_they_are_hashed() -> None:
    with stuck(0x33):
        assert elgamal.hedged_randomness(HEDGE, K, -1) == elgamal.hedged_randomness(HEDGE, K, N - 1)
        assert elgamal.hedged_randomness(HEDGE, K, N + 1) == elgamal.hedged_randomness(HEDGE, K, 1)
        assert elgamal.hedged_randomness(HEDGE, K, 1) != elgamal.hedged_randomness(HEDGE, K, 2)


@pytest.mark.parametrize(
    "bad", [b"", bytes(31), bytes(1025), "x" * 32, 5, None, [1] * 32, True, memoryview(bytes(32))]
)
def test_unusable_hedge_material_is_refused(bad: object) -> None:
    with pytest.raises(CryptoError):
        elgamal.check_hedge(bad)
    with pytest.raises(CryptoError):
        elgamal.hedged_randomness(bad, K, 1)  # type: ignore[arg-type]
    if bad is not None:
        with pytest.raises(CryptoError):
            elgamal.encrypt(K, 1, hedge=bad)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            kem.seal(K, b"data", b"context", hedge=bad)  # type: ignore[arg-type]


def test_hedge_limits_and_misuse() -> None:
    assert elgamal.check_hedge(bytearray(32)) == bytes(32)
    assert len(elgamal.check_hedge(bytes(1024))) == 1024
    with pytest.raises(CryptoError):
        elgamal.encrypt(K, 1, 5, hedge=HEDGE)  # fixed randomness and a hedge
    with pytest.raises(CryptoError):
        elgamal.hedged_randomness(HEDGE, K, True)
    with pytest.raises(CryptoError):
        elgamal.hedged_randomness(HEDGE, G - G, 1)
    # No hedge: exactly the old behaviour, fixed randomness included.
    assert elgamal.encrypt(K, 1, 5)[1] == 5 and elgamal.encrypt(K, 1, 5, hedge=None)[1] == 5


# -- sealed boxes -------------------------------------------------------------------


@pytest.mark.parametrize("byte", [0x00, 0x01, 0xFF])
def test_a_hedged_box_cannot_be_recomputed_from_the_generator_alone(byte: int) -> None:
    plaintext, context = b"\x00\x02\x01\x00", b"ballot"
    with stuck(byte) as sizes:
        box = kem.seal(K, plaintext, context, hedge=HEDGE)
        again = kem.seal(K, plaintext, context, hedge=HEDGE)
        other_hedge = kem.seal(K, plaintext, context, hedge=OTHER)
        other_text = kem.seal(K, b"\x00\x02\x00\x01", context, hedge=HEDGE)
        other_context = kem.seal(K, plaintext, b"ballot 2", hedge=HEDGE)
    assert all(size == 32 for size in sizes)  # never a bare scalar draw
    assert box == again
    ephemerals = {b.ephemeral for b in (box, other_hedge, other_text, other_context)}
    assert len(ephemerals) == 4
    assert kem.open_box(SECRET, box, context) == plaintext
    assert kem.open_box(SECRET, other_hedge, context) == plaintext


def test_an_unhedged_box_is_what_an_attacker_who_knows_the_generator_recomputes() -> None:
    """The limit the hedge exists for: without it, the box is a function of public things."""
    plaintext, context = b"\x00\x02\x01\x00", b"ballot"
    with stuck(0x01, allow_bare=True):
        victim = kem.seal(K, plaintext, context)
        guess = kem.seal(K, plaintext, context)  # the attacker tries the right ranking
        hedged = kem.seal(K, plaintext, context, hedge=HEDGE)
    assert guess == victim
    assert hedged.ephemeral != victim.ephemeral


def test_a_healthy_generator_gives_different_hedged_boxes() -> None:
    one = kem.seal(K, b"same", b"context", hedge=HEDGE)
    two = kem.seal(K, b"same", b"context", hedge=HEDGE)
    assert one.ephemeral != two.ephemeral
    assert kem.verify_box(K, one, b"context") and kem.verify_box(K, two, b"context")
    assert kem.seal(K, b"same", b"context", hedge=bytearray(HEDGE)).ciphertext  # bytearray is bytes here
