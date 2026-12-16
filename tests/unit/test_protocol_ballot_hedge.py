"""Casting with a broken random number generator: what a ballot still hides.

Everything random in a ballot is hedged with the voter's key.  With the
generator stuck on one byte, casting must not draw a bare scalar at all, no
two ciphertexts of a pairwise ballot may share their randomness, and a sealed
ranking must not be recomputable by someone who knows the generator's output
but not the voter's key.
"""

from __future__ import annotations

import importlib.util
import secrets
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from unittest import mock

import pytest

from medivote.codec import tagged_hash
from medivote.crypto import kem
from medivote.crypto import ring as lsag
from medivote.crypto.group import G, N, scalar_to_bytes
from medivote.errors import CryptoError, ValidationError
from medivote.protocol import pairwise as pw
from medivote.protocol.ballot import (
    ballot_context,
    cast_ranked_ballot,
    encode_ranking,
    open_ranked_ballot,
    seal_hedge,
    verify_ranked_ballot,
)
from medivote.protocol.voter import VoterKey, cast_ballot

ROOT = Path(__file__).resolve().parents[2]
_NAME = "medivote_tools_gen_ballot_vectors"


def _generator() -> ModuleType:
    cached = sys.modules.get(_NAME)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(_NAME, ROOT / "tools" / "gen_ballot_vectors.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[_NAME] = module
    spec.loader.exec_module(module)
    return module


gen = _generator()
P4 = gen.fixtures()["pairwise4"]
P3 = gen.fixtures()["pairwise3"]
R4 = gen.fixtures()["ranked4"]


@contextmanager
def stuck(byte: int) -> Iterator[list[int]]:
    """A generator stuck on ``byte``; a bare scalar draw (``randbelow``) is an error."""
    sizes: list[int] = []

    def token_bytes(count: int = 32) -> bytes:
        sizes.append(count)
        return bytes([byte]) * count

    def randbelow(limit: int) -> int:
        raise AssertionError("an unhedged random draw was made while casting")

    with (
        mock.patch.object(secrets, "token_bytes", token_bytes),
        mock.patch.object(secrets, "randbelow", randbelow),
    ):
        yield sizes


def _pairwise(fixture: object, voter: int, ranking: tuple[int, ...], byte: int) -> pw.PairwiseBallot:
    with stuck(byte):
        return pw.cast_pairwise_ballot(
            fixture.config, fixture.election_key, fixture.rings, fixture.secrets[voter], ranking  # type: ignore[attr-defined]
        )


@pytest.mark.parametrize("byte", [0x00, 0x01, 0xFF])
def test_pairwise_ballot_with_a_stuck_generator_shares_no_randomness(byte: int) -> None:
    first = _pairwise(P4, 1, (3, 1, 0, 2), byte)
    second = _pairwise(P4, 1, (3, 1, 2, 0), byte)  # candidates 0 and 2 swapped: one bit differs
    ring = P4.rings[first.ring_index]
    assert pw.verify_pairwise_ballot(P4.config, P4.election_key, ring, first)
    assert pw.verify_pairwise_ballot(P4.config, P4.election_key, ring, second)
    firsts = [ct.a for ct in first.ciphertexts]
    assert len(set(firsts)) == len(firsts)  # r differs at every position
    differing = [
        (a, b) for a, b in zip(first.ciphertexts, second.ciphertexts) if a != b
    ]
    assert len(differing) == 1  # the documented cost: equal bits at equal positions repeat
    a, b = differing[0]
    assert a.a != b.a and a.b - b.b != G and b.b - a.b != G  # the flipped bit is not shown
    other_voter = _pairwise(P4, 2, (3, 1, 0, 2), byte)
    assert not set(firsts) & {ct.a for ct in other_voter.ciphertexts}


def test_pairwise_casting_draws_only_hedged_randomness() -> None:
    with stuck(0xFF) as sizes:  # 32 bytes of 0xff are not a scalar: a bare draw could not even work
        ballot = cast_ballot(P3.config, P3.election_key, P3.rings, VoterKey(P3.secrets[0]), (1, 2, 0))
    assert sizes and all(size == 32 for size in sizes)
    assert pw.verify_pairwise_ballot(P3.config, P3.election_key, P3.rings[ballot.ring_index], ballot)


def test_pairwise_ciphertexts_use_the_hedges_of_their_positions() -> None:
    secret = P3.secrets[0]
    image = lsag.key_image(secret, P3.election_id)
    hedges = pw.encryption_hedges(secret, P3.election_id, image, 3)
    ballot = _pairwise(P3, 0, (1, 2, 0), 0x5A)
    bits = pw.ranking_bits((1, 2, 0), 3)
    from medivote.crypto import elgamal

    for ct, bit, hedge in zip(ballot.ciphertexts, bits, hedges):
        with stuck(0x5A):
            assert ct == elgamal.encrypt(P3.election_key, bit, hedge=hedge)[0]


def test_encryption_hedges_are_secret_keyed_and_bound_to_the_position() -> None:
    secret = P4.secrets[0]
    image = lsag.key_image(secret, P4.election_id)
    hedges = pw.encryption_hedges(secret, P4.election_id, image, 4)
    assert len(hedges) == 6 and len(set(hedges)) == 6 and all(len(h) == 32 for h in hedges)
    assert hedges[1] == tagged_hash(
        "medivote/pairwise/hedge",
        scalar_to_bytes(secret),
        tagged_hash("medivote/pairwise/bit", P4.election_id, image.to_bytes(), bytes((0, 2))),
        bytes((0,)),
    )
    retry = pw.encryption_hedges(secret, P4.election_id, image, 4, 1)
    assert not set(retry) & set(hedges)
    assert not set(pw.encryption_hedges(P4.secrets[1], P4.election_id, image, 4)) & set(hedges)
    assert not set(pw.encryption_hedges(secret, P3.election_id, image, 4)) & set(hedges)
    assert pw.encryption_hedges(secret, P4.election_id, image, 3) == (hedges[0], hedges[1], hedges[3])
    for bad in (-1, 256, True, 1.0, "0"):
        with pytest.raises(ValidationError):
            pw.encryption_hedges(secret, P4.election_id, image, 4, bad)  # type: ignore[arg-type]
    with pytest.raises(CryptoError):
        pw.encryption_hedges(0, P4.election_id, image, 4)
    with pytest.raises(CryptoError):
        pw.encryption_hedges(N, P4.election_id, image, 4)
    with pytest.raises(ValidationError):
        pw.encryption_hedges(secret, P4.election_id, image, 1)


def test_fixed_randomness_and_hedges_cannot_be_combined() -> None:
    secret = P3.secrets[0]
    image = lsag.key_image(secret, P3.election_id)
    hedges = pw.encryption_hedges(secret, P3.election_id, image, 3)
    with pytest.raises(CryptoError):
        pw._encrypt_and_prove(P3.election_key, P3.election_id, image, 3, (1, 0, 0), [5, 6, 7], hedges)
    with pytest.raises(CryptoError):
        pw._encrypt_and_prove(P3.election_key, P3.election_id, image, 3, (1, 0, 0), None, hedges[:2])
    # The test hook with fixed randomness still works as before.
    cts, _, _ = pw._encrypt_and_prove(P3.election_key, P3.election_id, image, 3, (1, 0, 0), [5, 6, 7])
    assert [ct.a for ct in cts] == [G * 5, G * 6, G * 7]


@pytest.mark.parametrize("byte", [0x00, 0x01, 0xFF])
def test_ranked_ballot_with_a_stuck_generator_cannot_be_tested_against_rankings(byte: int) -> None:
    secret = R4.secrets[0]
    with stuck(byte) as sizes:
        ballot = cast_ranked_ballot(R4.config, R4.election_key, R4.rings, secret, (2, 0, 3, 1))
        again = cast_ranked_ballot(R4.config, R4.election_key, R4.rings, secret, (2, 0, 3, 1))
        other = cast_ranked_ballot(R4.config, R4.election_key, R4.rings, secret, (2, 0, 1, 3))
    assert sizes and all(size == 32 for size in sizes)
    assert ballot == again and ballot.box.ephemeral != other.box.ephemeral
    assert verify_ranked_ballot(R4.config, R4.election_key, R4.rings[ballot.ring_index], ballot)
    shared = ballot.box.ephemeral * R4.election_secret
    assert open_ranked_ballot(R4.config, R4.election_key, ballot, shared) == (2, 0, 3, 1)
    # The attacker knows the generator's output, the election, the key image
    # and guesses the ranking, but has no voter key: every box it can make
    # with the right ranking has another ephemeral point.
    context = ballot_context(R4.election_id, ballot.key_image)
    plaintext = encode_ranking((2, 0, 3, 1), 4)
    with mock.patch.object(secrets, "token_bytes", lambda count=32: bytes([byte]) * count):
        guesses = [kem.seal(R4.election_key, plaintext, context, hedge=bytes([b]) * 32) for b in range(4)]
        guesses.append(kem.seal(R4.election_key, plaintext, context, hedge=seal_hedge(R4.secrets[1], context)))
        if byte == 0x01:
            with mock.patch.object(secrets, "randbelow", lambda limit: int.from_bytes(bytes([1]) * 32, "big")):
                guesses.append(kem.seal(R4.election_key, plaintext, context))
        mine = kem.seal(R4.election_key, plaintext, context, hedge=seal_hedge(secret, context))
    assert mine == ballot.box  # the voter's own hedge does reproduce it (stuck generator)
    assert all(guess.ephemeral != ballot.box.ephemeral for guess in guesses)


def test_seal_hedge_is_the_documented_hash() -> None:
    context = bytes(32)
    assert seal_hedge(5, context) == tagged_hash("medivote/ballot/ranked/hedge", scalar_to_bytes(5), context)
    assert seal_hedge(5, context) != seal_hedge(6, context) != seal_hedge(6, bytes(31) + b"\x01")
    for bad in (0, N, True, "5"):
        with pytest.raises(CryptoError):
            seal_hedge(bad, context)  # type: ignore[arg-type]
