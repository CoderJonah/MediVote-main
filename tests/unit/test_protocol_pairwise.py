"""Pairwise ballots: encrypted preference bits, their proofs, and every way to cheat.

The attack tests use a small workshop written from the documented transcript
(``prove_pattern``, ``sign_ballot``): a prover who chooses the bits and the
randomness freely and ring-signs the result as a registered voter.  A ballot
the workshop makes honestly verifies (``test_workshop_makes_valid_ballots``),
so a rejected forgery is rejected for the one thing the test changed.
"""

from __future__ import annotations

import itertools
import math
import random
from dataclasses import replace
from typing import Any, Callable, Sequence

import pytest

from medivote.chain.tx import MAX_TX_BYTES
from medivote.codec import canonical_bytes, canonical_loads, hash_obj, tagged_hash
from medivote.crypto import bitproof, dlog, elgamal, threshold
from medivote.crypto import ring as lsag
from medivote.crypto.bitproof import SetMembershipProof
from medivote.crypto.elgamal import Ciphertext
from medivote.crypto.group import G, INFINITY, N, Point, base_mul, hash_to_scalar, random_scalar
from medivote.crypto.sigs import SigningKey
from medivote.errors import CryptoError, ValidationError
from medivote.protocol import pairwise
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from medivote.protocol.pairwise import (
    PairwiseBallot,
    add_ballots,
    cast_pairwise_ballot,
    matrix_from_totals,
    pairs,
    ranking_bits,
    triples,
    verify_pairwise_ballot,
)
from medivote.protocol.roll import MAX_RING_INDEX, assign_rings, max_ring_members, ring_of
from medivote.tally import pairwise_matrix, tally

Proofs = tuple[tuple[Ciphertext, ...], tuple[SetMembershipProof, ...], tuple[SetMembershipProof, ...]]


def make_config(n: int = 3, **changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {
        "chain_id": "test-chain",
        "title": "Pairwise test election",
        "candidates": tuple(f"Candidate {i}" for i in range(n)),
        "ballot_mode": "pairwise",
        "tally_rule": "schulze",
        "allow_truncation": False,
        "opens_at_ms": 1000,
        "closes_at_ms": 2000,
        "registrar": SigningKey(bytes([1]) * 32).public_key,
        "trustees": (
            TrusteeInfo(
                name="trustee-1",
                sign_key=SigningKey(bytes([2]) * 32).public_key,
                transport_key=base_mul(hash_to_scalar("test/pairwise/transport", b"1")),
            ),
        ),
        "threshold": 1,
        "ring_size": 3,
        "nonce": bytes(16),
    }
    fields.update(changes)
    return ElectionConfig(**fields)


CONFIG = make_config(3)
EID = CONFIG.election_id
OTHER = make_config(3, nonce=bytes([1]) * 16)
RANKED = make_config(3, ballot_mode="encrypted_ranking", tally_rule="condorcet_irv")
FOUR = make_config(4)

ELECTION_SECRET = hash_to_scalar("test/pairwise/election-key", b"1")
ELECTION_KEY = base_mul(ELECTION_SECRET)
OTHER_KEY = base_mul(hash_to_scalar("test/pairwise/election-key", b"2"))

SECRETS = [hash_to_scalar("test/pairwise/voter", bytes([i])) for i in range(7)]
PUBLIC = [base_mul(x) for x in SECRETS]
OUTSIDER = SECRETS[6]
ROLL = PUBLIC[:6]
RINGS = assign_rings(EID, ROLL, CONFIG.ring_size)  # two rings of three
OTHER_RINGS = assign_rings(OTHER.election_id, ROLL, OTHER.ring_size)
FOUR_RINGS = assign_rings(FOUR.election_id, ROLL, FOUR.ring_size)

RANKING = (2, 0, 1)
BIT = (0, 1)


# -- the workshop: the documented transcript, written a second time ---------------------------


def bit_context(election_id: bytes, image: Point, i: int, j: int) -> bytes:
    return tagged_hash("medivote/pairwise/bit", election_id, image.to_bytes(), bytes([i, j]))


def triple_context(election_id: bytes, image: Point, i: int, j: int, k: int) -> bytes:
    return tagged_hash("medivote/pairwise/triple", election_id, image.to_bytes(), bytes([i, j, k]))


def signing_digest(
    election_id: bytes,
    ring_index: int,
    ciphertexts: Sequence[Ciphertext],
    bit_proofs: Sequence[SetMembershipProof],
    triple_proofs: Sequence[SetMembershipProof],
) -> bytes:
    return hash_obj(
        "medivote/pairwise/digest",
        {
            "bit_proofs": [proof.to_obj() for proof in bit_proofs],
            "ciphertexts": [ct.to_obj() for ct in ciphertexts],
            "election_id": election_id.hex(),
            "ring_index": ring_index,
            "triple_proofs": [proof.to_obj() for proof in triple_proofs],
        },
    )


def combined(ciphertexts: Sequence[Ciphertext], n: int, triple: tuple[int, int, int]) -> Ciphertext:
    i, j, k = triple
    where = {pair: index for index, pair in enumerate(pairs(n))}
    return ciphertexts[where[i, j]] + ciphertexts[where[j, k]] - ciphertexts[where[i, k]]


def triple_witness(
    bits: Sequence[int], randomness: Sequence[int], n: int, triple: tuple[int, int, int]
) -> tuple[int, int]:
    i, j, k = triple
    where = {pair: index for index, pair in enumerate(pairs(n))}
    a, b, c = where[i, j], where[j, k], where[i, k]
    return bits[a] + bits[b] - bits[c], (randomness[a] + randomness[b] - randomness[c]) % N


def prove_pattern(
    config: ElectionConfig,
    secret: int,
    bits: Sequence[int],
    randomness: Sequence[int] | None = None,
    cheat: Callable[..., SetMembershipProof] | None = None,
    election_key: Point = ELECTION_KEY,
    image: Point | None = None,
) -> Proofs:
    """The honest prover for an arbitrary bit pattern.

    Raises :class:`CryptoError` where an honest prover has no proof.  With
    ``cheat``, a statement that is false is handed to the cheater instead, who
    is given everything the voter knows: the key, the ciphertext, the true
    value, the randomness and the context.
    """
    n = config.n_candidates
    election_id = config.election_id
    if image is None:
        image = lsag.key_image(secret, election_id)
    if randomness is None:
        randomness = [random_scalar() for _ in bits]
    ciphertexts = tuple(
        elgamal.encrypt(election_key, bit, r)[0] for bit, r in zip(bits, randomness)
    )

    def prove(ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
        if value in BIT or cheat is None:
            return bitproof.prove_in_set(election_key, ct, value, r, BIT, context)
        return cheat(election_key, ct, value, r, context)

    bit_proofs = tuple(
        prove(ct, bit, r, bit_context(election_id, image, i, j))
        for (i, j), ct, bit, r in zip(pairs(n), ciphertexts, bits, randomness)
    )
    triple_proofs = []
    for triple in triples(n):
        value, r = triple_witness(bits, randomness, n, triple)
        context = triple_context(election_id, image, *triple)
        triple_proofs.append(prove(combined(ciphertexts, n, triple), value, r, context))
    return ciphertexts, bit_proofs, tuple(triple_proofs)


def sign_ballot(
    config: ElectionConfig,
    secret: int,
    rings: Sequence[Sequence[Point]],
    proofs: Proofs,
    ring_index: int | None = None,
    ring: Sequence[Point] | None = None,
) -> PairwiseBallot:
    """Ring-sign whatever ciphertexts and proofs the signer likes."""
    election_id = config.election_id
    own_index = ring_of(rings, base_mul(secret)) if ring is None else 0
    members = tuple(rings[own_index]) if ring is None else tuple(ring)
    index = own_index if ring_index is None else ring_index
    ciphertexts, bit_proofs, triple_proofs = proofs
    digest = signing_digest(election_id, index, ciphertexts, bit_proofs, triple_proofs)
    return PairwiseBallot(
        election_id=election_id,
        ring_index=index,
        ciphertexts=tuple(ciphertexts),
        bit_proofs=tuple(bit_proofs),
        triple_proofs=tuple(triple_proofs),
        signature=lsag.sign(digest, members, secret, election_id),
    )


def resign(ballot: PairwiseBallot, secret: int, config: ElectionConfig = CONFIG, rings: Any = RINGS) -> PairwiseBallot:
    """The same voter signs a changed ballot again, so only the proofs can stop it."""
    return sign_ballot(
        config, secret, rings, (ballot.ciphertexts, ballot.bit_proofs, ballot.triple_proofs)
    )


def accepts(ballot: PairwiseBallot, config: ElectionConfig = CONFIG, rings: Any = RINGS) -> bool:
    result = verify_pairwise_ballot(config, ELECTION_KEY, rings[ballot.ring_index], ballot)
    assert result is True or result is False
    return result


def signature_ok(ballot: PairwiseBallot, rings: Any = RINGS) -> bool:
    digest = signing_digest(
        ballot.election_id, ballot.ring_index, ballot.ciphertexts, ballot.bit_proofs, ballot.triple_proofs
    )
    return lsag.verify(digest, rings[ballot.ring_index], ballot.signature, ballot.election_id)


# The cheater's strategies for a statement that is false (value not 0 or 1).


def cheat_simulate(key: Point, ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
    """No witness at all: made-up challenges and responses."""
    return SetMembershipProof(
        challenges=(random_scalar(), random_scalar()), responses=(random_scalar(), random_scalar())
    )


def cheat_other_set(key: Point, ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
    """A genuine two-branch proof, for a set that really contains the value."""
    return bitproof.prove_in_set(key, ct, value, r, (value, 1 - value), context)


def cheat_shifted(key: Point, ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
    """A genuine 0/1 proof for the ciphertext with the excess subtracted (same randomness)."""
    shifted = Ciphertext(ct.a, ct.b - base_mul(value % N))
    return bitproof.prove_in_set(key, shifted, 0, r, BIT, context)


def cheat_fresh(key: Point, ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
    """A genuine 0/1 proof, under the right context, for a fresh ciphertext that does hold a bit."""
    fresh, s = elgamal.encrypt(key, 1)
    return bitproof.prove_in_set(key, fresh, 1, s, BIT, context)


def cheat_truncated(key: Point, ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
    """A genuine proof for a larger set, cut down to two branches."""
    proof = bitproof.prove_in_set(key, ct, value, r, (0, 1, value), context)
    return SetMembershipProof(challenges=proof.challenges[1:], responses=proof.responses[1:])


CHEATS = (cheat_simulate, cheat_other_set, cheat_shifted, cheat_fresh, cheat_truncated)


@pytest.fixture(scope="module")
def good() -> PairwiseBallot:
    ballot = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], RANKING)
    assert accepts(ballot)
    return ballot


# -- pairs, triples, bits ------------------------------------------------------------------------


def test_pairs_and_triples():
    assert pairs(2) == ((0, 1),)
    assert pairs(3) == ((0, 1), (0, 2), (1, 2))
    assert pairs(4) == ((0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3))
    assert triples(2) == ()
    assert triples(3) == ((0, 1, 2),)
    assert triples(4) == ((0, 1, 2), (0, 1, 3), (0, 2, 3), (1, 2, 3))
    for n in range(2, 12):
        assert pairs(n) == tuple(itertools.combinations(range(n), 2))
        assert triples(n) == tuple(itertools.combinations(range(n), 3))
        assert len(pairs(n)) == math.comb(n, 2) and len(triples(n)) == math.comb(n, 3)
    assert len(pairs(64)) == 2016 and len(triples(10)) == 120
    assert isinstance(pairs(5), tuple) and pairs(5) is pairs(5)


@pytest.mark.parametrize("n", [1, 0, -3, 65, True, "3", None, 3.0])
def test_pairs_and_triples_reject_bad_counts(n):
    for function in (pairs, triples):
        with pytest.raises(ValidationError):
            function(n)


def test_ranking_bits():
    # pairs: (0,1) (0,2) (1,2); ranking 2 > 0 > 1
    assert ranking_bits((2, 0, 1), 3) == (1, 0, 0)
    assert ranking_bits([0, 1, 2], 3) == (1, 1, 1)
    assert ranking_bits((2, 1, 0), 3) == (0, 0, 0)
    assert ranking_bits((1, 0), 2) == (0,)
    for n in (2, 3, 4, 5):
        seen = set()
        for ranking in itertools.permutations(range(n)):
            bits = ranking_bits(ranking, n)
            seen.add(bits)
            for (i, j), bit in zip(pairs(n), bits):
                assert bit == (1 if ranking.index(i) < ranking.index(j) else 0)
        assert len(seen) == math.factorial(n)  # the bits determine the ranking


@pytest.mark.parametrize(
    "ranking", [(0, 1), (0,), (), (0, 1, 1), (0, 1, 3), (0, 1, -1), (0, 1, 2, 0), (0, 1, True), "012", None, 5]
)
def test_ranking_bits_needs_a_complete_strict_ranking(ranking):
    with pytest.raises(ValidationError):
        ranking_bits(ranking, 3)
    with pytest.raises(ValidationError):
        cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], ranking)


def _consistent(bits: Sequence[int], n: int) -> bool:
    where = {pair: index for index, pair in enumerate(pairs(n))}
    return all(bits[where[i, j]] + bits[where[j, k]] - bits[where[i, k]] in BIT for i, j, k in triples(n))


@pytest.mark.parametrize("n", [3, 4, 5])
def test_triple_condition_selects_exactly_the_rankings(n):
    """Pure arithmetic: bits pass every triple check iff they are the bits of a strict ranking."""
    from_rankings = {ranking_bits(ranking, n) for ranking in itertools.permutations(range(n))}
    passing = {bits for bits in itertools.product(BIT, repeat=len(pairs(n))) if _consistent(bits, n)}
    assert passing == from_rankings and len(passing) == math.factorial(n)
    # The two patterns a triple excludes are the two cycles.
    assert not _consistent((1, 0, 1), 3) and not _consistent((0, 1, 0), 3)


# -- the honest path -----------------------------------------------------------------------------


def test_ballot_structure(good):
    assert good.election_id == EID and good.ring_index == ring_of(RINGS, PUBLIC[0])
    assert len(good.ciphertexts) == 3 and len(good.bit_proofs) == 3 and len(good.triple_proofs) == 1
    assert good.key_image == good.signature.key_image == lsag.key_image(SECRETS[0], EID)
    assert signature_ok(good)
    # Every proof verifies on its own under the documented context.
    image = good.key_image
    bits = ranking_bits(RANKING, 3)
    for (i, j), ct, proof, bit in zip(pairs(3), good.ciphertexts, good.bit_proofs, bits):
        assert bitproof.verify_in_set(ELECTION_KEY, ct, BIT, proof, bit_context(EID, image, i, j))
        assert elgamal.decrypt(ELECTION_SECRET, ct, 1) == bit
    for triple, proof in zip(triples(3), good.triple_proofs):
        ct = combined(good.ciphertexts, 3, triple)
        assert bitproof.verify_in_set(ELECTION_KEY, ct, BIT, proof, triple_context(EID, image, *triple))


def test_workshop_makes_valid_ballots():
    ballot = sign_ballot(CONFIG, SECRETS[1], RINGS, prove_pattern(CONFIG, SECRETS[1], (1, 0, 0)))
    assert accepts(ballot)
    assert accepts(resign(ballot, SECRETS[1]))


def test_every_ranking_of_three_can_be_cast():
    for index, ranking in enumerate(itertools.permutations(range(3))):
        secret = SECRETS[index]
        ballot = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, secret, list(ranking))
        assert accepts(ballot)
        decrypted = tuple(elgamal.decrypt(ELECTION_SECRET, ct, 1) for ct in ballot.ciphertexts)
        assert decrypted == ranking_bits(ranking, 3)


@pytest.mark.parametrize("n,ranking", [(2, (1, 0)), (4, (3, 1, 0, 2)), (5, (4, 0, 3, 1, 2))])
def test_other_candidate_counts(n, ranking):
    config = make_config(n)
    rings = assign_rings(config.election_id, ROLL, config.ring_size)
    ballot = cast_pairwise_ballot(config, ELECTION_KEY, rings, SECRETS[3], ranking)
    assert len(ballot.ciphertexts) == len(ballot.bit_proofs) == math.comb(n, 2)
    assert len(ballot.triple_proofs) == math.comb(n, 3)
    assert accepts(ballot, config, rings)
    decoded = PairwiseBallot.from_obj(canonical_loads(canonical_bytes(ballot.to_obj())), config)
    assert decoded == ballot
    assert tuple(elgamal.decrypt(ELECTION_SECRET, ct, 1) for ct in ballot.ciphertexts) == ranking_bits(ranking, n)


def test_key_images_link_one_voter_and_separate_voters():
    first = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], (0, 1, 2))
    second = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], (2, 1, 0))
    assert first.key_image == second.key_image
    assert first.ciphertexts != second.ciphertexts
    images = {
        cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, secret, RANKING).key_image for secret in SECRETS[:3]
    }
    assert len(images) == 3
    elsewhere = cast_pairwise_ballot(OTHER, ELECTION_KEY, OTHER_RINGS, SECRETS[0], RANKING)
    assert elsewhere.key_image != first.key_image


def test_two_ballots_for_one_ranking_look_unrelated():
    first = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], RANKING)
    second = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[1], RANKING)
    points = [p for ballot in (first, second) for ct in ballot.ciphertexts for p in (ct.a, ct.b)]
    assert len(set(points)) == len(points)


# -- encoding ------------------------------------------------------------------------------------


def test_round_trip(good):
    obj = good.to_obj()
    assert set(obj) == {"bit_proofs", "ciphertexts", "election_id", "ring_index", "signature", "triple_proofs"}
    assert obj["election_id"] == EID.hex()
    assert [set(ct) for ct in obj["ciphertexts"]] == [{"a", "b"}] * 3
    decoded = PairwiseBallot.from_obj(canonical_loads(canonical_bytes(obj)), CONFIG)
    assert decoded == good and decoded.to_obj() == obj
    assert accepts(decoded)


def test_from_obj_is_strict(good):
    obj = good.to_obj()
    cts, bit_proofs, triple_proofs, signature = (
        obj["ciphertexts"],
        obj["bit_proofs"],
        obj["triple_proofs"],
        obj["signature"],
    )
    three_branches = {"c": ["00" * 32] * 3, "s": ["00" * 32] * 3}
    one_branch = {"c": ["00" * 32], "s": ["00" * 32]}
    bad_objects: list[Any] = [
        None,
        [],
        "ballot",
        {},
        {**obj, "extra": 1},
        {**obj, "election_id": OTHER.election_id.hex()},
        {**obj, "election_id": EID.hex().upper()},
        {**obj, "election_id": EID.hex()[:-2]},
        {**obj, "ring_index": -1},
        {**obj, "ring_index": MAX_RING_INDEX + 1},
        {**obj, "ring_index": True},
        {**obj, "ring_index": "0"},
        {**obj, "ciphertexts": cts[:-1]},
        {**obj, "ciphertexts": cts + cts[:1]},
        {**obj, "ciphertexts": []},
        {**obj, "ciphertexts": tuple(cts)},
        {**obj, "ciphertexts": {"0": cts[0]}},
        {**obj, "ciphertexts": cts[:-1] + [{"a": cts[0]["a"]}]},
        {**obj, "ciphertexts": cts[:-1] + [{**cts[0], "c": cts[0]["a"]}]},
        {**obj, "ciphertexts": cts[:-1] + [{**cts[0], "a": cts[0]["a"].upper()}]},
        {**obj, "ciphertexts": cts[:-1] + [{**cts[0], "b": "02" + "00" * 32}]},
        {**obj, "ciphertexts": cts[:-1] + [None]},
        {**obj, "bit_proofs": bit_proofs[:-1]},
        {**obj, "bit_proofs": bit_proofs + bit_proofs[:1]},
        {**obj, "bit_proofs": []},
        {**obj, "bit_proofs": bit_proofs[:-1] + [three_branches]},
        {**obj, "bit_proofs": bit_proofs[:-1] + [one_branch]},
        {**obj, "bit_proofs": bit_proofs[:-1] + [{"c": bit_proofs[0]["c"]}]},
        {**obj, "bit_proofs": bit_proofs[:-1] + [{**bit_proofs[0], "s": ["ff" * 32] * 2}]},
        {**obj, "bit_proofs": bit_proofs[:-1] + [{**bit_proofs[0], "s": bit_proofs[0]["s"][:1]}]},
        {**obj, "bit_proofs": bit_proofs[:-1] + [None]},
        {**obj, "triple_proofs": []},
        {**obj, "triple_proofs": triple_proofs * 2},
        {**obj, "triple_proofs": [three_branches]},
        {**obj, "triple_proofs": [one_branch]},
        {**obj, "triple_proofs": triple_proofs[0]},
        {**obj, "signature": None},
        {**obj, "signature": {**signature, "s": signature["s"][:1]}},
        {**obj, "signature": {**signature, "s": signature["s"] * 2}},
        {**obj, "signature": {**signature, "c0": "00" * 32}},
        {**obj, "signature": {**signature, "key_image": "02" + "00" * 32}},
    ]
    for key in obj:
        missing = dict(obj)
        del missing[key]
        bad_objects.append(missing)
    for bad in bad_objects:
        with pytest.raises(ValidationError):
            PairwiseBallot.from_obj(bad, CONFIG)


def test_from_obj_needs_the_ballots_own_election(good):
    obj = good.to_obj()
    for config in (OTHER, RANKED, make_config(3, ring_size=1), None, "config"):
        with pytest.raises(ValidationError):
            PairwiseBallot.from_obj(obj, config)  # type: ignore[arg-type]
    # A ballot shaped for four candidates is not a ballot of a three-candidate election.
    four = cast_pairwise_ballot(FOUR, ELECTION_KEY, FOUR_RINGS, SECRETS[0], (0, 1, 2, 3)).to_obj()
    with pytest.raises(ValidationError):
        PairwiseBallot.from_obj({**four, "election_id": EID.hex()}, CONFIG)


def test_from_obj_survives_junk_in_every_field(good):
    obj = good.to_obj()
    junk_values: list[Any] = [None, True, 0, -1, 2**60, "", "00", [], [1], {}, {"a": 1}, [[]], [None] * 3]
    for key in obj:
        for junk in junk_values:
            if key == "ring_index" and junk == 0 and junk is not True:
                continue  # a legal index
            with pytest.raises(ValidationError):
                PairwiseBallot.from_obj({**obj, key: junk}, CONFIG)


def test_to_obj_refuses_what_from_obj_would_not_read(good):
    ct = good.ciphertexts[0]
    proof = good.bit_proofs[0]
    for bad in (
        replace(good, election_id=EID[:31]),
        replace(good, election_id=bytearray(EID)),
        replace(good, election_id="x" * 32),
        replace(good, ring_index=-1),
        replace(good, ring_index=True),
        replace(good, ciphertexts=list(good.ciphertexts)),
        replace(good, ciphertexts=(Ciphertext(INFINITY, ct.b),) + good.ciphertexts[1:]),
        replace(good, ciphertexts=(None,) + good.ciphertexts[1:]),
        replace(good, bit_proofs=None),
        replace(good, bit_proofs=(replace(proof, challenges=(N, 1)),) + good.bit_proofs[1:]),
        replace(good, bit_proofs=(replace(proof, responses=(1, 2, 3)),) + good.bit_proofs[1:]),
        replace(good, triple_proofs=(None,)),
        replace(good, triple_proofs="proofs"),
        replace(good, signature=None),
        replace(good, signature=replace(good.signature, c0=0)),
    ):
        with pytest.raises(ValidationError):
            bad.to_obj()


# -- a ballot is bound to its election, ring and key ------------------------------------------------


def test_ballot_does_not_verify_under_another_election(good):
    index = good.ring_index
    assert verify_pairwise_ballot(OTHER, ELECTION_KEY, RINGS[index], good) is False
    assert verify_pairwise_ballot(OTHER, ELECTION_KEY, OTHER_RINGS[index], good) is False
    relabelled = replace(good, election_id=OTHER.election_id)
    assert verify_pairwise_ballot(OTHER, ELECTION_KEY, RINGS[index], relabelled) is False
    # Re-signed for the other election by the same voter: the proofs still belong to this one.
    moved = sign_ballot(OTHER, SECRETS[0], OTHER_RINGS, (good.ciphertexts, good.bit_proofs, good.triple_proofs))
    assert signature_ok(moved, OTHER_RINGS)
    assert accepts(moved, OTHER, OTHER_RINGS) is False
    assert verify_pairwise_ballot(RANKED, ELECTION_KEY, RINGS[index], good) is False
    assert verify_pairwise_ballot(make_config(3, threshold=0), ELECTION_KEY, RINGS[index], good) is False
    for junk in (None, "config", CONFIG.to_obj()):
        assert verify_pairwise_ballot(junk, ELECTION_KEY, RINGS[index], good) is False  # type: ignore[arg-type]


def test_ballot_does_not_verify_under_another_ring(good):
    ring = list(RINGS[good.ring_index])
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS[1 - good.ring_index], good) is False
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring[::-1], good) is False
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring[:2] + [PUBLIC[6]], good) is False
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring[:2], good) is False
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring + [PUBLIC[6]], good) is False
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring, good) is True


def test_ballot_does_not_verify_under_another_election_key(good):
    ring = RINGS[good.ring_index]
    assert verify_pairwise_ballot(CONFIG, OTHER_KEY, ring, good) is False
    assert verify_pairwise_ballot(CONFIG, -ELECTION_KEY, ring, good) is False
    for junk in (INFINITY, None, ELECTION_KEY.to_bytes(), 5):
        assert verify_pairwise_ballot(CONFIG, junk, ring, good) is False  # type: ignore[arg-type]
    # Encrypted and proven honestly for another key, then signed: still not for this election key.
    proofs = prove_pattern(CONFIG, SECRETS[0], (1, 0, 0), election_key=OTHER_KEY)
    assert accepts(sign_ballot(CONFIG, SECRETS[0], RINGS, proofs)) is False


def test_outsider_cannot_cast_or_forge():
    with pytest.raises(ValidationError, match="not on the voter roll"):
        cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, OUTSIDER, RANKING)
    ring = list(RINGS[0])
    fake_ring = ring[:2] + [base_mul(OUTSIDER)]
    forged = sign_ballot(
        CONFIG, OUTSIDER, RINGS, prove_pattern(CONFIG, OUTSIDER, (1, 0, 0)), ring=fake_ring
    )
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, fake_ring, forged) is True  # sanity: well made
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring, forged) is False


# -- tampering -------------------------------------------------------------------------------------


def _bump(value: int) -> int:
    return value % (N - 1) + 1


def _proof_variants(proof: SetMembershipProof) -> list[SetMembershipProof]:
    """Four ways to spoil a proof; reversing the challenges keeps their sum, which the hash fixes."""
    c, s = proof.challenges, proof.responses
    return [
        replace(proof, challenges=(_bump(c[0]), c[1])),
        replace(proof, responses=(s[0], _bump(s[1]))),
        replace(proof, challenges=c[::-1]),
        replace(proof, challenges=s, responses=c),
    ]


def _with(items: tuple[Any, ...], position: int, value: Any) -> tuple[Any, ...]:
    return items[:position] + (value,) + items[position + 1 :]


def tampered(good: PairwiseBallot) -> dict[str, PairwiseBallot]:
    sig = good.signature
    cases: dict[str, PairwiseBallot] = {
        "election_id": replace(good, election_id=OTHER.election_id),
        "ring_index": replace(good, ring_index=1 - good.ring_index),
        "key image": replace(good, signature=replace(sig, key_image=lsag.key_image(SECRETS[1], EID))),
        "c0": replace(good, signature=replace(sig, c0=_bump(sig.c0))),
        "response": replace(good, signature=replace(sig, responses=_with(sig.responses, 0, _bump(sig.responses[0])))),
        "responses reversed": replace(good, signature=replace(sig, responses=sig.responses[::-1])),
        "ciphertexts reordered": replace(good, ciphertexts=good.ciphertexts[::-1]),
        "bit proofs reordered": replace(good, bit_proofs=good.bit_proofs[::-1]),
        "bit proof as triple proof": replace(good, triple_proofs=good.bit_proofs[:1]),
        "triple proof as bit proof": replace(good, bit_proofs=_with(good.bit_proofs, 0, good.triple_proofs[0])),
    }
    for position, ct in enumerate(good.ciphertexts):
        cases[f"ciphertext {position} a"] = replace(
            good, ciphertexts=_with(good.ciphertexts, position, Ciphertext(ct.a + G, ct.b))
        )
        cases[f"ciphertext {position} b"] = replace(
            good, ciphertexts=_with(good.ciphertexts, position, Ciphertext(ct.a, ct.b + G))
        )
        cases[f"ciphertext {position} flipped"] = replace(
            good, ciphertexts=_with(good.ciphertexts, position, elgamal.encrypt(ELECTION_KEY, 1)[0] - ct)
        )
    for position, proof in enumerate(good.bit_proofs):
        for number, variant in enumerate(_proof_variants(proof)):
            cases[f"bit proof {position} variant {number}"] = replace(
                good, bit_proofs=_with(good.bit_proofs, position, variant)
            )
    for number, variant in enumerate(_proof_variants(good.triple_proofs[0])):
        cases[f"triple proof variant {number}"] = replace(good, triple_proofs=(variant,))
    return cases


def test_every_tampered_component_is_rejected(good):
    """Changed after signing: nothing survives, whatever the component."""
    ring = RINGS[good.ring_index]
    cases = tampered(good)
    assert len(cases) == 10 + 3 * 3 + 3 * 4 + 4
    for name, ballot in cases.items():
        assert ballot != good, name
        assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring, ballot) is False, name


def test_every_tampered_component_is_rejected_even_when_signed_again(good):
    """The voter changes their own ballot and signs it again: now only the proofs stand guard."""
    voter = SECRETS[0]
    assert accepts(resign(good, voter)) is True
    skipped = {"election_id", "ring_index", "key image", "c0", "response", "responses reversed"}
    checked = 0
    for name, ballot in tampered(good).items():
        if name in skipped:
            continue  # signature fields: re-signing would simply undo the change
        signed_again = resign(ballot, voter)
        assert signature_ok(signed_again), name
        assert accepts(signed_again) is False, name
        checked += 1
    assert checked == 4 + 9 + 12 + 4


HOSTILE: list[Any] = [None, 0, 1, -1, True, 2**300, "x", b"x", [], (), {}, 1.5, object()]


def test_verify_never_raises_on_hostile_values(good):
    ring = RINGS[good.ring_index]
    sig = good.signature
    ct, proof = good.ciphertexts[0], good.bit_proofs[0]
    ballots: list[Any] = list(HOSTILE) + [good.to_obj()]
    for junk in HOSTILE:
        if not (type(junk) is int and junk == good.ring_index):
            ballots.append(replace(good, ring_index=junk))
        ballots.append(replace(good, election_id=junk))
        ballots.append(replace(good, ciphertexts=junk))
        ballots.append(replace(good, bit_proofs=junk))
        ballots.append(replace(good, triple_proofs=junk))
        ballots.append(replace(good, signature=junk))
        ballots.append(replace(good, ciphertexts=_with(good.ciphertexts, 1, junk)))
        ballots.append(replace(good, bit_proofs=_with(good.bit_proofs, 1, junk)))
        ballots.append(replace(good, triple_proofs=(junk,)))
        ballots.append(replace(good, bit_proofs=_with(good.bit_proofs, 0, replace(proof, challenges=junk))))
        ballots.append(replace(good, bit_proofs=_with(good.bit_proofs, 0, replace(proof, responses=junk))))
        ballots.append(replace(good, bit_proofs=_with(good.bit_proofs, 0, replace(proof, challenges=(junk, 1)))))
        ballots.append(replace(good, triple_proofs=(replace(proof, responses=(1, junk)),)))
        ballots.append(replace(good, signature=replace(sig, key_image=junk)))
        ballots.append(replace(good, signature=replace(sig, c0=junk)))
        ballots.append(replace(good, signature=replace(sig, responses=junk)))
    ballots.append(replace(good, election_id=bytearray(EID)))
    ballots.append(replace(good, ciphertexts=list(good.ciphertexts)))
    ballots.append(replace(good, bit_proofs=list(good.bit_proofs)))
    ballots.append(replace(good, triple_proofs=list(good.triple_proofs)))
    ballots.append(replace(good, ciphertexts=_with(good.ciphertexts, 0, Ciphertext(INFINITY, ct.b))))
    ballots.append(replace(good, ciphertexts=_with(good.ciphertexts, 0, Ciphertext(ct.a, INFINITY))))
    ballots.append(replace(good, ciphertexts=_with(good.ciphertexts, 2, Ciphertext(INFINITY, INFINITY))))
    ballots.append(replace(good, signature=replace(sig, key_image=INFINITY)))
    ballots.append(replace(good, bit_proofs=_with(good.bit_proofs, 0, replace(proof, challenges=(N, 0)))))
    for ballot in ballots:
        assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring, ballot) is False
    for bad_ring in HOSTILE + [list(ring) + [None], [INFINITY] * 3, list(ring) + [ring[0]], iter(ring)]:
        assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, bad_ring, good) is False
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, list(ring), good) is True


# -- attacks by a registered voter -----------------------------------------------------------------


def test_copied_ciphertexts_resigned_by_another_voter_are_rejected(good):
    """Vote copying: the proofs name the victim's key image and cannot be made again."""
    members = RINGS[0]
    victim, copier = SECRETS[PUBLIC.index(members[0])], SECRETS[PUBLIC.index(members[1])]
    original = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, victim, RANKING)
    assert accepts(original)
    body = (original.ciphertexts, original.bit_proofs, original.triple_proofs)
    copy = sign_ballot(CONFIG, copier, RINGS, body)
    assert copy.ring_index == original.ring_index and copy.key_image != original.key_image
    assert signature_ok(copy) is True  # the copier's signature is genuine
    assert accepts(copy) is False
    # Claiming the victim's key image breaks the signature instead.
    stolen_image = replace(copy, signature=replace(copy.signature, key_image=original.key_image))
    assert accepts(stolen_image) is False
    # The copier cannot make proofs of their own: that takes the encryption randomness.
    made_up = tuple(cheat_simulate(ELECTION_KEY, ct, 0, 0, b"") for ct in original.ciphertexts)
    assert accepts(sign_ballot(CONFIG, copier, RINGS, (original.ciphertexts, made_up, made_up[:1]))) is False
    # Re-randomising the victim's ciphertexts (same votes, new look) does not help either.
    shifted = tuple(elgamal.rerandomize(ELECTION_KEY, ct)[0] for ct in original.ciphertexts)
    assert accepts(sign_ballot(CONFIG, copier, RINGS, (shifted, original.bit_proofs, original.triple_proofs))) is False
    # A voter from the other ring fares no better.
    stranger = SECRETS[PUBLIC.index(RINGS[1][0])]
    assert accepts(sign_ballot(CONFIG, stranger, RINGS, body)) is False


def test_proofs_cannot_move_between_positions():
    voter = SECRETS[0]
    # Bits (1, 1, 1): every ciphertext holds the same value, so only the context tells them apart.
    randomness = [random_scalar() for _ in range(3)]
    cts, bit_proofs, triple_proofs = prove_pattern(CONFIG, voter, (1, 1, 1), randomness)
    assert accepts(sign_ballot(CONFIG, voter, RINGS, (cts, bit_proofs, triple_proofs))) is True
    # Swap two ciphertexts together with their proofs.
    swapped = ((cts[1], cts[0], cts[2]), (bit_proofs[1], bit_proofs[0], bit_proofs[2]), triple_proofs)
    assert accepts(sign_ballot(CONFIG, voter, RINGS, swapped)) is False
    # Same ciphertext in two positions: the proof for position 0 does not serve position 1.
    doubled = ((cts[0], cts[0], cts[2]), (bit_proofs[0], bit_proofs[0], bit_proofs[2]), triple_proofs)
    assert accepts(sign_ballot(CONFIG, voter, RINGS, doubled)) is False


def test_proofs_made_for_another_key_image_or_election_are_rejected():
    voter = SECRETS[0]
    other_image = lsag.key_image(SECRETS[1], EID)
    for config, image in ((CONFIG, other_image), (OTHER, None)):
        cts, bit_proofs, triple_proofs = prove_pattern(config, voter, (1, 0, 0), image=image)
        assert accepts(sign_ballot(CONFIG, voter, RINGS, (cts, bit_proofs, triple_proofs))) is False


def test_bit_and_triple_proofs_use_different_contexts():
    """With n = 4 the triple (0, 1, 2) must not accept a proof made for triple (0, 1, 3)."""
    voter = SECRETS[0]
    image = lsag.key_image(voter, FOUR.election_id)
    bits = ranking_bits((0, 1, 2, 3), 4)
    randomness = [random_scalar() for _ in bits]
    cts, bit_proofs, triple_proofs = prove_pattern(FOUR, voter, bits, randomness)
    assert accepts(sign_ballot(FOUR, voter, FOUR_RINGS, (cts, bit_proofs, triple_proofs)), FOUR, FOUR_RINGS)
    # A genuine proof for the first triple's ciphertext, made under each wrong context in turn.
    ct = combined(cts, 4, (0, 1, 2))
    value, r = triple_witness(bits, randomness, 4, (0, 1, 2))
    for context in (
        triple_context(FOUR.election_id, image, 0, 1, 3),
        triple_context(FOUR.election_id, image, 0, 2, 1),
        bit_context(FOUR.election_id, image, 0, 1),
        tagged_hash("medivote/pairwise/bit", FOUR.election_id, image.to_bytes(), bytes([0, 1, 2])),
        tagged_hash("medivote/pairwise/triple", FOUR.election_id, bytes([0, 1, 2])),
        b"",
    ):
        wrong = bitproof.prove_in_set(ELECTION_KEY, ct, value, r, BIT, context)
        forged = sign_ballot(FOUR, voter, FOUR_RINGS, (cts, bit_proofs, (wrong,) + triple_proofs[1:]))
        assert accepts(forged, FOUR, FOUR_RINGS) is False


NOT_BITS = [((2, 1, 0), cheat) for cheat in CHEATS] + [
    ((-1, 0, 1), cheat_other_set),
    ((-1, 0, 1), cheat_shifted),
    ((1, 2, 1), cheat_other_set),
    ((0, -1, 0), cheat_truncated),
    ((0, -1, 0), cheat_simulate),
]


@pytest.mark.parametrize("bits,cheat", NOT_BITS)
def test_a_value_that_is_not_a_bit_is_rejected(bits, cheat):
    """x_01 = 2, x_12 = 0, x_02 = 1 passes the triple check (2 + 0 - 1 = 1): only the bit proof stops it."""
    voter = SECRETS[0]
    randomness = [random_scalar() for _ in bits]
    value, _ = triple_witness(bits, randomness, 3, (0, 1, 2))
    assert value in BIT, "the triple proof is honest; the cheat is in a bit proof"
    with pytest.raises(CryptoError):
        prove_pattern(CONFIG, voter, bits, randomness)
    ballot = sign_ballot(CONFIG, voter, RINGS, prove_pattern(CONFIG, voter, bits, randomness, cheat))
    assert signature_ok(ballot)
    triple_ct = combined(ballot.ciphertexts, 3, (0, 1, 2))
    context = triple_context(EID, ballot.key_image, 0, 1, 2)
    assert bitproof.verify_in_set(ELECTION_KEY, triple_ct, BIT, ballot.triple_proofs[0], context)
    assert accepts(ballot) is False


def test_missing_or_extra_proofs_are_rejected(good):
    """An empty batch of proofs verifies, so the counts are what makes the proofs mandatory."""
    voter = SECRETS[0]
    cts, bit_proofs, triple_proofs = good.ciphertexts, good.bit_proofs, good.triple_proofs
    for body in (
        (cts, bit_proofs, ()),
        (cts, (), triple_proofs),
        (cts, bit_proofs[:2], triple_proofs),
        (cts[:2], bit_proofs[:2], triple_proofs),
        (cts[:2], bit_proofs, triple_proofs),
        (cts + cts[:1], bit_proofs, triple_proofs),  # a ciphertext no proof speaks for
        ((), (), ()),
        (cts, bit_proofs, triple_proofs * 2),
        (cts + cts[:1], bit_proofs + bit_proofs[:1], triple_proofs),
        (cts, bit_proofs + bit_proofs[:1], triple_proofs),
    ):
        ballot = sign_ballot(CONFIG, voter, RINGS, body)
        assert signature_ok(ballot)
        assert accepts(ballot) is False
    # A cyclic vote with honest bit proofs and no triple proof at all.
    cyclic = prove_pattern(CONFIG, voter, (1, 0, 1), cheat=cheat_simulate)
    assert accepts(sign_ballot(CONFIG, voter, RINGS, (cyclic[0], cyclic[1], ()))) is False


def test_two_candidates_need_no_triple_proofs():
    config = make_config(2)
    rings = assign_rings(config.election_id, ROLL, config.ring_size)
    ballot = cast_pairwise_ballot(config, ELECTION_KEY, rings, SECRETS[0], (1, 0))
    assert ballot.triple_proofs == () and accepts(ballot, config, rings)
    # No triples, so no triple proofs: a spare (valid) proof in that list is not ignored.
    body = (ballot.ciphertexts, ballot.bit_proofs, ballot.bit_proofs[:1])
    assert accepts(sign_ballot(config, SECRETS[0], rings, body), config, rings) is False


def test_randomness_that_cancels_is_rejected_not_an_error():
    """r_01 + r_12 - r_02 = 0 puts the point at infinity into the triple ciphertext."""
    voter = SECRETS[0]
    r01, r12 = random_scalar(), random_scalar()
    randomness = [r01, (r01 + r12) % N, r12]  # order of pairs: (0,1) (0,2) (1,2)
    bits = (1, 1, 1)
    assert triple_witness(bits, randomness, 3, (0, 1, 2)) == (1, 0)
    with pytest.raises(CryptoError):
        prove_pattern(CONFIG, voter, bits, randomness)
    with pytest.raises(CryptoError):
        pairwise._encrypt_and_prove(ELECTION_KEY, EID, lsag.key_image(voter, EID), 3, bits, randomness)
    # By hand: honest ciphertexts and bit proofs, and the best triple proof there is (none).
    image = lsag.key_image(voter, EID)
    cts = tuple(elgamal.encrypt(ELECTION_KEY, bit, r)[0] for bit, r in zip(bits, randomness))
    bit_proofs = tuple(
        bitproof.prove_in_set(ELECTION_KEY, ct, bit, r, BIT, bit_context(EID, image, i, j))
        for (i, j), ct, bit, r in zip(pairs(3), cts, bits, randomness)
    )
    assert combined(cts, 3, (0, 1, 2)) == Ciphertext(INFINITY, G)
    made_up = SetMembershipProof(challenges=(1, 2), responses=(3, 4))
    ballot = sign_ballot(CONFIG, voter, RINGS, (cts, bit_proofs, (made_up,)))
    assert signature_ok(ballot)
    assert accepts(ballot) is False


def test_prover_needs_one_bit_and_one_randomness_per_pair():
    image = lsag.key_image(SECRETS[0], EID)
    three = [random_scalar() for _ in range(3)]
    cts, bit_proofs, triple_proofs = pairwise._encrypt_and_prove(ELECTION_KEY, EID, image, 3, (1, 0, 0), three)
    assert cts == tuple(elgamal.encrypt(ELECTION_KEY, bit, r)[0] for bit, r in zip((1, 0, 0), three))
    assert accepts(sign_ballot(CONFIG, SECRETS[0], RINGS, (cts, bit_proofs, triple_proofs)))
    for bits, randomness in (
        ((1, 0), None),
        ((1, 0, 0, 0), None),
        ((), None),
        ((1, 0, 0), three[:2]),
        ((1, 0, 0), three + three[:1]),
    ):
        with pytest.raises(CryptoError, match="per pair"):
            pairwise._encrypt_and_prove(ELECTION_KEY, EID, image, 3, bits, randomness)
    # Bits that are not bits, and bits that are not a ranking, have no proof.
    for bits in ((2, 1, 0), (1, 0, 1), (0, 1, 0)):
        with pytest.raises(CryptoError):
            pairwise._encrypt_and_prove(ELECTION_KEY, EID, image, 3, bits, three)


def test_cast_tries_again_when_a_proof_cannot_be_made(monkeypatch):
    real = pairwise._encrypt_and_prove
    calls = []

    def flaky(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise CryptoError("the point at infinity cannot be encoded")
        return real(*args, **kwargs)

    monkeypatch.setattr(pairwise, "_encrypt_and_prove", flaky)
    ballot = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], RANKING)
    assert len(calls) == 2 and accepts(ballot)

    def broken(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        raise CryptoError("never works")

    calls.clear()
    monkeypatch.setattr(pairwise, "_encrypt_and_prove", broken)
    with pytest.raises(ValidationError, match="could not build"):
        cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], RANKING)
    assert len(calls) == pairwise._MAX_ATTEMPTS


@pytest.mark.parametrize("ring_index", [-1, MAX_RING_INDEX + 1])
def test_ring_index_out_of_range_is_rejected(ring_index):
    voter = SECRETS[0]
    ring = RINGS[ring_of(RINGS, PUBLIC[0])]
    proofs = prove_pattern(CONFIG, voter, (1, 0, 0))
    ballot = sign_ballot(CONFIG, voter, RINGS, proofs, ring_index=ring_index)
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring, ballot) is False
    legal = sign_ballot(CONFIG, voter, RINGS, proofs, ring_index=MAX_RING_INDEX)
    assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring, legal) is True


def test_rings_the_election_cannot_have_are_rejected():
    voter = SECRETS[0]
    proofs = prove_pattern(CONFIG, voter, (1, 0, 0))
    for ring, expected in (([PUBLIC[0]], False), (ROLL, False), (ROLL[:4], True)):
        ballot = sign_ballot(CONFIG, voter, RINGS, proofs, ring=ring)
        assert lsag.verify(
            signing_digest(EID, 0, *proofs), ring, ballot.signature, EID
        ), "the signature itself is fine"
        assert verify_pairwise_ballot(CONFIG, ELECTION_KEY, ring, ballot) is expected


def test_cast_rejects_bad_arguments():
    for config in (RANKED, make_config(3, threshold=0), None, "config"):
        with pytest.raises(ValidationError):
            cast_pairwise_ballot(config, ELECTION_KEY, RINGS, SECRETS[0], RANKING)  # type: ignore[arg-type]
    for key in (INFINITY, None, ELECTION_KEY.to_bytes()):
        with pytest.raises(ValidationError, match="election key"):
            cast_pairwise_ballot(CONFIG, key, RINGS, SECRETS[0], RANKING)  # type: ignore[arg-type]
    for secret in (0, N, -1, True, "1", None):
        with pytest.raises(CryptoError):
            cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, secret, RANKING)  # type: ignore[arg-type]
    for rings in (None, [], [PUBLIC[0]], [[PUBLIC[0]]], [ROLL]):
        with pytest.raises(ValidationError):
            cast_pairwise_ballot(CONFIG, ELECTION_KEY, rings, SECRETS[0], RANKING)  # type: ignore[arg-type]


# -- brute force: exactly the rankings can be proven ---------------------------------------------------


class Bench:
    """One voter proving arbitrary bit patterns, with every reusable piece made once.

    A ciphertext and its bit proof depend only on the pair and the bit; a
    triple proof only on the triple and its three bits.  Caching them keeps an
    exhaustive run over all ``2**pairs`` patterns affordable.
    """

    def __init__(self, n: int) -> None:
        self.n = n
        self.config = make_config(n, ring_size=2)
        self.election_id = self.config.election_id
        self.voter = SECRETS[0]
        self.rings = assign_rings(self.election_id, PUBLIC[:2], 2)
        self.image = lsag.key_image(self.voter, self.election_id)
        self.where = {pair: index for index, pair in enumerate(pairs(n))}
        self.randomness = {(pair, bit): random_scalar() for pair in pairs(n) for bit in BIT}
        self.cts = {
            key: elgamal.encrypt(ELECTION_KEY, key[1], r)[0] for key, r in self.randomness.items()
        }
        self.bit_proofs = {
            (pair, bit): bitproof.prove_in_set(
                ELECTION_KEY, self.cts[pair, bit], bit, self.randomness[pair, bit], BIT,
                bit_context(self.election_id, self.image, *pair),
            )
            for pair, bit in self.randomness
        }
        self.triple_cache: dict[tuple[Any, ...], SetMembershipProof] = {}
        self.bit_proofs_checked = False

    def triple_statement(self, triple: tuple[int, int, int], bits: Sequence[int]) -> tuple[Ciphertext, int, int, bytes]:
        i, j, k = triple
        keys = [((i, j), bits[self.where[i, j]]), ((j, k), bits[self.where[j, k]]), ((i, k), bits[self.where[i, k]])]
        ct = self.cts[keys[0]] + self.cts[keys[1]] - self.cts[keys[2]]
        value = keys[0][1] + keys[1][1] - keys[2][1]
        r = (self.randomness[keys[0]] + self.randomness[keys[1]] - self.randomness[keys[2]]) % N
        return ct, value, r, triple_context(self.election_id, self.image, i, j, k)

    def honest_triple_proof(self, triple: tuple[int, int, int], bits: Sequence[int]) -> SetMembershipProof:
        """Raises CryptoError when the three bits form a cycle: there is nothing to prove."""
        ct, value, r, context = self.triple_statement(triple, bits)
        key = (triple, value, ct)
        if key not in self.triple_cache:
            self.triple_cache[key] = bitproof.prove_in_set(ELECTION_KEY, ct, value, r, BIT, context)
        return self.triple_cache[key]

    def ballot(self, bits: Sequence[int], cheat: Callable[..., SetMembershipProof] | None = None) -> PairwiseBallot:
        cts = tuple(self.cts[pair, bit] for pair, bit in zip(pairs(self.n), bits))
        bit_proofs = tuple(self.bit_proofs[pair, bit] for pair, bit in zip(pairs(self.n), bits))
        triple_proofs = []
        for triple in triples(self.n):
            try:
                triple_proofs.append(self.honest_triple_proof(triple, bits))
            except CryptoError:
                if cheat is None:
                    raise
                ct, value, r, context = self.triple_statement(triple, bits)
                triple_proofs.append(cheat(ELECTION_KEY, ct, value, r, context))
        return sign_ballot(self.config, self.voter, self.rings, (cts, bit_proofs, tuple(triple_proofs)))

    def accepts(self, ballot: PairwiseBallot) -> bool:
        return verify_pairwise_ballot(self.config, ELECTION_KEY, self.rings[ballot.ring_index], ballot)

    def bit_proofs_hold(self, ballot: PairwiseBallot) -> bool:
        """The ballot carries the cached bit proofs, each checked once (they do not depend on the pattern)."""
        if not self.bit_proofs_checked:
            assert all(
                bitproof.verify_in_set(
                    ELECTION_KEY, self.cts[pair, bit], BIT, proof, bit_context(self.election_id, self.image, *pair)
                )
                for (pair, bit), proof in self.bit_proofs.items()
            )
            self.bit_proofs_checked = True
        return all(
            ct is self.cts[pair, bit] and proof is self.bit_proofs[pair, bit]
            for pair, ct, proof in zip(pairs(self.n), ballot.ciphertexts, ballot.bit_proofs)
            for bit in (0 if ct is self.cts[pair, 0] else 1,)
        )


def _transplant(bench: Bench, bits: Sequence[int]) -> Callable[..., SetMembershipProof]:
    """The same voter's genuine proof for the same triple, taken from a ballot that is a ranking."""
    honest_bits = ranking_bits(tuple(range(bench.n)), bench.n)

    def cheat(key: Point, ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
        for triple in triples(bench.n):
            if bench.triple_statement(triple, bits)[3] == context:
                return bench.honest_triple_proof(triple, honest_bits)
        raise AssertionError("unknown triple")

    return cheat


def _brute_force(n: int, all_cheats: bool) -> None:
    bench = Bench(n)
    n_pairs = len(pairs(n))
    rankings = {ranking_bits(ranking, n) for ranking in itertools.permutations(range(n))}
    provable = 0
    for number, bits in enumerate(itertools.product(BIT, repeat=n_pairs)):
        if bits in rankings:
            # The honest prover succeeds, and the verifier agrees.
            ballot = bench.ballot(bits)
            assert bench.accepts(ballot) is True, bits
            provable += 1
            continue
        # A cyclic pattern: the honest prover has no proof...
        with pytest.raises(CryptoError):
            bench.ballot(bits)
        # ...and the cheater, who knows every bit and all the randomness, gets nowhere.
        cheats = CHEATS + (_transplant(bench, bits),)
        chosen = cheats if all_cheats else (cheats[number % len(cheats)],)
        for cheat in chosen:
            ballot = bench.ballot(bits, cheat)
            if cheat is chosen[0]:
                # Everything except the cyclic triples is in order: this is the only line of defence.
                assert signature_ok(ballot, bench.rings) and bench.bit_proofs_hold(ballot)
            assert bench.accepts(ballot) is False, (bits, cheat)
    assert provable == math.factorial(n) == len(rankings)
    assert 2**n_pairs - provable == {3: 2, 4: 40}[n]


def test_brute_force_three_candidates():
    """All 8 bit patterns: the 6 rankings verify, the 2 cycles cannot be made to."""
    _brute_force(3, all_cheats=True)


def test_brute_force_four_candidates():
    """All 64 bit patterns: the 24 rankings verify, the 40 others cannot be made to."""
    _brute_force(4, all_cheats=False)


@pytest.mark.slow
def test_brute_force_four_candidates_every_cheat():
    _brute_force(4, all_cheats=True)


# -- adding up -------------------------------------------------------------------------------------------


def _cast_all(config: ElectionConfig, key: Point, rankings: Sequence[Sequence[int]]) -> list[PairwiseBallot]:
    voters = [hash_to_scalar("test/pairwise/e2e", bytes([i])) for i in range(len(rankings))]
    rings = assign_rings(config.election_id, [base_mul(x) for x in voters], config.ring_size)
    ballots = []
    for voter, ranking in zip(voters, rankings):
        ballot = cast_pairwise_ballot(config, key, rings, voter, ranking)
        ballot = PairwiseBallot.from_obj(canonical_loads(canonical_bytes(ballot.to_obj())), config)
        assert verify_pairwise_ballot(config, key, rings[ballot.ring_index], ballot)
        ballots.append(ballot)
    assert len({ballot.key_image for ballot in ballots}) == len(ballots)
    return ballots


@pytest.fixture(scope="module")
def election() -> tuple[ElectionConfig, int, list[tuple[int, ...]], list[PairwiseBallot]]:
    """Nine voters, three candidates, a locally generated election key."""
    config = make_config(3, ring_size=4)
    secret = random_scalar()
    plain = [(0, 1, 2)] * 4 + [(2, 1, 0)] * 3 + [(1, 0, 2)] * 2
    return config, secret, plain, _cast_all(config, base_mul(secret), plain)


def test_add_ballots_sums_the_bits(election):
    config, secret, plain, ballots = election
    totals = add_ballots(config, ballots)
    assert isinstance(totals, tuple) and len(totals) == 3
    decrypted = [elgamal.decrypt(secret, total, len(ballots)) for total in totals]
    expected = [sum(ranking_bits(ranking, 3)[index] for ranking in plain) for index in range(3)]
    assert decrypted == expected == [4, 6, 6]
    # Any iterable, any order, any grouping.
    assert add_ballots(config, iter(ballots[::-1])) == totals
    partial = add_ballots(config, ballots[:4])
    rest = add_ballots(config, ballots[4:])
    assert tuple(a + b for a, b in zip(partial, rest)) == totals
    assert add_ballots(config, ballots[:1]) == ballots[0].ciphertexts


def test_add_ballots_with_no_ballots_gives_the_neutral_element(election):
    config, secret, _, ballots = election
    empty = add_ballots(config, [])
    assert empty == (Ciphertext(INFINITY, INFINITY),) * 3
    assert [elgamal.decrypt(secret, total, 0) for total in empty] == [0, 0, 0]
    assert tuple(a + b for a, b in zip(empty, ballots[0].ciphertexts)) == ballots[0].ciphertexts


def test_add_ballots_refuses_what_is_not_a_ballot_of_the_election(election):
    config, _, _, ballots = election
    first = ballots[0]
    with pytest.raises(ValidationError, match="same key image"):
        add_ballots(config, [first, ballots[1], first])
    with pytest.raises(ValidationError, match="same key image"):
        add_ballots(config, [first, replace(first, ciphertexts=ballots[1].ciphertexts)])
    foreign = cast_pairwise_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], RANKING)
    for bad in (
        foreign,
        None,
        first.to_obj(),
        replace(first, election_id=EID),
        replace(first, ciphertexts=first.ciphertexts[:2]),
        replace(first, ciphertexts=first.ciphertexts + first.ciphertexts[:1]),
        replace(first, ciphertexts=list(first.ciphertexts)),
        replace(first, ciphertexts=(None,) * 3),
        replace(first, ciphertexts=_with(first.ciphertexts, 0, Ciphertext(INFINITY, G))),
        replace(first, ciphertexts=_with(first.ciphertexts, 2, Ciphertext(G, INFINITY))),
        replace(first, signature=None),
        replace(first, signature=replace(first.signature, key_image=INFINITY)),
    ):
        with pytest.raises(ValidationError):
            add_ballots(config, [ballots[1], bad])  # type: ignore[list-item]
    for bad_config in (RANKED, None, make_config(3, threshold=0)):
        with pytest.raises(ValidationError):
            add_ballots(bad_config, ballots)  # type: ignore[arg-type]


def test_matrix_from_totals():
    assert matrix_from_totals(3, [4, 6, 6], 9) == [[0, 4, 6], [5, 0, 6], [3, 3, 0]]
    assert matrix_from_totals(2, [0], 0) == [[0, 0], [0, 0]]
    assert matrix_from_totals(2, (7,), 7) == [[0, 7], [0, 0]]
    matrix = matrix_from_totals(4, [1, 1, 1, 1, 1, 1], 1)
    assert matrix == [[0, 1, 1, 1], [0, 0, 1, 1], [0, 0, 0, 1], [0, 0, 0, 0]]
    assert all(isinstance(row, list) for row in matrix)


def test_matrix_from_totals_matches_the_tally_of_random_rankings():
    rng = random.Random(2026)  # test data only
    for n in (2, 3, 4, 5, 7, 10):
        orders = list(itertools.permutations(range(min(n, 6))))
        rankings = []
        for _ in range(rng.randrange(1, 30)):
            head = list(rng.choice(orders))
            tail = list(range(len(head), n))
            rng.shuffle(tail)
            rankings.append(tuple(head + tail))
        totals = [sum(ranking_bits(ranking, n)[index] for ranking in rankings) for index in range(len(pairs(n)))]
        assert matrix_from_totals(n, totals, len(rankings)) == pairwise_matrix(rankings, n)


@pytest.mark.parametrize(
    "n,totals,count",
    [
        (3, [4, 6], 9),  # a total missing
        (3, [4, 6, 6, 1], 9),  # one too many
        (3, [4, 6, 10], 9),  # more preferences than ballots
        (3, [4, 6, -1], 9),
        (3, [4, 6, True], 9),
        (3, [4, 6, "6"], 9),
        (3, [4, 6, None], 9),
        (3, [4, 6, 6.0], 9),
        (3, "466", 9),
        (3, None, 9),
        (3, {0: 4, 1: 6, 2: 6}, 9),
        (3, [4, 6, 6], -1),
        (3, [4, 6, 6], True),
        (3, [4, 6, 6], "9"),
        (3, [4, 6, 6], None),
        # True and False are not counts, even where 1 and 0 would be fine.
        (2, [1], True),
        (2, [0], False),
        (2, [True], 1),
        (2, [False], 0),
        (3, [0, 0, 0], 2**40 + 1),
        (1, [], 0),
        (65, [0] * 2080, 0),
        (True, [0], 1),
        ("3", [4, 6, 6], 9),
        # One ballot cannot say 0 > 1, 1 > 2 and 2 > 0: these are not sums of valid ballots.
        (3, [1, 0, 1], 1),
        (3, [0, 1, 0], 1),
        (3, [5, 0, 5], 5),
        (4, [9, 9, 9, 9, 0, 9], 9),
    ],
)
def test_matrix_from_totals_validates(n, totals, count):
    with pytest.raises(ValidationError):
        matrix_from_totals(n, totals, count)


# -- end to end ---------------------------------------------------------------------------------------------


def test_end_to_end_tally_matches_plain_rankings(election):
    config, secret, plain, ballots = election
    totals = [elgamal.decrypt(secret, total, len(ballots)) for total in add_ballots(config, ballots)]
    matrix = matrix_from_totals(3, totals, len(ballots))
    assert matrix == pairwise_matrix(plain, 3)
    seed = config.election_id
    for rule in ("ranked_pairs", "schulze", "minimax", "copeland", "borda"):
        from_chain = tally(rule, 3, pairwise=matrix, tie_seed=seed)
        assert from_chain.to_obj() == tally(rule, 3, pairwise=pairwise_matrix(plain, 3), tie_seed=seed).to_obj()
        direct = tally(rule, 3, rankings=plain, tie_seed=seed)
        assert from_chain.winner == direct.winner == 1
        assert from_chain.ranking == direct.ranking
        assert from_chain.pairwise == direct.pairwise
        assert from_chain.condorcet_winner == direct.condorcet_winner == 1
        assert from_chain.ballots == direct.ballots == 9
    assert tally(config.tally_rule, 3, pairwise=matrix, tie_seed=seed).winner == 1


def test_end_to_end_with_a_condorcet_cycle():
    """Four candidates, a cycle among the top three: no Condorcet winner, on the chain as in the clear."""
    config = make_config(4, ring_size=4, tally_rule="ranked_pairs")
    secret = random_scalar()
    plain = [(0, 1, 2, 3), (1, 2, 0, 3), (2, 0, 1, 3)]
    ballots = _cast_all(config, base_mul(secret), plain)
    totals = [elgamal.decrypt(secret, total, len(ballots)) for total in add_ballots(config, ballots)]
    assert totals == [2, 1, 3, 2, 3, 3]
    matrix = matrix_from_totals(4, totals, len(ballots))
    assert matrix == pairwise_matrix(plain, 4)
    seed = config.election_id
    for rule in ("ranked_pairs", "schulze", "minimax", "copeland", "borda"):
        from_chain = tally(rule, 4, pairwise=matrix, tie_seed=seed)
        direct = tally(rule, 4, rankings=plain, tie_seed=seed)
        assert (from_chain.winner, from_chain.ranking) == (direct.winner, direct.ranking)
        assert from_chain.condorcet_winner is None and direct.condorcet_winner is None


def test_totals_decrypt_with_what_trustees_reconstruct(election):
    """Each total's ``a`` component is the base the trustees multiply by the joint secret."""
    config, _, plain, _ = election
    params = threshold.DkgParams(threshold=2, n=3, context=config.election_id)
    joint, shares, verification_keys, _ = threshold.run_local_dkg(params)
    ballots = _cast_all(config, joint, plain[:3])
    totals = add_ballots(config, ballots)
    decrypted = []
    for position, total in enumerate(totals):
        context = tagged_hash("test/pairwise/decrypt", config.election_id, bytes([position]))
        partials = [threshold.partial_decrypt(index, shares[index - 1], total.a, context) for index in (2, 3)]
        assert all(
            threshold.verify_partial(verification_keys[p.index - 1], total.a, p, context) for p in partials
        )
        decrypted.append(dlog.solve(total.b - threshold.combine_partials(partials, 2), len(ballots)))
    assert matrix_from_totals(3, decrypted, 3) == pairwise_matrix(plain[:3], 3)


# -- ten candidates ---------------------------------------------------------------------------------------------


@pytest.mark.slow
def test_ten_candidates():
    """The largest ballot the mode allows: 45 bit proofs and 120 triple proofs."""
    config = make_config(10)
    rings = assign_rings(config.election_id, ROLL, config.ring_size)
    ranking = (7, 2, 9, 0, 4, 1, 8, 3, 6, 5)
    voter = SECRETS[0]
    ballot = cast_pairwise_ballot(config, ELECTION_KEY, rings, voter, ranking)
    assert len(ballot.ciphertexts) == len(ballot.bit_proofs) == 45 and len(ballot.triple_proofs) == 120
    encoded = canonical_bytes(ballot.to_obj())
    decoded = PairwiseBallot.from_obj(canonical_loads(encoded), config)
    assert decoded == ballot
    assert accepts(decoded, config, rings) is True
    assert tuple(elgamal.decrypt(ELECTION_SECRET, ct, 1) for ct in ballot.ciphertexts) == ranking_bits(ranking, 10)
    # Even signed by the largest ring an election can have, the ballot fits in a transaction.
    per_member = len(canonical_bytes(["00" * 32])) - 1  # one more response, with its comma
    assert len(encoded) + max_ring_members(256) * per_member < MAX_TX_BYTES // 2
    # The very last proof is the one that is wrong: the verifier still says no.
    last = ballot.triple_proofs[-1]
    reversed_last = replace(last, responses=last.responses[::-1])
    spoiled = replace(ballot, triple_proofs=ballot.triple_proofs[:-1] + (reversed_last,))
    assert accepts(resign(spoiled, voter, config, rings), config, rings) is False
    # And a cycle hidden among ten candidates (9 > 0 > 4 > 9) is found.
    bits = list(ranking_bits(ranking, 10))
    where = {pair: index for index, pair in enumerate(pairs(10))}
    bits[where[4, 9]] ^= 1
    assert not _consistent(bits, 10)
    cyclic = sign_ballot(config, voter, rings, prove_pattern(config, voter, bits, cheat=cheat_other_set))
    assert accepts(cyclic, config, rings) is False
