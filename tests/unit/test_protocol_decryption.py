import itertools
import random
from dataclasses import FrozenInstanceError, replace

import pytest

from medivote.codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import dlog, elgamal, kem, shamir, threshold
from medivote.crypto.group import G, INFINITY, N, Point, hash_to_point, multi_mul, random_scalar
from medivote.crypto.sigma import SigmaProof, challenge, dleq_prove, dleq_verify
from medivote.errors import CryptoError, ValidationError
from medivote.protocol import decryption
from medivote.protocol.decryption import (
    MAX_BATCH,
    MAX_POSITION,
    DecryptionBatch,
    batch_context,
    combine,
    make_batch,
    verify_batch,
)

EID = bytes(range(32))
OTHER_EID = bytes(range(1, 33))
BASES = [hash_to_point("test/decryption/base", bytes([k])) for k in range(6)]
NOT_INTS = [True, "1", 1.0, None]


class Keys:
    """A threshold key made with the crypto layer directly, secrets kept for checking."""

    def __init__(self, t: int, n: int) -> None:
        self.t, self.n = t, n
        params = threshold.DkgParams(t, n, b"test/decryption")
        self.indices = list(range(1, n + 1))
        polynomials = [[random_scalar() for _ in range(t)] for _ in self.indices]
        dealers = [threshold.DkgDealer(params, i, p) for i, p in zip(self.indices, polynomials)]
        commitments = [dealer.commitment for dealer in dealers]
        self.shares = {
            j: threshold.final_share([dealer.share_for(j) for dealer in dealers]) for j in self.indices
        }
        self.vks = {j: threshold.verification_key(commitments, j) for j in self.indices}
        self.joint = threshold.joint_public_key(commitments)
        # The joint secret, from the dealers' constant terms: no trustee ever holds it.
        self.secret = sum(p[0] for p in polynomials) % N

    def batch(self, trustee, bases=BASES, first=0, eid=EID):
        return make_batch(eid, trustee, self.shares[trustee], first, bases)


@pytest.fixture(scope="module", params=[(1, 1), (2, 3), (3, 5)], ids=lambda p: f"{p[0]}-of-{p[1]}")
def keys(request):
    return Keys(*request.param)


@pytest.fixture(scope="module")
def k23():
    return Keys(2, 3)


@pytest.fixture(scope="module")
def batch23(k23):
    """Trustee 2's honest batch for BASES at position 40."""
    return k23.batch(2, first=40)


def _forge(eid, trustee, share, first, bases, points, coefficient=None):
    """What a cheating trustee can do: any points, with a proof that is honest for the
    combined base.  ``coefficient`` replaces the hash-derived coefficients (to show what
    they are for)."""
    context = batch_context(eid, trustee, first)
    seed = decryption._statement(context, G * share, bases, points)
    rho = coefficient or decryption._coefficient
    combined = multi_mul((rho(seed, k), base) for k, base in enumerate(bases))
    proof = dleq_prove(share, G, combined, decryption._proof_context(context, seed))
    return DecryptionBatch(trustee, first, tuple(points), proof)


# -- honest batches -------------------------------------------------------------


def test_honest_batches_verify_for_every_trustee(keys):
    for trustee in keys.indices:
        batch = keys.batch(trustee, first=3)
        assert batch.trustee == trustee and batch.first_position == 3
        assert isinstance(batch.points, tuple) and len(batch.points) == len(BASES)
        assert batch.points == tuple(base * keys.shares[trustee] for base in BASES)
        assert verify_batch(EID, keys.vks[trustee], BASES, batch)
        assert verify_batch(EID, keys.vks[trustee], tuple(BASES), batch)


@pytest.mark.parametrize("size", [1, 2, 5])
def test_batches_of_several_sizes_and_positions_verify(k23, size):
    for first in (0, 1, 2**40, MAX_POSITION - size + 1):
        batch = k23.batch(1, BASES[:size], first)
        assert verify_batch(EID, k23.vks[1], BASES[:size], batch)


def test_a_batch_is_one_proof_whatever_its_size(k23):
    small, large = k23.batch(1, BASES[:1]), k23.batch(1, BASES)
    assert isinstance(small.proof, SigmaProof) and isinstance(large.proof, SigmaProof)
    assert len(canonical_bytes(small.proof.to_dict())) == len(canonical_bytes(large.proof.to_dict()))


def test_proofs_are_randomised_but_points_are_not(k23):
    one, two = k23.batch(1), k23.batch(1)
    assert one.points == two.points and one.proof != two.proof
    assert verify_batch(EID, k23.vks[1], BASES, one) and verify_batch(EID, k23.vks[1], BASES, two)


def test_repeated_bases_and_the_generator_are_fine(k23):
    bases = [BASES[0], BASES[0], G, BASES[1], G]
    batch = k23.batch(3, bases)
    assert batch.points[0] == batch.points[1] and batch.points[2] == k23.vks[3]
    assert verify_batch(EID, k23.vks[3], bases, batch)


def test_the_proof_is_the_documented_construction(k23, batch23):
    """Verify a batch from the specification alone: codec hashes and the sigma layer."""
    points, key = batch23.points, k23.vks[2]
    context = tagged_hash("medivote/decryption/context", EID, bytes([2]), (40).to_bytes(8, "big"))
    assert context == batch_context(EID, 2, 40)
    seed = tagged_hash(
        "medivote/decryption/statement",
        context,
        key.to_bytes(),
        len(BASES).to_bytes(4, "big"),
        *(base.to_bytes() for base in BASES),
        *(point.to_bytes() for point in points),
    )
    rhos = [
        challenge("decryption/batch-coefficient", seed, k.to_bytes(4, "big"), bytes(4))
        for k in range(len(BASES))
    ]
    assert all(0 < rho < N for rho in rhos) and len(set(rhos)) == len(rhos)
    b_star = multi_mul(zip(rhos, BASES))
    d_star = multi_mul(zip(rhos, points))
    assert d_star == b_star * k23.shares[2]
    proof_context = tagged_hash("medivote/decryption/proof", context, seed)
    assert dleq_verify(G, key, b_star, d_star, batch23.proof, proof_context)
    # each binding of the proof's own context matters
    assert not dleq_verify(G, key, b_star, d_star, batch23.proof, tagged_hash("medivote/decryption/proof", seed))
    assert not dleq_verify(G, key, b_star, d_star, batch23.proof, tagged_hash("medivote/decryption/proof", context))


def test_batch_is_immutable(batch23):
    with pytest.raises(FrozenInstanceError):
        batch23.trustee = 1  # type: ignore[misc]


@pytest.mark.slow
def test_a_full_batch_verifies_and_one_wrong_point_in_it_fails(k23):
    bases = [hash_to_point("test/decryption/full", k.to_bytes(2, "big")) for k in range(MAX_BATCH)]
    batch = k23.batch(1, bases, first=1000)
    assert verify_batch(EID, k23.vks[1], bases, batch)
    points = list(batch.points)
    points[MAX_BATCH - 1] = points[MAX_BATCH - 1] + G
    assert not verify_batch(EID, k23.vks[1], bases, replace(batch, points=tuple(points)))


# -- wrong points ---------------------------------------------------------------


@pytest.mark.parametrize("position", range(len(BASES)))
def test_one_wrong_point_anywhere_fails(k23, batch23, position):
    points = list(batch23.points)
    points[position] = points[position] + G
    assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, points=tuple(points)))


@pytest.mark.parametrize("position", [0, 3, len(BASES) - 1])
def test_a_point_made_with_another_share_fails(k23, batch23, position):
    points = list(batch23.points)
    points[position] = BASES[position] * k23.shares[1]
    assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, points=tuple(points)))


def test_swapped_duplicated_negated_points_fail(k23, batch23):
    points = list(batch23.points)
    swapped = [points[1], points[0]] + points[2:]
    duplicated = [points[0], points[0]] + points[2:]
    negated = [-points[0]] + points[1:]
    for bad in (swapped, duplicated, negated, points[::-1]):
        assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, points=tuple(bad)))


def test_a_cheater_who_reproves_for_its_wrong_points_still_fails(k23):
    """The strongest cheater knows the share and builds the proof for its own points."""
    share = k23.shares[2]
    honest = [base * share for base in BASES]
    assert verify_batch(EID, k23.vks[2], BASES, _forge(EID, 2, share, 40, BASES, honest))
    for position in range(len(BASES)):
        wrong = list(honest)
        wrong[position] = wrong[position] + BASES[position]
        assert not verify_batch(EID, k23.vks[2], BASES, _forge(EID, 2, share, 40, BASES, wrong))


def test_errors_that_cancel_in_a_plain_sum_are_caught_by_the_random_coefficients(k23, monkeypatch):
    """D_0 + E and D_1 - E have the right *sum*; only unpredictable coefficients expose them."""
    share = k23.shares[2]
    wrong = [base * share for base in BASES]
    wrong[0], wrong[1] = wrong[0] + G, wrong[1] - G
    assert not verify_batch(EID, k23.vks[2], BASES, _forge(EID, 2, share, 40, BASES, wrong))
    # With all coefficients equal the same cheat goes through: this is what they are for.
    constant = lambda seed, k: 1  # noqa: E731
    cheat = _forge(EID, 2, share, 40, BASES, wrong, coefficient=constant)
    monkeypatch.setattr(decryption, "_coefficient", constant)
    assert verify_batch(EID, k23.vks[2], BASES, cheat)


def test_coefficients_depend_on_every_part_of_the_statement(k23, batch23):
    context = batch_context(EID, 2, 40)
    reference = decryption._statement(context, k23.vks[2], BASES, batch23.points)
    moved = list(batch23.points)
    moved[-1] = moved[-1] + G
    others = [
        decryption._statement(batch_context(EID, 2, 41), k23.vks[2], BASES, batch23.points),
        decryption._statement(context, k23.vks[1], BASES, batch23.points),
        decryption._statement(context, k23.vks[2], BASES[::-1], batch23.points),
        decryption._statement(context, k23.vks[2], BASES, moved),
        decryption._statement(context, k23.vks[2], BASES[:-1], batch23.points[:-1]),
        # one point moved from the points to the bases: the count separates the two lists
        decryption._statement(
            context, k23.vks[2], BASES + [batch23.points[0]], batch23.points[1:]
        ),
    ]
    assert len({reference, *others}) == len(others) + 1
    assert decryption._coefficient(reference, 0) != decryption._coefficient(reference, 1)
    assert decryption._coefficient(reference, 0) != decryption._coefficient(others[0], 0)


def test_a_zero_coefficient_is_never_used(monkeypatch):
    calls = []
    real = decryption.challenge

    def first_try_is_zero(tag, *parts):
        calls.append(parts)
        return 0 if parts[-1] == bytes(4) else real(tag, *parts)

    monkeypatch.setattr(decryption, "challenge", first_try_is_zero)
    rho = decryption._coefficient(b"seed", 3)
    assert rho != 0 and len(calls) == 2
    assert calls[0][:2] == calls[1][:2] == (b"seed", (3).to_bytes(4, "big"))
    assert rho == real("decryption/batch-coefficient", b"seed", (3).to_bytes(4, "big"), (1).to_bytes(4, "big"))


def test_a_combination_that_cancels_is_refused(k23, monkeypatch):
    """If the combined base were the identity the proof would say nothing about the points."""
    monkeypatch.setattr(decryption, "_coefficient", lambda seed, k: 1)
    bases = [BASES[0], -BASES[0]]
    with pytest.raises(CryptoError, match="degenerate batch"):
        k23.batch(1, bases)
    anything = (BASES[1], BASES[1])  # combined point: 2 * BASES[1], combined base: identity
    for proof in (SigmaProof(0, 0), SigmaProof(1, 1)):
        assert not verify_batch(EID, k23.vks[1], bases, DecryptionBatch(1, 0, anything, proof))


# -- wrong key, trustee, offset, election, bases ----------------------------------


def test_wrong_verification_key_fails(k23, batch23):
    for key in (k23.vks[1], k23.vks[3], k23.joint, G, -k23.vks[2]):
        assert not verify_batch(EID, key, BASES, batch23)


def test_wrong_trustee_label_fails_under_either_key(k23, batch23):
    for trustee in (1, 3):
        relabelled = replace(batch23, trustee=trustee)
        assert not verify_batch(EID, k23.vks[2], BASES, relabelled)
        assert not verify_batch(EID, k23.vks[trustee], BASES, relabelled)


def test_a_trustee_cannot_pass_off_its_points_under_another_index(k23):
    """Trustee 2 proves honestly with its own share but labels the batch as trustee 1."""
    mislabelled = make_batch(EID, 1, k23.shares[2], 0, BASES)
    assert verify_batch(EID, k23.vks[2], BASES, mislabelled)  # why the key must be looked up by index
    assert not verify_batch(EID, k23.vks[1], BASES, mislabelled)


def test_wrong_offset_fails(k23, batch23):
    for first in (0, 39, 41, 40 + len(BASES)):
        assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, first_position=first))


def test_wrong_election_fails(k23, batch23):
    assert not verify_batch(OTHER_EID, k23.vks[2], BASES, batch23)
    assert not verify_batch(EID + b"\x00", k23.vks[2], BASES, batch23)
    assert not verify_batch(EID[:-1], k23.vks[2], BASES, batch23)


def test_reordered_or_different_bases_fail(k23, batch23):
    swapped = [BASES[1], BASES[0]] + BASES[2:]
    rotated = BASES[1:] + BASES[:1]
    replaced = BASES[:-1] + [hash_to_point("test/decryption/other")]
    for bases in (swapped, rotated, BASES[::-1], replaced):
        assert not verify_batch(EID, k23.vks[2], bases, batch23)


def test_bases_and_points_reordered_together_need_a_new_proof(k23, batch23):
    """The same pairs in another order are a different statement at these positions."""
    order = [1, 0, 2, 3, 4, 5]
    bases = [BASES[k] for k in order]
    points = tuple(batch23.points[k] for k in order)
    assert not verify_batch(EID, k23.vks[2], bases, replace(batch23, points=points))


def test_count_mismatch_fails(k23, batch23):
    assert not verify_batch(EID, k23.vks[2], BASES[:-1], batch23)
    assert not verify_batch(EID, k23.vks[2], BASES + [BASES[0]], batch23)
    assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, points=batch23.points[:-1]))
    longer = batch23.points + (batch23.points[0],)
    assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, points=longer))
    assert not verify_batch(EID, k23.vks[2], BASES[:-1], replace(batch23, points=batch23.points[:-1]))


def test_a_proof_cannot_be_moved_between_batches(k23, batch23):
    other = k23.batch(2, BASES[:3], first=40)
    assert not verify_batch(EID, k23.vks[2], BASES[:3], replace(other, proof=batch23.proof))
    assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, proof=other.proof))
    same_bases_elsewhere = k23.batch(2, BASES, first=46)
    assert same_bases_elsewhere.points == batch23.points
    assert not verify_batch(
        EID, k23.vks[2], BASES, replace(batch23, proof=same_bases_elsewhere.proof)
    )


def test_tampered_proof_fails(k23, batch23):
    c, s = batch23.proof.c, batch23.proof.s
    bad = [
        SigmaProof((c + 1) % N, s),
        SigmaProof(c, (s + 1) % N),
        SigmaProof(s, c),
        SigmaProof(0, 0),
        SigmaProof(c, 0),
        SigmaProof(0, s),
        SigmaProof(c + N, s),
        SigmaProof(c, s + N),
        SigmaProof(-c, s),
    ]
    for proof in bad:
        assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, proof=proof))


# -- rejections -------------------------------------------------------------------


def test_empty_and_oversized_batches_are_rejected(k23, batch23):
    with pytest.raises(CryptoError):
        make_batch(EID, 1, k23.shares[1], 0, [])
    with pytest.raises(CryptoError):
        make_batch(EID, 1, k23.shares[1], 0, [BASES[0]] * (MAX_BATCH + 1))
    assert MAX_BATCH == 512
    assert not verify_batch(EID, k23.vks[2], [], replace(batch23, points=()))
    too_many = (batch23.points[0],) * (MAX_BATCH + 1)
    assert not verify_batch(
        EID, k23.vks[2], [BASES[0]] * (MAX_BATCH + 1), replace(batch23, points=too_many)
    )


def test_unusable_batches_are_refused_before_any_arithmetic(k23, batch23, monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("arithmetic on a batch that should have been refused")

    monkeypatch.setattr(decryption, "multi_mul", boom)
    monkeypatch.setattr(decryption, "dleq_verify", boom)
    vk = k23.vks[2]
    # too large
    too_many = (batch23.points[0],) * (MAX_BATCH + 1)
    assert not verify_batch(EID, vk, [BASES[0]] * (MAX_BATCH + 1), replace(batch23, points=too_many))
    with pytest.raises(CryptoError):
        make_batch(EID, 1, k23.shares[1], 0, [BASES[0]] * (MAX_BATCH + 1))
    # empty
    assert not verify_batch(EID, vk, [], replace(batch23, points=()))
    with pytest.raises(CryptoError):
        make_batch(EID, 1, k23.shares[1], 0, [])
    # one point too many or too few for the bases
    assert not verify_batch(EID, vk, BASES[:-1], batch23)
    assert not verify_batch(EID, vk, BASES, replace(batch23, points=batch23.points[:-1]))
    # a proof that is not two scalars below the group order
    c, s = batch23.proof.c, batch23.proof.s
    for proof in (SigmaProof(N, s), SigmaProof(c, N), SigmaProof(-1, s), SigmaProof(c, -1), SigmaProof(True, s), SigmaProof(c, "s"), None):
        assert not verify_batch(EID, vk, BASES, replace(batch23, proof=proof))
    with pytest.raises(AssertionError):
        verify_batch(EID, vk, BASES, batch23)  # a usable batch does reach the arithmetic


def test_a_surplus_point_is_not_accepted_on_the_strength_of_the_others(k23):
    """One point more than there are bases: the proof covers the first ones only."""
    share = k23.shares[2]
    bases = BASES[:-1]
    honest = [base * share for base in bases]
    padded = _forge(EID, 2, share, 40, bases, honest + [G])
    assert not verify_batch(EID, k23.vks[2], bases, padded)
    assert verify_batch(EID, k23.vks[2], bases, _forge(EID, 2, share, 40, bases, honest))


def test_identity_bases_and_points_are_rejected(k23, batch23):
    for position in (0, len(BASES) - 1):
        bases = list(BASES)
        bases[position] = INFINITY
        with pytest.raises(CryptoError):
            make_batch(EID, 2, k23.shares[2], 40, bases)
        assert not verify_batch(EID, k23.vks[2], bases, batch23)
        points = list(batch23.points)
        points[position] = INFINITY
        assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, points=tuple(points)))
    assert not verify_batch(EID, INFINITY, BASES, batch23)


def test_an_all_identity_batch_does_not_verify_with_a_trivial_proof(k23):
    """share = 0 would make every point the identity; neither side accepts it."""
    with pytest.raises(CryptoError, match="share must be"):
        make_batch(EID, 1, 0, 0, BASES)
    points = (INFINITY,) * len(BASES)
    for proof in (SigmaProof(0, 0), SigmaProof(1, 0)):
        assert not verify_batch(EID, k23.vks[1], BASES, DecryptionBatch(1, 0, points, proof))
        assert not verify_batch(EID, INFINITY, BASES, DecryptionBatch(1, 0, points, proof))


@pytest.mark.parametrize("share", [0, N, N + 1, -1, *NOT_INTS])
def test_make_batch_rejects_bad_shares(share):
    with pytest.raises(CryptoError, match="share must be"):
        make_batch(EID, 1, share, 0, BASES[:1])


@pytest.mark.parametrize("trustee", [0, 256, -1, *NOT_INTS])
def test_bad_trustee_index_is_rejected(k23, batch23, trustee):
    with pytest.raises(CryptoError):
        batch_context(EID, trustee, 0)
    with pytest.raises(CryptoError):
        make_batch(EID, trustee, k23.shares[1], 0, BASES[:1])
    assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, trustee=trustee))


@pytest.mark.parametrize("first", [-1, MAX_POSITION + 1, 2**64, *NOT_INTS])
def test_bad_first_position_is_rejected(k23, batch23, first):
    with pytest.raises(CryptoError):
        batch_context(EID, 1, first)
    with pytest.raises(CryptoError):
        make_batch(EID, 1, k23.shares[1], first, BASES[:1])
    assert not verify_batch(EID, k23.vks[2], BASES, replace(batch23, first_position=first))


def test_positions_must_not_run_past_the_largest_position(k23):
    assert MAX_POSITION == MAX_SAFE_INT
    with pytest.raises(CryptoError):
        make_batch(EID, 1, k23.shares[1], MAX_POSITION, BASES[:2])
    forged = _forge(EID, 1, k23.shares[1], MAX_POSITION, BASES[:2], [b * k23.shares[1] for b in BASES[:2]])
    assert not verify_batch(EID, k23.vks[1], BASES[:2], forged)
    with pytest.raises(ValidationError):
        DecryptionBatch.from_obj(forged.to_obj())
    last = make_batch(EID, 1, k23.shares[1], MAX_POSITION, BASES[:1])
    assert verify_batch(EID, k23.vks[1], BASES[:1], last)
    assert DecryptionBatch.from_obj(last.to_obj()) == last


@pytest.mark.parametrize("eid", [b"", bytes(129), "election", bytearray(b"election"), None, 7])
def test_bad_election_id_is_rejected(k23, batch23, eid):
    with pytest.raises(CryptoError):
        batch_context(eid, 1, 0)
    with pytest.raises(CryptoError):
        make_batch(eid, 1, k23.shares[1], 0, BASES[:1])
    assert not verify_batch(eid, k23.vks[2], BASES, batch23)


def test_make_batch_rejects_bases_that_are_not_a_list_of_points(k23):
    for bases in (None, "bases", iter(BASES), {0: BASES[0]}, [BASES[0], None], [BASES[0].to_bytes()]):
        with pytest.raises(CryptoError):
            make_batch(EID, 1, k23.shares[1], 0, bases)


def test_batch_context_is_unique_per_election_trustee_and_position():
    contexts = {
        batch_context(eid, trustee, first)
        for eid in (EID, OTHER_EID, b"e")
        for trustee in (1, 2, 255)
        for first in (0, 1, 256, MAX_POSITION)
    }
    assert len(contexts) == 36 and all(len(c) == 32 for c in contexts)
    assert batch_context(EID, 1, 0) == batch_context(EID, 1, 0)


def test_verify_batch_returns_false_and_never_raises_on_hostile_input(k23, batch23):
    vk = k23.vks[2]
    junk = [None, 0, 1, True, "x", b"x", 1.5, [], (), {}, INFINITY, G, object()]
    for value in junk:
        assert verify_batch(EID, vk, BASES, value) is False
        assert verify_batch(EID, value, BASES, batch23) is False
        assert verify_batch(EID, vk, value, batch23) is False
        assert verify_batch(value, vk, BASES, batch23) is False
        for field in ("trustee", "first_position", "points", "proof"):
            if field == "proof" and isinstance(value, SigmaProof):
                continue
            assert verify_batch(EID, vk, BASES, replace(batch23, **{field: value})) is False
    assert verify_batch(EID, vk, BASES, replace(batch23, points=list(batch23.points))) is False
    assert verify_batch(EID, vk, [BASES[0], None], replace(batch23, points=batch23.points[:2])) is False
    for proof in (SigmaProof(True, 1), SigmaProof("1", 1), SigmaProof(1, None), SigmaProof(1.0, 2)):
        assert verify_batch(EID, vk, BASES, replace(batch23, proof=proof)) is False


def test_fuzzed_batches_never_verify_and_never_raise(k23, batch23):
    rng = random.Random(20240607)
    pool = list(batch23.points) + BASES + [G, k23.vks[2], INFINITY]
    for _ in range(40):
        count = rng.randrange(0, 8)
        points = tuple(rng.choice(pool) for _ in range(count))
        bases = [rng.choice(pool) for _ in range(rng.choice([count, count, len(BASES)]))]
        batch = DecryptionBatch(
            trustee=rng.choice([0, 1, 2, 3, 255, 256]),
            first_position=rng.choice([0, 40, -1, MAX_POSITION]),
            points=points,
            proof=rng.choice([batch23.proof, SigmaProof(rng.randrange(N), rng.randrange(N))]),
        )
        if batch == batch23 and bases == BASES:
            continue
        assert verify_batch(EID, k23.vks[2], bases, batch) is False


# -- encoding ---------------------------------------------------------------------


def test_encode_decode_round_trip(k23, batch23):
    obj = batch23.to_obj()
    assert set(obj) == {"first_position", "points", "proof", "trustee"}
    assert obj["trustee"] == 2 and obj["first_position"] == 40
    assert obj["points"] == [point.to_hex() for point in batch23.points]
    decoded = DecryptionBatch.from_obj(canonical_loads(canonical_bytes(obj)))
    assert decoded == batch23 and isinstance(decoded.points, tuple)
    assert verify_batch(EID, k23.vks[2], BASES, decoded)
    assert canonical_bytes(decoded.to_obj()) == canonical_bytes(obj)


def test_a_full_batch_fits_in_a_transaction(batch23):
    full = replace(batch23, points=(batch23.points[0],) * MAX_BATCH, first_position=MAX_POSITION - MAX_BATCH)
    encoded = canonical_bytes(full.to_obj())
    assert len(encoded) < 40_000  # chain.tx.MAX_TX_BYTES is 262144
    assert DecryptionBatch.from_obj(canonical_loads(encoded)) == full


def _mutations(obj):
    point, proof = obj["points"][0], obj["proof"]
    yield "not a dict", [obj]
    yield "none", None
    yield "missing trustee", {k: v for k, v in obj.items() if k != "trustee"}
    yield "missing points", {k: v for k, v in obj.items() if k != "points"}
    yield "missing proof", {k: v for k, v in obj.items() if k != "proof"}
    yield "missing first_position", {k: v for k, v in obj.items() if k != "first_position"}
    yield "extra key", {**obj, "extra": 1}
    for bad in (0, 256, -1, True, "2", 2.0, None):
        yield f"trustee {bad!r}", {**obj, "trustee": bad}
    for bad in (-1, MAX_POSITION + 1, MAX_POSITION, True, "40", 40.0, None):
        yield f"first_position {bad!r}", {**obj, "first_position": bad}
    yield "points empty", {**obj, "points": []}
    yield "points too many", {**obj, "points": [point] * (MAX_BATCH + 1)}
    yield "points a tuple", {**obj, "points": tuple(obj["points"])}
    yield "points a string", {**obj, "points": point}
    yield "points a dict", {**obj, "points": {"0": point}}
    yield "point upper case", {**obj, "points": [point.upper()] + obj["points"][1:]}
    yield "point too short", {**obj, "points": [point[:-2]] + obj["points"][1:]}
    yield "point not on curve", {**obj, "points": ["02" + "00" * 31 + "05"] + obj["points"][1:]}
    yield "point bad prefix", {**obj, "points": ["04" + point[2:]] + obj["points"][1:]}
    yield "point is bytes", {**obj, "points": [bytes.fromhex(point)] + obj["points"][1:]}
    yield "point is none", {**obj, "points": [None] + obj["points"][1:]}
    yield "proof none", {**obj, "proof": None}
    yield "proof a list", {**obj, "proof": [proof["c"], proof["s"]]}
    yield "proof missing s", {**obj, "proof": {"c": proof["c"]}}
    yield "proof extra", {**obj, "proof": {**proof, "x": proof["c"]}}
    yield "proof c short", {**obj, "proof": {**proof, "c": proof["c"][2:]}}
    yield "proof s too large", {**obj, "proof": {**proof, "s": "ff" * 32}}
    yield "proof c an int", {**obj, "proof": {**proof, "c": 5}}
    yield "proof upper case", {**obj, "proof": {**proof, "c": "AB" * 32}}


def test_from_obj_is_strict(batch23):
    obj = batch23.to_obj()
    assert DecryptionBatch.from_obj(obj) == batch23
    seen = 0
    for name, bad in _mutations(obj):
        try:
            DecryptionBatch.from_obj(bad)
        except ValidationError:
            seen += 1
        else:
            pytest.fail(f"from_obj accepted: {name}")
    assert seen >= 40
    assert DecryptionBatch.from_obj(obj) == batch23  # the mutations did not touch the original


def test_from_obj_accepts_the_size_limits(batch23):
    obj = batch23.to_obj()
    assert len(DecryptionBatch.from_obj({**obj, "points": [obj["points"][0]] * MAX_BATCH}).points) == MAX_BATCH
    assert len(DecryptionBatch.from_obj({**obj, "points": obj["points"][:1]}).points) == 1
    assert DecryptionBatch.from_obj({**obj, "trustee": 255, "first_position": 0}).trustee == 255
    top = DecryptionBatch.from_obj({**obj, "first_position": MAX_POSITION - len(BASES) + 1})
    assert top.first_position + len(top.points) - 1 == MAX_POSITION


def test_decoding_does_not_imply_validity(k23, batch23):
    obj = batch23.to_obj()
    obj["points"][0], obj["points"][1] = obj["points"][1], obj["points"][0]
    decoded = DecryptionBatch.from_obj(obj)
    assert not verify_batch(EID, k23.vks[2], BASES, decoded)


def test_to_obj_refuses_a_batch_that_has_no_encoding(batch23):
    with pytest.raises(CryptoError):
        replace(batch23, points=(INFINITY,)).to_obj()
    with pytest.raises(CryptoError):
        replace(batch23, proof=SigmaProof(N, 1)).to_obj()


# -- combine ----------------------------------------------------------------------


def test_every_threshold_subset_combines_to_the_joint_secret_times_each_base(keys):
    batches = {trustee: keys.batch(trustee) for trustee in keys.indices}
    for trustee, batch in batches.items():
        assert verify_batch(EID, keys.vks[trustee], BASES, batch)
    expected = [base * keys.secret for base in BASES]
    assert G * keys.secret == keys.joint
    for subset in itertools.combinations(keys.indices, keys.t):
        combined = combine(keys.t, {trustee: batches[trustee].points for trustee in subset})
        assert combined == expected
    everyone = combine(keys.t, {trustee: batch.points for trustee, batch in batches.items()})
    assert everyone == expected and isinstance(everyone, list)


def test_combine_accepts_lists_and_tuples_and_any_mapping_order(k23):
    points = {trustee: [base * k23.shares[trustee] for base in BASES] for trustee in k23.indices}
    expected = [base * k23.secret for base in BASES]
    assert combine(2, {3: points[3], 1: tuple(points[1])}) == expected
    assert combine(2, {1: points[1], 3: points[3]}) == expected


def test_combine_uses_exactly_the_lowest_threshold_indices(k23):
    points = {trustee: [base * k23.shares[trustee] for base in BASES] for trustee in k23.indices}
    expected = [base * k23.secret for base in BASES]
    junk = [G] * len(BASES)
    assert combine(2, {1: points[1], 2: points[2], 3: junk}) == expected
    assert combine(2, {1: points[1], 2: junk, 3: points[3]}) != expected
    assert combine(2, {1: junk, 2: points[2], 3: points[3]}) != expected


def test_fewer_than_threshold_trustees_cannot_combine(keys):
    points = {trustee: [base * keys.shares[trustee] for base in BASES] for trustee in keys.indices}
    expected = [base * keys.secret for base in BASES]
    for size in range(keys.t):
        for subset in itertools.combinations(keys.indices, size):
            with pytest.raises(CryptoError):
                combine(keys.t, {trustee: points[trustee] for trustee in subset})
            if size:
                # and pretending the threshold is lower gives an unrelated point, not the secret's
                lowered = combine(size, {trustee: points[trustee] for trustee in subset})
                assert all(got != want for got, want in zip(lowered, expected))


def test_a_single_wrong_point_changes_only_that_position(k23):
    points = {trustee: [base * k23.shares[trustee] for base in BASES] for trustee in (1, 2)}
    expected = [base * k23.secret for base in BASES]
    points[2][3] = points[2][3] + G
    combined = combine(2, points)
    assert [got == want for got, want in zip(combined, expected)] == [True, True, True, False, True, True]


def test_combine_weights_are_the_lagrange_coefficients(k23):
    points = {trustee: [BASES[0] * k23.shares[trustee]] for trustee in (2, 3)}
    by_hand = multi_mul(
        (shamir.lagrange_coefficient(trustee, [2, 3]), points[trustee][0]) for trustee in (2, 3)
    )
    assert combine(2, points) == [by_hand] == [BASES[0] * k23.secret]


def test_combine_of_no_bases_is_empty(k23):
    assert combine(2, {1: [], 2: ()}) == []
    with pytest.raises(CryptoError):
        combine(2, {1: []})


def test_combine_rejects_bad_arguments(k23):
    one = [BASES[0] * k23.shares[1]]
    two = [BASES[0] * k23.shares[2]]
    for bad_threshold in (0, 256, -1, *NOT_INTS):
        with pytest.raises(CryptoError):
            combine(bad_threshold, {1: one, 2: two})
    for bad_index in (0, 256, -1, True, "2", 2.0, None):
        with pytest.raises(CryptoError):
            combine(2, {1: one, bad_index: two})
    for bad in (None, [one, two], [(1, one), (2, two)], "x", 5):
        with pytest.raises(CryptoError):
            combine(2, bad)
    for bad_points in (None, "points", one[0], {0: one[0]}, [None], [INFINITY], [one[0].to_bytes()], iter(one)):
        with pytest.raises(CryptoError):
            combine(2, {1: one, 2: bad_points})
    with pytest.raises(CryptoError):
        combine(2, {1: one, 2: two + two})
    with pytest.raises(CryptoError):
        combine(2, {1: one, 2: two, 3: []})  # even an unused contribution must match
    with pytest.raises(CryptoError):
        combine(1, {})
    with pytest.raises(CryptoError):
        combine(2, {index: one for index in range(1, 257)})


def test_combine_refuses_an_identity_result():
    # Lagrange weights over {1, 2} at zero are 2 and -1: 2*P - 2*P is the identity.
    point = BASES[0]
    with pytest.raises(CryptoError):
        combine(2, {1: [point], 2: [point * 2]})


# -- end to end -------------------------------------------------------------------


def test_threshold_decryption_of_an_elgamal_total_and_a_sealed_box(keys):
    """What the chain does: verify each trustee's batch, combine, open."""
    box_context = b"test/decryption/ballot"
    box = kem.seal(keys.joint, b"ranking: 2 0 1", box_context)
    assert kem.verify_box(keys.joint, box, box_context)
    ciphertexts = [elgamal.encrypt(keys.joint, m)[0] for m in (0, 1, 1, 1, 0, 1, 1)]
    total = elgamal.sum_ciphertexts(ciphertexts)
    bases = [box.ephemeral, total.a]

    accepted: dict[int, tuple[Point, ...]] = {}
    for trustee in keys.indices[::-1]:
        batch = DecryptionBatch.from_obj(keys.batch(trustee, bases, first=17).to_obj())
        assert verify_batch(EID, keys.vks[batch.trustee], bases, batch)
        accepted[batch.trustee] = batch.points

    for subset in itertools.combinations(keys.indices, keys.t):
        shared, mask = combine(keys.t, {trustee: accepted[trustee] for trustee in subset})
        assert kem.open_with_shared_point(keys.joint, shared, box, box_context) == b"ranking: 2 0 1"
        assert dlog.solve(total.b - mask, len(ciphertexts)) == 5
    assert shared == box.ephemeral * keys.secret and mask == total.a * keys.secret

    if keys.t > 1:
        short = {trustee: accepted[trustee] for trustee in keys.indices[: keys.t - 1]}
        with pytest.raises(CryptoError):
            combine(keys.t, short)
        wrong_shared, wrong_mask = combine(keys.t - 1, short)
        with pytest.raises(CryptoError):
            kem.open_with_shared_point(keys.joint, wrong_shared, box, box_context)
        with pytest.raises(CryptoError):
            dlog.solve(total.b - wrong_mask, len(ciphertexts))


def test_batches_split_across_positions_cover_the_same_bases(k23):
    """Two batches for positions 0..2 and 3..5 give the same points as one batch for 0..5."""
    whole = k23.batch(1, BASES, first=0)
    first_half = k23.batch(1, BASES[:3], first=0)
    second_half = k23.batch(1, BASES[3:], first=3)
    assert verify_batch(EID, k23.vks[1], BASES[:3], first_half)
    assert verify_batch(EID, k23.vks[1], BASES[3:], second_half)
    assert first_half.points + second_half.points == whole.points
    # the halves are tied to their own positions
    assert not verify_batch(EID, k23.vks[1], BASES[:3], replace(second_half, first_position=0))
    assert not verify_batch(EID, k23.vks[1], BASES[3:], replace(first_half, first_position=3))
    assert not verify_batch(EID, k23.vks[1], BASES[3:], replace(second_half, first_position=0))


# -- combine_batches: a window of the list, and some positions only ---------------------------


def test_combine_batches_defaults_are_the_whole_list_from_position_zero(k23):
    batches = [k23.batch(1), k23.batch(3)]
    expected = [base * k23.secret for base in BASES]
    assert decryption.combine_batches(EID, 2, [k23.vks[j] for j in k23.indices], BASES, batches) == expected
    assert (
        decryption.combine_batches(
            EID, 2, [k23.vks[j] for j in k23.indices], BASES, batches, first_position=0, positions=None
        )
        == expected
    )
    with pytest.raises(TypeError):
        decryption.combine_batches(EID, 2, [k23.vks[j] for j in k23.indices], BASES, batches, 0)  # keyword only


def test_combine_batches_on_a_window_checks_each_batch_at_its_own_position(k23):
    vks = [k23.vks[j] for j in k23.indices]
    window = BASES[2:5]  # positions 2, 3, 4 of the list
    batches = [k23.batch(1, window, first=2), k23.batch(2, BASES[2:4], first=2), k23.batch(2, BASES[4:5], first=4)]
    expected = [base * k23.secret for base in window]
    assert decryption.combine_batches(EID, 2, vks, window, batches, first_position=2) == expected
    # the same batches against the same bases at another offset are for other positions
    for first_position in (0, 1, 3):
        with pytest.raises(CryptoError):
            decryption.combine_batches(EID, 2, vks, window, batches, first_position=first_position)
    # a batch that reaches outside the window cannot be verified, so nothing is combined
    for outside in (k23.batch(3, BASES[1:3], first=1), k23.batch(3, BASES[4:6], first=4)):
        with pytest.raises(CryptoError, match="not being tallied"):
            decryption.combine_batches(EID, 2, vks, window, batches + [outside], first_position=2)
    # a batch made for the right positions and other bases fails, used or not
    wrong = k23.batch(3, BASES[:3], first=2)
    with pytest.raises(CryptoError, match="failed verification"):
        decryption.combine_batches(EID, 2, vks, window, batches + [wrong], first_position=2)
    for bad in (-1, MAX_POSITION, True, "2", 2.0, None):
        with pytest.raises(CryptoError):
            decryption.combine_batches(EID, 2, vks, window, batches, first_position=bad)


def test_combine_batches_for_some_positions_uses_the_first_batches_that_cover_each(k23, monkeypatch):
    vks = [k23.vks[j] for j in k23.indices]
    # trustee 3 covers 0..2, trustee 1 covers 2..5, trustee 2 covers 4..5: nobody covers everything
    batches = [k23.batch(3, BASES[:3], first=0), k23.batch(1, BASES[2:], first=2), k23.batch(2, BASES[4:], first=4)]
    with pytest.raises(CryptoError, match="cover every position"):
        decryption.combine_batches(EID, 2, vks, BASES, batches)
    used = []
    real = decryption.combine

    def spy(threshold_, shares):
        used.append(sorted(shares))
        return real(threshold_, shares)

    monkeypatch.setattr(decryption, "combine", spy)
    got = decryption.combine_batches(EID, 2, vks, BASES, batches, positions=[5, 2, 4])
    assert got == [BASES[p] * k23.secret for p in (5, 2, 4)]  # in the order asked for
    assert sorted(used) == [[1, 2], [1, 3]]  # 4 and 5 from trustees 1 and 2, 2 from 3 and 1
    monkeypatch.undo()
    # a position only one trustee covers
    for positions in ([0], [3], [2, 3], range(6)):
        with pytest.raises(CryptoError, match="cover a requested position"):
            decryption.combine_batches(EID, 2, vks, BASES, batches, positions=positions)
    # the points do not depend on who is used: with all three on position 2, the first two decide
    more = [k23.batch(2, BASES[2:3], first=2)] + batches
    assert decryption.combine_batches(EID, 2, vks, BASES, more, positions=[2]) == [BASES[2] * k23.secret]
    # every batch given is verified, even one that is not needed for what is asked
    bad = replace(batches[0], points=(batches[0].points[1], batches[0].points[0], batches[0].points[2]))
    with pytest.raises(CryptoError, match="failed verification"):
        decryption.combine_batches(EID, 2, vks, BASES, [batches[1], batches[2], bad], positions=[4, 5])
    for positions in ([], (), [6], [-1], [2, 2], [True], ["2"], [2.0], [None], "2", 2, {2}, b"\x02"):
        with pytest.raises(CryptoError):
            decryption.combine_batches(EID, 2, vks, BASES, batches, positions=positions)
    # inside a window the positions are the election's, not offsets into the window
    window = BASES[4:]
    inside = [batches[1].__class__.from_obj(k23.batch(1, window, first=4).to_obj()), batches[2]]
    assert decryption.combine_batches(EID, 2, vks, window, inside, first_position=4, positions=[5]) == [
        BASES[5] * k23.secret
    ]
    with pytest.raises(CryptoError, match="not among the bases"):
        decryption.combine_batches(EID, 2, vks, window, inside, first_position=4, positions=[1])


def test_combine_batches_for_some_positions_takes_one_point_per_trustee(k23):
    """A trustee that covers a position twice counts once: two batches of one trustee are
    not a threshold of two."""
    vks = [k23.vks[j] for j in k23.indices]
    twice = [k23.batch(1, BASES[:2], first=0), k23.batch(1, BASES[1:3], first=1)]
    with pytest.raises(CryptoError, match="cover a requested position"):
        decryption.combine_batches(EID, 2, vks, BASES, twice, positions=[1])
    assert decryption.combine_batches(EID, 2, vks, BASES, twice + [k23.batch(2, BASES[1:2], first=1)], positions=[1]) == [
        BASES[1] * k23.secret
    ]
