"""protocol/beacon.py: what the trustees evaluate together (the ring seed, the proof of a share)."""

import dataclasses
import itertools

import pytest

from medivote.codec import tagged_hash
from medivote.crypto import threshold
from medivote.crypto.group import G, INFINITY, N, hash_to_point, random_scalar
from medivote.crypto.sigma import SigmaProof
from medivote.errors import CryptoError, ValidationError
from medivote.protocol import beacon

EID = bytes(range(32))
OTHER_EID = bytes(range(1, 33))
DIGEST = bytes(range(64, 96))
OTHER_DIGEST = bytes(range(65, 97))


class Keys:
    def __init__(self, t, n):
        self.t, self.n = t, n
        params = threshold.DkgParams(t, n, b"test/beacon")
        self.indices = list(range(1, n + 1))
        polynomials = [[random_scalar() for _ in range(t)] for _ in self.indices]
        dealers = [threshold.DkgDealer(params, i, p) for i, p in zip(self.indices, polynomials)]
        commitments = [dealer.commitment for dealer in dealers]
        self.shares = {j: threshold.final_share([d.share_for(j) for d in dealers]) for j in self.indices}
        self.vks = [threshold.verification_key(commitments, j) for j in self.indices]
        self.secret = sum(p[0] for p in polynomials) % N

    def seed_share(self, j, eid=EID, digest=DIGEST):
        return beacon.ring_seed_share(eid, digest, j, self.shares[j])


@pytest.fixture(scope="module")
def keys():
    return Keys(2, 3)


def test_the_bases_and_the_seed_are_what_the_documentation_says():
    base = beacon.ring_seed_base(EID, DIGEST)
    assert base == hash_to_point("election/ring-seed-base", EID, DIGEST)
    assert beacon.share_proof_base(EID) == hash_to_point("election/share-proof-base", EID)
    assert len({base, beacon.ring_seed_base(OTHER_EID, DIGEST), beacon.ring_seed_base(EID, OTHER_DIGEST), beacon.share_proof_base(EID)}) == 4
    point = base * 7
    seed = beacon.ring_seed_from(EID, point)
    assert seed == tagged_hash("medivote/election/ring-seed", EID, point.to_bytes()) and len(seed) == 32
    assert seed != beacon.ring_seed_from(OTHER_EID, point) != beacon.ring_seed_from(EID, base * 8)
    assert (beacon.TAG_RING_BASE, beacon.TAG_RING_SEED, beacon.TAG_SHARE_BASE, beacon.TAG_CONTEXT) == (
        "election/ring-seed-base",
        "medivote/election/ring-seed",
        "election/share-proof-base",
        "medivote/beacon/context",
    )
    for eid, digest in ((b"", DIGEST), (bytes(129), DIGEST), ("e", DIGEST), (EID, b""), (EID, bytes(31)), (EID, "d"), (EID, None)):
        with pytest.raises(CryptoError):
            beacon.ring_seed_base(eid, digest)
    for bad in (INFINITY, None, b"point", 5):
        with pytest.raises(CryptoError):
            beacon.ring_seed_from(EID, bad)


def test_every_threshold_subset_gives_the_same_seed_and_it_is_the_secret_times_the_base(keys):
    expected_point = beacon.ring_seed_base(EID, DIGEST) * keys.secret
    expected = beacon.ring_seed_from(EID, expected_point)
    for size in (2, 3):
        for subset in itertools.permutations(keys.indices, size):
            seed, point = beacon.ring_seed(EID, DIGEST, 2, keys.vks, [keys.seed_share(j) for j in subset])
            assert (seed, point) == (expected, expected_point)
    # another roll, another election: another seed
    other, _ = beacon.ring_seed(EID, OTHER_DIGEST, 2, keys.vks, [keys.seed_share(j, digest=OTHER_DIGEST) for j in (1, 2)])
    assert other != expected


def test_ring_seed_refuses_what_would_give_a_seed_somebody_chose(keys):
    good = [keys.seed_share(1), keys.seed_share(2)]
    # too few, or one trustee twice
    for partials in ([], good[:1], [good[0], good[0]]):
        with pytest.raises(CryptoError):
            beacon.ring_seed(EID, DIGEST, 2, keys.vks, partials)
    # a threshold below the ceremony's would let one trustee decide the seed alone
    with pytest.raises(CryptoError):
        beacon.ring_seed(EID, DIGEST, 1, keys.vks, good[:1])
    # one part that does not verify refuses the whole
    forged = dataclasses.replace(good[1], point=good[1].point + G)
    for partials in ([good[0], forged], [forged, good[0]], good + [dataclasses.replace(keys.seed_share(3), index=3, point=G)]):
        with pytest.raises(CryptoError):
            beacon.ring_seed(EID, DIGEST, 2, keys.vks, partials)
    # parts made for another roll or another election
    for partials in ([keys.seed_share(1, digest=OTHER_DIGEST), good[1]], [keys.seed_share(1, eid=OTHER_EID), good[1]]):
        with pytest.raises(CryptoError):
            beacon.ring_seed(EID, DIGEST, 2, keys.vks, partials)
    for bad in (None, "partials", [None, None], [good[0].to_obj(), good[1].to_obj()]):
        with pytest.raises(CryptoError):
            beacon.ring_seed(EID, DIGEST, 2, keys.vks, bad)


def test_a_part_verifies_only_as_what_it_was_made_for(keys):
    part = keys.seed_share(1)
    assert beacon.verify_ring_seed_share(EID, DIGEST, keys.vks, part)
    assert part.point == beacon.ring_seed_base(EID, DIGEST) * keys.shares[1]
    proof = beacon.ready_proof(EID, 1, keys.shares[1])
    assert beacon.verify_ready_proof(EID, keys.vks, proof)
    assert proof.point == beacon.share_proof_base(EID) * keys.shares[1]
    # the two purposes do not stand in for each other
    assert not beacon.verify_ring_seed_share(EID, DIGEST, keys.vks, proof)
    assert not beacon.verify_ready_proof(EID, keys.vks, part)
    assert not beacon.verify_ring_seed_share(OTHER_EID, DIGEST, keys.vks, part)
    assert not beacon.verify_ring_seed_share(EID, OTHER_DIGEST, keys.vks, part)
    assert not beacon.verify_ready_proof(OTHER_EID, keys.vks, proof)
    # another trustee's keys, a relabelled index, a wrong share, a changed point or proof
    assert not beacon.verify_ring_seed_share(EID, DIGEST, keys.vks[::-1], part)
    assert not beacon.verify_ring_seed_share(EID, DIGEST, keys.vks, dataclasses.replace(part, index=2))
    assert not beacon.verify_ready_proof(EID, keys.vks, dataclasses.replace(proof, index=2))
    assert not beacon.verify_ready_proof(EID, keys.vks, beacon.ready_proof(EID, 1, keys.shares[2]))
    assert not beacon.verify_ring_seed_share(EID, DIGEST, keys.vks, beacon.ring_seed_share(EID, DIGEST, 1, 5))
    assert not beacon.verify_ring_seed_share(EID, DIGEST, keys.vks, dataclasses.replace(part, point=part.point + G))
    for c, s in ((part.proof.c, (part.proof.s + 1) % N), ((part.proof.c + 1) % N, part.proof.s), (0, 0)):
        assert not beacon.verify_ring_seed_share(EID, DIGEST, keys.vks, dataclasses.replace(part, proof=SigmaProof(c, s)))


def test_verification_returns_false_and_never_raises(keys):
    part = keys.seed_share(1)
    proof = beacon.ready_proof(EID, 1, keys.shares[1])
    hostile = [None, 5, "part", b"part", part.to_obj(), [part], G]
    hostile += [dataclasses.replace(part, index=i) for i in (0, -1, 4, 256, True, "1", 1.0, None)]
    hostile += [dataclasses.replace(part, point=p) for p in (INFINITY, None, 5, b"p")]
    hostile += [dataclasses.replace(part, proof=p) for p in (None, 5, (1, 2), SigmaProof(N, 1), SigmaProof(1, N), SigmaProof(True, 1))]
    for item in hostile:
        assert beacon.verify_ring_seed_share(EID, DIGEST, keys.vks, item) is False
        assert beacon.verify_ready_proof(EID, keys.vks, item) is False
    for eid, digest, vks in (
        (b"", DIGEST, keys.vks),
        (None, DIGEST, keys.vks),
        (EID, b"", keys.vks),
        (EID, None, keys.vks),
        (EID, DIGEST, None),
        (EID, DIGEST, []),
        (EID, DIGEST, [None, None, None]),
        (EID, DIGEST, [INFINITY] * 3),
        (EID, DIGEST, "keys"),
    ):
        assert beacon.verify_ring_seed_share(eid, digest, vks, part) is False
        if digest is DIGEST:  # the proof of a share does not depend on a roll
            assert beacon.verify_ready_proof(eid, vks, proof) is False


def test_making_a_part_refuses_bad_arguments(keys):
    for share in (0, N, -1, True, "1", 1.0, None):
        with pytest.raises(CryptoError):
            beacon.ring_seed_share(EID, DIGEST, 1, share)
        with pytest.raises(CryptoError):
            beacon.ready_proof(EID, 1, share)
    for trustee in (0, 256, -1, True, "1", None):
        with pytest.raises(CryptoError):
            beacon.ring_seed_share(EID, DIGEST, trustee, 5)
        with pytest.raises(CryptoError):
            beacon.ready_proof(EID, trustee, 5)


def test_decode_partial_is_strict(keys):
    part = keys.seed_share(2)
    obj = part.to_obj()
    assert beacon.decode_partial(obj) == part
    bad = [None, 5, "x", [obj], {}, {**obj, "extra": 1}]
    bad += [{k: v for k, v in obj.items() if k != drop} for drop in obj]
    bad += [{**obj, "index": i} for i in (True, "2", 2.0, None, 0, 256, -1)]
    bad += [{**obj, "point": p} for p in (None, 5, "", "00", obj["point"].upper(), obj["point"] + "00", "02" + "00" * 32)]
    bad += [{**obj, "proof": p} for p in (None, 5, {}, [1, 2], {**obj["proof"], "extra": 1})]
    for item in bad:
        with pytest.raises(ValidationError):
            beacon.decode_partial(item)
