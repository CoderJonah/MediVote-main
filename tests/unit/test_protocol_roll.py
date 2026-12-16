"""The voter roll: proofs of possession, the roll digest and ring assignment."""

from __future__ import annotations

import random
from dataclasses import replace
from typing import Sequence

import pytest

from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import ring as lsag
from medivote.crypto import sigma
from medivote.crypto.group import G, INFINITY, N, Point, base_mul, hash_to_scalar
from medivote.crypto.sigma import SigmaProof
from medivote.errors import CryptoError, ValidationError
from medivote.protocol import roll
from medivote.protocol.roll import (
    MAX_RING_INDEX,
    RollEntry,
    assign_rings,
    check_ring_size,
    check_secret,
    decode_ring_signature,
    is_ring_index,
    max_ring_members,
    min_ring_members,
    prove_possession,
    ring_members,
    ring_of,
    roll_digest,
    verify_possession,
)

ELECTION = tagged_hash("test/roll/election", b"1")
OTHER_ELECTION = tagged_hash("test/roll/election", b"2")

SECRETS = [hash_to_scalar("test/roll/key", bytes([i])) for i in range(4)]
KEYS = [base_mul(x) for x in SECRETS]


def chain(count: int, label: bytes = b"a") -> list[Point]:
    """``count`` distinct points, cheaply: a hashed start, then + G each time."""
    points = [base_mul(hash_to_scalar("test/roll/chain", label))]
    while len(points) < count:
        points.append(points[-1] + G)
    return points


ROLL = chain(60)


def expected_sizes(count: int, ring_size: int) -> list[int]:
    """The ring sizes the documented rule gives, derived independently."""
    full, rest = divmod(count, ring_size)
    if full == 0:
        return [count]
    sizes = [ring_size] * full
    if rest == 0:
        return sizes
    if 2 * rest < ring_size or rest < 2:
        sizes[-1] += rest
    else:
        sizes.append(rest)
    return sizes


# -- proof of possession ----------------------------------------------------------------


def test_possession_honest():
    proof = prove_possession(SECRETS[0], ELECTION)
    assert isinstance(proof, SigmaProof)
    assert verify_possession(KEYS[0], proof, ELECTION) is True


def test_possession_is_bound_to_the_election_and_the_key():
    proof = prove_possession(SECRETS[0], ELECTION)
    assert verify_possession(KEYS[0], proof, OTHER_ELECTION) is False
    assert verify_possession(KEYS[1], proof, ELECTION) is False
    assert verify_possession(-KEYS[0], proof, ELECTION) is False
    assert verify_possession(KEYS[0], prove_possession(SECRETS[1], ELECTION), ELECTION) is False


def test_possession_transcript():
    """A Schnorr proof for base G under the tagged hash of the election id, and nothing else."""
    context = tagged_hash("medivote/roll/possession", ELECTION)
    proof = prove_possession(SECRETS[0], ELECTION)
    assert sigma.schnorr_verify(KEYS[0], proof, context) is True
    assert verify_possession(KEYS[0], sigma.schnorr_prove(SECRETS[0], context), ELECTION) is True
    # A Schnorr proof for the same key made for some other purpose is not a registration.
    for other in (ELECTION, b"", tagged_hash("medivote/roll/order", ELECTION)):
        assert verify_possession(KEYS[0], sigma.schnorr_prove(SECRETS[0], other), ELECTION) is False


def test_possession_needs_a_real_election_id():
    """A proof honestly made for an id of the wrong length or type is still not a registration."""
    for bad_id in (ELECTION[:31], ELECTION + b"\x00", b""):
        proof = sigma.schnorr_prove(SECRETS[0], tagged_hash("medivote/roll/possession", bad_id))
        assert sigma.schnorr_verify(KEYS[0], proof, tagged_hash("medivote/roll/possession", bad_id))
        assert verify_possession(KEYS[0], proof, bad_id) is False
    proof = prove_possession(SECRETS[0], ELECTION)
    assert verify_possession(KEYS[0], proof, bytearray(ELECTION)) is False  # type: ignore[arg-type]
    assert verify_possession(KEYS[0], proof, memoryview(ELECTION)) is False  # type: ignore[arg-type]


def test_possession_tampering():
    proof = prove_possession(SECRETS[0], ELECTION)
    for bad in (
        replace(proof, c=(proof.c + 1) % N),
        replace(proof, s=(proof.s + 1) % N),
        replace(proof, c=proof.s, s=proof.c),
        replace(proof, c=0),
        replace(proof, s=0),
        SigmaProof(0, 0),
        replace(proof, c=proof.c + N),
        replace(proof, s=-1),
    ):
        assert verify_possession(KEYS[0], bad, ELECTION) is False


def test_possession_never_raises_on_bad_input():
    proof = prove_possession(SECRETS[0], ELECTION)
    assert verify_possession(INFINITY, proof, ELECTION) is False
    assert verify_possession(KEYS[0].to_bytes(), proof, ELECTION) is False  # type: ignore[arg-type]
    assert verify_possession(None, proof, ELECTION) is False  # type: ignore[arg-type]
    assert verify_possession(KEYS[0], None, ELECTION) is False  # type: ignore[arg-type]
    assert verify_possession(KEYS[0], (proof.c, proof.s), ELECTION) is False  # type: ignore[arg-type]
    assert verify_possession(KEYS[0], SigmaProof("1", 2), ELECTION) is False  # type: ignore[arg-type]
    assert verify_possession(KEYS[0], SigmaProof(True, True), ELECTION) is False
    for bad_id in (ELECTION[:31], ELECTION + b"\x00", b"", bytearray(ELECTION), ELECTION.hex(), None):
        assert verify_possession(KEYS[0], proof, bad_id) is False  # type: ignore[arg-type]


def test_prove_possession_rejects_bad_arguments():
    for bad in (0, N, N + 1, -1, True, "1", None, 1.5, b"\x01"):
        with pytest.raises(CryptoError):
            prove_possession(bad, ELECTION)  # type: ignore[arg-type]
    for bad_id in (ELECTION[:31], b"", ELECTION.hex(), bytearray(ELECTION), None):
        with pytest.raises(ValidationError):
            prove_possession(SECRETS[0], bad_id)  # type: ignore[arg-type]


def test_check_secret():
    assert check_secret(1) == 1 and check_secret(N - 1) == N - 1
    for bad in (0, N, -5, True, False, "7", None, 2.0):
        with pytest.raises(CryptoError):
            check_secret(bad)


# -- roll entries ------------------------------------------------------------------------


def test_roll_entry_round_trip():
    entry = RollEntry(public=KEYS[0], proof=prove_possession(SECRETS[0], ELECTION))
    obj = entry.to_obj()
    assert set(obj) == {"proof", "public"} and obj["public"] == KEYS[0].to_hex()
    decoded = RollEntry.from_obj(canonical_loads(canonical_bytes(obj)))
    assert decoded == entry
    assert verify_possession(decoded.public, decoded.proof, ELECTION)


def test_roll_entry_strict_decoding():
    obj = RollEntry(public=KEYS[0], proof=prove_possession(SECRETS[0], ELECTION)).to_obj()
    bad_objects = [
        None,
        [],
        "entry",
        {},
        {"public": obj["public"]},
        {"proof": obj["proof"]},
        {**obj, "extra": 1},
        {**obj, "public": obj["public"].upper()},
        {**obj, "public": obj["public"][:-2]},
        {**obj, "public": "02" + "00" * 32},
        {**obj, "public": "04" + obj["public"][2:]},
        {**obj, "public": None},
        {**obj, "public": 5},
        {**obj, "proof": None},
        {**obj, "proof": [obj["proof"]["c"], obj["proof"]["s"]]},
        {**obj, "proof": {"c": obj["proof"]["c"]}},
        {**obj, "proof": {**obj["proof"], "x": "00"}},
        {**obj, "proof": {**obj["proof"], "c": obj["proof"]["c"].upper()}},
        {**obj, "proof": {**obj["proof"], "s": obj["proof"]["s"][:-2]}},
        {**obj, "proof": {**obj["proof"], "s": "ff" * 32}},  # not below the group order
        {**obj, "proof": {**obj["proof"], "s": 5}},
    ]
    for bad in bad_objects:
        with pytest.raises(ValidationError):
            RollEntry.from_obj(bad)


def test_roll_entry_that_cannot_be_encoded():
    proof = prove_possession(SECRETS[0], ELECTION)
    for entry in (
        RollEntry(public=INFINITY, proof=proof),
        RollEntry(public=None, proof=proof),  # type: ignore[arg-type]
        RollEntry(public=KEYS[0], proof=None),  # type: ignore[arg-type]
        RollEntry(public=KEYS[0], proof=SigmaProof(N, 1)),
        RollEntry(public=KEYS[0], proof=SigmaProof(-1, 1)),
    ):
        with pytest.raises(ValidationError):
            entry.to_obj()


# -- roll digest -------------------------------------------------------------------------


def test_roll_digest_is_over_the_sorted_distinct_encodings():
    keys = ROLL[:7]
    expected = tagged_hash("medivote/roll/digest", *sorted(key.to_bytes() for key in keys))
    assert roll_digest(keys) == expected
    assert roll_digest(list(reversed(keys))) == expected
    assert roll_digest(keys + keys[:3]) == expected  # repeats do not count
    assert roll_digest(iter(keys)) == expected  # any iterable
    assert roll_digest(set(keys)) == expected


def test_roll_digest_depends_on_every_key():
    keys = ROLL[:7]
    digests = {roll_digest(keys)}
    digests.add(roll_digest(keys[:-1]))
    digests.add(roll_digest(keys + [ROLL[7]]))
    for index in range(len(keys)):
        digests.add(roll_digest(keys[:index] + [ROLL[10 + index]] + keys[index + 1 :]))
    assert len(digests) == 3 + len(keys)
    assert roll_digest([]) == tagged_hash("medivote/roll/digest")
    # Concatenating two encodings into one part would be another digest.
    assert roll_digest(keys[:2]) != tagged_hash(
        "medivote/roll/digest", b"".join(sorted(key.to_bytes() for key in keys[:2]))
    )


def test_roll_digest_rejects_what_is_not_a_key():
    for bad in ([INFINITY], [ROLL[0], None], [ROLL[0].to_bytes()], [1, 2], "ab"):
        with pytest.raises(ValidationError):
            roll_digest(bad)  # type: ignore[arg-type]


# -- ring sizes ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ring_size,smallest,largest",
    [(2, 2, 3), (3, 2, 4), (4, 2, 5), (5, 3, 7), (6, 3, 8), (16, 8, 23), (255, 128, 382), (256, 128, 383)],
)
def test_ring_member_bounds(ring_size, smallest, largest):
    assert min_ring_members(ring_size) == smallest
    assert max_ring_members(ring_size) == largest
    assert largest <= lsag.MAX_RING_SIZE


@pytest.mark.parametrize("ring_size", [1, 0, 257, -4, True, "16", None, 16.0])
def test_ring_size_must_be_legal(ring_size):
    for function in (check_ring_size, min_ring_members, max_ring_members):
        with pytest.raises(ValidationError):
            function(ring_size)
    with pytest.raises(ValidationError):
        assign_rings(ELECTION, ROLL[:10], ring_size)


@pytest.mark.parametrize(
    "count,ring_size,sizes",
    [
        (2, 2, [2]),
        (3, 2, [3]),  # never a ring of one
        (4, 2, [2, 2]),
        (5, 2, [2, 3]),
        (2, 4, [2]),
        (3, 16, [3]),
        (5, 4, [5]),
        (6, 4, [4, 2]),
        (7, 4, [4, 3]),
        (8, 4, [4, 4]),
        (9, 4, [4, 5]),
        (10, 5, [5, 5]),
        (12, 5, [5, 7]),
        (13, 5, [5, 5, 3]),
        (17, 16, [17]),
        (23, 16, [23]),
        (24, 16, [16, 8]),
        (60, 16, [16, 16, 16, 12]),
        (60, 256, [60]),
    ],
)
def test_ring_sizes(count, ring_size, sizes):
    rings = assign_rings(ELECTION, ROLL[:count], ring_size)
    assert [len(ring) for ring in rings] == sizes
    assert sizes == expected_sizes(count, ring_size)


def test_ring_assignment_properties_exhaustively_for_small_rolls():
    for ring_size in range(2, 10):
        low, high = min_ring_members(ring_size), max_ring_members(ring_size)
        for count in range(2, 41):
            keys = ROLL[:count]
            rings = assign_rings(ELECTION, keys, ring_size)
            sizes = [len(ring) for ring in rings]
            assert sizes == expected_sizes(count, ring_size), (count, ring_size)
            # A partition: every key in exactly one ring.
            flat = [member for ring in rings for member in ring]
            assert len(flat) == count and set(flat) == set(keys)
            # Nobody is ever alone, and rings stay within the documented bounds.
            assert min(sizes) >= 2
            if count >= ring_size:
                assert all(low <= size <= high for size in sizes)
                assert all(size == ring_size for size in sizes[:-1])
            else:
                assert sizes == [count]
            # Inside a ring the members are sorted by encoding.
            for ring in rings:
                encodings = [member.to_bytes() for member in ring]
                assert encodings == sorted(encodings)
                assert ring_members(ring, ring_size) == ring


def test_rings_are_returned_as_tuples_of_points():
    rings = assign_rings(ELECTION, ROLL[:20], 8)
    assert isinstance(rings, tuple)
    assert all(isinstance(ring, tuple) for ring in rings)
    assert all(isinstance(member, Point) for ring in rings for member in ring)
    for ring in rings:
        lsag.check_ring(ring)


def test_ring_assignment_is_deterministic_and_ignores_input_order():
    keys = ROLL[:37]
    rings = assign_rings(ELECTION, keys, 8)
    assert assign_rings(ELECTION, list(keys), 8) == rings
    assert assign_rings(ELECTION, tuple(reversed(keys)), 8) == rings
    rng = random.Random(7)
    for _ in range(5):
        shuffled = list(keys)
        rng.shuffle(shuffled)
        assert assign_rings(ELECTION, shuffled, 8) == rings


def test_ring_assignment_follows_the_documented_order():
    """Reference: order by the tagged hash, cut, merge the short tail, sort each ring."""
    keys = ROLL[:21]
    digest = roll_digest(keys)

    def position(key: Point) -> bytes:
        return tagged_hash("medivote/roll/order", ELECTION, digest, key.to_bytes())

    ordered = sorted(keys, key=position)
    runs = [ordered[0:8], ordered[8:16], ordered[16:21]]  # a tail of 5 stays a ring at size 8
    expected = tuple(tuple(sorted(run, key=lambda key: key.to_bytes())) for run in runs)
    assert assign_rings(ELECTION, keys, 8) == expected

    keys = ROLL[:19]  # 8 + 8 + 3 -> the tail of 3 merges into the second ring
    digest = roll_digest(keys)
    ordered = sorted(keys, key=position)
    runs = [ordered[0:8], ordered[8:19]]
    expected = tuple(tuple(sorted(run, key=lambda key: key.to_bytes())) for run in runs)
    assert assign_rings(ELECTION, keys, 8) == expected


def _ring_map(rings: Sequence[Sequence[Point]]) -> dict[Point, frozenset[Point]]:
    return {member: frozenset(ring) for ring in rings for member in ring}


def test_ring_assignment_depends_on_the_election():
    keys = ROLL[:40]
    one = assign_rings(ELECTION, keys, 8)
    two = assign_rings(OTHER_ELECTION, keys, 8)
    assert [len(ring) for ring in one] == [len(ring) for ring in two]
    assert one != two
    assert {frozenset(ring) for ring in one}.isdisjoint({frozenset(ring) for ring in two})


def test_ring_assignment_depends_on_the_whole_roll():
    """A key's neighbours change when any other key changes, so they cannot be chosen."""
    keys = ROLL[:40]
    before = _ring_map(assign_rings(ELECTION, keys, 8))
    changed = keys[:-1] + [ROLL[50]]  # one unrelated key is replaced
    after = _ring_map(assign_rings(ELECTION, changed, 8))
    moved = [key for key in keys[:-1] if before[key] - {keys[-1]} != after[key] - {ROLL[50]}]
    assert len(moved) > 30  # practically everybody has new neighbours
    # Related keys (here consecutive multiples) do not end up together either.
    rings = assign_rings(ELECTION, keys, 8)
    assert [ring_of(rings, key) for key in keys[:8]] != [ring_of(rings, keys[0])] * 8


def test_assign_rings_rejects_bad_rolls():
    with pytest.raises(ValidationError, match="distinct"):
        assign_rings(ELECTION, ROLL[:5] + [ROLL[2]], 4)
    with pytest.raises(ValidationError, match="at least 2"):
        assign_rings(ELECTION, ROLL[:1], 4)
    with pytest.raises(ValidationError, match="at least 2"):
        assign_rings(ELECTION, [], 4)
    for bad in (
        ROLL[:3] + [INFINITY],
        ROLL[:3] + [None],
        [key.to_bytes() for key in ROLL[:3]],
        set(ROLL[:3]),
        iter(ROLL[:3]),
        "keys",
        b"keys",
        None,
        5,
    ):
        with pytest.raises(ValidationError):
            assign_rings(ELECTION, bad, 4)  # type: ignore[arg-type]
    for bad_id in (ELECTION[:31], b"", ELECTION.hex(), bytearray(ELECTION), None):
        with pytest.raises(ValidationError):
            assign_rings(bad_id, ROLL[:5], 4)  # type: ignore[arg-type]


# -- ring_of -------------------------------------------------------------------------------


def test_ring_of_finds_every_key():
    keys = ROLL[:30]
    rings = assign_rings(ELECTION, keys, 8)
    for key in keys:
        index = ring_of(rings, key)
        assert key in rings[index]
        assert all(key not in ring for i, ring in enumerate(rings) if i != index)
    assert ring_of([list(ring) for ring in rings], keys[0]) == ring_of(rings, keys[0])


def test_ring_of_rejects_keys_that_are_not_on_the_roll():
    rings = assign_rings(ELECTION, ROLL[:30], 8)
    with pytest.raises(ValidationError, match="not on the voter roll"):
        ring_of(rings, ROLL[30])
    with pytest.raises(ValidationError, match="not on the voter roll"):
        ring_of((), ROLL[0])
    for bad in (INFINITY, None, ROLL[0].to_bytes(), 5):
        with pytest.raises(ValidationError):
            ring_of(rings, bad)  # type: ignore[arg-type]
    for bad_rings in (None, 5, "rings", [ROLL[0]], ["ring"], [None]):
        with pytest.raises(ValidationError):
            ring_of(bad_rings, ROLL[0])  # type: ignore[arg-type]


# -- helpers the ballot modules rely on ----------------------------------------------------


def test_ring_members_accepts_only_rings_the_election_can_have():
    assert ring_members(ROLL[:2], 4) == tuple(ROLL[:2])
    assert ring_members(tuple(ROLL[:5]), 4) == tuple(ROLL[:5])
    assert ring_members(ROLL[:1], 4) is None  # a ring of one identifies its signer
    assert ring_members([], 4) is None
    assert ring_members(ROLL[:6], 4) is None  # larger than any ring of this election
    assert ring_members(ROLL[:3] + [ROLL[0]], 4) is None
    assert ring_members(ROLL[:3] + [INFINITY], 4) is None
    assert ring_members(ROLL[:3] + [None], 4) is None
    for bad in (None, 5, "ring", b"ring", set(ROLL[:3]), iter(ROLL[:3])):
        assert ring_members(bad, 4) is None


def test_is_ring_index():
    assert is_ring_index(0) and is_ring_index(MAX_RING_INDEX)
    for bad in (-1, MAX_RING_INDEX + 1, True, False, "0", None, 0.0):
        assert not is_ring_index(bad)


def test_decode_ring_signature_bounds_the_ring_size():
    def signature(size: int) -> dict[str, object]:
        ring = ROLL[: size - 1] + [KEYS[0]]
        return lsag.sign(b"m", ring, SECRETS[0], ELECTION).to_obj()

    for size in (2, 4, 5):
        decoded = decode_ring_signature(signature(size), 4)
        assert len(decoded.responses) == size
    for size in (1, 6):
        with pytest.raises(ValidationError, match="ring size"):
            decode_ring_signature(signature(size), 4)
    good = signature(3)
    for bad in (
        None,
        [],
        {},
        {**good, "extra": 1},
        {**good, "s": "none"},
        {**good, "s": good["s"][:-1] + ["00" * 32]},  # type: ignore[index]
        {**good, "c0": "00" * 32},
        {**good, "key_image": "02" + "00" * 32},
        {"s": good["s"]},
    ):
        with pytest.raises(ValidationError):
            decode_ring_signature(bad, 4)
    with pytest.raises(ValidationError):
        decode_ring_signature(good, 1)


def test_private_tags_are_distinct():
    tags = {roll._TAG_POSSESSION, roll._TAG_DIGEST, roll._TAG_ORDER}
    assert tags == {"medivote/roll/possession", "medivote/roll/digest", "medivote/roll/order"}
