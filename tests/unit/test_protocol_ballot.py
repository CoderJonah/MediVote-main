"""Encrypted-ranking ballots: casting, verifying, opening, and every way to cheat.

Attack tests build their ballots with :func:`forge`, a second implementation
of the ballot format written from the documented transcript.  A forged ballot
that follows the rules verifies (``test_forge_helper_makes_valid_ballots``),
so when a forged ballot is rejected it is rejected for the one thing the test
changed.  Most forgeries are properly ring-signed by a registered voter:
the attacker the format has to stand up to is a voter, not an outsider.
"""

from __future__ import annotations

import itertools
from dataclasses import replace
from typing import Any, Sequence

import pytest

from medivote.codec import canonical_bytes, canonical_loads, hash_obj, tagged_hash
from medivote.crypto import kem
from medivote.crypto import ring as lsag
from medivote.crypto import threshold
from medivote.crypto.group import G, INFINITY, N, Point, base_mul, hash_to_scalar, random_scalar
from medivote.crypto.kem import SealedBox
from medivote.crypto.ring import RingSignature
from medivote.crypto.sigma import SigmaProof, schnorr_prove
from medivote.crypto.sigs import SigningKey
from medivote.errors import CryptoError, ValidationError
from medivote.protocol.ballot import (
    RankedBallot,
    ballot_ciphertext_bytes,
    ballot_context,
    cast_ranked_ballot,
    decode_ranking,
    encode_ranking,
    open_ranked_ballot,
    ranking_plaintext_bytes,
    verify_ranked_ballot,
)
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from medivote.protocol.roll import MAX_RING_INDEX, assign_rings, ring_of
from medivote.tally import tally


def make_config(**changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {
        "chain_id": "test-chain",
        "title": "Ranked test election",
        "candidates": ("Ada", "Grace", "Linus", "Ken"),
        "ballot_mode": "encrypted_ranking",
        "tally_rule": "condorcet_irv",
        "allow_truncation": False,
        "opens_at_ms": 1000,
        "closes_at_ms": 2000,
        "registrar": SigningKey(bytes([1]) * 32).public_key,
        "trustees": (
            TrusteeInfo(
                name="trustee-1",
                sign_key=SigningKey(bytes([2]) * 32).public_key,
                transport_key=base_mul(hash_to_scalar("test/ballot/transport", b"1")),
            ),
        ),
        "threshold": 1,
        "ring_size": 3,
        "nonce": bytes(16),
    }
    fields.update(changes)
    return ElectionConfig(**fields)


CONFIG = make_config()
EID = CONFIG.election_id
TRUNC = make_config(allow_truncation=True)
OTHER = make_config(nonce=bytes([1]) * 16)  # the same election in every way but its nonce
PAIRWISE = make_config(ballot_mode="pairwise", tally_rule="schulze")
N_CAND = CONFIG.n_candidates

ELECTION_SECRET = hash_to_scalar("test/ballot/election-key", b"1")
ELECTION_KEY = base_mul(ELECTION_SECRET)
OTHER_KEY = base_mul(hash_to_scalar("test/ballot/election-key", b"2"))

SECRETS = [hash_to_scalar("test/ballot/voter", bytes([i])) for i in range(7)]
PUBLIC = [base_mul(x) for x in SECRETS]
OUTSIDER = SECRETS[6]  # a real key that is not on the roll
ROLL = PUBLIC[:6]
RINGS = assign_rings(EID, ROLL, CONFIG.ring_size)  # two rings of three
TRUNC_RINGS = assign_rings(TRUNC.election_id, ROLL, TRUNC.ring_size)
OTHER_RINGS = assign_rings(OTHER.election_id, ROLL, OTHER.ring_size)

RANKING = (2, 0, 3, 1)


def ring_for(secret: int, rings: Sequence[Sequence[Point]] = RINGS) -> tuple[int, tuple[Point, ...]]:
    index = ring_of(rings, base_mul(secret))
    return index, tuple(rings[index])


def ring_mates() -> tuple[int, int]:
    """Two voters who share a ring: the copier and the copied."""
    members = RINGS[0]
    return SECRETS[PUBLIC.index(members[0])], SECRETS[PUBLIC.index(members[1])]


def signing_digest(election_id: bytes, ring_index: int, box: SealedBox) -> bytes:
    """The documented digest: the encoded ballot without its signature."""
    return hash_obj(
        "medivote/ballot/ranked/digest",
        {"box": box.to_obj(), "election_id": election_id.hex(), "ring_index": ring_index},
    )


def forge(
    secret: int,
    *,
    config: ElectionConfig = CONFIG,
    rings: Sequence[Sequence[Point]] = RINGS,
    ring: Sequence[Point] | None = None,
    ring_index: int | None = None,
    plaintext: bytes | None = None,
    box: SealedBox | None = None,
    context: bytes | None = None,
    election_key: Point = ELECTION_KEY,
) -> RankedBallot:
    """A ballot from a signer who decides every detail an honest client would not."""
    election_id = config.election_id
    own_index, own_ring = ring_for(secret, rings) if ring is None else (0, tuple(ring))
    index = own_index if ring_index is None else ring_index
    image = lsag.key_image(secret, election_id)
    if box is None:
        if plaintext is None:
            plaintext = encode_ranking(RANKING, config.n_candidates)
        if context is None:
            context = tagged_hash("medivote/ballot/context", election_id, image.to_bytes())
        box = kem.seal(election_key, plaintext, context)
    signature = lsag.sign(signing_digest(election_id, index, box), own_ring, secret, election_id)
    return RankedBallot(election_id=election_id, ring_index=index, box=box, signature=signature)


def open_with_secret(config: ElectionConfig, ballot: RankedBallot) -> tuple[int, ...] | None:
    return open_ranked_ballot(config, ELECTION_KEY, ballot, ballot.box.ephemeral * ELECTION_SECRET)


def accepts(ballot: RankedBallot, config: ElectionConfig = CONFIG, rings: Any = RINGS) -> bool:
    """Verify as the chain would: with the ring the ballot names."""
    result = verify_ranked_ballot(config, ELECTION_KEY, rings[ballot.ring_index], ballot)
    assert result is True or result is False
    return result


@pytest.fixture(scope="module")
def good() -> RankedBallot:
    ballot = cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], RANKING)
    assert accepts(ballot)
    return ballot


# -- the ranking as bytes ----------------------------------------------------------------


def test_encoding_format():
    assert encode_ranking((2, 0, 3, 1), 4) == b"\x00\x04\x02\x00\x03\x01"
    assert encode_ranking([1, 3], 4) == b"\x00\x02\x01\x03\x00\x00"
    assert encode_ranking((), 4) == bytes(6)
    assert encode_ranking(tuple(range(64)), 64) == b"\x00\x40" + bytes(range(64))
    assert ranking_plaintext_bytes(4) == 6 and ballot_ciphertext_bytes(4) == 22


def test_encoding_round_trips_every_ranking():
    lengths = set()
    seen = set()
    for size in range(N_CAND + 1):
        for ranking in itertools.permutations(range(N_CAND), size):
            data = encode_ranking(ranking, N_CAND)
            lengths.add(len(data))
            seen.add(data)
            assert decode_ranking(data, TRUNC) == ranking
            # Without truncation only complete rankings are accepted.
            assert decode_ranking(data, CONFIG) == (ranking if size == N_CAND else None)
    assert lengths == {N_CAND + 2}  # one length, whatever the ranking
    assert len(seen) == 1 + 4 + 12 + 24 + 24  # one encoding per ranking


@pytest.mark.parametrize(
    "ranking",
    [(0, 0, 1, 2), (0, 1, 2, 4), (0, 1, 2, -1), (0, 1, True, 2), "0123", b"\x00\x01", None, 5, (0, 1.0), ("0",)],
)
def test_encode_rejects_what_is_not_a_ranking(ranking):
    with pytest.raises(ValidationError):
        encode_ranking(ranking, 4)


@pytest.mark.parametrize("n", [1, 0, 65, True, "4", None])
def test_encode_rejects_bad_candidate_counts(n):
    with pytest.raises(ValidationError):
        encode_ranking((0,), n)


SPOILED_PLAINTEXTS = [
    b"",
    bytes(5),  # too short
    bytes(7),  # too long
    b"\x00\x04\x02\x00\x03",  # complete ranking, one byte short
    b"\x00\x04\x02\x00\x03\x01\x00",  # one byte long
    b"\x00\x05\x02\x00\x03\x01",  # length prefix beyond the data
    b"\xff\xff\x02\x00\x03\x01",
    b"\x00\x02\x02\x00\x03\x01",  # padding is not zero
    b"\x00\x03\x02\x00\x03\x01",
    b"\x00\x04\x02\x00\x02\x01",  # a candidate twice
    b"\x00\x04\x02\x00\x04\x01",  # a candidate that does not exist
    b"\x00\x04\x02\x00\xff\x01",
    b"\x00\x02\x01\x01\x00\x00",  # truncated and repeated
    b"\x01\x00\x00\x00\x00\x00",  # length 256
]


@pytest.mark.parametrize("data", SPOILED_PLAINTEXTS)
def test_decode_returns_none_for_spoiled_plaintexts(data):
    assert decode_ranking(data, CONFIG) is None
    assert decode_ranking(data, TRUNC) is None


def test_decode_handles_truncation_per_election():
    truncated = b"\x00\x02\x01\x03\x00\x00"
    assert decode_ranking(truncated, TRUNC) == (1, 3)
    assert decode_ranking(truncated, CONFIG) is None
    assert decode_ranking(bytes(6), TRUNC) == ()
    assert decode_ranking(bytes(6), CONFIG) is None
    assert decode_ranking(bytearray(b"\x00\x04\x02\x00\x03\x01"), CONFIG) == (2, 0, 3, 1)
    for junk in (None, "000402000301", 5, [0, 4, 2, 0, 3, 1]):
        assert decode_ranking(junk, CONFIG) is None  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        decode_ranking(bytes(6), None)  # type: ignore[arg-type]


def test_ballot_context_formula():
    image = lsag.key_image(SECRETS[0], EID)
    expected = tagged_hash("medivote/ballot/context", EID, image.to_bytes())
    assert ballot_context(EID, image) == expected
    assert ballot_context(OTHER.election_id, image) != expected
    assert ballot_context(EID, lsag.key_image(SECRETS[1], EID)) != expected
    with pytest.raises(ValidationError):
        ballot_context(EID, INFINITY)
    with pytest.raises(ValidationError):
        ballot_context(EID, image.to_bytes())  # type: ignore[arg-type]
    for bad in (EID[:31], EID.hex(), bytearray(EID), None):
        with pytest.raises(ValidationError):
            ballot_context(bad, image)  # type: ignore[arg-type]


# -- the honest path ---------------------------------------------------------------------


def test_every_voter_can_cast_and_the_ballot_opens(good):
    assert good.election_id == EID
    assert open_with_secret(CONFIG, good) == RANKING
    for index, secret in enumerate(SECRETS[:6]):
        ranking = tuple(itertools.permutations(range(N_CAND)))[index * 3]
        ballot = cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, secret, list(ranking))
        assert ballot.ring_index == ring_of(RINGS, PUBLIC[index])
        assert accepts(ballot)
        assert open_with_secret(CONFIG, ballot) == ranking
        assert len(ballot.box.ciphertext) == ballot_ciphertext_bytes(N_CAND)


def test_forge_helper_makes_valid_ballots():
    ballot = forge(SECRETS[1])
    assert accepts(ballot)
    assert open_with_secret(CONFIG, ballot) == RANKING


def test_ballot_structure(good):
    assert isinstance(good.box, SealedBox) and isinstance(good.signature, RingSignature)
    assert good.key_image == good.signature.key_image == lsag.key_image(SECRETS[0], EID)
    assert len(good.signature.responses) == len(RINGS[good.ring_index])
    # The box is sealed to the election key under the ballot's own context...
    assert kem.verify_box(ELECTION_KEY, good.box, ballot_context(EID, good.key_image))
    # ...and the signature is over the documented digest with the election id as link tag.
    digest = signing_digest(EID, good.ring_index, good.box)
    assert lsag.verify(digest, RINGS[good.ring_index], good.signature, EID)


def test_ciphertext_length_does_not_depend_on_the_ranking():
    lengths = set()
    for ranking in ((0, 1, 2, 3), (3,), (), (1, 2)):
        ballot = cast_ranked_ballot(TRUNC, ELECTION_KEY, TRUNC_RINGS, SECRETS[0], ranking)
        assert verify_ranked_ballot(TRUNC, ELECTION_KEY, TRUNC_RINGS[ballot.ring_index], ballot)
        assert open_with_secret(TRUNC, ballot) == ranking
        lengths.add(len(ballot.box.ciphertext))
        lengths.add(len(canonical_bytes(ballot.to_obj())))
    assert len(lengths) == 2  # one ciphertext length, one encoded ballot length


def test_key_images_link_one_voter_and_separate_voters():
    first = cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], (0, 1, 2, 3))
    second = cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], (3, 2, 1, 0))
    assert first.key_image == second.key_image  # a second ballot is detectable
    assert first.box != second.box and first.signature != second.signature
    images = {
        cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, secret, RANKING).key_image
        for secret in SECRETS[:6]
    }
    assert len(images) == 6
    # In another election the same voter has an unrelated image: ballots are not linkable across elections.
    elsewhere = cast_ranked_ballot(OTHER, ELECTION_KEY, OTHER_RINGS, SECRETS[0], RANKING)
    assert elsewhere.key_image != first.key_image
    assert elsewhere.key_image == lsag.key_image(SECRETS[0], OTHER.election_id)


def test_verify_leaves_ring_lookup_and_double_voting_to_the_caller(good):
    """Documented non-checks: a repeated ballot and a mislabelled ring index both verify."""
    assert accepts(good) and accepts(good)
    index, ring = ring_for(SECRETS[2])
    mislabelled = forge(SECRETS[2], ring_index=index + 7)
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, mislabelled) is True
    # The index is signed all the same: it cannot be changed afterwards.
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, replace(mislabelled, ring_index=index)) is False


# -- encoding ------------------------------------------------------------------------------


def test_round_trip(good):
    obj = good.to_obj()
    assert set(obj) == {"box", "election_id", "ring_index", "signature"}
    assert obj["election_id"] == EID.hex() and obj["ring_index"] == good.ring_index
    decoded = RankedBallot.from_obj(canonical_loads(canonical_bytes(obj)), CONFIG)
    assert decoded == good
    assert decoded.to_obj() == obj
    assert accepts(decoded)


def test_from_obj_is_strict(good):
    obj = good.to_obj()
    box, signature = obj["box"], obj["signature"]
    ct = box["ct"]
    bad_objects: list[Any] = [
        None,
        [],
        "ballot",
        {},
        {**obj, "extra": 1},
        {**obj, "mode": "encrypted_ranking"},
        {**obj, "election_id": OTHER.election_id.hex()},
        {**obj, "election_id": EID.hex().upper()},
        {**obj, "election_id": EID.hex()[:-2]},
        {**obj, "election_id": EID},
        {**obj, "election_id": None},
        {**obj, "ring_index": -1},
        {**obj, "ring_index": MAX_RING_INDEX + 1},
        {**obj, "ring_index": True},
        {**obj, "ring_index": "0"},
        {**obj, "ring_index": None},
        {**obj, "box": None},
        {**obj, "box": {**box, "extra": 1}},
        {**obj, "box": {**box, "ct": ct[:-2]}},  # one byte short
        {**obj, "box": {**box, "ct": ct + "00"}},  # one byte long
        {**obj, "box": {**box, "ct": ct.upper()}},
        {**obj, "box": {**box, "ct": ""}},
        {**obj, "box": {**box, "ct": "00" * 70000}},
        {**obj, "box": {**box, "ct": 5}},
        {**obj, "box": {**box, "ephemeral": "02" + "00" * 32}},
        {**obj, "box": {**box, "ephemeral": box["ephemeral"].upper()}},
        {**obj, "box": {**box, "proof": {"c": "00" * 32}}},
        {**obj, "box": {**box, "proof": {**box["proof"], "s": "ff" * 32}}},
        {**obj, "signature": None},
        {**obj, "signature": {**signature, "extra": 1}},
        {**obj, "signature": {**signature, "s": signature["s"][:1]}},  # a ring of one
        {**obj, "signature": {**signature, "s": signature["s"] * 2}},  # larger than any ring here
        {**obj, "signature": {**signature, "s": signature["s"][:-1] + ["00" * 32]}},
        {**obj, "signature": {**signature, "s": "none"}},
        {**obj, "signature": {**signature, "c0": "00" * 32}},
        {**obj, "signature": {**signature, "c0": signature["c0"].upper()}},
        {**obj, "signature": {**signature, "key_image": "02" + "00" * 32}},
    ]
    for key in obj:
        missing = dict(obj)
        del missing[key]
        bad_objects.append(missing)
    for bad in bad_objects:
        with pytest.raises(ValidationError):
            RankedBallot.from_obj(bad, CONFIG)


def test_from_obj_needs_the_ballots_own_election(good):
    obj = good.to_obj()
    for config in (OTHER, PAIRWISE, make_config(ring_size=1), None, "config"):
        with pytest.raises(ValidationError):
            RankedBallot.from_obj(obj, config)  # type: ignore[arg-type]
    # A ballot for an election with more candidates has a longer ciphertext.
    five = make_config(candidates=("a", "b", "c", "d", "e"))
    rings = assign_rings(five.election_id, ROLL, five.ring_size)
    longer = cast_ranked_ballot(five, ELECTION_KEY, rings, SECRETS[0], (0, 1, 2, 3, 4)).to_obj()
    with pytest.raises(ValidationError):
        RankedBallot.from_obj({**longer, "election_id": EID.hex()}, CONFIG)


def test_from_obj_survives_junk_in_every_field(good):
    obj = good.to_obj()
    junk_values: list[Any] = [None, True, 0, -1, 2**60, "", "00", [], [1], {}, {"a": 1}]
    for key in obj:
        for junk in junk_values:
            if key == "ring_index" and junk == 0 and junk is not True:
                continue  # a legal index
            with pytest.raises(ValidationError):
                RankedBallot.from_obj({**obj, key: junk}, CONFIG)
    for outer in ("box", "signature"):
        for key in obj[outer]:
            for junk in junk_values:
                with pytest.raises(ValidationError):
                    RankedBallot.from_obj({**obj, outer: {**obj[outer], key: junk}}, CONFIG)


def test_to_obj_refuses_what_from_obj_would_not_read(good):
    for bad in (
        replace(good, election_id=EID[:31]),
        replace(good, election_id=EID.hex()),
        replace(good, election_id=bytearray(EID)),
        replace(good, election_id="x" * 32),
        replace(good, ring_index=-1),
        replace(good, ring_index=True),
        replace(good, box=None),
        replace(good, box=replace(good.box, ephemeral=INFINITY)),
        replace(good, box=replace(good.box, ciphertext="00")),
        replace(good, box=replace(good.box, proof=None)),
        replace(good, box=replace(good.box, proof=SigmaProof(N, 1))),
        replace(good, signature=None),
        replace(good, signature=replace(good.signature, key_image=INFINITY)),
        replace(good, signature=replace(good.signature, c0=0)),
        replace(good, signature=replace(good.signature, responses=())),
    ):
        with pytest.raises(ValidationError):
            bad.to_obj()


# -- a ballot is bound to its election, ring and key ------------------------------------------


def test_ballot_does_not_verify_under_another_election(good):
    index = good.ring_index
    assert verify_ranked_ballot(OTHER, ELECTION_KEY, RINGS[index], good) is False
    assert verify_ranked_ballot(OTHER, ELECTION_KEY, OTHER_RINGS[index], good) is False
    assert verify_ranked_ballot(TRUNC, ELECTION_KEY, RINGS[index], good) is False
    # Relabelled for the other election, it still fails: box and signature are bound to the id.
    relabelled = replace(good, election_id=OTHER.election_id)
    assert verify_ranked_ballot(OTHER, ELECTION_KEY, RINGS[index], relabelled) is False
    # The other election's own ballots are fine there and worthless here.
    theirs = cast_ranked_ballot(OTHER, ELECTION_KEY, OTHER_RINGS, SECRETS[0], RANKING)
    assert verify_ranked_ballot(OTHER, ELECTION_KEY, OTHER_RINGS[theirs.ring_index], theirs) is True
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, OTHER_RINGS[theirs.ring_index], theirs) is False


def test_ballot_does_not_verify_under_another_ring(good):
    ring = list(RINGS[good.ring_index])
    other = RINGS[1 - good.ring_index]
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, other, good) is False
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring[::-1], good) is False  # same keys, other order
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring[1:] + ring[:1], good) is False
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring[:2] + [PUBLIC[6]], good) is False
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring[:2], good) is False
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring + [PUBLIC[6]], good) is False
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, good) is True


def test_ballot_does_not_verify_under_another_election_key(good):
    ring = RINGS[good.ring_index]
    assert verify_ranked_ballot(CONFIG, OTHER_KEY, ring, good) is False
    assert verify_ranked_ballot(CONFIG, -ELECTION_KEY, ring, good) is False
    assert verify_ranked_ballot(CONFIG, G, ring, good) is False
    for junk in (INFINITY, None, ELECTION_KEY.to_bytes(), 5):
        assert verify_ranked_ballot(CONFIG, junk, ring, good) is False  # type: ignore[arg-type]


def test_ballot_does_not_verify_under_a_wrong_or_invalid_definition(good):
    ring = RINGS[good.ring_index]
    assert verify_ranked_ballot(PAIRWISE, ELECTION_KEY, ring, good) is False
    assert verify_ranked_ballot(make_config(threshold=0), ELECTION_KEY, ring, good) is False
    for junk in (None, "config", CONFIG.to_obj(), EID):
        assert verify_ranked_ballot(junk, ELECTION_KEY, ring, good) is False  # type: ignore[arg-type]


def test_outsider_cannot_cast_or_forge(good):
    with pytest.raises(ValidationError, match="not on the voter roll"):
        cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, OUTSIDER, RANKING)
    # A valid ring signature over a ring the outsider made up does not verify against a real ring.
    ring = list(RINGS[0])
    fake_ring = ring[:2] + [base_mul(OUTSIDER)]
    forged = forge(OUTSIDER, ring=fake_ring, ring_index=0)
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, fake_ring, forged) is True  # sanity: it is well made
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, forged) is False


# -- tampering with each component -------------------------------------------------------------


def _flip(data: bytes, index: int = 0) -> bytes:
    out = bytearray(data)
    out[index] ^= 1
    return bytes(out)


def tampered(good: RankedBallot) -> dict[str, RankedBallot]:
    box, sig = good.box, good.signature
    other_image = lsag.key_image(SECRETS[1], EID)
    responses = sig.responses
    cases = {
        "election_id": replace(good, election_id=_flip(good.election_id)),
        "election_id of another election": replace(good, election_id=OTHER.election_id),
        "ring_index": replace(good, ring_index=1 - good.ring_index),
        "ring_index + 1": replace(good, ring_index=good.ring_index + 1),
        "ephemeral": replace(good, box=replace(box, ephemeral=box.ephemeral + G)),
        "ephemeral negated": replace(good, box=replace(box, ephemeral=-box.ephemeral)),
        "ciphertext first byte": replace(good, box=replace(box, ciphertext=_flip(box.ciphertext))),
        "ciphertext last byte": replace(good, box=replace(box, ciphertext=_flip(box.ciphertext, -1))),
        "ciphertext shorter": replace(good, box=replace(box, ciphertext=box.ciphertext[:-1])),
        "ciphertext longer": replace(good, box=replace(box, ciphertext=box.ciphertext + b"\x00")),
        "ciphertext empty": replace(good, box=replace(box, ciphertext=b"")),
        "box proof c": replace(good, box=replace(box, proof=replace(box.proof, c=(box.proof.c + 1) % N))),
        "box proof s": replace(good, box=replace(box, proof=replace(box.proof, s=(box.proof.s + 1) % N))),
        "box proof zero": replace(good, box=replace(box, proof=SigmaProof(0, 0))),
        "key image": replace(good, signature=replace(sig, key_image=other_image)),
        "key image + G": replace(good, signature=replace(sig, key_image=sig.key_image + G)),
        "key image negated": replace(good, signature=replace(sig, key_image=-sig.key_image)),
        "c0": replace(good, signature=replace(sig, c0=sig.c0 % (N - 1) + 1)),
        "responses swapped": replace(good, signature=replace(sig, responses=responses[::-1])),
        "one response fewer": replace(good, signature=replace(sig, responses=responses[:-1])),
        "one response more": replace(good, signature=replace(sig, responses=responses + (1,))),
        "no responses": replace(good, signature=replace(sig, responses=())),
    }
    for position in range(len(responses)):
        changed = list(responses)
        changed[position] = changed[position] % (N - 1) + 1
        cases[f"response {position}"] = replace(good, signature=replace(sig, responses=tuple(changed)))
    return cases


def test_every_tampered_component_is_rejected(good):
    ring = RINGS[good.ring_index]
    cases = tampered(good)
    assert len(cases) == 22 + len(ring)
    for name, ballot in cases.items():
        assert ballot != good, name
        assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, ballot) is False, name
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, good) is True


HOSTILE: list[Any] = [None, 0, 1, -1, True, 2**300, "x", b"x", b"", [], (), {}, 1.5, object()]


def _differs(junk: Any, original: Any) -> bool:
    return not (type(junk) is type(original) and junk == original)


def test_verify_never_raises_on_hostile_values(good):
    ring = RINGS[good.ring_index]
    box, sig = good.box, good.signature
    ballots: list[Any] = list(HOSTILE) + [good.to_obj(), (EID, 0, box, sig)]
    for junk in HOSTILE:
        if _differs(junk, good.ring_index):
            ballots.append(replace(good, ring_index=junk))
        ballots.append(replace(good, election_id=junk))
        ballots.append(replace(good, box=junk))
        ballots.append(replace(good, signature=junk))
        ballots.append(replace(good, box=replace(box, ephemeral=junk)))
        ballots.append(replace(good, box=replace(box, ciphertext=junk)))
        ballots.append(replace(good, box=replace(box, proof=junk)))
        ballots.append(replace(good, box=replace(box, proof=replace(box.proof, c=junk))))
        ballots.append(replace(good, box=replace(box, proof=replace(box.proof, s=junk))))
        ballots.append(replace(good, signature=replace(sig, key_image=junk)))
        ballots.append(replace(good, signature=replace(sig, c0=junk)))
        ballots.append(replace(good, signature=replace(sig, responses=junk)))
        ballots.append(replace(good, signature=replace(sig, responses=(junk,) + sig.responses[1:])))
    ballots.append(replace(good, election_id=bytearray(EID)))
    ballots.append(replace(good, box=replace(box, ephemeral=INFINITY)))
    ballots.append(replace(good, box=replace(box, ciphertext=bytearray(box.ciphertext))))
    ballots.append(replace(good, signature=replace(sig, key_image=INFINITY)))
    ballots.append(replace(good, signature=replace(sig, responses=list(sig.responses))))
    for ballot in ballots:
        assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, ballot) is False
    for bad_ring in HOSTILE + [list(ring) + [None], [INFINITY] * 3, list(ring) + [ring[0]], iter(ring), "abc"]:
        assert verify_ranked_ballot(CONFIG, ELECTION_KEY, bad_ring, good) is False
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, list(ring), good) is True


# -- attacks by a registered voter (properly signed forgeries) -----------------------------------


def test_copied_box_resigned_by_another_voter_is_rejected(good):
    """Vote copying: the box only verifies under the key image it was sealed for."""
    victim, copier = ring_mates()
    original = cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, victim, RANKING)
    assert accepts(original)
    copy = forge(copier, box=original.box)
    assert copy.ring_index == original.ring_index and copy.key_image != original.key_image
    # The copier's ring signature itself is perfectly valid...
    digest = signing_digest(EID, copy.ring_index, copy.box)
    assert lsag.verify(digest, RINGS[copy.ring_index], copy.signature, EID) is True
    # ...but the ballot is not, because the box belongs to the victim's key image.
    assert accepts(copy) is False
    # Claiming the victim's key image instead breaks the signature.
    assert accepts(replace(copy, signature=replace(copy.signature, key_image=original.key_image))) is False
    # A voter in the other ring cannot reuse the box either.
    stranger = SECRETS[PUBLIC.index(RINGS[1][0])]
    assert accepts(forge(stranger, box=original.box)) is False


def test_box_sealed_for_another_context_is_rejected():
    voter = SECRETS[0]
    image = lsag.key_image(voter, EID)
    plaintext = encode_ranking(RANKING, N_CAND)
    for context in (
        b"",
        EID,
        tagged_hash("medivote/ballot/context", EID),
        tagged_hash("medivote/ballot/context", OTHER.election_id, image.to_bytes()),
        tagged_hash("medivote/ballot/context", EID, lsag.key_image(SECRETS[1], EID).to_bytes()),
        tagged_hash("medivote/ballot", EID, image.to_bytes()),
    ):
        assert accepts(forge(voter, plaintext=plaintext, context=context)) is False


def test_box_with_a_bad_proof_of_knowledge_is_rejected():
    """Without the proof a voter could submit a box related to somebody else's."""
    voter = SECRETS[0]
    context = ballot_context(EID, lsag.key_image(voter, EID))
    honest = kem.seal(ELECTION_KEY, encode_ranking(RANKING, N_CAND), context)
    no_proof = replace(honest, proof=SigmaProof(1, 1))
    assert accepts(forge(voter, box=no_proof)) is False
    # A proof of knowledge for a different ephemeral point (the voter knows r, not the victim's).
    r = random_scalar()
    borrowed = SealedBox(
        ephemeral=honest.ephemeral + base_mul(r),
        ciphertext=honest.ciphertext,
        proof=schnorr_prove(r, kem._pok_context(ELECTION_KEY, context, honest.ciphertext)),
    )
    assert accepts(forge(voter, box=borrowed)) is False
    assert accepts(forge(voter, box=honest)) is True


def test_box_sealed_to_another_key_is_rejected():
    assert accepts(forge(SECRETS[0], election_key=OTHER_KEY)) is False


@pytest.mark.parametrize("size", [0, 1, 5, 7, 8, 64])
def test_ciphertext_of_another_size_is_rejected(size):
    """Properly sealed and signed, but not this election's ballot size: lengths must not leak."""
    assert accepts(forge(SECRETS[0], plaintext=bytes(size))) is False


@pytest.mark.parametrize("ring_index", [-1, MAX_RING_INDEX + 1, 2**52])
def test_ring_index_out_of_range_is_rejected(ring_index):
    _, ring = ring_for(SECRETS[0])
    ballot = forge(SECRETS[0], ring_index=ring_index)
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, ballot) is False
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, ring, forge(SECRETS[0], ring_index=MAX_RING_INDEX)) is True


def test_rings_the_election_cannot_have_are_rejected():
    """A ring of one would identify its signer; an oversized one is not from assign_rings."""
    alone = [PUBLIC[0]]
    ballot = forge(SECRETS[0], ring=alone, ring_index=0)
    assert lsag.verify(signing_digest(EID, 0, ballot.box), alone, ballot.signature, EID) is True
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, alone, ballot) is False
    crowd = ROLL  # six members; this election's rings have at most four
    ballot = forge(SECRETS[0], ring=crowd, ring_index=0)
    assert lsag.verify(signing_digest(EID, 0, ballot.box), crowd, ballot.signature, EID) is True
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, crowd, ballot) is False
    four = ROLL[:4]
    assert verify_ranked_ballot(CONFIG, ELECTION_KEY, four, forge(SECRETS[0], ring=four, ring_index=0)) is True


def test_signature_over_another_digest_is_rejected():
    voter = SECRETS[0]
    index, ring = ring_for(voter)
    honest = forge(voter)
    for message in (
        b"",
        EID,
        canonical_bytes(honest.box.to_obj()),
        hash_obj("medivote/ballot/ranked/digest", {"box": honest.box.to_obj(), "election_id": EID.hex()}),
        hash_obj(
            "medivote/pairwise/digest",
            {"box": honest.box.to_obj(), "election_id": EID.hex(), "ring_index": index},
        ),
    ):
        signature = lsag.sign(message, ring, voter, EID)
        assert accepts(replace(honest, signature=signature)) is False
    # Signed correctly but with another link tag: the key image would not be this election's.
    wrong_tag = lsag.sign(signing_digest(EID, index, honest.box), ring, voter, OTHER.election_id)
    assert accepts(replace(honest, signature=wrong_tag)) is False


# -- casting rejects ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ranking",
    [(0, 1, 2), (0,), (), (0, 1, 2, 2), (0, 1, 2, 4), (0, 1, 2, -1), (0, 1, 2, True), "0123", None, 7],
)
def test_cast_rejects_rankings_the_election_does_not_accept(ranking):
    with pytest.raises(ValidationError):
        cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, SECRETS[0], ranking)


@pytest.mark.parametrize("ranking", [(0, 0), (4,), (0, 1, 2, 3, 0), ("a",), (None,)])
def test_cast_rejects_invalid_rankings_even_with_truncation(ranking):
    with pytest.raises(ValidationError):
        cast_ranked_ballot(TRUNC, ELECTION_KEY, TRUNC_RINGS, SECRETS[0], ranking)


def test_cast_rejects_bad_arguments():
    args = (ELECTION_KEY, RINGS, SECRETS[0], RANKING)
    for config in (PAIRWISE, make_config(threshold=0), None, "config"):
        with pytest.raises(ValidationError):
            cast_ranked_ballot(config, *args)  # type: ignore[arg-type]
    for key in (INFINITY, None, ELECTION_KEY.to_bytes(), 3):
        with pytest.raises(ValidationError):
            cast_ranked_ballot(CONFIG, key, RINGS, SECRETS[0], RANKING)  # type: ignore[arg-type]
    for secret in (0, N, -1, True, "1", None, 1.0):
        with pytest.raises(CryptoError):
            cast_ranked_ballot(CONFIG, ELECTION_KEY, RINGS, secret, RANKING)  # type: ignore[arg-type]
    for rings in (None, 5, [], [PUBLIC[0]], "rings"):
        with pytest.raises(ValidationError):
            cast_ranked_ballot(CONFIG, ELECTION_KEY, rings, SECRETS[0], RANKING)  # type: ignore[arg-type]
    # Rings this election cannot have: alone in a ring, an oversized ring, a repeated member.
    for rings in ([[PUBLIC[0]]], [ROLL], [[PUBLIC[0], PUBLIC[1], PUBLIC[1]]]):
        with pytest.raises(ValidationError, match="not a ring this election can have"):
            cast_ranked_ballot(CONFIG, ELECTION_KEY, rings, SECRETS[0], RANKING)


# -- opening ----------------------------------------------------------------------------------------


def _sealed(voter: int, plaintext: bytes, config: ElectionConfig = CONFIG, rings: Any = RINGS) -> RankedBallot:
    ballot = forge(voter, config=config, rings=rings, plaintext=plaintext)
    assert accepts(ballot, config, rings), "a spoiled ballot is still a valid ballot"
    return ballot


@pytest.mark.parametrize(
    "plaintext",
    [data for data in SPOILED_PLAINTEXTS if len(data) == 6] + [bytes(6), b"\x00\x02\x01\x03\x00\x00", bytes([255]) * 6],
)
def test_spoiled_plaintexts_open_to_none(plaintext):
    """Sealed and signed correctly by a voter, so it is accepted; the content is not a ranking."""
    assert open_with_secret(CONFIG, _sealed(SECRETS[0], plaintext)) is None


def test_truncated_and_blank_plaintexts_open_only_where_truncation_is_allowed():
    for plaintext, ranking in ((bytes(6), ()), (b"\x00\x02\x01\x03\x00\x00", (1, 3))):
        assert open_with_secret(CONFIG, _sealed(SECRETS[0], plaintext)) is None
        assert open_with_secret(TRUNC, _sealed(SECRETS[0], plaintext, TRUNC, TRUNC_RINGS)) == ranking


def test_ciphertext_that_does_not_authenticate_opens_to_none():
    """A voter needs only the ephemeral secret to make the proof; the ciphertext can be anything."""
    voter = SECRETS[0]
    context = ballot_context(EID, lsag.key_image(voter, EID))
    r = random_scalar()
    for ciphertext in (bytes(22), bytes([7]) * 22, encode_ranking(RANKING, N_CAND) + bytes(16)):
        proof = schnorr_prove(r, kem._pok_context(ELECTION_KEY, context, ciphertext))
        garbage = SealedBox(ephemeral=base_mul(r), ciphertext=ciphertext, proof=proof)
        ballot = forge(voter, box=garbage)
        assert accepts(ballot) is True
        assert open_with_secret(CONFIG, ballot) is None


def test_wrong_shared_point_opens_to_none(good):
    assert open_ranked_ballot(CONFIG, ELECTION_KEY, good, good.box.ephemeral) is None
    assert open_ranked_ballot(CONFIG, ELECTION_KEY, good, G) is None
    wrong = good.box.ephemeral * (ELECTION_SECRET + 1)
    assert open_ranked_ballot(CONFIG, ELECTION_KEY, good, wrong) is None
    right = kem.shared_point(ELECTION_SECRET, good.box)
    assert right == good.box.ephemeral * ELECTION_SECRET
    assert open_ranked_ballot(CONFIG, ELECTION_KEY, good, right) == RANKING


def test_open_raises_for_misuse_only(good):
    shared = good.box.ephemeral * ELECTION_SECRET
    for config in (PAIRWISE, OTHER, TRUNC, make_config(ring_size=1), None):
        with pytest.raises(ValidationError):
            open_ranked_ballot(config, ELECTION_KEY, good, shared)  # type: ignore[arg-type]
    for key in (OTHER_KEY, INFINITY, None):
        with pytest.raises(ValidationError):
            open_ranked_ballot(CONFIG, key, good, shared)  # type: ignore[arg-type]
    for junk in (INFINITY, None, shared.to_bytes(), 5):
        with pytest.raises(ValidationError):
            open_ranked_ballot(CONFIG, ELECTION_KEY, good, junk)  # type: ignore[arg-type]
    box, sig = good.box, good.signature
    for ballot in (
        None,
        good.to_obj(),
        replace(good, election_id=OTHER.election_id),
        replace(good, box=None),
        replace(good, signature=None),
        # A box that does not verify for this ballot is not a spoiled ballot, it is not a ballot.
        replace(good, box=replace(box, ciphertext=_flip(box.ciphertext))),
        replace(good, box=replace(box, ciphertext=box.ciphertext[:-1])),
        replace(good, box=replace(box, proof=SigmaProof(1, 1))),
        replace(good, signature=replace(sig, key_image=lsag.key_image(SECRETS[1], EID))),
        replace(good, signature=replace(sig, key_image=INFINITY)),
    ):
        with pytest.raises(ValidationError):
            open_ranked_ballot(CONFIG, ELECTION_KEY, ballot, shared)  # type: ignore[arg-type]
    # A box that verifies but has the size of another election's ballots: not a ballot of this one.
    for n in (3, 5):
        odd = forge(SECRETS[0], plaintext=encode_ranking(tuple(range(n)), n))
        assert kem.verify_box(ELECTION_KEY, odd.box, ballot_context(EID, odd.key_image))
        with pytest.raises(ValidationError, match="not a ballot of this election"):
            open_ranked_ballot(CONFIG, ELECTION_KEY, odd, odd.box.ephemeral * ELECTION_SECRET)


# -- end to end ---------------------------------------------------------------------------------------


def _run_election(
    config: ElectionConfig, votes: Sequence[tuple[int, ...] | bytes]
) -> tuple[list[tuple[int, ...] | None], list[RankedBallot]]:
    """Voters cast (bytes means: seal this raw plaintext), the chain verifies, the key opens."""
    secret = random_scalar()  # the election key, generated locally for the test
    key = base_mul(secret)
    voters = [hash_to_scalar("test/ballot/e2e", bytes([i])) for i in range(len(votes))]
    rings = assign_rings(config.election_id, [base_mul(x) for x in voters], config.ring_size)
    ballots: list[RankedBallot] = []
    for voter, vote in zip(voters, votes):
        if isinstance(vote, bytes):
            ballot = forge(voter, config=config, rings=rings, plaintext=vote, election_key=key)
        else:
            ballot = cast_ranked_ballot(config, key, rings, voter, vote)
        # Over the wire and back, as the chain would see it.
        ballot = RankedBallot.from_obj(canonical_loads(canonical_bytes(ballot.to_obj())), config)
        assert verify_ranked_ballot(config, key, rings[ballot.ring_index], ballot)
        ballots.append(ballot)
    assert len({ballot.key_image for ballot in ballots}) == len(ballots)
    opened = [
        open_ranked_ballot(config, key, ballot, ballot.box.ephemeral * secret) for ballot in ballots
    ]
    return opened, ballots


def test_end_to_end_tally_matches_plain_rankings():
    # Centre squeeze: 1 beats everyone head to head, instant runoff elects 0.
    plain = [(0, 1, 2, 3)] * 4 + [(2, 1, 0, 3)] * 3 + [(1, 0, 2, 3)] * 2
    config = make_config(ring_size=4)
    opened, ballots = _run_election(config, plain)
    assert opened == plain
    voter_keys = [base_mul(hash_to_scalar("test/ballot/e2e", bytes([i]))) for i in range(9)]
    assert sorted(len(ring) for ring in assign_rings(config.election_id, voter_keys, 4)) == [4, 5]
    seed = config.election_id
    for rule in ("condorcet_irv", "irv", "schulze", "borda"):
        from_chain = tally(rule, 4, rankings=opened, tie_seed=seed)
        direct = tally(rule, 4, rankings=plain, tie_seed=seed)
        assert from_chain.to_obj() == direct.to_obj()
    result = tally(config.tally_rule, 4, rankings=opened, tie_seed=seed)
    assert result.ballots == 9
    assert result.winner == 1 and result.condorcet_winner == 1
    assert result.irv_winner == 0 and result.winners_agree is False
    # The order ballots arrive in does not matter.
    assert tally(config.tally_rule, 4, rankings=opened[::-1], tie_seed=seed).to_obj() == result.to_obj()


def test_end_to_end_with_truncated_blank_and_spoiled_ballots():
    config = make_config(allow_truncation=True, tally_rule="irv", ring_size=4)
    votes: list[tuple[int, ...] | bytes] = [
        (3,),
        (1, 0),
        (),
        (2, 1, 0, 3),
        (3, 2),
        b"\x00\x04\x00\x00\x00\x00",  # spoiled on purpose: candidate 0 four times
        bytes([9]) * 6,  # spoiled: nonsense
    ]
    opened, _ = _run_election(config, votes)
    assert opened == [(3,), (1, 0), (), (2, 1, 0, 3), (3, 2), None, None]
    counted = [ranking for ranking in opened if ranking is not None]
    plain = [vote for vote in votes if not isinstance(vote, bytes)]
    from_chain = tally("irv", 4, rankings=counted, tie_seed=config.election_id)
    assert from_chain.to_obj() == tally("irv", 4, rankings=plain, tie_seed=config.election_id).to_obj()
    assert from_chain.ballots == 5 and from_chain.winner == 3


def test_opens_with_the_shared_point_trustees_reconstruct():
    """The ``shared`` argument is exactly what threshold decryption of the ephemeral point gives."""
    params = threshold.DkgParams(threshold=2, n=3, context=EID)
    joint, shares, verification_keys, _ = threshold.run_local_dkg(params)
    ballot = cast_ranked_ballot(CONFIG, joint, RINGS, SECRETS[0], RANKING)
    assert verify_ranked_ballot(CONFIG, joint, RINGS[ballot.ring_index], ballot)
    context = ballot_context(EID, ballot.key_image)
    partials = [
        threshold.partial_decrypt(index, shares[index - 1], ballot.box.ephemeral, context)
        for index in (1, 3)
    ]
    for partial in partials:
        assert threshold.verify_partial(
            verification_keys[partial.index - 1], ballot.box.ephemeral, partial, context
        )
    shared = threshold.combine_partials(partials, 2)
    assert open_ranked_ballot(CONFIG, joint, ballot, shared) == RANKING
    # One trustee alone reconstructs nothing useful.
    assert open_ranked_ballot(CONFIG, joint, ballot, partials[0].point) is None
