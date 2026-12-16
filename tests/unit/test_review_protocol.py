"""Independent security review of the voting protocol layer.

One section per question of the review brief.  The helpers here rebuild
ballots from the documented transcripts (tags and field names are spelled out
again on purpose), so an attack is assembled the way an attacker would do it:
with public values only, plus the attacker's own registered key.

The attacker in most tests is *Mallory*, an ordinary registered voter.  A
forgery that is properly ring-signed by a roll member gets past every cheap
check, so when it is rejected it is rejected for the one thing it stole.
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import os
import random
import stat
from dataclasses import replace
from math import factorial
from typing import Any, Callable, Sequence

import pytest

from medivote.codec import canonical_bytes, hash_obj, tagged_hash
from medivote.crypto import bitproof, elgamal, kem, keystore
from medivote.crypto import ring as lsag
from medivote.crypto.bitproof import SetMembershipProof
from medivote.crypto.elgamal import Ciphertext
from medivote.crypto.group import G, INFINITY, N, Point, base_mul, hash_to_scalar
from medivote.crypto.kem import SealedBox
from medivote.crypto.sigma import SigmaProof, schnorr_prove
from medivote.crypto.sigs import SigningKey
from medivote.errors import CryptoError, MediVoteError, StorageError, ValidationError
from medivote.protocol import election, roll
from medivote.protocol.ballot import (
    RankedBallot,
    ballot_ciphertext_bytes,
    ballot_context,
    cast_ranked_ballot,
    decode_ranking,
    encode_ranking,
    open_ranked_ballot,
    verify_ranked_ballot,
)
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from medivote.protocol.pairwise import (
    PairwiseBallot,
    add_ballots,
    cast_pairwise_ballot,
    pairs,
    ranking_bits,
    triples,
    verify_pairwise_ballot,
)
from medivote.protocol.roll import (
    RollEntry,
    assign_rings,
    max_ring_members,
    min_ring_members,
    prove_possession,
    ring_members,
    ring_of,
    roll_digest,
    roll_key_id,
    verify_possession,
)
from medivote.protocol.voter import VoterKey

# -- fixtures --------------------------------------------------------------------------


def make_config(**changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {
        "chain_id": "review-chain",
        "title": "Review election",
        "candidates": ("Ada", "Grace", "Linus"),
        "ballot_mode": "encrypted_ranking",
        "tally_rule": "condorcet_irv",
        "allow_truncation": True,
        "opens_at_ms": 1000,
        "closes_at_ms": 2000,
        "registrar": SigningKey(bytes([7]) * 32).public_key,
        "trustees": (
            TrusteeInfo(
                name="trustee-1",
                sign_key=SigningKey(bytes([8]) * 32).public_key,
                transport_key=base_mul(hash_to_scalar("test/review/transport", b"1")),
            ),
        ),
        "threshold": 1,
        "ring_size": 3,
        "nonce": bytes(16),
    }
    fields.update(changes)
    return ElectionConfig(**fields)


def secret(label: int) -> int:
    return hash_to_scalar("test/review/voter", label.to_bytes(4, "big"))


SECRETS = [secret(i) for i in range(6)]
PUBLICS = [base_mul(x) for x in SECRETS]
ALICE, MALLORY = SECRETS[0], SECRETS[1]
ELECTION_SECRET = hash_to_scalar("test/review/election-key")
ELECTION_KEY = base_mul(ELECTION_SECRET)

RANKED = make_config()
RANKED_ID = RANKED.election_id
RANKED_RINGS = assign_rings(RANKED_ID, PUBLICS, RANKED.ring_size)
PAIRWISE = make_config(ballot_mode="pairwise", tally_rule="schulze", allow_truncation=False)
PAIRWISE_ID = PAIRWISE.election_id
PAIRWISE_RINGS = assign_rings(PAIRWISE_ID, PUBLICS, PAIRWISE.ring_size)


def sign_ranked(
    config: ElectionConfig, rings: Sequence[Sequence[Point]], signer: int, box: SealedBox
) -> RankedBallot:
    """A ballot carrying ``box``, properly ring-signed by ``signer`` (documented transcript)."""
    election_id = config.election_id
    index = ring_of(rings, base_mul(signer))
    digest = hash_obj(
        "medivote/ballot/ranked/digest",
        {"box": box.to_obj(), "election_id": election_id.hex(), "ring_index": index},
    )
    signature = lsag.sign(digest, rings[index], signer, election_id)
    return RankedBallot(election_id=election_id, ring_index=index, box=box, signature=signature)


def seal_ranked(
    config: ElectionConfig, rings: Sequence[Sequence[Point]], signer: int, plaintext: bytes
) -> RankedBallot:
    """A properly signed ballot whose box holds any ``plaintext`` the voter likes."""
    image = lsag.key_image(signer, config.election_id)
    box = kem.seal(ELECTION_KEY, plaintext, ballot_context(config.election_id, image))
    return sign_ranked(config, rings, signer, box)


def bit_context(election_id: bytes, image: Point, i: int, j: int) -> bytes:
    return tagged_hash("medivote/pairwise/bit", election_id, image.to_bytes(), bytes((i, j)))


def triple_context(election_id: bytes, image: Point, i: int, j: int, k: int) -> bytes:
    return tagged_hash("medivote/pairwise/triple", election_id, image.to_bytes(), bytes((i, j, k)))


def sign_pairwise(
    config: ElectionConfig,
    rings: Sequence[Sequence[Point]],
    signer: int,
    ciphertexts: Sequence[Ciphertext],
    bit_proofs: Sequence[SetMembershipProof],
    triple_proofs: Sequence[SetMembershipProof],
) -> PairwiseBallot:
    """A pairwise ballot with these parts, properly ring-signed by ``signer``."""
    election_id = config.election_id
    index = ring_of(rings, base_mul(signer))
    body = {
        "bit_proofs": [proof.to_obj() for proof in bit_proofs],
        "ciphertexts": [ct.to_obj() for ct in ciphertexts],
        "election_id": election_id.hex(),
        "ring_index": index,
        "triple_proofs": [proof.to_obj() for proof in triple_proofs],
    }
    signature = lsag.sign(
        hash_obj("medivote/pairwise/digest", body), rings[index], signer, election_id
    )
    return PairwiseBallot(
        election_id=election_id,
        ring_index=index,
        ciphertexts=tuple(ciphertexts),
        bit_proofs=tuple(bit_proofs),
        triple_proofs=tuple(triple_proofs),
        signature=signature,
    )


def best_effort_pairwise(
    config: ElectionConfig,
    key: Point,
    rings: Sequence[Sequence[Point]],
    signer: int,
    values: Sequence[int],
) -> PairwiseBallot:
    """What a cheating voter can build for arbitrary plaintext ``values`` (one per pair).

    Every proof whose statement is true is made honestly; where the statement
    is false (a value or a triple sum outside {0, 1}) the best available
    stand-in is used: an honest proof for the true value, which is a valid
    proof of the wrong statement.
    """
    n = config.n_candidates
    election_id = config.election_id
    image = lsag.key_image(signer, election_id)
    pair_list = pairs(n)
    encrypted = [elgamal.encrypt(key, value) for value in values]
    ciphertexts = [ct for ct, _ in encrypted]
    used = [r for _, r in encrypted]

    def prove(ct: Ciphertext, value: int, r: int, context: bytes) -> SetMembershipProof:
        allowed = (0, 1) if value in (0, 1) else (value, value + 1)
        return bitproof.prove_in_set(key, ct, value, r, allowed, context)

    bit_proofs = [
        prove(ct, value, r, bit_context(election_id, image, i, j))
        for (i, j), ct, value, r in zip(pair_list, ciphertexts, values, used)
    ]
    position = {pair: index for index, pair in enumerate(pair_list)}
    triple_proofs = []
    for i, j, k in triples(n) if n >= 3 else ():
        ij, jk, ik = position[i, j], position[j, k], position[i, k]
        triple_proofs.append(
            prove(
                ciphertexts[ij] + ciphertexts[jk] - ciphertexts[ik],
                values[ij] + values[jk] - values[ik],
                used[ij] + used[jk] - used[ik],
                triple_context(election_id, image, i, j, k),
            )
        )
    return sign_pairwise(config, rings, signer, ciphertexts, bit_proofs, triple_proofs)


def ring_for(rings: Sequence[Sequence[Point]], ballot: Any) -> Sequence[Point]:
    return rings[ballot.ring_index]


# == 1. Ballot independence ==============================================================


def test_helpers_build_valid_ballots() -> None:
    """Control: what the helpers build verifies, so a rejection below is about the attack."""
    ranked = seal_ranked(RANKED, RANKED_RINGS, MALLORY, encode_ranking((2, 0), 3))
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, ring_for(RANKED_RINGS, ranked), ranked)
    honest = best_effort_pairwise(
        PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, MALLORY, ranking_bits((2, 0, 1), 3)
    )
    assert verify_pairwise_ballot(
        PAIRWISE, ELECTION_KEY, ring_for(PAIRWISE_RINGS, honest), honest
    )


def test_ranked_box_cannot_be_recast_under_another_key_image() -> None:
    """Mallory lifts Alice's sealed box, or anything derived from it, into her own ballot."""
    alice = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (1, 2, 0))
    box = alice.box
    mallory_image = lsag.key_image(MALLORY, RANKED_ID)
    mallory_context = ballot_context(RANKED_ID, mallory_image)
    t = hash_to_scalar("test/review/shift")
    attempts = {
        "the box as it is": box,
        # Same ephemeral point and ciphertext, a proof Mallory can make (for another point).
        "own proof on the stolen point": replace(
            box, proof=schnorr_prove(t, tagged_hash("x", mallory_context))
        ),
        # A shifted ephemeral point with a proof for the shift only.
        "shifted point": SealedBox(
            ephemeral=box.ephemeral + base_mul(t),
            ciphertext=box.ciphertext,
            proof=schnorr_prove(
                t,
                tagged_hash(
                    "medivote/kem/pok", ELECTION_KEY.to_bytes(), mallory_context, box.ciphertext
                ),
            ),
        ),
        # Her own ephemeral point with Alice's ciphertext: verifies, but is no copy (see below).
    }
    for name, stolen in attempts.items():
        forged = sign_ranked(RANKED, RANKED_RINGS, MALLORY, stolen)
        assert forged.key_image == mallory_image
        ring = ring_for(RANKED_RINGS, forged)
        assert not verify_ranked_ballot(RANKED, ELECTION_KEY, ring, forged), name

    # The one thing that does verify, Alice's ciphertext under a fresh point of
    # Mallory's own, is not a copy of the vote: the key no longer matches, so it
    # opens as a spoiled ballot and says nothing about Alice's ranking.
    r = hash_to_scalar("test/review/own-ephemeral")
    own = SealedBox(
        ephemeral=base_mul(r),
        ciphertext=box.ciphertext,
        proof=schnorr_prove(
            r,
            tagged_hash(
                "medivote/kem/pok", ELECTION_KEY.to_bytes(), mallory_context, box.ciphertext
            ),
        ),
    )
    forged = sign_ranked(RANKED, RANKED_RINGS, MALLORY, own)
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, ring_for(RANKED_RINGS, forged), forged)
    shared = own.ephemeral * ELECTION_SECRET
    assert open_ranked_ballot(RANKED, ELECTION_KEY, forged, shared) is None


def test_ranked_ballot_is_worthless_in_another_election() -> None:
    """The same roll, the same election key, another election: nothing carries over."""
    alice = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (1, 2, 0))
    for other in (
        make_config(nonce=bytes([1]) * 16),
        make_config(chain_id="other-chain"),
        make_config(title="Review election 2"),
    ):
        other_id = other.election_id
        assert other_id != RANKED_ID
        other_rings = assign_rings(other_id, PUBLICS, other.ring_size)
        with pytest.raises(ValidationError):
            RankedBallot.from_obj(alice.to_obj(), other)
        # As it is, relabelled, and relabelled with the box re-signed by Mallory.
        relabelled = replace(alice, election_id=other_id)
        resigned = sign_ranked(other, other_rings, MALLORY, alice.box)
        for ballot in (alice, relabelled, resigned):
            for ring in other_rings:
                assert not verify_ranked_ballot(other, ELECTION_KEY, ring, ballot)
        # Alice's own ballot there has another nullifier: the two cannot be linked.
        assert lsag.key_image(ALICE, other_id) != alice.key_image


def test_ranked_signature_covers_every_part() -> None:
    """Swap any signed part between two valid ballots of one voter: the result is invalid."""
    one = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (1, 2, 0))
    two = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (0,))
    ring = ring_for(RANKED_RINGS, one)
    assert one.key_image == two.key_image and one.box != two.box
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, ring, one)
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, ring, two)
    mixes = [
        replace(one, box=two.box),
        replace(one, signature=two.signature),
        replace(one, box=replace(one.box, proof=two.box.proof)),
        replace(one, box=replace(one.box, ciphertext=two.box.ciphertext)),
        replace(one, box=replace(one.box, ephemeral=two.box.ephemeral)),
        replace(one, ring_index=one.ring_index + 1),
        replace(one, signature=replace(one.signature, key_image=lsag.key_image(MALLORY, RANKED_ID))),
        replace(one, signature=replace(one.signature, key_image=-one.key_image)),
    ]
    for mixed in mixes:
        assert not verify_ranked_ballot(RANKED, ELECTION_KEY, ring, mixed)
    # The ring is part of the signed statement too, including its order.
    assert not verify_ranked_ballot(RANKED, ELECTION_KEY, tuple(reversed(ring)), one)
    assert not verify_ranked_ballot(RANKED, -ELECTION_KEY, ring, one)


def test_pairwise_ciphertexts_cannot_be_recast_under_another_key_image() -> None:
    """Mallory submits Alice's ciphertexts, or ciphertexts related to them, as her own."""
    alice = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (1, 2, 0))
    mallory_image = lsag.key_image(MALLORY, PAIRWISE_ID)
    blinding = [hash_to_scalar("test/review/blind", bytes([index])) for index in range(3)]
    one = elgamal.encrypt(ELECTION_KEY, 1, 5)[0]
    related = {
        "copied": list(alice.ciphertexts),
        "rerandomised": [
            elgamal.rerandomize(ELECTION_KEY, ct, r)[0]
            for ct, r in zip(alice.ciphertexts, blinding)
        ],
        "negated (the reverse ranking)": [one - ct for ct in alice.ciphertexts],
    }
    for name, ciphertexts in related.items():
        # Honest proofs need the randomness Alice used, which Mallory does not have ...
        for (i, j), ct, r in zip(pairs(3), ciphertexts, blinding):
            for bit in (0, 1):
                with pytest.raises(CryptoError):
                    bitproof.prove_in_set(
                        ELECTION_KEY, ct, bit, r, (0, 1), bit_context(PAIRWISE_ID, mallory_image, i, j)
                    )
        # ... and Alice's proofs are for another key image (and, when changed, another ciphertext).
        forged = sign_pairwise(
            PAIRWISE, PAIRWISE_RINGS, MALLORY, ciphertexts, alice.bit_proofs, alice.triple_proofs
        )
        ring = ring_for(PAIRWISE_RINGS, forged)
        assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, ring, forged), name

    # Each proof is accepted under exactly the documented context and no neighbouring one.
    image = alice.key_image
    for (i, j), ct, proof in zip(pairs(3), alice.ciphertexts, alice.bit_proofs):
        good = bit_context(PAIRWISE_ID, image, i, j)
        assert bitproof.verify_in_set(ELECTION_KEY, ct, (0, 1), proof, good)
        for wrong in (
            bit_context(PAIRWISE_ID, mallory_image, i, j),
            bit_context(RANKED_ID, image, i, j),
            bit_context(PAIRWISE_ID, image, j, i),
            bit_context(PAIRWISE_ID, image, i, (j + 1) % 3),
            triple_context(PAIRWISE_ID, image, i, j, 0),
        ):
            assert not bitproof.verify_in_set(ELECTION_KEY, ct, (0, 1), proof, wrong)
        assert not bitproof.verify_in_set(G, ct, (0, 1), proof, good)


def test_pairwise_ballot_is_worthless_in_another_election() -> None:
    alice = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (1, 2, 0))
    other = make_config(
        ballot_mode="pairwise", tally_rule="schulze", allow_truncation=False, nonce=bytes([9]) * 16
    )
    other_rings = assign_rings(other.election_id, PUBLICS, other.ring_size)
    with pytest.raises(ValidationError):
        PairwiseBallot.from_obj(alice.to_obj(), other)
    relabelled = replace(alice, election_id=other.election_id)
    resigned = sign_pairwise(
        other, other_rings, MALLORY, alice.ciphertexts, alice.bit_proofs, alice.triple_proofs
    )
    for ballot in (alice, relabelled, resigned):
        for ring in other_rings:
            assert not verify_pairwise_ballot(other, ELECTION_KEY, ring, ballot)


def test_pairwise_signature_covers_every_part() -> None:
    one = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (1, 2, 0))
    two = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (1, 2, 0))
    ring = ring_for(PAIRWISE_RINGS, one)
    assert verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, ring, one)
    # Two ballots of one voter for one ranking: every part is interchangeable as far
    # as the proofs go (same key image, same statement), so only the signature
    # stops a mix.
    for field in ("ciphertexts", "bit_proofs", "triple_proofs", "signature"):
        mixed = replace(one, **{field: getattr(two, field)})
        assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, ring, mixed), field
    first = replace(one, bit_proofs=(two.bit_proofs[0],) + one.bit_proofs[1:])
    assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, ring, first)
    assert not verify_pairwise_ballot(
        PAIRWISE, ELECTION_KEY, ring, replace(one, ring_index=one.ring_index + 1)
    )


# == 2. Pairwise soundness ===============================================================


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6])
def test_constraints_admit_exactly_the_strict_rankings(n: int) -> None:
    """Brute force over every bit pattern: bits + triple constraints <=> one of n! rankings.

    Independent of the module except for the *order* of pairs and triples,
    which is checked against a local enumeration first.
    """
    pair_list = [(i, j) for i in range(n) for j in range(i + 1, n)]
    triple_list = [(i, j, k) for i in range(n) for j in range(i + 1, n) for k in range(j + 1, n)]
    assert list(pairs(n)) == pair_list
    if n >= 3:
        assert list(triples(n)) == triple_list
    position = {pair: index for index, pair in enumerate(pair_list)}

    admitted = set()
    for pattern in itertools.product((0, 1), repeat=len(pair_list)):
        if all(
            pattern[position[i, j]] + pattern[position[j, k]] - pattern[position[i, k]] in (0, 1)
            for i, j, k in triple_list
        ):
            admitted.add(pattern)

    from_rankings = set()
    for ranking in itertools.permutations(range(n)):
        place = {candidate: index for index, candidate in enumerate(ranking)}
        bits = tuple(1 if place[i] < place[j] else 0 for i, j in pair_list)
        assert ranking_bits(ranking, n) == bits
        from_rankings.add(bits)

    assert len(from_rankings) == factorial(n)  # every ranking has its own pattern
    assert admitted == from_rankings


@pytest.mark.parametrize(
    "key_secret", [1, 2, N - 1, hash_to_scalar("test/review/known-election-key")]
)
def test_knowing_the_election_secret_does_not_help_a_cheating_voter(key_secret: int) -> None:
    """Election key G, 2G, -G or any key whose secret the voter knows: soundness is unchanged."""
    key = base_mul(key_secret)
    honest = best_effort_pairwise(PAIRWISE, key, PAIRWISE_RINGS, MALLORY, (1, 0, 0))
    ring = ring_for(PAIRWISE_RINGS, honest)
    assert verify_pairwise_ballot(PAIRWISE, key, ring, honest)
    # Pairs are (0,1), (0,2), (1,2).  A value that is not a bit, a negative value,
    # and the two cyclic bit patterns (triple sum 2 and -1).
    for values in ((2, 0, 0), (1, -1, 0), (0, 0, 5), (1, 0, 1), (0, 1, 0)):
        cheat = best_effort_pairwise(PAIRWISE, key, PAIRWISE_RINGS, MALLORY, values)
        assert not verify_pairwise_ballot(PAIRWISE, key, ring, cheat), values
    # Knowing the secret gives no second opening: a ciphertext decrypts to one value.
    ct, r = elgamal.encrypt(key, 2)
    assert elgamal.decrypt(key_secret, ct, 5) == 2
    for claimed in (0, 1):
        with pytest.raises(CryptoError):
            bitproof.prove_in_set(key, ct, claimed, r, (0, 1), b"context")


def test_the_identity_is_never_an_election_key() -> None:
    honest = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, MALLORY, (0, 1, 2))
    ring = ring_for(PAIRWISE_RINGS, honest)
    assert not verify_pairwise_ballot(PAIRWISE, INFINITY, ring, honest)
    with pytest.raises(ValidationError):
        cast_pairwise_ballot(PAIRWISE, INFINITY, PAIRWISE_RINGS, MALLORY, (0, 1, 2))
    ranked = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, MALLORY, (0, 1, 2))
    assert not verify_ranked_ballot(RANKED, INFINITY, ring_for(RANKED_RINGS, ranked), ranked)
    with pytest.raises(ValidationError):
        cast_ranked_ballot(RANKED, INFINITY, RANKED_RINGS, MALLORY, (0, 1, 2))
    # With the identity as key every "ciphertext" would show its value: b = m*G.
    a, b = G * 5, G * 1
    assert not bitproof.verify_in_set(
        INFINITY, Ciphertext(a, b), (0, 1), honest.bit_proofs[0], b"context"
    )


def test_a_ciphertext_under_another_key_is_not_accepted() -> None:
    """Bits encrypted (and honestly proven) under a key of the voter's own choosing."""
    own_key = base_mul(hash_to_scalar("test/review/voters-own-key"))
    ballot = best_effort_pairwise(PAIRWISE, own_key, PAIRWISE_RINGS, MALLORY, (1, 1, 1))
    ring = ring_for(PAIRWISE_RINGS, ballot)
    assert verify_pairwise_ballot(PAIRWISE, own_key, ring, ballot)
    assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, ring, ballot)
    # One foreign ciphertext among honest ones is enough to be refused.
    honest = best_effort_pairwise(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, MALLORY, (1, 1, 1))
    mixed = sign_pairwise(
        PAIRWISE,
        PAIRWISE_RINGS,
        MALLORY,
        (ballot.ciphertexts[0],) + honest.ciphertexts[1:],
        (ballot.bit_proofs[0],) + honest.bit_proofs[1:],
        honest.triple_proofs,
    )
    assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, ring, mixed)


# == 3. Ring assignment ==================================================================


def reference_rings(election_id: bytes, keys: Sequence[Point], ring_size: int) -> list[list[bytes]]:
    """The documented rule, written again without looking at the implementation."""
    encodings = sorted(key.to_bytes() for key in keys)
    digest_input = hashlib.sha256(b"medivote/roll/digest").digest() * 2
    for encoding in encodings:
        digest_input += len(encoding).to_bytes(8, "big") + encoding
    digest = hashlib.sha256(digest_input).digest()

    def order(encoding: bytes) -> bytes:
        data = hashlib.sha256(b"medivote/roll/order").digest() * 2
        for part in (election_id, digest, encoding):
            data += len(part).to_bytes(8, "big") + part
        return hashlib.sha256(data).digest()

    ordered = sorted(encodings, key=lambda encoding: (order(encoding), encoding))
    smallest = max(2, (ring_size + 1) // 2)
    runs = [ordered[start : start + ring_size] for start in range(0, len(ordered), ring_size)]
    if len(runs) > 1 and len(runs[-1]) < smallest:
        tail = runs.pop()
        runs[-1].extend(tail)
    return [sorted(run) for run in runs]


ROLL_KEYS = [base_mul(hash_to_scalar("test/review/roll", bytes([i]))) for i in range(24)]


@pytest.mark.parametrize("ring_size", [2, 3, 4, 5, 8])
def test_every_roll_size_up_to_three_rings(ring_size: int) -> None:
    election_id = tagged_hash("test/review/election", bytes([ring_size]))
    smallest, largest = min_ring_members(ring_size), max_ring_members(ring_size)
    shuffler = random.Random(ring_size)
    for count in range(0, 3 * ring_size + 1):
        keys = ROLL_KEYS[:count]
        if count < 2:
            with pytest.raises(ValidationError):
                assign_rings(election_id, keys, ring_size)
            continue
        rings = assign_rings(election_id, keys, ring_size)
        # A partition of the roll.
        flat = [member for ring in rings for member in ring]
        assert sorted(key.to_bytes() for key in flat) == sorted(key.to_bytes() for key in keys)
        sizes = [len(ring) for ring in rings]
        assert min(sizes) >= 2  # a ring of one names its signer
        if count < ring_size:
            assert sizes == [count]
        else:
            assert all(smallest <= size <= largest for size in sizes)
            assert len(rings) == max(1, (count + ring_size - smallest) // ring_size)
        # Every ring is one the verifier accepts for this election.
        assert all(ring_members(ring, ring_size) == ring for ring in rings)
        # The same as the documented rule, whatever order the keys arrive in.
        expected = reference_rings(election_id, keys, ring_size)
        assert [[member.to_bytes() for member in ring] for ring in rings] == expected
        shuffled = list(keys)
        shuffler.shuffle(shuffled)
        assert assign_rings(election_id, shuffled, ring_size) == rings
        assert assign_rings(election_id, tuple(reversed(keys)), ring_size) == rings


def test_ring_assignment_is_pinned() -> None:
    """A fixed input gives fixed bytes in every process, whatever PYTHONHASHSEED is.

    (The review also ran this file under PYTHONHASHSEED=0, 1, 2 and 4242.)
    """
    rings = assign_rings(bytes(range(32)), ROLL_KEYS[:11], 4)
    encoded = canonical_bytes([[member.to_hex() for member in ring] for ring in rings])
    assert [len(ring) for ring in rings] == [4, 4, 3]
    assert hashlib.sha256(encoded).hexdigest() == PINNED_RINGS_SHA256
    assert roll_digest(ROLL_KEYS[:11]).hex() == PINNED_ROLL_DIGEST


PINNED_RINGS_SHA256 = "d23c8a634c0cffc8091c3f15444a4854b3a3cbf4463317f7ccbd3aaec5658e68"
PINNED_ROLL_DIGEST = "6506d12213d9312de22adf774c0093a11418f142a4fafe8d2eb083ddb2403ab0"


def test_a_key_and_its_negation_cannot_share_a_roll() -> None:
    """One secret, two key images: P and -P on one roll are two votes for one person."""
    election_id = bytes(32)
    x = hash_to_scalar("test/review/double")
    public, negated = base_mul(x), base_mul(N - x)
    assert negated == -public and negated != public
    # Both registrations are genuine, and the two nullifiers are different ...
    for key, own in ((public, x), (negated, N - x)):
        assert verify_possession(key, prove_possession(own, election_id), election_id)
    assert lsag.key_image(x, election_id) != lsag.key_image(N - x, election_id)
    # ... so the roll has to refuse the pair.  They share an x-coordinate.
    assert roll_key_id(public) == roll_key_id(negated) == public.to_bytes()[1:]
    assert len({roll_key_id(key) for key in ROLL_KEYS}) == len(ROLL_KEYS)
    others = ROLL_KEYS[:4]
    for keys in ([public, negated], others + [public, negated], [negated] + others + [public]):
        with pytest.raises(ValidationError, match="x-coordinate"):
            assign_rings(election_id, keys, 3)
    # Either of them alone is an ordinary key; an exact duplicate is refused as before.
    assert assign_rings(election_id, others + [public], 3)
    assert assign_rings(election_id, others + [negated], 3)
    with pytest.raises(ValidationError, match="distinct"):
        assign_rings(election_id, others + [public, public], 3)
    for junk in (None, INFINITY, public.to_bytes(), 5):
        with pytest.raises(ValidationError):
            roll_key_id(junk)  # type: ignore[arg-type]


def _together(rings: Sequence[Sequence[Point]], one: Point, two: Point) -> bool:
    return ring_of(rings, one) == ring_of(rings, two)


def test_the_last_registrant_can_reshuffle_everybody_else() -> None:
    """How much steering there is: the last key decides the whole assignment.

    Two voters who are strangers to the attacker are put into one ring, and
    then into different rings, by nothing more than trying a few keys for the
    last place on the roll.  Each try is one key and one hash per roll key.
    """
    election_id = tagged_hash("test/review/steering")
    others = ROLL_KEYS[:11]
    target_one, target_two = others[0], others[1]
    outcomes: dict[bool, int] = {}
    for attempt in range(1, 200):
        last = base_mul(hash_to_scalar("test/review/grind", attempt.to_bytes(4, "big")))
        rings = assign_rings(election_id, others + [last], 4)
        outcomes.setdefault(_together(rings, target_one, target_two), attempt)
        if len(outcomes) == 2:
            break
    assert set(outcomes) == {True, False}
    assert max(outcomes.values()) <= 60  # chance of sharing a ring is roughly 3 in 11


@pytest.mark.xfail(
    strict=True,
    reason="BREAKING NEEDED: ring assignment needs a seed nobody controls when the last key is "
    "fixed; today the last registrant (or the registrar) re-rolls the whole assignment",
)
def test_who_shares_a_ring_does_not_depend_on_one_late_key() -> None:
    """The property an unsteerable assignment would have (it does not hold today)."""
    election_id = tagged_hash("test/review/steering")
    others = ROLL_KEYS[:11]
    seen = set()
    for attempt in range(1, 30):
        last = base_mul(hash_to_scalar("test/review/grind", attempt.to_bytes(4, "big")))
        rings = assign_rings(election_id, others + [last], 4)
        seen.add(frozenset(frozenset(ring) - {last} for ring in rings))
    # Twelve keys in three rings of four; one key more or less should move at most
    # that key.  With a seed fixed after sealing, the attacker gets one draw.
    assert len(seen) == 1


def test_roll_helpers_raise_only_the_documented_error() -> None:
    assert ring_members(range(10**30), 4) is None  # len() of this raises OverflowError
    ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (0,))
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, range(10**30), ballot) is False  # type: ignore[arg-type]
    pairwise_ballot = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (0, 1, 2))
    assert (
        verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, range(10**30), pairwise_ballot)  # type: ignore[arg-type]
        is False
    )
    for junk in (None, 5, 1.5, G, object(), "0279", b"\x02" * 33):
        with pytest.raises(ValidationError):
            roll_digest(junk)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            add_ballots(PAIRWISE, junk)  # type: ignore[arg-type]
    assert roll_digest(iter(ROLL_KEYS[:3])) == roll_digest(ROLL_KEYS[:3])  # any iterable
    assert add_ballots(PAIRWISE, iter([pairwise_ballot])) == pairwise_ballot.ciphertexts


# == 4. Proofs of possession =============================================================


def test_possession_proof_does_not_transfer_to_a_related_key_or_election() -> None:
    election_id = RANKED_ID
    x = ALICE
    public = base_mul(x)
    proof = prove_possession(x, election_id)
    assert verify_possession(public, proof, election_id)
    c, s = proof.c, proof.s
    # Everything a third party can derive from (c, s) without knowing x.
    derived = [
        proof,
        SigmaProof(c, N - s),
        SigmaProof(N - c, s),
        SigmaProof(N - c, N - s),
        SigmaProof(c, (s + c) % N),
        SigmaProof(c, (s - c) % N),
        SigmaProof(c, (s + 1) % N),
        SigmaProof(s, c),
    ]
    related = [-public, public + G, public - G, public * 2, G]
    for key in related:
        for candidate in derived:
            assert not verify_possession(key, candidate, election_id)
    for candidate in derived[1:]:
        assert not verify_possession(public, candidate, election_id)
    # Another election (another nonce, another chain) and a neighbouring context.
    for other in (make_config(nonce=bytes([3]) * 16), make_config(chain_id="other-chain")):
        assert not verify_possession(public, proof, other.election_id)
        assert verify_possession(public, prove_possession(x, other.election_id), other.election_id)
    # The proof is not a plain Schnorr proof under the bare election id, nor a
    # sealed box's proof of knowledge: the possession tag is in the context.
    assert not verify_possession(public, schnorr_prove(x, election_id), election_id)
    box = SealedBox(ephemeral=public, ciphertext=bytes(21), proof=proof)
    assert not kem.verify_box(ELECTION_KEY, box, election_id)
    # The holder of x can of course register -P as well: that is the roll's to refuse
    # (test_a_key_and_its_negation_cannot_share_a_roll).
    assert verify_possession(-public, prove_possession(N - x, election_id), election_id)
    entry = RollEntry(public=-public, proof=proof)
    assert RollEntry.from_obj(entry.to_obj()) == entry  # decodes; decoding verifies nothing
    assert not verify_possession(entry.public, entry.proof, election_id)


# == 5. Ranked ballots ===================================================================


def test_every_ranked_ballot_has_the_same_size_and_shape() -> None:
    """Complete, truncated, blank and spoiled ballots of one voter: same bytes count."""
    size = ballot_ciphertext_bytes(3)
    plaintexts = [encode_ranking(ranking, 3) for ranking in ((0, 1, 2), (2, 1), (1,), ())]
    garbage = [
        b"[0,1]",  # valid JSON, not a ranking
        b'"abc"',
        b"\xff" * 5,
        bytes(5),  # this one is the blank ranking again
        b"\x00\x03\x00\x00\x00",
        b"\x00\x02\x05\x06\x00",
    ]
    assert all(len(data) == 5 for data in plaintexts + garbage)
    lengths = set()
    for data in plaintexts + garbage:
        ballot = seal_ranked(RANKED, RANKED_RINGS, ALICE, data)
        assert len(ballot.box.ciphertext) == size
        assert verify_ranked_ballot(RANKED, ELECTION_KEY, ring_for(RANKED_RINGS, ballot), ballot)
        obj = ballot.to_obj()
        assert RankedBallot.from_obj(obj, RANKED) == ballot
        lengths.add(len(canonical_bytes(obj)))
        shape = {key: (len(value) if isinstance(value, str) else None) for key, value in obj["box"].items()}
        assert shape == {"ct": 2 * size, "ephemeral": 66, "proof": None}
    assert len(lengths) == 1


@pytest.mark.parametrize(
    "plaintext",
    [
        b'[0,1]',  # JSON text, exactly the right length
        b'"210"',
        b"\x00\x03\x00\x00\x01",  # a candidate twice
        b"\x00\x03\x00\x01\x03",  # a candidate that does not exist
        b"\x00\x02\x00\x01\x02",  # non-zero padding
        b"\x00\x04\x00\x01\x02",  # length prefix beyond the data
        b"\xff\xff\xff\xff\xff",
    ],
)
def test_a_spoiled_ballot_looks_like_any_other_until_it_is_opened(plaintext: bytes) -> None:
    good = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (0, 1, 2))
    spoiled = seal_ranked(RANKED, RANKED_RINGS, ALICE, plaintext)
    ring = ring_for(RANKED_RINGS, good)
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, ring, spoiled)
    assert len(canonical_bytes(spoiled.to_obj())) == len(canonical_bytes(good.to_obj()))
    assert spoiled.key_image == good.key_image and spoiled.ring_index == good.ring_index
    shared = spoiled.box.ephemeral * ELECTION_SECRET
    assert open_ranked_ballot(RANKED, ELECTION_KEY, spoiled, shared) is None
    assert decode_ranking(plaintext, RANKED) is None


def test_a_plaintext_of_another_length_is_refused_before_it_can_stand_out() -> None:
    for plaintext in (b"", bytes(4), bytes(6), b'{"ranking":[0,1,2]}'):
        odd = seal_ranked(RANKED, RANKED_RINGS, ALICE, plaintext)
        assert not verify_ranked_ballot(RANKED, ELECTION_KEY, ring_for(RANKED_RINGS, odd), odd)
        with pytest.raises(ValidationError):
            RankedBallot.from_obj(odd.to_obj(), RANKED)
        with pytest.raises(ValidationError):
            open_ranked_ballot(RANKED, ELECTION_KEY, odd, odd.box.ephemeral * ELECTION_SECRET)


def test_wrong_shared_points_never_open_a_ballot_to_a_ranking() -> None:
    ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (2, 0, 1))
    other = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, MALLORY, (0, 1, 2))
    right = ballot.box.ephemeral * ELECTION_SECRET
    assert open_ranked_ballot(RANKED, ELECTION_KEY, ballot, right) == (2, 0, 1)
    wrong_points = [
        -right,
        right + G,
        right * 2,
        other.box.ephemeral * ELECTION_SECRET,  # the shared point of another ballot
        ballot.box.ephemeral,
        ELECTION_KEY,
        G,
    ]
    for wrong in wrong_points:
        assert open_ranked_ballot(RANKED, ELECTION_KEY, ballot, wrong) is None
    with pytest.raises(ValidationError):
        open_ranked_ballot(RANKED, ELECTION_KEY, ballot, INFINITY)


def test_what_the_public_and_the_trustees_learn_from_a_ranked_ballot() -> None:
    """Documents the privacy model of ``encrypted_ranking`` mode (no assertion of secrecy).

    * Before the tally the public sees the ring and the nullifier, not the ranking.
    * The shared point is all it takes to open a ballot: no secret is needed
      afterwards, so once the trustees publish it *everybody* reads the ranking,
      next to the ballot's ring index and nullifier.
    * Whoever holds the election secret (a quorum of trustees working together)
      can compute that point for any single ballot at any time, off the chain.
    * The voter can recompute the nullifier, so a voter can show anyone which
      published ranking is theirs: the mode is not receipt-free.
    """
    voter = VoterKey(secret=ALICE)
    ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (2, 0, 1))
    public = RankedBallot.from_obj(ballot.to_obj(), RANKED)  # what the chain stores
    assert set(ballot.to_obj()) == {"box", "election_id", "ring_index", "signature"}
    assert PUBLICS[0] in RANKED_RINGS[public.ring_index]  # the ring is public
    assert public.key_image == voter.key_image(RANKED_ID)  # the voter can point at it
    quorum_point = public.box.ephemeral * ELECTION_SECRET
    # From here on only public values are used.
    assert open_ranked_ballot(RANKED, ELECTION_KEY, public, quorum_point) == (2, 0, 1)
    assert kem.open_with_shared_point(
        ELECTION_KEY, quorum_point, public.box, ballot_context(RANKED_ID, public.key_image)
    ) == encode_ranking((2, 0, 1), 3)


# == 6. Election definition ==============================================================


def test_election_id_is_unique_across_chains_and_nonces() -> None:
    base = make_config()
    variants = [
        base,
        make_config(chain_id="review-chain-2"),
        make_config(chain_id="review-chai"),
        make_config(nonce=bytes(15) + b"\x01"),
        make_config(nonce=b"\x01" + bytes(15)),
        make_config(chain_id="review-chain-2", nonce=bytes(15) + b"\x01"),
        make_config(opens_at_ms=1001),
        make_config(ring_size=4),
        make_config(threshold=1, trustees=base.trustees + (TrusteeInfo(
            name="", sign_key=SigningKey(bytes([9]) * 32).public_key, transport_key=G),)),
    ]
    ids = [config.election_id for config in variants]
    assert len(set(ids)) == len(ids)
    assert all(len(election_id) == 32 for election_id in ids)
    # The id is a function of the definition alone: a decoded copy has the same one.
    for config in variants:
        assert ElectionConfig.from_obj(config.to_obj()).election_id == config.election_id
    # Only a valid definition has an id.
    for broken in (make_config(nonce=bytes(15)), make_config(chain_id="Review")):
        with pytest.raises(ValidationError):
            broken.election_id


INVISIBLE = [
    0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180E, 0x180F, 0x2061, 0x2064,
    0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F, 0x3164, 0xFFA0, 0xFFF9, 0xFFFA, 0xFFFB,
    0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF, 0x1FFFE, 0x10FFFF, 0x1BCA0, 0x1D173, 0x1D17A,
    0xE0001, 0xE0020, 0xE0041, 0xE007F, 0xE0100, 0xE01EF,
]  # fmt: skip


@pytest.mark.parametrize("code_point", INVISIBLE)
def test_invisible_characters_cannot_make_look_alike_text(code_point: int) -> None:
    """Characters that show nothing were accepted anywhere in a title or a name."""
    char = chr(code_point)
    for text in ("Ali" + char + "ce", "Alice" + char, char + "Alice", char):
        with pytest.raises(ValidationError):
            make_config(candidates=("Alice", text, "Bob")).validate()
        with pytest.raises(ValidationError):
            make_config(title=text).validate()
        trustee = replace(RANKED.trustees[0], name=text)
        with pytest.raises(ValidationError):
            make_config(trustees=(trustee,)).validate()
        obj = make_config().to_obj()
        obj["title"] = text
        with pytest.raises(ValidationError):
            ElectionConfig.from_obj(obj)


def test_joiners_and_variation_selectors_cannot_make_twin_candidates() -> None:
    zwnj, zwj, selector = "‌", "‍", "️"
    # Legitimate uses stay valid: Persian with a zero width non-joiner, emoji sequences.
    persian = "می" + zwnj + "خواهم"
    family = "\U0001f469" + zwj + "\U0001f467"
    heart = "❤" + selector
    config = make_config(candidates=(persian, family, heart), title=heart)
    assert ElectionConfig.from_obj(config.to_obj()) == config
    # Twins that differ only in characters nobody can see.
    for twin in ("Ali" + zwnj + "ce", "Ali" + zwj + "ce", "A" + selector + "lice", "Al" + zwj + zwnj + "ice"):
        with pytest.raises(ValidationError, match="invisible"):
            make_config(candidates=("Alice", twin, "Bob")).validate()
        make_config(candidates=(twin, "Bob", "Carol")).validate()  # alone it is a name
    with pytest.raises(ValidationError, match="invisible"):
        make_config(candidates=(persian, persian.replace(zwnj, ""), "Bob")).validate()
    # Never first, a joiner never last, never the whole string.
    for text in (zwnj + "Alice", zwj + "Alice", selector + "Alice", "Alice" + zwnj, "Alice" + zwj, zwj, selector):
        with pytest.raises(ValidationError):
            make_config(candidates=("Bob", text)).validate()
        with pytest.raises(ValidationError):
            make_config(title=text).validate()
    # The blank Braille pattern is a space for this purpose.
    for text in ("⠀Alice", "Alice⠀", "⠀"):
        with pytest.raises(ValidationError, match="white space"):
            make_config(title=text).validate()
    make_config(title="Ali⠀ce").validate()


def test_text_lengths_are_counted_in_code_points() -> None:
    """A port that counts UTF-16 units would disagree about these two definitions."""
    astral = "\U0001f5f3"  # one code point, two UTF-16 units
    make_config(title=astral * 200).validate()
    make_config(candidates=(astral * 100, "Bob")).validate()
    with pytest.raises(ValidationError):
        make_config(title=astral * 201).validate()
    with pytest.raises(ValidationError):
        make_config(candidates=(astral * 101, "Bob")).validate()


# -- seeded mutation fuzz of every strict decoder ---------------------------------------

JUNK: list[Any] = [
    None, True, False, 0, 1, -1, 2**53, 2**64, 1.5, "", "00", "zz", "0" * 64, "0" * 66,
    "02" + "0" * 64, "ff" * 33, [], {}, [[]], {"a": 1}, "A" * 64, "\ud800", b"x",
]  # fmt: skip


def _paths(obj: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    found = [prefix]
    if isinstance(obj, dict):
        for key, value in obj.items():
            found.extend(_paths(value, prefix + (key,)))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            found.extend(_paths(value, prefix + (index,)))
    return found


def _mutate(good: Any, rng: random.Random) -> Any:
    """One random change somewhere in a JSON-like object."""
    obj = copy.deepcopy(good)
    path = rng.choice(_paths(obj))
    parent: Any = None
    current: Any = obj
    for step in path:
        parent, current = current, current[step]

    def put(value: Any) -> Any:
        if parent is None:
            return value
        parent[path[-1]] = value
        return obj

    kind = rng.randrange(8)
    if kind == 1 and isinstance(current, str) and current:
        index = rng.randrange(len(current))
        char = rng.choice("0123456789abcdefABCDEFg \x00‮‍­")
        return put(current[:index] + char + current[index + 1 :])
    if kind == 2 and isinstance(current, str):
        return put(current + rng.choice(["0", "00", " ", "a"]))
    if kind == 3 and isinstance(current, str) and current:
        return put(current[: -rng.choice([1, 2])])
    if kind == 4 and isinstance(current, list):
        if current and rng.random() < 0.5:
            current.pop(rng.randrange(len(current)))
        elif current:
            current.insert(rng.randrange(len(current) + 1), copy.deepcopy(rng.choice(current)))
        else:
            current.append(rng.choice(JUNK))
        return obj
    if kind == 5 and isinstance(current, dict):
        if current and rng.random() < 0.5:
            current.pop(rng.choice(list(current)))
        else:
            current[rng.choice(["x", "extra", "c", "s"])] = rng.choice(JUNK)
        return obj
    if kind == 6 and isinstance(current, int) and not isinstance(current, bool):
        return put(current + rng.choice([-1, 1, 2**40, -(2**40), 2**53]))
    if kind == 7 and isinstance(current, str):
        return put(current.upper())
    return put(rng.choice(JUNK))


def _fuzz(good: dict[str, Any], decode: Callable[[Any], Any], rounds: int, seed: int) -> int:
    """Only :class:`ValidationError`, and whatever decodes re-encodes to the very same object."""
    rng = random.Random(seed)
    assert decode(copy.deepcopy(good)).to_obj() == good
    accepted = 0
    for _ in range(rounds):
        mutant = _mutate(good, rng)
        try:
            decoded = decode(copy.deepcopy(mutant))
        except ValidationError:
            continue
        # One encoding per object: an accepted mutant is a different, valid
        # object, and its encoding is exactly what was decoded.
        again = decoded.to_obj()
        assert again == mutant
        assert canonical_bytes(again) == canonical_bytes(mutant)
        accepted += 1
    return accepted


def test_fuzz_election_definition_decoder() -> None:
    config = make_config(
        trustees=RANKED.trustees
        + (TrusteeInfo(name="", sign_key=SigningKey(bytes([9]) * 32).public_key, transport_key=G),)
    )
    accepted = _fuzz(config.to_obj(), ElectionConfig.from_obj, 2500, seed=20261216)
    assert accepted > 50  # the fuzz reaches valid neighbours too, not only junk


def test_fuzz_roll_entry_decoder() -> None:
    entry = VoterKey(secret=ALICE).registration(RANKED_ID)
    _fuzz(entry.to_obj(), RollEntry.from_obj, 1500, seed=1)


def test_fuzz_ranked_ballot_decoder() -> None:
    ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (2, 0))
    _fuzz(ballot.to_obj(), lambda obj: RankedBallot.from_obj(obj, RANKED), 1500, seed=2)


def test_fuzz_pairwise_ballot_decoder() -> None:
    ballot = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (2, 0, 1))
    _fuzz(ballot.to_obj(), lambda obj: PairwiseBallot.from_obj(obj, PAIRWISE), 1500, seed=3)


def test_decoded_ballots_that_differ_never_verify_as_the_original() -> None:
    """No second encoding of a valid ballot: every accepted single-step mutant is invalid."""
    ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (2, 0))
    ring = ring_for(RANKED_RINGS, ballot)
    good = ballot.to_obj()
    rng = random.Random(4)
    checked = 0
    while checked < 25:
        mutant = _mutate(good, rng)
        try:
            decoded = RankedBallot.from_obj(copy.deepcopy(mutant), RANKED)
        except ValidationError:
            continue
        if mutant == good:
            continue
        checked += 1
        assert not verify_ranked_ballot(RANKED, ELECTION_KEY, ring, decoded)


# == 7. Voter key files ==================================================================

FAST = keystore.MIN_SCRYPT_N


def test_key_file_is_private_whatever_the_umask(tmp_path: Any) -> None:
    key = VoterKey(secret=ALICE)
    old = os.umask(0)
    try:
        key.save(tmp_path / "open-umask.key", "correct horse", scrypt_n=FAST)
        os.umask(0o777)
        key.save(tmp_path / "closed-umask.key", "correct horse", scrypt_n=FAST)
    finally:
        os.umask(old)
    for name in ("open-umask.key", "closed-umask.key"):
        assert stat.S_IMODE(os.stat(tmp_path / name).st_mode) == 0o600
        assert VoterKey.load(tmp_path / name, "correct horse") == key
    # Nothing else is left in the directory (no temporary file with the secret).
    assert sorted(os.listdir(tmp_path)) == ["closed-umask.key", "open-umask.key"]
    assert str(ALICE).encode() not in (tmp_path / "open-umask.key").read_bytes()
    assert ALICE.to_bytes(32, "big").hex().encode() not in (tmp_path / "open-umask.key").read_bytes()


def test_overwrite_is_explicit_and_replaces_the_file_not_its_target(tmp_path: Any) -> None:
    old_key, new_key = VoterKey(secret=ALICE), VoterKey(secret=MALLORY)
    path = tmp_path / "voter.key"
    old_key.save(path, "one", scrypt_n=FAST)
    os.chmod(path, 0o644)  # somebody loosened it
    before = path.read_bytes()
    with pytest.raises(StorageError):
        new_key.save(path, "two", scrypt_n=FAST)
    assert path.read_bytes() == before  # refused means untouched
    new_key.save(path, "two", overwrite=True, scrypt_n=FAST)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600  # a new file, private again
    assert VoterKey.load(path, "two") == new_key

    # A symbolic link where the key file should go is never written through.
    victim = tmp_path / "victim.txt"
    victim.write_text("do not touch")
    link = tmp_path / "link.key"
    os.symlink(victim, link)
    with pytest.raises(StorageError):
        new_key.save(link, "two", scrypt_n=FAST)
    assert victim.read_text() == "do not touch"
    new_key.save(link, "two", overwrite=True, scrypt_n=FAST)
    assert victim.read_text() == "do not touch"
    assert not os.path.islink(link) and VoterKey.load(link, "two") == new_key
    # A dangling link counts as an existing file as well.
    dangling = tmp_path / "dangling.key"
    os.symlink(tmp_path / "nowhere", dangling)
    with pytest.raises(StorageError):
        new_key.save(dangling, "two", scrypt_n=FAST)
    assert not (tmp_path / "nowhere").exists()


def test_wrong_passwords_and_spliced_files(tmp_path: Any) -> None:
    alice, mallory = VoterKey(secret=ALICE), VoterKey(secret=MALLORY)
    alice.save(tmp_path / "alice.key", "alice password", scrypt_n=FAST)
    mallory.save(tmp_path / "mallory.key", "mallory password", scrypt_n=FAST)
    for password in ("", "alice passwor", "alice password ", "Alice password", "mallory password"):
        with pytest.raises(CryptoError) as failure:
            VoterKey.load(tmp_path / "alice.key", password)
        assert str(ALICE) not in str(failure.value)
    for bad in (None, b"alice password", 5):
        with pytest.raises(MediVoteError):
            VoterKey.load(tmp_path / "alice.key", bad)  # type: ignore[arg-type]
    # Mallory relabels her own key file with Alice's public key (and the other way
    # round): the label is authenticated, the file no longer opens.
    alice_obj = keystore.load_keyfile(tmp_path / "alice.key")
    mallory_obj = keystore.load_keyfile(tmp_path / "mallory.key")
    for field in ("public", "ct", "salt", "nonce", "kind"):
        spliced = dict(mallory_obj)
        spliced[field] = alice_obj[field] if field != "kind" else "trustee"
        target = tmp_path / f"spliced-{field}.key"
        try:
            keystore.save_keyfile(target, spliced)
        except StorageError:
            continue  # not even a well-formed key file
        with pytest.raises(CryptoError):
            VoterKey.load(target, "mallory password")
    # A key file of another kind with the right password is not a voter key.
    other = keystore.encrypt_key(bytes(31) + b"\x05", "pw", kind="trustee", public="x", scrypt_n=FAST)
    keystore.save_keyfile(tmp_path / "trustee.key", other)
    with pytest.raises(CryptoError):
        VoterKey.load(tmp_path / "trustee.key", "pw")
    # A voter-kind file whose secret is not a scalar in [1, N-1], or of another length.
    raws = (bytes(32), N.to_bytes(32, "big"), b"\xff" * 32, bytes(31), bytes(33))
    for number, raw in enumerate(raws):
        obj = keystore.encrypt_key(raw, "pw", kind="voter", public=G.to_hex(), scrypt_n=FAST)
        target = tmp_path / f"raw-{number}.key"
        keystore.save_keyfile(target, obj)
        with pytest.raises(CryptoError):
            VoterKey.load(target, "pw")
    # A valid secret under a label that is another key's.
    obj = keystore.encrypt_key(
        ALICE.to_bytes(32, "big"), "pw", kind="voter", public=mallory.public.to_hex(), scrypt_n=FAST
    )
    keystore.save_keyfile(tmp_path / "mislabelled.key", obj)
    with pytest.raises(CryptoError, match="does not match"):
        VoterKey.load(tmp_path / "mislabelled.key", "pw")


def test_truncated_and_hostile_key_files(tmp_path: Any) -> None:
    key = VoterKey(secret=ALICE)
    path = tmp_path / "voter.key"
    key.save(path, "pw", scrypt_n=FAST)
    data = path.read_bytes()
    target = tmp_path / "damaged.key"
    # Every truncation, and a flipped byte at a spread of positions.
    damaged = [data[:length] for length in range(0, len(data))]
    for index in range(0, len(data), 7):
        damaged.append(data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :])
    damaged += [data + b"\n", data + data, b"\xef\xbb\xbf" + data, data.replace(b'"', b"'"), b"[]", b"null"]
    for content in damaged:
        target.write_bytes(content)
        with pytest.raises((StorageError, CryptoError)):
            VoterKey.load(target, "pw")
    # A file that asks for the most expensive key derivation is refused before any work.
    obj = keystore.load_keyfile(path)
    costly = dict(obj)
    costly["n"] = keystore.MAX_SCRYPT_N
    target.write_bytes(canonical_bytes(costly))
    with pytest.raises(CryptoError):
        VoterKey.load(target, "pw")
    # Too large, not a regular file, missing.
    target.write_bytes(b" " * (1 << 20))
    with pytest.raises(StorageError):
        VoterKey.load(target, "pw")
    with pytest.raises(StorageError):
        VoterKey.load(tmp_path, "pw")
    with pytest.raises(StorageError):
        VoterKey.load(tmp_path / "missing.key", "pw")
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.key"
        os.mkfifo(fifo)
        with pytest.raises(StorageError):  # and it must not block waiting for a writer
            VoterKey.load(fifo, "pw")
    assert VoterKey.load(path, "pw") == key  # the original was never touched
