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
from medivote.protocol.voter import VoterKey, cast_ballot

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


def reference_rings(
    election_id: bytes, keys: Sequence[Point], ring_size: int, seed: bytes | None = None
) -> list[list[bytes]]:
    """The documented rule, written again without looking at the implementation."""
    encodings = sorted(key.to_bytes() for key in keys)
    digest_input = hashlib.sha256(b"medivote/roll/digest").digest() * 2
    for encoding in encodings:
        digest_input += len(encoding).to_bytes(8, "big") + encoding
    digest = hashlib.sha256(digest_input).digest()

    def order(encoding: bytes) -> bytes:
        if seed is None:
            tag, parts = b"medivote/roll/order", (election_id, digest, encoding)
        else:
            tag, parts = b"medivote/roll/order/seeded", (election_id, digest, seed, encoding)
        data = hashlib.sha256(tag).digest() * 2
        for part in parts:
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
SEED_ONE = tagged_hash("test/review/ring-seed", b"1")
SEED_TWO = tagged_hash("test/review/ring-seed", b"2")


@pytest.mark.parametrize("seed", [None, SEED_ONE, SEED_TWO], ids=["unseeded", "seed-1", "seed-2"])
@pytest.mark.parametrize("ring_size", [2, 3, 4, 5, 8])
def test_every_roll_size_up_to_three_rings(ring_size: int, seed: bytes | None) -> None:
    """Every key in exactly one ring, ring sizes as documented: with and without a seed."""
    election_id = tagged_hash("test/review/election", bytes([ring_size]))
    smallest, largest = min_ring_members(ring_size), max_ring_members(ring_size)
    shuffler = random.Random(ring_size)
    for count in range(0, 3 * ring_size + 1):
        keys = ROLL_KEYS[:count]
        if count < 2:
            with pytest.raises(ValidationError):
                assign_rings(election_id, keys, ring_size, seed=seed)
            continue
        rings = assign_rings(election_id, keys, ring_size, seed=seed)
        assert assign_rings(election_id, keys, ring_size, seed=seed) == rings  # deterministic
        # A partition of the roll: every key in exactly one ring.
        flat = [member for ring in rings for member in ring]
        assert sorted(key.to_bytes() for key in flat) == sorted(key.to_bytes() for key in keys)
        assert all(sum(key in ring for ring in rings) == 1 for key in keys)
        assert all(rings[ring_of(rings, key)].count(key) == 1 for key in keys)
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
        expected = reference_rings(election_id, keys, ring_size, seed)
        assert [[member.to_bytes() for member in ring] for ring in rings] == expected
        shuffled = list(keys)
        shuffler.shuffle(shuffled)
        assert assign_rings(election_id, shuffled, ring_size, seed=seed) == rings
        assert assign_rings(election_id, tuple(reversed(keys)), ring_size, seed=seed) == rings


def test_ring_assignment_is_pinned() -> None:
    """A fixed input gives fixed bytes in every process, whatever PYTHONHASHSEED is.

    (The review also ran this file under PYTHONHASHSEED=0, 1, 2 and 4242.)
    """
    rings = assign_rings(bytes(range(32)), ROLL_KEYS[:11], 4)
    encoded = canonical_bytes([[member.to_hex() for member in ring] for ring in rings])
    assert [len(ring) for ring in rings] == [4, 4, 3]
    assert hashlib.sha256(encoded).hexdigest() == PINNED_RINGS_SHA256
    assert roll_digest(ROLL_KEYS[:11]).hex() == PINNED_ROLL_DIGEST
    # seed=None is the same call: the unseeded rule did not change when the seed was added.
    assert assign_rings(bytes(range(32)), ROLL_KEYS[:11], 4, seed=None) == rings
    # The seeded rule is pinned too, for the ports: seed = 32 bytes 0xA5.
    seeded = assign_rings(bytes(range(32)), ROLL_KEYS[:11], 4, seed=b"\xa5" * 32)
    encoded = canonical_bytes([[member.to_hex() for member in ring] for ring in seeded])
    assert [len(ring) for ring in seeded] == [4, 4, 3]
    assert hashlib.sha256(encoded).hexdigest() == PINNED_SEEDED_RINGS_SHA256
    assert roll_digest(ROLL_KEYS[:11]).hex() == PINNED_ROLL_DIGEST  # the seed is not in the digest


# The first and the last of these three were computed on the code as merged in
# round 2 (before the review touched roll.py).
PINNED_RINGS_SHA256 = "d23c8a634c0cffc8091c3f15444a4854b3a3cbf4463317f7ccbd3aaec5658e68"
PINNED_SEEDED_RINGS_SHA256 = "20b307df4d7429da45fa037e36b1aac35baed778d6b9aed69931b2bc63a5c1ec"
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


GRIND_KEYS = [
    base_mul(hash_to_scalar("test/review/grind", attempt.to_bytes(4, "big")))
    for attempt in range(1, 81)
]


def test_a_late_seed_takes_the_choice_of_rings_away_from_whoever_fixes_the_last_key() -> None:
    """What the unseeded assignment does not guarantee, and what the seeded one does.

    Setting: eleven keys are on the roll; the attacker registers the twelfth
    and wants two strangers, ``one`` and ``two``, to share a ring of four.  By
    chance that happens for about 3 rolls in 11.

    * Unseeded, it is NOT guaranteed that the rings are out of the last
      registrant's hands: the rule is public and has no input the attacker
      lacks, so they evaluate it for each key they could register and submit
      one for which the answer is yes.  They succeed every time.
    * Seeded with a value that does not exist when the roll is sealed, the
      attacker must commit to a key without being able to evaluate the rule.
      The keys they would have picked do no better than any other key: the
      strangers share a ring at the chance rate.
    * The seeded form guarantees nothing if the seed is known in advance: the
      same search then works again.  (Nor does it make one late key move only
      itself; the whole roll is still reshuffled, but blindly.)
    """
    election_id = tagged_hash("test/review/steering")
    others = ROLL_KEYS[:11]
    one, two = others[0], others[1]

    def share(last: Point, seed: bytes | None) -> bool:
        return _together(assign_rings(election_id, others + [last], 4, seed=seed), one, two)

    # Unseeded: the search always ends, and what it finds is exactly what happens.
    picked = [last for last in GRIND_KEYS if share(last, None)]
    by_chance = len(picked) / len(GRIND_KEYS)
    assert 0.15 < by_chance < 0.40  # about 3 in 11 of all keys do it
    assert picked and all(share(last, None) for last in picked)  # success rate of the attack: 1

    # Seeded after sealing: the picked keys are worth what any key is worth.
    late_seeds = [tagged_hash("test/review/late-seed", bytes([index])) for index in range(24)]
    commitments = picked[:12]
    hits = sum(share(last, seed) for last in commitments for seed in late_seeds)
    rate = hits / (len(commitments) * len(late_seeds))
    assert 0.15 < rate < 0.40  # the chance rate again, not 1
    # No committed key is good under every seed, and no seed is good for every key.
    assert all(not all(share(last, seed) for seed in late_seeds) for last in commitments)
    assert all(not all(share(last, seed) for last in commitments) for seed in late_seeds)
    # Knowing the unseeded answer says nothing about the seeded one: the keys the
    # attacker rejected do as well as the keys they picked.
    rejected = [last for last in GRIND_KEYS if not share(last, None)][:12]
    other_hits = sum(share(last, seed) for last in rejected for seed in late_seeds)
    assert abs(other_hits - hits) < 0.15 * len(commitments) * len(late_seeds)

    # What the seed does not give: a seed the attacker has before sealing is no seed.
    known = late_seeds[0]
    picked_with_seed = [last for last in GRIND_KEYS if share(last, known)]
    assert picked_with_seed and picked_with_seed != picked
    assert all(share(last, known) for last in picked_with_seed)


def test_different_seeds_give_different_assignments() -> None:
    election_id = tagged_hash("test/review/seeds")
    keys = ROLL_KEYS  # 24 keys, six rings of four
    seeds = [None] + [tagged_hash("test/review/many-seeds", bytes([index])) for index in range(40)]
    # Seeds that differ in a single bit, at either end, and the all-zero seed.
    seeds += [bytes(32), bytes(31) + b"\x01", b"\x80" + bytes(31), b"\xff" * 32]
    assignments = [assign_rings(election_id, keys, 4, seed=seed) for seed in seeds]
    assert len(set(assignments)) == len(seeds)
    # The seed moves keys between rings; it does not merely renumber the same rings.
    partitions = {frozenset(frozenset(ring) for ring in rings) for rings in assignments}
    assert len(partitions) == len(seeds)
    # Every assignment is a partition into rings of the documented size.
    for rings in assignments:
        assert sorted(key.to_bytes() for ring in rings for key in ring) == sorted(
            key.to_bytes() for key in keys
        )
        assert [len(ring) for ring in rings] == [4] * 6
    # The seed is bound to the election and to the roll: the same seed gives unrelated
    # rings for another election id and for a roll that differs in one key.
    other = assign_rings(tagged_hash("test/review/seeds-2"), keys, 4, seed=SEED_ONE)
    assert other != assign_rings(election_id, keys, 4, seed=SEED_ONE)
    swapped = keys[:-1] + [GRIND_KEYS[0]]
    kept = {frozenset(set(ring) - {keys[-1]}) for ring in assign_rings(election_id, keys, 4, seed=SEED_ONE)}
    moved = {frozenset(set(ring) - {GRIND_KEYS[0]}) for ring in assign_rings(election_id, swapped, 4, seed=SEED_ONE)}
    assert kept != moved


@pytest.mark.parametrize(
    "bad_seed",
    [
        b"",
        bytes(1),
        bytes(31),
        bytes(33),
        bytes(64),
        bytearray(32),
        memoryview(bytes(32)),
        "00" * 32,
        "0" * 32,
        0,
        1,
        2**255,
        True,
        False,
        1.5,
        [0] * 32,
        tuple([0] * 32),
        (bytes(32),),
        G,
        object(),
    ],
    ids=repr,
)
def test_a_seed_of_the_wrong_type_or_length_is_refused(bad_seed: Any) -> None:
    """Only ``None`` or exactly 32 ``bytes``: nothing else is ever hashed as a seed."""
    with pytest.raises(ValidationError, match="ring seed"):
        assign_rings(bytes(32), ROLL_KEYS[:6], 3, seed=bad_seed)
    with pytest.raises(ValidationError, match="ring seed"):
        roll.check_ring_seed(bad_seed)
    # The seed is checked even when another argument is wrong too, and it is
    # keyword-only: a fourth positional argument cannot be mistaken for it.
    with pytest.raises(ValidationError):
        assign_rings(bytes(32), [], 3, seed=bad_seed)
    with pytest.raises(TypeError):
        assign_rings(bytes(32), ROLL_KEYS[:6], 3, bytes(32))  # type: ignore[misc]


def test_good_seeds_and_what_stays_refused_with_one() -> None:
    assert roll.RING_SEED_BYTES == 32
    assert roll.check_ring_seed(None) is None
    assert roll.check_ring_seed(SEED_ONE) == SEED_ONE
    election_id = bytes(32)
    x = hash_to_scalar("test/review/double")
    public = base_mul(x)
    # Every refusal of the unseeded form holds with a seed as well.
    for keys in ([], [public], [public, public], [public, -public], [public, INFINITY], "ab", None):
        with pytest.raises(ValidationError):
            assign_rings(election_id, keys, 3, seed=SEED_ONE)  # type: ignore[arg-type]
    for ring_size in (0, 1, 257, True, 2.0, None):
        with pytest.raises(ValidationError):
            assign_rings(election_id, ROLL_KEYS[:6], ring_size, seed=SEED_ONE)  # type: ignore[arg-type]
    for bad_id in (bytes(31), bytes(33), "00" * 32, None):
        with pytest.raises(ValidationError):
            assign_rings(bad_id, ROLL_KEYS[:6], 3, seed=SEED_ONE)  # type: ignore[arg-type]


def test_a_ballot_signed_for_one_assignment_does_not_verify_in_the_other() -> None:
    """Voters and verifiers must use the same seed: the ring is part of what is signed."""
    unseeded = RANKED_RINGS
    seeded = assign_rings(RANKED_ID, PUBLICS, RANKED.ring_size, seed=SEED_ONE)
    assert seeded != unseeded
    for signer in SECRETS:
        public = base_mul(signer)
        before, after = unseeded[ring_of(unseeded, public)], seeded[ring_of(seeded, public)]
        if before == after:
            continue
        ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, unseeded, signer, (0, 1, 2))
        assert verify_ranked_ballot(RANKED, ELECTION_KEY, before, ballot)
        assert all(not verify_ranked_ballot(RANKED, ELECTION_KEY, ring, ballot) for ring in seeded)
        again = cast_ranked_ballot(RANKED, ELECTION_KEY, seeded, signer, (0, 1, 2))
        assert verify_ranked_ballot(RANKED, ELECTION_KEY, after, again)
        assert all(not verify_ranked_ballot(RANKED, ELECTION_KEY, ring, again) for ring in unseeded)
        # One voter, one nullifier, whichever ring they are put in.
        assert again.key_image == ballot.key_image
        break
    else:
        pytest.fail("the two assignments put every voter in the same ring")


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


# == 8. One voter, one nullifier; no ballot without a roll key ============================

OUTSIDER = hash_to_scalar("test/review/outsider")  # a key that is on no roll
PAIRWISE_FIELDS: dict[str, Any] = {
    "ballot_mode": "pairwise",
    "tally_rule": "schulze",
    "allow_truncation": False,
}
MODES: dict[str, Any] = {
    "ranked": ({}, cast_ranked_ballot, verify_ranked_ballot, RankedBallot),
    "pairwise": (PAIRWISE_FIELDS, cast_pairwise_ballot, verify_pairwise_ballot, PairwiseBallot),
}
# Other elections a ballot could be re-pointed at: everything about them is the
# same (roll, election key, voters) except the one thing named.
REBIND_TARGETS: dict[str, dict[str, Any]] = {
    "another nonce": {"nonce": bytes([1]) * 16},
    "another chain": {"chain_id": "other-chain"},
    "candidates reordered": {"candidates": ("Grace", "Ada", "Linus")},
    "a candidate renamed": {"candidates": ("Ada", "Grace", "Linus T.")},
    "a candidate added": {"candidates": ("Ada", "Grace", "Linus", "Ken")},
    "another ring size": {"ring_size": 4},
    "another closing time": {"closes_at_ms": 2001},
}


def lsag_by_hand(
    message: bytes,
    ring: Sequence[Point],
    index: int,
    closing_secret: int,
    tag: bytes,
    image: Point,
) -> lsag.RingSignature:
    """A linkable ring signature from the textbook, with the key image as a free parameter.

    The signer sits at ``index`` and closes the ring with ``closing_secret``.
    An honest signer passes their secret key ``x`` and ``image = x * H``; a
    cheat passes whatever image they would like to vote under.
    """
    base = lsag.link_base(tag)
    statement = (
        tagged_hash("medivote/ring/digest", *(member.to_bytes() for member in ring)),
        tag,
        image.to_bytes(),
        message,
    )

    def step(left: Point, right: Point) -> int:
        return hash_to_scalar(
            "medivote/challenge/lsag", *statement, left.to_bytes(), right.to_bytes()
        )

    size = len(ring)
    nonce = hash_to_scalar("test/review/lsag/nonce", message, image.to_bytes())
    c = step(base_mul(nonce), base * nonce)
    c0 = 0
    responses = [0] * size
    for offset in range(1, size):
        i = (index + offset) % size
        if i == 0:
            c0 = c
        responses[i] = hash_to_scalar("test/review/lsag/response", message, bytes([i]))
        c = step(base_mul(responses[i]) + ring[i] * c, base * responses[i] + image * c)
    if index == 0:
        c0 = c
    responses[index] = (nonce - c * closing_secret) % N
    return lsag.RingSignature(key_image=image, c0=c0, responses=tuple(responses))


def ranked_digest(election_id: bytes, index: int, box: SealedBox) -> bytes:
    return hash_obj(
        "medivote/ballot/ranked/digest",
        {"box": box.to_obj(), "election_id": election_id.hex(), "ring_index": index},
    )


@pytest.mark.parametrize("mode", sorted(MODES))
def test_key_image_depends_on_the_secret_and_the_election_and_nothing_else(mode: str) -> None:
    fields, cast, verify, _ = MODES[mode]
    config = make_config(**fields)
    election_id = config.election_id
    voter = VoterKey(secret=ALICE)
    expected = lsag.link_base(election_id) * ALICE
    assert voter.key_image(election_id) == expected == lsag.key_image(ALICE, election_id)

    # Same voter, same election: the same nullifier whatever she votes, whichever
    # ring she is in and whoever else is on the roll.
    rolls = {
        "unseeded": assign_rings(election_id, PUBLICS, config.ring_size),
        "seeded": assign_rings(election_id, PUBLICS, config.ring_size, seed=SEED_ONE),
        "bigger roll": assign_rings(election_id, PUBLICS + ROLL_KEYS[:5], config.ring_size),
        "one ring": (tuple(PUBLICS[:2]),),
    }
    assert len({rings[ring_of(rings, voter.public)] for rings in rolls.values()}) == len(rolls)
    for rings in rolls.values():
        for ranking in ((0, 1, 2), (2, 1, 0)):
            ballot = cast(config, ELECTION_KEY, rings, ALICE, ranking)
            assert ballot.key_image == expected
            assert verify(config, ELECTION_KEY, rings[ballot.ring_index], ballot)
    # Nor does it depend on the election key the ballot is encrypted to.
    assert cast(config, G * 7, rolls["unseeded"], ALICE, (0, 1, 2)).key_image == expected

    # Another election: another base point, another nullifier for every voter, and
    # nobody's nullifier in one election is anybody's in another.
    images: dict[bytes, set[Point]] = {election_id: {lsag.key_image(x, election_id) for x in SECRETS}}
    bases = {lsag.link_base(election_id)}
    for changes in REBIND_TARGETS.values():
        other_id = make_config(**{**fields, **changes}).election_id
        images[other_id] = {lsag.key_image(x, other_id) for x in SECRETS}
        bases.add(lsag.link_base(other_id))
    assert len(images) == len(bases) == len(REBIND_TARGETS) + 1
    everything = [image for group in images.values() for image in group]
    assert len(set(everything)) == len(SECRETS) * len(images)
    # A nullifier is not the public key in disguise: neither it nor its base is a
    # value anyone can compute from the roll with a scalar they know.
    assert not set(everything) & ({*PUBLICS} | {-key for key in PUBLICS})
    assert not bases & {G, -G, ELECTION_KEY, *PUBLICS}


@pytest.mark.parametrize("target", sorted(REBIND_TARGETS))
@pytest.mark.parametrize("mode", sorted(MODES))
def test_a_ballot_cannot_be_rebound_to_another_election(mode: str, target: str) -> None:
    fields, cast, verify, ballot_type = MODES[mode]
    config = make_config(**fields)
    other = make_config(**{**fields, **REBIND_TARGETS[target]})
    election_id, other_id = config.election_id, other.election_id
    assert election_id != other_id
    rings = assign_rings(election_id, PUBLICS, config.ring_size)
    other_rings = assign_rings(other_id, PUBLICS, other.ring_size)
    ballot = cast(config, ELECTION_KEY, rings, ALICE, (1, 2, 0))
    home = rings[ballot.ring_index]
    assert verify(config, ELECTION_KEY, home, ballot)

    with pytest.raises(ValidationError):
        ballot_type.from_obj(ballot.to_obj(), other)
    relabelled = replace(ballot, election_id=other_id)
    candidates = [ballot, relabelled]
    obj = ballot.to_obj()
    obj["election_id"] = other_id.hex()
    try:
        candidates.append(ballot_type.from_obj(obj, other))  # decodes when the sizes agree
    except ValidationError:
        assert other.n_candidates != config.n_candidates or other.ring_size != config.ring_size
    # Neither against the rings of the other election nor against the ring it was signed for.
    for candidate in candidates:
        for ring in (*other_rings, home, *rings):
            assert not verify(other, ELECTION_KEY, ring, candidate)
    # And the relabelled ballot is no longer a ballot of its own election either.
    assert not verify(config, ELECTION_KEY, home, relabelled)


@pytest.mark.parametrize("mode", sorted(MODES))
def test_a_ballot_is_bound_to_its_ring_and_its_ring_index(mode: str) -> None:
    fields, cast, verify, _ = MODES[mode]
    config = make_config(**fields)
    rings = assign_rings(config.election_id, PUBLICS, config.ring_size)
    assert len(rings) == 2
    ballot = cast(config, ELECTION_KEY, rings, ALICE, (1, 2, 0))
    home = rings[ballot.ring_index]
    position = home.index(PUBLICS[0])
    stranger = base_mul(OUTSIDER)
    not_alice = next(i for i in range(len(home)) if i != position)
    wrong_rings = {
        "the other ring": rings[1 - ballot.ring_index],
        "reordered": tuple(reversed(home)),
        "rotated": home[1:] + home[:1],
        "one member replaced": tuple(stranger if i == not_alice else key for i, key in enumerate(home)),
        "one member negated": tuple(-key if i == not_alice else key for i, key in enumerate(home)),
        "one member more": home + (stranger,),
        "one member fewer": tuple(key for i, key in enumerate(home) if i != not_alice),
        "the seeded ring": next(
            ring
            for ring in assign_rings(config.election_id, PUBLICS, config.ring_size, seed=SEED_ONE)
            if PUBLICS[0] in ring
        ),
        "the whole roll": tuple(PUBLICS),
        "a list of the same keys in another order": sorted(home, key=lambda key: key.to_bytes()[::-1]),
    }
    assert verify(config, ELECTION_KEY, home, ballot)
    assert verify(config, ELECTION_KEY, list(home), ballot)  # the same ring as a list
    for name, ring in wrong_rings.items():
        if tuple(ring) == home:
            continue
        assert not verify(config, ELECTION_KEY, ring, ballot), name
    # The index is signed: re-pointed, the ballot is good for no ring at all.
    for index in (1 - ballot.ring_index, 2, roll.MAX_RING_INDEX):
        moved = replace(ballot, ring_index=index)
        for ring in rings:
            assert not verify(config, ELECTION_KEY, ring, moved)
    for index in (-1, roll.MAX_RING_INDEX + 1, True, 0.0, None, "0"):
        assert not verify(config, ELECTION_KEY, home, replace(ballot, ring_index=index))


@pytest.mark.parametrize("mode", sorted(MODES))
def test_nobody_without_a_roll_key_gets_a_ballot_accepted(mode: str) -> None:
    fields, cast, verify, _ = MODES[mode]
    config = make_config(**fields)
    election_id = config.election_id
    rings = assign_rings(election_id, PUBLICS, config.ring_size)
    stranger = base_mul(OUTSIDER)
    assert all(stranger not in ring for ring in rings)

    # The honest route is closed ...
    with pytest.raises(ValidationError, match="not on the voter roll"):
        cast(config, ELECTION_KEY, rings, OUTSIDER, (0, 1, 2))
    with pytest.raises(ValidationError, match="not on the voter roll"):
        cast_ballot(config, ELECTION_KEY, rings, VoterKey(secret=OUTSIDER), (0, 1, 2))
    # ... so the outsider signs in a ring of their own making: a real ring with one
    # member swapped for themselves.  The ballot is flawless in every other way
    # (it verifies against the made-up ring), and no real ring accepts it.
    for victim_ring in rings:
        fake = (stranger,) + victim_ring[1:]
        ballot = cast(config, ELECTION_KEY, [fake], OUTSIDER, (0, 1, 2))
        assert verify(config, ELECTION_KEY, fake, ballot)
        for claimed_index in range(len(rings)):
            claimed = replace(ballot, ring_index=claimed_index)
            for ring in rings:
                assert not verify(config, ELECTION_KEY, ring, ballot)
                assert not verify(config, ELECTION_KEY, ring, claimed)

    # A valid ballot body with a signature that was not made with a roll key.
    honest = cast(config, ELECTION_KEY, rings, MALLORY, (0, 1, 2))
    home = rings[honest.ring_index]
    size = len(home)
    good = honest.signature
    possession = prove_possession(OUTSIDER, election_id)
    outsider_image = lsag.key_image(OUTSIDER, election_id)
    forged = [
        lsag.RingSignature(key_image=outsider_image, c0=1, responses=(1,) * size),
        lsag.RingSignature(key_image=good.key_image, c0=1, responses=(1,) * size),
        lsag.RingSignature(key_image=good.key_image, c0=0, responses=(0,) * size),
        lsag.RingSignature(key_image=good.key_image, c0=good.c0, responses=(N,) * size),
        lsag.RingSignature(key_image=INFINITY, c0=good.c0, responses=good.responses),
        lsag.RingSignature(key_image=G, c0=good.c0, responses=good.responses),
        lsag.RingSignature(key_image=good.key_image, c0=(good.c0 + 1) % N, responses=good.responses),
        lsag.RingSignature(key_image=good.key_image, c0=good.c0 + N, responses=good.responses),
        lsag.RingSignature(key_image=good.key_image, c0=good.c0, responses=good.responses[::-1]),
        lsag.RingSignature(key_image=good.key_image, c0=good.c0, responses=good.responses[:-1]),
        lsag.RingSignature(key_image=good.key_image, c0=good.c0, responses=good.responses + (1,)),
        lsag.RingSignature(key_image=good.key_image, c0=good.c0, responses=list(good.responses)),  # type: ignore[arg-type]
        lsag.RingSignature(key_image=good.key_image, c0=True, responses=(True,) * size),
        # A proof of possession is not a ballot signature.
        lsag.RingSignature(key_image=outsider_image, c0=possession.c, responses=(possession.s,) * size),
        # The textbook algorithm run by someone whose key is not in the ring.
        lsag_by_hand(b"m" * 32, home, 0, OUTSIDER, election_id, outsider_image),
        None,
        "signature",
    ]
    for signature in forged:
        assert not verify(config, ELECTION_KEY, home, replace(honest, signature=signature))


def test_a_voter_cannot_vote_under_a_second_key_image() -> None:
    """Mallory is on the roll and wants a second accepted ballot with another nullifier."""
    rings = RANKED_RINGS
    index = ring_of(rings, base_mul(MALLORY))
    home = rings[index]
    position = home.index(base_mul(MALLORY))
    base = lsag.link_base(RANKED_ID)
    honest_image = base * MALLORY
    plaintext = encode_ranking((2, 1, 0), 3)

    def ballot_under(image: Point, closing_secret: int) -> RankedBallot:
        """Everything done right for ``image`` (the box is sealed for it); only the
        ring signature can tell that the image is not Mallory's."""
        box = kem.seal(ELECTION_KEY, plaintext, ballot_context(RANKED_ID, image))
        assert kem.verify_box(ELECTION_KEY, box, ballot_context(RANKED_ID, image))
        signature = lsag_by_hand(
            ranked_digest(RANKED_ID, index, box), home, position, closing_secret, RANKED_ID, image
        )
        return RankedBallot(election_id=RANKED_ID, ring_index=index, box=box, signature=signature)

    # Control: the hand-made signer with the honest image is accepted, so every
    # rejection below is about the image.
    control = ballot_under(honest_image, MALLORY)
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, home, control)
    assert control.key_image == cast_ranked_ballot(RANKED, ELECTION_KEY, rings, MALLORY, (0,)).key_image

    other_secret = (MALLORY + 1) % N
    images = {
        "negated": (-honest_image, N - MALLORY),
        "doubled": (honest_image * 2, (2 * MALLORY) % N),
        "another scalar": (base * other_secret, other_secret),
        "shifted by G": (honest_image + G, MALLORY),
        "her public key": (base_mul(MALLORY), MALLORY),
        "the image of her key in another election": (lsag.key_image(MALLORY, PAIRWISE_ID), MALLORY),
        "an outsider's image": (lsag.key_image(OUTSIDER, RANKED_ID), OUTSIDER),
        "Alice's image (which would also burn Alice's vote)": (lsag.key_image(ALICE, RANKED_ID), ALICE),
    }
    for name, (image, image_secret) in images.items():
        assert image != honest_image
        # Close the ring on the key side (with her real secret) or on the image
        # side (with the scalar behind the image she wants): never both.
        for closing_secret in {MALLORY, image_secret}:
            forged = ballot_under(image, closing_secret)
            assert forged.key_image == image
            assert not verify_ranked_ballot(RANKED, ELECTION_KEY, home, forged), name

    # The library signer under another link tag: a valid signature, of another election.
    for other_tag in (PAIRWISE_ID, bytes(32), RANKED_ID[::-1]):
        image = lsag.key_image(MALLORY, other_tag)
        box = kem.seal(ELECTION_KEY, plaintext, ballot_context(RANKED_ID, image))
        digest = ranked_digest(RANKED_ID, index, box)
        signature = lsag.sign(digest, home, MALLORY, other_tag)
        assert lsag.verify(digest, home, signature, other_tag) and signature.key_image == image
        forged = RankedBallot(election_id=RANKED_ID, ring_index=index, box=box, signature=signature)
        assert not verify_ranked_ballot(RANKED, ELECTION_KEY, home, forged)

    # The negated secret is the key -P, which is not on the roll.
    with pytest.raises(ValidationError, match="not on the voter roll"):
        cast_ranked_ballot(RANKED, ELECTION_KEY, rings, N - MALLORY, (0,))
    with pytest.raises(CryptoError):
        lsag.sign(b"m" * 32, home, N - MALLORY, RANKED_ID)

    # Pairwise mode rests on the same signature: every proof made for the image
    # Mallory would like, and the ballot still fails.
    wanted = lsag.link_base(PAIRWISE_ID) * other_secret
    pairwise_index = ring_of(PAIRWISE_RINGS, base_mul(MALLORY))
    pairwise_home = PAIRWISE_RINGS[pairwise_index]
    ciphertexts, bit_proofs, triple_proofs = pairwise_body(
        PAIRWISE, wanted, ranking_bits((0, 1, 2), 3), [11, 12, 13]
    )
    body = pairwise_body_obj(PAIRWISE_ID, pairwise_index, ciphertexts, bit_proofs, triple_proofs)
    for image, closing_secret, accepted in (
        (wanted, MALLORY, False),
        (wanted, other_secret, False),
        (lsag.key_image(MALLORY, PAIRWISE_ID), MALLORY, False),  # honest image, proofs for another
    ):
        signature = lsag_by_hand(
            hash_obj("medivote/pairwise/digest", body),
            pairwise_home,
            pairwise_home.index(base_mul(MALLORY)),
            closing_secret,
            PAIRWISE_ID,
            image,
        )
        forged = PairwiseBallot(
            election_id=PAIRWISE_ID,
            ring_index=pairwise_index,
            ciphertexts=ciphertexts,
            bit_proofs=bit_proofs,
            triple_proofs=triple_proofs,
            signature=signature,
        )
        assert verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, pairwise_home, forged) is accepted
    # Two honest pairwise ballots of one voter share their image, and the adder refuses the pair.
    one = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, MALLORY, (0, 1, 2))
    two = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, MALLORY, (2, 1, 0))
    assert one.key_image == two.key_image
    with pytest.raises(ValidationError, match="same key image"):
        add_ballots(PAIRWISE, [one, two])


# == 9. Pairwise ballots against the real verifier ========================================

PAIRWISE4 = make_config(**PAIRWISE_FIELDS, candidates=("Ada", "Grace", "Linus", "Ken"))
PAIRWISE4_ID = PAIRWISE4.election_id
PAIRWISE4_RINGS = assign_rings(PAIRWISE4_ID, PUBLICS, PAIRWISE4.ring_size)


def pairwise_body(
    config: ElectionConfig,
    image: Point,
    values: Sequence[int],
    randomness: Sequence[int],
    bit_contexts: dict[int, bytes] | None = None,
    triple_contexts: dict[int, bytes] | None = None,
    key: Point = ELECTION_KEY,
) -> tuple[tuple[Ciphertext, ...], tuple[SetMembershipProof, ...], tuple[SetMembershipProof, ...]]:
    """Ciphertexts and honest proofs for ``values`` with known ``randomness``.

    ``bit_contexts`` / ``triple_contexts`` replace the context of the proof at
    an index, for transplant attacks; by default every proof is made for its
    own position, this election and ``image``.
    """
    n = config.n_candidates
    election_id = config.election_id
    pair_list = pairs(n)
    triple_list = triples(n) if n >= 3 else ()
    ciphertexts = tuple(elgamal.encrypt(key, value, r)[0] for value, r in zip(values, randomness))
    bit_proofs = tuple(
        bitproof.prove_in_set(
            key,
            ciphertexts[index],
            values[index],
            randomness[index],
            (0, 1),
            (bit_contexts or {}).get(index, bit_context(election_id, image, i, j)),
        )
        for index, (i, j) in enumerate(pair_list)
    )
    position = {pair: index for index, pair in enumerate(pair_list)}
    triple_proofs = []
    for index, (i, j, k) in enumerate(triple_list):
        ij, jk, ik = position[i, j], position[j, k], position[i, k]
        triple_proofs.append(
            bitproof.prove_in_set(
                key,
                ciphertexts[ij] + ciphertexts[jk] - ciphertexts[ik],
                values[ij] + values[jk] - values[ik],
                randomness[ij] + randomness[jk] - randomness[ik],
                (0, 1),
                (triple_contexts or {}).get(index, triple_context(election_id, image, i, j, k)),
            )
        )
    return ciphertexts, bit_proofs, tuple(triple_proofs)


def pairwise_body_obj(
    election_id: bytes,
    index: int,
    ciphertexts: Sequence[Ciphertext],
    bit_proofs: Sequence[SetMembershipProof],
    triple_proofs: Sequence[SetMembershipProof],
) -> dict[str, Any]:
    return {
        "bit_proofs": [proof.to_obj() for proof in bit_proofs],
        "ciphertexts": [ct.to_obj() for ct in ciphertexts],
        "election_id": election_id.hex(),
        "ring_index": index,
        "triple_proofs": [proof.to_obj() for proof in triple_proofs],
    }


def _randomness(label: str, count: int) -> list[int]:
    return [hash_to_scalar("test/review/randomness", label.encode(), bytes([k])) for k in range(count)]


def _check_every_pattern(
    config: ElectionConfig, rings: Sequence[Sequence[Point]], alphabet: Sequence[int]
) -> None:
    """Every assignment of plaintexts to the pairs, cast as well as a cheat can."""
    n = config.n_candidates
    rankings = {ranking_bits(ranking, n): ranking for ranking in itertools.permutations(range(n))}
    assert len(rankings) == factorial(n)
    accepted = set()
    home = rings[ring_of(rings, base_mul(MALLORY))]
    for pattern in itertools.product(alphabet, repeat=len(pairs(n))):
        ballot = best_effort_pairwise(config, ELECTION_KEY, rings, MALLORY, pattern)
        verdict = verify_pairwise_ballot(config, ELECTION_KEY, home, ballot)
        assert verdict == (pattern in rankings), pattern
        if verdict:
            # What was accepted is what it claims: the trustees would add exactly these bits.
            opened = tuple(elgamal.decrypt(ELECTION_SECRET, ct, 1) for ct in ballot.ciphertexts)
            assert opened == pattern
            accepted.add(pattern)
    assert accepted == set(rankings)


def test_every_bit_pattern_for_three_candidates_against_the_verifier() -> None:
    """8 patterns, 6 rankings: the two cyclic patterns are refused by the real verifier."""
    _check_every_pattern(PAIRWISE, PAIRWISE_RINGS, (0, 1))


@pytest.mark.slow
def test_every_bit_pattern_for_four_candidates_against_the_verifier() -> None:
    """64 patterns, 24 rankings."""
    _check_every_pattern(PAIRWISE4, PAIRWISE4_RINGS, (0, 1))


@pytest.mark.slow
def test_every_small_plaintext_pattern_for_three_candidates_against_the_verifier() -> None:
    """Values from {-1, 0, 1, 2} in every position: 64 patterns, still exactly the 6 rankings."""
    _check_every_pattern(PAIRWISE, PAIRWISE_RINGS, (-1, 0, 1, 2))


@pytest.mark.parametrize("values", [(2, 1, 0), (0, -1, 0), (1, 2, 1), (-1, 0, 1), (2, 2, 1), (-1, -1, 0)])
def test_a_value_that_is_not_a_bit_is_refused_even_when_the_triple_adds_up(values: tuple[int, ...]) -> None:
    """Plaintexts outside {0, 1} whose triple sum x01 + x12 - x02 is a bit all the same.

    The triple proof of such a ballot is honest and valid; the bit proofs are
    the only thing that refuses it.  Accepted, (2, 1, 0) would count twice for
    candidate 0 over candidate 1.
    """
    x01, x02, x12 = values
    assert x01 + x12 - x02 in (0, 1) and set(values) - {0, 1}
    image = lsag.key_image(MALLORY, PAIRWISE_ID)
    ballot = best_effort_pairwise(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, MALLORY, values)
    combined = ballot.ciphertexts[0] + ballot.ciphertexts[2] - ballot.ciphertexts[1]
    assert bitproof.verify_in_set(
        ELECTION_KEY, combined, (0, 1), ballot.triple_proofs[0], triple_context(PAIRWISE_ID, image, 0, 1, 2)
    )
    home = PAIRWISE_RINGS[ballot.ring_index]
    assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, home, ballot)


@pytest.mark.parametrize("cyclic", [(1, 0, 1), (0, 1, 0)])
def test_no_forged_triple_proof_makes_a_cycle_pass(cyclic: tuple[int, int, int]) -> None:
    """The cyclic patterns of three candidates with every stand-in proof a voter has.

    Pairs are (0,1), (0,2), (1,2); the triple proof is for ct01 + ct12 - ct02,
    which holds 2 for (1, 0, 1) and -1 for (0, 1, 0).  Every bit proof is
    honest, so each ballot fails for its triple proof alone.
    """
    assert cyclic not in {ranking_bits(r, 3) for r in itertools.permutations(range(3))}
    image = lsag.key_image(MALLORY, PAIRWISE_ID)
    r = _randomness("cycle", 3)
    encrypted = [elgamal.encrypt(ELECTION_KEY, bit, rand)[0] for bit, rand in zip(cyclic, r)]
    context = triple_context(PAIRWISE_ID, image, 0, 1, 2)
    bit_proofs = [
        bitproof.prove_in_set(
            ELECTION_KEY, encrypted[index], cyclic[index], r[index], (0, 1), bit_context(PAIRWISE_ID, image, i, j)
        )
        for index, (i, j) in enumerate(pairs(3))
    ]
    combined = encrypted[0] + encrypted[2] - encrypted[1]
    total = cyclic[0] + cyclic[2] - cyclic[1]
    combined_r = r[0] + r[2] - r[1]
    assert total in (2, -1)
    # An honest proof does not exist ...
    for claimed in (0, 1):
        with pytest.raises(CryptoError):
            bitproof.prove_in_set(ELECTION_KEY, combined, claimed, combined_r, (0, 1), context)
    with pytest.raises(CryptoError):
        bitproof.prove_in_set(ELECTION_KEY, combined, total, combined_r, (0, 1), context)
    # ... so these are the substitutes.
    honest_parts = pairwise_body(PAIRWISE, image, (1, 1, 1), _randomness("other", 3))
    c, s = hash_to_scalar("test/review/sim", b"c"), hash_to_scalar("test/review/sim", b"s")
    substitutes = {
        "a proof for the true value in a set that contains it": bitproof.prove_in_set(
            ELECTION_KEY, combined, total, combined_r, (total, total + 1), context
        ),
        "the same with the set on the other side": bitproof.prove_in_set(
            ELECTION_KEY, combined, total, combined_r, (total - 1, total), context
        ),
        "the triple proof of an honest ballot of the same voter": honest_parts[2][0],
        "one of this ballot's own bit proofs": bit_proofs[0],
        "a bit proof made under the triple's context": bitproof.prove_in_set(
            ELECTION_KEY, encrypted[0], cyclic[0], r[0], (0, 1), context
        ),
        "made-up numbers": SetMembershipProof(challenges=(c, s), responses=(s, c)),
        "zeros": SetMembershipProof(challenges=(0, 0), responses=(0, 0)),
        "challenges that sum to zero": SetMembershipProof(challenges=(c, N - c), responses=(s, s)),
    }
    home = PAIRWISE_RINGS[ring_of(PAIRWISE_RINGS, base_mul(MALLORY))]
    for name, substitute in substitutes.items():
        ballot = sign_pairwise(PAIRWISE, PAIRWISE_RINGS, MALLORY, encrypted, bit_proofs, [substitute])
        # Every bit proof is fine: the ballot fails for the triple alone.
        for (i, j), ct, proof in zip(pairs(3), ballot.ciphertexts, ballot.bit_proofs):
            assert bitproof.verify_in_set(ELECTION_KEY, ct, (0, 1), proof, bit_context(PAIRWISE_ID, image, i, j))
        assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, home, ballot), name


def test_pairwise_proofs_cannot_be_moved_between_positions_ballots_or_elections() -> None:
    """Honest values, honest proofs, made for the wrong place: the context is all that differs."""
    alice_images = {}

    def verdicts(config: ElectionConfig, rings: Sequence[Sequence[Point]]) -> Callable[..., bool]:
        image = lsag.key_image(MALLORY, config.election_id)
        home = rings[ring_of(rings, base_mul(MALLORY))]
        n = config.n_candidates
        bits = ranking_bits(tuple(range(n)), n)
        assert set(bits) == {1}  # so every proof's *statement* stays true wherever it is moved
        r = _randomness("transplant", len(bits))
        alice_images[config.election_id] = lsag.key_image(ALICE, config.election_id)

        def verdict(bit_contexts: dict[int, bytes], triple_contexts: dict[int, bytes]) -> bool:
            parts = pairwise_body(config, image, bits, r, bit_contexts, triple_contexts)
            ballot = sign_pairwise(config, rings, MALLORY, *parts)
            return verify_pairwise_ballot(config, ELECTION_KEY, home, ballot)

        return verdict

    # Three candidates: pairs (0,1), (0,2), (1,2) and the one triple.
    election_id = PAIRWISE_ID
    image = lsag.key_image(MALLORY, election_id)
    other_election = make_config(**PAIRWISE_FIELDS, nonce=bytes([5]) * 16)
    other_id = other_election.election_id
    verdict = verdicts(PAIRWISE, PAIRWISE_RINGS)
    alice_image = alice_images[election_id]
    pair_list = pairs(3)
    assert verdict({}, {})  # control
    wrong_bit_contexts = {
        "the next pair": bit_context(election_id, image, *pair_list[1]),
        "the last pair": bit_context(election_id, image, *pair_list[-1]),
        "the pair reversed": bit_context(election_id, image, 1, 0),
        "another voter's ballot": bit_context(election_id, alice_image, 0, 1),
        "another election": bit_context(other_id, image, 0, 1),
        "her image in another election": bit_context(election_id, lsag.key_image(MALLORY, other_id), 0, 1),
        "a triple's context": triple_context(election_id, image, 0, 1, 2),
        "the triple tag with a pair": tagged_hash("medivote/pairwise/triple", election_id, image.to_bytes(), bytes((0, 1))),
        "no position": tagged_hash("medivote/pairwise/bit", election_id, image.to_bytes()),
        "no context": b"",
    }
    for name, context in wrong_bit_contexts.items():
        assert not verdict({0: context}, {}), name
    # Two positions exchanged, both proofs otherwise perfect.
    assert not verdict(
        {0: bit_context(election_id, image, *pair_list[1]), 1: bit_context(election_id, image, *pair_list[0])}, {}
    )
    wrong_triple_contexts = {
        "the triple reordered": triple_context(election_id, image, 0, 2, 1),
        "another voter's ballot": triple_context(election_id, alice_image, 0, 1, 2),
        "another election": triple_context(other_id, image, 0, 1, 2),
        "a pair's context": bit_context(election_id, image, 0, 1),
        "the bit tag with a triple": tagged_hash("medivote/pairwise/bit", election_id, image.to_bytes(), bytes((0, 1, 2))),
        "no context": b"",
    }
    for name, context in wrong_triple_contexts.items():
        assert not verdict({}, {0: context}), name

    # Four candidates have four triples: a proof made for a neighbouring triple.
    verdict4 = verdicts(PAIRWISE4, PAIRWISE4_RINGS)
    image4 = lsag.key_image(MALLORY, PAIRWISE4_ID)
    triple_list = triples(4)
    assert verdict4({}, {})  # control
    assert not verdict4({}, {0: triple_context(PAIRWISE4_ID, image4, *triple_list[1])})
    assert not verdict4({}, {3: triple_context(PAIRWISE4_ID, image4, *triple_list[0])})
    assert not verdict4(
        {},
        {
            0: triple_context(PAIRWISE4_ID, image4, *triple_list[1]),
            1: triple_context(PAIRWISE4_ID, image4, *triple_list[0]),
        },
    )

    # A voter's own complete, valid ballot of one election, re-signed by her for another
    # election with the same roll, candidates and election key.
    bits, r = (1, 1, 1), _randomness("transplant", 3)
    home = PAIRWISE_RINGS[ring_of(PAIRWISE_RINGS, base_mul(MALLORY))]
    other_rings = assign_rings(other_id, PUBLICS, other_election.ring_size)
    mine = pairwise_body(PAIRWISE, image, bits, r)
    moved = sign_pairwise(other_election, other_rings, MALLORY, *mine)
    assert not verify_pairwise_ballot(
        other_election, ELECTION_KEY, other_rings[moved.ring_index], moved
    )
    # Under an election key the voter chose herself the proofs are for another statement.
    own_key = base_mul(hash_to_scalar("test/review/voters-own-key"))
    foreign = sign_pairwise(
        PAIRWISE, PAIRWISE_RINGS, MALLORY, *pairwise_body(PAIRWISE, image, bits, r, key=own_key)
    )
    assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, home, foreign)
    assert verify_pairwise_ballot(PAIRWISE, own_key, home, foreign)


def test_a_bit_proof_cannot_be_turned_into_a_proof_for_the_opposite_vote() -> None:
    """Mallory wants to cancel Alice: the reverse ranking, built from Alice's ballot alone.

    ``E(1) - ct`` encrypts the opposite bit, and the two branches of Alice's
    0/1 proof are, up to signs, the two branches of a proof for it.  Every such
    rearrangement is tried; the challenge hashes the ciphertext and the key
    image, so none of them is a proof.
    """
    alice = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (1, 2, 0))
    one = Ciphertext(INFINITY, G)  # the trivial encryption of 1 (randomness 0)
    reversed_cts = [one - ct for ct in alice.ciphertexts]
    opened = tuple(elgamal.decrypt(ELECTION_SECRET, ct, 1) for ct in reversed_cts)
    assert opened == ranking_bits((0, 2, 1), 3)  # Alice's ranking upside down: a valid vote

    def rearrangements(proof: SetMembershipProof) -> list[SetMembershipProof]:
        (c0, c1), (s0, s1) = proof.challenges, proof.responses
        found = []
        for challenges in ((c0, c1), (c1, c0)):
            for responses in ((s0, s1), (s1, s0)):
                for sign_c in (1, -1):
                    for sign_s in (1, -1):
                        found.append(
                            SetMembershipProof(
                                challenges=tuple((sign_c * c) % N for c in challenges),
                                responses=tuple((sign_s * s) % N for s in responses),
                            )
                        )
        return found

    home = PAIRWISE_RINGS[ring_of(PAIRWISE_RINGS, base_mul(MALLORY))]
    variants = [rearrangements(proof) for proof in alice.bit_proofs]
    triple_variants = rearrangements(alice.triple_proofs[0])
    for image in (alice.key_image, lsag.key_image(MALLORY, PAIRWISE_ID)):
        for (i, j), ct, candidates in zip(pairs(3), reversed_cts, variants):
            for candidate in candidates:
                assert not bitproof.verify_in_set(
                    ELECTION_KEY, ct, (0, 1), candidate, bit_context(PAIRWISE_ID, image, i, j)
                )
    for number in range(len(triple_variants)):
        forged = sign_pairwise(
            PAIRWISE,
            PAIRWISE_RINGS,
            MALLORY,
            reversed_cts,
            [candidates[number] for candidates in variants],
            [triple_variants[number]],
        )
        assert not verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, home, forged)


def test_the_pairwise_signature_covers_every_single_ciphertext_and_proof() -> None:
    """Change one element to another *valid* one: only the signature can notice, and it does."""
    config, rings, election_id = PAIRWISE, PAIRWISE_RINGS, PAIRWISE_ID
    image = lsag.key_image(MALLORY, election_id)
    home = rings[ring_of(rings, base_mul(MALLORY))]
    bits = ranking_bits((2, 0, 1), 3)
    r = _randomness("covered", 3)
    first = pairwise_body(config, image, bits, r)
    again = pairwise_body(config, image, bits, r)  # the same ciphertexts, fresh proofs
    assert first[0] == again[0]
    signed = sign_pairwise(config, rings, MALLORY, *first)
    assert verify_pairwise_ballot(config, ELECTION_KEY, home, signed)

    def check(ciphertexts: Any, bit_proofs: Any, triple_proofs: Any, what: str) -> None:
        changed = replace(
            signed,
            ciphertexts=tuple(ciphertexts),
            bit_proofs=tuple(bit_proofs),
            triple_proofs=tuple(triple_proofs),
        )
        assert changed != signed, what
        assert not verify_pairwise_ballot(config, ELECTION_KEY, home, changed), what
        # Signed afresh the very same parts are a valid ballot: nothing but the
        # signature was wrong with it.
        fresh = sign_pairwise(config, rings, MALLORY, ciphertexts, bit_proofs, triple_proofs)
        assert verify_pairwise_ballot(config, ELECTION_KEY, home, fresh), what

    for index in range(len(first[1])):
        assert first[1][index] != again[1][index]
        proofs = first[1][:index] + (again[1][index],) + first[1][index + 1 :]
        check(first[0], proofs, first[2], f"bit proof {index}")
    for index in range(len(first[2])):
        assert first[2][index] != again[2][index]
        proofs = first[2][:index] + (again[2][index],) + first[2][index + 1 :]
        check(first[0], first[1], proofs, f"triple proof {index}")
    for index in range(len(first[0])):
        # One ciphertext re-encrypted (same bit), with every proof that depends on it redone.
        other_r = list(r)
        other_r[index] = hash_to_scalar("test/review/reencrypt", bytes([index]))
        redone = pairwise_body(config, image, bits, other_r)
        assert [k for k in range(3) if redone[0][k] != first[0][k]] == [index]
        check(*redone, f"ciphertext {index}")
    # Dropping, repeating or reordering elements is refused before any proof is looked at.
    for field in ("ciphertexts", "bit_proofs", "triple_proofs"):
        value = getattr(signed, field)
        for broken in (value[:-1], value + value[:1], value[::-1], list(value), ()):
            if broken == value:  # reversing the single triple proof changes nothing
                continue
            assert not verify_pairwise_ballot(config, ELECTION_KEY, home, replace(signed, **{field: broken}))


def test_degenerate_combinations_do_not_break_the_verifier() -> None:
    """Randomness chosen so that ct01 + ct12 - ct02 is the neutral element: no crash, no pass."""
    image = lsag.key_image(MALLORY, PAIRWISE_ID)
    home = PAIRWISE_RINGS[ring_of(PAIRWISE_RINGS, base_mul(MALLORY))]
    r01, r12 = _randomness("degenerate", 2)
    randomness = [r01, (r01 + r12) % N, r12]  # pairs (0,1), (0,2), (1,2)
    bits = (1, 1, 0)  # 0 over 1, 0 over 2, 2 over 1: the ranking (0, 2, 1); triple sum 1 + 0 - 1 = 0
    assert bits == ranking_bits((0, 2, 1), 3)
    encrypted = [elgamal.encrypt(ELECTION_KEY, bit, rand)[0] for bit, rand in zip(bits, randomness)]
    combined = encrypted[0] + encrypted[2] - encrypted[1]
    assert combined.a.is_infinity and combined.b.is_infinity
    bit_proofs = [
        bitproof.prove_in_set(
            ELECTION_KEY, encrypted[index], bits[index], randomness[index], (0, 1), bit_context(PAIRWISE_ID, image, i, j)
        )
        for index, (i, j) in enumerate(pairs(3))
    ]
    filler = pairwise_body(PAIRWISE, image, (1, 1, 1), _randomness("filler", 3))[2][0]
    ballot = sign_pairwise(PAIRWISE, PAIRWISE_RINGS, MALLORY, encrypted, bit_proofs, [filler])
    # The combination "encrypts" 0 with randomness 0: it shows its value to everybody.
    # The verifier refuses it (an honest voter draws new randomness; see _MAX_ATTEMPTS).
    assert verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, home, ballot) is False
    for proof in (SetMembershipProof(challenges=(0, 0), responses=(0, 0)), bit_proofs[0]):
        ballot = sign_pairwise(PAIRWISE, PAIRWISE_RINGS, MALLORY, encrypted, bit_proofs, [proof])
        assert verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, home, ballot) is False


# == 10. Ranked ballots: the sealed ranking =================================================


def test_a_sealed_ranking_cannot_be_swapped_under_a_valid_signature() -> None:
    """Alice's key image is public, so anyone can seal a box that fits her ballot.

    Mallory intercepts Alice's ballot and replaces the box by one of her own
    making for Alice's context.  The box is as valid as Alice's; the ring
    signature over it is what refuses the swap.
    """
    alice = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (0, 1, 2))
    home = RANKED_RINGS[alice.ring_index]
    context = ballot_context(RANKED_ID, alice.key_image)
    swapped_box = kem.seal(ELECTION_KEY, encode_ranking((2, 1, 0), 3), context)
    assert kem.verify_box(ELECTION_KEY, swapped_box, context)
    swapped = replace(alice, box=swapped_box)
    # It would open to Mallory's ranking if it were ever accepted ...
    shared = swapped_box.ephemeral * ELECTION_SECRET
    assert open_ranked_ballot(RANKED, ELECTION_KEY, swapped, shared) == (2, 1, 0)
    # ... and it is not accepted, decoded from the wire or not.
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, home, alice)
    assert not verify_ranked_ballot(RANKED, ELECTION_KEY, home, swapped)
    assert not verify_ranked_ballot(
        RANKED, ELECTION_KEY, home, RankedBallot.from_obj(swapped.to_obj(), RANKED)
    )
    # Each part of the box alone, too.
    for part in ("ephemeral", "ciphertext", "proof"):
        mixed = replace(alice, box=replace(alice.box, **{part: getattr(swapped_box, part)}))
        assert not verify_ranked_ballot(RANKED, ELECTION_KEY, home, mixed), part
    # A single flipped bit of the ciphertext, anywhere.
    for index in range(len(alice.box.ciphertext)):
        data = bytearray(alice.box.ciphertext)
        data[index] ^= 0x01
        flipped = replace(alice, box=replace(alice.box, ciphertext=bytes(data)))
        assert not verify_ranked_ballot(RANKED, ELECTION_KEY, home, flipped)
    # Mallory signing the swapped box herself has her own image: the box is not for it.
    assert not verify_ranked_ballot(
        RANKED,
        ELECTION_KEY,
        RANKED_RINGS[ring_of(RANKED_RINGS, base_mul(MALLORY))],
        sign_ranked(RANKED, RANKED_RINGS, MALLORY, swapped_box),
    )


MALFORMED_RANKINGS: list[Any] = [
    (0, 0),
    (0, 1, 1),
    (1, 0, 1),
    (3,),
    (0, 1, 3),
    (-1,),
    (0, 1, 2, 0),
    (0, 1, 2, 3),
    (255,),
    (256,),
    (2**64,),
    (True, 0, 2),
    (False,),
    (0.0, 1, 2),
    (1.5,),
    ("0", "1", "2"),
    (None,),
    ((0,), 1, 2),
    "012",
    b"\x00\x01\x02",
    bytearray(b"\x00\x01\x02"),
    {0, 1, 2},
    {0: 1},
    range(3),
    iter((0, 1, 2)),
    None,
    5,
    True,
]


@pytest.mark.parametrize("ranking", MALFORMED_RANKINGS, ids=repr)
def test_a_malformed_ranking_is_refused_when_the_ballot_is_cast(ranking: Any) -> None:
    strict = make_config(allow_truncation=False)
    strict_rings = assign_rings(strict.election_id, PUBLICS, strict.ring_size)
    for config, rings in ((RANKED, RANKED_RINGS), (strict, strict_rings), (PAIRWISE, PAIRWISE_RINGS)):
        with pytest.raises(ValidationError):
            cast_ballot(config, ELECTION_KEY, rings, VoterKey(secret=ALICE), ranking)
    with pytest.raises(ValidationError):
        cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, ranking)
    with pytest.raises(ValidationError):
        cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, ranking)
    with pytest.raises(ValidationError):
        encode_ranking(ranking, 3)
    with pytest.raises(ValidationError):
        ranking_bits(ranking, 3)


def test_an_incomplete_ranking_is_refused_where_truncation_is_not_allowed() -> None:
    strict = make_config(allow_truncation=False)
    strict_rings = assign_rings(strict.election_id, PUBLICS, strict.ring_size)
    for ranking in ((), (0,), (0, 1), [], [2, 0]):
        with pytest.raises(ValidationError, match="every candidate"):
            cast_ranked_ballot(strict, ELECTION_KEY, strict_rings, ALICE, ranking)
        with pytest.raises(ValidationError):
            cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, ranking)
        # Where it is allowed the same ranking is a ballot (a blank one included).
        ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, ranking)
        shared = ballot.box.ephemeral * ELECTION_SECRET
        assert open_ranked_ballot(RANKED, ELECTION_KEY, ballot, shared) == tuple(ranking)
    for ranking in itertools.permutations(range(3)):
        ballot = cast_ranked_ballot(strict, ELECTION_KEY, strict_rings, ALICE, ranking)
        shared = ballot.box.ephemeral * ELECTION_SECRET
        assert open_ranked_ballot(strict, ELECTION_KEY, ballot, shared) == ranking


@pytest.mark.parametrize("allow_truncation", [True, False])
def test_exactly_one_plaintext_per_ranking_and_everything_else_is_spoiled(allow_truncation: bool) -> None:
    """Differential test of ``decode_ranking`` against a table of every valid plaintext."""
    config = make_config(allow_truncation=allow_truncation)
    n = 3
    valid: dict[bytes, tuple[int, ...]] = {}
    for length in range(n + 1):
        if length < n and not allow_truncation:
            continue
        for ranking in itertools.permutations(range(n), length):
            valid[bytes([0, length]) + bytes(ranking) + bytes(n - length)] = ranking
    assert len(valid) == (16 if allow_truncation else 6)
    for plaintext, ranking in valid.items():
        assert encode_ranking(ranking, n) == plaintext

    accepted = 0
    high_bytes, low_bytes, body_bytes = (0, 1, 255), (0, 1, 2, 3, 4, 5, 255), (0, 1, 2, 3, 4, 255)
    for high, low in itertools.product(high_bytes, low_bytes):
        for body in itertools.product(body_bytes, repeat=n):
            plaintext = bytes((high, low) + body)
            decoded = decode_ranking(plaintext, config)
            assert decoded == valid.get(plaintext), plaintext
            accepted += decoded is not None
    assert accepted == len(valid)
    # Any other length is spoiled, whatever it holds; so is anything that is not bytes.
    for other in (b"", bytes(1), bytes(4), bytes(6), bytes(5) + b"\x00", b"\x00\x03\x00\x01", "\x00" * 5, None, 5, [0] * 5):
        assert decode_ranking(other, config) is None  # type: ignore[arg-type]


def test_spoiled_ballots_are_counted_as_spoiled_and_the_tally_goes_on() -> None:
    """Garbage sealed by voters, opened by the trustees, never reaches the counting rule."""
    from medivote.errors import TallyError
    from medivote.tally import tally

    honest = {0: (0, 1, 2), 1: (0, 2, 1), 2: (1, 0), 3: ()}
    garbage = {4: b"\x00\x03\x00\x00\x01", 5: b"\xff\xff\xff\xff\xff"}
    ballots = []
    for voter_index, ranking in honest.items():
        ballots.append(cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, SECRETS[voter_index], ranking))
    for voter_index, plaintext in garbage.items():
        ballots.append(seal_ranked(RANKED, RANKED_RINGS, SECRETS[voter_index], plaintext))
    assert len({ballot.key_image for ballot in ballots}) == len(ballots) == 6

    opened = []
    for ballot in ballots:
        # Every one of them is accepted when cast: nobody can tell before the tally.
        assert verify_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS[ballot.ring_index], ballot)
        opened.append(open_ranked_ballot(RANKED, ELECTION_KEY, ballot, ballot.box.ephemeral * ELECTION_SECRET))
    spoiled = [ranking for ranking in opened if ranking is None]
    counted = [ranking for ranking in opened if ranking is not None]
    assert len(spoiled) == 2 and counted == list(honest.values())

    result = tally(RANKED.tally_rule, RANKED.n_candidates, rankings=counted, tie_seed=RANKED_ID)
    expected = tally(RANKED.tally_rule, 3, rankings=list(honest.values()), tie_seed=RANKED_ID)
    assert result == expected and result.ballots == 4 and result.winner == 0
    # The counting rule itself refuses what is not a ranking: None must be filtered out,
    # which is what a spoiled ballot's ``None`` is for.
    with pytest.raises(TallyError):
        tally(RANKED.tally_rule, 3, rankings=opened, tie_seed=RANKED_ID)


# == 11. Decoders, byte by byte =============================================================


def _mutate_bytes(data: bytes, rng: random.Random) -> bytes:
    index = rng.randrange(len(data))
    kind = rng.randrange(8)
    if kind == 0:
        return data[:index] + bytes([data[index] ^ (1 << rng.randrange(8))]) + data[index + 1 :]
    if kind == 1:
        return data[:index] + data[index + 1 :]
    if kind == 2:
        return data[:index] + bytes([rng.choice(b' \n\t0aAfF"{}[],:\\-.eE')]) + data[index:]
    if kind == 3:
        end = min(len(data), index + rng.randrange(1, 80))
        return data[:end] + data[index:end] + data[end:]
    if kind == 4:
        return data[:index] + data[index : index + 1].swapcase() + data[index + 1 :]
    if kind == 5:
        return data[:index]
    if kind == 6:
        other = rng.randrange(len(data))
        low, high = sorted((index, other))
        return data[:low] + data[high : high + 1] + data[low + 1 : high] + data[low : low + 1] + data[high + 1 :]
    return data[:index] + bytes([rng.choice(b"0123456789abcdef")]) + data[index + 1 :]


def _fuzz_bytes(original: Any, decode: Callable[[Any], Any], rounds: int, seed: int) -> int:
    """Nothing but the documented errors, and one byte string per accepted object.

    Bytes are turned into an object by ``canonical_loads`` (which may raise
    :class:`EncodingError`; that layer is the codec's) and into a ballot by
    ``decode`` (which may raise :class:`ValidationError` and nothing else).
    Whatever is accepted encodes back to the very bytes it came from, so two
    different byte strings can never decode to the same object.
    """
    from medivote.codec import canonical_loads
    from medivote.errors import EncodingError

    good = canonical_bytes(original.to_obj())
    assert decode(canonical_loads(good)) == original
    rng = random.Random(seed)
    accepted: dict[bytes, Any] = {good: original}
    for _ in range(rounds):
        mutant = _mutate_bytes(good, rng)
        if rng.random() < 0.2:
            mutant = _mutate_bytes(mutant, rng) if mutant else mutant
        try:
            obj = canonical_loads(mutant)
        except EncodingError:
            continue
        try:
            decoded = decode(obj)
        except ValidationError:
            continue
        assert canonical_bytes(decoded.to_obj()) == mutant
        assert (decoded == original) == (mutant == good)
        accepted[mutant] = decoded
    # Different accepted byte strings are different objects.
    assert len({canonical_bytes(decoded.to_obj()) for decoded in accepted.values()}) == len(accepted)
    return len(accepted) - 1


def _text_variants(value: str) -> list[str]:
    return [
        value.upper(), value.swapcase(), " " + value, value + " ", "0x" + value, value + "\n",
        value[:-1], value + "0", "0" + value, value[:-2], value + "00", "00" + value, "", value * 2,
    ]  # fmt: skip


@pytest.mark.parametrize("mode", sorted(MODES))
def test_no_two_byte_strings_decode_to_the_same_ballot(mode: str) -> None:
    from medivote.codec import canonical_loads
    from medivote.errors import EncodingError

    fields, cast, verify, ballot_type = MODES[mode]
    config = make_config(**fields)
    rings = assign_rings(config.election_id, PUBLICS, config.ring_size)
    ballot = cast(config, ELECTION_KEY, rings, ALICE, (2, 0, 1))
    home = rings[ballot.ring_index]

    def decode(obj: Any) -> Any:
        return ballot_type.from_obj(obj, config)

    _fuzz_bytes(ballot, decode, 600, seed=11)

    # Every other spelling of each text field: refused, or a different ballot that does
    # not verify.  (Upper-case hex, padding, prefixes, truncation, extension.)
    good_obj = ballot.to_obj()
    good_bytes = canonical_bytes(good_obj)
    spellings = 0
    for path in _paths(good_obj):
        obj = copy.deepcopy(good_obj)
        parent: Any = None
        leaf: Any = obj
        for step in path:
            parent, leaf = leaf, leaf[step]
        if not isinstance(leaf, str):
            continue
        for variant in _text_variants(leaf):
            if variant == leaf:
                continue
            parent[path[-1]] = variant
            spellings += 1
            try:
                decoded = decode(copy.deepcopy(obj))
            except ValidationError:
                continue
            assert decoded != ballot
            assert canonical_bytes(decoded.to_obj()) == canonical_bytes(obj) != good_bytes
            assert not verify(config, ELECTION_KEY, home, decoded)
    assert spellings > 50

    # Other ways to write the same JSON value never get past the byte layer.
    import json

    text = good_bytes.decode()
    others = [
        json.dumps(good_obj).encode(),  # spaces after separators
        json.dumps(good_obj, separators=(",", ":"), sort_keys=False, indent=None).encode()[::-1][::-1] + b" ",
        b" " + good_bytes,
        good_bytes + b"\n",
        b"\xef\xbb\xbf" + good_bytes,
        text.replace('"ring_index":%d' % ballot.ring_index, '"ring_index":%d.0' % ballot.ring_index).encode(),
        text.replace('"ring_index":%d' % ballot.ring_index, '"ring_index":%de0' % ballot.ring_index).encode(),
        text.replace('"ring_index":%d' % ballot.ring_index, '"ring_index":0%d' % ballot.ring_index).encode(),
        text.replace('"ring_index":%d' % ballot.ring_index, '"ring_index":-%d' % ballot.ring_index).encode(),
        text.replace('"ring_index"', '"ring\\u005findex"').encode(),
        text.replace('"election_id"', '"election_id":"00","election_id"', 1).encode(),
        (text[:-1] + ',"election_id":"%s"}' % config.election_id.hex()).encode(),
        json.dumps(dict(reversed(list(good_obj.items()))), separators=(",", ":")).encode(),
    ]
    for data in others:
        assert data != good_bytes
        try:
            decoded = decode(canonical_loads(data))
        except (EncodingError, ValidationError):
            continue
        assert decoded != ballot and canonical_bytes(decoded.to_obj()) == data
        assert not verify(config, ELECTION_KEY, home, decoded)


def test_no_two_byte_strings_decode_to_the_same_definition_or_roll_entry() -> None:
    config = make_config(
        trustees=RANKED.trustees
        + (TrusteeInfo(name="", sign_key=SigningKey(bytes([9]) * 32).public_key, transport_key=G),)
    )
    accepted = _fuzz_bytes(config, ElectionConfig.from_obj, 1200, seed=12)
    assert accepted > 10  # valid neighbours (another title, time, name) are reached too
    entry = VoterKey(secret=ALICE).registration(RANKED_ID)
    _fuzz_bytes(entry, RollEntry.from_obj, 800, seed=13)
    # Every other spelling of the entry's fields is refused or is another entry whose
    # proof does not verify.
    good = entry.to_obj()
    for path in _paths(good):
        obj = copy.deepcopy(good)
        parent: Any = None
        leaf: Any = obj
        for step in path:
            parent, leaf = leaf, leaf[step]
        if not isinstance(leaf, str):
            continue
        for variant in _text_variants(leaf):
            parent[path[-1]] = variant
            try:
                decoded = RollEntry.from_obj(copy.deepcopy(obj))
            except ValidationError:
                continue
            assert decoded != entry and decoded.to_obj() == obj
            assert not verify_possession(decoded.public, decoded.proof, RANKED_ID)


@pytest.mark.parametrize("mode", sorted(MODES))
def test_decoders_and_verifiers_survive_any_object(mode: str) -> None:
    """Whole objects of the wrong kind in every argument: ValidationError or False, nothing else."""
    fields, cast, verify, ballot_type = MODES[mode]
    config = make_config(**fields)
    rings = assign_rings(config.election_id, PUBLICS, config.ring_size)
    ballot = cast(config, ELECTION_KEY, rings, ALICE, (2, 0, 1))
    home = rings[ballot.ring_index]
    other_mode = make_config(**MODES["pairwise" if mode == "ranked" else "ranked"][0])
    things: list[Any] = JUNK + [G, INFINITY, ballot, config, home, rings, b"", bytearray(b"x"), object(), float("nan"), (), ((),), range(10**30)]
    for thing in things:
        with pytest.raises(ValidationError):
            ballot_type.from_obj(thing, config)
        if thing is not config:
            with pytest.raises(ValidationError):
                ballot_type.from_obj(ballot.to_obj(), thing)
        for arguments in (
            (thing, ELECTION_KEY, home, ballot),
            (config, thing, home, ballot),
            (config, ELECTION_KEY, thing, ballot),
            (config, ELECTION_KEY, home, thing),
        ):
            if arguments == (config, ELECTION_KEY, home, ballot):
                continue
            assert verify(*arguments) is False
        for field in ("election_id", "ring_index", "signature") + (
            ("box",) if mode == "ranked" else ("ciphertexts", "bit_proofs", "triple_proofs")
        ):
            if getattr(ballot, field) == thing:
                continue
            broken = replace(ballot, **{field: thing})
            assert verify(config, ELECTION_KEY, home, broken) is False
            try:
                broken.to_obj()
            except ValidationError:
                pass
    # A ballot of the other mode's election is refused as a whole.
    with pytest.raises(ValidationError):
        ballot_type.from_obj(ballot.to_obj(), other_mode)
    assert verify(other_mode, ELECTION_KEY, home, ballot) is False


@pytest.mark.parametrize("mode", sorted(MODES))
def test_points_and_scalars_have_one_spelling_inside_a_ballot(mode: str) -> None:
    """Unreduced scalars and other encodings of a point are refused wherever they appear.

    ``N + s`` is the same scalar as ``s`` and ``P + x`` the same coordinate as
    ``x``: a decoder that reduced them would give one ballot two spellings.
    """
    from medivote.crypto.group import P as FIELD_PRIME

    fields, cast, _, ballot_type = MODES[mode]
    config = make_config(**fields)
    rings = assign_rings(config.election_id, PUBLICS, config.ring_size)
    ballot = cast(config, ELECTION_KEY, rings, ALICE, (2, 0, 1))
    good = ballot.to_obj()

    def hex32(value: int) -> str:
        return value.to_bytes(32, "big").hex()

    # x = 1 is on the curve, so "02" + hex(P + 1) would be a second spelling of that point.
    small = Point.from_hex("02" + hex32(1))
    assert small.to_hex() == "02" + hex32(1)
    bad_scalars = [hex32(N), hex32(N + 1), hex32(N + 5), "ff" * 32]
    bad_points = [
        "02" + hex32(FIELD_PRIME + 1),
        "03" + hex32(FIELD_PRIME + 1),
        "02" + hex32(FIELD_PRIME),
        "02" + "ff" * 32,
        "00" * 33,
        "00",
        "04" + hex32(1) * 2,
        "04" + G.to_hex()[2:] * 2,
        "06" + G.to_hex()[2:],
        "01" + G.to_hex()[2:],
        G.to_hex()[2:],
        "02" + hex32(5),  # not on the curve
    ]
    scalars = points = 0
    for path in _paths(good):
        leaf: Any = good
        for step in path:
            leaf = leaf[step]
        if not isinstance(leaf, str) or path == ("election_id",):
            continue
        if len(leaf) == 64:
            replacements = bad_scalars
            scalars += 1
        elif len(leaf) == 66:
            replacements = bad_points
            points += 1
        else:
            continue
        for replacement in replacements:
            obj = copy.deepcopy(good)
            parent: Any = obj
            for step in path[:-1]:
                parent = parent[step]
            parent[path[-1]] = replacement
            with pytest.raises(ValidationError):
                ballot_type.from_obj(obj, config)
    assert scalars >= 5 and points >= 2
    # The same holds for a roll entry.
    entry = VoterKey(secret=ALICE).registration(config.election_id).to_obj()
    for replacement in bad_points:
        with pytest.raises(ValidationError):
            RollEntry.from_obj({**entry, "public": replacement})
    for replacement in bad_scalars:
        for name in ("c", "s"):
            with pytest.raises(ValidationError):
                RollEntry.from_obj({**entry, "proof": {**entry["proof"], name: replacement}})


# == 12. Hostile values nested inside well-typed objects ====================================

BAD_SCALARS: list[Any] = [None, "a", b"\x01", 1.0, float("nan"), True, False, -1, 0, N, N + 1, 2**300, [1], (1,)]
BAD_POINTS: list[Any] = [None, INFINITY, "02" + "00" * 32, b"\x02" * 33, 5, (1, 2), G.to_bytes()]


def _bad_sigma_proofs(good: SigmaProof) -> list[Any]:
    found: list[Any] = [None, "proof", 5, (good.c, good.s)]
    for bad in BAD_SCALARS:
        found += [SigmaProof(bad, good.s), SigmaProof(good.c, bad), SigmaProof(bad, bad)]
    return found


def _bad_ring_signatures(good: lsag.RingSignature) -> list[Any]:
    size = len(good.responses)
    found: list[Any] = [None, "signature", (good.key_image, good.c0, good.responses)]
    for bad in BAD_SCALARS:
        found.append(replace(good, c0=bad))
        found.append(replace(good, responses=(bad,) + good.responses[1:]))
        found.append(replace(good, responses=good.responses[:-1] + (bad,)))
        found.append(replace(good, responses=(bad,) * size))
    for bad in BAD_POINTS:
        found.append(replace(good, key_image=bad))
    for bad_responses in (None, (), [], list(good.responses), "abc", 5, good.responses * 2, iter(good.responses), range(size)):
        found.append(replace(good, responses=bad_responses))
    return found


def _bad_set_proofs(good: SetMembershipProof) -> list[Any]:
    found: list[Any] = [None, "proof", 5, SigmaProof(1, 1)]
    for bad in BAD_SCALARS:
        if bad == 0 and bad is not False:
            continue  # zero is a legal value of one challenge or response
        found.append(replace(good, challenges=(bad, good.challenges[1])))
        found.append(replace(good, responses=(good.responses[0], bad)))
    for bad_part in (None, (), [], list(good.challenges), good.challenges + (1,), good.challenges[:1], "ab", 5):
        found.append(replace(good, challenges=bad_part))
        found.append(replace(good, responses=bad_part))
    return found


def test_ranked_verifier_and_encoder_survive_hostile_values_inside_a_ballot() -> None:
    ballot = cast_ranked_ballot(RANKED, ELECTION_KEY, RANKED_RINGS, ALICE, (2, 0, 1))
    home = RANKED_RINGS[ballot.ring_index]
    box = ballot.box
    hostile: list[Any] = [replace(ballot, signature=bad) for bad in _bad_ring_signatures(ballot.signature)]
    hostile += [replace(ballot, box=replace(box, proof=bad)) for bad in _bad_sigma_proofs(box.proof)]
    hostile += [replace(ballot, box=replace(box, ephemeral=bad)) for bad in BAD_POINTS]
    for bad in (None, "00" * 21, bytearray(box.ciphertext), memoryview(box.ciphertext), b"", box.ciphertext + b"\x00", 5, [0] * 21):
        hostile.append(replace(ballot, box=replace(box, ciphertext=bad)))
    hostile += [replace(ballot, election_id=bad) for bad in (None, "00" * 32, bytearray(RANKED_ID), RANKED_ID[:-1], 5)]
    assert len(hostile) > 120
    shared = box.ephemeral * ELECTION_SECRET
    for broken in hostile:
        assert verify_ranked_ballot(RANKED, ELECTION_KEY, home, broken) is False
        try:
            obj = broken.to_obj()
        except ValidationError:
            pass
        else:  # whatever can be encoded decodes to itself, or is refused as a ballot
            try:
                assert RankedBallot.from_obj(obj, RANKED).to_obj() == obj
            except ValidationError:
                pass
        try:
            assert open_ranked_ballot(RANKED, ELECTION_KEY, broken, shared) in (None, (2, 0, 1))
        except ValidationError:
            pass
    # Hostile rings and ring members.
    for bad in BAD_POINTS:
        assert verify_ranked_ballot(RANKED, ELECTION_KEY, (bad,) + home[1:], ballot) is False
        assert verify_ranked_ballot(RANKED, bad, home, ballot) is False
    for bad_ring in (home + home, home[:1], (home,), [list(home)], iter(home), set(home), {key: 1 for key in home}):
        assert verify_ranked_ballot(RANKED, ELECTION_KEY, bad_ring, ballot) is False  # type: ignore[arg-type]


def test_pairwise_verifier_and_encoder_survive_hostile_values_inside_a_ballot() -> None:
    ballot = cast_pairwise_ballot(PAIRWISE, ELECTION_KEY, PAIRWISE_RINGS, ALICE, (2, 0, 1))
    home = PAIRWISE_RINGS[ballot.ring_index]
    hostile: list[Any] = [replace(ballot, signature=bad) for bad in _bad_ring_signatures(ballot.signature)]
    for bad in _bad_set_proofs(ballot.bit_proofs[0]):
        hostile.append(replace(ballot, bit_proofs=(bad,) + ballot.bit_proofs[1:]))
        hostile.append(replace(ballot, triple_proofs=(bad,)))
    first = ballot.ciphertexts[0]
    # (A Ciphertext refuses anything but points when it is built, so infinity is
    # the only hostile component there is.)
    bad_ciphertexts: list[Any] = [
        None,
        "ct",
        (first.a, first.b),
        Ciphertext(INFINITY, INFINITY),
        Ciphertext(INFINITY, first.b),
        Ciphertext(first.a, INFINITY),
        SigmaProof(1, 1),
    ]
    for bad in BAD_POINTS:
        with pytest.raises(CryptoError):
            Ciphertext(bad, first.b) if bad is not INFINITY else Ciphertext(None, first.b)  # type: ignore[arg-type]
    for bad in bad_ciphertexts:
        hostile.append(replace(ballot, ciphertexts=(bad,) + ballot.ciphertexts[1:]))
        hostile.append(replace(ballot, ciphertexts=ballot.ciphertexts[:-1] + (bad,)))
    assert len(hostile) > 120
    for broken in hostile:
        assert verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, home, broken) is False
        try:
            obj = broken.to_obj()
        except ValidationError:
            pass
        else:
            try:
                assert PairwiseBallot.from_obj(obj, PAIRWISE).to_obj() == obj
            except ValidationError:
                pass
        try:
            add_ballots(PAIRWISE, [broken])
        except ValidationError:
            pass
    for bad in BAD_POINTS:
        assert verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, (bad,) + home[1:], ballot) is False
        assert verify_pairwise_ballot(PAIRWISE, bad, home, ballot) is False


def test_roll_entries_survive_hostile_values() -> None:
    entry = VoterKey(secret=ALICE).registration(RANKED_ID)
    assert verify_possession(entry.public, entry.proof, RANKED_ID)
    for bad in _bad_sigma_proofs(entry.proof):
        assert verify_possession(entry.public, bad, RANKED_ID) is False
        try:
            RollEntry(public=entry.public, proof=bad).to_obj()
        except ValidationError:
            pass
    for bad in BAD_POINTS:
        assert verify_possession(bad, entry.proof, RANKED_ID) is False
        with pytest.raises(ValidationError):
            RollEntry(public=bad, proof=entry.proof).to_obj()
    for bad_id in (None, "00" * 32, bytearray(RANKED_ID), RANKED_ID[:-1], RANKED_ID + b"\x00", 5):
        assert verify_possession(entry.public, entry.proof, bad_id) is False  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            prove_possession(ALICE, bad_id)  # type: ignore[arg-type]
    for bad_secret in (0, N, N + 1, -1, True, 1.0, "1", None):
        with pytest.raises(CryptoError):
            prove_possession(bad_secret, RANKED_ID)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            VoterKey(secret=bad_secret)  # type: ignore[arg-type]
