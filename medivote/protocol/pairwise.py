"""Ballot mode ``pairwise``: encrypted preference bits that are only ever opened as totals.

For every pair of candidates ``i < j`` the ballot carries an exponential
ElGamal ciphertext, under the election key, of the bit::

    x_ij = 1 if the voter ranks i above j, else 0

Ciphertexts of all ballots are added component-wise (:func:`add_ballots`) and
only the sums are decrypted; ``matrix_from_totals`` turns them into the
pairwise matrix every Condorcet rule and the Borda count are computed from.
No individual ranking is ever opened.

Why a ballot cannot lie
-----------------------
Without proofs a ciphertext could hold 1000 or -5.  A ballot therefore
carries, all for the allowed set ``{0, 1}``
(:mod:`medivote.crypto.bitproof`):

* one proof per pair that its ciphertext holds a bit;
* one proof per triple ``i < j < k`` that the homomorphic combination
  ``ct_ij + ct_jk - ct_ik`` holds a bit.  Of the eight ways to set the three
  bits, ``x_ij + x_jk - x_ik`` is outside ``{0, 1}`` for exactly two:
  ``(1, 1, 0)`` gives 2 (i over j, j over k, k over i) and ``(0, 0, 1)``
  gives -1 (the same cycle the other way round).  Bits with no cyclic triple
  are the pairwise bits of exactly one strict ranking, so a ballot that
  verifies encodes one complete strict ranking and adds exactly one to
  ``P[i][j] + P[j][i]`` for every pair.

How the parts are tied together
-------------------------------
* Every proof's context is a tagged hash of the election id, the ballot's
  key image and the pair or triple the proof is for (bit and triple proofs
  use different tags).  A proof therefore fits one position of one voter's
  ballot in one election.  Someone who copies another voter's ciphertexts
  into a ballot of their own has a different key image and cannot make new
  proofs, because that takes the encryption randomness.
* The election key is part of the statement every proof hashes.
* The encryption randomness of every ciphertext is hedged with the voter's
  secret key, the position and fresh random bytes
  (:func:`encryption_hedges`).  With a random number generator that is stuck
  or known to an attacker, no two positions and no two different bits share
  randomness, and nobody without the voter's key can recompute it.  What is
  left: the same voter casting twice in one election with a dead generator
  produces equal ciphertexts exactly where the two rankings agree.
* The ring signature (link tag: the election id) signs ``hash_obj`` of the
  ballot without the signature, so nothing can be swapped after signing.

What :func:`verify_pairwise_ballot` does not check: that the key image is
unused, and that ``ring`` is the election's ring number ``ballot.ring_index``.
Both are the caller's job, exactly as for ranked ballots.

Cost: ``n(n-1)/2`` bit proofs and ``n(n-1)(n-2)/6`` triple proofs, about 6 ms
each to make and to check in this pure-Python implementation: 165 proofs and
about a second for ten candidates, which is why the mode stops there.

Errors: casting raises :class:`ValidationError` for a broken protocol rule and
:class:`CryptoError` for a secret key that is not a scalar; decoding raises
:class:`ValidationError`; verifying returns ``False``.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from ..codec import from_hex, hash_obj, tagged_hash, to_hex
from ..crypto import bitproof, elgamal
from ..crypto import ring as lsag
from ..crypto.bitproof import SetMembershipProof
from ..crypto.elgamal import Ciphertext
from ..crypto.group import INFINITY, N, Point, base_mul, scalar_to_bytes
from ..crypto.ring import RingSignature
from ..errors import CryptoError, EncodingError, TallyError, ValidationError
from ..tally import MAX_BALLOTS, MAX_CANDIDATES, MIN_CANDIDATES, validate_pairwise, validate_ranking
from .election import ELECTION_ID_BYTES, MODE_PAIRWISE, ElectionConfig
from .roll import (
    check_secret,
    decode_ring_signature,
    is_ring_index,
    is_usable_point,
    ring_members,
    ring_of,
)

_TAG_BIT = "medivote/pairwise/bit"
_TAG_TRIPLE = "medivote/pairwise/triple"
_TAG_DIGEST = "medivote/pairwise/digest"
_TAG_HEDGE = "medivote/pairwise/hedge"
_BALLOT_KEYS = frozenset(
    {"bit_proofs", "ciphertexts", "election_id", "ring_index", "signature", "triple_proofs"}
)
_BIT = (0, 1)
_BRANCHES = len(_BIT)
# A proof can fail to exist for one choice of randomness with negligible
# probability (a combined ciphertext or a simulated commitment at infinity).
_MAX_ATTEMPTS = 3


# -- pairs and triples ---------------------------------------------------------------


def _check_n(n: object) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or not MIN_CANDIDATES <= n <= MAX_CANDIDATES:
        raise ValidationError(
            f"the number of candidates must be between {MIN_CANDIDATES} and {MAX_CANDIDATES}"
        )
    return n


@lru_cache(maxsize=None)
def _pairs(n: int) -> tuple[tuple[int, int], ...]:
    return tuple((i, j) for i in range(n) for j in range(i + 1, n))


@lru_cache(maxsize=None)
def _triples(n: int) -> tuple[tuple[int, int, int], ...]:
    return tuple((i, j, k) for i in range(n) for j in range(i + 1, n) for k in range(j + 1, n))


@lru_cache(maxsize=None)
def _triple_positions(n: int) -> tuple[tuple[int, int, int], ...]:
    """For each triple ``(i, j, k)``: where ``(i, j)``, ``(j, k)`` and ``(i, k)`` are in ``pairs(n)``."""
    position = {pair: index for index, pair in enumerate(_pairs(n))}
    return tuple((position[i, j], position[j, k], position[i, k]) for i, j, k in _triples(n))


def pairs(n: int) -> tuple[tuple[int, int], ...]:
    """Every ``(i, j)`` with ``0 <= i < j < n``, in lexicographic order.

    This is the order of a ballot's ciphertexts and bit proofs.
    """
    return _pairs(_check_n(n))


def triples(n: int) -> tuple[tuple[int, int, int], ...]:
    """Every ``(i, j, k)`` with ``0 <= i < j < k < n``, in lexicographic order.

    This is the order of a ballot's triple proofs.
    """
    return _triples(_check_n(n))


def ranking_bits(ranking: Sequence[int], n: int) -> tuple[int, ...]:
    """The bits a ballot encrypts: for each pair in ``pairs(n)``, 1 if ``i`` is ranked above ``j``.

    The ranking must be complete and strict (every candidate exactly once).
    Raises :class:`ValidationError`.
    """
    count = _check_n(n)
    try:
        validated = validate_ranking(ranking, count)
    except TallyError as exc:
        raise ValidationError(str(exc)) from exc
    if len(validated) != count:
        raise ValidationError("a pairwise ballot needs a complete ranking of every candidate")
    place = {candidate: position for position, candidate in enumerate(validated)}
    return tuple(1 if place[i] < place[j] else 0 for i, j in _pairs(count))


# -- contexts and digests --------------------------------------------------------------


def _bit_context(election_id: bytes, key_image: Point, i: int, j: int) -> bytes:
    return tagged_hash(_TAG_BIT, election_id, key_image.to_bytes(), bytes((i, j)))


def _triple_context(election_id: bytes, key_image: Point, i: int, j: int, k: int) -> bytes:
    return tagged_hash(_TAG_TRIPLE, election_id, key_image.to_bytes(), bytes((i, j, k)))


def encryption_hedges(
    secret: int, election_id: bytes, key_image: Point, n: int, attempt: int = 0
) -> tuple[bytes, ...]:
    """Secret hedge material for the ciphertexts of one ballot, one per pair of ``pairs(n)``.

    Each is a tagged hash of the voter's secret key, the context of the bit
    proof at that position (election id, key image, the pair) and the number
    of the attempt (casting retries with other randomness in the negligible
    case that a proof cannot be made).  They go to
    :func:`medivote.crypto.elgamal.encrypt`, so that no two positions and no
    two different bits ever share encryption randomness, whatever the random
    number generator does.  Never publish them.
    """
    x = scalar_to_bytes(check_secret(secret))
    if isinstance(attempt, bool) or not isinstance(attempt, int) or not 0 <= attempt < 256:
        raise ValidationError("the attempt number must be an integer from 0 to 255")
    return tuple(
        tagged_hash(_TAG_HEDGE, x, _bit_context(election_id, key_image, i, j), bytes((attempt,)))
        for i, j in _pairs(_check_n(n))
    )


def _election_id(config: object) -> bytes:
    """The id of a valid ``pairwise`` election, else :class:`ValidationError`."""
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    election_id = config.election_id  # validates the whole definition
    if config.ballot_mode != MODE_PAIRWISE:
        raise ValidationError("this election does not use pairwise ballots")
    return election_id


def _proof_ok(proof: object) -> bool:
    """Shape of one 0/1 proof: two challenges and two responses, all canonical scalars."""
    if not isinstance(proof, SetMembershipProof):
        return False
    for scalars in (proof.challenges, proof.responses):
        if not isinstance(scalars, tuple) or len(scalars) != _BRANCHES:
            return False
        if not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x < N for x in scalars):
            return False
    return True


def _ciphertext_ok(ct: object) -> bool:
    return isinstance(ct, Ciphertext) and is_usable_point(ct.a) and is_usable_point(ct.b)


def _body_ok(ballot: "PairwiseBallot", n: int) -> bool:
    """Types, counts and ranges of everything but the signature; no group arithmetic."""
    n_pairs, n_triples = len(_pairs(n)), len(_triples(n))
    return (
        isinstance(ballot.election_id, bytes)
        and len(ballot.election_id) == ELECTION_ID_BYTES
        and is_ring_index(ballot.ring_index)
        and isinstance(ballot.ciphertexts, tuple)
        and len(ballot.ciphertexts) == n_pairs
        and all(_ciphertext_ok(ct) for ct in ballot.ciphertexts)
        and isinstance(ballot.bit_proofs, tuple)
        and len(ballot.bit_proofs) == n_pairs
        and all(_proof_ok(proof) for proof in ballot.bit_proofs)
        and isinstance(ballot.triple_proofs, tuple)
        and len(ballot.triple_proofs) == n_triples
        and all(_proof_ok(proof) for proof in ballot.triple_proofs)
    )


def _body_obj(
    election_id: bytes,
    ring_index: int,
    ciphertexts: Sequence[Ciphertext],
    bit_proofs: Sequence[SetMembershipProof],
    triple_proofs: Sequence[SetMembershipProof],
) -> dict[str, Any]:
    return {
        "bit_proofs": [proof.to_obj() for proof in bit_proofs],
        "ciphertexts": [ct.to_obj() for ct in ciphertexts],
        "election_id": to_hex(election_id),
        "ring_index": ring_index,
        "triple_proofs": [proof.to_obj() for proof in triple_proofs],
    }


def _signing_digest(body: dict[str, Any]) -> bytes:
    """What the ring signature signs: the encoded ballot without its signature."""
    return hash_obj(_TAG_DIGEST, body)


# -- the ballot ------------------------------------------------------------------------


@dataclass(frozen=True)
class PairwiseBallot:
    """A ``pairwise`` ballot.  Build one with :func:`cast_pairwise_ballot`.

    ``ciphertexts`` and ``bit_proofs`` follow ``pairs(n)``, ``triple_proofs``
    follows ``triples(n)``.  Constructing one by hand validates nothing;
    :func:`verify_pairwise_ballot` rejects whatever is not a valid ballot.
    """

    election_id: bytes
    ring_index: int
    ciphertexts: tuple[Ciphertext, ...]
    bit_proofs: tuple[SetMembershipProof, ...]
    triple_proofs: tuple[SetMembershipProof, ...]
    signature: RingSignature

    @property
    def key_image(self) -> Point:
        """The voter's nullifier for this election (from the ring signature)."""
        return self.signature.key_image

    def to_obj(self) -> dict[str, Any]:
        """The canonical-JSON-safe form: lists of ciphertexts and proofs, hex id, signature.

        Raises :class:`ValidationError` for a ballot that cannot be encoded.
        """
        if (
            not isinstance(self.election_id, bytes)
            or len(self.election_id) != ELECTION_ID_BYTES
            or not is_ring_index(self.ring_index)
            or not isinstance(self.signature, RingSignature)
            or not all(
                isinstance(part, tuple)
                for part in (self.ciphertexts, self.bit_proofs, self.triple_proofs)
            )
            or not all(_ciphertext_ok(ct) for ct in self.ciphertexts)
            or not all(_proof_ok(proof) for proof in self.bit_proofs + self.triple_proofs)
        ):
            raise ValidationError("pairwise ballot cannot be encoded")
        try:
            obj = _body_obj(
                self.election_id,
                self.ring_index,
                self.ciphertexts,
                self.bit_proofs,
                self.triple_proofs,
            )
            obj["signature"] = self.signature.to_obj()
        except CryptoError as exc:
            raise ValidationError(f"pairwise ballot cannot be encoded: {exc}") from exc
        return obj

    @classmethod
    def from_obj(cls, obj: Any, config: ElectionConfig) -> "PairwiseBallot":
        """Strict decoding against the election the ballot is for.

        Demands the exact key set, this election's id, exactly one ciphertext
        and one two-branch proof per pair, one two-branch proof per triple,
        and a signature for a ring size the election can have.  The list
        lengths are checked before any entry is decoded.  Raises
        :class:`ValidationError` for anything else (and if ``config`` is not
        a valid ``pairwise`` election).  Decoding verifies nothing: call
        :func:`verify_pairwise_ballot`.
        """
        election_id = _election_id(config)
        if not isinstance(obj, dict) or set(obj) != _BALLOT_KEYS:
            raise ValidationError("malformed pairwise ballot")
        n = config.n_candidates
        n_pairs, n_triples = len(_pairs(n)), len(_triples(n))
        for field, expected in (
            ("ciphertexts", n_pairs),
            ("bit_proofs", n_pairs),
            ("triple_proofs", n_triples),
        ):
            if not isinstance(obj[field], list) or len(obj[field]) != expected:
                raise ValidationError(f"a ballot of this election has exactly {expected} {field}")
        try:
            if from_hex(obj["election_id"], ELECTION_ID_BYTES) != election_id:
                raise ValidationError("the ballot is for another election")
            if not is_ring_index(obj["ring_index"]):
                raise ValidationError("ring_index out of range")
            ciphertexts = tuple(Ciphertext.from_obj(item) for item in obj["ciphertexts"])
            bit_proofs = tuple(
                SetMembershipProof.from_obj(item, expected_size=_BRANCHES)
                for item in obj["bit_proofs"]
            )
            triple_proofs = tuple(
                SetMembershipProof.from_obj(item, expected_size=_BRANCHES)
                for item in obj["triple_proofs"]
            )
            signature = decode_ring_signature(obj["signature"], config.ring_size)
        except (EncodingError, CryptoError) as exc:
            raise ValidationError(f"malformed pairwise ballot: {exc}") from exc
        return cls(
            election_id=election_id,
            ring_index=obj["ring_index"],
            ciphertexts=ciphertexts,
            bit_proofs=bit_proofs,
            triple_proofs=triple_proofs,
            signature=signature,
        )


# -- casting ---------------------------------------------------------------------------


def _combine(ciphertexts: Sequence[Ciphertext], positions: tuple[int, int, int]) -> Ciphertext:
    """``ct_ij + ct_jk - ct_ik``: a ciphertext of ``x_ij + x_jk - x_ik``."""
    ij, jk, ik = positions
    return ciphertexts[ij] + ciphertexts[jk] - ciphertexts[ik]


def _encrypt_and_prove(
    election_key: Point,
    election_id: bytes,
    key_image: Point,
    n: int,
    bits: Sequence[int],
    randomness: Sequence[int] | None = None,
    hedges: Sequence[bytes] | None = None,
) -> tuple[tuple[Ciphertext, ...], tuple[SetMembershipProof, ...], tuple[SetMembershipProof, ...]]:
    """Encrypt ``bits`` (one per pair) and make every proof an honest prover can make.

    Raises :class:`CryptoError` if a proof cannot be made: the bits are not
    bits, or a triple of them is cyclic, or (with negligible probability) a
    value needed along the way is the point at infinity.  ``randomness`` fixes
    the encryption randomness, one scalar per pair, for tests; ``hedges``
    (one per pair, :func:`encryption_hedges`) hedges it instead.
    """
    pair_list, triple_list = _pairs(n), _triples(n)
    if len(bits) != len(pair_list) or (randomness is not None and len(randomness) != len(bits)):
        raise CryptoError("need one bit (and one randomness) per pair")
    if hedges is not None and (randomness is not None or len(hedges) != len(bits)):
        raise CryptoError("need one hedge per pair, and no fixed randomness with it")
    encrypted = [
        elgamal.encrypt(
            election_key,
            bit,
            None if randomness is None else randomness[index],
            hedge=None if hedges is None else hedges[index],
        )
        for index, bit in enumerate(bits)
    ]
    ciphertexts = tuple(ct for ct, _ in encrypted)
    used = [r for _, r in encrypted]
    bit_proofs = tuple(
        bitproof.prove_in_set(
            election_key, ct, bit, r, _BIT, _bit_context(election_id, key_image, i, j)
        )
        for (i, j), ct, bit, r in zip(pair_list, ciphertexts, bits, used)
    )
    triple_proofs = tuple(
        bitproof.prove_in_set(
            election_key,
            _combine(ciphertexts, positions),
            bits[positions[0]] + bits[positions[1]] - bits[positions[2]],
            used[positions[0]] + used[positions[1]] - used[positions[2]],
            _BIT,
            _triple_context(election_id, key_image, i, j, k),
        )
        for (i, j, k), positions in zip(triple_list, _triple_positions(n))
    )
    return ciphertexts, bit_proofs, triple_proofs


def cast_pairwise_ballot(
    config: ElectionConfig,
    election_key: Point,
    rings: Sequence[Sequence[Point]],
    secret: int,
    ranking: Sequence[int],
) -> PairwiseBallot:
    """Encrypt the pairwise bits of ``ranking``, prove them consistent and ring-sign the ballot.

    ``ranking`` must rank every candidate exactly once.  Raises
    :class:`ValidationError` if the election is not a ``pairwise`` election,
    the ranking is not complete and strict, or the key is not in a usable
    ring; :class:`CryptoError` if ``secret`` is not a scalar in ``[1, N-1]``.
    """
    election_id = _election_id(config)
    if not is_usable_point(election_key):
        raise ValidationError("the election key must be a group element other than infinity")
    n = config.n_candidates
    bits = ranking_bits(ranking, n)
    x = check_secret(secret)
    ring_index = ring_of(rings, base_mul(x))
    members = ring_members(rings[ring_index], config.ring_size)
    if members is None:
        raise ValidationError("the voter's ring is not a ring this election can have")
    image = lsag.key_image(x, election_id)
    for attempt in range(_MAX_ATTEMPTS):
        try:
            # Hedged with the voter's key, the position and the attempt: a
            # stuck generator must not make two ciphertexts share randomness
            # (their difference would show whether the two bits differ).
            ciphertexts, bit_proofs, triple_proofs = _encrypt_and_prove(
                election_key,
                election_id,
                image,
                n,
                bits,
                hedges=encryption_hedges(x, election_id, image, n, attempt),
            )
        except CryptoError:
            continue  # other randomness next time (the attempt number is hashed in)
        body = _body_obj(election_id, ring_index, ciphertexts, bit_proofs, triple_proofs)
        signature = lsag.sign(_signing_digest(body), members, x, election_id)
        return PairwiseBallot(
            election_id=election_id,
            ring_index=ring_index,
            ciphertexts=ciphertexts,
            bit_proofs=bit_proofs,
            triple_proofs=triple_proofs,
            signature=signature,
        )
    raise ValidationError("could not build the ballot's proofs")


# -- verifying -------------------------------------------------------------------------


def verify_pairwise_ballot(
    config: ElectionConfig, election_key: Point, ring: Sequence[Point], ballot: PairwiseBallot
) -> bool:
    """True iff ``ballot`` is a valid ballot of this election signed by a member of ``ring``.

    Checks: the election is a valid ``pairwise`` election and the ballot names
    it; the ring index is in range; ``ring`` has a size the election's rings
    can have; there is exactly one ciphertext and one proof per pair and one
    proof per triple; the ring signature verifies over everything else with
    the election id as link tag; every ciphertext holds 0 or 1; every
    combination ``ct_ij + ct_jk - ct_ik`` holds 0 or 1.

    The ring signature is checked before the proofs: it is much cheaper for
    ordinary ring sizes, and it means only a roll member can make a verifier
    spend the time the proofs take.  Of the proofs, those for the triples
    are checked first; the order does not change the answer.

    Returns ``False`` and never raises.  See the module docstring for what the
    caller must check besides (key image unused, ``ring`` is the right ring).
    """
    try:
        election_id = _election_id(config)
    except ValidationError:
        return False
    if not is_usable_point(election_key) or not isinstance(ballot, PairwiseBallot):
        return False
    n = config.n_candidates
    if not _body_ok(ballot, n) or ballot.election_id != election_id:
        return False
    members = ring_members(ring, config.ring_size)
    if members is None:
        return False
    signature = ballot.signature
    if (
        not isinstance(signature, RingSignature)
        or not is_usable_point(signature.key_image)
        or not isinstance(signature.responses, tuple)
        or len(signature.responses) != len(members)
    ):
        return False
    try:
        message = _signing_digest(
            _body_obj(
                election_id,
                ballot.ring_index,
                ballot.ciphertexts,
                ballot.bit_proofs,
                ballot.triple_proofs,
            )
        )
    except (CryptoError, EncodingError):
        return False
    if not lsag.verify(message, members, signature, election_id):
        return False

    # Triples first: a ballot whose bits are bits but not a ranking fails there.
    image = signature.key_image
    items: list[tuple[Point, Ciphertext, Sequence[int], SetMembershipProof, bytes]] = []
    for (i, j, k), positions, proof in zip(
        _triples(n), _triple_positions(n), ballot.triple_proofs
    ):
        combined = _combine(ballot.ciphertexts, positions)
        items.append(
            (election_key, combined, _BIT, proof, _triple_context(election_id, image, i, j, k))
        )
    for (i, j), ct, proof in zip(_pairs(n), ballot.ciphertexts, ballot.bit_proofs):
        items.append((election_key, ct, _BIT, proof, _bit_context(election_id, image, i, j)))
    return bitproof.verify_in_set_batch(items)


# -- adding up ---------------------------------------------------------------------------


def add_ballots(config: ElectionConfig, ballots: Iterable[PairwiseBallot]) -> tuple[Ciphertext, ...]:
    """Component-wise homomorphic sum of the ballots' ciphertexts, one total per pair.

    The totals follow ``pairs(n)``.  Decrypting total ``(i, j)`` gives the
    number of ballots that rank ``i`` above ``j``.

    This adds; it does not verify.  Every ballot must already have passed
    :func:`verify_pairwise_ballot`: one unverified ciphertext can shift a
    total by any amount.  As a guard against counting a ballot twice, two
    ballots with the same key image are refused.

    With no ballots every total is ``Ciphertext(INFINITY, INFINITY)``, the
    neutral element of the addition.  It stands for zero but is not a
    ciphertext trustees can be asked to decrypt (and it has no wire
    encoding); an election without ballots has an all-zero matrix and needs
    no decryption.

    Raises :class:`ValidationError` if the election is not a ``pairwise``
    election or something in ``ballots`` is not a ballot of it.
    """
    election_id = _election_id(config)
    n = config.n_candidates
    totals = [Ciphertext(INFINITY, INFINITY)] * len(_pairs(n))
    seen: set[Point] = set()
    if not isinstance(ballots, Iterable) or isinstance(ballots, (str, bytes, bytearray)):
        raise ValidationError("ballots must be a collection of pairwise ballots")
    for ballot in ballots:
        if not isinstance(ballot, PairwiseBallot) or ballot.election_id != election_id:
            raise ValidationError("not a pairwise ballot of this election")
        if (
            not isinstance(ballot.ciphertexts, tuple)
            or len(ballot.ciphertexts) != len(totals)
            or not all(_ciphertext_ok(ct) for ct in ballot.ciphertexts)
        ):
            raise ValidationError("a ballot has the wrong ciphertexts for this election")
        if not isinstance(ballot.signature, RingSignature) or not is_usable_point(
            ballot.signature.key_image
        ):
            raise ValidationError("a ballot has no usable key image")
        if ballot.signature.key_image in seen:
            raise ValidationError("two ballots carry the same key image")
        seen.add(ballot.signature.key_image)
        totals = [total + ct for total, ct in zip(totals, ballot.ciphertexts)]
    return tuple(totals)


def matrix_from_totals(n: int, totals: Sequence[int], ballot_count: int) -> list[list[int]]:
    """The pairwise matrix from the decrypted totals.

    ``totals`` follows ``pairs(n)``.  ``P[i][j] = total(i, j)`` for ``i < j``
    and ``P[j][i] = ballot_count - P[i][j]``, because every ballot ranks one
    of the two above the other; the diagonal is zero.

    Raises :class:`ValidationError` unless ``ballot_count`` is an integer in
    ``[0, 2**40]``, there is exactly one total per pair, every total is an
    integer in ``[0, ballot_count]``, and the matrix passes
    ``medivote.tally.validate_pairwise`` (no three candidates with a cycle
    that complete rankings cannot produce).  Totals that fail are not the
    sum of verified ballots: the decryption or the ballot count is wrong.
    """
    count = _check_n(n)
    if (
        isinstance(ballot_count, bool)
        or not isinstance(ballot_count, int)
        or not 0 <= ballot_count <= MAX_BALLOTS
    ):
        raise ValidationError(f"the ballot count must be an integer in [0, {MAX_BALLOTS}]")
    pair_list = _pairs(count)
    if not isinstance(totals, (list, tuple)) or len(totals) != len(pair_list):
        raise ValidationError(f"{count} candidates need exactly {len(pair_list)} totals")
    matrix = [[0] * count for _ in range(count)]
    for (i, j), total in zip(pair_list, totals):
        if isinstance(total, bool) or not isinstance(total, int) or not 0 <= total <= ballot_count:
            raise ValidationError("a pairwise total must be an integer in [0, ballot count]")
        matrix[i][j] = total
        matrix[j][i] = ballot_count - total
    try:
        validate_pairwise(matrix, count, total=ballot_count)
    except TallyError as exc:
        raise ValidationError(f"the totals are not the sum of valid ballots: {exc}") from exc
    return matrix
