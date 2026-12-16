"""Ballot mode ``encrypted_ranking``: a sealed ranking under a ring signature.

A ballot is four things::

    election_id   which election (and so which candidates, rule, trustees, chain)
    ring_index    which ring of the roll the voter claims to be in
    box           the ranking, sealed to the election key (medivote.crypto.kem)
    signature     a linkable ring signature over a digest of the three above

How the parts are tied together
-------------------------------
* The ring signature's link tag is the election id, so its key image is the
  voter's nullifier for this election and nothing else.
* The box is sealed under ``ballot_context(election_id, key_image)``.  A box
  only verifies in the context it was sealed for, and only the voter can
  produce a signature carrying their key image, so nobody can lift a box out
  of one ballot and cast it as their own: under another key image it no
  longer verifies.  (Copying a vote matters because the copy would later be
  opened and reveal what the original said.)
* The signature signs ``hash_obj`` of ``{box, election_id, ring_index}``, so
  no part can be swapped after signing.
* The election key is bound by the box's proof of knowledge, which hashes the
  recipient key.

Randomness
----------
Everything random in a ballot is hedged with the voter's secret key: the
box's ephemeral scalar (:func:`seal_hedge`), its proof and the ring signature
(:func:`medivote.crypto.sigma.derive_nonce`).  A generator that is stuck or
known to an attacker therefore exposes neither the ranking nor the key.  It
still costs this: casting the same ranking twice gives the same ballot.

Secrecy of the length
---------------------
A ranking is encoded as one byte per candidate, most preferred first, and
padded (:func:`medivote.crypto.kem.pad`) to ``n_candidates + 2`` bytes.  Every
ballot of an election therefore has the same ciphertext length whether the
ranking is complete, truncated or blank.

What :func:`verify_ranked_ballot` does not check
------------------------------------------------
* that the key image has not been used: the caller keeps the set of images;
* that ``ring`` is the election's ring number ``ballot.ring_index``: the
  caller looks the ring up by that index and passes it in.  (The index is
  signed, so a ballot cannot be re-pointed at another ring.)
* that the plaintext is a valid ranking.  Nobody can know before the trustees
  open it; a voter who seals garbage has spoiled their own ballot, and
  :func:`open_ranked_ballot` returns ``None`` for it.

Errors: casting raises :class:`ValidationError` for a broken protocol rule
(wrong mode, invalid ranking, key not on the roll) and :class:`CryptoError`
for a secret key that is not a scalar; decoding raises
:class:`ValidationError`; verifying returns ``False``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from ..codec import from_hex, hash_obj, tagged_hash, to_hex
from ..crypto import kem
from ..crypto import ring as lsag
from ..crypto.group import Point, base_mul, scalar_to_bytes
from ..crypto.kem import SealedBox
from ..crypto.ring import RingSignature
from ..crypto.sigma import SigmaProof
from ..errors import CryptoError, EncodingError, InvalidProof, TallyError, ValidationError
from ..tally import validate_ranking
from .election import ELECTION_ID_BYTES, MODE_ENCRYPTED_RANKING, ElectionConfig, check_election_id
from .roll import (
    check_secret,
    decode_ring_signature,
    is_ring_index,
    is_usable_point,
    ring_members,
    ring_of,
)

_TAG_CONTEXT = "medivote/ballot/context"
_TAG_DIGEST = "medivote/ballot/ranked/digest"
_TAG_HEDGE = "medivote/ballot/ranked/hedge"
_BALLOT_KEYS = frozenset({"box", "election_id", "ring_index", "signature"})


# -- the ranking as bytes ----------------------------------------------------------


def ranking_plaintext_bytes(n_candidates: int) -> int:
    """Length of every encoded ranking of an election with ``n_candidates`` candidates."""
    return n_candidates + kem.PAD_PREFIX_BYTES


def ballot_ciphertext_bytes(n_candidates: int) -> int:
    """Length of every ballot ciphertext of such an election (plaintext plus the tag)."""
    return ranking_plaintext_bytes(n_candidates) + kem.TAG_BYTES


def encode_ranking(ranking: Sequence[int], n_candidates: int) -> bytes:
    """One byte per ranked candidate, padded to ``n_candidates + 2`` bytes.

    Accepts any ranking ``medivote.tally.validate_ranking`` accepts, complete,
    truncated or empty; whether an election allows truncation is checked when
    a ballot is cast and when it is opened.  Raises :class:`ValidationError`.
    """
    try:
        validated = validate_ranking(ranking, n_candidates)
    except TallyError as exc:
        raise ValidationError(str(exc)) from exc
    return kem.pad(bytes(validated), ranking_plaintext_bytes(n_candidates))


def decode_ranking(data: bytes, config: ElectionConfig) -> tuple[int, ...] | None:
    """The ranking in a ballot's plaintext, or ``None`` if the ballot is spoiled.

    Spoiled means anything that is not the exact encoding of a ranking this
    election accepts: wrong length, bad padding, a candidate that does not
    exist or appears twice, or an incomplete ranking when the election does
    not allow truncation.  Every valid ranking has exactly one encoding.
    """
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    n = config.n_candidates
    if not isinstance(data, (bytes, bytearray)) or len(data) != ranking_plaintext_bytes(n):
        return None
    try:
        ranking = tuple(kem.unpad(bytes(data)))
    except CryptoError:
        return None
    if len(set(ranking)) != len(ranking) or any(candidate >= n for candidate in ranking):
        return None
    if len(ranking) != n and not config.allow_truncation:
        return None
    return ranking


def ballot_context(election_id: bytes, key_image: Point) -> bytes:
    """The context a ballot's box is sealed under: this election, this key image."""
    if not is_usable_point(key_image):
        raise ValidationError("a key image must be a group element other than infinity")
    return tagged_hash(_TAG_CONTEXT, check_election_id(election_id), key_image.to_bytes())


def seal_hedge(secret: int, context: bytes) -> bytes:
    """Secret hedge material for the box of the ballot sealed under ``context``.

    A tagged hash of the voter's secret key and the ballot's context (which
    names the election and the key image).  It goes to
    :func:`medivote.crypto.kem.seal` so that the box's ephemeral scalar does
    not depend on the random number generator alone.  Never publish it.
    """
    return tagged_hash(_TAG_HEDGE, scalar_to_bytes(check_secret(secret)), context)


# -- shared checks -----------------------------------------------------------------


def _election_id(config: object) -> bytes:
    """The id of a valid ``encrypted_ranking`` election, else :class:`ValidationError`."""
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    election_id = config.election_id  # validates the whole definition
    if config.ballot_mode != MODE_ENCRYPTED_RANKING:
        raise ValidationError("this election does not use encrypted_ranking ballots")
    return election_id


def _check_election_key(election_key: object) -> Point:
    if not isinstance(election_key, Point) or election_key.is_infinity:
        raise ValidationError("the election key must be a group element other than infinity")
    return election_key


def _box_ok(box: object, n_candidates: int) -> bool:
    """Types and size only: what ``to_obj`` needs to be safe to call."""
    return (
        isinstance(box, SealedBox)
        and is_usable_point(box.ephemeral)
        and isinstance(box.ciphertext, bytes)
        and len(box.ciphertext) == ballot_ciphertext_bytes(n_candidates)
        and isinstance(box.proof, SigmaProof)
    )


def _signing_digest(election_id: bytes, ring_index: int, box: SealedBox) -> bytes:
    """What the ring signature signs: everything in the ballot except the signature."""
    return hash_obj(
        _TAG_DIGEST,
        {"box": box.to_obj(), "election_id": to_hex(election_id), "ring_index": ring_index},
    )


# -- the ballot ----------------------------------------------------------------------


@dataclass(frozen=True)
class RankedBallot:
    """An ``encrypted_ranking`` ballot.  Build one with :func:`cast_ranked_ballot`.

    Constructing one by hand validates nothing; :func:`verify_ranked_ballot`
    rejects whatever is not a valid ballot.
    """

    election_id: bytes
    ring_index: int
    box: SealedBox
    signature: RingSignature

    @property
    def key_image(self) -> Point:
        """The voter's nullifier for this election (from the ring signature)."""
        return self.signature.key_image

    def to_obj(self) -> dict[str, Any]:
        """``{"box": {...}, "election_id": hex64, "ring_index": int, "signature": {...}}``.

        Raises :class:`ValidationError` for a ballot that cannot be encoded.
        """
        if (
            not isinstance(self.election_id, bytes)
            or len(self.election_id) != ELECTION_ID_BYTES
            or not is_ring_index(self.ring_index)
            or not isinstance(self.box, SealedBox)
            or not is_usable_point(self.box.ephemeral)
            or not isinstance(self.box.ciphertext, bytes)
            or not isinstance(self.box.proof, SigmaProof)
            or not isinstance(self.signature, RingSignature)
        ):
            raise ValidationError("ranked ballot cannot be encoded")
        try:
            return {
                "box": self.box.to_obj(),
                "election_id": to_hex(self.election_id),
                "ring_index": self.ring_index,
                "signature": self.signature.to_obj(),
            }
        except CryptoError as exc:
            raise ValidationError(f"ranked ballot cannot be encoded: {exc}") from exc

    @classmethod
    def from_obj(cls, obj: Any, config: ElectionConfig) -> "RankedBallot":
        """Strict decoding against the election the ballot is for.

        Demands the exact key set, this election's id, a ciphertext of exactly
        this election's ballot size and a signature for a ring size the
        election can have.  Raises :class:`ValidationError` for anything else
        (and if ``config`` is not a valid ``encrypted_ranking`` election).
        Decoding verifies nothing: call :func:`verify_ranked_ballot`.
        """
        election_id = _election_id(config)
        if not isinstance(obj, dict) or set(obj) != _BALLOT_KEYS:
            raise ValidationError("malformed ranked ballot")
        size = ballot_ciphertext_bytes(config.n_candidates)
        try:
            if from_hex(obj["election_id"], ELECTION_ID_BYTES) != election_id:
                raise ValidationError("the ballot is for another election")
            if not is_ring_index(obj["ring_index"]):
                raise ValidationError("ring_index out of range")
            box = SealedBox.from_obj(obj["box"], max_ciphertext_bytes=size)
            if len(box.ciphertext) != size:
                raise ValidationError("the ballot ciphertext has the wrong size for this election")
            signature = decode_ring_signature(obj["signature"], config.ring_size)
        except (EncodingError, CryptoError) as exc:
            raise ValidationError(f"malformed ranked ballot: {exc}") from exc
        return cls(
            election_id=election_id, ring_index=obj["ring_index"], box=box, signature=signature
        )


def _check_ranking(config: ElectionConfig, ranking: Sequence[int]) -> tuple[int, ...]:
    """The ranking as a tuple if this election accepts it on a ballot."""
    try:
        validated = validate_ranking(ranking, config.n_candidates)
    except TallyError as exc:
        raise ValidationError(str(exc)) from exc
    if len(validated) != config.n_candidates and not config.allow_truncation:
        raise ValidationError("this election requires every candidate to be ranked")
    return validated


def cast_ranked_ballot(
    config: ElectionConfig,
    election_key: Point,
    rings: Sequence[Sequence[Point]],
    secret: int,
    ranking: Sequence[int],
) -> RankedBallot:
    """Seal ``ranking`` to the election key and sign it as an anonymous roll member.

    ``rings`` are the election's rings (:func:`medivote.protocol.roll.assign_rings`);
    the voter's ring is found from ``secret``.  The ranking must be complete
    unless the election allows truncation (a blank ballot is a truncated
    one).  Raises :class:`ValidationError` if the election is not an
    ``encrypted_ranking`` election, the ranking is not acceptable, or the key
    is not in a usable ring; :class:`CryptoError` if ``secret`` is not a
    scalar in ``[1, N-1]``.
    """
    election_id = _election_id(config)
    key = _check_election_key(election_key)
    choice = _check_ranking(config, ranking)
    x = check_secret(secret)
    ring_index = ring_of(rings, base_mul(x))
    members = ring_members(rings[ring_index], config.ring_size)
    if members is None:
        raise ValidationError("the voter's ring is not a ring this election can have")
    image = lsag.key_image(x, election_id)
    context = ballot_context(election_id, image)
    # The ranking is sealed with randomness hedged by the voter's own key: a
    # stuck or predictable generator must not let anyone test rankings
    # against the box.
    box = kem.seal(
        key, encode_ranking(choice, config.n_candidates), context, hedge=seal_hedge(x, context)
    )
    signature = lsag.sign(_signing_digest(election_id, ring_index, box), members, x, election_id)
    return RankedBallot(
        election_id=election_id, ring_index=ring_index, box=box, signature=signature
    )


def verify_ranked_ballot(
    config: ElectionConfig, election_key: Point, ring: Sequence[Point], ballot: RankedBallot
) -> bool:
    """True iff ``ballot`` is a well-formed ballot of this election signed by a member of ``ring``.

    Checks, cheapest first: the election is a valid ``encrypted_ranking``
    election and the ballot names it; the ring index is in range; ``ring`` has
    a size the election's rings can have; the ciphertext has exactly this
    election's ballot size; the box's proof of knowledge verifies for this
    election key under this ballot's key image; the ring signature verifies
    over everything else with the election id as link tag.

    Returns ``False`` and never raises.  See the module docstring for what the
    caller must check besides (key image unused, ``ring`` is the right ring).
    """
    try:
        election_id = _election_id(config)
    except ValidationError:
        return False
    if not is_usable_point(election_key) or not isinstance(ballot, RankedBallot):
        return False
    if not isinstance(ballot.election_id, bytes) or ballot.election_id != election_id:
        return False
    if not is_ring_index(ballot.ring_index):
        return False
    members = ring_members(ring, config.ring_size)
    if members is None:
        return False
    box, signature = ballot.box, ballot.signature
    if not _box_ok(box, config.n_candidates):
        return False
    if (
        not isinstance(signature, RingSignature)
        or not is_usable_point(signature.key_image)
        or not isinstance(signature.responses, tuple)
        or len(signature.responses) != len(members)
    ):
        return False
    if not kem.verify_box(election_key, box, ballot_context(election_id, signature.key_image)):
        return False
    try:
        message = _signing_digest(election_id, ballot.ring_index, box)
    except (CryptoError, EncodingError):
        return False
    return lsag.verify(message, members, signature, election_id)


def open_ranked_ballot(
    config: ElectionConfig, election_key: Point, ballot: RankedBallot, shared: Point
) -> tuple[int, ...] | None:
    """Open a ballot with the shared point the trustees reconstructed.

    ``shared`` is ``secret * ballot.box.ephemeral`` for the election's secret
    key.  Returns the ranking, or ``None`` for a spoiled ballot: one whose
    ciphertext does not authenticate or whose plaintext is not a ranking this
    election accepts.  A voter can seal anything, so a spoiled ballot is never
    an error.

    The caller must pass a shared point that has been *proven* correct (the
    trustees' partial decryptions verified).  A wrong shared point cannot be
    told apart from a spoiled ballot here and also gives ``None``.

    Raises :class:`ValidationError` only for misuse: the election is not a
    valid ``encrypted_ranking`` election, the ballot is not a ballot of it
    (wrong id, wrong size, or a box that does not verify for this election
    key and the ballot's key image), or ``shared`` is not a usable point.
    The ring signature is not checked again here.
    """
    election_id = _election_id(config)
    key = _check_election_key(election_key)
    if not isinstance(ballot, RankedBallot) or ballot.election_id != election_id:
        raise ValidationError("not a ballot of this election")
    if not _box_ok(ballot.box, config.n_candidates):
        raise ValidationError("not a ballot of this election")
    if not isinstance(ballot.signature, RingSignature):
        raise ValidationError("not a ballot of this election")
    if not is_usable_point(shared):
        raise ValidationError("the shared point must be a group element other than infinity")
    context = ballot_context(election_id, ballot.signature.key_image)
    try:
        plaintext = kem.open_with_shared_point(key, shared, ballot.box, context)
    except InvalidProof as exc:
        raise ValidationError("the ballot's box does not verify for this election") from exc
    except CryptoError:
        return None  # does not authenticate: the voter sealed garbage
    return decode_ranking(plaintext, config)
