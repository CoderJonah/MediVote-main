"""The voter roll: who may vote, and which ring each of them signs in.

Registration
------------
A voter's roll entry is their secp256k1 public key with a Schnorr proof that
they know its secret key, bound to the election (:func:`prove_possession`).
The proof stops a key from being copied onto a roll by someone who cannot
sign with it, and an entry made for one election from being replayed into
another.

Rings
-----
A ring signature costs time and space in proportion to the ring, so the
sealed roll is cut into rings of about ``ring_size`` keys and a voter is
anonymous among the members of their ring.  :func:`assign_rings` decides the
rings from the election id and the whole roll:

* the keys are ordered by ``tagged_hash("medivote/roll/order", election_id,
  roll digest, key)``.  The digest covers every key, so the position of a key
  depends on all the others and cannot be fixed by choosing the key alone.
  With a ``seed`` (see "The seed" below) the order is instead
  ``tagged_hash("medivote/roll/order/seeded", election_id, roll digest, seed,
  key)``;
* consecutive runs of ``ring_size`` keys become rings.  A final run shorter
  than :func:`min_ring_members` is merged into the ring before it, so (as
  long as the roll has at least ``ring_size`` keys) every ring has between
  :func:`min_ring_members` and :func:`max_ring_members` members.  A roll
  smaller than ``ring_size`` is one ring of all its keys;
* inside a ring the members are sorted by their encoding.

The result is a pure function of the election id, the *set* of keys, the
ring size and the seed; the order the keys are passed in does not matter.

No ring ever has fewer than two members: a ring of one identifies its signer.
(For ``ring_size == 2`` that means a single left-over key joins the previous
ring, which then has three members.)

Related keys
------------
A roll must not hold a key and its negation: the holder of ``x`` can sign as
``x`` and as ``N - x``, with two different key images, and would vote twice
with one secret (see :mod:`medivote.crypto.ring`).  ``P`` and ``-P`` share
their x-coordinate, so :func:`roll_key_id` (the 32-byte x-coordinate) is the
thing to keep unique when keys are added, and :func:`assign_rings` refuses a
roll in which two keys share it.  Other related keys (``P`` and ``P + G``)
cannot be recognised; a proof of possession stops a third party from
registering a key derived from somebody else's, and one person registering
twice is for the registrar to prevent.

The seed
--------
Without a seed the assignment is weak, in plain words: **whoever fixes the
last key of the roll chooses the rings.**  Every input of the unseeded order
(the election id and the keys) is known to, or chosen by, the people
registering.  Swapping one key for another reshuffles the *whole* roll, so the
last registrant, and the registrar, who decides which keys to admit and when
to seal, can try as many keys of their own as they have time for and keep the
assignment they like best: one that puts a chosen voter into a ring with the
attacker's other keys (the voter then has no anonymity left), or two chosen
voters into the same ring.  Each try costs one scalar multiplication and one
hash per roll key, so an outcome that has probability ``p`` by chance is
reached after about ``1/p`` tries.  The unseeded form gives no protection
against this and should be used only where every registrant and the registrar
are trusted not to do it (tests, demonstrations), or where the roll is a
single ring anyway.

``assign_rings(..., seed=s)`` with a 32-byte ``s`` hashes the seed into every
key's place in the order.  If the seed does not exist yet when the roll is
sealed, and nobody can predict or choose it, then whoever picks keys is
picking blind: every roll they could submit gets one draw from the seed, and
no key is better than another.  What the seeded form does *not* do by itself:

* it does not make the seed good.  A seed that is known, guessable or
  constant before the roll is sealed gives the steering back unchanged (the
  attacker simply searches with the seed in hand);
* it does not stop whoever *chooses* the seed from searching over seeds.  The
  seed must therefore be a value with only one possible outcome for a sealed
  roll that no single party can compute alone or bias by going last (for
  example a threshold value the trustees can only produce together, bound to
  the sealed roll's digest; a "commit, then reveal" among trustees lets the
  last one to reveal choose between two outcomes by walking away);
* the seed is public once used: everybody must be able to recompute the rings.

``seed=None`` (the default) is exactly the unseeded rule above, byte for byte,
so existing elections and test vectors are unaffected.

Known limits
------------
* Anonymity is within a ring.  If all other members of a ring publish how
  they voted, or their keys belong to the attacker, the remaining member has
  none.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from ..codec import tagged_hash
from ..crypto.group import N, Point
from ..crypto.ring import RingSignature
from ..crypto.sigma import SigmaProof, schnorr_prove, schnorr_verify
from ..errors import CryptoError, ValidationError
from .election import ELECTION_ID_BYTES, MAX_RING_SIZE, MIN_RING_SIZE, check_election_id

MIN_ROLL_KEYS = 2
#: Largest ring index a ballot may name (far more rings than there can be ballots).
MAX_RING_INDEX = 2**40 - 1

_TAG_POSSESSION = "medivote/roll/possession"
_TAG_DIGEST = "medivote/roll/digest"
_TAG_ORDER = "medivote/roll/order"
_TAG_ORDER_SEEDED = "medivote/roll/order/seeded"
#: Length of the seed :func:`assign_rings` accepts.
RING_SEED_BYTES = 32
_ENTRY_KEYS = frozenset({"proof", "public"})


# -- small checks shared by the ballot modules ---------------------------------


def is_usable_point(value: object) -> bool:
    """True for a group element other than the point at infinity."""
    return isinstance(value, Point) and not value.is_infinity


def check_secret(secret: object) -> int:
    """Return ``secret`` if it is a voter secret key (an ``int`` in ``[1, N-1]``).

    Raises :class:`CryptoError` otherwise.  ``bool`` is not an integer here.
    """
    if isinstance(secret, bool) or not isinstance(secret, int) or not 0 < secret < N:
        raise CryptoError("secret key out of range")
    return secret


def check_ring_size(ring_size: object) -> int:
    """Return ``ring_size`` if it is a legal target ring size, else raise."""
    if (
        isinstance(ring_size, bool)
        or not isinstance(ring_size, int)
        or not MIN_RING_SIZE <= ring_size <= MAX_RING_SIZE
    ):
        raise ValidationError(f"ring_size must be between {MIN_RING_SIZE} and {MAX_RING_SIZE}")
    return ring_size


def is_ring_index(value: object) -> bool:
    """True for an ``int`` (not a ``bool``) in ``[0, MAX_RING_INDEX]``."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_RING_INDEX


def min_ring_members(ring_size: int) -> int:
    """Smallest ring :func:`assign_rings` makes from a roll of at least ``ring_size`` keys.

    Half the target size, rounded up, and never less than two.
    """
    return max(2, (check_ring_size(ring_size) + 1) // 2)


def max_ring_members(ring_size: int) -> int:
    """Largest ring :func:`assign_rings` can make: a full ring plus a merged remainder."""
    return check_ring_size(ring_size) + min_ring_members(ring_size) - 1


def ring_members(ring: object, ring_size: int) -> tuple[Point, ...] | None:
    """``ring`` as a tuple if it could be a ring of an election with this ring size.

    That is: a sequence of 2 to :func:`max_ring_members` distinct usable
    points.  Returns ``None`` for anything else and never raises for a legal
    ``ring_size``, so verifiers can use it directly.
    """
    if not isinstance(ring, Sequence) or isinstance(ring, (str, bytes, bytearray)):
        return None
    try:
        size = len(ring)
    except OverflowError:  # range(10**30) is a Sequence whose len() raises
        return None
    if not MIN_ROLL_KEYS <= size <= max_ring_members(ring_size):
        return None
    members = tuple(ring)
    if not all(is_usable_point(member) for member in members):
        return None
    if len(set(members)) != len(members):
        return None
    return members


def decode_ring_signature(obj: Any, ring_size: int) -> RingSignature:
    """Strictly decode a ballot's ring signature for an election with this ring size.

    The number of responses must be the size of a ring :func:`assign_rings`
    could have made.  Raises :class:`ValidationError`.
    """
    limit = max_ring_members(ring_size)
    if not isinstance(obj, dict) or not isinstance(obj.get("s"), list):
        raise ValidationError("malformed ring signature")
    if not MIN_ROLL_KEYS <= len(obj["s"]) <= limit:
        raise ValidationError("ring signature is for a ring size this election cannot have")
    try:
        return RingSignature.from_obj(obj)
    except CryptoError as exc:
        raise ValidationError(f"malformed ring signature: {exc}") from exc


# -- proof of possession ---------------------------------------------------------


def _possession_context(election_id: bytes) -> bytes:
    return tagged_hash(_TAG_POSSESSION, election_id)


def prove_possession(secret: int, election_id: bytes) -> SigmaProof:
    """Schnorr proof of knowledge of ``secret`` for ``secret * G``, bound to the election.

    Raises :class:`CryptoError` for a secret that is not a scalar in
    ``[1, N-1]`` and :class:`ValidationError` for a malformed election id.
    """
    x = check_secret(secret)
    return schnorr_prove(x, _possession_context(check_election_id(election_id)))


def verify_possession(public: Point, proof: SigmaProof, election_id: bytes) -> bool:
    """True iff ``proof`` shows knowledge of the secret key of ``public`` for this election.

    Returns ``False``, never raises, for anything invalid, including the
    point at infinity as the key.
    """
    if not isinstance(election_id, bytes) or len(election_id) != ELECTION_ID_BYTES:
        return False
    if not is_usable_point(public):
        return False
    return schnorr_verify(public, proof, _possession_context(election_id))


@dataclass(frozen=True)
class RollEntry:
    """A voter's public key with its proof of possession.

    Decoding does not verify the proof (it does not know the election):
    call :func:`verify_possession`.
    """

    public: Point
    proof: SigmaProof

    def to_obj(self) -> dict[str, Any]:
        """``{"proof": {"c": hex64, "s": hex64}, "public": hex66}``."""
        try:
            if not is_usable_point(self.public) or not isinstance(self.proof, SigmaProof):
                raise CryptoError("not a roll entry")
            return {"proof": self.proof.to_dict(), "public": self.public.to_hex()}
        except CryptoError as exc:
            raise ValidationError(f"roll entry cannot be encoded: {exc}") from exc

    @classmethod
    def from_obj(cls, obj: Any) -> "RollEntry":
        """Strict decoding; raises :class:`ValidationError` for anything malformed."""
        if not isinstance(obj, dict) or set(obj) != _ENTRY_KEYS:
            raise ValidationError("malformed roll entry")
        try:
            return cls(
                public=Point.from_hex(obj["public"]), proof=SigmaProof.from_dict(obj["proof"])
            )
        except CryptoError as exc:
            raise ValidationError(f"malformed roll entry: {exc}") from exc


# -- the roll and its rings --------------------------------------------------------


def roll_key_id(public: Point) -> bytes:
    """The 32-byte x-coordinate of a roll key: equal for ``P`` and ``-P`` only.

    Whoever adds keys to a roll must refuse a key whose id is already there
    (see "Related keys" in the module docstring).  Raises
    :class:`ValidationError` for anything that is not a usable point.
    """
    if not is_usable_point(public):
        raise ValidationError("a roll key must be a group element other than infinity")
    return public.to_bytes()[1:]


def _encodings(keys: Iterable[Point]) -> list[bytes]:
    if not isinstance(keys, Iterable) or isinstance(keys, (str, bytes, bytearray)):
        raise ValidationError("the roll must be a collection of keys")
    encodings: list[bytes] = []
    for key in keys:
        if not is_usable_point(key):
            raise ValidationError("a roll key must be a group element other than infinity")
        encodings.append(key.to_bytes())
    return encodings


def _digest(encodings: Iterable[bytes]) -> bytes:
    return tagged_hash(_TAG_DIGEST, *sorted(set(encodings)))


def roll_digest(keys: Iterable[Point]) -> bytes:
    """Tagged hash of the *set* of keys: their distinct encodings, sorted.

    Independent of the order the keys are given in and of repeats.  Raises
    :class:`ValidationError` for anything that is not a usable point.
    """
    return _digest(_encodings(keys))


def check_ring_seed(seed: object) -> bytes | None:
    """Return ``seed`` if it is ``None`` or exactly :data:`RING_SEED_BYTES` ``bytes``.

    Raises :class:`ValidationError` for anything else: another type
    (``bytearray``, ``str``, ``int`` and ``bool`` included) or another length.
    A seed of the wrong length is refused rather than hashed, so that a
    truncated or empty seed can never stand in for a real one.
    """
    if seed is None:
        return None
    if not isinstance(seed, bytes) or len(seed) != RING_SEED_BYTES:
        raise ValidationError(f"a ring seed is exactly {RING_SEED_BYTES} bytes (or None)")
    return seed


def assign_rings(
    election_id: bytes, keys: Sequence[Point], ring_size: int, *, seed: bytes | None = None
) -> tuple[tuple[Point, ...], ...]:
    """Split a sealed roll into rings (see the module docstring for the rule).

    ``keys`` must be at least two distinct usable points, no two of them with
    the same x-coordinate (a key and its negation).  Every key ends up in
    exactly one ring.  Deterministic, and independent of the order of
    ``keys``.

    ``seed`` is ``None`` or exactly 32 ``bytes``.  Without a seed whoever
    fixes the last key of the roll can steer who shares a ring with whom; with
    a seed that nobody could predict or choose when the roll was sealed they
    cannot (see "The seed" in the module docstring).  Everybody who needs the
    rings (voters, verifiers, :func:`ring_of`'s callers) must use the same
    seed: another seed gives other rings, and a ballot signed for a ring of
    one assignment does not verify against a ring of the other.

    Raises :class:`ValidationError` for invalid arguments, a seed of another
    type or length included.
    """
    election = check_election_id(election_id)
    size = check_ring_size(ring_size)
    chosen = check_ring_seed(seed)
    if not isinstance(keys, Sequence) or isinstance(keys, (str, bytes, bytearray)):
        raise ValidationError("the roll must be a sequence of keys")
    encodings = _encodings(keys)
    if len(encodings) < MIN_ROLL_KEYS:
        raise ValidationError(f"a roll needs at least {MIN_ROLL_KEYS} keys")
    by_encoding = dict(zip(encodings, keys))
    if len(by_encoding) != len(encodings):
        raise ValidationError("roll keys must be distinct")
    # An encoding is one sign byte and the x-coordinate: P and -P differ in the
    # sign byte only.  Sealing such a roll would give one secret two votes.
    if len({encoding[1:] for encoding in encodings}) != len(encodings):
        raise ValidationError(
            "two roll keys share an x-coordinate (a key and its negation): "
            "one secret key would get two votes"
        )
    digest = _digest(encodings)

    def place(encoding: bytes) -> bytes:
        if chosen is None:
            return tagged_hash(_TAG_ORDER, election, digest, encoding)
        return tagged_hash(_TAG_ORDER_SEEDED, election, digest, chosen, encoding)

    # The hash decides the order; the encoding only breaks a hash collision.
    ordered = sorted(encodings, key=lambda encoding: (place(encoding), encoding))
    runs = [ordered[start : start + size] for start in range(0, len(ordered), size)]
    if len(runs) > 1 and len(runs[-1]) < min_ring_members(size):
        tail = runs.pop()
        runs[-1] = runs[-1] + tail
    return tuple(tuple(by_encoding[encoding] for encoding in sorted(run)) for run in runs)


def ring_of(rings: Sequence[Sequence[Point]], public: Point) -> int:
    """Index of the ring that contains ``public``.

    ``rings`` are the rings :func:`assign_rings` made; this function looks a
    key up in them and has no seed of its own.  The rings must come from the
    same call (same roll, ring size and seed) every verifier uses.

    Raises :class:`ValidationError` if the key is in none of them (it is not
    on the roll) or the arguments are not rings and a point.
    """
    if not is_usable_point(public):
        raise ValidationError("a voter key must be a group element other than infinity")
    if not isinstance(rings, Sequence) or isinstance(rings, (str, bytes, bytearray)):
        raise ValidationError("rings must be a sequence of rings")
    for index, ring in enumerate(rings):
        if not isinstance(ring, Sequence) or isinstance(ring, (str, bytes, bytearray)):
            raise ValidationError("a ring must be a sequence of keys")
        if any(isinstance(member, Point) and member == public for member in ring):
            return index
    raise ValidationError("the key is not on the voter roll")
