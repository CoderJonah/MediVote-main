"""Values the trustees make together: a ring seed nobody controls, and "I hold my share".

Both are the same small protocol.  For a public base ``B`` whose discrete
logarithm nobody knows (it is hashed to the curve), trustee ``i`` publishes
``D_i = s_i * B`` for its share ``s_i`` of the election key, with a
Chaum-Pedersen proof that ``D_i`` has the same discrete logarithm to ``B`` as
its verification key ``V_i = s_i * G`` has to ``G``
(:class:`~medivote.crypto.threshold.PartialDecryption`).  Any ``threshold``
proven points combine, with Lagrange coefficients, to ``x * B`` for the
election secret ``x``: one point, whichever trustees took part.

The ring seed (:func:`ring_seed_base`, :func:`ring_seed_share`, :func:`ring_seed`)
---------------------------------------------------------------------------------
``B = hash_to_point("election/ring-seed-base", election_id, roll_digest)`` and
``seed = tagged_hash("medivote/election/ring-seed", election_id, x * B)``.

* Nobody can predict it before the roll is sealed: computing ``x * B`` for a
  candidate roll takes ``threshold`` trustees (it is exactly a decryption), so
  the registrar, or whoever registers the last key, cannot try rolls until the
  rings come out the way they like.
* Fewer than ``threshold`` trustees cannot bias it afterwards: every accepted
  point is proven against a verification key fixed by the key ceremony, so
  the combination is ``x * B`` whatever subset is combined and in whatever
  order the shares arrive.  All a trustee can do is stay silent; if fewer
  than ``threshold`` speak, the election fails at its deadline.
* ``threshold`` colluding trustees can compute it early.  They can also
  decrypt every ballot, so nothing is lost that was not lost already.

The proof of a share (:func:`ready_proof`, :func:`verify_ready_proof`)
---------------------------------------------------------------------
``B = hash_to_point("election/share-proof-base", election_id)``.  A trustee
that can make ``s_i * B`` with a valid proof against ``V_i`` holds the share
the ceremony gave it, and can decrypt.  This is what ``dkg_ready`` carries.

What a trustee's own software must do
-------------------------------------
These functions multiply the base they derive themselves by the share they
are given; they never take a base from the caller, so they cannot be turned
into a decryption oracle.  Give :func:`ring_seed_share` only the roll digest
the chain sealed, read from a final block.

Why publishing these points is harmless: both bases are hash-to-curve outputs
under their own tags, so they are not the ephemeral point of any ballot, not
the ``a`` component of any total and not the tie-break base (which has
another tag).  ``x * B`` for such a ``B`` opens nothing.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from ..codec import tagged_hash
from ..crypto import shamir
from ..crypto import threshold as feldman
from ..crypto.group import Point, hash_to_point, multi_mul
from ..crypto.threshold import MAX_TRUSTEES, PartialDecryption
from ..errors import CryptoError, EncodingError, InvalidProof, ValidationError

#: ``hash_to_point`` tag of the ring seed base: hashed with the election id and the roll digest.
TAG_RING_BASE = "election/ring-seed-base"
#: ``tagged_hash`` tag of the ring seed: hashed with the election id and ``x * base`` (33 bytes).
TAG_RING_SEED = "medivote/election/ring-seed"
#: ``hash_to_point`` tag of the base of the proof in ``dkg_ready``: hashed with the election id.
TAG_SHARE_BASE = "election/share-proof-base"
#: ``tagged_hash`` tag of the context of a proof: the purpose, the election id and the base.
TAG_CONTEXT = "medivote/beacon/context"

PURPOSE_RING_SEED = b"ring-seed"
PURPOSE_READY = b"dkg-ready"

RING_SEED_BYTES = 32
ROLL_DIGEST_BYTES = 32
MAX_ELECTION_ID_BYTES = 128

_PARTIAL_KEYS = frozenset({"index", "point", "proof"})


def _check_election_id(election_id: object) -> bytes:
    if not isinstance(election_id, bytes) or not 1 <= len(election_id) <= MAX_ELECTION_ID_BYTES:
        raise CryptoError("an election id is between 1 and 128 bytes")
    return election_id


def _check_digest(roll_digest: object) -> bytes:
    if not isinstance(roll_digest, bytes) or len(roll_digest) != ROLL_DIGEST_BYTES:
        raise CryptoError("a roll digest is exactly 32 bytes")
    return roll_digest


def _usable(point: object) -> bool:
    return isinstance(point, Point) and not point.is_infinity


def _is_index(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_TRUSTEES


def _context(purpose: bytes, election_id: bytes, base: Point) -> bytes:
    return tagged_hash(TAG_CONTEXT, purpose, election_id, base.to_bytes())


# -- encoding ------------------------------------------------------------------------


def decode_partial(obj: Any) -> PartialDecryption:
    """Strict decoding of ``{"index", "point", "proof"}``; raises :class:`ValidationError`.

    Verifies no proof.  The point at infinity has no encoding, so a decoded
    partial never carries it.
    """
    if not isinstance(obj, dict) or set(obj) != _PARTIAL_KEYS:
        raise ValidationError("malformed partial: need exactly index, point and proof")
    try:
        return PartialDecryption.from_obj(obj)
    except (CryptoError, EncodingError, TypeError) as exc:
        raise ValidationError(f"malformed partial: {exc}") from exc


# -- the ring seed -------------------------------------------------------------------


def ring_seed_base(election_id: bytes, roll_digest: bytes) -> Point:
    """The point the trustees multiply by the election secret to make the ring seed.

    Hashed to the curve from the election id and the digest the roll was
    sealed with, so nobody knows its discrete logarithm and it does not exist
    before the roll is fixed.  Raises :class:`CryptoError` for an election id
    that is not 1..128 bytes or a digest that is not 32 bytes.
    """
    return hash_to_point(TAG_RING_BASE, _check_election_id(election_id), _check_digest(roll_digest))


def ring_seed_from(election_id: bytes, shared: Point) -> bytes:
    """The 32-byte ring seed: a tagged hash of the election id and ``x * ring_seed_base``."""
    if not _usable(shared):
        raise CryptoError("the combined point must be a group element other than the identity")
    return tagged_hash(TAG_RING_SEED, _check_election_id(election_id), shared.to_bytes())


def ring_seed_share(election_id: bytes, roll_digest: bytes, trustee: int, share: int) -> PartialDecryption:
    """Trustee ``trustee``'s part of the ring seed, made with its final share of the election key."""
    base = ring_seed_base(election_id, roll_digest)
    return feldman.partial_decrypt(trustee, share, base, _context(PURPOSE_RING_SEED, election_id, base))


def verify_ring_seed_share(
    election_id: bytes, roll_digest: bytes, verification_keys: Sequence[Point], partial: PartialDecryption
) -> bool:
    """True iff ``partial`` is its trustee's share times the ring seed base.

    ``verification_keys[i - 1]`` is trustee ``i``'s key from the key ceremony;
    the key is looked up from the index *inside* the partial.  Never raises.
    """
    try:
        base = ring_seed_base(election_id, roll_digest)
    except CryptoError:
        return False
    return _verify(PURPOSE_RING_SEED, election_id, base, verification_keys, partial)


def ring_seed(
    election_id: bytes,
    roll_digest: bytes,
    threshold: int,
    verification_keys: Sequence[Point],
    partials: Iterable[PartialDecryption],
) -> tuple[bytes, Point]:
    """``(seed, x * base)`` from at least ``threshold`` trustees' shares; verifies every one.

    The result does not depend on which trustees' shares are given nor on
    their order.  Raises :class:`CryptoError` (an :class:`InvalidProof` when a
    proof fails) for unusable arguments, a ``threshold`` lower than the
    ceremony's, a share that does not verify, two shares of one trustee, or
    fewer than ``threshold`` shares.
    """
    base = ring_seed_base(election_id, roll_digest)
    shared = _combine(PURPOSE_RING_SEED, election_id, base, threshold, verification_keys, partials)
    return ring_seed_from(election_id, shared), shared


# -- "I hold my share" ---------------------------------------------------------------


def share_proof_base(election_id: bytes) -> Point:
    """The fixed public base of the proof a trustee publishes with ``dkg_ready``."""
    return hash_to_point(TAG_SHARE_BASE, _check_election_id(election_id))


def ready_proof(election_id: bytes, trustee: int, share: int) -> PartialDecryption:
    """Proof that ``trustee`` can use ``share``: ``share * share_proof_base`` and its proof."""
    base = share_proof_base(election_id)
    return feldman.partial_decrypt(trustee, share, base, _context(PURPOSE_READY, election_id, base))


def verify_ready_proof(
    election_id: bytes, verification_keys: Sequence[Point], proof: PartialDecryption
) -> bool:
    """True iff ``proof`` shows that trustee ``proof.index`` holds the share behind its key.

    ``verification_keys[i - 1]`` is trustee ``i``'s key (``dkg.ceremony_result``).
    Never raises.
    """
    try:
        base = share_proof_base(election_id)
    except CryptoError:
        return False
    return _verify(PURPOSE_READY, election_id, base, verification_keys, proof)


# -- shared --------------------------------------------------------------------------


def _keys_ok(verification_keys: object) -> bool:
    return (
        isinstance(verification_keys, (list, tuple))
        and 1 <= len(verification_keys) <= MAX_TRUSTEES
        and all(_usable(key) for key in verification_keys)
    )


def _verify(
    purpose: bytes, election_id: bytes, base: Point, verification_keys: Sequence[Point], partial: object
) -> bool:
    if not isinstance(partial, PartialDecryption) or not _keys_ok(verification_keys):
        return False
    if not _is_index(partial.index) or partial.index > len(verification_keys):
        return False
    return feldman.verify_partial(
        verification_keys[partial.index - 1], base, partial, _context(purpose, election_id, base)
    )


def _combine(
    purpose: bytes,
    election_id: bytes,
    base: Point,
    threshold: int,
    verification_keys: Sequence[Point],
    partials: Iterable[PartialDecryption],
) -> Point:
    if not _is_index(threshold):
        raise CryptoError("threshold must be an integer in 1..255")
    if not _keys_ok(verification_keys) or threshold > len(verification_keys):
        raise CryptoError("need between `threshold` and 255 verification keys, none the identity")
    if isinstance(partials, (str, bytes, bytearray, dict)):
        raise CryptoError("partials is a sequence of partial decryptions")
    try:
        candidates = list(partials)
    except TypeError:
        raise CryptoError("partials is a sequence of partial decryptions") from None
    n = len(verification_keys)
    if threshold < n:
        # The keys lie on a polynomial of degree `ceremony threshold - 1`.  If the first
        # `threshold` of them do not predict the next one, the threshold given is too low
        # and combining would give an unrelated point without an error.
        lowest = list(range(1, threshold + 1))
        predicted = multi_mul(
            (shamir.lagrange_coefficient(index, lowest, threshold + 1), verification_keys[index - 1])
            for index in lowest
        )
        if predicted != verification_keys[threshold]:
            raise CryptoError("`threshold` is lower than the ceremony's, or these are not its keys")
    seen: set[int] = set()
    for partial in candidates:
        if not _verify(purpose, election_id, base, verification_keys, partial):
            raise InvalidProof("a partial failed verification")
        if partial.index in seen:
            raise CryptoError("two partials from one trustee")
        seen.add(partial.index)
    if len(candidates) < threshold:
        raise CryptoError("fewer than `threshold` partials")
    return feldman.combine_partials(candidates, threshold)
