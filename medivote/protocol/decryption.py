"""Verifiable decryption shares, proven a batch at a time.

After an election closes, every trustee has to multiply many public points by
its share ``s_i`` of the election key and prove that it did so honestly:

* in ``encrypted_ranking`` mode one point per ballot, the ephemeral point of
  the ballot's sealed box;
* in ``pairwise`` mode one point per pair of candidates, the ``a`` component
  of that pair's summed ciphertext.

The chain fixes the ordered list of these *bases*.  A trustee publishes its
points for a run of consecutive positions as one :class:`DecryptionBatch`
carrying a single proof, and any ``threshold`` trustees' points are combined
into ``secret * base`` (:func:`combine`), which opens the box or the total.

The batch proof
---------------
For bases ``B_0..B_{m-1}``, points ``D_0..D_{m-1}`` and the trustee's
verification key ``V = s * G``, the claim is ``D_k = s * B_k`` for every ``k``.
Instead of ``m`` Chaum-Pedersen proofs there is one, over a random linear
combination::

    seed  = H(context, V, m, B_0..B_{m-1}, D_0..D_{m-1})
    rho_k = challenge(seed, k)                      (never zero)
    B*    = sum(rho_k * B_k)        D* = sum(rho_k * D_k)
    proof = DLEQ(G, V; B*, D*)      with context H(context, seed)

``context`` is :func:`batch_context`: the election, the trustee and the
position of the batch's first base.  The coefficients are fixed only after
every point is, so if even one ``D_k`` is not ``s * B_k`` the two sums have
different discrete logs except with probability about ``2**-256`` per attempt,
and then the proof cannot be made.  Verifying costs two multi-scalar
multiplications of ``m`` terms instead of ``4 * m`` scalar multiplications.

What the chain must do, in this order
-------------------------------------
For a batch delivered in a transaction:

1. The election's key ceremony finished without a verdict, the election has
   closed, and its list of bases is final: the same bases in the same order
   for every trustee and every validator, none of them the identity, each one
   accepted earlier (a box that passed ``kem.verify_box`` under the election
   key and its own context, or a sum of ciphertexts with valid ballot proofs).
2. The sender is trustee ``batch.trustee``, and ``1 <= batch.trustee <= n``.
   The proof says "whoever knows the share behind this verification key made
   these points for this index"; it does not say who sent them, and
   :func:`combine` does not know ``n``.
3. Every position ``batch.first_position .. + len(batch.points) - 1`` exists
   in the list of bases.  A position may be covered twice by one trustee
   without harm (a valid proof leaves exactly one possible point per base),
   but a point is used only from an accepted batch.
4. :func:`verify_batch` is true, called with the verification key stored for
   ``batch.trustee`` by ``dkg.ceremony_result`` (looked up from the index
   inside the batch) and with exactly the bases at the batch's positions.
5. :func:`combine` is given only points from batches accepted under 1 to 4,
   for the same positions in the same order from every trustee, with the
   ceremony's threshold.  It verifies nothing and cannot detect a wrong
   point, a wrong threshold or an index above ``n``; the order of the checks
   is therefore: verify every batch, then combine.  It sees points only, so
   it cannot tell which ciphertexts they belong to either.
   :func:`combine_batches` does all of this in one call (it takes the tally's
   own list of bases and the ceremony's verification keys, verifies every
   batch against the bases at the batch's own positions and refuses anything
   else); a tally should call it rather than :func:`combine`.  The chain's
   ``decrypt_share`` handler does: it calls it with a window of the bases
   (``first_position``) and the positions that have just reached the
   threshold (``positions``).

What the proof binds
--------------------
The coefficients are derived from the election, the trustee index, the first
position, the verification key, the number of bases, every base and every
point, in order.  A batch therefore cannot be moved to another election,
trustee or offset; no point can be changed, swapped with another, reordered
(with or without its base), dropped or appended; a proof cannot be shared by
two batches; and two errors cannot be chosen to cancel, because changing any
point changes every coefficient.  The identity is refused as a base, as a
point and as a verification key.  Repeated bases, the generator and a batch
of one are ordinary cases.

What a trustee's own software must do
-------------------------------------
* A trustee multiplies whatever it is handed.  Give :func:`make_batch` only
  the chain's bases of check 1, read from final blocks, and only once the
  election has closed: a decryption share of anything else is a decryption
  oracle, and a share published before the close opens ballots early.
* Use the final share of the ceremony the chain accepted.  After a restart,
  check it against the stored verification key first (see :mod:`.dkg`): a
  batch made with any other share fails :func:`verify_batch`.

The arithmetic is not constant time (see :mod:`medivote.crypto.group`).
"""

from __future__ import annotations

import collections
import os
import threading
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from ..codec import MAX_SAFE_INT, tagged_hash
from ..crypto import shamir
from ..crypto.group import G, N, Point, base_mul, multi_mul
from ..crypto.sigma import SigmaProof, challenge, dleq_prove, dleq_verify
from ..crypto.threshold import MAX_TRUSTEES
from ..errors import CryptoError, EncodingError, InvalidProof, ValidationError

MAX_BATCH = 512
MAX_POSITION = MAX_SAFE_INT
MAX_ELECTION_ID_BYTES = 128

_TAG_CONTEXT = "medivote/decryption/context"
_TAG_STATEMENT = "medivote/decryption/statement"
_TAG_PROOF = "medivote/decryption/proof"
_TAG_VERIFIED = "medivote/decryption/verified-claim"  # local memory only, never on the chain
_CHALLENGE_RHO = "decryption/batch-coefficient"


def _is_index(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_TRUSTEES


def _is_position(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_POSITION


def _is_scalar(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < N


def _usable(point: object) -> bool:
    return isinstance(point, Point) and not point.is_infinity


def _proof_ok(proof: object) -> bool:
    return isinstance(proof, SigmaProof) and _is_scalar(proof.c) and _is_scalar(proof.s)


def _points_ok(points: object) -> bool:
    """Between 1 and MAX_BATCH group elements, none of them the identity."""
    return (
        isinstance(points, (list, tuple))
        and 1 <= len(points) <= MAX_BATCH
        and all(_usable(point) for point in points)
    )


def batch_context(election_id: bytes, trustee: int, first_position: int) -> bytes:
    """What a batch is bound to: the election, the trustee and where it starts.

    A batch therefore cannot be replayed in another election, under another
    trustee's name or at another offset.  Raises :class:`CryptoError` unless
    ``election_id`` is 1..128 bytes, ``trustee`` is in 1..255 and
    ``first_position`` is in ``0..2**53 - 1``.
    """
    if not isinstance(election_id, bytes) or not 1 <= len(election_id) <= MAX_ELECTION_ID_BYTES:
        raise CryptoError("an election id is between 1 and 128 bytes")
    if not _is_index(trustee):
        raise CryptoError("trustee index must be an integer in 1..255")
    if not _is_position(first_position):
        raise CryptoError("first position must be an integer in 0..2**53-1")
    return tagged_hash(
        _TAG_CONTEXT, election_id, bytes([trustee]), first_position.to_bytes(8, "big")
    )


def _statement(
    context: bytes, verification_key: Point, bases: Sequence[Point], points: Sequence[Point]
) -> bytes:
    """Digest of the whole claim: every base, every point, the key, the count, the context."""
    return tagged_hash(
        _TAG_STATEMENT,
        context,
        verification_key.to_bytes(),
        len(bases).to_bytes(4, "big"),
        *(base.to_bytes() for base in bases),
        *(point.to_bytes() for point in points),
    )


def _coefficient(seed: bytes, k: int) -> int:
    """The ``k``-th coefficient of the linear combination; never zero.

    A zero coefficient would leave ``D_k`` unconstrained, so the (never
    observed) zero is skipped by hashing again with the next counter.
    """
    attempt = 0
    while True:
        rho = challenge(_CHALLENGE_RHO, seed, k.to_bytes(4, "big"), attempt.to_bytes(4, "big"))
        if rho:
            return rho
        attempt += 1


def _proof_context(context: bytes, seed: bytes) -> bytes:
    return tagged_hash(_TAG_PROOF, context, seed)


@dataclass(frozen=True)
class DecryptionBatch:
    """Trustee ``trustee``'s points for the bases at ``first_position ..``.

    ``points[k]`` is the trustee's share times the base at position
    ``first_position + k``; ``proof`` covers all of them at once.  A batch
    built by hand is not validated here: :func:`verify_batch` rejects anything
    unusable.
    """

    trustee: int
    first_position: int
    points: tuple[Point, ...]
    proof: SigmaProof

    def to_obj(self) -> dict[str, Any]:
        return {
            "first_position": self.first_position,
            "points": [point.to_hex() for point in self.points],
            "proof": self.proof.to_dict(),
            "trustee": self.trustee,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "DecryptionBatch":
        """Strict decoding; raises :class:`ValidationError`.  Verifies no proof."""
        if not isinstance(obj, dict) or set(obj) != {"first_position", "points", "proof", "trustee"}:
            raise ValidationError("malformed decryption batch")
        if not _is_index(obj["trustee"]):
            raise ValidationError("trustee index must be an integer in 1..255")
        raw = obj["points"]
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_BATCH:
            raise ValidationError("a decryption batch has between 1 and 512 points")
        first = obj["first_position"]
        if not _is_position(first) or first + len(raw) - 1 > MAX_POSITION:
            raise ValidationError("decryption batch positions must lie in 0..2**53-1")
        try:
            points = tuple(Point.from_hex(item) for item in raw)
            proof = SigmaProof.from_dict(obj["proof"])
        except (CryptoError, EncodingError) as exc:
            raise ValidationError("malformed decryption batch") from exc
        return cls(trustee=obj["trustee"], first_position=first, points=points, proof=proof)


def make_batch(
    election_id: bytes, trustee: int, share: int, first_position: int, bases: Sequence[Point]
) -> DecryptionBatch:
    """Multiply every base by ``share`` and prove all the products at once.

    ``share`` is the trustee's final share from the key generation ceremony
    and ``bases`` the chain's bases at positions ``first_position ..`` (at
    most :data:`MAX_BATCH`).  Raises :class:`CryptoError` for an empty or
    oversized batch, a base that is the identity, a share outside
    ``[1, N-1]`` or an invalid election id, trustee index or position.
    """
    context = batch_context(election_id, trustee, first_position)
    if not _is_scalar(share) or share == 0:
        raise CryptoError("share must be an integer in [1, N-1]")
    if not _points_ok(bases):
        raise CryptoError("a batch has between 1 and 512 bases, none of them the identity")
    if first_position + len(bases) - 1 > MAX_POSITION:
        raise CryptoError("batch positions must lie in 0..2**53-1")
    points = tuple(base * share for base in bases)
    seed = _statement(context, base_mul(share), bases, points)
    combined_base = multi_mul((_coefficient(seed, k), base) for k, base in enumerate(bases))
    if combined_base.is_infinity:
        # Needs a relation among the bases that also survives the hash.
        raise CryptoError("degenerate batch: the combined base is the identity")
    proof = dleq_prove(share, G, combined_base, _proof_context(context, seed))
    return DecryptionBatch(
        trustee=trustee, first_position=first_position, points=points, proof=proof
    )


def verify_batch(
    election_id: bytes, verification_key: Point, bases: Sequence[Point], batch: DecryptionBatch
) -> bool:
    """True iff every ``batch.points[k]`` is ``bases[k]`` times the share behind the key.

    ``verification_key`` **must** be the key of trustee ``batch.trustee`` and
    ``bases`` the chain's bases at positions ``batch.first_position ..``, one
    per point.  Returns ``False`` for anything else, including an empty or
    oversized batch and any identity point; never raises.
    """
    if not isinstance(batch, DecryptionBatch):
        return False
    try:
        context = batch_context(election_id, batch.trustee, batch.first_position)
    except CryptoError:
        return False
    if not _usable(verification_key) or not _proof_ok(batch.proof):
        return False
    if not isinstance(batch.points, tuple) or not _points_ok(batch.points):
        return False
    if not _points_ok(bases) or len(bases) != len(batch.points):
        return False
    if batch.first_position + len(bases) - 1 > MAX_POSITION:
        return False
    seed = _statement(context, verification_key, bases, batch.points)
    claim = _claim(seed, batch.proof)
    if _remembered(claim):
        return True
    if not _check_proof(context, seed, verification_key, bases, batch.points, batch.proof):
        return False
    _remember(claim)
    return True


def _check_proof(
    context: bytes,
    seed: bytes,
    verification_key: Point,
    bases: Sequence[Point],
    points: Sequence[Point],
    proof: SigmaProof,
) -> bool:
    """The expensive part of :func:`verify_batch`: two multi-scalar multiplications and the proof."""
    coefficients = [_coefficient(seed, k) for k in range(len(bases))]
    combined_base = multi_mul(zip(coefficients, bases))
    combined_point = multi_mul(zip(coefficients, points))
    # dleq_verify refuses the identity, so a degenerate combination fails.
    return dleq_verify(
        G,
        verification_key,
        combined_base,
        combined_point,
        proof,
        _proof_context(context, seed),
    )


# -- remembering what has been verified ----------------------------------------------------------
#
# A chain verifies a batch when it accepts it and again every time the batch helps to decide a
# position (``combine_batches`` combines nothing on trust).  Without a memory, a trustee who cuts
# its own batches small makes every node repeat the proof of another trustee's large batch once
# per small batch.  The proof is a pure function of the claim, so a claim that verified once is
# remembered by its digest: the statement digest covers the election, the trustee, the offset, the
# key, every base and every point, and the claim adds the proof.  Only successes are remembered,
# the memory is bounded, and forgetting costs time, never correctness.

VERIFIED_MEMORY = 16384  # claims remembered; each is one 32-byte digest

_verified: "collections.OrderedDict[bytes, None]" = collections.OrderedDict()
_verified_lock = threading.Lock()


def _claim(seed: bytes, proof: SigmaProof) -> bytes:
    return tagged_hash(_TAG_VERIFIED, seed, proof.c.to_bytes(32, "big"), proof.s.to_bytes(32, "big"))


def _remembered(claim: bytes) -> bool:
    with _verified_lock:
        if claim not in _verified:
            return False
        _verified.move_to_end(claim)  # a claim in use is the last to be forgotten
        return True


def _remember(claim: bytes) -> None:
    with _verified_lock:
        _verified[claim] = None
        _verified.move_to_end(claim)
        while len(_verified) > VERIFIED_MEMORY:
            _verified.popitem(last=False)


def forget_verified() -> None:
    """Empty the memory of verified batches (for tests and measurements; never needed for safety)."""
    with _verified_lock:
        _verified.clear()


def _after_fork_in_child() -> None:
    global _verified_lock
    _verified_lock = threading.Lock()  # the parent's may have been held by a thread that is not here


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


def combine(threshold: int, contributions: Mapping[int, Sequence[Point]]) -> list[Point]:
    """Combine trustees' points into ``secret * base`` for every base.

    ``contributions`` maps a trustee index to that trustee's points for one
    ordered list of bases; every trustee's list must have the same length.
    Exactly ``threshold`` trustees are used, those with the lowest indices,
    each weighted by its Lagrange coefficient.  Returns one point per base
    (an empty list for no bases).

    Raises :class:`CryptoError` for fewer than ``threshold`` trustees, lists
    of different lengths, an identity point or a combined point that is the
    identity.

    This function does **not** verify anything.  Every point must come from a
    batch accepted by :func:`verify_batch`, and ``threshold`` must be the
    ceremony's: a single wrong point, or a lower threshold, yields an
    unrelated group element and no error.
    """
    if not _is_index(threshold):
        raise CryptoError("threshold must be an integer in 1..255")
    if not isinstance(contributions, Mapping):
        raise CryptoError("contributions map trustee indices to their points")
    lengths: set[int] = set()
    for index, points in contributions.items():
        if not _is_index(index):
            raise CryptoError("a trustee index is an integer in 1..255")
        if not isinstance(points, (list, tuple)) or not all(_usable(point) for point in points):
            raise CryptoError("a contribution is a list of points, none of them the identity")
        lengths.add(len(points))
    if len(contributions) < threshold:
        raise CryptoError("not enough trustees to reach the threshold")
    if len(lengths) != 1:
        raise CryptoError("every trustee must contribute the same number of points")
    count = lengths.pop()
    chosen = sorted(contributions)[:threshold]
    weights = [shamir.lagrange_coefficient(index, chosen) for index in chosen]
    columns = [contributions[index] for index in chosen]
    combined: list[Point] = []
    for k in range(count):
        point = multi_mul((weight, column[k]) for weight, column in zip(weights, columns))
        if point.is_infinity:
            raise CryptoError("combined decryption shares are the identity")
        combined.append(point)
    return combined


def combine_batches(
    election_id: bytes,
    threshold: int,
    verification_keys: Sequence[Point],
    bases: Sequence[Point],
    batches: Iterable[DecryptionBatch],
    *,
    first_position: int = 0,
    positions: Sequence[int] | None = None,
) -> list[Point]:
    """Verify every batch against the tally's own bases, then combine.

    The safe way to finish a tally: unlike :func:`combine` this function knows
    *which* ciphertexts are being opened.  ``bases`` is the complete ordered
    list being tallied (``bases[p]`` is position ``p``),
    ``verification_keys[i - 1]`` is trustee ``i``'s key from
    ``dkg.ceremony_result`` (so ``n`` is their number) and ``threshold`` the
    ceremony's.  ``batches`` are the trustees' batches in any order; a trustee
    may cover the list with any number of batches, and may cover a position
    more than once.

    Returns ``secret * bases[p]`` for every position.  The result does not
    depend on the order of the batches nor on which trustees take part: every
    point used is proven to be its trustee's share times the base at its own
    position.

    Raises :class:`CryptoError` (an :class:`InvalidProof` when a proof fails),
    and returns nothing, if

    * the election id, the threshold or the keys are unusable, ``threshold``
      exceeds the number of keys, there is no base, or a base or a key is the
      identity;
    * ``threshold`` is lower than the ceremony's (the keys then do not lie on a
      polynomial of that degree; checked whenever ``threshold < n``).  A
      threshold above the ceremony's is harmless: it only asks for more
      trustees than necessary;
    * anything in ``batches`` is not a :class:`DecryptionBatch`, names a
      trustee outside ``1..n``, or covers a position outside the list;
    * any batch fails :func:`verify_batch` against the bases at its own
      positions (a batch made for other ciphertexts, another offset, another
      trustee or another election; a wrong, missing or surplus point);
    * fewer than ``threshold`` trustees cover every position.  A trustee that
      covers only part of the list is not used at all.

    One unusable batch refuses the whole call: give it only batches the chain
    accepted.  Cost: two multi-scalar multiplications per batch.

    **A window of a long list** (what a chain does, a transaction at a time).
    ``first_position`` says that ``bases[k]`` is position ``first_position + k``
    of the election's list (default 0: ``bases`` is the list from its start).
    Every batch must lie inside ``bases``; a batch that reaches outside is
    refused, because it could not be verified.

    ``positions`` asks for some positions only, and changes who is used.  It
    is a non-empty sequence of distinct positions inside the window; the
    result has one point for each, in that order.  Each position is combined
    from the first ``threshold`` batches, *in the order given*, that cover it
    (one per trustee): a trustee need not cover any other position.  Fewer
    than ``threshold`` trustees for one of them raises :class:`CryptoError`.
    Every batch given is still verified, used or not, and the points are the
    same whichever trustees are used.
    """
    try:
        batch_context(election_id, 1, 0)  # validates the election id
    except CryptoError:
        raise CryptoError("an election id is between 1 and 128 bytes") from None
    if not _is_index(threshold):
        raise CryptoError("threshold must be an integer in 1..255")
    if (
        not isinstance(verification_keys, (list, tuple))
        or not threshold <= len(verification_keys) <= MAX_TRUSTEES
        or not all(_usable(key) for key in verification_keys)
    ):
        raise CryptoError("need between `threshold` and 255 verification keys, none the identity")
    if not isinstance(bases, (list, tuple)) or not bases or not all(_usable(b) for b in bases):
        raise CryptoError("need at least one base, none of them the identity")
    if isinstance(batches, (str, bytes, bytearray, Mapping)):
        raise CryptoError("batches is a sequence of decryption batches")
    try:
        candidates = list(batches)
    except TypeError:
        raise CryptoError("batches is a sequence of decryption batches") from None
    if not _is_position(first_position) or first_position + len(bases) - 1 > MAX_POSITION:
        raise CryptoError("the window of bases must lie in 0..2**53-1")
    n, count = len(verification_keys), len(bases)
    wanted: list[int] | None = None
    if positions is not None:
        if not isinstance(positions, (list, tuple, range)) or not positions:
            raise CryptoError("positions is a non-empty sequence of positions")
        wanted = list(positions)
        if not all(
            _is_position(item) and first_position <= item < first_position + count for item in wanted
        ):
            raise CryptoError("a requested position is not among the bases given")
        if len(set(wanted)) != len(wanted):
            raise CryptoError("a position is requested twice")
    if threshold < n:
        # The keys are a polynomial of degree `ceremony threshold - 1` evaluated at
        # 1..n.  If they do not lie on one of degree `threshold - 1`, the threshold
        # given is too low and combining would give unrelated points without an error.
        lowest = list(range(1, threshold + 1))
        predicted = multi_mul(
            (shamir.lagrange_coefficient(index, lowest, threshold + 1), verification_keys[index - 1])
            for index in lowest
        )
        if predicted != verification_keys[threshold]:
            raise CryptoError("`threshold` is lower than the ceremony's, or these are not its keys")
    covered: dict[int, dict[int, Point]] = {}
    # For each requested position: the trustees of the first batches that cover it.
    picks: dict[int, list[int]] = {} if wanted is None else {position: [] for position in wanted}
    for batch in candidates:
        if not isinstance(batch, DecryptionBatch):
            raise CryptoError("batches is a sequence of decryption batches")
        if not _is_index(batch.trustee) or batch.trustee > n:
            raise CryptoError("a batch names a trustee outside 1..n")
        first = batch.first_position
        if not _is_position(first) or not isinstance(batch.points, tuple):
            raise CryptoError("malformed decryption batch")
        if first < first_position or first + len(batch.points) > first_position + count:
            raise CryptoError("a batch covers positions that are not being tallied")
        start = first - first_position
        own_bases = bases[start : start + len(batch.points)]
        if not verify_batch(election_id, verification_keys[batch.trustee - 1], own_bases, batch):
            raise InvalidProof("a decryption batch failed verification for the bases being tallied")
        points = covered.setdefault(batch.trustee, {})
        for offset, point in enumerate(batch.points):
            # Two verified points for one base and one key are equal; kept as a net.
            if points.setdefault(first + offset, point) != point:
                raise CryptoError("two batches of one trustee disagree about a position")
            pick = picks.get(first + offset)
            if pick is not None and len(pick) < threshold and batch.trustee not in pick:
                pick.append(batch.trustee)
    if wanted is None:
        complete = {
            trustee: [points[position] for position in range(first_position, first_position + count)]
            for trustee, points in covered.items()
            if len(points) == count
        }
        if len(complete) < threshold:
            raise CryptoError("fewer than `threshold` trustees cover every position")
        return combine(threshold, complete)
    # Position by position: the first `threshold` trustees, in the order their batches
    # were given, that cover it.  Positions decided by the same trustees share one
    # set of Lagrange coefficients.
    groups: dict[tuple[int, ...], list[int]] = {}
    for position in wanted:
        chosen = tuple(picks[position])
        if len(chosen) < threshold:
            raise CryptoError("fewer than `threshold` trustees cover a requested position")
        groups.setdefault(chosen, []).append(position)
    found: dict[int, Point] = {}
    for chosen, members in groups.items():
        combined = combine(
            threshold, {trustee: [covered[trustee][position] for position in members] for trustee in chosen}
        )
        found.update(zip(members, combined))
    return [found[position] for position in wanted]
