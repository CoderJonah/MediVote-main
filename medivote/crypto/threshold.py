"""Distributed key generation and threshold decryption for the trustees.

The election decryption key never exists in one place.  ``n`` trustees run a
joint-Feldman distributed key generation (the structure of the FROST key
generation); any ``threshold`` of them can later decrypt, and each proves that
its part of the decryption is correct.

Key generation, for trustee ``i`` (indices are ``1..n``):

1. Pick a random polynomial ``f_i`` of degree ``threshold - 1`` and publish a
   :class:`DkgCommitment`: the points ``C_k = a_k * G`` for its coefficients
   and a Schnorr proof of knowledge of ``a_0`` (:class:`DkgDealer`).
2. Send ``f_i(j)`` privately to every trustee ``j`` (``share_for``).
3. Everyone checks every commitment (:func:`verify_commitment`), and every
   trustee checks each share it received (:func:`verify_share`).
4. Trustee ``j``'s secret share is the sum of what it received
   (:func:`final_share`); the election key is the sum of the ``C_0``
   (:func:`joint_public_key`) and anyone can compute the public counterpart of
   every trustee's share (:func:`verification_key`).

Decryption of a value ``secret * base``: each trustee publishes
``share * base`` with a proof that it used the share behind its verification
key (:func:`partial_decrypt`, :func:`verify_partial`); any ``threshold`` of
them are combined with Lagrange coefficients (:func:`combine_partials`).

What callers must do
--------------------
* Call :func:`verify_commitment` on **every** commitment before using
  :func:`joint_public_key` or :func:`verification_key`.  Those two functions
  have no access to the ceremony context and therefore cannot check the proofs
  of knowledge themselves.  Skipping the check allows the rogue-key attack: the
  last dealer publishes ``C_0 = X - sum(other C_0)`` and the "joint" key is a
  key ``X`` that the attacker alone controls.
* Check that the number of commitments equals the ceremony's ``n``.  The same
  two functions take ``n`` to be the number of commitments they are given, so
  a list that stops after dealer ``m`` looks like a complete ``m``-dealer
  ceremony to them.
* Check that ``commitment.index`` is the index of the trustee who actually
  submitted it (the transaction's signer).  The proof of knowledge binds a
  commitment to an index, not to a person: anyone can make a valid commitment
  labelled with any index of the ceremony.
* Treat a :class:`CryptoError` from :func:`joint_public_key`,
  :func:`verification_key` or :func:`final_share` as "this attempt of the
  ceremony failed", not as a crash: a dishonest dealer can provoke it (below).
* Call :func:`verify_partial` on every partial decryption, with the
  verification key of trustee ``partial.index``, before
  :func:`combine_partials`, which does not verify anything.
* Shares travel over a private, authenticated channel that this module does
  not provide.  A share that fails :func:`verify_share` must abort the
  ceremony.
* A trustee multiplies whatever ``base`` it is handed by its share.  Deciding
  *which* bases may be decrypted, and when, is the caller's job.

What one dishonest dealer can and cannot do
-------------------------------------------
Assuming every check above is made, a dealer (or any coalition of fewer than
``threshold`` trustees) **cannot**:

* choose the joint key or cancel the others' contributions (rogue key): its
  ``C_0`` needs a proof of knowledge bound to this ceremony, its index and its
  whole commitment, and proofs cannot be copied or adapted;
* learn the joint secret or another trustee's final share;
* give two trustees shares of different polynomials, or change the number of
  trustees needed: every share is checked against the one published
  commitment, which must have exactly ``threshold`` coefficients.

It **can**:

* *Bias the key.*  A dealer who publishes after seeing the other commitments
  can try many polynomials and keep the one whose joint key it likes best:
  about ``2**k`` attempts fix ``k`` bits of the encoded key.  This does not
  help it decrypt, but the key is not uniformly distributed.  If that matters,
  the protocol must make every dealer commit to a hash of its commitment
  before any commitment is revealed; this module has no such round.
* *Make the attempt fail.*  By sending a share that fails :func:`verify_share`
  or sending nothing (the complaint procedure names the culprit), or by
  publishing higher coefficients that cancel the other dealers' (for example
  ``C_1 = -sum(other C_1)``).  Such a commitment passes
  :func:`verify_commitment`, because only the constant term has a proof, and
  makes :func:`joint_public_key` and :func:`verification_key` raise.  The
  error does not say whose commitment caused it; that dealer is the one who
  published last and, not knowing the discrete log of what it published, the
  one who cannot deliver shares that verify.  A trustee that has already
  received the others' shares can likewise make *its own* final share zero.

Nothing a dealer does can make a ceremony that *completes* produce a key that
fewer than ``threshold`` trustees can use.

Known limits
------------
* The arithmetic is not constant time (see :mod:`medivote.crypto.group`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from ..codec import tagged_hash
from ..errors import CryptoError
from . import shamir
from .group import G, INFINITY, N, Point, base_mul, multi_mul, random_scalar
from .sigma import SigmaProof, dleq_prove, dleq_verify, schnorr_prove, schnorr_verify

MAX_TRUSTEES = shamir.MAX_SHARES

_TAG_POK = "medivote/threshold/dkg-pok"
_TAG_PARTIAL = "medivote/threshold/partial"


def _is_index(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_TRUSTEES


def _is_scalar(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < N


def _usable(point: object) -> bool:
    return isinstance(point, Point) and not point.is_infinity


def _proof_ok(proof: object) -> bool:
    return isinstance(proof, SigmaProof) and _is_scalar(proof.c) and _is_scalar(proof.s)


# ---------------------------------------------------------------------------
# Distributed key generation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DkgParams:
    """Parameters of one key generation ceremony.

    ``context`` must be unique to the ceremony (election id, attempt number):
    it is what stops a commitment from one ceremony being replayed in another.
    """

    threshold: int
    n: int
    context: bytes

    def __post_init__(self) -> None:
        if not _params_ok(self):
            raise CryptoError("need 1 <= threshold <= n <= 255 and a bytes context")


def _params_ok(params: object) -> bool:
    return (
        isinstance(params, DkgParams)
        and _is_index(params.threshold)
        and _is_index(params.n)
        and params.threshold <= params.n
        and isinstance(params.context, bytes)
    )


def _pok_context(params: DkgParams, index: int, coefficients: Sequence[Point]) -> bytes:
    """Bind a proof of knowledge to the ceremony, the dealer and its whole commitment."""
    return tagged_hash(
        _TAG_POK,
        params.context,
        bytes([params.threshold, params.n, index]),
        *(point.to_bytes() for point in coefficients),
    )


@dataclass(frozen=True)
class DkgCommitment:
    """What a dealer publishes: Feldman commitments and a proof of knowledge.

    ``coefficients[k] = a_k * G`` for the dealer's polynomial
    ``f(x) = sum(a_k * x**k)``; ``proof`` is a Schnorr proof of knowledge of
    ``a_0`` bound to the ceremony context, the parameters, the dealer's index
    and every coefficient.
    """

    index: int
    coefficients: tuple[Point, ...]
    proof: SigmaProof

    def to_obj(self) -> dict[str, Any]:
        return {
            "coefficients": [point.to_hex() for point in self.coefficients],
            "index": self.index,
            "proof": self.proof.to_dict(),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "DkgCommitment":
        if not isinstance(obj, dict) or set(obj) != {"coefficients", "index", "proof"}:
            raise CryptoError("malformed DKG commitment")
        if not _is_index(obj["index"]):
            raise CryptoError("dealer index must be an integer in 1..255")
        raw = obj["coefficients"]
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_TRUSTEES:
            raise CryptoError("a DKG commitment has between 1 and 255 coefficients")
        return cls(
            index=obj["index"],
            coefficients=tuple(Point.from_hex(item) for item in raw),
            proof=SigmaProof.from_dict(obj["proof"]),
        )


def _well_formed(commitment: object) -> bool:
    """Structural check only: types, index range, 1..255 usable points, proof in range."""
    return (
        isinstance(commitment, DkgCommitment)
        and _is_index(commitment.index)
        and isinstance(commitment.coefficients, tuple)
        and 1 <= len(commitment.coefficients) <= MAX_TRUSTEES
        and all(_usable(point) for point in commitment.coefficients)
        and _proof_ok(commitment.proof)
    )


def _eval_points(points: Sequence[Point], x: int) -> Point:
    """``sum(x**k * points[k])``: a committed polynomial evaluated in the exponent."""
    pairs: list[tuple[int, Point]] = []
    power = 1
    for point in points:
        pairs.append((power, point))
        power = power * x % N
    return multi_mul(pairs)


class DkgDealer:
    """One trustee's secret polynomial for one ceremony.

    Holds secret material: keep it in memory only for the duration of the
    ceremony.  ``coefficients`` (constant term first) may be supplied to make
    the dealer deterministic; otherwise they are drawn from the system CSPRNG.
    Every coefficient must be a non-zero scalar so that its commitment is an
    encodable group element.
    """

    __slots__ = ("_params", "_index", "_coefficients", "_commitment")

    def __init__(
        self, params: DkgParams, index: int, coefficients: Sequence[int] | None = None
    ) -> None:
        if not _params_ok(params):
            raise CryptoError("invalid DKG parameters")
        if not _is_index(index) or index > params.n:
            raise CryptoError("dealer index must be in 1..n")
        if coefficients is None:
            secret = tuple(random_scalar() for _ in range(params.threshold))
        else:
            if not isinstance(coefficients, (list, tuple)) or len(coefficients) != params.threshold:
                raise CryptoError("a dealer needs exactly `threshold` coefficients")
            if not all(_is_scalar(a) and a != 0 for a in coefficients):
                raise CryptoError("dealer coefficients must be integers in [1, N)")
            secret = tuple(coefficients)
        points = tuple(base_mul(a) for a in secret)
        proof = schnorr_prove(secret[0], _pok_context(params, index, points))
        self._params = params
        self._index = index
        self._coefficients = secret
        self._commitment = DkgCommitment(index=index, coefficients=points, proof=proof)

    @property
    def commitment(self) -> DkgCommitment:
        """The public commitment (the same object every time)."""
        return self._commitment

    def share_for(self, recipient: int) -> int:
        """``f_index(recipient)``: the secret share for trustee ``recipient`` (1..n)."""
        if not _is_index(recipient) or recipient > self._params.n:
            raise CryptoError("recipient index must be in 1..n")
        return shamir.eval_polynomial(self._coefficients, recipient)

    def __repr__(self) -> str:  # never print the polynomial
        return f"DkgDealer(index={self._index})"


def verify_commitment(params: DkgParams, commitment: DkgCommitment) -> bool:
    """True iff ``commitment`` is acceptable for the ceremony ``params``.

    Checks the dealer index is in ``1..n``, that there are exactly
    ``threshold`` coefficients (a longer vector would silently raise the
    number of trustees needed, a shorter one lower it), and the proof of
    knowledge of the constant term.
    """
    if not _params_ok(params) or not _well_formed(commitment):
        return False
    if commitment.index > params.n or len(commitment.coefficients) != params.threshold:
        return False
    context = _pok_context(params, commitment.index, commitment.coefficients)
    return schnorr_verify(commitment.coefficients[0], commitment.proof, context)


def verify_share(commitment: DkgCommitment, recipient: int, share: int) -> bool:
    """Feldman check: ``share * G == sum(recipient**k * C_k)``.

    Says only that ``share`` is the dealer's committed polynomial evaluated at
    ``recipient``.  It does not check the proof of knowledge or the number of
    coefficients (:func:`verify_commitment` does), nor that ``recipient`` is
    at most ``n``.
    """
    if not _well_formed(commitment) or not _is_index(recipient) or not _is_scalar(share):
        return False
    return base_mul(share) == _eval_points(commitment.coefficients, recipient)


def _aggregate(commitments: Sequence[DkgCommitment]) -> tuple[Point, ...]:
    """Coefficient-wise sum of all commitments: the committed joint polynomial.

    Requires exactly one well-formed commitment per dealer index ``1..n``
    (``n`` is the number of commitments), all with the same number of
    coefficients ``threshold <= n``.
    """
    if not isinstance(commitments, (list, tuple)) or not 1 <= len(commitments) <= MAX_TRUSTEES:
        raise CryptoError("need between 1 and 255 DKG commitments")
    n = len(commitments)
    seen: set[int] = set()
    for commitment in commitments:
        if not _well_formed(commitment):
            raise CryptoError("malformed DKG commitment")
        if commitment.index > n or commitment.index in seen:
            raise CryptoError("need exactly one commitment per dealer index 1..n")
        seen.add(commitment.index)
    threshold = len(commitments[0].coefficients)
    if threshold > n or any(len(c.coefficients) != threshold for c in commitments):
        raise CryptoError("every commitment needs exactly `threshold` coefficients")
    totals: list[Point] = []
    for k in range(threshold):
        total = INFINITY
        for commitment in commitments:
            total = total + commitment.coefficients[k]
        if total.is_infinity:
            # A zero joint key, or a joint polynomial of lower degree than declared.
            raise CryptoError("degenerate ceremony: a joint coefficient is the identity")
        totals.append(total)
    return tuple(totals)


def joint_public_key(commitments: Sequence[DkgCommitment]) -> Point:
    """The election public key: the sum of every dealer's ``C_0``.

    Requires exactly one commitment per dealer index ``1..n``, each with the
    same number ``threshold <= n`` of coefficients; raises :class:`CryptoError`
    otherwise, and also if a coefficient of the joint polynomial is the
    identity.  ``n`` is the number of commitments given: the caller must check
    that it is the ceremony's ``n``.  Does **not** check the proofs of
    knowledge: the caller must have accepted every commitment with
    :func:`verify_commitment` first.
    """
    return _aggregate(commitments)[0]


def verification_key(commitments: Sequence[DkgCommitment], index: int) -> Point:
    """Public key ``final_share * G`` of trustee ``index``'s final share.

    Same requirements on ``commitments`` as :func:`joint_public_key`, and the
    same warnings: ``n`` is the number of commitments, and the proofs of
    knowledge are not checked here.
    """
    totals = _aggregate(commitments)
    if not _is_index(index) or index > len(commitments):
        raise CryptoError("trustee index must be in 1..n")
    key = _eval_points(totals, index)
    if key.is_infinity:
        raise CryptoError("degenerate ceremony: a verification key is the identity")
    return key


def final_share(shares: Sequence[int]) -> int:
    """A trustee's secret share of the joint key: the sum of the shares it received.

    ``shares`` holds one share from every dealer (the trustee's own included),
    each already accepted by :func:`verify_share`.
    """
    if not isinstance(shares, (list, tuple)) or not 1 <= len(shares) <= MAX_TRUSTEES:
        raise CryptoError("need between 1 and 255 shares")
    if not all(_is_scalar(share) for share in shares):
        raise CryptoError("shares must be integers in [0, N)")
    total = sum(shares) % N
    if total == 0:
        raise CryptoError("degenerate ceremony: the final share is zero")
    return total


def run_local_dkg(
    params: DkgParams,
) -> tuple[Point, list[int], list[Point], list[DkgCommitment]]:
    """Run a whole ceremony in this process.  For tests and simulation only.

    Returns ``(joint key, final shares, verification keys, commitments)``;
    position ``i`` of each list belongs to trustee ``i + 1``.  Every secret
    share passes through this one process, which is exactly what a real
    ceremony exists to avoid: never use it to make a real election key.
    """
    if not _params_ok(params):
        raise CryptoError("invalid DKG parameters")
    indices = range(1, params.n + 1)
    dealers = [DkgDealer(params, index) for index in indices]
    commitments = [dealer.commitment for dealer in dealers]
    if not all(verify_commitment(params, commitment) for commitment in commitments):
        raise CryptoError("a DKG commitment failed verification")
    final_shares: list[int] = []
    for recipient in indices:
        received: list[int] = []
        for dealer in dealers:
            share = dealer.share_for(recipient)
            if not verify_share(dealer.commitment, recipient, share):
                raise CryptoError("a DKG share failed verification")
            received.append(share)
        final_shares.append(final_share(received))
    totals = _aggregate(commitments)
    keys = [_eval_points(totals, index) for index in indices]
    if any(base_mul(share) != key for share, key in zip(final_shares, keys)):
        raise CryptoError("a final share does not match its verification key")
    return totals[0], final_shares, keys, commitments


# ---------------------------------------------------------------------------
# Threshold decryption
# ---------------------------------------------------------------------------


def _partial_context(context: bytes, index: int) -> bytes:
    return tagged_hash(_TAG_PARTIAL, bytes(context), bytes([index]))


@dataclass(frozen=True)
class PartialDecryption:
    """Trustee ``index``'s part of a decryption: ``point = share * base``.

    ``proof`` is a Chaum-Pedersen proof that ``point`` and the trustee's
    verification key have the same discrete log to the bases ``base`` and
    ``G``, bound to the caller's context and to ``index``.
    """

    index: int
    point: Point
    proof: SigmaProof

    def to_obj(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "point": self.point.to_hex(),
            "proof": self.proof.to_dict(),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "PartialDecryption":
        if not isinstance(obj, dict) or set(obj) != {"index", "point", "proof"}:
            raise CryptoError("malformed partial decryption")
        if not _is_index(obj["index"]):
            raise CryptoError("trustee index must be an integer in 1..255")
        return cls(
            index=obj["index"],
            point=Point.from_hex(obj["point"]),
            proof=SigmaProof.from_dict(obj["proof"]),
        )


def partial_decrypt(index: int, share: int, base: Point, context: bytes) -> PartialDecryption:
    """Trustee ``index`` multiplies ``base`` by its final share and proves it.

    ``base`` is whatever must be multiplied by the joint secret: the ``a``
    component of an ElGamal ciphertext, or the ephemeral point of a sealed
    box.  ``context`` binds the proof to where it is used (election id,
    ciphertext id).
    """
    if not _is_index(index):
        raise CryptoError("trustee index must be an integer in 1..255")
    if not _is_scalar(share) or share == 0:
        raise CryptoError("share must be an integer in [1, N)")
    if not _usable(base):
        raise CryptoError("base must be a group element other than the identity")
    if not isinstance(context, (bytes, bytearray)):
        raise CryptoError("context must be bytes")
    proof = dleq_prove(share, G, base, _partial_context(context, index))
    return PartialDecryption(index=index, point=base * share, proof=proof)


def verify_partial(
    verification_key: Point, base: Point, partial: PartialDecryption, context: bytes
) -> bool:
    """True iff ``partial.point`` is ``base`` times the share behind ``verification_key``.

    ``verification_key`` **must** be the key of trustee ``partial.index``
    (``verification_key(commitments, partial.index)``), looked up from the
    index inside the partial and not from who delivered it: a trustee can make
    a valid proof under its own key for any index label, and a mislabelled
    partial would be combined with the wrong Lagrange coefficient.
    """
    if not isinstance(partial, PartialDecryption) or not _is_index(partial.index):
        return False
    if not _usable(verification_key) or not _usable(base) or not _usable(partial.point):
        return False
    if not _proof_ok(partial.proof) or not isinstance(context, (bytes, bytearray)):
        return False
    return dleq_verify(
        G,
        verification_key,
        base,
        partial.point,
        partial.proof,
        _partial_context(context, partial.index),
    )


def combine_partials(partials: Sequence[PartialDecryption], threshold: int) -> Point:
    """Combine partial decryptions into ``secret * base``.

    Needs at least ``threshold`` partials with distinct indices and uses
    exactly the first ``threshold`` of them after sorting by index; raises
    :class:`CryptoError` otherwise.

    This function does **not** verify the proofs.  The caller must have
    accepted every partial with :func:`verify_partial` first; a single wrong
    point, or a ``threshold`` lower than the ceremony's, yields an unrelated
    group element and no error.
    """
    if not _is_index(threshold):
        raise CryptoError("threshold must be an integer in 1..255")
    if not isinstance(partials, (list, tuple)) or len(partials) > MAX_TRUSTEES:
        raise CryptoError("need a list of at most 255 partial decryptions")
    seen: set[int] = set()
    for partial in partials:
        if not isinstance(partial, PartialDecryption) or not _is_index(partial.index):
            raise CryptoError("malformed partial decryption")
        if not _usable(partial.point):
            raise CryptoError("a partial decryption must not be the identity")
        if partial.index in seen:
            raise CryptoError("duplicate trustee index among partial decryptions")
        seen.add(partial.index)
    if len(partials) < threshold:
        raise CryptoError("not enough partial decryptions to reach the threshold")
    chosen = sorted(partials, key=lambda partial: partial.index)[:threshold]
    indices = [partial.index for partial in chosen]
    combined = multi_mul(
        (shamir.lagrange_coefficient(partial.index, indices), partial.point) for partial in chosen
    )
    if combined.is_infinity:
        raise CryptoError("combined partial decryptions are the identity")
    return combined
