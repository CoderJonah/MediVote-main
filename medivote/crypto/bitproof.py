"""Set-membership proofs: "this ciphertext encrypts one of these values".

The pairwise ballot mode encrypts one bit per pair of candidates and must
show, without opening anything, that every ciphertext holds 0 or 1 and that
certain sums of ciphertexts hold 0 or 1 as well.  Both are the same
statement about an exponential ElGamal ciphertext ``(a, b)`` under the key
``K``: for some ``v`` in a public list of allowed values there is an ``r``
with::

    a = r * G        b - v * G = r * K

that is, a Chaum-Pedersen equality of discrete logarithms ``DLEQ(G, a; K,
b - v*G)`` holds for at least one allowed ``v``.  The proof is the standard
disjunction of sigma protocols (Cramer, Damgard, Schoenmakers): the prover
answers the true branch honestly and simulates the others, and is free to
split the Fiat-Shamir challenge ``c`` among the branches as long as the
branch challenges add up to ``c`` modulo N.  Being able to simulate every
branch but one is exactly what hides which branch is the true one.

Wire form and checks
--------------------
* A proof is one ``(challenge, response)`` pair per allowed value, in the
  order of the allowed list.  Commitments are not sent: the verifier
  recomputes ``s_i*G - c_i*a`` and ``s_i*K - c_i*(b - v_i*G)`` for every
  branch and accepts when the branch challenges sum to the hash.
* The hash covers ``G``, ``K``, ``a``, ``b``, the allowed list (reduced
  modulo N, in order), every recomputed commitment and the caller's context.
  The proof is therefore bound to the order of the allowed list as well.
* The number of pairs must equal the number of allowed values.  Without that
  check a spare challenge, tied to no commitment, could absorb any
  difference and every proof would verify.
* Keys and ciphertext components at infinity are refused, as is a proof
  whose recomputed commitment is the point at infinity (an honest proof has
  one only with negligible probability).
* All prover randomness, including the simulated challenges and responses,
  is hedged through :func:`sigma.derive_nonce`, so a weak random number
  generator alone does not give away which branch was simulated.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from ..errors import CryptoError
from .elgamal import Ciphertext
from .group import G, N, Point, multi_mul, scalar_from_hex, scalar_to_bytes, scalar_to_hex
from .sigma import challenge, derive_nonce

#: Largest number of allowed values in one statement.
MAX_SET_SIZE = 16

_TAG = "bitproof/set-membership"
_TAG_NONCE = _TAG + "/nonce"
_TAG_SIM_CHALLENGE = _TAG + "/sim-challenge"
_TAG_SIM_RESPONSE = _TAG + "/sim-response"

_BIT = (0, 1)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class SetMembershipProof:
    """One ``(challenge, response)`` pair per allowed value, in list order."""

    challenges: tuple[int, ...]
    responses: tuple[int, ...]

    def to_obj(self) -> dict[str, list[str]]:
        """``{"c": [hex64, ...], "s": [hex64, ...]}``."""
        return {
            "c": [scalar_to_hex(c) for c in self.challenges],
            "s": [scalar_to_hex(s) for s in self.responses],
        }

    @classmethod
    def from_obj(cls, obj: Any, expected_size: int | None = None) -> "SetMembershipProof":
        """Strict decoding; ``expected_size`` pins the number of branches."""
        if expected_size is not None and (
            not _is_int(expected_size) or not 1 <= expected_size <= MAX_SET_SIZE
        ):
            raise CryptoError("invalid expected proof size")
        if not isinstance(obj, dict) or set(obj) != {"c", "s"}:
            raise CryptoError("malformed set-membership proof")
        cs, ss = obj["c"], obj["s"]
        if not isinstance(cs, list) or not isinstance(ss, list):
            raise CryptoError("malformed set-membership proof")
        if not 1 <= len(cs) <= MAX_SET_SIZE or len(ss) != len(cs):
            raise CryptoError("set-membership proof has the wrong number of branches")
        if expected_size is not None and len(cs) != expected_size:
            raise CryptoError("set-membership proof has the wrong number of branches")
        return cls(
            challenges=tuple(scalar_from_hex(c, allow_zero=True) for c in cs),
            responses=tuple(scalar_from_hex(s, allow_zero=True) for s in ss),
        )


# -- shared by prover and verifier -------------------------------------------


def _allowed_values(allowed: object) -> tuple[int, ...] | None:
    """The allowed list reduced modulo N, or ``None`` if it is not acceptable.

    Acceptable is a ``list`` or ``tuple`` of 1 to :data:`MAX_SET_SIZE` integers
    that are distinct modulo N.  Other sequences are refused on purpose:
    ``bytes`` would silently read as small integers, and the length of a
    ``range`` can be too large to even ask for.
    """
    if not isinstance(allowed, (list, tuple)):
        return None
    if not 1 <= len(allowed) <= MAX_SET_SIZE:
        return None
    if not all(_is_int(v) for v in allowed):
        return None
    values = tuple(v % N for v in allowed)
    if len(set(values)) != len(values):
        return None
    return values


def _usable(key: object, ct: object, context: object) -> bool:
    return (
        isinstance(key, Point)
        and not key.is_infinity
        and isinstance(ct, Ciphertext)
        and not ct.a.is_infinity
        and not ct.b.is_infinity
        and isinstance(context, (bytes, bytearray))
    )


def _statement(key: Point, ct: Ciphertext, values: tuple[int, ...]) -> tuple[bytes, ...]:
    """Everything public the proof is about; the first parts of every hash."""
    return (
        G.to_bytes(),
        key.to_bytes(),
        ct.a.to_bytes(),
        ct.b.to_bytes(),
        b"".join(scalar_to_bytes(v) for v in values),
    )


def _branch_commitments(
    key: Point, ct: Ciphertext, value: int, c: int, s: int
) -> tuple[Point, Point]:
    """``(s*G - c*a, s*K - c*(b - value*G))``: what a branch must have committed to."""
    shifted = ct.b - G * value
    return multi_mul([(s, G), (N - c, ct.a)]), multi_mul([(s, key), (N - c, shifted)])


def _well_formed(proof: object, size: int) -> bool:
    if not isinstance(proof, SetMembershipProof):
        return False
    for scalars in (proof.challenges, proof.responses):
        if not isinstance(scalars, tuple) or len(scalars) != size:
            return False
        if not all(_is_int(x) and 0 <= x < N for x in scalars):
            return False
    return True


def _check(
    key: Point, ct: Ciphertext, values: tuple[int, ...], proof: SetMembershipProof, context: bytes
) -> bool:
    """The group arithmetic of verification, for inputs already known to be well formed."""
    commitments: list[bytes] = []
    for value, c, s in zip(values, proof.challenges, proof.responses):
        t1, t2 = _branch_commitments(key, ct, value, c, s)
        if t1.is_infinity or t2.is_infinity:
            return False
        commitments.append(t1.to_bytes())
        commitments.append(t2.to_bytes())
    expected = challenge(_TAG, *_statement(key, ct, values), b"".join(commitments), context)
    return sum(proof.challenges) % N == expected


# -- public API ----------------------------------------------------------------


def prove_in_set(
    key: Point,
    ct: Ciphertext,
    value: int,
    randomness: int,
    allowed: Sequence[int],
    context: bytes,
) -> SetMembershipProof:
    """Prove that ``ct`` encrypts a member of ``allowed`` under ``key``.

    ``value`` and ``randomness`` are the witness: ``ct`` must be exactly the
    encryption of ``value`` with ``randomness`` (both taken modulo N), and
    ``value`` must be in ``allowed``; otherwise :class:`CryptoError` is raised.
    For a sum or difference of ciphertexts pass the same sum or difference of
    their values and of their randomness.

    ``allowed`` is a list or tuple of 1 to 16 integers, distinct modulo N.
    The proof is bound to their order and to ``context``, which should name
    everything the proof must not be replayed across (election, ballot, which
    ciphertext of the ballot).
    """
    if not _usable(key, ct, context):
        raise CryptoError("invalid key, ciphertext or context")
    values = _allowed_values(allowed)
    if values is None:
        raise CryptoError("allowed must be a list or tuple of 1 to 16 distinct integers")
    if not _is_int(value) or not _is_int(randomness):
        raise CryptoError("value and randomness must be integers")
    m, r = value % N, randomness % N
    if m not in values:
        raise CryptoError("value is not in the allowed set")
    if ct.a != G * r or ct.b != multi_mul([(m, G), (r, key)]):
        raise CryptoError("ciphertext does not encrypt value with this randomness")

    real = values.index(m)
    statement = _statement(key, ct, values)
    ctx = bytes(context)
    challenges = [0] * len(values)
    responses = [0] * len(values)
    commitments: list[bytes] = []
    nonce = 0
    for i, v in enumerate(values):
        if i == real:
            nonce = derive_nonce(r, _TAG_NONCE, *statement, ctx)
            t1, t2 = G * nonce, key * nonce
        else:
            index = i.to_bytes(4, "big")
            challenges[i] = derive_nonce(r, _TAG_SIM_CHALLENGE, *statement, index, ctx)
            responses[i] = derive_nonce(r, _TAG_SIM_RESPONSE, *statement, index, ctx)
            t1, t2 = _branch_commitments(key, ct, v, challenges[i], responses[i])
        # to_bytes raises CryptoError for infinity; a simulated commitment is
        # infinity only with negligible probability and the caller can retry.
        commitments.append(t1.to_bytes())
        commitments.append(t2.to_bytes())
    c = challenge(_TAG, *statement, b"".join(commitments), ctx)
    challenges[real] = (c - sum(challenges)) % N  # the real slot is still zero here
    responses[real] = (nonce + challenges[real] * r) % N
    return SetMembershipProof(challenges=tuple(challenges), responses=tuple(responses))


def verify_in_set(
    key: Point,
    ct: Ciphertext,
    allowed: Sequence[int],
    proof: SetMembershipProof,
    context: bytes,
) -> bool:
    """True iff ``proof`` shows that ``ct`` encrypts a member of ``allowed``.

    Returns ``False``, never raises, for anything invalid: a key or ciphertext
    component at infinity, an unacceptable allowed list, a proof of the wrong
    shape or with scalars out of range, or a proof that does not check out.
    """
    if not _usable(key, ct, context):
        return False
    values = _allowed_values(allowed)
    if values is None or not _well_formed(proof, len(values)):
        return False
    return _check(key, ct, values, proof, bytes(context))


def prove_bit(
    key: Point, ct: Ciphertext, bit: int, randomness: int, context: bytes
) -> SetMembershipProof:
    """Prove that ``ct`` encrypts 0 or 1."""
    return prove_in_set(key, ct, bit, randomness, _BIT, context)


def verify_bit(key: Point, ct: Ciphertext, proof: SetMembershipProof, context: bytes) -> bool:
    """True iff ``proof`` shows that ``ct`` encrypts 0 or 1."""
    return verify_in_set(key, ct, _BIT, proof, context)


def verify_in_set_batch(
    items: Sequence[tuple[Point, Ciphertext, Sequence[int], SetMembershipProof, bytes]],
) -> bool:
    """True iff every ``(key, ct, allowed, proof, context)`` item verifies.

    An empty batch is accepted: callers must check separately that they hold
    the proofs they expect.  Every item is checked for shape before any group
    arithmetic is done, so a malformed item is rejected at once.  Because a
    proof carries challenges, not commitments, each proof's commitments have
    to be recomputed on their own and there is no cross-proof shortcut: the
    arithmetic costs the same as calling :func:`verify_in_set` on every item.
    """
    if not isinstance(items, (list, tuple)):
        return False
    prepared: list[tuple[Point, Ciphertext, tuple[int, ...], SetMembershipProof, bytes]] = []
    for item in items:
        if not isinstance(item, (list, tuple)) or len(item) != 5:
            return False
        key, ct, allowed, proof, context = item
        if not _usable(key, ct, context):
            return False
        values = _allowed_values(allowed)
        if values is None or not _well_formed(proof, len(values)):
            return False
        prepared.append((key, ct, values, proof, bytes(context)))
    return all(_check(*args) for args in prepared)
