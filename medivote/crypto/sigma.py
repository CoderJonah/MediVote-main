"""Basic sigma protocols made non-interactive with Fiat-Shamir.

* :func:`schnorr_prove` / :func:`schnorr_verify`: knowledge of ``x`` with
  ``Y = x * B``.
* :func:`dleq_prove` / :func:`dleq_verify` (Chaum-Pedersen): the same ``x``
  satisfies ``Y1 = x * B1`` and ``Y2 = x * B2``.

Conventions every other proof in MediVote follows
-------------------------------------------------
* The challenge hashes the **full statement** (all bases and public values),
  the prover's commitments and a caller-supplied ``context`` that binds the
  proof to where it is used (election id, nullifier, ...).  Leaving the
  statement out of the hash is the classic "weak Fiat-Shamir" break.
* Proofs are stored as ``(challenge, response)``; the verifier recomputes the
  commitments and compares challenges.
* Nonces are *hedged*: derived from the secret, the statement and fresh
  randomness, so a weak RNG alone cannot leak the key.
* ``*_verify`` returns ``False`` for a bad proof and never raises: a proof,
  point or context of the wrong type is simply not a valid proof.

Nonces
------
:func:`derive_nonce` hashes the witness, 32 fresh random bytes and whatever
the caller passes as ``parts``.  What that gives, and what it does not:

* The one fatal mistake with these proofs is a nonce used with two different
  challenges: the witness is then ``(s1 - s2) / (c1 - c2)``.  That cannot
  happen, even if the operating system returns the same "random" bytes every
  time, provided that **everything the challenge hashes, other than the
  commitments computed from the nonce, is also passed to** ``derive_nonce``.
  Equal nonces then mean equal statement and context, hence equal
  commitments, equal challenge, and the very same proof again.  Both provers
  below follow the rule; so must every new proof type.  A proof that needs
  several nonces must also give each one something distinct (a position, a
  role) in ``parts``.
* With a repeating or predictable RNG the nonce stays unpredictable to anyone
  who does not know the witness, because the witness is hashed in.
* It cannot help when the only secret *is* randomness.  A caller that passes a
  fresh random value as ``secret`` (an ephemeral encryption scalar, say) gets
  distinct outputs for distinct ``parts`` from a repeating RNG, but nothing at
  all from an RNG the attacker can predict.

Degenerate cases
----------------
* The identity as a base or public value: provers raise, verifiers say no.
* ``Y == base`` (witness 1) is an ordinary statement.  So is a DLEQ statement
  with ``B1 == B2``; it has a valid proof exactly when ``Y1 == Y2``.
* ``c == 0`` and ``s == 0`` are legal encodings and get no special treatment:
  an honest proof contains one with probability about 2**-256, and a forger
  gains nothing from them because the challenge is still a hash of the
  commitment those values imply.  A proof whose recomputed commitment is the
  identity (``s == c * x``) is rejected.
* Scalars are canonical: integers in ``[0, N)``; ``c + N`` is rejected, not
  reduced, so a proof has one encoding.  Changing either scalar of a valid
  proof changes the recomputed commitment and with it the expected challenge,
  so a third party cannot turn one valid proof into another.  The prover can
  of course make as many different proofs of one statement as it likes.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from ..errors import CryptoError
from .group import (
    G,
    N,
    Point,
    hash_to_scalar,
    multi_mul,
    scalar_from_hex,
    scalar_to_bytes,
    scalar_to_hex,
)


def challenge(tag: str, *parts: bytes) -> int:
    """Fiat-Shamir challenge scalar for the proof system named by ``tag``."""
    return hash_to_scalar("medivote/challenge/" + tag, *parts)


def derive_nonce(secret: int, tag: str, *parts: bytes) -> int:
    """Hedged nonce: hash of the secret, the statement and 32 fresh random bytes.

    ``parts`` must hold everything the proof's challenge will hash apart from
    the commitments (see "Nonces" in the module docstring).  ``secret`` is
    taken modulo ``N``.  The result is never zero.
    """
    if isinstance(secret, bool) or not isinstance(secret, int):
        raise CryptoError("nonce derivation needs an integer secret")
    while True:
        k = hash_to_scalar(
            "medivote/nonce/" + tag, scalar_to_bytes(secret % N), secrets.token_bytes(32), *parts
        )
        if k:
            return k


@dataclass(frozen=True)
class SigmaProof:
    """A ``(challenge, response)`` pair; used for both Schnorr and DLEQ proofs."""

    c: int
    s: int

    def to_dict(self) -> dict[str, str]:
        return {"c": scalar_to_hex(self.c), "s": scalar_to_hex(self.s)}

    @classmethod
    def from_dict(cls, data: Any) -> "SigmaProof":
        if not isinstance(data, dict) or set(data) != {"c", "s"}:
            raise CryptoError("malformed proof")
        return cls(
            c=scalar_from_hex(data["c"], allow_zero=True),
            s=scalar_from_hex(data["s"], allow_zero=True),
        )


def _usable(*points: Point) -> bool:
    return all(isinstance(p, Point) and not p.is_infinity for p in points)


def _is_context(context: object) -> bool:
    return isinstance(context, (bytes, bytearray))


def _witness(x: object) -> int:
    """The witness reduced modulo N; raises unless it is a non-zero integer."""
    if isinstance(x, bool) or not isinstance(x, int):
        raise CryptoError("witness must be an integer")
    reduced = x % N
    if reduced == 0:
        raise CryptoError("witness must not be zero modulo N")
    return reduced


def _in_range(proof: SigmaProof) -> bool:
    return (
        isinstance(proof, SigmaProof)
        and isinstance(proof.c, int)
        and isinstance(proof.s, int)
        and not isinstance(proof.c, bool)
        and not isinstance(proof.s, bool)
        and 0 <= proof.c < N
        and 0 <= proof.s < N
    )


# -- Schnorr proof of knowledge ----------------------------------------------

_SCHNORR = "schnorr"


def schnorr_prove(x: int, context: bytes, base: Point = G) -> SigmaProof:
    """Prove knowledge of ``x`` such that ``Y = x * base``."""
    x = _witness(x)
    if not _usable(base):
        raise CryptoError("invalid witness or base")
    if not _is_context(context):
        raise CryptoError("context must be bytes")
    y = base * x
    k = derive_nonce(x, _SCHNORR, base.to_bytes(), y.to_bytes(), context)
    r = base * k
    c = challenge(_SCHNORR, base.to_bytes(), y.to_bytes(), r.to_bytes(), context)
    return SigmaProof(c=c, s=(k + c * x) % N)


def schnorr_verify(y: Point, proof: SigmaProof, context: bytes, base: Point = G) -> bool:
    """True iff ``proof`` shows knowledge of ``log_base(y)`` for this ``context``."""
    if not _usable(y, base) or not _in_range(proof) or not _is_context(context):
        return False
    r = multi_mul([(proof.s, base), (N - proof.c, y)])
    if r.is_infinity:
        return False
    return proof.c == challenge(_SCHNORR, base.to_bytes(), y.to_bytes(), r.to_bytes(), context)


# -- Chaum-Pedersen equality of discrete logs --------------------------------

_DLEQ = "dleq"


def dleq_prove(x: int, b1: Point, b2: Point, context: bytes) -> SigmaProof:
    """Prove ``log_b1(x*b1) == log_b2(x*b2)`` without revealing ``x``."""
    x = _witness(x)
    if not _usable(b1, b2):
        raise CryptoError("invalid witness or bases")
    if not _is_context(context):
        raise CryptoError("context must be bytes")
    y1, y2 = b1 * x, b2 * x
    statement = (b1.to_bytes(), y1.to_bytes(), b2.to_bytes(), y2.to_bytes())
    k = derive_nonce(x, _DLEQ, *statement, context)
    r1, r2 = b1 * k, b2 * k
    c = challenge(_DLEQ, *statement, r1.to_bytes(), r2.to_bytes(), context)
    return SigmaProof(c=c, s=(k + c * x) % N)


def dleq_verify(
    b1: Point, y1: Point, b2: Point, y2: Point, proof: SigmaProof, context: bytes
) -> bool:
    """True iff ``proof`` shows ``log_b1(y1) == log_b2(y2)`` for this ``context``."""
    if not _usable(b1, y1, b2, y2) or not _in_range(proof) or not _is_context(context):
        return False
    r1 = multi_mul([(proof.s, b1), (N - proof.c, y1)])
    r2 = multi_mul([(proof.s, b2), (N - proof.c, y2)])
    if r1.is_infinity or r2.is_infinity:
        return False
    statement = (b1.to_bytes(), y1.to_bytes(), b2.to_bytes(), y2.to_bytes())
    return proof.c == challenge(_DLEQ, *statement, r1.to_bytes(), r2.to_bytes(), context)
