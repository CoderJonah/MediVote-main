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
* ``*_verify`` returns ``False`` for a bad proof and never raises for a
  well-typed one.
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
    """Hedged nonce: hash of the secret, the statement and 32 fresh random bytes."""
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
    x %= N
    if x == 0 or not _usable(base):
        raise CryptoError("invalid witness or base")
    y = base * x
    k = derive_nonce(x, _SCHNORR, base.to_bytes(), y.to_bytes(), context)
    r = base * k
    c = challenge(_SCHNORR, base.to_bytes(), y.to_bytes(), r.to_bytes(), context)
    return SigmaProof(c=c, s=(k + c * x) % N)


def schnorr_verify(y: Point, proof: SigmaProof, context: bytes, base: Point = G) -> bool:
    if not _usable(y, base) or not _in_range(proof):
        return False
    r = multi_mul([(proof.s, base), (N - proof.c, y)])
    if r.is_infinity:
        return False
    return proof.c == challenge(_SCHNORR, base.to_bytes(), y.to_bytes(), r.to_bytes(), context)


# -- Chaum-Pedersen equality of discrete logs --------------------------------

_DLEQ = "dleq"


def dleq_prove(x: int, b1: Point, b2: Point, context: bytes) -> SigmaProof:
    """Prove ``log_b1(x*b1) == log_b2(x*b2)`` without revealing ``x``."""
    x %= N
    if x == 0 or not _usable(b1, b2):
        raise CryptoError("invalid witness or bases")
    y1, y2 = b1 * x, b2 * x
    statement = (b1.to_bytes(), y1.to_bytes(), b2.to_bytes(), y2.to_bytes())
    k = derive_nonce(x, _DLEQ, *statement, context)
    r1, r2 = b1 * k, b2 * k
    c = challenge(_DLEQ, *statement, r1.to_bytes(), r2.to_bytes(), context)
    return SigmaProof(c=c, s=(k + c * x) % N)


def dleq_verify(
    b1: Point, y1: Point, b2: Point, y2: Point, proof: SigmaProof, context: bytes
) -> bool:
    if not _usable(b1, y1, b2, y2) or not _in_range(proof):
        return False
    r1 = multi_mul([(proof.s, b1), (N - proof.c, y1)])
    r2 = multi_mul([(proof.s, b2), (N - proof.c, y2)])
    if r1.is_infinity or r2.is_infinity:
        return False
    statement = (b1.to_bytes(), y1.to_bytes(), b2.to_bytes(), y2.to_bytes())
    return proof.c == challenge(_DLEQ, *statement, r1.to_bytes(), r2.to_bytes(), context)
