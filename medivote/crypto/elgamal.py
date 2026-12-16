"""Exponential ElGamal over secp256k1: additively homomorphic encryption.

A ciphertext of the message ``m`` under the public key ``K = x * G`` with
randomness ``r`` is the pair::

    a = r * G        b = m * G + r * K

Adding two ciphertexts component-wise gives a ciphertext of the sum of the
messages under the sum of the randomness, which is what lets the pairwise
ballot mode add up encrypted bits and decrypt only the totals.

Decryption recovers ``m * G = b - x * a``; turning that back into ``m`` is a
small discrete logarithm (:mod:`medivote.crypto.dlog`), so only small totals
can be decrypted.  That is intended: an honest tally is at most the number of
ballots.

Security notes
--------------
* Exponential ElGamal is malleable by design.  A ciphertext on its own proves
  nothing about its content: ballots must carry the proofs from
  :mod:`medivote.crypto.bitproof`, bound to their context.
* Messages and randomness are reduced modulo the group order.  Randomness
  that is zero modulo the order is refused, because ``a`` would be the point
  at infinity and ``b`` would show the message in the clear.
* A homomorphic result may have the point at infinity as a component (for
  example ``ct - ct``).  Such a value is fine to compute with but has no wire
  encoding: :meth:`Ciphertext.to_obj` raises, exactly like
  :meth:`Point.to_bytes`.
* A sum whose ``a`` is the point at infinity carries its total in the clear
  (``b`` is then ``m * G``) and gives a threshold decryption nothing to work
  on.  It takes randomness that cancels, so every contributor would have to
  cooperate; the tally should treat it as an error rather than decrypt it.
* The key ``G`` (secret key 1) is accepted like any other point.  Whoever
  fixes the election key must make sure it comes out of the key ceremony.
* Randomness.  Without ``hedge``, :func:`encrypt` takes ``r`` straight from
  the system generator: a generator that repeats then repeats ``r``, and two
  ciphertexts with one ``r`` under one key show the difference of their
  messages (``b1 - b2 = (m1 - m2) * G``).  A caller that holds a secret (a
  voter casting a ballot) passes ``hedge``: secret bytes that also name the
  slot the ciphertext is for.  ``r`` is then a tagged hash of the hedge, 32
  fresh random bytes, the key and the message (:func:`hedged_randomness`).
  With a healthy generator ``r`` is as unpredictable as before; with a stuck
  or known one it is still unknown to anyone without the hedge, and two
  different messages or slots never share it.  What a dead generator still
  costs: the same message in the same slot under the same hedge encrypts to
  the same ciphertext, so repeats can be seen as repeats.
* The arithmetic is not constant time (see :mod:`medivote.crypto.group`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from ..errors import CryptoError
from . import dlog
from .group import G, N, Point, hash_to_scalar, multi_mul, random_scalar, scalar_to_bytes
from .sigma import derive_nonce

#: Fewest bytes of hedge material :func:`encrypt` accepts.
MIN_HEDGE_BYTES = 32
#: Most bytes of hedge material (it is hashed, so more adds nothing).
MAX_HEDGE_BYTES = 1024

_TAG_HEDGE = "elgamal/hedge"
_NONCE_RANDOMNESS = "elgamal/randomness"


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_key(key: Point) -> None:
    if not isinstance(key, Point) or key.is_infinity:
        raise CryptoError("an encryption key must be a point other than infinity")


def check_hedge(hedge: object) -> bytes:
    """``hedge`` as ``bytes`` if it is 32 to 1024 bytes, else :class:`CryptoError`."""
    if not isinstance(hedge, (bytes, bytearray)):
        raise CryptoError("hedge material must be bytes")
    if not MIN_HEDGE_BYTES <= len(hedge) <= MAX_HEDGE_BYTES:
        raise CryptoError(
            f"hedge material must be {MIN_HEDGE_BYTES} to {MAX_HEDGE_BYTES} bytes"
        )
    return bytes(hedge)


def hedged_randomness(hedge: bytes, key: Point, message: int) -> int:
    """Encryption randomness that survives a broken random number generator.

    A scalar in ``[1, N-1]``: the tagged hash (through
    :func:`medivote.crypto.sigma.derive_nonce`) of a scalar made from
    ``hedge``, 32 fresh random bytes, the key and the message.  ``hedge`` must
    be secret, and must differ between the slots a caller encrypts for (it is
    the only thing that tells two equal messages under one key apart when the
    generator is stuck).  The JavaScript port derives exactly the same value.
    """
    material = check_hedge(hedge)
    _check_key(key)
    if not _is_int(message):
        raise CryptoError("message must be an integer")
    return derive_nonce(
        hash_to_scalar(_TAG_HEDGE, material),
        _NONCE_RANDOMNESS,
        key.to_bytes(),
        scalar_to_bytes(message % N),
    )


def _pick_randomness(randomness: int | None) -> int:
    """Fresh randomness, or the caller's reduced modulo N; never zero."""
    if randomness is None:
        return random_scalar()
    if not _is_int(randomness):
        raise CryptoError("randomness must be an integer")
    r = randomness % N
    if r == 0:
        raise CryptoError("randomness must not be zero modulo the group order")
    return r


@dataclass(frozen=True)
class Ciphertext:
    """An exponential ElGamal ciphertext ``(a, b) = (r*G, m*G + r*K)``."""

    a: Point
    b: Point

    def __post_init__(self) -> None:
        if not isinstance(self.a, Point) or not isinstance(self.b, Point):
            raise CryptoError("ciphertext components must be points")

    # -- encoding ------------------------------------------------------------

    def to_obj(self) -> dict[str, str]:
        """``{"a": hex66, "b": hex66}``.  Raises if a component is infinity."""
        return {"a": self.a.to_hex(), "b": self.b.to_hex()}

    @classmethod
    def from_obj(cls, obj: Any) -> "Ciphertext":
        """Strict decoding; a decoded ciphertext never has an infinite component."""
        if not isinstance(obj, dict) or set(obj) != {"a", "b"}:
            raise CryptoError("malformed ciphertext")
        return cls(a=Point.from_hex(obj["a"]), b=Point.from_hex(obj["b"]))

    # -- homomorphic operations ----------------------------------------------

    def __add__(self, other: "Ciphertext") -> "Ciphertext":
        if not isinstance(other, Ciphertext):
            return NotImplemented
        return Ciphertext(self.a + other.a, self.b + other.b)

    def __sub__(self, other: "Ciphertext") -> "Ciphertext":
        if not isinstance(other, Ciphertext):
            return NotImplemented
        return Ciphertext(self.a - other.a, self.b - other.b)

    def __neg__(self) -> "Ciphertext":
        return Ciphertext(-self.a, -self.b)

    def scale(self, k: int) -> "Ciphertext":
        """Multiply the message (and the randomness) by ``k`` modulo N."""
        if not _is_int(k):
            raise CryptoError("a ciphertext is scaled by an integer")
        return Ciphertext(self.a * k, self.b * k)


def encrypt(
    key: Point, message: int, randomness: int | None = None, *, hedge: bytes | None = None
) -> tuple[Ciphertext, int]:
    """Encrypt ``message`` (reduced modulo N) under ``key``.

    Returns the ciphertext and the randomness used, reduced to ``[1, N-1]``;
    the caller needs it to prove statements about the ciphertext and must
    keep it secret.

    ``hedge`` (32 to 1024 secret bytes naming the slot, see "Randomness" in
    the module docstring) makes the randomness :func:`hedged_randomness`
    instead of a bare draw from the system generator.  It cannot be combined
    with ``randomness``: a caller that fixes ``r`` has nothing left to hedge.
    """
    _check_key(key)
    if not _is_int(message):
        raise CryptoError("message must be an integer")
    if hedge is not None:
        if randomness is not None:
            raise CryptoError("give fixed randomness or hedge material, not both")
        r = hedged_randomness(hedge, key, message)
    else:
        r = _pick_randomness(randomness)
    return Ciphertext(G * r, multi_mul([(message % N, G), (r, key)])), r


def rerandomize(
    key: Point, ct: Ciphertext, randomness: int | None = None
) -> tuple[Ciphertext, int]:
    """Add a fresh encryption of zero: same message, unlinkable ciphertext.

    Returns the new ciphertext and the randomness that was *added*, so the new
    total is the old randomness plus the returned value.
    """
    _check_key(key)
    if not isinstance(ct, Ciphertext):
        raise CryptoError("not a ciphertext")
    r = _pick_randomness(randomness)
    return Ciphertext(ct.a + G * r, ct.b + key * r), r


def decrypt_point(secret: int, ct: Ciphertext) -> Point:
    """Return ``m * G = b - secret * a`` (the point at infinity when ``m == 0``)."""
    if not _is_int(secret) or secret % N == 0:
        raise CryptoError("a decryption key must be a non-zero integer modulo N")
    if not isinstance(ct, Ciphertext):
        raise CryptoError("not a ciphertext")
    return ct.b - ct.a * secret


def decrypt(secret: int, ct: Ciphertext, max_message: int) -> int:
    """Decrypt a message known to lie in ``[0, max_message]``.

    Raises :class:`CryptoError` when it does not, which is also what a wrong
    key or a ciphertext of a negative total looks like.
    """
    return dlog.solve(decrypt_point(secret, ct), max_message)


def sum_ciphertexts(cts: Iterable[Ciphertext]) -> Ciphertext:
    """Homomorphic sum of one or more ciphertexts; raises on empty input."""
    total: Ciphertext | None = None
    for ct in cts:
        if not isinstance(ct, Ciphertext):
            raise CryptoError("not a ciphertext")
        total = ct if total is None else total + ct
    if total is None:
        raise CryptoError("cannot sum zero ciphertexts")
    return total
