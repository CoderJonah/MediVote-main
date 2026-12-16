"""Role signatures: Ed25519 from the audited `cryptography` library (OpenSSL).

Validators, the election administrator, the registrar and trustees
authenticate what they publish with these keys.  Voters do **not** sign with
them: ballots are authenticated anonymously by a linkable ring signature
(see ``medivote.crypto.ring``).

Every signature is domain separated: what is signed is
``tagged_hash("medivote/sig/" + tag, message)``, so a signature made for one
purpose can never be replayed as another kind of message.

What verification accepts
-------------------------
Checked against the installed library (``cryptography`` 50 on OpenSSL 4.0) by
``tests/unit/test_review_crypto2.py``; a second implementation of
:func:`verify`, and any change of library, must reproduce all of it or two
nodes will disagree about which transactions are valid:

* ``S`` must be below the group order and ``R`` canonically encoded; the
  cofactorless equation ``S*B == R + k*A`` is checked.  Nobody but the signer
  can turn a valid signature into a different valid signature for the same
  message.
* The *signer* can make as many valid signatures for one message as it likes
  (Ed25519 is deterministic only by convention).  Anything that hashes the
  signature, such as a transaction id, is therefore not unique per signed
  content: the same content can appear under several ids.  Replay protection
  must rest on the signed content (nonces, key images, one vote per slot),
  never on the id.
* The eight small-order points are refused as public keys in all fourteen of
  their 32-byte encodings (the eight canonical ones, two with the sign bit
  set on ``x = 0`` and four with ``y`` not reduced modulo ``p``).  OpenSSL
  accepts forged signatures under every one of them.
* Other non-canonical encodings (``y >= p``) of points that are not of small
  order are not refused here, and OpenSSL's decoder accepts an unreduced
  ``y``.  Only about twenty such encodings exist (``y - p < 19``) and nobody
  knows a secret key for any of them.
* Keys with a small-order *component* (a proper key plus a torsion point) are
  accepted.  They are not forgeable; an honest key generator never produces
  one, and their owner's signatures verify only for some messages.
"""

from __future__ import annotations

import secrets
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..codec import tagged_hash
from ..errors import CryptoError

SEED_BYTES = 32
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64

# -- small-order public keys ---------------------------------------------------
#
# Edwards25519 has eight points of small order.  For a "public key" that is one
# of them, anyone can produce signatures that verify, so such a key must never
# be accepted as a signer, validator, administrator, registrar or trustee.
# OpenSSL does not reject them, so we do.

_ED_P = 2**255 - 19
_ED_D = -121665 * pow(121666, -1, _ED_P) % _ED_P


def _ed_sqrt(a: int) -> Optional[int]:
    """A square root of ``a`` modulo p = 2^255 - 19, or None if there is none."""
    a %= _ED_P
    x = pow(a, (_ED_P + 3) // 8, _ED_P)
    if (x * x - a) % _ED_P:
        x = x * pow(2, (_ED_P - 1) // 4, _ED_P) % _ED_P
    return None if (x * x - a) % _ED_P else x


def _small_order_ys() -> frozenset[int]:
    root = _ed_sqrt(1 + _ED_D)
    if root is None:  # pragma: no cover - a fact about the curve
        raise AssertionError("1 + d is a square on Edwards25519")
    ys = {0, 1, _ED_P - 1}
    for y_squared in ((root - 1) * pow(_ED_D, -1, _ED_P), (-root - 1) * pow(_ED_D, -1, _ED_P)):
        y = _ed_sqrt(y_squared)
        if y is not None:
            ys.update((y, _ED_P - y))
    if len(ys) != 5:  # pragma: no cover - a fact about the curve
        raise AssertionError("Edwards25519 has exactly five small-order y coordinates")
    return frozenset(ys)


_ED_SMALL_ORDER_Y = _small_order_ys()


def is_weak_public_key(public_key: object) -> bool:
    """True iff ``public_key`` is an Ed25519 key of small order, for which anyone can sign."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != PUBLIC_KEY_BYTES:
        return False
    y = int.from_bytes(bytes(public_key), "little") & ((1 << 255) - 1)
    return y % _ED_P in _ED_SMALL_ORDER_Y


def _digest(tag: str, message: bytes) -> bytes:
    if not isinstance(tag, str) or not tag:
        raise CryptoError("a signature tag is required")
    if not isinstance(message, (bytes, bytearray)):
        raise CryptoError("message must be bytes")
    return tagged_hash("medivote/sig/" + tag, bytes(message))


class SigningKey:
    """An Ed25519 private key identified by its 32-byte seed."""

    __slots__ = ("_seed", "_key", "_public")

    def __init__(self, seed: bytes) -> None:
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_BYTES:
            raise CryptoError("an Ed25519 seed is exactly 32 bytes")
        self._seed = bytes(seed)
        self._key = Ed25519PrivateKey.from_private_bytes(self._seed)
        self._public = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(secrets.token_bytes(SEED_BYTES))

    @property
    def public_key(self) -> bytes:
        """The 32-byte public key."""
        return self._public

    @property
    def seed(self) -> bytes:
        """The secret seed.  Only for writing to an encrypted keystore."""
        return self._seed

    def sign(self, tag: str, message: bytes) -> bytes:
        """Return a 64-byte signature over the tagged hash of ``message``."""
        return self._key.sign(_digest(tag, message))

    def __repr__(self) -> str:  # never print the seed
        return f"SigningKey(public={self._public.hex()})"


def verify(public_key: bytes, tag: str, message: bytes, signature: bytes) -> bool:
    """True iff ``signature`` is valid for ``message`` under ``public_key`` and ``tag``."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != PUBLIC_KEY_BYTES:
        return False
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_BYTES:
        return False
    if is_weak_public_key(public_key):
        return False
    try:
        digest = _digest(tag, message)
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), digest)
    except (InvalidSignature, ValueError, CryptoError):
        return False
    return True
