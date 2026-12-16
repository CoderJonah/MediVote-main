"""Role signatures: Ed25519 from the audited `cryptography` library (OpenSSL).

Validators, the election administrator, the registrar and trustees
authenticate what they publish with these keys.  Voters do **not** sign with
them: ballots are authenticated anonymously by a linkable ring signature
(see ``medivote.crypto.ring``).

Every signature is domain separated: what is signed is
``tagged_hash("medivote/sig/" + tag, message)``, so a signature made for one
purpose can never be replayed as another kind of message.
"""

from __future__ import annotations

import secrets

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
    try:
        digest = _digest(tag, message)
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), digest)
    except (InvalidSignature, ValueError, CryptoError):
        return False
    return True
