"""Verifiable sealed boxes: hashed ElGamal KEM + AES-256-GCM + proof of knowledge.

Two places in MediVote need public-key encryption that third parties can
check without being able to read:

* a ballot's ranking is sealed to the trustees' joint key ``K`` and opened
  later from the *shared point* ``S = k * R`` that the trustees reconstruct
  together from their shares of ``k``;
* during distributed key generation a trustee seals a secret share to another
  trustee's transport key.  If the share is bad, the recipient reveals the
  shared point (with a proof that it is the right one) and anyone can open the
  box and check the complaint.

Construction
------------
::

    r   random scalar,  R = r*G  (the "ephemeral" point),  S = r*K
    key = HKDF-SHA256(ikm = S, salt = H_salt(R, K, context), info = "medivote/kem/key")
    ct  = AES-256-GCM(key, nonce = 0^96, plaintext, aad = H_aad(R, K, context))
    proof = Schnorr proof of knowledge of r for R,
            with Schnorr context H_pok(K, context, ct)

``H_*`` are tagged hashes.  The proof makes the box *non-malleable*: nobody
can reuse ``R`` with another ciphertext, change the ciphertext, or copy a box
into another context or to another recipient without knowing ``r``, and a
party that knows ``r`` learns nothing from a decryption it could not compute
itself.  That is what makes it safe for trustees to publish ``k_i * R`` for a
box that passed :func:`verify_box`.

What the caller must provide
----------------------------
* ``context`` must identify the slot the box is for (election, key image or
  dealer and recipient, ...).  A box is only as bound as its context: two
  slots that share a context can swap whole boxes.
* Never compute :func:`shared_point` for, or publish a decryption share of, a
  box that did not pass :func:`verify_box` under the right recipient and
  context.  ``open_*`` check this themselves.
* The shared point of a box is as good as its key, for ever.  Publishing it
  (a trustee's complaint, a tally) opens that box and every other box with
  the same ephemeral point and recipient, under any context.  Only the sealer
  can make such a sibling box (it needs ``r``), and the sealer could compute
  the shared point anyway (``r * K``), so nothing leaks that the sealer did
  not choose to expose; boxes with another ephemeral point or recipient are
  unaffected.  A sealer who wants two boxes to stay independent just uses
  :func:`seal` twice.
* The plaintext length is visible (ciphertext length minus 16).  Use
  :func:`pad` when the length must not leak.  Nothing else about the
  plaintext is visible, and there is no padding to probe: decryption is
  authenticated, and the only failures are "box does not verify" and "tag
  does not match".
* Sealing needs a working random number generator.  The ephemeral scalar is
  hedged (hashed together with the recipient, context and plaintext), so a
  generator that *repeats* costs only this: sealing exactly the same
  plaintext to the same recipient and context twice gives the same box.  A
  generator whose output an attacker *knows* is not survivable without a
  secret: the attacker recomputes the scalar for each plaintext it wants to
  test, and opens the box once it guesses right.  Low-entropy plaintexts
  such as rankings have no defence against that, so a sealer that holds a
  secret (a voter) passes it as ``hedge`` to :func:`seal`: the scalar is
  then a hash of the hedge as well, and knowing the generator's output is
  no longer enough to recompute it.
* AES-GCM is not key committing: a dishonest sealer can build a ciphertext
  that authenticates under more than one key.  That is harmless here because
  the key is a function of the box and its one true shared point, so anyone
  opening a box for others must use a shared point that is *proven* correct
  (DLEQ against the recipient key or the trustees' verification keys), never
  one that merely happens to decrypt.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..codec import from_hex, tagged_hash, to_hex
from ..errors import CryptoError, EncodingError, InvalidProof
from .group import N, Point, base_mul, hash_to_scalar, random_scalar
from .sigma import SigmaProof, derive_nonce, schnorr_prove, schnorr_verify

MAX_PLAINTEXT_BYTES = 65536
TAG_BYTES = 16
MAX_CIPHERTEXT_BYTES = MAX_PLAINTEXT_BYTES + TAG_BYTES
KEY_BYTES = 32
PAD_PREFIX_BYTES = 2

_TAG_SALT = "medivote/kem/salt"
_TAG_AAD = "medivote/kem/aad"
_TAG_POK = "medivote/kem/pok"
_HKDF_INFO = b"medivote/kem/key"
_EPHEMERAL = "kem/ephemeral"
_EPHEMERAL_HEDGED = "kem/ephemeral/hedged"
_TAG_HEDGE = "kem/hedge"

#: Fewest and most bytes of hedge material :func:`seal` accepts.
MIN_HEDGE_BYTES = 32
MAX_HEDGE_BYTES = 1024

# A fixed nonce is safe here because every AES key is used to encrypt exactly
# once: the key is derived from the shared point of a fresh ephemeral scalar
# and salted with (R, K, context), so two seal() calls never share a key
# unless they draw the same ephemeral scalar, and the scalar derivation below
# is hedged against even that.  Never reuse a key from this module with a
# second message.
_NONCE = bytes(12)

_FIELDS = frozenset({"ct", "ephemeral", "proof"})


def _is_point(value: object) -> bool:
    """True for a group element that is not the point at infinity."""
    return isinstance(value, Point) and not value.is_infinity


def _is_bytes(value: object) -> bool:
    return isinstance(value, (bytes, bytearray))


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_secret(secret: int) -> None:
    if not _is_int(secret) or not 0 < secret < N:
        raise CryptoError("secret key must be a scalar in [1, N-1]")


def _salt(ephemeral: Point, recipient: Point, context: bytes) -> bytes:
    return tagged_hash(_TAG_SALT, ephemeral.to_bytes(), recipient.to_bytes(), context)


def _aad(ephemeral: Point, recipient: Point, context: bytes) -> bytes:
    return tagged_hash(_TAG_AAD, ephemeral.to_bytes(), recipient.to_bytes(), context)


def _pok_context(recipient: Point, context: bytes, ciphertext: bytes) -> bytes:
    """Schnorr context of the proof of knowledge.

    The Schnorr challenge itself hashes the base ``G``, the statement ``R``
    and the commitment; this adds everything else the box consists of.
    """
    return tagged_hash(_TAG_POK, recipient.to_bytes(), context, ciphertext)


def _derive_key(shared: Point, ephemeral: Point, recipient: Point, context: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=_salt(ephemeral, recipient, context),
        info=_HKDF_INFO,
    )
    return hkdf.derive(shared.to_bytes())


@dataclass(frozen=True)
class SealedBox:
    """A ciphertext for one recipient key with a proof that its maker knows ``r``.

    Construct boxes with :func:`seal` or :meth:`from_obj`.  A box built by
    hand is not validated here; :func:`verify_box` rejects anything unusable.
    """

    ephemeral: Point
    ciphertext: bytes
    proof: SigmaProof

    def to_obj(self) -> dict[str, Any]:
        return {
            "ct": to_hex(self.ciphertext),
            "ephemeral": self.ephemeral.to_hex(),
            "proof": self.proof.to_dict(),
        }

    @classmethod
    def from_obj(cls, obj: Any, max_ciphertext_bytes: int = MAX_CIPHERTEXT_BYTES) -> "SealedBox":
        """Strict decoding.  Raises :class:`CryptoError` for anything malformed.

        ``max_ciphertext_bytes`` lets a caller that knows the expected size
        (a padded ballot, a 32-byte share) refuse larger boxes early.  Decoding
        does not verify the proof: call :func:`verify_box`.
        """
        limit = max_ciphertext_bytes
        if not _is_int(limit) or not TAG_BYTES <= limit <= MAX_CIPHERTEXT_BYTES:
            raise CryptoError("ciphertext size limit out of range")
        if not isinstance(obj, dict) or set(obj) != _FIELDS:
            raise CryptoError("malformed sealed box")
        ct_hex = obj["ct"]
        if not isinstance(ct_hex, str) or len(ct_hex) > 2 * limit:
            raise CryptoError("sealed box ciphertext is too large or not a string")
        try:
            ciphertext = from_hex(ct_hex)
        except EncodingError as exc:
            raise CryptoError("sealed box ciphertext is not lowercase hex") from exc
        if len(ciphertext) < TAG_BYTES:
            raise CryptoError("sealed box ciphertext is shorter than its authentication tag")
        return cls(
            ephemeral=Point.from_hex(obj["ephemeral"]),
            ciphertext=ciphertext,
            proof=SigmaProof.from_dict(obj["proof"]),
        )


def seal(
    recipient: Point, plaintext: bytes, context: bytes, *, hedge: bytes | None = None
) -> SealedBox:
    """Encrypt ``plaintext`` to ``recipient`` and prove knowledge of the ephemeral secret.

    ``hedge`` is optional secret material of the sealer, 32 to 1024 bytes
    (for a ballot: a hash of the voter's key and the ballot's context).  With
    it the ephemeral scalar is a hash of the hedge, 32 fresh random bytes, the
    recipient, the context and the plaintext, so a random number generator
    whose output is stuck or known to an attacker no longer lets anyone
    recompute the scalar by guessing the plaintext.  The box has the same
    format either way, and nobody can tell which way it was made.
    """
    if not _is_point(recipient):
        raise CryptoError("recipient key must be a group element other than infinity")
    if not _is_bytes(plaintext) or len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise CryptoError("plaintext must be at most 65536 bytes")
    if not _is_bytes(context):
        raise CryptoError("context must be bytes")
    plaintext, context = bytes(plaintext), bytes(context)
    if hedge is None:
        # Hedged ephemeral scalar: fresh randomness hashed together with the
        # recipient, context and plaintext.  With a healthy RNG it is uniform;
        # if the RNG ever repeats, two different messages still get different
        # keys, which is what the fixed AES-GCM nonce relies on.
        r = derive_nonce(random_scalar(), _EPHEMERAL, recipient.to_bytes(), context, plaintext)
    else:
        if not _is_bytes(hedge) or not MIN_HEDGE_BYTES <= len(hedge) <= MAX_HEDGE_BYTES:
            raise CryptoError(
                f"hedge material must be {MIN_HEDGE_BYTES} to {MAX_HEDGE_BYTES} bytes"
            )
        # The same, with a secret of the sealer in place of the bare draw: the
        # fresh bytes come from derive_nonce itself.
        r = derive_nonce(
            hash_to_scalar(_TAG_HEDGE, bytes(hedge)),
            _EPHEMERAL_HEDGED,
            recipient.to_bytes(),
            context,
            plaintext,
        )
    ephemeral = base_mul(r)
    shared = recipient * r
    key = _derive_key(shared, ephemeral, recipient, context)
    ciphertext = AESGCM(key).encrypt(_NONCE, plaintext, _aad(ephemeral, recipient, context))
    proof = schnorr_prove(r, _pok_context(recipient, context, ciphertext))
    return SealedBox(ephemeral=ephemeral, ciphertext=ciphertext, proof=proof)


def verify_box(recipient: Point, box: SealedBox, context: bytes) -> bool:
    """Public check: the box is well formed and was made for this recipient and context.

    Returns ``False`` for anything invalid and never raises.  It does not, and
    cannot, check that the ciphertext decrypts: only the recipient (or someone
    given the shared point) can do that.
    """
    if not _is_point(recipient) or not _is_bytes(context):
        return False
    if not isinstance(box, SealedBox) or not _is_point(box.ephemeral):
        return False
    if not isinstance(box.ciphertext, bytes):
        return False
    if not TAG_BYTES <= len(box.ciphertext) <= MAX_CIPHERTEXT_BYTES:
        return False
    proof = box.proof
    if not isinstance(proof, SigmaProof) or not _is_int(proof.c) or not _is_int(proof.s):
        return False
    return schnorr_verify(
        box.ephemeral, proof, _pok_context(recipient, bytes(context), box.ciphertext)
    )


def shared_point(secret: int, box: SealedBox) -> Point:
    """``secret * R``: the point from which the box's key is derived.

    ``secret`` is the recipient's key or one trustee's share of it.  This
    function cannot verify the box (it has neither the recipient key nor the
    context), so the caller must have checked :func:`verify_box` first:
    multiplying a secret into an unverified point and publishing the result
    would decrypt other people's boxes for an attacker.
    """
    _check_secret(secret)
    if not isinstance(box, SealedBox) or not _is_point(box.ephemeral):
        raise CryptoError("sealed box has no usable ephemeral point")
    return box.ephemeral * secret


def _decrypt(recipient: Point, shared: Point, box: SealedBox, context: bytes) -> bytes:
    """Authenticated decryption of a box that already passed :func:`verify_box`."""
    key = _derive_key(shared, box.ephemeral, recipient, context)
    try:
        return AESGCM(key).decrypt(_NONCE, box.ciphertext, _aad(box.ephemeral, recipient, context))
    except InvalidTag:
        raise CryptoError("sealed box failed authentication") from None


def open_with_shared_point(
    recipient: Point, shared: Point, box: SealedBox, context: bytes
) -> bytes:
    """Open a box from its shared point, without the recipient's secret.

    Raises :class:`InvalidProof` (a :class:`CryptoError`) if the box does not
    pass :func:`verify_box`, and a plain :class:`CryptoError` if the box is
    valid but the ciphertext does not authenticate under ``shared``: either
    the shared point is wrong, or whoever sealed the box encrypted garbage.
    A caller judging a complaint must therefore be sure of ``shared`` (a DLEQ
    proof that ``log_G(recipient) == log_R(shared)``) before blaming the sealer.
    """
    if not verify_box(recipient, box, context):
        raise InvalidProof("sealed box failed verification")
    if not _is_point(shared):
        raise CryptoError("shared point must be a group element other than infinity")
    return _decrypt(recipient, shared, box, bytes(context))


def open_box(secret: int, box: SealedBox, context: bytes) -> bytes:
    """Open a box sealed to ``secret * G``.  Raises :class:`CryptoError` on any failure."""
    _check_secret(secret)
    recipient = base_mul(secret)
    # Verify before the secret touches the attacker-supplied point.
    if not verify_box(recipient, box, context):
        raise InvalidProof("sealed box failed verification")
    return _decrypt(recipient, box.ephemeral * secret, box, bytes(context))


# -- padding -------------------------------------------------------------------


def pad(plaintext: bytes, size: int) -> bytes:
    """Pad to exactly ``size`` bytes: 2-byte big-endian length, the data, zero bytes."""
    if not _is_bytes(plaintext):
        raise CryptoError("plaintext must be bytes")
    if not _is_int(size) or not PAD_PREFIX_BYTES <= size <= MAX_PLAINTEXT_BYTES:
        raise CryptoError("padded size must be between 2 and 65536 bytes")
    room = size - PAD_PREFIX_BYTES
    if len(plaintext) > room:
        raise CryptoError("plaintext does not fit in the padded size")
    prefix = len(plaintext).to_bytes(PAD_PREFIX_BYTES, "big")
    return prefix + bytes(plaintext) + bytes(room - len(plaintext))


def unpad(padded: bytes) -> bytes:
    """Inverse of :func:`pad`.  Strict: one valid padding per ``(data, size)``."""
    if not _is_bytes(padded) or not PAD_PREFIX_BYTES <= len(padded) <= MAX_PLAINTEXT_BYTES:
        raise CryptoError("padded data must be between 2 and 65536 bytes")
    data = bytes(padded)
    end = PAD_PREFIX_BYTES + int.from_bytes(data[:PAD_PREFIX_BYTES], "big")
    if end > len(data):
        raise CryptoError("padding length prefix exceeds the data")
    if data[end:] != bytes(len(data) - end):
        raise CryptoError("padding bytes must be zero")
    return data[PAD_PREFIX_BYTES:end]
