"""Linkable ring signatures (LSAG) over secp256k1.

A voter proves "I hold the secret key of one of the public keys in this
ring" without revealing which one, and publishes a *key image* that is the
same every time the same key signs under the same *link tag* (the election
identifier).  A second ballot from the same voter therefore carries a key
image the chain has already seen and is rejected, without anybody learning
who the voter is.

Scheme
------
LSAG (Liu, Wei, Wong 2004) in its per-tag form.  For a ring ``P_0 .. P_{n-1}``,
a signer who knows ``x`` with ``P_pi = x*G``, and ``H = link_base(link_tag)``:

* key image ``I = x*H``;
* the signer picks a nonce ``k`` and sets ``L = k*G``, ``R = k*H``;
* walking the ring from ``pi + 1`` round to ``pi``, each step turns the
  previous commitments into the next challenge,
  ``c_{i+1} = Hash(ring digest, link tag, I, message, L_i, R_i)``, and every
  other member gets a random response ``s_i`` with
  ``L_i = s_i*G + c_i*P_i`` and ``R_i = s_i*H + c_i*I``;
* the signer closes the ring with ``s_pi = k - c_pi*x``.

The signature is ``(I, c_0, s_0 .. s_{n-1})``.  The verifier recomputes every
``L_i``, ``R_i`` and challenge starting from ``c_0`` and accepts when the walk
arrives back at ``c_0``.  That can only happen if at some index the same
scalar is the discrete log of ``P_i`` to base ``G`` and of ``I`` to base
``H``, which is why the image is tied to exactly one ring member's key.

``H`` depends only on the link tag, not on the ring or the member, so the key
image of a key is the same whichever ring that key is placed in.

What the caller must get right
------------------------------
* ``link_tag`` scopes linkability.  Two signatures link exactly when they
  share a key *and* a tag, so the tag must be unique to the election (and to
  the chain); reusing a tag across elections makes a voter's ballots in those
  elections linkable to each other.
* ``message`` must bind everything the signature is supposed to authorise.
  It is hashed once per ring member, so pass a digest rather than megabytes.
* One key means one image; nothing here stops a person who got two keys onto
  the roll from voting twice.  That is the registrar's job.

What the roll and the chain must enforce
----------------------------------------
The signature proves only "the holder of one ring key made this image".
Everything else is the caller's:

* **One roll entry per eligible person**, each with a proof of possession
  bound to the election.  Keys that are *related* are as bad as two unrelated
  keys of one person and this module cannot tell them apart from honest
  ones: with ``P`` and ``-P`` both on the roll (in one ring or in two) the
  holder of ``x`` signs once as ``x`` with image ``I`` and once as ``N - x``
  with image ``-I``, and both ballots are accepted; ``P`` and ``P + G`` give
  ``I`` and ``I + H`` in the same way.  A proof of possession stops a third
  party from registering a key derived from somebody else's, but not a
  person from registering twice.  The roll can cheaply refuse a key whose x
  coordinate is already present (that catches ``-P``); the general case needs
  the registrar's process.  The check belongs on the roll, when a key is
  added: a ring that refused such a pair at verification time would let one
  registrant make every ballot of that ring unverifiable.
* **Distinct keys across the whole roll**, not only inside a ring.  The image
  does not depend on the ring, so a key that sits in two rings still has one
  nullifier, but it pads both anonymity sets.
* **The ring comes from the chain, never from the ballot.**  ``verify`` checks
  the signature against the ring it is handed; the caller must hand it one
  of the election's sealed rings, in the sealed order.  Rings of one member
  (and very small rings) give no anonymity.
* **The nullifier is the pair (link tag, 33-byte key image) and nothing
  else.**  The compressed encoding is unique, so one image is one byte
  string.  secp256k1 has prime order (cofactor 1): there is no small-order
  point to add to an image, so an image cannot be re-encoded or shifted into
  a second accepted nullifier for the same key.

Malleability
------------
* A third party cannot turn a valid signature into a different valid one:
  the image, the ring, the tag and the message enter every challenge, every
  response feeds the next challenge of the walk, and ``verify`` accepts only
  canonical scalars (``0 < s < N``) and the canonical point encoding.
  Changing any bit of ``(I, c_0, s_0 .. s_{n-1})`` breaks the walk.
* The *signer* can always sign the same message again and gets a different
  signature with the same image.  That is harmless exactly as long as double
  voting is decided on the image alone.  Never key the nullifier set, or
  ballot uniqueness, on a transaction hash or on the signature bytes: a
  re-signed ballot has a new hash and the same image.

Signer anonymity inside ``sign``
--------------------------------
* The signer's position is found by comparing every member, the walk does
  the same group operations and hashes for every position, and the output
  layout is fixed (``c_0`` is always the challenge of member 0, responses are
  in ring order).
* The nonce and every other member's response are derived with
  :func:`sigma.derive_nonce` from the secret key, 32 fresh random bytes, the
  statement, the attempt number and the member's position.  If the random
  number generator fails or its state is replayed (a restored snapshot, two
  machines cloned from one image), an observer who knows its output still
  cannot tell the simulated responses from the real one, and two signatures
  by different signers or on different statements share no response.  Drawing the simulated responses straight from the
  generator would hand them out in ring order starting after the signer:
  one voter's two signatures would differ only at the signer's position,
  and two voters' signatures would show the same values shifted by the
  distance between them.
* A retry (a hash or response came out as zero, probability about 2**-256)
  derives everything again under a new attempt number, so nothing is reused
  even with a stuck generator.

Limits
------
* Anonymity is computational (decisional Diffie-Hellman) and holds inside the
  ring only: a ring of one member identifies its signer.
* The key image is a deterministic function of the secret key and the tag.
  Whoever later obtains a voter's secret key can recompute the image and pick
  out that voter's ballot.
* The arithmetic is not constant time (see ``medivote.crypto.group``).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from ..codec import tagged_hash
from ..errors import CryptoError
from .group import (
    G,
    N,
    Point,
    base_mul,
    hash_to_point,
    multi_mul,
    scalar_from_hex,
    scalar_to_hex,
)
from .sigma import challenge, derive_nonce

MAX_RING_SIZE = 1024

_LSAG = "lsag"  # Fiat-Shamir and nonce tag of this proof type
_LSAG_SIMULATED = _LSAG + "/sim-response"  # derivation tag of the other members' responses
_LINK_BASE = "ring/link"  # hash-to-point tag of the per-election base H
_RING_DIGEST = "medivote/ring/digest"

# (ring digest, link tag, key image, message): what every challenge hashes
# besides the two commitment points of its step.
_Statement = tuple[bytes, bytes, bytes, bytes]


# -- input checks -------------------------------------------------------------


def _as_bytes(value: object, what: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise CryptoError(f"{what} must be bytes")
    return bytes(value)


def _secret_scalar(secret: object) -> int:
    if isinstance(secret, bool) or not isinstance(secret, int) or not 0 < secret < N:
        raise CryptoError("secret key out of range")
    return secret


def _is_scalar(value: object) -> bool:
    """A non-zero scalar in canonical form (what ``from_obj`` would accept)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < N


def _members(ring: Sequence[Point]) -> tuple[Point, ...]:
    """Validate ``ring`` and return an immutable snapshot of its members."""
    if not isinstance(ring, Sequence):
        raise CryptoError(f"a ring is a sequence of at most {MAX_RING_SIZE} points")
    try:
        size = len(ring)
    except OverflowError as exc:  # range(10**30) is a Sequence whose len() raises
        raise CryptoError(f"a ring is a sequence of at most {MAX_RING_SIZE} points") from exc
    if size > MAX_RING_SIZE:
        raise CryptoError(f"a ring is a sequence of at most {MAX_RING_SIZE} points")
    members = tuple(ring)
    if not 1 <= len(members) <= MAX_RING_SIZE:
        raise CryptoError(f"a ring has between 1 and {MAX_RING_SIZE} members")
    for member in members:
        if not isinstance(member, Point) or member.is_infinity:
            raise CryptoError("every ring member must be a point other than infinity")
    if len(set(members)) != len(members):
        raise CryptoError("ring members must be distinct")
    return members


def _digest(members: tuple[Point, ...]) -> bytes:
    return tagged_hash(_RING_DIGEST, *(member.to_bytes() for member in members))


# -- public helpers -----------------------------------------------------------


def check_ring(ring: Sequence[Point]) -> None:
    """Raise :class:`CryptoError` unless ``ring`` can be signed and verified against.

    A ring is a sequence of 1 to :data:`MAX_RING_SIZE` distinct points, none
    of them the point at infinity.  Duplicates are refused because a repeated
    key would give its owner two positions for one key image and would let a
    single key pad a ring to make it look larger than it is.
    """
    _members(ring)


def ring_digest(ring: Sequence[Point]) -> bytes:
    """Tagged hash of every member's 33-byte encoding, in ring order.

    Order matters: the same keys in another order are another ring.  Raises
    :class:`CryptoError` for a ring :func:`check_ring` refuses.
    """
    return _digest(_members(ring))


def link_base(link_tag: bytes) -> Point:
    """The second generator ``H`` for ``link_tag``; nobody knows ``log_G(H)``."""
    return hash_to_point(_LINK_BASE, _as_bytes(link_tag, "link tag"))


def key_image(secret: int, link_tag: bytes) -> Point:
    """``secret * link_base(link_tag)``: the nullifier of this key under this tag."""
    return link_base(link_tag) * _secret_scalar(secret)


# -- the signature object -----------------------------------------------------


@dataclass(frozen=True)
class RingSignature:
    """``(key image, c_0, s_0 .. s_{n-1})`` for a ring of ``n`` members.

    Constructing one does not validate it (so that :func:`verify` can be
    handed anything and answer ``False``); :meth:`to_obj` and :meth:`from_obj`
    do.
    """

    key_image: Point
    c0: int
    responses: tuple[int, ...]

    def _well_formed(self) -> bool:
        return (
            isinstance(self.key_image, Point)
            and not self.key_image.is_infinity
            and _is_scalar(self.c0)
            and isinstance(self.responses, tuple)
            and 1 <= len(self.responses) <= MAX_RING_SIZE
            and all(_is_scalar(s) for s in self.responses)
        )

    def to_obj(self) -> dict[str, Any]:
        """``{"c0": hex64, "key_image": hex66, "s": [hex64, ...]}``.

        Raises :class:`CryptoError` for a signature :meth:`from_obj` would not
        read back (infinity image, zero or unreduced scalar, bad size).
        """
        if not self._well_formed():
            raise CryptoError("ring signature cannot be encoded")
        return {
            "c0": scalar_to_hex(self.c0),
            "key_image": self.key_image.to_hex(),
            "s": [scalar_to_hex(s) for s in self.responses],
        }

    @classmethod
    def from_obj(cls, obj: Any, expected_size: int | None = None) -> "RingSignature":
        """Strict decoder; raises :class:`CryptoError` for anything malformed.

        ``expected_size``, when given, is the ring size the signature must
        have been made for.  The response list is size-checked before any of
        its entries is looked at.
        """
        if expected_size is not None and (
            isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or not 1 <= expected_size <= MAX_RING_SIZE
        ):
            raise CryptoError("expected ring size out of range")
        if not isinstance(obj, dict) or set(obj) != {"c0", "key_image", "s"}:
            raise CryptoError("malformed ring signature")
        raw = obj["s"]
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_RING_SIZE:
            raise CryptoError("malformed ring signature responses")
        if expected_size is not None and len(raw) != expected_size:
            raise CryptoError("ring signature is for another ring size")
        return cls(
            key_image=Point.from_hex(obj["key_image"]),
            c0=scalar_from_hex(obj["c0"]),
            responses=tuple(scalar_from_hex(item) for item in raw),
        )


# -- signing and verifying ----------------------------------------------------


def _next_challenge(statement: _Statement, left: Point, right: Point) -> int:
    """The challenge that follows commitments ``(L, R)``, or 0 for "unusable".

    Zero is returned when a commitment is the point at infinity (it has no
    encoding to hash) and, with probability about 2**-256, when the hash
    itself is zero.  A zero challenge would drop the member's key and the key
    image out of the next step, so the verifier rejects it and the signer
    starts again.
    """
    if left.is_infinity or right.is_infinity:
        return 0
    return challenge(_LSAG, *statement, left.to_bytes(), right.to_bytes())


def _attempt(
    statement: _Statement,
    members: tuple[Point, ...],
    index: int,
    secret: int,
    base: Point,
    image: Point,
    attempt: int,
) -> RingSignature | None:
    """One run of the signing algorithm; ``None`` if it hit an unusable value.

    Every scalar the signer picks, the nonce and the other members' responses
    alike, comes from :func:`sigma.derive_nonce`: a hash of the secret key,
    fresh random bytes, the statement, the attempt number and (for a
    response) the member's position.  The work done and the randomness
    consumed are the same for every signer position.
    """
    size = len(members)
    round_ = attempt.to_bytes(4, "big")
    nonce = derive_nonce(secret, _LSAG, *statement, round_)
    c = _next_challenge(statement, base_mul(nonce), base * nonce)
    c0 = 0
    responses = [0] * size
    for step in range(1, size):
        i = (index + step) % size
        if c == 0:
            return None
        if i == 0:
            c0 = c
        s = derive_nonce(secret, _LSAG_SIMULATED, *statement, round_, i.to_bytes(4, "big"))
        responses[i] = s
        c = _next_challenge(
            statement,
            multi_mul([(s, G), (c, members[i])]),
            multi_mul([(s, base), (c, image)]),
        )
    # ``c`` is now the challenge the signer's own position has to answer.
    if c == 0:
        return None
    if index == 0:
        c0 = c
    closing = (nonce - c * secret) % N
    if closing == 0:
        return None
    responses[index] = closing
    return RingSignature(key_image=image, c0=c0, responses=tuple(responses))


def sign(message: bytes, ring: Sequence[Point], secret: int, link_tag: bytes) -> RingSignature:
    """Sign ``message`` as an anonymous member of ``ring`` under ``link_tag``.

    Raises :class:`CryptoError` if the ring is invalid, the secret is not a
    scalar in ``[1, N-1]`` or ``base_mul(secret)`` is not a ring member.  The
    signer's position is found here; every member is compared so the search
    does not stop early at the signer.
    """
    msg = _as_bytes(message, "message")
    tag = _as_bytes(link_tag, "link tag")
    x = _secret_scalar(secret)
    members = _members(ring)
    public = base_mul(x)
    positions = [i for i, member in enumerate(members) if member == public]
    if len(positions) != 1:
        raise CryptoError("the secret key does not belong to a ring member")
    base = link_base(tag)
    image = base * x
    statement: _Statement = (_digest(members), tag, image.to_bytes(), msg)
    attempt = 0
    while True:  # a second pass needs a hash or a response to come out as zero
        signature = _attempt(statement, members, positions[0], x, base, image, attempt)
        if signature is not None:
            return signature
        attempt = (attempt + 1) % 2**32


def verify(
    message: bytes, ring: Sequence[Point], signature: RingSignature, link_tag: bytes
) -> bool:
    """True iff ``signature`` is a valid ring signature on ``message``.

    Never raises: wrong types, an invalid ring, a signature of the wrong size,
    a key image at infinity and zero or unreduced scalars all give ``False``.
    All of those are checked before any curve arithmetic is done.  The caller
    is responsible for checking that ``signature.key_image`` has not been used
    before under this ``link_tag``.
    """
    if not isinstance(message, (bytes, bytearray)) or not isinstance(link_tag, (bytes, bytearray)):
        return False
    if not isinstance(signature, RingSignature):
        return False
    try:
        members = _members(ring)
    except CryptoError:
        return False
    responses = signature.responses
    if not isinstance(responses, tuple) or len(responses) != len(members):
        return False
    if not signature._well_formed():
        return False
    tag = bytes(link_tag)
    base = link_base(tag)
    image = signature.key_image
    statement: _Statement = (_digest(members), tag, image.to_bytes(), bytes(message))
    c = signature.c0
    for member, s in zip(members, responses):
        c = _next_challenge(
            statement,
            multi_mul([(s, G), (c, member)]),
            multi_mul([(s, base), (c, image)]),
        )
        if c == 0:
            return False
    return c == signature.c0
