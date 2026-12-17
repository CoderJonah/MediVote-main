"""Shamir secret sharing of byte strings over GF(2^8).

The backup key that protects every archive must survive the loss of any one
person or device, without any one person being able to read the backups
alone.  ``split_secret`` cuts a secret into ``n`` shares so that any
``threshold`` of them rebuild it and fewer reveal nothing at all (each byte
is shared with an independent random polynomial of degree ``threshold - 1``,
so ``threshold - 1`` shares are statistically independent of the secret).

Arithmetic is in the AES field GF(2^8) with reduction polynomial
``x^8 + x^4 + x^3 + x + 1`` (0x11b).  Share ``i`` is the polynomial evaluated
at ``x = i`` for ``i`` in ``1..n``; ``x = 0`` is the secret and is never a
valid share index.

Share layout (binary)::

    offset  size  field
    0       1     version (1)
    1       8     set id: random, the same in every share of one split
    9       1     threshold (1..255)
    10      1     share index x (1..255)
    11      L+16  payload: this share of ``secret || digest16``
    11+L+16 4     checksum: first 4 bytes of
                  tagged_hash("medivote/backup/share/checksum", bytes 0..11+L+16)

Two different safeguards, for two different failures:

* The **checksum** is unkeyed and public.  It catches a share that was
  mistyped or damaged, and says which share is the bad one.
* Plain Shamir cannot tell a *wrong but well-formed* share from a right one:
  it interpolates garbage without complaint.  So the secret is wrapped before
  splitting as ``secret || digest16`` where ``digest16`` is the first 16
  bytes of ``tagged_hash("medivote/backup/share/wrap", set_id, threshold,
  secret)``.  ``recover_secret`` recomputes it and raises
  :class:`~medivote.errors.BackupError` instead of returning garbage.  The
  digest is shared along with the secret, so it leaks nothing to fewer than
  ``threshold`` holders.

Text form, for paper: ``mvshare1-`` followed by the unpadded lower-case
base32 of the share in groups of four separated by dashes.  Reading it back
ignores white space and the case of ASCII letters and is otherwise strict,
including the canonical form of the final base32 character; characters
outside ASCII are refused, also those that would turn into an ASCII letter
when lower-cased (the Kelvin sign).

Recovery with more shares than the threshold
--------------------------------------------
Any ``threshold`` shares fix the polynomial, so when more are given every
further share must lie on the polynomial through the first ``threshold`` of
them, and recovery fails if one does not.  Together with the digest this
gives:

* shares that were damaged, or forged by holders who together know fewer
  than ``threshold`` shares, make recovery **fail**; they make it return a
  wrong secret only by guessing a 128-bit digest;
* if at least ``threshold`` of the shares given are genuine, the result is the
  right secret or an error **whatever the other shares are**, even when they
  were forged by people who know the secret (``threshold`` or more holders
  working together, or any single holder when the threshold is 1).

What cannot be had: when fewer than ``threshold`` genuine shares are present,
people who know the secret can supply consistent shares of a different one.
They could also simply use the secret, so nothing is lost by that.  Recovery
does not say *which* share is wrong when the shares disagree: leave shares out
one at a time to find it.

Limits: this is plain (not verifiable) secret sharing, so the dealer is
trusted.  Python cannot wipe memory, and the table lookups are not constant
time.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import secrets
from dataclasses import dataclass
from functools import lru_cache
from typing import Sequence

from ..codec import tagged_hash
from ..errors import BackupError

SHARE_VERSION = 1
SET_ID_BYTES = 8
WRAP_DIGEST_BYTES = 16
CHECKSUM_BYTES = 4
MAX_SHARES = 255
MAX_SECRET_BYTES = 4096
TEXT_PREFIX = "mvshare1-"

_TAG_WRAP = "medivote/backup/share/wrap"
_TAG_CHECKSUM = "medivote/backup/share/checksum"
_HEADER_BYTES = 1 + SET_ID_BYTES + 1 + 1
_MIN_SHARE_BYTES = _HEADER_BYTES + 1 + WRAP_DIGEST_BYTES + CHECKSUM_BYTES
_MAX_SHARE_BYTES = _HEADER_BYTES + MAX_SECRET_BYTES + WRAP_DIGEST_BYTES + CHECKSUM_BYTES
_BASE32_ALPHABET = frozenset("abcdefghijklmnopqrstuvwxyz234567")
_MAX_TEXT_CHARS = 4 * _MAX_SHARE_BYTES

# -- GF(2^8) -----------------------------------------------------------------

_EXP = [0] * 510
_LOG = [0] * 256


def _build_tables() -> None:
    value = 1
    for power in range(255):
        _EXP[power] = value
        _LOG[value] = power
        doubled = (value << 1) ^ (0x11B if value & 0x80 else 0)
        value ^= doubled  # multiply by the generator 3 = x + 1
    for power in range(255, 510):
        _EXP[power] = _EXP[power - 255]


_build_tables()


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _inv(a: int) -> int:
    if a == 0:
        raise BackupError("zero has no inverse in GF(256)")
    return _EXP[255 - _LOG[a]]


@lru_cache(maxsize=256)
def _mul_table(factor: int) -> bytes:
    """A 256-byte table mapping ``v`` to ``factor * v``, for ``bytes.translate``."""
    return bytes(_mul(factor, value) for value in range(256))


def _scale(data: bytes, factor: int) -> bytes:
    """Multiply every byte of ``data`` by ``factor``."""
    return data.translate(_mul_table(factor))


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


# -- share encoding ----------------------------------------------------------


@dataclass(frozen=True)
class _Share:
    set_id: bytes
    threshold: int
    index: int
    payload: bytes


def _checksum(body: bytes) -> bytes:
    return tagged_hash(_TAG_CHECKSUM, body)[:CHECKSUM_BYTES]


def _wrap_digest(set_id: bytes, threshold: int, secret: bytes) -> bytes:
    return tagged_hash(_TAG_WRAP, set_id, bytes([threshold]), secret)[:WRAP_DIGEST_BYTES]


def _encode(share: _Share) -> bytes:
    body = (
        bytes([SHARE_VERSION])
        + share.set_id
        + bytes([share.threshold, share.index])
        + share.payload
    )
    return body + _checksum(body)


def _decode(data: bytes) -> _Share:
    if not isinstance(data, (bytes, bytearray)):
        raise BackupError("a share must be bytes")
    data = bytes(data)
    if not _MIN_SHARE_BYTES <= len(data) <= _MAX_SHARE_BYTES:
        raise BackupError("share has an impossible length")
    if data[0] != SHARE_VERSION:
        raise BackupError(f"unsupported share version {data[0]}")
    body, checksum = data[:-CHECKSUM_BYTES], data[-CHECKSUM_BYTES:]
    if not hmac.compare_digest(_checksum(body), checksum):
        raise BackupError("share checksum mismatch: the share was mistyped or damaged")
    threshold, index = body[1 + SET_ID_BYTES], body[2 + SET_ID_BYTES]
    if threshold == 0:
        raise BackupError("share has a zero threshold")
    if index == 0:
        raise BackupError("share index 0 is not allowed (it would be the secret itself)")
    return _Share(
        set_id=body[1 : 1 + SET_ID_BYTES],
        threshold=threshold,
        index=index,
        payload=body[_HEADER_BYTES:],
    )


def share_set_id(share: bytes) -> bytes:
    """The set id of a well-formed share: the same in every share of one split, and public.

    It says nothing about the secret.  It lets a caller tell which of several
    shares belongs to another split (an older split of the same secret, or a
    split of another secret) before trying to combine them.  Raises
    :class:`BackupError` for a share that is damaged or malformed.
    """
    return _decode(share).set_id


def _interpolate(shares: Sequence[_Share], x: int) -> bytes:
    """The value at ``x`` of the polynomial of lowest degree through ``shares`` (distinct indices)."""
    value = bytes(len(shares[0].payload))
    for share in shares:
        numerator, denominator = 1, 1
        for other in shares:
            if other.index != share.index:
                numerator = _mul(numerator, other.index ^ x)
                denominator = _mul(denominator, other.index ^ share.index)
        value = _xor(value, _scale(share.payload, _mul(numerator, _inv(denominator))))
    return value


# -- public API --------------------------------------------------------------


def split_secret(secret: bytes, threshold: int, n: int) -> list[bytes]:
    """Split ``secret`` into ``n`` shares; any ``threshold`` of them recover it."""
    if not isinstance(secret, (bytes, bytearray)):
        raise BackupError("the secret must be bytes")
    secret = bytes(secret)
    if not 1 <= len(secret) <= MAX_SECRET_BYTES:
        raise BackupError(f"the secret must be between 1 and {MAX_SECRET_BYTES} bytes")
    for count in (threshold, n):
        if isinstance(count, bool) or not isinstance(count, int):
            raise BackupError("threshold and n must be integers")
    if not 1 <= threshold <= n <= MAX_SHARES:
        raise BackupError("need 1 <= threshold <= n <= 255")
    set_id = secrets.token_bytes(SET_ID_BYTES)
    wrapped = secret + _wrap_digest(set_id, threshold, secret)
    # coefficients[0] is the secret; the rest are uniformly random, so the top
    # coefficient may be zero: forcing it non-zero would leak information.
    coefficients = [wrapped] + [secrets.token_bytes(len(wrapped)) for _ in range(threshold - 1)]
    shares = []
    for index in range(1, n + 1):
        evaluated = coefficients[-1]
        for coefficient in reversed(coefficients[:-1]):  # Horner's rule
            evaluated = _xor(_scale(evaluated, index), coefficient)
        shares.append(_encode(_Share(set_id, threshold, index, evaluated)))
    return shares


def recover_secret(shares: Sequence[bytes]) -> bytes:
    """Rebuild the secret from at least ``threshold`` shares of one split.

    Raises :class:`BackupError` for a damaged share, shares from different
    splits, the same share twice, too few shares, shares that disagree with
    each other (when more than ``threshold`` are given), or shares that do
    not reconstruct the original secret.  It never returns a secret other
    than the one that was split, except as the module docstring spells out.
    """
    if isinstance(shares, (bytes, bytearray, str)) or not isinstance(shares, Sequence):
        raise BackupError("shares must be a sequence of byte strings")
    if not shares:
        raise BackupError("no shares given")
    if len(shares) > MAX_SHARES:
        raise BackupError("too many shares")
    parsed = [_decode(item) for item in shares]
    first = parsed[0]
    seen: set[int] = set()
    for share in parsed:
        if share.set_id != first.set_id:
            raise BackupError("shares come from different splits and cannot be combined")
        if share.threshold != first.threshold or len(share.payload) != len(first.payload):
            raise BackupError("shares of one set disagree about the threshold or the length")
        if share.index in seen:
            raise BackupError(f"share {share.index} was given more than once")
        seen.add(share.index)
    if len(parsed) < first.threshold:
        raise BackupError(f"too few shares: need {first.threshold}, got {len(parsed)}")
    # The first ``threshold`` shares fix the polynomial.  Every further share
    # must lie on it: interpolating through all of them instead would let one
    # forged share move the result wherever its author wants, and the digest
    # stops that only for an author who does not know the secret.
    basis = parsed[: first.threshold]
    for extra in parsed[first.threshold :]:
        if not hmac.compare_digest(_interpolate(basis, extra.index), extra.payload):
            raise BackupError(
                "the shares do not reconstruct the secret: they disagree with each other, "
                "so at least one of them is wrong"
            )
    wrapped = _interpolate(basis, 0)
    secret, digest = wrapped[:-WRAP_DIGEST_BYTES], wrapped[-WRAP_DIGEST_BYTES:]
    if not hmac.compare_digest(_wrap_digest(first.set_id, first.threshold, secret), digest):
        raise BackupError("the shares do not reconstruct the secret: at least one of them is wrong")
    return secret


def share_to_text(share: bytes) -> str:
    """Encode a share for paper: ``mvshare1-abcd-efgh-...`` (lower-case base32)."""
    _decode(share)
    body = base64.b32encode(bytes(share)).decode("ascii").rstrip("=").lower()
    return TEXT_PREFIX + "-".join(body[i : i + 4] for i in range(0, len(body), 4))


def share_from_text(text: str) -> bytes:
    """Decode the text form of a share, rejecting anything mistyped."""
    if not isinstance(text, str):
        raise BackupError("share text must be a string")
    if len(text) > 2 * _MAX_TEXT_CHARS:
        raise BackupError("share text is too long")
    cleaned = "".join(text.split())
    if not cleaned.isascii():  # before lower(): the Kelvin sign would become a plain "k"
        raise BackupError("share text contains characters that are never used (only ASCII is)")
    cleaned = cleaned.lower()
    if not cleaned.startswith(TEXT_PREFIX):
        raise BackupError(f"share text must start with {TEXT_PREFIX!r}")
    groups = cleaned[len(TEXT_PREFIX) :].split("-")
    if any(len(group) != 4 for group in groups[:-1]) or not 1 <= len(groups[-1]) <= 4:
        raise BackupError("share text must be groups of four characters separated by dashes")
    body = "".join(groups)
    bad = sorted(set(body) - _BASE32_ALPHABET)
    if bad:
        raise BackupError(f"share text contains characters that are never used: {''.join(bad)!r}")
    try:
        raw = base64.b32decode(body.upper() + "=" * (-len(body) % 8))
    except (binascii.Error, ValueError) as exc:
        raise BackupError("share text has an impossible length") from exc
    _decode(raw)
    if share_to_text(raw) != cleaned:
        raise BackupError("share text is not in canonical form")
    return raw
