"""Canonical encoding and domain-separated hashing.

Every hash and signature in MediVote is computed over bytes produced here, so
two honest implementations always derive identical bytes for the same value.

Canonical JSON rules (deliberately a small subset of JSON, so that a
JavaScript or Rust client can reproduce it exactly):

* Values are ``dict``, ``list``/``tuple``, ``str``, ``int``, ``bool`` or ``None``.
* Floats are forbidden.  Integers must fit in ``[-(2**53-1), 2**53-1]``; larger
  numbers (scalars, field elements) are carried as fixed-width lowercase hex
  strings.
* Object keys are non-empty printable ASCII strings and are emitted sorted.
* No insignificant whitespace; strings are UTF-8 and only the characters JSON
  requires to be escaped are escaped.
* Nesting depth is bounded.

``canonical_loads`` accepts *only* canonical input: anything that does not
re-encode to the identical bytes is rejected, which removes malleability (two
different byte strings for one logical value).

What the rules do and do not give you
-------------------------------------
* One value, one byte string, one hash.  The only Python values that share
  an encoding are the ones the format deliberately identifies: a ``tuple`` and
  the ``list`` with the same items, and dictionaries that differ in insertion
  order.  ``True`` is not ``1`` and ``"1"`` is not ``1``.
* Keys are ASCII, so their sort order is the same in every language (code
  points, UTF-8 bytes and UTF-16 units agree) and two keys can never look
  alike.  String *values* are arbitrary Unicode scalar values and are **not**
  normalised: the NFC and NFD spellings of a name are two different values
  with two different hashes.  A module that compares names shown to people
  (candidates, titles) must decide about normalisation itself.
* Lone surrogates are refused in both directions, so every accepted string has
  exactly one UTF-8 form.
* Decoding builds the whole value in memory before it is checked.  Adversarial
  input (for example a long array of empty arrays) costs roughly 25 bytes of
  memory per input byte, so callers that read untrusted data pass a
  ``max_bytes`` that fits what they expect instead of relying on the default.
* The checks assume plain containers.  A ``dict`` or ``list`` *subclass* that
  answers differently each time it is iterated could show one content to the
  validation and another to the encoder; nothing decoded from bytes is such
  an object, and code in this package must not pass one in.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .errors import EncodingError

MAX_SAFE_INT = 2**53 - 1
MAX_DEPTH = 32
DEFAULT_MAX_BYTES = 8 * 1024 * 1024

_HEX_DIGITS = frozenset("0123456789abcdef")


def _check(obj: Any, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise EncodingError("value is nested too deeply")
    if obj is None or isinstance(obj, bool):
        return
    if isinstance(obj, int):
        if not -MAX_SAFE_INT <= obj <= MAX_SAFE_INT:
            raise EncodingError("integer outside the safe range; encode it as hex")
        return
    if isinstance(obj, str):
        try:
            obj.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EncodingError("string is not valid Unicode") from exc
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            _check(item, depth + 1)
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str) or not key:
                raise EncodingError("object keys must be non-empty strings")
            if not key.isascii() or not key.isprintable():
                raise EncodingError("object keys must be printable ASCII")
            _check(value, depth + 1)
        return
    raise EncodingError(f"type {type(obj).__name__} has no canonical encoding")


def canonical_bytes(obj: Any) -> bytes:
    """Return the unique canonical UTF-8 JSON encoding of ``obj``."""
    _check(obj, 0)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise EncodingError("duplicate object key")
        out[key] = value
    return out


def _reject(_: str) -> Any:
    raise EncodingError("floats and non-finite numbers are not allowed")


def canonical_loads(data: bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """Decode canonical JSON, rejecting anything that is not canonical."""
    if not isinstance(data, (bytes, bytearray)):
        raise EncodingError("canonical data must be bytes")
    if len(data) > max_bytes:
        raise EncodingError("encoded value is too large")
    try:
        text = bytes(data).decode("utf-8")
        obj = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_float=_reject,
            parse_constant=_reject,
        )
    except EncodingError:
        raise
    except (ValueError, RecursionError) as exc:
        raise EncodingError("not valid JSON") from exc
    if canonical_bytes(obj) != bytes(data):
        raise EncodingError("encoding is not canonical")
    return obj


def tagged_hash(tag: str, *parts: bytes) -> bytes:
    """Domain-separated SHA-256 over length-prefixed parts.

    ``SHA256(SHA256(tag) || SHA256(tag) || len(p1) || p1 || len(p2) || p2 ...)``
    with 8-byte big-endian lengths.  Different tags, or different splits of the
    same bytes into parts, can never collide by construction.
    """
    tag_digest = hashlib.sha256(tag.encode("utf-8")).digest()
    h = hashlib.sha256(tag_digest + tag_digest)
    for part in parts:
        if not isinstance(part, (bytes, bytearray)):
            raise EncodingError("hash parts must be bytes")
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.digest()


def hash_obj(tag: str, obj: Any) -> bytes:
    """Tagged hash of the canonical encoding of ``obj``."""
    return tagged_hash(tag, canonical_bytes(obj))


def to_hex(data: bytes) -> str:
    """Lowercase hex of ``data``, which must be ``bytes`` or ``bytearray``.

    Anything else is refused rather than handed to ``bytes()``: ``bytes(5)``
    is five zero bytes and ``bytes([1, 2])`` is two, so an integer or a list
    passed by mistake would otherwise come out as plausible-looking hex (and a
    large integer would try to allocate that many bytes).
    """
    if not isinstance(data, (bytes, bytearray)):
        raise EncodingError("hex encoding needs bytes")
    return bytes(data).hex()


def from_hex(text: str, length: int | None = None) -> bytes:
    """Decode strict lowercase hex; optionally require an exact byte length."""
    if not isinstance(text, str):
        raise EncodingError("hex value must be a string")
    if len(text) % 2 or not _HEX_DIGITS.issuperset(text):
        raise EncodingError("not lowercase hex")
    data = bytes.fromhex(text)
    if length is not None and len(data) != length:
        raise EncodingError(f"expected {length} bytes, got {len(data)}")
    return data
