"""Independent security review: codec, sigma proofs, role signatures, Shamir sharing,
threshold keys, sealed boxes and the keystore.

Everything here was written by a reviewer who did not write the code under test.
Where possible a check is *differential*: the module is compared with a slow,
obviously-correct reference written in this file (textbook affine curve
arithmetic, a hand-written canonical JSON parser, Gaussian elimination instead of
Lagrange formulas, Edwards25519 arithmetic from the definition), so that a bug
shared by the module and its own tests would still show.

The file is organised by module; each section starts with the attack classes it
covers.  Randomness from ``random`` is test-only and always seeded.
"""

from __future__ import annotations

import enum
import hashlib
import hmac
import itertools
import os
import random
import secrets
import stat
import tempfile
from typing import Any, Optional, Sequence

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from medivote import codec
from medivote.codec import (
    MAX_DEPTH,
    MAX_SAFE_INT,
    canonical_bytes,
    canonical_loads,
    from_hex,
    hash_obj,
    tagged_hash,
    to_hex,
)
from medivote.crypto import kem, keystore, shamir, sigma, sigs
from medivote.crypto.group import G, INFINITY, N, Point, hash_to_point, hash_to_scalar, random_scalar
from medivote.crypto.kem import SealedBox, open_box, open_with_shared_point, pad, seal, shared_point, unpad, verify_box
from medivote.crypto.sigma import SigmaProof, dleq_prove, dleq_verify, schnorr_prove, schnorr_verify
from medivote.crypto.threshold import (
    DkgCommitment,
    DkgDealer,
    DkgParams,
    PartialDecryption,
    combine_partials,
    final_share,
    joint_public_key,
    partial_decrypt,
    run_local_dkg,
    verification_key,
    verify_commitment,
    verify_partial,
    verify_share,
)
from medivote.errors import (
    CryptoError,
    EncodingError,
    InvalidPoint,
    InvalidProof,
    MediVoteError,
    StorageError,
)

# =============================================================================
# Reference implementations (slow, independent of the code under test)
# =============================================================================

_P = 2**256 - 2**32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_RefPoint = Optional[tuple[int, int]]  # None is the point at infinity
_REF_G: tuple[int, int] = (_GX, _GY)


def _ref_add(a: _RefPoint, b: _RefPoint) -> _RefPoint:
    """Textbook affine addition on y^2 = x^3 + 7."""
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = 3 * x1 * x1 * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    return (x3, (lam * (x1 - x3) - y1) % _P)


def _ref_mul(k: int, point: _RefPoint) -> _RefPoint:
    """Double-and-add, least significant bit first."""
    k %= _N
    acc: _RefPoint = None
    while k:
        if k & 1:
            acc = _ref_add(acc, point)
        point = _ref_add(point, point)
        k >>= 1
    return acc


def _ref_neg(point: _RefPoint) -> _RefPoint:
    return None if point is None else (point[0], (-point[1]) % _P)


def _ref_enc(point: _RefPoint) -> bytes:
    assert point is not None
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def _ref(point: Point) -> _RefPoint:
    return None if point.is_infinity else (point.x, point.y)


def _pt(point: _RefPoint) -> Point:
    return INFINITY if point is None else Point(point[0], point[1])


def _ref_tagged_hash(tag: str, *parts: bytes) -> bytes:
    digest = hashlib.sha256(tag.encode()).digest()
    data = digest + digest
    for part in parts:
        data += len(part).to_bytes(8, "big") + part
    return hashlib.sha256(data).digest()


def _ref_hash_to_scalar(tag: str, *parts: bytes) -> int:
    seed = _ref_tagged_hash("medivote/h2s/" + tag, *parts)
    return int.from_bytes(hashlib.sha512(b"medivote/h2s/expand" + seed).digest(), "big") % _N


def _ref_challenge(tag: str, *parts: bytes) -> int:
    return _ref_hash_to_scalar("medivote/challenge/" + tag, *parts)


def _ref_schnorr_verify(y: _RefPoint, c: int, s: int, context: bytes, base: _RefPoint = _REF_G) -> bool:
    if y is None or base is None or not (0 <= c < _N and 0 <= s < _N):
        return False
    r = _ref_add(_ref_mul(s, base), _ref_neg(_ref_mul(c, y)))
    if r is None:
        return False
    return c == _ref_challenge("schnorr", _ref_enc(base), _ref_enc(y), _ref_enc(r), context)


def _ref_schnorr_prove(x: int, k: int, context: bytes, base: _RefPoint = _REF_G) -> tuple[int, int]:
    y, r = _ref_mul(x, base), _ref_mul(k, base)
    c = _ref_challenge("schnorr", _ref_enc(base), _ref_enc(y), _ref_enc(r), context)
    return c, (k + c * x) % _N


def _ref_dleq_verify(
    b1: _RefPoint, y1: _RefPoint, b2: _RefPoint, y2: _RefPoint, c: int, s: int, context: bytes
) -> bool:
    if None in (b1, y1, b2, y2) or not (0 <= c < _N and 0 <= s < _N):
        return False
    r1 = _ref_add(_ref_mul(s, b1), _ref_neg(_ref_mul(c, y1)))
    r2 = _ref_add(_ref_mul(s, b2), _ref_neg(_ref_mul(c, y2)))
    if r1 is None or r2 is None:
        return False
    statement = (_ref_enc(b1), _ref_enc(y1), _ref_enc(b2), _ref_enc(y2))
    return c == _ref_challenge("dleq", *statement, _ref_enc(r1), _ref_enc(r2), context)


def _ref_interpolate(points: Sequence[tuple[int, int]]) -> list[int]:
    """Coefficients (constant term first) of the polynomial through ``points``, mod N.

    Gauss-Jordan elimination on the Vandermonde system: no Lagrange formula
    in sight, so it is independent of ``shamir._lagrange``.
    """
    size = len(points)
    rows = [[pow(x, k, _N) for k in range(size)] + [y % _N] for x, y in points]
    for col in range(size):
        pivot = next(r for r in range(col, size) if rows[r][col] % _N)
        rows[col], rows[pivot] = rows[pivot], rows[col]
        inv = pow(rows[col][col], -1, _N)
        rows[col] = [v * inv % _N for v in rows[col]]
        for r in range(size):
            if r != col and rows[r][col]:
                factor = rows[r][col]
                rows[r] = [(v - factor * w) % _N for v, w in zip(rows[r], rows[col])]
    return [row[size] for row in rows]


def _ref_eval(coefficients: Sequence[int], x: int) -> int:
    return sum(c * pow(x, k, _N) for k, c in enumerate(coefficients)) % _N


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    """RFC 5869 for a single 32-byte output block."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


class _Bad(Exception):
    """The reference parser's rejection."""


_SHORT_ESCAPES = {'"': '"', "\\": "\\", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_SHORT_CODES = {0x08, 0x09, 0x0A, 0x0C, 0x0D}


def _ref_canonical_loads(data: bytes) -> Any:
    """A strict recursive-descent parser that accepts canonical JSON and nothing else.

    Written from the rules in the codec docstring, not from the codec's code:
    it never builds a value and re-encodes it, it simply refuses every byte
    that a canonical encoder would not have produced.
    """
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _Bad("not UTF-8") from None
    pos = 0

    def string() -> str:
        nonlocal pos
        pos += 1  # opening quote
        out: list[str] = []
        while True:
            if pos >= len(text):
                raise _Bad("unterminated string")
            ch = text[pos]
            if ch == '"':
                pos += 1
                return "".join(out)
            if ch == "\\":
                esc = text[pos + 1 : pos + 2]
                if esc in _SHORT_ESCAPES:
                    out.append(_SHORT_ESCAPES[esc])
                    pos += 2
                elif esc == "u":
                    digits = text[pos + 2 : pos + 6]
                    if len(digits) != 4 or any(d not in "0123456789abcdef" for d in digits):
                        raise _Bad("bad \\u escape")
                    code = int(digits, 16)
                    if code >= 0x20 or code in _SHORT_CODES:
                        raise _Bad("escape that a canonical encoder never writes")
                    out.append(chr(code))
                    pos += 6
                else:
                    raise _Bad("bad escape")
            elif ord(ch) < 0x20:
                raise _Bad("raw control character")
            else:
                out.append(ch)
                pos += 1

    def value(depth: int) -> Any:
        nonlocal pos
        if depth > MAX_DEPTH:
            raise _Bad("too deep")
        for literal, result in (("null", None), ("true", True), ("false", False)):
            if text.startswith(literal, pos):
                pos += len(literal)
                return result
        ch = text[pos : pos + 1]
        if ch == '"':
            return string()
        if ch == "-" or (ch and ch in "0123456789"):
            start = pos
            if ch == "-":
                pos += 1
            digits_from = pos
            while pos < len(text) and text[pos] in "0123456789" and pos - digits_from < 17:
                pos += 1
            digits = text[digits_from:pos]
            if not digits or (digits[0] == "0" and (len(digits) > 1 or ch == "-")):
                raise _Bad("not a canonical integer")
            number = int(text[start:pos])
            if abs(number) > MAX_SAFE_INT:
                raise _Bad("integer out of range")
            return number
        if ch == "[":
            pos += 1
            items: list[Any] = []
            if text[pos : pos + 1] == "]":
                pos += 1
                return items
            while True:
                items.append(value(depth + 1))
                sep = text[pos : pos + 1]
                pos += 1
                if sep == "]":
                    return items
                if sep != ",":
                    raise _Bad("bad array")
        if ch == "{":
            pos += 1
            obj: dict[str, Any] = {}
            if text[pos : pos + 1] == "}":
                pos += 1
                return obj
            previous: Optional[str] = None
            while True:
                if text[pos : pos + 1] != '"':
                    raise _Bad("object key expected")
                key = string()
                if not key or any(not 0x20 <= ord(c) <= 0x7E for c in key):
                    raise _Bad("key is not printable ASCII")
                if previous is not None and not previous < key:
                    raise _Bad("keys not strictly increasing")
                previous = key
                if text[pos : pos + 1] != ":":
                    raise _Bad("colon expected")
                pos += 1
                obj[key] = value(depth + 1)
                sep = text[pos : pos + 1]
                pos += 1
                if sep == "}":
                    return obj
                if sep != ",":
                    raise _Bad("bad object")
        raise _Bad("unexpected token")

    result = value(0)
    if pos != len(text):
        raise _Bad("trailing data")
    return result


def _ref_canonical_bytes(obj: Any) -> bytes:
    """A hand-written canonical serialiser (no ``json`` module)."""
    if obj is None:
        return b"null"
    if obj is True:
        return b"true"
    if obj is False:
        return b"false"
    if isinstance(obj, int):
        return str(obj).encode()
    if isinstance(obj, str):
        out = ['"']
        for ch in obj:
            code = ord(ch)
            if ch in '"\\':
                out.append("\\" + ch)
            elif code in _SHORT_CODES:
                out.append("\\" + {0x08: "b", 0x09: "t", 0x0A: "n", 0x0C: "f", 0x0D: "r"}[code])
            elif code < 0x20:
                out.append("\\u%04x" % code)
            else:
                out.append(ch)
        out.append('"')
        return "".join(out).encode("utf-8")
    if isinstance(obj, (list, tuple)):
        return b"[" + b",".join(_ref_canonical_bytes(item) for item in obj) + b"]"
    assert isinstance(obj, dict)
    return b"{" + b",".join(
        _ref_canonical_bytes(key) + b":" + _ref_canonical_bytes(obj[key]) for key in sorted(obj)
    ) + b"}"


def _loads_outcome(data: bytes) -> tuple[str, Any]:
    try:
        return "ok", canonical_loads(data)
    except EncodingError:
        return "rejected", None


def _ref_outcome(data: bytes) -> tuple[str, Any]:
    try:
        return "ok", _ref_canonical_loads(data)
    except _Bad:
        return "rejected", None


# =============================================================================
# codec.py
#
# Attack classes: two byte strings for one value (escapes, whitespace, key
# order, number forms, BOM), values that hash or sign differently in another
# implementation (surrogates, floats, big integers, non-ASCII keys), resource
# exhaustion (nesting, huge numbers), hash ambiguity (how parts are split, tag
# vs data), and helpers that accept more than they say (hex).
# =============================================================================

_STRING_ATOMS = [
    "a", "b", "z", "A", " ", '"', "\\", "/", "\n", "\t", "\x00", "\x1f", "\x7f", "\x08", "\x0c", "\r", "\x0b",
    "é", "é", " ", "﻿", "￿", "￾", "\U0001f600", "0", "-", "~",
]
_KEY_ALPHABET = 'ab AZ09_"\\~!'
_MUTATION_TOKENS = [
    b" ", b"\n", b",", b":", b"[", b"]", b"{", b"}", b'"', b"\\", b"\\u0041", b"\\u000a", b"\\u001f", b"\\u001F",
    b"\\/", b"\\ud800", b"\\ud83d\\ude00", b"0", b"-", b"-0", b"00", b"1.0", b"1e3", b"NaN", b"Infinity", b"null",
    b"true", b"false", b"\xef\xbb\xbf", b"\xed\xa0\x80", b"\xc0\x80", b"\xff", b"\x00", b"\x7f",
    b"9007199254740992", b"9007199254740991", b"-9007199254740992", b'"a":1', b'"a":1,"a":2', "é".encode(),
    b"\\b", b"\\u0008", b"\\t", b"\\u0009", b"\\x41", b"'", b"+1", b"01", b".5", b"1.", b"0x10", b"1_0",
    b"\\U00000041", b"\xc2\xa0", b"\xe2\x80\xa8", "１".encode(),
]


def _random_value(rng: random.Random, depth: int = 0) -> Any:
    roll = rng.random()
    if depth > 3 or roll < 0.45:
        return rng.choice(
            [None, True, False, 0, 1, -1, MAX_SAFE_INT, -MAX_SAFE_INT, rng.randint(-(10**6), 10**6)]
            + ["".join(rng.choice(_STRING_ATOMS) for _ in range(rng.randint(0, 4))) for _ in range(3)]
        )
    if roll < 0.7:
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {
        "".join(rng.choice(_KEY_ALPHABET) for _ in range(rng.randint(1, 4))): _random_value(rng, depth + 1)
        for _ in range(rng.randint(0, 3))
    }


def _mutate(rng: random.Random, data: bytes) -> bytes:
    out = bytearray(data)
    for _ in range(rng.randint(1, 2)):
        op, at = rng.randint(0, 4), rng.randint(0, len(out))
        if op == 0 and out:
            del out[min(at, len(out) - 1)]
        elif op == 1:
            out[at:at] = rng.choice(_MUTATION_TOKENS)
        elif op == 2 and out:
            out[min(at, len(out) - 1)] ^= 1 << rng.randint(0, 7)
        elif op == 3 and out:
            other = rng.randint(0, len(out))
            lo, hi = min(at, other), max(at, other)
            out[lo:hi] = out[lo:hi][::-1]
        elif op == 4 and out:
            out[at:at] = out[at : at + rng.randint(1, 6)]
    return bytes(out)


def test_codec_encoder_matches_a_hand_written_serialiser():
    rng = random.Random(1)
    for _ in range(1500):
        value = _random_value(rng)
        assert canonical_bytes(value) == _ref_canonical_bytes(value)


def test_codec_decoder_agrees_with_an_independent_strict_parser_on_mutated_input():
    """One byte string per value: whatever ``canonical_loads`` accepts, a parser that
    was written to accept only canonical bytes accepts too, with the same value."""
    rng = random.Random(2)
    accepted = rejected = 0
    for _ in range(1500):
        value = _random_value(rng)
        encoded = canonical_bytes(value)
        assert canonical_loads(encoded) == value == _ref_canonical_loads(encoded)
        for _ in range(8):
            mutant = _mutate(rng, encoded)
            ours, reference = _loads_outcome(mutant), _ref_outcome(mutant)
            assert ours[0] == reference[0], mutant
            if ours[0] == "ok":
                accepted += 1
                # same value, same types (True is not 1), and it re-encodes to itself
                assert repr(ours[1]) == repr(reference[1]) and canonical_bytes(ours[1]) == mutant
            else:
                rejected += 1
    assert accepted > 1000 and rejected > 5000  # both outcomes are well exercised


NON_CANONICAL = {
    "space after colon": b'{"a": 1}',
    "leading space": b' {"a":1}',
    "trailing space": b'{"a":1} ',
    "trailing newline": b'{"a":1}\n',
    "trailing byte": b'{"a":1}x',
    "trailing NUL": b'{"a":1}\x00',
    "two values": b"1 2",
    "empty input": b"",
    "only whitespace": b" ",
    "keys out of order": b'{"b":1,"a":2}',
    "duplicate key": b'{"a":1,"a":1}',
    "duplicate key spelled with an escape": b'{"a":1,"\\u0061":2}',
    "escaped letter": b'["\\u0041"]',
    "escaped slash": b'["\\/"]',
    "escaped DEL": b'["\\u007f"]',
    "long form of newline": b'["\\u000a"]',
    "long form of backspace": b'["\\u0008"]',
    "upper-case escape digits": b'["\\u001F"]',
    "surrogate pair escapes": b'["\\ud83d\\ude00"]',
    "lone surrogate escape": b'["\\ud800"]',
    "lone low surrogate escape": b'["\\udc00"]',
    "CESU-8 surrogate bytes": b'["\xed\xa0\x80"]',
    "overlong UTF-8": b'["\xc0\x80"]',
    "invalid UTF-8": b"\xff",
    "truncated UTF-8": b'["\xe2\x82"]',
    "UTF-8 byte order mark": b'\xef\xbb\xbf{"a":1}',
    "UTF-16": '{"a":1}'.encode("utf-16"),
    "raw control character": b'["\x01"]',
    "raw NUL": b'["\x00"]',
    "raw newline in a string": b'["\n"]',
    "minus zero": b"-0",
    "minus zero in an object": b'{"a":-0}',
    "leading zero": b"01",
    "plus sign": b"+1",
    "float": b"1.0",
    "float with exponent": b"1e2",
    "float with capital exponent": b"1E2",
    "float that overflows": b"1e400",
    "negative exponent": b"1e-2",
    "NaN": b"NaN",
    "Infinity": b"Infinity",
    "-Infinity": b"-Infinity",
    "2**53": b"9007199254740992",
    "-(2**53)": b"-9007199254740992",
    "a 30-digit integer": b"1" * 30,
    "a 4300-digit integer": b"1" * 4300,
    "an integer too long for int()": b"1" * 5000,
    "hex integer": b"0x10",
    "non-ASCII digit": "１".encode(),
    "empty key": b'{"":1}',
    "non-ASCII key (NFC)": '{"é":1}'.encode(),
    "non-ASCII key (NFD)": '{"é":1}'.encode(),
    "key with DEL": b'{"a\x7fb":1}',
    "key with an escaped control character": b'{"a\\nb":1}',
    "single quotes": b"{'a':1}",
    "unquoted key": b"{a:1}",
    "trailing comma in array": b"[1,]",
    "trailing comma in object": b'{"a":1,}',
    "comment": b"[1]//x",
    "Python literal": b"True",
    "unterminated array": b"[",
    "unterminated string": b'"abc',
    "unterminated object": b'{"a":',
}


@pytest.mark.parametrize("name", sorted(NON_CANONICAL))
def test_codec_rejects_every_non_canonical_form(name):
    data = NON_CANONICAL[name]
    with pytest.raises(EncodingError):
        canonical_loads(data)
    with pytest.raises(_Bad):  # and the reference agrees that it is not canonical
        _ref_canonical_loads(data)


@pytest.mark.parametrize(
    "value",
    [
        0, -1, MAX_SAFE_INT, -MAX_SAFE_INT, True, False, None, "", [], {}, [[]], {"a": {}},
        "\x00", "\x1f", "\x7f", "  ", "﻿", "￿", "￾", "\U0010ffff", "\U0001f600",
        "é", "é", "a/b", 'quote " and \\ backslash', "\b\f\n\r\t",
        {"a b": 1, 'a"b': 2, "a\\b": 3, "~": 4, " ": 5},
    ],
)
def test_codec_accepts_exactly_one_encoding_of_unusual_values(value):
    encoded = canonical_bytes(value)
    assert encoded == _ref_canonical_bytes(value)
    decoded = canonical_loads(encoded)
    assert decoded == value and type(decoded) is type(value)
    assert canonical_bytes(decoded) == encoded


def test_codec_visually_equal_strings_are_different_values_and_never_keys():
    """NFC and NFD spellings of one glyph: distinct as values (different bytes,
    different hashes), and neither can be an object key, so two keys can never
    look the same on screen."""
    nfc, nfd = "é", "é"
    assert canonical_bytes(nfc) != canonical_bytes(nfd)
    assert hash_obj("t", nfc) != hash_obj("t", nfd)
    assert canonical_loads(canonical_bytes([nfc, nfd])) == [nfc, nfd]
    for key in (nfc, nfd, "а", "a​", "ａ"):  # Cyrillic a, zero-width space, full-width a
        with pytest.raises(EncodingError):
            canonical_bytes({key: 1})
        with pytest.raises(EncodingError):
            canonical_loads(b'{"' + key.encode() + b'":1}')


def test_codec_key_order_is_plain_byte_order():
    """Keys are ASCII, so code point order, UTF-8 byte order and UTF-16 order (what a
    JavaScript sort gives) are the same order."""
    keys = ["a", "B", "_", "a ", "a!", "aa", "Z", "0", "~", " ", "a\\", 'a"']
    encoded = canonical_bytes({key: 0 for key in keys})
    assert list(canonical_loads(encoded)) == sorted(keys) == sorted(keys, key=lambda k: k.encode("utf-16-be"))
    assert sorted(keys) == sorted(keys, key=lambda k: k.encode("utf-8"))


def test_codec_depth_limit_is_the_same_for_encoding_and_decoding():
    for depth in (1, MAX_DEPTH, MAX_DEPTH + 1):
        nested: Any = []
        for _ in range(depth - 1):
            nested = [nested]
        text = b"[" * depth + b"]" * depth
        assert canonical_bytes(nested) == text and canonical_loads(text) == nested
        as_dicts = b'{"a":' * depth + b"0" + b"}" * depth
        if depth <= MAX_DEPTH:
            assert canonical_bytes(canonical_loads(as_dicts)) == as_dicts
    too_deep = b"[" * (MAX_DEPTH + 2) + b"]" * (MAX_DEPTH + 2)
    with pytest.raises(EncodingError):
        canonical_loads(too_deep)
    nested = []
    for _ in range(MAX_DEPTH + 1):
        nested = [nested]
    with pytest.raises(EncodingError):
        canonical_bytes(nested)
    cyclic: list[Any] = []
    cyclic.append(cyclic)
    with pytest.raises(EncodingError):
        canonical_bytes(cyclic)


@pytest.mark.parametrize("opener", [b"[", b'{"a":', b'[{"a":'])
def test_codec_hostile_nesting_is_refused_quickly_and_cleanly(opener):
    """A megabyte of brackets must be an EncodingError, not a RecursionError, a crash
    or a long computation."""
    with pytest.raises(EncodingError):
        canonical_loads(opener * 300_000)
    with pytest.raises(EncodingError):
        canonical_loads(opener * 5_000 + b"0")


def test_codec_decoder_raises_only_encoding_error_on_arbitrary_bytes():
    rng = random.Random(3)
    alphabet = b'[]{}",:\\-0123456789.eEtrufalsn \n\xc3\xa9\xed\xa0\x80\xff\x00'
    for _ in range(4000):
        junk = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        ours, reference = _loads_outcome(junk), _ref_outcome(junk)  # anything else would propagate
        assert ours[0] == reference[0], junk
    for not_bytes in ("{}", None, 5, memoryview(b"{}"), [b"{}"]):
        with pytest.raises(EncodingError):
            canonical_loads(not_bytes)  # type: ignore[arg-type]
    assert canonical_loads(bytearray(b'{"a":1}')) == {"a": 1}


def test_codec_size_limit_is_checked_before_parsing(monkeypatch):
    def no_parse(*args, **kwargs):
        raise AssertionError("oversized input must be refused before the parser runs")

    data = b'"' + b"a" * 100 + b'"'
    assert canonical_loads(data, max_bytes=len(data)) == "a" * 100
    monkeypatch.setattr(codec.json, "loads", no_parse)
    with pytest.raises(EncodingError):
        canonical_loads(data, max_bytes=len(data) - 1)


def test_codec_encoder_refuses_values_another_implementation_could_read_differently():
    class Colour(enum.Enum):
        RED = 1

    for bad in (
        1.0, -0.0, float("inf"), 2**53, -(2**53), b"x", bytearray(b"x"), {1: 1}, {None: 1}, {True: 1}, {"": 1},
        {"kéy": 1}, {"tab\t": 1}, {"a": 1.5}, [float("nan")], "\ud800", ["\udfff"], {"a": "\ud800"},
        {1, 2}, frozenset(), Colour.RED, object(), range(3), complex(1, 0), (1, 2.5),
    ):
        with pytest.raises(EncodingError):
            canonical_bytes(bad)


def test_codec_hash_obj_distinguishes_every_distinct_wire_value():
    """``hash_obj`` collides only where the encoding deliberately identifies values
    (tuple and list, key insertion order).  Nothing else that can arrive from the
    wire shares a hash."""
    values: list[Any] = [
        None, True, False, 0, 1, -1, "", "0", "1", "true", "null", "[]", "{}", [], {}, [0], [[0]], [0, 0], ["0"],
        [None], [[]], {"a": 0}, {"a": "0"}, {"a": [0]}, {"a": 0, "b": 0}, {"b": 0}, {"a": {"b": 0}}, {"a": None},
        "a", "a ", " a", "A", "é", "é", '{"a":0}', [1, [2, 3]], [[1, 2], 3], [1, 2, 3], ["1,2"],
    ]
    digests = [hash_obj("review", value) for value in values]
    assert len(set(digests)) == len(values)
    assert hash_obj("review", (1, 2)) == hash_obj("review", [1, 2])  # by design: one wire form
    assert hash_obj("review", {"a": 1, "b": 2}) == hash_obj("review", {"b": 2, "a": 1})
    assert hash_obj("review", 1) != hash_obj("review", True) != hash_obj("review", "true")
    assert hash_obj("review", [1]) != hash_obj("other", [1])
    assert hash_obj("review", {"a": 1}) == _ref_tagged_hash("review", b'{"a":1}')


def test_codec_tagged_hash_matches_the_specification_and_is_injective():
    """``tagged_hash`` is SHA-256 of an injective encoding of (tag digest, parts).

    Injectivity is checked exhaustively on a small domain for the *preimage*
    (a collision there would be a collision by construction), and the module
    is checked against that preimage."""
    alphabet = [b"", b"\x00", b"\x01", b"\x00\x00", b"\x00\x01", b"a", b"aa", (1).to_bytes(8, "big"), bytes(8)]
    seen: dict[bytes, tuple[bytes, ...]] = {}
    for count in range(4):
        for parts in itertools.product(alphabet, repeat=count):
            preimage = b"".join(len(p).to_bytes(8, "big") + p for p in parts)
            assert seen.setdefault(preimage, parts) == parts
    for tag, parts in [("", ()), ("a", ()), ("a", (b"",)), ("a", (b"", b"")), ("a", (b"xy",)), ("a", (b"x", b"y")),
                       ("ax", (b"y",)), ("a", (b"x" * 1000, bytearray(b"y")))]:
        assert tagged_hash(tag, *parts) == _ref_tagged_hash(tag, *parts)
    distinct = [
        tagged_hash("a"), tagged_hash("a", b""), tagged_hash("a", b"", b""), tagged_hash("a", b"xy"),
        tagged_hash("a", b"x", b"y"), tagged_hash("a", b"", b"xy"), tagged_hash("a", b"xy", b""),
        tagged_hash("ax", b"y"), tagged_hash("a", b"xy"[::-1]), tagged_hash("A", b"xy"),
        # a part that imitates the length prefix of a following part
        tagged_hash("a", b"x" + (1).to_bytes(8, "big") + b"y"),
        tagged_hash("a", (1).to_bytes(8, "big") + b"x", b"y"),
    ]
    assert len(set(distinct)) == len(distinct)
    # the tag cannot be confused with data: moving bytes between them changes the hash
    assert tagged_hash("ab", b"c") != tagged_hash("a", b"bc") != tagged_hash("abc")
    for bad in ("str", None, 5, memoryview(b"x"), [1]):
        with pytest.raises(EncodingError):
            tagged_hash("a", b"ok", bad)  # type: ignore[arg-type]


def test_codec_to_hex_refuses_everything_that_is_not_bytes():
    """``bytes(5)`` is five zero bytes and ``bytes(2**40)`` is a terabyte: a helper that
    hands its argument to ``bytes()`` turns a wrong type into wrong hex or a crash."""
    assert to_hex(b"") == "" and to_hex(b"\x00\xff") == "00ff" and to_hex(bytearray(b"\x0a")) == "0a"
    for bad in (5, 0, 2**40, True, [1, 2], (1, 2), "abcd", "", None, 1.5, {1}, memoryview(b"ab"), range(3)):
        with pytest.raises(EncodingError):
            to_hex(bad)  # type: ignore[arg-type]


def test_codec_from_hex_accepts_only_lower_case_pairs():
    assert from_hex("") == b"" and from_hex("00ff") == b"\x00\xff" and from_hex("0a", 1) == b"\n"
    rng = random.Random(4)
    for _ in range(300):
        raw = bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
        assert from_hex(to_hex(raw)) == raw and from_hex(to_hex(raw), len(raw)) == raw
        if any(c in "abcdef" for c in to_hex(raw)):
            with pytest.raises(EncodingError):
                from_hex(to_hex(raw).upper())
        with pytest.raises(EncodingError):
            from_hex(to_hex(raw), len(raw) + 1)
    for bad in ("0", "abc", "0g", "FF", "0x00", " 00", "00 ", "00\n", "0 0", "+1", "-1", "0_", "٠٠",
                "００", "éé", b"00", bytearray(b"00"), None, 0, 255, ["00"]):
        with pytest.raises(EncodingError):
            from_hex(bad)  # type: ignore[arg-type]
    for text, length in (("", 1), ("00", 0), ("00", 2), ("0000", 1)):
        with pytest.raises(EncodingError):
            from_hex(text, length)


# =============================================================================
# sigma.py
#
# Attack classes: weak Fiat-Shamir (something the verifier uses is not in the
# hash), replay under another base, key, context or proof type, degenerate
# statements and proofs (identity, equal bases, zero challenge or response),
# out-of-range and wrongly typed values, nonce reuse when the RNG repeats.
# =============================================================================

H2 = hash_to_point("review-crypto2/second-base")
H3 = hash_to_point("review-crypto2/third-base")


def _spy_on_challenge(monkeypatch) -> list[tuple[str, tuple[bytes, ...]]]:
    calls: list[tuple[str, tuple[bytes, ...]]] = []
    real = sigma.challenge

    def spy(tag: str, *parts: bytes) -> int:
        calls.append((tag, tuple(bytes(p) for p in parts)))
        return real(tag, *parts)

    monkeypatch.setattr(sigma, "challenge", spy)
    return calls


def test_sigma_schnorr_challenge_hashes_base_key_commitment_and_context(monkeypatch):
    """Fails if any part of the statement is dropped from the hash, on either side."""
    calls = _spy_on_challenge(monkeypatch)
    x = random_scalar()
    for base in (G, H2):
        y = base * x
        proof = schnorr_prove(x, b"the context", base=base)
        commitment = base * proof.s - y * proof.c
        expected = ("schnorr", (base.to_bytes(), y.to_bytes(), commitment.to_bytes(), b"the context"))
        assert calls == [expected]
        assert schnorr_verify(y, proof, b"the context", base=base)
        assert calls == [expected, expected]
        calls.clear()


def test_sigma_dleq_challenge_hashes_both_bases_both_keys_both_commitments_and_context(monkeypatch):
    calls = _spy_on_challenge(monkeypatch)
    x = random_scalar()
    y1, y2 = H2 * x, H3 * x
    proof = dleq_prove(x, H2, H3, b"ctx")
    r1, r2 = H2 * proof.s - y1 * proof.c, H3 * proof.s - y2 * proof.c
    expected = (
        "dleq",
        (H2.to_bytes(), y1.to_bytes(), H3.to_bytes(), y2.to_bytes(), r1.to_bytes(), r2.to_bytes(), b"ctx"),
    )
    assert calls == [expected]
    assert dleq_verify(H2, y1, H3, y2, proof, b"ctx")
    assert calls == [expected, expected]


def test_sigma_challenge_and_hash_to_scalar_match_the_written_specification():
    for tag, parts in [("schnorr", (b"a", b"bc")), ("dleq", ()), ("x", (b"",)), ("x", (b"", b""))]:
        assert sigma.challenge(tag, *parts) == _ref_challenge(tag, *parts)
        assert hash_to_scalar(tag, *parts) == _ref_hash_to_scalar(tag, *parts)
    # the two proof types can never share a challenge, and neither can a nonce and a challenge
    assert sigma.challenge("schnorr", b"p") != sigma.challenge("dleq", b"p")
    assert sigma.challenge("schnorr", b"p") != _ref_hash_to_scalar("medivote/nonce/schnorr", b"p")


def test_sigma_schnorr_agrees_with_a_reference_verifier_and_prover():
    """Differential test on textbook affine arithmetic: honest proofs, every kind of
    tampering, and proofs made by the reference prover with a nonce chosen here."""
    rng = random.Random(11)
    for base in (G, H2):
        x = rng.randrange(1, N)
        y = base * x
        proof = schnorr_prove(x, b"ctx", base=base)
        cases = [
            (y, proof.c, proof.s, b"ctx", base),
            (y, proof.c, (proof.s + 1) % N, b"ctx", base),
            (y, (proof.c + 1) % N, proof.s, b"ctx", base),
            (y, proof.c, proof.s, b"ctx2", base),
            (y + base, proof.c, proof.s, b"ctx", base),
            (y, proof.c, proof.s, b"ctx", H3),
            (-y, proof.c, proof.s, b"ctx", base),
            (y, (N - proof.c) % N, proof.s, b"ctx", base),
            (y, proof.c, (N - proof.s) % N, b"ctx", base),
        ]
        results = []
        for key, c, s, context, used_base in cases:
            ours = schnorr_verify(key, SigmaProof(c, s), context, base=used_base)
            assert ours == _ref_schnorr_verify(_ref(key), c, s, context, _ref(used_base))
            results.append(ours)
        assert results == [True] + [False] * (len(cases) - 1)
        c, s = _ref_schnorr_prove(x, rng.randrange(1, N), b"made by the reference", _ref(base))
        assert schnorr_verify(y, SigmaProof(c, s), b"made by the reference", base=base)


def test_sigma_dleq_agrees_with_a_reference_verifier():
    rng = random.Random(12)
    x = rng.randrange(1, N)
    y1, y2 = G * x, H2 * x
    proof = dleq_prove(x, G, H2, b"ctx")
    cases = [
        (G, y1, H2, y2, proof.c, proof.s, b"ctx"),
        (G, y1, H2, y2, proof.c, (proof.s + 1) % N, b"ctx"),
        (G, y1, H2, y2, (proof.c + 1) % N, proof.s, b"ctx"),
        (G, y1, H2, y2, proof.c, proof.s, b"ctx2"),
        (G, y1, H2, y2 + H2, proof.c, proof.s, b"ctx"),
        (G, y1 + G, H2, y2, proof.c, proof.s, b"ctx"),
        (H2, y2, G, y1, proof.c, proof.s, b"ctx"),  # the same facts, stated in the other order
        (G, y1, H3, H3 * x, proof.c, proof.s, b"ctx"),  # the same secret under another second base
    ]
    results = []
    for b1, k1, b2, k2, c, s, context in cases:
        ours = dleq_verify(b1, k1, b2, k2, SigmaProof(c, s), context)
        assert ours == _ref_dleq_verify(_ref(b1), _ref(k1), _ref(b2), _ref(k2), c, s, context)
        results.append(ours)
    assert results == [True] + [False] * (len(cases) - 1)


def test_sigma_a_proof_of_one_type_is_never_accepted_as_the_other():
    x = random_scalar()
    schnorr = schnorr_prove(x, b"ctx")
    dleq = dleq_prove(x, G, G, b"ctx")  # degenerate DLEQ with equal bases: same witness, same key
    assert dleq_verify(G, G * x, G, G * x, dleq, b"ctx")
    assert not schnorr_verify(G * x, dleq, b"ctx")
    assert not dleq_verify(G, G * x, G, G * x, schnorr, b"ctx")


def test_sigma_degenerate_statements():
    x = random_scalar()
    # y == base (the witness is 1) is an ordinary statement
    assert schnorr_verify(G, schnorr_prove(1, b"c"), b"c")
    assert schnorr_verify(H2, schnorr_prove(1, b"c", base=H2), b"c", base=H2)
    # equal bases: provable exactly when the two keys are equal too
    proof = dleq_prove(x, H2, H2, b"c")
    assert dleq_verify(H2, H2 * x, H2, H2 * x, proof, b"c")
    assert not dleq_verify(H2, H2 * x, H2, H2 * (x + 1), proof, b"c")
    # a base that is the other base's key, and keys that are bases
    assert dleq_verify(G, G * x, G * x, G * (x * x % N), dleq_prove(x, G, G * x, b"c"), b"c")
    # the identity anywhere makes the statement unusable: prove raises, verify says no
    good = schnorr_prove(x, b"c")
    assert not schnorr_verify(INFINITY, good, b"c")
    assert not schnorr_verify(G * x, good, b"c", base=INFINITY)
    with pytest.raises(CryptoError):
        schnorr_prove(x, b"c", base=INFINITY)
    good = dleq_prove(x, G, H2, b"c")
    for position in range(4):
        statement = [G, G * x, H2, H2 * x]
        statement[position] = INFINITY
        assert not dleq_verify(*statement, good, b"c")
    for b1, b2 in ((INFINITY, H2), (G, INFINITY), (INFINITY, INFINITY)):
        with pytest.raises(CryptoError):
            dleq_prove(x, b1, b2, b"c")
    for zero in (0, N, 2 * N, -N):
        with pytest.raises(CryptoError):
            schnorr_prove(zero, b"c")
        with pytest.raises(CryptoError):
            dleq_prove(zero, G, H2, b"c")


def test_sigma_degenerate_proofs_are_rejected_without_raising():
    """Zero challenge, zero response, and the proofs whose recomputed commitment is
    the identity (s = c*x): the last is what an unchecked verifier would try to
    encode and crash on."""
    x = random_scalar()
    y = G * x
    for c, s in [(0, 0), (0, 1), (1, 0), (0, x), (1, x), (5, 5 * x % N), (N - 1, (N - 1) * x % N)]:
        assert schnorr_verify(y, SigmaProof(c, s), b"c") is False
        assert dleq_verify(G, y, H2, H2 * x, SigmaProof(c, s), b"c") is False
    # the first commitment is the identity, the second is not
    assert dleq_verify(G, y, H2, H2 * (x + 1), SigmaProof(7, 7 * x % N), b"c") is False
    assert dleq_verify(G, G * (x + 1), H2, H2 * x, SigmaProof(7, 7 * x % N), b"c") is False


def test_sigma_out_of_range_and_wrongly_typed_proofs_are_rejected_without_raising():
    x = random_scalar()
    y = G * x
    good = schnorr_prove(x, b"c")
    equal_mod_n = [
        SigmaProof(good.c + N, good.s), SigmaProof(good.c, good.s + N), SigmaProof(good.c - N, good.s),
        SigmaProof(good.c, good.s - N), SigmaProof(good.c + N, good.s + N),
    ]
    wrong_type = [
        None, (good.c, good.s), good.to_dict(), SigmaProof(float(good.c), good.s),  # type: ignore[arg-type]
        SigmaProof(str(good.c), good.s), SigmaProof(good.c, None),  # type: ignore[arg-type]
        SigmaProof(True, good.s), SigmaProof(good.c, False), SigmaProof(2**4000, 1), SigmaProof(1, -(2**4000)),
        SigmaProof(good.c.to_bytes(32, "big"), good.s),  # type: ignore[arg-type]
    ]
    for bad in equal_mod_n + wrong_type:
        assert schnorr_verify(y, bad, b"c") is False  # type: ignore[arg-type]
        assert dleq_verify(G, y, H2, H2 * x, bad, b"c") is False  # type: ignore[arg-type]
    for not_a_point in (None, y.to_bytes(), y.to_hex(), (y.x, y.y), 5):
        assert schnorr_verify(not_a_point, good, b"c") is False  # type: ignore[arg-type]
        assert schnorr_verify(y, good, b"c", base=not_a_point) is False  # type: ignore[arg-type]
        assert dleq_verify(G, y, not_a_point, y, good, b"c") is False  # type: ignore[arg-type]


def test_sigma_verifiers_say_no_to_a_context_that_is_not_bytes():
    """Verification returns False for anything invalid; it must not raise because a
    caller (or a decoded message) supplied a string where bytes were expected."""
    x = random_scalar()
    schnorr, dleq = schnorr_prove(x, b"ctx"), dleq_prove(x, G, H2, b"ctx")
    for bad in ("ctx", None, 5, memoryview(b"ctx"), [b"ctx"]):
        assert schnorr_verify(G * x, schnorr, bad) is False  # type: ignore[arg-type]
        assert dleq_verify(G, G * x, H2, H2 * x, dleq, bad) is False  # type: ignore[arg-type]
    assert schnorr_verify(G * x, schnorr, bytearray(b"ctx")) is True
    assert dleq_verify(G, G * x, H2, H2 * x, dleq, bytearray(b"ctx")) is True


def test_sigma_provers_refuse_a_witness_or_context_of_the_wrong_type():
    for bad_witness in (True, False, 1.5, "5", None, b"\x05", [5]):
        with pytest.raises(CryptoError):
            schnorr_prove(bad_witness, b"ctx")  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            dleq_prove(bad_witness, G, H2, b"ctx")  # type: ignore[arg-type]
    for bad_context in ("ctx", None, 5, memoryview(b"ctx")):
        with pytest.raises(CryptoError):
            schnorr_prove(5, bad_context)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            dleq_prove(5, G, H2, bad_context)  # type: ignore[arg-type]
    # witnesses are taken modulo N: the same statement, a valid proof
    assert schnorr_verify(G * 5, schnorr_prove(N + 5, b"ctx"), b"ctx")
    assert schnorr_verify(G * (N - 5), schnorr_prove(-5, b"ctx"), b"ctx")


def test_sigma_proof_encoding_has_exactly_one_form():
    proof = schnorr_prove(random_scalar(), b"c")
    obj = proof.to_dict()
    assert set(obj) == {"c", "s"} and all(len(v) == 64 and v == v.lower() for v in obj.values())
    assert SigmaProof.from_dict(obj) == proof
    assert SigmaProof.from_dict(canonical_loads(canonical_bytes(obj))) == proof
    n_hex, zero = N.to_bytes(32, "big").hex(), "00" * 32
    assert SigmaProof.from_dict({"c": zero, "s": zero}) == SigmaProof(0, 0)  # decodes, never verifies
    for field in ("c", "s"):
        value = obj[field]
        variants = [
            value.upper() if value != value.upper() else None, value[:-2], value + "00", "00" + value, " " + value[1:],
            "0x" + value[2:], value[:-1] + "g", n_hex, "ff" * 32, int(value, 16), bytes.fromhex(value), None, [value],
        ]
        for variant in variants:
            if variant is None and field == "c":
                continue
            with pytest.raises(CryptoError):
                SigmaProof.from_dict({**obj, field: variant})
    for shape in (None, [], "proof", 5, {}, {"c": obj["c"]}, {**obj, "r": obj["s"]}, {"C": obj["c"], "S": obj["s"]},
                  list(obj.items())):
        with pytest.raises(CryptoError):
            SigmaProof.from_dict(shape)
    for unencodable in (SigmaProof(N, 1), SigmaProof(1, N), SigmaProof(-1, 1), SigmaProof(True, 1)):
        with pytest.raises(CryptoError):
            unencodable.to_dict()


def _stuck_rng(monkeypatch) -> None:
    """The operating system keeps returning the same 'random' bytes."""
    monkeypatch.setattr(sigma.secrets, "token_bytes", lambda n: bytes(n))


def test_sigma_nonce_derivation_matches_its_description_and_separates_every_input(monkeypatch):
    live = {sigma.derive_nonce(7, "t", b"p") for _ in range(20)}
    assert len(live) == 20 and all(0 < k < N for k in live)  # fresh randomness goes in
    _stuck_rng(monkeypatch)
    base = sigma.derive_nonce(7, "t", b"ab", b"c")
    assert base == sigma.derive_nonce(7, "t", b"ab", b"c") == sigma.derive_nonce(7 + N, "t", b"ab", b"c")
    assert base == _ref_hash_to_scalar("medivote/nonce/t", (7).to_bytes(32, "big"), bytes(32), b"ab", b"c")
    others = [
        sigma.derive_nonce(8, "t", b"ab", b"c"),  # another secret
        sigma.derive_nonce(7, "u", b"ab", b"c"),  # another proof type
        sigma.derive_nonce(7, "t", b"a", b"bc"),  # the same bytes split differently
        sigma.derive_nonce(7, "t", b"abc"),
        sigma.derive_nonce(7, "t", b"ab", b"c", b""),
        sigma.derive_nonce(7, "t", b"ab"),
        sigma.derive_nonce(7, "t"),
        sigma.derive_nonce(7, "t", b"ab", b"d"),
        sigma.challenge("t", (7).to_bytes(32, "big"), bytes(32), b"ab", b"c"),  # a challenge over the same bytes
    ]
    assert len({base, *others}) == len(others) + 1


def test_sigma_a_repeating_rng_never_gives_one_nonce_with_two_challenges(monkeypatch):
    """Two proofs that share a nonce but not a challenge reveal the witness:
    x = (s1 - s2) / (c1 - c2).  With the RNG stuck, every pair of proofs here is
    either byte-for-byte identical or uses a different nonce."""
    _stuck_rng(monkeypatch)
    x, other = random_scalar(), random_scalar()
    proofs = [
        (x, schnorr_prove(x, b"ctx")),
        (x, schnorr_prove(x, b"ctx")),  # exact repeat: the same proof again
        (x, schnorr_prove(x, b"ctx2")),
        (x, schnorr_prove(x, b"")),
        (x, schnorr_prove(x, b"ctx", base=H2)),
        (other, schnorr_prove(other, b"ctx")),
        (x, dleq_prove(x, G, H2, b"ctx")),
        (x, dleq_prove(x, G, H2, b"ctx")),
        (x, dleq_prove(x, G, H2, b"ctx2")),
        (x, dleq_prove(x, G, H3, b"ctx")),
        (x, dleq_prove(x, H2, G, b"ctx")),
        (x, dleq_prove(x, G, G, b"ctx")),
        (other, dleq_prove(other, G, H2, b"ctx")),
    ]
    assert proofs[0][1] == proofs[1][1] and proofs[6][1] == proofs[7][1]
    nonces = [(proof.s - proof.c * secret) % N for secret, proof in proofs]
    for (i, (_, first)), (j, (_, second)) in itertools.combinations(enumerate(proofs), 2):
        if nonces[i] == nonces[j]:
            assert first == second, (i, j)
    assert len(set(nonces)) == len(proofs) - 2


# =============================================================================
# sigs.py
#
# Attack classes: public keys for which anyone can sign (small order), in every
# encoding OpenSSL decodes (y >= p, the sign bit on x = 0); signature
# malleability (S + L, non-canonical R, torsion added to R); what the signer
# can vary; domain separation; hostile types.
# =============================================================================

_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, -1, _ED_P) % _ED_P
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)
_EdPoint = tuple[int, int]
_ED_ZERO: _EdPoint = (0, 1)


def _ed_add(a: _EdPoint, b: _EdPoint) -> _EdPoint:
    """The complete twisted Edwards addition law, straight from the definition."""
    (x1, y1), (x2, y2) = a, b
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, -1, _ED_P) % _ED_P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, -1, _ED_P) % _ED_P
    return (x3, y3)


def _ed_mul(k: int, point: _EdPoint) -> _EdPoint:
    acc = _ED_ZERO
    while k:
        if k & 1:
            acc = _ed_add(acc, point)
        point = _ed_add(point, point)
        k >>= 1
    return acc


def _ed_x(y: int, sign: int) -> Optional[int]:
    """The x coordinate with the given low bit for ``y``, or None if y is not on the curve."""
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P:
        x = x * _ED_SQRT_M1 % _ED_P
    if (x * x - xx) % _ED_P:
        return None
    if x & 1 != sign:
        x = (_ED_P - x) % _ED_P
    return x


def _ed_enc(point: _EdPoint) -> bytes:
    return (point[1] | ((point[0] & 1) << 255)).to_bytes(32, "little")


_ED_BY = 4 * pow(5, -1, _ED_P) % _ED_P
_ED_BX = _ed_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_B: _EdPoint = (_ED_BX, _ED_BY)


def _ed_torsion() -> list[_EdPoint]:
    """All eight points of small order, found by multiplying curve points by the
    prime group order L (independent of the closed formulas in sigs.py)."""
    rng = random.Random(25519)
    found: set[_EdPoint] = set()
    while len(found) < 8:
        y = rng.randrange(_ED_P)
        x = _ed_x(y, rng.randrange(2))
        if x is not None:
            found.add(_ed_mul(_ED_L, (x, y)))
    return sorted(found)


_ED_TORSION = _ed_torsion()


def _ed_all_encodings(point: _EdPoint) -> list[bytes]:
    """Every 32-byte string that decodes to ``point`` when y is reduced modulo p and
    the sign bit is ignored for x = 0, as lenient decoders do."""
    x, y = point
    out = []
    for candidate in (y, y + _ED_P):
        if candidate < 2**255:
            signs = (0, 1) if x == 0 else (x & 1,)
            out.extend((candidate | (sign << 255)).to_bytes(32, "little") for sign in signs)
    return out


def _openssl_accepts(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _ed_secret_scalar(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, digest[32:]


def _ed_hash(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % _ED_L


def _signed_digest(tag: str, message: bytes) -> bytes:
    return _ref_tagged_hash("medivote/sig/" + tag, message)


def test_sigs_small_order_list_is_exactly_the_torsion_subgroup():
    assert len(_ED_TORSION) == 8 and _ED_ZERO in _ED_TORSION
    for point in _ED_TORSION:
        assert _ed_mul(8, point) == _ED_ZERO
    orders = sorted(next(k for k in (1, 2, 4, 8) if _ed_mul(k, p) == _ED_ZERO) for p in _ED_TORSION)
    assert orders == [1, 2, 4, 4, 8, 8, 8, 8]
    assert {point[1] for point in _ED_TORSION} == set(sigs._ED_SMALL_ORDER_Y)
    encodings = {enc for point in _ED_TORSION for enc in _ed_all_encodings(point)}
    assert len(encodings) == 14  # 8 canonical + 2 with the sign bit on x = 0 + 4 with y >= p
    assert all(sigs.is_weak_public_key(enc) for enc in encodings)
    assert all(sigs.is_weak_public_key(bytearray(enc)) for enc in encodings)
    # nothing else is flagged: honest keys, the base point, and y values next to the weak ones
    assert not sigs.is_weak_public_key(_ed_enc(_ED_B))
    for _ in range(50):
        assert not sigs.is_weak_public_key(sigs.SigningKey.generate().public_key)
    for y in sorted(sigs._ED_SMALL_ORDER_Y):
        for neighbour in ((y + 1) % _ED_P, (y - 1) % _ED_P):
            if neighbour not in sigs._ED_SMALL_ORDER_Y:
                assert not sigs.is_weak_public_key(neighbour.to_bytes(32, "little"))
    for not_a_key in (None, "00" * 32, bytes(31), bytes(33), 0, [0] * 32):
        assert sigs.is_weak_public_key(not_a_key) is False


def test_sigs_forgeries_under_small_order_keys_fool_openssl_but_not_verify(monkeypatch):
    """For every encoding of every small-order point: a signature made without any
    secret that OpenSSL itself accepts.  ``sigs.verify`` must refuse all of them,
    and it is the weak-key check, nothing else, that does."""
    canonical_r = [_ed_enc(point) for point in _ED_TORSION]
    forgeries = []
    for key_point in _ED_TORSION:
        for key in _ed_all_encodings(key_point):
            found = None
            for counter in range(400):
                message = b"forged message %d" % counter
                digest = _signed_digest("review", message)
                for r_point, r_bytes in zip(_ED_TORSION, canonical_r):
                    k = _ed_hash(r_bytes, key, digest)
                    if _ed_add(r_point, _ed_mul(k % 8, key_point)) == _ED_ZERO:  # [0]B == R + [k]A
                        found = (key, message, digest, r_bytes + bytes(32))
                        break
                if found:
                    break
            assert found is not None
            forgeries.append(found)
    assert len(forgeries) == 14
    for key, message, digest, signature in forgeries:
        assert _openssl_accepts(key, digest, signature)  # the hazard is real with this OpenSSL
        assert sigs.verify(key, "review", message, signature) is False
    monkeypatch.setattr(sigs, "is_weak_public_key", lambda key: False)
    assert all(sigs.verify(key, "review", message, signature) for key, message, _, signature in forgeries)


def test_sigs_what_is_signed_is_plain_ed25519_over_the_tagged_hash():
    """RFC 8032 signing written out with the reference arithmetic gives the same 64
    bytes: pins the tag construction and shows honest signing is deterministic."""
    seed = bytes(range(32))
    key = sigs.SigningKey(seed)
    a, prefix = _ed_secret_scalar(seed)
    assert key.public_key == _ed_enc(_ed_mul(a, _ED_B))
    digest = _signed_digest("chain/tx", b"payload")
    r = _ed_hash(prefix, digest)
    r_bytes = _ed_enc(_ed_mul(r, _ED_B))
    s = (r + _ed_hash(r_bytes, key.public_key, digest) * a) % _ED_L
    assert key.sign("chain/tx", b"payload") == r_bytes + s.to_bytes(32, "little")
    assert key.sign("chain/tx", b"payload") == key.sign("chain/tx", bytearray(b"payload"))
    assert sigs.verify(key.public_key, "chain/tx", b"payload", key.sign("chain/tx", b"payload"))
    # the tag is part of what is signed, and tag/message boundaries cannot be shifted
    assert key.sign("chain/tx", b"payload") != key.sign("chain/t", b"xpayload")
    assert not sigs.verify(key.public_key, "chain/t", b"xpayload", key.sign("chain/tx", b"payload"))
    assert not sigs.verify(key.public_key, "chain/tx/", b"payload", key.sign("chain/tx", b"payload"))


def test_sigs_third_parties_cannot_alter_a_signature():
    """Pinned behaviour of the installed OpenSSL, which consensus depends on: S must
    be below L, R must be canonically encoded, verification is cofactorless.  If
    this test fails after an upgrade, signatures that one node accepts another may
    reject: stop and re-read the module notes."""
    seed = secrets.token_bytes(32)
    key = sigs.SigningKey(seed)
    a, _ = _ed_secret_scalar(seed)
    signature = key.sign("t", b"m")
    r_bytes, s = signature[:32], int.from_bytes(signature[32:], "little")
    assert sigs.verify(key.public_key, "t", b"m", signature)
    for multiple in range(1, 16):  # every S + kL that still fits in 32 bytes
        if s + multiple * _ED_L < 2**256:
            assert not sigs.verify(key.public_key, "t", b"m", r_bytes + (s + multiple * _ED_L).to_bytes(32, "little"))
    assert not sigs.verify(key.public_key, "t", b"m", r_bytes + ((_ED_L - s) % _ED_L).to_bytes(32, "little"))
    for bit in (252, 253, 254, 255):
        if not s >> bit & 1:
            assert not sigs.verify(key.public_key, "t", b"m", r_bytes + (s | 1 << bit).to_bytes(32, "little"))
    # R with its sign bit flipped (the negated point) and R with a small-order point added
    flipped = bytes(r_bytes[:31]) + bytes([r_bytes[31] ^ 0x80])
    assert not sigs.verify(key.public_key, "t", b"m", flipped + signature[32:])
    digest = _signed_digest("t", b"m")
    nonce = 0x1234567
    for torsion in _ED_TORSION[1:] if _ED_TORSION[0] == _ED_ZERO else [p for p in _ED_TORSION if p != _ED_ZERO]:
        shifted = _ed_enc(_ed_add(_ed_mul(nonce, _ED_B), torsion))
        s_shifted = (nonce + _ed_hash(shifted, key.public_key, digest) * a) % _ED_L
        assert not sigs.verify(key.public_key, "t", b"m", shifted + s_shifted.to_bytes(32, "little"))
    # a non-canonical encoding of R: only the identity has one that a signer can use
    for r_identity in ((_ED_P + 1).to_bytes(32, "little"), (1 | 1 << 255).to_bytes(32, "little")):
        s_identity = _ed_hash(r_identity, key.public_key, digest) * a % _ED_L
        assert not sigs.verify(key.public_key, "t", b"m", r_identity + s_identity.to_bytes(32, "little"))


def test_sigs_the_signer_can_make_many_signatures_for_one_message():
    """Not a flaw in Ed25519, but a fact every user of signatures here must know:
    whoever holds the key can sign the same bytes again with another nonce, so
    a hash that covers the signature (a transaction id) is not unique per content."""
    seed = secrets.token_bytes(32)
    key = sigs.SigningKey(seed)
    a, _ = _ed_secret_scalar(seed)
    digest = _signed_digest("t", b"m")
    seen = {key.sign("t", b"m")}
    for nonce in (1, 2, 0xDEADBEEF):
        r_bytes = _ed_enc(_ed_mul(nonce, _ED_B))
        s = (nonce + _ed_hash(r_bytes, key.public_key, digest) * a) % _ED_L
        other = r_bytes + s.to_bytes(32, "little")
        assert sigs.verify(key.public_key, "t", b"m", other)
        seen.add(other)
    # even R = identity (nonce 0) is a valid choice for the signer
    r_bytes = _ed_enc(_ED_ZERO)
    s = _ed_hash(r_bytes, key.public_key, digest) * a % _ED_L
    assert sigs.verify(key.public_key, "t", b"m", r_bytes + s.to_bytes(32, "little"))
    assert len(seen) == 4


def test_sigs_mixed_order_keys_are_not_weak_but_behave_oddly_for_their_owner():
    """A key with a small-order component is accepted (nobody but its owner can sign
    for it, so it is not 'weak'), but under cofactorless verification its owner's
    signatures verify for only some messages.  Pinned so a change is noticed."""
    seed = secrets.token_bytes(32)
    a, _ = _ed_secret_scalar(seed)
    order_two = next(p for p in _ED_TORSION if p != _ED_ZERO and _ed_mul(2, p) == _ED_ZERO)
    mixed = _ed_enc(_ed_add(_ed_mul(a, _ED_B), order_two))
    assert not sigs.is_weak_public_key(mixed)
    outcomes = []
    for counter in range(24):
        message = b"message %d" % counter
        digest = _signed_digest("t", message)
        r_bytes = _ed_enc(_ed_mul(99, _ED_B))
        k = _ed_hash(r_bytes, mixed, digest)
        signature = r_bytes + ((99 + k * a) % _ED_L).to_bytes(32, "little")
        accepted = sigs.verify(mixed, "t", message, signature)
        assert accepted == (k % 2 == 0)  # [k] kills the order-two part only when k is even
        outcomes.append(accepted)
    assert True in outcomes and False in outcomes


def test_sigs_verify_never_raises():
    key = sigs.SigningKey.generate()
    signature = key.sign("t", b"m")
    hostile = [
        (None, "t", b"m", signature), (key.public_key, None, b"m", signature), (key.public_key, "", b"m", signature),
        (key.public_key, b"t", b"m", signature), (key.public_key, "t", "m", signature),
        (key.public_key, "t", None, signature), (key.public_key, "t", b"m", None),
        (key.public_key, "t", b"m", signature.hex()), (key.public_key.hex(), "t", b"m", signature),
        (key.public_key, "t", b"m", signature + b"\x00"), (key.public_key + b"\x00", "t", b"m", signature),
        (key.public_key, "\ud800", b"m", signature), (key.public_key, 5, b"m", signature),
        (bytes(32), "t", b"m", bytes(64)), (b"\xff" * 32, "t", b"m", b"\xff" * 64),
        ((2).to_bytes(32, "little"), "t", b"m", signature),  # y = 2 is not on the curve
        (key.public_key, "t", memoryview(b"m"), signature),
    ]
    for public_key, tag, message, sig in hostile:
        assert sigs.verify(public_key, tag, message, sig) is False  # type: ignore[arg-type]
    assert sigs.verify(bytearray(key.public_key), "t", bytearray(b"m"), bytearray(signature)) is True
    for bad_tag in ("", None, 5, b"t"):
        with pytest.raises(CryptoError):
            key.sign(bad_tag, b"m")  # type: ignore[arg-type]
    for bad_message in ("m", None, 5):
        with pytest.raises(CryptoError):
            key.sign("t", bad_message)  # type: ignore[arg-type]
    for bad_seed in (b"", bytes(31), bytes(33), "00" * 32, None, 5):
        with pytest.raises(CryptoError):
            sigs.SigningKey(bad_seed)  # type: ignore[arg-type]


# =============================================================================
# shamir.py
#
# Attack classes: wrong arithmetic (checked against Gaussian elimination),
# indices that are zero, repeated, out of range, or equal to a valid index
# only modulo N, values outside the field, booleans posing as integers.
# =============================================================================


def test_shamir_interpolation_agrees_with_gaussian_elimination():
    rng = random.Random(21)
    for _ in range(40):
        size = rng.randint(1, 7)
        polynomial = [rng.randrange(N) for _ in range(size)]
        indices = rng.sample(range(1, shamir.MAX_SHARES + 1), size)
        shares = [(i, shamir.eval_polynomial(polynomial, i)) for i in indices]
        assert [value for _, value in shares] == [_ref_eval(polynomial, i) for i in indices]
        assert _ref_interpolate(shares) == polynomial  # the reference recovers the whole polynomial
        assert shamir.combine(shares) == polynomial[0]
        assert shamir.combine(shares[::-1]) == polynomial[0]
        other_index = next(i for i in range(1, 300) if i not in indices)
        for at in (0, indices[0], indices[-1], other_index, N - 1, rng.randrange(N)):
            for index in indices:
                basis = _ref_interpolate([(j, 1 if j == index else 0) for j in indices])
                assert shamir.lagrange_coefficient(index, indices, at) == _ref_eval(basis, at)
            total = sum(shamir.lagrange_coefficient(i, indices, at) * v for i, v in shares) % N
            assert total == _ref_eval(polynomial, at)


def test_shamir_split_is_a_polynomial_of_the_declared_degree_through_the_secret():
    rng = random.Random(22)
    for threshold_, n in [(1, 1), (1, 4), (2, 2), (2, 5), (4, 6), (6, 6)]:
        secret = rng.randrange(N)
        shares = shamir.split(secret, threshold_, n)
        assert [index for index, _ in shares] == list(range(1, n + 1))
        polynomial = _ref_interpolate(shares[:threshold_])
        assert polynomial[0] == secret
        assert all(_ref_eval(polynomial, index) == value for index, value in shares)
        if threshold_ > 1:  # one share fewer fixes nothing: the reference finds another secret
            assert _ref_interpolate(shares[: threshold_ - 1])[0] != secret


def test_shamir_refuses_indices_that_are_zero_repeated_or_only_equal_modulo_n():
    value = 12345
    for bad_indices in ([0, 1], [1, 1], [1, 2, 1], [256, 1], [N + 1, 2], [1 + N, 1], [-1, 2], [True, 2], [1.0, 2],
                        ["1", 2], [None, 1], []):
        with pytest.raises(CryptoError):
            shamir.combine([(index, value) for index in bad_indices])
        with pytest.raises(CryptoError):
            shamir.lagrange_coefficient(bad_indices[0] if bad_indices else 1, bad_indices)
    with pytest.raises(CryptoError):
        shamir.lagrange_coefficient(3, [1, 2])  # not one of the indices
    with pytest.raises(CryptoError):
        shamir.lagrange_coefficient(1 + N, [1, 2])  # equal to an index modulo N only
    for bad_value in (N, N + 5, -1, True, 1.0, "5", None):
        with pytest.raises(CryptoError):
            shamir.combine([(1, 5), (2, bad_value)])  # type: ignore[list-item]
        with pytest.raises(CryptoError):
            shamir.eval_polynomial([1, bad_value], 2)  # type: ignore[list-item]
        with pytest.raises(CryptoError):
            shamir.eval_polynomial([1, 2], bad_value)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            shamir.lagrange_coefficient(1, [1, 2], at=bad_value)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            shamir.split(bad_value, 2, 3)  # type: ignore[arg-type]
    for bad_shape in ([[1, 5], [2, 6]], [(1, 5, 0)], [(1,)], "shares", None, {1: 5}):
        with pytest.raises(CryptoError):
            shamir.combine(bad_shape)  # type: ignore[arg-type]
    for threshold_, n in [(0, 3), (4, 3), (1, 256), (True, 3), (2, True), (2.0, 3), (-1, 3)]:
        with pytest.raises(CryptoError):
            shamir.split(5, threshold_, n)  # type: ignore[arg-type]


# =============================================================================
# threshold.py
#
# Attack classes: wrong arithmetic (every public value recomputed with the
# reference curve code), proofs of knowledge transplanted to another dealer,
# ceremony or commitment (rogue key), what one malicious dealer can do (bias,
# abort) and cannot do (choose or learn the key), partial decryptions that
# are repeated, relabelled, replayed or garbage, values equal modulo N,
# decoders that accept two spellings.
# =============================================================================

_DKG_CTX = b"review-crypto2/election/attempt-1"


def _ref_pok_context(context: bytes, t: int, n: int, index: int, coefficients: Sequence[Point]) -> bytes:
    return _ref_tagged_hash(
        "medivote/threshold/dkg-pok", context, bytes([t, n, index]), *(point.to_bytes() for point in coefficients)
    )


def _honest_ceremony(t: int, n: int, rng: random.Random, context: bytes = _DKG_CTX):
    params = DkgParams(t, n, context)
    polynomials = [[rng.randrange(1, N) for _ in range(t)] for _ in range(n)]
    dealers = [DkgDealer(params, index, polynomial) for index, polynomial in zip(range(1, n + 1), polynomials)]
    return params, polynomials, dealers, [dealer.commitment for dealer in dealers]


@pytest.mark.parametrize("t,n", [(1, 1), (1, 3), (2, 2), (3, 4), (2, 5)])
def test_threshold_ceremony_matches_the_reference_arithmetic_for_every_index(t, n):
    """Commitments, proofs of knowledge, Feldman checks, the joint key and the
    verification key of *every* trustee, recomputed with textbook curve code."""
    rng = random.Random(100 * t + n)
    params, polynomials, dealers, commitments = _honest_ceremony(t, n, rng)
    for index, (polynomial, commitment) in enumerate(zip(polynomials, commitments), start=1):
        assert commitment.index == index
        assert [_ref(point) for point in commitment.coefficients] == [_ref_mul(a, _REF_G) for a in polynomial]
        assert verify_commitment(params, commitment)
        pok_context = _ref_pok_context(_DKG_CTX, t, n, index, commitment.coefficients)
        constant_term, proof = _ref(commitment.coefficients[0]), commitment.proof
        assert _ref_schnorr_verify(constant_term, proof.c, proof.s, pok_context)
    joint_secret = sum(polynomial[0] for polynomial in polynomials) % N
    assert _ref(joint_public_key(commitments)) == _ref_mul(joint_secret, _REF_G)
    final_shares = []
    for recipient in range(1, n + 1):
        received = [dealer.share_for(recipient) for dealer in dealers]
        assert received == [_ref_eval(polynomial, recipient) for polynomial in polynomials]
        for commitment, share in zip(commitments, received):
            assert verify_share(commitment, recipient, share)
            assert not verify_share(commitment, recipient, (share + 1) % N)
            assert not verify_share(commitment, recipient % n + 1, share) or n == 1 or t == 1
        share = final_share(received)
        final_shares.append(share)
        assert _ref(verification_key(commitments, recipient)) == _ref_mul(share, _REF_G)
    # the final shares are a t-of-n sharing of the joint secret
    points = list(zip(range(1, n + 1), final_shares))
    joint_polynomial = _ref_interpolate(points[:t])
    assert joint_polynomial[0] == joint_secret
    assert all(_ref_eval(joint_polynomial, index) == share for index, share in points)


def test_threshold_decryption_matches_the_reference_for_every_subset():
    rng = random.Random(31)
    t, n = 3, 4
    params, polynomials, dealers, commitments = _honest_ceremony(t, n, rng)
    shares = [final_share([dealer.share_for(j) for dealer in dealers]) for j in range(1, n + 1)]
    keys = [verification_key(commitments, j) for j in range(1, n + 1)]
    secret = sum(polynomial[0] for polynomial in polynomials) % N
    base = H2
    expected = _pt(_ref_mul(secret, _ref(base)))
    partials = [partial_decrypt(j, shares[j - 1], base, b"tally/7") for j in range(1, n + 1)]
    for partial, key in zip(partials, keys):
        assert _ref(partial.point) == _ref_mul(shares[partial.index - 1], _ref(base))
        assert verify_partial(key, base, partial, b"tally/7")
        partial_context = _ref_tagged_hash("medivote/threshold/partial", b"tally/7", bytes([partial.index]))
        assert _ref_dleq_verify(
            _REF_G, _ref(key), _ref(base), _ref(partial.point), partial.proof.c, partial.proof.s, partial_context
        )
    for subset in itertools.combinations(partials, t):
        assert combine_partials(list(subset), t) == expected
        assert combine_partials(list(subset)[::-1], t) == expected
    assert combine_partials(partials, t) == expected  # extra partials are ignored, not mixed in
    for subset in itertools.combinations(partials, t - 1):
        with pytest.raises(CryptoError):
            combine_partials(list(subset), t)
        assert combine_partials(list(subset), t - 1) != expected  # a lower threshold gives garbage, silently


def test_threshold_proof_of_knowledge_is_bound_to_ceremony_dealer_and_every_coefficient():
    rng = random.Random(32)
    params, polynomials, dealers, commitments = _honest_ceremony(3, 4, rng)
    victim = commitments[0]
    assert verify_commitment(params, victim)
    transplants = {
        "another ceremony": (DkgParams(3, 4, _DKG_CTX + b"x"), victim),
        "the empty context": (DkgParams(3, 4, b""), victim),
        "another n": (DkgParams(3, 5, _DKG_CTX), victim),
        "another dealer index": (params, DkgCommitment(2, victim.coefficients, victim.proof)),
        "a coefficient replaced": (
            params,
            DkgCommitment(1, (victim.coefficients[0], H2, victim.coefficients[2]), victim.proof),
        ),
        "higher coefficients swapped": (
            params,
            DkgCommitment(1, (victim.coefficients[0], victim.coefficients[2], victim.coefficients[1]), victim.proof),
        ),
        "the last coefficient replaced": (
            params,
            DkgCommitment(1, (*victim.coefficients[:2], commitments[1].coefficients[2]), victim.proof),
        ),
        "another dealer's proof": (params, DkgCommitment(1, victim.coefficients, commitments[1].proof)),
        "the constant term negated": (
            params,
            DkgCommitment(1, (-victim.coefficients[0], *victim.coefficients[1:]), victim.proof),
        ),
    }
    for name, (used_params, commitment) in transplants.items():
        assert not verify_commitment(used_params, commitment), name
    # a plain Schnorr proof for the same key, made for another purpose, is not a ceremony proof
    stray = schnorr_prove(polynomials[0][0], _DKG_CTX)
    assert schnorr_verify(victim.coefficients[0], stray, _DKG_CTX)
    assert not verify_commitment(params, DkgCommitment(1, victim.coefficients, stray))


def test_threshold_a_dealer_cannot_take_over_the_key_by_copying_or_cancelling():
    rng = random.Random(33)
    params, polynomials, dealers, commitments = _honest_ceremony(2, 3, rng)
    honest = commitments[:2]
    x = rng.randrange(1, N)
    target = G * x
    # 1. the textbook rogue key, with every proof the attacker can actually make
    rogue_c0 = target - honest[0].coefficients[0] - honest[1].coefficients[0]
    own = DkgDealer(params, 3)
    for coefficients in ((rogue_c0, own.commitment.coefficients[1]), (rogue_c0, honest[0].coefficients[1])):
        context = _ref_pok_context(_DKG_CTX, 2, 3, 3, coefficients)
        for proof in (schnorr_prove(x, context), own.commitment.proof, honest[0].proof, honest[1].proof):
            assert not verify_commitment(params, DkgCommitment(3, coefficients, proof))
    # 2. copying an honest dealer's whole commitment into the attacker's slot
    assert not verify_commitment(params, DkgCommitment(3, honest[0].coefficients, honest[0].proof))
    # 3. the same dealer's commitment from an earlier attempt of the ceremony (another context)
    earlier = DkgDealer(DkgParams(2, 3, b"review-crypto2/election/attempt-0"), 3).commitment
    assert not verify_commitment(params, earlier)
    # and why it matters: the functions that build the key do not look at proofs
    forged = DkgCommitment(3, (rogue_c0, own.commitment.coefficients[1]), own.commitment.proof)
    assert joint_public_key(honest + [forged]) == target


def test_threshold_what_the_last_dealer_can_do_bias_and_abort_but_not_more():
    """Executable statement of the documented limits of joint-Feldman key generation."""
    rng = random.Random(34)
    params, polynomials, dealers, commitments = _honest_ceremony(2, 3, rng)
    others = commitments[:2]
    # BIAS: having seen the others, the last dealer tries constant terms until the joint key
    # has a property it likes (here: a compressed encoding ending in a zero nibble).
    for attempt in range(1, 2000):
        candidate = DkgDealer(params, 3, [attempt, rng.randrange(1, N)])
        chosen = joint_public_key(others + [candidate.commitment])
        if chosen.to_bytes()[-1] & 0x0F == 0:
            break
    assert chosen.to_bytes()[-1] & 0x0F == 0 and verify_commitment(params, candidate.commitment)
    for recipient in (1, 2, 3):  # ... and the ceremony completes normally
        assert verify_share(candidate.commitment, recipient, candidate.share_for(recipient))
    # ABORT: a commitment that passes verify_commitment but cancels a joint coefficient.
    # The dealer knows its constant term (valid proof) but not the other coefficient,
    # so it could never deliver a valid share either; the ceremony cannot finish.
    a0 = rng.randrange(1, N)
    cancelling = (G * a0, -(others[0].coefficients[1] + others[1].coefficients[1]))
    saboteur = DkgCommitment(3, cancelling, schnorr_prove(a0, _ref_pok_context(_DKG_CTX, 2, 3, 3, cancelling)))
    assert verify_commitment(params, saboteur)
    with pytest.raises(CryptoError):
        joint_public_key(others + [saboteur])
    with pytest.raises(CryptoError):
        verification_key(others + [saboteur], 1)
    assert not verify_share(saboteur, 1, a0)  # f(1) = a0 + a1 with a1 unknown to everyone
    # The same trick against one trustee's verification key: also only an abort.
    target_index = 2
    partial_sum = INFINITY
    for commitment in others:
        partial_sum = partial_sum + commitment.coefficients[0] + commitment.coefficients[1] * target_index
    inverse = pow(target_index, -1, N)
    zeroing = (G * a0, -(partial_sum + G * a0) * inverse)
    saboteur = DkgCommitment(3, zeroing, schnorr_prove(a0, _ref_pok_context(_DKG_CTX, 2, 3, 3, zeroing)))
    assert verify_commitment(params, saboteur)
    assert not joint_public_key(others + [saboteur]).is_infinity
    with pytest.raises(CryptoError):
        verification_key(others + [saboteur], target_index)


def test_threshold_a_trustee_can_zero_only_its_own_share_and_that_only_aborts():
    """A trustee that deals after receiving the others' shares can aim at its own
    final share.  Every message it sends verifies; the result is an error, not a key."""
    rng = random.Random(39)
    params, polynomials, dealers, commitments = _honest_ceremony(2, 3, rng)
    received = [dealers[0].share_for(3), dealers[1].share_for(3)]
    a0 = rng.randrange(1, N)
    a1 = (-(sum(received) + a0)) * pow(3, -1, N) % N  # f(3) = -(what trustee 3 received)
    cheat = DkgDealer(params, 3, [a0, a1])
    everyone = commitments[:2] + [cheat.commitment]
    assert verify_commitment(params, cheat.commitment)
    assert all(verify_share(cheat.commitment, j, cheat.share_for(j)) for j in (1, 2, 3))
    with pytest.raises(CryptoError):
        final_share(received + [cheat.share_for(3)])
    with pytest.raises(CryptoError):
        verification_key(everyone, 3)
    # nobody else is affected: the joint key and the other trustees' keys exist and match their shares
    assert not joint_public_key(everyone).is_infinity
    for j in (1, 2):
        share = final_share([dealers[0].share_for(j), dealers[1].share_for(j), cheat.share_for(j)])
        assert verification_key(everyone, j) == G * share


def test_threshold_degree_and_index_rules_have_no_gaps():
    rng = random.Random(40)
    params, polynomials, dealers, commitments = _honest_ceremony(3, 4, rng)
    # f(0) is the dealer's secret: no index that is zero, or zero modulo N, ever gets a share
    for recipient in (0, N, 2 * N, -N, 5, 255, 256, -1, None, "1", 1.0, True):
        with pytest.raises(CryptoError):
            dealers[0].share_for(recipient)  # type: ignore[arg-type]
    secret = polynomials[0][0]
    for recipient in (0, N, 2 * N, -N):
        assert verify_share(commitments[0], recipient, secret) is False  # even though f(0) = secret
    assert all(dealers[0].share_for(j) != secret for j in range(1, 5))
    # a commitment of the wrong degree, made by a dealer who knows every coefficient and
    # proves it honestly for that degree, is refused; so is a mix of degrees
    for wrong in (2, 4):
        scalars = [rng.randrange(1, N) for _ in range(wrong)]
        points = tuple(G * a for a in scalars)
        proof = schnorr_prove(scalars[0], _ref_pok_context(_DKG_CTX, 3, 4, 1, points))
        odd = DkgCommitment(1, points, proof)
        assert verify_commitment(params, odd) is False
        assert verify_commitment(DkgParams(wrong, 4, _DKG_CTX), odd) is False  # the proof names threshold 3
        with pytest.raises(CryptoError):
            joint_public_key([odd] + commitments[1:])
        with pytest.raises(CryptoError):
            verification_key([odd] + commitments[1:], 2)
    # more coefficients than dealers can never be a ceremony
    lonely = DkgDealer(DkgParams(2, 2, _DKG_CTX), 1).commitment
    with pytest.raises(CryptoError):
        joint_public_key([lonely])
    # dealer indices outside the ceremony
    for index in (0, 5, 255, 256, N + 1):
        with pytest.raises(CryptoError):
            DkgDealer(params, index)
        relabelled = DkgCommitment(index, commitments[0].coefficients, commitments[0].proof)
        assert verify_commitment(params, relabelled) is False
    # ... even with a proof of knowledge made honestly for the out-of-range label
    for index in (5, 6, 255):
        scalars = [rng.randrange(1, N) for _ in range(3)]
        points = tuple(G * a for a in scalars)
        proof = schnorr_prove(scalars[0], _ref_pok_context(_DKG_CTX, 3, 4, index, points))
        outsider = DkgCommitment(index, points, proof)
        assert verify_commitment(DkgParams(3, 255, _DKG_CTX), outsider) is False  # the proof names n = 4
        assert verify_commitment(params, outsider) is False
    # no verification key exists for an index beyond the last dealer
    for index in (5, 6, 255):
        with pytest.raises(CryptoError):
            verification_key(commitments, index)


def test_threshold_key_functions_trust_the_caller_for_count_and_sender():
    """Pinned so the documented duties of the caller cannot silently change: the key
    functions take n from the list they are given, and a commitment says nothing
    about who submitted it."""
    rng = random.Random(35)
    params, polynomials, dealers, commitments = _honest_ceremony(2, 4, rng)
    full = joint_public_key(commitments)
    truncated = joint_public_key(commitments[:3])  # looks like a complete 3-dealer ceremony
    assert truncated != full and not truncated.is_infinity
    with pytest.raises(CryptoError):
        joint_public_key(commitments[1:])  # index 4 without index 1: not 1..n
    with pytest.raises(CryptoError):
        joint_public_key(commitments + [commitments[0]])
    # anyone can make a valid commitment labelled with any index of the ceremony
    impostor = DkgDealer(params, 4).commitment
    assert verify_commitment(params, impostor) and impostor.index == 4
    assert impostor.coefficients != commitments[3].coefficients


def test_threshold_partials_cannot_be_repeated_relabelled_or_replayed():
    rng = random.Random(36)
    params, polynomials, dealers, commitments = _honest_ceremony(2, 3, rng)
    shares = [final_share([dealer.share_for(j) for dealer in dealers]) for j in (1, 2, 3)]
    keys = [verification_key(commitments, j) for j in (1, 2, 3)]
    base, context = H2, b"election/ballot-9"
    partials = [partial_decrypt(j, shares[j - 1], base, context) for j in (1, 2, 3)]
    first = partials[0]
    # the same trustee twice, even with two different (both valid) proofs
    again = partial_decrypt(1, shares[0], base, context)
    assert again != first and verify_partial(keys[0], base, again, context)
    with pytest.raises(CryptoError):
        combine_partials([first, again], 2)
    with pytest.raises(CryptoError):
        combine_partials([first, first, partials[1]], 2)
    with pytest.raises(CryptoError):
        combine_partials([first, partials[1], partials[1]], 2)  # a repeat beyond the ones that would be used
    with pytest.raises(CryptoError):
        combine_partials([first, partials[1], partials[2], PartialDecryption(3, H3, partials[2].proof)], 2)
    # exactly the `threshold` lowest indices are used: a higher-index partial does not enter the result
    stray = PartialDecryption(3, H3, SigmaProof(1, 1))
    assert combine_partials([stray, partials[1], first], 2) == combine_partials([first, partials[1]], 2)
    # relabelled as trustee 2: no key accepts it
    relabelled = PartialDecryption(2, first.point, first.proof)
    assert not any(verify_partial(key, base, relabelled, context) for key in keys)
    # replayed for another base, another context, or with another trustee's point
    assert not verify_partial(keys[0], H3, first, context)
    assert not verify_partial(keys[0], base, first, context + b"x")
    assert not verify_partial(keys[0], base, first, b"")
    assert not verify_partial(keys[0], base, PartialDecryption(1, partials[1].point, first.proof), context)
    assert not verify_partial(keys[0], base, PartialDecryption(1, -first.point, first.proof), context)
    assert not verify_partial(keys[0], base, PartialDecryption(1, first.point, partials[1].proof), context)
    assert not verify_partial(keys[0], G, first, context)
    # the proof of a partial for base H3 does not transfer to base H2 = base
    elsewhere = partial_decrypt(1, shares[0], H3, context)
    assert not verify_partial(keys[0], base, PartialDecryption(1, first.point, elsewhere.proof), context)
    # garbage that was never verified is combined without complaint: the caller must verify
    garbage = PartialDecryption(2, H3, SigmaProof(0, 0))
    assert not verify_partial(keys[1], base, garbage, context)
    assert combine_partials([first, garbage], 2) != combine_partials([first, partials[1]], 2)


def test_threshold_values_equal_modulo_n_are_not_accepted_as_equal():
    rng = random.Random(37)
    params, polynomials, dealers, commitments = _honest_ceremony(2, 2, rng)
    share = dealers[0].share_for(2)
    assert verify_share(commitments[0], 2, share)
    for alias in (share + N, share - N, share + 2 * N):
        assert verify_share(commitments[0], 2, alias) is False
        with pytest.raises(CryptoError):
            final_share([alias, 5])
        with pytest.raises(CryptoError):
            partial_decrypt(1, alias, H2, b"c")
    for alias_index in (2 + N, 2 - N, 2 + 256, 2.0, True):
        assert verify_share(commitments[0], alias_index, share) is False  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            dealers[0].share_for(alias_index)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            verification_key(commitments, alias_index)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            partial_decrypt(alias_index, share, H2, b"c")  # type: ignore[arg-type]
    for bad_polynomial in ([polynomials[0][0] + N, 5], [0, 5], [5, 0], [5, N], [5], [5, 6, 7], [True, 5], [5.0, 6]):
        with pytest.raises(CryptoError):
            DkgDealer(params, 1, bad_polynomial)  # type: ignore[arg-type]
    for bad_threshold in (0, 256, True, 2.0, "2", None, N + 2):
        with pytest.raises(CryptoError):
            combine_partials([partial_decrypt(1, share, H2, b"c"), partial_decrypt(2, share, H2, b"c")], bad_threshold)


def _fuzz_decoder(rng: random.Random, obj: dict[str, Any], decode, junk: list[Any], rounds: int) -> int:
    """Mutate fields of a valid wire object.  The decoder may only raise CryptoError,
    and whatever it accepts must encode back to exactly the object it was given
    (so no two different objects decode to the same value)."""
    accepted = 0
    for _ in range(rounds):
        mutant = {key: (list(value) if isinstance(value, list) else dict(value) if isinstance(value, dict) else value)
                  for key, value in obj.items()}
        target: Any = mutant
        key = rng.choice(sorted(mutant))
        if isinstance(mutant[key], (list, dict)) and mutant[key] and rng.random() < 0.6:
            target = mutant[key]
            key = rng.choice(sorted(target) if isinstance(target, dict) else range(len(target)))
        roll = rng.random()
        if roll < 0.5:
            target[key] = rng.choice(junk)
        elif roll < 0.8 and isinstance(target[key], str) and target[key]:
            text = target[key]
            at = rng.randrange(len(text))
            target[key] = text[:at] + rng.choice("0123456789abcdefABCDEFg x") + text[at + 1 :]
        elif roll < 0.9 and isinstance(target, dict):
            del target[key]
        else:
            if isinstance(target, dict):
                target[rng.choice(["extra", "C", " c", ""])] = rng.choice(junk)
            else:
                target.append(rng.choice(junk))
        try:
            decoded = decode(mutant)
        except CryptoError:
            continue
        assert decoded.to_obj() == mutant
        accepted += 1
    return accepted


def test_threshold_decoders_accept_one_spelling_and_raise_only_crypto_error():
    rng = random.Random(38)
    params, polynomials, dealers, commitments = _honest_ceremony(3, 3, rng)
    commitment = commitments[1]
    partial = partial_decrypt(2, final_share([d.share_for(2) for d in dealers]), H2, b"c")
    point_hex, scalar_hex = commitment.coefficients[0].to_hex(), commitment.proof.to_dict()["c"]
    junk: list[Any] = [
        None, True, False, 0, 1, 2, 255, 256, -1, 1.0, 2.5, N, "", "1", "02", point_hex, point_hex.upper(),
        "04" + point_hex[2:], "00" * 33, "02" + "ff" * 32, "02" + "00" * 32, scalar_hex, scalar_hex.upper(),
        "ff" * 32, "00" * 32, [], {}, [point_hex], {"c": scalar_hex, "s": scalar_hex}, b"\x02" * 33, (point_hex,),
    ]
    for value, decode in ((commitment, DkgCommitment.from_obj), (partial, PartialDecryption.from_obj)):
        obj = value.to_obj()
        wire = canonical_bytes(obj)
        assert decode(canonical_loads(wire)) == value and canonical_bytes(decode(obj).to_obj()) == wire
        accepted = _fuzz_decoder(rng, obj, decode, junk, 600)
        assert accepted > 5  # some mutants are other well-formed objects; they must not verify
    for shape in (None, [], "x", 5, commitment, list(commitment.to_obj().items())):
        with pytest.raises(CryptoError):
            DkgCommitment.from_obj(shape)
        with pytest.raises(CryptoError):
            PartialDecryption.from_obj(shape)
    too_many = {**commitment.to_obj(), "coefficients": [point_hex] * 256}
    with pytest.raises(CryptoError):
        DkgCommitment.from_obj(too_many)
    as_tuple = {**commitment.to_obj(), "coefficients": tuple(commitment.to_obj()["coefficients"])}
    with pytest.raises(CryptoError):
        DkgCommitment.from_obj(as_tuple)


# =============================================================================
# kem.py
#
# Attack classes: a second implementation disagreeing on any byte of the
# construction (rebuilt here from the reference curve code, HMAC and the
# written tags only), proofs transplanted across boxes, contexts, recipients
# and protocols, what publishing a shared point gives away, a random number
# generator that repeats or is known, two encodings of one box, padding that
# decodes two ways, and what the ciphertext length says.
# =============================================================================

_KEM_CTX = b"review-crypto2/election/key-image-07"


def _ref_box_key(shared: _RefPoint, ephemeral: _RefPoint, recipient: _RefPoint, context: bytes) -> tuple[bytes, bytes]:
    salt = _ref_tagged_hash("medivote/kem/salt", _ref_enc(ephemeral), _ref_enc(recipient), context)
    aad = _ref_tagged_hash("medivote/kem/aad", _ref_enc(ephemeral), _ref_enc(recipient), context)
    return _hkdf_sha256(_ref_enc(shared), salt, b"medivote/kem/key"), aad


def _ref_seal(r: int, nonce_k: int, recipient: _RefPoint, plaintext: bytes, context: bytes) -> SealedBox:
    """A sealed box built from the written construction alone."""
    ephemeral = _ref_mul(r, _REF_G)
    key, aad = _ref_box_key(_ref_mul(r, recipient), ephemeral, recipient, context)
    ciphertext = AESGCM(key).encrypt(bytes(12), plaintext, aad)
    pok_context = _ref_tagged_hash("medivote/kem/pok", _ref_enc(recipient), context, ciphertext)
    c, s = _ref_schnorr_prove(r, nonce_k, pok_context)
    return SealedBox(_pt(ephemeral), ciphertext, SigmaProof(c, s))


def test_kem_construction_agrees_with_a_reference_built_from_the_description():
    rng = random.Random(41)
    for size in (0, 1, 32, 100):
        k = rng.randrange(1, N)
        recipient = _ref_mul(k, _REF_G)
        plaintext = bytes(rng.randrange(256) for _ in range(size))
        # reference seals, module opens
        box = _ref_seal(rng.randrange(1, N), rng.randrange(1, N), recipient, plaintext, _KEM_CTX)
        assert verify_box(_pt(recipient), box, _KEM_CTX)
        assert open_box(k, box, _KEM_CTX) == plaintext
        assert open_with_shared_point(_pt(recipient), shared_point(k, box), box, _KEM_CTX) == plaintext
        # module seals, reference verifies and opens
        box = seal(_pt(recipient), plaintext, _KEM_CTX)
        assert len(box.ciphertext) == size + 16
        pok_context = _ref_tagged_hash("medivote/kem/pok", _ref_enc(recipient), _KEM_CTX, box.ciphertext)
        assert _ref_schnorr_verify(_ref(box.ephemeral), box.proof.c, box.proof.s, pok_context)
        shared = _ref_mul(k, _ref(box.ephemeral))
        assert _ref(shared_point(k, box)) == shared
        key, aad = _ref_box_key(shared, _ref(box.ephemeral), recipient, _KEM_CTX)
        assert AESGCM(key).decrypt(bytes(12), box.ciphertext, aad) == plaintext


def test_kem_proof_cannot_be_moved_between_boxes_contexts_recipients_or_protocols():
    rng = random.Random(42)
    k, k2 = rng.randrange(1, N), rng.randrange(1, N)
    recipient, other_recipient = G * k, G * k2
    box = seal(recipient, b"ranking 3,1,2", _KEM_CTX)
    other = seal(recipient, b"ranking 2,1,3", _KEM_CTX)
    assert verify_box(recipient, box, _KEM_CTX)
    moved = {
        "another context": (recipient, box, _KEM_CTX + b"/x"),
        "the empty context": (recipient, box, b""),
        "another recipient": (other_recipient, box, _KEM_CTX),
        "another box's ciphertext": (recipient, SealedBox(box.ephemeral, other.ciphertext, box.proof), _KEM_CTX),
        "another box's ephemeral": (recipient, SealedBox(other.ephemeral, box.ciphertext, box.proof), _KEM_CTX),
        "another box's proof": (recipient, SealedBox(box.ephemeral, box.ciphertext, other.proof), _KEM_CTX),
        "the ephemeral negated": (recipient, SealedBox(-box.ephemeral, box.ciphertext, box.proof), _KEM_CTX),
        "the ephemeral shifted": (recipient, SealedBox(box.ephemeral + G, box.ciphertext, box.proof), _KEM_CTX),
        "the response shifted": (
            recipient,
            SealedBox(box.ephemeral + G, box.ciphertext, SigmaProof(box.proof.c, (box.proof.s + box.proof.c) % N)),
            _KEM_CTX,
        ),
        "a truncated ciphertext": (recipient, SealedBox(box.ephemeral, box.ciphertext[:-1], box.proof), _KEM_CTX),
        "an extended ciphertext": (recipient, SealedBox(box.ephemeral, box.ciphertext + b"\0", box.proof), _KEM_CTX),
    }
    for name, (key, candidate, context) in moved.items():
        assert verify_box(key, candidate, context) is False, name
        with pytest.raises(InvalidProof):
            open_with_shared_point(key, shared_point(k, candidate), candidate, context)
    # Proofs of knowledge made for other purposes with the same secret are not box proofs.
    r = rng.randrange(1, N)
    ephemeral = G * r
    key = kem._derive_key(recipient * r, ephemeral, recipient, _KEM_CTX)
    ciphertext = AESGCM(key).encrypt(bytes(12), b"vote", kem._aad(ephemeral, recipient, _KEM_CTX))
    genuine = SealedBox(ephemeral, ciphertext, schnorr_prove(r, kem._pok_context(recipient, _KEM_CTX, ciphertext)))
    assert verify_box(recipient, genuine, _KEM_CTX) and open_box(k, genuine, _KEM_CTX) == b"vote"
    params = DkgParams(2, 3, _KEM_CTX)
    dealer = DkgDealer(params, 1, [r, rng.randrange(1, N)])  # the same secret used as a dealer's constant term
    assert dealer.commitment.coefficients[0] == ephemeral and verify_commitment(params, dealer.commitment)
    strays = [
        schnorr_prove(r, _KEM_CTX),
        schnorr_prove(r, b""),
        schnorr_prove(r, ciphertext),
        schnorr_prove(r, recipient.to_bytes() + _KEM_CTX + ciphertext),  # the same data without the framing
        schnorr_prove(r, _ref_tagged_hash("medivote/kem/aad", recipient.to_bytes(), _KEM_CTX, ciphertext)),
        dealer.commitment.proof,
        dleq_prove(r, G, recipient, kem._pok_context(recipient, _KEM_CTX, ciphertext)),
    ]
    for stray in strays:
        assert verify_box(recipient, SealedBox(ephemeral, ciphertext, stray), _KEM_CTX) is False
    assert not verify_commitment(params, DkgCommitment(1, dealer.commitment.coefficients, genuine.proof))


def test_kem_what_a_published_shared_point_opens():
    """Executable statement of what publishing ``S = k * R`` gives away.

    * It is a value the sealer could always compute (``r * K``): for a box
      that passed verify_box, the opener tells the sealer nothing new.
    * It is as good as the key of that box for ever, and of every other box
      with the same ephemeral point and recipient, whatever the context.
      Only someone who knows ``r`` can make such a sibling box.
    * It says nothing about boxes with another ephemeral point or recipient.
    """
    rng = random.Random(43)
    k, k2 = rng.randrange(1, N), rng.randrange(1, N)
    recipient, recipient2 = _ref_mul(k, _REF_G), _ref_mul(k2, _REF_G)
    r = rng.randrange(1, N)
    first = _ref_seal(r, rng.randrange(1, N), recipient, b"share for attempt 1", b"dkg/attempt-1")
    sibling = _ref_seal(r, rng.randrange(1, N), recipient, b"share for attempt 2", b"dkg/attempt-2")
    elsewhere = _ref_seal(r, rng.randrange(1, N), recipient2, b"same r, other recipient", b"dkg/attempt-1")
    unrelated = seal(_pt(recipient), b"someone else's box", b"dkg/attempt-2")
    assert first.ephemeral == sibling.ephemeral == elsewhere.ephemeral
    published = shared_point(k, first)  # e.g. revealed in a complaint about `first`
    assert _ref(published) == _ref_mul(r, recipient)  # the sealer had it all along
    assert open_with_shared_point(_pt(recipient), published, first, b"dkg/attempt-1") == b"share for attempt 1"
    assert open_with_shared_point(_pt(recipient), published, sibling, b"dkg/attempt-2") == b"share for attempt 2"
    for box, key, context in (
        (elsewhere, _pt(recipient2), b"dkg/attempt-1"),
        (unrelated, _pt(recipient), b"dkg/attempt-2"),
    ):
        assert verify_box(key, box, context)
        with pytest.raises(CryptoError) as info:
            open_with_shared_point(key, published, box, context)
        assert not isinstance(info.value, InvalidProof)  # valid box, wrong point: plain authentication failure
    # Without r nobody can make a sibling of someone else's box: every attempt fails verification
    # (the transplant test above), so a recipient who refuses unverified boxes is never used as an oracle.
    for forged_context in (b"dkg/attempt-2", b"dkg/attempt-3"):
        forged = SealedBox(unrelated.ephemeral, first.ciphertext, first.proof)
        assert verify_box(_pt(recipient), forged, forged_context) is False
    # shared_point itself checks nothing: this is why the rule "verify first" is the caller's.
    assert shared_point(k, SealedBox(H2, b"\0" * 16, SigmaProof(0, 0))) == H2 * k


def _freeze_rng(monkeypatch, token: int = 0, below: int = 41) -> None:
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes([token]) * n)
    monkeypatch.setattr(secrets, "randbelow", lambda n: below % n)


def test_kem_a_repeating_rng_costs_only_the_equality_of_identical_messages(monkeypatch):
    rng = random.Random(44)
    k, k2 = rng.randrange(1, N), rng.randrange(1, N)
    recipient, recipient2 = G * k, G * k2
    _freeze_rng(monkeypatch)
    boxes = {
        (who, context, message): seal(key, message, context)
        for who, key in (("a", recipient), ("b", recipient2))
        for context in (b"ctx-1", b"ctx-2")
        for message in (b"", b"ranking A", b"ranking B", b"ranking A\0")
    }
    # every (recipient, context, message) gets its own ephemeral scalar, hence its own AES key
    assert len({box.ephemeral for box in boxes.values()}) == len(boxes)
    # sealing exactly the same thing again gives exactly the same box: equality leaks, nothing else
    again = seal(recipient, b"ranking A", b"ctx-1")
    assert again == boxes[("a", b"ctx-1", b"ranking A")]
    monkeypatch.undo()
    for (who, context, message), box in boxes.items():
        assert open_box(k if who == "a" else k2, box, context) == message
    # no two proofs share a nonce commitment, so no ephemeral scalar can be solved for
    commitments = {(G * box.proof.s - box.ephemeral * box.proof.c) for box in boxes.values()}
    assert len(commitments) == len(boxes)


def test_kem_a_known_rng_lets_anyone_test_a_guess_of_the_plaintext(monkeypatch):
    """The hedge covers repetition, not prediction: the ephemeral scalar is a hash of
    RNG output and public data plus the plaintext, so whoever knows the RNG output
    can recompute it for each candidate plaintext.  Pinned so the limit stays documented."""
    rng = random.Random(45)
    k = rng.randrange(1, N)
    recipient = G * k
    _freeze_rng(monkeypatch, token=7, below=1234)
    box = seal(recipient, b"ranking 2,3,1", _KEM_CTX)
    monkeypatch.undo()

    def guess(candidate: bytes) -> bool:
        secret, fresh = (1234 + 1).to_bytes(32, "big"), bytes([7]) * 32
        parts = (secret, fresh, recipient.to_bytes(), _KEM_CTX, candidate)
        r = _ref_hash_to_scalar("medivote/nonce/kem/ephemeral", *parts)
        return _ref_mul(r, _REF_G) == _ref(box.ephemeral)

    assert guess(b"ranking 2,3,1") and not guess(b"ranking 1,2,3") and not guess(b"ranking 3,2,1")


def test_kem_boxes_have_exactly_one_encoding():
    rng = random.Random(46)
    k = rng.randrange(1, N)
    recipient = G * k
    box = seal(recipient, b"twelve bytes", _KEM_CTX)
    obj = box.to_obj()
    wire = canonical_bytes(obj)
    assert SealedBox.from_obj(canonical_loads(wire)) == box
    assert canonical_bytes(SealedBox.from_obj(obj).to_obj()) == wire
    point_hex, ct_hex, scalar_hex = obj["ephemeral"], obj["ct"], obj["proof"]["c"]
    junk: list[Any] = [
        None, True, 0, 1, -1, 1.5, "", "00", point_hex, point_hex.upper(), "04" + point_hex[2:], "0" + point_hex,
        point_hex + "00", "02" + "00" * 32, "02" + "ff" * 32, ct_hex, ct_hex.upper(), ct_hex[:-2], ct_hex + "00",
        ct_hex[:-1], "00" * 15, "00" * 16, scalar_hex, scalar_hex.upper(), "ff" * 32, "00" * 32, "00" * 31, [], {},
        {"c": scalar_hex, "s": scalar_hex}, {"c": scalar_hex}, b"\x00" * 16, [ct_hex],
    ]
    accepted = _fuzz_decoder(rng, obj, SealedBox.from_obj, junk, 800)
    assert accepted > 20
    for short in ("", "00", "00" * 15):  # no room for the authentication tag
        with pytest.raises(CryptoError):
            SealedBox.from_obj({**obj, "ct": short})
    assert SealedBox.from_obj({**obj, "ct": "00" * 16}).ciphertext == bytes(16)
    # an alternative spelling of the same point or scalar never decodes
    x_only = point_hex[2:]
    for spelling in (point_hex.upper(), "04" + x_only + "%064x" % box.ephemeral.y, " " + point_hex, point_hex + " "):
        with pytest.raises(CryptoError):
            SealedBox.from_obj({**obj, "ephemeral": spelling})
    for field in ("c", "s"):
        text = obj["proof"][field]
        aliases = [text.upper(), "0" + text, text + "0", "0x" + text[2:], "%064x" % N, "f" * 64, text[1:]]
        aliases.append(" " + text[1:])
        for spelling in aliases:
            if spelling == text:
                continue
            with pytest.raises(CryptoError):
                SealedBox.from_obj({**obj, "proof": {**obj["proof"], field: spelling}})


def test_kem_padding_has_one_decoding_for_every_input_exhaustively():
    """All 65,536 two-byte strings and every 3-, 4- and 5-byte string over a small
    alphabet: unpad accepts exactly the outputs of pad, and each has one preimage."""
    seen: dict[tuple[int, bytes], bytes] = {}
    inputs = [bytes(pair) for pair in itertools.product(range(256), repeat=2)]
    alphabet = (0, 1, 2, 3, 4, 255)
    for size in (3, 4, 5):
        inputs += [bytes(item) for item in itertools.product(alphabet, repeat=size)]
    accepted = 0
    for padded in inputs:
        try:
            data = unpad(padded)
        except CryptoError:
            # refused inputs are exactly those pad cannot have produced
            length = int.from_bytes(padded[:2], "big")
            assert length > len(padded) - 2 or any(padded[2 + length :])
            continue
        accepted += 1
        assert pad(data, len(padded)) == padded
        assert seen.setdefault((len(padded), data), padded) == padded
    # of size s: the messages of length 0..s-2 over the alphabet that pad can represent
    assert accepted == 1 + sum(sum(len(alphabet) ** n for n in range(size - 1)) for size in (3, 4, 5))
    for size, length in ((2, 0), (3, 1), (64, 0), (64, 62), (65536, 65534)):
        assert unpad(pad(b"\x01" * length, size)) == b"\x01" * length
    for size, length in ((2, 1), (64, 63), (65536, 65535), (1, 0), (65537, 0)):
        with pytest.raises(CryptoError):
            pad(b"\x01" * length, size)


def test_kem_ciphertext_length_depends_on_the_plaintext_length_only():
    rng = random.Random(47)
    recipient = G * rng.randrange(1, N)
    for length in (0, 1, 31, 64):
        sizes = set()
        for _ in range(3):
            plaintext = bytes(rng.randrange(256) for _ in range(length))
            box = seal(recipient, plaintext, bytes(rng.randrange(256) for _ in range(rng.randrange(40))))
            sizes.add((len(box.ciphertext), len(canonical_bytes(box.to_obj()))))
        empty_wire = len(canonical_bytes(seal(recipient, b"", b"").to_obj()))
        assert sizes == {(length + 16, empty_wire + 2 * length)}


# =============================================================================
# keystore.py
#
# Attack classes: a key file (writable by an attacker who does not know the
# password) that dictates how much memory and time one decryption attempt
# costs, error messages that tell a wrong password from a modified file, a
# temporary file that is readable by others at some point, paths that are
# symbolic links.
# =============================================================================

_KS_PASSWORD = "review-crypto2 passphrase"
_KS_SECRET = bytes(range(1, 33))
_KS_FAST = 2**10


def _count_kdf(monkeypatch, fake_above: int = 2**12) -> list[int]:
    """Record every scrypt cost the keystore asks for.  Costs above ``fake_above``
    are not actually computed (a constant key is returned), so the tests stay fast."""
    calls: list[int] = []
    real = hashlib.scrypt

    def spy(password, *, salt, n, r, p, maxmem, dklen):
        calls.append(n)
        assert maxmem >= 128 * r * (n + p + 2)
        if n > fake_above:
            return hashlib.sha256(b"fake scrypt" + password + salt + n.to_bytes(4, "big")).digest()
        return real(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=dklen)

    monkeypatch.setattr(keystore.hashlib, "scrypt", spy)
    return calls


def test_keystore_a_modified_file_cannot_raise_the_cost_of_a_decryption_attempt(monkeypatch):
    """Before the fix: the cost field is read from the file before anything is
    authenticated, and one attempt on a file saying n = 2**20 used 1 GiB and 3.4 s."""
    sealed = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="validator", scrypt_n=_KS_FAST)
    calls = _count_kdf(monkeypatch)
    cap = keystore.DEFAULT_MAX_DECRYPT_SCRYPT_N
    assert keystore.DEFAULT_SCRYPT_N <= cap < keystore.MAX_SCRYPT_N
    assert 128 * keystore.SCRYPT_R * cap <= 128 * 2**20  # at most 128 MiB by default
    n = cap * 2
    while n <= keystore.MAX_SCRYPT_N:
        hostile = {**sealed, "n": n}
        for password in (_KS_PASSWORD, "not the password"):
            with pytest.raises(CryptoError) as info:
                keystore.decrypt_key(hostile, password)
            assert str(info.value) == keystore.KDF_TOO_COSTLY
            assert info.value.__cause__ is None
        n *= 2
    assert calls == []  # refused before any key derivation
    assert keystore.KDF_TOO_COSTLY not in (keystore.DECRYPT_FAILED, keystore.KDF_FAILED)
    # the untouched file still opens, and a cost up to the cap is still honoured without asking
    assert keystore.decrypt_key(sealed, _KS_PASSWORD) == ("validator", _KS_SECRET)
    with pytest.raises(CryptoError) as info:
        keystore.decrypt_key({**sealed, "n": cap}, _KS_PASSWORD)
    assert str(info.value) == keystore.DECRYPT_FAILED  # reached the KDF; the tag then fails
    assert calls == [_KS_FAST, cap]


def test_keystore_larger_costs_are_an_explicit_choice_of_the_caller(monkeypatch):
    calls = _count_kdf(monkeypatch)
    top = keystore.MAX_SCRYPT_N
    strong = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="trustee", scrypt_n=top)  # the writer opted in
    assert strong["n"] == top and calls == [top]
    with pytest.raises(CryptoError) as info:
        keystore.decrypt_key(strong, _KS_PASSWORD)
    assert str(info.value) == keystore.KDF_TOO_COSTLY and calls == [top]
    with pytest.raises(CryptoError) as info:
        keystore.decrypt_key(strong, _KS_PASSWORD, max_scrypt_n=top // 2)
    assert str(info.value) == keystore.KDF_TOO_COSTLY and calls == [top]
    assert keystore.decrypt_key(strong, _KS_PASSWORD, max_scrypt_n=top) == ("trustee", _KS_SECRET)
    assert calls == [top, top]
    # the limit can also be lowered, for a host that must not spend even the default
    usual = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="k")
    assert usual["n"] == keystore.DEFAULT_SCRYPT_N
    del calls[:]
    with pytest.raises(CryptoError) as info:
        keystore.decrypt_key(usual, _KS_PASSWORD, max_scrypt_n=keystore.MIN_SCRYPT_N)
    assert str(info.value) == keystore.KDF_TOO_COSTLY and calls == []
    assert keystore.decrypt_key(usual, _KS_PASSWORD) == ("k", _KS_SECRET)  # default files need no opt-in
    assert keystore.decrypt_key(usual, _KS_PASSWORD, max_scrypt_n=keystore.DEFAULT_SCRYPT_N) == ("k", _KS_SECRET)


@pytest.mark.parametrize("limit", [0, 1, 2**9, 2**21, 2**40, 3000, 2**15 + 1, -(2**15), True, None, 32768.0, "32768"])
def test_keystore_the_cost_limit_itself_is_validated(monkeypatch, limit):
    sealed = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="k", scrypt_n=_KS_FAST)
    calls = _count_kdf(monkeypatch)
    with pytest.raises(CryptoError) as info:
        keystore.decrypt_key(sealed, _KS_PASSWORD, max_scrypt_n=limit)
    assert str(info.value) not in (keystore.DECRYPT_FAILED, keystore.KDF_FAILED, keystore.KDF_TOO_COSTLY)
    assert calls == []
    with pytest.raises(TypeError):
        keystore.decrypt_key(sealed, _KS_PASSWORD, 2**20)  # type: ignore[misc]  # keyword only: no accidental opt-in


def test_keystore_errors_do_not_tell_a_wrong_password_from_a_modified_file(monkeypatch):
    sealed = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="validator", public="pk", scrypt_n=_KS_FAST)
    other = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="validator", public="pk", scrypt_n=_KS_FAST)
    cap = keystore.DEFAULT_MAX_DECRYPT_SCRYPT_N
    _count_kdf(monkeypatch)
    failures = [
        (sealed, "wrong password"),
        ({**sealed, "ct": other["ct"]}, _KS_PASSWORD),
        ({**sealed, "nonce": other["nonce"]}, _KS_PASSWORD),
        ({**sealed, "salt": other["salt"]}, _KS_PASSWORD),
        ({**sealed, "kind": "administrator"}, _KS_PASSWORD),
        ({**sealed, "public": "pk2"}, _KS_PASSWORD),
        ({**sealed, "n": _KS_FAST * 2}, _KS_PASSWORD),  # a lowered or raised cost within the limit
        ({**sealed, "n": cap}, _KS_PASSWORD),
        ({**sealed, "n": 2**21}, _KS_PASSWORD),  # outside the format: malformed, not "too costly"
        ({**sealed, "n": 2**21, "salt": "00"}, _KS_PASSWORD),
        ({**sealed, "n": cap * 2, "salt": "00"}, _KS_PASSWORD),  # malformed and costly: malformed wins
        ({**sealed, "version": 2}, _KS_PASSWORD),
        ({k: v for k, v in sealed.items() if k != "kind"}, _KS_PASSWORD),
        (None, _KS_PASSWORD),
    ]
    seen = set()
    for obj, password in failures:
        with pytest.raises(CryptoError) as info:
            keystore.decrypt_key(obj, password)  # type: ignore[arg-type]
        seen.add((type(info.value), str(info.value)))
    assert seen == {(CryptoError, keystore.DECRYPT_FAILED)}
    # "too costly" depends on the public cost field and the caller's limit alone, never on the password
    for password in (_KS_PASSWORD, "wrong password", "x"):
        with pytest.raises(CryptoError, match="max_scrypt_n"):
            keystore.decrypt_key({**sealed, "n": cap * 2}, password)


@pytest.mark.slow
def test_keystore_the_default_limit_really_runs_at_its_stated_cost():
    """128 MiB and well under a second per attempt on a 2020s machine; not faked."""
    cap = keystore.DEFAULT_MAX_DECRYPT_SCRYPT_N
    sealed = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="k", scrypt_n=cap)
    assert keystore.decrypt_key(sealed, _KS_PASSWORD) == ("k", _KS_SECRET)


def test_keystore_the_temporary_file_is_private_at_every_step(tmp_path, monkeypatch):
    """Watch the directory at creation, each write, each fsync and the final move, with
    the most permissive umask: nothing in it is ever readable by group or others."""
    first = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="k", scrypt_n=_KS_FAST)
    second = keystore.encrypt_key(_KS_SECRET, "another", kind="k", scrypt_n=_KS_FAST)
    target = tmp_path / "node.key"
    observed: list[tuple[str, str, int]] = []

    def look(step: str) -> None:
        for name in os.listdir(tmp_path):
            info = os.lstat(tmp_path / name)
            assert stat.S_ISREG(info.st_mode)
            observed.append((step, name, stat.S_IMODE(info.st_mode)))

    def watching(step: str, real):
        def wrapper(*args, **kwargs):
            if step in ("fchmod", "write", "fsync", "link", "replace"):
                look("before " + step)
            result = real(*args, **kwargs)
            look("after " + step)
            return result

        return wrapper

    monkeypatch.setattr(keystore.tempfile, "mkstemp", watching("mkstemp", tempfile.mkstemp))
    monkeypatch.setattr(keystore.os, "fchmod", watching("fchmod", os.fchmod))
    monkeypatch.setattr(keystore.os, "write", watching("write", os.write))
    monkeypatch.setattr(keystore.os, "fsync", watching("fsync", os.fsync))
    monkeypatch.setattr(keystore.os, "link", watching("link", os.link))
    monkeypatch.setattr(keystore.os, "replace", watching("replace", os.replace))
    previous = os.umask(0)
    try:
        keystore.save_keyfile(target, first)
        keystore.save_keyfile(target, second, overwrite=True)
    finally:
        os.umask(previous)
        monkeypatch.undo()
    steps = {step for step, _, _ in observed}
    wanted = {"after mkstemp", "before fchmod", "after fchmod", "before write", "after fsync"}
    assert wanted | {"after link", "after replace"} <= steps
    assert all(mode & 0o077 == 0 for _, _, mode in observed), observed
    temporary = {name for _, name, _ in observed if name != "node.key"}
    assert len(temporary) == 2 and all(n.startswith(".node.key.") and n.endswith(".tmp") for n in temporary)
    assert os.listdir(tmp_path) == ["node.key"]
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o600
    assert keystore.decrypt_key(keystore.load_keyfile(target), "another") == ("k", _KS_SECRET)


def test_keystore_symbolic_links_are_never_written_through_and_reading_follows_them(tmp_path):
    sealed = keystore.encrypt_key(_KS_SECRET, _KS_PASSWORD, kind="k", scrypt_n=_KS_FAST)
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    elsewhere = tmp_path / "elsewhere.key"
    link = real_dir / "node.key"
    os.symlink(elsewhere, link)  # dangling: writing through it would create a file the caller never named
    with pytest.raises(StorageError):
        keystore.save_keyfile(link, sealed)
    assert not elsewhere.exists() and os.path.islink(link)
    keystore.save_keyfile(link, sealed, overwrite=True)  # replaces the link itself
    assert not elsewhere.exists() and not os.path.islink(link)
    assert keystore.load_keyfile(link) == sealed
    # a directory reached through a link is an ordinary directory
    alias = tmp_path / "alias"
    os.symlink(real_dir, alias, target_is_directory=True)
    keystore.save_keyfile(alias / "second.key", sealed)
    assert keystore.load_keyfile(real_dir / "second.key") == sealed
    assert sorted(os.listdir(real_dir)) == ["node.key", "second.key"]
    # reading follows links (documented): whoever can plant a link could have planted the file
    pointer = tmp_path / "pointer.key"
    os.symlink(real_dir / "second.key", pointer)
    assert keystore.load_keyfile(pointer) == sealed
    # ... and what a link points at is never echoed back in an error
    private = tmp_path / "private.txt"
    private.write_text("TOP-SECRET-CONTENT that is not a key file")
    os.symlink(private, tmp_path / "trap.key")
    with pytest.raises(StorageError) as info:
        keystore.load_keyfile(tmp_path / "trap.key")
    chain, error = [], info.value
    while error is not None:
        chain.append(repr(error) + str(error))
        error = error.__cause__ or error.__context__  # type: ignore[assignment]
    assert "TOP-SECRET" not in "".join(chain)


# =============================================================================
# All reviewed modules together
#
# Attack class: an argument of the wrong type (which a decoder bug upstream, or
# a caller's mistake, can deliver) turning a "returns False" verifier into a
# crash, or a documented CryptoError into a TypeError that a handler written
# for MediVoteError does not catch.
# =============================================================================


def test_errors_keep_the_distinctions_the_reviewed_modules_rely_on():
    assert issubclass(InvalidProof, CryptoError) and issubclass(InvalidPoint, CryptoError)
    for error in (CryptoError, EncodingError, StorageError):
        assert issubclass(error, MediVoteError)
        # nothing here is also a built-in error that a broad handler elsewhere might swallow
        assert not issubclass(error, (ValueError, TypeError, OSError, LookupError, ArithmeticError))
    # callers tell "bad proof", "bad bytes" and "bad disk" apart by class
    for a, b in itertools.permutations((CryptoError, EncodingError, StorageError), 2):
        assert not issubclass(a, b)
    assert not issubclass(CryptoError, InvalidProof)


def test_no_public_function_leaks_an_unexpected_exception_for_wrongly_typed_arguments():
    params = DkgParams(2, 3, b"ctx")
    dealer = DkgDealer(params, 1)
    commitment, share = dealer.commitment, dealer.share_for(2)
    solo = DkgDealer(DkgParams(1, 1, b"c"), 1).commitment
    k = 12345
    key = G * k
    box = seal(key, b"msg", b"ctx")
    partial = partial_decrypt(1, share, H2, b"ctx")
    signer = sigs.SigningKey.generate()
    signature = signer.sign("t", b"m")
    proof = schnorr_prove(5, b"c")
    sealed_key = keystore.encrypt_key(b"s", "pw", kind="k", scrypt_n=_KS_FAST)
    junk: list[Any] = [
        None, True, False, 0, 1, -1, 2, N, N + 1, 2**300, 1.5, float("nan"), "", "a", "00", "t", b"", b"\x00", b"ctx",
        bytearray(b"ctx"), memoryview(b"ctx"), b"\xff" * 32, [], [1], (), (1,), {}, {"c": 1}, set(), object(), range(3),
        G, INFINITY, H2, proof, SigmaProof(0, 0), SigmaProof(-1, N), SigmaProof("1", None),  # type: ignore[arg-type]
        commitment, partial, box, params, dealer, signer, signer.public_key, signature, [commitment], (commitment,),
        [partial], [share],
        DkgCommitment(0, (), proof), DkgCommitment(1, (G, INFINITY), proof),
        DkgCommitment("1", [G], None),  # type: ignore[arg-type]
        PartialDecryption(1, INFINITY, proof), PartialDecryption(None, None, None),  # type: ignore[arg-type]
        SealedBox(INFINITY, b"", proof), SealedBox(None, None, None),  # type: ignore[arg-type]
        SealedBox(G, bytearray(16), proof), SealedBox(G, "00" * 16, proof),  # type: ignore[arg-type]
        SealedBox(G, b"\0" * 16, SigmaProof(1.5, "x")),  # type: ignore[arg-type]
    ]
    verifiers: dict[str, tuple[Any, list[Any]]] = {
        "schnorr_verify": (schnorr_verify, [key, proof, b"c", G]),
        "dleq_verify": (dleq_verify, [G, key, H2, H2 * k, proof, b"c"]),
        "verify_commitment": (verify_commitment, [params, commitment]),
        "verify_share": (verify_share, [commitment, 2, share]),
        "verify_partial": (verify_partial, [key, H2, partial, b"ctx"]),
        "verify_box": (verify_box, [key, box, b"ctx"]),
        "sigs.verify": (sigs.verify, [signer.public_key, "t", b"m", signature]),
        "sigs.is_weak_public_key": (sigs.is_weak_public_key, [signer.public_key]),
    }
    raisers: dict[str, tuple[Any, list[Any]]] = {
        "schnorr_prove": (schnorr_prove, [5, b"c", G]),
        "dleq_prove": (dleq_prove, [5, G, H2, b"c"]),
        "SigmaProof.from_dict": (SigmaProof.from_dict, [proof.to_dict()]),
        "DkgParams": (DkgParams, [2, 3, b"ctx"]),
        "DkgDealer": (DkgDealer, [params, 1, [5, 6]]),
        "share_for": (dealer.share_for, [2]),
        "DkgCommitment.from_obj": (DkgCommitment.from_obj, [commitment.to_obj()]),
        "PartialDecryption.from_obj": (PartialDecryption.from_obj, [partial.to_obj()]),
        "joint_public_key": (joint_public_key, [[solo]]),
        "verification_key": (verification_key, [[solo], 1]),
        "final_share": (final_share, [[share]]),
        "partial_decrypt": (partial_decrypt, [1, share, H2, b"ctx"]),
        "combine_partials": (combine_partials, [[partial], 1]),
        "run_local_dkg": (run_local_dkg, [DkgParams(1, 1, b"c")]),
        "seal": (seal, [key, b"m", b"ctx"]),
        "shared_point": (shared_point, [k, box]),
        "open_box": (open_box, [k, box, b"ctx"]),
        "open_with_shared_point": (open_with_shared_point, [key, box.ephemeral * k, box, b"ctx"]),
        "SealedBox.from_obj": (SealedBox.from_obj, [box.to_obj(), 100]),
        "pad": (pad, [b"m", 16]),
        "unpad": (unpad, [pad(b"m", 16)]),
        "shamir.split": (shamir.split, [5, 2, 3]),
        "shamir.combine": (shamir.combine, [[(1, 5), (2, 6)]]),
        "shamir.lagrange_coefficient": (shamir.lagrange_coefficient, [1, [1, 2], 0]),
        "shamir.eval_polynomial": (shamir.eval_polynomial, [[1, 2], 3]),
        "sigs.SigningKey": (sigs.SigningKey, [bytes(32)]),
        "SigningKey.sign": (signer.sign, ["t", b"m"]),
        "keystore.decrypt_key": (keystore.decrypt_key, [sealed_key, "pw"]),
        "keystore.encrypt_key": (
            lambda secret, password: keystore.encrypt_key(secret, password, kind="k", scrypt_n=_KS_FAST),
            [b"s", "pw"],
        ),
        "keystore.encrypt_key labels": (
            lambda kind, public: keystore.encrypt_key(b"s", "pw", kind=kind, public=public, scrypt_n=_KS_FAST),
            ["k", ""],
        ),
        "keystore.decrypt_key limit": (
            lambda limit: keystore.decrypt_key(sealed_key, "pw", max_scrypt_n=limit),
            [2**15],
        ),
        "codec.from_hex": (lambda text, length: _as_crypto_error(from_hex, text, length), ["00", 1]),
        "codec.to_hex": (lambda data: _as_crypto_error(to_hex, data), [b"\0"]),
        "codec.canonical_loads": (lambda data: _as_crypto_error(canonical_loads, data), [b"1"]),
    }
    problems: list[str] = []
    calls = 0
    for name, (function, good) in verifiers.items():
        assert function(*good) in (True, False)
        for position in range(len(good)):
            for value in junk:
                arguments = list(good)
                arguments[position] = value
                calls += 1
                try:
                    if function(*arguments) not in (True, False):
                        problems.append(f"{name} argument {position}: returned something that is not a bool")
                except Exception as error:  # noqa: BLE001 - the point of the test
                    problems.append(f"{name} argument {position} = {value!r:.40}: {type(error).__name__}")
    for name, (function, good) in raisers.items():
        function(*good)
        for position in range(len(good)):
            for value in junk:
                arguments = list(good)
                arguments[position] = value
                calls += 1
                try:
                    function(*arguments)
                except CryptoError:
                    pass
                except Exception as error:  # noqa: BLE001
                    problems.append(f"{name} argument {position} = {value!r:.40}: {type(error).__name__}")
    assert problems == [] and calls > 3000


def _as_crypto_error(function: Any, *arguments: Any) -> Any:
    """The codec raises EncodingError, a sibling of CryptoError; map it so one loop can check both."""
    try:
        return function(*arguments)
    except EncodingError as error:
        raise CryptoError(str(error)) from None


def test_threshold_local_ceremony_helper_agrees_with_the_reference():
    params = DkgParams(2, 3, b"review-crypto2/local")
    joint, shares, keys, commitments = run_local_dkg(params)
    assert all(verify_commitment(params, commitment) for commitment in commitments)
    assert [_ref(point) for point in keys] == [_ref_mul(share, _REF_G) for share in shares]
    assert joint == joint_public_key(commitments) and keys == [verification_key(commitments, j) for j in (1, 2, 3)]
    polynomial = _ref_interpolate(list(zip((1, 2, 3), shares))[:2])
    assert _ref(joint) == _ref_mul(polynomial[0], _REF_G) and _ref_eval(polynomial, 3) == shares[2]
