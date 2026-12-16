"""Generate the cross-language test vectors for the JavaScript cryptography.

The browser code under ``web/js/medivote`` must produce and accept exactly the
bytes the Python node does.  This tool writes ``tests/vectors/crypto_v1.json``
with two parts:

``deterministic``
    Values that depend on nothing but the code: canonical encodings of tricky
    values, byte strings the canonical decoder must refuse, tagged hashes,
    hash-to-scalar, hash-to-point, scalar multiplications, key images,
    ElGamal ciphertexts for fixed randomness, padding, and the key schedule of
    a sealed box for a fixed ephemeral scalar.  ``tests/unit/test_vectors.py``
    regenerates this part and fails when the committed file differs.

``proofs``
    Proofs, signatures, ciphertexts and sealed boxes made by the Python code
    with fresh randomness, with every public input needed to check them.  They
    differ on every run; the tests verify them instead of comparing them.

Regenerate with one command, from the repository root::

    python3 tools/gen_vectors.py

``--check`` verifies the committed file without writing; ``--out PATH`` writes
somewhere else (the interop test uses that for a fresh file on every run).

Every secret in the file is a test key derived from a public label with
:func:`medivote.crypto.group.hash_to_scalar`.  None of them protects anything.
"""

from __future__ import annotations

import argparse
import functools
import json
import sys
from pathlib import Path
from typing import Any

_REPOSITORY = str(Path(__file__).resolve().parent.parent)
if _REPOSITORY not in sys.path:  # run as a script: make the repository importable
    sys.path.insert(0, _REPOSITORY)

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

from medivote.codec import (  # noqa: E402
    MAX_DEPTH,
    MAX_SAFE_INT,
    canonical_bytes,
    canonical_loads,
    hash_obj,
    tagged_hash,
)
from medivote.crypto import bitproof, elgamal, kem, ring, sigma  # noqa: E402
from medivote.crypto.group import (  # noqa: E402
    G,
    N,
    P,
    Point,
    base_mul,
    hash_to_point,
    hash_to_scalar,
    multi_mul,
    scalar_from_hex,
    scalar_to_hex,
)
from medivote.errors import CryptoError, EncodingError, MediVoteError  # noqa: E402

VERSION = 1
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = ROOT / "tests" / "vectors" / "crypto_v1.json"

Json = dict[str, Any]


# -- helpers ---------------------------------------------------------------------


def vector_key(label: str) -> int:
    """A reproducible, non-secret scalar for the vectors."""
    key = hash_to_scalar("vectors/key", label.encode())
    assert key != 0
    return key


def _point(point: Point) -> str | None:
    """Hex of a point, or ``None`` for the point at infinity (it has no encoding)."""
    return None if point.is_infinity else point.to_hex()


def _nested(depth: int, inner: Any) -> Any:
    """``inner`` wrapped in ``depth`` lists."""
    value = inner
    for _ in range(depth):
        value = [value]
    return value


def _rejects_encoding(value: Any) -> bool:
    try:
        canonical_bytes(value)
    except EncodingError:
        return True
    return False


def _rejects_loading(data: bytes) -> bool:
    try:
        canonical_loads(data)
    except EncodingError:
        return True
    return False


# -- deterministic part ------------------------------------------------------------

_CONTROL = "".join(chr(i) for i in range(0x20))

#: Values whose canonical encoding both implementations must agree on.
CANONICAL_VALUES: list[Any] = [
    None,
    True,
    False,
    0,
    1,
    -1,
    10**15,
    MAX_SAFE_INT,
    -MAX_SAFE_INT,
    "",
    "plain",
    'quote " backslash \\ slash /',
    _CONTROL,
    "\x7f\x80\xa0",
    "Zo\u00eb \u2603",
    "line\u2028and\u2029separators",
    "\ufeffbom and \uffff",
    "\U0001f600 astral \U0010ffff",
    "\ud7ff\ue000",
    [],
    {},
    [[], {}, [[]], [{}]],
    [1, "1", True, None, [1, "1", True, None]],
    {"b": 1, "a": [True, None, "x"]},
    {"a": {"b": {"c": {"d": [1, 2, {"e": None}]}}}},
    # Key order is by code point; these would sort differently as numbers,
    # case-insensitively, or with JavaScript's integer-keys-first rule.
    {"10": 1, "9": 2, "2": 3, "1": 4, "01": 5, "-1": 6, "0": 7},
    {"a": 1, "B": 2, "_": 3, "A": 4, "b": 5, "~": 6, " ": 7, "!": 8, "a b": 9, "ab": 10, "a.b": 11},
    {"key with \" quote": 1, "key with \\ backslash": 2, "key/with/slash": 3},
    {"__proto__": 1, "constructor": 2, "toString": 3, "hasOwnProperty": 4, "length": 5},
    {"n": MAX_SAFE_INT, "s": 'a"b\\c\n', "l": [1, {"k": None}], "f": False},
    {"ct": "00ff", "ephemeral": "02" + "ab" * 32, "proof": {"c": "00" * 32, "s": "ff" * 32}},
    _nested(MAX_DEPTH, 0),  # a scalar at the deepest level allowed
    _nested(MAX_DEPTH, []),  # an empty list at that level
    _nested(MAX_DEPTH - 1, {"k": 0}),
]

#: JSON-representable values that have no canonical encoding in either language.
#: (The float 1.0 is not here: JavaScript cannot tell it from the integer 1.)
UNENCODABLE_VALUES: list[Any] = [
    1.5,
    0.1,
    -2.5,
    1e300,
    MAX_SAFE_INT + 1,
    -MAX_SAFE_INT - 1,
    2**64,
    [1, 2, 1.5],
    {"a": {"b": MAX_SAFE_INT + 1}},
    {"": 1},
    {"\u00e9": 1},
    {"a\n": 1},
    {"\x7f": 1},
    {"tab\t": 1},
    {"ok": {"": 1}},
    "\ud800",
    "\udc00",
    "a\udfffb",
    "\udc00\ud800",
    ["\ud83d"],
    {"k": "\ude00"},
    _nested(MAX_DEPTH + 1, 0),
    _nested(MAX_DEPTH + 1, []),
    _nested(MAX_DEPTH, [0]),
    _nested(MAX_DEPTH, {"k": 0}),
    _nested(40, []),
]

#: Byte strings that are JSON, or nearly, but not the canonical encoding of anything.
NON_CANONICAL_BYTES: list[bytes] = [
    b"",
    b" ",
    b'{"a": 1}',
    b'{"b":1,"a":2}',
    b'{"a":1,"a":1}',
    b'{"a":1,"a":2}',
    b'{"__proto__":1,"__proto__":2}',
    b'{"a":1.0}',
    b'{"a":1e2}',
    b"1E2",
    b"1.5",
    b"[1.5]",
    b"NaN",
    b"Infinity",
    b"-Infinity",
    b"undefined",
    b'{"a":1}\n',
    b" 1",
    b"1 ",
    b"true ",
    b"\t[]",
    b'["\\u0041"]',
    b'"\\u00e9"',
    b'"\\/"',
    b'"\\ud83d\\ude00"',
    b'"\\ud800"',
    b'"\\udc00"',
    b'"\xed\xa0\x80"',  # a surrogate encoded directly: not UTF-8
    b'"\xc0\xaf"',  # overlong encoding
    b'"\xf4\x90\x80\x80"',  # above U+10FFFF
    b"\xff",
    b'"\x80"',
    b"\xef\xbb\xbf{}",  # byte order mark
    b'"a\x00b"',
    b'"a\nb"',
    b'"\\x41"',
    b"'a'",
    b"{'a':1}",
    b"{a:1}",
    b"{",
    b"}",
    b"[",
    b"[1,]",
    b"[,1]",
    b'{"a":1,}',
    b"[01]",
    b"01",
    b"+1",
    b"-",
    b"--1",
    b"0x10",
    b'{"a":-0}',
    b"-0",
    b"9007199254740992",
    b"-9007199254740992",
    b"9007199254740993",
    b"18446744073709551616",
    b"1" + b"0" * 400,
    b"1e400",
    b'{"":1}',
    b'{"\xc3\xa9":1}',
    b'{"a\\n":1}',
    b'{"a":1}{"a":1}',
    b"[] []",
    b"nul",
    b"True",
    b"null\x00",
    b"\x00",
    b"[" * 40 + b"]" * 40,
    b"[" * 33 + b"0" + b"]" * 33,
    b"[" * 5000,
]


def codec_vectors() -> Json:
    canonical: list[Json] = []
    for value in CANONICAL_VALUES:
        encoded = canonical_bytes(value)
        assert canonical_loads(encoded) == value
        canonical.append({"value": value, "hex": encoded.hex()})
    for value in UNENCODABLE_VALUES:
        assert _rejects_encoding(value), value
    for data in NON_CANONICAL_BYTES:
        assert _rejects_loading(data), data
    return {
        "canonical": canonical,
        "unencodable": UNENCODABLE_VALUES,
        "non_canonical_hex": [data.hex() for data in NON_CANONICAL_BYTES],
    }


_HASH_INPUTS: list[tuple[str, list[bytes]]] = [
    ("a", []),
    ("a", [b""]),
    ("a", [b"", b""]),
    ("a", [b"x"]),
    ("b", [b"x"]),
    ("a", [b"xy"]),
    ("a", [b"x", b"y"]),
    ("a", [b"x", b""]),
    ("", [b"empty tag"]),
    ("medivote/test/tag", [b"part one", b"part two", b"\x00" * 32]),
    ("medivote/t\u00e9st/\u2603/\U0001f600", [b"non-ASCII tag"]),
    ("medivote/test/long", [bytes(range(256)) * 4, b"tail"]),
    ("medivote/test/blocks", [b"\xaa" * 55, b"\xbb" * 56, b"\xcc" * 63, b"\xdd" * 64, b"\xee" * 65]),
]


def hash_vectors() -> Json:
    tagged = [
        {"tag": tag, "parts": [p.hex() for p in parts], "digest": tagged_hash(tag, *parts).hex()}
        for tag, parts in _HASH_INPUTS
    ]
    hashed_objects: list[Any] = [{"a": 1}, [], {"b": [1, 2, {"c": "\u2603"}], "a": None}, "text", 7]
    objects = [
        {"tag": "medivote/test/obj", "value": value, "digest": hash_obj("medivote/test/obj", value).hex()}
        for value in hashed_objects
    ]
    scalars = [
        {"tag": tag, "parts": [p.hex() for p in parts], "scalar": scalar_to_hex(hash_to_scalar(tag, *parts))}
        for tag, parts in _HASH_INPUTS
    ]
    points = [
        {"tag": tag, "parts": [p.hex() for p in parts], "point": hash_to_point(tag, *parts).to_hex()}
        for tag, parts in _HASH_INPUTS
        + [("vectors/h2c", [i.to_bytes(4, "big")]) for i in range(12)]
        + [("ring/link", [b"medivote-kat/election"])]
    ]
    challenges = [
        {
            "tag": tag,
            "parts": [p.hex() for p in parts],
            "scalar": scalar_to_hex(sigma.challenge(tag, *parts)),
        }
        for tag, parts in (("schnorr", [b"a", b"b"]), ("lsag", [b""]), ("x", []))
    ]
    return {
        "tagged_hash": tagged,
        "hash_obj": objects,
        "hash_to_scalar": scalars,
        "hash_to_point": points,
        "challenge": challenges,
    }


_EDGE_SCALARS = [1, 2, 3, 15, 16, 17, 255, 2**128, 2**255, N - 2, N - 1, (N - 1) // 2, (N + 1) // 2]


def group_vectors() -> Json:
    hashed = [vector_key(f"scalar/{i}") for i in range(6)]
    other = hash_to_point("vectors/base")
    third = base_mul(vector_key("third"))
    base = [{"k": scalar_to_hex(k), "point": base_mul(k).to_hex()} for k in _EDGE_SCALARS + hashed]
    mul = [
        {"k": scalar_to_hex(k), "base": pt.to_hex(), "point": (pt * k).to_hex()}
        for pt in (other, third)
        for k in _EDGE_SCALARS[:6] + [N - 1] + hashed[:3]
    ]
    add_cases = [
        (G, G),
        (G, other),
        (other, third),
        (third, -third),
        (other, -G),
        (G * (N - 1), G),
        (G * (N - 1), G * 2),
    ]
    add = [{"a": a.to_hex(), "b": b.to_hex(), "sum": _point(a + b)} for a, b in add_cases]
    neg = [{"a": a.to_hex(), "neg": (-a).to_hex()} for a in (G, other, third)]
    multi_cases: list[list[tuple[int, Point]]] = [
        [],
        [(0, G)],
        [(5, G)],
        [(hashed[0], G), (hashed[1], other)],
        [(hashed[0], other), (hashed[1], third)],
        [(hashed[2], G), (hashed[3], other), (hashed[4], third), (hashed[5], G)],
        [(5, other), (N - 5, other)],
        [(N - 1, G), (1, G)],
        [(0, other), (hashed[0], third), (0, G)],
        [(1, other), (1, other)],
        [(hashed[0], other), (hashed[0], -other), (7, third)],
    ]
    multi = [
        {
            "pairs": [[scalar_to_hex(k), pt.to_hex()] for k, pt in pairs],
            "point": _point(multi_mul(pairs)),
        }
        for pairs in multi_cases
    ]
    g_hex = G.to_hex()
    invalid_points = [
        "",
        g_hex[:-2],
        g_hex + "00",
        g_hex.upper(),
        "00" * 33,
        "04" + g_hex[2:],
        "00" + g_hex[2:],
        "05" + g_hex[2:],
        "02" + P.to_bytes(32, "big").hex(),
        "02" + (P + 1).to_bytes(32, "big").hex(),
        "02" + "ff" * 32,
        "02" + (5).to_bytes(32, "big").hex(),  # x = 5 is not on the curve
        "03" + (5).to_bytes(32, "big").hex(),
        "zz" * 33,
        " " + g_hex[1:],
        g_hex[:-1] + " ",
        g_hex[:64] + "  ",
        "0x" + g_hex[2:],
        g_hex[:-1] + "g",
        "04" + G.x.to_bytes(32, "big").hex() + G.y.to_bytes(32, "big").hex(),
    ]
    for text in invalid_points:
        try:
            Point.from_hex(text)
        except CryptoError:
            continue
        raise AssertionError(f"expected an invalid point: {text!r}")
    one = scalar_to_hex(1)
    invalid_scalars = [
        "",
        one[:-2],
        one + "00",
        scalar_to_hex(N - 1).upper(),
        N.to_bytes(32, "big").hex(),
        (N + 1).to_bytes(32, "big").hex(),
        "ff" * 32,
        "zz" * 32,
        " " + one[1:],
        one[:62] + "  ",
        "0x" + one[2:],
        one[:-1] + "g",
        "-" + one[1:],
    ]
    for text in invalid_scalars:
        try:
            scalar_from_hex(text, allow_zero=True)
        except CryptoError:
            continue
        raise AssertionError(f"expected an invalid scalar: {text!r}")
    return {
        "generator": g_hex,
        "order": N.to_bytes(32, "big").hex(),
        "field": P.to_bytes(32, "big").hex(),
        "base_mul": base,
        "mul": mul,
        "add": add,
        "neg": neg,
        "multi_mul": multi,
        "invalid_points": invalid_points,
        "invalid_scalars": invalid_scalars,
        "valid_scalars": [scalar_to_hex(1), scalar_to_hex(N - 1), scalar_to_hex(vector_key("s"))],
    }


_LINK_TAGS = [b"", b"\x00", b"medivote-kat/election", b"vectors/election-1", b"vectors/election-2"]


def ring_statement_vectors() -> Json:
    secrets_ = [1, 2, N - 1] + [vector_key(f"voter/{i}") for i in range(4)]
    bases = [{"link_tag": tag.hex(), "base": ring.link_base(tag).to_hex()} for tag in _LINK_TAGS]
    images = [
        {
            "secret": scalar_to_hex(x),
            "public": base_mul(x).to_hex(),
            "link_tag": tag.hex(),
            "key_image": ring.key_image(x, tag).to_hex(),
        }
        for tag in _LINK_TAGS[2:]
        for x in secrets_
    ]
    keys = [base_mul(vector_key(f"voter/{i}")) for i in range(6)]
    rings = [[G], [G, G * 2, G * 3], keys[:1], keys[:2], keys, list(reversed(keys)), keys[1:] + keys[:1]]
    digests = [
        {"ring": [member.to_hex() for member in members], "digest": ring.ring_digest(members).hex()}
        for members in rings
    ]
    return {"link_base": bases, "key_image": images, "ring_digest": digests}


def elgamal_vectors() -> Json:
    key = base_mul(vector_key("elgamal/key"))
    other = base_mul(7)
    cases: list[tuple[Point, int, int]] = [
        (other, 1, 0x1234),
        (other, -1, 0x5678),
        (key, 0, 1),
        (key, 1, vector_key("elgamal/r1")),
        (key, 5, vector_key("elgamal/r2")),
        (key, -3, vector_key("elgamal/r3")),
        (key, N + 5, vector_key("elgamal/r2")),
        (key, 2**300 + 1, vector_key("elgamal/r4") + N),
        (key, 65537, N - 1),
    ]
    out: list[Json] = []
    for k, message, randomness in cases:
        ct, used = elgamal.encrypt(k, message, randomness)
        out.append(
            {
                "key": k.to_hex(),
                "message": str(message),
                "randomness": str(randomness),
                "used": scalar_to_hex(used),
                "ciphertext": ct.to_obj(),
            }
        )
    return {"encrypt": out}


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def spec_box_parts(recipient: Point, r: int, plaintext: bytes, context: bytes) -> Json:
    """Every intermediate value of a sealed box with ephemeral scalar ``r``.

    Written from the construction in the ``medivote.crypto.kem`` docstring,
    not by calling its private helpers, so it is an independent statement of
    the format; :func:`spec_box` and the tests check that the module agrees.
    """
    ephemeral = base_mul(r)
    shared = recipient * r
    salt = tagged_hash("medivote/kem/salt", ephemeral.to_bytes(), recipient.to_bytes(), context)
    aad = tagged_hash("medivote/kem/aad", ephemeral.to_bytes(), recipient.to_bytes(), context)
    key = _hkdf(shared.to_bytes(), salt, b"medivote/kem/key")
    ciphertext = AESGCM(key).encrypt(bytes(12), plaintext, aad)
    pok_context = tagged_hash("medivote/kem/pok", recipient.to_bytes(), context, ciphertext)
    return {
        "recipient": recipient.to_hex(),
        "ephemeral_secret": scalar_to_hex(r),
        "plaintext": plaintext.hex(),
        "context": context.hex(),
        "ephemeral": ephemeral.to_hex(),
        "shared": shared.to_hex(),
        "salt": salt.hex(),
        "aad": aad.hex(),
        "key": key.hex(),
        "ciphertext": ciphertext.hex(),
        "pok_context": pok_context.hex(),
    }


def spec_box(recipient: Point, r: int, plaintext: bytes, context: bytes) -> kem.SealedBox:
    """A sealed box assembled from :func:`spec_box_parts` plus a fresh proof."""
    parts = spec_box_parts(recipient, r, plaintext, context)
    proof = sigma.schnorr_prove(r, bytes.fromhex(parts["pok_context"]))
    return kem.SealedBox(base_mul(r), bytes.fromhex(parts["ciphertext"]), proof)


_PAD_CASES: list[tuple[bytes, int]] = [
    (b"", 2),
    (b"", 64),
    (b"a", 3),
    (b"ab", 6),
    (b"\x00\x00", 5),
    (b"ranking", 32),
    (b"7,3,9,1,4,2,8,5,6,10", 64),
    (bytes(range(256)) + bytes(44), 1024),
]

_UNPAD_REJECTS: list[bytes] = [
    b"",
    b"\x00",
    b"\x00\x01",
    b"\x00\x1f" + bytes(30),
    b"\xff\xff" + bytes(30),
    b"\x00\x07ranking" + bytes(22) + b"\x80",
    b"\x00\x00\x01",
    b"\x00\x01a\x01",
]


def kem_vectors() -> Json:
    for bad in _UNPAD_REJECTS:
        try:
            kem.unpad(bad)
        except CryptoError:
            continue
        raise AssertionError(f"expected bad padding: {bad!r}")
    recipient_secret = vector_key("kem/recipient")
    recipient = base_mul(recipient_secret)
    schedule = [
        spec_box_parts(recipient, vector_key(f"kem/r/{i}"), plaintext, context)
        for i, (plaintext, context) in enumerate(
            [
                (b"", b""),
                (b"ranking: 3,1,2", b"election-1/ballot/key-image-01"),
                (kem.pad(b"7,3,9,1,4,2,8,5,6,10", 64), b"election-1/ballot/key-image-02"),
                (bytes(range(256)) * 3, b"\x00\xff"),
            ]
        )
    ]
    return {
        "pad": [
            {"data": data.hex(), "size": size, "padded": kem.pad(data, size).hex()}
            for data, size in _PAD_CASES
        ],
        "unpad_rejects": [bad.hex() for bad in _UNPAD_REJECTS],
        "recipient_secret": scalar_to_hex(recipient_secret),
        "key_schedule": schedule,
    }


def deterministic() -> Json:
    """The part of the file that depends on nothing but the code."""
    return {
        "codec": codec_vectors(),
        "hash": hash_vectors(),
        "group": group_vectors(),
        "ring": ring_statement_vectors(),
        "elgamal": elgamal_vectors(),
        "kem": kem_vectors(),
    }


# -- proofs made with fresh randomness -----------------------------------------------

RING_SIZES = (1, 2, 3, 8, 32)


def _schnorr_proofs() -> list[Json]:
    out: list[Json] = []
    other = hash_to_point("vectors/base")
    for label, base, context in [
        ("g", G, b"vectors/schnorr"),
        ("empty-context", G, b""),
        ("other-base", other, b"vectors/schnorr/other"),
    ]:
        x = vector_key(f"schnorr/{label}")
        out.append(
            {
                "base": base.to_hex(),
                "public": (base * x).to_hex(),
                "context": context.hex(),
                "proof": sigma.schnorr_prove(x, context, base).to_dict(),
            }
        )
    return out


def _dleq_proofs() -> list[Json]:
    out: list[Json] = []
    h = hash_to_point("vectors/base")
    for label, b1, b2, context in [
        ("g-h", G, h, b"vectors/dleq"),
        ("h-g", h, G, b""),
        ("key-ephemeral", G, base_mul(vector_key("dleq/ephemeral")), b"complaint"),
    ]:
        x = vector_key(f"dleq/{label}")
        out.append(
            {
                "b1": b1.to_hex(),
                "y1": (b1 * x).to_hex(),
                "b2": b2.to_hex(),
                "y2": (b2 * x).to_hex(),
                "context": context.hex(),
                "proof": sigma.dleq_prove(x, b1, b2, context).to_dict(),
            }
        )
    return out


def _ring_signatures() -> list[Json]:
    out: list[Json] = []
    for size in RING_SIZES:
        secrets_ = [vector_key(f"ring/{size}/{i}") for i in range(size)]
        members = [base_mul(x) for x in secrets_]
        index = (size * 7) // 10
        message = b"vectors/ballot digest/%d" % size
        link_tag = b"vectors/election-1" if size != 2 else b""
        signature = ring.sign(message, members, secrets_[index], link_tag)
        out.append(
            {
                "message": message.hex(),
                "link_tag": link_tag.hex(),
                "ring": [member.to_hex() for member in members],
                "signer_index": index,
                "signer_secret": scalar_to_hex(secrets_[index]),
                "signature": signature.to_obj(),
            }
        )
    return out


def _set_proofs() -> list[Json]:
    secret = vector_key("bitproof/key")
    key = base_mul(secret)
    out: list[Json] = []
    cases: list[tuple[int, tuple[int, ...], bytes]] = [
        (0, (0, 1), b"vectors/bit/0"),
        (1, (0, 1), b"vectors/bit/1"),
        (1, (0, 1), b""),
        (7, (7,), b"vectors/single"),
        (-1, (-1, 0, 5), b"vectors/set"),
        (N - 2, (5, 3, N - 2, 10**30, -(10**40)), b"vectors/wide"),
        (15, tuple(range(bitproof.MAX_SET_SIZE)), b"vectors/largest"),
    ]
    for value, allowed, context in cases:
        ct, r = elgamal.encrypt(key, value)
        proof = bitproof.prove_in_set(key, ct, value, r, allowed, context)
        out.append(
            {
                "key": key.to_hex(),
                "ciphertext": ct.to_obj(),
                "allowed": [str(v) for v in allowed],
                "context": context.hex(),
                "proof": proof.to_obj(),
            }
        )
    # The ranking constraint of the pairwise mode: x + y - z is 0 or 1, proven
    # for the combined ciphertext with the combined randomness.
    (cx, rx), (cy, ry), (cz, rz) = (elgamal.encrypt(key, bit) for bit in (1, 0, 1))
    combined = cx + cy - cz
    context = b"vectors/triple"
    proof = bitproof.prove_bit(key, combined, 0, rx + ry - rz, context)
    out.append(
        {
            "key": key.to_hex(),
            "ciphertext": combined.to_obj(),
            "allowed": ["0", "1"],
            "context": context.hex(),
            "proof": proof.to_obj(),
            "parts": [cx.to_obj(), cy.to_obj(), cz.to_obj()],
        }
    )
    return out


def _ciphertexts() -> list[Json]:
    secret = vector_key("elgamal/secret")
    key = base_mul(secret)
    out: list[Json] = []
    for message in (0, 1, 2, 250, 70_000):
        ct, _ = elgamal.encrypt(key, message)
        out.append(
            {
                "secret": scalar_to_hex(secret),
                "key": key.to_hex(),
                "message": str(message),
                "ciphertext": ct.to_obj(),
            }
        )
    return out


def _sealed_boxes() -> list[Json]:
    secret = vector_key("kem/recipient")
    recipient = base_mul(secret)
    out: list[Json] = []
    plaintexts: list[tuple[bytes, bytes]] = [
        (b"", b""),
        (b"ranking: 3,1,2", b"election-1/ballot/key-image-01"),
        (kem.pad(b"7,3,9,1,4,2,8,5,6,10", 64), b"election-1/ballot/key-image-02"),
        (bytes(range(256)) * 4, b"vectors/large"),
    ]
    boxes = [(kem.seal(recipient, plaintext, context), plaintext, context) for plaintext, context in plaintexts]
    # One box assembled from the written specification instead of kem.seal.
    spec_plain, spec_context = b"built from the specification", b"vectors/spec"
    boxes.append((spec_box(recipient, vector_key("kem/spec"), spec_plain, spec_context), spec_plain, spec_context))
    for box, plaintext, context in boxes:
        out.append(
            {
                "recipient_secret": scalar_to_hex(secret),
                "recipient": recipient.to_hex(),
                "context": context.hex(),
                "plaintext": plaintext.hex(),
                "shared_point": kem.shared_point(secret, box).to_hex(),
                "box": box.to_obj(),
            }
        )
    return out


def proofs() -> Json:
    """Python-made proofs, signatures, ciphertexts and boxes (fresh randomness)."""
    return {
        "schnorr": _schnorr_proofs(),
        "dleq": _dleq_proofs(),
        "ring": _ring_signatures(),
        "set_membership": _set_proofs(),
        "elgamal": _ciphertexts(),
        "sealed_box": _sealed_boxes(),
    }


# -- checking stored proofs ------------------------------------------------------------


def verify_proofs(data: Json) -> list[str]:
    """Verify a ``proofs`` section with the Python code; return what failed."""
    failures: list[str] = []

    def expect(condition: bool, what: str) -> None:
        if not condition:
            failures.append(what)

    for i, case in enumerate(data["schnorr"]):
        proof = sigma.SigmaProof.from_dict(case["proof"])
        ok = sigma.schnorr_verify(
            Point.from_hex(case["public"]), proof, bytes.fromhex(case["context"]), Point.from_hex(case["base"])
        )
        expect(ok, f"schnorr[{i}]")
    for i, case in enumerate(data["dleq"]):
        proof = sigma.SigmaProof.from_dict(case["proof"])
        b1, y1, b2, y2 = (Point.from_hex(case[name]) for name in ("b1", "y1", "b2", "y2"))
        expect(sigma.dleq_verify(b1, y1, b2, y2, proof, bytes.fromhex(case["context"])), f"dleq[{i}]")
    for i, case in enumerate(data["ring"]):
        members = [Point.from_hex(text) for text in case["ring"]]
        signature = ring.RingSignature.from_obj(case["signature"], expected_size=len(members))
        message, link_tag = bytes.fromhex(case["message"]), bytes.fromhex(case["link_tag"])
        expect(ring.verify(message, members, signature, link_tag), f"ring[{i}]")
        secret = scalar_from_hex(case["signer_secret"])
        expect(signature.key_image == ring.key_image(secret, link_tag), f"ring[{i}] key image")
        expect(members[case["signer_index"]] == base_mul(secret), f"ring[{i}] signer")
    for i, case in enumerate(data["set_membership"]):
        key = Point.from_hex(case["key"])
        ct = elgamal.Ciphertext.from_obj(case["ciphertext"])
        allowed = [int(text) for text in case["allowed"]]
        set_proof = bitproof.SetMembershipProof.from_obj(case["proof"], expected_size=len(allowed))
        ok = bitproof.verify_in_set(key, ct, allowed, set_proof, bytes.fromhex(case["context"]))
        expect(ok, f"set_membership[{i}]")
        if "parts" in case:
            cx, cy, cz = (elgamal.Ciphertext.from_obj(part) for part in case["parts"])
            expect(cx + cy - cz == ct, f"set_membership[{i}] parts")
    for i, case in enumerate(data["elgamal"]):
        ct = elgamal.Ciphertext.from_obj(case["ciphertext"])
        secret = scalar_from_hex(case["secret"])
        plain = int(case["message"])
        expect(base_mul(secret) == Point.from_hex(case["key"]), f"elgamal[{i}] key")
        expect(elgamal.decrypt_point(secret, ct) == G * plain, f"elgamal[{i}]")
    for i, case in enumerate(data["sealed_box"]):
        box = kem.SealedBox.from_obj(case["box"])
        recipient = Point.from_hex(case["recipient"])
        context, plaintext = bytes.fromhex(case["context"]), bytes.fromhex(case["plaintext"])
        secret = scalar_from_hex(case["recipient_secret"])
        expect(kem.verify_box(recipient, box, context), f"sealed_box[{i}] verify")
        try:
            expect(kem.open_box(secret, box, context) == plaintext, f"sealed_box[{i}] open")
            shared = Point.from_hex(case["shared_point"])
            opened = kem.open_with_shared_point(recipient, shared, box, context)
            expect(opened == plaintext, f"sealed_box[{i}] shared point")
        except CryptoError:
            failures.append(f"sealed_box[{i}] does not open")
    return failures


# -- the file ----------------------------------------------------------------------------


def build() -> Json:
    """The whole vectors document, with freshly made proofs."""
    return {
        "format": "medivote-crypto-vectors",
        "version": VERSION,
        "generator": "tools/gen_vectors.py",
        "note": "Test data.  Every secret here is derived from a public label and protects nothing.",
        "deterministic": deterministic(),
        "proofs": proofs(),
    }


def dumps(document: Json) -> str:
    """The file's text: plain ASCII JSON, sorted keys, one space of indent."""
    return json.dumps(document, indent=1, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"


def write(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(build()), encoding="ascii")


@functools.lru_cache(maxsize=1)
def _deterministic_text() -> str:
    """The deterministic part as text; it cannot change within one process."""
    return dumps({"d": deterministic()})


def check(path: Path) -> list[str]:
    """What is wrong with the vectors file at ``path``; empty when it is current."""
    try:
        document = json.loads(path.read_text(encoding="ascii"))
    except (OSError, ValueError) as exc:
        return [f"cannot read {path}: {exc}"]
    problems: list[str] = []
    if not isinstance(document, dict) or document.get("version") != VERSION:
        return [f"{path} is not a version {VERSION} vectors file"]
    # Compare as text: a lone surrogate and its replacement are different
    # strings, but equal dictionaries could still hide a reordered list.
    if dumps({"d": document.get("deterministic")}) != _deterministic_text():
        problems.append("the deterministic part is stale: run python3 tools/gen_vectors.py")
    try:
        problems.extend(verify_proofs(document["proofs"]))
    except (LookupError, TypeError, ValueError, AttributeError, MediVoteError) as exc:
        problems.append(f"the stored proofs cannot be read: {exc!r}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_PATH, help="file to write or check")
    parser.add_argument("--check", action="store_true", help="verify the file instead of writing it")
    args = parser.parse_args(argv)
    if args.check:
        problems = check(args.out)
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    write(args.out)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
