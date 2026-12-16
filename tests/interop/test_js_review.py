"""Independent review of the JavaScript cryptography: differential tests at scale.

A seeded generator builds, for every primitive, valid wire objects and mutated
ones (boundary scalars, non-canonical points, wrong types, extra and missing
keys, ``__proto__``, truncated lists, tampered statements).  The Python
implementation judges each one; ``web/tests/review_differential.test.mjs`` then
judges the same inputs with the JavaScript implementation and must agree on
accept or reject for every case and on every byte of every deterministic
output.  An object only one side accepts would split what voters and nodes
believe, so a disagreement in either direction fails the test.

The other direction is covered too: the JavaScript side makes proofs, ring
signatures, ciphertexts and sealed boxes for the same seeded statements, and
they are verified and opened here.

Some of those requests name a byte the random number generator is to be stuck
on.  Both sides then make the object with a generator that returns only that
byte, and the two results must be identical.  Every scalar a prover picks is a
hash of the secret, the random bytes and the statement, so equal output means
the JavaScript side derives its nonces and simulated responses from exactly
the inputs the Python side does: same tags, same parts in the same order,
same attempt counter, same position encoding.  Sealed boxes are compared the
same way (ephemeral key, ciphertext and proof).  (A stuck generator is the
failure the hedging exists for; it is also the only way to compare two
randomised provers byte for byte.)

The statements and mutations are reproducible from the seed.  The proofs
themselves use fresh hedged randomness on every run, as the production code
does.  Skipped when ``node`` is not on the PATH.  Like test_js_interop.py this
file starts one kind of process: ``node``, with a fixed argument list, no shell.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import random
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Iterator
from unittest import mock

import pytest

from medivote.codec import canonical_bytes, canonical_loads, from_hex, hash_obj, tagged_hash
from medivote.crypto import bitproof, elgamal, kem, ring, sigma
from medivote.crypto.group import (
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
from medivote.errors import CryptoError, EncodingError, MediVoteError
from tests.interop import ROOT

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

Json = dict[str, Any]
TEST_FILE = "web/tests/review_differential.test.mjs"
TIMEOUT_SECONDS = 600
# Valid objects per primitive; each one also yields about ten mutated ones.
# The default run judges about 1,900 cases in about 10 s.  The slow run judges
# about 7,700 (60 valid and 400 to 1,000 mutated per primitive) in under a
# minute, which is the budget for slow tests.  It was 300, which took over
# three minutes on the shared machine; 80 and 100 both took 72 s there.
# Runs at 200 and 300 were made by hand during the review and agreed: raise
# SLOW to repeat them.
FAST = 12
SLOW = 60

HEX64 = "0123456789abcdef"
STUCK_BYTES = [0x01, 0x00, 0x5A, 0xFF]  # what a broken generator is stuck on, for the byte-for-byte comparison
STUCK_KINDS = ("schnorr", "dleq", "ring", "bit")  # provers whose only randomness is derive_nonce
STUCK_SCALAR_BYTES = (0x01, 0x5A)  # stuck bytes that are also a usable scalar when repeated 32 times
BOUNDARY_SCALARS = [0, 1, 2, N - 1, N, N + 1, 2**256 - 1, 2**255, P, P - 1, (N - 1) // 2]
ODD_KEYS = ["x", "__proto__", "constructor", "toString", "C", "c ", "hasOwnProperty", "0"]


# -- seeded building blocks ---------------------------------------------------------


def _scalar(rng: random.Random) -> int:
    return rng.randrange(1, N)


def _point(rng: random.Random) -> Point:
    return base_mul(_scalar(rng))


def _blob(rng: random.Random, most: int = 40) -> bytes:
    return rng.randbytes(rng.randrange(0, most + 1))


def _hex256(value: int) -> str:
    return f"{value:064x}"


def _odd_point_hex(rng: random.Random) -> str:
    """Strings that look like points: some valid, most not."""
    x = rng.randrange(0, P)
    pick = rng.randrange(12)
    if pick == 0:
        return "02" + _hex256(x)  # on the curve for about half of all x
    if pick == 1:
        return "03" + _hex256(x)
    if pick == 2:
        return rng.choice(["00", "01", "04", "05", "06", "07", "ff"]) + _hex256(x)
    if pick == 3:
        return "02" + _hex256(rng.choice([P, P + 1, P + 2, P + 5, 2**256 - 1]))  # x >= p
    if pick == 4:
        return "02" + _hex256(rng.choice([0, 1, 2, 3, 5, 7]))
    if pick == 5:
        return "00" * 33  # one common "encoding" of infinity
    if pick == 6:
        return _point(rng).to_hex().upper()
    if pick == 7:
        valid = _point(rng)
        return "04" + _hex256(valid.x) + _hex256(valid.y)  # uncompressed
    if pick == 8:
        return _point(rng).to_hex()[:-2]
    if pick == 9:
        return _point(rng).to_hex() + "00"
    if pick == 10:
        text = _point(rng).to_hex()
        at = rng.randrange(len(text))
        return text[:at] + rng.choice([" ", "g", "G", "\uff10", "\x00", "\n", "+", "x"]) + text[at + 1 :]
    # the same x with a reduced-looking but non-canonical value: x + p does not fit, so flip the prefix
    return ("03" if x & 1 else "02") + _hex256(x)


def _odd_scalar_hex(rng: random.Random) -> str:
    pick = rng.randrange(8)
    if pick <= 2:
        return _hex256(rng.choice(BOUNDARY_SCALARS))
    if pick == 3:
        return _hex256(_scalar(rng)).upper()
    if pick == 4:
        return _hex256(_scalar(rng))[:-2]
    if pick == 5:
        return "00" + _hex256(_scalar(rng))
    if pick == 6:
        text = _hex256(_scalar(rng))
        at = rng.randrange(len(text))
        return text[:at] + rng.choice([" ", "g", "A", "\uff11", "\x00", "\n", "-", "_"]) + text[at + 1 :]
    return _hex256(rng.randrange(N, 2**256))


def _paths(obj: Any, here: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    if isinstance(obj, dict):
        for key in sorted(obj):
            yield from _paths(obj[key], here + (key,))
    elif isinstance(obj, list):
        for index, item in enumerate(obj):
            yield from _paths(item, here + (index,))
    else:
        yield here


def _containers(obj: Any, kind: type) -> list[Any]:
    found: list[Any] = [obj] if isinstance(obj, kind) else []
    children = obj.values() if isinstance(obj, dict) else obj if isinstance(obj, list) else []
    for child in children:
        found.extend(_containers(child, kind))
    return found


def _put(obj: Any, path: tuple[Any, ...], value: Any) -> None:
    for step in path[:-1]:
        obj = obj[step]
    obj[path[-1]] = value


def _take(obj: Any, path: tuple[Any, ...]) -> Any:
    for step in path:
        obj = obj[step]
    return obj


def mutate(rng: random.Random, original: Any) -> Any:
    """One structural mutation of a wire object (a dict of hex strings and lists)."""
    obj = copy.deepcopy(original)
    path = rng.choice(list(_paths(obj)))
    leaf = _take(obj, path)
    pick = rng.randrange(13)
    if pick == 0 and isinstance(leaf, str) and leaf:
        at = rng.randrange(len(leaf))
        _put(obj, path, leaf[:at] + rng.choice([c for c in HEX64 if c != leaf[at]]) + leaf[at + 1 :])
    elif pick in (1, 2) and isinstance(leaf, str):
        _put(obj, path, _odd_point_hex(rng) if len(leaf) == 66 else _odd_scalar_hex(rng))
    elif pick == 3 and isinstance(leaf, str):
        _put(obj, path, leaf.upper())
    elif pick == 4 and isinstance(leaf, str):
        _put(obj, path, rng.choice([leaf[:-2], leaf + "00", leaf[:-1], leaf + "0", " " + leaf, leaf + "\n", ""]))
    elif pick == 5:
        _put(obj, path, rng.choice([0, 1, None, True, False, [], {}, 1.5, [leaf], {"x": leaf}, -1, 2**53]))
    elif pick == 6:
        target = rng.choice(_containers(obj, dict) or [{}])
        if target:
            del target[rng.choice(sorted(target))]
    elif pick == 7:
        target = rng.choice(_containers(obj, dict) or [{}])
        target[rng.choice(ODD_KEYS)] = rng.choice([leaf, {}, None, "00"])
    elif pick in (8, 9):
        lists = _containers(obj, list)
        if lists:
            target = rng.choice(lists)
            action = rng.randrange(6)
            if action == 0 and target:
                target.pop()
            elif action == 1 and target:
                target.append(target[rng.randrange(len(target))])
            elif action == 2 and len(target) > 1:
                target[0], target[-1] = target[-1], target[0]
            elif action == 3:
                target.clear()
            elif action == 4:
                target.append(_hex256(0))
            else:
                target.insert(0, _odd_scalar_hex(rng))
        else:
            _put(obj, path, [leaf])
    elif pick == 10:
        return rng.choice([None, [], "", 0, [obj], "null", True])
    elif pick == 11 and isinstance(leaf, str) and len(leaf) == 64:
        _put(obj, path, _hex256(rng.choice(BOUNDARY_SCALARS)))
    else:
        _put(obj, path, _odd_scalar_hex(rng) if not isinstance(leaf, str) or len(leaf) != 66 else _odd_point_hex(rng))
    return obj


# -- what Python says about one input (mirrored in review_differential.test.mjs) ------


def _guard(fn: Callable[[], Any]) -> Any:
    """The value, or the name of the package error it raised (anything else propagates)."""
    try:
        return fn()
    except MediVoteError as error:
        return {"error": type(error).__name__}


def judge_loads(i: Json) -> Json:
    data = bytes.fromhex(i["data"])
    try:
        obj = canonical_loads(data)
    except EncodingError:
        return {"ok": False}
    return {"ok": True, "bytes": canonical_bytes(obj).hex(), "hash": hash_obj("review/obj", obj).hex()}


def judge_hex(i: Json) -> Json:
    try:
        return {"ok": True, "hex": from_hex(i["text"], i["length"]).hex()}
    except EncodingError:
        return {"ok": False}


def judge_point(i: Json) -> Json:
    try:
        point = Point.from_hex(i["text"])
    except CryptoError:
        return {"ok": False}
    product = point * int(i["k"])
    return {"ok": True, "hex": point.to_hex(), "mul": "inf" if product.is_infinity else product.to_hex()}


def judge_scalar(i: Json) -> Json:
    try:
        return {"ok": True, "value": str(scalar_from_hex(i["text"], i["allow_zero"]))}
    except CryptoError:
        return {"ok": False}


def judge_hash(i: Json) -> Json:
    parts = [bytes.fromhex(part) for part in i["parts"]]
    whole = b"".join(parts)
    return {
        "tagged": tagged_hash(i["tag"], *parts).hex(),
        "h2s": scalar_to_hex(hash_to_scalar(i["tag"], *parts)),
        "h2p": hash_to_point(i["tag"], *parts).to_hex(),
        "challenge": scalar_to_hex(sigma.challenge(i["tag"], *parts)),
        "sha256": hashlib.sha256(whole).hexdigest(),
        "sha512": hashlib.sha512(whole).hexdigest(),
    }


def _hex_or_inf(point: Point) -> str:
    return "inf" if point.is_infinity else point.to_hex()


def judge_multimul(i: Json) -> Json:
    pairs = [(int(k), Point.from_hex(p)) for k, p in i["pairs"]]
    total = Point.infinity()
    for k, p in pairs:
        total = total + p * k
    first = pairs[0][1]
    return {
        "multi": _hex_or_inf(multi_mul(pairs)),
        "one_by_one": _hex_or_inf(total),
        "double": _hex_or_inf(first + first),
        "cancel": _hex_or_inf(first - first),
        "neg": _hex_or_inf(-first),
    }


def judge_schnorr(i: Json) -> Json:
    try:
        proof = sigma.SigmaProof.from_dict(i["proof"])
    except CryptoError:
        return {"decoded": False, "valid": False}
    context = bytes.fromhex(i["context"])
    return {"decoded": True, "valid": sigma.schnorr_verify(Point.from_hex(i["y"]), proof, context, Point.from_hex(i["base"]))}


def judge_dleq(i: Json) -> Json:
    try:
        proof = sigma.SigmaProof.from_dict(i["proof"])
    except CryptoError:
        return {"decoded": False, "valid": False}
    b1, y1, b2, y2 = (Point.from_hex(i[name]) for name in ("b1", "y1", "b2", "y2"))
    return {"decoded": True, "valid": sigma.dleq_verify(b1, y1, b2, y2, proof, bytes.fromhex(i["context"]))}


def judge_ring(i: Json) -> Json:
    try:
        signature = ring.RingSignature.from_obj(i["sig"], i["expected_size"])
    except CryptoError:
        return {"decoded": False, "valid": False}
    members = [Point.from_hex(text) for text in i["ring"]]
    valid = ring.verify(bytes.fromhex(i["message"]), members, signature, bytes.fromhex(i["tag"]))
    return {"decoded": True, "valid": valid, "image": signature.key_image.to_hex()}


def _ct_out(fn: Callable[[], elgamal.Ciphertext]) -> Any:
    return _guard(lambda: fn().to_obj())


def judge_elgamal(i: Json) -> Json:
    try:
        a = elgamal.Ciphertext.from_obj(i["a"])
    except CryptoError:
        return {"decoded": False}
    b = elgamal.Ciphertext.from_obj(i["b"])
    k, secret = int(i["k"]), int(i["secret"])
    return {
        "decoded": True,
        "add": _ct_out(lambda: a + b),
        "sub": _ct_out(lambda: a - b),
        "self_sub": _ct_out(lambda: a - a),
        "neg": _ct_out(lambda: -a),
        "scale": _ct_out(lambda: a.scale(k)),
        "sum": _ct_out(lambda: elgamal.sum_ciphertexts([a, b, a])),
        "plain": _guard(lambda: str(elgamal.decrypt(secret, a, int(i["max"])))),
    }


def judge_bit(i: Json) -> Json:
    try:
        proof = bitproof.SetMembershipProof.from_obj(i["proof"], i["expected_size"])
    except CryptoError:
        return {"decoded": False, "valid": False}
    ct = elgamal.Ciphertext.from_obj(i["ct"])
    allowed = [int(text) for text in i["allowed"]]
    key, context = Point.from_hex(i["key"]), bytes.fromhex(i["context"])
    return {
        "decoded": True,
        "valid": bitproof.verify_in_set(key, ct, allowed, proof, context),
        "batch": bitproof.verify_in_set_batch([(key, ct, allowed, proof, context)]),
    }


def judge_box(i: Json) -> Json:
    try:
        box = kem.SealedBox.from_obj(i["box"]) if i["limit"] is None else kem.SealedBox.from_obj(i["box"], i["limit"])
    except CryptoError:
        return {"decoded": False}
    recipient, context, secret = Point.from_hex(i["recipient"]), bytes.fromhex(i["context"]), int(i["secret"])
    out: Json = {
        "decoded": True,
        "verified": kem.verify_box(recipient, box, context),
        "opened": _guard(lambda: kem.open_box(secret, box, context).hex()),
        "reencoded": box.to_obj(),
    }
    if i["shared"] is not None:
        shared = Point.from_hex(i["shared"])
        out["opened_shared"] = _guard(lambda: kem.open_with_shared_point(recipient, shared, box, context).hex())
    return out


def judge_pad(i: Json) -> Json:
    data = bytes.fromhex(i["data"])
    return {
        "pad": _guard(lambda: kem.pad(data, i["size"]).hex()),
        "unpad": _guard(lambda: kem.unpad(data).hex()),
    }


JUDGES: dict[str, Callable[[Json], Json]] = {
    "loads": judge_loads,
    "hex": judge_hex,
    "point": judge_point,
    "scalar": judge_scalar,
    "hash": judge_hash,
    "multimul": judge_multimul,
    "schnorr": judge_schnorr,
    "dleq": judge_dleq,
    "ring": judge_ring,
    "elgamal": judge_elgamal,
    "bit": judge_bit,
    "box": judge_box,
    "pad": judge_pad,
}


# -- generators: inputs only; the verdicts are added afterwards ------------------------


def _json_value(rng: random.Random, depth: int = 0) -> Any:
    pick = rng.randrange(10 if depth < 4 else 6)
    if pick == 0:
        return rng.choice([0, 1, -1, 2**53 - 1, -(2**53 - 1), 2**31, 2**32, 10**15, rng.randrange(-(10**6), 10**6)])
    if pick == 1:
        return rng.choice([True, False, None])
    if pick <= 5:
        alphabet = ["a", "Z", " ", '"', "\\", "/", "\x00", "\x1f", "\x7f", "\n", "\t", "\b", "\f", "\r", "é", "e\u0301", "\u2028",
                    "\u2029", "\ufeff", "\U0001f600", "\U00010000", "\ufffd", "\uffff", "0", "{", "<", "\u00a0", "ǆ"]
        return "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 8)))
    if pick <= 7:
        return [_json_value(rng, depth + 1) for _ in range(rng.randrange(0, 4))]
    keys = ["a", "b", "B", "aa", "a b", "10", "9", "0", "~", " ", "__proto__", "constructor", "toString", "length", "é"[:0] + "k"]
    return {rng.choice(keys): _json_value(rng, depth + 1) for _ in range(rng.randrange(0, 4))}


LOADS_FIXED = [
    b"", b" ", b"1", b"-0", b"0", b"00", b"01", b"-1", b"1.0", b"1e0", b"1E2", b"9007199254740991", b"9007199254740992",
    b"9007199254740993", b"-9007199254740991", b"-9007199254740992", b"1" + b"0" * 30, b"1" + b"0" * 400, b"1" + b"0" * 5000,
    b"NaN", b"Infinity", b"-Infinity", b"null", b"true", b"false", b"nul", b"True", b"[]", b"{}", b"[ ]", b"[1,]", b"[,1]",
    b'{"a":1,"a":1}', b'{"a":1,"a":2}', b'{"b":1,"a":2}', b'{"a":1,"b":2}', b'{"":1}', b'{"a":1,}', b"{'a':1}", b'{a:1}',
    b'{"__proto__":1}', b'{"__proto__":{"x":1}}', b'{"__proto__":null}', b'{"constructor":{"prototype":{"x":1}}}',
    b'{"__proto__":1,"__proto__":2}', b'["__proto__"]', b'{"10":1,"9":2}', b'{"9":2,"10":1}', b'{"a":1}\n', b'\n{"a":1}',
    b'"\\u0041"', b'"A"', b'"\\/"', b'"/"', b'"\\u00e9"', b'"\xc3\xa9"', b'"e\xcc\x81"', b'"\\ud83d\\ude00"', b'"\xf0\x9f\x98\x80"',
    b'"\\ud800"', b'"\\udc00"', b'"\\ud800\\ud800"', b'"\xed\xa0\x80"', b'"\xc0\x80"', b'"\xff"', b'"\\u0000"', b'"\x00"',
    b'"\\u001f"', b'"\\u001F"', b'"\x1f"', b'"\\n"', b'"\n"', b'"\\t"', b'"\\b"', b'"\\f"', b'"\\r"', b'"\\u000a"', b'"\x7f"',
    b'"\\u007f"', b'"\xe2\x80\xa8"', b'"\\u2028"', b'\xef\xbb\xbf1', b'"\xef\xbb\xbf"', b'"\\x41"', b'"\\a"', b'"\\"', b'"',
    b'{"\x7f":1}', b'{"\xc3\xa9":1}', b'{"a\\u0062":1}', b'{"\\u0061":1}', b'{"a\x1f":1}', b'{"~":1}', b'{" ":1}',
    b"1 2", b"[1] [2]", b"[1]]", b"[[1]", b"0x10", b"+1", b".5", b"1.", b"-", b"--1", b"1e", b"1e+2", b"1e400", b"-1e400",
    b"[" * 32 + b"]" * 32, b"[" * 33 + b"]" * 33, b"[" * 34 + b"]" * 34, b"[" * 3000 + b"]" * 3000,
    b'{"a":' * 33 + b"1" + b"}" * 33, b'{"a":' * 32 + b"1" + b"}" * 32, b'[{"a":' * 16 + b"[]" + b"}]" * 16,
    b'[{"a":' * 16 + b"[1]" + b"}]" * 16, b'{"a":[' * 16 + b"{}" + b"]}" * 16, b'{"a":[' * 16 + b'{"a":1}' + b"]}" * 16, b"/**/1", b"1//", b"undefined", b"[undefined]", b"[1,2,3]", b"[1, 2]", b"[1,\t2]",
    b'"\xf4\x90\x80\x80"', b'"\xf4\x8f\xbf\xbf"', b'"\xef\xbf\xbe"', b'"\\uFFFF"', b'"\\uffff"', b'"\xef\xbf\xbf"',
]


def gen_loads(rng: random.Random, count: int) -> Iterator[Json]:
    for data in LOADS_FIXED:
        yield {"data": data.hex()}
    for _ in range(count * 4):
        data = canonical_bytes(_json_value(rng))
        yield {"data": data.hex()}
        raw = bytearray(data)
        pick = rng.randrange(6)
        if pick == 0 and raw:
            raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
        elif pick == 1 and raw:
            del raw[rng.randrange(len(raw))]
        elif pick == 2:
            raw.insert(rng.randrange(len(raw) + 1), rng.choice(b' \n\t,:"\\0-.eE[]{}\x00\xff'))
        elif pick == 3:
            raw = bytearray(json.dumps(_json_value(rng), ensure_ascii=rng.random() < 0.5).encode("utf-8", "surrogatepass"))
        elif pick == 4:
            raw = bytearray(json.dumps(_json_value(rng), sort_keys=True, separators=(",", ":")).encode())
        else:
            raw += rng.choice([b" ", b"\n", b"\x00", b",", b"1", b"]", b"}"])
        yield {"data": bytes(raw).hex()}


def gen_hex(rng: random.Random, count: int) -> Iterator[Json]:
    fixed = ["", "0", "00", "0g", "AB", "ab", "aB", " ab", "ab ", "a b", "ab\n", "\nab", "0x", "0xab", "\uff10\uff10", "ab\x00", "ab cd",
             "abc", "+1", "-1", "１２", "٠٠", "a\u0300b", "\U0001d7ce\U0001d7ce", "ab" * 40]
    for text in fixed:
        for length in (None, 0, 1, 2, 40):
            yield {"text": text, "length": length}
    for _ in range(count * 4):
        data = _blob(rng)
        yield {"text": data.hex(), "length": rng.choice([None, len(data), len(data) + 1, 0, 32])}
        yield {"text": _odd_scalar_hex(rng), "length": rng.choice([None, 32, 31, 33])}


def gen_point(rng: random.Random, count: int) -> Iterator[Json]:
    ks = [0, 1, 2, -1, -2, N, N - 1, N + 1, -N, 2 * N + 3, 2**256, 2**300 + 7, -(2**300), (N + 1) // 2]
    yield {"text": G.to_hex(), "k": "1"}
    for k in ks:
        yield {"text": G.to_hex(), "k": str(k)}
        yield {"text": _point(rng).to_hex(), "k": str(k)}
    for _ in range(count * 4):
        yield {"text": _point(rng).to_hex(), "k": str(rng.choice([_scalar(rng), -_scalar(rng), rng.randrange(2**300), rng.choice(ks)]))}
        for _ in range(3):
            yield {"text": _odd_point_hex(rng), "k": str(_scalar(rng))}


def gen_scalar(rng: random.Random, count: int) -> Iterator[Json]:
    for value in BOUNDARY_SCALARS:
        for allow_zero in (False, True):
            yield {"text": _hex256(value), "allow_zero": allow_zero}
    for _ in range(count * 4):
        yield {"text": _hex256(_scalar(rng)), "allow_zero": rng.random() < 0.5}
        yield {"text": _odd_scalar_hex(rng), "allow_zero": rng.random() < 0.5}


def gen_hash(rng: random.Random, count: int) -> Iterator[Json]:
    tags = ["", "a", "review", "medivote/x", "é", "e\u0301", "\U0001f600", "tag\x00null", "\ufeffbom", "ǆ", "a" * 200]
    lengths = [0, 1, 31, 32, 33, 54, 55, 56, 57, 63, 64, 65, 110, 111, 112, 113, 119, 120, 127, 128, 129, 191, 192, 255, 256, 1000]
    for tag in tags:
        yield {"tag": tag, "parts": []}
        yield {"tag": tag, "parts": [""]}
        yield {"tag": tag, "parts": ["", ""]}
        yield {"tag": tag, "parts": [rng.randbytes(5).hex()]}
    for length in lengths:
        yield {"tag": "review", "parts": [rng.randbytes(length).hex()]}
        yield {"tag": "review", "parts": [(b"\x00" * length).hex(), (b"\xff" * length).hex()]}
    for _ in range(count * 4):
        yield {"tag": rng.choice(tags), "parts": [rng.randbytes(rng.choice(lengths + [rng.randrange(300)])).hex() for _ in range(rng.randrange(4))]}


def gen_multimul(rng: random.Random, count: int) -> Iterator[Json]:
    for _ in range(count * 2):
        points = [_point(rng) for _ in range(rng.randrange(1, 5))]
        pairs: list[list[str]] = []
        for _ in range(rng.randrange(1, 7)):
            point = rng.choice(points + [G, -points[0]])
            k = rng.choice([_scalar(rng), -_scalar(rng), 0, 1, N, N - 1, -1, rng.randrange(2**300), rng.randrange(1, 17)])
            pairs.append([str(k), point.to_hex()])
        if rng.random() < 0.2:  # make it cancel exactly
            first, text = pairs[0]
            pairs.append([str(-int(first)), text])
        yield {"pairs": pairs}


def _contexts(rng: random.Random) -> bytes:
    return rng.choice([b"", b"\x00", b"review", _blob(rng), _blob(rng, 200)])


def gen_schnorr(rng: random.Random, count: int) -> Iterator[Json]:
    for _ in range(count):
        x, context = _scalar(rng), _contexts(rng)
        base = rng.choice([G, _point(rng), hash_to_point("review/base")])
        y = base * x
        good: Json = {"y": y.to_hex(), "base": base.to_hex(), "context": context.hex(), "proof": sigma.schnorr_prove(x, context, base).to_dict()}
        yield good
        yield {**good, "context": (context + b"\x00").hex()}
        yield {**good, "y": (y + G).to_hex()}
        yield {**good, "base": (base + G).to_hex()}
        yield {**good, "proof": {"c": good["proof"]["s"], "s": good["proof"]["c"]}}
        yield {**good, "proof": {"c": _hex256(0), "s": _hex256(_scalar(rng))}}
        for _ in range(3):
            yield {**good, "proof": mutate(rng, good["proof"])}


def gen_dleq(rng: random.Random, count: int) -> Iterator[Json]:
    for _ in range(count):
        x, context = _scalar(rng), _contexts(rng)
        b1, b2 = rng.choice([G, _point(rng)]), _point(rng)
        good: Json = {
            "b1": b1.to_hex(), "y1": (b1 * x).to_hex(), "b2": b2.to_hex(), "y2": (b2 * x).to_hex(),
            "context": context.hex(), "proof": sigma.dleq_prove(x, b1, b2, context).to_dict(),
        }
        yield good
        yield {**good, "context": (b"x" + context).hex()}
        yield {**good, "y2": (b2 * (x + 1)).to_hex()}
        yield {**good, "b1": good["b2"], "b2": good["b1"]}
        yield {**good, "b1": good["b2"], "b2": good["b1"], "y1": good["y2"], "y2": good["y1"]}
        for _ in range(3):
            yield {**good, "proof": mutate(rng, good["proof"])}


def gen_ring(rng: random.Random, count: int) -> Iterator[Json]:
    for number in range(count):
        size = rng.choice([1, 1, 2, 2, 3, 4, 5, 8]) if number else 1
        secrets_ = [_scalar(rng) for _ in range(size)]
        members = [base_mul(x) for x in secrets_]
        position = rng.randrange(size)
        message, tag = _blob(rng), _contexts(rng)
        signature = ring.sign(message, members, secrets_[position], tag).to_obj()
        good: Json = {
            "ring": [member.to_hex() for member in members], "message": message.hex(), "tag": tag.hex(),
            "sig": signature, "expected_size": rng.choice([None, size]),
        }
        yield good
        yield {**good, "message": (message + b"!").hex()}
        yield {**good, "tag": (tag + b"!").hex()}
        yield {**good, "expected_size": size + 1}
        yield {**good, "ring": list(reversed(good["ring"])) if size > 1 else [_point(rng).to_hex()]}
        yield {**good, "ring": good["ring"] + [good["ring"][0]], "sig": {**signature, "s": signature["s"] + [signature["s"][0]]}, "expected_size": None}
        yield {**good, "ring": good["ring"] + [_point(rng).to_hex()], "expected_size": None}
        yield {**good, "sig": {**signature, "key_image": _point(rng).to_hex()}}
        yield {**good, "sig": {**signature, "key_image": ring.key_image(secrets_[position], tag + b"!").to_hex()}}
        for _ in range(4):
            yield {**good, "sig": mutate(rng, signature), "expected_size": rng.choice([None, None, size])}


def gen_elgamal(rng: random.Random, count: int) -> Iterator[Json]:
    for _ in range(count):
        secret = _scalar(rng)
        key = base_mul(secret)
        m1, m2 = rng.choice([0, 1, 2, 5, 63, 64, 65, 100, 4095, 4096, 4097, 5000]), rng.randrange(0, 50)
        a, r = elgamal.encrypt(key, m1, _scalar(rng))
        b, _ = elgamal.encrypt(key, m2, _scalar(rng))
        good: Json = {
            "a": a.to_obj(), "b": b.to_obj(), "k": str(rng.choice([0, 1, 2, -1, N, N - 1, _scalar(rng), 3])),
            "secret": str(secret), "max": str(rng.choice([0, 1, 63, 64, 100, 4096, 5000, 2**16])),
        }
        yield good
        yield {**good, "b": good["a"]}
        yield {**good, "b": (-a).to_obj()}
        yield {**good, "secret": str(_scalar(rng)), "max": "200"}
        for _ in range(3):
            yield {**good, "a": mutate(rng, good["a"])}


def gen_bit(rng: random.Random, count: int) -> Iterator[Json]:
    sets: list[list[int]] = [[0, 1], [0, 1], [0, 1], [1, 0], [0], [5], [0, 1, 2], [3, 1, 4, 5], [-1, 0, 1], [N + 1, 0], list(range(16)), [2**40, 7]]
    for _ in range(count):
        key, context = _point(rng), _contexts(rng)
        allowed = rng.choice(sets)
        value = rng.choice(allowed)
        ct, r = elgamal.encrypt(key, value, _scalar(rng))
        proof = bitproof.prove_in_set(key, ct, value, r, allowed, context).to_obj()
        good: Json = {
            "key": key.to_hex(), "ct": ct.to_obj(), "allowed": [str(v) for v in allowed], "proof": proof,
            "context": context.hex(), "expected_size": rng.choice([None, len(allowed)]),
        }
        yield good
        yield {**good, "context": (context + b"\x01").hex()}
        yield {**good, "key": (key + G).to_hex()}
        yield {**good, "allowed": [str(v + N) for v in allowed]}  # equal modulo N: the same statement
        yield {**good, "allowed": [str(v + 1) for v in allowed]}
        yield {**good, "allowed": list(reversed(good["allowed"]))}
        yield {**good, "allowed": good["allowed"] + [str(allowed[0] + N)], "expected_size": None}  # duplicate modulo N
        yield {**good, "allowed": good["allowed"] + ["77"], "expected_size": None}
        yield {**good, "expected_size": len(allowed) + 1 if len(allowed) < 16 else 1}
        other, _ = elgamal.encrypt(key, value + 1, r)
        yield {**good, "ct": other.to_obj()}
        yield {**good, "proof": {"c": list(reversed(proof["c"])), "s": list(reversed(proof["s"]))}}
        for _ in range(3):
            yield {**good, "proof": mutate(rng, proof)}


def gen_box(rng: random.Random, count: int, big: bool) -> Iterator[Json]:
    sizes = [0, 1, 15, 16, 17, 31, 32, 33, 64, 100, 255, 256, 1000]
    for number in range(count):
        secret = _scalar(rng)
        recipient, context = base_mul(secret), _contexts(rng)
        size = 65536 if big and number == 0 else rng.choice(sizes)
        plaintext = rng.randbytes(size)
        box = kem.seal(recipient, plaintext, context)
        obj = box.to_obj()
        good: Json = {
            "recipient": recipient.to_hex(), "secret": str(secret), "context": context.hex(), "box": obj, "limit": None,
            "shared": kem.shared_point(secret, box).to_hex(),
        }
        yield good
        if size > 2000:
            continue
        yield {**good, "context": (context + b"\x00").hex()}
        yield {**good, "shared": _point(rng).to_hex()}  # a wrong shared point: valid box, fails authentication
        other = _scalar(rng)
        yield {**good, "recipient": base_mul(other).to_hex(), "secret": str(other)}
        yield {**good, "limit": rng.choice([size + 16, size + 15, 16, 15, 65552, 65553, 0, size + 17])}
        # a box whose proof is honest but whose ciphertext is not: only the recipient can tell
        r = _scalar(rng)
        junk = rng.randbytes(16 + rng.choice([0, 1, size]))
        forged = kem.SealedBox(ephemeral=base_mul(r), ciphertext=junk, proof=sigma.schnorr_prove(r, kem._pok_context(recipient, context, junk)))
        yield {**good, "box": forged.to_obj(), "shared": (recipient * r).to_hex()}
        # the ciphertext moved under another honest ephemeral key (re-proved): fails authentication, not the proof
        moved = kem.SealedBox(
            ephemeral=base_mul(r), ciphertext=box.ciphertext,
            proof=sigma.schnorr_prove(r, kem._pok_context(recipient, context, box.ciphertext)),
        )
        yield {**good, "box": moved.to_obj(), "shared": (recipient * r).to_hex()}
        raw = bytearray(box.ciphertext)
        raw[rng.randrange(len(raw))] ^= 1
        yield {**good, "box": {**obj, "ct": bytes(raw).hex()}}
        yield {**good, "box": {**obj, "ct": obj["ct"][:-2]}}
        yield {**good, "box": {**obj, "ct": obj["ct"] + "00"}}
        yield {**good, "box": {**obj, "ct": obj["ct"][:30]}}
        yield {**good, "box": {**obj, "ct": obj["ct"].upper() if obj["ct"].upper() != obj["ct"] else obj["ct"] + "A0"}}
        for _ in range(4):
            yield {**good, "box": mutate(rng, obj)}


def gen_pad(rng: random.Random, count: int) -> Iterator[Json]:
    for size in (0, 1, 2, 3, 65535, 65536, 65537, -1):
        yield {"data": "", "size": size}
        yield {"data": "00", "size": size}
    for data in ("", "00", "0000", "0001", "000100", "000101", "00010100", "00010101", "0002ff", "ffff", "0000ff", "000000"):
        yield {"data": data, "size": 4}
    for _ in range(count * 4):
        blob = _blob(rng, 30)
        size = rng.choice([len(blob) + 2, len(blob) + 1, len(blob) + 3, 64, 2])
        yield {"data": blob.hex(), "size": size}
        if size >= len(blob) + 2:
            padded = bytearray(kem.pad(blob, size))
            yield {"data": bytes(padded).hex(), "size": 64}
            if rng.random() < 0.5:
                padded[rng.randrange(len(padded))] ^= 1 << rng.randrange(8)
                yield {"data": bytes(padded).hex(), "size": 64}


def build_cases(seed: int, count: int) -> list[Json]:
    """Every case with the Python verdict attached; reproducible from the seed apart from proof nonces."""
    rng = random.Random(seed)
    generators: dict[str, Iterator[Json]] = {
        "loads": gen_loads(rng, count),
        "hex": gen_hex(rng, count),
        "point": gen_point(rng, count),
        "scalar": gen_scalar(rng, count),
        "hash": gen_hash(rng, count),
        "multimul": gen_multimul(rng, count),
        "schnorr": gen_schnorr(rng, count),
        "dleq": gen_dleq(rng, count),
        "ring": gen_ring(rng, count),
        "elgamal": gen_elgamal(rng, count),
        "bit": gen_bit(rng, count),
        "box": gen_box(rng, count, big=count >= SLOW),
        "pad": gen_pad(rng, count),
    }
    cases: list[Json] = []
    for kind, inputs in generators.items():
        for i in inputs:
            cases.append({"kind": kind, "in": i, "out": JUDGES[kind](i)})
    return cases


def build_requests(seed: int, count: int) -> list[Json]:
    """Statements (test keys only) for which the JavaScript side makes proofs."""
    rng = random.Random(seed ^ 0x5EED)
    requests: list[Json] = []
    for round_ in range(count):
        made_before = len(requests)
        x, base, context = _scalar(rng), rng.choice([G, _point(rng)]), _contexts(rng)
        requests.append({"kind": "schnorr", "x": str(x), "base": base.to_hex(), "context": context.hex()})
        requests.append({"kind": "dleq", "x": str(x), "b1": base.to_hex(), "b2": _point(rng).to_hex(), "context": context.hex()})
        size = rng.choice([1, 2, 3, 5])
        secrets_ = [_scalar(rng) for _ in range(size)]
        requests.append({
            "kind": "ring", "ring": [base_mul(s).to_hex() for s in secrets_], "secret": str(rng.choice(secrets_)),
            "message": _blob(rng).hex(), "tag": _contexts(rng).hex(),
        })
        allowed = rng.choice([[0, 1], [1, 0], [0], [0, 1, 2, 3], [-1, 5, N + 2]])
        requests.append({
            "kind": "bit", "key": _point(rng).to_hex(), "value": str(rng.choice(allowed)), "randomness": str(rng.choice([_scalar(rng), -_scalar(rng), N + 5])),
            "allowed": [str(v) for v in allowed], "context": context.hex(),
        })
        secret = _scalar(rng)
        requests.append({
            "kind": "box", "secret": str(secret), "plaintext": rng.randbytes(rng.choice([0, 1, 16, 33, 500])).hex(), "context": context.hex(),
        })
        if round_ % 2:  # every other round is made with the generator stuck, by both sides
            byte = STUCK_BYTES[(round_ // 2) % len(STUCK_BYTES)]  # in turn, so even the short run has every kind
            for request in requests[made_before:]:
                # A sealed box also draws a scalar: 32 stuck bytes are one only when they are below N and not zero.
                if request["kind"] in STUCK_KINDS or (request["kind"] == "box" and byte in STUCK_SCALAR_BYTES):
                    request["stuck"] = byte
    return requests


@contextlib.contextmanager
def stuck_generator(byte: int) -> Iterator[None]:
    """Make ``secrets.token_bytes`` return only ``byte`` (test keys only; restored on exit)."""
    with mock.patch.object(secrets, "token_bytes", lambda count=32: bytes([byte]) * count):
        yield


def make_here(request: Json) -> Json:
    """What the Python implementation makes for a request (the mirror of ``make`` in the .mjs file)."""
    kind = request["kind"]
    context = bytes.fromhex(request["context"]) if "context" in request else b""
    if kind == "schnorr":
        return sigma.schnorr_prove(int(request["x"]), context, Point.from_hex(request["base"])).to_dict()
    if kind == "dleq":
        return sigma.dleq_prove(
            int(request["x"]), Point.from_hex(request["b1"]), Point.from_hex(request["b2"]), context
        ).to_dict()
    if kind == "ring":
        members = [Point.from_hex(text) for text in request["ring"]]
        message, tag = bytes.fromhex(request["message"]), bytes.fromhex(request["tag"])
        return ring.sign(message, members, int(request["secret"]), tag).to_obj()
    if kind == "box":
        # JavaScript draws a scalar as 32 generator bytes (rejection sampling); Python asks
        # secrets.randbelow.  Stuck on one byte, the JavaScript draw is that byte 32 times.
        drawn = int.from_bytes(bytes([request["stuck"]]) * 32, "big")
        assert 0 < drawn < N
        with mock.patch.object(kem, "random_scalar", lambda: drawn):
            recipient = base_mul(int(request["secret"]))
            return kem.seal(recipient, bytes.fromhex(request["plaintext"]), context).to_obj()
    assert kind == "bit"
    key, allowed = Point.from_hex(request["key"]), [int(v) for v in request["allowed"]]
    ct, r = elgamal.encrypt(key, int(request["value"]), int(request["randomness"]))
    proof = bitproof.prove_in_set(key, ct, int(request["value"]), r, allowed, context)
    return {"ct": ct.to_obj(), "proof": proof.to_obj()}


def check_made(request: Json, made: Json) -> None:
    """A JavaScript-made object must satisfy the Python verifier for the requested statement.

    When the request names a stuck generator, it must also be, byte for byte,
    what the Python prover makes with its generator stuck the same way.
    """
    if "stuck" in request:
        with stuck_generator(request["stuck"]):
            mine = make_here(request)
        assert made == mine, f"{request['kind']} made with the generator stuck differs:\n{made}\n{mine}"
    kind = request["kind"]
    context = bytes.fromhex(request["context"]) if "context" in request else b""
    if kind == "schnorr":
        x, base = int(request["x"]), Point.from_hex(request["base"])
        assert sigma.schnorr_verify(base * x, sigma.SigmaProof.from_dict(made), context, base)
    elif kind == "dleq":
        x, b1, b2 = int(request["x"]), Point.from_hex(request["b1"]), Point.from_hex(request["b2"])
        assert sigma.dleq_verify(b1, b1 * x, b2, b2 * x, sigma.SigmaProof.from_dict(made), context)
    elif kind == "ring":
        members = [Point.from_hex(text) for text in request["ring"]]
        message, tag = bytes.fromhex(request["message"]), bytes.fromhex(request["tag"])
        signature = ring.RingSignature.from_obj(made, len(members))
        assert ring.verify(message, members, signature, tag)
        assert signature.key_image == ring.key_image(int(request["secret"]), tag)
        assert not ring.verify(message + b"!", members, signature, tag)
    elif kind == "bit":
        key, allowed = Point.from_hex(request["key"]), [int(v) for v in request["allowed"]]
        expected, _ = elgamal.encrypt(key, int(request["value"]), int(request["randomness"]))
        assert made["ct"] == expected.to_obj()
        proof = bitproof.SetMembershipProof.from_obj(made["proof"], len(allowed))
        assert bitproof.verify_in_set(key, expected, allowed, proof, context)
        assert not bitproof.verify_in_set(key, expected, allowed, proof, context + b"!")
    else:
        secret, plaintext = int(request["secret"]), bytes.fromhex(request["plaintext"])
        box = kem.SealedBox.from_obj(made, len(plaintext) + 16)
        assert kem.verify_box(base_mul(secret), box, context)
        assert kem.open_box(secret, box, context) == plaintext
        assert not kem.verify_box(base_mul(secret), box, context + b"!")


# -- running node ------------------------------------------------------------------------


def run_differential(directory: Path, seed: int, count: int) -> None:
    cases = build_cases(seed, count)
    requests = build_requests(seed, max(4, count // 3))
    cases_path, made_path = directory / "cases.json", directory / "made.json"
    # ensure_ascii: lone surrogates and control characters travel as \u escapes
    cases_path.write_text(json.dumps({"seed": seed, "cases": cases, "requests": requests}), encoding="ascii")
    assert NODE is not None
    env = {name: os.environ[name] for name in ("PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP") if name in os.environ}
    env["MEDIVOTE_REVIEW_CASES"] = str(cases_path)
    env["MEDIVOTE_REVIEW_MADE"] = str(made_path)
    result = subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [NODE, "--test", "--test-reporter=tap", TEST_FILE], cwd=ROOT, env=env, capture_output=True,
        timeout=TIMEOUT_SECONDS, check=False,
    )
    report = f"seed {seed}: exit {result.returncode}\n{result.stdout.decode('utf-8', 'replace')[-6000:]}\n{result.stderr!r}"
    assert result.returncode == 0, report
    made = json.loads(made_path.read_text(encoding="utf-8"))
    assert made["count"] == len(cases), report  # every case really was judged by the JavaScript side
    assert len(made["made"]) == len(requests)
    for request, item in zip(requests, made["made"]):
        check_made(request, item)


def test_generator_covers_both_verdicts_for_every_primitive() -> None:
    cases = build_cases(1, 4)
    by_kind: dict[str, list[Json]] = {}
    for case in cases:
        by_kind.setdefault(case["kind"], []).append(case["out"])
    assert set(by_kind) == set(JUDGES)
    for kind in ("schnorr", "dleq", "ring", "bit"):
        assert any(out["valid"] for out in by_kind[kind]), kind
        assert any(out["decoded"] and not out["valid"] for out in by_kind[kind]), kind
        assert any(not out["decoded"] for out in by_kind[kind]), kind
    assert any(out["ok"] for out in by_kind["loads"]) and any(not out["ok"] for out in by_kind["loads"])
    assert any(out["ok"] for out in by_kind["point"]) and any(not out["ok"] for out in by_kind["point"])
    opened = [out.get("opened") for out in by_kind["box"] if out["decoded"]]
    assert {"error": "InvalidProof"} in opened and {"error": "CryptoError"} in opened
    assert any(isinstance(value, str) for value in opened)
    # the same seed gives the same statements
    again = build_cases(1, 4)
    assert [c["in"] for c in again if c["kind"] in ("loads", "hex", "scalar", "pad")] == [
        c["in"] for c in cases if c["kind"] in ("loads", "hex", "scalar", "pad")
    ]


def test_javascript_and_python_agree_on_seeded_cases(tmp_path: Path) -> None:
    run_differential(tmp_path, seed=20261216, count=FAST)


@pytest.mark.slow
@pytest.mark.parametrize("seed", [7])
def test_javascript_and_python_agree_at_scale(tmp_path: Path, seed: int) -> None:
    run_differential(tmp_path, seed=seed, count=SLOW)
