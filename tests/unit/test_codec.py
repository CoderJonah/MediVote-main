import pytest

from medivote.codec import (
    MAX_SAFE_INT,
    canonical_bytes,
    canonical_loads,
    from_hex,
    hash_obj,
    tagged_hash,
    to_hex,
)
from medivote.errors import EncodingError


def test_canonical_is_sorted_and_compact():
    assert canonical_bytes({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'


def test_key_order_does_not_matter():
    assert canonical_bytes({"a": 1, "b": 2}) == canonical_bytes({"b": 2, "a": 1})


def test_tuples_encode_as_lists():
    assert canonical_bytes((1, 2)) == canonical_bytes([1, 2])


def test_unicode_is_utf8_not_escaped():
    assert canonical_bytes({"t": "Zoë ☃"}) == '{"t":"Zoë ☃"}'.encode("utf-8")


@pytest.mark.parametrize(
    "bad",
    [1.5, float("nan"), MAX_SAFE_INT + 1, -MAX_SAFE_INT - 1, b"bytes", {1: 2}, {"": 1},
     {"é": 1}, {"a\n": 1}, object(), "\ud800"],
)
def test_rejects_non_canonical_values(bad):
    with pytest.raises(EncodingError):
        canonical_bytes(bad)


def test_rejects_deep_nesting():
    value = []
    for _ in range(40):
        value = [value]
    with pytest.raises(EncodingError):
        canonical_bytes(value)


def test_roundtrip():
    value = {"n": MAX_SAFE_INT, "s": "a\"b\\c\n", "l": [1, {"k": None}], "f": False}
    assert canonical_loads(canonical_bytes(value)) == value


@pytest.mark.parametrize(
    "data",
    [b'{"a": 1}', b'{"b":1,"a":2}', b'{"a":1,"a":1}', b'{"a":1.0}', b'{"a":1e2}', b"NaN",
     b'{"a":1}\n', b'["\\u0041"]', b"\xff", b"{", b"[01]", b'{"a":-0}'],
)
def test_loads_rejects_non_canonical_bytes(data):
    with pytest.raises(EncodingError):
        canonical_loads(data)


def test_loads_size_limit():
    with pytest.raises(EncodingError):
        canonical_loads(b'"' + b"a" * 100 + b'"', max_bytes=50)


def test_tagged_hash_separates_domains_and_parts():
    assert tagged_hash("a", b"x") != tagged_hash("b", b"x")
    assert tagged_hash("a", b"xy") != tagged_hash("a", b"x", b"y")
    assert tagged_hash("a", b"x", b"") != tagged_hash("a", b"x")
    assert tagged_hash("a", b"x") == tagged_hash("a", b"x")
    assert len(tagged_hash("a")) == 32


def test_hash_obj_matches_manual():
    assert hash_obj("t", {"a": 1}) == tagged_hash("t", b'{"a":1}')


def test_hex_helpers():
    assert from_hex(to_hex(b"\x00\xff")) == b"\x00\xff"
    for bad in ["0", "0G", "FF", " 00", 5]:
        with pytest.raises(EncodingError):
            from_hex(bad)  # type: ignore[arg-type]
    with pytest.raises(EncodingError):
        from_hex("00", length=2)
