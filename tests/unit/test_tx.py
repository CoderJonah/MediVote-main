"""The transaction envelope: encoding, identity, signatures, limits, immutability."""
import copy
import dataclasses
import hashlib
import json

import pytest

from medivote.chain import tx as tx_module
from medivote.chain.tx import (
    MAX_PAYLOAD_DEPTH,
    MAX_TX_BYTES,
    SIG_TAG_TX,
    Tx,
    is_chain_id,
    is_tx_type,
    is_weak_key,
    signed_tx,
    unsigned_tx,
)
from medivote.codec import canonical_bytes, tagged_hash
from medivote.crypto import sigs
from medivote.crypto.sigs import SigningKey
from medivote.errors import EncodingError, ValidationError

CHAIN = "test-chain"
PAYLOAD = {"election": "e1", "options": ["a", "b", {"deep": [1, 2, None, True]}], "n": 7}


def _signed(key=None, chain_id=CHAIN, type_="roll_add", payload=None):
    return signed_tx(chain_id, type_, PAYLOAD if payload is None else payload, key or SigningKey.generate())


# -- encoding and identity ---------------------------------------------------



def _openssl_accepts(public_key: bytes, tag: str, message: bytes, signature: bytes) -> bool:
    """What raw OpenSSL Ed25519 says, without MediVote's small-order key check."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, sigs._digest(tag, message))
    except (InvalidSignature, ValueError):
        return False
    return True

def test_unsigned_encoding_is_exactly_the_documented_bytes():
    tx = unsigned_tx("c1", "ballot_cast", {"b": 1, "a": "x"})
    expected = b'{"chain_id":"c1","payload":{"a":"x","b":1},"signature":null,"signer":null,"type":"ballot_cast"}'
    assert tx.encode() == expected
    assert tx.sign_bytes() == b'{"chain_id":"c1","payload":{"a":"x","b":1},"signer":null,"type":"ballot_cast"}'
    digest = hashlib.sha256(b"medivote/tx/id").digest()
    by_hand = hashlib.sha256(digest + digest + len(expected).to_bytes(8, "big") + expected).digest()
    assert tx.tx_id == by_hand == tagged_hash("medivote/tx/id", expected)
    assert not tx.is_signed and tx.signer is None and tx.signature is None


def test_round_trips_signed_and_unsigned():
    for tx in (_signed(), unsigned_tx(CHAIN, "ballot_cast", PAYLOAD), unsigned_tx(CHAIN, "x", {})):
        again = Tx.decode(tx.encode())
        assert again == tx and again.tx_id == tx.tx_id and hash(again) == hash(tx)
        assert again.encode() == tx.encode() == canonical_bytes(tx.to_obj())
        assert Tx.from_obj(tx.to_obj()) == tx
        assert Tx.from_obj(json.loads(tx.encode())) == tx
        assert again.is_signed == tx.is_signed and again.signature_valid() == tx.signature_valid()
        assert (again.chain_id, again.type, again.payload, again.signer, again.signature) == (
            tx.chain_id, tx.type, tx.payload, tx.signer, tx.signature)
        assert Tx.decode(bytearray(tx.encode())) == tx


def test_id_is_stable_and_covers_every_field():
    key = SigningKey.generate()
    base = _signed(key)
    # Ed25519 signing is deterministic, key order in the payload is irrelevant
    reordered = dict(reversed(list(PAYLOAD.items())))
    assert _signed(key, payload=reordered).tx_id == base.tx_id == _signed(key).tx_id
    assert len(base.tx_id) == 32
    others = [
        _signed(key, chain_id="other-chain"),
        _signed(key, type_="roll_seal"),
        _signed(key, payload={**PAYLOAD, "n": 8}),
        _signed(SigningKey.generate()),
        unsigned_tx(CHAIN, "roll_add", PAYLOAD),
        dataclasses.replace(base, signature=bytes(64)),
    ]
    ids = {base.tx_id} | {other.tx_id for other in others}
    assert len(ids) == len(others) + 1
    assert all(other != base for other in others)


def test_hashable_by_id():
    key = SigningKey.generate()
    a, b, c = _signed(key), _signed(key), _signed(key, payload={"other": 1})
    assert a == b and a is not b and a != c and a != "not a tx"
    assert len({a, b, c}) == 2 and {a: 1}[b] == 1
    assert hash(a) == hash(a.tx_id)


# -- signatures --------------------------------------------------------------


def test_signature_verifies_and_any_change_breaks_it():
    key = SigningKey.generate()
    tx = _signed(key)
    assert tx.is_signed and tx.signature_valid() and tx.signer == key.public_key
    assert sigs.verify(key.public_key, SIG_TAG_TX, tx.sign_bytes(), tx.signature)
    assert not unsigned_tx(CHAIN, "roll_add", PAYLOAD).signature_valid()

    def variant(**changes):
        return dataclasses.replace(tx, **changes)

    other = SigningKey.generate()
    assert not variant(chain_id="other-chain").signature_valid()  # no cross-chain replay
    assert not variant(type="roll_seal").signature_valid()
    assert not variant(payload={**PAYLOAD, "n": 8}).signature_valid()
    assert not variant(payload={}).signature_valid()
    assert not variant(signer=other.public_key).signature_valid()
    assert not variant(signature=other.sign(SIG_TAG_TX, tx.sign_bytes())).signature_valid()
    assert not variant(signature=bytes(64)).signature_valid()
    for byte in (0, 31, 32, 63):
        flipped = bytearray(tx.signature)
        flipped[byte] ^= 1
        assert not variant(signature=bytes(flipped)).signature_valid()
    # a signature over the same bytes for another purpose is not a transaction signature
    assert not variant(signature=key.sign("consensus/vote", tx.sign_bytes())).signature_valid()
    # and the original is untouched and still valid, also after a round trip
    assert tx.signature_valid() and Tx.decode(tx.encode()).signature_valid()


def test_signer_is_inside_the_signed_bytes():
    key = SigningKey.generate()
    tx = _signed(key)
    assert key.public_key.hex().encode() in tx.sign_bytes()
    assert tx.signature.hex().encode() not in tx.sign_bytes()
    assert tx.sign_bytes() != unsigned_tx(CHAIN, "roll_add", PAYLOAD).sign_bytes()


def test_signature_cannot_be_mauled_into_a_second_valid_one():
    # (R, S + L) is the classic Ed25519 malleability; it would give one signed
    # message a second transaction id.
    order = 2**252 + 27742317777372353535851937790883648493
    tx = _signed()
    s = int.from_bytes(tx.signature[32:], "little")
    mauled = dataclasses.replace(tx, signature=tx.signature[:32] + (s + order).to_bytes(32, "little"))
    assert mauled.tx_id != tx.tx_id and not mauled.signature_valid()


# Edwards25519 arithmetic, only to build forgeries for small-order keys.
_P = 2**255 - 19
_D = -121665 * pow(121666, -1, _P) % _P
_L = 2**252 + 27742317777372353535851937790883648493


def _ed_decode(key):
    y = int.from_bytes(key, "little")
    sign, y = y >> 255, (y & ((1 << 255) - 1)) % _P
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    assert (x * x - x2) % _P == 0
    return ((_P - x) % _P if x & 1 != sign else x), y


def _ed_add(a, b):
    t = _D * a[0] * b[0] * a[1] * b[1] % _P
    return ((a[0] * b[1] + b[0] * a[1]) * pow(1 + t, -1, _P) % _P, (a[1] * b[1] + a[0] * b[0]) * pow(1 - t, -1, _P) % _P)


def _ed_mul(k, point):
    out = (0, 1)
    while k:
        if k & 1:
            out = _ed_add(out, point)
        point, k = _ed_add(point, point), k >> 1
    return out


def _forge(weak_key, message):
    """A signature (R, S=0) that OpenSSL accepts for a small-order key, without any secret."""
    point = _ed_decode(weak_key)
    digest = tagged_hash("medivote/sig/" + SIG_TAG_TX, message)
    for j in range(8):
        x, y = _ed_mul(j, point)
        r = (y | (((_P - x) % _P & 1) << 255)).to_bytes(32, "little")  # encoding of -(j * A)
        k = int.from_bytes(hashlib.sha512(r + weak_key + digest).digest(), "little") % _L
        if _ed_mul((k - j) % 8, point) == (0, 1):
            return r + bytes(32)
    return None


def _small_order_encodings():
    encodings = []
    for y in sorted(sigs._ED_SMALL_ORDER_Y):
        for value in ([y, y + _P] if y < 19 else [y]):  # y + p is a second encoding of the same y
            for sign in (0, 1):
                encodings.append((value | (sign << 255)).to_bytes(32, "little"))
    return encodings


def test_small_order_signers_are_refused_although_openssl_accepts_them():
    encodings = _small_order_encodings()
    assert len(set(encodings)) == 14
    # the list derived in the module matches the published one (libsodium's blocklist)
    assert bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05") in encodings
    assert bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a") in encodings
    assert bytes([1]) + bytes(31) in encodings and bytes(32) in encodings
    forged_and_accepted_by_openssl = 0
    for weak in encodings:
        assert is_weak_key(weak)
        assert _ed_mul(8, _ed_decode(weak)) == (0, 1)
        for n in range(64):  # a forgery exists for most messages; vary the payload until one does
            draft = Tx(CHAIN, "election_create", {"n": n}, signer=weak, signature=bytes(64))
            signature = _forge(weak, draft.sign_bytes())
            if signature is None:
                continue
            forged = dataclasses.replace(draft, signature=signature)
            if _openssl_accepts(weak, SIG_TAG_TX, forged.sign_bytes(), signature):
                forged_and_accepted_by_openssl += 1
            assert not sigs.verify(weak, SIG_TAG_TX, forged.sign_bytes(), signature)  # refused at the lowest layer
            assert not forged.signature_valid()
            assert not Tx.decode(forged.encode()).signature_valid()
            break
        else:
            pytest.fail("no forgery found for a small-order key")
    # Evidence that the check is needed with the OpenSSL in use.  If this ever
    # drops to zero, OpenSSL has started refusing these keys itself.
    assert forged_and_accepted_by_openssl == 14


def test_honest_keys_are_not_weak():
    assert not any(is_weak_key(SigningKey.generate().public_key) for _ in range(300))
    for not_a_key in (None, "00" * 32, bytes(31), bytes(33), bytearray(32), 0):
        assert is_weak_key(not_a_key) is False


def test_signed_tx_refuses_what_it_should_not_sign():
    key = SigningKey.generate()
    with pytest.raises(ValidationError):
        signed_tx(CHAIN, "roll_add", PAYLOAD, key.public_key)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        signed_tx("Bad Chain", "roll_add", PAYLOAD, key)
    with pytest.raises(ValidationError):
        signed_tx(CHAIN, "roll_add", {"x": 1.5}, key)


# -- construction rules ------------------------------------------------------


@pytest.mark.parametrize("chain_id", ["a", "0", "medivote-2", "a" * 32, "0-0", "a-"])
def test_valid_chain_ids(chain_id):
    assert is_chain_id(chain_id)
    assert unsigned_tx(chain_id, "t", {}).chain_id == chain_id


@pytest.mark.parametrize(
    "chain_id", ["", "-a", "A", "a_b", "a b", "a" * 33, "a\n", "\na", "a\x00", "é", "a.b", "٣", None, 5, b"abc", ["a"]]
)
def test_invalid_chain_ids(chain_id):
    assert not is_chain_id(chain_id)
    with pytest.raises(ValidationError):
        Tx(chain_id, "t", {})


@pytest.mark.parametrize("type_", ["a", "ballot_cast", "a1", "a" * 32, "a_", "dkg_share2"])
def test_valid_types(type_):
    assert is_tx_type(type_)
    assert unsigned_tx(CHAIN, type_, {}).type == type_


@pytest.mark.parametrize(
    "type_", ["", "1a", "_a", "A", "a-b", "a b", "a" * 33, "a\n", "é", "a.b", None, 5, b"abc", ("a",)]
)
def test_invalid_types(type_):
    assert not is_tx_type(type_)
    with pytest.raises(ValidationError):
        Tx(CHAIN, type_, {})


@pytest.mark.parametrize(
    "payload",
    [None, [], [1], "text", 5, True, (("a", 1),), {"a": 1.5}, {"a": float("nan")}, {"a": 2**53}, {"a": -(2**53)},
     {"a": b"bytes"}, {"a": {1: 2}}, {1: "a"}, {"": 1}, {"é": 1}, {"a": {"b\n": 1}}, {"a": object()},
     {"a": {1, 2}}, {"a": "\ud800"}, {"a": bytearray(b"x")}],
)
def test_payload_must_be_a_canonically_encodable_object(payload):
    with pytest.raises(ValidationError):
        Tx(CHAIN, "t", payload)
    with pytest.raises(ValidationError):
        signed_tx(CHAIN, "t", payload, SigningKey.generate())


def test_signer_and_signature_come_together_and_have_exact_sizes():
    key = SigningKey.generate()
    good = _signed(key)
    bad_pairs = [
        (key.public_key, None),
        (None, good.signature),
        (key.public_key[:-1], good.signature),
        (key.public_key + b"\x00", good.signature),
        (key.public_key, good.signature[:-1]),
        (key.public_key, good.signature + b"\x00"),
        (key.public_key.hex(), good.signature),
        (key.public_key, good.signature.hex()),
        (bytearray(key.public_key), good.signature),
        (key.public_key, bytearray(good.signature)),
        (b"", b""),
    ]
    for signer, signature in bad_pairs:
        with pytest.raises(ValidationError):
            Tx(CHAIN, "roll_add", PAYLOAD, signer=signer, signature=signature)  # type: ignore[arg-type]
    assert Tx(CHAIN, "roll_add", PAYLOAD, key.public_key, good.signature) == good


# -- strict decoding ---------------------------------------------------------


def test_from_obj_demands_the_exact_shape():
    good = _signed().to_obj()
    assert Tx.from_obj(good)
    mutations = [
        lambda o: o.pop("signature"),
        lambda o: o.pop("payload"),
        lambda o: o.update(extra=1),
        lambda o: o.update(chain_id=5),
        lambda o: o.update(chain_id="UPPER"),
        lambda o: o.update(chain_id=None),
        lambda o: o.update(type=None),
        lambda o: o.update(type=["roll_add"]),
        lambda o: o.update(payload=[1, 2]),
        lambda o: o.update(payload=None),
        lambda o: o.update(payload="{}"),
        lambda o: o.update(signer=None),
        lambda o: o.update(signature=None),
        lambda o: o.update(signer=o["signer"].upper()),
        lambda o: o.update(signer=o["signer"][:-2]),
        lambda o: o.update(signer=o["signer"] + "00"),
        lambda o: o.update(signer="zz" * 32),
        lambda o: o.update(signer=5),
        lambda o: o.update(signer=True),
        lambda o: o.update(signature=o["signature"][:-2]),
        lambda o: o.update(signature=o["signature"] + "00"),
        lambda o: o.update(signature=o["signature"].upper()),
        lambda o: o.update(signature=[1]),
        lambda o: o.update(signature=False, signer=False),
    ]
    for mutate in mutations:
        bad = copy.deepcopy(good)
        mutate(bad)
        with pytest.raises(ValidationError):
            Tx.from_obj(bad)
    for not_an_object in (None, [], "tx", 5, b"{}", [good]):
        with pytest.raises(ValidationError):
            Tx.from_obj(not_an_object)


def test_decode_accepts_only_the_canonical_bytes():
    tx = _signed()
    data = tx.encode()
    obj = tx.to_obj()
    assert Tx.decode(data) == tx
    non_canonical = [
        json.dumps(obj).encode(),  # spaces
        json.dumps(obj, separators=(",", ":")).encode(),  # keys not sorted
        data + b"\n",
        b" " + data,
        data[:-1],
        data + data,
        data[:-1] + b',"type":"roll_add"}',  # duplicate key
        data.replace(b'"n":7', b'"n":7.0'),
        data.replace(b'"n":7', b'"n":07'),
        data.replace(b'"n":7', b'"n":7e0'),
        data.replace(b'"e1"', b'"\\u0065\\u0031"'),  # escaped spelling of the same string
        b"",
        b"null",
        b"\xff\xfe",
    ]
    for bad in non_canonical:
        with pytest.raises((EncodingError, ValidationError)):
            Tx.decode(bad)
    for bad in non_canonical[:11]:
        with pytest.raises(EncodingError):
            Tx.decode(bad)
    with pytest.raises(EncodingError):
        Tx.decode(data.decode())  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Tx.decode(b"null")
    with pytest.raises(ValidationError):
        Tx.decode(canonical_bytes({**obj, "extra": 1}))


# -- limits ------------------------------------------------------------------


def _unsigned_of_size(size):
    overhead = len(unsigned_tx(CHAIN, "t", {"p": ""}).encode())
    return unsigned_tx(CHAIN, "t", {"p": "x" * (size - overhead)})


def test_size_limit_is_exact_for_unsigned_and_signed():
    assert MAX_TX_BYTES == 262144
    at_limit = _unsigned_of_size(MAX_TX_BYTES)
    assert len(at_limit.encode()) == MAX_TX_BYTES
    assert Tx.decode(at_limit.encode()) == at_limit
    with pytest.raises(ValidationError, match="larger"):
        _unsigned_of_size(MAX_TX_BYTES + 1)
    key = SigningKey.generate()
    overhead = len(signed_tx(CHAIN, "t", {"p": ""}, key).encode())
    fits = signed_tx(CHAIN, "t", {"p": "x" * (MAX_TX_BYTES - overhead)}, key)
    assert len(fits.encode()) == MAX_TX_BYTES and fits.signature_valid()
    with pytest.raises(ValidationError, match="larger"):
        signed_tx(CHAIN, "t", {"p": "x" * (MAX_TX_BYTES - overhead + 1)}, key)


def test_decode_refuses_oversized_bytes_before_parsing():
    too_long = canonical_bytes(
        {"chain_id": CHAIN, "payload": {"p": "x" * MAX_TX_BYTES}, "signature": None, "signer": None, "type": "t"}
    )
    with pytest.raises(EncodingError, match="too large"):
        Tx.decode(too_long)
    with pytest.raises(EncodingError):
        Tx.decode(b"[" * 100_000)
    with pytest.raises(EncodingError):
        Tx.decode(b'{"chain_id":"c","payload":' + b"[" * 5000 + b"]" * 5000 + b',"signature":null,"signer":null,"type":"t"}')


def _nested(levels):
    value = 0
    for _ in range(levels):
        value = [value]
    return value


def test_payload_depth_limit():
    assert MAX_PAYLOAD_DEPTH == 16
    deepest = unsigned_tx(CHAIN, "t", {"k": _nested(MAX_PAYLOAD_DEPTH - 1)})
    assert Tx.decode(deepest.encode()) == deepest
    as_dicts = 0
    for _ in range(MAX_PAYLOAD_DEPTH - 1):
        as_dicts = {"d": as_dicts}
    assert unsigned_tx(CHAIN, "t", {"k": as_dicts})
    with pytest.raises(ValidationError, match="nested"):
        unsigned_tx(CHAIN, "t", {"k": _nested(MAX_PAYLOAD_DEPTH)})
    with pytest.raises(ValidationError, match="nested"):
        unsigned_tx(CHAIN, "t", {"k": {"d": as_dicts}})
    with pytest.raises(ValidationError):
        unsigned_tx(CHAIN, "t", {"k": _nested(5000)})
    cyclic: dict = {}
    cyclic["self"] = cyclic
    with pytest.raises(ValidationError):
        unsigned_tx(CHAIN, "t", cyclic)
    too_deep = canonical_bytes(
        {"chain_id": CHAIN, "payload": {"k": _nested(MAX_PAYLOAD_DEPTH)}, "signature": None, "signer": None, "type": "t"}
    )
    with pytest.raises(ValidationError, match="nested"):
        Tx.decode(too_deep)


# -- immutability ------------------------------------------------------------


def test_changing_the_callers_payload_afterwards_changes_nothing():
    source = {"list": [1, 2, {"inner": "v"}], "map": {"k": [True]}, "t": ("x", "y")}
    key = SigningKey.generate()
    for tx in (unsigned_tx(CHAIN, "t", source), signed_tx(CHAIN, "t", source, key)):
        before = (tx.tx_id, tx.encode(), tx.sign_bytes(), tx.signature_valid())
        snapshot = copy.deepcopy(source)
        source["list"].append(3)
        source["list"][2]["inner"] = "changed"
        source["map"]["k"][0] = False
        source["new"] = 1
        assert (tx.tx_id, tx.encode(), tx.sign_bytes(), tx.signature_valid()) == before
        assert tx.payload == {"list": [1, 2, {"inner": "v"}], "map": {"k": [True]}, "t": ["x", "y"]}
        assert Tx.decode(tx.encode()) == tx
        source.clear()
        source.update(snapshot)


def test_the_payload_inside_a_tx_is_read_only_at_every_level():
    tx = _signed()
    before = (tx.tx_id, tx.encode())
    payload = tx.payload
    assert isinstance(payload, dict) and isinstance(payload["options"], list)
    assert payload == PAYLOAD and json.loads(json.dumps(payload)) == PAYLOAD
    attempts = [
        lambda: payload.__setitem__("x", 1),
        lambda: payload.__delitem__("n"),
        lambda: payload.clear(),
        lambda: payload.pop("n"),
        lambda: payload.popitem(),
        lambda: payload.setdefault("x", 1),
        lambda: payload.update(x=1),
        lambda: payload.__ior__({"x": 1}),
        lambda: payload["options"].append("c"),
        lambda: payload["options"].extend(["c"]),
        lambda: payload["options"].insert(0, "c"),
        lambda: payload["options"].pop(),
        lambda: payload["options"].remove("a"),
        lambda: payload["options"].clear(),
        lambda: payload["options"].sort(key=str),
        lambda: payload["options"].reverse(),
        lambda: payload["options"].__setitem__(0, "z"),
        lambda: payload["options"].__setitem__(slice(0, 1), ["z"]),
        lambda: payload["options"].__delitem__(0),
        lambda: payload["options"].__iadd__(["c"]),
        lambda: payload["options"].__imul__(2),
        lambda: payload["options"][2].update(deep=0),
        lambda: payload["options"][2]["deep"].append(9),
    ]
    for attempt in attempts:
        with pytest.raises(TypeError, match="immutable"):
            attempt()
    assert (tx.tx_id, tx.encode()) == before and tx.payload == PAYLOAD


def test_fields_cannot_be_reassigned_and_copies_are_safe():
    tx = _signed()
    for name, value in (("payload", {}), ("chain_id", "x"), ("type", "x"), ("signer", None), ("signature", None)):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(tx, name, value)
    with pytest.raises(dataclasses.FrozenInstanceError):
        del tx.payload
    assert copy.copy(tx) is tx and copy.deepcopy(tx) is tx
    # to_obj and copies of the payload are plain, independent and changeable
    obj = tx.to_obj()
    obj["payload"]["options"].append("c")
    obj["payload"]["new"] = 1
    thawed = copy.deepcopy(tx.payload)
    thawed["options"][2]["deep"].append(9)
    assert type(thawed) is dict and type(thawed["options"]) is list and type(thawed["options"][2]) is dict
    assert type(copy.copy(tx.payload)) is dict
    assert tx.payload == PAYLOAD and tx.to_obj()["payload"] == PAYLOAD
    assert Tx.from_obj(tx.to_obj()) == tx
    # building one transaction from another's payload re-freezes it
    again = Tx(tx.chain_id, tx.type, tx.payload, tx.signer, tx.signature)
    assert again == tx and again.signature_valid()
    assert "_encoded" not in repr(tx) and "payload" in repr(tx)
