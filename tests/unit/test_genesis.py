"""The genesis document: one encoding, strict decoding, sane limits."""
import copy
import dataclasses
import json
import os

import pytest

from medivote.chain.genesis import (
    BLOCK_OVERHEAD_BYTES,
    MAX_ADMINS,
    MAX_BLOCK_BYTES_LIMIT,
    MAX_BLOCK_TXS_LIMIT,
    MAX_GENESIS_BYTES,
    MIN_TX_BYTES_LIMIT,
    ChainParams,
    Genesis,
)
from medivote.chain.tx import MAX_TX_BYTES
from medivote.chain.validators import Validator, ValidatorSet
from medivote.codec import canonical_bytes, tagged_hash
from medivote.crypto.sigs import SigningKey
from medivote.errors import ChainError, EncodingError, StorageError

TIME = 1_800_000_000_000
WEAK_KEYS = [
    bytes([1]) + bytes(31),  # the identity
    bytes(32),  # order 4
    bytes.fromhex("ec" + "ff" * 30 + "7f"),  # order 2
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),  # order 8
    bytes.fromhex("ee" + "ff" * 30 + "7f"),  # the identity again, y written as p + 1
]


def _keys(n):
    return [SigningKey.generate().public_key for _ in range(n)]


def _validators(n=4):
    return ValidatorSet([Validator(key, 1 + i, f"v{i}") for i, key in enumerate(_keys(n))])


def _genesis(**changes):
    fields = dict(chain_id="test-chain", genesis_time_ms=TIME, validators=_validators(), admins=tuple(_keys(2)), params=ChainParams())
    fields.update(changes)
    return Genesis(**fields)


# -- parameters --------------------------------------------------------------


def test_default_parameters_are_the_documented_ones():
    params = ChainParams()
    assert params.to_obj() == {
        "block_interval_ms": 2000,
        "max_block_bytes": 4_194_304,
        "max_clock_drift_ms": 10_000,
        "max_tx_bytes": 262144,
        "max_txs_per_block": 2000,
    }
    assert ChainParams.from_obj(params.to_obj()) == params
    custom = ChainParams(max_block_bytes=200_000, max_txs_per_block=10, max_tx_bytes=2048, block_interval_ms=500, max_clock_drift_ms=0)
    assert ChainParams.from_obj(custom.to_obj()) == custom != params


@pytest.mark.parametrize(
    "changes",
    [
        {"max_tx_bytes": MIN_TX_BYTES_LIMIT - 1},
        {"max_tx_bytes": MAX_TX_BYTES + 1},
        {"max_tx_bytes": 0},
        {"max_tx_bytes": -1},
        {"max_tx_bytes": True},
        {"max_tx_bytes": 2048.0},
        {"max_tx_bytes": "2048"},
        {"max_tx_bytes": None},
        {"max_block_bytes": MAX_TX_BYTES + BLOCK_OVERHEAD_BYTES - 1},
        {"max_block_bytes": MAX_BLOCK_BYTES_LIMIT + 1},
        {"max_block_bytes": True},
        {"max_block_bytes": 4_194_304.0},
        {"max_block_bytes": 2048, "max_tx_bytes": 2048},
        {"max_txs_per_block": 0},
        {"max_txs_per_block": MAX_BLOCK_TXS_LIMIT + 1},
        {"max_txs_per_block": True},
        {"max_txs_per_block": "5"},
        {"block_interval_ms": 0},
        {"block_interval_ms": -5},
        {"block_interval_ms": 86_400_001},
        {"block_interval_ms": False},
        {"max_clock_drift_ms": -1},
        {"max_clock_drift_ms": 86_400_001},
        {"max_clock_drift_ms": None},
    ],
)
def test_parameters_out_of_range_are_rejected(changes):
    with pytest.raises(ChainError):
        ChainParams(**changes)
    obj = {**ChainParams().to_obj(), **changes}
    with pytest.raises(ChainError):
        ChainParams.from_obj(obj)


def test_parameter_bounds_are_inclusive():
    assert ChainParams(max_tx_bytes=MIN_TX_BYTES_LIMIT, max_block_bytes=MIN_TX_BYTES_LIMIT + BLOCK_OVERHEAD_BYTES)
    assert ChainParams(max_block_bytes=MAX_BLOCK_BYTES_LIMIT, max_txs_per_block=MAX_BLOCK_TXS_LIMIT)
    assert ChainParams(max_txs_per_block=1, block_interval_ms=1, max_clock_drift_ms=0)
    assert ChainParams(block_interval_ms=86_400_000, max_clock_drift_ms=86_400_000)


def test_parameters_decode_strictly():
    good = ChainParams().to_obj()
    for bad in ({k: v for k, v in good.items() if k != "max_tx_bytes"}, {**good, "extra": 1}, [], None, "params", 5):
        with pytest.raises(ChainError):
            ChainParams.from_obj(bad)


# -- the document ------------------------------------------------------------


def test_round_trips_and_has_one_encoding(tmp_path):
    genesis = _genesis()
    obj = genesis.to_obj()
    assert set(obj) == {"admins", "chain_id", "genesis_time_ms", "params", "validators"}
    again = Genesis.from_obj(copy.deepcopy(obj))
    assert again == genesis and again.hash() == genesis.hash() and hash(again) == hash(genesis)
    assert genesis.encode() == canonical_bytes(obj)
    assert Genesis.decode(genesis.encode()) == genesis
    assert genesis.hash() == tagged_hash("medivote/genesis", genesis.encode()) and len(genesis.hash()) == 32
    assert genesis.validators_hash == genesis.validators.digest()
    path = tmp_path / "genesis.json"
    genesis.save(path)
    assert path.read_bytes() == genesis.encode()
    assert Genesis.load(path) == genesis and Genesis.load(str(path)).hash() == genesis.hash()
    assert json.loads(path.read_text())["chain_id"] == "test-chain"


def test_admins_are_stored_sorted_whatever_order_they_are_given_in():
    keys = _keys(5)
    validators = _validators()
    hashes = set()
    for order in (keys, keys[::-1], sorted(keys), keys[2:] + keys[:2], list(keys)):
        genesis = _genesis(admins=order, validators=validators)
        assert genesis.admins == tuple(sorted(keys)) and isinstance(genesis.admins, tuple)
        hashes.add(genesis.hash())
    assert len(hashes) == 1


def test_hash_changes_with_every_field():
    base = _genesis()
    variants = [
        dataclasses.replace(base, chain_id="other-chain"),
        dataclasses.replace(base, genesis_time_ms=TIME + 1),
        dataclasses.replace(base, validators=_validators()),
        dataclasses.replace(base, validators=ValidatorSet([dataclasses.replace(v, power=v.power + 1) for v in base.validators.validators])),
        dataclasses.replace(base, validators=ValidatorSet([dataclasses.replace(v, name=v.name + "x") for v in base.validators.validators])),
        dataclasses.replace(base, admins=base.admins[:1]),
        dataclasses.replace(base, admins=base.admins + tuple(_keys(1))),
        dataclasses.replace(base, params=ChainParams(max_txs_per_block=1999)),
        dataclasses.replace(base, params=ChainParams(block_interval_ms=2001)),
    ]
    hashes = {base.hash()} | {variant.hash() for variant in variants}
    assert len(hashes) == len(variants) + 1
    assert all(variant != base for variant in variants)
    assert dataclasses.replace(base).hash() == base.hash()


def test_admin_rules():
    keys = _keys(MAX_ADMINS + 1)
    assert len(_genesis(admins=keys[:1]).admins) == 1
    assert len(_genesis(admins=keys[:MAX_ADMINS]).admins) == MAX_ADMINS
    bad_admin_lists = [
        (),
        [],
        keys,  # 17
        (keys[0], keys[0]),
        (keys[0], keys[1], keys[0]),
        (keys[0][:-1],),
        (keys[0] + b"\x00",),
        (keys[0].hex(),),
        (bytearray(keys[0]),),
        (None,),
        keys[0],  # one key instead of a sequence of keys
        keys[0].hex(),
        None,
        {keys[0]},
    ]
    for admins in bad_admin_lists:
        with pytest.raises(ChainError):
            _genesis(admins=admins)


@pytest.mark.parametrize("weak", WEAK_KEYS)
def test_small_order_keys_are_refused_for_admins_and_validators(weak):
    honest = _keys(3)
    with pytest.raises(ChainError, match="small-order"):
        _genesis(admins=(honest[0], weak))
    with pytest.raises(ChainError, match="small-order"):
        _genesis(validators=ValidatorSet([Validator(key) for key in honest + [weak]]))
    good = _genesis()
    obj = good.to_obj()
    obj["admins"] = sorted(obj["admins"] + [weak.hex()])
    with pytest.raises(ChainError, match="small-order"):
        Genesis.from_obj(obj)
    obj = good.to_obj()
    obj["validators"] = sorted(obj["validators"] + [Validator(weak).to_obj()], key=lambda v: v["public_key"])
    with pytest.raises(ChainError, match="small-order"):
        Genesis.from_obj(obj)


@pytest.mark.parametrize(
    "changes",
    [
        {"chain_id": "Test"},
        {"chain_id": ""},
        {"chain_id": "a" * 33},
        {"chain_id": "ok\n"},
        {"chain_id": None},
        {"chain_id": 7},
        {"genesis_time_ms": -1},
        {"genesis_time_ms": 2**53},
        {"genesis_time_ms": True},
        {"genesis_time_ms": 1.0},
        {"genesis_time_ms": "0"},
        {"genesis_time_ms": None},
        {"validators": None},
        {"validators": []},
        {"validators": [Validator(b"\x07" * 32)]},
        {"params": None},
        {"params": {}},
        {"params": ChainParams().to_obj()},
    ],
)
def test_constructor_rejects_bad_fields(changes):
    with pytest.raises(ChainError):
        _genesis(**changes)


def test_a_name_that_cannot_be_encoded_is_a_chain_error():
    validators = ValidatorSet([Validator(_keys(1)[0], 1, "bad \ud800 name")])
    with pytest.raises(ChainError, match="canonical"):
        _genesis(validators=validators)


def test_from_obj_is_strict():
    good = _genesis(admins=_keys(3)).to_obj()
    assert Genesis.from_obj(copy.deepcopy(good))
    mutations = [
        lambda o: o.pop("admins"),
        lambda o: o.pop("params"),
        lambda o: o.update(extra=1),
        lambda o: o.update(version=1),
        lambda o: o.update(admins=[]),
        lambda o: o.update(admins=o["admins"][0]),
        lambda o: o.update(admins=tuple(o["admins"])),
        lambda o: o.update(admins=o["admins"][::-1]),  # not sorted
        lambda o: o.update(admins=o["admins"] + o["admins"][:1]),  # duplicate
        lambda o: o.update(admins=[o["admins"][0].upper()] + o["admins"][1:]),
        lambda o: o.update(admins=[o["admins"][0][:-2]] + o["admins"][1:]),
        lambda o: o.update(admins=[5] + o["admins"][1:]),
        lambda o: o.update(admins=[None]),
        lambda o: o.update(admins=o["admins"] * 20),
        lambda o: o.update(validators=o["validators"][::-1]),  # not sorted
        lambda o: o.update(validators=[]),
        lambda o: o.update(validators={}),
        lambda o: o.update(validators=o["validators"] + o["validators"][:1]),
        lambda o: o["validators"][0].update(power=0),
        lambda o: o["validators"][0].update(power=True),
        lambda o: o["validators"][0].update(power=1.0),
        lambda o: o["validators"][0].update(name=5),
        lambda o: o["validators"][0].update(name=None),
        lambda o: o["validators"][0].update(public_key="00"),
        lambda o: o["validators"][0].pop("name"),
        lambda o: o["validators"][0].update(extra=1),
        lambda o: o.update(chain_id="NOT VALID"),
        lambda o: o.update(chain_id=5),
        lambda o: o.update(genesis_time_ms=True),
        lambda o: o.update(genesis_time_ms="1"),
        lambda o: o.update(genesis_time_ms=-1),
        lambda o: o.update(params=[]),
        lambda o: o["params"].pop("max_tx_bytes"),
        lambda o: o["params"].update(max_tx_bytes=True),
        lambda o: o["params"].update(max_txs_per_block=0),
        lambda o: o["params"].update(surprise=1),
    ]
    for mutate in mutations:
        bad = copy.deepcopy(good)
        mutate(bad)
        with pytest.raises(ChainError):
            Genesis.from_obj(bad)
    for not_an_object in (None, [], "genesis", 5, [good]):
        with pytest.raises(ChainError):
            Genesis.from_obj(not_an_object)


def test_unsorted_documents_are_refused_not_silently_normalised():
    # ValidatorSet.from_obj sorts whatever it is given.  A genesis *file* must
    # still have one byte representation, so the unsorted form is an error.
    genesis = _genesis(admins=_keys(3))
    obj = genesis.to_obj()
    shuffled = {**obj, "validators": obj["validators"][1:] + obj["validators"][:1]}
    assert ValidatorSet.from_obj(shuffled["validators"]) == genesis.validators
    with pytest.raises(ChainError, match="canonical order"):
        Genesis.from_obj(shuffled)
    with pytest.raises(ChainError, match="canonical order"):
        Genesis.decode(canonical_bytes(shuffled))
    with pytest.raises(ChainError):
        Genesis.decode(canonical_bytes({**obj, "admins": obj["admins"][::-1]}))


# -- files -------------------------------------------------------------------


def test_load_rejects_missing_damaged_and_oversized_files(tmp_path):
    genesis = _genesis()
    path = tmp_path / "genesis.json"
    with pytest.raises(StorageError):
        Genesis.load(path)
    with pytest.raises(StorageError):
        Genesis.load(tmp_path)  # a directory
    data = genesis.encode()
    for bad in (data + b"\n", b" " + data, data[:-1], json.dumps(genesis.to_obj(), indent=2).encode(), b"", b"\xff"):
        path.write_bytes(bad)
        with pytest.raises(EncodingError):
            Genesis.load(path)
    for bad_obj in ({}, [], None, {**genesis.to_obj(), "extra": 1}):
        path.write_bytes(canonical_bytes(bad_obj))
        with pytest.raises(ChainError):
            Genesis.load(path)
    flipped = bytearray(data)
    position = data.index(b'"chain_id":"') + len(b'"chain_id":"')
    flipped[position] = ord("u")
    path.write_bytes(bytes(flipped))
    assert Genesis.load(path).hash() != genesis.hash()  # a different, valid document: the hash tells them apart
    path.write_bytes(b'"' + b"a" * MAX_GENESIS_BYTES + b'"')
    with pytest.raises(StorageError, match="larger"):
        Genesis.load(path)


def test_save_replaces_atomically_and_leaves_no_temporary_files(tmp_path):
    first, second = _genesis(), _genesis(chain_id="second-chain")
    path = tmp_path / "genesis.json"
    first.save(path)
    second.save(path)
    assert Genesis.load(path) == second
    assert os.listdir(tmp_path) == ["genesis.json"]
    with pytest.raises(StorageError):
        first.save(tmp_path / "no-such-directory" / "genesis.json")
    with pytest.raises(StorageError):
        first.save(tmp_path)  # the target is a directory
    assert os.listdir(tmp_path) == ["genesis.json"]
    assert Genesis.load(path) == second


def test_genesis_is_immutable():
    genesis = _genesis()
    for name in ("chain_id", "genesis_time_ms", "validators", "admins", "params"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(genesis, name, None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        genesis.params.max_tx_bytes = 1  # type: ignore[misc]
    obj = genesis.to_obj()
    obj["admins"].clear()
    obj["params"]["max_tx_bytes"] = 1
    assert genesis.to_obj() != obj and Genesis.from_obj(genesis.to_obj()) == genesis
