"""The election definition: every validation rule, strict decoding, and the election id."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from medivote.chain import tx as chain_tx
from medivote.codec import canonical_bytes, canonical_loads, hash_obj
from medivote.crypto.group import INFINITY, Point, base_mul, hash_to_scalar
from medivote.crypto.sigs import SigningKey
from medivote.errors import ValidationError
from medivote.protocol import election
from medivote.protocol.election import (
    BALLOT_MODES,
    DEFAULT_TALLY_RULE,
    MAX_PAIRWISE_CANDIDATES,
    ElectionConfig,
    TrusteeInfo,
    check_election_id,
    is_chain_id,
)
from medivote.tally import RULES, rule_needs_rankings

MATRIX_RULES = tuple(rule for rule in RULES if not rule_needs_rankings(rule))
RANKING_RULES = tuple(rule for rule in RULES if rule_needs_rankings(rule))

# Two encodings of Ed25519 points of small order (y = 0 and y = 1).
WEAK_KEYS = (bytes(32), (1).to_bytes(32, "little"))


def sign_key(i: int) -> bytes:
    return SigningKey(bytes([i]) * 32).public_key


def transport_key(i: int) -> Point:
    return base_mul(hash_to_scalar("test/election/transport", bytes([i])))


def trustee(i: int, **changes: Any) -> TrusteeInfo:
    fields: dict[str, Any] = {
        "name": f"trustee-{i}",
        "sign_key": sign_key(100 + i),
        "transport_key": transport_key(i),
    }
    fields.update(changes)
    return TrusteeInfo(**fields)


def make_config(**changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {
        "chain_id": "test-chain",
        "title": "Board election 2026",
        "candidates": ("Ada", "Grace", "Linus"),
        "ballot_mode": "encrypted_ranking",
        "tally_rule": "condorcet_irv",
        "allow_truncation": False,
        "opens_at_ms": 1_800_000_000_000,
        "closes_at_ms": 1_800_086_400_000,
        "registrar": sign_key(1),
        "trustees": (trustee(1), trustee(2), trustee(3)),
        "threshold": 2,
        "ring_size": 16,
        "nonce": bytes(range(16)),
    }
    fields.update(changes)
    return ElectionConfig(**fields)


def pairwise_config(**changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {"ballot_mode": "pairwise", "tally_rule": "schulze"}
    fields.update(changes)
    return make_config(**fields)


def rejects(config: ElectionConfig, fragment: str) -> None:
    """The definition is refused by name everywhere it could be used."""
    with pytest.raises(ValidationError) as info:
        config.validate()
    assert fragment in str(info.value), str(info.value)
    with pytest.raises(ValidationError):
        config.to_obj()
    with pytest.raises(ValidationError):
        config.election_id


# -- the honest definition ---------------------------------------------------------


def test_constants_match_the_brief():
    assert BALLOT_MODES == ("encrypted_ranking", "pairwise")
    assert MAX_PAIRWISE_CANDIDATES == 10
    assert DEFAULT_TALLY_RULE == "condorcet_irv"


def test_valid_definition():
    config = make_config()
    config.validate()
    assert config.n_candidates == 3
    assert isinstance(config.election_id, bytes) and len(config.election_id) == 32
    assert config.election_id == make_config().election_id
    assert hash(config) == hash(make_config()) and config == make_config()


def test_election_id_is_the_tagged_hash_of_the_encoding():
    config = make_config()
    assert config.election_id == hash_obj("medivote/election/id", config.to_obj())
    assert config.election_id != hash_obj("medivote/election", config.to_obj())


def test_to_obj_shape():
    config = make_config()
    obj = config.to_obj()
    assert set(obj) == {
        "allow_truncation",
        "ballot_mode",
        "candidates",
        "chain_id",
        "closes_at_ms",
        "nonce",
        "opens_at_ms",
        "registrar",
        "ring_size",
        "tally_rule",
        "threshold",
        "title",
        "trustees",
    }
    assert obj["candidates"] == ["Ada", "Grace", "Linus"]
    assert obj["registrar"] == sign_key(1).hex() and obj["nonce"] == bytes(range(16)).hex()
    assert obj["allow_truncation"] is False
    assert obj["trustees"][0] == {
        "name": "trustee-1",
        "sign_key": sign_key(101).hex(),
        "transport_key": transport_key(1).to_hex(),
    }


@pytest.mark.parametrize(
    "config",
    [
        make_config(),
        make_config(allow_truncation=True, tally_rule="irv"),
        pairwise_config(),
        make_config(candidates=tuple(f"Candidate {i}" for i in range(64))),
        make_config(trustees=tuple(trustee(i) for i in range(32)), threshold=32),
    ],
)
def test_round_trip(config):
    obj = config.to_obj()
    decoded = ElectionConfig.from_obj(canonical_loads(canonical_bytes(obj)))
    assert decoded == config
    assert decoded.to_obj() == obj
    assert decoded.election_id == config.election_id
    assert isinstance(decoded.candidates, tuple) and isinstance(decoded.trustees, tuple)


def test_definition_is_immutable():
    config = make_config()
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.title = "another"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.trustees[0].name = "another"  # type: ignore[misc]


ID_CHANGES: list[dict[str, Any]] = [
    {"chain_id": "other-chain"},
    {"title": "Board election 2027"},
    {"candidates": ("Ada", "Grace", "Linus T")},
    {"candidates": ("Grace", "Ada", "Linus")},
    {"candidates": ("Ada", "Grace", "Linus", "Ken")},
    {"ballot_mode": "pairwise", "tally_rule": "schulze"},
    {"tally_rule": "irv"},
    {"tally_rule": "borda"},
    {"allow_truncation": True},
    {"opens_at_ms": 1_800_000_000_001},
    {"closes_at_ms": 1_800_086_400_001},
    {"registrar": sign_key(2)},
    {"trustees": (trustee(1), trustee(2), trustee(3, name="someone else"))},
    {"trustees": (trustee(1), trustee(2), trustee(3, sign_key=sign_key(50)))},
    {"trustees": (trustee(1), trustee(2), trustee(3, transport_key=transport_key(50)))},
    {"trustees": (trustee(2), trustee(1), trustee(3))},
    {"trustees": (trustee(1), trustee(2), trustee(3), trustee(4))},
    {"threshold": 3},
    {"ring_size": 17},
    {"nonce": bytes(range(1, 17))},
]


def test_every_field_is_part_of_the_election_id():
    base = make_config().election_id
    ids = {base}
    for changes in ID_CHANGES:
        ids.add(make_config(**changes).election_id)
    assert len(ids) == len(ID_CHANGES) + 1


# -- validation rules, one failing case each ---------------------------------------------

BAD_TEXT = [
    ("line\nbreak", "control"),
    ("tab\there", "control"),
    ("nul\x00", "control"),
    ("del\x7f", "control"),
    ("c1\x85control", "control"),
    ("line separator", "control"),
    ("paragraph separator", "control"),
    ("right‮to-left override", "control"),
    ("isolate⁦d", "control"),
    ("left‎mark", "control"),
    ("zero​width", "control"),
    ("word⁠joiner", "control"),
    ("bom﻿", "control"),
    ("lone\ud800surrogate", "control"),
    (" leading", "white space"),
    ("trailing ", "white space"),
    (" no-break leading", "white space"),
    ("ideographic trailing　", "white space"),
    ("en quad trailing ", "white space"),
]


@pytest.mark.parametrize("chain_id", ["", "Test", "a" * 33, "-a", "a b", "a_b", "tést", "a\n", 7, None, b"a"])
def test_chain_id_rule(chain_id):
    rejects(make_config(chain_id=chain_id), "chain_id")


@pytest.mark.parametrize("value", ["a", "0", "a" * 32, "test-chain", "9-9"])
def test_chain_id_accepted(value):
    make_config(chain_id=value).validate()


def test_chain_id_rule_is_the_chains_own():
    samples = ["", "a", "A", "a" * 32, "a" * 33, "-a", "a-", "a b", "a_b", "0", "tést", "a\n", 5, None]
    for sample in samples:
        assert is_chain_id(sample) == chain_tx.is_chain_id(sample), sample


@pytest.mark.parametrize("title", ["", "x" * 201, 5, None, b"title", ["t"]])
def test_title_type_and_length(title):
    rejects(make_config(title=title), "title")


@pytest.mark.parametrize("text,fragment", BAD_TEXT)
def test_title_must_be_clean_text(text, fragment):
    rejects(make_config(title=text), fragment)


def test_title_boundaries_accepted():
    make_config(title="x").validate()
    make_config(title="x" * 200).validate()
    make_config(title="Élection du conseil – 2026 (第一回)").validate()


@pytest.mark.parametrize(
    "candidates,fragment",
    [
        (("Ada",), "between 2 and 64"),
        ((), "between 2 and 64"),
        (tuple(f"c{i}" for i in range(65)), "between 2 and 64"),
        (["Ada", "Grace"], "tuple"),
        ("AG", "tuple"),
        (None, "tuple"),
        (("Ada", "Grace", "Ada"), "distinct"),
        (("Ada", ""), "empty"),
        (("Ada", "x" * 101), "at most 100"),
        (("Ada", 5), "string"),
        (("Ada", b"Grace"), "string"),
        (("Ada", None), "string"),
        (("Ada", ("Grace",)), "string"),
    ],
)
def test_candidate_rules(candidates, fragment):
    rejects(make_config(candidates=candidates), fragment)


@pytest.mark.parametrize("text,fragment", BAD_TEXT)
def test_candidate_names_must_be_clean_text(text, fragment):
    rejects(make_config(candidates=("Ada", text)), fragment)


def test_candidate_boundaries_accepted():
    make_config(candidates=("A", "B")).validate()
    make_config(candidates=tuple(f"c{i}" for i in range(64))).validate()
    make_config(candidates=("x" * 100, "y")).validate()
    # Interior spaces, other scripts, and the zero-width non-joiner Persian needs.
    make_config(candidates=("Mary Ann Evans", "Zoë", "李雷", "علی‌رضا")).validate()
    # Names are compared exactly: case makes them different candidates.
    make_config(candidates=("ada", "Ada")).validate()


@pytest.mark.parametrize("mode", ["", "ranked", "PAIRWISE", "pairwise ", 1, None, ("pairwise",)])
def test_ballot_mode_rule(mode):
    rejects(make_config(ballot_mode=mode, tally_rule="schulze"), "ballot mode")


@pytest.mark.parametrize("rule", ["", "plurality", "IRV", 1, None, ["irv"]])
def test_tally_rule_rule(rule):
    rejects(make_config(tally_rule=rule), "tally rule")


@pytest.mark.parametrize("value", [0, 1, None, "false", "", ()])
def test_allow_truncation_must_be_a_bool(value):
    rejects(make_config(allow_truncation=value), "allow_truncation")


@pytest.mark.parametrize("rule", RULES)
@pytest.mark.parametrize("truncation", [False, True])
def test_encrypted_ranking_supports_every_rule_and_truncation(rule, truncation):
    make_config(tally_rule=rule, allow_truncation=truncation).validate()


@pytest.mark.parametrize("rule", MATRIX_RULES)
def test_pairwise_supports_the_matrix_rules(rule):
    pairwise_config(tally_rule=rule).validate()
    names = tuple(f"c{i}" for i in range(MAX_PAIRWISE_CANDIDATES))
    pairwise_config(tally_rule=rule, candidates=names).validate()


@pytest.mark.parametrize("rule", RANKING_RULES)
def test_pairwise_refuses_rules_that_need_rankings(rule):
    assert RANKING_RULES == ("condorcet_irv", "irv")
    rejects(pairwise_config(tally_rule=rule), "needs the rankings")


def test_pairwise_refuses_more_than_ten_candidates():
    names = tuple(f"c{i}" for i in range(MAX_PAIRWISE_CANDIDATES + 1))
    rejects(pairwise_config(candidates=names), "at most 10 candidates")
    make_config(candidates=names).validate()  # fine as an encrypted ranking


def test_pairwise_refuses_truncation():
    rejects(pairwise_config(allow_truncation=True), "truncated")


@pytest.mark.parametrize(
    "opens,closes,fragment",
    [
        (5, 5, "open before it closes"),
        (6, 5, "open before it closes"),
        (-1, 5, "opens_at_ms"),
        (True, 5, "opens_at_ms"),
        ("1", 5, "opens_at_ms"),
        (None, 5, "opens_at_ms"),
        (1.0, 5, "opens_at_ms"),
        (2**53, 2**53 + 1, "opens_at_ms"),
        (1, 2**53, "closes_at_ms"),
        (1, -1, "closes_at_ms"),
        (0, True, "closes_at_ms"),
        (1, "5", "closes_at_ms"),
        (1, 5.0, "closes_at_ms"),
        (1, None, "closes_at_ms"),
    ],
)
def test_voting_window_rules(opens, closes, fragment):
    rejects(make_config(opens_at_ms=opens, closes_at_ms=closes), fragment)


def test_voting_window_boundaries_accepted():
    make_config(opens_at_ms=0, closes_at_ms=1).validate()
    make_config(opens_at_ms=2**53 - 2, closes_at_ms=2**53 - 1).validate()


@pytest.mark.parametrize(
    "registrar,fragment",
    [
        (sign_key(1)[:31], "32-byte"),
        (sign_key(1) + b"\x00", "32-byte"),
        (b"", "32-byte"),
        (bytearray(sign_key(1)), "32-byte"),
        (sign_key(1).hex(), "32-byte"),
        (None, "32-byte"),
        (WEAK_KEYS[0], "small-order"),
        (WEAK_KEYS[1], "small-order"),
    ],
)
def test_registrar_rule(registrar, fragment):
    rejects(make_config(registrar=registrar), fragment)


@pytest.mark.parametrize(
    "trustees,fragment",
    [
        ((), "between 1 and 32 trustees"),
        (tuple(trustee(i) for i in range(33)), "between 1 and 32 trustees"),
        ([trustee(1), trustee(2)], "tuple"),
        (None, "tuple"),
        ((trustee(1), "trustee-2"), "TrusteeInfo"),
        ((trustee(1), trustee(2).to_obj()), "TrusteeInfo"),
        ((trustee(1), trustee(2, sign_key=trustee(1).sign_key)), "signing keys must be distinct"),
        ((trustee(1), trustee(2, transport_key=transport_key(1))), "transport keys must be distinct"),
        ((trustee(1, sign_key=WEAK_KEYS[0]),), "small-order"),
        ((trustee(1, sign_key=WEAK_KEYS[1]),), "small-order"),
        ((trustee(1, sign_key=sign_key(9)[:31]),), "32-byte"),
        ((trustee(1, sign_key=sign_key(9).hex()),), "32-byte"),
        ((trustee(1, transport_key=INFINITY),), "transport key"),
        ((trustee(1, transport_key=transport_key(1).to_bytes()),), "transport key"),
        ((trustee(1, transport_key=None),), "transport key"),
        ((trustee(1, name="x" * 101),), "trustee name"),
        ((trustee(1, name="bad\nname"),), "trustee name"),
        ((trustee(1, name=" padded"),), "trustee name"),
        ((trustee(1, name=7),), "trustee name"),
        ((trustee(1, name=None),), "trustee name"),
    ],
)
def test_trustee_rules(trustees, fragment):
    rejects(make_config(trustees=trustees, threshold=1), fragment)


def test_trustee_boundaries_accepted():
    make_config(trustees=(trustee(1),), threshold=1).validate()
    make_config(trustees=tuple(trustee(i) for i in range(32)), threshold=17).validate()
    make_config(trustees=(trustee(1, name=""), trustee(2, name="x" * 100)), threshold=2).validate()
    # Names need not be distinct; the keys identify a trustee.
    make_config(trustees=(trustee(1, name="T"), trustee(2, name="T")), threshold=1).validate()


@pytest.mark.parametrize("threshold", [0, 4, -1, True, "2", None, 2.0])
def test_threshold_rule(threshold):
    rejects(make_config(threshold=threshold), "threshold")


@pytest.mark.parametrize("threshold", [1, 2, 3])
def test_threshold_accepted(threshold):
    make_config(threshold=threshold).validate()


@pytest.mark.parametrize("ring_size", [1, 0, 257, -2, True, "16", None, 16.0])
def test_ring_size_rule(ring_size):
    rejects(make_config(ring_size=ring_size), "ring_size")


@pytest.mark.parametrize("ring_size", [2, 3, 256])
def test_ring_size_accepted(ring_size):
    make_config(ring_size=ring_size).validate()


@pytest.mark.parametrize("nonce", [bytes(15), bytes(17), b"", bytearray(16), "00" * 16, None, 0])
def test_nonce_rule(nonce):
    rejects(make_config(nonce=nonce), "nonce")


# -- strict decoding ------------------------------------------------------------------------


def _obj(**changes: Any) -> dict[str, Any]:
    obj = make_config().to_obj()
    obj.update(changes)
    return obj


def test_from_obj_validates():
    with pytest.raises(ValidationError, match="open before it closes"):
        ElectionConfig.from_obj(_obj(opens_at_ms=10, closes_at_ms=10))
    with pytest.raises(ValidationError, match="needs the rankings"):
        ElectionConfig.from_obj(_obj(ballot_mode="pairwise"))
    with pytest.raises(ValidationError, match="threshold"):
        ElectionConfig.from_obj(_obj(threshold=4))


@pytest.mark.parametrize("junk", [None, [], "config", 5, True, b"{}", ()])
def test_from_obj_needs_a_dict(junk):
    with pytest.raises(ValidationError):
        ElectionConfig.from_obj(junk)


def test_from_obj_demands_the_exact_key_set():
    good = make_config().to_obj()
    for key in good:
        missing = dict(good)
        del missing[key]
        with pytest.raises(ValidationError):
            ElectionConfig.from_obj(missing)
    with pytest.raises(ValidationError):
        ElectionConfig.from_obj({**good, "extra": 1})
    with pytest.raises(ValidationError):
        ElectionConfig.from_obj({**good, "election_id": "00" * 32})


JUNK_VALUES: list[Any] = [None, True, False, 0, 1, -1, 2**60, "", "x", "00", [], [1], {}, {"a": 1}, [[]]]


def test_from_obj_survives_junk_in_every_field():
    """Whatever is put in a field, decoding either works or raises ValidationError."""
    good = make_config().to_obj()
    for key in good:
        for junk in JUNK_VALUES:
            try:
                config = ElectionConfig.from_obj({**good, key: junk})
            except ValidationError:
                continue
            config.validate()  # whatever was accepted is a valid definition
            assert config.to_obj()[key] == junk and type(config.to_obj()[key]) is type(junk)
    trustee_obj = good["trustees"][0]
    for key in trustee_obj:
        for junk in JUNK_VALUES:
            try:
                decoded = TrusteeInfo.from_obj({**trustee_obj, key: junk})
            except ValidationError:
                continue
            assert decoded.to_obj()[key] == junk


@pytest.mark.parametrize(
    "changes",
    [
        {"registrar": sign_key(1).hex().upper()},
        {"registrar": sign_key(1).hex()[:-2]},
        {"registrar": sign_key(1).hex() + "00"},
        {"registrar": "zz" * 32},
        {"registrar": WEAK_KEYS[0].hex()},
        {"nonce": "0" * 30},
        {"nonce": "0" * 34},
        {"nonce": "AB" * 16},
        {"nonce": 0},
        {"candidates": ("Ada", "Grace")},
        {"candidates": "Ada,Grace"},
        {"candidates": [f"c{i}" for i in range(65)]},
        {"candidates": ["Ada", ["Grace"]]},
        {"candidates": ["Ada", 1]},
        {"trustees": {}},
        {"trustees": "none"},
        {"trustees": []},
        {"trustees": [trustee(1).to_obj()] * 2},
        {"trustees": [trustee(i).to_obj() for i in range(33)]},
        {"trustees": [None]},
        {"threshold": True},
        {"threshold": "2"},
        {"ring_size": True},
        {"ring_size": "16"},
        {"opens_at_ms": True},
        {"opens_at_ms": "0"},
        {"closes_at_ms": 2**53},
        {"allow_truncation": 0},
        {"allow_truncation": "no"},
        {"title": 5},
        {"chain_id": 5},
        {"ballot_mode": ["pairwise"]},
        {"tally_rule": None},
    ],
)
def test_from_obj_rejects_wrong_types_and_bounds(changes):
    with pytest.raises(ValidationError):
        ElectionConfig.from_obj(_obj(**changes))


class _Trap(list):  # type: ignore[type-arg]
    """A list that must be turned away by its length, before anyone looks inside."""

    def __iter__(self) -> Any:
        raise AssertionError("an over-long list was iterated")

    def __getitem__(self, index: Any) -> Any:
        raise AssertionError("an over-long list was read")


def test_from_obj_bounds_lists_before_reading_them():
    too_many_candidates = _Trap(f"c{i}" for i in range(65))
    too_many_trustees = _Trap(trustee(i).to_obj() for i in range(33))
    assert len(too_many_candidates) == 65 and len(too_many_trustees) == 33
    with pytest.raises(ValidationError, match="at most 64"):
        ElectionConfig.from_obj(_obj(candidates=too_many_candidates))
    with pytest.raises(ValidationError, match="at most 32"):
        ElectionConfig.from_obj(_obj(trustees=too_many_trustees))
    # The largest lists that are allowed do decode.
    full = _obj(candidates=[f"c{i}" for i in range(64)], trustees=[trustee(i).to_obj() for i in range(32)])
    assert ElectionConfig.from_obj(full).n_candidates == 64


def test_trustee_round_trip_and_strict_decoding():
    info = trustee(1)
    obj = info.to_obj()
    assert TrusteeInfo.from_obj(obj) == info
    for key in obj:
        missing = dict(obj)
        del missing[key]
        with pytest.raises(ValidationError):
            TrusteeInfo.from_obj(missing)
    bad_point = "02" + "00" * 32  # x = 0 is not on the curve
    for bad in (
        {**obj, "extra": 1},
        {**obj, "sign_key": obj["sign_key"].upper()},
        {**obj, "sign_key": obj["sign_key"][:-2]},
        {**obj, "sign_key": WEAK_KEYS[1].hex()},
        {**obj, "transport_key": obj["transport_key"].upper()},
        {**obj, "transport_key": obj["transport_key"][:-2]},
        {**obj, "transport_key": "04" + obj["transport_key"][2:]},
        {**obj, "transport_key": bad_point},
        {**obj, "transport_key": None},
        {**obj, "name": "x" * 101},
        {**obj, "name": 1},
        [obj],
        None,
    ):
        with pytest.raises(ValidationError):
            TrusteeInfo.from_obj(bad)


def test_an_invalid_trustee_cannot_be_encoded():
    with pytest.raises(ValidationError):
        trustee(1, transport_key=INFINITY).to_obj()
    with pytest.raises(ValidationError):
        trustee(1, sign_key=WEAK_KEYS[0]).to_obj()


# -- helpers ----------------------------------------------------------------------------------


def test_check_election_id():
    good = make_config().election_id
    assert check_election_id(good) is good
    for bad in (good[:31], good + b"\x00", b"", bytearray(good), good.hex(), None, 0):
        with pytest.raises(ValidationError):
            check_election_id(bad)


def test_clean_text_is_defined_by_fixed_code_points():
    """The forbidden set is spelled out, not read from the running Python's Unicode tables."""
    forbidden = {cp for cp in range(0x110000) if election._forbidden(cp)}
    expected = (
        set(range(0x00, 0x20))
        | set(range(0x7F, 0xA0))
        | set(range(0xD800, 0xE000))
        | {0x061C, 0x200B, 0x200E, 0x200F, 0x2028, 0x2029, 0x2060, 0xFEFF}
        | set(range(0x202A, 0x202F))
        | set(range(0x2066, 0x206A))
        # Added by the security review: further invisible, filler and deprecated
        # formatting characters, and the noncharacters (see test_review_protocol.py).
        | {0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0}
        | set(range(0x180B, 0x1810))
        | set(range(0x2061, 0x2065))
        | set(range(0x206A, 0x2070))
        | set(range(0xFDD0, 0xFDF0))
        | set(range(0xFFF0, 0xFFFC))
        | set(range(0x1BCA0, 0x1BCA4))
        | set(range(0x1D173, 0x1D17B))
        | set(range(0xE0000, 0xE1000))
        | {plane * 0x10000 + low for plane in range(17) for low in (0xFFFE, 0xFFFF)}
    )
    assert forbidden == expected
    assert election._SPACES == (
        {0x20, 0xA0, 0x1680, 0x202F, 0x205F, 0x2800, 0x3000} | set(range(0x2000, 0x200B))
    )
