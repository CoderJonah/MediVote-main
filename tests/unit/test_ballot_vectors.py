"""The committed ballot vectors are current, and everything in them is as it says.

``tests/vectors/ballot_v1.json`` is what the browser modules for the voter's
side (``web/js/medivote/{election,roll,ballot,pairwise,tx,merkle}.mjs``) are
tested against.  These tests fail when its deterministic part no longer matches
what ``tools/gen_ballot_vectors.py`` produces from the Python code, or when a
stored ballot, registration or tampered copy is not judged as recorded.
Regenerate with ``python3 tools/gen_ballot_vectors.py``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from medivote.chain.tx import Tx

ROOT = Path(__file__).resolve().parents[2]
GENERATOR = ROOT / "tools" / "gen_ballot_vectors.py"
_MODULE_NAME = "medivote_tools_gen_ballot_vectors"

Json = dict[str, Any]


def load_ballot_generator() -> ModuleType:
    """Import ``tools/gen_ballot_vectors.py`` once (it is not in a package)."""
    cached = sys.modules.get(_MODULE_NAME)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, GENERATOR)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {GENERATOR}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[_MODULE_NAME]
        raise
    return module


gen = load_ballot_generator()


@pytest.fixture(scope="module")
def committed() -> Json:
    document: Json = json.loads(gen.DEFAULT_PATH.read_text(encoding="ascii"))
    return document


def _write(tmp_path: Path, document: Json) -> Path:
    path = tmp_path / "ballot_v1.json"
    path.write_text(gen.dumps(document), encoding="ascii")
    return path


def test_committed_file_is_current_and_its_ballots_are_as_recorded() -> None:
    assert gen.check(gen.DEFAULT_PATH) == []


def test_committed_file_has_the_generators_layout(committed: Json) -> None:
    assert committed["format"] == "medivote-ballot-vectors" and committed["version"] == gen.VERSION
    assert gen.DEFAULT_PATH.read_text(encoding="ascii") == gen.dumps(committed)


def test_command_line_check_fails_for_a_stale_file_and_writes_nothing(committed: Json, tmp_path: Path) -> None:
    stale = copy.deepcopy(committed)
    stale["deterministic"]["elections"]["fixtures"][0]["election_id"] = "00" * 32
    stale["ballots"] = {"registrations": [], "cases": []}
    path = _write(tmp_path, stale)
    before = path.read_bytes()
    assert gen.main(["--check", "--out", str(path)]) == 1
    assert path.read_bytes() == before


def test_vectors_cover_both_modes_truncation_and_small_and_large_rings(committed: Json) -> None:
    fixtures = {item["name"]: item for item in committed["deterministic"]["elections"]["fixtures"]}
    seen: set[tuple[str, int, int, bool]] = set()
    for case in committed["ballots"]["cases"]:
        fixture = fixtures[case["election"]]
        config = fixture["config"]
        ring = fixture["rings"][case["ballot"]["ring_index"]]
        seen.add((config["ballot_mode"], len(config["candidates"]), len(ring), len(case["ranking"]) < len(config["candidates"])))
    for mode in ("encrypted_ranking", "pairwise"):
        mine = [entry for entry in seen if entry[0] == mode]
        assert len({entry[1] for entry in mine}) >= 3, f"{mode}: fewer than three candidate counts"
        assert min(entry[2] for entry in mine) == 2, f"{mode}: no ballot in a ring of the smallest size"
        assert max(entry[2] for entry in mine) >= 16, f"{mode}: no ballot in a larger ring"
    truncated = [entry for entry in seen if entry[3]]
    assert truncated and all(entry[0] == "encrypted_ranking" for entry in truncated)
    assert any(case["ranking"] == [] for case in committed["ballots"]["cases"])
    tampered = [len(case["tampered"]) for case in committed["ballots"]["cases"]]
    assert sum(1 for count in tampered if count >= 15) >= 4


def test_chain_section_has_what_the_javascript_light_client_is_tested_against(committed: Json) -> None:
    """The generator itself refuses to write a chain section whose good commits
    do not finalise, whose bad ones do, or whose proofs do not verify (and the
    first test here regenerates it); this pins how much of it there is."""
    chain = committed["deterministic"]["chain"]
    assert [item["block"]["header"]["height"] for item in chain["blocks"]] == [1, 2]
    reasons = [item["why"] for item in chain["bad_commits_for_block_1"]]
    assert len(reasons) >= 12 and len(set(reasons)) == len(reasons)
    assert len(chain["tx_proofs"]) >= 3
    assert len(chain["state_proofs"]) >= 6
    assert chain["quorum_power"] == chain["total_power"] * 2 // 3 + 1


def test_a_stored_ballot_that_does_not_verify_is_reported(committed: Json, tmp_path: Path) -> None:
    # One ranked and one pairwise ballot, both replaced in one file (one pass over it).
    broken = copy.deepcopy(committed)
    replaced = []
    for name in ("ranked4", "pairwise4"):
        case = next(case for case in broken["ballots"]["cases"] if case["election"] == name and case["tampered"])
        bad = next(item for item in case["tampered"] if item["verdict"] == gen.INVALID)
        case["ballot"] = bad["ballot"]
        replaced.append(f"ballot of voter {case['voter']} in {name}: does not verify")
    problems = gen.check(_write(tmp_path, broken))
    for expected in replaced:
        assert expected in problems


def test_a_wrongly_recorded_verdict_is_reported(committed: Json, tmp_path: Path) -> None:
    broken = copy.deepcopy(committed)
    case = next(case for case in broken["ballots"]["cases"] if case["tampered"])
    entry = case["tampered"][0]
    entry["verdict"] = gen.UNDECODABLE if entry["verdict"] == gen.INVALID else gen.INVALID
    case["tampered"][1]["ballot"] = case["ballot"]
    problems = gen.check(_write(tmp_path, broken))
    assert any("judged" in problem for problem in problems)
    assert any("tampered copy accepted" in problem for problem in problems)


def test_a_ballot_in_the_wrong_transaction_is_reported(committed: Json) -> None:
    broken = {"registrations": [], "cases": [copy.deepcopy(committed["ballots"]["cases"][0])]}
    case = broken["cases"][0]
    assert gen.verify_ballots(broken) == []
    other = Tx(chain_id="vectors-chain", type=gen.BALLOT_TX_TYPE, payload={"ballot": case["ballot"]})
    case["tx"] = {"encoded": other.encode().hex(), "tx_id": other.tx_id.hex(), "content_id": other.content_id.hex()}
    assert any("its transaction is not" in problem for problem in gen.verify_ballots(broken))


def test_ballot_transactions_are_what_the_chain_module_builds(committed: Json) -> None:
    """The vectors' transactions are what ``medivote.election.txs.ballot_cast`` builds."""
    from medivote.election import txs

    for case in committed["ballots"]["cases"]:
        fixture = gen.fixtures()[case["election"]]
        built = txs.ballot_cast(fixture.config.chain_id, gen.decode_ballot(fixture, case["ballot"]))
        assert built.encode().hex() == case["tx"]["encoded"]
        assert built.tx_id.hex() == case["tx"]["tx_id"] and built.content_id.hex() == case["tx"]["content_id"]


@pytest.mark.slow
def test_regenerating_gives_new_ballots_that_pass(tmp_path: Path) -> None:
    path = tmp_path / "fresh.json"
    assert gen.main(["--out", str(path)]) == 0
    assert gen.check(path) == []
    fresh = json.loads(path.read_text(encoding="ascii"))
    committed_text = gen.DEFAULT_PATH.read_text(encoding="ascii")
    assert fresh["ballots"]["cases"][0]["ballot"]["signature"]["c0"] not in committed_text


# -- the second file: hedged randomness, text rules, seeded rings ---------------------


def test_second_vectors_file_is_exactly_what_the_generator_makes() -> None:
    """``voterside_v2.json`` holds nothing random: the committed bytes are the generator's bytes."""
    assert gen.check_v2(gen.V2_PATH) == []
    assert gen.V2_PATH.read_text(encoding="ascii") == gen.build_v2_text()


def test_second_vectors_file_check_reports_a_stale_or_missing_file(tmp_path: Path) -> None:
    stale = tmp_path / "voterside_v2.json"
    assert any("cannot read" in problem for problem in gen.check_v2(stale))
    stale.write_text(gen.build_v2_text().replace('"version": 2', '"version": 3'), encoding="ascii")
    assert any("stale" in problem for problem in gen.check_v2(stale))
    assert gen.main(["--check", "--only-v2", "--v2-out", str(stale)]) == 1
    assert gen.main(["--only-v2", "--v2-out", str(stale)]) == 0
    assert gen.check_v2(stale) == []


def test_second_vectors_file_covers_what_the_javascript_port_is_held_to() -> None:
    document: Json = json.loads(gen.V2_PATH.read_text(encoding="ascii"))
    hedge, text, rings = document["hedge"], document["text"], document["rings"]
    assert hedge["stuck_bytes"] == [0x00, 0x5A, 0xFF]
    for byte in hedge["stuck_bytes"]:
        kinds = {("box" in case["ballot"]) for case in hedge["ballots"] if case["stuck"] == byte}
        assert kinds == {True, False}
    # Under one stuck byte no two different inputs share encryption randomness.
    for byte in hedge["stuck_bytes"]:
        seen: dict[str, tuple[str, str, int]] = {}
        for item in hedge["encryptions"]:
            if item["stuck"] != byte:
                continue
            key = (item["key"], item["hedge"], int(item["message"]) % gen.N)
            assert seen.setdefault(item["randomness"], key) == key
    verdicts = {bool(case["election_id"]) for case in text["titles"]}
    assert verdicts == {True, False}
    twins = [case for case in text["candidates"] if case["why"].startswith("twins")]
    assert len(twins) >= 5 and not any(case["election_id"] for case in twins)
    assert any(not case["same_as_unseeded"] for case in rings["seeded"])
    assert [case["refused"] for case in rings["negations"]] == [True, True, True, False]


def test_stuck_generator_in_the_tool_refuses_an_unhedged_draw() -> None:
    from medivote.crypto import elgamal
    from medivote.crypto.group import base_mul

    with gen.stuck_generator(0x01):
        with pytest.raises(AssertionError, match="unhedged"):
            elgamal.encrypt(base_mul(5), 1)  # no hedge: a bare draw
        assert elgamal.encrypt(base_mul(5), 1, hedge=bytes(32))[1] > 0
