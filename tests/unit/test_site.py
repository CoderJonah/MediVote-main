"""The parts of the website (``web/site``) that must say the same as the Python code."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from medivote import election
from medivote.chain.state import State
from medivote.election import handlers, queries, schema
from medivote.node.routes import explanation_obj
from medivote.protocol.election import BALLOT_MODES
from medivote.tally.rules import RULES

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "web"
NODE = shutil.which("node")


def load_recorder() -> Any:
    spec = importlib.util.spec_from_file_location("record_practice_chain", ROOT / "tools" / "record_practice_chain.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def practice() -> dict[str, Any]:
    return json.loads((WEB / "practice" / "chain.json").read_text())


def test_the_practice_chain_is_one_the_python_code_made_and_signed(practice: dict[str, Any]) -> None:
    recorder = load_recorder()
    assert recorder.check(practice) == []
    # A change anywhere in it is noticed.
    spoiled = json.loads(json.dumps(practice))
    spoiled["blocks"][5]["header"]["time_ms"] += 1
    assert recorder.check(spoiled) != []


def test_the_site_has_words_for_everything_the_chain_can_say() -> None:
    words = (WEB / "site" / "words.mjs").read_text()

    def keys(name: str) -> set[str]:
        body = re.search(rf"export const {name} = Object\.freeze\(\{{(.*?)\n\}}\);", words, re.S)
        assert body is not None, name
        return set(re.findall(r"^  (\w+):", body.group(1), re.M))

    assert keys("RULES") == set(RULES)
    assert keys("MODES") == set(BALLOT_MODES)
    assert keys("STATUS") == {getattr(schema, name) for name in dir(schema) if name.startswith("STATUS_")}
    reasons = {getattr(handlers, name) for name in dir(handlers) if name.startswith("FAILURE_")}
    assert len(reasons) >= 7 and keys("FAILURES") == reasons


@pytest.mark.skipif(NODE is None, reason="node is not on PATH")
def test_the_practice_node_answers_as_the_real_routes_do(practice: dict[str, Any]) -> None:
    assert NODE is not None
    done = subprocess.run([NODE, "web/tests/practice_views.mjs"], cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout)
    state = State()
    for key, value in practice["state"].items():
        state.set(key, value)
    time_ms, height = practice["blocks"][-1]["header"]["time_ms"], len(practice["blocks"])

    def same(answer: dict[str, Any], expected: Any, what: str) -> None:
        assert answer["status"] == 200, (what, answer)
        assert answer["body"] == {"height": height, "data": json.loads(json.dumps(expected))}, what

    same(seen["elections"], election.elections_json(state, time_ms), "elections")
    assert seen["status"]["body"]["height"] == height and seen["status"]["body"]["chain_id"] == practice["genesis"]["chain_id"]
    statuses = set()
    for item in practice["elections"]:
        eid, views = bytes.fromhex(item["id"]), seen["views"][item["id"]]
        expected: dict[str, Any] = {
            "election": election.election_json(state, eid, time_ms),
            "ceremony": election.ceremony_json(state, eid),
            "roll": election.roll_json(state, eid),
            "ballots": election.ballots_json(state, eid, 0, 100),
            "ballots_page": election.ballots_json(state, eid, 1, 2),
            "decryption": election.decryption_json(state, eid, 0, 100),
            "positions": election.decryption_positions_json(state, eid, 0, 100),
            "positions_page": election.decryption_positions_json(state, eid, 1, 2),
            "result": election.result_json(state, eid),
        }
        # Two points only a trustee's program uses; the practice node, which has no trustees' program, leaves them out.
        del expected["ceremony"]["share_proof_base"], expected["roll"]["ring_seed_base"]
        for name, value in expected.items():
            same(views[name], value, f"{item['slug']} {name}")
        assert len(views["rings"]) == queries.ring_count(state, eid)
        for index, answer in enumerate(views["rings"]):
            same(answer, election.ring_json(state, eid, index), f"{item['slug']} ring {index}")
        status = queries.get_status(state, eid, time_ms)
        statuses.add(status)
        if status == "tallied":
            same(views["explanation"], explanation_obj(state, eid), f"{item['slug']} explanation")
        else:
            assert views["explanation"]["status"] == 404
    assert statuses == {"setup", "ready", "open", "closed", "tallied", "failed"}  # every state there is can be looked at
