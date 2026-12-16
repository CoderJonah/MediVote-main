"""The voting page against a real node: the nearest thing to a browser this machine has.

There is no browser here.  So one validator is started in this process on
127.0.0.1, port 0, with the election handlers, the election routes and the
repository's ``web/`` as its static directory, and ``web/tests/live_voter.mjs``
is run under Node.js against it.  That script runs the page's own entry point
(``start`` of ``web/app.mjs``) on a stand-in document built from the
``index.html`` the node serves, and presses the page's buttons.  Everything it
asks goes over real HTTP to the real routes.

The story, in order (one scenario, run once per module; the tests below look
at what it recorded):

1. Python: two elections are created (``encrypted_ranking`` and ``pairwise``)
   and their key ceremonies run, through transactions posted to the node.
2. JavaScript: a voter makes a key in the page; its registration line goes to
   the registrar (Python), who checks it and puts it on the roll with the keys
   of the other voters, whose key files Python wrote.  Roll sealed, ring seed
   made: rings exist.
3. JavaScript: every voter loads the election (genesis, the validators'
   signatures on the header, state proofs for the election key and the rings),
   opens an encrypted key file, ranks, reviews, casts, and finds the ballot on
   the chain with its proofs.
4. Python: closes, decrypts, tallies.  The result must hold exactly the
   rankings the JavaScript voters cast.
5. The refusals, at every phase: a node that lies about the election key or a
   ring (a real lying node: routes that answer falsely, and answers altered on
   the way), a node that proves nothing, blocks that are not signed, a genesis
   file of another chain, an election that is not open.  Each time the page
   must build no ballot and send nothing.

The node's clock is this machine's clock plus an offset the test moves, so
that the election opens and closes when the test says, not after an hour.

Skipped when ``node`` is not on the PATH.  The only process started is
``node`` with a fixed argument list and no shell; nothing leaves 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from medivote import election
from medivote.chain.genesis import ChainParams, Genesis
from medivote.chain.tx import Tx
from medivote.codec import canonical_bytes
from medivote.crypto.group import base_mul
from medivote.crypto.keystore import MIN_SCRYPT_N
from medivote.election import queries, txs
from medivote.errors import ChainError
from medivote.node import routes
from medivote.node.routes import MAX_LIMIT, explanation_obj, install_routes
from medivote.node.service import Node
from medivote.node.static import STATIC_CSP
from medivote.protocol.roll import RollEntry, verify_possession
from medivote.protocol.voter import VoterKey
from medivote.tally import pairwise_matrix, render_text, tally

from ..unit.test_election_support import GENESIS_TIME, World, key
from ..unit.test_node_routes import PARAMS, committed, post_tx
from ..unit.test_node_support import PASSWORD, Chain, Cluster, now_ms, wait_for

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "web"
SCRIPT = "web/tests/live_voter.mjs"
TIMEOUT_SECONDS = 120
CHAIN_ID = "web-join"
HOUR_MS = 3_600_000
ATTACKER_KEY = base_mul(0x7654321).to_hex()  # a key whose secret the lying node knows

# Who votes what.  Voters 0 to 4 have key files written by Python; "page" made its key in the page.
# Voter 4 of each election never votes: it is the one who is turned away.
RANKED_VOTES: dict[Any, list[int]] = {0: [2, 0, 1, 3], 1: [1, 2], 2: [2, 1, 0, 3], 3: [], "page": [0, 2, 3, 1]}
PAIRWISE_VOTES: dict[Any, list[int]] = {0: [1, 0, 2, 3], 1: [1, 2, 3, 0], 2: [3, 1, 0, 2]}
TURNED_AWAY = 4
PAGE_PASSWORD = "made in the page, 2 words"


def password_of(label: str, voter: int) -> str:
    return f"key file of {label} voter {voter}"


# -- running the script ------------------------------------------------------------------------------


def _files(tmp: Path, name: str, job: dict[str, Any]) -> tuple[Path, Path]:
    job_path, out_path = tmp / f"{name}.job.json", tmp / f"{name}.out.json"
    job_path.write_text(json.dumps(job))
    return job_path, out_path


def _env() -> dict[str, str]:
    return {"PATH": os.environ.get("PATH", ""), "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}


def _checked(name: str, status: int | None, output: str, out_path: Path) -> dict[str, Any]:
    seen: dict[str, Any] = json.loads(out_path.read_text()) if out_path.exists() else {}
    assert status == 0, f"{name}: exit {status}\n{output}\n{seen.get('failure')}"
    assert seen["failure"] is None, seen["failure"]
    # Storage, cookies, the address bar, the console, a request behind the page's own fetch: never touched.
    assert seen["touched"] == [], seen["touched"]
    return seen


def run_js(tmp: Path, name: str, job: dict[str, Any]) -> dict[str, Any]:
    """Run the script on a job that needs no node."""
    assert NODE is not None
    job_path, out_path = _files(tmp, name, job)
    done = subprocess.run(
        [NODE, SCRIPT, str(job_path), str(out_path)],
        cwd=ROOT, env=_env(), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False,
    )  # fmt: skip
    return _checked(name, done.returncode, done.stdout + done.stderr, out_path)


async def run_js_async(tmp: Path, name: str, job: dict[str, Any]) -> dict[str, Any]:
    """Run the script while the node of this process keeps running."""
    assert NODE is not None
    job_path, out_path = _files(tmp, name, job)
    process = await asyncio.create_subprocess_exec(
        NODE, SCRIPT, str(job_path), str(out_path),
        cwd=str(ROOT), env=_env(), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )  # fmt: skip
    try:
        output, _ = await asyncio.wait_for(process.communicate(), TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise
    return _checked(name, process.returncode, output.decode("utf-8", "replace"), out_path)


# -- gap 1: the genesis file ----------------------------------------------------------------------------

# Every parameter ``ChainParams`` has, each with a value that is not its default.
EVERY_PARAM = {
    "block_interval_ms": 750,
    "max_block_bytes": 2_000_000,
    "max_block_cost": 12_345,
    "max_clock_drift_ms": 5_000,
    "max_tx_bytes": 100_000,
    "max_txs_per_block": 500,
}


def test_the_page_reads_a_genesis_file_with_every_parameter_python_can_set(tmp_path: Path) -> None:
    """Fails the next time Python gains a chain parameter and the page (or this table) does not."""
    names = {field.name for field in dataclasses.fields(ChainParams)}
    assert names == set(EVERY_PARAM), (
        "ChainParams changed: add the parameter to EVERY_PARAM here and to PARAM_KEYS or "
        "OPTIONAL_PARAM_KEYS in web/js/medivote/api.mjs"
    )
    defaults, params = ChainParams(), ChainParams(**EVERY_PARAM)
    assert all(getattr(params, name) != getattr(defaults, name) for name in names)
    chain = Chain(n=3, chain_id="genesis-check")
    full = Genesis(chain.chain_id, 1_800_000_000_000, chain.validators, (chain.admin.public_key,), params)
    plain = Genesis(chain.chain_id, 1_800_000_000_000, chain.validators, (chain.admin.public_key,), defaults)
    assert set(full.to_obj()["params"]) == names  # every parameter is in the file
    required = set(plain.to_obj()["params"])

    def altered(change: Any) -> bytes:
        obj = copy.deepcopy(full.to_obj())
        change(obj["params"])
        return canonical_bytes(obj)

    files = {
        "full": full.encode(),
        "plain": plain.encode(),
        "null": altered(lambda p: p.update(max_block_cost=None)),
        "zero": altered(lambda p: p.update(max_block_cost=0)),
        "huge": altered(lambda p: p.update(max_block_cost=10**9 + 1)),
        "text": altered(lambda p: p.update(max_block_cost="5")),
        "unknown": altered(lambda p: p.update(max_block_gas=5)),
        "missing": altered(lambda p: p.pop("max_tx_bytes")),
    }
    steps = []
    for name, data in files.items():
        (tmp_path / f"{name}.json").write_bytes(data)
        steps.append({"kind": "genesis", "name": name, "file": str(tmp_path / f"{name}.json")})
    seen = {step["name"]: step for step in run_js(tmp_path, "genesis", {"steps": steps})["steps"]}

    for name, genesis in (("full", full), ("plain", plain)):
        assert seen[name]["ok"], seen[name]
        assert Genesis.decode(files[name]) == genesis
        assert seen[name]["chain_id"] == genesis.chain_id
        assert seen[name]["hash"] == genesis.hash().hex()  # the fingerprint the voter compares
        assert seen[name]["validators_hash"] == genesis.validators_hash.hex()
        assert seen[name]["validators"] == 3 and seen[name]["quorum_power"] == 3
    assert full.hash() != plain.hash()
    # The two lists in the page are exactly Python's: what every file has, and what only some have.
    assert sorted(seen["full"]["param_keys"]) == sorted(required)
    assert sorted(seen["full"]["optional_param_keys"]) == sorted(names - required)
    # What Python refuses, the page refuses (and nothing else: the two good files were read).
    for name in ("null", "zero", "huge", "text", "unknown", "missing"):
        with pytest.raises(ChainError):
            Genesis.decode(files[name])
        assert not seen[name]["ok"] and seen[name]["error"].startswith("ChainError"), (name, seen[name])


# -- the node, with a clock the test moves and routes that can lie -----------------------------------------


class Clock:
    """This machine's clock plus an offset."""

    def __init__(self) -> None:
        self.offset = 0

    def __call__(self) -> int:
        return now_ms() + self.offset

    def jump_to(self, time_ms: int) -> None:
        self.offset = max(self.offset, time_ms - now_ms() + 1000)


class WebChain(Chain):
    """One validator; the administrator is the one ``World`` creates elections with."""

    def __init__(self) -> None:
        super().__init__(n=1, chain_id=CHAIN_ID, label="web-join-")
        self.admin = key("admin")
        self.genesis = Genesis(CHAIN_ID, now_ms() - 1000, self.validators, (self.admin.public_key,), PARAMS)


class LiveWorld(World):
    """``World``'s keys and transaction builders, reading the state of a running node instead of its own."""

    node: Node

    @property
    def state(self):  # type: ignore[no-untyped-def]
        return self.node.driver.app.state

    @property
    def now(self):  # type: ignore[no-untyped-def]
        return self.node.driver.app.last_time_ms


class Lies:
    """What the node's own routes answer falsely while switched on."""

    def __init__(self) -> None:
        self.election_key = False
        self.ring = False


def install_lying_routes(node: Node, lies: Lies) -> None:
    """The honest election routes, behind two that can be told to lie (routes are tried in the order added)."""

    def election_view(request: Any) -> Any:
        answer = copy.deepcopy(routes._election(request))
        if lies.election_key and answer["data"]["election_key"] is not None:
            answer["data"]["election_key"] = ATTACKER_KEY  # "seal your ballot to MY key"
        return answer

    def ring_view(request: Any) -> Any:
        answer = copy.deepcopy(routes._ring(request))
        if lies.ring:
            answer["data"]["members"][-1] = ATTACKER_KEY  # a ring that is not the roll's
        return answer

    node.add_route("GET", "/v1/elections/<id>", election_view)
    node.add_route("GET", "/v1/elections/<id>/rings/<index>", ring_view)
    install_routes(node)


def python_views(world: LiveWorld) -> dict[str, Any]:
    """Every view the script asks for, read from the node's own state with the same parameters."""
    state, eid, time_ms = world.state, world.eid, world.now
    return {
        "elections": election.elections_json(state, time_ms),
        "election": election.election_json(state, eid, time_ms),
        "ceremony": election.ceremony_json(state, eid),
        "roll": election.roll_json(state, eid),
        "ballots": election.ballots_json(state, eid, 0, MAX_LIMIT),
        "ballots_default": election.ballots_json(state, eid, 0, 100),
        "ballots_page": election.ballots_json(state, eid, 1, 2),
        "decryption": election.decryption_json(state, eid, 0, MAX_LIMIT),
        "decryption_default": election.decryption_json(state, eid, 0, 100),
        "decryption_page": election.decryption_json(state, eid, 1, 2),
        "positions": election.decryption_positions_json(state, eid, 0, MAX_LIMIT),
        "positions_default": election.decryption_positions_json(state, eid, 0, 100),
        "positions_page": election.decryption_positions_json(state, eid, 1, 2),
        "rings": [election.ring_json(state, eid, index) for index in range(queries.ring_count(state, eid))],
        "result": election.result_json(state, eid),
        "explanation": explanation_obj(state, eid),
        "height": world.node.height,
    }


async def scenario(tmp: Path) -> dict[str, Any]:
    clock, lies = Clock(), Lies()
    chain = WebChain()
    cluster = Cluster(tmp / "data", chain=chain)
    cluster.create(0, chain.keys[0])
    node = Node(cluster.directory(0), password=PASSWORD, install_handlers=election.install, clock_ms=clock, static_dir=WEB)
    install_lying_routes(node, lies)
    await node.start()
    cluster.nodes[0] = node
    try:
        port = node.rpc_port
        url = f"http://127.0.0.1:{port}"
        genesis_path = tmp / "genesis.json"
        genesis_path.write_bytes(chain.genesis.encode())
        # Two genesis files that are not this chain's: another chain id, and this id with other validators.
        other_chain = tmp / "other-chain.json"
        other_chain.write_bytes(Genesis("another-chain", chain.genesis.genesis_time_ms, chain.validators, (chain.admin.public_key,), PARAMS).encode())
        other_validators = tmp / "other-validators.json"
        other_validators.write_bytes(Chain(n=1, chain_id=CHAIN_ID, label="stranger-").genesis.encode())

        opens_at = now_ms() + HOUR_MS
        worlds: dict[str, LiveWorld] = {}
        for label, mode, rule in (("ranked", "encrypted_ranking", None), ("pairwise", "pairwise", "schulze")):
            world = LiveWorld(mode=mode, rule=rule, n_voters=5, opens_in=opens_at - GENESIS_TIME, duration=HOUR_MS, label="web-" + label, chain=CHAIN_ID)
            world.node = node
            worlds[label] = world
        both = list(worlds.values())
        ranked, pairwise = worlds["ranked"], worlds["pairwise"]
        trustees = (1, 2, 3)

        async def submit(*transactions: Tx) -> None:
            ids = [await post_tx(port, tx) for tx in transactions]
            for tx_id in ids:
                await committed(port, tx_id)

        def job(*steps: dict[str, Any]) -> dict[str, Any]:
            return {"url": url, "genesis": str(genesis_path), "steps": list(steps)}

        key_files: dict[tuple[str, Any], Path] = {}
        for label, world in worlds.items():
            for index, voter in enumerate(world.voters):
                path = tmp / f"{label}-voter-{index}.json"
                voter.save(path, password_of(label, index), scrypt_n=MIN_SCRYPT_N)
                key_files[(label, index)] = path
        key_files[("ranked", "page")] = tmp / "ranked-voter-page.json"

        def voter_step(kind: str, label: str, voter: Any, ranking: list[int], **more: Any) -> dict[str, Any]:
            password = PAGE_PASSWORD if voter == "page" else password_of(label, voter)
            return {
                "kind": kind, "name": f"{label}/{voter}", "election": worlds[label].eid.hex(),
                "key_file": str(key_files[(label, voter)]), "password": password, "ranking": ranking, **more,
            }  # fmt: skip

        def turned_away(label: str, stage: str, expect: str, **more: Any) -> dict[str, Any]:
            return voter_step("refuse", label, TURNED_AWAY, [0, 1, 2, 3], stage=stage, expect=expect, **more)

        js: dict[str, dict[str, Any]] = {}
        views: dict[str, dict[str, Any]] = {}

        # 1. The elections and their key ceremonies.
        await submit(*[world.tx_create() for world in both])
        for world in both:
            world.make_sessions()
        await submit(*[world.tx_precommit(i) for world in both for i in trustees])
        await submit(*[world.tx_commit(i) for world in both for i in trustees])
        await submit(*[world.tx_shares(i) for world in both for i in trustees])
        for world in both:
            assert world.receive_all() == [[], [], []]  # nobody complains
        await submit(*[world.tx_ready(i) for world in both for i in trustees])
        assert ranked.status() == pairwise.status() == "setup"

        # 2. A key made in the page; nobody is on the roll yet, so nobody can vote.
        js["setup"] = await run_js_async(tmp, "setup", job(
            {"kind": "register", "name": "ranked/page", "election": ranked.eid.hex(), "password": PAGE_PASSWORD, "key_out": str(key_files[("ranked", "page")])},
            turned_away("ranked", "review", "^This election is not ready for voting\\.$"),
            {"kind": "routes", "name": "ranked", "election": ranked.eid.hex()},
        ))  # fmt: skip
        views["setup"] = python_views(ranked)
        line = js["setup"]["steps"][0]["registration_line"]
        entry = RollEntry.from_obj(json.loads(line))  # what a registrar does with the line
        assert verify_possession(entry.public, entry.proof, ranked.eid)
        await submit(
            txs.roll_add(CHAIN_ID, ranked.eid, [v.registration(ranked.eid) for v in ranked.voters] + [entry], ranked.registrar),
            pairwise.tx_roll_add(),
        )
        await submit(*[world.tx_roll_seal() for world in both])
        await submit(*[world.tx_seed_share(i) for world in both for i in (1, 2)])
        assert ranked.status() == pairwise.status() == "ready"
        assert queries.ring_count(ranked.state, ranked.eid) >= 1

        # The rings exist, the election is not open: no ballot.
        not_yet = "^Your ballot was not built, and nothing was sent\\. Voting in this election has not opened yet"
        js["ready"] = await run_js_async(tmp, "ready", job(
            turned_away("ranked", "review", not_yet),
            turned_away("pairwise", "review", not_yet),
            {"kind": "routes", "name": "pairwise", "election": pairwise.eid.hex()},
        ))  # fmt: skip
        views["ready"] = python_views(pairwise)

        # 3. Open, and vote through the page.
        clock.jump_to(opens_at)
        await wait_for(lambda: ranked.status() == "open" and pairwise.status() == "open", timeout=20.0, what="the elections to open")
        js["vote-ranked"], js["vote-pairwise"] = await asyncio.gather(
            run_js_async(tmp, "vote-ranked", job(*[voter_step("vote", "ranked", voter, ranking) for voter, ranking in RANKED_VOTES.items()])),
            run_js_async(tmp, "vote-pairwise", job(*[voter_step("vote", "pairwise", voter, ranking) for voter, ranking in PAIRWISE_VOTES.items()])),
        )
        await wait_for(lambda: ranked.meta()["ballots"] == len(RANKED_VOTES) and pairwise.meta()["ballots"] == len(PAIRWISE_VOTES), what="every ballot in the state")

        # 5 (while open). An honest node, answers altered on the way; and genesis files of other chains.
        dont = "^Do not use this node for this election\\. Check failed: "
        unproved = "^Your ballot was not built, and nothing was sent\\. This page could not verify: "
        js["lies"] = await run_js_async(tmp, "lies", job(
            turned_away("ranked", "election", dont + "the election key .*does not lead to the state root", lie="forged-key-proof"),
            turned_away("pairwise", "election", dont + "all \\d+ rings .*does not lead to the state root", lie="forged-ring-proof"),
            turned_away("ranked", "review", unproved + "the election key .*; all \\d+ rings ", lie="key-without-proof"),
            turned_away("pairwise", "review", unproved + "the election key .*; all \\d+ rings ", lie="no-proofs"),
            turned_away("ranked", "election", dont + "the election key .*does not finalise this block", lie="unsigned-blocks"),
            turned_away("ranked", "connect", "^This node says it serves chain \"web-join\", not the chain of your genesis file\\.$", genesis=str(other_chain)),
            turned_away("ranked", "connect", "^This node says its chain started from another genesis file than yours", genesis=str(other_validators)),
            turned_away("ranked", "election", dont + "the election belongs to the chain of the genesis file \\(it names chain web-join\\)", genesis=str(other_chain), lie="hide-identity"),
            turned_away("pairwise", "election", dont + "the election key .*does not finalise this block", genesis=str(other_validators), lie="hide-identity"),
            voter_step("vote_again", "ranked", 0, [3, 2, 1, 0]),
        ))  # fmt: skip
        # A node whose own routes lie, over real HTTP.
        lies.election_key = True
        js["lying-key"] = await run_js_async(tmp, "lying-key", job(
            turned_away("ranked", "election", dont + "the election key .*\\(the proved state entry holds another key\\)"),
        ))  # fmt: skip
        lies.election_key, lies.ring = False, True
        js["lying-ring"] = await run_js_async(tmp, "lying-ring", job(
            turned_away("pairwise", "election", dont + "all \\d+ rings .*\\(the proved state entry holds other keys\\)"),
        ))  # fmt: skip
        lies.ring = False
        views["open-ranked"] = python_views(ranked)

        # 4. Close, decrypt, tally.
        clock.jump_to(opens_at + HOUR_MS)
        await wait_for(lambda: ranked.status() == "closed" and pairwise.status() == "closed", timeout=20.0, what="the elections to close")
        over = "^Your ballot was not built, and nothing was sent\\. Voting in this election is over\\.$"
        js["closed"] = await run_js_async(tmp, "closed", job(turned_away("ranked", "review", over)))
        await submit(*[world.tx_decrypt(i) for world in both for i in (1, 2)])
        await wait_for(lambda: ranked.status() == "tallied" and pairwise.status() == "tallied", what="the tally")
        images = [step["receipt"]["key_image"] for step in js["vote-ranked"]["steps"]]
        js["tallied"] = await run_js_async(tmp, "tallied", job(
            {"kind": "routes", "name": "ranked", "election": ranked.eid.hex(), "key_images": images},
            {"kind": "routes", "name": "pairwise", "election": pairwise.eid.hex()},
            {"kind": "result", "name": "ranked", "election": ranked.eid.hex()},
            {"kind": "result", "name": "pairwise", "election": pairwise.eid.hex()},
            turned_away("pairwise", "review", over),
        ))  # fmt: skip
        views["tallied-ranked"], views["tallied-pairwise"] = python_views(ranked), python_views(pairwise)

        store = node.driver.store
        page_voter = VoterKey.load(key_files[("ranked", "page")], PAGE_PASSWORD)
        assert node.failure is None
        return {
            "js": js,
            "views": views,
            "url": url,
            "ids": {label: world.eid.hex() for label, world in worlds.items()},
            "candidates": list(ranked.config.candidates),
            "results": {label: queries.get_result(world.state, world.eid) for label, world in worlds.items()},
            "opened": [item["opened"] for item in views["tallied-ranked"]["positions"]["items"][1:]],
            "voters": {
                **{(label, index): voter for label, world in worlds.items() for index, voter in enumerate(world.voters)},
                ("ranked", "page"): page_voter,
            },
            "page_public": entry.public.to_hex(),
            "found": {
                step["receipt"]["tx_id"]: store.find_tx(bytes.fromhex(step["receipt"]["tx_id"]))
                for name in ("vote-ranked", "vote-pairwise")
                for step in js[name]["steps"]
            },
            "key_file_texts": {name: path.read_text() for name, path in key_files.items()},
            "genesis_hash": chain.genesis.hash().hex(),
            "index_html": (WEB / "index.html").read_text(encoding="utf-8"),
        }
    finally:
        await cluster.stop_all()


@pytest.fixture(scope="module")
def seen(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(scenario(tmp_path_factory.mktemp("web-join")))


def steps_of(seen: dict[str, Any], job: str, kind: str) -> list[dict[str, Any]]:
    return [step for step in seen["js"][job]["steps"] if step["kind"] == kind]


def all_steps(seen: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [(job, step) for job, out in seen["js"].items() for step in out["steps"]]


# -- 3 and 4: the voters, and the count --------------------------------------------------------------------


def test_the_page_is_the_one_the_node_serves_with_its_policy(seen: dict[str, Any]) -> None:
    for out in seen["js"].values():
        served = out["served"]
        assert served["status"] == 200 and served["html"] == seen["index_html"]
        assert served["content_type"] == "text/html; charset=utf-8"
        assert served["csp"] == STATIC_CSP and served["nosniff"] == "nosniff" and served["cache"] == "no-store"


def test_every_voter_checked_the_chain_before_voting_and_found_the_ballot_on_it(seen: dict[str, Any]) -> None:
    votes = steps_of(seen, "vote-ranked", "vote") + steps_of(seen, "vote-pairwise", "vote")
    assert len(votes) == len(RANKED_VOTES) + len(PAIRWISE_VOTES)
    for step in votes:
        # Step 1: the fingerprint of the genesis file the voter compares, and the validators.
        assert seen["genesis_hash"] in step["chain"] and CHAIN_ID in step["chain"]
        # Step 2: the definition, the chain, the election key and the rings are verified, in words;
        # the one thing taken on the node's word is said to be.
        checks = step["election_checks"]
        assert len(checks) == 5, checks
        assert checks[0].startswith("Verified: the election definition (candidates, rule, trustees) is the one with this id")
        assert checks[1].startswith("Verified: the election belongs to the chain of the genesis file")
        assert checks[2].startswith("Verified: the election key (your ballot is sealed to it) is the one on the chain (proved under the state root of block ")
        assert "more than two thirds of the voting power signed (needs 1 of 1)" in checks[2]
        assert checks[3].startswith("Verified: all ") and "rings (the voters your ballot hides among) are the ones on the chain (proved under the state root of block " in checks[3]
        assert checks[4] == "Not verified: the status and the number of ballots (these are the node's own words)"
        # Step 5: what was reviewed is what was sent.
        receipt = step["receipt"]
        assert step["posted"]["tx_id"] == receipt["tx_id"] and receipt["tx_id"] in step["review"]
        assert receipt["key_image"] in step["review"] and "ballot_cast" in step["review"]
        assert step["cast_status"].startswith("Your ballot was sent and the node took it.")
        # Step 6: on the chain, with every check verified.
        height, index = seen["found"][receipt["tx_id"]]
        assert step["check_output"].startswith(f"Verified: your ballot is in block {height} ")
        assert len(step["check_list"]) == 5 and all(line.startswith("Verified: ") for line in step["check_list"]), step["check_list"]
        assert any("your key image is recorded in the election state" in line for line in step["check_list"])
        assert any(f"the transaction is in block {height}" in line and f"position {index} of" in line for line in step["check_list"])


def test_the_receipts_carry_the_key_images_of_the_voters_keys(seen: dict[str, Any]) -> None:
    for job, label, votes in (("vote-ranked", "ranked", RANKED_VOTES), ("vote-pairwise", "pairwise", PAIRWISE_VOTES)):
        eid = bytes.fromhex(seen["ids"][label])
        steps = steps_of(seen, job, "vote")
        assert [step["name"] for step in steps] == [f"{label}/{voter}" for voter in votes]
        for step, voter in zip(steps, votes):
            assert step["receipt"]["election_id"] == seen["ids"][label]
            assert step["receipt"]["key_image"] == seen["voters"][(label, voter)].key_image(eid).to_hex()
    # The key that was made in the page is the one the registrar put on the roll.
    assert seen["voters"][("ranked", "page")].public.to_hex() == seen["page_public"]
    assert seen["page_public"] in seen["js"]["setup"]["steps"][0]["key_output"]
    assert seen["page_public"] in seen["views"]["tallied-ranked"]["roll"]["keys"]


def test_the_ranked_result_holds_exactly_the_rankings_the_javascript_voters_cast(seen: dict[str, Any]) -> None:
    result = seen["results"]["ranked"]
    cast = [list(ranking) for ranking in RANKED_VOTES.values()]
    assert result["ballots"] == len(cast) and result["spoiled"] == 0 and result["counted"] == len(cast)
    # Every ballot opened to a ranking, and they are the ones cast (the chain orders them as they arrived).
    assert sorted(seen["opened"]) == sorted(cast)
    direct = tally("condorcet_irv", 4, rankings=[tuple(r) for r in seen["opened"]], tie_seed=bytes.fromhex(result["tie_seed"]))
    assert result["tally"] == direct.to_obj()
    assert result["pairwise"] == [list(row) for row in pairwise_matrix([tuple(r) for r in cast], 4)]
    assert result["winner"] == direct.winner == 2  # Candidate 2 beats every other head to head


def test_the_pairwise_result_holds_exactly_the_rankings_the_javascript_voters_cast(seen: dict[str, Any]) -> None:
    result = seen["results"]["pairwise"]
    cast = [tuple(ranking) for ranking in PAIRWISE_VOTES.values()]
    assert result["ballots"] == len(cast) and result["spoiled"] == 0
    assert result["pairwise"] == [list(row) for row in pairwise_matrix(cast, 4)]
    direct = tally("schulze", 4, pairwise=result["pairwise"], tie_seed=bytes.fromhex(result["tie_seed"]))
    assert result["tally"] == direct.to_obj() and result["winner"] == direct.winner == 1
    assert result["irv_winner"] is None  # no ranking is ever opened in this mode


def test_a_second_ballot_with_the_same_key_is_refused_by_the_node_and_the_page_says_so(seen: dict[str, Any]) -> None:
    (step,) = steps_of(seen, "lies", "vote_again")
    assert step["error"] and step["cast_status"] == ""
    assert len(step["posted"]) == 1  # the page cannot know; the node refused it
    assert step["posted"][0]["tx_id"] not in seen["found"]
    assert seen["results"]["ranked"]["ballots"] == len(RANKED_VOTES)  # and it was never counted


# -- 5: the refusals ---------------------------------------------------------------------------------------


def test_every_refusal_built_no_ballot_and_sent_nothing(seen: dict[str, Any]) -> None:
    refusals = [(job, step) for job, step in all_steps(seen) if step["kind"] == "refuse"]
    # setup 1, ready 2, altered answers and foreign genesis files 9, lying routes 2, closed 1, tallied 1
    assert len(refusals) == 16
    for job, step in refusals:
        assert step["posts"] == 0, (job, step["name"])
        assert all(request["method"] == "GET" for request in step["requests"]), (job, step["name"])
        assert step["forced"] == ["Tick the box above the button first.", "Review your ballot first."]


def test_the_refusals_happen_where_they_should_and_say_why(seen: dict[str, Any]) -> None:
    by_job = {job: [(step["refused_at"], dict(step["said"])[step["refused_at"]]) for step in steps_of(seen, job, "refuse")] for job in seen["js"]}
    assert [stage for stage, _ in by_job["setup"]] == ["review"]
    assert [stage for stage, _ in by_job["ready"]] == ["review", "review"]
    assert [stage for stage, _ in by_job["lies"]] == ["election", "election", "review", "review", "election", "connect", "connect", "election", "election"]
    assert [stage for stage, _ in by_job["lying-key"]] == ["election"] and [stage for stage, _ in by_job["lying-ring"]] == ["election"]
    assert [stage for stage, _ in by_job["closed"]] == ["review"] and [stage for stage, _ in by_job["tallied"]] == ["review"]
    # A node that lies about the key or a ring is named as the problem, with the check that failed.
    assert "FAILED" not in by_job["lying-key"][0][1] and "the proved state entry holds another key" in by_job["lying-key"][0][1]
    assert "the proved state entry holds other keys" in by_job["lying-ring"][0][1]
    # The lying routes really lied: with the lie on, the page was shown a key that is not the chain's.
    honest = seen["views"]["open-ranked"]["election"]["election_key"]
    assert honest != ATTACKER_KEY and seen["views"]["open-ranked"]["rings"][0]["members"][-1] != ATTACKER_KEY
    # A node that proves nothing: the election loads (everything "not verified"), and no ballot is built.
    for step in steps_of(seen, "lies", "refuse")[2:4]:
        assert sum(line.startswith("Not verified: ") for line in step["election_checks"]) >= 3, step["election_checks"]
        assert not any(line.startswith("Verified: the election key") for line in step["election_checks"])


# -- gap 2: every election route of the client against the real routes ----------------------------------------


def compare_routes(js: dict[str, Any], py: dict[str, Any], eid: str) -> None:
    assert js["elections"]["elections"] == py["elections"]
    assert js["raw_election"]["data"] == py["election"]
    summary = js["election"]
    assert summary["status"] == py["election"]["status"] and summary["config"] == py["election"]["config"]
    assert summary["ring_sizes"] == py["election"]["ring_sizes"] and summary["election_key"] == py["election"]["election_key"]
    assert summary["ballot_count"] == py["election"]["ballot_count"] and summary["roll_count"] == py["election"]["roll_count"]
    assert summary["roll_sealed"] == py["election"]["roll_sealed"]
    for name in ("ceremony", "roll", "ballots", "ballots_default", "ballots_page", "decryption", "decryption_default",
                 "decryption_page", "positions", "positions_default", "positions_page"):  # fmt: skip
        assert js[name]["data"] == py[name], name
        assert js[name]["data"]["election_id"] == eid
        assert [item["ok"] for item in js[name]["checks"]] == [None], name  # the node's word, never "verified"
    assert [ring["raw"]["data"] for ring in js["rings"]] == py["rings"]
    for ring, expected in zip(js["rings"], py["rings"]):
        assert ring["keys"] == expected["members"]
        assert [item["ok"] for item in ring["checks"]] == [True], ring["checks"]  # proved under a signed header
    assert js["result"]["result"] == py["result"]["result"] and js["result"]["status"] == py["result"]["status"]
    assert js["result"]["failure"] == py["result"]["failure"]
    if py["explanation"] is None:
        assert js["explanation"] == {"found": False}
    else:
        assert js["explanation"]["found"] and js["explanation"]["explanation"] == py["explanation"]
        assert [item["ok"] for item in js["explanation"]["checks"]] == [None]
    # An election the chain does not have is the node's 404 on every route, in the client's terms.
    for name, answer in js["unknown"].items():
        if name == "explanation":
            assert answer == {"ok": True, "value": {"found": False}}
        else:
            assert (answer["ok"], answer["error"], answer["status"], answer["code"]) == (False, "ApiError", 404, "not_found"), name
    assert (js["no_such_ring"]["ok"], js["no_such_ring"]["status"], js["no_such_ring"]["code"]) == (False, 404, "not_found")


def test_every_election_route_of_the_client_agrees_with_the_nodes_own_views(seen: dict[str, Any]) -> None:
    ranked, pairwise = seen["ids"]["ranked"], seen["ids"]["pairwise"]
    (early,) = steps_of(seen, "setup", "routes")
    compare_routes(early, seen["views"]["setup"], ranked)
    assert early["election"]["status"] == "setup" and early["rings"] == [] and early["result"]["result"] is None
    assert early["election"]["election_key"] is not None and early["roll"]["data"]["sealed"] is False
    (ready,) = steps_of(seen, "ready", "routes")
    compare_routes(ready, seen["views"]["ready"], pairwise)
    assert ready["election"]["status"] == "ready" and len(ready["rings"]) >= 1 and ready["roll"]["data"]["count"] == 5
    done_ranked, done_pairwise = steps_of(seen, "tallied", "routes")
    compare_routes(done_ranked, seen["views"]["tallied-ranked"], ranked)
    compare_routes(done_pairwise, seen["views"]["tallied-pairwise"], pairwise)
    for done, votes in ((done_ranked, RANKED_VOTES), (done_pairwise, PAIRWISE_VOTES)):
        assert done["election"]["status"] == "tallied" and done["election"]["has_result"]
        assert done["ballots"]["data"]["count"] == len(votes) == len(done["ballots"]["data"]["ballots"])
        assert len(done["ballots_page"]["data"]["ballots"]) == 2
        assert [item["ok"] for item in done["result"]["checks"]] == [True]  # the result is proved
        assert done["election"]["checks"][-1]["what"] == "the result is the one recorded on the chain"
        assert all(item["ok"] is True for item in done["election"]["checks"]), done["election"]["checks"]
        assert done["all_rings"]["ok"] and [item["ok"] for item in done["all_rings"]["value"]["checks"]] == [True]
    # Every ballot of the ranked election was opened, and the positions view says to what.
    assert [item["opened"] for item in done_ranked["positions"]["data"]["items"][1:]] == seen["opened"]
    # The key images of the receipts are recorded, with proof, at the ballot's index.
    recorded = done_ranked["key_images"]
    assert len(recorded) == len(RANKED_VOTES)
    assert sorted(item["ballotIndex"] for item in recorded) == list(range(len(RANKED_VOTES)))
    assert all(item["recorded"] is True and item["checks"][0]["ok"] is True for item in recorded)
    # Every path the client asked is one the node has a route for.
    asked = {path.split("?")[0].replace(ranked, "<id>").replace("cd" * 32, "<id>") for path in done_ranked["paths"]}
    for _, pattern in routes.ELECTION_ROUTES:
        assert any(path == "GET " + pattern or (pattern.endswith("<index>") and path.startswith("GET " + pattern[: -len("<index>")])) for path in asked), pattern


def test_step_seven_shows_the_proved_result_and_the_nodes_explanation(seen: dict[str, Any]) -> None:
    names = seen["candidates"]
    for label, step in zip(("ranked", "pairwise"), steps_of(seen, "tallied", "result")):
        result, explanation = seen["results"][label], seen["views"][f"tallied-{label}"]["explanation"]
        assert f"Winner: {names[result['winner']]}." in step["result_output"]
        assert "Verified: the result is the one recorded on the chain (proved under the state root of block " in step["result_output"]
        assert f"Ballots counted: {result['ballots']}." in step["result_output"]
        assert step["head"] == [["Candidate"] + [f"over {name}" for name in names]]
        for i, row in enumerate(step["body"]):
            assert row[0] == names[i]
            for j, cell in enumerate(row[1:]):
                assert cell == "not applicable" if i == j else cell.split(" ")[0] == str(result["pairwise"][i][j]), (i, j, cell)
        # The explanation is the node's, said to be, shown because its numbers are the proved result's.
        assert step["explanation_intro"].startswith("This explanation comes from the node. Its candidates and its numbers")
        assert step["explanation_headings"] == [section["heading"] for section in explanation["sections"]]
        for section in explanation["sections"]:
            for paragraph in section["paragraphs"]:
                assert paragraph in step["explanation_paragraphs"] or paragraph in step["agreement"], paragraph
        assert names[result["winner"]] in render_text(explanation)
        assert any(path.endswith("/explanation") for path in (request["path"] for request in step["requests"]))


# -- gap 6: the secret key ---------------------------------------------------------------------------------


def test_no_secret_is_in_any_request_or_anything_the_page_showed(seen: dict[str, Any]) -> None:
    """Every request of every run was recorded.  Neither a secret key, nor a password, nor a key file is in one."""
    haystacks = [json.dumps(seen["js"])]
    posted = 0
    for _, step in all_steps(seen):
        for request in step.get("requests", []):
            assert request["path"].startswith("/v1/") and request["credentials"] == "omit"
            if request["method"] == "POST":
                posted += 1
                raw = bytes.fromhex(json.loads(request["body"])["tx"])
                haystacks.append(raw.decode("utf-8"))  # the transaction itself, not only its hex
    assert posted == len(RANKED_VOTES) + len(PAIRWISE_VOTES) + 1  # the ballots, and the one the node refused
    needles: list[tuple[str, str]] = [("the page password", PAGE_PASSWORD)]
    for (label, voter), key_ in seen["voters"].items():
        secret = key_.secret
        needles.append((f"secret of {label}/{voter} (hex)", f"{secret:064x}"))
        needles.append((f"secret of {label}/{voter} (hex, no leading zeros)", f"{secret:x}"))
        needles.append((f"secret of {label}/{voter} (decimal)", str(secret)))
        for order in ("big", "little"):
            raw_secret = secret.to_bytes(32, order)
            needles.append((f"secret of {label}/{voter} ({order}-endian hex)", raw_secret.hex()))
            needles.append((f"secret of {label}/{voter} ({order}-endian base64)", base64.b64encode(raw_secret).decode("ascii")))
            needles.append((f"secret of {label}/{voter} ({order}-endian base64url)", base64.urlsafe_b64encode(raw_secret).decode("ascii").rstrip("=")))
        if voter != "page":
            needles.append((f"password of {label}/{voter}", password_of(label, voter)))
    for name, text in seen["key_file_texts"].items():
        obj = json.loads(text)
        needles.append((f"ciphertext of the key file of {name}", obj["ct"]))
        needles.append((f"salt of the key file of {name}", obj["salt"]))
    assert len(needles) > 40
    for what, needle in needles:
        for text in haystacks:
            assert needle not in text and needle.upper() not in text, what
    # The check can find something: a public key of a voter IS in what was recorded.
    assert seen["page_public"] in haystacks[0]
