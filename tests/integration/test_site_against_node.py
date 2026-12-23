"""The website against a real node: one whole election, run from its screens.

There is no browser here.  One validator is started in this process on
127.0.0.1, port 0, with a copy of the repository's ``web/`` as its static
directory, set up as an operator would set it up: ``site.json`` names the
network and ``genesis.json`` lies next to it.  ``web/tests/live_site.mjs``
runs the site's own entry point under Node.js on a small stand-in document
made from the ``index.html`` the node serves, and presses its buttons.
Everything it asks goes over real HTTP to the real routes.

The story (one scenario, run once per module):

1. Site: a visitor looks around; the site has connected by itself.
2. Site: an organizer writes the election and signs it with the
   administrator's key file (Python wrote that file).
3. Site: four voters make their keys; the registrar opens a key file, adds
   the four and closes the list.
4. Python: the trustees, whose part the site does not have.
5. Site: the voters vote, find their ballots and save their receipts.  One
   tries to vote twice.
6. Python: the trustees open the ballots.  Site: the result, counted again
   on the reader's side, and a receipt that leads to its ranking.

The result on the chain must hold exactly the rankings pressed on the site.

Skipped when ``node`` is not on the PATH.  The only process started is
``node`` with a fixed argument list and no shell; nothing leaves 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from medivote import election
from medivote.chain.tx import Tx
from medivote.codec import canonical_bytes
from medivote.crypto.group import base_mul
from medivote.crypto.keystore import MIN_SCRYPT_N, encrypt_key
from medivote.crypto.sigs import SigningKey
from medivote.election import queries
from medivote.node.routes import install_routes
from medivote.node.service import Node
from medivote.protocol.roll import RollEntry, verify_possession

from ..unit.test_election_support import key
from ..unit.test_node_routes import committed, post_tx
from ..unit.test_node_support import PASSWORD, Cluster, wait_for
from .test_web_against_node import CHAIN_ID, NODE, ROOT, WEB, Clock, LiveWorld, WebChain

pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

ZONE = "America/New_York"  # the organizer's: the site turns local times into the chain's
CHOICES = ["Community garden", "Playground", "Skate park", "Dog run"]
TITLE = "What should go on the empty lot?"
RANKINGS = [[1, 0, 3, 2], [1, 2], [], [2, 1, 0, 3]]
KEY_PASSWORD = "an organizer's password"


def key_file(kind: str, signing: SigningKey) -> dict[str, str]:
    obj = encrypt_key(signing.seed, KEY_PASSWORD, kind=kind, public=signing.public_key.hex(), scrypt_n=MIN_SCRYPT_N)
    return {"file": canonical_bytes(obj).decode(), "password": KEY_PASSWORD}


async def run_site(tmp: Path, name: str, url: str, *steps: dict[str, Any]) -> list[dict[str, Any]]:
    assert NODE is not None
    job_path, out_path = tmp / f"{name}.job.json", tmp / f"{name}.out.json"
    job_path.write_text(json.dumps({"url": url, "steps": list(steps)}))
    process = await asyncio.create_subprocess_exec(
        NODE, "web/tests/live_site.mjs", str(job_path), str(out_path),
        cwd=str(ROOT), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        env={"PATH": os.environ.get("PATH", ""), "TZ": ZONE, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
    )  # fmt: skip
    try:
        output, _ = await asyncio.wait_for(process.communicate(), 120)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise
    seen: dict[str, Any] = json.loads(out_path.read_text()) if out_path.exists() else {}
    assert process.returncode == 0 and seen.get("failure") is None, f"{name}: {output.decode('utf-8', 'replace')}\n{seen.get('failure')}"
    # Nothing is asked of any other address.
    assert all(line.split(" ", 1)[1].startswith("/") for line in seen["asked"]), seen["asked"]
    return list(seen["steps"])


def deployed(tmp: Path, genesis: bytes, fingerprint: str) -> Path:
    """``web/`` as an operator sets it up for one network."""
    site = tmp / "site"
    shutil.copytree(WEB, site, ignore=shutil.ignore_patterns("tests"))
    config = json.loads((site / "site.json").read_text())
    config["network"] = {"name": "Mill Street", "genesis": "genesis.json", "genesis_hash": fingerprint, "node": ""}
    (site / "site.json").write_text(json.dumps(config))
    (site / "genesis.json").write_bytes(genesis)
    return site


async def scenario(tmp: Path) -> dict[str, Any]:
    clock, chain = Clock(), WebChain()
    cluster = Cluster(tmp / "data", chain=chain)
    cluster.create(0, chain.keys[0])
    site = deployed(tmp, chain.genesis.encode(), chain.genesis.hash().hex())
    node = Node(cluster.directory(0), password=PASSWORD, install_handlers=election.install, clock_ms=clock, static_dir=site)
    install_routes(node)
    await node.start()
    cluster.nodes[0] = node
    try:
        port = node.rpc_port
        url = f"http://127.0.0.1:{port}"
        # The keys of the registrar and the trustees; the definition comes from the site.
        world = LiveWorld(label="site", chain=CHAIN_ID)
        world.node = node
        registrar, admin = key_file("registrar", world.registrar), key_file("admin", world.admin)

        async def submit(*transactions: Tx) -> None:
            for tx_id in [await post_tx(port, tx) for tx in transactions]:
                await committed(port, tx_id)

        seen: dict[str, Any] = {}
        (seen["empty"],) = await run_site(tmp, "empty", url, {"kind": "look", "screens": [["home"], ["elections"], ["network"], ["about"]]})

        # 2. The organizer.
        opens = (datetime.now(ZoneInfo(ZONE)) + timedelta(days=2)).replace(second=0, microsecond=0)
        closes = opens + timedelta(hours=1)
        form = {
            "title": TITLE, "choices": CHOICES, "rule": "condorcet_irv", "threshold": 2, "group": 4,
            "opens": opens.strftime("%Y-%m-%dT%H:%M"), "closes": closes.strftime("%Y-%m-%dT%H:%M"),
            "registrar": world.registrar.public_key.hex(),
            "trustees": [
                {"name": f"Trustee {i}", "sign_key": sign.public_key.hex(), "transport_key": base_mul(secret).to_hex()}
                for i, (sign, secret) in enumerate(zip(world.trustee_keys, world.transport_secrets), start=1)
            ],
        }  # fmt: skip
        (seen["create"],) = await run_site(tmp, "create", url, {"kind": "create", "form": form, "admin_key": {**admin, "wrong": registrar["file"]}})
        eid = seen["create"]["election"]
        config = queries.get_config(world.state, bytes.fromhex(eid))
        assert config is not None
        world.config, world.eid = config, bytes.fromhex(eid)
        seen["config"], seen["times"] = config, (int(opens.timestamp()) * 1000, int(closes.timestamp()) * 1000)

        # 3. The voters and the registrar.
        voters = await asyncio.gather(*[run_site(tmp, f"register-{i}", url, {"kind": "register", "election": eid}) for i in range(len(RANKINGS))])
        seen["voters"] = [step for (step,) in voters]
        lines = [voter["line"] for voter in seen["voters"]]
        stranger = key_file("registrar", key("site-other-registrar"))
        (seen["roll"],) = await run_site(tmp, "roll", url, {"kind": "roll", "election": eid, "registrar_key": registrar, "stranger_key": stranger, "lines": lines})

        # 4. The trustees.
        world.make_sessions()
        for step in (world.tx_precommit, world.tx_commit, world.tx_shares):
            await submit(*[step(i) for i in (1, 2, 3)])
        assert world.receive_all() == [[], [], []]
        await submit(*[world.tx_ready(i) for i in (1, 2, 3)])
        await submit(*[world.tx_seed_share(i) for i in (1, 2)])
        assert world.status() == "ready"
        early = {"kind": "vote", "election": eid, "key_file": seen["voters"][0]["key_file"], "ranking": [0], "choices": CHOICES}
        (seen["early"], seen["ready"]) = await run_site(tmp, "early", url, early, {"kind": "look", "screens": [["election", eid], ["manage", eid], ["result", eid], ["register", eid]]})

        # 5. The voters.
        clock.jump_to(config.opens_at_ms)
        await wait_for(lambda: world.status() == "open", timeout=20.0, what="the election to open")
        votes = await asyncio.gather(*[
            run_site(tmp, f"vote-{i}", url, {**early, "key_file": seen["voters"][i]["key_file"], "ranking": ranking}) for i, ranking in enumerate(RANKINGS)
        ])  # fmt: skip
        seen["votes"] = [step for (step,) in votes]
        (seen["twice"], seen["open"]) = await run_site(tmp, "twice", url, {**early, "ranking": [3]}, {"kind": "look", "screens": [["elections"], ["election", eid], ["record", eid]]})

        # 6. The count.
        clock.jump_to(config.closes_at_ms)
        await wait_for(lambda: world.status() == "closed", timeout=20.0, what="the election to close")
        await submit(world.tx_decrypt(1))
        (seen["closed"],) = await run_site(tmp, "closed", url, {"kind": "look", "screens": [["election", eid], ["vote", eid], ["manage", eid]]})
        await submit(world.tx_decrypt(2))
        await wait_for(lambda: world.status() == "tallied", what="the tally")
        receipt = seen["votes"][0]["receipt_file"]
        (seen["result"], seen["check"], seen["tallied"]) = await run_site(
            tmp, "result", url,
            {"kind": "result", "election": eid},
            {"kind": "check", "receipt_file": receipt, "opened": True},
            {"kind": "look", "screens": [["election", eid], ["record", eid]]},
        )  # fmt: skip
        seen["chain_result"] = queries.get_result(world.state, world.eid)
        seen["opened"] = [item["opened"] for item in election.decryption_positions_json(world.state, world.eid, 0, 100)["items"][1:]]
        seen["roll_keys"] = election.roll_json(world.state, world.eid)["keys"]
        assert node.failure is None
        return seen
    finally:
        await cluster.stop_all()


@pytest.fixture(scope="module")
def seen(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(scenario(tmp_path_factory.mktemp("site")))


def test_the_site_connects_to_its_network_by_itself(seen: dict[str, Any]) -> None:
    look = seen["empty"]
    assert look["network"] == "Mill Street" and "Connected to Mill Street." in look["foot"]
    assert "Not for real elections yet" in look["strip"]
    assert "There are no elections on this chain yet" in look["seen"]["elections"]
    assert "Signed by the validators." in look["seen"]["network"]
    assert "The Median runs this site." in look["seen"]["about"]


def test_the_election_on_the_chain_is_the_one_on_the_form(seen: dict[str, Any]) -> None:
    config = seen["config"]
    assert (config.title, list(config.candidates), config.tally_rule) == (TITLE, CHOICES, "condorcet_irv")
    assert (config.opens_at_ms, config.closes_at_ms) == seen["times"]  # typed in New York time
    assert (config.threshold, config.ring_size, config.allow_truncation, config.ballot_mode) == (2, 4, True, "encrypted_ranking")
    assert [trustee.name for trustee in config.trustees] == ["Trustee 1", "Trustee 2", "Trustee 3"]
    assert "nothing in it can be changed" in seen["create"]["review"] and seen["create"]["election"] in seen["create"]["review"]
    assert "0 of 3 trustees have finished" in seen["create"]["manage"]
    assert seen["create"]["password_left"] == ""


def test_the_voter_list_holds_the_keys_made_on_the_site(seen: dict[str, Any]) -> None:
    entries = [RollEntry.from_obj(json.loads(voter["line"])) for voter in seen["voters"]]
    assert all(verify_possession(entry.public, entry.proof, seen["config"].election_id) for entry in entries)
    assert sorted(seen["roll_keys"]) == sorted(entry.public.to_hex() for entry in entries)
    assert "Line 1 is not a registration line." in seen["roll"]["checked"]
    assert "4 new voters ready to add." in seen["roll"]["checked"]
    assert "The list had 0 and now has 4." in seen["roll"]["added"]
    assert "Closed, with 4 voters." in seen["roll"]["closed"]
    for voter in seen["voters"]:
        assert json.loads(voter["key_file"])["kind"] == "voter"


def test_every_ballot_was_found_on_the_chain_with_its_proofs(seen: dict[str, Any]) -> None:
    for vote, ranking in zip(seen["votes"], RANKINGS):
        assert "Your ballot is on the chain" in vote["after"] and "5 things verified" in vote["after"]
        for choice, name in enumerate(CHOICES):
            assert (name in vote["review"].split("Not ranked:")[0]) == (choice in ranking), (name, vote["review"])
        assert ("Your ballot is blank." in vote["review"]) == (ranking == [])


def test_the_doors_that_are_closed_say_why(seen: dict[str, Any]) -> None:
    assert "Voting opens" in seen["early"]["turned_away"]
    assert "There is no result yet" in seen["ready"]["seen"]["result"]
    assert "The voter list of this election is closed." in seen["ready"]["seen"]["register"]
    assert "The node did not take your ballot" in seen["twice"]["refused"]
    assert "A key can vote once." in seen["twice"]["refused"]
    assert "Voting is over." in seen["closed"]["seen"]["vote"]
    assert "1 of the 2 trustees needed has done their part." in seen["closed"]["seen"]["election"]


def test_the_result_is_what_was_pressed_and_the_site_counts_the_same(seen: dict[str, Any]) -> None:
    result = seen["chain_result"]
    assert sorted(seen["opened"]) == sorted(RANKINGS) and result["counted"] == 4 and result["spoiled"] == 0
    assert seen["result"]["winner"] == CHOICES[result["winner"]] == "Playground"
    assert "Same result" in seen["result"]["counted"] and "could not be verified" not in seen["result"]["before"]
    assert "4 ballots counted" in seen["result"]["before"]
    assert "Ballots 1 to 4 of 4" in seen["tallied"]["seen"]["record"]
    # The receipt leads its holder to the ranking, as the site warns.
    assert seen["check"]["opened"] == [CHOICES[choice] for choice in RANKINGS[0]]
    assert "Keep the receipt to yourself" in seen["votes"][0]["after"]
