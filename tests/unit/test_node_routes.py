"""The election routes: every answer, every refused parameter, and four validators that agree.

The helpers at the top (``ElectionChain``, ``start_election_node``) are shared with ``test_cli_node``.
"""
import asyncio
import hashlib
import json

import pytest

from medivote import election
from medivote.chain.block import Block
from medivote.chain.genesis import ChainParams, Genesis
from medivote.codec import canonical_bytes
from medivote.crypto.group import base_mul
from medivote.election import txs
from medivote.node import routes
from medivote.node.routes import ELECTION_ROUTES, MAX_INDEX, MAX_LIMIT, install_routes
from medivote.node.service import Node
from medivote.protocol.election import ElectionConfig, TrusteeInfo

from .test_chain_app import toy_key
from .test_node_support import PASSWORD, Chain, Cluster, get_json, http, now_ms, wait_for

PARAMS = ChainParams(block_interval_ms=50)  # the default sizes: an election definition is over a kilobyte
HOUR_MS = 3_600_000
UNKNOWN = "ab" * 32


def run(coro):
    return asyncio.run(coro)


class ElectionChain(Chain):
    """A chain whose blocks have room for election transactions, and the keys of one election's officers."""

    def __init__(self, n=1, chain_id="route-test"):
        super().__init__(n=n, chain_id=chain_id, label=chain_id)
        self.genesis = Genesis(chain_id, now_ms() - 1000, self.validators, (self.admin.public_key,), PARAMS)
        self.registrar = toy_key("route-registrar")
        self.trustees = [toy_key(f"route-trustee-{i}") for i in (1, 2, 3)]

    def election(self, label="first"):
        """A definition that opens in an hour (nothing here runs the ceremony)."""
        start = self.genesis.genesis_time_ms
        return ElectionConfig(
            chain_id=self.chain_id,
            title="Route test " + label,
            candidates=("Ada", "Grace", "Edsger"),
            ballot_mode="encrypted_ranking",
            tally_rule="condorcet_irv",
            allow_truncation=True,
            opens_at_ms=start + HOUR_MS,
            closes_at_ms=start + 2 * HOUR_MS,
            registrar=self.registrar.public_key,
            trustees=tuple(
                TrusteeInfo(f"Trustee {i}", key.public_key, base_mul(1000 + i))
                for i, key in enumerate(self.trustees, start=1)
            ),
            threshold=2,
            ring_size=4,
            nonce=hashlib.sha256(label.encode()).digest()[:16],
        )

    def create_tx(self, label="first"):
        config = self.election(label)
        return config, txs.election_create(config, self.admin)


async def start_election_node(cluster, name, **config):
    """Like ``Cluster.start``, with the election handlers and the election routes."""
    if not cluster.directory(name).exists():
        cluster.create(name, cluster.chain.keys[name], **config)
    node = Node(cluster.directory(name), password=PASSWORD, install_handlers=election.install)
    install_routes(node)
    await node.start()
    cluster.nodes[name] = node
    return node


async def post_tx(port, tx):
    status, _, body = await http(port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
    assert status == 200, body
    return json.loads(body)["tx_id"]


async def committed(port, tx_id, timeout=10.0):
    """Wait until the transaction is in a block; returns the block's height."""
    found = {}

    async def look():
        status, got = await get_json(port, f"/v1/txs/{tx_id}")
        if status == 200:
            found.update(got)
        return status == 200

    deadline = asyncio.get_running_loop().time() + timeout
    while not await look():
        assert asyncio.get_running_loop().time() < deadline, "the transaction was not committed in time"
        await asyncio.sleep(0.02)
    return found["height"]


class Serving:
    """One validator with the election routes and one election on the chain."""

    def __init__(self, tmp_path):
        self.chain = ElectionChain()
        self.cluster = Cluster(tmp_path / "data", chain=self.chain)

    async def __aenter__(self):
        self.node = await start_election_node(self.cluster, 0)
        self.port = self.node.rpc_port
        self.config, tx = self.chain.create_tx()
        self.eid = self.config.election_id.hex()
        self.created = await committed(self.port, await post_tx(self.port, tx))
        return self

    async def __aexit__(self, *exc):
        await self.cluster.stop_all()

    @property
    def state(self):
        return self.node.driver.app.state

    @property
    def time_ms(self):
        return self.node.driver.app.last_time_ms


def error_code(body):
    obj = json.loads(body)
    assert set(obj) == {"error"} and set(obj["error"]) == {"code", "message"}
    return obj["error"]["code"]


# -- the answers ---------------------------------------------------------------------------------------


def test_every_route_answers_with_the_committed_height_and_exactly_the_views_value(tmp_path):
    async def scenario():
        async with Serving(tmp_path) as s:
            eid, raw = s.eid, s.config.election_id
            expected = {
                "/v1/elections": lambda: election.elections_json(s.state, s.time_ms),
                f"/v1/elections/{eid}": lambda: election.election_json(s.state, raw, s.time_ms),
                f"/v1/elections/{eid}/ceremony": lambda: election.ceremony_json(s.state, raw),
                f"/v1/elections/{eid}/roll": lambda: election.roll_json(s.state, raw),
                f"/v1/elections/{eid}/roll?keys=1": lambda: election.roll_json(s.state, raw),
                f"/v1/elections/{eid}/roll?keys=0": lambda: election.roll_json(s.state, raw, include_keys=False),
                f"/v1/elections/{eid}/ballots": lambda: election.ballots_json(s.state, raw),
                f"/v1/elections/{eid}/ballots?start=0&limit=1": lambda: election.ballots_json(s.state, raw, 0, 1),
                f"/v1/elections/{eid}/decryption": lambda: election.decryption_json(s.state, raw),
                f"/v1/elections/{eid}/decryption?limit=512": lambda: election.decryption_json(s.state, raw, 0, 512),
                f"/v1/elections/{eid}/positions": lambda: election.decryption_positions_json(s.state, raw),
                f"/v1/elections/{eid}/positions?first=3": lambda: election.decryption_positions_json(s.state, raw, 3),
                f"/v1/elections/{eid}/result": lambda: election.result_json(s.state, raw),
            }
            for target, view in expected.items():
                status, headers, body = await http(s.port, "GET", target)
                assert status == 200 and headers["content-type"] == "application/json", target
                got = json.loads(body)
                assert body == canonical_bytes(got)  # one stable form, no floats
                assert set(got) == {"data", "height"} and got["data"] is not None, target
                assert got["data"] == view(), target  # nothing added, renamed or left out
                assert isinstance(got["height"], int) and s.created <= got["height"] <= s.node.height, target
            status, got = await get_json(s.port, "/v1/elections")
            assert [row["election_id"] for row in got["data"]] == [eid]
            assert got["data"][0]["created_height"] == s.created and got["data"][0]["title"] == s.config.title
            status, got = await get_json(s.port, f"/v1/elections/{eid}/ceremony")
            assert got["data"]["threshold"] == 2 and len(got["data"]["trustees"]) == 3
            status, got = await get_json(s.port, f"/v1/elections/{eid}/ballots")
            assert got["data"]["ballots"] == [] and got["data"]["count"] == 0

    run(scenario())


def test_the_height_in_an_answer_is_the_height_the_data_was_read_at(tmp_path):
    async def scenario():
        async with Serving(tmp_path) as s:
            status, got = await get_json(s.port, "/v1/elections")
            height = got["height"]
            block = s.node.driver.store.get_block(height)
            assert block.header.time_ms <= s.time_ms
            await wait_for(lambda: s.node.height >= height + 2, what="two more blocks")
            status, later = await get_json(s.port, "/v1/elections")
            assert later["height"] >= height + 2 and later["data"] == got["data"]

    run(scenario())


def test_an_election_or_ring_the_chain_does_not_have_is_a_404(tmp_path):
    async def scenario():
        async with Serving(tmp_path) as s:
            for tail in ("", "/ceremony", "/roll", "/rings/0", "/ballots", "/decryption", "/positions", "/result"):
                status, _, body = await http(s.port, "GET", f"/v1/elections/{UNKNOWN}{tail}")
                assert status == 404 and error_code(body) == "not_found", tail
            # The election exists, its roll is not sealed: there is no ring yet.
            for index in ("0", "1", str(MAX_INDEX)):
                status, _, body = await http(s.port, "GET", f"/v1/elections/{s.eid}/rings/{index}")
                assert status == 404 and error_code(body) == "not_found", index
            status, got = await get_json(s.port, "/v1/elections")  # the list is never a 404
            assert status == 200 and len(got["data"]) == 1
            for target in (f"/v1/elections/{s.eid}/", f"/v1/elections/{s.eid}/nothing", "/v1/elections/", f"/v1/elections/{s.eid}/rings"):
                status, _, body = await http(s.port, "GET", target)
                assert status == 404 and error_code(body) == "not_found", target

    run(scenario())


# -- the parameters ------------------------------------------------------------------------------------


def test_parameters_are_strict_and_a_bad_one_is_a_400_whether_or_not_the_election_exists(tmp_path):
    async def scenario():
        async with Serving(tmp_path) as s:
            eid = s.eid
            for bad_id in (eid.upper(), eid[:-1], eid + "0", "g" * 64, "0x" + eid[2:], eid[:-2] + "~~", "1"):
                for tail in ("", "/ceremony", "/roll", "/rings/0", "/ballots", "/decryption", "/positions", "/result"):
                    status, _, body = await http(s.port, "GET", f"/v1/elections/{bad_id}{tail}")
                    assert status == 400 and error_code(body) == "bad_election_id", (bad_id, tail)
            for known in (eid, UNKNOWN):
                bad = [
                    "/ballots?start=-1", "/ballots?start=01", "/ballots?start=1.0", "/ballots?start=+1", "/ballots?start=1e2",
                    "/ballots?start=", "/ballots?start=%20" + "1", "/ballots?start=0x10", "/ballots?start=١",
                    f"/ballots?start={MAX_INDEX + 1}", "/ballots?start=999999999999999999999",
                    "/ballots?limit=0", f"/ballots?limit={MAX_LIMIT + 1}", "/ballots?limit=-5", "/ballots?limit=",
                    "/ballots?limit=100000000000000000000", "/ballots?limit=1&start=x",
                    "/ballots?limt=5", "/ballots?first=0", "/ballots?start=0&limit=1&extra=1", "/ballots?keys=0",
                    "/decryption?start=-1", "/decryption?limit=0", f"/decryption?limit={MAX_LIMIT + 1}", "/decryption?first=0",
                    "/positions?first=-1", "/positions?start=0", "/positions?limit=0", f"/positions?limit={MAX_LIMIT + 1}",
                    f"/positions?first={MAX_INDEX + 1}",
                    "/rings/-1", "/rings/01", "/rings/1e3", "/rings/abc", "/rings/1.5", f"/rings/{MAX_INDEX + 1}", "/rings/0?x=1",
                    "/roll?keys=2", "/roll?keys=true", "/roll?keys=", "/roll?key=0", "/roll?start=0",
                    "?x=1", "/ceremony?x=1", "/result?verbose=1",
                ]  # fmt: skip
                for tail in bad:
                    status, _, body = await http(s.port, "GET", f"/v1/elections/{known}{tail}".replace("١", "%D9%A1"))
                    assert status == 400 and error_code(body) == "bad_parameter", (known, tail)
            status, _, body = await http(s.port, "GET", "/v1/elections?x=1")
            assert status == 400 and error_code(body) == "bad_parameter"
            # Given twice: refused by the server before any route sees it.
            status, _, body = await http(s.port, "GET", f"/v1/elections/{eid}/ballots?start=0&start=1")
            assert status == 400 and error_code(body) == "bad_request"
            # The largest values that are allowed are allowed.
            for tail in (f"/ballots?start={MAX_INDEX}&limit={MAX_LIMIT}", f"/positions?first={MAX_INDEX}&limit={MAX_LIMIT}", "/ballots?start=%31"):
                status, _, body = await http(s.port, "GET", f"/v1/elections/{eid}{tail}")
                assert status == 200, tail

    run(scenario())


def test_page_parameters_reach_the_views_as_numbers_with_the_documented_defaults(tmp_path, monkeypatch):
    seen = []

    def spy(name):
        def view(state, election_id, *args, **kwargs):
            seen.append((name, election_id, args, kwargs))
            return {"view": name}

        return view

    for name in ("ballots_json", "decryption_json", "decryption_positions_json", "ring_json", "roll_json"):
        monkeypatch.setattr(routes, name, spy(name))

    async def scenario():
        async with Serving(tmp_path) as s:
            raw = s.config.election_id
            for target, expected in (
                ("/ballots", ("ballots_json", raw, (0, 100), {})),
                ("/ballots?start=7", ("ballots_json", raw, (7, 100), {})),
                ("/ballots?limit=512&start=99999999", ("ballots_json", raw, (99999999, 512), {})),
                ("/decryption", ("decryption_json", raw, (0, 100), {})),
                ("/decryption?start=3&limit=2", ("decryption_json", raw, (3, 2), {})),
                ("/positions", ("decryption_positions_json", raw, (0, 512), {})),
                ("/positions?first=1024&limit=1", ("decryption_positions_json", raw, (1024, 1), {})),
                ("/rings/17", ("ring_json", raw, (17,), {})),
                ("/roll", ("roll_json", raw, (), {"include_keys": True})),
                ("/roll?keys=0", ("roll_json", raw, (), {"include_keys": False})),
            ):
                seen.clear()
                status, got = await get_json(s.port, f"/v1/elections/{s.eid}{target}")
                assert status == 200 and got["data"] == {"view": expected[0]}, target
                assert seen == [expected], target
                assert all(type(arg) is int for arg in seen[0][2])

    run(scenario())


def test_a_view_that_fails_tells_the_client_nothing(tmp_path, monkeypatch):
    def broken(state, election_id):
        raise RuntimeError("secret internal detail /home/somebody/medivote")

    monkeypatch.setattr(routes, "result_json", broken)

    async def scenario():
        async with Serving(tmp_path) as s:
            status, _, body = await http(s.port, "GET", f"/v1/elections/{s.eid}/result")
            assert status == 500 and json.loads(body) == {"error": {"code": "internal", "message": "internal error"}}
            status, got = await get_json(s.port, f"/v1/elections/{s.eid}")  # and the node goes on
            assert status == 200

    run(scenario())


# -- read only -----------------------------------------------------------------------------------------


def test_the_routes_are_all_get_and_install_routes_adds_exactly_the_documented_ones():
    added = []

    class Recorder:
        def add_route(self, method, pattern, handler):
            assert callable(handler)
            added.append((method, pattern))

    install_routes(Recorder())
    assert tuple(added) == ELECTION_ROUTES and len(set(added)) == 9
    assert {method for method, _ in added} == {"GET"}
    assert [pattern for _, pattern in added] == [
        "/v1/elections",
        "/v1/elections/<id>",
        "/v1/elections/<id>/ceremony",
        "/v1/elections/<id>/roll",
        "/v1/elections/<id>/rings/<index>",
        "/v1/elections/<id>/ballots",
        "/v1/elections/<id>/decryption",
        "/v1/elections/<id>/positions",
        "/v1/elections/<id>/result",
    ]
    for pattern in (p for _, p in ELECTION_ROUTES):  # the module's table lists every one
        assert f"``{pattern}``" in routes.__doc__, pattern


def test_no_election_route_takes_a_post_and_asking_changes_nothing(tmp_path):
    async def scenario():
        async with Serving(tmp_path) as s:
            targets = [
                "/v1/elections", f"/v1/elections/{s.eid}", f"/v1/elections/{s.eid}/ceremony", f"/v1/elections/{s.eid}/roll",
                f"/v1/elections/{s.eid}/rings/0", f"/v1/elections/{s.eid}/ballots", f"/v1/elections/{s.eid}/decryption",
                f"/v1/elections/{s.eid}/positions", f"/v1/elections/{s.eid}/result",
            ]  # fmt: skip
            for target in targets:
                status, headers, body = await http(s.port, "POST", target, {"anything": 1})
                assert status == 405 and headers["allow"] == "GET" and error_code(body) == "method_not_allowed", target
                for method in ("PUT", "DELETE", "PATCH", "HEAD"):
                    status, _, _ = await http(s.port, method, target)
                    assert status == 405, (method, target)
            # Reading does not touch the state: the same root before and after, at the same height.
            mempool = len(s.node.driver.mempool)
            snapshot = {}
            for _ in range(500):
                height, root = s.node.height, s.state.root()
                for target in targets:
                    await http(s.port, "GET", target)
                if s.node.height == height:  # no block was committed in between
                    snapshot = {"root": s.state.root(), "before": root}
                    break
            assert snapshot and snapshot["root"] == snapshot["before"] and len(s.node.driver.mempool) == mempool

    run(scenario())


# -- four validators ---------------------------------------------------------------------------------


def test_an_election_posted_to_one_of_four_validators_shows_up_on_all_with_the_same_state_root(tmp_path):
    async def scenario():
        chain = ElectionChain(n=4, chain_id="route-four")
        cluster = Cluster(tmp_path, chain=chain)
        try:
            for i in range(4):
                await start_election_node(cluster, i)
            nodes = list(cluster.nodes.values())
            await wait_for(lambda: all(len(n.p2p.peers) == 3 for n in nodes), what="a full mesh")
            for node in nodes:
                status, got = await get_json(node.rpc_port, "/v1/elections")
                assert status == 200 and got["data"] == []
            config, tx = chain.create_tx("four")
            eid = config.election_id.hex()
            tx_id = await post_tx(nodes[2].rpc_port, tx)  # to one node only
            created = await committed(nodes[2].rpc_port, tx_id)
            await wait_for(lambda: all(n.height >= created + 1 for n in nodes), what="every node past the block")

            lists, summaries, blocks = [], [], []
            for node in nodes:
                status, got = await get_json(node.rpc_port, "/v1/elections")
                assert status == 200 and got["height"] >= created
                lists.append(got["data"])
                status, got = await get_json(node.rpc_port, f"/v1/elections/{eid}")
                assert status == 200
                summaries.append(got["data"])
                status, got = await get_json(node.rpc_port, f"/v1/txs/{tx_id}")
                assert status == 200 and got["height"] == created
                pair = []
                for height in (created, created + 1):
                    status, got = await get_json(node.rpc_port, f"/v1/blocks/{height}")
                    assert status == 200
                    pair.append(got["block"])
                blocks.append(pair)
            assert [row["election_id"] for row in lists[0]] == [eid] and lists[0][0]["created_height"] == created
            assert all(item == lists[0] for item in lists) and all(item == summaries[0] for item in summaries)
            assert summaries[0]["config"] == config.to_obj()
            # The same blocks, so the same state roots: the header of the block that carried the
            # transaction commits to the state with the election in it.
            assert all(pair == blocks[0] for pair in blocks)
            limit = chain.genesis.params.max_block_bytes
            roots = {Block.decode(bytes.fromhex(pair[0]), limit).header.state_root for pair in blocks}
            assert len(roots) == 1
            before = nodes[0].driver.store.get_block(created - 1).header.state_root if created > 1 else None
            assert roots != {before}  # and it is another state than the one before
            # What each node says its state root is, at whatever height it has reached by now,
            # is the root in that height's block header (read from another node's store).
            for node in nodes:
                status, got = await get_json(node.rpc_port, "/v1/state?key=meta/blocks")
                assert status == 200 and got["height"] >= created
                await wait_for(lambda: nodes[0].height >= got["height"], what="node 0 at that height")
                header = nodes[0].driver.store.get_block(got["height"]).header
                assert got["state_root"] == header.state_root.hex()
        finally:
            await cluster.stop_all()

    run(scenario())
