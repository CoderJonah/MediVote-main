"""Nodes on loopback: consensus over real sockets, catch-up, restart, the API end to end."""
import asyncio
import dataclasses
import json
import os

import pytest

from medivote.chain.block import Block, commit_finalises
from medivote.chain.commit import Commit
from medivote.chain.consensus import Proposal, SignGuard, Vote, sign_vote
from medivote.chain.consensus.messages import STEPS
from medivote.chain.state import StateProof
from medivote.chain.store import BlockStore
from medivote.codec import canonical_loads
from medivote.crypto.merkle import verify_merkle_proof
from medivote.errors import ChainError, CryptoError, StorageError, ValidationError
from medivote.node import p2p as p2p_module
from medivote.node.channel import ChannelError, open_channel
from medivote.node.config import Limits
from medivote.node.p2p import decode_message, encode_block_response, encode_consensus, encode_status
from medivote.node.rpc import RpcError
from medivote.node.service import Node, run_node

from .test_node_support import CLIENTS, FAST, PARAMS, PASSWORD, Chain, Cluster, get_json, http, install, wait_for


def run(coro):
    return asyncio.run(coro)


def hashes(node, upto):
    return [node.driver.store.get_block(h).hash() for h in range(1, upto + 1)]


def test_four_validators_commit_blocks_and_agree_on_every_hash(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        try:
            for i in range(4):
                await cluster.start(i)
            nodes = list(cluster.nodes.values())
            await wait_for(lambda: all(n.height >= 5 for n in nodes), what="five blocks on every node")
            for node in nodes:
                assert node.failure is None
                assert hashes(node, 5) == hashes(nodes[0], 5)
                assert len(node.p2p.peers) == 3
            assert all(n.is_validator for n in nodes)
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_transaction_posted_to_one_node_is_committed_on_all_and_every_route_answers(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        chain = cluster.chain
        try:
            for i in range(4):
                await cluster.start(i)
            nodes = list(cluster.nodes.values())
            await wait_for(lambda: all(len(n.p2p.peers) == 3 for n in nodes), what="a full mesh")
            tx = chain.kv("colour", "green", 0)
            status, _, body = await http(nodes[1].rpc_port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
            assert status == 200
            assert json.loads(body) == {"tx_id": tx.tx_id.hex(), "content_id": tx.content_id.hex()}
            await wait_for(
                lambda: all(n.driver.store.find_tx(tx.tx_id) is not None for n in nodes),
                what="the transaction in a block on every node",
            )
            where = {n.driver.store.find_tx(tx.tx_id) for n in nodes}
            assert len(where) == 1
            height, index = where.pop()

            for node in nodes:
                port = node.rpc_port
                status, found = await get_json(port, f"/v1/txs/{tx.tx_id.hex()}")
                assert status == 200 and found["height"] == height and found["index"] == index
                assert bytes.fromhex(found["tx"]) == tx.encode()

                status, got = await get_json(port, f"/v1/blocks/{height}")
                assert status == 200
                block = Block.decode(bytes.fromhex(got["block"]), PARAMS.max_block_bytes)
                commit = Commit.from_obj(canonical_loads(bytes.fromhex(got["commit"])))
                assert commit_finalises(commit, chain.genesis, height, block.hash())
                assert block.txs[index] == tx
                proof = [bytes.fromhex(item) for item in found["proof"]]
                assert verify_merkle_proof(block.header.tx_root, tx.encode(), index, len(block.txs), proof)

                status, state = await get_json(port, "/v1/state?key=kv%2Fcolour")
                assert status == 200 and state["key"] == "kv/colour" and state["value"] == "green"
                assert state["height"] >= height
                stored = node.driver.store.get_block(state["height"])
                assert state["state_root"] == stored.header.state_root.hex()
                assert StateProof.from_obj(state["proof"]).verify(stored.header.state_root)

                status, info = await get_json(port, "/v1/status")
                assert status == 200
                assert info["chain_id"] == chain.chain_id and info["genesis_hash"] == chain.genesis.hash().hex()
                assert info["validators_hash"] == chain.genesis.validators_hash.hex()
                assert info["height"] >= height
                at = node.driver.store.get_block(info["height"]) if info["height"] <= node.height else None
                if at is not None and node.height == info["height"]:
                    assert info["tip_hash"] == at.hash().hex() and info["time_ms"] == at.header.time_ms

            # the same transaction again: already in a block
            status, _, body = await http(nodes[2].rpc_port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
            assert status == 400 and json.loads(body)["error"]["code"] == "invalid_tx"
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_stopped_node_restarts_from_its_data_directory_catches_up_and_continues(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        try:
            for i in range(4):
                await cluster.start(i)
            await wait_for(lambda: all(n.height >= 3 for n in cluster.nodes.values()), what="three blocks")
            before = cluster.nodes[3].height
            first = hashes(cluster.nodes[3], before)
            await cluster.stop(3)
            rest = list(cluster.nodes.values())
            await wait_for(lambda: all(n.height >= before + 4 for n in rest), what="progress without the fourth")
            target = max(n.height for n in rest)

            node = await cluster.start(3)  # the same directory: the same key, store and sign guard
            assert node.height >= before and hashes(node, before) == first
            await wait_for(lambda: node.height >= target + 3, what="the restarted node to catch up and go on")
            assert node.failure is None and node.is_validator
            upto = min(n.height for n in cluster.nodes.values())
            assert upto >= target
            for other in rest:
                assert hashes(other, upto) == hashes(node, upto)
            # it takes part again: its signature shows up in a commit made after the restart
            def signed_recently():
                top = rest[0].height
                return any(
                    node.public_key in {s.validator for s in rest[0].driver.store.get_commit(h).signatures}
                    for h in range(max(target + 1, top - 5), top + 1)
                )
            await wait_for(signed_recently, what="a commit signed by the restarted validator")
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_late_starting_node_syncs_from_its_peers(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        try:
            for i in range(3):
                await cluster.start(i)
            early = list(cluster.nodes.values())
            await wait_for(lambda: all(n.height >= 8 for n in early), what="eight blocks from three validators")
            late = await cluster.start(3)
            assert late.height == 0
            await wait_for(lambda: late.height >= 8 and late.height >= early[0].height - 1, what="the late node to sync")
            await wait_for(lambda: late.height >= 12, what="the late node to keep up")
            upto = min(n.height for n in cluster.nodes.values())
            for node in early:
                assert hashes(node, upto) == hashes(late, upto)
            assert late.driver.app.state.get("meta/blocks") == late.driver.app.height
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_node_that_is_not_a_validator_follows_the_chain(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        chain = cluster.chain
        try:
            follower = await cluster.start("follower", key=chain.outsider)  # listed as a peer by the others
            assert not follower.is_validator
            for i in range(4):
                await cluster.start(i)
            validators = [cluster.nodes[i] for i in range(4)]
            await wait_for(lambda: follower.height >= 5, what="the follower to follow")
            upto = min(n.height for n in cluster.nodes.values())
            assert hashes(follower, upto) == hashes(validators[0], upto)
            for h in range(1, upto + 1):
                signers = {s.validator for s in follower.driver.store.get_commit(h).signatures}
                assert follower.public_key not in signers
        finally:
            await cluster.stop_all()

    run(scenario())


# -- hostile peers ------------------------------------------------------------------------------


async def dial(node, key, chain, **kwargs):
    reader, writer = await asyncio.open_connection("127.0.0.1", node.p2p_port)
    CLIENTS.append(writer)
    kwargs.setdefault("chain_id", chain.chain_id)
    kwargs.setdefault("genesis_hash", chain.genesis.hash())
    channel = await open_channel(
        reader, writer, key=key, initiator=True, allowed=lambda k: True,
        max_frame_bytes=node.p2p.max_frame_bytes, timeout_s=2.0, **kwargs,
    )
    return channel, writer


def test_an_unlisted_key_and_another_chain_are_refused_by_a_running_node(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        chain = cluster.chain
        try:
            for i in range(3):
                await cluster.start(i)
            node = cluster.nodes[0]
            for kwargs, key in (
                ({}, chain.outsider),  # not a validator and not a configured peer
                ({"chain_id": "other-chain"}, chain.keys[3]),
                ({"genesis_hash": bytes(32)}, chain.keys[3]),
            ):
                refused = node.p2p.refused
                with pytest.raises(ChannelError):
                    channel, _ = await dial(node, key, chain, **kwargs)
                    await asyncio.wait_for(channel.recv(), 2)  # the node hangs up instead of talking
                await wait_for(lambda: node.p2p.refused == refused + 1, what="the refusal to be counted")
                assert key.public_key not in node.p2p.peers
            height = node.height
            await wait_for(lambda: node.height >= height + 2, what="the node to carry on")
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_flipped_byte_or_an_undecodable_message_drops_the_connection_not_the_node(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        chain = cluster.chain
        fourth = chain.keys[3]  # a validator that is not running: the test plays it
        try:
            for i in range(3):
                await cluster.start(i)
            node = cluster.nodes[0]

            # 1. a frame with one flipped bit
            channel, writer = await dial(node, fourth, chain)
            await wait_for(lambda: fourth.public_key in node.p2p.peers, what="the connection to be registered")
            assert decode_message(await channel.recv(), max_bytes=10**6, max_block_bytes=10**6)[0] == "status"
            good = encode_status(0)
            await channel.send(good)
            await wait_for(lambda: node.p2p.peer_height(fourth.public_key) == 0, what="the status to arrive")
            prefix = (len(good) + 16).to_bytes(4, "big")
            sealed = bytearray(channel._send.encrypt(bytes(4) + channel._send_counter.to_bytes(8, "big"), good, prefix))
            sealed[5] ^= 0x40
            writer.write(prefix + bytes(sealed))
            await wait_for(lambda: fourth.public_key not in node.p2p.peers, what="the peer to be dropped")
            assert "did not authenticate" in node.p2p.drops[-1][1]

            # 2. frames that authenticate but are not messages
            for bad in (
                b"not json",
                b'{"type":"status"}',
                b'{"height":1,"type":"status","x":1}',
                b'{"height":true,"type":"status"}',
                b'{"height":-1,"type":"status"}',
                b'{"height":0,"type":"block_request"}',
                b'{"type":"shutdown"}',
                b'{"type": "status", "height": 1}',  # not canonical
                b'{"type":"vote","vote":{}}',
                b'{"block":null,"commit":{},"type":"block_response"}',
                b'{"tx":{"chain_id":"x"},"type":"tx"}',
            ):
                channel, writer = await dial(node, fourth, chain)
                await wait_for(lambda: fourth.public_key in node.p2p.peers, what="the connection to be registered")
                await channel.send(bad)
                await wait_for(lambda: fourth.public_key not in node.p2p.peers, what=f"a drop after {bad!r}")
                assert node.p2p.drops[-1][1].startswith("bad message"), (bad, node.p2p.drops[-1])
                with pytest.raises(ChannelError):
                    while True:
                        await asyncio.wait_for(channel.recv(), 2)

            # 3. an oversized frame
            channel, writer = await dial(node, fourth, chain)
            await wait_for(lambda: fourth.public_key in node.p2p.peers, what="the connection to be registered")
            writer.write((node.p2p.max_frame_bytes + 17).to_bytes(4, "big"))
            await wait_for(lambda: fourth.public_key not in node.p2p.peers, what="a drop after an oversized frame")
            assert "size limit" in node.p2p.drops[-1][1]

            assert node.failure is None
            height = node.height
            await wait_for(lambda: all(n.height >= height + 3 for n in cluster.nodes.values()), what="more blocks")
            assert len(node.p2p.peers) == 2
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_peer_that_does_not_read_is_dropped_and_the_node_never_waits_for_it(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path, limits=Limits(peer_queue=8))
        chain = cluster.chain
        fourth = chain.keys[3]
        try:
            for i in range(3):
                await cluster.start(i)
            node = cluster.nodes[0]
            channel, writer = await dial(node, fourth, chain)
            await wait_for(lambda: fourth.public_key in node.p2p.peers, what="the connection to be registered")
            writer.transport.pause_reading()  # never reads again
            peer = node.p2p._peers[fourth.public_key]
            height = node.height

            async def stuck(frame):  # as if the peer's receive window never opened again
                await asyncio.sleep(3600)

            peer.channel.send = stuck
            await wait_for(lambda: fourth.public_key not in node.p2p.peers, what="the slow peer to be dropped")
            assert node.p2p.drops[-1] == (fourth.public_key, "send queue full")
            await wait_for(lambda: node.height >= height + 3, what="the node to keep committing")
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_peer_that_serves_a_forged_block_is_dropped_and_sync_goes_on_elsewhere(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        chain = cluster.chain
        fourth = chain.keys[3]
        try:
            for i in range(3):
                await cluster.start(i)
            node = cluster.nodes[0]
            await wait_for(lambda: node.height >= 2, what="two blocks")
            channel, writer = await dial(node, fourth, chain)
            await wait_for(lambda: fourth.public_key in node.p2p.peers, what="the connection to be registered")
            await channel.send(encode_status(node.height + 1000))  # claims to be far ahead
            forged = None
            while forged is None:
                kind, content = decode_message(
                    await asyncio.wait_for(channel.recv(), 5), max_bytes=10**7, max_block_bytes=10**7
                )
                if kind == "block_request":
                    real = node.driver.store.get_block(1)
                    stale = node.driver.store.get_commit(1)
                    header = dataclasses.replace(real.header, height=content, time_ms=real.header.time_ms + 10**6)
                    forged = Block(header, real.txs, None if content == 1 else stale)
                    await channel.send(encode_block_response(forged, stale))
            await wait_for(lambda: fourth.public_key not in node.p2p.peers, what="the forger to be dropped")
            assert "not valid" in node.p2p.drops[-1][1]
            assert node.failure is None and node.driver.halted is None
            height = node.height
            await wait_for(lambda: node.height >= height + 3, what="the node to carry on")
            assert node.driver.store.get_block_by_hash(forged.hash()) is None
        finally:
            await cluster.stop_all()

    run(scenario())


def test_run_node_shuts_down_cleanly_on_cancellation_and_releases_the_store(tmp_path):
    async def scenario():
        chain = Chain(n=1)
        cluster = Cluster(tmp_path, chain=chain)
        layout = cluster.create(0, chain.keys[0])
        task = asyncio.ensure_future(run_node(layout.root, password=PASSWORD, install_handlers=install))
        await asyncio.sleep(0.4)
        assert not task.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        store = BlockStore(layout.blocks_dir, chain.genesis)  # the lock is free and the blocks are there
        try:
            assert store.height >= 2
            store.verify_all()
        finally:
            store.close()
        node = Node(layout.root, password=PASSWORD, install_handlers=install)  # and it opens again
        try:
            assert node.height >= 2 and node.driver.app.state.get("meta/blocks") == node.height
        finally:
            await node.stop()

    run(scenario())


def test_a_wrong_password_or_a_loose_key_file_stops_the_node_before_it_opens_anything(tmp_path):
    chain = Chain(n=1)
    cluster = Cluster(tmp_path, chain=chain)
    layout = cluster.create(0, chain.keys[0])
    with pytest.raises(CryptoError):
        Node(layout.root, password="wrong", install_handlers=install)
    os.chmod(layout.key_path, 0o644)
    with pytest.raises(StorageError, match="accessible to other users"):
        Node(layout.root, password=PASSWORD, install_handlers=install)
    os.chmod(layout.key_path, 0o600)
    with pytest.raises(ChainError):
        Node(layout.root, password=PASSWORD, install_handlers=None)
    BlockStore(layout.blocks_dir, chain.genesis).close()  # nothing was left locked


# -- the whole thing at once ----------------------------------------------------------------------


async def post_tx(node, tx):
    status, _, body = await http(node.rpc_port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
    assert status == 200, body
    assert json.loads(body) == {"tx_id": tx.tx_id.hex(), "content_id": tx.content_id.hex()}


def kv_route(request):
    """The kind of route the layer above adds: an answer worked out from the committed state."""
    key = "kv/" + request.params["key"]
    if not request.state.has(key):
        raise RpcError(404, "no_such_key", "nothing is stored under that key")
    return {"key": request.params["key"], "value": request.state.get(key), "height": request.height}


def test_four_nodes_take_transactions_over_http_lose_one_node_get_it_back_and_lose_another(tmp_path):
    """Four ``Node`` objects, four data directories, loopback sockets only.

    1. transactions posted to *different* nodes end up in the same blocks on all four;
    2. one node is stopped: the other three go on and commit more transactions;
    3. it is started again over its data directory, catches up (including what was
       committed while it was away) and signs again;
    4. another node is stopped: the chain goes on with the restarted one as one of the
       three that are left, which is only possible if it really takes part.
    """

    async def scenario():
        cluster = Cluster(tmp_path)
        chain = cluster.chain
        try:
            for i in range(4):
                node = await cluster.start(i)
                node.add_route("GET", "/v1/kv/<key>", kv_route)
            nodes = [cluster.nodes[i] for i in range(4)]
            assert len({n.layout.root for n in nodes}) == 4
            await wait_for(lambda: all(len(n.p2p.peers) == 3 for n in nodes), what="a full mesh")

            # 1. one transaction to each node
            first = [chain.bump(f"node{i}", 1) for i in range(4)]
            for node, tx in zip(nodes, first):
                await post_tx(node, tx)
            signed = chain.kv("colour", "green", 0)
            await post_tx(nodes[2], signed)
            first.append(signed)
            await wait_for(
                lambda: all(n.driver.store.find_tx(tx.tx_id) is not None for n in nodes for tx in first),
                what="the first transactions in blocks on every node",
            )
            for tx in first:
                assert len({n.driver.store.find_tx(tx.tx_id) for n in nodes}) == 1
            for i, node in enumerate(nodes):  # asked on another node than the one that took it
                status, found = await get_json(nodes[(i + 1) % 4].rpc_port, f"/v1/txs/{first[i].tx_id.hex()}")
                assert status == 200 and bytes.fromhex(found["tx"]) == first[i].encode()
            await wait_for(
                lambda: all(n.driver.app.state.get("kv/colour") == "green" for n in nodes), what="the state on every node"
            )
            answers = [await get_json(n.rpc_port, "/v1/kv/colour") for n in nodes]
            assert all(status == 200 and got["value"] == "green" for status, got in answers)
            status, got = await get_json(nodes[0].rpc_port, "/v1/kv/shape")
            assert status == 404 and got == {"error": {"code": "no_such_key", "message": "nothing is stored under that key"}}

            # 2. node 3 goes away; three of four still decide
            height_at_stop = nodes[3].height
            kept = hashes(nodes[3], height_at_stop)
            await cluster.stop(3)
            rest = nodes[:3]
            second = [chain.bump(f"node{i}", 2) for i in range(3)] + [chain.kv("colour", "blue", 1)]
            for i, tx in enumerate(second):
                await post_tx(rest[i % 3], tx)
            await wait_for(
                lambda: all(n.driver.store.find_tx(tx.tx_id) is not None for n in rest for tx in second),
                what="transactions committed with one node down",
            )
            await wait_for(lambda: all(n.height >= height_at_stop + 3 for n in rest), what="blocks with one node down")
            target = max(n.height for n in rest)

            # 3. it comes back over the same directory
            back = await cluster.start(3)
            assert back.layout.root == nodes[3].layout.root and back.public_key == nodes[3].public_key
            assert back.height >= height_at_stop and hashes(back, height_at_stop) == kept
            await wait_for(lambda: back.height >= target, what="the restarted node to catch up")
            for tx in first + second:
                assert back.driver.store.find_tx(tx.tx_id) == rest[0].driver.store.find_tx(tx.tx_id)
            assert back.driver.app.state.get("kv/colour") == "blue"
            assert back.driver.app.state.get("counter/node1") == 2

            # 4. node 0 goes away: 1, 2 and the restarted 3 are exactly a quorum
            await cluster.stop(0)
            three = [cluster.nodes[i] for i in (1, 2, 3)]
            start = max(n.height for n in three)
            third = chain.bump("node3", 2)
            await post_tx(back, third)
            await wait_for(
                lambda: all(n.driver.store.find_tx(third.tx_id) is not None for n in three),
                what="a transaction posted to the restarted node, committed without node 0",
            )
            await wait_for(lambda: all(n.height >= start + 3 for n in three), what="blocks without node 0")
            upto = min(n.height for n in three)
            for node in three:
                assert node.failure is None and node.driver.halted is None
                assert hashes(node, upto) == hashes(three[0], upto)
            for height in range(start + 2, upto + 1):  # decided after node 0 was gone
                signers = {s.validator for s in three[0].driver.store.get_commit(height).signatures}
                assert back.public_key in signers and nodes[0].public_key not in signers
            roots = {n.driver.store.get_block(upto).header.state_root for n in three}
            assert len(roots) == 1
        finally:
            await cluster.stop_all()

    run(scenario())


# -- a validator stopped in the middle of a height -----------------------------------------------


QUICK = dataclasses.replace(FAST, propose_ms=120, prevote_ms=60, precommit_ms=60, delta_ms=20)


class Watcher:
    """Plays a validator that is not running: connects to a node and keeps every consensus message it is sent.

    With ``votes`` it also votes nil, once, in every round it hears of.  Next to two validators that
    are running that is enough for the rounds to go by, and never enough for a decision.
    """

    def __init__(self, channel, key, chain, votes):
        self.channel = channel
        self.key = key
        self.chain_id = chain.chain_id
        self.votes = votes
        self.voted = set()
        self.seen = []
        self.tasks = [asyncio.ensure_future(self._listen()), asyncio.ensure_future(self._talk())]

    @classmethod
    async def connect(cls, node, key, chain, votes=False):
        channel, _ = await dial(node, key, chain)
        return cls(channel, key, chain, votes)

    async def _listen(self):
        try:
            while True:
                kind, content = decode_message(await self.channel.recv(), max_bytes=10**7, max_block_bytes=10**7)
                if kind not in ("proposal", "vote"):
                    continue
                self.seen.append(content)
                if self.votes and (content.height, content.round) not in self.voted:
                    self.voted.add((content.height, content.round))
                    for step in ("prevote", "precommit"):
                        vote = sign_vote(self.key, self.chain_id, step, content.height, content.round, None)
                        await self.channel.send(encode_consensus(vote))
        except ChannelError:
            pass

    async def _talk(self):  # a peer that says nothing is dropped
        try:
            while True:
                await self.channel.send(encode_status(0))
                await asyncio.sleep(0.05)
        except ChannelError:
            pass

    async def close(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await self.channel.close()


def signed_by(messages, key):
    """``(height, round, step) -> the set of different things`` the holder of ``key`` signed there."""
    slots = {}
    for message in messages:
        if isinstance(message, Vote) and message.validator == key:
            slots.setdefault((message.height, message.round, message.type), set()).add(message.value_id)
        elif isinstance(message, Proposal) and message.proposer == key:
            slots.setdefault((message.height, message.round, "propose"), set()).add(
                (message.value, message.valid_round)
            )
    return slots


def position(slot):
    return (slot[0], slot[1], STEPS.index(slot[2]))


def guard_record(node):
    """What the node's sign guard file says right now."""
    (name,) = [name for name in os.listdir(node.layout.guard_dir) if name.startswith("signguard-") and name.endswith(".json")]
    return SignGuard(os.path.join(node.layout.guard_dir, name)).last


async def stop_mid_height_and_restart(tmp_path, *, forget):
    """Two of four validators and a third that only votes nil: rounds go by, height 1 is never decided.

    The proposer of round 0 is stopped after it has signed in several rounds and started again
    over its data directory; with ``forget`` the guard directory is emptied in between.  Returns
    what it signed before, what it signed after, and the guard's record at the stop and at the end.
    """
    cluster = Cluster(tmp_path, timeouts=QUICK)
    chain = cluster.chain
    keys = [k.public_key for k in chain.keys]
    index = keys.index(chain.validators.proposer(1, 0))
    other, absent = (index + 1) % 4, chain.keys[(index + 2) % 4]
    try:
        peer = await cluster.start(other)
        node = await cluster.start(index)  # started second: it is the one that dials, also after the restart
        key = node.public_key
        watcher = await Watcher.connect(node, absent, chain, votes=True)

        def settled():
            """It has signed in a second round, and the last thing it signed has reached the other validator."""
            if not any(name.startswith("signguard-") and name.endswith(".json") for name in os.listdir(node.layout.guard_dir)):
                return False
            record = guard_record(node)
            if record is None or record.round < 1:
                return False
            return (record.height, record.round, record.step) in signed_by(peer.driver.core.messages(), key)

        await wait_for(settled, what="the node to sign in a second round")
        before = signed_by(watcher.seen + list(peer.driver.core.messages()), key)
        assert node.height == 0  # in the middle of height 1
        await cluster.stop(index)  # signs nothing from here on
        await watcher.close()
        assert (1, 0, "propose") in before and (1, 0, "prevote") in before

        at_stop = guard_record(node)
        assert at_stop is not None and at_stop.height == 1 and at_stop.round >= 1
        assert at_stop.position() == max(position(slot) for slot in before)  # on disk before it was sent
        if forget:
            for name in os.listdir(node.layout.guard_dir):
                os.unlink(os.path.join(node.layout.guard_dir, name))

        node = await cluster.start(index)
        assert node.height == 0 and node.is_validator
        watcher = await Watcher.connect(node, absent, chain, votes=True)
        if forget:
            first = before[(1, 0, "propose")]
            await wait_for(
                lambda: signed_by(watcher.seen, key).get((1, 0, "propose"), set()) - first,
                what="another proposal for round 0 from the node that forgot the first",
            )
        else:
            await wait_for(
                lambda: any(position(slot) > at_stop.position() for slot in signed_by(watcher.seen, key)),
                what="the restarted node to sign again, past everything it had signed",
            )
        after = signed_by(watcher.seen, key)
        assert node.failure is None and node.height == 0
        await cluster.stop(index)
        await watcher.close()
        return before, after, at_stop, guard_record(node)
    finally:
        await cluster.stop_all()


def test_a_validator_stopped_mid_height_and_restarted_never_signs_two_things_for_one_slot(tmp_path):
    before, after, at_stop, at_end = run(stop_mid_height_and_restart(tmp_path, forget=False))
    for slot in set(before) | set(after):
        different = before.get(slot, set()) | after.get(slot, set())
        assert len(different) == 1, f"two different messages signed for {slot}"
    # what it signed after the restart that it had not signed before lies past the record on disk
    fresh = [slot for slot in after if slot not in before]
    assert fresh and all(position(slot) > at_stop.position() for slot in fresh)
    assert at_end.position() >= max(position(slot) for slot in after) > at_stop.position()


@pytest.mark.slow
def test_the_same_restart_without_the_guard_directory_does_sign_twice(tmp_path):
    """The control: this is what the test above would see if the guard were not honoured."""
    before, after, at_stop, at_end = run(stop_mid_height_and_restart(tmp_path, forget=True))
    proposals = before[(1, 0, "propose")] | after[(1, 0, "propose")]
    assert len(proposals) == 2  # two different blocks proposed for the same height and round


# -- strangers at the door --------------------------------------------------------------------------


async def hung_up(reader):
    """The node closed the connection: end of stream, or a reset (it closed with bytes of ours unread)."""
    try:
        await asyncio.wait_for(reader.read(), 2)
    except ConnectionError:
        pass


def test_nothing_from_an_unauthenticated_peer_reaches_the_message_parser(tmp_path, monkeypatch):
    parsed = []
    real = p2p_module.decode_message

    def recording(data, **kwargs):
        parsed.append(bytes(data))
        return real(data, **kwargs)

    monkeypatch.setattr(p2p_module, "decode_message", recording)

    async def scenario():
        cluster = Cluster(tmp_path)
        chain = cluster.chain
        try:
            for i in range(3):
                await cluster.start(i)
            node = cluster.nodes[0]
            await wait_for(lambda: len(parsed) > 0, what="the honest peers to talk")
            marker = encode_status(987_654_321)
            # 1. a key that is not allowed: the stranger finishes its side of the handshake and sends a
            #    chain message right behind it, so the message is already there when the node decides
            refused = node.p2p.refused
            reader, writer = await asyncio.open_connection("127.0.0.1", node.p2p_port)
            try:
                channel = await open_channel(
                    reader, writer, key=chain.outsider, chain_id=chain.chain_id, genesis_hash=chain.genesis.hash(),
                    initiator=True, allowed=lambda k: True, max_frame_bytes=node.p2p.max_frame_bytes, timeout_s=2.0,
                )
                await channel.send(marker)
            except ChannelError:
                pass
            await wait_for(lambda: node.p2p.refused == refused + 1, what="the unlisted key to be refused")
            await hung_up(reader)
            writer.close()

            # 2. the same stranger says it is the fourth validator (who is not running) and signs with its own key
            liar = type("Liar", (), {"public_key": chain.keys[3].public_key, "sign": chain.outsider.sign})()
            refused = node.p2p.refused
            reader, writer = await asyncio.open_connection("127.0.0.1", node.p2p_port)
            await claim_identity(reader, writer, liar, chain, marker)
            await wait_for(lambda: node.p2p.refused == refused + 1, what="the false identity to be refused")
            await hung_up(reader)
            writer.close()
            assert chain.keys[3].public_key not in node.p2p.peers

            await asyncio.sleep(0.1)
            assert parsed and marker not in parsed  # the honest peers' messages were parsed, the strangers' never
            assert set(node.p2p.peers) == {cluster.nodes[1].public_key, cluster.nodes[2].public_key}

            # 3. the control: with the fourth validator's real key the very same bytes do get to the parser
            channel, writer = await dial(node, chain.keys[3], chain)
            await channel.send(marker)
            await wait_for(lambda: marker in parsed, what="an authenticated peer's message to be parsed")
            await channel.close()
        finally:
            await cluster.stop_all()

    run(scenario())


async def claim_identity(reader, writer, signer, chain, payload):
    """The handshake by hand: the right keys, a validator's public key, somebody else's signature, then ``payload``."""
    from cryptography.hazmat.primitives import hashes as hazmat_hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    from medivote.codec import tagged_hash
    from medivote.node.channel import SIG_TAG_HANDSHAKE, handshake_sign_bytes

    private = X25519PrivateKey.generate()
    eph = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    nonce = bytes([9]) * 32
    writer.write(b"MVN1\x01" + eph + nonce)
    hello = await reader.readexactly(69)
    peer_eph, peer_nonce = hello[5:37], hello[37:]
    secret = private.exchange(X25519PublicKey.from_public_bytes(peer_eph))
    genesis_hash = chain.genesis.hash()
    transcript = tagged_hash(
        "medivote/node/channel/transcript", chain.chain_id.encode(), genesis_hash, eph, peer_eph, nonce, peer_nonce
    )
    keys = HKDF(hazmat_hashes.SHA256(), 64, transcript, b"medivote/node/channel/keys").derive(secret)
    send = ChaCha20Poly1305(keys[:32])
    message = handshake_sign_bytes(
        chain_id=chain.chain_id, genesis_hash=genesis_hash, initiator_eph=eph, responder_eph=peer_eph,
        initiator_nonce=nonce, responder_nonce=peer_nonce, role="initiator",
    )
    auth = signer.public_key + signer.sign(SIG_TAG_HANDSHAKE, message)
    out = b""
    for counter, data in enumerate((auth, payload)):
        prefix = (len(data) + 16).to_bytes(4, "big")
        out += prefix + send.encrypt(bytes(4) + counter.to_bytes(8, "big"), data, prefix)
    writer.write(out)
    await writer.drain()


def test_connections_that_never_authenticate_are_limited_in_number_time_and_size(tmp_path):
    async def scenario():
        limit = 0.8  # seconds an unfinished handshake may take
        timeouts = dataclasses.replace(FAST, handshake_ms=int(limit * 1000))
        cluster = Cluster(tmp_path, timeouts=timeouts, limits=Limits(max_peers=4))
        try:
            for i in range(3):
                await cluster.start(i)
            node = cluster.nodes[0]
            await wait_for(lambda: len(node.p2p.peers) == 2, what="the honest peers")
            loop = asyncio.get_running_loop()

            # silent connections: at most max_peers handshakes are open at once, the rest are closed at once,
            # and each of those that got in is closed when the time limit is up
            started, refused = loop.time(), node.p2p.refused
            silent = [await asyncio.open_connection("127.0.0.1", node.p2p_port) for _ in range(7)]
            ends = await asyncio.gather(*(asyncio.wait_for(reader.read(), 5) for reader, _ in silent))
            assert limit * 0.9 < loop.time() - started < limit + 2.0
            assert sum(1 for data in ends if len(data) == 69) == 4  # these got the node's hello, and nothing more
            assert sum(1 for data in ends if data == b"") == 3  # these were turned away at the door
            assert node.p2p.refused == refused + 4 and node.p2p._handshakes == 0
            for _, writer in silent:
                writer.close()

            # junk: closed after the first 69 bytes, however much follows
            refused = node.p2p.refused
            reader, writer = await asyncio.open_connection("127.0.0.1", node.p2p_port)
            started = loop.time()
            writer.write(b"GET / HTTP/1.1\r\n" + bytes(200_000))
            await hung_up(reader)
            assert loop.time() - started < limit / 2  # at once, not when the time limit is up
            await wait_for(lambda: node.p2p.refused == refused + 1, what="the junk to be refused")
            writer.close()

            # a stranger that speaks the protocol up to the point where it must prove something, then
            # announces a frame as large as a message may be: refused from the length alone
            refused = node.p2p.refused
            reader, writer = await asyncio.open_connection("127.0.0.1", node.p2p_port)
            started = loop.time()
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

            eph = X25519PrivateKey.generate().public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            writer.write(b"MVN1\x01" + eph + bytes(32) + (node.p2p.max_frame_bytes + 16).to_bytes(4, "big"))
            await hung_up(reader)
            assert loop.time() - started < limit / 2
            await wait_for(lambda: node.p2p.refused == refused + 1, what="the oversized authentication to be refused")
            writer.close()

            assert node.failure is None and len(node.p2p.peers) == 2
            height = node.height
            await wait_for(lambda: node.height >= height + 2, what="the node to carry on")
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_node_that_cannot_be_built_leaves_nothing_locked(tmp_path):
    chain = Chain(n=1)
    cluster = Cluster(tmp_path, chain=chain, limits=Limits(max_frame_bytes=1024))  # too small for this chain's blocks
    layout = cluster.create(0, chain.keys[0])
    with pytest.raises(ValidationError, match="max_frame_bytes"):
        Node(layout.root, password=PASSWORD, install_handlers=install)
    BlockStore(layout.blocks_dir, chain.genesis).close()

    def broken(app):
        raise RuntimeError("the handlers could not be installed")

    with pytest.raises(RuntimeError):
        Node(layout.root, password=PASSWORD, install_handlers=broken)
    BlockStore(layout.blocks_dir, chain.genesis).close()


def test_stopping_closes_a_driver_that_can_be_closed_before_the_store(tmp_path):
    """A newer ``ChainDriver`` has ``close()`` (it holds log files); ``Node.stop`` calls it, once, store still open."""

    async def scenario():
        chain = Chain(n=1)
        cluster = Cluster(tmp_path, chain=chain)
        node = await cluster.start(0)
        calls = []
        original = getattr(node.driver, "close", None)

        def close():
            calls.append(node.driver.store.height)  # raises if the store were closed already
            if original is not None:
                original()

        node.driver.close = close
        await wait_for(lambda: node.height >= 1, what="a block")
        await cluster.stop(0)
        await node.stop()  # a second stop does nothing
        assert len(calls) == 1
        BlockStore(node.layout.blocks_dir, chain.genesis).close()

    run(scenario())


@pytest.mark.slow
def test_run_node_stopped_and_started_again_goes_on_from_where_it_was_every_time(tmp_path):
    """Cancel, run again, three times over: the store and the sign guard always fit together.

    One validator decides alone, so a guard that had run ahead of the store (a precommit on record
    for a block that was not stored) would show at once: that height could never be decided again.
    """

    async def scenario():
        chain = Chain(n=1)
        cluster = Cluster(tmp_path, chain=chain)
        layout = cluster.create(0, chain.keys[0])
        reached = [0]
        for _ in range(3):
            task = asyncio.ensure_future(run_node(layout.root, password=PASSWORD, install_handlers=install))
            await asyncio.sleep(0.35)
            assert not task.done()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            store = BlockStore(layout.blocks_dir, chain.genesis)  # the lock is free
            try:
                store.verify_all()
                height = store.height
            finally:
                store.close()
            assert height >= reached[-1] + 2  # it went on, and not from the beginning
            reached.append(height)
            (name,) = [name for name in os.listdir(layout.guard_dir) if name.startswith("signguard-") and name.endswith(".json")]
            record = SignGuard(os.path.join(layout.guard_dir, name)).last
            assert height <= record.height <= height + 1
            assert not [name for name in os.listdir(layout.blocks_dir) if name.endswith(".tmp")]
        node = Node(layout.root, password=PASSWORD, install_handlers=install)
        try:
            assert node.height == reached[-1] and node.driver.app.state.get("meta/blocks") == node.height
        finally:
            await node.stop()

    run(scenario())


def test_run_node_lets_the_caller_add_routes_that_read_the_committed_state(tmp_path):
    async def scenario():
        chain = Chain(n=1)
        cluster = Cluster(tmp_path, chain=chain)
        layout = cluster.create(0, chain.keys[0])
        built = []

        def routes(node):
            built.append(node)
            node.add_route("GET", "/v1/kv/<key>", kv_route)

        task = asyncio.ensure_future(
            run_node(layout.root, password=PASSWORD, install_handlers=install, install_routes=routes)
        )
        try:
            await wait_for(lambda: built and built[0].rpc._server is not None, what="the node to listen")
            node = built[0]
            await post_tx(node, chain.kv("colour", "red", 0))
            await wait_for(lambda: node.driver.app.state.get("kv/colour") == "red", what="the transaction to be committed")
            status, got = await get_json(node.rpc_port, "/v1/kv/colour")
            assert status == 200 and got["key"] == "colour" and got["value"] == "red"
            assert 1 <= got["height"] <= node.height
            status, got = await get_json(node.rpc_port, "/v1/kv/size")
            assert status == 404 and got["error"]["code"] == "no_such_key"
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        def failing(node):
            raise RuntimeError("no routes today")

        with pytest.raises(RuntimeError):
            await run_node(layout.root, password=PASSWORD, install_handlers=install, install_routes=failing)
        BlockStore(layout.blocks_dir, chain.genesis).close()  # nothing was left locked

    run(scenario())
