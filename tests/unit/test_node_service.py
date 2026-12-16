"""Nodes on loopback: consensus over real sockets, catch-up, restart, the API end to end."""
import asyncio
import dataclasses
import json
import os

import pytest

from medivote.chain.block import Block, commit_finalises
from medivote.chain.commit import Commit
from medivote.chain.state import StateProof
from medivote.chain.store import BlockStore
from medivote.codec import canonical_loads
from medivote.crypto.merkle import verify_merkle_proof
from medivote.errors import ChainError, CryptoError, StorageError
from medivote.node.channel import ChannelError, open_channel
from medivote.node.config import Limits
from medivote.node.p2p import decode_message, encode_block_response, encode_status
from medivote.node.service import Node, run_node

from .test_node_support import PARAMS, PASSWORD, Chain, Cluster, get_json, http, install, wait_for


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
