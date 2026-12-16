"""Gossip: the message format, duplicate suppression, re-sending, reconnecting, one connection per pair."""
import asyncio
import dataclasses

import pytest

from medivote.chain.commit import PRECOMMIT, PREVOTE
from medivote.chain.consensus import sign_proposal, sign_vote
from medivote.chain.consensus.core import DEFAULT_MAX_ROUND_LOOKAHEAD
from medivote.codec import canonical_bytes, canonical_loads
from medivote.node.config import Limits, PeerConfig
from medivote.node.p2p import (
    P2PError,
    decode_message,
    default_max_frame_bytes,
    encode_block_request,
    encode_block_response,
    encode_consensus,
    encode_status,
    encode_tx,
)

from .test_chain_app import Toy
from .test_node_service import Watcher, dial
from .test_node_support import FAST, Chain, Cluster, wait_for

BIG = 10**7


def run(coro):
    return asyncio.run(coro)


def decode(data, max_bytes=BIG, max_block_bytes=BIG):
    return decode_message(data, max_bytes=max_bytes, max_block_bytes=max_block_bytes)


@pytest.fixture(scope="module")
def toy():
    made = Toy()
    made.blocks = made.chain(made.app(), [[made.bump("a", 1)], [made.kv("k", "v", 0)]])
    return made


# -- the message format ---------------------------------------------------------------------------


def test_every_message_round_trips(toy):
    (block1, commit1), (block2, commit2) = toy.blocks
    vote = sign_vote(toy.keys[0], toy.chain_id, PREVOTE, 3, 1, block1.hash())
    nil = sign_vote(toy.keys[1], toy.chain_id, PRECOMMIT, 3, 0, None)
    proposal = sign_proposal(toy.keys[0], toy.chain_id, 1, 0, block1.encode(), block1.hash())
    tx = toy.bump("b", 1)
    assert decode(encode_consensus(vote)) == ("vote", vote)
    assert decode(encode_consensus(nil)) == ("vote", nil)
    assert decode(encode_consensus(proposal)) == ("proposal", proposal)
    assert decode(encode_tx(tx)) == ("tx", tx)
    assert decode(encode_status(0)) == ("status", 0)
    assert decode(encode_status(7)) == ("status", 7)
    assert decode(encode_block_request(9)) == ("block_request", 9)
    assert decode(encode_block_response(None, None)) == ("block_response", None)
    assert decode(encode_block_response(block2, None)) == ("block_response", None)
    assert decode(encode_block_response(block2, commit2)) == ("block_response", (block2, commit2))
    with pytest.raises(P2PError):
        encode_consensus(tx)


def test_decoding_is_strict(toy):
    (block1, commit1), _ = toy.blocks
    vote = sign_vote(toy.keys[0], toy.chain_id, PREVOTE, 3, 1, block1.hash())
    good = {
        "vote": canonical_loads(encode_consensus(vote)),
        "proposal": canonical_loads(
            encode_consensus(sign_proposal(toy.keys[0], toy.chain_id, 1, 0, block1.encode(), block1.hash()))
        ),
        "tx": canonical_loads(encode_tx(toy.bump("b", 1))),
        "status": canonical_loads(encode_status(4)),
        "block_request": canonical_loads(encode_block_request(4)),
        "block_response": canonical_loads(encode_block_response(block1, commit1)),
    }
    bad = []
    for kind, obj in good.items():
        assert decode(canonical_bytes(obj))[0] == kind
        bad.append({**obj, "extra": 1})  # an unknown key
        for key in obj:
            if key != "type":
                bad.append({k: v for k, v in obj.items() if k != key})  # a missing key
                bad.append({**obj, key: "junk"})  # a wrong type
                bad.append({**obj, key: True})
        bad.append({**obj, "type": "nonsense"})
        bad.append({**obj, "type": 5})
        bad.append({k: v for k, v in obj.items() if k != "type"})
        other = next(k for k in good if k != kind and set(good[k]) != set(obj))
        bad.append({**obj, "type": other})  # the keys of one type under the name of another
    bad += [
        {"height": -1, "type": "status"},
        {"height": 0, "type": "block_request"},
        {"height": "4", "type": "status"},
        {"height": None, "type": "status"},
        {"block": good["block_response"]["block"], "commit": None, "type": "block_response"},
        {"block": None, "commit": good["block_response"]["commit"], "type": "block_response"},
        {"type": "vote", "vote": {**good["vote"]["vote"], "signature": "00"}},
        {"type": "vote", "vote": {**good["vote"]["vote"], "height": True}},
        {"type": "tx", "tx": {**good["tx"]["tx"], "chain_id": "NOT VALID"}},
        [],
        "status",
        None,
    ]
    for obj in bad:
        with pytest.raises(P2PError):
            decode(canonical_bytes(obj))
    for raw in (b"", b"{", b'{"type":"status","height":1}', b' {"height":1,"type":"status"}', b"\xff", b'{"height":1.0,"type":"status"}', b'{"height":9007199254740992,"type":"status"}'):
        with pytest.raises(P2PError):
            decode(raw)


def test_size_limits_when_decoding(toy):
    (block1, commit1), _ = toy.blocks
    response = encode_block_response(block1, commit1)
    assert decode(response, max_bytes=len(response))[0] == "block_response"
    with pytest.raises(P2PError):
        decode(response, max_bytes=len(response) - 1)
    with pytest.raises(P2PError, match="larger than this chain allows"):
        decode(response, max_block_bytes=len(block1.encode()) - 1)
    proposal = encode_consensus(sign_proposal(toy.keys[0], toy.chain_id, 1, 0, block1.encode(), block1.hash()))
    assert decode(proposal, max_block_bytes=len(block1.encode()))[0] == "proposal"
    with pytest.raises(P2PError):
        decode(proposal, max_block_bytes=len(block1.encode()) - 1)
    # the default frame limit has room for the largest proposal and the largest block response
    limit = toy.genesis.params.max_block_bytes
    assert default_max_frame_bytes(limit) >= 2 * limit + 65_536


# -- behaviour between running nodes ------------------------------------------------------------------


def counting(node):
    """Count the consensus messages handed to the node's driver."""
    calls = []
    original = node.driver.on_message

    def on_message(message):
        calls.append(message)
        return original(message)

    node.driver.on_message = on_message
    return calls


def test_a_message_is_delivered_once_passed_on_once_and_a_useless_one_is_not_remembered(tmp_path):
    async def scenario():
        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain)
        fourth = chain.keys[3]
        try:
            for i in range(2):  # two of four validators: no quorum, the height stays 0
                await cluster.start(i)
            node, other = cluster.nodes[0], cluster.nodes[1]
            await wait_for(lambda: len(node.p2p.peers) == 1, what="the two nodes to connect")
            delivered, relayed = counting(node), counting(other)
            channel, _ = await dial(node, fourth, chain)
            await wait_for(lambda: fourth.public_key in node.p2p.peers, what="the connection to be registered")

            vote = sign_vote(fourth, chain.chain_id, PREVOTE, 1, 0, None)
            for _ in range(5):
                await channel.send(encode_consensus(vote))
            await wait_for(lambda: vote in relayed, what="the vote to be passed on to the other node")
            await asyncio.sleep(0.3)  # several gossip rounds
            assert delivered.count(vote) == 1  # five copies from the peer, and echoes from the other node
            assert relayed.count(vote) == 1

            far = sign_vote(fourth, chain.chain_id, PREVOTE, 40, 0, None)  # a height nobody works on
            seen = len(node.p2p._seen)
            await channel.send(encode_consensus(far))
            await channel.send(encode_status(0))
            await wait_for(lambda: node.p2p.peer_height(fourth.public_key) == 0, what="the frames to be handled")
            assert far not in delivered and far not in relayed
            assert len(node.p2p._seen) >= seen  # and it was not remembered:
            node.driver.core  # (the node is still at height 0)
            from medivote.codec import tagged_hash

            assert tagged_hash("medivote/node/p2p/message", encode_consensus(far)) not in node.p2p._seen
            assert tagged_hash("medivote/node/p2p/message", encode_consensus(vote)) in node.p2p._seen
            assert node.failure is None and fourth.public_key in node.p2p.peers
        finally:
            await cluster.stop_all()

    run(scenario())


def test_the_memory_of_seen_messages_is_bounded(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path, chain=Chain(n=1))
        node = await cluster.start(0)
        try:
            limit = node.config.limits.seen_messages
            for i in range(limit + 50):
                node.p2p._mark_seen(i.to_bytes(32, "big"))
            assert len(node.p2p._seen) == limit
            assert (0).to_bytes(32, "big") not in node.p2p._seen  # the oldest went first
            assert (limit + 49).to_bytes(32, "big") in node.p2p._seen
        finally:
            await cluster.stop_all()

    run(scenario())


def test_held_messages_are_sent_again_to_a_peer_at_the_same_height(tmp_path):
    async def scenario():
        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain)
        fourth = chain.keys[3]
        try:
            for i in range(2):  # no quorum: the nodes hold their votes and can only repeat them
                await cluster.start(i)
            node = cluster.nodes[0]
            channel, _ = await dial(node, fourth, chain)
            await channel.send(encode_status(0))
            counts = {}
            deadline = asyncio.get_running_loop().time() + 5
            while max(counts.values(), default=0) < 3:
                assert asyncio.get_running_loop().time() < deadline, "nothing was sent again"
                frame = await asyncio.wait_for(channel.recv(), 5)
                if decode(frame)[0] in ("vote", "proposal"):
                    counts[frame] = counts.get(frame, 0) + 1
            assert node.height == 0

            # a peer that says it is at another height gets no repeats (it needs blocks, or nothing)
            await channel.send(encode_status(7))
            await wait_for(lambda: node.p2p.peer_height(fourth.public_key) == 7, what="the status to arrive")
            await asyncio.sleep(0.15)
            counts = {}
            for _ in range(6):
                await channel.send(encode_status(7))  # an honest peer is never silent for long
                try:
                    while True:
                        frame = await asyncio.wait_for(channel.recv(), 0.1)
                        if decode(frame)[0] in ("vote", "proposal"):
                            counts[frame] = counts.get(frame, 0) + 1
                except asyncio.TimeoutError:
                    pass
            assert max(counts.values(), default=0) <= 1
            assert fourth.public_key in node.p2p.peers

            # and a peer that says nothing at all for several status intervals is dropped
            await wait_for(lambda: fourth.public_key not in node.p2p.peers, what="the silent peer to be dropped")
            assert node.p2p.drops[-1] == (fourth.public_key, "silent for too long")
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_lost_connection_is_dialled_again(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        try:
            listener = await cluster.start(0)
            dialler = await cluster.start(1)
            await wait_for(lambda: len(listener.p2p.peers) == 1 and len(dialler.p2p.peers) == 1, what="a connection")
            for _ in range(3):
                first = listener.p2p._peers[dialler.public_key]
                listener.p2p._drop(first, "test")
                await wait_for(
                    lambda: listener.p2p._peers.get(dialler.public_key) not in (None, first)
                    and len(dialler.p2p.peers) == 1,
                    what="the dialler to come back",
                )
            assert not listener.p2p._peers[dialler.public_key].channel.is_initiator
        finally:
            await cluster.stop_all()

    run(scenario())


def test_two_nodes_that_dial_each_other_end_up_with_one_connection(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        try:
            a = await cluster.start(0)
            b = await cluster.start(1)  # b dials a; now make a dial b as well, again and again
            loop = asyncio.get_running_loop()
            target = PeerConfig("127.0.0.1", b.p2p_port, b.public_key)
            for _ in range(5):
                await a.p2p._dial(target)
                await asyncio.sleep(0.02)
            a.p2p._tasks.append(loop.create_task(a.p2p._dial_loop(target)))
            await asyncio.sleep(0.5)
            assert a.p2p.peers == (b.public_key,) and b.p2p.peers == (a.public_key,)
            lower = min(a, b, key=lambda n: n.public_key)
            higher = b if lower is a else a
            # both kept the connection that the node with the lower key dialled
            assert lower.p2p._peers[higher.public_key].channel.is_initiator
            assert not higher.p2p._peers[lower.public_key].channel.is_initiator
            first = (a.p2p._peers[b.public_key], b.p2p._peers[a.public_key])
            await asyncio.sleep(0.3)
            assert (a.p2p._peers[b.public_key], b.p2p._peers[a.public_key]) == first  # and it is stable
        finally:
            await cluster.stop_all()

    run(scenario())


def test_the_number_of_peers_is_limited(tmp_path):
    async def scenario():
        from medivote.node.config import Limits

        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain, limits=Limits(max_peers=1))
        try:
            node = await cluster.start(0)
            first, _ = await dial(node, chain.keys[1], chain)
            await wait_for(lambda: chain.keys[1].public_key in node.p2p.peers, what="the first peer")
            second, _ = await dial(node, chain.keys[2], chain)
            with pytest.raises(Exception):
                while True:
                    await asyncio.wait_for(second.recv(), 2)
            assert node.p2p.peers == (chain.keys[1].public_key,)
        finally:
            await cluster.stop_all()

    run(scenario())


def test_sending_again_never_overflows_a_small_queue_and_still_delivers_everything(tmp_path):
    """More held messages than the peer's queue takes: the peer keeps its connection and gets them all, in turns."""

    async def scenario():
        chain = Chain()
        quick = dataclasses.replace(FAST, gossip_interval_ms=25)
        cluster = Cluster(tmp_path, chain=chain, timeouts=quick, limits=Limits(peer_queue=4))
        third, fourth = chain.keys[2], chain.keys[3]
        watcher = None
        try:
            node = await cluster.start(0)  # one of four validators: it stays in round 0 of height 1
            # Another validator's votes for six rounds, put straight into the core (they did not
            # come by gossip, so nothing has been "seen" or passed on).  Two of four: still no quorum.
            for round_ in range(6):
                for step in (PREVOTE, PRECOMMIT):
                    node._handle(node.driver.on_message(sign_vote(third, chain.chain_id, step, 1, round_, None)))
            held = node.driver.core.messages()
            assert len(held) >= 12 and node.driver.core.round == 0
            watcher = await Watcher.connect(node, fourth, chain)
            await wait_for(lambda: all(message in watcher.seen for message in held), what="every held message, again")
            assert fourth.public_key in node.p2p.peers
            assert not [reason for key, reason in node.p2p.drops if key == fourth.public_key]
            assert node.driver.core.round == 0 and node.height == 0  # and all that without any progress to help
        finally:
            if watcher is not None:
                await watcher.close()
            await cluster.stop_all()

    run(scenario())


def test_a_vote_the_core_could_not_keep_yet_is_offered_again_until_it_is_kept(tmp_path):
    """The consensus core keeps a window of rounds.  A vote beyond it must not be forgotten as "seen"."""

    async def scenario():
        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain)
        third, fourth = chain.keys[2], chain.keys[3]
        try:
            node = await cluster.start(0)  # one of four validators: round 0 of height 1
            delivered = counting(node)
            core = node.driver.core
            channel, _ = await dial(node, fourth, chain)
            await wait_for(lambda: fourth.public_key in node.p2p.peers, what="the connection to be registered")
            far = DEFAULT_MAX_ROUND_LOOKAHEAD + 3
            near = sign_vote(fourth, chain.chain_id, PREVOTE, 1, 0, None)
            ahead = sign_vote(fourth, chain.chain_id, PREVOTE, 1, far, None)

            await channel.send(encode_consensus(near))
            await channel.send(encode_consensus(ahead))
            await wait_for(lambda: near in delivered and ahead in delivered, what="both votes to be delivered")
            assert near in core.messages() and ahead not in core.messages()  # the second was only a sighting

            # the same bytes again, nothing has changed: the kept vote is dropped unread, the other is offered again
            await channel.send(encode_consensus(near))
            await channel.send(encode_consensus(ahead))
            await wait_for(lambda: delivered.count(ahead) == 2, what="the vote that was not kept to be offered again")
            assert delivered.count(near) == 1 and ahead not in core.messages()

            # a second validator shows up in that round: two of four is enough for the core to move there
            node._handle(node.driver.on_message(sign_vote(third, chain.chain_id, PREVOTE, 1, far, None)))
            assert node.driver.core is core and core.round == far
            await channel.send(encode_consensus(ahead))
            await wait_for(lambda: ahead in core.messages(), what="the vote to be kept now that the core can")

            # and from then on these bytes are dropped unread like any other
            count = delivered.count(ahead)
            await channel.send(encode_consensus(ahead))
            await channel.send(encode_status(0))
            await wait_for(lambda: node.p2p.peer_height(fourth.public_key) == 0, what="the status behind it to arrive")
            assert delivered.count(ahead) == count
            assert not node.p2p.drops and node.failure is None
        finally:
            await cluster.stop_all()

    run(scenario())
