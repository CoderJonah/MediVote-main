"""Independent review of ``medivote.node.channel`` and ``medivote.node.p2p``: attacks, each with its test.

Tests whose docstring starts with FOUND failed before the fix that came with this file.
"""
import asyncio
import dataclasses

import pytest

from medivote.chain.commit import PREVOTE
from medivote.chain.consensus import sign_vote
from medivote.node.channel import (
    AEAD_TAG_BYTES,
    AUTH_BYTES,
    HELLO_BYTES,
    ChannelError,
    HandshakeError,
    memory_stream_pair,
    open_channel,
)
from medivote.node.config import Limits
from medivote.node.p2p import decode_message, encode_consensus, encode_status

from .test_chain_app import toy_key
from .test_node_support import CLIENTS, FAST, LOOPBACK, Chain, Cluster, wait_for

CHAIN = "review-p2p"
GENESIS = bytes(range(32, 64))
ALICE, BOB, MALLORY = toy_key("review-alice"), toy_key("review-bob"), toy_key("review-mallory")
EVERYONE = {ALICE.public_key, BOB.public_key, MALLORY.public_key}
# For tests with hand-made peers: nobody is dropped as silent or slow because the machine was busy for a moment.
CALM = dataclasses.replace(FAST, status_interval_ms=5000, block_request_ms=30_000)


def run(coro):
    return asyncio.run(coro)


def side(streams, key, initiator, **kwargs):
    kwargs.setdefault("chain_id", CHAIN)
    kwargs.setdefault("genesis_hash", GENESIS)
    kwargs.setdefault("allowed", EVERYONE)
    kwargs.setdefault("timeout_s", 2.0)
    return open_channel(streams[0], streams[1], key=key, initiator=initiator, **kwargs)


async def memory_pair(a_key=ALICE, b_key=BOB, a_initiator=True, b_initiator=False, **kwargs):
    a, b = memory_stream_pair()
    return await asyncio.gather(
        side(a, a_key, a_initiator, **kwargs), side(b, b_key, b_initiator, **kwargs), return_exceptions=True
    )


async def socket_pair(**kwargs):
    """Alice (who dialled) and Bob over a real loopback connection: ``(alice, bob, alice's stream writer, server)``."""
    accepted = asyncio.get_running_loop().create_future()

    async def on_connect(reader, writer):
        try:
            accepted.set_result(await side((reader, writer), BOB, False, **kwargs))
        except Exception as exc:  # noqa: BLE001 - handed to the test
            accepted.set_exception(exc)

    server = await asyncio.start_server(on_connect, host=LOOPBACK, port=0)
    reader, writer = await asyncio.open_connection(LOOPBACK, server.sockets[0].getsockname()[1])
    alice = await side((reader, writer), ALICE, True, **kwargs)
    return alice, await accepted, writer, server


async def dial(node, key, chain, record=None, **kwargs):
    """An authenticated connection to a running node, made by hand.  ``record`` collects the bytes sent."""
    reader, writer = await asyncio.open_connection(LOOPBACK, node.p2p_port)
    CLIENTS.append(writer)
    stream = writer if record is None else Recording(writer, record)
    channel = await open_channel(
        reader, stream, key=key, chain_id=chain.chain_id, genesis_hash=chain.genesis.hash(), initiator=True,
        allowed=lambda k: True, max_frame_bytes=node.p2p.max_frame_bytes, timeout_s=2.0, **kwargs,
    )
    return channel, reader, writer


class Recording:
    """A stream writer that keeps a copy of everything written through it."""

    def __init__(self, writer, record):
        self._writer, self._record = writer, record

    def write(self, data):
        self._record.append(bytes(data))
        self._writer.write(data)

    async def drain(self):
        await self._writer.drain()

    def close(self):
        self._writer.close()

    async def wait_closed(self):
        await self._writer.wait_closed()


async def chatter(channel, every=0.05):
    """What keeps a hand-made peer from being dropped as silent."""
    try:
        while True:
            await channel.send(encode_status(0))
            await asyncio.sleep(every)
    except ChannelError:
        pass


# == channel: closing ===============================================================================


def test_aborting_a_channel_whose_peer_does_not_read_releases_the_socket_at_once():
    """FOUND.  ``abort`` called ``writer.close()``, which first waits for buffered output to be taken.

    A peer that stopped reading therefore kept the connection (a file descriptor and the unsent frames) alive
    on the honest node for as long as it liked, after the node had "dropped" it; by connecting again and again
    an authenticated peer could use up the node's file descriptors.
    """

    async def scenario():
        alice, bob, alice_writer, server = await socket_pair()
        try:
            alice_writer.transport.pause_reading()  # Alice never reads again
            transport = bob._writer.transport
            sock = transport.get_extra_info("socket")
            assert sock.fileno() != -1
            stuck = False
            for _ in range(64):  # until the kernel takes no more and a frame is left in the transport
                try:
                    await asyncio.wait_for(bob.send(bytes(1024 * 1024)), 0.2)
                except asyncio.TimeoutError:
                    stuck = True
                    break
            assert stuck and transport.get_write_buffer_size() > 0
            bob.abort()
            for _ in range(5):
                await asyncio.sleep(0)
            assert transport.get_write_buffer_size() == 0  # the unsent frames are gone
            assert sock.fileno() == -1  # and so is the socket
            with pytest.raises(ChannelError):
                await bob.send(b"x")
        finally:
            alice.abort()
            server.close()

    run(scenario())


def test_a_failed_channel_whose_peer_does_not_read_releases_the_socket_at_once():
    """FOUND.  The same after a frame that does not authenticate: the transport was closed politely."""

    async def scenario():
        alice, bob, alice_writer, server = await socket_pair()
        try:
            transport = bob._writer.transport
            sock = transport.get_extra_info("socket")
            alice_writer.transport.pause_reading()
            for _ in range(64):
                try:
                    await asyncio.wait_for(bob.send(bytes(1024 * 1024)), 0.2)
                except asyncio.TimeoutError:
                    break
            assert transport.get_write_buffer_size() > 0
            alice_writer.write((AEAD_TAG_BYTES + 4).to_bytes(4, "big") + bytes(AEAD_TAG_BYTES + 4))  # no valid tag
            with pytest.raises(ChannelError, match="did not authenticate"):
                await asyncio.wait_for(bob.recv(), 2)
            for _ in range(5):
                await asyncio.sleep(0)
            assert transport.get_write_buffer_size() == 0 and sock.fileno() == -1
        finally:
            alice.abort()
            server.close()

    run(scenario())


def test_close_returns_in_bounded_time_when_the_peer_does_not_read():
    """FOUND.  ``close`` awaited ``wait_closed`` without a limit: a peer that did not read held it for ever."""

    async def scenario():
        alice, bob, alice_writer, server = await socket_pair()
        try:
            alice_writer.transport.pause_reading()
            sock = bob._writer.transport.get_extra_info("socket")
            for _ in range(64):
                try:
                    await asyncio.wait_for(bob.send(bytes(1024 * 1024)), 0.2)
                except asyncio.TimeoutError:
                    break
            await asyncio.wait_for(bob.close(), 5)
            await asyncio.sleep(0)
            assert bob.closed and sock.fileno() == -1
        finally:
            alice.abort()
            server.close()

    run(scenario())


def test_a_receive_that_was_waiting_when_the_channel_was_closed_returns_nothing():
    """FOUND.  Close is final: a frame that arrives after ``abort`` must not come out of a waiting ``recv``."""

    async def scenario():
        alice, bob = await memory_pair()
        waiting = asyncio.ensure_future(alice.recv())
        await asyncio.sleep(0)
        alice.abort()
        await bob.send(b"too late")  # an in-memory stream still carries it to Alice's reader
        with pytest.raises(ChannelError):
            await asyncio.wait_for(waiting, 2)
        with pytest.raises(ChannelError):
            await alice.recv()

    run(scenario())


def test_a_send_that_is_given_up_while_the_peer_is_slow_leaves_the_stream_in_step():
    """Cancellation in the middle of sending: the frame is either on its way whole or the channel is dead.

    A sender that stops waiting (as ``p2p`` does after its time limit) has not torn a frame: when the peer
    reads again, every frame sent before and after arrives whole, in order, and authenticates.
    """

    async def scenario():
        alice, bob, alice_writer, server = await socket_pair()
        try:
            alice_writer.transport.pause_reading()
            sent = []
            for i in range(64):
                body = bytes([i]) * (1024 * 1024)
                try:
                    sent.append(body)
                    await asyncio.wait_for(bob.send(body), 0.2)
                except asyncio.TimeoutError:
                    break
            assert not bob.closed
            alice_writer.transport.resume_reading()

            async def read_all():
                return [await asyncio.wait_for(alice.recv(), 10) for _ in range(len(sent) + 1)]

            reading = asyncio.ensure_future(read_all())
            await asyncio.wait_for(bob.send(b"after"), 10)
            assert await reading == sent + [b"after"]
        finally:
            alice.abort()
            bob.abort()
            server.close()

    run(scenario())


def test_nonces_do_not_repeat_across_directions_or_frames_on_a_real_connection():
    """What is on the wire: no two sealed frames of a connection are equal, though every plaintext is the same,
    and what one side sent cannot be read by its sender (a frame turned back does not authenticate)."""

    async def scenario():
        (ra, wa), (rb, wb) = memory_stream_pair()
        from_alice, from_bob = [], []
        alice, bob = await asyncio.gather(
            side((ra, Recording(wa, from_alice)), ALICE, True), side((rb, Recording(wb, from_bob)), BOB, False)
        )
        del from_alice[:2], from_bob[:2]  # the hello and the authentication
        for _ in range(20):
            await alice.send(b"same")
            await bob.send(b"same")
            assert await bob.recv() == b"same" and await alice.recv() == b"same"
        assert len(set(from_alice) | set(from_bob)) == 40
        wb.write(from_alice[0])  # Alice's first frame, sent back to her as if Bob had sent it
        with pytest.raises(ChannelError, match="did not authenticate"):
            await alice.recv()
        with pytest.raises(ChannelError):
            await alice.send(b"more")  # and that was final

    run(scenario())


# == channel: the handshake =========================================================================

SMALL_ORDER = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # p - 1
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # p: not canonical, means 0
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # p + 1: not canonical, means 1
]


@pytest.mark.parametrize("high_bit", [False, True])
@pytest.mark.parametrize("point", SMALL_ORDER)
@pytest.mark.parametrize("initiator", [True, False])
def test_every_small_order_point_and_its_other_encodings_is_refused(point, high_bit, initiator):
    """All seven low-order u-coordinates, each also with the ignored top bit set: 14 encodings, both roles."""

    async def scenario():
        raw = bytearray.fromhex(point)
        if high_bit:
            raw[31] |= 0x80
        (reader, writer), (peer_reader, peer_writer) = memory_stream_pair()
        peer_writer.write(b"MVN1\x01" + bytes(raw) + bytes(32))
        with pytest.raises(HandshakeError, match="all-zero"):
            await side((reader, writer), ALICE, initiator)
        sent = await peer_reader.read(-1)  # the stream was closed, and nothing was sealed under such a secret
        assert len(sent) == HELLO_BYTES

    run(scenario())


@pytest.mark.parametrize("both", [True, False])
def test_two_diallers_or_two_listeners_do_not_get_a_channel(both):
    async def scenario():
        a, b = await memory_pair(a_initiator=both, b_initiator=both)
        assert isinstance(a, HandshakeError) and isinstance(b, HandshakeError)

    run(scenario())


def test_a_node_between_two_others_cannot_make_one_take_it_for_the_other():
    """Unknown key share.  Mallory, an allowed node, sits between Alice (dialling Bob) and Bob.

    She runs her own honest handshake with Bob and tries to finish Alice's handshake with what Bob gave her.
    Alice ends with no channel (never with one she believes is Bob's), and Bob's channel is with Mallory.
    """

    async def scenario():
        (ra, wa), (rma, wma) = memory_stream_pair()  # Alice <-> Mallory
        (rb, wb), (rmb, wmb) = memory_stream_pair()  # Bob <-> Mallory
        alice = asyncio.ensure_future(side((ra, wa), ALICE, True, expected=BOB.public_key, timeout_s=1.0))
        bob = asyncio.ensure_future(side((rb, wb), BOB, False))
        to_bob = await side((rmb, wmb), MALLORY, True)  # Mallory's own channel to Bob
        bob_channel = await bob
        assert bob_channel.peer_key == MALLORY.public_key  # Bob knows whom he talks to
        # towards Alice, Mallory answers as responder under her own name: Alice wanted Bob
        to_alice = await asyncio.gather(side((rma, wma), MALLORY, False), return_exceptions=True)
        result = (await asyncio.gather(alice, return_exceptions=True))[0]
        assert isinstance(result, HandshakeError) and "not the node that was dialled" in str(result)
        if not isinstance(to_alice[0], HandshakeError):  # Mallory saw who dialled; she has nothing to read from
            with pytest.raises(ChannelError):
                await asyncio.wait_for(to_alice[0].recv(), 2)
        # nor can she pass Bob's frames on to Alice as if the two had a channel: other keys on each side
        await bob_channel.send(b"for mallory only")
        assert await to_bob.recv() == b"for mallory only"
        await to_bob.close()

    run(scenario())


def test_a_recorded_handshake_played_again_gets_nowhere():
    """Everything Alice sent in a successful handshake, sent again to a fresh Bob: refused, in either role."""

    async def scenario():
        (ra, wa), (rb, wb) = memory_stream_pair()
        record = []
        a, b = await asyncio.gather(side((ra, Recording(wa, record)), ALICE, True), side((rb, wb), BOB, False))
        assert a.peer_key == BOB.public_key
        played = b"".join(record)
        assert len(played) == HELLO_BYTES + 4 + AUTH_BYTES + AEAD_TAG_BYTES
        for initiator in (False, True):
            (reader, writer), (_, peer_writer) = memory_stream_pair()
            peer_writer.write(played)
            with pytest.raises(HandshakeError):
                await side((reader, writer), BOB, initiator)

    run(scenario())


def test_a_key_of_this_chain_is_of_no_use_on_another_chain_or_genesis():
    """The same validator key on two chains: a handshake between the two never completes, whoever dials."""

    async def scenario():
        for change in ({"chain_id": "another"}, {"genesis_hash": bytes(32)}):
            a, b = memory_stream_pair()
            got = await asyncio.gather(
                side(a, ALICE, True), side(b, BOB, False, **change), return_exceptions=True
            )
            assert all(isinstance(item, HandshakeError) for item in got)

    run(scenario())


@pytest.mark.parametrize("cut", [0, 1, 4, 5, 37, 68])
def test_a_truncated_hello_is_refused(cut):
    async def scenario():
        (reader, writer), (peer_reader, peer_writer) = memory_stream_pair()
        hello = b"MVN1\x01" + bytes([9]) * 64
        peer_writer.write(hello[:cut])
        peer_writer.close()
        with pytest.raises(HandshakeError):
            await side((reader, writer), ALICE, False)

    run(scenario())


@pytest.mark.parametrize("version", [0, 2, 255])
def test_no_other_version_is_spoken(version):
    async def scenario():
        (reader, writer), (_, peer_writer) = memory_stream_pair()
        peer_writer.write(b"MVN1" + bytes([version]) + bytes([9]) * 64)
        with pytest.raises(HandshakeError, match="version"):
            await side((reader, writer), ALICE, False)

    run(scenario())


# == p2p: a running node ============================================================================


def flood_votes(key, chain, count):
    """``count`` different votes, each properly signed by ``key``: every one of them is passed on."""
    return [encode_consensus(sign_vote(key, chain.chain_id, PREVOTE, 1, r, None)) for r in range(count)]


def test_a_flood_from_one_validator_does_not_cost_another_validator_its_connection(tmp_path):
    """FOUND.  Passing a message on used ``_send``, which disconnects a peer whose queue is full.

    One validator that sent valid messages faster than another could take them therefore made the honest
    node disconnect that other, innocent validator.  Now what is passed on takes at most half of a peer's
    queue and is otherwise left out for that peer (consensus messages are sent again periodically).
    """

    async def scenario():
        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain, limits=Limits(peer_queue=8), timeouts=CALM)
        flooder, innocent = chain.keys[3], chain.keys[2]
        tasks = []
        try:
            node = await cluster.start(0)
            slow, _, _ = await dial(node, innocent, chain)
            loud, _, _ = await dial(node, flooder, chain)
            tasks = [asyncio.ensure_future(chatter(slow)), asyncio.ensure_future(chatter(loud))]
            await wait_for(lambda: len(node.p2p.peers) == 2, what="both connections to be registered")

            # The innocent peer's window is closed for a moment (far shorter than the time limit for a frame).
            peer = node.p2p._peers[innocent.public_key]
            window = asyncio.Event()
            real_send = peer.channel.send

            async def held(frame):
                await window.wait()
                await real_send(frame)

            peer.channel.send = held
            frames = flood_votes(flooder, chain, 40)
            tasks.pop().cancel()  # (the flooder's small talk would overwrite the marker below)
            for frame in frames:
                await loud.send(frame)
            await marker(node, loud, flooder, 7)
            assert innocent.public_key in node.p2p.peers, node.p2p.drops
            assert not [reason for key, reason in node.p2p.drops if key == innocent.public_key]
            assert peer.queue.qsize() <= 8

            # the window opens again: the peer is still served, and gets the node's own messages
            window.set()
            got = []
            while len(got) < 3:
                kind, content = decode_message(await asyncio.wait_for(slow.recv(), 2), max_bytes=10**7, max_block_bytes=10**7)
                got.append(kind)
            assert "vote" in got or "status" in got
            assert node.failure is None
        finally:
            for task in tasks:
                task.cancel()
            await cluster.stop_all()

    run(scenario())


def handled_frames(node):
    """The set of frames the node has finished handling (its ``_on_frame`` is wrapped once)."""
    if not hasattr(node, "review_handled"):
        node.review_handled = set()
        real = node.p2p._on_frame

        def on_frame(peer, frame):
            try:
                return real(peer, frame)
            finally:
                node.review_handled.add(frame)

        node.p2p._on_frame = on_frame
    return node.review_handled


async def marker(node, channel, key, value, or_dropped=False):
    """Send a frame like no other and wait until the node has handled it (and so everything sent before).

    (A request for a block far away, which is answered with "I do not have it".  A status would do, but one
    above the node's height also sets the node asking this peer for blocks, which resets the height it reported.)
    """
    from medivote.node.p2p import encode_block_request

    handled, frame = handled_frames(node), encode_block_request(10**9 + value)
    try:
        await channel.send(frame)
    except ChannelError:
        if not or_dropped:
            raise
    await wait_for(
        lambda: frame in handled or (or_dropped and key.public_key not in node.p2p.peers),
        what="the frames to be handled",
    )


def test_a_transaction_that_was_refused_once_is_taken_when_it_comes_again_and_is_valid(tmp_path):
    """FOUND.  A transaction frame was remembered as handled *before* the mempool was asked.

    One that was refused (its turn had not come, or the mempool was full) was then ignored for as long as the
    memory of seen frames held it, from every peer: showing a transaction to the honest nodes too early was
    enough to keep it out of their mempools.  The driver itself forgets a refusal with every block.
    """

    async def scenario():
        from medivote.node.p2p import encode_tx

        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain)
        outsider = chain.keys[3]
        try:
            for i in range(3):
                await cluster.start(i)
            node = cluster.nodes[0]
            channel, _, _ = await dial(node, outsider, chain)
            await wait_for(lambda: outsider.public_key in node.p2p.peers, what="the connection to be registered")
            first, second = chain.kv("k", "one", 0), chain.kv("k", "two", 1)
            pool = node.driver.mempool

            await channel.send(encode_tx(second))  # too early: its nonce is not due
            await marker(node, channel, outsider, 1)
            assert second.tx_id not in pool and not pool.was_committed(second.tx_id)

            node.submit_tx(first)
            await wait_for(lambda: pool.was_committed(first.tx_id), what="the first transaction to be in a block")
            await asyncio.sleep(0.1)  # (a block interval: the driver's own memory of refusals is gone)
            await channel.send(encode_tx(second))  # exactly the same bytes, now valid
            await marker(node, channel, outsider, 2)
            assert second.tx_id in pool or pool.was_committed(second.tx_id)
            await wait_for(lambda: cluster.nodes[1].driver.mempool.was_committed(second.tx_id), what="it to be in a block")
            assert node.failure is None
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_transaction_the_mempool_did_not_newly_take_is_not_passed_on(tmp_path):
    """FOUND.  ``submit_tx`` also returns quietly for what is queued already; that was passed on all the same.

    (For instance the same statement under another signature: each new signature of one transaction
    would have crossed the whole network.)  Shown here with a driver that ignores a transaction quietly.
    """

    async def scenario():
        from medivote.node.p2p import encode_tx

        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain, timeouts=CALM)
        sender, listener = chain.keys[3], chain.keys[2]
        try:
            node = await cluster.start(0)
            channel, _, _ = await dial(node, sender, chain)
            other, _, _ = await dial(node, listener, chain)
            await wait_for(lambda: len(node.p2p.peers) == 2, what="both connections to be registered")
            ignored, taken = chain.bump("a", 1), chain.bump("b", 1)
            real = node.driver.submit_tx
            node.driver.submit_tx = lambda tx: None if tx == ignored else real(tx)
            await channel.send(encode_tx(ignored))
            await channel.send(encode_tx(taken))
            await marker(node, channel, sender, 1)
            got = []
            while taken not in got:
                kind, content = decode_message(await asyncio.wait_for(other.recv(), 2), max_bytes=10**7, max_block_bytes=10**7)
                if kind == "tx":
                    got.append(content)
            assert got == [taken]
        finally:
            await cluster.stop_all()

    run(scenario())


# == p2p: who is who ================================================================================


def test_nobody_without_the_key_can_take_over_or_knock_out_a_validators_connection(tmp_path):
    """A recorded handshake played again, and a claim to a validator's key without its signature: both are
    refused, and the validator's real connection is untouched.  Its own second connection replaces the first."""

    async def scenario():
        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain, timeouts=CALM)
        validator = chain.keys[3]
        tasks = []
        try:
            node = await cluster.start(0)
            record = []
            channel, _, _ = await dial(node, validator, chain, record=record)
            tasks.append(asyncio.ensure_future(chatter(channel)))
            await wait_for(lambda: validator.public_key in node.p2p.peers, what="the connection to be registered")
            registered = node.p2p._peers[validator.public_key]
            assert node.p2p._remote_address(registered.channel._writer) == LOOPBACK  # what the handshake limit goes by

            # the recorded hello and authentication, sent again on a new connection
            refused = node.p2p.refused
            reader, writer = await asyncio.open_connection(LOOPBACK, node.p2p_port)
            CLIENTS.append(writer)
            writer.write(b"".join(record[:2]))
            answer = await asyncio.wait_for(reader.read(-1), 5)  # the node's hello and its own proof, then the door
            assert len(answer) == HELLO_BYTES + 4 + AUTH_BYTES + AEAD_TAG_BYTES
            await wait_for(lambda: node.p2p.refused == refused + 1, what="the replay to be refused")

            # a key that is not on the list: the dialler's side completes (the node proves itself first), the
            # node's side does not, and the first thing the stranger reads is the end of the connection
            stranger, _, _ = await dial(node, chain.outsider, chain)
            with pytest.raises(ChannelError):
                await asyncio.wait_for(stranger.recv(), 2)
            await wait_for(lambda: node.p2p.refused == refused + 2, what="the stranger to be refused")
            assert node.p2p._peers.get(validator.public_key) is registered and not registered.closed
            assert not node.p2p.drops

            # the validator itself dials again: the newer connection replaces the older one
            again, _, _ = await dial(node, validator, chain)
            tasks.append(asyncio.ensure_future(chatter(again)))
            await wait_for(lambda: registered.closed, what="the older connection to be given up")
            assert node.p2p.drops[-1] == (validator.public_key, "replaced by a newer connection")
            assert node.p2p.peers == (validator.public_key,)
            with pytest.raises(ChannelError):
                while True:
                    await asyncio.wait_for(channel.recv(), 2)
            await marker(node, again, validator, 5)
        finally:
            for task in tasks:
                task.cancel()
            await cluster.stop_all()

    run(scenario())


def test_a_vote_counts_for_its_signer_whoever_passes_it_on_and_a_forged_one_costs_the_sender_its_connection(tmp_path):
    async def scenario():
        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain, timeouts=CALM)
        signer, carrier = chain.keys[3], chain.keys[2]
        tasks = []
        try:
            node = await cluster.start(0)
            delivered = []
            real = node.driver.on_message
            node.driver.on_message = lambda message: (delivered.append(message), real(message))[1]
            channel, _, _ = await dial(node, carrier, chain)
            await wait_for(lambda: carrier.public_key in node.p2p.peers, what="the connection to be registered")

            vote = sign_vote(signer, chain.chain_id, PREVOTE, 1, 0, None)
            await channel.send(encode_consensus(vote))
            await marker(node, channel, carrier, 1)
            assert delivered == [vote] and delivered[0].validator == signer.public_key  # not the carrier's vote

            # the carrier's signature under the signer's name, and a vote by a key that is no validator
            forged = dataclasses.replace(vote, round=1, signature=sign_vote(carrier, chain.chain_id, PREVOTE, 1, 1, None).signature)
            await channel.send(encode_consensus(forged))
            await wait_for(lambda: carrier.public_key not in node.p2p.peers, what="the forger to be disconnected")
            assert "bad message" in node.p2p.drops[-1][1]
            channel, _, _ = await dial(node, carrier, chain)
            await wait_for(lambda: carrier.public_key in node.p2p.peers, what="the connection to be registered")
            await channel.send(encode_consensus(sign_vote(chain.outsider, chain.chain_id, PREVOTE, 1, 0, None)))
            await wait_for(lambda: carrier.public_key not in node.p2p.peers, what="the sender to be disconnected")
            assert delivered == [vote] and node.failure is None
        finally:
            for task in tasks:
                task.cancel()
            await cluster.stop_all()

    run(scenario())


def test_a_peer_that_accepts_and_hangs_up_at_once_is_dialled_with_backoff_too(tmp_path):
    """FOUND.  The dialler's handshake is complete before the other side has accepted it, so ``_dial`` counted a
    connection that the peer closed at once as a success and dialled again after the *shortest* delay, for ever."""

    async def scenario():
        from medivote.node.config import PeerConfig

        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain)
        fickle = chain.keys[3]
        dials = []

        async def on_connect(reader, writer):
            dials.append(asyncio.get_running_loop().time())
            try:
                channel = await open_channel(
                    reader, writer, key=fickle, chain_id=chain.chain_id, genesis_hash=chain.genesis.hash(),
                    initiator=False, allowed=lambda k: True, timeout_s=2.0,
                )
                channel.abort()
            except ChannelError:
                pass

        server = await asyncio.start_server(on_connect, host=LOOPBACK, port=0)
        try:
            port = server.sockets[0].getsockname()[1]
            await cluster.start(0, peers=(PeerConfig(LOOPBACK, port, fickle.public_key),))  # 50 ms to 400 ms between dials
            await wait_for(lambda: dials, what="the first dial")
            await asyncio.sleep(1.5)
            assert 2 <= len(dials) <= 9, len(dials)  # 50, 100, 200, 400, 400 ... (each up to a quarter longer)
        finally:
            server.close()
            await cluster.stop_all()

    run(scenario())


async def serve_blocks(channel, answers):
    """A hand-made peer that claims to be ahead and answers block requests from ``answers`` (height -> frame)."""
    try:
        await channel.send(encode_status(max(answers)))
        while True:
            kind, content = decode_message(await channel.recv(), max_bytes=10**7, max_block_bytes=10**7)
            if kind == "block_request" and content in answers:
                await channel.send(answers[content])
            await channel.send(encode_status(max(answers)))
    except ChannelError:
        pass


@pytest.mark.parametrize("tamper", ["extra_tx", "no_txs", "other_commit"])
def test_a_final_block_with_another_body_costs_the_sender_its_connection_and_not_the_node_its_life(tmp_path, tamper):
    """A block's hash is its header's hash, and a commit finalises that hash.  A peer that answers a request
    with the real header and commit around another body must be disconnected; the node must carry on."""

    async def scenario():
        from medivote.chain.block import Block
        from medivote.node.p2p import encode_block_response

        chain = Chain()
        makers = Cluster(tmp_path / "makers", chain=chain)
        alone = Cluster(tmp_path / "alone", chain=chain, timeouts=CALM)
        liar = chain.keys[2]
        tasks = []
        try:
            for i in range(3):
                await makers.start(i)
            source = makers.nodes[0]
            source.submit_tx(chain.bump("a", 1))
            store = source.driver.store

            def with_txs():
                return [h for h in range(1, source.height) if store.get_block(h).txs]  # (and a block after it)

            await wait_for(lambda: source.height >= 3 and with_txs(), what="a block with a transaction")
            height = with_txs()[0]
            real = {h: (store.get_block(h), store.get_commit(h)) for h in range(1, height + 1)}
            block, commit = real[height]
            if tamper == "extra_tx":
                bad = (Block(block.header, block.txs + (chain.bump("z", 1),), block.last_commit), commit)
            elif tamper == "no_txs":
                bad = (Block(block.header, (), block.last_commit), commit)
            else:
                bad = (block, real[height - 1][1] if height > 1 else store.get_commit(height + 1))
            answers = {h: encode_block_response(*real[h]) for h in real}
            answers[height] = encode_block_response(*bad)
            for name in list(makers.nodes):
                await makers.stop(name)

            node = await alone.start(3, peers=())
            channel, _, _ = await dial(node, liar, chain)
            tasks.append(asyncio.ensure_future(serve_blocks(channel, answers)))
            await wait_for(lambda: liar.public_key not in node.p2p.peers and node.p2p.drops, what="the liar to be dropped")
            assert node.failure is None, node.failure
            assert "not valid" in node.p2p.drops[-1][1], node.p2p.drops
            assert node.height == height - 1 and node.driver.halted is None

            # and the real block is still taken afterwards, from an honest peer
            answers[height] = encode_block_response(*real[height])
            channel, _, _ = await dial(node, chain.keys[1], chain)
            tasks.append(asyncio.ensure_future(serve_blocks(channel, answers)))
            await wait_for(lambda: node.height == height, what="the real block to be taken")
            assert node.failure is None
        finally:
            for task in tasks:
                task.cancel()
            await makers.stop_all()
            await alone.stop_all()

    run(scenario())


class Addressed:
    """An in-memory stream writer that says which address its connection comes from."""

    def __init__(self, writer, address):
        self._writer, self._address = writer, address

    def get_extra_info(self, name, default=None):
        return (self._address, 40000) if name == "peername" else default

    def write(self, data):
        self._writer.write(data)

    async def drain(self):
        await self._writer.drain()

    def close(self):
        self._writer.close()

    async def wait_closed(self):
        await self._writer.wait_closed()


def test_unfinished_handshakes_from_one_address_do_not_shut_out_a_validator_at_another(tmp_path):
    """FOUND.  One limit (``max_peers``) covered all unfinished inbound handshakes, whoever opened them.

    Whoever kept that many silent connections open (renewing them when the time limit closed them) had every
    validator that dialled the node turned away at the door, without holding any key.  Now one address gets
    at most ``max_peers`` unfinished handshakes and all addresses together ``HANDSHAKE_ADDRESSES`` times that.
    """

    async def scenario():
        from medivote.node import p2p as p2p_module

        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain, limits=Limits(max_peers=4))
        validator = chain.keys[3]
        silent = []
        try:
            node = await cluster.start(0)
            p2p = node.p2p

            async def knock(address):
                (reader, writer), (peer_reader, peer_writer) = memory_stream_pair()
                task = asyncio.ensure_future(p2p._accept(reader, Addressed(writer, address)))
                await asyncio.sleep(0)
                return task, peer_reader, peer_writer

            for _ in range(7):  # more than the node lets one address have
                silent.append(await knock("192.0.2.1"))
            assert p2p._handshakes == 4
            assert sum(1 for task, _, _ in silent if task.done()) == 3  # the rest were turned away at the door

            accept, peer_reader, peer_writer = await knock("192.0.2.77")
            channel = await open_channel(
                peer_reader, peer_writer, key=validator, chain_id=chain.chain_id, genesis_hash=chain.genesis.hash(),
                initiator=True, allowed=lambda k: True, expected=node.public_key, timeout_s=2.0,
            )
            await accept
            assert validator.public_key in p2p.peers and not channel.closed

            # and all addresses together are limited too
            assert p2p_module.HANDSHAKE_ADDRESSES == 4
            for i in range(40):
                silent.append(await knock(f"198.51.100.{i}"))
            assert p2p._handshakes == 4 * 4
            for _, _, writer in silent:
                writer.close()  # the strangers hang up: every slot is free again
            await asyncio.gather(*(task for task, _, _ in silent))
            assert p2p._handshakes == 0 and not p2p._handshakes_from
        finally:
            for _, _, writer in silent:
                writer.close()
            await cluster.stop_all()

    run(scenario())


def test_nothing_a_single_validator_signs_stops_an_honest_node(tmp_path):
    """One validator sends everything it is able to sign: votes for any round and value, in pairs that
    contradict each other, and (in the rounds it proposes) blocks that are well formed but wrong in every
    way.  The node may disconnect it; the node must not fail, and must still serve another peer."""

    async def scenario():
        from medivote.chain.block import Block, compute_tx_root
        from medivote.chain.commit import PRECOMMIT
        from medivote.chain.consensus import sign_proposal
        from medivote.chain.consensus.messages import MAX_ROUND

        chain = Chain()
        cluster = Cluster(tmp_path, chain=chain, timeouts=CALM)
        rogue_key, witness_key = chain.keys[3], chain.keys[2]
        tasks = []
        try:
            node = await cluster.start(0)
            witness, _, _ = await dial(node, witness_key, chain)
            tasks.append(asyncio.ensure_future(chatter(witness, every=0.2)))
            my_rounds = {
                h: [r for r in range(0, 12) if chain.validators.proposer(h, r) == rogue_key.public_key][:2] for h in (1, 2)
            }
            good = Block.decode(node.driver.make_value(1, 0), 10**7)
            header = good.header
            extra = (chain.bump("q", 1), chain.kv("k", "v", 5))  # the second has a nonce that is not due
            blocks = [
                good,
                Block(dataclasses.replace(header, height=2), good.txs, good.last_commit),
                Block(dataclasses.replace(header, height=7), good.txs, good.last_commit),
                Block(dataclasses.replace(header, prev_hash=bytes(32)), good.txs, good.last_commit),
                Block(dataclasses.replace(header, time_ms=header.time_ms + 10**12), good.txs, good.last_commit),
                Block(dataclasses.replace(header, time_ms=0), good.txs, good.last_commit),
                Block(dataclasses.replace(header, state_root=bytes(32)), good.txs, good.last_commit),
                Block(dataclasses.replace(header, validators_hash=bytes(32)), good.txs, good.last_commit),
                Block(dataclasses.replace(header, proposer=rogue_key.public_key), good.txs, good.last_commit),
                Block(dataclasses.replace(header, tx_root=compute_tx_root(extra)), extra, good.last_commit),
                Block(dataclasses.replace(header, chain_id="another"), good.txs, good.last_commit),
            ]
            frames = []
            for height in (1, 2):
                for step in (PREVOTE, PRECOMMIT):
                    for round_ in (0, 1, 2, 3, 50, 2**30, MAX_ROUND):
                        for value in (None, bytes(32), b"\xff" * 32, good.hash()):
                            frames.append(encode_consensus(sign_vote(rogue_key, chain.chain_id, step, height, round_, value)))
                for round_ in my_rounds[height]:
                    for block in blocks:
                        for valid_round in {-1, 0, round_ - 1} - {round_}:
                            if valid_round >= round_:
                                continue
                            frames.append(
                                encode_consensus(
                                    sign_proposal(rogue_key, chain.chain_id, height, round_, block.encode(), block.hash(), valid_round)
                                )
                            )
            assert len(frames) > 150 and my_rounds[1] and my_rounds[2]

            channel = None
            reasons = set()
            for count, frame in enumerate(frames):
                if channel is None or rogue_key.public_key not in node.p2p.peers:
                    channel, _, _ = await dial(node, rogue_key, chain)
                    await wait_for(lambda: rogue_key.public_key in node.p2p.peers, what="the connection to be registered")
                try:
                    await channel.send(frame)
                except ChannelError:
                    continue
                await marker(node, channel, rogue_key, 1000 + count, or_dropped=True)
                assert node.failure is None, (count, node.failure)
            assert node.failure is None and node.driver.halted is None
            assert not [reason for key, reason in node.p2p.drops if "internal error" in reason], node.p2p.drops
            reasons.update(reason for key, reason in node.p2p.drops)
            assert witness_key.public_key in node.p2p.peers  # the bystander was never disconnected
            await marker(node, witness, witness_key, 77)
            assert reasons <= {"bad message: a consensus message that no validator signed, or not the round's proposer"}, reasons
        finally:
            for task in tasks:
                task.cancel()
            await cluster.stop_all()

    run(scenario())


# == p2p: the decoder ===============================================================================

JUNK = [None, True, False, 0, -1, 1, 2**53, 2**70, "", "00", "zz", "A" * 64, "0" * 63, [], [1], {}, {"a": 1}]


def mutations(value, path=()):
    """For every place in a JSON value: ``(path, value with that place replaced by junk, removed or doubled)``."""
    from copy import deepcopy

    def put(new, remove=False):
        root = deepcopy(top[0])
        if not path:
            return new
        target = root
        for step in path[:-1]:
            target = target[step]
        if remove:
            del target[path[-1]]
        else:
            target[path[-1]] = new
        return root

    for junk in JUNK:
        if junk != value or type(junk) is not type(value):
            yield path, put(junk)
    if path:
        yield path, put(None, remove=True)
    if isinstance(value, dict):
        yield path, put({**value, "extra": 0})
        for key in value:
            yield from mutations(value[key], path + (key,))
    elif isinstance(value, list):
        yield path, put(value + value[:1] if value else [0])
        for index in range(min(len(value), 3)):
            yield from mutations(value[index], path + (index,))


top = [None]


def test_no_shape_of_message_makes_the_decoder_raise_anything_but_its_own_error():
    """Every field of every kind of message replaced by junk of every JSON type, removed, or joined by another:
    ``decode_message`` returns a message or raises ``P2PError``, never anything else, and never the same message
    from other bytes (the encoding of what it returns is the frame it was given)."""
    from medivote.chain.consensus import sign_proposal
    import json

    from medivote.codec import canonical_loads
    from medivote.node.p2p import (
        P2PError,
        encode_block_request,
        encode_block_response,
        encode_tx,
    )

    from .test_chain_app import Toy

    toy = Toy()
    (first, first_commit), (second, second_commit) = toy.chain(toy.app(), [[toy.bump("a", 1)], [toy.kv("k", "v", 0)]])
    proposer = next(k for k in toy.keys if k.public_key == toy.validators.proposer(2, 0))
    frames = [
        encode_consensus(sign_proposal(proposer, toy.chain_id, 2, 0, second.encode(), second.hash())),
        encode_consensus(sign_vote(toy.keys[0], toy.chain_id, PREVOTE, 2, 1, second.hash())),
        encode_consensus(sign_vote(toy.keys[0], toy.chain_id, PREVOTE, 2, 1, None)),
        encode_tx(toy.kv("k", "v", 0)),
        encode_tx(toy.bump("a", 1)),
        encode_status(3),
        encode_block_request(3),
        encode_block_response(second, second_commit),
        encode_block_response(None, None),
    ]
    tried = accepted = 0
    for frame in frames:
        kind, _ = decode_message(frame, max_bytes=10**7, max_block_bytes=10**7)
        top[0] = canonical_loads(frame, max_bytes=10**7)
        for path, changed in mutations(top[0]):
            # (written out here, not with canonical_bytes: that refuses some of the junk itself)
            data = json.dumps(changed, sort_keys=True, separators=(",", ":")).encode()
            tried += 1
            try:
                got_kind, content = decode_message(data, max_bytes=10**7, max_block_bytes=10**7)
            except P2PError:
                continue
            accepted += 1
            # what was accepted is a message whose one encoding is exactly these bytes
            if got_kind in ("proposal", "vote"):
                again = encode_consensus(content)
            elif got_kind == "tx":
                again = encode_tx(content)
            elif got_kind == "status":
                again = encode_status(content)
            elif got_kind == "block_request":
                again = encode_block_request(content)
            else:
                again = encode_block_response(*(content or (None, None)))
            assert again == data, (path, data[:120])
    assert tried > 1500 and accepted < tried // 4, (tried, accepted)
    # the same for bytes that are not canonical JSON at all
    for data in (b"", b"{", b"[]", b"null", b"1", b'"vote"', b'{"type":"vote","vote":{}} ', b"\xff\xfe", b"[" * 50_000):
        with pytest.raises(P2PError):
            decode_message(data, max_bytes=10**7, max_block_bytes=10**7)
    with pytest.raises(P2PError):
        decode_message(b'{"height":' + b"9" * 5000 + b',"type":"status"}', max_bytes=10**7, max_block_bytes=10**7)
