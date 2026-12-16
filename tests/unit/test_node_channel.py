"""The authenticated, encrypted channel: the handshake, the frames, and every refusal."""
import asyncio
import contextlib

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from medivote.codec import canonical_bytes, tagged_hash
from medivote.node import channel as channel_module
from medivote.node.channel import (
    AEAD_TAG_BYTES,
    HELLO_BYTES,
    INITIATOR,
    RESPONDER,
    SIG_TAG_HANDSHAKE,
    ChannelError,
    HandshakeError,
    handshake_sign_bytes,
    memory_stream_pair,
    open_channel,
)

from .test_chain_app import toy_key

CHAIN = "channel-test"
GENESIS = bytes(range(32))
ALICE, BOB, MALLORY = toy_key("chan-alice"), toy_key("chan-bob"), toy_key("chan-mallory")


def run(coro):
    return asyncio.run(coro)


def side(streams, key, initiator, **kwargs):
    kwargs.setdefault("chain_id", CHAIN)
    kwargs.setdefault("genesis_hash", GENESIS)
    kwargs.setdefault("allowed", {ALICE.public_key, BOB.public_key})
    kwargs.setdefault("timeout_s", 2.0)
    return open_channel(streams[0], streams[1], key=key, initiator=initiator, **kwargs)


async def pair(a_kwargs=None, b_kwargs=None, a_key=ALICE, b_key=BOB):
    """Both ends of a handshake over memory streams; exceptions are returned, not raised."""
    a, b = memory_stream_pair()
    return await asyncio.gather(
        side(a, a_key, True, **(a_kwargs or {})), side(b, b_key, False, **(b_kwargs or {})), return_exceptions=True
    )


async def connected(**kwargs):
    a, b = await pair(**kwargs)
    assert not isinstance(a, Exception) and not isinstance(b, Exception), (a, b)
    return a, b


# -- the honest path ------------------------------------------------------------------------


def test_handshake_authenticates_both_sides_and_carries_messages_both_ways():
    async def scenario():
        a, b = await connected()
        assert a.peer_key == BOB.public_key and b.peer_key == ALICE.public_key
        assert a.role == INITIATOR and b.role == RESPONDER and a.is_initiator and not b.is_initiator
        for i in range(5):
            await a.send(b"ping %d" % i)
            assert await b.recv() == b"ping %d" % i
            await b.send(b"pong %d" % i)
            assert await a.recv() == b"pong %d" % i
        await a.send(b"")
        assert await b.recv() == b""
        await a.close()
        with pytest.raises(ChannelError):
            await b.recv()
        with pytest.raises(ChannelError):
            await a.send(b"after close")

    run(scenario())


def test_channel_over_a_loopback_socket():
    async def scenario():
        accepted = asyncio.get_running_loop().create_future()

        async def on_connect(reader, writer):
            try:
                accepted.set_result(await side((reader, writer), BOB, False))
            except Exception as exc:  # noqa: BLE001
                accepted.set_exception(exc)

        server = await asyncio.start_server(on_connect, "127.0.0.1", 0)
        try:
            port = server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            a = await side((reader, writer), ALICE, True, expected=BOB.public_key)
            b = await accepted
            big = bytes(range(256)) * 300
            await a.send(big)
            assert await b.recv() == big
            await b.send(b"ok")
            assert await a.recv() == b"ok"
            await a.close()
            await b.close()
        finally:
            server.close()
            await server.wait_closed()

    run(scenario())


def test_ciphertext_on_the_wire_does_not_show_the_plaintext_or_the_identity():
    async def scenario():
        (ra, wa), (rb, wb) = memory_stream_pair()
        seen = bytearray()
        original = wa.write

        def tap(data):
            seen.extend(data)
            original(data)

        wa.write = tap
        a, b = await asyncio.gather(side((ra, wa), ALICE, True), side((rb, wb), BOB, False))
        await a.send(b"secret ballot data")
        assert await b.recv() == b"secret ballot data"
        assert b"secret ballot data" not in seen and ALICE.public_key not in seen
        assert len(seen) == HELLO_BYTES + (4 + 96 + AEAD_TAG_BYTES) + (4 + 18 + AEAD_TAG_BYTES)

    run(scenario())


# -- refusals in the handshake -----------------------------------------------------------------


def test_a_key_that_is_not_allowed_is_refused():
    async def scenario():
        a, b = await pair(a_key=MALLORY)
        assert isinstance(b, HandshakeError) and "not allowed" in str(b)
        a, b = await pair(b_kwargs={"allowed": lambda key: False})
        assert isinstance(b, HandshakeError)
        a, b = await pair(b_kwargs={"allowed": lambda key: key == ALICE.public_key})
        assert not isinstance(b, Exception)

    run(scenario())


def test_the_dialled_peer_must_hold_the_expected_key():
    async def scenario():
        a, b = await pair(a_kwargs={"expected": MALLORY.public_key, "allowed": {BOB.public_key, MALLORY.public_key}})
        assert isinstance(a, HandshakeError) and "not the node that was dialled" in str(a)
        a, b = await pair(a_kwargs={"expected": BOB.public_key})
        assert not isinstance(a, Exception)

    run(scenario())


def test_a_node_does_not_talk_to_its_own_key():
    async def scenario():
        a, b = await pair(a_key=ALICE, b_key=ALICE)
        assert isinstance(a, HandshakeError) and isinstance(b, HandshakeError)
        assert "own key" in str(a)

    run(scenario())


@pytest.mark.parametrize("change", [{"chain_id": "another-chain"}, {"genesis_hash": bytes(32)}])
def test_another_chain_or_another_genesis_is_refused(change):
    async def scenario():
        a, b = await pair(b_kwargs=change)
        assert isinstance(a, HandshakeError) and isinstance(b, HandshakeError)

    run(scenario())


def test_a_silent_peer_runs_into_the_time_limit():
    async def scenario():
        a, _b = memory_stream_pair()
        with pytest.raises(HandshakeError, match="too long"):
            await side(a, ALICE, True, timeout_s=0.05)

    run(scenario())


def test_wrong_magic_or_version_and_a_lost_connection_are_refused():
    async def scenario():
        for hello in (b"HTTP" + bytes(65), b"MVN1" + bytes([2]) + bytes(64)):
            a, b = memory_stream_pair()
            b[1].write(hello)
            with pytest.raises(HandshakeError, match="protocol version"):
                await side(a, ALICE, True)
        a, b = memory_stream_pair()
        b[1].write(b"MVN1")
        b[1].close()
        with pytest.raises(HandshakeError, match="lost"):
            await side(a, ALICE, True)

    run(scenario())


def test_bad_arguments_are_refused():
    async def scenario():
        a, _ = memory_stream_pair()
        for bad in (
            {"chain_id": ""},
            {"genesis_hash": b"short"},
            {"max_frame_bytes": 8},
            {"max_frame_bytes": True},
            {"max_frame_bytes": 2**40},
        ):
            with pytest.raises(HandshakeError):
                await side(a, ALICE, True, **bad)
        with pytest.raises(HandshakeError):
            await open_channel(a[0], a[1], key=b"k", chain_id=CHAIN, genesis_hash=GENESIS, initiator=True, allowed=())

    run(scenario())


# -- a hand-written peer: the wire format, and what a cheating peer runs into --------------------


async def rogue(streams, key, *, initiator, eph=None, sign_key=None, role=None, claim=None, chain_id=CHAIN, tweak=None):
    """The handshake written out by hand, with ways to cheat.  Returns ``(send_aead, recv_aead)``.

    ``tweak`` changes fields of what is *signed* only: the keys are still derived from the real transcript.
    """
    reader, writer = streams
    private = X25519PrivateKey.generate()
    my_eph = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    my_nonce = bytes([7]) * 32
    writer.write(b"MVN1\x01" + (my_eph if eph is None else eph) + my_nonce)
    hello = await reader.readexactly(69)
    assert hello[:5] == b"MVN1\x01"
    peer_eph, peer_nonce = hello[5:37], hello[37:]
    if eph is not None:
        return None
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

    secret = private.exchange(X25519PublicKey.from_public_bytes(peer_eph))
    i_eph, r_eph, i_nonce, r_nonce = (
        (my_eph, peer_eph, my_nonce, peer_nonce) if initiator else (peer_eph, my_eph, peer_nonce, my_nonce)
    )
    transcript = tagged_hash(
        "medivote/node/channel/transcript", chain_id.encode(), GENESIS, i_eph, r_eph, i_nonce, r_nonce
    )
    keys = HKDF(hashes.SHA256(), 64, transcript, b"medivote/node/channel/keys").derive(secret)
    send_key, recv_key = (keys[:32], keys[32:]) if initiator else (keys[32:], keys[:32])
    my_role = (INITIATOR if initiator else RESPONDER) if role is None else role
    message = canonical_bytes(
        {
            "chain_id": chain_id,
            "genesis_hash": GENESIS.hex(),
            "initiator_eph": i_eph.hex(),
            "initiator_nonce": i_nonce.hex(),
            "responder_eph": r_eph.hex(),
            "responder_nonce": r_nonce.hex(),
            "role": my_role,
        }
    )
    assert message == handshake_sign_bytes(
        chain_id=chain_id, genesis_hash=GENESIS, initiator_eph=i_eph, responder_eph=r_eph,
        initiator_nonce=i_nonce, responder_nonce=r_nonce, role=my_role,
    )
    if tweak is not None:
        fields = {
            "chain_id": chain_id,
            "genesis_hash": GENESIS.hex(),
            "initiator_eph": i_eph.hex(),
            "initiator_nonce": i_nonce.hex(),
            "responder_eph": r_eph.hex(),
            "responder_nonce": r_nonce.hex(),
            "role": my_role,
        }
        assert set(tweak) <= set(fields)
        message = canonical_bytes({**fields, **tweak})
    auth = (key.public_key if claim is None else claim) + (sign_key or key).sign(SIG_TAG_HANDSHAKE, message)
    send, recv = ChaCha20Poly1305(send_key), ChaCha20Poly1305(recv_key)
    prefix = (len(auth) + 16).to_bytes(4, "big")
    writer.write(prefix + send.encrypt(bytes(12), auth, prefix))
    return send, recv


def test_an_independent_implementation_of_the_handshake_is_accepted():
    async def scenario():
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False))
        send, recv = await rogue(a, ALICE, initiator=True)
        channel = await honest
        assert channel.peer_key == ALICE.public_key
        # frame 0 of each direction was the authentication; data starts at counter 1
        prefix = (5 + 16).to_bytes(4, "big")
        a[1].write(prefix + send.encrypt(bytes(4) + (1).to_bytes(8, "big"), b"hello", prefix))
        assert await channel.recv() == b"hello"
        await channel.send(b"world")
        head = await a[0].readexactly(4 + 96 + 16)  # Bob's authentication frame
        assert recv.decrypt(bytes(12), head[4:], head[:4])[:32] == BOB.public_key
        frame = await a[0].readexactly(4 + 5 + 16)
        assert recv.decrypt(bytes(4) + (1).to_bytes(8, "big"), frame[4:], frame[:4]) == b"world"

    run(scenario())


@pytest.mark.parametrize(
    "cheat, why",
    [
        ({"sign_key": MALLORY}, "signature is invalid"),  # claims Alice's key, signs with another
        ({"role": RESPONDER}, "signature is invalid"),  # a signature for the other role (reflection)
        ({"claim": BOB.public_key}, "own key"),  # claims the verifier's own identity
    ],
)
def test_a_cheating_peer_is_refused(cheat, why):
    async def scenario():
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False))
        await rogue(a, ALICE, initiator=True, **cheat)
        with pytest.raises(HandshakeError, match=why):
            await honest

    run(scenario())


def test_a_signature_from_another_handshake_is_refused():
    async def scenario():
        # Mallory holds no allowed key; she replays what Alice signed in an earlier session.
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False))

        class Replayer:
            public_key = ALICE.public_key
            old = ALICE.sign(SIG_TAG_HANDSHAKE, b"the transcript of an earlier handshake")

            def sign(self, tag, message):
                return self.old

        await rogue(a, Replayer(), initiator=True)
        with pytest.raises(HandshakeError, match="signature is invalid"):
            await honest

    run(scenario())


@pytest.mark.parametrize("point", [bytes(32), bytes([1]) + bytes(31)])
def test_a_small_order_ephemeral_key_which_gives_an_all_zero_secret_is_refused(point):
    async def scenario():
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False))
        await rogue(a, ALICE, initiator=True, eph=point)
        with pytest.raises(HandshakeError, match="all-zero"):
            await honest

    run(scenario())


def test_the_zero_secret_check_does_not_rest_on_the_library(monkeypatch):
    real = X25519PrivateKey.generate().public_key()

    class Zero:
        @staticmethod
        def generate():
            return Zero()

        def public_key(self):
            return real

        def exchange(self, peer):
            return bytes(32)  # what a library that does not check would hand back

    monkeypatch.setattr(channel_module, "X25519PrivateKey", Zero)

    async def scenario():
        a, b = memory_stream_pair()
        b[1].write(b"MVN1\x01" + bytes([9]) * 64)
        with pytest.raises(HandshakeError, match="all-zero"):
            await side(a, ALICE, True)

    run(scenario())


# -- frames -------------------------------------------------------------------------------------


class Tap:
    """A writer that lets a test capture, change, drop or repeat what one side sends."""

    def __init__(self, inner):
        self.inner = inner
        self.held = None

    def write(self, data):
        if self.held is not None:
            self.held.append(bytes(data))
        else:
            self.inner.write(data)

    async def drain(self):
        await self.inner.drain()

    def close(self):
        self.inner.close()

    async def wait_closed(self):
        return None


async def tapped():
    (ra, wa), b = memory_stream_pair()
    tap = Tap(wa)
    a, bb = await asyncio.gather(side((ra, tap), ALICE, True), side(b, BOB, False))
    return a, bb, tap


def test_a_flipped_byte_kills_the_channel():
    async def scenario():
        for position in (0, 3, 4, 10, -1):
            a, b, tap = await tapped()
            tap.held = []
            await a.send(b"x" * 300)
            frame = bytearray(tap.held[0])
            frame[position] ^= 0x01
            tap.inner.write(bytes(frame))
            tap.inner.close()
            with pytest.raises(ChannelError):
                await b.recv()
            assert b.closed
            with pytest.raises(ChannelError):  # dead for good, in both directions
                await b.send(b"anything")

    run(scenario())


def test_a_replayed_frame_is_refused():
    async def scenario():
        a, b, tap = await tapped()
        tap.held = []
        await a.send(b"pay 5")
        tap.inner.write(tap.held[0])
        assert await b.recv() == b"pay 5"
        tap.inner.write(tap.held[0])
        with pytest.raises(ChannelError, match="authenticate"):
            await b.recv()

    run(scenario())


def test_reordered_and_dropped_frames_are_refused():
    async def scenario():
        a, b, tap = await tapped()
        tap.held = []
        await a.send(b"first")
        await a.send(b"second")
        tap.inner.write(tap.held[1])  # the second before the first (or: the first was dropped)
        with pytest.raises(ChannelError, match="authenticate"):
            await b.recv()

    run(scenario())


def test_frames_above_the_limit_are_refused_on_both_ends():
    async def scenario():
        a, b = await connected(a_kwargs={"max_frame_bytes": 4096}, b_kwargs={"max_frame_bytes": 200})
        with pytest.raises(ChannelError, match="larger than the limit"):
            await a.send(bytes(4097))
        await a.send(bytes(200))  # the largest b takes
        assert await b.recv() == bytes(200)
        await a.send(bytes(201))
        with pytest.raises(ChannelError, match="size limit"):
            await b.recv()
        assert b.closed

    run(scenario())


def test_a_length_prefix_below_the_tag_size_or_huge_is_refused_before_reading_the_body():
    async def scenario():
        for prefix in ((15).to_bytes(4, "big"), (2**32 - 1).to_bytes(4, "big")):
            a, b, tap = await tapped()
            tap.inner.write(prefix)  # nothing follows: recv must not wait for a body
            with pytest.raises(ChannelError, match="size limit"):
                await asyncio.wait_for(b.recv(), 1)

    run(scenario())


def test_the_two_directions_use_different_keys():
    async def scenario():
        a, b, tap = await tapped()
        tap.held = []
        await a.send(b"to bob")
        (ra, _), _ = memory_stream_pair()
        a._reader.feed_data(tap.held[0])  # reflect Alice's own frame back at her
        with pytest.raises(ChannelError, match="authenticate"):
            await a.recv()

    run(scenario())


# -- the transcript: every field is signed, and every byte of both hellos fixes the keys -------------


@pytest.mark.parametrize(
    "field, other",
    [
        ("chain_id", "another-chain"),
        ("genesis_hash", bytes(32).hex()),
        ("initiator_eph", bytes([3]) * 32),
        ("responder_eph", bytes([3]) * 32),
        ("initiator_nonce", bytes([3]) * 32),
        ("responder_nonce", bytes([3]) * 32),
    ],
)
def test_a_signature_that_leaves_one_transcript_field_out_of_step_is_refused(field, other):
    """The session keys are right (so the frame authenticates); only what was signed differs."""

    async def scenario():
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False))
        await rogue(a, ALICE, initiator=True, tweak={field: other.hex() if isinstance(other, bytes) else other})
        with pytest.raises(HandshakeError, match="signature is invalid"):
            await honest

    run(scenario())


@contextlib.asynccontextmanager
async def relayed(change=None, a_kwargs=None):
    """Alice and Bob with somebody in the middle who may change the two hellos, then passes everything on."""
    (ra, wa), (rma, wma) = memory_stream_pair()  # Alice <-> middle
    (rb, wb), (rmb, wmb) = memory_stream_pair()  # Bob <-> middle

    async def pump(reader, writer, which):
        try:
            hello = bytearray(await reader.readexactly(HELLO_BYTES))
            if change is not None and change[0] == which:
                hello[change[1]] ^= 0x01
            writer.write(bytes(hello))
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    pumps = [asyncio.ensure_future(pump(rma, wmb, "initiator")), asyncio.ensure_future(pump(rmb, wma, "responder"))]
    try:
        yield await asyncio.gather(
            side((ra, wa), ALICE, True, **(a_kwargs or {})), side((rb, wb), BOB, False), return_exceptions=True
        )
    finally:
        for task in pumps:
            task.cancel()
        await asyncio.gather(*pumps, return_exceptions=True)


def test_a_relay_that_changes_nothing_is_harmless():
    async def scenario():
        async with relayed() as (a, b):
            assert a.peer_key == BOB.public_key and b.peer_key == ALICE.public_key
            await a.send(b"through the relay")
            assert await b.recv() == b"through the relay"
            await b.send(b"and back")
            assert await a.recv() == b"and back"

    run(scenario())


@pytest.mark.parametrize("which", ["initiator", "responder"])
@pytest.mark.parametrize("position", [5, 36, 37, 68])  # first and last byte of the ephemeral key and of the nonce
def test_one_changed_bit_in_either_hello_makes_the_handshake_fail_on_both_sides(which, position):
    async def scenario():
        async with relayed(change=(which, position)) as (a, b):
            assert isinstance(a, HandshakeError) and isinstance(b, HandshakeError), (a, b)

    run(scenario())


def test_two_handshakes_of_the_same_two_nodes_share_no_keys():
    async def scenario():
        a1, b1, tap1 = await tapped()
        tap1.held = []
        await a1.send(b"session one")
        a2, b2, tap2 = await tapped()
        tap2.inner.write(tap1.held[0])  # counter 1 of the first session, replayed as counter 1 of the second
        with pytest.raises(ChannelError, match="authenticate"):
            await b2.recv()
        assert b2.closed

    run(scenario())


# -- what a peer that has not proved anything yet can make a node do ---------------------------------


async def hello_only(streams):
    """A well-formed hello from somebody who then does what the test says."""
    private = X25519PrivateKey.generate()
    eph = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    streams[1].write(b"MVN1\x01" + eph + bytes([5]) * 32)
    await streams[0].readexactly(HELLO_BYTES)


def test_a_peer_that_goes_silent_after_its_hello_runs_into_the_time_limit():
    async def scenario():
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False, timeout_s=0.1))
        await hello_only(a)
        with pytest.raises(HandshakeError, match="too long"):
            await honest
        with pytest.raises(asyncio.IncompleteReadError):  # and the node hung up
            await a[0].readexactly(4 + 96 + 16 + 1)

    run(scenario())


@pytest.mark.parametrize("claimed", [96 + AEAD_TAG_BYTES + 1, 4096 + AEAD_TAG_BYTES, 2**31])
def test_before_authentication_a_peer_may_send_one_small_frame_and_nothing_larger(claimed):
    """The limit for messages (4096 here) does not apply yet: a stranger gets 96 bytes, not a megabyte."""

    async def scenario():
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False, max_frame_bytes=4096, timeout_s=30))
        await hello_only(a)
        a[1].write(claimed.to_bytes(4, "big"))  # only the prefix: the node must not wait for a body
        with pytest.raises(HandshakeError, match="size limit"):
            await asyncio.wait_for(honest, 2)

    run(scenario())


def test_after_authentication_the_limit_for_messages_applies():
    async def scenario():
        a, b = await connected(a_kwargs={"max_frame_bytes": 4096}, b_kwargs={"max_frame_bytes": 4096})
        assert a.max_frame_bytes == b.max_frame_bytes == 4096
        await a.send(bytes(4096))
        assert await b.recv() == bytes(4096)

    run(scenario())


def test_a_refused_handshake_closes_the_stream():
    async def scenario():
        a, b = memory_stream_pair()
        honest = asyncio.ensure_future(side(b, BOB, False))
        await rogue(a, MALLORY, initiator=True)
        with pytest.raises(HandshakeError, match="not allowed"):
            await honest
        await a[0].readexactly(4 + 96 + 16)  # Bob's own authentication, sent before he saw Mallory's
        assert await a[0].read() == b""  # then nothing: end of stream

    run(scenario())


# -- frames, continued ---------------------------------------------------------------------------


def test_a_truncated_frame_kills_the_channel():
    async def scenario():
        for keep in (2, 4, 20):  # inside the prefix, after it, inside the body
            a, b, tap = await tapped()
            tap.held = []
            await a.send(b"y" * 100)
            tap.inner.write(tap.held[0][:keep])
            tap.inner.close()
            with pytest.raises(ChannelError, match="lost"):
                await b.recv()
            assert b.closed

    run(scenario())


def test_frame_nonces_never_repeat_and_the_same_message_never_looks_the_same():
    async def scenario():
        a, b, tap = await tapped()
        assert a._send_counter == 1 and b._send_counter == 1  # 0 went to the authentication
        tap.held = []
        for _ in range(4):
            await a.send(b"same message")
        assert a._send_counter == 5
        assert len(set(tap.held)) == 4
        for frame in tap.held:
            tap.inner.write(frame)
            assert await b.recv() == b"same message"
        assert b._recv_counter == 5
        # each frame opens under its own counter only
        opener = b._recv
        for index, frame in enumerate(tap.held, start=1):
            for counter in range(0, 7):
                nonce = bytes(4) + counter.to_bytes(8, "big")
                if counter == index:
                    assert opener.decrypt(nonce, frame[4:], frame[:4]) == b"same message"
                else:
                    with pytest.raises(Exception):
                        opener.decrypt(nonce, frame[4:], frame[:4])
        # and the other direction, with its own key, gives other bytes for the same counter
        (rb, wb) = b._reader, Tap(b._writer)
        b._writer = wb
        wb.held = []
        await b.send(b"same message")
        assert wb.held[0] not in tap.held and len(wb.held[0]) == len(tap.held[0])

    run(scenario())


def test_an_exhausted_counter_ends_the_channel_instead_of_wrapping_around():
    async def scenario():
        a, b, tap = await tapped()
        a._send_counter = channel_module.MAX_COUNTER
        with pytest.raises(ChannelError, match="exhausted"):
            await a.send(b"one too many")
        assert a.closed

        a, b, tap = await tapped()
        b._recv_counter = channel_module.MAX_COUNTER
        await a.send(b"x")
        with pytest.raises(ChannelError, match="exhausted"):
            await b.recv()
        assert b.closed

    run(scenario())


def test_receiving_can_be_given_up_between_frames_but_not_inside_one():
    async def scenario():
        a, b, tap = await tapped()
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(b.recv(), 0.05)  # nothing was on its way: no harm done
        await a.send(b"still fine")
        assert await b.recv() == b"still fine"

        tap.held = []
        await a.send(b"z" * 64)
        tap.inner.write(tap.held[0][:10])  # the prefix and a part of the body
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(b.recv(), 0.05)
        assert b.closed  # the stream position is lost: fail closed instead of reading garbage
        tap.inner.write(tap.held[0][10:])
        with pytest.raises(ChannelError):
            await b.recv()

    run(scenario())
