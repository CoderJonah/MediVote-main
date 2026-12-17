"""Gossip between nodes, on top of ``channel``.

Every message is one channel frame holding a canonical JSON object with a
``type``:

==================  ==========================================  =====================
type                other keys                                  meaning
==================  ==========================================  =====================
``proposal``        ``proposal`` (``Proposal.to_obj()``)         consensus
``vote``            ``vote`` (``Vote.to_obj()``)                 consensus
``tx``              ``tx`` (``Tx.to_obj()``)                     a transaction
``status``          ``height``                                   my last committed height
``block_request``   ``height``                                   send me that block
``block_response``  ``block``, ``commit`` (objects or both null)  the answer
==================  ==========================================  =====================

Rules
-----
* A frame that does not decode exactly (canonical JSON, exact key set, strict
  types) disconnects the peer that sent it.
* Proposals, votes and transactions are flooded: delivered to the driver once
  and passed on to every other peer once, by the hash of the frame.  A
  consensus message for a height this node is not working on is dropped and
  *not* remembered, so it is taken when it comes again.
* Only what verifies is passed on.  A vote must be signed by a validator, a
  proposal by the proposer of its round over a well-formed block; a peer that
  sends anything else is disconnected (an honest node would not have passed it
  on).  A transaction is passed on only if this node's own mempool newly took
  it; one that was refused is not remembered, so it is looked at again when
  it comes again (the next block may have made it valid).
* Consensus messages are attributed by their signature, never by the
  connection they came over.  Nothing unsigned is attributed to anybody but
  the peer of that connection, and only two things are: the height it
  reports and its answer to a block request (which is verified by its commit).
* Passing on never costs a peer its connection: what other peers sent takes
  at most half of a peer's send queue and is left out for a peer that has no
  room.  (Otherwise one validator that sends valid messages quickly would
  make this node disconnect the others.)
* Every ``gossip_interval_ms`` the node sends ``core.messages()`` again to the
  peers that are at its height, so one that missed a message still makes
  progress.  That never costs a peer its connection: a round of re-sending
  takes at most half of the peer's queue and the next one goes on where it
  stopped.  The receiver drops what it has seen before by hash, before
  decoding, with one exception: a proposal or vote that its consensus core
  could not keep the first time (the core keeps a window of rounds; a
  message for a round further ahead only counts as a sighting) is not passed
  on again but is handed to the driver again, until the core has it.
* A peer whose ``status`` is ahead is asked for the next block, one block at a
  time, each handed to ``driver.on_block`` (which verifies the commit).  A
  block that does not verify disconnects the peer that sent it.
* Nothing waits for a slow peer: each peer has a bounded send queue (messages
  and bytes) and a peer whose queue is full of this node's own messages, or
  that takes too long to accept a frame, or that is silent for too long, is
  disconnected, and its socket is released at once.  Configured peers are
  dialled again with exponential backoff, which also grows while a peer
  accepts the connection and then hangs up.
* One connection per node key.  When two nodes dial each other at the same
  moment, both keep the connection dialled by the lower key.  A second
  connection dialled from the same end replaces the first.  Both need the
  node key: nobody without it can replace or close a validator's connection
  (other than by cutting the wire).
* Before a connection has authenticated it costs one handshake slot for at
  most the handshake time limit; 69 + 116 bytes of it are read, and whatever
  else it sends waits in the stream's buffer, which asyncio bounds (a few
  hundred KiB at most).  One remote address gets ``max_peers`` slots, all
  addresses together ``HANDSHAKE_ADDRESSES`` times that.

Not provided
------------
* Peer discovery: a node talks to the validators of the genesis document and
  the peers of its configuration, and dials only the latter.
* A rate limit or a penalty per validator.  A validator can keep every node
  busy verifying and passing on what it signs (votes for any round, several
  proposals in a round it proposes), can ask for blocks as fast as it reads
  the answers, and can connect again at once after being disconnected.  What
  it cannot do is grow a queue without bound, fail the node, or cost another
  peer its connection.
* Protection of traffic patterns: message sizes, timing and who talks to
  whom are visible on the wire.
* Protection against someone with many addresses filling every handshake
  slot, or against anyone who can cut or stall the connections themselves.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
from typing import Any, Callable, Coroutine, Optional, Union

from ..chain.block import Block
from ..chain.commit import Commit
from ..chain.consensus import Action, Proposal, Vote, verify_proposal, verify_vote
from ..chain.driver import ChainDriver
from ..chain.genesis import BLOCK_OVERHEAD_BYTES
from ..chain.tx import Tx
from ..codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, tagged_hash
from ..crypto.sigs import SigningKey
from ..errors import ChainError, MediVoteError, ValidationError
from .aio import stop_accepting, stop_tasks, within
from .channel import Channel, ChannelError, HandshakeError, open_channel
from .config import NodeConfig, PeerConfig

PROPOSAL = "proposal"
VOTE = "vote"
TX = "tx"
STATUS = "status"
BLOCK_REQUEST = "block_request"
BLOCK_RESPONSE = "block_response"

DONE = "done"  # a frame that was handled and need never be looked at again
PENDING = "pending"  # a consensus message that was verified and passed on, but that the core could not keep yet

IDLE_STATUS_INTERVALS = 4  # a peer silent for this many status intervals is dropped
QUEUE_FRAMES_OF_BYTES = 4  # a peer's send queue holds at most this many maximal frames of bytes
# Unfinished inbound handshakes: one remote address gets at most ``max_peers`` of them, all
# addresses together this many times that.
HANDSHAKE_ADDRESSES = 4

_TAG_MESSAGE = "medivote/node/p2p/message"
_LOG = logging.getLogger(__name__)

Message = Union[Proposal, Vote]


class P2PError(MediVoteError):
    """A peer sent something that is not a valid message."""


def default_max_frame_bytes(max_block_bytes: int) -> int:
    """Room for a proposal, whose value (a block) travels as hex inside JSON."""
    return 2 * max_block_bytes + 2 * BLOCK_OVERHEAD_BYTES


# -- encoding ---------------------------------------------------------------------------


def encode_consensus(message: Message) -> bytes:
    if isinstance(message, Proposal):
        return canonical_bytes({"proposal": message.to_obj(), "type": PROPOSAL})
    if isinstance(message, Vote):
        return canonical_bytes({"type": VOTE, "vote": message.to_obj()})
    raise P2PError("not a consensus message")


def encode_tx(tx: Tx) -> bytes:
    return canonical_bytes({"tx": tx.to_obj(), "type": TX})


def encode_status(height: int) -> bytes:
    return canonical_bytes({"height": height, "type": STATUS})


def encode_block_request(height: int) -> bytes:
    return canonical_bytes({"height": height, "type": BLOCK_REQUEST})


def encode_block_response(block: Optional[Block], commit: Optional[Commit]) -> bytes:
    if block is None or commit is None:
        return canonical_bytes({"block": None, "commit": None, "type": BLOCK_RESPONSE})
    return canonical_bytes({"block": block.to_obj(), "commit": commit.to_obj(), "type": BLOCK_RESPONSE})


def _height(value: object, low: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= MAX_SAFE_INT:
        raise P2PError("height out of range")
    return value


def decode_message(data: bytes, *, max_bytes: int, max_block_bytes: int) -> tuple[str, Any]:
    """``(type, content)`` of one frame.  Raises ``P2PError`` for anything that is not exactly a message.

    The content is a ``Proposal``, a ``Vote``, a ``Tx``, a height (``status``
    and ``block_request``) or ``None`` / ``(Block, Commit)`` (``block_response``).
    """
    try:
        obj = canonical_loads(data, max_bytes=max_bytes)
        if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
            raise P2PError("a message is an object with a type")
        kind = obj["type"]
        keys = set(obj)
        if kind == PROPOSAL and keys == {"proposal", "type"}:
            return kind, Proposal.from_obj(obj["proposal"], max_block_bytes)
        if kind == VOTE and keys == {"type", "vote"}:
            return kind, Vote.from_obj(obj["vote"])
        if kind == TX and keys == {"tx", "type"}:
            return kind, Tx.from_obj(obj["tx"])
        if kind == STATUS and keys == {"height", "type"}:
            return kind, _height(obj["height"], 0)
        if kind == BLOCK_REQUEST and keys == {"height", "type"}:
            return kind, _height(obj["height"], 1)
        if kind == BLOCK_RESPONSE and keys == {"block", "commit", "type"}:
            if obj["block"] is None and obj["commit"] is None:
                return kind, None
            if obj["block"] is None or obj["commit"] is None:
                raise P2PError("a block response holds a block and its commit, or neither")
            block = Block.from_obj(obj["block"])
            if len(block.encode()) > max_block_bytes:
                raise P2PError("the block is larger than this chain allows")
            return kind, (block, Commit.from_obj(obj["commit"]))
    except P2PError:
        raise
    except MediVoteError as exc:
        raise P2PError(f"malformed message: {exc}") from exc
    raise P2PError("unknown message type or wrong keys")


# -- peers ------------------------------------------------------------------------------


class _Peer:
    def __init__(self, channel: Channel, queue_frames: int) -> None:
        self.channel = channel
        self.key = channel.peer_key
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=queue_frames)
        self.queued_bytes = 0
        self.height: Optional[int] = None
        self.closed = False
        self.reason = ""
        self.tasks: list[asyncio.Task[None]] = []
        self.pending: Optional[tuple[int, asyncio.Future[Optional[tuple[Block, Commit]]]]] = None
        self.resend_at = 0  # where in core.messages() the next periodic re-send to this peer starts

    @property
    def initiator_key(self) -> bytes:
        """The key of the node that dialled this connection (the other end if we did not)."""
        return b"" if self.channel.is_initiator else self.key


class P2P:
    """The peer-to-peer side of one node.  All methods run on the event loop."""

    def __init__(
        self,
        *,
        driver: ChainDriver,
        key: SigningKey,
        config: NodeConfig,
        on_actions: Callable[[list[Action]], None],
        on_fatal: Callable[[BaseException], None],
    ) -> None:
        self._driver = driver
        self._key = key
        self._config = config
        self._on_actions = on_actions
        self._on_fatal = on_fatal
        genesis = driver.genesis
        self._chain_id = genesis.chain_id
        self._genesis_hash = genesis.hash()
        self._max_block = genesis.params.max_block_bytes
        self._max_frame = config.limits.max_frame_bytes or default_max_frame_bytes(self._max_block)
        if self._max_frame < default_max_frame_bytes(self._max_block):
            raise ValidationError(
                "limits.max_frame_bytes is too small for this chain's blocks: it must be 0 or at least "
                f"{default_max_frame_bytes(self._max_block)}"
            )
        self._validators = genesis.validators
        allowed = {validator.public_key for validator in genesis.validators.validators}
        allowed.update(peer.key for peer in config.peers)
        allowed.discard(key.public_key)
        self._allowed = frozenset(allowed)
        self._peers: dict[bytes, _Peer] = {}
        self._seen: dict[bytes, str] = {}  # frame hash -> DONE or PENDING, oldest first
        self._handshakes = 0
        self._handshakes_from: dict[str, int] = {}  # remote address -> its unfinished inbound handshakes
        self._server: Optional[asyncio.base_events.Server] = None
        self._tasks: list[asyncio.Task[None]] = []
        self._accepting: set[asyncio.Task[Any]] = set()  # inbound handshakes under way (asyncio's own tasks)
        self._sync_wake = asyncio.Event()
        self._stopped = False
        #: Why peers were disconnected, newest last (bounded); for tests and diagnosis.
        self.drops: list[tuple[bytes, str]] = []
        #: Number of inbound connections whose handshake was refused.
        self.refused = 0

    # -- life cycle ---------------------------------------------------------------------

    async def start(self) -> None:
        """Listen, dial the configured peers and start gossiping."""
        self._server = await asyncio.start_server(
            self._accept, host=self._config.p2p_host, port=self._config.p2p_port
        )
        for peer in self._config.peers:
            if peer.key != self._key.public_key:
                self._tasks.append(self._spawn(self._dial_loop(peer)))
        self._tasks.append(self._spawn(self._gossip_loop()))
        self._tasks.append(self._spawn(self._sync_loop()))

    def _spawn(self, coro: Coroutine[Any, Any, None]) -> "asyncio.Task[None]":
        """A background task of the node itself.  If it ever dies of an error the node stops, loudly."""
        task = asyncio.get_running_loop().create_task(coro)
        task.add_done_callback(self._background_done)
        return task

    def _background_done(self, task: "asyncio.Task[None]") -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None and not self._stopped:
            _LOG.error("a background task of the peer-to-peer layer failed: %r", exc)
            self._on_fatal(exc)

    async def stop(self) -> None:
        """Close the listener and every connection.  Safe to call more than once."""
        self._stopped = True
        server, self._server = self._server, None
        if server is not None:
            stop_accepting(server)  # closed below, one turn of the loop later (see ``aio``)
        tasks, self._tasks = self._tasks, []
        for peer in list(self._peers.values()):
            self._drop(peer, "stopping")
            tasks.extend(peer.tasks)
        # An inbound connection in the middle of its handshake belongs to nobody yet.  Left alone
        # it would live on for up to the handshake time limit after the node has stopped.
        tasks.extend(self._accepting)
        if server is not None:
            await asyncio.sleep(0)  # the first wait: every peer is dropped by now
            server.close()
            tasks.extend(self._accepting)  # a handshake that began in that turn
        # Cancels each, and again if one does not end; bounded, so a stop always returns.
        await stop_tasks(tasks, what="task of the peer-to-peer layer")
        if server is not None:
            try:
                await within(1.0, server.wait_closed())
            except (asyncio.TimeoutError, OSError):
                pass

    @property
    def port(self) -> int:
        """The port the node listens on (the one the system chose, if the configuration said 0)."""
        if self._server is None or not self._server.sockets:
            raise P2PError("the node is not listening")
        port: int = self._server.sockets[0].getsockname()[1]
        return port

    @property
    def peers(self) -> tuple[bytes, ...]:
        """The node keys of the connected peers."""
        return tuple(self._peers)

    @property
    def max_frame_bytes(self) -> int:
        return self._max_frame

    def peer_height(self, key: bytes) -> Optional[int]:
        peer = self._peers.get(key)
        return None if peer is None else peer.height

    # -- connections ----------------------------------------------------------------------

    @staticmethod
    def _remote_address(writer: asyncio.StreamWriter) -> str:
        try:
            peername = writer.get_extra_info("peername")
        except Exception:  # noqa: BLE001 - a transport that cannot say
            return ""
        if isinstance(peername, (tuple, list)) and peername and isinstance(peername[0], str):
            return peername[0]
        return ""

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # Nothing is known about the other end yet but its address.  With one limit for everybody,
        # whoever kept ``max_peers`` silent connections open had every validator turned away at
        # the door; so the limit is per address, with a larger one for all addresses together.
        per_address = self._config.limits.max_peers
        source = self._remote_address(writer)
        if (
            self._stopped
            or self._handshakes >= HANDSHAKE_ADDRESSES * per_address
            or self._handshakes_from.get(source, 0) >= per_address
        ):
            writer.close()
            return
        self._handshakes += 1
        self._handshakes_from[source] = self._handshakes_from.get(source, 0) + 1
        task = asyncio.current_task()
        if task is not None:
            self._accepting.add(task)
        try:
            channel = await open_channel(
                reader,
                writer,
                key=self._key,
                chain_id=self._chain_id,
                genesis_hash=self._genesis_hash,
                initiator=False,
                allowed=self._allowed,
                max_frame_bytes=self._max_frame,
                timeout_s=self._config.timeouts.handshake_ms / 1000,
            )
        except HandshakeError as exc:
            self.refused += 1
            _LOG.info("refused an inbound connection: %s", exc)
            return
        finally:
            if task is not None:
                self._accepting.discard(task)
            self._handshakes -= 1
            left = self._handshakes_from.get(source, 1) - 1
            if left > 0:
                self._handshakes_from[source] = left
            else:
                self._handshakes_from.pop(source, None)
        self._register(channel)

    async def _dial(self, target: PeerConfig) -> bool:
        timeout = self._config.timeouts.handshake_ms / 1000
        try:
            reader, writer = await within(timeout, asyncio.open_connection(target.host, target.port))
        except (OSError, asyncio.TimeoutError, ValueError):  # ValueError: a host name that cannot be encoded
            return False
        try:
            channel = await open_channel(
                reader,
                writer,
                key=self._key,
                chain_id=self._chain_id,
                genesis_hash=self._genesis_hash,
                initiator=True,
                allowed=self._allowed,
                expected=target.key,
                max_frame_bytes=self._max_frame,
                timeout_s=timeout,
            )
        except HandshakeError as exc:
            _LOG.info("could not connect to %s:%d: %s", target.host, target.port, exc)
            return False
        return self._register(channel)

    async def _dial_loop(self, target: PeerConfig) -> None:
        low, high = self._config.timeouts.reconnect_min_ms, self._config.timeouts.reconnect_max_ms
        delay = low
        while not self._stopped:
            if target.key in self._peers:
                delay = low
            else:
                # The delay grows after every dial, also one that seemed to succeed: this side's
                # handshake is complete before the other side has accepted it, so a peer that
                # turns this node away (or accepts and hangs up) looks like a success here.  A
                # connection that is still there at the next turn sets the delay back.
                await self._dial(target)
                delay = min(high, delay * 2)
            await asyncio.sleep((delay + secrets.randbelow(delay // 4 + 1)) / 1000)

    def _register(self, channel: Channel) -> bool:
        if self._stopped:
            channel.abort()
            return False
        peer = _Peer(channel, self._config.limits.peer_queue)
        old = self._peers.get(peer.key)
        if old is not None:
            # One connection per key.  Of two dialled from different ends the one dialled by
            # the lower key stays (both nodes decide the same); a second from the same end
            # replaces the first, which that end has evidently given up.
            mine = self._key.public_key
            old_dialler = mine if old.channel.is_initiator else old.key
            new_dialler = mine if channel.is_initiator else peer.key
            if old_dialler != new_dialler and old_dialler < new_dialler:
                channel.abort()
                return True  # connected already
            self._drop(old, "replaced by a newer connection")
        elif len(self._peers) >= self._config.limits.max_peers:
            channel.abort()
            return False
        self._peers[peer.key] = peer
        loop = asyncio.get_running_loop()
        peer.tasks = [loop.create_task(self._read_loop(peer)), loop.create_task(self._write_loop(peer))]
        self._send(peer, encode_status(self._driver.height))
        return True

    def _drop(self, peer: _Peer, reason: str) -> None:
        if peer.closed:
            return
        peer.closed = True
        peer.reason = reason
        if self._peers.get(peer.key) is peer:
            del self._peers[peer.key]
        if reason != "stopping":
            self.drops.append((peer.key, reason))
            del self.drops[:-100]
            _LOG.info("disconnected %s: %s", peer.key.hex()[:16], reason)
        peer.channel.abort()
        if peer.pending is not None and not peer.pending[1].done():
            peer.pending[1].set_result(None)
        current = asyncio.current_task()
        for task in peer.tasks:
            if task is not current:
                task.cancel()

    def _send(self, peer: _Peer, frame: bytes) -> None:
        """Queue ``frame`` for ``peer``; a peer that cannot keep up is dropped, the node never waits."""
        if peer.closed:
            return
        if peer.queued_bytes + len(frame) > QUEUE_FRAMES_OF_BYTES * self._max_frame or peer.queue.full():
            self._drop(peer, "send queue full")
            return
        peer.queue.put_nowait(frame)
        peer.queued_bytes += len(frame)

    def _offer(self, peer: _Peer, frame: bytes) -> bool:
        """Queue ``frame`` for ``peer`` if there is room.  Unlike ``_send`` this never drops the peer."""
        if peer.closed or peer.queue.full():
            return False
        if peer.queued_bytes + len(frame) > QUEUE_FRAMES_OF_BYTES * self._max_frame:
            return False
        peer.queue.put_nowait(frame)
        peer.queued_bytes += len(frame)
        return True

    def _send_all(self, frame: bytes, *, skip: Optional[_Peer] = None) -> None:
        for peer in list(self._peers.values()):
            if peer is not skip:
                self._send(peer, frame)

    def _relay(self, frame: bytes, *, skip: _Peer) -> None:
        """Pass on to every other peer a frame that ``skip`` sent.  Never costs a peer its connection.

        How much is passed on is decided by whoever sent it, not by this node.  If that could
        fill a peer's queue, one validator sending valid messages quickly would make this node
        disconnect the others.  So what is passed on takes at most half of a peer's queue
        (frames and bytes) and is left out for a peer that has no room: the rest of the queue
        is for this node's own messages, and consensus messages are sent again periodically.
        """
        for peer in list(self._peers.values()):
            if peer is skip or peer.closed:
                continue
            if peer.queue.qsize() >= max(1, peer.queue.maxsize // 2):
                continue
            if peer.queued_bytes + len(frame) > (QUEUE_FRAMES_OF_BYTES // 2) * self._max_frame:
                continue
            peer.queue.put_nowait(frame)
            peer.queued_bytes += len(frame)

    async def _write_loop(self, peer: _Peer) -> None:
        timeout = self._config.timeouts.block_request_ms / 1000
        try:
            while not peer.closed:  # a dropped peer's loop ends even if a cancellation went missing
                frame = await peer.queue.get()
                peer.queued_bytes -= len(frame)
                await within(timeout, peer.channel.send(frame))
        except ChannelError as exc:
            self._drop(peer, f"send failed: {exc}")
        except asyncio.TimeoutError:
            self._drop(peer, "too slow to accept a frame")
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - a peer without a writer must not stay registered
            _LOG.exception("unexpected error while sending to a peer")
            self._drop(peer, "internal error")

    async def _read_loop(self, peer: _Peer) -> None:
        idle = IDLE_STATUS_INTERVALS * self._config.timeouts.status_interval_ms / 1000
        try:
            while not peer.closed:
                frame = await within(idle, peer.channel.recv())
                self._on_frame(peer, frame)
                # Frames that arrived together are read without a pause.  Give the writers a turn
                # after each one, or a burst from one peer overflows the queues of the others.
                await asyncio.sleep(0)
        except ChannelError as exc:
            self._drop(peer, f"channel: {exc}")
        except P2PError as exc:
            self._drop(peer, f"bad message: {exc}")
        except asyncio.TimeoutError:
            self._drop(peer, "silent for too long")
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - a bug in handling one peer's message must not take the node down
            _LOG.exception("unexpected error while handling a message")
            self._drop(peer, "internal error")

    # -- duplicate suppression ---------------------------------------------------------------

    def _mark_seen(self, digest: bytes, state: str = DONE) -> None:
        self._seen.pop(digest, None)
        self._seen[digest] = state
        while len(self._seen) > self._config.limits.seen_messages:
            del self._seen[next(iter(self._seen))]

    def _kept(self, message: Message) -> bool:
        """False if the consensus core may have been unable to keep ``message`` when it was handed over.

        A core keeps the rounds up to a few ahead of its own and only counts
        the sender of anything beyond as "seen in a later round".  Such a
        message must not be forgotten for good: when the core has moved on,
        the same bytes, sent again, are what it needs.
        """
        core = self._driver.core
        if message.height != core.height:
            return message.round == 0  # the next height's core has not started: round 0 is inside its window
        return message.round <= core.round or message in core.messages()

    # -- inbound ---------------------------------------------------------------------------

    def _call_driver(self, call: Callable[[], list[Action]]) -> bool:
        """Run one driver entry point and carry out its actions.  False if the driver has failed."""
        try:
            actions = call()
        except MediVoteError as exc:
            self._on_fatal(exc)
            return False
        self._on_actions(actions)
        return True

    def _authentic(self, message: Message) -> bool:
        """True iff a validator signed ``message`` (for a proposal: the proposer of its round)."""
        if isinstance(message, Vote):
            return message.validator in self._validators and verify_vote(message, self._chain_id)
        if message.proposer != self._validators.proposer(message.height, message.round):
            return False
        value_id = self._driver.value_id(message.value)  # None unless the value is a well-formed block
        return value_id is not None and verify_proposal(message, self._chain_id, value_id, self._max_block)

    def _on_frame(self, peer: _Peer, frame: bytes) -> None:
        digest = tagged_hash(_TAG_MESSAGE, frame)
        before = self._seen.get(digest)  # None: these bytes are new
        if before is not None and before != PENDING:
            return  # exactly these bytes were decoded and handled before
        kind, content = decode_message(frame, max_bytes=self._max_frame, max_block_bytes=self._max_block)
        if kind in (PROPOSAL, VOTE):
            current = self._driver.core.height
            if content.height not in (current, current + 1):
                return  # of no use now; not remembered, so it is taken if it comes again
            if before is None:
                if not self._authentic(content):
                    # An honest node passes on only what it has verified, so whoever sent this is not one.
                    raise P2PError("a consensus message that no validator signed, or not the round's proposer")
                self._relay(frame, skip=peer)
            # (PENDING: verified and passed on when these bytes first came, but the core could not
            # keep the message then.  It is offered to the core again, and not passed on again.)
            delivered = self._call_driver(lambda: self._driver.on_message(content))
            self._mark_seen(digest, PENDING if delivered and not self._kept(content) else DONE)
        elif kind == TX:
            pool = self._driver.mempool
            queued_before = content.tx_id in pool
            try:
                self._driver.submit_tx(content)
            except ValidationError:
                # Invalid here and now, or no room: not passed on, and *not* remembered.  What is
                # refused now may be valid after the next block; the driver, which forgets its
                # refusals with every block, refuses the same bytes again at the cost of a lookup.
                return
            except MediVoteError as exc:
                self._on_fatal(exc)
                return
            self._mark_seen(digest)
            if not queued_before and content.tx_id in pool:
                # Only what the mempool newly took.  ``submit_tx`` also returns quietly for what is
                # queued already (the same statement under another signature, for one).
                self._relay(frame, skip=peer)
        elif kind == STATUS:
            peer.height = content
            if content > self._driver.height:
                self._sync_wake.set()
        elif kind == BLOCK_REQUEST:
            store = self._driver.store
            if content <= store.height:
                self._send(peer, encode_block_response(store.get_block(content), store.get_commit(content)))
            else:
                self._send(peer, encode_block_response(None, None))
        else:  # BLOCK_RESPONSE
            pending = peer.pending
            if pending is not None and not pending[1].done():
                pending[1].set_result(content)
            # An answer nobody waits for (it came after the time limit) is ignored.

    # -- outbound --------------------------------------------------------------------------

    def broadcast_consensus(self, message: Message) -> None:
        """Send a proposal or vote of this node's own to every peer."""
        frame = encode_consensus(message)
        if len(frame) > self._max_frame:
            _LOG.warning("a consensus message of %d bytes does not fit in a frame", len(frame))
            return
        self._mark_seen(tagged_hash(_TAG_MESSAGE, frame))
        self._send_all(frame)

    def broadcast_tx(self, tx: Tx) -> None:
        """Send a transaction this node accepted (from a client) to every peer."""
        frame = encode_tx(tx)
        self._mark_seen(tagged_hash(_TAG_MESSAGE, frame))
        self._send_all(frame)

    def announce_height(self) -> None:
        """Tell every peer the height this node has committed."""
        self._send_all(encode_status(self._driver.height))

    async def _gossip_loop(self) -> None:
        interval = self._config.timeouts.gossip_interval_ms
        status_every = max(1, self._config.timeouts.status_interval_ms // interval)
        tick = 0
        while True:
            await asyncio.sleep(interval / 1000)
            tick += 1
            if self._driver.halted is not None:
                return
            if tick % status_every == 0:
                self.announce_height()
            frames: Optional[list[bytes]] = None
            height = self._driver.height
            for peer in list(self._peers.values()):
                # Only to peers working on the same height, and not on top of a backlog.
                if peer.height not in (None, height) or not peer.queue.empty():
                    continue
                if frames is None:
                    frames = [encode_consensus(message) for message in self._driver.core.messages()]
                    frames = [frame for frame in frames if len(frame) <= self._max_frame]
                if not frames:
                    break
                # Sending again is a favour, never a reason to lose the peer: it takes at most half
                # of the queue, and when not everything fits the next round starts where this one
                # stopped, so every message gets its turn.
                room = max(1, peer.queue.maxsize // 2)
                start = peer.resend_at % len(frames)
                sent = 0
                while sent < min(room, len(frames)) and self._offer(peer, frames[(start + sent) % len(frames)]):
                    sent += 1
                peer.resend_at = (start + sent) % len(frames)

    # -- catching up -----------------------------------------------------------------------

    def _ahead(self) -> list[_Peer]:
        want = self._driver.height + 1
        return [p for p in self._peers.values() if p.height is not None and p.height >= want]

    async def _sync_loop(self) -> None:
        timeout = self._config.timeouts.block_request_ms / 1000
        grace = self._config.timeouts.gossip_interval_ms / 1000
        loop = asyncio.get_running_loop()
        while True:
            await self._sync_wake.wait()
            self._sync_wake.clear()
            while self._driver.halted is None:
                ahead = self._ahead()
                if not ahead:
                    break
                want = self._driver.height + 1
                if max(p.height or 0 for p in ahead) == want:
                    # One block behind: consensus is probably about to decide it here too.
                    await asyncio.sleep(grace)
                    if self._driver.height >= want:
                        continue
                    ahead = [p for p in self._ahead() if not p.closed]
                    if not ahead:
                        break
                peer = ahead[secrets.randbelow(len(ahead))]
                future: asyncio.Future[Optional[tuple[Block, Commit]]] = loop.create_future()
                peer.pending = (want, future)
                self._send(peer, encode_block_request(want))
                try:
                    answer = await within(timeout, future)
                except asyncio.TimeoutError:
                    answer = None
                finally:
                    peer.pending = None
                if answer is None:
                    peer.height = None  # not asked again until it reports a height again
                    continue
                block, commit = answer
                if block.header.height != want:
                    if block.header.height > self._driver.height:
                        self._drop(peer, "answered with another block than the one requested")
                    continue
                try:
                    actions = self._driver.on_block(block, commit)
                except ChainError as exc:
                    if self._driver.halted is not None:
                        self._on_fatal(exc)
                        return
                    self._drop(peer, f"sent a block that is not valid: {exc}")
                    continue
                except MediVoteError as exc:
                    self._on_fatal(exc)
                    return
                self._on_actions(actions)
                self.announce_height()
