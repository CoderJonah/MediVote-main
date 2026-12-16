"""An authenticated, encrypted channel between two nodes over a byte stream.

Built from audited primitives of the ``cryptography`` library only: X25519,
HKDF-SHA256, ChaCha20-Poly1305, and Ed25519 through ``medivote.crypto.sigs``.

The handshake (the side that dialled is the *initiator*, the other the *responder*)
-----------------------------------------------------------------------------------
1. **Hello**, both directions at once, in the clear, exactly 69 bytes::

       "MVN1" | version (1 byte, = 1) | ephemeral X25519 public key (32) | random nonce (32)

2. Both sides compute the X25519 secret (an all-zero secret, which a
   small-order peer key produces, is refused) and the transcript hash ::

       th = tagged_hash("medivote/node/channel/transcript",
                        chain_id, genesis_hash,
                        initiator_eph, responder_eph, initiator_nonce, responder_nonce)

   and derive two keys, one per direction ::

       k_i2r | k_r2i = HKDF-SHA256(ikm = x25519 secret, salt = th,
                                   info = "medivote/node/channel/keys", length = 64)

3. **Auth**, both directions at once: one sealed frame (frame counter 0 of
   that direction) holding ``node public key (32) | signature (64)``.  The
   signature is Ed25519 through ``sigs`` under the tag
   ``node/channel/handshake`` over the canonical JSON of ::

       {chain_id, genesis_hash, initiator_eph, responder_eph,
        initiator_nonce, responder_nonce, role}

   with ``role`` the signer's own role.  Each side checks that the peer's key
   is allowed (and is not its own, and is the expected one when it dialled a
   configured peer) and that the signature verifies for the *other* role.
   Until that check has passed the peer may send these 69 + 116 bytes and
   nothing else: a longer authentication frame is refused from its length
   prefix, before any of it is read.

What that gives: a signature made in one handshake is useless in any other
(both nonces and both ephemeral keys are signed) and cannot be reflected (the
role is signed and each direction has its own key); the identity is sealed
under a key only the two holders of the ephemeral secrets know, which binds it
to this session; a node of another chain or another genesis derives other keys
and fails at the first sealed frame.  The ephemeral keys are dropped after the
handshake, so recorded traffic stays secret if a node key leaks later.

Frames
------
``length (4 bytes, big endian) | ChaCha20-Poly1305 ciphertext and tag``.  The
nonce is four zero bytes and the 64-bit frame counter of that direction, the
length prefix is the associated data.  Counters are implicit, so a replayed,
dropped or reordered frame fails authentication.  After any failure the
channel is dead: every later call raises ``ChannelError``, a ``recv`` that was
waiting hands out nothing, and the transport is aborted (not closed politely:
a peer that has stopped reading must not keep the socket and the unsent
frames alive).

Not provided: hiding of message lengths and timing, and protection against an
*authenticated* peer that simply stops talking (the handshake has a time limit
of its own; after it the caller sets time limits on ``recv``, as ``p2p`` does).
A ``recv`` that is cancelled in the middle of a frame kills the channel.
There is no end-of-stream message: a connection cut between two frames looks
like a peer that hung up.  The dialling side has its channel as soon as the
other side has proved itself, which is before the other side has accepted
*it*: a refusal shows as a channel that fails at its first ``recv``.  The
side that was dialled proves itself to whoever dials, before the dialler has
proved anything (its identity is not hidden from someone who connects).  The
magic and version bytes of the hello are not part of the transcript: harmless
while there is one version, to be added before there is a second.
"""

from __future__ import annotations

import asyncio
import secrets
from typing import Callable, Collection, Optional, Protocol, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..codec import canonical_bytes, tagged_hash, to_hex
from ..crypto import sigs
from ..crypto.sigs import SigningKey
from ..errors import MediVoteError
from .aio import within

MAGIC = b"MVN1"
VERSION = 1
EPHEMERAL_BYTES = 32
NONCE_BYTES = 32
HELLO_BYTES = len(MAGIC) + 1 + EPHEMERAL_BYTES + NONCE_BYTES
AEAD_TAG_BYTES = 16
LENGTH_BYTES = 4
AUTH_BYTES = sigs.PUBLIC_KEY_BYTES + sigs.SIGNATURE_BYTES
MAX_COUNTER = 2**64 - 1
MIN_FRAME_LIMIT = AUTH_BYTES
MAX_FRAME_LIMIT = 256 * 1024 * 1024
DEFAULT_MAX_FRAME_BYTES = 1024 * 1024
DEFAULT_HANDSHAKE_TIMEOUT_S = 5.0
CLOSE_TIMEOUT_S = 1.0  # how long ``Channel.close`` lets the transport deliver what is still buffered

SIG_TAG_HANDSHAKE = "node/channel/handshake"
INITIATOR = "initiator"
RESPONDER = "responder"

_TAG_TRANSCRIPT = "medivote/node/channel/transcript"
_HKDF_INFO = b"medivote/node/channel/keys"
_ZERO_SECRET = bytes(32)


class ChannelError(MediVoteError):
    """The channel failed: the peer is gone, or sent something that does not authenticate."""


class HandshakeError(ChannelError):
    """The handshake was refused, failed or took too long."""


class ByteReader(Protocol):
    """The part of ``asyncio.StreamReader`` a channel needs."""

    async def readexactly(self, n: int) -> bytes: ...


class ByteWriter(Protocol):
    """The part of ``asyncio.StreamWriter`` a channel needs."""

    def write(self, data: bytes) -> None: ...

    async def drain(self) -> None: ...

    def close(self) -> None: ...

    async def wait_closed(self) -> None: ...


Allowed = Union[Collection[bytes], Callable[[bytes], bool]]


class _MemoryWriter:
    """Writes into the other side's ``StreamReader``."""

    def __init__(self, target: asyncio.StreamReader) -> None:
        self._target = target
        self._closed = False

    def write(self, data: bytes) -> None:
        if self._closed:
            raise ConnectionResetError("the stream is closed")
        self._target.feed_data(bytes(data))

    async def drain(self) -> None:
        if self._closed:
            raise ConnectionResetError("the stream is closed")

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._target.feed_eof()

    async def wait_closed(self) -> None:
        return None


def memory_stream_pair() -> tuple[
    tuple[asyncio.StreamReader, ByteWriter], tuple[asyncio.StreamReader, ByteWriter]
]:
    """Two connected in-memory streams: ``((reader_a, writer_a), (reader_b, writer_b))``.

    What is written to ``writer_a`` is read from ``reader_b`` and the other way
    round.  For tests and for running two nodes in one process without sockets.
    """
    reader_a, reader_b = asyncio.StreamReader(), asyncio.StreamReader()
    return (reader_a, _MemoryWriter(reader_b)), (reader_b, _MemoryWriter(reader_a))


def _abort_stream(writer: ByteWriter) -> None:
    """Give the stream up *now*: nothing more is sent and its socket is released.

    ``StreamWriter.close()`` alone is not that.  It first waits for buffered output to be
    taken, so a peer that has stopped reading would keep the connection, its file descriptor
    and the unsent frames alive on this node for as long as it liked.
    """
    try:
        transport = getattr(writer, "transport", None)
        if transport is not None and callable(getattr(transport, "abort", None)):
            transport.abort()
        else:
            writer.close()
    except Exception:  # noqa: BLE001 - the transport may already be broken
        pass


def _frame_nonce(counter: int) -> bytes:
    return bytes(4) + counter.to_bytes(8, "big")


def _is_allowed(allowed: Allowed, key: bytes) -> bool:
    if callable(allowed):
        return allowed(key) is True
    return key in allowed


def handshake_sign_bytes(
    *,
    chain_id: str,
    genesis_hash: bytes,
    initiator_eph: bytes,
    responder_eph: bytes,
    initiator_nonce: bytes,
    responder_nonce: bytes,
    role: str,
) -> bytes:
    """The canonical bytes a node signs in the handshake, for its own ``role``."""
    if role not in (INITIATOR, RESPONDER):
        raise HandshakeError("unknown role")
    return canonical_bytes(
        {
            "chain_id": chain_id,
            "genesis_hash": to_hex(genesis_hash),
            "initiator_eph": to_hex(initiator_eph),
            "initiator_nonce": to_hex(initiator_nonce),
            "responder_eph": to_hex(responder_eph),
            "responder_nonce": to_hex(responder_nonce),
            "role": role,
        }
    )


class Channel:
    """One established channel.  ``send`` and ``recv`` carry whole messages.

    One task may send while another receives; two tasks must not send (or
    receive) at the same time.
    """

    def __init__(
        self,
        reader: ByteReader,
        writer: ByteWriter,
        *,
        send_key: bytes,
        recv_key: bytes,
        max_frame_bytes: int,
        role: str,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._send = ChaCha20Poly1305(send_key)
        self._recv = ChaCha20Poly1305(recv_key)
        self._send_counter = 0
        self._recv_counter = 0
        self._max = max_frame_bytes
        self._dead: Optional[str] = None
        self._peer_key = b""
        self.role = role

    @property
    def peer_key(self) -> bytes:
        """The authenticated Ed25519 node key of the other side."""
        return self._peer_key

    @property
    def is_initiator(self) -> bool:
        return self.role == INITIATOR

    @property
    def closed(self) -> bool:
        return self._dead is not None

    @property
    def max_frame_bytes(self) -> int:
        return self._max

    def _fail(self, reason: str) -> ChannelError:
        if self._dead is None:
            self._dead = reason
            _abort_stream(self._writer)  # a failed channel has nothing left to say
        return ChannelError(reason)

    async def send(self, data: bytes) -> None:
        """Seal and send one message of at most ``max_frame_bytes``."""
        if self._dead is not None:
            raise ChannelError(f"the channel is closed ({self._dead})")
        if not isinstance(data, (bytes, bytearray)):
            raise ChannelError("a frame is bytes")
        if len(data) > self._max:
            raise ChannelError("the frame is larger than the limit")
        if self._send_counter >= MAX_COUNTER:
            raise self._fail("the send counter is exhausted")
        prefix = (len(data) + AEAD_TAG_BYTES).to_bytes(LENGTH_BYTES, "big")
        sealed = self._send.encrypt(_frame_nonce(self._send_counter), bytes(data), prefix)
        self._send_counter += 1
        try:
            self._writer.write(prefix + sealed)
            await self._writer.drain()
        except (OSError, RuntimeError) as exc:
            raise self._fail(f"could not send: {type(exc).__name__}") from exc

    async def recv(self) -> bytes:
        """The next message.  Raises ``ChannelError`` when the peer is gone or the frame is bad."""
        if self._dead is not None:
            raise ChannelError(f"the channel is closed ({self._dead})")
        try:
            prefix = await self._reader.readexactly(LENGTH_BYTES)
            length = int.from_bytes(prefix, "big")
            if not AEAD_TAG_BYTES <= length <= self._max + AEAD_TAG_BYTES:
                # Refused from the four bytes of the prefix: none of the body is read or kept.
                raise self._fail("the peer sent a frame outside the size limit")
            try:
                sealed = await self._reader.readexactly(length)
            except asyncio.CancelledError:
                # The prefix is consumed: the next read would start in the middle of a frame.
                self._fail("receiving was interrupted in the middle of a frame")
                raise
        except (asyncio.IncompleteReadError, OSError) as exc:
            raise self._fail(f"the connection was lost: {type(exc).__name__}") from exc
        if self._dead is not None:
            # Closed (or failed in ``send``) while this call was waiting.  Close is final: a
            # frame that still arrived is not opened and not handed out.
            raise ChannelError(f"the channel is closed ({self._dead})")
        if self._recv_counter >= MAX_COUNTER:
            raise self._fail("the receive counter is exhausted")
        try:
            data = self._recv.decrypt(_frame_nonce(self._recv_counter), sealed, prefix)
        except InvalidTag:
            raise self._fail("a frame did not authenticate") from None
        self._recv_counter += 1
        return data

    def abort(self) -> None:
        """Close the transport now, without waiting.  Safe to call more than once.

        Output the peer has not taken yet is thrown away and the socket is released at once.
        """
        if self._dead is None:
            self._dead = "closed"
        _abort_stream(self._writer)

    async def close(self) -> None:
        """Close the transport.  Safe to call more than once.

        What is still buffered gets ``CLOSE_TIMEOUT_S`` to be delivered; a peer that does not
        take it in that time is cut off, so this call never waits for a peer for longer.
        """
        if self._dead is None:
            self._dead = "closed"
        try:
            self._writer.close()
            await within(CLOSE_TIMEOUT_S, self._writer.wait_closed())
        except asyncio.CancelledError:
            _abort_stream(self._writer)
            raise
        except Exception:  # noqa: BLE001 - too slow, or the transport is already broken
            pass
        _abort_stream(self._writer)


async def _handshake(
    reader: ByteReader,
    writer: ByteWriter,
    *,
    key: SigningKey,
    chain_id: str,
    genesis_hash: bytes,
    initiator: bool,
    allowed: Allowed,
    expected: Optional[bytes],
    max_frame_bytes: int,
) -> Channel:
    private = X25519PrivateKey.generate()
    my_eph = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    my_nonce = secrets.token_bytes(NONCE_BYTES)
    try:
        writer.write(MAGIC + bytes([VERSION]) + my_eph + my_nonce)
        await writer.drain()
        hello = await reader.readexactly(HELLO_BYTES)
    except (asyncio.IncompleteReadError, OSError, RuntimeError) as exc:
        raise HandshakeError(f"the connection was lost during the handshake: {type(exc).__name__}") from exc
    if hello[: len(MAGIC)] != MAGIC or hello[len(MAGIC)] != VERSION:
        raise HandshakeError("the peer does not speak this protocol version")
    peer_eph = hello[len(MAGIC) + 1 : len(MAGIC) + 1 + EPHEMERAL_BYTES]
    peer_nonce = hello[len(MAGIC) + 1 + EPHEMERAL_BYTES :]
    try:
        secret = private.exchange(X25519PublicKey.from_public_bytes(peer_eph))
    except ValueError as exc:  # the library refuses an all-zero result itself
        raise HandshakeError("the key exchange produced an all-zero secret") from exc
    if secret == _ZERO_SECRET:
        raise HandshakeError("the key exchange produced an all-zero secret")

    if initiator:
        i_eph, r_eph, i_nonce, r_nonce = my_eph, peer_eph, my_nonce, peer_nonce
        my_role, peer_role = INITIATOR, RESPONDER
    else:
        i_eph, r_eph, i_nonce, r_nonce = peer_eph, my_eph, peer_nonce, my_nonce
        my_role, peer_role = RESPONDER, INITIATOR
    transcript = tagged_hash(
        _TAG_TRANSCRIPT, chain_id.encode("utf-8"), genesis_hash, i_eph, r_eph, i_nonce, r_nonce
    )
    keys = HKDF(algorithm=hashes.SHA256(), length=64, salt=transcript, info=_HKDF_INFO).derive(secret)
    k_i2r, k_r2i = keys[:32], keys[32:]
    # Until the peer has proved who it is, it gets to send exactly one small frame: the
    # limit is the size of the authentication, not the limit for messages.
    channel = Channel(
        reader,
        writer,
        send_key=k_i2r if initiator else k_r2i,
        recv_key=k_r2i if initiator else k_i2r,
        max_frame_bytes=AUTH_BYTES,
        role=my_role,
    )

    def sign_bytes(role: str) -> bytes:
        return handshake_sign_bytes(
            chain_id=chain_id,
            genesis_hash=genesis_hash,
            initiator_eph=i_eph,
            responder_eph=r_eph,
            initiator_nonce=i_nonce,
            responder_nonce=r_nonce,
            role=role,
        )

    try:
        await channel.send(key.public_key + key.sign(SIG_TAG_HANDSHAKE, sign_bytes(my_role)))
        auth = await channel.recv()
    except ChannelError as exc:
        # Also what a peer of another chain or genesis runs into: its keys differ.
        raise HandshakeError(f"the handshake failed: {exc}") from exc
    if len(auth) != AUTH_BYTES:
        raise HandshakeError("malformed handshake authentication")
    peer_key, signature = auth[: sigs.PUBLIC_KEY_BYTES], auth[sigs.PUBLIC_KEY_BYTES :]
    if peer_key == key.public_key:
        raise HandshakeError("the peer uses this node's own key")
    if expected is not None and peer_key != expected:
        raise HandshakeError("the peer is not the node that was dialled")
    if not _is_allowed(allowed, peer_key):
        raise HandshakeError("the peer's key is not allowed")
    if not sigs.verify(peer_key, SIG_TAG_HANDSHAKE, sign_bytes(peer_role), signature):
        raise HandshakeError("the peer's handshake signature is invalid")
    channel._peer_key = peer_key
    channel._max = max_frame_bytes
    return channel


async def open_channel(
    reader: ByteReader,
    writer: ByteWriter,
    *,
    key: SigningKey,
    chain_id: str,
    genesis_hash: bytes,
    initiator: bool,
    allowed: Allowed,
    expected: Optional[bytes] = None,
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    timeout_s: float = DEFAULT_HANDSHAKE_TIMEOUT_S,
) -> Channel:
    """Run the handshake over an open stream and return the channel.

    ``allowed`` is the set of node keys this node talks to (or a predicate);
    ``expected``, if given, is the one key the peer must have.  On any failure
    the stream is closed and ``HandshakeError`` is raised.
    """
    if not isinstance(key, SigningKey):
        raise HandshakeError("a node key is required")
    if not isinstance(chain_id, str) or not chain_id:
        raise HandshakeError("a chain id is required")
    if not isinstance(genesis_hash, bytes) or len(genesis_hash) != 32:
        raise HandshakeError("the genesis hash is 32 bytes")
    if isinstance(max_frame_bytes, bool) or not isinstance(max_frame_bytes, int):
        raise HandshakeError("max_frame_bytes must be an integer")
    if not MIN_FRAME_LIMIT <= max_frame_bytes <= MAX_FRAME_LIMIT:
        raise HandshakeError("max_frame_bytes out of range")
    try:
        return await within(
            timeout_s,
            _handshake(
                reader,
                writer,
                key=key,
                chain_id=chain_id,
                genesis_hash=genesis_hash,
                initiator=initiator,
                allowed=allowed,
                expected=expected,
                max_frame_bytes=max_frame_bytes,
            ),
        )
    except BaseException as exc:
        _abort_stream(writer)
        if isinstance(exc, asyncio.TimeoutError):
            raise HandshakeError("the handshake took too long") from None
        raise
