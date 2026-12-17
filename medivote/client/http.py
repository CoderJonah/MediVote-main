"""A small synchronous client for one node's HTTP interface (``medivote/node/rpc.py``, ``routes.py``).

Standard library only (``http.client``).  One request per connection, as the
node wants it.  The client is strict about what it accepts:

* it speaks plain ``http`` to the one host and port it was given and to
  nothing else: there is no redirect handling (a 3xx answer is an error), no
  proxy, no other scheme;
* every exchange has a time limit (connect, send and the whole answer, however
  slowly it arrives);
* an answer must carry a ``Content-Length`` within ``max_response_bytes``,
  must be ``application/json`` and must be *canonical* JSON (no floats, no
  repeated keys, one encoding), which is what the node always sends;
* every answer is checked for its exact shape (the key sets documented in
  ``node/rpc.py``, ``node/routes.py`` and ``docs/TRANSACTIONS.md``).

What is verified and what is the node's word
--------------------------------------------
A node can lie.  With the genesis document (the validator set) a client can
check some answers, and this module says for each method which kind it is.

**Verified against the genesis validators** (need ``genesis=``; raise
:class:`ProofError` when the check fails):

* :meth:`NodeClient.verified_block`: the block's body matches its header
  (``tx_root``, ``last_commit_hash``), the header is for this chain and this
  validator set, and the commit the node sent is a valid commit by a quorum
  of the genesis validators for exactly this block.
* :meth:`NodeClient.verified_state` for a key that is **present**: the
  Merkle proof shows ``key -> value`` under the ``state_root`` of the header
  of block ``height``, and that block is verified as above.  Everything
  :class:`VerifiedState` returns for a present key is of this kind, and so is
  everything the typed getters of ``medivote.election.queries`` compute from
  it.
* :meth:`NodeClient.find_tx`, :meth:`NodeClient.wait_for_tx` and
  :meth:`NodeClient.submit_and_wait` when the client has a genesis document:
  the transaction is at that place in a verified block.

**The node's word** (nothing a client could check is sent):

* :meth:`NodeClient.status` (only compared with the genesis document: chain
  id, genesis hash, validator set hash);
* that a state key is **absent** (the state tree has membership proofs
  only): :meth:`NodeClient.verified_state` says ``present=False`` and
  :class:`VerifiedState` returns ``None`` on the node's say-so.  A lying node
  can hide a key; it cannot invent one or change a value;
* *which* height an answer is for: a node can answer from an older committed
  state.  Every value was true at some verified height, not necessarily the
  newest;
* every election view (:meth:`NodeClient.elections` ... :meth:`NodeClient.result`):
  they are computed by the node from its state and come without a proof.
  They are checked for shape only.  Code that acts on what it reads (a
  trustee, a voter) reads the underlying state keys through
  :class:`VerifiedState` instead, see ``medivote/election/actors.py``;
* that a transaction was *not* included (a node can pretend not to know it).

Without a genesis document nothing is verified and the ``verified_*``
methods raise :class:`ProofError`.

Errors: :class:`TransportError` (no answer in time), :class:`ProtocolError`
(an answer the API does not allow), :class:`NodeError` (the node's own JSON
error; :class:`NotFound` for a 404, :class:`TxRefused` for a transaction the
node will not take), :class:`ProofError`, :class:`TxNotIncluded`.  All are
:class:`ClientError`, a ``MediVoteError``.
"""

from __future__ import annotations

import http.client
import re
import socket
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Optional

from ..chain.block import Block, commit_finalises, commit_hash, compute_tx_root
from ..chain.commit import Commit
from ..chain.genesis import Genesis
from ..chain.state import StateProof, is_state_key
from ..chain.tx import Tx
from ..codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, from_hex, to_hex
from ..errors import EncodingError, MediVoteError, ValidationError

DEFAULT_TIMEOUT_S = 10.0
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES_LIMIT = 64 * 1024 * 1024
MAX_ERROR_CHARS = 512
MAX_BUSY_RETRIES = 20
MAX_RETRY_WAIT_S = 2.0
BLOCK_CACHE = 64
DEFAULT_WAIT_BLOCKS = 20
DEFAULT_WAIT_S = 60.0
DEFAULT_POLL_S = 0.05
MAX_INDEX = 10**8 - 1  # the same bound as ``medivote.node.routes.MAX_INDEX``
MAX_LIMIT = 512

_HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_CODE_RE = re.compile(r"[\x20-\x7e]{1,64}")

_STATUS_KEYS = frozenset({"chain_id", "genesis_hash", "height", "time_ms", "tip_hash", "validators_hash"})
_BLOCK_KEYS = frozenset({"block", "commit"})
_SUBMIT_KEYS = frozenset({"content_id", "tx_id"})
_TX_KEYS = frozenset({"height", "index", "proof", "tx"})
_STATE_KEYS = frozenset({"height", "key", "proof", "state_root", "value"})
_VIEW_KEYS = frozenset({"data", "height"})
_ERROR_KEYS = frozenset({"code", "message"})

#: The exact top-level keys of every election view (``medivote.election.queries``).
ELECTION_ROW_KEYS = frozenset(
    {
        "ballot_count", "ballot_mode", "closes_at_ms", "created_height", "election_id",
        "opens_at_ms", "status", "stored_status", "tally_rule", "title",
    }
)  # fmt: skip
ELECTION_KEYS = frozenset(
    {
        "ballot_count", "ceremony_complete", "ceremony_hashes", "closed_height", "config",
        "created_height", "deadline_blocks", "deadlines", "decryption", "election_id",
        "election_key", "failure", "finished_height", "result", "ring_seed", "ring_seed_shares",
        "ring_sizes", "roll_count", "roll_digest", "roll_sealed", "status", "stored_status",
    }
)  # fmt: skip
CEREMONY_KEYS = frozenset(
    {
        "commitments", "complaint", "complete", "election_id", "election_key", "failure", "hashes",
        "pending_election_key", "ready", "share_proof_base", "shares", "threshold", "trustees",
    }
)  # fmt: skip
ROLL_KEYS = frozenset(
    {
        "count", "digest", "election_id", "keys", "ring_seed", "ring_seed_base", "ring_seed_height",
        "ring_seed_point", "ring_seed_shares", "ring_seed_used", "ring_size", "ring_sizes", "rings",
        "sealed",
    }
)  # fmt: skip
RING_KEYS = frozenset({"election_id", "index", "members"})
BALLOTS_KEYS = frozenset({"ballot_mode", "ballots", "count", "digest", "election_id", "start"})
DECRYPTION_KEYS = frozenset(
    {"batch_count", "batches", "combined", "election_id", "positions", "start", "status", "threshold"}
)
POSITIONS_KEYS = frozenset({"election_id", "first", "items", "positions", "threshold"})
RESULT_KEYS = frozenset(
    {
        "closed_height", "decryption_deadline_height", "election_id", "failure", "finished_height",
        "result", "status",
    }
)  # fmt: skip


# -- errors ----------------------------------------------------------------------------


class ClientError(MediVoteError):
    """Something went wrong between this client and the node."""


class TransportError(ClientError):
    """No complete answer arrived in time (refused, reset, timed out)."""


class ProtocolError(ClientError):
    """The node answered with something its API does not allow (shape, size, type, a redirect)."""


class ProofError(ClientError):
    """An answer that should be backed by the validators' signatures is not."""


class NodeError(ClientError):
    """The node's own error answer: HTTP ``status``, a short ``code`` and a ``message``."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"the node answered {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message


class NotFound(NodeError):
    """A 404: the chain (as this node tells it) has no such block, transaction, election or ring."""


class TxRefused(NodeError):
    """The node will not take the transaction (``400 invalid_tx``); ``message`` is the chain's reason."""


class TxNotIncluded(ClientError):
    """A submitted transaction was not seen in a block before the deadline."""


# -- values ----------------------------------------------------------------------------


@dataclass(frozen=True)
class NodeStatus:
    """``GET /v1/status``.  The node's word."""

    chain_id: str
    height: int
    time_ms: int
    tip_hash: bytes
    genesis_hash: bytes
    validators_hash: bytes


@dataclass(frozen=True)
class TxLocation:
    """Where a transaction is: block ``height``, position ``index``.  ``verified`` says whether that was checked."""

    tx_id: bytes
    height: int
    index: int
    tx: Tx
    verified: bool


@dataclass(frozen=True)
class StateAnswer:
    """``GET /v1/state``.  ``verified`` is true only for a present key whose proof was checked."""

    key: str
    value: Any
    present: bool
    height: int
    state_root: bytes
    verified: bool


@dataclass(frozen=True)
class View:
    """An election view: ``data`` as the node computed it at committed ``height``.  The node's word."""

    height: int
    data: Any


# -- helpers ---------------------------------------------------------------------------


def _printable(text: object, limit: int = MAX_ERROR_CHARS) -> str:
    """``text`` as one bounded line of printable characters (it came from the network)."""
    raw = text if isinstance(text, str) else repr(text)
    return "".join(c if c.isprintable() and not 0xD800 <= ord(c) <= 0xDFFF else "?" for c in raw[:limit])


def _is_int(value: object, low: int = 0, high: int = MAX_SAFE_INT) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _exact(obj: Any, keys: frozenset[str], what: str) -> dict[str, Any]:
    if not isinstance(obj, dict) or set(obj) != keys:
        raise ProtocolError(f"the node's {what} does not have exactly the documented keys")
    return obj


def _hex(value: Any, length: int, what: str) -> bytes:
    try:
        return from_hex(value, length)
    except EncodingError as exc:
        raise ProtocolError(f"the node's {what} is not {2 * length} lower-case hex digits") from exc


def election_id_hex(election_id: object) -> str:
    """The 64 hex digits of an election id given as 32 bytes or as that text.  ``ValidationError`` otherwise."""
    if isinstance(election_id, bytes) and len(election_id) == 32:
        return election_id.hex()
    if isinstance(election_id, str) and _HEX64_RE.fullmatch(election_id):
        return election_id
    raise ValidationError("an election id is 32 bytes (64 lower-case hex digits)")


def parse_node_url(url: object) -> tuple[str, int]:
    """``(host, port)`` of ``http://host:port``.  Anything else raises ``ValidationError``.

    No other scheme, no user name, no path, query or fragment: a client
    talks to the API root of one node.  An IPv6 address is written in brackets.
    """
    if not isinstance(url, str) or len(url) > 300 or not url.isascii() or not url.isprintable():
        raise ValidationError("a node address is written http://host:port")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError as exc:
        raise ValidationError("a node address is written http://host:port") from exc
    if parts.scheme != "http":
        raise ValidationError("a node address starts with http:// (the node speaks plain HTTP only)")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValidationError("a node address carries no user name or password")
    if parts.path not in ("", "/") or parts.query or parts.fragment or "?" in url or "#" in url:
        raise ValidationError("a node address has no path, query or fragment")
    if host is None or port is None:
        raise ValidationError("a node address names a host and a port: http://host:port")
    return host, port


def _check_host(host: object) -> str:
    if not isinstance(host, str) or not host.isascii():
        raise ValidationError("a node host is a name or an address")
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if ":" in bare:  # an IPv6 literal
        if not re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", bare):
            raise ValidationError("a node host is a name or an address")
        return bare
    if not _HOST_RE.fullmatch(bare):
        raise ValidationError("a node host is a name or an address")
    return bare


# -- the client ------------------------------------------------------------------------


class NodeClient:
    """One node's HTTP API.  See the module docstring for what is verified.

    ``host`` and ``port`` name the node (``NodeClient.from_url`` takes
    ``http://host:port``).  ``genesis`` is the chain's genesis document from
    a file the caller trusts; without it nothing can be verified.
    ``timeout_s`` bounds every single exchange.  ``max_response_bytes`` bounds
    every answer (default: room for the largest block of this chain in hex,
    or 16 MiB without a genesis document).  ``sleep`` and ``monotonic`` are
    for tests.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        genesis: Optional[Genesis] = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: Optional[int] = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._host = _check_host(host)
        if not _is_int(port, 1, 65535):
            raise ValidationError("a port is a number between 1 and 65535")
        if genesis is not None and not isinstance(genesis, Genesis):
            raise ValidationError("genesis must be a Genesis document")
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not 0 < timeout_s <= 600:
            raise ValidationError("timeout_s must be a number of seconds between 0 and 600")
        if max_response_bytes is None:
            max_response_bytes = DEFAULT_MAX_RESPONSE_BYTES
            if genesis is not None:
                max_response_bytes = min(
                    MAX_RESPONSE_BYTES_LIMIT, max(1024 * 1024, 2 * genesis.params.max_block_bytes + 1024 * 1024)
                )
        if not _is_int(max_response_bytes, 1024, MAX_RESPONSE_BYTES_LIMIT):
            raise ValidationError(f"max_response_bytes must be between 1024 and {MAX_RESPONSE_BYTES_LIMIT}")
        self._port = port
        self._genesis = genesis
        self._timeout = float(timeout_s)
        self._max_bytes = max_response_bytes
        self._sleep = sleep
        self._monotonic = monotonic
        self._blocks: OrderedDict[int, Block] = OrderedDict()

    @classmethod
    def from_url(cls, url: str, **kwargs: Any) -> "NodeClient":
        """A client for ``http://host:port`` (:func:`parse_node_url`); other arguments as the constructor's."""
        host, port = parse_node_url(url)
        return cls(host, port, **kwargs)

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._port

    @property
    def genesis(self) -> Optional[Genesis]:
        return self._genesis

    def __repr__(self) -> str:
        return f"NodeClient({self._host!r}, {self._port})"

    # -- HTTP --------------------------------------------------------------------------

    def _exchange(self, method: str, target: str, body: Optional[bytes]) -> tuple[int, Optional[str], bytes]:
        """One request on one connection: ``(status, Retry-After, body)``.  Bounded in time and size.

        The time limit is for the whole exchange, not for each read: the
        socket's own timeout only bounds the wait for the *next* bytes, so a
        node that lets its answer drip in (one byte of a header every few
        seconds, or "100 Continue" for ever) would otherwise hold a client
        for as long as it liked.  A watchdog shuts the connection down at the
        deadline, which ends whatever read is in progress.
        """
        deadline = self._monotonic() + self._timeout
        connection = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)
        expired = threading.Event()

        def cut() -> None:
            expired.set()
            sock = connection.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        watchdog = threading.Timer(self._timeout, cut)
        watchdog.daemon = True
        watchdog.start()
        try:
            headers = {"Accept": "application/json", "Connection": "close"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            connection.connect()
            if expired.is_set():  # connected only after the limit (the watchdog found no socket to shut)
                raise TransportError("the node did not answer in time")
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            if 300 <= status < 400:
                raise ProtocolError("the node answered with a redirect; this client follows none")
            if status != 200 and not 400 <= status <= 599:
                raise ProtocolError(f"the node answered with status {status}, which the API does not use")
            if response.getheader("Transfer-Encoding") is not None:
                raise ProtocolError("the node's answer uses a transfer encoding; the API sends none")
            length_text = response.getheader("Content-Length")
            if length_text is None or not re.fullmatch(r"[0-9]{1,12}", length_text):
                raise ProtocolError("the node's answer has no usable Content-Length")
            length = int(length_text)
            if length > self._max_bytes:
                raise ProtocolError(f"the node's answer is larger than {self._max_bytes} bytes")
            content_type = response.getheader("Content-Type") or ""
            if content_type.split(";")[0].strip().lower() != "application/json":
                raise ProtocolError("the node's answer is not application/json")
            chunks: list[bytes] = []
            remaining = length
            while remaining > 0:
                left = deadline - self._monotonic()
                if left <= 0:
                    raise TransportError("the node did not finish its answer in time")
                if connection.sock is not None:
                    connection.sock.settimeout(left)
                chunk = response.read(min(remaining, 65536))
                if not chunk:
                    if expired.is_set():
                        raise TransportError("the node did not finish its answer in time")
                    raise ProtocolError("the node's answer is shorter than its Content-Length")
                chunks.append(chunk)
                remaining -= len(chunk)
            return status, response.getheader("Retry-After"), b"".join(chunks)
        except ClientError:
            raise
        except TimeoutError as exc:
            raise TransportError("the node did not answer in time") from exc
        except (OSError, http.client.HTTPException) as exc:
            if expired.is_set():
                raise TransportError("the node did not finish its answer in time") from exc
            raise TransportError(f"could not talk to the node ({type(exc).__name__})") from exc
        finally:
            watchdog.cancel()
            connection.close()

    def _call(self, method: str, target: str, body: Any = None) -> Any:
        """The decoded JSON of a 200 answer.  A busy node (503) is asked again, a bounded number of times."""
        encoded = None if body is None else canonical_bytes(body)
        for attempt in range(MAX_BUSY_RETRIES + 1):
            status, retry_after, data = self._exchange(method, target, encoded)
            try:
                decoded = canonical_loads(data, max_bytes=self._max_bytes)
            except (EncodingError, RecursionError) as exc:
                raise ProtocolError("the node's answer is not canonical JSON") from exc
            if status == 200:
                return decoded
            error = _exact(decoded, frozenset({"error"}), "error answer")["error"]
            _exact(error, _ERROR_KEYS, "error answer")
            code, message = error["code"], error["message"]
            if not isinstance(code, str) or not _CODE_RE.fullmatch(code) or not isinstance(message, str):
                raise ProtocolError("the node's error answer is malformed")
            message = _printable(message)
            if status == 503 and attempt < MAX_BUSY_RETRIES:
                wait = 0.1
                if retry_after is not None and re.fullmatch(r"[0-9]{1,4}", retry_after):
                    wait = float(retry_after)
                self._sleep(min(max(wait, 0.05), MAX_RETRY_WAIT_S))
                continue
            if status == 404:
                raise NotFound(status, code, message)
            if status == 400 and code == "invalid_tx":
                raise TxRefused(status, code, message)
            raise NodeError(status, code, message)
        raise AssertionError("unreachable")  # pragma: no cover

    # -- the chain ---------------------------------------------------------------------

    def status(self) -> NodeStatus:
        """The node's chain id, height, tip and chain time.  **The node's word.**

        With a genesis document the chain id, genesis hash and validator set
        hash are compared with it; a node of another chain raises
        :class:`ProtocolError`.
        """
        obj = _exact(self._call("GET", "/v1/status"), _STATUS_KEYS, "status")
        if not isinstance(obj["chain_id"], str) or not _is_int(obj["height"]) or not _is_int(obj["time_ms"]):
            raise ProtocolError("the node's status is malformed")
        status = NodeStatus(
            chain_id=obj["chain_id"],
            height=obj["height"],
            time_ms=obj["time_ms"],
            tip_hash=_hex(obj["tip_hash"], 32, "tip hash"),
            genesis_hash=_hex(obj["genesis_hash"], 32, "genesis hash"),
            validators_hash=_hex(obj["validators_hash"], 32, "validators hash"),
        )
        genesis = self._genesis
        if genesis is not None and (
            status.chain_id != genesis.chain_id
            or status.genesis_hash != genesis.hash()
            or status.validators_hash != genesis.validators_hash
        ):
            raise ProtocolError("that node runs another chain than the genesis document describes")
        return status

    def block(self, height: int) -> tuple[Block, Commit]:
        """Block ``height`` and its commit, decoded strictly but **not verified** (the node's word)."""
        if not _is_int(height, 1, 10**16 - 1):
            raise ValidationError("a block height is a positive integer")
        obj = _exact(self._call("GET", f"/v1/blocks/{height}"), _BLOCK_KEYS, "block answer")
        limit = self._max_bytes if self._genesis is None else self._genesis.params.max_block_bytes
        try:
            block_bytes = from_hex(obj["block"])
            block = Block.decode(block_bytes, max_bytes=limit)
            if block.encode() != block_bytes:
                raise ProtocolError("the node's block is not in its one encoding")
            commit = Commit.from_obj(canonical_loads(from_hex(obj["commit"]), max_bytes=self._max_bytes))
        except ClientError:
            raise
        except MediVoteError as exc:
            raise ProtocolError(f"the node's block does not decode ({type(exc).__name__})") from exc
        if block.header.height != height:
            raise ProtocolError("the node sent a block of another height")
        return block, commit

    def _require_genesis(self) -> Genesis:
        if self._genesis is None:
            raise ProofError("nothing can be verified without the genesis document")
        return self._genesis

    def verified_block(self, height: int) -> Block:
        """Block ``height``, **verified**: body matches header, and a quorum of the genesis validators committed it.

        Raises :class:`ProofError` when it does not check out (or there is no
        genesis document) and :class:`NotFound` when the node has no such block.
        """
        genesis = self._require_genesis()
        cached = self._blocks.get(height)
        if cached is not None:
            self._blocks.move_to_end(height)
            return cached
        block, commit = self.block(height)
        header = block.header
        try:
            body_ok = header.tx_root == compute_tx_root(block.txs) and header.last_commit_hash == commit_hash(
                block.last_commit
            )
        except MediVoteError:
            body_ok = False
        if (
            header.chain_id != genesis.chain_id
            or header.validators_hash != genesis.validators_hash
            or not body_ok
        ):
            raise ProofError(f"block {height} from the node is not a block of this chain")
        if not commit_finalises(commit, genesis, height, block.hash()):
            raise ProofError(f"the commit the node sent for block {height} is not by a quorum of the validators")
        self._blocks[height] = block
        while len(self._blocks) > BLOCK_CACHE:
            self._blocks.popitem(last=False)
        return block

    # -- transactions ------------------------------------------------------------------

    def submit(self, tx: Tx) -> bytes:
        """Hand ``tx`` to the node; returns its ``tx_id``.  Says nothing about inclusion.

        Raises :class:`TxRefused` with the chain's reason when the node's
        check of the transaction against its committed state fails (also
        "transaction is already in a block" and "rejected recently: ...").
        """
        if not isinstance(tx, Tx):
            raise ValidationError("not a transaction")
        obj = _exact(self._call("POST", "/v1/txs", {"tx": to_hex(tx.encode())}), _SUBMIT_KEYS, "answer to a transaction")
        if _hex(obj["tx_id"], 32, "transaction id") != tx.tx_id or _hex(obj["content_id"], 32, "content id") != tx.content_id:
            raise ProtocolError("the node acknowledged another transaction than the one sent")
        return tx.tx_id

    def find_tx(self, tx_id: bytes) -> Optional[TxLocation]:
        """Where the transaction is, or ``None`` if the node knows no block with it (**the node's word**).

        With a genesis document a found transaction is **verified**: it is at
        that position in a :meth:`verified_block`.  Otherwise the place is
        the node's word and ``verified`` is false.
        """
        if not isinstance(tx_id, bytes) or len(tx_id) != 32:
            raise ValidationError("a transaction id is 32 bytes")
        try:
            obj = _exact(self._call("GET", f"/v1/txs/{tx_id.hex()}"), _TX_KEYS, "transaction answer")
        except NotFound:
            return None
        if not _is_int(obj["height"], 1) or not _is_int(obj["index"], 0, 10**6) or not isinstance(obj["proof"], list):
            raise ProtocolError("the node's transaction answer is malformed")
        try:
            tx = Tx.decode(from_hex(obj["tx"]))
        except MediVoteError as exc:
            raise ProtocolError("the node's transaction does not decode") from exc
        if tx.tx_id != tx_id:
            raise ProtocolError("the node sent another transaction than the one asked for")
        verified = False
        if self._genesis is not None:
            block = self.verified_block(obj["height"])
            if obj["index"] >= len(block.txs) or block.txs[obj["index"]].tx_id != tx_id:
                raise ProofError("the transaction is not where the node says it is")
            verified = True
        return TxLocation(tx_id=tx_id, height=obj["height"], index=obj["index"], tx=tx, verified=verified)

    def wait_for_tx(
        self,
        tx_id: bytes,
        *,
        max_blocks: int = DEFAULT_WAIT_BLOCKS,
        timeout_s: float = DEFAULT_WAIT_S,
        poll_s: float = DEFAULT_POLL_S,
    ) -> TxLocation:
        """Wait until the transaction is in a block: at most ``max_blocks`` more blocks and ``timeout_s`` seconds.

        Raises :class:`TxNotIncluded` at either deadline.  (That it was not
        included is the node's word; it may still be included later.)
        """
        if not _is_int(max_blocks, 1, 10**9):
            raise ValidationError("max_blocks must be a positive integer")
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise ValidationError("timeout_s must be a positive number of seconds")
        deadline = self._monotonic() + timeout_s
        last_height = self.status().height + max_blocks
        while True:
            found = self.find_tx(tx_id)
            if found is not None:
                return found
            if self.status().height > last_height:
                found = self.find_tx(tx_id)  # it may have arrived with the last block looked at
                if found is not None:
                    return found
                raise TxNotIncluded(f"the transaction was not in a block within {max_blocks} blocks")
            if self._monotonic() >= deadline:
                raise TxNotIncluded("the transaction was not in a block in time")
            self._sleep(max(0.0, min(poll_s, deadline - self._monotonic())))

    def submit_and_wait(
        self,
        tx: Tx,
        *,
        max_blocks: int = DEFAULT_WAIT_BLOCKS,
        timeout_s: float = DEFAULT_WAIT_S,
        poll_s: float = DEFAULT_POLL_S,
    ) -> TxLocation:
        """:meth:`submit`, then :meth:`wait_for_tx`.  Safe to repeat with the same transaction.

        A transaction the node refuses because it "is already in a block" is
        looked up and returned like one that was just included.
        """
        try:
            self.submit(tx)
        except TxRefused:
            found = self.find_tx(tx.tx_id)
            if found is None:
                raise
            return found
        return self.wait_for_tx(tx.tx_id, max_blocks=max_blocks, timeout_s=timeout_s, poll_s=poll_s)

    # -- state -------------------------------------------------------------------------

    def state(self, key: str) -> StateAnswer:
        """The value of one state key as the node tells it: **the node's word**, proof not checked."""
        return self._state(key, verify=False)

    def verified_state(self, key: str) -> StateAnswer:
        """The value of one state key, **verified when present** (see the module docstring).

        A present key comes back with ``verified=True`` or raises
        :class:`ProofError`.  An absent key comes back with ``present=False``
        and ``verified=False``: absence is the node's word.
        """
        self._require_genesis()
        return self._state(key, verify=True)

    def _state(self, key: str, *, verify: bool) -> StateAnswer:
        if not is_state_key(key):
            raise ValidationError("a state key is 1 to 256 printable ASCII characters")
        target = "/v1/state?key=" + urllib.parse.quote(key, safe="")
        obj = _exact(self._call("GET", target), _STATE_KEYS, "state answer")
        if obj["key"] != key or not _is_int(obj["height"]):
            raise ProtocolError("the node's state answer is for another key or malformed")
        height: int = obj["height"]
        root = _hex(obj["state_root"], 32, "state root")
        if obj["proof"] is None:
            if obj["value"] is not None:
                raise ProtocolError("the node sent a state value without its proof")
            return StateAnswer(key=key, value=None, present=False, height=height, state_root=root, verified=False)
        try:
            proof = StateProof.from_obj(obj["proof"])
            value_bytes = canonical_bytes(obj["value"])
        except MediVoteError as exc:
            raise ProtocolError("the node's state proof is malformed") from exc
        if proof.key != key or proof.value != value_bytes:
            raise ProtocolError("the node's state proof is about another key or value")
        if verify:
            if height < 1:
                raise ProofError("a state before the first block has no header to check it against")
            header = self.verified_block(height).header
            if header.state_root != root or not proof.verify(header.state_root):
                raise ProofError("the state proof does not match the state root the validators signed")
        return StateAnswer(key=key, value=obj["value"], present=True, height=height, state_root=root, verified=verify)

    def verified_view(self, *, min_height: int = 0) -> "VerifiedState":
        """A ``StateView`` over this node whose present values are all verified: :class:`VerifiedState`."""
        return VerifiedState(self, min_height=min_height)

    # -- election views (all the node's word) ------------------------------------------

    def _view(self, target: str, keys: Optional[frozenset[str]], election: Optional[str]) -> View:
        obj = _exact(self._call("GET", target), _VIEW_KEYS, "view")
        if not _is_int(obj["height"]):
            raise ProtocolError("the node's view has no usable height")
        data = obj["data"]
        if keys is not None:
            _exact(data, keys, "view")
            if data["election_id"] != election:
                raise ProtocolError("the node's view is about another election")
        return View(height=obj["height"], data=data)

    @staticmethod
    def _page(first: int, limit: int) -> None:
        if not _is_int(first, 0, MAX_INDEX) or not _is_int(limit, 1, MAX_LIMIT):
            raise ValidationError(f"a page starts at 0..{MAX_INDEX} and has 1..{MAX_LIMIT} entries")

    def elections(self) -> View:
        """``/v1/elections``: every election, oldest first.  **The node's word.**"""
        view = self._view("/v1/elections", None, None)
        if not isinstance(view.data, list):
            raise ProtocolError("the node's list of elections is not a list")
        for row in view.data:
            _exact(row, ELECTION_ROW_KEYS, "election row")
        return view

    def election(self, election_id: bytes | str) -> View:
        """``/v1/elections/<id>``: definition and phase (``election_json``).  **The node's word.**"""
        eid = election_id_hex(election_id)
        return self._view(f"/v1/elections/{eid}", ELECTION_KEYS, eid)

    def ceremony(self, election_id: bytes | str) -> View:
        """``/v1/elections/<id>/ceremony`` (``ceremony_json``).  **The node's word.**"""
        eid = election_id_hex(election_id)
        return self._view(f"/v1/elections/{eid}/ceremony", CEREMONY_KEYS, eid)

    def roll(self, election_id: bytes | str, *, keys: bool = True) -> View:
        """``/v1/elections/<id>/roll`` (``roll_json``; ``keys=False`` leaves keys and rings out).  **The node's word.**"""
        eid = election_id_hex(election_id)
        return self._view(f"/v1/elections/{eid}/roll?keys={1 if keys else 0}", ROLL_KEYS, eid)

    def ring(self, election_id: bytes | str, index: int) -> View:
        """``/v1/elections/<id>/rings/<index>`` (``ring_json``).  **The node's word.**"""
        eid = election_id_hex(election_id)
        if not _is_int(index, 0, MAX_INDEX):
            raise ValidationError("a ring index is a non-negative integer")
        return self._view(f"/v1/elections/{eid}/rings/{index}", RING_KEYS, eid)

    def ballots(self, election_id: bytes | str, start: int = 0, limit: int = 100) -> View:
        """``/v1/elections/<id>/ballots`` (``ballots_json``).  **The node's word.**"""
        eid = election_id_hex(election_id)
        self._page(start, limit)
        return self._view(f"/v1/elections/{eid}/ballots?start={start}&limit={limit}", BALLOTS_KEYS, eid)

    def decryption(self, election_id: bytes | str, start: int = 0, limit: int = 100) -> View:
        """``/v1/elections/<id>/decryption`` (``decryption_json``).  **The node's word.**"""
        eid = election_id_hex(election_id)
        self._page(start, limit)
        return self._view(f"/v1/elections/{eid}/decryption?start={start}&limit={limit}", DECRYPTION_KEYS, eid)

    def positions(self, election_id: bytes | str, first: int = 0, limit: int = MAX_LIMIT) -> View:
        """``/v1/elections/<id>/positions`` (``decryption_positions_json``).  **The node's word.**"""
        eid = election_id_hex(election_id)
        self._page(first, limit)
        return self._view(f"/v1/elections/{eid}/positions?first={first}&limit={limit}", POSITIONS_KEYS, eid)

    def result(self, election_id: bytes | str) -> View:
        """``/v1/elections/<id>/result`` (``result_json``).  **The node's word.**"""
        eid = election_id_hex(election_id)
        return self._view(f"/v1/elections/{eid}/result", RESULT_KEYS, eid)


class VerifiedState:
    """The committed state of a node as a read-only ``StateView``, every present value verified.

    ``get`` and ``has`` ask ``/v1/state`` and check the proof against a
    block the genesis validators committed (:meth:`NodeClient.verified_state`),
    so the typed getters of ``medivote.election.queries`` that read single
    keys (``get_config``, ``get_meta``, ``get_election_key``, ``get_ring``,
    ``get_dkg_transcript``, ``get_decryption_bases``, ...) work over it and
    return verified data.  Three limits, all of which only let a lying node
    *withhold*:

    * absence is the node's word (``get`` returns ``None``, ``has`` false);
    * each read is of the node's committed state at the time of that read,
      so two reads may be of different heights (``last_height`` is the
      height of the newest);
    * the state cannot be listed: ``iter_prefix`` raises ``ValidationError``.

    ``min_height`` narrows the second limit: an answer read at a height below
    it raises :class:`ProofError` instead of being used.  A caller that has
    learnt (from a verified read) that something happened at height ``h``
    sets it to ``h`` and can then be sure that every later answer is of a
    state at or after that block.
    """

    def __init__(self, client: NodeClient, *, min_height: int = 0) -> None:
        if not isinstance(client, NodeClient):
            raise ValidationError("a VerifiedState reads through a NodeClient")
        if not _is_int(min_height):
            raise ValidationError("min_height must be a non-negative integer")
        client._require_genesis()
        self._client = client
        self.min_height = min_height
        self.last_height = 0

    def answer(self, key: str) -> StateAnswer:
        """The whole answer for ``key`` (value, height, whether it is present)."""
        answer = self._client.verified_state(key)
        if answer.height < self.min_height:
            raise ProofError(
                f"the node answered from the state at height {answer.height}, older than height {self.min_height}"
            )
        self.last_height = max(self.last_height, answer.height)
        return answer

    def get(self, key: str) -> Any | None:
        return self.answer(key).value

    def has(self, key: str) -> bool:
        return self.answer(key).present

    def iter_prefix(self, prefix: str) -> Iterator[tuple[str, Any]]:
        raise ValidationError("a node's state cannot be listed over HTTP; ask for single keys")
