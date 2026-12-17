"""A small HTTP/1.1 JSON API for clients, standard library only.

One request per connection (``Connection: close``), a time limit on the whole
exchange, a size limit on the header block and on the body, a limit on the
number of open connections.  Every answer is JSON; an error is
``{"error": {"code", "message"}}`` and never carries a traceback or the text
of an unexpected exception.

Everything a route reads is *committed*: the block store and the state after
the last committed block.  Nothing shows the mempool or a block being decided.
``time_ms`` is the chain's time (the time of the last committed block; the
genesis time before the first), not this machine's clock, so two nodes at the
same height give the same answers.

Routes
------
``GET  /v1/status``            ``{chain_id, height, tip_hash, genesis_hash, validators_hash, time_ms}``, and
                               ``signing_blocked`` while this node's validator may not sign (below)
``GET  /v1/blocks/<height>``   ``{block, commit}``: hex of ``Block.encode()`` and of the commit's canonical JSON
``POST /v1/txs``               body ``{"tx": "<hex of Tx.encode()>"}`` -> ``{tx_id, content_id}``
``GET  /v1/txs/<tx_id>``       ``{height, index, tx, proof}`` (Merkle proof under the header's ``tx_root``)
``GET  /v1/state?key=<key>``   ``{key, value, height, state_root, proof}``; ``value`` and ``proof`` null when absent

``signing_blocked`` is the one thing in ``/v1/status`` that is about this node
and not about the chain.  It is left out while nothing keeps the node from
signing (also for a node that has no validator key and never signs): the
answer then has exactly the six fields it always had, for clients that compare
the whole answer.  Otherwise it is one sentence that says why this validator
follows the chain without signing at the height being decided (its sign guard
rules the height out after a restore or a lost guard file,
``ChainDriver.signing_blocked``; or its consensus log failed,
``ChainDriver.wal_error``).

``add_route`` adds more.  A handler is a plain function of a :class:`Request`
that returns a JSON value or raises :class:`RpcError`.

Static files are served only when a directory is configured, only for ``GET``
outside ``/v1/`` (API routes always win over files); ``medivote.node.static``
says which files and with which headers.  CORS headers are sent only when an
origin is configured.

What a hostile client meets
---------------------------
* *Slow sender.*  The whole request, header and body, has ``request_timeout_s``.
* *Slow reader.*  The answer has the same time to leave, plus its size
  divided by ``MIN_SEND_RATE`` (so a megabyte may take sixteen seconds
  longer); then the connection is reset and what was not sent is dropped.
  Until then the connection counts against the limit.  Without that a client
  that asks for a large answer and never reads it would keep the answer in
  memory after its connection stopped counting, as often as it likes.
* *Many connections.*  At most ``max_connections`` are read at a time; the
  next ones get a 503 at once.  An idle connection holds its place for at most
  the time limit.  There is no limit per client address: behind a reverse
  proxy every client has the proxy's address.
* *Oversized or malformed requests.*  Limits on the header block, the number
  of headers, the target and the body; one strict grammar for the request
  line and the headers; a repeated header, a ``Transfer-Encoding`` or a body
  on a ``GET`` is refused, so this server and a proxy in front of it cannot
  disagree about where a request ends.
* *Costly questions.*  Handlers run on the event loop, the one consensus runs
  on.  A ``GET`` whose handler used more than ``SLOW_HANDLER_S`` of processor
  time (the roll of a large election can) marks its path as costly; after
  such an answer every costly path rests for ``SLOW_REST`` times what it cost
  and answers ``503 busy`` with a ``Retry-After`` meanwhile.  So whatever is
  asked and however often, costly answers take at most about a fifth of the
  loop's time.  Paths that are not costly are never refused for this.
* *Costly transactions.*  Validating a submitted transaction also runs on
  that loop, and a ballot with a large ring takes about half a second to
  refuse.  The work is bounded by the driver, not here: a node builds its
  driver with ``check_budget`` (``medivote.node.service``; one block's worth
  of work between two blocks unless ``limits.tx_check_budget`` says
  otherwise), and what is submitted beyond it is answered ``503
  mempool_full`` with a ``Retry-After`` and is not looked at, not even its
  signature.  The same budget covers what peers pass on.  An ``RpcServer``
  over a driver that was built without a budget validates everything it is
  sent.
* *One client that uses the whole budget.*  Refusing an invalid ballot costs
  its sender nothing, so one sender could spend the whole budget and every
  honest voter would get the 503.  A remote address that is not this machine
  (not loopback) may therefore use at most one part in
  ``tx_check_address_share`` (``limits.tx_check_address_share``, 4 unless
  set; 1 switches it off) of the budget between two blocks: its first
  transaction is always looked at, further ones only while what the node
  spent on that address stays within the share, and beyond it the address
  gets the same ``503 mempool_full`` without the transaction being looked
  at.  An IPv6 sender counts by its /64, an IPv4 sender by its address; at
  most ``MAX_SOURCES`` senders have accounts between two blocks and the rest
  share one.  The address is the one the connection comes from: no
  ``Forwarded`` or ``X-Forwarded-For`` header is believed, anybody can write
  those.  **Behind a reverse proxy on this machine every client has the
  address 127.0.0.1, which has no share: the proxy must limit how often one
  client may ``POST /v1/txs``.**  Behind a proxy on another machine all
  clients together have that machine's share.  What this does not stop:
  somebody with more addresses than ``tx_check_address_share`` (a botnet, or
  IPv6 /64s to spare) still spends the whole budget.
* *Reflected values.*  Nothing from a request is ever put into a response
  header.  Error messages are fixed sentences or the chain's own validation
  messages, cut to 512 printable characters, and always inside JSON.
* *DNS rebinding.*  A web page on another site can point its own host name at
  127.0.0.1 and have the visitor's browser call this API as if it were that
  site's.  So a request is answered only if it names a ``Host`` and the name
  is expected: by default, while the server listens on loopback,
  ``localhost``, ``127.0.0.1`` and ``[::1]``; a list of names when one is
  configured (``allowed_hosts``; ``("*",)`` switches the check off).  A
  server that listens elsewhere checks only against a configured list.
  While the check is on, an HTTP/1.1 request without a ``Host`` is refused
  with 400, as the protocol demands (RFC 9112, 3.2).  An HTTP/1.0 request
  may leave it out and is answered: no browser can be made to send one, so
  it cannot be a rebinding page, and whoever can send it by hand reaches the
  port already.

Not provided: TLS, authentication, a rate limit per client on anything but
the work of validating transactions (above), keep-alive.
The server listens on 127.0.0.1 unless it is told otherwise; anything else
belongs behind a reverse proxy that adds TLS and decides who may call.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Sequence

from ..chain.app import DEFAULT_TX_COST
from ..chain.driver import ChainDriver
from ..chain.mempool import MempoolFull
from ..chain.state import ReadOnlyState, is_state_key
from ..chain.store import NotFound
from ..chain.tx import Tx
from ..codec import MAX_SAFE_INT, canonical_bytes, from_hex, to_hex
from ..errors import EncodingError, MediVoteError, ValidationError
from .aio import stop_accepting, stop_tasks, within
from .config import check_allowed_hosts
from .static import MAX_STATIC_BYTES, STATIC_CSP, StaticFiles  # noqa: F401 - both names stay importable from here

MAX_TARGET_CHARS = 2048
MAX_HEADERS = 64
MAX_QUERY_FIELDS = 16
MAX_ROUTES = 256
MAX_ERROR_CHARS = 512
MIN_SEND_RATE = 64 * 1024  # bytes a second: how slowly a client may take an answer beyond the time limit
SLOW_HANDLER_S = 0.25  # processor time of one GET handler from which its path counts as costly
SLOW_REST = 4  # after a costly answer, costly paths rest for this many times what it cost
MAX_SLOW_REST_S = 30.0
MAX_SLOW_PATHS = 256
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "[::1]")
API_PREFIX = "/v1/"
LINGER_S = 0.5  # how long a finished connection is kept to take in what the client is still sending
LINGER_BYTES = 1024 * 1024
DEFAULT_ADDRESS_SHARE = 4  # one remote address may use this part (1/4) of the check budget between two blocks
MAX_SOURCES = 4096  # remote addresses with an account of their own between two blocks; the rest share one
LOCAL_SOURCE = ""  # the source of a connection from this machine (loopback): it has no share
OTHER_SOURCES = "*"  # the one account of every address beyond MAX_SOURCES, and of an address nobody can name

API_CSP = "default-src 'none'; frame-ancestors 'none'"

_REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    411: "Length Required",
    413: "Content Too Large",
    421: "Misdirected Request",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    501: "Not Implemented",
    503: "Service Unavailable",
}
_METHODS = ("GET", "POST", "OPTIONS")
_SEGMENT = r"[A-Za-z0-9._~-]{1,256}"
_PARAM_RE = re.compile(r"<([a-z][a-z0-9_]{0,31})>")
_LITERAL_RE = re.compile(_SEGMENT)
_HEIGHT_RE = re.compile(r"[1-9][0-9]{0,15}")
_REQUEST_LINE_RE = re.compile(r"([A-Z]{1,16}) ([\x21-\x7e]+) HTTP/1\.[01]")
_HEADER_RE = re.compile(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([\x20-\x7e\t]*?)[ \t]*")
_HOST_HEADER_RE = re.compile(r"(.+?)(?::[0-9]{1,5})?")
_LOG = logging.getLogger(__name__)


class RpcError(MediVoteError):
    """An error a handler wants the client to see: HTTP status, a short code, a message."""

    def __init__(self, status: int, code: str, message: str, retry_after: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retry_after = retry_after  # seconds, sent as ``Retry-After``; ``None``: no such header


@dataclass(frozen=True)
class Request:
    """What a handler is given.  ``state`` is the committed state after block ``height``."""

    method: str
    path: str
    params: Mapping[str, str]
    query: Mapping[str, str]
    body: Any
    state: ReadOnlyState
    height: int
    time_ms: int


Handler = Callable[[Request], Any]


@dataclass(frozen=True)
class _Response:
    status: int
    body: bytes
    content_type: str = "application/json"
    static: bool = False
    allow: Optional[str] = None
    retry_after: Optional[int] = None


def _printable(text: object, limit: int) -> str:
    """``text`` cut to ``limit`` characters, with anything that is not printable replaced.

    An error message can quote what a client sent.  Whatever that was, the
    answer stays well-formed UTF-8 JSON on one line.
    """
    return "".join(c if c.isprintable() and not 0xD800 <= ord(c) <= 0xDFFF else "?" for c in str(text)[:limit])


def _error(status: int, code: str, message: str, allow: Optional[str] = None) -> _Response:
    body = {"error": {"code": _printable(code, 64), "message": _printable(message, MAX_ERROR_CHARS)}}
    return _Response(status, canonical_bytes(body), allow=allow)


def is_loopback_host(host: str) -> bool:
    """Whether a listening address is this machine only: ``localhost``, 127.0.0.0/8 or ``::1``."""
    if not isinstance(host, str):
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def source_key(host: object) -> str:
    """The name under which the work caused by a client at address ``host`` is counted.

    ``LOCAL_SOURCE`` for a loopback address (this machine; it is not limited).  An IPv4
    address counts for itself (also when it arrives as an IPv4-mapped IPv6 address), an
    IPv6 address by its /64: whoever has one IPv6 address usually has all of its /64.
    Anything that is not an address counts as ``OTHER_SOURCES``.
    """
    if not isinstance(host, str):
        return OTHER_SOURCES
    try:
        address = ipaddress.ip_address(host.partition("%")[0])  # an IPv6 scope ("%eth0") names no other sender
    except ValueError:
        return OTHER_SOURCES
    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        if mapped is None:
            if address.is_loopback:
                return LOCAL_SOURCE
            return f"{ipaddress.IPv6Address((int(address) >> 64) << 64)}/64"
        address = mapped
    return LOCAL_SOURCE if address.is_loopback else str(address)


def _host_names(allowed: Optional[Sequence[str]], listen_host: str) -> Optional[frozenset[str]]:
    """The ``Host`` names to accept, lower case, or ``None`` for any."""
    if allowed is None:
        if not is_loopback_host(listen_host):
            return None
        own = listen_host.lower()
        return frozenset({*LOOPBACK_HOSTS, f"[{own}]" if ":" in own and not own.startswith("[") else own})
    names = check_allowed_hosts(allowed)
    return None if names is None or names == ("*",) else frozenset(names)


def _compile(pattern: str) -> tuple[re.Pattern[str], tuple[str, ...]]:
    if not isinstance(pattern, str) or not pattern.startswith("/") or len(pattern) > 512:
        raise ValidationError("a route pattern starts with / and is at most 512 characters")
    parts, names = [], []
    for segment in pattern[1:].split("/"):
        match = _PARAM_RE.fullmatch(segment)
        if match:
            if match.group(1) in names:
                raise ValidationError("a route pattern names each parameter once")
            names.append(match.group(1))
            parts.append(f"({_SEGMENT})")
        elif _LITERAL_RE.fullmatch(segment):
            parts.append(re.escape(segment))
        else:
            raise ValidationError(f"invalid route segment {segment!r}")
    return re.compile("/" + "/".join(parts)), tuple(names)


class RpcServer:
    """The HTTP API of one node.  See the module docstring."""

    def __init__(
        self,
        *,
        driver: ChainDriver,
        host: str = "127.0.0.1",
        port: int = 0,
        submit_tx: Optional[Callable[[Tx], None]] = None,
        max_body_bytes: int = 1024 * 1024,
        max_header_bytes: int = 16 * 1024,
        max_connections: int = 64,
        request_timeout_s: float = 10.0,
        cors_origin: Optional[str] = None,
        static_dir: Optional[str] = None,
        allowed_hosts: Optional[Sequence[str]] = None,
        tx_check_address_share: int = DEFAULT_ADDRESS_SHARE,
    ) -> None:
        share = tx_check_address_share
        if isinstance(share, bool) or not isinstance(share, int) or share < 1:
            raise ValidationError("tx_check_address_share must be a positive integer (1: no share per address)")
        self._driver = driver
        self._host = host
        self._port = port
        self._submit = submit_tx if submit_tx is not None else driver.submit_tx
        self._max_body = max_body_bytes
        self._max_header = max_header_bytes
        self._max_connections = max_connections
        self._timeout = request_timeout_s
        self._cors = cors_origin
        self._static = None if static_dir is None else StaticFiles(static_dir)
        self._hosts = _host_names(allowed_hosts, host)
        self._routes: list[tuple[str, re.Pattern[str], tuple[str, ...], Handler]] = []
        self._server: Optional[asyncio.base_events.Server] = None
        self._open = 0
        self._stopped = False  # from stop() on, no request is answered any more
        self._connections: set[asyncio.Task[None]] = set()
        self._address_share = share
        self._source = LOCAL_SOURCE  # who sent the request being dispatched (dispatching never waits)
        self._spent_by: dict[str, int] = {}  # source -> what validating its transactions cost in this window
        self._spent_window: Optional[int] = None  # the driver's check window those sums belong to
        self._slow_paths: dict[str, None] = {}  # in the order they were found costly
        self._slow_until = 0.0  # time.monotonic() until which costly paths rest
        self.add_route("GET", "/v1/status", self._status)
        self.add_route("GET", "/v1/blocks/<height>", self._block)
        self.add_route("POST", "/v1/txs", self._post_tx)
        self.add_route("GET", "/v1/txs/<tx_id>", self._get_tx)
        self.add_route("GET", "/v1/state", self._state)

    # -- routes ----------------------------------------------------------------------------

    def add_route(self, method: str, pattern: str, handler: Handler) -> None:
        """Add a route.  ``pattern`` is literal segments and ``<name>`` parameters, e.g. ``/v1/elections/<id>``.

        A parameter matches one segment of 1 to 256 characters out of
        ``A-Z a-z 0-9 . _ ~ -``.  The handler gets a :class:`Request` (for a
        ``POST``, ``body`` is the decoded JSON body) and returns a JSON value
        (no floats) or raises :class:`RpcError`.  Any other exception becomes
        a 500 that says nothing about it.  Routes are tried in the order added.
        """
        if method not in ("GET", "POST"):
            raise ValidationError("a route is for GET or POST")
        if not callable(handler):
            raise ValidationError("a route handler must be callable")
        if len(self._routes) >= MAX_ROUTES:
            raise ValidationError("too many routes")
        regex, names = _compile(pattern)
        self._routes.append((method, regex, names, handler))

    def _status(self, request: Request) -> Any:
        genesis = self._driver.genesis
        answer: dict[str, Any] = {
            "chain_id": genesis.chain_id,
            "genesis_hash": to_hex(genesis.hash()),
            "height": request.height,
            "time_ms": request.time_ms,
            "tip_hash": to_hex(self._driver.store.tip_hash),
            "validators_hash": to_hex(genesis.validators_hash),
        }
        blocked = self._signing_blocked()
        if blocked is not None:
            answer["signing_blocked"] = blocked  # only then: a healthy node's answer keeps its shape
        return answer

    def _signing_blocked(self) -> Optional[str]:
        """Why this node's validator signs nothing at the height being decided, or ``None``.

        The sign guard's reason first (a restore, a lost or old guard file), then a
        failed consensus log.  The sentences are the driver's own: they name heights
        and what the operator has to do, never a path or a key.
        """
        driver = self._driver
        reason = driver.signing_blocked or driver.wal_error
        return None if reason is None else _printable(reason, MAX_ERROR_CHARS)

    def _block(self, request: Request) -> Any:
        text = request.params["height"]
        if not _HEIGHT_RE.fullmatch(text):
            raise RpcError(400, "bad_height", "a block height is a positive decimal number")
        height = int(text)
        store = self._driver.store
        if height > store.height:
            raise RpcError(404, "not_found", "there is no block at that height yet")
        return {
            "block": to_hex(store.get_block(height).encode()),
            "commit": to_hex(canonical_bytes(store.get_commit(height).to_obj())),
        }

    def _post_tx(self, request: Request) -> Any:
        body = request.body
        if not isinstance(body, dict) or set(body) != {"tx"} or not isinstance(body["tx"], str):
            raise RpcError(400, "bad_request", 'the body is {"tx": "<hex of the encoded transaction>"}')
        try:
            tx = Tx.decode(from_hex(body["tx"]))
        except (EncodingError, ValidationError) as exc:
            raise RpcError(400, "invalid_tx", f"the transaction does not decode: {exc}") from exc
        try:
            self._submit_for(self._source, tx)
        except MempoolFull as exc:
            # No room, or the node (or this address) has had validated as much as it may before
            # the next block (``ChainDriver(check_budget=...)``): either way the next block changes it.
            wait = -(-self._driver.genesis.params.block_interval_ms // 1000)
            raise RpcError(
                503, "mempool_full", "the node has no room for more transactions now", max(1, min(wait, 3600))
            ) from exc
        except ValidationError as exc:
            raise RpcError(400, "invalid_tx", str(exc)) from exc
        return {"content_id": to_hex(tx.content_id), "tx_id": to_hex(tx.tx_id)}

    def _submit_for(self, source: str, tx: Tx) -> None:
        """``submit_tx`` for a client at ``source``, within that address's share of the check budget.

        The driver bounds what validating may cost between two blocks, for everybody together.
        Here one remote address is kept to a part of that, so that one sender of transactions
        that cost much to refuse (and cost it nothing) cannot use all of it.  The account of an
        address is what the driver really spent on its transactions (a transaction that is
        queued already, or was refused a moment ago, costs nothing), and it starts again
        whenever the driver's does.  Raises what ``submit_tx`` raises.
        """
        driver = self._driver
        budget = driver.check_budget
        if budget is None or self._address_share <= 1 or source == LOCAL_SOURCE or tx.tx_id in driver.mempool:
            # (What is queued already costs the driver a lookup: it is offered to the peers again
            # and answered as before, whoever sends it.)
            self._submit(tx)
            return
        window = driver.check_window()
        if window != self._spent_window:
            self._spent_window = window
            self._spent_by.clear()
        if source not in self._spent_by and len(self._spent_by) >= MAX_SOURCES:
            source = OTHER_SOURCES
        spent = self._spent_by.get(source, 0)
        if spent:
            try:
                cost = driver.app.tx_cost(tx)
            except ValidationError:
                cost = DEFAULT_TX_COST  # as the driver counts what has no handler or no cost
            if spent + cost > max(1, budget // self._address_share):
                # Nothing was learnt about the transaction, and nothing of the node's budget was used.
                raise MempoolFull("this address has had as many transactions validated as it may before the next block")
        before = driver.check_spent
        try:
            self._submit(tx)
        finally:
            now_window = driver.check_window()
            after = driver.check_spent  # read after the window: what was spent in the window that counts now
            if now_window != window:  # a new window began inside the call: whatever it holds is this call's
                self._spent_window = now_window
                self._spent_by.clear()
                before = 0
            if after > before:
                self._spent_by[source] = self._spent_by.get(source, 0) + (after - before)

    def _get_tx(self, request: Request) -> Any:
        try:
            tx_id = from_hex(request.params["tx_id"], 32)
        except EncodingError as exc:
            raise RpcError(400, "bad_tx_id", "a transaction id is 64 lower-case hex digits") from exc
        store = self._driver.store
        found = store.find_tx(tx_id)
        if found is None:
            raise RpcError(404, "not_found", "no committed block holds that transaction")
        height, index = found
        return {
            "height": height,
            "index": index,
            "proof": [to_hex(item) for item in store.tx_proof(height, index)],
            "tx": to_hex(store.get_block(height).txs[index].encode()),
        }

    def _state(self, request: Request) -> Any:
        key = request.query.get("key")
        if set(request.query) != {"key"} or not is_state_key(key):
            raise RpcError(400, "bad_key", "give exactly one query parameter, key, a valid state key")
        assert key is not None
        proof = request.state.proof(key)
        return {
            "height": request.height,
            "key": key,
            "proof": None if proof is None else proof.to_obj(),
            "state_root": to_hex(request.state.root()),
            "value": request.state.get(key),
        }

    # -- dispatch ----------------------------------------------------------------------------

    def _dispatch(self, method: str, target: str, body: Optional[bytes], source: str = LOCAL_SOURCE) -> _Response:
        """Answer one request.  Never raises.  ``source`` says who asks (``source_key``)."""
        self._source = source if isinstance(source, str) else OTHER_SOURCES
        try:
            path, _, query_text = target.partition("?")
            if not path.startswith("/") or "#" in target:
                return _error(400, "bad_request", "malformed request target")
            if not path.startswith(API_PREFIX):
                if method == "GET" and self._static is not None:
                    return self._serve_static(target)
                return _error(404, "not_found", "no such route")
            allowed: list[str] = []
            for route_method, regex, names, handler in self._routes:
                match = regex.fullmatch(path)
                if match is None:
                    continue
                if route_method != method:
                    allowed.append(route_method)
                    continue
                try:
                    pairs = urllib.parse.parse_qsl(
                        query_text,
                        keep_blank_values=True,
                        strict_parsing=bool(query_text),
                        max_num_fields=MAX_QUERY_FIELDS,
                        errors="strict",
                    )
                except ValueError:
                    return _error(400, "bad_request", "malformed query string")
                query = dict(pairs)
                if len(query) != len(pairs):
                    return _error(400, "bad_request", "a query parameter is given twice")
                decoded: Any = None
                if method == "POST":
                    try:
                        decoded = json.loads(
                            (body or b"").decode("utf-8"),
                            parse_float=_no_float,
                            parse_constant=_no_float,
                            object_pairs_hook=_no_duplicates,
                        )
                    except (ValueError, RecursionError):
                        return _error(400, "bad_request", "the body is not JSON (integers only, no repeated keys)")
                app = self._driver.app
                request = Request(
                    method=method,
                    path=path,
                    params=dict(zip(names, match.groups())),
                    query=query,
                    body=decoded,
                    state=app.state,
                    height=app.height,
                    time_ms=app.last_time_ms,
                )
                if method != "GET":
                    return _Response(200, canonical_bytes(handler(request)))
                resting = self._slow_until - time.monotonic()
                if path in self._slow_paths and resting > 0:
                    busy = _error(503, "busy", "this answer is costly and was asked for a moment ago; try again shortly")
                    return _Response(busy.status, busy.body, retry_after=int(resting) + 1)
                before = time.thread_time()
                answer = canonical_bytes(handler(request))
                cost = time.thread_time() - before
                if cost < SLOW_HANDLER_S:
                    self._slow_paths.pop(path, None)
                else:
                    self._slow_paths.pop(path, None)
                    self._slow_paths[path] = None
                    while len(self._slow_paths) > MAX_SLOW_PATHS:
                        self._slow_paths.pop(next(iter(self._slow_paths)))
                    rest = min(SLOW_REST * cost, MAX_SLOW_REST_S)
                    self._slow_until = max(self._slow_until, time.monotonic() + rest)
                return _Response(200, answer)
            if allowed:
                return _error(
                    405,
                    "method_not_allowed",
                    "that route does not take this method",
                    ", ".join(sorted(set(allowed))),
                )
            return _error(404, "not_found", "no such route")
        except RpcError as exc:
            status = exc.status if exc.status in _REASONS and exc.status >= 400 else 500
            refused = _error(status, str(exc.code), str(exc.message))
            wait = getattr(exc, "retry_after", None)
            if isinstance(wait, int) and not isinstance(wait, bool) and 0 < wait <= 86_400:
                return _Response(refused.status, refused.body, retry_after=wait)
            return refused
        except NotFound:
            return _error(404, "not_found", "not found")
        except Exception:  # noqa: BLE001 - whatever went wrong, the client learns nothing about it
            _LOG.exception("unexpected error in an RPC handler")
            return _error(500, "internal", "internal error")

    def _serve_static(self, target: str) -> _Response:
        """A file of the configured directory, or the one 404 every refusal gets (``static.py`` says which)."""
        assert self._static is not None
        found = self._static.lookup(target)  # the whole target: a query string names no file
        if found is None:
            return _error(404, "not_found", "no such file")
        return _Response(200, found.data, content_type=found.content_type, static=True)

    # -- HTTP ----------------------------------------------------------------------------------

    def _render(self, response: _Response) -> bytes:
        lines = [
            f"HTTP/1.1 {response.status} {_REASONS.get(response.status, 'Error')}",
            f"Content-Type: {response.content_type}",
            f"Content-Length: {len(response.body)}",
            "Connection: close",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            f"Content-Security-Policy: {STATIC_CSP if response.static else API_CSP}",
            "Cache-Control: no-store",
        ]
        if response.allow:
            lines.append(f"Allow: {response.allow}")
        if response.retry_after is not None:
            lines.append(f"Retry-After: {response.retry_after}")
        if self._cors is not None:
            lines.append(f"Access-Control-Allow-Origin: {self._cors}")
            lines.append("Vary: Origin")
            if response.status == 204:
                lines.append("Access-Control-Allow-Methods: GET, POST, OPTIONS")
                lines.append("Access-Control-Allow-Headers: Content-Type")
                lines.append("Access-Control-Max-Age: 600")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + response.body

    async def _read_request(self, reader: asyncio.StreamReader, source: str = LOCAL_SOURCE) -> _Response:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except asyncio.LimitOverrunError:
            return _error(431, "headers_too_large", "the request header block is too large")
        if len(head) > self._max_header:
            return _error(431, "headers_too_large", "the request header block is too large")
        try:
            lines = head[:-4].decode("ascii").split("\r\n")
        except UnicodeDecodeError:
            return _error(400, "bad_request", "malformed request")
        request_line = _REQUEST_LINE_RE.fullmatch(lines[0])
        if request_line is None or len(lines) - 1 > MAX_HEADERS:
            return _error(400, "bad_request", "malformed request")
        method, target = request_line.group(1), request_line.group(2)
        if len(target) > MAX_TARGET_CHARS:
            return _error(400, "bad_request", "the request target is too long")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            header = _HEADER_RE.fullmatch(line)
            if header is None or header.group(1).lower() in headers:
                return _error(400, "bad_request", "malformed or repeated header")
            headers[header.group(1).lower()] = header.group(2)
        if "transfer-encoding" in headers:
            return _error(501, "not_implemented", "transfer encodings are not supported")
        if self._hosts is not None:
            if "host" in headers:
                named = _HOST_HEADER_RE.fullmatch(headers["host"].lower())
                if named is None or named.group(1) not in self._hosts:
                    return _error(421, "wrong_host", "this server does not answer for that Host")
            elif not lines[0].endswith(" HTTP/1.0"):
                # HTTP/1.1 demands a Host, and every browser sends one.  Answering without it
                # would leave the check above to the good will of whoever writes the request.
                return _error(400, "bad_request", "an HTTP/1.1 request names a Host")
        if method not in _METHODS:
            return _error(405, "method_not_allowed", "only GET and POST are supported", "GET, POST")
        if method == "OPTIONS":
            if self._cors is None:
                return _error(405, "method_not_allowed", "cross-origin requests are not enabled", "GET, POST")
            return _Response(204, b"")
        body: Optional[bytes] = None
        length_text = headers.get("content-length")
        if method == "POST":
            if length_text is None:
                return _error(411, "length_required", "a POST needs a Content-Length")
            if not re.fullmatch(r"[0-9]{1,12}", length_text):
                return _error(400, "bad_request", "malformed Content-Length")
            if int(length_text) > self._max_body:
                return _error(413, "body_too_large", f"the body may be at most {self._max_body} bytes")
            body = await reader.readexactly(int(length_text))
        elif length_text not in (None, "0"):
            return _error(400, "bad_request", "a GET carries no body")
        if self._stopped:
            # The server was stopped while this request was being read: the driver and the
            # store behind the handlers may be closed by now.
            raise ConnectionAbortedError("the server is stopping")
        return self._dispatch(method, target, body, source)

    @staticmethod
    async def _discard(reader: asyncio.StreamReader) -> None:
        remaining = LINGER_BYTES
        while remaining > 0:
            chunk = await reader.read(min(remaining, 65536))
            if not chunk:
                return
            remaining -= len(chunk)

    @staticmethod
    def _source_of(writer: asyncio.StreamWriter) -> str:
        """The account (``source_key``) of the address a connection comes from."""
        try:
            peername = writer.get_extra_info("peername")
        except Exception:  # noqa: BLE001 - a transport that cannot say
            return OTHER_SOURCES
        if isinstance(peername, (tuple, list)) and peername:
            return source_key(peername[0])
        return OTHER_SOURCES

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._stopped:
            # Accepted in the very turn of the loop in which the server was stopped: stop() could
            # not cancel a task that had not begun.  It must not go on to read and answer.
            try:
                writer.transport.abort()
            except Exception:  # noqa: BLE001
                pass
            return
        task = asyncio.current_task()
        if task is not None:
            self._connections.add(task)
        self._open += 1
        sent = False
        try:
            if self._open > self._max_connections:
                response = _error(503, "busy", "too many connections")
            else:
                try:
                    response = await within(self._timeout, self._read_request(reader, self._source_of(writer)))
                except asyncio.TimeoutError:
                    response = _error(408, "timeout", "the request took too long")
                except (asyncio.IncompleteReadError, OSError):
                    sent = True  # nothing to send: the client went away
                    return
            # drain() returns once everything is with the system (limit 0), or the time is up.
            writer.transport.set_write_buffer_limits(high=0)
            rendered = self._render(response)
            writer.write(rendered)
            await within(self._timeout + len(rendered) / MIN_SEND_RATE, writer.drain())
            sent = True
            if self._open <= 2 * self._max_connections:
                # Closing with unread input makes the system reset the connection, which can
                # destroy the answer on its way.  Say "done", then swallow a bounded rest.
                if writer.can_write_eof():
                    writer.write_eof()
                await within(min(self._timeout, LINGER_S), self._discard(reader))
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            self._open -= 1
            if task is not None:
                self._connections.discard(task)
            try:
                if sent:
                    writer.close()
                else:
                    # A client that did not take its answer in time: drop what is still queued
                    # for it.  close() would keep it in memory until the client reads it.
                    writer.transport.abort()
            except Exception:  # noqa: BLE001
                pass

    # -- life cycle ----------------------------------------------------------------------------

    async def start(self) -> None:
        if not is_loopback_host(self._host):
            # Whoever embeds the server hears it too, not only the command line's user.
            _LOG.warning(
                "the HTTP API listens on %s, not on loopback: it has no TLS and no authentication%s",
                _printable(self._host, 255),
                "" if self._hosts is not None else ", and it answers under any Host name",
            )
        self._stopped = False
        self._server = await asyncio.start_server(
            self._serve, host=self._host, port=self._port, limit=self._max_header
        )

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        self._stopped = True  # before anything else: a connection that begins from here on is dropped
        stop_accepting(server)
        await asyncio.sleep(0)  # a connection accepted a moment ago gets its transport before the server closes
        server.close()
        # Each connection ends at its next wait; one that does not is cancelled again, then left.
        await stop_tasks(list(self._connections), what="HTTP connection", patience=max(1.0, self._timeout))
        try:
            await within(1.0, server.wait_closed())
        except (asyncio.TimeoutError, OSError):
            pass

    @property
    def port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise ValidationError("the RPC server is not listening")
        port: int = self._server.sockets[0].getsockname()[1]
        return port


def _no_float(_: str) -> Any:
    raise ValueError("floats are not allowed")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out
