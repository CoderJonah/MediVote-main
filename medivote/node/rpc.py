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
``GET  /v1/status``            ``{chain_id, height, tip_hash, genesis_hash, validators_hash, time_ms}``
``GET  /v1/blocks/<height>``   ``{block, commit}``: hex of ``Block.encode()`` and of the commit's canonical JSON
``POST /v1/txs``               body ``{"tx": "<hex of Tx.encode()>"}`` -> ``{tx_id, content_id}``
``GET  /v1/txs/<tx_id>``       ``{height, index, tx, proof}`` (Merkle proof under the header's ``tx_root``)
``GET  /v1/state?key=<key>``   ``{key, value, height, state_root, proof}``; ``value`` and ``proof`` null when absent

``add_route`` adds more.  A handler is a plain function of a :class:`Request`
that returns a JSON value or raises :class:`RpcError`.

Static files are served only when a directory is configured, only for ``GET``
outside ``/v1/``, only regular files inside that directory (after resolving
links), never dot files, with a strict Content-Security-Policy.  CORS headers
are sent only when an origin is configured.

Not provided: TLS, authentication, rate limiting per client, keep-alive.
Put a reverse proxy in front for anything that is not loopback.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from ..chain.driver import ChainDriver
from ..chain.mempool import MempoolFull
from ..chain.state import ReadOnlyState, is_state_key
from ..chain.store import NotFound
from ..chain.tx import Tx
from ..codec import MAX_SAFE_INT, canonical_bytes, from_hex, to_hex
from ..errors import EncodingError, MediVoteError, ValidationError

MAX_TARGET_CHARS = 2048
MAX_HEADERS = 64
MAX_QUERY_FIELDS = 16
MAX_STATIC_BYTES = 16 * 1024 * 1024
MAX_ROUTES = 256
API_PREFIX = "/v1/"
LINGER_S = 0.5  # how long a finished connection is kept to take in what the client is still sending
LINGER_BYTES = 1024 * 1024

STATIC_CSP = (
    "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
)
API_CSP = "default-src 'none'; frame-ancestors 'none'"

_CONTENT_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".ico": "image/x-icon",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".mjs": "text/javascript; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".txt": "text/plain; charset=utf-8",
    ".wasm": "application/wasm",
}
_REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    411: "Length Required",
    413: "Content Too Large",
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
_STATIC_SEGMENT_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}")
_LOG = logging.getLogger(__name__)


class RpcError(MediVoteError):
    """An error a handler wants the client to see: HTTP status, a short code, a message."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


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


def _error(status: int, code: str, message: str, allow: Optional[str] = None) -> _Response:
    return _Response(status, canonical_bytes({"error": {"code": code, "message": message}}), allow=allow)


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
    ) -> None:
        self._driver = driver
        self._host = host
        self._port = port
        self._submit = submit_tx if submit_tx is not None else driver.submit_tx
        self._max_body = max_body_bytes
        self._max_header = max_header_bytes
        self._max_connections = max_connections
        self._timeout = request_timeout_s
        self._cors = cors_origin
        self._static = None if static_dir is None else os.path.realpath(static_dir)
        self._routes: list[tuple[str, re.Pattern[str], tuple[str, ...], Handler]] = []
        self._server: Optional[asyncio.base_events.Server] = None
        self._open = 0
        self._connections: set[asyncio.Task[None]] = set()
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
        return {
            "chain_id": genesis.chain_id,
            "genesis_hash": to_hex(genesis.hash()),
            "height": request.height,
            "time_ms": request.time_ms,
            "tip_hash": to_hex(self._driver.store.tip_hash),
            "validators_hash": to_hex(genesis.validators_hash),
        }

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
            self._submit(tx)
        except MempoolFull as exc:
            raise RpcError(503, "mempool_full", "the node has no room for more transactions now") from exc
        except ValidationError as exc:
            raise RpcError(400, "invalid_tx", str(exc)) from exc
        return {"content_id": to_hex(tx.content_id), "tx_id": to_hex(tx.tx_id)}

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

    def _dispatch(self, method: str, target: str, body: Optional[bytes]) -> _Response:
        """Answer one request.  Never raises."""
        try:
            path, _, query_text = target.partition("?")
            if not path.startswith("/") or "#" in target:
                return _error(400, "bad_request", "malformed request target")
            if not path.startswith(API_PREFIX):
                if method == "GET" and self._static is not None:
                    return self._serve_static(path)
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
                return _Response(200, canonical_bytes(handler(request)))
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
            return _error(status, str(exc.code)[:64], str(exc.message)[:512])
        except NotFound:
            return _error(404, "not_found", "not found")
        except Exception:  # noqa: BLE001 - whatever went wrong, the client learns nothing about it
            _LOG.exception("unexpected error in an RPC handler")
            return _error(500, "internal", "internal error")

    def _serve_static(self, path: str) -> _Response:
        root = self._static
        assert root is not None
        not_found = _error(404, "not_found", "no such file")
        try:
            decoded = urllib.parse.unquote(path, errors="strict")
        except UnicodeDecodeError:
            return not_found
        segments = decoded[1:].split("/")
        if segments[-1] == "":
            segments[-1] = "index.html"
        # No empty, dot-leading or odd segments: "..", ".git", "a\\b", "c:" and NUL never get to the disk.
        if not all(_STATIC_SEGMENT_RE.fullmatch(segment) for segment in segments):
            return not_found
        try:
            resolved = os.path.realpath(os.path.join(root, *segments))
            if os.path.commonpath([root, resolved]) != root or not os.path.isfile(resolved):
                return not_found
            if os.path.getsize(resolved) > MAX_STATIC_BYTES:
                return not_found
            with open(resolved, "rb") as handle:
                data = handle.read(MAX_STATIC_BYTES + 1)
        except (OSError, ValueError):
            return not_found
        if len(data) > MAX_STATIC_BYTES:
            return not_found
        kind = _CONTENT_TYPES.get(os.path.splitext(resolved)[1].lower(), "application/octet-stream")
        return _Response(200, data, content_type=kind, static=True)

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
        ]
        if not response.static:
            lines.append("Cache-Control: no-store")
        if response.allow:
            lines.append(f"Allow: {response.allow}")
        if self._cors is not None:
            lines.append(f"Access-Control-Allow-Origin: {self._cors}")
            lines.append("Vary: Origin")
            if response.status == 204:
                lines.append("Access-Control-Allow-Methods: GET, POST, OPTIONS")
                lines.append("Access-Control-Allow-Headers: Content-Type")
                lines.append("Access-Control-Max-Age: 600")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + response.body

    async def _read_request(self, reader: asyncio.StreamReader) -> _Response:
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
        return self._dispatch(method, target, body)

    @staticmethod
    async def _discard(reader: asyncio.StreamReader) -> None:
        remaining = LINGER_BYTES
        while remaining > 0:
            chunk = await reader.read(min(remaining, 65536))
            if not chunk:
                return
            remaining -= len(chunk)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._connections.add(task)
        self._open += 1
        try:
            if self._open > self._max_connections:
                response = _error(503, "busy", "too many connections")
            else:
                try:
                    response = await asyncio.wait_for(self._read_request(reader), self._timeout)
                except asyncio.TimeoutError:
                    response = _error(408, "timeout", "the request took too long")
                except (asyncio.IncompleteReadError, OSError):
                    return
            writer.write(self._render(response))
            await asyncio.wait_for(writer.drain(), self._timeout)
            if self._open <= 2 * self._max_connections:
                # Closing with unread input makes the system reset the connection, which can
                # destroy the answer on its way.  Say "done", then swallow a bounded rest.
                if writer.can_write_eof():
                    writer.write_eof()
                await asyncio.wait_for(self._discard(reader), min(self._timeout, LINGER_S))
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            self._open -= 1
            if task is not None:
                self._connections.discard(task)
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    # -- life cycle ----------------------------------------------------------------------------

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._serve, host=self._host, port=self._port, limit=self._max_header
        )

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        server.close()
        tasks = list(self._connections)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            await asyncio.wait_for(server.wait_closed(), 1.0)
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
