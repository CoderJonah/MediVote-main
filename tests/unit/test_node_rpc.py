"""The HTTP API: every route, every refusal, the limits, static files and CORS."""
import asyncio
import contextlib
import json
import os
import socket
import time

import pytest

from medivote.chain.mempool import MempoolFull
from medivote.errors import ValidationError
from medivote.node.config import Limits
from medivote.node import rpc as rpc_module
from medivote.node.rpc import API_CSP, STATIC_CSP, RpcError, RpcServer, _error, is_loopback_host

from .test_node_support import FAST, Chain, Cluster, get_json, http, wait_for


def run(coro):
    return asyncio.run(coro)


@contextlib.asynccontextmanager
async def serving(tmp_path, **config):
    """One validator that decides alone, with its API."""
    chain = Chain(n=1)
    cluster = Cluster(tmp_path / "data", chain=chain)
    node = await cluster.start(0, **config)
    try:
        yield node, chain
    finally:
        await cluster.stop_all()


def error_code(body):
    obj = json.loads(body)
    assert set(obj) == {"error"} and set(obj["error"]) == {"code", "message"}
    return obj["error"]["code"]


def test_status_and_blocks(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            await wait_for(lambda: node.height >= 2, what="two blocks")
            status, headers, body = await http(node.rpc_port, "GET", "/v1/status")
            info = json.loads(body)
            assert status == 200 and headers["content-type"] == "application/json"
            assert set(info) == {"chain_id", "height", "tip_hash", "genesis_hash", "validators_hash", "time_ms"}
            assert headers["connection"] == "close" and headers["x-content-type-options"] == "nosniff"
            assert headers["content-security-policy"] == API_CSP and headers["cache-control"] == "no-store"
            assert "access-control-allow-origin" not in headers
            block = node.driver.store.get_block(1)
            status, got = await get_json(node.rpc_port, "/v1/blocks/1")
            assert status == 200 and set(got) == {"block", "commit"}
            assert bytes.fromhex(got["block"]) == block.encode()
            for bad in ("0", "01", "abc", "-1", "1.0", "9" * 17):
                status, _, body = await http(node.rpc_port, "GET", f"/v1/blocks/{bad}")
                assert status == 400 and error_code(body) == "bad_height", bad
            status, _, body = await http(node.rpc_port, "GET", "/v1/blocks/999999")
            assert status == 404 and error_code(body) == "not_found"

    run(scenario())


def test_posting_and_finding_transactions(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            port = node.rpc_port
            tx = chain.bump("a", 1)
            status, _, body = await http(port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
            assert status == 200 and json.loads(body) == {"tx_id": tx.tx_id.hex(), "content_id": tx.content_id.hex()}
            await wait_for(lambda: node.driver.store.find_tx(tx.tx_id) is not None, what="the transaction in a block")
            status, found = await get_json(port, f"/v1/txs/{tx.tx_id.hex()}")
            assert status == 200 and set(found) == {"height", "index", "tx", "proof"}
            status, state = await get_json(port, "/v1/state?key=counter/a")
            assert state["value"] == 1

            wrong_chain = Chain(n=1, chain_id="elsewhere").bump("a", 2)
            unsigned_kv = chain.kv("k", "v", 0).to_obj() | {"signature": None, "signer": None}
            for payload, code in (
                ({"tx": chain.bump("a", 7).encode().hex()}, "invalid_tx"),  # the handler refuses it
                ({"tx": wrong_chain.encode().hex()}, "invalid_tx"),
                ({"tx": json.dumps(unsigned_kv).encode().hex()}, "invalid_tx"),  # not canonical, not signed
                ({"tx": tx.encode().hex().upper()}, "invalid_tx"),
                ({"tx": "zz"}, "invalid_tx"),
                ({"tx": b"{}".hex()}, "invalid_tx"),
                ({"tx": 5}, "bad_request"),
                ({"tx": tx.encode().hex(), "extra": 1}, "bad_request"),
                ([tx.encode().hex()], "bad_request"),
                (b"not json", "bad_request"),
                (b'{"tx": 1.5}', "bad_request"),
                (b'{"tx": "00", "tx": "00"}', "bad_request"),
                (b"\xff\xfe", "bad_request"),
            ):
                status, _, body = await http(port, "POST", "/v1/txs", payload)
                assert status == 400 and error_code(body) == code, payload

            for bad in ("abc", "AB" * 32, "ab" * 31, "g" * 64):
                status, _, body = await http(port, "GET", f"/v1/txs/{bad}")
                assert status == 400 and error_code(body) == "bad_tx_id", bad
            status, _, body = await http(port, "GET", "/v1/txs/" + "ab" * 32)
            assert status == 404 and error_code(body) == "not_found"

    run(scenario())


def test_a_full_mempool_is_a_503_and_other_refusals_are_400(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            def full(tx):
                raise MempoolFull("the mempool is full")

            def refused(tx):
                raise ValidationError("no thanks")

            for submit, expected in ((full, (503, "mempool_full")), (refused, (400, "invalid_tx"))):
                server = RpcServer(driver=node.driver, submit_tx=submit, request_timeout_s=2)
                await server.start()
                try:
                    status, _, body = await http(server.port, "POST", "/v1/txs", {"tx": chain.bump("a", 1).encode().hex()})
                    assert (status, error_code(body)) == expected
                finally:
                    await server.stop()

    run(scenario())


def test_state_route(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            port = node.rpc_port
            await wait_for(lambda: node.height >= 1, what="a block")
            status, got = await get_json(port, "/v1/state?key=meta/blocks")
            assert status == 200 and set(got) == {"key", "value", "height", "state_root", "proof"}
            assert got["value"] == got["height"] and got["proof"]["key"] == "meta/blocks"
            status, got = await get_json(port, "/v1/state?key=no%2Fsuch%20key")
            assert status == 200 and got["key"] == "no/such key" and got["value"] is None and got["proof"] is None
            for bad in ("", "?", "?other=1", "?key=a&key=b", "?key=a&x=1", "?key=", "?key=" + "k" * 257, "?key=%C3%A9", "?key=%ff", "?key"):
                status, _, body = await http(port, "GET", "/v1/state" + bad)
                assert status == 400 and error_code(body) in ("bad_key", "bad_request"), bad

    run(scenario())


def test_unknown_routes_wrong_methods_and_malformed_requests(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            port = node.rpc_port
            for target in ("/", "/index.html", "/v1/", "/v1/nothing", "/v1/status/", "/v1/blocks/1/x", "/v2/status"):
                status, _, body = await http(port, "GET", target)
                assert status == 404 and error_code(body) == "not_found", target
            status, headers, body = await http(port, "POST", "/v1/status", {})
            assert status == 405 and headers["allow"] == "GET" and error_code(body) == "method_not_allowed"
            status, headers, body = await http(port, "GET", "/v1/txs")
            assert status == 405 and headers["allow"] == "POST"
            for method in ("DELETE", "PUT", "HEAD", "OPTIONS"):
                status, headers, body = await http(port, method, "/v1/status")
                assert status == 405, method
            for raw in (
                b"GARBAGE\r\n\r\n",
                b"GET /v1/status\r\n\r\n",
                b"GET /v1/status HTTP/2\r\n\r\n",
                b"get /v1/status HTTP/1.1\r\n\r\n",
                b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nno colon here\r\n\r\n",
                b"GET /v1/status HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
                b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc",
                b"GET /v1/st\xc3\xa9 HTTP/1.1\r\n\r\n",
                b"GET v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                b"GET /v1/status#x HTTP/1.1\r\nHost: localhost\r\n\r\n",
                b"GET /" + b"a" * 3000 + b" HTTP/1.1\r\nHost: localhost\r\n\r\n",
                b"POST /v1/txs HTTP/1.1\r\nHost: localhost\r\nContent-Length: -1\r\n\r\n",
                b"POST /v1/txs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1, 1\r\n\r\n",
                b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n" + b"".join(b"X-%d: 1\r\n" % i for i in range(70)) + b"\r\n",
            ):
                status, _, body = await http(port, None, None, raw=raw)
                assert status == 400 and error_code(body) == "bad_request", raw[:40]

    run(scenario())


def test_size_and_time_limits(tmp_path):
    async def scenario():
        limits = Limits(rpc_max_body_bytes=2048, rpc_max_header_bytes=1024, rpc_max_connections=3)
        timeouts = FAST.__class__(**{**FAST.__dict__, "rpc_request_ms": 150})
        async with serving(tmp_path, limits=limits, timeouts=timeouts) as (node, chain):
            port = node.rpc_port
            # a body over the limit is refused from its announced length, before any of it is read
            status, _, body = await http(
                port, None, None, raw=b"POST /v1/txs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2049\r\n\r\n"
            )
            assert status == 413 and error_code(body) == "body_too_large"
            status, _, body = await http(port, "POST", "/v1/txs", b"x" * 2048)
            assert status == 400  # at the limit it is read (and is not JSON)
            status, _, body = await http(port, None, None, raw=b"POST /v1/txs HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert status == 411 and error_code(body) == "length_required"
            status, _, body = await http(
                port, None, None, raw=b"POST /v1/txs HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
            assert status == 501
            status, _, body = await http(port, "GET", "/v1/status", headers=["X-Pad: " + "p" * 2000])
            assert status == 431 and error_code(body) == "headers_too_large"

            # time: a client that never finishes its request, or its body, gets a 408 and is disconnected
            for raw in (b"GET /v1/status HTTP/1.1\r\nHost: x", b"POST /v1/txs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nabc"):
                started = asyncio.get_running_loop().time()
                status, _, body = await http(port, None, None, raw=raw)
                assert status == 408 and error_code(body) == "timeout"
                assert 0.1 < asyncio.get_running_loop().time() - started < 2

            # connections: the fourth at once is turned away at once, and the node still answers afterwards
            idle = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]
            await asyncio.sleep(0.02)
            status, _, body = await http(port, "GET", "/v1/status")
            assert status == 503 and error_code(body) == "busy"
            for _, writer in idle:
                writer.close()
            await asyncio.sleep(0.05)
            status, _ = await get_json(port, "/v1/status")
            assert status == 200

    run(scenario())


def test_added_routes_get_the_committed_state_and_errors_never_leak(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            seen = []

            def election(request):
                seen.append(request)
                return {
                    "id": request.params["id"],
                    "part": request.params["part"],
                    "blocks": request.state.get("meta/blocks"),
                    "height": request.height,
                    "time_ms": request.time_ms,
                    "query": dict(request.query),
                }

            def echo(request):
                return {"got": request.body}

            def broken(request):
                raise RuntimeError("secret internal detail /home/somebody")

            def teapot(request):
                raise RpcError(404, "no_election", "there is no such election")

            def odd(request):
                raise RpcError(302, "x", "y")

            node.add_route("GET", "/v1/elections/<id>/<part>", election)
            node.add_route("POST", "/v1/elections", echo)
            node.add_route("GET", "/v1/broken", broken)
            node.add_route("GET", "/v1/missing", teapot)
            node.add_route("GET", "/v1/odd", odd)
            node.add_route("GET", "/v1/float", lambda request: {"x": 1.5})
            port = node.rpc_port
            await wait_for(lambda: node.height >= 2, what="two blocks")

            status, got = await get_json(port, "/v1/elections/e-1/tally?verbose=1")
            assert status == 200 and got["id"] == "e-1" and got["part"] == "tally" and got["query"] == {"verbose": "1"}
            assert got["blocks"] == got["height"] and got["height"] >= 2
            assert got["time_ms"] == node.driver.store.get_block(got["height"]).header.time_ms
            request = seen[0]
            with pytest.raises(AttributeError):
                request.state.set("x", 1)  # a read-only view
            with pytest.raises(Exception):
                request.height = 5

            status, _, body = await http(port, "POST", "/v1/elections", {"a": [1, None, "x"]})
            assert status == 200 and json.loads(body) == {"got": {"a": [1, None, "x"]}}

            for target in ("/v1/broken", "/v1/float"):
                status, _, body = await http(port, "GET", target)
                assert status == 500 and json.loads(body) == {"error": {"code": "internal", "message": "internal error"}}
                assert b"secret" not in body and b"Traceback" not in body and b"RuntimeError" not in body
            status, _, body = await http(port, "GET", "/v1/missing")
            assert status == 404 and error_code(body) == "no_election"
            status, _, body = await http(port, "GET", "/v1/odd")
            assert status == 500  # a handler cannot make the server send redirects or other odd statuses
            for target in ("/v1/elections/a%2Fb/tally", "/v1/elections//tally", "/v1/elections/a/b/c", "/v1/elections/" + "x" * 257 + "/t"):
                status, _, _ = await http(port, "GET", target)
                assert status == 404, target

            for method, pattern, handler in (
                ("DELETE", "/v1/x", echo),
                ("GET", "v1/x", echo),
                ("GET", "/v1/<id>/<id>", echo),
                ("GET", "/v1/a b", echo),
                ("GET", "/v1/<ID>", echo),
                ("GET", "/v1/(.*)", echo),
                ("GET", "/v1/x", "not callable"),
            ):
                with pytest.raises(ValidationError):
                    node.add_route(method, pattern, handler)

    run(scenario())


def test_static_files_are_off_by_default_and_confined_to_the_directory_when_on(tmp_path):
    web = tmp_path / "web"
    (web / "js").mkdir(parents=True)
    (web / "index.html").write_text("<h1>MediVote</h1>")
    (web / "js" / "app.mjs").write_text("export const x = 1;")
    (web / ".env").write_text("TOKEN=1")
    (web / "data.bin").write_bytes(b"\x00\x01")
    (tmp_path / "secret.txt").write_text("outside the directory")
    os.symlink(tmp_path / "secret.txt", web / "link.txt")
    os.symlink(tmp_path, web / "up")

    async def scenario():
        async with serving(tmp_path) as (node, chain):
            status, _, _ = await http(node.rpc_port, "GET", "/index.html")
            assert status == 404  # nothing is served unless a directory is configured
        async with serving(tmp_path / "second", rpc_static_dir=str(web)) as (node, chain):
            port = node.rpc_port
            for target, kind, content in (
                ("/", "text/html; charset=utf-8", b"<h1>MediVote</h1>"),
                ("/index.html", "text/html; charset=utf-8", b"<h1>MediVote</h1>"),
                ("/js/app.mjs", "text/javascript; charset=utf-8", b"export const x = 1;"),
            ):
                status, headers, body = await http(port, "GET", target)
                assert (status, headers["content-type"], body) == (200, kind, content), target
                assert headers["content-security-policy"] == STATIC_CSP
                assert headers["x-content-type-options"] == "nosniff"
            assert "'unsafe-inline'" not in STATIC_CSP and "frame-ancestors 'none'" in STATIC_CSP
            for target in (
                "/../secret.txt",
                "/%2e%2e/secret.txt",
                "/..%2fsecret.txt",
                "/js/../../secret.txt",
                "/js/%2e%2e/%2e%2e/secret.txt",
                "//etc/passwd",
                "/%2fetc/passwd",
                "/js\\..\\..\\secret.txt",
                "/link.txt",  # a link that leaves the directory
                "/data.bin",  # not one of the kinds of file that are served (test_node_static has the table)
                "/up/secret.txt",
                "/.env",
                "/js",  # a directory: no listing
                "/js/",
                "/missing.html",
                "/index.html%00.png",
                "/%ff",
            ):
                status, _, body = await http(port, "GET", target)
                assert status == 404 and b"outside" not in body and b"TOKEN" not in body, target
            status, _, body = await http(port, "POST", "/index.html", {})
            assert status == 404
            status, got = await get_json(port, "/v1/status")  # the API is still there
            assert status == 200 and got["chain_id"] == chain.chain_id

    run(scenario())


def test_cors_is_off_unless_configured(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            status, headers, _ = await http(node.rpc_port, "GET", "/v1/status", headers=["Origin: https://evil.example"])
            assert status == 200 and not any(name.startswith("access-control") for name in headers)
            status, headers, _ = await http(node.rpc_port, "OPTIONS", "/v1/txs", headers=["Origin: https://evil.example"])
            assert status == 405 and not any(name.startswith("access-control") for name in headers)
        async with serving(tmp_path / "second", rpc_cors_origin="https://vote.example") as (node, chain):
            status, headers, _ = await http(node.rpc_port, "GET", "/v1/status", headers=["Origin: https://evil.example"])
            assert status == 200 and headers["access-control-allow-origin"] == "https://vote.example"
            status, headers, body = await http(node.rpc_port, "OPTIONS", "/v1/txs")
            assert status == 204 and body == b"" and headers["access-control-allow-methods"] == "GET, POST, OPTIONS"

    run(scenario())


def test_the_api_listens_on_loopback_by_default(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            assert node.config.rpc_host == "127.0.0.1"
            assert {sock.getsockname()[0] for sock in node.rpc._server.sockets} == {"127.0.0.1"}
            assert {sock.getsockname()[0] for sock in node.p2p._server.sockets} == {"127.0.0.1"}

    run(scenario())


# -- what the API cannot be used for ---------------------------------------------------------------


def tree(root):
    """Every file under ``root`` with its size and modification time."""
    out = {}
    for directory, _, names in os.walk(root):
        for name in names:
            info = os.stat(os.path.join(directory, name))
            out[os.path.relpath(os.path.join(directory, name), root)] = (info.st_size, info.st_mtime_ns)
    return out


def test_only_the_documented_routes_exist_and_only_posting_a_transaction_changes_anything(tmp_path):
    async def scenario():
        chain = Chain(n=2)  # one of two validators: it runs, and height 1 is never decided
        cluster = Cluster(tmp_path / "data", chain=chain)
        node = await cluster.start(0)
        try:
            port, driver = node.rpc_port, node.driver
            routes = sorted((method, regex.pattern) for method, regex, _, _ in node.rpc._routes)
            segment = "([A-Za-z0-9._~-]{1,256})"
            assert routes == [
                ("GET", f"/v1/blocks/{segment}"),
                ("GET", "/v1/state"),
                ("GET", "/v1/status"),
                ("GET", f"/v1/txs/{segment}"),
                ("POST", "/v1/txs"),
            ]

            def fingerprint():
                return (
                    driver.height,
                    driver.app.state.root(),
                    driver.app.state.to_snapshot(),
                    driver.store.tip_hash,
                    len(driver.mempool),
                    tree(node.layout.blocks_dir),
                    tree(node.layout.snapshots_dir),
                    tree(node.layout.keys_dir),
                    os.path.getmtime(node.layout.config_path),
                    os.path.getmtime(node.layout.genesis_path),
                )

            before = fingerprint()
            targets = (
                "/v1/status",
                "/v1/blocks/1",
                "/v1/txs",
                "/v1/txs/" + "ab" * 32,
                "/v1/state?key=meta/blocks",
                "/v1/state",
                "/v1/mempool",
                "/v1/admin/shutdown",
                "/v1/peers",
                "/",
            )
            tx = chain.bump("a", 1)
            body = {"tx": tx.encode().hex()}
            for target in targets:
                status, _, _ = await http(port, "GET", target)
                assert status in (200, 400, 404, 405), target
                for method in ("PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"):
                    status, headers, answer = await http(port, method, target, body)
                    assert status == 405 and headers["allow"] == "GET, POST", (method, target)
                    assert error_code(answer) == "method_not_allowed"
                if target != "/v1/txs":
                    status, _, _ = await http(port, "POST", target, body)
                    assert status in (404, 405), target
            assert fingerprint() == before and tx.tx_id not in driver.mempool

            status, _, _ = await http(port, "POST", "/v1/txs", body)
            assert status == 200 and tx.tx_id in driver.mempool and len(driver.mempool) == 1
            after = fingerprint()
            assert after[:4] == before[:4] and after[5:] == before[5:]  # queued, and nothing else moved
        finally:
            await cluster.stop_all()

    run(scenario())


def test_a_client_that_trickles_its_request_cannot_stretch_the_time_limit(tmp_path):
    async def scenario():
        timeouts = FAST.__class__(**{**FAST.__dict__, "rpc_request_ms": 300})
        async with serving(tmp_path, timeouts=timeouts) as (node, chain):
            loop = asyncio.get_running_loop()
            for raw in (
                b"GET /v1/status HTTP/1.1\r\n" + b"X-Slow: 1\r\n" * 40,  # never ends its header block
                b"POST /v1/txs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 400\r\n\r\n" + b"x" * 399,  # never ends its body
            ):
                reader, writer = await asyncio.open_connection("127.0.0.1", node.rpc_port)
                started = loop.time()

                async def drip():
                    try:
                        for i in range(0, len(raw), 8):  # a few bytes every 20 ms: always "making progress"
                            writer.write(raw[i : i + 8])
                            await writer.drain()
                            await asyncio.sleep(0.02)
                    except ConnectionError:
                        pass

                dripping = asyncio.ensure_future(drip())
                data = await asyncio.wait_for(reader.read(), 5)
                elapsed = loop.time() - started
                dripping.cancel()
                writer.close()
                assert data.startswith(b"HTTP/1.1 408 ") and b'"code":"timeout"' in data
                assert 0.25 < elapsed < 1.5, elapsed
            status, _ = await get_json(node.rpc_port, "/v1/status")  # and the node still answers
            assert status == 200

    run(scenario())


def test_many_idle_connections_do_not_keep_honest_clients_out_for_longer_than_the_time_limit(tmp_path):
    async def scenario():
        limits = Limits(rpc_max_connections=4)
        timeouts = FAST.__class__(**{**FAST.__dict__, "rpc_request_ms": 300})
        async with serving(tmp_path, limits=limits, timeouts=timeouts) as (node, chain):
            port = node.rpc_port
            idle = [await asyncio.open_connection("127.0.0.1", port) for _ in range(40)]
            # every idle connection is answered (408 or 503) and closed by the server; nobody has to hang up first
            ends = await asyncio.gather(*(asyncio.wait_for(reader.read(), 5) for reader, _ in idle))
            assert all(data.startswith((b"HTTP/1.1 408 ", b"HTTP/1.1 503 ")) for data in ends)
            assert sum(1 for data in ends if data.startswith(b"HTTP/1.1 408 ")) == 4
            await wait_for(lambda: node.rpc._open == 0, what="every connection to be closed")
            assert not node.rpc._connections
            for _, writer in idle:
                writer.close()
            status, _ = await get_json(port, "/v1/status")
            assert status == 200

    run(scenario())


# -- read as a hostile client would ----------------------------------------------------------------


def test_a_client_that_asks_for_a_large_answer_and_does_not_read_it_is_cut_off_at_the_time_limit(tmp_path, monkeypatch):
    """Otherwise the unsent answer stays in memory after the connection stopped counting against the limit."""
    size = 24 * 1024 * 1024  # more than the system's socket buffers take in
    monkeypatch.setattr(rpc_module, "MIN_SEND_RATE", 10**9)  # here: next to no extra time for a large answer

    async def scenario():
        timeouts = FAST.__class__(**{**FAST.__dict__, "rpc_request_ms": 300})
        async with serving(tmp_path, timeouts=timeouts) as (node, chain):
            node.add_route("GET", "/v1/large", lambda request: {"blob": "x" * size})
            loop = asyncio.get_running_loop()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            sock.setblocking(False)
            try:
                await loop.sock_connect(sock, ("127.0.0.1", node.rpc_port))
                await loop.sock_sendall(sock, b"GET /v1/large HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await asyncio.sleep(0.1)
                assert node.rpc._open == 1  # it is being served, and waits for the client to read
                await wait_for(lambda: node.rpc._open == 0, timeout=5, what="the server to give up on the reader")
                assert not node.rpc._connections
                received = 0
                try:  # now read everything there is to read
                    while True:
                        chunk = await asyncio.wait_for(loop.sock_recv(sock, 1 << 20), 5)
                        if not chunk:
                            break
                        received += len(chunk)
                except ConnectionError:
                    pass
                assert 0 < received < size  # the rest was dropped, not kept for whenever the client reads
            finally:
                sock.close()
            status, _ = await get_json(node.rpc_port, "/v1/status")
            assert status == 200
            # A client that does read gets all of a large answer.
            status, _, body = await http(node.rpc_port, "GET", "/v1/large")
            assert status == 200 and len(body) == size + len('{"blob":""}')

    run(scenario())


EXPECTED_HEADERS = {
    "content-type", "content-length", "connection", "x-content-type-options", "referrer-policy",
    "content-security-policy", "cache-control", "allow", "retry-after",
}  # fmt: skip


def test_nothing_a_client_sends_is_reflected_into_a_response_header_or_breaks_the_error_body(tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            node.add_route("GET", "/v1/echo/<what>", lambda request: (_ for _ in ()).throw(
                RpcError(400, "bad\r\nSet-Cookie: a=b", "no \ud800 such\r\nSet-Cookie: session=1\x00\x1b[31m " + request.params["what"])
            ))  # fmt: skip
            port = node.rpc_port
            hostile = [
                ("GET", "/v1/echo/x%0d%0aSet-Cookie:%20a=b", []),
                ("GET", "/v1/echo/Set-Cookie", ["X-Forwarded-Host: evil.example", "Origin: https://evil.example"]),
                ("GET", "/v1/status?%0d%0aSet-Cookie:a=b", ["Referer: http://evil.example/\tSet-Cookie: a=b"]),
                ("GET", "/v1/nothing/%0d%0aLocation:%20http://evil.example", []),
                ("POST", "/v1/status", ["Content-Type: text/html\tSet-Cookie: a=b"]),
                ("TRACE", "/v1/status", ["Cookie: secret=1"]),
                ("GET", "/%0d%0aSet-Cookie:%20a=b", []),
                ("GET", "/v1/blocks/1%0d%0aX-Injected:%201", []),
                ("GET", "/v1/txs/<script>alert(1)</script>", []),
            ]
            for method, target, extra in hostile:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                lines = [f"{method} {target} HTTP/1.1", "Host: localhost", *extra]
                if method == "POST":
                    lines.append("Content-Length: 2")
                writer.write(("\r\n".join(lines) + "\r\n\r\n").encode() + (b"{}" if method == "POST" else b""))
                data = await asyncio.wait_for(reader.read(), 5)
                writer.close()
                head, _, body = data.partition(b"\r\n\r\n")
                names = {line.split(b":")[0].decode().lower() for line in head.split(b"\r\n")[1:]}
                assert names <= EXPECTED_HEADERS, (target, names)  # no Set-Cookie, Location, X-Injected
                assert b"evil" not in head and b"secret" not in data, target
                obj = json.loads(body.decode("utf-8"))  # well-formed whatever was sent
                text = json.dumps(obj, ensure_ascii=False)
                assert text.isprintable() and b"\r" not in body and b"\n" not in body and b"\x1b" not in body, target
            status, _, body = await http(port, "GET", "/v1/echo/tail")
            message = json.loads(body)["error"]
            assert status == 400 and message["code"] == "bad??Set-Cookie: a=b"
            assert message["message"] == "no ? such??Set-Cookie: session=1??[31m tail"
            status, _, body = await http(port, "GET", "/v1/echo/" + "y" * 250)
            assert len(json.loads(body)["error"]["message"]) <= 512

    run(scenario())
    # The helper itself: whatever text reaches it comes out as one line of printable UTF-8.
    body = _error(400, "c" * 100, "\ud800\udfff\n\x00" + "m" * 600).body
    obj = json.loads(body.decode("utf-8"))
    assert obj["error"]["message"] == "????" + "m" * 508 and len(obj["error"]["code"]) == 64


def test_a_request_under_another_host_name_is_refused_so_that_dns_rebinding_gets_nothing(tmp_path):
    """A page on evil.example whose name now points at 127.0.0.1 makes the browser send ``Host: evil.example``."""

    async def scenario():
        web = tmp_path / "web"
        web.mkdir()
        (web / "index.html").write_text("<h1>MediVote</h1>")
        async with serving(tmp_path, rpc_static_dir=str(web)) as (node, chain):
            port = node.rpc_port
            for name in (f"127.0.0.1:{port}", "127.0.0.1", f"localhost:{port}", "LOCALHOST", f"[::1]:{port}", "localhost:1"):
                status, _, _ = await http(port, None, None, raw=f"GET /v1/status HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
                assert status == 200, name
            status, _, _ = await http(port, None, None, raw=b"GET /v1/status HTTP/1.0\r\n\r\n")
            assert status == 200  # HTTP/1.0 without a Host: no browser sends that, nothing to rebind
            for request in (b"GET /v1/status HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"):
                status, _, answer = await http(port, None, None, raw=request)
                # HTTP/1.1 demands a Host (RFC 9112, 3.2); without one there is nothing to check
                assert status == 400 and error_code(answer) == "bad_request", request
                assert chain.chain_id.encode() not in answer and b"MediVote" not in answer
            tx = chain.bump("rebound", 1)
            body = json.dumps({"tx": tx.encode().hex()}).encode()
            before = len(node.driver.mempool)
            for name in (
                "evil.example", f"evil.example:{port}", "127.0.0.1.evil.example", "localhost.evil.example", "127.0.0.2",
                "localhost:", "localhost:x", "localhost:80:80", "localhost evil.example", "evil.example, localhost", "",
                "[::2]", "0.0.0.0", "0", "2130706433",
            ):  # fmt: skip
                for request in (
                    f"GET /v1/status HTTP/1.1\r\nHost: {name}\r\n\r\n".encode(),
                    f"GET / HTTP/1.1\r\nHost: {name}\r\n\r\n".encode(),
                    f"POST /v1/txs HTTP/1.1\r\nHost: {name}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body,
                ):
                    status, _, answer = await http(port, None, None, raw=request)
                    assert status == 421 and error_code(answer) == "wrong_host", (name, request[:20])
                    assert chain.chain_id.encode() not in answer and b"MediVote" not in answer
            assert len(node.driver.mempool) == before  # nothing was submitted under a foreign name
        # A node behind a reverse proxy is told the names it answers for; "*" switches the check off.
        async with serving(tmp_path / "named", rpc_allowed_hosts=("vote.example.org",)) as (node, chain):
            status, _, _ = await http(node.rpc_port, "GET", "/v1/status", headers=())  # the helper says localhost
            assert status == 421
            raw = b"GET /v1/status HTTP/1.1\r\nHost: Vote.Example.org:443\r\n\r\n"
            status, _, _ = await http(node.rpc_port, None, None, raw=raw)
            assert status == 200
        async with serving(tmp_path / "any", rpc_allowed_hosts=("*",)) as (node, chain):
            status, _, _ = await http(node.rpc_port, None, None, raw=b"GET /v1/status HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            assert status == 200

    run(scenario())
    for host, loopback in (("127.0.0.1", True), ("127.8.9.1", True), ("::1", True), ("[::1]", True), ("localhost", True),
                           ("LocalHost", True), ("0.0.0.0", False), ("::", False), ("192.168.1.5", False),
                           ("vote.example.org", False), ("", False), ("127.0.0.1.evil.example", False), (None, False)):  # fmt: skip
        assert is_loopback_host(host) is loopback, host


def test_a_costly_answer_cannot_be_asked_for_so_often_that_it_takes_the_loop_from_consensus(tmp_path, monkeypatch):
    """Handlers run on the loop consensus runs on; a view that takes half a second must not be had 64 at a time."""
    monkeypatch.setattr(rpc_module, "SLOW_HANDLER_S", 0.05)
    calls = {"costly": 0, "cheap": 0, "post": 0}

    def burn(seconds):
        started = time.thread_time()
        while time.thread_time() - started < seconds:
            pass

    def costly(request):
        calls["costly"] += 1
        burn(0.08)
        return {"roll": request.params["id"]}

    def cheap(request):
        calls["cheap"] += 1
        return {}

    def post(request):
        calls["post"] += 1
        burn(0.08)
        return {}

    async def scenario():
        async with serving(tmp_path) as (node, chain):
            node.add_route("GET", "/v1/costly/<id>", costly)
            node.add_route("GET", "/v1/cheap", cheap)
            node.add_route("POST", "/v1/slowpost", post)
            port = node.rpc_port
            status, got = await get_json(port, "/v1/costly/a")
            assert status == 200 and got == {"roll": "a"}  # the first time it is simply answered
            answers = await asyncio.gather(*(http(port, "GET", "/v1/costly/a?x=%d" % i) for i in range(20)))
            assert {status for status, _, _ in answers} == {503} and calls["costly"] == 1
            status, headers, body = answers[0]
            assert error_code(body) == "busy" and headers["retry-after"] == "1"
            # Everything that is not costly is answered as ever, and so is another path the first time.
            for _ in range(5):
                status, _ = await get_json(port, "/v1/cheap")
                assert status == 200
            status, _ = await get_json(port, "/v1/status")
            assert status == 200
            status, got = await get_json(port, "/v1/costly/b")
            assert status == 200 and calls["costly"] == 2
            assert 0.2 < node.rpc._slow_until - time.monotonic() < 1.0  # four times what that answer cost
            status, _, _ = await http(port, "GET", "/v1/costly/b")
            assert status == 503
            for _ in range(3):  # a POST is never refused for this (a transaction is not a question)
                status, _, _ = await http(port, "POST", "/v1/slowpost", {})
                assert status == 200
            assert calls["post"] == 3
            # After the rest it is answered again.
            await asyncio.sleep(max(0.0, node.rpc._slow_until - time.monotonic()) + 0.02)
            status, got = await get_json(port, "/v1/costly/a")
            assert status == 200 and calls["costly"] == 3
            # A path that has become cheap is forgotten: it is not refused while others rest.
            calls["cheap"] = 0
            node.rpc._slow_paths["/v1/cheap"] = None
            await asyncio.sleep(max(0.0, node.rpc._slow_until - time.monotonic()) + 0.02)
            status, _ = await get_json(port, "/v1/cheap")
            assert status == 200 and "/v1/cheap" not in node.rpc._slow_paths
            # The table of costly paths is bounded.
            monkeypatch.setattr(rpc_module, "MAX_SLOW_PATHS", 2)
            monkeypatch.setattr(rpc_module, "SLOW_REST", 0)
            for name in ("p", "q", "r"):
                status, _ = await get_json(port, f"/v1/costly/{name}")
                assert status == 200
            assert list(node.rpc._slow_paths) == ["/v1/costly/q", "/v1/costly/r"]

    run(scenario())


class FakeTransport:
    def __init__(self, log):
        self.log = log

    def set_write_buffer_limits(self, high=None, low=None):
        self.log.append(("limits", high))

    def abort(self):
        self.log.append(("abort",))


class FakeWriter:
    """Stands in for a stream writer whose client takes the answer, or never does."""

    def __init__(self, takes):
        self.log, self.takes, self.transport = [], takes, FakeTransport([])
        self.transport.log = self.log

    def write(self, data):
        self.log.append(("write", len(data)))

    async def drain(self):
        self.log.append(("drain",))
        if not self.takes:
            await asyncio.sleep(3600)

    def can_write_eof(self):
        return True

    def write_eof(self):
        self.log.append(("eof",))

    def close(self):
        self.log.append(("close",))


def test_an_answer_is_handed_over_completely_or_dropped_never_left_queued_behind_a_closed_connection(tmp_path, monkeypatch):
    waits = []
    real_within = rpc_module.within

    def recording_within(seconds, awaitable):
        waits.append((getattr(awaitable, "__name__", ""), seconds))
        return real_within(seconds, awaitable)

    async def scenario():
        timeouts = FAST.__class__(**{**FAST.__dict__, "rpc_request_ms": 200})
        async with serving(tmp_path, timeouts=timeouts) as (node, chain):
            monkeypatch.setattr(rpc_module, "MIN_SEND_RATE", 1000)
            monkeypatch.setattr(rpc_module, "within", recording_within)
            for takes in (True, False):
                reader = asyncio.StreamReader()
                reader.feed_data(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                reader.feed_eof()
                writer = FakeWriter(takes)
                await node.rpc._serve(reader, writer)
                names = [entry[0] for entry in writer.log]
                # The write buffer limit is 0 before anything is written: drain() then means "all of it left".
                assert writer.log[0] == ("limits", 0) and names[1:3] == ["write", "drain"]
                if takes:
                    assert names[3:] == ["eof", "close"]
                else:
                    assert names[3:] == ["abort"]  # not close(): that would keep the answer until it is read
                assert node.rpc._open == 0 and not node.rpc._connections
                # The time to take the answer: the limit, plus the answer's size at the slowest rate allowed.
                (allowed,) = [timeout for name, timeout in waits if name == "drain"]
                assert allowed == 0.2 + writer.log[1][1] / 1000 and 0.5 < allowed < 1.5
                waits.clear()
            monkeypatch.undo()

    run(scenario())
