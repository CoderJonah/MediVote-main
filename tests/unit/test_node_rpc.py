"""The HTTP API: every route, every refusal, the limits, static files and CORS."""
import asyncio
import contextlib
import json
import os

import pytest

from medivote.chain.mempool import MempoolFull
from medivote.errors import ValidationError
from medivote.node.config import Limits
from medivote.node.rpc import API_CSP, STATIC_CSP, RpcError, RpcServer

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
                b"GET /v1/status HTTP/1.1\r\nno colon here\r\n\r\n",
                b"GET /v1/status HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
                b"GET /v1/status HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
                b"GET /v1/st\xc3\xa9 HTTP/1.1\r\n\r\n",
                b"GET v1/status HTTP/1.1\r\n\r\n",
                b"GET /v1/status#x HTTP/1.1\r\n\r\n",
                b"GET /" + b"a" * 3000 + b" HTTP/1.1\r\n\r\n",
                b"POST /v1/txs HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
                b"POST /v1/txs HTTP/1.1\r\nContent-Length: 1, 1\r\n\r\n",
                b"GET /v1/status HTTP/1.1\r\n" + b"".join(b"X-%d: 1\r\n" % i for i in range(70)) + b"\r\n",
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
                port, None, None, raw=b"POST /v1/txs HTTP/1.1\r\nContent-Length: 2049\r\n\r\n"
            )
            assert status == 413 and error_code(body) == "body_too_large"
            status, _, body = await http(port, "POST", "/v1/txs", b"x" * 2048)
            assert status == 400  # at the limit it is read (and is not JSON)
            status, _, body = await http(port, None, None, raw=b"POST /v1/txs HTTP/1.1\r\n\r\n")
            assert status == 411 and error_code(body) == "length_required"
            status, _, body = await http(
                port, None, None, raw=b"POST /v1/txs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
            assert status == 501
            status, _, body = await http(port, "GET", "/v1/status", headers=["X-Pad: " + "p" * 2000])
            assert status == 431 and error_code(body) == "headers_too_large"

            # time: a client that never finishes its request, or its body, gets a 408 and is disconnected
            for raw in (b"GET /v1/status HTTP/1.1\r\nHost: x", b"POST /v1/txs HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc"):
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
                ("/data.bin", "application/octet-stream", b"\x00\x01"),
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
