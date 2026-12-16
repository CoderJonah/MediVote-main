"""Serving the voting page from the node: which files, which headers, and everything that is refused."""
import asyncio
import contextlib
import json
import os
import pathlib
import re

import pytest

from medivote.errors import ValidationError
from medivote.node import rpc, static
from medivote.node.rpc import API_CSP
from medivote.node.static import CONTENT_TYPES, MAX_DEPTH, STATIC_CSP, STATIC_HEADERS, StaticFiles, content_type_of, split_path

from .test_node_support import Chain, Cluster, get_json, http

WEB = pathlib.Path(__file__).resolve().parents[2] / "web"
SECRET = b"outside the directory"
NOT_FOUND = b'{"error":{"code":"not_found","message":"no such file"}}'


def run(coro):
    return asyncio.run(coro)


@contextlib.asynccontextmanager
async def serving(tmp_path, **config):
    chain = Chain(n=1)
    cluster = Cluster(tmp_path / "data", chain=chain)
    node = await cluster.start(0, **config)
    try:
        yield node, chain
    finally:
        await cluster.stop_all()


@pytest.fixture
def site(tmp_path):
    """A directory with a small page, and next to it things that must never be served."""
    web = tmp_path / "web"
    (web / "js" / "deep").mkdir(parents=True)
    (web / "index.html").write_text("<h1>MediVote</h1>")
    (web / "style.css").write_text("body{}")
    (web / "js" / "app.mjs").write_text("export const x = 1;")
    (web / "js" / "old.js").write_text("var y = 2;")
    (web / "js" / "data.json").write_text("{}")
    (web / "js" / "logo.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    (web / "js" / "deep" / "index.html").write_text("deep index")
    (web / ".env").write_text("TOKEN=1")
    (web / ".hidden.js").write_text("hidden")
    (web / "js" / ".git").mkdir()
    (web / "js" / ".git" / "config.json").write_text("{}")
    for name in ("data.bin", "notes.txt", "image.png", "module.wasm", "app.mjs.map", "README", "page.HTML", "page.htm", "x.html~"):
        (web / name).write_bytes(b"not served")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.html").write_bytes(SECRET)
    (tmp_path / "secret.html").write_bytes(SECRET)
    os.symlink(tmp_path / "secret.html", web / "link.html")  # a link that leaves the directory
    os.symlink(web / "index.html", web / "inside.html")  # a link that stays inside
    os.symlink("index.html", web / "relative.html")
    os.symlink(outside, web / "up")  # a linked directory
    os.symlink(web / "js", web / "js2")
    os.mkfifo(web / "pipe.js")
    return web


# -- which paths may name a file (nothing here touches the disk) ----------------------------------------


def test_only_plain_paths_to_the_six_kinds_of_file_are_looked_up_at_all():
    assert split_path("/") == ("index.html",)
    assert split_path("/index.html") == ("index.html",)
    assert split_path("/js/medivote/api.mjs") == ("js", "medivote", "api.mjs")
    assert split_path("/_a/b-c/d_e.v2.css") == ("_a", "b-c", "d_e.v2.css")
    assert split_path("/" + "/".join(["d"] * (MAX_DEPTH - 1) + ["a.js"])) is not None
    for path in (
        "", "index.html", "//", "//index.html", "/js//app.mjs", "/js/", "/js", "/.", "/..", "/../index.html",
        "/js/../index.html", "/./index.html", "/.env", "/.hidden.js", "/js/.git/config.json", "/-rf.js",
        "/index.html/", "/index.html?x=1", "/index.html#top", "/?x=1", "/index%2ehtml", "/%2e%2e/secret.html",
        "/..%2fsecret.html", "/js\\app.mjs", "/js\\..\\..\\secret.html", "/c:/index.html", "/index.html\x00.png",
        "/index.html%00.png", "/ index.html", "/index.html ", "/ïndex.html", "/index.html\n", "/a b.js",
        "/data.bin", "/notes.txt", "/image.png", "/module.wasm", "/app.mjs.map", "/README", "/page.HTML",
        "/page.htm", "/x.html~", "/favicon.ico", "/.html", "/js/.mjs", "/a.js.", "/a.JS",
        "/" + "/".join(["d"] * MAX_DEPTH + ["a.js"]), "/" + "a" * 129 + ".js", None, 7, b"/index.html",
    ):  # fmt: skip
        assert split_path(path) is None, path


def test_the_table_of_content_types_is_the_six_the_page_needs_and_nothing_else():
    assert CONTENT_TYPES == {
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json",
        ".mjs": "text/javascript; charset=utf-8",
        ".svg": "image/svg+xml",
    }
    assert content_type_of("a.mjs") == "text/javascript; charset=utf-8"
    for name in ("a", "a.", ".html", "a.HTML", "a.html.bak", "a.txt", "a.png", "a.wasm", "a.ico", ""):
        assert content_type_of(name) is None, name
    # Everything the real page is made of has one of those kinds.
    for directory, _, names in os.walk(WEB):
        if "tests" in pathlib.Path(directory).parts:
            continue
        for name in names:
            assert content_type_of(name) is not None, name


# -- the files on the disk -------------------------------------------------------------------------


def test_regular_files_inside_the_directory_are_found_and_nothing_else_is(site, tmp_path, monkeypatch):
    files = StaticFiles(site)
    assert files.root == os.path.realpath(site)
    for path, kind, data in (
        ("/", "text/html; charset=utf-8", b"<h1>MediVote</h1>"),
        ("/index.html", "text/html; charset=utf-8", b"<h1>MediVote</h1>"),
        ("/style.css", "text/css; charset=utf-8", b"body{}"),
        ("/js/app.mjs", "text/javascript; charset=utf-8", b"export const x = 1;"),
        ("/js/old.js", "text/javascript; charset=utf-8", b"var y = 2;"),
        ("/js/data.json", "application/json", b"{}"),
        ("/js/logo.svg", "image/svg+xml", b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
        ("/js/deep/index.html", "text/html; charset=utf-8", b"deep index"),
    ):
        found = files.lookup(path)
        assert found is not None and (found.content_type, found.data) == (kind, data), path
    for path in (
        "/link.html",  # a link that leaves the directory
        "/inside.html",  # a link that stays inside: still a link
        "/relative.html",
        "/up/secret.html",  # through a linked directory
        "/js2/app.mjs",  # through a linked directory that stays inside
        "/pipe.js",  # not a regular file (and reading it would wait for ever)
        "/js/deep/",  # only the top has an index
        "/js/deep",
        "/missing.html",
        "/js/missing/app.mjs",
        "/index.html/app.mjs",  # a file where a directory belongs
        "/.env",
        "/.hidden.js",
        "/js/.git/config.json",
        "/data.bin",
        "/notes.txt",
        "/page.HTML",
        "/../secret.html",
        "/../outside/secret.html",
    ):
        assert files.lookup(path) is None, path
    # Without O_NOFOLLOW the links above would be followed: the flag is what refuses them.
    monkeypatch.setattr(static, "_OPEN_FLAGS", static._OPEN_FLAGS & ~os.O_NOFOLLOW)
    monkeypatch.setattr(static, "_DIR_FLAGS", static._DIR_FLAGS & ~os.O_NOFOLLOW)
    assert files.lookup("/link.html").data == SECRET and files.lookup("/up/secret.html").data == SECRET


def test_a_link_swapped_in_after_the_node_started_is_refused_too(site, tmp_path):
    files = StaticFiles(site)
    assert files.lookup("/js/app.mjs") is not None
    os.rename(site / "js", site / "js-real")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "app.mjs").write_bytes(SECRET)
    os.symlink(outside, site / "js")
    assert files.lookup("/js/app.mjs") is None
    os.remove(site / "index.html")
    os.symlink(tmp_path / "secret.html", site / "index.html")
    assert files.lookup("/") is None and files.lookup("/index.html") is None


def test_the_directory_itself_may_be_reached_through_a_link_and_is_resolved_once(site, tmp_path):
    os.symlink(site, tmp_path / "current")
    files = StaticFiles(tmp_path / "current")
    assert files.root == os.path.realpath(site) and files.lookup("/").data == b"<h1>MediVote</h1>"
    for bad in ("", "a\x00b"):
        with pytest.raises(ValidationError):
            StaticFiles(bad)
    assert StaticFiles(tmp_path / "no-such-directory").lookup("/") is None  # nothing there: nothing served


def test_a_file_over_the_size_limit_is_not_served(site, monkeypatch):
    files = StaticFiles(site)
    monkeypatch.setattr(static, "MAX_STATIC_BYTES", 18)
    assert files.lookup("/js/app.mjs") is None  # 19 bytes
    assert files.lookup("/index.html").data == b"<h1>MediVote</h1>"  # 17
    assert static.MAX_STATIC_BYTES < rpc.MAX_STATIC_BYTES <= 4 * 1024 * 1024


# -- the headers -----------------------------------------------------------------------------------


def directives(policy):
    out = {}
    for part in policy.split(";"):
        name, *values = part.split()
        assert name not in out
        out[name] = values
    return out


def test_the_policy_sent_with_files_is_at_least_as_strict_as_the_pages_own_meta_tag():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    (meta,) = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', html)
    page, ours = directives(meta), directives(STATIC_CSP)
    assert page["connect-src"] == ["'self'"] and page["default-src"] == ["'none'"]
    for name, values in page.items():
        # The same sources or fewer for every directive the page restricts.
        assert name in ours and set(ours[name]) <= set(values) | {"'none'"}, name
        assert ours[name] == ["'none'"] or ours[name] == values, name
    assert ours["frame-ancestors"] == ["'none'"]  # what a meta tag cannot say
    assert ours["default-src"] == ["'none'"] and ours["script-src"] == ["'self'"] and ours["connect-src"] == ["'self'"]
    for loose in ("unsafe-inline", "unsafe-eval", "*", "data:", "blob:", "http:", "https:"):
        assert loose not in STATIC_CSP
    assert dict(STATIC_HEADERS) == {
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
    }


def test_files_are_off_unless_configured_and_come_with_the_strict_headers_when_on(site, tmp_path):
    async def scenario():
        async with serving(tmp_path) as (node, chain):
            for target in ("/", "/index.html", "/style.css"):
                status, _, body = await http(node.rpc_port, "GET", target)
                assert status == 404 and b"MediVote" not in body, target
        async with serving(tmp_path / "second", rpc_static_dir=str(site)) as (node, chain):
            port = node.rpc_port
            for target, kind, content in (
                ("/", "text/html; charset=utf-8", b"<h1>MediVote</h1>"),
                ("/index.html", "text/html; charset=utf-8", b"<h1>MediVote</h1>"),
                ("/style.css", "text/css; charset=utf-8", b"body{}"),
                ("/js/app.mjs", "text/javascript; charset=utf-8", b"export const x = 1;"),
                ("/js/logo.svg", "image/svg+xml", b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
            ):
                status, headers, body = await http(port, "GET", target)
                assert (status, body) == (200, content), target
                assert headers == {
                    "content-type": kind,
                    "content-length": str(len(content)),
                    "connection": "close",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "no-referrer",
                    "content-security-policy": STATIC_CSP,
                    "cache-control": "no-store",
                }, target
            for target in (
                "/link.html", "/inside.html", "/up/secret.html", "/js2/app.mjs", "/pipe.js", "/.env", "/.hidden.js",
                "/js/.git/config.json", "/js", "/js/", "/js/deep/", "/missing.html", "/data.bin", "/notes.txt",
                "/image.png", "/module.wasm", "/README", "/page.HTML", "/../secret.html", "/%2e%2e/secret.html",
                "/..%2fsecret.html", "/js/../../secret.html", "//etc/passwd", "/js\\..\\..\\secret.html",
                "/index.html?x=1", "/?x=1", "/index%2ehtml", "/index.html%00.png", "/%ff", "/index.html/",
            ):  # fmt: skip
                status, headers, body = await http(port, "GET", target)
                # One answer for every refusal: a client cannot tell a link from a missing file.
                assert (status, body) == (404, NOT_FOUND), target
                assert headers["content-type"] == "application/json" and headers["content-security-policy"] == API_CSP
            for method in ("POST", "PUT", "DELETE", "HEAD", "PATCH"):  # GET only
                status, _, body = await http(port, method, "/index.html", {} if method == "POST" else None)
                assert status in (404, 405) and b"MediVote" not in body, method

    run(scenario())


def test_api_routes_win_over_files(site, tmp_path):
    (site / "v1").mkdir()
    (site / "v1" / "status").write_text("a file named like a route")
    (site / "v1" / "extra.json").write_text('{"from": "a file"}')
    (site / "v1" / "elections.html").write_text("a file")

    async def scenario():
        async with serving(tmp_path, rpc_static_dir=str(site)) as (node, chain):
            status, got = await get_json(node.rpc_port, "/v1/status")
            assert status == 200 and got["chain_id"] == chain.chain_id
            for target in ("/v1/extra.json", "/v1/elections.html", "/v1/", "/v1/status/"):
                status, _, body = await http(node.rpc_port, "GET", target)
                assert status == 404 and json.loads(body)["error"]["message"] == "no such route", target
            status, _, body = await http(node.rpc_port, "GET", "/v1")  # not under the prefix, and no such file
            assert (status, body) == (404, NOT_FOUND)

    run(scenario())


def test_the_real_voting_page_is_served_whole(tmp_path):
    served = []
    for directory, _, names in os.walk(WEB):
        relative = pathlib.Path(directory).relative_to(WEB)
        if "tests" in relative.parts:
            continue
        served.extend(relative / name for name in names)
    assert pathlib.Path("index.html") in served and pathlib.Path("js/medivote/api.mjs") in served

    async def scenario():
        async with serving(tmp_path, rpc_static_dir=str(WEB)) as (node, chain):
            for path in served:
                status, headers, body = await http(node.rpc_port, "GET", "/" + path.as_posix())
                assert status == 200 and body == (WEB / path).read_bytes(), path
                assert headers["content-type"] == CONTENT_TYPES[path.suffix]
                assert headers["content-security-policy"] == STATIC_CSP
            status, _, body = await http(node.rpc_port, "GET", "/")
            assert status == 200 and body == (WEB / "index.html").read_bytes()
            status, got = await get_json(node.rpc_port, "/v1/status")  # the same origin answers the API
            assert status == 200 and got["chain_id"] == chain.chain_id

    run(scenario())
