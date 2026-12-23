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
from medivote.node.static import (
    CONTENT_TYPES,
    MAX_DEPTH,
    REFUSED_DIRECTORIES,
    STATIC_CSP,
    STATIC_HEADERS,
    StaticFiles,
    content_type_of,
    split_path,
)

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


def test_nothing_below_a_directory_of_tests_or_packages_is_looked_up(tmp_path):
    assert REFUSED_DIRECTORIES == {"tests", "node_modules"}
    for path in (
        "/tests/helpers.mjs", "/tests/package.json", "/tests/index.html", "/Tests/helpers.mjs", "/TESTS/a.js",
        "/js/tests/a.mjs", "/js/medivote/tests/deep/a.mjs", "/tests/tests/a.mjs", "/node_modules/x/index.js",
        "/js/Node_Modules/x.js", "/a/b/c/d/e/f/tests/a.js",
    ):  # fmt: skip
        assert split_path(path) is None, path
    # Only a directory of that name is refused, never a file that merely has the word in its name.
    for path in ("/tests.html", "/tests.mjs", "/js/tests.json", "/testsuite/a.js", "/my-tests/a.js", "/tests_old/a.js", "/latest/a.js"):
        assert split_path(path) is not None, path
    # On the disk: the files are there, readable, of a kind that is served; they are refused by name alone.
    web = tmp_path / "web"
    for directory in ("tests", "Tests", "js/tests", "node_modules/pkg", "testsuite"):
        (web / directory).mkdir(parents=True)
        (web / directory / "a.mjs").write_text("export const secret = 1;")
    (web / "tests.mjs").write_text("export const fine = 1;")
    files = StaticFiles(web)
    for path in ("/tests/a.mjs", "/Tests/a.mjs", "/js/tests/a.mjs", "/node_modules/pkg/a.mjs"):
        assert files.lookup(path) is None, path
    assert files.lookup("/testsuite/a.mjs").data == b"export const secret = 1;"
    assert files.lookup("/tests.mjs").data == b"export const fine = 1;"


def test_the_pages_own_tests_are_never_served():
    """``web/tests`` holds test code, fixed test keys and a script that drives the page: none of it is the page."""
    files = StaticFiles(WEB)
    tests = sorted(path for path in (WEB / "tests").iterdir() if path.is_file())
    assert len(tests) > 20 and any(path.name == "helpers.mjs" for path in tests)
    for path in tests:
        assert content_type_of(path.name) is not None  # they would be served, were it not for the directory
        assert files.lookup("/tests/" + path.name) is None, path.name
    assert files.lookup("/index.html") is not None and files.lookup("/js/medivote/api.mjs") is not None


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
            # The tests next to the page are not part of it: the one 404, as for a file that is not there.
            for name in ("helpers.mjs", "ui.test.mjs", "live_voter.mjs", "package.json", "fake_dom.mjs"):
                assert (WEB / "tests" / name).is_file()
                status, headers, body = await http(node.rpc_port, "GET", "/tests/" + name)
                assert (status, body) == (404, NOT_FOUND), name
                assert headers["content-security-policy"] == API_CSP and headers["cache-control"] == "no-store"
            status, got = await get_json(node.rpc_port, "/v1/status")  # the same origin answers the API
            assert status == 200 and got["chain_id"] == chain.chain_id

    run(scenario())


# -- the page as a whole: what it loads, where from, and what the policy lets it do ------------------------

IMPORT_RE = re.compile(r"""(?m)^(?:import|export)\b[^'";]*?\bfrom\s*['"]([^'"]+)['"]|^import\s*['"]([^'"]+)['"]""")
ID = r"[a-z][a-z0-9-]*"


def without_comments(html):
    return re.sub(r"<!--.*?-->", "", html, flags=re.S)


def modules_loaded_by(page):
    """Every module the page loads: its ``<script>`` and everything that imports from it, as paths under web/.

    Each specifier is resolved the way a browser resolves it, against the address of the importing file.
    """
    html = without_comments((WEB / page).read_text(encoding="utf-8"))
    scripts = re.findall(r"<script\b([^>]*)>(.*?)</script>", html, flags=re.S)
    assert scripts and all(body == "" for _, body in scripts)  # no inline code
    waiting = []
    for attributes, _ in scripts:
        assert re.fullmatch(r'\s+type="module"\s+src="[^"]+"', attributes), attributes
        waiting.append((page, re.search(r'src="([^"]+)"', attributes).group(1)))
    found = {}
    while waiting:
        importer, specifier = waiting.pop()
        # Relative to the importing file, never a bare name, an absolute path or another origin.
        assert importer == page or re.fullmatch(r"\.\.?/[A-Za-z0-9_./-]+\.mjs", specifier), (importer, specifier)
        assert "//" not in specifier and ":" not in specifier, (importer, specifier)
        target = (WEB / importer).parent.joinpath(specifier).resolve()
        assert target.is_relative_to(WEB) and target.is_file(), (importer, specifier)
        name = target.relative_to(WEB).as_posix()
        if name in found:
            continue
        source = target.read_text(encoding="utf-8")
        found[name] = source
        specifiers = [a or b for a, b in IMPORT_RE.findall(source)]
        # The expression above sees every import there is: one per ``import`` statement, and none is dynamic.
        assert len(re.findall(r"(?m)^import\b", source)) == sum(1 for m in IMPORT_RE.finditer(source) if m.group(0).startswith("import")), name
        assert not re.search(r"\bimport\s*\(|\bimportScripts\b|\brequire\s*\(", source), name
        waiting.extend((name, specifier) for specifier in specifiers)
    return found


def test_every_module_a_page_imports_exists_and_is_served_as_javascript():
    plain, site = modules_loaded_by("plain.html"), modules_loaded_by("index.html")
    assert {"app.mjs", "ui/dom.mjs", "ui/ranking.mjs", "ui/result.mjs", "ui/session.mjs"} <= set(plain)
    assert {"main.mjs", "site.mjs", "ui/dom.mjs", "ui/ranking.mjs", "ui/result.mjs", "ui/session.mjs"} <= set(site)
    files = StaticFiles(str(WEB))
    for page, modules in (("plain.html", plain), ("index.html", site)):
        assert {"js/medivote/api.mjs", "js/medivote/keyfile.mjs", "js/medivote/tallyview.mjs"} <= set(modules)
        assert not any(name.startswith("tests/") for name in modules)  # a page runs no test code
        for name, source in modules.items():
            file = files.lookup("/" + name)
            assert file is not None, name  # a module the node would answer 404 for stops the whole page
            assert file.data == source.encode("utf-8"), name
            # A browser refuses a module script that is not served as JavaScript (and nosniff forbids guessing).
            assert file.content_type == "text/javascript; charset=utf-8", name
        html = files.lookup("/" + page)
        assert html is not None and html.content_type == "text/html; charset=utf-8"
        assert html.data == (WEB / page).read_bytes()
        (sheet,) = re.findall(r'<link rel="stylesheet" href="([^"]+)">', without_comments(html.data.decode("utf-8")))
        css = files.lookup("/" + sheet)
        assert css is not None and css.content_type == "text/css; charset=utf-8"
    # Nothing under ui/ or site/ is left over: every file there is part of a page.
    assert {p.relative_to(WEB).as_posix() for p in (WEB / "ui").iterdir()} <= set(plain)
    assert {p.relative_to(WEB).as_posix() for p in (WEB / "site").iterdir()} <= set(site)
    assert "app.mjs" not in site and not any(name.startswith("site") for name in plain)  # two pages, one voting session


def test_every_element_the_page_script_asks_for_is_in_the_page():
    html = without_comments((WEB / "plain.html").read_text(encoding="utf-8"))
    ids = re.findall(r'\sid="([^"]*)"', html)
    assert len(ids) == len(set(ids)) and all(re.fullmatch(ID, value) for value in ids)  # an id names one element
    app = (WEB / "app.mjs").read_text(encoding="utf-8")
    asked = set(re.findall(rf"\$\('({ID})'\)", app))
    assert len(asked) > 40
    assert asked <= set(ids), sorted(asked - set(ids))
    # The only lookups that are not a literal: the list of buttons, and the ranking's own buttons (which
    # the script creates itself, so they are not in the file).
    other = [line.strip() for line in app.splitlines() if re.search(r"\$\((?!')", line)]
    assert other == [
        # (round 6) every button there is, switched off in a browser the page cannot work in
        "for (const id of [...buttons, 'cast-button', 'key-forget-button', 'receipt-download-button']) $(id).disabled = true;",
        "for (const id of buttons) $(id).disabled = true;",
        "for (const id of buttons) $(id).disabled = false;",
        "const target = wanted.map((id) => $(id)).find((node) => node && !node.disabled);",
    ]
    (buttons,) = re.findall(r"const buttons = \[([^\]]*)\];", app)
    listed = re.findall(rf"'({ID})'", buttons)
    assert len(listed) == 7 and set(listed) <= set(ids)
    assert {"cast-button", "key-forget-button", "receipt-download-button"} <= set(ids)
    assert re.search(r"const \$ = \(id\) => doc\.getElementById\(id\);", app)
    for name, source in modules_loaded_by("plain.html").items():
        # No other way to find an element: nothing is looked up by a selector or a tag built from data.
        assert not re.search(r"querySelector|getElementsBy|\.forms\b|\.all\b", source), name
        assert name == "app.mjs" or "getElementById" not in source, name
    # Inside the page, everything that points at an id points at one that exists.
    for attribute in ("for", "aria-labelledby", "aria-describedby", "aria-controls"):
        for value in re.findall(rf'\s{attribute}="([^"]*)"', html):
            assert set(value.split()) <= set(ids), (attribute, value)
    assert all(target[1:] in ids for target in re.findall(r'\shref="(#[^"]*)"', html))


def test_the_policy_allows_exactly_what_the_page_does():
    html = without_comments((WEB / "plain.html").read_text(encoding="utf-8"))
    modules = modules_loaded_by("plain.html")
    css = (WEB / "style.css").read_text(encoding="utf-8")
    (meta,) = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', html)
    for policy in (directives(meta), directives(STATIC_CSP)):
        allowed = {name: values for name, values in policy.items() if values != ["'none'"]}
        # Three things are allowed, each from this origin only ...
        assert allowed == {"script-src": ["'self'"], "style-src": ["'self'"], "connect-src": ["'self'"]}
        assert policy["default-src"] == ["'none'"]  # ... and whatever is not named is refused.
    # ... and the page does each of them: a module script, a style sheet, and requests to the node it came from.
    assert re.findall(r"<script\b[^>]*>", html) == ['<script type="module" src="app.mjs">']
    assert re.findall(r"<link\b[^>]*>", html) == ['<link rel="stylesheet" href="style.css">']
    # One place sends requests, to one origin; the page hands the browser's fetch to it and calls it nowhere else.
    calls = {name: re.findall(r"[\w.#]*\bfetch\s*\([^)]*\)", source) for name, source in modules.items()}
    assert {name: found for name, found in calls.items() if found} == {
        "app.mjs": ["globalThis.fetch(...args)"],
        "js/medivote/api.mjs": ["this.#fetch(this.origin + path, init)"],
    }

    # What the policy refuses, the page does not try (a refused load is a broken page, not a safe one).
    assert not re.search(r"<(img|picture|svg|video|audio|source|track|iframe|frame|object|embed|form|base|style|canvas)\b", html, flags=re.I)
    assert not re.search(r'rel="(?!stylesheet")', html)  # no icon, manifest, preload or prefetch
    assert not re.search(r"\sstyle\s*=|\son[a-z]+\s*=|javascript:", html, flags=re.I)  # no inline style or handler
    assert not re.search(r"url\(|@import|@font-face|image-set\(", css, flags=re.I)  # no image or font from the sheet
    refused = (
        r"new\s+(Shared)?Worker\b", r"serviceWorker", r"\bWebSocket\b", r"\bEventSource\b", r"\bXMLHttpRequest\b", r"sendBeacon",
        r"\bnew\s+Image\b", r"\bFontFace\b", r"\beval\s*\(", r"new\s+Function\b", r"setTimeout\(\s*['\"`]", r"setInterval\(\s*['\"`]",
        r"\.style\b", r"\.cssText\b", r"setAttribute\(\s*'(style|on[a-z]+|src|srcdoc|action|formaction)'", r"createElement\(\s*'(script|style|link|iframe|img|form|base)'",
        r"window\.open\b", r"\.submit\(\)",
    )  # fmt: skip
    for name, source in modules.items():
        for pattern in refused:
            assert not re.search(pattern, source), (name, pattern)
    # One thing the page does that no directive names: the key file is handed to the voter as a download
    # from a blob: address, made and revoked in one place.  Nothing is loaded from it.
    blobs = sorted(name for name, source in modules.items() if "createObjectURL" in source)
    assert blobs == ["app.mjs"] and modules["app.mjs"].count("createObjectURL") == 1 and "revokeObjectURL" in modules["app.mjs"]
    # No address of any other machine is in anything the browser loads, outside comments and two example texts.
    examples = re.compile(r"https://node\.example(:8443)?|https://node\.\.\.|'https:'|'http:'|https:// or http://")
    for name, text in [("plain.html", html), ("style.css", css), *modules.items()]:
        code = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        code = re.sub(r"(?m)(^|\s)//.*$", "", code)
        assert not re.search(r"(?:https?:|wss?:|ftp:)?//[A-Za-z0-9\[]", examples.sub("", code)), name


REFUSED = (
    r"new\s+(Shared)?Worker\b", r"serviceWorker", r"\bWebSocket\b", r"\bEventSource\b", r"\bXMLHttpRequest\b", r"sendBeacon",
    r"\bnew\s+Image\b", r"\bFontFace\b", r"\beval\s*\(", r"new\s+Function\b", r"setTimeout\(\s*['\"`]", r"setInterval\(\s*['\"`]",
    r"\.style\b", r"\.cssText\b", r"setAttribute\(\s*'(style|on[a-z]+|src|srcdoc|action|formaction)'", r"createElement\(\s*'(script|style|link|iframe|img|form|base)'",
    r"window\.open\b", r"\.submit\(\)",
)  # fmt: skip


def test_the_website_does_only_what_its_policy_allows():
    """The same as for the plain page, for ``index.html`` and what it loads; the differences are written out."""
    html = without_comments((WEB / "index.html").read_text(encoding="utf-8"))
    modules = modules_loaded_by("index.html")
    css = (WEB / "site.css").read_text(encoding="utf-8")
    (meta,) = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', html)
    (plain,) = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', (WEB / "plain.html").read_text(encoding="utf-8"))
    assert meta == plain
    assert not re.search(r"<(img|picture|svg|video|audio|source|track|iframe|frame|object|embed|form|base|style|canvas)\b", html, flags=re.I)
    assert not re.search(r"\sstyle\s*=|\son[a-z]+\s*=|javascript:", html, flags=re.I)
    assert not re.search(r"url\(|@import|@font-face|image-set\(", css, flags=re.I)
    for name, source in modules.items():
        code = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
        code = re.sub(r"(?m)(^|\s)//.*$", "", code)
        for pattern in REFUSED:
            assert not re.search(pattern, code), (name, pattern)
        # The browser itself is reached for in one place, ``browserEnvironment`` of site.mjs: requests (handed to the
        # API client, and used for the site's own two files), the address after the #, saving a file, copying public text.
        if name != "site.mjs":
            assert not re.search(r"createObjectURL|\bnavigator\b|\blocation\b|\bhistory\b|globalThis\.(document|window)", code), name
        for pattern in (r"localStorage", r"sessionStorage", r"indexedDB", r"\bcaches\b", r"\.cookie\b|cookieStore", r"\bconsole\b", r"postMessage", r"window\.name"):
            assert not re.search(pattern, code), (name, pattern)
    site = modules["site.mjs"]
    assert re.findall(r"view\.location\.\w+", site) == ["view.location.origin", "view.location.hash", "view.location.hash", "view.location.hash"]
    # What goes into the address is the name of a screen and an election's public id, made in one place.
    core = modules["site/core.mjs"]
    assert re.findall(r"\.env\.go\(([^;]*)\);", core) == ["routeTo(name, id)"]
    # Copying is for public text: no module copies a key file, a password or a receipt.
    for name, source in modules.items():
        for call in re.findall(r"(?:site|this)\.copy(?:Block)?\(([^,)]*)", source):
            assert not re.search(r"password|secret|bytes|receipt|seed", call, flags=re.I), (name, call)


def test_the_page_code_has_nowhere_to_keep_a_secret_and_one_way_to_send_anything():
    """The voter's secret key lives in one private field of the session.  Nothing the page loads names a
    place that outlives the page (storage, cookies, the address bar, the console), so it cannot end up there."""
    modules = modules_loaded_by("plain.html")
    nowhere = (
        r"localStorage", r"sessionStorage", r"indexedDB", r"\bcaches\b", r"\bcookie", r"cookieStore", r"\bconsole\b",
        r"\bhistory\b", r"pushState", r"replaceState", r"location\.(assign|replace|reload|href|hash|search)\b",
        r"URLSearchParams", r"searchParams", r"\bnavigator\b", r"postMessage", r"BroadcastChannel", r"sendBeacon", r"window\.name",
        r"document\.title", r"\bopener\b", r"showSaveFilePicker", r"\bNotification\b",
    )  # fmt: skip
    for name, source in modules.items():
        code = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
        code = re.sub(r"(?m)(^|\s)//.*$", "", code)
        for pattern in nowhere:
            assert not re.search(pattern, code), (name, pattern)
        # The address of the page is read once, for its origin, and never written.
        places = re.findall(r".*\blocation\b.*", code)
        if name == "app.mjs":
            assert [line.strip() for line in places] == ["origin: /^https?:$/.test(globalThis.location?.protocol ?? '') ? globalThis.location.origin : '',"]
        else:
            assert places == [], name
    session = modules["ui/session.mjs"]
    # The key is held in a private field (no other module can read it), set in two places, cleared in one.
    assert re.findall(r"this\.#voter = [^;]+;", session) == ["this.#voter = VoterKey.generate();", "this.#voter = voter;", "this.#voter = null;"]
    assert "#voter = null;" in session and not re.search(r"\bvoter\b[^;\n]*\b(stringify|toJSON)\b", session)
    # ... and the page clears it when the ballot has been sent (the run against a node watches it happen).
    app = modules["app.mjs"]
    cast = app[app.index("$('cast-button')") :]
    assert "session.forgetKey();" in app[app.index("await session.cast(") :], "the key is dropped after casting"
    assert cast.count("session.forgetKey();") >= 1
