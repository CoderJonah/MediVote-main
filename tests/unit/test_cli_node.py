"""``medivote node init | run | status``: what each does, writes and refuses.

Most of it runs in-process through ``main(argv)``.  One test starts the real
command line in a subprocess (``python3 -m medivote node run``) on 127.0.0.1
port 0, as an operator would, and stops it with signals.
"""
import asyncio
import http.client
import json
import os
import pathlib
import queue
import runpy
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

import pytest

from medivote.chain.consensus import SignGuard
from medivote.chain.genesis import Genesis
from medivote.chain.store import BlockStore
from medivote.cli import build_parser, common
from medivote.cli import cmd_node
from medivote.node.config import NodeConfig, PeerConfig
from medivote.node.layout import DataDir, open_data_dir

from .test_chain_app import toy_key
from .test_cli_main import (  # noqa: F401  (fixtures)
    OTHER_PASSWORD,
    PASSWORD,
    cli_environment,
    fails,
    mode_of,
    no_secret_in,
    no_terminal,
    ok,
    password_file,
    prompts,
    run,
)
from .test_node_routes import ElectionChain, start_election_node
from .test_node_support import Cluster, http as raw_http

REPO = pathlib.Path(__file__).resolve().parents[2]
WEB = REPO / "web"
COMMANDS = ("init", "run", "status")


def tree(root):
    """Every path under ``root`` with its size and modification time."""
    found = {}
    for directory, names, files in os.walk(root):
        for name in names + files:
            info = os.lstat(os.path.join(directory, name))
            found[os.path.relpath(os.path.join(directory, name), root)] = (info.st_size, info.st_mtime_ns)
    return found


def node_parser(name):
    group = next(a for a in build_parser()._actions if isinstance(a.choices, dict)).choices["node"]
    return next(a for a in group._actions if isinstance(a.choices, dict)).choices[name]


def json_keys(name):
    return set(node_parser(name).get_default("json_keys"))


class Site:
    """A one-validator chain on disk: genesis file, the validator's key file, a password file."""

    def __init__(self, tmp_path, chain_id="cli-node"):
        self.chain = ElectionChain(n=1, chain_id=chain_id)
        self.validator = self.chain.keys[0]
        self.genesis_file = tmp_path / f"{chain_id}-genesis.json"
        self.chain.genesis.save(self.genesis_file)
        self.key_file = tmp_path / f"{chain_id}-validator.json"
        common.write_key_file(str(self.key_file), self.validator.seed, PASSWORD, "validator")
        self.pw = password_file(tmp_path)
        self.data = tmp_path / f"{chain_id}-data"

    def init_args(self, *more):
        return ["node", "init", self.data, "--genesis", self.genesis_file, "--key-file", self.key_file, "--password-file", self.pw, *more]

    def init(self, capsys, *more):
        return json.loads(ok(capsys, *self.init_args("--p2p-port", "0", "--rpc-port", "0", *more), "--json"))


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


def fetch(port, method, path, body=None, timeout=5.0):
    """One HTTP request to 127.0.0.1: ``(status, headers, body bytes)``."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        payload = None if body is None else json.dumps(body)
        connection.request(method, path, body=payload)
        response = connection.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        connection.close()


def until(condition, timeout=20.0, what="the condition"):
    deadline = time.monotonic() + timeout
    while True:
        try:
            value = condition()
        except (OSError, http.client.HTTPException):
            value = None
        if value:
            return value
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.03)


def stored(site, ran=True):
    """The height on disk, after checking the whole store and (if a node ran) that the sign guard fits it."""
    layout = open_data_dir(site.data)
    store = BlockStore(layout.blocks_dir, site.chain.genesis)  # fails if a node still holds the lock
    try:
        store.verify_all()
        height = store.height
    finally:
        store.close()
    names = [name for name in os.listdir(layout.guard_dir) if name.startswith("signguard-") and name.endswith(".json")]
    if not ran:
        assert names == [] and height == 0
        return height
    assert len(names) == 1
    assert height <= SignGuard(os.path.join(layout.guard_dir, names[0])).last.height <= height + 1
    assert not [name for name in os.listdir(layout.blocks_dir) if name.endswith(".tmp")]
    return height


# -- the frame -------------------------------------------------------------------------------------


def test_python_m_medivote_is_the_command_line(capsys, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["medivote", "node", "--help"])
    with pytest.raises(SystemExit) as caught:
        runpy.run_module("medivote", run_name="__main__")
    assert caught.value.code == 0
    text = capsys.readouterr().out
    assert text.startswith("usage: medivote node ")
    for name in COMMANDS:
        assert f"\n    {name} " in text
    assert "no TLS and no authentication" in " ".join(text.split()) and "reverse proxy" in text


@pytest.mark.parametrize("name", COMMANDS)
def test_help_says_what_each_command_does_writes_and_refuses_and_names_its_json_keys(capsys, name):
    text = ok(capsys, "node", name, "--help")
    assert text.startswith(f"usage: medivote node {name} ")
    head, _, rest = text.partition("\n\n")
    does, _, rest = rest.partition("\n\nWrites: ")
    writes, _, rest = rest.partition("\n\nRefuses: ")
    refuses, _, rest = rest.partition("\n\n")
    assert len(does.split()) >= 8 and writes.strip() and refuses.strip(), text
    assert "Exit status: 0 success, 1 " in text
    assert not any(line.endswith("-") for line in text.splitlines()), text
    for key in json_keys(name):
        assert f"\n  {key}: " in text, key


def test_the_help_of_run_says_there_is_no_tls_and_no_authentication_and_where_it_listens(capsys):
    text = " ".join(ok(capsys, "node", "run", "--help").split())
    assert "no TLS and no authentication" in text and "reverse proxy" in text and "127.0.0.1" in text
    assert "--rpc-not-loopback" in text and "SIGINT" in text and "SIGTERM" in text


def test_passwords_come_from_a_prompt_a_file_or_a_named_variable_and_never_from_an_argument(capsys, site):
    for name, takes in (("init", True), ("run", True), ("status", False)):
        flags = {flag: action for action in node_parser(name)._actions for flag in action.option_strings}
        password_flags = sorted(flag for flag in flags if "password" in flag or "passphrase" in flag)
        assert password_flags == (["--password-env", "--password-file"] if takes else []), name
        # No option whose name reads as if a secret were typed after it: a key comes from a file (--key-file).
        assert not set(flags) & {"--password", "--passphrase", "--key", "--backup-key", "--share", "--secret", "--seed-hex"}, name
        if takes:
            text = " ".join(flags["--password-file"].help.split())
            assert "first line of FILE" in text and "prompt that does not echo" in text and "never taken from an argument" in text
            assert "tests and automation only" in " ".join(flags["--password-env"].help.split())
    for flag in ("--password", "--pass", "--password-fil", "--key-password"):
        out, err = fails(capsys, "node", "run", site.data, flag, "hunter2", code=2)
        assert "hunter2" not in out + err
        out, err = fails(capsys, *site.init_args(), flag, "hunter2", code=2)
        assert "hunter2" not in out + err and not site.data.exists()


# -- init ------------------------------------------------------------------------------------------


def test_init_creates_a_private_directory_with_the_key_the_configuration_and_a_copy_of_the_genesis(capsys, site, tmp_path):
    peer = toy_key("some-peer").public_key.hex()
    code, out, err = run(
        capsys, *site.init_args("--p2p-port", "0", "--rpc-port", "7007", "--peer", f"10.0.0.7:26656:{peer}", "--web-dir", WEB, "--json")
    )
    assert code == 0, err
    obj = json.loads(out)
    assert set(obj) == json_keys("init")
    assert obj == {
        "chain_id": "cli-node",
        "data_dir": str(site.data),
        "genesis_hash": site.chain.genesis.hash().hex(),
        "node_key": site.validator.public_key.hex(),
        "p2p": "127.0.0.1:0",
        "rpc": "127.0.0.1:7007",
        "validator": True,
        "web_dir": str(WEB),
    }
    no_secret_in(out + err, PASSWORD, site.validator.seed)
    layout = open_data_dir(site.data)  # every directory private, the key file private
    assert sorted(os.listdir(site.data)) == ["blocks", "config.json", "genesis.json", "guard", "keys", "snapshots"]
    assert all(mode_of(directory) == 0o700 for directory in layout.directories())
    assert mode_of(layout.key_path) == 0o600 and os.listdir(layout.keys_dir) == ["validator.json"]
    assert pathlib.Path(layout.genesis_path).read_bytes() == site.genesis_file.read_bytes()  # a copy, byte for byte
    assert layout.load_key(PASSWORD).public_key == site.validator.public_key  # the encrypted key file format
    assert site.validator.seed not in pathlib.Path(layout.key_path).read_bytes()
    assert site.validator.seed.hex().encode() not in pathlib.Path(layout.key_path).read_bytes()
    config = layout.load_config()
    assert config == NodeConfig(
        p2p_port=0, rpc_port=7007, rpc_static_dir=str(WEB), peers=(PeerConfig("10.0.0.7", 26656, bytes.fromhex(peer)),)
    )
    assert config.rpc_host == "127.0.0.1"  # there is no option to make the API listen elsewhere


def test_init_without_a_key_file_makes_a_new_key_and_says_that_the_node_only_follows(capsys, site, prompts):
    prompts.will_answer(PASSWORD, PASSWORD)
    text = ok(capsys, "node", "init", site.data, "--genesis", site.genesis_file)
    assert prompts.asked == ["New password for the node key: ", "New password for the node key (again): "]
    assert "\nvalidator: no (this key is not in the genesis document: the node follows)\n" in text
    assert "\np2p: 127.0.0.1:26656\nrpc: 127.0.0.1:26657\nweb: off\n" in text
    key = DataDir(str(site.data)).load_key(PASSWORD)
    assert f"\nnode key: {key.public_key.hex()}\n" in text and key.public_key != site.validator.public_key
    no_secret_in(text, PASSWORD, key.seed)


def test_init_never_touches_a_directory_that_exists(capsys, site, tmp_path):
    site.init(capsys)
    before = tree(site.data)
    out, err = fails(capsys, *site.init_args(), code=1, match="exists already")
    assert tree(site.data) == before and out == ""
    other = tmp_path / "other"
    other.mkdir()
    (other / "notes.txt").write_text("mine")
    fails(capsys, "node", "init", other, "--genesis", site.genesis_file, "--password-file", site.pw, code=1, match="exists already")
    assert os.listdir(other) == ["notes.txt"]
    fails(capsys, "node", "init", site.genesis_file, "--genesis", site.genesis_file, "--password-file", site.pw, code=1, match="exists already")
    link = tmp_path / "link"
    os.symlink(tmp_path / "nowhere", link)
    fails(capsys, "node", "init", link, "--genesis", site.genesis_file, "--password-file", site.pw, code=1, match="exists already")
    assert not (tmp_path / "nowhere").exists()


def test_init_creates_nothing_when_anything_is_refused(capsys, site, tmp_path, prompts):
    admin_file = tmp_path / "admin.json"
    common.write_key_file(str(admin_file), toy_key("an-admin").seed, PASSWORD, "admin")
    wrong = password_file(tmp_path, OTHER_PASSWORD, "wrong.txt")
    empty = tmp_path / "empty-web"
    empty.mkdir()
    base = ["node", "init", site.data, "--genesis", site.genesis_file, "--password-file", site.pw]
    for argv, code, match in (
        (["node", "init", site.data, "--genesis", tmp_path / "missing.json", "--password-file", site.pw], 1, "not a genesis document"),
        (["node", "init", site.data, "--genesis", site.key_file, "--password-file", site.pw], 1, "not a genesis document"),
        ([*base, "--key-file", admin_file], 1, "expected validator or node"),
        ([*base, "--key-file", tmp_path / "missing-key.json"], 1, "key file named by --key-file"),
        (["node", "init", site.data, "--genesis", site.genesis_file, "--key-file", site.key_file, "--password-file", wrong], 1, "wrong password"),
        ([*base, "--rpc-port", "70000"], 2, "--rpc-port"),
        ([*base, "--rpc-port", "-1"], 2, None),
        ([*base, "--p2p-port", "x"], 2, "--p2p-port"),
        ([*base, "--p2p-host", "a b"], 2, "p2p.host"),
        ([*base, "--peer", "10.0.0.7:26656"], 2, "HOST:PORT:KEY"),
        ([*base, "--peer", "10.0.0.7:0:" + "ab" * 32], 2, "port"),
        ([*base, "--peer", "10.0.0.7:26656:xyz"], 2, "64 lower-case hex"),
        ([*base, "--web-dir", empty], 1, "no index.html"),
        ([*base, "--web-dir", tmp_path / "no-such-dir"], 1, "not a directory"),
        ([*base, "--rpc-host", "0.0.0.0"], 2, None),  # there is no such option
        (["node", "init", "--genesis", site.genesis_file], 2, None),
    ):
        out, err = fails(capsys, *argv, code=code, match=match)
        assert out == "" and not site.data.exists(), argv
        no_secret_in(out + err, PASSWORD, OTHER_PASSWORD)
    assert prompts.asked == []  # and no password was asked for on the way to any of these


# -- run: what is refused ----------------------------------------------------------------------------


def test_run_refuses_an_api_that_is_not_on_loopback_unless_told_and_asks_for_no_password_first(capsys, site, prompts):
    site.init(capsys)
    layout = DataDir(str(site.data))
    layout.save_config(NodeConfig(rpc_host="0.0.0.0"))
    before = tree(site.data)
    out, err = fails(capsys, "node", "run", site.data, code=1, match="not loopback")
    assert "--rpc-not-loopback" in err and "no TLS and no authentication" in err
    assert prompts.asked == [] and tree(site.data) == before
    # With the option it goes on (here: as far as the password prompt, which this test does not answer).
    prompts.will_answer(KeyboardInterrupt())
    fails(capsys, "node", "run", site.data, "--rpc-not-loopback", code=1, match="interrupted")
    assert prompts.asked == [f"Password for the node key in {site.data}: "]


def test_run_refuses_a_missing_or_loose_directory_a_wrong_password_and_a_bad_web_directory(capsys, site, tmp_path, prompts):
    fails(capsys, "node", "run", tmp_path / "no-such-directory", "--password-file", site.pw, code=1, match="could not inspect")
    site.init(capsys)
    before = tree(site.data)
    wrong = password_file(tmp_path, OTHER_PASSWORD, "wrong.txt")
    out, err = fails(capsys, "node", "run", site.data, "--password-file", wrong, code=1, match="wrong password")
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD)
    fails(capsys, "node", "run", site.data, "--password-file", site.pw, "--web-dir", tmp_path, code=1, match="no index.html")
    assert stored(site, ran=False) == 0  # nothing was signed or decided, and nothing is left locked
    assert {name for name in tree(site.data)} >= set(before)
    os.chmod(site.data, 0o755)
    fails(capsys, "node", "run", site.data, "--password-file", site.pw, code=1, match="accessible to other users")
    os.chmod(site.data, 0o700)
    os.remove(site.data / "config.json")
    fails(capsys, "node", "run", site.data, "--password-file", site.pw, code=1, match="config.json is missing")
    assert prompts.asked == []


def test_run_names_the_key_file_that_a_wrong_password_did_not_open(capsys, site, tmp_path, prompts):
    """As every command that opens a key file does: "wrong password or corrupted key file" alone
    does not say where in DATA_DIR that file is."""
    site.init(capsys)
    key_path = DataDir(str(site.data)).key_path
    before = tree(site.data)
    wrong = password_file(tmp_path, OTHER_PASSWORD, "wrong.txt")
    named = f"key file {key_path!r}: wrong password"
    out, err = fails(capsys, "node", "run", site.data, "--password-file", wrong, code=1, match=named)
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD, site.validator.seed)
    prompts.will_answer(OTHER_PASSWORD)  # and the same when the password was typed at the prompt
    out, err = fails(capsys, "node", "run", site.data, code=1, match=named)
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD, site.validator.seed)
    assert prompts.asked == [f"Password for the node key in {site.data}: "]
    assert tree(site.data) == before and stored(site, ran=False) == 0  # nothing was started, written or locked
    # A key file that is damaged is named too, and no password is of any use on it.
    pathlib.Path(key_path).write_text("{}")
    os.chmod(key_path, 0o600)
    out, err = fails(capsys, "node", "run", site.data, "--password-file", site.pw, code=1, match=f"key file {key_path!r}: ")
    assert "wrong password" not in err


# -- run: in this process ------------------------------------------------------------------------------


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_run_serves_elections_and_the_voting_page_and_stops_cleanly_on_sigterm(capsys, site, monkeypatch):
    from medivote.node.service import Node

    port = free_port()
    site.init(capsys, "--rpc-port", str(port))
    seen = {}
    stopping, stopped = [], []
    real_stop = Node.stop

    async def slow_stop(self):
        """Stopping takes a while here, so that the second signal below arrives while it is under way."""
        stopping.append(time.monotonic())
        await asyncio.sleep(0.4)
        await real_stop(self)
        stopped.append(time.monotonic())

    monkeypatch.setattr(Node, "stop", slow_stop)

    def client():
        """Ask the running node a few things, then stop it the way an operator would."""
        try:
            until(lambda: fetch(port, "GET", "/v1/status")[0] == 200, what="the node to answer")
            until(lambda: json.loads(fetch(port, "GET", "/v1/status")[2])["height"] >= 2, what="two blocks")
            seen["elections"] = fetch(port, "GET", "/v1/elections")
            seen["page"] = fetch(port, "GET", "/")
            seen["script"] = fetch(port, "GET", "/js/medivote/api.mjs")
            seen["rebound"] = raw_get(port, "evil.example")
        finally:
            # Only if the node's handler is in place: otherwise the signal would stop the test run itself.
            if signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL:
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(0.15)
                if signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL and stopping and not stopped:
                    seen["second"] = True
                    os.kill(os.getpid(), signal.SIGTERM)  # a second signal must not cut the shutdown short

    thread = threading.Thread(target=client, daemon=True)
    thread.start()
    code, out, err = run(capsys, "node", "run", site.data, "--password-file", site.pw, "--web-dir", WEB, "--json")
    thread.join(10)
    assert code == 0 and "Traceback" not in err, err
    assert seen.get("second") and len(stopping) == 1 and len(stopped) == 1  # it stopped once, and completely
    obj = json.loads(out)  # with --json standard output is this one object and nothing else
    assert set(obj) == json_keys("run")
    assert obj == {
        "chain_id": "cli-node",
        "height": 0,
        "node_key": site.validator.public_key.hex(),
        "p2p": obj["p2p"],
        "rpc": f"http://127.0.0.1:{port}",
        "validator": True,
        "web_dir": str(WEB),
    }
    assert obj["p2p"].startswith("127.0.0.1:") and int(obj["p2p"].split(":")[1]) > 0
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL  # the handlers are gone again
    status, _, body = seen["elections"]
    assert status == 200 and json.loads(body)["data"] == [] and json.loads(body)["height"] >= 2  # the routes are installed
    status, headers, body = seen["page"]
    assert status == 200 and body == (WEB / "index.html").read_bytes() and "connect-src 'self'" in headers["content-security-policy"]
    assert seen["script"][0] == 200 and seen["rebound"] == 421
    assert stored(site) >= 2  # the store verifies, the guard fits it, nothing holds the lock
    no_secret_in(out + err, PASSWORD, site.validator.seed)


def raw_get(port, host):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(f"GET /v1/status HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        return int(sock.recv(4096).split(b" ")[1])


# -- run: the real command line in a subprocess ---------------------------------------------------------


class Process:
    """``python3 -m medivote node run`` as its own process, with its output lines as they come."""

    def __init__(self, site, *more):
        env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUNBUFFERED": "1"}
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "medivote", "node", "run", str(site.data), "--password-file", str(site.pw), *more],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(site.data.parent),
            env=env,
            text=True,
        )
        self.lines = queue.Queue()
        self.seen = []
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def value(self, label, timeout=30.0):
        """Wait for the line ``label: value`` and return the value."""
        deadline = time.monotonic() + timeout
        while True:
            for line in self.seen:
                if line.startswith(label + ": "):
                    return line[len(label) + 2 :]
            try:
                line = self.lines.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                line = None
            if line is None:
                self.proc.kill()
                raise AssertionError(f"no {label!r} line; output {self.seen}; errors {self.proc.stderr.read()}")
            self.seen.append(line)

    def stop(self, number):
        self.proc.send_signal(number)
        try:
            code = self.proc.wait(30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise AssertionError("the node did not stop on the signal")
        time.sleep(0.05)
        while True:
            try:
                line = self.lines.get(timeout=5)
            except queue.Empty:
                break
            if line is None:
                break
            self.seen.append(line)
        return code, self.proc.stderr.read()


def test_a_real_node_process_takes_a_transaction_stops_on_sigterm_and_goes_on_from_the_same_height(capsys, site):
    site.init(capsys)  # 127.0.0.1, port 0 for both listeners; one validator, which decides alone
    config, tx = site.chain.create_tx("subprocess")
    eid = config.election_id.hex()

    first = Process(site)
    try:
        assert first.value("chain") == "cli-node" and first.value("validator") == "yes"
        assert first.value("height") == "0"
        url = first.value("rpc")
        assert url.startswith("http://127.0.0.1:")
        port = int(url.rsplit(":", 1)[1])
        until(lambda: json.loads(fetch(port, "GET", "/v1/status")[2])["height"] >= 1, what="a block")
        status, _, body = fetch(port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
        assert status == 200, body
        tx_id = json.loads(body)["tx_id"]
        found = until(lambda: (lambda r: r[0] == 200 and json.loads(r[2]))(fetch(port, "GET", f"/v1/txs/{tx_id}")), what="the transaction in a block")
        status, _, body = fetch(port, "GET", "/v1/elections")
        assert status == 200 and [row["election_id"] for row in json.loads(body)["data"]] == [eid]
        code, err = first.stop(signal.SIGTERM)
    finally:
        first.proc.kill()
    assert code == 0 and "Traceback" not in err and "error" not in err, err
    height = stored(site)  # the store verifies, the sign guard fits it, the lock is free
    assert height >= found["height"] >= 1
    assert first.seen[-1] == f"stopped at height {height}"

    second = Process(site)
    try:
        assert second.value("height") == str(height)  # it goes on from where the first one stopped
        port = int(second.value("rpc").rsplit(":", 1)[1])
        until(lambda: json.loads(fetch(port, "GET", "/v1/status")[2])["height"] >= height + 2, what="two more blocks")
        status, _, body = fetch(port, "GET", f"/v1/elections/{eid}")  # the state came back with it
        assert status == 200 and json.loads(body)["data"]["config"] == config.to_obj()
        status, _, body = fetch(port, "GET", f"/v1/txs/{tx_id}")
        assert status == 200 and json.loads(body)["height"] == found["height"]
        code, err = second.stop(signal.SIGINT)  # Ctrl-C is as clean as SIGTERM
    finally:
        second.proc.kill()
    assert code == 0 and "Traceback" not in err, err
    assert stored(site) >= height + 2
    no_secret_in("\n".join(first.seen + second.seen) + err, PASSWORD, site.validator.seed)


# -- status ------------------------------------------------------------------------------------------


def run_async(coro):
    return asyncio.run(coro)


async def cli(capsys, *argv):
    """A command that talks to a node of this process: run it in a thread so the node can answer."""
    return await asyncio.get_running_loop().run_in_executor(None, lambda: run(capsys, *argv))


def test_status_asks_a_running_node_and_compares_it_with_the_data_directory(capsys, site, tmp_path):
    async def scenario():
        chain = site.chain
        cluster = Cluster(tmp_path / "cluster", chain=chain)
        node = await start_election_node(cluster, 0)
        try:
            url = f"http://127.0.0.1:{node.rpc_port}"
            code, out, err = await cli(capsys, "node", "status", "--url", url, "--json")
            assert code == 0 and err == "", err
            obj = json.loads(out)
            assert set(obj) == json_keys("status")
            assert obj["url"] == url and obj["chain_id"] == chain.chain_id and obj["genesis_matches"] is None
            assert obj["genesis_hash"] == chain.genesis.hash().hex() and 0 <= obj["height"] <= node.height
            assert obj["validators_hash"] == chain.genesis.validators_hash.hex()

            # By data directory: the address comes from its config.json, and the genesis is compared.
            layout = DataDir(str(cluster.directory(0)))
            layout.save_config(NodeConfig(rpc_port=node.rpc_port))
            code, out, err = await cli(capsys, "node", "status", cluster.directory(0))
            assert code == 0 and f"\nchain: {chain.chain_id}\n" in out and out.endswith("genesis: the one in the data directory\n")
            assert out.startswith(f"url: {url}\n") and "\nheight: " in out and "\ntip hash: " in out

            # A data directory of another chain that points at this node: exit status 1, and it says why.
            other = Site(tmp_path, chain_id="another-chain")
            other.init(capsys)
            DataDir(str(other.data)).save_config(NodeConfig(rpc_port=node.rpc_port))
            code, out, err = await cli(capsys, "node", "status", other.data, "--json")
            assert code == 1 and json.loads(out)["genesis_matches"] is False and set(json.loads(out)) == json_keys("status")
            assert "another chain" in err
            code, out, err = await cli(capsys, "node", "status", other.data)
            assert code == 1 and out.endswith("genesis: NOT the one in the data directory\n")
        finally:
            await cluster.stop_all()

    run_async(scenario())


def test_status_needs_one_address_and_refuses_a_port_it_cannot_know(capsys, site):
    site.init(capsys)  # rpc.port 0
    fails(capsys, "node", "status", site.data, code=1, match="rpc.port in the configuration is 0")
    fails(capsys, "node", "status", code=2, match="either DATA_DIR or --url")
    fails(capsys, "node", "status", site.data, "--url", "http://127.0.0.1:1", code=2, match="either DATA_DIR or --url")
    for url in (
        "127.0.0.1:26657", "ftp://127.0.0.1:26657", "file:///etc/passwd", "http://", "http://127.0.0.1:26657/v1/status",
        "http://user:pw@127.0.0.1:26657", "http://127.0.0.1:26657?x=1", "http://127.0.0.1:26657#x", "http://127.0.0.1:port",
        "http://127.0.0.1:99999", "http://exa mple:1", "http://127.0.0.1:1\x1b[31m",
    ):  # fmt: skip
        out, err = fails(capsys, "node", "status", "--url", url, code=2, match="--url must look like")
        assert out == "" and "pw@" not in err
    fails(capsys, "node", "status", "--url", "http://127.0.0.1:1", "--timeout", "0", code=2, match="--timeout")
    fails(capsys, "node", "status", "--url", "http://127.0.0.1:1", "--timeout", "x", code=2)


def test_status_says_so_when_nothing_answers_or_what_answers_is_not_a_node(capsys):
    good = {"chain_id": "c", "genesis_hash": "ab" * 32, "height": 3, "time_ms": 5, "tip_hash": "cd" * 32, "validators_hash": "ef" * 32}

    def answer(body, status="200 OK"):
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        return f"HTTP/1.1 {status}\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload

    replies = [
        answer(good),  # the one that is accepted
        answer({**good, "extra": 1}),
        answer({key: value for key, value in good.items() if key != "height"}),
        answer({**good, "height": -1}),
        answer({**good, "height": True}),
        answer({**good, "height": "3"}),
        answer({**good, "height": 2**60}),
        answer({**good, "tip_hash": "AB" * 32}),
        answer({**good, "tip_hash": "ab" * 31}),
        answer({**good, "chain_id": ""}),
        answer({**good, "chain_id": ["c"]}),
        answer(json.dumps(good).encode().replace(b'"height": 3', b'"height": 3.0')),
        answer([good]),
        answer(b"<html>\x1b[31mhello\x1b[0m\r\nmedivote: error: fake line</html>"),
        answer(b"\xff\xfe not text"),
        answer(good, "500 Internal Server Error"),
        answer(good, "302 Found\r\nLocation: http://127.0.0.1:1/v1/status"),
        answer(b"x" * (cmd_node.MAX_STATUS_BYTES + 1)),
        b"not http at all\r\n\r\n",
        b"",
    ]

    async def scenario():
        served = []

        async def serve(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                served.append(1)
                writer.write(replies[len(served) - 1])
                await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        try:
            code, out, err = await cli(capsys, "node", "status", "--url", url, "--json")
            assert code == 0 and json.loads(out) == {
                **good, "signing_blocked": None, "genesis_matches": None, "url": url,
            }
            for reply in replies[1:]:
                code, out, err = await cli(capsys, "node", "status", "--url", url)
                assert code == 1 and out == "", reply[:60]
                assert err.count("\n") == 1 and err.startswith("medivote: error: ") and err.rstrip("\n").isprintable(), err
                assert "did not answer like a MediVote node" in err or "no answer from" in err, err
                assert "hello" not in err and "fake line" not in err  # nothing the other side sent is repeated
            assert len(served) == len(replies)
        finally:
            server.close()
            await server.wait_closed()
        code, out, err = await cli(capsys, "node", "status", "--url", url, "--timeout", "2")  # nobody listens now
        assert code == 1 and out == "" and "no answer from" in err and err.count("\n") == 1

    run_async(scenario())


def test_status_gives_up_after_the_timeout_on_a_server_that_never_answers(capsys):
    async def scenario():
        async def silent(reader, writer):
            try:
                await asyncio.sleep(30)
            finally:
                writer.close()

        server = await asyncio.start_server(silent, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            started = time.monotonic()
            code, out, err = await cli(capsys, "node", "status", "--url", f"http://127.0.0.1:{port}", "--timeout", "1")
            assert code == 1 and "no answer from" in err and 0.9 < time.monotonic() - started < 5
        finally:
            server.close()

    run_async(scenario())


# -- a failure is one line -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", COMMANDS)
def test_a_failure_is_a_non_zero_exit_status_and_one_plain_line_and_writes_nothing(capsys, tmp_path, name):
    pw = password_file(tmp_path)
    missing = tmp_path / "no-such-directory"
    argv = {
        "init": [tmp_path / "data", "--genesis", missing / "genesis.json", "--password-file", pw],
        "run": [missing, "--password-file", pw],
        "status": [missing],
    }[name]
    out, err = fails(capsys, "node", name, *argv, code=1)
    assert out == "" and err.count("\n") == 1 and err.rstrip("\n").isprintable()
    no_secret_in(out + err, PASSWORD)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["password.txt", "system-temp"]
    with pytest.raises(Exception) as caught:  # --debug is the one way to a traceback
        from medivote.cli import main

        main(["--debug", "node", name, *map(str, argv)])
    assert not isinstance(caught.value, SystemExit)
