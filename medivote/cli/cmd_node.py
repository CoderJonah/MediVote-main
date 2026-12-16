"""``medivote node``: set up a node's data directory, run the node, ask a running node how it is.

::

    medivote node init DATA_DIR --genesis FILE [--key-file KEYFILE] [--p2p-host HOST] [--p2p-port N]
                       [--rpc-port N] [--peer HOST:PORT:KEY]... [--web-dir DIR] [--json]
    medivote node run DATA_DIR [--web-dir DIR] [--rpc-not-loopback] [--json]
    medivote node status [DATA_DIR] [--url URL] [--timeout SECONDS] [--json]

``init`` and ``run`` take the node key's password like every other command
(a prompt, ``--password-file`` or ``--password-env``).

``run`` installs the election transaction handlers (``medivote.election.install``)
and the election routes (``medivote.node.routes.install_routes``), prints
where it listens, and runs until SIGINT or SIGTERM.  Then consensus stops at
once, the sockets are closed, the block store and the consensus log are
closed and the directories synced, and the exit status is 0.  A second
signal while it is stopping is ignored, so that stopping is not cut short.

The HTTP API has **no TLS and no authentication**.  It listens on 127.0.0.1
unless ``rpc.host`` in ``config.json`` says otherwise, and then ``run``
refuses to start without ``--rpc-not-loopback``: a node that others reach
belongs behind a reverse proxy that adds TLS and decides who may call.
"""

from __future__ import annotations

import argparse
import asyncio
import http.client
import json
import os
import re
import signal
import sys
import urllib.parse
from typing import Any, Optional

from ..crypto.sigs import SigningKey
from . import common
from .common import (
    EXIT_FAILED,
    EXIT_OK,
    CliError,
    Subparsers,
    UsageError,
    add_command,
    add_group,
    add_password_option,
    decrypt_key_file,
    emit,
    load_genesis,
    load_key_file,
    open_key_file,
    out,
    parse_public_key,
    password_from_args,
    safe_text,
    warn,
)

DEFAULT_P2P_PORT = 26656
DEFAULT_RPC_PORT = 26657
MAX_STATUS_BYTES = 64 * 1024
MAX_BLOCKED_CHARS = 512  # of the sentence a node gives for not signing (the node cuts it there)
#: Kinds of ``medivote keys new`` key file that can become a node's key.
NODE_KEY_KINDS: tuple[str, ...] = ("validator", "node")

_HASH_RE = re.compile(r"[0-9a-f]{64}")
_URL_HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|[0-9A-Fa-f:.]{2,45}")

NO_TLS_NOTE = (
    "The HTTP API has no TLS and no authentication.  It listens on 127.0.0.1 unless rpc.host in "
    "DATA_DIR/config.json says otherwise; a node that other machines reach belongs behind a reverse "
    "proxy that adds TLS and decides who may call it."
)

_INIT_JSON = {
    "chain_id": "the chain the genesis document is for",
    "data_dir": "the data directory that was created (absolute path)",
    "genesis_hash": "the hash of the genesis document, hex",
    "node_key": "the node's public key, hex",
    "p2p": "HOST:PORT the node will listen on for other nodes",
    "rpc": "HOST:PORT the node's HTTP API will listen on",
    "validator": "true if the node key is one of the genesis validators (the node votes), else false",
    "web_dir": "the directory the voting page is served from, or null",
}
_RUN_JSON = {
    "chain_id": "the chain the node is on",
    "height": "the committed height the node started from (what DATA_DIR held)",
    "node_key": "the node's public key, hex",
    "p2p": "HOST:PORT the node listens on for other nodes",
    "rpc": "the URL of the node's HTTP API",
    "validator": "true if the node takes part in consensus, false if it only follows",
    "web_dir": "the directory the voting page is served from, or null",
}
_STATUS_JSON = {
    "chain_id": "the chain the node says it is on",
    "genesis_hash": "the hash of the node's genesis document, hex",
    "genesis_matches": "true or false: whether that is the genesis document in DATA_DIR; null with --url",
    "height": "the node's committed height",
    "signing_blocked": "null, or one sentence: why the node's validator follows the chain without signing "
    "(restored from a backup, a lost or old sign guard, a failed consensus log); null as well for a node "
    "that is no validator and for a node too old to say",
    "time_ms": "the time of its last committed block, Unix milliseconds",
    "tip_hash": "the hash of its last committed block, hex",
    "url": "the URL that was asked",
    "validators_hash": "the hash of the validator set, hex",
}


# -- init ----------------------------------------------------------------------


def _port(text: str, what: str, low: int = 0) -> int:
    if not text.isascii() or not text.isdigit() or len(text) > 5 or not low <= int(text) <= 65535:
        raise UsageError(f"{what} must be a port number between {low} and 65535")
    return int(text)


def _peer(text: str) -> Any:
    from ..node.config import PeerConfig

    parts = text.rsplit(":", 2)
    if len(parts) != 3 or not parts[0]:
        raise UsageError("a peer is written HOST:PORT:KEY (KEY: the peer's node key, 64 hex digits)")
    key = parse_public_key(parts[2], "a peer's node key")
    return PeerConfig(parts[0], _port(parts[1], "a peer's port", low=1), key)


def _web_dir(path: Optional[str]) -> Optional[str]:
    """The absolute path of a directory that holds the voting page, or ``None``."""
    if path is None:
        return None
    resolved = os.path.realpath(path)
    if not os.path.isdir(resolved):
        raise CliError(f"{path!r} is not a directory")
    if not os.path.isfile(os.path.join(resolved, "index.html")):
        raise CliError(f"{path!r} holds no index.html: it is not the directory of the voting page")
    return resolved


def _init(args: argparse.Namespace) -> int:
    from ..errors import MediVoteError
    from ..node.config import NodeConfig
    from ..node.layout import create_data_dir

    root = os.path.abspath(args.data_dir)
    if os.path.lexists(root) and (os.path.islink(root) or not os.path.isdir(root) or os.listdir(root)):
        raise CliError(f"{root!r} exists already; an existing data directory is never touched")
    genesis = load_genesis(args.genesis)
    try:
        config = NodeConfig(
            p2p_host=args.p2p_host,
            p2p_port=_port(args.p2p_port, "--p2p-port"),
            rpc_port=_port(args.rpc_port, "--rpc-port"),
            rpc_static_dir=_web_dir(args.web_dir),
            peers=tuple(_peer(text) for text in args.peer or ()),
        )
    except CliError:
        raise
    except MediVoteError as exc:
        raise UsageError(str(exc)) from exc
    if args.key_file is not None:
        # A missing or malformed file fails before any password is asked for: what was typed after
        # --key-file may be the key itself, and the prompt below would repeat it.
        load_key_file(args.key_file, "--key-file")
        password = password_from_args(args, f"Password for {args.key_file}")
        _, seed, _ = open_key_file(args.key_file, password, NODE_KEY_KINDS, option="--key-file")
        key = SigningKey(seed)
    else:
        password = password_from_args(args, "New password for the node key", new=True)
        key = SigningKey.generate()
    layout = create_data_dir(root, genesis=genesis, config=config, key=key, password=password, scrypt_n=common.SCRYPT_N)
    validator = key.public_key in genesis.validators
    obj = {
        "chain_id": genesis.chain_id,
        "data_dir": layout.root,
        "genesis_hash": genesis.hash().hex(),
        "node_key": key.public_key.hex(),
        "p2p": f"{config.p2p_host}:{config.p2p_port}",
        "rpc": f"{config.rpc_host}:{config.rpc_port}",
        "validator": validator,
        "web_dir": config.rpc_static_dir,
    }
    emit(
        args,
        obj,
        [
            f"data directory: {safe_text(layout.root)}",
            f"chain: {safe_text(genesis.chain_id)}",
            f"genesis hash: {obj['genesis_hash']}",
            f"node key: {obj['node_key']}",
            "validator: " + ("yes" if validator else "no (this key is not in the genesis document: the node follows)"),
            f"p2p: {obj['p2p']}",
            f"rpc: {obj['rpc']}",
            f"web: {safe_text(config.rpc_static_dir) if config.rpc_static_dir else 'off'}",
        ],
    )
    return EXIT_OK


# -- run -----------------------------------------------------------------------


async def _serve(args: argparse.Namespace, root: str, password: str, web_dir: Optional[str]) -> int:
    from .. import election
    from ..node.routes import install_routes
    from ..node.service import Node, run_node

    started: list[Node] = []
    restored: list[int] = []

    def routes(node: Node) -> None:
        restored.append(node.height)  # what the data directory held, before consensus goes on
        install_routes(node)

    def on_started(node: Node) -> None:
        started.append(node)
        config = node.config
        obj = {
            "chain_id": node.genesis.chain_id,
            "height": restored[0],
            "node_key": node.public_key.hex(),
            "p2p": f"{config.p2p_host}:{node.p2p_port}",
            "rpc": f"http://{config.rpc_host}:{node.rpc_port}",
            "validator": node.is_validator,
            "web_dir": web_dir if web_dir is not None else config.rpc_static_dir,
        }
        emit(
            args,
            obj,
            [
                f"chain: {safe_text(obj['chain_id'])}",
                f"node key: {obj['node_key']}",
                "validator: " + ("yes" if obj["validator"] else "no"),
                f"height: {obj['height']}",
                f"p2p: {safe_text(obj['p2p'])}",
                f"rpc: {safe_text(obj['rpc'])}",
                f"web: {safe_text(obj['web_dir']) if obj['web_dir'] else 'off'}",
            ],
        )
        sys.stdout.flush()

    loop = asyncio.get_running_loop()
    task = asyncio.ensure_future(
        run_node(
            root,
            password=password,
            install_handlers=election.install,
            install_routes=routes,
            on_started=on_started,
            static_dir=web_dir,
        )
    )
    asked = False

    def stop() -> None:
        nonlocal asked
        if not asked:  # a second signal must not cut the shutdown short
            asked = True
            task.cancel()

    signals = (signal.SIGINT, signal.SIGTERM)
    for number in signals:
        loop.add_signal_handler(number, stop)
    try:
        await task
    except asyncio.CancelledError:
        if not asked:
            raise
    finally:
        for number in signals:
            loop.remove_signal_handler(number)
    if not getattr(args, "json", False):
        height: Optional[int] = None
        try:
            height = started[0].height if started else None
        except Exception:  # noqa: BLE001 - the node is closed; the line is only for the operator
            height = None
        out("stopped" + ("" if height is None else f" at height {height}"))
    return EXIT_OK


def _run(args: argparse.Namespace) -> int:
    from ..node.layout import open_data_dir
    from ..node.rpc import is_loopback_host

    root = os.path.abspath(args.data_dir)
    layout = open_data_dir(root)
    config = layout.load_config()
    if not is_loopback_host(config.rpc_host) and not args.rpc_not_loopback:
        raise CliError(
            f"rpc.host in the configuration is {safe_text(config.rpc_host)!r}, which is not loopback; the HTTP "
            "API has no TLS and no authentication, so this needs --rpc-not-loopback (and a reverse proxy)"
        )
    web_dir = _web_dir(args.web_dir)
    # Said before the password is asked for, and every time: what the configuration opens up.
    if not is_loopback_host(config.rpc_host):
        warn(
            f"the HTTP API listens on {safe_text(config.rpc_host)}, which other machines can reach; it has no "
            "TLS and no authentication, and anybody who reaches it can read the chain and submit transactions"
        )
        if config.rpc_allowed_hosts is None:
            warn(
                "rpc.allowed_hosts is not set, so the API answers under any Host name (no protection against "
                "DNS rebinding); list the names the reverse proxy forwards"
            )
    if config.rpc_cors_origin == "*":
        warn('rpc.cors_origin is "*": every web site a user of this API visits can read it and post to it')
    if config.rpc_allowed_hosts == ("*",):
        warn('rpc.allowed_hosts is ["*"]: the Host check that stops DNS rebinding is switched off')
    password = password_from_args(args, f"Password for the node key in {root}")
    # The node opens its key itself (medivote.node.layout), and what it says about a wrong password or a
    # damaged file names no file.  The key is opened here first, with the helpers every other command
    # uses, so that the error says which file did not open; nothing is started or locked before that.
    # (One more key derivation at every start; what it decrypts is not kept.)
    decrypt_key_file(layout.key_path, load_key_file(layout.key_path), password)
    return asyncio.run(_serve(args, root, password, web_dir))


# -- status --------------------------------------------------------------------


def _status_url(args: argparse.Namespace) -> tuple[str, Optional[Any]]:
    """The URL to ask and, when it came from a data directory, that directory's genesis document."""
    from ..node.layout import DataDir

    if (args.data_dir is None) == (args.url is None):
        raise UsageError("give either DATA_DIR or --url")
    if args.url is not None:
        return args.url, None
    layout = DataDir(os.path.abspath(args.data_dir))
    config, genesis = layout.load_config(), layout.load_genesis()
    if config.rpc_port == 0:
        raise CliError(
            "rpc.port in the configuration is 0: the system chose the port when the node started; "
            "give --url with the address 'medivote node run' printed"
        )
    host = f"[{config.rpc_host}]" if ":" in config.rpc_host else config.rpc_host
    return f"http://{host}:{config.rpc_port}", genesis


def _fetch_status(url: str, timeout: int) -> dict[str, Any]:
    """``GET /v1/status`` of the node at ``url``, checked field by field.  ``CliError`` for anything else."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise UsageError("--url must look like http://127.0.0.1:26657") from None
    if (
        parts.scheme not in ("http", "https")
        or not host
        or not _URL_HOST_RE.fullmatch(host)
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username is not None
        or parts.password is not None
        or not url.isascii()
        or not url.isprintable()
    ):
        raise UsageError("--url must look like http://127.0.0.1:26657 (no path, no user name)")
    connection: Optional[http.client.HTTPConnection] = None
    try:
        if parts.scheme == "https":
            connection = http.client.HTTPSConnection(host, port, timeout=timeout)
        else:
            connection = http.client.HTTPConnection(host, port, timeout=timeout)
        connection.request("GET", "/v1/status", headers={"Accept": "application/json", "Connection": "close"})
        response = connection.getresponse()
        status, body = response.status, response.read(MAX_STATUS_BYTES + 1)
    except (OSError, http.client.HTTPException) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise CliError(f"no answer from {url}: {reason}") from None
    finally:
        if connection is not None:
            connection.close()
    not_a_node = CliError(f"{url} did not answer like a MediVote node (HTTP status {status})")
    if status != 200 or len(body) > MAX_STATUS_BYTES:
        raise not_a_node
    try:
        obj = json.loads(body.decode("utf-8"), parse_float=_refuse, parse_constant=_refuse)
    except (ValueError, RecursionError):
        raise not_a_node from None
    hashes = ("genesis_hash", "tip_hash", "validators_hash")
    numbers = ("height", "time_ms")
    if isinstance(obj, dict):
        # A node leaves the field out while its validator may sign (and an older node always does).
        blocked = obj.setdefault("signing_blocked", None)
        if blocked is not None and not (isinstance(blocked, str) and 1 <= len(blocked) <= MAX_BLOCKED_CHARS):
            raise not_a_node
    if (
        not isinstance(obj, dict)
        or set(obj) != {"chain_id", "signing_blocked", *hashes, *numbers}
        or not isinstance(obj["chain_id"], str)
        or not 1 <= len(obj["chain_id"]) <= 128
        or not all(isinstance(obj[name], str) and _HASH_RE.fullmatch(obj[name]) for name in hashes)
        or not all(isinstance(obj[name], int) and not isinstance(obj[name], bool) and 0 <= obj[name] < 2**53 for name in numbers)
    ):
        raise not_a_node
    return obj


def _refuse(_: str) -> Any:
    raise ValueError("no floats")


def _status(args: argparse.Namespace) -> int:
    url, genesis = _status_url(args)
    if not 1 <= args.timeout <= 600:
        raise UsageError("--timeout is between 1 and 600 seconds")
    answer = _fetch_status(url, args.timeout)
    matches: Optional[bool] = None
    if genesis is not None:
        matches = answer["chain_id"] == genesis.chain_id and answer["genesis_hash"] == genesis.hash().hex()
    obj = {**answer, "genesis_matches": matches, "url": url}
    lines = [
        f"url: {safe_text(url)}",
        f"chain: {safe_text(answer['chain_id'])}",
        f"height: {answer['height']}",
        f"time_ms: {answer['time_ms']}",
        f"tip hash: {answer['tip_hash']}",
        f"genesis hash: {answer['genesis_hash']}",
        f"validators hash: {answer['validators_hash']}",
    ]
    blocked = answer["signing_blocked"]
    lines.append("signing: " + ("not blocked" if blocked is None else f"BLOCKED: {safe_text(blocked)}"))
    if matches is not None:
        lines.append("genesis: " + ("the one in the data directory" if matches else "NOT the one in the data directory"))
    emit(args, obj, lines)
    if blocked is not None:
        warn("this validator follows the chain but does not sign: " + safe_text(blocked))
    if matches is False:
        warn("the node at that address is on another chain than the data directory")
        return EXIT_FAILED
    return EXIT_OK


# -- registration ----------------------------------------------------------------


def register(subparsers: Subparsers) -> None:
    commands = add_group(
        subparsers,
        "node",
        "set up, run and query a node",
        "A node keeps the chain, takes part in consensus if its key is a validator's, and answers "
        "clients over HTTP.  " + NO_TLS_NOTE,
    )

    init = add_command(
        commands,
        "init",
        _init,
        "create a node's data directory",
        "Create the data directory of a new node: a copy of the genesis document, a configuration "
        "file (config.json, which may be edited afterwards) and the node key, encrypted under a "
        "password.  With --key-file the key comes from a key file made by 'medivote keys new --kind "
        "validator' (or node) and keeps its password; without it a new key is made, and the node "
        "only follows the chain unless that key is a validator in the genesis document.",
        writes="DATA_DIR (mode 0700) with genesis.json, config.json, keys/validator.json (mode 0600) and "
        "the empty directories blocks, guard and snapshots.  Nothing outside DATA_DIR.",
        refuses="a DATA_DIR that exists and is not an empty directory (an existing data directory is "
        "never touched); a file that is not a genesis document; a key file of another kind or a wrong "
        "password; a --web-dir without an index.html; a malformed port or peer.  Nothing is created "
        "when anything is refused.",
        json_keys=_INIT_JSON,
    )
    init.add_argument("data_dir", metavar="DATA_DIR", help="the directory to create")
    init.add_argument("--genesis", required=True, metavar="FILE", help="the chain's genesis document (it is copied)")
    init.add_argument(
        "--key-file",
        default=None,
        metavar="KEYFILE",
        help="take the node key from this key file of kind validator or node (default: make a new key)",
    )
    add_password_option(init, what="the password of KEYFILE (or, without --key-file, the new node key's password)")
    init.add_argument("--p2p-host", default="127.0.0.1", metavar="HOST", help="address to listen on for other nodes (default 127.0.0.1)")
    init.add_argument("--p2p-port", default=str(DEFAULT_P2P_PORT), metavar="N", help=f"port for other nodes (default {DEFAULT_P2P_PORT}; 0: the system chooses at every start)")
    init.add_argument("--rpc-port", default=str(DEFAULT_RPC_PORT), metavar="N", help=f"port of the HTTP API on 127.0.0.1 (default {DEFAULT_RPC_PORT}; 0: the system chooses at every start)")
    init.add_argument("--peer", action="append", metavar="HOST:PORT:KEY", help="a node to dial, with the node key it must prove (64 hex digits); repeat")
    init.add_argument("--web-dir", default=None, metavar="DIR", help="serve the voting page from DIR (the repository's web/); default: serve no files")

    run = add_command(
        commands,
        "run",
        _run,
        "run a node until it is stopped",
        "Run the node over DATA_DIR with the election transaction handlers and the election routes "
        "installed, print where it listens, and keep running until SIGINT (Ctrl-C) or SIGTERM.  Then "
        "consensus stops at once, the connections are closed, the block store and the consensus log "
        "are closed and synced, and the exit status is 0; a second signal while stopping is ignored.  "
        "Started again, the node goes on from the height it had.\n"
        "\n" + NO_TLS_NOTE + "  With --web-dir (or rpc.static_dir) the node also serves the voting "
        "page's files, so that the page and the API share one origin.",
        writes="blocks, snapshots, the sign guard and the consensus log under DATA_DIR.  Nothing else.",
        refuses="a DATA_DIR that is incomplete, that other users can read, or that another node has "
        "open; a wrong password; an rpc.host that is not loopback unless --rpc-not-loopback is given; "
        "a --web-dir without an index.html.",
        json_keys=_RUN_JSON,
    )
    run.add_argument("data_dir", metavar="DATA_DIR", help="the node's data directory (made by 'medivote node init')")
    add_password_option(run, what="the node key's password")
    run.add_argument("--web-dir", default=None, metavar="DIR", help="serve the voting page from DIR for this run (default: rpc.static_dir in config.json, or no files)")
    run.add_argument(
        "--rpc-not-loopback",
        action="store_true",
        help="allow the HTTP API to listen on the rpc.host of config.json when that is not 127.0.0.1; "
        "there is no TLS and no authentication, so put a reverse proxy in front",
    )

    status = add_command(
        commands,
        "status",
        _status,
        "ask a running node for its chain, height and tip",
        "Ask a running node over HTTP (GET /v1/status) which chain it is on, its committed height "
        "and the hash of its last block.  The address comes from DATA_DIR/config.json or from --url.  "
        "With DATA_DIR the answer is also compared with the genesis document there; the exit status "
        "is 1 if the node is on another chain.  If the node's validator follows the chain without "
        "signing (after a restore from a backup, with a lost sign guard, with a failed consensus "
        "log), the answer says so and why, with a warning; the exit status stays 0.  The answer is "
        "what the node says: nothing here verifies a block.",
        writes="nothing.",
        refuses="an address that does not answer, or answers with anything but a node's status; a "
        "configuration whose rpc.port is 0 (give --url then); a URL with a path, a query or a user name.",
        json_keys=_STATUS_JSON,
    )
    status.add_argument("data_dir", nargs="?", default=None, metavar="DATA_DIR", help="the node's data directory (its config.json says where the API listens)")
    status.add_argument("--url", default=None, metavar="URL", help="ask this address instead, for example http://127.0.0.1:26657")
    status.add_argument("--timeout", type=int, default=5, metavar="SECONDS", help="how long to wait for the answer (default 5)")
