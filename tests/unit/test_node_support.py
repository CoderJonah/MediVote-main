"""Shared helpers for the node tests: a toy chain on loopback and a tiny HTTP client."""
import asyncio
import json
import time

from medivote.chain.genesis import ChainParams, Genesis
from medivote.chain.tx import signed_tx, unsigned_tx
from medivote.chain.validators import Validator, ValidatorSet
from medivote.crypto.keystore import MIN_SCRYPT_N
from medivote.node.config import Limits, NodeConfig, PeerConfig, Timeouts
from medivote.node.layout import create_data_dir
from medivote.node.service import Node

from .test_chain_app import counter_bump, end_block, kv_set, toy_key

CHAIN = "node-test"
PASSWORD = "correct horse"
PARAMS = ChainParams(max_tx_bytes=1024, max_block_bytes=1024 + 65_536, max_txs_per_block=100, block_interval_ms=50)
FAST = Timeouts(
    propose_ms=400,
    prevote_ms=200,
    precommit_ms=200,
    delta_ms=100,
    handshake_ms=2000,
    gossip_interval_ms=100,
    status_interval_ms=200,
    block_request_ms=1000,
    reconnect_min_ms=50,
    reconnect_max_ms=400,
    rpc_request_ms=2000,
)
LOOPBACK = "127.0.0.1"
CLIENTS = []  # stream writers of hand-made connections, closed by Cluster.stop_all


def install(app):
    app.register("kv_set", kv_set, signed=True)
    app.register("counter_bump", counter_bump, signed=False)
    app.on_end_block(end_block)


def now_ms():
    return time.time_ns() // 1_000_000


class Chain:
    """Keys and a genesis document whose time is just before now (so blocks are not 'from the future')."""

    def __init__(self, n=4, chain_id=CHAIN, label=""):
        self.chain_id = chain_id
        self.keys = sorted((toy_key(f"node-validator-{label}{i}") for i in range(n)), key=lambda k: k.public_key)
        self.admin = toy_key("node-admin")
        self.outsider = toy_key("node-outsider")
        self.validators = ValidatorSet([Validator(k.public_key, 1, f"v{i}") for i, k in enumerate(self.keys)])
        self.genesis = Genesis(chain_id, now_ms() - 1000, self.validators, (self.admin.public_key,), PARAMS)

    def kv(self, key, value, nonce):
        return signed_tx(self.chain_id, "kv_set", {"key": key, "nonce": nonce, "value": value}, self.admin)

    def bump(self, counter, n):
        return unsigned_tx(self.chain_id, "counter_bump", {"counter": counter, "n": n})


class Cluster:
    """Nodes of one chain in data directories under ``root``.  Node ``i`` dials every node started before it."""

    def __init__(self, root, chain=None, timeouts=FAST, limits=None):
        self.root = root
        self.chain = chain or Chain()
        self.timeouts = timeouts
        self.limits = limits or Limits()
        self.nodes = {}

    def directory(self, name):
        return self.root / f"node-{name}"

    def peers(self):
        return tuple(PeerConfig(LOOPBACK, node.p2p_port, node.public_key) for node in self.nodes.values())

    def create(self, name, key, *, peers=None, **config):
        config.setdefault("timeouts", self.timeouts)
        config.setdefault("limits", self.limits)
        return create_data_dir(
            self.directory(name),
            genesis=self.chain.genesis,
            config=NodeConfig(peers=self.peers() if peers is None else peers, **config),
            key=key,
            password=PASSWORD,
            scrypt_n=MIN_SCRYPT_N,
        )

    async def start(self, name, key=None, **config):
        """Create the data directory (unless it exists) and start a node over it."""
        if not self.directory(name).exists():
            self.create(name, self.chain.keys[name] if key is None else key, **config)
        node = Node(self.directory(name), password=PASSWORD, install_handlers=install)
        await node.start()
        self.nodes[name] = node
        return node

    async def stop(self, name):
        await self.nodes.pop(name).stop()

    async def stop_all(self):
        while CLIENTS:  # connections a test opened by hand and did not close itself
            CLIENTS.pop().close()
        for name in list(self.nodes):
            await self.stop(name)
        await asyncio.sleep(0)  # let the closed connections finish closing before the loop goes away


async def wait_for(condition, timeout=10.0, what="the condition"):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        await asyncio.sleep(0.01)


async def http(port, method, target, body=None, *, raw=None, headers=()):
    """One request to 127.0.0.1:port.  Returns ``(status, headers, body bytes)``."""
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    try:
        if raw is None:
            lines = [f"{method} {target} HTTP/1.1", "Host: localhost", *headers]
            payload = b""
            if body is not None:
                payload = body if isinstance(body, bytes) else json.dumps(body).encode()
                lines.append(f"Content-Length: {len(payload)}")
            raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + payload
        writer.write(raw)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(-1), 10)
    finally:
        writer.close()
    head, _, content = data.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    status = int(lines[0].split(" ")[1])
    return status, {k.lower(): v for k, v in (line.split(": ", 1) for line in lines[1:])}, content


async def get_json(port, target):
    status, _, body = await http(port, "GET", target)
    return status, json.loads(body)
