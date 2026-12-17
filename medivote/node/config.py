"""``NodeConfig``: what one node is told besides the genesis document.

The file is JSON (it need not be canonical: people edit it).  Decoding is
strict about what is there: unknown keys, wrong types, ``bool`` for a number,
floats, duplicate keys and values out of range are refused with
``ValidationError``.  A key that is left out takes its default, so ``{}`` is a
valid configuration of a node that listens on loopback and dials nobody.

Layout::

    {"p2p":      {"host": "127.0.0.1", "port": 0},
     "rpc":      {"host": "127.0.0.1", "port": 0, "cors_origin": null, "static_dir": null,
                  "allowed_hosts": ["vote.example.org"]},
     "peers":    [{"host": "...", "port": 26656, "key": "<64 hex: the peer's node key>"}],
     "timeouts": {...milliseconds...},
     "limits":   {...}}

Port 0 lets the system choose (the node reports the port it got).

``rpc.static_dir`` names the directory of the voting page (``medivote.node.static``);
nothing is served while it is null.  ``rpc.allowed_hosts`` lists the names a
request's ``Host`` header may carry (without port; ``["*"]`` for any).  It may
be left out: then a node whose API listens on loopback answers only for
``localhost``, ``127.0.0.1`` and ``[::1]``, and a node that listens elsewhere
answers for any name.  The key is written only when it is set.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, fields
from typing import Any, Optional, Union

from ..chain.consensus import TimeoutConfig
from ..chain.genesis import MAX_BLOCK_COST_LIMIT, read_file_bounded, write_file_atomic
from ..codec import from_hex, to_hex
from ..crypto.sigs import PUBLIC_KEY_BYTES, is_weak_public_key
from ..errors import EncodingError, StorageError, ValidationError

MAX_CONFIG_BYTES = 256 * 1024
MAX_PEERS_CONFIGURED = 256
MAX_HOST_CHARS = 253
MAX_ALLOWED_HOSTS = 64
LOOPBACK = "127.0.0.1"

_HOST_NAME_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|\[[0-9a-f:.]{2,45}\])")

PathLike = Union[str, "os.PathLike[str]"]


def _is_int(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _check_host(value: object, what: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= MAX_HOST_CHARS
        or not value.isascii()
        or not value.isprintable()
        or any(c in value for c in " /\\@#?")
    ):
        raise ValidationError(f"{what} must be a host name or address")
    return value


def _check_port(value: object, what: str, low: int = 0) -> int:
    if not _is_int(value, low, 65535):
        raise ValidationError(f"{what} must be a port number")
    assert isinstance(value, int)
    return value


def check_allowed_hosts(value: object) -> Optional[tuple[str, ...]]:
    """``rpc.allowed_hosts`` checked: ``None``, ``("*",)`` or 1 to 64 lower-case host names without port.

    An IPv6 address is written in brackets, as in a ``Host`` header.
    """
    if value is None:
        return None
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValidationError("rpc.allowed_hosts must be null or a list of host names")
    names = tuple(value)
    if names == ("*",):
        return names
    if (
        not 1 <= len(names) <= MAX_ALLOWED_HOSTS
        or not all(isinstance(name, str) and _HOST_NAME_RE.fullmatch(name) for name in names)
        or len(set(names)) != len(names)
    ):
        raise ValidationError(
            'rpc.allowed_hosts holds 1 to 64 different lower-case host names without a port, or is ["*"]'
        )
    return names


def _section(obj: Any, what: str, allowed: frozenset[str]) -> dict[str, Any]:
    if not isinstance(obj, dict) or not set(obj) <= allowed:
        raise ValidationError(f"malformed {what}: allowed keys are {sorted(allowed)}")
    return obj


@dataclass(frozen=True)
class PeerConfig:
    """A node to dial: where it listens and the node key it must prove."""

    host: str
    port: int
    key: bytes

    def __post_init__(self) -> None:
        _check_host(self.host, "peer host")
        _check_port(self.port, "peer port", low=1)
        if not isinstance(self.key, bytes) or len(self.key) != PUBLIC_KEY_BYTES:
            raise ValidationError("a peer key is 32 bytes")
        if is_weak_public_key(self.key):
            raise ValidationError("a peer key is a small-order point; anyone could sign for it")

    def to_obj(self) -> dict[str, Any]:
        return {"host": self.host, "key": to_hex(self.key), "port": self.port}

    @classmethod
    def from_obj(cls, obj: Any) -> "PeerConfig":
        if not isinstance(obj, dict) or set(obj) != {"host", "key", "port"}:
            raise ValidationError("a peer is {host, port, key}")
        try:
            key = from_hex(obj["key"], PUBLIC_KEY_BYTES)
        except EncodingError as exc:
            raise ValidationError("a peer key is 64 lower-case hex digits") from exc
        return cls(host=obj["host"], port=obj["port"], key=key)


@dataclass(frozen=True)
class Timeouts:
    """Every time limit, in milliseconds."""

    propose_ms: int = 3000
    prevote_ms: int = 1000
    precommit_ms: int = 1000
    delta_ms: int = 500
    handshake_ms: int = 5000
    gossip_interval_ms: int = 1000  # how often core.messages() is sent again
    status_interval_ms: int = 2000
    block_request_ms: int = 5000
    reconnect_min_ms: int = 200
    reconnect_max_ms: int = 30_000
    rpc_request_ms: int = 10_000

    def __post_init__(self) -> None:
        for item in fields(self):
            if not _is_int(getattr(self, item.name), 1, 3_600_000):
                raise ValidationError(f"timeouts.{item.name} must be between 1 and 3600000 milliseconds")
        if self.reconnect_max_ms < self.reconnect_min_ms:
            raise ValidationError("timeouts.reconnect_max_ms is below reconnect_min_ms")

    def consensus(self) -> TimeoutConfig:
        return TimeoutConfig(
            propose_ms=self.propose_ms,
            prevote_ms=self.prevote_ms,
            precommit_ms=self.precommit_ms,
            delta_ms=self.delta_ms,
        )


@dataclass(frozen=True)
class Limits:
    """Every size and count limit.  ``max_frame_bytes`` 0 means: derived from the chain's block size.

    ``tx_check_budget`` is the most work the node spends on validating submitted
    transactions (from HTTP clients and from peers together) between two blocks, in the
    units of the chain's block work limit (``ChainDriver(check_budget=...)``); 0 means:
    that limit itself, one block's worth.  Beyond it a submission is answered "try again
    later" without being looked at, so that no stream of transactions, however costly
    each is to refuse, keeps the node from voting in time.

    ``tx_check_address_share``: one remote address that is not this machine may use one
    part in this many of that budget between two blocks (``medivote.node.rpc``, "One
    client that uses the whole budget"); 1 means no limit per address.  A configuration
    without the key (written before it existed) gets the default.
    """

    max_frame_bytes: int = 0
    max_peers: int = 64
    peer_queue: int = 1024
    seen_messages: int = 50_000
    mempool_txs: int = 5000
    mempool_bytes: int = 64 << 20
    rpc_max_body_bytes: int = 1024 * 1024
    rpc_max_header_bytes: int = 16 * 1024
    rpc_max_connections: int = 64
    snapshot_every: int = 1
    snapshots_kept: int = 2
    tx_check_budget: int = 0
    tx_check_address_share: int = 4

    def __post_init__(self) -> None:
        bounds = {
            "tx_check_budget": (0, MAX_BLOCK_COST_LIMIT),
            "tx_check_address_share": (1, 1_000_000),
            "max_frame_bytes": (0, 256 * 1024 * 1024),
            "max_peers": (1, 1024),
            "peer_queue": (1, 1_000_000),
            "seen_messages": (16, 10_000_000),
            "mempool_txs": (1, 10_000_000),
            "mempool_bytes": (1, 1 << 40),
            "rpc_max_body_bytes": (1, 256 * 1024 * 1024),
            "rpc_max_header_bytes": (256, 1024 * 1024),
            "rpc_max_connections": (1, 65536),
            "snapshot_every": (1, 1_000_000),
            "snapshots_kept": (1, 1000),
        }
        for name, (low, high) in bounds.items():
            if not _is_int(getattr(self, name), low, high):
                raise ValidationError(f"limits.{name} must be between {low} and {high}")
        if 0 < self.max_frame_bytes < 1024:
            raise ValidationError("limits.max_frame_bytes must be 0 or at least 1024")


@dataclass(frozen=True)
class NodeConfig:
    """The configuration of one node.  Immutable."""

    p2p_host: str = LOOPBACK
    p2p_port: int = 0
    rpc_host: str = LOOPBACK
    rpc_port: int = 0
    rpc_cors_origin: Optional[str] = None
    rpc_static_dir: Optional[str] = None
    peers: tuple[PeerConfig, ...] = ()
    timeouts: Timeouts = field(default_factory=Timeouts)
    limits: Limits = field(default_factory=Limits)
    rpc_allowed_hosts: Optional[tuple[str, ...]] = None

    def __post_init__(self) -> None:
        _check_host(self.p2p_host, "p2p.host")
        _check_port(self.p2p_port, "p2p.port")
        _check_host(self.rpc_host, "rpc.host")
        _check_port(self.rpc_port, "rpc.port")
        origin = self.rpc_cors_origin
        if origin is not None and (
            not isinstance(origin, str)
            or not 1 <= len(origin) <= 255
            or not origin.isascii()
            or not origin.isprintable()
            or " " in origin
            or (origin != "*" and not origin.startswith(("http://", "https://")))
        ):
            raise ValidationError('rpc.cors_origin must be null, "*" or an http(s) origin')
        static = self.rpc_static_dir
        if static is not None and (not isinstance(static, str) or not static or "\x00" in static):
            raise ValidationError("rpc.static_dir must be null or a directory path")
        object.__setattr__(self, "rpc_allowed_hosts", check_allowed_hosts(self.rpc_allowed_hosts))
        if isinstance(self.peers, (str, bytes)) or not isinstance(self.peers, (tuple, list)):
            raise ValidationError("peers must be a list")
        peers = tuple(self.peers)
        if len(peers) > MAX_PEERS_CONFIGURED or not all(isinstance(p, PeerConfig) for p in peers):
            raise ValidationError(f"peers must be at most {MAX_PEERS_CONFIGURED} PeerConfig entries")
        if len({p.key for p in peers}) != len(peers):
            raise ValidationError("two configured peers share a key")
        object.__setattr__(self, "peers", peers)
        if not isinstance(self.timeouts, Timeouts) or not isinstance(self.limits, Limits):
            raise ValidationError("timeouts and limits must be Timeouts and Limits")

    # -- encoding ------------------------------------------------------------------

    def to_obj(self) -> dict[str, Any]:
        rpc: dict[str, Any] = {
            "cors_origin": self.rpc_cors_origin,
            "host": self.rpc_host,
            "port": self.rpc_port,
            "static_dir": self.rpc_static_dir,
        }
        if self.rpc_allowed_hosts is not None:  # left out while unset: older files stay as they were
            rpc["allowed_hosts"] = list(self.rpc_allowed_hosts)
        return {
            "limits": {item.name: getattr(self.limits, item.name) for item in fields(Limits)},
            "p2p": {"host": self.p2p_host, "port": self.p2p_port},
            "peers": [peer.to_obj() for peer in self.peers],
            "rpc": rpc,
            "timeouts": {item.name: getattr(self.timeouts, item.name) for item in fields(Timeouts)},
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "NodeConfig":
        top = _section(obj, "configuration", frozenset({"limits", "p2p", "peers", "rpc", "timeouts"}))
        p2p = _section(top.get("p2p", {}), "p2p section", frozenset({"host", "port"}))
        rpc = _section(
            top.get("rpc", {}),
            "rpc section",
            frozenset({"allowed_hosts", "cors_origin", "host", "port", "static_dir"}),
        )
        timeouts = _section(
            top.get("timeouts", {}), "timeouts section", frozenset(f.name for f in fields(Timeouts))
        )
        limits = _section(top.get("limits", {}), "limits section", frozenset(f.name for f in fields(Limits)))
        peers = top.get("peers", [])
        if not isinstance(peers, list) or len(peers) > MAX_PEERS_CONFIGURED:
            raise ValidationError("peers must be a list")
        return cls(
            p2p_host=p2p.get("host", LOOPBACK),
            p2p_port=p2p.get("port", 0),
            rpc_host=rpc.get("host", LOOPBACK),
            rpc_port=rpc.get("port", 0),
            rpc_cors_origin=rpc.get("cors_origin"),
            rpc_static_dir=rpc.get("static_dir"),
            rpc_allowed_hosts=rpc.get("allowed_hosts"),
            peers=tuple(PeerConfig.from_obj(item) for item in peers),
            timeouts=Timeouts(**timeouts),
            limits=Limits(**limits),
        )

    def encode(self) -> bytes:
        return json.dumps(self.to_obj(), sort_keys=True, indent=2).encode("ascii") + b"\n"

    @classmethod
    def decode(cls, data: bytes) -> "NodeConfig":
        if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_CONFIG_BYTES:
            raise ValidationError("the configuration is too large or not bytes")

        def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for key, value in pairs:
                if key in out:
                    raise ValidationError(f"duplicate configuration key {key!r}")
                out[key] = value
            return out

        def no_floats(_: str) -> Any:
            raise ValidationError("the configuration holds integers only, no floats")

        try:
            obj = json.loads(
                bytes(data).decode("utf-8"),
                object_pairs_hook=no_duplicates,
                parse_float=no_floats,
                parse_constant=no_floats,
            )
        except (ValueError, RecursionError) as exc:
            raise ValidationError("the configuration is not valid JSON") from exc
        return cls.from_obj(obj)

    def save(self, path: PathLike) -> None:
        write_file_atomic(path, self.encode())

    @classmethod
    def load(cls, path: PathLike) -> "NodeConfig":
        try:
            data = read_file_bounded(path, MAX_CONFIG_BYTES)
        except StorageError:
            raise
        return cls.decode(data)
