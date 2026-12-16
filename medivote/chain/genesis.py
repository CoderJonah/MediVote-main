"""The genesis document: what every participant must agree on before block 1.

It fixes the chain id, the validator set, the administrators who may create
elections and the size and timing limits.  Its hash is the ``prev_hash`` of
block 1 and is stored in every block store, so everything on a chain is bound
to one genesis document and a file from another chain is rejected instead of
being mixed in.

The document has exactly one valid byte encoding (canonical JSON, validators
and administrators sorted by key), so two people comparing genesis files can
compare bytes or the hash.

Keys of small order are refused for validators and administrators: anyone can
forge an Ed25519 signature for such a key (see ``chain.tx.is_weak_key``), so a
genesis document containing one would hand that role to the whole world.

Errors: bytes that are not canonical JSON raise ``EncodingError``; a
well-formed JSON value that is not a valid genesis document raises
``ChainError``; a file that cannot be read or written raises ``StorageError``.
"""

from __future__ import annotations

import errno
import os
import secrets
import stat
from dataclasses import dataclass, field
from typing import Any, Optional, Union

from ..codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, from_hex, tagged_hash, to_hex
from ..crypto.sigs import PUBLIC_KEY_BYTES
from ..errors import ChainError, EncodingError, StorageError
from .tx import MAX_TX_BYTES, is_chain_id, is_weak_key
from .validators import ValidatorSet

MAX_ADMINS = 16
MIN_TX_BYTES_LIMIT = 1024
MAX_BLOCK_BYTES_LIMIT = 64 * 1024 * 1024
MAX_BLOCK_TXS_LIMIT = 100_000
MAX_INTERVAL_MS = 86_400_000
MAX_BLOCK_COST_LIMIT = 1_000_000_000
# Room a block needs besides its transactions: the header and a commit signed
# by every one of 200 validators come to about 46 kB.
BLOCK_OVERHEAD_BYTES = 65_536
MAX_GENESIS_BYTES = 1024 * 1024

_TAG_GENESIS = "medivote/genesis"
_PARAM_KEYS = frozenset(
    {"block_interval_ms", "max_block_bytes", "max_clock_drift_ms", "max_tx_bytes", "max_txs_per_block"}
)
_OPTIONAL_PARAM_KEYS = frozenset({"max_block_cost"})  # written only when set: see ChainParams
_GENESIS_KEYS = frozenset({"admins", "chain_id", "genesis_time_ms", "params", "validators"})

PathLike = Union[str, "os.PathLike[str]"]


def _is_int(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


@dataclass(frozen=True)
class ChainParams:
    """Limits every block must respect, and the timing consensus aims for.

    ``max_block_cost`` bounds the *work* of a block: the sum of the costs
    that the application's handlers declare for its transactions
    (``ChainApp.register(..., cost=...)``; an undeclared cost is 1, and a
    unit is meant as about a millisecond of checking on one core).  Bytes do
    not bound work: a ballot with a large ring takes a few kilobytes and
    about half a second.  The field is optional so that genesis documents
    written before it existed keep their bytes and their hash:

    * ``None`` (the default) is **not written** by ``to_obj`` and means
      ``max_txs_per_block`` units, see ``block_cost_limit``.  Every block
      that was valid when all transactions cost 1 is still valid, and a
      block of expensive transactions is bounded as soon as their handlers
      say what they cost.  That reading of an absent field is part of the
      format and must never change;
    * a number is written and is the limit.  It may be below
      ``max_txs_per_block`` (fewer transactions fit) or above it.
    """

    max_block_bytes: int = 4_194_304
    max_txs_per_block: int = 2000
    max_tx_bytes: int = MAX_TX_BYTES
    block_interval_ms: int = 2000
    max_clock_drift_ms: int = 10_000
    max_block_cost: Optional[int] = None

    @property
    def block_cost_limit(self) -> int:
        """The most a block's transactions may cost together: ``max_block_cost``, or
        ``max_txs_per_block`` where the genesis document does not set it."""
        return self.max_txs_per_block if self.max_block_cost is None else self.max_block_cost

    def __post_init__(self) -> None:
        if self.max_block_cost is not None and not _is_int(self.max_block_cost, 1, MAX_BLOCK_COST_LIMIT):
            raise ChainError(f"max_block_cost must be between 1 and {MAX_BLOCK_COST_LIMIT}, or absent")
        if not _is_int(self.max_tx_bytes, MIN_TX_BYTES_LIMIT, MAX_TX_BYTES):
            raise ChainError(f"max_tx_bytes must be between {MIN_TX_BYTES_LIMIT} and {MAX_TX_BYTES}")
        if not _is_int(
            self.max_block_bytes, self.max_tx_bytes + BLOCK_OVERHEAD_BYTES, MAX_BLOCK_BYTES_LIMIT
        ):
            raise ChainError(
                "max_block_bytes must leave room for one transaction of max_tx_bytes plus "
                f"{BLOCK_OVERHEAD_BYTES} bytes, and be at most {MAX_BLOCK_BYTES_LIMIT}"
            )
        if not _is_int(self.max_txs_per_block, 1, MAX_BLOCK_TXS_LIMIT):
            raise ChainError(f"max_txs_per_block must be between 1 and {MAX_BLOCK_TXS_LIMIT}")
        if not _is_int(self.block_interval_ms, 1, MAX_INTERVAL_MS):
            raise ChainError("block_interval_ms out of range")
        if not _is_int(self.max_clock_drift_ms, 0, MAX_INTERVAL_MS):
            raise ChainError("max_clock_drift_ms out of range")

    def to_obj(self) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "block_interval_ms": self.block_interval_ms,
            "max_block_bytes": self.max_block_bytes,
            "max_clock_drift_ms": self.max_clock_drift_ms,
            "max_tx_bytes": self.max_tx_bytes,
            "max_txs_per_block": self.max_txs_per_block,
        }
        if self.max_block_cost is not None:  # absent, never null: one encoding, and old files keep their hash
            obj["max_block_cost"] = self.max_block_cost
        return obj

    @classmethod
    def from_obj(cls, obj: Any) -> "ChainParams":
        if not isinstance(obj, dict) or set(obj) - _OPTIONAL_PARAM_KEYS != _PARAM_KEYS:
            raise ChainError("malformed chain parameters")
        if "max_block_cost" in obj and obj["max_block_cost"] is None:
            raise ChainError("max_block_cost is a number or absent, never null")
        return cls(**obj)


@dataclass(frozen=True)
class Genesis:
    """The agreed starting point of one chain.  Immutable."""

    chain_id: str
    genesis_time_ms: int
    validators: ValidatorSet
    admins: tuple[bytes, ...]
    params: ChainParams = field(default_factory=ChainParams)
    _encoded: bytes = field(init=False, repr=False, compare=False, default=b"")
    _hash: bytes = field(init=False, repr=False, compare=False, default=b"")
    _validators_hash: bytes = field(init=False, repr=False, compare=False, default=b"")

    def __post_init__(self) -> None:
        if not is_chain_id(self.chain_id):
            raise ChainError("invalid chain id")
        if not _is_int(self.genesis_time_ms, 0, MAX_SAFE_INT):
            raise ChainError("genesis_time_ms must be a non-negative integer")
        if not isinstance(self.validators, ValidatorSet):
            raise ChainError("validators must be a ValidatorSet")
        if not isinstance(self.params, ChainParams):
            raise ChainError("params must be ChainParams")
        if isinstance(self.admins, (bytes, bytearray, str)) or not isinstance(self.admins, (tuple, list)):
            raise ChainError("admins must be a sequence of public keys")
        admins = tuple(self.admins)
        if not 1 <= len(admins) <= MAX_ADMINS:
            raise ChainError(f"a chain needs between 1 and {MAX_ADMINS} administrators")
        for key in admins:
            if not isinstance(key, bytes) or len(key) != PUBLIC_KEY_BYTES:
                raise ChainError("an administrator key is 32 bytes")
            if is_weak_key(key):
                raise ChainError("an administrator key is a small-order point; anyone could sign for it")
        if len(set(admins)) != len(admins):
            raise ChainError("duplicate administrator key")
        for validator in self.validators.validators:
            if is_weak_key(validator.public_key):
                raise ChainError("a validator key is a small-order point; anyone could sign for it")
        object.__setattr__(self, "admins", tuple(sorted(admins)))
        try:
            encoded = canonical_bytes(self.to_obj())
        except EncodingError as exc:
            raise ChainError(f"genesis document has no canonical encoding: {exc}") from exc
        if len(encoded) > MAX_GENESIS_BYTES:
            raise ChainError("genesis document is too large")
        object.__setattr__(self, "_encoded", encoded)
        object.__setattr__(self, "_hash", tagged_hash(_TAG_GENESIS, encoded))
        object.__setattr__(self, "_validators_hash", self.validators.digest())

    # -- identity ------------------------------------------------------------

    def hash(self) -> bytes:
        """32-byte identifier of this chain's starting point; ``prev_hash`` of block 1."""
        return self._hash

    @property
    def validators_hash(self) -> bytes:
        """``validators.digest()``, which every block header must carry."""
        return self._validators_hash

    # -- encoding ------------------------------------------------------------

    def to_obj(self) -> dict[str, Any]:
        return {
            "admins": [to_hex(key) for key in self.admins],
            "chain_id": self.chain_id,
            "genesis_time_ms": self.genesis_time_ms,
            "params": self.params.to_obj(),
            "validators": self.validators.to_obj(),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "Genesis":
        if not isinstance(obj, dict) or set(obj) != _GENESIS_KEYS:
            raise ChainError("malformed genesis document")
        if not isinstance(obj["admins"], list) or len(obj["admins"]) > MAX_ADMINS:
            raise ChainError("malformed administrator list")
        try:
            admins = tuple(from_hex(item, PUBLIC_KEY_BYTES) for item in obj["admins"])
        except EncodingError as exc:
            raise ChainError("malformed administrator key") from exc
        genesis = cls(
            chain_id=obj["chain_id"],
            genesis_time_ms=obj["genesis_time_ms"],
            validators=ValidatorSet.from_obj(obj["validators"]),
            admins=admins,
            params=ChainParams.from_obj(obj["params"]),
        )
        # One encoding only: administrators and validators must already be sorted.
        if genesis.to_obj() != obj:
            raise ChainError("genesis document is not in canonical order")
        return genesis

    def encode(self) -> bytes:
        """The canonical JSON bytes; ``save`` writes exactly these."""
        return self._encoded

    @classmethod
    def decode(cls, data: bytes) -> "Genesis":
        return cls.from_obj(canonical_loads(data, max_bytes=MAX_GENESIS_BYTES))

    def save(self, path: PathLike) -> None:
        """Write the canonical JSON file atomically (the old file or the new one, never half)."""
        write_file_atomic(path, self._encoded)

    @classmethod
    def load(cls, path: PathLike) -> "Genesis":
        return cls.decode(read_file_bounded(path, MAX_GENESIS_BYTES))


# -- small file helpers shared with the block store ---------------------------


def fsync_directory(directory: PathLike) -> None:
    """Make a create, rename or delete inside ``directory`` durable."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file_atomic(path: PathLike, data: bytes) -> None:
    """Replace ``path`` with ``data`` so that a crash leaves the old or the new content.

    Whatever goes wrong (also an error that is not an ``OSError``, such as
    ``data`` of the wrong type or an interrupt), no temporary file is left behind.
    """
    target = os.fspath(path)
    directory = os.path.dirname(os.path.abspath(target))
    temporary = f"{target}.{secrets.token_hex(8)}.tmp"
    try:
        # O_EXCL: the name is new, so a symbolic link planted at it is never followed.
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, target)
        fsync_directory(directory)
    except BaseException as exc:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise StorageError(f"could not write {target}: {exc}") from exc
        raise


def _open_plain(name: str, flags: int) -> int:
    # O_NONBLOCK: opening a FIFO must not wait for a writer.  O_NOFOLLOW: a link is not the file.
    return os.open(name, flags | os.O_NONBLOCK | os.O_NOFOLLOW)


def read_file_bounded(path: PathLike, max_bytes: int, *, regular_file: bool = False) -> bytes:
    """Read a whole file, refusing one that is longer than ``max_bytes``.

    With ``regular_file=True`` the path itself must be a regular file.  A
    symbolic link (which could lead anywhere), a FIFO (which would block for
    ever) and a device (which never ends) are refused with ``StorageError``
    without being read.
    """
    try:
        with open(path, "rb", opener=_open_plain if regular_file else None) as handle:
            if regular_file and not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise StorageError(f"{os.fspath(path)} is not a regular file")
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        if regular_file and exc.errno == errno.ELOOP:
            raise StorageError(f"{os.fspath(path)} is a symbolic link, not a regular file") from exc
        raise StorageError(f"could not read {os.fspath(path)}: {exc}") from exc
    if len(data) > max_bytes:
        raise StorageError(f"{os.fspath(path)} is larger than {max_bytes} bytes")
    return data
