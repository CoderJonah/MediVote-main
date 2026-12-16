"""Block headers, blocks and the checks a block must pass before anyone signs it.

A header commits to everything that makes a block what it is:

* ``prev_hash``: the previous block's hash (the genesis hash for block 1), which
  chains the blocks together;
* ``tx_root``: the Merkle root of the transactions' encodings, in order;
* ``last_commit_hash``: the commit that made the previous block final, so the
  proof of finality of block ``h - 1`` is part of block ``h``;
* ``validators_hash``: the validator set the chain runs under;
* ``state_root``: the state after executing the block, checked by the state
  machine, not here.

The block hash is the header hash.  Because ``check_block`` recomputes
``tx_root`` and ``last_commit_hash`` from the body, two blocks that pass it and
share a hash have the same transactions and the same last commit.

Errors: bytes that are not canonical JSON raise ``EncodingError``; anything
else that is wrong with a header or block raises ``ChainError``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

from ..codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, from_hex, hash_obj, tagged_hash, to_hex
from ..crypto.merkle import merkle_root
from ..crypto.sigs import PUBLIC_KEY_BYTES, SIGNATURE_BYTES
from ..errors import ChainError, EncodingError, MediVoteError, ValidationError
from .commit import HASH_BYTES, MAX_HEIGHT, MAX_ROUND, Commit, CommitSig, verify_commit
from .genesis import MAX_BLOCK_TXS_LIMIT, Genesis
from .tx import Tx, is_chain_id
from .validators import MAX_VALIDATORS

_TAG_HEADER = "medivote/block/header"
_TAG_COMMIT = "medivote/block/commit"
_HEADER_KEYS = frozenset(
    {
        "chain_id",
        "height",
        "last_commit_hash",
        "prev_hash",
        "proposer",
        "state_root",
        "time_ms",
        "tx_root",
        "validators_hash",
    }
)
_BLOCK_KEYS = frozenset({"header", "last_commit", "txs"})


def _is_int(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _is_bytes(value: object, length: int) -> bool:
    return isinstance(value, bytes) and len(value) == length


def commit_is_well_formed(commit: object) -> bool:
    """True iff ``commit`` is a ``Commit`` whose fields have the right types and sizes.

    Says nothing about its signatures.  ``Commit`` itself does not validate
    what it is built from, and ``verify_commit`` may raise on values that have
    no canonical encoding, so everything here checks the shape first.

    The bounds are exactly those of ``Commit.from_obj``, so a commit that is
    well formed here always survives an encode/decode round trip (a block
    holding it can be decoded again).
    """
    if not isinstance(commit, Commit):
        return False
    if not _is_int(commit.height, 0, MAX_HEIGHT) or not _is_int(commit.round, 0, MAX_ROUND):
        return False
    if not _is_bytes(commit.block_hash, HASH_BYTES) or not isinstance(commit.signatures, tuple):
        return False
    if len(commit.signatures) > MAX_VALIDATORS:
        return False
    return all(
        isinstance(entry, CommitSig)
        and _is_bytes(entry.validator, PUBLIC_KEY_BYTES)
        and _is_bytes(entry.signature, SIGNATURE_BYTES)
        for entry in commit.signatures
    )


@dataclass(frozen=True)
class Header:
    chain_id: str
    height: int
    time_ms: int
    prev_hash: bytes
    tx_root: bytes
    state_root: bytes
    validators_hash: bytes
    proposer: bytes
    last_commit_hash: bytes
    _hash: bytes = field(init=False, repr=False, compare=False, default=b"")

    def __post_init__(self) -> None:
        if not is_chain_id(self.chain_id):
            raise ChainError("invalid chain id in block header")
        if not _is_int(self.height, 1, MAX_SAFE_INT):
            raise ChainError("block height must be an integer of at least 1")
        if not _is_int(self.time_ms, 0, MAX_SAFE_INT):
            raise ChainError("block time must be a non-negative integer")
        for name in ("prev_hash", "tx_root", "state_root", "validators_hash", "last_commit_hash"):
            if not _is_bytes(getattr(self, name), HASH_BYTES):
                raise ChainError(f"header field {name} must be 32 bytes")
        if not _is_bytes(self.proposer, PUBLIC_KEY_BYTES):
            raise ChainError("header field proposer must be a 32-byte public key")
        object.__setattr__(self, "_hash", hash_obj(_TAG_HEADER, self.to_obj()))

    def to_obj(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "height": self.height,
            "last_commit_hash": to_hex(self.last_commit_hash),
            "prev_hash": to_hex(self.prev_hash),
            "proposer": to_hex(self.proposer),
            "state_root": to_hex(self.state_root),
            "time_ms": self.time_ms,
            "tx_root": to_hex(self.tx_root),
            "validators_hash": to_hex(self.validators_hash),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "Header":
        if not isinstance(obj, dict) or set(obj) != _HEADER_KEYS:
            raise ChainError("malformed block header")
        try:
            return cls(
                chain_id=obj["chain_id"],
                height=obj["height"],
                time_ms=obj["time_ms"],
                prev_hash=from_hex(obj["prev_hash"], HASH_BYTES),
                tx_root=from_hex(obj["tx_root"], HASH_BYTES),
                state_root=from_hex(obj["state_root"], HASH_BYTES),
                validators_hash=from_hex(obj["validators_hash"], HASH_BYTES),
                proposer=from_hex(obj["proposer"], PUBLIC_KEY_BYTES),
                last_commit_hash=from_hex(obj["last_commit_hash"], HASH_BYTES),
            )
        except EncodingError as exc:
            raise ChainError("malformed block header field") from exc

    def hash(self) -> bytes:
        """The block hash: a tagged hash of the canonical header."""
        return self._hash


@dataclass(frozen=True)
class Block:
    header: Header
    txs: tuple[Tx, ...]
    last_commit: Optional[Commit]
    _encoded: Optional[bytes] = field(init=False, repr=False, compare=False, default=None)

    def __post_init__(self) -> None:
        if not isinstance(self.header, Header):
            raise ChainError("a block needs a Header")
        if not isinstance(self.txs, (tuple, list)):
            raise ChainError("block transactions must be a sequence of Tx")
        txs = tuple(self.txs)
        if len(txs) > MAX_BLOCK_TXS_LIMIT or not all(isinstance(tx, Tx) for tx in txs):
            raise ChainError(f"block transactions must be at most {MAX_BLOCK_TXS_LIMIT} Tx objects")
        if self.last_commit is not None and not commit_is_well_formed(self.last_commit):
            raise ChainError("malformed last commit")
        object.__setattr__(self, "txs", txs)

    def hash(self) -> bytes:
        """The header hash."""
        return self.header.hash()

    def to_obj(self) -> dict[str, Any]:
        return {
            "header": self.header.to_obj(),
            "last_commit": None if self.last_commit is None else self.last_commit.to_obj(),
            "txs": [tx.to_obj() for tx in self.txs],
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "Block":
        if not isinstance(obj, dict) or set(obj) != _BLOCK_KEYS:
            raise ChainError("malformed block")
        if not isinstance(obj["txs"], list) or len(obj["txs"]) > MAX_BLOCK_TXS_LIMIT:
            raise ChainError("malformed block transaction list")
        header = Header.from_obj(obj["header"])
        try:
            txs = tuple(Tx.from_obj(item) for item in obj["txs"])
        except (ValidationError, EncodingError) as exc:
            raise ChainError(f"malformed transaction in block: {exc}") from exc
        last_commit = None if obj["last_commit"] is None else Commit.from_obj(obj["last_commit"])
        return cls(header=header, txs=txs, last_commit=last_commit)

    def encode(self) -> bytes:
        """Canonical JSON of ``to_obj()``."""
        if self._encoded is None:
            object.__setattr__(self, "_encoded", canonical_bytes(self.to_obj()))
        assert self._encoded is not None
        return self._encoded

    @classmethod
    def decode(cls, data: bytes, max_bytes: int) -> "Block":
        """Decode canonical block bytes of at most ``max_bytes`` (the chain's ``max_block_bytes``)."""
        if not _is_int(max_bytes, 1, MAX_SAFE_INT):
            raise ChainError("max_bytes must be a positive integer")
        return cls.from_obj(canonical_loads(data, max_bytes=max_bytes))


def compute_tx_root(txs: Sequence[Tx]) -> bytes:
    """Merkle root over ``tx.encode()`` for the transactions in block order."""
    return merkle_root([tx.encode() for tx in txs])


def commit_hash(commit: Optional[Commit]) -> bytes:
    """What a header's ``last_commit_hash`` must be for this last commit (``None`` for block 1)."""
    if commit is None:
        return tagged_hash(_TAG_COMMIT, b"none")
    if not commit_is_well_formed(commit):
        raise ChainError("malformed commit")
    return tagged_hash(_TAG_COMMIT, b"commit", canonical_bytes(commit.to_obj()))


def make_block(
    *,
    chain_id: str,
    height: int,
    time_ms: int,
    prev_hash: bytes,
    txs: Sequence[Tx],
    state_root: bytes,
    validators_hash: bytes,
    proposer: bytes,
    last_commit: Optional[Commit],
) -> Block:
    """Assemble a block, computing ``tx_root`` and ``last_commit_hash`` from the body."""
    body = tuple(txs)
    if not all(isinstance(tx, Tx) for tx in body):
        raise ChainError("block transactions must be Tx objects")
    header = Header(
        chain_id=chain_id,
        height=height,
        time_ms=time_ms,
        prev_hash=prev_hash,
        tx_root=compute_tx_root(body),
        state_root=state_root,
        validators_hash=validators_hash,
        proposer=proposer,
        last_commit_hash=commit_hash(last_commit),
    )
    return Block(header=header, txs=body, last_commit=last_commit)


def commit_finalises(commit: object, genesis: Genesis, height: int, block_hash: bytes) -> bool:
    """True iff ``commit`` is a valid commit by the genesis validators for exactly this block."""
    if not commit_is_well_formed(commit):
        return False
    assert isinstance(commit, Commit)
    if commit.height != height or commit.block_hash != block_hash:
        return False
    try:
        return verify_commit(commit, genesis.validators, genesis.chain_id)
    except MediVoteError:
        return False


def check_block(block: Block, *, genesis: Genesis, prev_hash: bytes, prev_time_ms: int) -> None:
    """Raise ``ChainError`` unless ``block`` may follow the block with ``prev_hash``.

    ``prev_hash`` and ``prev_time_ms`` describe the block this one extends; for
    block 1 they are ``genesis.hash()`` and ``genesis.genesis_time_ms``.

    Checked: chain id, link to the previous block, validator set hash, proposer
    membership, strictly increasing time, size and count limits, ``tx_root``,
    ``last_commit_hash``, no transaction twice, the last commit (absent for
    block 1; otherwise a valid commit for the previous block), and for every
    transaction its chain id and, if signed, its signature.

    Not checked: ``state_root`` (the state machine does), whether the proposer
    was the right one for the round and whether the time is close to the
    clock (consensus does), and that ``height`` continues the chain when the
    caller passes a ``prev_hash`` that is not the real tip (the caller knows
    the tip; for heights above 1 the last commit ties ``height - 1`` to
    ``prev_hash``).
    """
    if not isinstance(block, Block):
        raise ChainError("not a block")
    if not isinstance(genesis, Genesis):
        raise ChainError("check_block needs the genesis document")
    header = block.header
    params = genesis.params

    if header.chain_id != genesis.chain_id:
        raise ChainError(f"block is for chain {header.chain_id!r}, not {genesis.chain_id!r}")
    if not _is_bytes(prev_hash, HASH_BYTES) or header.prev_hash != prev_hash:
        raise ChainError("block does not extend the expected previous block (prev_hash mismatch)")
    if header.validators_hash != genesis.validators_hash:
        raise ChainError("block names a different validator set (validators_hash mismatch)")
    if header.proposer not in genesis.validators:
        raise ChainError("block proposer is not a validator")
    if not _is_int(prev_time_ms, 0, MAX_SAFE_INT):
        raise ChainError("prev_time_ms must be a non-negative integer")
    if header.time_ms <= max(prev_time_ms, genesis.genesis_time_ms):
        raise ChainError("block time is not after the previous block and the genesis time")

    if len(block.txs) > params.max_txs_per_block:
        raise ChainError(f"block has {len(block.txs)} transactions, the limit is {params.max_txs_per_block}")
    for position, tx in enumerate(block.txs):
        if len(tx.encode()) > params.max_tx_bytes:
            raise ChainError(f"transaction {position} is larger than max_tx_bytes")
    try:
        size = len(block.encode())
    except EncodingError as exc:
        raise ChainError(f"block has no canonical encoding: {exc}") from exc
    if size > params.max_block_bytes:
        raise ChainError(f"block is {size} bytes, the limit is {params.max_block_bytes}")

    if header.tx_root != compute_tx_root(block.txs):
        raise ChainError("tx_root does not match the transactions")
    if header.last_commit_hash != commit_hash(block.last_commit):
        raise ChainError("last_commit_hash does not match the last commit")
    if len({tx.tx_id for tx in block.txs}) != len(block.txs):
        raise ChainError("block contains the same transaction twice")

    if header.height == 1:
        if prev_hash != genesis.hash():
            raise ChainError("block 1 must extend the genesis document")
        if block.last_commit is not None:
            raise ChainError("block 1 cannot carry a last commit")
    else:
        if block.last_commit is None:
            raise ChainError("block is missing the commit for the previous block")
        if block.last_commit.height != header.height - 1 or block.last_commit.block_hash != prev_hash:
            raise ChainError("last commit is not for the previous block")
        if not commit_finalises(block.last_commit, genesis, header.height - 1, prev_hash):
            raise ChainError("last commit is not a valid commit by the validators")

    for position, tx in enumerate(block.txs):
        if tx.chain_id != genesis.chain_id:
            raise ChainError(f"transaction {position} is for another chain")
        if tx.is_signed and not tx.signature_valid():
            raise ChainError(f"transaction {position} has an invalid signature")
